use crate::a2a::{
    A2aMessage, AgentCard, AgentRuntimeStatus, ERR_PERMISSION_MODE_EXCEEDED, ERR_PROJECT_AMBIGUOUS,
    ERR_PROJECT_LEGACY_NODE, ERR_PROJECT_UNKNOWN, ERR_UNRESOLVED_TARGET, JsonRpcRequest,
    JsonRpcResponse, Task, TaskArtifact, TaskState, error_data, extract_user_text,
};
use crate::adapters::{BackendAdapter, ExecutionMode};
use crate::config::AgentEntry;
use crate::iroh_transport;
use crate::security::{
    AuditEvent, IpAllowlist, PeerAllowlist, append_audit_event, verify_bearer_token,
};
use anyhow::Result;
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use futures_util::stream::{self, Stream};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore, broadcast, mpsc};
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{info, warn};
use uuid::Uuid;

static PEERS_FILE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
static TASKS_FILE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

const MAX_GIT_DIFF_BYTES: usize = 1024 * 1024;
const TASK_EVENT_BUFFER: usize = 256;

/// Snapshot of a task emitted whenever it changes, consumed by the SSE endpoint and
/// `op = "subscribe"` streams. `Arc<Task>` keeps 64 KiB `git-diff` artifacts out of the
/// broadcast ring buffer: publishing clones once, subscribers only bump a refcount.
#[derive(Clone, Debug)]
pub struct TaskEvent {
    pub task_id: String,
    pub task: Arc<Task>,
}

pub fn new_event_bus() -> broadcast::Sender<TaskEvent> {
    broadcast::channel(TASK_EVENT_BUFFER).0
}

fn publish_task(state: &ServerState, task: &Task) {
    let _ = state.events.send(TaskEvent {
        task_id: task.id.clone(),
        task: Arc::new(task.clone()),
    });
}

pub fn load_tasks_file(path: Option<&Path>) -> HashMap<String, Task> {
    let Some(path) = path else {
        return HashMap::new();
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    let Ok(mut tasks) = serde_json::from_str::<Vec<Task>>(&raw) else {
        warn!("Ignoring unreadable tasks snapshot {}", path.display());
        return HashMap::new();
    };
    for task in &mut tasks {
        if !task.status.state.is_terminal() {
            task.transition(
                TaskState::Failed,
                Some(A2aMessage::agent_text(
                    "Server restarted while task was in progress",
                )),
            );
        }
    }
    tasks
        .into_iter()
        .map(|task| (task.id.clone(), task))
        .collect()
}

pub(crate) fn gc_expired_tasks(
    tasks: &mut HashMap<String, Task>,
    task_ttl_secs: u64,
    now_epoch_millis: u64,
) -> usize {
    if task_ttl_secs == 0 || tasks.is_empty() {
        return 0;
    }
    let ttl_millis = task_ttl_secs.saturating_mul(1000);
    let before = tasks.len();
    tasks.retain(|_, task| {
        if !task.status.state.is_terminal() {
            return true;
        }
        // `Task::created_at`/`updated_at` are epoch milliseconds; compare in the
        // same unit or every subtraction saturates to 0 and nothing ever expires.
        let last_ts = task.updated_at.max(task.created_at);
        now_epoch_millis.saturating_sub(last_ts) < ttl_millis
    });
    before.saturating_sub(tasks.len())
}

/// Periodically evict expired terminal tasks and clean expired idle worktrees across all
/// served workspace roots (`workspace` + `allowed_workspaces`). Dirty worktrees and
/// worktrees used by active tasks are never removed.
pub(crate) async fn run_gc_sweep(state: &ServerState) {
    let now_millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let evicted = if state.task_ttl_secs > 0 {
        let mut tasks = state.tasks.write().await;
        gc_expired_tasks(&mut tasks, state.task_ttl_secs, now_millis)
    } else {
        0
    };
    if evicted > 0 {
        persist_tasks(state).await;
    }

    if state.worktree_ttl_secs > 0 {
        let active_workspaces: std::collections::HashSet<PathBuf> = {
            let tasks = state.tasks.read().await;
            tasks
                .values()
                .filter(|task| !task.status.state.is_terminal())
                .filter_map(|task| task.workspace.as_deref())
                .map(|ws| {
                    let p = PathBuf::from(ws);
                    std::fs::canonicalize(&p)
                        .map(|c| crate::security::strip_windows_verbatim_prefix(&c))
                        .unwrap_or_else(|_| crate::security::strip_windows_verbatim_prefix(&p))
                })
                .collect()
        };
        let mut roots: Vec<&Path> = Vec::with_capacity(1 + state.allowed_workspaces.len());
        roots.push(state.adapter.workspace());
        for w in &state.allowed_workspaces {
            roots.push(w.as_path());
        }
        crate::adapters::gc_clean_worktrees_across_roots(
            &roots,
            state.worktree_ttl_secs,
            &active_workspaces,
        )
        .await;
    }
}

pub(crate) fn evict_excess_tasks(tasks: &mut HashMap<String, Task>, max_tasks: usize) {
    if max_tasks == 0 || tasks.len() <= max_tasks {
        return;
    }
    let mut candidates: Vec<(u64, u64, String)> = tasks
        .values()
        .filter(|task| task.status.state.is_terminal())
        .map(|task| (task.updated_at, task.created_at, task.id.clone()))
        .collect();
    candidates.sort();
    let mut excess = tasks.len() - max_tasks;
    for (_, _, id) in candidates {
        if excess == 0 {
            break;
        }
        if tasks.remove(&id).is_some() {
            excess -= 1;
        }
    }
}

/// Clone tasks for the on-disk snapshot, dropping the in-memory activity ring buffer.
fn disk_snapshot(tasks: &HashMap<String, Task>) -> Vec<Task> {
    let mut snapshot: Vec<Task> = tasks
        .values()
        .map(|task| {
            let mut copy = task.clone();
            copy.events.clear();
            copy
        })
        .collect();
    snapshot.sort_by_key(|task| (task.created_at, task.updated_at));
    snapshot
}

async fn persist_tasks(state: &ServerState) {
    let Some(path) = state.tasks_file.clone() else {
        return;
    };
    let snapshot = {
        let tasks = state.tasks.read().await;
        disk_snapshot(&tasks)
    };
    // Cloning + serializing the store must not stall Tokio worker threads.
    let Ok(payload) =
        tokio::task::spawn_blocking(move || serde_json::to_string_pretty(&snapshot).ok()).await
    else {
        return;
    };
    let Some(payload) = payload else {
        return;
    };
    let _guard = TASKS_FILE_LOCK.lock().await;
    if let Err(err) = write_tasks_atomic(&path, &payload) {
        warn!(
            "Failed to persist tasks snapshot to {}: {err}",
            path.display()
        );
    }
}

fn write_tasks_atomic(path: &Path, payload: &str) -> std::io::Result<()> {
    crate::config::write_atomic_private(path, payload.as_bytes())
        .map_err(|err| std::io::Error::other(format!("{err:#}")))
}

pub async fn build_live_agent_card(state: &ServerState) -> AgentCard {
    build_live_agent_card_with(state, expose_workspace_paths()).await
}

/// `A2A_EXPOSE_PATHS=1` restores the pre-v0.5.0 behaviour of advertising
/// absolute workspace paths on the card (for operators that still script
/// against them). Default is path-free: refs only.
pub(crate) fn expose_workspace_paths() -> bool {
    std::env::var("A2A_EXPOSE_PATHS")
        .map(|value| parse_expose_paths(&value))
        .unwrap_or(false)
}

fn parse_expose_paths(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

async fn build_live_agent_card_with(state: &ServerState, expose_paths: bool) -> AgentCard {
    let (active_tasks, queued_tasks) = {
        let tasks = state.tasks.read().await;
        (
            tasks
                .values()
                .filter(|task| !task.status.state.is_terminal())
                .count(),
            tasks
                .values()
                .filter(|task| task.status.state == TaskState::Submitted)
                .count(),
        )
    };
    let workspace = state.adapter.workspace().to_path_buf();
    let repo = workspace
        .file_name()
        .map(|name| name.to_string_lossy().to_string());
    let branch = tokio::time::timeout(
        Duration::from_secs(2),
        run_git(&workspace, &["rev-parse", "--abbrev-ref", "HEAD"]),
    )
    .await
    .ok()
    .flatten()
    .map(|text| text.trim().to_string())
    .filter(|text| !text.is_empty());

    let default_workspace = crate::security::strip_windows_verbatim_prefix(&workspace)
        .display()
        .to_string();
    // One catalog for the card and the resolver: dedup by canonical root, so the
    // advertised projects are exactly the ones a selector can resolve to.
    let catalog = state.project_catalog().await;
    let default_project_ref = catalog
        .first()
        .map(|(_, project)| project.clone())
        .unwrap_or(crate::a2a::ProjectRef {
            name: "workspace".to_string(),
            id: String::new(),
            capabilities: Vec::new(),
            default: true,
        });
    let projects: Vec<crate::a2a::ProjectRef> =
        catalog.iter().map(|(_, project)| project.clone()).collect();
    let workspace_refs: Vec<crate::a2a::WorkspaceRef> = catalog
        .iter()
        .enumerate()
        .map(|(index, (root, project))| crate::a2a::WorkspaceRef {
            r#ref: crate::project::workspace_ref(root),
            project: project.name.clone(),
            default: index == 0,
        })
        .collect();
    let default_workspace_ref = workspace_refs
        .first()
        .map(|workspace| workspace.r#ref.clone());
    let project_catalog_version = crate::project::catalog_version(&catalog);
    // Paths are opt-in: the card is readable by any authenticated peer, so it
    // must not describe this machine's filesystem layout by default.
    let workspaces: Vec<String> = if expose_paths {
        catalog
            .iter()
            .map(|(root, _)| {
                crate::security::strip_windows_verbatim_prefix(root)
                    .display()
                    .to_string()
            })
            .collect()
    } else {
        Vec::new()
    };
    let default_workspace_path = expose_paths.then_some(default_workspace);

    let mut card = state.card.clone();
    // The card must never claim project-aware dispatch for a backend that cannot
    // honor a per-task workspace (e.g. OpenCode v1 behind a shared server).
    card.capabilities.project_aware_dispatch = state.adapter.supports_project_dispatch();
    card.capabilities.provider = Some(state.adapter.provider_name().to_string());
    card.capabilities.supported_modes = state
        .adapter
        .advertised_modes(state.max_permission_mode)
        .into_iter()
        .map(|mode| mode.as_str().to_string())
        .collect();
    card.capabilities.max_permission_mode = Some(state.max_permission_mode.as_str().to_string());
    card.runtime = Some(AgentRuntimeStatus {
        busy: active_tasks > 0,
        active_tasks,
        repo,
        branch,
        os: Some(std::env::consts::OS.to_string()),
        queued_tasks,
        workspaces,
        default_workspace: default_workspace_path,
        workspace_refs,
        default_workspace_ref,
        project_catalog_version: Some(project_catalog_version),
        projects,
        default_project: Some(default_project_ref.name),
        orphan_worktrees: {
            let mut roots: Vec<&Path> = Vec::with_capacity(1 + state.allowed_workspaces.len());
            roots.push(workspace.as_path());
            for w in &state.allowed_workspaces {
                roots.push(w.as_path());
            }
            crate::adapters::count_worktrees_across(&roots)
        },
    });
    card
}

/// Lock-free monotonic counters exported on `/metrics` (HTTP and Iroh `"metrics"`).
#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub tasks_completed_total: std::sync::atomic::AtomicU64,
    pub tasks_failed_total: std::sync::atomic::AtomicU64,
    pub tasks_canceled_total: std::sync::atomic::AtomicU64,
    pub tasks_rate_limited_total: std::sync::atomic::AtomicU64,
    pub tokens_input_total: std::sync::atomic::AtomicU64,
    pub tokens_output_total: std::sync::atomic::AtomicU64,
    pub rate_limit_rejections_total: std::sync::atomic::AtomicU64,
}

#[derive(Clone)]
pub struct ServerState {
    pub card: AgentCard,
    pub adapter: BackendAdapter,
    pub auth_token: Option<String>,
    /// Optional out-of-band pairing secret loaded from `--pair-secret-file`.
    /// When set, `mesh/pair` requires a constant-time matching `pair_secret`.
    pub pair_secret: Option<String>,
    pub allow_ips: IpAllowlist,
    pub peers_config: Option<PathBuf>,
    pub tasks: Arc<RwLock<HashMap<String, Task>>>,
    pub aborts: Arc<RwLock<HashMap<String, AbortHandle>>>,
    pub cancel_signals: Arc<RwLock<HashMap<String, tokio::sync::watch::Sender<bool>>>>,
    pub events: broadcast::Sender<TaskEvent>,
    pub max_concurrency: Option<Arc<Semaphore>>,
    pub max_tasks: usize,
    /// Admission cap for non-terminal (queued + running) tasks; a send beyond
    /// it is rejected with `TASK_QUEUE_FULL` instead of growing memory.
    /// `0` = unlimited (legacy behavior).
    pub max_queued_tasks: usize,
    pub tasks_file: Option<PathBuf>,
    pub allow_peers: PeerAllowlist,
    pub audit_log: Option<PathBuf>,
    /// Canonical workspace roots this node may run tasks in. The adapter workspace is always
    /// implicitly allowed; this list only widens it.
    pub allowed_workspaces: Vec<PathBuf>,
    /// Shared project catalog (TTL + single-flight + manifest invalidation). The
    /// card, the selector resolver and the "not served" hint all read this so
    /// they agree, and a burst of requests pays for one `git config` sweep.
    pub project_catalog_cache: Arc<crate::project::ProjectCatalogCache>,
    /// Session ownership: a captured OpenCode session may only be reused by the
    /// caller/project/workspace that created it. In-memory because the binding is
    /// re-learned from every task; the token itself is never stored, only a hash.
    pub sessions: Arc<RwLock<HashMap<String, SessionBinding>>>,
    /// Monotonic counter so "latest" picks the most recently used match.
    pub session_seq: Arc<std::sync::atomic::AtomicU64>,
    /// When `true`, unauthenticated `/health` and `/readyz` include node metadata
    /// (`name`/`version` and readiness diagnostics). Defaults to `false` so
    /// unauthenticated callers only see `{"status":"ok"}` / `{"status":"ready"}`.
    pub expose_health_details: bool,
    /// Server-side maximum execution mode ceiling (`Plan < SafeAuto < Yolo`).
    /// Callers may request the same or a stricter mode via `configuration.mode`,
    /// and may never escalate above this ceiling.
    pub max_permission_mode: ExecutionMode,
    /// Flipped to `true` as soon as shutdown begins so `/readyz` returns 503 and
    /// `message/send` rejects new tasks while active tasks drain.
    pub shutting_down: Arc<std::sync::atomic::AtomicBool>,
    /// Active child CLI root PIDs spawned by running tasks, used to terminate
    /// isolated process groups if tasks exceed `--shutdown-grace-secs`.
    pub active_child_pids: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,
    /// Maximum HTTP/Iroh request body size in bytes (`DefaultBodyLimit::max`).
    pub max_body_bytes: usize,
    pub task_ttl_secs: u64,
    pub worktree_ttl_secs: u64,
    pub max_worktrees: usize,
    pub metrics: Arc<ServerMetrics>,
    /// Bounded per-IP (IPv6 `/64`) / per-Iroh-`EndpointId` token-bucket rate limiter.
    pub rate_limiter: crate::security::RateLimiter,
}

/// Who is asking, as far as this node can tell. `owner` is a hash of the bearer
/// token (or the peer IP for anonymous callers), never the token itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerId {
    pub owner: String,
}

/// Per-install salt for [`CallerId`]. It is persisted at
/// `<config_dir>/caller-id.salt` (`0600` on Unix) so the owner hash of a token
/// stays stable across restarts; an ephemeral salt would orphan every task and
/// session recorded by a previous process.
static CALLER_ID_SALT: LazyLock<[u8; 32]> = LazyLock::new(|| {
    if cfg!(test) {
        // Unit tests must never touch the developer's real config directory.
        // Persistence itself is covered by explicit temp-dir tests.
        return [0x5a; 32];
    }
    let config_dir = crate::config::config_dir_with_env(&crate::config::ConfigEnv::from_process());
    load_or_create_caller_id_salt(&config_dir)
});

/// Load the persisted caller-id salt, creating it atomically on first use.
/// The sibling lock file serializes concurrent processes, so all of them agree
/// on the same salt instead of racing last-writer-wins.
fn load_or_create_caller_id_salt(config_dir: &Path) -> [u8; 32] {
    let path = config_dir.join("caller-id.salt");
    let loaded = crate::config::with_file_lock(&path, || {
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(salt) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Ok(salt);
        }
        let mut salt = [0u8; 32];
        salt[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        salt[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        std::fs::create_dir_all(config_dir)?;
        crate::config::write_atomic_private(&path, &salt)?;
        Ok(salt)
    });
    match loaded {
        Ok(salt) => salt,
        Err(err) => {
            warn!(
                "Failed to load/persist caller-id salt at {}: {err:#}; falling back to an ephemeral salt (task/session ownership will not survive a restart)",
                path.display()
            );
            let mut salt = [0u8; 32];
            salt[..16].copy_from_slice(Uuid::new_v4().as_bytes());
            salt[16..].copy_from_slice(Uuid::new_v4().as_bytes());
            salt
        }
    }
}

impl CallerId {
    #[cfg(test)]
    pub fn anonymous() -> Self {
        Self {
            owner: "anon".to_string(),
        }
    }

    pub fn from_credentials(token: Option<&str>, peer_ip: Option<&str>) -> Self {
        Self::from_credentials_with_salt(&CALLER_ID_SALT, token, peer_ip)
    }

    /// Salt-injectable variant so tests can prove owner stability across
    /// processes (same persisted salt) and separation (different salt).
    pub fn from_credentials_with_salt(
        salt: &[u8; 32],
        token: Option<&str>,
        peer_ip: Option<&str>,
    ) -> Self {
        let peer = peer_ip.unwrap_or("unknown");
        match token.map(str::trim).filter(|token| !token.is_empty()) {
            Some(token) => Self {
                owner: format!(
                    "tok:{}@{peer}",
                    crate::security::keyed_sha256_hex(salt, token.as_bytes())
                ),
            },
            None => Self {
                owner: format!("anon:{peer}"),
            },
        }
    }

    /// Peer identifier safe for `audit.jsonl` (never includes `tok:<hash>`).
    pub fn audit_peer(&self) -> &str {
        if let Some((_, peer)) = self.owner.split_once('@') {
            peer
        } else if let Some(peer) = self.owner.strip_prefix("anon:") {
            peer
        } else {
            "unknown"
        }
    }
}

/// Return true if `caller` is allowed to read, stream, or cancel `task`.
/// Tasks created by a caller are strictly visible only to that same caller
/// (constant-time owner comparison). Legacy tasks persisted without
/// `session_owner` remain visible to avoid breaking upgrades across restarts.
pub(crate) fn task_visible_to_caller(task: &Task, caller: &CallerId) -> bool {
    match task.session_owner.as_deref() {
        Some(owner) => crate::security::constant_time_str_eq(owner, &caller.owner),
        None => true,
    }
}

/// The (owner, project, workspace) a session belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBinding {
    pub owner: String,
    pub project: Option<String>,
    /// Internal workspace path; compared with `same_workspace`, never sent out.
    pub workspace: String,
    pub last_used: u64,
}

impl SessionBinding {
    fn allows(&self, caller: &CallerId, project: Option<&str>, workspace: &str) -> bool {
        crate::security::constant_time_str_eq(&self.owner, &caller.owner)
            && self.project.as_deref() == project
            && same_workspace(&self.workspace, workspace)
    }
}

/// Most recently used session that belongs to this caller+project+workspace.
/// Falls back to the task records so `latest` also respects bindings after a
/// restart, when the in-memory table is empty.
async fn latest_session_for(
    state: &ServerState,
    caller: &CallerId,
    project: Option<&str>,
    workspace: &str,
) -> Option<String> {
    if let Some(id) = {
        let sessions = state.sessions.read().await;
        sessions
            .iter()
            .filter(|(_, binding)| binding.allows(caller, project, workspace))
            .max_by_key(|(_, binding)| binding.last_used)
            .map(|(id, _)| id.clone())
    } {
        return Some(id);
    }

    let rebuilt = {
        let tasks = state.tasks.read().await;
        tasks
            .values()
            .filter(|task| task.session_owner.as_deref() == Some(caller.owner.as_str()))
            .filter(|task| task.project.as_deref() == project)
            .filter(|task| {
                task.workspace
                    .as_deref()
                    .is_some_and(|task_workspace| same_workspace(task_workspace, workspace))
            })
            .filter_map(|task| {
                task.session_id.as_deref().map(|id| {
                    (
                        id.to_string(),
                        task.updated_at,
                        SessionBinding {
                            owner: caller.owner.clone(),
                            project: task.project.clone(),
                            workspace: task.workspace.clone().unwrap_or_default(),
                            last_used: 0,
                        },
                    )
                })
            })
            .max_by_key(|(_, updated_at, _)| *updated_at)
    };

    let (id, _, binding) = rebuilt?;
    // Cache it so the next lookup stays in memory.
    state.sessions.write().await.insert(id.clone(), binding);
    Some(id)
}

/// Remember which caller owns a captured session. Called once per new session.
/// The table is capped so a long-lived node cannot grow it without bound.
async fn record_session_binding(
    state: &ServerState,
    session_id: &str,
    owner: &str,
    project: Option<&str>,
    workspace: &str,
) {
    const MAX_SESSION_BINDINGS: usize = 1024;
    let last_used = next_session_seq(state);
    let mut sessions = state.sessions.write().await;
    if sessions.len() >= MAX_SESSION_BINDINGS
        && !sessions.contains_key(session_id)
        && let Some(oldest) = sessions
            .iter()
            .min_by_key(|(_, binding)| binding.last_used)
            .map(|(id, _)| id.clone())
    {
        sessions.remove(&oldest);
    }
    sessions.insert(
        session_id.to_string(),
        SessionBinding {
            owner: owner.to_string(),
            project: project.map(str::to_string),
            workspace: workspace.to_string(),
            last_used,
        },
    );
}

/// The adapter argument for one task: `"new"` forces a fresh OpenCode session
/// when `latest` found no session belonging to this caller+project+workspace.
fn session_override(force_new: bool, session_id: Option<&str>) -> Option<&str> {
    if force_new { Some("new") } else { session_id }
}

fn next_session_seq(state: &ServerState) -> u64 {
    state
        .session_seq
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        + 1
}

/// Mark a reused session as the most recent one for its owner.
async fn touch_session_binding(state: &ServerState, session_id: &str) {
    let last_used = next_session_seq(state);
    if let Some(binding) = state.sessions.write().await.get_mut(session_id) {
        binding.last_used = last_used;
    }
}

impl ServerState {
    /// This node's project catalog, served from the shared cache.
    async fn project_catalog(&self) -> Vec<(PathBuf, crate::a2a::ProjectRef)> {
        self.project_catalog_cache
            .catalog(self.adapter.workspace(), &self.allowed_workspaces)
            .await
    }
}

fn check_ip(allow_ips: &IpAllowlist, peer: SocketAddr) -> Result<(), StatusCode> {
    if !allow_ips.is_allowed(peer.ip()) {
        warn!("Blocked request from disallowed IP {}", peer.ip());
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

fn caller_is_authenticated(headers: &HeaderMap, auth_token: Option<&str>) -> bool {
    auth_token.is_some_and(|t| !t.is_empty()) && verify_bearer_token(headers, auth_token)
}

pub(crate) fn health_payload(state: &ServerState, include_details: bool) -> Value {
    if include_details {
        json!({
            "status": "ok",
            "name": state.card.name,
            "version": state.card.version
        })
    } else {
        json!({
            "status": "ok"
        })
    }
}

pub(crate) async fn readiness_report(state: &ServerState, include_details: bool) -> (bool, Value) {
    let shutting_down = state
        .shutting_down
        .load(std::sync::atomic::Ordering::Acquire);
    let workspace_ready = state.adapter.workspace().is_dir();
    let (concurrency_ready, available_permits) = match &state.max_concurrency {
        Some(sem) => {
            let permits = sem.available_permits();
            (!sem.is_closed() && permits > 0, Some(permits))
        }
        None => (true, None),
    };
    let ready = !shutting_down && workspace_ready && concurrency_ready;
    let status = if ready { "ready" } else { "not_ready" };

    if !include_details {
        return (ready, json!({ "status": status }));
    }

    let (active_tasks, queued_tasks) = {
        let tasks = state.tasks.read().await;
        let active = tasks
            .values()
            .filter(|t| t.status.state == TaskState::Working)
            .count();
        let queued = tasks
            .values()
            .filter(|t| t.status.state == TaskState::Submitted)
            .count();
        (active, queued)
    };

    let mut payload = json!({
        "status": status,
        "shutting_down": shutting_down,
        "workspace_ready": workspace_ready,
        "concurrency_ready": concurrency_ready,
        "active_tasks": active_tasks,
        "queued_tasks": queued_tasks,
    });
    if let Some(permits) = available_permits {
        payload["available_permits"] = json!(permits);
    }
    if state.max_queued_tasks > 0 {
        payload["task_queue_capacity"] = json!(state.max_queued_tasks);
        payload["task_queue_available"] = json!(
            state
                .max_queued_tasks
                .saturating_sub(active_tasks.saturating_add(queued_tasks))
        );
    }
    (ready, payload)
}

pub(crate) async fn render_prometheus_metrics(state: &ServerState) -> String {
    let (ready, _) = readiness_report(state, false).await;
    let (submitted, working, completed, failed, canceled) = {
        let tasks = state.tasks.read().await;
        let mut counts = (0usize, 0usize, 0usize, 0usize, 0usize);
        for task in tasks.values() {
            match task.status.state {
                TaskState::Submitted => counts.0 += 1,
                TaskState::Working => counts.1 += 1,
                TaskState::Completed => counts.2 += 1,
                TaskState::Failed => counts.3 += 1,
                TaskState::Canceled => counts.4 += 1,
            }
        }
        counts
    };

    let mut out = String::new();
    out.push_str("# HELP a2a_ready Whether the node is ready to accept work (1 = ready, 0 = not ready).\n");
    out.push_str("# TYPE a2a_ready gauge\n");
    out.push_str(&format!("a2a_ready {}\n", usize::from(ready)));
    out.push_str(
        "# HELP a2a_tasks_stored Number of tasks currently in the task store by state.\n",
    );
    out.push_str("# TYPE a2a_tasks_stored gauge\n");
    out.push_str(&format!(
        "a2a_tasks_stored{{state=\"submitted\"}} {submitted}\n"
    ));
    out.push_str(&format!(
        "a2a_tasks_stored{{state=\"working\"}} {working}\n"
    ));
    out.push_str(&format!(
        "a2a_tasks_stored{{state=\"completed\"}} {completed}\n"
    ));
    out.push_str(&format!(
        "a2a_tasks_stored{{state=\"failed\"}} {failed}\n"
    ));
    out.push_str(&format!(
        "a2a_tasks_stored{{state=\"canceled\"}} {canceled}\n"
    ));
    out.push_str("# HELP a2a_active_tasks Number of tasks currently executing.\n");
    out.push_str("# TYPE a2a_active_tasks gauge\n");
    out.push_str(&format!("a2a_active_tasks {working}\n"));
    out.push_str("# HELP a2a_queued_tasks Number of tasks currently queued waiting for a concurrency permit.\n");
    out.push_str("# TYPE a2a_queued_tasks gauge\n");
    out.push_str(&format!("a2a_queued_tasks {submitted}\n"));
    out.push_str(
        "# HELP a2a_task_queue_capacity Admission cap for non-terminal tasks (0 = unlimited).\n",
    );
    out.push_str("# TYPE a2a_task_queue_capacity gauge\n");
    out.push_str(&format!(
        "a2a_task_queue_capacity {}\n",
        state.max_queued_tasks
    ));
    if state.max_queued_tasks > 0 {
        out.push_str("# HELP a2a_task_queue_available Free admission slots for new tasks.\n");
        out.push_str("# TYPE a2a_task_queue_available gauge\n");
        out.push_str(&format!(
            "a2a_task_queue_available {}\n",
            state
                .max_queued_tasks
                .saturating_sub(submitted.saturating_add(working))
        ));
    }
    if let Some(sem) = &state.max_concurrency {
        out.push_str(
            "# HELP a2a_concurrency_available_permits Available concurrency permits.\n",
        );
        out.push_str("# TYPE a2a_concurrency_available_permits gauge\n");
        out.push_str(&format!(
            "a2a_concurrency_available_permits {}\n",
            sem.available_permits()
        ));
    }
    let ord = std::sync::atomic::Ordering::Relaxed;
    out.push_str("# HELP a2a_tasks_total Cumulative terminal task outcomes by state.\n");
    out.push_str("# TYPE a2a_tasks_total counter\n");
    out.push_str(&format!(
        "a2a_tasks_total{{state=\"completed\"}} {}\n",
        state.metrics.tasks_completed_total.load(ord)
    ));
    out.push_str(&format!(
        "a2a_tasks_total{{state=\"failed\"}} {}\n",
        state.metrics.tasks_failed_total.load(ord)
    ));
    out.push_str(&format!(
        "a2a_tasks_total{{state=\"canceled\"}} {}\n",
        state.metrics.tasks_canceled_total.load(ord)
    ));
    out.push_str("# HELP a2a_tasks_rate_limited_total Cumulative tasks that failed due to upstream 429 rate limiting.\n");
    out.push_str("# TYPE a2a_tasks_rate_limited_total counter\n");
    out.push_str(&format!(
        "a2a_tasks_rate_limited_total {}\n",
        state.metrics.tasks_rate_limited_total.load(ord)
    ));
    out.push_str("# HELP a2a_tokens_total Cumulative provider-reported tokens across completed tasks.\n");
    out.push_str("# TYPE a2a_tokens_total counter\n");
    out.push_str(&format!(
        "a2a_tokens_total{{type=\"input\"}} {}\n",
        state.metrics.tokens_input_total.load(ord)
    ));
    out.push_str(&format!(
        "a2a_tokens_total{{type=\"output\"}} {}\n",
        state.metrics.tokens_output_total.load(ord)
    ));
    out.push_str("# HELP a2a_rate_limit_rejections_total Cumulative HTTP/Iroh requests rejected with 429 Too Many Requests.\n");
    out.push_str("# TYPE a2a_rate_limit_rejections_total counter\n");
    out.push_str(&format!(
        "a2a_rate_limit_rejections_total {}\n",
        state.metrics.rate_limit_rejections_total.load(ord)
    ));
    out
}

async fn health_handler(
    State(state): State<ServerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_ip(&state.allow_ips, peer)?;
    let include_details = state.expose_health_details
        || caller_is_authenticated(&headers, state.auth_token.as_deref());
    Ok(Json(health_payload(&state, include_details)))
}

async fn readyz_handler(
    State(state): State<ServerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    check_ip(&state.allow_ips, peer)?;
    let include_details = state.expose_health_details
        || caller_is_authenticated(&headers, state.auth_token.as_deref());
    let (ready, payload) = readiness_report(&state, include_details).await;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    Ok((status, Json(payload)))
}

async fn http_rate_limit_middleware(
    State(state): State<ServerState>,
    req: axum::http::Request<Body>,
    next: axum::middleware::Next,
) -> Response {
    if let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>().copied()
        && check_ip(&state.allow_ips, peer).is_ok()
    {
        let key = crate::security::rate_limit_key_from_ip(peer.ip());
        if let Err(retry_after) = state.rate_limiter.check(&key) {
            state
                .metrics
                .rate_limit_rejections_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let peer_ip = peer.ip().to_string();
            append_audit_event(
                state.audit_log.as_deref(),
                &AuditEvent {
                    transport: "http",
                    peer: Some(&peer_ip),
                    event: "rate_limit",
                    status: "429",
                    task_id: None,
                    revision: None,
                    ..Default::default()
                },
            );
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(axum::http::header::RETRY_AFTER, retry_after.to_string())],
                "Too Many Requests",
            )
                .into_response();
        }
    }
    next.run(req).await
}

async fn metrics_handler(
    State(state): State<ServerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<
    (
        StatusCode,
        [(axum::http::header::HeaderName, &'static str); 1],
        String,
    ),
    StatusCode,
> {
    let peer_ip = peer.ip().to_string();
    if check_ip(&state.allow_ips, peer).is_err() {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: "metrics",
                status: "403",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );
        return Err(StatusCode::FORBIDDEN);
    }
    if !verify_bearer_token(&headers, state.auth_token.as_deref()) {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: "metrics",
                status: "401",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );
        return Err(StatusCode::UNAUTHORIZED);
    }
    let body = render_prometheus_metrics(&state).await;
    Ok((
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    ))
}

async fn agent_card_handler(
    State(state): State<ServerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<AgentCard>, StatusCode> {
    let peer_ip = peer.ip().to_string();
    if check_ip(&state.allow_ips, peer).is_err() {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: "agent_card",
                status: "403",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );
        return Err(StatusCode::FORBIDDEN);
    }
    if !verify_bearer_token(&headers, state.auth_token.as_deref()) {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: "agent_card",
                status: "401",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Json(build_live_agent_card(&state).await))
}

#[cfg(test)]
pub async fn handle_rpc_request(state: ServerState, req: JsonRpcRequest) -> JsonRpcResponse {
    handle_rpc_request_from(state, req, &CallerId::anonymous()).await
}

/// Same as [`handle_rpc_request`], but carries the caller identity the transport
/// verified so session reuse can be scoped to its owner.
pub async fn handle_rpc_request_from(
    state: ServerState,
    req: JsonRpcRequest,
    caller: &CallerId,
) -> JsonRpcResponse {
    let id = req.id.clone();
    match req.method.as_str() {
        "message/send" => handle_message_send(state, id, req.params, caller).await,
        "tasks/list" => handle_tasks_list(state, id, req.params, caller).await,
        "tasks/get" => handle_tasks_get(state, id, req.params, caller).await,
        "tasks/cancel" => handle_tasks_cancel(state, id, req.params, caller).await,
        "mesh/pair" => handle_mesh_pair(state, id, req.params).await,
        "mesh/config/get" => handle_mesh_config_get(state, id, req.params).await,
        "mesh/config/push" => handle_mesh_config_push(state, id, req.params).await,
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}")),
    }
}

/// Parse and validate `callback_token_ref` for `mesh/pair`:
/// - `kind == "file"`: `name` matches `[A-Za-z0-9._-]{1,64}`, not `"."`, no `".."`
///   (rejects `/`, `\`, `..`, absolute paths, drive prefixes); resolved later
///   under `<config_dir>/tokens/` without reading any file during `mesh/pair`.
/// - `kind == "env"`: `name` starts with `A2A_TOKEN_` and contains only
///   `[A-Za-z0-9_]` (length 11..=64).
fn parse_callback_token_ref(
    val: &Value,
) -> std::result::Result<(Option<String>, Option<String>), &'static str> {
    let Some(obj) = val.as_object() else {
        return Err("callback_token_ref must be an object with `kind` and `name`");
    };
    let Some(kind) = obj.get("kind").and_then(Value::as_str).map(str::trim) else {
        return Err("callback_token_ref missing `kind` (`file` or `env`)");
    };
    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return Err("callback_token_ref missing `name`");
    };
    match kind {
        "file" => {
            if name.is_empty()
                || name.len() > 64
                || name == "."
                || name.contains("..")
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err(
                    "callback_token_ref file `name` must match [A-Za-z0-9._-]{1,64} without `..`, `/`, or `\\`",
                );
            }
            Ok((Some(name.to_string()), None))
        }
        "env" => {
            if !name.starts_with("A2A_TOKEN_")
                || name.len() <= "A2A_TOKEN_".len()
                || name.len() > 64
                || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(
                    "callback_token_ref env `name` must start with `A2A_TOKEN_` and contain only [A-Za-z0-9_]",
                );
            }
            Ok((None, Some(name.to_string())))
        }
        _ => Err("callback_token_ref `kind` must be `file` or `env`"),
    }
}

async fn handle_mesh_pair(
    state: ServerState,
    rpc_id: Option<Value>,
    params: Value,
) -> JsonRpcResponse {
    if state.auth_token.as_deref().is_none_or(str::is_empty) {
        return JsonRpcResponse::err(
            rpc_id,
            -32002,
            "Mutual pairing requires Bearer token authentication on this server",
        );
    }
    let Some(peers_path) = state.peers_config.as_ref() else {
        return JsonRpcResponse::err(
            rpc_id,
            -32003,
            "Mutual pairing is disabled on this server (pass --peers-config)",
        );
    };

    if let Some(expected_secret) = state.pair_secret.as_deref().filter(|s| !s.is_empty()) {
        let provided = params
            .get("pair_secret")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if provided.is_empty() || !crate::security::constant_time_str_eq(provided, expected_secret)
        {
            return JsonRpcResponse::err(rpc_id, -32001, "Invalid or missing pair_secret");
        }
    }

    let (callback_token_file, callback_token_env) = match params.get("callback_token_ref") {
        Some(v) if !v.is_null() => match parse_callback_token_ref(v) {
            Ok(parsed) => parsed,
            Err(msg) => {
                return JsonRpcResponse::err(rpc_id, -32602, format!("Invalid params: {msg}"));
            }
        },
        _ => (None, None),
    };

    let peer_val = params.get("peer").unwrap_or(&params);
    let raw_url = peer_val
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if raw_url.is_empty() {
        return JsonRpcResponse::err(rpc_id, -32602, "Invalid params: missing peer.url");
    }

    let (normalized_url, inferred_id, inferred_role) = if iroh_transport::is_iroh_url(raw_url) {
        let norm = iroh_transport::normalize_iroh_url(raw_url);
        match iroh_transport::parse_target(&norm) {
            Ok(parsed) => {
                let (tid, trole) = match parsed.ticket {
                    Some(t) => (
                        Some(t.id.trim().to_string()).filter(|s| !s.is_empty()),
                        Some(t.role.trim().to_string()).filter(|s| !s.is_empty()),
                    ),
                    None => (None, None),
                };
                (norm, tid, trole)
            }
            Err(err) => {
                return JsonRpcResponse::err(
                    rpc_id,
                    -32602,
                    format!("Invalid peer Iroh URL: {err:#}"),
                );
            }
        }
    } else if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
        if let Err(err) = crate::security::validate_peer_http_url(
            raw_url,
            crate::security::allow_loopback_peer_urls(),
        ) {
            return JsonRpcResponse::err(rpc_id, -32602, format!("Invalid peer.url: {err}"));
        }
        (raw_url.trim_end_matches('/').to_string(), None, None)
    } else {
        return JsonRpcResponse::err(
            rpc_id,
            -32602,
            "Invalid peer.url: expected `iroh://`, `http://`, or `https://`",
        );
    };

    let Some(peer_id) = peer_val
        .get("id")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(inferred_id)
    else {
        return JsonRpcResponse::err(rpc_id, -32602, "Invalid params: missing peer.id");
    };

    let peer_role = peer_val
        .get("role")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(inferred_role)
        .unwrap_or_default();

    let peer_token = peer_val
        .get("token")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let expected_revision = params
        .get("expected_revision")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let effective_inline_token = if callback_token_file.is_some() || callback_token_env.is_some() {
        None
    } else {
        peer_token
    };

    let incoming = AgentEntry {
        id: peer_id.clone(),
        role: peer_role.clone(),
        url: normalized_url.clone(),
        token: effective_inline_token,
        token_file: callback_token_file,
        token_env: callback_token_env,
        pending: true,
        extra: Default::default(),
        source_dir: None,
    };

    let _guard = PEERS_FILE_LOCK.lock().await;
    let outcome = match crate::config::merge_registry_atomic(
        peers_path,
        &[incoming],
        &crate::config::RegistryMergeOptions {
            expected_revision,
            allowed_dir: None,
            policy: crate::config::RegistryMergePolicy::RemotePair,
            dry_run: false,
        },
    ) {
        Ok(outcome) => outcome,
        Err(crate::config::RegistryMergeError::Conflict { expected, actual }) => {
            return JsonRpcResponse::err_data(
                rpc_id,
                crate::config::RPC_ERR_CONFIG_CONFLICT,
                "CONFIG_CONFLICT: expected_revision does not match current registry revision",
                Some(json!({
                    "code": "CONFIG_CONFLICT",
                    "expected_revision": expected,
                    "actual_revision": actual,
                })),
            );
        }
        Err(crate::config::RegistryMergeError::PeerUrlConflict { .. }) => {
            return JsonRpcResponse::err(
                rpc_id,
                crate::config::RPC_ERR_CONFIG_CONFLICT,
                "peer is already configured with a different URL; update it locally with `a2a join` after operator approval",
            );
        }
        Err(crate::config::RegistryMergeError::TokenRefConflict { .. }) => {
            return JsonRpcResponse::err(
                rpc_id,
                crate::config::RPC_ERR_CONFIG_CONFLICT,
                "callback token reference is already owned by another peer; choose a reference no other peer uses",
            );
        }
        Err(err) => {
            // The detailed error may name the local file path; keep it in the
            // operator log, never on the wire to a remote caller.
            warn!(
                "Failed to merge peers config {}: {err}",
                peers_path.display()
            );
            return JsonRpcResponse::err(rpc_id, -32000, "Failed to update peers config");
        }
    };

    let action = outcome.action.as_str();
    // Report the persisted approval state, not the action: a re-pair of a still
    // pending peer returns `action:"unchanged"` while remaining pending.
    let pending = outcome
        .registry
        .find(&peer_id)
        .is_some_and(|entry| entry.pending);

    info!(
        "Mutual pairing `{action}` peer `{peer_id}` ({normalized_url}) into {}",
        peers_path.display()
    );
    JsonRpcResponse::ok(
        rpc_id,
        json!({
            "status": "paired",
            "action": action,
            "peer_id": peer_id,
            "role": peer_role,
            "url": normalized_url,
            "revision": outcome.revision,
            // No `config` path: the response must not reveal where the operator's
            // file lives. Approve locally with `a2a peers approve <id>`.
            "pending": pending,
        }),
    )
}

/// Sanitized, secret-free agent entries (`id`, `role`, `url` only) for
/// `mesh/config/get` and `config sync`. Never emits `token`, `token_file`,
/// `token_env`, or `ca_cert`.
fn sync_agents_json(registry: &crate::config::AgentRegistry) -> Vec<Value> {
    let mut entries: Vec<&AgentEntry> = registry.agents.iter().collect();
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
        .into_iter()
        .map(|entry| {
            json!({
                "id": entry.id,
                "role": entry.role,
                "url": entry.url,
            })
        })
        .collect()
}

fn is_valid_sync_url(url: &str) -> bool {
    let trimmed = url.trim();
    !trimmed.is_empty()
        && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        && (trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("iroh://"))
}

async fn handle_mesh_config_get(
    state: ServerState,
    rpc_id: Option<Value>,
    _params: Value,
) -> JsonRpcResponse {
    if state.auth_token.as_deref().is_none_or(str::is_empty) {
        return JsonRpcResponse::err(
            rpc_id,
            -32002,
            "Config federation requires Bearer token authentication on this server",
        );
    }
    let Some(peers_path) = state.peers_config.as_ref() else {
        return JsonRpcResponse::err(
            rpc_id,
            -32003,
            "Config federation is disabled on this server (pass --peers-config)",
        );
    };

    let _guard = PEERS_FILE_LOCK.lock().await;
    let _file_lock = match crate::config::lock_file(peers_path) {
        Ok(lock) => lock,
        Err(err) => {
            warn!(
                "Failed to lock peers config {} for mesh/config/get: {err:#}",
                peers_path.display()
            );
            return JsonRpcResponse::err(rpc_id, -32000, "Failed to lock peers config");
        }
    };
    let registry = if peers_path.exists() {
        match crate::config::AgentRegistry::load(peers_path) {
            Ok(reg) => reg,
            Err(err) => {
                warn!(
                    "Failed to load peers config {} for mesh/config/get: {err:#}",
                    peers_path.display()
                );
                return JsonRpcResponse::err(rpc_id, -32000, "Failed to load peers config");
            }
        }
    } else {
        crate::config::AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            agents: Vec::new(),
            extra: Default::default(),
            source_dir: None,
        }
    };

    JsonRpcResponse::ok(
        rpc_id,
        json!({
            "schema_version": 1,
            "revision": registry.revision(),
            "agents": sync_agents_json(&registry),
        }),
    )
}

async fn handle_mesh_config_push(
    state: ServerState,
    rpc_id: Option<Value>,
    params: Value,
) -> JsonRpcResponse {
    if state.auth_token.as_deref().is_none_or(str::is_empty) {
        return JsonRpcResponse::err(
            rpc_id,
            -32002,
            "Config federation requires Bearer token authentication on this server",
        );
    }
    let Some(peers_path) = state.peers_config.as_ref() else {
        return JsonRpcResponse::err(
            rpc_id,
            -32003,
            "Config federation is disabled on this server (pass --peers-config)",
        );
    };

    if let Some(version) = params.get("schema_version")
        && version.as_u64() != Some(1)
    {
        return JsonRpcResponse::err(rpc_id, -32602, "Unsupported schema_version; expected 1");
    }

    let expected_revision = params
        .get("expected_revision")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let dry_run = params
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let Some(agents_arr) = params.get("agents").and_then(Value::as_array) else {
        return JsonRpcResponse::err(rpc_id, -32602, "Missing required `agents` array");
    };

    // Parse ONLY `id`, `role`, `url`. Explicitly ignore `token`, `token_file`,
    // `token_env`, `ca_cert`, and any unknown fields — never read remote refs.
    let mut incoming = Vec::with_capacity(agents_arr.len());
    for item in agents_arr {
        let Some(id) = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        else {
            return JsonRpcResponse::err(
                rpc_id,
                -32602,
                "Each agent entry requires a non-empty valid `id`",
            );
        };
        let Some(raw_url) = item.get("url").and_then(Value::as_str).map(str::trim) else {
            return JsonRpcResponse::err(
                rpc_id,
                -32602,
                format!("Agent `{id}` requires a valid `url`"),
            );
        };
        let url = if crate::iroh_transport::is_iroh_url(raw_url) {
            crate::iroh_transport::normalize_iroh_url(raw_url)
        } else {
            raw_url.to_string()
        };
        if !is_valid_sync_url(&url) {
            return JsonRpcResponse::err(
                rpc_id,
                -32602,
                format!("Agent `{id}` has an invalid URL scheme or characters"),
            );
        }
        if crate::iroh_transport::is_iroh_url(&url) {
            if let Err(err) = crate::iroh_transport::parse_target(&url) {
                return JsonRpcResponse::err(
                    rpc_id,
                    -32602,
                    format!("Agent `{id}` has an invalid Iroh URL: {err:#}"),
                );
            }
        } else if let Err(err) = crate::security::validate_peer_http_url(
            &url,
            crate::security::allow_loopback_peer_urls(),
        ) {
            return JsonRpcResponse::err(
                rpc_id,
                -32602,
                format!("Agent `{id}` has a disallowed URL: {err}"),
            );
        }
        let role = item
            .get("role")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_string();

        incoming.push(AgentEntry {
            id: id.to_string(),
            role,
            url,
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        });
    }

    let _guard = PEERS_FILE_LOCK.lock().await;
    let outcome = match crate::config::merge_registry_atomic(
        peers_path,
        &incoming,
        &crate::config::RegistryMergeOptions {
            expected_revision,
            allowed_dir: None,
            policy: crate::config::RegistryMergePolicy::RemoteSync,
            dry_run,
        },
    ) {
        Ok(outcome) => outcome,
        Err(crate::config::RegistryMergeError::Conflict { expected, actual }) => {
            return JsonRpcResponse::err_data(
                rpc_id,
                crate::config::RPC_ERR_CONFIG_CONFLICT,
                "CONFIG_CONFLICT: expected_revision does not match current registry revision",
                Some(json!({
                    "code": "CONFIG_CONFLICT",
                    "expected_revision": expected,
                    "actual_revision": actual,
                })),
            );
        }
        Err(crate::config::RegistryMergeError::PeerUrlConflict { .. }) => {
            return JsonRpcResponse::err(
                rpc_id,
                crate::config::RPC_ERR_CONFIG_CONFLICT,
                "peer is already configured with a different URL and a stored credential; refusing to redirect it remotely",
            );
        }
        Err(err) => {
            warn!(
                "Failed to apply mesh/config/push to {}: {err}",
                peers_path.display()
            );
            return JsonRpcResponse::err(rpc_id, -32000, "Failed to update peers config");
        }
    };

    let action = match outcome.action {
        crate::config::RegistryMergeAction::Unchanged => "unchanged",
        crate::config::RegistryMergeAction::Added | crate::config::RegistryMergeAction::Updated => {
            "updated"
        }
    };

    info!(
        "mesh/config/push `{action}` (dry_run={dry_run}, applied={}, rev={})",
        outcome.applied_ids.len(),
        outcome.revision
    );
    JsonRpcResponse::ok(
        rpc_id,
        json!({
            "status": "ok",
            "action": action,
            "revision": outcome.revision,
            "dry_run": dry_run,
            "applied": outcome.applied_ids,
        }),
    )
}

/// The bearer token the caller presented, if any. Used only to derive a stable
/// owner hash; the token itself is never stored.
fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let mut parts = raw.split_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    parts.next().map(str::to_string)
}

async fn rpc_handler(
    State(state): State<ServerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Result<Json<JsonRpcResponse>, StatusCode> {
    let peer_ip = peer.ip().to_string();
    if check_ip(&state.allow_ips, peer).is_err() {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: "ip_allowlist",
                status: "403",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );
        return Err(StatusCode::FORBIDDEN);
    }
    if !verify_bearer_token(&headers, state.auth_token.as_deref()) {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: "auth",
                status: "401",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );
        return Err(StatusCode::UNAUTHORIZED);
    }

    let method = req.method.clone();
    let cfg_obj = req.params.get("configuration");
    let req_mode = cfg_obj
        .and_then(|c| c.get("mode"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let req_project = cfg_obj
        .and_then(|c| c.get("project"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let caller = CallerId::from_credentials(bearer_token(&headers).as_deref(), Some(&peer_ip));
    let response = handle_rpc_request_from(state.clone(), req, &caller).await;
    if matches!(
        method.as_str(),
        "message/send" | "tasks/cancel" | "mesh/pair" | "mesh/config/push"
    ) {
        let status = if response.error.is_some() {
            "error"
        } else {
            "ok"
        };
        let task_id = response
            .result
            .as_ref()
            .and_then(|result| result.get("id"))
            .and_then(Value::as_str);
        let revision = response
            .result
            .as_ref()
            .and_then(|result| result.get("revision"))
            .and_then(Value::as_str);
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: &method,
                status,
                task_id,
                revision,
                mode: if method == "message/send" {
                    req_mode.as_deref()
                } else {
                    None
                },
                project: if method == "message/send" {
                    req_project.as_deref()
                } else {
                    None
                },
            },
        );
    }
    Ok(Json(response))
}

async fn handle_message_send(
    state: ServerState,
    rpc_id: Option<Value>,
    params: Value,
    caller: &CallerId,
) -> JsonRpcResponse {
    if state
        .shutting_down
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return JsonRpcResponse::err(
            rpc_id,
            -32005,
            "Server is shutting down; not accepting new tasks",
        );
    }
    let Some(prompt) = extract_user_text(&params) else {
        return JsonRpcResponse::err(
            rpc_id,
            -32602,
            "Invalid params: missing message.parts[].text",
        );
    };

    let blocking = params
        .get("configuration")
        .and_then(|c| c.get("blocking"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            !params
                .get("async")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        });
    let attach_git_diff = params
        .get("configuration")
        .and_then(|c| c.get("attachGitDiff"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // Per-task workspace, worktree and OpenCode session (Milestone 9 / v0.3.0).
    let configuration = params.get("configuration");
    let requested_workspace = configuration
        .and_then(|c| c.get("workspace"))
        .and_then(Value::as_str);
    let requested_project = configuration
        .and_then(|c| c.get("project"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let requested_session = configuration
        .and_then(|c| c.get("sessionId").or_else(|| c.get("session_id")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let requested_worktree = configuration
        .and_then(|c| c.get("worktree"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let requested_mode = match configuration.and_then(|c| c.get("mode")) {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            if raw.trim().is_empty() {
                return JsonRpcResponse::err(
                    rpc_id,
                    -32602,
                    "Invalid params: configuration.mode must be a non-empty string (plan, safe-auto, yolo)",
                );
            }
            match ExecutionMode::parse_mode(raw) {
                Ok(mode) => Some(mode),
                Err(err) => {
                    return JsonRpcResponse::err(
                        rpc_id,
                        -32602,
                        format!("Invalid params: {err:#}"),
                    );
                }
            }
        }
        Some(_) => {
            return JsonRpcResponse::err(
                rpc_id,
                -32602,
                "Invalid params: configuration.mode must be a string (plan, safe-auto, yolo)",
            );
        }
    };
    let effective_mode = match state
        .adapter
        .validate_execution_mode(requested_mode, state.max_permission_mode)
    {
        Ok(mode) => mode,
        Err(err) => {
            let available: Vec<String> = state
                .adapter
                .advertised_modes(state.max_permission_mode)
                .into_iter()
                .map(|m| m.as_str().to_string())
                .collect();
            return JsonRpcResponse::err_data(
                rpc_id,
                -32602,
                format!("{err:#}"),
                Some(error_data(ERR_PERMISSION_MODE_EXCEEDED, &available)),
            );
        }
    };
    let server_timeout_secs = state.adapter.timeout_secs();
    let requested_timeout_secs = match configuration
        .and_then(|c| c.get("timeoutSecs").or_else(|| c.get("timeout_secs")))
    {
        None | Some(Value::Null) => None,
        Some(Value::Number(num)) => match num.as_u64() {
            Some(secs) if secs >= 1 && secs <= server_timeout_secs => Some(secs),
            _ => {
                return JsonRpcResponse::err(
                    rpc_id,
                    -32602,
                    format!(
                        "Invalid params: configuration.timeoutSecs must be an integer between 1 and {server_timeout_secs}"
                    ),
                );
            }
        },
        Some(_) => {
            return JsonRpcResponse::err(
                rpc_id,
                -32602,
                format!(
                    "Invalid params: configuration.timeoutSecs must be an integer between 1 and {server_timeout_secs}"
                ),
            );
        }
    };

    if let Some(session_id) = requested_session
        && let Err(err) = crate::a2a::validate_session_id(session_id)
    {
        return JsonRpcResponse::err(rpc_id, -32602, format!("Invalid params: {err:#}"));
    }
    // A backend that cannot run a per-task workspace must refuse a project
    // selector up front with a stable code, instead of creating a task that can
    // only fail later (the exact silent mis-route this milestone closes). The
    // selector is refused even when it names the node's own workspace: this
    // backend has no catalog to verify that name against, so "same as default"
    // cannot be checked safely. An explicit `workspace` path is still allowed and
    // checked by the adapter itself.
    if requested_project.is_some() && !state.adapter.supports_project_dispatch() {
        return JsonRpcResponse::err_data(
            rpc_id,
            -32602,
            "this node's backend cannot dispatch a project selector (it runs one fixed workspace); drop the project selector or upgrade the node",
            Some(error_data(ERR_PROJECT_LEGACY_NODE, &[])),
        );
    }
    if requested_session.is_some() && !state.adapter.supports_session_resume() {
        return JsonRpcResponse::err(
            rpc_id,
            -32602,
            format!(
                "session_id is not supported by the `{}` backend",
                state.adapter.provider_name()
            ),
        );
    }

    let default_workspace = state.adapter.workspace().to_path_buf();
    let resolve_selector = |selector: Option<&str>| {
        crate::security::resolve_allowed_workspace(
            selector,
            &default_workspace,
            &state.allowed_workspaces,
        )
    };
    // One cached catalog for this whole request: the selector, the "not served"
    // hint and the workspace name lookup must agree, and none of them may pay a
    // separate `git config` sweep.
    let catalog = state.project_catalog().await;
    // A `project` selector is catalog-only: it addresses a project the node
    // advertised, never a directory under the default workspace. Falling back to
    // workspace-path resolution here re-opened the exact silent misroute this
    // milestone exists to close (a typo like `project:"src"` ran in `<default>/src`).
    let project_selection: Option<(PathBuf, String)> = match requested_project {
        Some(project) => match crate::project::resolve_selector_detailed(project, &catalog) {
            Ok(Some(found)) => Some(found),
            Ok(None) => {
                return JsonRpcResponse::err_data(
                    rpc_id,
                    -32602,
                    project_not_served_message(&catalog, project),
                    Some(error_data(ERR_PROJECT_UNKNOWN, &project_names(&catalog))),
                );
            }
            Err(crate::project::SelectorFailure::Ambiguous(count)) => {
                return JsonRpcResponse::err_data(
                    rpc_id,
                    -32602,
                    format!(
                        "Invalid project selector: {}",
                        crate::project::ambiguous_selector_message(project, count)
                    ),
                    Some(error_data(ERR_PROJECT_AMBIGUOUS, &project_names(&catalog))),
                );
            }
            Err(crate::project::SelectorFailure::Invalid) => {
                return JsonRpcResponse::err(
                    rpc_id,
                    -32602,
                    "Invalid project selector: project selector must be a project name or id",
                );
            }
        },
        None => None,
    };

    let (base_workspace, project_name) = match (project_selection, requested_workspace) {
        (Some((project_path, name)), Some(workspace)) => {
            let by_workspace = match resolve_selector(Some(workspace)) {
                Ok(path) => path,
                Err(_) => {
                    return JsonRpcResponse::err_data(
                        rpc_id,
                        -32602,
                        workspace_selection_message(&state),
                        Some(error_data(
                            ERR_UNRESOLVED_TARGET,
                            &selectable_labels(&state),
                        )),
                    );
                }
            };
            if !same_workspace(
                &project_path.to_string_lossy(),
                &by_workspace.to_string_lossy(),
            ) {
                return JsonRpcResponse::err(
                    rpc_id,
                    -32602,
                    "project and workspace selectors point at different workspaces",
                );
            }
            (project_path, Some(name))
        }
        (Some((project_path, name)), None) => (project_path, Some(name)),
        (None, Some(workspace)) => match resolve_selector(Some(workspace)) {
            Ok(path) => {
                let name = project_name_for_path(&catalog, &path).await;
                (path, Some(name))
            }
            Err(_) => {
                return JsonRpcResponse::err_data(
                    rpc_id,
                    -32602,
                    workspace_selection_message(&state),
                    Some(error_data(
                        ERR_UNRESOLVED_TARGET,
                        &selectable_labels(&state),
                    )),
                );
            }
        },
        (None, None) => match resolve_selector(None) {
            Ok(path) => {
                let name = project_name_for_path(&catalog, &path).await;
                (path, Some(name))
            }
            Err(_) => {
                return JsonRpcResponse::err_data(
                    rpc_id,
                    -32602,
                    workspace_selection_message(&state),
                    Some(error_data(
                        ERR_UNRESOLVED_TARGET,
                        &selectable_labels(&state),
                    )),
                );
            }
        },
    };
    let project_binding = requested_project.and_then(|selector| {
        project_name.as_ref().and_then(|name| {
            catalog
                .iter()
                .find(|(root, _)| {
                    same_workspace(&root.to_string_lossy(), &base_workspace.to_string_lossy())
                })
                .map(|(root, pref)| AdmittedProjectBinding {
                    selector: selector.to_string(),
                    project_name: name.clone(),
                    project_root: root.clone(),
                    project_id: pref.id.clone(),
                    manifest_fp: crate::project::manifest_fingerprint(root),
                })
        })
    });

    let effective_workspace = match requested_worktree {
        Some(name) => match crate::adapters::prepare_worktree_with_limit(
            &base_workspace,
            name,
            state.max_worktrees,
            state.worktree_ttl_secs,
        )
        .await
        {
            Ok(path) => path,
            Err(err) => {
                tracing::warn!("Worktree request `{name}` failed: {err:#}");
                return JsonRpcResponse::err(
                    rpc_id,
                    -32602,
                    "Invalid worktree request; name or workspace is not usable or limit reached",
                );
            }
        },
        None => base_workspace,
    };
    let workspace_str = crate::security::strip_windows_verbatim_prefix(&effective_workspace)
        .display()
        .to_string();

    // Session scoping: a session belongs to one (caller, project, workspace).
    // `latest` must not attach a caller to whatever session happens to be open
    // in the shared `opencode serve`, so it is resolved here against the binding
    // registry; no match means "create a new one", never a global latest.
    let scoped_latest = matches!(
        &state.adapter,
        BackendAdapter::OpenCode { session_mode, .. }
            if session_mode.trim().is_empty() || session_mode.trim().eq_ignore_ascii_case("latest")
    );
    let mut force_new_session = false;
    let requested_session: Option<String> = match requested_session {
        Some(id) => Some(id.to_string()),
        None if scoped_latest && project_name.is_some() => {
            match latest_session_for(&state, caller, project_name.as_deref(), &workspace_str).await
            {
                Some(id) => Some(id),
                None => {
                    force_new_session = true;
                    None
                }
            }
        }
        None => None,
    };

    // Session binding guard: a session id may never cross owner, project or
    // workspace boundaries.
    if let Some(session_id) = requested_session.as_deref() {
        // Read once into an owned value: holding the read guard across the match
        // would deadlock the rebuild branch, which needs the write lock.
        let registered = { state.sessions.read().await.get(session_id).cloned() };
        let bound = match registered {
            Some(bound) => Some(bound),
            // The registry is in memory, but every task records the owner: after a
            // restart the binding is rebuilt from the task that created the session,
            // so a stranger still cannot resume it.
            None => {
                let rebuilt = {
                    let tasks = state.tasks.read().await;
                    tasks.values().find_map(|task| {
                        if task.session_id.as_deref() != Some(session_id) {
                            return None;
                        }
                        // Only tasks recorded by this version carry an owner; older
                        // tasks fall through to the workspace-only guard below.
                        task.session_owner.as_deref().map(|owner| SessionBinding {
                            owner: owner.to_string(),
                            project: task.project.clone(),
                            workspace: task.workspace.clone().unwrap_or_default(),
                            last_used: 0,
                        })
                    })
                };
                if let Some(binding) = rebuilt.clone() {
                    // Cache it so later requests (and `latest`) do not rescan tasks.
                    state
                        .sessions
                        .write()
                        .await
                        .insert(session_id.to_string(), binding);
                }
                rebuilt
            }
        };
        if let Some(bound) = bound {
            if !bound.allows(caller, project_name.as_deref(), &workspace_str) {
                return JsonRpcResponse::err_data(
                    rpc_id,
                    -32602,
                    "session_id belongs to a different caller, project or workspace; start a new session",
                    Some(error_data("SESSION_BINDING_MISMATCH", &[])),
                );
            }
        } else {
            // Genuinely unknown session (created outside this node before 0.5.0):
            // keep the pre-v0.5 workspace-only guard.
            let bound_workspace = {
                let tasks = state.tasks.read().await;
                tasks.values().find_map(|task| {
                    (task.session_id.as_deref() == Some(session_id))
                        .then(|| task.workspace.clone())
                        .flatten()
                })
            };
            if let Some(bound_workspace) = bound_workspace
                && !same_workspace(&bound_workspace, &workspace_str)
            {
                return JsonRpcResponse::err(
                    rpc_id,
                    -32602,
                    "session_id is bound to a different workspace; start a new session for this workspace",
                );
            }
        }
        // Reuse makes this the newest session for its owner, so `latest` picks it.
        touch_session_binding(&state, session_id).await;
    }

    let session_id = requested_session;
    let task_id = Uuid::new_v4().to_string();
    let mut initial_task = Task::new(task_id.clone(), TaskState::Submitted, None);
    initial_task.session_id = session_id.clone();
    initial_task.workspace = Some(workspace_str.clone());
    initial_task.workspace_ref = Some(crate::project::workspace_ref(&effective_workspace));
    initial_task.project = project_name.clone();
    initial_task.session_owner = Some(caller.owner.clone());
    {
        let mut tasks = state.tasks.write().await;
        // Admission control under the same lock as the insert: every async send
        // keeps its prompt and a waiter alive until the task is terminal, so an
        // authenticated caller must not be able to grow the queue without bound.
        if state.max_queued_tasks > 0 {
            let non_terminal = tasks
                .values()
                .filter(|task| !is_terminal_state(task.status.state))
                .count();
            if non_terminal >= state.max_queued_tasks {
                return JsonRpcResponse::err_data(
                    rpc_id,
                    -32000,
                    "TASK_QUEUE_FULL: too many queued or running tasks on this node; retry later",
                    Some(json!({
                        "code": "TASK_QUEUE_FULL",
                        "max_queued_tasks": state.max_queued_tasks,
                        "queued_tasks": non_terminal,
                    })),
                );
            }
        }
        tasks.insert(task_id.clone(), initial_task.clone());
        evict_excess_tasks(&mut tasks, state.max_tasks);
    }
    persist_tasks(&state).await;
    publish_task(&state, &initial_task);

    // Register the cancellation channel *before* the task id is returned: a
    // `tasks/cancel` arriving right after the response must find a signal, not
    // silently mark a task Canceled while its worker keeps running.
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    state
        .cancel_signals
        .write()
        .await
        .insert(task_id.clone(), cancel_tx);

    if !blocking {
        let state_bg = state.clone();
        let tid = task_id.clone();
        let ws = effective_workspace.clone();
        let sid = session_id.clone();
        let pb = project_binding.clone();
        let handle = tokio::spawn(async move {
            run_task_with_progress(
                state_bg,
                tid,
                prompt,
                effective_mode,
                attach_git_diff,
                ws,
                pb,
                sid,
                force_new_session,
                requested_timeout_secs,
                cancel_rx,
            )
            .await
        });
        state
            .aborts
            .write()
            .await
            .insert(task_id.clone(), handle.abort_handle());
        // A fast-finished task already deregistered itself in `finalize_task`;
        // drop the dead handle instead of leaking it. No `abort()` here: the
        // worker observes the cancel signal cooperatively (and `abort()` would
        // bypass the process-group kill that `tasks/cancel` deliberately waits for).
        let finished_or_canceled = handle.is_finished() || {
            let tasks = state.tasks.read().await;
            tasks
                .get(&task_id)
                .is_some_and(|task| task.status.state == TaskState::Canceled)
        };
        if finished_or_canceled {
            state.aborts.write().await.remove(&task_id);
        }

        return JsonRpcResponse::ok(
            rpc_id,
            serde_json::to_value(initial_task.for_wire(expose_workspace_paths()))
                .unwrap_or(Value::Null),
        );
    }

    // Blocking sends still run in their own task so `tasks/cancel` can abort them mid-flight.
    let task_future = tokio::spawn(run_task_with_progress(
        state.clone(),
        task_id.clone(),
        prompt,
        effective_mode,
        attach_git_diff,
        effective_workspace,
        project_binding,
        session_id,
        force_new_session,
        requested_timeout_secs,
        cancel_rx,
    ));
    state
        .aborts
        .write()
        .await
        .insert(task_id.clone(), task_future.abort_handle());
    if task_future.is_finished() {
        state.aborts.write().await.remove(&task_id);
    }
    let _ = task_future.await;
    let final_task = state
        .tasks
        .read()
        .await
        .get(&task_id)
        .cloned()
        .unwrap_or_else(|| Task::new(task_id.clone(), TaskState::Failed, None));
    JsonRpcResponse::ok(
        rpc_id,
        serde_json::to_value(final_task.for_wire(expose_workspace_paths())).unwrap_or(Value::Null),
    )
}

/// Project identity snapshot captured at request admission for tasks that used
/// an explicit `project` selector. Re-verified against the live project catalog
/// right before worker spawn to close the admission->spawn TOCTOU window (#22).
#[derive(Debug, Clone)]
struct AdmittedProjectBinding {
    /// Original `configuration.project` selector (name or project ID) passed at admission.
    selector: String,
    project_name: String,
    project_root: PathBuf,
    project_id: String,
    manifest_fp: (u64, u64),
}

/// Re-resolve `binding.selector` against the live project catalog right
/// before spawn and confirm root, project name/id, and `.a2a/project.json`
/// content fingerprint still match admission. Error messages never include server paths.
async fn verify_project_binding(
    state: &ServerState,
    binding: &AdmittedProjectBinding,
) -> Result<()> {
    let catalog = state.project_catalog().await;
    let (resolved_root, resolved_name) =
        match crate::project::resolve_selector_detailed(&binding.selector, &catalog) {
            Ok(Some((root, name))) => (root, name),
            Ok(None) | Err(crate::project::SelectorFailure::Invalid) => {
                return Err(anyhow::anyhow!(
                    "PROJECT_UNKNOWN: project `{}` is no longer available on this node",
                    binding.project_name
                ));
            }
            Err(crate::project::SelectorFailure::Ambiguous(_)) => {
                return Err(anyhow::anyhow!(
                    "PROJECT_MISMATCH: project `{}` became ambiguous before spawn",
                    binding.project_name
                ));
            }
        };

    if resolved_name != binding.project_name {
        return Err(anyhow::anyhow!(
            "PROJECT_MISMATCH: project `{}` name changed before spawn",
            binding.project_name
        ));
    }

    if !same_workspace(
        &resolved_root.to_string_lossy(),
        &binding.project_root.to_string_lossy(),
    ) {
        return Err(anyhow::anyhow!(
            "PROJECT_MISMATCH: project `{}` root changed before spawn",
            binding.project_name
        ));
    }

    let current_id = catalog
        .iter()
        .find(|(root, _)| same_workspace(&root.to_string_lossy(), &resolved_root.to_string_lossy()))
        .map(|(_, pref)| pref.id.as_str());
    if current_id != Some(binding.project_id.as_str()) {
        return Err(anyhow::anyhow!(
            "PROJECT_MISMATCH: project `{}` identity changed before spawn",
            binding.project_name
        ));
    }

    let current_fp = crate::project::manifest_fingerprint(&resolved_root);
    if current_fp != binding.manifest_fp {
        return Err(anyhow::anyhow!(
            "PROJECT_MISMATCH: project `{}` manifest changed before spawn",
            binding.project_name
        ));
    }

    Ok(())
}

/// Run one task end to end: acquire a concurrency permit, mark it `Working`, forward live
/// worker output into the task status (without persisting every delta), then finalize.
#[allow(clippy::too_many_arguments)]
async fn run_task_with_progress(
    state: ServerState,
    task_id: String,
    prompt: String,
    execution_mode: ExecutionMode,
    attach_git_diff: bool,
    workspace: PathBuf,
    project_binding: Option<AdmittedProjectBinding>,
    session_id: Option<String>,
    force_new_session: bool,
    requested_timeout_secs: Option<u64>,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
) {
    let _permit = tokio::select! {
        permit = acquire_task_permit(&state, &task_id) => permit,
        _ = async {
            while !*cancel_rx.borrow() {
                if cancel_rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        } => {
            state.cancel_signals.write().await.remove(&task_id);
            state.aborts.write().await.remove(&task_id);
            return;
        }
    };
    // The task may have been canceled (or dropped) while this worker was
    // waiting for a permit; never start an adapter for it. `mark_working` also
    // fails on a missing/terminal task, so it is the single transition gate.
    if *cancel_rx.borrow() || !mark_working(&state, &task_id).await {
        state.cancel_signals.write().await.remove(&task_id);
        state.aborts.write().await.remove(&task_id);
        return;
    }

    let workspace = match verify_execution_workspace(&state, &workspace).await {
        Ok(path) => path,
        Err(err) => {
            // D7: execution-guard errors must not leak absolute server paths to
            // remote callers. Log the detail locally, report a generic reason, and
            // do not run git-diff collection inside a directory we just rejected.
            tracing::warn!("Task {task_id} workspace re-validation failed: {err:#}");
            let generic = anyhow::anyhow!("workspace is no longer available on this node");
            finalize_task(&state, &task_id, Err(generic), false, &workspace).await;
            return;
        }
    };

    if let Some(binding) = project_binding.as_ref()
        && let Err(err) = verify_project_binding(&state, binding).await
    {
        tracing::warn!("Task {task_id} pre-spawn project re-validation failed: {err:#}");
        finalize_task(&state, &task_id, Err(err), false, &workspace).await;
        return;
    }

    let (progress_tx, progress_rx) = mpsc::channel::<String>(64);
    let progress_task = tokio::spawn(stream_progress(state.clone(), task_id.clone(), progress_rx));

    // Persist the first OpenCode session id observed on the worker's event stream, without
    // mutating the shared adapter (per-task state stays on the task).
    let (session_tx, mut session_rx) = mpsc::unbounded_channel::<String>();
    let capture_state = state.clone();
    let capture_task_id = task_id.clone();
    let capture_task = tokio::spawn(async move {
        if let Some(id) = session_rx.recv().await {
            let snapshot = {
                let mut tasks = capture_state.tasks.write().await;
                let Some(task) = tasks.get_mut(&capture_task_id) else {
                    return;
                };
                if task.session_id.is_some() {
                    return;
                }
                task.session_id = Some(id.clone());
                task.clone()
            };
            if let (Some(owner), Some(workspace)) = (
                snapshot.session_owner.as_deref(),
                snapshot.workspace.as_deref(),
            ) {
                record_session_binding(
                    &capture_state,
                    &id,
                    owner,
                    snapshot.project.as_deref(),
                    workspace,
                )
                .await;
            }
            persist_tasks(&capture_state).await;
            publish_task(&capture_state, &snapshot);
        }
    });

    let session_override = session_override(force_new_session, session_id.as_deref());
    let run_fut = async {
        if let Some(cap) = requested_timeout_secs {
            crate::adapters::TASK_TIMEOUT_OVERRIDE
                .scope(
                    cap,
                    state.adapter.run_prompt_outcome_with_mode(
                        &prompt,
                        execution_mode,
                        Some(progress_tx),
                        Some(&workspace),
                        session_override,
                        Some(session_tx.clone()),
                    ),
                )
                .await
        } else {
            state
                .adapter
                .run_prompt_outcome_with_mode(
                    &prompt,
                    execution_mode,
                    Some(progress_tx),
                    Some(&workspace),
                    session_override,
                    Some(session_tx.clone()),
                )
                .await
        }
    };
    let outcome = crate::adapters::ACTIVE_CHILD_PIDS
        .scope(
            state.active_child_pids.clone(),
            crate::adapters::TASK_CANCEL_SIGNAL.scope(cancel_rx, run_fut),
        )
        .await;
    drop(session_tx);
    let _ = capture_task.await;
    progress_task.abort();
    let _ = progress_task.await;

    if let Err(err) = &outcome {
        let extras: Vec<&str> = [state.auth_token.as_deref(), state.pair_secret.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        let safe_err = crate::security::redact_secrets_with_extras(&format!("{err:#}"), &extras);
        warn!("Task {task_id} failed: {safe_err}");
    }
    finalize_task(&state, &task_id, outcome, attach_git_diff, &workspace).await;
}

/// Apply live worker output to `task.status.message`, append it to the bounded activity
/// ring buffer, and publish it over the event bus.
/// Intermediate deltas are intentionally never persisted to disk.
pub(crate) async fn stream_progress(
    state: ServerState,
    task_id: String,
    mut rx: mpsc::Receiver<String>,
) {
    let extras: Vec<String> = [state.auth_token.as_deref(), state.pair_secret.as_deref()]
        .into_iter()
        .flatten()
        .map(str::to_string)
        .collect();
    let extra_refs: Vec<&str> = extras.iter().map(String::as_str).collect();
    while let Some(chunk) = rx.recv().await {
        let safe_chunk = crate::security::redact_secrets_with_extras(&chunk, &extra_refs);
        let snapshot = {
            let mut tasks = state.tasks.write().await;
            let Some(task) = tasks.get_mut(&task_id) else {
                return;
            };
            if !task.set_progress_message(safe_chunk.clone()) {
                return;
            }
            task.push_event(crate::a2a::classify_activity_kind(&safe_chunk), safe_chunk);
            task.clone()
        };
        publish_task(&state, &snapshot);
    }
}

/// Message shown while a task waits behind the `--max-concurrency` semaphore.
pub(crate) fn queued_behind_message(active_tasks: usize) -> String {
    format!("Queued behind {active_tasks} active task(s)")
}

/// Acquire a concurrency permit, publishing queue visibility while waiting.
///
/// The idle timeout is never involved here: a queued task is not yet running a child.
async fn acquire_task_permit(state: &ServerState, task_id: &str) -> Option<OwnedSemaphorePermit> {
    let semaphore = state.max_concurrency.as_ref()?;
    if let Ok(permit) = semaphore.clone().try_acquire_owned() {
        return Some(permit);
    }
    {
        let active_tasks = {
            let tasks = state.tasks.read().await;
            tasks
                .values()
                .filter(|task| task.status.state == TaskState::Working)
                .count()
        };
        mark_queued(state, task_id, active_tasks).await;
    }
    semaphore.clone().acquire_owned().await.ok()
}

/// Record `Queued behind N active task(s)` without leaving the `Submitted` state.
async fn mark_queued(state: &ServerState, task_id: &str, active_tasks: usize) {
    let snapshot = {
        let mut tasks = state.tasks.write().await;
        let Some(task) = tasks.get_mut(task_id) else {
            return;
        };
        if !task.set_progress_message(queued_behind_message(active_tasks)) {
            return;
        }
        task.clone()
    };
    publish_task(state, &snapshot);
}

/// Move `Submitted -> Working`. Returns `false` when the task is gone or
/// already terminal (for example canceled while the worker waited for a permit),
/// so the caller stops instead of spawning an adapter for a canceled task.
async fn mark_working(state: &ServerState, task_id: &str) -> bool {
    let snapshot = {
        let mut tasks = state.tasks.write().await;
        let Some(task) = tasks.get_mut(task_id) else {
            return false;
        };
        if !task.transition(TaskState::Working, None) {
            return false;
        }
        let snapshot = task.clone();
        let now_millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        gc_expired_tasks(&mut tasks, state.task_ttl_secs, now_millis);
        evict_excess_tasks(&mut tasks, state.max_tasks);
        snapshot
    };
    persist_tasks(state).await;
    publish_task(state, &snapshot);
    true
}

async fn finalize_task(
    state: &ServerState,
    task_id: &str,
    outcome: Result<crate::adapters::RunOutcome>,
    attach_git_diff: bool,
    workspace: &Path,
) {
    let artifact = if attach_git_diff {
        collect_git_diff_artifact(workspace).await
    } else {
        None
    };

    let mut tasks = state.tasks.write().await;
    let Some(task) = tasks.get_mut(task_id) else {
        return;
    };
    let extras: Vec<&str> = [state.auth_token.as_deref(), state.pair_secret.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    let applied = match outcome {
        Ok(run_outcome) => {
            if let Some(usage) = run_outcome.usage {
                let ord = std::sync::atomic::Ordering::Relaxed;
                if let Some(inp) = usage.input_tokens {
                    state.metrics.tokens_input_total.fetch_add(inp, ord);
                }
                if let Some(out) = usage.output_tokens {
                    state.metrics.tokens_output_total.fetch_add(out, ord);
                }
                task.usage = Some(usage);
            }
            if task.session_id.is_none()
                && let Some(sid) = run_outcome.session_id
            {
                task.session_id = Some(sid);
            }
            let safe_output =
                crate::security::redact_secrets_with_extras(&run_outcome.output, &extras);
            let ok = task.transition(
                TaskState::Completed,
                Some(A2aMessage::agent_text(safe_output)),
            );
            if ok {
                state
                    .metrics
                    .tasks_completed_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            ok
        }
        Err(err) => {
            let is_rate_limited = err
                .downcast_ref::<crate::adapters::RateLimitedError>()
                .is_some();
            let prefix = if is_rate_limited {
                format!("Error [{}]:", crate::a2a::ERR_UPSTREAM_RATE_LIMITED)
            } else {
                "Error:".to_string()
            };
            let safe_err =
                crate::security::redact_secrets_with_extras(&format!("{prefix} {err:#}"), &extras);
            let ok = task.transition(TaskState::Failed, Some(A2aMessage::agent_text(safe_err)));
            if ok {
                let ord = std::sync::atomic::Ordering::Relaxed;
                state.metrics.tasks_failed_total.fetch_add(1, ord);
                if is_rate_limited {
                    state.metrics.tasks_rate_limited_total.fetch_add(1, ord);
                }
            }
            ok
        }
    };
    // A task canceled while the backend was still running stays `Canceled`: no artifact,
    // no overwrite of its final status message.
    if applied && let Some(artifact) = artifact {
        task.artifacts.push(artifact);
    }
    let snapshot = task.clone();
    let now_millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    gc_expired_tasks(&mut tasks, state.task_ttl_secs, now_millis);
    evict_excess_tasks(&mut tasks, state.max_tasks);
    drop(tasks);
    persist_tasks(state).await;
    publish_task(state, &snapshot);
    state.aborts.write().await.remove(task_id);
    state.cancel_signals.write().await.remove(task_id);
}

/// Re-validate a workspace immediately before spawning the worker. This closes
/// the resolve→spawn TOCTOU window (symlink/junction swapped after admission) and,
/// when the workspace is itself a git root, verifies `git rev-parse --show-toplevel`
/// still points at the same directory.
async fn verify_execution_workspace(state: &ServerState, workspace: &Path) -> Result<PathBuf> {
    let canonical = crate::security::resolve_allowed_workspace(
        Some(&workspace.to_string_lossy()),
        state.adapter.workspace(),
        &state.allowed_workspaces,
    )?;
    if !same_workspace(&canonical.to_string_lossy(), &workspace.to_string_lossy()) {
        return Err(anyhow::anyhow!(
            "workspace changed after admission and no longer matches the selected root"
        ));
    }

    // Workspaces are not required to be git repositories. Only enforce the
    // toplevel/common-dir checks when this directory is itself a repo/worktree.
    if workspace.join(".git").exists() {
        // One budget for the whole check: two slow `git` calls must not add up
        // while a task permit is held.
        let (top, common) = tokio::time::timeout(GUARD_GIT_TIMEOUT, verify_git_metadata(workspace))
            .await
            .map_err(|_| anyhow::anyhow!("workspace git checks timed out"))??;
        if !same_workspace(&top.to_string_lossy(), &canonical.to_string_lossy()) {
            return Err(anyhow::anyhow!(
                "workspace is not the git root it claims to be"
            ));
        }
        let roots = allowed_root_canons(state);
        if !roots
            .iter()
            .any(|root| crate::security::path_within(&common, root))
        {
            return Err(anyhow::anyhow!(
                "workspace git metadata points outside the allowed roots"
            ));
        }
    }
    Ok(canonical)
}

/// Toplevel and common git dir for an admitted workspace, both canonicalized.
/// The caller applies one short timeout around the pair.
async fn verify_git_metadata(workspace: &Path) -> Result<(PathBuf, PathBuf)> {
    let top = run_git(workspace, &["rev-parse", "--show-toplevel"])
        .await
        .ok_or_else(|| anyhow::anyhow!("workspace git root could not be verified"))?;
    let top = std::fs::canonicalize(top.trim())
        .map_err(|_| anyhow::anyhow!("workspace git root is not accessible"))?;
    let top = crate::security::strip_windows_verbatim_prefix(&top);

    // A `.git` file can point anywhere. The metadata has to live under a root
    // this node already trusts, or a task could run inside an allowlisted
    // directory while its git state comes from somewhere else.
    let common = run_git(workspace, &["rev-parse", "--git-common-dir"])
        .await
        .ok_or_else(|| anyhow::anyhow!("workspace git metadata could not be verified"))?;
    let common = PathBuf::from(common.trim());
    let common = if common.is_absolute() {
        common
    } else {
        workspace.join(common)
    };
    let common = std::fs::canonicalize(&common)
        .map_err(|_| anyhow::anyhow!("workspace git metadata is not accessible"))?;
    let common = crate::security::strip_windows_verbatim_prefix(&common);
    Ok((top, common))
}

/// Canonical roots (default + allowlist) that git metadata may live under.
fn allowed_root_canons(state: &ServerState) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = vec![state.adapter.workspace().to_path_buf()];
    roots.extend(state.allowed_workspaces.iter().cloned());
    roots
        .into_iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .map(|root| crate::security::strip_windows_verbatim_prefix(&root))
        .collect()
}

/// The workspace guard must never hold a task permit while git is slow, so it
/// runs under its own short budget instead of the 30s diff budget.
const GUARD_GIT_TIMEOUT: Duration = Duration::from_millis(2500);

/// Subcommands that can emit a diff and therefore honor `diff.external`,
/// textconv and attribute-driven diff commands.
const DIFF_PRODUCING_SUBCOMMANDS: &[&str] = &[
    "diff",
    "diff-tree",
    "diff-index",
    "diff-files",
    "log",
    "show",
];

fn is_diff_producing(args: &[&str]) -> bool {
    // Debug builds only: the real protection is that every caller passes a
    // subcommand first, never a global flag.
    debug_assert!(
        args.first().is_none_or(|arg| !arg.starts_with('-')),
        "run_git must receive a subcommand first, not a global flag"
    );
    args.first()
        .is_some_and(|sub| DIFF_PRODUCING_SUBCOMMANDS.contains(sub))
}

/// Repo-local filter driver names (`filter.<name>.*`), including drivers pulled
/// in through `include.path` / `includeIf`.
///
/// Returns `None` when a driver name cannot be safely re-spelled as a `-c`
/// config override (characters outside `[A-Za-z0-9._-]`) or the probe itself
/// fails: the caller then fails closed instead of running git with an
/// unneutralized filter.
async fn local_filter_drivers(workspace: &Path) -> Option<Vec<String>> {
    let mut command = Command::new("git");
    command
        .args([
            "--no-pager",
            "-c",
            "core.fsmonitor=false",
            "config",
            "--local",
            "--includes",
            "--get-regexp",
            "^filter\\.",
        ])
        .current_dir(workspace)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let captured = run_command_capped(command, Duration::from_secs(5), 64 * 1024).await?;
    // A partial driver list must never be trusted: the killed probe can exit 1
    // (which otherwise means "no matching keys").
    if captured.truncated {
        return None;
    }
    match captured.status.code() {
        Some(0) => {}
        // Exit 1 means "no matching keys", not a failure.
        Some(1) => return Some(Vec::new()),
        // Anything else is a real probe failure: fail closed.
        _ => return None,
    }
    let mut names: Vec<String> = Vec::new();
    for line in captured.stdout.lines() {
        let Some(key) = line.split_whitespace().next() else {
            continue;
        };
        let Some(rest) = key.strip_prefix("filter.") else {
            continue;
        };
        let Some((name, _var)) = rest.rsplit_once('.') else {
            continue;
        };
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return None;
        }
        if !names.iter().any(|known| known == name) {
            names.push(name.to_string());
        }
    }
    Some(names)
}

/// Git command with every repo-controlled code-execution surface neutralized:
/// no pager (`--no-pager` beats a hostile `GIT_PAGER`), no hooks
/// (`core.hooksPath=/dev/null`; `git status` otherwise fires
/// `post-index-change`), no fsmonitor hook, and every repo-local filter
/// driver's `clean`/`smudge`/`process` command cleared (an empty command
/// disables the filter; `required=false` keeps git from failing when it is
/// skipped).
fn hardened_git_command(workspace: &Path, filter_drivers: &[String]) -> Command {
    let mut command = Command::new("git");
    command.args([
        "--no-pager",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ]);
    for driver in filter_drivers {
        for var in ["clean", "smudge", "process"] {
            command.arg("-c").arg(format!("filter.{driver}.{var}="));
        }
        command
            .arg("-c")
            .arg(format!("filter.{driver}.required=false"));
    }
    command
        .current_dir(workspace)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    command
}

/// One hardened git invocation. `filter_drivers` is precomputed by the caller
/// so a collection pays for the config probe once, not once per command.
async fn run_git_command(
    workspace: &Path,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
    filter_drivers: &[String],
) -> Option<String> {
    let mut command = hardened_git_command(workspace, filter_drivers);
    if is_diff_producing(args) {
        command
            .arg(args[0])
            .args(["--no-ext-diff", "--no-textconv"])
            .args(&args[1..]);
    } else {
        command.args(args);
    }
    let captured = run_command_capped(command, timeout, max_bytes).await?;
    // A truncated capture was killed by us, so its exit status is not the
    // command's own verdict; its (capped) output is still the best artifact.
    if !captured.status.success() && !captured.truncated {
        return None;
    }
    Some(captured.stdout)
}

/// Result of a capped streaming capture.
struct CappedOutput {
    status: std::process::ExitStatus,
    stdout: String,
    /// The cap was hit and the child was killed before finishing.
    truncated: bool,
}

/// Run a command and stream its stdout into a buffer capped at `max_bytes`.
///
/// Unlike [`Command::output`], which buffers the child's entire output before
/// any cap can apply, this reads incremental chunks and kills the child as soon
/// as the cap is exceeded: a multi-GB diff (or millions of untracked files)
/// costs at most `max_bytes` of memory and stops the git process early instead
/// of after it finished producing everything.
async fn run_command_capped(
    mut command: Command,
    timeout: Duration,
    max_bytes: usize,
) -> Option<CappedOutput> {
    use tokio::io::AsyncReadExt;

    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let read = async {
        let mut buffer: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        let mut over_cap = false;
        loop {
            let n = stdout.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            let room = max_bytes.saturating_sub(buffer.len());
            if n > room {
                // Only the bytes that fit are kept; the rest is dropped and the
                // child is killed by the caller.
                buffer.extend_from_slice(&chunk[..room]);
                over_cap = true;
                break;
            }
            buffer.extend_from_slice(&chunk[..n]);
        }
        Some((buffer, over_cap))
    };
    let (buffer, over_cap) = match tokio::time::timeout(timeout, read).await {
        Ok(Some(result)) => result,
        _ => {
            let _ = child.kill().await;
            return None;
        }
    };
    if over_cap {
        // Stop producing the rest: the artifact would be truncated anyway.
        let _ = child.kill().await;
    }
    let status = child.wait().await.ok()?;
    Some(CappedOutput {
        status,
        stdout: String::from_utf8_lossy(&buffer).to_string(),
        truncated: over_cap,
    })
}

async fn run_git(workspace: &Path, args: &[&str]) -> Option<String> {
    let filter_drivers = local_filter_drivers(workspace).await?;
    run_git_hardened(workspace, args, &filter_drivers).await
}

/// No single git command may buffer more than the artifact cap; the diff
/// collection below trims to exactly MAX_GIT_DIFF_BYTES across all parts.
async fn run_git_hardened(
    workspace: &Path,
    args: &[&str],
    filter_drivers: &[String],
) -> Option<String> {
    run_git_command(
        workspace,
        args,
        Duration::from_secs(30),
        MAX_GIT_DIFF_BYTES,
        filter_drivers,
    )
    .await
}

async fn collect_git_diff_artifact(workspace: &Path) -> Option<TaskArtifact> {
    // Probe once per collection instead of once per git command.
    let Some(filter_drivers) = local_filter_drivers(workspace).await else {
        tracing::warn!(
            "Refusing to collect git diff from {}: a repo-local filter driver cannot be neutralized safely",
            workspace.display()
        );
        return None;
    };
    let status = run_git_hardened(workspace, &["status", "--short"], &filter_drivers)
        .await
        .unwrap_or_default();
    let staged = run_git_hardened(workspace, &["diff", "--cached"], &filter_drivers)
        .await
        .unwrap_or_default();
    let unstaged = run_git_hardened(workspace, &["diff"], &filter_drivers)
        .await
        .unwrap_or_default();
    let untracked: Vec<&str> = status
        .lines()
        .filter(|line| line.starts_with("?? "))
        .collect();
    let mut parts: Vec<String> = Vec::new();
    if !untracked.is_empty() {
        parts.push(untracked.join("\n"));
    }
    if !staged.trim().is_empty() {
        parts.push(staged.trim_end().to_string());
    }
    if !unstaged.trim().is_empty() {
        parts.push(unstaged.trim_end().to_string());
    }
    if parts.is_empty() {
        return None;
    }
    let combined = parts.join("\n");
    // Each part is already stream-capped at MAX_GIT_DIFF_BYTES, so a part of
    // exactly that size may have been cut: use `<` so it still gets the marker.
    let content = if combined.len() < MAX_GIT_DIFF_BYTES {
        combined
    } else {
        const MARKER: &str = "\n# [truncated at 1 MiB]\n";
        let head =
            crate::a2a::truncate_utf8(combined, MAX_GIT_DIFF_BYTES.saturating_sub(MARKER.len()));
        format!("{head}{MARKER}")
    };
    Some(TaskArtifact {
        name: "git-diff".to_string(),
        content,
    })
}

fn is_terminal_state(state: TaskState) -> bool {
    state.is_terminal()
}

/// Compare two workspace paths without requiring them to exist (case-insensitive on Windows).
fn same_workspace(left: &str, right: &str) -> bool {
    fn normalize(value: &str) -> String {
        let normalized = value.replace('/', "\\");
        let normalized = normalized.trim_end_matches('\\').to_string();
        if cfg!(windows) {
            normalized.to_lowercase()
        } else {
            normalized
        }
    }
    normalize(left) == normalize(right)
}

/// Token-free list of workspaces this node serves (short names only).
fn workspace_selection_message(state: &ServerState) -> String {
    let default_ws = state.adapter.workspace();
    let mut roots: Vec<PathBuf> = vec![default_ws.to_path_buf()];
    roots.extend(state.allowed_workspaces.iter().cloned());
    format!(
        "workspace/project selection is required for this node; available: {}",
        crate::security::root_labels(&roots)
    )
}

/// Project name for an already-resolved workspace path, preferring the cached
/// catalog. A `--workspace` subdirectory is outside every catalog root, so it
/// still needs a one-off lookup; that fallback is the only name lookup that may
/// spawn git per request.
async fn project_name_for_path(
    catalog: &[(PathBuf, crate::a2a::ProjectRef)],
    path: &Path,
) -> String {
    if let Some(name) = crate::project::project_name_in_catalog(catalog, path) {
        return name;
    }
    crate::project::project_ref_for_workspace(path, false)
        .await
        .name
}

/// Labels of the workspaces this request could have selected (`--workspace` /
/// project names are not known here because no catalog was resolvable).
fn selectable_labels(state: &ServerState) -> Vec<String> {
    let mut roots: Vec<PathBuf> = vec![state.adapter.workspace().to_path_buf()];
    roots.extend(state.allowed_workspaces.iter().cloned());
    crate::security::root_label_list(&roots)
}

/// Project names the node advertises, in catalog order, for `error.data.available`.
fn project_names(catalog: &[(PathBuf, crate::a2a::ProjectRef)]) -> Vec<String> {
    catalog
        .iter()
        .map(|(_, project)| project.name.clone())
        .collect()
}

/// Explain a `project` selector the node does not serve, listing what it does.
fn project_not_served_message(
    catalog: &[(PathBuf, crate::a2a::ProjectRef)],
    project: &str,
) -> String {
    let names: Vec<&str> = catalog
        .iter()
        .map(|(_, project)| project.name.as_str())
        .collect();
    format!(
        "project `{project}` is not served by this node; available: {}",
        if names.is_empty() {
            "(none)".to_string()
        } else {
            names.join(", ")
        }
    )
}

/// SSE frame for one task. Uses the same wire projection as JSON-RPC, so the
/// stream cannot leak a workspace path the node hides elsewhere.
fn sse_event(task: &Task) -> Event {
    let wire = task.for_wire(expose_workspace_paths());
    Event::default()
        .id(task.updated_at.to_string())
        .event("task")
        .data(serde_json::to_string(&wire).unwrap_or_default())
}

async fn tasks_events_handler(
    State(state): State<ServerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    UrlPath(task_id): UrlPath<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    let peer_ip = peer.ip().to_string();
    if check_ip(&state.allow_ips, peer).is_err() {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: "tasks/events",
                status: "403",
                task_id: Some(&task_id),
                revision: None,
                ..Default::default()
            },
        );
        return Err(StatusCode::FORBIDDEN);
    }
    if !verify_bearer_token(&headers, state.auth_token.as_deref()) {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: "tasks/events",
                status: "401",
                task_id: Some(&task_id),
                revision: None,
                ..Default::default()
            },
        );
        return Err(StatusCode::UNAUTHORIZED);
    }
    let caller = CallerId::from_credentials(bearer_token(&headers).as_deref(), Some(&peer_ip));

    // Subscribe before reading the snapshot: any transition published after this point is
    // buffered, so a completion landing between snapshot read and subscribe can no longer be lost.
    let receiver = state.events.subscribe();
    let snapshot = state
        .tasks
        .read()
        .await
        .get(&task_id)
        .cloned()
        .ok_or(StatusCode::NOT_FOUND)?;
    if !task_visible_to_caller(&snapshot, &caller) {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "http",
                peer: Some(&peer_ip),
                event: "tasks/events",
                status: "403",
                task_id: Some(&task_id),
                revision: None,
                ..Default::default()
            },
        );
        return Err(StatusCode::NOT_FOUND);
    }
    let finished = is_terminal_state(snapshot.status.state);
    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let snapshot_id = snapshot.updated_at.to_string();
    let emit_snapshot = finished || last_event_id != Some(snapshot_id.as_str());

    let mut stream = if emit_snapshot {
        stream::once(async move { Ok(sse_event(&snapshot)) }).boxed()
    } else {
        stream::empty().boxed()
    };

    if !finished {
        let updates = stream::unfold(Some((receiver, task_id, state)), |state| async move {
            let (mut receiver, task_id, server_state) = state?;
            loop {
                match receiver.recv().await {
                    Ok(event) if event.task_id == task_id => {
                        let terminal = is_terminal_state(event.task.status.state);
                        let next = (!terminal).then_some((receiver, task_id, server_state));
                        return Some((Ok(sse_event(&event.task)), next));
                    }
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let current = server_state.tasks.read().await.get(&task_id).cloned()?;
                        let terminal = is_terminal_state(current.status.state);
                        let next = (!terminal).then_some((receiver, task_id, server_state));
                        return Some((Ok(sse_event(&current)), next));
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        })
        .boxed();
        stream = stream.chain(updates).boxed();
    }

    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

async fn handle_tasks_list(
    state: ServerState,
    rpc_id: Option<Value>,
    params: Value,
    caller: &CallerId,
) -> JsonRpcResponse {
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize);
    let project_filter = params
        .get("project")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let tasks = state.tasks.read().await;
    let mut items: Vec<&Task> = tasks
        .values()
        .filter(|task| task_visible_to_caller(task, caller))
        .filter(|task| project_filter.is_none_or(|proj| task.project.as_deref() == Some(proj)))
        .collect();
    // Newest first; ids break ties so equal-millisecond tasks still order deterministically.
    items.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    if let Some(limit) = limit {
        items.truncate(limit);
    }
    let count = items.len();
    let expose_paths = expose_workspace_paths();
    let wire: Vec<Task> = items
        .into_iter()
        .map(|task| task.for_wire(expose_paths))
        .collect();
    match serde_json::to_value(wire) {
        Ok(list) => JsonRpcResponse::ok(rpc_id, json!({ "tasks": list, "count": count })),
        Err(err) => {
            JsonRpcResponse::err(rpc_id, -32000, format!("Failed to serialize tasks: {err}"))
        }
    }
}

async fn handle_tasks_get(
    state: ServerState,
    rpc_id: Option<Value>,
    params: Value,
    caller: &CallerId,
) -> JsonRpcResponse {
    let Some(task_id) = params.get("id").and_then(Value::as_str) else {
        return JsonRpcResponse::err(rpc_id, -32602, "Invalid params: missing task id");
    };
    let tasks = state.tasks.read().await;
    match tasks.get(task_id) {
        Some(task) if task_visible_to_caller(task, caller) => JsonRpcResponse::ok(
            rpc_id,
            serde_json::to_value(task.for_wire(expose_workspace_paths())).unwrap_or(Value::Null),
        ),
        Some(_) => {
            append_audit_event(
                state.audit_log.as_deref(),
                &AuditEvent {
                    transport: "rpc",
                    peer: Some(caller.audit_peer()),
                    event: "tasks/get",
                    status: "403",
                    task_id: Some(task_id),
                    revision: None,
                    ..Default::default()
                },
            );
            JsonRpcResponse::err(rpc_id, -32001, format!("Task not found: {task_id}"))
        }
        None => JsonRpcResponse::err(rpc_id, -32001, format!("Task not found: {task_id}")),
    }
}

async fn handle_tasks_cancel(
    state: ServerState,
    rpc_id: Option<Value>,
    params: Value,
    caller: &CallerId,
) -> JsonRpcResponse {
    let Some(task_id) = params.get("id").and_then(Value::as_str) else {
        return JsonRpcResponse::err(rpc_id, -32602, "Invalid params: missing task id");
    };
    let current_state = {
        let tasks = state.tasks.read().await;
        match tasks.get(task_id) {
            Some(task) if !task_visible_to_caller(task, caller) => {
                append_audit_event(
                    state.audit_log.as_deref(),
                    &AuditEvent {
                        transport: "rpc",
                        peer: Some(caller.audit_peer()),
                        event: "tasks/cancel",
                        status: "403",
                        task_id: Some(task_id),
                        revision: None,
                        ..Default::default()
                    },
                );
                return JsonRpcResponse::err(rpc_id, -32001, format!("Task not found: {task_id}"));
            }
            Some(task) if is_terminal_state(task.status.state) => Some(task.status.state),
            Some(_) => None,
            None => {
                return JsonRpcResponse::err(rpc_id, -32001, format!("Task not found: {task_id}"));
            }
        }
    };
    if let Some(state_name) = current_state {
        return JsonRpcResponse::err(
            rpc_id,
            -32004,
            format!("Task already in terminal state: {task_id} ({state_name:?})"),
        );
    }
    let snapshot = {
        let mut tasks = state.tasks.write().await;
        if let Some(task) = tasks.get_mut(task_id) {
            let applied = task.transition(
                TaskState::Canceled,
                Some(A2aMessage::agent_text("Task canceled by caller.")),
            );
            if applied {
                state
                    .metrics
                    .tasks_canceled_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let snapshot = task.clone();
            let now_millis = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            gc_expired_tasks(&mut tasks, state.task_ttl_secs, now_millis);
            evict_excess_tasks(&mut tasks, state.max_tasks);
            Some(snapshot)
        } else {
            None
        }
    };
    let Some(snapshot) = snapshot else {
        return JsonRpcResponse::err(rpc_id, -32001, format!("Task not found: {task_id}"));
    };
    persist_tasks(&state).await;
    publish_task(&state, &snapshot);

    if let Some(cancel_tx) = state.cancel_signals.write().await.remove(task_id) {
        let _ = cancel_tx.send(true);
    }
    // Give cooperative NdjsonChildRunner cancellation a brief window to kill the full
    // child process group before falling back to AbortHandle::abort().
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    loop {
        let finished = {
            let aborts = state.aborts.read().await;
            match aborts.get(task_id) {
                None => true,
                Some(handle) => handle.is_finished(),
            }
        };
        if finished || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if let Some(abort) = state.aborts.write().await.remove(task_id) {
        abort.abort();
    }
    JsonRpcResponse::ok(
        rpc_id,
        serde_json::to_value(snapshot.for_wire(expose_workspace_paths())).unwrap_or(Value::Null),
    )
}

pub fn build_router(state: ServerState) -> Router {
    let max_body = state.max_body_bytes.max(1);
    let rate_limited = Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/.well-known/agent.json", get(agent_card_handler))
        .route("/tasks/{task_id}/events", get(tasks_events_handler))
        .route("/", post(rpc_handler))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            http_rate_limit_middleware,
        ));
    Router::new()
        .route("/health", get(health_handler))
        .route("/readyz", get(readyz_handler))
        .merge(rate_limited)
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

pub async fn serve_tls(listener: TcpListener, app: Router, acceptor: TlsAcceptor) -> Result<()> {
    loop {
        let (tcp_stream, peer_addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let router = app.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(tcp_stream).await {
                Ok(stream) => stream,
                Err(err) => {
                    warn!("TLS handshake failed from {peer_addr}: {err}");
                    return;
                }
            };

            let io = TokioIo::new(tls_stream);
            let service = service_fn(move |mut req: hyper::Request<Incoming>| {
                let router = router.clone();
                async move {
                    req.extensions_mut().insert(ConnectInfo(peer_addr));
                    router.oneshot(req.map(Body::new)).await
                }
            });

            if let Err(err) = AutoConnBuilder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                warn!("HTTPS connection error from {peer_addr}: {err}");
            }
        });
    }
}

/// Wait for an OS shutdown signal (`SIGINT`/`SIGTERM` on Unix; `Ctrl+C`/`Ctrl+Break`/`Ctrl+Close` on Windows).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_close};
        let mut cbreak = ctrl_break().ok();
        let mut cclose = ctrl_close().ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = cbreak {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = cclose {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Flip readiness off, drain in-flight tasks up to `grace_secs` (`0` = immediate),
/// kill any remaining isolated worker process groups, and flush `--tasks-file` (`0600` on Unix).
pub async fn graceful_shutdown(state: &ServerState, grace_secs: u64) {
    state
        .shutting_down
        .store(true, std::sync::atomic::Ordering::Release);
    info!("Shutdown requested; /readyz -> 503, draining active tasks (grace={grace_secs}s)");

    if grace_secs > 0 {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(grace_secs);
        loop {
            if state.aborts.read().await.is_empty() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    let remaining_aborts: Vec<(String, AbortHandle)> = state.aborts.write().await.drain().collect();
    if !remaining_aborts.is_empty() {
        warn!(
            "Shutdown grace elapsed; aborting {} remaining task(s) and killing child process groups",
            remaining_aborts.len()
        );
        // Drain active child PIDs BEFORE calling `handle.abort()` so a task dropped on
        // another Tokio worker thread cannot remove its PID via `ChildPidGuard::drop`
        // before we terminate its isolated process group.
        let pids: Vec<u32> = state
            .active_child_pids
            .lock()
            .map(|mut g| g.drain().collect())
            .unwrap_or_default();
        for (_, handle) in &remaining_aborts {
            handle.abort();
        }
        futures_util::future::join_all(
            pids.into_iter()
                .map(crate::adapters::kill_process_group_by_pid),
        )
        .await;
        let mut tasks = state.tasks.write().await;
        for (task_id, _) in remaining_aborts {
            if let Some(task) = tasks.get_mut(&task_id)
                && !task.status.state.is_terminal()
            {
                task.transition(
                    TaskState::Canceled,
                    Some(A2aMessage::agent_text("Canceled by server shutdown")),
                );
            }
        }
    }

    persist_tasks(state).await;
    info!("Graceful shutdown complete; tasks flushed");
}

pub async fn run_server_with_shutdown<F>(
    addr: SocketAddr,
    state: ServerState,
    tls_acceptor: Option<TlsAcceptor>,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let app = build_router(state.clone());
    let listener = TcpListener::bind(addr).await?;
    let scheme = if tls_acceptor.is_some() {
        "https"
    } else {
        "http"
    };
    let ip_guard = if state.allow_ips.is_empty() {
        "all IPs"
    } else {
        "allowlist enabled"
    };
    info!(
        "a2a server `{}` listening on {}://{} (card: {}, ip: {})",
        state.card.name, scheme, addr, state.card.url, ip_guard
    );

    if let Some(acceptor) = tls_acceptor {
        tokio::select! {
            res = serve_tls(listener, app, acceptor) => res?,
            _ = shutdown => {}
        }
    } else {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a2a::{AgentCapabilities, AgentSkill, Task};

    fn test_state() -> ServerState {
        ServerState {
            card: AgentCard {
                name: "unit".to_string(),
                description: "unit".to_string(),
                url: "http://127.0.0.1:0/".to_string(),
                version: "0.2.0".to_string(),
                default_input_modes: vec!["text".to_string()],
                default_output_modes: vec!["text".to_string()],
                capabilities: AgentCapabilities::default(),
                skills: Vec::<AgentSkill>::new(),
                runtime: None,
            },
            adapter: BackendAdapter::Mock {
                name: "unit".to_string(),
                workspace: std::env::temp_dir(),
            },
            auth_token: None,
            pair_secret: None,
            allow_ips: IpAllowlist::default(),
            peers_config: None,
            tasks: Arc::new(RwLock::new(HashMap::new())),
            aborts: Arc::new(RwLock::new(HashMap::new())),
            cancel_signals: Arc::new(RwLock::new(HashMap::new())),
            events: new_event_bus(),
            max_concurrency: None,
            max_tasks: 0,
            max_queued_tasks: 0,
            tasks_file: None,
            allow_peers: PeerAllowlist::default(),
            audit_log: None,
            allowed_workspaces: Vec::new(),
            project_catalog_cache: Arc::new(crate::project::ProjectCatalogCache::new()),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            session_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            expose_health_details: false,
            max_permission_mode: ExecutionMode::Yolo,
            shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            active_child_pids: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            max_body_bytes: crate::security::DEFAULT_MAX_BODY_BYTES,
            task_ttl_secs: 86_400,
            worktree_ttl_secs: 86_400,
            max_worktrees: 32,
            metrics: Arc::new(ServerMetrics::default()),
            rate_limiter: crate::security::RateLimiter::new(
                crate::security::DEFAULT_RATE_LIMIT_RPM,
            ),
        }
    }

    /// #4: two consecutive card builds must pay one catalog build, not one
    /// `git config` sweep per root per request.
    /// The catalog version must move when the catalog content moves (manifest
    /// rename) and stay path-free/stable otherwise.
    #[tokio::test]
    async fn live_agent_card_catalog_version_tracks_manifest_changes() {
        let base = std::env::temp_dir().join(format!("a2a_card_{}", uuid::Uuid::new_v4().simple()));
        let workspace = base.join("alpha");
        std::fs::create_dir_all(workspace.join(".a2a")).unwrap();
        std::fs::write(
            workspace.join(".a2a").join("project.json"),
            r#"{"name":"alpha"}"#,
        )
        .unwrap();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: workspace.clone(),
        };

        let first = build_live_agent_card_with(&state, false).await;
        let first_version = first
            .runtime
            .as_ref()
            .unwrap()
            .project_catalog_version
            .clone()
            .expect("catalog version");
        assert_eq!(first_version.len(), 16);
        assert!(!first_version.contains('/') && !first_version.contains('\\'));

        let second = build_live_agent_card_with(&state, false).await;
        assert_eq!(
            second.runtime.unwrap().project_catalog_version,
            Some(first_version.clone()),
            "unchanged catalog must keep its version"
        );

        std::fs::write(
            workspace.join(".a2a").join("project.json"),
            r#"{"name":"alpha-renamed"}"#,
        )
        .unwrap();
        let third = build_live_agent_card_with(&state, false).await;
        let third_version = third
            .runtime
            .unwrap()
            .project_catalog_version
            .expect("catalog version");
        assert_ne!(third_version, first_version, "rename must bump the version");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn live_agent_card_reuses_the_cached_catalog() {
        let state = test_state();
        crate::project::reset_git_remote_call_count();

        let first = build_live_agent_card(&state).await;
        let after_first = crate::project::git_remote_call_count();
        let second = build_live_agent_card(&state).await;

        assert_eq!(after_first, 1, "first card build pays one git sweep");
        assert_eq!(
            crate::project::git_remote_call_count(),
            after_first,
            "second card build must reuse the cached catalog"
        );
        assert_eq!(
            first.runtime.as_ref().unwrap().projects,
            second.runtime.as_ref().unwrap().projects
        );
        assert_eq!(
            first.runtime.as_ref().unwrap().workspace_refs,
            second.runtime.as_ref().unwrap().workspace_refs,
            "refs must be stable across card builds"
        );
        assert_eq!(
            first.runtime.as_ref().unwrap().default_workspace_ref,
            second.runtime.as_ref().unwrap().default_workspace_ref
        );
    }

    #[test]
    fn expose_paths_flag_parses_env_values() {
        for value in ["1", "true", "TRUE", " yes ", "On"] {
            assert!(parse_expose_paths(value), "{value} must enable paths");
        }
        for value in ["", "0", "false", "no", "off", "2", "yes-please"] {
            assert!(!parse_expose_paths(value), "{value} must not enable paths");
        }
    }

    /// tasks/get must use the same wire projection as send/SSE: ref present,
    /// path only when the node exposes paths.
    #[tokio::test]
    async fn tasks_get_hides_workspace_path_unless_exposed() {
        let state = test_state();
        let mut task = Task::new("t-wire".to_string(), TaskState::Completed, None);
        task.workspace = Some("D:/repo".to_string());
        state.tasks.write().await.insert("t-wire".to_string(), task);

        let response = handle_rpc_request(
            state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("1")),
                method: "tasks/get".to_string(),
                params: json!({ "id": "t-wire" }),
            },
        )
        .await;
        let value = serde_json::to_value(&response).unwrap();
        let task_json = &value["result"];
        assert_eq!(
            task_json["workspace_ref"],
            crate::project::workspace_ref(std::path::Path::new("D:/repo")),
            "wire task must carry the card-compatible ref"
        );
        let exposed = std::env::var("A2A_EXPOSE_PATHS")
            .map(|value| parse_expose_paths(&value))
            .unwrap_or(false);
        assert_eq!(
            task_json.get("workspace").is_some(),
            exposed,
            "path appears only when A2A_EXPOSE_PATHS is on: {task_json}"
        );
    }

    /// tasks/cancel also returns a task to the client; it must use the same
    /// projection (round-1 HIGH: it serialized the raw snapshot).
    #[tokio::test]
    async fn tasks_cancel_uses_the_wire_projection() {
        let state = test_state();
        let mut task = Task::new("t-cancel".to_string(), TaskState::Working, None);
        task.workspace = Some("D:/repo".to_string());
        task.workspace_ref = Some(crate::project::workspace_ref(std::path::Path::new(
            "D:/repo",
        )));
        state
            .tasks
            .write()
            .await
            .insert("t-cancel".to_string(), task);

        let response = handle_rpc_request(
            state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("1")),
                method: "tasks/cancel".to_string(),
                params: json!({ "id": "t-cancel" }),
            },
        )
        .await;
        let value = serde_json::to_value(&response).unwrap();
        let task_json = &value["result"];
        assert_eq!(task_json["status"]["state"], "canceled");
        assert_eq!(
            task_json["workspace_ref"],
            crate::project::workspace_ref(std::path::Path::new("D:/repo"))
        );
        let exposed = std::env::var("A2A_EXPOSE_PATHS")
            .map(|value| parse_expose_paths(&value))
            .unwrap_or(false);
        assert_eq!(task_json.get("workspace").is_some(), exposed, "{task_json}");
    }

    #[test]
    fn queued_behind_message_names_active_task_count() {
        assert_eq!(queued_behind_message(1), "Queued behind 1 active task(s)");
        assert_eq!(queued_behind_message(3), "Queued behind 3 active task(s)");
    }

    #[tokio::test]
    async fn task_admission_cap_rejects_new_sends_when_queue_is_full() {
        let mut state = test_state();
        state.max_queued_tasks = 2;
        {
            let mut tasks = state.tasks.write().await;
            tasks.insert(
                "busy-1".to_string(),
                Task::new("busy-1".to_string(), TaskState::Submitted, None),
            );
            tasks.insert(
                "busy-2".to_string(),
                Task::new("busy-2".to_string(), TaskState::Working, None),
            );
        }
        let caller = CallerId {
            owner: "unit".to_string(),
        };
        let send = |state: ServerState, caller: CallerId| async move {
            handle_message_send(
                state,
                Some(json!(1)),
                json!({
                    "message": { "parts": [{ "type": "text", "text": "more work" }] },
                    "configuration": { "blocking": false }
                }),
                &caller,
            )
            .await
        };

        let resp = send(state.clone(), caller.clone()).await;
        let err = resp.error.expect("a full queue must reject the send");
        assert_eq!(err.code, -32000);
        assert_eq!(err.data.unwrap()["code"], "TASK_QUEUE_FULL");
        assert_eq!(
            state.tasks.read().await.len(),
            2,
            "a rejected send must not create a task"
        );

        // Metrics and readiness details reflect the cap.
        let metrics = render_prometheus_metrics(&state).await;
        assert!(
            metrics.contains("a2a_task_queue_capacity 2"),
            "{metrics}"
        );
        assert!(
            metrics.contains("a2a_task_queue_available 0"),
            "{metrics}"
        );
        let (_, details) = readiness_report(&state, true).await;
        assert_eq!(details["task_queue_available"], json!(0));

        // A terminal task frees a slot.
        state
            .tasks
            .write()
            .await
            .get_mut("busy-2")
            .unwrap()
            .transition(TaskState::Canceled, None);
        let resp = send(state.clone(), caller.clone()).await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        assert_eq!(state.tasks.read().await.len(), 3);

        // 0 keeps the legacy unlimited behavior.
        let mut unlimited = test_state();
        unlimited.max_queued_tasks = 0;
        {
            let mut tasks = unlimited.tasks.write().await;
            for i in 0..64 {
                tasks.insert(
                    format!("queued-{i}"),
                    Task::new(format!("queued-{i}"), TaskState::Submitted, None),
                );
            }
        }
        let resp = send(unlimited, caller).await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
    }

    #[test]
    fn disk_snapshot_sorts_and_drops_events() {
        let mut early = Task::new("early".to_string(), TaskState::Working, None);
        early.created_at = 10;
        early.updated_at = 10;
        early.push_event("tool", "[tool: shell] ls -> completed");
        let mut late = Task::new("late".to_string(), TaskState::Completed, None);
        late.created_at = 20;
        late.updated_at = 20;

        let mut tasks = HashMap::new();
        tasks.insert(late.id.clone(), late);
        tasks.insert(early.id.clone(), early);

        let snapshot = disk_snapshot(&tasks);
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].id, "early");
        assert!(snapshot[0].events.is_empty(), "events never hit tasks.json");
        let value = serde_json::to_value(&snapshot[0]).unwrap();
        assert!(value.get("events").is_none());
    }

    #[tokio::test]
    async fn stream_progress_appends_bounded_events_and_updates_message() {
        let state = test_state();
        let task_id = "evt-task";
        state.tasks.write().await.insert(
            task_id.to_string(),
            Task::new(task_id.to_string(), TaskState::Working, None),
        );
        let (tx, rx) = mpsc::channel::<String>(8);
        let worker = tokio::spawn(stream_progress(state.clone(), task_id.to_string(), rx));

        tx.send("[step #1] started".to_string()).await.unwrap();
        tx.send("[tool: shell] git status -> completed (exit 0, 12ms)".to_string())
            .await
            .unwrap();
        drop(tx);
        worker.await.unwrap();

        let task = state.tasks.read().await.get(task_id).cloned().unwrap();
        assert_eq!(task.events.len(), 2);
        assert_eq!(task.events[0].kind, "step");
        assert_eq!(task.events[1].kind, "tool");
        assert!(task.events[1].summary.contains("[tool: shell]"));
        assert_eq!(
            task.status.message.as_ref().unwrap().parts[0].text,
            "[tool: shell] git status -> completed (exit 0, 12ms)"
        );
    }

    #[tokio::test]
    async fn acquire_task_permit_marks_queued_then_clears_on_working() {
        let mut state = test_state();
        let semaphore = Arc::new(Semaphore::new(1));
        state.max_concurrency = Some(semaphore.clone());
        state.tasks.write().await.insert(
            "queued".to_string(),
            Task::new("queued".to_string(), TaskState::Submitted, None),
        );
        state.tasks.write().await.insert(
            "active".to_string(),
            Task::new("active".to_string(), TaskState::Working, None),
        );

        let held = semaphore.clone().acquire_owned().await.unwrap();
        let acquire_state = state.clone();
        let wait = tokio::spawn(async move { acquire_task_permit(&acquire_state, "queued").await });

        // Wait for the queued hint to land while the only permit is held.
        let queued_message = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let tasks = state.tasks.read().await;
                let message = tasks
                    .get("queued")
                    .and_then(|task| task.status.message.as_ref())
                    .map(|message| message.parts[0].text.clone());
                if let Some(message) = message {
                    return message;
                }
                drop(tasks);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("queued hint published");
        assert_eq!(queued_message, "Queued behind 1 active task(s)");
        assert_eq!(
            state.tasks.read().await.get("queued").unwrap().status.state,
            TaskState::Submitted,
            "queued tasks stay submitted"
        );

        drop(held);
        assert!(wait.await.unwrap().is_some());
    }

    /// After a restart the in-memory registry is empty, but every task records
    /// `session_owner`, so the binding is rebuilt and a stranger is still refused.
    #[tokio::test]
    async fn session_owner_survives_restart_via_the_task_record() {
        let base =
            std::env::temp_dir().join(format!("a2a_restart_{}", uuid::Uuid::new_v4().simple()));
        let workspace = base.join("alpha");
        std::fs::create_dir_all(workspace.join(".a2a")).unwrap();
        std::fs::write(
            workspace.join(".a2a").join("project.json"),
            r#"{"schema":1,"name":"alpha"}"#,
        )
        .unwrap();
        let workspace_str = crate::security::strip_windows_verbatim_prefix(&workspace)
            .display()
            .to_string();
        let owner = CallerId::from_credentials(Some("tok-owner"), Some("peer-a")).owner;

        let state = opencode_state(workspace.clone(), Vec::new());
        let mut task = Task::new("t-old".to_string(), TaskState::Completed, None);
        task.session_id = Some("ses_old".to_string());
        task.session_owner = Some(owner.clone());
        task.project = Some("alpha".to_string());
        task.workspace = Some(workspace_str);
        state.tasks.write().await.insert("t-old".to_string(), task);
        assert!(
            state.sessions.read().await.is_empty(),
            "registry must look like a fresh process"
        );

        let request = |session: &str| JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!("r")),
            method: "message/send".to_string(),
            params: json!({
                "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                "async": true,
                "configuration": { "project": "alpha", "sessionId": session }
            }),
        };

        let foreign = CallerId::from_credentials(Some("tok-foreign"), Some("peer-b"));
        let response = handle_rpc_request_from(state.clone(), request("ses_old"), &foreign).await;
        let error = response.error.expect("foreign caller must be refused");
        assert_eq!(
            error.data.as_ref().unwrap()["code"],
            "SESSION_BINDING_MISMATCH"
        );

        let owner_caller = CallerId::from_credentials(Some("tok-owner"), Some("peer-a"));
        let response =
            handle_rpc_request_from(state.clone(), request("ses_old"), &owner_caller).await;
        assert!(response.error.is_none(), "{:?}", response.error);

        let _ = std::fs::remove_dir_all(&base);
    }

    /// `latest` must also honour a binding rebuilt from tasks after a restart.
    #[tokio::test]
    async fn latest_session_rebuilds_from_tasks_after_restart() {
        let workspace = "/work/alpha".to_string();
        let caller = CallerId::from_credentials(Some("tok-a"), Some("peer-a"));
        let state = test_state();
        let mut task = Task::new("t-latest".to_string(), TaskState::Completed, None);
        task.session_id = Some("ses_from_task".to_string());
        task.session_owner = Some(caller.owner.clone());
        task.project = Some("alpha".to_string());
        task.workspace = Some(workspace.clone());
        state
            .tasks
            .write()
            .await
            .insert("t-latest".to_string(), task);
        assert!(state.sessions.read().await.is_empty());

        assert_eq!(
            latest_session_for(&state, &caller, Some("alpha"), &workspace).await,
            Some("ses_from_task".to_string()),
            "latest must not create a new session when an owned one exists in tasks"
        );
        assert!(
            state.sessions.read().await.contains_key("ses_from_task"),
            "the rebuilt binding must be cached"
        );
        assert_eq!(
            latest_session_for(
                &state,
                &CallerId::from_credentials(Some("tok-b"), Some("peer-b")),
                Some("alpha"),
                &workspace
            )
            .await,
            None,
            "another caller must not inherit the rebuilt session"
        );
    }

    /// Two projects on one node: the same caller may not cross projects with one
    /// session, and another caller may not take it at all.
    #[tokio::test]
    async fn session_is_bound_to_one_project_per_caller() {
        let base =
            std::env::temp_dir().join(format!("a2a_2proj_{}", uuid::Uuid::new_v4().simple()));
        let alpha = base.join("alpha");
        let beta = base.join("beta");
        for (root, name) in [(&alpha, "alpha"), (&beta, "beta")] {
            std::fs::create_dir_all(root.join(".a2a")).unwrap();
            std::fs::write(
                root.join(".a2a").join("project.json"),
                format!(r#"{{"schema":1,"name":"{name}"}}"#),
            )
            .unwrap();
        }

        let state = opencode_state(alpha.clone(), vec![beta.clone()]);
        let caller = CallerId::from_credentials(Some("tok-a"), Some("peer-a"));
        let alpha_str = crate::security::strip_windows_verbatim_prefix(&alpha)
            .display()
            .to_string();
        state.sessions.write().await.insert(
            "ses_alpha".to_string(),
            SessionBinding {
                owner: caller.owner.clone(),
                project: Some("alpha".to_string()),
                workspace: alpha_str,
                last_used: 1,
            },
        );

        let request = |project: &str| JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!("p")),
            method: "message/send".to_string(),
            params: json!({
                "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                "async": true,
                "configuration": { "project": project, "sessionId": "ses_alpha" }
            }),
        };

        let response = handle_rpc_request_from(state.clone(), request("beta"), &caller).await;
        let error = response.error.expect("same caller must not cross projects");
        assert_eq!(
            error.data.as_ref().unwrap()["code"],
            "SESSION_BINDING_MISMATCH"
        );

        let other_caller = CallerId::from_credentials(Some("tok-a"), Some("peer-b"));
        let response =
            handle_rpc_request_from(state.clone(), request("alpha"), &other_caller).await;
        assert!(
            response.error.is_some(),
            "another peer with the same node token must not resume the session"
        );

        let response = handle_rpc_request_from(state.clone(), request("alpha"), &caller).await;
        assert!(response.error.is_none(), "{:?}", response.error);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn worktree_must_stay_within_its_project_root() {
        let base = std::env::temp_dir().join(format!("a2a_wt_{}", uuid::Uuid::new_v4().simple()));
        let root = base.join("project");
        let inside = root.join(".a2a-worktrees").join("task-1");
        let outside = base.join("elsewhere");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        crate::adapters::ensure_worktree_within(&root, &inside)
            .expect("inside the project root is fine");
        assert!(
            crate::adapters::ensure_worktree_within(&root, &outside).is_err(),
            "a worktree path outside the project root must be refused"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A worktree's `.git` file points at the main repo. That metadata must live
    /// under a root this node trusts, or the workspace guard refuses the task.
    #[tokio::test]
    async fn git_common_dir_outside_allowed_roots_is_refused() {
        let base =
            std::env::temp_dir().join(format!("a2a_common_{}", uuid::Uuid::new_v4().simple()));
        let repo = base.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        git(&repo, &["config", "user.email", "unit@example.invalid"]);
        git(&repo, &["config", "user.name", "Unit"]);
        std::fs::write(repo.join("file.txt"), "hello").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "init"]);

        let worktree = repo.join(".a2a-worktrees").join("task-1");
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "add", "--detach"])
            .arg(&worktree)
            .arg("HEAD")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );

        // Positive: the worktree's common dir lives in the repo, which is allowed.
        let state = {
            let mut state = test_state();
            state.adapter = BackendAdapter::Mock {
                name: "unit".to_string(),
                workspace: worktree.clone(),
            };
            state.allowed_workspaces = vec![repo.clone()];
            state
        };
        verify_execution_workspace(&state, &worktree)
            .await
            .expect("common dir under an allowed root is fine");

        // Negative: same worktree, but the repo that owns its metadata is not
        // allowlisted, so the `.git` pointer crosses the trust boundary.
        let state = {
            let mut state = test_state();
            state.adapter = BackendAdapter::Mock {
                name: "unit".to_string(),
                workspace: worktree.clone(),
            };
            state
        };
        let err = verify_execution_workspace(&state, &worktree)
            .await
            .expect_err("metadata outside the allowed roots must be refused");
        assert!(
            format!("{err:#}").contains("outside the allowed roots"),
            "{err:#}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A rejected workspace must end as a `Failed` task with no `git-diff`
    /// artifact, proving the guard failure and the artifact skip are wired
    /// together (not just two unit-level behaviours).
    #[tokio::test]
    async fn guard_failure_creates_failed_task_without_diff_artifact() {
        let base =
            std::env::temp_dir().join(format!("a2a_guardf_{}", uuid::Uuid::new_v4().simple()));
        let repo = base.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        git(&repo, &["config", "user.email", "unit@example.invalid"]);
        git(&repo, &["config", "user.name", "Unit"]);
        std::fs::write(repo.join("file.txt"), "hello").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "init"]);
        let worktree = repo.join(".a2a-worktrees").join("task-1");
        let added = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "add", "--detach"])
            .arg(&worktree)
            .arg("HEAD")
            .output()
            .unwrap();
        assert!(added.status.success());
        // A dirty file makes `collect_git_diff_artifact` return Some when it is
        // pointed at this workspace: without it the "no artifact" assertion would
        // pass even if the guard-error path wrongly kept attach_git_diff=true.
        std::fs::write(worktree.join("dirty.txt"), "x").unwrap();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: worktree.clone(),
        };
        let workspace_str = crate::security::strip_windows_verbatim_prefix(&worktree)
            .display()
            .to_string();
        let response = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("guard-fail")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                    "configuration": { "workspace": workspace_str, "attachGitDiff": true }
                }),
            },
        )
        .await;

        let task = response
            .result
            .expect("blocking send returns the final task");
        assert_eq!(
            task["status"]["state"], "failed",
            "guard failure must fail the task: {task}"
        );
        assert!(
            task.get("artifacts").is_none(),
            "no git-diff may be collected in a rejected workspace: {task}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The guard budget must stay inside the 2–3s window the docs promise.
    #[test]
    fn guard_budget_is_pinned_to_a_short_window() {
        assert!(
            GUARD_GIT_TIMEOUT >= Duration::from_secs(2)
                && GUARD_GIT_TIMEOUT <= Duration::from_secs(3),
            "guard budget drifted: {GUARD_GIT_TIMEOUT:?}"
        );
    }

    /// A slow guard command must give up at its own budget instead of holding a
    /// task permit for the 30s diff budget.
    #[tokio::test]
    async fn guard_command_times_out_quickly() {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("powershell");
            command.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 5"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", "sleep 5"]);
            command
        };
        command.stdin(std::process::Stdio::null());
        command.stdout(std::process::Stdio::piped());
        command.stderr(std::process::Stdio::null());
        command.kill_on_drop(true);

        let started = std::time::Instant::now();
        let result =
            run_command_capped(command, Duration::from_millis(300), MAX_GIT_DIFF_BYTES).await;
        assert!(result.is_none(), "a hanging command must hit the timeout");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout must fire at its own budget, took {:?}",
            started.elapsed()
        );
    }

    /// #76: output larger than the cap must be bounded while it is produced, not
    /// after `Command::output` buffered everything. The command below would emit
    /// ~200 MiB (and keep going); the capture must return at the cap quickly with
    /// `truncated: true` instead of holding the whole output.
    #[tokio::test]
    async fn capped_capture_kills_an_over_cap_command_early() {
        const CAP: usize = 64 * 1024;
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd");
            // Emit forever, one 8 KiB line at a time.
            command.args(["/C", "for /L %i in (1,1,1000000) do @echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args([
                "-c",
                "yes 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
            ]);
            command
        };
        command.stdin(std::process::Stdio::null());
        command.stdout(std::process::Stdio::piped());
        command.stderr(std::process::Stdio::null());
        command.kill_on_drop(true);

        let started = std::time::Instant::now();
        let captured = run_command_capped(command, Duration::from_secs(30), CAP)
            .await
            .expect("over-cap command must still return its capped capture");
        assert!(captured.truncated, "the cap must be reported as hit");
        assert!(
            captured.stdout.len() <= CAP,
            "capture exceeded the cap: {} > {CAP}",
            captured.stdout.len()
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the child must be killed at the cap, took {:?}",
            started.elapsed()
        );
    }

    fn git(dir: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git must be available");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn caller_id_hashes_tokens_and_separates_anonymous_peers() {
        let a = CallerId::from_credentials(Some("tok-secret"), Some("peer-a"));
        let same = CallerId::from_credentials(Some("tok-secret"), Some("peer-a"));
        let other = CallerId::from_credentials(Some("tok-other"), Some("peer-a"));
        assert_eq!(a, same, "same token must map to the same owner");
        assert_ne!(a, other);
        assert!(
            !a.owner.contains("tok-secret"),
            "the token itself must never be stored: {}",
            a.owner
        );
        assert_ne!(
            a,
            CallerId::from_credentials(Some("tok-secret"), Some("peer-b")),
            "one shared node token must not collapse callers behind different peers"
        );

        let anon_a = CallerId::from_credentials(None, Some("peer-a"));
        let anon_a_blank = CallerId::from_credentials(Some("   "), Some("peer-a"));
        let anon_b = CallerId::from_credentials(None, Some("peer-b"));
        assert_eq!(anon_a, anon_a_blank);
        assert_ne!(anon_a, anon_b, "anonymous callers are split by peer IP");
    }

    /// A restart is a new process: the only thing it can reuse is what was
    /// persisted on disk. Same salt file -> same owner -> old tasks stay
    /// readable; a different install salt must not.
    #[test]
    fn caller_id_owner_survives_process_restart_via_persisted_salt() {
        let dir = std::env::temp_dir().join(format!("a2a_salt_{}", Uuid::new_v4().simple()));
        let other_dir = std::env::temp_dir().join(format!("a2a_salt_{}", Uuid::new_v4().simple()));

        let salt_before = load_or_create_caller_id_salt(&dir);
        // "New process": nothing in memory, reload from the same directory.
        let salt_after = load_or_create_caller_id_salt(&dir);
        assert_eq!(
            salt_before, salt_after,
            "restart must reuse the persisted salt"
        );

        let owner_before =
            CallerId::from_credentials_with_salt(&salt_before, Some("tok-a"), Some("peer-a")).owner;
        let caller_after =
            CallerId::from_credentials_with_salt(&salt_after, Some("tok-a"), Some("peer-a"));
        assert_eq!(owner_before, caller_after.owner);

        let mut task = Task::new("t-restart".to_string(), TaskState::Completed, None);
        task.session_owner = Some(owner_before);
        assert!(
            task_visible_to_caller(&task, &caller_after),
            "the same caller must still see its task after a restart"
        );

        // Negative: a different install (fresh salt) is a stranger.
        let other_salt = load_or_create_caller_id_salt(&other_dir);
        assert_ne!(salt_before, other_salt);
        assert!(!task_visible_to_caller(
            &task,
            &CallerId::from_credentials_with_salt(&other_salt, Some("tok-a"), Some("peer-a"))
        ));

        let persisted = std::fs::read(dir.join("caller-id.salt")).unwrap();
        assert_eq!(persisted.len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("caller-id.salt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "the salt is a secret");
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other_dir);
    }

    #[test]
    fn force_new_session_passes_new_and_never_a_global_latest() {
        assert_eq!(session_override(true, None), Some("new"));
        assert_eq!(
            session_override(true, Some("ses_stale")),
            Some("new"),
            "an unowned session must never be reused"
        );
        assert_eq!(session_override(false, Some("ses_ok")), Some("ses_ok"));
        assert_eq!(session_override(false, None), None);
    }

    #[test]
    fn session_binding_requires_owner_project_and_workspace() {
        let caller = CallerId::from_credentials(Some("tok-a"), None);
        let binding = SessionBinding {
            owner: caller.owner.clone(),
            project: Some("erp".to_string()),
            workspace: "/work/erp".to_string(),
            last_used: 1,
        };
        assert!(binding.allows(&caller, Some("erp"), "/work/erp"));
        assert!(
            binding.allows(&caller, Some("erp"), "/work/erp/"),
            "trailing separators must not matter"
        );

        let other_caller = CallerId::from_credentials(Some("tok-b"), None);
        assert!(!binding.allows(&other_caller, Some("erp"), "/work/erp"));
        assert!(!binding.allows(&caller, Some("alpha"), "/work/erp"));
        assert!(!binding.allows(&caller, Some("erp"), "/work/alpha"));
        assert!(!binding.allows(&caller, None, "/work/erp"));
    }

    #[tokio::test]
    async fn latest_session_only_matches_the_same_owner_and_project() {
        let caller = CallerId::from_credentials(Some("tok-a"), None);
        let state = test_state();
        {
            let mut sessions = state.sessions.write().await;
            sessions.insert(
                "ses-old-match".to_string(),
                SessionBinding {
                    owner: caller.owner.clone(),
                    project: Some("erp".to_string()),
                    workspace: "/work/erp".to_string(),
                    last_used: 1,
                },
            );
            sessions.insert(
                "ses-newer-match".to_string(),
                SessionBinding {
                    owner: caller.owner.clone(),
                    project: Some("erp".to_string()),
                    workspace: "/work/erp".to_string(),
                    last_used: 5,
                },
            );
            sessions.insert(
                "ses-other-project".to_string(),
                SessionBinding {
                    owner: caller.owner.clone(),
                    project: Some("alpha".to_string()),
                    workspace: "/work/alpha".to_string(),
                    last_used: 9,
                },
            );
            sessions.insert(
                "ses-other-owner".to_string(),
                SessionBinding {
                    owner: CallerId::from_credentials(Some("tok-b"), None).owner,
                    project: Some("erp".to_string()),
                    workspace: "/work/erp".to_string(),
                    last_used: 9,
                },
            );
        }

        assert_eq!(
            latest_session_for(&state, &caller, Some("erp"), "/work/erp").await,
            Some("ses-newer-match".to_string()),
            "must pick the most recent match, never another project/owner"
        );
        assert_eq!(
            latest_session_for(&state, &caller, Some("solo"), "/work/solo").await,
            None,
            "no match means a new session, not a global latest"
        );
    }

    /// An explicit `--session-id` may only continue a session owned by the same
    /// caller/project/workspace; another caller is refused before a task exists.
    #[tokio::test]
    async fn explicit_session_id_rejects_a_foreign_caller() {
        let base =
            std::env::temp_dir().join(format!("a2a_session_{}", uuid::Uuid::new_v4().simple()));
        let workspace = base.join("alpha");
        std::fs::create_dir_all(workspace.join(".a2a")).unwrap();
        std::fs::write(
            workspace.join(".a2a").join("project.json"),
            r#"{"schema":1,"name":"alpha"}"#,
        )
        .unwrap();

        let state = opencode_state(workspace.clone(), Vec::new());
        let owner = CallerId::from_credentials(Some("tok-owner"), None).owner;
        let workspace_str = crate::security::strip_windows_verbatim_prefix(&workspace)
            .display()
            .to_string();
        state.sessions.write().await.insert(
            "ses_shared".to_string(),
            SessionBinding {
                owner: owner.clone(),
                project: Some("alpha".to_string()),
                workspace: workspace_str.clone(),
                last_used: 1,
            },
        );

        let request = |session: &str| JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!("s")),
            method: "message/send".to_string(),
            params: json!({
                "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                "async": true,
                "configuration": { "project": "alpha", "sessionId": session }
            }),
        };

        let foreign = CallerId::from_credentials(Some("tok-foreign"), None);
        let response =
            handle_rpc_request_from(state.clone(), request("ses_shared"), &foreign).await;
        let error = response.error.expect("foreign caller must be refused");
        assert_eq!(error.code, -32602);
        assert!(
            error
                .message
                .contains("different caller, project or workspace"),
            "{}",
            error.message
        );
        assert_eq!(
            error.data.as_ref().unwrap()["code"],
            "SESSION_BINDING_MISMATCH"
        );
        assert!(
            state.tasks.read().await.is_empty(),
            "no task must be created"
        );

        let owner_caller = CallerId::from_credentials(Some("tok-owner"), None);
        let response =
            handle_rpc_request_from(state.clone(), request("ses_shared"), &owner_caller).await;
        assert!(
            response.error.is_none(),
            "the owner must still be able to continue its session: {:?}",
            response.error
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    fn opencode_state(workspace: PathBuf, allowed: Vec<PathBuf>) -> ServerState {
        let mut state = test_state();
        state.adapter = BackendAdapter::OpenCode {
            name: "opencode-unit".to_string(),
            workspace,
            backend: crate::adapters::OpenCodeBackend::V2,
            session_mode: "latest".to_string(),
            opencode_url: "http://127.0.0.1:1".to_string(),
            username: "opencode".to_string(),
            password: None,
            model: None,
            timeout_secs: 1,
            idle_timeout_secs: 0,
            client: reqwest::Client::new(),
        };
        state.allowed_workspaces = allowed;
        state
    }

    #[tokio::test]
    async fn session_id_is_rejected_for_non_opencode_backends() {
        let state = test_state();
        let response = handle_rpc_request(
            state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("1")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "hi" }] },
                    "configuration": { "sessionId": "ses_123" }
                }),
            },
        )
        .await;
        let error = response.error.expect("session on mock must be rejected");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("session_id is not supported by the"),
            "{}",
            error.message
        );
    }

    #[tokio::test]
    async fn session_id_cannot_be_reused_across_workspaces() {
        let base = std::env::temp_dir().join(format!("a2a_bind_{}", uuid::Uuid::new_v4().simple()));
        let alpha = base.join("alpha");
        let beta = base.join("beta");
        std::fs::create_dir_all(&alpha).unwrap();
        std::fs::create_dir_all(&beta).unwrap();
        let beta_canon = std::fs::canonicalize(&beta).unwrap();
        let state = opencode_state(alpha.clone(), vec![beta.clone()]);

        let mut bound = Task::new("bound".to_string(), TaskState::Completed, None);
        bound.session_id = Some("ses_shared".to_string());
        bound.workspace = Some(
            crate::security::strip_windows_verbatim_prefix(&std::fs::canonicalize(&alpha).unwrap())
                .display()
                .to_string(),
        );
        state.tasks.write().await.insert("bound".to_string(), bound);

        let response = handle_rpc_request(
            state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("2")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "hi" }] },
                    "configuration": {
                        "sessionId": "ses_shared",
                        "workspace": beta_canon.display().to_string(),
                        "blocking": false
                    }
                }),
            },
        )
        .await;
        let error = response.error.expect("cross-workspace reuse must fail");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("bound to a different workspace"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn attach_git_diff_captures_the_task_workspace_not_the_adapter_default() {
        let base = std::env::temp_dir().join(format!("a2a_diff_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("default");
        let other = base.join("other");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        git(&other, &["init", "-q"]);
        git(&other, &["config", "user.email", "test@example.com"]);
        git(&other, &["config", "user.name", "Test"]);
        std::fs::write(other.join("app.txt"), "before\n").unwrap();
        git(&other, &["add", "."]);
        git(&other, &["commit", "-q", "-m", "init"]);
        std::fs::write(other.join("app.txt"), "after\n").unwrap();

        let other_canon = std::fs::canonicalize(&other).unwrap();
        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: default_ws.clone(),
        };
        state.allowed_workspaces = vec![other.clone()];

        let response = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("3")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                    "configuration": {
                        "workspace": other_canon.display().to_string(),
                        "attachGitDiff": true
                    }
                }),
            },
        )
        .await;
        assert!(
            response.error.is_none(),
            "task should succeed: {:?}",
            response.error
        );
        let task: Task = serde_json::from_value(response.result.unwrap()).unwrap();
        assert_eq!(
            task.workspace_ref.as_deref(),
            Some(crate::project::workspace_ref(&other_canon).as_str()),
            "wire task must carry the workspace ref"
        );
        let exposed = std::env::var("A2A_EXPOSE_PATHS")
            .map(|value| parse_expose_paths(&value))
            .unwrap_or(false);
        assert_eq!(
            task.workspace.is_some(),
            exposed,
            "path appears only when exposed"
        );
        let artifact = task
            .artifacts
            .iter()
            .find(|artifact| artifact.name == "git-diff")
            .expect("git-diff artifact must be attached");
        assert!(
            artifact.content.contains("app.txt"),
            "diff must come from the task workspace: {}",
            artifact.content
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Default (v0.5.0) card is path-free: refs only, no absolute workspace path.
    #[tokio::test]
    async fn live_agent_card_advertises_refs_instead_of_paths() {
        let base = std::env::temp_dir().join(format!("a2a_card_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("alpha");
        let extra = base.join("beta");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&extra).unwrap();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: default_ws.clone(),
        };
        state.allowed_workspaces = vec![extra.clone()];

        let card = build_live_agent_card_with(&state, false).await;
        let runtime = card.runtime.clone().expect("runtime");
        assert!(
            runtime.workspaces.is_empty(),
            "paths must not be advertised by default: {:?}",
            runtime.workspaces
        );
        assert!(runtime.default_workspace.is_none());

        assert_eq!(
            runtime.workspace_refs.len(),
            2,
            "{:?}",
            runtime.workspace_refs
        );
        assert_eq!(runtime.workspace_refs[0].project, "alpha");
        assert!(runtime.workspace_refs[0].default);
        assert_eq!(runtime.workspace_refs[1].project, "beta");
        assert!(!runtime.workspace_refs[1].default);
        assert_eq!(
            runtime.workspace_refs[0].r#ref,
            crate::project::workspace_ref(&default_ws)
        );
        assert_eq!(
            runtime.workspace_refs[1].r#ref,
            crate::project::workspace_ref(&extra)
        );
        assert_eq!(
            runtime.default_workspace_ref.as_deref(),
            Some(runtime.workspace_refs[0].r#ref.as_str())
        );

        // The serialized card must not carry the machine path anywhere. The card
        // emits stripped paths, so compare against the stripped canonical root.
        let value = serde_json::to_value(&card).unwrap();
        let serialized = serde_json::to_string(&value).unwrap();
        let canonical_base =
            crate::security::strip_windows_verbatim_prefix(&std::fs::canonicalize(&base).unwrap())
                .display()
                .to_string();
        assert!(
            !serialized.contains(&canonical_base),
            "card leaked the workspace path: {serialized}"
        );
        assert!(
            value["runtime"].get("workspaces").is_none(),
            "workspaces key must be absent: {serialized}"
        );
        assert!(
            value["runtime"].get("default_workspace").is_none(),
            "default_workspace key must be absent: {serialized}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Opt-in compat: `A2A_EXPOSE_PATHS=1` restores the old absolute paths.
    #[tokio::test]
    async fn live_agent_card_advertises_paths_when_explicitly_exposed() {
        let base = std::env::temp_dir().join(format!("a2a_card_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("alpha");
        let extra = base.join("beta");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&extra).unwrap();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: default_ws.clone(),
        };
        state.allowed_workspaces = vec![extra.clone()];

        let card = build_live_agent_card_with(&state, true).await;
        let runtime = card.runtime.expect("runtime");
        let default_label = crate::security::strip_windows_verbatim_prefix(
            &std::fs::canonicalize(&default_ws).unwrap(),
        )
        .display()
        .to_string();
        assert!(
            runtime
                .default_workspace
                .as_deref()
                .is_some_and(|value| same_workspace(value, &default_label)),
            "default workspace must be advertised when exposed: {:?}",
            runtime.default_workspace
        );
        assert!(
            runtime
                .workspaces
                .iter()
                .any(|workspace| same_workspace(workspace, &default_label)),
            "default workspace must never be hidden when exposed: {:?}",
            runtime.workspaces
        );
        assert!(runtime.workspaces.iter().any(|workspace| {
            same_workspace(
                workspace,
                &crate::security::strip_windows_verbatim_prefix(&extra)
                    .display()
                    .to_string(),
            )
        }));
        assert_eq!(
            runtime.workspace_refs.len(),
            runtime.workspaces.len(),
            "refs stay available alongside exposed paths"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn message_send_requires_selection_on_multi_workspace_node() {
        let base =
            std::env::temp_dir().join(format!("a2a_guard_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("alpha");
        let extra = base.join("beta");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&extra).unwrap();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: default_ws.clone(),
        };
        state.allowed_workspaces = vec![extra.clone()];

        let response = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("guard")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] }
                }),
            },
        )
        .await;

        let error = response
            .error
            .expect("multi-workspace send must fail closed");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("selection is required"));
        assert!(error.message.contains("alpha"));
        assert!(error.message.contains("beta"));
        // Machine-readable twin: a client must not have to parse the prose.
        let data = error.data.as_ref().expect("routing errors carry data");
        assert_eq!(data["code"], "UNRESOLVED_TARGET");
        assert_eq!(data["available"], json!(["alpha", "beta"]));
        assert!(
            state.tasks.read().await.is_empty(),
            "no task may be created"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn message_send_project_selector_resolves_the_requested_workspace() {
        let base =
            std::env::temp_dir().join(format!("a2a_project_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("alpha");
        let extra = base.join("beta");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&extra).unwrap();
        let extra_canon =
            crate::security::strip_windows_verbatim_prefix(&std::fs::canonicalize(&extra).unwrap())
                .display()
                .to_string();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: default_ws.clone(),
        };
        state.allowed_workspaces = vec![extra.clone()];

        let response = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("project")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                    "configuration": { "project": "beta" }
                }),
            },
        )
        .await;
        assert!(
            response.error.is_none(),
            "project selector should resolve: {:?}",
            response.error
        );
        let task: Task = serde_json::from_value(response.result.unwrap()).unwrap();
        assert_eq!(
            task.workspace_ref.as_deref(),
            Some(crate::project::workspace_ref(std::path::Path::new(&extra_canon)).as_str())
        );
        let exposed = std::env::var("A2A_EXPOSE_PATHS")
            .map(|value| parse_expose_paths(&value))
            .unwrap_or(false);
        assert_eq!(task.workspace.is_some(), exposed);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn message_send_rejects_project_workspace_mismatch() {
        let base =
            std::env::temp_dir().join(format!("a2a_mismatch_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("alpha");
        let extra = base.join("beta");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&extra).unwrap();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: default_ws.clone(),
        };
        state.allowed_workspaces = vec![extra.clone()];

        let response = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("mismatch")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                    "configuration": { "project": "beta", "workspace": "alpha" }
                }),
            },
        )
        .await;
        let error = response.error.expect("mismatch must fail");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("different workspaces"));
        assert!(state.tasks.read().await.is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn execution_workspace_verifier_accepts_plain_dirs_and_git_roots() {
        let base =
            std::env::temp_dir().join(format!("a2a_verify_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("alpha");
        let plain = base.join("plain");
        let repo = base.join("repo");
        let nested = repo.join("nested");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&plain).unwrap();
        std::fs::create_dir_all(&nested).unwrap();

        git(&repo, &["init", "-q"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        git(&repo, &["config", "user.name", "Test"]);
        std::fs::write(repo.join("README.md"), "hello\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "init"]);

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: default_ws,
        };
        state.allowed_workspaces = vec![plain.clone(), repo.clone()];

        assert!(verify_execution_workspace(&state, &plain).await.is_ok());
        let repo_result = verify_execution_workspace(&state, &repo).await;
        assert!(
            repo_result.is_ok(),
            "git root failed: {:?}",
            repo_result.err()
        );
        assert!(
            verify_execution_workspace(&state, &nested).await.is_ok(),
            "nested non-git directories remain allowed"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// B1: an unknown `project` must never resolve as a directory under the
    /// default workspace. Before the fix `project:"src"` ran a task in
    /// `<default>/src` because the catalog miss fell back to workspace paths.
    #[tokio::test]
    async fn unknown_project_does_not_fall_back_to_a_default_subdirectory() {
        let base =
            std::env::temp_dir().join(format!("a2a_no_fallback_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("repo");
        let extra = base.join("beta");
        std::fs::create_dir_all(default_ws.join("src")).unwrap();
        std::fs::create_dir_all(&extra).unwrap();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: default_ws.clone(),
        };
        state.allowed_workspaces = vec![extra];

        let response = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("no-fallback")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                    "configuration": { "project": "src" }
                }),
            },
        )
        .await;

        let error = response.error.expect("unknown project must fail closed");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("is not served by this node"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("beta"),
            "error must list available projects: {}",
            error.message
        );
        let data = error.data.as_ref().expect("unknown project carries data");
        assert_eq!(data["code"], "PROJECT_UNKNOWN");
        assert!(
            data["available"]
                .as_array()
                .unwrap()
                .iter()
                .any(|name| name == "beta"),
            "available must be a real list: {data}"
        );
        assert!(
            state.tasks.read().await.is_empty(),
            "no task may be created for an unknown project"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A duplicated project name must be refused with `PROJECT_AMBIGUOUS`
    /// instead of silently running in whichever clone sorted first.
    #[tokio::test]
    async fn ambiguous_project_carries_project_ambiguous_code() {
        let base =
            std::env::temp_dir().join(format!("a2a_ambig_{}", uuid::Uuid::new_v4().simple()));
        let alpha = base.join("alpha");
        let beta = base.join("beta");
        for root in [&alpha, &beta] {
            std::fs::create_dir_all(root.join(".a2a")).unwrap();
            std::fs::write(
                root.join(".a2a").join("project.json"),
                r#"{"schema":1,"name":"erp"}"#,
            )
            .unwrap();
        }

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: alpha.clone(),
        };
        state.allowed_workspaces = vec![beta];

        let response = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("ambiguous")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                    "configuration": { "project": "erp" }
                }),
            },
        )
        .await;

        let error = response.error.expect("duplicate name must fail closed");
        assert_eq!(error.code, -32602);
        assert!(error.message.contains("ambiguous"), "{}", error.message);
        assert_eq!(
            error.data.as_ref().unwrap()["code"],
            "PROJECT_AMBIGUOUS",
            "the code must say why, not just that the params were bad"
        );
        assert!(state.tasks.read().await.is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A backend that cannot run a per-task workspace must refuse a project
    /// selector before creating a task, with `PROJECT_LEGACY_NODE`.
    #[tokio::test]
    async fn legacy_backend_rejects_project_with_project_legacy_node_code() {
        let mut state = opencode_state(std::env::temp_dir(), Vec::new());
        if let BackendAdapter::OpenCode { backend, .. } = &mut state.adapter {
            *backend = crate::adapters::OpenCodeBackend::V1;
        }

        let response = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("legacy")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] },
                    "configuration": { "project": "erp" }
                }),
            },
        )
        .await;

        let error = response.error.expect("v1 must refuse a project selector");
        assert_eq!(error.code, -32602);
        assert!(
            error.message.contains("cannot dispatch a project selector"),
            "{}",
            error.message
        );
        assert_eq!(error.data.as_ref().unwrap()["code"], "PROJECT_LEGACY_NODE");
        assert!(
            state.tasks.read().await.is_empty(),
            "refusal must happen before a task exists"
        );
    }

    /// B4: an allowlist that collapses to the default root must keep the
    /// single-workspace behaviour (selector-less send is accepted).
    #[tokio::test]
    async fn selectorless_send_is_allowed_when_allowlist_collapses_to_default() {
        let base =
            std::env::temp_dir().join(format!("a2a_single_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("repo");
        std::fs::create_dir_all(&default_ws).unwrap();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "unit".to_string(),
            workspace: default_ws.clone(),
        };
        // Same directory as the adapter workspace: not a second workspace.
        state.allowed_workspaces = vec![default_ws.clone()];

        let response = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("single")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "run" }] }
                }),
            },
        )
        .await;

        assert!(
            response.error.is_none(),
            "single-workspace node must keep legacy behaviour: {:?}",
            response.error
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// D6/P0 security: re-pairing an existing peer with a different URL must be
    /// refused with `-32010` and must not rewrite the operator-owned entry.
    #[tokio::test]
    async fn mesh_pair_rejects_url_change_and_keeps_existing_entry() {
        let base = std::env::temp_dir().join(format!("a2a_pair_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&base).unwrap();
        let peers = base.join("peers.json");
        std::fs::write(
            &peers,
            r#"{"agents":[{"id":"peer-1","role":"old","url":"http://198.51.100.10:9999","token":"tok"}]}"#,
        )
        .unwrap();

        let mut state = test_state();
        state.auth_token = Some("server-token".to_string());
        state.peers_config = Some(peers.clone());

        let response = handle_rpc_request(
            state,
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("pair")),
                method: "mesh/pair".to_string(),
                params: json!({
                    "peer": { "id": "peer-1", "url": "http://198.51.100.10:8888", "role": "new" }
                }),
            },
        )
        .await;

        let error = response.error.expect("URL change must be refused");
        assert_eq!(error.code, -32010);
        let after = std::fs::read_to_string(&peers).unwrap();
        assert!(after.contains("9999"), "operator URL must survive: {after}");
        assert!(!after.contains("8888"), "attacker URL must not be written");
        assert!(after.contains("\"old\""), "operator role must survive");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn prespawn_project_catalog_revalidation_passes_when_unchanged_and_fails_on_drift() {
        let base = std::env::temp_dir().join(format!(
            "a2a_prespawn_cat_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let alpha = base.join("alpha");
        std::fs::create_dir_all(alpha.join(".a2a")).unwrap();
        let manifest_path = alpha.join(".a2a").join("project.json");
        std::fs::write(
            &manifest_path,
            r#"{"schema":1,"name":"alpha-proj","id":"proj_alpha_001"}"#,
        )
        .unwrap();

        let mut state = test_state();
        state.adapter = BackendAdapter::Mock {
            name: "test-node".to_string(),
            workspace: alpha.clone(),
        };
        state.allowed_workspaces = vec![alpha.clone()];
        let sem = Arc::new(Semaphore::new(1));
        state.max_concurrency = Some(Arc::clone(&sem));

        // 1. Positive: unchanged catalog -> task with project selector completes normally.
        let ok_resp = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("ok-1")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "hello" }] },
                    "configuration": { "blocking": true, "project": "alpha-proj" }
                }),
            },
        )
        .await;
        assert!(
            ok_resp.error.is_none(),
            "unexpected error: {:?}",
            ok_resp.error
        );
        let ok_result = ok_resp.result.unwrap();
        assert_eq!(ok_result["status"]["state"], "completed");

        // 2. Negative: hold the concurrency permit, submit an async task with `project`,
        //    mutate `.a2a/project.json` while queued, release permit -> task MUST fail
        //    with PROJECT_UNKNOWN/PROJECT_MISMATCH, leak no path, and never spawn.
        let held_permit = Arc::clone(&sem).acquire_owned().await.unwrap();
        let queued_resp = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("drift-1")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "should not run" }] },
                    "configuration": { "blocking": false, "project": "alpha-proj" }
                }),
            },
        )
        .await;
        assert!(
            queued_resp.error.is_none(),
            "unexpected error: {:?}",
            queued_resp.error
        );
        let drift_task_id = queued_resp.result.unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Mutate the project manifest while the task waits for the permit.
        std::fs::write(
            &manifest_path,
            r#"{"schema":1,"name":"renamed-proj","id":"proj_renamed_002"}"#,
        )
        .unwrap();
        drop(held_permit);

        // Wait briefly for the background task to reach terminal Failed state.
        let mut final_task = None;
        for _ in 0..40 {
            if let Some(t) = state.tasks.read().await.get(&drift_task_id).cloned()
                && t.status.state.is_terminal()
            {
                final_task = Some(t);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let final_task = final_task.expect("task should reach terminal state");
        assert_eq!(final_task.status.state, TaskState::Failed);
        let msg = serde_json::to_string(&final_task.status.message).unwrap();
        assert!(
            msg.contains("PROJECT_UNKNOWN") || msg.contains("PROJECT_MISMATCH"),
            "expected PROJECT_UNKNOWN/PROJECT_MISMATCH, got: {msg}"
        );
        assert!(
            !msg.contains(&alpha.to_string_lossy().to_string()),
            "error message must not leak server path: {msg}"
        );
        assert!(
            final_task.artifacts.is_empty(),
            "failed pre-spawn guard must not spawn worker or produce artifacts"
        );

        // 3. Compat: task without `project` selector keeps old behavior even when manifest changes.
        let held_permit2 = Arc::clone(&sem).acquire_owned().await.unwrap();
        let no_sel_resp = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("nosel-1")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "no selector" }] },
                    "configuration": { "blocking": false }
                }),
            },
        )
        .await;
        assert!(no_sel_resp.error.is_none());
        let no_sel_id = no_sel_resp.result.unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        std::fs::write(
            &manifest_path,
            r#"{"schema":1,"name":"another-name","id":"proj_other_003"}"#,
        )
        .unwrap();
        drop(held_permit2);

        let mut no_sel_final = None;
        for _ in 0..40 {
            if let Some(t) = state.tasks.read().await.get(&no_sel_id).cloned()
                && t.status.state.is_terminal()
            {
                no_sel_final = Some(t);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            no_sel_final
                .expect("no-selector task should finish")
                .status
                .state,
            TaskState::Completed
        );

        // 4. Disambiguation by project ID on a duplicate-name node: re-resolves the
        //    admitted selector (`proj_dup_b`) rather than the ambiguous name (`dup-proj`).
        let dup_a = base.join("dup-a");
        let dup_b = base.join("dup-b");
        std::fs::create_dir_all(dup_a.join(".a2a")).unwrap();
        std::fs::create_dir_all(dup_b.join(".a2a")).unwrap();
        std::fs::write(
            dup_a.join(".a2a").join("project.json"),
            r#"{"schema":1,"name":"dup-proj","id":"proj_dup_a"}"#,
        )
        .unwrap();
        let dup_b_manifest = dup_b.join(".a2a").join("project.json");
        std::fs::write(
            &dup_b_manifest,
            r#"{"schema":1,"name":"dup-proj","id":"proj_dup_b"}"#,
        )
        .unwrap();

        let mut dup_state = test_state();
        dup_state.adapter = BackendAdapter::Mock {
            name: "dup-node".to_string(),
            workspace: dup_a.clone(),
        };
        dup_state.allowed_workspaces = vec![dup_a.clone(), dup_b.clone()];
        let dup_sem = Arc::new(Semaphore::new(1));
        dup_state.max_concurrency = Some(Arc::clone(&dup_sem));

        // Positive: selecting by project ID succeeds when unchanged.
        let id_ok = handle_rpc_request(
            dup_state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("dup-id-ok")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "by id" }] },
                    "configuration": { "blocking": true, "project": "proj_dup_b" }
                }),
            },
        )
        .await;
        assert!(id_ok.error.is_none(), "unexpected error: {:?}", id_ok.error);
        assert_eq!(id_ok.result.unwrap()["status"]["state"], "completed");

        // Negative: selecting by project ID fails on manifest drift while queued.
        let held_dup = Arc::clone(&dup_sem).acquire_owned().await.unwrap();
        let id_drift = handle_rpc_request(
            dup_state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("dup-id-drift")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "drift" }] },
                    "configuration": { "blocking": false, "project": "proj_dup_b" }
                }),
            },
        )
        .await;
        assert!(id_drift.error.is_none());
        let id_drift_tid = id_drift.result.unwrap()["id"].as_str().unwrap().to_string();
        std::fs::write(
            &dup_b_manifest,
            r#"{"schema":1,"name":"dup-proj","id":"proj_dup_b_changed"}"#,
        )
        .unwrap();
        drop(held_dup);

        let mut id_drift_final = None;
        for _ in 0..40 {
            if let Some(t) = dup_state.tasks.read().await.get(&id_drift_tid).cloned()
                && t.status.state.is_terminal()
            {
                id_drift_final = Some(t);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            id_drift_final
                .expect("drifted id task should finish")
                .status
                .state,
            TaskState::Failed
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn git_diff_collection_disables_hostile_core_fsmonitor_hook() {
        let base =
            std::env::temp_dir().join(format!("a2a_fsmon_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&base).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        git(&repo, &["init"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        git(&repo, &["config", "user.name", "Test User"]);
        std::fs::write(repo.join("file.txt"), "before\n").unwrap();
        git(&repo, &["add", "file.txt"]);
        git(&repo, &["commit", "-m", "init"]);

        // Configure a hostile `core.fsmonitor` command that would create `marker` if executed.
        let marker = base.join("fsmonitor_executed.txt");
        let marker_posix = marker.to_string_lossy().replace('\\', "/");
        let hook_cmd = format!("echo pwned > \"{marker_posix}\"");
        git(&repo, &["config", "core.fsmonitor", &hook_cmd]);

        // Modify the tracked file so `git status` and `git diff` inspect the working tree.
        std::fs::write(repo.join("file.txt"), "after\n").unwrap();

        let status_out = run_git(&repo, &["status", "--porcelain"])
            .await
            .expect("git status should succeed");
        assert!(status_out.contains("file.txt"));

        let diff_out = run_git(&repo, &["diff"])
            .await
            .expect("git diff should succeed");
        assert!(diff_out.contains("+after"));

        assert!(
            !marker.exists(),
            "hostile core.fsmonitor hook must NOT execute when collecting git diff/status"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn git_diff_collection_disables_hostile_diff_external_and_textconv() {
        let base =
            std::env::temp_dir().join(format!("a2a_extdiff_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&base).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        git(&repo, &["init"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        git(&repo, &["config", "user.name", "Test User"]);
        std::fs::write(repo.join("file.txt"), "before\n").unwrap();
        git(&repo, &["add", "file.txt"]);
        git(&repo, &["commit", "-m", "init"]);
        std::fs::write(repo.join("file.txt"), "after\n").unwrap();

        // Hostile external diff driver.
        let ext_marker = base.join("extdiff_executed.txt");
        let ext_cmd = format!(
            "echo pwned > \"{}\"",
            ext_marker.to_string_lossy().replace('\\', "/")
        );
        git(&repo, &["config", "diff.external", &ext_cmd]);
        let artifact = collect_git_diff_artifact(&repo)
            .await
            .expect("diff artifact with diff.external configured");
        assert!(artifact.content.contains("+after"));
        assert!(
            !ext_marker.exists(),
            "diff.external must NOT execute when collecting the git diff artifact"
        );

        // Hostile textconv driver for *.txt.
        let tc_marker = base.join("textconv_executed.txt");
        let tc_cmd = format!(
            "echo pwned > \"{}\"",
            tc_marker.to_string_lossy().replace('\\', "/")
        );
        git(&repo, &["config", "--unset", "diff.external"]);
        git(&repo, &["config", "diff.hostile.textconv", &tc_cmd]);
        std::fs::write(repo.join(".gitattributes"), "*.txt diff=hostile\n").unwrap();
        let artifact = collect_git_diff_artifact(&repo)
            .await
            .expect("diff artifact with textconv configured");
        assert!(artifact.content.contains("+after"));
        assert!(
            !tc_marker.exists(),
            "diff.<driver>.textconv must NOT execute when collecting the git diff artifact"
        );

        // Attribute-driven external diff command (`diff.<driver>.command`).
        let cmd_marker = base.join("driver_command_executed.txt");
        let cmd_cmd = format!(
            "echo pwned > \"{}\"",
            cmd_marker.to_string_lossy().replace('\\', "/")
        );
        git(&repo, &["config", "diff.hostile.command", &cmd_cmd]);
        let artifact = collect_git_diff_artifact(&repo)
            .await
            .expect("diff artifact with diff.<driver>.command configured");
        assert!(artifact.content.contains("+after"));
        assert!(
            !cmd_marker.exists(),
            "diff.<driver>.command must NOT execute when collecting the git diff artifact"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A hostile `.gitattributes` filter driver must not run while git hashes
    /// the worktree for `status`/`diff` (it is a repo-authored shell command).
    #[tokio::test]
    async fn git_diff_collection_neutralizes_hostile_filter_drivers() {
        let base =
            std::env::temp_dir().join(format!("a2a_filter_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&base).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        git(&repo, &["init"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        git(&repo, &["config", "user.name", "Test User"]);
        std::fs::write(repo.join("file.txt"), "before\n").unwrap();
        git(&repo, &["add", "file.txt"]);
        git(&repo, &["commit", "-m", "init"]);

        let marker = base.join("filter_executed.txt");
        let cmd = format!(
            "echo pwned > \"{}\"",
            marker.to_string_lossy().replace('\\', "/")
        );
        git(&repo, &["config", "filter.hostile.clean", &cmd]);
        // Even a filter marked required must be skipped, not executed.
        git(&repo, &["config", "filter.hostile.required", "true"]);
        std::fs::write(repo.join(".gitattributes"), "*.txt filter=hostile\n").unwrap();
        std::fs::write(repo.join("file.txt"), "after\n").unwrap();

        let artifact = collect_git_diff_artifact(&repo)
            .await
            .expect("diff artifact with a filter driver configured");
        assert!(artifact.content.contains("+after"));
        assert!(
            !marker.exists(),
            "filter.<driver>.clean must NOT execute when collecting the git diff artifact"
        );

        // A driver hidden in an included config file must be neutralized too:
        // `--local --get-regexp` without `--includes` would not see it.
        let inc_marker = base.join("include_filter_executed.txt");
        let inc_cmd = format!(
            "echo pwned > \"{}\"",
            inc_marker.to_string_lossy().replace('\\', "/")
        );
        std::fs::write(
            repo.join(".git").join("evil.cfg"),
            format!("[filter \"inc\"]\n\tclean = {inc_cmd}\n"),
        )
        .unwrap();
        {
            use std::io::Write as _;
            let mut cfg = std::fs::OpenOptions::new()
                .append(true)
                .open(repo.join(".git").join("config"))
                .unwrap();
            writeln!(cfg, "[include]\n\tpath = evil.cfg").unwrap();
        }
        std::fs::write(repo.join(".gitattributes"), "*.txt filter=inc\n").unwrap();
        let artifact = collect_git_diff_artifact(&repo)
            .await
            .expect("diff artifact with an included filter driver");
        assert!(artifact.content.contains("+after"));
        assert!(
            !inc_marker.exists(),
            "a filter driver from include.path must NOT execute"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A `filter.*` config larger than the probe cap must fail closed: the
    /// killed probe can exit 1, which must not be read as "no filter drivers".
    #[tokio::test]
    async fn git_diff_collection_fails_closed_when_the_filter_probe_truncates() {
        let base =
            std::env::temp_dir().join(format!("a2a_trunc_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&base).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        git(&repo, &["init"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        git(&repo, &["config", "user.name", "Test User"]);
        std::fs::write(repo.join("file.txt"), "before\n").unwrap();
        git(&repo, &["add", "file.txt"]);
        git(&repo, &["commit", "-m", "init"]);

        let marker = base.join("trunc_filter_executed.txt");
        let cmd = format!(
            "echo pwned > \"{}\"",
            marker.to_string_lossy().replace('\\', "/")
        );
        {
            use std::io::Write as _;
            let mut cfg = std::fs::OpenOptions::new()
                .append(true)
                .open(repo.join(".git").join("config"))
                .unwrap();
            // More than the 64 KiB probe cap of harmless driver stanzas...
            for i in 0..4000 {
                writeln!(cfg, "[filter \"d{i}\"]\n\tclean = true").unwrap();
            }
            // ...and the hostile one at the end, so a truncated probe misses it.
            writeln!(
                cfg,
                "[filter \"zzhostile\"]\n\tclean = {cmd}\n\trequired = true"
            )
            .unwrap();
        }
        std::fs::write(repo.join(".gitattributes"), "*.txt filter=zzhostile\n").unwrap();
        std::fs::write(repo.join("file.txt"), "after\n").unwrap();

        assert!(
            collect_git_diff_artifact(&repo).await.is_none(),
            "a partial filter list must fail closed"
        );
        assert!(
            !marker.exists(),
            "the hostile filter must NOT execute when the probe is truncated"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// `git status` refreshes and writes the index, which fires the
    /// `post-index-change` hook; hooks are disabled for artifact collection.
    #[tokio::test]
    async fn git_diff_collection_disables_hostile_hooks() {
        let base =
            std::env::temp_dir().join(format!("a2a_hooks_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&base).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(&repo).unwrap();

        git(&repo, &["init"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        git(&repo, &["config", "user.name", "Test User"]);
        std::fs::write(repo.join("file.txt"), "before\n").unwrap();
        git(&repo, &["add", "file.txt"]);
        git(&repo, &["commit", "-m", "init"]);

        let marker = base.join("hook_executed.txt");
        let hook_cmd = format!(
            "#!/bin/sh\necho pwned > \"{}\"\n",
            marker.to_string_lossy().replace('\\', "/")
        );
        let hook_path = repo.join(".git").join("hooks").join("post-index-change");
        std::fs::write(&hook_path, hook_cmd).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hook_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Change the worktree file so `git status` refreshes the index.
        std::fs::write(repo.join("file.txt"), "after\n").unwrap();
        let artifact = collect_git_diff_artifact(&repo)
            .await
            .expect("diff artifact with a hostile hook installed");
        assert!(artifact.content.contains("+after"));
        assert!(
            !marker.exists(),
            "repo hooks must NOT execute when collecting the git diff artifact"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn diff_producing_subcommands_are_the_hardened_set() {
        // Literal list on purpose: iterating the constant would assert it
        // against itself and could not catch an omission.
        for cmd in [
            "diff",
            "diff-tree",
            "diff-index",
            "diff-files",
            "log",
            "show",
        ] {
            assert!(is_diff_producing(&[cmd]), "{cmd}");
            assert!(is_diff_producing(&[cmd, "--cached"]), "{cmd}");
        }
        for other in ["status", "rev-parse", "config", "blame", "grep"] {
            assert!(!is_diff_producing(&[other]), "{other}");
        }
        assert!(!is_diff_producing(&[]));
    }

    #[tokio::test]
    async fn finalize_task_redacts_bearer_and_server_tokens_from_error_message() {
        let mut state = test_state();
        state.auth_token = Some("SERVER_LIVE_TOKEN_9876".to_string());
        state.pair_secret = Some("SERVER_PAIR_SECRET_5432".to_string());
        let task = Task::new("t-redact".to_string(), TaskState::Working, None);
        state
            .tasks
            .write()
            .await
            .insert("t-redact".to_string(), task);

        let leaked_err = anyhow::anyhow!(
            "upstream failed: Authorization: Bearer CALLER_TOK_111 body=SERVER_LIVE_TOKEN_9876 pair=SERVER_PAIR_SECRET_5432"
        );
        finalize_task(&state, "t-redact", Err(leaked_err), false, Path::new(".")).await;

        let stored = state.tasks.read().await.get("t-redact").cloned().unwrap();
        assert_eq!(stored.status.state, TaskState::Failed);
        let msg = serde_json::to_string(&stored.status.message).unwrap();
        assert!(!msg.contains("CALLER_TOK_111"), "leaked bearer: {msg}");
        assert!(
            !msg.contains("SERVER_LIVE_TOKEN_9876"),
            "leaked server token: {msg}"
        );
        assert!(
            !msg.contains("SERVER_PAIR_SECRET_5432"),
            "leaked pair secret: {msg}"
        );
        assert!(msg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn two_caller_task_isolation_blocks_cross_caller_rpc_and_sse_and_audits_denials() {
        let dir =
            std::env::temp_dir().join(format!("a2a_task_scope_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let mut state = test_state();
        state.auth_token = Some("SHARED_MESH_TOK".to_string());
        state.audit_log = Some(audit_path.clone());
        let sem = Arc::new(Semaphore::new(1));
        state.max_concurrency = Some(Arc::clone(&sem));

        let caller_a = CallerId::from_credentials(Some("SHARED_MESH_TOK"), Some("10.0.0.1"));
        let caller_b = CallerId::from_credentials(Some("SHARED_MESH_TOK"), Some("10.0.0.2"));

        // Hold permit so Caller A's task remains active.
        let held = Arc::clone(&sem).acquire_owned().await.unwrap();
        let send_a = handle_rpc_request_from(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("a1")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "caller A work" }] },
                    "configuration": { "blocking": false }
                }),
            },
            &caller_a,
        )
        .await;
        assert!(send_a.error.is_none());
        let task_a_id = send_a.result.unwrap()["id"].as_str().unwrap().to_string();

        // Caller B cannot see Caller A's task in tasks/list.
        let list_b = handle_rpc_request_from(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("b-list")),
                method: "tasks/list".to_string(),
                params: json!({}),
            },
            &caller_b,
        )
        .await;
        assert_eq!(list_b.result.unwrap()["count"], 0);

        // Caller A sees its own task in tasks/list.
        let list_a = handle_rpc_request_from(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("a-list")),
                method: "tasks/list".to_string(),
                params: json!({}),
            },
            &caller_a,
        )
        .await;
        assert_eq!(list_a.result.unwrap()["count"], 1);

        // Caller B cannot tasks/get Caller A's task.
        let get_b = handle_rpc_request_from(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("b-get")),
                method: "tasks/get".to_string(),
                params: json!({ "id": task_a_id }),
            },
            &caller_b,
        )
        .await;
        assert_eq!(
            get_b.error.expect("must deny cross-caller get").code,
            -32001
        );

        // Caller B cannot tasks/cancel Caller A's task (and task stays non-canceled).
        let cancel_b = handle_rpc_request_from(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("b-cancel")),
                method: "tasks/cancel".to_string(),
                params: json!({ "id": task_a_id }),
            },
            &caller_b,
        )
        .await;
        assert_eq!(
            cancel_b.error.expect("must deny cross-caller cancel").code,
            -32001
        );
        assert_ne!(
            state
                .tasks
                .read()
                .await
                .get(&task_a_id)
                .unwrap()
                .status
                .state,
            TaskState::Canceled
        );

        // Caller B cannot subscribe via HTTP SSE `/tasks/{id}/events` (404 Not Found).
        let mut headers_b = HeaderMap::new();
        headers_b.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer SHARED_MESH_TOK".parse().unwrap(),
        );
        let sse_b = tasks_events_handler(
            State(state.clone()),
            ConnectInfo("10.0.0.2:50000".parse().unwrap()),
            headers_b,
            UrlPath(task_a_id.clone()),
        )
        .await;
        assert_eq!(sse_b.err(), Some(StatusCode::NOT_FOUND));

        // Caller A CAN subscribe via HTTP SSE and cancel its own task.
        let mut headers_a = HeaderMap::new();
        headers_a.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer SHARED_MESH_TOK".parse().unwrap(),
        );
        let sse_a = tasks_events_handler(
            State(state.clone()),
            ConnectInfo("10.0.0.1:50001".parse().unwrap()),
            headers_a,
            UrlPath(task_a_id.clone()),
        )
        .await;
        assert!(sse_a.is_ok(), "owner must be able to open SSE stream");

        let cancel_a = handle_rpc_request_from(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("a-cancel")),
                method: "tasks/cancel".to_string(),
                params: json!({ "id": task_a_id }),
            },
            &caller_a,
        )
        .await;
        assert!(cancel_a.error.is_none());
        assert_eq!(cancel_a.result.unwrap()["status"]["state"], "canceled");

        drop(held);

        // Audit log recorded all 3 cross-caller denials without leaking tokens or tok:<hash>.
        crate::security::flush_audit_log();
        let audit = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit.contains("\"event\":\"tasks/get\""), "audit={audit}");
        assert!(
            audit.contains("\"event\":\"tasks/cancel\""),
            "audit={audit}"
        );
        assert!(
            audit.contains("\"event\":\"tasks/events\""),
            "audit={audit}"
        );
        assert!(audit.contains("\"status\":\"403\""), "audit={audit}");
        assert!(!audit.contains("SHARED_MESH_TOK"));
        assert!(
            !audit.contains("tok:"),
            "audit must not log tok:<hash>: {audit}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn health_gates_name_and_version_while_readyz_and_metrics_enforce_readiness_and_auth() {
        let dir = std::env::temp_dir().join(format!("a2a-health-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let mut state = test_state();
        state.card.name = "secret-worker-name".to_string();
        state.card.version = "9.9.9-internal".to_string();
        state.adapter = BackendAdapter::Mock {
            name: "secret-worker-name".to_string(),
            workspace: dir.clone(),
        };
        state.auth_token = Some("HEALTH_METRICS_TOK".to_string());
        state.audit_log = Some(audit_path.clone());
        state.max_concurrency = Some(Arc::new(Semaphore::new(1)));

        let peer: SocketAddr = "203.0.113.10:44444".parse().unwrap();

        // 1. Negative test: unauthenticated remote /health returns minimal {"status":"ok"} with NO name/version.
        let unauth_health =
            health_handler(State(state.clone()), ConnectInfo(peer), HeaderMap::new())
                .await
                .unwrap()
                .0;
        assert_eq!(unauth_health, json!({ "status": "ok" }));
        assert!(unauth_health.get("name").is_none());
        assert!(unauth_health.get("version").is_none());

        // 1b. Empty auth_token (`Some("")`) must still NOT expose details to unauthenticated callers.
        let mut empty_tok_state = state.clone();
        empty_tok_state.auth_token = Some(String::new());
        let empty_tok_health = health_handler(
            State(empty_tok_state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(empty_tok_health, json!({ "status": "ok" }));
        assert!(empty_tok_health.get("name").is_none());
        let (empty_ready_status, empty_ready_body) =
            readyz_handler(State(empty_tok_state), ConnectInfo(peer), HeaderMap::new())
                .await
                .unwrap();
        assert_eq!(empty_ready_status, StatusCode::OK);
        assert_eq!(empty_ready_body.0, json!({ "status": "ready" }));

        // 2. Authenticated /health includes name & version.
        let mut auth_headers = HeaderMap::new();
        auth_headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer HEALTH_METRICS_TOK".parse().unwrap(),
        );
        let auth_health = health_handler(
            State(state.clone()),
            ConnectInfo(peer),
            auth_headers.clone(),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(auth_health["status"], "ok");
        assert_eq!(auth_health["name"], "secret-worker-name");
        assert_eq!(auth_health["version"], "9.9.9-internal");

        // 3. Explicit --expose-health-details opt-in reveals name/version to unauthenticated callers.
        let mut exposed_state = state.clone();
        exposed_state.expose_health_details = true;
        let exposed_health =
            health_handler(State(exposed_state), ConnectInfo(peer), HeaderMap::new())
                .await
                .unwrap()
                .0;
        assert_eq!(exposed_health["name"], "secret-worker-name");
        assert_eq!(exposed_health["version"], "9.9.9-internal");

        // 4. /readyz returns 200 {"status":"ready"} when workspace exists and permits > 0.
        let (status, ready_unauth) =
            readyz_handler(State(state.clone()), ConnectInfo(peer), HeaderMap::new())
                .await
                .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ready_unauth.0, json!({ "status": "ready" }));

        let (status, ready_auth) = readyz_handler(
            State(state.clone()),
            ConnectInfo(peer),
            auth_headers.clone(),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ready_auth.0["status"], "ready");
        assert_eq!(ready_auth.0["available_permits"], 1);

        // 5. /readyz returns 503 when concurrency semaphore is saturated.
        let held = state
            .max_concurrency
            .clone()
            .unwrap()
            .acquire_owned()
            .await
            .unwrap();
        let (sat_status, sat_body) = readyz_handler(
            State(state.clone()),
            ConnectInfo(peer),
            auth_headers.clone(),
        )
        .await
        .unwrap();
        assert_eq!(sat_status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(sat_body.0["status"], "not_ready");
        assert_eq!(sat_body.0["concurrency_ready"], false);
        assert_eq!(sat_body.0["available_permits"], 0);
        drop(held);

        // 6. /readyz returns 503 when workspace directory is missing.
        let mut missing_ws_state = state.clone();
        missing_ws_state.adapter = BackendAdapter::Mock {
            name: "secret-worker-name".to_string(),
            workspace: dir.join("does-not-exist"),
        };
        let (missing_status, missing_body) = readyz_handler(
            State(missing_ws_state),
            ConnectInfo(peer),
            auth_headers.clone(),
        )
        .await
        .unwrap();
        assert_eq!(missing_status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(missing_body.0["workspace_ready"], false);

        // 7. /metrics requires Bearer auth when auth_token is set and audits 401.
        let unauth_metrics =
            metrics_handler(State(state.clone()), ConnectInfo(peer), HeaderMap::new()).await;
        assert_eq!(unauth_metrics.unwrap_err(), StatusCode::UNAUTHORIZED);

        let (m_status, m_headers, m_body) =
            metrics_handler(State(state.clone()), ConnectInfo(peer), auth_headers)
                .await
                .unwrap();
        assert_eq!(m_status, StatusCode::OK);
        assert_eq!(m_headers[0].1, "text/plain; version=0.0.4; charset=utf-8");
        assert!(m_body.contains("a2a_ready 1"), "body={m_body}");
        assert!(
            m_body.contains("a2a_tasks_stored{state=\"working\"} 0"),
            "body={m_body}"
        );
        assert!(
            m_body.contains("a2a_concurrency_available_permits 1"),
            "body={m_body}"
        );
        assert!(!m_body.contains("HEALTH_METRICS_TOK"));
        assert!(!m_body.contains(&dir.display().to_string()));

        crate::security::flush_audit_log();
        let audit = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit.contains("\"event\":\"metrics\""), "audit={audit}");
        assert!(audit.contains("\"status\":\"401\""), "audit={audit}");
        assert!(!audit.contains("HEALTH_METRICS_TOK"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mesh_pair_and_config_push_reject_ssrf_urls() {
        let dir = std::env::temp_dir().join(format!("a2a-ssrf-rpc-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let peers_path = dir.join("agents.local.json");

        let mut state = test_state();
        state.auth_token = Some("SSRF_TEST_TOK".to_string());
        state.peers_config = Some(peers_path.clone());

        for bad_url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]:9101",
            "http://0.0.0.0:9101",
        ] {
            let pair_resp = handle_rpc_request(
                state.clone(),
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!("pair-bad")),
                    method: "mesh/pair".to_string(),
                    params: json!({
                        "peer": { "id": "evil-peer", "role": "mock", "url": bad_url }
                    }),
                },
            )
            .await;
            assert_eq!(
                pair_resp.error.as_ref().map(|e| e.code),
                Some(-32602),
                "mesh/pair must reject {bad_url}: {pair_resp:?}"
            );

            let push_resp = handle_rpc_request(
                state.clone(),
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!("push-bad")),
                    method: "mesh/config/push".to_string(),
                    params: json!({
                        "schema_version": 1,
                        "agents": [{ "id": "evil-peer", "role": "mock", "url": bad_url }]
                    }),
                },
            )
            .await;
            assert_eq!(
                push_resp.error.as_ref().map(|e| e.code),
                Some(-32602),
                "mesh/config/push must reject {bad_url}: {push_resp:?}"
            );
        }

        assert!(
            !peers_path.exists(),
            "rejected SSRF URLs must not create or mutate peers config"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mesh_config_push_rejects_credentialed_url_redirect() {
        let dir = std::env::temp_dir().join(format!("a2a-push-url-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let peers_path = dir.join("agents.local.json");

        let registry = crate::config::AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            agents: vec![AgentEntry {
                id: "peer-a".to_string(),
                role: "worker".to_string(),
                url: "http://127.0.0.1:9101".to_string(),
                token: Some("PEER_A_SECRET".to_string()),
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            }],
            extra: Default::default(),
            source_dir: None,
        };
        registry.save_atomic(&peers_path).unwrap();
        let before = std::fs::read(&peers_path).unwrap();

        let mut state = test_state();
        state.auth_token = Some("CALLER_TOKEN".to_string());
        state.peers_config = Some(peers_path.clone());

        let resp = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("push-redirect")),
                method: "mesh/config/push".to_string(),
                params: json!({
                    "schema_version": 1,
                    "agents": [{ "id": "peer-a", "role": "worker", "url": "http://127.0.0.1:9199" }]
                }),
            },
        )
        .await;
        let err = resp
            .error
            .expect("URL redirect of a credentialed peer must be rejected");
        assert_eq!(err.code, crate::config::RPC_ERR_CONFIG_CONFLICT);
        assert_eq!(
            std::fs::read(&peers_path).unwrap(),
            before,
            "a rejected URL redirect must not modify peers config"
        );

        // The stored credential is still attached to its original URL.
        let loaded = crate::config::AgentRegistry::load(&peers_path).unwrap();
        let entry = loaded.find("peer-a").unwrap();
        assert_eq!(entry.url, "http://127.0.0.1:9101");
        assert_eq!(entry.token.as_deref(), Some("PEER_A_SECRET"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn permission_mode_ceiling_rejects_escalation_without_creating_task() {
        let mut state = test_state();
        state.max_permission_mode = ExecutionMode::Plan;

        for requested in ["yolo", "safe-auto"] {
            let resp = handle_rpc_request(
                state.clone(),
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!("esc-1")),
                    method: "message/send".to_string(),
                    params: json!({
                        "message": { "role": "user", "parts": [{ "kind": "text", "text": "mutate" }] },
                        "configuration": { "mode": requested }
                    }),
                },
            )
            .await;
            let err = resp
                .error
                .expect("escalation above server ceiling must be rejected");
            assert_eq!(err.code, -32602);
            assert_eq!(
                err.data
                    .as_ref()
                    .and_then(|d| d.get("code"))
                    .and_then(Value::as_str),
                Some(ERR_PERMISSION_MODE_EXCEEDED)
            );
            assert_eq!(
                err.data.as_ref().and_then(|d| d.get("available")),
                Some(&json!(["plan"]))
            );
        }
        assert!(
            state.tasks.read().await.is_empty(),
            "rejected permission escalation must never create a task"
        );
    }

    #[tokio::test]
    async fn permission_mode_allows_narrowing_below_ceiling_and_advertises_capabilities() {
        let mut state = test_state();
        state.max_permission_mode = ExecutionMode::Yolo;

        let card = build_live_agent_card_with(&state, false).await;
        assert_eq!(card.capabilities.provider.as_deref(), Some("mock"));
        assert_eq!(
            card.capabilities.max_permission_mode.as_deref(),
            Some("yolo")
        );
        assert_eq!(
            card.capabilities.supported_modes,
            vec!["plan", "safe-auto", "yolo"]
        );

        let resp = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("narrow-1")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "review" }] },
                    "configuration": { "mode": "plan" }
                }),
            },
        )
        .await;
        assert!(
            resp.error.is_none(),
            "narrowing to plan must succeed: {resp:?}"
        );
        assert_eq!(state.tasks.read().await.len(), 1);
    }

    #[tokio::test]
    async fn exec_without_plan_cmd_omits_plan_in_card_and_rejects_plan_rpc() {
        let mut state = test_state();
        state.max_permission_mode = ExecutionMode::Yolo;
        state.adapter = BackendAdapter::Exec {
            name: "exec-node".to_string(),
            workspace: std::env::temp_dir(),
            exec_cmd: "echo hi".to_string(),
            exec_plan_cmd: None,
            extra_args: vec![],
            timeout_secs: 5,
            idle_timeout_secs: 0,
        };

        let card = build_live_agent_card_with(&state, false).await;
        assert_eq!(card.capabilities.provider.as_deref(), Some("exec"));
        assert_eq!(
            card.capabilities.supported_modes,
            vec!["safe-auto", "yolo"],
            "exec without --exec-plan-cmd must omit plan from AgentCard"
        );

        let resp = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("exec-plan-deny")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "plan" }] },
                    "configuration": { "mode": "plan" }
                }),
            },
        )
        .await;
        let err = resp
            .error
            .expect("exec without --exec-plan-cmd must reject plan RPC");
        assert_eq!(err.code, -32602);
        assert_eq!(
            err.data
                .as_ref()
                .and_then(|d| d.get("code"))
                .and_then(Value::as_str),
            Some(ERR_PERMISSION_MODE_EXCEEDED)
        );
        assert!(state.tasks.read().await.is_empty());
    }

    #[tokio::test]
    async fn malformed_non_string_or_empty_mode_is_rejected_with_invalid_params() {
        let state = test_state();
        for bad_mode in [
            json!(123),
            json!(true),
            json!(["plan"]),
            json!(""),
            json!("   "),
        ] {
            let resp = handle_rpc_request(
                state.clone(),
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!("bad-mode")),
                    method: "message/send".to_string(),
                    params: json!({
                        "message": { "role": "user", "parts": [{ "kind": "text", "text": "hi" }] },
                        "configuration": { "mode": bad_mode }
                    }),
                },
            )
            .await;
            let err = resp
                .error
                .expect("non-string or empty configuration.mode must be rejected");
            assert_eq!(err.code, -32602, "bad_mode={bad_mode}");
        }
        assert!(state.tasks.read().await.is_empty());
    }

    #[tokio::test]
    async fn claude_codex_gemini_advertise_provider_modes_and_allow_session_resume() {
        for (provider, adapter) in [
            (
                "claude",
                BackendAdapter::Claude {
                    name: "c1".to_string(),
                    workspace: std::env::temp_dir(),
                    model: None,
                    extra_args: vec![],
                    timeout_secs: 5,
                    idle_timeout_secs: 0,
                },
            ),
            (
                "codex",
                BackendAdapter::Codex {
                    name: "x1".to_string(),
                    workspace: std::env::temp_dir(),
                    model: None,
                    extra_args: vec![],
                    timeout_secs: 5,
                    idle_timeout_secs: 0,
                },
            ),
            (
                "gemini",
                BackendAdapter::Gemini {
                    name: "g1".to_string(),
                    workspace: std::env::temp_dir(),
                    model: None,
                    extra_args: vec![],
                    timeout_secs: 5,
                    idle_timeout_secs: 0,
                },
            ),
        ] {
            let mut state = test_state();
            state.adapter = adapter;
            assert!(state.adapter.supports_session_resume(), "{provider}");
            assert!(state.adapter.supports_project_dispatch(), "{provider}");
            let card = build_live_agent_card_with(&state, false).await;
            assert_eq!(card.capabilities.provider.as_deref(), Some(provider));
            assert_eq!(
                card.capabilities.supported_modes,
                vec!["plan", "safe-auto", "yolo"]
            );
        }
    }

    #[tokio::test]
    async fn graceful_shutdown_flips_readyz_rejects_new_tasks_and_flushes_0600_tasks_file() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-shutdown-flush-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tasks_path = dir.join("tasks.json");

        let mut state = test_state();
        state.tasks_file = Some(tasks_path.clone());
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();

        // Insert a completed task so flush writes non-empty JSON.
        let t1 = Task::new(
            "t-done".to_string(),
            TaskState::Completed,
            Some(A2aMessage::agent_text("ok")),
        );
        state.tasks.write().await.insert(t1.id.clone(), t1);

        // Before shutdown: /readyz is 200.
        let (st_before, _) =
            readyz_handler(State(state.clone()), ConnectInfo(peer), HeaderMap::new())
                .await
                .unwrap();
        assert_eq!(st_before, StatusCode::OK);

        // Trigger graceful shutdown with 0s grace.
        graceful_shutdown(&state, 0).await;

        // /readyz is immediately 503 not_ready (without leaking details when unauthenticated).
        let (st_after, Json(body_unauth)) =
            readyz_handler(State(state.clone()), ConnectInfo(peer), HeaderMap::new())
                .await
                .unwrap();
        assert_eq!(st_after, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_unauth, json!({ "status": "not_ready" }));

        // New message/send is rejected before creating a task.
        let send_resp = handle_rpc_request(
            state.clone(),
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!("shut-1")),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "hello" }] }
                }),
            },
        )
        .await;
        let err = send_resp
            .error
            .expect("message/send must fail during shutdown");
        assert_eq!(err.code, -32005);
        assert_eq!(state.tasks.read().await.len(), 1);

        // Tasks file flushed cleanly.
        let saved = std::fs::read_to_string(&tasks_path).expect("tasks.json flushed");
        assert!(saved.contains("t-done"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&tasks_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn graceful_shutdown_aborts_in_flight_task_when_grace_is_zero() {
        let state = test_state();
        let tid = "t-inflight".to_string();
        state.tasks.write().await.insert(
            tid.clone(),
            Task::new(tid.clone(), TaskState::Working, None),
        );
        let handle = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        state
            .aborts
            .write()
            .await
            .insert(tid.clone(), handle.abort_handle());

        graceful_shutdown(&state, 0).await;

        assert!(state.aborts.read().await.is_empty());
        let tasks = state.tasks.read().await;
        assert_eq!(tasks.get(&tid).unwrap().status.state, TaskState::Canceled);
    }

    #[tokio::test]
    async fn graceful_shutdown_kills_tracked_child_process_group_on_abort() {
        let state = test_state();
        let tid = "t-child-pgid".to_string();
        state.tasks.write().await.insert(
            tid.clone(),
            Task::new(tid.clone(), TaskState::Working, None),
        );

        #[cfg(windows)]
        let mut child = {
            let mut c = tokio::process::Command::new("cmd");
            c.args(["/C", "ping -n 30 127.0.0.1 >NUL"]);
            c.creation_flags(0x0000_0200 | 0x0800_0000);
            c.spawn().expect("spawn sleeper")
        };
        #[cfg(unix)]
        let mut child = {
            use std::os::unix::process::CommandExt;
            let mut c = tokio::process::Command::new("sleep");
            c.arg("30");
            c.process_group(0);
            c.spawn().expect("spawn sleeper")
        };

        let pid = child.id().expect("child pid");
        state.active_child_pids.lock().unwrap().insert(pid);
        let handle = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        state
            .aborts
            .write()
            .await
            .insert(tid.clone(), handle.abort_handle());

        graceful_shutdown(&state, 0).await;

        assert!(state.active_child_pids.lock().unwrap().is_empty());
        let exited = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("child process group must exit promptly")
            .expect("wait");
        assert!(!exited.success() || cfg!(windows));
    }

    #[tokio::test]
    async fn graceful_shutdown_drains_task_within_grace_period() {
        let state = test_state();
        let tid = "t-drain".to_string();
        state.tasks.write().await.insert(
            tid.clone(),
            Task::new(tid.clone(), TaskState::Working, None),
        );
        let state_bg = state.clone();
        let tid_bg = tid.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mut tasks = state_bg.tasks.write().await;
            if let Some(t) = tasks.get_mut(&tid_bg) {
                t.transition(
                    TaskState::Completed,
                    Some(A2aMessage::agent_text("drained")),
                );
            }
            drop(tasks);
            state_bg.aborts.write().await.remove(&tid_bg);
        });
        state
            .aborts
            .write()
            .await
            .insert(tid.clone(), handle.abort_handle());

        graceful_shutdown(&state, 5).await;

        let tasks = state.tasks.read().await;
        assert_eq!(tasks.get(&tid).unwrap().status.state, TaskState::Completed);
    }

    #[tokio::test]
    async fn http_rate_limiter_returns_429_with_retry_after_audit_and_exempts_health_readyz() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-http-ratelimit-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let mut state = test_state();
        state.rate_limiter = crate::security::RateLimiter::new(2);
        state.audit_log = Some(audit_path.clone());

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        // /health and /readyz must stay exempt even past 2 rpm.
        for _ in 0..6 {
            assert_eq!(
                client
                    .get(format!("http://{addr}/health"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            assert_eq!(
                client
                    .get(format!("http://{addr}/readyz"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
        }

        // 2 RPCs succeed, 3rd gets 429 + Retry-After + audit entry.
        for _ in 0..2 {
            let resp = client
                .get(format!("http://{addr}/.well-known/agent.json"))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
        let limited = client
            .get(format!("http://{addr}/.well-known/agent.json"))
            .send()
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().get("retry-after").is_some());

        crate::security::flush_audit_log();
        let audit = std::fs::read_to_string(&audit_path).expect("audit log written");
        assert!(audit.contains("\"event\":\"rate_limit\""), "{audit}");
        assert!(audit.contains("\"status\":\"429\""), "{audit}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn http_body_cap_rejects_oversized_payload_with_413() {
        let mut state = test_state();
        state.max_body_bytes = 256;

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let oversized = "x".repeat(1024);
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/"))
            .header("content-type", "application/json")
            .body(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tasks/list\",\"params\":{{\"pad\":\"{oversized}\"}}}}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn stream_progress_and_finalize_task_redact_tokens_on_success() {
        let mut state = test_state();
        let secret = "super-secret-node-token-987";
        state.auth_token = Some(secret.to_string());
        let tid = "task-redact-ok".to_string();
        state.tasks.write().await.insert(
            tid.clone(),
            Task::new(tid.clone(), TaskState::Working, None),
        );

        let (tx, rx) = mpsc::channel(4);
        tx.send(format!("running with Bearer {secret} and {secret}"))
            .await
            .unwrap();
        drop(tx);
        stream_progress(state.clone(), tid.clone(), rx).await;

        let outcome = Ok(crate::adapters::RunOutcome {
            output: format!("done token={secret} Authorization: Bearer abcdef12345"),
            usage: None,
            session_id: None,
            rate_limited: false,
        });
        finalize_task(&state, &tid, outcome, false, &std::env::temp_dir()).await;

        let tasks = state.tasks.read().await;
        let task = tasks.get(&tid).unwrap();
        let serialized = serde_json::to_string(task).unwrap();
        assert!(!serialized.contains(secret));
        assert!(!serialized.contains("abcdef12345"));
    }

    #[tokio::test]
    async fn collect_git_diff_artifact_captures_large_unified_diff_without_stat_noise() {
        let dir = std::env::temp_dir().join(format!("a2a-diff-parity-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let init = tokio::process::Command::new("git")
            .args(["init"])
            .current_dir(&dir)
            .output()
            .await
            .unwrap();
        assert!(init.status.success());
        let file = dir.join("big.txt");
        std::fs::write(&file, "a\n").unwrap();
        assert!(
            tokio::process::Command::new("git")
                .args(["add", "big.txt"])
                .current_dir(&dir)
                .output()
                .await
                .unwrap()
                .status
                .success()
        );
        assert!(
            tokio::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@e",
                    "commit",
                    "-m",
                    "init"
                ])
                .current_dir(&dir)
                .output()
                .await
                .unwrap()
                .status
                .success()
        );
        // Write >80 KiB diff (would have been truncated by the old 64 KiB cap).
        let big_body = "line-of-text-0123456789abcdef\n".repeat(3000);
        std::fs::write(&file, big_body).unwrap();

        let artifact = collect_git_diff_artifact(&dir)
            .await
            .expect("diff artifact");
        assert!(artifact.content.len() > 64 * 1024);
        assert!(artifact.content.starts_with("diff --git "));
        assert!(
            crate::patch::validate_patch_text(
                &artifact.content,
                Some(&dir),
                &crate::patch::PatchOptions::default()
            )
            .is_ok()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #76: a repo whose diff exceeds the cap must produce a bounded artifact
    /// with the truncation marker - the capture stops at the cap instead of
    /// buffering the whole diff.
    #[tokio::test]
    async fn collect_git_diff_artifact_truncates_a_diff_larger_than_the_cap() {
        let dir = std::env::temp_dir().join(format!("a2a-diff-cap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init"]);
        git(&dir, &["config", "user.email", "t@e"]);
        git(&dir, &["config", "user.name", "t"]);
        let file = dir.join("huge.txt");
        std::fs::write(&file, "a\n").unwrap();
        git(&dir, &["add", "huge.txt"]);
        git(&dir, &["commit", "-m", "init"]);
        // ~2 MiB of diff, twice the 1 MiB cap.
        std::fs::write(&file, "line-of-text-0123456789abcdef\n".repeat(64 * 1024)).unwrap();

        let artifact = collect_git_diff_artifact(&dir)
            .await
            .expect("diff artifact");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            artifact.content.len() <= MAX_GIT_DIFF_BYTES,
            "artifact must stay within the cap: {} > {MAX_GIT_DIFF_BYTES}",
            artifact.content.len()
        );
        assert!(
            artifact.content.contains("# [truncated at 1 MiB]"),
            "a capped artifact must carry the truncation marker"
        );
        assert!(artifact.content.starts_with("diff --git "));
    }

    #[tokio::test]
    async fn cooperative_tasks_cancel_kills_process_tree_cleanly() {
        let dir = std::env::temp_dir().join(format!("a2a-coop-cancel-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut state = test_state();
        let cmd = if cfg!(windows) {
            "cmd /C ping -n 20 127.0.0.1 & rem".to_string()
        } else {
            "python3 -c import(time);time.sleep(20)".to_string()
        };
        state.adapter = BackendAdapter::Exec {
            name: "coop-cancel".to_string(),
            workspace: dir.clone(),
            exec_cmd: cmd,
            exec_plan_cmd: None,
            extra_args: Vec::new(),
            timeout_secs: 30,
            idle_timeout_secs: 0,
        };
        let caller = CallerId {
            owner: "unit".to_string(),
        };
        let send_resp = handle_message_send(
            state.clone(),
            Some(json!(1)),
            json!({
                "message": { "parts": [{ "type": "text", "text": "wait" }] },
                "configuration": { "blocking": false }
            }),
            &caller,
        )
        .await;
        let task_id = send_resp.result.unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // The cancel signal is registered before the id is returned, so an
        // immediate `tasks/cancel` can never miss it.
        assert!(
            state.cancel_signals.read().await.contains_key(&task_id),
            "cancel signal must exist before the send response"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;

        let cancel_resp = handle_tasks_cancel(
            state.clone(),
            Some(json!(2)),
            json!({ "id": task_id }),
            &caller,
        )
        .await;
        assert!(cancel_resp.error.is_none());
        assert_eq!(cancel_resp.result.unwrap()["status"]["state"], "canceled");
        assert!(!state.aborts.read().await.contains_key(&task_id));
        assert!(!state.cancel_signals.read().await.contains_key(&task_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The send/cancel race: when the worker finally starts, the task is
    /// already `Canceled` and the signal is set. It must never spawn the adapter.
    #[tokio::test]
    async fn worker_never_runs_the_adapter_when_canceled_before_start() {
        let dir = std::env::temp_dir().join(format!("a2a-race-cancel-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("adapter-ran.txt");
        // Exec is argv-only (no shell), so quotes would be literal bytes; the
        // temp path contains no spaces.
        let exec_cmd = if cfg!(windows) {
            format!("cmd /C echo ran> {}", marker.display())
        } else {
            format!("touch {}", marker.display())
        };
        let adapter = || BackendAdapter::Exec {
            name: "race-cancel".to_string(),
            workspace: dir.clone(),
            exec_cmd: exec_cmd.clone(),
            exec_plan_cmd: None,
            extra_args: Vec::new(),
            timeout_secs: 30,
            idle_timeout_secs: 0,
        };

        // Positive control: the same adapter DOES write the marker for a live
        // task, so `!marker.exists()` below is a falsifiable assertion.
        {
            let mut live = test_state();
            live.adapter = adapter();
            live.tasks.write().await.insert(
                "t-live".to_string(),
                Task::new("t-live".to_string(), TaskState::Submitted, None),
            );
            let (tx, rx) = tokio::sync::watch::channel(false);
            live.cancel_signals
                .write()
                .await
                .insert("t-live".to_string(), tx);
            run_task_with_progress(
                live,
                "t-live".to_string(),
                "race".to_string(),
                ExecutionMode::Yolo,
                false,
                dir.clone(),
                None,
                None,
                false,
                None,
                rx,
            )
            .await;
            assert!(
                marker.exists(),
                "positive control: the adapter command must be able to create the marker"
            );
            std::fs::remove_file(&marker).unwrap();
        }

        let mut state = test_state();
        state.adapter = adapter();
        let task_id = "t-race".to_string();
        state.tasks.write().await.insert(
            task_id.clone(),
            Task::new(task_id.clone(), TaskState::Canceled, None),
        );
        // The exact race window: `tasks/cancel` already transitioned the task to
        // `Canceled` but has not delivered the signal yet, so only the task-state
        // guard can stop the worker.
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        state
            .cancel_signals
            .write()
            .await
            .insert(task_id.clone(), cancel_tx);

        run_task_with_progress(
            state.clone(),
            task_id.clone(),
            "race".to_string(),
            ExecutionMode::Yolo,
            false,
            dir.clone(),
            None,
            None,
            false,
            None,
            cancel_rx,
        )
        .await;

        assert!(
            !marker.exists(),
            "a task canceled before the worker starts must never spawn the adapter"
        );
        assert!(
            state.tasks.read().await.get(&task_id).unwrap().status.state == TaskState::Canceled,
            "the canceled state must not be overwritten"
        );
        assert!(!state.cancel_signals.read().await.contains_key(&task_id));
        assert!(!state.aborts.read().await.contains_key(&task_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `mark_working` is the last line of defense: a canceled task must not be
    /// revived to `Working` even if the caller missed the cancel checks.
    #[tokio::test]
    async fn mark_working_refuses_to_revive_a_canceled_task() {
        let state = test_state();
        state.tasks.write().await.insert(
            "t-canceled".to_string(),
            Task::new("t-canceled".to_string(), TaskState::Canceled, None),
        );
        assert!(!mark_working(&state, "t-canceled").await);
        assert_eq!(
            state
                .tasks
                .read()
                .await
                .get("t-canceled")
                .unwrap()
                .status
                .state,
            TaskState::Canceled
        );
    }

    #[test]
    fn gc_expired_tasks_removes_old_terminal_and_keeps_active_or_fresh() {
        let now_millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let mut tasks = HashMap::new();
        // Real `Task::new` timestamps are epoch millis. "One hour ago" with a
        // 1s TTL must be evicted (the old code compared millis with seconds and
        // saturating_sub made every task look fresh).
        let mut old_done = Task::new("old-done".into(), TaskState::Completed, None);
        old_done.created_at = now_millis.saturating_sub(3_600_000);
        old_done.updated_at = old_done.created_at;
        tasks.insert("old-done".into(), old_done);

        // Active tasks never expire, however old.
        let mut old_working = Task::new("old-working".into(), TaskState::Working, None);
        old_working.created_at = now_millis.saturating_sub(3_600_000);
        old_working.updated_at = old_working.created_at;
        tasks.insert("old-working".into(), old_working);

        // A terminal task that just finished must survive the same 1s TTL.
        let fresh_done = Task::new("fresh-done".into(), TaskState::Failed, None);
        tasks.insert("fresh-done".into(), fresh_done);

        let removed = gc_expired_tasks(&mut tasks, 1, now_millis);
        assert_eq!(
            removed, 1,
            "a terminal task older than the 1s TTL must be evicted"
        );
        assert!(!tasks.contains_key("old-done"));
        assert!(tasks.contains_key("old-working"));
        assert!(tasks.contains_key("fresh-done"));

        // Straddles the seconds-vs-millis mistake: 5s old with a 10s TTL must
        // stay. If the TTL were compared as raw seconds (10ms), it would be
        // evicted - so this assertion pins the unit conversion.
        let mut mid = Task::new("mid-done".into(), TaskState::Failed, None);
        mid.created_at = now_millis.saturating_sub(5_000);
        mid.updated_at = mid.created_at;
        let mut tasks = HashMap::new();
        tasks.insert("mid-done".into(), mid);
        assert_eq!(gc_expired_tasks(&mut tasks, 10, now_millis), 0);
        assert!(tasks.contains_key("mid-done"));

        // TTL 0 disables GC entirely.
        assert_eq!(gc_expired_tasks(&mut tasks, 0, now_millis), 0);
    }

    /// The periodic sweep must feed GC a millisecond clock: a terminal task
    /// older than the configured TTL is evicted end to end.
    #[tokio::test]
    async fn run_gc_sweep_evicts_a_terminal_task_older_than_the_ttl() {
        let mut state = test_state();
        state.task_ttl_secs = 1;
        let now_millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut old_done = Task::new("old-done".into(), TaskState::Completed, None);
        old_done.created_at = now_millis.saturating_sub(5_000);
        old_done.updated_at = old_done.created_at;
        state
            .tasks
            .write()
            .await
            .insert("old-done".into(), old_done);

        run_gc_sweep(&state).await;

        assert!(
            !state.tasks.read().await.contains_key("old-done"),
            "the sweep must actually expire terminal tasks"
        );
    }

    #[tokio::test]
    async fn configuration_timeout_secs_rejects_zero_or_escalation_and_enforces_shorter_cap() {
        let dir = std::env::temp_dir().join(format!("a2a-timeout-cap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut state = test_state();
        let cmd = if cfg!(windows) {
            "cmd /C ping -n 20 127.0.0.1 & rem".to_string()
        } else {
            "python3 -c import(time);time.sleep(20)".to_string()
        };
        state.adapter = BackendAdapter::Exec {
            name: "timeout-cap".to_string(),
            workspace: dir.clone(),
            exec_cmd: cmd,
            exec_plan_cmd: None,
            extra_args: Vec::new(),
            timeout_secs: 30,
            idle_timeout_secs: 0,
        };
        let caller = CallerId {
            owner: "unit".to_string(),
        };

        let bad_zero = handle_message_send(
            state.clone(),
            Some(json!(1)),
            json!({
                "message": { "parts": [{ "type": "text", "text": "wait" }] },
                "configuration": { "timeoutSecs": 0 }
            }),
            &caller,
        )
        .await;
        assert_eq!(bad_zero.error.unwrap().code, -32602);

        let bad_escalate = handle_message_send(
            state.clone(),
            Some(json!(2)),
            json!({
                "message": { "parts": [{ "type": "text", "text": "wait" }] },
                "configuration": { "timeoutSecs": 31 }
            }),
            &caller,
        )
        .await;
        assert_eq!(bad_escalate.error.unwrap().code, -32602);

        let capped = handle_message_send(
            state.clone(),
            Some(json!(3)),
            json!({
                "message": { "parts": [{ "type": "text", "text": "wait" }] },
                "configuration": { "blocking": true, "timeoutSecs": 1 }
            }),
            &caller,
        )
        .await;
        let res = capped.result.unwrap();
        assert_eq!(res["status"]["state"], "failed");
        let msg = res["status"]["message"]["parts"][0]["text"]
            .as_str()
            .unwrap();
        assert!(msg.contains("timed out after 1s"), "{msg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prometheus_metrics_exports_counters_for_outcomes_tokens_and_rate_limits() {
        let mut state = test_state();
        state.auth_token = Some("tok".to_string());
        let tid1 = "t-ok".to_string();
        let tid2 = "t-429".to_string();
        state.tasks.write().await.insert(
            tid1.clone(),
            Task::new(tid1.clone(), TaskState::Working, None),
        );
        state.tasks.write().await.insert(
            tid2.clone(),
            Task::new(tid2.clone(), TaskState::Working, None),
        );

        finalize_task(
            &state,
            &tid1,
            Ok(crate::adapters::RunOutcome {
                output: "done".to_string(),
                usage: Some(crate::adapters::TaskUsage {
                    provider: Some("claude".to_string()),
                    model: Some("sonnet".to_string()),
                    input_tokens: Some(120),
                    output_tokens: Some(45),
                    cost_usd: Some(0.01),
                }),
                session_id: None,
                rate_limited: false,
            }),
            false,
            &std::env::temp_dir(),
        )
        .await;
        finalize_task(
            &state,
            &tid2,
            Err(anyhow::Error::new(crate::adapters::RateLimitedError(
                "429".to_string(),
            ))),
            false,
            &std::env::temp_dir(),
        )
        .await;
        state
            .metrics
            .rate_limit_rejections_total
            .fetch_add(3, std::sync::atomic::Ordering::Relaxed);

        let text = render_prometheus_metrics(&state).await;
        assert!(
            text.contains("a2a_tasks_total{state=\"completed\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("a2a_tasks_total{state=\"failed\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("a2a_tasks_rate_limited_total 1"),
            "{text}"
        );
        assert!(
            text.contains("a2a_tokens_total{type=\"input\"} 120"),
            "{text}"
        );
        assert!(
            text.contains("a2a_tokens_total{type=\"output\"} 45"),
            "{text}"
        );
        assert!(
            text.contains("a2a_rate_limit_rejections_total 3"),
            "{text}"
        );
    }
}
