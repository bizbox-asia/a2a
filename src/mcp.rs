use crate::a2a::{
    JsonRpcRequest, JsonRpcResponse, extract_result_text, fetch_agent_card, is_terminal_state_str,
    rpc_call,
};
use crate::config::{AgentEntry, AgentRegistry};
use crate::security::build_http_client;
use anyhow::{Result, anyhow, bail};
use reqwest::Client;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tokio::task::{AbortHandle, JoinSet};
use uuid::Uuid;

/// MCP stdout shared by every concurrent `tools/call` response and progress notification.
pub type SharedWriter = Arc<Mutex<Box<dyn tokio::io::AsyncWrite + Send + Unpin>>>;

/// Serialize `value` as one JSON-RPC line and flush it, so concurrent writers never interleave.
async fn write_json_line(writer: &SharedWriter, value: &Value) -> Result<()> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    let mut guard = writer.lock().await;
    guard.write_all(line.as_bytes()).await?;
    guard.flush().await?;
    Ok(())
}

/// Stable string key for a JSON-RPC `id` (string or number), used by the in-flight table.
fn jsonrpc_id_key(id: Option<&Value>) -> String {
    id.map(ToString::to_string)
        .unwrap_or_else(|| "null".to_string())
}

/// MCP `notifications/progress` emitter with a monotonically increasing counter.
///
/// Writes go through an unbounded channel drained by a single task, so the emitter can be
/// called from synchronous streaming callbacks while the stdout mutex stays uncontended.
#[derive(Clone)]
pub struct ProgressEmitter {
    token: Value,
    counter: Arc<AtomicU64>,
    tx: tokio::sync::mpsc::UnboundedSender<Value>,
}

impl ProgressEmitter {
    pub fn new(writer: SharedWriter, token: Value) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
        tokio::spawn(async move {
            while let Some(payload) = rx.recv().await {
                let _ = write_json_line(&writer, &payload).await;
            }
        });
        Self {
            token,
            counter: Arc::new(AtomicU64::new(0)),
            tx,
        }
    }

    /// Emit one progress notification; `progress` increases `1, 2, 3, …`.
    pub fn emit(&self, message: impl Into<String>) {
        let progress = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        let payload = json!({
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {
                "progressToken": self.token.clone(),
                "progress": progress,
                "message": message.into(),
            }
        });
        let _ = self.tx.send(payload);
    }

    /// Number of notifications emitted so far (tests).
    #[allow(dead_code)]
    pub fn emitted(&self) -> u64 {
        self.counter.load(Ordering::SeqCst)
    }
}

/// One-line human summary of a task used as a progress `message`.
pub fn progress_message_for_task(task: &Value) -> String {
    let state = task
        .get("status")
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let detail = task
        .get("status")
        .and_then(|s| s.get("message"))
        .and_then(|m| m.get("parts"))
        .and_then(Value::as_array)
        .and_then(|parts| parts.first())
        .and_then(|part| part.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let detail: String = detail.chars().take(160).collect();
    if detail.is_empty() {
        state.to_string()
    } else {
        format!("{state}: {detail}")
    }
}

pub fn tools_definition() -> Value {
    json!({
        "tools": [
            {
                "name": "discover_agents",
                "description": "Check online status and fetch A2A Agent Cards for all configured machines.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "send_to_agent",
                "description": "Send a prompt/task to a specific machine via A2A (e.g. agy-1, agy-2, opencode-1, opencode-2) or `auto` to smart-route to the best available approved peer. For long tasks prefer async_mode=true followed by wait_task (realtime streaming) instead of scheduling your own timer.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string", "description": "Agent ID from agents.json, or `auto` for smart routing" },
                        "message": { "type": "string", "description": "Task or prompt to execute" },
                        "async_mode": {
                            "type": "boolean",
                            "description": "If true, returns task_id immediately without waiting for completion"
                        },
                        "attach_git_diff": {
                            "type": "boolean",
                            "description": "Attach a `git-diff` artifact with the workspace diff to the completed task"
                        },
                        "session_id": {
                            "type": "string",
                            "description": "Continue an existing OpenCode session by id (opencode backend only; rejected for other backends)"
                        },
                        "project": {
                            "type": "string",
                            "description": "Project/workspace name from discover_agents. Required when the target node serves more than one workspace; never inferred from cwd."
                        },
                        "workspace": {
                            "type": "string",
                            "description": "Run the task in a specific allowlisted workspace (path or short name)"
                        },
                        "worktree": {
                            "type": "string",
                            "description": "Run the task in a detached git worktree under `<workspace>/.a2a-worktrees/<name>`"
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["plan", "safe-auto", "yolo"],
                            "description": "Optional execution permission mode (plan, safe-auto, yolo). Cannot exceed the target node's --permission-mode ceiling."
                        },
                        "providers": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "When agent_id=`auto`, restrict candidates to these providers (e.g. [\"claude\", \"codex\"])"
                        },
                        "fallback": {
                            "type": "boolean",
                            "description": "When agent_id=`auto`, automatically retry the next ranked peer if the selected peer fails with upstream 429 rate limiting"
                        },
                        "timeout_secs": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Optional per-task wall-clock timeout in seconds (1..=node --timeout-secs)"
                        }
                    },
                    "required": ["agent_id", "message"]
                }
            },
            {
                "name": "get_task_status",
                "description": "Check status and fetch output of an async A2A task.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "task_id": { "type": "string" }
                    },
                    "required": ["agent_id", "task_id"]
                }
            },
            {
                "name": "wait_task",
                "description": "Wait for an async A2A task to reach a terminal state (completed/failed/canceled) using realtime streaming (Iroh subscribe or HTTP SSE), falling back to tasks/get polling on older peers. On timeout it returns JSON with `partial: true` and the real last state (the task keeps running; do not re-send it). Sends MCP notifications/progress when `_meta.progressToken` is supplied. Prefer this over polling get_task_status in a loop.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string", "description": "Agent ID from agents.json" },
                        "task_id": { "type": "string", "description": "Task ID returned by async send_to_agent or broadcast_task" },
                        "timeout_secs": {
                            "type": "integer",
                            "description": "Maximum seconds to wait before returning a partial result with `partial: true` (default: 120, recommended <= 150)"
                        },
                        "poll_ms": {
                            "type": "integer",
                            "description": "Fallback polling interval in milliseconds (default: 1000)"
                        }
                    },
                    "required": ["agent_id", "task_id"]
                }
            },
            {
                "name": "wait_tasks",
                "description": "Wait for several async A2A tasks across agents at once. mode `any` returns as soon as the first task is terminal (the rest keep running); mode `all` waits for every task and returns per-task results (partial results on timeout).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tasks": {
                            "type": "array",
                            "description": "Tasks to wait for",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "agent_id": { "type": "string" },
                                    "task_id": { "type": "string" }
                                },
                                "required": ["agent_id", "task_id"]
                            }
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["all", "any"],
                            "description": "`all` waits for every task (default), `any` returns on the first terminal task"
                        },
                        "timeout_secs": {
                            "type": "integer",
                            "description": "Maximum seconds to wait per task before returning partial results (default: 120, recommended <= 150)"
                        }
                    },
                    "required": ["tasks"]
                }
            },
            {
                "name": "list_tasks",
                "description": "List tasks known to a remote A2A machine (or `all` approved machines), optionally filtered by project.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string", "description": "Agent ID from agents.json, or `all` to query every approved peer" },
                        "project": {
                            "type": "string",
                            "description": "Optional project name/id filter"
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Optional maximum number of tasks to return per machine (newest first)"
                        }
                    },
                    "required": ["agent_id"]
                }
            },
            {
                "name": "broadcast_task",
                "description": "Send the same prompt in parallel to multiple (or all) configured machines. Targets that do not serve the selected project are reported as skipped (not failed); the call fails only when no target accepted the task.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "message": { "type": "string" },
                        "agent_ids": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional subset of agent IDs; defaults to all agents"
                        },
                        "async_mode": {
                            "type": "boolean",
                            "description": "If true, each target returns its task_id immediately without waiting for completion"
                        },
                        "attach_git_diff": {
                            "type": "boolean",
                            "description": "Attach a `git-diff` artifact with each target's workspace diff to the completed task"
                        },
                        "project": {
                            "type": "string",
                            "description": "Project name/id applied to every target that serves it. Nodes serving multiple workspaces reject a task without it."
                        },
                        "workspace": {
                            "type": "string",
                            "description": "Workspace path or short name applied to every target (alternative to `project`)"
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["plan", "safe-auto", "yolo"],
                            "description": "Optional execution permission mode (plan, safe-auto, yolo) applied to every target"
                        }
                    },
                    "required": ["message"]
                }
            },
            {
                "name": "cancel_task",
                "description": "Cancel a running async A2A task on a remote machine.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "task_id": { "type": "string" }
                    },
                    "required": ["agent_id", "task_id"]
                }
            },
            {
                "name": "patch_task",
                "description": "Fetch a completed task's `git-diff` artifact from an approved peer, run the fail-closed diff pre-validator, and check (`--check`, default) or apply (`--apply`) it in a local git repository.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string", "description": "Approved agent ID from agents.json" },
                        "task_id": { "type": "string", "description": "Task ID carrying the git-diff artifact" },
                        "mode": {
                            "type": "string",
                            "enum": ["check", "apply"],
                            "description": "Defaults to `check` (dry-run validation via git apply --check); `apply` requires a clean working tree unless `allow_dirty` is true"
                        },
                        "repo_dir": {
                            "type": "string",
                            "description": "Optional path inside the target local git repository (defaults to current working directory)"
                        },
                        "allow_dirty": { "type": "boolean" },
                        "allow_binary": { "type": "boolean" },
                        "allow_gitmodules": { "type": "boolean" }
                    },
                    "required": ["agent_id", "task_id"]
                }
            },
            {
                "name": "fleet_doctor",
                "description": "Run local config check and probe `/readyz` + AgentCard across all approved peers (readiness, provider, permission ceiling, supported modes, version_skew, pending peers, and fix hints without secrets).",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "required": []
                }
            }
        ]
    })
}

pub async fn discover_agents_json(client: &Client, registry: &AgentRegistry) -> Value {
    let mut ordered = vec![Value::Null; registry.agents.len()];
    // A pending peer is listed but never probed: the operator has not approved it,
    // so its URL is not a routing target yet.
    for (idx, entry) in registry.agents.iter().enumerate() {
        if entry.pending {
            ordered[idx] = json!({
                "id": entry.id,
                "role": entry.role,
                "url": entry.url,
                "pending": true,
                "status": "pending",
                "error": "awaiting operator approval",
            });
        }
    }
    let source_dir = registry.source_dir.clone();
    let mut set = JoinSet::new();
    for (idx, entry) in registry.agents.iter().cloned().enumerate() {
        if entry.pending {
            continue;
        }
        let client = client.clone();
        let source_dir = source_dir.clone();
        set.spawn(async move {
            let resolved_token = match entry.resolve_token(source_dir.as_deref()) {
                Ok(tok) => tok,
                Err(err) => {
                    return (
                        idx,
                        json!({
                            "id": entry.id,
                            "role": entry.role,
                            "url": entry.url,
                            "pending": entry.pending,
                            "status": "error",
                            "error": format!("{err:#}"),
                        }),
                    );
                }
            };
            let item = match fetch_agent_card(&client, &entry.url, resolved_token.as_deref()).await {
                Ok(card) => {
                    let transport = if crate::iroh_transport::is_iroh_url(&entry.url) {
                        "iroh"
                    } else if entry.url.starts_with("https://") {
                        "https"
                    } else {
                        "http"
                    };
                    json!({
                        "id": entry.id,
                        "role": entry.role,
                        "url": entry.url,
                        "transport": transport,
                        "pending": entry.pending,
                        "status": "online",
                        "name": card.name,
                        "version": card.version,
                        "description": card.description,
                        "provider": card.capabilities.provider,
                        "supported_modes": card.capabilities.supported_modes,
                        "max_permission_mode": card.capabilities.max_permission_mode,
                        "project_aware_dispatch": card.capabilities.project_aware_dispatch,
                        "skills": card.skills.iter().map(|s| &s.name).collect::<Vec<_>>(),
                        "busy": card.runtime.as_ref().map(|runtime| runtime.busy),
                        "active_tasks": card.runtime.as_ref().map(|runtime| runtime.active_tasks),
                        "queued_tasks": card.runtime.as_ref().map(|runtime| runtime.queued_tasks),
                        "os": card.runtime.as_ref().and_then(|runtime| runtime.os.clone()),
                        "workspaces": card.runtime.as_ref().map(|runtime| runtime.workspaces.clone()),
                        "default_workspace": card.runtime.as_ref().and_then(|runtime| runtime.default_workspace.clone()),
                        "workspace_refs": card.runtime.as_ref().map(|runtime| runtime.workspace_refs.clone()),
                        "default_workspace_ref": card.runtime.as_ref().and_then(|runtime| runtime.default_workspace_ref.clone()),
                        "projects": card.runtime.as_ref().map(|runtime| runtime.projects.clone()),
                        "default_project": card.runtime.as_ref().and_then(|runtime| runtime.default_project.clone()),
                        "orphan_worktrees": card.runtime.as_ref().map(|runtime| runtime.orphan_worktrees),
                        "repo": card.runtime.as_ref().and_then(|runtime| runtime.repo.clone()),
                        "branch": card.runtime.as_ref().and_then(|runtime| runtime.branch.clone()),
                    })
                }
                Err(err) => json!({
                    "id": entry.id,
                    "role": entry.role,
                    "url": entry.url,
                    "status": "offline",
                    "error": format!("{err:#}"),
                }),
            };
            (idx, item)
        });
    }

    let mut worker_errors: Vec<String> = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((idx, val)) => ordered[idx] = val,
            Err(err) => worker_errors.push(format!("discover worker failed: {err}")),
        }
    }
    // A panicked worker must surface as an explicit error entry, never as `null`.
    let mut result: Vec<Value> = ordered
        .into_iter()
        .filter(|value| !value.is_null())
        .collect();
    for err in worker_errors {
        result.push(json!({ "status": "error", "error": err }));
    }
    Value::Array(result)
}

#[derive(Debug, Clone, Default)]
pub struct SendOverrides {
    pub session_id: Option<String>,
    pub project: Option<String>,
    pub workspace: Option<String>,
    pub worktree: Option<String>,
    pub mode: Option<String>,
    pub timeout_secs: Option<u64>,
}

/// Fail fast when a caller asks for a project the target node cannot serve.
///
/// Without this, an older node silently ignores `configuration.project` and runs
/// the task in its own default workspace — the exact silent mis-routing this
/// milestone exists to prevent.
#[cfg(test)]
pub async fn preflight_project(client: &Client, entry: &AgentEntry, project: &str) -> Result<()> {
    let card = fetch_card_for_preflight(client, entry).await?;
    preflight_card(entry, &card, Some(project), "")
}

/// Result of the client-side checks before a send creates a task.
#[derive(Debug)]
pub enum Preflight {
    /// The send may proceed; the card is kept, boxed, for callers that need it.
    Ready(Option<Box<crate::a2a::AgentCard>>),
    /// This node cannot take this selector (no project, wrong project, legacy
    /// node). A broadcast should skip the target; a single send should stop.
    Skipped(String),
}

/// Client-side preflight for one send, before any task is created.
///
/// * explicit `workspace` (no project): unambiguous, no round-trip needed;
/// * `project`: validated against the live catalog (`preflight_project` rules);
/// * neither: a node serving more than one project would reject the task, so
///   refuse here with a copy-paste retry command instead of a wasted round-trip.
pub async fn preflight_selection(
    client: &Client,
    entry: &AgentEntry,
    project: Option<&str>,
    workspace: Option<&str>,
    message: &str,
) -> Result<()> {
    match preflight_selection_card(client, entry, project, workspace, message).await? {
        Preflight::Ready(_) => Ok(()),
        Preflight::Skipped(reason) => Err(anyhow!("{reason}")),
    }
}

/// Same checks as [`preflight_selection`], returning the card when one had to be
/// fetched (`None` for an explicit workspace, which needs no catalog).
///
/// A node that answers but cannot serve the selector is `Skipped`, so a
/// broadcast can tell "this node does not have the project" apart from "this
/// node is unreachable", which stays an `Err`.
pub async fn preflight_selection_card(
    client: &Client,
    entry: &AgentEntry,
    project: Option<&str>,
    workspace: Option<&str>,
    message: &str,
) -> Result<Preflight> {
    if project.is_none() && workspace.is_some() {
        return Ok(Preflight::Ready(None));
    }
    let card = fetch_card_for_preflight(client, entry).await?;
    match preflight_card(entry, &card, project, message) {
        Ok(()) => Ok(Preflight::Ready(Some(Box::new(card)))),
        Err(err) => Ok(Preflight::Skipped(format!("{err:#}"))),
    }
}

/// Fetch a node's Agent Card with the `[agent]` prefix used by every preflight
/// error, so `--dry-run --workspace` can prove the node answers instead of
/// assuming it does.
pub async fn fetch_card(client: &Client, entry: &AgentEntry) -> Result<crate::a2a::AgentCard> {
    fetch_card_for_preflight(client, entry).await
}

async fn fetch_card_for_preflight(
    client: &Client,
    entry: &AgentEntry,
) -> Result<crate::a2a::AgentCard> {
    let resolved_token = entry.resolve_token(None)?;
    crate::a2a::fetch_agent_card(client, &entry.url, resolved_token.as_deref())
        .await
        .map_err(|err| anyhow!("[{}] cannot fetch Agent Card: {err:#}", entry.id))
}

/// Double-quoted prompt for the retry command, or `None` when the prompt cannot
/// be inlined safely on both PowerShell and POSIX shells. Inside double quotes
/// both shells still expand `$` and PowerShell also treats a backtick as an
/// escape; cmd expands `%`; `!` is a delayed-expansion hazard. Anything
/// containing those (or a quote, backslash, control character, or empty) gets a
/// placeholder instead of a command that behaves differently when pasted.
fn quote_for_retry(message: &str) -> Option<String> {
    let simple = !message
        .chars()
        .any(|c| matches!(c, '"' | '\\' | '`' | '$' | '!' | '%') || c.is_control());
    (!message.is_empty() && simple).then(|| format!("\"{message}\""))
}

fn preflight_card(
    entry: &AgentEntry,
    card: &crate::a2a::AgentCard,
    project: Option<&str>,
    message: &str,
) -> Result<()> {
    use anyhow::bail;

    let runtime = card.runtime.clone().unwrap_or_default();
    let Some(project) = project else {
        // A node on the legacy path (no project-aware dispatch) keeps working as
        // before; only a node that *does* advertise a multi-project catalog is a
        // guaranteed server-side rejection.
        if card.capabilities.project_aware_dispatch && runtime.projects.len() > 1 {
            let names: Vec<&str> = runtime
                .projects
                .iter()
                .map(|candidate| candidate.name.as_str())
                .collect();
            let suggested = runtime
                .projects
                .iter()
                .find(|candidate| candidate.default)
                .or_else(|| runtime.projects.first())
                .map(|candidate| candidate.name.as_str())
                .unwrap_or("PROJECT");
            // Only inline the prompt when it needs no shell quoting. JSON escapes
            // are not PowerShell/bash escapes, so a prompt with quotes,
            // backslashes or control characters is replaced by a placeholder
            // rather than printing a command that cannot be pasted safely.
            let quoted = quote_for_retry(message);
            let prompt_note = if quoted.is_none() {
                " (prompt omitted: contains quotes/backslashes/newlines; re-quote it)"
            } else {
                ""
            };
            bail!(
                "[{}] serves {} projects and requires a workspace/project selector, so a selector-less send is refused by the node before any task is created. Available: {}. Retry: a2a send {}@{} {}{}",
                entry.id,
                runtime.projects.len(),
                names.join(", "),
                suggested,
                entry.id,
                quoted.as_deref().unwrap_or("<your prompt>"),
                prompt_note
            );
        }
        return Ok(());
    };

    if !card.capabilities.project_aware_dispatch {
        let default_project = runtime
            .default_project
            .clone()
            .unwrap_or_else(|| "its default project".to_string());
        bail!(
            "[{}] node is not project-aware (version {}), so `project` is ignored and the task would run in `{}`. Upgrade the node, or drop the project selector.",
            entry.id,
            card.version,
            default_project
        );
    }

    let matches: Vec<&crate::a2a::ProjectRef> = runtime
        .projects
        .iter()
        .filter(|candidate| candidate.name.eq_ignore_ascii_case(project) || candidate.id == project)
        .collect();
    if matches.len() > 1 {
        // The node's own resolver treats a duplicate name as an error instead of
        // picking the default clone, so the client must not green-light it either.
        bail!(
            "[{}] {}",
            entry.id,
            crate::project::ambiguous_selector_message(project, matches.len())
        );
    }
    if matches.is_empty() {
        let names: Vec<&str> = runtime
            .projects
            .iter()
            .map(|candidate| candidate.name.as_str())
            .collect();
        bail!(
            "[{}] does not serve project `{}`. Available: {}",
            entry.id,
            project,
            if names.is_empty() {
                "(none)".to_string()
            } else {
                names.join(", ")
            }
        );
    }
    Ok(())
}

/// Pending peers are visible in listings but never receive tasks.
pub fn pending_message(entry: &AgentEntry) -> String {
    format!(
        "[{}] is pending operator approval; run `a2a peers approve {}` on this machine",
        entry.id, entry.id
    )
}

/// Outcome of one target during a broadcast.
#[derive(Debug, Clone)]
pub enum SendOutcome {
    /// The node accepted the task; the value is the rendered result.
    Accepted(String),
    /// The node answered but does not serve this selector/project.
    Skipped(String),
    /// Unknown agent, unreachable node, or a server error.
    Failed(String),
}

/// Send to one target and classify the result instead of collapsing everything
/// into an error string, so `send all` / `broadcast_task` can report skipped
/// targets without pretending they failed.
pub async fn send_classified(
    client: &Client,
    entry: &AgentEntry,
    message: &str,
    async_mode: bool,
    attach_git_diff: bool,
    overrides: &SendOverrides,
) -> SendOutcome {
    if entry.pending {
        return SendOutcome::Skipped(pending_message(entry));
    }
    let preflight = preflight_selection_card(
        client,
        entry,
        overrides.project.as_deref(),
        overrides.workspace.as_deref(),
        message,
    )
    .await;
    match preflight {
        Ok(Preflight::Skipped(reason)) => SendOutcome::Skipped(reason),
        Ok(Preflight::Ready(_)) => {
            match send_preflighted(
                client,
                entry,
                message,
                async_mode,
                attach_git_diff,
                overrides,
            )
            .await
            {
                Ok((_, output)) => SendOutcome::Accepted(output),
                Err(err) => classify_send_error(err),
            }
        }
        Err(err) => classify_send_error(err),
    }
}

/// A routing refusal (unknown/ambiguous project, unresolved target, legacy
/// node) is a skip in a broadcast, not a broken node; anything else failed.
/// Older nodes send no code, so the text remains the fallback.
fn classify_send_error(err: anyhow::Error) -> SendOutcome {
    if let Some(rpc) = err.downcast_ref::<crate::a2a::RpcError>()
        && let Some(code) = rpc.code.as_deref()
        && crate::a2a::is_routing_refusal(code)
    {
        let mut reason = rpc.to_string();
        // Old nodes may put candidates only in the message; new ones send them as
        // a list. Append the list only when the prose lacks it.
        if !rpc.available.is_empty() && !reason.to_ascii_lowercase().contains("available") {
            reason.push_str(&format!(" (available: {})", rpc.available.join(", ")));
        }
        return SendOutcome::Skipped(reason);
    }
    SendOutcome::Failed(format!("{err:#}"))
}

/// Machine shape shared by `send all --json` and the MCP broadcast summary:
/// accepted targets, targets the node refused (`skipped`), and targets that
/// could not be reached (`failed`), so a partial fleet is not reported as a
/// total failure.
pub fn broadcast_report(outcomes: &[(String, SendOutcome)], worker_errors: &[String]) -> Value {
    let mut accepted = Vec::new();
    let mut skipped = Vec::new();
    let mut failed = Vec::new();
    for (agent, outcome) in outcomes {
        match outcome {
            SendOutcome::Accepted(output) => {
                accepted.push(json!({ "agent": agent, "output": output }))
            }
            SendOutcome::Skipped(reason) => {
                skipped.push(json!({ "agent": agent, "reason": reason }))
            }
            SendOutcome::Failed(error) => failed.push(json!({ "agent": agent, "error": error })),
        }
    }
    json!({
        "ok": !accepted.is_empty(),
        "accepted": accepted,
        "skipped": skipped,
        "failed": failed,
        "worker_errors": worker_errors,
    })
}

/// `1` only when nothing was accepted; a broadcast that reached at least one
/// node did its job even if other nodes do not serve the selector.
pub fn broadcast_exit_code(report: &Value) -> i32 {
    let accepted = report["accepted"].as_array().map_or(0, Vec::len);
    if accepted == 0 { 1 } else { 0 }
}

/// Text plus the MCP tool error flag, both derived from the same report. The
/// flag must come from `broadcast_exit_code`: comparing `report["accepted"]` to
/// `0` compares an array to a number and is silently always false.
fn broadcast_tool_result(report: &Value) -> (String, bool) {
    (
        render_broadcast_text(report),
        broadcast_exit_code(report) != 0,
    )
}

/// Human summary: counts first, then one section per target.
pub fn render_broadcast_text(report: &Value) -> String {
    let count = |key: &str| report[key].as_array().map_or(0, Vec::len);
    let mut out = format!(
        "accepted={} skipped={} failed={}",
        count("accepted"),
        count("skipped"),
        count("failed")
    );
    for entry in report["accepted"].as_array().into_iter().flatten() {
        if let Some(output) = entry["output"].as_str() {
            out.push_str("\n\n---\n\n");
            out.push_str(output);
        }
    }
    for entry in report["skipped"].as_array().into_iter().flatten() {
        let agent = entry["agent"].as_str().unwrap_or("?");
        let reason = entry["reason"].as_str().unwrap_or("skipped");
        out.push_str(&format!("\n\n[{agent}] skipped: {reason}"));
    }
    for entry in report["failed"].as_array().into_iter().flatten() {
        let agent = entry["agent"].as_str().unwrap_or("?");
        let error = entry["error"].as_str().unwrap_or("failed");
        out.push_str(&format!("\n\n[{agent}] failed: {error}"));
    }
    for error in report["worker_errors"].as_array().into_iter().flatten() {
        if let Some(error) = error.as_str() {
            out.push_str(&format!("\n\nbroadcast worker failed: {error}"));
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct AutoRouteCandidate {
    pub entry: AgentEntry,
    pub card: crate::a2a::AgentCard,
    pub provider: String,
    pub busy: bool,
    pub load: usize,
    pub latency_ms: u128,
    pub version_matches: bool,
}

#[derive(Debug, Clone)]
pub struct AutoRoutePlan {
    pub ranked: Vec<AutoRouteCandidate>,
    pub skipped: Vec<(String, String)>,
}

/// Probe only configured, approved (`!pending`) peers in `registry`, filter by
/// `project`, requested `mode`, and optional `providers`, and rank candidates:
/// `!busy` -> lowest `active_tasks + queued_tasks` -> lowest probe latency ->
/// matching version -> stable `id` tie-breaker.
pub async fn plan_auto_route(
    client: &Client,
    registry: &AgentRegistry,
    overrides: &SendOverrides,
    providers: &[String],
) -> Result<AutoRoutePlan> {
    let requested_mode = match overrides.mode.as_deref() {
        Some(raw) => Some(crate::adapters::ExecutionMode::parse_mode(raw)?),
        None => None,
    };
    let normalized_providers: Vec<String> = providers
        .iter()
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();

    let mut skipped: Vec<(String, String)> = Vec::new();
    let mut set = JoinSet::new();
    for entry in registry.agents.iter().cloned() {
        if entry.pending {
            skipped.push((entry.id.clone(), "pending approval".to_string()));
            continue;
        }
        let client = client.clone();
        set.spawn(async move {
            let start = std::time::Instant::now();
            let res = fetch_card(&client, &entry).await;
            let latency_ms = start.elapsed().as_millis();
            (entry, latency_ms, res)
        });
    }

    let local_version = env!("CARGO_PKG_VERSION");
    let mut ranked: Vec<AutoRouteCandidate> = Vec::new();
    while let Some(joined) = set.join_next().await {
        let Ok((entry, latency_ms, res)) = joined else {
            continue;
        };
        let card = match res {
            Ok(card) => card,
            Err(err) => {
                skipped.push((entry.id.clone(), format!("offline ({err:#})")));
                continue;
            }
        };

        if (overrides.project.is_some()
            || (overrides.workspace.is_none()
                && card.capabilities.project_aware_dispatch
                && card.runtime.as_ref().is_some_and(|r| r.projects.len() > 1)))
            && let Err(err) = preflight_card(&entry, &card, overrides.project.as_deref(), "")
        {
            skipped.push((entry.id.clone(), format!("{err:#}")));
            continue;
        }

        let provider = card
            .capabilities
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(entry.role.as_str())
            .to_ascii_lowercase();

        if !normalized_providers.is_empty() && !normalized_providers.iter().any(|p| p == &provider)
        {
            skipped.push((
                entry.id.clone(),
                format!("provider `{provider}` not in filter"),
            ));
            continue;
        }

        if let Some(req_mode) = requested_mode {
            if !card.capabilities.supported_modes.is_empty()
                && !card
                    .capabilities
                    .supported_modes
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(req_mode.as_str()))
            {
                skipped.push((
                    entry.id.clone(),
                    format!("mode `{}` unsupported", req_mode.as_str()),
                ));
                continue;
            }
            if let Some(max_raw) = card.capabilities.max_permission_mode.as_deref()
                && let Ok(max_mode) = crate::adapters::ExecutionMode::parse_mode(max_raw)
                && req_mode.exceeds(max_mode)
            {
                skipped.push((
                    entry.id.clone(),
                    format!(
                        "mode `{}` exceeds max `{}`",
                        req_mode.as_str(),
                        max_mode.as_str()
                    ),
                ));
                continue;
            }
        }

        let rt = card.runtime.as_ref();
        let busy = rt.is_some_and(|r| r.busy);
        let load = rt.map_or(0, |r| r.active_tasks + r.queued_tasks);
        let version_matches = card.version == local_version;
        ranked.push(AutoRouteCandidate {
            entry,
            card,
            provider,
            busy,
            load,
            latency_ms,
            version_matches,
        });
    }

    ranked.sort_by(|a, b| {
        a.busy
            .cmp(&b.busy)
            .then_with(|| a.load.cmp(&b.load))
            .then_with(|| a.latency_ms.cmp(&b.latency_ms))
            .then_with(|| b.version_matches.cmp(&a.version_matches))
            .then_with(|| a.entry.id.cmp(&b.entry.id))
    });
    skipped.sort_by(|a, b| a.0.cmp(&b.0));

    Ok(AutoRoutePlan { ranked, skipped })
}

fn is_upstream_rate_limited_result(result: &Value) -> bool {
    let state = result
        .get("status")
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if state != "failed" {
        return false;
    }
    let text = extract_result_text(result);
    text.contains(crate::a2a::ERR_UPSTREAM_RATE_LIMITED)
        || crate::adapters::runner::is_rate_limit_message(&text)
}

/// Dispatch a prompt using smart auto-routing (`send auto` / `send project@auto` / MCP `auto`).
/// When `fallback` is `true`, retries the next ranked peer if the selected peer fails due to
/// upstream LLM rate limiting (`429` / `UPSTREAM_RATE_LIMITED`).
#[allow(clippy::too_many_arguments)]
pub async fn send_auto_routed(
    client: &Client,
    registry: &AgentRegistry,
    message: &str,
    async_mode: bool,
    attach_git_diff: bool,
    overrides: &SendOverrides,
    providers: &[String],
    fallback: bool,
) -> Result<String> {
    let (agent_id, _task, rendered, banner) = send_auto_routed_raw(
        client,
        registry,
        message,
        async_mode,
        attach_git_diff,
        overrides,
        providers,
        fallback,
    )
    .await?;
    match banner {
        Some(b) => Ok(format!("{b} {rendered}")),
        None => Ok(format!("[auto -> {agent_id}] {rendered}")),
    }
}

/// Same as [`send_auto_routed`], returning `(selected_agent_id, task_json, rendered_text, optional_banner)`
/// so CLI `--watch`, `--patch`, and `--json` have the selected peer and `task_id`.
#[allow(clippy::too_many_arguments)]
pub async fn send_auto_routed_raw(
    client: &Client,
    registry: &AgentRegistry,
    message: &str,
    async_mode: bool,
    attach_git_diff: bool,
    overrides: &SendOverrides,
    providers: &[String],
    fallback: bool,
) -> Result<(String, Value, String, Option<String>)> {
    let plan = plan_auto_route(client, registry, overrides, providers).await?;
    if plan.ranked.is_empty() {
        let reasons: Vec<String> = plan
            .skipped
            .iter()
            .map(|(id, r)| format!("{id}: {r}"))
            .collect();
        anyhow::bail!(
            "auto-route found 0 eligible peers (skipped: {})",
            if reasons.is_empty() {
                "none configured".to_string()
            } else {
                reasons.join("; ")
            }
        );
    }

    let mut skipped_429: Vec<String> = Vec::new();
    let total = plan.ranked.len();
    for (idx, candidate) in plan.ranked.iter().enumerate() {
        let (result, rendered) = send_message_to_entry_raw(
            client,
            &candidate.entry,
            message,
            async_mode,
            attach_git_diff,
            overrides,
        )
        .await?;

        let rate_limited = !async_mode && is_upstream_rate_limited_result(&result);
        if rate_limited && fallback && idx + 1 < total {
            skipped_429.push(candidate.entry.id.clone());
            continue;
        }
        if rate_limited && fallback {
            skipped_429.push(candidate.entry.id.clone());
            anyhow::bail!(
                "auto-route failed: all {total} candidate(s) rate-limited (429): {}",
                skipped_429.join(", ")
            );
        }

        let banner = if skipped_429.is_empty() {
            format!("[auto -> {}]", candidate.entry.id)
        } else {
            format!(
                "[auto -> {}; skipped 429: {}]",
                candidate.entry.id,
                skipped_429.join(", ")
            )
        };
        return Ok((candidate.entry.id.clone(), result, rendered, Some(banner)));
    }

    anyhow::bail!("auto-route exhausted all candidates")
}

pub async fn send_message_to_entry(
    client: &Client,
    entry: &AgentEntry,
    message: &str,
    async_mode: bool,
    attach_git_diff: bool,
    overrides: &SendOverrides,
) -> Result<String> {
    let (_, rendered) = send_message_to_entry_raw(
        client,
        entry,
        message,
        async_mode,
        attach_git_diff,
        overrides,
    )
    .await?;
    Ok(rendered)
}

pub async fn send_message_to_entry_raw(
    client: &Client,
    entry: &AgentEntry,
    message: &str,
    async_mode: bool,
    attach_git_diff: bool,
    overrides: &SendOverrides,
) -> Result<(Value, String)> {
    if entry.pending {
        bail!("{}", pending_message(entry));
    }
    preflight_selection(
        client,
        entry,
        overrides.project.as_deref(),
        overrides.workspace.as_deref(),
        message,
    )
    .await?;
    send_preflighted(
        client,
        entry,
        message,
        async_mode,
        attach_git_diff,
        overrides,
    )
    .await
}

/// The `message/send` call itself, after the selector preflight passed.
async fn send_preflighted(
    client: &Client,
    entry: &AgentEntry,
    message: &str,
    async_mode: bool,
    attach_git_diff: bool,
    overrides: &SendOverrides,
) -> Result<(Value, String)> {
    let mut configuration = json!({
        "blocking": !async_mode,
        "attachGitDiff": attach_git_diff
    });
    if let Some(session_id) = overrides.session_id.as_deref()
        && let Some(object) = configuration.as_object_mut()
    {
        object.insert("sessionId".to_string(), json!(session_id));
    }
    if let Some(workspace) = overrides.workspace.as_deref()
        && let Some(object) = configuration.as_object_mut()
    {
        object.insert("workspace".to_string(), json!(workspace));
    }
    if let Some(project) = overrides.project.as_deref()
        && let Some(object) = configuration.as_object_mut()
    {
        object.insert("project".to_string(), json!(project));
    }
    if let Some(worktree) = overrides.worktree.as_deref()
        && let Some(object) = configuration.as_object_mut()
    {
        object.insert("worktree".to_string(), json!(worktree));
    }
    if let Some(mode) = overrides.mode.as_deref()
        && let Some(object) = configuration.as_object_mut()
    {
        object.insert("mode".to_string(), json!(mode));
    }
    if let Some(timeout_secs) = overrides.timeout_secs
        && let Some(object) = configuration.as_object_mut()
    {
        object.insert("timeoutSecs".to_string(), json!(timeout_secs));
    }
    let params = json!({
        "message": {
            "role": "user",
            "parts": [{ "kind": "text", "text": message }],
            "messageId": Uuid::new_v4().simple().to_string(),
        },
        "configuration": configuration
    });
    let resolved_token = entry.resolve_token(None)?;
    let result = rpc_call(
        client,
        &entry.url,
        resolved_token.as_deref(),
        "message/send",
        params,
    )
    .await?;

    if async_mode {
        let task_id = result
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let state = result
            .get("status")
            .and_then(|s| s.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("working");
        let text = format!(
            "[{}] Task submitted (task_id: {}, state: {})",
            entry.id, task_id, state
        );
        return Ok((result, text));
    }

    let text = format!("[{}] {}", entry.id, extract_result_text(&result));
    Ok((result, text))
}

/// Default wait budget for `wait_task`/`wait_tasks` (kept below the MCP host's 3m hard stop).
pub const WAIT_DEFAULT_TIMEOUT_SECS: u64 = 120;

/// Fast last-chance `tasks/get` used to render a meaningful partial state on timeout.
const WAIT_QUICK_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

fn task_state_str(task: &Value) -> &str {
    task.get("status")
        .and_then(|status| status.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
}

/// Latest human-readable detail: the status message, else the last activity summary.
pub(crate) fn last_message_text(task: &Value) -> String {
    let status_text = task
        .get("status")
        .and_then(|status| status.get("message"))
        .and_then(|message| message.get("parts"))
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter_map(|part| part.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    if !status_text.trim().is_empty() {
        return status_text;
    }
    task.get("events")
        .and_then(Value::as_array)
        .and_then(|events| events.last())
        .and_then(|event| event.get("summary"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// A task is partial when the wait deadline elapsed before it reached a terminal state.
pub(crate) fn is_partial_task(task: &Value) -> bool {
    task.get("partial")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || !is_terminal_state_str(task_state_str(task))
}

/// Build the explicit partial-state task returned when `timeout_secs` elapses first.
///
/// Never masquerades as `completed` or a vague `error`: the real last-seen state and the
/// newest message are preserved so orchestrators know the task is still running.
pub(crate) fn partial_task_json(
    agent_id: &str,
    task_id: &str,
    snapshot: Option<&Value>,
    waited_secs: u64,
) -> Value {
    let state = snapshot
        .map(task_state_str)
        .filter(|state| !state.is_empty() && *state != "unknown")
        .unwrap_or("working");
    json!({
        "id": task_id,
        "kind": "task",
        "agent_id": agent_id,
        "status": { "state": state },
        "partial": true,
        "last_message": snapshot.map(last_message_text).unwrap_or_default(),
        "waited_secs": waited_secs,
    })
}

/// One fast `tasks/get` (3s cap) used only when a wait deadline expires.
pub(crate) async fn quick_task_snapshot(
    client: &Client,
    entry: &AgentEntry,
    task_id: &str,
) -> Option<Value> {
    let resolved_token = entry.resolve_token(None).ok()?;
    match tokio::time::timeout(
        WAIT_QUICK_LOOKUP_TIMEOUT,
        rpc_call(
            client,
            &entry.url,
            resolved_token.as_deref(),
            "tasks/get",
            json!({ "id": task_id }),
        ),
    )
    .await
    {
        Ok(Ok(value)) => Some(value),
        _ => None,
    }
}

pub async fn wait_for_task(
    client: &Client,
    entry: &AgentEntry,
    task_id: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + timeout;
    let interval = poll_interval.max(Duration::from_millis(10));

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Ok(partial_task_json(
                &entry.id,
                task_id,
                None,
                timeout.as_secs(),
            ));
        }

        let resolved_token = entry.resolve_token(None)?;
        let task = match tokio::time::timeout(
            remaining,
            rpc_call(
                client,
                &entry.url,
                resolved_token.as_deref(),
                "tasks/get",
                json!({ "id": task_id }),
            ),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                // Deadline hit while the last poll was in flight: report partial, not an error.
                return Ok(partial_task_json(
                    &entry.id,
                    task_id,
                    None,
                    timeout.as_secs(),
                ));
            }
        };

        let state = task_state_str(&task);
        if is_terminal_state_str(state) {
            return Ok(task);
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Ok(partial_task_json(
                &entry.id,
                task_id,
                Some(&task),
                timeout.as_secs(),
            ));
        }
        tokio::time::sleep(interval.min(remaining)).await;
    }
}

/// Wait for one task using realtime streaming, falling back to `tasks/get` polling.
///
/// - `iroh://` peers use `op = "subscribe"` length-prefixed frames.
/// - `http(s)://` peers use the SSE endpoint.
/// - Older peers (400 / 404 on those routes) transparently fall back to polling.
pub async fn wait_for_task_streaming(
    client: &Client,
    entry: &AgentEntry,
    task_id: &str,
    timeout: Duration,
    poll_interval: Duration,
    progress: Option<&ProgressEmitter>,
) -> Result<Value> {
    let timeout_secs = timeout.as_secs().max(1);
    let poll_ms = u64::try_from(poll_interval.as_millis())
        .unwrap_or(u64::MAX)
        .max(10);

    if crate::iroh_transport::is_iroh_url(&entry.url) {
        let agent_id = entry.id.clone();
        let resolved_token = entry.resolve_token(None)?;
        let streamed = tokio::time::timeout(
            timeout,
            crate::iroh_transport::subscribe_task(
                &entry.url,
                resolved_token.as_deref(),
                task_id,
                None,
                |task| {
                    if let Some(progress) = progress
                        && let Ok(value) = serde_json::to_value(task)
                    {
                        progress.emit(format!(
                            "[{agent_id}] {}",
                            progress_message_for_task(&value)
                        ));
                    }
                },
            ),
        )
        .await;

        return match streamed {
            Ok(Ok(task)) => Ok(serde_json::to_value(task)?),
            Ok(Err(err)) if crate::iroh_transport::is_subscribe_unsupported(&err) => {
                wait_for_task(client, entry, task_id, timeout, poll_interval).await
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Ok(partial_task_json(
                &entry.id,
                task_id,
                quick_task_snapshot(client, entry, task_id).await.as_ref(),
                timeout_secs,
            )),
        };
    }

    let agent_id = entry.id.clone();
    let sse_result =
        crate::sse::watch_task_sse(client, entry, task_id, poll_ms, timeout_secs, |task| {
            if let Some(progress) = progress {
                progress.emit(format!("[{agent_id}] {}", progress_message_for_task(task)));
            }
        })
        .await;

    match sse_result {
        Ok(task) => Ok(task),
        Err(err) => {
            // Peers without the SSE route (or a transient stream failure) still answer tasks/get.
            let fallback = wait_for_task(client, entry, task_id, timeout, poll_interval).await;
            if fallback.is_err() {
                tracing::debug!(
                    "SSE wait failed for `{}` task `{task_id}` ({err:#}); polling also failed",
                    entry.id
                );
            }
            fallback
        }
    }
}

/// Wait for several tasks at once (`mode = "all" | "any"`), returning a rendered JSON summary.
pub(crate) async fn wait_tasks_multi(
    client: &Client,
    registry: &AgentRegistry,
    tasks: &[(String, String)],
    mode: &str,
    timeout: Duration,
    progress: Option<&ProgressEmitter>,
) -> (String, bool) {
    if tasks.is_empty() {
        return (
            "Missing required argument `tasks` (empty list)".to_string(),
            true,
        );
    }
    let wait_all = mode != "any";

    let mut set = JoinSet::new();
    for (idx, (agent_id, task_id)) in tasks.iter().cloned().enumerate() {
        let client = client.clone();
        let entry = registry.find(&agent_id).cloned();
        let progress = progress.cloned();
        set.spawn(async move {
            let Some(entry) = entry else {
                return (
                    idx,
                    agent_id.clone(),
                    task_id,
                    Err(anyhow!("Unknown agent_id `{agent_id}`")),
                );
            };
            let res = wait_for_task_streaming(
                &client,
                &entry,
                &task_id,
                timeout,
                Duration::from_secs(1),
                progress.as_ref(),
            )
            .await;
            (idx, agent_id, task_id, res)
        });
    }

    let render_result = |agent_id: &str, task_id: &str, result: &Result<Value>| match result {
        Ok(task) => {
            let state = task_state_str(task);
            if is_partial_task(task) {
                json!({
                    "agent_id": agent_id,
                    "task_id": task_id,
                    "state": state,
                    "partial": true,
                    "last_message": last_message_text(task),
                    "waited_secs": task.get("waited_secs").and_then(Value::as_u64).unwrap_or(timeout.as_secs()),
                })
            } else {
                let mut payload = json!({
                    "agent_id": agent_id,
                    "task_id": task_id,
                    "state": state,
                    "partial": false,
                    "output": extract_result_text(task),
                });
                if let Some(usage) = task.get("usage")
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.insert("usage".to_string(), usage.clone());
                }
                payload
            }
        }
        Err(err) => json!({
            "agent_id": agent_id,
            "task_id": task_id,
            "state": "error",
            "error": format!("{err:#}"),
        }),
    };

    if !wait_all {
        let first = set.join_next().await;
        set.abort_all();
        return match first {
            Some(Ok((winner_idx, agent_id, task_id, result))) => {
                let failed = result.is_err();
                let winner_partial = result.as_ref().map(is_partial_task).unwrap_or(false);
                let remaining: Vec<Value> = tasks
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| *idx != winner_idx)
                    .map(|(_, (agent_id, task_id))| {
                        json!({
                            "agent_id": agent_id,
                            "task_id": task_id,
                            "state": "still_running",
                            "partial": true,
                        })
                    })
                    .collect();
                let partial = winner_partial || !remaining.is_empty();
                let body = json!({
                    "mode": "any",
                    "partial": partial,
                    "completed": render_result(&agent_id, &task_id, &result),
                    "remaining": remaining,
                });
                (
                    serde_json::to_string_pretty(&body).unwrap_or_else(|_| body.to_string()),
                    failed,
                )
            }
            Some(Err(join_err)) => (
                format!("wait_tasks worker failed before any task finished: {join_err}"),
                true,
            ),
            None => ("No tasks to wait for.".to_string(), true),
        };
    }

    let mut results: Vec<Value> = vec![Value::Null; tasks.len()];
    let mut failures = 0usize;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((idx, agent_id, task_id, result)) => {
                if result.is_err() {
                    failures += 1;
                }
                results[idx] = render_result(&agent_id, &task_id, &result);
            }
            Err(join_err) => {
                failures += 1;
                results.push(json!({
                    "state": "error",
                    "error": format!("wait_tasks worker panicked or was cancelled: {join_err}"),
                }));
            }
        }
    }
    let partial = results
        .iter()
        .any(|item| item.get("partial").and_then(Value::as_bool) == Some(true));
    let body = json!({ "mode": "all", "partial": partial, "results": results });
    (
        serde_json::to_string_pretty(&body).unwrap_or_else(|_| body.to_string()),
        failures == tasks.len(),
    )
}

/// Convenience wrapper used by the CLI/tests; the stdio bridge uses the progress-aware variant.
#[allow(dead_code)]
pub(crate) async fn handle_tool_call(
    cli_ca_cert: Option<&Path>,
    insecure: bool,
    config_path: &Path,
    name: &str,
    args: &Value,
) -> (String, bool) {
    handle_tool_call_with_progress(cli_ca_cert, insecure, config_path, name, args, None).await
}

/// Aborts the heartbeat task when the tool call returns (including on early return).
struct HeartbeatGuard(AbortHandle);

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn handle_tool_call_with_progress(
    cli_ca_cert: Option<&Path>,
    insecure: bool,
    config_path: &Path,
    name: &str,
    args: &Value,
    progress: Option<&ProgressEmitter>,
) -> (String, bool) {
    let registry = match AgentRegistry::load(config_path) {
        Ok(r) => r,
        Err(err) => return (format!("Failed to load agents config: {err:#}"), true),
    };

    let effective_ca = registry.effective_ca_cert(cli_ca_cert);
    // Waiting tools stream for as long as the caller asked; the per-call deadline is
    // enforced by the stream/poll loops, so the HTTP client must not cut them short.
    let timeout = if name == "discover_agents" {
        Duration::from_secs(5)
    } else if matches!(name, "wait_task" | "wait_tasks") {
        Duration::from_secs(3600)
    } else {
        Duration::from_secs(300)
    };
    let client = match build_http_client(timeout, effective_ca.as_deref(), insecure) {
        Ok(c) => c,
        Err(err) => return (format!("Failed to build HTTP client: {err:#}"), true),
    };

    // Heartbeat keeps `progressToken` clients informed during silent stretches (10 s cadence).
    let _heartbeat = matches!(name, "wait_task" | "wait_tasks")
        .then(|| progress.cloned())
        .flatten()
        .map(|progress| {
            let handle = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    progress.emit("still working…");
                }
            });
            HeartbeatGuard(handle.abort_handle())
        });

    match name {
        "discover_agents" => {
            let result = discover_agents_json(&client, &registry).await;
            (
                serde_json::to_string_pretty(&result).unwrap_or_else(|_| result.to_string()),
                false,
            )
        }
        "send_to_agent" => {
            let Some(agent_id) = args.get("agent_id").and_then(Value::as_str) else {
                return ("Missing required argument `agent_id`".to_string(), true);
            };
            let Some(message) = args.get("message").and_then(Value::as_str) else {
                return ("Missing required argument `message`".to_string(), true);
            };
            let async_mode = args
                .get("async_mode")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let attach_git_diff = args
                .get("attach_git_diff")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let overrides = SendOverrides {
                session_id: args
                    .get("session_id")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                project: args
                    .get("project")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                workspace: args
                    .get("workspace")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                worktree: args
                    .get("worktree")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                mode: args
                    .get("mode")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string),
                timeout_secs: args.get("timeout_secs").and_then(Value::as_u64),
            };

            let providers: Vec<String> = args
                .get("providers")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let fallback = args
                .get("fallback")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            if agent_id.eq_ignore_ascii_case("auto") {
                return match send_auto_routed(
                    &client,
                    &registry,
                    message,
                    async_mode,
                    attach_git_diff,
                    &overrides,
                    &providers,
                    fallback,
                )
                .await
                {
                    Ok(text) => (text, false),
                    Err(err) => (format!("[auto] A2A error: {err:#}"), true),
                };
            }

            let Some(entry) = registry.find(agent_id) else {
                let ids: Vec<&str> = registry.agents.iter().map(|a| a.id.as_str()).collect();
                return (
                    format!(
                        "Unknown agent_id `{agent_id}`. Available: {}",
                        ids.join(", ")
                    ),
                    true,
                );
            };

            match send_message_to_entry(
                &client,
                entry,
                message,
                async_mode,
                attach_git_diff,
                &overrides,
            )
            .await
            {
                Ok(text) => (text, false),
                Err(err) => (format!("[{agent_id}] A2A error: {err:#}"), true),
            }
        }
        "get_task_status" => {
            let Some(agent_id) = args.get("agent_id").and_then(Value::as_str) else {
                return ("Missing required argument `agent_id`".to_string(), true);
            };
            let Some(task_id) = args.get("task_id").and_then(Value::as_str) else {
                return ("Missing required argument `task_id`".to_string(), true);
            };
            let Some(entry) = registry.find(agent_id) else {
                return (format!("Unknown agent_id `{agent_id}`"), true);
            };
            let resolved_token = match registry.resolve_entry_token(entry) {
                Ok(tok) => tok,
                Err(err) => return (format!("[{agent_id}] token error: {err:#}"), true),
            };
            match rpc_call(
                &client,
                &entry.url,
                resolved_token.as_deref(),
                "tasks/get",
                json!({ "id": task_id }),
            )
            .await
            {
                Ok(val) => (
                    serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()),
                    false,
                ),
                Err(err) => (format!("[{agent_id}] tasks/get error: {err:#}"), true),
            }
        }
        "wait_task" => {
            let Some(agent_id) = args.get("agent_id").and_then(Value::as_str) else {
                return ("Missing required argument `agent_id`".to_string(), true);
            };
            let Some(task_id) = args.get("task_id").and_then(Value::as_str) else {
                return ("Missing required argument `task_id`".to_string(), true);
            };
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(WAIT_DEFAULT_TIMEOUT_SECS);
            let poll_ms = args.get("poll_ms").and_then(Value::as_u64).unwrap_or(1000);

            let Some(entry) = registry.find(agent_id) else {
                let ids: Vec<&str> = registry.agents.iter().map(|a| a.id.as_str()).collect();
                return (
                    format!(
                        "Unknown agent_id `{agent_id}`. Available: {}",
                        ids.join(", ")
                    ),
                    true,
                );
            };
            match wait_for_task_streaming(
                &client,
                entry,
                task_id,
                Duration::from_secs(timeout_secs),
                Duration::from_millis(poll_ms),
                progress,
            )
            .await
            {
                Ok(task) => {
                    let state = task_state_str(&task);
                    if is_partial_task(&task) {
                        // Explicit partial contract: task is still running, never "completed"/"error".
                        let body = json!({
                            "agent_id": agent_id,
                            "task_id": task_id,
                            "state": state,
                            "partial": true,
                            "last_message": last_message_text(&task),
                            "waited_secs": task.get("waited_secs").and_then(Value::as_u64).unwrap_or(timeout_secs),
                        });
                        (
                            serde_json::to_string_pretty(&body)
                                .unwrap_or_else(|_| body.to_string()),
                            false,
                        )
                    } else {
                        let rendered = extract_result_text(&task);
                        let artifact_names: Vec<&str> = task
                            .get("artifacts")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|a| a.get("name").and_then(Value::as_str))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let meta = json!({
                            "agent_id": agent_id,
                            "task_id": task_id,
                            "state": state,
                            "artifacts": artifact_names,
                            "usage": task.get("usage").cloned().unwrap_or(Value::Null),
                        });
                        (
                            format!("[{agent_id}] ({state}) {rendered}\n[meta] {meta}"),
                            false,
                        )
                    }
                }
                Err(err) => (format!("[{agent_id}] wait_task error: {err:#}"), true),
            }
        }
        "wait_tasks" => {
            let Some(list) = args.get("tasks").and_then(Value::as_array) else {
                return ("Missing required argument `tasks`".to_string(), true);
            };
            let mut tasks: Vec<(String, String)> = Vec::new();
            for item in list {
                let Some(agent_id) = item.get("agent_id").and_then(Value::as_str) else {
                    return ("Each task needs `agent_id`".to_string(), true);
                };
                let Some(task_id) = item.get("task_id").and_then(Value::as_str) else {
                    return ("Each task needs `task_id`".to_string(), true);
                };
                tasks.push((agent_id.to_string(), task_id.to_string()));
            }
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("all")
                .trim()
                .to_string();
            if mode != "all" && mode != "any" {
                return (
                    format!("Invalid `mode` `{mode}`: expected \"all\" or \"any\""),
                    true,
                );
            }
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(WAIT_DEFAULT_TIMEOUT_SECS);
            wait_tasks_multi(
                &client,
                &registry,
                &tasks,
                &mode,
                Duration::from_secs(timeout_secs),
                progress,
            )
            .await
        }
        "list_tasks" => {
            let Some(agent_id) = args.get("agent_id").and_then(Value::as_str) else {
                return ("Missing required argument `agent_id`".to_string(), true);
            };
            let mut params_map = serde_json::Map::new();
            if let Some(limit) = args.get("limit").and_then(Value::as_u64) {
                params_map.insert("limit".to_string(), json!(limit));
            }
            if let Some(project) = args
                .get("project")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                params_map.insert("project".to_string(), json!(project));
            }
            let params = Value::Object(params_map);

            if agent_id.eq_ignore_ascii_case("all") {
                let source_dir = registry.source_dir.clone();
                let mut set = JoinSet::new();
                for (idx, entry) in registry
                    .agents
                    .iter()
                    .filter(|e| !e.pending)
                    .cloned()
                    .enumerate()
                {
                    let client = client.clone();
                    let params = params.clone();
                    let source_dir = source_dir.clone();
                    set.spawn(async move {
                        let res = match entry.resolve_token(source_dir.as_deref()) {
                            Ok(tok) => {
                                match rpc_call(
                                    &client,
                                    &entry.url,
                                    tok.as_deref(),
                                    "tasks/list",
                                    params,
                                )
                                .await
                                {
                                    Ok(val) => json!({ "agent_id": entry.id, "tasks": val }),
                                    Err(err) => {
                                        json!({ "agent_id": entry.id, "error": format!("{err:#}") })
                                    }
                                }
                            }
                            Err(err) => {
                                json!({ "agent_id": entry.id, "error": format!("{err:#}") })
                            }
                        };
                        (idx, res)
                    });
                }
                let mut rows: Vec<(usize, Value)> = Vec::new();
                while let Some(joined) = set.join_next().await {
                    if let Ok(item) = joined {
                        rows.push(item);
                    }
                }
                rows.sort_by_key(|(idx, _)| *idx);
                let out = json!({
                    "agents": rows.into_iter().map(|(_, v)| v).collect::<Vec<_>>()
                });
                return (
                    serde_json::to_string_pretty(&out).unwrap_or_else(|_| out.to_string()),
                    false,
                );
            }

            let Some(entry) = registry.find(agent_id) else {
                return (format!("Unknown agent_id `{agent_id}`"), true);
            };
            let resolved_token = match registry.resolve_entry_token(entry) {
                Ok(tok) => tok,
                Err(err) => return (format!("[{agent_id}] token error: {err:#}"), true),
            };
            match rpc_call(
                &client,
                &entry.url,
                resolved_token.as_deref(),
                "tasks/list",
                params,
            )
            .await
            {
                Ok(val) => (
                    serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()),
                    false,
                ),
                Err(err) => (format!("[{agent_id}] tasks/list error: {err:#}"), true),
            }
        }
        "cancel_task" => {
            let Some(agent_id) = args.get("agent_id").and_then(Value::as_str) else {
                return ("Missing required argument `agent_id`".to_string(), true);
            };
            let Some(task_id) = args.get("task_id").and_then(Value::as_str) else {
                return ("Missing required argument `task_id`".to_string(), true);
            };
            let Some(entry) = registry.find(agent_id) else {
                return (format!("Unknown agent_id `{agent_id}`"), true);
            };
            let resolved_token = match registry.resolve_entry_token(entry) {
                Ok(tok) => tok,
                Err(err) => return (format!("[{agent_id}] token error: {err:#}"), true),
            };
            match rpc_call(
                &client,
                &entry.url,
                resolved_token.as_deref(),
                "tasks/cancel",
                json!({ "id": task_id }),
            )
            .await
            {
                Ok(val) => (
                    serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()),
                    false,
                ),
                Err(err) => (format!("[{agent_id}] tasks/cancel error: {err:#}"), true),
            }
        }
        "patch_task" => {
            let Some(agent_id) = args.get("agent_id").and_then(Value::as_str) else {
                return ("Missing required argument `agent_id`".to_string(), true);
            };
            let Some(task_id) = args.get("task_id").and_then(Value::as_str) else {
                return ("Missing required argument `task_id`".to_string(), true);
            };
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("check")
                .trim()
                .to_ascii_lowercase();
            let apply = match mode.as_str() {
                "check" => false,
                "apply" => true,
                other => {
                    return (
                        format!("Invalid `mode` `{other}`: expected \"check\" or \"apply\""),
                        true,
                    );
                }
            };
            let Some(entry) = registry.find(agent_id) else {
                return (format!("Unknown agent_id `{agent_id}`"), true);
            };
            if entry.pending {
                return (
                    format!(
                        "Agent `{agent_id}` is pending approval; run `a2a peers approve {agent_id}` first"
                    ),
                    true,
                );
            }
            let resolved_token = match registry.resolve_entry_token(entry) {
                Ok(tok) => tok,
                Err(err) => return (format!("[{agent_id}] token error: {err:#}"), true),
            };
            let task = match rpc_call(
                &client,
                &entry.url,
                resolved_token.as_deref(),
                "tasks/get",
                json!({ "id": task_id }),
            )
            .await
            {
                Ok(val) => val,
                Err(err) => return (format!("[{agent_id}] tasks/get error: {err:#}"), true),
            };
            let diff = match crate::patch::extract_git_diff_artifact(&task) {
                Ok(d) => d,
                Err(err) => return (format!("[{agent_id}] patch_task error: {err:#}"), true),
            };
            let repo_dir = args
                .get("repo_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let repo_root = match crate::patch::resolve_git_repo_root(&repo_dir) {
                Ok(r) => r,
                Err(err) => return (format!("patch_task repo error: {err:#}"), true),
            };
            let opts = crate::patch::PatchOptions {
                apply,
                allow_dirty: args
                    .get("allow_dirty")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                allow_binary: args
                    .get("allow_binary")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                allow_gitmodules: args
                    .get("allow_gitmodules")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            };
            match crate::patch::check_or_apply_patch(agent_id, task_id, &diff, &repo_root, &opts) {
                Ok(report) => (
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string()),
                    false,
                ),
                Err(err) => (format!("[{agent_id}] patch_task failed: {err:#}"), true),
            }
        }
        "fleet_doctor" => {
            match crate::collect_fleet_doctor_report(config_path, cli_ca_cert, insecure).await {
                Ok(report) => (
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| report.to_string()),
                    false,
                ),
                Err(err) => (format!("fleet_doctor error: {err:#}"), true),
            }
        }
        "broadcast_task" => {
            let Some(message) = args.get("message").and_then(Value::as_str) else {
                return ("Missing required argument `message`".to_string(), true);
            };
            let async_mode = args
                .get("async_mode")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let attach_git_diff = args
                .get("attach_git_diff")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let filter: Option<Vec<&str>> = args
                .get("agent_ids")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect());

            let targets: Vec<AgentEntry> = registry
                .agents
                .into_iter()
                .filter(|a| match &filter {
                    Some(ids) => ids.contains(&a.id.as_str()),
                    None => true,
                })
                .collect();

            if targets.is_empty() {
                return ("No matching agents found.".to_string(), true);
            }

            let mut set = JoinSet::new();
            let overrides = SendOverrides {
                session_id: None,
                project: args
                    .get("project")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string),
                workspace: args
                    .get("workspace")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string),
                worktree: None,
                mode: args
                    .get("mode")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string),
                timeout_secs: args.get("timeout_secs").and_then(Value::as_u64),
            };
            for (idx, entry) in targets.iter().cloned().enumerate() {
                let client = client.clone();
                let msg = message.to_string();
                let overrides = overrides.clone();
                set.spawn(async move {
                    let outcome = send_classified(
                        &client,
                        &entry,
                        &msg,
                        async_mode,
                        attach_git_diff,
                        &overrides,
                    )
                    .await;
                    (idx, entry.id, outcome)
                });
            }

            let mut outcomes: Vec<Option<(String, SendOutcome)>> =
                (0..targets.len()).map(|_| None).collect();
            let mut worker_errors: Vec<String> = Vec::new();
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok((idx, agent, outcome)) => outcomes[idx] = Some((agent, outcome)),
                    Err(err) => worker_errors.push(format!("broadcast worker failed: {err}")),
                }
            }
            let outcomes: Vec<(String, SendOutcome)> = outcomes
                .into_iter()
                .enumerate()
                .map(|(idx, slot)| {
                    slot.unwrap_or_else(|| {
                        (
                            targets[idx].id.clone(),
                            SendOutcome::Failed("worker did not complete".to_string()),
                        )
                    })
                })
                .collect();
            let report = broadcast_report(&outcomes, &worker_errors);
            let (text, is_error) = broadcast_tool_result(&report);
            (text, is_error)
        }
        other => (format!("Unknown tool: {other}"), true),
    }
}

/// Serve MCP JSON-RPC over stdio.
pub async fn run_mcp_stdio(
    config_path: PathBuf,
    ca_cert: Option<PathBuf>,
    insecure: bool,
) -> Result<()> {
    let reader = BufReader::new(tokio::io::stdin());
    let writer: SharedWriter = Arc::new(Mutex::new(Box::new(tokio::io::stdout())));
    run_mcp_session(reader, writer, config_path, ca_cert, insecure).await
}

/// Serve MCP JSON-RPC on `reader`/`writer`.
///
/// Every `tools/call` runs in its own task so the client can invoke several tools at once
/// and cancel in-flight calls with `notifications/cancelled`. All writes (responses and
/// `notifications/progress`) go through one mutex-guarded writer to keep lines intact.
pub async fn run_mcp_session<R>(
    mut reader: R,
    writer: SharedWriter,
    config_path: PathBuf,
    ca_cert: Option<PathBuf>,
    insecure: bool,
) -> Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let in_flight: Arc<Mutex<HashMap<String, AbortHandle>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut spawned_tasks: JoinSet<()> = JoinSet::new();
    let mut line = String::new();

    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let trimmed = line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let resp = JsonRpcResponse::err(None, -32700, format!("Parse error: {err}"));
                let _ = write_json_line(&writer, &serde_json::to_value(&resp)?).await;
                continue;
            }
        };

        // Notifications get no response, but `notifications/cancelled` must abort the call.
        if req.id.is_none() {
            if req.method == "notifications/cancelled" {
                let target = req
                    .params
                    .get("requestId")
                    .map(|id| jsonrpc_id_key(Some(id)));
                if let Some(key) = target
                    && let Some(handle) = in_flight.lock().await.remove(&key)
                {
                    handle.abort();
                    tracing::debug!("MCP tool call `{key}` cancelled by client");
                }
            }
            continue;
        }

        match req.method.as_str() {
            "tools/call" => {
                let tool_name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let tool_args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let progress_token = req
                    .params
                    .get("_meta")
                    .and_then(|meta| meta.get("progressToken"))
                    .cloned();
                let id_key = jsonrpc_id_key(req.id.as_ref());
                let id_key_task = id_key.clone();
                let id = req.id.clone();

                let writer_task = writer.clone();
                let in_flight_task = in_flight.clone();
                let config_task = config_path.clone();
                let ca_task = ca_cert.clone();
                let progress =
                    progress_token.map(|token| ProgressEmitter::new(writer.clone(), token));

                let abort_handle = spawned_tasks.spawn(async move {
                    let (text, is_error) = handle_tool_call_with_progress(
                        ca_task.as_deref(),
                        insecure,
                        &config_task,
                        &tool_name,
                        &tool_args,
                        progress.as_ref(),
                    )
                    .await;
                    let resp = JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": is_error
                        }),
                    );
                    if let Ok(value) = serde_json::to_value(&resp) {
                        let _ = write_json_line(&writer_task, &value).await;
                    }
                    in_flight_task.lock().await.remove(&id_key_task);
                });
                in_flight.lock().await.insert(id_key, abort_handle);
            }
            other => {
                let resp = match other {
                    "initialize" => JsonRpcResponse::ok(
                        req.id,
                        json!({
                            "protocolVersion": "2024-11-05",
                            "capabilities": { "tools": {} },
                            "serverInfo": {
                                "name": "a2a",
                                "version": env!("CARGO_PKG_VERSION")
                            }
                        }),
                    ),
                    "ping" => JsonRpcResponse::ok(req.id, json!({})),
                    "tools/list" => JsonRpcResponse::ok(req.id, tools_definition()),
                    _ => JsonRpcResponse::err(req.id, -32601, format!("Method not found: {other}")),
                };
                let _ = write_json_line(&writer, &serde_json::to_value(&resp)?).await;
            }
        }
    }

    // stdin closed: drain in-flight tool calls gracefully (e.g. piped batch clients / smoke tests),
    // aborting any stragglers after a grace window so shutdown never hangs indefinitely.
    let drain = async { while spawned_tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(30), drain)
        .await
        .is_err()
    {
        spawned_tasks.abort_all();
    }
    in_flight.lock().await.clear();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broadcast_report_splits_accepted_skipped_failed() {
        let outcomes = vec![
            (
                "a".to_string(),
                SendOutcome::Accepted("[a] done".to_string()),
            ),
            (
                "b".to_string(),
                SendOutcome::Skipped("[b] does not serve project `erp`".to_string()),
            ),
            (
                "c".to_string(),
                SendOutcome::Failed("connection refused".to_string()),
            ),
        ];
        let report = broadcast_report(&outcomes, &["worker 9 panicked".to_string()]);
        assert_eq!(report["ok"], true);
        assert_eq!(report["accepted"].as_array().unwrap().len(), 1);
        assert_eq!(report["skipped"].as_array().unwrap().len(), 1);
        assert_eq!(report["failed"].as_array().unwrap().len(), 1);
        assert_eq!(report["skipped"][0]["agent"], "b");
        assert!(
            report["skipped"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("does not serve")
        );
        assert_eq!(report["worker_errors"][0], "worker 9 panicked");
        assert_eq!(broadcast_exit_code(&report), 0, "one accepted is enough");

        let text = render_broadcast_text(&report);
        assert!(text.starts_with("accepted=1 skipped=1 failed=1"), "{text}");
        assert!(text.contains("[a] done"), "{text}");
        assert!(text.contains("[b] skipped: [b] does not serve"), "{text}");
        assert!(text.contains("[c] failed: connection refused"), "{text}");
        assert!(text.contains("broadcast worker failed: worker 9 panicked"));

        // Nothing accepted -> exit 1 and `ok: false`, skipped still not failure.
        let all_skipped = broadcast_report(
            &[(
                "b".to_string(),
                SendOutcome::Skipped("[b] does not serve project `erp`".to_string()),
            )],
            &[],
        );
        assert_eq!(all_skipped["ok"], false);
        assert_eq!(broadcast_exit_code(&all_skipped), 1);

        // The MCP tool flag must follow the same rule as the CLI exit code.
        // Regression: comparing `report["accepted"] == 0` compares an array to a
        // number, which is always false, so `isError` was never true.
        let (text, is_error) = broadcast_tool_result(&all_skipped);
        assert!(is_error, "all-skipped broadcast must be a tool error");
        assert!(text.starts_with("accepted=0 skipped=1 failed=0"), "{text}");
        let (_, is_error) = broadcast_tool_result(&broadcast_report(
            &[(String::from("a"), SendOutcome::Accepted(String::from("ok")))],
            &[],
        ));
        assert!(!is_error, "one accepted target is a success");
    }

    #[test]
    fn tools_definition_exposes_list_tasks() {
        let tools = tools_definition();
        let list_tasks = tools["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .find(|tool| tool["name"] == "list_tasks")
            .expect("list_tasks tool");
        assert!(list_tasks["inputSchema"]["properties"]["limit"]["type"] == "integer");

        let broadcast = tools["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .find(|tool| tool["name"] == "broadcast_task")
            .expect("broadcast_task tool");
        let props = &broadcast["inputSchema"]["properties"];
        assert_eq!(props["async_mode"]["type"], "boolean");
        assert_eq!(props["attach_git_diff"]["type"], "boolean");
        assert_eq!(
            props["project"]["type"], "string",
            "broadcast_task must accept a project selector on multi-workspace fleets"
        );
        assert_eq!(props["workspace"]["type"], "string");

        let wait_task = tools["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .find(|tool| tool["name"] == "wait_task")
            .expect("wait_task tool");
        let wait_props = &wait_task["inputSchema"]["properties"];
        assert_eq!(wait_props["agent_id"]["type"], "string");
        assert_eq!(wait_props["task_id"]["type"], "string");
        assert_eq!(wait_props["timeout_secs"]["type"], "integer");
        assert_eq!(wait_props["poll_ms"]["type"], "integer");
        let required: Vec<&str> = wait_task["inputSchema"]["required"]
            .as_array()
            .expect("required array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(required, vec!["agent_id", "task_id"]);
    }

    #[test]
    fn tools_definition_exposes_wait_tasks_and_streaming_hints() {
        let tools = tools_definition();
        let all = tools["tools"].as_array().expect("tools array");
        let wait_tasks = all
            .iter()
            .find(|tool| tool["name"] == "wait_tasks")
            .expect("wait_tasks tool");
        let props = &wait_tasks["inputSchema"]["properties"];
        assert_eq!(props["tasks"]["type"], "array");
        assert_eq!(props["mode"]["enum"][0], "all");
        assert_eq!(props["mode"]["enum"][1], "any");
        assert_eq!(props["timeout_secs"]["type"], "integer");

        let wait_task = all
            .iter()
            .find(|tool| tool["name"] == "wait_task")
            .expect("wait_task tool");
        assert!(
            wait_task["description"]
                .as_str()
                .unwrap()
                .contains("streaming")
        );
        let send = all
            .iter()
            .find(|tool| tool["name"] == "send_to_agent")
            .expect("send_to_agent tool");
        assert!(send["description"].as_str().unwrap().contains("wait_task"));
    }

    #[test]
    fn progress_message_summarizes_state_and_truncates_detail() {
        let task = json!({
            "status": {
                "state": "working",
                "message": { "parts": [{ "text": "x".repeat(500) }] }
            }
        });
        let message = progress_message_for_task(&task);
        assert!(message.starts_with("working: "));
        assert!(message.chars().count() <= "working: ".chars().count() + 160);

        let bare = json!({ "status": { "state": "submitted" } });
        assert_eq!(progress_message_for_task(&bare), "submitted");
    }

    fn write_temp_registry(dir: &Path, agents: &[(&str, &str)]) -> PathBuf {
        let path = dir.join("agents.json");
        let agents: Vec<Value> = agents
            .iter()
            .map(|(id, url)| json!({ "id": id, "role": "test", "url": url }))
            .collect();
        std::fs::write(&path, json!({ "agents": agents }).to_string()).unwrap();
        path
    }

    #[tokio::test]
    async fn progress_emitter_increments_and_preserves_progress_token() {
        let (client, server) = tokio::io::duplex(1 << 16);
        let (client_r, _client_w) = tokio::io::split(client);
        let (_server_r, server_w) = tokio::io::split(server);
        let writer: SharedWriter = Arc::new(Mutex::new(Box::new(server_w)));

        let emitter = ProgressEmitter::new(writer, json!("tok-42"));
        emitter.emit("one");
        emitter.emit("two");
        emitter.emit("three");
        assert_eq!(emitter.emitted(), 3);

        let mut lines = BufReader::new(client_r).lines();
        let mut progresses = Vec::new();
        for _ in 0..3 {
            let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
                .await
                .expect("progress notification must arrive")
                .unwrap()
                .unwrap();
            let value: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(value["jsonrpc"], "2.0");
            assert_eq!(value["method"], "notifications/progress");
            assert_eq!(value["params"]["progressToken"], "tok-42");
            progresses.push(value["params"]["progress"].as_u64().unwrap());
        }
        assert_eq!(progresses, vec![1, 2, 3]);
    }

    #[tokio::test]
    async fn mcp_session_dispatches_concurrently_and_cancels_in_flight_calls() {
        // Peer that accepts TCP but never answers HTTP, so wait_task stays in flight.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });

        let dir = std::env::temp_dir().join(format!("a2a_mcp_session_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = write_temp_registry(&dir, &[("slow", &format!("http://{addr}"))]);

        let (client, server) = tokio::io::duplex(1 << 16);
        let (server_r, server_w) = tokio::io::split(server);
        let (client_r, mut client_w) = tokio::io::split(client);
        let writer: SharedWriter = Arc::new(Mutex::new(Box::new(server_w)));
        let session = tokio::spawn(run_mcp_session(
            BufReader::new(server_r),
            writer,
            config,
            None,
            false,
        ));
        let mut lines = BufReader::new(client_r).lines();

        for id in 1..=2 {
            let req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "wait_task",
                    "arguments": { "agent_id": "slow", "task_id": "t", "timeout_secs": 120 }
                }
            });
            client_w
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
        }
        client_w
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"ping-1\",\"method\":\"ping\"}\n")
            .await
            .unwrap();

        let first = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("ping must answer while tool calls are in flight")
            .unwrap()
            .unwrap();
        let first: Value = serde_json::from_str(&first).unwrap();
        assert_eq!(first["id"], "ping-1");

        // Cancel both in-flight calls and verify no response is emitted for them.
        for id in [1, 2] {
            let note = json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": { "requestId": id }
            });
            client_w
                .write_all(format!("{note}\n").as_bytes())
                .await
                .unwrap();
        }
        client_w
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"ping-2\",\"method\":\"ping\"}\n")
            .await
            .unwrap();

        let mut second_ping = false;
        for _ in 0..4 {
            let line =
                match tokio::time::timeout(Duration::from_millis(600), lines.next_line()).await {
                    Ok(Ok(Some(line))) => line,
                    _ => break,
                };
            let value: Value = serde_json::from_str(&line).unwrap();
            assert_ne!(value["id"], 1, "cancelled call must not answer");
            assert_ne!(value["id"], 2, "cancelled call must not answer");
            if value["id"] == "ping-2" {
                second_ping = true;
            }
        }
        assert!(
            second_ping,
            "session must stay responsive after cancellation"
        );

        drop(client_w);
        let _ = tokio::time::timeout(Duration::from_secs(5), session).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_tool_schemas_expose_execution_mode_enum() {
        let defs = tools_definition();
        let tools = defs["tools"].as_array().expect("tools array");
        for tool_name in ["send_to_agent", "broadcast_task"] {
            let tool = tools
                .iter()
                .find(|t| t["name"] == tool_name)
                .expect("tool exists");
            let mode_schema = &tool["inputSchema"]["properties"]["mode"];
            assert_eq!(mode_schema["type"], "string");
            assert_eq!(mode_schema["enum"], json!(["plan", "safe-auto", "yolo"]));
        }
        let send_tool = tools
            .iter()
            .find(|t| t["name"] == "send_to_agent")
            .expect("send_to_agent");
        assert_eq!(
            send_tool["inputSchema"]["properties"]["providers"]["type"],
            "array"
        );
        assert_eq!(
            send_tool["inputSchema"]["properties"]["fallback"]["type"],
            "boolean"
        );
    }

    async fn spawn_mock_a2a_node(
        card: Value,
        rpc_handler: Arc<dyn Fn(Value) -> Value + Send + Sync>,
    ) -> String {
        use axum::{
            Json, Router,
            routing::{get, post},
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/.well-known/agent.json",
                get({
                    let card = card.clone();
                    move || async move { Json(card.clone()) }
                }),
            )
            .route(
                "/",
                post(move |Json(req): Json<Value>| {
                    let h = rpc_handler.clone();
                    async move { Json(h(req)) }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn auto_route_skips_pending_filters_provider_mode_project_and_ranks_candidates() {
        let card = |name: &str,
                    provider: &str,
                    busy: bool,
                    active: usize,
                    max_mode: &str,
                    modes: &[&str]| {
            json!({
                "name": name,
                "description": name,
                "url": "http://127.0.0.1:0/",
                "version": env!("CARGO_PKG_VERSION"),
                "defaultInputModes": ["text"],
                "defaultOutputModes": ["text"],
                "capabilities": {
                    "streaming": true,
                    "pushNotifications": false,
                    "projectAwareDispatch": true,
                    "provider": provider,
                    "supportedModes": modes,
                    "maxPermissionMode": max_mode
                },
                "skills": [],
                "runtime": {
                    "busy": busy,
                    "active_tasks": active,
                    "queued_tasks": 0,
                    "projects": [{ "name": "erp", "id": "id-erp", "default": true }]
                }
            })
        };
        let ok_rpc: Arc<dyn Fn(Value) -> Value + Send + Sync> = Arc::new(|req| {
            json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": { "id": "t1", "kind": "task", "status": { "state": "completed" } }
            })
        });

        let pending_url = spawn_mock_a2a_node(
            card(
                "pending-node",
                "claude",
                false,
                0,
                "yolo",
                &["plan", "safe-auto", "yolo"],
            ),
            ok_rpc.clone(),
        )
        .await;
        let busy_url = spawn_mock_a2a_node(
            card(
                "busy-claude",
                "claude",
                true,
                2,
                "yolo",
                &["plan", "safe-auto", "yolo"],
            ),
            ok_rpc.clone(),
        )
        .await;
        let codex_url = spawn_mock_a2a_node(
            card(
                "idle-codex",
                "codex",
                false,
                0,
                "yolo",
                &["plan", "safe-auto", "yolo"],
            ),
            ok_rpc.clone(),
        )
        .await;
        let plan_only_url = spawn_mock_a2a_node(
            card("plan-claude", "claude", false, 0, "plan", &["plan"]),
            ok_rpc.clone(),
        )
        .await;
        let winner_url = spawn_mock_a2a_node(
            card(
                "idle-claude",
                "claude",
                false,
                0,
                "yolo",
                &["plan", "safe-auto", "yolo"],
            ),
            ok_rpc,
        )
        .await;

        let mk_entry = |id: &str, role: &str, url: String, pending: bool| AgentEntry {
            id: id.to_string(),
            role: role.to_string(),
            url,
            token: None,
            token_file: None,
            token_env: None,
            pending,
            source_dir: None,
            extra: std::collections::BTreeMap::new(),
        };
        let registry = AgentRegistry {
            schema_version: 1,
            ca_cert: None,
            agents: vec![
                mk_entry("pending-node", "claude", pending_url, true),
                mk_entry("busy-claude", "claude", busy_url, false),
                mk_entry("idle-codex", "codex", codex_url, false),
                mk_entry("plan-claude", "claude", plan_only_url, false),
                mk_entry("idle-claude", "claude", winner_url, false),
            ],
            extra: std::collections::BTreeMap::new(),
            source_dir: None,
        };

        let client = Client::new();
        let overrides = SendOverrides {
            project: Some("erp".to_string()),
            mode: Some("safe-auto".to_string()),
            ..Default::default()
        };
        let plan = plan_auto_route(&client, &registry, &overrides, &["claude".to_string()])
            .await
            .unwrap();

        assert_eq!(plan.ranked.len(), 2);
        assert_eq!(plan.ranked[0].entry.id, "idle-claude");
        assert_eq!(plan.ranked[1].entry.id, "busy-claude");
        assert!(
            plan.skipped
                .iter()
                .any(|(id, r)| id == "pending-node" && r.contains("pending"))
        );
        assert!(plan.skipped.iter().any(|(id, _)| id == "idle-codex"));
        assert!(plan.skipped.iter().any(|(id, _)| id == "plan-claude"));
    }

    #[tokio::test]
    async fn auto_route_fallback_retries_next_ranked_peer_on_429() {
        let card = |name: &str, active: usize| {
            json!({
                "name": name,
                "description": name,
                "url": "http://127.0.0.1:0/",
                "version": env!("CARGO_PKG_VERSION"),
                "defaultInputModes": ["text"],
                "defaultOutputModes": ["text"],
                "capabilities": {
                    "streaming": true,
                    "pushNotifications": false,
                    "projectAwareDispatch": true,
                    "provider": "claude",
                    "supportedModes": ["plan", "safe-auto", "yolo"],
                    "maxPermissionMode": "yolo"
                },
                "skills": [],
                "runtime": {
                    "busy": active > 0,
                    "active_tasks": active,
                    "queued_tasks": 0
                }
            })
        };

        let rate_limited_url = spawn_mock_a2a_node(
            card("node-1", 0),
            Arc::new(|req| {
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "id": "t-429",
                        "kind": "task",
                        "status": {
                            "state": "failed",
                            "message": {
                                "role": "agent",
                                "parts": [{ "kind": "text", "text": "Error [UPSTREAM_RATE_LIMITED]: 429 Too Many Requests" }]
                            }
                        }
                    }
                })
            }),
        )
        .await;
        let backup_url = spawn_mock_a2a_node(
            card("node-2", 1),
            Arc::new(|req| {
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "id": "t-ok",
                        "kind": "task",
                        "status": {
                            "state": "completed",
                            "message": {
                                "role": "agent",
                                "parts": [{ "kind": "text", "text": "backup ok" }]
                            }
                        }
                    }
                })
            }),
        )
        .await;

        let mk_entry = |id: &str, url: String| AgentEntry {
            id: id.to_string(),
            role: "claude".to_string(),
            url,
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            source_dir: None,
            extra: std::collections::BTreeMap::new(),
        };
        let registry = AgentRegistry {
            schema_version: 1,
            ca_cert: None,
            agents: vec![
                mk_entry("node-1", rate_limited_url),
                mk_entry("node-2", backup_url),
            ],
            extra: std::collections::BTreeMap::new(),
            source_dir: None,
        };
        let client = Client::new();
        let overrides = SendOverrides::default();

        // With fallback=true, retries node-2 and reports skipped 429 peer.
        let out = send_auto_routed(
            &client,
            &registry,
            "hi",
            false,
            false,
            &overrides,
            &[],
            true,
        )
        .await
        .expect("fallback must succeed on node-2");
        assert!(
            out.contains("[auto -> node-2; skipped 429: node-1]"),
            "{out}"
        );
        assert!(out.contains("backup ok"), "{out}");

        // With fallback=false, does not retry node-2.
        let no_fb = send_auto_routed(
            &client,
            &registry,
            "hi",
            false,
            false,
            &overrides,
            &[],
            false,
        )
        .await
        .expect("non-fallback returns node-1 result");
        assert!(no_fb.contains("[auto -> node-1]"), "{no_fb}");
    }

    #[test]
    fn tools_definition_exposes_patch_task_and_fleet_doctor_and_list_project() {
        let tools = tools_definition();
        let all = tools["tools"].as_array().expect("tools array");
        let list_tasks = all.iter().find(|t| t["name"] == "list_tasks").unwrap();
        assert_eq!(
            list_tasks["inputSchema"]["properties"]["project"]["type"],
            "string"
        );
        let patch_task = all
            .iter()
            .find(|t| t["name"] == "patch_task")
            .expect("patch_task tool");
        assert_eq!(
            patch_task["inputSchema"]["properties"]["mode"]["enum"],
            json!(["check", "apply"])
        );
        assert!(all.iter().any(|t| t["name"] == "fleet_doctor"));
    }

    #[tokio::test]
    async fn discover_agents_patch_task_fleet_doctor_and_list_all_work() {
        use axum::{
            Router,
            routing::{get, post},
        };
        let dir = std::env::temp_dir().join(format!("a2a-mcp-v090-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        // Init a local git repo for patch_task --check.
        assert!(
            std::process::Command::new("git")
                .args(["init"])
                .current_dir(&dir)
                .output()
                .unwrap()
                .status
                .success()
        );
        std::fs::write(dir.join("hello.txt"), "before\n").unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["add", "hello.txt"])
                .current_dir(&dir)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            std::process::Command::new("git")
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
                .unwrap()
                .status
                .success()
        );

        let secret = "mcp-secret-token-456";
        let diff_text = "diff --git a/hello.txt b/hello.txt\nindex 9015a7a..3b18e51 100644\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-before\n+after\n".to_string();
        let diff_clone = diff_text.clone();
        let app = Router::new()
            .route(
                "/.well-known/agent.json",
                get(|| async {
                    axum::Json(json!({
                        "name": "claude-peer",
                        "description": "test",
                        "url": "http://127.0.0.1:0",
                        "version": env!("CARGO_PKG_VERSION"),
                        "defaultInputModes": ["text/plain"],
                        "defaultOutputModes": ["text/plain"],
                        "capabilities": {
                            "streaming": true,
                            "provider": "claude",
                            "supportedModes": ["plan", "safe-auto"],
                            "maxPermissionMode": "safe-auto",
                            "projectAwareDispatch": true
                        },
                        "skills": []
                    }))
                }),
            )
            .route(
                "/readyz",
                get(|| async { axum::Json(json!({ "status": "ready" })) }),
            )
            .route(
                "/",
                post(move |axum::Json(req): axum::Json<Value>| {
                    let diff = diff_clone.clone();
                    async move {
                        let id = req.get("id").cloned().unwrap_or(json!(1));
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        match method {
                            "tasks/get" => axum::Json(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "id": "t-patch",
                                    "status": { "state": "completed" },
                                    "artifacts": [{ "name": "git-diff", "content": diff }]
                                }
                            })),
                            "tasks/list" => axum::Json(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "project": req.pointer("/params/project").cloned().unwrap_or(Value::Null),
                                    "tasks": [{ "id": "t-patch" }]
                                }
                            })),
                            _ => axum::Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = dir.join("agents.json");
        std::fs::write(
            &cfg,
            json!({
                "agents": [{
                    "id": "peer-1",
                    "role": "coder",
                    "url": format!("http://{addr}"),
                    "token": secret
                }]
            })
            .to_string(),
        )
        .unwrap();

        let registry = AgentRegistry::load(&cfg).unwrap();
        let client = Client::new();
        let disc = discover_agents_json(&client, &registry).await;
        let peer = &disc[0];
        assert_eq!(peer["status"], "online", "{peer}");
        assert_eq!(peer["provider"], "claude");
        assert_eq!(peer["max_permission_mode"], "safe-auto");
        assert_eq!(peer["supported_modes"], json!(["plan", "safe-auto"]));
        assert_eq!(peer["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(peer["transport"], "http");

        let (list_txt, list_err) = handle_tool_call(
            None,
            false,
            &cfg,
            "list_tasks",
            &json!({ "agent_id": "all", "project": "erp" }),
        )
        .await;
        assert!(!list_err, "{list_txt}");
        let list_val: Value = serde_json::from_str(&list_txt).unwrap();
        assert_eq!(list_val["agents"][0]["tasks"]["project"], "erp");

        let (patch_txt, patch_err) = handle_tool_call(
            None,
            false,
            &cfg,
            "patch_task",
            &json!({
                "agent_id": "peer-1",
                "task_id": "t-patch",
                "repo_dir": dir.display().to_string(),
            }),
        )
        .await;
        assert!(!patch_err, "{patch_txt}");
        let patch_val: Value = serde_json::from_str(&patch_txt).unwrap();
        assert_eq!(patch_val["applied"], false);
        assert_eq!(patch_val["files"], json!(["hello.txt"]));

        let (doc_txt, doc_err) =
            handle_tool_call(None, false, &cfg, "fleet_doctor", &json!({})).await;
        assert!(!doc_err, "{doc_txt}");
        assert!(!doc_txt.contains(secret));
        let doc_val: Value = serde_json::from_str(&doc_txt).unwrap();
        assert_eq!(doc_val["approved_peers"][0]["ready"], true);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
