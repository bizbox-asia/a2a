mod a2a;
mod adapters;
mod config;
mod discovery;
mod iroh_transport;
mod mcp;
mod ops;
mod patch;
mod project;
mod security;
mod server;
mod sse;

use a2a::{AgentCapabilities, AgentCard, AgentSkill};
use adapters::{BackendAdapter, OpenCodeBackend};
use anyhow::{Context, Result, anyhow, bail};
use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use config::{AgentEntry, AgentRegistry};
use discovery::{AnnounceInfo, DEFAULT_DISCOVERY_PORT};
use reqwest::Client;
use security::{IpAllowlist, PeerAllowlist, build_http_client, load_tls_acceptor};
use server::ServerState;
use sse::{task_state_and_updated_at, watch_task_poll, watch_task_sse};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, Semaphore};

#[derive(Parser)]
#[command(
    name = "a2a",
    version,
    about = "Lightweight single-binary A2A server wrapper & MCP stdio bridge for Antigravity and OpenCode"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum BackendMode {
    Mock,
    Antigravity,
    Opencode,
    /// Generic provider-agnostic CLI adapter (strict argv-only via --exec-cmd / --exec-plan-cmd / --extra-args)
    Exec,
    /// First-class Claude Code CLI adapter (`claude -p --output-format stream-json --verbose`)
    Claude,
    /// First-class OpenAI Codex CLI adapter (`codex exec --json`)
    Codex,
    /// First-class Google Gemini CLI adapter (`gemini -p --output-format stream-json`)
    Gemini,
}

impl BackendMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::Antigravity => "antigravity",
            Self::Opencode => "opencode",
            Self::Exec => "exec",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
        }
    }
}

/// Detect installed coding-agent CLIs on PATH and return a recommended [`BackendMode`]
/// (`opencode` > `claude` > `codex` > `gemini` > `agy`, falling back to `Opencode`).
fn detect_preferred_backend_mode() -> BackendMode {
    if find_in_path("opencode").is_some() {
        BackendMode::Opencode
    } else if find_in_path("claude").is_some() {
        BackendMode::Claude
    } else if find_in_path("codex").is_some() {
        BackendMode::Codex
    } else if find_in_path("gemini").is_some() {
        BackendMode::Gemini
    } else if find_in_path("agy").is_some() {
        BackendMode::Antigravity
    } else {
        BackendMode::Opencode
    }
}

/// Snapshot of local coding-agent CLI paths discovered on PATH (used by `init` & `doctor`).
fn detect_local_providers() -> serde_json::Value {
    let opt_str = |bin: &str| find_in_path(bin).map(|p| p.display().to_string());
    serde_json::json!({
        "opencode": opt_str("opencode"),
        "claude": opt_str("claude"),
        "codex": opt_str("codex"),
        "gemini": opt_str("gemini"),
        "agy": opt_str("agy"),
    })
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum McpTarget {
    Opencode,
    Antigravity,
    Claude,
    Generic,
}

#[derive(Default, Clone, Debug, clap::Args)]
struct ServiceServeOptions {
    /// Maximum execution permission mode passed to `serve --permission-mode`
    #[arg(long, env = "A2A_PERMISSION_MODE", value_enum)]
    permission_mode: Option<adapters::ExecutionMode>,

    /// Model override passed to `serve --model`
    #[arg(long, env = "A2A_MODEL")]
    model: Option<String>,

    /// Extra argv tokens passed to `serve --extra-args` (repeatable)
    #[arg(long = "extra-args", allow_hyphen_values = true)]
    extra_args: Vec<String>,

    /// Read-only command passed to `serve --exec-plan-cmd`
    #[arg(long)]
    exec_plan_cmd: Option<String>,

    /// Max concurrent tasks passed to `serve --max-concurrency`
    #[arg(long, env = "A2A_MAX_CONCURRENCY")]
    max_concurrency: Option<usize>,

    /// Graceful shutdown drain window passed to `serve --shutdown-grace-secs`
    #[arg(long, env = "A2A_SHUTDOWN_GRACE_SECS")]
    shutdown_grace_secs: Option<u64>,

    /// Bind address passed to `serve --bind`
    #[arg(long)]
    bind: Option<String>,

    /// Listen port passed to `serve --port`
    #[arg(long)]
    port: Option<u16>,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum ServiceAction {
    Print,
    Install,
    Uninstall,
    Status,
    Start,
    Stop,
    Restart,
}

#[derive(Subcommand)]
enum WorktreeAction {
    /// Remove worktrees under `<workspace>/.a2a-worktrees/` and prune git's stale metadata
    Prune {
        /// Workspace whose `.a2a-worktrees/` directory should be pruned (defaults to the current directory)
        #[arg(long)]
        workspace: Option<PathBuf>,

        /// Also remove worktrees that still have uncommitted changes
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum PeersAction {
    /// List configured peers and show which ones are awaiting approval
    List {
        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Approve a peer that was added remotely via `mesh/pair`, making it routable
    Approve {
        /// Peer id to approve
        id: String,

        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum RouteAction {
    /// Resolve `project@agent` (or `agent --project`) against a live Agent Card without dispatching.
    /// With no target, prints every agent's project catalog.
    Explain {
        /// Target: `project@agent` or an agent id; omit to list all catalogs
        target: Option<String>,

        /// Project name/id when the target is just an agent id
        #[arg(long)]
        project: Option<String>,

        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Print the active config directory, file paths, and resolution source
    Path {
        /// Optional explicit config path override
        #[arg(long)]
        config: Option<PathBuf>,

        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Copy legacy CWD agents*.json and token files into the per-OS config directory
    Migrate {
        /// Source directory to migrate from (defaults to the current directory; must not contain `..`)
        #[arg(long)]
        from: Option<PathBuf>,

        /// Preview changes without writing any files
        #[arg(long)]
        dry_run: bool,

        /// Overwrite existing files in the target config directory
        #[arg(long)]
        force: bool,

        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Export the active agents registry JSON (use `--redact` to mask tokens and omit secret paths)
    Export {
        /// Optional explicit config path override
        #[arg(long)]
        config: Option<PathBuf>,

        /// Mask tokens as `"***"` and omit secret file/env paths
        #[arg(long)]
        redact: bool,
    },

    /// Synchronize non-secret `id`/`role`/`url` entries with a peer via `mesh/config/get` + `mesh/config/push`
    Sync {
        /// Path to local agents config file (defaults to config resolution)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Target peer agent ID (from local config) or direct URL (`http(s)://...` or `iroh://...`)
        #[arg(long)]
        peer: String,

        /// Preview changes without modifying local or remote registry files
        #[arg(long)]
        dry_run: bool,

        /// Allow writing directly to `agents.local.json` (by default sync merges into `agents.json` and refuses to overwrite `agents.local.json`)
        #[arg(long)]
        force: bool,

        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,

        /// Optional Bearer token when `--peer` is a raw URL not in local config
        #[arg(long, env = "A2A_TOKEN", hide_env_values = true)]
        token: Option<String>,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// Preview non-secret differences between local config and another file or peer (exit 0 no diff, 1 diff)
    Diff {
        /// Path to local agents config file (defaults to config resolution)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Target file path, peer agent ID (from local config), or peer URL (`http(s)://...` / `iroh://...`)
        #[arg(long)]
        against: Option<String>,

        /// Emit machine-readable JSON (`added`, `removed`, `changed`)
        #[arg(long)]
        json: bool,

        /// Optional Bearer token when `--against` is a raw URL not in local config
        #[arg(long, env = "A2A_TOKEN", hide_env_values = true)]
        token: Option<String>,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// Validate config schema, duplicate IDs/tokens, URLs, and secret file permissions (warnings only, never auto-fixes)
    Check {
        /// Path to agents config file (defaults to config resolution)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum KeyAction {
    /// Atomically generate a fresh 32-byte Iroh Ed25519 secret key (0600 on Unix)
    RotateIroh {
        /// Explicit path to the `.iroh.key` file (overrides `--name`)
        #[arg(long)]
        iroh_key: Option<PathBuf>,

        /// Node name used to derive `.a2a-<name>.iroh.key` when `--iroh-key` is omitted
        #[arg(long)]
        name: Option<String>,

        /// Emit machine-readable JSON (never contains the secret key)
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TokenAction {
    /// Generate a fresh 256-bit Bearer token (0600 on Unix) and point the agent entry at `token_file`
    Rotate {
        /// Path to agents config file (defaults to local config resolution)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Agent ID whose token should be rotated
        #[arg(long)]
        id: String,

        /// Relative token filename (stored under `<config_dir>/tokens/`; rejects `..` and absolute paths)
        #[arg(long)]
        token_file: Option<String>,

        /// Emit machine-readable JSON (never contains the token)
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Logical name of this node (e.g. agy-1, agy-2, opencode-1, opencode-2)
    #[arg(long, default_value = "agy-1")]
    name: String,

    /// Backend adapter mode
    #[arg(long, value_enum, default_value_t = BackendMode::Mock)]
    mode: BackendMode,

    /// Human-readable description published in the Agent Card
    #[arg(long, default_value = "Remote coding agent worker")]
    description: String,

    /// Bind address (use 127.0.0.1 behind SSH/Cloudflare tunnel, or 0.0.0.0 for LAN/VPN)
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,

    /// Port to listen on
    #[arg(long, default_value_t = 9101)]
    port: u16,

    /// Public URL advertised in Agent Card (defaults to http://127.0.0.1:<port>)
    #[arg(long)]
    public_url: Option<String>,

    /// Optional Bearer token required on A2A endpoints (auto-generated in --iroh/--iroh-only mode unless --no-auth is set)
    #[arg(
        long,
        env = "A2A_TOKEN",
        conflicts_with = "token_file",
        hide_env_values = true
    )]
    token: Option<String>,

    /// Read the Bearer token from a file (trimmed); mutually exclusive with --token
    #[arg(
        long,
        env = "A2A_TOKEN_FILE",
        conflicts_with = "token",
        hide_env_values = true
    )]
    token_file: Option<PathBuf>,

    /// Explicitly run without Bearer authentication (disables auto-token in --iroh/--iroh-only mode)
    #[arg(long, env = "A2A_NO_AUTH")]
    no_auth: bool,

    /// Print the auto-generated Bearer token to stderr on startup (use with care)
    #[arg(long)]
    print_token: bool,

    /// Config file updated when an authenticated peer calls `mesh/pair` (defaults to agents.local.json when auth is enabled)
    #[arg(long, env = "A2A_PEERS_CONFIG")]
    peers_config: Option<PathBuf>,

    /// Optional file containing a shared out-of-band pairing secret required on `mesh/pair` (constant-time compared)
    #[arg(long, env = "A2A_PAIR_SECRET_FILE", hide_env_values = true)]
    pair_secret_file: Option<PathBuf>,

    /// Allowed client IP addresses or CIDRs (repeatable or comma-separated, e.g. 127.0.0.1,192.168.1.0/24)
    #[arg(long, env = "A2A_ALLOW_IP", value_delimiter = ',')]
    allow_ip: Vec<String>,

    /// Optional PEM TLS certificate chain file to enable HTTPS (requires --tls-key)
    #[arg(long, env = "A2A_TLS_CERT")]
    tls_cert: Option<PathBuf>,

    /// Optional PEM TLS private key file to enable HTTPS (requires --tls-cert)
    #[arg(long, env = "A2A_TLS_KEY", hide_env_values = true)]
    tls_key: Option<PathBuf>,

    /// Advertise this node on the local LAN via UDP discovery so `a2a scan` can find it
    #[arg(long, env = "A2A_ADVERTISE_LAN")]
    advertise_lan: bool,

    /// UDP port used for LAN auto-discovery
    #[arg(long, env = "A2A_DISCOVERY_PORT", default_value_t = DEFAULT_DISCOVERY_PORT)]
    discovery_port: u16,

    /// Enable Iroh P2P QUIC transport alongside HTTP/HTTPS
    #[arg(long, env = "A2A_IROH")]
    iroh: bool,

    /// Run ONLY Iroh P2P QUIC transport (no local TCP listener; avoids inbound firewall prompts)
    #[arg(long, env = "A2A_IROH_ONLY")]
    iroh_only: bool,

    /// Path to persistent 32-byte Iroh secret key (defaults to .a2a-<name>.iroh.key)
    #[arg(long, env = "A2A_IROH_KEY", hide_env_values = true)]
    iroh_key: Option<PathBuf>,

    /// Working directory for antigravity/opencode/mock mode
    #[arg(long)]
    workspace: Option<PathBuf>,

    /// Additional workspace roots this node may execute tasks in (repeatable or comma-separated)
    #[arg(long, env = "A2A_ALLOW_WORKSPACE", value_delimiter = ',')]
    allow_workspace: Vec<PathBuf>,

    /// Command used in antigravity or exec mode (strict argv-only; prompt is appended as final argument)
    #[arg(long, default_value = "agy -p")]
    exec_cmd: String,

    /// Read-only command used in `--mode exec` when a task runs under `plan` mode (strict argv-only).
    /// When unset, `--mode exec` omits `plan` from advertised modes and rejects `plan` requests fail-closed.
    #[arg(long)]
    exec_plan_cmd: Option<String>,

    /// Extra argv tokens appended to `--exec-cmd` / `--exec-plan-cmd` before the prompt (repeatable)
    #[arg(long = "extra-args", allow_hyphen_values = true)]
    extra_args: Vec<String>,

    /// Maximum execution permission mode this node allows (`plan` < `safe-auto` < `yolo`).
    /// Callers may narrow via `configuration.mode` / `--mode`, never escalate above this ceiling.
    #[arg(
        long,
        env = "A2A_PERMISSION_MODE",
        value_enum,
        default_value_t = adapters::ExecutionMode::Yolo
    )]
    permission_mode: adapters::ExecutionMode,

    /// OpenCode session mode: `latest` (reuse latest workspace session), `new`, or an explicit session ID
    #[arg(long, env = "OPENCODE_SESSION", default_value = "latest")]
    opencode_session: String,

    /// OpenCode backend transport: `auto` (detect v2 CLI vs v1 HTTP), `v2` (`opencode run`), or `v1` (`opencode serve` HTTP)
    #[arg(long, env = "OPENCODE_BACKEND", value_enum, default_value_t = OpenCodeBackend::Auto)]
    opencode_backend: OpenCodeBackend,

    /// Base URL of OpenCode server (v1 `opencode serve`, or custom v2 `--server <url>` when not default)
    #[arg(long, env = "OPENCODE_URL", default_value = adapters::DEFAULT_OPENCODE_URL)]
    opencode_url: String,

    /// Auto-start and manage OpenCode (`opencode service start` / `opencode serve`) if not yet reachable
    #[arg(long, env = "A2A_AUTO_START_OPENCODE")]
    auto_start_opencode: bool,

    /// OpenCode model override passed as `opencode run -m <provider/model>` (v2 only)
    #[arg(long, env = "OPENCODE_MODEL")]
    opencode_model: Option<String>,

    /// Model override passed to `claude`, `codex`, `gemini` (or `opencode` when `--opencode-model` is unset)
    #[arg(long, env = "A2A_MODEL")]
    model: Option<String>,

    /// Basic auth username for OpenCode server (defaults to `opencode`)
    #[arg(long, env = "OPENCODE_SERVER_USERNAME", default_value = "opencode")]
    opencode_user: String,

    /// Basic auth password for OpenCode server (reads `OPENCODE_PASSWORD` for v2, falling back to `OPENCODE_SERVER_PASSWORD` for v1)
    #[arg(long, env = "OPENCODE_PASSWORD", hide_env_values = true)]
    opencode_password: Option<String>,

    /// Per-task timeout in seconds
    #[arg(long, default_value_t = 300)]
    timeout_secs: u64,

    /// Kill a worker after this many seconds with no stdout/stderr output (0 = disabled)
    #[arg(long, env = "A2A_IDLE_TIMEOUT_SECS", default_value_t = 180)]
    idle_timeout_secs: u64,

    /// Maximum tasks running at once on this node (0 = unlimited)
    #[arg(long, env = "A2A_MAX_CONCURRENCY", default_value_t = 1)]
    max_concurrency: usize,

    /// Maximum tasks retained in memory; terminal tasks are evicted oldest-first (0 = unlimited)
    #[arg(long, env = "A2A_MAX_TASKS", default_value_t = 200)]
    max_tasks: usize,

    /// Maximum queued or running tasks accepted at once; further sends get TASK_QUEUE_FULL (0 = unlimited)
    #[arg(long, env = "A2A_MAX_QUEUED_TASKS", default_value_t = 128)]
    max_queued_tasks: usize,

    /// Optional JSON file used to persist the task store across restarts
    #[arg(long, env = "A2A_TASKS_FILE")]
    tasks_file: Option<PathBuf>,

    /// Iroh EndpointIds allowed to connect (repeatable or comma-separated; empty = allow all)
    #[arg(long, env = "A2A_ALLOW_PEER_ID", value_delimiter = ',')]
    allow_peer_id: Vec<String>,

    /// Optional JSONL audit log for auth failures and mutating RPC calls
    #[arg(long, env = "A2A_AUDIT_LOG")]
    audit_log: Option<PathBuf>,

    /// Include node name/version and readiness details on unauthenticated /health and /readyz
    #[arg(long, env = "A2A_EXPOSE_HEALTH_DETAILS")]
    expose_health_details: bool,

    /// Seconds to wait for active tasks to drain on shutdown before killing child process groups (0 = immediate)
    #[arg(long, env = "A2A_SHUTDOWN_GRACE_SECS", default_value_t = 30)]
    shutdown_grace_secs: u64,

    /// Maximum HTTP/Iroh request body size in bytes (default 2 MiB)
    #[arg(long, env = "A2A_MAX_BODY_BYTES", default_value_t = security::DEFAULT_MAX_BODY_BYTES)]
    max_body_bytes: usize,

    /// Per-IP (IPv6 /64) / Iroh EndpointId rate limit in requests per minute (0 = disabled)
    #[arg(long, env = "A2A_RATE_LIMIT_RPM", default_value_t = security::DEFAULT_RATE_LIMIT_RPM)]
    rate_limit_rpm: u32,

    /// TTL in seconds for completed/failed/canceled tasks before automatic GC (0 = disabled)
    #[arg(long, env = "A2A_TASK_TTL_SECS", default_value_t = 86_400)]
    task_ttl_secs: u64,

    /// TTL in seconds for clean idle `.a2a-worktrees/` directories before automatic GC (0 = disabled)
    #[arg(long, env = "A2A_WORKTREE_TTL_SECS", default_value_t = 86_400)]
    worktree_ttl_secs: u64,

    /// Maximum `.a2a-worktrees/` directories per workspace root before rejecting new worktrees (0 = unlimited)
    #[arg(long, env = "A2A_MAX_WORKTREES", default_value_t = 32)]
    max_worktrees: usize,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Run an A2A server node on this machine
    Serve(Box<ServeArgs>),

    /// Scan the local LAN for `a2a serve --advertise-lan` nodes via UDP broadcast
    Scan {
        /// UDP port used for LAN auto-discovery
        #[arg(long, env = "A2A_DISCOVERY_PORT", default_value_t = DEFAULT_DISCOVERY_PORT)]
        discovery_port: u16,

        /// Broadcast address to probe
        #[arg(long, default_value = "255.255.255.255")]
        broadcast_addr: String,

        /// How long to wait for LAN replies in milliseconds
        #[arg(long, default_value_t = 1500)]
        timeout_ms: u64,

        /// Optional config file path to write/merge discovered nodes into (e.g. agents.local.json)
        #[arg(long)]
        write: Option<PathBuf>,
    },

    /// Join a remote node by Iroh ticket/endpoint ID or HTTP(S) URL and save it to agents config
    Join {
        /// Target URL: `iroh://<ticket>`, `iroh://<endpoint_id>`, or `http(s)://...`
        target: String,

        /// Logical agent ID override (inferred from Iroh ticket when omitted; required for raw URL/endpoint_id)
        #[arg(long)]
        id: Option<String>,

        /// Agent role override (inferred from Iroh ticket when omitted)
        #[arg(long)]
        role: Option<String>,

        /// Optional Bearer token for this node
        #[arg(long, env = "A2A_TOKEN", hide_env_values = true)]
        token: Option<String>,

        /// Path to agents config file to create/update (overrides A2A_AGENTS_FILE, CWD, and per-OS config dir)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,

        /// Skip live Agent Card verification probe after saving
        #[arg(long)]
        no_verify: bool,

        /// Optional local node URL or Iroh ticket to register back on the remote node (mutual 2-way pairing via `mesh/pair`)
        #[arg(long)]
        self_url: Option<String>,

        /// Logical agent ID for this local node during mutual pairing (inferred if --self-url is an Iroh ticket)
        #[arg(long)]
        self_id: Option<String>,

        /// Role for this local node during mutual pairing (inferred if --self-url is an Iroh ticket)
        #[arg(long)]
        self_role: Option<String>,

        /// Bearer token the remote node should use when calling this local node (defaults to --token)
        #[arg(long)]
        self_token: Option<String>,

        /// Optional file containing the out-of-band `pair_secret` required by the remote node's `mesh/pair`
        #[arg(long, env = "A2A_PAIR_SECRET_FILE", hide_env_values = true)]
        pair_secret_file: Option<PathBuf>,

        /// Send `callback_token_ref` (`kind=file`) instead of plaintext `peer.token` during mutual pairing
        #[arg(long, conflicts_with = "callback_token_env")]
        callback_token_file: Option<String>,

        /// Send `callback_token_ref` (`kind=env`, must start with `A2A_TOKEN_`) instead of plaintext `peer.token` during mutual pairing
        #[arg(long, conflicts_with = "callback_token_file")]
        callback_token_env: Option<String>,
    },

    /// Run MCP stdio bridge server (for Antigravity & OpenCode MCP configs)
    Mcp {
        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional PEM CA certificate for verifying HTTPS nodes with self-signed certs
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// Discover and check online status of all agents in agents.json
    Ping {
        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// Send a prompt directly to one agent (`agent` / `project@agent`) or broadcast (`all` / `project@all`)
    Send {
        /// Target agent ID (`agent`, `project@agent`, `all`, or `project@all` for project-scoped broadcast)
        agent_id: String,

        /// Prompt text to send
        message: String,

        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Return immediately with task_id instead of blocking
        #[arg(long)]
        async_mode: bool,

        /// Attach a `git-diff` artifact with the workspace diff to the completed task
        #[arg(long)]
        attach_git_diff: bool,

        /// Continue an existing OpenCode session by id (opencode backend only)
        #[arg(long)]
        session_id: Option<String>,

        /// Project/workspace name advertised by the target node (required when it serves more than one workspace)
        #[arg(long)]
        project: Option<String>,

        /// Run this task in a specific allowlisted workspace (path or short name)
        #[arg(long)]
        workspace: Option<String>,

        /// Run this task in a detached git worktree under `<workspace>/.a2a-worktrees/<name>`
        #[arg(long)]
        worktree: Option<String>,

        /// Request a specific execution permission mode (`plan`, `safe-auto`, `yolo`)
        #[arg(long = "mode", value_enum)]
        execution_mode: Option<adapters::ExecutionMode>,

        /// Restrict `send auto` / `project@auto` candidates to these providers (comma-separated or repeatable)
        #[arg(long, value_delimiter = ',')]
        providers: Vec<String>,

        /// Automatically retry the next ranked peer when `send auto` hits upstream 429 rate limiting
        #[arg(long)]
        fallback: bool,

        /// Optional per-task wall-clock timeout in seconds (clamped to node's --timeout-secs)
        #[arg(long)]
        timeout_secs: Option<u64>,

        /// Dispatch async and stream live progress over Iroh/SSE until completion
        #[arg(long)]
        watch: bool,

        /// Implies --attach-git-diff; validate the returned git-diff locally (dry-run check) on completion
        #[arg(long)]
        patch: bool,

        /// Implies --attach-git-diff; apply the returned git-diff locally on completion
        #[arg(long)]
        patch_apply: bool,

        /// Resolve the target and print the routing decision without creating a task
        #[arg(long)]
        dry_run: bool,

        /// Print the result as JSON
        #[arg(long)]
        json: bool,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// Fetch a remote task's `git-diff` artifact and safely preview (`--check`, default) or apply (`--apply`) it
    Patch {
        /// Target agent ID
        agent_id: String,

        /// Task ID whose `git-diff` artifact to fetch
        task_id: String,

        /// Validate and preview (`git apply --check --stat`) without modifying the local repository (default)
        #[arg(long, conflicts_with = "apply")]
        check: bool,

        /// Apply the validated patch onto the local repository
        #[arg(long, conflicts_with = "check")]
        apply: bool,

        /// Allow applying onto a dirty local working tree
        #[arg(long)]
        allow_dirty: bool,

        /// Allow `GIT binary patch` hunks
        #[arg(long)]
        allow_binary: bool,

        /// Allow modifications to `.gitmodules`
        #[arg(long)]
        allow_gitmodules: bool,

        /// Print the patch report as JSON
        #[arg(long)]
        json: bool,

        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// Check status and output of an async A2A task
    Task {
        /// Target agent ID
        agent_id: String,

        /// Task ID returned by `send --async-mode`
        task_id: String,

        /// Stream/poll task progress until it reaches a terminal state (completed/failed/canceled)
        #[arg(long)]
        watch: bool,

        /// Polling interval in milliseconds (used for iroh:// fallback and SSE reconnect backoff)
        #[arg(long, default_value_t = 1000)]
        poll_ms: u64,

        /// Maximum time in seconds to watch before timing out
        #[arg(long, default_value_t = 900)]
        timeout_secs: u64,

        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// List all tasks known to a remote A2A node
    Tasks {
        /// Target agent ID (or `all` to query every approved peer)
        agent_id: String,

        /// Optional maximum number of tasks to return per peer
        #[arg(long)]
        limit: Option<u64>,

        /// Filter tasks by project name/id
        #[arg(long)]
        project: Option<String>,

        /// Filter tasks by state (`submitted`, `working`, `completed`, `failed`, `canceled`)
        #[arg(long)]
        state: Option<String>,

        /// Print raw JSON output
        #[arg(long)]
        json: bool,

        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// Cancel a running async A2A task on a remote machine
    Cancel {
        /// Target agent ID
        agent_id: String,

        /// Task ID to cancel
        task_id: String,

        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// Diagnose local binaries (agy, opencode), local opencode serve, and all configured A2A nodes
    Doctor {
        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Local opencode serve URL to probe
        #[arg(long, env = "OPENCODE_URL", default_value = "http://127.0.0.1:4096")]
        opencode_url: String,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,

        /// Run fleet-wide diagnostics (local `config check` + `/readyz` & `AgentCard` probe on approved peers)
        #[arg(long)]
        fleet: bool,

        /// Print `--fleet` diagnostics as JSON (zero bearer tokens)
        #[arg(long)]
        json: bool,
    },

    /// Generate or install a background service/launcher for `a2a serve`
    Service {
        /// Action to perform on the service definition
        #[arg(value_enum)]
        action: ServiceAction,

        /// Logical node name used in the service file
        #[arg(long, default_value = "a2a")]
        name: String,

        /// Backend adapter mode
        #[arg(long, value_enum, default_value_t = BackendMode::Opencode)]
        mode: BackendMode,

        /// Working directory for the node (defaults to the current directory)
        #[arg(long)]
        workspace: Option<PathBuf>,

        /// Additional workspace roots passed to `serve --allow-workspace` (repeatable or comma-separated)
        #[arg(long, env = "A2A_ALLOW_WORKSPACE", value_delimiter = ',')]
        allow_workspace: Vec<PathBuf>,

        /// Run only Iroh P2P transport (no inbound TCP)
        #[arg(long)]
        iroh_only: bool,

        /// Enable Iroh P2P alongside HTTP
        #[arg(long)]
        iroh: bool,

        /// Bearer token for the node
        #[arg(
            long,
            env = "A2A_TOKEN",
            conflicts_with = "token_file",
            hide_env_values = true
        )]
        token: Option<String>,

        /// Read the Bearer token from a file and pass `--token-file` to `serve` (no plaintext in the service file)
        #[arg(
            long,
            env = "A2A_TOKEN_FILE",
            conflicts_with = "token",
            hide_env_values = true
        )]
        token_file: Option<PathBuf>,

        /// OpenCode backend transport
        #[arg(long, env = "OPENCODE_BACKEND", value_enum, default_value_t = OpenCodeBackend::Auto)]
        opencode_backend: OpenCodeBackend,

        /// OpenCode model override passed to `serve --opencode-model`
        #[arg(long, env = "OPENCODE_MODEL")]
        opencode_model: Option<String>,

        /// Idle-output timeout passed to `serve --idle-timeout-secs` (0 = disabled)
        #[arg(long, env = "A2A_IDLE_TIMEOUT_SECS")]
        idle_timeout_secs: Option<u64>,

        /// Auto-start and manage `opencode serve`
        #[arg(long)]
        auto_start_opencode: bool,

        /// Output path override for the generated service file
        #[arg(long)]
        output: Option<PathBuf>,

        /// Also register/unregister the service with the OS scheduler (install/uninstall only)
        #[arg(long)]
        apply: bool,

        /// OpenCode session mode passed to `serve`
        #[arg(long, env = "OPENCODE_SESSION")]
        opencode_session: Option<String>,

        /// Per-task timeout in seconds passed to `serve`
        #[arg(long)]
        timeout_secs: Option<u64>,

        /// Task snapshot file passed to `serve`
        #[arg(long, env = "A2A_TASKS_FILE")]
        tasks_file: Option<PathBuf>,

        /// JSONL audit log passed to `serve`
        #[arg(long, env = "A2A_AUDIT_LOG")]
        audit_log: Option<PathBuf>,

        /// Antigravity CLI binary passed to `serve --exec-cmd`
        #[arg(long)]
        cli_bin: Option<PathBuf>,

        /// Extra arguments appended to the CLI binary in `serve --exec-cmd`
        #[arg(long, allow_hyphen_values = true)]
        cli_args: Option<String>,

        #[command(flatten)]
        serve_opts: ServiceServeOptions,
    },

    /// Safely replace the running binary from a repo build or a prebuilt binary
    #[command(group(
        ArgGroup::new("upgrade_source")
            .required(true)
            .multiple(false)
            .args(["from_repo", "from_binary"])
    ))]
    Upgrade {
        /// Build the candidate from this git repository after fetch + ff-only merge
        #[arg(long)]
        from_repo: Option<PathBuf>,

        /// Use an already-built binary as the candidate
        #[arg(long)]
        from_binary: Option<PathBuf>,

        /// Git remote to fetch from when using --from-repo
        #[arg(long, default_value = "helium")]
        remote: String,

        /// Git branch to fast-forward when using --from-repo
        #[arg(long, default_value = "main")]
        branch: String,

        /// Print the swap plan without touching the installed binary
        #[arg(long)]
        dry_run: bool,

        /// Restart this installed service after a successful swap
        #[arg(long)]
        restart_service: Option<String>,

        /// Allow installing a candidate older than the running binary
        #[arg(long)]
        allow_downgrade: bool,

        /// Re-exec detached and return immediately (survives a caller's idle-timeout kill)
        #[arg(long)]
        detach: bool,

        /// Log file for the detached upgrade (default: a2a-upgrade.log)
        #[arg(long, requires = "detach")]
        detach_log: Option<PathBuf>,
    },

    /// Generate or update local MCP config (opencode.json or antigravity_mcp.local.json) with exact binary and agents paths
    SetupMcp {
        /// Target client format (opencode or antigravity)
        #[arg(long, value_enum, default_value_t = McpTarget::Opencode)]
        target: McpTarget,

        /// Path to agents config file (defaults to `<config_dir>/agents.local.json`; also reads A2A_AGENTS_FILE)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Output JSON file path (defaults to `<config_dir>/opencode.json` or `<config_dir>/antigravity_mcp.local.json`)
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Probe all configured peers and print one compact, token-free status table
    Status {
        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Emit machine-readable JSON (for scripts and CI)
        #[arg(long)]
        json: bool,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// List every project the configured mesh serves, with node and online state
    Projects {
        /// Path to agents.json (or agents.local.json); overrides A2A_AGENTS_FILE, CWD, and per-OS config dir
        #[arg(long)]
        config: Option<PathBuf>,

        /// Emit machine-readable JSON (for scripts and CI)
        #[arg(long)]
        json: bool,

        /// Optional PEM CA certificate for verifying HTTPS nodes
        #[arg(long, env = "A2A_CA_CERT")]
        ca_cert: Option<PathBuf>,

        /// Skip TLS certificate verification (for quick local testing only)
        #[arg(long, env = "A2A_INSECURE")]
        insecure: bool,
    },

    /// Create a token, MCP config and service launcher in one non-interactive, idempotent step
    Init {
        /// Logical node name used for files and the agent card
        #[arg(long, default_value = "a2a")]
        name: String,

        /// Backend adapter mode written into the service launcher (auto-detects installed CLI when omitted)
        #[arg(long, value_enum)]
        mode: Option<BackendMode>,

        /// Working directory for the node (defaults to the current directory)
        #[arg(long)]
        workspace: Option<PathBuf>,

        /// Shared workspace roots passed to `serve --allow-workspace`
        #[arg(long, env = "A2A_ALLOW_WORKSPACE", value_delimiter = ',')]
        allow_workspace: Vec<PathBuf>,

        /// Path to the agents config referenced by the MCP entry (defaults to `<config_dir>/agents.local.json`)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Output JSON file path for the MCP config (defaults to `<config_dir>/opencode.json` or `<config_dir>/antigravity_mcp.local.json`)
        #[arg(long)]
        output: Option<PathBuf>,

        /// MCP client format to configure
        #[arg(long, value_enum, default_value_t = McpTarget::Opencode)]
        target: McpTarget,

        /// Bearer token file (defaults to `<config_dir>/tokens/<name>.token`)
        #[arg(long, env = "A2A_TOKEN_FILE", hide_env_values = true)]
        token_file: Option<PathBuf>,

        /// Overwrite the token file and service launcher if they already exist
        #[arg(long)]
        force: bool,

        /// Also register the service with the OS scheduler
        #[arg(long)]
        apply: bool,

        /// Enable Iroh P2P in the generated service launcher
        #[arg(long, env = "A2A_IROH")]
        iroh: bool,

        /// Run only Iroh P2P (no inbound TCP) in the generated service launcher
        #[arg(long, env = "A2A_IROH_ONLY")]
        iroh_only: bool,

        #[command(flatten)]
        serve_opts: ServiceServeOptions,
    },

    /// Manage isolated git worktrees created under `.a2a-worktrees/`
    Worktree {
        #[command(subcommand)]
        action: WorktreeAction,
    },

    /// Explain how a project/agent target resolves, without sending a task
    Route {
        #[command(subcommand)]
        action: RouteAction,
    },

    /// Inspect or migrate the portable per-OS config directory
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Manage node cryptographic keys (e.g. Iroh Ed25519 identity)
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },

    /// Manage per-agent Bearer tokens (never prints plaintext secrets)
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },

    /// Inspect peers and approve ones added remotely via `mesh/pair`
    Peers {
        #[command(subcommand)]
        action: PeersAction,
    },
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    for dir in std::env::split_paths(&path_var) {
        let direct = dir.join(binary);
        if direct.is_file() {
            return Some(direct);
        }
        #[cfg(windows)]
        for ext in &exts {
            let with_ext = dir.join(format!("{binary}{ext}"));
            if with_ext.is_file() {
                return Some(with_ext);
            }
        }
    }
    None
}

fn resolve_absolute_path(path: &std::path::Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

/// Parse `project@agent` (CLI sugar) or `agent` + `--project`. The `@` never
/// reaches the wire and agent ids keep exact-match. Returns `None` for the
/// project when the caller only wants to inspect an agent's catalog.
fn parse_route_target(target: &str, project: Option<&str>) -> Result<(String, Option<String>)> {
    let target = target.trim();
    if target.is_empty() {
        bail!("route target must not be empty");
    }
    let flag = project
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if let Some((project_name, agent)) = target.split_once('@') {
        let project_name = project_name.trim();
        let agent = agent.trim();
        if project_name.is_empty() || agent.is_empty() || agent.contains('@') {
            bail!("route target must be `project@agent`");
        }
        if flag.is_some() {
            bail!("pass the project as `project@agent` or `--project`, not both");
        }
        return Ok((agent.to_string(), Some(project_name.to_string())));
    }
    Ok((target.to_string(), flag))
}

/// Machine-readable catalog description of one agent (names/ids only).
fn catalog_report(agent_id: &str, card: &AgentCard) -> serde_json::Value {
    let runtime = card.runtime.clone().unwrap_or_default();
    let projects: Vec<serde_json::Value> = runtime
        .projects
        .iter()
        .map(|project| {
            serde_json::json!({
                "name": project.name,
                "id": project.id,
                "default": project.default,
                "capabilities": project.capabilities,
            })
        })
        .collect();
    serde_json::json!({
        "ok": true,
        "agent_id": agent_id,
        "online": true,
        "node_version": card.version,
        "version_skew": classify_version_skew(env!("CARGO_PKG_VERSION"), &card.version).as_str(),
        "project_aware_dispatch": card.capabilities.project_aware_dispatch,
        "default_project": runtime.default_project,
        "projects": projects,
        "workspace_refs": runtime.workspace_refs,
        "default_workspace_ref": runtime.default_workspace_ref,
    })
}

/// One-line human rendering of a [`catalog_report`].
fn format_catalog_report(report: &serde_json::Value) -> String {
    let agent = report["agent_id"].as_str().unwrap_or("");
    if report["online"].as_bool() != Some(true) {
        return format!(
            "{agent}: offline ({})",
            report["error"].as_str().unwrap_or("unreachable")
        );
    }
    let aware = report["project_aware_dispatch"].as_bool().unwrap_or(false);
    let projects = report["projects"]
        .as_array()
        .map(|projects| {
            if projects.is_empty() {
                "(none)".to_string()
            } else {
                projects
                    .iter()
                    .map(|project| {
                        let name = project["name"].as_str().unwrap_or("?");
                        if project["default"].as_bool() == Some(true) {
                            format!("{name} (default)")
                        } else {
                            name.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        })
        .unwrap_or_else(|| "(none)".to_string());
    format!(
        "{agent} -> projects: {projects} [version {}, project_aware={aware}]",
        report["node_version"].as_str().unwrap_or("?")
    )
}

/// Apply the same `project@agent` sugar to `send`, where omitting the project is
/// still valid (single-project nodes keep the legacy agent-id form).
fn coerce_send_target(target: &str, project: Option<String>) -> Result<(String, Option<String>)> {
    let target = target.trim();
    if target.is_empty() {
        bail!("agent target must not be empty");
    }
    if let Some((project_name, agent)) = target.split_once('@') {
        let project_name = project_name.trim();
        let agent = agent.trim();
        if project_name.is_empty()
            || agent.is_empty()
            || agent.contains('@')
            || project_name.contains('/')
            || project_name.contains('\\')
        {
            bail!("agent target must be `agent`, `all`, `project@agent`, or `project@all`");
        }
        if project
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_some()
        {
            bail!("pass the project as `project@agent`/`project@all` or `--project`, not both");
        }
        return Ok((agent.to_string(), Some(project_name.to_string())));
    }
    Ok((target.to_string(), project))
}

fn resolve_cli_config(flag: Option<PathBuf>) -> PathBuf {
    let resolved = config::resolve_config(flag.as_deref());
    if resolved.source == config::ConfigSource::Cwd {
        tracing::warn!(
            "Using CWD config `{}` (takes precedence over `{}`). Run `a2a config migrate` to move configs into the per-OS config directory.",
            resolved.path.display(),
            resolved.layout.config_dir.display(),
        );
    }
    resolved.path
}

fn resolve_cli_local_config(flag: Option<PathBuf>) -> PathBuf {
    let resolved = config::resolve_local_config(flag.as_deref());
    if resolved.source == config::ConfigSource::Cwd {
        tracing::warn!(
            "Using CWD config `{}` (takes precedence over `{}`). Run `a2a config migrate` to move configs into the per-OS config directory.",
            resolved.path.display(),
            resolved.layout.config_dir.display(),
        );
    }
    resolved.path
}

fn sanitize_file_stem(name: &str) -> String {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let stem = stem.trim_matches('.');
    if stem.is_empty() {
        "node".to_string()
    } else {
        stem.to_string()
    }
}

/// One row of the `a2a status` table (never contains a bearer token).
#[derive(Debug, Clone, Default)]
struct StatusRow {
    node: String,
    status: String,
    os: String,
    provider: String,
    mode: String,
    transport: String,
    version: String,
    busy_queue: String,
    latency: String,
    projects: String,
    workspaces: String,
}

/// One `status` row for a peer that is not approved yet. Kept as a helper so the
/// "show but never probe" behaviour has a direct unit test.
fn awaiting_approval_status_row(node: &str) -> StatusRow {
    StatusRow {
        node: node.to_string(),
        status: "pending".to_string(),
        os: "-".to_string(),
        provider: "-".to_string(),
        mode: "-".to_string(),
        transport: "-".to_string(),
        version: "-".to_string(),
        busy_queue: "-".to_string(),
        latency: "-".to_string(),
        projects: "-".to_string(),
        workspaces: "-".to_string(),
    }
}

fn awaiting_approval_status_json(node: &str) -> serde_json::Value {
    serde_json::json!({
        "id": node,
        "status": "pending",
        "pending": true,
    })
}

/// Render a fixed-column, token-free status table (header + rows).
fn render_status_table(rows: &[StatusRow]) -> String {
    let headers = [
        "NODE",
        "STATUS",
        "OS",
        "PROVIDER",
        "MODE",
        "TRANSPORT",
        "VERSION",
        "BUSY/QUEUE",
        "LATENCY",
        "PROJECTS",
        "WORKSPACES",
    ];
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            vec![
                row.node.clone(),
                row.status.clone(),
                row.os.clone(),
                row.provider.clone(),
                row.mode.clone(),
                row.transport.clone(),
                row.version.clone(),
                row.busy_queue.clone(),
                row.latency.clone(),
                row.projects.clone(),
                row.workspaces.clone(),
            ]
        })
        .collect();
    render_table(&headers, &rows)
}

/// Render a fixed-column table: header, `---` separator, then one line per row.
/// Rows are rendered against the header width, so a short row is padded and an
/// over-long row is truncated instead of panicking on an index in release.
fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(column, header)| {
            rows.iter()
                .map(|row| {
                    row.get(column)
                        .map(|cell| cell.chars().count())
                        .unwrap_or(0)
                })
                .max()
                .unwrap_or(0)
                .max(header.chars().count())
        })
        .collect();

    let render_line = |row: &[String]| {
        (0..widths.len())
            .map(|column| {
                let cell = row.get(column).map(String::as_str).unwrap_or("");
                format!("{cell:<width$}", width = widths[column])
            })
            .collect::<Vec<_>>()
            .join("  ")
    };

    let header_row: Vec<String> = headers.iter().map(|header| header.to_string()).collect();
    let mut out = String::new();
    out.push_str(render_line(&header_row).trim_end());
    out.push('\n');
    let separator = widths
        .iter()
        .map(|width| "-".repeat(*width))
        .collect::<Vec<_>>()
        .join("  ");
    out.push_str(separator.trim_end());
    out.push('\n');
    for row in rows {
        out.push_str(render_line(row).trim_end());
        out.push('\n');
    }
    out
}

/// One mesh node as seen by `a2a projects` (never carries a token).
#[derive(Debug, Clone)]
struct ProjectNodeReport {
    node: String,
    online: bool,
    /// A peer that has not been approved by the operator. It is neither online
    /// nor a failure: it is simply not part of the routable mesh yet.
    pending: bool,
    version: String,
    project_aware: bool,
    projects: Vec<a2a::ProjectRef>,
    error: Option<String>,
}

impl ProjectNodeReport {
    fn from_card(node: &str, card: &AgentCard) -> Self {
        let runtime = card.runtime.clone().unwrap_or_default();
        Self {
            node: node.to_string(),
            online: true,
            pending: false,
            version: card.version.clone(),
            project_aware: card.capabilities.project_aware_dispatch,
            projects: runtime.projects,
            error: None,
        }
    }

    fn offline(node: &str, error: String) -> Self {
        Self {
            node: node.to_string(),
            online: false,
            pending: false,
            version: "-".to_string(),
            project_aware: false,
            projects: Vec::new(),
            error: Some(error),
        }
    }

    /// A remotely-paired peer awaiting approval: listed, never probed, and not
    /// counted as an offline node for the exit code.
    fn awaiting_approval(node: &str) -> Self {
        Self {
            node: node.to_string(),
            online: false,
            pending: true,
            version: "-".to_string(),
            project_aware: false,
            projects: Vec::new(),
            error: Some("pending operator approval".to_string()),
        }
    }
}

/// One row of the `a2a projects` table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ProjectRow {
    node: String,
    project: String,
    id: String,
    default: String,
    version: String,
    online: String,
}

fn project_rows(reports: &[ProjectNodeReport]) -> Vec<ProjectRow> {
    let mut rows = Vec::new();
    for report in reports {
        if !report.online {
            rows.push(ProjectRow {
                node: report.node.clone(),
                project: "-".to_string(),
                id: "-".to_string(),
                default: "-".to_string(),
                version: "-".to_string(),
                online: "offline".to_string(),
            });
            continue;
        }
        if report.projects.is_empty() {
            // A node on an old version advertises no catalog; keep it visible.
            rows.push(ProjectRow {
                node: report.node.clone(),
                project: "-".to_string(),
                id: "-".to_string(),
                default: "-".to_string(),
                version: report.version.clone(),
                online: "online".to_string(),
            });
            continue;
        }
        for project in &report.projects {
            rows.push(ProjectRow {
                node: report.node.clone(),
                project: project.name.clone(),
                id: if project.id.is_empty() {
                    "-".to_string()
                } else {
                    project.id.clone()
                },
                default: if project.default { "yes" } else { "no" }.to_string(),
                version: report.version.clone(),
                online: "online".to_string(),
            });
        }
    }
    rows
}

fn project_json(reports: &[ProjectNodeReport]) -> Vec<serde_json::Value> {
    reports
        .iter()
        .map(|report| {
            if !report.online {
                return serde_json::json!({
                    "node": report.node,
                    "online": false,
                    "error": report.error.clone().unwrap_or_else(|| "unreachable".to_string()),
                });
            }
            let projects: Vec<serde_json::Value> = report
                .projects
                .iter()
                .map(|project| {
                    serde_json::json!({
                        "name": project.name,
                        "id": project.id,
                        "default": project.default,
                        "capabilities": project.capabilities,
                    })
                })
                .collect();
            serde_json::json!({
                "node": report.node,
                "online": true,
                "version": report.version,
                "project_aware_dispatch": report.project_aware,
                "projects": projects,
            })
        })
        .collect()
}

/// Offline peers are normal in a mesh, so only a fully unreachable config is a
/// failure. An empty config has nothing to probe and is not an error either.
fn projects_exit_code(reports: &[ProjectNodeReport]) -> i32 {
    // Pending peers are neither online nor a failure; only a config whose
    // considered nodes are all offline fails.
    let considered: Vec<&ProjectNodeReport> =
        reports.iter().filter(|report| !report.pending).collect();
    if !considered.is_empty() && considered.iter().all(|report| !report.online) {
        1
    } else {
        0
    }
}

fn format_projects(reports: &[ProjectNodeReport]) -> String {
    let rows: Vec<Vec<String>> = project_rows(reports)
        .into_iter()
        .map(|row| {
            vec![
                row.node,
                row.project,
                row.id,
                row.default,
                row.version,
                row.online,
            ]
        })
        .collect();
    let mut out = render_table(
        &["NODE", "PROJECT", "ID", "DEFAULT", "VERSION", "ONLINE"],
        &rows,
    );
    for report in reports.iter().filter(|report| !report.online) {
        out.push_str(&format!(
            "{}: offline ({})\n",
            report.node,
            shorten_error(report.error.as_deref().unwrap_or("unreachable"))
        ));
    }
    out
}

/// One short, single-line error for the offline note under the table.
fn shorten_error(error: &str) -> String {
    one_line_capped(error, 160)
}

/// First line of `error`, trimmed, truncated to `max` characters with an ellipsis.
fn one_line_capped(error: &str, max: usize) -> String {
    let one_line = error.lines().next().unwrap_or(error).trim();
    if one_line.chars().count() <= max {
        return one_line.to_string();
    }
    let mut short: String = one_line.chars().take(max).collect();
    short.push_str("...");
    short
}

struct InitOptions {
    name: String,
    mode: BackendMode,
    workspace: PathBuf,
    allow_workspaces: Vec<PathBuf>,
    config: PathBuf,
    target: McpTarget,
    token_file: PathBuf,
    mcp_output: PathBuf,
    service_path: PathBuf,
    force: bool,
    apply: bool,
    iroh: bool,
    iroh_only: bool,
    serve_opts: ServiceServeOptions,
}

/// Shared implementation of `a2a init` (idempotent: existing files are kept unless `force`).
fn run_init(options: InitOptions) -> Result<serde_json::Value> {
    let exe = std::env::current_exe()?;
    let InitOptions {
        name,
        mode,
        workspace,
        allow_workspaces,
        config,
        target,
        token_file,
        mcp_output,
        service_path,
        force,
        apply,
        iroh,
        iroh_only,
        serve_opts,
    } = options;
    adapters::validate_extra_args(
        serve_opts
            .permission_mode
            .unwrap_or(adapters::ExecutionMode::Yolo),
        &serve_opts.extra_args,
    )?;

    let token_existed = token_file.exists();
    if force && token_existed {
        std::fs::remove_file(&token_file)?;
    }
    let (token, token_created) = security::load_or_create_auto_token(&token_file)?;

    // Idempotent: an existing MCP config is kept byte-for-byte unless --force is set.
    let mcp_written = force || !mcp_output.exists();
    if mcp_written {
        write_mcp_config(target, &exe, &config, &mcp_output)?;
    }

    let service_args = service_serve_args_with_opts(
        &name,
        mode,
        &workspace,
        &allow_workspaces,
        iroh_only,
        iroh,
        None,
        Some(&token_file),
        OpenCodeBackend::Auto,
        None,
        None,
        false,
        None,
        None,
        None,
        None,
        None,
        None,
        &serve_opts,
    );
    let service_written = force || !service_path.exists();
    if service_written {
        if let Some(parent) = service_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        write_service_file(
            &service_path,
            &render_service_for_os(&name, &exe, &workspace, &service_args),
        )?;
    }
    let apply_results = if apply && service_written {
        Some(ops::execute_service_plan(&ops::service_control_plan(
            std::env::consts::OS,
            "install",
            &name,
            &service_path,
        )))
    } else {
        None
    };

    Ok(serde_json::json!({
        "status": "ok",
        "name": name,
        "workspace": workspace.display().to_string(),
        "mode": mode.as_str(),
        "detected_providers": detect_local_providers(),
        "token_file": token_file.display().to_string(),
        "token_created": token_created,
        "token_length": token.len(),
        "agents_config": config.display().to_string(),
        "mcp_config": {
            "path": mcp_output.display().to_string(),
            "written": mcp_written,
        },
        "service": {
            "path": service_path.display().to_string(),
            "written": service_written,
            "apply": apply,
            "results": apply_results,
        },
    }))
}

fn write_mcp_config(
    target: McpTarget,
    exe_path: &std::path::Path,
    config_path: &std::path::Path,
    output_path: &std::path::Path,
) -> Result<serde_json::Value> {
    let mut doc: serde_json::Value = if output_path.exists() {
        let raw = std::fs::read_to_string(output_path)?;
        serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };

    if !doc.is_object() {
        doc = serde_json::json!({});
    }

    let exe_str = exe_path.display().to_string();
    let cfg_str = config_path.display().to_string();

    match target {
        McpTarget::Opencode => {
            let root = doc.as_object_mut().expect("verified object");
            if !root.contains_key("$schema") {
                root.insert(
                    "$schema".to_string(),
                    serde_json::json!("https://opencode.ai/config.json"),
                );
            }
            let mcp_entry = root.entry("mcp").or_insert_with(|| serde_json::json!({}));
            if !mcp_entry.is_object() {
                *mcp_entry = serde_json::json!({});
            }
            mcp_entry.as_object_mut().expect("verified object").insert(
                "a2a".to_string(),
                serde_json::json!({
                    "type": "local",
                    "command": [exe_str, "mcp", "--config", cfg_str],
                    "enabled": true
                }),
            );
        }
        McpTarget::Antigravity | McpTarget::Claude => {
            let root = doc.as_object_mut().expect("verified object");
            let servers_entry = root
                .entry("mcpServers")
                .or_insert_with(|| serde_json::json!({}));
            if !servers_entry.is_object() {
                *servers_entry = serde_json::json!({});
            }
            servers_entry
                .as_object_mut()
                .expect("verified object")
                .insert(
                    "a2a".to_string(),
                    serde_json::json!({
                        "command": exe_str,
                        "args": ["mcp", "--config", cfg_str]
                    }),
                );
        }
        McpTarget::Generic => {
            let root = doc.as_object_mut().expect("verified object");
            let servers_entry = root
                .entry("mcpServers")
                .or_insert_with(|| serde_json::json!({}));
            if !servers_entry.is_object() {
                *servers_entry = serde_json::json!({});
            }
            servers_entry
                .as_object_mut()
                .expect("verified object")
                .insert(
                    "a2a".to_string(),
                    serde_json::json!({
                        "type": "stdio",
                        "command": exe_str,
                        "args": ["mcp", "--config", cfg_str]
                    }),
                );
        }
    }

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let formatted = serde_json::to_string_pretty(&doc)? + "\n";
    std::fs::write(output_path, formatted)?;
    Ok(doc)
}

/// Prints task status plus any newly observed activity entries for `task --watch`.
struct TaskWatchPrinter {
    agent_id: String,
    task_id: String,
    printed_events: usize,
}

impl TaskWatchPrinter {
    fn new(agent_id: impl Into<String>, task_id: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            task_id: task_id.into(),
            printed_events: 0,
        }
    }

    /// Render activity entries not printed yet, deduping by position (a shrinking buffer resets).
    fn render_new_events(&mut self, task: &serde_json::Value) -> Vec<String> {
        let Some(events) = task.get("events").and_then(|value| value.as_array()) else {
            self.printed_events = 0;
            return Vec::new();
        };
        if events.len() < self.printed_events {
            self.printed_events = 0;
        }
        let created_at = task
            .get("created_at")
            .and_then(|value| value.as_u64())
            .unwrap_or(0);
        let mut lines = Vec::new();
        for event in &events[self.printed_events..] {
            let summary = event
                .get("summary")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .trim();
            if summary.is_empty() {
                continue;
            }
            let ts_ms = event
                .get("ts_ms")
                .and_then(|value| value.as_u64())
                .unwrap_or(0);
            let offset_secs = ts_ms.saturating_sub(created_at) / 1000;
            lines.push(format!("[{}] [+{}s] {summary}", self.agent_id, offset_secs));
        }
        self.printed_events = events.len();
        lines
    }

    fn print(&mut self, task: &serde_json::Value) {
        let (state, updated_at) = task_state_and_updated_at(task);
        println!(
            "[{}] task {}: {state} (updated_at={updated_at})",
            self.agent_id, self.task_id
        );
        for line in self.render_new_events(task) {
            println!("{line}");
        }
    }
}

/// Watch a task on an `iroh://` peer via realtime `op = "subscribe"` streaming.
///
/// Falls back to `tasks/get` polling when the peer predates the subscribe operation,
/// so mixed-version meshes keep working.
async fn watch_task_iroh<F>(
    client: &Client,
    entry: &AgentEntry,
    task_id: &str,
    poll_ms: u64,
    timeout_secs: u64,
    mut on_update: F,
) -> Result<serde_json::Value>
where
    F: FnMut(&serde_json::Value),
{
    let timeout = Duration::from_secs(timeout_secs);
    let resolved_token = entry.resolve_token(None)?;
    let streamed = tokio::time::timeout(
        timeout,
        iroh_transport::subscribe_task(
            &entry.url,
            resolved_token.as_deref(),
            task_id,
            None,
            |task| {
                if let Ok(value) = serde_json::to_value(task) {
                    on_update(&value);
                }
            },
        ),
    )
    .await;

    match streamed {
        Ok(Ok(task)) => Ok(serde_json::to_value(task)?),
        Ok(Err(err)) if iroh_transport::is_subscribe_unsupported(&err) => {
            tracing::info!(
                "Peer `{}` does not support Iroh subscribe streaming ({err:#}); falling back to polling",
                entry.id
            );
            watch_task_poll(client, entry, task_id, poll_ms, timeout_secs, on_update).await
        }
        Ok(Err(err)) => Err(err),
        Err(_) => bail!(
            "Timed out after {timeout_secs}s watching task `{task_id}` on `{}`",
            entry.id
        ),
    }
}

fn run_step(command: &mut Command, label: &str) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("Failed to run {label}"))?;
    if !output.status.success() {
        bail!(
            "{label} failed (exit {}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "a2a.exe"
    } else {
        "a2a"
    }
}

/// Locate a build tool even when the process was launched by a service manager
/// whose PATH omits toolchain directories (launchd/systemd drop `~/.cargo/bin`).
fn tool_command(name: &str) -> Command {
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home = std::path::PathBuf::from(home);
        for candidate in [
            home.join(".cargo/bin").join(name),
            std::path::PathBuf::from("/opt/homebrew/bin").join(name),
            std::path::PathBuf::from("/usr/local/bin").join(name),
        ] {
            if candidate.is_file() {
                return Command::new(candidate);
            }
        }
    }
    Command::new(name)
}

/// Strip `--detach` / `--detach-log <file>` from an argv before re-exec.
fn filter_detach_args<I>(args: I) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut out = Vec::new();
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        let text = arg.to_string_lossy();
        if text == "--detach" {
            continue;
        }
        if text == "--detach-log" {
            skip_next = true;
            continue;
        }
        if text.starts_with("--detach-log=") {
            continue;
        }
        out.push(arg);
    }
    out
}

/// Re-spawn this executable without the detach flags, with output redirected to
/// `log`, and return the child pid. The caller exits immediately so a parent
/// process-tree kill (the worker idle watchdog) can no longer reach the upgrade.
fn spawn_detached_upgrade(log: &std::path::Path) -> Result<u32> {
    let exe = std::env::current_exe()?;
    let args = filter_detach_args(std::env::args_os().skip(1));

    if let Some(parent) = log.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::File::create(log)
        .with_context(|| format!("Failed to create upgrade log {}", log.display()))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(file.try_clone()?))
        .stderr(std::process::Stdio::from(file));

    #[cfg(windows)]
    let child = {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB);
        match cmd.spawn() {
            Ok(child) => child,
            // Some job objects forbid breakaway; detached + own group is enough
            // for `taskkill /T` to lose track once this parent exits.
            Err(_) => {
                cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
                cmd.spawn()
                    .with_context(|| "Failed to spawn detached upgrade")?
            }
        }
    };
    #[cfg(not(windows))]
    let child = cmd
        .spawn()
        .with_context(|| "Failed to spawn detached upgrade")?;

    Ok(child.id())
}

fn upgrade_candidate_from_repo(
    repo: &std::path::Path,
    remote: &str,
    branch: &str,
    current_exe: &std::path::Path,
) -> Result<PathBuf> {
    run_step(
        tool_command("git")
            .arg("-C")
            .arg(repo)
            .args(["fetch", remote]),
        "git fetch",
    )?;
    let merge_target = format!("{remote}/{branch}");
    run_step(
        tool_command("git")
            .arg("-C")
            .arg(repo)
            .args(["merge", "--ff-only", &merge_target]),
        "git merge --ff-only",
    )?;

    let default_target_dir = repo.join("target");
    let default_candidate = default_target_dir.join("release").join(binary_name());
    let same_file = std::fs::canonicalize(&default_candidate)
        .ok()
        .zip(std::fs::canonicalize(current_exe).ok())
        .is_some_and(|(candidate, current)| candidate == current);

    let mut build = tool_command("cargo");
    build
        .args(["build", "--release", "--manifest-path"])
        .arg(repo.join("Cargo.toml"));
    let target_dir = if same_file {
        let dir = default_target_dir.join(format!("upgrade-{}", std::process::id()));
        build.arg("--target-dir").arg(&dir);
        dir
    } else {
        default_target_dir
    };
    run_step(&mut build, "cargo build --release")?;

    let candidate = target_dir.join("release").join(binary_name());
    if !candidate.is_file() {
        bail!("cargo build did not produce {}", candidate.display());
    }
    Ok(candidate)
}

/// Parse `a2a 0.4.0` into `(0, 4, 0)`.
fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let raw = text
        .split_whitespace()
        .last()?
        .trim_start_matches(['v', 'V']);
    let mut parts = raw.split(['.', '-', '+']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VersionSkew {
    Same,
    PatchSkew,
    MinorSkew,
    MajorSkew,
    Unknown,
}

impl VersionSkew {
    fn as_str(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::PatchSkew => "patch_skew",
            Self::MinorSkew => "minor_skew",
            Self::MajorSkew => "major_skew",
            Self::Unknown => "unknown",
        }
    }

    fn is_significant(self) -> bool {
        matches!(self, Self::MinorSkew | Self::MajorSkew)
    }
}

fn classify_version_skew(local: &str, remote: &str) -> VersionSkew {
    let (Some((l_maj, l_min, l_pat)), Some((r_maj, r_min, r_pat))) =
        (parse_version(local), parse_version(remote))
    else {
        return VersionSkew::Unknown;
    };
    if l_maj != r_maj {
        VersionSkew::MajorSkew
    } else if l_min != r_min {
        VersionSkew::MinorSkew
    } else if l_pat != r_pat {
        VersionSkew::PatchSkew
    } else {
        VersionSkew::Same
    }
}

fn format_version_skew_warning(agent_id: &str, local: &str, remote: &str) -> Option<String> {
    let skew = classify_version_skew(local, remote);
    if !skew.is_significant() {
        return None;
    }
    Some(format!(
        "warning: version skew on `{agent_id}` (local {local} vs peer {remote}, {}) — some RPCs or capabilities may differ",
        skew.as_str()
    ))
}

fn format_status_skew_banner(rows: &[StatusRow], local: &str) -> Option<String> {
    let skewed: Vec<String> = rows
        .iter()
        .filter(|row| row.status == "online")
        .filter(|row| classify_version_skew(local, &row.version).is_significant())
        .map(|row| format!("{}={}", row.node, row.version))
        .collect();
    if skewed.is_empty() {
        return None;
    }
    Some(format!(
        "warning: version skew detected (local {local}; peers: {}) — consider upgrading skewed nodes",
        skewed.join(", ")
    ))
}

/// Verify the candidate is a real `a2a` binary and that it is not older
/// than the currently running build. A downgrade would silently undo fixes, so
/// it needs an explicit opt-in rather than passing `--version` at all.
fn verify_candidate_version(
    path: &std::path::Path,
    running_version: &str,
    allow_downgrade: bool,
) -> Result<()> {
    let output = Command::new(path)
        .arg("--version")
        .output()
        .with_context(|| format!("Failed to run {} --version", path.display()))?;
    if !output.status.success() {
        bail!("{} --version exited with {}", path.display(), output.status);
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !text.contains("a2a") {
        bail!(
            "{} --version does not report a2a: {}",
            path.display(),
            text.trim()
        );
    }
    let candidate = parse_version(&text)
        .ok_or_else(|| anyhow!("cannot parse candidate version from `{}`", text.trim()))?;
    let current = parse_version(running_version)
        .ok_or_else(|| anyhow!("cannot parse running version `{running_version}`"))?;
    if candidate < current && !allow_downgrade {
        bail!(
            "candidate is older than the running binary: {}.{}.{} < {}.{}.{}. Pass --allow-downgrade if that is intentional.",
            candidate.0,
            candidate.1,
            candidate.2,
            current.0,
            current.1,
            current.2,
        );
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn service_serve_args(
    name: &str,
    mode: BackendMode,
    workspace: &std::path::Path,
    allow_workspaces: &[PathBuf],
    iroh_only: bool,
    iroh: bool,
    token: Option<&str>,
    token_file: Option<&std::path::Path>,
    opencode_backend: OpenCodeBackend,
    opencode_model: Option<&str>,
    idle_timeout_secs: Option<u64>,
    auto_start_opencode: bool,
    opencode_session: Option<&str>,
    timeout_secs: Option<u64>,
    tasks_file: Option<&std::path::Path>,
    audit_log: Option<&std::path::Path>,
    cli_bin: Option<&std::path::Path>,
    cli_args: Option<&str>,
) -> Vec<String> {
    service_serve_args_with_opts(
        name,
        mode,
        workspace,
        allow_workspaces,
        iroh_only,
        iroh,
        token,
        token_file,
        opencode_backend,
        opencode_model,
        idle_timeout_secs,
        auto_start_opencode,
        opencode_session,
        timeout_secs,
        tasks_file,
        audit_log,
        cli_bin,
        cli_args,
        &ServiceServeOptions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn service_serve_args_with_opts(
    name: &str,
    mode: BackendMode,
    workspace: &std::path::Path,
    allow_workspaces: &[PathBuf],
    iroh_only: bool,
    iroh: bool,
    token: Option<&str>,
    token_file: Option<&std::path::Path>,
    opencode_backend: OpenCodeBackend,
    opencode_model: Option<&str>,
    idle_timeout_secs: Option<u64>,
    auto_start_opencode: bool,
    opencode_session: Option<&str>,
    timeout_secs: Option<u64>,
    tasks_file: Option<&std::path::Path>,
    audit_log: Option<&std::path::Path>,
    cli_bin: Option<&std::path::Path>,
    cli_args: Option<&str>,
    opts: &ServiceServeOptions,
) -> Vec<String> {
    let mode_flag = mode.as_str();
    let backend_flag = match opencode_backend {
        OpenCodeBackend::Auto => "auto",
        OpenCodeBackend::V2 => "v2",
        OpenCodeBackend::V1 => "v1",
    };
    let mut args = vec![
        "serve".to_string(),
        "--name".to_string(),
        name.to_string(),
        "--mode".to_string(),
        mode_flag.to_string(),
        "--workspace".to_string(),
        workspace.display().to_string(),
    ];
    if mode == BackendMode::Opencode {
        args.push("--opencode-backend".to_string());
        args.push(backend_flag.to_string());
    }
    if iroh_only {
        args.push("--iroh-only".to_string());
    }
    for allowed in allow_workspaces {
        args.push("--allow-workspace".to_string());
        args.push(allowed.display().to_string());
    }
    if iroh {
        args.push("--iroh".to_string());
    }
    if mode == BackendMode::Opencode && auto_start_opencode {
        args.push("--auto-start-opencode".to_string());
    }
    if let Some(token) = token.map(str::trim).filter(|token| !token.is_empty()) {
        args.push("--token".to_string());
        args.push(token.to_string());
    }
    if let Some(path) = token_file {
        // Never embed plaintext in the service file when a token file was supplied.
        args.push("--token-file".to_string());
        args.push(path.display().to_string());
    }
    if mode == BackendMode::Opencode
        && let Some(model) = opencode_model.map(str::trim).filter(|m| !m.is_empty())
    {
        args.push("--opencode-model".to_string());
        args.push(model.to_string());
    }
    if let Some(idle) = idle_timeout_secs {
        args.push("--idle-timeout-secs".to_string());
        args.push(idle.to_string());
    }
    if mode == BackendMode::Opencode
        && let Some(session) = opencode_session.map(str::trim).filter(|s| !s.is_empty())
    {
        args.push("--opencode-session".to_string());
        args.push(session.to_string());
    }
    if let Some(timeout) = timeout_secs {
        args.push("--timeout-secs".to_string());
        args.push(timeout.to_string());
    }
    if let Some(path) = tasks_file {
        args.push("--tasks-file".to_string());
        args.push(path.display().to_string());
    }
    if let Some(path) = audit_log {
        args.push("--audit-log".to_string());
        args.push(path.display().to_string());
    }
    if let Some(bin) = cli_bin {
        let mut exec_cmd = bin.display().to_string();
        if let Some(extra) = cli_args.map(str::trim).filter(|s| !s.is_empty()) {
            exec_cmd.push(' ');
            exec_cmd.push_str(extra);
        }
        args.push("--exec-cmd".to_string());
        args.push(exec_cmd);
    }
    if let Some(pm) = opts.permission_mode {
        args.push("--permission-mode".to_string());
        args.push(pm.as_str().to_string());
    }
    if let Some(model) = opts
        .model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        args.push("--model".to_string());
        args.push(model.to_string());
    }
    for extra in &opts.extra_args {
        args.push("--extra-args".to_string());
        args.push(extra.clone());
    }
    if let Some(plan_cmd) = opts
        .exec_plan_cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--exec-plan-cmd".to_string());
        args.push(plan_cmd.to_string());
    }
    if let Some(mc) = opts.max_concurrency {
        args.push("--max-concurrency".to_string());
        args.push(mc.to_string());
    }
    if let Some(grace) = opts.shutdown_grace_secs {
        args.push("--shutdown-grace-secs".to_string());
        args.push(grace.to_string());
    }
    if let Some(bind) = opts
        .bind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--bind".to_string());
        args.push(bind.to_string());
    }
    if let Some(port) = opts.port {
        args.push("--port".to_string());
        args.push(port.to_string());
    }
    args
}

#[cfg(any(target_os = "macos", test))]
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(any(target_os = "macos", test))]
fn render_launchd_plist(
    name: &str,
    exe: &std::path::Path,
    workspace: &std::path::Path,
    args: &[String],
) -> String {
    let mut items = String::new();
    for arg in std::iter::once(exe.display().to_string()).chain(args.iter().cloned()) {
        items.push_str(&format!("        <string>{}</string>\n", xml_escape(&arg)));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
    <key>Label</key>\n\
    <string>com.a2a.{name}</string>\n\
    <key>ProgramArguments</key>\n\
    <array>\n\
{items}    </array>\n\
    <key>WorkingDirectory</key>\n\
    <string>{workspace}</string>\n\
    <key>RunAtLoad</key>\n\
    <true/>\n\
    <key>KeepAlive</key>\n\
    <true/>\n\
</dict>\n\
</plist>\n",
        workspace = xml_escape(&workspace.display().to_string())
    )
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn render_systemd_unit(
    name: &str,
    exe: &std::path::Path,
    workspace: &std::path::Path,
    args: &[String],
) -> String {
    let exec = std::iter::once(exe.display().to_string())
        .chain(args.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "[Unit]\n\
Description=a2a node {name}\n\
After=network-online.target\n\
\n\
[Service]\n\
ExecStart={exec}\n\
WorkingDirectory={}\n\
KillMode=process\n\
TimeoutStopSec=35\n\
Restart=always\n\
RestartSec=3\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        workspace.display()
    )
}

#[cfg(any(windows, test))]
fn render_windows_launcher_ps1(
    exe: &std::path::Path,
    workspace: &std::path::Path,
    args: &[String],
) -> String {
    let quote = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let quote_argument = |value: &str| {
        let escaped = value.replace('\'', "''");
        if value.contains(' ') {
            format!("'\"{escaped}\"'")
        } else {
            format!("'{escaped}'")
        }
    };
    let arg_list = args
        .iter()
        .map(|arg| quote_argument(arg))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "$exe = {exe}\n\
$arguments = @({arg_list})\n\
# Prefer C:\\bin\\opencode.exe (v2) over the older %APPDATA%\\npm shim.\n\
$binDir = 'C:\\bin'\n\
$npmDir = Join-Path $env:APPDATA 'npm'\n\
$pathRest = $env:Path -split ';' | Where-Object {{ $_ -and $_ -ne $binDir -and $_ -ne $npmDir }}\n\
$env:Path = (@($binDir, $npmDir) + $pathRest) -join ';'\n\
Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory {workspace} -WindowStyle Hidden\n",
        exe = quote(&exe.display().to_string()),
        workspace = quote(&workspace.display().to_string())
    )
}

#[cfg(windows)]
fn render_service_for_os(
    name: &str,
    exe: &std::path::Path,
    workspace: &std::path::Path,
    args: &[String],
) -> String {
    let _ = name;
    render_windows_launcher_ps1(exe, workspace, args)
}

#[cfg(target_os = "macos")]
fn render_service_for_os(
    name: &str,
    exe: &std::path::Path,
    workspace: &std::path::Path,
    args: &[String],
) -> String {
    render_launchd_plist(name, exe, workspace, args)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn render_service_for_os(
    name: &str,
    exe: &std::path::Path,
    workspace: &std::path::Path,
    args: &[String],
) -> String {
    render_systemd_unit(name, exe, workspace, args)
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Parse the `--bind` literal as an IP address, accepting the bracketed IPv6 form
/// (`[::]`) that `SocketAddr` also accepts.
fn parse_bind_ip(bind: &str) -> Result<IpAddr> {
    let trimmed = bind.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    bare.parse::<IpAddr>()
        .with_context(|| format!("invalid --bind `{bind}`: expected an IPv4 or IPv6 address"))
}

/// Fail closed when an HTTP listener would be reachable beyond loopback without
/// authentication.
///
/// Every `message/send` spawns the configured agent CLI, so an unauthenticated
/// listener on `0.0.0.0`/a LAN address is remote code execution. `--no-auth` is the
/// explicit, warned opt-out; loopback remains safe because it is only reachable by
/// local processes (the intended setup behind an SSH/Cloudflare tunnel).
fn guard_http_bind_auth(bind: &str, port: u16, auth_required: bool, no_auth: bool) -> Result<()> {
    if auth_required {
        return Ok(());
    }
    let ip = parse_bind_ip(bind)?;
    if ip.is_loopback() {
        return Ok(());
    }
    if no_auth {
        tracing::warn!(
            "HTTP listener on {bind}:{port} has NO Bearer authentication (--no-auth); any host that can reach this port can submit tasks that execute local agent commands"
        );
        return Ok(());
    }
    bail!(
        "refusing to listen on {bind}:{port} without Bearer authentication: `message/send` executes local agent commands, so an unauthenticated listener is remote code execution; pass --token or --token-file (or --iroh/--iroh-only for an auto-generated token), bind 127.0.0.1 behind a tunnel, or opt out explicitly with --no-auth"
    )
}

fn default_service_path(name: &str) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from("service").join(format!("a2a-{name}.ps1"))
    } else if cfg!(target_os = "macos") {
        home_dir()
            .join("Library/LaunchAgents")
            .join(format!("com.a2a.{name}.plist"))
    } else {
        home_dir()
            .join(".config/systemd/user")
            .join(format!("a2a-{name}.service"))
    }
}

/// Does this rendered service file carry a plaintext Bearer token?
///
/// Every renderer spells the same argv differently: systemd writes `--token s3cr3t`,
/// launchd wraps it as `<string>--token</string><string>s3cr3t</string>`, and the
/// Windows launcher emits `'--token','s3cr3t'`. Matching those spellings one by one is
/// how the Windows form was missed on the first attempt, so quoting is stripped
/// first and `--token` is then recognised as a *token*: it must be followed by a
/// separator, never by another flag character. That keeps `--token-file` (a path,
/// not a secret) out, and catches a renderer nobody has written yet.
fn rendered_holds_secret(rendered: &str) -> bool {
    let unquoted: String = rendered
        .chars()
        .filter(|c| *c != '\'' && *c != '"')
        .collect();
    let argv_flag = unquoted.match_indices("--token").any(|(index, flag)| {
        // The flag must *start* a word: preceded by a separator (or nothing), not by
        // a path character. Otherwise `--workspace /repo/--token` would be treated as
        // a credential and a token-free launcher would be forced to 0600.
        let starts_word = unquoted[..index].chars().next_back().is_none_or(|prev| {
            matches!(prev, ' ' | '\t' | '\r' | '\n' | ',' | '<' | '>' | '=' | '(')
        });
        // ...and must not continue into another flag: `--token-file` is a path.
        let ends_flag = match unquoted[index + flag.len()..].chars().next() {
            None => true,
            Some(next) => matches!(next, ' ' | '\t' | '\r' | '\n' | '=' | ',' | '<' | '>'),
        };
        starts_word && ends_flag
    });
    // A renderer that emits a config object instead of argv would use a key, which
    // has no `--` prefix. `token_file`/`token-file` are paths, not secrets.
    let object_key = (unquoted.contains("token:") || unquoted.contains("token="))
        && !unquoted.contains("token_file")
        && !unquoted.contains("token-file");
    argv_flag || object_key
}

/// Persist a rendered service file.
///
/// A service file that embeds `--token` holds a live mesh credential, so it goes
/// through [`crate::config::write_atomic_private`] (`0600` on Unix) exactly like the
/// registry files; a token-free launcher keeps the previous default mode.
fn write_service_file(path: &std::path::Path, rendered: &str) -> Result<()> {
    if rendered_holds_secret(rendered) {
        crate::config::write_atomic_private(path, rendered.as_bytes())
    } else {
        crate::config::write_atomic(path, rendered.as_bytes())
    }
}

/// Run the async entrypoint on a thread with an explicit stack size.
///
/// The single `main` future is large (one match arm per subcommand) and Rust
/// debug builds materialise its locals on the stack; the default 1 MB Windows
/// main-thread stack overflows before the first subcommand runs.
fn main() -> Result<()> {
    std::thread::Builder::new()
        .name("a2a-main".to_string())
        .stack_size(32 * 1024 * 1024)
        .spawn(|| -> Result<()> {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(run())
        })
        .expect("failed to spawn main runtime thread")
        .join()
        .unwrap_or_else(|_| Err(anyhow!("main runtime thread panicked")))
}

async fn run() -> Result<()> {
    // Always write logs to stderr so MCP stdio stdout stays pure JSON-RPC.
    // Silence noisy internal `iroh` relay logs by default (override with RUST_LOG=debug).
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("a2a=info,iroh=warn")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Serve(serve_args) => {
            let ServeArgs {
                name,
                mode,
                description,
                bind,
                port,
                public_url,
                token,
                token_file,
                no_auth,
                print_token,
                peers_config,
                pair_secret_file,
                allow_ip,
                tls_cert,
                tls_key,
                advertise_lan,
                discovery_port,
                iroh,
                iroh_only,
                iroh_key,
                workspace,
                allow_workspace,
                exec_cmd,
                exec_plan_cmd,
                extra_args,
                permission_mode,
                opencode_session,
                opencode_backend,
                opencode_url,
                auto_start_opencode,
                opencode_model,
                model,
                opencode_user,
                opencode_password,
                timeout_secs,
                idle_timeout_secs,
                max_concurrency,
                max_tasks,
                max_queued_tasks,
                tasks_file,
                allow_peer_id,
                audit_log,
                expose_health_details,
                shutdown_grace_secs,
                max_body_bytes,
                rate_limit_rpm,
                task_ttl_secs,
                worktree_ttl_secs,
                max_worktrees,
            } = *serve_args;
            if iroh_only && advertise_lan {
                bail!(
                    "--advertise-lan cannot be used with --iroh-only because no local HTTP/HTTPS TCP port is bound; use --iroh for dual-stack mode"
                );
            }

            let tls_acceptor = match (tls_cert.as_deref(), tls_key.as_deref()) {
                (Some(cert), Some(key)) => {
                    for msg in collect_cert_expiry_warnings(cert) {
                        tracing::warn!("{msg}");
                    }
                    Some(load_tls_acceptor(cert, key)?)
                }
                (None, None) => None,
                _ => bail!("Both --tls-cert and --tls-key must be provided together"),
            };
            if iroh_only && tls_acceptor.is_some() {
                tracing::warn!(
                    "--tls-cert/--tls-key are ignored in --iroh-only mode (Iroh QUIC uses built-in TLS 1.3)"
                );
            }
            if tls_acceptor.is_none() && !iroh_only {
                if !is_loopback_bind(&bind) {
                    tracing::warn!(
                        "HTTP server is binding non-loopback `{bind}` WITHOUT TLS (--tls-cert/--tls-key); traffic is plaintext http://"
                    );
                }
                if let Some(ref url) = public_url
                    && is_plaintext_non_loopback_http(url)
                {
                    tracing::warn!(
                        "--public-url `{url}` uses plaintext http:// on a non-loopback host; consider https:// or iroh://"
                    );
                }
            }

            let allow_ips = IpAllowlist::parse_entries(&allow_ip)?;
            let allow_peers = PeerAllowlist::parse_entries(&allow_peer_id)?;
            if !allow_peers.is_empty() {
                tracing::info!(
                    "Iroh peer allowlist active ({} endpoint id(s))",
                    allow_peer_id.len()
                );
            }
            let scheme = if tls_acceptor.is_some() {
                "https"
            } else {
                "http"
            };

            let workspace = match workspace {
                Some(p) => p,
                None => std::env::current_dir()?,
            };
            // Canonicalize once so the Agent Card, the project catalog and the
            // execution guard all compare the same form of the default root.
            let workspace = match std::fs::canonicalize(&workspace) {
                Ok(canon) => security::strip_windows_verbatim_prefix(&canon),
                Err(err) => bail!(
                    "workspace `{}` cannot be canonicalized: {err}",
                    workspace.display()
                ),
            };
            let mut allowed_workspaces: Vec<PathBuf> = Vec::new();
            for root in &allow_workspace {
                match std::fs::canonicalize(root) {
                    Ok(canon) => allowed_workspaces.push(canon),
                    Err(err) => {
                        tracing::warn!("Ignoring --allow-workspace `{}`: {err}", root.display());
                    }
                }
            }
            let advertised_url = public_url
                .clone()
                .unwrap_or_else(|| format!("{scheme}://127.0.0.1:{port}"))
                .trim_end_matches('/')
                .to_string()
                + "/";

            let tag = mode.as_str();

            let file_stem = sanitize_file_stem(&name);
            if file_stem != name {
                tracing::warn!(
                    "Node name `{name}` is unsafe as a file name; using `{file_stem}` for token/key files"
                );
            }

            // Resolve the OpenCode backend once, before building the Agent Card, so
            // the advertised `projectAwareDispatch` capability matches what the worker
            // can actually honor (v1 drives a shared `opencode serve` in a fixed cwd).
            let resolved_opencode_backend = match mode {
                BackendMode::Opencode => {
                    Some(adapters::resolve_opencode_backend(opencode_backend).await)
                }
                _ => None,
            };
            let project_aware_dispatch = resolved_opencode_backend
                .map(|backend| backend == adapters::OpenCodeBackend::V2)
                .unwrap_or(true);

            let mut card = AgentCard {
                name: name.clone(),
                description: description.clone(),
                url: advertised_url,
                version: env!("CARGO_PKG_VERSION").to_string(),
                default_input_modes: vec!["text".to_string()],
                default_output_modes: vec!["text".to_string()],
                capabilities: AgentCapabilities {
                    streaming: true,
                    push_notifications: false,
                    project_aware_dispatch,
                    provider: Some(tag.to_string()),
                    supported_modes: Vec::new(),
                    max_permission_mode: Some(permission_mode.as_str().to_string()),
                },
                skills: vec![AgentSkill {
                    id: format!("{name}-{tag}"),
                    name: format!("{name} ({tag})"),
                    description: description.clone(),
                    tags: vec!["a2a".to_string(), tag.to_string(), name.clone()],
                    examples: vec!["Check git status and run tests".to_string()],
                }],
                runtime: None,
            };

            adapters::validate_extra_args(permission_mode, &extra_args)?;
            let adapter = match mode {
                BackendMode::Mock => BackendAdapter::Mock {
                    name: name.clone(),
                    workspace,
                },
                BackendMode::Antigravity => BackendAdapter::Antigravity {
                    name: name.clone(),
                    workspace,
                    exec_cmd,
                    timeout_secs,
                    idle_timeout_secs,
                },
                BackendMode::Exec => BackendAdapter::Exec {
                    name: name.clone(),
                    workspace,
                    exec_cmd,
                    exec_plan_cmd,
                    extra_args,
                    timeout_secs,
                    idle_timeout_secs,
                },
                BackendMode::Claude => BackendAdapter::Claude {
                    name: name.clone(),
                    workspace,
                    model,
                    extra_args,
                    timeout_secs,
                    idle_timeout_secs,
                },
                BackendMode::Codex => BackendAdapter::Codex {
                    name: name.clone(),
                    workspace,
                    model,
                    extra_args,
                    timeout_secs,
                    idle_timeout_secs,
                },
                BackendMode::Gemini => BackendAdapter::Gemini {
                    name: name.clone(),
                    workspace,
                    model,
                    extra_args,
                    timeout_secs,
                    idle_timeout_secs,
                },
                BackendMode::Opencode => {
                    let effective_opencode_password =
                        opencode_password.filter(|p| !p.is_empty()).or_else(|| {
                            std::env::var("OPENCODE_SERVER_PASSWORD")
                                .ok()
                                .filter(|p| !p.is_empty())
                        });
                    let resolved_backend =
                        resolved_opencode_backend.expect("opencode backend resolved above");
                    tracing::info!(
                        "OpenCode adapter `{name}` using backend `{resolved_backend:?}` (requested `{opencode_backend:?}`), session `{opencode_session}`, auth_configured `{}`, workspace `{}`",
                        effective_opencode_password.is_some(),
                        workspace.display()
                    );
                    BackendAdapter::OpenCode {
                        name: name.clone(),
                        workspace,
                        backend: resolved_backend,
                        session_mode: opencode_session,
                        opencode_url,
                        username: opencode_user,
                        password: effective_opencode_password,
                        model: opencode_model.or(model),
                        timeout_secs,
                        idle_timeout_secs,
                        client: Client::new(),
                    }
                }
            };

            if adapter.advertised_modes(permission_mode).is_empty() {
                bail!(
                    "adapter `{}` cannot serve any execution mode under `--permission-mode {}` (supported by adapter: {}); for `--mode exec` with `--permission-mode plan`, also pass `--exec-plan-cmd`",
                    adapter.provider_name(),
                    permission_mode.as_str(),
                    adapter
                        .supported_modes()
                        .iter()
                        .map(|m| m.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            card.capabilities.supported_modes = adapter
                .advertised_modes(permission_mode)
                .into_iter()
                .map(|m| m.as_str().to_string())
                .collect();

            let effective_token = if let Some(tok) =
                security::resolve_token(token, token_file.as_deref())?
            {
                Some(tok)
            } else if (iroh || iroh_only) && !no_auth {
                let token_path = PathBuf::from(format!(".a2a-{file_stem}.token"));
                let (tok, created) = security::load_or_create_auto_token(&token_path)?;
                if created {
                    tracing::info!(
                        "Auto-generated 256-bit Bearer token saved to {} (mode 0600)",
                        token_path.display()
                    );
                } else {
                    tracing::info!(
                        "Loaded persisted Bearer token from {}",
                        token_path.display()
                    );
                }
                if print_token {
                    tracing::info!("Bearer token (--print-token): {tok}");
                } else {
                    tracing::info!(
                        "Pass --print-token or read {} to copy the Bearer token for `a2a join`",
                        token_path.display()
                    );
                }
                Some(tok)
            } else {
                None
            };

            let auth_required = effective_token.as_deref().is_some_and(|t| !t.is_empty());

            // `--iroh-only` binds no TCP listener, so only guard when HTTP is exposed.
            if !iroh_only {
                guard_http_bind_auth(&bind, port, auth_required, no_auth)?;
            }

            let iroh_endpoint = if iroh || iroh_only {
                if !allow_ips.is_empty() {
                    tracing::warn!(
                        "--allow-ip applies only to HTTP/HTTPS listeners; Iroh P2P authenticates peers via Ed25519 + TLS 1.3 + Bearer token"
                    );
                }
                if !auth_required {
                    tracing::warn!(
                        "Iroh P2P mode is enabled WITHOUT --token (--no-auth); anyone with this node's EndpointId/ticket can connect via public relays."
                    );
                }
                let key_path = iroh_key
                    .unwrap_or_else(|| PathBuf::from(format!(".a2a-{file_stem}.iroh.key")));
                let secret_key = iroh_transport::load_or_create_secret_key(&key_path)?;
                let endpoint = iroh_transport::bind_server_endpoint(secret_key).await?;
                iroh_transport::wait_for_online(&endpoint, Duration::from_secs(5)).await;
                let ticket = iroh_transport::IrohTicket::new(&name, tag, endpoint.addr());
                let ticket_url = ticket.encode_url()?;

                if iroh_only && public_url.is_none() {
                    card.url = ticket_url.clone();
                }

                tracing::info!("Iroh P2P EndpointId: {}", endpoint.id());
                tracing::info!("Iroh secret key file: {}", key_path.display());
                tracing::info!("Iroh Short URL: iroh://{}", endpoint.id());
                tracing::info!("Iroh Ticket URL: {ticket_url}");
                if auth_required {
                    tracing::info!(
                        "Join from another machine: a2a join \"{ticket_url}\" --token \"<YOUR_TOKEN>\" --config agents.local.json"
                    );
                } else {
                    tracing::info!(
                        "Join from another machine: a2a join \"{ticket_url}\" --config agents.local.json"
                    );
                }

                Some(endpoint)
            } else {
                None
            };

            let _managed_opencode_child = if let BackendAdapter::OpenCode {
                backend,
                opencode_url,
                username: oc_user,
                password: oc_password,
                workspace: oc_workspace,
                ..
            } = &adapter
            {
                let effective = adapters::resolve_opencode_backend(*backend).await;
                match effective {
                    adapters::OpenCodeBackend::V2 => {
                        if auto_start_opencode {
                            if let Some(custom_url) = adapters::opencode_v2_server_arg(opencode_url)
                            {
                                tracing::info!(
                                    "Ensuring OpenCode v2 server is running at `{custom_url}` (--auto-start-opencode)..."
                                );
                            } else {
                                tracing::info!(
                                    "Ensuring OpenCode v2 background service is running (--auto-start-opencode)..."
                                );
                            }
                            let child = adapters::ensure_opencode_v2_running(
                                opencode_url,
                                oc_workspace,
                                oc_user,
                                oc_password.as_deref(),
                                Duration::from_secs(15),
                            )
                            .await?;
                            if child.is_some() {
                                tracing::info!(
                                    "Auto-started managed OpenCode v2 `opencode serve` at `{opencode_url}`"
                                );
                            } else if let Some(svc_url) =
                                adapters::probe_opencode_service_url().await
                            {
                                tracing::info!(
                                    "OpenCode v2 background service ready at `{svc_url}`"
                                );
                            }
                            child
                        } else {
                            None
                        }
                    }
                    adapters::OpenCodeBackend::V1 | adapters::OpenCodeBackend::Auto => {
                        if auto_start_opencode {
                            tracing::info!(
                                "Ensuring OpenCode v1 server is running at `{opencode_url}` (--auto-start-opencode)..."
                            );
                            let child = adapters::ensure_opencode_v1_running(
                                opencode_url,
                                oc_workspace,
                                oc_user,
                                oc_password.as_deref(),
                                Duration::from_secs(15),
                            )
                            .await?;
                            if child.is_some() {
                                tracing::info!(
                                    "Auto-started managed `opencode serve` at `{opencode_url}`"
                                );
                            } else {
                                tracing::info!(
                                    "Reusing already-running `opencode serve` at `{opencode_url}`"
                                );
                            }
                            child
                        } else {
                            let probe = Client::builder()
                                .timeout(Duration::from_secs(2))
                                .build()
                                .ok();
                            let reachable = match probe {
                                Some(c) => c
                                    .get(format!("{}/session", opencode_url.trim_end_matches('/')))
                                    .send()
                                    .await
                                    .is_ok(),
                                None => false,
                            };
                            if !reachable {
                                tracing::warn!(
                                    "OpenCode v1 backend selected, but `{opencode_url}` is not reachable yet. Start `opencode serve --port 4096` or pass --auto-start-opencode."
                                );
                            }
                            None
                        }
                    }
                }
            } else {
                None
            };

            if advertise_lan {
                let announce = AnnounceInfo::new(
                    name.clone(),
                    tag.to_string(),
                    description,
                    port,
                    scheme.to_string(),
                    public_url,
                    auth_required,
                );
                let _advertiser = discovery::spawn_lan_advertiser(discovery_port, announce).await?;
            }

            let effective_peers_config = if auth_required {
                Some(peers_config.unwrap_or_else(|| resolve_cli_local_config(None)))
            } else {
                peers_config
            };
            let effective_pair_secret = match pair_secret_file.as_deref() {
                Some(path) => security::resolve_token(None, Some(path))?,
                None => None,
            };

            let state = ServerState {
                card,
                adapter,
                auth_token: effective_token,
                pair_secret: effective_pair_secret,
                allow_ips,
                peers_config: effective_peers_config,
                tasks: Arc::new(RwLock::new(server::load_tasks_file(tasks_file.as_deref()))),
                aborts: Arc::new(RwLock::new(HashMap::new())),
                cancel_signals: Arc::new(RwLock::new(HashMap::new())),
                events: server::new_event_bus(),
                max_concurrency: (max_concurrency > 0)
                    .then(|| Arc::new(Semaphore::new(max_concurrency))),
                max_tasks,
                max_queued_tasks,
                tasks_file,
                allow_peers,
                audit_log,
                allowed_workspaces,
                project_catalog_cache: Arc::new(crate::project::ProjectCatalogCache::new()),
                sessions: Arc::new(RwLock::new(HashMap::new())),
                session_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                expose_health_details,
                max_permission_mode: permission_mode,
                shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                active_child_pids: Arc::new(
                    std::sync::Mutex::new(std::collections::HashSet::new()),
                ),
                max_body_bytes,
                rate_limiter: security::RateLimiter::new(rate_limit_rpm),
                task_ttl_secs,
                worktree_ttl_secs,
                max_worktrees,
                metrics: Arc::new(server::ServerMetrics::default()),
            };

            if task_ttl_secs > 0 || worktree_ttl_secs > 0 {
                let gc_state = state.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(60));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        server::run_gc_sweep(&gc_state).await;
                    }
                });
            }

            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let shutdown_state = state.clone();
            tokio::spawn(async move {
                server::shutdown_signal().await;
                server::graceful_shutdown(&shutdown_state, shutdown_grace_secs).await;
                let _ = shutdown_tx.send(true);
            });
            let wait_shutdown = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            };

            match (iroh_only, iroh_endpoint) {
                (true, Some(endpoint)) => {
                    iroh_transport::run_iroh_server_with_shutdown(
                        endpoint,
                        state,
                        wait_shutdown(shutdown_rx),
                    )
                    .await?;
                }
                (false, Some(endpoint)) => {
                    let addr: SocketAddr = format!("{bind}:{port}").parse()?;
                    tokio::try_join!(
                        iroh_transport::run_iroh_server_with_shutdown(
                            endpoint,
                            state.clone(),
                            wait_shutdown(shutdown_rx.clone()),
                        ),
                        server::run_server_with_shutdown(
                            addr,
                            state,
                            tls_acceptor,
                            wait_shutdown(shutdown_rx),
                        ),
                    )?;
                }
                _ => {
                    let addr: SocketAddr = format!("{bind}:{port}").parse()?;
                    server::run_server_with_shutdown(
                        addr,
                        state,
                        tls_acceptor,
                        wait_shutdown(shutdown_rx),
                    )
                    .await?;
                }
            }
            security::flush_audit_log();
        }

        Commands::Scan {
            discovery_port,
            broadcast_addr,
            timeout_ms,
            write,
        } => {
            let discovered = discovery::scan_lan(
                discovery_port,
                &broadcast_addr,
                Duration::from_millis(timeout_ms),
            )
            .await?;
            if let Some(path) = write {
                let outcome = discovery::merge_into_registry_file(&path, &discovered)?;
                eprintln!(
                    "Wrote {} agent(s) to {} (discovered {} on LAN, added {}, unchanged {})",
                    outcome.registry.agents.len(),
                    path.display(),
                    discovered.len(),
                    outcome.added,
                    outcome.unchanged
                );
                if !outcome.uncredentialed.is_empty() {
                    eprintln!(
                        "New entries were saved without a token. Provision credentials explicitly, e.g. `a2a join <url> --id {} --token-file <file>`",
                        outcome.uncredentialed.join("`/`")
                    );
                }
            }
            println!("{}", serde_json::to_string_pretty(&discovered)?);
        }

        Commands::Join {
            target,
            id,
            role,
            token,
            config,
            ca_cert,
            insecure,
            no_verify,
            self_url,
            self_id,
            self_role,
            self_token,
            pair_secret_file,
            callback_token_file,
            callback_token_env,
        } => {
            let config = resolve_cli_local_config(config);
            let normalized_target = if iroh_transport::is_iroh_url(&target) {
                iroh_transport::normalize_iroh_url(&target)
            } else {
                target.trim().to_string()
            };
            let (inferred_id, inferred_role, transport) = if iroh_transport::is_iroh_url(
                &normalized_target,
            ) {
                let parsed = iroh_transport::parse_target(&normalized_target)?;
                let (tid, trole) = match parsed.ticket {
                    Some(t) => (
                        Some(t.id.trim().to_string()).filter(|s| !s.is_empty()),
                        Some(t.role.trim().to_string()).filter(|s| !s.is_empty()),
                    ),
                    None => (None, None),
                };
                (tid, trole, "iroh")
            } else if normalized_target.starts_with("https://") {
                (None, None, "https")
            } else if normalized_target.starts_with("http://") {
                (None, None, "http")
            } else {
                bail!(
                    "Unsupported target `{normalized_target}`: expected `iroh://...`, `http://...`, or `https://...`"
                );
            };

            let agent_id = id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or(inferred_id)
                .ok_or_else(|| {
                    anyhow!(
                        "--id is required when joining a raw URL or raw Iroh EndpointId without a ticket"
                    )
                })?;

            let agent_role = role
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or(inferred_role)
                .unwrap_or_default();

            let provided_token = token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty());

            // Shared atomic merge-by-id writer: holds `<config>.lock` across load+merge+save,
            // preserves entries absent from this join, and avoids writing when unchanged.
            let incoming = AgentEntry {
                id: agent_id.clone(),
                role: agent_role.clone(),
                url: normalized_target.clone(),
                token: provided_token.clone(),
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            };
            let merged = crate::config::merge_registry_atomic(
                &config,
                &[incoming],
                &crate::config::RegistryMergeOptions {
                    expected_revision: None,
                    allowed_dir: None,
                    policy: crate::config::RegistryMergePolicy::Upsert,
                    dry_run: false,
                },
            )
            .map_err(|err| anyhow!("{err}"))?;
            let action = merged.action.as_str();
            let saved_entry = merged.registry.find(&agent_id);
            let saved_role = saved_entry
                .map(|entry| entry.role.clone())
                .unwrap_or(agent_role);
            let effective_token = saved_entry
                .map(|entry| merged.registry.resolve_entry_token(entry))
                .transpose()?
                .flatten();
            let registry = merged.registry;

            let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
            let client =
                build_http_client(Duration::from_secs(15), effective_ca.as_deref(), insecure)?;

            let verification = if no_verify {
                serde_json::json!({
                    "verified": false,
                    "status": "skipped",
                })
            } else {
                let start = std::time::Instant::now();
                match a2a::fetch_agent_card(&client, &normalized_target, effective_token.as_deref())
                    .await
                {
                    Ok(card) => serde_json::json!({
                        "verified": true,
                        "status": "online",
                        "latency_ms": start.elapsed().as_millis(),
                        "name": card.name,
                        "version": card.version,
                        "description": card.description,
                    }),
                    Err(err) => serde_json::json!({
                        "verified": false,
                        "status": "offline",
                        "latency_ms": start.elapsed().as_millis(),
                        "error": format!("{err:#}"),
                    }),
                }
            };

            let mutual_pairing = if let Some(raw_self_url) = self_url {
                let norm_self_url = if iroh_transport::is_iroh_url(&raw_self_url) {
                    iroh_transport::normalize_iroh_url(&raw_self_url)
                } else {
                    raw_self_url.trim().to_string()
                };
                let pair_secret = match pair_secret_file.as_deref() {
                    Some(path) => security::resolve_token(None, Some(path))?,
                    None => None,
                };
                let callback_token_ref = match (
                    callback_token_file
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    callback_token_env
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) {
                    (Some(name), None) => Some(serde_json::json!({ "kind": "file", "name": name })),
                    (None, Some(name)) => Some(serde_json::json!({ "kind": "env", "name": name })),
                    _ => None,
                };
                let peer_token = if callback_token_ref.is_some() {
                    None
                } else {
                    self_token
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .or_else(|| effective_token.clone())
                };
                let mut peer_obj = serde_json::json!({
                    "id": self_id,
                    "role": self_role,
                    "url": norm_self_url,
                });
                if let Some(tok) = peer_token
                    && let Some(map) = peer_obj.as_object_mut()
                {
                    map.insert("token".to_string(), serde_json::json!(tok));
                }
                let mut peer_payload = serde_json::json!({ "peer": peer_obj });
                if let Some(secret) = pair_secret
                    && let Some(map) = peer_payload.as_object_mut()
                {
                    map.insert("pair_secret".to_string(), serde_json::json!(secret));
                }
                if let Some(cb_ref) = callback_token_ref
                    && let Some(map) = peer_payload.as_object_mut()
                {
                    map.insert("callback_token_ref".to_string(), cb_ref);
                }
                match a2a::rpc_call(
                    &client,
                    &normalized_target,
                    effective_token.as_deref(),
                    "mesh/pair",
                    peer_payload,
                )
                .await
                {
                    Ok(res) => serde_json::json!({
                        "paired": true,
                        "remote_result": res,
                    }),
                    Err(err) => serde_json::json!({
                        "paired": false,
                        "error": format!("{err:#}"),
                    }),
                }
            } else {
                serde_json::json!(null)
            };

            let out = serde_json::json!({
                "action": action,
                "config": config.display().to_string(),
                "id": agent_id,
                "role": saved_role,
                "transport": transport,
                "url": normalized_target,
                "auth_configured": effective_token.as_deref().is_some_and(|t| !t.is_empty()),
                "verification": verification,
                "mutual_pairing": mutual_pairing,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }

        Commands::Mcp {
            config,
            ca_cert,
            insecure,
        } => {
            let config = resolve_cli_config(config);
            mcp::run_mcp_stdio(config, ca_cert, insecure).await?;
        }

        Commands::Ping {
            config,
            ca_cert,
            insecure,
        } => {
            let config = resolve_cli_config(config);
            let registry = AgentRegistry::load(&config)?;
            let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
            let client =
                build_http_client(Duration::from_secs(5), effective_ca.as_deref(), insecure)?;
            let result = mcp::discover_agents_json(&client, &registry).await;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }

        Commands::Send {
            agent_id,
            message,
            config,
            async_mode,
            attach_git_diff,
            session_id,
            project,
            workspace,
            worktree,
            execution_mode,
            providers,
            fallback,
            timeout_secs,
            watch,
            patch,
            patch_apply,
            dry_run,
            json,
            ca_cert,
            insecure,
        } => {
            let (agent_id, project) = coerce_send_target(&agent_id, project)?;
            let config = resolve_cli_config(config);
            let registry = AgentRegistry::load(&config)?;
            if agent_id == "all" && (watch || patch || patch_apply) {
                bail!(
                    "`--watch`, `--patch`, and `--patch-apply` are not supported with `send all`"
                );
            }
            let attach_git_diff = attach_git_diff || patch || patch_apply;
            let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
            let client =
                build_http_client(Duration::from_secs(300), effective_ca.as_deref(), insecure)?;
            if dry_run {
                if json {
                    bail!(
                        "`--json` and `--dry-run` are not combined: use `send all --dry-run` for the routing table, or `send all --json` to actually send and get accepted/skipped/failed."
                    );
                }
                if let Some(name) = worktree.as_deref() {
                    bail!(
                        "--dry-run cannot preview --worktree `{name}`: the worktree is created on the node, so nothing local can confirm it. Drop --worktree, or run the send."
                    );
                }
                if agent_id.eq_ignore_ascii_case("auto") {
                    let overrides = mcp::SendOverrides {
                        session_id: None,
                        project,
                        workspace,
                        worktree: None,
                        mode: execution_mode.map(|m| m.as_str().to_string()),
                        timeout_secs,
                    };
                    let code =
                        send_auto_dry_run(&client, &registry, &overrides, &providers).await?;
                    if code != 0 {
                        std::process::exit(code);
                    }
                    return Ok(());
                }
                let code = send_dry_run(
                    &client,
                    &registry,
                    &agent_id,
                    &message,
                    project.as_deref(),
                    workspace.as_deref(),
                )
                .await?;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            let overrides = mcp::SendOverrides {
                session_id,
                project,
                workspace,
                worktree,
                mode: execution_mode.map(|m| m.as_str().to_string()),
                timeout_secs,
            };
            if agent_id.eq_ignore_ascii_case("auto") || agent_id != "all" {
                let dispatch_async = async_mode || watch;
                let (selected_agent_id, mut final_task, mut rendered, banner) =
                    if agent_id.eq_ignore_ascii_case("auto") {
                        mcp::send_auto_routed_raw(
                            &client,
                            &registry,
                            &message,
                            dispatch_async,
                            attach_git_diff,
                            &overrides,
                            &providers,
                            fallback,
                        )
                        .await?
                    } else {
                        let Some(entry) = registry.find(&agent_id) else {
                            let ids: Vec<&str> =
                                registry.agents.iter().map(|a| a.id.as_str()).collect();
                            bail!(
                                "Unknown agent_id `{agent_id}`. Available: {}",
                                ids.join(", ")
                            );
                        };
                        let (task_val, txt) = mcp::send_message_to_entry_raw(
                            &client,
                            entry,
                            &message,
                            dispatch_async,
                            attach_git_diff,
                            &overrides,
                        )
                        .await?;
                        (entry.id.clone(), task_val, txt, None)
                    };

                let task_id = final_task
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();

                if watch {
                    let entry = registry.find(&selected_agent_id).ok_or_else(|| {
                        anyhow::anyhow!(
                            "Selected agent `{selected_agent_id}` missing from registry"
                        )
                    })?;
                    let watch_timeout = timeout_secs.unwrap_or(300);
                    let mut printer = TaskWatchPrinter::new(&selected_agent_id, &task_id);
                    let watched = if iroh_transport::is_iroh_url(&entry.url) {
                        watch_task_iroh(&client, entry, &task_id, 500, watch_timeout, |t| {
                            printer.print(t)
                        })
                        .await?
                    } else {
                        watch_task_sse(&client, entry, &task_id, 500, watch_timeout, |t| {
                            printer.print(t)
                        })
                        .await?
                    };
                    final_task = watched;
                    rendered = format!(
                        "[{selected_agent_id}] {}",
                        a2a::extract_result_text(&final_task)
                    );
                } else if let Some(b) = banner {
                    rendered = format!("{b} {rendered}");
                }

                let patch_report = if patch || patch_apply {
                    if async_mode && !watch {
                        bail!(
                            "`--patch` / `--patch-apply` require blocking or `--watch` completion"
                        );
                    }
                    let diff = patch::extract_git_diff_artifact(&final_task)?;
                    let repo_root = patch::resolve_git_repo_root(std::path::Path::new("."))?;
                    let opts = patch::PatchOptions {
                        apply: patch_apply,
                        ..Default::default()
                    };
                    Some(patch::check_or_apply_patch(
                        &selected_agent_id,
                        &task_id,
                        &diff,
                        &repo_root,
                        &opts,
                    )?)
                } else {
                    None
                };

                if json {
                    let payload = serde_json::json!({
                        "agent": selected_agent_id,
                        "task_id": task_id,
                        "task": final_task,
                        "patch": patch_report,
                    });
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else {
                    println!("{rendered}");
                    if !async_mode || watch {
                        println!("task_id: {task_id}");
                    }
                    if let Some(rep) = patch_report {
                        println!(
                            "patch {}: {} file(s) ({})",
                            if rep.applied { "applied" } else { "checked" },
                            rep.files.len(),
                            rep.files.join(", ")
                        );
                    } else if final_task
                        .get("artifacts")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|arr| {
                            arr.iter()
                                .any(|a| a.get("name") == Some(&serde_json::json!("git-diff")))
                        })
                    {
                        println!("hint: a2a patch {selected_agent_id} {task_id} --check");
                    }
                }
            } else {
                let report = broadcast_send_to_registry(
                    &client,
                    &registry,
                    &message,
                    async_mode,
                    attach_git_diff,
                    &overrides,
                )
                .await;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("{}", mcp::render_broadcast_text(&report));
                }
                // Broadcasting to a mixed fleet usually has targets that do not serve
                // the selector; `skipped` is not a failure. Only zero accepted is.
                if mcp::broadcast_exit_code(&report) != 0 {
                    bail!(
                        "broadcast failed: no target accepted the task (see skipped/failed above)"
                    );
                }
            }
        }

        Commands::Patch {
            agent_id,
            task_id,
            check: _,
            apply,
            allow_dirty,
            allow_binary,
            allow_gitmodules,
            json,
            config,
            ca_cert,
            insecure,
        } => {
            let config = resolve_cli_config(config);
            let registry = AgentRegistry::load(&config)?;
            let Some(entry) = registry.find(&agent_id) else {
                let ids: Vec<&str> = registry.agents.iter().map(|a| a.id.as_str()).collect();
                bail!(
                    "Unknown agent_id `{agent_id}`. Available: {}",
                    ids.join(", ")
                );
            };
            if entry.pending {
                bail!(
                    "peer `{agent_id}` is pending approval; run `a2a peers approve {agent_id}` first"
                );
            }
            let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
            let client =
                build_http_client(Duration::from_secs(30), effective_ca.as_deref(), insecure)?;
            let resolved_token = entry.resolve_token(registry.source_dir.as_deref())?;
            let task = a2a::rpc_call(
                &client,
                &entry.url,
                resolved_token.as_deref(),
                "tasks/get",
                serde_json::json!({ "id": task_id }),
            )
            .await?;
            let diff = patch::extract_git_diff_artifact(&task)?;
            let cwd = std::env::current_dir()?;
            let opts = patch::PatchOptions {
                apply,
                allow_dirty,
                allow_binary,
                allow_gitmodules,
            };
            let report = patch::check_or_apply_patch(&agent_id, &task_id, &diff, &cwd, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "peer={} task={} mode={} files={}",
                    report.agent_id,
                    report.task_id,
                    report.mode,
                    report.files.join(", ")
                );
                if !report.stat.is_empty() {
                    println!("{}", report.stat);
                }
            }
        }

        Commands::Task {
            agent_id,
            task_id,
            watch,
            poll_ms,
            timeout_secs,
            config,
            ca_cert,
            insecure,
        } => {
            let config = resolve_cli_config(config);
            let registry = AgentRegistry::load(&config)?;
            let Some(entry) = registry.find(&agent_id) else {
                let ids: Vec<&str> = registry.agents.iter().map(|a| a.id.as_str()).collect();
                bail!(
                    "Unknown agent_id `{agent_id}`. Available: {}",
                    ids.join(", ")
                );
            };
            let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
            if watch {
                let mut printer = TaskWatchPrinter::new(agent_id.clone(), task_id.clone());
                let final_task = if iroh_transport::is_iroh_url(&entry.url) {
                    let client = build_http_client(
                        Duration::from_secs(15),
                        effective_ca.as_deref(),
                        insecure,
                    )?;
                    watch_task_iroh(&client, entry, &task_id, poll_ms, timeout_secs, |task| {
                        printer.print(task)
                    })
                    .await?
                } else {
                    let client = build_http_client(
                        Duration::from_secs(timeout_secs.max(15)),
                        effective_ca.as_deref(),
                        insecure,
                    )?;
                    watch_task_sse(&client, entry, &task_id, poll_ms, timeout_secs, |task| {
                        printer.print(task)
                    })
                    .await?
                };
                let output = a2a::extract_result_text(&final_task);
                if !output.is_empty() {
                    println!("{output}");
                }
            } else {
                let client =
                    build_http_client(Duration::from_secs(15), effective_ca.as_deref(), insecure)?;
                let resolved_token = registry.resolve_entry_token(entry)?;
                let val = a2a::rpc_call(
                    &client,
                    &entry.url,
                    resolved_token.as_deref(),
                    "tasks/get",
                    serde_json::json!({ "id": task_id }),
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        }

        Commands::Tasks {
            agent_id,
            limit,
            project,
            state,
            json,
            config,
            ca_cert,
            insecure,
        } => {
            let config = resolve_cli_config(config);
            let registry = AgentRegistry::load(&config)?;
            let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
            let client =
                build_http_client(Duration::from_secs(15), effective_ca.as_deref(), insecure)?;
            let mut params_map = serde_json::Map::new();
            if let Some(limit) = limit {
                params_map.insert("limit".to_string(), serde_json::json!(limit));
            }
            if let Some(proj) = project.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                params_map.insert("project".to_string(), serde_json::json!(proj));
            }
            let rpc_params = serde_json::Value::Object(params_map);
            let state_filter = state
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());

            let targets: Vec<AgentEntry> = if agent_id.eq_ignore_ascii_case("all") {
                registry
                    .agents
                    .iter()
                    .filter(|a| !a.pending)
                    .cloned()
                    .collect()
            } else {
                let Some(entry) = registry.find(&agent_id) else {
                    let ids: Vec<&str> = registry.agents.iter().map(|a| a.id.as_str()).collect();
                    bail!(
                        "Unknown agent_id `{agent_id}`. Available: {}",
                        ids.join(", ")
                    );
                };
                vec![entry.clone()]
            };

            if json
                && targets.len() == 1
                && !agent_id.eq_ignore_ascii_case("all")
                && state_filter.is_none()
            {
                let entry = &targets[0];
                let resolved_token = registry.resolve_entry_token(entry)?;
                let val = a2a::rpc_call(
                    &client,
                    &entry.url,
                    resolved_token.as_deref(),
                    "tasks/list",
                    rpc_params,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let source_dir = registry.source_dir.clone();
                let mut set = tokio::task::JoinSet::new();
                for (idx, entry) in targets.into_iter().enumerate() {
                    let client = client.clone();
                    let rpc_params = rpc_params.clone();
                    let source_dir = source_dir.clone();
                    set.spawn(async move {
                        let res = match entry.resolve_token(source_dir.as_deref()) {
                            Ok(tok) => {
                                a2a::rpc_call(
                                    &client,
                                    &entry.url,
                                    tok.as_deref(),
                                    "tasks/list",
                                    rpc_params,
                                )
                                .await
                            }
                            Err(e) => Err(e),
                        };
                        (idx, entry.id, res)
                    });
                }
                let mut peer_results = Vec::new();
                while let Some(joined) = set.join_next().await {
                    if let Ok(item) = joined {
                        peer_results.push(item);
                    }
                }
                peer_results.sort_by_key(|(idx, _, _)| *idx);

                let mut table_rows: Vec<Vec<String>> = Vec::new();
                let mut json_tasks: Vec<serde_json::Value> = Vec::new();
                let mut total_in: u64 = 0;
                let mut total_out: u64 = 0;
                let mut total_cost: f64 = 0.0;
                let mut errors: Vec<String> = Vec::new();

                for (_, node_id, res) in peer_results {
                    match res {
                        Ok(val) => {
                            let arr = val
                                .get("tasks")
                                .and_then(serde_json::Value::as_array)
                                .cloned()
                                .unwrap_or_default();
                            for t in arr {
                                let t_state = t
                                    .pointer("/status/state")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("unknown");
                                if let Some(filter) = state_filter.as_deref()
                                    && !t_state.eq_ignore_ascii_case(filter)
                                {
                                    continue;
                                }
                                let tid = t
                                    .get("id")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("-");
                                let proj = t
                                    .get("project")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("-");
                                let model = t
                                    .pointer("/usage/model")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("-");
                                let inp = t
                                    .pointer("/usage/input_tokens")
                                    .and_then(serde_json::Value::as_u64);
                                let outp = t
                                    .pointer("/usage/output_tokens")
                                    .and_then(serde_json::Value::as_u64);
                                let cost = t
                                    .pointer("/usage/cost_usd")
                                    .and_then(serde_json::Value::as_f64);
                                if let Some(v) = inp {
                                    total_in = total_in.saturating_add(v);
                                }
                                if let Some(v) = outp {
                                    total_out = total_out.saturating_add(v);
                                }
                                if let Some(c) = cost {
                                    total_cost += c;
                                }
                                let tokens_col = match (inp, outp) {
                                    (Some(i), Some(o)) => format!("{i}/{o}"),
                                    (Some(i), None) => format!("{i}/-"),
                                    (None, Some(o)) => format!("-/{o}"),
                                    (None, None) => "-".to_string(),
                                };
                                let cost_col = cost
                                    .map(|c| format!("${c:.4}"))
                                    .unwrap_or_else(|| "-".to_string());
                                table_rows.push(vec![
                                    node_id.clone(),
                                    tid.to_string(),
                                    t_state.to_string(),
                                    proj.to_string(),
                                    model.to_string(),
                                    tokens_col,
                                    cost_col,
                                ]);
                                let mut item = t;
                                if let Some(obj) = item.as_object_mut() {
                                    obj.insert("agent_id".to_string(), serde_json::json!(node_id));
                                }
                                json_tasks.push(item);
                            }
                        }
                        Err(err) => errors.push(format!("{node_id}: {err:#}")),
                    }
                }

                if json {
                    let out = serde_json::json!({
                        "tasks": json_tasks,
                        "summary": {
                            "count": table_rows.len(),
                            "input_tokens": total_in,
                            "output_tokens": total_out,
                            "cost_usd": total_cost,
                        },
                        "errors": errors,
                    });
                    println!("{}", serde_json::to_string_pretty(&out)?);
                } else {
                    let headers = [
                        "NODE", "TASK_ID", "STATE", "PROJECT", "MODEL", "TOKENS", "COST",
                    ];
                    println!("{}", render_table(&headers, &table_rows));
                    println!(
                        "\nTasks: {} | Tokens: in={} out={} | Cost: ${:.4}",
                        table_rows.len(),
                        total_in,
                        total_out,
                        total_cost
                    );
                    for err in errors {
                        eprintln!("warn: {err}");
                    }
                }
            }
        }

        Commands::Cancel {
            agent_id,
            task_id,
            config,
            ca_cert,
            insecure,
        } => {
            let config = resolve_cli_config(config);
            let registry = AgentRegistry::load(&config)?;
            let Some(entry) = registry.find(&agent_id) else {
                let ids: Vec<&str> = registry.agents.iter().map(|a| a.id.as_str()).collect();
                bail!(
                    "Unknown agent_id `{agent_id}`. Available: {}",
                    ids.join(", ")
                );
            };
            let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
            let client =
                build_http_client(Duration::from_secs(15), effective_ca.as_deref(), insecure)?;
            let resolved_token = registry.resolve_entry_token(entry)?;
            let val = a2a::rpc_call(
                &client,
                &entry.url,
                resolved_token.as_deref(),
                "tasks/cancel",
                serde_json::json!({ "id": task_id }),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }

        Commands::Doctor {
            config,
            opencode_url,
            ca_cert,
            insecure,
            fleet,
            json,
        } => {
            let config = resolve_cli_config(config);
            if fleet {
                run_fleet_doctor(&config, ca_cert.as_deref(), insecure, json).await?;
                return Ok(());
            }
            let host = std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .unwrap_or_else(|_| "unknown".to_string());
            let agy_path = find_in_path("agy").map(|p| p.display().to_string());
            let opencode_path = find_in_path("opencode").map(|p| p.display().to_string());
            let claude_path = find_in_path("claude").map(|p| p.display().to_string());
            let codex_path = find_in_path("codex").map(|p| p.display().to_string());
            let gemini_path = find_in_path("gemini").map(|p| p.display().to_string());

            let local_probe = Client::builder().timeout(Duration::from_secs(3)).build()?;
            let opencode_serve_reachable = local_probe
                .get(format!("{}/session", opencode_url.trim_end_matches('/')))
                .send()
                .await
                .is_ok();
            let opencode_service_url = adapters::probe_opencode_service_url().await;
            let opencode_version = adapters::probe_opencode_version().await;
            let opencode_auth_configured = std::env::var("OPENCODE_PASSWORD")
                .ok()
                .is_some_and(|p| !p.is_empty())
                || std::env::var("OPENCODE_SERVER_PASSWORD")
                    .ok()
                    .is_some_and(|p| !p.is_empty());
            let opencode_v2_cli = if opencode_service_url.is_some() {
                true
            } else {
                adapters::detect_opencode_v2().await
            };

            let mut doctor_security_warnings: Vec<String> = Vec::new();
            let (config_status, nodes) = match AgentRegistry::load(&config) {
                Ok(registry) => {
                    let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
                    doctor_security_warnings = collect_security_warnings(
                        &config,
                        effective_ca.as_deref(),
                        insecure,
                        &registry.agents,
                    );
                    let probe_client = build_http_client(
                        Duration::from_secs(3),
                        effective_ca.as_deref(),
                        insecure,
                    )?;
                    let source_dir = registry.source_dir.clone();
                    let mut set = tokio::task::JoinSet::new();
                    for (idx, entry) in registry.agents.iter().cloned().enumerate() {
                        let client = probe_client.clone();
                        let source_dir = source_dir.clone();
                        set.spawn(async move {
                            let start = std::time::Instant::now();
                            let auth_configured = entry.has_auth_configured();
                            let res = match entry.resolve_token(source_dir.as_deref()) {
                                Ok(resolved_token) => {
                                    a2a::fetch_agent_card(
                                        &client,
                                        &entry.url,
                                        resolved_token.as_deref(),
                                    )
                                    .await
                                }
                                Err(err) => Err(err),
                            };
                            let latency_ms = start.elapsed().as_millis();
                            let is_iroh = iroh_transport::is_iroh_url(&entry.url);
                            let transport = if is_iroh {
                                "iroh"
                            } else if entry.url.starts_with("https://") {
                                "https"
                            } else {
                                "http"
                            };
                            let tls_encrypted = is_iroh || entry.url.starts_with("https://");
                            let item = match res {
                                Ok(card) => serde_json::json!({
                                    "id": entry.id,
                                    "url": entry.url,
                                    "transport": transport,
                                    "status": "online",
                                    "latency_ms": latency_ms,
                                    "auth_configured": auth_configured,
                                    "tls": tls_encrypted,
                                    "name": card.name,
                                    "version": card.version,
                                }),
                                Err(err) => serde_json::json!({
                                    "id": entry.id,
                                    "url": entry.url,
                                    "transport": transport,
                                    "status": "offline",
                                    "latency_ms": latency_ms,
                                    "auth_configured": auth_configured,
                                    "tls": tls_encrypted,
                                    "error": format!("{err:#}"),
                                }),
                            };
                            (idx, item)
                        });
                    }
                    let mut ordered = vec![serde_json::Value::Null; registry.agents.len()];
                    while let Some(Ok((idx, val))) = set.join_next().await {
                        ordered[idx] = val;
                    }
                    ("ok".to_string(), ordered)
                }
                Err(err) => (format!("error: {err:#}"), vec![]),
            };

            let report = serde_json::json!({
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "host": host,
                "version": env!("CARGO_PKG_VERSION"),
                "local_tools": {
                    "agy": agy_path,
                    "opencode": opencode_path,
                    "claude": claude_path,
                    "codex": codex_path,
                    "gemini": gemini_path,
                    "opencode_version": opencode_version,
                    "opencode_v2_cli": opencode_v2_cli,
                    "opencode_auth_configured": opencode_auth_configured,
                    "opencode_service_url": opencode_service_url,
                    "opencode_serve_url": opencode_url,
                    "opencode_serve_reachable": opencode_serve_reachable,
                },
                "config": {
                    "path": config.display().to_string(),
                    "status": config_status,
                },
                "security_warnings": doctor_security_warnings,
                "nodes": nodes,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }

        Commands::Service {
            action,
            name,
            mode,
            workspace,
            allow_workspace,
            iroh_only,
            iroh,
            token,
            token_file,
            opencode_backend,
            opencode_model,
            idle_timeout_secs,
            auto_start_opencode,
            output,
            apply,
            opencode_session,
            timeout_secs,
            tasks_file,
            audit_log,
            cli_bin,
            cli_args,
            serve_opts,
        } => {
            let exe = std::env::current_exe()?;
            let workspace = match workspace {
                Some(path) => path,
                None => std::env::current_dir()?,
            };
            adapters::validate_extra_args(
                serve_opts
                    .permission_mode
                    .unwrap_or(adapters::ExecutionMode::Yolo),
                &serve_opts.extra_args,
            )?;
            // Validate mutual exclusion and file readability before rendering any service file.
            let _ = security::resolve_token(token.clone(), token_file.as_deref())?;
            let args = service_serve_args_with_opts(
                &name,
                mode,
                &workspace,
                &allow_workspace,
                iroh_only,
                iroh,
                token.as_deref(),
                token_file.as_deref(),
                opencode_backend,
                opencode_model.as_deref(),
                idle_timeout_secs,
                auto_start_opencode,
                opencode_session.as_deref(),
                timeout_secs,
                tasks_file.as_deref(),
                audit_log.as_deref(),
                cli_bin.as_deref(),
                cli_args.as_deref(),
                &serve_opts,
            );
            let path =
                resolve_absolute_path(&output.unwrap_or_else(|| default_service_path(&name)))?;
            match action {
                ServiceAction::Print => {
                    print!("{}", render_service_for_os(&name, &exe, &workspace, &args));
                }
                ServiceAction::Install => {
                    let rendered = render_service_for_os(&name, &exe, &workspace, &args);
                    if let Some(parent) = path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent)?;
                    }
                    write_service_file(&path, &rendered)?;
                    if apply {
                        let plan = ops::service_control_plan(
                            std::env::consts::OS,
                            "install",
                            &name,
                            &path,
                        );
                        let results = ops::execute_service_plan(&plan);
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "action": "install",
                                "service_file": path.display().to_string(),
                                "apply": true,
                                "results": results,
                            }))?
                        );
                    } else {
                        println!("Installed service file: {}", path.display());
                    }
                }
                ServiceAction::Uninstall => {
                    let mut results = Vec::new();
                    if apply {
                        let plan = ops::service_control_plan(
                            std::env::consts::OS,
                            "uninstall",
                            &name,
                            &path,
                        );
                        results = ops::execute_service_plan(&plan);
                    }
                    if path.exists() {
                        std::fs::remove_file(&path)?;
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "action": "uninstall",
                            "service_file": path.display().to_string(),
                            "removed": !path.exists(),
                            "apply": apply,
                            "results": results,
                        }))?
                    );
                }
                ServiceAction::Status
                | ServiceAction::Start
                | ServiceAction::Stop
                | ServiceAction::Restart => {
                    let verb = match action {
                        ServiceAction::Status => "status",
                        ServiceAction::Start => "start",
                        ServiceAction::Stop => "stop",
                        _ => "restart",
                    };
                    let plan = ops::service_control_plan(std::env::consts::OS, verb, &name, &path);
                    let results = ops::execute_service_plan(&plan);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "action": verb,
                            "service_file": path.display().to_string(),
                            "results": results,
                        }))?
                    );
                }
            }
        }

        Commands::Upgrade {
            from_repo,
            from_binary,
            remote,
            branch,
            dry_run,
            restart_service,
            allow_downgrade,
            detach,
            detach_log,
        } => {
            if detach {
                // Re-exec without `--detach` and let this process exit at once.
                // A parent that exits immediately breaks the caller's process
                // tree, so its idle-timeout `taskkill /T` can no longer reach the
                // real build/swap that can take tens of minutes.
                let log = detach_log.unwrap_or_else(|| PathBuf::from("a2a-upgrade.log"));
                let pid = spawn_detached_upgrade(&log)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "detached": true,
                        "pid": pid,
                        "log": log.display().to_string(),
                    }))?
                );
                return Ok(());
            }
            let current_exe = std::env::current_exe()?;
            let candidate = match (from_binary, from_repo) {
                (Some(binary), _) => binary,
                (None, Some(repo)) => {
                    upgrade_candidate_from_repo(&repo, &remote, &branch, &current_exe)?
                }
                _ => bail!("Pass exactly one of --from-repo or --from-binary"),
            };
            let verify = |path: &std::path::Path| {
                verify_candidate_version(path, env!("CARGO_PKG_VERSION"), allow_downgrade)
            };
            let outcome = ops::replace_binary(&current_exe, &candidate, dry_run, verify)?;
            // Print the swap result BEFORE asking the service manager to restart.
            // When this binary is itself the supervised service, the restart
            // command kills the very process doing the upgrade, so anything
            // printed afterwards is lost.
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "target": current_exe.display().to_string(),
                    "candidate": candidate.display().to_string(),
                    "dry_run": dry_run,
                    "applied": outcome.applied,
                    "backup": outcome.backup.map(|path| path.display().to_string()),
                    "plan": outcome.plan,
                    "restart_service": restart_service,
                }))?
            );
            use std::io::Write as _;
            let _ = std::io::stdout().flush();

            if let Some(name) = restart_service.as_deref().filter(|_| !dry_run) {
                let path = default_service_path(name);
                let restart_results = ops::restart_service(name, &path);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "restarted_service": name,
                        "restart_results": restart_results,
                    }))?
                );
                let _ = std::io::stdout().flush();
            }
        }

        Commands::SetupMcp {
            target,
            config,
            output,
        } => {
            let exe_path = std::env::current_exe()?;
            let resolved = config::resolve_init_config_with_env(
                config.as_deref(),
                &config::ConfigEnv::from_process(),
            );
            let abs_config = resolve_absolute_path(&resolved.path)?;
            let output_path = output.unwrap_or_else(|| match target {
                McpTarget::Opencode => resolved.layout.config_dir.join("opencode.json"),
                McpTarget::Antigravity => resolved
                    .layout
                    .config_dir
                    .join("antigravity_mcp.local.json"),
                McpTarget::Claude => resolved.layout.config_dir.join("claude_mcp.json"),
                McpTarget::Generic => resolved.layout.config_dir.join("mcp_stdio.json"),
            });
            let abs_output = resolve_absolute_path(&output_path)?;
            let doc = write_mcp_config(target, &exe_path, &abs_config, &abs_output)?;
            let summary = serde_json::json!({
                "status": "ok",
                "target": match target {
                    McpTarget::Opencode => "opencode",
                    McpTarget::Antigravity => "antigravity",
                    McpTarget::Claude => "claude",
                    McpTarget::Generic => "generic",
                },
                "output": abs_output.display().to_string(),
                "binary": exe_path.display().to_string(),
                "agents_config": abs_config.display().to_string(),
                "agents_config_exists": abs_config.exists(),
                "written": doc,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }

        Commands::Status {
            config,
            json,
            ca_cert,
            insecure,
        } => {
            let config = resolve_cli_config(config);
            let registry = AgentRegistry::load(&config)?;
            let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
            // Short timeout: an offline peer must never stall the table.
            let client =
                build_http_client(Duration::from_secs(3), effective_ca.as_deref(), insecure)?;
            let mut set = tokio::task::JoinSet::new();
            let count = registry.agents.len();
            let mut rows: Vec<Option<StatusRow>> = (0..count).map(|_| None).collect();
            let mut json_rows = vec![serde_json::Value::Null; count];
            for (idx, entry) in registry.agents.iter().cloned().enumerate() {
                if entry.pending {
                    // Remotely-paired peers are visible but never probed or routed
                    // until an operator approves them.
                    rows[idx] = Some(awaiting_approval_status_row(&entry.id));
                    json_rows[idx] = awaiting_approval_status_json(&entry.id);
                    continue;
                }
                let client = client.clone();
                let source_dir = registry.source_dir.clone();
                set.spawn(async move {
                    let start = std::time::Instant::now();
                    let card = match entry.resolve_token(source_dir.as_deref()) {
                        Ok(resolved_token) => {
                            a2a::fetch_agent_card(&client, &entry.url, resolved_token.as_deref())
                                .await
                        }
                        Err(err) => Err(err),
                    };
                    (idx, entry, card, start.elapsed().as_millis())
                });
            }
            while let Some(joined) = set.join_next().await {
                let Ok((idx, entry, card, latency_ms)) = joined else {
                    continue;
                };
                let (row, value) = match card {
                    Ok(card) => {
                        let runtime = card.runtime.clone().unwrap_or_default();
                        let queue = runtime.queued_tasks;
                        let busy_queue = if runtime.busy {
                            format!("{}/{}", runtime.active_tasks, queue)
                        } else {
                            format!("idle/{queue}")
                        };
                        let workspaces = if !runtime.workspaces.is_empty() {
                            runtime.workspaces.join(",")
                        } else if !runtime.workspace_refs.is_empty() {
                            // v0.5.0 nodes hide paths; show the opaque refs instead.
                            runtime
                                .workspace_refs
                                .iter()
                                .map(|workspace| workspace.r#ref.clone())
                                .collect::<Vec<_>>()
                                .join(",")
                        } else {
                            "-".to_string()
                        };
                        let projects_label = if runtime.projects.is_empty() {
                            "-".to_string()
                        } else {
                            runtime
                                .projects
                                .iter()
                                .map(|project| {
                                    if project.default {
                                        format!("{}*", project.name)
                                    } else {
                                        project.name.clone()
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(",")
                        };
                        let transport = if iroh_transport::is_iroh_url(&entry.url) {
                            "iroh"
                        } else if entry.url.starts_with("https://") {
                            "https"
                        } else {
                            "http"
                        };
                        let provider_label = card
                            .capabilities
                            .provider
                            .clone()
                            .unwrap_or_else(|| "-".to_string());
                        let mode_label = card
                            .capabilities
                            .max_permission_mode
                            .clone()
                            .unwrap_or_else(|| "-".to_string());
                        let row = StatusRow {
                            node: entry.id.clone(),
                            status: "online".to_string(),
                            os: runtime.os.clone().unwrap_or_else(|| "-".to_string()),
                            provider: provider_label,
                            mode: mode_label,
                            transport: transport.to_string(),
                            version: card.version.clone(),
                            busy_queue,
                            latency: format!("{latency_ms}ms"),
                            projects: projects_label,
                            workspaces,
                        };
                        let skew = classify_version_skew(env!("CARGO_PKG_VERSION"), &card.version);
                        let value = serde_json::json!({
                            "id": entry.id,
                            "status": "online",
                            "os": runtime.os,
                            "provider": card.capabilities.provider,
                            "max_permission_mode": card.capabilities.max_permission_mode,
                            "transport": transport,
                            "version": card.version,
                            "version_skew": skew.as_str(),
                            "busy": runtime.busy,
                            "active_tasks": runtime.active_tasks,
                            "queued_tasks": queue,
                            "latency_ms": latency_ms,
                            "default_workspace": runtime.default_workspace,
                            "default_workspace_ref": runtime.default_workspace_ref,
                            "default_project": runtime.default_project,
                            "projects": runtime.projects,
                            "project_aware_dispatch": card.capabilities.project_aware_dispatch,
                            "workspaces": runtime.workspaces,
                            "workspace_refs": runtime.workspace_refs,
                            "orphan_worktrees": runtime.orphan_worktrees,
                        });
                        (row, value)
                    }
                    Err(err) => {
                        let row = StatusRow {
                            node: entry.id.clone(),
                            status: "offline".to_string(),
                            os: "-".to_string(),
                            provider: "-".to_string(),
                            mode: "-".to_string(),
                            transport: "-".to_string(),
                            version: "-".to_string(),
                            busy_queue: "-".to_string(),
                            latency: format!("{latency_ms}ms"),
                            projects: "-".to_string(),
                            workspaces: "-".to_string(),
                        };
                        let value = serde_json::json!({
                            "id": entry.id,
                            "status": "offline",
                            "latency_ms": latency_ms,
                            "error": format!("{err:#}"),
                        });
                        (row, value)
                    }
                };
                rows[idx] = Some(row);
                json_rows[idx] = value;
            }
            let rows: Vec<StatusRow> = rows.into_iter().flatten().collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&json_rows)?);
            } else {
                print!("{}", render_status_table(&rows));
                if let Some(banner) = format_status_skew_banner(&rows, env!("CARGO_PKG_VERSION")) {
                    println!("\n{banner}");
                }
            }
        }

        Commands::Projects {
            config,
            json,
            ca_cert,
            insecure,
        } => {
            let config = resolve_cli_config(config);
            let code = run_projects(config, json, ca_cert, insecure).await?;
            if code != 0 {
                std::process::exit(code);
            }
        }

        Commands::Peers { action } => match action {
            PeersAction::List { config, json } => run_peers_list(resolve_cli_config(config), json)?,
            PeersAction::Approve { id, config } => {
                run_peers_approve(resolve_cli_config(config), &id)?
            }
        },

        Commands::Init {
            name,
            mode,
            workspace,
            allow_workspace,
            config,
            output,
            target,
            token_file,
            force,
            apply,
            iroh,
            iroh_only,
            serve_opts,
        } => {
            let workspace = match workspace {
                Some(path) => path,
                None => std::env::current_dir()?,
            };
            let resolved = config::resolve_init_config_with_env(
                config.as_deref(),
                &config::ConfigEnv::from_process(),
            );
            let stem = sanitize_file_stem(&name);
            let token_file = resolve_absolute_path(
                &token_file.unwrap_or_else(|| resolved.layout.tokens.join(format!("{stem}.token"))),
            )?;
            let config = resolve_absolute_path(&resolved.path)?;
            let mcp_output = resolve_absolute_path(&output.unwrap_or_else(|| {
                match target {
                    McpTarget::Opencode => resolved.layout.config_dir.join("opencode.json"),
                    McpTarget::Antigravity => resolved
                        .layout
                        .config_dir
                        .join("antigravity_mcp.local.json"),
                    McpTarget::Claude => resolved.layout.config_dir.join("claude_mcp.json"),
                    McpTarget::Generic => resolved.layout.config_dir.join("mcp_stdio.json"),
                }
            }))?;
            let service_path = resolve_absolute_path(&default_service_path(&name))?;
            let resolved_mode = mode.unwrap_or_else(detect_preferred_backend_mode);
            let summary = run_init(InitOptions {
                name,
                mode: resolved_mode,
                workspace,
                allow_workspaces: allow_workspace,
                config,
                target,
                token_file,
                mcp_output,
                service_path,
                force,
                apply,
                iroh,
                iroh_only,
                serve_opts,
            })?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }

        Commands::Worktree { action } => match action {
            WorktreeAction::Prune { workspace, force } => {
                let workspace = match workspace {
                    Some(path) => path,
                    None => std::env::current_dir()?,
                };
                let workspace = std::fs::canonicalize(&workspace).unwrap_or(workspace);
                let removed = adapters::prune_worktrees(&workspace, force).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "workspace": workspace.display().to_string(),
                        "force": force,
                        "removed": removed,
                        "remaining": adapters::count_worktrees(&workspace),
                    }))?
                );
            }
        },

        Commands::Route { action } => match action {
            RouteAction::Explain {
                target,
                project,
                config,
                json,
                ca_cert,
                insecure,
            } => {
                // Kept out of line so `main`'s future stays small enough for the
                // default Windows main-thread stack in debug builds.
                let config = resolve_cli_config(config);
                let code = explain_route(target, project, config, json, ca_cert, insecure).await?;
                if code != 0 {
                    std::process::exit(code);
                }
            }
        },

        Commands::Config { action } => match action {
            ConfigAction::Path { config, json } => {
                let resolved = config::resolve_config(config.as_deref());
                if resolved.source == config::ConfigSource::Cwd {
                    tracing::warn!(
                        "Using CWD config `{}` (takes precedence over `{}`). Run `a2a config migrate` to move configs into the per-OS config directory.",
                        resolved.path.display(),
                        resolved.layout.config_dir.display(),
                    );
                }
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resolved.to_path_json())?
                    );
                } else {
                    let payload = resolved.to_path_json();
                    println!(
                        "config_dir: {}",
                        payload["config_dir"].as_str().unwrap_or("")
                    );
                    println!("agents:     {}", payload["agents"].as_str().unwrap_or(""));
                    println!("local:      {}", payload["local"].as_str().unwrap_or(""));
                    println!("tokens:     {}", payload["tokens"].as_str().unwrap_or(""));
                    println!("tasks:      {}", payload["tasks"].as_str().unwrap_or(""));
                    println!("active:     {}", payload["active"].as_str().unwrap_or(""));
                    println!("source:     {}", payload["source"].as_str().unwrap_or(""));
                }
            }
            ConfigAction::Migrate {
                from,
                dry_run,
                force,
                json,
            } => {
                let report = config::migrate_config(&config::MigrateOptions {
                    from,
                    dry_run,
                    force,
                })?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "status: {} (from: {}, config_dir: {})",
                        report.status, report.from, report.config_dir
                    );
                    if report.entries.is_empty() {
                        println!("  (no agents*.json or *.token files found)");
                    } else {
                        for entry in &report.entries {
                            let label = serde_json::to_value(entry.action)
                                .ok()
                                .and_then(|v| v.as_str().map(str::to_string))
                                .unwrap_or_else(|| format!("{:?}", entry.action));
                            println!("  [{label}] {} -> {}", entry.source, entry.destination);
                        }
                    }
                }
            }
            ConfigAction::Export { config, redact } => {
                let config = resolve_cli_config(config);
                let registry = AgentRegistry::load(&config)?;
                if redact {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&registry.redacted_export_json())?
                    );
                } else {
                    println!("{}", serde_json::to_string_pretty(&registry)?);
                }
            }
            ConfigAction::Sync {
                config,
                peer,
                dry_run,
                force,
                json,
                token,
                ca_cert,
                insecure,
            } => {
                let (sync_target, peer_lookup) = match config {
                    Some(explicit) => (explicit, None),
                    None => {
                        let resolved = config::resolve_config(None);
                        if config::is_local_override_config(&resolved.path) && !force {
                            // Never overwrite `agents.local.json` automatically: redirect
                            // default sync writes to the sibling `agents.json`, while still
                            // allowing peer credentials to be looked up from `agents.local.json`.
                            let shared_target = resolved.path.with_file_name("agents.json");
                            (shared_target, Some(resolved.path))
                        } else {
                            (resolved.path, None)
                        }
                    }
                };
                let code = run_config_sync(
                    &sync_target,
                    peer_lookup.as_deref(),
                    &peer,
                    dry_run,
                    force,
                    json,
                    token.as_deref(),
                    ca_cert.as_deref(),
                    insecure,
                )
                .await?;
                if code != 0 {
                    std::process::exit(code);
                }
            }
            ConfigAction::Diff {
                config,
                against,
                json,
                token,
                ca_cert,
                insecure,
            } => {
                let config = resolve_cli_config(config);
                let code = run_config_diff(
                    &config,
                    against.as_deref(),
                    json,
                    token.as_deref(),
                    ca_cert.as_deref(),
                    insecure,
                )
                .await?;
                if code != 0 {
                    std::process::exit(code);
                }
            }
            ConfigAction::Check { config, json } => {
                let config = resolve_cli_config(config);
                let report = config::check_config_file(&config)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "config check {}: status={} schema_version={} warnings={}",
                        report.path, report.status, report.schema_version, report.warning_count
                    );
                    for warning in &report.warnings {
                        println!("  WARN [{}]: {}", warning.code, warning.message);
                    }
                }
            }
        },

        Commands::Key { action } => match action {
            KeyAction::RotateIroh {
                iroh_key,
                name,
                json,
            } => {
                let key_path = resolve_iroh_key_path(iroh_key, name.as_deref());
                let key = iroh_transport::rotate_secret_key(&key_path)?;
                let endpoint_id = key.public().to_string();
                let url = format!("iroh://{endpoint_id}");
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "path": key_path.display().to_string(),
                            "endpoint_id": endpoint_id,
                            "url": url,
                        }))?
                    );
                } else {
                    println!(
                        "rotated iroh key `{}` -> endpoint_id `{endpoint_id}` ({url})",
                        key_path.display()
                    );
                }
            }
        },

        Commands::Token { action } => match action {
            TokenAction::Rotate {
                config,
                id,
                token_file,
                json,
            } => {
                let config = resolve_cli_local_config(config);
                let outcome = config::rotate_agent_token(&config::TokenRotateOptions {
                    config,
                    id,
                    token_file,
                })?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&outcome)?);
                } else {
                    println!(
                        "rotated token for `{}` -> token_file `{}` (revision: {})",
                        outcome.id, outcome.token_file, outcome.revision
                    );
                }
            }
        },
    }

    Ok(())
}

/// Machine-readable failure for `route explain`. `--json` must never emit prose
/// on stdout, and the exit code must reflect the verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RouteFailure {
    agent_id: Option<String>,
    error: String,
    available: Vec<String>,
}

impl RouteFailure {
    fn new(error: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            ..Self::default()
        }
    }

    fn with_agent(mut self, agent_id: &str) -> Self {
        self.agent_id = Some(agent_id.to_string());
        self
    }

    fn with_available(mut self, available: Vec<String>) -> Self {
        self.available = available;
        self
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "ok": false,
            "agent_id": self.agent_id,
            "error": self.error,
            "available": self.available,
        })
    }
}

/// Rendering of a failure for one mode: `--json` goes to stdout, text to stderr.
/// Both exit 1.
fn route_failure_output(json: bool, failure: &RouteFailure) -> Result<(String, i32)> {
    if json {
        Ok((serde_json::to_string_pretty(&failure.to_json())?, 1))
    } else {
        Ok((format!("Error: {}", failure.error), 1))
    }
}

enum RouteOutcome {
    Success(serde_json::Value),
    Failure(RouteFailure),
}

fn project_report(
    agent_id: &str,
    card: &AgentCard,
    project: &crate::a2a::ProjectRef,
) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "agent_id": agent_id,
        "online": true,
        "project": project.name,
        "project_id": project.id,
        "default": project.default,
        "capabilities": project.capabilities,
        "project_aware_dispatch": card.capabilities.project_aware_dispatch,
        "node_version": card.version,
        "version_skew": classify_version_skew(env!("CARGO_PKG_VERSION"), &card.version).as_str(),
    })
}

/// Pure routing verdict for one live card, so the JSON failure shape and the
/// "route explain must not green-light a route `send` refuses" rules are both
/// testable without a network.
fn resolve_route(agent_id: &str, card: &AgentCard, project_selector: Option<&str>) -> RouteOutcome {
    let runtime = card.runtime.clone().unwrap_or_default();
    let Some(selector) = project_selector else {
        return RouteOutcome::Success(catalog_report(agent_id, card));
    };
    let available: Vec<String> = runtime
        .projects
        .iter()
        .map(|project| project.name.clone())
        .collect();
    if !card.capabilities.project_aware_dispatch {
        // Projects a non-aware node may still list are not dispatchable, so they
        // are not "available" for routing — keep the field consistent with the
        // "not project-aware" message instead of advertising names `send` refuses.
        return RouteOutcome::Failure(
            RouteFailure::new(format!(
                "[{agent_id}] node is not project-aware (version {}), so `project` is ignored and the task would run in its default workspace. Upgrade the node, or drop the project selector.",
                card.version
            ))
            .with_agent(agent_id)
            .with_available(Vec::new()),
        );
    }
    let matches: Vec<&crate::a2a::ProjectRef> = runtime
        .projects
        .iter()
        .filter(|candidate| {
            candidate.name.eq_ignore_ascii_case(selector) || candidate.id == selector
        })
        .collect();
    if matches.len() > 1 {
        // Mirrors the node: a duplicated name is ambiguous, never a silent
        // first-match into whichever clone happened to sort first.
        return RouteOutcome::Failure(
            RouteFailure::new(format!(
                "[{agent_id}] {}",
                crate::project::ambiguous_selector_message(selector, matches.len())
            ))
            .with_agent(agent_id)
            .with_available(available),
        );
    }
    match matches.first() {
        Some(found) => RouteOutcome::Success(project_report(agent_id, card, found)),
        None => RouteOutcome::Failure(
            RouteFailure::new(format!(
                "[{agent_id}] does not serve project `{selector}`. Available: {}",
                if available.is_empty() {
                    "(none — node is not project-aware)".to_string()
                } else {
                    available.join(", ")
                }
            ))
            .with_agent(agent_id)
            .with_available(available),
        ),
    }
}

/// `a2a route explain` implementation, kept out of `main` to bound the
/// size of `main`'s future (debug builds otherwise overflow the Windows stack).
/// Returns the process exit code: 0 for a verdict, 1 for any failure.
async fn explain_route(
    target: Option<String>,
    project: Option<String>,
    config: PathBuf,
    json: bool,
    ca_cert: Option<PathBuf>,
    insecure: bool,
) -> Result<i32> {
    let registry = match AgentRegistry::load(&config) {
        Ok(registry) => registry,
        Err(err) => {
            return emit_route_failure(json, RouteFailure::new(format!("{err:#}")));
        }
    };
    let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
    let client = match build_http_client(Duration::from_secs(3), effective_ca.as_deref(), insecure)
    {
        Ok(client) => client,
        Err(err) => {
            return emit_route_failure(json, RouteFailure::new(format!("{err:#}")));
        }
    };

    // `route explain` with no target dumps the whole catalog so an operator can
    // discover project names without already knowing one.
    let Some(target) = target else {
        if project.is_some() {
            return emit_route_failure(
                json,
                RouteFailure::new("pass --project together with an agent target"),
            );
        }
        let mut reports = Vec::new();
        for entry in &registry.agents {
            if entry.pending {
                reports.push(serde_json::json!({
                    "ok": false,
                    "agent_id": entry.id,
                    "online": false,
                    "pending": true,
                    "error": "pending operator approval",
                }));
                continue;
            }
            let card_res = match registry.resolve_entry_token(entry) {
                Ok(resolved_token) => {
                    a2a::fetch_agent_card(&client, &entry.url, resolved_token.as_deref()).await
                }
                Err(err) => Err(err),
            };
            match card_res {
                Ok(card) => reports.push(catalog_report(&entry.id, &card)),
                Err(err) => reports.push(serde_json::json!({
                    "ok": false,
                    "agent_id": entry.id,
                    "online": false,
                    "error": format!("{err:#}"),
                })),
            }
        }
        if json {
            println!("{}", serde_json::to_string_pretty(&reports)?);
        } else {
            for report in &reports {
                println!("{}", format_catalog_report(report));
            }
        }
        return Ok(0);
    };

    let (agent_id, project_selector) = match parse_route_target(&target, project.as_deref()) {
        Ok(parsed) => parsed,
        Err(err) => {
            return emit_route_failure(json, RouteFailure::new(format!("{err:#}")));
        }
    };
    let Some(entry) = registry.find(&agent_id) else {
        let available: Vec<String> = registry.agents.iter().map(|a| a.id.clone()).collect();
        return emit_route_failure(
            json,
            RouteFailure::new(format!(
                "Unknown agent_id `{agent_id}`. Available: {}",
                available.join(", ")
            ))
            .with_agent(&agent_id)
            .with_available(available),
        );
    };
    if entry.pending {
        return emit_route_failure(
            json,
            RouteFailure::new(mcp::pending_message(entry)).with_agent(&agent_id),
        );
    }
    let card_res = match registry.resolve_entry_token(entry) {
        Ok(resolved_token) => {
            a2a::fetch_agent_card(&client, &entry.url, resolved_token.as_deref()).await
        }
        Err(err) => Err(err),
    };
    let card = match card_res {
        Ok(card) => card,
        Err(err) => {
            // A transport failure is "offline", not a routing verdict.
            return emit_route_failure(
                json,
                RouteFailure::new(format!("[{agent_id}] is offline or unreachable: {err:#}"))
                    .with_agent(&agent_id),
            );
        }
    };

    match resolve_route(&agent_id, &card, project_selector.as_deref()) {
        RouteOutcome::Failure(failure) => emit_route_failure(json, failure),
        RouteOutcome::Success(report) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.get("project").is_some() {
                println!(
                    "{} -> project `{}` ({}), default={}, capabilities={}, project_aware={}",
                    report["agent_id"].as_str().unwrap_or(""),
                    report["project"].as_str().unwrap_or(""),
                    report["project_id"].as_str().unwrap_or(""),
                    report["default"].as_bool().unwrap_or(false),
                    report["capabilities"]
                        .as_array()
                        .map(|values| values
                            .iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(","))
                        .unwrap_or_default(),
                    report["project_aware_dispatch"].as_bool().unwrap_or(false),
                );
            } else {
                println!("{}", format_catalog_report(&report));
            }
            if !json
                && let Some(warning) =
                    format_version_skew_warning(&agent_id, env!("CARGO_PKG_VERSION"), &card.version)
            {
                eprintln!("{warning}");
            }
            Ok(0)
        }
    }
}

/// Print a routing failure on the right stream and return exit code 1.
fn emit_route_failure(json: bool, failure: RouteFailure) -> Result<i32> {
    let (output, code) = route_failure_output(json, &failure)?;
    if json {
        println!("{output}");
    } else {
        eprintln!("{output}");
    }
    Ok(code)
}

/// `a2a projects` implementation: probe every configured node and list the
/// catalog. Kept out of `main` for the same stack-size reason as
/// [`explain_route`]. Returns the process exit code (1 only if every node is
/// offline).
async fn run_projects(
    config: PathBuf,
    json: bool,
    ca_cert: Option<PathBuf>,
    insecure: bool,
) -> Result<i32> {
    let registry = AgentRegistry::load(&config)?;
    let effective_ca = registry.effective_ca_cert(ca_cert.as_deref());
    // Same short timeout as `status`: an offline peer must never stall the list.
    let client = build_http_client(Duration::from_secs(3), effective_ca.as_deref(), insecure)?;
    let mut set = tokio::task::JoinSet::new();
    let mut reports: Vec<Option<ProjectNodeReport>> =
        (0..registry.agents.len()).map(|_| None).collect();
    for (index, entry) in registry.agents.iter().cloned().enumerate() {
        if entry.pending {
            reports[index] = Some(ProjectNodeReport::awaiting_approval(&entry.id));
            continue;
        }
        let client = client.clone();
        let source_dir = registry.source_dir.clone();
        set.spawn(async move {
            let card = match entry.resolve_token(source_dir.as_deref()) {
                Ok(resolved_token) => {
                    a2a::fetch_agent_card(&client, &entry.url, resolved_token.as_deref()).await
                }
                Err(err) => Err(err),
            };
            (index, entry.id, card)
        });
    }
    while let Some(joined) = set.join_next().await {
        let Ok((index, node, card)) = joined else {
            continue;
        };
        reports[index] = Some(match card {
            Ok(card) => ProjectNodeReport::from_card(&node, &card),
            Err(err) => ProjectNodeReport::offline(&node, format!("{err:#}")),
        });
    }
    let reports: Vec<ProjectNodeReport> = reports
        .into_iter()
        .enumerate()
        .map(|(index, report)| {
            // A panicked/aborted probe task must not silently disappear from the
            // table or from the exit-code basis.
            report.unwrap_or_else(|| {
                ProjectNodeReport::offline(
                    &registry.agents[index].id,
                    "probe task did not complete".to_string(),
                )
            })
        })
        .collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&project_json(&reports))?);
    } else {
        print!("{}", format_projects(&reports));
    }
    Ok(projects_exit_code(&reports))
}

fn render_peers_table(entries: &[AgentEntry]) -> String {
    let mut width_id = "ID".len();
    let mut width_role = "ROLE".len();
    let mut width_token = "TOKEN-REF".len();
    for entry in entries {
        width_id = width_id.max(entry.id.len());
        width_role = width_role.max(entry.role.len());
        width_token = width_token.max(entry.token_ref_label().map_or(0, |l| l.len()));
    }
    let mut out = format!(
        "{:<width_id$}  {:<width_role$}  {:<width_token$}  STATUS    URL\n",
        "ID",
        "ROLE",
        "TOKEN-REF",
        width_id = width_id,
        width_role = width_role,
        width_token = width_token
    );
    for entry in entries {
        let status = if entry.pending { "pending" } else { "approved" };
        let token_ref = entry.token_ref_label().unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "{:<width_id$}  {:<width_role$}  {:<width_token$}  {status:<8}  {}\n",
            entry.id,
            entry.role,
            token_ref,
            entry.url,
            width_id = width_id,
            width_role = width_role,
            width_token = width_token
        ));
    }
    out
}

fn run_peers_list(config: PathBuf, json: bool) -> Result<()> {
    let registry = AgentRegistry::load(&config)?;
    if json {
        let rows: Vec<serde_json::Value> = registry
            .agents
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "id": entry.id,
                    "role": entry.role,
                    "url": entry.url,
                    "pending": entry.pending,
                    "status": if entry.pending { "pending" } else { "approved" },
                    "token_ref": entry.token_ref_label(),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
    } else {
        print!("{}", render_peers_table(&registry.agents));
    }
    Ok(())
}

fn run_peers_approve(config: PathBuf, id: &str) -> Result<()> {
    // Hold the cross-process lock across load+write so a concurrent `serve`
    // `mesh/pair` cannot resurrect `pending: true` or drop the approval.
    let (changed, token_ref) = crate::config::with_file_lock(&config, || {
        let mut registry = AgentRegistry::load(&config)?;
        let Some(entry) = registry.agents.iter_mut().find(|entry| entry.id == id) else {
            let ids: Vec<&str> = registry.agents.iter().map(|a| a.id.as_str()).collect();
            bail!(
                "Unknown peer id `{id}`. Available: {}",
                if ids.is_empty() {
                    "(none)".to_string()
                } else {
                    ids.join(", ")
                }
            );
        };
        let token_ref = entry.token_ref_label();
        if entry.pending {
            entry.pending = false;
            registry.save_atomic(&config)?;
            Ok((true, token_ref))
        } else {
            Ok((false, token_ref))
        }
    })?;
    let token_ref = token_ref.unwrap_or_else(|| "none".to_string());
    if changed {
        println!("approved `{id}` (token ref: {token_ref})");
    } else {
        println!("`{id}` was already approved (token ref: {token_ref})");
    }
    Ok(())
}

/// Distinct exit code returned by `a2a config sync` when the target peer
/// responds with JSON-RPC `-32601` (older node without config federation).
const EXIT_CONFIG_FEDERATION_UNSUPPORTED: i32 = 2;

/// Build the sanitized `agents` array (`id`, `role`, `url` only) sent over
/// `mesh/config/push`. Never emits `token`, `token_file`, `token_env`, or `ca_cert`.
fn build_sync_agents_payload(registry: &AgentRegistry) -> Vec<serde_json::Value> {
    let mut entries: Vec<&AgentEntry> = registry.agents.iter().collect();
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
        .into_iter()
        .map(|entry| {
            serde_json::json!({
                "id": entry.id,
                "role": entry.role,
                "url": entry.url,
            })
        })
        .collect()
}

/// Parse remote `agents` from `mesh/config/get` keeping ONLY `id`, `role`, `url`.
/// Any secret fields (`token`, `token_file`, `token_env`, `ca_cert`) are ignored.
fn parse_remote_sync_agents(val: &serde_json::Value) -> Result<Vec<AgentEntry>> {
    let arr = val
        .get("agents")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow!("mesh/config/get response missing `agents` array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(id) = item
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        else {
            continue;
        };
        let Some(raw_url) = item
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|u| !u.is_empty() && !u.chars().any(|c| c.is_control() || c.is_whitespace()))
        else {
            continue;
        };
        let url = if iroh_transport::is_iroh_url(raw_url) {
            let norm = iroh_transport::normalize_iroh_url(raw_url);
            if iroh_transport::parse_target(&norm).is_err() {
                continue;
            }
            norm
        } else if security::validate_peer_http_url(raw_url, security::allow_loopback_peer_urls())
            .is_ok()
        {
            raw_url.to_string()
        } else {
            continue;
        };
        let role = item
            .get("role")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_string();
        out.push(AgentEntry {
            id: id.to_string(),
            role,
            url,
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: std::collections::BTreeMap::new(),
            source_dir: None,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone)]
enum ConfigSyncResult {
    Synced(serde_json::Value),
    UnsupportedPeer(String),
}

#[allow(clippy::too_many_arguments)]
async fn execute_config_sync(
    config_path: &std::path::Path,
    peer_lookup_path: Option<&std::path::Path>,
    peer: &str,
    dry_run: bool,
    force: bool,
    token_override: Option<&str>,
    ca_cert: Option<&std::path::Path>,
    insecure: bool,
) -> Result<ConfigSyncResult> {
    if config::is_local_override_config(config_path) && !force && !dry_run {
        bail!(
            "Refusing to overwrite `{}` without `--force`; `config sync` merges into `agents.json` by default.",
            config_path.display()
        );
    }

    let local_registry = if config_path.exists() {
        AgentRegistry::load(config_path)?
    } else {
        AgentRegistry {
            schema_version: config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            agents: Vec::new(),
            extra: std::collections::BTreeMap::new(),
            source_dir: config_path.parent().map(std::path::Path::to_path_buf),
        }
    };

    let lookup_registry = match peer_lookup_path {
        Some(p) if p.exists() => Some(AgentRegistry::load(p)?),
        _ => None,
    };

    let (peer_url, peer_token) = if let Some(entry) = local_registry.find(peer) {
        let resolved_tok = local_registry
            .resolve_entry_token(entry)?
            .or_else(|| token_override.map(str::to_string));
        (entry.url.clone(), resolved_tok)
    } else if let Some((reg, entry)) = lookup_registry
        .as_ref()
        .and_then(|reg| reg.find(peer).map(|e| (reg, e)))
    {
        let resolved_tok = reg
            .resolve_entry_token(entry)?
            .or_else(|| token_override.map(str::to_string));
        (entry.url.clone(), resolved_tok)
    } else if peer.starts_with("http://")
        || peer.starts_with("https://")
        || iroh_transport::is_iroh_url(peer)
    {
        let normalized = if iroh_transport::is_iroh_url(peer) {
            iroh_transport::normalize_iroh_url(peer)
        } else {
            peer.trim().to_string()
        };
        (normalized, token_override.map(str::to_string))
    } else {
        bail!("Unknown peer `{peer}` (not found in local config and not an http/https/iroh URL)");
    };

    let effective_ca = local_registry.effective_ca_cert(ca_cert);
    let client = build_http_client(Duration::from_secs(15), effective_ca.as_deref(), insecure)?;

    let get_resp = match a2a::rpc_call(
        &client,
        &peer_url,
        peer_token.as_deref(),
        "mesh/config/get",
        serde_json::json!({}),
    )
    .await
    {
        Ok(val) => val,
        Err(err) => {
            if err
                .downcast_ref::<a2a::RpcError>()
                .is_some_and(|rpc| rpc.rpc_code == -32601)
            {
                return Ok(ConfigSyncResult::UnsupportedPeer(
                    "peer does not support config federation".to_string(),
                ));
            }
            return Err(err);
        }
    };

    let remote_revision = get_resp
        .get("revision")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let remote_entries = parse_remote_sync_agents(&get_resp)?;

    // Push sanitized local entries (`id`, `role`, `url` only) to the remote peer
    // guarded by `expected_revision` CAS.
    let push_agents = build_sync_agents_payload(&local_registry);
    let push_resp = match a2a::rpc_call(
        &client,
        &peer_url,
        peer_token.as_deref(),
        "mesh/config/push",
        serde_json::json!({
            "schema_version": 1,
            "expected_revision": remote_revision,
            "dry_run": dry_run,
            "agents": push_agents,
        }),
    )
    .await
    {
        Ok(val) => val,
        Err(err) => {
            if err
                .downcast_ref::<a2a::RpcError>()
                .is_some_and(|rpc| rpc.rpc_code == -32601)
            {
                return Ok(ConfigSyncResult::UnsupportedPeer(
                    "peer does not support config federation".to_string(),
                ));
            }
            return Err(err);
        }
    };

    // Merge remote sanitized entries absent from local config so both nodes
    // converge to the exact same `id`/`role`/`url` set and `revision`, while
    // preserving local tokens and local entries (zero writes when `dry_run` is true).
    let remote_only: Vec<AgentEntry> = remote_entries
        .into_iter()
        .filter(|entry| local_registry.find(&entry.id).is_none())
        .collect();
    let local_merge = crate::config::merge_registry_atomic(
        config_path,
        &remote_only,
        &crate::config::RegistryMergeOptions {
            expected_revision: None,
            allowed_dir: None,
            policy: crate::config::RegistryMergePolicy::Upsert,
            dry_run,
        },
    )
    .map_err(|err| anyhow!("{err}"))?;

    let local_action = match local_merge.action {
        crate::config::RegistryMergeAction::Unchanged => "unchanged",
        crate::config::RegistryMergeAction::Added | crate::config::RegistryMergeAction::Updated => {
            "updated"
        }
    };
    let remote_action = push_resp
        .get("action")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let final_remote_rev = push_resp
        .get("revision")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");

    Ok(ConfigSyncResult::Synced(serde_json::json!({
        "status": "ok",
        "peer": peer,
        "dry_run": dry_run,
        "local_action": local_action,
        "remote_action": remote_action,
        "local_revision": local_merge.revision,
        "remote_revision": final_remote_rev,
        "local_applied": local_merge.applied_ids,
        "remote_applied": push_resp.get("applied").cloned().unwrap_or_else(|| serde_json::json!([])),
    })))
}

#[allow(clippy::too_many_arguments)]
async fn run_config_sync(
    config_path: &std::path::Path,
    peer_lookup_path: Option<&std::path::Path>,
    peer: &str,
    dry_run: bool,
    force: bool,
    json: bool,
    token_override: Option<&str>,
    ca_cert: Option<&std::path::Path>,
    insecure: bool,
) -> Result<i32> {
    match execute_config_sync(
        config_path,
        peer_lookup_path,
        peer,
        dry_run,
        force,
        token_override,
        ca_cert,
        insecure,
    )
    .await?
    {
        ConfigSyncResult::UnsupportedPeer(msg) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "unsupported",
                        "peer": peer,
                        "error": msg,
                    }))?
                );
            } else {
                eprintln!("{msg}");
            }
            Ok(EXIT_CONFIG_FEDERATION_UNSUPPORTED)
        }
        ConfigSyncResult::Synced(summary) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "config sync {} (dry_run={}): local={} ({}) remote={} ({})",
                    peer,
                    dry_run,
                    summary["local_action"].as_str().unwrap_or(""),
                    summary["local_revision"].as_str().unwrap_or(""),
                    summary["remote_action"].as_str().unwrap_or(""),
                    summary["remote_revision"].as_str().unwrap_or(""),
                );
            }
            Ok(0)
        }
    }
}

#[derive(Debug, Clone)]
enum ConfigDiffResult {
    Diff(config::ConfigDiff),
    UnsupportedPeer(String),
}

async fn execute_config_diff(
    config_path: &std::path::Path,
    against: Option<&str>,
    token_override: Option<&str>,
    ca_cert: Option<&std::path::Path>,
    insecure: bool,
) -> Result<ConfigDiffResult> {
    let local_registry = AgentRegistry::load(config_path)?;
    let against_owned: String = match against {
        Some(target) if !target.trim().is_empty() => target.trim().to_string(),
        _ => {
            let sibling_name = if config::is_local_override_config(config_path) {
                "agents.json"
            } else {
                "agents.local.json"
            };
            let sibling = config_path.with_file_name(sibling_name);
            if sibling.exists() {
                sibling.to_string_lossy().to_string()
            } else {
                bail!(
                    "`--against <file|peer>` is required (no sibling `{}` found)",
                    sibling.display()
                );
            }
        }
    };

    let candidate_path = std::path::Path::new(&against_owned);
    let against_registry = if candidate_path.is_file() {
        AgentRegistry::load(candidate_path)?
    } else if let Some(entry) = local_registry.find(&against_owned) {
        let peer_token = local_registry
            .resolve_entry_token(entry)?
            .or_else(|| token_override.map(str::to_string));
        let effective_ca = local_registry.effective_ca_cert(ca_cert);
        let client = build_http_client(Duration::from_secs(15), effective_ca.as_deref(), insecure)?;
        match fetch_remote_registry_for_diff(&client, &entry.url, peer_token.as_deref()).await? {
            Some(reg) => reg,
            None => {
                return Ok(ConfigDiffResult::UnsupportedPeer(
                    "peer does not support config federation".to_string(),
                ));
            }
        }
    } else if against_owned.starts_with("http://")
        || against_owned.starts_with("https://")
        || iroh_transport::is_iroh_url(&against_owned)
    {
        let normalized = if iroh_transport::is_iroh_url(&against_owned) {
            iroh_transport::normalize_iroh_url(&against_owned)
        } else {
            against_owned.clone()
        };
        let effective_ca = local_registry.effective_ca_cert(ca_cert);
        let client = build_http_client(Duration::from_secs(15), effective_ca.as_deref(), insecure)?;
        match fetch_remote_registry_for_diff(&client, &normalized, token_override).await? {
            Some(reg) => reg,
            None => {
                return Ok(ConfigDiffResult::UnsupportedPeer(
                    "peer does not support config federation".to_string(),
                ));
            }
        }
    } else if against_owned.ends_with(".json")
        || against_owned.contains('/')
        || against_owned.contains('\\')
    {
        AgentRegistry::load(candidate_path)?
    } else {
        bail!(
            "Unknown `--against` target `{against_owned}` (not an existing file, peer ID in local config, or http/https/iroh URL)"
        );
    };

    Ok(ConfigDiffResult::Diff(config::diff_registries(
        &local_registry,
        &against_registry,
    )))
}

async fn fetch_remote_registry_for_diff(
    client: &Client,
    peer_url: &str,
    peer_token: Option<&str>,
) -> Result<Option<AgentRegistry>> {
    let get_resp = match a2a::rpc_call(
        client,
        peer_url,
        peer_token,
        "mesh/config/get",
        serde_json::json!({}),
    )
    .await
    {
        Ok(val) => val,
        Err(err) => {
            if err
                .downcast_ref::<a2a::RpcError>()
                .is_some_and(|rpc| rpc.rpc_code == -32601)
            {
                return Ok(None);
            }
            return Err(err);
        }
    };
    let agents = parse_remote_sync_agents(&get_resp)?;
    Ok(Some(AgentRegistry {
        schema_version: config::CURRENT_SCHEMA_VERSION,
        ca_cert: None,
        agents,
        extra: std::collections::BTreeMap::new(),
        source_dir: None,
    }))
}

async fn run_config_diff(
    config_path: &std::path::Path,
    against: Option<&str>,
    json: bool,
    token_override: Option<&str>,
    ca_cert: Option<&std::path::Path>,
    insecure: bool,
) -> Result<i32> {
    match execute_config_diff(config_path, against, token_override, ca_cert, insecure).await? {
        ConfigDiffResult::UnsupportedPeer(msg) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "unsupported",
                        "against": against.unwrap_or(""),
                        "error": msg,
                    }))?
                );
            } else {
                eprintln!("{msg}");
            }
            Ok(EXIT_CONFIG_FEDERATION_UNSUPPORTED)
        }
        ConfigDiffResult::Diff(diff) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else if !diff.has_diff {
                println!("No differences (revision: {})", diff.local_revision);
            } else {
                println!(
                    "Differences found (local={} against={}):",
                    diff.local_revision, diff.against_revision
                );
                for entry in &diff.added {
                    println!("  + {} ({}) {}", entry.id, entry.role, entry.url);
                }
                for entry in &diff.removed {
                    println!("  - {} ({}) {}", entry.id, entry.role, entry.url);
                }
                for change in &diff.changed {
                    let details: Vec<String> = change
                        .changes
                        .iter()
                        .map(|(k, v)| format!("{k}: {} -> {}", v.from, v.to))
                        .collect();
                    println!("  ~ {} ({})", change.id, details.join(", "));
                }
            }
            Ok(if diff.has_diff { 1 } else { 0 })
        }
    }
}

/// One row of `send --dry-run` for the broadcast case.
#[derive(Debug, Clone, Default)]
struct DryRunRow {
    agent: String,
    project: String,
    id: String,
    default: String,
    version: String,
    status: String,
}

/// Broadcast a prompt in parallel across all agents in `registry`, preflight-filtering
/// peers that do not serve `overrides.project` (or are pending) as `skipped` before
/// calling `message/send`.
async fn broadcast_send_to_registry(
    client: &Client,
    registry: &AgentRegistry,
    message: &str,
    async_mode: bool,
    attach_git_diff: bool,
    overrides: &mcp::SendOverrides,
) -> serde_json::Value {
    let mut set = tokio::task::JoinSet::new();
    for (idx, entry) in registry.agents.iter().cloned().enumerate() {
        let client = client.clone();
        let msg = message.to_string();
        let overrides = overrides.clone();
        set.spawn(async move {
            let outcome = mcp::send_classified(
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
    let mut slots: Vec<Option<(String, mcp::SendOutcome)>> =
        (0..registry.agents.len()).map(|_| None).collect();
    while let Some(joined) = set.join_next().await {
        if let Ok((idx, agent, outcome)) = joined {
            slots[idx] = Some((agent, outcome));
        }
    }
    // A panicked worker keeps its row; dropping it would make the fleet
    // look healthier than it is.
    let outcomes: Vec<(String, mcp::SendOutcome)> = slots
        .into_iter()
        .enumerate()
        .map(|(idx, slot)| {
            slot.unwrap_or_else(|| {
                (
                    registry.agents[idx].id.clone(),
                    mcp::SendOutcome::Failed("worker did not complete".to_string()),
                )
            })
        })
        .collect();
    mcp::broadcast_report(&outcomes, &[])
}

/// Outcome of probing one peer during `send <project>@all --dry-run`.
enum DryRunOutcome {
    Matched(serde_json::Value),
    Skipped(String),
    Failed(anyhow::Error),
}

/// `send --dry-run`: resolve the same way `send` would, print the decision, and
/// never call `message/send` (so no task exists and no adapter is touched).
async fn send_auto_dry_run(
    client: &Client,
    registry: &AgentRegistry,
    overrides: &mcp::SendOverrides,
    providers: &[String],
) -> Result<i32> {
    let plan = mcp::plan_auto_route(client, registry, overrides, providers).await?;
    println!(
        "{:<5} {:<16} {:<11} {:<5} {:<6} {:<10} {:<10} STATUS",
        "RANK", "AGENT", "PROVIDER", "BUSY", "LOAD", "LATENCY", "VERSION"
    );
    for (idx, c) in plan.ranked.iter().enumerate() {
        let marker = if idx == 0 { "winner" } else { "candidate" };
        println!(
            "{:<5} {:<16} {:<11} {:<5} {:<6} {:<10} {:<10} {}",
            idx + 1,
            c.entry.id,
            c.provider,
            c.busy,
            c.load,
            format!("{}ms", c.latency_ms),
            c.card.version,
            marker
        );
    }
    for (id, reason) in &plan.skipped {
        println!(
            "{:<5} {:<16} {:<11} {:<5} {:<6} {:<10} {:<10} skipped: {}",
            "-", id, "-", "-", "-", "-", "-", reason
        );
    }
    if let Some(winner) = plan.ranked.first() {
        println!(
            "\nselected={} (candidates={}, skipped={})",
            winner.entry.id,
            plan.ranked.len(),
            plan.skipped.len()
        );
        Ok(0)
    } else {
        eprintln!("\nno eligible peers (skipped={})", plan.skipped.len());
        Ok(1)
    }
}

async fn send_dry_run(
    client: &Client,
    registry: &AgentRegistry,
    agent_id: &str,
    message: &str,
    project: Option<&str>,
    workspace: Option<&str>,
) -> Result<i32> {
    if agent_id != "all" {
        let Some(entry) = registry.find(agent_id) else {
            let ids: Vec<&str> = registry.agents.iter().map(|a| a.id.as_str()).collect();
            bail!(
                "Unknown agent_id `{agent_id}`. Available: {}",
                ids.join(", ")
            );
        };
        return match dry_run_one(client, entry, message, project, workspace).await {
            Ok(report) => {
                println!("{}", serde_json::to_string_pretty(&report)?);
                Ok(0)
            }
            Err(err) => {
                eprintln!("Error: {err:#}");
                Ok(1)
            }
        };
    }

    if registry.agents.is_empty() {
        eprintln!("No agents configured; nothing to probe.");
        return Ok(1);
    }

    let project_scoped = project.is_some();
    let mut set = tokio::task::JoinSet::new();
    for (index, entry) in registry.agents.iter().cloned().enumerate() {
        let client = client.clone();
        let message = message.to_string();
        let project = project.map(str::to_string);
        let workspace = workspace.map(str::to_string);
        set.spawn(async move {
            let outcome = if project_scoped {
                dry_run_one_classified(
                    &client,
                    &entry,
                    &message,
                    project.as_deref(),
                    workspace.as_deref(),
                )
                .await
            } else {
                match dry_run_one(
                    &client,
                    &entry,
                    &message,
                    project.as_deref(),
                    workspace.as_deref(),
                )
                .await
                {
                    Ok(report) => DryRunOutcome::Matched(report),
                    Err(err) => DryRunOutcome::Failed(err),
                }
            };
            (index, entry.id, outcome)
        });
    }
    let mut rows: Vec<Option<DryRunRow>> = (0..registry.agents.len()).map(|_| None).collect();
    while let Some(joined) = set.join_next().await {
        let Ok((index, agent, outcome)) = joined else {
            continue;
        };
        rows[index] = Some(dry_run_row_from_outcome(&agent, outcome));
    }
    let rows: Vec<DryRunRow> = rows
        .into_iter()
        .enumerate()
        .map(|(index, row)| row.unwrap_or_else(|| missing_dry_run_row(&registry.agents[index].id)))
        .collect();
    print!("{}", format_dry_run_table(&rows));
    let local_ver = env!("CARGO_PKG_VERSION");
    let skewed_dry: Vec<String> = rows
        .iter()
        .filter(|row| row.status == "ok")
        .filter(|row| classify_version_skew(local_ver, &row.version).is_significant())
        .map(|row| format!("{}={}", row.agent, row.version))
        .collect();
    if !skewed_dry.is_empty() {
        eprintln!(
            "warning: version skew detected (local {local_ver}; peers: {})",
            skewed_dry.join(", ")
        );
    }
    let exit = if project_scoped {
        let matched = rows.iter().filter(|r| r.status == "ok").count();
        let skipped = rows
            .iter()
            .filter(|r| r.status.starts_with("skipped:"))
            .count();
        let failed = rows.len().saturating_sub(matched + skipped);
        println!("\nmatched={matched} skipped={skipped} failed={failed}");
        dry_run_exit_code_for_project_broadcast(&rows)
    } else {
        dry_run_exit_code(&rows)
    };
    if exit != 0 {
        println!(
            "\nnote: run `a2a send <agent> --dry-run` on a single agent for the full error"
        );
    }
    Ok(exit)
}

/// Exit 1 as soon as one target cannot be resolved; a partial fleet is not a
/// preview of the send the caller asked for.
fn dry_run_exit_code(rows: &[DryRunRow]) -> i32 {
    if rows.iter().any(|row| row.status != "ok") {
        1
    } else {
        0
    }
}

/// For `send <project>@all --dry-run`, non-matching or pending peers are expected
/// to be skipped; exit `0` when at least one peer matches, `1` when none match.
fn dry_run_exit_code_for_project_broadcast(rows: &[DryRunRow]) -> i32 {
    if rows.iter().any(|row| row.status == "ok") {
        0
    } else {
        1
    }
}

/// Placeholder for a worker that panicked: silently dropping the row would make
/// `all` look healthier than it is.
fn missing_dry_run_row(agent: &str) -> DryRunRow {
    DryRunRow {
        agent: agent.to_string(),
        project: "-".to_string(),
        id: "-".to_string(),
        default: "-".to_string(),
        version: "-".to_string(),
        status: "error: probe did not complete".to_string(),
    }
}

async fn probe_peer_readyz(
    client: &Client,
    url: &str,
    token: Option<&str>,
) -> Result<(bool, Option<String>)> {
    if iroh_transport::is_iroh_url(url) {
        return iroh_transport::iroh_probe_readyz(url, token, Duration::from_secs(5)).await;
    }
    let readyz_url = format!("{}/readyz", url.trim_end_matches('/'));
    let mut req = client.get(&readyz_url);
    if let Some(tok) = token.filter(|t| !t.is_empty()) {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("GET {readyz_url} failed"))?;
    let ready = resp.status().is_success();
    let reason = if ready {
        None
    } else {
        Some(format!("HTTP {}", resp.status().as_u16()))
    };
    Ok((ready, reason))
}

pub(crate) async fn collect_fleet_doctor_report(
    config_path: &std::path::Path,
    ca_cert: Option<&std::path::Path>,
    insecure: bool,
) -> Result<serde_json::Value> {
    let config_check = match config::check_config_file(config_path) {
        Ok(report) => serde_json::to_value(&report)?,
        Err(err) => serde_json::json!({
            "path": config_path.display().to_string(),
            "status": "error",
            "error": format!("{err:#}"),
            "warning_count": 0,
            "warnings": [],
        }),
    };

    let registry = AgentRegistry::load(config_path)?;
    let effective_ca = registry.effective_ca_cert(ca_cert);
    let security_warnings = collect_security_warnings(
        config_path,
        effective_ca.as_deref(),
        insecure,
        &registry.agents,
    );
    let client = build_http_client(Duration::from_secs(5), effective_ca.as_deref(), insecure)?;
    let source_dir = registry.source_dir.clone();
    let local_version = env!("CARGO_PKG_VERSION");

    let mut pending_peers = Vec::new();
    let mut approved_entries = Vec::new();
    for entry in registry.agents {
        if entry.pending {
            pending_peers.push(serde_json::json!({
                "id": entry.id,
                "role": entry.role,
                "url": entry.url,
                "hint": format!("a2a peers approve {}", entry.id),
            }));
        } else {
            approved_entries.push(entry);
        }
    }

    let mut set = tokio::task::JoinSet::new();
    for (idx, entry) in approved_entries.iter().cloned().enumerate() {
        let client = client.clone();
        let source_dir = source_dir.clone();
        set.spawn(async move {
            let start = std::time::Instant::now();
            let auth_configured = entry.has_auth_configured();
            let token_res = entry.resolve_token(source_dir.as_deref());
            let (card_res, ready_res) = match token_res {
                Ok(tok) => {
                    let (c, r) = tokio::join!(
                        a2a::fetch_agent_card(&client, &entry.url, tok.as_deref()),
                        probe_peer_readyz(&client, &entry.url, tok.as_deref()),
                    );
                    (c, r)
                }
                Err(err) => (Err(anyhow!("{err:#}")), Err(err)),
            };
            let latency_ms = start.elapsed().as_millis();

            let mut hints: Vec<String> = Vec::new();
            let item = match card_res {
                Ok(card) => {
                    let skew = classify_version_skew(local_version, &card.version);
                    if skew.is_significant() {
                        hints.push(format!(
                            "version skew ({}) vs local {local_version}: run `a2a upgrade`",
                            skew.as_str()
                        ));
                    }
                    let (ready, ready_reason) = match ready_res {
                        Ok((r, reason)) => (r, reason),
                        Err(err) => (false, Some(format!("{err:#}"))),
                    };
                    if !ready {
                        hints.push(format!(
                            "peer /readyz is not ready ({})",
                            ready_reason.as_deref().unwrap_or("not_ready")
                        ));
                    }
                    if !auth_configured && !iroh_transport::is_iroh_url(&entry.url) {
                        hints.push("no bearer token configured for HTTP peer".to_string());
                    }
                    if is_plaintext_non_loopback_http(&entry.url) {
                        hints.push(
                            "plaintext http:// on non-loopback host; use https:// or iroh://"
                                .to_string(),
                        );
                    }
                    serde_json::json!({
                        "id": entry.id,
                        "status": "online",
                        "ready": ready,
                        "ready_detail": ready_reason,
                        "provider": card.capabilities.provider.unwrap_or_else(|| entry.role.clone()),
                        "max_permission_mode": card.capabilities.max_permission_mode,
                        "supported_modes": card.capabilities.supported_modes,
                        "version": card.version,
                        "version_skew": skew.as_str(),
                        "latency_ms": latency_ms,
                        "auth_configured": auth_configured,
                        "hints": hints,
                    })
                }
                Err(err) => {
                    hints.push("unreachable: check daemon/network (`a2a ping`)".to_string());
                    serde_json::json!({
                        "id": entry.id,
                        "status": "offline",
                        "ready": false,
                        "version_skew": "unknown",
                        "latency_ms": latency_ms,
                        "auth_configured": auth_configured,
                        "error": format!("{err:#}"),
                        "hints": hints,
                    })
                }
            };
            (idx, item)
        });
    }

    let mut peers = vec![serde_json::Value::Null; approved_entries.len()];
    while let Some(Ok((idx, val))) = set.join_next().await {
        peers[idx] = val;
    }

    Ok(serde_json::json!({
        "local_version": local_version,
        "config_check": config_check,
        "security_warnings": security_warnings,
        "approved_peers": peers,
        "pending_peers": pending_peers,
    }))
}

async fn run_fleet_doctor(
    config_path: &std::path::Path,
    ca_cert: Option<&std::path::Path>,
    insecure: bool,
    json: bool,
) -> Result<()> {
    let report = collect_fleet_doctor_report(config_path, ca_cert, insecure).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!(
        "config check: status={} warnings={}",
        report["config_check"]["status"]
            .as_str()
            .unwrap_or("unknown"),
        report["config_check"]["warning_count"]
            .as_u64()
            .unwrap_or(0)
    );
    println!(
        "{:<16} {:<8} {:<6} {:<11} {:<9} {:<9} {:<12} HINTS",
        "PEER", "STATUS", "READY", "PROVIDER", "MAX_MODE", "VERSION", "SKEW"
    );
    if let Some(peers) = report["approved_peers"].as_array() {
        for p in peers {
            let hints = p["hints"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_default();
            println!(
                "{:<16} {:<8} {:<6} {:<11} {:<9} {:<9} {:<12} {}",
                p["id"].as_str().unwrap_or("-"),
                p["status"].as_str().unwrap_or("-"),
                p["ready"].as_bool().unwrap_or(false),
                p["provider"].as_str().unwrap_or("-"),
                p["max_permission_mode"].as_str().unwrap_or("-"),
                p["version"].as_str().unwrap_or("-"),
                p["version_skew"].as_str().unwrap_or("-"),
                hints
            );
        }
    }
    if let Some(pending) = report["pending_peers"].as_array()
        && !pending.is_empty()
    {
        println!("\npending peers ({}):", pending.len());
        for p in pending {
            println!(
                "  - {} ({}) -> {}",
                p["id"].as_str().unwrap_or("-"),
                p["url"].as_str().unwrap_or("-"),
                p["hint"].as_str().unwrap_or("")
            );
        }
    }
    if let Some(warnings) = report["security_warnings"].as_array()
        && !warnings.is_empty()
    {
        println!("\nsecurity warnings ({}):", warnings.len());
        for w in warnings {
            if let Some(msg) = w.as_str() {
                println!("  - {msg}");
            }
        }
    }
    Ok(())
}

fn resolve_iroh_key_path(iroh_key: Option<PathBuf>, name: Option<&str>) -> PathBuf {
    if let Some(path) = iroh_key {
        return path;
    }
    match name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => {
            let stem = sanitize_file_stem(n);
            PathBuf::from(format!(".a2a-{stem}.iroh.key"))
        }
        None => PathBuf::from(".a2a.iroh.key"),
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_bind(bind: &str) -> bool {
    is_loopback_host(bind)
}

fn is_plaintext_non_loopback_http(url: &str) -> bool {
    let Some(rest) = url.trim().strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    !host.is_empty() && !is_loopback_host(host)
}

fn collect_cert_expiry_warnings(cert_path: &std::path::Path) -> Vec<String> {
    let mut warnings = Vec::new();
    match security::inspect_pem_cert_expiry(cert_path) {
        Ok(infos) => {
            for info in infos {
                if info.expired {
                    warnings.push(format!(
                        "TLS certificate `{}` has EXPIRED (notAfter unix={}, {} day(s) ago)",
                        cert_path.display(),
                        info.not_after_unix,
                        -info.days_remaining
                    ));
                } else if info.expiring_soon {
                    warnings.push(format!(
                        "TLS certificate `{}` expires in {} day(s) (< 30d; notAfter unix={})",
                        cert_path.display(),
                        info.days_remaining,
                        info.not_after_unix
                    ));
                }
            }
        }
        Err(err) => {
            warnings.push(format!(
                "Could not inspect TLS certificate `{}` expiry: {err:#}",
                cert_path.display()
            ));
        }
    }
    warnings
}

fn collect_security_warnings(
    config_path: &std::path::Path,
    ca_cert: Option<&std::path::Path>,
    insecure: bool,
    agents: &[AgentEntry],
) -> Vec<String> {
    let mut warnings = Vec::new();
    if insecure {
        warnings.push("TLS certificate verification is disabled (--insecure)".to_string());
    }
    if let Some(ca) = ca_cert {
        warnings.extend(collect_cert_expiry_warnings(ca));
    }
    let mut key_dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = config_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        key_dirs.push(parent.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir()
        && !key_dirs.contains(&cwd)
    {
        key_dirs.push(cwd);
    }
    for dir in key_dirs {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".iroh.key"))
                    && let Some(mode) = config::probe_posix_mode(&path)
                    && (mode & 0o077) != 0
                {
                    warnings.push(format!(
                        "Iroh secret key `{}` has permissive mode {:04o} (expected 0600)",
                        path.display(),
                        mode
                    ));
                }
            }
        }
    }
    for agent in agents {
        if is_plaintext_non_loopback_http(&agent.url) {
            warnings.push(format!(
                "peer `{}` uses plaintext http:// on non-loopback host ({})",
                agent.id, agent.url
            ));
        }
    }
    warnings
}

async fn dry_run_one(
    client: &Client,
    entry: &AgentEntry,
    message: &str,
    project: Option<&str>,
    workspace: Option<&str>,
) -> Result<serde_json::Value> {
    if entry.pending {
        // A preview must not probe an unapproved URL either.
        bail!("{}", mcp::pending_message(entry));
    }
    if let Some(workspace) = workspace.filter(|_| project.is_none()) {
        // `send --workspace` resolves the path on the node, but a preview still has
        // to prove the node answers; claiming `online: true` without a probe would
        // be a fabricated guarantee.
        let card = mcp::fetch_card(client, entry).await?;
        return Ok(serde_json::json!({
            "ok": true,
            "agent_id": entry.id,
            "online": true,
            "workspace": workspace,
            "node_version": card.version,
            "version_skew": classify_version_skew(env!("CARGO_PKG_VERSION"), &card.version).as_str(),
            "note": "workspace is resolved on the node; the project catalog is not consulted",
        }));
    }
    let card =
        match mcp::preflight_selection_card(client, entry, project, workspace, message).await? {
            mcp::Preflight::Ready(Some(card)) => card,
            mcp::Preflight::Ready(None) => {
                bail!("preflight did not fetch a card for `{}`", entry.id)
            }
            mcp::Preflight::Skipped(reason) => bail!("{reason}"),
        };
    match resolve_route(&entry.id, &card, project) {
        RouteOutcome::Failure(failure) => bail!("{}", failure.error),
        RouteOutcome::Success(report) => {
            if report.get("project").is_some() {
                Ok(report)
            } else {
                // No selector: preflight already refused a multi-project node, so
                // the server would run the default project.
                Ok(default_project_row(&entry.id, &card))
            }
        }
    }
}

/// Same key set as `route explain <project>@<agent> --json`. A card that lists
/// no project gets nulls rather than an invented default.
fn default_project_row(agent_id: &str, card: &AgentCard) -> serde_json::Value {
    let runtime = card.runtime.clone().unwrap_or_default();
    let selected = runtime
        .projects
        .iter()
        .find(|project| project.default)
        .or_else(|| runtime.projects.first());
    serde_json::json!({
        "ok": true,
        "agent_id": agent_id,
        "online": true,
        "project": selected.map(|project| project.name.clone()),
        "project_id": selected.map(|project| project.id.clone()),
        "default": selected.map(|project| project.default),
        "capabilities": selected.map(|project| project.capabilities.clone()).unwrap_or_default(),
        "project_aware_dispatch": card.capabilities.project_aware_dispatch,
        "node_version": card.version,
        "version_skew": classify_version_skew(env!("CARGO_PKG_VERSION"), &card.version).as_str(),
    })
}

async fn dry_run_one_classified(
    client: &Client,
    entry: &AgentEntry,
    message: &str,
    project: Option<&str>,
    workspace: Option<&str>,
) -> DryRunOutcome {
    if entry.pending {
        return DryRunOutcome::Skipped(mcp::pending_message(entry));
    }
    if let Some(workspace) = workspace.filter(|_| project.is_none()) {
        return match mcp::fetch_card(client, entry).await {
            Ok(card) => DryRunOutcome::Matched(serde_json::json!({
                "ok": true,
                "agent_id": entry.id,
                "online": true,
                "workspace": workspace,
                "node_version": card.version,
                "note": "workspace is resolved on the node; the project catalog is not consulted",
            })),
            Err(err) => DryRunOutcome::Failed(err),
        };
    }
    let card = match mcp::preflight_selection_card(client, entry, project, workspace, message).await
    {
        Ok(mcp::Preflight::Ready(Some(card))) => card,
        Ok(mcp::Preflight::Ready(None)) => {
            return DryRunOutcome::Failed(anyhow!(
                "preflight did not fetch a card for `{}`",
                entry.id
            ));
        }
        Ok(mcp::Preflight::Skipped(reason)) => return DryRunOutcome::Skipped(reason),
        Err(err) => return DryRunOutcome::Failed(err),
    };
    match resolve_route(&entry.id, &card, project) {
        RouteOutcome::Failure(failure) => DryRunOutcome::Failed(anyhow!("{}", failure.error)),
        RouteOutcome::Success(report) => {
            if report.get("project").is_some() {
                DryRunOutcome::Matched(report)
            } else {
                DryRunOutcome::Matched(default_project_row(&entry.id, &card))
            }
        }
    }
}

#[cfg(test)]
fn dry_run_row(agent: &str, outcome: Result<serde_json::Value>) -> DryRunRow {
    match outcome {
        Ok(report) => dry_run_row_from_outcome(agent, DryRunOutcome::Matched(report)),
        Err(err) => dry_run_row_from_outcome(agent, DryRunOutcome::Failed(err)),
    }
}

fn dry_run_row_from_outcome(agent: &str, outcome: DryRunOutcome) -> DryRunRow {
    match outcome {
        DryRunOutcome::Matched(report) => DryRunRow {
            agent: agent.to_string(),
            project: report["project"].as_str().unwrap_or("-").to_string(),
            id: report["project_id"].as_str().unwrap_or("-").to_string(),
            default: match report["default"].as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "-",
            }
            .to_string(),
            version: report["node_version"].as_str().unwrap_or("-").to_string(),
            status: "ok".to_string(),
        },
        DryRunOutcome::Skipped(reason) => DryRunRow {
            agent: agent.to_string(),
            project: "-".to_string(),
            id: "-".to_string(),
            default: "-".to_string(),
            version: "-".to_string(),
            status: format!("skipped: {}", one_line_capped(&reason, 58)),
        },
        DryRunOutcome::Failed(err) => DryRunRow {
            agent: agent.to_string(),
            project: "-".to_string(),
            id: "-".to_string(),
            default: "-".to_string(),
            version: "-".to_string(),
            status: format!("error: {}", one_line_capped(&format!("{err:#}"), 60)),
        },
    }
}

fn format_dry_run_table(rows: &[DryRunRow]) -> String {
    let table_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            vec![
                row.agent.clone(),
                row.project.clone(),
                row.id.clone(),
                row.default.clone(),
                row.version.clone(),
                row.status.clone(),
            ]
        })
        .collect();
    render_table(
        &["AGENT", "PROJECT", "ID", "DEFAULT", "VERSION", "STATUS"],
        &table_rows,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a2a::{fetch_agent_card, rpc_call};
    use crate::sse::{SseDecoder, SseFrame};
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn make_test_state(auth_token: Option<&str>, allow_ips: IpAllowlist) -> ServerState {
        let card = AgentCard {
            name: "test-agy".to_string(),
            description: "Test worker".to_string(),
            url: "http://127.0.0.1:0/".to_string(),
            version: "0.1.0".to_string(),
            default_input_modes: vec!["text".to_string()],
            default_output_modes: vec!["text".to_string()],
            capabilities: AgentCapabilities::default(),
            skills: vec![],
            runtime: None,
        };
        ServerState {
            card,
            adapter: BackendAdapter::Mock {
                name: "test-agy".to_string(),
                workspace: PathBuf::from("/tmp"),
            },
            auth_token: auth_token.map(ToString::to_string),
            pair_secret: None,
            allow_ips,
            peers_config: None,
            tasks: Arc::new(RwLock::new(HashMap::new())),
            aborts: Arc::new(RwLock::new(HashMap::new())),
            cancel_signals: Arc::new(RwLock::new(HashMap::new())),
            events: server::new_event_bus(),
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
            max_permission_mode: adapters::ExecutionMode::Yolo,
            shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            active_child_pids: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            max_body_bytes: security::DEFAULT_MAX_BODY_BYTES,
            rate_limiter: security::RateLimiter::new(security::DEFAULT_RATE_LIMIT_RPM),
            task_ttl_secs: 86_400,
            worktree_ttl_secs: 86_400,
            max_worktrees: 32,
            metrics: Arc::new(server::ServerMetrics::default()),
        }
    }

    #[tokio::test]
    async fn a2a_server_sync_async_and_bearer_auth() {
        let state = make_test_state(Some("secret-123"), IpAllowlist::default());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = Client::new();
        let base_url = format!("http://{addr}");

        // Unauthorized without token or wrong token
        assert!(fetch_agent_card(&client, &base_url, None).await.is_err());
        assert!(
            fetch_agent_card(&client, &base_url, Some("secret-124"))
                .await
                .is_err()
        );

        // Authorized card discovery
        let fetched = fetch_agent_card(&client, &base_url, Some("secret-123"))
            .await
            .unwrap();
        assert_eq!(fetched.name, "test-agy");

        // Sync message/send
        let res = rpc_call(
            &client,
            &base_url,
            Some("secret-123"),
            "message/send",
            json!({
                "message": {
                    "role": "user",
                    "parts": [{ "kind": "text", "text": "hello mesh" }]
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(res["status"]["state"], "completed");
        let reply = a2a::extract_result_text(&res);
        assert!(reply.contains("hello mesh"));

        // Fetch saved task via tasks/get
        let tid = res["id"].as_str().unwrap();
        let got = rpc_call(
            &client,
            &base_url,
            Some("secret-123"),
            "tasks/get",
            json!({ "id": tid }),
        )
        .await
        .unwrap();
        assert_eq!(got["id"], tid);

        let listed = rpc_call(
            &client,
            &base_url,
            Some("secret-123"),
            "tasks/list",
            json!({}),
        )
        .await
        .unwrap();
        assert_eq!(listed["count"], 1);
        assert_eq!(listed["tasks"][0]["id"], tid);

        // Async message/send + tasks/cancel
        let async_res = rpc_call(
            &client,
            &base_url,
            Some("secret-123"),
            "message/send",
            json!({
                "message": {
                    "role": "user",
                    "parts": [{ "kind": "text", "text": "async hello" }]
                },
                "configuration": { "blocking": false }
            }),
        )
        .await
        .unwrap();
        let async_tid = async_res["id"].as_str().unwrap();
        // Mock finishes fast, so cancel may race the terminal transition: both outcomes are valid.
        let cancel_result = rpc_call(
            &client,
            &base_url,
            Some("secret-123"),
            "tasks/cancel",
            json!({ "id": async_tid }),
        )
        .await;
        match cancel_result {
            Ok(canceled) => assert_eq!(canceled["status"]["state"], "canceled"),
            Err(err) => assert!(format!("{err:#}").contains("-32004")),
        }
    }

    #[test]
    fn security_constant_time_and_ip_allowlist() {
        assert!(security::constant_time_str_eq("abc123", "abc123"));
        assert!(!security::constant_time_str_eq("abc123", "abc124"));
        assert!(!security::constant_time_str_eq("abc", "abcd"));

        let allow = IpAllowlist::parse_entries(&[
            "127.0.0.1".to_string(),
            "192.168.1.0/24".to_string(),
            "::1".to_string(),
        ])
        .unwrap();

        assert!(allow.is_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(allow.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))));
        assert!(!allow.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))));
        assert!(allow.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        // IPv4-mapped IPv6 address should match IPv4 CIDR
        let mapped = Ipv4Addr::new(192, 168, 1, 99).to_ipv6_mapped();
        assert!(allow.is_allowed(IpAddr::V6(mapped)));

        assert!(IpAllowlist::parse_entries(&["not-an-ip".to_string()]).is_err());
    }

    #[tokio::test]
    async fn ip_allowlist_blocks_disallowed_clients() {
        let allow = IpAllowlist::parse_entries(&["10.99.0.0/24".to_string()]).unwrap();
        let state = make_test_state(None, allow);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = Client::new();
        let resp = client
            .get(format!("http://{addr}/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn lan_discovery_advertiser_scanner_and_merge() {
        let info = AnnounceInfo::new(
            "agy-lan-test".to_string(),
            "antigravity".to_string(),
            "LAN test worker".to_string(),
            9191,
            "https".to_string(),
            None,
            true,
        );
        let (udp_addr, handle) = discovery::spawn_lan_advertiser(0, info).await.unwrap();

        let found = discovery::scan_lan(udp_addr.port(), "127.0.0.1", Duration::from_millis(600))
            .await
            .unwrap();
        handle.abort();

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "agy-lan-test");
        assert_eq!(found[0].url, "https://127.0.0.1:9191");
        assert!(found[0].auth_required);

        // Test merging into a temp agents.local.json preserving existing tokens
        let tmp_file = std::env::temp_dir().join(format!(
            "a2a-discovery-test-{}.json",
            uuid::Uuid::new_v4()
        ));
        let initial = serde_json::json!({
            "agents": [
                {
                    "id": "agy-lan-test",
                    "role": "old-role",
                    "url": "http://127.0.0.1:9000",
                    "token": "keep-my-secret"
                }
            ]
        });
        std::fs::write(&tmp_file, serde_json::to_string_pretty(&initial).unwrap()).unwrap();

        let merged = discovery::merge_into_registry_file(&tmp_file, &found).unwrap();
        let raw = std::fs::read_to_string(&tmp_file).unwrap();
        let _ = std::fs::remove_file(&tmp_file);

        assert_eq!(merged.unchanged, 1);
        assert_eq!(merged.added, 0);
        assert_eq!(merged.registry.agents.len(), 1);
        assert_eq!(
            merged.registry.agents[0].url, "http://127.0.0.1:9000",
            "UDP announce must not overwrite an operator-owned URL"
        );
        assert_eq!(merged.registry.agents[0].role, "old-role");
        assert_eq!(
            merged.registry.agents[0].token.as_deref(),
            Some("keep-my-secret")
        );
        assert!(
            !raw.contains("default-tok"),
            "scan must never write its own credential into the registry: {raw}"
        );
    }

    #[tokio::test]
    async fn tls_https_server_and_custom_ca_client() {
        let tmp_dir =
            std::env::temp_dir().join(format!("a2a-tls-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let ca_key = tmp_dir.join("ca.key");
        let ca_cert = tmp_dir.join("ca.pem");
        let ca_cfg = tmp_dir.join("ca.cnf");
        let srv_key = tmp_dir.join("server.key");
        let srv_csr = tmp_dir.join("server.csr");
        let srv_cert = tmp_dir.join("server.pem");
        let srv_ext = tmp_dir.join("server.ext");

        std::fs::write(
            &ca_cfg,
            "[req]\n\
             distinguished_name = dn\n\
             x509_extensions = v3_ca\n\
             prompt = no\n\
             [dn]\n\
             CN = a2a-test-ca\n\
             [v3_ca]\n\
             basicConstraints = critical,CA:TRUE\n\
             keyUsage = critical,keyCertSign,cRLSign\n",
        )
        .unwrap();

        std::fs::write(
            &srv_ext,
            "basicConstraints = CA:FALSE\n\
             keyUsage = digitalSignature,keyEncipherment\n\
             extendedKeyUsage = serverAuth\n\
             subjectAltName = IP:127.0.0.1,DNS:localhost\n",
        )
        .unwrap();

        // 1. Generate local test CA
        let ca_status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_cert.to_str().unwrap(),
                "-days",
                "1",
                "-config",
                ca_cfg.to_str().unwrap(),
            ])
            .status();

        // Skip gracefully only if openssl binary is unavailable on the host
        let Ok(st) = ca_status else {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return;
        };
        assert!(st.success(), "openssl CA generation failed");

        // 2. Generate server CSR + sign with test CA (CA:FALSE end-entity cert for webpki)
        let csr_st = std::process::Command::new("openssl")
            .args([
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                srv_key.to_str().unwrap(),
                "-out",
                srv_csr.to_str().unwrap(),
                "-subj",
                "/CN=127.0.0.1",
            ])
            .status()
            .unwrap();
        assert!(csr_st.success(), "openssl CSR generation failed");

        let sign_st = std::process::Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-in",
                srv_csr.to_str().unwrap(),
                "-CA",
                ca_cert.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                srv_cert.to_str().unwrap(),
                "-days",
                "1",
                "-extfile",
                srv_ext.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(sign_st.success(), "openssl server cert signing failed");

        let acceptor = load_tls_acceptor(&srv_cert, &srv_key).unwrap();
        let allow = IpAllowlist::parse_entries(&["127.0.0.1".to_string()]).unwrap();
        let state = make_test_state(Some("tls-secret"), allow);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(state);
        tokio::spawn(async move {
            let _ = server::serve_tls(listener, app, acceptor).await;
        });

        let base_url = format!("https://{addr}");

        // Default client without custom CA must reject untrusted local CA cert
        let default_client = build_http_client(Duration::from_secs(5), None, false).unwrap();
        assert!(
            fetch_agent_card(&default_client, &base_url, Some("tls-secret"))
                .await
                .is_err()
        );

        // Client with custom CA trusts the signed leaf cert and completes A2A RPC
        let ca_client = build_http_client(Duration::from_secs(5), Some(&ca_cert), false).unwrap();
        let card = fetch_agent_card(&ca_client, &base_url, Some("tls-secret"))
            .await
            .unwrap();
        assert_eq!(card.name, "test-agy");

        let res = rpc_call(
            &ca_client,
            &base_url,
            Some("tls-secret"),
            "message/send",
            json!({
                "message": {
                    "role": "user",
                    "parts": [{ "kind": "text", "text": "hello over tls" }]
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(res["status"]["state"], "completed");
        assert!(a2a::extract_result_text(&res).contains("hello over tls"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn a2a_dispatch_transparently_routes_iroh_urls() {
        let secret_key = iroh::SecretKey::generate();
        let server_ep = iroh_transport::bind_server_endpoint(secret_key)
            .await
            .unwrap();
        iroh_transport::wait_for_online(&server_ep, Duration::from_secs(5)).await;

        let ticket = iroh_transport::IrohTicket::new("test-agy", "mock", server_ep.addr());
        let iroh_url = ticket.encode_url().unwrap();

        let mut state = make_test_state(Some("iroh-dispatch-secret"), IpAllowlist::default());
        state.card.url = iroh_url.clone();

        let server_ep_clone = server_ep.clone();
        let server_task = tokio::spawn(async move {
            let _ = iroh_transport::run_iroh_server(server_ep_clone, state).await;
        });

        let client = Client::new();

        // Unauthorized without token or with wrong token
        assert!(fetch_agent_card(&client, &iroh_url, None).await.is_err());
        assert!(
            fetch_agent_card(&client, &iroh_url, Some("wrong-token"))
                .await
                .is_err()
        );

        // Transparent dispatch of fetch_agent_card over iroh://
        let card = fetch_agent_card(&client, &iroh_url, Some("iroh-dispatch-secret"))
            .await
            .unwrap();
        assert_eq!(card.name, "test-agy");

        // Transparent dispatch of rpc_call (message/send + tasks/get) over iroh://
        let res = rpc_call(
            &client,
            &iroh_url,
            Some("iroh-dispatch-secret"),
            "message/send",
            json!({
                "message": {
                    "role": "user",
                    "parts": [{ "kind": "text", "text": "hello via a2a iroh dispatch" }]
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(res["status"]["state"], "completed");
        assert!(a2a::extract_result_text(&res).contains("hello via a2a iroh dispatch"));

        let tid = res["id"].as_str().unwrap();
        let got = rpc_call(
            &client,
            &iroh_url,
            Some("iroh-dispatch-secret"),
            "tasks/get",
            json!({ "id": tid }),
        )
        .await
        .unwrap();
        assert_eq!(got["id"], tid);

        server_ep.close().await;
        let _ = server_task.await;
    }

    #[test]
    fn setup_mcp_writes_and_merges_opencode_and_antigravity_configs() {
        let tmp_dir =
            std::env::temp_dir().join(format!("a2a-mcp-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let exe = PathBuf::from("/opt/a2a");
        let cfg = tmp_dir.join("agents.local.json");

        // OpenCode config merges without clobbering existing keys
        let oc_out = tmp_dir.join("opencode.json");
        std::fs::write(
            &oc_out,
            r#"{"theme":"dark","mcp":{"other":{"type":"local"}}}"#,
        )
        .unwrap();
        let oc_doc = write_mcp_config(McpTarget::Opencode, &exe, &cfg, &oc_out).unwrap();
        assert_eq!(oc_doc["theme"], "dark");
        assert_eq!(oc_doc["mcp"]["other"]["type"], "local");
        assert_eq!(oc_doc["mcp"]["a2a"]["enabled"], true);
        assert_eq!(oc_doc["mcp"]["a2a"]["command"][0], "/opt/a2a");

        // Antigravity config creates mcpServers.a2a
        let agy_out = tmp_dir.join("antigravity_mcp.local.json");
        let agy_doc = write_mcp_config(McpTarget::Antigravity, &exe, &cfg, &agy_out).unwrap();
        assert_eq!(
            agy_doc["mcpServers"]["a2a"]["command"],
            "/opt/a2a"
        );
        assert_eq!(agy_doc["mcpServers"]["a2a"]["args"][0], "mcp");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn tasks_list_sorts_newest_first_with_id_tiebreak_and_limit() {
        let state = make_test_state(None, IpAllowlist::default());
        {
            let mut tasks = state.tasks.write().await;
            for (id, created_at) in [
                ("task-old", 1_000u64),
                ("task-new", 3_000),
                ("task-mid", 2_000),
                ("task-b-tie", 2_000),
                ("task-a-tie", 2_000),
            ] {
                let mut task = a2a::Task::new(id.to_string(), a2a::TaskState::Completed, None);
                task.created_at = created_at;
                tasks.insert(id.to_string(), task);
            }
        }

        let list = server::handle_rpc_request(
            state.clone(),
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "tasks/list".to_string(),
                params: json!({}),
            },
        )
        .await
        .result
        .unwrap();
        let ids: Vec<&str> = list["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|task| task["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec![
                "task-new",
                "task-a-tie",
                "task-b-tie",
                "task-mid",
                "task-old"
            ]
        );

        let limited = server::handle_rpc_request(
            state,
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(2)),
                method: "tasks/list".to_string(),
                params: json!({ "limit": 2 }),
            },
        )
        .await
        .result
        .unwrap();
        assert_eq!(limited["count"], 2);
        assert_eq!(limited["tasks"][0]["id"], "task-new");
        assert_eq!(limited["tasks"][1]["id"], "task-a-tie");
    }

    async fn read_sse_until(resp: &mut reqwest::Response, needle: &str) -> String {
        let mut buffer = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let chunk = tokio::time::timeout(remaining, resp.chunk())
                .await
                .expect("SSE chunk timed out")
                .expect("SSE stream failed")
                .expect("SSE stream closed early");
            buffer.push_str(&String::from_utf8_lossy(&chunk));
            if buffer.contains(needle) {
                return buffer;
            }
        }
    }

    #[tokio::test]
    async fn sse_task_events_stream_snapshot_then_completion() {
        let state = make_test_state(Some("sse-secret"), IpAllowlist::default());
        let server_state = state.clone();

        let seeded = a2a::Task::new("task-sse-1".to_string(), a2a::TaskState::Working, None);
        state.tasks.write().await.insert(seeded.id.clone(), seeded);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(server_state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = Client::new();
        let url = format!("http://{addr}/tasks/task-sse-1/events");

        let unauthorized = client.get(&url).send().await.unwrap();
        assert_eq!(unauthorized.status(), reqwest::StatusCode::UNAUTHORIZED);

        let mut resp = client
            .get(&url)
            .bearer_auth("sse-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let snapshot = read_sse_until(&mut resp, "\"state\":\"working\"").await;
        assert!(snapshot.contains("\"id\":\"task-sse-1\""));

        let mut completed =
            a2a::Task::new("task-sse-1".to_string(), a2a::TaskState::Completed, None);
        completed.artifacts.push(a2a::TaskArtifact {
            name: "git-diff".to_string(),
            content: "diff --git a/x b/x".to_string(),
        });
        state
            .tasks
            .write()
            .await
            .insert(completed.id.clone(), completed.clone());
        state
            .events
            .send(server::TaskEvent {
                task_id: completed.id.clone(),
                task: Arc::new(completed),
            })
            .expect("event receiver alive");

        let finished = read_sse_until(&mut resp, "\"state\":\"completed\"").await;
        assert!(finished.contains("\"artifacts\":[{\"name\":\"git-diff\""));
    }

    fn git(repo: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(repo)
            .status()
            .expect("git available");
        assert!(status.success(), "git {args:?} failed");
    }

    #[tokio::test]
    async fn message_send_attaches_git_diff_artifact() {
        let repo =
            std::env::temp_dir().join(format!("a2a-gitdiff-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(repo.join("tracked.txt"), "before\n").unwrap();
        git(&repo, &["init", "-q"]);
        git(&repo, &["add", "."]);
        git(
            &repo,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-q",
                "-m",
                "init",
            ],
        );
        std::fs::write(repo.join("tracked.txt"), "after\n").unwrap();
        std::fs::write(repo.join("staged.txt"), "staged content\n").unwrap();
        std::fs::write(repo.join("untracked.txt"), "untracked content\n").unwrap();
        git(&repo, &["add", "staged.txt"]);

        let mut state = make_test_state(None, IpAllowlist::default());
        state.adapter = BackendAdapter::Mock {
            name: "gitdiff".to_string(),
            workspace: repo.clone(),
        };

        let response = server::handle_rpc_request(
            state,
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "message/send".to_string(),
                params: json!({
                    "message": {
                        "role": "user",
                        "parts": [{ "kind": "text", "text": "summarize diff" }]
                    },
                    "configuration": { "blocking": true, "attachGitDiff": true }
                }),
            },
        )
        .await
        .result
        .unwrap();

        let artifacts = response["artifacts"].as_array().expect("artifacts array");
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0]["name"], "git-diff");
        let content = artifacts[0]["content"].as_str().unwrap();
        assert!(content.contains("tracked.txt"));
        assert!(content.contains("+after"));
        assert!(content.contains("untracked.txt"));
        assert!(content.contains("staged.txt"));
        assert!(content.contains("diff --cached") || content.contains("new file mode"));
        let rendered = a2a::extract_result_text(&response);
        assert!(rendered.contains("[artifact: git-diff]"));
        assert!(rendered.contains("+after"));

        let _ = std::fs::remove_dir_all(&repo);
    }

    async fn wait_task_event(
        events: &mut tokio::sync::broadcast::Receiver<server::TaskEvent>,
        task_id: &str,
        expected_state: &str,
    ) -> serde_json::Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let event = events.recv().await.expect("event stream open");
                if event.task_id != task_id {
                    continue;
                }
                let value = serde_json::to_value(&event.task).expect("task serializes");
                if value["status"]["state"] == expected_state {
                    return value;
                }
            }
        })
        .await
        .expect("timed out waiting for task event")
    }

    #[tokio::test]
    async fn max_concurrency_gates_task_until_permit_released() {
        let mut state = make_test_state(None, IpAllowlist::default());
        let semaphore = Arc::new(Semaphore::new(1));
        state.max_concurrency = Some(semaphore.clone());
        let mut events = state.events.subscribe();
        let held = semaphore.clone().acquire_owned().await.unwrap();

        let response = server::handle_rpc_request(
            state.clone(),
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "message/send".to_string(),
                params: json!({
                    "message": {
                        "role": "user",
                        "parts": [{ "kind": "text", "text": "guarded task" }]
                    },
                    "configuration": { "blocking": false }
                }),
            },
        )
        .await
        .result
        .unwrap();

        assert_eq!(response["status"]["state"], "submitted");
        assert_eq!(response["created_at"], response["updated_at"]);
        let task_id = response["id"].as_str().unwrap().to_string();
        let created_at = response["created_at"].as_u64().unwrap();

        let submitted = wait_task_event(&mut events, &task_id, "submitted").await;
        assert_eq!(submitted["created_at"].as_u64().unwrap(), created_at);
        assert_eq!(
            state.tasks.read().await.get(&task_id).unwrap().status.state,
            a2a::TaskState::Submitted
        );

        drop(held);

        let working = wait_task_event(&mut events, &task_id, "working").await;
        assert_eq!(working["created_at"].as_u64().unwrap(), created_at);
        assert!(working["updated_at"].as_u64().unwrap() > created_at);

        let completed = wait_task_event(&mut events, &task_id, "completed").await;
        assert_eq!(completed["created_at"].as_u64().unwrap(), created_at);
    }

    #[tokio::test]
    async fn cancel_rejects_terminal_task_with_32004() {
        let state = make_test_state(None, IpAllowlist::default());
        state.tasks.write().await.insert(
            "done-1".to_string(),
            a2a::Task::new("done-1".to_string(), a2a::TaskState::Completed, None),
        );

        let response = server::handle_rpc_request(
            state,
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(2)),
                method: "tasks/cancel".to_string(),
                params: json!({ "id": "done-1" }),
            },
        )
        .await;

        let error = response.error.expect("terminal cancel must fail");
        assert_eq!(error.code, -32004);
        assert!(error.message.contains("terminal state"));
    }

    #[test]
    fn evict_excess_never_drops_active_tasks() {
        let mut tasks: HashMap<String, a2a::Task> = HashMap::new();
        for (id, state, ts) in [
            ("old", a2a::TaskState::Completed, 10u64),
            ("mid", a2a::TaskState::Failed, 20),
            ("new", a2a::TaskState::Canceled, 30),
        ] {
            let mut task = a2a::Task::new(id.to_string(), state, None);
            task.created_at = ts;
            task.updated_at = ts;
            tasks.insert(id.to_string(), task);
        }
        let active = a2a::Task::new("active".to_string(), a2a::TaskState::Working, None);
        tasks.insert("active".to_string(), active);

        server::evict_excess_tasks(&mut tasks, 2);

        assert!(tasks.contains_key("active"));
        assert_eq!(tasks.len(), 2);
        assert!(!tasks.contains_key("old"));
    }

    #[tokio::test]
    async fn tasks_file_persists_snapshot_and_marks_interrupted_tasks_failed() {
        let tmp_dir =
            std::env::temp_dir().join(format!("a2a-tasks-file-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let tasks_path = tmp_dir.join("node.tasks.json");

        let mut state = make_test_state(None, IpAllowlist::default());
        state.tasks_file = Some(tasks_path.clone());

        let response = server::handle_rpc_request(
            state,
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(1)),
                method: "message/send".to_string(),
                params: json!({
                    "message": {
                        "role": "user",
                        "parts": [{ "kind": "text", "text": "persist me" }]
                    },
                    "configuration": { "blocking": true }
                }),
            },
        )
        .await
        .result
        .unwrap();
        let task_id = response["id"].as_str().unwrap().to_string();

        let saved = std::fs::read_to_string(&tasks_path).expect("snapshot written");
        let saved_tasks: Vec<a2a::Task> = serde_json::from_str(&saved).unwrap();
        assert_eq!(saved_tasks.len(), 1);
        assert_eq!(saved_tasks[0].id, task_id);
        assert_eq!(saved_tasks[0].status.state, a2a::TaskState::Completed);

        let interrupted = a2a::Task::new("interrupted".to_string(), a2a::TaskState::Working, None);
        std::fs::write(
            &tasks_path,
            serde_json::to_string(&vec![interrupted]).unwrap(),
        )
        .unwrap();

        let loaded = server::load_tasks_file(Some(&tasks_path));
        let recovered = loaded.get("interrupted").expect("task loaded");
        assert_eq!(recovered.status.state, a2a::TaskState::Failed);
        let message = a2a::extract_result_text(&serde_json::to_value(recovered).unwrap());
        assert!(message.contains("Server restarted while task was in progress"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_agent_card_reports_busy_repo_and_branch() {
        let repo =
            std::env::temp_dir().join(format!("a2a-live-card-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(repo.join("README.md"), "repo\n").unwrap();
        git(&repo, &["init", "-q"]);
        git(&repo, &["add", "."]);
        git(
            &repo,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-q",
                "-m",
                "init",
            ],
        );

        let mut state = make_test_state(None, IpAllowlist::default());
        state.adapter = BackendAdapter::Mock {
            name: "live-card".to_string(),
            workspace: repo.clone(),
        };

        let idle = server::build_live_agent_card(&state).await;
        let idle_runtime = idle.runtime.expect("runtime populated");
        assert!(!idle_runtime.busy);
        assert_eq!(idle_runtime.active_tasks, 0);
        assert_eq!(
            idle_runtime.repo.as_deref(),
            repo.file_name().and_then(|name| name.to_str())
        );
        assert!(
            idle_runtime
                .branch
                .as_deref()
                .is_some_and(|b| !b.is_empty())
        );

        state.tasks.write().await.insert(
            "busy-task".to_string(),
            a2a::Task::new("busy-task".to_string(), a2a::TaskState::Working, None),
        );
        let busy = server::build_live_agent_card(&state).await;
        let busy_runtime = busy.runtime.expect("runtime populated");
        assert!(busy_runtime.busy);
        assert_eq!(busy_runtime.active_tasks, 1);

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn cli_upgrade_exclusive_source() {
        assert!(
            Cli::try_parse_from(["a2a", "upgrade"]).is_err(),
            "one of --from-repo/--from-binary is required"
        );
        assert!(
            Cli::try_parse_from([
                "a2a",
                "upgrade",
                "--from-repo",
                ".",
                "--from-binary",
                "candidate",
            ])
            .is_err(),
            "sources are mutually exclusive"
        );
        assert!(Cli::try_parse_from(["a2a", "upgrade", "--from-binary", "candidate"]).is_ok());
        assert!(Cli::try_parse_from(["a2a", "upgrade", "--from-repo", "."]).is_ok());
    }

    /// #62: `scan` must not accept a credential flag (nor `A2A_TOKEN`, which
    /// only existed through that arg); provisioning is `join` only.
    #[test]
    fn scan_rejects_a_token_argument() {
        assert!(
            Cli::try_parse_from([
                "a2a",
                "scan",
                "--write",
                "agents.local.json",
                "--token",
                "t"
            ])
            .is_err(),
            "scan --token must be rejected so discovery can never write a credential"
        );
        assert!(Cli::try_parse_from(["a2a", "scan", "--write", "agents.local.json"]).is_ok());
    }

    #[test]
    fn service_renderers_produce_platform_service_files() {
        let exe = PathBuf::from("/opt/a2a");
        let workspace = PathBuf::from("/workspace/a2a");
        let args = service_serve_args(
            "agy-1",
            BackendMode::Opencode,
            &workspace,
            &[],
            true,
            false,
            Some("secret-token"),
            None,
            OpenCodeBackend::V1,
            None,
            None,
            true,
            Some("latest"),
            Some(900),
            Some(std::path::Path::new(".a2a-agy-1.tasks.json")),
            Some(std::path::Path::new(".a2a-agy-1.audit.jsonl")),
            None,
            None,
        );
        assert!(args.contains(&"--iroh-only".to_string()));
        assert!(args.contains(&"--auto-start-opencode".to_string()));
        assert!(args.contains(&"--token".to_string()));
        assert!(args.contains(&"--opencode-session".to_string()));
        assert!(args.contains(&"--timeout-secs".to_string()));
        assert!(args.contains(&"--tasks-file".to_string()));
        assert!(args.contains(&"--audit-log".to_string()));

        let unit = render_systemd_unit("agy-1", &exe, &workspace, &args);
        assert!(unit.contains("ExecStart=/opt/a2a serve --name agy-1"));
        assert!(unit.contains("WorkingDirectory=/workspace/a2a"));
        assert!(unit.contains("WantedBy=default.target"));

        let plist = render_launchd_plist("agy-1", &exe, &workspace, &args);
        assert!(plist.contains("<key>ProgramArguments</key>"));
        assert!(plist.contains("<string>/opt/a2a</string>"));
        assert!(plist.contains("com.a2a.agy-1"));
        assert!(plist.contains("<key>KeepAlive</key>"));

        let ps1 = render_windows_launcher_ps1(&exe, &workspace, &args);
        assert!(ps1.contains("Start-Process -FilePath $exe"));
        assert!(ps1.contains("-ArgumentList $arguments"));
        assert!(ps1.contains("'--iroh-only'"));
        assert!(ps1.contains("'/workspace/a2a'"));

        // A launcher that embeds `--token <plaintext>` holds a live credential.
        assert!(
            rendered_holds_secret(&unit),
            "systemd unit with --token must be recognised as secret"
        );
        assert!(
            rendered_holds_secret(&plist),
            "launchd plist with --token must be recognised as secret"
        );
        // The Windows launcher quotes each argv element separately
        // (`'--token','s3cr3t'`), which a plain `--token ` substring match misses.
        // xfail on the first implementation is exactly how this was found.
        assert!(
            rendered_holds_secret(&ps1),
            "windows launcher with quoted '--token' must be recognised as secret"
        );
    }

    /// Every renderer spelling, plus the near-misses that must NOT be treated as a
    /// secret (a `--token-file` path, a token-free launcher, prose mentioning the
    /// word). Reverting `rendered_holds_secret` to any single-substring check fails
    /// this test.
    #[test]
    fn rendered_holds_secret_covers_every_renderer_spelling() {
        let secret_cases = [
            (
                "systemd space form",
                "ExecStart=/opt/a2a serve --token abc123",
            ),
            (
                "equals form",
                "ExecStart=/opt/a2a serve --token=abc123",
            ),
            (
                "launchd split",
                "<string>--token</string>\n<string>abc123</string>",
            ),
            (
                "windows quoted",
                "$arguments = @('serve','--token','abc123')",
            ),
            ("double quoted", "$a = @(\"--token\",\"abc123\")"),
            ("line end", "serve --token\n"),
            ("json object", "{\"token\": \"abc123\"}"),
        ];
        for (label, rendered) in secret_cases {
            assert!(
                rendered_holds_secret(rendered),
                "must be treated as secret: {label} -> {rendered:?}"
            );
        }

        let plain_cases = [
            (
                "token-file path",
                "ExecStart=/opt/a2a serve --token-file /home/op/.t",
            ),
            (
                "token-file quoted",
                "$arguments = @('--token-file','/home/op/.t')",
            ),
            ("token_free flag", "ExecStart=/opt/a2a serve --no-auth"),
            (
                "empty launcher",
                "ExecStart=/opt/a2a serve --name agy-1",
            ),
            (
                "token-file equals",
                "ExecStart=/opt/a2a serve --token-file=/home/op/.t",
            ),
            // Word-boundary cases: `--token` is part of a path or name, not a flag.
            // Without the preceding-separator rule these would force a token-free
            // launcher to 0600 - over-application, not a disclosure.
            (
                "workspace path ending in --token",
                "ExecStart=/opt/a2a serve --workspace /repo/--token",
            ),
            (
                "name containing --token",
                "ExecStart=/opt/a2a serve --name my--token-node",
            ),
            (
                "exec-cmd mentioning --token-file",
                "ExecStart=/opt/a2a serve --exec-cmd 'run --token-file x'",
            ),
        ];
        for (label, rendered) in plain_cases {
            assert!(
                !rendered_holds_secret(rendered),
                "must NOT be treated as secret: {label} -> {rendered:?}"
            );
        }

        // Deliberately over-approximate: prose that merely *mentions* `--token`
        // followed by a separator (e.g. a comment inside a hand-written launcher) is
        // classified as secret. That direction is safe - the file ends up owner-only,
        // never world-readable - so it is asserted rather than left as an accident.
        assert!(
            rendered_holds_secret("# pass --token or --token-file to authenticate\n"),
            "prose mentioning --token is over-approximated as secret on purpose"
        );
    }

    /// A `--token-file` launcher carries a *path*, not a secret, so it must keep the
    /// default mode. Forcing `0600` unconditionally would fail this test.
    #[test]
    fn token_file_launcher_is_not_treated_as_a_secret() {
        let exe = PathBuf::from("/opt/a2a");
        let workspace = PathBuf::from("/workspace/a2a");
        let args = service_serve_args(
            "agy-1",
            BackendMode::Opencode,
            &workspace,
            &[],
            false,
            false,
            None,
            Some(std::path::Path::new("/home/op/.a2a-agy-1.token")),
            OpenCodeBackend::V1,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let unit = render_systemd_unit("agy-1", &exe, &workspace, &args);
        assert!(unit.contains("--token-file"));
        assert!(
            !rendered_holds_secret(&unit),
            "a --token-file launcher must not be forced private"
        );
        assert!(
            !rendered_holds_secret("ExecStart=/opt/a2a serve --name agy-1"),
            "a plain launcher must not be treated as secret"
        );
    }

    /// The written service file must be private when it embeds a token, and the
    /// `--token=` spelling must be caught too (a hand-written launcher may use it).
    #[cfg(unix)]
    #[test]
    fn write_service_file_secures_a_token_bearing_launcher() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("a2a-svc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a2a-agy-1.service");
        let rendered = "[Unit]\nExecStart=/opt/a2a serve --name agy-1 --token s3cr3t\n";

        write_service_file(&path, rendered).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o077,
            0,
            "a launcher holding --token must not be group/other readable: {mode:o}"
        );
        assert!(std::fs::read_to_string(&path).unwrap().contains("s3cr3t"));

        // Mutation guard: reverting `write_service_file` to a bare `std::fs::write`
        // leaves the default mode and fails the assertion above.
        let plain = dir.join("plain.service");
        write_service_file(&plain, "[Unit]\nExecStart=/opt/a2a serve\n").unwrap();
        let plain_mode = std::fs::metadata(&plain).unwrap().permissions().mode() & 0o777;
        assert_ne!(
            plain_mode, 0o600,
            "a token-free launcher must keep the default mode"
        );

        let eq_path = dir.join("eq.service");
        write_service_file(&eq_path, "ExecStart=serve --token=s3cr3t\n").unwrap();
        let eq_mode = std::fs::metadata(&eq_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(eq_mode & 0o077, 0, "`--token=` spelling must be caught too");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_file_stem_blocks_path_traversal_and_keeps_safe_names() {
        assert_eq!(sanitize_file_stem("agy-1"), "agy-1");
        assert_eq!(sanitize_file_stem("opencode_2"), "opencode_2");
        let traversal = sanitize_file_stem("../../etc/passwd");
        assert!(!traversal.contains(['/', '\\']));
        assert!(!traversal.starts_with('.'));
        assert_eq!(traversal, "-..-etc-passwd");
        assert_eq!(sanitize_file_stem(".."), "node");
        assert_eq!(sanitize_file_stem("  "), "node");
        assert_eq!(sanitize_file_stem("node:1"), "node-1");
    }

    #[test]
    fn auto_token_persists_with_0600_and_reuses_existing() {
        let tmp_dir =
            std::env::temp_dir().join(format!("a2a-token-test-{}", uuid::Uuid::new_v4()));
        let token_path = tmp_dir.join(".a2a-test.token");

        let (tok1, created1) = security::load_or_create_auto_token(&token_path).unwrap();
        assert!(created1);
        assert_eq!(tok1.len(), 64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (tok2, created2) = security::load_or_create_auto_token(&token_path).unwrap();
        assert!(!created2);
        assert_eq!(tok1, tok2);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    /// The case F-2 was about: the `.token` file already exists at 0644 and is empty,
    /// so `load_or_create_auto_token` regenerates and writes into the existing inode.
    /// `OpenOptions::mode` only applies on *create*, so a chmod applied after
    /// `write_all` would still end at 0600 - this test therefore cannot distinguish the
    /// ordering on its own; it pins that the end state is private for the pre-created
    /// path, which is the user-visible guarantee the issue makes.
    #[cfg(unix)]
    #[test]
    fn regenerating_into_a_precreated_0644_token_file_ends_up_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("a2a-token-pre-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".a2a-test.token");

        // Pre-create empty at 0644, exactly like `touch .a2a-x.token`.
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644,
            "fixture must start world-readable"
        );

        let (token, created) = security::load_or_create_auto_token(&path).unwrap();
        assert!(created, "an empty file must be regenerated");

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o077,
            0,
            "regenerated token must not keep group/other bits: {mode:o}"
        );
        assert!(std::fs::read_to_string(&path).unwrap().contains(&token));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mutual_pairing_mesh_pair_rpc_saves_peer_to_config() {
        let tmp_dir =
            std::env::temp_dir().join(format!("a2a-pair-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let peers_path = tmp_dir.join("agents.local.json");

        let mut state = make_test_state(Some("pair-secret"), IpAllowlist::default());
        state.peers_config = Some(peers_path.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = Client::new();
        let base_url = format!("http://{addr}");

        let peer_key = iroh::SecretKey::generate();
        let peer_ticket = iroh_transport::IrohTicket::new(
            "win-opencode",
            "opencode",
            iroh::EndpointAddr::new(peer_key.public()),
        );
        let peer_url = peer_ticket.encode_url().unwrap();

        // Unauthorized call must fail
        assert!(
            rpc_call(
                &client,
                &base_url,
                None,
                "mesh/pair",
                json!({ "peer": { "url": peer_url } }),
            )
            .await
            .is_err()
        );

        // Authorized mutual pairing succeeds and writes peer to server's peers_config
        let res = rpc_call(
            &client,
            &base_url,
            Some("pair-secret"),
            "mesh/pair",
            json!({
                "peer": {
                    "url": peer_url,
                    "token": "peer-call-back-token"
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(res["status"], "paired");
        assert_eq!(res["action"], "added");
        assert_eq!(res["peer_id"], "win-opencode");
        // A remotely-added peer is pending and the response must not leak the
        // local path of the operator's peers file.
        assert_eq!(res["pending"], true);
        assert!(res.get("config").is_none(), "no config path in response");

        let saved = AgentRegistry::load(&peers_path).unwrap();
        let entry = saved.find("win-opencode").unwrap();
        assert_eq!(entry.role, "opencode");
        assert_eq!(entry.url, peer_url);
        assert_eq!(entry.token.as_deref(), Some("peer-call-back-token"));
        assert!(entry.pending, "remotely paired peer starts pending");

        // Not routable until approved: the guard fires before any network call.
        let outcome = mcp::send_classified(
            &reqwest::Client::new(),
            entry,
            "hello",
            false,
            false,
            &mcp::SendOverrides::default(),
        )
        .await;
        match outcome {
            mcp::SendOutcome::Skipped(reason) => {
                assert!(reason.contains("peers approve win-opencode"), "{reason}")
            }
            other => panic!("expected skipped, got {other:?}"),
        }

        // Re-pairing a still-pending peer must report the persisted state, not
        // the `unchanged` action.
        let res = rpc_call(
            &client,
            &base_url,
            Some("pair-secret"),
            "mesh/pair",
            json!({
                "peer": {
                    "id": "win-opencode",
                    "role": "opencode",
                    "url": peer_url,
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(res["action"], "unchanged");
        assert_eq!(res["pending"], true, "still pending after re-pair");

        // Operator approves, then it becomes routable.
        run_peers_approve(peers_path.clone(), "win-opencode").unwrap();
        let saved = AgentRegistry::load(&peers_path).unwrap();
        assert!(!saved.find("win-opencode").unwrap().pending);
        let json = std::fs::read_to_string(&peers_path).unwrap();
        assert!(!json.contains("\"pending\""), "approved peer omits pending");

        // Approving an unknown id is a clear error.
        assert!(run_peers_approve(peers_path.clone(), "ghost").is_err());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn pending_peer_is_never_probed_by_send_or_discover() {
        let client = reqwest::Client::new();
        let entry = AgentEntry {
            id: "locked".to_string(),
            role: "mock".to_string(),
            // Port 1 is guaranteed closed: reaching it would be a visible failure.
            url: "http://127.0.0.1:1".to_string(),
            token: None,
            token_file: None,
            token_env: None,
            pending: true,
            extra: Default::default(),
            source_dir: None,
        };

        let err = mcp::send_message_to_entry(
            &client,
            &entry,
            "hi",
            false,
            false,
            &mcp::SendOverrides::default(),
        )
        .await
        .expect_err("pending peer must not be sent to");
        assert!(
            err.to_string().contains("peers approve locked"),
            "unexpected error: {err}"
        );

        let registry = AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![entry],
        };
        let discovered = mcp::discover_agents_json(&client, &registry).await;
        let item = &discovered.as_array().expect("array")[0];
        assert_eq!(item["status"], "pending");
        assert_eq!(item["pending"], true);
        assert_eq!(item["error"], "awaiting operator approval");
    }

    /// Relative link targets in a Markdown document: inline links, reference
    /// definitions, skipping fenced/indented code blocks and HTML comments.
    fn markdown_link_targets(text: &str) -> Vec<String> {
        let mut in_fence = false;
        let mut in_comment = false;
        let mut prose = String::new();
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence || line.starts_with("    ") || line.starts_with('\t') {
                // Fenced and indented code blocks are not prose.
                continue;
            }
            if in_comment {
                if let Some((_, after)) = line.split_once("-->") {
                    in_comment = false;
                    prose.push_str(after);
                    prose.push('\n');
                }
                continue;
            }
            if let Some((before, rest)) = line.split_once("<!--") {
                prose.push_str(before);
                prose.push('\n');
                if let Some((_, after)) = rest.split_once("-->") {
                    // Single-line comment: keep only the text after it.
                    prose.push_str(after);
                    prose.push('\n');
                } else {
                    in_comment = true;
                }
                continue;
            }
            prose.push_str(line);
            prose.push('\n');
        }

        let mut targets: Vec<String> = prose
            .split("](")
            .skip(1)
            .filter_map(|part| part.find(')').map(|end| part[..end].trim().to_string()))
            .collect();
        for line in prose.lines() {
            let line = line.trim();
            if line.starts_with('[')
                && let Some((label, rest)) = line.split_once("]:")
                && !label.is_empty()
                && let Some(target) = rest.split_whitespace().next()
            {
                targets.push(target.to_string());
            }
        }
        targets
    }

    #[test]
    fn markdown_link_targets_ignores_code_and_comments() {
        let doc = concat!(
            "intro <!-- hidden ](no-such.md) text --> tail [ok](README.md)\n",
            "```\n",
            "](fenced-no.md)\n",
            "```\n",
            "    ](indented-no.md)\n",
            "[title](docs/PLAN.md \"the plan\")\n",
            "[ref]: docs/WORKFLOW.md\n",
        );
        assert_eq!(
            markdown_link_targets(doc),
            vec![
                "README.md".to_string(),
                "docs/PLAN.md \"the plan\"".to_string(),
                "docs/WORKFLOW.md".to_string(),
            ]
        );
    }

    /// Docs drift guard: every relative Markdown link must point at a real file.
    #[test]
    fn docs_relative_links_resolve() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for doc in [
            "README.md",
            "CHANGELOG.md",
            "docs/PLAN.md",
            "docs/WORKFLOW.md",
        ] {
            let text = std::fs::read_to_string(root.join(doc))
                .unwrap_or_else(|err| panic!("{doc} must exist: {err}"));
            let dir = root.join(doc).parent().unwrap().to_path_buf();

            for raw in markdown_link_targets(&text) {
                let raw = raw.trim();
                // `<path with space.md>` keeps spaces; `path.md "title"` drops the
                // title.
                let target = if raw.starts_with('<') && raw.ends_with('>') {
                    &raw[1..raw.len() - 1]
                } else {
                    raw.split_whitespace().next().unwrap_or("")
                };
                if target.is_empty()
                    || target.starts_with('#')
                    || target.starts_with("http://")
                    || target.starts_with("https://")
                    || target.starts_with("mailto:")
                {
                    continue;
                }
                let relative = target.split('#').next().unwrap_or("").trim();
                if relative.is_empty() {
                    continue;
                }
                assert!(
                    dir.join(relative).exists(),
                    "{doc}: broken relative link `{target}`"
                );
            }
        }
    }

    #[test]
    fn peers_approve_waits_for_the_cross_process_lock() {
        let dir = std::env::temp_dir().join(format!("a2a-approve-lock-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");
        AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![AgentEntry {
                id: "locked".to_string(),
                role: "mock".to_string(),
                url: "http://127.0.0.1:1".to_string(),
                token: None,
                token_file: None,
                token_env: None,
                pending: true,
                extra: Default::default(),
                source_dir: None,
            }],
        }
        .save_atomic(&path)
        .unwrap();

        let held = crate::config::lock_file(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let approve_path = path.clone();
        let handle = std::thread::spawn(move || {
            let ok = run_peers_approve(approve_path, "locked").is_ok();
            tx.send(ok).unwrap();
        });

        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(250))
                .is_err(),
            "approve must take the file lock before writing"
        );
        drop(held);
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
        handle.join().unwrap();

        let loaded = AgentRegistry::load(&path).unwrap();
        assert!(!loaded.find("locked").unwrap().pending);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_rows_are_marked_and_not_counted_as_offline() {
        let row = awaiting_approval_status_row("p1");
        assert_eq!((row.node.as_str(), row.status.as_str()), ("p1", "pending"));
        assert_eq!(row.version, "-");

        let json = awaiting_approval_status_json("p1");
        assert_eq!(json["status"], "pending");
        assert_eq!(json["pending"], true);

        let report = ProjectNodeReport::awaiting_approval("p1");
        assert!(report.pending);
        assert!(!report.online);
        // Pending-only config is not an error, but a genuinely offline one is.
        assert_eq!(projects_exit_code(&[report]), 0);
        let offline = ProjectNodeReport::offline("dead", "boom".to_string());
        assert_eq!(projects_exit_code(&[offline]), 1);
        // Only non-pending nodes count: an all-offline rest still fails, a
        // pending-only rest does not.
        let dead = ProjectNodeReport::offline("dead2", "boom".to_string());
        assert_eq!(
            projects_exit_code(&[ProjectNodeReport::awaiting_approval("p"), dead]),
            1
        );
    }

    #[test]
    fn sse_decoder_parses_id_event_multiline_data_crlf_comments_and_split_chunks() {
        let mut decoder = SseDecoder::new();
        let stream_bytes = b": keep-alive\r\n\r\n\
event: task\r\n\
id: 1700000001\r\n\
data: {\"id\":\"t1\",\"status\":{\"state\":\"working\"}}\r\n\
\r\n\
event: task\n\
id: 1700000002\n\
data: line 1\n\
data: line 2 \xE2\x9C\x85\n\
\n";
        let mut frames = Vec::new();
        // Feed 3 bytes at a time to exercise mid-line and mid-UTF-8 chunk splits.
        for chunk in stream_bytes.chunks(3) {
            frames.extend(decoder.push(chunk).unwrap());
        }
        assert!(decoder.finish().unwrap().is_none());
        assert_eq!(frames.len(), 2);
        assert_eq!(
            frames[0],
            SseFrame {
                id: Some("1700000001".to_string()),
                event: Some("task".to_string()),
                data: "{\"id\":\"t1\",\"status\":{\"state\":\"working\"}}".to_string(),
            }
        );
        assert_eq!(
            frames[1],
            SseFrame {
                id: Some("1700000002".to_string()),
                event: Some("task".to_string()),
                data: "line 1\nline 2 \u{2705}".to_string(),
            }
        );

        // Trailing event without final blank line is flushed by finish()
        let mut tail_decoder = SseDecoder::new();
        assert!(
            tail_decoder
                .push(b"id: 99\ndata: {\"ok\":true}")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            tail_decoder.finish().unwrap(),
            Some(SseFrame {
                id: Some("99".to_string()),
                event: None,
                data: "{\"ok\":true}".to_string(),
            })
        );
    }

    #[test]
    fn sse_decoder_rejects_unbounded_streams_and_frames() {
        use crate::sse::{MAX_SSE_BUFFER_BYTES, MAX_SSE_LINE_BYTES};

        // A peer that never sends `\n` hits the buffer cap instead of growing forever.
        let mut decoder = SseDecoder::new();
        let err = decoder
            .push(&vec![b'x'; MAX_SSE_BUFFER_BYTES + 1])
            .unwrap_err();
        assert!(format!("{err}").contains("buffer cap"), "{err}");

        // A single line over the line cap is rejected.
        let mut decoder = SseDecoder::new();
        let mut chunk = vec![b'x'; MAX_SSE_LINE_BYTES + 1];
        chunk.push(b'\n');
        let err = decoder.push(&chunk).unwrap_err();
        assert!(format!("{err}").contains("line"), "{err}");

        // `data:` lines with no terminating blank line hit the frame cap.
        let mut decoder = SseDecoder::new();
        let line = format!("data:{}\n", "y".repeat(1024));
        let mut frame_err = None;
        for _ in 0..20_000 {
            if let Err(err) = decoder.push(line.as_bytes()) {
                frame_err = Some(err);
                break;
            }
        }
        let frame_err = frame_err.expect("frame cap must trigger");
        assert!(format!("{frame_err}").contains("frame data"), "{frame_err}");
    }

    #[test]
    fn sse_decoder_handles_many_small_lines_linearly() {
        // The old per-line `Vec::drain(..=pos)` shifted the whole remainder for
        // every line: ~N²/2 byte moves here, which cannot finish in the bound.
        const LINES: usize = 200_000;
        let mut decoder = SseDecoder::new();
        let chunk = ": keep-alive\n".repeat(LINES);
        let start = std::time::Instant::now();
        let frames = decoder.push(chunk.as_bytes()).unwrap();
        let elapsed = start.elapsed();
        assert!(frames.is_empty());
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "decoder took {elapsed:?} for {LINES} lines; expected linear time"
        );
    }

    #[tokio::test]
    async fn sse_emits_id_and_respects_last_event_id_header() {
        let state = make_test_state(Some("sse-id-secret"), IpAllowlist::default());
        let seeded = a2a::Task::new("task-last-id".to_string(), a2a::TaskState::Working, None);
        let working_updated_at = seeded.updated_at;
        state
            .tasks
            .write()
            .await
            .insert(seeded.id.clone(), seeded.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(state.clone());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = Client::new();
        let url = format!("http://{addr}/tasks/task-last-id/events");

        // 1) Normal connection emits snapshot with `id: <updated_at>`
        let mut resp1 = client
            .get(&url)
            .bearer_auth("sse-id-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(resp1.status(), reqwest::StatusCode::OK);
        let first = read_sse_until(&mut resp1, "\"state\":\"working\"").await;
        assert!(
            first.contains(&format!("id: {working_updated_at}")),
            "expected SSE id header in: {first}"
        );
        drop(resp1);

        // 2) Reconnect with matching Last-Event-ID while non-terminal skips duplicate snapshot
        let mut resp2 = client
            .get(&url)
            .bearer_auth("sse-id-secret")
            .header("Last-Event-ID", working_updated_at.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), reqwest::StatusCode::OK);

        // No immediate snapshot should arrive before a new transition is published
        assert!(
            tokio::time::timeout(Duration::from_millis(120), resp2.chunk())
                .await
                .is_err(),
            "duplicate snapshot must not be emitted when Last-Event-ID matches non-terminal task"
        );

        // Now transition to completed and verify only the new completed event arrives with new id
        let mut completed = seeded.clone();
        completed.transition(
            a2a::TaskState::Completed,
            Some(a2a::A2aMessage::agent_text("all done")),
        );
        let completed_updated_at = completed.updated_at;
        assert!(completed_updated_at > working_updated_at);
        state
            .tasks
            .write()
            .await
            .insert(completed.id.clone(), completed.clone());
        state
            .events
            .send(server::TaskEvent {
                task_id: completed.id.clone(),
                task: Arc::new(completed),
            })
            .expect("receiver active");

        let resumed = read_sse_until(&mut resp2, "\"state\":\"completed\"").await;
        assert!(
            !resumed.contains("\"state\":\"working\""),
            "resumed stream must not contain duplicate working snapshot: {resumed}"
        );
        assert!(resumed.contains(&format!("id: {completed_updated_at}")));

        // 3) Reconnect with matching Last-Event-ID on a terminal task STILL emits latest snapshot
        let mut resp3 = client
            .get(&url)
            .bearer_auth("sse-id-secret")
            .header("Last-Event-ID", completed_updated_at.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(resp3.status(), reqwest::StatusCode::OK);
        let terminal_body = read_sse_until(&mut resp3, "\"state\":\"completed\"").await;
        assert!(terminal_body.contains(&format!("id: {completed_updated_at}")));

        // 4) Reconnect with stale Last-Event-ID emits latest snapshot
        let mut resp4 = client
            .get(&url)
            .bearer_auth("sse-id-secret")
            .header("Last-Event-ID", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(resp4.status(), reqwest::StatusCode::OK);
        let stale_body = read_sse_until(&mut resp4, "\"state\":\"completed\"").await;
        assert!(stale_body.contains(&format!("id: {completed_updated_at}")));
    }

    /// #7: SSE uses the same wire projection as JSON-RPC — the frame must carry
    /// the ref and must not carry the workspace path unless paths are exposed.
    #[tokio::test]
    async fn sse_frames_hide_workspace_path_unless_exposed() {
        let state = make_test_state(None, IpAllowlist::default());
        let mut seeded = a2a::Task::new("task-sse-wire".to_string(), a2a::TaskState::Working, None);
        seeded.workspace = Some("D:/repo".to_string());
        seeded.workspace_ref = Some(crate::project::workspace_ref(std::path::Path::new(
            "D:/repo",
        )));
        state
            .tasks
            .write()
            .await
            .insert(seeded.id.clone(), seeded.clone());
        let expected_ref = crate::project::workspace_ref(std::path::Path::new("D:/repo"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(state.clone());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = Client::new();
        let url = format!("http://{addr}/tasks/task-sse-wire/events");
        let mut resp = client.get(&url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let frame = read_sse_until(&mut resp, "\"state\":\"working\"").await;

        assert!(
            frame.contains(&format!("\"workspace_ref\":\"{expected_ref}\"")),
            "SSE frame must carry the workspace ref: {frame}"
        );
        let exposed = server::expose_workspace_paths();
        assert_eq!(
            frame.contains("\"workspace\":\"D:/repo\""),
            exposed,
            "path appears in SSE only when exposed: {frame}"
        );
        if !exposed {
            assert!(
                !frame.contains("D:/repo"),
                "SSE frame leaked the workspace path: {frame}"
            );
        }
    }

    #[tokio::test]
    async fn watch_task_sse_and_poll_deduplicate_and_finish_on_terminal() {
        let state = make_test_state(Some("watch-secret"), IpAllowlist::default());
        let seeded = a2a::Task::new("task-watch-1".to_string(), a2a::TaskState::Submitted, None);
        state
            .tasks
            .write()
            .await
            .insert(seeded.id.clone(), seeded.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(state.clone());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let entry = AgentEntry {
            id: "test-agy".to_string(),
            role: "mock".to_string(),
            url: format!("http://{addr}"),
            token: Some("watch-secret".to_string()),
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let client = Client::new();

        // Spawn transitions: submitted -> working -> completed
        let state_bg = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let working = {
                let mut guard = state_bg.tasks.write().await;
                let t = guard.get_mut("task-watch-1").unwrap();
                t.transition(a2a::TaskState::Working, None);
                t.clone()
            };
            let _ = state_bg.events.send(server::TaskEvent {
                task_id: working.id.clone(),
                task: Arc::new(working),
            });

            tokio::time::sleep(Duration::from_millis(60)).await;
            let completed = {
                let mut guard = state_bg.tasks.write().await;
                let t = guard.get_mut("task-watch-1").unwrap();
                t.transition(
                    a2a::TaskState::Completed,
                    Some(a2a::A2aMessage::agent_text("watch complete")),
                );
                t.clone()
            };
            let _ = state_bg.events.send(server::TaskEvent {
                task_id: completed.id.clone(),
                task: Arc::new(completed),
            });
        });

        let mut sse_states = Vec::new();
        let terminal = watch_task_sse(&client, &entry, "task-watch-1", 50, 5, |task| {
            sse_states.push(task_state_and_updated_at(task).0);
        })
        .await
        .unwrap();
        assert_eq!(terminal["status"]["state"], "completed");
        assert!(a2a::extract_result_text(&terminal).contains("watch complete"));
        assert!(sse_states.contains(&"completed".to_string()));

        // Now verify poll mode deduplicates identical (state, updated_at) until terminal
        let seeded2 = a2a::Task::new("task-poll-1".to_string(), a2a::TaskState::Working, None);
        state
            .tasks
            .write()
            .await
            .insert(seeded2.id.clone(), seeded2);
        let state_bg2 = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(90)).await;
            let mut guard = state_bg2.tasks.write().await;
            let t = guard.get_mut("task-poll-1").unwrap();
            t.transition(
                a2a::TaskState::Completed,
                Some(a2a::A2aMessage::agent_text("poll complete")),
            );
        });

        let mut poll_states = Vec::new();
        let polled = watch_task_poll(&client, &entry, "task-poll-1", 20, 5, |task| {
            poll_states.push(task_state_and_updated_at(task).0);
        })
        .await
        .unwrap();
        assert_eq!(polled["status"]["state"], "completed");
        assert_eq!(poll_states, vec!["working", "completed"]);
    }

    #[tokio::test]
    async fn mcp_wait_task_polls_until_terminal_and_renders_artifact_and_times_out() {
        let state = make_test_state(Some("mcp-wait-secret"), IpAllowlist::default());
        let seeded = a2a::Task::new("task-mcp-wait".to_string(), a2a::TaskState::Working, None);
        state.tasks.write().await.insert(seeded.id.clone(), seeded);
        let stuck = a2a::Task::new("task-mcp-stuck".to_string(), a2a::TaskState::Working, None);
        state.tasks.write().await.insert(stuck.id.clone(), stuck);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(state.clone());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let tmp_cfg = std::env::temp_dir().join(format!(
            "a2a-wait-task-test-{}.json",
            uuid::Uuid::new_v4()
        ));
        let registry_doc = json!({
            "agents": [
                {
                    "id": "worker-1",
                    "role": "mock",
                    "url": format!("http://{addr}"),
                    "token": "mcp-wait-secret"
                }
            ]
        });
        std::fs::write(
            &tmp_cfg,
            serde_json::to_string_pretty(&registry_doc).unwrap(),
        )
        .unwrap();

        let state_bg = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mut guard = state_bg.tasks.write().await;
            let t = guard.get_mut("task-mcp-wait").unwrap();
            t.transition(
                a2a::TaskState::Completed,
                Some(a2a::A2aMessage::agent_text("implemented feature")),
            );
            t.artifacts.push(a2a::TaskArtifact {
                name: "git-diff".to_string(),
                content: "diff --git a/a.rs b/a.rs\n+fn ok() {}".to_string(),
            });
        });

        let (text, is_error) = mcp::handle_tool_call(
            None,
            false,
            &tmp_cfg,
            "wait_task",
            &json!({
                "agent_id": "worker-1",
                "task_id": "task-mcp-wait",
                "timeout_secs": 5,
                "poll_ms": 20
            }),
        )
        .await;
        assert!(!is_error, "wait_task unexpectedly failed: {text}");
        assert!(text.contains("[worker-1] (completed)"));
        assert!(text.contains("implemented feature"));
        assert!(text.contains("[artifact: git-diff]"));
        assert!(text.contains("+fn ok() {}"));

        // Timeout case for a non-terminal task: partial contract, never a fake completed/error.
        let (timeout_text, timeout_err) = mcp::handle_tool_call(
            None,
            false,
            &tmp_cfg,
            "wait_task",
            &json!({
                "agent_id": "worker-1",
                "task_id": "task-mcp-stuck",
                "timeout_secs": 1,
                "poll_ms": 30
            }),
        )
        .await;
        assert!(
            !timeout_err,
            "partial result is not an error: {timeout_text}"
        );
        let partial: serde_json::Value = serde_json::from_str(&timeout_text).unwrap();
        assert_eq!(partial["partial"], true);
        assert_eq!(partial["state"], "working");
        assert_eq!(partial["task_id"], "task-mcp-stuck");
        assert_eq!(partial["agent_id"], "worker-1");
        assert!(partial["waited_secs"].as_u64().unwrap() >= 1);
        assert!(partial.get("output").is_none());

        let _ = std::fs::remove_file(&tmp_cfg);
    }

    #[tokio::test]
    async fn watch_task_sse_reconnects_with_last_event_id_after_early_eof() {
        use axum::http::HeaderMap;
        use axum::response::sse::{Event, Sse};
        use axum::routing::get;
        use futures_util::stream;
        use std::convert::Infallible;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let seen_attempts = Arc::new(AtomicUsize::new(0));
        let seen_last_id = Arc::new(tokio::sync::Mutex::new(None::<String>));
        let attempts_cl = seen_attempts.clone();
        let last_id_cl = seen_last_id.clone();

        let app = axum::Router::new().route(
            "/tasks/{task_id}/events",
            get(move |headers: HeaderMap| {
                let attempts = attempts_cl.clone();
                let last_id_store = last_id_cl.clone();
                async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if let Some(id) = headers
                        .get("last-event-id")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string)
                    {
                        *last_id_store.lock().await = Some(id);
                    }
                    let event = if n == 0 {
                        // Emit non-terminal event then close stream early to trigger reconnect
                        Event::default().id("100").event("task").data(
                            json!({
                                "id": "task-reconn",
                                "kind": "task",
                                "status": { "state": "working" },
                                "created_at": 100,
                                "updated_at": 100
                            })
                            .to_string(),
                        )
                    } else {
                        Event::default().id("200").event("task").data(
                            json!({
                                "id": "task-reconn",
                                "kind": "task",
                                "status": {
                                    "state": "completed",
                                    "message": {
                                        "role": "agent",
                                        "parts": [{ "kind": "text", "text": "reconnected ok" }]
                                    }
                                },
                                "created_at": 100,
                                "updated_at": 200
                            })
                            .to_string(),
                        )
                    };
                    Sse::new(stream::once(async move { Ok::<_, Infallible>(event) }))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let entry = AgentEntry {
            id: "reconn-node".to_string(),
            role: "mock".to_string(),
            url: format!("http://{addr}"),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let client = Client::new();
        let mut states = Vec::new();
        let terminal = watch_task_sse(&client, &entry, "task-reconn", 20, 5, |task| {
            states.push(task_state_and_updated_at(task).0);
        })
        .await
        .unwrap();

        assert_eq!(seen_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(seen_last_id.lock().await.as_deref(), Some("100"));
        assert_eq!(states, vec!["working", "completed"]);
        assert!(a2a::extract_result_text(&terminal).contains("reconnected ok"));
    }

    async fn spawn_test_server(
        state: ServerState,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = server::build_router(state);
        let handle = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn live_worker_progress_updates_task_message_and_publishes_events() {
        let state = make_test_state(None, IpAllowlist::default());
        let task_id = "progress-task";
        state.tasks.write().await.insert(
            task_id.to_string(),
            a2a::Task::new(task_id.to_string(), a2a::TaskState::Working, None),
        );
        let mut events = state.events.subscribe();

        let (tx, rx) = tokio::sync::mpsc::channel::<String>(8);
        let progress = tokio::spawn(server::stream_progress(
            state.clone(),
            task_id.to_string(),
            rx,
        ));
        tx.send("[w] compiling".to_string()).await.unwrap();
        tx.send("[w] running tests".to_string()).await.unwrap();
        drop(tx);
        let _ = progress.await;

        let task = state.tasks.read().await.get(task_id).cloned().unwrap();
        assert_eq!(task.status.state, a2a::TaskState::Working);
        assert_eq!(
            task.status.message.as_ref().unwrap().parts[0].text,
            "[w] running tests"
        );

        // Both deltas were published over the event bus (SSE / Iroh subscribe see them).
        let mut published = 0;
        while let Ok(event) = events.try_recv() {
            assert_eq!(event.task_id, task_id);
            published += 1;
        }
        assert_eq!(published, 2);
    }

    #[tokio::test]
    async fn mcp_wait_task_streams_progress_and_returns_terminal_task() {
        let state = make_test_state(None, IpAllowlist::default());
        let (addr, _handle) = spawn_test_server(state).await;
        let client = Client::new();
        let base = format!("http://{addr}");

        let submitted = rpc_call(
            &client,
            &base,
            None,
            "message/send",
            json!({
                "message": { "role": "user", "parts": [{ "kind": "text", "text": "stream me" }] },
                "configuration": { "blocking": false }
            }),
        )
        .await
        .unwrap();
        let task_id = submitted["id"].as_str().unwrap().to_string();

        let (sink, server_side) = tokio::io::duplex(1 << 16);
        let (_sink_r, _sink_w) = tokio::io::split(sink);
        let (_server_r, server_w) = tokio::io::split(server_side);
        let writer: mcp::SharedWriter = Arc::new(tokio::sync::Mutex::new(Box::new(server_w)));
        let emitter = mcp::ProgressEmitter::new(writer, json!("token-1"));

        let entry = AgentEntry {
            id: "local".to_string(),
            role: "mock".to_string(),
            url: base.clone(),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let task = mcp::wait_for_task_streaming(
            &client,
            &entry,
            &task_id,
            Duration::from_secs(15),
            Duration::from_millis(100),
            Some(&emitter),
        )
        .await
        .unwrap();

        assert_eq!(task["status"]["state"], "completed");
        assert!(
            emitter.emitted() >= 1,
            "expected at least one progress notification"
        );
    }

    #[tokio::test]
    async fn mcp_wait_tasks_modes_all_and_any() {
        let state = make_test_state(None, IpAllowlist::default());
        let (addr, _handle) = spawn_test_server(state).await;
        let client = Client::new();
        let base = format!("http://{addr}");

        let mut ids = Vec::new();
        for prompt in ["one", "two"] {
            let res = rpc_call(
                &client,
                &base,
                None,
                "message/send",
                json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": prompt }] }
                }),
            )
            .await
            .unwrap();
            ids.push(res["id"].as_str().unwrap().to_string());
        }

        let registry = AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![
                AgentEntry {
                    id: "a1".to_string(),
                    role: "mock".to_string(),
                    url: base.clone(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "a2".to_string(),
                    role: "mock".to_string(),
                    url: base.clone(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
            ],
        };
        let tasks = vec![
            ("a1".to_string(), ids[0].clone()),
            ("a2".to_string(), ids[1].clone()),
        ];

        let (all_text, all_err) = mcp::wait_tasks_multi(
            &client,
            &registry,
            &tasks,
            "all",
            Duration::from_secs(15),
            None,
        )
        .await;
        assert!(!all_err, "mode=all must succeed: {all_text}");
        let all: serde_json::Value = serde_json::from_str(&all_text).unwrap();
        assert_eq!(all["mode"], "all");
        let results = all["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|item| item["state"] == "completed"));

        let (any_text, any_err) = mcp::wait_tasks_multi(
            &client,
            &registry,
            &tasks,
            "any",
            Duration::from_secs(15),
            None,
        )
        .await;
        assert!(!any_err, "mode=any must succeed: {any_text}");
        let any: serde_json::Value = serde_json::from_str(&any_text).unwrap();
        assert_eq!(any["mode"], "any");
        assert!(any["completed"]["state"] == "completed");
        assert_eq!(any["remaining"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn watch_task_iroh_falls_back_to_polling_on_legacy_peer() {
        let task = a2a::Task::new("legacy-task".to_string(), a2a::TaskState::Completed, None);
        let (endpoint, url) =
            crate::iroh_transport::test_support::spawn_legacy_subscribe_server(task).await;

        let entry = AgentEntry {
            id: "legacy".to_string(),
            role: "mock".to_string(),
            url,
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let client = Client::new();
        let mut updates = 0;
        let final_task = watch_task_iroh(&client, &entry, "legacy-task", 20, 20, |_| {
            updates += 1;
        })
        .await
        .unwrap();

        assert_eq!(final_task["status"]["state"], "completed");
        assert!(
            updates >= 1,
            "fallback polling must surface the task snapshot"
        );
        endpoint.close().await;
    }

    #[test]
    fn cli_parses_opencode_model_override() {
        let cli = Cli::try_parse_from([
            "a2a",
            "serve",
            "--mode",
            "opencode",
            "--opencode-model",
            "anthropic/claude-sonnet-4",
        ])
        .expect("serve with --opencode-model must parse");
        match cli.command {
            Commands::Serve(s) => {
                assert_eq!(
                    s.opencode_model.as_deref(),
                    Some("anthropic/claude-sonnet-4")
                );
            }
            _ => panic!("expected serve command"),
        }
    }

    #[test]
    fn max_tasks_defaults_to_two_hundred_and_allows_zero() {
        let cli = Cli::try_parse_from(["a2a", "serve"]).unwrap();
        match cli.command {
            Commands::Serve(s) => {
                assert_eq!(s.max_tasks, 200);
                assert_eq!(s.max_queued_tasks, 128);
            }
            _ => panic!("expected serve command"),
        }
        let cli = Cli::try_parse_from(["a2a", "serve", "--max-tasks", "0"]).unwrap();
        match cli.command {
            Commands::Serve(s) => assert_eq!(s.max_tasks, 0),
            _ => panic!("expected serve command"),
        }
        let cli = Cli::try_parse_from(["a2a", "serve", "--max-queued-tasks", "0"]).unwrap();
        match cli.command {
            Commands::Serve(s) => assert_eq!(s.max_queued_tasks, 0),
            _ => panic!("expected serve command"),
        }
    }

    #[tokio::test]
    async fn mcp_wait_tasks_partial_contract_on_timeout() {
        let state = make_test_state(None, IpAllowlist::default());
        for id in ["stuck-a", "stuck-b"] {
            state.tasks.write().await.insert(
                id.to_string(),
                a2a::Task::new(id.to_string(), a2a::TaskState::Working, None),
            );
        }
        let (addr, _handle) = spawn_test_server(state).await;
        let base = format!("http://{addr}");
        let client = Client::new();
        let registry = AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: ["a1", "a2"]
                .iter()
                .map(|id| AgentEntry {
                    id: id.to_string(),
                    role: "mock".to_string(),
                    url: base.clone(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                })
                .collect(),
        };
        let tasks = vec![
            ("a1".to_string(), "stuck-a".to_string()),
            ("a2".to_string(), "stuck-b".to_string()),
        ];

        let (all_text, all_err) = mcp::wait_tasks_multi(
            &client,
            &registry,
            &tasks,
            "all",
            Duration::from_millis(250),
            None,
        )
        .await;
        assert!(!all_err, "partial results are not failures: {all_text}");
        let all: serde_json::Value = serde_json::from_str(&all_text).unwrap();
        assert_eq!(all["partial"], true);
        for item in all["results"].as_array().unwrap() {
            assert_eq!(item["partial"], true);
            assert_eq!(item["state"], "working");
            assert!(item.get("error").is_none());
            assert!(item.get("output").is_none());
            assert!(item["waited_secs"].as_u64().is_some());
        }

        let (any_text, any_err) = mcp::wait_tasks_multi(
            &client,
            &registry,
            &tasks,
            "any",
            Duration::from_millis(250),
            None,
        )
        .await;
        assert!(!any_err, "any-mode partial is not a failure: {any_text}");
        let any: serde_json::Value = serde_json::from_str(&any_text).unwrap();
        assert_eq!(any["partial"], true);
        assert_eq!(any["completed"]["partial"], true);
        assert_ne!(any["completed"]["state"], "completed");
        assert_eq!(any["remaining"][0]["partial"], true);
    }

    #[tokio::test]
    async fn queue_visibility_reports_queued_behind_then_clears_on_working() {
        let mut state = make_test_state(None, IpAllowlist::default());
        let semaphore = Arc::new(Semaphore::new(1));
        state.max_concurrency = Some(semaphore.clone());
        let held = semaphore.clone().acquire_owned().await.unwrap();

        // One task is already running so the queue hint can name it.
        state.tasks.write().await.insert(
            "running".to_string(),
            a2a::Task::new("running".to_string(), a2a::TaskState::Working, None),
        );
        let mut events = state.events.subscribe();

        let response = server::handle_rpc_request(
            state.clone(),
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(7)),
                method: "message/send".to_string(),
                params: json!({
                    "message": { "role": "user", "parts": [{ "kind": "text", "text": "queued task" }] },
                    "configuration": { "blocking": false }
                }),
            },
        )
        .await
        .result
        .unwrap();
        let task_id = response["id"].as_str().unwrap().to_string();

        let queued = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let event = events.recv().await.expect("event stream open");
                if event.task_id != task_id {
                    continue;
                }
                let value = serde_json::to_value(&event.task).unwrap();
                let message = value["status"]["message"]["parts"][0]["text"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                if message.contains("Queued behind") {
                    return value;
                }
            }
        })
        .await
        .expect("queue visibility hint published");
        assert_eq!(queued["status"]["state"], "submitted");
        assert_eq!(
            queued["status"]["message"]["parts"][0]["text"],
            "Queued behind 1 active task(s)"
        );
        assert!(
            serde_json::to_value(&queued).is_ok(),
            "queued snapshot serializes"
        );

        drop(held);
        let working = wait_task_event(&mut events, &task_id, "working").await;
        assert!(
            working["status"].get("message").is_none(),
            "working task must not keep the queued hint"
        );
        wait_task_event(&mut events, &task_id, "completed").await;
    }

    #[test]
    fn task_watch_printer_prints_each_event_once_and_resets_on_shrink() {
        let mut printer = TaskWatchPrinter::new("opencode-1", "t1");
        let mut task = json!({
            "id": "t1",
            "created_at": 1_000u64,
            "updated_at": 2_000u64,
            "status": { "state": "working" },
            "events": [
                { "ts_ms": 1_500u64, "kind": "step", "summary": "[step #1] started" },
                { "ts_ms": 2_500u64, "kind": "tool", "summary": "[tool: shell] git status -> completed" }
            ]
        });

        let lines = printer.render_new_events(&task);
        assert_eq!(
            lines,
            vec![
                "[opencode-1] [+0s] [step #1] started".to_string(),
                "[opencode-1] [+1s] [tool: shell] git status -> completed".to_string(),
            ]
        );
        assert!(printer.render_new_events(&task).is_empty(), "no duplicates");

        task["events"].as_array_mut().unwrap().push(json!({
            "ts_ms": 3_000u64, "kind": "text", "summary": "final answer"
        }));
        let more = printer.render_new_events(&task);
        assert_eq!(more, vec!["[opencode-1] [+2s] final answer".to_string()]);

        // A shrunk (evicted) buffer restarts printing from the beginning.
        task["events"] = json!([{ "ts_ms": 4_000u64, "kind": "text", "summary": "after evict" }]);
        assert_eq!(
            printer.render_new_events(&task),
            vec!["[opencode-1] [+3s] after evict".to_string()]
        );
    }

    #[test]
    fn service_serve_args_emit_opencode_model_idle_and_token_file() {
        let workspace = PathBuf::from("/workspace/a2a");
        let args = service_serve_args(
            "opencode-1",
            BackendMode::Opencode,
            &workspace,
            &[],
            false,
            true,
            None,
            Some(std::path::Path::new("C:/secrets/opencode-1.token")),
            OpenCodeBackend::V2,
            Some("anthropic/claude-sonnet-4"),
            Some(120),
            true,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert!(args.contains(&"--token-file".to_string()));
        assert!(!args.contains(&"--token".to_string()));
        assert!(args.contains(&"--opencode-model".to_string()));
        assert!(args.contains(&"anthropic/claude-sonnet-4".to_string()));
        let idle_index = args
            .iter()
            .position(|arg| arg == "--idle-timeout-secs")
            .expect("--idle-timeout-secs present");
        assert_eq!(args[idle_index + 1], "120");
    }

    #[test]
    fn windows_launcher_prepends_c_bin_before_npm() {
        let ps1 = render_windows_launcher_ps1(
            std::path::Path::new("C:/a2a.exe"),
            std::path::Path::new("C:/workspace"),
            &["serve".to_string()],
        );
        let bin_dir = ps1.find("$binDir = 'C:\\bin'").expect("C:\\bin assignment");
        let npm_dir = ps1
            .find("$npmDir = Join-Path $env:APPDATA 'npm'")
            .expect("npm dir assignment");
        assert!(
            bin_dir < npm_dir,
            "C:\\bin must be defined before the npm shim directory"
        );
        assert!(ps1.contains("$env:Path = (@($binDir, $npmDir) + $pathRest) -join ';'"));
        assert!(ps1.contains("Start-Process -FilePath $exe"));
    }

    #[test]
    fn cli_parses_idle_timeout_token_file_and_service_flags() {
        let cli = Cli::try_parse_from(["a2a", "serve"]).unwrap();
        match cli.command {
            Commands::Serve(s) => {
                assert_eq!(s.idle_timeout_secs, 180, "default idle timeout");
                assert!(s.token_file.is_none());
            }
            _ => panic!("expected serve command"),
        }

        let cli = Cli::try_parse_from([
            "a2a",
            "serve",
            "--idle-timeout-secs",
            "0",
            "--token-file",
            "node.token",
        ])
        .unwrap();
        match cli.command {
            Commands::Serve(s) => {
                assert_eq!(s.idle_timeout_secs, 0);
                assert_eq!(s.token_file.unwrap(), PathBuf::from("node.token"));
            }
            _ => panic!("expected serve command"),
        }

        assert!(
            Cli::try_parse_from([
                "a2a",
                "serve",
                "--token",
                "inline",
                "--token-file",
                "node.token"
            ])
            .is_err(),
            "--token and --token-file are mutually exclusive"
        );

        let cli = Cli::try_parse_from([
            "a2a",
            "service",
            "print",
            "--opencode-model",
            "anthropic/claude-sonnet-4",
            "--idle-timeout-secs",
            "90",
            "--token-file",
            "node.token",
        ])
        .unwrap();
        match cli.command {
            Commands::Service {
                opencode_model,
                idle_timeout_secs,
                token_file,
                ..
            } => {
                assert_eq!(opencode_model.as_deref(), Some("anthropic/claude-sonnet-4"));
                assert_eq!(idle_timeout_secs, Some(90));
                assert_eq!(token_file.unwrap(), PathBuf::from("node.token"));
            }
            _ => panic!("expected service command"),
        }
    }

    fn route_card(aware: bool, projects: Vec<crate::a2a::ProjectRef>) -> AgentCard {
        AgentCard {
            name: "route-node".to_string(),
            description: "route fixture".to_string(),
            url: "http://[IP_REDACTED]:1/".to_string(),
            version: "0.4.3".to_string(),
            default_input_modes: vec!["text".to_string()],
            default_output_modes: vec!["text".to_string()],
            capabilities: AgentCapabilities {
                project_aware_dispatch: aware,
                ..AgentCapabilities::default()
            },
            skills: vec![],
            runtime: Some(crate::a2a::AgentRuntimeStatus {
                projects,
                default_project: Some("a2a".to_string()),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn route_explain_json_success_has_ok_true() {
        let card = route_card(true, vec![project_ref("a2a", "id-a", true)]);

        let RouteOutcome::Success(catalog) = resolve_route("node", &card, None) else {
            panic!("expected catalog success");
        };
        assert_eq!(catalog["ok"], true);
        assert_eq!(catalog["agent_id"], "node");
        assert_eq!(catalog["projects"][0]["name"], "a2a");

        for selector in ["a2a", "A2A", "id-a"] {
            let RouteOutcome::Success(report) = resolve_route("node", &card, Some(selector)) else {
                panic!("expected project success for {selector}");
            };
            assert_eq!(report["ok"], true, "{selector}");
            assert_eq!(report["project"], "a2a");
            assert_eq!(report["project_id"], "id-a");
            assert_eq!(report["node_version"], "0.4.3");
        }
    }

    #[test]
    fn route_explain_unknown_project_is_a_json_failure_with_available() {
        let card = route_card(
            true,
            vec![
                project_ref("a2a", "id-a", true),
                project_ref("erp", "id-b", false),
            ],
        );
        let RouteOutcome::Failure(failure) = resolve_route("opencode-1", &card, Some("nope"))
        else {
            panic!("unknown project must fail");
        };
        assert_eq!(failure.agent_id.as_deref(), Some("opencode-1"));
        assert_eq!(failure.available, vec!["a2a", "erp"]);
        let json = failure.to_json();
        assert_eq!(json["ok"], false);
        assert_eq!(json["agent_id"], "opencode-1");
        assert_eq!(json["available"][1], "erp");
        assert!(json["error"].as_str().unwrap().contains("does not serve"));
    }

    #[test]
    fn route_explain_legacy_node_is_a_json_failure() {
        let card = route_card(false, Vec::new());
        let RouteOutcome::Failure(failure) = resolve_route("old-node", &card, Some("any")) else {
            panic!("legacy node must fail a project selector");
        };
        let json = failure.to_json();
        assert_eq!(json["ok"], false);
        assert_eq!(json["agent_id"], "old-node");
        assert_eq!(json["available"], serde_json::json!([]));
        assert!(
            json["error"]
                .as_str()
                .unwrap()
                .contains("not project-aware")
        );
    }

    /// A non-aware node can still list projects (e.g. OpenCode v1 backend), but
    /// `send` refuses them, so they must not be advertised as available.
    #[test]
    fn route_explain_legacy_node_does_not_advertise_projects_it_would_refuse() {
        let card = route_card(false, vec![project_ref("a2a", "id-a", true)]);
        let RouteOutcome::Failure(failure) = resolve_route("old-node", &card, Some("a2a"))
        else {
            panic!("non-aware node must fail even when it lists the project");
        };
        let json = failure.to_json();
        assert_eq!(json["available"], serde_json::json!([]));
        assert!(
            json["error"]
                .as_str()
                .unwrap()
                .contains("not project-aware")
        );
    }

    #[test]
    fn route_failure_output_is_json_on_stdout_and_text_elsewhere() {
        let failure = RouteFailure::new("boom")
            .with_agent("n1")
            .with_available(vec!["p".to_string()]);

        let (json_text, code) = route_failure_output(true, &failure).unwrap();
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["agent_id"], "n1");
        assert_eq!(value["error"], "boom");
        assert_eq!(value["available"][0], "p");
        assert_eq!(
            value.as_object().unwrap().len(),
            4,
            "failure object is exactly ok/agent_id/error/available"
        );
        assert!(!json_text.contains("Error:"), "no prose in --json output");

        let (text, code) = route_failure_output(false, &failure).unwrap();
        assert_eq!(code, 1);
        assert_eq!(text, "Error: boom");

        let bare = RouteFailure::new("no agent");
        assert_eq!(bare.to_json()["agent_id"], serde_json::Value::Null);
        assert_eq!(bare.to_json()["available"], serde_json::json!([]));
    }

    fn project_ref(name: &str, id: &str, default: bool) -> crate::a2a::ProjectRef {
        crate::a2a::ProjectRef {
            name: name.to_string(),
            id: id.to_string(),
            capabilities: vec!["go".to_string()],
            default,
        }
    }

    fn online_report(
        node: &str,
        version: &str,
        projects: Vec<crate::a2a::ProjectRef>,
    ) -> ProjectNodeReport {
        ProjectNodeReport {
            node: node.to_string(),
            online: true,
            pending: false,
            version: version.to_string(),
            project_aware: true,
            projects,
            error: None,
        }
    }

    fn sample_reports() -> Vec<ProjectNodeReport> {
        vec![
            online_report(
                "opencode-1",
                "0.4.3",
                vec![
                    project_ref("a2a", "f417ff4c-19a9-5f26-8955-7e3da3663c43", true),
                    project_ref("meta-engine", "40afe8bb-bf6f-5052-b1f6-d87cfb735960", false),
                    project_ref("erp", "erp-id", false),
                ],
            ),
            ProjectNodeReport::offline("agy-2", "connection refused\nstack trace".to_string()),
        ]
    }

    #[test]
    fn projects_table_lists_every_project_and_a_short_offline_note() {
        let table = format_projects(&sample_reports());
        assert!(table.contains("NODE"));
        assert!(table.contains("PROJECT"));
        assert!(table.contains("ID"));
        assert!(table.contains("DEFAULT"));
        assert!(table.contains("VERSION"));
        assert!(table.contains("ONLINE"));
        for name in ["a2a", "meta-engine", "erp"] {
            assert!(table.contains(name), "missing project {name}: {table}");
        }
        let default_line = table
            .lines()
            .find(|line| line.starts_with("opencode-1") && line.contains("a2a"))
            .expect("a2a row");
        assert!(default_line.contains("yes"), "default flag: {default_line}");
        assert!(table.contains("40afe8bb-bf6f-5052-b1f6-d87cfb735960"));
        // Offline node: short single-line note, first line only, no stack trace.
        assert!(table.contains("agy-2: offline (connection refused)"));
        assert!(!table.contains("stack trace"));
        // header + separator + 3 project rows + 1 offline row + 1 offline note
        assert_eq!(table.lines().count(), 7, "{table}");
    }

    #[test]
    fn projects_table_keeps_a_legacy_node_visible() {
        let reports = vec![online_report("old-node", "0.3.0", Vec::new())];
        let table = format_projects(&reports);
        assert!(table.contains("old-node"));
        assert!(table.contains("online"));
        assert_eq!(table.lines().count(), 3, "header + separator + 1 row");
    }

    #[test]
    fn projects_json_marks_online_nodes_and_offline_errors() {
        let value = serde_json::Value::Array(project_json(&sample_reports()));
        let nodes = value.as_array().unwrap();
        assert_eq!(nodes.len(), 2);

        assert_eq!(nodes[0]["node"], "opencode-1");
        assert_eq!(nodes[0]["online"], true);
        assert_eq!(nodes[0]["version"], "0.4.3");
        assert_eq!(nodes[0]["project_aware_dispatch"], true);
        assert_eq!(nodes[0]["projects"].as_array().unwrap().len(), 3);
        assert_eq!(nodes[0]["projects"][0]["name"], "a2a");
        assert_eq!(nodes[0]["projects"][0]["default"], true);
        assert!(nodes[0].get("error").is_none());

        assert_eq!(nodes[1]["node"], "agy-2");
        assert_eq!(nodes[1]["online"], false);
        assert!(
            nodes[1]["error"]
                .as_str()
                .unwrap()
                .contains("connection refused")
        );

        // Catalog output must never carry credentials.
        let text = serde_json::to_string(&value).unwrap();
        assert!(!text.contains("token"));
    }

    #[test]
    fn projects_exit_code_fails_only_when_every_node_is_offline() {
        let online = online_report("a", "0.4.3", Vec::new());
        let offline = ProjectNodeReport::offline("b", "unreachable".to_string());
        assert_eq!(projects_exit_code(&[online.clone(), offline.clone()]), 0);
        assert_eq!(projects_exit_code(std::slice::from_ref(&online)), 0);
        assert_eq!(projects_exit_code(&[offline.clone(), offline]), 1);
        assert_eq!(
            projects_exit_code(&[]),
            0,
            "nothing to probe is not a failure"
        );
    }

    #[test]
    fn render_table_pads_short_rows_and_truncates_wide_ones() {
        let table = render_table(
            &["A", "B"],
            &[
                vec!["x".to_string()],
                vec!["y".to_string(), "z".to_string(), "extra".to_string()],
            ],
        );
        assert!(table.starts_with("A  B"));
        assert!(table.contains("x"));
        assert!(table.contains("y  z"));
        assert!(!table.contains("extra"), "over-long row must be truncated");
        assert_eq!(table.lines().count(), 4, "header + separator + 2 rows");
    }

    #[test]
    fn shorten_error_keeps_one_short_line() {
        assert_eq!(shorten_error("boom\nsecond"), "boom");
        let long = "x".repeat(500);
        let short = shorten_error(&long);
        assert_eq!(short.chars().count(), 163);
        assert!(short.ends_with("..."));
    }

    #[test]
    fn route_refuses_ambiguous_duplicate_project_names() {
        let card = route_card(
            true,
            vec![
                project_ref("erp", "id-a", true),
                project_ref("erp", "id-b", false),
            ],
        );
        let RouteOutcome::Failure(failure) = resolve_route("node", &card, Some("ERP")) else {
            panic!("a duplicated name must be ambiguous, not first-match");
        };
        assert!(failure.error.contains("ambiguous"), "{}", failure.error);
        assert_eq!(failure.available, vec!["erp", "erp"]);

        // The id stays an unambiguous selector, and so does a unique name.
        let RouteOutcome::Success(by_id) = resolve_route("node", &card, Some("id-b")) else {
            panic!("id must resolve");
        };
        assert_eq!(by_id["project_id"], "id-b");
        assert_eq!(by_id["default"], false);
    }

    #[test]
    fn dry_run_default_report_matches_route_explain_shape() {
        let card = route_card(
            true,
            vec![
                project_ref("a2a", "id-a", true),
                project_ref("erp", "id-b", false),
            ],
        );
        let report = default_project_row("node", &card);
        let mut keys: Vec<&str> = report
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "agent_id",
                "capabilities",
                "default",
                "node_version",
                "ok",
                "online",
                "project",
                "project_aware_dispatch",
                "project_id",
                "version_skew"
            ],
            "dry-run must expose the same keys as route explain --json"
        );
        assert_eq!(report["ok"], true);
        assert_eq!(report["agent_id"], "node");
        assert_eq!(report["project"], "a2a");
        assert_eq!(report["project_id"], "id-a");
        assert_eq!(report["default"], true);
        assert_eq!(report["node_version"], "0.4.3");

        // The selected-project report (explicit selector) has the same shape.
        let RouteOutcome::Success(project_report) = resolve_route("node", &card, Some("erp"))
        else {
            panic!("erp must resolve");
        };
        let mut project_keys: Vec<&str> = project_report
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        project_keys.sort_unstable();
        assert_eq!(project_keys, keys);
        assert_eq!(project_report["project"], "erp");
    }

    /// `send all` must tell "this node does not serve the project" (skipped)
    /// apart from "this node is unreachable" (failed).
    #[tokio::test]
    async fn send_classified_skips_unserved_nodes_and_fails_offline_ones() {
        let client = Client::new();
        let multi = serve_static_card(card_json(
            "0.5.0",
            true,
            json!([
                { "name": "a2a", "id": "id-a", "default": true },
                { "name": "erp", "id": "id-b", "default": false }
            ]),
        ))
        .await;
        let entry = project_entry("node", &multi);
        let overrides = mcp::SendOverrides {
            session_id: None,
            project: Some("nope".to_string()),
            workspace: None,
            worktree: None,
            mode: None,
            timeout_secs: None,
        };
        let outcome = mcp::send_classified(&client, &entry, "hi", false, false, &overrides).await;
        match outcome {
            mcp::SendOutcome::Skipped(reason) => {
                assert!(reason.contains("does not serve project `nope`"), "{reason}")
            }
            other => panic!("unknown project must be skipped, got {other:?}"),
        }

        let dead = project_entry("dead", "http://[IP_REDACTED]:1");
        let outcome = mcp::send_classified(&client, &dead, "hi", false, false, &overrides).await;
        assert!(
            matches!(outcome, mcp::SendOutcome::Failed(_)),
            "an offline node is a failure, not a skip: {outcome:?}"
        );

        // Preflight outcome types stay distinguishable for `--dry-run`.
        let preflight = mcp::preflight_selection_card(&client, &entry, None, None, "hi")
            .await
            .expect("card fetch works");
        assert!(
            matches!(preflight, mcp::Preflight::Skipped(_)),
            "multi-project node without selector must be skipped"
        );
    }

    /// The node may pass the client preflight and still refuse the send (e.g. the
    /// catalog moved between the card GET and `message/send`). A routing refusal
    /// must be `Skipped` there too, not `Failed`.
    #[tokio::test]
    async fn send_classified_skips_a_server_side_routing_refusal() {
        let client = Client::new();
        let url = serve_card_and_rpc_error(
            card_json(
                "0.5.0",
                true,
                json!([{ "name": "erp", "id": "id-erp", "default": true }]),
            ),
            json!({
                "jsonrpc": "2.0",
                "id": "1",
                "error": {
                    "code": -32602,
                    "message": "project `erp` is not served by this node",
                    "data": { "code": "PROJECT_UNKNOWN", "available": ["solo"] }
                }
            }),
        )
        .await;
        let entry = project_entry("node", &url);
        let overrides = mcp::SendOverrides {
            session_id: None,
            project: Some("erp".to_string()),
            workspace: None,
            worktree: None,
            mode: None,
            timeout_secs: None,
        };

        let outcome = mcp::send_classified(&client, &entry, "hi", false, false, &overrides).await;
        match outcome {
            mcp::SendOutcome::Skipped(reason) => {
                assert!(
                    reason.starts_with("A2A RPC error -32602: project `erp` is not served"),
                    "{reason}"
                );
                assert!(
                    reason.contains("(available: solo)"),
                    "available must be carried over: {reason}"
                );
            }
            other => panic!("a server routing refusal must be skipped, got {other:?}"),
        }
    }

    /// `send all` with some nodes accepting and some skipping is still a success.
    #[test]
    fn broadcast_exit_code_only_fails_when_nothing_accepted() {
        let mixed = mcp::broadcast_report(
            &[
                (
                    "a".to_string(),
                    mcp::SendOutcome::Accepted("[a] ok".to_string()),
                ),
                (
                    "b".to_string(),
                    mcp::SendOutcome::Skipped("no erp".to_string()),
                ),
                (
                    "c".to_string(),
                    mcp::SendOutcome::Failed("offline".to_string()),
                ),
            ],
            &[],
        );
        assert_eq!(mcp::broadcast_exit_code(&mixed), 0);
        let none = mcp::broadcast_report(
            &[(
                "b".to_string(),
                mcp::SendOutcome::Skipped("no erp".to_string()),
            )],
            &[],
        );
        assert_eq!(mcp::broadcast_exit_code(&none), 1);
    }

    /// `send all --json` and the text summary share one report, so the counts
    /// printed to a human and the counts parsed by a script cannot disagree.
    #[test]
    fn broadcast_text_and_json_agree_on_counts() {
        let outcomes = vec![
            (
                "a".to_string(),
                mcp::SendOutcome::Accepted("[a] ok".to_string()),
            ),
            (
                "b".to_string(),
                mcp::SendOutcome::Skipped("skipped because".to_string()),
            ),
        ];
        let report = mcp::broadcast_report(&outcomes, &[]);
        let text = mcp::render_broadcast_text(&report);
        let json = serde_json::to_string(&report).unwrap();
        assert!(text.starts_with("accepted=1 skipped=1 failed=0"), "{text}");
        assert!(json.contains("\"accepted\":[{\"agent\":\"a\""));
        assert!(text.contains("[a] ok"));
        assert!(text.contains("[b] skipped: skipped because"));
    }

    #[test]
    fn dry_run_table_lists_ok_and_error_rows() {
        let ok = dry_run_row(
            "opencode-1",
            Ok(serde_json::json!({
                "project": "a2a",
                "project_id": "id-a",
                "default": true,
                "node_version": "0.5.0",
            })),
        );
        assert_eq!(ok.default, "yes");
        assert_eq!(ok.status, "ok");
        let failed = dry_run_row("agy-2", Err(anyhow!("boom\nstack trace")));
        assert!(failed.status.starts_with("error: boom"));
        assert!(!failed.status.contains("stack trace"));
        let long = dry_run_row("agy-3", Err(anyhow!("{}", "x".repeat(400))));
        assert!(
            long.status.chars().count() <= 7 + 60 + 3,
            "table cell must stay narrow: {}",
            long.status
        );

        // A card with no project must not invent a default or a yes/no.
        let unknown = dry_run_row(
            "legacy",
            Ok(serde_json::json!({
                "project": null,
                "project_id": null,
                "default": null,
                "node_version": "0.3.0",
            })),
        );
        assert_eq!(unknown.project, "-");
        assert_eq!(unknown.id, "-");
        assert_eq!(unknown.default, "-");

        let table = format_dry_run_table(&[ok, failed]);
        assert!(table.contains("AGENT"));
        assert!(table.contains("PROJECT"));
        assert!(table.contains("STATUS"));
        assert!(table.contains("opencode-1"));
        assert!(table.contains("a2a"));
        assert!(table.contains("agy-2"));
        assert!(table.contains("error: boom"));
        assert_eq!(table.lines().count(), 4, "header + separator + 2 rows");
    }

    /// A panicked worker must keep its row and fail the run, not vanish.
    #[test]
    fn dry_run_exit_code_fails_on_error_and_missing_rows() {
        let ok = dry_run_row("a", Ok(serde_json::json!({ "default": true })));
        assert_eq!(dry_run_exit_code(std::slice::from_ref(&ok)), 0);
        let failed = missing_dry_run_row("b");
        assert_eq!(failed.agent, "b");
        assert!(failed.status.starts_with("error:"));
        assert_eq!(dry_run_exit_code(&[ok, failed]), 1);
        assert_eq!(dry_run_exit_code(&[]), 0);
    }

    #[test]
    fn dry_run_default_row_has_nulls_for_a_projectless_card() {
        let card = route_card(false, Vec::new());
        let report = default_project_row("legacy", &card);
        assert_eq!(report["ok"], true);
        assert_eq!(report["online"], true);
        assert!(report["project"].is_null(), "{report}");
        assert!(report["project_id"].is_null(), "{report}");
        assert!(report["default"].is_null(), "{report}");
        assert_eq!(report["capabilities"], serde_json::json!([]));
        assert_eq!(report["project_aware_dispatch"], false);
    }

    /// `--dry-run --workspace` must probe the node: an offline node is not a
    /// successful preview.
    #[tokio::test]
    async fn dry_run_workspace_probes_the_node() {
        let client = Client::new();
        let live = serve_static_card(card_json("0.5.0", true, json!([]))).await;
        let entry = project_entry("node", &live);
        let report = dry_run_one(&client, &entry, "hi", None, Some("/tmp/ws"))
            .await
            .expect("live node must resolve");
        assert_eq!(report["online"], true);
        assert_eq!(report["agent_id"], "node");
        assert_eq!(report["node_version"], "0.5.0");
        assert!(
            report["note"].as_str().unwrap().contains("not consulted"),
            "{report}"
        );

        let dead = project_entry("dead", "http://[IP_REDACTED]:1");
        let err = dry_run_one(&client, &dead, "hi", None, Some("/tmp/ws"))
            .await
            .expect_err("offline node must not preview as ok");
        assert!(
            format!("{err:#}").contains("cannot fetch Agent Card"),
            "{err:#}"
        );
    }

    #[test]
    fn status_table_renders_online_and_offline_rows_without_tokens() {
        let rows = vec![
            StatusRow {
                node: "opencode-1".to_string(),
                status: "online".to_string(),
                os: "windows".to_string(),
                provider: "opencode".to_string(),
                mode: "yolo".to_string(),
                transport: "http".to_string(),
                version: "0.3.0".to_string(),
                busy_queue: "1/2".to_string(),
                latency: "12ms".to_string(),
                projects: "a2a*,erp".to_string(),
                workspaces: "D:/repo".to_string(),
            },
            StatusRow {
                node: "agy-2".to_string(),
                status: "offline".to_string(),
                os: "-".to_string(),
                provider: "-".to_string(),
                mode: "-".to_string(),
                transport: "-".to_string(),
                version: "-".to_string(),
                busy_queue: "-".to_string(),
                latency: "3001ms".to_string(),
                projects: "-".to_string(),
                workspaces: "-".to_string(),
            },
        ];
        let table = render_status_table(&rows);
        assert!(table.contains("NODE"));
        assert!(table.contains("BUSY/QUEUE"));
        assert!(table.contains("WORKSPACES"));
        assert!(table.contains("opencode-1"));
        assert!(table.contains("online"));
        assert!(table.contains("agy-2"));
        assert!(table.contains("offline"));
        // The table is built from StatusRow only; bearer tokens are never part of it.
        assert!(!table.contains("secret"));
        assert_eq!(table.lines().count(), 4, "header + separator + 2 rows");
    }

    #[test]
    fn init_is_idempotent_and_keeps_existing_files_without_force() {
        let dir = std::env::temp_dir().join(format!("a2a_init_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let service_path = dir.join("a2a-node.ps1");
        let token_path = dir.join(".a2a-node.token");
        let mcp_path = dir.join("opencode.json");
        let options = |force: bool| InitOptions {
            name: "node".to_string(),
            mode: BackendMode::Mock,
            workspace: dir.clone(),
            allow_workspaces: Vec::new(),
            config: dir.join("agents.local.json"),
            target: McpTarget::Opencode,
            token_file: token_path.clone(),
            mcp_output: mcp_path.clone(),
            service_path: service_path.clone(),
            force,
            apply: false,
            iroh: false,
            iroh_only: false,
            serve_opts: ServiceServeOptions::default(),
        };

        let first = run_init(options(false)).unwrap();
        assert_eq!(first["token_created"], true);
        assert_eq!(first["mcp_config"]["written"], true);
        assert_eq!(first["service"]["written"], true);
        assert!(token_path.exists() && mcp_path.exists() && service_path.exists());
        let token_after_first = std::fs::read(&token_path).unwrap();
        let mcp_after_first = std::fs::read(&mcp_path).unwrap();

        // A user edit to the generated launcher must survive a plain re-run.
        std::fs::write(&service_path, "USER EDIT\n").unwrap();
        let second = run_init(options(false)).unwrap();
        assert_eq!(second["token_created"], false);
        assert_eq!(second["mcp_config"]["written"], false);
        assert_eq!(second["service"]["written"], false);
        assert_eq!(std::fs::read(&token_path).unwrap(), token_after_first);
        assert_eq!(std::fs::read(&mcp_path).unwrap(), mcp_after_first);
        assert_eq!(
            std::fs::read_to_string(&service_path).unwrap(),
            "USER EDIT\n"
        );

        // --force regenerates the token and rewrites the launcher.
        let third = run_init(options(true)).unwrap();
        assert_eq!(third["token_created"], true);
        assert_eq!(third["service"]["written"], true);
        assert_ne!(std::fs::read(&token_path).unwrap(), token_after_first);
        assert_ne!(
            std::fs::read_to_string(&service_path).unwrap(),
            "USER EDIT\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn send_target_parses_project_at_agent_sugar() {
        let (agent, project) = coerce_send_target("beta@opencode-1", None).unwrap();
        assert_eq!(agent, "opencode-1");
        assert_eq!(project.as_deref(), Some("beta"));

        let (agent, project) = coerce_send_target("opencode-1", Some("beta".to_string())).unwrap();
        assert_eq!(agent, "opencode-1");
        assert_eq!(project.as_deref(), Some("beta"));

        let (agent, project) = coerce_send_target("opencode-1", None).unwrap();
        assert_eq!(agent, "opencode-1");
        assert_eq!(project, None);

        assert!(coerce_send_target("beta@opencode-1", Some("gamma".to_string())).is_err());
        assert!(coerce_send_target("@opencode-1", None).is_err());
        assert!(coerce_send_target("a@b@c", None).is_err());
        assert!(coerce_send_target("a/b@opencode-1", None).is_err());
    }

    #[test]
    fn detach_args_strip_only_detach_flags() {
        use std::ffi::OsString;
        let input: Vec<OsString> = [
            "upgrade",
            "--from-binary",
            "new.exe",
            "--detach",
            "--detach-log",
            "x.log",
            "--restart-service",
            "agy-2",
        ]
        .map(OsString::from)
        .to_vec();
        let expected: Vec<OsString> = [
            "upgrade",
            "--from-binary",
            "new.exe",
            "--restart-service",
            "agy-2",
        ]
        .map(OsString::from)
        .to_vec();
        assert_eq!(filter_detach_args(input), expected);

        let input: Vec<OsString> = ["upgrade", "--detach", "--detach-log=y.log", "--dry-run"]
            .map(OsString::from)
            .to_vec();
        let expected: Vec<OsString> = ["upgrade", "--dry-run"].map(OsString::from).to_vec();
        assert_eq!(filter_detach_args(input), expected);
    }

    #[test]
    fn version_parser_extracts_semver_triple() {
        assert_eq!(parse_version("a2a 0.4.0\n"), Some((0, 4, 0)));
        assert_eq!(parse_version("a2a 0.4.1-rc.2"), Some((0, 4, 1)));
        assert_eq!(parse_version("a2a 1.0.0+build.7"), Some((1, 0, 0)));
        assert_eq!(parse_version("not a version"), None);
    }

    #[test]
    fn route_target_requires_exactly_one_project_source() {
        let (agent, project) = parse_route_target("beta@opencode-1", None).unwrap();
        assert_eq!(
            (agent.as_str(), project.as_deref()),
            ("opencode-1", Some("beta"))
        );

        let (agent, project) = parse_route_target("opencode-1", Some("beta")).unwrap();
        assert_eq!(
            (agent.as_str(), project.as_deref()),
            ("opencode-1", Some("beta"))
        );

        // No selector is valid: the caller only wants the node's catalog.
        let (agent, project) = parse_route_target("opencode-1", None).unwrap();
        assert_eq!(agent, "opencode-1");
        assert_eq!(project, None);

        assert!(parse_route_target("beta@opencode-1", Some("gamma")).is_err());
        assert!(parse_route_target("beta@opencode-1@x", None).is_err());
    }

    /// Serve a fixed Agent Card so a test can describe a node of any version
    /// (including a legacy node that predates the project catalog).
    async fn serve_static_card(card: serde_json::Value) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/.well-known/agent.json",
            axum::routing::get(move || {
                let card = card.clone();
                async move { axum::Json(card) }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}/")
    }

    /// Serve a fixed Agent Card plus one fixed JSON-RPC error on `/`, so a test
    /// can reproduce a node that answers the card and then refuses the send.
    async fn serve_card_and_rpc_error(card: serde_json::Value, error: serde_json::Value) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .route(
                "/.well-known/agent.json",
                axum::routing::get(move || {
                    let card = card.clone();
                    async move { axum::Json(card) }
                }),
            )
            .route(
                "/",
                axum::routing::post(move || {
                    let error = error.clone();
                    async move { axum::Json(error) }
                }),
            );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}/")
    }

    fn project_entry(id: &str, url: &str) -> AgentEntry {
        AgentEntry {
            id: id.to_string(),
            role: "mock".to_string(),
            url: url.to_string(),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        }
    }

    fn card_json(version: &str, aware: bool, projects: serde_json::Value) -> serde_json::Value {
        json!({
            "name": "unit",
            "description": "unit",
            "url": "http://127.0.0.1:0/",
            "version": version,
            "defaultInputModes": ["text"],
            "defaultOutputModes": ["text"],
            "capabilities": { "streaming": true, "projectAwareDispatch": aware },
            "skills": [],
            "runtime": {
                "busy": false,
                "active_tasks": 0,
                "default_project": "a2a",
                "projects": projects,
            },
        })
    }

    #[tokio::test]
    async fn preflight_rejects_legacy_nodes_that_would_ignore_project() {
        let client = Client::new();

        // A pre-P1 card: no `projectAwareDispatch`, no catalog. Sending it a
        // project would silently run in the node's default workspace.
        let legacy = serve_static_card(card_json("0.3.0", false, json!([]))).await;
        let entry = project_entry("legacy", &legacy);
        let err = mcp::preflight_project(&client, &entry, "meta-engine")
            .await
            .expect_err("legacy node must be refused");
        let message = format!("{err:#}");
        assert!(message.contains("not project-aware"), "{message}");
        assert!(message.contains("would run in"), "{message}");

        // A catalog without the capability flag is still not trustworthy.
        let catalog_only = serve_static_card(card_json(
            "0.3.0",
            false,
            json!([{ "name": "meta-engine", "id": "project-meta", "default": false }]),
        ))
        .await;
        let entry = project_entry("catalog-only", &catalog_only);
        assert!(
            mcp::preflight_project(&client, &entry, "meta-engine")
                .await
                .is_err()
        );

        // A project-aware node validates name and id, and lists what it serves.
        let aware = serve_static_card(card_json(
            "0.4.0",
            true,
            json!([
                { "name": "a2a", "id": "project-a2a", "default": true },
                { "name": "meta-engine", "id": "project-meta", "capabilities": ["go"], "default": false }
            ]),
        ))
        .await;
        let entry = project_entry("aware", &aware);

        mcp::preflight_project(&client, &entry, "meta-engine")
            .await
            .expect("declared project must pass");
        mcp::preflight_project(&client, &entry, "META-ENGINE")
            .await
            .expect("project names are case-insensitive");
        mcp::preflight_project(&client, &entry, "project-meta")
            .await
            .expect("project id must pass");

        let err = mcp::preflight_project(&client, &entry, "erp")
            .await
            .expect_err("unknown project must fail");
        let message = format!("{err:#}");
        assert!(
            message.contains("does not serve project `erp`"),
            "{message}"
        );
        assert!(message.contains("a2a"), "{message}");
        assert!(message.contains("meta-engine"), "{message}");
    }

    /// #11: a selector-less send to a multi-project node is refused before any
    /// task is created, with a copy-paste retry command.
    #[tokio::test]
    async fn preflight_requires_a_selector_on_a_multi_project_node() {
        let client = Client::new();
        let multi = serve_static_card(card_json(
            "0.5.0",
            true,
            json!([
                { "name": "a2a", "id": "id-a", "default": true },
                { "name": "erp", "id": "id-b", "default": false },
                { "name": "meta-engine", "id": "id-c", "default": false }
            ]),
        ))
        .await;
        let entry = project_entry("opencode-1", &multi);

        let err = mcp::preflight_selection(&client, &entry, None, None, "fix the failing test")
            .await
            .expect_err("3 projects without a selector must be refused");
        let message = format!("{err:#}");
        assert!(message.contains("serves 3 projects"), "{message}");
        assert!(
            message.contains("Available: a2a, erp, meta-engine"),
            "{message}"
        );
        assert!(
            message.contains("Retry: a2a send a2a@opencode-1 \"fix the failing test\""),
            "{message}"
        );
    }

    /// The retry command must be paste-safe on PowerShell and POSIX shells; a
    /// prompt with shell-active characters is replaced by a placeholder instead
    /// of printing a command that expands or executes something else.
    #[tokio::test]
    async fn preflight_retry_command_is_shell_safe() {
        let client = Client::new();
        let multi = serve_static_card(card_json(
            "0.5.0",
            true,
            json!([
                { "name": "a2a", "id": "id-a", "default": true },
                { "name": "erp", "id": "id-b", "default": false }
            ]),
        ))
        .await;
        let entry = project_entry("node", &multi);

        for hostile in [
            "say \"hi\"",
            "back\\slash",
            "line\nbreak",
            "tick`nworld",
            "price $(1+1)",
            "emi$HOME",
            "bang!here",
            "pct%PATH%",
            "",
        ] {
            let err = mcp::preflight_selection(&client, &entry, None, None, hostile)
                .await
                .expect_err("multi-project node must refuse");
            let message = format!("{err:#}");
            assert!(
                message.contains("Retry: a2a send a2a@node <your prompt>"),
                "hostile prompt {hostile:?} must use the placeholder: {message}"
            );
            assert!(
                message.contains("prompt omitted"),
                "hostile prompt {hostile:?} must say why: {message}"
            );
            if !hostile.is_empty() {
                assert!(
                    !message.contains(hostile),
                    "hostile prompt {hostile:?} must not be inlined: {message}"
                );
            }
        }

        // A plain prompt stays copy-pasteable, byte for byte.
        let err = mcp::preflight_selection(&client, &entry, None, None, "fix the failing test")
            .await
            .expect_err("multi-project node must refuse");
        let message = format!("{err:#}");
        assert!(
            message.contains("Retry: a2a send a2a@node \"fix the failing test\""),
            "{message}"
        );
    }

    /// A duplicated project name must fail the preflight instead of silently
    /// routing into whichever clone of the repo matched first.
    #[tokio::test]
    async fn preflight_rejects_ambiguous_project_name() {
        let client = Client::new();
        let duplicates = serve_static_card(card_json(
            "0.5.0",
            true,
            json!([
                { "name": "erp", "id": "id-a", "default": true },
                { "name": "erp", "id": "id-b", "default": false }
            ]),
        ))
        .await;
        let entry = project_entry("node", &duplicates);

        let err = mcp::preflight_selection(&client, &entry, Some("ERP"), None, "hi")
            .await
            .expect_err("a duplicated name must be ambiguous");
        let message = format!("{err:#}");
        assert!(message.contains("ambiguous"), "{message}");

        // The id is the documented workaround and must still pass.
        mcp::preflight_selection(&client, &entry, Some("id-b"), None, "hi")
            .await
            .expect("project id must resolve");
    }

    /// Legacy single-project nodes keep working without a selector, and an
    /// explicit `--workspace` is unambiguous without a round-trip.
    #[tokio::test]
    async fn preflight_allows_single_project_legacy_nodes_and_explicit_workspace() {
        let client = Client::new();
        let single = serve_static_card(card_json(
            "0.5.0",
            true,
            json!([{ "name": "a2a", "id": "id-a", "default": true }]),
        ))
        .await;
        let entry = project_entry("single", &single);
        mcp::preflight_selection(&client, &entry, None, None, "hello")
            .await
            .expect("a single-project node needs no selector");

        let legacy = serve_static_card(card_json("0.3.0", false, json!([]))).await;
        let legacy_entry = project_entry("legacy", &legacy);
        mcp::preflight_selection(&client, &legacy_entry, None, None, "hello")
            .await
            .expect("legacy nodes keep their old behaviour");

        // `--workspace` is a local path targeting one root: no card fetch at all.
        let unreachable = project_entry("offline", "http://127.0.0.1:1/");
        mcp::preflight_selection(&client, &unreachable, None, Some("D:/repo"), "hello")
            .await
            .expect("explicit workspace must not require a live card");
    }

    /// A supplied project is still validated exactly as before.
    #[tokio::test]
    async fn preflight_still_validates_a_supplied_project() {
        let client = Client::new();
        let multi = serve_static_card(card_json(
            "0.5.0",
            true,
            json!([
                { "name": "a2a", "id": "id-a", "default": true },
                { "name": "erp", "id": "id-b", "default": false }
            ]),
        ))
        .await;
        let entry = project_entry("node", &multi);

        mcp::preflight_selection(&client, &entry, Some("erp"), None, "x")
            .await
            .expect("declared project passes");
        let err = mcp::preflight_selection(&client, &entry, Some("nope"), None, "x")
            .await
            .expect_err("unknown project must fail");
        let message = format!("{err:#}");
        assert!(
            message.contains("does not serve project `nope`"),
            "{message}"
        );
        assert!(
            !message.contains("Retry:"),
            "unknown project is not a selector gap: {message}"
        );
    }

    #[test]
    fn http_bind_without_token_is_refused_beyond_loopback() {
        let unspecified = Ipv4Addr::UNSPECIFIED.to_string();
        let err = guard_http_bind_auth(&unspecified, 9101, false, false)
            .expect_err("0.0.0.0 without a token must be refused");
        let message = format!("{err:#}");
        assert!(message.contains("--no-auth"), "{message}");
        assert!(
            message.contains(&format!("{unspecified}:9101")),
            "{message}"
        );

        assert!(guard_http_bind_auth(&unspecified, 9101, false, false).is_err());
        assert!(guard_http_bind_auth("::", 9101, false, false).is_err());
        let lan = Ipv4Addr::new(192, 168, 1, 10).to_string();
        assert!(guard_http_bind_auth(&lan, 9101, false, false).is_err());
    }

    #[test]
    fn http_bind_auth_rules_allow_loopback_token_and_explicit_opt_out() {
        let loopback = Ipv4Addr::LOCALHOST.to_string();
        let loopback_v6 = format!("[{}]", Ipv6Addr::LOCALHOST);
        let unspecified = Ipv4Addr::UNSPECIFIED.to_string();
        assert!(guard_http_bind_auth(&loopback, 9101, false, false).is_ok());
        assert!(guard_http_bind_auth(&loopback_v6, 9101, false, false).is_ok());
        assert!(guard_http_bind_auth(&unspecified, 9101, true, false).is_ok());
        assert!(guard_http_bind_auth(&unspecified, 9101, false, true).is_ok());
    }

    #[test]
    fn http_bind_rejects_non_ip_literals() {
        let err = guard_http_bind_auth("localhost", 9101, false, false)
            .expect_err("hostnames are not supported");
        assert!(format!("{err:#}").contains("invalid --bind"));
    }

    #[tokio::test]
    async fn config_sync_two_nodes_converge_dry_run_no_secrets_and_http_audit() {
        let dir = std::env::temp_dir().join(format!("a2a-sync-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let node_a_cfg = dir.join("node-a.local.json");
        let node_b_cfg = dir.join("node-b.local.json");
        let audit_path = dir.join("node-b.audit.jsonl");

        // Start Node B HTTP server with Bearer auth + peers_config + audit_log.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener.local_addr().unwrap();
        let url_b = format!("http://{addr_b}");

        let reg_b = AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![
                AgentEntry {
                    id: "node-b".to_string(),
                    role: "worker".to_string(),
                    url: url_b.clone(),
                    token: Some("REMOTE_B_SECRET_DO_NOT_LEAK".to_string()),
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "node-c".to_string(),
                    role: "qa".to_string(),
                    url: "http://127.0.0.1:9903".to_string(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
            ],
        };
        reg_b.save_atomic(&node_b_cfg).unwrap();

        let mut state_b = make_test_state(Some("SYNC_BEARER_TOKEN"), IpAllowlist::default());
        state_b.card.name = "node-b".to_string();
        state_b.card.url = url_b.clone();
        state_b.peers_config = Some(node_b_cfg.clone());
        state_b.audit_log = Some(audit_path.clone());
        let app_b = server::build_router(state_b);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app_b.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let reg_a = AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![
                AgentEntry {
                    id: "node-a".to_string(),
                    role: "lead".to_string(),
                    url: "http://127.0.0.1:9901".to_string(),
                    token: Some("LOCAL_A_SECRET_DO_NOT_LEAK".to_string()),
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "node-b".to_string(),
                    role: "worker".to_string(),
                    url: url_b.clone(),
                    token: Some("SYNC_BEARER_TOKEN".to_string()),
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
            ],
        };
        reg_a.save_atomic(&node_a_cfg).unwrap();

        let before_a = std::fs::read(&node_a_cfg).unwrap();
        let before_b = std::fs::read(&node_b_cfg).unwrap();

        // 1. Dry-run changes neither local nor remote files.
        let dry = execute_config_sync(&node_a_cfg, None, "node-b", true, false, None, None, false)
            .await
            .unwrap();
        let ConfigSyncResult::Synced(dry_val) = dry else {
            panic!("expected Synced");
        };
        assert_eq!(dry_val["dry_run"], true);
        assert_eq!(std::fs::read(&node_a_cfg).unwrap(), before_a);
        assert_eq!(std::fs::read(&node_b_cfg).unwrap(), before_b);

        // 2. Real sync converges both nodes to identical revision and 3 unique agents.
        let synced =
            execute_config_sync(&node_a_cfg, None, "node-b", false, false, None, None, false)
                .await
                .unwrap();
        let ConfigSyncResult::Synced(val) = synced else {
            panic!("expected Synced");
        };
        assert_eq!(val["local_action"], "updated");
        assert_eq!(val["remote_action"], "updated");
        assert_eq!(val["local_revision"], val["remote_revision"]);

        let final_a = AgentRegistry::load(&node_a_cfg).unwrap();
        let final_b = AgentRegistry::load(&node_b_cfg).unwrap();
        assert_eq!(final_a.agents.len(), 3);
        assert_eq!(final_b.agents.len(), 3);
        assert_eq!(final_a.revision(), final_b.revision());

        // Secrets never crossed between nodes.
        let raw_a = std::fs::read_to_string(&node_a_cfg).unwrap();
        let raw_b = std::fs::read_to_string(&node_b_cfg).unwrap();
        assert!(!raw_a.contains("REMOTE_B_SECRET_DO_NOT_LEAK"));
        assert!(!raw_b.contains("LOCAL_A_SECRET_DO_NOT_LEAK"));
        assert!(raw_a.contains("LOCAL_A_SECRET_DO_NOT_LEAK"));
        assert!(raw_b.contains("REMOTE_B_SECRET_DO_NOT_LEAK"));

        // 3. Second sync is unchanged (no duplicates).
        let second =
            execute_config_sync(&node_a_cfg, None, "node-b", false, false, None, None, false)
                .await
                .unwrap();
        let ConfigSyncResult::Synced(val2) = second else {
            panic!("expected Synced");
        };
        assert_eq!(val2["local_action"], "unchanged");
        assert_eq!(val2["remote_action"], "unchanged");

        // 4. HTTP audit log recorded mesh/config/push with revision and no secrets.
        security::flush_audit_log();
        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit_text.contains("\"event\":\"mesh/config/push\""));
        assert!(audit_text.contains("\"status\":\"ok\""));
        assert!(audit_text.contains("\"revision\":"));
        assert!(!audit_text.contains("SYNC_BEARER_TOKEN"));
        assert!(!audit_text.contains("LOCAL_A_SECRET_DO_NOT_LEAK"));
        assert!(!audit_text.contains("REMOTE_B_SECRET_DO_NOT_LEAK"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mesh_config_push_ignores_injected_secrets_and_enforces_cas_conflict() {
        let dir = std::env::temp_dir().join(format!("a2a-push-sec-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let peers_path = dir.join("agents.local.json");

        let mut state = make_test_state(Some("SERVER_SECRET"), IpAllowlist::default());
        state.card.name = "node-sec".to_string();
        state.peers_config = Some(peers_path.clone());

        // Inject secret fields; handler must ignore them and store only id/role/url.
        let push_req = a2a::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(1)),
            method: "mesh/config/push".to_string(),
            params: serde_json::json!({
                "schema_version": 1,
                "expected_revision": null,
                "dry_run": false,
                "ca_cert": "/etc/evil-ca.pem",
                "agents": [{
                    "id": "peer-evil",
                    "role": "worker",
                    "url": "http://127.0.0.1:9888",
                    "token": "INJECTED_TOKEN",
                    "token_file": "/etc/passwd",
                    "token_env": "HOME"
                }]
            }),
        };
        let resp = server::handle_rpc_request(state.clone(), push_req).await;
        assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
        let resp_str = serde_json::to_string(&resp).unwrap();
        assert!(!resp_str.contains("INJECTED_TOKEN"));
        assert!(!resp_str.contains("/etc/passwd"));

        let loaded = AgentRegistry::load(&peers_path).unwrap();
        let entry = loaded.find("peer-evil").unwrap();
        assert!(entry.token.is_none());
        assert!(entry.token_file.is_none());
        assert!(entry.token_env.is_none());
        assert!(loaded.ca_cert.is_none());

        // Wrong expected_revision -> -32010 CONFIG_CONFLICT, file untouched.
        let before = std::fs::read(&peers_path).unwrap();
        let conflict_req = a2a::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(2)),
            method: "mesh/config/push".to_string(),
            params: serde_json::json!({
                "schema_version": 1,
                "expected_revision": "0".repeat(64),
                "dry_run": false,
                "agents": [{
                    "id": "peer-new",
                    "role": "worker",
                    "url": "http://127.0.0.1:9889"
                }]
            }),
        };
        let conflict_resp = server::handle_rpc_request(state, conflict_req).await;
        let err = conflict_resp.error.expect("expected CAS conflict error");
        assert_eq!(err.code, config::RPC_ERR_CONFIG_CONFLICT);
        assert_eq!(
            err.data
                .as_ref()
                .and_then(|d| d.get("code"))
                .and_then(|v| v.as_str()),
            Some("CONFIG_CONFLICT")
        );
        assert_eq!(std::fs::read(&peers_path).unwrap(), before);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_sync_legacy_peer_32601_returns_unsupported_exit_code() {
        let dir = std::env::temp_dir().join(format!("a2a-sync-legacy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("agents.json");

        // Mock legacy node returning -32601 Method not found for any RPC.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let legacy_app = axum::Router::new().route(
            "/",
            axum::routing::post(|| async {
                axum::Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": "1",
                    "error": { "code": -32601, "message": "Method not found: mesh/config/get" }
                }))
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, legacy_app).await.unwrap();
        });

        let reg = AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![AgentEntry {
                id: "legacy-node".to_string(),
                role: "worker".to_string(),
                url: format!("http://{addr}"),
                token: None,
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            }],
        };
        reg.save_atomic(&cfg_path).unwrap();

        let res = execute_config_sync(
            &cfg_path,
            None,
            "legacy-node",
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        match res {
            ConfigSyncResult::UnsupportedPeer(msg) => {
                assert_eq!(msg, "peer does not support config federation");
            }
            other => panic!("expected UnsupportedPeer, got {other:?}"),
        }

        let code = run_config_sync(
            &cfg_path,
            None,
            "legacy-node",
            false,
            false,
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(code, EXIT_CONFIG_FEDERATION_UNSUPPORTED);
        assert_ne!(code, 1, "exit code must be distinct from transport errors");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mesh_pair_enforces_pair_secret_and_supports_callback_token_ref_safely() {
        let dir = std::env::temp_dir().join(format!("a2a-pair-sec-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let peers_path = dir.join("agents.local.json");

        let mut state = make_test_state(Some("SERVER_BEARER"), IpAllowlist::default());
        state.peers_config = Some(peers_path.clone());
        state.pair_secret = Some("PAIR_SECRET_XYZ".to_string());

        // 1. Missing pair_secret -> -32001, nothing written.
        let missing = server::handle_rpc_request(
            state.clone(),
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(serde_json::json!(1)),
                method: "mesh/pair".to_string(),
                params: serde_json::json!({
                    "peer": { "id": "peer-a", "role": "worker", "url": "http://127.0.0.1:9501" }
                }),
            },
        )
        .await;
        assert_eq!(missing.error.as_ref().map(|e| e.code), Some(-32001));
        assert!(!peers_path.exists());

        // 2. Wrong pair_secret -> -32001, nothing written.
        let wrong = server::handle_rpc_request(
            state.clone(),
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(serde_json::json!(2)),
                method: "mesh/pair".to_string(),
                params: serde_json::json!({
                    "pair_secret": "WRONG_SECRET",
                    "peer": { "id": "peer-a", "role": "worker", "url": "http://127.0.0.1:9501" }
                }),
            },
        )
        .await;
        assert_eq!(wrong.error.as_ref().map(|e| e.code), Some(-32001));
        assert!(!peers_path.exists());

        // 3. Valid pair_secret + callback_token_ref (file) -> added, pending=true, revision present, no secret in response.
        let ok_file = server::handle_rpc_request(
            state.clone(),
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(serde_json::json!(3)),
                method: "mesh/pair".to_string(),
                params: serde_json::json!({
                    "pair_secret": "PAIR_SECRET_XYZ",
                    "callback_token_ref": { "kind": "file", "name": "peer-a.token" },
                    "peer": { "id": "peer-a", "role": "worker", "url": "http://127.0.0.1:9501" }
                }),
            },
        )
        .await;
        assert!(
            ok_file.error.is_none(),
            "unexpected error: {:?}",
            ok_file.error
        );
        let ok_str = serde_json::to_string(&ok_file).unwrap();
        assert!(!ok_str.contains("PAIR_SECRET_XYZ"));
        assert!(!ok_str.contains("SERVER_BEARER"));
        let res = ok_file.result.as_ref().unwrap();
        assert_eq!(res["status"], "paired");
        assert_eq!(res["action"], "added");
        assert_eq!(res["pending"], true);
        assert!(res["revision"].as_str().is_some_and(|r| r.len() == 64));

        let loaded = AgentRegistry::load(&peers_path).unwrap();
        let entry_a = loaded.find("peer-a").unwrap();
        assert!(entry_a.token.is_none());
        assert_eq!(entry_a.token_file.as_deref(), Some("peer-a.token"));
        assert!(entry_a.token_env.is_none());

        // 4. Re-pair same peer -> idempotent `unchanged`.
        let repair = server::handle_rpc_request(
            state.clone(),
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(serde_json::json!(4)),
                method: "mesh/pair".to_string(),
                params: serde_json::json!({
                    "pair_secret": "PAIR_SECRET_XYZ",
                    "callback_token_ref": { "kind": "file", "name": "peer-a.token" },
                    "peer": { "id": "peer-a", "role": "worker", "url": "http://127.0.0.1:9501" }
                }),
            },
        )
        .await;
        assert_eq!(repair.result.as_ref().unwrap()["action"], "unchanged");

        // 5. callback_token_ref (env) takes precedence over peer.token; response never leaks token.
        let ok_env = server::handle_rpc_request(
            state,
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(serde_json::json!(5)),
                method: "mesh/pair".to_string(),
                params: serde_json::json!({
                    "pair_secret": "PAIR_SECRET_XYZ",
                    "callback_token_ref": { "kind": "env", "name": "A2A_TOKEN_PEER_B" },
                    "peer": {
                        "id": "peer-b",
                        "role": "review",
                        "url": "http://127.0.0.1:9502",
                        "token": "SHOULD_NOT_BE_STORED_OR_ECHOED"
                    }
                }),
            },
        )
        .await;
        assert!(
            ok_env.error.is_none(),
            "unexpected error: {:?}",
            ok_env.error
        );
        let env_str = serde_json::to_string(&ok_env).unwrap();
        assert!(!env_str.contains("SHOULD_NOT_BE_STORED_OR_ECHOED"));
        assert!(!env_str.contains("PAIR_SECRET_XYZ"));

        let loaded2 = AgentRegistry::load(&peers_path).unwrap();
        let entry_b = loaded2.find("peer-b").unwrap();
        assert!(entry_b.token.is_none());
        assert!(entry_b.token_file.is_none());
        assert_eq!(entry_b.token_env.as_deref(), Some("A2A_TOKEN_PEER_B"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mesh_pair_rejects_malicious_callback_token_ref_and_keeps_legacy_compat() {
        let dir = std::env::temp_dir().join(format!("a2a-pair-guard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let peers_path = dir.join("agents.local.json");

        // No pair_secret configured (legacy mode).
        let mut state = make_test_state(Some("SERVER_BEARER"), IpAllowlist::default());
        state.peers_config = Some(peers_path.clone());

        let bad_refs = [
            serde_json::json!({ "kind": "file", "name": "../escape.token" }),
            serde_json::json!({ "kind": "file", "name": "/etc/passwd" }),
            serde_json::json!({ "kind": "file", "name": "sub/file.token" }),
            serde_json::json!({ "kind": "file", "name": "sub\\file.token" }),
            serde_json::json!({ "kind": "file", "name": "C:\\secret.token" }),
            serde_json::json!({ "kind": "file", "name": "." }),
            serde_json::json!({ "kind": "file", "name": "a".repeat(65) }),
            serde_json::json!({ "kind": "env", "name": "HOME" }),
            serde_json::json!({ "kind": "env", "name": "A2A_TOKEN_" }),
            serde_json::json!({ "kind": "env", "name": "A2A_TOKEN_BAD-CHAR" }),
            serde_json::json!({ "kind": "unknown", "name": "x" }),
        ];
        for (i, bad_ref) in bad_refs.iter().enumerate() {
            let resp = server::handle_rpc_request(
                state.clone(),
                a2a::JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(serde_json::json!(i)),
                    method: "mesh/pair".to_string(),
                    params: serde_json::json!({
                        "callback_token_ref": bad_ref,
                        "peer": { "id": "bad-peer", "role": "worker", "url": "http://127.0.0.1:9503" }
                    }),
                },
            )
            .await;
            assert_eq!(
                resp.error.as_ref().map(|e| e.code),
                Some(-32602),
                "case {i} ({bad_ref}) must return -32602"
            );
        }
        assert!(
            !peers_path.exists(),
            "invalid callback_token_ref must write nothing"
        );

        // Legacy peer sending only peer.token still works when no pair_secret is set,
        // and the response never echoes the token.
        let legacy = server::handle_rpc_request(
            state,
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(serde_json::json!(99)),
                method: "mesh/pair".to_string(),
                params: serde_json::json!({
                    "peer": {
                        "id": "legacy-peer",
                        "role": "worker",
                        "url": "http://127.0.0.1:9504",
                        "token": "LEGACY_PLAINTEXT_SECRET"
                    }
                }),
            },
        )
        .await;
        assert!(
            legacy.error.is_none(),
            "unexpected error: {:?}",
            legacy.error
        );
        let legacy_str = serde_json::to_string(&legacy).unwrap();
        assert!(!legacy_str.contains("LEGACY_PLAINTEXT_SECRET"));
        let loaded = AgentRegistry::load(&peers_path).unwrap();
        assert_eq!(
            loaded.find("legacy-peer").unwrap().token.as_deref(),
            Some("LEGACY_PLAINTEXT_SECRET")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mesh_pair_rejects_callback_token_ref_owned_by_another_peer() {
        let dir = std::env::temp_dir().join(format!("a2a-pair-own-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let peers_path = dir.join("agents.local.json");

        let victim_file = AgentEntry {
            id: "victim-file".to_string(),
            role: "worker".to_string(),
            url: "http://127.0.0.1:9601".to_string(),
            token: None,
            token_file: Some("victim.token".to_string()),
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let victim_env = AgentEntry {
            id: "victim-env".to_string(),
            role: "worker".to_string(),
            url: "http://127.0.0.1:9602".to_string(),
            token: None,
            token_file: None,
            token_env: Some("A2A_TOKEN_VICTIM".to_string()),
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let victim_inline = AgentEntry {
            id: "victim-inline".to_string(),
            role: "worker".to_string(),
            url: "http://127.0.0.1:9603".to_string(),
            token: Some("VICTIM_SECRET".to_string()),
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        AgentRegistry {
            schema_version: config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            agents: vec![victim_file, victim_env, victim_inline],
            extra: Default::default(),
            source_dir: None,
        }
        .save_atomic(&peers_path)
        .unwrap();
        let before = std::fs::read(&peers_path).unwrap();

        let mut state = make_test_state(Some("SERVER_BEARER"), IpAllowlist::default());
        state.peers_config = Some(peers_path.clone());

        // Another peer's token file/env (both are guessable from public ids) is refused.
        for stolen_ref in [
            serde_json::json!({ "kind": "file", "name": "victim.token" }),
            serde_json::json!({ "kind": "env", "name": "A2A_TOKEN_VICTIM" }),
        ] {
            let resp = server::handle_rpc_request(
                state.clone(),
                a2a::JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(serde_json::json!(1)),
                    method: "mesh/pair".to_string(),
                    params: serde_json::json!({
                        "callback_token_ref": stolen_ref,
                        "peer": { "id": "evil-peer", "role": "worker", "url": "http://127.0.0.1:9699" }
                    }),
                },
            )
            .await;
            let err = resp
                .error
                .expect("pairing with another peer's token ref must be rejected");
            assert_eq!(err.code, config::RPC_ERR_CONFIG_CONFLICT);
            let body = serde_json::to_string(&err).unwrap();
            assert!(!body.contains("victim.token") && !body.contains("A2A_TOKEN_VICTIM"));
        }
        assert_eq!(
            std::fs::read(&peers_path).unwrap(),
            before,
            "rejected pair must not modify the registry"
        );

        // A ref derived from the peer's own id is accepted.
        let own = server::handle_rpc_request(
            state,
            a2a::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(serde_json::json!(2)),
                method: "mesh/pair".to_string(),
                params: serde_json::json!({
                    "callback_token_ref": { "kind": "file", "name": "evil-peer.token" },
                    "peer": { "id": "evil-peer", "role": "worker", "url": "http://127.0.0.1:9698" }
                }),
            },
        )
        .await;
        assert!(own.error.is_none(), "unexpected error: {:?}", own.error);

        // Operator-facing views show the reference, never a credential value.
        let loaded = AgentRegistry::load(&peers_path).unwrap();
        let table = render_peers_table(&loaded.agents);
        assert!(table.contains("file:evil-peer.token"), "table={table}");
        assert!(table.contains("file:victim.token"), "table={table}");
        assert!(table.contains("env:A2A_TOKEN_VICTIM"), "table={table}");
        // The inline credential is shown as a source, never as its value.
        assert!(table.contains("inline"), "table={table}");
        assert!(!table.contains("VICTIM_SECRET"), "table={table}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_diff_against_file_and_peer_returns_expected_exit_codes_and_json() {
        let dir = std::env::temp_dir().join(format!("a2a-diff-e2e-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let left_path = dir.join("left.json");
        let right_path = dir.join("right.json");

        // Start a live peer B serving `mesh/config/get`.
        let peer_b_cfg = dir.join("peer-b.json");
        let state_b = {
            let mut s = make_test_state(Some("DIFF_BEARER"), IpAllowlist::default());
            s.card.name = "peer-b".to_string();
            s.peers_config = Some(peer_b_cfg.clone());
            s
        };
        let (addr_b, _server_b) = spawn_test_server(state_b).await;
        let url_b = format!("http://{addr_b}");

        let reg_b = AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![
                AgentEntry {
                    id: "peer-b".to_string(),
                    role: "worker".to_string(),
                    url: url_b.clone(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "peer-c".to_string(),
                    role: "reviewer".to_string(),
                    url: "http://127.0.0.1:9913".to_string(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
            ],
        };
        reg_b.save_atomic(&peer_b_cfg).unwrap();

        let reg_left = AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![AgentEntry {
                id: "peer-b".to_string(),
                role: "worker".to_string(),
                url: url_b.clone(),
                token: Some("DIFF_BEARER".to_string()),
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            }],
        };
        reg_left.save_atomic(&left_path).unwrap();
        reg_left.save_atomic(&right_path).unwrap();

        // File vs identical file -> exit 0.
        let code_same = run_config_diff(
            &left_path,
            Some(right_path.to_str().unwrap()),
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(code_same, 0);

        // Local vs live peer-b (which also has peer-c) -> exit 1 and `added` contains `peer-c`.
        let res = execute_config_diff(&left_path, Some("peer-b"), None, None, false)
            .await
            .unwrap();
        let ConfigDiffResult::Diff(diff) = res else {
            panic!("expected Diff");
        };
        assert!(diff.has_diff);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].id, "peer-c");
        assert!(diff.removed.is_empty());
        assert!(diff.changed.is_empty());

        let code_diff = run_config_diff(&left_path, Some("peer-b"), true, None, None, false)
            .await
            .unwrap();
        assert_eq!(code_diff, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn config_sync_preserves_unknown_fields_and_refuses_to_overwrite_local_without_force() {
        let dir =
            std::env::temp_dir().join(format!("a2a-sync-local-guard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let local_cfg = dir.join("agents.local.json");
        let shared_cfg = dir.join("agents.json");
        let remote_cfg = dir.join("remote-peers.json");

        let state_b = {
            let mut s = make_test_state(Some("GUARD_TOKEN"), IpAllowlist::default());
            s.card.name = "peer-b".to_string();
            s.peers_config = Some(remote_cfg.clone());
            s
        };
        let (addr_b, _server_b) = spawn_test_server(state_b).await;
        let url_b = format!("http://{addr_b}");

        let remote_reg = AgentRegistry {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![AgentEntry {
                id: "peer-remote".to_string(),
                role: "worker".to_string(),
                url: "http://127.0.0.1:9920".to_string(),
                token: None,
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            }],
        };
        remote_reg.save_atomic(&remote_cfg).unwrap();

        let local_json = serde_json::json!({
            "custom_local_meta": "keep-me",
            "agents": [{
                "id": "peer-b",
                "role": "worker",
                "url": url_b,
                "token": "GUARD_TOKEN",
                "owner": "local-operator"
            }]
        });
        let local_raw = serde_json::to_string_pretty(&local_json).unwrap();
        std::fs::write(&local_cfg, &local_raw).unwrap();

        let shared_json = serde_json::json!({
            "future_extension": { "enabled": true },
            "agents": [{
                "id": "node-local",
                "role": "lead",
                "url": "http://127.0.0.1:9921",
                "region": "vn-hcm"
            }]
        });
        std::fs::write(
            &shared_cfg,
            serde_json::to_string_pretty(&shared_json).unwrap(),
        )
        .unwrap();

        // 1. Sync directly targeting `agents.local.json` without `--force` is refused, file untouched.
        let err = execute_config_sync(&local_cfg, None, "peer-b", false, false, None, None, false)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("--force"),
            "expected --force guidance, got: {err}"
        );
        assert_eq!(std::fs::read_to_string(&local_cfg).unwrap(), local_raw);

        // 2. Default redirected sync targets `agents.json` (reading peer auth from `agents.local.json`):
        //    `agents.local.json` stays untouched and unknown fields in `agents.json` survive!
        let synced = execute_config_sync(
            &shared_cfg,
            Some(&local_cfg),
            "peer-b",
            false,
            false,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(matches!(synced, ConfigSyncResult::Synced(_)));
        assert_eq!(std::fs::read_to_string(&local_cfg).unwrap(), local_raw);

        let raw_shared: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&shared_cfg).unwrap()).unwrap();
        assert_eq!(raw_shared["schema_version"], 1);
        assert_eq!(raw_shared["future_extension"]["enabled"], true);
        let node_local = raw_shared["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "node-local")
            .unwrap();
        assert_eq!(node_local["region"], "vn-hcm");
        assert!(
            raw_shared["agents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["id"] == "peer-remote"),
            "expected peer-remote merged into agents.json"
        );

        // 3. With `--force`, syncing `agents.local.json` is allowed and preserves its unknown fields.
        let forced =
            execute_config_sync(&local_cfg, None, "peer-b", false, true, None, None, false)
                .await
                .unwrap();
        assert!(matches!(forced, ConfigSyncResult::Synced(_)));
        let raw_local_after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&local_cfg).unwrap()).unwrap();
        assert_eq!(raw_local_after["custom_local_meta"], "keep-me");
        let peer_b = raw_local_after["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "peer-b")
            .unwrap();
        assert_eq!(peer_b["owner"], "local-operator");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_help_never_prints_secret_env_values() {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                use clap::CommandFactory;

                const SECRET_ENV_VARS: &[&str] = &[
                    "A2A_TOKEN",
                    "OPENCODE_PASSWORD",
                    "A2A_TOKEN_FILE",
                    "A2A_PAIR_SECRET_FILE",
                    "A2A_TLS_KEY",
                    "A2A_IROH_KEY",
                ];

                fn walk_cmd(cmd: &clap::Command, path: &str, checked: &mut usize) {
                    for arg in cmd.get_arguments() {
                        if let Some(env_os) = arg.get_env() {
                            let env_name = env_os.to_string_lossy();
                            if SECRET_ENV_VARS.iter().any(|s| *s == env_name.as_ref()) {
                                assert!(
                                    arg.is_hide_env_values_set(),
                                    "arg `--{}` on `{path}` reads secret env `{env_name}` without `hide_env_values = true`",
                                    arg.get_id()
                                );
                                *checked += 1;
                            }
                        }
                    }
                    for sub in cmd.get_subcommands() {
                        let sub_path = format!("{path} {}", sub.get_name());
                        walk_cmd(sub, &sub_path, checked);
                    }
                }

                let mut root = Cli::command();
                let mut checked = 0usize;
                walk_cmd(&root, "a2a", &mut checked);
                assert!(
                    checked >= 12,
                    "expected at least 12 secret env args across CLI subcommands, found {checked}"
                );

                let serve_help = root
                    .find_subcommand_mut("serve")
                    .expect("serve subcommand exists")
                    .render_long_help()
                    .to_string();
                for env_name in SECRET_ENV_VARS {
                    assert!(
                        serve_help.contains(&format!("[env: {env_name}]")),
                        "serve --help should mention `[env: {env_name}]` without `=value`: {serve_help}"
                    );
                    assert!(
                        !serve_help.contains(&format!("[env: {env_name}=")),
                        "serve --help must never print `{env_name}=<value>`"
                    );
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn parse_remote_sync_agents_drops_ssrf_and_malformed_urls() {
        let payload = serde_json::json!({
            "agents": [
                { "id": "meta", "role": "mock", "url": "http://169.254.169.254/latest/meta-data/" },
                { "id": "ll-v6", "role": "mock", "url": "http://[fe80::1]:9101" },
                { "id": "creds", "role": "mock", "url": "http://user:pass@192.168.1.10:9101" },
                { "id": "bad-iroh", "role": "mock", "url": "iroh://not-a-valid-endpoint-or-ticket" },
                { "id": "good-lan", "role": "opencode", "url": "http://192.168.1.25:9101" }
            ]
        });
        let parsed = parse_remote_sync_agents(&payload).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "good-lan");
        assert_eq!(parsed[0].url, "http://192.168.1.25:9101");
    }

    #[test]
    fn project_at_all_dry_run_classifies_matched_skipped_and_failed() {
        let (target, project) = coerce_send_target("erp@all", None).unwrap();
        assert_eq!(target, "all");
        assert_eq!(project.as_deref(), Some("erp"));
        assert!(coerce_send_target("erp@all", Some("web".to_string())).is_err());

        let matched = dry_run_row_from_outcome(
            "node-erp",
            DryRunOutcome::Matched(json!({
                "project": "erp",
                "project_id": "id-erp",
                "default": true,
                "node_version": "0.7.0",
            })),
        );
        let skipped = dry_run_row_from_outcome(
            "node-web",
            DryRunOutcome::Skipped("[node-web] does not serve project `erp`".to_string()),
        );
        let failed =
            dry_run_row_from_outcome("node-off", DryRunOutcome::Failed(anyhow!("offline")));

        assert_eq!(matched.status, "ok");
        assert!(skipped.status.starts_with("skipped:"));
        assert!(failed.status.starts_with("error:"));
        assert_eq!(
            dry_run_exit_code_for_project_broadcast(&[matched, skipped.clone(), failed.clone()]),
            0
        );
        assert_eq!(
            dry_run_exit_code_for_project_broadcast(&[skipped, failed]),
            1
        );
    }

    #[tokio::test]
    async fn send_project_at_all_broadcasts_only_to_matching_peers_and_skips_others() {
        let base = std::env::temp_dir().join(format!("a2a-proj-all-{}", uuid::Uuid::new_v4()));
        let ws_erp = base.join("erp");
        let ws_web = base.join("web");
        std::fs::create_dir_all(&ws_erp).unwrap();
        std::fs::create_dir_all(&ws_web).unwrap();

        let mut state_erp = make_test_state(None, IpAllowlist::default());
        state_erp.card.name = "node-erp".to_string();
        state_erp.adapter = BackendAdapter::Mock {
            name: "node-erp".to_string(),
            workspace: ws_erp.clone(),
        };
        let tasks_erp = state_erp.tasks.clone();
        let listener_erp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_erp = listener_erp.local_addr().unwrap();
        let app_erp = server::build_router(state_erp);
        tokio::spawn(async move {
            let _ = axum::serve(
                listener_erp,
                app_erp.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let mut state_web = make_test_state(None, IpAllowlist::default());
        state_web.card.name = "node-web".to_string();
        state_web.adapter = BackendAdapter::Mock {
            name: "node-web".to_string(),
            workspace: ws_web.clone(),
        };
        let tasks_web = state_web.tasks.clone();
        let listener_web = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_web = listener_web.local_addr().unwrap();
        let app_web = server::build_router(state_web);
        tokio::spawn(async move {
            let _ = axum::serve(
                listener_web,
                app_web.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // Closed local port for offline peer.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let offline_addr = closed.local_addr().unwrap();
        drop(closed);

        let registry = AgentRegistry {
            schema_version: 1,
            ca_cert: None,
            agents: vec![
                AgentEntry {
                    id: "node-erp".to_string(),
                    role: "mock".to_string(),
                    url: format!("http://{addr_erp}"),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "node-web".to_string(),
                    role: "mock".to_string(),
                    url: format!("http://{addr_web}"),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "node-pending".to_string(),
                    role: "mock".to_string(),
                    url: format!("http://{addr_erp}"),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: true,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "node-offline".to_string(),
                    role: "mock".to_string(),
                    url: format!("http://{offline_addr}"),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
            ],
            extra: Default::default(),
            source_dir: None,
        };

        let client = build_http_client(Duration::from_secs(5), None, false).unwrap();

        // 1. Dry-run for `erp@all` exits 0 (1 matched, 2 skipped, 1 failed) and creates 0 tasks.
        let (target, project) = coerce_send_target("erp@all", None).unwrap();
        let dry_code = send_dry_run(
            &client,
            &registry,
            &target,
            "check erp",
            project.as_deref(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            dry_code, 0,
            "erp@all --dry-run must exit 0 when >=1 peer matches"
        );
        assert!(tasks_erp.read().await.is_empty());
        assert!(tasks_web.read().await.is_empty());

        // 2. Dry-run for `missing@all` exits 1 (0 matched).
        let (target_none, proj_none) = coerce_send_target("missing@all", None).unwrap();
        let dry_none = send_dry_run(
            &client,
            &registry,
            &target_none,
            "check missing",
            proj_none.as_deref(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            dry_none, 1,
            "missing@all --dry-run must exit 1 when 0 peers match"
        );

        // 3. Live broadcast for `erp@all` dispatches ONLY to `node-erp`; `node-web` receives 0 tasks.
        let overrides = mcp::SendOverrides {
            project: project.clone(),
            ..Default::default()
        };
        let report =
            broadcast_send_to_registry(&client, &registry, "hello erp", false, false, &overrides)
                .await;
        assert_eq!(mcp::broadcast_exit_code(&report), 0);
        assert_eq!(report["accepted"].as_array().unwrap().len(), 1);
        assert_eq!(report["accepted"][0]["agent"], "node-erp");
        assert_eq!(report["skipped"].as_array().unwrap().len(), 2);
        assert_eq!(report["failed"].as_array().unwrap().len(), 1);
        assert_eq!(tasks_erp.read().await.len(), 1);
        assert!(
            tasks_web.read().await.is_empty(),
            "peer not serving `erp` must be skipped at preflight before message/send"
        );

        // 4. Live broadcast for `missing@all` exits 1 (0 accepted).
        let overrides_none = mcp::SendOverrides {
            project: proj_none,
            ..Default::default()
        };
        let report_none = broadcast_send_to_registry(
            &client,
            &registry,
            "hello missing",
            false,
            false,
            &overrides_none,
        )
        .await;
        assert_eq!(mcp::broadcast_exit_code(&report_none), 1);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn version_skew_classifier_and_warnings_flag_minor_and_major_only() {
        assert_eq!(classify_version_skew("0.7.0", "0.7.0"), VersionSkew::Same);
        assert_eq!(
            classify_version_skew("0.7.0", "0.7.2"),
            VersionSkew::PatchSkew
        );
        assert_eq!(
            classify_version_skew("0.7.0", "0.6.0"),
            VersionSkew::MinorSkew
        );
        assert_eq!(
            classify_version_skew("0.7.0", "v0.5.0"),
            VersionSkew::MinorSkew
        );
        assert_eq!(
            classify_version_skew("0.7.0", "1.0.0"),
            VersionSkew::MajorSkew
        );
        assert_eq!(
            classify_version_skew("0.7.0", "dev-build"),
            VersionSkew::Unknown
        );

        assert!(format_version_skew_warning("node-a", "0.7.0", "0.7.1").is_none());
        let warn = format_version_skew_warning("node-old", "0.7.0", "0.5.0")
            .expect("minor skew must warn");
        assert!(warn.contains("node-old"));
        assert!(warn.contains("minor_skew"));

        let rows = vec![
            StatusRow {
                node: "node-same".to_string(),
                status: "online".to_string(),
                os: "linux".to_string(),
                provider: "-".to_string(),
                mode: "-".to_string(),
                transport: "http".to_string(),
                version: "0.7.0".to_string(),
                busy_queue: "idle/0".to_string(),
                latency: "5ms".to_string(),
                projects: "-".to_string(),
                workspaces: "-".to_string(),
            },
            StatusRow {
                node: "node-patch".to_string(),
                status: "online".to_string(),
                os: "linux".to_string(),
                provider: "-".to_string(),
                mode: "-".to_string(),
                transport: "http".to_string(),
                version: "0.7.3".to_string(),
                busy_queue: "idle/0".to_string(),
                latency: "5ms".to_string(),
                projects: "-".to_string(),
                workspaces: "-".to_string(),
            },
            StatusRow {
                node: "node-old".to_string(),
                status: "online".to_string(),
                os: "macos".to_string(),
                provider: "-".to_string(),
                mode: "-".to_string(),
                transport: "http".to_string(),
                version: "0.5.0".to_string(),
                busy_queue: "idle/0".to_string(),
                latency: "10ms".to_string(),
                projects: "-".to_string(),
                workspaces: "-".to_string(),
            },
            StatusRow {
                node: "node-off".to_string(),
                status: "offline".to_string(),
                os: "-".to_string(),
                provider: "-".to_string(),
                mode: "-".to_string(),
                transport: "-".to_string(),
                version: "0.1.0".to_string(),
                busy_queue: "-".to_string(),
                latency: "-".to_string(),
                projects: "-".to_string(),
                workspaces: "-".to_string(),
            },
        ];
        let banner = format_status_skew_banner(&rows, "0.7.0").expect("should warn on node-old");
        assert!(banner.contains("node-old=0.5.0"), "banner={banner}");
        assert!(!banner.contains("node-same"));
        assert!(!banner.contains("node-patch"));
        assert!(!banner.contains("node-off"));

        // Verify project_report embeds `version_skew`.
        let card = AgentCard {
            name: "node-old".to_string(),
            description: "old".to_string(),
            url: "http://127.0.0.1:9101".to_string(),
            version: "0.5.0".to_string(),
            default_input_modes: vec!["text".to_string()],
            default_output_modes: vec!["text".to_string()],
            capabilities: AgentCapabilities {
                project_aware_dispatch: true,
                ..Default::default()
            },
            skills: vec![],
            runtime: None,
        };
        let proj = crate::a2a::ProjectRef {
            id: "id-erp".to_string(),
            name: "erp".to_string(),
            default: true,
            capabilities: vec![],
        };
        let report = project_report("node-old", &card, &proj);
        assert_eq!(report["version_skew"], "minor_skew");
    }

    #[test]
    fn cli_parses_claude_codex_gemini_modes_and_model() {
        for (mode_str, expected_provider) in [
            ("claude", "claude"),
            ("codex", "codex"),
            ("gemini", "gemini"),
        ] {
            let cli = Cli::try_parse_from([
                "a2a",
                "serve",
                "--mode",
                mode_str,
                "--model",
                "test-model-1",
            ])
            .expect("CLI parse must succeed");
            match cli.command {
                Commands::Serve(s) => {
                    assert_eq!(s.mode.as_str(), expected_provider);
                    assert_eq!(s.model.as_deref(), Some("test-model-1"));
                }
                _ => panic!("expected Serve"),
            }
        }
    }

    #[test]
    fn cli_parses_shutdown_grace_secs() {
        let default_cli = Cli::try_parse_from(["a2a", "serve"]).unwrap();
        match default_cli.command {
            Commands::Serve(s) => assert_eq!(s.shutdown_grace_secs, 30),
            _ => panic!("expected Serve"),
        }
        let custom_cli =
            Cli::try_parse_from(["a2a", "serve", "--shutdown-grace-secs", "5"]).unwrap();
        match custom_cli.command {
            Commands::Serve(s) => assert_eq!(s.shutdown_grace_secs, 5),
            _ => panic!("expected Serve"),
        }
    }

    #[test]
    fn cli_parses_send_auto_providers_and_fallback() {
        let cli = Cli::try_parse_from([
            "a2a",
            "send",
            "erp@auto",
            "inspect auth",
            "--providers",
            "claude,codex",
            "--mode",
            "plan",
            "--fallback",
            "--dry-run",
        ])
        .expect("CLI parse must succeed");
        match cli.command {
            Commands::Send {
                agent_id,
                providers,
                fallback,
                dry_run,
                execution_mode,
                ..
            } => {
                let (agent, project) = coerce_send_target(&agent_id, None).unwrap();
                assert_eq!(agent, "auto");
                assert_eq!(project.as_deref(), Some("erp"));
                assert_eq!(providers, vec!["claude", "codex"]);
                assert!(fallback);
                assert!(dry_run);
                assert_eq!(execution_mode, Some(adapters::ExecutionMode::Plan));
            }
            _ => panic!("expected Send"),
        }
    }

    #[test]
    fn cli_parses_max_body_bytes_and_rate_limit_rpm() {
        let default_cli = Cli::try_parse_from(["a2a", "serve"]).unwrap();
        match default_cli.command {
            Commands::Serve(s) => {
                assert_eq!(s.max_body_bytes, 2 * 1024 * 1024);
                assert_eq!(s.rate_limit_rpm, 120);
            }
            _ => panic!("expected Serve"),
        }
        let custom_cli = Cli::try_parse_from([
            "a2a",
            "serve",
            "--max-body-bytes",
            "65536",
            "--rate-limit-rpm",
            "0",
        ])
        .unwrap();
        match custom_cli.command {
            Commands::Serve(s) => {
                assert_eq!(s.max_body_bytes, 65536);
                assert_eq!(s.rate_limit_rpm, 0);
            }
            _ => panic!("expected Serve"),
        }
    }

    #[test]
    fn cli_parses_patch_check_and_apply() {
        let default_cli = Cli::try_parse_from(["a2a", "patch", "codex-1", "task-42"]).unwrap();
        match default_cli.command {
            Commands::Patch {
                agent_id,
                task_id,
                apply,
                allow_dirty,
                allow_binary,
                allow_gitmodules,
                ..
            } => {
                assert_eq!(agent_id, "codex-1");
                assert_eq!(task_id, "task-42");
                assert!(!apply);
                assert!(!allow_dirty);
                assert!(!allow_binary);
                assert!(!allow_gitmodules);
            }
            _ => panic!("expected Patch"),
        }
        let apply_cli = Cli::try_parse_from([
            "a2a",
            "patch",
            "codex-1",
            "task-42",
            "--apply",
            "--allow-dirty",
            "--allow-binary",
            "--allow-gitmodules",
            "--json",
        ])
        .unwrap();
        match apply_cli.command {
            Commands::Patch {
                apply,
                allow_dirty,
                allow_binary,
                allow_gitmodules,
                json,
                ..
            } => {
                assert!(apply);
                assert!(allow_dirty);
                assert!(allow_binary);
                assert!(allow_gitmodules);
                assert!(json);
            }
            _ => panic!("expected Patch"),
        }
    }

    #[tokio::test]
    async fn fleet_doctor_reports_readyz_provider_skew_and_skips_pending_without_tokens() {
        use axum::{Json, Router, routing::get};

        let dir = std::env::temp_dir().join(format!(
            "a2a-fleet-doctor-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let card = serde_json::json!({
            "name": "claude-node",
            "description": "worker",
            "url": "http://127.0.0.1:0/",
            "version": env!("CARGO_PKG_VERSION"),
            "defaultInputModes": ["text"],
            "defaultOutputModes": ["text"],
            "capabilities": {
                "streaming": true,
                "pushNotifications": false,
                "projectAwareDispatch": true,
                "provider": "claude",
                "supportedModes": ["plan", "safe-auto"],
                "maxPermissionMode": "safe-auto"
            },
            "skills": []
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/.well-known/agent.json",
                get(move || async move { Json(card.clone()) }),
            )
            .route(
                "/readyz",
                get(|| async { Json(serde_json::json!({ "status": "ready" })) }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg_path = dir.join("agents.local.json");
        let secret = "super-secret-bearer-token-xyz";
        let reg = AgentRegistry {
            schema_version: 1,
            ca_cert: None,
            agents: vec![
                AgentEntry {
                    id: "approved-1".to_string(),
                    role: "claude".to_string(),
                    url: format!("http://{addr}"),
                    token: Some(secret.to_string()),
                    token_file: None,
                    token_env: None,
                    pending: false,
                    source_dir: None,
                    extra: std::collections::BTreeMap::new(),
                },
                AgentEntry {
                    id: "pending-1".to_string(),
                    role: "codex".to_string(),
                    url: "http://127.0.0.1:1".to_string(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: true,
                    source_dir: None,
                    extra: std::collections::BTreeMap::new(),
                },
            ],
            extra: std::collections::BTreeMap::new(),
            source_dir: None,
        };
        reg.save_atomic(&cfg_path).unwrap();

        let report = collect_fleet_doctor_report(&cfg_path, None, false)
            .await
            .expect("fleet doctor report");
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(
            !serialized.contains(secret),
            "bearer token must never appear in report"
        );
        assert_eq!(report["approved_peers"].as_array().unwrap().len(), 1);
        assert_eq!(report["approved_peers"][0]["id"], "approved-1");
        assert_eq!(report["approved_peers"][0]["ready"], true);
        assert_eq!(report["approved_peers"][0]["provider"], "claude");
        assert_eq!(
            report["approved_peers"][0]["max_permission_mode"],
            "safe-auto"
        );
        assert_eq!(report["approved_peers"][0]["version_skew"], "same");
        assert_eq!(report["pending_peers"].as_array().unwrap().len(), 1);
        assert_eq!(report["pending_peers"][0]["id"], "pending-1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalog_report_includes_version_skew() {
        let card = AgentCard {
            name: "n".to_string(),
            description: "d".to_string(),
            url: "http://127.0.0.1:1/".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            default_input_modes: vec![],
            default_output_modes: vec![],
            capabilities: AgentCapabilities::default(),
            skills: vec![],
            runtime: None,
        };
        let rep = catalog_report("n1", &card);
        assert_eq!(rep["version_skew"], "same");
    }

    #[test]
    fn send_cli_flags_parse_watch_patch_and_tasks_filters() {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                use clap::CommandFactory;
                let send_matches = Cli::command()
                    .try_get_matches_from([
                        "a2a", "send", "erp@auto", "fix bug", "--watch", "--patch", "--json",
                    ])
                    .expect("send --watch --patch --json must parse");
                let send_sub = send_matches.subcommand_matches("send").unwrap();
                assert!(send_sub.get_flag("watch"));
                assert!(send_sub.get_flag("patch"));
                assert!(send_sub.get_flag("json"));

                let tasks_matches = Cli::command()
                    .try_get_matches_from([
                        "a2a",
                        "tasks",
                        "all",
                        "--project",
                        "erp",
                        "--state",
                        "completed",
                        "--json",
                    ])
                    .expect("tasks all --project --state --json must parse");
                let tasks_sub = tasks_matches.subcommand_matches("tasks").unwrap();
                assert_eq!(
                    tasks_sub.get_one::<String>("agent_id").map(String::as_str),
                    Some("all")
                );
                assert_eq!(
                    tasks_sub.get_one::<String>("project").map(String::as_str),
                    Some("erp")
                );
                assert_eq!(
                    tasks_sub.get_one::<String>("state").map(String::as_str),
                    Some("completed")
                );
                assert!(tasks_sub.get_flag("json"));

                let table = render_status_table(&[awaiting_approval_status_row("pending-1")]);
                assert!(table.contains("PROVIDER"));
                assert!(table.contains("MODE"));
                assert!(table.contains("TRANSPORT"));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn service_serve_args_omits_opencode_flags_for_claude_and_forwards_parity_flags() {
        let workspace = PathBuf::from("/workspace/a2a");
        let opts = ServiceServeOptions {
            permission_mode: Some(adapters::ExecutionMode::SafeAuto),
            model: Some("claude-sonnet-4".to_string()),
            extra_args: vec!["--verbose".to_string()],
            exec_plan_cmd: Some("echo plan".to_string()),
            max_concurrency: Some(4),
            shutdown_grace_secs: Some(20),
            bind: Some("127.0.0.1".to_string()),
            port: Some(9200),
        };
        let args = service_serve_args_with_opts(
            "claude-1",
            BackendMode::Claude,
            &workspace,
            &[],
            false,
            false,
            None,
            Some(std::path::Path::new("C:/secrets/claude.token")),
            OpenCodeBackend::Auto,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            &opts,
        );
        assert!(!args.contains(&"--opencode-backend".to_string()));
        assert!(!args.contains(&"--auto-start-opencode".to_string()));
        assert!(
            args.windows(2)
                .any(|w| w == ["--permission-mode", "safe-auto"])
        );
        assert!(args.windows(2).any(|w| w == ["--model", "claude-sonnet-4"]));
        assert!(args.windows(2).any(|w| w == ["--extra-args", "--verbose"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--exec-plan-cmd", "echo plan"])
        );
        assert!(args.windows(2).any(|w| w == ["--max-concurrency", "4"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--shutdown-grace-secs", "20"])
        );
        assert!(args.windows(2).any(|w| w == ["--bind", "127.0.0.1"]));
        assert!(args.windows(2).any(|w| w == ["--port", "9200"]));
    }

    #[test]
    fn setup_mcp_supports_claude_and_generic_targets_and_systemd_has_kill_mode() {
        let dir = std::env::temp_dir().join(format!("a2a-mcp-targets-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("a2a");
        let cfg = dir.join("agents.local.json");
        let claude_out = dir.join("claude_mcp.json");
        let generic_out = dir.join("mcp_stdio.json");

        let claude_doc = write_mcp_config(McpTarget::Claude, &exe, &cfg, &claude_out).unwrap();
        assert_eq!(
            claude_doc["mcpServers"]["a2a"]["args"],
            serde_json::json!(["mcp", "--config", cfg.display().to_string()])
        );
        let generic_doc = write_mcp_config(McpTarget::Generic, &exe, &cfg, &generic_out).unwrap();
        assert_eq!(generic_doc["mcpServers"]["a2a"]["type"], "stdio");

        let unit = render_systemd_unit("node-1", &exe, &dir, &["serve".to_string()]);
        assert!(unit.contains("KillMode=process"));
        assert!(unit.contains("TimeoutStopSec=35"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_rotate_iroh_cli_parses_and_plaintext_non_loopback_detects_hosts() {
        let cli = Cli::try_parse_from([
            "a2a",
            "key",
            "rotate-iroh",
            "--name",
            "agy-1",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Commands::Key {
                action:
                    KeyAction::RotateIroh {
                        iroh_key,
                        name,
                        json,
                    },
            } => {
                assert!(iroh_key.is_none());
                assert_eq!(name.as_deref(), Some("agy-1"));
                assert!(json);
            }
            _ => panic!("expected Commands::Key"),
        }

        assert!(!is_plaintext_non_loopback_http("http://127.0.0.1:9101"));
        assert!(!is_plaintext_non_loopback_http("http://localhost:9101"));
        assert!(!is_plaintext_non_loopback_http("http://[::1]:9101"));
        assert!(!is_plaintext_non_loopback_http("https://192.168.1.10:9101"));
        assert!(is_plaintext_non_loopback_http("http://192.168.1.10:9101"));
        assert!(is_plaintext_non_loopback_http("http://peer.internal:9101"));
    }

    #[tokio::test]
    async fn fleet_doctor_surfaces_insecure_and_plaintext_http_security_warnings() {
        let dir = std::env::temp_dir().join(format!("a2a-fleet-sec-warn-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("agents.local.json");
        let cfg = serde_json::json!({
            "schema_version": 1,
            "agents": [{
                "id": "lan-peer",
                "role": "worker",
                "url": "http://192.0.2.10:9101",
                "token": "tok-1"
            }]
        });
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

        let report = collect_fleet_doctor_report(&cfg_path, None, true)
            .await
            .unwrap();
        let warnings = report["security_warnings"].as_array().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.as_str().unwrap_or("").contains("--insecure")),
            "expected --insecure warning, got {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.as_str().unwrap_or("").contains("plaintext http://")),
            "expected plaintext http:// warning, got {warnings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
