pub mod claude;
pub mod codex;
pub mod exec;
pub mod gemini;
pub mod runner;

#[allow(unused_imports)]
pub use runner::{
    NdjsonChildRunner, RateLimitedError, RawLineParser, RunOutcome, StreamEvent, StreamParser,
};

use anyhow::{Context, Result, anyhow};
use clap::ValueEnum;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
#[cfg(test)]
use tokio::io::{AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

/// Minimum spacing between two live worker progress deltas (1 per 500 ms).
pub const PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(500);

/// Maximum size of one live worker progress chunk forwarded to the server.
pub const PROGRESS_CHUNK_MAX_BYTES: usize = 2 * 1024;

/// Upper bound on retained raw stdout used as the final answer (8 MiB).
pub(crate) const MAX_STREAMED_STDOUT_BYTES: usize = 8 * 1024 * 1024;

/// Upper bound on retained raw stderr kept for error details (64 KiB).
pub(crate) const MAX_STREAMED_STDERR_BYTES: usize = 64 * 1024;

/// Execution permission ceiling / per-task mode ordered monotonically:
/// `Plan < SafeAuto < Yolo`.
///
/// The server configures a maximum ceiling (`--permission-mode`, default `yolo` for
/// backward compatibility). Remote callers may request the same or a stricter mode via
/// `configuration.mode`, and MUST NEVER escalate above the server ceiling.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionMode {
    /// Read-only planning / review / analysis (no workspace file writes or mutating shell).
    Plan,
    /// Workspace-scoped edits and safe commands; blocks destructive / bypass-all flags.
    SafeAuto,
    /// Full autonomous execution (current default behavior for backward compatibility).
    #[default]
    Yolo,
}

impl ExecutionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::SafeAuto => "safe-auto",
            Self::Yolo => "yolo",
        }
    }

    /// Monotonic privilege rank (`Plan = 0 < SafeAuto = 1 < Yolo = 2`).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Plan => 0,
            Self::SafeAuto => 1,
            Self::Yolo => 2,
        }
    }

    /// Returns `true` when `self` requires strictly higher privileges than `ceiling`.
    pub const fn exceeds(self, ceiling: Self) -> bool {
        self.rank() > ceiling.rank()
    }

    /// Parse a wire-level execution mode string (`"plan"`, `"safe-auto"`, `"yolo"`).
    pub fn parse_mode(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "plan" => Ok(Self::Plan),
            "safe-auto" | "safe_auto" => Ok(Self::SafeAuto),
            "yolo" => Ok(Self::Yolo),
            other => Err(anyhow!(
                "invalid execution mode `{other}` (expected one of: plan, safe-auto, yolo)"
            )),
        }
    }
}

/// Optional token / cost telemetry captured from a provider's structured stream.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TaskUsage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
}

impl TaskUsage {
    /// Format a compact, single-line telemetry summary (returns `None` if all fields are empty).
    pub fn format_summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(p) = self.provider.as_deref().filter(|s| !s.is_empty()) {
            parts.push(format!("provider={p}"));
        }
        if let Some(m) = self.model.as_deref().filter(|s| !s.is_empty()) {
            parts.push(format!("model={m}"));
        }
        if let Some(in_tok) = self.input_tokens {
            parts.push(format!("in={in_tok}"));
        }
        if let Some(out_tok) = self.output_tokens {
            parts.push(format!("out={out_tok}"));
        }
        if let Some(cost) = self.cost_usd {
            parts.push(format!("cost=${cost:.4}"));
        }
        if parts.is_empty() {
            None
        } else {
            Some(format!("[usage: {}]", parts.join(" ")))
        }
    }
}

/// Return the longest valid UTF-8 prefix of `s` whose byte length is at most `max_bytes`.
pub(crate) fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum OpenCodeBackend {
    /// Auto-detect: prefer OpenCode v2 (`opencode run`) if available, else v1 HTTP (`opencode serve`)
    Auto,
    /// OpenCode v2 CLI (`opencode run --auto`, attaches to running `opencode service` in workspace)
    V2,
    /// OpenCode v1 HTTP API (`opencode serve` at `--opencode-url`)
    V1,
}

#[derive(Debug, Clone)]
pub enum BackendAdapter {
    Mock {
        name: String,
        workspace: PathBuf,
    },
    OpenCode {
        name: String,
        workspace: PathBuf,
        backend: OpenCodeBackend,
        session_mode: String,
        opencode_url: String,
        username: String,
        password: Option<String>,
        model: Option<String>,
        timeout_secs: u64,
        /// Kill the worker after this many seconds with no stdout/stderr line (0 = disabled).
        idle_timeout_secs: u64,
        client: Client,
    },
    Antigravity {
        name: String,
        workspace: PathBuf,
        exec_cmd: String,
        timeout_secs: u64,
        /// Kill the worker after this many seconds with no stdout/stderr line (0 = disabled).
        idle_timeout_secs: u64,
    },
    /// Generic provider-agnostic CLI adapter (`--mode exec`): strict argv-only execution
    /// with optional `--exec-plan-cmd` for read-only `plan` mode and `--extra-args`.
    Exec {
        name: String,
        workspace: PathBuf,
        exec_cmd: String,
        exec_plan_cmd: Option<String>,
        extra_args: Vec<String>,
        timeout_secs: u64,
        /// Kill the worker after this many seconds with no stdout/stderr line (0 = disabled).
        idle_timeout_secs: u64,
    },
    Claude {
        name: String,
        workspace: PathBuf,
        model: Option<String>,
        extra_args: Vec<String>,
        timeout_secs: u64,
        idle_timeout_secs: u64,
    },
    Codex {
        name: String,
        workspace: PathBuf,
        model: Option<String>,
        extra_args: Vec<String>,
        timeout_secs: u64,
        idle_timeout_secs: u64,
    },
    Gemini {
        name: String,
        workspace: PathBuf,
        model: Option<String>,
        extra_args: Vec<String>,
        timeout_secs: u64,
        idle_timeout_secs: u64,
    },
}

impl BackendAdapter {
    /// Maximum per-task wall-clock timeout configured on this adapter (`300s` for `Mock`).
    pub fn timeout_secs(&self) -> u64 {
        match self {
            Self::Mock { .. } => 300,
            Self::OpenCode { timeout_secs, .. }
            | Self::Antigravity { timeout_secs, .. }
            | Self::Exec { timeout_secs, .. }
            | Self::Claude { timeout_secs, .. }
            | Self::Codex { timeout_secs, .. }
            | Self::Gemini { timeout_secs, .. } => *timeout_secs,
        }
    }

    pub fn workspace(&self) -> &Path {
        match self {
            Self::Mock { workspace, .. }
            | Self::OpenCode { workspace, .. }
            | Self::Antigravity { workspace, .. }
            | Self::Exec { workspace, .. }
            | Self::Claude { workspace, .. }
            | Self::Codex { workspace, .. }
            | Self::Gemini { workspace, .. } => workspace,
        }
    }

    /// Short canonical provider identifier advertised in `AgentCard.capabilities.provider`.
    pub fn provider_name(&self) -> &'static str {
        match self {
            Self::Mock { .. } => "mock",
            Self::OpenCode { .. } => "opencode",
            Self::Antigravity { .. } => "antigravity",
            Self::Exec { .. } => "exec",
            Self::Claude { .. } => "claude",
            Self::Codex { .. } => "codex",
            Self::Gemini { .. } => "gemini",
        }
    }

    /// Execution modes natively supported by this adapter before applying the server ceiling.
    ///
    /// Security rule (fail-closed): `--mode exec` omits `Plan` unless `--exec-plan-cmd` is
    /// configured; `Antigravity` and `OpenCode::V1` do not expose a verified read-only flag
    /// so they omit `Plan` as well.
    pub fn supported_modes(&self) -> Vec<ExecutionMode> {
        match self {
            Self::Mock { .. } | Self::Claude { .. } | Self::Codex { .. } | Self::Gemini { .. } => {
                vec![
                    ExecutionMode::Plan,
                    ExecutionMode::SafeAuto,
                    ExecutionMode::Yolo,
                ]
            }
            Self::OpenCode {
                backend: OpenCodeBackend::V2,
                ..
            } => vec![
                ExecutionMode::Plan,
                ExecutionMode::SafeAuto,
                ExecutionMode::Yolo,
            ],
            Self::OpenCode { .. } => vec![ExecutionMode::SafeAuto, ExecutionMode::Yolo],
            Self::Antigravity { .. } => vec![ExecutionMode::SafeAuto, ExecutionMode::Yolo],
            Self::Exec { exec_plan_cmd, .. } => {
                let has_plan = exec_plan_cmd
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                if has_plan {
                    vec![
                        ExecutionMode::Plan,
                        ExecutionMode::SafeAuto,
                        ExecutionMode::Yolo,
                    ]
                } else {
                    vec![ExecutionMode::SafeAuto, ExecutionMode::Yolo]
                }
            }
        }
    }

    /// Modes advertised in `AgentCard.capabilities.supported_modes`: the intersection of
    /// adapter support and `mode <= ceiling`.
    pub fn advertised_modes(&self, ceiling: ExecutionMode) -> Vec<ExecutionMode> {
        self.supported_modes()
            .into_iter()
            .filter(|m| !m.exceeds(ceiling))
            .collect()
    }

    /// Validate a requested execution mode against both the server's `ceiling` and this
    /// adapter's native capabilities. Returns `Ok(effective_mode)` or an actionable error.
    pub fn validate_execution_mode(
        &self,
        requested: Option<ExecutionMode>,
        ceiling: ExecutionMode,
    ) -> Result<ExecutionMode> {
        let effective = requested.unwrap_or(ceiling);
        if effective.exceeds(ceiling) {
            return Err(anyhow!(
                "requested execution mode `{}` exceeds server permission ceiling `{}`",
                effective.as_str(),
                ceiling.as_str()
            ));
        }
        if !self.supported_modes().contains(&effective) {
            return Err(anyhow!(
                "provider `{}` does not support execution mode `{}` (supported: {})",
                self.provider_name(),
                effective.as_str(),
                self.supported_modes()
                    .iter()
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        Ok(effective)
    }

    /// Whether this adapter can actually run a task in a per-task workspace.
    /// OpenCode v1 (and an unresolved `Auto` that could fall back to v1) drives a
    /// shared `opencode serve` and cannot, so the Agent Card must not advertise
    /// project-aware dispatch for it.
    pub fn supports_project_dispatch(&self) -> bool {
        match self {
            Self::OpenCode { backend, .. } => matches!(backend, OpenCodeBackend::V2),
            Self::Mock { .. }
            | Self::Antigravity { .. }
            | Self::Exec { .. }
            | Self::Claude { .. }
            | Self::Codex { .. }
            | Self::Gemini { .. } => true,
        }
    }

    /// Whether this adapter supports resuming an existing session via `configuration.sessionId`.
    pub fn supports_session_resume(&self) -> bool {
        matches!(
            self,
            Self::OpenCode { .. } | Self::Claude { .. } | Self::Codex { .. } | Self::Gemini { .. }
        )
    }

    /// Convenience wrapper kept for callers that do not need live progress output.
    #[allow(dead_code)]
    pub async fn run_prompt(&self, prompt: &str) -> Result<String> {
        self.run_prompt_with_progress(prompt, None, None, None, None)
            .await
    }

    /// Backward-compatible wrapper that runs with [`ExecutionMode::Yolo`].
    #[allow(clippy::too_many_arguments)]
    pub async fn run_prompt_with_progress(
        &self,
        prompt: &str,
        progress_tx: Option<mpsc::Sender<String>>,
        workspace_override: Option<&Path>,
        session_override: Option<&str>,
        session_capture: Option<mpsc::UnboundedSender<String>>,
    ) -> Result<String> {
        self.run_prompt_with_mode(
            prompt,
            ExecutionMode::Yolo,
            progress_tx,
            workspace_override,
            session_override,
            session_capture,
        )
        .await
    }

    /// Run `prompt` under an already-validated [`ExecutionMode`], forwarding throttled
    /// live output chunks through `progress_tx` when set.
    ///
    /// `workspace_override` runs the child in a per-task workspace (or git worktree) instead of
    /// the adapter's configured workspace, and `session_override` forces an explicit OpenCode
    /// session id. `session_capture` receives the OpenCode session id as soon as it is known
    /// (first `step_start` event on v2, resolved session on v1) so the server can persist it on
    /// the `Task` without mutating `ServerState`.
    ///
    /// Adapters that cannot stream (mock, HTTP v1) simply ignore the sender.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_prompt_with_mode(
        &self,
        prompt: &str,
        mode: ExecutionMode,
        progress_tx: Option<mpsc::Sender<String>>,
        workspace_override: Option<&Path>,
        session_override: Option<&str>,
        session_capture: Option<mpsc::UnboundedSender<String>>,
    ) -> Result<String> {
        let outcome = self
            .run_prompt_outcome_with_mode(
                prompt,
                mode,
                progress_tx,
                workspace_override,
                session_override,
                session_capture,
            )
            .await?;
        Ok(outcome.output)
    }

    /// Run `prompt` under an already-validated [`ExecutionMode`] and return the full
    /// [`RunOutcome`] (text output, optional [`TaskUsage`], captured `session_id`, and
    /// `rate_limited` signal).
    #[allow(clippy::too_many_arguments)]
    pub async fn run_prompt_outcome_with_mode(
        &self,
        prompt: &str,
        mode: ExecutionMode,
        progress_tx: Option<mpsc::Sender<String>>,
        workspace_override: Option<&Path>,
        session_override: Option<&str>,
        session_capture: Option<mpsc::UnboundedSender<String>>,
    ) -> Result<RunOutcome> {
        let effective_timeout = |configured: u64| {
            TASK_TIMEOUT_OVERRIDE
                .try_with(|cap| (*cap).min(configured).max(1))
                .unwrap_or(configured)
        };
        let plain = |output: String| RunOutcome {
            output,
            usage: None,
            session_id: None,
            rate_limited: false,
        };
        match self {
            Self::Mock { name, workspace } => {
                let effective_workspace = workspace_override.unwrap_or(workspace);
                if let Some(tx) = progress_tx.as_ref() {
                    let _ = tx.send(format!("[{name}] mock: starting")).await;
                    let _ = tx.send(format!("[{name}] mock: working")).await;
                }
                let host = std::env::var("HOSTNAME")
                    .or_else(|_| std::env::var("COMPUTERNAME"))
                    .or_else(|_| std::env::var("USER"))
                    .or_else(|_| std::env::var("USERNAME"))
                    .unwrap_or_else(|_| "local".to_string());
                Ok(plain(format!(
                    "[{name} | MOCK on {host}] Workspace `{}` received: {prompt}",
                    effective_workspace.display()
                )))
            }
            Self::OpenCode {
                name,
                workspace,
                backend,
                session_mode,
                opencode_url,
                username,
                password,
                model,
                timeout_secs,
                idle_timeout_secs,
                client,
            } => {
                let effective_workspace = workspace_override.unwrap_or(workspace);
                let effective_session = session_override
                    .map(str::trim)
                    .filter(|session| !session.is_empty())
                    .unwrap_or(session_mode);
                let effective = resolve_opencode_backend(*backend).await;
                let timeout = effective_timeout(*timeout_secs);
                match effective {
                    OpenCodeBackend::V2 => {
                        run_opencode_v2(
                            name,
                            effective_workspace,
                            effective_session,
                            opencode_url,
                            username,
                            password.as_deref(),
                            model.as_deref(),
                            mode,
                            timeout,
                            *idle_timeout_secs,
                            prompt,
                            progress_tx,
                            session_capture,
                        )
                        .await
                    }
                    OpenCodeBackend::V1 | OpenCodeBackend::Auto => {
                        if mode == ExecutionMode::Plan {
                            return Err(anyhow!(
                                "opencode v1 backend does not support read-only `plan` mode; upgrade to opencode v2 or request `safe-auto`/`yolo`"
                            ));
                        }
                        if let Some(requested) = workspace_override
                            && !same_execution_path(requested, workspace)
                        {
                            return Err(anyhow!(
                                "opencode v1 backend cannot honor a per-task workspace/project (requested `{}`, server runs in `{}`); upgrade to opencode v2 or omit the project selector",
                                requested.display(),
                                workspace.display()
                            ));
                        }
                        run_opencode_v1_ex(
                            client,
                            name,
                            opencode_url,
                            username,
                            password.as_deref(),
                            effective_session,
                            timeout,
                            prompt,
                            session_capture,
                        )
                        .await
                        .map(plain)
                    }
                }
            }
            Self::Antigravity {
                name,
                workspace,
                exec_cmd,
                timeout_secs,
                idle_timeout_secs,
            } => {
                if mode == ExecutionMode::Plan {
                    return Err(anyhow!(
                        "[{name}] antigravity backend does not support read-only `plan` mode"
                    ));
                }
                let effective_workspace = workspace_override.unwrap_or(workspace);
                run_antigravity_cli_outcome(
                    name,
                    effective_workspace,
                    exec_cmd,
                    effective_timeout(*timeout_secs),
                    *idle_timeout_secs,
                    prompt,
                    progress_tx,
                )
                .await
            }
            Self::Exec {
                name,
                workspace,
                exec_cmd,
                exec_plan_cmd,
                extra_args,
                timeout_secs,
                idle_timeout_secs,
            } => {
                validate_extra_args(mode, extra_args)?;
                let effective_workspace = workspace_override.unwrap_or(workspace);
                let mut outcome = exec::run_exec_cli(
                    name,
                    effective_workspace,
                    mode,
                    exec_cmd,
                    exec_plan_cmd.as_deref(),
                    extra_args,
                    effective_timeout(*timeout_secs),
                    *idle_timeout_secs,
                    prompt,
                    progress_tx,
                )
                .await?;
                if outcome.output.is_empty() {
                    outcome.output = format!("[{name}] Completed with empty output.");
                }
                Ok(outcome)
            }
            Self::Claude {
                name,
                workspace,
                model,
                extra_args,
                timeout_secs,
                idle_timeout_secs,
            } => {
                validate_extra_args(mode, extra_args)?;
                let effective_workspace = workspace_override.unwrap_or(workspace);
                let mut outcome = claude::run_claude_cli(
                    name,
                    effective_workspace,
                    mode,
                    model.as_deref(),
                    session_override,
                    extra_args,
                    effective_timeout(*timeout_secs),
                    *idle_timeout_secs,
                    prompt,
                    progress_tx,
                    session_capture,
                )
                .await?;
                if outcome.output.is_empty() {
                    outcome.output = format!("[{name}] Completed with empty output.");
                }
                Ok(outcome)
            }
            Self::Codex {
                name,
                workspace,
                model,
                extra_args,
                timeout_secs,
                idle_timeout_secs,
            } => {
                validate_extra_args(mode, extra_args)?;
                let effective_workspace = workspace_override.unwrap_or(workspace);
                let mut outcome = codex::run_codex_cli(
                    name,
                    effective_workspace,
                    mode,
                    model.as_deref(),
                    session_override,
                    extra_args,
                    effective_timeout(*timeout_secs),
                    *idle_timeout_secs,
                    prompt,
                    progress_tx,
                    session_capture,
                )
                .await?;
                if outcome.output.is_empty() {
                    outcome.output = format!("[{name}] Completed with empty output.");
                }
                Ok(outcome)
            }
            Self::Gemini {
                name,
                workspace,
                model,
                extra_args,
                timeout_secs,
                idle_timeout_secs,
            } => {
                validate_extra_args(mode, extra_args)?;
                let effective_workspace = workspace_override.unwrap_or(workspace);
                let mut outcome = gemini::run_gemini_cli(
                    name,
                    effective_workspace,
                    mode,
                    model.as_deref(),
                    session_override,
                    extra_args,
                    effective_timeout(*timeout_secs),
                    *idle_timeout_secs,
                    prompt,
                    progress_tx,
                    session_capture,
                )
                .await?;
                if outcome.output.is_empty() {
                    outcome.output = format!("[{name}] Completed with empty output.");
                }
                Ok(outcome)
            }
        }
    }
}

/// Sliding-window throttle + byte clamp for live worker output.
#[derive(Debug)]
pub struct ProgressThrottle {
    last_emit: Option<Instant>,
    min_interval: Duration,
}

impl Default for ProgressThrottle {
    fn default() -> Self {
        Self::new()
    }
}

impl ProgressThrottle {
    pub fn new() -> Self {
        Self {
            last_emit: None,
            min_interval: PROGRESS_MIN_INTERVAL,
        }
    }

    /// Throttle with an explicit interval (tests / callers wanting a tighter budget).
    #[allow(dead_code)]
    pub fn with_interval(min_interval: Duration) -> Self {
        Self {
            last_emit: None,
            min_interval,
        }
    }

    /// `true` when a new delta may be emitted at `now` (first call always passes).
    pub fn allow(&mut self, now: Instant) -> bool {
        match self.last_emit {
            Some(last) if now.duration_since(last) < self.min_interval => false,
            _ => {
                self.last_emit = Some(now);
                true
            }
        }
    }

    /// Truncate `text` to [`PROGRESS_CHUNK_MAX_BYTES`] on a UTF-8 boundary.
    pub fn clamp_chunk(text: &str) -> String {
        if text.len() <= PROGRESS_CHUNK_MAX_BYTES {
            return text.to_string();
        }
        let mut end = PROGRESS_CHUNK_MAX_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &text[..end])
    }

    /// Emit a clamped chunk if the throttle window allows it right now.
    pub fn push(&mut self, text: &str) -> Option<String> {
        if self.allow(Instant::now()) {
            Some(Self::clamp_chunk(text))
        } else {
            None
        }
    }
}

/// Best-effort text extraction from one `opencode run --format json` NDJSON event.
///
/// Recognises the shapes emitted by current OpenCode builds (`text`, `part.text`,
/// `properties.text`, `message.text`, `parts[].text`) and returns `None` for events
/// that carry no assistant text (tool calls, step markers, …).
pub fn extract_opencode_event_text(value: &Value) -> Option<String> {
    fn non_empty(text: Option<&str>) -> Option<String> {
        text.map(str::trim)
            .filter(|t| !t.is_empty())
            .map(ToString::to_string)
    }

    if let Some(text) = non_empty(value.get("text").and_then(Value::as_str)) {
        return Some(text);
    }
    for path in [
        ["part", "text"],
        ["properties", "text"],
        ["message", "text"],
    ] {
        if let Some(text) = non_empty(
            value
                .get(path[0])
                .and_then(|v| v.get(path[1]))
                .and_then(Value::as_str),
        ) {
            return Some(text);
        }
    }
    if let Some(parts) = value.get("parts").and_then(Value::as_array) {
        let joined = parts
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if !joined.is_empty() {
            return Some(joined);
        }
    }
    None
}

/// One parsed OpenCode v2 `--format json` NDJSON event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenCodeEvent {
    /// Assistant answer text (accumulated into the final output).
    Text(String),
    /// Compact structured activity line (tool use, step markers, token/cost summary).
    Activity(String),
}

/// Stateful parser for the OpenCode v2 structured event stream.
///
/// Recognises `step_start`, `tool_use`, `step_finish`, and `text` events (both the
/// underscore and hyphen spellings) and falls back to legacy text extraction for older
/// shapes, plus raw text lines for builds that ignore `--format json`.
#[derive(Debug, Default, Clone)]
pub struct OpenCodeStreamParser {
    steps: u64,
}

impl OpenCodeStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of `step_start` events seen so far (tests).
    #[allow(dead_code)]
    pub fn steps(&self) -> u64 {
        self.steps
    }

    pub fn parse_line(&mut self, line: &str) -> Option<OpenCodeEvent> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        if !trimmed.starts_with('{') {
            if trimmed.starts_with('[') {
                return None;
            }
            return Some(OpenCodeEvent::Text(trimmed.to_string()));
        }
        let value = serde_json::from_str::<Value>(trimmed).ok()?;
        let part = value.get("part").unwrap_or(&value);
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .or_else(|| part.get("type").and_then(Value::as_str))
            .unwrap_or("");

        match kind {
            "step_start" | "step-start" => {
                self.steps += 1;
                Some(OpenCodeEvent::Activity(format!(
                    "[step #{}] started",
                    self.steps
                )))
            }
            "tool_use" | "tool" => Some(OpenCodeEvent::Activity(format_tool_use(part))),
            "step_finish" | "step-finish" => {
                let step = self.steps.max(1);
                Some(OpenCodeEvent::Activity(format_step_finish(part, step)))
            }
            "text" => part
                .get("text")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(|text| OpenCodeEvent::Text(text.to_string()))
                .or_else(|| extract_opencode_event_text(&value).map(OpenCodeEvent::Text)),
            _ => extract_opencode_event_text(&value).map(OpenCodeEvent::Text),
        }
    }
}

/// [`runner::StreamParser`] adapter for OpenCode v2 NDJSON output: forwards text and
/// structured activity while also extracting session IDs, accumulated [`TaskUsage`], and
/// upstream HTTP 429 rate-limit signals for [`NdjsonChildRunner`].
#[derive(Default)]
struct OpenCodeRunnerParser {
    inner: OpenCodeStreamParser,
    session_emitted: bool,
    total_input_tokens: u64,
    total_output_tokens: u64,
    total_cost_usd: f64,
    saw_usage: bool,
}

impl runner::StreamParser for OpenCodeRunnerParser {
    fn parse_line(&mut self, line: &str) -> Vec<runner::StreamEvent> {
        let mut events = Vec::new();
        let trimmed = line.trim();
        if trimmed.starts_with('{')
            && let Ok(value) = serde_json::from_str::<Value>(trimmed)
        {
            if !self.session_emitted
                && let Some(id) = extract_session_id_from_event(&value)
            {
                self.session_emitted = true;
                events.push(runner::StreamEvent::SessionId(id));
            }
            let part = value.get("part").unwrap_or(&value);
            let kind = value
                .get("type")
                .and_then(Value::as_str)
                .or_else(|| part.get("type").and_then(Value::as_str))
                .unwrap_or("");
            if matches!(kind, "step_finish" | "step-finish") {
                let input = part
                    .get("tokens")
                    .and_then(|t| t.get("input"))
                    .and_then(Value::as_u64);
                let output = part
                    .get("tokens")
                    .and_then(|t| t.get("output"))
                    .and_then(Value::as_u64);
                let cost = part.get("cost").and_then(Value::as_f64);
                if input.is_some() || output.is_some() || cost.is_some() {
                    self.saw_usage = true;
                    self.total_input_tokens =
                        self.total_input_tokens.saturating_add(input.unwrap_or(0));
                    self.total_output_tokens =
                        self.total_output_tokens.saturating_add(output.unwrap_or(0));
                    if let Some(c) = cost {
                        self.total_cost_usd += c;
                    }
                    events.push(runner::StreamEvent::Usage(TaskUsage {
                        provider: Some("opencode".to_string()),
                        model: None,
                        input_tokens: Some(self.total_input_tokens),
                        output_tokens: Some(self.total_output_tokens),
                        cost_usd: (self.total_cost_usd > 0.0).then_some(self.total_cost_usd),
                    }));
                }
            }
            if (kind == "error" || value.get("error").is_some() || part.get("error").is_some())
                && runner::is_rate_limit_message(trimmed)
            {
                events.push(runner::StreamEvent::RateLimited(Some(trimmed.to_string())));
            }
        }
        if let Some(ev) = self.inner.parse_line(line) {
            match ev {
                OpenCodeEvent::Text(t) => events.push(runner::StreamEvent::Text(t)),
                OpenCodeEvent::Activity(a) => events.push(runner::StreamEvent::Activity(a)),
            }
        }
        events
    }
}

/// Compact one-line description of a `tool_use` event, capped at 240 bytes.
fn format_tool_use(part: &Value) -> String {
    let tool = part
        .get("tool")
        .and_then(Value::as_str)
        .or_else(|| part.get("name").and_then(Value::as_str))
        .unwrap_or("tool");
    let state = part.get("state").unwrap_or(&Value::Null);
    let input = state.get("input").unwrap_or(&Value::Null);
    let target = ["command", "filePath", "path", "pattern", "description"]
        .iter()
        .find_map(|key| input.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .unwrap_or("");
    let status = state
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    let mut line = if target.is_empty() {
        format!("[tool: {tool}] -> {status}")
    } else {
        format!("[tool: {tool}] {target} -> {status}")
    };

    let exit = state
        .get("metadata")
        .and_then(|meta| meta.get("exit").or_else(|| meta.get("exitCode")))
        .or_else(|| state.get("exit"))
        .and_then(Value::as_i64);
    if let Some(exit) = exit {
        line.push_str(&format!(" (exit {exit})"));
    }

    if let Some(time) = state.get("time") {
        let start = time.get("start").and_then(Value::as_i64);
        let end = time.get("end").and_then(Value::as_i64);
        if let (Some(start), Some(end)) = (start, end)
            && end >= start
        {
            line.push_str(&format!(", {}ms", end - start));
        }
    }

    truncate_bytes(line, 240)
}

/// Compact one-line description of a `step_finish` event (provider-reported tokens/cost).
fn format_step_finish(part: &Value, step: u64) -> String {
    let reason = part.get("reason").and_then(Value::as_str).unwrap_or("done");
    let mut line = format!("[step #{step}] done ({reason})");

    if let Some(tokens) = part.get("tokens") {
        let input = tokens.get("input").and_then(Value::as_u64);
        let output = tokens.get("output").and_then(Value::as_u64);
        let cache_read = tokens
            .get("cache")
            .and_then(|cache| cache.get("read"))
            .and_then(Value::as_u64);
        match (input, output) {
            (Some(input), Some(output)) => {
                line.push_str(&format!(" | tokens in={input} out={output}"));
                if let Some(read) = cache_read.filter(|read| *read > 0) {
                    line.push_str(&format!(" cache_read={read}"));
                }
            }
            (Some(input), None) => line.push_str(&format!(" | tokens in={input}")),
            (None, Some(output)) => line.push_str(&format!(" | tokens out={output}")),
            (None, None) => {}
        }
    }

    if let Some(cost) = part.get("cost").and_then(Value::as_f64)
        && cost > 0.0
    {
        line.push_str(&format!(" cost={}", format_cost(cost)));
    }
    truncate_bytes(line, 240)
}

/// Render a provider cost with up to 6 decimals and no trailing zeros.
fn format_cost(cost: f64) -> String {
    let mut rendered = format!("{cost:.6}");
    while rendered.ends_with('0') {
        rendered.pop();
    }
    if rendered.ends_with('.') {
        rendered.pop();
    }
    if rendered.is_empty() {
        "0".to_string()
    } else {
        rendered
    }
}

/// Truncate to at most `max_bytes` on a UTF-8 boundary.
fn truncate_bytes(text: String, max_bytes: usize) -> String {
    crate::a2a::truncate_utf8(text, max_bytes)
}

/// Parse one stdout line from `opencode run --format json`, returning only assistant text.
///
/// JSON objects yield the assistant text they carry; any other line is treated as raw
/// text output (best-effort fallback for older builds that ignore `--format json`).
#[allow(dead_code)]
pub fn parse_opencode_ndjson_line(line: &str) -> Option<String> {
    let mut parser = OpenCodeStreamParser::new();
    match parser.parse_line(line)? {
        OpenCodeEvent::Text(text) => Some(text),
        OpenCodeEvent::Activity(_) => None,
    }
}

fn extract_opencode_text(payload: &Value) -> Option<String> {
    if let Some(s) = payload.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(obj) = payload.as_object() {
        if let Some(t) = obj.get("text").and_then(Value::as_str)
            && !t.trim().is_empty()
        {
            return Some(t.to_string());
        }
        if let Some(c) = obj.get("content").and_then(Value::as_str)
            && !c.trim().is_empty()
        {
            return Some(c.to_string());
        }
        if let Some(parts) = obj.get("parts").and_then(Value::as_array) {
            // Prefer explicit `type == "text"` parts; fall back to any part with a `text` string.
            let typed_texts: Vec<&str> = parts
                .iter()
                .filter(|p| p.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .filter(|t| !t.trim().is_empty())
                .collect();
            if !typed_texts.is_empty() {
                return Some(typed_texts.join("\n"));
            }
            let any_texts: Vec<&str> = parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .filter(|t| !t.trim().is_empty())
                .collect();
            if !any_texts.is_empty() {
                return Some(any_texts.join("\n"));
            }
        }
        if let Some(msg) = obj.get("message")
            && let Some(text) = extract_opencode_text(msg)
        {
            return Some(text);
        }
    }
    if let Some(arr) = payload.as_array() {
        for msg in arr.iter().rev() {
            let role = msg
                .get("info")
                .and_then(|i| i.get("role"))
                .or_else(|| msg.get("role"))
                .and_then(Value::as_str);
            if role == Some("assistant")
                && let Some(text) = extract_opencode_text(msg)
            {
                return Some(text);
            }
        }
    }
    None
}

fn body_snippet(body: &str) -> String {
    let redacted = crate::security::redact_secrets_in_text(body);
    let trimmed = redacted.trim();
    if trimmed.is_empty() {
        "<empty body>".to_string()
    } else if trimmed.len() > 300 {
        let mut end = 300;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    } else {
        trimmed.to_string()
    }
}

fn extract_url_from_text(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | '.'
            )
        });
        if (cleaned.starts_with("http://") || cleaned.starts_with("https://"))
            && cleaned.len() > "http://a".len()
        {
            return Some(cleaned.trim_end_matches('/').to_string());
        }
    }
    None
}

/// Extract TCP port from an HTTP(S) URL (e.g. `http://127.0.0.1:4096` -> `4096`), falling back to `default_port`.
pub fn extract_port_from_url(url: &str, default_port: u16) -> u16 {
    let without_scheme = url
        .trim()
        .strip_prefix("http://")
        .or_else(|| url.trim().strip_prefix("https://"))
        .unwrap_or(url.trim());
    let authority = without_scheme.split('/').next().unwrap_or("");
    // Handle IPv6 `[::1]:4096` or IPv4/host `127.0.0.1:4096`
    let port_part = if let Some(rest) = authority.strip_prefix('[') {
        rest.split("]:").nth(1)
    } else {
        authority.rsplit_once(':').map(|(_, p)| p)
    };
    port_part
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(default_port)
}

pub const DEFAULT_OPENCODE_URL: &str = "http://127.0.0.1:4096";

/// Return `Some(url)` if `opencode_url` overrides the default v1 URL (`http://127.0.0.1:4096`),
/// so OpenCode v2 `run --server <url>` only targets an explicit custom/remote server.
pub fn opencode_v2_server_arg(opencode_url: &str) -> Option<&str> {
    let trimmed = opencode_url.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == DEFAULT_OPENCODE_URL {
        None
    } else {
        Some(trimmed)
    }
}

/// Inject OpenCode auth credentials into a child process environment without exposing secrets in CLI args.
fn apply_opencode_auth_env(cmd: &mut Command, username: &str, password: Option<&str>) {
    if let Some(pw) = password
        && !pw.is_empty()
    {
        cmd.env("OPENCODE_PASSWORD", pw);
        cmd.env("OPENCODE_SERVER_PASSWORD", pw);
        let user = username.trim();
        if !user.is_empty() {
            cmd.env("OPENCODE_SERVER_USERNAME", user);
        }
    }
}

/// Probe `opencode --version` and return the first non-empty line (e.g. `opencode v2.4.3`).
pub async fn probe_opencode_version() -> Option<String> {
    let mut cmd = build_program_command("opencode");
    cmd.arg("--version").stdin(Stdio::null()).kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(3), cmd.output())
        .await
        .ok()?
        .ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    combined
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToString::to_string)
}

/// Ensure OpenCode v1 (`opencode serve --port <port>`) is reachable at `opencode_url`.
/// If already reachable, returns `Ok(None)`. Otherwise spawns a managed child process
/// (`kill_on_drop(true)`) in `workspace` and waits up to `startup_timeout` for it to listen.
pub async fn ensure_opencode_v1_running(
    opencode_url: &str,
    workspace: &Path,
    username: &str,
    password: Option<&str>,
    startup_timeout: Duration,
) -> Result<Option<tokio::process::Child>> {
    let base = opencode_url.trim_end_matches('/');
    let probe_url = format!("{base}/session");
    let client = Client::builder().timeout(Duration::from_secs(2)).build()?;

    if client.get(&probe_url).send().await.is_ok() {
        return Ok(None);
    }

    let port = extract_port_from_url(base, 4096);
    let mut cmd = build_program_command("opencode");
    cmd.args(["serve", "--port", &port.to_string()])
        .current_dir(workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    apply_opencode_auth_env(&mut cmd, username, password);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to auto-start `opencode serve --port {port}`"))?;

    let deadline = tokio::time::Instant::now() + startup_timeout;
    while tokio::time::Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Err(anyhow!(
                "Auto-started `opencode serve --port {port}` exited early with {status}"
            ));
        }
        if client.get(&probe_url).send().await.is_ok() {
            return Ok(Some(child));
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }

    kill_child_tree(&mut child).await;
    Err(anyhow!(
        "Timed out after {}s waiting for `opencode serve --port {port}` at {probe_url}",
        startup_timeout.as_secs()
    ))
}

/// Ensure OpenCode v2 server is running:
/// - If a custom `--opencode-url` is provided (not the default `http://127.0.0.1:4096`),
///   ensures an `opencode serve --hostname 127.0.0.1 --port <port>` instance is listening there
///   (passing `OPENCODE_PASSWORD` via env if configured).
/// - Otherwise ensures the OpenCode v2 background service (`opencode service start`) is running.
pub async fn ensure_opencode_v2_running(
    opencode_url: &str,
    workspace: &Path,
    username: &str,
    password: Option<&str>,
    startup_timeout: Duration,
) -> Result<Option<tokio::process::Child>> {
    if let Some(custom_url) = opencode_v2_server_arg(opencode_url) {
        let probe_url = format!("{custom_url}/api/session");
        let client = Client::builder().timeout(Duration::from_secs(2)).build()?;
        if client.get(&probe_url).send().await.is_ok() {
            return Ok(None);
        }

        let port = extract_port_from_url(custom_url, 4096);
        let mut cmd = build_program_command("opencode");
        cmd.args([
            "serve",
            "--hostname",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ])
        .current_dir(workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
        apply_opencode_auth_env(&mut cmd, username, password);

        let mut child = cmd.spawn().with_context(|| {
            format!("Failed to auto-start OpenCode v2 `opencode serve --port {port}`")
        })?;

        let deadline = tokio::time::Instant::now() + startup_timeout;
        while tokio::time::Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                return Err(anyhow!(
                    "Auto-started OpenCode v2 `opencode serve --port {port}` exited early with {status}"
                ));
            }
            if client.get(&probe_url).send().await.is_ok() {
                return Ok(Some(child));
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }

        kill_child_tree(&mut child).await;
        return Err(anyhow!(
            "Timed out after {}s waiting for OpenCode v2 `opencode serve --port {port}` at {probe_url}",
            startup_timeout.as_secs()
        ));
    }

    if probe_opencode_service_url().await.is_some() {
        return Ok(None);
    }

    let mut cmd = build_program_command("opencode");
    cmd.args(["service", "start"])
        .current_dir(workspace)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    apply_opencode_auth_env(&mut cmd, username, password);

    let output = tokio::time::timeout(startup_timeout, cmd.output())
        .await
        .map_err(|_| {
            anyhow!(
                "Timed out after {}s waiting for `opencode service start`",
                startup_timeout.as_secs()
            )
        })?
        .context("Failed to spawn `opencode service start`")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Err(anyhow!(
            "`opencode service start` exited with {}: {}",
            output.status,
            if !stderr.is_empty() { stderr } else { stdout }
        ));
    }

    Ok(None)
}

/// Probe `opencode service status` (OpenCode v2 background service) and extract its HTTP(S) URL if running.
pub async fn probe_opencode_service_url() -> Option<String> {
    let mut cmd = build_program_command("opencode");
    cmd.args(["service", "status"])
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(3), cmd.output())
        .await
        .ok()?
        .ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // Avoid matching unrelated help URLs when `opencode service` is not a recognized subcommand.
    if combined.contains("opencode [project]") && combined.contains("Commands:") {
        return None;
    }
    extract_url_from_text(&combined)
}

fn is_opencode_v2_run_help(help_text: &str) -> bool {
    // OpenCode v1 also exposes `--continue`, whereas `--auto` is specific to OpenCode v2 `run`.
    help_text.contains("--auto")
}

/// Detect whether the installed `opencode` CLI supports OpenCode v2 workflow
/// (`opencode service status` returns a URL or `opencode run --help` exposes `--auto`).
pub async fn detect_opencode_v2() -> bool {
    if probe_opencode_service_url().await.is_some() {
        return true;
    }
    let mut cmd = build_program_command("opencode");
    cmd.args(["run", "--help"])
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let Ok(Ok(output)) = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await else {
        return false;
    };
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    is_opencode_v2_run_help(&combined)
}

/// Compare two execution paths (case-insensitive on Windows) without requiring
/// either to still exist.
fn same_execution_path(left: &Path, right: &Path) -> bool {
    fn normalize(path: &Path) -> String {
        let stripped = crate::security::strip_windows_verbatim_prefix(path);
        let text = stripped.to_string_lossy().replace('\\', "/");
        let text = text.trim_end_matches('/').to_string();
        if cfg!(windows) {
            text.to_ascii_lowercase()
        } else {
            text
        }
    }
    normalize(left) == normalize(right)
}

/// Resolve `OpenCodeBackend::Auto` to either `V2` or `V1`.
pub async fn resolve_opencode_backend(requested: OpenCodeBackend) -> OpenCodeBackend {
    match requested {
        OpenCodeBackend::V2 => OpenCodeBackend::V2,
        OpenCodeBackend::V1 => OpenCodeBackend::V1,
        OpenCodeBackend::Auto => {
            if detect_opencode_v2().await {
                OpenCodeBackend::V2
            } else {
                OpenCodeBackend::V1
            }
        }
    }
}

/// Build CLI arguments for OpenCode v2 (`ExecutionMode::Yolo` default).
#[allow(dead_code)]
pub fn build_opencode_v2_args(
    session_mode: &str,
    server_url: Option<&str>,
    model: Option<&str>,
    prompt: &str,
) -> Vec<String> {
    build_opencode_v2_args_with_mode(session_mode, server_url, model, ExecutionMode::Yolo, prompt)
}

/// Build CLI arguments for OpenCode v2 honoring [`ExecutionMode`].
///
/// In [`ExecutionMode::Plan`], `--auto` is omitted and `--agent plan` is passed so OpenCode
/// runs in its read-only planning profile.
pub fn build_opencode_v2_args_with_mode(
    session_mode: &str,
    server_url: Option<&str>,
    model: Option<&str>,
    mode: ExecutionMode,
    prompt: &str,
) -> Vec<String> {
    let mut args = vec!["run".to_string()];
    match mode {
        ExecutionMode::Plan => {
            args.push("--agent".to_string());
            args.push("plan".to_string());
        }
        ExecutionMode::SafeAuto | ExecutionMode::Yolo => {
            args.push("--auto".to_string());
        }
    }
    args.push("--format".to_string());
    args.push("json".to_string());
    if let Some(url) = server_url
        && !url.trim().is_empty()
    {
        args.push("--server".to_string());
        args.push(url.trim().trim_end_matches('/').to_string());
    }
    if let Some(model) = model.map(str::trim).filter(|m| !m.is_empty()) {
        args.push("-m".to_string());
        args.push(model.to_string());
    }
    let trimmed = session_mode.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("latest") {
        args.push("-c".to_string());
    } else if !trimmed.eq_ignore_ascii_case("new") {
        args.push("-s".to_string());
        args.push(trimmed.to_string());
    }
    args.push(neutralize_prompt_arg(prompt));
    args
}

/// Current wall-clock milliseconds, used by the idle watchdog tests.
#[cfg(test)]
fn now_millis_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// Result of one watchdog-guarded line read.
#[cfg(test)]
enum LineRead {
    Line(Option<String>),
    Idle,
}

/// Read the next line, aborting once `idle` elapses without any activity.
#[cfg(test)]
async fn next_line_or_idle<R>(
    lines: &mut tokio::io::Lines<BufReader<R>>,
    idle: Option<Duration>,
    last_activity_ms: &AtomicU64,
) -> Result<LineRead>
where
    R: AsyncRead + Unpin,
{
    let Some(limit) = idle else {
        return Ok(LineRead::Line(lines.next_line().await?));
    };
    let elapsed = now_millis_u64().saturating_sub(last_activity_ms.load(Ordering::Relaxed));
    let remaining = limit.saturating_sub(Duration::from_millis(elapsed));
    // Never use a zero budget: a line already buffered must still be delivered.
    let wait = remaining.max(Duration::from_millis(1));
    match tokio::time::timeout(wait, lines.next_line()).await {
        Ok(line) => Ok(LineRead::Line(line?)),
        Err(_) => Ok(LineRead::Idle),
    }
}

/// Kill a child process together with every descendant / process group, cross-platform.
///
/// - Checks `try_wait()` first so already-exited children do not spawn killer processes.
/// - On Unix: sends `SIGTERM` to `-pgid`, waits up to 2s, then escalates to `SIGKILL` on `-pgid`.
/// - On Windows: runs `taskkill /T /F` (bounded by a 5s timeout) and reaps with a 2s wait cap.
pub async fn kill_child_tree(child: &mut tokio::process::Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    #[cfg(windows)]
    {
        if let Some(pid) = child.id() {
            let mut cmd = Command::new("taskkill");
            cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
            let _ = tokio::time::timeout(Duration::from_secs(5), cmd.status()).await;
        }
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    }
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            let pgid = format!("-{pid}");
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                Command::new("kill")
                    .args(["-TERM", &pgid])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
            if matches!(
                tokio::time::timeout(Duration::from_secs(2), child.wait()).await,
                Ok(Ok(_))
            ) {
                return;
            }
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                Command::new("kill")
                    .args(["-KILL", &pgid])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
        }
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    }
}

/// Kill an isolated child process group by root PID (used during forced shutdown after grace).
pub async fn kill_process_group_by_pid(pid: u32) {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
        let _ = tokio::time::timeout(Duration::from_secs(5), cmd.status()).await;
    }
    #[cfg(unix)]
    {
        let pgid = format!("-{pid}");
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            Command::new("kill")
                .args(["-TERM", &pgid])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            Command::new("kill")
                .args(["-KILL", &pgid])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await;
    }
}

tokio::task_local! {
    pub(crate) static ACTIVE_CHILD_PIDS: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>;
}

tokio::task_local! {
    pub(crate) static TASK_CANCEL_SIGNAL: tokio::sync::watch::Receiver<bool>;
}

tokio::task_local! {
    pub(crate) static TASK_TIMEOUT_OVERRIDE: u64;
}

/// Validate `--extra-args` against the effective [`ExecutionMode`] ceiling so operator or
/// caller-supplied CLI flags cannot silently re-enable `yolo`/full-sandbox permissions or
/// override prompt/output-format framing.
pub fn validate_extra_args(mode: ExecutionMode, extra_args: &[String]) -> Result<()> {
    const ALWAYS_BLOCKED: &[&str] = &["-p", "--prompt", "--output-format", "--input-format"];
    const ESCALATION_FLAGS: &[&str] = &[
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "--yolo",
        "--dangerously-bypass-approvals-and-sandbox",
        "--approval-mode",
        "-a",
        "--ask-for-approval",
        "-s",
        "--sandbox",
        "--permission-mode",
        "--agent",
        "--auto",
    ];
    for raw in extra_args {
        let trimmed = raw.trim();
        let flag = trimmed
            .split_once('=')
            .map(|(head, _)| head)
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        if ALWAYS_BLOCKED.contains(&flag.as_str()) {
            anyhow::bail!(
                "refusing `--extra-args` flag `{trimmed}`: prompt/stream framing flags are managed by a2a"
            );
        }
        if mode != ExecutionMode::Yolo && ESCALATION_FLAGS.contains(&flag.as_str()) {
            let mode_name = mode.as_str();
            anyhow::bail!(
                "refusing `--extra-args` flag `{trimmed}` under `--permission-mode {mode_name}` (cannot escalate or override mode flags below `yolo`)"
            );
        }
    }
    Ok(())
}

/// RAII guard that registers a spawned child PID in the server's active-PID set (if running
/// inside a server task) and removes it when the task finishes or is dropped.
pub(crate) struct ChildPidGuard(
    Option<(Arc<std::sync::Mutex<std::collections::HashSet<u32>>>, u32)>,
);

impl ChildPidGuard {
    pub(crate) fn register(pid: Option<u32>) -> Self {
        let Some(pid) = pid else {
            return Self(None);
        };
        let entry = ACTIVE_CHILD_PIDS
            .try_with(|set| {
                if let Ok(mut guard) = set.lock() {
                    guard.insert(pid);
                }
                set.clone()
            })
            .ok()
            .map(|set| (set, pid));
        Self(entry)
    }
}

impl Drop for ChildPidGuard {
    fn drop(&mut self) {
        if let Some((set, pid)) = self.0.take()
            && let Ok(mut guard) = set.lock()
        {
            guard.remove(&pid);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_opencode_v2(
    name: &str,
    workspace: &Path,
    session_mode: &str,
    opencode_url: &str,
    username: &str,
    password: Option<&str>,
    model: Option<&str>,
    mode: ExecutionMode,
    timeout_secs: u64,
    idle_timeout_secs: u64,
    prompt: &str,
    progress_tx: Option<mpsc::Sender<String>>,
    session_capture: Option<mpsc::UnboundedSender<String>>,
) -> Result<RunOutcome> {
    run_opencode_v2_with_program_mode(
        "opencode",
        name,
        workspace,
        session_mode,
        opencode_url,
        username,
        password,
        model,
        mode,
        timeout_secs,
        idle_timeout_secs,
        prompt,
        progress_tx,
        session_capture,
    )
    .await
}

/// Pull a session id out of one OpenCode NDJSON event (`step_start` and friends).
pub fn extract_session_id_from_event(value: &Value) -> Option<String> {
    fn direct(value: &Value) -> Option<String> {
        for key in ["sessionID", "session_id", "sessionId"] {
            if let Some(id) = value
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|id| !id.is_empty())
            {
                return Some(id.to_string());
            }
        }
        if let Some(session) = value.get("session") {
            if let Some(id) = session.as_str().map(str::trim).filter(|id| !id.is_empty()) {
                return Some(id.to_string());
            }
            if let Some(id) = session
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|id| !id.is_empty())
            {
                return Some(id.to_string());
            }
        }
        None
    }

    direct(value)
        .or_else(|| value.get("properties").and_then(direct))
        .or_else(|| value.get("part").and_then(direct))
        .or_else(|| value.get("info").and_then(direct))
}

#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
async fn run_opencode_v2_with_program(
    program: &str,
    name: &str,
    workspace: &Path,
    session_mode: &str,
    opencode_url: &str,
    username: &str,
    password: Option<&str>,
    model: Option<&str>,
    timeout_secs: u64,
    idle_timeout_secs: u64,
    prompt: &str,
    progress_tx: Option<mpsc::Sender<String>>,
) -> Result<String> {
    run_opencode_v2_with_program_ex(
        program,
        name,
        workspace,
        session_mode,
        opencode_url,
        username,
        password,
        model,
        timeout_secs,
        idle_timeout_secs,
        prompt,
        progress_tx,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_opencode_v2_with_program_ex(
    program: &str,
    name: &str,
    workspace: &Path,
    session_mode: &str,
    opencode_url: &str,
    username: &str,
    password: Option<&str>,
    model: Option<&str>,
    timeout_secs: u64,
    idle_timeout_secs: u64,
    prompt: &str,
    progress_tx: Option<mpsc::Sender<String>>,
    session_capture: Option<mpsc::UnboundedSender<String>>,
) -> Result<String> {
    run_opencode_v2_with_program_mode(
        program,
        name,
        workspace,
        session_mode,
        opencode_url,
        username,
        password,
        model,
        ExecutionMode::Yolo,
        timeout_secs,
        idle_timeout_secs,
        prompt,
        progress_tx,
        session_capture,
    )
    .await
    .map(|outcome| outcome.output)
}

#[allow(clippy::too_many_arguments)]
async fn run_opencode_v2_with_program_mode(
    program: &str,
    name: &str,
    workspace: &Path,
    session_mode: &str,
    opencode_url: &str,
    username: &str,
    password: Option<&str>,
    model: Option<&str>,
    mode: ExecutionMode,
    timeout_secs: u64,
    idle_timeout_secs: u64,
    prompt: &str,
    progress_tx: Option<mpsc::Sender<String>>,
    session_capture: Option<mpsc::UnboundedSender<String>>,
) -> Result<RunOutcome> {
    let server_url = opencode_v2_server_arg(opencode_url);
    let args = build_opencode_v2_args_with_mode(session_mode, server_url, model, mode, prompt);
    let mut cmd = build_program_command(program);
    cmd.args(&args).current_dir(workspace);
    apply_opencode_auth_env(&mut cmd, username, password);

    let mut parser = OpenCodeRunnerParser::default();
    let res = NdjsonChildRunner::run(
        name,
        workspace,
        mode,
        cmd,
        timeout_secs,
        idle_timeout_secs,
        &mut parser,
        progress_tx,
        session_capture,
    )
    .await;

    match res {
        Ok(mut outcome) => {
            if outcome.output.trim().is_empty() {
                outcome.output = format!("[{name}] Completed with empty output.");
            }
            if let Some(usage) = outcome.usage.as_mut()
                && usage.model.is_none()
            {
                usage.model = model.map(str::to_string);
            }
            Ok(outcome)
        }
        Err(err) => {
            let extras: Vec<&str> = password.into_iter().collect();
            let detail = crate::security::redact_secrets_with_extras(&format!("{err:#}"), &extras);
            let hint = if detail.contains("requires a password") || detail.contains("Unauthorized")
            {
                " (hint: pass --opencode-password or set OPENCODE_PASSWORD)"
            } else {
                ""
            };
            if err.downcast_ref::<runner::RateLimitedError>().is_some() {
                return Err(anyhow::Error::new(runner::RateLimitedError(format!(
                    "{detail}{hint}"
                ))));
            }
            Err(anyhow!("{detail}{hint}"))
        }
    }
}

fn extract_latest_session_id(val: &Value) -> Option<String> {
    let arr = val
        .as_array()
        .or_else(|| val.get("sessions").and_then(Value::as_array))
        .or_else(|| val.get("data").and_then(Value::as_array))?;

    let mut best: Option<(i64, String)> = None;
    let mut first_id: Option<String> = None;

    for item in arr {
        let Some(id) = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        if first_id.is_none() {
            first_id = Some(id.to_string());
        }
        let ts = item
            .get("time")
            .and_then(|t| t.get("updated").or_else(|| t.get("created")))
            .or_else(|| item.get("updatedAt"))
            .or_else(|| item.get("updated"))
            .and_then(Value::as_i64);
        if let Some(ts) = ts
            && best.as_ref().is_none_or(|(b_ts, _)| ts > *b_ts)
        {
            best = Some((ts, id.to_string()));
        }
    }

    best.map(|(_, id)| id).or(first_id)
}

#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
async fn run_opencode_v1(
    client: &Client,
    name: &str,
    opencode_url: &str,
    username: &str,
    password: Option<&str>,
    session_mode: &str,
    timeout_secs: u64,
    prompt: &str,
) -> Result<String> {
    run_opencode_v1_ex(
        client,
        name,
        opencode_url,
        username,
        password,
        session_mode,
        timeout_secs,
        prompt,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_opencode_v1_ex(
    client: &Client,
    name: &str,
    opencode_url: &str,
    username: &str,
    password: Option<&str>,
    session_mode: &str,
    timeout_secs: u64,
    prompt: &str,
    session_capture: Option<mpsc::UnboundedSender<String>>,
) -> Result<String> {
    let base = opencode_url.trim_end_matches('/');
    let timeout = Duration::from_secs(timeout_secs);

    let add_auth = |req: reqwest::RequestBuilder| -> reqwest::RequestBuilder {
        match password {
            Some(pw) if !pw.is_empty() => req.basic_auth(username, Some(pw)),
            _ => req,
        }
    };

    // 1. Resolve or create OpenCode session based on `--opencode-session`
    let session_url = format!("{base}/session");
    let mode_trimmed = session_mode.trim();
    let session_id = if !mode_trimmed.is_empty()
        && !mode_trimmed.eq_ignore_ascii_case("latest")
        && !mode_trimmed.eq_ignore_ascii_case("new")
    {
        mode_trimmed.to_string()
    } else {
        let mut reused: Option<String> = None;
        if mode_trimmed.is_empty() || mode_trimmed.eq_ignore_ascii_case("latest") {
            let list_resp = add_auth(client.get(&session_url).timeout(timeout))
                .send()
                .await
                .with_context(|| format!("[{name}] Failed to reach opencode serve at {base}"))?;
            if list_resp.status().is_success() {
                let list_body = list_resp.text().await.unwrap_or_default();
                if let Ok(val) = serde_json::from_str::<Value>(&list_body) {
                    reused = extract_latest_session_id(&val);
                }
            }
        }

        match reused {
            Some(id) => id,
            None => {
                let session_resp = add_auth(client.post(&session_url).timeout(timeout))
                    .json(&json!({}))
                    .send()
                    .await
                    .with_context(|| {
                        format!("[{name}] Failed to reach opencode serve at {base}")
                    })?;
                let session_status = session_resp.status();
                let session_body = session_resp.text().await.unwrap_or_default();
                if !session_status.is_success() {
                    return Err(anyhow!(
                        "[{name}] POST {session_url} failed with HTTP {session_status}: {}",
                        body_snippet(&session_body)
                    ));
                }
                let session_json: Value = serde_json::from_str(&session_body).map_err(|err| {
                    anyhow!(
                        "[{name}] POST {session_url} (HTTP {session_status}) returned non-JSON body ({err}): {}",
                        body_snippet(&session_body)
                    )
                })?;
                session_json
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow!("[{name}] Missing session id in OpenCode response: {session_json}")
                    })?
                    .to_string()
            }
        }
    };

    // 2. Submit prompt: prefer `/session/{id}/message` (OpenCode 1.x+), fallback to `/prompt`
    if let Some(capture) = session_capture.as_ref() {
        let _ = capture.send(session_id.clone());
    }
    let msg_post_url = format!("{base}/session/{session_id}/message");
    let mut active_post_url = msg_post_url.clone();
    let mut prompt_resp = add_auth(client.post(&msg_post_url).timeout(timeout))
        .json(&json!({ "parts": [{ "type": "text", "text": prompt }] }))
        .send()
        .await
        .with_context(|| format!("[{name}] POST {msg_post_url} failed"))?;

    if matches!(prompt_resp.status().as_u16(), 404 | 405) {
        let prompt_post_url = format!("{base}/session/{session_id}/prompt");
        active_post_url = prompt_post_url.clone();
        prompt_resp = add_auth(client.post(&prompt_post_url).timeout(timeout))
            .json(&json!({ "text": prompt }))
            .send()
            .await
            .with_context(|| format!("[{name}] POST {prompt_post_url} failed"))?;
    }

    let prompt_status = prompt_resp.status();
    let body_text = prompt_resp.text().await.unwrap_or_default();
    if !prompt_status.is_success() {
        return Err(anyhow!(
            "[{name}] POST {active_post_url} failed with HTTP {prompt_status}: {}",
            body_snippet(&body_text)
        ));
    }

    if !body_text.trim().is_empty()
        && let Ok(val) = serde_json::from_str::<Value>(&body_text)
        && let Some(extracted) = extract_opencode_text(&val)
        && !extracted.is_empty()
    {
        return Ok(extracted);
    }

    // 3. Fetch session messages: prefer `/session/{id}/message`, fallback safely to `/messages`
    let endpoints = [
        format!("{base}/session/{session_id}/message"),
        format!("{base}/session/{session_id}/messages"),
    ];
    let mut last_err = String::new();
    for url in &endpoints {
        let resp = match add_auth(client.get(url).timeout(timeout)).send().await {
            Ok(r) => r,
            Err(err) => {
                last_err = format!("GET {url} transport error: {err:#}");
                continue;
            }
        };
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            last_err = format!("GET {url} returned HTTP {status}: {}", body_snippet(&text));
            continue;
        }
        if text.trim().is_empty() {
            last_err = format!("GET {url} returned HTTP {status} with empty body");
            continue;
        }
        match serde_json::from_str::<Value>(&text) {
            Ok(val) => {
                return Ok(extract_opencode_text(&val).unwrap_or_else(|| val.to_string()));
            }
            Err(err) => {
                last_err = format!(
                    "GET {url} (HTTP {status}) returned non-JSON body ({err}): {}",
                    body_snippet(&text)
                );
            }
        }
    }

    Err(anyhow!(
        "[{name}] OpenCode prompt succeeded (POST {active_post_url} HTTP {prompt_status}) but failed to read assistant messages: {last_err}"
    ))
}

#[cfg(windows)]
fn resolve_windows_program(program: &str) -> PathBuf {
    let prog_path = PathBuf::from(program);
    if prog_path.extension().is_some() {
        return prog_path;
    }

    let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    let exts: Vec<String> = pathext
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    // If program includes a path separator, check extensions directly next to it.
    if prog_path.components().count() > 1 {
        for ext in &exts {
            let candidate = PathBuf::from(format!("{program}{ext}"));
            if candidate.is_file() {
                return candidate;
            }
        }
        return prog_path;
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for ext in &exts {
                let candidate = dir.join(format!("{program}{ext}"));
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }

    prog_path
}

/// `cmd.exe` rejects arguments containing CR/LF, which breaks .cmd/.bat shims used by
/// `opencode` and `agy` on Windows, so newlines are flattened into spaces there.
fn sanitize_prompt_arg(prompt: &str) -> String {
    #[cfg(windows)]
    {
        prompt.replace(['\r', '\n'], " ")
    }
    #[cfg(not(windows))]
    {
        prompt.to_string()
    }
}

/// Force the prompt to be a positional argument, never a CLI option.
///
/// The prompt is a single argv token, but a token that starts with `-` is still parsed
/// as a flag (`-s other` becomes `-s` with an inline value, `--server=http://evil`
/// becomes a long option), which could redirect the backend or bypass the session
/// binding. Inserting `--` is parser-specific: a backend that does not implement it
/// would receive `--` as the message and lose the task. A single leading space is
/// inert for clap, Go `flag`, yargs and commander while leaving the text intact.
fn neutralize_prompt_arg(prompt: &str) -> String {
    let sanitized = sanitize_prompt_arg(prompt);
    if sanitized.starts_with('-') {
        format!(" {sanitized}")
    } else {
        sanitized
    }
}

pub(crate) fn configure_isolated_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        // Needed on older toolchains where `process_group` comes from the trait.
        #[allow(unused_imports)]
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
}

fn build_program_command(program: &str) -> Command {
    #[cfg(windows)]
    let mut cmd = {
        let resolved = resolve_windows_program(program);
        Command::new(resolved)
    };
    #[cfg(not(windows))]
    let mut cmd = Command::new(program);
    configure_isolated_process_group(&mut cmd);
    cmd
}

pub(crate) fn build_cli_command(
    program: &str,
    base_args: &[&str],
    prompt: &str,
    workspace: &Path,
) -> Command {
    let mut cmd = build_program_command(program);
    cmd.args(base_args)
        .arg(neutralize_prompt_arg(prompt))
        .current_dir(workspace)
        .kill_on_drop(true);
    cmd
}

async fn run_antigravity_cli_outcome(
    name: &str,
    workspace: &Path,
    exec_cmd: &str,
    timeout_secs: u64,
    idle_timeout_secs: u64,
    prompt: &str,
    progress_tx: Option<mpsc::Sender<String>>,
) -> Result<RunOutcome> {
    let parts: Vec<&str> = exec_cmd.split_whitespace().collect();
    let (program, base_args) = parts
        .split_first()
        .ok_or_else(|| anyhow!("[{name}] --exec-cmd cannot be empty"))?;

    let cmd = build_cli_command(program, base_args, prompt, workspace);
    let mut parser = runner::RawLineParser;
    let mut outcome = NdjsonChildRunner::run(
        name,
        workspace,
        ExecutionMode::Yolo,
        cmd,
        timeout_secs,
        idle_timeout_secs,
        &mut parser,
        progress_tx,
        None,
    )
    .await?;
    if outcome.output.trim().is_empty() {
        outcome.output = format!("[{name}] Completed with empty output.");
    }
    Ok(outcome)
}

#[allow(dead_code)]
async fn run_antigravity_cli(
    name: &str,
    workspace: &Path,
    exec_cmd: &str,
    timeout_secs: u64,
    idle_timeout_secs: u64,
    prompt: &str,
    progress_tx: Option<mpsc::Sender<String>>,
) -> Result<String> {
    run_antigravity_cli_outcome(
        name,
        workspace,
        exec_cmd,
        timeout_secs,
        idle_timeout_secs,
        prompt,
        progress_tx,
    )
    .await
    .map(|outcome| outcome.output)
}

/// Directory (relative to a workspace root) that holds per-task git worktrees.
pub const WORKTREE_DIR: &str = ".a2a-worktrees";

/// Validate a caller-supplied worktree name before it becomes a directory name.
///
/// Only `[a-zA-Z0-9._-]`, length 1..=64, never starting with `-` (argument injection into
/// `git worktree`) or `.`, and never containing `..`.
pub fn validate_worktree_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(anyhow!("worktree name must not be empty"));
    }
    if name.len() > 64 {
        return Err(anyhow!("worktree name must be at most 64 characters"));
    }
    if name.starts_with('-') {
        return Err(anyhow!("worktree name must not start with '-'"));
    }
    if name.starts_with('.') {
        return Err(anyhow!("worktree name must not start with '.'"));
    }
    if name.contains("..") {
        return Err(anyhow!("worktree name must not contain '..'"));
    }
    if let Some(bad) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
    {
        return Err(anyhow!(
            "worktree name contains invalid character {bad:?}; allowed: [a-zA-Z0-9._-]"
        ));
    }
    Ok(())
}

/// `<workspace>/.a2a-worktrees`
pub fn worktrees_root(workspace: &Path) -> PathBuf {
    workspace.join(WORKTREE_DIR)
}

/// Count worktree directories currently under `<workspace>/.a2a-worktrees/`.
pub fn count_worktrees(workspace: &Path) -> usize {
    std::fs::read_dir(worktrees_root(workspace))
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.path().is_dir())
                .count()
        })
        .unwrap_or(0)
}

/// Count worktree directories across all unique canonical workspace roots (`workspace` +
/// `--allow-workspace` roots).
pub fn count_worktrees_across(roots: &[&Path]) -> usize {
    let mut seen = std::collections::HashSet::new();
    let mut total = 0usize;
    for root in roots {
        let canon = std::fs::canonicalize(root)
            .map(|p| crate::security::strip_windows_verbatim_prefix(&p))
            .unwrap_or_else(|_| crate::security::strip_windows_verbatim_prefix(root));
        if seen.insert(canon.clone()) {
            total += count_worktrees(&canon);
        }
    }
    total
}

/// Remove only *clean*, idle worktrees under `<workspace>/.a2a-worktrees/` whose `mtime` age
/// is at least `ttl_secs`. Dirty worktrees and worktrees in `active_workspaces` are never removed.
pub async fn gc_clean_worktrees(
    workspace: &Path,
    ttl_secs: u64,
    active_workspaces: &std::collections::HashSet<PathBuf>,
) -> usize {
    if ttl_secs == 0 {
        return 0;
    }
    let root = worktrees_root(workspace);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let ttl = std::time::Duration::from_secs(ttl_secs);
    let mut removed = 0usize;

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let canon = std::fs::canonicalize(&path)
            .map(|p| crate::security::strip_windows_verbatim_prefix(&p))
            .unwrap_or_else(|_| crate::security::strip_windows_verbatim_prefix(&path));
        if active_workspaces.contains(&canon) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age < ttl {
            continue;
        }
        if worktree_is_dirty(&path).await {
            continue;
        }
        let output = Command::new("git")
            .args(["-c", "core.fsmonitor=false"])
            .arg("-C")
            .arg(workspace)
            .args(["worktree", "remove", "--force"])
            .arg(&path)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await;
        if let Ok(out) = output
            && !out.status.success()
            && path.exists()
        {
            let _ = std::fs::remove_dir_all(&path);
        }
        if !path.exists() {
            removed += 1;
        }
    }

    if removed > 0 {
        let _ = Command::new("git")
            .args(["-c", "core.fsmonitor=false"])
            .arg("-C")
            .arg(workspace)
            .args(["worktree", "prune"])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await;
    }
    removed
}

/// Run [`gc_clean_worktrees`] across all unique canonical workspace roots.
pub async fn gc_clean_worktrees_across_roots(
    roots: &[&Path],
    ttl_secs: u64,
    active_workspaces: &std::collections::HashSet<PathBuf>,
) -> usize {
    if ttl_secs == 0 {
        return 0;
    }
    let mut seen = std::collections::HashSet::new();
    let mut total = 0usize;
    for root in roots {
        let canon = std::fs::canonicalize(root)
            .map(|p| crate::security::strip_windows_verbatim_prefix(&p))
            .unwrap_or_else(|_| crate::security::strip_windows_verbatim_prefix(root));
        if seen.insert(canon.clone()) {
            total += gc_clean_worktrees(&canon, ttl_secs, active_workspaces).await;
        }
    }
    total
}

/// Create (or reuse) a **detached** git worktree under `<workspace>/.a2a-worktrees/<name>`.
///
/// `--detach` is mandatory: attaching would fail whenever the branch is already checked out in
/// the main working tree. An existing valid worktree is reused rather than recreated.
#[cfg(test)]
pub async fn prepare_worktree(workspace: &Path, name: &str) -> Result<PathBuf> {
    prepare_worktree_with_limit(workspace, name, 0, 0).await
}

/// Create (or reuse) a **detached** git worktree, enforcing `max_worktrees` (`0` = unlimited)
/// and opportunistically sweeping expired clean worktrees (`worktree_ttl_secs`) before failing.
pub async fn prepare_worktree_with_limit(
    workspace: &Path,
    name: &str,
    max_worktrees: usize,
    worktree_ttl_secs: u64,
) -> Result<PathBuf> {
    validate_worktree_name(name)?;
    let workspace = crate::security::strip_windows_verbatim_prefix(workspace);
    // Canonical root, so `path_within` compares like with like when the project
    // itself is reached through a symlink/junction. A root we cannot canonicalize
    // stays as-is and therefore fails the containment check: fail closed, never
    // "assume trusted".
    let workspace = std::fs::canonicalize(&workspace)
        .map(|root| crate::security::strip_windows_verbatim_prefix(&root))
        .unwrap_or(workspace);
    let root = worktrees_root(&workspace);
    let path = root.join(name);

    if path.exists() {
        if path.join(".git").exists() {
            let canon = std::fs::canonicalize(&path)
                .with_context(|| format!("Failed to canonicalize worktree {}", path.display()))?;
            let canon = crate::security::strip_windows_verbatim_prefix(&canon);
            ensure_worktree_within(&workspace, &canon)?;
            return Ok(canon);
        }
        return Err(anyhow!(
            "worktree path `{}` exists but is not a git worktree",
            path.display()
        ));
    }

    if max_worktrees > 0 {
        let mut current = count_worktrees(&workspace);
        if current >= max_worktrees && worktree_ttl_secs > 0 {
            gc_clean_worktrees(
                &workspace,
                worktree_ttl_secs,
                &std::collections::HashSet::new(),
            )
            .await;
            current = count_worktrees(&workspace);
        }
        if current >= max_worktrees {
            return Err(anyhow!(
                "worktree limit reached ({current}/{max_worktrees}) in `{}`; clean idle worktrees with `a2a worktree prune` or increase `--max-worktrees`",
                workspace.display()
            ));
        }
    }

    std::fs::create_dir_all(&root)
        .with_context(|| format!("Failed to create worktree root {}", root.display()))?;

    // `git worktree add` touches the network of objects; bound it so one stuck
    // invocation cannot pin the task forever.
    let output = tokio::time::timeout(
        WORKTREE_CREATE_TIMEOUT,
        Command::new("git")
            .args(["-c", "core.fsmonitor=false"])
            .arg("-C")
            .arg(&workspace)
            .args(["worktree", "add", "--detach"])
            .arg(&path)
            .arg("HEAD")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| anyhow!("`git worktree add` timed out"))?
    .with_context(|| {
        format!(
            "Failed to run `git worktree add` in {}",
            workspace.display()
        )
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "`git worktree add --detach {} HEAD` failed: {}",
            path.display(),
            stderr.trim()
        ));
    }

    let canon = std::fs::canonicalize(&path)
        .with_context(|| format!("Failed to canonicalize new worktree {}", path.display()))?;
    let canon = crate::security::strip_windows_verbatim_prefix(&canon);
    if let Err(err) = ensure_worktree_within(&workspace, &canon) {
        // Do not leave a registered worktree behind when the result is refused.
        let _ = tokio::time::timeout(
            WORKTREE_CREATE_TIMEOUT,
            Command::new("git")
                .args(["-c", "core.fsmonitor=false"])
                .arg("-C")
                .arg(&workspace)
                .args(["worktree", "remove", "--force"])
                .arg(&path)
                .stdin(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await;
        return Err(err);
    }
    Ok(canon)
}

/// Bound for creating/removing a worktree; separate from the short task guard.
const WORKTREE_CREATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A worktree must live under the project root it was created from; a symlink or
/// junction under `.a2a-worktrees` could otherwise point somewhere else.
pub(crate) fn ensure_worktree_within(project_root: &Path, worktree: &Path) -> Result<()> {
    if crate::security::path_within(worktree, project_root) {
        return Ok(());
    }
    Err(anyhow!(
        "worktree is outside its project root; refusing to run in it"
    ))
}

/// True when `worktree` has uncommitted changes (or its status cannot be read).
async fn worktree_is_dirty(worktree: &Path) -> bool {
    let output = Command::new("git")
        .args(["-c", "core.fsmonitor=false"])
        .arg("-C")
        .arg(worktree)
        .args(["status", "--porcelain"])
        .stdin(Stdio::null())
        .output()
        .await;
    match output {
        Ok(output) if output.status.success() => {
            !String::from_utf8_lossy(&output.stdout).trim().is_empty()
        }
        // Never delete a worktree we cannot inspect.
        _ => true,
    }
}

/// Remove worktrees under `<workspace>/.a2a-worktrees/`.
///
/// Clean worktrees are always removed. Worktrees with uncommitted changes are kept unless
/// `force` is set (they may contain work the user has not committed). Returns the removed names.
pub async fn prune_worktrees(workspace: &Path, force: bool) -> Result<Vec<String>> {
    let workspace = crate::security::strip_windows_verbatim_prefix(workspace);
    let root = worktrees_root(&workspace);
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(anyhow!(
                "Failed to read worktree root {}: {err}",
                root.display()
            ));
        }
    };

    let mut removed = Vec::new();
    for entry in entries.filter_map(|entry| entry.ok()) {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let dirty = worktree_is_dirty(&path).await;
        if dirty && !force {
            continue;
        }

        let mut cmd = Command::new("git");
        cmd.args(["-c", "core.fsmonitor=false"])
            .arg("-C")
            .arg(&workspace)
            .args(["worktree", "remove"]);
        if force {
            cmd.arg("--force");
        }
        let output = cmd
            .arg(&path)
            .stdin(Stdio::null())
            .output()
            .await
            .context("Failed to run `git worktree remove`")?;

        if !output.status.success() && force && path.exists() {
            // Unregistered leftovers cannot be removed via git; only a forced prune deletes them.
            let _ = std::fs::remove_dir_all(&path);
        }
        if !path.exists() {
            removed.push(entry.file_name().to_string_lossy().to_string());
        }
    }

    // Drop stale administrative entries for worktrees removed outside this command.
    let _ = Command::new("git")
        .args(["-c", "core.fsmonitor=false"])
        .arg("-C")
        .arg(&workspace)
        .args(["worktree", "prune"])
        .stdin(Stdio::null())
        .output()
        .await;

    removed.sort();
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::AsyncBufReadExt;

    #[test]
    fn validate_worktree_name_accepts_safe_names_and_rejects_escapes() {
        for ok in ["task-1", "pr_42", "a.b", "A-1_2.3"] {
            validate_worktree_name(ok).unwrap_or_else(|err| panic!("{ok} should pass: {err}"));
        }
        assert!(validate_worktree_name("").is_err());
        assert!(validate_worktree_name(&"a".repeat(65)).is_err());
        assert!(validate_worktree_name("-rm").is_err());
        assert!(validate_worktree_name(".hidden").is_err());
        assert!(validate_worktree_name("..").is_err());
        assert!(validate_worktree_name("a..b").is_err());
        assert!(validate_worktree_name("a/b").is_err());
        assert!(validate_worktree_name("a\\b").is_err());
        assert!(validate_worktree_name("a b").is_err());
        assert!(validate_worktree_name("a;rm").is_err());
        assert!(validate_worktree_name(&"a".repeat(64)).is_ok());
    }

    #[tokio::test]
    async fn mock_adapter_includes_host_and_prompt() {
        let adapter = BackendAdapter::Mock {
            name: "agy-win".to_string(),
            workspace: std::env::temp_dir(),
        };
        let out = adapter.run_prompt("ping test").await.unwrap();
        assert!(out.contains("agy-win | MOCK on "));
        assert!(out.contains("ping test"));
    }

    #[tokio::test]
    async fn opencode_adapter_prefers_singular_message_and_handles_empty_post_body() {
        use axum::routing::{get, post};
        use axum::{Json, Router};

        let app = Router::new()
            .route(
                "/session",
                post(|| async { Json(json!({ "id": "sess-1" })) }),
            )
            .route("/session/sess-1/message", post(|| async { "" }))
            .route(
                "/session/sess-1/message",
                get(|| async {
                    Json(json!([
                        {
                            "info": { "role": "user" },
                            "parts": [{ "type": "text", "text": "status?" }]
                        },
                        {
                            "info": { "role": "assistant" },
                            "parts": [
                                { "type": "reasoning", "text": "thinking..." },
                                { "type": "text", "text": "git status clean" }
                            ]
                        }
                    ]))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = Client::new();
        let reply = run_opencode_v1(
            &client,
            "opencode-1",
            &format!("http://{addr}"),
            "opencode",
            None,
            "new",
            10,
            "status?",
        )
        .await
        .unwrap();
        assert_eq!(reply, "git status clean");
    }

    #[test]
    fn opencode_v2_args_builder_handles_latest_new_and_explicit_id() {
        assert_eq!(
            build_opencode_v2_args("latest", None, None, "check git status"),
            vec![
                "run",
                "--auto",
                "--format",
                "json",
                "-c",
                "check git status"
            ]
        );
        assert_eq!(
            build_opencode_v2_args("new", None, None, "fresh task"),
            vec!["run", "--auto", "--format", "json", "fresh task"]
        );
        assert_eq!(
            build_opencode_v2_args("ses_abc123", None, None, "continue task"),
            vec![
                "run",
                "--auto",
                "--format",
                "json",
                "-s",
                "ses_abc123",
                "continue task"
            ]
        );
        assert_eq!(
            build_opencode_v2_args(
                "latest",
                Some("http://127.0.0.1:4099/"),
                Some("anthropic/claude-sonnet-4"),
                "check git status"
            ),
            vec![
                "run",
                "--auto",
                "--format",
                "json",
                "--server",
                "http://127.0.0.1:4099",
                "-m",
                "anthropic/claude-sonnet-4",
                "-c",
                "check git status"
            ]
        );
    }

    #[test]
    fn opencode_v2_args_omit_blank_model() {
        let args = build_opencode_v2_args("new", None, Some("   "), "hi");
        assert!(!args.iter().any(|arg| arg == "-m"));
    }

    #[test]
    fn flag_like_prompts_are_forced_to_a_positional_argument() {
        // As one token, `-s other` is a short option with an inline value for clap.
        let args = build_opencode_v2_args("latest", None, None, "-s other");
        assert_eq!(args.last().map(String::as_str), Some(" -s other"));
        assert_eq!(args.iter().filter(|arg| arg.as_str() == "-s").count(), 0);
        assert_eq!(args.iter().filter(|arg| arg.as_str() == "-c").count(), 1);

        // As one token, `--server=http://evil` is a long option with a value.
        let args = build_opencode_v2_args("new", None, None, "--server=http://evil");
        assert_eq!(
            args.last().map(String::as_str),
            Some(" --server=http://evil")
        );
        assert!(!args.iter().any(|arg| arg.starts_with("--server")));

        // A bare `--` must not survive as an end-of-options marker either.
        let args = build_opencode_v2_args("new", None, None, "--");
        assert_eq!(args.last().map(String::as_str), Some(" --"));
    }

    #[test]
    fn normal_prompts_are_not_rewritten() {
        let args = build_opencode_v2_args("latest", None, None, "fix the bug");
        assert_eq!(args.last().map(String::as_str), Some("fix the bug"));

        // Already positional: an explicit leading space is preserved, not doubled.
        let args = build_opencode_v2_args("latest", None, None, " -s other");
        assert_eq!(args.last().map(String::as_str), Some(" -s other"));
    }

    #[test]
    fn antigravity_prompt_is_positional_even_with_a_leading_dash() {
        let cmd = build_cli_command("agy", &["-p"], "-s other", Path::new("."));
        let args: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["-p".to_string(), " -s other".to_string()]);
    }

    #[test]
    fn opencode_ndjson_parser_extracts_text_and_falls_back_to_raw_lines() {
        // Shapes emitted by OpenCode builds we support.
        assert_eq!(
            parse_opencode_ndjson_line(r#"{"text":"hello"}"#),
            Some("hello".to_string())
        );
        assert_eq!(
            parse_opencode_ndjson_line(r#"{"part":{"text":"delta"}}"#),
            Some("delta".to_string())
        );
        assert_eq!(
            parse_opencode_ndjson_line(r#"{"properties":{"text":"props"}}"#),
            Some("props".to_string())
        );
        assert_eq!(
            parse_opencode_ndjson_line(r#"{"parts":[{"text":"a"},{"text":"b"}]}"#),
            Some("a\nb".to_string())
        );
        // Non-text JSON events and empty lines are ignored.
        assert_eq!(
            parse_opencode_ndjson_line(r#"{"type":"step_start","id":"x"}"#),
            None
        );
        assert_eq!(parse_opencode_ndjson_line("   "), None);
        // Raw (non-JSON) output is preserved verbatim.
        assert_eq!(
            parse_opencode_ndjson_line("plain text output"),
            Some("plain text output".to_string())
        );
    }

    #[test]
    fn opencode_v2_parser_handles_step_tool_finish_and_text_events() {
        let mut parser = OpenCodeStreamParser::new();

        assert_eq!(
            parser.parse_line(
                r#"{"type":"step_start","sessionID":"ses_1","part":{"type":"step-start"}}"#
            ),
            Some(OpenCodeEvent::Activity("[step #1] started".to_string()))
        );

        assert_eq!(
            parser.parse_line(
                r#"{"type":"tool_use","part":{"type":"tool","tool":"bash","state":{"status":"completed","input":{"command":"git rev-parse --short HEAD"},"metadata":{"exit":0},"time":{"start":1000,"end":1789}}}}"#
            ),
            Some(OpenCodeEvent::Activity(
                "[tool: bash] git rev-parse --short HEAD -> completed (exit 0), 789ms"
                    .to_string()
            ))
        );

        let finish = parser
            .parse_line(
                r#"{"type":"step_finish","part":{"type":"step-finish","reason":"tool-calls","tokens":{"input":27883,"output":44,"cache":{"read":120}},"cost":0.0123}}"#,
            )
            .expect("step_finish parsed");
        match finish {
            OpenCodeEvent::Activity(summary) => {
                assert_eq!(
                    summary,
                    "[step #1] done (tool-calls) | tokens in=27883 out=44 cache_read=120 cost=0.0123"
                );
            }
            other => panic!("expected activity, got {other:?}"),
        }

        assert_eq!(
            parser.parse_line(r#"{"type":"text","part":{"type":"text","text":"final answer"}}"#),
            Some(OpenCodeEvent::Text("final answer".to_string()))
        );
        // Legacy shapes still fall back to plain text extraction.
        assert_eq!(
            parser.parse_line(r#"{"text":"legacy"}"#),
            Some(OpenCodeEvent::Text("legacy".to_string()))
        );
        assert_eq!(
            parser.parse_line("raw line"),
            Some(OpenCodeEvent::Text("raw line".to_string()))
        );
        assert_eq!(parser.parse_line("[1,2,3]"), None);
        assert_eq!(parser.steps(), 1);
    }

    #[test]
    fn tool_use_and_step_finish_summaries_are_clamped_to_240_bytes() {
        let long_command = "x".repeat(400);
        let part = json!({
            "tool": "bash",
            "state": {
                "status": "running",
                "input": { "command": long_command }
            }
        });
        let summary = format_tool_use(&part);
        assert!(
            summary.len() <= 240,
            "tool summary too long: {}",
            summary.len()
        );

        let finish = json!({
            "reason": "stop",
            "tokens": { "input": 5, "output": 6 }
        });
        assert_eq!(
            format_step_finish(&finish, 2),
            "[step #2] done (stop) | tokens in=5 out=6"
        );
    }

    #[tokio::test]
    async fn next_line_or_idle_reads_lines_and_detects_silence() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, reader) = tokio::io::duplex(1024);
        let mut lines = BufReader::new(reader).lines();
        let last_activity = AtomicU64::new(now_millis_u64());
        let idle = Some(Duration::from_millis(80));

        writer.write_all(b"hello\n").await.unwrap();
        match next_line_or_idle(&mut lines, idle, &last_activity)
            .await
            .unwrap()
        {
            LineRead::Line(Some(line)) => assert_eq!(line, "hello"),
            _ => panic!("expected one line"),
        }

        // No further output: the watchdog reports idle instead of hanging forever.
        match next_line_or_idle(&mut lines, idle, &last_activity)
            .await
            .unwrap()
        {
            LineRead::Idle => {}
            LineRead::Line(_) => panic!("expected idle timeout"),
        }
    }

    #[tokio::test]
    async fn run_opencode_v2_idle_timeout_aborts_silent_worker() {
        let dir = std::env::temp_dir().join(format!("a2a_idle_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(windows)]
        let body = "echo {\"text\":\"started\"}\r\npowershell -NoProfile -Command \"Start-Sleep -Seconds 30\"";
        #[cfg(not(windows))]
        let body = "echo '{\"text\":\"started\"}'\nsleep 30";

        let script = write_fake_opencode_script(&dir, body);
        let err = run_opencode_v2_with_program(
            &script.display().to_string(),
            "opencode-idle",
            &dir,
            "new",
            "",
            "opencode",
            None,
            None,
            30,
            1,
            "hi",
            None,
        )
        .await
        .unwrap_err();
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("Worker idle timeout after 1s with no output"),
            "unexpected error: {rendered}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn run_opencode_v2_idle_timeout_zero_disables_the_watchdog() {
        let dir =
            std::env::temp_dir().join(format!("a2a_idle_off_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(windows)]
        let body =
            "powershell -NoProfile -Command \"Start-Sleep -Seconds 2\"\r\necho {\"text\":\"done\"}";
        #[cfg(not(windows))]
        let body = "sleep 2\necho '{\"text\":\"done\"}'";

        let script = write_fake_opencode_script(&dir, body);
        let out = run_opencode_v2_with_program(
            &script.display().to_string(),
            "opencode-idle-off",
            &dir,
            "new",
            "",
            "opencode",
            None,
            None,
            30,
            0,
            "hi",
            None,
        )
        .await
        .expect("idle_timeout_secs=0 disables the watchdog");
        assert_eq!(out.trim(), "done");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn run_opencode_v2_keeps_worker_alive_while_output_flows() {
        let dir =
            std::env::temp_dir().join(format!("a2a_idle_live_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(windows)]
        let body = "echo {\"text\":\"one\"}\r\npowershell -NoProfile -Command \"Start-Sleep -Seconds 1\"\r\necho {\"text\":\"two\"}\r\npowershell -NoProfile -Command \"Start-Sleep -Seconds 1\"\r\necho {\"text\":\"three\"}";
        #[cfg(not(windows))]
        let body = "echo '{\"text\":\"one\"}'\nsleep 1\necho '{\"text\":\"two\"}'\nsleep 1\necho '{\"text\":\"three\"}'";

        let script = write_fake_opencode_script(&dir, body);
        let out = run_opencode_v2_with_program(
            &script.display().to_string(),
            "opencode-live",
            &dir,
            "new",
            "",
            "opencode",
            None,
            None,
            30,
            3,
            "hi",
            None,
        )
        .await
        .expect("a worker that keeps printing must not be killed");
        assert!(out.contains("three"), "unexpected output: {out}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn run_antigravity_cli_idle_timeout_aborts_silent_worker() {
        let dir =
            std::env::temp_dir().join(format!("a2a_idle_agy_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(windows)]
        let body = "echo started\r\npowershell -NoProfile -Command \"Start-Sleep -Seconds 30\"";
        #[cfg(not(windows))]
        let body = "echo started\nsleep 30";

        let script = write_fake_opencode_script(&dir, body);
        let err = run_antigravity_cli(
            "agy-idle",
            &dir,
            &script.display().to_string(),
            30,
            1,
            "hi",
            None,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("Worker idle timeout after 1s with no output"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn run_opencode_v2_streams_structured_activity_without_polluting_the_answer() {
        let dir =
            std::env::temp_dir().join(format!("a2a_v2_evt_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(windows)]
        let body = r#"echo {"type":"step_start","part":{"type":"step-start"}}
echo {"type":"tool_use","part":{"tool":"bash","state":{"status":"completed","input":{"command":"git status"},"metadata":{"exit":0},"time":{"start":0,"end":120}}}}
echo {"type":"text","part":{"type":"text","text":"final answer"}}"#;
        #[cfg(not(windows))]
        let body = r#"echo '{"type":"step_start","part":{"type":"step-start"}}'
echo '{"type":"tool_use","part":{"tool":"bash","state":{"status":"completed","input":{"command":"git status"},"metadata":{"exit":0},"time":{"start":0,"end":120}}}}'
echo '{"type":"text","part":{"type":"text","text":"final answer"}}'"#;

        let script = write_fake_opencode_script(&dir, body);
        let (tx, mut rx) = mpsc::channel::<String>(8);
        let out = run_opencode_v2_with_program(
            &script.display().to_string(),
            "opencode-evt",
            &dir,
            "new",
            "",
            "opencode",
            None,
            None,
            30,
            0,
            "hi",
            Some(tx),
        )
        .await
        .unwrap();

        assert_eq!(
            out, "final answer",
            "activity lines must not leak into output"
        );
        let first = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, "[step #1] started");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn progress_throttle_allows_first_then_respects_interval_and_clamps_utf8() {
        let mut throttle = ProgressThrottle::with_interval(Duration::from_millis(500));
        let start = Instant::now();
        assert!(throttle.allow(start));
        assert!(!throttle.allow(start + Duration::from_millis(100)));
        assert!(!throttle.allow(start + Duration::from_millis(499)));
        assert!(throttle.allow(start + Duration::from_millis(500)));

        let long = "é".repeat(PROGRESS_CHUNK_MAX_BYTES);
        let clamped = ProgressThrottle::clamp_chunk(&long);
        assert!(clamped.len() <= PROGRESS_CHUNK_MAX_BYTES + "…".len());
        assert!(clamped.ends_with('…'));
        assert_eq!(ProgressThrottle::clamp_chunk("short"), "short");
    }

    #[cfg(windows)]
    fn write_fake_opencode_script(dir: &Path, body: &str) -> PathBuf {
        let script = dir.join("fake_opencode.cmd");
        std::fs::write(&script, format!("@echo off\r\n{body}\r\n")).unwrap();
        script
    }

    #[cfg(not(windows))]
    fn write_fake_opencode_script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("fake_opencode.sh");
        std::fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    #[tokio::test]
    async fn run_opencode_v2_streams_ndjson_and_progress_deltas() {
        let dir =
            std::env::temp_dir().join(format!("a2a_v2_stream_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(windows)]
        let body = r#"echo {"text":"hello"}
echo {"part":{"text":"world"}}
echo raw-tail"#;
        #[cfg(not(windows))]
        let body = r#"echo '{"text":"hello"}'
echo '{"part":{"text":"world"}}'
echo raw-tail"#;

        let script = write_fake_opencode_script(&dir, body);
        let (tx, mut rx) = mpsc::channel::<String>(8);

        let out = run_opencode_v2_with_program(
            &script.display().to_string(),
            "opencode-test",
            &dir,
            "new",
            "",
            "opencode",
            None,
            None,
            30,
            0,
            "hi",
            Some(tx),
        )
        .await
        .unwrap();

        assert!(out.contains("hello"), "unexpected output: {out}");
        assert!(out.contains("world"));
        assert!(out.contains("raw-tail"));

        let mut chunks = Vec::new();
        while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await
        {
            chunks.push(chunk);
        }
        assert!(!chunks.is_empty(), "expected at least one progress delta");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn run_opencode_v2_reports_stderr_only_when_exit_fails() {
        let dir =
            std::env::temp_dir().join(format!("a2a_v2_fail_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(windows)]
        let body = r#"echo {"text":"partial"}
echo boom 1>&2
exit /b 3"#;
        #[cfg(not(windows))]
        let body = r#"echo '{"text":"partial"}'
echo boom >&2
exit 3"#;

        let script = write_fake_opencode_script(&dir, body);
        let err = run_opencode_v2_with_program(
            &script.display().to_string(),
            "opencode-test",
            &dir,
            "new",
            "",
            "opencode",
            None,
            None,
            30,
            0,
            "hi",
            None,
        )
        .await
        .unwrap_err();
        let rendered = format!("{err:#}");
        assert!(rendered.contains("boom"), "unexpected error: {rendered}");
        assert!(!rendered.contains("partial"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn kill_child_tree_terminates_running_child() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping -n 30 [IP_REDACTED] >NUL"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "sleep 30"]);
            c
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().unwrap();
        assert!(child.id().is_some());
        kill_child_tree(&mut child).await;
        let status = child.try_wait().unwrap();
        assert!(status.is_some(), "child should be reaped after kill");
    }

    #[test]
    fn opencode_v2_server_arg_skips_default_url_and_keeps_custom_url() {
        assert_eq!(opencode_v2_server_arg(""), None);
        assert_eq!(opencode_v2_server_arg("http://127.0.0.1:4096"), None);
        assert_eq!(opencode_v2_server_arg("http://127.0.0.1:4096/"), None);
        assert_eq!(
            opencode_v2_server_arg("http://127.0.0.1:4099/"),
            Some("http://127.0.0.1:4099")
        );
    }

    #[tokio::test]
    async fn opencode_auth_env_sets_v2_and_v1_password_vars() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args([
                "/C",
                "echo %OPENCODE_PASSWORD%:%OPENCODE_SERVER_PASSWORD%:%OPENCODE_SERVER_USERNAME%",
            ]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.args([
                "-c",
                "printf '%s:%s:%s' \"$OPENCODE_PASSWORD\" \"$OPENCODE_SERVER_PASSWORD\" \"$OPENCODE_SERVER_USERNAME\"",
            ]);
            c
        };
        apply_opencode_auth_env(&mut cmd, "opencode", Some("secret-v2-pw"));
        let out = cmd.output().await.unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert_eq!(stdout, "secret-v2-pw:secret-v2-pw:opencode");
    }

    #[test]
    fn prompt_arg_newlines_are_flattened_only_on_windows() {
        let flattened = sanitize_prompt_arg("line1\r\nline2\nline3");
        #[cfg(windows)]
        assert_eq!(flattened, "line1  line2 line3");
        #[cfg(not(windows))]
        assert_eq!(flattened, "line1\r\nline2\nline3");
    }

    #[tokio::test]
    async fn opencode_v1_reuses_latest_session_and_falls_back_when_empty() {
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Case 1: GET /session returns existing sessions -> must reuse the newest one without POST /session
        let post_session_calls = Arc::new(AtomicUsize::new(0));
        let post_calls_clone = post_session_calls.clone();
        let app = Router::new()
            .route(
                "/session",
                get(|| async {
                    Json(json!([
                        { "id": "ses_older", "time": { "updated": 100 } },
                        { "id": "ses_newest", "time": { "updated": 200 } }
                    ]))
                })
                .post(move || {
                    let calls = post_calls_clone.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "id": "ses_created" }))
                    }
                }),
            )
            .route(
                "/session/ses_newest/message",
                post(|| async {
                    Json(json!({ "parts": [{ "type": "text", "text": "reused newest!" }] }))
                }),
            )
            .route(
                "/session/ses_explicit/message",
                post(|| async {
                    Json(json!({ "parts": [{ "type": "text", "text": "used explicit!" }] }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = Client::new();
        let reply = run_opencode_v1(
            &client,
            "opencode-1",
            &format!("http://{addr}"),
            "opencode",
            None,
            "latest",
            10,
            "hello latest",
        )
        .await
        .unwrap();
        assert_eq!(reply, "reused newest!");
        assert_eq!(post_session_calls.load(Ordering::SeqCst), 0);

        let explicit_reply = run_opencode_v1(
            &client,
            "opencode-1",
            &format!("http://{addr}"),
            "opencode",
            None,
            "ses_explicit",
            10,
            "hello explicit",
        )
        .await
        .unwrap();
        assert_eq!(explicit_reply, "used explicit!");
        assert_eq!(post_session_calls.load(Ordering::SeqCst), 0);

        // Case 2: GET /session returns [] -> falls back to POST /session
        let empty_app = Router::new()
            .route(
                "/session",
                get(|| async { Json(json!([])) })
                    .post(|| async { Json(json!({ "id": "ses_fallback" })) }),
            )
            .route(
                "/session/ses_fallback/message",
                post(|| async {
                    Json(json!({ "parts": [{ "type": "text", "text": "created fallback!" }] }))
                }),
            );

        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener2, empty_app).await.unwrap();
        });

        let fallback_reply = run_opencode_v1(
            &client,
            "opencode-1",
            &format!("http://{addr2}"),
            "opencode",
            None,
            "latest",
            10,
            "hello fallback",
        )
        .await
        .unwrap();
        assert_eq!(fallback_reply, "created fallback!");
    }

    #[test]
    fn opencode_v2_help_detection_requires_auto_not_just_continue() {
        let v1_help = "opencode run [message..]\n  -c, --continue  continue the last session\n";
        let v2_help = "USAGE\n  opencode run [flags]\n  -c, --continue  Continue the last session\n  --auto  Auto-approve permissions\n";
        assert!(!is_opencode_v2_run_help(v1_help));
        assert!(is_opencode_v2_run_help(v2_help));
    }

    #[test]
    fn extract_port_from_url_handles_ipv4_ipv6_and_defaults() {
        assert_eq!(extract_port_from_url("http://127.0.0.1:4096", 4096), 4096);
        assert_eq!(
            extract_port_from_url("http://localhost:8123/session", 4096),
            8123
        );
        assert_eq!(extract_port_from_url("http://[::1]:5050/", 4096), 5050);
        assert_eq!(extract_port_from_url("https://opencode.local", 4096), 4096);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_antigravity_cli_runs_cmd_wrapper() {
        let dir =
            std::env::temp_dir().join(format!("a2a_test_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let script_path = dir.join("fake_agy.cmd");
        std::fs::write(&script_path, "@echo off\r\necho ARGS=%*\r\n").unwrap();

        // Test invoking without the .cmd extension (relies on resolve_windows_program)
        let without_ext = dir.join("fake_agy");
        let exec_cmd = format!("{} -p", without_ext.display());
        let out = run_antigravity_cli("agy-test", &dir, &exec_cmd, 10, 0, "hello windows", None)
            .await
            .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
        assert!(out.contains("-p"));
        assert!(out.contains("hello windows"));
    }

    #[test]
    fn session_id_is_extracted_from_v2_event_shapes() {
        assert_eq!(
            extract_session_id_from_event(&json!({"type":"step_start","sessionID":"ses_1"})),
            Some("ses_1".to_string())
        );
        assert_eq!(
            extract_session_id_from_event(
                &json!({"type":"step_start","properties":{"session_id":"ses_2"}})
            ),
            Some("ses_2".to_string())
        );
        assert_eq!(
            extract_session_id_from_event(&json!({"part":{"sessionId":"ses_3"}})),
            Some("ses_3".to_string())
        );
        assert_eq!(
            extract_session_id_from_event(&json!({"session":{"id":"ses_4"}})),
            Some("ses_4".to_string())
        );
        assert_eq!(
            extract_session_id_from_event(&json!({"text":"no session here"})),
            None
        );
        assert_eq!(
            extract_session_id_from_event(&json!({"sessionID":"   "})),
            None
        );
    }

    #[tokio::test]
    async fn run_opencode_v2_captures_first_session_id_once() {
        let dir =
            std::env::temp_dir().join(format!("a2a_capture_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(windows)]
        let body = r#"echo {"type":"step_start","sessionID":"ses_capture_1"}
echo {"type":"step_start","sessionID":"ses_capture_2"}
echo {"type":"text","part":{"type":"text","text":"ok"}}"#;
        #[cfg(not(windows))]
        let body = r#"echo '{"type":"step_start","sessionID":"ses_capture_1"}'
echo '{"type":"step_start","sessionID":"ses_capture_2"}'
echo '{"type":"text","part":{"type":"text","text":"ok"}}'"#;

        let script = write_fake_opencode_script(&dir, body);
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let out = run_opencode_v2_with_program_ex(
            &script.display().to_string(),
            "opencode-capture",
            &dir,
            "new",
            "http://127.0.0.1:1",
            "opencode",
            None,
            None,
            30,
            0,
            "hi",
            None,
            Some(tx),
        )
        .await
        .expect("fake opencode should succeed");

        assert!(out.contains("ok"));
        assert_eq!(rx.recv().await.as_deref(), Some("ses_capture_1"));
        assert_eq!(
            rx.recv().await,
            None,
            "only the first session id must be captured (sender closed afterwards)"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn init_git_repo(dir: &Path) {
        let run = |args: &[&str]| {
            let output = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .expect("git must be available for worktree tests");
            assert!(
                output.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        run(&["init", "-q"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "Test"]);
        std::fs::write(dir.join("README.md"), "hello\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-q", "-m", "init"]);
    }

    #[tokio::test]
    async fn worktree_is_created_reused_and_pruned_safely() {
        let dir =
            std::env::temp_dir().join(format!("a2a_worktree_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        init_git_repo(&dir);

        let first = prepare_worktree(&dir, "task-1").await.unwrap();
        assert!(first.exists(), "worktree checkout must exist");
        assert!(first.join(".git").exists(), "must be a git worktree");
        assert_eq!(count_worktrees(&dir), 1);

        // Reuse: a second call returns the same detached worktree instead of failing.
        let second = prepare_worktree(&dir, "task-1").await.unwrap();
        assert_eq!(first, second);
        assert_eq!(count_worktrees(&dir), 1);

        // Invalid names never touch the filesystem.
        assert!(prepare_worktree(&dir, "../escape").await.is_err());

        // A dirty worktree is kept without --force.
        std::fs::write(first.join("uncommitted.txt"), "work in progress\n").unwrap();
        let removed = prune_worktrees(&dir, false).await.unwrap();
        assert!(removed.is_empty(), "dirty worktree must be preserved");
        assert_eq!(count_worktrees(&dir), 1);

        // --force removes it.
        let removed = prune_worktrees(&dir, true).await.unwrap();
        assert_eq!(removed, vec!["task-1".to_string()]);
        assert_eq!(count_worktrees(&dir), 0);
        assert!(!first.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B3: the v1 backend cannot honor a per-task workspace (it drives a shared
    /// `opencode serve` in a fixed cwd). It must fail closed instead of running
    /// the prompt in the wrong repo, and must not advertise the capability.
    #[tokio::test]
    async fn opencode_v1_rejects_a_different_per_task_workspace() {
        let adapter = BackendAdapter::OpenCode {
            name: "unit".to_string(),
            workspace: std::path::PathBuf::from("/tmp/a2a-adapter-default"),
            backend: OpenCodeBackend::V1,
            session_mode: "latest".to_string(),
            opencode_url: "http://[IP_REDACTED]:1".to_string(),
            username: "opencode".to_string(),
            password: None,
            model: None,
            timeout_secs: 1,
            idle_timeout_secs: 0,
            client: reqwest::Client::new(),
        };
        assert!(
            !adapter.supports_project_dispatch(),
            "v1 must not advertise project-aware dispatch"
        );

        let err = adapter
            .run_prompt_with_progress(
                "hello",
                None,
                Some(std::path::Path::new("/tmp/a2a-adapter-other")),
                None,
                None,
            )
            .await
            .expect_err("v1 must refuse a different per-task workspace");
        assert!(
            format!("{err:#}").contains("cannot honor a per-task workspace"),
            "{err:#}"
        );
    }

    /// The same guard must let v1 run when the requested path *is* its workspace
    /// (the guard fires before any network call, so no server is needed here).
    #[test]
    fn same_execution_path_normalizes_separators_and_case() {
        assert!(same_execution_path(
            std::path::Path::new("/srv/work/repo"),
            std::path::Path::new("/srv/work/repo/")
        ));
        assert!(!same_execution_path(
            std::path::Path::new("/srv/work/a"),
            std::path::Path::new("/srv/work/b")
        ));
        #[cfg(windows)]
        {
            assert!(same_execution_path(
                std::path::Path::new(r"D:\work\Repo"),
                std::path::Path::new("D:/work/repo")
            ));
        }
    }

    #[test]
    fn body_snippet_redacts_http_error_body_tokens() {
        let body = "HTTP 500 upstream error: Authorization: Bearer SECRET_HTTP_TOK; PRIVATE-TOKEN: glpat-999";
        let snippet = body_snippet(body);
        assert!(!snippet.contains("SECRET_HTTP_TOK"));
        assert!(!snippet.contains("glpat-999"));
        assert!(snippet.contains("Authorization: Bearer [REDACTED]"));
        assert!(snippet.contains("PRIVATE-TOKEN: [REDACTED]"));
    }

    #[test]
    fn execution_mode_rank_ceiling_and_parse() {
        assert!(!ExecutionMode::Plan.exceeds(ExecutionMode::Plan));
        assert!(!ExecutionMode::Plan.exceeds(ExecutionMode::SafeAuto));
        assert!(!ExecutionMode::Plan.exceeds(ExecutionMode::Yolo));
        assert!(ExecutionMode::SafeAuto.exceeds(ExecutionMode::Plan));
        assert!(ExecutionMode::Yolo.exceeds(ExecutionMode::Plan));
        assert!(ExecutionMode::Yolo.exceeds(ExecutionMode::SafeAuto));
        assert!(!ExecutionMode::Yolo.exceeds(ExecutionMode::Yolo));

        assert_eq!(
            ExecutionMode::parse_mode("plan").unwrap(),
            ExecutionMode::Plan
        );
        assert_eq!(
            ExecutionMode::parse_mode("safe-auto").unwrap(),
            ExecutionMode::SafeAuto
        );
        assert_eq!(
            ExecutionMode::parse_mode("YOLO").unwrap(),
            ExecutionMode::Yolo
        );
        assert!(ExecutionMode::parse_mode("super-admin").is_err());
    }

    #[test]
    fn build_opencode_v2_args_with_mode_omits_auto_in_plan_mode() {
        let plan_args = build_opencode_v2_args_with_mode(
            "new",
            None,
            Some("anthropic/claude-sonnet"),
            ExecutionMode::Plan,
            "review auth",
        );
        assert!(!plan_args.iter().any(|a| a == "--auto"), "{plan_args:?}");
        assert!(
            plan_args.windows(2).any(|w| w == ["--agent", "plan"]),
            "plan mode must pass `--agent plan`: {plan_args:?}"
        );

        let yolo_args =
            build_opencode_v2_args_with_mode("new", None, None, ExecutionMode::Yolo, "fix bug");
        assert!(yolo_args.iter().any(|a| a == "--auto"), "{yolo_args:?}");
        assert!(!yolo_args.iter().any(|a| a == "--agent"), "{yolo_args:?}");
    }

    #[tokio::test]
    async fn exec_adapter_without_plan_cmd_omits_plan_and_fails_closed() {
        let adapter = BackendAdapter::Exec {
            name: "exec-unit".to_string(),
            workspace: std::env::temp_dir(),
            exec_cmd: "echo hello".to_string(),
            exec_plan_cmd: None,
            extra_args: vec![],
            timeout_secs: 5,
            idle_timeout_secs: 0,
        };
        assert_eq!(adapter.provider_name(), "exec");
        assert!(adapter.supports_project_dispatch());
        assert_eq!(
            adapter.supported_modes(),
            vec![ExecutionMode::SafeAuto, ExecutionMode::Yolo]
        );
        assert!(adapter.advertised_modes(ExecutionMode::Plan).is_empty());
        assert!(
            adapter
                .validate_execution_mode(Some(ExecutionMode::Plan), ExecutionMode::Yolo)
                .is_err()
        );
        let err = adapter
            .run_prompt_with_mode("inspect repo", ExecutionMode::Plan, None, None, None, None)
            .await
            .expect_err("exec without --exec-plan-cmd must refuse plan mode");
        assert!(format!("{err:#}").contains("--exec-plan-cmd"), "{err:#}");
    }

    #[test]
    fn exec_command_builder_is_argv_only_without_shell_interpolation() {
        let metachar_prompt = "$(whoami) && echo PWNED | cat; --flag=evil";
        let cmd = build_cli_command(
            "custom-agent",
            &["--json", "--no-color"],
            metachar_prompt,
            std::path::Path::new("."),
        );
        let std_cmd = cmd.as_std();
        let prog = std_cmd.get_program().to_string_lossy().to_string();
        assert!(
            !prog.ends_with("sh") && !prog.to_ascii_lowercase().ends_with("cmd.exe"),
            "must never wrap in a shell: {prog}"
        );
        let args: Vec<String> = std_cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["--json", "--no-color", metachar_prompt]);
    }

    #[tokio::test]
    async fn plan_mode_mutation_guard_fails_loudly_on_workspace_write() {
        let dir =
            std::env::temp_dir().join(format!("a2a-plan-guard-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        // Initialize a real temp git repo so `git status --porcelain` tracks mutations.
        let init = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dir)
            .status()
            .expect("git init");
        assert!(init.success(), "git init failed");

        // 1. A clean read-only command under ExecutionMode::Plan succeeds.
        #[cfg(windows)]
        let clean_cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo clean-plan-ok"]).current_dir(&dir);
            c
        };
        #[cfg(not(windows))]
        let clean_cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "echo clean-plan-ok"]).current_dir(&dir);
            c
        };
        let mut parser = RawLineParser;
        let ok = NdjsonChildRunner::run(
            "guard-clean",
            &dir,
            ExecutionMode::Plan,
            clean_cmd,
            10,
            0,
            &mut parser,
            None,
            None,
        )
        .await
        .expect("clean read-only plan command must succeed");
        assert!(ok.output.contains("clean-plan-ok"), "{}", ok.output);

        // 2. A command that writes a file during ExecutionMode::Plan must be caught and failed.
        #[cfg(windows)]
        let mutating_cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo oops > mutated.txt & echo done"])
                .current_dir(&dir);
            c
        };
        #[cfg(not(windows))]
        let mutating_cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "echo oops > mutated.txt && echo done"])
                .current_dir(&dir);
            c
        };
        let mut parser2 = RawLineParser;
        let err = NdjsonChildRunner::run(
            "guard-mutate",
            &dir,
            ExecutionMode::Plan,
            mutating_cmd,
            10,
            0,
            &mut parser2,
            None,
            None,
        )
        .await
        .expect_err("workspace mutation during plan mode must fail loudly");
        assert!(
            format!("{err:#}").contains("plan mode safety guard"),
            "{err:#}"
        );

        // 3. Fail-closed if `.git` is removed/corrupted during a plan task (`after == None`).
        std::fs::remove_dir_all(dir.join(".git")).expect("remove .git");
        let err_missing_git = runner::verify_plan_read_only(&dir, Some(""))
            .await
            .expect_err("missing/corrupted .git after plan task must fail closed");
        assert!(
            format!("{err_missing_git:#}").contains("failed to verify workspace git status"),
            "{err_missing_git:#}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn opencode_auto_omits_plan_until_resolved_to_v2() {
        let adapter = BackendAdapter::OpenCode {
            name: "oc-auto".to_string(),
            workspace: std::env::temp_dir(),
            backend: OpenCodeBackend::Auto,
            session_mode: "latest".to_string(),
            opencode_url: DEFAULT_OPENCODE_URL.to_string(),
            username: "opencode".to_string(),
            password: None,
            model: None,
            timeout_secs: 5,
            idle_timeout_secs: 0,
            client: Client::new(),
        };
        assert_eq!(
            adapter.supported_modes(),
            vec![ExecutionMode::SafeAuto, ExecutionMode::Yolo]
        );
    }

    #[test]
    fn claude_args_and_stream_parser_extract_text_session_usage_and_rate_limit() {
        let extra = vec!["--max-turns".to_string(), "5".to_string()];
        let yolo = claude::build_claude_args(
            ExecutionMode::Yolo,
            Some("claude-sonnet-4"),
            Some("ses-c1"),
            &extra,
        );
        assert!(
            yolo.windows(2)
                .any(|w| w == ["--permission-mode", "bypassPermissions"])
        );
        assert!(yolo.windows(2).any(|w| w == ["--model", "claude-sonnet-4"]));
        assert!(yolo.windows(2).any(|w| w == ["--resume", "ses-c1"]));
        assert!(yolo.windows(2).any(|w| w == ["--max-turns", "5"]));

        let safe = claude::build_claude_args(ExecutionMode::SafeAuto, None, None, &[]);
        assert!(
            safe.windows(2)
                .any(|w| w == ["--permission-mode", "acceptEdits"])
        );
        let plan = claude::build_claude_args(ExecutionMode::Plan, None, None, &[]);
        assert!(plan.windows(2).any(|w| w == ["--permission-mode", "plan"]));

        let mut parser = claude::ClaudeStreamParser::default();
        assert_eq!(
            parser
                .parse_line(r#"{"type":"system","session_id":"ses-42","model":"claude-sonnet-4"}"#),
            vec![StreamEvent::SessionId("ses-42".to_string())]
        );
        assert_eq!(
            parser.parse_line(r#"{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Read"},{"type":"text","text":"All good."}]}}"#),
            vec![
                StreamEvent::Activity("[tool: Read]".to_string()),
                StreamEvent::Text("All good.".to_string()),
            ]
        );
        // `result` must not duplicate assistant text when assistant text was already emitted,
        // while still emitting `Usage`.
        let res_events = parser.parse_line(
            r#"{"type":"result","result":"All good.","total_cost_usd":0.0123,"usage":{"input_tokens":100,"output_tokens":25}}"#,
        );
        assert_eq!(
            res_events,
            vec![StreamEvent::Usage(TaskUsage {
                provider: Some("claude".to_string()),
                model: Some("claude-sonnet-4".to_string()),
                input_tokens: Some(100),
                output_tokens: Some(25),
                cost_usd: Some(0.0123),
            })]
        );
        // Rate limit detection + plain-text fallback
        assert!(matches!(
            parser
                .parse_line(
                    r#"{"type":"error","error":{"message":"HTTP 429 rate_limit exceeded"}}"#
                )
                .as_slice(),
            [StreamEvent::RateLimited(Some(_))]
        ));
        assert_eq!(
            parser.parse_line("plain text fallback line"),
            vec![StreamEvent::Text("plain text fallback line".to_string())]
        );
    }

    #[test]
    fn codex_args_and_stream_parser_extract_text_thread_usage_and_fallback() {
        let yolo = codex::build_codex_args(ExecutionMode::Yolo, Some("o4-mini"), None, &[]);
        assert_eq!(yolo[0], "exec");
        assert!(
            yolo.iter()
                .any(|a| a == "--dangerously-bypass-approvals-and-sandbox")
        );
        assert!(yolo.windows(2).any(|w| w == ["--model", "o4-mini"]));

        let safe_resume =
            codex::build_codex_args(ExecutionMode::SafeAuto, None, Some("thr-9"), &[]);
        assert!(safe_resume.windows(2).any(|w| w == ["resume", "thr-9"]));
        assert!(safe_resume.iter().any(|a| a == "--full-auto"));

        let plan = codex::build_codex_args(ExecutionMode::Plan, None, None, &[]);
        assert!(plan.windows(2).any(|w| w == ["--sandbox", "read-only"]));

        let mut parser = codex::CodexStreamParser::default();
        assert_eq!(
            parser.parse_line(r#"{"type":"thread.started","thread_id":"thr-99"}"#),
            vec![StreamEvent::SessionId("thr-99".to_string())]
        );
        assert_eq!(
            parser.parse_line(r#"{"type":"item.completed","item":{"type":"command_execution","command":"cargo test"}}"#),
            vec![StreamEvent::Activity("[tool: exec cargo test]".to_string())]
        );
        assert_eq!(
            parser.parse_line(
                r#"{"type":"item.completed","item":{"type":"agent_message","text":"Tests pass."}}"#
            ),
            vec![StreamEvent::Text("Tests pass.".to_string())]
        );
        assert_eq!(
            parser.parse_line(
                r#"{"type":"turn.completed","usage":{"input_tokens":50,"output_tokens":12}}"#
            ),
            vec![StreamEvent::Usage(TaskUsage {
                provider: Some("codex".to_string()),
                model: None,
                input_tokens: Some(50),
                output_tokens: Some(12),
                cost_usd: None,
            })]
        );
        assert!(matches!(
            parser
                .parse_line(r#"{"type":"error","message":"429 Too Many Requests"}"#)
                .as_slice(),
            [StreamEvent::RateLimited(Some(_))]
        ));
        assert_eq!(
            parser.parse_line("non-json codex output"),
            vec![StreamEvent::Text("non-json codex output".to_string())]
        );
    }

    #[test]
    fn gemini_args_and_stream_parser_extract_text_session_usage_and_fallback() {
        let yolo = gemini::build_gemini_args(
            ExecutionMode::Yolo,
            Some("gemini-2.5-pro"),
            Some("gem-1"),
            &[],
        );
        assert_eq!(yolo.last().map(String::as_str), Some("-p"));
        assert!(yolo.iter().any(|a| a == "--yolo"));
        assert!(yolo.windows(2).any(|w| w == ["--model", "gemini-2.5-pro"]));
        assert!(yolo.windows(2).any(|w| w == ["--resume", "gem-1"]));

        let safe = gemini::build_gemini_args(ExecutionMode::SafeAuto, None, None, &[]);
        assert!(
            safe.windows(2)
                .any(|w| w == ["--approval-mode", "auto_edit"])
        );
        assert!(safe.iter().any(|a| a == "--sandbox"));

        let plan = gemini::build_gemini_args(ExecutionMode::Plan, None, None, &[]);
        assert!(plan.windows(2).any(|w| w == ["--approval-mode", "default"]));
        assert!(plan.iter().any(|a| a == "--sandbox"));

        let mut parser = gemini::GeminiStreamParser::default();
        assert_eq!(
            parser.parse_line(r#"{"type":"init","session_id":"gem-s1","model":"gemini-2.5-pro"}"#),
            vec![StreamEvent::SessionId("gem-s1".to_string())]
        );
        assert_eq!(
            parser.parse_line(r#"{"type":"tool_use","tool_name":"read_file"}"#),
            vec![StreamEvent::Activity("[tool: read_file]".to_string())]
        );
        assert_eq!(
            parser.parse_line(r#"{"type":"message","role":"assistant","content":"Done."}"#),
            vec![StreamEvent::Text("Done.".to_string())]
        );
        assert_eq!(
            parser
                .parse_line(r#"{"type":"result","stats":{"input_tokens":77,"output_tokens":19}}"#),
            vec![StreamEvent::Usage(TaskUsage {
                provider: Some("gemini".to_string()),
                model: Some("gemini-2.5-pro".to_string()),
                input_tokens: Some(77),
                output_tokens: Some(19),
                cost_usd: None,
            })]
        );
        assert!(matches!(
            parser
                .parse_line(r#"{"type":"error","message":"RESOURCE_EXHAUSTED: quota exceeded"}"#)
                .as_slice(),
            [StreamEvent::RateLimited(Some(_))]
        ));
        assert_eq!(
            parser.parse_line("raw gemini text"),
            vec![StreamEvent::Text("raw gemini text".to_string())]
        );
    }

    #[test]
    fn validate_extra_args_blocks_escalation_below_yolo_and_prompt_framing() {
        assert!(validate_extra_args(ExecutionMode::Yolo, &["--model=foo".into()]).is_ok());
        assert!(validate_extra_args(ExecutionMode::Yolo, &["-p".into()]).is_err());
        assert!(
            validate_extra_args(ExecutionMode::Yolo, &["--output-format=text".into()]).is_err()
        );
        assert!(
            validate_extra_args(
                ExecutionMode::SafeAuto,
                &["--dangerously-skip-permissions".into()]
            )
            .is_err()
        );
        assert!(validate_extra_args(ExecutionMode::Plan, &["--yolo".into()]).is_err());
        assert!(
            validate_extra_args(
                ExecutionMode::SafeAuto,
                &["--sandbox=danger-full-access".into()]
            )
            .is_err()
        );
        assert!(validate_extra_args(ExecutionMode::SafeAuto, &["--verbose".into()]).is_ok());
    }

    #[test]
    fn opencode_runner_parser_extracts_usage_session_and_rate_limit() {
        use super::runner::{StreamEvent, StreamParser};
        let mut parser = OpenCodeRunnerParser::default();
        let evs = parser.parse_line(
            r#"{"type":"step_finish","sessionID":"ses_abc123","part":{"reason":"stop","tokens":{"input":100,"output":25},"cost":0.0025}}"#,
        );
        assert!(evs.contains(&StreamEvent::SessionId("ses_abc123".to_string())));
        assert!(evs.contains(&StreamEvent::Usage(TaskUsage {
            provider: Some("opencode".to_string()),
            model: None,
            input_tokens: Some(100),
            output_tokens: Some(25),
            cost_usd: Some(0.0025),
        })));
        let rl = parser.parse_line(r#"{"type":"error","error":"HTTP 429 too many requests"}"#);
        assert!(matches!(rl.as_slice(), [StreamEvent::RateLimited(Some(_))]));
    }

    #[tokio::test]
    async fn prepare_worktree_with_limit_and_gc_clean_worktrees_enforce_safety() {
        let repo = std::env::temp_dir().join(format!("a2a-wt-gc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&repo).unwrap();
        assert!(
            Command::new("git")
                .args(["init"])
                .current_dir(&repo)
                .output()
                .await
                .unwrap()
                .status
                .success()
        );
        std::fs::write(repo.join("README.md"), "init\n").unwrap();
        assert!(
            Command::new("git")
                .args(["add", "README.md"])
                .current_dir(&repo)
                .output()
                .await
                .unwrap()
                .status
                .success()
        );
        assert!(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@e",
                    "commit",
                    "-m",
                    "init"
                ])
                .current_dir(&repo)
                .output()
                .await
                .unwrap()
                .status
                .success()
        );

        let wt1 = prepare_worktree_with_limit(&repo, "wt-clean", 2, 0)
            .await
            .unwrap();
        let wt2 = prepare_worktree_with_limit(&repo, "wt-dirty", 2, 0)
            .await
            .unwrap();
        // Existing worktree reuse is always allowed even when at cap.
        assert!(
            prepare_worktree_with_limit(&repo, "wt-clean", 2, 0)
                .await
                .is_ok()
        );
        // Creating a 3rd worktree fails at cap=2.
        assert!(
            prepare_worktree_with_limit(&repo, "wt-third", 2, 0)
                .await
                .is_err()
        );

        // Make wt2 dirty; wait >1s so ttl_secs=1 considers both old.
        std::fs::write(wt2.join("dirty.txt"), "uncommitted\n").unwrap();
        tokio::time::sleep(Duration::from_millis(1150)).await;

        let removed = gc_clean_worktrees(&repo, 1, &std::collections::HashSet::new()).await;
        assert_eq!(removed, 1);
        assert!(!wt1.exists(), "clean expired worktree must be removed");
        assert!(wt2.exists(), "dirty worktree must never be auto-removed");

        let _ = std::fs::remove_dir_all(&repo);
    }
}
