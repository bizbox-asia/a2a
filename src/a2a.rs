use anyhow::{Context, Result, anyhow, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCard {
    pub name: String,
    pub description: String,
    pub url: String,
    pub version: String,
    #[serde(default)]
    pub default_input_modes: Vec<String>,
    #[serde(default)]
    pub default_output_modes: Vec<String>,
    #[serde(default)]
    pub capabilities: AgentCapabilities,
    #[serde(default)]
    pub skills: Vec<AgentSkill>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<AgentRuntimeStatus>,
}

/// Public project identity advertised in the Agent Card. It never contains a
/// filesystem path: remote callers address projects by name or stable id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRef {
    pub name: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub default: bool,
}

/// One workspace a node serves. `ref` is an opaque, stable token derived from
/// the canonical path — never the path itself — so a card can describe where a
/// task may run without leaking the node's filesystem layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRef {
    /// Opaque, stable workspace token. Not a path; compare, don't parse.
    #[serde(rename = "ref")]
    pub r#ref: String,
    /// Project name serving this workspace (matches `ProjectRef::name`).
    pub project: String,
    /// True for the workspace used when a request omits a selector.
    pub default: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentRuntimeStatus {
    pub busy: bool,
    pub active_tasks: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Operating system of the node (`std::env::consts::OS`), e.g. `windows`, `linux`, `macos`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Number of tasks currently waiting in the `Submitted` state.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub queued_tasks: usize,
    /// Workspaces this node is allowed to run tasks in (canonical paths). The
    /// default workspace is always the first entry. Advertised only when the
    /// operator opts in with `A2A_EXPOSE_PATHS=1`; clients should use
    /// `workspace_refs` instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspaces: Vec<String>,
    /// Canonical path of the workspace used when a request omits an explicit
    /// workspace/project. Clients must never infer it from their own CWD. Sent
    /// only when `A2A_EXPOSE_PATHS=1`; otherwise see `default_workspace_ref`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_workspace: Option<String>,
    /// Path-free workspace handles (stable refs) for every served workspace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_refs: Vec<WorkspaceRef>,
    /// `ref` of the default workspace, when the node serves any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_workspace_ref: Option<String>,
    /// Fingerprint of the project catalog (`name`+`id` per entry). Clients compare
    /// it to know when a cached catalog is stale; it never contains paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_catalog_version: Option<String>,
    /// Project catalog served by this node (names/ids only, never filesystem paths).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<ProjectRef>,
    /// Project name of the default workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_project: Option<String>,
    /// Number of directories left under `<default workspace>/.a2a-worktrees/`.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub orphan_worktrees: usize,
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCapabilities {
    #[serde(default)]
    pub streaming: bool,
    #[serde(default)]
    pub push_notifications: bool,
    /// The node advertises a project catalog and enforces fail-closed project
    /// selection on multi-project nodes.
    #[serde(default)]
    pub project_aware_dispatch: bool,
    /// Canonical provider name serving this node (`opencode`, `exec`, `antigravity`, `mock`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Execution modes this node will accept (`plan`, `safe-auto`, `yolo`), already intersected
    /// with the server's `--permission-mode` ceiling.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_modes: Vec<String>,
    /// Server-side maximum execution mode ceiling (`plan`, `safe-auto`, `yolo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_permission_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSkill {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub examples: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcResponse {
    pub fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<Value>, code: i32, message: impl Into<String>) -> Self {
        Self::err_data(id, code, message, None)
    }

    /// Error with a machine-readable `data` payload. Used for routing refusals so
    /// a client can branch on `data.code` instead of matching prose.
    pub fn err_data(
        id: Option<Value>,
        code: i32,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// `error.data.code` for a send that named no project on a node that serves
/// more than one workspace (D3 in `docs/DECISION_ROUTING_V040.md`).
pub const ERR_UNRESOLVED_TARGET: &str = "UNRESOLVED_TARGET";
/// `error.data.code` for a project selector the node does not advertise.
pub const ERR_PROJECT_UNKNOWN: &str = "PROJECT_UNKNOWN";
/// `error.data.code` for a project name advertised by more than one workspace.
pub const ERR_PROJECT_AMBIGUOUS: &str = "PROJECT_AMBIGUOUS";
/// `error.data.code` for a project selector on a node whose backend cannot run
/// a per-task workspace (OpenCode v1).
pub const ERR_PROJECT_LEGACY_NODE: &str = "PROJECT_LEGACY_NODE";
/// `error.data.code` when a caller requests an execution mode (`plan` / `safe-auto` / `yolo`)
/// that exceeds the node's `--permission-mode` ceiling or is unsupported by the node's adapter.
pub const ERR_PERMISSION_MODE_EXCEEDED: &str = "PERMISSION_MODE_EXCEEDED";
/// Marker included in failed task status messages when the upstream LLM returned HTTP 429 /
/// quota exhaustion so `--fallback` auto-routing can retry the next ranked peer.
pub const ERR_UPSTREAM_RATE_LIMITED: &str = "UPSTREAM_RATE_LIMITED";

/// The stable `data` payload: a code plus the candidates the caller could use.
pub fn error_data(code: &str, available: &[String]) -> Value {
    json!({ "code": code, "available": available })
}

/// The code from an error payload, if the peer sent one.
pub fn error_code(data: Option<&Value>) -> Option<&str> {
    data?.get("code")?.as_str()
}

/// The candidate list from an error payload.
pub fn error_available(data: Option<&Value>) -> Vec<String> {
    data.and_then(|data| data.get("available"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// True when the code says "this node cannot serve this selector", which is a
/// skip for a broadcast rather than a broken node.
pub fn is_routing_refusal(code: &str) -> bool {
    matches!(
        code,
        ERR_UNRESOLVED_TARGET
            | ERR_PROJECT_UNKNOWN
            | ERR_PROJECT_AMBIGUOUS
            | ERR_PROJECT_LEGACY_NODE
    )
}

/// A JSON-RPC error kept structured: the text still renders exactly like the
/// old `A2A RPC error <code>: <message>`, but callers can branch on `code`
/// instead of matching prose.
#[derive(Debug, Clone)]
pub struct RpcError {
    pub rpc_code: i32,
    pub message: String,
    /// `error.data.code`, when the peer sent one.
    pub code: Option<String>,
    /// `error.data.available`, when the peer sent candidates.
    pub available: Vec<String>,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "A2A RPC error {}: {}", self.rpc_code, self.message)
    }
}

impl std::error::Error for RpcError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskState {
    Submitted,
    Working,
    Completed,
    Failed,
    Canceled,
}

impl TaskState {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Canceled)
    }
}

pub fn is_terminal_state_str(state: &str) -> bool {
    matches!(state, "completed" | "failed" | "canceled")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessagePart {
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A2aMessage {
    pub role: String,
    pub parts: Vec<MessagePart>,
    #[serde(default)]
    pub message_id: String,
}

impl A2aMessage {
    pub fn agent_text(text: impl Into<String>) -> Self {
        Self {
            role: "agent".to_string(),
            parts: vec![MessagePart {
                kind: "text".to_string(),
                text: text.into(),
            }],
            message_id: Uuid::new_v4().simple().to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskStatus {
    pub state: TaskState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<A2aMessage>,
}

/// Maximum number of structured activity entries retained per task (FIFO ring buffer).
pub const TASK_EVENT_MAX_ENTRIES: usize = 30;
/// Maximum UTF-8 byte length of one activity summary (keeps a task snapshot small).
pub const TASK_EVENT_SUMMARY_MAX_BYTES: usize = 512;

/// One compact structured activity line (tool use, step marker, assistant text).
///
/// Raw stdout/stderr is never stored here: only short, already-formatted summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskActivityEntry {
    pub ts_ms: u64,
    pub kind: String,
    pub summary: String,
}

impl TaskActivityEntry {
    pub fn new(kind: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            ts_ms: now_millis(),
            kind: kind.into(),
            summary: truncate_utf8(summary.into(), TASK_EVENT_SUMMARY_MAX_BYTES),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub kind: String,
    pub status: TaskStatus,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<TaskArtifact>,
    /// Sticky OpenCode session id captured from the first `step_start` event (or supplied by
    /// the caller) so follow-up tasks can continue the same conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Opaque hash of the caller that owns `session_id` (never the token itself).
    /// A session may only be reused by the same owner, project and workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_owner: Option<String>,
    /// Workspace (or git worktree) this task actually executed in. Machine path:
    /// dropped from the wire unless the node runs with `A2A_EXPOSE_PATHS=1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// Opaque workspace handle matching the Agent Card's `workspace_refs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_ref: Option<String>,
    /// Project name resolved from the node's project catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// In-memory activity ring buffer; never persisted to `tasks.json`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<TaskActivityEntry>,
    /// Optional token / cost telemetry captured from the provider stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<crate::adapters::TaskUsage>,
}

/// Derive a short `kind` tag from a formatted activity summary.
pub fn classify_activity_kind(summary: &str) -> String {
    let trimmed = summary.trim();
    let Some(rest) = trimmed.strip_prefix('[') else {
        return "text".to_string();
    };
    let Some(end) = rest.find(']') else {
        return "text".to_string();
    };
    let tag = rest[..end].trim();
    if tag.starts_with("tool:") || tag.starts_with("tool ") {
        "tool".to_string()
    } else if tag.starts_with("step") {
        "step".to_string()
    } else {
        "text".to_string()
    }
}

/// Truncate `text` to at most `max_bytes` on a UTF-8 boundary.
pub fn truncate_utf8(mut text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskArtifact {
    pub name: String,
    pub content: String,
}

impl Task {
    pub fn new(id: String, state: TaskState, message: Option<A2aMessage>) -> Self {
        let created_at = now_millis();
        Self {
            id,
            kind: "task".to_string(),
            status: TaskStatus { state, message },
            created_at,
            updated_at: created_at,
            artifacts: Vec::new(),
            session_id: None,
            session_owner: None,
            workspace: None,
            workspace_ref: None,
            project: None,
            events: Vec::new(),
            usage: None,
        }
    }

    /// Wire copy. `workspace` is a machine path, so it is dropped unless the node
    /// opted into exposing paths; `workspace_ref` is always kept and is derived
    /// from the stored path for tasks that predate refs.
    pub fn for_wire(&self, expose_paths: bool) -> Task {
        let mut copy = self.clone();
        // The owner is a hash of the caller's credentials: a handle for the node,
        // never part of any response (an unkeyed hash would ship a dictionary
        // target for offline token guessing).
        copy.session_owner = None;
        if copy.workspace_ref.is_none()
            && let Some(workspace) = copy.workspace.as_deref()
        {
            copy.workspace_ref = Some(crate::project::workspace_ref(std::path::Path::new(
                workspace,
            )));
        }
        if !expose_paths {
            copy.workspace = None;
        }
        copy
    }

    /// Append one activity entry, dropping the oldest when the ring buffer is full.
    pub fn push_event(&mut self, kind: impl Into<String>, summary: impl Into<String>) {
        if self.events.len() >= TASK_EVENT_MAX_ENTRIES {
            let overflow = self.events.len() + 1 - TASK_EVENT_MAX_ENTRIES;
            self.events.drain(..overflow);
        }
        self.events.push(TaskActivityEntry::new(kind, summary));
    }

    /// Move the task to `state` unless it already reached a terminal state.
    ///
    /// Terminal states are immutable: a `tasks/cancel` racing `finalize_task` can no longer
    /// overwrite `canceled` with `completed`. Returns `true` when the transition was applied.
    pub fn transition(&mut self, state: TaskState, message: Option<A2aMessage>) -> bool {
        if self.status.state.is_terminal() {
            return false;
        }
        self.status = TaskStatus { state, message };
        self.updated_at = now_millis().max(self.updated_at.saturating_add(1));
        true
    }

    /// Replace the in-flight status message (live worker output) without changing the state.
    ///
    /// Returns `false` when the task is already terminal, so late progress deltas from an
    /// aborted backend can never resurrect a finished task.
    pub fn set_progress_message(&mut self, text: impl Into<String>) -> bool {
        if self.status.state.is_terminal() {
            return false;
        }
        self.status.message = Some(A2aMessage::agent_text(text));
        self.updated_at = now_millis().max(self.updated_at.saturating_add(1));
        true
    }
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// Maximum accepted length of a caller-supplied session id.
pub const SESSION_ID_MAX_LEN: usize = 128;

/// Validate a caller-supplied OpenCode session id before it is placed on a command line.
///
/// Session ids are interpolated into `opencode -s <id>`, so this rejects anything that could
/// become an extra CLI flag (leading `-`), carries control characters, or uses characters
/// OpenCode never emits. Only `[a-zA-Z0-9._:-]` is allowed, length 1..=128.
pub fn validate_session_id(id: &str) -> Result<()> {
    if id.is_empty() {
        return Err(anyhow!("session_id must not be empty"));
    }
    if id.len() > SESSION_ID_MAX_LEN {
        return Err(anyhow!(
            "session_id must be at most {SESSION_ID_MAX_LEN} characters"
        ));
    }
    if id.starts_with('-') {
        return Err(anyhow!(
            "session_id must not start with '-' (argument injection guard)"
        ));
    }
    if let Some(bad) = id
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-')))
    {
        return Err(anyhow!(
            "session_id contains invalid character {:?}; allowed: [a-zA-Z0-9._:-]",
            bad
        ));
    }
    Ok(())
}

pub fn extract_user_text(params: &Value) -> Option<String> {
    let parts = params.get("message")?.get("parts")?.as_array()?;
    let texts: Vec<&str> = parts
        .iter()
        .filter_map(|p| p.get("text").and_then(Value::as_str))
        .collect();
    if texts.is_empty() {
        None
    } else {
        Some(texts.join("\n"))
    }
}

pub fn extract_result_text(result: &Value) -> String {
    let mut texts = Vec::new();
    let collect = |parts: Option<&Value>, out: &mut Vec<String>| {
        if let Some(arr) = parts.and_then(Value::as_array) {
            for p in arr {
                if let Some(t) = p.get("text").and_then(Value::as_str) {
                    out.push(t.to_string());
                }
            }
        }
    };

    collect(result.get("parts"), &mut texts);
    if let Some(status) = result.get("status")
        && let Some(msg) = status.get("message")
    {
        collect(msg.get("parts"), &mut texts);
    }
    if let Some(artifacts) = result.get("artifacts").and_then(Value::as_array) {
        for art in artifacts {
            collect(art.get("parts"), &mut texts);
            if let Some(content) = art.get("content").and_then(Value::as_str) {
                let name = art.get("name").and_then(Value::as_str).unwrap_or("unnamed");
                texts.push(format!("[artifact: {name}]\n{content}"));
            }
        }
    }

    if let Some(usage_val) = result.get("usage")
        && let Ok(usage) = serde_json::from_value::<crate::adapters::TaskUsage>(usage_val.clone())
        && let Some(summary) = usage.format_summary()
    {
        texts.push(summary);
    }

    if texts.is_empty() {
        serde_json::to_string_pretty(result).unwrap_or_else(|_| result.to_string())
    } else {
        texts.join("\n")
    }
}

/// Declared-body precheck: refuse a peer response that announces more than the
/// shared cap before reading a byte.
fn check_declared_body_length(declared: Option<u64>, url: &str) -> Result<()> {
    let cap = crate::iroh_transport::MAX_RESPONSE_BYTES as u64;
    if let Some(len) = declared
        && len > cap
    {
        bail!("response from {url} declares {len} bytes, over the {cap}-byte cap");
    }
    Ok(())
}

/// Append one peer-supplied chunk while enforcing the shared response cap, so a
/// chunked/endless HTTP body cannot exhaust memory (the Iroh path already caps
/// at [`crate::iroh_transport::MAX_RESPONSE_BYTES`]).
fn append_capped_body(body: &mut Vec<u8>, chunk: &[u8], url: &str) -> Result<()> {
    let cap = crate::iroh_transport::MAX_RESPONSE_BYTES;
    if body.len().saturating_add(chunk.len()) > cap {
        bail!("response from {url} exceeded the {cap}-byte cap");
    }
    body.extend_from_slice(chunk);
    Ok(())
}

/// Read a peer HTTP response body with the shared size cap (declared length and
/// streamed bytes are both checked).
async fn read_response_capped(resp: reqwest::Response, url: &str) -> Result<Vec<u8>> {
    check_declared_body_length(resp.content_length(), url)?;
    let mut body = Vec::new();
    let mut resp = resp;
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("Failed to read response body from {url}"))?
    {
        append_capped_body(&mut body, &chunk, url)?;
    }
    Ok(body)
}

pub async fn fetch_agent_card(
    client: &Client,
    base_url: &str,
    token: Option<&str>,
) -> Result<AgentCard> {
    if crate::iroh_transport::is_iroh_url(base_url) {
        return crate::iroh_transport::iroh_fetch_agent_card(
            base_url,
            token,
            Duration::from_secs(15),
        )
        .await;
    }
    let url = format!("{}/.well-known/agent.json", base_url.trim_end_matches('/'));
    let mut req = client.get(&url);
    if let Some(tok) = token
        && !tok.is_empty()
    {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?
        .error_for_status()
        .with_context(|| format!("GET {url} returned error status"))?;
    let body = read_response_capped(resp, &url).await?;
    serde_json::from_slice::<AgentCard>(&body)
        .with_context(|| format!("Invalid AgentCard JSON from {url}"))
}

pub async fn rpc_call(
    client: &Client,
    base_url: &str,
    token: Option<&str>,
    method: &str,
    params: Value,
) -> Result<Value> {
    if crate::iroh_transport::is_iroh_url(base_url) {
        let timeout = match method {
            "tasks/list" | "tasks/get" | "tasks/cancel" | "mesh/pair" | "mesh/config/get"
            | "mesh/config/push" => Duration::from_secs(15),
            _ => Duration::from_secs(300),
        };
        return crate::iroh_transport::iroh_rpc_call(base_url, token, method, params, timeout)
            .await;
    }
    let url = format!("{}/", base_url.trim_end_matches('/'));
    let body = json!({
        "jsonrpc": "2.0",
        "id": Uuid::new_v4().to_string(),
        "method": method,
        "params": params,
    });
    let mut req = client.post(&url).json(&body);
    if let Some(tok) = token
        && !tok.is_empty()
    {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("POST {url} ({method}) failed"))?
        .error_for_status()
        .with_context(|| format!("POST {url} ({method}) returned HTTP error"))?;
    let body = read_response_capped(resp, &url).await?;
    let rpc: JsonRpcResponse = serde_json::from_slice(&body)
        .with_context(|| format!("Invalid JSON-RPC response from {url}"))?;
    if let Some(err) = rpc.error {
        return Err(anyhow::Error::new(RpcError {
            rpc_code: err.code,
            code: error_code(err.data.as_ref()).map(str::to_string),
            available: error_available(err.data.as_ref()),
            message: err.message,
        }));
    }
    rpc.result
        .ok_or_else(|| anyhow!("A2A RPC response missing result"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn err_data_round_trips_a_stable_code_and_candidates() {
        let response = JsonRpcResponse::err_data(
            Some(json!("1")),
            -32602,
            "project `erp` is not served by this node; available: beta",
            Some(error_data(ERR_PROJECT_UNKNOWN, &["beta".to_string()])),
        );
        let wire = serde_json::to_value(&response).unwrap();
        assert_eq!(wire["error"]["data"]["code"], "PROJECT_UNKNOWN");
        assert_eq!(wire["error"]["data"]["available"], json!(["beta"]));

        let parsed: JsonRpcResponse = serde_json::from_value(wire).unwrap();
        let data = parsed.error.unwrap().data;
        assert_eq!(error_code(data.as_ref()), Some(ERR_PROJECT_UNKNOWN));
        assert_eq!(error_available(data.as_ref()), vec!["beta".to_string()]);

        // Plain `err` keeps the old wire shape: no `data` key at all.
        let plain =
            serde_json::to_value(JsonRpcResponse::err(Some(json!("2")), -32601, "nope")).unwrap();
        assert!(plain["error"].get("data").is_none());
        assert_eq!(error_code(None), None);
        assert!(error_available(None).is_empty());
    }

    #[test]
    fn routing_refusal_codes_are_the_only_ones_treated_as_skips() {
        for code in [
            ERR_UNRESOLVED_TARGET,
            ERR_PROJECT_UNKNOWN,
            ERR_PROJECT_AMBIGUOUS,
            ERR_PROJECT_LEGACY_NODE,
        ] {
            assert!(is_routing_refusal(code), "{code}");
        }
        assert!(!is_routing_refusal("INTERNAL_ERROR"));
        assert!(!is_routing_refusal("UNAUTHORIZED"));
    }

    #[test]
    fn rpc_error_keeps_the_legacy_text_and_exposes_the_code() {
        let error = RpcError {
            rpc_code: -32602,
            message: "workspace/project selection is required".to_string(),
            code: Some(ERR_UNRESOLVED_TARGET.to_string()),
            available: vec!["alpha".to_string(), "beta".to_string()],
        };
        assert_eq!(
            error.to_string(),
            "A2A RPC error -32602: workspace/project selection is required",
            "old clients and logs must see the same line as before"
        );
        let anyhow_error = anyhow::Error::new(error);
        let downcast = anyhow_error
            .downcast_ref::<RpcError>()
            .expect("structured error survives anyhow");
        assert_eq!(downcast.code.as_deref(), Some(ERR_UNRESOLVED_TARGET));
        assert_eq!(downcast.available, vec!["alpha", "beta"]);
    }

    #[test]
    fn response_cap_rejects_declared_and_streamed_oversize() {
        use crate::iroh_transport::MAX_RESPONSE_BYTES;

        assert!(check_declared_body_length(Some(MAX_RESPONSE_BYTES as u64), "u").is_ok());
        assert!(check_declared_body_length(None, "u").is_ok());
        let err = check_declared_body_length(Some(MAX_RESPONSE_BYTES as u64 + 1), "u").unwrap_err();
        assert!(format!("{err}").contains("cap"), "{err}");

        // One byte over the cap is refused and the buffer is left untouched.
        let mut body = vec![0u8; MAX_RESPONSE_BYTES];
        let err = append_capped_body(&mut body, b"x", "u").unwrap_err();
        assert!(format!("{err}").contains("cap"), "{err}");
        assert_eq!(body.len(), MAX_RESPONSE_BYTES);

        let mut body = vec![0u8; MAX_RESPONSE_BYTES - 1];
        append_capped_body(&mut body, b"x", "u").unwrap();
        assert_eq!(body.len(), MAX_RESPONSE_BYTES);
    }

    #[tokio::test]
    async fn rpc_call_rejects_an_oversized_peer_body_and_still_parses_a_normal_one() {
        use axum::body::{Body, Bytes};
        use axum::routing::post;

        // Endless chunked body (no Content-Length) larger than the shared cap.
        let oversize = axum::Router::new().route(
            "/",
            post(|| async {
                let chunk = Bytes::from(vec![b'x'; 1024 * 1024]);
                let stream = futures_util::stream::iter(
                    (0..20).map(move |_| Ok::<_, std::io::Error>(chunk.clone())),
                );
                axum::response::Response::new(Body::from_stream(stream))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, oversize).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}");
        let err = rpc_call(&client, &url, None, "tasks/get", json!({}))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("cap"), "{err:#}");

        // A normal response still parses.
        let normal = axum::Router::new().route(
            "/",
            post(|| async { axum::Json(json!({"jsonrpc":"2.0","id":"1","result":{"ok":true}})) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, normal).await;
        });
        let val = rpc_call(
            &client,
            &format!("http://{addr}"),
            None,
            "tasks/get",
            json!({}),
        )
        .await
        .unwrap();
        assert_eq!(val["ok"], json!(true));
    }

    #[test]
    fn task_created_at_defaults_to_zero_when_absent_and_new_sets_timestamp() {
        let parsed: Task = serde_json::from_value(json!({
            "id": "legacy-task",
            "kind": "task",
            "status": { "state": "completed" }
        }))
        .unwrap();
        assert_eq!(parsed.created_at, 0);

        let fresh = Task::new("fresh".to_string(), TaskState::Working, None);
        assert!(fresh.created_at > 0);
    }

    #[test]
    fn task_transition_preserves_created_at_and_bumps_updated_at() {
        let mut task = Task::new("t".to_string(), TaskState::Submitted, None);
        let created = task.created_at;
        task.transition(TaskState::Working, None);
        assert_eq!(task.created_at, created);
        assert!(task.updated_at > created);
        task.transition(TaskState::Completed, Some(A2aMessage::agent_text("ok")));
        assert_eq!(task.created_at, created);
        assert_eq!(task.status.state, TaskState::Completed);
    }

    #[test]
    fn terminal_transition_is_immutable_against_late_finalize() {
        let mut task = Task::new("t".to_string(), TaskState::Working, None);
        assert!(task.transition(TaskState::Canceled, None));
        let canceled_at = task.updated_at;

        // A `finalize_task` racing `tasks/cancel` must not resurrect the task.
        assert!(!task.transition(TaskState::Completed, Some(A2aMessage::agent_text("done"))));
        assert_eq!(task.status.state, TaskState::Canceled);
        assert_eq!(task.updated_at, canceled_at);
        assert!(task.status.message.is_none());

        assert!(!task.transition(TaskState::Failed, None));
        assert!(!task.set_progress_message("late progress"));
        assert_eq!(task.status.state, TaskState::Canceled);
    }

    #[test]
    fn progress_message_updates_message_and_bumps_updated_at_monotonically() {
        let mut task = Task::new("t".to_string(), TaskState::Working, None);
        let before = task.updated_at;
        assert!(task.set_progress_message("compiling…"));
        assert!(task.updated_at > before);
        assert_eq!(task.status.state, TaskState::Working);
        assert_eq!(
            task.status.message.as_ref().unwrap().parts[0].text,
            "compiling…"
        );

        let first = task.updated_at;
        assert!(task.set_progress_message("compiling… tests"));
        assert!(task.updated_at > first);
        assert!(task.transition(TaskState::Completed, None));
    }

    #[test]
    fn extract_result_text_renders_artifact_content_with_header() {
        let result = json!({
            "id": "t1",
            "status": {
                "state": "completed",
                "message": { "role": "agent", "parts": [{ "kind": "text", "text": "done" }] }
            },
            "artifacts": [
                { "name": "git-diff", "content": "diff --git a/x b/x\n+line" }
            ]
        });
        let text = extract_result_text(&result);
        assert!(text.contains("done"));
        assert!(text.contains("[artifact: git-diff]"));
        assert!(text.contains("+line"));
    }

    #[test]
    fn extract_result_text_keeps_parts_only_artifacts() {
        let result = json!({
            "artifacts": [{
                "name": "legacy",
                "parts": [{ "kind": "text", "text": "artifact text" }]
            }]
        });
        assert_eq!(extract_result_text(&result), "artifact text");
    }

    #[test]
    fn task_events_ring_buffer_caps_entries_and_truncates_utf8_safe() {
        let mut task = Task::new("evt".to_string(), TaskState::Working, None);
        let long = "é".repeat(TASK_EVENT_SUMMARY_MAX_BYTES); // 2 bytes per char
        task.push_event("text", long);
        assert_eq!(task.events.len(), 1);
        let summary = &task.events[0].summary;
        assert!(summary.len() <= TASK_EVENT_SUMMARY_MAX_BYTES);
        assert!(std::str::from_utf8(summary.as_bytes()).is_ok());

        for index in 0..(TASK_EVENT_MAX_ENTRIES + 5) {
            task.push_event("tool", format!("event {index}"));
        }
        assert_eq!(task.events.len(), TASK_EVENT_MAX_ENTRIES);
        // Oldest entries were evicted; the newest survived.
        assert!(task.events.last().unwrap().summary.contains("event 34"));
        assert!(!task.events.iter().any(|e| e.summary == "event 0"));
    }

    #[test]
    fn task_events_are_omitted_from_json_when_empty() {
        let task = Task::new("plain".to_string(), TaskState::Working, None);
        let value = serde_json::to_value(&task).unwrap();
        assert!(value.get("events").is_none());

        let mut with_events = task;
        with_events.push_event("step", "[step #1] started");
        let value = serde_json::to_value(&with_events).unwrap();
        assert_eq!(value["events"][0]["kind"], "step");
        assert_eq!(value["events"][0]["summary"], "[step #1] started");
    }

    #[test]
    fn activity_kind_classifier_maps_tool_step_and_text() {
        assert_eq!(
            classify_activity_kind("[tool: shell] ls -> completed"),
            "tool"
        );
        assert_eq!(
            classify_activity_kind("[step #2] done (tool-calls)"),
            "step"
        );
        assert_eq!(classify_activity_kind("plain assistant text"), "text");
        assert_eq!(classify_activity_kind("[custom] whatever"), "text");
    }

    #[test]
    fn validate_session_id_accepts_opencode_shapes_and_rejects_injection() {
        for ok in ["ses_abc123", "ses-1.2:3", "A_b-c.9:0"] {
            validate_session_id(ok).unwrap_or_else(|err| panic!("{ok} should pass: {err}"));
        }

        // Empty / overlong / leading-dash / control chars / spaces / shell metacharacters.
        assert!(validate_session_id("").is_err());
        assert!(validate_session_id(&"a".repeat(SESSION_ID_MAX_LEN + 1)).is_err());
        assert!(validate_session_id("--help").is_err());
        assert!(validate_session_id("-s").is_err());
        assert!(validate_session_id("ses\nid").is_err());
        assert!(validate_session_id("ses id").is_err());
        assert!(validate_session_id("ses;rm -rf /").is_err());
        assert!(validate_session_id("ses$(whoami)").is_err());
        // Exactly at the limit is accepted.
        assert!(validate_session_id(&"a".repeat(SESSION_ID_MAX_LEN)).is_ok());
    }

    #[test]
    fn task_wire_copy_hides_workspace_unless_paths_are_exposed() {
        let plain = Task::new("t".to_string(), TaskState::Submitted, None);
        assert!(plain.workspace_ref.is_none());
        let value = serde_json::to_value(&plain).unwrap();
        assert!(value.get("workspace_ref").is_none(), "ref is optional");

        let mut task = plain;
        task.workspace = Some("D:/repo".to_string());
        task.workspace_ref = Some(crate::project::workspace_ref(std::path::Path::new(
            "D:/repo",
        )));

        // Default wire copy: ref only, no path; the in-memory task is untouched.
        let hidden = task.for_wire(false);
        assert!(hidden.workspace.is_none(), "path must not reach the wire");
        assert_eq!(
            hidden.workspace_ref.as_deref(),
            Some(crate::project::workspace_ref(std::path::Path::new("D:/repo")).as_str())
        );
        assert_eq!(
            task.workspace.as_deref(),
            Some("D:/repo"),
            "source unchanged"
        );

        // Opt-in: the path is preserved and the ref is still there.
        let exposed = task.for_wire(true);
        assert_eq!(exposed.workspace.as_deref(), Some("D:/repo"));
        assert_eq!(exposed.workspace_ref, hidden.workspace_ref);
    }

    /// The session owner is a hash of caller credentials: it must never be part
    /// of a response, or it becomes an offline target for token guessing.
    #[test]
    fn task_wire_copy_drops_the_session_owner() {
        let mut task = Task::new("owned".to_string(), TaskState::Completed, None);
        task.session_id = Some("ses_abc".to_string());
        task.session_owner = Some("tok:0123456789abcdef@[IP_REDACTED]".to_string());
        task.workspace = Some("D:/repo".to_string());

        for expose in [false, true] {
            let wire = task.for_wire(expose);
            assert!(wire.session_owner.is_none(), "owner must never ship");
            let value = serde_json::to_value(&wire).unwrap();
            assert!(
                value.get("session_owner").is_none(),
                "no session_owner key on the wire: {value}"
            );
        }
        assert!(
            task.session_owner.is_some(),
            "the node keeps the owner internally"
        );
    }

    /// Tasks persisted before refs existed still get a ref on the wire (derived
    /// from the stored path), so old task snapshots remain addressable.
    #[test]
    fn task_wire_copy_backfills_ref_for_legacy_tasks() {
        let mut legacy = Task::new("old".to_string(), TaskState::Completed, None);
        legacy.workspace = Some("D:/repo".to_string());
        assert!(legacy.workspace_ref.is_none());

        let wire = legacy.for_wire(false);
        assert!(wire.workspace.is_none());
        assert_eq!(
            wire.workspace_ref.as_deref(),
            Some(crate::project::workspace_ref(std::path::Path::new("D:/repo")).as_str())
        );
    }

    #[test]
    fn task_session_id_and_workspace_round_trip_and_stay_optional() {
        let plain = Task::new("t".to_string(), TaskState::Submitted, None);
        assert!(plain.session_id.is_none());
        assert!(plain.workspace.is_none());
        assert!(plain.workspace_ref.is_none());
        let value = serde_json::to_value(&plain).unwrap();
        assert!(value.get("session_id").is_none());
        assert!(value.get("workspace_ref").is_none());

        let mut task = plain;
        task.session_id = Some("ses_42".to_string());
        task.workspace = Some("D:/repo".to_string());
        let json = serde_json::to_string(&task).unwrap();
        let parsed: Task = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.session_id.as_deref(), Some("ses_42"));
        assert_eq!(parsed.workspace.as_deref(), Some("D:/repo"));

        // Legacy snapshots without the new fields still deserialize.
        let legacy: Task = serde_json::from_value(json!({
            "id": "legacy",
            "kind": "task",
            "status": { "state": "completed" }
        }))
        .unwrap();
        assert!(legacy.session_id.is_none());
        assert!(legacy.workspace.is_none());
    }

    #[test]
    fn runtime_status_new_fields_are_backward_compatible() {
        let legacy: AgentRuntimeStatus =
            serde_json::from_value(json!({ "busy": false, "active_tasks": 0 })).unwrap();
        assert!(legacy.os.is_none());
        assert_eq!(legacy.queued_tasks, 0);
        assert!(legacy.workspaces.is_empty());
        assert!(legacy.default_workspace.is_none());
        assert!(legacy.workspace_refs.is_empty());
        assert!(legacy.default_workspace_ref.is_none());
        assert_eq!(legacy.orphan_worktrees, 0);

        let full = AgentRuntimeStatus {
            busy: true,
            active_tasks: 1,
            repo: None,
            branch: None,
            os: Some("windows".to_string()),
            queued_tasks: 2,
            workspaces: vec!["D:/repo".to_string()],
            default_workspace: Some("D:/repo".to_string()),
            workspace_refs: vec![WorkspaceRef {
                r#ref: "ws-ref".to_string(),
                project: "repo".to_string(),
                default: true,
            }],
            default_workspace_ref: Some("ws-ref".to_string()),
            project_catalog_version: Some("0123456789abcdef".to_string()),
            projects: vec![ProjectRef {
                name: "repo".to_string(),
                id: "project-id".to_string(),
                capabilities: vec!["go".to_string()],
                default: true,
            }],
            default_project: Some("repo".to_string()),
            orphan_worktrees: 3,
        };
        let value = serde_json::to_value(&full).unwrap();
        assert_eq!(value["os"], "windows");
        assert_eq!(value["queued_tasks"], 2);
        assert_eq!(value["orphan_worktrees"], 3);
        assert_eq!(value["workspaces"][0], "D:/repo");
        assert_eq!(value["default_workspace"], "D:/repo");
        assert_eq!(value["workspace_refs"][0]["ref"], "ws-ref");
        assert_eq!(value["workspace_refs"][0]["project"], "repo");
        assert_eq!(value["workspace_refs"][0]["default"], true);
        assert_eq!(value["default_workspace_ref"], "ws-ref");

        let minimal = AgentRuntimeStatus {
            busy: false,
            active_tasks: 0,
            repo: None,
            branch: None,
            os: None,
            queued_tasks: 0,
            workspaces: Vec::new(),
            default_workspace: None,
            workspace_refs: Vec::new(),
            default_workspace_ref: None,
            project_catalog_version: None,
            projects: Vec::new(),
            default_project: None,
            orphan_worktrees: 0,
        };
        let value = serde_json::to_value(&minimal).unwrap();
        assert!(value.get("queued_tasks").is_none());
        assert!(value.get("workspaces").is_none());
        assert!(value.get("default_workspace").is_none());
        assert!(value.get("workspace_refs").is_none());
        assert!(value.get("default_workspace_ref").is_none());
        assert!(value.get("orphan_worktrees").is_none());
    }

    #[test]
    fn extract_result_text_appends_usage_summary_when_present() {
        let result = json!({
            "status": {
                "state": "completed",
                "message": { "role": "agent", "parts": [{ "kind": "text", "text": "ok" }] }
            },
            "usage": {
                "provider": "claude",
                "model": "claude-sonnet-4",
                "input_tokens": 120,
                "output_tokens": 30,
                "cost_usd": 0.0045
            }
        });
        let text = extract_result_text(&result);
        assert!(text.contains("ok"), "{text}");
        assert!(
            text.contains(
                "[usage: provider=claude model=claude-sonnet-4 in=120 out=30 cost=$0.0045]"
            ),
            "{text}"
        );
    }
}
