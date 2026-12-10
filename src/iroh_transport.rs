use crate::a2a::{AgentCard, JsonRpcRequest, JsonRpcResponse, Task};
use crate::security::{AuditEvent, append_audit_event, constant_time_str_eq};
use crate::server::ServerState;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iroh::endpoint::{Connection, IdleTimeout, QuicTransportConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, info, warn};
use uuid::Uuid;

/// ALPN protocol identifier for A2A-over-Iroh QUIC streams.
pub const A2A_IROH_ALPN: &[u8] = b"a2a/rpc/1";

/// Maximum incoming request payload size (4 MiB) to prevent OOM DoS.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Maximum incoming response payload size (16 MiB) to prevent OOM DoS.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum size of a single length-prefixed `op = "subscribe"` frame (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// URL scheme prefix for Iroh P2P targets.
pub const IROH_URL_PREFIX: &str = "iroh://";

/// Current wire version for serialized [`IrohTicket`] payloads.
pub const TICKET_VERSION: u8 = 1;

/// QUIC keep-alive interval, keeps NAT/middlebox mappings warm for idle pooled connections.
pub const IROH_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// QUIC idle timeout: client (4 missed keep-alives); the server sends no
/// keep-alives, so this is the hard idle reap for inbound connections.
pub const IROH_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum concurrent bidirectional streams served per incoming Iroh connection.
pub const IROH_MAX_STREAMS_PER_CONNECTION: usize = 64;

/// How often an idle `op = "subscribe"` stream checks whether the client reset the stream.
const SUBSCRIBE_IDLE_TICK: Duration = Duration::from_millis(200);

static CLIENT_ENDPOINTS: Mutex<Vec<(tokio::runtime::Id, Endpoint)>> = Mutex::const_new(Vec::new());
static CLIENT_CONNECTIONS: Mutex<Vec<(tokio::runtime::Id, EndpointId, Connection)>> =
    Mutex::const_new(Vec::new());

/// Maximum concurrent incoming Iroh connections served by one node.
pub const IROH_MAX_CONNECTIONS: usize = 256;

/// Maximum concurrent incoming Iroh connections from a single peer.
pub const IROH_MAX_CONNECTIONS_PER_PEER: usize = 8;

/// Shared QUIC transport tuning for client endpoints (keep-alive keeps NAT
/// mappings warm for pooled connections).
pub fn quic_transport_config() -> QuicTransportConfig {
    build_quic_transport_config(true)
}

/// Server-side QUIC transport tuning: no keep-alive of our own. A peer that
/// pings still refreshes our idle timer (RFC 9000 §10.1), so what actually
/// bounds an unauthenticated connection is [`IROH_MAX_CONNECTIONS`]; the idle
/// timeout only reaps peers that stop sending.
fn quic_transport_config_server() -> QuicTransportConfig {
    build_quic_transport_config(false)
}

fn build_quic_transport_config(keep_alive: bool) -> QuicTransportConfig {
    let mut builder = QuicTransportConfig::builder().max_concurrent_bidi_streams(
        u32::try_from(IROH_MAX_STREAMS_PER_CONNECTION)
            .unwrap_or(u32::MAX)
            .into(),
    );
    if keep_alive {
        builder = builder.keep_alive_interval(IROH_KEEP_ALIVE_INTERVAL);
    }
    if let Ok(idle) = IdleTimeout::try_from(IROH_MAX_IDLE_TIMEOUT) {
        builder = builder.max_idle_timeout(Some(idle));
    }
    builder.build()
}

/// Bounds live incoming Iroh connections: a global semaphore plus a per-peer
/// counter. Without it every accepted connection would spawn a task forever
/// (QUIC answers keep-alive pings even before authentication). The per-peer cap
/// is best-effort only - identities are free to mint - so the global cap is the
/// real security bound.
#[derive(Clone)]
struct IncomingConnectionLimiter {
    global: Arc<Semaphore>,
    per_peer: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
}

impl IncomingConnectionLimiter {
    fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(IROH_MAX_CONNECTIONS)),
            per_peer: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// Reserve one global slot; dropping the returned permit frees it.
    fn try_global(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.global.clone().try_acquire_owned().ok()
    }

    /// Count one connection for `peer`, keeping `global` alive until the guard
    /// drops. Returns `None` when the per-peer cap is reached (the global permit
    /// is released on return).
    fn try_admit(
        &self,
        peer: &str,
        global: tokio::sync::OwnedSemaphorePermit,
    ) -> Option<IncomingConnectionGuard> {
        let mut counts = self
            .per_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = counts.entry(peer.to_string()).or_insert(0);
        if *count >= IROH_MAX_CONNECTIONS_PER_PEER {
            return None;
        }
        *count += 1;
        Some(IncomingConnectionGuard {
            peer: peer.to_string(),
            per_peer: self.per_peer.clone(),
            _global: global,
        })
    }
}

/// Holds one connection's global + per-peer slot for the connection lifetime.
struct IncomingConnectionGuard {
    peer: String,
    per_peer: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
    _global: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for IncomingConnectionGuard {
    fn drop(&mut self) {
        let mut counts = self
            .per_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.peer);
            }
        }
    }
}

fn is_connection_alive(conn: &Connection) -> bool {
    conn.close_reason().is_none()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IrohRequest {
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default)]
    pub params: Value,
}

impl std::fmt::Debug for IrohRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bearer tokens must never reach logs, so redact the secret instead of deriving Debug.
        let redacted = self.token.as_ref().map(|_| "<redacted>");
        f.debug_struct("IrohRequest")
            .field("op", &self.op)
            .field("token", &redacted)
            .field("method", &self.method)
            .field("params", &self.params)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrohResponse {
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl IrohResponse {
    pub fn ok(body: Value) -> Self {
        Self {
            status: 200,
            body: Some(body),
            error: None,
        }
    }

    pub fn err(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            body: None,
            error: Some(message.into()),
        }
    }
}

/// Wire frame for `op = "subscribe"` streams (length-prefixed `u32` BE + UTF-8 JSON).
///
/// The first frame is always `Ok { task }` with the current snapshot (unless the client
/// already saw it via `last_event_id`), followed by one frame per task update until the
/// task reaches a terminal state or the client closes the stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IrohStreamFrame {
    Ok { task: Task },
    Err { status: u16, error: String },
}

impl IrohStreamFrame {
    pub fn err(status: u16, message: impl Into<String>) -> Self {
        Self::Err {
            status,
            error: message.into(),
        }
    }
}

/// Marker used when a peer predates `op = "subscribe"` (it answers with a plain
/// [`IrohResponse`] `400 Unknown operation` instead of a length-prefixed frame).
pub const SUBSCRIBE_UNSUPPORTED: &str = "subscribe unsupported";

/// Returns `true` when `err` means the peer does not implement `op = "subscribe"`,
/// so the caller can fall back to `tasks/get` polling.
pub fn is_subscribe_unsupported(err: &anyhow::Error) -> bool {
    format!("{err:#}").contains(SUBSCRIBE_UNSUPPORTED)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrohTicket {
    pub v: u8,
    pub id: String,
    pub role: String,
    pub addr: EndpointAddr,
}

impl IrohTicket {
    pub fn new(id: impl Into<String>, role: impl Into<String>, addr: EndpointAddr) -> Self {
        Self {
            v: TICKET_VERSION,
            id: id.into(),
            role: role.into(),
            addr,
        }
    }

    /// Encode this ticket as `iroh://<base64url-no-pad>`.
    pub fn encode_url(&self) -> Result<String> {
        let json_bytes = serde_json::to_vec(self).context("Failed to serialize IrohTicket")?;
        let encoded = URL_SAFE_NO_PAD.encode(json_bytes);
        Ok(format!("{IROH_URL_PREFIX}{encoded}"))
    }
}

#[derive(Debug, Clone)]
pub struct ParsedIrohTarget {
    pub addr: EndpointAddr,
    pub ticket: Option<IrohTicket>,
}

/// Strip all whitespace/newlines (e.g. from wrapped PowerShell/terminal copy-paste)
/// and trailing slashes from an `iroh://` URL.
pub fn normalize_iroh_url(url: &str) -> String {
    url.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .trim_end_matches('/')
        .to_string()
}

/// Returns `true` if `url` uses the `iroh://` transport scheme.
pub fn is_iroh_url(url: &str) -> bool {
    normalize_iroh_url(url).starts_with(IROH_URL_PREFIX)
}

/// Parse either `iroh://<base64url-ticket>` or `iroh://<raw-endpoint-id>`
/// (tolerant of line wraps/spaces inserted by terminal copy-paste).
pub fn parse_target(url: &str) -> Result<ParsedIrohTarget> {
    let trimmed = normalize_iroh_url(url);
    let Some(payload) = trimmed.strip_prefix(IROH_URL_PREFIX) else {
        bail!("Invalid Iroh target `{url}`: expected `{IROH_URL_PREFIX}` prefix");
    };
    if payload.is_empty() {
        bail!("Invalid Iroh target `{url}`: empty payload after `{IROH_URL_PREFIX}`");
    }

    // 1. Try decoding as base64url-no-pad JSON IrohTicket
    if let Ok(decoded) = URL_SAFE_NO_PAD.decode(payload)
        && let Ok(ticket) = serde_json::from_slice::<IrohTicket>(&decoded)
    {
        if ticket.v != TICKET_VERSION {
            bail!(
                "Unsupported Iroh ticket version {} (expected {})",
                ticket.v,
                TICKET_VERSION
            );
        }
        return Ok(ParsedIrohTarget {
            addr: ticket.addr.clone(),
            ticket: Some(ticket),
        });
    }

    // 2. Fallback: raw EndpointId string
    if let Ok(endpoint_id) = payload.parse::<EndpointId>() {
        return Ok(ParsedIrohTarget {
            addr: EndpointAddr::from(endpoint_id),
            ticket: None,
        });
    }

    bail!(
        "Invalid Iroh target `{url}`: expected `iroh://<base64url-ticket>` or `iroh://<endpoint-id>`"
    );
}

/// Load a persistent 32-byte Iroh [`SecretKey`] from `path`, or generate and save a new one.
/// On Unix platforms, newly created key files are restricted to `0600` permissions.
pub fn load_or_create_secret_key(path: &Path) -> Result<SecretKey> {
    if path.exists() {
        let bytes = std::fs::read(path)
            .with_context(|| format!("Failed to read Iroh secret key from {}", path.display()))?;
        let raw: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            anyhow!(
                "Invalid Iroh secret key file {} (expected 32 bytes, found {})",
                path.display(),
                v.len()
            )
        })?;
        let _ = crate::security::tighten_secret_file_mode_on_read(path);
        return Ok(SecretKey::from_bytes(&raw));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed to create parent directory for Iroh key: {}",
                parent.display()
            )
        })?;
    }

    let key = SecretKey::generate();
    write_secret_key_file(path, &key.to_bytes())?;
    Ok(key)
}

#[cfg(unix)]
fn write_secret_key_file(path: &Path, bytes: &[u8; 32]) -> Result<()> {
    use std::fs::{OpenOptions, Permissions};
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("Failed to create Iroh secret key file {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("Failed to write Iroh secret key file {}", path.display()))?;
    std::fs::set_permissions(path, Permissions::from_mode(0o600)).with_context(|| {
        format!(
            "Failed to set 0600 permissions on Iroh secret key file {}",
            path.display()
        )
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_key_file(path: &Path, bytes: &[u8; 32]) -> Result<()> {
    std::fs::write(path, bytes)
        .with_context(|| format!("Failed to write Iroh secret key file {}", path.display()))?;
    Ok(())
}

/// Atomically generate and persist a fresh 32-byte Iroh [`SecretKey`] at `path` (0600 on Unix).
pub fn rotate_secret_key(path: &Path) -> Result<SecretKey> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed to create parent directory for Iroh key: {}",
                parent.display()
            )
        })?;
    }
    let key = SecretKey::generate();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("iroh.key");
    let tmp_path = path.with_file_name(format!(
        ".{file_name}.tmp.{}",
        uuid::Uuid::new_v4().simple()
    ));
    let write_res = write_secret_key_file(&tmp_path, &key.to_bytes());
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "Failed to atomically replace Iroh secret key file {}",
                path.display()
            )
        });
    }
    Ok(key)
}

/// Bind an Iroh server [`Endpoint`] using the `N0` preset and our A2A ALPN.
pub async fn bind_server_endpoint(secret_key: SecretKey) -> Result<Endpoint> {
    Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .alpns(vec![A2A_IROH_ALPN.to_vec()])
        .transport_config(quic_transport_config_server())
        .bind()
        .await
        .context("Failed to bind Iroh server endpoint")
}

/// Wait up to `timeout` for the endpoint to establish its home relay and discover external addresses.
/// Safe to call even in offline/LAN-only environments (returns silently when `timeout` elapses).
pub async fn wait_for_online(endpoint: &Endpoint, timeout: Duration) {
    let _ = tokio::time::timeout(timeout, endpoint.online()).await;
}

fn verify_iroh_token(provided: Option<&str>, expected: Option<&str>) -> bool {
    let Some(expected_tok) = expected else {
        return true;
    };
    if expected_tok.is_empty() {
        return true;
    }
    let Some(provided_tok) = provided else {
        return false;
    };
    constant_time_str_eq(provided_tok, expected_tok)
}

fn normalized_token(token: Option<&str>) -> Option<String> {
    token
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(ToString::to_string)
}

#[cfg(test)]
pub async fn run_iroh_server(endpoint: Endpoint, state: ServerState) -> Result<()> {
    run_iroh_server_with_shutdown(endpoint, state, std::future::pending()).await
}

/// Accept incoming Iroh QUIC connections until `shutdown` resolves.
pub async fn run_iroh_server_with_shutdown<F>(
    endpoint: Endpoint,
    state: ServerState,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    info!(
        "a2a Iroh P2P server `{}` listening (endpoint_id: {})",
        state.card.name,
        endpoint.id()
    );

    tokio::pin!(shutdown);
    let limiter = IncomingConnectionLimiter::new();
    loop {
        let incoming = tokio::select! {
            _ = &mut shutdown => break,
            inc = endpoint.accept() => match inc {
                Some(inc) => inc,
                None => break,
            }
        };
        let state = state.clone();
        let limiter = limiter.clone();
        tokio::spawn(async move {
            let Some(global_permit) = limiter.try_global() else {
                warn!(
                    "Iroh connection refused: global connection limit ({IROH_MAX_CONNECTIONS}) reached"
                );
                return;
            };
            let conn = match incoming.await {
                Ok(conn) => conn,
                Err(err) => {
                    debug!("Iroh incoming connection handshake failed: {err:#}");
                    return;
                }
            };
            let remote_id = conn.remote_id();
            let remote = remote_id.to_string();
            if !state.allow_peers.is_allowed(&remote) {
                append_audit_event(
                    state.audit_log.as_deref(),
                    &AuditEvent {
                        transport: "iroh",
                        peer: Some(&remote),
                        event: "peer_allowlist",
                        status: "403",
                        task_id: None,
                        revision: None,
                        ..Default::default()
                    },
                );
                warn!("Blocked Iroh peer not in --allow-peer-id: {remote}");
                conn.close(403u32.into(), b"peer not allowed");
                return;
            }
            let Some(_conn_guard) = limiter.try_admit(&remote, global_permit) else {
                warn!(
                    "Iroh connection refused: per-peer connection limit ({IROH_MAX_CONNECTIONS_PER_PEER}) reached for {remote}"
                );
                conn.close(429u32.into(), b"too many connections");
                return;
            };
            debug!("Iroh peer connected: {}", remote_id.fmt_short());

            // Cap concurrent bi-streams per connection so one peer cannot exhaust the node.
            let stream_slots = Arc::new(Semaphore::new(IROH_MAX_STREAMS_PER_CONNECTION));
            while let Ok((send, recv)) = conn.accept_bi().await {
                let Ok(permit) = stream_slots.clone().acquire_owned().await else {
                    break;
                };
                let state = state.clone();
                let remote = remote.clone();
                let conn = conn.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_bi_stream(send, recv, state, remote, conn).await {
                        warn!("Iroh stream error from {}: {err:#}", remote_id.fmt_short());
                    }
                });
            }
        });
    }

    Ok(())
}

const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(30);

async fn handle_bi_stream(
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    state: ServerState,
    peer: String,
    conn: Connection,
) -> Result<()> {
    let max_body = state.max_body_bytes.max(1);
    let req_bytes = match tokio::time::timeout(STREAM_IO_TIMEOUT, recv.read_to_end(max_body)).await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            let err_msg = format!("{err}");
            let (status, msg) = if err_msg.to_ascii_lowercase().contains("exceeded")
                || err_msg.to_ascii_lowercase().contains("too long")
            {
                (
                    413,
                    format!("Request body exceeds max_body_bytes ({max_body} bytes)"),
                )
            } else {
                (400, format!("Failed to read request stream: {err}"))
            };
            let resp = IrohResponse::err(status, msg);
            let _ = tokio::time::timeout(STREAM_IO_TIMEOUT, write_response(&mut send, &resp)).await;
            return Ok(());
        }
        Err(_) => {
            let resp = IrohResponse::err(408, "Timed out reading request stream");
            let _ = tokio::time::timeout(STREAM_IO_TIMEOUT, write_response(&mut send, &resp)).await;
            return Ok(());
        }
    };

    let req: IrohRequest = match serde_json::from_slice(&req_bytes) {
        Ok(r) => r,
        Err(err) => {
            let resp = IrohResponse::err(400, format!("Invalid IrohRequest JSON: {err}"));
            let _ = tokio::time::timeout(STREAM_IO_TIMEOUT, write_response(&mut send, &resp)).await;
            return Ok(());
        }
    };

    if req.op == "subscribe" {
        if let Err(retry_after) = state.rate_limiter.check(&format!("iroh:{peer}")) {
            append_audit_event(
                state.audit_log.as_deref(),
                &AuditEvent {
                    transport: "iroh",
                    peer: Some(&peer),
                    event: "rate_limit",
                    status: "429",
                    task_id: None,
                    revision: None,
                    ..Default::default()
                },
            );
            let _ = write_frame_guarded(
                &mut send,
                &IrohStreamFrame::err(
                    429,
                    format!("Rate limit exceeded; retry after {retry_after}s"),
                ),
                &conn,
            )
            .await;
            let _ = send.finish();
            return Ok(());
        }
        return handle_subscribe_stream(&mut send, state, peer, conn, req).await;
    }

    let method = req.method.clone().unwrap_or_default();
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
    let audit_log = state.audit_log.clone();
    let response = dispatch_iroh_request(req, state, &peer).await;

    if response.status == 401 {
        append_audit_event(
            audit_log.as_deref(),
            &AuditEvent {
                transport: "iroh",
                peer: Some(&peer),
                event: "auth",
                status: "401",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );
    } else if matches!(
        method.as_str(),
        "message/send" | "tasks/cancel" | "mesh/pair" | "mesh/config/push"
    ) {
        let rpc_has_error = response
            .body
            .as_ref()
            .and_then(|body| body.get("error"))
            .is_some_and(|err| !err.is_null());
        let status = if response.status == 200 && !rpc_has_error {
            "ok"
        } else {
            "error"
        };
        let result_obj = response.body.as_ref().and_then(|body| body.get("result"));
        let task_id = result_obj
            .and_then(|result| result.get("id"))
            .and_then(Value::as_str);
        let revision = result_obj
            .and_then(|result| result.get("revision"))
            .and_then(Value::as_str);
        append_audit_event(
            audit_log.as_deref(),
            &AuditEvent {
                transport: "iroh",
                peer: Some(&peer),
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

    tokio::time::timeout(STREAM_IO_TIMEOUT, write_response(&mut send, &response))
        .await
        .map_err(|_| anyhow!("Timed out writing IrohResponse to stream"))??;
    Ok(())
}

async fn write_response(
    send: &mut iroh::endpoint::SendStream,
    response: &IrohResponse,
) -> Result<()> {
    let bytes = serde_json::to_vec(response).context("Failed to serialize IrohResponse")?;
    send.write_all(&bytes)
        .await
        .context("Failed to write IrohResponse to stream")?;
    send.finish().context("Failed to finish Iroh send stream")?;
    Ok(())
}

async fn write_frame(send: &mut iroh::endpoint::SendStream, frame: &IrohStreamFrame) -> Result<()> {
    let bytes = serde_json::to_vec(frame).context("Failed to serialize IrohStreamFrame")?;
    if bytes.len() > MAX_FRAME_BYTES {
        bail!(
            "Iroh stream frame exceeds maximum allowed size ({} > {} bytes)",
            bytes.len(),
            MAX_FRAME_BYTES
        );
    }
    let len = u32::try_from(bytes.len()).context("Iroh stream frame length overflow")?;
    send.write_all(&len.to_be_bytes())
        .await
        .context("Failed to write Iroh frame length")?;
    send.write_all(&bytes)
        .await
        .context("Failed to write Iroh frame body")?;
    Ok(())
}

/// Run a stream write bounded by `timeout`, aborting early when the connection
/// closes: a client that never reads must not pin the handler (and its stream
/// permit) forever.
async fn bounded_stream_write<W, C>(write: W, closed: C, timeout: Duration) -> Result<()>
where
    W: std::future::Future<Output = Result<()>>,
    C: std::future::Future,
{
    tokio::select! {
        res = tokio::time::timeout(timeout, write) => match res {
            Ok(res) => res,
            Err(_) => bail!("Iroh stream write timed out after {timeout:?}"),
        },
        _ = closed => bail!("Iroh connection closed while writing to stream"),
    }
}

/// [`write_frame`] guarded by [`bounded_stream_write`].
async fn write_frame_guarded(
    send: &mut iroh::endpoint::SendStream,
    frame: &IrohStreamFrame,
    conn: &Connection,
) -> Result<()> {
    bounded_stream_write(write_frame(send, frame), conn.closed(), STREAM_IO_TIMEOUT).await
}

/// Non-blocking check: has the peer reset (stopped) its send direction of this stream?
fn stream_stopped(send: &iroh::endpoint::SendStream) -> bool {
    use std::future::Future;
    use std::task::Poll;
    let mut stopped = std::pin::pin!(send.stopped());
    let waker = std::task::Waker::noop();
    matches!(
        stopped
            .as_mut()
            .poll(&mut std::task::Context::from_waker(waker)),
        Poll::Ready(_)
    )
}

/// Serve `op = "subscribe"`: snapshot first, then one length-prefixed frame per task update.
async fn handle_subscribe_stream(
    send: &mut iroh::endpoint::SendStream,
    state: ServerState,
    peer: String,
    conn: Connection,
    req: IrohRequest,
) -> Result<()> {
    if !verify_iroh_token(req.token.as_deref(), state.auth_token.as_deref()) {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "iroh",
                peer: Some(&peer),
                event: "auth",
                status: "401",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );
        let _ = write_frame_guarded(send, &IrohStreamFrame::err(401, "Unauthorized"), &conn).await;
        let _ = send.finish();
        return Ok(());
    }

    let Some(task_id) = req
        .params
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|id| !id.is_empty())
    else {
        let _ = write_frame_guarded(
            send,
            &IrohStreamFrame::err(400, "Missing `params.id`"),
            &conn,
        )
        .await;
        let _ = send.finish();
        return Ok(());
    };
    let last_event_id = req.params.get("last_event_id").and_then(Value::as_u64);

    let caller = crate::server::CallerId::from_credentials(req.token.as_deref(), Some(&peer));

    // Subscribe BEFORE reading the snapshot: any transition published from now on is
    // buffered, so a terminal event landing between snapshot and subscription is not lost.
    let mut receiver = state.events.subscribe();
    let snapshot = state.tasks.read().await.get(&task_id).cloned();
    let Some(snapshot) = snapshot else {
        let _ = write_frame_guarded(
            send,
            &IrohStreamFrame::err(404, format!("Task not found: {task_id}")),
            &conn,
        )
        .await;
        let _ = send.finish();
        return Ok(());
    };
    if !crate::server::task_visible_to_caller(&snapshot, &caller) {
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "iroh",
                peer: Some(&peer),
                event: "subscribe",
                status: "403",
                task_id: Some(&task_id),
                revision: None,
                ..Default::default()
            },
        );
        let _ = write_frame_guarded(
            send,
            &IrohStreamFrame::err(404, format!("Task not found: {task_id}")),
            &conn,
        )
        .await;
        let _ = send.finish();
        return Ok(());
    }

    debug!("Iroh subscribe stream for task {task_id} from {peer}");
    let mut last_sent = last_event_id.unwrap_or(0);
    let finished = snapshot.status.state.is_terminal();

    let expose_paths = crate::server::expose_workspace_paths();
    if last_event_id.is_none_or(|id| snapshot.updated_at > id) {
        write_frame_guarded(
            send,
            &IrohStreamFrame::Ok {
                task: snapshot.for_wire(expose_paths),
            },
            &conn,
        )
        .await?;
        last_sent = snapshot.updated_at;
    }
    if finished {
        let _ = send.finish();
        return Ok(());
    }

    let mut conn_closed = std::pin::pin!(conn.closed());
    loop {
        if stream_stopped(send) {
            debug!("Client stopped Iroh subscribe stream for task {task_id}");
            return Ok(());
        }
        tokio::select! {
            _ = &mut conn_closed => {
                debug!("Iroh connection closed while subscribed to task {task_id}");
                return Ok(());
            }
            received = tokio::time::timeout(SUBSCRIBE_IDLE_TICK, receiver.recv()) => {
                match received {
                    Err(_) => continue,
                    Ok(Ok(event)) if event.task_id == task_id => {
                        if event.task.updated_at <= last_sent {
                            continue;
                        }
                        last_sent = event.task.updated_at;
                        let terminal = event.task.status.state.is_terminal();
                        write_frame_guarded(send, &IrohStreamFrame::Ok { task: event.task.for_wire(expose_paths) }, &conn).await?;
                        if terminal {
                            let _ = send.finish();
                            return Ok(());
                        }
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))) => {
                        debug!("Iroh subscribe lagged {skipped} events for task {task_id}; resyncing");
                        let current = state.tasks.read().await.get(&task_id).cloned();
                        let Some(current) = current else {
                            let _ = send.finish();
                            return Ok(());
                        };
                        if current.updated_at > last_sent {
                            last_sent = current.updated_at;
                            let terminal = current.status.state.is_terminal();
                            write_frame_guarded(send, &IrohStreamFrame::Ok { task: current.for_wire(expose_paths) }, &conn).await?;
                            if terminal {
                                let _ = send.finish();
                                return Ok(());
                            }
                        }
                    }
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                        let _ = send.finish();
                        return Ok(());
                    }
                }
            }
        }
    }
}

async fn dispatch_iroh_request(req: IrohRequest, state: ServerState, peer: &str) -> IrohResponse {
    if !matches!(req.op.as_str(), "health" | "readyz")
        && let Err(retry_after) = state.rate_limiter.check(&format!("iroh:{peer}"))
    {
        state
            .metrics
            .rate_limit_rejections_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        append_audit_event(
            state.audit_log.as_deref(),
            &AuditEvent {
                transport: "iroh",
                peer: Some(peer),
                event: "rate_limit",
                status: "429",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );
        return IrohResponse {
            status: 429,
            body: Some(serde_json::json!({ "retry_after": retry_after })),
            error: Some(format!("Rate limit exceeded; retry after {retry_after}s")),
        };
    }
    match req.op.as_str() {
        "health" => {
            let include_details = state.expose_health_details
                || (state.auth_token.as_deref().is_some_and(|t| !t.is_empty())
                    && verify_iroh_token(req.token.as_deref(), state.auth_token.as_deref()));
            IrohResponse::ok(crate::server::health_payload(&state, include_details))
        }
        "readyz" => {
            let include_details = state.expose_health_details
                || (state.auth_token.as_deref().is_some_and(|t| !t.is_empty())
                    && verify_iroh_token(req.token.as_deref(), state.auth_token.as_deref()));
            let (ready, payload) = crate::server::readiness_report(&state, include_details).await;
            if ready {
                IrohResponse::ok(payload)
            } else {
                IrohResponse {
                    status: 503,
                    body: Some(payload),
                    error: None,
                }
            }
        }
        "agent_card" => {
            if !verify_iroh_token(req.token.as_deref(), state.auth_token.as_deref()) {
                return IrohResponse::err(401, "Unauthorized");
            }
            match serde_json::to_value(crate::server::build_live_agent_card(&state).await) {
                Ok(val) => IrohResponse::ok(val),
                Err(err) => IrohResponse::err(500, format!("Failed to serialize AgentCard: {err}")),
            }
        }
        "metrics" => {
            if !verify_iroh_token(req.token.as_deref(), state.auth_token.as_deref()) {
                return IrohResponse::err(401, "Unauthorized");
            }
            let text = crate::server::render_prometheus_metrics(&state).await;
            IrohResponse::ok(serde_json::json!({ "metrics": text }))
        }
        "rpc" => {
            if !verify_iroh_token(req.token.as_deref(), state.auth_token.as_deref()) {
                return IrohResponse::err(401, "Unauthorized");
            }
            let Some(method) = req.method.filter(|m| !m.trim().is_empty()) else {
                return IrohResponse::err(400, "Missing `method` for rpc operation");
            };
            let rpc_req = JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(Value::String(Uuid::new_v4().to_string())),
                method,
                params: req.params,
            };
            // Anonymous iroh peers are separated by their QUIC endpoint id.
            let caller =
                crate::server::CallerId::from_credentials(req.token.as_deref(), Some(peer));
            let rpc_resp = crate::server::handle_rpc_request_from(state, rpc_req, &caller).await;
            match serde_json::to_value(&rpc_resp) {
                Ok(val) => IrohResponse::ok(val),
                Err(err) => {
                    IrohResponse::err(500, format!("Failed to serialize JsonRpcResponse: {err}"))
                }
            }
        }
        other => IrohResponse::err(400, format!("Unknown operation: {other}")),
    }
}

async fn shared_client_endpoint() -> Result<Endpoint> {
    let current_rt = tokio::runtime::Handle::current().id();
    let mut guard = CLIENT_ENDPOINTS.lock().await;
    guard.retain(|(_, ep)| !ep.is_closed());
    if let Some((_, ep)) = guard.iter().find(|(rt_id, _)| *rt_id == current_rt) {
        return Ok(ep.clone());
    }
    let ep = Endpoint::builder(presets::N0)
        .transport_config(quic_transport_config())
        .bind()
        .await
        .context("Failed to bind shared Iroh client endpoint")?;
    guard.push((current_rt, ep.clone()));
    Ok(ep)
}

/// Return a live pooled [`Connection`] for `(runtime, endpoint id)`, dialing when needed.
///
/// Reusing the QUIC connection removes a full handshake + relay round trip per RPC and
/// keeps NAT mappings warm via the configured keep-alive interval.
async fn pooled_client_connection(
    endpoint: &Endpoint,
    target: &EndpointAddr,
) -> Result<Connection> {
    let current_rt = tokio::runtime::Handle::current().id();
    {
        let mut pool = CLIENT_CONNECTIONS.lock().await;
        // Prune only dead connections: dropping another runtime's live entries would
        // invalidate pools owned by concurrent tasks/threads.
        pool.retain(|(_, _, conn)| is_connection_alive(conn));
        if let Some((_, _, conn)) = pool
            .iter()
            .find(|(rt_id, id, _)| *rt_id == current_rt && *id == target.id)
        {
            return Ok(conn.clone());
        }
    }

    let conn = endpoint
        .connect(target.clone(), A2A_IROH_ALPN)
        .await
        .context("Iroh connect failed")?;
    let mut pool = CLIENT_CONNECTIONS.lock().await;
    pool.retain(|(_, _, conn)| is_connection_alive(conn));
    pool.push((current_rt, target.id, conn.clone()));
    Ok(conn)
}

/// Number of live pooled client connections (diagnostics/tests).
#[allow(dead_code)]
pub async fn pooled_connection_count() -> usize {
    let current_rt = tokio::runtime::Handle::current().id();
    CLIENT_CONNECTIONS
        .lock()
        .await
        .iter()
        .filter(|(rt_id, _, conn)| *rt_id == current_rt && is_connection_alive(conn))
        .count()
}

async fn send_iroh_request(
    iroh_url: &str,
    request: &IrohRequest,
    timeout: Duration,
) -> Result<IrohResponse> {
    let target = parse_target(iroh_url)?;
    let endpoint = shared_client_endpoint().await?;

    let payload = serde_json::to_vec(request).context("Failed to serialize IrohRequest")?;
    if payload.len() > MAX_REQUEST_BYTES {
        bail!(
            "Iroh request exceeds maximum allowed size ({} > {} bytes)",
            payload.len(),
            MAX_REQUEST_BYTES
        );
    }

    tokio::time::timeout(timeout, async {
        let conn = pooled_client_connection(&endpoint, &target.addr)
            .await
            .with_context(|| format!("Iroh connect failed to {iroh_url}"))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .context("Failed to open Iroh bidirectional stream")?;

        send.write_all(&payload)
            .await
            .context("Failed to write IrohRequest")?;
        send.finish()
            .context("Failed to finish IrohRequest stream")?;

        let resp_bytes = recv
            .read_to_end(MAX_RESPONSE_BYTES)
            .await
            .context("Failed to read IrohResponse")?;

        serde_json::from_slice::<IrohResponse>(&resp_bytes)
            .context("Invalid IrohResponse JSON from peer")
    })
    .await
    .map_err(|_| anyhow!("Iroh request to {iroh_url} timed out after {timeout:?}"))?
}

/// Probe the remote node's `/readyz` equivalent over an Iroh P2P QUIC connection.
pub async fn iroh_probe_readyz(
    iroh_url: &str,
    token: Option<&str>,
    timeout: Duration,
) -> Result<(bool, Option<String>)> {
    let req = IrohRequest {
        op: "readyz".to_string(),
        token: normalized_token(token),
        method: None,
        params: Value::Null,
    };

    let resp = send_iroh_request(iroh_url, &req, timeout).await?;
    let ready = resp.status == 200;
    let reason = if ready {
        None
    } else {
        Some(
            resp.body
                .as_ref()
                .and_then(|b| b.get("status"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .or(resp.error)
                .unwrap_or_else(|| format!("status {}", resp.status)),
        )
    };
    Ok((ready, reason))
}

/// Fetch the remote node's [`AgentCard`] over an Iroh P2P QUIC connection.
pub async fn iroh_fetch_agent_card(
    iroh_url: &str,
    token: Option<&str>,
    timeout: Duration,
) -> Result<AgentCard> {
    let req = IrohRequest {
        op: "agent_card".to_string(),
        token: normalized_token(token),
        method: None,
        params: Value::Null,
    };

    let resp = send_iroh_request(iroh_url, &req, timeout).await?;
    if resp.status != 200 {
        let detail = resp.error.unwrap_or_else(|| "unknown error".to_string());
        bail!(
            "Iroh agent_card failed (status {}): {}",
            resp.status,
            detail
        );
    }

    let body = resp
        .body
        .ok_or_else(|| anyhow!("Iroh agent_card response missing body"))?;
    serde_json::from_value::<AgentCard>(body)
        .with_context(|| format!("Invalid AgentCard JSON from {iroh_url}"))
}

/// Execute an A2A JSON-RPC call over an Iroh P2P QUIC connection.
pub async fn iroh_rpc_call(
    iroh_url: &str,
    token: Option<&str>,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value> {
    let req = IrohRequest {
        op: "rpc".to_string(),
        token: normalized_token(token),
        method: Some(method.to_string()),
        params,
    };

    let resp = send_iroh_request(iroh_url, &req, timeout).await?;
    if resp.status != 200 {
        let detail = resp.error.unwrap_or_else(|| "unknown error".to_string());
        bail!(
            "Iroh RPC ({method}) failed (status {}): {}",
            resp.status,
            detail
        );
    }

    let body = resp
        .body
        .ok_or_else(|| anyhow!("Iroh RPC ({method}) response missing body"))?;
    let rpc: JsonRpcResponse = serde_json::from_value(body)
        .with_context(|| format!("Invalid JSON-RPC response from {iroh_url}"))?;
    if let Some(err) = rpc.error {
        return Err(anyhow::Error::new(crate::a2a::RpcError {
            rpc_code: err.code,
            code: crate::a2a::error_code(err.data.as_ref()).map(str::to_string),
            available: crate::a2a::error_available(err.data.as_ref()),
            message: err.message,
        }));
    }
    rpc.result
        .ok_or_else(|| anyhow!("A2A RPC response missing result"))
}

/// Stream live task updates over `op = "subscribe"` until the task reaches a terminal state.
///
/// `on_event` is invoked for every frame received (snapshot + each update). Returns the
/// terminal [`Task`]. When the peer is older than this protocol it answers with a plain
/// [`IrohResponse`] `400`; the returned error then satisfies [`is_subscribe_unsupported`],
/// so callers can fall back to `tasks/get` polling.
pub async fn subscribe_task<F>(
    iroh_url: &str,
    token: Option<&str>,
    task_id: &str,
    last_event_id: Option<u64>,
    mut on_event: F,
) -> Result<Task>
where
    F: FnMut(&Task),
{
    let target = parse_target(iroh_url)?;
    let endpoint = shared_client_endpoint().await?;
    let request = IrohRequest {
        op: "subscribe".to_string(),
        token: normalized_token(token),
        method: None,
        params: json!({ "id": task_id, "last_event_id": last_event_id }),
    };
    let payload = serde_json::to_vec(&request).context("Failed to serialize IrohRequest")?;

    let conn = pooled_client_connection(&endpoint, &target.addr)
        .await
        .with_context(|| format!("Iroh connect failed to {iroh_url}"))?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .context("Failed to open Iroh subscribe stream")?;
    send.write_all(&payload)
        .await
        .context("Failed to write Iroh subscribe request")?;
    send.finish()
        .context("Failed to finish Iroh subscribe request")?;

    let mut prefix = [0u8; 4];
    recv.read_exact(&mut prefix)
        .await
        .context("Failed to read Iroh subscribe frame header")?;

    loop {
        // A legacy peer answers with a plain JSON `IrohResponse` (`{` == 0x7B) instead of
        // a big-endian u32 length prefix, which always starts with 0x00 for our frame sizes.
        if prefix[0] == b'{' {
            let mut bytes = prefix.to_vec();
            if let Ok(rest) = recv.read_to_end(MAX_RESPONSE_BYTES).await {
                bytes.extend_from_slice(&rest);
            }
            let resp: IrohResponse = serde_json::from_slice(&bytes)
                .context("Invalid IrohResponse while probing subscribe support")?;
            let detail = resp.error.unwrap_or_else(|| "no detail".to_string());
            if resp.status == 400 {
                bail!("{SUBSCRIBE_UNSUPPORTED}: {detail}");
            }
            bail!("Iroh subscribe rejected (status {}): {detail}", resp.status);
        }

        let len = u32::from_be_bytes(prefix) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            bail!("Invalid Iroh subscribe frame length: {len} bytes");
        }
        let mut body = vec![0u8; len];
        recv.read_exact(&mut body)
            .await
            .context("Failed to read Iroh subscribe frame body")?;

        let frame: IrohStreamFrame =
            serde_json::from_slice(&body).context("Invalid IrohStreamFrame JSON from peer")?;
        match frame {
            IrohStreamFrame::Ok { task } => {
                on_event(&task);
                if task.status.state.is_terminal() {
                    return Ok(task);
                }
            }
            IrohStreamFrame::Err { status, error } => {
                bail!("Iroh subscribe stream error ({status}): {error}")
            }
        }

        match recv.read_exact(&mut prefix).await {
            Ok(()) => {}
            Err(err) => bail!(
                "Iroh subscribe stream closed before task `{task_id}` reached a terminal state: {err}"
            ),
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Minimal peer that predates `op = "subscribe"`: answers subscribe with
    /// `400 Unknown operation` and `tasks/get` with `task`.
    pub async fn spawn_legacy_subscribe_server(task: Task) -> (Endpoint, String) {
        let endpoint = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        wait_for_online(&endpoint, Duration::from_secs(5)).await;
        let url = IrohTicket::new("legacy-node", "legacy", endpoint.addr())
            .encode_url()
            .unwrap();

        let server_ep = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = server_ep.accept().await {
                let Ok(conn) = incoming.await else { continue };
                let conn_loop = conn.clone();
                let task = task.clone();
                tokio::spawn(async move {
                    while let Ok((mut send, mut recv)) = conn_loop.accept_bi().await {
                        let Ok(bytes) = recv.read_to_end(MAX_REQUEST_BYTES).await else {
                            continue;
                        };
                        let Ok(req) = serde_json::from_slice::<IrohRequest>(&bytes) else {
                            continue;
                        };
                        let resp = if req.op == "subscribe" {
                            IrohResponse::err(400, "Unknown operation: subscribe")
                        } else if req.method.as_deref() == Some("tasks/get") {
                            let rpc = JsonRpcResponse::ok(
                                Some(json!("legacy-1")),
                                serde_json::to_value(&task).unwrap(),
                            );
                            IrohResponse::ok(serde_json::to_value(&rpc).unwrap())
                        } else {
                            IrohResponse::err(400, format!("Unknown operation: {}", req.op))
                        };
                        let out = serde_json::to_vec(&resp).unwrap();
                        let _ = send.write_all(&out).await;
                        let _ = send.finish();
                    }
                });
            }
        });

        (endpoint, url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a2a::{AgentCapabilities, TaskState, extract_result_text};
    use crate::adapters::BackendAdapter;
    use crate::security::IpAllowlist;
    use crate::server::TaskEvent;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::sync::RwLock;

    #[test]
    fn incoming_connection_limiter_caps_global_and_per_peer() {
        let limiter = IncomingConnectionLimiter::new();
        let mut guards = Vec::new();
        for _ in 0..IROH_MAX_CONNECTIONS_PER_PEER {
            let global = limiter.try_global().expect("global slot");
            guards.push(limiter.try_admit("peer-a", global).expect("per-peer slot"));
        }
        let global = limiter.try_global().expect("global slot");
        assert!(
            limiter.try_admit("peer-a", global).is_none(),
            "per-peer cap must reject the extra connection"
        );
        let global = limiter.try_global().expect("global slot");
        guards.push(limiter.try_admit("peer-b", global).expect("other peer"));

        // Dropping a connection frees its per-peer slot.
        guards.remove(0);
        let global = limiter.try_global().expect("global slot");
        guards.push(limiter.try_admit("peer-a", global).expect("freed slot"));

        drop(guards);
        assert!(
            limiter.per_peer.lock().unwrap().is_empty(),
            "counts must be pruned"
        );

        // The global semaphore is the hard ceiling.
        let mut permits = Vec::new();
        while let Some(permit) = limiter.try_global() {
            permits.push(permit);
            assert!(permits.len() <= IROH_MAX_CONNECTIONS, "global cap exceeded");
        }
        assert_eq!(permits.len(), IROH_MAX_CONNECTIONS);
    }

    /// The accept-loop wiring, not just the limiter type: the (N+1)-th
    /// connection from one identity is closed with application code 429, and
    /// releasing one connection frees the slot for a working RPC.
    #[tokio::test]
    async fn iroh_incoming_connections_are_bounded_per_peer() {
        let server_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        let client_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        let server_addr = server_ep.addr();
        let server_ep_clone = server_ep.clone();
        let state = test_state("iroh://unused", None);
        let server_task = tokio::spawn(async move {
            let _ = run_iroh_server(server_ep_clone, state).await;
        });

        let mut held = Vec::new();
        for _ in 0..IROH_MAX_CONNECTIONS_PER_PEER {
            held.push(
                client_ep
                    .connect(server_addr.clone(), A2A_IROH_ALPN)
                    .await
                    .unwrap(),
            );
        }

        // Accepted by QUIC, then closed by the server with application code 429.
        let extra = client_ep
            .connect(server_addr.clone(), A2A_IROH_ALPN)
            .await
            .unwrap();
        let reason = tokio::time::timeout(Duration::from_secs(10), extra.closed())
            .await
            .expect("over-limit connection must be closed, not kept open");
        match reason {
            iroh::endpoint::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(u64::from(close.error_code), 429);
            }
            other => panic!("expected application close 429, got {other:?}"),
        }

        // Releasing one connection frees the per-peer slot.
        held.pop().unwrap().close(0u32.into(), b"done");
        let mut served = None;
        for _ in 0..50 {
            let Ok(conn) = client_ep.connect(server_addr.clone(), A2A_IROH_ALPN).await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok((mut send, mut recv)) = conn.open_bi().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let req = IrohRequest {
                op: "agent_card".to_string(),
                token: None,
                method: None,
                params: Value::Null,
            };
            if send
                .write_all(&serde_json::to_vec(&req).unwrap())
                .await
                .is_err()
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            let _ = send.finish();
            if let Ok(Ok(bytes)) =
                tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(MAX_RESPONSE_BYTES))
                    .await
            {
                let resp: IrohResponse = serde_json::from_slice(&bytes).unwrap();
                served = Some(resp.status);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            served,
            Some(200),
            "a freed per-peer slot must admit a new connection"
        );

        server_task.abort();
        let _ = server_ep.close().await;
        let _ = client_ep.close().await;
    }

    /// Pins the guard itself: a stuck write is aborted by the connection close
    /// or by the timeout, and a successful write passes through.
    #[tokio::test]
    async fn bounded_stream_write_aborts_on_close_and_timeout() {
        use std::future::{pending, ready};

        // Connection closes while the write is stuck -> prompt error.
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            bounded_stream_write(pending::<Result<()>>(), ready(()), Duration::from_secs(30)),
        )
        .await
        .expect("close must abort the write promptly")
        .unwrap_err();
        assert!(format!("{err}").contains("connection closed"), "{err}");

        // Neither close nor progress -> the timeout fires.
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            bounded_stream_write(
                pending::<Result<()>>(),
                pending::<()>(),
                Duration::from_millis(20),
            ),
        )
        .await
        .expect("timeout must fire")
        .unwrap_err();
        assert!(format!("{err}").contains("timed out"), "{err}");

        // A completed write passes through.
        bounded_stream_write(ready(Ok(())), pending::<()>(), Duration::from_millis(20))
            .await
            .unwrap();
    }

    fn test_state(url: &str, token: Option<&str>) -> ServerState {
        ServerState {
            card: AgentCard {
                name: "test-iroh-node".to_string(),
                description: "Iroh loopback test worker".to_string(),
                url: url.to_string(),
                version: "0.1.0".to_string(),
                default_input_modes: vec!["text".to_string()],
                default_output_modes: vec!["text".to_string()],
                capabilities: AgentCapabilities::default(),
                skills: vec![],
                runtime: None,
            },
            adapter: BackendAdapter::Mock {
                name: "test-iroh-node".to_string(),
                workspace: PathBuf::from("/tmp"),
            },
            auth_token: token.map(ToString::to_string),
            pair_secret: None,
            allow_ips: IpAllowlist::default(),
            peers_config: None,
            tasks: Arc::new(RwLock::new(HashMap::new())),
            aborts: Arc::new(RwLock::new(HashMap::new())),
            cancel_signals: Arc::new(RwLock::new(HashMap::new())),
            events: crate::server::new_event_bus(),
            max_concurrency: None,
            max_tasks: 0,
            max_queued_tasks: 0,
            tasks_file: None,
            allow_peers: crate::security::PeerAllowlist::default(),
            audit_log: None,
            allowed_workspaces: Vec::new(),
            project_catalog_cache: Arc::new(crate::project::ProjectCatalogCache::new()),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            session_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            expose_health_details: false,
            max_permission_mode: crate::adapters::ExecutionMode::Yolo,
            shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            active_child_pids: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            max_body_bytes: crate::security::DEFAULT_MAX_BODY_BYTES,
            task_ttl_secs: 86_400,
            worktree_ttl_secs: 86_400,
            max_worktrees: 32,
            metrics: Arc::new(crate::server::ServerMetrics::default()),
            rate_limiter: crate::security::RateLimiter::new(
                crate::security::DEFAULT_RATE_LIMIT_RPM,
            ),
        }
    }

    #[test]
    fn iroh_request_debug_redacts_bearer_token() {
        let req = IrohRequest {
            op: "rpc".to_string(),
            token: Some("super-secret-token".to_string()),
            method: Some("tasks/list".to_string()),
            params: serde_json::json!({}),
        };
        let rendered = format!("{req:?}");
        assert!(!rendered.contains("super-secret-token"));
        assert!(rendered.contains("<redacted>"));

        let tokenless = IrohRequest {
            op: "health".to_string(),
            token: None,
            method: None,
            params: serde_json::Value::Null,
        };
        assert!(format!("{tokenless:?}").contains("token: None"));
    }

    #[test]
    fn ticket_encode_decode_and_raw_endpoint_id() {
        let key = SecretKey::generate();
        let endpoint_id = key.public();
        let addr = EndpointAddr::from(endpoint_id);
        let ticket = IrohTicket::new("agy-1", "antigravity", addr);

        let url = ticket.encode_url().unwrap();
        assert!(is_iroh_url(&url));
        assert!(url.starts_with(IROH_URL_PREFIX));

        let parsed = parse_target(&url).unwrap();
        assert_eq!(parsed.addr.id, endpoint_id);
        let decoded = parsed.ticket.expect("ticket should be present");
        assert_eq!(decoded.v, TICKET_VERSION);
        assert_eq!(decoded.id, "agy-1");
        assert_eq!(decoded.role, "antigravity");

        // Raw endpoint ID fallback
        let raw_url = format!("{IROH_URL_PREFIX}{endpoint_id}");
        let parsed_raw = parse_target(&raw_url).unwrap();
        assert_eq!(parsed_raw.addr.id, endpoint_id);
        assert!(parsed_raw.ticket.is_none());

        // Invalid inputs
        assert!(parse_target("http://127.0.0.1:9101").is_err());
        assert!(parse_target("iroh://").is_err());
        assert!(parse_target("iroh://not-a-valid-ticket-or-id").is_err());

        // Unsupported ticket version
        let bad_ver = IrohTicket {
            v: 99,
            id: "agy-x".to_string(),
            role: "mock".to_string(),
            addr: EndpointAddr::from(endpoint_id),
        };
        let bad_url = bad_ver.encode_url().unwrap();
        assert!(parse_target(&bad_url).is_err());
    }

    #[test]
    fn secret_key_persistence_and_permissions() {
        let tmp_dir = std::env::temp_dir().join(format!("a2a-iroh-test-{}", Uuid::new_v4()));
        let key_path = tmp_dir.join("node.iroh.key");

        let created = load_or_create_secret_key(&key_path).unwrap();
        let reloaded = load_or_create_secret_key(&key_path).unwrap();
        assert_eq!(created.to_bytes(), reloaded.to_bytes());
        assert_eq!(created.public(), reloaded.public());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rotate_secret_key_replaces_key_and_preserves_0600() {
        let tmp_dir = std::env::temp_dir().join(format!("a2a-iroh-rot-{}", Uuid::new_v4()));
        let key_path = tmp_dir.join("node.iroh.key");

        let first = load_or_create_secret_key(&key_path).unwrap();
        let rotated = rotate_secret_key(&key_path).unwrap();
        assert_ne!(first.to_bytes(), rotated.to_bytes());
        assert_ne!(first.public(), rotated.public());

        let reloaded = load_or_create_secret_key(&key_path).unwrap();
        assert_eq!(rotated.to_bytes(), reloaded.to_bytes());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn iroh_p2p_loopback_agent_card_auth_and_rpc() {
        let secret_key = SecretKey::generate();
        let server_ep = bind_server_endpoint(secret_key).await.unwrap();
        wait_for_online(&server_ep, Duration::from_secs(5)).await;
        let ticket = IrohTicket::new("test-iroh-node", "mock", server_ep.addr());
        let iroh_url = ticket.encode_url().unwrap();

        let state = ServerState {
            card: AgentCard {
                name: "test-iroh-node".to_string(),
                description: "Iroh loopback test worker".to_string(),
                url: iroh_url.clone(),
                version: "0.1.0".to_string(),
                default_input_modes: vec!["text".to_string()],
                default_output_modes: vec!["text".to_string()],
                capabilities: AgentCapabilities::default(),
                skills: vec![],
                runtime: None,
            },
            adapter: BackendAdapter::Mock {
                name: "test-iroh-node".to_string(),
                workspace: PathBuf::from("/tmp"),
            },
            auth_token: Some("iroh-secret-42".to_string()),
            pair_secret: None,
            allow_ips: IpAllowlist::default(),
            peers_config: None,
            tasks: Arc::new(RwLock::new(HashMap::new())),
            aborts: Arc::new(RwLock::new(HashMap::new())),
            cancel_signals: Arc::new(RwLock::new(HashMap::new())),
            events: crate::server::new_event_bus(),
            max_concurrency: None,
            max_tasks: 0,
            max_queued_tasks: 0,
            tasks_file: None,
            allow_peers: crate::security::PeerAllowlist::default(),
            audit_log: None,
            allowed_workspaces: Vec::new(),
            project_catalog_cache: Arc::new(crate::project::ProjectCatalogCache::new()),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            session_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            expose_health_details: false,
            max_permission_mode: crate::adapters::ExecutionMode::Yolo,
            shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            active_child_pids: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            max_body_bytes: crate::security::DEFAULT_MAX_BODY_BYTES,
            task_ttl_secs: 86_400,
            worktree_ttl_secs: 86_400,
            max_worktrees: 32,
            metrics: Arc::new(crate::server::ServerMetrics::default()),
            rate_limiter: crate::security::RateLimiter::new(
                crate::security::DEFAULT_RATE_LIMIT_RPM,
            ),
        };

        let server_ep_clone = server_ep.clone();
        let server_task = tokio::spawn(async move {
            let _ = run_iroh_server(server_ep_clone, state).await;
        });

        let timeout = Duration::from_secs(30);

        // Unauthorized without token or with wrong token -> 401
        let err_missing = iroh_fetch_agent_card(&iroh_url, None, timeout)
            .await
            .unwrap_err();
        assert!(
            format!("{err_missing:#}").contains("401"),
            "expected 401, got: {err_missing:#}"
        );

        let err_wrong = iroh_fetch_agent_card(&iroh_url, Some("wrong-token"), timeout)
            .await
            .unwrap_err();
        assert!(
            format!("{err_wrong:#}").contains("401"),
            "expected 401, got: {err_wrong:#}"
        );

        // Authorized agent_card -> 200
        let card = iroh_fetch_agent_card(&iroh_url, Some("iroh-secret-42"), timeout)
            .await
            .unwrap();
        assert_eq!(card.name, "test-iroh-node");

        // Authorized message/send RPC
        let rpc_res = iroh_rpc_call(
            &iroh_url,
            Some("iroh-secret-42"),
            "message/send",
            json!({
                "message": {
                    "role": "user",
                    "parts": [{ "kind": "text", "text": "hello over iroh quic" }]
                }
            }),
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(rpc_res["status"]["state"], "completed");
        let reply = extract_result_text(&rpc_res);
        assert!(reply.contains("hello over iroh quic"));

        server_ep.close().await;
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn iroh_rejects_peers_outside_allowlist() {
        let secret_key = SecretKey::generate();
        let server_ep = bind_server_endpoint(secret_key).await.unwrap();
        wait_for_online(&server_ep, Duration::from_secs(5)).await;
        let ticket = IrohTicket::new("blocked-node", "mock", server_ep.addr());
        let iroh_url = ticket.encode_url().unwrap();

        let state = ServerState {
            card: AgentCard {
                name: "blocked-node".to_string(),
                description: "Allowlist test worker".to_string(),
                url: iroh_url.clone(),
                version: "0.1.0".to_string(),
                default_input_modes: vec!["text".to_string()],
                default_output_modes: vec!["text".to_string()],
                capabilities: AgentCapabilities::default(),
                skills: vec![],
                runtime: None,
            },
            adapter: BackendAdapter::Mock {
                name: "blocked-node".to_string(),
                workspace: PathBuf::from("/tmp"),
            },
            auth_token: None,
            pair_secret: None,
            allow_ips: IpAllowlist::default(),
            peers_config: None,
            tasks: Arc::new(RwLock::new(HashMap::new())),
            aborts: Arc::new(RwLock::new(HashMap::new())),
            cancel_signals: Arc::new(RwLock::new(HashMap::new())),
            events: crate::server::new_event_bus(),
            max_concurrency: None,
            max_tasks: 0,
            max_queued_tasks: 0,
            tasks_file: None,
            allow_peers: crate::security::PeerAllowlist::parse_entries(&[
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string(),
            ])
            .unwrap(),
            audit_log: None,
            allowed_workspaces: Vec::new(),
            project_catalog_cache: Arc::new(crate::project::ProjectCatalogCache::new()),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            session_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            expose_health_details: false,
            max_permission_mode: crate::adapters::ExecutionMode::Yolo,
            shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            active_child_pids: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            max_body_bytes: crate::security::DEFAULT_MAX_BODY_BYTES,
            task_ttl_secs: 86_400,
            worktree_ttl_secs: 86_400,
            max_worktrees: 32,
            metrics: Arc::new(crate::server::ServerMetrics::default()),
            rate_limiter: crate::security::RateLimiter::new(
                crate::security::DEFAULT_RATE_LIMIT_RPM,
            ),
        };

        let server_ep_clone = server_ep.clone();
        let server_task = tokio::spawn(async move {
            let _ = run_iroh_server(server_ep_clone, state).await;
        });

        let result = iroh_fetch_agent_card(&iroh_url, None, Duration::from_secs(10)).await;
        assert!(
            result.is_err(),
            "peer outside --allow-peer-id must be rejected, got: {result:?}"
        );

        server_ep.close().await;
        let _ = server_task.await;
    }

    #[test]
    fn parse_target_tolerates_wrapped_whitespace_from_terminal_copy() {
        let key = SecretKey::generate();
        let addr = EndpointAddr::new(key.public());
        let ticket = IrohTicket::new("opencode-1", "opencode", addr);
        let url = ticket.encode_url().unwrap();

        // Simulate PowerShell wrapping every 20 chars with CRLF + spaces
        let wrapped = url
            .as_bytes()
            .chunks(20)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n  ");

        assert!(is_iroh_url(&wrapped));
        assert_eq!(normalize_iroh_url(&wrapped), url);
        let parsed = parse_target(&wrapped).unwrap();
        assert_eq!(parsed.ticket.unwrap().id, "opencode-1");
    }

    async fn publish(state: &ServerState, task_id: &str, mutate: impl FnOnce(&mut Task)) {
        // Wait until the subscriber is registered; publishing into an empty bus is a no-op.
        for _ in 0..100 {
            if state.events.receiver_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let snapshot = {
            let mut tasks = state.tasks.write().await;
            let task = tasks
                .get_mut(task_id)
                .expect("task exists in the server state");
            mutate(task);
            task.clone()
        };
        state
            .events
            .send(TaskEvent {
                task_id: task_id.to_string(),
                task: Arc::new(snapshot),
            })
            .expect("event bus has receivers");
    }

    #[tokio::test]
    async fn iroh_connection_pool_reuses_one_connection_for_many_rpcs() {
        let server_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        wait_for_online(&server_ep, Duration::from_secs(5)).await;
        let url = IrohTicket::new("pool-node", "mock", server_ep.addr())
            .encode_url()
            .unwrap();
        let state = test_state(&url, Some("pool-token"));
        let server_task = tokio::spawn(run_iroh_server(server_ep.clone(), state));

        let timeout = Duration::from_secs(20);
        for _ in 0..3 {
            iroh_fetch_agent_card(&url, Some("pool-token"), timeout)
                .await
                .unwrap();
        }
        assert_eq!(
            pooled_connection_count().await,
            1,
            "repeated RPCs must reuse the pooled QUIC connection"
        );

        server_ep.close().await;
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn iroh_subscribe_streams_snapshot_updates_and_terminal_state() {
        let server_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        wait_for_online(&server_ep, Duration::from_secs(5)).await;
        let url = IrohTicket::new("sub-node", "mock", server_ep.addr())
            .encode_url()
            .unwrap();
        let state = test_state(&url, Some("sub-token"));

        let mut seeded = Task::new("task-sub".to_string(), TaskState::Working, None);
        seeded.set_progress_message("starting");
        state.tasks.write().await.insert(seeded.id.clone(), seeded);

        let server_task = tokio::spawn(run_iroh_server(server_ep.clone(), state.clone()));

        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_task = seen.clone();
        let subscriber = tokio::spawn(async move {
            subscribe_task(&url, Some("sub-token"), "task-sub", None, move |task| {
                seen_task
                    .lock()
                    .unwrap()
                    .push(format!("{:?}", task.status.state));
            })
            .await
        });

        tokio::time::sleep(Duration::from_millis(400)).await;
        publish(&state, "task-sub", |task| {
            task.set_progress_message("compiling");
        })
        .await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        publish(&state, "task-sub", |task| {
            task.transition(
                TaskState::Completed,
                Some(crate::a2a::A2aMessage::agent_text("done")),
            );
        })
        .await;

        let final_task = tokio::time::timeout(Duration::from_secs(15), subscriber)
            .await
            .expect("subscribe_task must finish once the task is terminal")
            .unwrap()
            .unwrap();
        assert_eq!(final_task.status.state, TaskState::Completed);
        assert_eq!(
            extract_result_text(&serde_json::to_value(&final_task).unwrap()),
            "done"
        );

        let states = seen.lock().unwrap().clone();
        assert!(
            states.len() >= 3,
            "expected snapshot + progress + terminal frames, got {states:?}"
        );
        assert_eq!(states.first().map(String::as_str), Some("Working"));
        assert_eq!(states.last().map(String::as_str), Some("Completed"));

        server_ep.close().await;
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn iroh_subscribe_rejects_bad_token_and_unknown_task() {
        let server_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        wait_for_online(&server_ep, Duration::from_secs(5)).await;
        let url = IrohTicket::new("sub-err", "mock", server_ep.addr())
            .encode_url()
            .unwrap();
        let state = test_state(&url, Some("right-token"));
        let server_task = tokio::spawn(run_iroh_server(server_ep.clone(), state));

        let unauthorized = subscribe_task(&url, Some("wrong"), "missing", None, |_| {})
            .await
            .unwrap_err();
        assert!(
            format!("{unauthorized:#}").contains("401"),
            "unexpected error: {unauthorized:#}"
        );

        let not_found = subscribe_task(&url, Some("right-token"), "missing", None, |_| {})
            .await
            .unwrap_err();
        assert!(
            format!("{not_found:#}").contains("404"),
            "unexpected error: {not_found:#}"
        );

        server_ep.close().await;
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn iroh_subscribe_cleans_up_when_client_drops_stream() {
        let server_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        wait_for_online(&server_ep, Duration::from_secs(5)).await;
        let url = IrohTicket::new("sub-drop", "mock", server_ep.addr())
            .encode_url()
            .unwrap();
        let state = test_state(&url, Some("drop-token"));
        state.tasks.write().await.insert(
            "task-drop".to_string(),
            Task::new("task-drop".to_string(), TaskState::Working, None),
        );
        let server_task = tokio::spawn(run_iroh_server(server_ep.clone(), state));

        let watch_url = url.clone();
        let subscriber = tokio::spawn(async move {
            let _ = subscribe_task(&watch_url, Some("drop-token"), "task-drop", None, |_| {}).await;
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        subscriber.abort();
        let _ = subscriber.await;

        // The server must notice the dropped stream and keep serving other requests.
        let card = iroh_fetch_agent_card(&url, Some("drop-token"), Duration::from_secs(15))
            .await
            .unwrap();
        assert_eq!(card.name, "test-iroh-node");

        server_ep.close().await;
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn iroh_subscribe_reports_unsupported_for_legacy_peer() {
        let task = Task::new("legacy-task".to_string(), TaskState::Completed, None);
        let (endpoint, url) = test_support::spawn_legacy_subscribe_server(task).await;

        let err = subscribe_task(&url, None, "legacy-task", None, |_| {})
            .await
            .unwrap_err();
        assert!(
            is_subscribe_unsupported(&err),
            "expected a fallback sentinel, got: {err:#}"
        );

        endpoint.close().await;
    }

    #[tokio::test]
    async fn iroh_mesh_config_push_writes_audit_record_without_secrets() {
        let dir = std::env::temp_dir().join(format!("a2a-iroh-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let peers_path = dir.join("agents.local.json");
        let audit_path = dir.join("iroh.audit.jsonl");

        let server_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        wait_for_online(&server_ep, Duration::from_secs(5)).await;
        let url = IrohTicket::new("iroh-cfg", "mock", server_ep.addr())
            .encode_url()
            .unwrap();
        let mut state = test_state(&url, Some("IROH_SECRET_TOK"));
        state.peers_config = Some(peers_path.clone());
        state.audit_log = Some(audit_path.clone());
        let server_task = tokio::spawn(run_iroh_server(server_ep.clone(), state));

        let get_res = iroh_rpc_call(
            &url,
            Some("IROH_SECRET_TOK"),
            "mesh/config/get",
            serde_json::json!({}),
            Duration::from_secs(15),
        )
        .await
        .unwrap();
        let rev = get_res["revision"].as_str().unwrap().to_string();

        let push_res = iroh_rpc_call(
            &url,
            Some("IROH_SECRET_TOK"),
            "mesh/config/push",
            serde_json::json!({
                "schema_version": 1,
                "expected_revision": rev,
                "dry_run": false,
                "agents": [{
                    "id": "iroh-peer-1",
                    "role": "worker",
                    "url": "http://127.0.0.1:9777",
                    "token": "SHOULD_BE_IGNORED"
                }]
            }),
            Duration::from_secs(15),
        )
        .await
        .unwrap();
        assert_eq!(push_res["status"], "ok");
        assert_eq!(push_res["action"], "updated");

        crate::security::flush_audit_log();
        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit_text.contains("\"transport\":\"iroh\""));
        assert!(audit_text.contains("\"event\":\"mesh/config/push\""));
        assert!(audit_text.contains("\"status\":\"ok\""));
        assert!(audit_text.contains("\"revision\":"));
        assert!(!audit_text.contains("IROH_SECRET_TOK"));
        assert!(!audit_text.contains("SHOULD_BE_IGNORED"));

        server_ep.close().await;
        let _ = server_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn iroh_two_caller_isolation_blocks_other_peer_subscribe_and_rpc() {
        let dir =
            std::env::temp_dir().join(format!("a2a-iroh-scope-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let server_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        wait_for_online(&server_ep, Duration::from_secs(5)).await;
        let url = IrohTicket::new("scope-node", "mock", server_ep.addr())
            .encode_url()
            .unwrap();
        let mut state = test_state(&url, Some("IROH_SCOPE_TOK"));
        state.audit_log = Some(audit_path.clone());

        // Seed a task owned by a different Iroh peer ("other-peer-endpoint").
        let mut other_task = Task::new("other-peer-task".to_string(), TaskState::Working, None);
        other_task.session_owner = Some(
            crate::server::CallerId::from_credentials(
                Some("IROH_SCOPE_TOK"),
                Some("other-peer-endpoint"),
            )
            .owner,
        );
        state
            .tasks
            .write()
            .await
            .insert("other-peer-task".to_string(), other_task);

        let server_task = tokio::spawn(run_iroh_server(server_ep.clone(), state));

        // 1. This Iroh client cannot subscribe to other-peer-task (404, bounded timeout so regressions fail fast).
        let sub_err = tokio::time::timeout(
            Duration::from_secs(5),
            subscribe_task(
                &url,
                Some("IROH_SCOPE_TOK"),
                "other-peer-task",
                None,
                |_| {},
            ),
        )
        .await
        .expect("cross-caller subscribe must fail fast, not hang")
        .unwrap_err();
        assert!(
            format!("{sub_err:#}").contains("404"),
            "expected 404 on cross-caller subscribe, got: {sub_err:#}"
        );

        // 2. This Iroh client cannot tasks/get or tasks/cancel other-peer-task.
        let get_err = iroh_rpc_call(
            &url,
            Some("IROH_SCOPE_TOK"),
            "tasks/get",
            json!({ "id": "other-peer-task" }),
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(format!("{get_err:#}").contains("Task not found"));

        let list_res = iroh_rpc_call(
            &url,
            Some("IROH_SCOPE_TOK"),
            "tasks/list",
            json!({}),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(list_res["count"], 0);

        // 3. Authorized owner subscribing to its own task never receives `session_owner` on the wire.
        let own_send = iroh_rpc_call(
            &url,
            Some("IROH_SCOPE_TOK"),
            "message/send",
            json!({
                "message": { "role": "user", "parts": [{ "kind": "text", "text": "own task" }] },
                "configuration": { "blocking": true }
            }),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        let own_id = own_send["id"].as_str().unwrap().to_string();
        let own_task = subscribe_task(&url, Some("IROH_SCOPE_TOK"), &own_id, None, |_| {})
            .await
            .unwrap();
        assert!(
            own_task.session_owner.is_none(),
            "Iroh subscribe must strip session_owner via Task::for_wire"
        );

        let audit = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit.contains("\"event\":\"subscribe\""), "audit={audit}");
        assert!(audit.contains("\"status\":\"403\""), "audit={audit}");
        assert!(!audit.contains("IROH_SCOPE_TOK"));

        server_ep.close().await;
        let _ = server_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn iroh_health_gates_details_and_readyz_reports_state() {
        let dir = std::env::temp_dir().join(format!("a2a-iroh-health-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let mut state = test_state("iroh://unit", Some("IROH_HEALTH_TOK"));
        state.adapter = BackendAdapter::Mock {
            name: "test-iroh-node".to_string(),
            workspace: dir.clone(),
        };

        // Unauthenticated Iroh health must not leak name or version.
        let unauth = dispatch_iroh_request(
            IrohRequest {
                op: "health".to_string(),
                token: None,
                method: None,
                params: serde_json::Value::Null,
            },
            state.clone(),
            "peer-a",
        )
        .await;
        assert_eq!(unauth.status, 200);
        let unauth_body = unauth.body.unwrap();
        assert_eq!(unauth_body, serde_json::json!({ "status": "ok" }));
        assert!(unauth_body.get("name").is_none());
        assert!(unauth_body.get("version").is_none());

        // Empty auth_token (`Some("")`) must still NOT expose details on health/readyz.
        let mut empty_tok_state = state.clone();
        empty_tok_state.auth_token = Some(String::new());
        let empty_health = dispatch_iroh_request(
            IrohRequest {
                op: "health".to_string(),
                token: None,
                method: None,
                params: serde_json::Value::Null,
            },
            empty_tok_state.clone(),
            "peer-a",
        )
        .await;
        assert_eq!(empty_health.status, 200);
        assert_eq!(
            empty_health.body.unwrap(),
            serde_json::json!({ "status": "ok" })
        );

        let empty_ready = dispatch_iroh_request(
            IrohRequest {
                op: "readyz".to_string(),
                token: None,
                method: None,
                params: serde_json::Value::Null,
            },
            empty_tok_state,
            "peer-a",
        )
        .await;
        assert_eq!(empty_ready.status, 200);
        assert_eq!(
            empty_ready.body.unwrap(),
            serde_json::json!({ "status": "ready" })
        );

        // Authenticated Iroh health includes name & version.
        let auth = dispatch_iroh_request(
            IrohRequest {
                op: "health".to_string(),
                token: Some("IROH_HEALTH_TOK".to_string()),
                method: None,
                params: serde_json::Value::Null,
            },
            state.clone(),
            "peer-a",
        )
        .await;
        assert_eq!(auth.status, 200);
        let auth_body = auth.body.unwrap();
        assert_eq!(auth_body["name"], "test-iroh-node");
        assert_eq!(auth_body["version"], "0.1.0");

        // Iroh readyz reports 200 when ready and 503 when workspace is missing.
        let ready = dispatch_iroh_request(
            IrohRequest {
                op: "readyz".to_string(),
                token: None,
                method: None,
                params: serde_json::Value::Null,
            },
            state.clone(),
            "peer-a",
        )
        .await;
        assert_eq!(ready.status, 200);
        assert_eq!(
            ready.body.unwrap(),
            serde_json::json!({ "status": "ready" })
        );

        state.adapter = BackendAdapter::Mock {
            name: "test-iroh-node".to_string(),
            workspace: dir.join("missing"),
        };
        let not_ready = dispatch_iroh_request(
            IrohRequest {
                op: "readyz".to_string(),
                token: None,
                method: None,
                params: serde_json::Value::Null,
            },
            state,
            "peer-a",
        )
        .await;
        assert_eq!(not_ready.status, 503);
        assert_eq!(
            not_ready.body.unwrap(),
            serde_json::json!({ "status": "not_ready" })
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn iroh_rate_limit_and_body_cap_enforce_429_413_and_exempt_health_readyz() {
        let mut state = test_state("iroh://unused", None);
        state.rate_limiter = crate::security::RateLimiter::new(2);
        state.max_body_bytes = 512;

        // Health & readyz stay exempt on Iroh dispatch.
        for _ in 0..5 {
            let h = dispatch_iroh_request(
                IrohRequest {
                    op: "health".to_string(),
                    token: None,
                    method: None,
                    params: Value::Null,
                },
                state.clone(),
                "peer-rl",
            )
            .await;
            assert_eq!(h.status, 200);
        }

        // 2 agent_card calls succeed, 3rd gets 429 with retry_after.
        for _ in 0..2 {
            let r = dispatch_iroh_request(
                IrohRequest {
                    op: "agent_card".to_string(),
                    token: None,
                    method: None,
                    params: Value::Null,
                },
                state.clone(),
                "peer-rl",
            )
            .await;
            assert_eq!(r.status, 200);
        }
        let limited = dispatch_iroh_request(
            IrohRequest {
                op: "agent_card".to_string(),
                token: None,
                method: None,
                params: Value::Null,
            },
            state.clone(),
            "peer-rl",
        )
        .await;
        assert_eq!(limited.status, 429);
        assert!(limited.body.unwrap().get("retry_after").is_some());

        // End-to-end bi-stream body cap test (413 when > state.max_body_bytes).
        let server_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        let client_ep = bind_server_endpoint(SecretKey::generate()).await.unwrap();
        let server_addr = server_ep.addr();
        let server_ep_clone = server_ep.clone();
        let state_bg = state.clone();
        let server_task = tokio::spawn(async move {
            let _ = run_iroh_server(server_ep_clone, state_bg).await;
        });

        let conn = client_ep.connect(server_addr, A2A_IROH_ALPN).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let big = vec![b'a'; 1024];
        send.write_all(&big).await.unwrap();
        send.finish().unwrap();
        let resp_bytes = recv.read_to_end(MAX_RESPONSE_BYTES).await.unwrap();
        let resp: IrohResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(resp.status, 413);

        server_task.abort();
        let _ = server_ep.close().await;
        let _ = client_ep.close().await;
    }

    #[tokio::test]
    async fn dispatch_iroh_metrics_requires_auth_and_returns_prometheus_text() {
        let state = test_state("http://127.0.0.1:0", Some("iroh-metrics-secret"));
        let bad = dispatch_iroh_request(
            IrohRequest {
                op: "metrics".to_string(),
                token: Some("wrong".to_string()),
                method: None,
                params: Value::Null,
            },
            state.clone(),
            "peer-1",
        )
        .await;
        assert_eq!(bad.status, 401);

        let ok = dispatch_iroh_request(
            IrohRequest {
                op: "metrics".to_string(),
                token: Some("iroh-metrics-secret".to_string()),
                method: None,
                params: Value::Null,
            },
            state,
            "peer-1",
        )
        .await;
        assert_eq!(ok.status, 200);
        let text = ok.body.unwrap()["metrics"].as_str().unwrap().to_string();
        assert!(text.contains("a2a_ready"));
        assert!(text.contains("a2a_tasks_total"));
    }
}
