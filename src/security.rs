use anyhow::{Context, Result, bail};
use axum::http::HeaderMap;
use ipnet::IpNet;
use reqwest::Client;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio_rustls::TlsAcceptor;

/// Constant-time verification of `Authorization: Bearer <token>`.
pub fn verify_bearer_token(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(token) = expected else {
        return true;
    };
    if token.is_empty() {
        return true;
    }
    let Some(provided) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return false;
    };

    constant_time_str_eq(provided, token)
}

/// Constant-time string comparison (avoids early-exit timing leaks).
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    bool::from(a_bytes.ct_eq(b_bytes))
}

#[derive(Debug, Clone, Default)]
pub struct IpAllowlist {
    nets: Vec<IpNet>,
}

impl IpAllowlist {
    pub fn parse_entries(entries: &[String]) -> Result<Self> {
        let mut nets = Vec::new();
        for raw in entries {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let net = if let Ok(cidr) = trimmed.parse::<IpNet>() {
                cidr
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                IpNet::from(ip)
            } else {
                bail!(
                    "Invalid --allow-ip entry `{trimmed}` (expected IP or CIDR, e.g. 127.0.0.1 or 192.168.1.0/24)"
                );
            };
            nets.push(net);
        }
        Ok(Self { nets })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        if self.nets.is_empty() {
            return true;
        }
        let normalized = normalize_ip(ip);
        self.nets.iter().any(|net| net.contains(&normalized))
    }
}

/// Default HTTP/Iroh request body cap (2 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Default per-IP (IPv6 /64) / per-Iroh-EndpointId rate limit in requests per minute.
pub const DEFAULT_RATE_LIMIT_RPM: u32 = 120;
/// Maximum distinct keys tracked by [`RateLimiter`] before routing overflow to the global fallback bucket.
pub const RATE_LIMIT_MAX_BUCKETS: usize = 10_000;
/// Idle TTL after which an untouched rate-limit bucket is eligible for eviction.
pub const RATE_LIMIT_BUCKET_TTL: Duration = Duration::from_secs(300);

/// Derive a rate-limit bucket key from a verified peer socket IP.
///
/// - Normalizes IPv4-mapped IPv6 (`::ffff:1.2.3.4`) to IPv4.
/// - Groups IPv6 peers by `/64` prefix so rotating `/128` suffixes share one bucket.
/// - Never inspects `X-Forwarded-For` or `Forwarded`.
pub fn rate_limit_key_from_ip(ip: IpAddr) -> String {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => format!("ip4:{v4}"),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            format!(
                "ip6:{:x}:{:x}:{:x}:{:x}::/64",
                segs[0], segs[1], segs[2], segs[3]
            )
        }
    }
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last_refill: now,
            last_seen: now,
        }
    }

    fn take(
        &mut self,
        capacity: f64,
        refill_per_sec: f64,
        now: Instant,
    ) -> std::result::Result<(), u64> {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
            self.last_refill = now;
        }
        self.last_seen = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - self.tokens;
            let wait_secs = (deficit / refill_per_sec).ceil().max(1.0) as u64;
            Err(wait_secs)
        }
    }
}

#[derive(Debug)]
struct RateLimiterInner {
    buckets: HashMap<String, TokenBucket>,
    global_fallback: TokenBucket,
}

/// Bounded token-bucket rate limiter with TTL eviction and a global fallback bucket
/// so memory stays O(1)-bounded under key-flood attacks.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    rpm: u32,
    max_buckets: usize,
    ttl: Duration,
    inner: Arc<Mutex<RateLimiterInner>>,
}

impl RateLimiter {
    pub fn new(rpm: u32) -> Self {
        Self::with_limits(rpm, RATE_LIMIT_MAX_BUCKETS, RATE_LIMIT_BUCKET_TTL)
    }

    pub fn with_limits(rpm: u32, max_buckets: usize, ttl: Duration) -> Self {
        let now = Instant::now();
        let cap = f64::from(rpm.max(1));
        Self {
            rpm,
            max_buckets: max_buckets.max(1),
            ttl,
            inner: Arc::new(Mutex::new(RateLimiterInner {
                buckets: HashMap::new(),
                global_fallback: TokenBucket::new(cap, now),
            })),
        }
    }

    /// Attempt to consume 1 request token for `key`.
    /// Returns `Ok(())` when allowed or `Err(retry_after_secs)` (`>= 1`) when rate-limited.
    pub fn check(&self, key: &str) -> std::result::Result<(), u64> {
        self.check_at(key, Instant::now())
    }

    pub(crate) fn check_at(&self, key: &str, now: Instant) -> std::result::Result<(), u64> {
        if self.rpm == 0 {
            return Ok(());
        }
        let capacity = f64::from(self.rpm);
        let refill_per_sec = capacity / 60.0;
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(bucket) = inner.buckets.get_mut(key) {
            return bucket.take(capacity, refill_per_sec, now);
        }

        if inner.buckets.len() >= self.max_buckets {
            let ttl = self.ttl;
            inner
                .buckets
                .retain(|_, b| now.duration_since(b.last_seen) < ttl);
        }

        if inner.buckets.len() >= self.max_buckets {
            return inner.global_fallback.take(capacity, refill_per_sec, now);
        }

        let mut bucket = TokenBucket::new(capacity, now);
        let res = bucket.take(capacity, refill_per_sec, now);
        inner.buckets.insert(key.to_string(), bucket);
        res
    }

    #[cfg(test)]
    pub(crate) fn bucket_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .buckets
            .len()
    }
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:192.168.1.10`) to IPv4 so
/// IPv4 allowlist rules match cleanly on dual-stack sockets.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

#[derive(Debug, Clone, Default)]
pub struct PeerAllowlist {
    peers: Vec<String>,
}

impl PeerAllowlist {
    pub fn parse_entries(entries: &[String]) -> Result<Self> {
        let mut peers: Vec<String> = Vec::new();
        for raw in entries {
            let normalized = raw.trim().to_ascii_lowercase();
            if !normalized.is_empty() && !peers.contains(&normalized) {
                peers.push(normalized);
            }
        }
        Ok(Self { peers })
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn is_allowed(&self, endpoint_id: &str) -> bool {
        if self.peers.is_empty() {
            return true;
        }
        let normalized = endpoint_id.trim().to_ascii_lowercase();
        self.peers
            .iter()
            .any(|peer| constant_time_str_eq(peer, &normalized))
    }
}

enum AuditWriteMsg {
    Line { path: PathBuf, serialized: String },
    Flush(mpsc::Sender<()>),
}

static AUDIT_WRITER_TX: LazyLock<mpsc::SyncSender<AuditWriteMsg>> = LazyLock::new(|| {
    let (tx, rx) = mpsc::sync_channel::<AuditWriteMsg>(4096);
    let _ = std::thread::Builder::new()
        .name("a2a-audit-writer".to_string())
        .spawn(move || {
            while let Ok(msg) = rx.recv() {
                match msg {
                    AuditWriteMsg::Line { path, serialized } => {
                        append_audit_line(&path, &serialized, AUDIT_LOG_MAX_BYTES);
                    }
                    AuditWriteMsg::Flush(ack) => {
                        let _ = ack.send(());
                    }
                }
            }
        });
    tx
});

/// Rotate the audit log once it reaches this size (5 MiB).
pub const AUDIT_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Default)]
pub struct AuditEvent<'a> {
    pub transport: &'a str,
    pub peer: Option<&'a str>,
    pub event: &'a str,
    pub status: &'a str,
    pub task_id: Option<&'a str>,
    pub revision: Option<&'a str>,
    pub mode: Option<&'a str>,
    pub project: Option<&'a str>,
}

/// Wait for all queued audit log writes to reach disk.
pub fn flush_audit_log() {
    let (ack_tx, ack_rx) = mpsc::channel();
    if AUDIT_WRITER_TX.send(AuditWriteMsg::Flush(ack_tx)).is_ok() {
        let _ = ack_rx.recv_timeout(Duration::from_secs(2));
    }
}

pub fn append_audit_event(path: Option<&Path>, event: &AuditEvent<'_>) {
    let Some(path) = path else {
        return;
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    let mut line = json!({
        "ts_ms": ts_ms,
        "transport": event.transport,
        "peer": event.peer,
        "event": event.event,
        "status": event.status,
        "task_id": event.task_id,
    });
    if let Some(obj) = line.as_object_mut() {
        if let Some(revision) = event.revision {
            obj.insert("revision".to_string(), json!(revision));
        }
        if let Some(mode) = event.mode {
            obj.insert("mode".to_string(), json!(mode));
        }
        if let Some(project) = event.project {
            obj.insert("project".to_string(), json!(project));
        }
    }
    let Ok(serialized) = serde_json::to_string(&line) else {
        return;
    };
    let msg = AuditWriteMsg::Line {
        path: path.to_path_buf(),
        serialized,
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        if let Err(err) = AUDIT_WRITER_TX.try_send(msg) {
            tracing::warn!("audit log writer queue full/closed; dropping event: {err}");
        }
    } else if AUDIT_WRITER_TX.send(msg).is_ok() {
        flush_audit_log();
    }
}

/// Append one serialized audit line, rotating to `<path>.1` when the file is at `max_bytes`.
///
/// Runs exclusively on the dedicated `a2a-audit-writer` thread and enforces `0600` on Unix.
fn append_audit_line(path: &Path, serialized: &str, max_bytes: u64) {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    let oversize = std::fs::metadata(path)
        .map(|meta| meta.len() >= max_bytes)
        .unwrap_or(false);
    if oversize {
        rotate_audit_log(path);
    }
    let open_res = {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path)
    };
    if let Ok(mut file) = open_res {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = file.metadata()
                && (meta.permissions().mode() & 0o077) != 0
            {
                let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
        }
        let _ = writeln!(file, "{serialized}");
    }
}

/// Move `<path>` to `<path>.1`, replacing any previous rotation.
fn rotate_audit_log(path: &Path) {
    let mut rotated = path.as_os_str().to_os_string();
    rotated.push(".1");
    let rotated = std::path::PathBuf::from(rotated);
    if rotated.exists() {
        let _ = std::fs::remove_file(&rotated);
    }
    let _ = std::fs::rename(path, &rotated);
}

/// Outcome of tightening permissions on an existing secret file when read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeRepairOutcome {
    /// File already had no group/other permission bits (`mode & 0o077 == 0`); untouched.
    AlreadyPrivate,
    /// Tightened from a permissive mode to `new_mode` via `chmod` without rewriting bytes.
    Repaired { previous: u32, new_mode: u32 },
    /// Clamp failed (e.g. read-only filesystem or wrong owner); warning emitted, startup continues.
    Warned { previous: u32, target: u32 },
    /// Platform has no POSIX mode bits (Windows): documented no-op.
    #[cfg_attr(unix, allow(dead_code))]
    UnsupportedPlatform,
}

/// Inspect a secret file's POSIX mode and clamp away any group/other bits (`0o077`)
/// without rewriting the file bytes or loosening stricter owner bits (e.g. `0444` -> `0400`,
/// `0644` -> `0600`, `0600` -> untouched). If clamping fails (read-only filesystem or wrong
/// owner), invokes `on_warn` with an actionable remediation message and returns `Warned` so
/// startup is never turned into a fatal error.
pub fn tighten_secret_mode_with<FStat, FChmod, FWarn>(
    path: &Path,
    stat_mode: FStat,
    chmod: FChmod,
    on_warn: FWarn,
) -> ModeRepairOutcome
where
    FStat: FnOnce(&Path) -> std::io::Result<Option<u32>>,
    FChmod: FnOnce(&Path, u32) -> std::io::Result<()>,
    FWarn: FnOnce(&str),
{
    let mode = match stat_mode(path) {
        Ok(Some(m)) => m & 0o777,
        Ok(None) => return ModeRepairOutcome::UnsupportedPlatform,
        Err(err) => {
            let msg = format!(
                "Could not inspect permissions on token file {} ({err}); verify it is restricted (chmod 600 {})",
                path.display(),
                path.display()
            );
            on_warn(&msg);
            return ModeRepairOutcome::Warned {
                previous: 0,
                target: 0o600,
            };
        }
    };

    if (mode & 0o077) == 0 {
        return ModeRepairOutcome::AlreadyPrivate;
    }

    // Only tighten: drop group/other/exec bits, preserving read-only owner mode (e.g. 0444 -> 0400).
    let target = mode & 0o600;
    let target = if target == 0 { 0o600 } else { target };
    match chmod(path, target) {
        Ok(()) => ModeRepairOutcome::Repaired {
            previous: mode,
            new_mode: target,
        },
        Err(err) => {
            let msg = format!(
                "Token file {} has permissive mode {:04o} and could not be tightened to {:04o} ({err}); run `chmod 600 {}` or `a2a init --force`",
                path.display(),
                mode,
                target,
                path.display()
            );
            on_warn(&msg);
            ModeRepairOutcome::Warned {
                previous: mode,
                target,
            }
        }
    }
}

/// Tighten a pre-existing secret file's POSIX permissions on read (Unix only; no-op on Windows).
pub fn tighten_secret_file_mode_on_read(path: &Path) -> ModeRepairOutcome {
    tighten_secret_mode_with(
        path,
        |p| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                Ok(Some(std::fs::metadata(p)?.permissions().mode() & 0o777))
            }
            #[cfg(not(unix))]
            {
                let _ = p;
                Ok(None)
            }
        },
        |p, mode| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
            }
            #[cfg(not(unix))]
            {
                let _ = (p, mode);
                Ok(())
            }
        },
        |msg| tracing::warn!("{msg}"),
    )
}

/// Load a Bearer token from `token_file`, trimmed of whitespace and newlines.
/// On Unix, tightens any legacy permissive mode (e.g. `0644`) to `0600` via `chmod`
/// without rewriting the file bytes; warns instead of failing if the file is read-only.
pub fn load_token_file(path: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read token file: {}", path.display()))?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        bail!("Token file {} is empty", path.display());
    }
    let _ = tighten_secret_file_mode_on_read(path);
    Ok(trimmed)
}

/// Resolve the effective Bearer token from `--token` / `--token-file`.
///
/// Passing both is rejected so an operator never silently shadows one credential with another.
pub fn resolve_token(token: Option<String>, token_file: Option<&Path>) -> Result<Option<String>> {
    let token = token
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if token.is_some() && token_file.is_some() {
        bail!("--token and --token-file are mutually exclusive");
    }
    if let Some(path) = token_file {
        return load_token_file(path).map(Some);
    }
    Ok(token)
}

/// Load a PEM certificate chain and private key into a `tokio_rustls::TlsAcceptor`.
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = tighten_secret_file_mode_on_read(key_path);

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| {
            format!(
                "Failed to open TLS certificate file: {}",
                cert_path.display()
            )
        })?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| {
            format!(
                "Failed to parse PEM certificates from: {}",
                cert_path.display()
            )
        })?;

    if certs.is_empty() {
        bail!("No certificates found in {}", cert_path.display());
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("Failed to load TLS private key: {}", key_path.display()))?;

    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Invalid TLS certificate/key pair")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Maximum number of HTTP redirects followed by [`build_http_client`].
const MAX_HTTP_REDIRECTS: usize = 5;

/// Whether loopback peer URLs (`127.0.0.0/8`, `::1`, `localhost`) are permitted
/// when validating peer-influenced URLs. Defaults to `true` for local/dev setups;
/// set `A2A_BLOCK_LOOPBACK_PEERS=1` to forbid loopback peer URLs.
pub fn allow_loopback_peer_urls() -> bool {
    !matches!(
        std::env::var("A2A_BLOCK_LOOPBACK_PEERS")
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true" | "yes")
    )
}

/// Returns `true` if `ip` belongs to a range blocked by the SSRF policy:
/// - IPv4 link-local / cloud metadata (`169.254.0.0/16`, `100.100.100.200`)
/// - IPv4 unspecified (`0.0.0.0/8`), multicast, broadcast
/// - IPv6 link-local (`fe80::/10`), AWS EC2 IPv6 IMDS (`fd00:ec2::254`),
///   unspecified (`::`), multicast, and IPv4-mapped IPv6 addresses resolving to
///   any blocked IPv4 range
/// - Loopback (`127.0.0.0/8`, `::1`) when `allow_loopback` is `false`
pub fn is_blocked_ssrf_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.octets()[0] == 0
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets() == [100, 100, 100, 200]
                || (!allow_loopback && v4.is_loopback())
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ssrf_ip(IpAddr::V4(mapped), allow_loopback);
            }
            let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 =
                v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_aws_imds_v6
                || (!allow_loopback && v6.is_loopback())
        }
    }
}

fn host_str_is_loopback(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
    }
    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

fn is_blocked_metadata_hostname(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "metadata" | "metadata.google.internal" | "metadata.goog" | "instance-data"
    )
}

/// Filter DNS-resolved socket addresses against the SSRF IP policy.
/// Fails closed if the hostname is a blocked metadata host, if no addresses were
/// returned, or if *any* resolved IP falls in a blocked SSRF range (preventing
/// dual-record DNS rebinding fallback to `169.254.169.254` or `127.0.0.1`).
pub(crate) fn filter_resolved_addrs(
    host: &str,
    addrs: Vec<std::net::SocketAddr>,
    allow_loopback: bool,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    if is_blocked_metadata_hostname(host) {
        return Err(std::io::Error::other(format!(
            "DNS host `{host}` is a blocked cloud metadata hostname"
        )));
    }
    if addrs.is_empty() {
        return Err(std::io::Error::other(format!(
            "DNS resolution for `{host}` returned no addresses"
        )));
    }
    for addr in &addrs {
        if is_blocked_ssrf_ip(addr.ip(), allow_loopback) {
            return Err(std::io::Error::other(format!(
                "DNS host `{host}` resolved to blocked SSRF IP `{}`",
                addr.ip()
            )));
        }
    }
    Ok(addrs)
}

/// Custom `reqwest` DNS resolver that validates every resolved IP address
/// against [`is_blocked_ssrf_ip`] at connect time, closing DNS-rebinding SSRF.
#[derive(Debug, Clone, Copy)]
pub struct SsrfSafeResolver {
    allow_loopback: bool,
}

impl SsrfSafeResolver {
    pub fn new(allow_loopback: bool) -> Self {
        Self { allow_loopback }
    }
}

impl reqwest::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            if is_blocked_metadata_hostname(&host) {
                return Err(Box::new(std::io::Error::other(format!(
                    "DNS host `{host}` is a blocked cloud metadata hostname"
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            let allowed = filter_resolved_addrs(&host, resolved, allow_loopback)
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;
            let addrs: reqwest::dns::Addrs = Box::new(allowed.into_iter());
            Ok(addrs)
        })
    }
}

/// Validate a single HTTP redirect hop against hop cap, HTTPS downgrade,
/// loopback-chain pivot, and [`validate_peer_http_url`].
pub(crate) fn check_redirect_target(
    previous: &[reqwest::Url],
    target: &reqwest::Url,
    allow_loopback: bool,
) -> Result<()> {
    if previous.len() >= MAX_HTTP_REDIRECTS {
        bail!("Too many HTTP redirects");
    }
    if let Some(prev) = previous.last()
        && prev.scheme() == "https"
        && target.scheme() != "https"
    {
        bail!("Refusing HTTPS-to-HTTP redirect downgrade");
    }
    let all_prev_loopback = !previous.is_empty()
        && previous
            .iter()
            .all(|u| u.host_str().is_some_and(host_str_is_loopback));
    let allow_redirect_loopback = allow_loopback && all_prev_loopback;
    validate_peer_http_url(target.as_str(), allow_redirect_loopback)
        .map_err(|err| anyhow::anyhow!("Redirect target blocked by SSRF policy: {err}"))?;
    Ok(())
}

/// Validate a peer-influenced HTTP(S) URL against the SSRF policy.
/// Rejects non-HTTP(S) schemes, embedded credentials (`user:pass@`), cloud metadata
/// hosts/IPs, link-local ranges (`169.254.0.0/16`, `fe80::/10`), `0.0.0.0/8`,
/// multicast/broadcast, and loopback when `allow_loopback` is `false`.
pub fn validate_peer_http_url(raw: &str, allow_loopback: bool) -> Result<reqwest::Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("URL must be non-empty and contain no control or whitespace characters");
    }
    let parsed = reqwest::Url::parse(trimmed).context("Invalid URL syntax")?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => bail!("Disallowed URL scheme `{other}`; expected `http` or `https`"),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("URL must not contain embedded credentials");
    }
    let Some(host) = parsed.host_str() else {
        bail!("URL is missing a host");
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if is_blocked_ssrf_ip(ip, allow_loopback) {
            bail!("URL host `{host}` is in a blocked SSRF address range");
        }
        return Ok(parsed);
    }
    if host.starts_with('[') {
        bail!("Invalid IPv6 host literal `{host}`");
    }
    if is_blocked_metadata_hostname(bare) {
        bail!("URL host `{host}` is a blocked cloud metadata hostname");
    }
    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    if !allow_loopback && (lower == "localhost" || lower.ends_with(".localhost")) {
        bail!("Loopback URL host `{host}` is blocked by SSRF policy");
    }
    Ok(parsed)
}

/// Build an HTTP client with optional custom CA certificate (for self-signed LAN TLS),
/// optional insecure bypass for quick local testing, an SSRF-safe DNS resolver
/// ([`SsrfSafeResolver`]), and an SSRF-safe redirect policy that caps redirect hops,
/// blocks HTTPS->HTTP downgrades, and re-validates every redirect target against
/// [`validate_peer_http_url`] (never allowing a non-loopback origin to redirect to
/// loopback). `reqwest` automatically strips `Authorization` headers on cross-origin
/// redirects.
pub fn build_http_client(
    timeout: Duration,
    ca_cert: Option<&Path>,
    insecure: bool,
) -> Result<Client> {
    build_http_client_with_loopback(timeout, ca_cert, insecure, allow_loopback_peer_urls())
}

fn build_http_client_with_loopback(
    timeout: Duration,
    ca_cert: Option<&Path>,
    insecure: bool,
    allow_loopback: bool,
) -> Result<Client> {
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if let Err(err) = check_redirect_target(attempt.previous(), attempt.url(), allow_loopback) {
            return attempt.error(std::io::Error::other(err.to_string()));
        }
        attempt.follow()
    });
    let mut builder = Client::builder()
        .timeout(timeout)
        .redirect(redirect_policy)
        .dns_resolver(Arc::new(SsrfSafeResolver::new(allow_loopback)));
    if let Some(ca_path) = ca_cert {
        let pem = std::fs::read(ca_path)
            .with_context(|| format!("Failed to read CA certificate: {}", ca_path.display()))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .with_context(|| format!("Invalid PEM CA certificate: {}", ca_path.display()))?;
        builder = builder.add_root_certificate(cert);
    }
    if insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder.build().context("Failed to build HTTP client")
}

/// Load an existing Bearer token from `path`, or atomically generate and persist a
/// 256-bit random token (with `0o600` permissions on Unix).
/// Returns `(token, created_new)`.
pub fn load_or_create_auto_token(path: &Path) -> Result<(String, bool)> {
    if path.exists() {
        let existing = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read auto-token file: {}", path.display()))?;
        let trimmed = existing.trim().to_string();
        if !trimmed.is_empty() {
            let _ = tighten_secret_file_mode_on_read(path);
            return Ok((trimmed, false));
        }
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed to create parent directory for auto-token file: {}",
                parent.display()
            )
        })?;
    }

    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    write_secret_text_file(path, &format!("{token}\n"))?;
    Ok((token, true))
}

/// Redact common credential patterns (`Authorization: Bearer|Basic ...`,
/// standalone `Bearer <token>`, `PRIVATE-TOKEN:`, `X-API-Key:`, `X-Auth-Token:`,
/// and URL `user:pass@` userinfo) from arbitrary text before logging or
/// surfacing stderr / HTTP error bodies to peers.
pub fn redact_secrets_in_text(input: &str) -> String {
    redact_secrets_with_extras(input, &[])
}

/// Like [`redact_secrets_in_text`], plus replaces any explicit non-empty secret
/// literals in `extras` (such as the node's own `auth_token` or `pair_secret`)
/// with `[REDACTED]`.
pub fn redact_secrets_with_extras(input: &str, extras: &[&str]) -> String {
    let mut out = redact_header_and_scheme_secrets(input);
    out = redact_url_userinfo(&out);
    for secret in extras {
        let trimmed = secret.trim();
        if trimmed.len() >= 4 {
            out = out.replace(trimmed, "[REDACTED]");
        }
    }
    out
}

fn is_token_char(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'>')
}

fn redact_header_and_scheme_secrets(input: &str) -> String {
    // Pass 1: header-name prefixes (`Authorization:`, `Proxy-Authorization:`,
    // `PRIVATE-TOKEN:`, `X-API-Key:`, `X-Auth-Token:`).
    const HEADERS: &[&str] = &[
        "proxy-authorization:",
        "authorization:",
        "private-token:",
        "x-api-key:",
        "x-auth-token:",
    ];
    let bytes = input.as_bytes();
    let mut pass1 = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let lower_slice = &input[i..];
        let mut matched_header = None;
        for h in HEADERS {
            if lower_slice.len() >= h.len()
                && lower_slice.is_char_boundary(h.len())
                && lower_slice[..h.len()].eq_ignore_ascii_case(h)
            {
                // Ensure header starts at line/word boundary.
                let at_boundary =
                    i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-';
                if at_boundary {
                    matched_header = Some(*h);
                    break;
                }
            }
        }
        if let Some(h) = matched_header {
            pass1.push_str(&input[i..i + h.len()]);
            i += h.len();
            // Preserve horizontal whitespace after `:`.
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                pass1.push(bytes[i] as char);
                i += 1;
            }
            // If `Authorization:` is followed by `Bearer ` or `Basic `, keep the scheme name.
            for scheme in ["bearer ", "basic "] {
                if input[i..].len() >= scheme.len()
                    && input[i..].is_char_boundary(scheme.len())
                    && input[i..i + scheme.len()].eq_ignore_ascii_case(scheme)
                {
                    pass1.push_str(&input[i..i + scheme.len()]);
                    i += scheme.len();
                    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                        pass1.push(bytes[i] as char);
                        i += 1;
                    }
                    break;
                }
            }
            let start = i;
            while i < bytes.len() && is_token_char(bytes[i]) {
                i += 1;
            }
            if i > start {
                pass1.push_str("[REDACTED]");
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            pass1.push(ch);
            i += ch.len_utf8();
        }
    }

    // Pass 2: standalone `Bearer <token>` and `Basic <base64-creds>` (outside an `Authorization:` header).
    let p1_bytes = pass1.as_bytes();
    let mut out = String::with_capacity(pass1.len());
    let mut j = 0usize;
    while j < p1_bytes.len() {
        let at_boundary = j == 0 || !p1_bytes[j - 1].is_ascii_alphanumeric();
        if at_boundary
            && pass1[j..].len() >= 7
            && pass1[j..].is_char_boundary(7)
            && pass1[j..j + 7].eq_ignore_ascii_case("bearer ")
        {
            out.push_str(&pass1[j..j + 7]);
            j += 7;
            while j < p1_bytes.len() && matches!(p1_bytes[j], b' ' | b'\t') {
                out.push(p1_bytes[j] as char);
                j += 1;
            }
            if pass1[j..].starts_with("[REDACTED]") {
                out.push_str("[REDACTED]");
                j += "[REDACTED]".len();
            } else {
                let start = j;
                while j < p1_bytes.len() && is_token_char(p1_bytes[j]) {
                    j += 1;
                }
                if j > start {
                    out.push_str("[REDACTED]");
                }
            }
        } else if at_boundary
            && pass1[j..].len() >= 6
            && pass1[j..].is_char_boundary(6)
            && pass1[j..j + 6].eq_ignore_ascii_case("basic ")
        {
            let scheme_end = j + 6;
            let mut k = scheme_end;
            while k < p1_bytes.len() && matches!(p1_bytes[k], b' ' | b'\t') {
                k += 1;
            }
            let val_start = k;
            while k < p1_bytes.len() && is_token_char(p1_bytes[k]) {
                k += 1;
            }
            let val = &pass1[val_start..k];
            // Only redact standalone `Basic <val>` when `<val>` looks like base64
            // credentials (>= 8 chars, valid base64 charset, contains uppercase+lowercase or digit or `=`).
            let looks_like_basic_cred = val.len() >= 8
                && val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                && (val.ends_with('=')
                    || (val.bytes().any(|b| b.is_ascii_uppercase())
                        && val.bytes().any(|b| b.is_ascii_lowercase())));
            if looks_like_basic_cred {
                out.push_str(&pass1[j..val_start]);
                out.push_str("[REDACTED]");
                j = k;
            } else {
                let ch = pass1[j..].chars().next().unwrap();
                out.push(ch);
                j += ch.len_utf8();
            }
        } else {
            let ch = pass1[j..].chars().next().unwrap();
            out.push(ch);
            j += ch.len_utf8();
        }
    }
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("://") {
        let after_scheme = pos + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let authority_end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']')
            })
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[authority_end..];
    }
    out.push_str(rest);
    out
}

/// Remove a Windows verbatim path prefix (`\\?\`, `\\?\UNC\`, `\\.\`) so that `git` and
/// `opencode` — which do not understand verbatim paths in every argument position — receive a
/// plain path. On non-Windows paths are returned unchanged.
pub fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest.to_string());
    }
    if let Some(rest) = text.strip_prefix(r"\\.\") {
        return PathBuf::from(rest.to_string());
    }
    path.to_path_buf()
}

/// Deduplicated short-name labels for a set of workspace roots (token/path free).
/// Used both for prose and for `error.data.available`.
pub fn root_label_list(roots: &[PathBuf]) -> Vec<String> {
    let mut labels: Vec<String> = Vec::new();
    for root in roots {
        let label = root
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "default".to_string());
        if !labels
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&label))
        {
            labels.push(label);
        }
    }
    labels
}

/// Comma-joined variant used in prose messages.
pub fn root_labels(roots: &[PathBuf]) -> String {
    root_label_list(roots).join(", ")
}

/// True when `raw` looks like a UNC path (`\\server\share` or `//server/share`).
///
/// Windows verbatim (`\\?\...`) and device (`\\.\...`) prefixes are not UNC and are allowed
/// through so they can be canonicalized and stripped later.
pub fn is_unc_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.starts_with("//") {
        return true;
    }
    if cfg!(windows)
        && let Some(rest) = trimmed.strip_prefix(r"\\")
    {
        return !(rest.starts_with(r"?\") || rest.starts_with(r".\"));
    }
    false
}

/// Case-insensitive (Windows) / component-wise containment test between two path roots.
pub(crate) fn path_within(child: &Path, root: &Path) -> bool {
    let child = strip_windows_verbatim_prefix(child);
    let root = strip_windows_verbatim_prefix(root);
    if cfg!(windows) {
        let child = child.to_string_lossy().replace('/', "\\").to_lowercase();
        let root = root.to_string_lossy().replace('/', "\\").to_lowercase();
        let root = root.trim_end_matches('\\');
        child == root || child.starts_with(&format!("{root}\\"))
    } else {
        child == root || child.starts_with(&root)
    }
}

/// Resolve a caller-requested workspace against a server-side allowlist.
///
/// * `None`/empty → the server's default workspace.
/// * A bare directory name matching the last component of an allowlist root → that root.
/// * A relative path is resolved against the default workspace, but `..` is rejected.
/// * UNC paths are rejected (remote shares break `git worktree` and leak credentials).
/// * The resolved target is canonicalized (resolving symlinks/junctions) and must be equal to,
///   or nested under, one of the canonical allowlist roots.
/// * A Windows verbatim prefix is stripped from the returned path.
///
/// The default workspace is always implicitly allowed.
pub fn resolve_allowed_workspace(
    requested: Option<&str>,
    default_ws: &Path,
    allowed: &[PathBuf],
) -> Result<PathBuf> {
    use std::path::Component;

    let default_canon = std::fs::canonicalize(default_ws).with_context(|| {
        format!(
            "default workspace `{}` cannot be canonicalized",
            default_ws.display()
        )
    })?;

    let mut roots: Vec<PathBuf> = vec![default_canon.clone()];
    for root in allowed {
        match std::fs::canonicalize(root) {
            Ok(canon) => {
                if !roots.iter().any(|existing| path_within(&canon, existing)) {
                    roots.push(canon);
                }
            }
            Err(err) => {
                // A stale allowlist entry must not crash the node; log and ignore.
                tracing::warn!("Ignoring --allow-workspace `{}`: {err}", root.display());
            }
        }
    }

    let Some(raw) = requested.map(str::trim).filter(|value| !value.is_empty()) else {
        // Fail closed only when the node actually serves more than one *usable* root.
        // Keying on `allowed.is_empty()` wrongly rejected selector-less sends on a
        // node whose allowlist is just the default workspace (or a subdirectory of
        // it, deduped away above), breaking the documented single-workspace compat.
        if roots.len() <= 1 {
            return Ok(strip_windows_verbatim_prefix(&default_canon));
        }
        bail!(
            "workspace/project selection is required because this node serves multiple workspaces: {}",
            root_labels(&roots)
        );
    };

    if is_unc_path(raw) {
        bail!("workspace `{raw}` is a UNC path, which is not allowed");
    }

    let has_separator = raw.contains('/') || raw.contains('\\');
    let candidate = if !has_separator {
        match roots.iter().find(|root| {
            root.file_name()
                .map(|name| name.to_string_lossy().eq_ignore_ascii_case(raw))
                .unwrap_or(false)
        }) {
            Some(root) => root.clone(),
            None => default_canon.join(raw),
        }
    } else {
        let requested_path = Path::new(raw);
        if requested_path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            bail!("workspace `{raw}` must not contain `..`");
        }
        if requested_path.is_absolute() {
            requested_path.to_path_buf()
        } else {
            default_canon.join(requested_path)
        }
    };

    let canon = std::fs::canonicalize(&candidate)
        .with_context(|| format!("workspace `{raw}` does not exist or is not accessible"))?;

    if !roots.iter().any(|root| path_within(&canon, root)) {
        bail!(
            "workspace `{}` is not in the allowlist (default `{}`)",
            raw,
            default_canon.display()
        );
    }

    Ok(strip_windows_verbatim_prefix(&canon))
}

#[cfg(unix)]
fn write_secret_text_file(path: &Path, content: &str) -> Result<()> {
    use std::fs::Permissions;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    // `OpenOptions::mode` only applies when the file is *created*; on an existing
    // path (a pre-created or legacy 0644 `.token`) the mode is ignored, so the old
    // order left the secret in a world-readable inode between `write_all` and the
    // chmod. Clamp the mode on the file descriptor *before* the first containing
    // byte, exactly like `config::write_atomic_inner`.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("Failed to create secret file: {}", path.display()))?;
    file.set_permissions(Permissions::from_mode(0o600))
        .with_context(|| format!("Failed to set 0600 permissions on {}", path.display()))?;
    file.write_all(content.as_bytes())
        .with_context(|| format!("Failed to write secret file: {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("Failed to sync secret file: {}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_text_file(path: &Path, content: &str) -> Result<()> {
    std::fs::write(path, content)
        .with_context(|| format!("Failed to write secret file: {}", path.display()))?;
    Ok(())
}

/// Pure-Rust FIPS 180-4 SHA-256 digest (used for salted `CallerId` derivation).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute a keyed/salted SHA-256 hex digest (`SHA256(salt || ":" || input)`).
pub fn keyed_sha256_hex(salt: &[u8; 32], input: &[u8]) -> String {
    let mut buf = Vec::with_capacity(salt.len() + 1 + input.len());
    buf.extend_from_slice(salt);
    buf.push(b':');
    buf.extend_from_slice(input);
    let digest = sha256(&buf);
    let mut hex = String::with_capacity(32);
    for byte in &digest[..16] {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertExpiryInfo {
    pub not_after_unix: i64,
    pub days_remaining: i64,
    pub expired: bool,
    pub expiring_soon: bool,
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        bail!("truncated DER TLV");
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            bail!("invalid DER length");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_octets)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("DER length overflow"))?;
    if end > input.len() {
        bail!("DER element exceeds buffer");
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

fn parse_x509_time_unix(tag: u8, bytes: &[u8]) -> Result<i64> {
    let s = std::str::from_utf8(bytes).context("non-UTF8 X.509 time")?;
    if !s.ends_with('Z') || !s.as_bytes()[..s.len() - 1].iter().all(u8::is_ascii_digit) {
        bail!("invalid X.509 time `{s}`");
    }
    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ
            if s.len() < 13 {
                bail!("unsupported UTCTime `{s}`");
            }
            let yy: i64 = s[0..2].parse()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..s.len() - 1])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if s.len() < 15 {
                bail!("unsupported GeneralizedTime `{s}`");
            }
            let year: i64 = s[0..4].parse()?;
            (year, &s[4..s.len() - 1])
        }
        other => bail!("unexpected ASN.1 time tag 0x{other:02x}"),
    };
    let month: i64 = rest[0..2].parse()?;
    let day: i64 = rest[2..4].parse()?;
    let hour: i64 = rest[4..6].parse()?;
    let minute: i64 = rest[6..8].parse()?;
    let second: i64 = rest[8..10].parse()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        bail!("invalid X.509 date `{s}`");
    }
    // Howard Hinnant civil-from-days / days-from-civil algorithm (UTC).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146097 + doe - 719468;
    Ok(days_since_epoch * 86400 + hour * 3600 + minute * 60 + second)
}

pub fn parse_cert_not_after_unix(der: &[u8]) -> Result<i64> {
    let (tag, cert_seq, _) = read_der_tlv(der)?;
    if tag != 0x30 {
        bail!("expected Certificate SEQUENCE");
    }
    let (tbs_tag, tbs_seq, _) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        bail!("expected TBSCertificate SEQUENCE");
    }
    let mut cursor = tbs_seq;
    // Optional [0] EXPLICIT version
    if cursor.first() == Some(&0xa0) {
        let (_, _, rest) = read_der_tlv(cursor)?;
        cursor = rest;
    }
    // serialNumber, signature, issuer
    for _ in 0..3 {
        let (_, _, rest) = read_der_tlv(cursor)?;
        cursor = rest;
    }
    let (val_tag, val_seq, _) = read_der_tlv(cursor)?;
    if val_tag != 0x30 {
        bail!("expected Validity SEQUENCE");
    }
    let (_, _, rest) = read_der_tlv(val_seq)?; // notBefore
    let (na_tag, na_bytes, _) = read_der_tlv(rest)?; // notAfter
    parse_x509_time_unix(na_tag, na_bytes)
}

/// Inspect all PEM certificates in `path` and return their `notAfter` expiry status.
/// Flags certificates that are already expired or expiring within 30 days.
pub fn inspect_pem_cert_expiry(path: &Path) -> Result<Vec<CertExpiryInfo>> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("Failed to open PEM certificate {}", path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("Failed to parse PEM certificate {}", path.display()))?;
    if certs.is_empty() {
        bail!("No certificates found in {}", path.display());
    }
    let mut out = Vec::with_capacity(certs.len());
    for cert in certs {
        let not_after_unix = parse_cert_not_after_unix(cert.as_ref())?;
        let secs_remaining = not_after_unix - now_unix;
        let days_remaining = secs_remaining.div_euclid(86400);
        out.push(CertExpiryInfo {
            not_after_unix,
            days_remaining,
            expired: secs_remaining <= 0,
            expiring_soon: secs_remaining > 0 && days_remaining < 30,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn peer_allowlist_parses_normalizes_and_blocks() {
        let empty = PeerAllowlist::parse_entries(&[]).unwrap();
        assert!(empty.is_empty());
        assert!(empty.is_allowed("anything"));

        let allow = PeerAllowlist::parse_entries(&[
            "  ABCD1234 ".to_string(),
            "abcd1234".to_string(),
            "ef5678".to_string(),
        ])
        .unwrap();
        assert!(allow.is_allowed("abcd1234"));
        assert!(allow.is_allowed("EF5678"));
        assert!(!allow.is_allowed("deadbeef"));
    }

    #[test]
    fn audit_log_appends_jsonl_without_secrets() {
        let tmp_dir = std::env::temp_dir().join(format!("a2a-audit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let path = tmp_dir.join("node.audit.jsonl");

        append_audit_event(
            Some(&path),
            &AuditEvent {
                transport: "http",
                peer: Some("[IP_REDACTED]"),
                event: "message/send",
                status: "ok",
                task_id: Some("t-1"),
                revision: None,
                mode: Some("safe-auto"),
                project: Some("alpha"),
            },
        );
        append_audit_event(
            Some(&path),
            &AuditEvent {
                transport: "iroh",
                peer: Some("peer-id"),
                event: "auth",
                status: "401",
                task_id: None,
                revision: None,
                ..Default::default()
            },
        );

        let raw = std::fs::read_to_string(&path).unwrap();
        assert_eq!(raw.lines().count(), 2);
        let lowered = raw.to_ascii_lowercase();
        assert!(!lowered.contains("bearer"));
        assert!(!lowered.contains("token"));

        let first: Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
        assert_eq!(first["transport"], "http");
        assert_eq!(first["event"], "message/send");
        assert_eq!(first["status"], "ok");
        assert_eq!(first["task_id"], "t-1");
        assert_eq!(first["mode"], "safe-auto");
        assert_eq!(first["project"], "alpha");
        assert!(first["ts_ms"].as_u64().unwrap() > 0);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn sha256_matches_nist_vectors_and_salted_differs() {
        let empty = sha256(b"");
        let empty_hex: String = empty.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            empty_hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let abc = sha256(b"abc");
        let abc_hex: String = abc.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            abc_hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let salt_a = [1u8; 32];
        let salt_b = [2u8; 32];
        assert_ne!(
            keyed_sha256_hex(&salt_a, b"secret"),
            keyed_sha256_hex(&salt_b, b"secret")
        );
        assert_eq!(
            keyed_sha256_hex(&salt_a, b"secret"),
            keyed_sha256_hex(&salt_a, b"secret")
        );
    }

    #[test]
    fn x509_time_parses_utc_and_generalized_time() {
        // 2026-01-01T00:00:00Z -> 1767225600
        assert_eq!(
            parse_x509_time_unix(0x17, b"260101000000Z").unwrap(),
            1_767_225_600
        );
        assert_eq!(
            parse_x509_time_unix(0x18, b"20260101000000Z").unwrap(),
            1_767_225_600
        );
        // Malformed multi-byte UTF-8, signed digits, and out-of-range fields must return Err, never panic.
        assert!(parse_x509_time_unix(0x17, b"a\xc3\xa90101000000Z").is_err());
        assert!(parse_x509_time_unix(0x17, b"+60101000000Z").is_err());
        assert!(parse_x509_time_unix(0x17, b"260101250000Z").is_err());
    }

    #[test]
    fn audit_log_rotates_once_max_bytes_is_reached() {
        let tmp_dir = std::env::temp_dir().join(format!("a2a-audit-rot-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let path = tmp_dir.join("node.audit.jsonl");
        let max_bytes = 120u64;

        // First append stays in the active file.
        append_audit_line(&path, "first", max_bytes);
        assert!(!tmp_dir.join("node.audit.jsonl.1").exists());

        // Grow past the threshold, then append: the old file rotates to `.1`.
        std::fs::write(&path, "x".repeat(max_bytes as usize)).unwrap();
        append_audit_line(&path, "second", max_bytes);
        let rotated = tmp_dir.join("node.audit.jsonl.1");
        assert!(rotated.exists(), "oversize log must rotate");
        assert_eq!(
            std::fs::read_to_string(&rotated).unwrap().len() as u64,
            max_bytes
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second\n");

        // A second rotation replaces the previous `.1` instead of stacking files.
        std::fs::write(&path, "y".repeat(max_bytes as usize)).unwrap();
        append_audit_line(&path, "third", max_bytes);
        assert_eq!(
            std::fs::read_to_string(&rotated).unwrap(),
            "y".repeat(max_bytes as usize)
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "third\n");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn resolve_token_prefers_file_and_rejects_mutual_exclusion() {
        let tmp_dir = std::env::temp_dir().join(format!("a2a-token-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let path = tmp_dir.join("node.token");
        std::fs::write(&path, "  file-secret\n").unwrap();

        assert_eq!(
            resolve_token(Some("  inline  ".to_string()), None).unwrap(),
            Some("inline".to_string())
        );
        assert_eq!(
            resolve_token(None, Some(&path)).unwrap(),
            Some("file-secret".to_string())
        );
        assert_eq!(resolve_token(None, None).unwrap(), None);

        let err = resolve_token(Some("inline".to_string()), Some(&path)).unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"));

        std::fs::write(&path, "   \n").unwrap();
        let err = resolve_token(None, Some(&path)).unwrap_err();
        assert!(err.to_string().contains("empty"));

        let err = resolve_token(None, Some(&tmp_dir.join("missing.token"))).unwrap_err();
        assert!(err.to_string().contains("Failed to read token file"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn resolve_allowed_workspace_enforces_allowlist_short_names_and_traversal() {
        let base = std::env::temp_dir().join(format!("a2a_ws_{}", uuid::Uuid::new_v4().simple()));
        let default_ws = base.join("alpha");
        let extra = base.join("beta");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&extra).unwrap();
        let nested = default_ws.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let allowed = vec![extra.clone()];

        // Default when nothing is requested is only allowed for a single-root node.
        let err = resolve_allowed_workspace(None, &default_ws, &allowed).unwrap_err();
        assert!(format!("{err:#}").contains("selection is required"));
        let single = resolve_allowed_workspace(None, &default_ws, &[]).unwrap();
        assert_eq!(
            single,
            strip_windows_verbatim_prefix(&std::fs::canonicalize(&default_ws).unwrap())
        );

        // An allowlist that collapses to the default root (same dir, or a nested
        // subdirectory deduped by containment) must still behave as single-workspace.
        let same_root = vec![default_ws.clone()];
        let resolved = resolve_allowed_workspace(None, &default_ws, &same_root)
            .expect("allowlist == default must not demand a selector");
        assert_eq!(
            resolved,
            strip_windows_verbatim_prefix(&std::fs::canonicalize(&default_ws).unwrap())
        );
        let nested_root = vec![nested.clone()];
        let resolved = resolve_allowed_workspace(None, &default_ws, &nested_root)
            .expect("nested allowlist root collapses into the default");
        assert_eq!(
            resolved,
            strip_windows_verbatim_prefix(&std::fs::canonicalize(&default_ws).unwrap())
        );

        // Short-name match against an allowlist root.
        let resolved = resolve_allowed_workspace(Some("beta"), &default_ws, &allowed).unwrap();
        assert_eq!(
            resolved,
            strip_windows_verbatim_prefix(&std::fs::canonicalize(&extra).unwrap())
        );

        // Nested directory inside an allowlisted root is allowed.
        let resolved = resolve_allowed_workspace(Some("nested"), &default_ws, &allowed).unwrap();
        assert_eq!(
            resolved,
            strip_windows_verbatim_prefix(&std::fs::canonicalize(&nested).unwrap())
        );

        // `..` is always rejected, even when it would resolve inside the allowlist.
        let err =
            resolve_allowed_workspace(Some("../alpha/nested"), &default_ws, &allowed).unwrap_err();
        assert!(format!("{err:#}").contains("must not contain `..`"));

        // Outside the allowlist is rejected.
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let err =
            resolve_allowed_workspace(Some(&outside.display().to_string()), &default_ws, &allowed)
                .unwrap_err();
        assert!(format!("{err:#}").contains("not in the allowlist"));

        // UNC paths are rejected before any filesystem access.
        let err = resolve_allowed_workspace(Some("//attacker/share/repo"), &default_ws, &allowed)
            .unwrap_err();
        assert!(format!("{err:#}").contains("UNC"));

        // Returned paths never keep a Windows verbatim prefix.
        let resolved = resolve_allowed_workspace(Some("beta"), &default_ws, &allowed).unwrap();
        assert!(!resolved.to_string_lossy().starts_with(r"\\?\"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_and_unc_forms() {
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\C:\work\repo")),
            PathBuf::from(r"C:\work\repo")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\UNC\server\share\repo")),
            PathBuf::from(r"\\server\share\repo")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"C:\work\repo")),
            PathBuf::from(r"C:\work\repo")
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_allowed_workspace_rejects_symlink_escape() {
        let base = std::env::temp_dir().join(format!("a2a_sym_{}", uuid::Uuid::new_v4().simple()));
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();

        let err =
            resolve_allowed_workspace(Some(&root.join("escape").display().to_string()), &root, &[])
                .unwrap_err();
        assert!(format!("{err:#}").contains("not in the allowlist"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn tighten_secret_mode_repairs_0644_preserves_0600_and_warns_on_readonly_fs() {
        let p = Path::new("/tmp/.a2a-test.token");

        // 1. Legacy 0644 -> tightened silently to 0600 (no warning).
        let mut applied_mode = None;
        let mut warnings = Vec::new();
        let outcome = tighten_secret_mode_with(
            p,
            |_| Ok(Some(0o644)),
            |_, mode| {
                applied_mode = Some(mode);
                Ok(())
            },
            |w| warnings.push(w.to_string()),
        );
        assert_eq!(
            outcome,
            ModeRepairOutcome::Repaired {
                previous: 0o644,
                new_mode: 0o600
            }
        );
        assert_eq!(applied_mode, Some(0o600));
        assert!(warnings.is_empty(), "silent repair must not emit warning");

        // 2. Stricter read-only 0444 -> tightened to 0400 (never loosened to 0600).
        let mut ro_mode = None;
        let outcome_ro = tighten_secret_mode_with(
            p,
            |_| Ok(Some(0o444)),
            |_, mode| {
                ro_mode = Some(mode);
                Ok(())
            },
            |_| panic!("unexpected warning"),
        );
        assert_eq!(
            outcome_ro,
            ModeRepairOutcome::Repaired {
                previous: 0o444,
                new_mode: 0o400
            }
        );
        assert_eq!(ro_mode, Some(0o400));

        // 3. Already private 0600 -> untouched, no chmod, no warning.
        let mut chmod_called = false;
        let outcome_ok = tighten_secret_mode_with(
            p,
            |_| Ok(Some(0o600)),
            |_, _| {
                chmod_called = true;
                Ok(())
            },
            |_| panic!("unexpected warning for 0600"),
        );
        assert_eq!(outcome_ok, ModeRepairOutcome::AlreadyPrivate);
        assert!(!chmod_called);

        // 4. Read-only filesystem -> chmod fails, actionable warning emitted, does not error.
        let mut ro_warnings = Vec::new();
        let outcome_err = tighten_secret_mode_with(
            p,
            |_| Ok(Some(0o644)),
            |_, _| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "read-only fs",
                ))
            },
            |w| ro_warnings.push(w.to_string()),
        );
        assert_eq!(
            outcome_err,
            ModeRepairOutcome::Warned {
                previous: 0o644,
                target: 0o600
            }
        );
        assert_eq!(ro_warnings.len(), 1);
        assert!(ro_warnings[0].contains("chmod 600"));
        assert!(ro_warnings[0].contains(".a2a-test.token"));
    }

    #[cfg(unix)]
    #[test]
    fn load_or_create_auto_token_repairs_precreated_0644_file_without_rewriting_bytes() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("a2a_tok_mode_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let tok_path = dir.join(".a2a-legacy.token");
        let original_bytes = "legacy-secret-token-value  \n";
        std::fs::write(&tok_path, original_bytes).unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let (tok, created) = load_or_create_auto_token(&tok_path).unwrap();
        assert!(!created);
        assert_eq!(tok, "legacy-secret-token-value");
        let mode_after = std::fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_after & 0o077,
            0,
            "expected mode tightened, got {:04o}",
            mode_after
        );
        assert_eq!(mode_after, 0o600);
        // Bytes on disk were not rewritten (preserving exact trailing whitespace/newline).
        assert_eq!(std::fs::read_to_string(&tok_path).unwrap(), original_bytes);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redact_secrets_scrubs_bearer_basic_private_token_url_creds_and_extras() {
        let raw = "upstream 500: Authorization: Bearer tok_live_999, Basic dXNlcjpwYXNz; \
                   PRIVATE-TOKEN: glpat-secret-123 X-API-Key: api_key_777 \
                   url=https://admin:s3cr3t@internal.local/api \
                   extra=MY_NODE_SECRET_VALUE standalone Bearer stand_tok_555";
        let redacted = redact_secrets_with_extras(raw, &["MY_NODE_SECRET_VALUE"]);
        assert!(
            !redacted.contains("tok_live_999"),
            "leaked bearer: {redacted}"
        );
        assert!(
            !redacted.contains("dXNlcjpwYXNz"),
            "leaked basic: {redacted}"
        );
        assert!(
            !redacted.contains("glpat-secret-123"),
            "leaked private-token: {redacted}"
        );
        assert!(
            !redacted.contains("api_key_777"),
            "leaked api key: {redacted}"
        );
        assert!(
            !redacted.contains("admin:s3cr3t"),
            "leaked url creds: {redacted}"
        );
        assert!(
            !redacted.contains("MY_NODE_SECRET_VALUE"),
            "leaked extra: {redacted}"
        );
        assert!(
            !redacted.contains("stand_tok_555"),
            "leaked standalone bearer: {redacted}"
        );
        assert!(redacted.contains("internal.local/api"));
        assert!(redacted.contains("Authorization: Bearer [REDACTED]"));
        assert!(redacted.contains("PRIVATE-TOKEN: [REDACTED]"));

        // Non-secret text is untouched.
        let benign = "Task failed: connection refused on port 4096";
        assert_eq!(redact_secrets_in_text(benign), benign);
    }

    #[test]
    fn ssrf_policy_blocks_metadata_link_local_unspecified_and_creds() {
        let blocked = [
            "http://169.254.169.254/latest/meta-data/",
            "http://2852039166/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[fe80::1]:9100/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://0.0.0.0:9100/",
            "http://[::]:9100/",
            "http://100.100.100.200/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://user:pass@10.0.0.5:9100/",
            "file:///etc/passwd",
        ];
        for url in blocked {
            assert!(
                validate_peer_http_url(url, true).is_err(),
                "SSRF policy must reject {url}"
            );
        }

        // Loopback is allowed only when `allow_loopback = true`.
        assert!(validate_peer_http_url("http://127.0.0.1:9101", true).is_ok());
        assert!(validate_peer_http_url("http://127.0.0.1:9101", false).is_err());
        assert!(validate_peer_http_url("http://[::1]:9101", false).is_err());
        assert!(validate_peer_http_url("http://[::ffff:127.0.0.1]:9101", false).is_err());
        assert!(validate_peer_http_url("http://localhost:9101", false).is_err());

        // Normal LAN / public peer URLs pass.
        assert!(validate_peer_http_url("http://192.168.1.20:9101", false).is_ok());
        assert!(validate_peer_http_url("https://node-1.example.com:9101", false).is_ok());
    }

    #[tokio::test]
    async fn http_client_blocks_redirect_to_metadata_and_strips_auth_cross_origin() {
        use axum::Router;
        use axum::http::StatusCode;
        use axum::routing::get;
        use tokio::net::TcpListener;

        // Server B: records whether Authorization header arrived.
        let saw_auth = Arc::new(Mutex::new(Option::<String>::None));
        let saw_auth_b = saw_auth.clone();
        let app_b = Router::new().route(
            "/landing",
            get(move |headers: HeaderMap| {
                let saw_auth_b = saw_auth_b.clone();
                async move {
                    *saw_auth_b.lock().unwrap() = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    (StatusCode::OK, "landed")
                }
            }),
        );
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener_b, app_b).await;
        });

        // Server A: /to-meta redirects to AWS IMDS; /to-other redirects cross-origin to Server B.
        let target_b = format!("http://{addr_b}/landing");
        let app_a = Router::new()
            .route(
                "/to-meta",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(
                            axum::http::header::LOCATION,
                            "http://169.254.169.254/latest/meta-data/",
                        )],
                    )
                }),
            )
            .route(
                "/to-other",
                get(move || {
                    let target_b = target_b.clone();
                    async move {
                        (
                            StatusCode::FOUND,
                            [(axum::http::header::LOCATION, target_b)],
                        )
                    }
                }),
            );
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener_a, app_a).await;
        });

        let client = build_http_client(Duration::from_secs(5), None, false).unwrap();

        // 1. Redirect to metadata IP must be blocked before connecting.
        let err = client
            .get(format!("http://{addr_a}/to-meta"))
            .header("Authorization", "Bearer SECRET_TOK_123")
            .send()
            .await
            .expect_err("redirect to 169.254.169.254 must be rejected");
        assert!(err.is_redirect(), "expected redirect error, got: {err:#}");
        let chain = format!("{:#}", anyhow::Error::from(err));
        assert!(
            chain.contains("SSRF policy"),
            "unexpected redirect error chain: {chain}"
        );

        // 2. Cross-origin redirect (different port) must strip Authorization.
        let resp = client
            .get(format!("http://{addr_a}/to-other"))
            .header("Authorization", "Bearer SECRET_TOK_123")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            *saw_auth.lock().unwrap(),
            None,
            "Authorization header must be stripped on cross-origin redirect"
        );
    }

    #[tokio::test]
    async fn ssrf_safe_resolver_blocks_resolved_metadata_rebinding_and_loopback() {
        use std::net::SocketAddr;

        let imds: SocketAddr = "169.254.169.254:80".parse().unwrap();
        let pub_ip: SocketAddr = "203.0.113.5:80".parse().unwrap();
        let ll_v6: SocketAddr = "[fe80::1]:9101".parse().unwrap();
        let aws_v6: SocketAddr = "[fd00:ec2::254]:80".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:169.254.169.254]:80".parse().unwrap();
        let lo_v4: SocketAddr = "127.0.0.1:9101".parse().unwrap();

        // Single blocked IP or dual-record DNS rebinding must fail closed.
        assert!(filter_resolved_addrs("evil.example", vec![imds], true).is_err());
        assert!(filter_resolved_addrs("rebind.example", vec![pub_ip, imds], true).is_err());
        assert!(filter_resolved_addrs("ll.example", vec![ll_v6], true).is_err());
        assert!(filter_resolved_addrs("awsv6.example", vec![aws_v6], true).is_err());
        assert!(filter_resolved_addrs("mapped.example", vec![mapped], true).is_err());
        assert!(filter_resolved_addrs("metadata.google.internal", vec![pub_ip], true).is_err());
        assert!(filter_resolved_addrs("empty.example", vec![], true).is_err());

        // Loopback follows allow_loopback.
        assert!(filter_resolved_addrs("localhost", vec![lo_v4], true).is_ok());
        assert!(filter_resolved_addrs("localhost", vec![lo_v4], false).is_err());

        // Valid LAN/public IP passes.
        assert_eq!(
            filter_resolved_addrs("peer.example", vec![pub_ip], false).unwrap(),
            vec![pub_ip]
        );

        // Live client with allow_loopback=false blocks `http://localhost:<port>` via SsrfSafeResolver.
        let hit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hit_srv = hit.clone();
        let app = axum::Router::new().route(
            "/ping",
            axum::routing::get(move || {
                let hit_srv = hit_srv.clone();
                async move {
                    hit_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                    (axum::http::StatusCode::OK, "pong")
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let strict_client =
            build_http_client_with_loopback(Duration::from_secs(5), None, false, false).unwrap();
        let err = strict_client
            .get(format!("http://localhost:{port}/ping"))
            .send()
            .await
            .expect_err("localhost must be blocked by SsrfSafeResolver when allow_loopback=false");
        let chain = format!("{:#}", anyhow::Error::from(err));
        assert!(
            chain.contains("blocked SSRF IP"),
            "expected SSRF DNS block error, got: {chain}"
        );
        assert!(
            !hit.load(std::sync::atomic::Ordering::SeqCst),
            "blocked DNS host must never reach the target server"
        );
    }

    #[tokio::test]
    async fn redirect_policy_enforces_hop_cap_https_downgrade_and_loopback_pivot() {
        let u = |s: &str| reqwest::Url::parse(s).unwrap();

        // 1. HTTPS -> HTTP downgrade refused.
        let downgrade = check_redirect_target(
            &[u("https://peer.example.com/a")],
            &u("http://peer.example.com/b"),
            true,
        );
        assert!(
            format!("{downgrade:?}").contains("downgrade"),
            "expected HTTPS downgrade refusal, got: {downgrade:?}"
        );

        // 2. Non-loopback -> loopback pivot refused even when allow_loopback=true.
        let pivot = check_redirect_target(
            &[u("http://192.168.1.10:9101/a")],
            &u("http://127.0.0.1:9101/b"),
            true,
        );
        assert!(pivot.is_err(), "non-loopback -> loopback must be refused");

        // 3. Loopback -> remote -> loopback bounce refused.
        let bounce = check_redirect_target(
            &[
                u("http://127.0.0.1:9101/a"),
                u("http://192.168.1.10:9101/b"),
            ],
            &u("http://127.0.0.1:9102/c"),
            true,
        );
        assert!(
            bounce.is_err(),
            "loopback->remote->loopback must be refused"
        );

        // 4. Hop cap (>5) enforced end-to-end on a live redirect loop.
        let app = axum::Router::new().route(
            "/loop",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/loop")],
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = build_http_client(Duration::from_secs(5), None, false).unwrap();
        let err = client
            .get(format!("http://{addr}/loop"))
            .send()
            .await
            .expect_err("infinite redirect loop must hit hop cap");
        assert!(err.is_redirect());
        let chain = format!("{:#}", anyhow::Error::from(err));
        assert!(
            chain.contains("Too many HTTP redirects"),
            "expected hop cap error, got: {chain}"
        );
    }

    #[test]
    fn rate_limit_key_groups_ipv6_by_slash_64_and_normalizes_mapped_v4() {
        let v4_mapped: IpAddr = "::ffff:192.168.1.50".parse().unwrap();
        let v4_plain: IpAddr = "192.168.1.50".parse().unwrap();
        assert_eq!(
            rate_limit_key_from_ip(v4_mapped),
            rate_limit_key_from_ip(v4_plain)
        );

        let v6_a: IpAddr = "2001:db8:abcd:0012::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:0012:ffff:ffff:ffff:9999".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:abcd:0013::1".parse().unwrap();
        assert_eq!(rate_limit_key_from_ip(v6_a), rate_limit_key_from_ip(v6_b));
        assert_ne!(
            rate_limit_key_from_ip(v6_a),
            rate_limit_key_from_ip(v6_other)
        );
    }

    #[test]
    fn rate_limiter_enforces_tokens_ttl_eviction_and_global_fallback_cap() {
        let disabled = RateLimiter::new(0);
        for _ in 0..500 {
            assert!(disabled.check("k").is_ok());
        }

        let start = Instant::now();
        let limiter = RateLimiter::with_limits(2, 2, Duration::from_secs(10));
        assert!(limiter.check_at("k1", start).is_ok());
        assert!(limiter.check_at("k1", start).is_ok());
        let retry = limiter.check_at("k1", start).unwrap_err();
        assert!(retry >= 1);

        // After 31s (1 token refilled at 2 rpm = 1 token / 30s), k1 succeeds once.
        let t_refill = start + Duration::from_secs(31);
        assert!(limiter.check_at("k1", t_refill).is_ok());

        // Fill up to max_buckets=2 (k1 + k2), then k3 routes to global fallback without growing map.
        assert!(limiter.check_at("k2", start).is_ok());
        assert_eq!(limiter.bucket_count(), 2);
        assert!(limiter.check_at("k3", start).is_ok());
        assert!(limiter.check_at("k4", start).is_ok());
        assert_eq!(limiter.bucket_count(), 2, "must never exceed max_buckets");
        assert!(
            limiter.check_at("k5", start).is_err(),
            "global fallback bucket must rate-limit overflow flood"
        );

        // After TTL=10s past k2's last_seen (t_refill > start + 10s), k2 is evicted and k6 gets a fresh bucket.
        assert!(limiter.check_at("k6", t_refill).is_ok());
        assert_eq!(limiter.bucket_count(), 2);
    }
}
