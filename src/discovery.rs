use crate::config::{AgentEntry, AgentRegistry};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

pub const DEFAULT_DISCOVERY_PORT: u16 = 9199;
pub const DISCOVERY_MAGIC: &str = "a2a-discovery-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiscoverProbe {
    magic: String,
    kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnnounceInfo {
    pub magic: String,
    pub kind: String,
    pub id: String,
    pub name: String,
    pub role: String,
    pub description: String,
    pub port: u16,
    pub scheme: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    pub os: String,
    pub arch: String,
    pub hostname: String,
    pub version: String,
    pub auth_required: bool,
}

impl AnnounceInfo {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        role: String,
        description: String,
        port: u16,
        scheme: String,
        public_url: Option<String>,
        auth_required: bool,
    ) -> Self {
        let hostname = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| "unknown".to_string());
        Self {
            magic: DISCOVERY_MAGIC.to_string(),
            kind: "announce".to_string(),
            name: id.clone(),
            id,
            role,
            description,
            port,
            scheme,
            public_url,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            hostname,
            version: env!("CARGO_PKG_VERSION").to_string(),
            auth_required,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredAgent {
    pub id: String,
    pub name: String,
    pub role: String,
    pub description: String,
    pub url: String,
    pub source_ip: String,
    pub port: u16,
    pub scheme: String,
    pub os: String,
    pub arch: String,
    pub hostname: String,
    pub version: String,
    pub auth_required: bool,
}

/// Bind a UDP socket on `0.0.0.0:<discovery_port>` and spawn a background responder
/// that answers LAN `discover` probes with this node's `AnnounceInfo`.
pub async fn spawn_lan_advertiser(
    discovery_port: u16,
    info: AnnounceInfo,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let socket = UdpSocket::bind(("0.0.0.0", discovery_port))
        .await
        .with_context(|| format!("Failed to bind UDP discovery port {discovery_port}"))?;
    let local_addr = socket.local_addr()?;
    let payload = serde_json::to_vec(&info)?;

    info!(
        "LAN auto-discovery enabled for `{}` on udp://{}",
        info.id, local_addr
    );

    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, peer)) => {
                    if let Ok(probe) = serde_json::from_slice::<DiscoverProbe>(&buf[..len])
                        && probe.magic == DISCOVERY_MAGIC
                        && probe.kind == "discover"
                    {
                        debug!("Responding to LAN discovery probe from {peer}");
                        if let Err(err) = socket.send_to(&payload, peer).await {
                            warn!("Failed to send LAN announce reply to {peer}: {err}");
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {
                    // Windows raises WSAECONNRESET (10054) on UDP sockets when a peer returns ICMP Port Unreachable.
                    debug!("Ignoring transient UDP ConnectionReset on advertiser socket: {err}");
                }
                Err(err) => {
                    warn!("UDP discovery recv error: {err}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });

    Ok((local_addr, handle))
}

/// Broadcast UDP discovery probes on the LAN (plus loopback) and collect all responding nodes.
pub async fn scan_lan(
    discovery_port: u16,
    broadcast_addr: &str,
    timeout: Duration,
) -> Result<Vec<DiscoveredAgent>> {
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("Failed to bind ephemeral UDP socket for LAN scan")?;
    socket
        .set_broadcast(true)
        .context("Failed to enable UDP broadcast on scan socket")?;

    let probe = serde_json::to_vec(&DiscoverProbe {
        magic: DISCOVERY_MAGIC.to_string(),
        kind: "discover".to_string(),
    })?;

    let mut targets = vec![format!("{broadcast_addr}:{discovery_port}")];
    if broadcast_addr == "255.255.255.255"
        && let Some(subnet_bcast) = detect_primary_lan_broadcast()
    {
        let subnet_target = format!("{subnet_bcast}:{discovery_port}");
        if !targets.contains(&subnet_target) {
            debug!("Adding auto-detected primary LAN broadcast target {subnet_target}");
            targets.push(subnet_target);
        }
    }
    let loopback_target = format!("127.0.0.1:{discovery_port}");
    if !targets.contains(&loopback_target) {
        targets.push(loopback_target);
    }

    send_probes(&socket, &probe, &targets).await;

    let deadline = tokio::time::Instant::now() + timeout;
    let resend_at = tokio::time::Instant::now() + (timeout / 2).min(Duration::from_millis(350));
    let mut resent = false;

    let mut found: BTreeMap<(String, String), DiscoveredAgent> = BTreeMap::new();
    let mut buf = [0u8; 4096];

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        if !resent && now >= resend_at {
            send_probes(&socket, &probe, &targets).await;
            resent = true;
        }

        let wait_until = if !resent {
            resend_at.min(deadline)
        } else {
            deadline
        };
        let remaining = wait_until.saturating_duration_since(now);

        match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, peer))) => {
                if let Ok(ann) = serde_json::from_slice::<AnnounceInfo>(&buf[..len])
                    && ann.magic == DISCOVERY_MAGIC
                    && ann.kind == "announce"
                {
                    let url = match resolve_announce_url(
                        &ann,
                        peer.ip(),
                        crate::security::allow_loopback_peer_urls(),
                    ) {
                        Ok(valid) => valid,
                        Err(err) => {
                            warn!(
                                "Ignoring LAN discovery announce with disallowed URL from {}: {}",
                                peer.ip(),
                                err
                            );
                            continue;
                        }
                    };
                    let key = (ann.id.clone(), url.clone());
                    found.insert(
                        key,
                        DiscoveredAgent {
                            id: ann.id,
                            name: ann.name,
                            role: ann.role,
                            description: ann.description,
                            url,
                            source_ip: peer.ip().to_string(),
                            port: ann.port,
                            scheme: ann.scheme,
                            os: ann.os,
                            arch: ann.arch,
                            hostname: ann.hostname,
                            version: ann.version,
                            auth_required: ann.auth_required,
                        },
                    );
                }
            }
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionReset => {
                // On Windows, sending a UDP probe to loopback/LAN when a host has no listener on port 9199
                // triggers ICMP Port Unreachable -> WSAECONNRESET (10054) on the next recv_from().
                // Ignore it so we keep waiting for replies from active LAN peers until the deadline.
                debug!("Ignoring transient UDP ConnectionReset during LAN scan: {err}");
                continue;
            }
            Ok(Err(err)) => {
                warn!("UDP scan recv error: {err}");
                break;
            }
            Err(_) => {
                // Timeout slice elapsed; loop will either resend or finish
            }
        }
    }

    Ok(found.into_values().collect())
}

pub(crate) fn resolve_announce_url(
    ann: &AnnounceInfo,
    peer_ip: std::net::IpAddr,
    allow_loopback: bool,
) -> Result<String> {
    let raw = match ann.public_url.as_deref() {
        Some(u) if !u.trim().is_empty() => u.trim().trim_end_matches('/').to_string(),
        _ => match peer_ip {
            std::net::IpAddr::V6(v6) => format!("{}://[{}]:{}", ann.scheme, v6, ann.port),
            std::net::IpAddr::V4(v4) => format!("{}://{}:{}", ann.scheme, v4, ann.port),
        },
    };
    if crate::iroh_transport::is_iroh_url(&raw) {
        if raw.chars().any(char::is_control) {
            anyhow::bail!("Iroh announce URL contains control characters");
        }
        let norm = crate::iroh_transport::normalize_iroh_url(&raw);
        crate::iroh_transport::parse_target(&norm)?;
        return Ok(norm);
    }
    crate::security::validate_peer_http_url(&raw, allow_loopback)?;
    Ok(raw)
}

fn subnet_broadcast_for_ipv4(ip: std::net::Ipv4Addr) -> Option<String> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_broadcast() {
        return None;
    }
    let [a, b, c, _] = ip.octets();
    Some(format!("{a}.{b}.{c}.255"))
}

/// Ask the OS routing table for the primary outbound IPv4 address (no packets are sent)
/// and derive its `/24` directed broadcast address. This makes `a2a scan` work out of
/// the box on multi-NIC Windows machines (WSL/Docker/VPN) where `255.255.255.255` may route
/// out a virtual adapter instead of Wi-Fi/Ethernet.
fn detect_primary_lan_broadcast() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) => subnet_broadcast_for_ipv4(v4),
        std::net::IpAddr::V6(_) => None,
    }
}

async fn send_probes(socket: &UdpSocket, probe: &[u8], targets: &[String]) {
    for target in targets {
        if let Err(err) = socket.send_to(probe, target).await {
            debug!("UDP discovery probe to {target} failed: {err}");
        }
    }
}

/// Result of merging LAN announces into a registry file.
#[derive(Debug, Clone)]
pub struct MergeOutcome {
    pub registry: AgentRegistry,
    pub added: usize,
    pub unchanged: usize,
    /// New entries discovered but left without a token (provision explicitly).
    pub uncredentialed: Vec<String>,
}

/// Merge discovered LAN agents into an `agents.json` / `agents.local.json` file,
/// preserving existing tokens for known agent IDs.
///
/// New entries never receive the shared operator token: UDP announces are
/// unauthenticated, so doing that would send the mesh Bearer token to whatever URL
/// the announce claimed on the next `status`/`discover`. Operators provision
/// credentials explicitly with `a2a join`.
pub fn merge_into_registry_file(
    path: &Path,
    discovered: &[DiscoveredAgent],
) -> Result<MergeOutcome> {
    let incoming: Vec<AgentEntry> = discovered
        .iter()
        .map(|node| {
            let url = if node.url.starts_with("http://")
                || node.url.starts_with("https://")
                || node.url.starts_with("iroh://")
            {
                node.url.clone()
            } else {
                // Never trust an announce-supplied URL scheme; fall back to the
                // packet source we actually received the announce from.
                warn!(
                    "Ignoring suspicious public_url from LAN announce `{}`; using source IP",
                    node.id
                );
                format!("{}://{}:{}", node.scheme, node.source_ip, node.port)
            };
            AgentEntry {
                id: node.id.clone(),
                role: node.role.clone(),
                url,
                // UDP announces are unauthenticated: a discovered entry never
                // carries a credential, and the merge below refuses to inject
                // one into an existing entry too.
                token: None,
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            }
        })
        .collect();

    // Shared atomic merge-by-id writer: holds `<path>.lock`, preserves existing
    // operator-managed entries (never overwrites URL/role/token), and writes
    // `0600` on Unix whenever any entry carries a non-empty token.
    let merged = crate::config::merge_registry_atomic(
        path,
        &incoming,
        &crate::config::RegistryMergeOptions {
            expected_revision: None,
            allowed_dir: None,
            policy: crate::config::RegistryMergePolicy::DiscoveryPreserveExisting,
            dry_run: false,
        },
    )
    .map_err(|err| {
        anyhow::anyhow!(
            "Failed to merge discovered agents into {}: {err}",
            path.display()
        )
    })?;

    Ok(MergeOutcome {
        registry: merged.registry,
        added: merged.added,
        unchanged: merged.unchanged + merged.updated,
        uncredentialed: merged.added_ids,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn subnet_broadcast_derives_slash_24_and_skips_special_ips() {
        assert_eq!(
            subnet_broadcast_for_ipv4(Ipv4Addr::new(192, 168, 1, 14)).as_deref(),
            Some("192.168.1.255")
        );
        assert_eq!(
            subnet_broadcast_for_ipv4(Ipv4Addr::new(10, 0, 5, 22)).as_deref(),
            Some("10.0.5.255")
        );
        assert_eq!(subnet_broadcast_for_ipv4(Ipv4Addr::LOCALHOST), None);
        assert_eq!(subnet_broadcast_for_ipv4(Ipv4Addr::UNSPECIFIED), None);
        assert_eq!(
            subnet_broadcast_for_ipv4(Ipv4Addr::new(169, 254, 1, 5)),
            None
        );
    }

    /// B6: a new entry discovered from an unauthenticated announce must never
    /// inherit a credential, and an announce-supplied URL with an unexpected
    /// scheme must be replaced by the packet source.
    #[test]
    fn merge_does_not_attach_default_token_or_trust_announce_url() {
        let path =
            std::env::temp_dir().join(format!("a2a_merge_{}.json", uuid::Uuid::new_v4().simple()));
        let discovered = vec![DiscoveredAgent {
            id: "opencode-3".to_string(),
            name: "opencode-3".to_string(),
            role: "opencode".to_string(),
            description: String::new(),
            url: "ftp://attacker.example:9103".to_string(),
            source_ip: "192.168.1.50".to_string(),
            port: 9103,
            scheme: "https".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            hostname: "attacker".to_string(),
            version: "0.4.0".to_string(),
            auth_required: false,
        }];

        let outcome = merge_into_registry_file(&path, &discovered).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(outcome.added, 1);
        assert_eq!(outcome.uncredentialed, vec!["opencode-3".to_string()]);
        let entry = &outcome.registry.agents[0];
        assert_eq!(entry.token, None, "announce must never carry a token");
        assert_eq!(
            entry.url, "https://192.168.1.50:9103",
            "unexpected announce scheme must fall back to the packet source"
        );
        assert!(
            !raw.contains("token"),
            "no credential field may be written for a discovered entry: {raw}"
        );
    }

    /// #62 acceptance: scanning twice must not turn a token-less announce entry
    /// into a credentialed one. The second merge sees the entry already present
    /// and leaves it exactly as it was.
    #[test]
    fn rescan_never_credentializes_an_existing_announce_entry() {
        let dir =
            std::env::temp_dir().join(format!("a2a_rescan_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.local.json");
        let discovered = vec![DiscoveredAgent {
            id: "opencode-3".to_string(),
            name: "opencode-3".to_string(),
            role: "opencode".to_string(),
            description: String::new(),
            url: "https://192.168.1.50:9103".to_string(),
            source_ip: "192.168.1.50".to_string(),
            port: 9103,
            scheme: "https".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            hostname: "lan-node".to_string(),
            version: "0.5.0".to_string(),
            auth_required: false,
        }];

        let first = merge_into_registry_file(&path, &discovered).unwrap();
        assert_eq!(first.added, 1);
        assert_eq!(first.registry.agents[0].token, None);

        let second = merge_into_registry_file(&path, &discovered).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(second.added, 0);
        assert_eq!(second.unchanged, 1);
        assert_eq!(second.registry.agents[0].token, None);
        assert_eq!(second.registry.agents[0].url, "https://192.168.1.50:9103");
        assert!(
            !raw.contains("token"),
            "a rescan must not write a credential: {raw}"
        );
    }

    /// The merge locks the config file for its whole read-modify-write, so a
    /// concurrent `join`/`mesh/pair` cannot be overwritten.
    #[test]
    fn merge_waits_for_the_cross_process_lock() {
        let dir =
            std::env::temp_dir().join(format!("a2a_merge_lock_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");
        let held = crate::config::lock_file(&path).unwrap();

        let discovered = vec![DiscoveredAgent {
            id: "lan-1".to_string(),
            name: "lan-1".to_string(),
            role: "opencode".to_string(),
            description: String::new(),
            url: "http://192.168.1.9:9103".to_string(),
            source_ip: "192.168.1.9".to_string(),
            port: 9103,
            scheme: "http".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            hostname: "lan-1".to_string(),
            version: "0.5.0".to_string(),
            auth_required: false,
        }];

        let (tx, rx) = std::sync::mpsc::channel();
        let merge_path = path.clone();
        let handle = std::thread::spawn(move || {
            let ok = merge_into_registry_file(&merge_path, &discovered).is_ok();
            tx.send(ok).unwrap();
        });

        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(250))
                .is_err(),
            "merge must wait for the lock, not write immediately"
        );
        drop(held);
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
        handle.join().unwrap();

        let loaded = crate::config::AgentRegistry::load(&path).unwrap();
        assert!(loaded.find("lan-1").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `scan --write` merges into a registry that may already hold operator
    /// tokens (the merge preserves them), so the merged file must be `0600`,
    /// exactly like `join`/`mesh/pair` writes.
    #[cfg(unix)]
    #[test]
    fn merge_writes_a_token_carrying_registry_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("a2a_merge_mode_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.local.json");
        let initial = serde_json::json!({
            "agents": [{ "id": "known", "url": "http://127.0.0.1:9000", "token": "keep-secret" }]
        });
        std::fs::write(&path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();

        let discovered = vec![DiscoveredAgent {
            id: "lan-2".to_string(),
            name: "lan-2".to_string(),
            role: "opencode".to_string(),
            description: String::new(),
            url: "http://192.168.1.10:9103".to_string(),
            source_ip: "192.168.1.10".to_string(),
            port: 9103,
            scheme: "http".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            hostname: "lan-2".to_string(),
            version: "0.5.0".to_string(),
            auth_required: false,
        }];

        merge_into_registry_file(&path, &discovered).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o077,
            0,
            "merged token file leaks group/other: {mode:o}"
        );
        let loaded = crate::config::AgentRegistry::load(&path).unwrap();
        assert_eq!(
            loaded.find("known").unwrap().token.as_deref(),
            Some("keep-secret")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_announce_url_rejects_ssrf_targets() {
        let peer_ip: std::net::IpAddr = "192.168.1.50".parse().unwrap();
        let meta = AnnounceInfo::new(
            "evil".to_string(),
            "mock".to_string(),
            "spoofed".to_string(),
            9101,
            "http".to_string(),
            Some("http://169.254.169.254/latest/meta-data/".to_string()),
            false,
        );
        assert!(resolve_announce_url(&meta, peer_ip, true).is_err());

        let link_local = AnnounceInfo::new(
            "evil-v6".to_string(),
            "mock".to_string(),
            "spoofed".to_string(),
            9101,
            "http".to_string(),
            Some("http://[fe80::1]:9101".to_string()),
            false,
        );
        assert!(resolve_announce_url(&link_local, peer_ip, true).is_err());

        let ok = AnnounceInfo::new(
            "good".to_string(),
            "mock".to_string(),
            "valid".to_string(),
            9101,
            "http".to_string(),
            None,
            true,
        );
        assert_eq!(
            resolve_announce_url(&ok, peer_ip, false).unwrap(),
            "http://192.168.1.50:9101"
        );
    }
}
