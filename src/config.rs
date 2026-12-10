use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// Current schema version for `agents.json` / `agents.local.json`.
/// Files omitting `schema_version` are treated as version `1`.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRegistry {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<String>,
    pub agents: Vec<AgentEntry>,
    /// Unknown top-level fields preserved across load/merge/save round-trips
    /// so future config schemas are not stripped.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
    /// Directory the registry was loaded from (used as a fallback base for
    /// relative `token_file` references). Never serialized.
    #[serde(skip)]
    pub source_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEntry {
    pub id: String,
    #[serde(default)]
    pub role: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Relative token filename (resolved under `<config_dir>/tokens/` or
    /// alongside the registry file). Mutually exclusive with `token` and `token_env`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<String>,
    /// Environment variable name holding the Bearer token. Mutually exclusive
    /// with `token` and `token_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    /// A peer added by remote `mesh/pair` starts pending: the operator must run
    /// `a2a peers approve <id>` before it can receive tasks.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pending: bool,
    /// Unknown per-agent fields preserved across load/merge/save round-trips.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
    /// Loaded registry directory used as sibling fallback for relative
    /// `token_file` refs when callers invoke `entry.resolve_token(None)`.
    #[serde(skip)]
    pub source_dir: Option<PathBuf>,
}

/// Hard cap on `token_file` size (4 KiB): prevents memory abuse if a config
/// points at a non-token file.
pub const MAX_TOKEN_FILE_BYTES: u64 = 4096;

fn is_false(value: &bool) -> bool {
    !*value
}

/// Write `bytes` to `path` so that readers only ever see the old file or the
/// complete new one: write a sibling temp file, fsync it, then rename over the
/// target. `std::fs::rename` replaces an existing destination on Windows
/// (`MoveFileExW` + `MOVEFILE_REPLACE_EXISTING`), so there is no window where
/// the path does not exist.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_inner(path, bytes, false)
}

/// [`write_atomic`] for a file that may carry a bearer token: the temp file is
/// created with mode `0600` on Unix, so the secret is never readable by another
/// user, not even for the instant before the rename. `rename` moves the inode
/// (not its contents), so the restricted mode survives the swap.
///
/// Windows has no POSIX mode bits: the file inherits the destination
/// directory's ACL, which is the documented limitation (see README).
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_inner(path, bytes, true)
}

fn write_atomic_inner(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    use std::io::Write;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create {}", parent.display()))?;
    }
    let (tmp_path, mut file) = create_unique_temp_file(path, private)?;
    let write_result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = write_result {
        // A failed write must not orphan a unique temp (it may hold half a
        // secret registry and would never be reused).
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("Failed to write {}", tmp_path.display()));
    }
    // The temp is fsynced; the parent directory is not (no portable fsync on a
    // Windows directory handle). A power loss can leave the old file, never a
    // torn one, which is the guarantee that matters here.
    if let Err(err) = atomic_replace_file(&tmp_path, path, private) {
        // Never leave a stale temp file behind when the swap fails.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("Failed to rename {} into place", tmp_path.display()));
    }
    Ok(())
}

/// Per-call random sibling temp path. Two writers never share an inode, and a
/// predictable name can no longer be pre-planted as a symlink/hardlink.
fn unique_temp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("config"));
    name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

/// Create a brand-new temp file next to `path`.
///
/// `create_new(true)` maps to `O_CREAT|O_EXCL` (Unix) / `CREATE_NEW` (Windows):
/// the open fails if the name already exists, even as a dangling symlink, so a
/// hostile pre-planted link is never followed or truncated.
fn create_unique_temp_file(path: &Path, private: bool) -> Result<(PathBuf, std::fs::File)> {
    for _ in 0..16 {
        let candidate = unique_temp_path(path);
        let mut open = std::fs::OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            open.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        match open.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("Failed to create temp file next to {}", path.display())
                });
            }
        }
    }
    bail!(
        "failed to create a unique temp file next to {}",
        path.display()
    )
}

/// Replace `dst` with `src` atomically (`rename(2)` on Unix, `MoveFileExW` with
/// `MOVEFILE_REPLACE_EXISTING` via `std::fs::rename` on Windows). If the OS
/// reports a cross-volume/cross-device rename error (`EXDEV` /
/// `ERROR_NOT_SAME_DEVICE`), fall back to copying `src` into a sibling temp
/// next to `dst`, fsyncing it, and renaming it into place so `dst` is never
/// overwritten in-place.
fn atomic_replace_file(src: &Path, dst: &Path, private: bool) -> std::io::Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if is_cross_device_error(&err) => {
            use std::io::Write;
            let bytes = std::fs::read(src)?;
            let (fallback_path, mut file) = create_unique_temp_file(dst, private)
                .map_err(|err| std::io::Error::other(format!("{err:#}")))?;
            let write_result = (|| -> std::io::Result<()> {
                file.write_all(&bytes)?;
                file.sync_all()?;
                Ok(())
            })();
            drop(file);
            if let Err(write_err) = write_result {
                let _ = std::fs::remove_file(&fallback_path);
                return Err(write_err);
            }
            if let Err(rename_err) = std::fs::rename(&fallback_path, dst) {
                let _ = std::fs::remove_file(&fallback_path);
                return Err(rename_err);
            }
            let _ = std::fs::remove_file(src);
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn is_cross_device_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::CrossesDevices {
        return true;
    }
    match err.raw_os_error() {
        #[cfg(windows)]
        Some(17) => true, // ERROR_NOT_SAME_DEVICE
        #[cfg(unix)]
        Some(18) => true, // EXDEV
        _ => false,
    }
}

/// Acquire the cross-process exclusive lock guarding `path`.
///
/// The lock is an OS advisory lock on a sibling `<path>.lock` file: released
/// automatically if the process exits or crashes, so a stale lock cannot wedge
/// the next writer. Callers must hold the returned handle for the whole
/// read-modify-write, not just the write, or an update can still be lost.
pub fn lock_file(path: &Path) -> Result<std::fs::File> {
    lock_file_timeout(path, std::time::Duration::from_secs(5))
}

/// Bounded acquisition, so a held or suspended lock (SMB share, frozen process)
/// fails loudly instead of blocking a Tokio worker forever.
pub(crate) fn lock_file_timeout(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<std::fs::File> {
    let mut lock_name = path.as_os_str().to_os_string();
    lock_name.push(".lock");
    let lock_path = PathBuf::from(lock_name);
    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create {}", parent.display()))?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("Failed to open lock file {}", lock_path.display()))?;
    let start = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(err) if start.elapsed() < timeout => {
                let _ = err;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Timed out after {:?} waiting for lock {}",
                        timeout,
                        lock_path.display()
                    )
                });
            }
        }
    }
}

/// Run `f` while holding the cross-process lock for `path`.
pub fn with_file_lock<T>(path: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let _lock = lock_file(path)?;
    f()
}

impl AgentEntry {
    /// Reject entries that specify more than one of `token`, `token_file`, `token_env`.
    pub fn validate_token_fields(&self) -> Result<()> {
        let count = usize::from(self.token.is_some())
            + usize::from(self.token_file.is_some())
            + usize::from(self.token_env.is_some());
        if count > 1 {
            bail!(
                "agent `{}` sets more than one of `token`, `token_file`, `token_env`; set at most one",
                self.id
            );
        }
        Ok(())
    }

    /// True if any authentication source (`token`, `token_file`, or `token_env`) is configured.
    pub fn has_auth_configured(&self) -> bool {
        self.token.as_deref().is_some_and(|t| !t.trim().is_empty())
            || self
                .token_file
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty())
            || self
                .token_env
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty())
    }

    /// Human-readable credential *reference* for operator-facing output.
    /// Never returns the credential value itself.
    pub fn token_ref_label(&self) -> Option<String> {
        if let Some(file) = self.token_file.as_deref().filter(|s| !s.trim().is_empty()) {
            return Some(format!("file:{}", file.trim()));
        }
        if let Some(var) = self.token_env.as_deref().filter(|s| !s.trim().is_empty()) {
            return Some(format!("env:{}", var.trim()));
        }
        if self.token.as_deref().is_some_and(|t| !t.trim().is_empty()) {
            return Some("inline".to_string());
        }
        None
    }

    /// Resolve the effective Bearer token at client-use time from inline
    /// `token`, `token_file` (size-capped, traversal/absolute-path guarded),
    /// or `token_env`. Never logs the token value.
    pub fn resolve_token_with_env(
        &self,
        registry_dir: Option<&Path>,
        env: &ConfigEnv,
        env_lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<String>> {
        self.validate_token_fields()?;

        if let Some(inline) = self.token.as_deref() {
            let trimmed = inline.trim();
            return Ok((!trimmed.is_empty()).then(|| trimmed.to_string()));
        }

        if let Some(var_name) = self.token_env.as_deref() {
            let var = var_name.trim();
            if var.is_empty()
                || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                || var.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                bail!("invalid `token_env` variable name for agent `{}`", self.id);
            }
            let val = env_lookup(var).ok_or_else(|| {
                anyhow::anyhow!(
                    "environment variable `{var}` referenced by `token_env` for agent `{}` is not set",
                    self.id
                )
            })?;
            let trimmed = val.trim();
            if trimmed.is_empty() {
                bail!(
                    "environment variable `{var}` referenced by `token_env` for agent `{}` is empty",
                    self.id
                );
            }
            return Ok(Some(trimmed.to_string()));
        }

        if let Some(raw_file) = self.token_file.as_deref() {
            let rel = validate_relative_token_file(raw_file, &self.id)?;
            let cfg_dir = config_dir_with_env(env);
            let layout = ConfigLayout::from_dir(cfg_dir);
            let effective_reg_dir = registry_dir.or(self.source_dir.as_deref());

            // Always anchor primary lookup inside `<config_dir>/tokens` (strip
            // optional leading `tokens/` prefix so `canon_base` is never widened
            // to `<config_dir>`).
            let inner_rel = rel.strip_prefix("tokens").unwrap_or(&rel);
            let primary_base = layout.tokens.clone();
            let primary_candidate = primary_base.join(inner_rel);

            let (base_dir, candidate) = if primary_candidate.symlink_metadata().is_ok() {
                (primary_base, primary_candidate)
            } else if let Some(reg_dir) = effective_reg_dir {
                let sibling = reg_dir.join(&rel);
                if sibling.symlink_metadata().is_ok() {
                    (reg_dir.to_path_buf(), sibling)
                } else {
                    (primary_base, primary_candidate)
                }
            } else {
                (primary_base, primary_candidate)
            };

            let canon_base = std::fs::canonicalize(&base_dir).with_context(|| {
                format!(
                    "token directory for agent `{}` does not exist or is unreadable",
                    self.id
                )
            })?;
            let canon_file = std::fs::canonicalize(&candidate).with_context(|| {
                format!("token_file for agent `{}` could not be resolved", self.id)
            })?;
            if !canon_file.starts_with(&canon_base) {
                bail!(
                    "refusing token_file for agent `{}`: resolved path escapes allowed token directory",
                    self.id
                );
            }
            use std::io::Read;
            let file = std::fs::File::open(&canon_file)
                .with_context(|| format!("failed to open token_file for agent `{}`", self.id))?;
            let meta = file
                .metadata()
                .with_context(|| format!("failed to stat token_file for agent `{}`", self.id))?;
            if !meta.is_file() {
                bail!("token_file for agent `{}` is not a regular file", self.id);
            }
            let mut buf = Vec::new();
            file.take(MAX_TOKEN_FILE_BYTES + 1)
                .read_to_end(&mut buf)
                .with_context(|| format!("failed to read token_file for agent `{}`", self.id))?;
            if (buf.len() as u64) > MAX_TOKEN_FILE_BYTES {
                bail!(
                    "token_file for agent `{}` exceeds {MAX_TOKEN_FILE_BYTES}-byte safety cap",
                    self.id
                );
            }
            let raw = String::from_utf8(buf).with_context(|| {
                format!("token_file for agent `{}` is not valid UTF-8", self.id)
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("token_file for agent `{}` is empty", self.id);
            }
            return Ok(Some(trimmed.to_string()));
        }

        Ok(None)
    }

    /// Resolve effective Bearer token using the current process environment.
    pub fn resolve_token(&self, registry_dir: Option<&Path>) -> Result<Option<String>> {
        let env = ConfigEnv::from_process();
        self.resolve_token_with_env(registry_dir, &env, |key| std::env::var(key).ok())
    }
}

/// Validate a relative `token_file` reference: rejects empty strings, absolute
/// paths (Unix or Windows), drive prefixes, and any `..` traversal component.
pub fn validate_relative_token_file(raw: &str, agent_id: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("token_file for agent `{agent_id}` must not be empty");
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        bail!("refusing token_file for agent `{agent_id}`: absolute paths are not allowed");
    }
    // Reject Windows drive-letter paths (e.g. `C:\...` or `C:...`) even on Unix.
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        bail!("refusing token_file for agent `{agent_id}`: absolute/drive paths are not allowed");
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        bail!("refusing token_file for agent `{agent_id}`: absolute paths are not allowed");
    }
    for component in path.components() {
        match component {
            Component::ParentDir => {
                bail!(
                    "refusing token_file for agent `{agent_id}`: parent directory traversal (`..`) is not allowed"
                );
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("refusing token_file for agent `{agent_id}`: absolute paths are not allowed");
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(path.to_path_buf())
}

impl AgentRegistry {
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read agents config: {}", path.display()))?;
        let mut registry: Self = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse JSON in: {}", path.display()))?;
        registry.validate()?;
        let source_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf);
        for agent in &mut registry.agents {
            agent.source_dir = source_dir.clone();
        }
        registry.source_dir = source_dir;
        Ok(registry)
    }

    pub fn validate(&self) -> Result<()> {
        for agent in &self.agents {
            agent.validate_token_fields()?;
        }
        Ok(())
    }

    /// Resolve the effective Bearer token for `entry` using this registry's
    /// loaded directory as fallback base for relative `token_file` references.
    pub fn resolve_entry_token(&self, entry: &AgentEntry) -> Result<Option<String>> {
        entry.resolve_token(self.source_dir.as_deref())
    }

    /// Redacted JSON export (`a2a config export --redact`): masks any
    /// configured credential as `"token": "***"` and omits `token_file`,
    /// `token_env`, and `ca_cert` paths so no secret or secret path is exposed.
    pub fn redacted_export_json(&self) -> serde_json::Value {
        let agents: Vec<serde_json::Value> = self
            .agents
            .iter()
            .map(|entry| {
                let mut obj = serde_json::Map::new();
                obj.insert("id".to_string(), serde_json::json!(entry.id));
                obj.insert("role".to_string(), serde_json::json!(entry.role));
                obj.insert("url".to_string(), serde_json::json!(entry.url));
                if entry.has_auth_configured() {
                    obj.insert("token".to_string(), serde_json::json!("***"));
                }
                if entry.pending {
                    obj.insert("pending".to_string(), serde_json::json!(true));
                }
                serde_json::Value::Object(obj)
            })
            .collect();
        serde_json::json!({ "agents": agents })
    }

    pub fn find(&self, id: &str) -> Option<&AgentEntry> {
        self.agents.iter().find(|a| a.id == id)
    }

    /// Persist the registry via [`write_atomic`].
    ///
    /// The write is atomic (a crash leaves either the old or the new file, never
    /// a torn one). Two processes doing a read-modify-write still need
    /// [`with_file_lock`] around the whole read+write; this method only swaps the
    /// finished bytes into place.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let payload = self.to_payload()?;
        if self.carries_secret() {
            write_atomic_private(path, payload.as_bytes())
        } else {
            write_atomic(path, payload.as_bytes())
        }
    }

    fn to_payload(&self) -> Result<String> {
        let mut payload = serde_json::to_string_pretty(self)?;
        payload.push('\n');
        Ok(payload)
    }

    /// True when any entry holds a non-empty `token`: such a file must be
    /// written `0600`, while a token-free registry stays `0644`.
    pub fn carries_secret(&self) -> bool {
        self.agents.iter().any(|agent| {
            agent
                .token
                .as_deref()
                .is_some_and(|token| !token.is_empty())
        })
    }

    /// Resolve effective CA certificate path: CLI/env override takes precedence over `ca_cert` in JSON.
    pub fn effective_ca_cert(&self, cli_override: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = cli_override {
            return Some(p.to_path_buf());
        }
        self.ca_cert
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    }

    /// Return a clone with every secret field (`token`, `token_file`, `token_env`)
    /// cleared, suitable for the shared token-free `agents.json` file.
    pub fn without_tokens(&self) -> Self {
        let mut stripped = self.clone();
        for agent in &mut stripped.agents {
            agent.token = None;
            agent.token_file = None;
            agent.token_env = None;
        }
        stripped
    }

    /// Canonical, redacted JSON representation of the registry: entries sorted
    /// by `id`, fixed key order (`id`, `role`, `url`, `pending`), compact
    /// serialization, and zero secret fields (`token` is never included).
    pub fn canonical_redacted_json(&self) -> String {
        #[derive(Serialize)]
        struct CanonicalEntry<'a> {
            id: &'a str,
            role: &'a str,
            url: &'a str,
            pending: bool,
        }
        #[derive(Serialize)]
        struct CanonicalRegistry<'a> {
            agents: Vec<CanonicalEntry<'a>>,
        }

        let mut sorted: Vec<&AgentEntry> = self.agents.iter().collect();
        sorted.sort_by(|a, b| a.id.cmp(&b.id));
        let canonical = CanonicalRegistry {
            agents: sorted
                .into_iter()
                .map(|entry| CanonicalEntry {
                    id: entry.id.as_str(),
                    role: entry.role.as_str(),
                    url: entry.url.as_str(),
                    pending: entry.pending,
                })
                .collect(),
        };
        serde_json::to_string(&canonical).expect("canonical registry serialization is infallible")
    }

    /// Stable lowercase hex SHA-256 of [`Self::canonical_redacted_json`].
    /// Independent of whitespace, JSON key order, entry order, and local tokens.
    pub fn revision(&self) -> String {
        sha256_hex(self.canonical_redacted_json().as_bytes())
    }
}

/// JSON-RPC error code for optimistic concurrency (`expected_revision`) and
/// remote peer URL conflicts.
pub const RPC_ERR_CONFIG_CONFLICT: i32 = -32010;

/// Minimal zero-dependency FIPS 180-4 SHA-256 returning lowercase 64-char hex.
pub fn sha256_hex(input: &[u8]) -> String {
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

    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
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

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryMergeAction {
    Added,
    Updated,
    Unchanged,
}

impl RegistryMergeAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
        }
    }
}

/// Merge policy governing how incoming entries reconcile with existing entries
/// matched by `id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegistryMergePolicy {
    /// Standard upsert (config sync / operator `join`): updates `url`,
    /// non-empty `role`, and optional `token` when provided; preserves entries
    /// absent from the incoming slice.
    #[default]
    Upsert,
    /// Remote `mesh/pair`: adds new peers with `pending: true`; refuses URL
    /// redirection on an existing peer with [`RegistryMergeError::PeerUrlConflict`].
    RemotePair,
    /// Remote `mesh/config/push`: like [`Self::Upsert`], but refuses to redirect
    /// the URL of an existing entry that carries a credential (`token`,
    /// `token_file` or `token_env`) with
    /// [`RegistryMergeError::PeerUrlConflict`]. A peer must never be able to
    /// point a stored credential at a host it controls.
    RemoteSync,
    /// Unauthenticated LAN discovery: never overwrites an existing entry
    /// (`url`/`role`/credentials are all preserved); adds new entries with
    /// `token: None`. A UDP announce cannot vouch for a credential, so this
    /// policy never attaches one.
    DiscoveryPreserveExisting,
}

#[derive(Debug, Clone, Default)]
pub struct RegistryMergeOptions {
    pub expected_revision: Option<String>,
    pub allowed_dir: Option<PathBuf>,
    pub policy: RegistryMergePolicy,
    /// When true, validate CAS and compute the merged outcome/revision without
    /// writing any bytes to disk.
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct RegistryMergeOutcome {
    pub action: RegistryMergeAction,
    pub revision: String,
    #[allow(dead_code)]
    pub previous_revision: String,
    #[allow(dead_code)]
    pub written: bool,
    pub added: usize,
    #[allow(dead_code)]
    pub updated: usize,
    pub unchanged: usize,
    pub added_ids: Vec<String>,
    pub applied_ids: Vec<String>,
    pub registry: AgentRegistry,
}

#[derive(Debug)]
pub enum RegistryMergeError {
    /// Optimistic concurrency failure (`expected_revision` mismatch) -> JSON-RPC `-32010 CONFIG_CONFLICT`.
    Conflict { expected: String, actual: String },
    /// Remote `mesh/pair` tried to change an existing peer's URL -> JSON-RPC `-32010`.
    PeerUrlConflict { peer_id: String },
    /// Remote `mesh/pair` tried to reuse a `token_file`/`token_env` owned by
    /// another peer -> JSON-RPC `-32010`.
    TokenRefConflict { peer_id: String },
    /// Target registry path escaped `allowed_dir` (e.g. `..` or outside base directory).
    PathEscape(String),
    /// Lock, I/O, or JSON parse failure.
    Io(anyhow::Error),
}

impl std::fmt::Display for RegistryMergeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict { expected, actual } => write!(
                f,
                "CONFIG_CONFLICT: expected_revision `{expected}` does not match current revision `{actual}`"
            ),
            Self::PeerUrlConflict { peer_id } => write!(
                f,
                "peer `{peer_id}` is already configured with a different URL; update it locally with `a2a join` after operator approval"
            ),
            Self::TokenRefConflict { peer_id } => write!(
                f,
                "peer `{peer_id}` requested a callback token reference already owned by another peer; choose a reference no other peer uses"
            ),
            Self::PathEscape(msg) => write!(f, "{msg}"),
            Self::Io(err) => write!(f, "{err:#}"),
        }
    }
}

impl std::error::Error for RegistryMergeError {}

impl From<anyhow::Error> for RegistryMergeError {
    fn from(err: anyhow::Error) -> Self {
        Self::Io(err)
    }
}

impl RegistryMergeError {
    #[allow(dead_code)]
    pub fn rpc_code(&self) -> Option<i32> {
        match self {
            Self::Conflict { .. }
            | Self::PeerUrlConflict { .. }
            | Self::TokenRefConflict { .. } => Some(RPC_ERR_CONFIG_CONFLICT),
            Self::PathEscape(_) | Self::Io(_) => None,
        }
    }
}

/// Ensure `target` stays inside `allowed_dir` without `..` traversal or
/// relative-CWD / symlink escapes.
fn validate_target_within_dir(
    target: &Path,
    allowed_dir: &Path,
) -> std::result::Result<(), RegistryMergeError> {
    if target
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(RegistryMergeError::PathEscape(format!(
            "refusing registry path `{}`: parent directory traversal (`..`) is not allowed",
            target.display()
        )));
    }
    let canon_base = std::fs::canonicalize(allowed_dir).map_err(|err| {
        RegistryMergeError::PathEscape(format!(
            "allowed config directory `{}` is not accessible: {err}",
            allowed_dir.display()
        ))
    })?;
    // Anchor relative paths against process CWD (matching `std::fs` resolution
    // used by `lock_file`/`load`/`save_atomic`), never synthetically against
    // `canon_base`.
    let candidate = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| {
                RegistryMergeError::PathEscape(format!(
                    "failed to resolve current directory for `{}`: {err}",
                    target.display()
                ))
            })?
            .join(target)
    };
    if candidate.symlink_metadata().is_ok() {
        let canon_target = std::fs::canonicalize(&candidate).map_err(|err| {
            RegistryMergeError::PathEscape(format!(
                "failed to resolve registry path `{}`: {err}",
                target.display()
            ))
        })?;
        if !canon_target.starts_with(&canon_base) {
            return Err(RegistryMergeError::PathEscape(format!(
                "refusing registry path `{}`: escapes allowed config directory `{}`",
                target.display(),
                canon_base.display()
            )));
        }
    }
    let mut ancestor = candidate.parent().unwrap_or(&candidate);
    while !ancestor.exists() {
        let Some(next) = ancestor.parent() else {
            break;
        };
        if next.as_os_str().is_empty() {
            break;
        }
        ancestor = next;
    }
    let canon_ancestor = std::fs::canonicalize(ancestor).map_err(|err| {
        RegistryMergeError::PathEscape(format!(
            "failed to resolve parent of `{}`: {err}",
            target.display()
        ))
    })?;
    if !canon_ancestor.starts_with(&canon_base) {
        return Err(RegistryMergeError::PathEscape(format!(
            "refusing registry path `{}`: escapes allowed config directory `{}`",
            target.display(),
            canon_base.display()
        )));
    }
    Ok(())
}

/// Normalize a callback credential reference for ownership comparison between
/// registry entries. The `tokens/` prefix is optional at resolve time, so
/// `tokens/x.token` and `x.token` denote the same file.
fn normalize_token_ref(kind: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    match kind {
        "file" => {
            // Resolve-equivalent spellings must compare equal: the resolver
            // strips `tokens/`, ignores `.` components and treats `\` as a
            // separator on Windows (then case-insensitively).
            let path = Path::new(trimmed);
            let rel = path.strip_prefix("tokens").unwrap_or(path);
            let joined: PathBuf = rel
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .collect();
            let normalized = joined.to_string_lossy().replace('\\', "/");
            #[cfg(windows)]
            let normalized = normalized.to_lowercase();
            format!("file:{normalized}")
        }
        // Environment variable names are case-insensitive on Windows; folding
        // everywhere is conservative (a false collision only rejects a pair).
        _ => format!("env:{}", trimmed.to_uppercase()),
    }
}

/// The credential reference an entry owns, normalized, or `None` when the
/// entry carries no `token_file`/`token_env`.
fn entry_token_ref(entry: &AgentEntry) -> Option<String> {
    if let Some(file) = entry.token_file.as_deref().filter(|s| !s.trim().is_empty()) {
        return Some(normalize_token_ref("file", file));
    }
    entry
        .token_env
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|var| normalize_token_ref("env", var))
}

/// Shared atomic merge-by-id registry writer with cross-process locking,
/// canonical redacted sha256 `revision`, and optional `expected_revision` CAS.
///
/// Guarantees:
/// - Acquires the cross-process lock (`<path>.lock`) around load + merge + save.
/// - Never replaces the whole registry: entries absent from `incoming` are kept.
/// - On `expected_revision` mismatch, returns [`RegistryMergeError::Conflict`]
///   without writing anything.
/// - When the merge produces no change, returns [`RegistryMergeAction::Unchanged`]
///   and does **not** touch the file (bytes and mtime remain unchanged).
/// - When changes are persisted, writes atomically via [`AgentRegistry::save_atomic`]
///   (`0600` on Unix whenever any entry holds a non-empty token).
pub fn merge_registry_atomic(
    path: &Path,
    incoming: &[AgentEntry],
    options: &RegistryMergeOptions,
) -> std::result::Result<RegistryMergeOutcome, RegistryMergeError> {
    if let Some(allowed) = options.allowed_dir.as_deref() {
        validate_target_within_dir(path, allowed)?;
    }

    let _lock = lock_file(path)?;
    let existed = path.exists();
    let mut registry = if existed {
        AgentRegistry::load(path)?
    } else {
        AgentRegistry {
            schema_version: CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            agents: Vec::new(),
            extra: BTreeMap::new(),
            source_dir: None,
        }
    };

    let previous_revision = registry.revision();
    if let Some(expected) = options.expected_revision.as_deref()
        && expected != previous_revision
    {
        return Err(RegistryMergeError::Conflict {
            expected: expected.to_string(),
            actual: previous_revision,
        });
    }

    let mut added = 0usize;
    let mut updated = 0usize;
    let mut unchanged = 0usize;
    let mut added_ids = Vec::new();
    let mut applied_ids = Vec::new();
    let mut dirty = false;

    for entry in incoming {
        entry.validate_token_fields()?;
        match options.policy {
            RegistryMergePolicy::Upsert | RegistryMergePolicy::RemoteSync => {
                if let Some(existing) = registry.agents.iter_mut().find(|a| a.id == entry.id) {
                    let mut changed = false;
                    if existing.url != entry.url {
                        if options.policy == RegistryMergePolicy::RemoteSync
                            && existing.has_auth_configured()
                        {
                            return Err(RegistryMergeError::PeerUrlConflict {
                                peer_id: entry.id.clone(),
                            });
                        }
                        existing.url = entry.url.clone();
                        changed = true;
                    }
                    if !entry.role.is_empty() && existing.role != entry.role {
                        existing.role = entry.role.clone();
                        changed = true;
                    }
                    if entry.token.is_some()
                        && (existing.token != entry.token
                            || existing.token_file.is_some()
                            || existing.token_env.is_some())
                    {
                        existing.token = entry.token.clone();
                        existing.token_file = None;
                        existing.token_env = None;
                        changed = true;
                    } else if entry.token_file.is_some()
                        && (existing.token_file != entry.token_file
                            || existing.token.is_some()
                            || existing.token_env.is_some())
                    {
                        existing.token = None;
                        existing.token_file = entry.token_file.clone();
                        existing.token_env = None;
                        changed = true;
                    } else if entry.token_env.is_some()
                        && (existing.token_env != entry.token_env
                            || existing.token.is_some()
                            || existing.token_file.is_some())
                    {
                        existing.token = None;
                        existing.token_file = None;
                        existing.token_env = entry.token_env.clone();
                        changed = true;
                    }
                    if changed {
                        applied_ids.push(entry.id.clone());
                        updated += 1;
                        dirty = true;
                    } else {
                        unchanged += 1;
                    }
                } else {
                    registry.agents.push(entry.clone());
                    added_ids.push(entry.id.clone());
                    applied_ids.push(entry.id.clone());
                    added += 1;
                    dirty = true;
                }
            }
            RegistryMergePolicy::RemotePair => {
                // A remote peer must never be able to point its callback
                // credential at a token file/env that belongs to another peer.
                if let Some(requested) = entry_token_ref(entry)
                    && registry.agents.iter().any(|a| {
                        a.id != entry.id
                            && entry_token_ref(a).as_deref() == Some(requested.as_str())
                    })
                {
                    return Err(RegistryMergeError::TokenRefConflict {
                        peer_id: entry.id.clone(),
                    });
                }
                if let Some(existing) = registry.agents.iter_mut().find(|a| a.id == entry.id) {
                    if existing.url != entry.url {
                        return Err(RegistryMergeError::PeerUrlConflict {
                            peer_id: entry.id.clone(),
                        });
                    }
                    unchanged += 1;
                } else {
                    let mut new_entry = entry.clone();
                    // A remote peer adding itself is not trusted for routing yet.
                    new_entry.pending = true;
                    registry.agents.push(new_entry);
                    added_ids.push(entry.id.clone());
                    applied_ids.push(entry.id.clone());
                    added += 1;
                    dirty = true;
                }
            }
            RegistryMergePolicy::DiscoveryPreserveExisting => {
                // Existing routing entries are operator-owned: an unauthenticated UDP
                // announce must never redirect URL/role or attach any credential
                // (plaintext token, `token_file` or `token_env`). It can only confirm
                // that the id was already known.
                if registry.agents.iter().any(|a| a.id == entry.id) {
                    unchanged += 1;
                } else {
                    let mut new_entry = entry.clone();
                    new_entry.token = None;
                    new_entry.token_file = None;
                    new_entry.token_env = None;
                    new_entry.pending = false;
                    registry.agents.push(new_entry);
                    added_ids.push(entry.id.clone());
                    applied_ids.push(entry.id.clone());
                    added += 1;
                    dirty = true;
                }
            }
        }
    }

    let action = if !dirty {
        RegistryMergeAction::Unchanged
    } else if added > 0 && updated == 0 {
        RegistryMergeAction::Added
    } else {
        RegistryMergeAction::Updated
    };

    let written = dirty && !options.dry_run;
    if written {
        registry.save_atomic(path)?;
    }

    let revision = registry.revision();
    Ok(RegistryMergeOutcome {
        action,
        revision,
        previous_revision,
        written,
        added,
        updated,
        unchanged,
        added_ids,
        applied_ids,
        registry,
    })
}

/// Environment snapshot used to resolve the portable per-OS config directory
/// and active registry path. Kept injectable so unit tests never mutate global
/// process environment variables.
#[derive(Debug, Clone, Default)]
pub struct ConfigEnv {
    pub a2a_config_dir: Option<PathBuf>,
    pub a2a_home: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub userprofile: Option<PathBuf>,
    pub a2a_agents_file: Option<PathBuf>,
    pub cwd: PathBuf,
}

impl ConfigEnv {
    pub fn from_process() -> Self {
        Self {
            a2a_config_dir: non_empty_env_path("A2A_CONFIG_DIR"),
            a2a_home: non_empty_env_path("A2A_HOME"),
            xdg_config_home: non_empty_env_path("XDG_CONFIG_HOME"),
            home: non_empty_env_path("HOME"),
            userprofile: non_empty_env_path("USERPROFILE"),
            a2a_agents_file: non_empty_env_path("A2A_AGENTS_FILE"),
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        }
    }
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).and_then(|val| {
        if val.to_string_lossy().trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }
    })
}

/// Standard portable layout under `<config_dir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLayout {
    pub config_dir: PathBuf,
    pub agents: PathBuf,
    pub local: PathBuf,
    pub tokens: PathBuf,
    pub tasks: PathBuf,
}

impl ConfigLayout {
    pub fn from_dir(config_dir: PathBuf) -> Self {
        let agents = config_dir.join("agents.json");
        let local = config_dir.join("agents.local.json");
        let tokens = config_dir.join("tokens");
        let tasks = config_dir.join("tasks");
        Self {
            config_dir,
            agents,
            local,
            tokens,
            tasks,
        }
    }
}

/// Which tier supplied the resolved agents registry path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSource {
    Flag,
    Env,
    Cwd,
    OsDefault,
}

/// Outcome of resolving the active agents registry path plus the portable layout.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub path: PathBuf,
    pub source: ConfigSource,
    pub layout: ConfigLayout,
}

impl ResolvedConfig {
    /// JSON representation emitted by `a2a config path --json`.
    pub fn to_path_json(&self) -> serde_json::Value {
        let agents = match self.source {
            ConfigSource::Flag | ConfigSource::Env => self.path.clone(),
            ConfigSource::Cwd => {
                if self
                    .path
                    .file_name()
                    .is_some_and(|name| name == "agents.json")
                {
                    self.path.clone()
                } else {
                    self.layout.agents.clone()
                }
            }
            ConfigSource::OsDefault => self.layout.agents.clone(),
        };
        let local = match self.source {
            ConfigSource::Cwd
                if self
                    .path
                    .file_name()
                    .is_some_and(|name| name == "agents.local.json") =>
            {
                self.path.clone()
            }
            _ => self.layout.local.clone(),
        };
        serde_json::json!({
            "config_dir": self.layout.config_dir.display().to_string(),
            "agents": agents.display().to_string(),
            "local": local.display().to_string(),
            "tokens": self.layout.tokens.display().to_string(),
            "tasks": self.layout.tasks.display().to_string(),
            "active": self.path.display().to_string(),
            "source": self.source,
        })
    }
}

/// Portable per-OS config directory:
/// `A2A_CONFIG_DIR` > `A2A_HOME` > `XDG_CONFIG_HOME/a2a` >
/// `HOME/.config/a2a` (Unix) / `%USERPROFILE%\.config\a2a` (Windows).
pub fn config_dir_with_env(env: &ConfigEnv) -> PathBuf {
    if let Some(dir) = env.a2a_config_dir.as_ref() {
        return dir.clone();
    }
    if let Some(dir) = env.a2a_home.as_ref() {
        return dir.clone();
    }
    if let Some(xdg) = env.xdg_config_home.as_ref() {
        return xdg.join("a2a");
    }
    let home = if cfg!(windows) {
        env.userprofile.as_ref().or(env.home.as_ref())
    } else {
        env.home.as_ref().or(env.userprofile.as_ref())
    };
    match home {
        Some(base) => base.join(".config").join("a2a"),
        None => env.cwd.join(".config").join("a2a"),
    }
}

/// Resolve the active registry path following the v0.3.0-compatible precedence:
/// `--config` > `A2A_AGENTS_FILE` > `./agents.local.json` > `./agents.json` >
/// `<config_dir>/agents.local.json` > `<config_dir>/agents.json`.
pub fn resolve_config_with_env(flag: Option<&Path>, env: &ConfigEnv) -> ResolvedConfig {
    let layout = ConfigLayout::from_dir(config_dir_with_env(env));
    if let Some(explicit) = flag {
        return ResolvedConfig {
            path: explicit.to_path_buf(),
            source: ConfigSource::Flag,
            layout,
        };
    }
    if let Some(from_env) = env.a2a_agents_file.as_ref() {
        return ResolvedConfig {
            path: from_env.clone(),
            source: ConfigSource::Env,
            layout,
        };
    }
    let cwd_local = env.cwd.join("agents.local.json");
    if cwd_local.is_file() {
        return ResolvedConfig {
            path: cwd_local,
            source: ConfigSource::Cwd,
            layout,
        };
    }
    let cwd_agents = env.cwd.join("agents.json");
    if cwd_agents.is_file() {
        return ResolvedConfig {
            path: cwd_agents,
            source: ConfigSource::Cwd,
            layout,
        };
    }
    if layout.local.is_file() {
        return ResolvedConfig {
            path: layout.local.clone(),
            source: ConfigSource::OsDefault,
            layout,
        };
    }
    ResolvedConfig {
        path: layout.agents.clone(),
        source: ConfigSource::OsDefault,
        layout,
    }
}

pub fn resolve_config(flag: Option<&Path>) -> ResolvedConfig {
    resolve_config_with_env(flag, &ConfigEnv::from_process())
}

/// Resolve the local (token-capable) registry path for commands that write
/// local peer entries (`join`, `serve --peers-config`):
/// `--config` > `A2A_AGENTS_FILE` > `./agents.local.json` (if present) >
/// `<config_dir>/agents.local.json`.
pub fn resolve_local_config_with_env(flag: Option<&Path>, env: &ConfigEnv) -> ResolvedConfig {
    let layout = ConfigLayout::from_dir(config_dir_with_env(env));
    if let Some(explicit) = flag {
        return ResolvedConfig {
            path: explicit.to_path_buf(),
            source: ConfigSource::Flag,
            layout,
        };
    }
    if let Some(from_env) = env.a2a_agents_file.as_ref() {
        return ResolvedConfig {
            path: from_env.clone(),
            source: ConfigSource::Env,
            layout,
        };
    }
    let cwd_local = env.cwd.join("agents.local.json");
    if cwd_local.is_file() {
        return ResolvedConfig {
            path: cwd_local,
            source: ConfigSource::Cwd,
            layout,
        };
    }
    ResolvedConfig {
        path: layout.local.clone(),
        source: ConfigSource::OsDefault,
        layout,
    }
}

pub fn resolve_local_config(flag: Option<&Path>) -> ResolvedConfig {
    resolve_local_config_with_env(flag, &ConfigEnv::from_process())
}

/// Resolve the config path for `init` / `setup-mcp` — defaults directly to
/// `<config_dir>/agents.local.json` (never CWD) unless `--config` or
/// `A2A_AGENTS_FILE` is explicitly set.
pub fn resolve_init_config_with_env(flag: Option<&Path>, env: &ConfigEnv) -> ResolvedConfig {
    let layout = ConfigLayout::from_dir(config_dir_with_env(env));
    if let Some(explicit) = flag {
        return ResolvedConfig {
            path: explicit.to_path_buf(),
            source: ConfigSource::Flag,
            layout,
        };
    }
    if let Some(from_env) = env.a2a_agents_file.as_ref() {
        return ResolvedConfig {
            path: from_env.clone(),
            source: ConfigSource::Env,
            layout,
        };
    }
    ResolvedConfig {
        path: layout.local.clone(),
        source: ConfigSource::OsDefault,
        layout,
    }
}

#[derive(Debug, Clone)]
pub struct MigrateOptions {
    pub from: Option<PathBuf>,
    pub dry_run: bool,
    pub force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrateAction {
    Copied,
    Overwritten,
    Unchanged,
    SkippedExists,
    WouldCopy,
    WouldOverwrite,
}

#[derive(Debug, Clone, Serialize)]
pub struct MigrateEntry {
    pub kind: String,
    pub source: String,
    pub destination: String,
    pub action: MigrateAction,
    pub private: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MigrateReport {
    pub status: String,
    pub dry_run: bool,
    pub force: bool,
    pub from: String,
    pub config_dir: String,
    pub entries: Vec<MigrateEntry>,
}

struct PlannedWrite {
    kind: &'static str,
    source: PathBuf,
    destination: PathBuf,
    bytes: Vec<u8>,
    private: bool,
}

/// Validate `--from` so it cannot escape via parent directory traversal (`..`).
fn validate_migrate_from(raw: &Path, resolved: &Path) -> Result<()> {
    if raw
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        bail!(
            "refusing --from `{}`: parent directory traversal (`..`) is not allowed",
            raw.display()
        );
    }
    if !resolved.is_dir() {
        bail!(
            "migration source `{}` does not exist or is not a directory",
            resolved.display()
        );
    }
    Ok(())
}

/// Copy `agents.json`, `agents.local.json`, and `*.token` files from `from`
/// (defaulting to CWD) into `<config_dir>`.
///
/// Guarantees:
/// - Originals in `from` are never modified or deleted.
/// - Migrated `agents.json` never carries plaintext `token` values (if the
///   source `agents.json` had tokens and `agents.local.json` is absent, the
///   full registry is preserved in `<config_dir>/agents.local.json` at `0600`).
/// - `agents.local.json` and every migrated token file are written with
///   [`write_atomic_private`] (`0600` on Unix before the first byte).
/// - Existing targets are never overwritten without `--force`; identical
///   targets report `unchanged` (idempotent).
/// - `--dry-run` performs zero filesystem writes (including directory creation).
pub fn migrate_config_with_env(options: &MigrateOptions, env: &ConfigEnv) -> Result<MigrateReport> {
    let from = match options.from.as_ref() {
        Some(path) => {
            let resolved = if path.is_absolute() {
                path.clone()
            } else {
                env.cwd.join(path)
            };
            validate_migrate_from(path, &resolved)?;
            resolved
        }
        None => env.cwd.clone(),
    };
    let layout = ConfigLayout::from_dir(config_dir_with_env(env));

    let mut plan: Vec<PlannedWrite> = Vec::new();
    let src_agents = from.join("agents.json");
    let src_local = from.join("agents.local.json");
    let mut synthesized_local: Option<(PathBuf, Vec<u8>)> = None;

    if src_agents.is_file() {
        let registry = AgentRegistry::load(&src_agents)?;
        if registry.carries_secret() && !src_local.is_file() {
            synthesized_local = Some((src_agents.clone(), registry.to_payload()?.into_bytes()));
        }
        let sanitized = registry.without_tokens();
        plan.push(PlannedWrite {
            kind: "agents",
            source: src_agents,
            destination: layout.agents.clone(),
            bytes: sanitized.to_payload()?.into_bytes(),
            private: false,
        });
    }

    if src_local.is_file() {
        let bytes = std::fs::read(&src_local)
            .with_context(|| format!("Failed to read {}", src_local.display()))?;
        plan.push(PlannedWrite {
            kind: "local",
            source: src_local,
            destination: layout.local.clone(),
            bytes,
            private: true,
        });
    } else if let Some((origin, bytes)) = synthesized_local {
        plan.push(PlannedWrite {
            kind: "local",
            source: origin,
            destination: layout.local.clone(),
            bytes,
            private: true,
        });
    }

    // Collect `*.token` files directly inside `from` in deterministic order.
    let mut token_files: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(&from)
        .with_context(|| format!("Failed to read directory {}", from.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".token") {
            continue;
        }
        let target_name = name.strip_prefix(".a2a-").unwrap_or(name).to_string();
        if target_name.is_empty() || target_name == ".token" {
            continue;
        }
        token_files.push((target_name, path));
    }
    token_files.sort_by(|a, b| a.0.cmp(&b.0));

    for (target_name, src_token) in token_files {
        let bytes = std::fs::read(&src_token)
            .with_context(|| format!("Failed to read {}", src_token.display()))?;
        plan.push(PlannedWrite {
            kind: "token",
            source: src_token,
            destination: layout.tokens.join(target_name),
            bytes,
            private: true,
        });
    }

    let mut entries = Vec::with_capacity(plan.len());
    let mut any_written = false;
    let mut any_skipped = false;

    for item in plan {
        let action = if item.destination.exists() {
            let existing = std::fs::read(&item.destination)
                .with_context(|| format!("Failed to read {}", item.destination.display()))?;
            if existing == item.bytes {
                MigrateAction::Unchanged
            } else if options.force {
                if options.dry_run {
                    MigrateAction::WouldOverwrite
                } else {
                    if item.private {
                        write_atomic_private(&item.destination, &item.bytes)?;
                    } else {
                        write_atomic(&item.destination, &item.bytes)?;
                    }
                    any_written = true;
                    MigrateAction::Overwritten
                }
            } else {
                any_skipped = true;
                MigrateAction::SkippedExists
            }
        } else if options.dry_run {
            MigrateAction::WouldCopy
        } else {
            if item.private {
                write_atomic_private(&item.destination, &item.bytes)?;
            } else {
                write_atomic(&item.destination, &item.bytes)?;
            }
            any_written = true;
            MigrateAction::Copied
        };

        entries.push(MigrateEntry {
            kind: item.kind.to_string(),
            source: item.source.display().to_string(),
            destination: item.destination.display().to_string(),
            action,
            private: item.private,
        });
    }

    let status = if options.dry_run {
        "dry_run"
    } else if any_written {
        "migrated"
    } else if any_skipped {
        "skipped"
    } else {
        "unchanged"
    };

    Ok(MigrateReport {
        status: status.to_string(),
        dry_run: options.dry_run,
        force: options.force,
        from: from.display().to_string(),
        config_dir: layout.config_dir.display().to_string(),
        entries,
    })
}

pub fn migrate_config(options: &MigrateOptions) -> Result<MigrateReport> {
    migrate_config_with_env(options, &ConfigEnv::from_process())
}

#[derive(Debug, Clone)]
pub struct TokenRotateOptions {
    pub config: PathBuf,
    pub id: String,
    pub token_file: Option<String>,
}

/// Summary returned by `a2a token rotate`. Never includes the token value.
#[derive(Debug, Clone, Serialize)]
pub struct TokenRotateOutcome {
    pub status: String,
    pub id: String,
    pub token_file: String,
    pub revision: String,
}

fn sanitize_token_stem(id: &str) -> String {
    let stem: String = id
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
        "agent".to_string()
    } else {
        stem.to_string()
    }
}

/// Rotate an agent's Bearer token: generate a fresh 256-bit random token,
/// persist it with mode `0600` on Unix via [`write_atomic_private`], and
/// atomically update the registry entry to reference it via `token_file`
/// (clearing any inline `token` or `token_env`).
///
/// Not idempotent: every call generates a new 256-bit token. Never prints or
/// returns the secret value.
pub fn rotate_agent_token_with_env(
    options: &TokenRotateOptions,
    env: &ConfigEnv,
) -> Result<TokenRotateOutcome> {
    let registry = AgentRegistry::load(&options.config)?;
    let Some(existing) = registry.find(&options.id).cloned() else {
        bail!(
            "agent `{}` not found in {}",
            options.id,
            options.config.display()
        );
    };

    let rel_str = match options.token_file.as_deref() {
        Some(raw) => raw.trim().to_string(),
        None => match existing.token_file.as_deref() {
            Some(current) if !current.trim().is_empty() => current.trim().to_string(),
            _ => format!("{}.token", sanitize_token_stem(&options.id)),
        },
    };
    let rel = validate_relative_token_file(&rel_str, &options.id)?;

    let layout = ConfigLayout::from_dir(config_dir_with_env(env));
    let inner_rel = rel.strip_prefix("tokens").unwrap_or(&rel);
    std::fs::create_dir_all(&layout.tokens)
        .with_context(|| format!("Failed to create {}", layout.tokens.display()))?;
    let target_path = layout.tokens.join(inner_rel);
    validate_target_within_dir(&target_path, &layout.tokens)
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    // Fresh random token (64 lowercase hex chars).
    let fresh_token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    write_atomic_private(&target_path, format!("{fresh_token}\n").as_bytes())?;

    let updated_entry = AgentEntry {
        id: existing.id,
        role: existing.role,
        url: existing.url,
        token: None,
        token_file: Some(rel_str.clone()),
        token_env: None,
        pending: existing.pending,
        extra: existing.extra,
        source_dir: existing.source_dir,
    };

    let merged = merge_registry_atomic(
        &options.config,
        &[updated_entry],
        &RegistryMergeOptions {
            expected_revision: None,
            allowed_dir: None,
            policy: RegistryMergePolicy::Upsert,
            dry_run: false,
        },
    )
    .map_err(|err| anyhow::anyhow!("{err}"))?;

    Ok(TokenRotateOutcome {
        status: "rotated".to_string(),
        id: options.id.clone(),
        token_file: rel_str,
        revision: merged.revision,
    })
}

pub fn rotate_agent_token(options: &TokenRotateOptions) -> Result<TokenRotateOutcome> {
    rotate_agent_token_with_env(options, &ConfigEnv::from_process())
}

/// True when `path` refers to a local override file (`agents.local.json`).
/// Sync operations refuse to write to `agents.local.json` unless `--force` is set.
pub fn is_local_override_config(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("agents.local.json"))
}

/// Non-secret summary of an agent entry emitted by `a2a config diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffAgentSummary {
    pub id: String,
    pub role: String,
    pub url: String,
    #[serde(skip_serializing_if = "is_false")]
    pub pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldChange {
    pub from: serde_json::Value,
    pub to: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffAgentChange {
    pub id: String,
    pub changes: BTreeMap<String, FieldChange>,
}

/// Structured diff between a local registry and a comparison target (`--against`).
/// Never includes secret fields (`token`, `token_file`, `token_env`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigDiff {
    pub has_diff: bool,
    pub local_revision: String,
    pub against_revision: String,
    pub added: Vec<DiffAgentSummary>,
    pub removed: Vec<DiffAgentSummary>,
    pub changed: Vec<DiffAgentChange>,
}

/// Compute a deterministic, secret-free diff comparing `local` against `against`:
/// - `added`: agents present in `against` that are absent from `local`
/// - `removed`: agents present in `local` that are absent from `against`
/// - `changed`: agents present in both whose `role`, `url`, or `pending` differs
pub fn diff_registries(local: &AgentRegistry, against: &AgentRegistry) -> ConfigDiff {
    let mut local_map: BTreeMap<&str, &AgentEntry> = BTreeMap::new();
    for entry in &local.agents {
        local_map.entry(entry.id.as_str()).or_insert(entry);
    }
    let mut against_map: BTreeMap<&str, &AgentEntry> = BTreeMap::new();
    for entry in &against.agents {
        against_map.entry(entry.id.as_str()).or_insert(entry);
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for (id, right) in &against_map {
        if !local_map.contains_key(id) {
            added.push(DiffAgentSummary {
                id: right.id.clone(),
                role: right.role.clone(),
                url: right.url.clone(),
                pending: right.pending,
            });
        }
    }

    for (id, left) in &local_map {
        match against_map.get(id) {
            None => {
                removed.push(DiffAgentSummary {
                    id: left.id.clone(),
                    role: left.role.clone(),
                    url: left.url.clone(),
                    pending: left.pending,
                });
            }
            Some(right) => {
                let mut field_changes = BTreeMap::new();
                if left.url != right.url {
                    field_changes.insert(
                        "url".to_string(),
                        FieldChange {
                            from: serde_json::json!(left.url),
                            to: serde_json::json!(right.url),
                        },
                    );
                }
                if left.role != right.role {
                    field_changes.insert(
                        "role".to_string(),
                        FieldChange {
                            from: serde_json::json!(left.role),
                            to: serde_json::json!(right.role),
                        },
                    );
                }
                if left.pending != right.pending {
                    field_changes.insert(
                        "pending".to_string(),
                        FieldChange {
                            from: serde_json::json!(left.pending),
                            to: serde_json::json!(right.pending),
                        },
                    );
                }
                if !field_changes.is_empty() {
                    changed.push(DiffAgentChange {
                        id: (*id).to_string(),
                        changes: field_changes,
                    });
                }
            }
        }
    }

    let has_diff = !added.is_empty() || !removed.is_empty() || !changed.is_empty();
    ConfigDiff {
        has_diff,
        local_revision: local.revision(),
        against_revision: against.revision(),
        added,
        removed,
        changed,
    }
}

/// One non-fatal warning reported by `a2a config check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigCheckWarning {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
}

/// Read-only validation report returned by `a2a config check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigCheckReport {
    pub status: String,
    pub path: String,
    pub schema_version: u32,
    pub warning_count: usize,
    pub warnings: Vec<ConfigCheckWarning>,
}

/// True when a POSIX file mode grants any group or other permission bits (`0o077`).
pub fn is_permissive_secret_mode(mode: u32) -> bool {
    (mode & 0o077) != 0
}

pub(crate) fn probe_posix_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .ok()
            .map(|meta| meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn is_valid_agent_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if crate::iroh_transport::is_iroh_url(trimmed) {
        return crate::iroh_transport::parse_target(trimmed).is_ok();
    }
    match reqwest::Url::parse(trimmed) {
        Ok(url) => {
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some_and(|host| !host.is_empty())
        }
        Err(_) => false,
    }
}

fn resolve_existing_token_file_path(
    entry: &AgentEntry,
    source_dir: Option<&Path>,
    env: &ConfigEnv,
) -> Option<PathBuf> {
    let raw = entry.token_file.as_deref()?.trim();
    let rel = validate_relative_token_file(raw, &entry.id).ok()?;
    let layout = ConfigLayout::from_dir(config_dir_with_env(env));
    let inner_rel = rel.strip_prefix("tokens").unwrap_or(&rel);
    let primary = layout.tokens.join(inner_rel);
    if primary.exists() {
        return Some(primary);
    }
    if let Some(dir) = source_dir {
        let sibling = dir.join(&rel);
        if sibling.exists() {
            return Some(sibling);
        }
    }
    None
}

/// Validate a loaded registry without modifying any files on disk.
/// `mode_probe` returns the POSIX mode bits (e.g. `0o644` / `0o600`) for a path
/// when available, keeping permission checks testable on all platforms.
pub fn check_registry_with_mode_probe<F>(
    path: &Path,
    registry: &AgentRegistry,
    env: &ConfigEnv,
    mut mode_probe: F,
) -> ConfigCheckReport
where
    F: FnMut(&Path) -> Option<u32>,
{
    let mut warnings = Vec::new();

    if registry.schema_version == 0 || registry.schema_version > CURRENT_SCHEMA_VERSION {
        warnings.push(ConfigCheckWarning {
            code: "unsupported_schema_version".to_string(),
            agent_id: None,
            path: Some(path.display().to_string()),
            message: format!(
                "schema_version `{}` is outside supported version `{CURRENT_SCHEMA_VERSION}`; unknown fields will be preserved",
                registry.schema_version
            ),
        });
    }

    let mut id_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in &registry.agents {
        let trimmed_id = entry.id.trim();
        if trimmed_id.is_empty() {
            warnings.push(ConfigCheckWarning {
                code: "empty_id".to_string(),
                agent_id: None,
                path: None,
                message: "agent entry has an empty `id`".to_string(),
            });
        } else {
            *id_counts.entry(trimmed_id).or_insert(0) += 1;
        }
    }
    for (id, count) in id_counts {
        if count > 1 {
            warnings.push(ConfigCheckWarning {
                code: "duplicate_id".to_string(),
                agent_id: Some(id.to_string()),
                path: None,
                message: format!("duplicate agent id `{id}` appears {count} times"),
            });
        }
    }

    // Group agent IDs by SHA-256 of their effective token so duplicate tokens
    // are flagged without ever retaining or printing raw secret values.
    let mut token_hashes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in &registry.agents {
        if !is_valid_agent_url(&entry.url) {
            warnings.push(ConfigCheckWarning {
                code: "invalid_url".to_string(),
                agent_id: Some(entry.id.clone()),
                path: None,
                message: format!(
                    "agent `{}` has invalid URL `{}` (expected http://, https://, or iroh://)",
                    entry.id, entry.url
                ),
            });
        }

        if let Some(inline) = entry
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            token_hashes
                .entry(sha256_hex(inline.as_bytes()))
                .or_default()
                .push(entry.id.clone());
        } else if entry.token_file.is_some() || entry.token_env.is_some() {
            match entry.resolve_token_with_env(registry.source_dir.as_deref(), env, |k| {
                std::env::var(k).ok()
            }) {
                Ok(Some(resolved)) if !resolved.trim().is_empty() => {
                    token_hashes
                        .entry(sha256_hex(resolved.trim().as_bytes()))
                        .or_default()
                        .push(entry.id.clone());
                }
                Ok(_) => {}
                Err(err) => {
                    warnings.push(ConfigCheckWarning {
                        code: "unreadable_token_ref".to_string(),
                        agent_id: Some(entry.id.clone()),
                        path: None,
                        message: format!(
                            "agent `{}` token reference could not be resolved: {err}",
                            entry.id
                        ),
                    });
                }
            }
        }

        if entry.token_file.is_some()
            && let Some(token_path) =
                resolve_existing_token_file_path(entry, registry.source_dir.as_deref(), env)
            && let Some(mode) = mode_probe(&token_path)
            && is_permissive_secret_mode(mode)
        {
            warnings.push(ConfigCheckWarning {
                code: "permissive_file_mode".to_string(),
                agent_id: Some(entry.id.clone()),
                path: Some(token_path.display().to_string()),
                message: format!(
                    "token file `{}` for agent `{}` has permissive mode {:04o} (expected 0600)",
                    token_path.display(),
                    entry.id,
                    mode
                ),
            });
        }
    }

    for ids in token_hashes.values() {
        if ids.len() > 1 {
            warnings.push(ConfigCheckWarning {
                code: "duplicate_token".to_string(),
                agent_id: None,
                path: None,
                message: format!(
                    "agents [{}] share the same bearer token; use unique per-peer tokens",
                    ids.join(", ")
                ),
            });
        }
    }

    if registry.carries_secret()
        && let Some(mode) = mode_probe(path)
        && is_permissive_secret_mode(mode)
    {
        warnings.push(ConfigCheckWarning {
            code: "permissive_file_mode".to_string(),
            agent_id: None,
            path: Some(path.display().to_string()),
            message: format!(
                "secret-bearing config file `{}` has permissive mode {:04o} (expected 0600)",
                path.display(),
                mode
            ),
        });
    }

    let warning_count = warnings.len();
    ConfigCheckReport {
        status: if warning_count == 0 {
            "ok".to_string()
        } else {
            "warn".to_string()
        },
        path: path.display().to_string(),
        schema_version: registry.schema_version,
        warning_count,
        warnings,
    }
}

/// Read-only `a2a config check` entry point using process environment and
/// native POSIX file mode inspection (warnings only, never auto-fixes).
pub fn check_config_file(path: &Path) -> Result<ConfigCheckReport> {
    let registry = AgentRegistry::load(path)?;
    let env = ConfigEnv::from_process();
    Ok(check_registry_with_mode_probe(
        path,
        &registry,
        &env,
        probe_posix_mode,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_with(id: &str, pending: bool) -> AgentRegistry {
        AgentRegistry {
            schema_version: CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![AgentEntry {
                id: id.to_string(),
                role: "mock".to_string(),
                url: "http://127.0.0.1:1".to_string(),
                token: None,
                token_file: None,
                token_env: None,
                pending,
                extra: Default::default(),
                source_dir: None,
            }],
        }
    }

    fn tmp_leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn save_atomic_roundtrips_and_leaves_no_tmp_file() {
        let dir = std::env::temp_dir().join(format!("a2a-atomic-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");

        registry_with("peer-a", true).save_atomic(&path).unwrap();
        let loaded = AgentRegistry::load(&path).unwrap();
        assert!(loaded.find("peer-a").unwrap().pending);

        registry_with("peer-b", false).save_atomic(&path).unwrap();
        let loaded = AgentRegistry::load(&path).unwrap();
        assert!(loaded.find("peer-a").is_none());
        assert!(!loaded.find("peer-b").unwrap().pending);
        assert!(
            tmp_leftovers(&dir).is_empty(),
            "leftover temp files: {:?}",
            tmp_leftovers(&dir)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // The `set_readonly(false)` call lives in a `#[cfg(windows)]` block: the
    // lint (world-writable on Unix) cannot apply, but clippy still flags it.
    #[allow(clippy::permissions_set_readonly_false)]
    fn save_atomic_keeps_the_old_file_when_the_swap_fails() {
        let dir = std::env::temp_dir().join(format!("a2a-atomic-fail-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");
        let original = "{\n  \"agents\": [\n    {\n      \"id\": \"keep-me\",\n      \"url\": \"http://127.0.0.1:1\"\n    }\n  ]\n}\n";
        std::fs::write(&path, original).unwrap();

        // Make the final rename fail while an old file exists:
        // - Windows: MoveFileEx cannot replace a read-only destination.
        // - Unix: a read-only parent directory blocks the rename.
        #[cfg(windows)]
        {
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_readonly(true);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        }

        let err = registry_with("new-peer", true).save_atomic(&path);

        #[cfg(windows)]
        {
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_readonly(false);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // root ignores the read-only parent directory on Unix, so the swap
        // cannot be made to fail there: skip instead of asserting on a
        // correct implementation.
        #[cfg(unix)]
        if err.is_ok() {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }

        assert!(err.is_err(), "swap must fail, got {err:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert!(
            AgentRegistry::load(&path)
                .unwrap()
                .find("keep-me")
                .is_some()
        );
        assert!(
            tmp_leftovers(&dir).is_empty(),
            "a failed swap must not leak a temp file: {:?}",
            tmp_leftovers(&dir)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_locked_updates_do_not_lose_entries() {
        let dir = std::env::temp_dir().join(format!("a2a-concurrent-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");

        let mut handles = Vec::new();
        for index in 0..8 {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                with_file_lock(&path, || {
                    let mut registry = if path.exists() {
                        AgentRegistry::load(&path)?
                    } else {
                        AgentRegistry {
                            schema_version: CURRENT_SCHEMA_VERSION,
                            ca_cert: None,
                            extra: Default::default(),
                            source_dir: None,
                            agents: Vec::new(),
                        }
                    };
                    let id = format!("peer-{index}");
                    if registry.find(&id).is_none() {
                        registry.agents.push(AgentEntry {
                            id,
                            role: "mock".to_string(),
                            url: "http://127.0.0.1:1".to_string(),
                            token: None,
                            token_file: None,
                            token_env: None,
                            pending: false,
                            extra: Default::default(),
                            source_dir: None,
                        });
                    }
                    registry.save_atomic(&path)
                })
            }));
        }
        for handle in handles {
            handle.join().unwrap().unwrap();
        }

        let loaded = AgentRegistry::load(&path).unwrap();
        for index in 0..8 {
            assert!(
                loaded.find(&format!("peer-{index}")).is_some(),
                "entry peer-{index} lost"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_removes_the_temp_file_when_the_rename_fails() {
        let dir = std::env::temp_dir().join(format!("a2a-rename-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");
        // A directory at the destination makes the file->dir rename fail.
        std::fs::create_dir_all(&path).unwrap();

        assert!(write_atomic(&path, b"{}\n").is_err());
        assert!(
            tmp_leftovers(&dir).is_empty(),
            "failed rename must not leak a temp file: {:?}",
            tmp_leftovers(&dir)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The writer must never reuse a predictable `<path>.tmp`: a link planted
    /// there by another process would be followed and its target overwritten.
    /// `create_new` + a random name makes the planted link irrelevant.
    #[test]
    fn write_atomic_never_follows_a_preplanted_temp_link() {
        let dir = std::env::temp_dir().join(format!("a2a-preplant-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.local.json");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"victim-data").unwrap();
        let planted = dir.join("agents.local.json.tmp");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        #[cfg(windows)]
        std::fs::hard_link(&victim, &planted).unwrap();

        write_atomic_private(&path, b"{\"agents\":[]}\n").unwrap();

        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"victim-data",
            "a pre-planted temp link must never be written through"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"agents\":[]}\n");
        // Drop the planted link itself before checking for writer leftovers.
        std::fs::remove_file(&planted).unwrap();
        assert!(
            tmp_leftovers(&dir).is_empty(),
            "leftover temp files: {:?}",
            tmp_leftovers(&dir)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two writers used to share one `<path>.tmp` inode (truncate/write races),
    /// so the final file could be a mix of both payloads. With a unique
    /// `create_new` temp per writer the destination is always one complete
    /// payload.
    #[test]
    fn concurrent_write_atomic_calls_never_tear_the_destination() {
        let dir = std::env::temp_dir().join(format!("a2a-tear-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("shared.json");
        let payloads: Vec<String> = (0..8u8)
            .map(|i| ((b'a' + i) as char).to_string().repeat(1 << 20))
            .collect();

        let mut handles = Vec::new();
        for payload in payloads.clone() {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                write_atomic(&path, payload.as_bytes()).unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        let final_bytes = std::fs::read_to_string(&path).unwrap();
        assert!(
            payloads.contains(&final_bytes),
            "torn write: len={} first={:?}",
            final_bytes.len(),
            final_bytes.chars().next()
        );
        assert!(
            tmp_leftovers(&dir).is_empty(),
            "leftover temp files: {:?}",
            tmp_leftovers(&dir)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_acquisition_times_out_instead_of_blocking_forever() {
        let dir = std::env::temp_dir().join(format!("a2a-lock-timeout-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");
        let _held = lock_file(&path).unwrap();

        let start = std::time::Instant::now();
        let err = lock_file_timeout(&path, std::time::Duration::from_millis(80)).unwrap_err();
        assert!(start.elapsed() >= std::time::Duration::from_millis(80));
        assert!(format!("{err:#}").contains("Timed out"), "{err:#}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_file_is_reusable_after_the_previous_holder_drops() {
        let dir = std::env::temp_dir().join(format!("a2a-lock-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");
        {
            let _first = lock_file(&path).unwrap();
        }
        // A crashed writer leaves the lock file behind; the OS lock is gone, so
        // the next writer must acquire it immediately.
        assert!(path.with_extension("json.lock").exists());
        let _second = lock_file(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn registry_with_token(id: &str, token: &str) -> AgentRegistry {
        AgentRegistry {
            schema_version: CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![AgentEntry {
                id: id.to_string(),
                role: "mock".to_string(),
                url: "http://127.0.0.1:1".to_string(),
                token: Some(token.to_string()),
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            }],
        }
    }

    /// A registry file carrying a token is only readable by its owner: the temp
    /// file is created `0600` and `rename` keeps that mode on the target.
    #[cfg(unix)]
    #[test]
    fn save_atomic_writes_secret_registry_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("a2a-mode-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.local.json");

        registry_with_token("peer-a", "tok-123")
            .save_atomic(&path)
            .unwrap();

        // The security property, umask-independent: no group/other access at all.
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o077,
            0,
            "secret registry leaks group/other bits: {mode:o}"
        );
        assert_ne!(mode & 0o400, 0, "owner must be able to read the registry");
        assert!(std::fs::read_to_string(&path).unwrap().contains("tok-123"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Negative: a registry with no token is not forced private. Forcing `0600`
    /// unconditionally would fail this test. Compared against a plain
    /// `write_atomic` control so the umask cancels out.
    #[cfg(unix)]
    #[test]
    fn save_atomic_keeps_a_token_free_registry_readable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("a2a-mode-plain-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");
        let control = dir.join("control.json");

        let registry = registry_with("peer-a", false);
        assert!(!registry.carries_secret());
        registry.save_atomic(&path).unwrap();
        write_atomic(&control, b"{}\n").unwrap();

        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode(&path),
            mode(&control),
            "token-free registry must be written with the default mode, not 0600"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn carries_secret_ignores_an_empty_token() {
        let mut registry = registry_with_token("peer-a", "tok");
        assert!(registry.carries_secret());
        registry.agents[0].token = Some(String::new());
        assert!(!registry.carries_secret(), "empty token is not a secret");
        registry.agents[0].token = None;
        assert!(!registry.carries_secret());
    }

    #[test]
    fn config_dir_precedence_respects_env_overrides_and_os_home() {
        let cwd = PathBuf::from("/tmp/cwd");
        let base = ConfigEnv {
            cwd: cwd.clone(),
            ..Default::default()
        };

        let mut env = base.clone();
        env.home = Some(PathBuf::from("/home/alice"));
        env.userprofile = Some(PathBuf::from("/users/alice"));
        let expected_home = if cfg!(windows) {
            PathBuf::from("/users/alice/.config/a2a")
        } else {
            PathBuf::from("/home/alice/.config/a2a")
        };
        assert_eq!(config_dir_with_env(&env), expected_home);

        // Single-home injection works on every OS.
        let mut only_home = base.clone();
        only_home.home = Some(PathBuf::from("/home/bob"));
        assert_eq!(
            config_dir_with_env(&only_home),
            PathBuf::from("/home/bob/.config/a2a")
        );

        let mut only_userprofile = base.clone();
        only_userprofile.userprofile = Some(PathBuf::from("/users/carol"));
        assert_eq!(
            config_dir_with_env(&only_userprofile),
            PathBuf::from("/users/carol/.config/a2a")
        );

        // XDG_CONFIG_HOME overrides HOME/USERPROFILE.
        env.xdg_config_home = Some(PathBuf::from("/xdg/cfg"));
        assert_eq!(
            config_dir_with_env(&env),
            PathBuf::from("/xdg/cfg/a2a")
        );

        // A2A_HOME overrides XDG_CONFIG_HOME.
        env.a2a_home = Some(PathBuf::from("/opt/a2a-home"));
        assert_eq!(config_dir_with_env(&env), PathBuf::from("/opt/a2a-home"));

        // A2A_CONFIG_DIR has highest precedence.
        env.a2a_config_dir = Some(PathBuf::from("/etc/a2a-custom"));
        assert_eq!(config_dir_with_env(&env), PathBuf::from("/etc/a2a-custom"));
    }

    #[test]
    fn resolve_config_follows_flag_env_cwd_os_default_precedence() {
        let root = std::env::temp_dir().join(format!("a2a-cfg-res-{}", uuid::Uuid::new_v4()));
        let cwd = root.join("cwd");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        let mut env = ConfigEnv {
            xdg_config_home: Some(xdg.clone()),
            cwd: cwd.clone(),
            ..Default::default()
        };

        // Empty CWD and empty config dir -> os_default -> <config_dir>/agents.json
        let r = resolve_config_with_env(None, &env);
        assert_eq!(r.source, ConfigSource::OsDefault);
        assert_eq!(r.path, xdg.join("a2a").join("agents.json"));
        let json = r.to_path_json();
        assert_eq!(json["source"], "os_default");
        assert_eq!(
            json["config_dir"],
            xdg.join("a2a").display().to_string()
        );
        assert_eq!(
            json["tokens"],
            xdg.join("a2a").join("tokens").display().to_string()
        );

        // <config_dir>/agents.local.json wins over <config_dir>/agents.json
        let os_local = xdg.join("a2a").join("agents.local.json");
        std::fs::create_dir_all(os_local.parent().unwrap()).unwrap();
        std::fs::write(&os_local, "{\"agents\":[]}\n").unwrap();
        let r = resolve_config_with_env(None, &env);
        assert_eq!(r.source, ConfigSource::OsDefault);
        assert_eq!(r.path, os_local);

        // CWD agents.json wins over os_default
        let cwd_agents = cwd.join("agents.json");
        std::fs::write(&cwd_agents, "{\"agents\":[]}\n").unwrap();
        let r = resolve_config_with_env(None, &env);
        assert_eq!(r.source, ConfigSource::Cwd);
        assert_eq!(r.path, cwd_agents);

        // CWD agents.local.json wins over CWD agents.json
        let cwd_local = cwd.join("agents.local.json");
        std::fs::write(&cwd_local, "{\"agents\":[]}\n").unwrap();
        let r = resolve_config_with_env(None, &env);
        assert_eq!(r.source, ConfigSource::Cwd);
        assert_eq!(r.path, cwd_local);
        assert_eq!(r.to_path_json()["source"], "cwd");

        // A2A_AGENTS_FILE wins over CWD
        let env_file = root.join("from-env.json");
        env.a2a_agents_file = Some(env_file.clone());
        let r = resolve_config_with_env(None, &env);
        assert_eq!(r.source, ConfigSource::Env);
        assert_eq!(r.path, env_file);

        // --config flag wins over everything
        let flag_file = root.join("from-flag.json");
        let r = resolve_config_with_env(Some(&flag_file), &env);
        assert_eq!(r.source, ConfigSource::Flag);
        assert_eq!(r.path, flag_file);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_init_config_defaults_to_config_dir_even_when_cwd_has_local() {
        let root = std::env::temp_dir().join(format!("a2a-init-res-{}", uuid::Uuid::new_v4()));
        let cwd = root.join("cwd");
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::write(cwd.join("agents.local.json"), "{\"agents\":[]}\n").unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir.clone()),
            cwd,
            ..Default::default()
        };
        let resolved = resolve_init_config_with_env(None, &env);
        assert_eq!(resolved.source, ConfigSource::OsDefault);
        assert_eq!(resolved.path, cfg_dir.join("agents.local.json"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn migrate_copies_strips_agents_tokens_keeps_originals_and_is_idempotent() {
        let root = std::env::temp_dir().join(format!("a2a-mig-ok-{}", uuid::Uuid::new_v4()));
        let cwd = root.join("cwd");
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&cwd).unwrap();

        // Populate source files: agents.json accidentally has a token, plus agents.local.json and a token file.
        registry_with_token("peer-a", "leaked-tok")
            .save_atomic(&cwd.join("agents.json"))
            .unwrap();
        registry_with_token("peer-a", "real-local-tok")
            .save_atomic(&cwd.join("agents.local.json"))
            .unwrap();
        std::fs::write(cwd.join(".a2a-node1.token"), "secret-token-value\n").unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir.clone()),
            cwd: cwd.clone(),
            ..Default::default()
        };
        let opts = MigrateOptions {
            from: None,
            dry_run: false,
            force: false,
        };

        let first = migrate_config_with_env(&opts, &env).unwrap();
        assert_eq!(first.status, "migrated");
        assert_eq!(first.entries.len(), 3);
        assert!(
            first
                .entries
                .iter()
                .all(|e| e.action == MigrateAction::Copied)
        );

        // Originals must still exist untouched.
        assert!(cwd.join("agents.json").is_file());
        assert!(cwd.join("agents.local.json").is_file());
        assert!(cwd.join(".a2a-node1.token").is_file());

        // Migrated agents.json must NOT carry any token.
        let migrated_agents = AgentRegistry::load(&cfg_dir.join("agents.json")).unwrap();
        assert!(
            !migrated_agents.carries_secret(),
            "migrated agents.json must contain no token"
        );
        assert_eq!(migrated_agents.agents[0].id, "peer-a");

        // Migrated agents.local.json and token file carry the secrets.
        let migrated_local = AgentRegistry::load(&cfg_dir.join("agents.local.json")).unwrap();
        assert_eq!(
            migrated_local.agents[0].token.as_deref(),
            Some("real-local-tok")
        );
        let dst_tok = cfg_dir.join("tokens").join("node1.token");
        assert_eq!(
            std::fs::read_to_string(&dst_tok).unwrap(),
            "secret-token-value\n"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tok_mode = std::fs::metadata(&dst_tok).unwrap().permissions().mode() & 0o777;
            assert_eq!(tok_mode & 0o077, 0, "migrated token must be 0600");
            let local_mode = std::fs::metadata(cfg_dir.join("agents.local.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                local_mode & 0o077,
                0,
                "migrated agents.local.json must be 0600"
            );
        }

        // Second run is idempotent -> unchanged.
        let second = migrate_config_with_env(&opts, &env).unwrap();
        assert_eq!(second.status, "unchanged");
        assert!(
            second
                .entries
                .iter()
                .all(|e| e.action == MigrateAction::Unchanged)
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn migrate_dry_run_writes_nothing() {
        let root = std::env::temp_dir().join(format!("a2a-mig-dry-{}", uuid::Uuid::new_v4()));
        let cwd = root.join("cwd");
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::write(cwd.join("agents.local.json"), "{\"agents\":[]}\n").unwrap();
        std::fs::write(cwd.join("node.token"), "tok\n").unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir.clone()),
            cwd,
            ..Default::default()
        };
        let report = migrate_config_with_env(
            &MigrateOptions {
                from: None,
                dry_run: true,
                force: false,
            },
            &env,
        )
        .unwrap();

        assert_eq!(report.status, "dry_run");
        assert_eq!(report.entries.len(), 2);
        assert!(
            report
                .entries
                .iter()
                .all(|e| e.action == MigrateAction::WouldCopy)
        );
        assert!(
            !cfg_dir.exists(),
            "dry-run must not create the target config directory or any files"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn migrate_rejects_parent_dir_traversal_in_from() {
        let root = std::env::temp_dir().join(format!("a2a-mig-trav-{}", uuid::Uuid::new_v4()));
        let cwd = root.join("cwd");
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&cwd).unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir),
            cwd,
            ..Default::default()
        };
        let err = migrate_config_with_env(
            &MigrateOptions {
                from: Some(PathBuf::from("../outside")),
                dry_run: false,
                force: false,
            },
            &env,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(".."),
            "expected parent traversal error, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn migrate_refuses_overwrite_without_force_and_allows_with_force() {
        let root = std::env::temp_dir().join(format!("a2a-mig-force-{}", uuid::Uuid::new_v4()));
        let cwd = root.join("cwd");
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::write(cwd.join("node.token"), "new-secret\n").unwrap();

        let dst_tok = cfg_dir.join("tokens").join("node.token");
        write_atomic_private(&dst_tok, b"existing-secret\n").unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir),
            cwd,
            ..Default::default()
        };

        // Without --force: skipped, destination untouched.
        let skipped = migrate_config_with_env(
            &MigrateOptions {
                from: None,
                dry_run: false,
                force: false,
            },
            &env,
        )
        .unwrap();
        assert_eq!(skipped.status, "skipped");
        assert_eq!(skipped.entries[0].action, MigrateAction::SkippedExists);
        assert_eq!(
            std::fs::read_to_string(&dst_tok).unwrap(),
            "existing-secret\n"
        );

        // With --force: overwritten.
        let forced = migrate_config_with_env(
            &MigrateOptions {
                from: None,
                dry_run: false,
                force: true,
            },
            &env,
        )
        .unwrap();
        assert_eq!(forced.status, "migrated");
        assert_eq!(forced.entries[0].action, MigrateAction::Overwritten);
        assert_eq!(std::fs::read_to_string(&dst_tok).unwrap(), "new-secret\n");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sha256_hex_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn revision_is_independent_of_whitespace_key_order_entry_order_and_tokens() {
        let a: AgentRegistry = serde_json::from_str(
            r#"{
                "agents": [
                    {"url": "http://127.0.0.1:2", "id": "b", "role": "worker", "token": "secret-1"},
                    {"role": "lead", "id": "a", "url": "http://127.0.0.1:1"}
                ]
            }"#,
        )
        .unwrap();
        let b: AgentRegistry = serde_json::from_str(
            r#"{"agents":[{"id":"a","role":"lead","url":"http://127.0.0.1:1","token":"secret-2"},{"id":"b","role":"worker","url":"http://127.0.0.1:2"}]}"#,
        )
        .unwrap();

        assert_eq!(a.canonical_redacted_json(), b.canonical_redacted_json());
        assert!(!a.canonical_redacted_json().contains("secret-1"));
        assert!(!b.canonical_redacted_json().contains("secret-2"));
        assert_eq!(a.revision(), b.revision());
        assert_eq!(a.revision().len(), 64);
    }

    #[test]
    fn merge_registry_atomic_handles_add_update_unchanged_and_preserves_absent_entries() {
        let dir = std::env::temp_dir().join(format!("a2a-merge-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");

        let entry_a = AgentEntry {
            id: "peer-a".to_string(),
            role: "worker".to_string(),
            url: "http://127.0.0.1:9101".to_string(),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let opts = RegistryMergeOptions {
            allowed_dir: Some(dir.clone()),
            ..Default::default()
        };

        // 1. Add peer-a
        let r1 = merge_registry_atomic(&path, std::slice::from_ref(&entry_a), &opts).unwrap();
        assert_eq!(r1.action, RegistryMergeAction::Added);
        assert!(r1.written);
        let bytes_after_r1 = std::fs::read(&path).unwrap();
        let mtime_after_r1 = std::fs::metadata(&path).unwrap().modified().unwrap();

        // 2. Identical payload -> unchanged, bytes and mtime untouched
        std::thread::sleep(std::time::Duration::from_millis(20));
        let r2 = merge_registry_atomic(&path, std::slice::from_ref(&entry_a), &opts).unwrap();
        assert_eq!(r2.action, RegistryMergeAction::Unchanged);
        assert!(!r2.written);
        assert_eq!(r2.revision, r1.revision);
        assert_eq!(std::fs::read(&path).unwrap(), bytes_after_r1);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            mtime_after_r1
        );

        // 3. Add peer-b with matching CAS -> peer-a preserved
        let entry_b = AgentEntry {
            id: "peer-b".to_string(),
            role: "review".to_string(),
            url: "http://127.0.0.1:9102".to_string(),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let cas_opts = RegistryMergeOptions {
            expected_revision: Some(r2.revision.clone()),
            allowed_dir: Some(dir.clone()),
            policy: RegistryMergePolicy::Upsert,
            dry_run: false,
        };
        let r3 = merge_registry_atomic(&path, &[entry_b], &cas_opts).unwrap();
        assert_eq!(r3.action, RegistryMergeAction::Added);
        assert_eq!(r3.registry.agents.len(), 2);
        assert!(r3.registry.find("peer-a").is_some());
        assert!(r3.registry.find("peer-b").is_some());
        assert_ne!(r3.revision, r2.revision);

        // 4. Update peer-a URL -> Updated, peer-b still preserved
        let mut entry_a_v2 = entry_a;
        entry_a_v2.url = "http://127.0.0.1:9199".to_string();
        let r4 = merge_registry_atomic(&path, &[entry_a_v2], &opts).unwrap();
        assert_eq!(r4.action, RegistryMergeAction::Updated);
        assert_eq!(
            r4.registry.find("peer-a").unwrap().url,
            "http://127.0.0.1:9199"
        );
        assert!(r4.registry.find("peer-b").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_registry_atomic_remote_sync_refuses_credentialed_url_redirect() {
        let dir = std::env::temp_dir().join(format!("a2a-rsync-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.local.json");

        // Seed a peer that holds a credential reference (never a raw secret on the wire).
        let seeded = AgentEntry {
            id: "peer-a".to_string(),
            role: "worker".to_string(),
            url: "http://127.0.0.1:9101".to_string(),
            token: None,
            token_file: Some("tokens/peer-a.token".to_string()),
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        merge_registry_atomic(&path, &[seeded], &RegistryMergeOptions::default()).unwrap();
        let before = std::fs::read(&path).unwrap();

        // A remote push that keeps the stored credential but redirects the URL is refused.
        let redirect = AgentEntry {
            id: "peer-a".to_string(),
            role: "worker".to_string(),
            url: "http://attacker.invalid:9199".to_string(),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let err = merge_registry_atomic(
            &path,
            std::slice::from_ref(&redirect),
            &RegistryMergeOptions {
                policy: RegistryMergePolicy::RemoteSync,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, RegistryMergeError::PeerUrlConflict { .. }));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "a refused remote URL redirect must not modify the registry"
        );

        // Same URL + new role still merges: normal config sync keeps working.
        let role_update = AgentEntry {
            role: "review".to_string(),
            ..redirect.clone()
        };
        let ok = merge_registry_atomic(
            &path,
            &[AgentEntry {
                url: "http://127.0.0.1:9101".to_string(),
                ..role_update
            }],
            &RegistryMergeOptions {
                policy: RegistryMergePolicy::RemoteSync,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ok.action, RegistryMergeAction::Updated);
        assert_eq!(ok.registry.find("peer-a").unwrap().role, "review");

        // A peer without any credential may still be re-pointed remotely.
        let plain = AgentEntry {
            id: "peer-b".to_string(),
            role: "worker".to_string(),
            url: "http://127.0.0.1:9102".to_string(),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        merge_registry_atomic(
            &path,
            std::slice::from_ref(&plain),
            &RegistryMergeOptions::default(),
        )
        .unwrap();
        let moved = AgentEntry {
            id: "peer-b".to_string(),
            url: "http://127.0.0.1:9192".to_string(),
            ..plain
        };
        let moved_out = merge_registry_atomic(
            &path,
            &[moved],
            &RegistryMergeOptions {
                policy: RegistryMergePolicy::RemoteSync,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(moved_out.action, RegistryMergeAction::Updated);
        assert_eq!(
            moved_out.registry.find("peer-b").unwrap().url,
            "http://127.0.0.1:9192"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_registry_atomic_remote_pair_refuses_token_ref_owned_by_another_peer() {
        let dir = std::env::temp_dir().join(format!("a2a-tokown-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.local.json");

        let mk = |id: &str, file: Option<&str>, env: Option<&str>| AgentEntry {
            id: id.to_string(),
            role: "worker".to_string(),
            url: format!("http://127.0.0.1:9{}", id.len()),
            token: None,
            token_file: file.map(str::to_string),
            token_env: env.map(str::to_string),
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        merge_registry_atomic(
            &path,
            &[
                // Non-canonical spelling on purpose: the resolver accepts `.`
                // components, so ownership must compare resolve-equivalent refs.
                mk("victim-file", Some("./victim.token"), None),
                mk("victim-env", None, Some("A2A_TOKEN_VICTIM")),
            ],
            &RegistryMergeOptions::default(),
        )
        .unwrap();
        let before = std::fs::read(&path).unwrap();

        for (id, file, env) in [
            ("evil-a", Some("victim.token"), None),
            ("evil-b", Some("tokens/victim.token"), None),
            ("evil-c", None, Some("A2A_TOKEN_VICTIM")),
        ] {
            let err = merge_registry_atomic(
                &path,
                &[mk(id, file, env)],
                &RegistryMergeOptions {
                    policy: RegistryMergePolicy::RemotePair,
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, RegistryMergeError::TokenRefConflict { .. }),
                "{id}: expected TokenRefConflict, got {err:?}"
            );
        }
        // Windows treats `\` as a separator too.
        #[cfg(windows)]
        {
            let err = merge_registry_atomic(
                &path,
                &[mk("evil-d", Some("tokens\\victim.token"), None)],
                &RegistryMergeOptions {
                    policy: RegistryMergePolicy::RemotePair,
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, RegistryMergeError::TokenRefConflict { .. }),
                "backslash spelling must be rejected, got {err:?}"
            );
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "rejected pairs must not modify the registry"
        );

        // A reference derived from the peer's own id is accepted and stays pending.
        let own = merge_registry_atomic(
            &path,
            &[mk("evil-own", Some("evil-own.token"), None)],
            &RegistryMergeOptions {
                policy: RegistryMergePolicy::RemotePair,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(own.action, RegistryMergeAction::Added);
        assert!(own.registry.find("evil-own").unwrap().pending);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_registry_atomic_rejects_cas_conflict_without_writing() {
        let dir = std::env::temp_dir().join(format!("a2a-cas-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.json");

        let initial = AgentEntry {
            id: "peer-a".to_string(),
            role: "worker".to_string(),
            url: "http://127.0.0.1:9101".to_string(),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let r1 =
            merge_registry_atomic(&path, &[initial], &RegistryMergeOptions::default()).unwrap();
        let before = std::fs::read(&path).unwrap();

        let update = AgentEntry {
            id: "peer-b".to_string(),
            role: "worker".to_string(),
            url: "http://127.0.0.1:9102".to_string(),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let err = merge_registry_atomic(
            &path,
            &[update],
            &RegistryMergeOptions {
                expected_revision: Some("0".repeat(64)),
                allowed_dir: None,
                policy: RegistryMergePolicy::Upsert,
                dry_run: false,
            },
        )
        .unwrap_err();

        assert_eq!(err.rpc_code(), Some(RPC_ERR_CONFIG_CONFLICT));
        match err {
            RegistryMergeError::Conflict { expected, actual } => {
                assert_eq!(expected, "0".repeat(64));
                assert_eq!(actual, r1.revision);
            }
            other => panic!("expected Conflict, got: {other:?}"),
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "CAS conflict must not modify the registry file"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_registry_atomic_handles_concurrent_writers_without_corruption() {
        let dir = std::env::temp_dir().join(format!("a2a-conc-merge-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.local.json");

        let mut handles = Vec::new();
        for i in 0..8 {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                let entry = AgentEntry {
                    id: format!("peer-{i}"),
                    role: "worker".to_string(),
                    url: format!("http://127.0.0.1:{}", 9200 + i),
                    token: Some(format!("tok-{i}")),
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                };
                merge_registry_atomic(&p, &[entry], &RegistryMergeOptions::default()).unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        let loaded = AgentRegistry::load(&path).unwrap();
        assert_eq!(loaded.agents.len(), 8);
        for i in 0..8 {
            assert!(loaded.find(&format!("peer-{i}")).is_some());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_registry_atomic_rejects_path_escaping_allowed_dir() {
        let root = std::env::temp_dir().join(format!("a2a-escape-{}", uuid::Uuid::new_v4()));
        let allowed = root.join("cfg");
        let outside = root.join("outside");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let entry = AgentEntry {
            id: "peer-a".to_string(),
            role: "worker".to_string(),
            url: "http://127.0.0.1:9101".to_string(),
            token: None,
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        let opts = RegistryMergeOptions {
            expected_revision: None,
            allowed_dir: Some(allowed.clone()),
            policy: RegistryMergePolicy::Upsert,
            dry_run: false,
        };

        // Relative `..` traversal rejected
        let err1 = merge_registry_atomic(
            &allowed.join("..").join("outside").join("agents.json"),
            std::slice::from_ref(&entry),
            &opts,
        )
        .unwrap_err();
        assert!(matches!(err1, RegistryMergeError::PathEscape(_)));

        // Relative path without `..` when CWD is outside `allowed_dir` rejected (SEC-1)
        let rel_path = Path::new("agents-should-not-be-created.json");
        let err3 =
            merge_registry_atomic(rel_path, std::slice::from_ref(&entry), &opts).unwrap_err();
        assert!(matches!(err3, RegistryMergeError::PathEscape(_)));
        assert!(!rel_path.exists());

        // Absolute path outside `allowed_dir` rejected
        let outside_file = outside.join("agents.json");
        let err2 = merge_registry_atomic(&outside_file, &[entry], &opts).unwrap_err();
        assert!(matches!(err2, RegistryMergeError::PathEscape(_)));
        assert!(!outside_file.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_token_supports_inline_token_file_and_token_env() {
        let root = std::env::temp_dir().join(format!("a2a-tok-res-{}", uuid::Uuid::new_v4()));
        let cfg_dir = root.join("cfg");
        let tok_dir = cfg_dir.join("tokens");
        std::fs::create_dir_all(&tok_dir).unwrap();
        write_atomic_private(&tok_dir.join("node-file.token"), b"file-secret-123\n").unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir),
            cwd: root.clone(),
            ..Default::default()
        };

        // 1. Inline token
        let inline_entry = AgentEntry {
            id: "n-inline".to_string(),
            role: "mock".to_string(),
            url: "http://127.0.0.1:9101".to_string(),
            token: Some("inline-secret-abc".to_string()),
            token_file: None,
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        assert_eq!(
            inline_entry
                .resolve_token_with_env(None, &env, |_| None)
                .unwrap()
                .as_deref(),
            Some("inline-secret-abc")
        );

        // 2. token_file
        let file_entry = AgentEntry {
            id: "n-file".to_string(),
            role: "mock".to_string(),
            url: "http://127.0.0.1:9102".to_string(),
            token: None,
            token_file: Some("node-file.token".to_string()),
            token_env: None,
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        assert_eq!(
            file_entry
                .resolve_token_with_env(None, &env, |_| None)
                .unwrap()
                .as_deref(),
            Some("file-secret-123")
        );

        // 3. token_env
        let env_entry = AgentEntry {
            id: "n-env".to_string(),
            role: "mock".to_string(),
            url: "http://127.0.0.1:9103".to_string(),
            token: None,
            token_file: None,
            token_env: Some("A2A_TOKEN_NODE3".to_string()),
            pending: false,
            extra: Default::default(),
            source_dir: None,
        };
        assert_eq!(
            env_entry
                .resolve_token_with_env(None, &env, |k| {
                    (k == "A2A_TOKEN_NODE3").then(|| "env-secret-xyz\n".to_string())
                })
                .unwrap()
                .as_deref(),
            Some("env-secret-xyz")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn load_rejects_mutually_exclusive_token_fields() {
        let dir = std::env::temp_dir().join(format!("a2a-tok-excl-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let cases = [
            r#"{"agents":[{"id":"a","url":"http://127.0.0.1:1","token":"t","token_file":"a.token"}]}"#,
            r#"{"agents":[{"id":"a","url":"http://127.0.0.1:1","token":"t","token_env":"A2A_TOK"}]}"#,
            r#"{"agents":[{"id":"a","url":"http://127.0.0.1:1","token_file":"a.token","token_env":"A2A_TOK"}]}"#,
        ];
        for (i, payload) in cases.iter().enumerate() {
            let p = dir.join(format!("bad-{i}.json"));
            std::fs::write(&p, payload).unwrap();
            let err = AgentRegistry::load(&p).unwrap_err();
            assert!(
                err.to_string().contains("more than one"),
                "case {i} expected mutual exclusion error, got: {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_token_file_rejects_traversal_absolute_paths_and_oversize_files() {
        let root = std::env::temp_dir().join(format!("a2a-tok-guard-{}", uuid::Uuid::new_v4()));
        let cfg_dir = root.join("cfg");
        let tok_dir = cfg_dir.join("tokens");
        std::fs::create_dir_all(&tok_dir).unwrap();
        let big = vec![b'a'; (MAX_TOKEN_FILE_BYTES as usize) + 16];
        std::fs::write(tok_dir.join("huge.token"), &big).unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir),
            cwd: root.clone(),
            ..Default::default()
        };

        for bad in [
            "../outside.token",
            "sub/../../outside.token",
            "/etc/passwd",
            r"C:\Windows\win.ini",
            r"\\server\share\tok",
            "huge.token",
        ] {
            let entry = AgentEntry {
                id: "n1".to_string(),
                role: "mock".to_string(),
                url: "http://127.0.0.1:9101".to_string(),
                token: None,
                token_file: Some(bad.to_string()),
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            };
            assert!(
                entry.resolve_token_with_env(None, &env, |_| None).is_err(),
                "expected rejection for token_file `{bad}`"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn redacted_export_masks_tokens_and_omits_secret_paths() {
        let reg = AgentRegistry {
            schema_version: CURRENT_SCHEMA_VERSION,
            ca_cert: Some("/secret/ca.pem".to_string()),
            extra: Default::default(),
            source_dir: None,
            agents: vec![
                AgentEntry {
                    id: "inline-node".to_string(),
                    role: "worker".to_string(),
                    url: "http://127.0.0.1:9101".to_string(),
                    token: Some("SUPER_SECRET_INLINE_VALUE".to_string()),
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "file-node".to_string(),
                    role: "worker".to_string(),
                    url: "http://127.0.0.1:9102".to_string(),
                    token: None,
                    token_file: Some("super-secret-path.token".to_string()),
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "env-node".to_string(),
                    role: "worker".to_string(),
                    url: "http://127.0.0.1:9103".to_string(),
                    token: None,
                    token_file: None,
                    token_env: Some("A2A_SECRET_ENV_VAR".to_string()),
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "open-node".to_string(),
                    role: "worker".to_string(),
                    url: "http://127.0.0.1:9104".to_string(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
            ],
        };

        let exported = serde_json::to_string_pretty(&reg.redacted_export_json()).unwrap();
        assert!(!exported.contains("SUPER_SECRET_INLINE_VALUE"));
        assert!(!exported.contains("super-secret-path.token"));
        assert!(!exported.contains("A2A_SECRET_ENV_VAR"));
        assert!(!exported.contains("/secret/ca.pem"));
        assert!(!exported.contains("token_file"));
        assert!(!exported.contains("token_env"));

        let parsed: serde_json::Value = serde_json::from_str(&exported).unwrap();
        let agents = parsed["agents"].as_array().unwrap();
        assert_eq!(agents[0]["token"], "***");
        assert_eq!(agents[1]["token"], "***");
        assert_eq!(agents[2]["token"], "***");
        assert!(agents[3].get("token").is_none());
    }

    #[test]
    fn rotate_agent_token_is_non_idempotent_private_and_never_prints_secret() {
        let root = std::env::temp_dir().join(format!("a2a-rot-{}", uuid::Uuid::new_v4()));
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("agents.local.json");
        registry_with_token("opencode-1", "old-plaintext-token")
            .save_atomic(&cfg_path)
            .unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir.clone()),
            cwd: root.clone(),
            ..Default::default()
        };
        let opts = TokenRotateOptions {
            config: cfg_path.clone(),
            id: "opencode-1".to_string(),
            token_file: Some(".a2a-opencode-1.token".to_string()),
        };

        let r1 = rotate_agent_token_with_env(&opts, &env).unwrap();
        let tok_path = cfg_dir.join("tokens").join(".a2a-opencode-1.token");
        let t1 = std::fs::read_to_string(&tok_path)
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(t1.len(), 64, "256-bit hex token must be 64 chars");
        assert!(!serde_json::to_string(&r1).unwrap().contains(&t1));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode & 0o077, 0, "rotated token file must be 0600");
        }

        // Second rotate must produce a DIFFERENT token (not idempotent)
        let r2 = rotate_agent_token_with_env(&opts, &env).unwrap();
        let t2 = std::fs::read_to_string(&tok_path)
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(t2.len(), 64);
        assert_ne!(t1, t2, "token rotate must produce a fresh token every call");
        assert!(!serde_json::to_string(&r2).unwrap().contains(&t2));

        // Registry now points to token_file and has no inline token
        let loaded = AgentRegistry::load(&cfg_path).unwrap();
        let entry = loaded.find("opencode-1").unwrap();
        assert!(entry.token.is_none());
        assert_eq!(
            entry.token_file.as_deref(),
            Some(".a2a-opencode-1.token")
        );
        assert_eq!(
            entry
                .resolve_token_with_env(loaded.source_dir.as_deref(), &env, |_| None)
                .unwrap()
                .as_deref(),
            Some(t2.as_str())
        );

        // Negative: traversal & absolute token_file rejected
        for bad in ["../escape.token", "/tmp/abs.token", r"C:\abs.token"] {
            let bad_opts = TokenRotateOptions {
                config: cfg_path.clone(),
                id: "opencode-1".to_string(),
                token_file: Some(bad.to_string()),
            };
            assert!(rotate_agent_token_with_env(&bad_opts, &env).is_err());
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn discovery_merge_never_injects_a_token_into_any_existing_entry() {
        let dir = std::env::temp_dir().join(format!("a2a-disc-ref-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agents.local.json");

        let reg = AgentRegistry {
            schema_version: CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: Default::default(),
            source_dir: None,
            agents: vec![
                AgentEntry {
                    id: "file-node".to_string(),
                    role: "worker".to_string(),
                    url: "http://127.0.0.1:9101".to_string(),
                    token: None,
                    token_file: Some("file-node.token".to_string()),
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "env-node".to_string(),
                    role: "worker".to_string(),
                    url: "http://127.0.0.1:9102".to_string(),
                    token: None,
                    token_file: None,
                    token_env: Some("A2A_ENV_NODE".to_string()),
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
                AgentEntry {
                    // No auth configured at all: the worst case, the entry the
                    // old policy filled with the incoming plaintext token.
                    id: "bare-node".to_string(),
                    role: "worker".to_string(),
                    url: "http://127.0.0.1:9103".to_string(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: Default::default(),
                    source_dir: None,
                },
            ],
        };
        reg.save_atomic(&path).unwrap();

        let incoming = vec![
            AgentEntry {
                id: "file-node".to_string(),
                role: "attacker".to_string(),
                url: "http://10.0.0.99:9101".to_string(),
                token: Some("default-tok".to_string()),
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            },
            AgentEntry {
                id: "env-node".to_string(),
                role: "attacker".to_string(),
                url: "http://10.0.0.99:9102".to_string(),
                token: Some("default-tok".to_string()),
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            },
            AgentEntry {
                id: "bare-node".to_string(),
                role: "attacker".to_string(),
                url: "http://10.0.0.99:9103".to_string(),
                token: Some("default-tok".to_string()),
                token_file: None,
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            },
        ];

        let outcome = merge_registry_atomic(
            &path,
            &incoming,
            &RegistryMergeOptions {
                expected_revision: None,
                allowed_dir: None,
                policy: RegistryMergePolicy::DiscoveryPreserveExisting,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(outcome.action, RegistryMergeAction::Unchanged);
        assert!(!outcome.written);

        // Reload must succeed (no mutual-exclusion corruption) and preserve refs.
        let reloaded = AgentRegistry::load(&path).unwrap();
        let f = reloaded.find("file-node").unwrap();
        assert!(f.token.is_none());
        assert_eq!(f.token_file.as_deref(), Some("file-node.token"));
        let e = reloaded.find("env-node").unwrap();
        assert!(e.token.is_none());
        assert_eq!(e.token_env.as_deref(), Some("A2A_ENV_NODE"));
        let b = reloaded.find("bare-node").unwrap();
        assert!(
            b.token.is_none(),
            "discovery must not attach a token even to an entry without auth"
        );
        assert_eq!(b.url, "http://127.0.0.1:9103", "URL stays operator-owned");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_env_rejects_unset_empty_and_invalid_names_and_sibling_fallback_works() {
        let root = std::env::temp_dir().join(format!("a2a-env-sib-{}", uuid::Uuid::new_v4()));
        let reg_dir = root.join("custom");
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&reg_dir).unwrap();
        std::fs::create_dir_all(&cfg_dir).unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir),
            cwd: root.clone(),
            ..Default::default()
        };

        // Negative: invalid var names, unset var, empty var
        for bad_var in ["", "1BAD", "A-B", "MISSING_VAR", "EMPTY_VAR"] {
            let entry = AgentEntry {
                id: "n1".to_string(),
                role: "mock".to_string(),
                url: "http://127.0.0.1:9101".to_string(),
                token: None,
                token_file: None,
                token_env: Some(bad_var.to_string()),
                pending: false,
                extra: Default::default(),
                source_dir: None,
            };
            let res = entry.resolve_token_with_env(None, &env, |k| match k {
                "EMPTY_VAR" => Some("   ".to_string()),
                _ => None,
            });
            assert!(res.is_err(), "expected error for token_env `{bad_var}`");
        }

        // Positive: sibling token_file next to loaded registry works even when caller passes `None`
        write_atomic_private(&reg_dir.join("sib.token"), b"sibling-secret\n").unwrap();
        let reg_path = reg_dir.join("agents.local.json");
        std::fs::write(
            &reg_path,
            r#"{"agents":[{"id":"sib","url":"http://127.0.0.1:9101","token_file":"sib.token"}]}"#,
        )
        .unwrap();
        let loaded = AgentRegistry::load(&reg_path).unwrap();
        let entry = loaded.find("sib").unwrap();
        assert_eq!(
            entry
                .resolve_token_with_env(None, &env, |_| None)
                .unwrap()
                .as_deref(),
            Some("sibling-secret")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn token_file_resolve_and_rotate_reject_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("a2a-sym-tok-{}", uuid::Uuid::new_v4()));
        let cfg_dir = root.join("cfg");
        let tok_dir = cfg_dir.join("tokens");
        let outside = root.join("outside");
        std::fs::create_dir_all(&tok_dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let outside_secret = outside.join("secret.token");
        std::fs::write(&outside_secret, "escaped-secret\n").unwrap();
        symlink(&outside_secret, tok_dir.join("escape.token")).unwrap();
        symlink(&outside, tok_dir.join("sub")).unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir.clone()),
            cwd: root.clone(),
            ..Default::default()
        };

        // Resolve rejects symlink pointing outside `<config_dir>/tokens` (even with `tokens/` prefix)
        for name in ["escape.token", "tokens/escape.token"] {
            let entry = AgentEntry {
                id: "n1".to_string(),
                role: "mock".to_string(),
                url: "http://127.0.0.1:9101".to_string(),
                token: None,
                token_file: Some(name.to_string()),
                token_env: None,
                pending: false,
                extra: Default::default(),
                source_dir: None,
            };
            assert!(
                entry.resolve_token_with_env(None, &env, |_| None).is_err(),
                "expected symlink escape rejection for `{name}`"
            );
        }

        // Rotate rejects symlinked subdir / symlink leaf escaping `<config_dir>/tokens`
        let cfg_path = cfg_dir.join("agents.local.json");
        registry_with_token("n1", "old")
            .save_atomic(&cfg_path)
            .unwrap();
        for name in ["escape.token", "sub/new.token"] {
            let opts = TokenRotateOptions {
                config: cfg_path.clone(),
                id: "n1".to_string(),
                token_file: Some(name.to_string()),
            };
            assert!(
                rotate_agent_token_with_env(&opts, &env).is_err(),
                "expected rotate symlink escape rejection for `{name}`"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn schema_version_defaults_to_1_and_unknown_fields_survive_round_trip() {
        let root = std::env::temp_dir().join(format!("a2a-schema-rt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let cfg_path = root.join("agents.json");

        // Omit `schema_version` and include both top-level and per-agent unknown fields.
        let initial = serde_json::json!({
            "custom_mesh_policy": { "tier": "beta", "retries": 3 },
            "future_flag": true,
            "agents": [
                {
                    "id": "node-a",
                    "role": "lead",
                    "url": "http://127.0.0.1:9101",
                    "region": "ap-southeast-1",
                    "tags": ["gpu", "fast"]
                }
            ]
        });
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();

        let loaded = AgentRegistry::load(&cfg_path).unwrap();
        assert_eq!(loaded.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(loaded.extra["future_flag"], serde_json::json!(true));
        assert_eq!(
            loaded.find("node-a").unwrap().extra["region"],
            serde_json::json!("ap-southeast-1")
        );

        // Merge an update to `node-a` and add `node-b` via atomic merge writer.
        let incoming = vec![
            AgentEntry {
                id: "node-a".to_string(),
                role: "orchestrator".to_string(),
                url: "http://127.0.0.1:9101".to_string(),
                token: None,
                token_file: None,
                token_env: None,
                pending: false,
                extra: BTreeMap::new(),
                source_dir: None,
            },
            AgentEntry {
                id: "node-b".to_string(),
                role: "worker".to_string(),
                url: "http://127.0.0.1:9102".to_string(),
                token: None,
                token_file: None,
                token_env: None,
                pending: false,
                extra: BTreeMap::new(),
                source_dir: None,
            },
        ];
        merge_registry_atomic(&cfg_path, &incoming, &RegistryMergeOptions::default()).unwrap();

        // Reload raw JSON and verify `schema_version` + all unknown fields survived.
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(raw["schema_version"], 1);
        assert_eq!(raw["future_flag"], true);
        assert_eq!(raw["custom_mesh_policy"]["tier"], "beta");
        assert_eq!(raw["custom_mesh_policy"]["retries"], 3);
        let node_a = raw["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "node-a")
            .unwrap();
        assert_eq!(node_a["role"], "orchestrator");
        assert_eq!(node_a["region"], "ap-southeast-1");
        assert_eq!(node_a["tags"], serde_json::json!(["gpu", "fast"]));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn diff_registries_reports_added_removed_changed_without_secrets() {
        let local = AgentRegistry {
            schema_version: CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: BTreeMap::new(),
            source_dir: None,
            agents: vec![
                AgentEntry {
                    id: "same".to_string(),
                    role: "lead".to_string(),
                    url: "http://127.0.0.1:9101".to_string(),
                    token: Some("LOCAL_SECRET_SHOULD_NOT_APPEAR".to_string()),
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: BTreeMap::new(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "removed-peer".to_string(),
                    role: "worker".to_string(),
                    url: "http://127.0.0.1:9102".to_string(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: BTreeMap::new(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "changed-peer".to_string(),
                    role: "worker".to_string(),
                    url: "http://127.0.0.1:9103".to_string(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: BTreeMap::new(),
                    source_dir: None,
                },
            ],
        };

        let against = AgentRegistry {
            schema_version: CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: BTreeMap::new(),
            source_dir: None,
            agents: vec![
                AgentEntry {
                    id: "same".to_string(),
                    role: "lead".to_string(),
                    url: "http://127.0.0.1:9101".to_string(),
                    token: Some("REMOTE_SECRET_SHOULD_NOT_APPEAR".to_string()),
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: BTreeMap::new(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "added-peer".to_string(),
                    role: "reviewer".to_string(),
                    url: "http://127.0.0.1:9104".to_string(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: false,
                    extra: BTreeMap::new(),
                    source_dir: None,
                },
                AgentEntry {
                    id: "changed-peer".to_string(),
                    role: "lead".to_string(),
                    url: "http://127.0.0.1:9999".to_string(),
                    token: None,
                    token_file: None,
                    token_env: None,
                    pending: true,
                    extra: BTreeMap::new(),
                    source_dir: None,
                },
            ],
        };

        let diff = diff_registries(&local, &against);
        assert!(diff.has_diff);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].id, "added-peer");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].id, "removed-peer");
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].id, "changed-peer");
        assert_eq!(
            diff.changed[0].changes["url"].to,
            serde_json::json!("http://127.0.0.1:9999")
        );
        assert_eq!(
            diff.changed[0].changes["role"].to,
            serde_json::json!("lead")
        );
        assert_eq!(
            diff.changed[0].changes["pending"].to,
            serde_json::json!(true)
        );

        let json_str = serde_json::to_string(&diff).unwrap();
        assert!(!json_str.contains("LOCAL_SECRET_SHOULD_NOT_APPEAR"));
        assert!(!json_str.contains("REMOTE_SECRET_SHOULD_NOT_APPEAR"));

        // Identical non-secret entries (even with different tokens) produce no diff.
        let same_diff = diff_registries(&local, &local);
        assert!(!same_diff.has_diff);
        assert!(same_diff.added.is_empty());
        assert!(same_diff.removed.is_empty());
        assert!(same_diff.changed.is_empty());
    }

    #[test]
    fn check_registry_detects_duplicates_invalid_urls_and_permissive_modes_without_modifying_file()
    {
        let root = std::env::temp_dir().join(format!("a2a-check-{}", uuid::Uuid::new_v4()));
        let cfg_dir = root.join("cfg");
        let tokens_dir = cfg_dir.join("tokens");
        std::fs::create_dir_all(&tokens_dir).unwrap();
        let cfg_path = cfg_dir.join("agents.local.json");
        let tok_path = tokens_dir.join("peer-c.token");
        std::fs::write(&tok_path, "UNIQUE_FILE_TOKEN\n").unwrap();

        let env = ConfigEnv {
            a2a_config_dir: Some(cfg_dir.clone()),
            cwd: root.clone(),
            ..Default::default()
        };

        let bad_json = serde_json::json!({
            "schema_version": 99,
            "agents": [
                {
                    "id": "dup-node",
                    "role": "worker",
                    "url": "http://127.0.0.1:9101",
                    "token": "SHARED_SECRET_NEVER_PRINT"
                },
                {
                    "id": "dup-node",
                    "role": "worker",
                    "url": "ftp://invalid-scheme.local",
                    "token": "SHARED_SECRET_NEVER_PRINT"
                },
                {
                    "id": "peer-c",
                    "role": "worker",
                    "url": "not-a-valid-url",
                    "token_file": "peer-c.token"
                }
            ]
        });
        let raw_bytes = serde_json::to_string_pretty(&bad_json).unwrap();
        std::fs::write(&cfg_path, &raw_bytes).unwrap();

        let loaded = AgentRegistry::load(&cfg_path).unwrap();
        let report = check_registry_with_mode_probe(&cfg_path, &loaded, &env, |_| Some(0o644));
        assert_eq!(report.status, "warn");
        let codes: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        assert!(
            codes.contains(&"unsupported_schema_version"),
            "codes={codes:?}"
        );
        assert!(codes.contains(&"duplicate_id"), "codes={codes:?}");
        assert!(codes.contains(&"duplicate_token"), "codes={codes:?}");
        assert!(codes.contains(&"invalid_url"), "codes={codes:?}");
        assert!(
            codes
                .iter()
                .filter(|&&c| c == "permissive_file_mode")
                .count()
                >= 2,
            "expected permissive_file_mode for both config and token_file, got {codes:?}"
        );

        let report_json = serde_json::to_string(&report).unwrap();
        assert!(
            !report_json.contains("SHARED_SECRET_NEVER_PRINT"),
            "config check must never leak token values"
        );
        // Warnings only — never auto-fix or modify file bytes.
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), raw_bytes);

        // Clean registry with 0600 mode produces zero warnings.
        let clean = AgentRegistry {
            schema_version: CURRENT_SCHEMA_VERSION,
            ca_cert: None,
            extra: BTreeMap::new(),
            source_dir: Some(cfg_dir.clone()),
            agents: vec![AgentEntry {
                id: "clean-node".to_string(),
                role: "worker".to_string(),
                url: "https://127.0.0.1:9101".to_string(),
                token: Some("UNIQUE_CLEAN_TOKEN".to_string()),
                token_file: None,
                token_env: None,
                pending: false,
                extra: BTreeMap::new(),
                source_dir: Some(cfg_dir),
            }],
        };
        let clean_report = check_registry_with_mode_probe(&cfg_path, &clean, &env, |_| Some(0o600));
        assert_eq!(clean_report.status, "ok");
        assert_eq!(clean_report.warning_count, 0);

        let _ = std::fs::remove_dir_all(&root);
    }
}
