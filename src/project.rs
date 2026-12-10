//! Project identity derived from a workspace's git remote, with an optional
//! in-repo override at `.a2a/project.json`.
//!
//! The Agent Card only ever exposes names, stable ids and capabilities. Absolute
//! paths stay local so a remote caller cannot exfiltrate or redirect them.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Deserialize;
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

use crate::a2a::ProjectRef;

const PROJECT_MANIFEST: &str = ".a2a/project.json";
const MAX_PROJECT_NAME: usize = 64;
const MAX_PROJECT_ID: usize = 128;
const MAX_CAPABILITIES: usize = 32;
/// Only schema 1 is understood. A manifest declaring a newer schema is ignored
/// whole rather than half-applied: a future writer may change field semantics,
/// and an older node silently reading those fields could advertise a wrong id.
const MANIFEST_SCHEMA: u32 = 1;
/// A project manifest is a tiny identity file. Anything bigger is treated as
/// accidental bloat or a hostile blob and skipped, so building an Agent Card can
/// never stall on (or allocate for) a huge file.
const MAX_MANIFEST_BYTES: u64 = 16 * 1024;

#[derive(Debug, Deserialize)]
struct ProjectManifest {
    /// Absent in manifests written before schema versioning existed; those are v1.
    #[serde(default = "default_manifest_schema")]
    schema: u32,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    capabilities: Vec<String>,
}

fn default_manifest_schema() -> u32 {
    MANIFEST_SCHEMA
}

/// Build the public project identity for one workspace.
pub async fn project_ref_for_workspace(workspace: &Path, is_default: bool) -> ProjectRef {
    let canonical = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let manifest = read_manifest(&canonical);

    let name = manifest
        .as_ref()
        .and_then(|m| m.name.as_deref())
        .filter(|name| valid_project_name(name))
        .map(str::to_string)
        .or_else(|| {
            canonical
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .filter(|name| valid_project_name(name))
        })
        .unwrap_or_else(|| "workspace".to_string());

    let remote = git_remote(&canonical).await;
    let derived_id = derived_id_from_remote(remote.as_deref(), &canonical);
    let id = match manifest
        .as_ref()
        .and_then(|m| m.id.as_deref())
        .filter(|id| valid_project_id(id))
    {
        Some(manifest_id) => {
            // A manifest that pins an id contradicting the git remote is stale
            // or spoofed. The override is documented behaviour, so it is kept,
            // but a wrong id routes selectors to the wrong repo, so make it
            // visible instead of silent. A machine without a portable remote has
            // no authoritative id to compare against, so it never warns.
            if remote.is_some() && manifest_id != derived_id {
                tracing::warn!(
                    manifest_id,
                    derived_id = %derived_id,
                    workspace = %canonical.display(),
                    "project manifest id differs from the git-remote-derived id; keeping the manifest id"
                );
            }
            manifest_id.to_string()
        }
        None => derived_id,
    };

    let capabilities = manifest
        .map(|m| {
            m.capabilities
                .into_iter()
                .map(|cap| cap.trim().to_string())
                .filter(|cap| !cap.is_empty() && cap.len() <= 64)
                .take(MAX_CAPABILITIES)
                .collect()
        })
        .unwrap_or_default();

    ProjectRef {
        name,
        id,
        capabilities,
        default: is_default,
    }
}

/// Read and validate the optional manifest. Every rejection path returns `None`
/// (falling back to git-derived identity) and logs why, so a malformed or
/// oversized manifest degrades instead of panicking or blocking card build.
fn read_manifest(workspace: &Path) -> Option<ProjectManifest> {
    let path = workspace.join(PROJECT_MANIFEST);
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => metadata,
        _ => return None,
    };
    if metadata.len() > MAX_MANIFEST_BYTES {
        warn_manifest_rejected(&path, metadata.len());
        return None;
    }
    // Read at most one byte over the limit so a file that grows between
    // `metadata` and the read (TOCTOU) can never be fully allocated, and a
    // hostile file cannot make this loop allocate gigabytes.
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "project manifest is unreadable; ignoring it"
            );
            return None;
        }
    };
    let mut bytes = Vec::new();
    if let Err(err) = file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes) {
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "project manifest is unreadable; ignoring it"
        );
        return None;
    }
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        warn_manifest_rejected(&path, bytes.len() as u64);
        return None;
    }
    let raw = match String::from_utf8(bytes) {
        Ok(raw) => raw,
        Err(_) => {
            tracing::warn!(
                path = %path.display(),
                "project manifest is not valid UTF-8; ignoring it"
            );
            return None;
        }
    };
    let manifest: ProjectManifest = match serde_json::from_str(&raw) {
        Ok(manifest) => manifest,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "project manifest is not valid JSON; ignoring it"
            );
            return None;
        }
    };
    if manifest.schema != MANIFEST_SCHEMA {
        tracing::warn!(
            path = %path.display(),
            schema = manifest.schema,
            supported = MANIFEST_SCHEMA,
            "project manifest declares an unsupported schema; ignoring it"
        );
        return None;
    }
    Some(manifest)
}

fn warn_manifest_rejected(path: &Path, bytes: u64) {
    tracing::warn!(
        path = %path.display(),
        bytes,
        limit = MAX_MANIFEST_BYTES,
        "project manifest is larger than the size limit; ignoring it"
    );
}

fn valid_project_name(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty()
        && name.len() <= MAX_PROJECT_NAME
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn valid_project_id(id: &str) -> bool {
    let id = id.trim();
    !id.is_empty()
        && id.len() <= MAX_PROJECT_ID
        && !id.starts_with('-')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
}

fn derived_id_from_remote(remote: Option<&str>, workspace: &Path) -> String {
    derived_id(remote, workspace, cfg!(windows))
}

/// Pure identity derivation. `fold_case` is passed in rather than read from the
/// platform so the Windows and macOS policies are both testable on either host;
/// `derived_id_from_remote` supplies the real platform choice.
fn derived_id(remote: Option<&str>, workspace: &Path, fold_case: bool) -> String {
    let source = match remote {
        Some(remote) => format!("remote:{}", normalize_remote(remote)),
        None => format!(
            "local:{}",
            normalize_local_identity_with(workspace, fold_case)
        ),
    };
    Uuid::new_v5(&Uuid::NAMESPACE_URL, source.as_bytes()).to_string()
}

/// Normalize a workspace path for the path-derived fallback id: strip the
/// Windows verbatim prefix, unify separators, drop trailing slashes and fold
/// case on Windows. Without this the same directory hashed differently depending
/// on how it was canonicalized, so one repo got several ids.
fn normalize_local_identity_with(workspace: &Path, fold_case: bool) -> String {
    let stripped = crate::security::strip_windows_verbatim_prefix(workspace);
    let text = stripped.to_string_lossy().replace('\\', "/");
    let text = text.trim_end_matches('/').to_string();
    if fold_case {
        text.to_ascii_lowercase()
    } else {
        text
    }
}

/// Opaque, stable handle for a served workspace. Derived from the canonical
/// path under its own `workspace:` domain, so it cannot be confused with a
/// project id and contains no path fragment. Callers that pass a canonical root
/// (as the catalog does) and callers that pass another spelling of it get the
/// same ref.
///
/// This is a v5 hash, not encryption: a guessable path can still be confirmed
/// by hashing the guess, so a ref is a handle, not a secret. A path that does
/// not exist falls back to its absolute form, so the ref never depends on the
/// caller's CWD.
pub fn workspace_ref(workspace: &Path) -> String {
    let canonical = std::fs::canonicalize(workspace)
        .or_else(|_| std::path::absolute(workspace))
        .unwrap_or_else(|_| workspace.to_path_buf());
    let source = format!(
        "workspace:{}",
        normalize_local_identity_with(&canonical, cfg!(windows))
    );
    Uuid::new_v5(&Uuid::NAMESPACE_URL, source.as_bytes()).to_string()
}

/// A remote is a portable identity only when it names another host. Machine-local
/// remotes (`D:\repos\x.git`, `/srv/git/x.git`, `file://...`) are not portable and
/// must not win over another node's real remote.
fn is_portable_remote(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() || value.starts_with('/') || value.starts_with('\\') {
        return false;
    }
    if value.starts_with('.') || value.starts_with("file://") {
        return false;
    }
    let bytes = value.as_bytes();
    !(bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/'))
}

/// Read a portable remote URL. Prefers `origin`, then the first portable remote,
/// so a repo whose remote is named e.g. `upstream`/`helium` still gets a stable,
/// host-derived project id instead of a machine-local path hash.
async fn git_remote(workspace: &Path) -> Option<String> {
    #[cfg(test)]
    test_hooks::note_git_remote();
    let output = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("git")
            .args(["-c", "core.fsmonitor=false"])
            .arg("-C")
            .arg(workspace)
            .args(["config", "--get-regexp", r"^remote\..*\.url$"])
            .stdin(std::process::Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut origin = None;
    let mut first = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let value = value.trim();
        if !is_portable_remote(value) {
            continue;
        }
        if key == "remote.origin.url" {
            origin = Some(value.to_string());
        } else if first.is_none() {
            first = Some(value.to_string());
        }
    }
    origin.or(first)
}

/// Normalize common git remote spellings into `host/path` so an SSH clone and
/// an HTTPS clone of the same repository share one project id.
pub fn normalize_remote(raw: &str) -> String {
    let mut value = raw.trim().trim_end_matches('/').to_string();
    for prefix in ["ssh://", "https://", "http://", "git://", "git+ssh://"] {
        if let Some(rest) = value.strip_prefix(prefix) {
            value = rest.to_string();
            break;
        }
    }
    // Drop an explicit user (`git@`, `user@`) without eating the scp-like host.
    if !value.contains("://")
        && let Some((head, tail)) = value.split_once('@')
        && !head.contains('/')
        && !head.contains(':')
    {
        value = tail.to_string();
    }
    // scp-like `host:org/repo` (leaving an explicit port such as `host:2222/p`).
    if let Some((host, path)) = value.split_once(':')
        && !host.contains('/')
        && !path.starts_with('/')
        && !path.starts_with(|c: char| c.is_ascii_digit())
        && !path.is_empty()
    {
        value = format!("{host}/{path}");
    }
    value
        .trim_end_matches(".git")
        .trim_end_matches('/')
        .to_string()
}

/// Canonical workspace roots plus their public project identity, deduplicated by
/// canonical path. This is the single source of truth for the Agent Card, the
/// selector resolver and the "not served" hint, so they can never disagree
/// about which roots exist.
fn canonical_roots(default_workspace: &Path, allowed: &[std::path::PathBuf]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for root in
        std::iter::once(default_workspace).chain(allowed.iter().map(std::path::PathBuf::as_path))
    {
        // Canonical roots are what the execution guard re-verifies before spawn;
        // returning a raw CLI path here would trip that guard on Windows.
        let root = crate::security::strip_windows_verbatim_prefix(
            &std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()),
        );
        if !roots
            .iter()
            .any(|existing| crate::security::path_within(&root, existing))
        {
            roots.push(root);
        }
    }
    roots
}

async fn build_catalog(roots: &[PathBuf]) -> Vec<(PathBuf, ProjectRef)> {
    let mut catalog = Vec::with_capacity(roots.len());
    for (index, root) in roots.iter().enumerate() {
        let project = project_ref_for_workspace(root, index == 0).await;
        catalog.push((root.clone(), project));
    }
    catalog
}

/// How long a built catalog may be reused. Long enough to collapse the N+2
/// `git config` spawns a card fetch plus a send would otherwise pay, short
/// enough that a changed remote URL shows up without a restart. A changed
/// `.a2a/project.json` (content fingerprint, see `manifest_stamps`) bypasses the
/// TTL and invalidates at once.
pub const DEFAULT_CATALOG_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManifestStamp {
    path: PathBuf,
    len: u64,
    /// FNV-1a of the manifest bytes; `0` when absent, unreadable or oversized.
    hash: u64,
}

#[derive(Debug, Clone)]
struct CachedCatalog {
    roots: Vec<PathBuf>,
    manifest_stamps: Vec<ManifestStamp>,
    built_at: Instant,
    catalog: Vec<(PathBuf, ProjectRef)>,
}

/// Shared project-catalog cache with TTL + single-flight + manifest
/// invalidation. Every card fetch, selector resolution and "not served" hint on
/// a node goes through one instance, so they always agree and a burst of
/// requests triggers one catalog build, not one per request.
pub struct ProjectCatalogCache {
    ttl: Duration,
    cached: RwLock<Option<CachedCatalog>>,
    build_lock: Mutex<()>,
    #[cfg(test)]
    builds: std::sync::atomic::AtomicUsize,
}

impl Default for ProjectCatalogCache {
    fn default() -> Self {
        Self::with_ttl(DEFAULT_CATALOG_TTL)
    }
}

impl ProjectCatalogCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            cached: RwLock::new(None),
            build_lock: Mutex::new(()),
            #[cfg(test)]
            builds: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub async fn catalog(
        &self,
        default_workspace: &Path,
        allowed: &[std::path::PathBuf],
    ) -> Vec<(PathBuf, ProjectRef)> {
        let roots = canonical_roots(default_workspace, allowed);
        let stamps = manifest_stamps(&roots);
        if let Some(catalog) = self.cached_if_fresh(&roots, &stamps).await {
            return catalog;
        }
        // Single flight: concurrent callers that all missed the cache wait here
        // and then reuse the build the winner published.
        let _building = self.build_lock.lock().await;
        // The catalog or a manifest may have changed while we waited.
        let stamps = manifest_stamps(&roots);
        if let Some(catalog) = self.cached_if_fresh(&roots, &stamps).await {
            return catalog;
        }
        let catalog = build_catalog(&roots).await;
        #[cfg(test)]
        self.builds
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.cached.write().await = Some(CachedCatalog {
            roots,
            manifest_stamps: stamps,
            built_at: Instant::now(),
            catalog: catalog.clone(),
        });
        catalog
    }

    async fn cached_if_fresh(
        &self,
        roots: &[PathBuf],
        stamps: &[ManifestStamp],
    ) -> Option<Vec<(PathBuf, ProjectRef)>> {
        let cached = self.cached.read().await;
        let cached = cached.as_ref()?;
        if cached.roots != roots || cached.manifest_stamps != stamps {
            return None;
        }
        if cached.built_at.elapsed() >= self.ttl {
            return None;
        }
        Some(cached.catalog.clone())
    }

    #[cfg(test)]
    fn builds(&self) -> usize {
        self.builds.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Content fingerprint `(len, fnv1a)` of `<root>/.a2a/project.json` for
/// pre-spawn TOCTOU verification and catalog cache invalidation. Hashing the
/// (capped) bytes rather than trusting mtime means an edit that keeps the same
/// size and a coarse or unchanged timestamp still invalidates immediately.
/// Oversized files are ignored by `read_manifest` anyway, so for them `(len, 0)`
/// is enough.
pub fn manifest_fingerprint(root: &Path) -> (u64, u64) {
    let path = root.join(PROJECT_MANIFEST);
    let len = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
    if len == 0 || len > MAX_MANIFEST_BYTES {
        return (len, 0);
    }
    match std::fs::read(&path) {
        Ok(bytes) if bytes.len() as u64 == len => (len, hash_manifest(&bytes)),
        _ => (len, 0),
    }
}

fn manifest_stamps(roots: &[PathBuf]) -> Vec<ManifestStamp> {
    roots
        .iter()
        .map(|root| {
            let path = root.join(PROJECT_MANIFEST);
            let (len, hash) = manifest_fingerprint(root);
            ManifestStamp { path, len, hash }
        })
        .collect()
}

/// FNV-1a over the manifest bytes. Not security-sensitive: it only answers
/// "did this file change since the cached catalog was built".
fn hash_manifest(bytes: &[u8]) -> u64 {
    fnv1a(bytes)
}

/// Stable fingerprint of a project catalog (`name` + `id` per entry), so a client
/// can tell whether the catalog it cached is stale. Contains no paths.
pub fn catalog_version(catalog: &[(PathBuf, ProjectRef)]) -> String {
    let mut source = Vec::new();
    for (_, project) in catalog {
        source.extend_from_slice(project.name.as_bytes());
        source.push(0);
        source.extend_from_slice(project.id.as_bytes());
        source.push(0);
    }
    format!("{:016x}", fnv1a(&source))
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Look up a workspace root in an already-built catalog. Returns `None` for a
/// path outside every catalog root (e.g. a `--workspace` subdirectory), so the
/// caller can fall back to a one-off name lookup.
pub fn project_name_in_catalog(catalog: &[(PathBuf, ProjectRef)], root: &Path) -> Option<String> {
    catalog
        .iter()
        .find(|(known, _)| {
            crate::security::path_within(known, root) && crate::security::path_within(root, known)
        })
        .map(|(_, project)| project.name.clone())
}

/// The one wording for a duplicated project selector, shared by the node and
/// both client paths so the message cannot drift.
pub fn ambiguous_selector_message(selector: &str, matches: usize) -> String {
    format!(
        "project selector `{selector}` is ambiguous on this node ({matches} workspaces advertise it); use the project id or an explicit workspace path"
    )
}

/// Why a selector could not resolve to exactly one workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorFailure {
    /// More than one workspace advertises this name.
    Ambiguous(usize),
    /// Neither a project name nor a project id.
    Invalid,
}

/// Resolve a selector (project name or id) against an already-built catalog,
/// keeping the failure typed so the server can attach a stable error code.
///
/// Names and ids must be unique; an ambiguous selector is an error rather than a
/// silent first-match, because first-match would route a task into the default
/// clone of a repo the caller did not choose.
pub fn resolve_selector_detailed(
    selector: &str,
    catalog: &[(PathBuf, ProjectRef)],
) -> Result<Option<(PathBuf, String)>, SelectorFailure> {
    let selector = selector.trim();
    if selector.is_empty() {
        return Ok(None);
    }
    let mut matches: Vec<&(PathBuf, ProjectRef)> = catalog
        .iter()
        .filter(|(_, project)| {
            project.name.eq_ignore_ascii_case(selector) || project.id == selector
        })
        .collect();
    match matches.len() {
        0 => {}
        1 => {
            let (root, project) = matches.remove(0);
            return Ok(Some((root.clone(), project.name.clone())));
        }
        count => return Err(SelectorFailure::Ambiguous(count)),
    }
    if selector.contains('@') || selector.contains('/') || selector.contains('\\') {
        return Err(SelectorFailure::Invalid);
    }
    Ok(None)
}

/// Resolve a selector (project name or id) against an already-built catalog.
/// Returns the **canonical** workspace root and the project name on success.
///
/// Test-only convenience wrapper: production code uses
/// [`resolve_selector_detailed`] so it can attach a stable `error.data.code`.
#[cfg(test)]
pub fn resolve_selector_in_catalog(
    selector: &str,
    catalog: &[(PathBuf, ProjectRef)],
) -> Result<Option<(PathBuf, String)>> {
    resolve_selector_detailed(selector, catalog).map_err(|failure| match failure {
        SelectorFailure::Ambiguous(count) => {
            anyhow::anyhow!("{}", ambiguous_selector_message(selector, count))
        }
        SelectorFailure::Invalid => {
            anyhow::anyhow!("project selector must be a project name or id")
        }
    })
}

#[cfg(test)]
mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static GIT_REMOTE_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    /// Count `git config` spawns on the current thread so cache tests can assert
    /// "observed once" instead of trusting wall-clock timing.
    pub(super) fn note_git_remote() {
        GIT_REMOTE_CALLS.with(|calls| calls.set(calls.get() + 1));
    }

    pub(super) fn reset_git_remote_calls() {
        GIT_REMOTE_CALLS.with(|calls| calls.set(0));
    }

    pub(super) fn git_remote_calls() -> usize {
        GIT_REMOTE_CALLS.with(Cell::get)
    }
}

#[cfg(test)]
pub(crate) fn git_remote_call_count() -> usize {
    test_hooks::git_remote_calls()
}

#[cfg(test)]
pub(crate) fn reset_git_remote_call_count() {
    test_hooks::reset_git_remote_calls();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_workspace() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("a2a_project_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn git(dir: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Uncached catalog, the reference the cache must match.
    async fn fresh_catalog(default: &Path, allowed: &[PathBuf]) -> Vec<(PathBuf, ProjectRef)> {
        build_catalog(&canonical_roots(default, allowed)).await
    }

    async fn resolve_fresh(
        selector: &str,
        default: &Path,
        allowed: &[PathBuf],
    ) -> Result<Option<(PathBuf, String)>> {
        resolve_selector_in_catalog(selector, &fresh_catalog(default, allowed).await)
    }

    #[tokio::test]
    async fn project_id_is_derived_from_remote_and_stable() {
        let dir = temp_workspace();
        git(&dir, &["init", "-q"]);
        git(
            &dir,
            &[
                "remote",
                "add",
                "origin",
                "git@github.com:acme/meta-engine.git",
            ],
        );

        let first = project_ref_for_workspace(&dir, true).await;
        let second = project_ref_for_workspace(&dir, false).await;
        assert_eq!(first.name, dir.file_name().unwrap().to_string_lossy());
        assert_eq!(first.id, second.id);
        assert!(first.default);
        assert!(!second.default);
        assert!(first.capabilities.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn manifest_overrides_name_id_and_capabilities() {
        let dir = temp_workspace();
        std::fs::create_dir_all(dir.join(".a2a")).unwrap();
        std::fs::write(
            dir.join(PROJECT_MANIFEST),
            r#"{"name":"meta-engine","id":"project-meta","capabilities":["go","react"]}"#,
        )
        .unwrap();

        let project = project_ref_for_workspace(&dir, true).await;
        assert_eq!(project.name, "meta-engine");
        assert_eq!(project.id, "project-meta");
        assert_eq!(project.capabilities, vec!["go", "react"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_normalization_equates_ssh_and_https() {
        assert_eq!(
            normalize_remote("git@github.com:acme/meta-engine.git"),
            "github.com/acme/meta-engine"
        );
        assert_eq!(
            normalize_remote("https://github.com/acme/meta-engine.git/"),
            "github.com/acme/meta-engine"
        );
        assert_eq!(
            normalize_remote("ssh://git@github.com/bizbox-asia/a2a.git"),
            "github.com/bizbox-asia/a2a"
        );
    }

    #[tokio::test]
    async fn project_selector_returns_canonical_root() {
        let base = temp_workspace();
        let default_ws = base.join("alpha");
        let other = base.join("meta-engine");
        std::fs::create_dir_all(&default_ws).unwrap();
        std::fs::create_dir_all(&other).unwrap();

        // A raw (non-canonical) allowlist entry is what a CLI flag usually looks
        // like; the execution guard canonicalizes, so the resolver must too.
        let allowed = vec![other.clone()];
        let found = resolve_fresh("meta-engine", &default_ws, &allowed)
            .await
            .unwrap()
            .expect("project must resolve");
        assert_eq!(found.1, "meta-engine");
        assert_eq!(
            crate::security::strip_windows_verbatim_prefix(
                &std::fs::canonicalize(&found.0).unwrap()
            ),
            found.0,
            "resolver must hand back an already-canonical path"
        );
        assert!(
            resolve_fresh("alpha", &default_ws, &allowed)
                .await
                .unwrap()
                .is_some(),
            "default workspace is addressable as a project"
        );
        assert!(
            resolve_fresh("missing", &default_ws, &allowed)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            resolve_fresh("../escape", &default_ws, &allowed)
                .await
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// B2: two workspaces advertising the same project name must be ambiguous,
    /// not a silent first-match that routes into the default clone.
    #[tokio::test]
    async fn duplicate_project_names_are_rejected_as_ambiguous() {
        let base = temp_workspace();
        let first = base.join("north").join("a2a");
        let second = base.join("south").join("a2a");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();

        let allowed = vec![second.clone()];
        let err = resolve_fresh("a2a", &first, &allowed)
            .await
            .expect_err("duplicate names must not resolve first-match");
        assert!(format!("{err:#}").contains("ambiguous"), "{err:#}");

        // An explicit workspace path is not a project selector; callers must use
        // `--workspace` (or the project id) for an unambiguous target.
        let resolved = resolve_fresh(&second.display().to_string(), &first, &allowed).await;
        assert!(resolved.is_err(), "path-shaped selectors are not projects");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// B5: the project id must derive from a remote regardless of its name, and
    /// must differ between different remotes (a constant-id regression would
    /// otherwise pass the stability test).
    #[tokio::test]
    async fn project_id_is_derived_from_any_remote_name() {
        let base = temp_workspace();
        let origin_clone = base.join("origin-clone");
        let helium_clone = base.join("helium-clone");
        std::fs::create_dir_all(&origin_clone).unwrap();
        std::fs::create_dir_all(&helium_clone).unwrap();
        git(&origin_clone, &["init", "-q"]);
        git(&helium_clone, &["init", "-q"]);
        git(
            &origin_clone,
            &[
                "remote",
                "add",
                "origin",
                "https://git.example.com/acme/app.git",
            ],
        );
        git(
            &helium_clone,
            &[
                "remote",
                "add",
                "helium",
                "git@git.example.com:acme/app.git",
            ],
        );

        let origin_id = project_ref_for_workspace(&origin_clone, false).await.id;
        let helium_id = project_ref_for_workspace(&helium_clone, false).await.id;
        assert_eq!(
            origin_id, helium_id,
            "same repo over HTTPS and SSH must share one id"
        );

        // A different repository must produce a different id.
        let other_clone = base.join("other-clone");
        std::fs::create_dir_all(&other_clone).unwrap();
        git(&other_clone, &["init", "-q"]);
        git(
            &other_clone,
            &[
                "remote",
                "add",
                "origin",
                "https://git.example.com/acme/other.git",
            ],
        );
        let other_id = project_ref_for_workspace(&other_clone, false).await.id;
        assert_ne!(origin_id, other_id, "different repos must not collide");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// B5: a machine-local remote (a path) is not a portable identity; the id
    /// must fall back to the normalized workspace key instead.
    #[tokio::test]
    async fn machine_local_remote_does_not_win_over_portable_identity() {
        assert!(!is_portable_remote(r"D:\repos\app.git"));
        assert!(!is_portable_remote("/srv/git/app.git"));
        assert!(!is_portable_remote("file:///srv/git/app.git"));
        assert!(is_portable_remote("git@github.com:acme/app.git"));
        assert!(is_portable_remote("https://github.com/acme/app.git"));
        assert!(is_portable_remote("ssh://git@git.example.com/acme/app.git"));
    }

    // ---------------------------------------------------------------------
    // T03 fixtures: identity must be identical across Windows/macOS and across
    // every remote spelling a node may have configured. No network access.
    // ---------------------------------------------------------------------

    /// Locked fixture ids. Changing the v5 namespace, the `remote:`/`local:`
    /// source prefix, or the normalization rules silently re-identifies every
    /// project on the mesh; these constants turn that into a failing test.
    #[test]
    fn project_id_fixtures_are_locked() {
        // The real repo, over the SSH/HTTPS spellings nodes actually configure.
        // (Re-locked when the project was renamed a2a-mesh -> a2a in v0.9.0.)
        for remote in [
            "git@github.com:bizbox-asia/a2a.git",
            "ssh://git@github.com/bizbox-asia/a2a.git",
            "https://github.com/bizbox-asia/a2a",
        ] {
            assert_eq!(
                derived_id_from_remote(Some(remote), Path::new("ignored")),
                "24e4f905-2dcd-52c8-b0f2-673e2135ff1a",
                "remote {remote} must map to the shipped project id"
            );
        }
        // A remote-derived id ignores the machine-local path entirely.
        assert_eq!(
            derived_id_from_remote(
                Some("git@git.example.com:acme/app.git"),
                Path::new(r"D:\work\repo")
            ),
            "c260ab93-949b-5219-9844-f623cb2ce18b"
        );
        // Both platform policies are locked here, so this test proves the macOS
        // behaviour even when it runs on Windows (and vice versa): a CI job on
        // either OS fails if the other OS's ids drift.
        assert_eq!(
            derived_id(None, Path::new(r"D:\work\repo"), true),
            "42553edc-b9f5-5cc7-a0c8-135dde104065",
            "Windows path fallback (case-folded)"
        );
        assert_eq!(
            derived_id(None, Path::new(r"D:\work\repo"), false),
            "d8d0edf3-2d91-54a3-aabe-88a1f168e130",
            "macOS path fallback (case preserved)"
        );
        assert_eq!(
            derived_id(None, Path::new("/Users/x/work/repo"), true),
            "5c8cda86-d652-5a8a-9db4-e39204bad697"
        );
        assert_eq!(
            derived_id(None, Path::new("/Users/x/work/repo"), false),
            "561674b3-48cf-53fd-b4cc-6b21863de835"
        );
        // The live wrapper must select the host's policy.
        assert_eq!(
            derived_id_from_remote(None, Path::new(r"D:\work\repo")),
            derived_id(None, Path::new(r"D:\work\repo"), cfg!(windows))
        );
        assert_eq!(
            normalize_local_identity_with(Path::new(r"\\?\D:\Work\Repo\"), true),
            "d:/work/repo"
        );
        assert_eq!(
            normalize_local_identity_with(Path::new(r"\\?\D:\Work\Repo\"), false),
            "D:/Work/Repo"
        );
    }

    /// The milestone gate: the same repo cloned to `D:\work\repo` on Windows
    /// and `/Users/x/work/repo` on macOS must advertise one project id.
    #[test]
    fn same_remote_shares_one_id_across_windows_and_macos_paths() {
        let remote = "git@git.example.com:acme/app.git";
        let windows = derived_id_from_remote(Some(remote), Path::new(r"D:\Work\Repo"));
        let macos = derived_id_from_remote(Some(remote), Path::new("/Users/x/work/repo"));
        let linux = derived_id_from_remote(Some(remote), Path::new("/srv/app"));
        assert_eq!(windows, macos);
        assert_eq!(windows, linux);
    }

    /// Every common spelling of one remote (SSH, HTTPS, scp-like, with/without
    /// `.git`, trailing slash) must normalize to the same id.
    #[test]
    fn remote_spellings_share_one_id() {
        let spellings = [
            "git@git.example.com:acme/app.git",
            "git@git.example.com:acme/app",
            "ssh://git@git.example.com/acme/app.git",
            "https://git.example.com/acme/app.git",
            "https://git.example.com/acme/app.git/",
            "git://git.example.com/acme/app",
        ];
        let expected = derived_id_from_remote(Some(spellings[0]), Path::new("/x"));
        for spelling in spellings {
            assert_eq!(
                derived_id_from_remote(Some(spelling), Path::new("/x")),
                expected,
                "spelling {spelling} must not fork the project id"
            );
        }
    }

    /// The git remote *name* is irrelevant: `origin`, `helium` and `upstream`
    /// pointing at one repo yield one id (and the locked fixture value).
    #[tokio::test]
    async fn remote_name_does_not_change_the_id() {
        let base = temp_workspace();
        let clones = [
            (
                "origin-clone",
                "origin",
                "https://git.example.com/acme/app.git",
            ),
            ("helium-clone", "helium", "git@git.example.com:acme/app.git"),
            (
                "upstream-clone",
                "upstream",
                "ssh://git@git.example.com/acme/app",
            ),
        ];
        let mut ids = Vec::new();
        for (folder, name, url) in clones {
            let dir = base.join(folder);
            std::fs::create_dir_all(&dir).unwrap();
            git(&dir, &["init", "-q"]);
            git(&dir, &["remote", "add", name, url]);
            ids.push(project_ref_for_workspace(&dir, false).await.id);
        }
        assert_eq!(ids[0], ids[1], "remote name must not fork the id");
        assert_eq!(ids[1], ids[2]);
        assert_eq!(ids[0], "c260ab93-949b-5219-9844-f623cb2ce18b");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// `origin` wins over another portable remote, so a node with both an
    /// app repo and a mirror does not flip identity depending on config order.
    #[tokio::test]
    async fn origin_wins_over_other_portable_remotes() {
        let dir = temp_workspace();
        git(&dir, &["init", "-q"]);
        git(
            &dir,
            &[
                "remote",
                "add",
                "origin",
                "https://git.example.com/acme/app.git",
            ],
        );
        git(
            &dir,
            &[
                "remote",
                "add",
                "mirror",
                "https://git.example.com/acme/other.git",
            ],
        );

        let project = project_ref_for_workspace(&dir, false).await;
        assert_eq!(project.id, "c260ab93-949b-5219-9844-f623cb2ce18b");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Different repositories (including siblings on one host) must not collide.
    #[test]
    fn different_repositories_do_not_collide() {
        let app = derived_id_from_remote(
            Some("https://git.example.com/acme/app.git"),
            Path::new("/x"),
        );
        let other = derived_id_from_remote(
            Some("https://git.example.com/acme/other.git"),
            Path::new("/x"),
        );
        let sibling = derived_id_from_remote(
            Some("https://git.example.com/acme/app-extra.git"),
            Path::new("/x"),
        );
        assert_ne!(app, other);
        assert_ne!(app, sibling);
        assert_eq!(other, "b2c0f904-8174-55ce-a693-cd569deef4b0");
    }

    /// The path fallback must normalize the Windows verbatim prefix, UNC form,
    /// separators and a trailing slash, so a path canonicalized differently
    /// does not produce a second identity for one directory.
    #[test]
    fn path_fallback_normalizes_verbatim_prefix_and_separators() {
        let drive = derived_id_from_remote(None, Path::new(r"D:\work\repo"));
        for equivalent in [
            Path::new(r"\\?\D:\work\repo"),
            Path::new(r"D:/work/repo"),
            Path::new(r"D:\work\repo\"),
            Path::new("D:/work/repo/"),
        ] {
            assert_eq!(
                derived_id_from_remote(None, equivalent),
                drive,
                "{equivalent:?} must normalize to the same id"
            );
        }

        let unc = derived_id_from_remote(None, Path::new(r"\\server\share\repo"));
        assert_eq!(
            derived_id_from_remote(None, Path::new(r"\\?\UNC\server\share\repo")),
            unc,
            "verbatim UNC prefix must not change the id"
        );

        let posix = derived_id_from_remote(None, Path::new("/Users/x/work/repo"));
        assert_eq!(
            derived_id_from_remote(None, Path::new("/Users/x/work/repo/")),
            posix
        );
    }

    /// Case folding is a platform fact: Windows ids are case-insensitive, POSIX
    /// ids are not. The test asserts the real behaviour on the host it runs on.
    #[test]
    fn path_fallback_case_handling_matches_the_platform() {
        let upper = derived_id_from_remote(None, Path::new(r"D:\Work\Repo"));
        let lower = derived_id_from_remote(None, Path::new(r"d:\work\repo"));
        if cfg!(windows) {
            assert_eq!(upper, lower, "Windows paths are case-insensitive");
        } else {
            assert_ne!(upper, lower, "POSIX paths are case-sensitive");
            assert_ne!(
                derived_id_from_remote(None, Path::new("/Users/X/Repo")),
                derived_id_from_remote(None, Path::new("/users/x/repo"))
            );
        }
    }

    /// Distinct directories must not share an id; a nested path is a different
    /// directory, not the same project.
    #[test]
    fn path_fallback_distinguishes_different_directories() {
        for (first, second) in [
            (r"D:\work\one", r"D:\work\two"),
            ("/Users/x/one", "/Users/x/two"),
            ("/srv/app", "/srv/app/sub"),
        ] {
            assert_ne!(
                derived_id_from_remote(None, Path::new(first)),
                derived_id_from_remote(None, Path::new(second)),
                "{first} and {second} must not collide"
            );
        }
    }

    /// Negative: without a portable remote the id is the normalized path, is
    /// stable across calls, and a machine-local remote does not change it.
    #[tokio::test]
    async fn repo_without_portable_remote_uses_normalized_path_identity() {
        let base = temp_workspace();
        let plain = base.join("plain");
        let with_local_remote = base.join("local-remote");
        for dir in [&plain, &with_local_remote] {
            std::fs::create_dir_all(dir).unwrap();
            git(dir, &["init", "-q"]);
        }
        // A `file://` remote names this machine only, so it is not identity.
        git(
            &with_local_remote,
            &["remote", "add", "origin", "file:///srv/git/self.git"],
        );

        let first = project_ref_for_workspace(&with_local_remote, false).await;
        let second = project_ref_for_workspace(&with_local_remote, false).await;
        assert_eq!(first.id, second.id, "path identity must be stable");
        assert_eq!(first.id.len(), 36);

        let canonical = std::fs::canonicalize(&with_local_remote).unwrap();
        assert_eq!(
            first.id,
            derived_id_from_remote(None, &canonical),
            "a machine-local remote must not contribute to the id"
        );

        let plain_project = project_ref_for_workspace(&plain, false).await;
        assert_ne!(
            plain_project.id, first.id,
            "two distinct directories must not share a path id"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Negative: a portable remote still wins when `origin` is machine-local,
    /// so a local mirror remote cannot pin identity to one host.
    #[tokio::test]
    async fn machine_local_origin_does_not_hide_a_portable_remote() {
        let dir = temp_workspace();
        git(&dir, &["init", "-q"]);
        git(
            &dir,
            &["remote", "add", "origin", "file:///srv/git/app.git"],
        );
        git(
            &dir,
            &[
                "remote",
                "add",
                "helium",
                "git@git.example.com:acme/app.git",
            ],
        );

        let project = project_ref_for_workspace(&dir, false).await;
        assert_eq!(project.id, "c260ab93-949b-5219-9844-f623cb2ce18b");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Workspace refs are opaque, stable and path-normalizing, and cannot be
    /// confused with a project id.
    #[test]
    fn workspace_ref_is_stable_opaque_and_normalized() {
        let plain = workspace_ref(Path::new(r"D:\work\repo"));
        assert_eq!(plain, workspace_ref(Path::new(r"D:\work\repo")));
        assert_eq!(plain.len(), 36, "ref is a uuid");
        assert!(
            !plain.contains("work"),
            "ref must not embed the path: {plain}"
        );
        assert!(
            !plain.contains(':') && !plain.contains('/') && !plain.contains('\\'),
            "ref must be opaque: {plain}"
        );
        for equivalent in [
            Path::new(r"\\?\D:\work\repo"),
            Path::new(r"D:/work/repo"),
            Path::new(r"D:\work\repo\"),
            Path::new("D:/work/repo/"),
        ] {
            assert_eq!(
                workspace_ref(equivalent),
                plain,
                "{equivalent:?} must map to one ref"
            );
        }
        assert_eq!(
            workspace_ref(Path::new(r"\\?\UNC\server\share\repo")),
            workspace_ref(Path::new(r"\\server\share\repo")),
            "verbatim UNC prefix must not change the ref"
        );
        assert_ne!(plain, workspace_ref(Path::new(r"D:\work\other")));
        assert_ne!(
            plain,
            derived_id_from_remote(None, Path::new(r"D:\work\repo")),
            "a workspace ref is not a project id"
        );

        let upper = workspace_ref(Path::new(r"D:\Work\Repo"));
        let lower = workspace_ref(Path::new(r"d:\work\repo"));
        if cfg!(windows) {
            assert_eq!(upper, lower, "Windows refs are case-insensitive");
        } else {
            assert_ne!(upper, lower, "POSIX refs are case-sensitive");
        }

        // A relative path must hash like its absolute form, so a ref never
        // depends on the caller's CWD (nonexistent path exercises the fallback).
        let missing = format!("a2a_ref_missing_{}", uuid::Uuid::new_v4().simple());
        let absolute = std::env::current_dir().unwrap().join(&missing);
        assert_eq!(
            workspace_ref(Path::new(&missing)),
            workspace_ref(&absolute),
            "relative input must not produce a CWD-dependent ref"
        );
    }

    #[test]
    fn catalog_version_is_stable_and_content_addressed() {
        let project = |name: &str, id: &str| ProjectRef {
            name: name.to_string(),
            id: id.to_string(),
            capabilities: Vec::new(),
            default: false,
        };
        let base = vec![(PathBuf::from("/a"), project("app", "id-1"))];
        assert_eq!(catalog_version(&base), catalog_version(&base.clone()));
        assert_eq!(catalog_version(&base).len(), 16);

        assert_ne!(
            catalog_version(&base),
            catalog_version(&[(PathBuf::from("/a"), project("app2", "id-1"))]),
            "a rename must change the version"
        );
        assert_ne!(
            catalog_version(&base),
            catalog_version(&[(PathBuf::from("/a"), project("app", "id-2"))]),
            "a different id must change the version"
        );
        // The version describes the catalog, not the machine: a clone mounted at
        // another path keeps the same version.
        assert_eq!(
            catalog_version(&base),
            catalog_version(&[(PathBuf::from("/b"), project("app", "id-1"))])
        );
        assert_eq!(catalog_version(&[]), catalog_version(&[]));
    }

    /// Minimal `MakeWriter` so a test can assert that a warning was actually
    /// emitted (the spoof/oversize paths must be observable, not silent).
    #[derive(Clone, Default)]
    struct LogBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = LogBuffer;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture_warnings() -> (LogBuffer, tracing::subscriber::DefaultGuard) {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        (buffer, guard)
    }

    fn log_text(buffer: &LogBuffer) -> String {
        String::from_utf8(buffer.0.lock().expect("log buffer").clone()).expect("utf-8 log")
    }

    fn write_manifest(workspace: &Path, body: &str) {
        std::fs::create_dir_all(workspace.join(".a2a")).unwrap();
        std::fs::write(workspace.join(PROJECT_MANIFEST), body).unwrap();
    }

    /// A manifest written before schema versioning has no `schema` field and
    /// must keep working as v1.
    #[tokio::test]
    async fn manifest_without_schema_field_is_treated_as_v1() {
        let dir = temp_workspace();
        write_manifest(
            &dir,
            r#"{"name":"legacy-app","capabilities":["go","react"]}"#,
        );

        let project = project_ref_for_workspace(&dir, true).await;
        assert_eq!(project.name, "legacy-app");
        assert_eq!(project.capabilities, vec!["go", "react"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Unknown fields are tolerated (forward-compat): a newer writer adding a
    /// field must not make an older node drop the whole manifest.
    #[tokio::test]
    async fn manifest_tolerates_unknown_fields() {
        let dir = temp_workspace();
        write_manifest(
            &dir,
            r#"{"name":"future-app","future":{"nested":true},"x-extra":[1,2,3]}"#,
        );

        let project = project_ref_for_workspace(&dir, true).await;
        assert_eq!(project.name, "future-app");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A newer schema is refused whole: name/id fall back to git, never a
    /// half-applied identity read with v1 semantics.
    #[tokio::test]
    async fn manifest_with_future_schema_is_ignored_with_warning() {
        let dir = temp_workspace();
        write_manifest(
            &dir,
            r#"{"schema":2,"name":"future-name","id":"future-id"}"#,
        );

        let (logs, _guard) = capture_warnings();
        let project = project_ref_for_workspace(&dir, true).await;

        assert_eq!(
            project.name,
            dir.file_name().unwrap().to_string_lossy(),
            "unsupported schema must fall back to the workspace name"
        );
        assert_ne!(project.id, "future-id");
        assert_eq!(project.id.len(), 36, "id must be a derived uuid");
        let text = log_text(&logs);
        assert!(
            text.contains("unsupported schema"),
            "expected a schema warning, got {text:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A 20 KiB manifest is valid JSON but must be skipped without parsing it
    /// into the card, with a size warning instead of a panic or a slow build.
    #[tokio::test]
    async fn oversized_manifest_is_ignored_with_warning() {
        let dir = temp_workspace();
        let padding = "x".repeat(20 * 1024);
        write_manifest(
            &dir,
            &format!(r#"{{"name":"exploded","id":"huge-id","padding":"{padding}"}}"#),
        );

        let (logs, _guard) = capture_warnings();
        let project = project_ref_for_workspace(&dir, true).await;

        assert_eq!(project.name, dir.file_name().unwrap().to_string_lossy());
        assert_ne!(project.id, "huge-id");
        let text = log_text(&logs);
        assert!(
            text.contains("larger than the size limit"),
            "expected a size warning, got {text:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An id that contradicts the git remote is kept (documented override) but
    /// must emit a warning, because a spoofed id silently misroutes selectors.
    #[tokio::test]
    async fn manifest_id_that_differs_from_remote_warns_and_is_kept() {
        let dir = temp_workspace();
        git(&dir, &["init", "-q"]);
        git(
            &dir,
            &[
                "remote",
                "add",
                "origin",
                "https://git.example.com/acme/app.git",
            ],
        );
        write_manifest(&dir, r#"{"id":"manually-pinned-id"}"#);

        let (logs, _guard) = capture_warnings();
        let project = project_ref_for_workspace(&dir, true).await;

        assert_eq!(project.id, "manually-pinned-id");
        let text = log_text(&logs);
        assert!(
            text.contains("differs from the git-remote-derived id"),
            "expected a spoof warning, got {text:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An id that matches the remote-derived id is the normal case and must not
    /// spam the log.
    #[tokio::test]
    async fn manifest_id_matching_the_remote_does_not_warn() {
        let dir = temp_workspace();
        git(&dir, &["init", "-q"]);
        git(
            &dir,
            &[
                "remote",
                "add",
                "origin",
                "https://git.example.com/acme/app.git",
            ],
        );
        let derived = derived_id_from_remote(Some("https://git.example.com/acme/app.git"), &dir);
        write_manifest(&dir, &format!(r#"{{"id":"{derived}"}}"#));

        let (logs, _guard) = capture_warnings();
        let project = project_ref_for_workspace(&dir, true).await;

        assert_eq!(project.id, derived);
        assert!(
            !log_text(&logs).contains("differs"),
            "matching id must stay silent"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Capabilities are trimmed, bounded to 32 entries, and over-long entries
    /// are dropped so a manifest cannot inflate the card.
    #[tokio::test]
    async fn manifest_capabilities_are_trimmed_and_capped() {
        let dir = temp_workspace();
        let mut caps: Vec<String> = (0..40).map(|i| format!("cap-{i}")).collect();
        caps.push(format!("  {}  ", "y".repeat(80)));
        caps.push("   ".to_string());
        let body = format!(
            r#"{{"capabilities":{}}}"#,
            serde_json::to_string(&caps).unwrap()
        );
        write_manifest(&dir, &body);

        let project = project_ref_for_workspace(&dir, true).await;
        assert_eq!(project.capabilities.len(), MAX_CAPABILITIES);
        assert!(
            project.capabilities.iter().all(|cap| cap.len() <= 64),
            "over-long capability must be dropped: {:?}",
            project.capabilities
        );
        assert!(project.capabilities.iter().all(|cap| cap == cap.trim()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Malformed JSON must degrade to the derived identity, not panic and not
    /// leave a partially-built ProjectRef, and the rejection must be observable.
    #[tokio::test]
    async fn malformed_manifest_falls_back_to_derived_identity() {
        let dir = temp_workspace();
        write_manifest(&dir, "{ this is not json");

        let (logs, _guard) = capture_warnings();
        let project = project_ref_for_workspace(&dir, true).await;
        assert_eq!(project.name, dir.file_name().unwrap().to_string_lossy());
        assert_eq!(project.id.len(), 36);
        let text = log_text(&logs);
        assert!(
            text.contains("not valid JSON"),
            "expected a JSON warning, got {text:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------------------------------------------------------------
    // Catalog cache (#4): TTL + single-flight + manifest invalidation.
    // ---------------------------------------------------------------------

    #[tokio::test]
    async fn catalog_cache_reuses_a_build_within_the_ttl() {
        let dir = temp_workspace();
        let cache = ProjectCatalogCache::with_ttl(Duration::from_secs(3600));
        test_hooks::reset_git_remote_calls();

        let mut first = cache.catalog(&dir, &[]).await;
        let spawns_after_first = test_hooks::git_remote_calls();
        // Mutating the returned value must not poison the cached entry.
        first[0].1.name = "tampered".to_string();

        let second = cache.catalog(&dir, &[]).await;
        let spawns_after_second = test_hooks::git_remote_calls();

        assert_eq!(cache.builds(), 1, "one build for two fetches");
        assert_eq!(spawns_after_first, 1, "one git config spawn per root");
        assert_eq!(
            spawns_after_second, spawns_after_first,
            "a cached catalog must not spawn git"
        );
        assert_eq!(second.len(), 1);
        assert_ne!(
            second[0].1.name, "tampered",
            "callers must get a fresh clone"
        );
        assert_eq!(second[0].1.name, dir.file_name().unwrap().to_string_lossy());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn catalog_cache_rebuilds_after_the_ttl_expires() {
        let dir = temp_workspace();
        // A zero TTL is always expired: every call must rebuild.
        let cache = ProjectCatalogCache::with_ttl(Duration::ZERO);
        test_hooks::reset_git_remote_calls();

        let _ = cache.catalog(&dir, &[]).await;
        let _ = cache.catalog(&dir, &[]).await;

        assert_eq!(cache.builds(), 2);
        assert_eq!(test_hooks::git_remote_calls(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Concurrent misses must collapse into one build (single flight), not N.
    #[tokio::test]
    async fn catalog_cache_is_single_flight() {
        let dir = temp_workspace();
        let cache = ProjectCatalogCache::with_ttl(Duration::from_secs(3600));
        test_hooks::reset_git_remote_calls();

        let (first, second) = tokio::join!(cache.catalog(&dir, &[]), cache.catalog(&dir, &[]));

        assert_eq!(first, second);
        assert_eq!(cache.builds(), 1, "concurrent misses must share one build");
        assert_eq!(
            test_hooks::git_remote_calls(),
            1,
            "one git config spawn total"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Editing the manifest must be visible on the next fetch, without waiting
    /// for the TTL and without a restart — even when the edit keeps the file the
    /// same size (content fingerprint, not mtime).
    #[tokio::test]
    async fn catalog_cache_invalidates_when_the_manifest_changes() {
        let dir = temp_workspace();
        write_manifest(&dir, r#"{"name":"alpha","capabilities":["go"]}"#);
        let cache = ProjectCatalogCache::with_ttl(Duration::from_secs(3600));

        let first = cache.catalog(&dir, &[]).await;
        assert_eq!(first[0].1.name, "alpha");
        assert_eq!(first[0].1.capabilities, vec!["go"]);
        let before = manifest_stamps(std::slice::from_ref(&dir));

        let manifest = dir.join(PROJECT_MANIFEST);
        // Same length as the previous content: only the fingerprint can catch it.
        std::fs::write(&manifest, r#"{"name":"bravo","capabilities":["go"]}"#).unwrap();
        let after = manifest_stamps(std::slice::from_ref(&dir));
        assert_eq!(before[0].len, after[0].len, "test must keep the size equal");
        assert_ne!(
            before[0].hash, after[0].hash,
            "a same-size edit must change the fingerprint"
        );

        let second = cache.catalog(&dir, &[]).await;
        assert_eq!(second[0].1.name, "bravo");
        assert_eq!(second[0].1.capabilities, vec!["go"]);
        assert_eq!(cache.builds(), 2);

        // Deleting the manifest also invalidates: identity returns to the path.
        std::fs::remove_file(&manifest).unwrap();
        let third = cache.catalog(&dir, &[]).await;
        assert_eq!(third[0].1.name, dir.file_name().unwrap().to_string_lossy());
        assert_eq!(cache.builds(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_fingerprint_is_content_addressed() {
        assert_eq!(hash_manifest(b"same"), hash_manifest(b"same"));
        assert_ne!(hash_manifest(b"alpha"), hash_manifest(b"bravo"));
        assert_ne!(hash_manifest(b""), hash_manifest(b" "));
    }

    /// Changing the allowed roots changes the cache key, even inside the TTL.
    #[tokio::test]
    async fn catalog_cache_rebuilds_when_the_roots_change() {
        let base = temp_workspace();
        let first_root = base.join("one");
        let second_root = base.join("two");
        std::fs::create_dir_all(&first_root).unwrap();
        std::fs::create_dir_all(&second_root).unwrap();
        let cache = ProjectCatalogCache::with_ttl(Duration::from_secs(3600));

        let single = cache.catalog(&first_root, &[]).await;
        assert_eq!(single.len(), 1);
        assert!(single[0].1.default);

        let both = cache.catalog(&first_root, &[second_root]).await;
        assert_eq!(both.len(), 2);
        assert!(both[0].1.default);
        assert!(!both[1].1.default);

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The cached catalog must serve selector resolution identically to a fresh
    /// one: same root, same name, same ambiguity/error behaviour.
    #[tokio::test]
    async fn cached_catalog_resolves_the_same_as_a_fresh_catalog() {
        let base = temp_workspace();
        let alpha = base.join("alpha");
        std::fs::create_dir_all(&alpha).unwrap();
        let cache = ProjectCatalogCache::with_ttl(Duration::from_secs(3600));

        let cached = cache.catalog(&alpha, &[]).await;
        let fresh = fresh_catalog(&alpha, &[]).await;
        assert_eq!(cached, fresh);

        let found = resolve_selector_in_catalog("alpha", &cached)
            .unwrap()
            .unwrap();
        assert_eq!(found.0, fresh[0].0);
        assert_eq!(found.1, "alpha");
        assert!(
            resolve_selector_in_catalog("missing", &cached)
                .unwrap()
                .is_none()
        );
        assert!(
            resolve_selector_in_catalog("../escape", &cached).is_err(),
            "path-shaped selectors stay rejected"
        );
        assert_eq!(
            project_name_in_catalog(&cached, &alpha).as_deref(),
            Some("alpha")
        );
        assert_eq!(
            project_name_in_catalog(&cached, &base.join("elsewhere")),
            None
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
