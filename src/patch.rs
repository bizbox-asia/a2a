use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Hard upper bound on a remote `git-diff` artifact (5 MiB).
pub const MAX_PATCH_BYTES: usize = 5 * 1024 * 1024;
/// Hard upper bound on distinct files touched by a single patch.
pub const MAX_PATCH_FILES: usize = 200;

#[derive(Debug, Clone, Default)]
pub struct PatchOptions {
    pub apply: bool,
    pub allow_dirty: bool,
    pub allow_binary: bool,
    pub allow_gitmodules: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PatchReport {
    pub agent_id: String,
    pub task_id: String,
    pub mode: String,
    pub applied: bool,
    pub files: Vec<String>,
    pub stat: String,
}

/// Extract the `git-diff` artifact text from a `tasks/get` JSON payload.
pub fn extract_git_diff_artifact(task: &Value) -> Result<String> {
    let artifacts = task
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("task has no artifacts"))?;
    let diff = artifacts
        .iter()
        .find(|a| a.get("name").and_then(Value::as_str) == Some("git-diff"))
        .and_then(|a| a.get("content").and_then(Value::as_str))
        .ok_or_else(|| anyhow!("task has no `git-diff` artifact"))?;
    if diff.trim().is_empty() {
        bail!("task `git-diff` artifact is empty");
    }
    Ok(diff.to_string())
}

/// Strip an optional UTF-8 BOM so `git apply` always receives raw UTF-8 stdin without BOM.
pub fn strip_utf8_bom(raw: &str) -> &str {
    raw.strip_prefix('\u{FEFF}').unwrap_or(raw)
}

/// Fail-closed pre-validator run BEFORE `git apply` ever sees the patch.
/// Returns the deduplicated, sorted list of validated relative repository paths.
pub fn validate_patch_text(
    diff: &str,
    repo_root: Option<&Path>,
    opts: &PatchOptions,
) -> Result<Vec<String>> {
    if diff.len() > MAX_PATCH_BYTES {
        bail!(
            "patch exceeds maximum size ({} bytes > {MAX_PATCH_BYTES} bytes)",
            diff.len()
        );
    }
    if diff.contains('\0') {
        bail!("patch contains NUL byte(s)");
    }
    let clean = strip_utf8_bom(diff);
    if clean.trim().is_empty() {
        bail!("patch is empty");
    }

    let mut files = BTreeSet::new();
    for line in clean.lines() {
        let trimmed = line.trim_end_matches('\r');

        if (trimmed == "GIT binary patch"
            || trimmed.starts_with("literal ")
            || trimmed.starts_with("delta "))
            && !opts.allow_binary
        {
            // `literal ` / `delta ` only appear inside binary patch sections, but checking
            // `GIT binary patch` is the primary marker; also guard standalone binary stanzas.
            if trimmed == "GIT binary patch" {
                bail!("binary patch rejected; pass --allow-binary to override");
            }
        }

        if is_symlink_mode_line(trimmed) {
            bail!("symlink-type mode patch entries are forbidden");
        }

        if let Some(rest) = trimmed.strip_prefix("diff --git ") {
            let (a_raw, b_raw) = split_diff_git_paths(rest)?;
            for (raw, prefix) in [(a_raw, "a/"), (b_raw, "b/")] {
                if let Some(rel) = normalize_patch_path(&raw, Some(prefix))? {
                    validate_rel_path(&rel, repo_root, opts)?;
                    files.insert(rel);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("--- ") {
            let raw = strip_diff_timestamp_tab(rest);
            if let Some(rel) = normalize_patch_path(&raw, Some("a/"))? {
                validate_rel_path(&rel, repo_root, opts)?;
                files.insert(rel);
            }
        } else if let Some(rest) = trimmed.strip_prefix("+++ ") {
            let raw = strip_diff_timestamp_tab(rest);
            if let Some(rel) = normalize_patch_path(&raw, Some("b/"))? {
                validate_rel_path(&rel, repo_root, opts)?;
                files.insert(rel);
            }
        } else {
            for kw in ["rename from ", "rename to ", "copy from ", "copy to "] {
                if let Some(rest) = trimmed.strip_prefix(kw) {
                    let raw = unquote_git_path(rest.trim())?;
                    if let Some(rel) = normalize_patch_path(&raw, None)? {
                        validate_rel_path(&rel, repo_root, opts)?;
                        files.insert(rel);
                    }
                }
            }
        }
    }

    if files.is_empty() {
        bail!("patch contains no valid file headers");
    }
    if files.len() > MAX_PATCH_FILES {
        bail!(
            "patch touches {} files (max {MAX_PATCH_FILES})",
            files.len()
        );
    }

    Ok(files.into_iter().collect())
}

/// Parse a git file mode the way git does: octal, tolerating a leading `+`
/// (git accepts `+120000`) and leading zeros (`0120000`).
fn parse_git_mode(raw: &str) -> Option<u32> {
    let trimmed = raw.trim().trim_start_matches('+');
    if trimmed.is_empty() || !trimmed.chars().all(|c| matches!(c, '0'..='7')) {
        return None;
    }
    u32::from_str_radix(trimmed, 8).ok()
}

/// True when the mode's file-type bits are the symlink type (`0120000`).
fn is_symlink_mode(raw: &str) -> bool {
    parse_git_mode(raw).is_some_and(|mode| mode & 0o170000 == 0o120000)
}

fn is_symlink_mode_line(line: &str) -> bool {
    for prefix in [
        "new file mode ",
        "deleted file mode ",
        "old mode ",
        "new mode ",
    ] {
        if let Some(mode) = line.strip_prefix(prefix)
            && is_symlink_mode(mode)
        {
            return true;
        }
    }
    if let Some(rest) = line.strip_prefix("index ") {
        // `index <old>..<new> <mode>`; the mode is optional and may carry
        // trailing whitespace.
        if let Some((_, mode)) = rest.trim_end().rsplit_once(' ') {
            return is_symlink_mode(mode.trim());
        }
    }
    false
}

fn strip_diff_timestamp_tab(rest: &str) -> String {
    let trimmed = rest.trim_end();
    // Unified diffs from some tools append `\t<timestamp>`; C-quoted paths never contain raw tabs.
    trimmed.split('\t').next().unwrap_or(trimmed).to_string()
}

fn split_diff_git_paths(rest: &str) -> Result<(String, String)> {
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    let (first, next_idx) = parse_one_git_token(rest, i)?;
    let mut j = next_idx;
    while j < bytes.len() && bytes[j] == b' ' {
        j += 1;
    }
    let (second, _) = parse_one_git_token(rest, j)?;
    Ok((first, second))
}

fn parse_one_git_token(s: &str, start: usize) -> Result<(String, usize)> {
    if start >= s.len() {
        bail!("malformed `diff --git` header: missing path");
    }
    let slice = &s[start..];
    if slice.starts_with('"') {
        let mut escaped = false;
        for (idx, ch) in slice.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                let quoted = &slice[..=idx];
                return Ok((unquote_git_path(quoted)?, start + idx + 1));
            }
        }
        bail!("unterminated quoted path in diff header");
    }
    match slice.find(' ') {
        Some(pos) => Ok((slice[..pos].to_string(), start + pos)),
        None => Ok((slice.to_string(), s.len())),
    }
}

fn unquote_git_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
        return Ok(trimmed.to_string());
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut bytes = Vec::with_capacity(inner.len());
    let raw_bytes = inner.as_bytes();
    let mut i = 0;
    while i < raw_bytes.len() {
        if raw_bytes[i] != b'\\' {
            bytes.push(raw_bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= raw_bytes.len() {
            bail!("dangling escape in quoted diff path");
        }
        match raw_bytes[i] {
            b'\\' => {
                bytes.push(b'\\');
                i += 1;
            }
            b'"' => {
                bytes.push(b'"');
                i += 1;
            }
            b'n' => {
                bytes.push(b'\n');
                i += 1;
            }
            b'r' => {
                bytes.push(b'\r');
                i += 1;
            }
            b't' => {
                bytes.push(b'\t');
                i += 1;
            }
            b'0'..=b'3' if i + 2 < raw_bytes.len() => {
                let oct = std::str::from_utf8(&raw_bytes[i..i + 3])
                    .ok()
                    .and_then(|s| u8::from_str_radix(s, 8).ok())
                    .ok_or_else(|| anyhow!("invalid octal escape in quoted diff path"))?;
                bytes.push(oct);
                i += 3;
            }
            other => {
                bytes.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(bytes).context("non-UTF-8 quoted path in diff header")
}

fn normalize_patch_path(raw: &str, expected_prefix: Option<&str>) -> Result<Option<String>> {
    let unquoted = unquote_git_path(raw)?;
    if unquoted == "/dev/null" {
        return Ok(None);
    }
    if unquoted.contains('\0') {
        bail!("diff path contains NUL byte");
    }
    let stripped = match expected_prefix {
        Some(pfx) => unquoted.strip_prefix(pfx).unwrap_or(&unquoted),
        None => &unquoted,
    };
    Ok(Some(stripped.to_string()))
}

fn validate_rel_path(rel: &str, repo_root: Option<&Path>, opts: &PatchOptions) -> Result<()> {
    if rel.is_empty() {
        bail!("empty path in diff header");
    }
    if rel.contains('\\') {
        bail!("backslash is forbidden in patch path: `{rel}`");
    }
    if rel.starts_with('/') {
        bail!("absolute path is forbidden in patch: `{rel}`");
    }
    let b = rel.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        bail!("Windows drive prefix is forbidden in patch: `{rel}`");
    }
    if rel.chars().any(|c| c.is_control()) {
        bail!("control character is forbidden in patch path: `{rel}`");
    }

    let mut segments = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("unsafe path segment `{seg}` in patch path: `{rel}`");
        }
        // Windows ignores trailing dots and spaces on filenames (`.git.` / `.git `).
        let canonical_seg = seg.trim_end_matches(['.', ' ']).to_ascii_lowercase();
        if canonical_seg == ".git" {
            bail!("patch targeting `.git` metadata is forbidden: `{rel}`");
        }
        if canonical_seg == ".gitmodules" && !opts.allow_gitmodules {
            bail!("`.gitmodules` patch rejected; pass --allow-gitmodules to override");
        }
        segments.push(seg);
    }

    if let Some(root) = repo_root {
        let mut cur = root.to_path_buf();
        for seg in segments {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "on-disk symlink along patch path is forbidden: `{}`",
                            cur.display()
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => {
                    return Err(err).with_context(|| format!("failed to stat `{}`", cur.display()));
                }
            }
        }
    }

    Ok(())
}

/// Resolve the git repository root for `cwd` with `core.fsmonitor=false`.
pub fn resolve_git_repo_root(cwd: &Path) -> Result<PathBuf> {
    let out = Command::new("git")
        .args(["-c", "core.fsmonitor=false", "rev-parse", "--show-toplevel"])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .output()
        .context("failed to run `git rev-parse --show-toplevel`")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!(
            "current directory `{}` is not a git repository: {}",
            cwd.display(),
            err.trim()
        );
    }
    let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(PathBuf::from(root))
}

fn run_git_apply_stdin(repo_root: &Path, args: &[&str], clean_diff: &str) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.arg("-c").arg("core.fsmonitor=false");
    cmd.args(args)
        .current_dir(repo_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `git {}`", args.join(" ")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(clean_diff.as_bytes())
            .context("failed to pipe patch into `git apply` stdin")?;
    }
    let output = child
        .wait_with_output()
        .context("failed waiting for `git apply`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!("`git {}` failed: {}", args.join(" "), stderr);
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Validate and either check (`--check`, default) or apply (`--apply`) `diff` in `cwd`.
pub fn check_or_apply_patch(
    agent_id: &str,
    task_id: &str,
    diff: &str,
    cwd: &Path,
    opts: &PatchOptions,
) -> Result<PatchReport> {
    let repo_root = resolve_git_repo_root(cwd)?;
    let files = validate_patch_text(diff, Some(&repo_root), opts)?;
    let clean = strip_utf8_bom(diff);

    if opts.apply && !opts.allow_dirty {
        let status = Command::new("git")
            .args(["-c", "core.fsmonitor=false", "status", "--porcelain"])
            .current_dir(&repo_root)
            .stdin(Stdio::null())
            .output()
            .context("failed to check `git status --porcelain`")?;
        if !status.status.success() {
            bail!("`git status --porcelain` failed");
        }
        if !String::from_utf8_lossy(&status.stdout).trim().is_empty() {
            bail!("local working tree is dirty; commit/stash changes or pass --allow-dirty");
        }
    }

    let stat = run_git_apply_stdin(&repo_root, &["apply", "--stat", "-"], clean)?;
    run_git_apply_stdin(&repo_root, &["apply", "--check", "-"], clean)?;

    if opts.apply {
        run_git_apply_stdin(&repo_root, &["apply", "-"], clean)?;
    }

    Ok(PatchReport {
        agent_id: agent_id.to_string(),
        task_id: task_id.to_string(),
        mode: if opts.apply { "apply" } else { "check" }.to_string(),
        applied: opts.apply,
        files,
        stat,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_diff(path: &str) -> String {
        format!(
            "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-old\n+new\n"
        )
    }

    #[test]
    fn validate_patch_rejects_all_adversarial_payload_classes() {
        let opts = PatchOptions::default();

        // 1. Path traversal `..`
        assert!(validate_patch_text(&sample_diff("../escape.txt"), None, &opts).is_err());
        assert!(validate_patch_text(&sample_diff("src/../../escape.txt"), None, &opts).is_err());

        // 2. Leading `/` or `\` and embedded backslashes
        assert!(
            validate_patch_text(
                "diff --git /etc/passwd /etc/passwd\n--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
                None,
                &opts
            )
            .is_err()
        );
        assert!(validate_patch_text(&sample_diff(r"src\evil.rs"), None, &opts).is_err());

        // 3. Windows drive letters
        assert!(validate_patch_text(&sample_diff("C:/Windows/win.ini"), None, &opts).is_err());
        assert!(validate_patch_text(&sample_diff("d:foo.txt"), None, &opts).is_err());

        // 4. NUL byte
        let nul_diff = format!("{}\0", sample_diff("src/lib.rs"));
        assert!(validate_patch_text(&nul_diff, None, &opts).is_err());

        // 5. `.git` metadata (case-insensitive + trailing dots/spaces)
        for git_path in [
            ".git/config",
            ".GIT/hooks/pre-commit",
            ".git./hooks/post-checkout",
            "sub/.git /HEAD",
        ] {
            assert!(
                validate_patch_text(&sample_diff(git_path), None, &opts).is_err(),
                "must reject {git_path}"
            );
        }

        // 6. `.gitmodules` rejected by default, allowed with --allow-gitmodules
        let gm_diff = sample_diff(".gitmodules");
        assert!(validate_patch_text(&gm_diff, None, &opts).is_err());
        let allow_gm = PatchOptions {
            allow_gitmodules: true,
            ..Default::default()
        };
        assert_eq!(
            validate_patch_text(&gm_diff, None, &allow_gm).unwrap(),
            vec![".gitmodules"]
        );

        // 7. Symlink modes, however git spells them (octal with leading 0 or +).
        for mode in ["120000", "0120000", "+120000", "120755"] {
            for header in [
                format!("new file mode {mode}"),
                format!("deleted file mode {mode}"),
                format!("old mode {mode}"),
                format!("new mode {mode}"),
                format!("index 0000000..1234567 {mode}"),
            ] {
                let sym_diff = format!(
                    "diff --git a/link b/link\n{header}\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n"
                );
                assert!(
                    validate_patch_text(&sym_diff, None, &opts).is_err(),
                    "must reject symlink header `{header}`"
                );
            }
        }
        // Regular file modes are still accepted (the mode alone must not trip the guard).
        for mode in ["100644", "100755"] {
            let ok_diff = format!(
                "diff --git a/ok.txt b/ok.txt\nnew file mode {mode}\nindex 0000000..1234567 {mode}\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1 @@\n+hello\n"
            );
            assert_eq!(
                validate_patch_text(&ok_diff, None, &opts).unwrap(),
                vec!["ok.txt"],
                "regular mode {mode} must be accepted"
            );
        }

        // 8. `GIT binary patch` rejected by default, allowed with --allow-binary
        let bin_diff =
            "diff --git a/img.png b/img.png\nGIT binary patch\nliteral 0\nHcmV?d00001\n\n";
        assert!(validate_patch_text(bin_diff, None, &opts).is_err());
        let allow_bin = PatchOptions {
            allow_binary: true,
            ..Default::default()
        };
        assert_eq!(
            validate_patch_text(bin_diff, None, &allow_bin).unwrap(),
            vec!["img.png"]
        );

        // 9. Size cap (> 5 MiB)
        let huge = format!(
            "diff --git a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -1 +1 @@\n+{}\n",
            "x".repeat(MAX_PATCH_BYTES)
        );
        assert!(validate_patch_text(&huge, None, &opts).is_err());

        // 10. File count cap (> 200 files)
        let mut many = String::new();
        for i in 0..=MAX_PATCH_FILES {
            many.push_str(&sample_diff(&format!("f{i}.txt")));
        }
        assert!(validate_patch_text(&many, None, &opts).is_err());
    }

    #[test]
    fn check_and_apply_patch_works_on_clean_repo_and_blocks_dirty_tree() {
        let dir =
            std::env::temp_dir().join(format!("a2a-patch-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        let run_git = |args: &[&str]| {
            let st = Command::new("git")
                .args(args)
                .current_dir(&dir)
                .status()
                .expect("git");
            assert!(st.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test"]);
        std::fs::write(dir.join("hello.txt"), "hello\n").unwrap();
        run_git(&["add", "hello.txt"]);
        run_git(&["commit", "-q", "-m", "init"]);

        let diff = "diff --git a/hello.txt b/hello.txt\nindex ce01362..94954ab 100644\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+world\n";

        // 1. Default --check leaves working tree untouched.
        let chk = check_or_apply_patch("agent-1", "t-1", diff, &dir, &PatchOptions::default())
            .expect("check must succeed");
        assert!(!chk.applied);
        assert_eq!(chk.files, vec!["hello.txt"]);
        assert_eq!(
            std::fs::read_to_string(dir.join("hello.txt")).unwrap(),
            "hello\n"
        );

        // 2. Dirty working tree blocks --apply unless --allow-dirty.
        std::fs::write(dir.join("untracked.txt"), "dirty").unwrap();
        let dirty_err = check_or_apply_patch(
            "agent-1",
            "t-1",
            diff,
            &dir,
            &PatchOptions {
                apply: true,
                ..Default::default()
            },
        )
        .expect_err("dirty tree must block apply");
        assert!(format!("{dirty_err:#}").contains("dirty"));
        std::fs::remove_file(dir.join("untracked.txt")).unwrap();

        // 3. Clean --apply updates file cleanly.
        let app = check_or_apply_patch(
            "agent-1",
            "t-1",
            diff,
            &dir,
            &PatchOptions {
                apply: true,
                ..Default::default()
            },
        )
        .expect("clean apply must succeed");
        assert!(app.applied);
        assert_eq!(
            std::fs::read_to_string(dir.join("hello.txt"))
                .unwrap()
                .replace("\r\n", "\n"),
            "world\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
