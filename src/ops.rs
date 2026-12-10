use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn sanitize_stem(name: &str) -> String {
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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

pub fn current_uid() -> String {
    #[cfg(unix)]
    {
        if let Ok(output) = Command::new("id").arg("-u").output()
            && output.status.success()
        {
            let uid = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !uid.is_empty() {
                return uid;
            }
        }
        "0".to_string()
    }
    #[cfg(not(unix))]
    {
        "0".to_string()
    }
}

/// Kill the `serve --name <stem>` process a Windows launcher detached.
///
/// The generated launcher uses `Start-Process` and exits immediately, so the
/// scheduled-task instance no longer owns the worker; `schtasks /End` is a no-op
/// for it. Without this step `service stop/restart` leaves the old node running
/// and starts a second one.
fn windows_stop_node(stem: &str) -> Vec<String> {
    let script = format!(
        "$procs = Get-CimInstance Win32_Process | Where-Object {{ $_.ProcessId -ne $PID -and $_.Name -like 'a2a*' -and $_.CommandLine -match '\\bserve\\b' -and $_.CommandLine -match '--name\\s+{}(?:\\s|$)' }}; foreach ($p in $procs) {{ taskkill /PID $p.ProcessId 2>$null | Out-Null; Wait-Process -Id $p.ProcessId -Timeout 30 -ErrorAction SilentlyContinue; if (Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue) {{ Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }} }}",
        stem.replace('\'', "''")
    );
    vec![
        "powershell".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-Command".into(),
        script,
    ]
}

pub fn service_control_plan(
    os: &str,
    action: &str,
    stem: &str,
    service_path: &Path,
) -> Vec<Vec<String>> {
    let stem = sanitize_stem(stem);
    let path = service_path.display().to_string();
    match (os, action) {
        ("macos", _) => {
            let label = format!("com.a2a.{stem}");
            match action {
                "install" => vec![vec![
                    "launchctl".into(),
                    "bootstrap".into(),
                    "gui/<uid>".into(),
                    path,
                ]],
                "uninstall" => vec![vec![
                    "launchctl".into(),
                    "bootout".into(),
                    format!("gui/<uid>/{label}"),
                ]],
                "status" => vec![vec![
                    "launchctl".into(),
                    "print".into(),
                    format!("gui/<uid>/{label}"),
                ]],
                "start" => vec![
                    vec![
                        "launchctl".into(),
                        "bootstrap".into(),
                        "gui/<uid>".into(),
                        path,
                    ],
                    vec![
                        "launchctl".into(),
                        "kickstart".into(),
                        format!("gui/<uid>/{label}"),
                    ],
                ],
                "stop" => vec![vec![
                    "launchctl".into(),
                    "bootout".into(),
                    format!("gui/<uid>/{label}"),
                ]],
                "restart" => vec![vec![
                    "launchctl".into(),
                    "kickstart".into(),
                    "-k".into(),
                    format!("gui/<uid>/{label}"),
                ]],
                _ => Vec::new(),
            }
        }
        ("linux", _) => {
            let unit = format!("a2a-{stem}.service");
            match action {
                "install" => vec![
                    vec!["systemctl".into(), "--user".into(), "daemon-reload".into()],
                    vec![
                        "systemctl".into(),
                        "--user".into(),
                        "enable".into(),
                        "--now".into(),
                        unit,
                    ],
                ],
                "uninstall" => vec![
                    vec![
                        "systemctl".into(),
                        "--user".into(),
                        "disable".into(),
                        "--now".into(),
                        unit,
                    ],
                    vec!["systemctl".into(), "--user".into(), "daemon-reload".into()],
                ],
                "status" => vec![vec![
                    "systemctl".into(),
                    "--user".into(),
                    "status".into(),
                    unit,
                ]],
                "start" => vec![vec![
                    "systemctl".into(),
                    "--user".into(),
                    "start".into(),
                    unit,
                ]],
                "stop" => vec![vec![
                    "systemctl".into(),
                    "--user".into(),
                    "stop".into(),
                    unit,
                ]],
                "restart" => vec![vec![
                    "systemctl".into(),
                    "--user".into(),
                    "restart".into(),
                    unit,
                ]],
                _ => Vec::new(),
            }
        }
        ("windows", _) => {
            let task = format!("a2a-{stem}");
            match action {
                "install" => vec![vec![
                    "schtasks".into(),
                    "/Create".into(),
                    "/F".into(),
                    "/RL".into(),
                    "LIMITED".into(),
                    "/SC".into(),
                    "ONLOGON".into(),
                    "/TN".into(),
                    task,
                    "/TR".into(),
                    format!("powershell -NoProfile -WindowStyle Hidden -File \"{path}\""),
                ]],
                "uninstall" => vec![vec![
                    "schtasks".into(),
                    "/Delete".into(),
                    "/F".into(),
                    "/TN".into(),
                    task,
                ]],
                "status" => vec![vec!["schtasks".into(), "/Query".into(), "/TN".into(), task]],
                "start" => vec![vec!["schtasks".into(), "/Run".into(), "/TN".into(), task]],
                // The launcher starts `serve` with Start-Process and exits, so the
                // scheduled task instance is already gone and `/End` cannot stop the
                // detached worker. Kill the actual node process first, otherwise a
                // stop/restart spawns a second `serve` on the same identity.
                "stop" => vec![
                    windows_stop_node(&stem),
                    vec!["schtasks".into(), "/End".into(), "/TN".into(), task],
                ],
                "restart" => vec![
                    windows_stop_node(&stem),
                    vec!["schtasks".into(), "/End".into(), "/TN".into(), task.clone()],
                    vec!["schtasks".into(), "/Run".into(), "/TN".into(), task],
                ],
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

pub fn execute_service_plan(plan: &[Vec<String>]) -> Vec<Value> {
    let uid = current_uid();
    plan.iter()
        .map(|command| {
            let resolved: Vec<String> = command
                .iter()
                .map(|arg| arg.replace("<uid>", &uid))
                .collect();
            let display = resolved.join(" ");
            let output = Command::new(&resolved[0]).args(&resolved[1..]).output();
            match output {
                Ok(output) => json!({
                    "command": display,
                    "ok": output.status.success(),
                    "status": output.status.code(),
                    "stdout": String::from_utf8_lossy(&output.stdout).trim(),
                    "stderr": String::from_utf8_lossy(&output.stderr).trim(),
                }),
                Err(err) => json!({
                    "command": display,
                    "ok": false,
                    "error": format!("{err:#}"),
                }),
            }
        })
        .collect()
}

pub fn restart_service(stem: &str, service_path: &Path) -> Vec<Value> {
    let plan = service_control_plan(std::env::consts::OS, "restart", stem, service_path);
    execute_service_plan(&plan)
}

#[derive(Debug)]
pub struct ReplaceOutcome {
    pub applied: bool,
    pub backup: Option<PathBuf>,
    pub plan: Vec<String>,
}

fn backup_prefix(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_os_string();
    name.push(".bak.");
    PathBuf::from(name)
}

fn clean_stale_backups(target: &Path) {
    let Some(parent) = target.parent() else {
        return;
    };
    let Some(file_name) = target.file_name() else {
        return;
    };
    let prefix = format!("{}.bak.", file_name.to_string_lossy());
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(&prefix) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(unix)]
fn copy_with_mode(source: &Path, destination: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::copy(source, destination)
        .with_context(|| format!("Failed to copy {}", source.display()))?;
    let mut permissions = std::fs::metadata(destination)?.permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(destination, permissions)?;
    Ok(())
}

pub fn replace_binary<F>(
    target: &Path,
    candidate: &Path,
    dry_run: bool,
    verify: F,
) -> Result<ReplaceOutcome>
where
    F: Fn(&Path) -> Result<()>,
{
    if !candidate.is_file() {
        bail!("Candidate binary not found: {}", candidate.display());
    }

    // Renaming/copying the running binary onto itself destroys it on Windows and
    // is a no-op elsewhere; catch it before any filesystem work.
    let same_file = match (
        std::fs::canonicalize(target),
        std::fs::canonicalize(candidate),
    ) {
        (Ok(target), Ok(candidate)) => target == candidate,
        _ => false,
    };
    if same_file {
        // `--dry-run` must predict the real outcome, including this refusal,
        // instead of reporting a success-looking "nothing to do".
        bail!(
            "candidate is the installed binary itself ({}); pass --from-repo, or a different --from-binary path",
            target.display()
        );
    }

    verify(candidate).with_context(|| {
        format!(
            "Candidate binary failed version verification: {}",
            candidate.display()
        )
    })?;

    let timestamp = now_secs();
    let mut backup_name = backup_prefix(target).as_os_str().to_os_string();
    backup_name.push(timestamp.to_string());
    let backup = PathBuf::from(backup_name);
    let plan = vec![
        format!("verify candidate {}", candidate.display()),
        format!("clean stale {}.bak.*", target.display()),
        format!("backup {} -> {}", target.display(), backup.display()),
        format!("copy {} -> {}", candidate.display(), target.display()),
        format!("verify new {}", target.display()),
    ];

    if dry_run {
        return Ok(ReplaceOutcome {
            applied: false,
            backup: None,
            plan,
        });
    }

    clean_stale_backups(target);

    #[cfg(windows)]
    {
        let had_target = target.exists();
        if had_target {
            std::fs::rename(target, &backup)
                .with_context(|| format!("Failed to back up {}", target.display()))?;
        }
        let applied = std::fs::copy(candidate, target)
            .with_context(|| format!("Failed to copy {}", candidate.display()));
        if let Err(copy_err) = applied {
            if had_target {
                let _ = std::fs::rename(&backup, target);
            }
            return Err(copy_err);
        }
        if let Err(verify_err) = verify(target) {
            let _ = std::fs::remove_file(target);
            if had_target {
                let _ = std::fs::rename(&backup, target);
            }
            return Err(anyhow!(
                "New binary failed verification, rolled back: {verify_err:#}"
            ));
        }
        Ok(ReplaceOutcome {
            applied: true,
            backup: had_target.then_some(backup),
            plan,
        })
    }

    #[cfg(unix)]
    {
        let mut tmp_name = target.as_os_str().to_os_string();
        tmp_name.push(format!(".new.{}", std::process::id()));
        let tmp = PathBuf::from(tmp_name);
        let copy_result = copy_with_mode(candidate, &tmp);
        if let Err(copy_err) = copy_result {
            let _ = std::fs::remove_file(&tmp);
            return Err(copy_err);
        }
        if let Err(verify_err) = verify(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(anyhow!(
                "New binary failed verification, temp file removed: {verify_err:#}"
            ));
        }
        let had_target = target.exists();
        if had_target {
            std::fs::rename(target, &backup)
                .with_context(|| format!("Failed to back up {}", target.display()))?;
        }
        if let Err(rename_err) = std::fs::rename(&tmp, target) {
            if had_target {
                let _ = std::fs::rename(&backup, target);
            }
            let _ = std::fs::remove_file(&tmp);
            return Err(rename_err).context("Failed to install new binary");
        }
        Ok(ReplaceOutcome {
            applied: true,
            backup: had_target.then_some(backup),
            plan,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("a2a-ops-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn verify_contains(needle: &'static str) -> impl Fn(&Path) -> Result<()> {
        move |path: &Path| {
            let text = std::fs::read_to_string(path)?;
            if text.contains(needle) {
                Ok(())
            } else {
                bail!("marker `{needle}` missing")
            }
        }
    }

    #[test]
    fn upgrade_swap_and_clean_stale_bak() {
        let dir = temp_dir("swap");
        let target = dir.join("a2a.exe");
        let candidate = dir.join("candidate.exe");
        std::fs::write(&target, "old-binary").unwrap();
        std::fs::write(&candidate, "new-binary").unwrap();
        let stale = PathBuf::from(format!("{}.bak.1", target.display()));
        std::fs::write(&stale, "stale").unwrap();

        let outcome = replace_binary(&target, &candidate, false, verify_contains("new-binary"))
            .expect("swap succeeds");
        assert!(outcome.applied);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new-binary");
        assert!(!stale.exists(), "stale bak removed");
        assert!(outcome.backup.expect("backup recorded").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrade_rollback_on_verify_fail() {
        let dir = temp_dir("rollback");
        let target = dir.join("a2a.exe");
        let candidate = dir.join("candidate.exe");
        std::fs::write(&target, "old-binary").unwrap();
        std::fs::write(&candidate, "new-binary").unwrap();

        let candidate_for_verify = candidate.clone();
        let result = replace_binary(&target, &candidate, false, move |path| {
            if path == candidate_for_verify {
                Ok(())
            } else {
                bail!("target verification failed")
            }
        });
        assert!(result.is_err(), "verification failure must surface");
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "old-binary",
            "target rolled back"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrade_dry_run_no_mutation() {
        let dir = temp_dir("dry-run");
        let target = dir.join("a2a.exe");
        let candidate = dir.join("candidate.exe");
        std::fs::write(&target, "old-binary").unwrap();
        std::fs::write(&candidate, "new-binary").unwrap();

        let outcome =
            replace_binary(&target, &candidate, true, verify_contains("new-binary")).unwrap();
        assert!(!outcome.applied);
        assert!(outcome.backup.is_none());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "old-binary");
        assert!(
            !PathBuf::from(format!("{}.bak.0", target.display())).exists(),
            "dry run must not create backups"
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrade_rejects_installing_itself() {
        let dir = temp_dir("same-file");
        let target = dir.join("a2a.exe");
        std::fs::write(&target, "binary").unwrap();

        let err = replace_binary(&target, &target, false, verify_contains("binary")).unwrap_err();
        assert!(format!("{err:#}").contains("installed binary itself"));
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "binary",
            "the target must survive a self-upgrade attempt"
        );

        // A dry run must predict the same refusal instead of reporting a no-op.
        let err = replace_binary(&target, &target, true, verify_contains("binary")).unwrap_err();
        assert!(format!("{err:#}").contains("installed binary itself"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_plan_all_os_and_sanitize() {
        assert_eq!(sanitize_stem("My Node!!"), "My-Node--");
        assert_eq!(sanitize_stem(".."), "node");

        for os in ["macos", "linux", "windows"] {
            for action in ["status", "start", "stop", "restart", "install", "uninstall"] {
                let plan = service_control_plan(os, action, "My Node!!", Path::new("/tmp/x"));
                assert!(
                    !plan.is_empty(),
                    "plan for {os}/{action} should not be empty"
                );
                let joined = plan
                    .iter()
                    .map(|cmd| cmd.join(" "))
                    .collect::<Vec<_>>()
                    .join(" ; ");
                assert!(!joined.contains("My Node"), "stem must be sanitized");
                if !(os == "macos" && action == "install") {
                    assert!(
                        joined.contains("My-Node--"),
                        "sanitized stem missing in {os}/{action}: {joined}"
                    );
                }
            }
        }

        let mac = service_control_plan(
            "macos",
            "restart",
            "agy-1",
            Path::new("/tmp/com.a2a.agy-1.plist"),
        );
        assert_eq!(mac[0][0], "launchctl");
        assert!(mac[0].join(" ").contains("com.a2a.agy-1"));

        let linux = service_control_plan(
            "linux",
            "status",
            "agy-1",
            Path::new("/tmp/a2a-agy-1.service"),
        );
        assert_eq!(linux[0][0], "systemctl");
        assert!(linux[0].join(" ").contains("a2a-agy-1.service"));

        let win = service_control_plan(
            "windows",
            "restart",
            "agy-1",
            Path::new("C:/tmp/a2a-agy-1.ps1"),
        );
        assert_eq!(win.len(), 3);
        assert_eq!(win[0][0], "powershell");
        assert!(
            win[0].join(" ").contains("--name\\s+agy-1"),
            "restart must kill the detached serve process first: {:?}",
            win[0]
        );
        assert_eq!(win[1][0], "schtasks");
        assert!(win[1].join(" ").contains("/End"));
        assert!(win[2].join(" ").contains("/Run"));

        let stop = service_control_plan(
            "windows",
            "stop",
            "agy-1",
            Path::new("C:/tmp/a2a-agy-1.ps1"),
        );
        assert_eq!(stop[0][0], "powershell");
        let stop_cmd = stop[0].join(" ");
        assert!(stop_cmd.contains("Wait-Process -Id $p.ProcessId -Timeout 30"));
        assert!(stop_cmd.contains("Stop-Process -Id $p.ProcessId -Force"));
    }
}
