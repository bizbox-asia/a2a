use super::runner::{NdjsonChildRunner, RawLineParser, RunOutcome};
use super::{ExecutionMode, build_cli_command};
use anyhow::{Result, bail};
use std::path::Path;
use tokio::sync::mpsc;

/// Run a generic provider-agnostic CLI command using strict argv-only execution
/// (`Command::new` directly — never interpolated through a shell).
///
/// - When `mode == ExecutionMode::Plan`, `exec_plan_cmd` MUST be configured; otherwise
///   this fails closed rather than silently running the mutating `exec_cmd`.
/// - `extra_args` are appended before the neutralized positional prompt.
#[allow(clippy::too_many_arguments)]
pub async fn run_exec_cli(
    name: &str,
    workspace: &Path,
    mode: ExecutionMode,
    exec_cmd: &str,
    exec_plan_cmd: Option<&str>,
    extra_args: &[String],
    timeout_secs: u64,
    idle_timeout_secs: u64,
    prompt: &str,
    progress_tx: Option<mpsc::Sender<String>>,
) -> Result<RunOutcome> {
    let selected_cmd = match mode {
        ExecutionMode::Plan => match exec_plan_cmd.map(str::trim).filter(|s| !s.is_empty()) {
            Some(cmd) => cmd,
            None => bail!(
                "[{name}] `--mode exec` does not support `plan` mode unless `--exec-plan-cmd` is configured"
            ),
        },
        ExecutionMode::SafeAuto | ExecutionMode::Yolo => exec_cmd.trim(),
    };

    let parts: Vec<&str> = selected_cmd.split_whitespace().collect();
    let Some((program, base_args)) = parts.split_first() else {
        bail!("[{name}] --exec-cmd cannot be empty");
    };

    let mut all_args: Vec<&str> = Vec::with_capacity(base_args.len() + extra_args.len());
    all_args.extend_from_slice(base_args);
    for arg in extra_args {
        if !arg.is_empty() {
            all_args.push(arg.as_str());
        }
    }

    let cmd = build_cli_command(program, &all_args, prompt, workspace);
    let mut parser = RawLineParser;
    NdjsonChildRunner::run(
        name,
        workspace,
        mode,
        cmd,
        timeout_secs,
        idle_timeout_secs,
        &mut parser,
        progress_tx,
        None,
    )
    .await
}
