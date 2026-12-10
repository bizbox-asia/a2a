use super::{
    ExecutionMode, MAX_STREAMED_STDERR_BYTES, MAX_STREAMED_STDOUT_BYTES, ProgressThrottle,
    TaskUsage, kill_child_tree, truncate_utf8_prefix,
};
use anyhow::{Context, Result, anyhow, bail};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

/// Structured events emitted by a [`StreamParser`] as a worker CLI writes stdout lines.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub enum StreamEvent {
    /// Human-readable text to include in the final answer and live progress.
    Text(String),
    /// Short activity summary (tool call, step marker) for live progress only.
    Activity(String),
    /// Provider session identifier captured from the stream.
    SessionId(String),
    /// Token / cost telemetry reported by the provider.
    Usage(TaskUsage),
    /// Provider signaled upstream quota exhaustion or rate limiting (e.g. HTTP 429).
    RateLimited(Option<String>),
}

/// Line-oriented parser plugged into [`NdjsonChildRunner`].
/// Providers that emit NDJSON implement this trait and degrade gracefully to raw text
/// on unrecognized lines so upstream CLI schema tweaks never break tasks.
pub trait StreamParser: Send {
    fn parse_line(&mut self, line: &str) -> Vec<StreamEvent>;
}

/// Default parser for plain-text CLIs (e.g. `--mode exec` / Antigravity): forwards every
/// non-empty stdout line as text.
#[derive(Default)]
pub struct RawLineParser;

impl StreamParser for RawLineParser {
    fn parse_line(&mut self, line: &str) -> Vec<StreamEvent> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            Vec::new()
        } else {
            vec![StreamEvent::Text(trimmed.to_string())]
        }
    }
}

/// Typed error returned when a worker CLI exits non-zero due to upstream HTTP 429 /
/// quota exhaustion, allowing `server` and `--fallback` auto-routing to distinguish it.
#[derive(Debug)]
pub struct RateLimitedError(pub String);

impl std::fmt::Display for RateLimitedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RateLimitedError {}

/// Outcome returned by [`NdjsonChildRunner::run`].
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub output: String,
    pub usage: Option<TaskUsage>,
    pub session_id: Option<String>,
    pub rate_limited: bool,
}

/// Capture `git -c core.fsmonitor=false status --porcelain` in `workspace` (returns
/// `None` if `workspace` is not a git work tree or `git` is unavailable).
pub(crate) async fn snapshot_git_status(workspace: &Path) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.fsmonitor=false", "status", "--porcelain"])
        .current_dir(workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(3), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Defense-in-depth check for [`ExecutionMode::Plan`]: if `workspace` was a git repo
/// before the task started and its `git status --porcelain` changed after execution,
/// fail the task loudly so callers never mistake a mutating run for read-only.
pub(crate) async fn verify_plan_read_only(workspace: &Path, before: Option<&str>) -> Result<()> {
    let Some(before) = before else {
        return Ok(());
    };
    let Some(after) = snapshot_git_status(workspace).await else {
        bail!(
            "plan mode safety guard: failed to verify workspace git status after read-only `plan` task (git status failed or timed out; inspect workspace on the node)"
        );
    };
    if before != after {
        bail!(
            "plan mode safety guard: workspace was mutated during a read-only `plan` task (CLI flags are advisory; inspect git status on the node)"
        );
    }
    Ok(())
}

/// Shared streaming subprocess runner for coding agent CLIs.
///
/// Enforces:
/// - `stdin(Stdio::null())` (headless, never hangs waiting for interactive TTY input)
/// - wall-clock timeout (`timeout_secs`) and idle watchdog (`idle_timeout_secs`)
/// - bounded retained stdout (`MAX_STREAMED_STDOUT_BYTES`, 8 MiB)
/// - throttled live progress via `ProgressThrottle`
/// - `kill_child_tree` on timeout
/// - secret redaction on stderr via `crate::security::redact_secrets_in_text`
/// - before/after `git status --porcelain` mutation guard when `mode == ExecutionMode::Plan`
pub struct NdjsonChildRunner;

impl NdjsonChildRunner {
    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        name: &str,
        workspace: &Path,
        mode: ExecutionMode,
        mut cmd: Command,
        timeout_secs: u64,
        idle_timeout_secs: u64,
        parser: &mut dyn StreamParser,
        progress_tx: Option<mpsc::Sender<String>>,
        session_capture: Option<mpsc::UnboundedSender<String>>,
    ) -> Result<RunOutcome> {
        let mut cancel_rx = super::TASK_CANCEL_SIGNAL.try_with(|rx| rx.clone()).ok();
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            bail!("[{name}] Task canceled by caller");
        }

        let git_before = if mode == ExecutionMode::Plan {
            snapshot_git_status(workspace).await
        } else {
            None
        };

        super::configure_isolated_process_group(&mut cmd);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("[{name}] Failed to spawn worker CLI"))?;
        let _pid_guard = super::ChildPidGuard::register(child.id());
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("[{name}] Worker CLI produced no stdout pipe"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("[{name}] Worker CLI produced no stderr pipe"))?;

        let mut stdout_reader = BufReader::new(stdout);
        let mut stderr_reader = BufReader::new(stderr);
        let mut stdout_line: Vec<u8> = Vec::new();
        let mut stderr_line: Vec<u8> = Vec::new();
        let mut stdout_done = false;
        let mut stderr_done = false;

        let mut collected_text = String::new();
        let mut raw_fallback = String::new();
        let mut stderr_buf = String::new();
        let mut captured_session: Option<String> = None;
        let mut captured_usage: Option<TaskUsage> = None;
        let mut rate_limited = false;
        let mut rate_limit_detail: Option<String> = None;
        let mut throttle = ProgressThrottle::default();

        let wall_deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs.max(1));
        let idle_dur = (idle_timeout_secs > 0).then(|| Duration::from_secs(idle_timeout_secs));
        let mut idle_deadline = idle_dur.map(|d| tokio::time::Instant::now() + d);

        let loop_res: Result<()> = loop {
            if stdout_done && stderr_done {
                break Ok(());
            }
            let now = tokio::time::Instant::now();
            if now >= wall_deadline {
                kill_child_tree(&mut child).await;
                break Err(anyhow!("[{name}] Worker timed out after {timeout_secs}s"));
            }
            let next_deadline = match idle_deadline {
                Some(idle) if idle < wall_deadline => idle,
                _ => wall_deadline,
            };

            tokio::select! {
                line = read_line_capped(&mut stdout_reader, &mut stdout_line, MAX_STREAMED_STDOUT_BYTES), if !stdout_done => {
                    match line {
                        Ok(true) => {
                            let l = String::from_utf8_lossy(&stdout_line).into_owned();
                            if let Some(d) = idle_dur {
                                idle_deadline = Some(tokio::time::Instant::now() + d);
                            }
                            append_capped(&mut raw_fallback, &l, MAX_STREAMED_STDOUT_BYTES);
                            for ev in parser.parse_line(&l) {
                                match ev {
                                    StreamEvent::Text(t) => {
                                        append_capped(&mut collected_text, &t, MAX_STREAMED_STDOUT_BYTES);
                                        if let Some(tx) = &progress_tx
                                            && let Some(chunk) = throttle.push(&t)
                                        {
                                            let _ = tx.try_send(chunk);
                                        }
                                    }
                                    StreamEvent::Activity(a) => {
                                        if let Some(tx) = &progress_tx
                                            && let Some(chunk) = throttle.push(&a)
                                        {
                                            let _ = tx.try_send(chunk);
                                        }
                                    }
                                    StreamEvent::SessionId(sid) => {
                                        if captured_session.is_none() {
                                            captured_session = Some(sid.clone());
                                            if let Some(tx) = &session_capture {
                                                let _ = tx.send(sid);
                                            }
                                        }
                                    }
                                    StreamEvent::Usage(u) => {
                                        captured_usage = Some(u);
                                    }
                                    StreamEvent::RateLimited(detail) => {
                                        rate_limited = true;
                                        if rate_limit_detail.is_none() {
                                            rate_limit_detail = detail;
                                        }
                                    }
                                }
                            }
                        }
                        Ok(false) => stdout_done = true,
                        Err(err) => {
                            // A real pipe error: kill the child instead of
                            // leaving it blocked writing into an unread pipe.
                            kill_child_tree(&mut child).await;
                            break Err(anyhow!("[{name}] Failed reading worker stdout: {err}"));
                        }
                    }
                }
                line = read_line_capped(&mut stderr_reader, &mut stderr_line, MAX_STREAMED_STDERR_BYTES), if !stderr_done => {
                    match line {
                        Ok(true) => {
                            let l = String::from_utf8_lossy(&stderr_line).into_owned();
                            if let Some(d) = idle_dur {
                                idle_deadline = Some(tokio::time::Instant::now() + d);
                            }
                            append_capped(&mut stderr_buf, &l, MAX_STREAMED_STDERR_BYTES);
                        }
                        Ok(false) => stderr_done = true,
                        Err(err) => {
                            kill_child_tree(&mut child).await;
                            break Err(anyhow!("[{name}] Failed reading worker stderr: {err}"));
                        }
                    }
                }
                _ = tokio::time::sleep_until(next_deadline) => {
                    kill_child_tree(&mut child).await;
                    if idle_deadline.is_some_and(|idle| idle <= wall_deadline) {
                        break Err(anyhow!(
                            "[{name}] Worker idle timeout after {idle_timeout_secs}s with no output"
                        ));
                    }
                    break Err(anyhow!("[{name}] Worker timed out after {timeout_secs}s"));
                }
                _ = async {
                    match cancel_rx.as_mut() {
                        Some(rx) => {
                            while !*rx.borrow() {
                                if rx.changed().await.is_err() {
                                    std::future::pending::<()>().await;
                                }
                            }
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    kill_child_tree(&mut child).await;
                    break Err(anyhow!("[{name}] Task canceled by caller"));
                }
            }
        };

        if let Err(err) = loop_res {
            if mode == ExecutionMode::Plan
                && let Err(guard_err) =
                    verify_plan_read_only(workspace, git_before.as_deref()).await
            {
                return Err(anyhow!("{err:#}; {guard_err:#}"));
            }
            return Err(err);
        }

        let status = match tokio::time::timeout_at(wall_deadline, child.wait()).await {
            Ok(res) => res.with_context(|| format!("[{name}] Failed waiting on worker CLI"))?,
            Err(_) => {
                kill_child_tree(&mut child).await;
                let timeout_err = anyhow!("[{name}] Worker timed out waiting for exit");
                if mode == ExecutionMode::Plan
                    && let Err(guard_err) =
                        verify_plan_read_only(workspace, git_before.as_deref()).await
                {
                    return Err(anyhow!("{timeout_err:#}; {guard_err:#}"));
                }
                return Err(timeout_err);
            }
        };

        if mode == ExecutionMode::Plan {
            verify_plan_read_only(workspace, git_before.as_deref()).await?;
        }

        let output = if !collected_text.trim().is_empty() {
            collected_text.trim().to_string()
        } else {
            raw_fallback.trim().to_string()
        };

        if !status.success() {
            let safe_stderr = crate::security::redact_secrets_in_text(stderr_buf.trim());
            let detail = if !safe_stderr.is_empty() {
                truncate_utf8_prefix(&safe_stderr, 1024).to_string()
            } else if let Some(rl) = rate_limit_detail {
                crate::security::redact_secrets_in_text(&rl)
            } else if !output.is_empty() {
                let safe_out = crate::security::redact_secrets_in_text(&output);
                truncate_utf8_prefix(&safe_out, 1024).to_string()
            } else {
                format!("exit status {status}")
            };
            if rate_limited {
                return Err(anyhow::Error::new(RateLimitedError(format!(
                    "[{name}] Worker CLI failed ({status}): {detail}"
                ))));
            }
            bail!("[{name}] Worker CLI failed ({status}): {detail}");
        }

        Ok(RunOutcome {
            output,
            usage: captured_usage,
            session_id: captured_session,
            rate_limited,
        })
    }
}

fn append_capped(buf: &mut String, line: &str, max_bytes: usize) {
    if buf.len() >= max_bytes {
        return;
    }
    if !buf.is_empty() {
        buf.push('\n');
    }
    let remaining = max_bytes.saturating_sub(buf.len());
    if line.len() <= remaining {
        buf.push_str(line);
    } else {
        buf.push_str(truncate_utf8_prefix(line, remaining));
    }
}

/// Read one `\n`-terminated line into `out` without ever buffering more than
/// `cap` bytes, so a child that emits an endless line cannot exhaust memory.
///
/// Unlike [`tokio::io::Lines`], invalid UTF-8 is not an error: the raw bytes are
/// returned and the caller decodes with [`String::from_utf8_lossy`]. Returns
/// `Ok(false)` only on true EOF.
async fn read_line_capped<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    cap: usize,
) -> std::io::Result<bool> {
    out.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(!out.is_empty());
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let end = newline.map_or(available.len(), |pos| pos + 1);
        // Copy only the line content (like `BufRead::lines`, without `\n`/`\r\n`)
        // but consume through the newline so the stream stays framed.
        let line_end = newline.unwrap_or(available.len());
        let take = line_end.min(cap.saturating_sub(out.len()));
        out.extend_from_slice(&available[..take]);
        reader.consume(end);
        if newline.is_some() {
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(true);
        }
        if out.len() >= cap {
            // The line is longer than the cap: keep the stream framed for the
            // next line but never buffer the rest of it.
            discard_until_newline(reader).await?;
            return Ok(true);
        }
    }
}

/// Consume bytes up to and including the next `\n` (or EOF) without buffering.
async fn discard_until_newline<R: AsyncBufRead + Unpin>(reader: &mut R) -> std::io::Result<()> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(());
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                reader.consume(pos + 1);
                return Ok(());
            }
            None => {
                let len = available.len();
                reader.consume(len);
            }
        }
    }
}

/// Returns `true` when an upstream CLI event/error message indicates HTTP 429 / quota
/// exhaustion so callers and smart routers can distinguish rate limits from hard bugs.
pub(crate) fn is_rate_limit_message(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("429")
        || lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("too many requests")
        || lower.contains("quota exceeded")
        || lower.contains("resource_exhausted")
        || lower.contains("overloaded_error")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn read_line_capped_never_buffers_more_than_the_cap() {
        // One huge line followed by a normal one: memory stays at the cap and
        // the stream keeps its framing for the next line.
        let mut input = vec![b'x'; 1024 * 1024];
        input.push(b'\n');
        input.extend_from_slice(b"next\n");
        let mut reader = tokio::io::BufReader::new(Cursor::new(input));
        let mut line = Vec::new();

        assert!(read_line_capped(&mut reader, &mut line, 64).await.unwrap());
        assert_eq!(line.len(), 64, "only the cap may be buffered");

        assert!(read_line_capped(&mut reader, &mut line, 64).await.unwrap());
        assert_eq!(line, b"next");

        assert!(!read_line_capped(&mut reader, &mut line, 64).await.unwrap());

        // Newline in the same buffer while the line is over the cap: truncated,
        // consumed through the newline, next line still framed correctly.
        let mut reader = tokio::io::BufReader::new(Cursor::new(b"0123456789\nok\n".to_vec()));
        assert!(read_line_capped(&mut reader, &mut line, 4).await.unwrap());
        assert_eq!(line, b"0123");
        assert!(read_line_capped(&mut reader, &mut line, 4).await.unwrap());
        assert_eq!(line, b"ok");

        // CRLF is stripped like `BufRead::lines` (the \r only when the \n fits).
        let mut reader = tokio::io::BufReader::new(Cursor::new(b"abcd\r\n".to_vec()));
        assert!(read_line_capped(&mut reader, &mut line, 5).await.unwrap());
        assert_eq!(line, b"abcd");
    }

    #[tokio::test]
    async fn read_line_capped_keeps_invalid_utf8_as_bytes_not_eof() {
        let mut reader = tokio::io::BufReader::new(Cursor::new(b"a\xffb\nlast".to_vec()));
        let mut line = Vec::new();

        assert!(read_line_capped(&mut reader, &mut line, 64).await.unwrap());
        assert_eq!(line, b"a\xffb");
        assert_eq!(String::from_utf8_lossy(&line), "a\u{FFFD}b");

        // A trailing line without `\n` is returned, then true EOF.
        assert!(read_line_capped(&mut reader, &mut line, 64).await.unwrap());
        assert_eq!(line, b"last");
        assert!(!read_line_capped(&mut reader, &mut line, 64).await.unwrap());
    }

    #[tokio::test]
    async fn ndjson_runner_does_not_hang_on_invalid_utf8_output() {
        let cmd = if cfg!(windows) {
            let mut cmd = Command::new("powershell");
            cmd.args([
                "-NoProfile",
                "-Command",
                "[Console]::OpenStandardOutput().Write([byte[]](0xff,0xfe,0x0a), 0, 3)",
            ]);
            cmd
        } else {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", "printf '\\xff\\xfe\\n'"]);
            cmd
        };
        let mut parser = RawLineParser;
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            NdjsonChildRunner::run(
                "utf8",
                Path::new("."),
                ExecutionMode::Yolo,
                cmd,
                20,
                0,
                &mut parser,
                None,
                None,
            ),
        )
        .await
        .expect("invalid UTF-8 must not hang the runner")
        .expect("the task must not fail on invalid UTF-8");
        assert!(
            outcome.output.contains('\u{FFFD}'),
            "lossy decoding expected, got {:?}",
            outcome.output
        );
    }
}
