//! Server-Sent Events client: decode `GET /tasks/{id}/events` frames and wait for a task.
//!
//! Shared by the CLI (`a2a task --watch`) and the MCP bridge (`wait_task`), so both
//! transports use identical dedupe / `Last-Event-ID` reconnect semantics.

use crate::a2a::{self, is_terminal_state_str};
use crate::config::AgentEntry;
use anyhow::{Result, anyhow, bail};
use reqwest::Client;
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
}

/// Hard caps for a peer-controlled SSE stream: a compromised or buggy peer
/// could otherwise grow memory without bound (a stream without `\n`, or a
/// frame with endless `data:` lines) and make the decoder quadratic.
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
pub const MAX_SSE_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SSE_BUFFER_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
pub struct SseDecoder {
    buf: Vec<u8>,
    current_id: Option<String>,
    current_event: Option<String>,
    current_data: Vec<String>,
    current_data_len: usize,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a chunk and return every completed frame.
    ///
    /// Errors (without panicking) when the peer exceeds a cap; the decoder is
    /// poisoned afterwards and the caller must drop it instead of reusing it.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseFrame>> {
        self.buf.extend_from_slice(chunk);
        if self.buf.len() > MAX_SSE_BUFFER_BYTES {
            bail!(
                "SSE stream exceeded the {MAX_SSE_BUFFER_BYTES}-byte buffer cap without a newline"
            );
        }
        let mut frames = Vec::new();
        let mut consumed = 0usize;
        while let Some(rel) = self.buf[consumed..].iter().position(|&b| b == b'\n') {
            let end = consumed + rel;
            let line_len = end - consumed;
            if line_len > MAX_SSE_LINE_BYTES {
                bail!("SSE line exceeded the {MAX_SSE_LINE_BYTES}-byte cap");
            }
            let mut line_bytes = &self.buf[consumed..end];
            if line_bytes.last() == Some(&b'\r') {
                line_bytes = &line_bytes[..line_bytes.len() - 1];
            }
            let line = String::from_utf8_lossy(line_bytes).into_owned();
            if let Some(frame) = self.process_line(&line)? {
                frames.push(frame);
            }
            consumed = end + 1;
        }
        // Drop the consumed prefix once per chunk (cursor), instead of shifting
        // the whole remainder with `Vec::drain(..=pos)` for every line (O(n²)).
        if consumed > 0 {
            self.buf.drain(..consumed);
        }
        Ok(frames)
    }

    pub fn finish(&mut self) -> Result<Option<SseFrame>> {
        if !self.buf.is_empty() {
            let mut line_bytes = std::mem::take(&mut self.buf);
            if line_bytes.len() > MAX_SSE_LINE_BYTES {
                bail!("SSE line exceeded the {MAX_SSE_LINE_BYTES}-byte cap");
            }
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes);
            self.process_line(&line)?;
        }
        self.flush_frame()
    }

    fn process_line(&mut self, line: &str) -> Result<Option<SseFrame>> {
        if line.is_empty() {
            return self.flush_frame();
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "id" => {
                if !raw_val.contains('\0') {
                    self.current_id = Some(raw_val.to_string());
                }
            }
            "event" => {
                self.current_event = Some(raw_val.to_string());
            }
            "data" => {
                self.current_data_len = self.current_data_len.saturating_add(raw_val.len() + 1);
                if self.current_data_len > MAX_SSE_FRAME_BYTES {
                    bail!("SSE frame data exceeded the {MAX_SSE_FRAME_BYTES}-byte cap");
                }
                self.current_data.push(raw_val.to_string());
            }
            _ => {}
        }
        Ok(None)
    }

    fn flush_frame(&mut self) -> Result<Option<SseFrame>> {
        let id = self.current_id.take();
        let event = self.current_event.take();
        let data_lines = std::mem::take(&mut self.current_data);
        self.current_data_len = 0;
        if data_lines.is_empty() {
            return Ok(None);
        }
        Ok(Some(SseFrame {
            id,
            event,
            data: data_lines.join("\n"),
        }))
    }
}

/// `(state, updated_at)` extracted from a serialized A2A `Task`.
pub fn task_state_and_updated_at(task: &Value) -> (String, u64) {
    let state = task
        .get("status")
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let updated_at = task.get("updated_at").and_then(Value::as_u64).unwrap_or(0);
    (state, updated_at)
}

fn handle_sse_task_frame<F>(
    frame: SseFrame,
    last_event_id: &mut Option<String>,
    last_seen: &mut Option<(String, u64)>,
    on_update: &mut F,
) -> Option<Value>
where
    F: FnMut(&Value),
{
    if let Some(id) = frame.id.filter(|id| !id.is_empty()) {
        *last_event_id = Some(id);
    }
    let Ok(val) = serde_json::from_str::<Value>(&frame.data) else {
        return None;
    };
    let (state, updated_at) = task_state_and_updated_at(&val);
    if last_event_id.is_none() && updated_at > 0 {
        *last_event_id = Some(updated_at.to_string());
    }
    let key = (state.clone(), updated_at);
    if last_seen.as_ref() != Some(&key) {
        on_update(&val);
        *last_seen = Some(key);
    }
    if is_terminal_state_str(&state) {
        Some(val)
    } else {
        None
    }
}

/// Follow `GET /tasks/{task_id}/events` until the task reaches a terminal state.
///
/// Reconnects with `Last-Event-ID`, so no update is replayed twice and a dropped
/// connection cannot lose the terminal event.
pub async fn watch_task_sse<F>(
    client: &Client,
    entry: &AgentEntry,
    task_id: &str,
    poll_ms: u64,
    timeout_secs: u64,
    mut on_update: F,
) -> Result<Value>
where
    F: FnMut(&Value),
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let backoff = Duration::from_millis(poll_ms.max(10));
    let url = format!(
        "{}/tasks/{}/events",
        entry.url.trim_end_matches('/'),
        task_id
    );
    let mut last_event_id: Option<String> = None;
    let mut last_seen: Option<(String, u64)> = None;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!(
                "Timed out after {timeout_secs}s watching task `{task_id}` on `{}`",
                entry.id
            );
        }

        let mut req = client.get(&url).header("Accept", "text/event-stream");
        let resolved_token = entry.resolve_token(None)?;
        if let Some(tok) = resolved_token.as_deref()
            && !tok.is_empty()
        {
            req = req.bearer_auth(tok);
        }
        if let Some(id) = last_event_id.as_deref() {
            req = req.header("Last-Event-ID", id);
        }

        let mut resp = match tokio::time::timeout(remaining, req.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(err)) => {
                tracing::warn!(
                    "SSE connection error for `{}` task `{task_id}`: {err}; reconnecting...",
                    entry.id
                );
                let sleep_for =
                    backoff.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                if sleep_for.is_zero() {
                    bail!(
                        "Timed out after {timeout_secs}s watching task `{task_id}` on `{}`",
                        entry.id
                    );
                }
                tokio::time::sleep(sleep_for).await;
                continue;
            }
            Err(_) => {
                bail!(
                    "Timed out after {timeout_secs}s watching task `{task_id}` on `{}`",
                    entry.id
                );
            }
        };

        let status = resp.status();
        if status.is_client_error() {
            bail!("GET {url} returned HTTP {status}");
        }
        if !status.is_success() {
            tracing::warn!(
                "GET {url} returned HTTP {status}; reconnecting after {}ms...",
                backoff.as_millis()
            );
            let sleep_for =
                backoff.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            if sleep_for.is_zero() {
                bail!(
                    "Timed out after {timeout_secs}s watching task `{task_id}` on `{}`",
                    entry.id
                );
            }
            tokio::time::sleep(sleep_for).await;
            continue;
        }

        let mut decoder = SseDecoder::new();
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                bail!(
                    "Timed out after {timeout_secs}s watching task `{task_id}` on `{}`",
                    entry.id
                );
            }
            match tokio::time::timeout(remaining, resp.chunk()).await {
                Ok(Ok(Some(bytes))) => {
                    for frame in decoder.push(&bytes)? {
                        if let Some(terminal) = handle_sse_task_frame(
                            frame,
                            &mut last_event_id,
                            &mut last_seen,
                            &mut on_update,
                        ) {
                            return Ok(terminal);
                        }
                    }
                }
                Ok(Ok(None)) => {
                    if let Some(frame) = decoder.finish()?
                        && let Some(terminal) = handle_sse_task_frame(
                            frame,
                            &mut last_event_id,
                            &mut last_seen,
                            &mut on_update,
                        )
                    {
                        return Ok(terminal);
                    }
                    tracing::warn!(
                        "SSE stream closed before terminal state for `{}` task `{task_id}`; reconnecting...",
                        entry.id
                    );
                    break;
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        "SSE stream read error for `{}` task `{task_id}`: {err}; reconnecting...",
                        entry.id
                    );
                    break;
                }
                Err(_) => {
                    bail!(
                        "Timed out after {timeout_secs}s watching task `{task_id}` on `{}`",
                        entry.id
                    );
                }
            }
        }

        let sleep_for =
            backoff.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if sleep_for.is_zero() {
            bail!(
                "Timed out after {timeout_secs}s watching task `{task_id}` on `{}`",
                entry.id
            );
        }
        tokio::time::sleep(sleep_for).await;
    }
}

/// Poll `tasks/get` until the task reaches a terminal state (fallback transport).
pub async fn watch_task_poll<F>(
    client: &Client,
    entry: &AgentEntry,
    task_id: &str,
    poll_ms: u64,
    timeout_secs: u64,
    mut on_update: F,
) -> Result<Value>
where
    F: FnMut(&Value),
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let interval = Duration::from_millis(poll_ms.max(10));
    let mut last_seen: Option<(String, u64)> = None;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!(
                "Timed out after {timeout_secs}s polling task `{task_id}` on `{}`",
                entry.id
            );
        }

        let resolved_token = entry.resolve_token(None)?;
        let val = tokio::time::timeout(
            remaining,
            a2a::rpc_call(
                client,
                &entry.url,
                resolved_token.as_deref(),
                "tasks/get",
                serde_json::json!({ "id": task_id }),
            ),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "Timed out after {timeout_secs}s polling task `{task_id}` on `{}`",
                entry.id
            )
        })??;

        let (state, updated_at) = task_state_and_updated_at(&val);
        let key = (state.clone(), updated_at);
        if last_seen.as_ref() != Some(&key) {
            on_update(&val);
            last_seen = Some(key);
        }
        if is_terminal_state_str(&state) {
            return Ok(val);
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!(
                "Timed out after {timeout_secs}s polling task `{task_id}` on `{}` (last state: {state})",
                entry.id
            );
        }
        tokio::time::sleep(interval.min(remaining)).await;
    }
}
