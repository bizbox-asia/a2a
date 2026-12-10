use super::runner::{
    NdjsonChildRunner, RunOutcome, StreamEvent, StreamParser, is_rate_limit_message,
};
use super::{ExecutionMode, TaskUsage, build_cli_command, truncate_utf8_prefix};
use anyhow::Result;
use serde_json::Value;
use std::path::Path;
use tokio::sync::mpsc;

/// Build CLI argv for Claude Code headless mode (`claude -p --output-format stream-json --verbose ...`).
pub fn build_claude_args(
    mode: ExecutionMode,
    model: Option<&str>,
    session_id: Option<&str>,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "-p".to_string(),
        "--output-format".to_string(),
        "stream-json".to_string(),
        "--verbose".to_string(),
        "--permission-mode".to_string(),
        match mode {
            ExecutionMode::Yolo => "bypassPermissions",
            ExecutionMode::SafeAuto => "acceptEdits",
            ExecutionMode::Plan => "plan",
        }
        .to_string(),
    ];
    if let Some(m) = model.map(str::trim).filter(|m| !m.is_empty()) {
        args.push("--model".to_string());
        args.push(m.to_string());
    }
    if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--resume".to_string());
        args.push(sid.to_string());
    }
    for extra in extra_args {
        if !extra.is_empty() {
            args.push(extra.clone());
        }
    }
    args
}

/// NDJSON parser for `claude -p --output-format stream-json --verbose`, degrading gracefully
/// to plain text on unrecognized/non-JSON lines.
#[derive(Default)]
pub struct ClaudeStreamParser {
    saw_assistant_text: bool,
    model: Option<String>,
}

impl StreamParser for ClaudeStreamParser {
    fn parse_line(&mut self, line: &str) -> Vec<StreamEvent> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Vec::new();
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            return vec![StreamEvent::Text(trimmed.to_string())];
        };

        let mut events = Vec::new();
        if let Some(sid) = value
            .get("session_id")
            .or_else(|| value.get("sessionId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            events.push(StreamEvent::SessionId(sid.to_string()));
        }

        let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "system" => {
                if let Some(m) = value
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                {
                    self.model = Some(m.to_string());
                }
            }
            "assistant" => {
                if let Some(m) = value
                    .get("message")
                    .and_then(|msg| msg.get("model"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                {
                    self.model = Some(m.to_string());
                }
                if let Some(blocks) = value
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(Value::as_array)
                {
                    for block in blocks {
                        let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                        match btype {
                            "text" => {
                                if let Some(text) = block.get("text").and_then(Value::as_str)
                                    && !text.trim().is_empty()
                                {
                                    self.saw_assistant_text = true;
                                    events.push(StreamEvent::Text(text.trim().to_string()));
                                }
                            }
                            "tool_use" => {
                                let tool =
                                    block.get("name").and_then(Value::as_str).unwrap_or("tool");
                                events.push(StreamEvent::Activity(format!("[tool: {tool}]")));
                            }
                            _ => {}
                        }
                    }
                }
            }
            "content_block_delta" => {
                if let Some(text) = value
                    .get("delta")
                    .and_then(|d| d.get("text"))
                    .and_then(Value::as_str)
                    && !text.is_empty()
                {
                    self.saw_assistant_text = true;
                    events.push(StreamEvent::Text(text.to_string()));
                }
            }
            "result" => {
                if !self.saw_assistant_text
                    && let Some(res) = value.get("result").and_then(Value::as_str)
                    && !res.trim().is_empty()
                {
                    events.push(StreamEvent::Text(res.trim().to_string()));
                }
                if value.get("is_error").and_then(Value::as_bool) == Some(true) {
                    let detail = value
                        .get("result")
                        .and_then(Value::as_str)
                        .unwrap_or("claude error");
                    if is_rate_limit_message(detail) {
                        events.push(StreamEvent::RateLimited(Some(
                            truncate_utf8_prefix(detail, 240).to_string(),
                        )));
                    }
                }
                if let Some(usage) = extract_claude_usage(&value, self.model.as_deref()) {
                    events.push(StreamEvent::Usage(usage));
                }
            }
            "error" => {
                let msg = value
                    .get("error")
                    .and_then(|e| e.get("message").or(Some(e)))
                    .and_then(Value::as_str)
                    .unwrap_or(trimmed);
                if is_rate_limit_message(msg) {
                    events.push(StreamEvent::RateLimited(Some(
                        truncate_utf8_prefix(msg, 240).to_string(),
                    )));
                }
            }
            _ => {
                if let Some(text) = value.get("text").and_then(Value::as_str)
                    && !text.trim().is_empty()
                {
                    events.push(StreamEvent::Text(text.trim().to_string()));
                }
            }
        }
        events
    }
}

fn extract_claude_usage(value: &Value, default_model: Option<&str>) -> Option<TaskUsage> {
    let usage = value.get("usage");
    let input_tokens = usage
        .and_then(|u| u.get("input_tokens"))
        .and_then(Value::as_u64);
    let output_tokens = usage
        .and_then(|u| u.get("output_tokens"))
        .and_then(Value::as_u64);
    let cost_usd = value
        .get("total_cost_usd")
        .or_else(|| value.get("cost_usd"))
        .and_then(Value::as_f64);
    let model = default_model.map(str::to_string).or_else(|| {
        value
            .get("modelUsage")
            .and_then(Value::as_object)
            .and_then(|obj| obj.keys().next().cloned())
    });
    if input_tokens.is_none() && output_tokens.is_none() && cost_usd.is_none() {
        return None;
    }
    Some(TaskUsage {
        provider: Some("claude".to_string()),
        model,
        input_tokens,
        output_tokens,
        cost_usd,
    })
}

/// Run Claude Code CLI (`claude`) via [`NdjsonChildRunner`].
#[allow(clippy::too_many_arguments)]
pub async fn run_claude_cli(
    name: &str,
    workspace: &Path,
    mode: ExecutionMode,
    model: Option<&str>,
    session_override: Option<&str>,
    extra_args: &[String],
    timeout_secs: u64,
    idle_timeout_secs: u64,
    prompt: &str,
    progress_tx: Option<mpsc::Sender<String>>,
    session_capture: Option<mpsc::UnboundedSender<String>>,
) -> Result<RunOutcome> {
    run_claude_cli_with_program(
        "claude",
        name,
        workspace,
        mode,
        model,
        session_override,
        extra_args,
        timeout_secs,
        idle_timeout_secs,
        prompt,
        progress_tx,
        session_capture,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_claude_cli_with_program(
    program: &str,
    name: &str,
    workspace: &Path,
    mode: ExecutionMode,
    model: Option<&str>,
    session_override: Option<&str>,
    extra_args: &[String],
    timeout_secs: u64,
    idle_timeout_secs: u64,
    prompt: &str,
    progress_tx: Option<mpsc::Sender<String>>,
    session_capture: Option<mpsc::UnboundedSender<String>>,
) -> Result<RunOutcome> {
    let args = build_claude_args(mode, model, session_override, extra_args);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let cmd = build_cli_command(program, &arg_refs, prompt, workspace);
    let mut parser = ClaudeStreamParser::default();
    NdjsonChildRunner::run(
        name,
        workspace,
        mode,
        cmd,
        timeout_secs,
        idle_timeout_secs,
        &mut parser,
        progress_tx,
        session_capture,
    )
    .await
}
