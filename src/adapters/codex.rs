use super::runner::{
    NdjsonChildRunner, RunOutcome, StreamEvent, StreamParser, is_rate_limit_message,
};
use super::{ExecutionMode, TaskUsage, build_cli_command, truncate_utf8_prefix};
use anyhow::Result;
use serde_json::Value;
use std::path::Path;
use tokio::sync::mpsc;

/// Build CLI argv for Codex CLI headless mode (`codex exec [--json|resume <id>] ...`).
pub fn build_codex_args(
    mode: ExecutionMode,
    model: Option<&str>,
    session_id: Option<&str>,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec!["exec".to_string()];
    if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("resume".to_string());
        args.push(sid.to_string());
    }
    args.push("--json".to_string());
    match mode {
        ExecutionMode::Yolo => {
            args.push("--dangerously-bypass-approvals-and-sandbox".to_string());
        }
        ExecutionMode::SafeAuto => {
            args.push("--full-auto".to_string());
        }
        ExecutionMode::Plan => {
            args.push("--sandbox".to_string());
            args.push("read-only".to_string());
        }
    }
    if let Some(m) = model.map(str::trim).filter(|m| !m.is_empty()) {
        args.push("--model".to_string());
        args.push(m.to_string());
    }
    for extra in extra_args {
        if !extra.is_empty() {
            args.push(extra.clone());
        }
    }
    args
}

/// JSONL parser for `codex exec --json`, with graceful plain-text fallback on non-JSON lines.
#[derive(Default)]
pub struct CodexStreamParser {
    model: Option<String>,
}

impl StreamParser for CodexStreamParser {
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
            .get("thread_id")
            .or_else(|| value.get("session_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            events.push(StreamEvent::SessionId(sid.to_string()));
        }
        if let Some(m) = value
            .get("model")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|m| !m.is_empty())
        {
            self.model = Some(m.to_string());
        }

        let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "item.completed" => {
                if let Some(item) = value.get("item") {
                    let itype = item.get("type").and_then(Value::as_str).unwrap_or("");
                    match itype {
                        "agent_message" | "message" => {
                            if let Some(text) = item.get("text").and_then(Value::as_str)
                                && !text.trim().is_empty()
                            {
                                events.push(StreamEvent::Text(text.trim().to_string()));
                            }
                        }
                        "command_execution" => {
                            let cmd = item
                                .get("command")
                                .and_then(Value::as_str)
                                .unwrap_or("shell");
                            events.push(StreamEvent::Activity(format!(
                                "[tool: exec {}]",
                                truncate_utf8_prefix(cmd, 80)
                            )));
                        }
                        "file_change" => {
                            events.push(StreamEvent::Activity("[tool: file_change]".to_string()));
                        }
                        "mcp_tool_call" => {
                            let tool = item.get("tool").and_then(Value::as_str).unwrap_or("mcp");
                            events.push(StreamEvent::Activity(format!("[tool: {tool}]")));
                        }
                        _ => {}
                    }
                }
            }
            "turn.completed" => {
                if let Some(usage) = value.get("usage") {
                    let input_tokens = usage.get("input_tokens").and_then(Value::as_u64);
                    let output_tokens = usage.get("output_tokens").and_then(Value::as_u64);
                    if input_tokens.is_some() || output_tokens.is_some() {
                        events.push(StreamEvent::Usage(TaskUsage {
                            provider: Some("codex".to_string()),
                            model: self.model.clone(),
                            input_tokens,
                            output_tokens,
                            cost_usd: None,
                        }));
                    }
                }
            }
            "error" | "turn.failed" => {
                let msg = value
                    .get("message")
                    .or_else(|| value.get("error").and_then(|e| e.get("message")))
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

/// Run Codex CLI (`codex`) via [`NdjsonChildRunner`].
#[allow(clippy::too_many_arguments)]
pub async fn run_codex_cli(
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
    run_codex_cli_with_program(
        "codex",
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
pub(crate) async fn run_codex_cli_with_program(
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
    let args = build_codex_args(mode, model, session_override, extra_args);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let cmd = build_cli_command(program, &arg_refs, prompt, workspace);
    let mut parser = CodexStreamParser::default();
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
