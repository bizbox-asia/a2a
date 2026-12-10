use super::runner::{
    NdjsonChildRunner, RunOutcome, StreamEvent, StreamParser, is_rate_limit_message,
};
use super::{ExecutionMode, TaskUsage, build_cli_command, truncate_utf8_prefix};
use anyhow::Result;
use serde_json::Value;
use std::path::Path;
use tokio::sync::mpsc;

/// Build CLI argv for Gemini CLI headless mode (`gemini --output-format stream-json ... -p <prompt>`).
/// Placing `-p` as the final flag ensures `build_cli_command`'s trailing neutralized prompt
/// is always bound to `-p` rather than swallowed by another flag.
pub fn build_gemini_args(
    mode: ExecutionMode,
    model: Option<&str>,
    session_id: Option<&str>,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec!["--output-format".to_string(), "stream-json".to_string()];
    match mode {
        ExecutionMode::Yolo => {
            args.push("--yolo".to_string());
        }
        ExecutionMode::SafeAuto => {
            args.push("--approval-mode".to_string());
            args.push("auto_edit".to_string());
            args.push("--sandbox".to_string());
        }
        ExecutionMode::Plan => {
            args.push("--approval-mode".to_string());
            args.push("default".to_string());
            args.push("--sandbox".to_string());
        }
    }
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
    args.push("-p".to_string());
    args
}

/// NDJSON parser for `gemini -p ... --output-format stream-json`, with graceful plain-text fallback.
#[derive(Default)]
pub struct GeminiStreamParser {
    model: Option<String>,
}

impl StreamParser for GeminiStreamParser {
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
            "init" => {
                if let Some(m) = value
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                {
                    self.model = Some(m.to_string());
                }
            }
            "message" => {
                let role = value.get("role").and_then(Value::as_str).unwrap_or("");
                if (role.is_empty() || role == "assistant" || role == "model")
                    && let Some(content) = value.get("content").and_then(Value::as_str)
                    && !content.trim().is_empty()
                {
                    events.push(StreamEvent::Text(content.trim().to_string()));
                }
            }
            "tool_use" => {
                let tool = value
                    .get("tool_name")
                    .or_else(|| value.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("tool");
                events.push(StreamEvent::Activity(format!("[tool: {tool}]")));
            }
            "result" => {
                if let Some(stats) = value.get("stats") {
                    let input_tokens = stats.get("input_tokens").and_then(Value::as_u64);
                    let output_tokens = stats.get("output_tokens").and_then(Value::as_u64);
                    if input_tokens.is_some() || output_tokens.is_some() {
                        events.push(StreamEvent::Usage(TaskUsage {
                            provider: Some("gemini".to_string()),
                            model: self.model.clone(),
                            input_tokens,
                            output_tokens,
                            cost_usd: None,
                        }));
                    }
                }
            }
            "error" => {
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
                if let Some(text) = value
                    .get("text")
                    .or_else(|| value.get("content"))
                    .and_then(Value::as_str)
                    && !text.trim().is_empty()
                {
                    events.push(StreamEvent::Text(text.trim().to_string()));
                }
            }
        }
        events
    }
}

/// Run Gemini CLI (`gemini`) via [`NdjsonChildRunner`].
#[allow(clippy::too_many_arguments)]
pub async fn run_gemini_cli(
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
    run_gemini_cli_with_program(
        "gemini",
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
pub(crate) async fn run_gemini_cli_with_program(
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
    let args = build_gemini_args(mode, model, session_override, extra_args);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let cmd = build_cli_command(program, &arg_refs, prompt, workspace);
    let mut parser = GeminiStreamParser::default();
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
