//! Mistral Conversations API (`/v1/conversations`) SSE stream adapter.

use serde_json::Value;

use super::super::framers::SseEvent;
use super::{NormalizedStreamEvent, ProviderAdapter, TokenUsage, opt_str, opt_u64};

#[derive(Default)]
pub struct MistralAdapter {
    started: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MistralEventKind {
    ResponseStarted,
    MessageOutputDelta,
    FunctionCallDelta,
    ResponseDone,
    Error,
    Other,
}

impl MistralEventKind {
    fn parse(raw: &str) -> Self {
        match raw {
            "conversation.response.started" => Self::ResponseStarted,
            "message.output.delta" => Self::MessageOutputDelta,
            "function.call.delta" => Self::FunctionCallDelta,
            "conversation.response.done" => Self::ResponseDone,
            "conversation.response.error" | "error" => Self::Error,
            _ => Self::Other,
        }
    }
}

impl ProviderAdapter for MistralAdapter {
    fn on_sse(&mut self, event: &SseEvent) -> Vec<NormalizedStreamEvent> {
        if event.is_done {
            return vec![NormalizedStreamEvent::StreamEnd {
                stop_reason: Some("done".to_string()),
                usage: None,
            }];
        }
        if event.data.trim().is_empty() {
            if event.comment.is_some() {
                return vec![NormalizedStreamEvent::Keepalive {
                    note: event.comment.clone(),
                }];
            }
            return Vec::new();
        }
        let Ok(val) = serde_json::from_str::<Value>(&event.data) else {
            return Vec::new();
        };
        let kind = MistralEventKind::parse(
            val.get("type")
                .and_then(Value::as_str)
                .or(event.event.as_deref())
                .unwrap_or(""),
        );
        let mut out = Vec::new();
        match kind {
            MistralEventKind::ResponseStarted => {
                self.started = true;
                out.push(NormalizedStreamEvent::StreamStart {
                    model: opt_str(&val, "model", 160),
                    response_id: opt_str(&val, "conversation_id", 128)
                        .or_else(|| opt_str(&val, "id", 128)),
                    upstream_provider: None,
                });
            }
            MistralEventKind::MessageOutputDelta => {
                let bytes = match val.get("content") {
                    Some(Value::String(s)) => s.len(),
                    Some(Value::Array(parts)) => parts
                        .iter()
                        .filter_map(|p| p.get("text").and_then(Value::as_str).map(str::len))
                        .sum(),
                    _ => 0,
                };
                if bytes > 0 {
                    out.push(NormalizedStreamEvent::TextDelta {
                        block_index: 0,
                        bytes,
                    });
                }
            }
            MistralEventKind::FunctionCallDelta => {
                let call_id =
                    opt_str(&val, "tool_call_id", 128).or_else(|| opt_str(&val, "id", 128));
                if let Some(name) = opt_str(&val, "name", 128) {
                    out.push(NormalizedStreamEvent::ToolCallStart {
                        block_index: 0,
                        call_id: call_id.clone(),
                        name,
                    });
                }
                if let Some(args) = val.get("arguments").and_then(Value::as_str)
                    && !args.is_empty()
                {
                    out.push(NormalizedStreamEvent::ToolCallDelta {
                        block_index: 0,
                        call_id,
                        bytes: args.len(),
                    });
                }
            }
            MistralEventKind::ResponseDone => {
                let usage = val.get("usage").and_then(parse_mistral_usage);
                out.push(NormalizedStreamEvent::StreamEnd {
                    stop_reason: opt_str(&val, "finish_reason", 64)
                        .or_else(|| Some("completed".to_string())),
                    usage,
                });
            }
            MistralEventKind::Error => {
                out.push(NormalizedStreamEvent::StreamError {
                    error_type: opt_str(&val, "type", 64),
                    code: val
                        .get("code")
                        .and_then(Value::as_i64)
                        .map(|c| c.to_string()),
                    message: opt_str(&val, "message", 256)
                        .unwrap_or_else(|| "mistral conversations stream error".to_string()),
                });
            }
            MistralEventKind::Other => {}
        }
        out
    }
}

fn parse_mistral_usage(u: &Value) -> Option<TokenUsage> {
    let usage = TokenUsage {
        input_tokens: opt_u64(u, "prompt_tokens"),
        output_tokens: opt_u64(u, "completion_tokens"),
        cache_read_tokens: None,
        cache_write_tokens: None,
        reasoning_tokens: None,
        total_tokens: opt_u64(u, "total_tokens"),
        cost_usd: None,
    };
    (!usage.is_empty()).then_some(usage)
}
