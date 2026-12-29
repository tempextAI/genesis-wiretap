//! OpenAI Responses API and Codex SSE stream adapter (`openai-responses`,
//! `openai-codex`, Azure OpenAI Responses, xAI `/v1/responses`, Meta).

use std::collections::BTreeMap;

use serde_json::Value;

use super::super::framers::SseEvent;
use super::{
    MAX_ACTIVE_TOOL_BLOCKS, NormalizedStreamEvent, ProviderAdapter, TokenUsage, opt_str, opt_u32,
    opt_u64,
};

#[derive(Default)]
pub struct OpenAiResponsesAdapter {
    active_calls: BTreeMap<u32, Option<String>>,
    started: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResponsesEventKind {
    ResponseStarted,
    OutputItemAdded,
    OutputItemDone,
    TextDelta,
    ReasoningDelta,
    ToolCallDelta,
    Completed,
    Incomplete,
    Error,
    Other,
}

impl ResponsesEventKind {
    fn parse(raw: &str) -> Self {
        match raw {
            "response.created" | "response.in_progress" => Self::ResponseStarted,
            "response.output_item.added" => Self::OutputItemAdded,
            "response.output_item.done" => Self::OutputItemDone,
            "response.output_text.delta" | "response.refusal.delta" => Self::TextDelta,
            "response.reasoning_summary_text.delta"
            | "response.reasoning_text.delta"
            | "response.reasoning.delta" => Self::ReasoningDelta,
            "response.function_call_arguments.delta"
            | "response.custom_tool_call_input.delta"
            | "response.mcp_call_arguments.delta" => Self::ToolCallDelta,
            "response.completed" => Self::Completed,
            "response.incomplete" => Self::Incomplete,
            "response.failed" | "error" => Self::Error,
            _ => Self::Other,
        }
    }
}

impl ProviderAdapter for OpenAiResponsesAdapter {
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
        let kind = ResponsesEventKind::parse(
            val.get("type")
                .and_then(Value::as_str)
                .or(event.event.as_deref())
                .unwrap_or(""),
        );
        let mut out = Vec::new();
        match kind {
            ResponsesEventKind::ResponseStarted => {
                if !self.started {
                    self.started = true;
                    let resp = val.get("response").unwrap_or(&val);
                    out.push(NormalizedStreamEvent::StreamStart {
                        model: opt_str(resp, "model", 160),
                        response_id: opt_str(resp, "id", 128),
                        upstream_provider: None,
                    });
                }
            }
            ResponsesEventKind::OutputItemAdded => {
                let block_index = opt_u32(&val, "output_index");
                if let Some(item) = val.get("item") {
                    let itype = item.get("type").and_then(Value::as_str).unwrap_or("");
                    if matches!(itype, "function_call" | "custom_tool_call" | "mcp_call") {
                        let call_id =
                            opt_str(item, "call_id", 128).or_else(|| opt_str(item, "id", 128));
                        let name = opt_str(item, "name", 128).unwrap_or_else(|| itype.to_string());
                        if self.active_calls.len() < MAX_ACTIVE_TOOL_BLOCKS {
                            self.active_calls.insert(block_index, call_id.clone());
                        }
                        out.push(NormalizedStreamEvent::ToolCallStart {
                            block_index,
                            call_id,
                            name,
                        });
                    }
                }
            }
            ResponsesEventKind::OutputItemDone => {
                let block_index = opt_u32(&val, "output_index");
                if let Some(call_id) = self.active_calls.remove(&block_index) {
                    out.push(NormalizedStreamEvent::ToolCallEnd {
                        block_index,
                        call_id,
                    });
                }
            }
            ResponsesEventKind::TextDelta => {
                let block_index = opt_u32(&val, "output_index");
                let bytes = val.get("delta").and_then(Value::as_str).map_or(0, str::len);
                out.push(NormalizedStreamEvent::TextDelta { block_index, bytes });
            }
            ResponsesEventKind::ReasoningDelta => {
                let block_index = opt_u32(&val, "output_index");
                let bytes = val.get("delta").and_then(Value::as_str).map_or(0, str::len);
                out.push(NormalizedStreamEvent::ReasoningDelta { block_index, bytes });
            }
            ResponsesEventKind::ToolCallDelta => {
                let block_index = opt_u32(&val, "output_index");
                let bytes = val.get("delta").and_then(Value::as_str).map_or(0, str::len);
                let call_id = opt_str(&val, "item_id", 128)
                    .or_else(|| self.active_calls.get(&block_index).cloned().flatten());
                out.push(NormalizedStreamEvent::ToolCallDelta {
                    block_index,
                    call_id,
                    bytes,
                });
            }
            ResponsesEventKind::Completed | ResponsesEventKind::Incomplete => {
                let resp = val.get("response").unwrap_or(&val);
                let usage = resp.get("usage").and_then(parse_responses_usage);
                let stop_reason = if kind == ResponsesEventKind::Incomplete {
                    resp.get("incomplete_details")
                        .and_then(|d| opt_str(d, "reason", 64))
                        .or_else(|| Some("incomplete".to_string()))
                } else {
                    opt_str(resp, "status", 64).or_else(|| Some("completed".to_string()))
                };
                out.push(NormalizedStreamEvent::StreamEnd { stop_reason, usage });
            }
            ResponsesEventKind::Error => {
                let err = val
                    .get("response")
                    .and_then(|r| r.get("error"))
                    .or_else(|| val.get("error"))
                    .unwrap_or(&val);
                out.push(NormalizedStreamEvent::StreamError {
                    error_type: opt_str(err, "type", 64),
                    code: opt_str(err, "code", 64),
                    message: opt_str(err, "message", 256)
                        .unwrap_or_else(|| "openai responses stream error".to_string()),
                });
            }
            ResponsesEventKind::Other => {}
        }
        out
    }
}

fn parse_responses_usage(u: &Value) -> Option<TokenUsage> {
    let input_tokens = opt_u64(u, "input_tokens");
    let output_tokens = opt_u64(u, "output_tokens");
    let total_tokens = opt_u64(u, "total_tokens");
    let cache_read_tokens = u
        .get("input_tokens_details")
        .and_then(|d| opt_u64(d, "cached_tokens"));
    let reasoning_tokens = u
        .get("output_tokens_details")
        .and_then(|d| opt_u64(d, "reasoning_tokens"));
    let usage = TokenUsage {
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_write_tokens: None,
        reasoning_tokens,
        total_tokens,
        cost_usd: None,
    };
    (!usage.is_empty()).then_some(usage)
}
