//! Anthropic Messages SSE stream adapter (`anthropic`, `minimax`,
//! OpenRouter Anthropic route, and `genesis-router` `/v1/messages`).

use std::collections::BTreeMap;

use serde_json::Value;

use super::super::framers::SseEvent;
use super::{
    MAX_ACTIVE_TOOL_BLOCKS, NormalizedStreamEvent, ProviderAdapter, TokenUsage, opt_str, opt_u32,
    opt_u64,
};

#[derive(Default)]
pub struct AnthropicAdapter {
    tool_blocks: BTreeMap<u32, Option<String>>,
    last_stop_reason: Option<String>,
}

impl AnthropicAdapter {
    /// Parse one Anthropic Messages JSON payload (also reused by Bedrock
    /// `invoke-with-response-stream` wrapped Anthropic chunks).
    pub fn parse_json(
        &mut self,
        event_hint: Option<&str>,
        data: &str,
    ) -> Vec<NormalizedStreamEvent> {
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return Vec::new();
        };
        let kind = val
            .get("type")
            .and_then(Value::as_str)
            .or(event_hint)
            .unwrap_or("");
        let mut out = Vec::new();
        match kind {
            "message_start" => {
                if let Some(msg) = val.get("message") {
                    out.push(NormalizedStreamEvent::StreamStart {
                        model: opt_str(msg, "model", 160),
                        response_id: opt_str(msg, "id", 128),
                        upstream_provider: None,
                    });
                    if let Some(usage) = msg.get("usage").and_then(parse_anthropic_usage) {
                        out.push(NormalizedStreamEvent::Usage { usage });
                    }
                }
            }
            "content_block_start" => {
                let block_index = opt_u32(&val, "index");
                if let Some(block) = val.get("content_block") {
                    let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                    if matches!(btype, "tool_use" | "server_tool_use" | "mcp_tool_use") {
                        let call_id = opt_str(block, "id", 128);
                        let name = opt_str(block, "name", 128)
                            .unwrap_or_else(|| "unknown_tool".to_string());
                        if self.tool_blocks.len() < MAX_ACTIVE_TOOL_BLOCKS {
                            self.tool_blocks.insert(block_index, call_id.clone());
                        }
                        out.push(NormalizedStreamEvent::ToolCallStart {
                            block_index,
                            call_id,
                            name,
                        });
                    }
                }
            }
            "content_block_delta" => {
                let block_index = opt_u32(&val, "index");
                if let Some(delta) = val.get("delta") {
                    let dtype = delta.get("type").and_then(Value::as_str).unwrap_or("");
                    match dtype {
                        "text_delta" => {
                            let bytes = delta
                                .get("text")
                                .and_then(Value::as_str)
                                .map_or(0, str::len);
                            out.push(NormalizedStreamEvent::TextDelta { block_index, bytes });
                        }
                        "thinking_delta" | "signature_delta" => {
                            let bytes = delta
                                .get("thinking")
                                .or_else(|| delta.get("signature"))
                                .and_then(Value::as_str)
                                .map_or(0, str::len);
                            out.push(NormalizedStreamEvent::ReasoningDelta { block_index, bytes });
                        }
                        "input_json_delta" => {
                            let bytes = delta
                                .get("partial_json")
                                .and_then(Value::as_str)
                                .map_or(0, str::len);
                            let call_id = self.tool_blocks.get(&block_index).cloned().flatten();
                            out.push(NormalizedStreamEvent::ToolCallDelta {
                                block_index,
                                call_id,
                                bytes,
                            });
                        }
                        _ => {}
                    }
                }
            }
            "content_block_stop" => {
                let block_index = opt_u32(&val, "index");
                if let Some(call_id) = self.tool_blocks.remove(&block_index) {
                    out.push(NormalizedStreamEvent::ToolCallEnd {
                        block_index,
                        call_id,
                    });
                }
            }
            "message_delta" => {
                if let Some(delta) = val.get("delta")
                    && let Some(reason) = opt_str(delta, "stop_reason", 64)
                {
                    self.last_stop_reason = Some(reason);
                }
                if let Some(usage) = val.get("usage").and_then(parse_anthropic_usage) {
                    out.push(NormalizedStreamEvent::Usage { usage });
                }
            }
            "message_stop" => {
                out.push(NormalizedStreamEvent::StreamEnd {
                    stop_reason: self.last_stop_reason.take(),
                    usage: None,
                });
            }
            "ping" => {
                out.push(NormalizedStreamEvent::Keepalive { note: None });
            }
            "error" => {
                let err = val.get("error").unwrap_or(&val);
                out.push(NormalizedStreamEvent::StreamError {
                    error_type: opt_str(err, "type", 64),
                    code: opt_str(err, "code", 64),
                    message: opt_str(err, "message", 256)
                        .unwrap_or_else(|| "anthropic stream error".to_string()),
                });
            }
            _ => {}
        }
        out
    }
}

impl ProviderAdapter for AnthropicAdapter {
    fn on_sse(&mut self, event: &SseEvent) -> Vec<NormalizedStreamEvent> {
        if event.data.trim().is_empty() {
            if event.comment.is_some() {
                return vec![NormalizedStreamEvent::Keepalive {
                    note: event.comment.clone(),
                }];
            }
            return Vec::new();
        }
        self.parse_json(event.event.as_deref(), &event.data)
    }
}

fn parse_anthropic_usage(u: &Value) -> Option<TokenUsage> {
    let usage = TokenUsage {
        input_tokens: opt_u64(u, "input_tokens"),
        output_tokens: opt_u64(u, "output_tokens"),
        cache_read_tokens: opt_u64(u, "cache_read_input_tokens"),
        cache_write_tokens: opt_u64(u, "cache_creation_input_tokens"),
        reasoning_tokens: None,
        total_tokens: None,
        cost_usd: None,
    };
    (!usage.is_empty()).then_some(usage)
}
