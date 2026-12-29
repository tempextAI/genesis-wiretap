//! Google Gemini (`streamGenerateContent?alt=sse`), Vertex AI, and Google AI
//! Interactions SSE stream adapter.

use serde_json::Value;

use super::super::framers::SseEvent;
use super::{NormalizedStreamEvent, ProviderAdapter, TokenUsage, opt_str, opt_u64};

#[derive(Default)]
pub struct GoogleGeminiAdapter {
    started: bool,
    finish_reason: Option<String>,
}

impl ProviderAdapter for GoogleGeminiAdapter {
    fn on_sse(&mut self, event: &SseEvent) -> Vec<NormalizedStreamEvent> {
        if event.is_done {
            return vec![NormalizedStreamEvent::StreamEnd {
                stop_reason: self.finish_reason.take(),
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

        // Interactions SSE envelope (`interaction.start`, `content.delta`, `interaction.complete`).
        if let Some(ev_type) = val
            .get("event_type")
            .or_else(|| val.get("type"))
            .and_then(Value::as_str)
            .or(event.event.as_deref())
            && (ev_type.starts_with("interaction.") || ev_type.starts_with("content."))
        {
            return self.parse_interactions(ev_type, &val);
        }

        self.parse_generate_content(&val)
    }
}

impl GoogleGeminiAdapter {
    fn parse_generate_content(&mut self, val: &Value) -> Vec<NormalizedStreamEvent> {
        let mut out = Vec::new();
        if let Some(err) = val.get("error") {
            out.push(NormalizedStreamEvent::StreamError {
                error_type: opt_str(err, "status", 64),
                code: err
                    .get("code")
                    .and_then(Value::as_i64)
                    .map(|c| c.to_string()),
                message: opt_str(err, "message", 256)
                    .unwrap_or_else(|| "google gemini stream error".to_string()),
            });
            return out;
        }

        if !self.started {
            let model = opt_str(val, "modelVersion", 160);
            let response_id = opt_str(val, "responseId", 128);
            if model.is_some() || response_id.is_some() {
                self.started = true;
                out.push(NormalizedStreamEvent::StreamStart {
                    model,
                    response_id,
                    upstream_provider: None,
                });
            }
        }

        if let Some(candidates) = val.get("candidates").and_then(Value::as_array) {
            for (cand_idx, cand) in candidates.iter().enumerate() {
                let block_index = u32::try_from(cand_idx).unwrap_or(0);
                if let Some(parts) = cand
                    .get("content")
                    .and_then(|c| c.get("parts"))
                    .and_then(Value::as_array)
                {
                    for part in parts {
                        let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
                        if let Some(text) = part.get("text").and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            if is_thought {
                                out.push(NormalizedStreamEvent::ReasoningDelta {
                                    block_index,
                                    bytes: text.len(),
                                });
                            } else {
                                out.push(NormalizedStreamEvent::TextDelta {
                                    block_index,
                                    bytes: text.len(),
                                });
                            }
                        }
                        if let Some(fc) = part.get("functionCall") {
                            let name = opt_str(fc, "name", 128)
                                .unwrap_or_else(|| "function_call".to_string());
                            let call_id = opt_str(fc, "id", 128);
                            out.push(NormalizedStreamEvent::ToolCallStart {
                                block_index,
                                call_id: call_id.clone(),
                                name,
                            });
                            out.push(NormalizedStreamEvent::ToolCallEnd {
                                block_index,
                                call_id,
                            });
                        }
                    }
                }
                if let Some(reason) = opt_str(cand, "finishReason", 64) {
                    self.finish_reason = Some(reason);
                }
            }
        }

        if let Some(usage) = val.get("usageMetadata").and_then(parse_gemini_usage) {
            out.push(NormalizedStreamEvent::Usage { usage });
        }

        if let Some(reason) = self.finish_reason.take() {
            out.push(NormalizedStreamEvent::StreamEnd {
                stop_reason: Some(reason),
                usage: None,
            });
        }

        out
    }

    fn parse_interactions(&mut self, ev_type: &str, val: &Value) -> Vec<NormalizedStreamEvent> {
        let mut out = Vec::new();
        match ev_type {
            "interaction.start" => {
                let interaction = val.get("interaction").unwrap_or(val);
                self.started = true;
                out.push(NormalizedStreamEvent::StreamStart {
                    model: opt_str(interaction, "model", 160),
                    response_id: opt_str(interaction, "id", 128),
                    upstream_provider: None,
                });
            }
            "content.delta" => {
                let block_index = val
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0);
                if let Some(delta) = val.get("delta") {
                    let dtype = delta.get("type").and_then(Value::as_str).unwrap_or("");
                    match dtype {
                        "text" => {
                            let bytes = delta
                                .get("text")
                                .and_then(Value::as_str)
                                .map_or(0, str::len);
                            out.push(NormalizedStreamEvent::TextDelta { block_index, bytes });
                        }
                        "thought" | "thought_summary" => {
                            let bytes = delta
                                .get("thought")
                                .or_else(|| delta.get("text"))
                                .and_then(Value::as_str)
                                .map_or(0, str::len);
                            out.push(NormalizedStreamEvent::ReasoningDelta { block_index, bytes });
                        }
                        "function_call" => {
                            let name = opt_str(delta, "name", 128)
                                .unwrap_or_else(|| "function_call".to_string());
                            let call_id = opt_str(delta, "id", 128);
                            out.push(NormalizedStreamEvent::ToolCallStart {
                                block_index,
                                call_id,
                                name,
                            });
                        }
                        _ => {}
                    }
                }
            }
            "interaction.complete" => {
                let interaction = val.get("interaction").unwrap_or(val);
                let usage = interaction.get("usage").and_then(parse_interactions_usage);
                out.push(NormalizedStreamEvent::StreamEnd {
                    stop_reason: opt_str(interaction, "status", 64)
                        .or_else(|| Some("completed".to_string())),
                    usage,
                });
            }
            _ => {}
        }
        out
    }
}

fn parse_gemini_usage(u: &Value) -> Option<TokenUsage> {
    let usage = TokenUsage {
        input_tokens: opt_u64(u, "promptTokenCount"),
        output_tokens: opt_u64(u, "candidatesTokenCount"),
        cache_read_tokens: opt_u64(u, "cachedContentTokenCount"),
        cache_write_tokens: None,
        reasoning_tokens: opt_u64(u, "thoughtsTokenCount"),
        total_tokens: opt_u64(u, "totalTokenCount"),
        cost_usd: None,
    };
    (!usage.is_empty()).then_some(usage)
}

fn parse_interactions_usage(u: &Value) -> Option<TokenUsage> {
    let usage = TokenUsage {
        input_tokens: opt_u64(u, "total_input_tokens").or_else(|| opt_u64(u, "input_tokens")),
        output_tokens: opt_u64(u, "total_output_tokens").or_else(|| opt_u64(u, "output_tokens")),
        cache_read_tokens: opt_u64(u, "total_cached_tokens"),
        cache_write_tokens: None,
        reasoning_tokens: opt_u64(u, "total_thought_tokens"),
        total_tokens: opt_u64(u, "total_tokens"),
        cost_usd: None,
    };
    (!usage.is_empty()).then_some(usage)
}
