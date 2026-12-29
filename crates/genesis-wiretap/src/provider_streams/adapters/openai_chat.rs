//! OpenAI Chat Completions and compatible provider SSE adapter (`openai-chat`,
//! `deepseek`, `groq`, `kimi`/`moonshot`, `zai`/`zhipu`, `qwen`, `xai`,
//! `openrouter`, `local-router`) plus Ollama NDJSON stream adapter.

use std::collections::BTreeMap;

use serde_json::Value;

use super::super::framers::SseEvent;
use super::{
    MAX_ACTIVE_TOOL_BLOCKS, NormalizedStreamEvent, ProviderAdapter, TokenUsage, opt_str, opt_u32,
    opt_u64,
};

#[derive(Default)]
pub struct OpenAiChatAdapter {
    started: bool,
    finish_reason: Option<String>,
    tool_calls: BTreeMap<u32, Option<String>>,
}

impl OpenAiChatAdapter {
    fn parse_chat_chunk(&mut self, val: &Value) -> Vec<NormalizedStreamEvent> {
        let mut out = Vec::new();
        if let Some(err) = val.get("error") {
            out.push(NormalizedStreamEvent::StreamError {
                error_type: opt_str(err, "type", 64),
                code: opt_str(err, "code", 64).or_else(|| {
                    err.get("code")
                        .and_then(Value::as_i64)
                        .map(|c| c.to_string())
                }),
                message: opt_str(err, "message", 256)
                    .unwrap_or_else(|| "chat completions stream error".to_string()),
            });
            return out;
        }

        if !self.started {
            let model = opt_str(val, "model", 160);
            let response_id = opt_str(val, "id", 128);
            let upstream_provider = opt_str(val, "provider", 64);
            if model.is_some() || response_id.is_some() || upstream_provider.is_some() {
                self.started = true;
                out.push(NormalizedStreamEvent::StreamStart {
                    model,
                    response_id,
                    upstream_provider,
                });
            }
        }

        if let Some(choices) = val.get("choices").and_then(Value::as_array) {
            for choice in choices {
                let choice_index = opt_u32(choice, "index");
                if let Some(delta) = choice.get("delta") {
                    if let Some(content) = delta.get("content").and_then(Value::as_str)
                        && !content.is_empty()
                    {
                        out.push(NormalizedStreamEvent::TextDelta {
                            block_index: choice_index,
                            bytes: content.len(),
                        });
                    }
                    if let Some(reasoning) = delta
                        .get("reasoning_content")
                        .or_else(|| delta.get("reasoning"))
                        .and_then(Value::as_str)
                        && !reasoning.is_empty()
                    {
                        out.push(NormalizedStreamEvent::ReasoningDelta {
                            block_index: choice_index,
                            bytes: reasoning.len(),
                        });
                    }
                    if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
                        for call in calls {
                            let idx = opt_u32(call, "index");
                            let call_id = opt_str(call, "id", 128);
                            if let Some(func) = call.get("function") {
                                if let Some(name) = opt_str(func, "name", 128) {
                                    if self.tool_calls.len() < MAX_ACTIVE_TOOL_BLOCKS {
                                        self.tool_calls.insert(idx, call_id.clone());
                                    }
                                    out.push(NormalizedStreamEvent::ToolCallStart {
                                        block_index: idx,
                                        call_id: call_id.clone(),
                                        name,
                                    });
                                }
                                if let Some(args) = func.get("arguments").and_then(Value::as_str)
                                    && !args.is_empty()
                                {
                                    let resolved_id = call_id
                                        .or_else(|| self.tool_calls.get(&idx).cloned().flatten());
                                    out.push(NormalizedStreamEvent::ToolCallDelta {
                                        block_index: idx,
                                        call_id: resolved_id,
                                        bytes: args.len(),
                                    });
                                }
                            }
                        }
                    }
                }
                if let Some(reason) = opt_str(choice, "finish_reason", 64) {
                    self.finish_reason = Some(reason);
                    self.tool_calls = BTreeMap::new();
                }
            }
        }

        // Standard OpenAI usage, OpenRouter cost, DeepSeek cache hits, and Groq x_groq.usage.
        let usage_val = val
            .get("usage")
            .or_else(|| val.get("x_groq").and_then(|g| g.get("usage")));
        if let Some(usage) = usage_val.and_then(parse_chat_usage) {
            out.push(NormalizedStreamEvent::Usage { usage });
        }

        out
    }
}

impl ProviderAdapter for OpenAiChatAdapter {
    fn on_sse(&mut self, event: &SseEvent) -> Vec<NormalizedStreamEvent> {
        if event.is_done {
            self.tool_calls = BTreeMap::new();
            return vec![NormalizedStreamEvent::StreamEnd {
                stop_reason: self
                    .finish_reason
                    .take()
                    .or_else(|| Some("stop".to_string())),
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
        self.parse_chat_chunk(&val)
    }

    fn on_ndjson(&mut self, line: &str) -> Vec<NormalizedStreamEvent> {
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(err) = opt_str(&val, "error", 256) {
            out.push(NormalizedStreamEvent::StreamError {
                error_type: Some("ollama_error".to_string()),
                code: None,
                message: err,
            });
            return out;
        }
        if !self.started
            && let Some(model) = opt_str(&val, "model", 160)
        {
            self.started = true;
            out.push(NormalizedStreamEvent::StreamStart {
                model: Some(model),
                response_id: None,
                upstream_provider: Some("ollama".to_string()),
            });
        }
        if let Some(msg) = val.get("message") {
            if let Some(content) = msg.get("content").and_then(Value::as_str)
                && !content.is_empty()
            {
                out.push(NormalizedStreamEvent::TextDelta {
                    block_index: 0,
                    bytes: content.len(),
                });
            }
            if let Some(thinking) = msg.get("thinking").and_then(Value::as_str)
                && !thinking.is_empty()
            {
                out.push(NormalizedStreamEvent::ReasoningDelta {
                    block_index: 0,
                    bytes: thinking.len(),
                });
            }
            if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
                for (idx, call) in calls.iter().enumerate() {
                    if let Some(name) = call.get("function").and_then(|f| opt_str(f, "name", 128)) {
                        out.push(NormalizedStreamEvent::ToolCallStart {
                            block_index: u32::try_from(idx).unwrap_or(0),
                            call_id: None,
                            name,
                        });
                    }
                }
            }
        } else if let Some(resp) = val.get("response").and_then(Value::as_str)
            && !resp.is_empty()
        {
            out.push(NormalizedStreamEvent::TextDelta {
                block_index: 0,
                bytes: resp.len(),
            });
        }

        if val.get("done").and_then(Value::as_bool) == Some(true) {
            let input_tokens = opt_u64(&val, "prompt_eval_count");
            let output_tokens = opt_u64(&val, "eval_count");
            let total_tokens = match (input_tokens, output_tokens) {
                (Some(i), Some(o)) => Some(i.saturating_add(o)),
                _ => None,
            };
            let usage = TokenUsage {
                input_tokens,
                output_tokens,
                cache_read_tokens: None,
                cache_write_tokens: None,
                reasoning_tokens: None,
                total_tokens,
                cost_usd: None,
            };
            out.push(NormalizedStreamEvent::StreamEnd {
                stop_reason: opt_str(&val, "done_reason", 64).or_else(|| Some("stop".to_string())),
                usage: (!usage.is_empty()).then_some(usage),
            });
        }
        out
    }
}

fn parse_chat_usage(u: &Value) -> Option<TokenUsage> {
    let input_tokens = opt_u64(u, "prompt_tokens").or_else(|| opt_u64(u, "input_tokens"));
    let output_tokens = opt_u64(u, "completion_tokens").or_else(|| opt_u64(u, "output_tokens"));
    let total_tokens = opt_u64(u, "total_tokens");
    let cache_read_tokens = u
        .get("prompt_tokens_details")
        .and_then(|d| opt_u64(d, "cached_tokens"))
        .or_else(|| opt_u64(u, "prompt_cache_hit_tokens"));
    let cache_write_tokens = u
        .get("prompt_tokens_details")
        .and_then(|d| opt_u64(d, "cache_write_tokens"));
    let reasoning_tokens = u
        .get("completion_tokens_details")
        .and_then(|d| opt_u64(d, "reasoning_tokens"));
    let cost_usd = u
        .get("cost")
        .and_then(Value::as_f64)
        .filter(|c| c.is_finite() && *c >= 0.0);

    let usage = TokenUsage {
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_write_tokens,
        reasoning_tokens,
        total_tokens,
        cost_usd,
    };
    (!usage.is_empty()).then_some(usage)
}
