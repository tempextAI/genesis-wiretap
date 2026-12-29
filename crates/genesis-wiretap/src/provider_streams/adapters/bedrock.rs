//! Amazon Bedrock binary AWS EventStream adapter supporting both
//! ConverseStream (`/converse-stream`) and InvokeModelWithResponseStream
//! (`/invoke-with-response-stream`, including Anthropic-on-Bedrock JSON chunks).

use std::collections::BTreeMap;

use base64::Engine as _;
use serde_json::Value;

use super::super::framers::AwsEventStreamMessage;
use super::anthropic::AnthropicAdapter;
use super::{
    MAX_ACTIVE_TOOL_BLOCKS, NormalizedStreamEvent, ProviderAdapter, TokenUsage, opt_str, opt_u32,
    opt_u64,
};

#[derive(Default)]
pub struct BedrockAdapter {
    tool_blocks: BTreeMap<u32, Option<String>>,
    anthropic: AnthropicAdapter,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BedrockEventKind {
    Chunk,
    MessageStart,
    ContentBlockStart,
    ContentBlockDelta,
    ContentBlockStop,
    MessageStop,
    Metadata,
    Other,
}

impl BedrockEventKind {
    fn parse(raw: &str) -> Self {
        match raw {
            "chunk" => Self::Chunk,
            "messageStart" => Self::MessageStart,
            "contentBlockStart" => Self::ContentBlockStart,
            "contentBlockDelta" => Self::ContentBlockDelta,
            "contentBlockStop" => Self::ContentBlockStop,
            "messageStop" => Self::MessageStop,
            "metadata" => Self::Metadata,
            _ => Self::Other,
        }
    }
}

impl ProviderAdapter for BedrockAdapter {
    fn on_aws_eventstream(&mut self, msg: &AwsEventStreamMessage) -> Vec<NormalizedStreamEvent> {
        if msg.message_type.as_deref() == Some("exception")
            || msg.message_type.as_deref() == Some("error")
        {
            let err_text = serde_json::from_slice::<Value>(&msg.payload)
                .ok()
                .and_then(|v| opt_str(&v, "message", 256))
                .unwrap_or_else(|| "bedrock eventstream exception".to_string());
            return vec![NormalizedStreamEvent::StreamError {
                error_type: msg
                    .exception_type
                    .clone()
                    .or_else(|| msg.message_type.clone()),
                code: None,
                message: err_text,
            }];
        }

        let kind = BedrockEventKind::parse(msg.event_type.as_deref().unwrap_or(""));
        let Ok(val) = serde_json::from_slice::<Value>(&msg.payload) else {
            return Vec::new();
        };

        // InvokeModelWithResponseStream wraps provider JSON inside base64 `bytes`.
        if kind == BedrockEventKind::Chunk
            && let Some(encoded) = val.get("bytes").and_then(Value::as_str)
            && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded)
            && let Ok(text) = std::str::from_utf8(&decoded)
        {
            return self.anthropic.parse_json(None, text);
        }

        let mut out = Vec::new();
        match kind {
            BedrockEventKind::MessageStart => {
                out.push(NormalizedStreamEvent::StreamStart {
                    model: None,
                    response_id: None,
                    upstream_provider: Some("amazon-bedrock".to_string()),
                });
            }
            BedrockEventKind::ContentBlockStart => {
                let block_index = opt_u32(&val, "contentBlockIndex");
                if let Some(tool) = val.get("start").and_then(|s| s.get("toolUse")) {
                    let call_id = opt_str(tool, "toolUseId", 128);
                    let name = opt_str(tool, "name", 128).unwrap_or_else(|| "tool_use".to_string());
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
            BedrockEventKind::ContentBlockDelta => {
                let block_index = opt_u32(&val, "contentBlockIndex");
                if let Some(delta) = val.get("delta") {
                    if let Some(text) = delta.get("text").and_then(Value::as_str)
                        && !text.is_empty()
                    {
                        out.push(NormalizedStreamEvent::TextDelta {
                            block_index,
                            bytes: text.len(),
                        });
                    }
                    if let Some(rc) = delta.get("reasoningContent") {
                        let bytes = rc
                            .get("text")
                            .or_else(|| rc.get("signature"))
                            .and_then(Value::as_str)
                            .map_or(0, str::len);
                        if bytes > 0 {
                            out.push(NormalizedStreamEvent::ReasoningDelta { block_index, bytes });
                        }
                    }
                    if let Some(tu) = delta.get("toolUse")
                        && let Some(input) = tu.get("input").and_then(Value::as_str)
                        && !input.is_empty()
                    {
                        let call_id = self.tool_blocks.get(&block_index).cloned().flatten();
                        out.push(NormalizedStreamEvent::ToolCallDelta {
                            block_index,
                            call_id,
                            bytes: input.len(),
                        });
                    }
                }
            }
            BedrockEventKind::ContentBlockStop => {
                let block_index = opt_u32(&val, "contentBlockIndex");
                if let Some(call_id) = self.tool_blocks.remove(&block_index) {
                    out.push(NormalizedStreamEvent::ToolCallEnd {
                        block_index,
                        call_id,
                    });
                }
            }
            BedrockEventKind::MessageStop => {
                out.push(NormalizedStreamEvent::StreamEnd {
                    stop_reason: opt_str(&val, "stopReason", 64),
                    usage: None,
                });
            }
            BedrockEventKind::Metadata => {
                if let Some(usage) = val.get("usage").and_then(parse_bedrock_usage) {
                    out.push(NormalizedStreamEvent::Usage { usage });
                }
            }
            BedrockEventKind::Chunk | BedrockEventKind::Other => {}
        }
        out
    }
}

fn parse_bedrock_usage(u: &Value) -> Option<TokenUsage> {
    let usage = TokenUsage {
        input_tokens: opt_u64(u, "inputTokens"),
        output_tokens: opt_u64(u, "outputTokens"),
        cache_read_tokens: opt_u64(u, "cacheReadInputTokens"),
        cache_write_tokens: opt_u64(u, "cacheWriteInputTokens"),
        reasoning_tokens: None,
        total_tokens: opt_u64(u, "totalTokens"),
        cost_usd: None,
    };
    (!usage.is_empty()).then_some(usage)
}
