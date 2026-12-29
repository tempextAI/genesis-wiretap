//! Normalized passive stream events, per-stream summary aggregation, and
//! provider-specific stream parser adapters.

pub mod anthropic;
pub mod bedrock;
pub mod google;
pub mod mistral;
pub mod openai_chat;
pub mod openai_responses;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::plugin_sdk::{
    Completeness, Correlation, Direction, EvidenceRef, Facet, Observation, Participant, ProtocolId,
    Redaction, Severity, TimestampMs,
};

use super::catalog::{ProviderId, StreamFraming, WireProtocol};
use super::framers::{AwsEventStreamMessage, SseEvent, StreamCadenceReport};
use super::wirepulse_bridge::{StreamTransportQos, sanitize_error_text, sanitize_label};

/// Maximum distinct tool names recorded per stream summary.
pub const MAX_SUMMARY_TOOLS: usize = 64;
/// Maximum concurrent in-flight tool call IDs tracked per stateful adapter.
pub(super) const MAX_ACTIVE_TOOL_BLOCKS: usize = 256;

/// Token and optional cost accounting extracted passively from provider streams.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TokenUsage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
}

impl TokenUsage {
    pub fn is_empty(&self) -> bool {
        self.input_tokens.is_none()
            && self.output_tokens.is_none()
            && self.cache_read_tokens.is_none()
            && self.cache_write_tokens.is_none()
            && self.reasoning_tokens.is_none()
            && self.total_tokens.is_none()
            && self.cost_usd.is_none()
    }

    pub fn merge_from(&mut self, other: &Self) {
        if other.input_tokens.is_some() {
            self.input_tokens = other.input_tokens;
        }
        if other.output_tokens.is_some() {
            self.output_tokens = other.output_tokens;
        }
        if other.cache_read_tokens.is_some() {
            self.cache_read_tokens = other.cache_read_tokens;
        }
        if other.cache_write_tokens.is_some() {
            self.cache_write_tokens = other.cache_write_tokens;
        }
        if other.reasoning_tokens.is_some() {
            self.reasoning_tokens = other.reasoning_tokens;
        }
        if other.total_tokens.is_some() {
            self.total_tokens = other.total_tokens;
        }
        if let Some(cost) = other.cost_usd
            && cost.is_finite()
            && cost >= 0.0
        {
            self.cost_usd = Some(cost);
        }
    }
}

/// Normalized, secret-free semantic event emitted from a provider byte stream.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NormalizedStreamEvent {
    StreamStart {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upstream_provider: Option<String>,
    },
    TextDelta {
        block_index: u32,
        bytes: usize,
    },
    ReasoningDelta {
        block_index: u32,
        bytes: usize,
    },
    ToolCallStart {
        block_index: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        name: String,
    },
    ToolCallDelta {
        block_index: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        bytes: usize,
    },
    ToolCallEnd {
        block_index: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
    },
    Usage {
        usage: TokenUsage,
    },
    Keepalive {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    StreamEnd {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop_reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage: Option<TokenUsage>,
    },
    StreamError {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        message: String,
    },
}

/// Per-provider incremental stream parser.
pub trait ProviderAdapter: Send {
    fn on_sse(&mut self, _event: &SseEvent) -> Vec<NormalizedStreamEvent> {
        Vec::new()
    }

    fn on_aws_eventstream(&mut self, _msg: &AwsEventStreamMessage) -> Vec<NormalizedStreamEvent> {
        Vec::new()
    }

    fn on_ndjson(&mut self, _line: &str) -> Vec<NormalizedStreamEvent> {
        Vec::new()
    }
}

/// Construct the provider adapter for a classified wire protocol.
pub fn build_adapter(protocol: WireProtocol) -> Box<dyn ProviderAdapter> {
    match protocol {
        WireProtocol::AnthropicMessages => Box::new(anthropic::AnthropicAdapter::default()),
        WireProtocol::OpenAiResponses => {
            Box::new(openai_responses::OpenAiResponsesAdapter::default())
        }
        WireProtocol::OpenAiChatCompletions | WireProtocol::OllamaNdjson => {
            Box::new(openai_chat::OpenAiChatAdapter::default())
        }
        WireProtocol::GoogleGenerateContent | WireProtocol::GoogleInteractions => {
            Box::new(google::GoogleGeminiAdapter::default())
        }
        WireProtocol::MistralConversations => Box::new(mistral::MistralAdapter::default()),
        WireProtocol::AwsBedrockConverse | WireProtocol::AwsBedrockInvoke => {
            Box::new(bedrock::BedrockAdapter::default())
        }
    }
}

/// Aggregated passive observation summary for one completed or failed stream.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StreamSummary {
    pub exchange_id: u64,
    pub provider: ProviderId,
    pub protocol: WireProtocol,
    pub framing: StreamFraming,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub host: String,
    pub path: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    pub text_deltas: u64,
    pub text_bytes: u64,
    pub reasoning_deltas: u64,
    pub reasoning_bytes: u64,
    pub tool_calls: Vec<String>,
    pub tool_call_deltas: u64,
    pub keepalives: u64,
    pub error_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub usage: TokenUsage,
    pub cadence: StreamCadenceReport,
    pub transport_qos: StreamTransportQos,
    pub completed: bool,
}

impl StreamSummary {
    /// Convert this stream summary into a validated `plugin_sdk::Observation`
    /// with metric, conversation, and failure facets.
    pub fn to_plugin_observation(
        &self,
        source: &str,
        observed_at_ms: u64,
    ) -> Result<Observation, String> {
        let ts = TimestampMs::new(observed_at_ms.max(1)).map_err(|e| e.to_string())?;
        let protocol = ProtocolId::new(self.provider.as_str()).map_err(|e| e.to_string())?;
        let mut attributes = BTreeMap::new();
        attributes.insert("exchange_id".to_string(), json!(self.exchange_id));
        attributes.insert(
            "provider".to_string(),
            Value::String(self.provider.as_str().to_string()),
        );
        attributes.insert(
            "wire_protocol".to_string(),
            Value::String(self.protocol.as_str().to_string()),
        );
        attributes.insert(
            "framing".to_string(),
            Value::String(self.framing.as_str().to_string()),
        );
        attributes.insert("status".to_string(), json!(self.status));
        attributes.insert(
            "host".to_string(),
            Value::String(sanitize_label(&self.host, 128)),
        );
        if let Some(harness) = &self.harness {
            attributes.insert(
                "harness".to_string(),
                Value::String(sanitize_label(harness, 64)),
            );
        }
        if let Some(model) = &self.model {
            attributes.insert(
                "model".to_string(),
                Value::String(sanitize_label(model, 128)),
            );
        }
        if let Some(upstream) = &self.upstream_provider {
            attributes.insert(
                "upstream_provider".to_string(),
                Value::String(sanitize_label(upstream, 64)),
            );
        }
        if let Some(stop) = &self.stop_reason {
            attributes.insert(
                "stop_reason".to_string(),
                Value::String(sanitize_label(stop, 64)),
            );
        }
        attributes.insert("text_deltas".to_string(), json!(self.text_deltas));
        attributes.insert("reasoning_deltas".to_string(), json!(self.reasoning_deltas));
        attributes.insert("tool_call_count".to_string(), json!(self.tool_calls.len()));
        attributes.insert(
            "buffering_suspected".to_string(),
            json!(self.cadence.buffering_suspected),
        );
        attributes.insert(
            "qos_band".to_string(),
            Value::String(self.transport_qos.band.clone()),
        );

        let mut facets = vec![
            Facet::Conversation {
                phase: "passive_stream".to_string(),
                state: if self.completed && self.error_count == 0 {
                    "completed".to_string()
                } else {
                    "failed".to_string()
                },
            },
            Facet::Metric {
                name: "elapsed_ms".to_string(),
                value: self.cadence.elapsed_ms,
                unit: Some("ms".to_string()),
            },
            Facet::Metric {
                name: "events_received".to_string(),
                value: self.cadence.events_received as f64,
                unit: Some("events".to_string()),
            },
            Facet::Metric {
                name: "transport_qos_score".to_string(),
                value: f64::from(self.transport_qos.score),
                unit: Some("score".to_string()),
            },
        ];
        if let Some(ttfe) = self.cadence.ttfe_ms {
            facets.push(Facet::Metric {
                name: "ttfe_ms".to_string(),
                value: ttfe,
                unit: Some("ms".to_string()),
            });
        }
        if let Some(input) = self.usage.input_tokens {
            facets.push(Facet::Metric {
                name: "input_tokens".to_string(),
                value: input as f64,
                unit: Some("tokens".to_string()),
            });
        }
        if let Some(output) = self.usage.output_tokens {
            facets.push(Facet::Metric {
                name: "output_tokens".to_string(),
                value: output as f64,
                unit: Some("tokens".to_string()),
            });
        }
        if let Some(reasoning) = self.usage.reasoning_tokens {
            facets.push(Facet::Metric {
                name: "reasoning_tokens".to_string(),
                value: reasoning as f64,
                unit: Some("tokens".to_string()),
            });
        }
        if let Some(err) = &self.last_error {
            facets.push(Facet::Failure {
                code: "stream_error".to_string(),
                retryable: true,
                cause: Some(sanitize_error_text(err, 256)),
            });
        }

        let summary_text = sanitize_label(
            &format!(
                "{} {} model={} events={} status={} qos={}",
                self.provider.as_str(),
                self.protocol.as_str(),
                self.model.as_deref().unwrap_or("unknown"),
                self.cadence.events_received,
                self.status,
                self.transport_qos.score
            ),
            512,
        );

        let severity = if self.error_count > 0 || self.status >= 400 || !self.completed {
            Severity::Error
        } else if self.cadence.buffering_suspected {
            Severity::Warning
        } else {
            Severity::Info
        };

        let mut participants = vec![Participant {
            id: self.provider.as_str().to_string(),
            role: "provider".to_string(),
            identity: crate::plugin_sdk::IdentityConfidence::Inferred,
        }];
        if let Some(harness) = &self.harness {
            participants.push(Participant {
                id: sanitize_label(harness, 64),
                role: "harness".to_string(),
                identity: crate::plugin_sdk::IdentityConfidence::Claimed,
            });
        }

        let obs = Observation {
            id: format!("stream-{}-{}", self.provider.as_str(), self.exchange_id),
            observed_at_ms: ts,
            protocol,
            kind: "provider.stream.summary".to_string(),
            summary: summary_text,
            severity,
            direction: Direction::ServerToClient,
            correlation: Correlation {
                request_id: Some(format!("ex-{}", self.exchange_id)),
                message_id: self
                    .response_id
                    .as_deref()
                    .map(|s| sanitize_label(s, 120))
                    .filter(|s| !s.is_empty()),
                parent_id: None,
                conversation_id: None,
                task_id: None,
                trace_id: self.trace_id.clone(),
            },
            participants,
            attributes,
            facets,
            evidence: EvidenceRef {
                source: sanitize_label(source, 128),
                source_schema: "ai.tempext.genesis-wiretap.stream/v1".to_string(),
                source_id: Some(format!("ex-{}", self.exchange_id)),
                sequence: Some(self.exchange_id),
                captured_at_ms: ts,
                completeness: if self.completed {
                    Completeness::Complete
                } else {
                    Completeness::Partial
                },
                redaction: Redaction::Partial,
                hash_blake3: None,
            },
        };
        obs.validate().map_err(|e| e.to_string())?;
        Ok(obs)
    }
}

pub(super) fn opt_str(value: &Value, key: &str, max_chars: usize) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(|s| sanitize_label(s, max_chars))
        .filter(|s| !s.is_empty())
}

pub(super) fn opt_u64(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(Value::as_u64)
}

pub(super) fn opt_u32(value: &Value, key: &str) -> u32 {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
}
