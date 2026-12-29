//! Passive LLM provider stream interception adapters and pre-model-router
//! harness contracts for `opencode`, `genesis-agent`, and `claude` (Claude Code).
//!
//! Layer B module: observes response byte streams incrementally in `proxy`
//! (fronting local model routers such as `genesis-router`) and `intercept`
//! (HTTP/1.1 and HTTP/2 TLS forward proxy) without mutating or delaying wire
//! payloads. Uses `wirepulse-engine` when feature `wirepulse` is enabled for
//! transport QoS scoring, agent proxy/CA environment diagnostics, and AI preset
//! metadata.

pub mod adapters;
pub mod catalog;
pub mod framers;
pub mod harness;
pub mod sink;
pub mod wirepulse_bridge;

#[cfg(test)]
mod tests;

pub use adapters::{NormalizedStreamEvent, ProviderAdapter, StreamSummary, TokenUsage};
pub use catalog::{
    ClassifiedStream, MAX_REQUEST_HINT_BYTES, ProviderId, ProviderSpec, RequestHint, StreamFraming,
    WireProtocol, classify_exchange, detect_stream_framing, extract_model_from_path,
    extract_request_hint, is_known_stream_response, refine_provider_for_protocol,
    split_host_and_path,
};
pub use framers::{
    AwsEventStreamFramer, AwsEventStreamMessage, IncrementalSseFramer, MAX_CADENCE_GAPS,
    MAX_EVENTSTREAM_FRAME_BYTES, MAX_NDJSON_LINE_BYTES, MAX_SSE_FRAME_BYTES, NdjsonFramer,
    SseEvent, StreamCadenceReport, StreamCadenceTracker, crc32_ieee, encode_aws_eventstream_frame,
    is_unexpected_sse_compression, parse_sse_block, parse_w3c_traceparent,
    parse_w3c_traceparent_id,
};
pub use harness::{HarnessEnvContract, HarnessEnvSpec, HarnessTarget, build_harness_env_contract};
pub use sink::{
    ActiveStreamTap, MAX_ANALYZE_CAPTURE_BYTES, MAX_EVENTS_PER_STREAM, MAX_RETAINED_SUMMARIES,
    ProviderFilter, STREAM_TAP_SCHEMA_V1, StreamAnalysisReport, StreamTapRecord, StreamTapSink,
    analyze_capture_file, analyze_wire_events, analyze_wire_events_indexed,
    extract_trace_id_from_headers,
};
pub use wirepulse_bridge::{
    AgentEnvDiagnostics, EnvDiagnosticIssue, StreamTransportQos, inspect_current_env,
    inspect_harness_env, sanitize_error_text, sanitize_label, score_stream_cadence,
    validate_proxy_endpoint, wirepulse_ai_preset_targets, wirepulse_enabled,
};
