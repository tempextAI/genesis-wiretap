//! Pure-Rust zero-dependency OpenTelemetry Protocol JSON (`ExportTraceServiceRequest`)
//! exporter for HTTP/1.1, HTTP/2, WebSocket, GraphQL, gRPC, MCP/stdio JSON-RPC,
//! and all 15 passive LLM provider stream adapters.
//!
//! Privacy contract: query strings, URL fragments, URL userinfo, raw request and
//! response bodies, and raw headers are never emitted into OTLP attributes.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::{PairedExchange, exchange_matches, header_value_ci, is_http_method, primary_response};
use crate::inspect::{
    FilterExpr, GraphQlInfo, GrpcInfo, graphql, grpc, is_http2_version, proto_for_method,
};
use crate::log::{WireEvent, header_pairs, is_sensitive_header};
use crate::provider_streams::{
    StreamSummary, classify_exchange, extract_model_from_path, extract_request_hint,
    parse_w3c_traceparent, refine_provider_for_protocol, sanitize_error_text, sanitize_label,
    split_host_and_path,
};

const MAX_OTLP_EVENTS_PER_SPAN: usize = 64;
const MAX_OTLP_TOOL_NAMES: usize = 32;
const MAX_JSONRPC_INSPECT_BYTES: usize = 64 * 1024;
const NS_PER_MS: u64 = 1_000_000;
const SPAN_KIND_SERVER: u64 = 2;
const SPAN_KIND_CLIENT: u64 = 3;
const STATUS_UNSET: u64 = 0;
const STATUS_OK: u64 = 1;
const STATUS_ERROR: u64 = 2;

pub(super) fn render(
    exchanges: &[PairedExchange],
    streams_by_session: &BTreeMap<(usize, u64), StreamSummary>,
    filter: Option<&FilterExpr>,
) -> Result<String, String> {
    let mut spans = Vec::with_capacity(exchanges.len());
    for exchange in exchanges {
        let WireEvent::Request { id, .. } = &exchange.req else {
            continue;
        };
        if let Some(expr) = filter
            && !exchange_matches(exchange, expr)
        {
            continue;
        }
        let summary = streams_by_session.get(&(exchange.session_idx, *id));
        if let Some(span) = build_span(exchange, summary) {
            spans.push(span);
        }
    }

    let version = env!("CARGO_PKG_VERSION");
    let root = json!({
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        attr_str("service.name", "genesis-wiretap"),
                        attr_str("service.version", version),
                        attr_str("telemetry.sdk.name", "genesis-wiretap"),
                        attr_str("telemetry.sdk.language", "rust"),
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "genesis-wiretap.export.otlp",
                            "version": version,
                        },
                        "spans": spans,
                    }
                ]
            }
        ]
    });
    let mut out = serde_json::to_string_pretty(&root)
        .map_err(|error| format!("serialize OTLP trace JSON: {error}"))?;
    out.push('\n');
    Ok(out)
}

fn build_span(exchange: &PairedExchange, stream: Option<&StreamSummary>) -> Option<Value> {
    let WireEvent::Request {
        seq,
        t,
        id,
        method,
        path,
        headers,
        raw_headers,
        http_version,
        body,
        body_base64,
        side,
    } = &exchange.req
    else {
        return None;
    };

    let proto = proto_for_method(method);
    let is_http = is_http_method(method) && proto == "http";
    let is_stdio = !is_http || matches!(side.as_str(), "stdin" | "stdout" | "stdio");
    let resp = primary_response(exchange);

    let (resp_status, resp_ms, resp_streamed, resp_http_version, resp_body, resp_ct, resp_grpc_msg) =
        match resp {
            Some(WireEvent::Response {
                status,
                ms,
                streamed,
                http_version,
                headers,
                raw_headers,
                body,
                body_base64,
                ..
            }) => (
                Some(*status),
                Some(*ms),
                *streamed,
                http_version.as_deref(),
                body.as_deref(),
                header_value_ci(headers, raw_headers, "content-type"),
                Some(grpc::GrpcMessage {
                    headers,
                    raw_headers: raw_headers.as_deref(),
                    body: body.as_deref(),
                    body_base64: body_base64.as_deref(),
                }),
            ),
            _ => (None, None, false, None, None, None, None),
        };

    let (trace_id, parent_span_id) = resolve_trace_ids(
        exchange.session_idx,
        exchange.ordinal,
        *id,
        *seq,
        method,
        path,
        headers,
        raw_headers,
        stream.and_then(|s| s.trace_id.as_deref()),
    );
    let span_id = deterministic_span_id(exchange.session_idx, exchange.ordinal, *id, *seq, side);

    let start_ns = start_time_unix_nano(*t);
    let duration_ns = resp_ms
        .filter(|ms| ms.is_finite() && *ms >= 0.0)
        .map_or(0, |ms| {
            let scaled = ms * (NS_PER_MS as f64);
            if scaled >= (u64::MAX as f64) {
                u64::MAX
            } else {
                scaled as u64
            }
        });
    let end_ns = start_ns.saturating_add(duration_ns);

    let mut gql = if !is_stdio {
        graphql::inspect_request(method, path, headers, body.as_deref())
    } else {
        None
    };
    if let Some(info) = &mut gql {
        graphql::apply_response(info, resp_body);
    }
    let grpc_info = if !is_stdio {
        grpc::inspect_exchange(
            path,
            grpc::GrpcMessage {
                headers,
                raw_headers: raw_headers.as_deref(),
                body: body.as_deref(),
                body_base64: body_base64.as_deref(),
            },
            resp_grpc_msg,
        )
    } else {
        None
    };

    let host_hdr = header_value_ci(headers, raw_headers, "host");
    let (server_address, clean_path) = if is_stdio {
        (String::new(), sanitize_target_path(path))
    } else {
        let (h, p) = split_host_and_path(path, host_hdr);
        (sanitize_label(&h, 255), sanitize_target_path(&p))
    };

    let safe_method = sanitize_label(method, 64);
    let safe_side = sanitize_label(side, 64);
    let is_h2 = is_http2_version(http_version.as_deref()) || is_http2_version(resp_http_version);
    let is_ws = !exchange.ws_frames.is_empty() || resp_status == Some(101);
    let rpc_method = if is_stdio {
        extract_jsonrpc_method(body.as_deref())
    } else {
        None
    };

    let span_name = build_span_name(
        is_stdio,
        &safe_method,
        &clean_path,
        gql.as_ref(),
        grpc_info.as_ref(),
        rpc_method.as_deref(),
    );

    let mut attrs = Vec::with_capacity(24);
    attrs.push(attr_int("wiretap.exchange.id", *id));
    attrs.push(attr_str("wiretap.capture.side", &safe_side));

    if is_stdio {
        attrs.push(attr_str("wiretap.transport", "stdio"));
        attrs.push(attr_str("rpc.system", proto));
        if let Some(m) = rpc_method.as_deref() {
            attrs.push(attr_str("rpc.method", &sanitize_label(m, 160)));
        } else if !clean_path.is_empty() {
            attrs.push(attr_str("rpc.method", &sanitize_label(&clean_path, 160)));
        }
    } else {
        attrs.push(attr_str("http.request.method", &safe_method));
        attrs.push(attr_str("url.path", &clean_path));
        if !server_address.is_empty() {
            attrs.push(attr_str("server.address", &server_address));
        }
        let net_proto = if grpc_info.is_some() {
            "grpc"
        } else if is_ws {
            "websocket"
        } else {
            "http"
        };
        attrs.push(attr_str("network.protocol.name", net_proto));
        attrs.push(attr_str(
            "network.protocol.version",
            if is_h2 { "2.0" } else { "1.1" },
        ));
        if let Some(code) = resp_status {
            attrs.push(attr_int("http.response.status_code", u64::from(code)));
        }
        attrs.push(attr_bool("wiretap.response.streamed", resp_streamed));
    }

    if let Some(info) = &gql {
        attrs.push(attr_str("graphql.operation.type", info.operation_type));
        if let Some(op_name) = info.operation_name.as_deref() {
            attrs.push(attr_str(
                "graphql.operation.name",
                &sanitize_label(op_name, 160),
            ));
        }
        if !info.errors.is_empty() {
            attrs.push(attr_int(
                "graphql.error.count",
                u64::try_from(info.errors.len()).unwrap_or(u64::MAX),
            ));
        }
    }

    if let Some(info) = &grpc_info {
        attrs.push(attr_str("rpc.system", "grpc"));
        if !info.service.is_empty() {
            attrs.push(attr_str("rpc.service", &sanitize_label(&info.service, 160)));
        }
        if !info.method.is_empty() {
            attrs.push(attr_str("rpc.method", &sanitize_label(&info.method, 160)));
        }
        if let Some(code) = info.grpc_status {
            attrs.push(attr_int("rpc.grpc.status_code", u64::from(code)));
        }
    }

    if !exchange.ws_frames.is_empty() {
        attrs.push(attr_int(
            "wiretap.ws.frame_count",
            u64::try_from(exchange.ws_frames.len()).unwrap_or(u64::MAX),
        ));
    }

    let deterministic_ttfe_ms = exchange
        .first_stream_t
        .and_then(|stream_t| stream_t.checked_sub(*t));
    append_gen_ai_attributes(
        &mut attrs,
        is_stdio,
        path,
        host_hdr,
        resp_ct,
        body.as_deref(),
        stream,
        deterministic_ttfe_ms,
    );

    let (status_code, status_message) = resolve_span_status(
        is_stdio,
        resp.is_some(),
        resp_status,
        resp_body,
        gql.as_ref(),
        grpc_info.as_ref(),
        stream,
    );
    let mut status_obj = Map::new();
    status_obj.insert("code".into(), json!(status_code));
    if let Some(msg) = status_message {
        status_obj.insert("message".into(), json!(msg));
    }

    let events = build_span_events(exchange, start_ns, end_ns);
    let kind = if side == "server" {
        SPAN_KIND_SERVER
    } else {
        SPAN_KIND_CLIENT
    };

    let mut span = Map::new();
    span.insert("traceId".into(), json!(trace_id));
    span.insert("spanId".into(), json!(span_id));
    if let Some(parent) = parent_span_id {
        span.insert("parentSpanId".into(), json!(parent));
    }
    span.insert("name".into(), json!(span_name));
    span.insert("kind".into(), json!(kind));
    span.insert("startTimeUnixNano".into(), json!(start_ns.to_string()));
    span.insert("endTimeUnixNano".into(), json!(end_ns.to_string()));
    span.insert("attributes".into(), Value::Array(attrs));
    if !events.is_empty() {
        span.insert("events".into(), Value::Array(events));
    }
    span.insert("status".into(), Value::Object(status_obj));
    Some(Value::Object(span))
}

#[allow(clippy::too_many_arguments)]
fn append_gen_ai_attributes(
    attrs: &mut Vec<Value>,
    is_stdio: bool,
    path: &str,
    host_hdr: Option<&str>,
    resp_ct: Option<&str>,
    req_body: Option<&str>,
    stream: Option<&StreamSummary>,
    deterministic_ttfe_ms: Option<u64>,
) {
    if is_stdio {
        return;
    }
    let req_hint = req_body
        .map(|text| extract_request_hint(text.as_bytes()))
        .unwrap_or_default();
    let req_model = req_hint
        .model
        .as_deref()
        .map(|m| sanitize_label(m, 160))
        .filter(|m| !m.is_empty())
        .or_else(|| {
            let (_, clean_p) = split_host_and_path(path, host_hdr);
            extract_model_from_path(&clean_p)
        });

    if let Some(summary) = stream {
        attrs.push(attr_str("gen_ai.system", summary.provider.as_str()));
        attrs.push(attr_str(
            "wiretap.stream.protocol",
            summary.protocol.as_str(),
        ));
        if let Some(m) = req_model.as_deref().or(summary.model.as_deref()) {
            attrs.push(attr_str("gen_ai.request.model", &sanitize_label(m, 160)));
        }
        if let Some(m) = summary.model.as_deref() {
            attrs.push(attr_str("gen_ai.response.model", &sanitize_label(m, 160)));
        }
        if let Some(rid) = summary.response_id.as_deref() {
            attrs.push(attr_str("gen_ai.response.id", &sanitize_label(rid, 160)));
        }
        if let Some(stop) = summary.stop_reason.as_deref() {
            attrs.push(attr_str_array(
                "gen_ai.response.finish_reasons",
                &[sanitize_label(stop, 80)],
            ));
        }
        if let Some(n) = summary.usage.input_tokens {
            attrs.push(attr_int("gen_ai.usage.input_tokens", n));
        }
        if let Some(n) = summary.usage.output_tokens {
            attrs.push(attr_int("gen_ai.usage.output_tokens", n));
        }
        if let Some(n) = summary.usage.cache_read_tokens {
            attrs.push(attr_int("gen_ai.usage.cache_read_tokens", n));
        }
        if let Some(n) = summary.usage.cache_write_tokens {
            attrs.push(attr_int("gen_ai.usage.cache_creation_tokens", n));
        }
        if let Some(n) = summary.usage.reasoning_tokens {
            attrs.push(attr_int("gen_ai.usage.reasoning_tokens", n));
        }
        if let Some(ttfe_ms) = deterministic_ttfe_ms {
            attrs.push(attr_int("wiretap.stream.ttfe_ms", ttfe_ms));
        }
        attrs.push(attr_int("wiretap.stream.text_deltas", summary.text_deltas));
        if !summary.tool_calls.is_empty() {
            let names: Vec<String> = summary
                .tool_calls
                .iter()
                .take(MAX_OTLP_TOOL_NAMES)
                .map(|t| sanitize_label(t, 128))
                .collect();
            attrs.push(attr_str_array("wiretap.stream.tool_calls", &names));
        }
        return;
    }

    if let Some(classified) = classify_exchange(path, host_hdr, resp_ct) {
        let provider = refine_provider_for_protocol(classified.provider, classified.protocol);
        attrs.push(attr_str("gen_ai.system", provider.as_str()));
        attrs.push(attr_str(
            "wiretap.stream.protocol",
            classified.protocol.as_str(),
        ));
        if let Some(m) = req_model.as_deref() {
            attrs.push(attr_str("gen_ai.request.model", m));
        }
    }
}

fn build_span_name(
    is_stdio: bool,
    method: &str,
    clean_path: &str,
    gql: Option<&GraphQlInfo>,
    grpc_info: Option<&GrpcInfo>,
    rpc_method: Option<&str>,
) -> String {
    if is_stdio {
        let target = rpc_method.unwrap_or(clean_path);
        return if target.is_empty() {
            sanitize_label(method, 160)
        } else {
            sanitize_label(&format!("{method} {target}"), 160)
        };
    }
    if let Some(info) = gql {
        return match info.operation_name.as_deref() {
            Some(op) => sanitize_label(&format!("GraphQL {} {op}", info.operation_type), 160),
            None => sanitize_label(&format!("GraphQL {}", info.operation_type), 160),
        };
    }
    if let Some(info) = grpc_info {
        let rpc = if info.method.is_empty() {
            format!("/{}", info.service)
        } else {
            format!("/{}/{}", info.service, info.method)
        };
        return sanitize_label(&format!("gRPC {rpc}"), 160);
    }
    sanitize_label(&format!("{method} {clean_path}"), 160)
}

fn resolve_span_status(
    is_stdio: bool,
    has_response: bool,
    resp_status: Option<u16>,
    resp_body: Option<&str>,
    gql: Option<&GraphQlInfo>,
    grpc_info: Option<&GrpcInfo>,
    stream: Option<&StreamSummary>,
) -> (u64, Option<String>) {
    if !has_response {
        return (STATUS_UNSET, None);
    }
    if is_stdio {
        if is_jsonrpc_error(resp_body) || resp_status.is_some_and(|s| s >= 400) {
            return (STATUS_ERROR, Some("JSON-RPC error".to_string()));
        }
        return (STATUS_OK, None);
    }
    if let Some(code) = resp_status
        && code >= 400
    {
        return (STATUS_ERROR, Some(format!("HTTP {code}")));
    }
    if let Some(info) = grpc_info
        && let Some(code) = info.grpc_status
        && code != 0
    {
        return (
            STATUS_ERROR,
            Some(format!("gRPC {code} ({})", grpc::grpc_status_name(code))),
        );
    }
    if let Some(info) = gql
        && info.has_errors()
    {
        return (
            STATUS_ERROR,
            Some(format!("GraphQL errors ({})", info.errors.len())),
        );
    }
    if let Some(summary) = stream
        && summary.error_count > 0
    {
        return (
            STATUS_ERROR,
            Some(format!("LLM stream errors ({})", summary.error_count)),
        );
    }
    (STATUS_OK, None)
}

fn build_span_events(exchange: &PairedExchange, start_ns: u64, end_ns: u64) -> Vec<Value> {
    let mut out = Vec::new();
    for frame in &exchange.ws_frames {
        if out.len() >= MAX_OTLP_EVENTS_PER_SPAN {
            break;
        }
        if let WireEvent::WsFrame {
            t,
            side,
            opcode,
            close_code,
            len,
            ..
        } = frame
            && opcode == "close"
        {
            let mut attrs = vec![
                attr_str("wiretap.ws.side", &sanitize_label(side, 64)),
                attr_int("wiretap.ws.bytes", u64::try_from(*len).unwrap_or(u64::MAX)),
            ];
            if let Some(code) = close_code {
                attrs.push(attr_int("wiretap.ws.close_code", u64::from(*code)));
            }
            out.push(json!({
                "timeUnixNano": start_time_unix_nano(*t).max(start_ns).to_string(),
                "name": "websocket.close",
                "attributes": attrs,
            }));
        }
    }
    for verdict in &exchange.verdicts {
        if out.len() >= MAX_OTLP_EVENTS_PER_SPAN {
            break;
        }
        if let WireEvent::Verdict {
            t,
            outcome,
            reasons,
            ..
        } = verdict
        {
            let redacted: Vec<String> = reasons
                .iter()
                .take(16)
                .map(|r| redact_verdict_reason(r))
                .collect();
            out.push(json!({
                "timeUnixNano": start_time_unix_nano(*t).max(end_ns).to_string(),
                "name": "wiretap.verdict",
                "attributes": [
                    attr_str("wiretap.verdict.outcome", &sanitize_label(outcome, 64)),
                    attr_str_array("wiretap.verdict.reasons", &redacted),
                ],
            }));
        }
    }
    out
}

fn redact_verdict_reason(reason: &str) -> String {
    let clean = sanitize_label(reason, 200);
    if let Some(prefix) = clean.get(..7)
        && prefix.eq_ignore_ascii_case("header ")
        && let Some((name, _)) = clean[7..].split_once(':')
        && is_sensitive_header(name.trim())
    {
        return format!("header {}: [redacted]", name.trim());
    }
    let scrubbed = sanitize_error_text(&clean, 200);
    scrub_inline_urls(&scrubbed)
}

fn scrub_inline_urls(text: &str) -> String {
    const WRAP: &[char] = &['(', ')', '[', ']', '{', '}', '<', '>', '"', '\'', ',', ';'];
    let mut parts = Vec::new();
    for token in text.split_whitespace() {
        let trimmed = token.trim_matches(WRAP);
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("ws://")
            || lower.starts_with("wss://")
            || trimmed.starts_with("//")
        {
            let (host, path) = split_host_and_path(trimmed, None);
            if host.is_empty() {
                parts.push(path);
            } else {
                parts.push(format!("{host}{path}"));
            }
        } else {
            parts.push(token.to_string());
        }
    }
    parts.join(" ")
}

#[allow(clippy::too_many_arguments)]
fn resolve_trace_ids(
    session_idx: usize,
    ordinal: usize,
    id: u64,
    seq: u64,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    raw_headers: &Option<Vec<(String, String)>>,
    stream_trace_id: Option<&str>,
) -> (String, Option<String>) {
    for (name, value) in header_pairs(headers, raw_headers) {
        if name.eq_ignore_ascii_case("traceparent")
            && let Some((trace_id, parent_id)) = parse_w3c_traceparent(value)
        {
            return (trace_id, Some(parent_id));
        }
    }
    if let Some(tid) = stream_trace_id
        && tid.len() == 32
        && tid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && tid.bytes().any(|b| b != b'0')
    {
        return (tid.to_string(), None);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wiretap-otlp-trace-v1\0");
    hasher.update(&(session_idx as u64).to_le_bytes());
    hasher.update(&(ordinal as u64).to_le_bytes());
    hasher.update(&id.to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    hasher.update(method.as_bytes());
    hasher.update(b"\0");
    hasher.update(sanitize_target_path(path).as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    if bytes.iter().all(|&b| b == 0) {
        bytes[0] = 1;
    }
    (hex_lower(&bytes), None)
}

fn deterministic_span_id(
    session_idx: usize,
    ordinal: usize,
    id: u64,
    seq: u64,
    side: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wiretap-otlp-span-v1\0");
    hasher.update(&(session_idx as u64).to_le_bytes());
    hasher.update(&(ordinal as u64).to_le_bytes());
    hasher.update(&id.to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    hasher.update(side.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&hasher.finalize().as_bytes()[..8]);
    if bytes.iter().all(|&b| b == 0) {
        bytes[0] = 1;
    }
    hex_lower(&bytes)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn start_time_unix_nano(t_ms: u64) -> u64 {
    t_ms.saturating_mul(NS_PER_MS)
}

fn sanitize_target_path(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
        || raw.starts_with("//")
        || (!raw.starts_with('/') && raw.contains('@'))
    {
        let (_, path) = split_host_and_path(raw, None);
        return sanitize_label(&path, 512);
    }
    let base = raw.split(['?', '#']).next().unwrap_or(raw);
    sanitize_label(base, 512)
}

fn extract_jsonrpc_method(body: Option<&str>) -> Option<String> {
    let raw = body?.trim();
    if !raw.starts_with('{') || raw.len() > MAX_JSONRPC_INSPECT_BYTES {
        return None;
    }
    let val: Value = serde_json::from_str(raw).ok()?;
    val.get("method")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn is_jsonrpc_error(body: Option<&str>) -> bool {
    let Some(raw) = body
        .map(str::trim)
        .filter(|s| s.starts_with('{') && s.len() <= MAX_JSONRPC_INSPECT_BYTES)
    else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    val.get("error").is_some_and(|v| !v.is_null())
        || val.get("is_error").and_then(Value::as_bool) == Some(true)
        || val.get("isError").and_then(Value::as_bool) == Some(true)
        || val.pointer("/result/isError").and_then(Value::as_bool) == Some(true)
}

fn attr_str(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

fn attr_int(key: &str, value: u64) -> Value {
    let clamped = i64::try_from(value).unwrap_or(i64::MAX);
    json!({ "key": key, "value": { "intValue": clamped.to_string() } })
}

fn attr_bool(key: &str, value: bool) -> Value {
    json!({ "key": key, "value": { "boolValue": value } })
}

fn attr_str_array(key: &str, values: &[String]) -> Value {
    let items: Vec<Value> = values.iter().map(|s| json!({ "stringValue": s })).collect();
    json!({ "key": key, "value": { "arrayValue": { "values": items } } })
}
