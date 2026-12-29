//! Capture export (HAR 1.2, POSIX-safe cURL, OpenAPI 3.1, JSONL, OTLP/JSON,
//! Mermaid SVG sequence/waterfall, and PDF incident report) and HAR 1.2 import.
//!
//! Layer C module: depends only on Layer A (`atomic_io`, `bounded_io`, `log`),
//! Layer B (`provider_streams`), and Layer C (`inspect`).

mod curl;
mod har;
mod import;
mod mermaid;
mod otlp;
mod pdf;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::inspect::{
    Capture, FilterExpr, FilterSubject, GraphQlInfo, GrpcInfo, collect_extra_protos, graphql, grpc,
    is_http2_version, proto_for_method,
};
use crate::log::{WireEvent, header_pairs};

/// Maximum bytes read from a capture log during export (64 MiB).
pub const MAX_EXPORT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum JSONL records read from a capture log during export.
pub const MAX_EXPORT_RECORDS: usize = 100_000;
/// Maximum bytes read from a HAR file during import (32 MiB).
pub const MAX_IMPORT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum HAR entries accepted during import.
pub const MAX_IMPORT_ENTRIES: usize = 50_000;

const MAX_PATH_BYTES: usize = 4096;
const MAX_CORRELATION_ENTRIES: usize = 16_384;

pub use import::import_har;

/// Supported capture export formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportFormat {
    Har,
    Curl,
    OpenApi,
    Jsonl,
    Otlp,
    MermaidSvg,
    Pdf,
}

impl ExportFormat {
    /// Parse a CLI format token (`har`, `curl`, `openapi`, `jsonl`, `otlp`, `mermaid-svg`, or `pdf`).
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.to_ascii_lowercase().as_str() {
            "har" => Ok(Self::Har),
            "curl" => Ok(Self::Curl),
            "openapi" => Ok(Self::OpenApi),
            "jsonl" => Ok(Self::Jsonl),
            "otlp" => Ok(Self::Otlp),
            "mermaid-svg" => Ok(Self::MermaidSvg),
            "pdf" => Ok(Self::Pdf),
            _ => Err(format!(
                "unknown export format {value:?} (expected har|curl|openapi|jsonl|otlp|mermaid-svg|pdf)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Har => "har",
            Self::Curl => "curl",
            Self::OpenApi => "openapi",
            Self::Jsonl => "jsonl",
            Self::Otlp => "otlp",
            Self::MermaidSvg => "mermaid-svg",
            Self::Pdf => "pdf",
        }
    }

    /// True when the export produces binary (non-UTF-8 text) output.
    pub const fn is_binary(self) -> bool {
        matches!(self, Self::Pdf)
    }
}

/// Parameters for [`export_capture`].
#[derive(Clone, Debug)]
pub struct ExportOptions {
    pub log_path: String,
    pub format: ExportFormat,
    pub out_path: Option<String>,
    pub filter: Option<FilterExpr>,
}

/// Supported capture import formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportFormat {
    Har,
}

impl ImportFormat {
    /// Parse a CLI import format token (`har`).
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.to_ascii_lowercase().as_str() {
            "har" => Ok(Self::Har),
            _ => Err(format!("unknown import format {value:?} (expected har)")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Har => "har",
        }
    }
}

/// Summary returned by [`import_har`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ImportSummary {
    pub format: &'static str,
    pub entries: usize,
    pub events: usize,
    pub out_path: String,
}

pub(crate) struct PairedExchange {
    pub(crate) session_idx: usize,
    pub(crate) ordinal: usize,
    pub(crate) req: WireEvent,
    pub(crate) responses: Vec<WireEvent>,
    pub(crate) ws_frames: Vec<WireEvent>,
    pub(crate) verdicts: Vec<WireEvent>,
    pub(crate) first_stream_t: Option<u64>,
}

/// Export a wire-event JSONL capture into raw bytes for any supported format
/// (including binary PDF reports).
///
/// When `options.out_path` is `Some`, writes atomically after verifying that
/// the output does not alias `options.log_path`.
pub fn export_capture_bytes(options: &ExportOptions) -> Result<Vec<u8>, String> {
    validate_path("log", &options.log_path)?;
    if let Some(out_path) = options.out_path.as_deref() {
        ensure_distinct_paths(&options.log_path, out_path)?;
    }

    let mut events = Vec::new();
    crate::bounded_io::stream_wire_events_from_path(
        &options.log_path,
        MAX_EXPORT_BYTES,
        MAX_EXPORT_RECORDS,
        |_line_no, event| {
            events.push(event);
            Ok(())
        },
    )?;

    let bytes = match options.format {
        ExportFormat::Har => {
            let exchanges = pair_exchanges(events);
            har::render(&exchanges, options.filter.as_ref())?.into_bytes()
        }
        ExportFormat::Curl => {
            let exchanges = pair_exchanges(events);
            curl::render(&exchanges, options.filter.as_ref()).into_bytes()
        }
        ExportFormat::OpenApi => export_openapi(events, options.filter.as_ref())?.into_bytes(),
        ExportFormat::Jsonl => export_jsonl(&events, options.filter.as_ref())?.into_bytes(),
        ExportFormat::Otlp => {
            let summaries = crate::provider_streams::analyze_wire_events_indexed(&events)?;
            let exchanges = pair_exchanges(events);
            otlp::render(&exchanges, &summaries, options.filter.as_ref())?.into_bytes()
        }
        ExportFormat::MermaidSvg => {
            let summaries = crate::provider_streams::analyze_wire_events_indexed(&events)?;
            let exchanges = pair_exchanges(events);
            mermaid::render_svg(&exchanges, &summaries, options.filter.as_ref())?.into_bytes()
        }
        ExportFormat::Pdf => {
            let summaries = crate::provider_streams::analyze_wire_events_indexed(&events)?;
            let exchanges = pair_exchanges(events);
            pdf::render_pdf(&exchanges, &summaries, options.filter.as_ref())?
        }
    };

    if let Some(out_path) = options.out_path.as_deref() {
        write_private_atomic(Path::new(out_path), &bytes)?;
    }
    Ok(bytes)
}

/// Export a wire-event JSONL capture into a UTF-8 text format.
///
/// For binary formats such as [`ExportFormat::Pdf`], use
/// [`export_capture_bytes`].
pub fn export_capture(options: &ExportOptions) -> Result<String, String> {
    if options.format.is_binary() {
        return Err(format!(
            "export format {:?} produces binary output; use export_capture_bytes",
            options.format.as_str()
        ));
    }
    let bytes = export_capture_bytes(options)?;
    String::from_utf8(bytes)
        .map_err(|error| format!("{} export is not UTF-8: {error}", options.format.as_str()))
}

fn export_openapi(events: Vec<WireEvent>, filter: Option<&FilterExpr>) -> Result<String, String> {
    let mut capture = Capture::default();
    match filter {
        None => {
            for event in events {
                capture.add(event).map_err(|error| error.to_string())?;
            }
        }
        Some(expr) => {
            for exchange in pair_exchanges(events) {
                if !exchange_matches(&exchange, expr) {
                    continue;
                }
                capture
                    .add(exchange.req)
                    .map_err(|error| error.to_string())?;
                for response in exchange.responses {
                    capture.add(response).map_err(|error| error.to_string())?;
                }
                for frame in exchange.ws_frames {
                    capture.add(frame).map_err(|error| error.to_string())?;
                }
            }
        }
    }
    let mut bytes = Vec::new();
    crate::inspect::write_openapi_from_capture(&capture, &mut bytes)
        .map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    String::from_utf8(bytes).map_err(|error| format!("OpenAPI output is not UTF-8: {error}"))
}

fn export_jsonl(events: &[WireEvent], filter: Option<&FilterExpr>) -> Result<String, String> {
    let mut out = String::new();
    let mut context = EventContext::default();
    for event in events {
        context.observe(event);
        if let Some(expr) = filter
            && !context.matches(event, expr)
        {
            continue;
        }
        let line = serde_json::to_string(event)
            .map_err(|error| format!("serialize wire event: {error}"))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

struct ExportRequestInfo {
    method: String,
    path: String,
    proto: &'static str,
    is_h2: bool,
    is_ws: bool,
    graphql: Option<GraphQlInfo>,
    grpc: Option<GrpcInfo>,
}

impl ExportRequestInfo {
    fn extra_protos(&self) -> [&'static str; 3] {
        collect_extra_protos(
            self.is_h2,
            self.graphql.is_some(),
            self.grpc.is_some(),
            self.is_ws,
        )
    }

    fn has_protocol_error(&self) -> bool {
        self.graphql.as_ref().is_some_and(GraphQlInfo::has_errors)
            || self.grpc.as_ref().is_some_and(GrpcInfo::has_error)
    }
}

#[derive(Default)]
struct EventContext {
    requests: BTreeMap<u64, ExportRequestInfo>,
    order: VecDeque<u64>,
}

impl EventContext {
    fn observe(&mut self, event: &WireEvent) {
        match event {
            WireEvent::Request {
                id,
                method,
                path,
                headers,
                raw_headers,
                http_version,
                body,
                body_base64,
                ..
            } => {
                let proto = proto_for_method(method);
                let is_h2 = is_http2_version(http_version.as_deref());
                let gql = if proto == "http" {
                    graphql::inspect_request(method, path, headers, body.as_deref())
                } else {
                    None
                };
                let grpc_info = if proto == "http" {
                    grpc::inspect_request(
                        path,
                        grpc::GrpcMessage {
                            headers,
                            raw_headers: raw_headers.as_deref(),
                            body: body.as_deref(),
                            body_base64: body_base64.as_deref(),
                        },
                    )
                } else {
                    None
                };
                let entry = ExportRequestInfo {
                    method: method.clone(),
                    path: path.clone(),
                    proto,
                    is_h2,
                    is_ws: false,
                    graphql: gql,
                    grpc: grpc_info,
                };
                if self.requests.insert(*id, entry).is_none() {
                    self.order.push_back(*id);
                    if self.order.len() > MAX_CORRELATION_ENTRIES
                        && let Some(evicted) = self.order.pop_front()
                    {
                        self.requests.remove(&evicted);
                    }
                }
            }
            WireEvent::Response {
                id,
                status,
                headers,
                raw_headers,
                http_version,
                body,
                body_base64,
                ..
            } => {
                if let Some(info) = self.requests.get_mut(id) {
                    info.is_h2 |= is_http2_version(http_version.as_deref());
                    info.is_ws |= *status == 101;
                    if let Some(gql) = &mut info.graphql {
                        graphql::apply_response(gql, body.as_deref());
                    }
                    let resp_msg = grpc::GrpcMessage {
                        headers,
                        raw_headers: raw_headers.as_deref(),
                        body: body.as_deref(),
                        body_base64: body_base64.as_deref(),
                    };
                    if let Some(grpc_info) = &mut info.grpc {
                        grpc::apply_response(grpc_info, resp_msg);
                    } else if info.proto == "http" {
                        let empty_headers = BTreeMap::new();
                        let empty_req = grpc::GrpcMessage {
                            headers: &empty_headers,
                            raw_headers: None,
                            body: None,
                            body_base64: None,
                        };
                        info.grpc = grpc::inspect_exchange(&info.path, empty_req, Some(resp_msg));
                    }
                }
            }
            WireEvent::WsFrame { id, .. } => {
                if let Some(info) = self.requests.get_mut(id) {
                    info.is_ws = true;
                }
            }
            WireEvent::Verdict { .. } | WireEvent::Note { .. } => {}
        }
    }

    fn matches(&self, event: &WireEvent, expr: &FilterExpr) -> bool {
        if expr.is_empty() {
            return true;
        }
        match event {
            WireEvent::Request {
                id,
                method,
                path,
                http_version,
                body,
                side,
                ..
            } => {
                let paired = self.requests.get(id);
                let extra_protos = paired.map_or_else(
                    || {
                        collect_extra_protos(
                            is_http2_version(http_version.as_deref()),
                            false,
                            false,
                            false,
                        )
                    },
                    ExportRequestInfo::extra_protos,
                );
                let subject = FilterSubject {
                    event_kind: "request",
                    id: Some(*id),
                    method: Some(method.as_str()),
                    path: Some(path.as_str()),
                    status: None,
                    ms: None,
                    proto: proto_for_method(method),
                    extra_protos,
                    side: Some(side.as_str()),
                    has_error: false,
                    streamed: false,
                    has_body: body.as_deref().is_some_and(|b| !b.is_empty()),
                    text: paired.and_then(|p| p.graphql.as_ref()?.operation_name.as_deref()),
                };
                expr.matches(&subject)
            }
            WireEvent::Response {
                id,
                side,
                status,
                http_version,
                body,
                ms,
                streamed,
                ..
            } => {
                let paired = self.requests.get(id);
                let is_stdio = matches!(side.as_str(), "stdin" | "stdout" | "stdio")
                    || paired.is_some_and(|info| info.proto != "http");
                let proto =
                    paired.map_or(if is_stdio { "json" } else { "http" }, |info| info.proto);
                let extra_protos = paired.map_or_else(
                    || {
                        collect_extra_protos(
                            is_http2_version(http_version.as_deref()),
                            false,
                            false,
                            *status == 101,
                        )
                    },
                    ExportRequestInfo::extra_protos,
                );
                let meta_text = paired.and_then(|p| {
                    p.graphql
                        .as_ref()
                        .and_then(|g| g.operation_name.as_deref())
                        .or_else(|| {
                            p.grpc
                                .as_ref()
                                .and_then(|g| g.grpc_status)
                                .map(grpc::grpc_status_name)
                        })
                });
                let subject = FilterSubject {
                    event_kind: "response",
                    id: Some(*id),
                    method: paired.map(|info| info.method.as_str()),
                    path: paired.map(|info| info.path.as_str()),
                    status: (!is_stdio).then_some(*status),
                    ms: (!is_stdio).then_some(*ms),
                    proto,
                    extra_protos,
                    side: Some(side.as_str()),
                    has_error: *status >= 400
                        || paired.is_some_and(ExportRequestInfo::has_protocol_error),
                    streamed: *streamed,
                    has_body: body.as_deref().is_some_and(|b| !b.is_empty()),
                    text: meta_text,
                };
                expr.matches(&subject)
            }
            WireEvent::Verdict {
                id,
                outcome,
                reasons,
                ..
            } => {
                let paired = self.requests.get(id);
                let combined = if reasons.is_empty() {
                    outcome.clone()
                } else {
                    format!("{outcome} {}", reasons.join(" "))
                };
                let subject = FilterSubject {
                    event_kind: "verdict",
                    id: Some(*id),
                    method: paired.map(|info| info.method.as_str()),
                    path: paired.map(|info| info.path.as_str()),
                    status: None,
                    ms: None,
                    proto: "verdict",
                    extra_protos: [""; 3],
                    side: None,
                    has_error: outcome != "identical",
                    streamed: false,
                    has_body: false,
                    text: Some(combined.as_str()),
                };
                expr.matches(&subject)
            }
            WireEvent::Note { text, .. } => {
                let subject = FilterSubject {
                    event_kind: "note",
                    id: None,
                    method: None,
                    path: None,
                    status: None,
                    ms: None,
                    proto: "note",
                    extra_protos: [""; 3],
                    side: None,
                    has_error: false,
                    streamed: false,
                    has_body: false,
                    text: Some(text.as_str()),
                };
                expr.matches(&subject)
            }
            WireEvent::WsFrame {
                id,
                side,
                opcode,
                body,
                ..
            } => {
                let subject = FilterSubject {
                    event_kind: "ws_frame",
                    id: Some(*id),
                    method: None,
                    path: None,
                    status: None,
                    ms: None,
                    proto: "ws",
                    extra_protos: [""; 3],
                    side: Some(side.as_str()),
                    has_error: false,
                    streamed: true,
                    has_body: body.as_deref().is_some_and(|value| !value.is_empty()),
                    text: body.as_deref().or(Some(opcode.as_str())),
                };
                expr.matches(&subject)
            }
        }
    }
}

pub(crate) fn pair_exchanges(events: Vec<WireEvent>) -> Vec<PairedExchange> {
    let mut exchanges: Vec<PairedExchange> = Vec::new();
    let mut latest: BTreeMap<u64, usize> = BTreeMap::new();
    let mut seen_zero = false;
    let mut session_idx = 0usize;

    for event in events {
        let is_zero = matches!(
            &event,
            WireEvent::Request { seq: 0, .. }
                | WireEvent::Response { seq: 0, .. }
                | WireEvent::WsFrame { seq: 0, .. }
                | WireEvent::Verdict { seq: 0, .. }
                | WireEvent::Note { seq: 0, .. }
        );
        if is_zero {
            if seen_zero {
                latest.clear();
                session_idx = session_idx.saturating_add(1);
            }
            seen_zero = true;
        }
        match event {
            WireEvent::Request { id, .. } => {
                let idx = exchanges.len();
                exchanges.push(PairedExchange {
                    session_idx,
                    ordinal: idx,
                    req: event,
                    responses: Vec::new(),
                    ws_frames: Vec::new(),
                    verdicts: Vec::new(),
                    first_stream_t: None,
                });
                latest.insert(id, idx);
            }
            WireEvent::Response { id, .. } => {
                if let Some(&idx) = latest.get(&id)
                    && let Some(exchange) = exchanges.get_mut(idx)
                {
                    exchange.responses.push(event);
                }
            }
            WireEvent::WsFrame { id, .. } => {
                if let Some(&idx) = latest.get(&id)
                    && let Some(exchange) = exchanges.get_mut(idx)
                {
                    exchange.ws_frames.push(event);
                }
            }
            WireEvent::Verdict { id, .. } => {
                if let Some(&idx) = latest.get(&id)
                    && let Some(exchange) = exchanges.get_mut(idx)
                {
                    exchange.verdicts.push(event);
                }
            }
            WireEvent::Note { t, ref text, .. } => {
                if let Some(rest) = text.strip_prefix("sse[")
                    && let Some((id_str, payload)) = rest.split_once("] ")
                    && !payload.starts_with("idle timeout")
                    && !payload.starts_with("stream error:")
                    && !payload.starts_with("client stalled")
                    && !payload.starts_with("note cap (")
                    && let Ok(id) = id_str.parse::<u64>()
                    && let Some(&idx) = latest.get(&id)
                    && let Some(exchange) = exchanges.get_mut(idx)
                {
                    exchange.first_stream_t.get_or_insert(t);
                }
            }
        }
    }
    exchanges
}

pub(crate) fn primary_response(exchange: &PairedExchange) -> Option<&WireEvent> {
    exchange
        .responses
        .iter()
        .find(|event| matches!(event, WireEvent::Response { status, .. } if *status >= 200))
        .or_else(|| exchange.responses.first())
}

pub(crate) fn exchange_matches(exchange: &PairedExchange, expr: &FilterExpr) -> bool {
    if expr.is_empty() {
        return true;
    }
    let WireEvent::Request {
        id,
        method,
        path,
        headers: req_headers,
        raw_headers: req_raw_headers,
        http_version: req_http_version,
        body: req_body,
        body_base64: req_body_base64,
        side: req_side,
        ..
    } = &exchange.req
    else {
        return false;
    };
    let proto = proto_for_method(method);
    let is_stdio = proto != "http" || matches!(req_side.as_str(), "stdin" | "stdout" | "stdio");
    let resp = primary_response(exchange);
    let (status, ms, streamed, resp_body, resp_http_version, resp_grpc_msg) = match resp {
        Some(WireEvent::Response {
            status,
            headers,
            raw_headers,
            http_version,
            ms,
            streamed,
            body,
            body_base64,
            ..
        }) => (
            (!is_stdio).then_some(*status),
            (!is_stdio).then_some(*ms),
            *streamed,
            body.as_deref(),
            http_version.as_deref(),
            Some(grpc::GrpcMessage {
                headers,
                raw_headers: raw_headers.as_deref(),
                body: body.as_deref(),
                body_base64: body_base64.as_deref(),
            }),
        ),
        _ => (None, None, false, None, None, None),
    };
    let mut gql = if !is_stdio {
        graphql::inspect_request(method, path, req_headers, req_body.as_deref())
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
                headers: req_headers,
                raw_headers: req_raw_headers.as_deref(),
                body: req_body.as_deref(),
                body_base64: req_body_base64.as_deref(),
            },
            resp_grpc_msg,
        )
    } else {
        None
    };
    let is_h2 =
        is_http2_version(req_http_version.as_deref()) || is_http2_version(resp_http_version);
    let is_ws = !exchange.ws_frames.is_empty() || status == Some(101);
    let extra_protos = collect_extra_protos(is_h2, gql.is_some(), grpc_info.is_some(), is_ws);
    let has_error = status.is_some_and(|code| code >= 400)
        || gql.as_ref().is_some_and(GraphQlInfo::has_errors)
        || grpc_info.as_ref().is_some_and(GrpcInfo::has_error);
    let meta_text = gql
        .as_ref()
        .and_then(|g| g.operation_name.as_deref())
        .or_else(|| {
            grpc_info
                .as_ref()
                .and_then(|g| g.grpc_status)
                .map(grpc::grpc_status_name)
        });
    let subject = FilterSubject {
        event_kind: if resp.is_some() {
            "response"
        } else {
            "request"
        },
        id: Some(*id),
        method: Some(method.as_str()),
        path: Some(path.as_str()),
        status,
        ms,
        proto,
        extra_protos,
        side: Some(req_side.as_str()),
        has_error,
        streamed,
        has_body: req_body.as_deref().is_some_and(|b| !b.is_empty())
            || resp_body.is_some_and(|b| !b.is_empty()),
        text: meta_text,
    };
    expr.matches(&subject)
}

pub(crate) fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

pub(crate) fn is_http_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_http_token_byte)
}

pub(crate) fn is_http_method(method: &str) -> bool {
    proto_for_method(method) == "http"
        && method
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && method.bytes().all(is_http_token_byte)
}

pub(crate) fn header_value_ci<'a>(
    headers: &'a BTreeMap<String, String>,
    raw_headers: &'a Option<Vec<(String, String)>>,
    want: &str,
) -> Option<&'a str> {
    header_pairs(headers, raw_headers)
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(want))
        .map(|(_, value)| value)
}

pub(crate) fn resolve_http_url(
    path: &str,
    headers: &BTreeMap<String, String>,
    raw_headers: &Option<Vec<(String, String)>>,
) -> String {
    let raw = if path.starts_with("http://") || path.starts_with("https://") {
        path.to_string()
    } else {
        let host = header_value_ci(headers, raw_headers, "host")
            .filter(|candidate| is_safe_host(candidate))
            .unwrap_or("localhost");
        if path.starts_with('/') {
            format!("http://{host}{path}")
        } else {
            format!("http://{host}/{path}")
        }
    };
    sanitize_url_controls(&raw).into_owned()
}

fn sanitize_url_controls(url: &str) -> Cow<'_, str> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if !url.bytes().any(|byte| !(0x21..0x7f).contains(&byte)) {
        return Cow::Borrowed(url);
    }
    let mut out = String::with_capacity(url.len());
    for byte in url.bytes() {
        if !(0x21..0x7f).contains(&byte) {
            out.push('%');
            out.push(char::from(HEX[(byte >> 4) as usize]));
            out.push(char::from(HEX[(byte & 0x0f) as usize]));
        } else {
            out.push(char::from(byte));
        }
    }
    Cow::Owned(out)
}

fn is_safe_host(host: &str) -> bool {
    !host.is_empty()
        && !host.bytes().any(|byte| {
            byte.is_ascii_whitespace()
                || byte.is_ascii_control()
                || matches!(byte, b'/' | b'?' | b'#' | b'@')
        })
}

pub(crate) fn validate_path(label: &str, path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err(format!("--{label} must not be empty"));
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(format!("--{label} exceeds the {MAX_PATH_BYTES} byte limit"));
    }
    Ok(())
}

pub(crate) fn ensure_distinct_paths(in_path: &str, out_path: &str) -> Result<(), String> {
    validate_path("in", in_path)?;
    validate_path("out", out_path)?;
    let input = resolve_path(Path::new(in_path))?;
    let output = resolve_path(Path::new(out_path))?;
    let same_case_insensitive = input.parent() == output.parent()
        && input
            .file_name()
            .zip(output.file_name())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    if input == output || same_case_insensitive {
        return Err("input and output paths must be distinct files".to_string());
    }
    Ok(())
}

fn resolve_path(path: &Path) -> Result<PathBuf, String> {
    match path.canonicalize() {
        Ok(resolved) => Ok(resolved),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let name = path
                .file_name()
                .ok_or_else(|| format!("{}: missing file name", path.display()))?;
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let canonical_parent = parent
                .canonicalize()
                .map_err(|err| format!("{}: {err}", parent.display()))?;
            Ok(canonical_parent.join(name))
        }
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "{}: output must be a regular non-symlink file",
                    path.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", path.display())),
    }
    crate::atomic_io::replace_private(path, bytes)
        .map_err(|error| format!("write {}: {error}", path.display()))
}
