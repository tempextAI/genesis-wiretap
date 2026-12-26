//! Shared observation index for the inspector, inventory and inferred OpenAPI.

pub mod filter_expr;
pub mod graphql;
pub mod grpc;
mod input;
mod openapi;
mod rpc;
#[cfg(test)]
mod tests;
mod tshark;

use crate::log::WireEvent;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io;

pub use filter_expr::{
    FilterExpr, FilterSubject, MAX_FILTER_BYTES, MAX_FILTER_TERMS, collect_extra_protos,
    is_http2_version,
};
pub use graphql::{GraphQlError, GraphQlInfo};
pub use grpc::{GrpcFrame, GrpcInfo, GrpcMessage, ProtoField, ProtoValue};
pub(crate) use input::Reader;
pub use input::Source;
pub use openapi::write_openapi;
pub(crate) use openapi::write_openapi_from_capture;
pub(crate) use rpc::RpcInfo;

/// Classify a wire-event request method into its canonical protocol tag.
pub fn proto_for_method(method: &str) -> &'static str {
    match method.split_ascii_whitespace().next() {
        Some("MCP") => "mcp",
        Some("ACP") => "acp",
        Some("CODEX") => "codex",
        Some("CLAUDE") => "claude",
        Some("JSON" | "RPC" | "NOTIFY") => "json",
        _ => "http",
    }
}

const MAX_EVENTS: usize = 100_000;
const MAX_PREVIEW: usize = 64 * 1024;

#[derive(Default, Serialize)]
pub(crate) struct Route {
    pub method: String,
    pub path: String,
    pub calls: usize,
    pub unanswered: usize,
    pub statuses: BTreeSet<u16>,
    pub streamed: bool,
    pub query_keys: BTreeSet<String>,
    pub request_fields: BTreeSet<String>,
    pub response_fields: BTreeSet<String>,
    #[serde(skip)]
    pub samples: Vec<usize>,
}

#[derive(Default)]
pub(crate) struct Capture {
    pub events: Vec<WireEvent>,
    pub routes: Vec<Route>,
    by_route: BTreeMap<(String, String), usize>,
    // New runs can reuse exchange IDs when appending to a log. Anchor each
    // exchange to its request position, not just its wire ID.
    latest: BTreeMap<u64, usize>,
    seen_zero: bool,
    pub ambiguous_runs: bool,
    sessions: BTreeMap<Session, usize>,
    conversations: BTreeMap<usize, Vec<usize>>,
    exchanges: BTreeMap<usize, Exchange>,
    roots: Vec<usize>,
    orphan_responses: usize,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Session {
    Http(String),
    Acp(String),
}

#[derive(Default)]
struct Exchange {
    session: Option<usize>,
    rpc: Option<RpcInfo>,
    graphql: Option<GraphQlInfo>,
    grpc: Option<GrpcInfo>,
    http_version: Option<String>,
    ws_frames: usize,
    upgraded_ws: bool,
    issue: bool,
    streamed: bool,
    route: Option<usize>,
    members: Vec<usize>,
    answered: bool,
}

impl Capture {
    /// Reclaim spare container capacity when the inspector is idle.
    #[cfg(any(feature = "tui", test))]
    pub fn trim_idle(&mut self) {
        self.events.shrink_to_fit();
        self.routes.shrink_to_fit();
        self.roots.shrink_to_fit();
        for route in &mut self.routes {
            route.samples.shrink_to_fit();
        }
        for rows in self.conversations.values_mut() {
            rows.shrink_to_fit();
        }
        for exchange in self.exchanges.values_mut() {
            exchange.members.shrink_to_fit();
        }
        if self.latest.is_empty() {
            self.latest = BTreeMap::new();
        }
        if self.sessions.is_empty() {
            self.sessions = BTreeMap::new();
        }
    }

    #[cfg(any(feature = "tui", test))]
    pub fn route_at(&self, index: usize) -> Option<usize> {
        self.exchanges.get(self.roots.get(index)?)?.route
    }

    #[cfg(any(feature = "tui", test))]
    pub fn next_call(&self, index: usize) -> Option<usize> {
        let samples = &self.routes.get(self.route_at(index)?)?.samples;
        let root = self.roots.get(index)?;
        let next = samples.partition_point(|sample| sample <= root);
        samples.get(next).or_else(|| samples.first()).copied()
    }

    /// Request and paired response share the same semantic outcome.
    #[cfg(any(feature = "tui", test))]
    pub(crate) fn rpc(&self, index: usize) -> Option<&RpcInfo> {
        match self.events.get(index)? {
            WireEvent::Request { .. } | WireEvent::Response { .. } => {
                self.exchanges.get(self.roots.get(index)?)?.rpc.as_ref()
            }
            _ => None,
        }
    }

    /// Decoded GraphQL metadata shared by a request and its paired response.
    #[cfg(any(feature = "tui", test))]
    pub(crate) fn graphql(&self, index: usize) -> Option<&GraphQlInfo> {
        match self.events.get(index)? {
            WireEvent::Request { .. } | WireEvent::Response { .. } => {
                self.exchanges.get(self.roots.get(index)?)?.graphql.as_ref()
            }
            _ => None,
        }
    }

    /// Decoded gRPC and Protobuf metadata shared by a request and its response.
    #[cfg(any(feature = "tui", test))]
    pub(crate) fn grpc(&self, index: usize) -> Option<&GrpcInfo> {
        match self.events.get(index)? {
            WireEvent::Request { .. } | WireEvent::Response { .. } => {
                self.exchanges.get(self.roots.get(index)?)?.grpc.as_ref()
            }
            _ => None,
        }
    }

    /// Negotiated HTTP version observed on this event or its paired exchange.
    #[cfg(any(feature = "tui", test))]
    pub(crate) fn http_version(&self, index: usize) -> Option<&str> {
        match self.events.get(index)? {
            WireEvent::Request {
                http_version: Some(version),
                ..
            }
            | WireEvent::Response {
                http_version: Some(version),
                ..
            } => Some(version.as_str()),
            WireEvent::Request { .. } | WireEvent::Response { .. } => self
                .exchanges
                .get(self.roots.get(index)?)?
                .http_version
                .as_deref(),
            _ => None,
        }
    }

    /// True when the event or its paired exchange used HTTP/2.
    #[cfg(any(feature = "tui", test))]
    pub(crate) fn is_http2(&self, index: usize) -> bool {
        is_http2_version(self.http_version(index))
    }

    /// Count of correlated WebSocket frames recorded on this exchange.
    #[cfg(any(feature = "tui", test))]
    pub(crate) fn ws_frames(&self, index: usize) -> usize {
        self.roots
            .get(index)
            .and_then(|root| self.exchanges.get(root))
            .map_or(0, |exchange| exchange.ws_frames)
    }

    /// True when the event is a WebSocket frame or belongs to an upgraded
    /// WebSocket exchange.
    #[cfg(any(feature = "tui", test))]
    pub(crate) fn is_ws_exchange(&self, index: usize) -> bool {
        if matches!(self.events.get(index), Some(WireEvent::WsFrame { .. })) {
            return true;
        }
        self.roots
            .get(index)
            .and_then(|root| self.exchanges.get(root))
            .is_some_and(|exchange| exchange.upgraded_ws || exchange.ws_frames > 0)
    }

    /// True when an application protocol layer (GraphQL errors or non-zero
    /// gRPC status) flagged an issue even on an HTTP 200 transport reply.
    #[cfg(any(feature = "tui", test))]
    pub(crate) fn exchange_issue(&self, index: usize) -> bool {
        self.roots
            .get(index)
            .and_then(|root| self.exchanges.get(root))
            .is_some_and(|exchange| exchange.issue)
    }

    /// Use an explicit OpenCode path or ACP session. Otherwise show just the exchange.
    #[cfg(any(feature = "tui", test))]
    pub fn conversation(&self, index: usize) -> Option<&[usize]> {
        let exchange = self.exchanges.get(self.roots.get(index)?)?;
        Some(match exchange.session {
            Some(session) => self.conversations.get(&session)?,
            None => &exchange.members,
        })
    }

    pub fn related(&self, index: usize) -> impl Iterator<Item = &WireEvent> {
        self.roots
            .get(index)
            .and_then(|root| self.exchanges.get(root))
            .into_iter()
            .flat_map(|e| &e.members)
            .filter_map(|i| self.events.get(*i))
    }

    pub(crate) fn add(&mut self, event: WireEvent) -> io::Result<()> {
        let index = self.events.len();
        if index >= MAX_EVENTS {
            return Err(io::Error::other(
                "inspection exceeds 100000 events; split the capture",
            ));
        }
        self.observe_run(&event);
        let root = match &event {
            WireEvent::Request { .. } => self.request(&event)?,
            WireEvent::Response { .. } => self.response(&event)?,
            WireEvent::Verdict { id, .. } => self.link(*id, index),
            WireEvent::WsFrame { id, .. } => self.ws_frame(*id, index),
            WireEvent::Note { text, .. } => self.stream_note(text, index),
        };
        if let Some(session) = self.exchanges.get(&root).and_then(|e| e.session) {
            self.conversations.entry(session).or_default().push(index);
        }
        self.roots.push(root);
        self.events.push(event);
        Ok(())
    }

    // Writers allocate seq before locking the file. The first zero can
    // arrive late; only a repeated zero proves sequence reuse.
    fn observe_run(&mut self, event: &WireEvent) {
        if matches!(
            event,
            WireEvent::Request { seq: 0, .. }
                | WireEvent::Response { seq: 0, .. }
                | WireEvent::WsFrame { seq: 0, .. }
                | WireEvent::Note { seq: 0, .. }
                | WireEvent::Verdict { seq: 0, .. }
        ) {
            if self.seen_zero {
                // A delayed zero can follow requests from the new process.
                // Keep the ambiguity explicit rather than certifying these pairs.
                self.ambiguous_runs = true;
                self.latest = BTreeMap::new();
                self.sessions = BTreeMap::new();
            } else if let WireEvent::Response { id, .. } | WireEvent::WsFrame { id, .. } = event {
                // Nothing in this run can precede response or frame zero. An
                // upstream failure before request logging is one such orphan.
                self.latest.remove(id);
            }
            self.seen_zero = true;
        }
    }

    fn request(&mut self, event: &WireEvent) -> io::Result<usize> {
        let WireEvent::Request {
            id,
            method,
            path,
            headers,
            raw_headers,
            http_version,
            body,
            body_base64,
            ..
        } = event
        else {
            return Err(io::Error::other("expected request event"));
        };
        if method.len() > 256 || path.len() > 16 * 1024 {
            return Err(io::Error::other(
                "method exceeds 256 bytes or target exceeds 16 KiB",
            ));
        }
        let index = self.events.len();
        let (route, preview) = self.observe_route(method, path, body.as_deref());
        let (rpc, acp_id) = rpc::request(method, path, preview.as_ref());
        let graphql = if rpc.is_none() {
            graphql::inspect_request(method, path, headers, body.as_deref())
        } else {
            None
        };
        let grpc = if rpc.is_none() {
            grpc::inspect_request(
                path,
                GrpcMessage {
                    headers,
                    raw_headers: raw_headers.as_deref(),
                    body: body.as_deref(),
                    body_base64: body_base64.as_deref(),
                },
            )
        } else {
            None
        };
        let key = if !method.contains(' ') && !matches!(method.as_str(), "RPC" | "NOTIFY") {
            session_id(path).map(|s| Session::Http(s.to_owned()))
        } else {
            acp_id.map(|s| Session::Acp(s.to_owned()))
        };
        let session = key.map(|k| *self.sessions.entry(k).or_insert(index));
        self.exchanges.insert(
            index,
            Exchange {
                session,
                rpc,
                graphql,
                grpc,
                http_version: http_version.clone(),
                route: Some(route),
                members: vec![index],
                ..Exchange::default()
            },
        );
        if !rpc::notification(method) {
            self.latest.insert(*id, index);
        }
        Ok(index)
    }

    fn response(&mut self, event: &WireEvent) -> io::Result<usize> {
        let WireEvent::Response {
            id,
            status,
            headers,
            raw_headers,
            http_version,
            streamed,
            body,
            body_base64,
            ..
        } = event
        else {
            return Err(io::Error::other("expected response event"));
        };
        let index = self.events.len();
        let root = self.link(*id, index);
        let req_snapshot = self.events.get(root).and_then(|root_ev| match root_ev {
            WireEvent::Request {
                path,
                headers,
                raw_headers,
                body,
                body_base64,
                ..
            } => Some((
                path.as_str(),
                GrpcMessage {
                    headers,
                    raw_headers: raw_headers.as_deref(),
                    body: body.as_deref(),
                    body_base64: body_base64.as_deref(),
                },
            )),
            _ => None,
        });
        let resp_msg = GrpcMessage {
            headers,
            raw_headers: raw_headers.as_deref(),
            body: body.as_deref(),
            body_base64: body_base64.as_deref(),
        };
        let exchange = self
            .exchanges
            .get_mut(&root)
            .ok_or_else(|| io::Error::other("missing exchange"))?;
        exchange.streamed |= *streamed;
        if *status == 101 {
            exchange.upgraded_ws = true;
        }
        if exchange.http_version.is_none()
            && let Some(version) = http_version
        {
            exchange.http_version = Some(version.clone());
        }
        if let Some(gql) = &mut exchange.graphql {
            graphql::apply_response(gql, body.as_deref());
            exchange.issue |= gql.has_errors();
        }
        if let Some(grpc_info) = &mut exchange.grpc {
            grpc::apply_response(grpc_info, resp_msg);
            exchange.issue |= grpc_info.has_error();
        } else if exchange.rpc.is_none()
            && let Some((req_path, req_msg)) = req_snapshot
            && let Some(grpc_info) = grpc::inspect_exchange(req_path, req_msg, Some(resp_msg))
        {
            exchange.issue |= grpc_info.has_error();
            exchange.grpc = Some(grpc_info);
        }
        let Some(route) = exchange.route.and_then(|i| self.routes.get_mut(i)) else {
            self.orphan_responses += 1;
            return Ok(root);
        };
        route.statuses.insert(*status);
        route.streamed |= *streamed;
        let preview = observe_body(&mut route.response_fields, body.as_deref());
        // Only HTTP has interim responses. Stdio status is a synthetic value.
        if exchange.answered || (exchange.rpc.is_none() && *status < 200 && *status != 101) {
            return Ok(root);
        }
        route.unanswered = route.unanswered.saturating_sub(1);
        exchange.answered = true;
        if let Some(rpc) = &mut exchange.rpc
            && let Some(id) = rpc.answer(preview.as_ref().filter(|_| !*streamed))
        {
            let session = *self
                .sessions
                .entry(Session::Acp(id.to_owned()))
                .or_insert(root);
            exchange.session = Some(session);
            // A session/update may precede the session/new reply. Insert the
            // earlier members in capture order; add() appends this reply once.
            let rows = self.conversations.entry(session).or_default();
            for &member in exchange.members.iter().take_while(|i| **i < index) {
                rows.insert(rows.partition_point(|i| *i < member), member);
            }
        }
        Ok(root)
    }

    fn ws_frame(&mut self, id: u64, index: usize) -> usize {
        let root = self.link(id, index);
        if let Some(exchange) = self.exchanges.get_mut(&root) {
            exchange.ws_frames = exchange.ws_frames.saturating_add(1);
        }
        root
    }

    // The proxy emits `sse[ID] chunk` only after the stream response head.
    fn stream_note(&mut self, text: &str, index: usize) -> usize {
        if let Some((id, _)) = text.strip_prefix("sse[").and_then(|s| s.split_once("] "))
            && let Ok(id) = id.parse::<u64>()
            && let Some(root) = self.latest.get(&id)
            && self.exchanges.get(root).is_some_and(|e| e.streamed)
        {
            return self.link(id, index);
        }
        index
    }

    fn link(&mut self, id: u64, index: usize) -> usize {
        let root = *self.latest.entry(id).or_insert(index);
        self.exchanges.entry(root).or_default().members.push(index);
        root
    }

    fn observe_route(
        &mut self,
        method: &str,
        target: &str,
        body: Option<&str>,
    ) -> (usize, Option<Value>) {
        let (path, query) = split_target(target);
        let key = (method.to_owned(), route_path(path));
        let entry = self.by_route.entry(key);
        let index = *entry.or_insert_with_key(|(method, path)| {
            self.routes.push(Route {
                method: method.clone(),
                path: path.clone(),
                ..Route::default()
            });
            self.routes.len() - 1
        });
        let route = &mut self.routes[index];
        route.calls += 1;
        if !rpc::notification(method) {
            route.unanswered += 1;
        }
        route.samples.push(self.events.len());
        for pair in query.split('&') {
            if let Some((key, _)) = pair.split_once('=')
                && !key.is_empty()
            {
                route.query_keys.insert(key.to_owned());
            }
        }
        (index, observe_body(&mut route.request_fields, body))
    }
}

fn session_id(target: &str) -> Option<&str> {
    let (path, _) = split_target(target);
    if !path.starts_with('/') {
        return None;
    }
    let mut parts = path.split('/');
    parts.find(|part| *part == "session")?;
    parts
        .next()
        .filter(|s| s.starts_with("ses_") && s.len() > 4)
}

fn split_target(target: &str) -> (&str, &str) {
    let target = target.split_once('#').map_or(target, |(path, _)| path);
    target.split_once('?').unwrap_or((target, ""))
}

fn route_path(path: &str) -> String {
    let mut normalized = String::with_capacity(path.len());
    for (index, part) in path.split('/').enumerate() {
        if index != 0 {
            normalized.push('/');
        }
        normalized.push_str(if part.starts_with("ses_") {
            "{sessionID}"
        } else if part.starts_with("msg_") {
            "{messageID}"
        } else if part.starts_with("prt_") {
            "{partID}"
        } else {
            part
        });
    }
    normalized
}

// Inventory and RPC inspection share one bounded parse, even for live updates.
fn observe_body(fields: &mut BTreeSet<String>, body: Option<&str>) -> Option<Value> {
    let text = body.filter(|text| !text.is_empty())?;
    if text.len() > MAX_PREVIEW {
        fields.insert("$:oversized".into());
        return None;
    }
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        fields.insert("$:unparsed".into());
        return None;
    };
    if let Value::Object(map) = &value
        && !map.is_empty()
    {
        for (key, value) in map {
            fields.insert(format!("{key}:{}", kind(value)));
        }
    } else {
        fields.insert(format!("$:{}", kind(&value)));
    }
    Some(value)
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Write observed shapes without headers, body values or query values.
/// Literal path segments and field names can still contain private data.
pub fn write_api(source: Source, writer: impl io::Write) -> io::Result<()> {
    #[derive(Serialize)]
    struct Report {
        routes: Vec<Route>,
        orphan_responses: usize,
        ambiguous_runs: bool,
    }
    let mut capture = Capture::default();
    Reader::new(source).refresh(&mut capture, false)?;
    if capture.routes.is_empty() {
        return Err(io::Error::other("capture contains no requests"));
    }
    serde_json::to_writer_pretty(
        writer,
        &Report {
            routes: capture.routes,
            orphan_responses: capture.orphan_responses,
            ambiguous_runs: capture.ambiguous_runs,
        },
    )
    .map_err(io::Error::other)
}

#[cfg(test)]
mod idle_tests {
    use super::*;

    #[test]
    fn trim_idle_reclaims_spare_capture_capacity() -> io::Result<()> {
        const EVENT_COUNT: u64 = 1000;
        let mut capture = Capture::default();
        for seq in 0..EVENT_COUNT {
            capture.add(WireEvent::Note {
                seq,
                t: seq,
                text: "n".to_string(),
            })?;
        }
        capture.events.reserve(4096);
        capture.roots.reserve(4096);
        assert!(capture.events.capacity() > capture.events.len());
        capture.trim_idle();
        assert_eq!(
            capture.events.len(),
            usize::try_from(EVENT_COUNT).map_err(io::Error::other)?
        );
        assert_eq!(capture.events.capacity(), capture.events.len());
        assert_eq!(capture.roots.capacity(), capture.roots.len());
        Ok(())
    }
}
