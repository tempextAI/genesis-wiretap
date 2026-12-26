//! Reverse-proxy WebSocket interception and standalone WebSocket frame replay.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Bytes;

use axum::extract::ws::{
    CloseFrame as AxumCloseFrame, Message as AxumMessage, Utf8Bytes as AxumUtf8Bytes, WebSocket,
    WebSocketUpgrade,
};
use axum::extract::{FromRequestParts as _, Request};
use axum::http::header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode as TsCloseCode;
use tokio_tungstenite::tungstenite::protocol::frame::{
    CloseFrame as TsCloseFrame, Utf8Bytes as TsUtf8Bytes,
};
use tokio_tungstenite::tungstenite::protocol::{Message as TsMessage, WebSocketConfig};

use crate::contracts::REQUEST_TIMEOUT_MS;
use crate::log::{
    MAX_WS_FRAME_BYTES, MAX_WS_LOGGED_FRAMES, WS_FRAME_BODY_LIMIT, WireEvent, WireLog,
    bounded_body, bounded_body_base64, is_hop_by_hop, is_sensitive_header,
    raw_headers_if_duplicated, redact_header_value,
};

const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REPLAY_RECEIVED_FRAMES: usize = MAX_WS_LOGGED_FRAMES as usize;

/// One WebSocket frame sent or received by [`replay_ws_frames`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsReplayFrame {
    /// Opcode name: `"text"`, `"binary"`, `"ping"`, `"pong"`, or `"close"`.
    pub opcode: String,
    /// UTF-8 text for `"text"`/`"close"`, or standard base64 for binary/control payloads.
    pub body: String,
}

/// Summary of frames sent and received during a WebSocket replay run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsReplayReport {
    pub sent: usize,
    pub received: Vec<WsReplayFrame>,
}

enum UpstreamWsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamWsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamWsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, data),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, data),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

struct WsTarget {
    host: String,
    port: u16,
    tls: bool,
    request_uri: String,
}

fn ws_config(max_frame_bytes: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(max_frame_bytes))
        .max_frame_size(Some(max_frame_bytes))
}

fn header_has_token(headers: &HeaderMap, name: &str, expected: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case(expected))
        })
    })
}

/// True when an incoming reverse-proxy HTTP request initiates a WebSocket upgrade.
pub(crate) fn is_websocket_upgrade(headers: &HeaderMap, method: &Method) -> bool {
    *method == Method::GET
        && header_has_token(headers, "upgrade", "websocket")
        && header_has_token(headers, "connection", "upgrade")
        && headers
            .get("sec-websocket-key")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|key| !key.trim().is_empty())
}

fn parse_ws_target(raw_url: &str) -> Result<WsTarget, String> {
    if raw_url.is_empty()
        || raw_url
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        || raw_url.contains('#')
    {
        return Err(
            "invalid WebSocket URL: contains whitespace, control bytes, or fragment".into(),
        );
    }
    let uri: http::Uri = raw_url
        .parse()
        .map_err(|error| format!("invalid WebSocket URL: {error}"))?;
    let tls = match uri.scheme_str() {
        Some(scheme) if scheme.eq_ignore_ascii_case("ws") => false,
        Some(scheme) if scheme.eq_ignore_ascii_case("wss") => true,
        _ => return Err("WebSocket URL must use ws:// or wss:// scheme".into()),
    };
    let authority = uri
        .authority()
        .ok_or_else(|| "WebSocket URL missing host authority".to_string())?;
    if authority.as_str().contains('@') {
        return Err("WebSocket URL must not contain userinfo".into());
    }
    let raw_host = uri
        .host()
        .ok_or_else(|| "WebSocket URL missing host".to_string())?;
    if raw_host.is_empty() {
        return Err("WebSocket URL host is empty".into());
    }
    let host = raw_host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(raw_host)
        .to_string();
    let port = match uri.port_u16() {
        Some(0) => return Err("WebSocket URL port must be greater than zero".into()),
        Some(port) => port,
        None => {
            if tls {
                443
            } else {
                80
            }
        }
    };
    let scheme = if tls { "wss" } else { "ws" };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .filter(|pq| !pq.is_empty())
        .unwrap_or("/");
    let request_uri = format!("{scheme}://{}{path_and_query}", authority.as_str());
    Ok(WsTarget {
        host,
        port,
        tls,
        request_uri,
    })
}

fn upstream_ws_url(upstream: &str, path_query: &str) -> Result<WsTarget, String> {
    let trimmed = upstream.trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("http://"))
        .map(|_| &trimmed[7..])
    {
        format!("ws://{rest}")
    } else if let Some(rest) = trimmed
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("https://"))
        .map(|_| &trimmed[8..])
    {
        format!("wss://{rest}")
    } else if trimmed
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ws://"))
        || trimmed
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("wss://"))
    {
        trimmed.to_string()
    } else {
        return Err("upstream base URL must use http://, https://, ws://, or wss://".into());
    };
    let suffix = if path_query.starts_with('/') {
        path_query.to_string()
    } else if path_query.is_empty() {
        "/".to_string()
    } else {
        format!("/{path_query}")
    };
    parse_ws_target(&format!("{ws_base}{suffix}"))
}

fn tls_server_name(host: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string())
        .map_err(|error| format!("invalid upstream TLS server name: {error}"))
}

fn build_tls_client_config() -> Result<Arc<ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut tls = ClientConfig::builder_with_provider(crate::security::tls_provider())
                .with_safe_default_protocol_versions()
                .map_err(|error| format!("TLS versions: {error}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(Arc::new(tls))
        })
        .clone()
}

async fn connect_ws_transport(
    target: &WsTarget,
    budget: Duration,
) -> Result<UpstreamWsStream, String> {
    let tcp = timeout(
        budget,
        TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|elapsed| format!("upstream WebSocket TCP connect timeout: {elapsed}"))?
    .map_err(|error| format!("upstream WebSocket TCP connect: {error}"))?;
    if !target.tls {
        return Ok(UpstreamWsStream::Plain(tcp));
    }
    let tls_config = build_tls_client_config()?;
    let tls = timeout(
        budget,
        TlsConnector::from(tls_config).connect(tls_server_name(&target.host)?, tcp),
    )
    .await
    .map_err(|elapsed| format!("upstream WebSocket TLS handshake timeout: {elapsed}"))?
    .map_err(|error| format!("upstream WebSocket TLS handshake: {error}"))?;
    Ok(UpstreamWsStream::Tls(Box::new(tls)))
}

fn header_value_text(name: &str, value: &HeaderValue) -> String {
    match value.to_str() {
        Ok(text) => redact_header_value(name, text),
        Err(_) if is_sensitive_header(name) => {
            format!("[redacted {} bytes]", value.as_bytes().len())
        }
        Err(_) => format!("[non-utf8 {} bytes]", value.as_bytes().len()),
    }
}

type CapturedHeaders = (BTreeMap<String, String>, Option<Vec<(String, String)>>);

fn captured_headers(headers: &HeaderMap) -> CapturedHeaders {
    let mut map = BTreeMap::new();
    let mut ordered = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let key = name.as_str().to_string();
        let val = header_value_text(name.as_str(), value);
        ordered.push((key.clone(), val.clone()));
        map.insert(key, val);
    }
    let raw = raw_headers_if_duplicated(&map, ordered);
    (map, raw)
}

fn is_connection_nominated(headers: &HeaderMap, name: &str) -> bool {
    headers.get_all("connection").iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case(name))
        })
    })
}

fn should_skip_upstream_ws_header(headers: &HeaderMap, name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("sec-websocket-key")
        || name.eq_ignore_ascii_case("sec-websocket-version")
        || name.eq_ignore_ascii_case("sec-websocket-accept")
        || name.eq_ignore_ascii_case("sec-websocket-extensions")
        || is_hop_by_hop(name)
        || is_connection_nominated(headers, name)
}

fn build_upstream_ws_request(
    target: &WsTarget,
    client_headers: &HeaderMap,
) -> Result<http::Request<()>, String> {
    let mut req = target
        .request_uri
        .as_str()
        .into_client_request()
        .map_err(|error| format!("build upstream WebSocket request: {error}"))?;
    let out = req.headers_mut();
    for (name, value) in client_headers {
        if should_skip_upstream_ws_header(client_headers, name.as_str()) {
            continue;
        }
        if let Ok(header_name) = HeaderName::from_bytes(name.as_str().as_bytes()) {
            out.append(header_name, value.clone());
        }
    }
    Ok(req)
}

fn persist_failed(error: impl std::fmt::Display) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        format!("wiretap: capture persist failed: {error}"),
    )
        .into_response()
}

struct ProxyWsPrep {
    permit: OwnedSemaphorePermit,
    ws_upgrade: WebSocketUpgrade,
    method: Method,
    path_query: String,
    stored_headers: BTreeMap<String, String>,
    target: WsTarget,
    id: u64,
    started: Instant,
    ws_req: http::Request<()>,
}

async fn prepare_proxy_ws(
    upstream: &str,
    log: &WireLog,
    inflight: Arc<Semaphore>,
    request: Request,
) -> Result<ProxyWsPrep, Box<Response>> {
    let permit = match inflight.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_closed_or_empty) => {
            return Err(Box::new(
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "wiretap: exceeded in-flight proxy exchanges",
                )
                    .into_response(),
            ));
        }
    };
    let (mut parts, _body) = request.into_parts();
    let mut ws_upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &())
        .await
        .map_err(|err| Box::new(err.into_response()))?;
    ws_upgrade = ws_upgrade
        .max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES);
    let path_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| parts.uri.path().to_string());
    let target = upstream_ws_url(upstream, &path_query).map_err(|error| {
        Box::new((StatusCode::BAD_GATEWAY, format!("wiretap: {error}")).into_response())
    })?;
    let id = log.next_id();
    let started = Instant::now();
    let (req_headers, req_raw_headers) = captured_headers(&parts.headers);
    log.try_emit(&WireEvent::Request {
        seq: log.next_seq(),
        t: log.now_ms(),
        id,
        method: parts.method.to_string(),
        path: path_query.clone(),
        headers: req_headers,
        raw_headers: req_raw_headers,
        http_version: None,
        body_base64: None,
        body: None,
        side: "upstream".to_string(),
    })
    .map_err(|error| Box::new(persist_failed(error)))?;
    let ws_req = build_upstream_ws_request(&target, &parts.headers).map_err(|error| {
        Box::new((StatusCode::BAD_REQUEST, format!("wiretap: {error}")).into_response())
    })?;
    Ok(ProxyWsPrep {
        permit,
        ws_upgrade,
        method: parts.method,
        path_query,
        stored_headers: super::stored_headers(&parts.headers),
        target,
        id,
        started,
        ws_req,
    })
}

/// Upgrade an incoming reverse-proxy WebSocket request on a full `ProxyState`,
/// recording the upgrade in `state.recents` so `POST /__wiretap/ws-replay` can
/// replay client frames by exchange `id`.
pub(crate) async fn handle_websocket_proxy_for_state(
    state: &super::ProxyState,
    request: Request,
) -> Response {
    handle_websocket_proxy_inner(
        state.upstream.clone(),
        Arc::clone(&state.log),
        Arc::clone(&state.inflight),
        Some(state),
        request,
    )
    .await
}

/// Upgrade an incoming reverse-proxy WebSocket request, connect upstream, log
/// the 101 handshake and every relayed frame, and hold an in-flight semaphore
/// permit for the full lifetime of the WebSocket session.
#[cfg(test)]
pub(crate) async fn handle_websocket_proxy(
    upstream: String,
    log: Arc<WireLog>,
    inflight: Arc<Semaphore>,
    request: Request,
) -> Response {
    handle_websocket_proxy_inner(upstream, log, inflight, None, request).await
}

async fn handle_websocket_proxy_inner(
    upstream: String,
    log: Arc<WireLog>,
    inflight: Arc<Semaphore>,
    state: Option<&super::ProxyState>,
    request: Request,
) -> Response {
    let mut prep = match prepare_proxy_ws(&upstream, &log, inflight, request).await {
        Ok(prep) => prep,
        Err(response) => return *response,
    };

    let connect_budget = Duration::from_millis(REQUEST_TIMEOUT_MS);
    let transport = match connect_ws_transport(&prep.target, connect_budget).await {
        Ok(transport) => transport,
        Err(error) => {
            return fail_ws_handshake(&log, &prep.path_query, StatusCode::BAD_GATEWAY, &error);
        }
    };

    let config = ws_config(MAX_WS_FRAME_BYTES);
    let handshake = timeout(
        connect_budget,
        tokio_tungstenite::client_async_with_config(prep.ws_req, transport, Some(config)),
    )
    .await;
    let (upstream_ws, upstream_resp) = match handshake {
        Ok(Ok(pair)) => pair,
        Ok(Err(WsError::Http(resp))) => {
            let status = StatusCode::from_u16(resp.status().as_u16())
                .ok()
                .filter(|code| code.is_client_error() || code.is_server_error())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let message = format!(
                "upstream rejected WebSocket upgrade with HTTP {}",
                resp.status()
            );
            return fail_ws_handshake(&log, &prep.path_query, status, &message);
        }
        Ok(Err(error)) => {
            return fail_ws_handshake(
                &log,
                &prep.path_query,
                StatusCode::BAD_GATEWAY,
                &format!("upstream WebSocket handshake failed: {error}"),
            );
        }
        Err(elapsed) => {
            return fail_ws_handshake(
                &log,
                &prep.path_query,
                StatusCode::GATEWAY_TIMEOUT,
                &format!("upstream WebSocket handshake timed out: {elapsed}"),
            );
        }
    };

    let (resp_headers, resp_raw_headers) = captured_headers(upstream_resp.headers());
    if let Err(error) = log.try_emit(&WireEvent::Response {
        seq: log.next_seq(),
        t: log.now_ms(),
        id: prep.id,
        side: "upstream".to_string(),
        status: StatusCode::SWITCHING_PROTOCOLS.as_u16(),
        headers: resp_headers,
        raw_headers: resp_raw_headers,
        http_version: None,
        body_base64: None,
        body: None,
        ms: prep.started.elapsed().as_secs_f64() * 1000.0,
        streamed: true,
    }) {
        return persist_failed(error);
    }

    if let Some(state) = state {
        super::store_recent(
            state,
            prep.id,
            super::StoredRequest {
                method: prep.method.to_string(),
                path_query: prep.path_query.clone(),
                headers: prep.stored_headers,
                body: Bytes::new(),
            },
        );
    }

    if let Some(proto) = upstream_resp.headers().get(SEC_WEBSOCKET_PROTOCOL) {
        prep.ws_upgrade.set_selected_protocol(proto.clone());
    }

    prep.ws_upgrade.on_upgrade(move |socket| {
        relay_proxy_ws(
            socket,
            upstream_ws,
            prep.id,
            log,
            prep.permit,
            MAX_WS_LOGGED_FRAMES,
        )
    })
}

fn fail_ws_handshake(
    log: &WireLog,
    path_query: &str,
    status: StatusCode,
    message: &str,
) -> Response {
    if let Err(error) = log.try_emit(&WireEvent::Note {
        seq: log.next_seq(),
        t: log.now_ms(),
        text: format!("websocket {path_query}: {message}"),
    }) {
        return persist_failed(error);
    }
    if let Err(error) = log.flush_barrier() {
        return persist_failed(error);
    }
    (status, format!("wiretap: {message}")).into_response()
}

fn axum_to_tungstenite(message: AxumMessage) -> TsMessage {
    match message {
        AxumMessage::Text(text) => TsMessage::Text(TsUtf8Bytes::from(text.as_str())),
        AxumMessage::Binary(bytes) => TsMessage::Binary(bytes),
        AxumMessage::Ping(bytes) => TsMessage::Ping(bytes),
        AxumMessage::Pong(bytes) => TsMessage::Pong(bytes),
        AxumMessage::Close(frame) => TsMessage::Close(frame.map(|cf| TsCloseFrame {
            code: TsCloseCode::from(cf.code),
            reason: TsUtf8Bytes::from(cf.reason.as_str()),
        })),
    }
}

fn tungstenite_to_axum(message: TsMessage) -> Option<AxumMessage> {
    match message {
        TsMessage::Text(text) => Some(AxumMessage::Text(AxumUtf8Bytes::from(text.as_str()))),
        TsMessage::Binary(bytes) => Some(AxumMessage::Binary(bytes)),
        TsMessage::Ping(bytes) => Some(AxumMessage::Ping(bytes)),
        TsMessage::Pong(bytes) => Some(AxumMessage::Pong(bytes)),
        TsMessage::Close(frame) => Some(AxumMessage::Close(frame.map(|cf| AxumCloseFrame {
            code: u16::from(cf.code),
            reason: AxumUtf8Bytes::from(cf.reason.as_str()),
        }))),
        TsMessage::Frame(_) => None,
    }
}

struct ProxyWsLogState<'a> {
    log: &'a WireLog,
    id: u64,
    frame_index: u64,
    cap_noted: bool,
    max_logged_frames: u64,
}

impl ProxyWsLogState<'_> {
    fn record(&mut self, side: &str, masked: bool, message: &TsMessage) -> io::Result<()> {
        let (opcode, len, body, close_code) = match message {
            TsMessage::Text(text) => (
                "text",
                text.len(),
                bounded_body(text.as_bytes(), WS_FRAME_BODY_LIMIT),
                None,
            ),
            TsMessage::Binary(bytes) => (
                "binary",
                bytes.len(),
                bounded_body_base64(bytes, WS_FRAME_BODY_LIMIT),
                None,
            ),
            TsMessage::Ping(bytes) => (
                "ping",
                bytes.len(),
                bounded_body_base64(bytes, WS_FRAME_BODY_LIMIT),
                None,
            ),
            TsMessage::Pong(bytes) => (
                "pong",
                bytes.len(),
                bounded_body_base64(bytes, WS_FRAME_BODY_LIMIT),
                None,
            ),
            TsMessage::Close(frame) => (
                "close",
                frame.as_ref().map_or(0, |cf| cf.reason.len()),
                frame
                    .as_ref()
                    .and_then(|cf| bounded_body(cf.reason.as_bytes(), WS_FRAME_BODY_LIMIT)),
                frame.as_ref().map(|cf| u16::from(cf.code)),
            ),
            TsMessage::Frame(_) => return Ok(()),
        };
        if self.frame_index < self.max_logged_frames {
            let idx = self.frame_index;
            self.frame_index = self.frame_index.saturating_add(1);
            self.log.try_emit(&WireEvent::WsFrame {
                seq: self.log.next_seq(),
                t: self.log.now_ms(),
                id: self.id,
                frame_index: idx,
                side: side.to_string(),
                opcode: opcode.to_string(),
                masked,
                len,
                body,
                close_code,
            })?;
        } else if !self.cap_noted {
            self.cap_noted = true;
            self.log.try_emit(&WireEvent::Note {
                seq: self.log.next_seq(),
                t: self.log.now_ms(),
                text: format!(
                    "ws[{}] frame log cap ({}) reached; remaining frames relayed without logging",
                    self.id, self.max_logged_frames
                ),
            })?;
        }
        Ok(())
    }

    fn note(&self, text: String) {
        if let Err(error) = self.log.try_emit(&WireEvent::Note {
            seq: self.log.next_seq(),
            t: self.log.now_ms(),
            text,
        }) {
            crate::child_io::report_cleanup("proxy ws", &format!(": {error}"));
        }
    }
}

enum RelayDecision {
    Continue,
    Stop,
}

async fn step_client_ws(
    from_client: Option<Result<AxumMessage, axum::Error>>,
    upstream_ws: &mut WebSocketStream<UpstreamWsStream>,
    state: &mut ProxyWsLogState<'_>,
    idle_timeout: Duration,
) -> RelayDecision {
    match from_client {
        None => {
            // Client closed; send best-effort close to upstream.
            let _ = timeout(CLOSE_FLUSH_TIMEOUT, upstream_ws.close(None)).await;
            RelayDecision::Stop
        }
        Some(Err(error)) => {
            state.note(format!("ws[{}] client error: {error}", state.id));
            // Best-effort upstream close after client failure.
            let _ = timeout(CLOSE_FLUSH_TIMEOUT, upstream_ws.close(None)).await;
            RelayDecision::Stop
        }
        Some(Ok(msg)) => {
            let ts_msg = axum_to_tungstenite(msg);
            if let Err(error) = state.record("client", true, &ts_msg) {
                crate::child_io::report_cleanup("proxy ws", &format!(": {error}"));
                return RelayDecision::Stop;
            }
            if matches!(ts_msg, TsMessage::Close(_)) {
                // Propagate client close frame best-effort before exiting.
                let _ = timeout(CLOSE_FLUSH_TIMEOUT, upstream_ws.send(ts_msg)).await;
                return RelayDecision::Stop;
            }
            match timeout(idle_timeout, upstream_ws.send(ts_msg)).await {
                Ok(Ok(())) => RelayDecision::Continue,
                Ok(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => RelayDecision::Stop,
                Ok(Err(error)) => {
                    state.note(format!("ws[{}] upstream write error: {error}", state.id));
                    RelayDecision::Stop
                }
                Err(_) => {
                    state.note(format!(
                        "ws[{}] upstream write timeout after {} ms",
                        state.id,
                        idle_timeout.as_millis()
                    ));
                    RelayDecision::Stop
                }
            }
        }
    }
}

async fn step_upstream_ws(
    from_upstream: Option<Result<TsMessage, WsError>>,
    client_ws: &mut WebSocket,
    upstream_ws: &mut WebSocketStream<UpstreamWsStream>,
    state: &mut ProxyWsLogState<'_>,
    idle_timeout: Duration,
) -> RelayDecision {
    match from_upstream {
        None => {
            // Upstream closed; send best-effort close to client.
            let _ = timeout(
                CLOSE_FLUSH_TIMEOUT,
                client_ws.send(AxumMessage::Close(None)),
            )
            .await;
            RelayDecision::Stop
        }
        Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => RelayDecision::Stop,
        Some(Err(error)) => {
            state.note(format!("ws[{}] upstream error: {error}", state.id));
            // Best-effort client close after upstream failure.
            let _ = timeout(
                CLOSE_FLUSH_TIMEOUT,
                client_ws.send(AxumMessage::Close(None)),
            )
            .await;
            RelayDecision::Stop
        }
        Some(Ok(ts_msg)) => {
            if let Err(error) = state.record("server", false, &ts_msg) {
                crate::child_io::report_cleanup("proxy ws", &format!(": {error}"));
                return RelayDecision::Stop;
            }
            let is_close = matches!(ts_msg, TsMessage::Close(_));
            let Some(axum_msg) = tungstenite_to_axum(ts_msg) else {
                return RelayDecision::Continue;
            };
            if is_close {
                // Propagate close frame and flush upstream close ack best-effort.
                let _ = timeout(CLOSE_FLUSH_TIMEOUT, client_ws.send(axum_msg)).await;
                let _ = timeout(CLOSE_FLUSH_TIMEOUT, upstream_ws.flush()).await;
                return RelayDecision::Stop;
            }
            match timeout(idle_timeout, client_ws.send(axum_msg)).await {
                Ok(Ok(())) => RelayDecision::Continue,
                Ok(Err(error)) => {
                    state.note(format!("ws[{}] client write error: {error}", state.id));
                    RelayDecision::Stop
                }
                Err(_) => {
                    state.note(format!(
                        "ws[{}] client write timeout after {} ms",
                        state.id,
                        idle_timeout.as_millis()
                    ));
                    RelayDecision::Stop
                }
            }
        }
    }
}

async fn relay_proxy_ws(
    mut client_ws: WebSocket,
    mut upstream_ws: WebSocketStream<UpstreamWsStream>,
    id: u64,
    log: Arc<WireLog>,
    _permit: OwnedSemaphorePermit,
    max_logged_frames: u64,
) {
    let idle_timeout = Duration::from_millis(REQUEST_TIMEOUT_MS);
    let mut state = ProxyWsLogState {
        log: &log,
        id,
        frame_index: 0,
        cap_noted: false,
        max_logged_frames,
    };
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    'p10_nonterminating: loop {
        idle_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + idle_timeout);
        let decision = tokio::select! {
            () = &mut idle_sleep => {
                state.note(format!(
                    "ws[{id}] idle timeout after {} ms",
                    idle_timeout.as_millis()
                ));
                RelayDecision::Stop
            }
            from_client = client_ws.recv() => {
                step_client_ws(from_client, &mut upstream_ws, &mut state, idle_timeout).await
            }
            from_upstream = upstream_ws.next() => {
                step_upstream_ws(
                    from_upstream,
                    &mut client_ws,
                    &mut upstream_ws,
                    &mut state,
                    idle_timeout,
                )
                .await
            }
        };
        if matches!(decision, RelayDecision::Stop) {
            break 'p10_nonterminating;
        }
    }

    if let Err(error) = log.flush_barrier() {
        crate::child_io::report_cleanup("proxy ws flush", &format!(": {error}"));
    }
}

fn encode_replay_frame(frame: &WsReplayFrame) -> Result<TsMessage, String> {
    if frame.opcode.eq_ignore_ascii_case("text") {
        if frame.body.len() > MAX_WS_FRAME_BYTES {
            return Err(format!(
                "WebSocket text frame exceeds {MAX_WS_FRAME_BYTES} bytes"
            ));
        }
        return Ok(TsMessage::text(frame.body.clone()));
    }
    if frame.opcode.eq_ignore_ascii_case("binary") {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&frame.body)
            .map_err(|error| format!("invalid base64 binary replay frame: {error}"))?;
        if bytes.len() > MAX_WS_FRAME_BYTES {
            return Err(format!(
                "WebSocket binary frame exceeds {MAX_WS_FRAME_BYTES} bytes"
            ));
        }
        return Ok(TsMessage::binary(bytes));
    }
    if frame.opcode.eq_ignore_ascii_case("ping") {
        let bytes = decode_optional_base64(&frame.body)?;
        return Ok(TsMessage::Ping(bytes.into()));
    }
    if frame.opcode.eq_ignore_ascii_case("pong") {
        let bytes = decode_optional_base64(&frame.body)?;
        return Ok(TsMessage::Pong(bytes.into()));
    }
    if frame.opcode.eq_ignore_ascii_case("close") {
        let close = if frame.body.is_empty() {
            None
        } else {
            Some(TsCloseFrame {
                code: TsCloseCode::Normal,
                reason: TsUtf8Bytes::from(frame.body.as_str()),
            })
        };
        return Ok(TsMessage::Close(close));
    }
    Err(format!(
        "unsupported WebSocket replay opcode {:?}",
        frame.opcode
    ))
}

fn decode_optional_base64(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|error| format!("invalid base64 WebSocket frame payload: {error}"))?;
    if bytes.len() > MAX_WS_FRAME_BYTES {
        return Err(format!(
            "WebSocket frame payload exceeds {MAX_WS_FRAME_BYTES} bytes"
        ));
    }
    Ok(bytes)
}

/// Replay a sequence of client WebSocket frames against `target_ws_url` (`ws://`
/// or `wss://`) and collect bounded server frames until close or `timeout_dur`.
pub async fn replay_ws_frames(
    target_ws_url: &str,
    frames: &[WsReplayFrame],
    timeout_dur: Duration,
) -> Result<WsReplayReport, String> {
    if frames.len() > MAX_WS_LOGGED_FRAMES as usize {
        return Err(format!(
            "WebSocket replay frame count {} exceeds limit {MAX_WS_LOGGED_FRAMES}",
            frames.len()
        ));
    }
    let target = parse_ws_target(target_ws_url)?;
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let transport = connect_ws_transport(&target, remaining).await?;
    let config = ws_config(MAX_WS_FRAME_BYTES);
    let (mut ws, _resp) = timeout_at(
        deadline,
        tokio_tungstenite::client_async_with_config(
            target.request_uri.as_str(),
            transport,
            Some(config),
        ),
    )
    .await
    .map_err(|elapsed| format!("WebSocket replay handshake timeout: {elapsed}"))?
    .map_err(|error| format!("WebSocket replay handshake failed: {error}"))?;

    let mut sent = 0usize;
    for frame in frames {
        let message = encode_replay_frame(frame)?;
        timeout_at(deadline, ws.send(message))
            .await
            .map_err(|elapsed| format!("WebSocket replay send timeout: {elapsed}"))?
            .map_err(|error| format!("WebSocket replay send failed: {error}"))?;
        sent += 1;
    }

    let mut received = Vec::new();
    for _ in 0..MAX_REPLAY_RECEIVED_FRAMES {
        match timeout_at(deadline, ws.next()).await {
            Err(_) | Ok(None) => break,
            Ok(Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed))) => break,
            Ok(Some(Err(error))) => {
                return Err(format!("WebSocket replay receive failed: {error}"));
            }
            Ok(Some(Ok(message))) => match message {
                TsMessage::Text(text) => received.push(WsReplayFrame {
                    opcode: "text".to_string(),
                    body: bounded_body(text.as_bytes(), WS_FRAME_BODY_LIMIT).unwrap_or_default(),
                }),
                TsMessage::Binary(bytes) => received.push(WsReplayFrame {
                    opcode: "binary".to_string(),
                    body: bounded_body_base64(&bytes, WS_FRAME_BODY_LIMIT).unwrap_or_default(),
                }),
                TsMessage::Ping(bytes) => received.push(WsReplayFrame {
                    opcode: "ping".to_string(),
                    body: bounded_body_base64(&bytes, WS_FRAME_BODY_LIMIT).unwrap_or_default(),
                }),
                TsMessage::Pong(bytes) => received.push(WsReplayFrame {
                    opcode: "pong".to_string(),
                    body: bounded_body_base64(&bytes, WS_FRAME_BODY_LIMIT).unwrap_or_default(),
                }),
                TsMessage::Close(frame) => {
                    received.push(WsReplayFrame {
                        opcode: "close".to_string(),
                        body: frame
                            .and_then(|cf| bounded_body(cf.reason.as_bytes(), WS_FRAME_BODY_LIMIT))
                            .unwrap_or_default(),
                    });
                    break;
                }
                TsMessage::Frame(_) => {}
            },
        }
    }

    Ok(WsReplayReport { sent, received })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn is_websocket_upgrade_checks_method_and_required_headers() -> Result<(), String> {
        let mut headers = HeaderMap::new();
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        headers.insert(
            "connection",
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        headers.insert(
            "sec-websocket-key",
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        assert!(is_websocket_upgrade(&headers, &Method::GET));
        assert!(!is_websocket_upgrade(&headers, &Method::POST));

        headers.remove("sec-websocket-key");
        assert!(!is_websocket_upgrade(&headers, &Method::GET));
        Ok(())
    }

    #[test]
    fn parse_ws_target_rejects_userinfo_controls_and_bad_schemes() -> Result<(), String> {
        let valid = parse_ws_target("ws://127.0.0.1:8080")?;
        assert_eq!(valid.host, "127.0.0.1");
        assert_eq!(valid.port, 8080);
        assert!(!valid.tls);
        assert_eq!(valid.request_uri, "ws://127.0.0.1:8080/");

        let bad_urls = [
            "http://127.0.0.1:8080/ws",
            "ws://user:pass@127.0.0.1:8080/ws",
            "wss://127.0.0.1:0/ws",
            "ws://127.0.0.1:8080/ws#frag",
            "ws://127.0.0.1:8080/ws\r\nInjected: 1",
            "",
        ];
        let mut rejected = 0usize;
        for bad in bad_urls {
            assert!(
                parse_ws_target(bad).is_err(),
                "accepted invalid URL {bad:?}"
            );
            rejected += 1;
        }
        assert_eq!(rejected, bad_urls.len());
        Ok(())
    }

    #[tokio::test]
    async fn replay_ws_frames_sends_and_collects_frames_and_rejects_bad_inputs()
    -> Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| error.to_string())?;
        let addr = listener.local_addr().map_err(|error| error.to_string())?;
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
            let mut ws = tokio_tungstenite::accept_async(socket)
                .await
                .map_err(|error| error.to_string())?;
            const MAX_SERVER_FRAMES: usize = 8;
            for _ in 0..MAX_SERVER_FRAMES {
                let Some(item) = ws.next().await else {
                    break;
                };
                match item.map_err(|error| error.to_string())? {
                    TsMessage::Text(text) => {
                        ws.send(TsMessage::text(format!("echo:{text}")))
                            .await
                            .map_err(|error| error.to_string())?;
                    }
                    TsMessage::Binary(bytes) => {
                        let mut reply = b"bin:".to_vec();
                        reply.extend_from_slice(&bytes);
                        ws.send(TsMessage::binary(reply))
                            .await
                            .map_err(|error| error.to_string())?;
                        ws.send(TsMessage::Close(Some(TsCloseFrame {
                            code: TsCloseCode::Normal,
                            reason: TsUtf8Bytes::from_static("done"),
                        })))
                        .await
                        .map_err(|error| error.to_string())?;
                        break;
                    }
                    _ => {}
                }
            }
            Ok::<(), String>(())
        });

        let bin_b64 = base64::engine::general_purpose::STANDARD.encode([0xdeu8, 0xad]);
        let report = replay_ws_frames(
            &format!("ws://{addr}/echo"),
            &[
                WsReplayFrame {
                    opcode: "text".to_string(),
                    body: "hello".to_string(),
                },
                WsReplayFrame {
                    opcode: "binary".to_string(),
                    body: bin_b64,
                },
            ],
            Duration::from_secs(3),
        )
        .await?;
        server.await.map_err(|error| error.to_string())??;

        assert_eq!(report.sent, 2);
        assert_eq!(report.received.len(), 3);
        assert_eq!(report.received[0].opcode, "text");
        assert_eq!(report.received[0].body, "echo:hello");
        assert_eq!(report.received[1].opcode, "binary");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&report.received[1].body)
                .map_err(|error| error.to_string())?,
            b"bin:\xde\xad"
        );
        assert_eq!(report.received[2].opcode, "close");
        assert_eq!(report.received[2].body, "done");

        // Red controls: invalid scheme and unknown opcode must fail.
        assert!(
            replay_ws_frames("http://127.0.0.1:1/ws", &[], Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            encode_replay_frame(&WsReplayFrame {
                opcode: "bogus".to_string(),
                body: String::new(),
            })
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn handle_websocket_proxy_relays_frames_and_enforces_semaphore_cap() -> Result<(), String>
    {
        let upstream_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| error.to_string())?;
        let upstream_addr = upstream_listener
            .local_addr()
            .map_err(|error| error.to_string())?;
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream_listener
                .accept()
                .await
                .map_err(|error| error.to_string())?;
            #[allow(clippy::result_large_err)]
            let callback =
                |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                 mut resp: tokio_tungstenite::tungstenite::handshake::server::Response|
                 -> Result<
                    tokio_tungstenite::tungstenite::handshake::server::Response,
                    tokio_tungstenite::tungstenite::handshake::server::ErrorResponse,
                > {
                    if let Some(proto) = req.headers().get(SEC_WEBSOCKET_PROTOCOL) {
                        resp.headers_mut()
                            .insert(SEC_WEBSOCKET_PROTOCOL, proto.clone());
                    }
                    Ok(resp)
                };
            let mut ws = tokio_tungstenite::accept_hdr_async(socket, callback)
                .await
                .map_err(|error| error.to_string())?;
            const MAX_UPSTREAM_MSGS: usize = 8;
            for _ in 0..MAX_UPSTREAM_MSGS {
                let Some(item) = ws.next().await else {
                    break;
                };
                match item.map_err(|error| error.to_string())? {
                    TsMessage::Text(text) => {
                        ws.send(TsMessage::text(format!("srv:{text}")))
                            .await
                            .map_err(|error| error.to_string())?;
                    }
                    TsMessage::Close(_) => {
                        ws.flush().await.map_err(|error| error.to_string())?;
                        break;
                    }
                    _ => {}
                }
            }
            Ok::<(), String>(())
        });

        let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
        let mut feed = log.subscribe();
        let inflight = Arc::new(Semaphore::new(1));
        let upstream_base = format!("http://{upstream_addr}");

        let app_upstream = upstream_base.clone();
        let app_log = Arc::clone(&log);
        let app_inflight = Arc::clone(&inflight);
        let app = axum::Router::new().fallback(move |request: Request| {
            let u = app_upstream.clone();
            let l = Arc::clone(&app_log);
            let s = Arc::clone(&app_inflight);
            async move { handle_websocket_proxy(u, l, s, request).await }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| error.to_string())?;
        let proxy_addr = proxy_listener
            .local_addr()
            .map_err(|error| error.to_string())?;
        let proxy_task = tokio::spawn(async move {
            // Test server task ends when aborted after assertions complete.
            let _ = axum::serve(proxy_listener, app).await;
        });

        // Connect first WebSocket client through proxy with subprotocol.
        let mut req = format!("ws://{proxy_addr}/chat")
            .into_client_request()
            .map_err(|error| error.to_string())?;
        req.headers_mut()
            .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("chat.v1"));
        let tcp = TcpStream::connect(proxy_addr)
            .await
            .map_err(|error| error.to_string())?;
        let (mut client_ws, resp) = tokio_tungstenite::client_async(req, tcp)
            .await
            .map_err(|error| error.to_string())?;
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            resp.headers()
                .get(SEC_WEBSOCKET_PROTOCOL)
                .and_then(|v| v.to_str().ok()),
            Some("chat.v1")
        );

        // Red control: while first WS holds the only permit, a second WS upgrade gets 503.
        let tcp2 = TcpStream::connect(proxy_addr)
            .await
            .map_err(|error| error.to_string())?;
        let second = tokio_tungstenite::client_async(format!("ws://{proxy_addr}/chat"), tcp2).await;
        match second {
            Err(WsError::Http(err_resp)) => {
                assert_eq!(err_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            }
            other => {
                return Err(format!(
                    "expected 503 when semaphore exhausted, got {other:?}"
                ));
            }
        }

        client_ws
            .send(TsMessage::text("ping-proxy"))
            .await
            .map_err(|error| error.to_string())?;
        let reply = client_ws
            .next()
            .await
            .ok_or_else(|| "missing proxy ws reply".to_string())?
            .map_err(|error| error.to_string())?;
        assert_eq!(reply, TsMessage::text("srv:ping-proxy"));
        client_ws
            .send(TsMessage::Close(Some(TsCloseFrame {
                code: TsCloseCode::Normal,
                reason: TsUtf8Bytes::from_static("bye"),
            })))
            .await
            .map_err(|error| error.to_string())?;
        drop(client_ws);

        upstream_task.await.map_err(|error| error.to_string())??;
        proxy_task.abort();
        // Aborted test server task returns JoinError::Cancelled.
        let _ = proxy_task.await;

        const MAX_EVENTS: usize = 64;
        let mut events = Vec::new();
        for _ in 0..MAX_EVENTS {
            match feed.try_recv() {
                Ok(line) => {
                    let parsed: WireEvent =
                        serde_json::from_str(&line).map_err(|error| error.to_string())?;
                    events.push(parsed);
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
                | Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(count)) => {
                    return Err(format!("wire feed lagged by {count}"));
                }
            }
        }
        assert!(events.iter().any(|ev| matches!(
            ev,
            WireEvent::Response {
                status: 101,
                streamed: true,
                ..
            }
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            WireEvent::WsFrame {
                side,
                opcode,
                body: Some(body),
                ..
            } if side == "client" && opcode == "text" && body == "ping-proxy"
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            WireEvent::WsFrame {
                side,
                opcode,
                body: Some(body),
                ..
            } if side == "server" && opcode == "text" && body == "srv:ping-proxy"
        )));
        Ok(())
    }

    #[tokio::test]
    async fn proxy_ws_capture_is_recorded_and_replayable_via_ws_replay_endpoint()
    -> Result<(), String> {
        let upstream_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| error.to_string())?;
        let upstream_addr = upstream_listener
            .local_addr()
            .map_err(|error| error.to_string())?;
        let upstream_task = tokio::spawn(async move {
            // Serve 2 sequential WebSocket connections: initial captured session + ws-replay.
            for _ in 0..2 {
                let (socket, _) = upstream_listener
                    .accept()
                    .await
                    .map_err(|error| error.to_string())?;
                let mut ws = tokio_tungstenite::accept_async(socket)
                    .await
                    .map_err(|error| error.to_string())?;
                if let Some(Ok(TsMessage::Text(text))) = ws.next().await {
                    ws.send(TsMessage::text(format!("echo:{text}")))
                        .await
                        .map_err(|error| error.to_string())?;
                    ws.send(TsMessage::Close(None))
                        .await
                        .map_err(|error| error.to_string())?;
                    ws.flush().await.map_err(|error| error.to_string())?;
                }
            }
            Ok::<(), String>(())
        });

        let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
        let state = super::super::ProxyState::new(format!("http://{upstream_addr}"), log, None)
            .map_err(|error| error.to_string())?;
        let proxy_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| error.to_string())?;
        let proxy_addr = proxy_listener
            .local_addr()
            .map_err(|error| error.to_string())?;
        let app = super::super::router(state.with_listen_addr(proxy_addr));
        let proxy_task = tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, app).await;
        });

        // 1. Capture a real WebSocket session through proxy::router.
        let client_tcp = TcpStream::connect(proxy_addr)
            .await
            .map_err(|error| error.to_string())?;
        let (mut client_ws, _) =
            tokio_tungstenite::client_async(format!("ws://{proxy_addr}/ws-room"), client_tcp)
                .await
                .map_err(|error| error.to_string())?;
        client_ws
            .send(TsMessage::text("hello-1"))
            .await
            .map_err(|error| error.to_string())?;
        let reply = client_ws
            .next()
            .await
            .ok_or_else(|| "missing echo from proxy".to_string())?
            .map_err(|error| error.to_string())?;
        assert!(matches!(reply, TsMessage::Text(ref t) if t.as_str() == "echo:hello-1"));
        drop(client_ws);

        let http = crate::http_client::HttpClient::new().map_err(|error| error.to_string())?;
        let origin = format!("http://{proxy_addr}");

        // Red control 1: missing Origin with declared >2 MiB body fails closed with 403
        // BEFORE reading any body bytes (raw socket avoids loopback EPIPE during early close).
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut raw = TcpStream::connect(proxy_addr)
                .await
                .map_err(|error| error.to_string())?;
            let head = format!(
                "POST /__wiretap/ws-replay HTTP/1.1\r\nHost: {proxy_addr}\r\nContent-Length: 2097184\r\nConnection: close\r\n\r\n"
            );
            raw.write_all(head.as_bytes())
                .await
                .map_err(|error| error.to_string())?;
            let mut buf = vec![0u8; 512];
            let read = tokio::time::timeout(Duration::from_secs(3), raw.read(&mut buf))
                .await
                .map_err(|_| "timed out waiting for pre-body 403".to_string())?
                .map_err(|error| error.to_string())?;
            let head_reply = String::from_utf8_lossy(&buf[..read]);
            assert!(
                head_reply.starts_with("HTTP/1.1 403 "),
                "expected pre-body 403 Forbidden, got: {head_reply:?}"
            );
        }

        // Red control 2: exceeding MAX_WS_LOGGED_FRAMES fails closed with 400 Bad Request.
        let too_many: Vec<WsReplayFrame> = (0..=(MAX_WS_LOGGED_FRAMES as usize))
            .map(|_| WsReplayFrame {
                opcode: "text".to_string(),
                body: "x".to_string(),
            })
            .collect();
        let over_cap_body = serde_json::to_vec(&serde_json::json!({
            "id": 0,
            "frames": too_many,
        }))
        .map_err(|error| error.to_string())?;
        let over_cap = http
            .post(format!("{origin}/__wiretap/ws-replay"))
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(over_cap_body)
            .send()
            .await
            .map_err(|error| error.to_string())?;
        assert_eq!(over_cap.status(), StatusCode::BAD_REQUEST);

        // 2. Same-origin POST /__wiretap/ws-replay for captured WS id 0 succeeds with 200 OK.
        let replay_body = serde_json::to_vec(&serde_json::json!({
            "id": 0,
            "frames": [{ "opcode": "text", "body": "replayed-msg" }],
        }))
        .map_err(|error| error.to_string())?;
        let replay_resp = http
            .post(format!("{origin}/__wiretap/ws-replay"))
            .header("origin", &origin)
            .header("content-type", "application/json")
            .body(replay_body)
            .send()
            .await
            .map_err(|error| error.to_string())?;
        assert_eq!(replay_resp.status(), StatusCode::OK);
        let report: WsReplayReport = serde_json::from_slice(
            &replay_resp
                .bytes()
                .await
                .map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
        assert_eq!(report.sent, 1);
        assert!(
            report
                .received
                .iter()
                .any(|f| f.opcode == "text" && f.body == "echo:replayed-msg"),
            "unexpected replay frames: {:?}",
            report.received
        );

        upstream_task.await.map_err(|error| error.to_string())??;
        proxy_task.abort();
        let _ = proxy_task.await;
        Ok(())
    }
}
