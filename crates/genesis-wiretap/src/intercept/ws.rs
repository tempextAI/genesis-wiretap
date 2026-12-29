//! Bidirectional WebSocket tunnel interception for TLS CONNECT and plain-HTTP forward proxy.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use http::header::{HeaderName, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::time::timeout;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::frame::{CloseFrame, Utf8Bytes};
use tokio_tungstenite::tungstenite::protocol::{Message, Role, WebSocketConfig};

use crate::capture::{LosslessLog, RawHeader, StreamKind};
use crate::contracts::REQUEST_TIMEOUT_MS;
use crate::log::{
    MAX_WS_FRAME_BYTES, MAX_WS_LOGGED_FRAMES, WS_FRAME_BODY_LIMIT, WireEvent, WireLog,
    bounded_body, bounded_body_base64, is_hop_by_hop, is_sensitive_header,
    raw_headers_if_duplicated,
};

use super::ConnectAuthority;
use super::budget::InterceptBudget;
use super::connect::{BoxedIo, UpstreamClient, connect_upstream_tcp, connect_upstream_tls_alpn};
use super::http::{
    BodyCapture, PlainHttpTarget, RequestHead, has_header_token, is_connection_nominated,
    normalize_target, redact_header_bytes,
};
use super::relay::{
    capture_error, check_logs, log_bad_gateway, log_intercept_request, note, write_simple_response,
};

const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// True when an HTTP/1.1 request head initiates an RFC 6455 WebSocket upgrade.
pub(super) fn is_websocket_upgrade(head: &RequestHead) -> bool {
    head.method.eq_ignore_ascii_case("GET")
        && has_header_token(&head.headers, "upgrade", "websocket")
        && has_header_token(&head.headers, "connection", "upgrade")
        && client_websocket_key(&head.headers).is_some()
}

pub(super) fn ws_config(max_frame_bytes: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(max_frame_bytes))
        .max_frame_size(Some(max_frame_bytes))
}

fn client_websocket_key(headers: &[(String, String)]) -> Option<&str> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
        .map(|(_, value)| value.trim())
        .filter(|value| !value.is_empty())
}

fn should_skip_client_ws_header(name: &str, headers: &[(String, String)], is_plain: bool) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("sec-websocket-key")
        || name.eq_ignore_ascii_case("sec-websocket-version")
        || name.eq_ignore_ascii_case("sec-websocket-accept")
        || name.eq_ignore_ascii_case("sec-websocket-extensions")
        || (is_plain && name.eq_ignore_ascii_case("proxy-authorization"))
        || is_hop_by_hop(name)
        || is_connection_nominated(name, headers, is_plain)
}

fn build_upstream_ws_request(
    ws_url: &str,
    head: &RequestHead,
    is_plain: bool,
) -> Result<http::Request<()>, String> {
    let mut req = ws_url
        .into_client_request()
        .map_err(|error| format!("build upstream WebSocket request: {error}"))?;
    let headers = req.headers_mut();
    for (name, value) in &head.headers {
        if should_skip_client_ws_header(name, &head.headers, is_plain) {
            continue;
        }
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| format!("invalid WebSocket header name {name:?}: {error}"))?;
        let header_value = HeaderValue::from_str(value)
            .map_err(|error| format!("invalid WebSocket header value for {name:?}: {error}"))?;
        headers.append(header_name, header_value);
    }
    Ok(req)
}

struct WsUpgradeTarget {
    http_url: String,
    ws_url: String,
    is_plain: bool,
}

/// Intercept and relay a WebSocket upgrade inside a decrypted TLS CONNECT tunnel.
pub(super) async fn relay_websocket_tunnel(
    stream: BufReader<BoxedIo>,
    authority: &ConnectAuthority,
    head: &RequestHead,
    client: &UpstreamClient,
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    budget: &InterceptBudget,
) -> Result<(), String> {
    let origin_target = normalize_target(&head.target);
    let target = WsUpgradeTarget {
        http_url: authority.url(&origin_target),
        ws_url: format!("wss://{}{}", authority.url_authority, origin_target),
        is_plain: false,
    };
    let upstream_io = connect_upstream_tls_alpn(authority, client, budget.connect_timeout, false)
        .await
        .map(|(io, _)| io);
    relay_websocket_common(stream, &target, head, upstream_io, log, lossless, budget).await
}

/// Intercept and relay a WebSocket upgrade over the plain-HTTP forward proxy.
pub(super) async fn relay_websocket_tunnel_plain(
    stream: BufReader<BoxedIo>,
    plain_target: &PlainHttpTarget,
    head: &RequestHead,
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    budget: &InterceptBudget,
) -> Result<(), String> {
    let target = WsUpgradeTarget {
        http_url: plain_target.url(),
        ws_url: format!(
            "ws://{}{}",
            plain_target.url_authority, plain_target.origin_target
        ),
        is_plain: true,
    };
    let upstream_io = connect_upstream_tcp(
        &plain_target.connect_host,
        plain_target.port,
        budget.connect_timeout,
    )
    .await;
    relay_websocket_common(stream, &target, head, upstream_io, log, lossless, budget).await
}

struct WsUpgradePrep<'a> {
    buffered: Vec<u8>,
    client_io: BoxedIo,
    client_key: &'a str,
    id: u64,
    start: Instant,
    ws_req: http::Request<()>,
}

fn prepare_ws_upgrade<'a>(
    stream: BufReader<BoxedIo>,
    target: &WsUpgradeTarget,
    head: &'a RequestHead,
    log: &WireLog,
    lossless: Option<&LosslessLog>,
) -> Result<Result<WsUpgradePrep<'a>, (BoxedIo, u16, String)>, String> {
    let buffered = stream.buffer().to_vec();
    let client_io = stream.into_inner();
    let Some(client_key) = client_websocket_key(&head.headers) else {
        return Ok(Err((
            client_io,
            400,
            "missing Sec-WebSocket-Key".to_string(),
        )));
    };
    let id = log.next_id();
    let start = Instant::now();
    log_intercept_request(
        log,
        lossless,
        id,
        &target.http_url,
        head,
        &BodyCapture::default(),
    )
    .map_err(capture_error)?;
    match build_upstream_ws_request(&target.ws_url, head, target.is_plain) {
        Ok(ws_req) => Ok(Ok(WsUpgradePrep {
            buffered,
            client_io,
            client_key,
            id,
            start,
            ws_req,
        })),
        Err(error) => {
            log_bad_gateway(log, lossless, id, start, &error).map_err(capture_error)?;
            flush_logs(log, lossless)?;
            Ok(Err((client_io, 400, error)))
        }
    }
}

enum WsUpgradeDisposition {
    Degraded,
}

fn finish_degraded_ws(_: WsUpgradeDisposition) -> Result<(), String> {
    Ok(())
}

async fn relay_websocket_common(
    stream: BufReader<BoxedIo>,
    target: &WsUpgradeTarget,
    head: &RequestHead,
    upstream_io: Result<BoxedIo, String>,
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    budget: &InterceptBudget,
) -> Result<(), String> {
    let mut prep = match prepare_ws_upgrade(stream, target, head, log, lossless)? {
        Ok(prep) => prep,
        Err((mut client_io, status, text)) => {
            write_simple_response(&mut client_io, status, &text, true).await?;
            return finish_degraded_ws(WsUpgradeDisposition::Degraded);
        }
    };
    let upstream_io = match upstream_io {
        Ok(io) => io,
        Err(error) => {
            let text = format!(
                "upstream WebSocket connect to {} failed: {error}",
                target.http_url
            );
            log_bad_gateway(log, lossless, prep.id, prep.start, &text).map_err(capture_error)?;
            flush_logs(log, lossless)?;
            write_simple_response(&mut prep.client_io, 502, &text, true).await?;
            return finish_degraded_ws(WsUpgradeDisposition::Degraded);
        }
    };

    let config = ws_config(MAX_WS_FRAME_BYTES);
    let handshake = timeout(
        budget.connect_timeout,
        tokio_tungstenite::client_async_with_config(prep.ws_req, upstream_io, Some(config)),
    )
    .await;
    let (upstream_ws, upstream_resp) = match handshake {
        Ok(Ok(pair)) => pair,
        Ok(Err(WsError::Http(resp))) => {
            let status = resp.status().as_u16();
            let text = format!(
                "upstream WebSocket handshake to {} rejected with HTTP {status}",
                target.http_url
            );
            log_ws_rejection(
                log,
                lossless,
                prep.id,
                prep.start,
                status,
                resp.headers(),
                &text,
            )?;
            flush_logs(log, lossless)?;
            let client_status = if status >= 400 { status } else { 502 };
            write_simple_response(&mut prep.client_io, client_status, &text, true).await?;
            return finish_degraded_ws(WsUpgradeDisposition::Degraded);
        }
        Ok(Err(error)) => {
            let text = format!(
                "upstream WebSocket handshake to {} failed: {error}",
                target.http_url
            );
            log_bad_gateway(log, lossless, prep.id, prep.start, &text).map_err(capture_error)?;
            flush_logs(log, lossless)?;
            write_simple_response(&mut prep.client_io, 502, &text, true).await?;
            return finish_degraded_ws(WsUpgradeDisposition::Degraded);
        }
        Err(elapsed) => {
            let text = format!(
                "upstream WebSocket handshake to {} timed out: {elapsed}",
                target.http_url
            );
            log_bad_gateway(log, lossless, prep.id, prep.start, &text).map_err(capture_error)?;
            flush_logs(log, lossless)?;
            write_simple_response(&mut prep.client_io, 502, &text, true).await?;
            return finish_degraded_ws(WsUpgradeDisposition::Degraded);
        }
    };

    log_ws_upgrade_response(log, lossless, prep.id, prep.start, upstream_resp.headers())?;
    flush_logs(log, lossless)?;

    write_client_upgrade_head(
        &mut prep.client_io,
        prep.client_key,
        upstream_resp.headers(),
        budget.idle_timeout,
    )
    .await?;

    let client_ws = if prep.buffered.is_empty() {
        WebSocketStream::from_raw_socket(prep.client_io, Role::Server, Some(config)).await
    } else {
        WebSocketStream::from_partially_read(
            prep.client_io,
            prep.buffered,
            Role::Server,
            Some(config),
        )
        .await
    };

    let idle_timeout = budget
        .idle_timeout
        .min(Duration::from_millis(REQUEST_TIMEOUT_MS));
    relay_ws_streams(
        client_ws,
        upstream_ws,
        prep.id,
        log,
        lossless,
        idle_timeout,
        MAX_WS_LOGGED_FRAMES,
    )
    .await
}

type CapturedWsResponseHeaders = (
    BTreeMap<String, String>,
    Option<Vec<(String, String)>>,
    Vec<RawHeader>,
);

fn capture_response_headers(headers: &http::HeaderMap) -> CapturedWsResponseHeaders {
    let mut logged = BTreeMap::new();
    let mut ordered = Vec::with_capacity(headers.len());
    let mut lossless = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let raw = value.as_bytes();
        let text = String::from_utf8_lossy(raw);
        let redacted = redact_header_bytes(name.as_str(), raw, &text);
        let lower = name.as_str().to_ascii_lowercase();
        logged.insert(lower.clone(), redacted.as_ref().to_owned());
        ordered.push((lower, redacted.as_ref().to_owned()));
        lossless.push(if is_sensitive_header(name.as_str()) {
            RawHeader::new(name.as_str(), redacted.into_owned())
        } else {
            RawHeader::with_value_bytes(name.as_str(), raw)
        });
    }
    let raw_headers = raw_headers_if_duplicated(&logged, ordered);
    (logged, raw_headers, lossless)
}

fn log_ws_upgrade_response(
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    id: u64,
    start: Instant,
    headers: &http::HeaderMap,
) -> Result<(), String> {
    let (logged, raw_headers, lossless_headers) = capture_response_headers(headers);
    log.try_emit(&WireEvent::Response {
        seq: log.next_seq(),
        t: log.now_ms(),
        id,
        side: "server".to_string(),
        status: 101,
        headers: logged,
        raw_headers,
        http_version: None,
        body_base64: None,
        body: None,
        ms: start.elapsed().as_secs_f64() * 1000.0,
        streamed: true,
    })
    .map_err(capture_error)?;
    if let Some(ll) = lossless {
        ll.response_head(
            id,
            101,
            "Switching Protocols",
            lossless_headers,
            StreamKind::WebSocket,
        )
        .map_err(capture_error)?;
    }
    Ok(())
}

fn log_ws_rejection(
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    id: u64,
    start: Instant,
    status: u16,
    headers: &http::HeaderMap,
    text: &str,
) -> Result<(), String> {
    let (logged, raw_headers, _) = capture_response_headers(headers);
    log.try_emit(&WireEvent::Response {
        seq: log.next_seq(),
        t: log.now_ms(),
        id,
        side: "server".to_string(),
        status,
        headers: logged,
        raw_headers,
        http_version: None,
        body_base64: None,
        body: Some(text.to_string()),
        ms: start.elapsed().as_secs_f64() * 1000.0,
        streamed: false,
    })
    .map_err(capture_error)?;
    if let Some(ll) = lossless {
        ll.exchange_failed(id, text).map_err(capture_error)?;
    }
    Ok(())
}

fn should_skip_upgrade_response_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("sec-websocket-accept")
        || name.eq_ignore_ascii_case("sec-websocket-protocol")
        || name.eq_ignore_ascii_case("sec-websocket-extensions")
        || is_hop_by_hop(name)
}

async fn write_client_upgrade_head(
    client_io: &mut BoxedIo,
    client_key: &str,
    upstream_headers: &http::HeaderMap,
    idle_timeout: Duration,
) -> Result<(), String> {
    let accept = derive_accept_key(client_key.as_bytes());
    let mut head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    )
    .into_bytes();
    if let Some(proto) = upstream_headers.get(SEC_WEBSOCKET_PROTOCOL)
        && let Ok(text) = proto.to_str()
        && !text.bytes().any(|b| b == b'\r' || b == b'\n')
    {
        head.extend_from_slice(b"Sec-WebSocket-Protocol: ");
        head.extend_from_slice(text.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    for (name, value) in upstream_headers {
        if should_skip_upgrade_response_header(name.as_str()) {
            continue;
        }
        let raw = value.as_bytes();
        if raw.iter().any(|&b| b == b'\r' || b == b'\n') {
            continue;
        }
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(raw);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    timeout(idle_timeout, async {
        client_io.write_all(&head).await?;
        client_io.flush().await
    })
    .await
    .map_err(|elapsed| format!("downstream WebSocket 101 write timeout: {elapsed}"))?
    .map_err(|error| format!("downstream WebSocket 101 write: {error}"))
}

struct WsFrameLogState<'a> {
    id: u64,
    log: &'a WireLog,
    lossless: Option<&'a LosslessLog>,
    frame_index: u64,
    lossless_frames: u64,
    max_logged_frames: u64,
    cap_noted: bool,
}

impl WsFrameLogState<'_> {
    fn record_message(
        &mut self,
        side: &str,
        masked: bool,
        message: &Message,
    ) -> Result<(), String> {
        let Some((opcode, len, body, close_code, raw_bytes)) = project_ws_message(message) else {
            return Ok(());
        };
        if self.frame_index < self.max_logged_frames {
            let idx = self.frame_index;
            self.log
                .try_emit(&WireEvent::WsFrame {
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
                })
                .map_err(capture_error)?;
            if let Some(ll) = self.lossless {
                ll.stream_frame(
                    self.id,
                    StreamKind::WebSocket,
                    self.lossless_frames,
                    raw_bytes,
                )
                .map_err(capture_error)?;
            }
            self.frame_index = self.frame_index.saturating_add(1);
            if self.lossless.is_some() {
                self.lossless_frames = self.lossless_frames.saturating_add(1);
            }
        } else if !self.cap_noted {
            self.cap_noted = true;
            note(
                self.log,
                format!(
                    "[intercept] ws[{}] frame log cap ({}) reached; remaining frames relayed without logging",
                    self.id, self.max_logged_frames
                ),
            )?;
        }
        Ok(())
    }
}

type ProjectedFrame<'a> = (&'static str, usize, Option<String>, Option<u16>, &'a [u8]);

fn project_ws_message(message: &Message) -> Option<ProjectedFrame<'_>> {
    match message {
        Message::Text(text) => Some((
            "text",
            text.len(),
            bounded_body(text.as_bytes(), WS_FRAME_BODY_LIMIT),
            None,
            text.as_bytes(),
        )),
        Message::Binary(bytes) => Some((
            "binary",
            bytes.len(),
            bounded_body_base64(bytes, WS_FRAME_BODY_LIMIT),
            None,
            bytes.as_ref(),
        )),
        Message::Ping(bytes) => Some((
            "ping",
            bytes.len(),
            bounded_body_base64(bytes, WS_FRAME_BODY_LIMIT),
            None,
            bytes.as_ref(),
        )),
        Message::Pong(bytes) => Some((
            "pong",
            bytes.len(),
            bounded_body_base64(bytes, WS_FRAME_BODY_LIMIT),
            None,
            bytes.as_ref(),
        )),
        Message::Close(frame) => {
            let code = frame.as_ref().map(|cf| u16::from(cf.code));
            let reason_bytes = frame.as_ref().map_or(&[][..], |cf| cf.reason.as_bytes());
            let body = bounded_body(reason_bytes, WS_FRAME_BODY_LIMIT);
            Some(("close", reason_bytes.len(), body, code, reason_bytes))
        }
        Message::Frame(_) => None,
    }
}

enum StepAction {
    Continue,
    Closed {
        close_peer: Option<Message>,
        peer_is_upstream: bool,
    },
    Failed {
        reason: String,
        close_code: Option<CloseFrame>,
    },
}

async fn forward_ws_step(
    received: Option<Result<Message, WsError>>,
    side: &str,
    masked: bool,
    peer_is_upstream: bool,
    peer_ws: &mut WebSocketStream<BoxedIo>,
    tracker: &mut WsFrameLogState<'_>,
    idle_timeout: Duration,
) -> Result<StepAction, String> {
    match received {
        None => Ok(StepAction::Closed {
            close_peer: Some(Message::Close(None)),
            peer_is_upstream,
        }),
        Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => Ok(StepAction::Closed {
            close_peer: None,
            peer_is_upstream,
        }),
        Some(Err(WsError::Capacity(error))) => Ok(StepAction::Failed {
            reason: format!(
                "{side} WebSocket frame exceeded {MAX_WS_FRAME_BYTES} byte limit: {error}"
            ),
            close_code: Some(CloseFrame {
                code: CloseCode::Size,
                reason: Utf8Bytes::from_static("frame exceeds limit"),
            }),
        }),
        Some(Err(error)) => Ok(StepAction::Failed {
            reason: format!("{side} WebSocket error: {error}"),
            close_code: None,
        }),
        Some(Ok(message)) => {
            tracker.record_message(side, masked, &message)?;
            if matches!(message, Message::Frame(_)) {
                return Ok(StepAction::Continue);
            }
            if matches!(message, Message::Close(_)) {
                return Ok(StepAction::Closed {
                    close_peer: Some(message),
                    peer_is_upstream,
                });
            }
            match timeout(idle_timeout, peer_ws.send(message)).await {
                Ok(Ok(())) => Ok(StepAction::Continue),
                Ok(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => {
                    Ok(StepAction::Closed {
                        close_peer: None,
                        peer_is_upstream,
                    })
                }
                Ok(Err(error)) => Ok(StepAction::Failed {
                    reason: format!("WebSocket relay write failed after {side} frame: {error}"),
                    close_code: None,
                }),
                Err(elapsed) => Ok(StepAction::Failed {
                    reason: format!("WebSocket relay write timeout after {side} frame: {elapsed}"),
                    close_code: None,
                }),
            }
        }
    }
}

/// Relay WebSocket frames bidirectionally between `client_ws` and `upstream_ws`,
/// logging up to `max_logged_frames` frames before emitting a single truncation note.
pub(super) async fn relay_ws_streams(
    mut client_ws: WebSocketStream<BoxedIo>,
    mut upstream_ws: WebSocketStream<BoxedIo>,
    id: u64,
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    idle_timeout: Duration,
    max_logged_frames: u64,
) -> Result<(), String> {
    let mut tracker = WsFrameLogState {
        id,
        log,
        lossless,
        frame_index: 0,
        lossless_frames: 0,
        max_logged_frames,
        cap_noted: false,
    };
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);
    let terminal = 'p10_nonterminating: loop {
        idle_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + idle_timeout);
        let action = tokio::select! {
            () = &mut idle_sleep => {
                StepAction::Failed {
                    reason: format!(
                        "WebSocket idle timeout after {} ms",
                        idle_timeout.as_millis()
                    ),
                    close_code: None,
                }
            }
            from_client = client_ws.next() => {
                forward_ws_step(
                    from_client,
                    "client",
                    true,
                    true,
                    &mut upstream_ws,
                    &mut tracker,
                    idle_timeout,
                )
                .await?
            }
            from_upstream = upstream_ws.next() => {
                forward_ws_step(
                    from_upstream,
                    "server",
                    false,
                    false,
                    &mut client_ws,
                    &mut tracker,
                    idle_timeout,
                )
                .await?
            }
        };
        if !matches!(action, StepAction::Continue) {
            break 'p10_nonterminating action;
        }
    };

    // Persist and flush terminal records before delivering Close/EOF to peers.
    match terminal {
        StepAction::Continue => {}
        StepAction::Closed {
            close_peer,
            peer_is_upstream,
        } => {
            if let Some(ll) = lossless {
                ll.stream_end(id, StreamKind::WebSocket, tracker.lossless_frames)
                    .map_err(capture_error)?;
            }
            flush_logs(log, lossless)?;
            if let Some(msg) = close_peer {
                if peer_is_upstream {
                    // Propagate close frame and flush client's queued close ack best-effort.
                    if !matches!(
                        timeout(CLOSE_FLUSH_TIMEOUT, upstream_ws.send(msg)).await,
                        Ok(Ok(()))
                    ) {
                        eprintln!(
                            "wiretap intercept ws[{id}]: upstream close propagate did not complete"
                        );
                    }
                    if !matches!(
                        timeout(CLOSE_FLUSH_TIMEOUT, client_ws.flush()).await,
                        Ok(Ok(()))
                    ) {
                        eprintln!(
                            "wiretap intercept ws[{id}]: client close flush did not complete"
                        );
                    }
                } else {
                    // Propagate close frame and flush upstream's queued close ack best-effort.
                    if !matches!(
                        timeout(CLOSE_FLUSH_TIMEOUT, client_ws.send(msg)).await,
                        Ok(Ok(()))
                    ) {
                        eprintln!(
                            "wiretap intercept ws[{id}]: client close propagate did not complete"
                        );
                    }
                    if !matches!(
                        timeout(CLOSE_FLUSH_TIMEOUT, upstream_ws.flush()).await,
                        Ok(Ok(()))
                    ) {
                        eprintln!(
                            "wiretap intercept ws[{id}]: upstream close flush did not complete"
                        );
                    }
                }
            }
        }
        StepAction::Failed { reason, close_code } => {
            note(log, format!("[intercept] ws[{id}]: {reason}"))?;
            if let Some(ll) = lossless {
                ll.exchange_failed(id, &reason).map_err(capture_error)?;
            }
            flush_logs(log, lossless)?;
            if let Some(frame) = close_code {
                // Best-effort RFC 6455 close notification on both peers after logs flush.
                if !matches!(
                    timeout(
                        CLOSE_FLUSH_TIMEOUT,
                        client_ws.send(Message::Close(Some(frame.clone()))),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    eprintln!("wiretap intercept ws[{id}]: client error close notification failed");
                }
                if !matches!(
                    timeout(
                        CLOSE_FLUSH_TIMEOUT,
                        upstream_ws.send(Message::Close(Some(frame))),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    eprintln!(
                        "wiretap intercept ws[{id}]: upstream error close notification failed"
                    );
                }
            }
        }
    }
    check_logs(log, lossless)
}

fn flush_logs(log: &WireLog, lossless: Option<&LosslessLog>) -> Result<(), String> {
    log.flush_barrier().map_err(capture_error)?;
    if let Some(ll) = lossless {
        ll.flush_barrier().map_err(capture_error)?;
    }
    Ok(())
}
