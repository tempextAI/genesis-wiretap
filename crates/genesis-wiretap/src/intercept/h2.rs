//! HTTP/2 (`h2`) TLS interception with multiplexed streams and gRPC trailer preservation.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Body as _, Frame, Incoming};
use hyper::client::conn::{http1, http2 as client_http2};
use hyper::server::conn::http2 as server_http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::time::timeout;

use crate::capture::{LosslessLog, RawHeader, StreamKind};
use crate::contracts::MAX_CONCURRENCY;
use crate::log::{
    BODY_CAPTURE_LIMIT, BODY_LOG_LIMIT, WireEvent, WireLog, bounded_body_base64,
    is_binary_or_grpc_content_type, is_hop_by_hop, is_sensitive_header, raw_headers_if_duplicated,
};

use super::ConnectAuthority;
use super::budget::{InterceptBudget, SseFrameBuffer};
use super::connect::{AlpnProtocol, BoxedIo, UpstreamClient, connect_upstream_tls_alpn};
use super::http::{
    BODY_STREAM_CHANNEL, BodyCapture, MAX_HEAD_BYTES, capture_body_bytes, captured_wire_body,
    normalize_target, redact_header_bytes,
};
use super::relay::{capture_error, check_logs, note};

const HTTP2_VERSION: &str = "HTTP/2.0";
const MAX_H2_CONCURRENT_STREAMS: u32 = MAX_CONCURRENCY as u32;
const MAX_H2_HEADER_LIST_BYTES: u32 = MAX_HEAD_BYTES as u32;
const H2_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const _: () = assert!(MAX_CONCURRENCY <= u32::MAX as usize);
const _: () = assert!(MAX_HEAD_BYTES <= u32::MAX as usize);

type H2Body = UnsyncBoxBody<Bytes, io::Error>;

struct UpstreamDriver(tokio::task::JoinHandle<Result<(), String>>);

impl Drop for UpstreamDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct SharedH2Upstream {
    sender: client_http2::SendRequest<H2Body>,
    _driver: UpstreamDriver,
}

enum UpstreamState {
    Uninitialized,
    Http2(SharedH2Upstream),
    Http1Only,
}

enum UpstreamHandle {
    Http2(client_http2::SendRequest<H2Body>),
    Http1(BoxedIo),
}

struct H2Context {
    authority: ConnectAuthority,
    log: Arc<WireLog>,
    client: UpstreamClient,
    lossless: Option<Arc<LosslessLog>>,
    budget: InterceptBudget,
    rules: Option<Arc<crate::rules::RuleEngine>>,
    upstream: Mutex<UpstreamState>,
    pump_guard: mpsc::Sender<()>,
}

impl H2Context {
    fn capture_limit(&self) -> usize {
        self.lossless
            .as_deref()
            .map_or(BODY_CAPTURE_LIMIT, LosslessLog::max_body_bytes)
            .max(BODY_CAPTURE_LIMIT)
    }

    async fn acquire_upstream(&self) -> Result<UpstreamHandle, String> {
        let mut guard = self.upstream.lock().await;
        match &*guard {
            UpstreamState::Http2(shared) if !shared.sender.is_closed() => {
                return Ok(UpstreamHandle::Http2(shared.sender.clone()));
            }
            UpstreamState::Http2(_) => {
                *guard = UpstreamState::Uninitialized;
            }
            UpstreamState::Http1Only => {
                drop(guard);
                let (io, _) = connect_upstream_tls_alpn(
                    &self.authority,
                    &self.client,
                    self.budget.connect_timeout,
                    false,
                )
                .await?;
                return Ok(UpstreamHandle::Http1(io));
            }
            UpstreamState::Uninitialized => {}
        }

        let (io, protocol) = connect_upstream_tls_alpn(
            &self.authority,
            &self.client,
            self.budget.connect_timeout,
            true,
        )
        .await?;
        match protocol {
            AlpnProtocol::Http2 => {
                let (sender, conn) = timeout(
                    self.budget.connect_timeout,
                    client_http2::handshake(TokioExecutor::new(), TokioIo::new(io)),
                )
                .await
                .map_err(|elapsed| format!("upstream HTTP/2 handshake timeout: {elapsed}"))?
                .map_err(|error| format!("upstream HTTP/2 handshake: {error}"))?;
                let driver = UpstreamDriver(tokio::spawn(async move {
                    conn.await
                        .map_err(|error| format!("upstream HTTP/2 driver: {error}"))
                }));
                let cloned = sender.clone();
                *guard = UpstreamState::Http2(SharedH2Upstream {
                    sender,
                    _driver: driver,
                });
                Ok(UpstreamHandle::Http2(cloned))
            }
            AlpnProtocol::Http1 => {
                *guard = UpstreamState::Http1Only;
                drop(guard);
                Ok(UpstreamHandle::Http1(io))
            }
        }
    }
}

/// Serve a decrypted HTTP/2 connection over a CONNECT tunnel, multiplexing
/// concurrent streams and preserving gRPC trailers and binary bodies.
pub(super) async fn serve_h2_connection(
    tls: BoxedIo,
    authority: &ConnectAuthority,
    log: &Arc<WireLog>,
    client: &UpstreamClient,
    lossless: Option<&Arc<LosslessLog>>,
    budget: &InterceptBudget,
    rules: Option<&Arc<crate::rules::RuleEngine>>,
) -> Result<(), String> {
    let (wg_tx, mut wg_rx) = mpsc::channel::<()>(1);
    let ctx = Arc::new(H2Context {
        authority: authority.clone(),
        log: Arc::clone(log),
        client: client.clone(),
        lossless: lossless.cloned(),
        budget: budget.clone(),
        rules: rules.cloned(),
        upstream: Mutex::new(UpstreamState::Uninitialized),
        pump_guard: wg_tx,
    });

    let mut server = server_http2::Builder::new(TokioExecutor::new());
    server
        .timer(TokioTimer::new())
        .max_concurrent_streams(MAX_H2_CONCURRENT_STREAMS)
        .max_header_list_size(MAX_H2_HEADER_LIST_BYTES);

    let service_ctx = Arc::clone(&ctx);
    let service = service_fn(move |req: hyper::Request<Incoming>| {
        let req_ctx = Arc::clone(&service_ctx);
        async move { handle_h2_request(req_ctx, req).await }
    });

    let served = server.serve_connection(TokioIo::new(tls), service).await;
    *ctx.upstream.lock().await = UpstreamState::Uninitialized;
    drop(ctx);
    // Wait briefly for in-flight response pump tasks to flush their records.
    let _ = timeout(H2_DRAIN_TIMEOUT, wg_rx.recv()).await;

    if let Err(error) = served {
        // Check capture health first; a client hangup after capture failure must
        // surface the capture failure rather than a transport note.
        check_logs(log, lossless.map(Arc::as_ref))?;
        note(
            log,
            format!(
                "[intercept] {}: HTTP/2 connection ended: {error}",
                authority.certificate_host
            ),
        )?;
    }
    let flush_wire = log.flush_barrier().map_err(capture_error);
    let flush_lossless = lossless
        .map(Arc::as_ref)
        .map_or(Ok(()), |ll| ll.flush_barrier().map_err(capture_error));
    let health = check_logs(log, lossless.map(Arc::as_ref));
    flush_wire.and(flush_lossless).and(health)
}

struct CapturedHeaderSet {
    logged: BTreeMap<String, String>,
    ordered: Vec<(String, String)>,
    lossless: Vec<RawHeader>,
    is_sse: bool,
    is_binary_or_grpc: bool,
}

type LoggedHeadersTuple = (
    BTreeMap<String, String>,
    Option<Vec<(String, String)>>,
    Vec<RawHeader>,
);

impl CapturedHeaderSet {
    fn from_map(headers: &HeaderMap) -> Self {
        let mut set = Self {
            logged: BTreeMap::new(),
            ordered: Vec::with_capacity(headers.len()),
            lossless: Vec::with_capacity(headers.len()),
            is_sse: false,
            is_binary_or_grpc: false,
        };
        set.extend_from_map(headers);
        set
    }

    fn extend_from_map(&mut self, headers: &HeaderMap) {
        for (name, value) in headers {
            let raw = value.as_bytes();
            let text = String::from_utf8_lossy(raw);
            let redacted = redact_header_bytes(name.as_str(), raw, &text);
            let lower = name.as_str().to_ascii_lowercase();
            self.logged.insert(lower.clone(), redacted.clone());
            self.ordered.push((lower, redacted.clone()));
            self.lossless.push(if is_sensitive_header(name.as_str()) {
                RawHeader::new(name.as_str(), redacted)
            } else {
                RawHeader::with_value_bytes(name.as_str(), raw)
            });
            if name.as_str().eq_ignore_ascii_case("content-type") {
                if text.to_ascii_lowercase().contains("text/event-stream") {
                    self.is_sse = true;
                }
                if is_binary_or_grpc_content_type(&text) {
                    self.is_binary_or_grpc = true;
                }
            }
        }
    }

    fn take_logged(&mut self) -> LoggedHeadersTuple {
        let logged = std::mem::take(&mut self.logged);
        let ordered = std::mem::take(&mut self.ordered);
        let lossless = std::mem::take(&mut self.lossless);
        let raw_headers = raw_headers_if_duplicated(&logged, ordered);
        (logged, raw_headers, lossless)
    }
}

fn empty_h2_body() -> H2Body {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn simple_h2_response(status: StatusCode, text: &str) -> hyper::Response<H2Body> {
    let body = Full::new(Bytes::copy_from_slice(text.as_bytes()))
        .map_err(|never| match never {})
        .boxed_unsync();
    hyper::Response::builder()
        .status(status)
        .header("content-type", "text/plain")
        .body(body)
        .unwrap_or_else(|_| hyper::Response::new(empty_h2_body()))
}

fn mock_h2_response(
    mock: &crate::rules::HttpMockResponse,
    method: &str,
) -> hyper::Response<H2Body> {
    let status = StatusCode::from_u16(mock.status).unwrap_or(StatusCode::OK);
    let suppress_body = method.eq_ignore_ascii_case("HEAD") || matches!(mock.status, 204 | 304);
    let mut builder = hyper::Response::builder()
        .status(status)
        .version(hyper::Version::HTTP_2);
    for (name, value) in &mock.headers {
        if !is_hop_by_hop(name)
            && !name.eq_ignore_ascii_case("content-length")
            && let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            )
        {
            builder = builder.header(hn, hv);
        }
    }
    if !matches!(mock.status, 204 | 304)
        && let Ok(cl) = HeaderValue::from_str(&mock.body.len().to_string())
    {
        builder = builder.header(http::header::CONTENT_LENGTH, cl);
    }
    let body = if suppress_body {
        empty_h2_body()
    } else {
        Full::new(Bytes::copy_from_slice(&mock.body))
            .map_err(|never| match never {})
            .boxed_unsync()
    };
    builder
        .body(body)
        .unwrap_or_else(|_| hyper::Response::new(empty_h2_body()))
}

async fn apply_h2_request_rules(
    ctx: &H2Context,
    id: u64,
    start: Instant,
    method: &str,
    origin_target: &str,
    url: &str,
    parts: &mut http::request::Parts,
) -> Result<Option<hyper::Response<H2Body>>, io::Error> {
    let Some(engine) = ctx.rules.as_deref() else {
        return Ok(None);
    };
    let mut header_pairs = Vec::with_capacity(parts.headers.len());
    for (name, value) in &parts.headers {
        header_pairs.push((
            name.as_str().to_string(),
            String::from_utf8_lossy(value.as_bytes()).into_owned(),
        ));
    }
    let rule_ctx = crate::rules::HttpRequestCtx {
        host: &ctx.authority.certificate_host,
        method,
        path: origin_target,
        headers: &header_pairs,
        body: &[],
    };
    match engine.eval_http_request(&rule_ctx) {
        crate::rules::HttpRequestAction::Pass => Ok(None),
        crate::rules::HttpRequestAction::Delay { rule_id, delay_ms } => {
            note(&ctx.log, format!("[rule:{rule_id}] delay {delay_ms}ms"))
                .map_err(io::Error::other)?;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            Ok(None)
        }
        crate::rules::HttpRequestAction::Rewrite(mutation) => {
            if mutation.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(mutation.delay_ms)).await;
            }
            note(
                &ctx.log,
                format!("[rule:{}] rewrote HTTP/2 request", mutation.rule_id),
            )
            .map_err(io::Error::other)?;
            for name in &mutation.remove_headers {
                if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                    parts.headers.remove(&hn);
                }
            }
            for (name, value) in &mutation.set_headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_str(value),
                ) {
                    parts.headers.insert(hn, hv);
                }
            }
            Ok(None)
        }
        crate::rules::HttpRequestAction::Abort { rule_id, delay_ms } => {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let text = format!("request aborted by rule {rule_id}");
            note(&ctx.log, format!("[rule:{rule_id}] {text}")).map_err(io::Error::other)?;
            let req_headers = CapturedHeaderSet::from_map(&parts.headers);
            log_h2_request(
                &ctx.log,
                ctx.lossless.as_deref(),
                id,
                method,
                url,
                req_headers,
                &BodyCapture::default(),
            )?;
            log_h2_bad_gateway(&ctx.log, ctx.lossless.as_deref(), id, start, &text)?;
            flush_both(&ctx.log, ctx.lossless.as_deref())?;
            Ok(Some(simple_h2_response(
                StatusCode::BAD_GATEWAY,
                &format!("wiretap: {text}"),
            )))
        }
        crate::rules::HttpRequestAction::Mock(mock) => {
            if mock.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(mock.delay_ms)).await;
            }
            note(
                &ctx.log,
                format!("[rule:{}] mock status {}", mock.rule_id, mock.status),
            )
            .map_err(io::Error::other)?;
            let req_headers = CapturedHeaderSet::from_map(&parts.headers);
            log_h2_request(
                &ctx.log,
                ctx.lossless.as_deref(),
                id,
                method,
                url,
                req_headers,
                &BodyCapture::default(),
            )?;
            let mut logged_headers = BTreeMap::new();
            for (name, value) in &mock.headers {
                let lower = name.to_ascii_lowercase();
                logged_headers.insert(
                    lower.clone(),
                    crate::log::redact_header_value(&lower, value),
                );
            }
            let body_base64 = logged_headers
                .get("content-type")
                .filter(|ct| is_binary_or_grpc_content_type(ct))
                .and_then(|_| bounded_body_base64(&mock.body, BODY_LOG_LIMIT));
            ctx.log.try_emit(&WireEvent::Response {
                seq: ctx.log.next_seq(),
                t: ctx.log.now_ms(),
                id,
                side: "rule".to_string(),
                status: mock.status,
                headers: logged_headers,
                raw_headers: None,
                http_version: Some(HTTP2_VERSION.to_string()),
                body_base64,
                body: crate::log::bounded_body(&mock.body, BODY_LOG_LIMIT),
                ms: start.elapsed().as_secs_f64() * 1000.0,
                streamed: false,
            })?;
            if let Some(ll) = ctx.lossless.as_deref() {
                let lossless_headers: Vec<crate::capture::RawHeader> = mock
                    .headers
                    .iter()
                    .map(|(k, v)| {
                        let lower = k.to_ascii_lowercase();
                        crate::capture::RawHeader::new(
                            k.clone(),
                            crate::log::redact_header_value(&lower, v),
                        )
                    })
                    .collect();
                ll.response(
                    id,
                    mock.status,
                    super::relay::reason(mock.status),
                    lossless_headers,
                    &mock.body[..mock.body.len().min(ll.max_body_bytes())],
                    mock.body.len(),
                )?;
            }
            flush_both(&ctx.log, ctx.lossless.as_deref())?;
            Ok(Some(mock_h2_response(&mock, method)))
        }
    }
}

fn channel_body(rx: mpsc::Receiver<Result<Frame<Bytes>, io::Error>>) -> H2Body {
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        let item = rx.recv().await?;
        Some((item, rx))
    });
    StreamBody::new(stream).boxed_unsync()
}

fn should_skip_h2_request_header(name: &HeaderName, value: &HeaderValue) -> bool {
    let raw = name.as_str();
    if raw.eq_ignore_ascii_case("host")
        || raw.eq_ignore_ascii_case("connection")
        || raw.eq_ignore_ascii_case("keep-alive")
        || raw.eq_ignore_ascii_case("proxy-connection")
        || raw.eq_ignore_ascii_case("proxy-authorization")
        || raw.eq_ignore_ascii_case("transfer-encoding")
        || raw.eq_ignore_ascii_case("upgrade")
    {
        return true;
    }
    if raw.eq_ignore_ascii_case("te") {
        // RFC 9113 §8.2.2 permits only `te: trailers` (required by gRPC).
        return !value
            .to_str()
            .is_ok_and(|text| text.trim().eq_ignore_ascii_case("trailers"));
    }
    false
}

fn build_upstream_h2_request(
    parts: &http::request::Parts,
    url: &str,
    body: H2Body,
) -> Result<hyper::Request<H2Body>, String> {
    let uri: hyper::Uri = url
        .parse()
        .map_err(|error| format!("invalid HTTP/2 upstream URI {url:?}: {error}"))?;
    let mut builder = hyper::Request::builder()
        .method(parts.method.clone())
        .uri(uri)
        .version(hyper::Version::HTTP_2);
    for (name, value) in &parts.headers {
        if should_skip_h2_request_header(name, value) {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(body)
        .map_err(|error| format!("build HTTP/2 upstream request: {error}"))
}

fn build_upstream_h1_request(
    parts: &http::request::Parts,
    origin_target: &str,
    host_authority: &str,
    empty_body: bool,
    body: H2Body,
) -> Result<hyper::Request<H2Body>, String> {
    let mut builder = hyper::Request::builder()
        .method(parts.method.clone())
        .uri(origin_target)
        .version(hyper::Version::HTTP_11)
        .header("host", host_authority);
    for (name, value) in &parts.headers {
        let raw = name.as_str();
        if raw.eq_ignore_ascii_case("host") || raw.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        if raw.eq_ignore_ascii_case("content-length") {
            if !empty_body {
                builder = builder.header(CONTENT_LENGTH, value);
            }
            continue;
        }
        if is_hop_by_hop(raw) {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(body)
        .map_err(|error| format!("build HTTP/1.1 upstream request: {error}"))
}

async fn pump_h2_request_body(
    mut incoming: Incoming,
    tx: mpsc::Sender<Result<Frame<Bytes>, io::Error>>,
    capture_limit: usize,
    budget: &InterceptBudget,
    forward_trailers: bool,
) -> Result<BodyCapture, String> {
    let mut capture = BodyCapture::default();
    'p10_nonterminating: loop {
        let next = timeout(budget.idle_timeout, incoming.frame())
            .await
            .map_err(|elapsed| format!("HTTP/2 request body idle timeout: {elapsed}"))?;
        let Some(frame) = next else {
            break 'p10_nonterminating;
        };
        let frame = frame.map_err(|error| format!("HTTP/2 request body read: {error}"))?;
        match frame.into_data() {
            Ok(bytes) => {
                capture_body_bytes(&mut capture, &bytes, capture_limit, &budget.capture_bytes)?;
                if !bytes.is_empty() {
                    let sent = timeout(budget.idle_timeout, tx.send(Ok(Frame::data(bytes))))
                        .await
                        .map_err(|elapsed| {
                            format!("HTTP/2 upstream body send timeout: {elapsed}")
                        })?;
                    if sent.is_err() {
                        break 'p10_nonterminating;
                    }
                }
            }
            Err(frame) => {
                if forward_trailers && let Ok(trailers) = frame.into_trailers() {
                    let sent = timeout(budget.idle_timeout, tx.send(Ok(Frame::trailers(trailers))))
                        .await
                        .map_err(|elapsed| {
                            format!("HTTP/2 upstream trailer send timeout: {elapsed}")
                        })?;
                    if sent.is_err() {
                        break 'p10_nonterminating;
                    }
                }
            }
        }
    }
    Ok(capture)
}

fn log_h2_request(
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    id: u64,
    method: &str,
    url: &str,
    mut headers: CapturedHeaderSet,
    capture: &BodyCapture,
) -> io::Result<()> {
    let is_binary_or_grpc = headers.is_binary_or_grpc;
    let (logged, raw_headers, lossless_headers) = headers.take_logged();
    let body_base64 = if is_binary_or_grpc {
        bounded_body_base64(&capture.bytes, BODY_LOG_LIMIT)
    } else {
        None
    };
    log.try_emit(&WireEvent::Request {
        seq: log.next_seq(),
        t: log.now_ms(),
        id,
        method: method.to_string(),
        path: url.to_string(),
        headers: logged,
        raw_headers,
        http_version: Some(HTTP2_VERSION.to_string()),
        body_base64,
        body: captured_wire_body(capture),
        side: "client".to_string(),
    })?;
    if let Some(ll) = lossless {
        ll.request(
            id,
            method,
            url,
            HTTP2_VERSION,
            lossless_headers,
            &capture.bytes[..capture.bytes.len().min(ll.max_body_bytes())],
            capture.total_len,
        )?;
    }
    Ok(())
}

fn log_h2_bad_gateway(
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    id: u64,
    start: Instant,
    text: &str,
) -> io::Result<()> {
    if let Some(ll) = lossless {
        ll.exchange_failed(id, text)?;
    }
    log.try_emit(&WireEvent::Response {
        seq: log.next_seq(),
        t: log.now_ms(),
        id,
        side: "server".to_string(),
        status: 502,
        headers: BTreeMap::new(),
        raw_headers: None,
        http_version: Some(HTTP2_VERSION.to_string()),
        body_base64: None,
        body: Some(text.to_string()),
        ms: start.elapsed().as_secs_f64() * 1000.0,
        streamed: false,
    })
}

async fn send_upstream_request(
    ctx: &H2Context,
    handle: UpstreamHandle,
    parts: &http::request::Parts,
    origin_target: &str,
    url: &str,
    incoming_body: Incoming,
) -> (
    Result<BodyCapture, String>,
    Result<hyper::Response<Incoming>, String>,
    Option<UpstreamDriver>,
) {
    let capture_limit = ctx.capture_limit();
    let budget = &ctx.budget;
    let empty_body = incoming_body.is_end_stream();
    let (body_for_upstream, pump_rx_opt) = if empty_body {
        (empty_h2_body(), None)
    } else {
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(BODY_STREAM_CHANNEL);
        (channel_body(rx), Some(tx))
    };

    match handle {
        UpstreamHandle::Http2(mut sender) => {
            if let Err(error) = timeout(budget.idle_timeout, sender.ready())
                .await
                .map_err(|elapsed| format!("upstream HTTP/2 ready timeout: {elapsed}"))
                .and_then(|res| res.map_err(|error| format!("upstream HTTP/2 not ready: {error}")))
            {
                return (Ok(BodyCapture::default()), Err(error), None);
            }
            let req = match build_upstream_h2_request(parts, url, body_for_upstream) {
                Ok(req) => req,
                Err(error) => return (Ok(BodyCapture::default()), Err(error), None),
            };
            let (capture, response) = drive_send_and_pump(
                sender.send_request(req),
                incoming_body,
                pump_rx_opt,
                capture_limit,
                budget,
                true,
            )
            .await;
            (capture, response, None)
        }
        UpstreamHandle::Http1(io) => {
            let handshake = timeout(
                budget.connect_timeout,
                http1::Builder::new().handshake(TokioIo::new(io)),
            )
            .await;
            let (mut sender, conn) = match handshake {
                Ok(Ok(pair)) => pair,
                Ok(Err(error)) => {
                    return (
                        Ok(BodyCapture::default()),
                        Err(format!("upstream HTTP/1.1 handshake: {error}")),
                        None,
                    );
                }
                Err(elapsed) => {
                    return (
                        Ok(BodyCapture::default()),
                        Err(format!("upstream HTTP/1.1 handshake timeout: {elapsed}")),
                        None,
                    );
                }
            };
            let driver = UpstreamDriver(tokio::spawn(async move {
                conn.await
                    .map_err(|error| format!("upstream HTTP/1.1 driver: {error}"))
            }));
            let req = match build_upstream_h1_request(
                parts,
                origin_target,
                &ctx.authority.url_authority,
                empty_body,
                body_for_upstream,
            ) {
                Ok(req) => req,
                Err(error) => return (Ok(BodyCapture::default()), Err(error), Some(driver)),
            };
            let (capture, response) = drive_send_and_pump(
                sender.send_request(req),
                incoming_body,
                pump_rx_opt,
                capture_limit,
                budget,
                false,
            )
            .await;
            (capture, response, Some(driver))
        }
    }
}

async fn drive_send_and_pump<F>(
    send_fut: F,
    incoming_body: Incoming,
    pump_tx: Option<mpsc::Sender<Result<Frame<Bytes>, io::Error>>>,
    capture_limit: usize,
    budget: &InterceptBudget,
    forward_trailers: bool,
) -> (
    Result<BodyCapture, String>,
    Result<hyper::Response<Incoming>, String>,
)
where
    F: std::future::Future<Output = hyper::Result<hyper::Response<Incoming>>>,
{
    let idle = budget.idle_timeout;
    let Some(tx) = pump_tx else {
        let response = timeout(idle, send_fut)
            .await
            .map_err(|elapsed| format!("upstream response-head timeout: {elapsed}"))
            .and_then(|res| res.map_err(|error| format!("upstream response: {error}")));
        return (Ok(BodyCapture::default()), response);
    };

    let (upload_tx, upload_rx) = oneshot::channel::<()>();
    let pump = async {
        let result =
            pump_h2_request_body(incoming_body, tx, capture_limit, budget, forward_trailers).await;
        // Receiver is dropped if upstream responded before the upload finished.
        let _ = upload_tx.send(());
        result
    };
    let send = async {
        tokio::pin!(send_fut);
        tokio::select! {
            response = &mut send_fut => {
                response.map_err(|error| format!("upstream response: {error}"))
            }
            _ = upload_rx => {
                timeout(idle, &mut send_fut)
                    .await
                    .map_err(|elapsed| format!("upstream response-head timeout: {elapsed}"))?
                    .map_err(|error| format!("upstream response: {error}"))
            }
        }
    };
    let (response, capture) = tokio::join!(send, pump);
    (capture, response)
}

async fn handle_h2_request(
    ctx: Arc<H2Context>,
    req: hyper::Request<Incoming>,
) -> Result<hyper::Response<H2Body>, io::Error> {
    check_logs(&ctx.log, ctx.lossless.as_deref()).map_err(io::Error::other)?;
    let id = ctx.log.next_id();
    let start = Instant::now();
    let (mut parts, incoming_body) = req.into_parts();
    let method = parts.method.as_str().to_string();
    let origin_target = parts
        .uri
        .path_and_query()
        .map_or_else(|| "/".to_string(), |pq| normalize_target(pq.as_str()));
    let url = ctx.authority.url(&origin_target);
    if let Some(early) =
        apply_h2_request_rules(&ctx, id, start, &method, &origin_target, &url, &mut parts).await?
    {
        return Ok(early);
    }
    let req_headers = CapturedHeaderSet::from_map(&parts.headers);

    let upstream_handle = match ctx.acquire_upstream().await {
        Ok(handle) => handle,
        Err(error) => {
            let empty = BodyCapture::default();
            log_h2_request(
                &ctx.log,
                ctx.lossless.as_deref(),
                id,
                &method,
                &url,
                req_headers,
                &empty,
            )?;
            let text = format!("upstream request to {url} failed: {error}");
            log_h2_bad_gateway(&ctx.log, ctx.lossless.as_deref(), id, start, &text)?;
            flush_both(&ctx.log, ctx.lossless.as_deref())?;
            return Ok(simple_h2_response(StatusCode::BAD_GATEWAY, &text));
        }
    };

    let (req_capture, upstream_resp, h1_driver) = send_upstream_request(
        &ctx,
        upstream_handle,
        &parts,
        &origin_target,
        &url,
        incoming_body,
    )
    .await;

    let req_capture = match req_capture {
        Ok(capture) => capture,
        Err(error) => {
            let text = format!("HTTP/2 request body rejected for {url}: {error}");
            if let Err(note_error) = note(
                &ctx.log,
                format!("[intercept] {}: {text}", ctx.authority.certificate_host),
            ) {
                return Err(io::Error::other(note_error));
            }
            if let Some(ll) = ctx.lossless.as_deref() {
                ll.exchange_failed(id, &text)?;
            }
            flush_both(&ctx.log, ctx.lossless.as_deref())?;
            return Ok(simple_h2_response(StatusCode::BAD_REQUEST, &text));
        }
    };

    log_h2_request(
        &ctx.log,
        ctx.lossless.as_deref(),
        id,
        &method,
        &url,
        req_headers,
        &req_capture,
    )?;
    // Release request capture memory and permits before buffering the response.
    drop(req_capture);

    let upstream_resp = match upstream_resp {
        Ok(resp) => resp,
        Err(error) => {
            let text = format!("upstream request to {url} failed: {error}");
            log_h2_bad_gateway(&ctx.log, ctx.lossless.as_deref(), id, start, &text)?;
            flush_both(&ctx.log, ctx.lossless.as_deref())?;
            return Ok(simple_h2_response(StatusCode::BAD_GATEWAY, &text));
        }
    };

    build_streamed_h2_response(ctx, id, start, &method, upstream_resp, h1_driver)
}

fn build_streamed_h2_response(
    ctx: Arc<H2Context>,
    id: u64,
    start: Instant,
    method: &str,
    upstream_resp: hyper::Response<Incoming>,
    h1_driver: Option<UpstreamDriver>,
) -> Result<hyper::Response<H2Body>, io::Error> {
    let status = upstream_resp.status();
    let reason = status.canonical_reason().unwrap_or("").to_string();
    let bodiless = method.eq_ignore_ascii_case("HEAD") || matches!(status.as_u16(), 204 | 304);
    let resp_headers = CapturedHeaderSet::from_map(upstream_resp.headers());
    let stream_sse = !bodiless && resp_headers.is_sse;

    let mut builder = hyper::Response::builder()
        .status(status)
        .version(hyper::Version::HTTP_2);
    for (name, value) in upstream_resp.headers() {
        let raw = name.as_str();
        if raw.eq_ignore_ascii_case("content-length") {
            builder = builder.header(name, value);
            continue;
        }
        if is_hop_by_hop(raw) {
            continue;
        }
        builder = builder.header(name, value);
    }

    if stream_sse && let Some(ll) = ctx.lossless.as_deref() {
        ll.response_head(
            id,
            status.as_u16(),
            &reason,
            resp_headers.lossless.clone(),
            StreamKind::Sse,
        )?;
    }

    let (resp_tx, resp_rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(BODY_STREAM_CHANNEL);
    let pump = H2ResponsePump {
        ctx: Arc::clone(&ctx),
        id,
        start,
        status: status.as_u16(),
        reason,
        bodiless,
        stream_sse,
        headers: resp_headers,
        _h1_driver: h1_driver,
        _guard: ctx.pump_guard.clone(),
    };
    tokio::spawn(pump.run(upstream_resp.into_body(), resp_tx));

    builder
        .body(channel_body(resp_rx))
        .map_err(|error| io::Error::other(format!("build HTTP/2 downstream response: {error}")))
}

struct H2ResponsePump {
    ctx: Arc<H2Context>,
    id: u64,
    start: Instant,
    status: u16,
    reason: String,
    bodiless: bool,
    stream_sse: bool,
    headers: CapturedHeaderSet,
    _h1_driver: Option<UpstreamDriver>,
    _guard: mpsc::Sender<()>,
}

impl H2ResponsePump {
    async fn run(
        mut self,
        mut upstream_body: Incoming,
        tx: mpsc::Sender<Result<Frame<Bytes>, io::Error>>,
    ) {
        let idle = self.ctx.budget.idle_timeout;
        let capture_limit = self.ctx.capture_limit();
        let mut capture = BodyCapture::default();
        let mut sse = self.stream_sse.then(|| {
            let cap = self
                .ctx
                .lossless
                .as_deref()
                .map_or(BODY_CAPTURE_LIMIT, LosslessLog::max_body_bytes);
            SseFrameBuffer::with_budget(cap, self.ctx.budget.capture_bytes.clone())
        });
        let mut sse_index = 0u64;
        let mut pending: Option<Frame<Bytes>> = None;

        if !self.bodiless {
            'p10_nonterminating: loop {
                let next = match timeout(idle, upstream_body.frame()).await {
                    Ok(frame) => frame,
                    Err(elapsed) => {
                        self.abort_stream(&tx, format!("HTTP/2 upstream body timeout: {elapsed}"))
                            .await;
                        return;
                    }
                };
                let Some(frame) = next else {
                    break 'p10_nonterminating;
                };
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(error) => {
                        self.abort_stream(&tx, format!("HTTP/2 upstream stream error: {error}"))
                            .await;
                        return;
                    }
                };
                match frame.into_data() {
                    Ok(bytes) => {
                        if let Err(error) = self.record_data(
                            &bytes,
                            capture_limit,
                            &mut capture,
                            sse.as_mut(),
                            &mut sse_index,
                        ) {
                            self.abort_stream(&tx, format!("intercept capture failed: {error}"))
                                .await;
                            return;
                        }
                        if let Some(prev) = pending.replace(Frame::data(bytes))
                            && let Err(reason) = send_downstream_frame(&tx, prev, idle).await
                        {
                            self.record_delivery_failure(&reason);
                            return;
                        }
                    }
                    Err(frame) => {
                        let Ok(trailers) = frame.into_trailers() else {
                            continue;
                        };
                        self.headers.extend_from_map(&trailers);
                        if let Some(prev) = pending.replace(Frame::trailers(trailers))
                            && let Err(reason) = send_downstream_frame(&tx, prev, idle).await
                        {
                            self.record_delivery_failure(&reason);
                            return;
                        }
                    }
                }
            }
        }

        // Persist and flush logs before releasing the final frame and END_STREAM.
        if let Err(error) = self.finish_logs(&capture, sse.as_mut(), sse_index) {
            let reason = format!("intercept capture failed: {error}");
            // Downstream may already have closed; send error frame best-effort.
            let _ = tx.send(Err(io::Error::other(reason))).await;
            return;
        }
        if let Some(last) = pending
            && let Err(reason) = send_downstream_frame(&tx, last, idle).await
        {
            self.record_delivery_failure(&reason);
        }
    }

    fn record_data(
        &self,
        bytes: &[u8],
        capture_limit: usize,
        capture: &mut BodyCapture,
        sse: Option<&mut SseFrameBuffer>,
        sse_index: &mut u64,
    ) -> io::Result<()> {
        capture.record_budgeted(bytes, capture_limit, &self.ctx.budget.capture_bytes);
        let Some(buffer) = sse else {
            return Ok(());
        };
        let Some(ll) = self.ctx.lossless.as_deref() else {
            return Ok(());
        };
        let cap = ll.max_body_bytes();
        let id = self.id;
        buffer.push_chunk(bytes, |frame, overflowed| {
            ll.stream_frame(id, StreamKind::Sse, *sse_index, frame)?;
            *sse_index += 1;
            if overflowed {
                ll.note(&format!(
                    "sse frame exceeded {cap} bytes or global capture budget without a boundary; flushed as one frame"
                ))?;
            }
            Ok(())
        })
    }

    fn finish_logs(
        &mut self,
        capture: &BodyCapture,
        sse: Option<&mut SseFrameBuffer>,
        mut sse_index: u64,
    ) -> io::Result<()> {
        let ms = self.start.elapsed().as_secs_f64() * 1000.0;
        let is_binary_or_grpc = self.headers.is_binary_or_grpc;
        let (logged, raw_headers, lossless_headers) = self.headers.take_logged();
        let body_base64 = if is_binary_or_grpc {
            bounded_body_base64(&capture.bytes, BODY_LOG_LIMIT)
        } else {
            None
        };
        self.ctx.log.try_emit(&WireEvent::Response {
            seq: self.ctx.log.next_seq(),
            t: self.ctx.log.now_ms(),
            id: self.id,
            side: "server".to_string(),
            status: self.status,
            headers: logged,
            raw_headers,
            http_version: Some(HTTP2_VERSION.to_string()),
            body_base64,
            body: captured_wire_body(capture),
            ms,
            streamed: self.stream_sse,
        })?;
        if let Some(ll) = self.ctx.lossless.as_deref() {
            if let Some(buffer) = sse {
                let id = self.id;
                buffer.finish(|frame| {
                    ll.stream_frame(id, StreamKind::Sse, sse_index, frame)?;
                    sse_index += 1;
                    Ok(())
                })?;
                ll.stream_end(self.id, StreamKind::Sse, sse_index)?;
            } else {
                ll.response(
                    self.id,
                    self.status,
                    &self.reason,
                    lossless_headers,
                    &capture.bytes[..capture.bytes.len().min(ll.max_body_bytes())],
                    capture.total_len,
                )?;
            }
        }
        flush_both(&self.ctx.log, self.ctx.lossless.as_deref())
    }

    async fn abort_stream(
        &self,
        tx: &mpsc::Sender<Result<Frame<Bytes>, io::Error>>,
        reason: String,
    ) {
        self.record_delivery_failure(&reason);
        // Best-effort stream reset signal; downstream may have already closed.
        let _ = tx.send(Err(io::Error::other(reason))).await;
    }

    fn record_delivery_failure(&self, reason: &str) {
        // Capture health failures latch on WireLog/LosslessLog and are reported by serve_h2_connection.
        let _ = note(
            &self.ctx.log,
            format!(
                "[intercept] {}: {reason}",
                self.ctx.authority.certificate_host
            ),
        );
        if let Some(ll) = self.ctx.lossless.as_deref() {
            let _ = ll.exchange_failed(self.id, reason);
        }
        let _ = flush_both(&self.ctx.log, self.ctx.lossless.as_deref());
    }
}

async fn send_downstream_frame(
    tx: &mpsc::Sender<Result<Frame<Bytes>, io::Error>>,
    frame: Frame<Bytes>,
    idle: Duration,
) -> Result<(), String> {
    match timeout(idle, tx.send(Ok(frame))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err("client closed before HTTP/2 response completed".to_string()),
        Err(elapsed) => Err(format!(
            "downstream HTTP/2 response write timeout: {elapsed}"
        )),
    }
}

fn flush_both(log: &WireLog, lossless: Option<&LosslessLog>) -> io::Result<()> {
    log.flush_barrier()?;
    if let Some(ll) = lossless {
        ll.flush_barrier()?;
    }
    Ok(())
}
