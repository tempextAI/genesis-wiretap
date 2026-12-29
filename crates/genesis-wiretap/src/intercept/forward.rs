//! TLS MITM and plain-HTTP forward-proxy request loops and Hyper HTTP/1.1 forwarding.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::capture::LosslessLog;
use crate::log::{BODY_CAPTURE_LIMIT, WireLog, is_hop_by_hop, is_request_framing};

use super::ConnectAuthority;
use super::budget::InterceptBudget;
use super::connect::{BoxedIo, UpstreamClient, connect_upstream_plain};
use super::http::{
    BODY_STREAM_CHANNEL, BodyCapture, HttpVersion, MAX_HEAD_BYTES, PlainHttpTarget,
    RequestBodyFraming, RequestHead, expects_continue, is_connection_nominated, normalize_target,
    pump_request_body_boxed, read_remaining_headers, read_request_head,
    read_request_head_any_version, request_body_framing, should_close_plain_http,
};
use super::relay::{
    ResponseRelay, capture_error, check_logs, log_bad_gateway, log_intercept_request, note,
    write_mock_response, write_simple_response,
};
use super::tap::{ResponseHeadTap, TappedIo, checked_response_head};

// A capture error or cancelled connection must not detach the upstream driver.
pub(super) struct Driver(tokio::task::JoinHandle<Result<(), String>>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct ForwardOutcome {
    pub(super) reader: BufReader<BoxedIo>,
    pub(super) capture: Result<BodyCapture, String>,
    pub(super) response: Result<hyper::Response<Incoming>, String>,
    pub(super) pre_send_error: Option<String>,
    pub(super) driver: Option<Driver>,
    pub(super) tap: Arc<std::sync::Mutex<ResponseHeadTap>>,
}

struct BodyStreamState {
    receiver: mpsc::Receiver<Result<Vec<u8>, io::Error>>,
    completion: Option<oneshot::Receiver<Result<(), String>>>,
}

pub(super) async fn forward_request_impl(
    reader: BufReader<BoxedIo>,
    authority: &ConnectAuthority,
    head: &RequestHead,
    client: &UpstreamClient,
    framing: RequestBodyFraming,
    capture_limit: usize,
    budget: &InterceptBudget,
) -> ForwardOutcome {
    let uri_target = normalize_target(&head.target);
    if let Err(error) =
        validate_upstream_request(&uri_target, &authority.url_authority, head, framing, false)
    {
        return pre_send_failure(reader, framing, error);
    }
    let transport = match super::connect_upstream(authority, client, budget.idle_timeout).await {
        Ok(transport) => transport,
        Err(error) => return pre_send_failure(reader, framing, error),
    };
    forward_on_transport(
        reader,
        transport,
        &uri_target,
        &authority.url_authority,
        head,
        framing,
        capture_limit,
        budget,
        false,
    )
    .await
}

async fn forward_plain_http_request(
    reader: BufReader<BoxedIo>,
    target: &PlainHttpTarget,
    head: &RequestHead,
    framing: RequestBodyFraming,
    capture_limit: usize,
    budget: &InterceptBudget,
) -> ForwardOutcome {
    if let Err(error) = validate_upstream_request(
        &target.origin_target,
        &target.url_authority,
        head,
        framing,
        true,
    ) {
        return pre_send_failure(reader, framing, error);
    }
    let transport =
        match connect_upstream_plain(&target.connect_host, target.port, budget.connect_timeout)
            .await
        {
            Ok(transport) => transport,
            Err(error) => return pre_send_failure(reader, framing, error),
        };
    forward_on_transport(
        reader,
        transport,
        &target.origin_target,
        &target.url_authority,
        head,
        framing,
        capture_limit,
        budget,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn forward_on_transport(
    reader: BufReader<BoxedIo>,
    transport: TappedIo<BoxedIo>,
    uri_target: &str,
    host_authority: &str,
    head: &RequestHead,
    framing: RequestBodyFraming,
    capture_limit: usize,
    budget: &InterceptBudget,
    strip_proxy_auth: bool,
) -> ForwardOutcome {
    let idle_timeout = budget.idle_timeout;
    let tap = transport.tap.clone();
    let mut http = http1::Builder::new();
    http.http09_responses(false)
        .allow_spaces_after_header_name_in_responses(false)
        .allow_obsolete_multiline_headers_in_responses(false)
        .ignore_invalid_headers_in_responses(false)
        .max_headers(256)
        .max_buf_size(MAX_HEAD_BYTES)
        .preserve_header_case(true);
    let (mut sender_request, connection) = match http.handshake(TokioIo::new(transport)).await {
        Ok(pair) => pair,
        Err(error) => {
            return pre_send_failure(
                reader,
                framing,
                format!("upstream HTTP/1 handshake: {error}"),
            );
        }
    };
    let driver = Driver(tokio::spawn(async move {
        connection
            .await
            .map_err(|error| format!("upstream HTTP/1 driver: {error}"))
    }));
    let request =
        build_upstream_request_builder(uri_target, host_authority, head, framing, strip_proxy_auth);
    if framing.has_body() {
        let (sender, receiver) = mpsc::channel(BODY_STREAM_CHANNEL);
        let (completion_sender, completion_receiver) = oneshot::channel();
        let body_stream = futures::stream::unfold(
            BodyStreamState {
                receiver,
                completion: Some(completion_receiver),
            },
            |mut state| async move {
                if let Some(item) = state.receiver.recv().await {
                    return Some((item, state));
                }
                let completion = state.completion.take()?;
                match completion.await {
                    Ok(Err(error)) => Some((
                        Err(io::Error::new(io::ErrorKind::InvalidData, error)),
                        state,
                    )),
                    Ok(Ok(())) | Err(_) => None,
                }
            },
        );
        let body = StreamBody::new(
            body_stream.map(|item| item.map(|bytes| Frame::data(Bytes::from(bytes)))),
        )
        .boxed_unsync();
        let request = match request.body(body) {
            Ok(request) => request,
            Err(error) => {
                let error = format!("build upstream request: {error}");
                return ForwardOutcome {
                    reader,
                    capture: Ok(BodyCapture::default()),
                    response: Err(error.clone()),
                    pre_send_error: Some(error),
                    driver: Some(driver),
                    tap,
                };
            }
        };
        let pump = async {
            let outcome =
                pump_request_body_boxed(reader, framing, sender, capture_limit, budget).await;
            let completion = outcome
                .1
                .as_ref()
                .map(|_| ())
                .map_err(std::clone::Clone::clone);
            let _completion_result = completion_sender.send(completion);
            outcome
        };
        let (upload_sender, upload_receiver) = oneshot::channel();
        let pump = async {
            let outcome = pump.await;
            let _upload_result = upload_sender.send(());
            outcome
        };
        let send = async {
            let response = sender_request.send_request(request);
            tokio::pin!(response);
            tokio::select! {
                response = &mut response => {
                    response.map_err(|error| format!("upstream response: {error}"))
                }
                _ = upload_receiver => {
                    timeout(idle_timeout, &mut response)
                        .await
                        .map_err(|elapsed| format!("upstream final response-head timeout: {elapsed}"))?
                        .map_err(|error| format!("upstream response: {error}"))
                }
            }
        };
        let (response, (reader, capture)) = tokio::join!(send, pump);
        return ForwardOutcome {
            reader,
            capture,
            response,
            pre_send_error: None,
            driver: Some(driver),
            tap,
        };
    }
    let body = http_body_util::Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync();
    let request = match request.body(body) {
        Ok(request) => request,
        Err(error) => {
            let error = format!("build upstream request: {error}");
            return ForwardOutcome {
                reader,
                capture: Ok(BodyCapture::default()),
                response: Err(error),
                pre_send_error: None,
                driver: Some(driver),
                tap,
            };
        }
    };
    let response = timeout(idle_timeout, sender_request.send_request(request)).await;
    ForwardOutcome {
        reader,
        capture: Ok(BodyCapture::default()),
        response: response
            .map_err(|elapsed| format!("upstream final response-head timeout: {elapsed}"))
            .and_then(|response| response.map_err(|error| format!("upstream response: {error}"))),
        pre_send_error: None,
        driver: Some(driver),
        tap,
    }
}

fn build_upstream_request_builder(
    uri_target: &str,
    host_authority: &str,
    head: &RequestHead,
    framing: RequestBodyFraming,
    strip_proxy_auth: bool,
) -> hyper::http::request::Builder {
    let mut request = hyper::Request::builder()
        .method(head.method.as_str())
        .uri(uri_target)
        .header("host", host_authority);
    for (name, value) in &head.headers {
        if name.eq_ignore_ascii_case("host")
            || is_hop_by_hop(name)
            || is_request_framing(name)
            || name.eq_ignore_ascii_case("expect")
            || (strip_proxy_auth && name.eq_ignore_ascii_case("proxy-authorization"))
            || is_connection_nominated(name, &head.headers, strip_proxy_auth)
        {
            continue;
        }
        request = request.header(name, value);
    }
    if let RequestBodyFraming::ContentLength(length) = framing {
        request = request.header("content-length", length);
    }
    request
}

fn validate_upstream_request(
    uri_target: &str,
    host_authority: &str,
    head: &RequestHead,
    framing: RequestBodyFraming,
    strip_proxy_auth: bool,
) -> Result<(), String> {
    build_upstream_request_builder(uri_target, host_authority, head, framing, strip_proxy_auth)
        .body(())
        .map(|_| ())
        .map_err(|error| format!("build upstream request: {error}"))
}

fn pre_send_failure(
    reader: BufReader<BoxedIo>,
    framing: RequestBodyFraming,
    error: String,
) -> ForwardOutcome {
    let pre_send_error = framing.has_body().then(|| error.clone());
    ForwardOutcome {
        reader,
        capture: Ok(BodyCapture::default()),
        response: Err(error),
        pre_send_error,
        driver: None,
        tap: Arc::new(std::sync::Mutex::default()),
    }
}

async fn stop_driver(driver: &mut Option<Driver>) {
    if let Some(mut driver) = driver.take() {
        driver.0.abort();
        let _driver_result = (&mut driver.0).await;
    }
}

#[cfg(test)]
pub(super) async fn serve_tls_requests_with_timeout<S>(
    tls: S,
    authority: &ConnectAuthority,
    log: &WireLog,
    client: &UpstreamClient,
    lossless: Option<&LosslessLog>,
    idle_timeout: Duration,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let budget = InterceptBudget::new(super::http::CONNECT_TIMEOUT, idle_timeout);
    serve_tls_requests_boxed(
        Box::new(tls),
        authority,
        log,
        client,
        lossless,
        &budget,
        None,
        None,
    )
    .await
}

enum InterceptRuleDecision {
    Forward,
    Handled { keep_going: bool },
}

#[allow(clippy::too_many_arguments)]
async fn apply_intercept_request_rules(
    rules: Option<&crate::rules::RuleEngine>,
    stream: &mut BufReader<BoxedIo>,
    host: &str,
    origin_target: &str,
    url: &str,
    head: &mut RequestHead,
    framing: RequestBodyFraming,
    close: bool,
    id: u64,
    start: Instant,
    log: &WireLog,
    lossless: Option<&LosslessLog>,
) -> Result<InterceptRuleDecision, String> {
    let Some(engine) = rules else {
        return Ok(InterceptRuleDecision::Forward);
    };
    let ctx = crate::rules::HttpRequestCtx {
        host,
        method: &head.method,
        path: origin_target,
        headers: &head.headers,
        body: &[],
    };
    match engine.eval_http_request(&ctx) {
        crate::rules::HttpRequestAction::Pass => Ok(InterceptRuleDecision::Forward),
        crate::rules::HttpRequestAction::Delay { rule_id, delay_ms } => {
            note(log, format!("[rule:{rule_id}] delay {delay_ms}ms"))?;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            Ok(InterceptRuleDecision::Forward)
        }
        crate::rules::HttpRequestAction::Rewrite(mutation) => {
            if mutation.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(mutation.delay_ms)).await;
            }
            note(log, format!("[rule:{}] rewrote request", mutation.rule_id))?;
            if !mutation.remove_headers.is_empty() {
                head.headers.retain(|(name, _)| {
                    !mutation
                        .remove_headers
                        .iter()
                        .any(|drop_name| name.eq_ignore_ascii_case(drop_name))
                });
            }
            for (name, value) in mutation.set_headers {
                head.headers
                    .retain(|(existing, _)| !existing.eq_ignore_ascii_case(&name));
                head.headers.push((name, value));
            }
            Ok(InterceptRuleDecision::Forward)
        }
        crate::rules::HttpRequestAction::Abort { rule_id, delay_ms } => {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let text = format!("request aborted by rule {rule_id}");
            note(log, format!("[rule:{rule_id}] {text}"))?;
            log_intercept_request(log, lossless, id, url, head, &BodyCapture::default())
                .map_err(capture_error)?;
            log_bad_gateway(log, lossless, id, start, &text).map_err(capture_error)?;
            log.flush_barrier().map_err(capture_error)?;
            if let Some(ll) = lossless {
                ll.flush_barrier().map_err(capture_error)?;
            }
            write_simple_response(stream, 502, &format!("wiretap: {text}"), true).await?;
            Ok(InterceptRuleDecision::Handled { keep_going: false })
        }
        crate::rules::HttpRequestAction::Mock(mock) => {
            if mock.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(mock.delay_ms)).await;
            }
            note(
                log,
                format!("[rule:{}] mock status {}", mock.rule_id, mock.status),
            )?;
            log_intercept_request(log, lossless, id, url, head, &BodyCapture::default())
                .map_err(capture_error)?;
            let mut logged_headers = std::collections::BTreeMap::new();
            for (name, value) in &mock.headers {
                let lower = name.to_ascii_lowercase();
                let redacted = crate::log::redact_header_value(&lower, value);
                logged_headers.insert(lower, redacted);
            }
            let body_base64 = logged_headers
                .get("content-type")
                .filter(|ct| crate::log::is_binary_or_grpc_content_type(ct))
                .and_then(|_| {
                    crate::log::bounded_body_base64(&mock.body, crate::log::BODY_LOG_LIMIT)
                });
            log.try_emit(&crate::log::WireEvent::Response {
                seq: log.next_seq(),
                t: log.now_ms(),
                id,
                side: "rule".to_string(),
                status: mock.status,
                headers: logged_headers,
                raw_headers: None,
                http_version: None,
                body_base64,
                body: crate::log::bounded_body(&mock.body, crate::log::BODY_LOG_LIMIT),
                ms: start.elapsed().as_secs_f64() * 1000.0,
                streamed: false,
            })
            .map_err(capture_error)?;
            if let Some(ll) = lossless {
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
                )
                .map_err(capture_error)?;
            }
            log.flush_barrier().map_err(capture_error)?;
            if let Some(ll) = lossless {
                ll.flush_barrier().map_err(capture_error)?;
            }
            // If the request carried a body we did not drain, close the keep-alive
            // connection so unconsumed request body bytes cannot desync the stream.
            let close_after = close || framing.has_body();
            write_mock_response(stream, &mock, &head.method, head.version, close_after).await?;
            Ok(InterceptRuleDecision::Handled {
                keep_going: !close_after && head.version != HttpVersion::Http10,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_tls_requests_boxed(
    tls: BoxedIo,
    authority: &ConnectAuthority,
    log: &WireLog,
    client: &UpstreamClient,
    lossless: Option<&LosslessLog>,
    budget: &InterceptBudget,
    rules: Option<&crate::rules::RuleEngine>,
    stream_tap: Option<&Arc<crate::provider_streams::StreamTapSink>>,
) -> Result<(), String> {
    let mut stream = BufReader::new(tls);
    while let Some((mut head, framing)) = read_tls_request(&mut stream, budget.idle_timeout).await?
    {
        check_logs(log, lossless)?;
        if super::ws::is_websocket_upgrade(&head) {
            return super::ws::relay_websocket_tunnel(
                stream, authority, &head, client, log, lossless, budget,
            )
            .await;
        }
        let close = super::http::has_header_token(&head.headers, "connection", "close");
        let id = log.next_id();
        let start = Instant::now();
        let origin_target = normalize_target(&head.target).into_owned();
        let url = authority.url(&head.target);
        if let InterceptRuleDecision::Handled { keep_going } = apply_intercept_request_rules(
            rules,
            &mut stream,
            &authority.certificate_host,
            &origin_target,
            &url,
            &mut head,
            framing,
            close,
            id,
            start,
            log,
            lossless,
        )
        .await?
        {
            if !keep_going {
                return Ok(());
            }
            continue;
        }
        let capture_limit = lossless
            .map_or(BODY_CAPTURE_LIMIT, LosslessLog::max_body_bytes)
            .max(BODY_CAPTURE_LIMIT);
        let outcome = super::forward_request(
            stream,
            authority,
            &head,
            client,
            framing,
            capture_limit,
            budget,
        )
        .await;
        let (returned, disposition) = complete_forwarded_exchange(
            outcome,
            &authority.certificate_host,
            &url,
            &head,
            close,
            id,
            start,
            log,
            lossless,
            budget,
            stream_tap,
        )
        .await?;
        stream = returned;
        if !disposition.keep_going() {
            return Ok(());
        }
    }
    Ok(())
}

pub(super) struct FirstPlainRequest {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) version: HttpVersion,
    pub(super) line_len: usize,
}

/// Forward plain-HTTP (`http://...` absolute-URI) requests over a keep-alive
/// client connection through the shared Hyper HTTP/1.1 client and relay.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_plain_http_requests_boxed(
    mut stream: BufReader<BoxedIo>,
    first: FirstPlainRequest,
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    budget: &InterceptBudget,
    rules: Option<&crate::rules::RuleEngine>,
    stream_tap: Option<&Arc<crate::provider_streams::StreamTapSink>>,
) -> Result<(), String> {
    let first_headers = match timeout(
        budget.idle_timeout,
        read_remaining_headers(&mut stream, first.line_len),
    )
    .await
    {
        Ok(Ok(headers)) => headers,
        Ok(Err(error)) => return Err(error),
        Err(elapsed) => return Err(format!("plain-HTTP request header timeout: {elapsed}")),
    };
    let mut pending_first = Some(RequestHead {
        method: first.method,
        target: first.target,
        version: first.version,
        headers: first_headers,
    });

    loop {
        let mut head = match pending_first.take() {
            Some(first) => first,
            None => match timeout(
                budget.idle_timeout,
                read_request_head_any_version(&mut stream),
            )
            .await
            {
                Ok(Ok(Some(head))) => head,
                Ok(Err(error)) => return Err(error),
                Ok(Ok(None)) | Err(_) => return Ok(()),
            },
        };
        check_logs(log, lossless)?;
        let target = match PlainHttpTarget::parse(&head.target) {
            Ok(target) => target,
            Err(error) => {
                note(
                    log,
                    format!("[intercept] plain-HTTP request rejected: {error}"),
                )?;
                log.flush_barrier().map_err(capture_error)?;
                write_simple_response(&mut stream, 400, &error, true).await?;
                return finish_degraded_plain_http();
            }
        };
        if super::ws::is_websocket_upgrade(&head) {
            return super::ws::relay_websocket_tunnel_plain(
                stream, &target, &head, log, lossless, budget,
            )
            .await;
        }
        let framing = request_body_framing(&head.headers)?;
        if !handle_expect_continue(&mut stream, head.version, &head.headers, framing).await? {
            return Ok(());
        }
        let close = should_close_plain_http(&head);
        let id = log.next_id();
        let start = Instant::now();
        let url = target.url();
        if let InterceptRuleDecision::Handled { keep_going } = apply_intercept_request_rules(
            rules,
            &mut stream,
            &target.connect_host,
            &target.origin_target,
            &url,
            &mut head,
            framing,
            close,
            id,
            start,
            log,
            lossless,
        )
        .await?
        {
            if !keep_going {
                return Ok(());
            }
            continue;
        }
        let capture_limit = lossless
            .map_or(BODY_CAPTURE_LIMIT, LosslessLog::max_body_bytes)
            .max(BODY_CAPTURE_LIMIT);
        let outcome =
            forward_plain_http_request(stream, &target, &head, framing, capture_limit, budget)
                .await;
        let (returned, disposition) = complete_forwarded_exchange(
            outcome,
            &target.connect_host,
            &url,
            &head,
            close,
            id,
            start,
            log,
            lossless,
            budget,
            stream_tap,
        )
        .await?;
        stream = returned;
        if !disposition.keep_going() {
            return Ok(());
        }
    }
}

#[derive(Clone, Copy)]
enum ExchangeDisposition {
    KeepAlive,
    Close,
    Degraded { keep_going: bool },
}

impl ExchangeDisposition {
    fn keep_going(self) -> bool {
        match self {
            Self::KeepAlive => true,
            Self::Close => false,
            Self::Degraded { keep_going } => keep_going,
        }
    }
}

fn finish_degraded_plain_http() -> Result<(), String> {
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn complete_forwarded_exchange(
    outcome: ForwardOutcome,
    host_label: &str,
    url: &str,
    head: &RequestHead,
    close: bool,
    id: u64,
    start: Instant,
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    budget: &InterceptBudget,
    stream_tap: Option<&Arc<crate::provider_streams::StreamTapSink>>,
) -> Result<(BufReader<BoxedIo>, ExchangeDisposition), String> {
    let mut stream = outcome.reader;
    let mut driver = outcome.driver;
    if let Some(error) = outcome.pre_send_error {
        stop_driver(&mut driver).await;
        let text =
            format!("upstream request to {url} failed before the request body was read: {error}");
        log_bad_gateway(log, lossless, id, start, &text).map_err(capture_error)?;
        log.flush_barrier().map_err(capture_error)?;
        if let Some(ll) = lossless {
            ll.flush_barrier().map_err(capture_error)?;
        }
        write_simple_response(&mut stream, 502, &text, true).await?;
        return Ok((stream, ExchangeDisposition::Degraded { keep_going: false }));
    }
    let request_body = match outcome.capture {
        Ok(capture) => capture,
        Err(error) => {
            stop_driver(&mut driver).await;
            note(
                log,
                format!("[intercept] {host_label}: request body rejected: {error}"),
            )?;
            return Ok((stream, ExchangeDisposition::Degraded { keep_going: false }));
        }
    };

    let tap_meta = (
        crate::provider_streams::extract_request_hint(&request_body.bytes),
        crate::provider_streams::extract_trace_id_from_headers(
            head.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        ),
    );
    log_intercept_request(log, lossless, id, url, head, &request_body).map_err(capture_error)?;
    // Release request capture memory and permits before buffering the response.
    drop(request_body);

    let response = match outcome.response {
        Ok(response) => response,
        Err(error) => {
            let text = format!("upstream request to {url} failed: {error}");
            log_bad_gateway(log, lossless, id, start, &text).map_err(capture_error)?;
            log.flush_barrier().map_err(capture_error)?;
            if let Some(ll) = lossless {
                ll.flush_barrier().map_err(capture_error)?;
            }
            write_simple_response(&mut stream, 502, &text, close).await?;
            stop_driver(&mut driver).await;
            return Ok((stream, ExchangeDisposition::Degraded { keep_going: !close }));
        }
    };

    let tapped = match checked_response_head(&outcome.tap, &response) {
        Ok(tapped) => tapped,
        Err(error) => {
            if let Some(ll) = lossless {
                ll.exchange_failed(id, &error).map_err(capture_error)?;
            }
            stop_driver(&mut driver).await;
            return Err(error);
        }
    };
    let bodiless = head.method.eq_ignore_ascii_case("HEAD") || matches!(tapped.status, 204 | 304);
    let result = ResponseRelay {
        id,
        log,
        lossless,
        start,
        budget,
        bodiless,
        client_version: head.version,
        close,
    }
    .send(
        &mut stream,
        &tapped,
        response.into_body(),
        if bodiless {
            None
        } else {
            stream_tap.and_then(|sink| {
                let ct = tapped
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .and_then(|(_, v)| std::str::from_utf8(v).ok());
                let ce = tapped
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
                    .and_then(|(_, v)| std::str::from_utf8(v).ok());
                sink.start_exchange(
                    id,
                    url,
                    Some(host_label),
                    tap_meta.0,
                    tap_meta.1,
                    tapped.status,
                    ct,
                    ce,
                    start,
                )
            })
        },
    )
    .await;
    stop_driver(&mut driver).await;
    if let Err(text) = result {
        check_logs(log, lossless)?;
        note(log, format!("[intercept] {host_label}: {text}"))?;
        return Ok((stream, ExchangeDisposition::Degraded { keep_going: false }));
    }
    let disposition = if close {
        ExchangeDisposition::Close
    } else {
        ExchangeDisposition::KeepAlive
    };
    Ok((stream, disposition))
}

async fn read_tls_request<S: AsyncBufRead + AsyncWrite + Unpin>(
    stream: &mut S,
    idle_timeout: Duration,
) -> Result<Option<(RequestHead, RequestBodyFraming)>, String> {
    // An idle timeout or EOF ends the keep-alive connection without an error.
    let head = match timeout(idle_timeout, read_request_head(stream)).await {
        Ok(Ok(Some(head))) => head,
        Ok(Err(error)) => return Err(error),
        Ok(Ok(None)) | Err(_) => return Ok(None),
    };
    let framing = request_body_framing(&head.headers)?;
    if !handle_expect_continue(stream, head.version, &head.headers, framing).await? {
        return Ok(None);
    }
    Ok(Some((head, framing)))
}

async fn handle_expect_continue<S: AsyncWrite + Unpin>(
    stream: &mut S,
    version: HttpVersion,
    headers: &[(String, String)],
    framing: RequestBodyFraming,
) -> Result<bool, String> {
    let expect_continue = match expects_continue(headers) {
        Ok(expect_continue) => expect_continue,
        Err(error) => {
            write_simple_response(stream, 417, &error, true).await?;
            return Ok(false);
        }
    };
    // RFC 9110 §10.1.1: never emit 100 Continue to an HTTP/1.0 client.
    if expect_continue && framing.has_body() && version == HttpVersion::Http11 {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .map_err(|error| error.to_string())?;
        stream.flush().await.map_err(|error| error.to_string())?;
    }
    Ok(true)
}
