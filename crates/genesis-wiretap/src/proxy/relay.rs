//! Reverse-proxy request/response rule evaluation, upstream dispatch, and SSE/large-body streaming.

use super::*;

pub(super) async fn apply_proxy_request_rules(
    state: &ProxyState,
    host: &str,
    req: &mut ExchangeRequest,
    body_bytes: &mut Bytes,
    started: Instant,
) -> Option<Response> {
    let rules = state.rules.as_deref()?;
    let header_pairs = rules_apply::header_pairs_from_map(&req.headers_raw);
    let method = req.method.to_string();
    let ctx = crate::rules::HttpRequestCtx {
        host,
        method: &method,
        path: &req.path_query,
        headers: &header_pairs,
        body: body_bytes.as_ref(),
    };
    match rules.eval_http_request(&ctx) {
        crate::rules::HttpRequestAction::Pass => None,
        crate::rules::HttpRequestAction::Delay { rule_id, delay_ms } => {
            if let Err(error) = emit_rule_note(state, &rule_id, &format!("delay {delay_ms}ms")) {
                return Some(persist_failed(error));
            }
            rules_apply::maybe_sleep(delay_ms).await;
            None
        }
        crate::rules::HttpRequestAction::Abort { rule_id, delay_ms } => {
            rules_apply::maybe_sleep(delay_ms).await;
            if let Err(error) = emit_rule_note(state, &rule_id, "aborted request") {
                return Some(persist_failed(error));
            }
            Some(
                (
                    StatusCode::BAD_GATEWAY,
                    format!("wiretap: request aborted by rule {rule_id}"),
                )
                    .into_response(),
            )
        }
        crate::rules::HttpRequestAction::Mock(mock) => {
            rules_apply::maybe_sleep(mock.delay_ms).await;
            if let Err(error) = emit_rule_note(
                state,
                &mock.rule_id,
                &format!("mock status {}", mock.status),
            ) {
                return Some(persist_failed(error));
            }
            let (status, headers_raw, body) = rules_apply::mock_response_to_axum(&mock);
            let (cap_headers, cap_raw) = captured_headers(&headers_raw);
            let body_base64 = headers_raw
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .filter(|ct| is_binary_or_grpc_content_type(ct))
                .and_then(|_| bounded_body_base64(&body, BODY_LOG_LIMIT));
            if let Err(error) = emit_event(
                state,
                WireEvent::Response {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    id: req.id,
                    side: "rule".to_string(),
                    status: status.as_u16(),
                    headers: cap_headers,
                    raw_headers: cap_raw,
                    http_version: req.http_version.clone(),
                    body_base64,
                    body: bounded_body(&body, BODY_LOG_LIMIT),
                    ms: started.elapsed().as_secs_f64() * 1000.0,
                    streamed: false,
                },
            ) {
                return Some(persist_failed(error));
            }
            Some(forwarded(status, &headers_raw, Body::from(body)))
        }
        crate::rules::HttpRequestAction::Rewrite(mutation) => {
            rules_apply::maybe_sleep(mutation.delay_ms).await;
            if let Err(error) = emit_rule_note(state, &mutation.rule_id, "rewrote request") {
                return Some(persist_failed(error));
            }
            let body_changed = mutation.body.is_some();
            if let Some(new_body) = mutation.body {
                *body_bytes = Bytes::from(new_body);
            }
            rules_apply::apply_header_mutation(
                &mut req.headers_raw,
                &mutation.set_headers,
                &mutation.remove_headers,
                body_changed,
                body_bytes.len(),
            );
            None
        }
    }
}

fn emit_rule_note(state: &ProxyState, rule_id: &str, detail: &str) -> Result<(), String> {
    emit_event(
        state,
        WireEvent::Note {
            seq: state.log.next_seq(),
            t: state.log.now_ms(),
            text: format!("[rule:{rule_id}] {detail}"),
        },
    )
}

pub(super) async fn read_request_body(
    state: &ProxyState,
    req: &mut ExchangeRequest,
    body: Body,
) -> Result<Bytes, Box<Response>> {
    match axum::body::to_bytes(body, MAX_REQUEST_BYTES).await {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            if let Err(error) = emit_event(
                state,
                WireEvent::Request {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    id: req.id,
                    method: req.method.to_string(),
                    path: req.path_query.clone(),
                    headers: std::mem::take(&mut req.captured_headers),
                    raw_headers: req.captured_raw_headers.take(),
                    http_version: req.http_version.clone(),
                    body_base64: None,
                    body: None,
                    side: "upstream".to_string(),
                },
            ) {
                return Err(Box::new(persist_failed(error)));
            }
            if let Err(error) = emit_event(
                state,
                WireEvent::Note {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    text: format!(
                        "request body exceeds {MAX_REQUEST_BYTES} bytes or could not be read: {err}"
                    ),
                },
            ) {
                return Err(Box::new(persist_failed(error)));
            }
            Err(Box::new(
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "wiretap: request body exceeds {MAX_REQUEST_BYTES} bytes or could not be read: {err}"
                    ),
                )
                    .into_response(),
            ))
        }
    }
}

pub(super) fn record_request(
    state: &ProxyState,
    req: &mut ExchangeRequest,
    body_bytes: &Bytes,
) -> Result<(), Box<Response>> {
    let body_base64 = req
        .headers_raw
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|ct| is_binary_or_grpc_content_type(ct))
        .and_then(|_| bounded_body_base64(body_bytes, BODY_LOG_LIMIT));
    if let Err(error) = emit_event(
        state,
        WireEvent::Request {
            seq: state.log.next_seq(),
            t: state.log.now_ms(),
            id: req.id,
            method: req.method.to_string(),
            path: req.path_query.clone(),
            headers: std::mem::take(&mut req.captured_headers),
            raw_headers: req.captured_raw_headers.take(),
            http_version: req.http_version.clone(),
            body_base64,
            body: bounded_body(body_bytes, BODY_LOG_LIMIT),
            side: "upstream".to_string(),
        },
    ) {
        return Err(Box::new(persist_failed(error)));
    }
    store_recent(
        state,
        req.id,
        StoredRequest {
            method: req.method.to_string(),
            path_query: req.path_query.clone(),
            headers: std::mem::take(&mut req.stored_headers),
            body: body_bytes.clone(),
        },
    );
    Ok(())
}

pub(super) async fn send_upstream(
    state: &ProxyState,
    req: &ExchangeRequest,
    body_bytes: Bytes,
) -> Result<HttpResponse, Box<Response>> {
    let url = format!("{}{}", state.upstream.trim_end_matches('/'), req.path_query);
    let mut upstream_req = state
        .client
        .request(req.method.clone(), &url)
        .body(body_bytes);
    for (name, value) in req.headers_raw.iter() {
        if skip_forwarded_request_header(name.as_str()) {
            continue;
        }
        upstream_req = upstream_req.header(name.clone(), value.clone());
    }
    let budget = state.request_timeout;
    match timeout(budget, upstream_req.send()).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(err)) => {
            if let Err(error) = emit_event(
                state,
                WireEvent::Note {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    text: format!(
                        "upstream unreachable for {} {}: {err}",
                        req.method, req.path_query
                    ),
                },
            ) {
                return Err(Box::new(persist_failed(error)));
            }
            Err(Box::new(
                (
                    StatusCode::BAD_GATEWAY,
                    format!("wiretap: upstream unreachable: {err}"),
                )
                    .into_response(),
            ))
        }
        Err(_) => {
            if let Err(error) = emit_event(
                state,
                WireEvent::Note {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    text: format!(
                        "upstream timed out after {} ms for {} {}",
                        budget.as_millis(),
                        req.method,
                        req.path_query
                    ),
                },
            ) {
                return Err(Box::new(persist_failed(error)));
            }
            Err(Box::new(
                (
                    StatusCode::GATEWAY_TIMEOUT,
                    format!(
                        "wiretap: upstream timed out after {} ms",
                        budget.as_millis()
                    ),
                )
                    .into_response(),
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn relay_upstream_response(
    state: ProxyState,
    id: u64,
    req_host: String,
    req_method: String,
    req_path: String,
    req_hint: crate::provider_streams::RequestHint,
    trace_id: Option<String>,
    started: Instant,
    upstream_resp: HttpResponse,
    permit: OwnedSemaphorePermit,
) -> Response {
    let headers_raw = upstream_resp.headers().clone();
    let http_version =
        (upstream_resp.version() == axum::http::Version::HTTP_2).then(|| "HTTP/2.0".to_string());
    let (captured_headers, captured_raw_headers) = captured_headers(&headers_raw);
    let meta = ResponseMeta {
        id,
        started,
        budget: state.request_timeout,
        req_host,
        req_method,
        req_path,
        status: upstream_resp.status(),
        http_version,
        captured_headers,
        captured_raw_headers,
        headers_raw,
    };
    let content_type = meta
        .headers_raw
        .get("content-type")
        .and_then(|value| value.to_str().ok());
    let content_encoding = meta
        .headers_raw
        .get("content-encoding")
        .and_then(|value| value.to_str().ok());
    let is_sse = content_type.is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or(ct)
            .trim()
            .eq_ignore_ascii_case("text/event-stream")
    });
    // Streaming decision depends strictly on response framing and path (never on
    // whether `--stream-log` is attached), preserving passive non-mutation.
    if !meta.req_method.eq_ignore_ascii_case("HEAD")
        && !matches!(meta.status.as_u16(), 204 | 304)
        && (is_sse
            || crate::provider_streams::is_known_stream_response(&meta.req_path, content_type))
    {
        let passive_tap = state.stream_tap.as_ref().and_then(|sink| {
            let target_url = format!("{}{}", state.upstream.trim_end_matches('/'), meta.req_path);
            sink.start_exchange(
                meta.id,
                &target_url,
                Some(&meta.req_host),
                req_hint,
                trace_id,
                meta.status.as_u16(),
                content_type,
                content_encoding,
                meta.started,
            )
        });
        if let Err(error) = emit_event(
            &state,
            WireEvent::Response {
                seq: state.log.next_seq(),
                t: state.log.now_ms(),
                id: meta.id,
                side: "upstream".to_string(),
                status: meta.status.as_u16(),
                headers: meta.captured_headers,
                raw_headers: meta.captured_raw_headers,
                http_version: meta.http_version,
                body_base64: None,
                body: None,
                ms: meta.started.elapsed().as_secs_f64() * 1000.0,
                streamed: true,
            },
        ) {
            return persist_failed(error);
        }
        let sse = SseStream {
            inner: Box::pin(upstream_resp.bytes_stream()),
            log: state.log.clone(),
            id: meta.id,
            idle: meta.budget,
            notes_emitted: 0,
            cap_noted: false,
            emit_sse_notes: is_sse,
            stream_tap: passive_tap,
            _permit: permit,
        };
        return forwarded(meta.status, &meta.headers_raw, sse.relay());
    }

    buffer_or_stream_response(state, meta, upstream_resp, permit).await
}

async fn buffer_or_stream_response(
    state: ProxyState,
    meta: ResponseMeta,
    upstream_resp: HttpResponse,
    permit: OwnedSemaphorePermit,
) -> Response {
    let mut response_stream = upstream_resp.bytes_stream();
    let mut body = Vec::new();
    loop {
        let remaining = meta.budget.saturating_sub(meta.started.elapsed());
        if remaining.is_zero() {
            if let Err(error) = emit_event(
                &state,
                WireEvent::Note {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    text: format!(
                        "incomplete exchange {}: body read exceeded {} ms after {} bytes",
                        meta.id,
                        meta.budget.as_millis(),
                        body.len()
                    ),
                },
            ) {
                return persist_failed(error);
            }
            return (
                StatusCode::GATEWAY_TIMEOUT,
                format!(
                    "wiretap: incomplete exchange exceeded {} ms",
                    meta.budget.as_millis()
                ),
            )
                .into_response();
        }
        match timeout(remaining, response_stream.next()).await {
            Err(_) => {
                if let Err(error) = emit_event(
                    &state,
                    WireEvent::Note {
                        seq: state.log.next_seq(),
                        t: state.log.now_ms(),
                        text: format!(
                            "incomplete exchange {}: body read timed out after {} bytes",
                            meta.id,
                            body.len()
                        ),
                    },
                ) {
                    return persist_failed(error);
                }
                return (
                    StatusCode::GATEWAY_TIMEOUT,
                    format!(
                        "wiretap: incomplete exchange exceeded {} ms",
                        meta.budget.as_millis()
                    ),
                )
                    .into_response();
            }
            Ok(None) => break,
            Ok(Some(Err(err))) => {
                if let Err(error) = emit_event(
                    &state,
                    WireEvent::Note {
                        seq: state.log.next_seq(),
                        t: state.log.now_ms(),
                        text: format!(
                            "incomplete exchange {}: upstream body read failed after {} bytes: {err}",
                            meta.id,
                            body.len()
                        ),
                    },
                ) {
                    return persist_failed(error);
                }
                return (
                    StatusCode::BAD_GATEWAY,
                    format!("wiretap: upstream body read failed: {err}"),
                )
                    .into_response();
            }
            Ok(Some(Ok(chunk))) => {
                if body.len().saturating_add(chunk.len()) > state.max_response_bytes {
                    // Without a length, an HTTP/1.0 client reads a broken
                    // transfer as a complete body. Chunked framing overrides
                    // a length, so forward one only when it stands alone.
                    let length = meta
                        .headers_raw
                        .get(CONTENT_LENGTH)
                        .filter(|_| !meta.headers_raw.contains_key(TRANSFER_ENCODING));
                    // Forward what we hold and stream the rest. Refusing it
                    // here would report a failure the upstream never had.
                    let large = LargeResponse::new(
                        &state,
                        permit,
                        Exchange {
                            id: meta.id,
                            status: meta.status,
                            headers: meta.captured_headers,
                            raw_headers: meta.captured_raw_headers,
                            started: meta.started,
                            known_length: length.is_some(),
                        },
                    );
                    let held = [Bytes::from(body), chunk].map(Ok);
                    let rest = futures::stream::iter(held).chain(response_stream);
                    let mut response =
                        forwarded(meta.status, &meta.headers_raw, large.relay(Box::pin(rest)));
                    if let Some(length) = length {
                        response
                            .headers_mut()
                            .insert(CONTENT_LENGTH, length.clone());
                    }
                    return response;
                }
                body.extend_from_slice(&chunk);
            }
        }
    }
    let mut meta = meta;
    if let Some(early) = apply_proxy_response_rules(&state, &mut meta, &mut body).await {
        return early;
    }
    let ms = meta.started.elapsed().as_secs_f64() * 1000.0;
    let body_base64 = meta
        .headers_raw
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|ct| is_binary_or_grpc_content_type(ct))
        .and_then(|_| bounded_body_base64(&body, BODY_LOG_LIMIT));
    if let Err(error) = emit_event(
        &state,
        WireEvent::Response {
            seq: state.log.next_seq(),
            t: state.log.now_ms(),
            id: meta.id,
            side: "upstream".to_string(),
            status: meta.status.as_u16(),
            headers: meta.captured_headers,
            raw_headers: meta.captured_raw_headers,
            http_version: meta.http_version,
            body_base64,
            body: bounded_body(&body, BODY_LOG_LIMIT),
            ms,
            streamed: false,
        },
    ) {
        return persist_failed(error);
    }

    forwarded(meta.status, &meta.headers_raw, Body::from(body))
}

async fn apply_proxy_response_rules(
    state: &ProxyState,
    meta: &mut ResponseMeta,
    body: &mut Vec<u8>,
) -> Option<Response> {
    let rules = state.rules.as_deref()?;
    let header_pairs = rules_apply::header_pairs_from_map(&meta.headers_raw);
    let ctx = crate::rules::HttpResponseCtx {
        host: &meta.req_host,
        method: &meta.req_method,
        path: &meta.req_path,
        status: meta.status.as_u16(),
        headers: &header_pairs,
        body: body.as_slice(),
    };
    match rules.eval_http_response(&ctx) {
        crate::rules::HttpResponseAction::Pass => None,
        crate::rules::HttpResponseAction::Delay { rule_id, delay_ms } => {
            if let Err(error) =
                emit_rule_note(state, &rule_id, &format!("delay response {delay_ms}ms"))
            {
                return Some(persist_failed(error));
            }
            rules_apply::maybe_sleep(delay_ms).await;
            None
        }
        crate::rules::HttpResponseAction::Abort { rule_id, delay_ms } => {
            rules_apply::maybe_sleep(delay_ms).await;
            if let Err(error) = emit_rule_note(state, &rule_id, "aborted response") {
                return Some(persist_failed(error));
            }
            Some(
                (
                    StatusCode::BAD_GATEWAY,
                    format!("wiretap: response aborted by rule {rule_id}"),
                )
                    .into_response(),
            )
        }
        crate::rules::HttpResponseAction::Rewrite(mutation) => {
            rules_apply::maybe_sleep(mutation.delay_ms).await;
            if let Err(error) = emit_rule_note(state, &mutation.rule_id, "rewrote response") {
                return Some(persist_failed(error));
            }
            let body_changed = mutation.body.is_some();
            if let Some(new_body) = mutation.body {
                *body = new_body;
            }
            rules_apply::apply_header_mutation(
                &mut meta.headers_raw,
                &mutation.set_headers,
                &mutation.remove_headers,
                body_changed,
                body.len(),
            );
            let (cap_headers, cap_raw) = captured_headers(&meta.headers_raw);
            meta.captured_headers = cap_headers;
            meta.captured_raw_headers = cap_raw;
            None
        }
    }
}

/// Holds the upstream SSE stream, note budget, idle deadline, and in-flight
/// concurrency permit until the stream finishes, times out, or drops.
///
/// A spawned pump task drives both upstream reads and downstream channel sends
/// under `self.idle` so a stalled client that stops reading cannot pin the
/// concurrency permit indefinitely.
struct SseStream<S> {
    inner: std::pin::Pin<Box<S>>,
    log: Arc<WireLog>,
    id: u64,
    idle: Duration,
    notes_emitted: usize,
    cap_noted: bool,
    emit_sse_notes: bool,
    stream_tap: Option<crate::provider_streams::ActiveStreamTap>,
    _permit: OwnedSemaphorePermit,
}

enum SsePart {
    Data(Bytes),
    End,
    Err(std::io::Error),
}

impl<S, E> SseStream<S>
where
    S: futures::Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    fn relay(self) -> Body {
        let (client, parts) = tokio::sync::mpsc::channel::<SsePart>(1);
        tokio::spawn(self.pump(client));
        Body::from_stream(futures::stream::unfold(Some(parts), |parts| async move {
            let mut parts = parts?;
            match parts.recv().await {
                Some(SsePart::Data(chunk)) => Some((Ok(chunk), Some(parts))),
                Some(SsePart::End) => None,
                Some(SsePart::Err(error)) => Some((Err(error), None)),
                // Break the transfer. Dropping the pump without `End` must never look like clean EOF.
                None => Some((Err(std::io::Error::other("incomplete sse stream")), None)),
            }
        }))
    }

    async fn pump(mut self, client: tokio::sync::mpsc::Sender<SsePart>) {
        'p10_nonterminating: loop {
            let next = tokio::select! {
                () = client.closed() => break 'p10_nonterminating,
                next = timeout(self.idle, self.inner.next()) => next,
            };
            match next {
                Err(_) => {
                    let message = format!(
                        "sse[{}] idle timeout after {} ms",
                        self.id,
                        self.idle.as_millis()
                    );
                    if let Some(tap) = self.stream_tap.take() {
                        drop(tap.finish(Some(&message)));
                    }
                    if let Err(error) = self.log.try_emit(&WireEvent::Note {
                        seq: self.log.next_seq(),
                        t: self.log.now_ms(),
                        text: message.clone(),
                    }) {
                        crate::child_io::report_cleanup("proxy sse", &format!(": {error}"));
                    }
                    if let Err(send_err) = client.try_send(SsePart::Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        message,
                    ))) {
                        crate::child_io::report_cleanup(
                            "proxy sse timeout notify",
                            &format!(": {send_err}"),
                        );
                    }
                    break 'p10_nonterminating;
                }
                Ok(None) => {
                    if let Some(tap) = self.stream_tap.take() {
                        drop(tap.finish(None));
                    }
                    match timeout(self.idle, client.send(SsePart::End)).await {
                        Ok(Ok(())) | Ok(Err(_)) => {}
                        Err(elapsed) => {
                            crate::child_io::report_cleanup(
                                "proxy sse end notify",
                                &format!(": {elapsed}"),
                            );
                        }
                    }
                    break 'p10_nonterminating;
                }
                Ok(Some(Err(error))) => {
                    let message = format!("sse[{}] stream error: {error}", self.id);
                    if let Some(tap) = self.stream_tap.take() {
                        drop(tap.finish(Some(&message)));
                    }
                    if let Err(log_error) = self.log.try_emit(&WireEvent::Note {
                        seq: self.log.next_seq(),
                        t: self.log.now_ms(),
                        text: message.clone(),
                    }) {
                        crate::child_io::report_cleanup("proxy sse", &format!(": {log_error}"));
                    }
                    if let Err(send_err) =
                        client.try_send(SsePart::Err(std::io::Error::other(message)))
                    {
                        crate::child_io::report_cleanup(
                            "proxy sse error notify",
                            &format!(": {send_err}"),
                        );
                    }
                    break 'p10_nonterminating;
                }
                Ok(Some(Ok(bytes))) => {
                    if let Some(tap) = self.stream_tap.as_mut() {
                        tap.on_chunk(&bytes);
                    }
                    if self.emit_sse_notes && self.notes_emitted < SSE_MAX_NOTES {
                        if let Some(text) = bounded_body(&bytes, SSE_NOTE_BODY_LIMIT) {
                            if let Err(error) = self.log.try_emit(&WireEvent::Note {
                                seq: self.log.next_seq(),
                                t: self.log.now_ms(),
                                text: format!("sse[{}] {text}", self.id),
                            }) {
                                if let Err(send_err) =
                                    client.try_send(SsePart::Err(std::io::Error::other(error)))
                                {
                                    crate::child_io::report_cleanup(
                                        "proxy sse log failure notify",
                                        &format!(": {send_err}"),
                                    );
                                }
                                break 'p10_nonterminating;
                            }
                            self.notes_emitted += 1;
                        }
                    } else if self.emit_sse_notes && !self.cap_noted && !bytes.is_empty() {
                        self.cap_noted = true;
                        if let Err(error) = self.log.try_emit(&WireEvent::Note {
                            seq: self.log.next_seq(),
                            t: self.log.now_ms(),
                            text: format!(
                                "sse[{}] note cap ({SSE_MAX_NOTES}) reached; remaining chunks forwarded without logging",
                                self.id
                            ),
                        }) {
                            if let Err(send_err) =
                                client.try_send(SsePart::Err(std::io::Error::other(error)))
                            {
                                crate::child_io::report_cleanup(
                                    "proxy sse cap failure notify",
                                    &format!(": {send_err}"),
                                );
                            }
                            break 'p10_nonterminating;
                        }
                    }
                    match timeout(self.idle, client.send(SsePart::Data(bytes))).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => break 'p10_nonterminating,
                        Err(_) => {
                            let message = format!(
                                "sse[{}] client stalled after {} ms",
                                self.id,
                                self.idle.as_millis()
                            );
                            if let Some(tap) = self.stream_tap.take() {
                                drop(tap.finish(Some(&message)));
                            }
                            if let Err(error) = self.log.try_emit(&WireEvent::Note {
                                seq: self.log.next_seq(),
                                t: self.log.now_ms(),
                                text: message,
                            }) {
                                crate::child_io::report_cleanup("proxy sse", &format!(": {error}"));
                            }
                            break 'p10_nonterminating;
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn forwarded(status: StatusCode, headers: &HeaderMap, body: Body) -> Response {
    let mut builder = Response::builder().status(status);
    for (name, value) in headers {
        if !is_hop_by_hop(name.as_str()) {
            builder = builder.header(name, value);
        }
    }
    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}
