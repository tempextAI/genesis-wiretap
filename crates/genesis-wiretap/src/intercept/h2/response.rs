//! Downstream HTTP/2 response streaming, capture buffering, and SSE/LLM stream tapping.

use super::super::budget::SseFrameBuffer;
use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn build_streamed_h2_response(
    ctx: Arc<H2Context>,
    id: u64,
    start: Instant,
    method: &str,
    url: &str,
    req_hint: crate::provider_streams::RequestHint,
    trace_id: Option<String>,
    upstream_resp: hyper::Response<Incoming>,
    h1_driver: Option<UpstreamDriver>,
) -> Result<hyper::Response<H2Body>, io::Error> {
    let status = upstream_resp.status();
    let reason = status.canonical_reason().unwrap_or("").to_string();
    let bodiless = method.eq_ignore_ascii_case("HEAD") || matches!(status.as_u16(), 204 | 304);
    let resp_headers = CapturedHeaderSet::from_map(upstream_resp.headers());
    let stream_sse = !bodiless && resp_headers.is_sse;
    let active_tap = if bodiless {
        None
    } else {
        ctx.stream_tap.as_ref().and_then(|sink| {
            let ct = upstream_resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok());
            let ce = upstream_resp
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok());
            sink.start_exchange(
                id,
                url,
                Some(&ctx.authority.certificate_host),
                req_hint,
                trace_id,
                status.as_u16(),
                ct,
                ce,
                start,
            )
        })
    };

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
        stream_tap: active_tap,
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
    stream_tap: Option<crate::provider_streams::ActiveStreamTap>,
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
            if let Err(send_err) = tx.send(Err(io::Error::other(reason))).await {
                eprintln!(
                    "wiretap intercept h2[{}]: downstream closed before error frame: {send_err}",
                    self.id
                );
            }
            return;
        }
        if let Some(last) = pending
            && let Err(reason) = send_downstream_frame(&tx, last, idle).await
        {
            self.record_delivery_failure(&reason);
        }
    }

    fn record_data(
        &mut self,
        bytes: &[u8],
        capture_limit: usize,
        capture: &mut BodyCapture,
        sse: Option<&mut SseFrameBuffer>,
        sse_index: &mut u64,
    ) -> io::Result<()> {
        if let Some(tap) = self.stream_tap.as_mut() {
            tap.on_chunk(bytes);
        }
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
        if let Some(tap) = self.stream_tap.take() {
            drop(tap.finish(None));
        }
        flush_both(&self.ctx.log, self.ctx.lossless.as_deref())
    }

    async fn abort_stream(
        &mut self,
        tx: &mpsc::Sender<Result<Frame<Bytes>, io::Error>>,
        reason: String,
    ) {
        self.record_delivery_failure(&reason);
        if let Err(send_err) = tx.send(Err(io::Error::other(reason))).await {
            eprintln!(
                "wiretap intercept h2[{}]: downstream closed before reset frame: {send_err}",
                self.id
            );
        }
    }

    fn record_delivery_failure(&mut self, reason: &str) {
        if let Some(tap) = self.stream_tap.take() {
            drop(tap.finish(Some(reason)));
        }
        // Capture health failures latch on WireLog/LosslessLog and are reported by serve_h2_connection.
        if let Err(error) = note(
            &self.ctx.log,
            format!(
                "[intercept] {}: {reason}",
                self.ctx.authority.certificate_host
            ),
        ) {
            eprintln!(
                "wiretap intercept h2[{}]: failed to record delivery note: {error}",
                self.id
            );
        }
        if let Some(ll) = self.ctx.lossless.as_deref()
            && let Err(error) = ll.exchange_failed(self.id, reason)
        {
            eprintln!(
                "wiretap intercept h2[{}]: lossless exchange_failed error: {error}",
                self.id
            );
        }
        if let Err(error) = flush_both(&self.ctx.log, self.ctx.lossless.as_deref()) {
            eprintln!(
                "wiretap intercept h2[{}]: flush after delivery failure failed: {error}",
                self.id
            );
        }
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
