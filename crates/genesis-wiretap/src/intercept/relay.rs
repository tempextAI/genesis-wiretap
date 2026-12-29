//! Response header projection, wire/lossless logging, and chunked HTTP/1.1 relay.

use std::collections::BTreeMap;
use std::io;
use std::time::{Duration, Instant};

use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

use crate::capture::{LosslessLog, RawHeader, StreamKind};
use crate::log::{
    BODY_CAPTURE_LIMIT, BODY_LOG_LIMIT, WireEvent, WireLog, bounded_body_base64,
    is_binary_or_grpc_content_type, is_hop_by_hop, is_sensitive_header, raw_headers_if_duplicated,
};

use super::budget::{CaptureByteBudget, InterceptBudget, SseFrameBuffer};
use super::http::{
    BodyCapture, RequestHead, captured_wire_body, redact_header, redact_header_bytes,
};
use super::tap::TappedResponseHead;

pub(super) struct RelayHeader {
    pub(super) name: String,
    pub(super) value: Vec<u8>,
}

pub(super) struct ResponseHeaderViews {
    pub(super) relay: Vec<RelayHeader>,
    pub(super) logged: BTreeMap<String, String>,
    pub(super) raw_headers: Option<Vec<(String, String)>>,
    pub(super) lossless: Vec<RawHeader>,
    pub(super) is_sse: bool,
}

pub(super) fn response_header_views(headers: &[(String, Vec<u8>)]) -> ResponseHeaderViews {
    let mut views = ResponseHeaderViews {
        relay: Vec::with_capacity(headers.len()),
        logged: BTreeMap::new(),
        raw_headers: None,
        lossless: Vec::with_capacity(headers.len()),
        is_sse: false,
    };
    let mut ordered = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        views.relay.push(RelayHeader {
            name: name.to_string(),
            value: value.to_vec(),
        });
        let text = String::from_utf8_lossy(value);
        let redacted = redact_header_bytes(name, value, &text);
        let lower = name.to_ascii_lowercase();
        views
            .logged
            .insert(lower.clone(), redacted.as_ref().to_owned());
        ordered.push((lower, redacted.as_ref().to_owned()));
        views.lossless.push(if is_sensitive_header(name) {
            RawHeader::new(name, redacted.into_owned())
        } else {
            RawHeader::with_value_bytes(name, value)
        });
        if name.eq_ignore_ascii_case("content-type")
            && text.to_ascii_lowercase().contains("text/event-stream")
        {
            views.is_sse = true;
        }
    }
    views.raw_headers = raw_headers_if_duplicated(&views.logged, ordered);
    views
}

pub(super) fn capture_error(error: io::Error) -> String {
    format!("intercept capture failed: {error}")
}

pub(super) fn check_logs(log: &WireLog, lossless: Option<&LosslessLog>) -> Result<(), String> {
    log.check_health().map_err(capture_error)?;
    if let Some(ll) = lossless {
        ll.check_health().map_err(capture_error)?;
    }
    Ok(())
}

pub(super) fn note(log: &WireLog, text: String) -> Result<(), String> {
    log.try_emit(&WireEvent::Note {
        seq: log.next_seq(),
        t: log.now_ms(),
        text,
    })
    .map_err(capture_error)
}

pub(super) fn log_intercept_request(
    log: &WireLog,
    lossless: Option<&LosslessLog>,
    id: u64,
    url: &str,
    head: &RequestHead,
    capture: &BodyCapture,
) -> io::Result<()> {
    let mut headers = BTreeMap::new();
    let mut ordered = Vec::with_capacity(head.headers.len());
    for (k, v) in &head.headers {
        let redacted = redact_header(k, v);
        let lower = k.to_ascii_lowercase();
        headers.insert(lower.clone(), redacted.clone());
        ordered.push((lower, redacted));
    }
    let raw_headers = raw_headers_if_duplicated(&headers, ordered);
    let body_base64 = headers
        .get("content-type")
        .filter(|ct| is_binary_or_grpc_content_type(ct))
        .and_then(|_| bounded_body_base64(&capture.bytes, BODY_LOG_LIMIT));
    log.try_emit(&WireEvent::Request {
        seq: log.next_seq(),
        t: log.now_ms(),
        id,
        method: head.method.clone(),
        path: url.to_string(),
        headers,
        raw_headers,
        http_version: None,
        body_base64,
        body: captured_wire_body(capture),
        side: "client".to_string(),
    })?;

    // Keep header names, order and duplicates, but redact credentials in both logs.
    if let Some(ll) = lossless {
        let lossless_headers = head
            .headers
            .iter()
            .map(|(k, v)| RawHeader::new(k.clone(), redact_header(k, v)))
            .collect();
        ll.request(
            id,
            &head.method,
            url,
            head.version.as_str(),
            lossless_headers,
            &capture.bytes[..capture.bytes.len().min(ll.max_body_bytes())],
            capture.total_len,
        )?;
    }
    Ok(())
}

pub(super) fn log_bad_gateway(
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
        http_version: None,
        body_base64: None,
        body: Some(text.to_string()),
        ms: start.elapsed().as_secs_f64() * 1000.0,
        streamed: false,
    })
}

async fn write_response_head<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    status: u16,
    headers: &[RelayHeader],
    bodiless: bool,
    client_version: super::http::HttpVersion,
    close: bool,
    idle_timeout: Duration,
) -> Result<(), String> {
    // HEAD and 304 retain permitted representation lengths; 204 omits them.
    let result = if bodiless {
        timeout(
            idle_timeout,
            write_bodiless_head_for(
                stream,
                status,
                headers,
                status != 204,
                client_version,
                close,
            ),
        )
        .await
    } else {
        timeout(
            idle_timeout,
            write_streaming_head_for(stream, status, headers, client_version, close),
        )
        .await
    };
    result
        .map_err(|elapsed| format!("downstream response-head write timeout: {elapsed}"))?
        .map_err(|error| format!("downstream response-head write: {error}"))
}

pub(super) struct ResponseRelay<'a> {
    pub(super) id: u64,
    pub(super) log: &'a WireLog,
    pub(super) lossless: Option<&'a LosslessLog>,
    pub(super) start: Instant,
    pub(super) budget: &'a InterceptBudget,
    pub(super) bodiless: bool,
    pub(super) client_version: super::http::HttpVersion,
    pub(super) close: bool,
}

impl ResponseRelay<'_> {
    pub(super) async fn send<W: AsyncWriteExt + Unpin>(
        &self,
        stream: &mut W,
        head: &TappedResponseHead,
        body: Incoming,
        mut stream_tap: Option<crate::provider_streams::ActiveStreamTap>,
    ) -> Result<(), String> {
        let mut headers = response_header_views(&head.headers);
        let lossless_headers = std::mem::take(&mut headers.lossless);
        let mut capture = ResponseCapture::begin_with_budget(
            self.lossless,
            self.id,
            head,
            lossless_headers,
            !self.bodiless && headers.is_sse,
            self.budget.capture_bytes.clone(),
        )
        .map_err(capture_error)?;
        let sent = write_response_head(
            stream,
            head.status,
            &headers.relay,
            self.bodiless,
            self.client_version,
            self.close,
            self.budget.idle_timeout,
        )
        .await;
        self.check_delivery(sent)?;
        let relay = if self.bodiless {
            Ok(())
        } else {
            relay_response_body(
                stream,
                body,
                self.client_version,
                self.budget.idle_timeout,
                &mut capture,
                stream_tap.as_mut(),
            )
            .await
        };
        if let Some(tap) = stream_tap.take() {
            drop(tap.finish(relay.as_ref().err().map(String::as_str)));
        }
        self.record_and_finish_capture(head, headers, capture, relay)?;
        // Only signal completion after both logs accepted and flushed the response.
        let flushed_wire = self.log.flush_barrier().map_err(capture_error);
        self.check_delivery(flushed_wire)?;
        if let Some(ll) = self.lossless {
            ll.flush_barrier().map_err(capture_error)?;
        }
        self.check_delivery(
            finish_response(
                stream,
                self.bodiless,
                self.client_version,
                self.budget.idle_timeout,
            )
            .await,
        )
    }

    fn record_and_finish_capture(
        &self,
        head: &TappedResponseHead,
        headers: ResponseHeaderViews,
        capture: ResponseCapture<'_>,
        relay: Result<(), String>,
    ) -> Result<(), String> {
        let ms = self.start.elapsed().as_secs_f64() * 1000.0;
        let preview = capture.wire_preview();
        let is_binary_or_grpc = headers
            .logged
            .get("content-type")
            .is_some_and(|ct| is_binary_or_grpc_content_type(ct));
        let body_base64 = capture.wire_body_base64(is_binary_or_grpc);
        // A wire failure must never leave a clean lossless terminal record,
        // even when the failure marker cannot be written to the other sink.
        let recorded = self
            .log
            .try_emit(&WireEvent::Response {
                seq: self.log.next_seq(),
                t: self.log.now_ms(),
                id: self.id,
                side: "server".to_string(),
                status: head.status,
                headers: headers.logged,
                raw_headers: headers.raw_headers,
                http_version: None,
                body_base64,
                body: preview,
                ms,
                streamed: !self.bodiless && headers.is_sse,
            })
            .map_err(capture_error);
        self.check_delivery(recorded)?;
        capture
            .finish(head, relay.as_ref().err().map(String::as_str))
            .map_err(capture_error)?;
        relay
    }

    fn check_delivery(&self, result: Result<(), String>) -> Result<(), String> {
        if let Err(error) = &result
            && let Some(ll) = self.lossless
        {
            ll.exchange_failed(self.id, error)
                .map_err(|failure| format!("{error}; {}", capture_error(failure)))?;
        }
        result
    }
}

async fn relay_response_body<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    mut body: Incoming,
    client_version: super::http::HttpVersion,
    idle_timeout: Duration,
    capture: &mut ResponseCapture<'_>,
    mut stream_tap: Option<&mut crate::provider_streams::ActiveStreamTap>,
) -> Result<(), String> {
    while let Some(frame) = timeout(idle_timeout, body.frame())
        .await
        .map_err(|elapsed| format!("upstream body progress timeout: {elapsed}"))?
    {
        // Keep the existing nested error text in wire and lossless logs.
        let frame = frame
            .map_err(|error| format!("upstream stream error: upstream stream error: {error}"))?;
        let Some(bytes) = frame.data_ref() else {
            continue;
        };
        if let Some(tap) = stream_tap.as_deref_mut() {
            tap.on_chunk(bytes);
        }
        capture.record(bytes).map_err(capture_error)?;
        let write_result = if client_version == super::http::HttpVersion::Http10 {
            timeout(idle_timeout, write_raw_body_chunk(stream, bytes)).await
        } else {
            timeout(idle_timeout, write_chunk(stream, bytes)).await
        };
        write_result
            .map_err(|elapsed| format!("downstream response write timeout: {elapsed}"))?
            .map_err(|error| format!("downstream response write: {error}"))?;
    }
    Ok(())
}

async fn finish_response<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    bodiless: bool,
    client_version: super::http::HttpVersion,
    idle_timeout: Duration,
) -> Result<(), String> {
    timeout(
        idle_timeout,
        write_terminator_for(stream, bodiless, client_version),
    )
    .await
    .map_err(|elapsed| format!("downstream response write timeout: {elapsed}"))?
    .map_err(|error| format!("client closed before response completed: {error}"))
}

pub(super) struct ResponseCapture<'a> {
    lossless: Option<&'a LosslessLog>,
    id: u64,
    budget: CaptureByteBudget,
    pub(super) body: ResponseBodyCapture,
}

pub(super) enum ResponseBodyCapture {
    Bytes {
        headers: Vec<RawHeader>,
        capture: BodyCapture,
    },
    Sse {
        logged: BodyCapture,
        buffer: SseFrameBuffer,
        index: u64,
    },
}

impl<'a> ResponseCapture<'a> {
    #[cfg(test)]
    pub(super) fn begin(
        lossless: Option<&'a LosslessLog>,
        id: u64,
        head: &TappedResponseHead,
        headers: Vec<RawHeader>,
        stream_sse: bool,
    ) -> io::Result<Self> {
        Self::begin_with_budget(
            lossless,
            id,
            head,
            headers,
            stream_sse,
            CaptureByteBudget::default(),
        )
    }

    fn begin_with_budget(
        lossless: Option<&'a LosslessLog>,
        id: u64,
        head: &TappedResponseHead,
        headers: Vec<RawHeader>,
        stream_sse: bool,
        budget: CaptureByteBudget,
    ) -> io::Result<Self> {
        let body = if stream_sse {
            let cap = lossless.map_or(BODY_CAPTURE_LIMIT, LosslessLog::max_body_bytes);
            if let Some(ll) = lossless {
                ll.response_head(id, head.status, &head.reason, headers, StreamKind::Sse)?;
            }
            ResponseBodyCapture::Sse {
                logged: BodyCapture::default(),
                buffer: SseFrameBuffer::with_budget(cap, budget.clone()),
                index: 0,
            }
        } else {
            ResponseBodyCapture::Bytes {
                headers,
                capture: BodyCapture::default(),
            }
        };
        Ok(Self {
            lossless,
            id,
            budget,
            body,
        })
    }

    pub(super) fn wire_preview(&self) -> Option<String> {
        match &self.body {
            ResponseBodyCapture::Bytes { capture, .. } => captured_wire_body(capture),
            ResponseBodyCapture::Sse { logged, .. } => captured_wire_body(logged),
        }
    }

    pub(super) fn wire_body_base64(&self, binary_or_grpc: bool) -> Option<String> {
        if !binary_or_grpc {
            return None;
        }
        match &self.body {
            ResponseBodyCapture::Bytes { capture, .. } => {
                bounded_body_base64(&capture.bytes, BODY_LOG_LIMIT)
            }
            ResponseBodyCapture::Sse { logged, .. } => {
                bounded_body_base64(&logged.bytes, BODY_LOG_LIMIT)
            }
        }
    }

    pub(super) fn record(&mut self, bytes: &[u8]) -> io::Result<()> {
        match &mut self.body {
            ResponseBodyCapture::Bytes { capture, .. } => {
                // Keep one shared prefix buffer for both lossless and wire previews.
                let cap = self
                    .lossless
                    .map_or(BODY_CAPTURE_LIMIT, LosslessLog::max_body_bytes)
                    .max(BODY_CAPTURE_LIMIT);
                capture.record_budgeted(bytes, cap, &self.budget);
            }
            ResponseBodyCapture::Sse {
                logged,
                buffer,
                index,
            } => {
                logged.record_budgeted(bytes, BODY_CAPTURE_LIMIT, &self.budget);
                let Some(ll) = self.lossless else {
                    return Ok(());
                };
                let cap = ll.max_body_bytes();
                let id = self.id;
                // Reassemble events independently of transport chunk boundaries.
                buffer.push_chunk(bytes, |frame, overflowed| {
                    ll.stream_frame(id, StreamKind::Sse, *index, frame)?;
                    *index += 1;
                    if overflowed {
                        ll.note(&format!(
                            "sse frame exceeded {cap} bytes or global capture budget without a boundary; flushed as one frame"
                        ))?;
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    pub(super) fn finish(self, head: &TappedResponseHead, error: Option<&str>) -> io::Result<()> {
        let Some(ll) = self.lossless else {
            return Ok(());
        };
        // Never label a known partial response as complete. The relay may
        // already have recorded SSE frames, but a failure is not StreamEnd.
        if let Some(text) = error {
            return ll.exchange_failed(self.id, text);
        }
        match self.body {
            ResponseBodyCapture::Bytes { headers, capture } => {
                ll.response(
                    self.id,
                    head.status,
                    &head.reason,
                    headers,
                    &capture.bytes[..capture.bytes.len().min(ll.max_body_bytes())],
                    capture.total_len,
                )?;
            }
            ResponseBodyCapture::Sse {
                mut buffer,
                mut index,
                ..
            } => {
                let id = self.id;
                buffer.finish(|frame| {
                    ll.stream_frame(id, StreamKind::Sse, index, frame)?;
                    index += 1;
                    Ok(())
                })?;
                ll.stream_end(self.id, StreamKind::Sse, index)?;
            }
        }
        Ok(())
    }
}

/// Write the response head, re-framed as chunked transfer-encoding for HTTP/1.1
/// or close-delimited raw streaming for HTTP/1.0.
#[cfg(test)]
pub(super) async fn write_streaming_head<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    status: u16,
    headers: &[RelayHeader],
) -> Result<(), String> {
    write_streaming_head_for(
        stream,
        status,
        headers,
        super::http::HttpVersion::Http11,
        false,
    )
    .await
}

fn is_connection_nominated(headers: &[RelayHeader], name: &str) -> bool {
    headers.iter().any(|connection| {
        connection.name.eq_ignore_ascii_case("connection")
            && connection.value.split(|byte| *byte == b',').any(|token| {
                std::str::from_utf8(token)
                    .is_ok_and(|token| token.trim().eq_ignore_ascii_case(name))
            })
    })
}

fn format_streaming_head(
    status: u16,
    headers: &[RelayHeader],
    client_version: super::http::HttpVersion,
    close: bool,
) -> Vec<u8> {
    let http10 = client_version == super::http::HttpVersion::Http10;
    let version = if http10 { "HTTP/1.0" } else { "HTTP/1.1" };
    let mut head = format!("{version} {status} {}\r\n", reason(status)).into_bytes();
    for header in headers {
        // Drop upstream framing headers; we impose our own framing.
        if is_hop_by_hop(&header.name) || is_connection_nominated(headers, &header.name) {
            continue;
        }
        head.extend_from_slice(header.name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(&header.value);
        head.extend_from_slice(b"\r\n");
    }
    if http10 {
        head.extend_from_slice(b"connection: close\r\n\r\n");
    } else {
        head.extend_from_slice(b"transfer-encoding: chunked\r\n");
        if close {
            head.extend_from_slice(b"connection: close\r\n\r\n");
        } else {
            head.extend_from_slice(b"connection: keep-alive\r\n\r\n");
        }
    }
    head
}

async fn write_streaming_head_for<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    status: u16,
    headers: &[RelayHeader],
    client_version: super::http::HttpVersion,
    close: bool,
) -> Result<(), String> {
    let head = format_streaming_head(status, headers, client_version, close);
    stream.write_all(&head).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

/// Write a bodiless response head without inventing framing metadata. HEAD and
/// 304 retain an upstream representation length; 204 must not carry one.
#[cfg(test)]
pub(super) async fn write_bodiless_head<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    status: u16,
    headers: &[RelayHeader],
    preserve_content_length: bool,
) -> Result<(), String> {
    write_bodiless_head_for(
        stream,
        status,
        headers,
        preserve_content_length,
        super::http::HttpVersion::Http11,
        false,
    )
    .await
}

fn format_bodiless_head(
    status: u16,
    headers: &[RelayHeader],
    preserve_content_length: bool,
    client_version: super::http::HttpVersion,
    close: bool,
) -> Vec<u8> {
    let http10 = client_version == super::http::HttpVersion::Http10;
    let version = if http10 { "HTTP/1.0" } else { "HTTP/1.1" };
    let mut head = format!("{version} {status} {}\r\n", reason(status)).into_bytes();
    for header in headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            if preserve_content_length {
                head.extend_from_slice(header.name.as_bytes());
                head.extend_from_slice(b": ");
                head.extend_from_slice(&header.value);
                head.extend_from_slice(b"\r\n");
            }
            continue;
        }
        if is_hop_by_hop(&header.name) || is_connection_nominated(headers, &header.name) {
            continue;
        }
        head.extend_from_slice(header.name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(&header.value);
        head.extend_from_slice(b"\r\n");
    }
    // Leave the final empty line to finish_response. A disconnected client
    // fails this initial write before we log a successful bodyless response.
    if http10 || close {
        head.extend_from_slice(b"connection: close\r\n");
    } else {
        head.extend_from_slice(b"connection: keep-alive\r\n");
    }
    head
}

async fn write_bodiless_head_for<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    status: u16,
    headers: &[RelayHeader],
    preserve_content_length: bool,
    client_version: super::http::HttpVersion,
    close: bool,
) -> Result<(), String> {
    let head = format_bodiless_head(
        status,
        headers,
        preserve_content_length,
        client_version,
        close,
    );
    stream.write_all(&head).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

async fn write_raw_body_chunk<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    bytes: &[u8],
) -> Result<(), String> {
    if bytes.is_empty() {
        return Ok(());
    }
    stream.write_all(bytes).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

pub(super) async fn write_chunk<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    bytes: &[u8],
) -> Result<(), String> {
    if bytes.is_empty() {
        return Ok(());
    }
    stream
        .write_all(format!("{:x}\r\n", bytes.len()).as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(bytes).await.map_err(|e| e.to_string())?;
    stream.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

#[cfg(test)]
pub(super) async fn write_terminator<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    bodiless: bool,
) -> Result<(), String> {
    write_terminator_for(stream, bodiless, super::http::HttpVersion::Http11).await
}

async fn write_terminator_for<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    bodiless: bool,
    client_version: super::http::HttpVersion,
) -> Result<(), String> {
    if bodiless {
        stream.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
    } else if client_version == super::http::HttpVersion::Http11 {
        stream
            .write_all(b"0\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
    }
    stream.flush().await.map_err(|e| e.to_string())
}

pub(super) async fn write_simple_response<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    status: u16,
    text: &str,
    close: bool,
) -> Result<(), String> {
    let body = text.as_bytes();
    let head = format!(
        "HTTP/1.1 {status} {}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: {}\r\n\r\n",
        reason(status),
        body.len(),
        if close { "close" } else { "keep-alive" }
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(body).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

fn format_mock_head(
    mock: &crate::rules::HttpMockResponse,
    client_version: super::http::HttpVersion,
    close: bool,
) -> Vec<u8> {
    let http10 = client_version == super::http::HttpVersion::Http10;
    let version = if http10 { "HTTP/1.0" } else { "HTTP/1.1" };
    let mut head = format!("{version} {} {}\r\n", mock.status, reason(mock.status)).into_bytes();
    for (name, value) in &mock.headers {
        if is_hop_by_hop(name) || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    if !matches!(mock.status, 204 | 304) {
        head.extend_from_slice(format!("content-length: {}\r\n", mock.body.len()).as_bytes());
    }
    if http10 || close {
        head.extend_from_slice(b"connection: close\r\n\r\n");
    } else {
        head.extend_from_slice(b"connection: keep-alive\r\n\r\n");
    }
    head
}

pub(super) async fn write_mock_response<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    mock: &crate::rules::HttpMockResponse,
    method: &str,
    client_version: super::http::HttpVersion,
    close: bool,
) -> Result<(), String> {
    let head = format_mock_head(mock, client_version, close);
    stream.write_all(&head).await.map_err(|e| e.to_string())?;
    let suppress_body = method.eq_ignore_ascii_case("HEAD") || matches!(mock.status, 204 | 304);
    if !suppress_body && !mock.body.is_empty() {
        stream
            .write_all(&mock.body)
            .await
            .map_err(|e| e.to_string())?;
    }
    stream.flush().await.map_err(|e| e.to_string())
}

pub(super) fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}
