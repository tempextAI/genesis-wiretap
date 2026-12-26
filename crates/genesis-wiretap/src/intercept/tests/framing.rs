use std::io::Cursor;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};

use super::super::budget::{
    CAPTURE_PERMIT_QUANTUM, CaptureByteBudget, MAX_INFLIGHT_CAPTURE_BYTES, SSE_PENDING_FLOOR,
    SseFrameBuffer,
};
use super::super::http::{
    MAX_HEAD_BYTES, capture_body_bytes, captured_wire_body, read_line_bounded,
};
use super::super::relay::ResponseBodyCapture;
use super::super::tap::{
    ResponseHeadTap, TappedIo, parse_tapped_response_heads, validate_tapped_response,
};
use super::*;

#[test]
fn request_framing_rejects_ambiguous_and_oversized_lengths() {
    assert!(
        request_body_framing(&headers(&[
            ("content-length", "5"),
            ("transfer-encoding", "chunked"),
        ]))
        .is_err()
    );
    assert!(
        request_body_framing(&headers(&[
            ("content-length", "5"),
            ("content-length", "6"),
        ]))
        .is_err()
    );
    assert!(
        request_body_framing(&headers(&[(
            "content-length",
            &(MAX_TRANSIT_BODY_BYTES + 1).to_string(),
        )]))
        .is_err()
    );
    assert!(request_body_framing(&headers(&[("transfer-encoding", "gzip")])).is_err());
}

#[tokio::test]
async fn malformed_header_lines_are_rejected_before_framing() -> Result<(), String> {
    let mut rejected = 0usize;
    for raw in [
        "POST / HTTP/1.1\r\nContent-Length 5\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length : 5\r\n\r\n",
        "POST / HTTP/1.1\r\n folded: value\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 5\n\n",
    ] {
        let mut reader = BufReader::new(Cursor::new(raw.as_bytes().to_vec()));
        assert!(
            read_request_head(&mut reader).await.is_err(),
            "accepted malformed request {raw:?}"
        );
        rejected += 1;
    }
    assert_eq!(rejected, 4);
    Ok(())
}

#[tokio::test]
async fn ordinary_chunked_body_reaches_upstream_and_stays_aligned() -> Result<(), String> {
    let raw = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\nGET /next HTTP/1.1\r\n\r\n";
    let reader = BufReader::new(Cursor::new(raw.as_bytes().to_vec()));
    let (mut reader, capture, forwarded) = pump_and_collect(
        reader,
        RequestBodyFraming::Chunked,
        Duration::from_secs(1),
        BODY_CAPTURE_LIMIT,
    )
    .await?;
    assert_eq!(capture.total_len, 11);
    assert_eq!(forwarded, b"hello world");
    let next = read_request_head(&mut reader)
        .await?
        .ok_or_else(|| "next request missing".to_string())?;
    assert_eq!(next.method, "GET");
    assert_eq!(next.target, "/next");
    Ok(())
}

#[tokio::test]
async fn maximum_chunk_is_rejected_without_panic_or_sentinel_consumption() -> Result<(), String> {
    let raw = b"ffffffffffffffff\r\nSENTINEL".to_vec();
    let reader = BufReader::new(Cursor::new(raw));
    let (sender, receiver) = mpsc::channel(BODY_STREAM_CHANNEL);
    let pump = pump_request_body(
        reader,
        RequestBodyFraming::Chunked,
        sender,
        Duration::from_secs(1),
        BODY_CAPTURE_LIMIT,
    );
    let collect = collect_body_stream(receiver);
    let ((mut reader, result), _) = tokio::join!(pump, collect);
    let error = result
        .err()
        .ok_or_else(|| "maximum chunk was accepted".to_string())?;
    assert!(error.contains("transit bound"));
    assert!(
        reader
            .fill_buf()
            .await
            .map_err(|error| error.to_string())?
            .starts_with(b"SENTINEL")
    );
    Ok(())
}

/// Signals once each time the reader blocks waiting for bytes, so trickle
/// tests pace writes against real read progress instead of blind sleeps.
struct SignalingReader<R> {
    inner: R,
    waiting: Arc<tokio::sync::Notify>,
    notified: bool,
}

impl<R: AsyncRead + Unpin> AsyncRead for SignalingReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => {
                if !self.notified {
                    self.notified = true;
                    self.waiting.notify_one();
                }
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.notified = false;
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[tokio::test]
async fn progressing_content_length_body_resets_idle_deadline() -> Result<(), String> {
    let (mut writer, reader) = tokio::io::duplex(8);
    let waiting = Arc::new(tokio::sync::Notify::new());
    let paced_reader = SignalingReader {
        inner: reader,
        waiting: Arc::clone(&waiting),
        notified: false,
    };
    let step = Duration::from_millis(10);
    let write = async move {
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + step, step);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        for byte in b"hello" {
            waiting.notified().await;
            interval.tick().await;
            writer
                .write_all(&[*byte])
                .await
                .map_err(|error| error.to_string())?;
        }
        Ok::<(), String>(())
    };
    let pump = pump_and_collect(
        BufReader::new(paced_reader),
        RequestBodyFraming::ContentLength(5),
        Duration::from_millis(30),
        BODY_CAPTURE_LIMIT,
    );
    let (written, pumped) = tokio::join!(write, pump);
    written?;
    let (_, capture, forwarded) = pumped?;
    assert_eq!(capture.total_len, 5);
    assert_eq!(forwarded, b"hello");
    Ok(())
}

#[tokio::test]
async fn progressing_chunked_body_resets_idle_deadline() -> Result<(), String> {
    let (mut writer, reader) = tokio::io::duplex(8);
    let waiting = Arc::new(tokio::sync::Notify::new());
    let paced_reader = SignalingReader {
        inner: reader,
        waiting: Arc::clone(&waiting),
        notified: false,
    };
    let step = Duration::from_millis(5);
    let write = async move {
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + step, step);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        for byte in b"5\r\nhello\r\n0\r\n\r\n" {
            waiting.notified().await;
            interval.tick().await;
            writer
                .write_all(&[*byte])
                .await
                .map_err(|error| error.to_string())?;
        }
        Ok::<(), String>(())
    };
    let pump = pump_and_collect(
        BufReader::new(paced_reader),
        RequestBodyFraming::Chunked,
        Duration::from_millis(25),
        BODY_CAPTURE_LIMIT,
    );
    let (written, pumped) = tokio::join!(write, pump);
    written?;
    let (_, capture, forwarded) = pumped?;
    assert_eq!(capture.total_len, 5);
    assert_eq!(forwarded, b"hello");
    Ok(())
}

#[tokio::test]
async fn progressing_upload_outlives_the_final_head_deadline() -> Result<(), String> {
    let upstream_response =
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_vec();
    let (address, client, body_receiver, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", upstream_response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let log = WireLog::new(None).map_err(|error| error.to_string())?;
    let (mut harness, decrypted) = tokio::io::duplex(64 * 1024);
    let idle_timeout = Duration::from_millis(200);
    let serve =
        serve_tls_requests_with_timeout(decrypted, &authority, &log, &client, None, idle_timeout);
    let step = Duration::from_millis(60);
    let drive = async {
        harness
            .write_all(
                b"POST /slow HTTP/1.1\r\nhost: localhost\r\ncontent-length: 5\r\nconnection: close\r\n\r\n",
            )
            .await
            .map_err(|error| error.to_string())?;
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + step, step);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        for byte in b"hello" {
            harness
                .write_all(&[*byte])
                .await
                .map_err(|error| error.to_string())?;
            harness.flush().await.map_err(|error| error.to_string())?;
            interval.tick().await;
        }
        let mut response = Vec::new();
        harness
            .read_to_end(&mut response)
            .await
            .map_err(|error| error.to_string())?;
        Ok::<_, String>(response)
    };
    let (served, response) = tokio::join!(serve, drive);
    served?;
    let response = response?;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert_eq!(
        body_receiver.await.map_err(|error| error.to_string())?,
        b"hello"
    );
    finish_server(server).await?;
    Ok(())
}

#[tokio::test]
async fn oversized_and_malformed_response_heads_fail_closed() -> Result<(), String> {
    let mut malformed = ResponseHeadTap::default();
    assert!(malformed.record(b"HTTP/1.1 200 OK\r\nbad\r\n\r\n").is_err());
    let mut complete_oversized = b"HTTP/1.1 200 OK\r\nX-Long: ".to_vec();
    complete_oversized.extend(std::iter::repeat_n(b'x', MAX_HEAD_BYTES));
    complete_oversized.extend_from_slice(b"\r\n\r\n");
    let mut oversized = ResponseHeadTap::default();
    assert!(oversized.record(&complete_oversized).is_err());
    assert!(oversized.failure.is_some());
    let mut complete = ResponseHeadTap::default();
    assert!(
        complete
            .record(b"HTTP/1.1 200 OK\r\nX: ok\r\n\r\nbody bytes")
            .is_ok()
    );
    assert!(complete.complete);
    assert!(!complete.bytes.ends_with(b"body bytes"));

    for (path, response) in [
        ("malformed", b"HTTP/1.1 200 OK\r\nbad\r\n\r\n".to_vec()),
        ("oversized", complete_oversized),
    ] {
        let (address, client, body, server) =
            start_tls_upstream("127.0.0.1:0", "localhost", response).await?;
        let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
        let sink = SharedCaptureSink::default();
        let lossless = LosslessLog::new(Box::new(sink.clone()), BODY_CAPTURE_LIMIT);
        let request =
            format!("GET /{path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n");
        let (downstream, _) = run_decrypted_exchange(
            &authority,
            &client,
            request.as_bytes(),
            b"",
            Some(&lossless),
        )
        .await?;
        assert!(body.await.map_err(|error| error.to_string())?.is_empty());
        assert!(downstream.starts_with(b"HTTP/1.1 502"));
        assert!(
            !downstream
                .windows(12)
                .any(|window| window == b"HTTP/1.1 200")
        );
        assert_failed_lossless_capture(&sink)?;
        let _server_result = server.await.map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[test]
fn fragmented_near_limit_response_head_is_parsed_once() -> Result<(), String> {
    let prefix = b"HTTP/1.1 200 OK\r\nX-Long: ";
    let suffix = b"\r\n\r\n";
    let mut head = Vec::with_capacity(MAX_HEAD_BYTES);
    head.extend_from_slice(prefix);
    head.extend(std::iter::repeat_n(
        b'x',
        MAX_HEAD_BYTES - prefix.len() - suffix.len(),
    ));
    head.extend_from_slice(suffix);
    assert_eq!(head.len(), MAX_HEAD_BYTES);

    let mut tap = ResponseHeadTap::default();
    for byte in head {
        tap.record(&[byte])?;
    }
    assert!(tap.complete);
    assert_eq!(tap.bytes.len(), MAX_HEAD_BYTES);
    assert_eq!(tap.parse_count, 1);
    Ok(())
}

#[test]
fn response_head_tap_accepts_lf_and_leading_empty_lines() -> Result<(), String> {
    for response in [
        b"HTTP/1.1 200 OK\nX-Test: lf\n\nbody".as_slice(),
        b"HTTP/1.1 200 OK\nX-Test: mixed\n\r\nbody".as_slice(),
        b"\r\n\r\nHTTP/1.1 200 OK\r\nX-Test: leading\r\n\r\nbody".as_slice(),
    ] {
        let mut tap = ResponseHeadTap::default();
        tap.record(response)?;
        assert!(tap.complete);
        assert!(!tap.bytes.ends_with(b"body"));
        assert_eq!(tap.parse_count, 1);
    }

    let mut informational = ResponseHeadTap::default();
    informational.record(
        b"HTTP/1.1 103 Early Hints\nX-Hint: one\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nbody",
    )?;
    assert!(informational.complete);
    assert!(informational.bytes.starts_with(b"HTTP/1.1 200 OK"));
    assert!(!informational.bytes.ends_with(b"body"));
    assert_eq!(informational.parse_count, 2);
    Ok(())
}

#[test]
fn many_informational_heads_compact_once() -> Result<(), String> {
    const INFORMATIONAL_HEADS: usize = 3_000;
    let informational = b"HTTP/1.1 100\r\n\r\n";
    let final_head = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
    let mut response = Vec::with_capacity(
        INFORMATIONAL_HEADS
            .saturating_mul(informational.len())
            .saturating_add(final_head.len())
            .saturating_add(4),
    );
    for _ in 0..INFORMATIONAL_HEADS {
        response.extend_from_slice(informational);
    }
    response.extend_from_slice(final_head);
    response.extend_from_slice(b"body");

    let mut tap = ResponseHeadTap::default();
    tap.record(&response)?;
    assert!(tap.complete);
    assert_eq!(tap.parse_count, INFORMATIONAL_HEADS + 1);
    assert_eq!(tap.compaction_count, 1);
    assert_eq!(tap.compacted_bytes, final_head.len());
    assert_eq!(tap.bytes, final_head);
    Ok(())
}

#[test]
fn tapped_head_mismatch_is_rejected() -> Result<(), String> {
    let tapped = parse_tapped_response_heads(b"HTTP/1.1 200 OK\r\nX-Trace: one\r\n\r\n")?
        .ok_or("head incomplete")?;
    let response = hyper::Response::builder()
        .status(200)
        .header("x-trace", "two")
        .body(())
        .map_err(|error| error.to_string())?;
    assert!(validate_tapped_response(&tapped, &response).is_err());
    Ok(())
}

#[tokio::test]
async fn expect_continue_is_answered_before_the_body_is_read() -> Result<(), String> {
    let upstream_response =
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_vec();
    let (address, client, body_receiver, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", upstream_response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let log = WireLog::new(None).map_err(|error| error.to_string())?;
    let (harness, decrypted) = tokio::io::duplex(64 * 1024);
    let serve = serve_tls_requests_with_timeout(
        decrypted,
        &authority,
        &log,
        &client,
        None,
        Duration::from_secs(2),
    );
    let drive = async {
        let mut harness = BufReader::new(harness);
        harness
            .write_all(
                b"POST /continue HTTP/1.1\r\nhost: localhost\r\ncontent-length: 2\r\nexpect: 100-continue\r\nconnection: close\r\n\r\n",
            )
            .await
            .map_err(|error| error.to_string())?;
        harness.flush().await.map_err(|error| error.to_string())?;
        let mut interim = String::new();
        harness
            .read_line(&mut interim)
            .await
            .map_err(|error| error.to_string())?;
        assert_eq!(interim, "HTTP/1.1 100 Continue\r\n");
        interim.clear();
        harness
            .read_line(&mut interim)
            .await
            .map_err(|error| error.to_string())?;
        assert_eq!(interim, "\r\n");
        harness
            .write_all(b"ok")
            .await
            .map_err(|error| error.to_string())?;
        harness.flush().await.map_err(|error| error.to_string())?;
        let mut response = Vec::new();
        harness
            .read_to_end(&mut response)
            .await
            .map_err(|error| error.to_string())?;
        Ok::<Vec<u8>, String>(response)
    };
    let (served, response) = tokio::join!(serve, drive);
    served?;
    let response = response?;
    let upstream_body = body_receiver.await.map_err(|error| error.to_string())?;
    finish_server(server).await?;
    assert_eq!(upstream_body, b"ok");
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));
    Ok(())
}

#[tokio::test]
async fn unsupported_expectation_is_rejected_without_upstream_io() -> Result<(), String> {
    let authority = ConnectAuthority::parse("localhost:1")?;
    let client = UpstreamClient::production()?;
    let log = WireLog::new(None).map_err(|error| error.to_string())?;
    let (mut harness, decrypted) = tokio::io::duplex(4096);
    let serve = serve_tls_requests_with_timeout(
        decrypted,
        &authority,
        &log,
        &client,
        None,
        Duration::from_secs(1),
    );
    let drive = async {
        harness
            .write_all(
                b"POST / HTTP/1.1\r\nhost: localhost\r\ncontent-length: 1\r\nexpect: kittens\r\nconnection: close\r\n\r\n",
            )
            .await
            .map_err(|error| error.to_string())?;
        let mut response = Vec::new();
        harness
            .read_to_end(&mut response)
            .await
            .map_err(|error| error.to_string())?;
        Ok::<Vec<u8>, String>(response)
    };
    let (served, response) = tokio::join!(serve, drive);
    served?;
    assert!(String::from_utf8_lossy(&response?).contains("417 Expectation Failed"));
    Ok(())
}

#[tokio::test]
async fn bounded_line_intercept_policy() -> Result<(), String> {
    let mut reader = BufReader::new("GET / HTTP/1.1\r\n".as_bytes());
    let mut out = String::new();
    let read = read_line_bounded(&mut reader, &mut out, 64).await?;
    assert_eq!(out, "GET / HTTP/1.1\r\n");
    assert_eq!(read, out.len());
    let input = format!("{}\n", "x".repeat(32));
    let mut reader = BufReader::with_capacity(8, input.as_bytes());
    let mut out = String::new();
    let error = read_line_bounded(&mut reader, &mut out, 8)
        .await
        .err()
        .ok_or_else(|| "over-cap line must keep the intercept error policy".to_string())?;
    assert_eq!(error, "line exceeds bound");
    assert!(out.is_empty());
    let rest = reader.fill_buf().await.map_err(|error| error.to_string())?;
    assert!(rest.starts_with(b"xxxxxxxx"));
    Ok(())
}

#[test]
fn sse_frame_buffer_streams_linearly_and_shrinks_capacity_below_floor() -> Result<(), String> {
    const CHUNK_COUNT: usize = 512;
    let chunk = vec![b'a'; 1024];
    let mut buffer = SseFrameBuffer::new(1024 * 1024);
    let mut frames: Vec<Vec<u8>> = Vec::new();
    for _ in 0..CHUNK_COUNT {
        buffer
            .push_chunk(&chunk, |frame, overflowed| {
                if overflowed {
                    return Err(io::Error::other("unexpected overflow"));
                }
                frames.push(frame.to_vec());
                Ok(())
            })
            .map_err(|error| error.to_string())?;
    }
    assert!(frames.is_empty());
    assert!(buffer.pending_capacity() >= CHUNK_COUNT * 1024);
    buffer
        .push_chunk(b"\r\n\r\n", |frame, overflowed| {
            if overflowed {
                return Err(io::Error::other("unexpected overflow"));
            }
            frames.push(frame.to_vec());
            Ok(())
        })
        .map_err(|error| error.to_string())?;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), CHUNK_COUNT * 1024 + 4);
    assert!(buffer.pending_capacity() <= SSE_PENDING_FLOOR);

    let partial = vec![b'b'; 128 * 1024];
    buffer
        .push_chunk(&partial, |_, _| Ok(()))
        .map_err(|error| error.to_string())?;
    assert!(buffer.pending_capacity() >= partial.len());
    let mut tail_len = 0usize;
    buffer
        .finish(|frame| {
            tail_len = frame.len();
            Ok(())
        })
        .map_err(|error| error.to_string())?;
    assert_eq!(tail_len, partial.len());
    buffer.trim_idle();
    assert!(buffer.pending_capacity() <= SSE_PENDING_FLOOR);
    Ok(())
}

#[test]
fn capture_byte_budget_caps_concurrent_reservations_and_releases_on_drop() -> Result<(), String> {
    let default_budget = CaptureByteBudget::default();
    assert_eq!(default_budget.max_bytes(), MAX_INFLIGHT_CAPTURE_BYTES);
    assert_eq!(default_budget.available_bytes(), MAX_INFLIGHT_CAPTURE_BYTES);

    let budget = CaptureByteBudget::new(256 * 1024);
    assert_eq!(budget.available_bytes(), 256 * 1024);
    let first = budget
        .try_reserve(192 * 1024)
        .ok_or_else(|| "expected first 192 KiB reservation to succeed".to_string())?;
    assert_eq!(first.reserved_bytes(), 192 * 1024);
    assert_eq!(budget.available_bytes(), 64 * 1024);
    assert!(budget.try_reserve(128 * 1024).is_none());
    let second = budget
        .try_reserve(1)
        .ok_or_else(|| "expected remaining 64 KiB quantum to succeed".to_string())?;
    assert_eq!(second.reserved_bytes(), 64 * 1024);
    assert_eq!(budget.available_bytes(), 0);
    assert!(budget.try_reserve(1).is_none());
    drop(first);
    assert_eq!(budget.available_bytes(), 192 * 1024);
    drop(second);
    assert_eq!(budget.available_bytes(), 256 * 1024);
    Ok(())
}

#[tokio::test]
async fn tapped_io_sets_done_fast_path_after_complete_head() -> Result<(), String> {
    let wire = b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\nbody-123".to_vec();
    let tap = Arc::new(std::sync::Mutex::new(ResponseHeadTap::default()));
    let mut tapped = TappedIo {
        inner: Cursor::new(wire),
        tap: Arc::clone(&tap),
        done: AtomicBool::new(false),
    };
    let mut head_buf = [0u8; 40];
    let first_read = tapped
        .read(&mut head_buf)
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(first_read, 40);
    assert!(tapped.done.load(Ordering::Acquire));

    // Hold the tap mutex while polling the rest of the body synchronously;
    // if poll_read attempted to lock `self.tap` again, this read would deadlock.
    let _guard = tap
        .lock()
        .map_err(|error| format!("tap lock poisoned: {error}"))?;
    let mut rest_buf = [0u8; 16];
    let mut read_buf = ReadBuf::new(&mut rest_buf);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    match Pin::new(&mut tapped).poll_read(&mut cx, &mut read_buf) {
        Poll::Ready(Ok(())) => {}
        other => return Err(format!("expected Ready(Ok(())), got {other:?}")),
    }
    assert_eq!(read_buf.filled(), b"dy-123");
    Ok(())
}

#[test]
fn response_capture_bytes_mode_derives_wire_preview_without_duplicate_buffer() -> Result<(), String>
{
    let sink = SharedCaptureSink::default();
    let log = LosslessLog::new(Box::new(sink.clone()), BODY_CAPTURE_LIMIT);
    let head = TappedResponseHead {
        status: 200,
        reason: "OK".to_string(),
        headers: Vec::new(),
    };
    let mut capture =
        ResponseCapture::begin(Some(&log), 42, &head, Vec::new(), false).map_err(capture_error)?;
    capture.record(b"hello-world").map_err(capture_error)?;
    assert_eq!(capture.wire_preview().as_deref(), Some("hello-world"));
    assert!(matches!(
        capture.body,
        ResponseBodyCapture::Bytes { ref capture, .. } if capture.bytes == b"hello-world"
    ));
    capture.finish(&head, None).map_err(capture_error)?;
    let events = lossless_events(&sink)?;
    assert_eq!(events.len(), 1);
    Ok(())
}

#[test]
fn body_capture_latches_truncation_after_transient_budget_exhaustion() -> Result<(), String> {
    let budget = CaptureByteBudget::new(CAPTURE_PERMIT_QUANTUM * 2);
    let mut capture = BodyCapture::default();
    let chunk1 = vec![b'a'; CAPTURE_PERMIT_QUANTUM];
    let chunk2 = vec![b'b'; CAPTURE_PERMIT_QUANTUM];
    let chunk3 = vec![b'c'; CAPTURE_PERMIT_QUANTUM];

    // Chunk 1 fits in one quantum.
    capture_body_bytes(&mut capture, &chunk1, BODY_CAPTURE_LIMIT, &budget)?;
    assert_eq!(capture.bytes, chunk1);

    // Exhaust remaining budget so chunk 2 is dropped.
    let held = budget
        .try_reserve(CAPTURE_PERMIT_QUANTUM)
        .ok_or_else(|| "expected remaining quantum".to_string())?;
    capture_body_bytes(&mut capture, &chunk2, BODY_CAPTURE_LIMIT, &budget)?;
    assert_eq!(capture.bytes.len(), CAPTURE_PERMIT_QUANTUM);
    assert_eq!(capture.total_len, CAPTURE_PERMIT_QUANTUM * 2);

    // Release budget before chunk 3; truncation must stay latched (no hole splice).
    drop(held);
    capture_body_bytes(&mut capture, &chunk3, BODY_CAPTURE_LIMIT, &budget)?;
    assert_eq!(capture.bytes, chunk1);
    assert_eq!(capture.total_len, CAPTURE_PERMIT_QUANTUM * 3);

    // Zero-budget first chunk must still produce a truncation marker, never None.
    let zero_budget = CaptureByteBudget::new(0);
    let mut denied = BodyCapture::default();
    denied.record_budgeted(b"secret-payload", BODY_CAPTURE_LIMIT, &zero_budget);
    assert!(denied.bytes.is_empty());
    assert_eq!(denied.total_len, 14);
    assert_eq!(captured_wire_body(&denied).as_deref(), Some("…(14 bytes)"));
    assert!(crate::log::is_truncated_marker("…(14 bytes)"));
    Ok(())
}
