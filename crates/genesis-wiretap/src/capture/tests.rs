use super::*;

#[test]
fn serialization_failure_blocks_later_records() -> io::Result<()> {
    let sink = SharedSink::default();
    let log = LosslessLog::new(Box::new(sink.clone()), 128);
    let error = log.emit(|_, _| std::collections::BTreeMap::from([((1, 2), 0)]));
    assert!(error.is_err_and(|e| e.kind() == io::ErrorKind::InvalidData));
    assert!(log.check_health().is_err());
    assert!(log.note("cannot resume").is_err());
    assert!(sink.contents()?.is_empty());
    Ok(())
}

#[test]
fn every_record_checks_partial_write_and_flush() -> io::Result<()> {
    struct Fault {
        flush: bool,
        bytes: SharedSink,
    }
    impl Write for Fault {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.flush {
                return self.bytes.write(bytes);
            }
            if self.bytes.contents()?.is_empty() {
                return self.bytes.write(&bytes[..1]);
            }
            Err(io::ErrorKind::WriteZero.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    type Emit = fn(&LosslessLog) -> io::Result<()>;
    let cases: [Emit; 7] = [
        |log| log.request(0, "GET", "/", "HTTP/1.1", vec![], b"", 0),
        |log| log.response(0, 200, "OK", vec![], b"", 0),
        |log| log.response_head(0, 200, "OK", vec![], StreamKind::Sse),
        |log| log.stream_frame(0, StreamKind::Sse, 0, b"x"),
        |log| log.stream_end(0, StreamKind::Sse, 1),
        |log| log.exchange_failed(0, "failure"),
        |log| log.note("note"),
    ];
    let good = SharedSink::default();
    let log = LosslessLog::new(Box::new(good.clone()), 128);
    for emit in cases {
        emit(&log)?;
        for (flush, kind) in [
            (false, io::ErrorKind::WriteZero),
            (true, io::ErrorKind::BrokenPipe),
        ] {
            let bytes = SharedSink::default();
            let bad = LosslessLog::new(
                Box::new(Fault {
                    flush,
                    bytes: bytes.clone(),
                }),
                128,
            );
            assert!(emit(&bad).is_err_and(|error| error.kind() == kind));
            let after = bytes.contents()?;
            assert!(!after.is_empty());
            assert!(bad.check_health().is_err_and(|error| error.kind() == kind));
            assert!(bad.note("later").is_err());
            assert_eq!(bytes.contents()?, after);
        }
    }
    log.check_health()?;
    let out = good.contents()?;
    assert_eq!(out.lines().count(), cases.len());
    for line in out.lines() {
        serde_json::from_str::<LosslessEvent>(line)?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn lossless_replacement_is_owner_only() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!("wt-lossless-{}", std::process::id()));
    let mut file = std::fs::File::create_new(&path)?;
    file.write_all(b"old")?;
    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    let log = LosslessLog::create(&path.to_string_lossy(), 1024).map_err(std::io::Error::other)?;
    let metadata = file.metadata()?;
    log.note("persisted")?;
    drop(log);
    let content = std::fs::read(&path)?;
    std::fs::remove_file(path)?;
    let event: LosslessEvent = serde_json::from_slice(&content)?;
    assert!(
        matches!(event, LosslessEvent::Note { schema, seq: 0, text, .. } if schema == LOSSLESS_SCHEMA_V1 && text == "persisted")
    );
    assert_eq!(metadata.len(), 0);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    Ok(())
}

#[test]
fn headers_keep_case_order_and_duplicates() -> io::Result<()> {
    let headers = vec![
        RawHeader::new("Content-Type", "application/json"),
        RawHeader::new("Set-Cookie", "a=1"),
        RawHeader::new("set-cookie", "b=2"),
        RawHeader::with_value_bytes("X-Trace-ID", &[b'a', 0xff]),
    ];
    // Serialize/deserialize a Request event and confirm exact fidelity.
    let event = LosslessEvent::Request {
        schema: LOSSLESS_SCHEMA_V1.to_string(),
        seq: 0,
        mono_us: 0,
        exchange: 0,
        method: "GET".to_string(),
        target: "/x".to_string(),
        http_version: "HTTP/1.1".to_string(),
        headers: headers.clone(),
        body: CaptureBody::Empty,
    };
    let line = serde_json::to_string(&event)?;
    let back: LosslessEvent = serde_json::from_str(&line)?;
    let LosslessEvent::Request { headers: got, .. } = back else {
        return Err(io::Error::other("expected a request"));
    };
    // Order preserved, both Set-Cookie kept, original case intact.
    assert_eq!(got, headers);
    assert_eq!(got[1].name, "Set-Cookie");
    assert_eq!(got[2].name, "set-cookie");
    assert_eq!(got[3].value_base64.as_deref(), Some("Yf8="));
    Ok(())
}

#[test]
fn raw_header_value_base64_is_additive_and_legacy_compatible() -> Result<(), String> {
    let legacy: RawHeader = serde_json::from_str(r#"{"name":"X-Legacy","value":"ok"}"#)
        .map_err(|error| error.to_string())?;
    assert_eq!(legacy, RawHeader::new("X-Legacy", "ok"));
    let raw = RawHeader::with_value_bytes("X-Binary", &[b'a', 0xff]);
    assert_eq!(raw.value_base64.as_deref(), Some("Yf8="));
    assert_eq!(raw.value, "a\u{fffd}");
    Ok(())
}

#[test]
fn body_encoding_is_lossless_and_explicit() -> io::Result<()> {
    assert_eq!(CaptureBody::encode(b"", 1024), CaptureBody::Empty);
    assert_eq!(
        CaptureBody::encode(b"{\"ok\":true}", 1024),
        CaptureBody::Text {
            text: "{\"ok\":true}".to_string()
        }
    );
    // Binary → base64 with true length.
    let binary = [0xff, 0xfe, 0x00, 0x01];
    match CaptureBody::encode(&binary, 1024) {
        CaptureBody::Base64 { base64, len } => {
            assert_eq!(len, 4);
            assert_eq!(
                base64::engine::general_purpose::STANDARD
                    .decode(base64)
                    .map_err(io::Error::other)?,
                binary
            );
        }
        other => return Err(io::Error::other(format!("expected base64, got {other:?}"))),
    }
    // Oversized → explicit truncation with the original length.
    match CaptureBody::encode(&[b'x'; 100], 10) {
        CaptureBody::Truncated {
            kept, original_len, ..
        } => {
            assert_eq!(kept, 10);
            assert_eq!(original_len, 100);
        }
        other => {
            return Err(io::Error::other(format!(
                "expected truncated, got {other:?}"
            )));
        }
    }
    // A prefix shorter than the true length is truncated even under a
    // generous cap — the streaming producer's case.
    match CaptureBody::from_prefix(&[b'x'; 10], 5000, 1024) {
        CaptureBody::Truncated {
            kept, original_len, ..
        } => {
            assert_eq!(kept, 10);
            assert_eq!(original_len, 5000);
        }
        other => {
            return Err(io::Error::other(format!(
                "expected truncated from prefix, got {other:?}"
            )));
        }
    }
    Ok(())
}

#[test]
fn sse_frames_split_on_event_boundary() {
    let buffer = b"event: message\ndata: one\n\ndata: two\n\ndata: partial";
    let (frames, rest) = split_sse_frames(buffer);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0], b"event: message\ndata: one\n\n");
    assert_eq!(frames[1], b"data: two\n\n");
    assert_eq!(rest, b"data: partial");
}

#[test]
fn find_sse_frame_end_handles_lf_crlf_split_chunks_and_bounds() {
    let buffer = b"data: one\r\n\r\ndata: two\n\ndata: mixed\r\n\ntrail";
    assert_eq!(find_sse_frame_end(buffer, 0), Some((13, 13)));
    assert_eq!(&buffer[0..13], b"data: one\r\n\r\n");
    assert_eq!(find_sse_frame_end(buffer, 13), Some((24, 24)));
    assert_eq!(&buffer[13..24], b"data: two\n\n");
    assert_eq!(find_sse_frame_end(buffer, 24), Some((38, 38)));
    assert_eq!(&buffer[24..38], b"data: mixed\r\n\n");
    assert_eq!(find_sse_frame_end(buffer, 38), None);
    assert_eq!(find_sse_frame_end(buffer, buffer.len()), None);
    assert_eq!(find_sse_frame_end(buffer, usize::MAX), None);

    // Incremental scanning across a split CRLF boundary backs up by 3 bytes.
    let mut pending = b"data: split\r\n".to_vec();
    assert_eq!(find_sse_frame_end(&pending, 0), None);
    let prev_len = pending.len();
    pending.extend_from_slice(b"\r\ndata: next");
    let scan_from = prev_len.saturating_sub(3);
    assert_eq!(find_sse_frame_end(&pending, scan_from), Some((15, 15)));
    assert_eq!(&pending[..15], b"data: split\r\n\r\n");
}

#[test]
fn async_lossless_log_flushes_on_barrier_and_fails_closed_on_error() -> io::Result<()> {
    const BURST_EVENTS: u64 = 16;
    let sink = SharedSink::default();
    let log = LosslessLog::new_async(Box::new(sink.clone()), DEFAULT_MAX_BODY_BYTES);
    for index in 0..BURST_EVENTS {
        log.note(&format!("async-{index}"))?;
    }
    log.flush_barrier()?;
    let out = sink.contents()?;
    assert_eq!(out.lines().count(), BURST_EVENTS as usize);
    drop(log);

    struct AsyncFault {
        bytes: SharedSink,
    }
    impl Write for AsyncFault {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.bytes.contents()?.is_empty() {
                return self.bytes.write(&bytes[..1]);
            }
            Err(io::ErrorKind::WriteZero.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let fault_bytes = SharedSink::default();
    let bad = LosslessLog::new_async(
        Box::new(AsyncFault {
            bytes: fault_bytes.clone(),
        }),
        128,
    );
    bad.note("first")?;
    let barrier = bad.flush_barrier();
    assert!(barrier.is_err_and(|error| error.kind() == io::ErrorKind::WriteZero));
    assert!(
        bad.check_health()
            .is_err_and(|error| error.kind() == io::ErrorKind::WriteZero)
    );
    let snapshot = fault_bytes.contents()?;
    assert!(!snapshot.is_empty());
    assert!(bad.note("after-failure").is_err());
    drop(bad);
    assert_eq!(fault_bytes.contents()?, snapshot);
    Ok(())
}

#[test]
fn writer_assigns_monotonic_seq_and_exchange() -> io::Result<()> {
    let sink = SharedSink::default();
    let log = LosslessLog::new(Box::new(sink.clone()), DEFAULT_MAX_BODY_BYTES);
    let ex = log.next_exchange();
    log.request(ex, "GET", "/a", "HTTP/1.1", vec![], b"", 0)?;
    log.response(ex, 200, "OK", vec![], b"hi", 2)?;
    let out = sink.contents()?;
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"kind\":\"request\""));
    assert!(lines[0].contains("\"seq\":0"));
    assert!(lines[1].contains("\"kind\":\"response\""));
    assert!(lines[1].contains("\"seq\":1"));
    assert!(lines[1].contains("\"exchange\":0"));
    Ok(())
}

#[test]
fn failed_exchange_writes_a_terminal_marker() -> io::Result<()> {
    let sink = SharedSink::default();
    let log = LosslessLog::new(Box::new(sink.clone()), DEFAULT_MAX_BODY_BYTES);
    let ex = log.next_exchange();
    log.request(ex, "POST", "/x", "HTTP/1.1", vec![], b"", 0)?;
    log.exchange_failed(ex, "upstream request failed: connection reset")?;
    let lines: Vec<String> = sink.contents()?.lines().map(str::to_string).collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[1].contains("\"kind\":\"exchange_failed\""));
    assert!(lines[1].contains("connection reset"));
    assert!(lines[1].contains("\"exchange\":0"));
    Ok(())
}

#[test]
fn streamed_response_records_head_frames_and_end_in_order() -> io::Result<()> {
    let sink = SharedSink::default();
    let log = LosslessLog::new(Box::new(sink.clone()), DEFAULT_MAX_BODY_BYTES);
    let ex = log.next_exchange();
    log.response_head(ex, 200, "OK", vec![], StreamKind::Sse)?;
    log.stream_frame(ex, StreamKind::Sse, 0, b"data: one\n\n")?;
    log.stream_frame(ex, StreamKind::Sse, 1, b"data: two\n\n")?;
    log.stream_end(ex, StreamKind::Sse, 2)?;
    let out = sink.contents()?;
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[0].contains("\"kind\":\"response_head\""));
    assert!(lines[1].contains("\"kind\":\"stream_frame\"") && lines[1].contains("\"index\":0"));
    assert!(lines[2].contains("\"index\":1"));
    assert!(lines[3].contains("\"kind\":\"stream_end\"") && lines[3].contains("\"frames\":2"));
    Ok(())
}

#[test]
fn async_lossless_writer_drop_never_flushes_after_sink_failure() -> io::Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailOnceThenCount {
        calls: Arc<AtomicUsize>,
        writes_after_fail: Arc<AtomicUsize>,
    }
    impl Write for FailOnceThenCount {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected write fail",
                ));
            }
            self.writes_after_fail
                .fetch_add(buf.len(), Ordering::SeqCst);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let writes_after_fail = Arc::new(AtomicUsize::new(0));
    let log = LosslessLog::new_async(
        Box::new(FailOnceThenCount {
            calls: Arc::clone(&calls),
            writes_after_fail: Arc::clone(&writes_after_fail),
        }),
        DEFAULT_MAX_BODY_BYTES,
    );
    log.note("first")?;
    let flushed = log.flush_barrier();
    assert!(flushed.is_err());
    // Dropping the async writer runs BufWriter::drop; HealthCheckedWriter
    // must block any buffered bytes from reaching the failed sink.
    drop(log);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(writes_after_fail.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn async_lossless_writer_retries_eintr_without_latching_failure() -> io::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct InterruptedOnce {
        interrupted_write: AtomicBool,
        sink: SharedSink,
    }
    impl Write for InterruptedOnce {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.interrupted_write.swap(true, Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            self.sink.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.sink.flush()
        }
    }

    let sink = SharedSink::default();
    let log = LosslessLog::new_async(
        Box::new(InterruptedOnce {
            interrupted_write: AtomicBool::new(false),
            sink: sink.clone(),
        }),
        DEFAULT_MAX_BODY_BYTES,
    );
    log.note("after-eintr")?;
    log.flush_barrier()?;
    log.check_health()?;
    drop(log);
    let out = sink.contents()?;
    assert!(out.contains("after-eintr"), "{out}");
    Ok(())
}

// A sink that keeps written bytes for assertions, shareable across the
// boxed writer and the test.
#[derive(Default, Clone)]
struct SharedSink(std::sync::Arc<Mutex<Vec<u8>>>);
impl SharedSink {
    fn contents(&self) -> io::Result<String> {
        let bytes = self
            .0
            .lock()
            .map_err(|error| io::Error::other(format!("test sink poisoned: {error}")))?;
        String::from_utf8(bytes.clone()).map_err(io::Error::other)
    }
}
impl Write for SharedSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|error| io::Error::other(format!("test sink poisoned: {error}")))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
