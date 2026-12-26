//! Isolated memory-precision hardening tests for Wave 2.
//!
//! Uses a test-only thread-local counting allocator over `std::alloc::System`
//! so hot-path classifiers prove zero heap allocations alongside bounded
//! broadcast, idle trimming, SSE framing, streaming sanitization, and async
//! log flush/error barriers.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::File;
use std::hint::black_box;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use genesis_wiretap::capture::{LosslessEvent, LosslessLog, RawHeader, split_sse_frames};
use genesis_wiretap::log::{
    WireEvent, WireLog, is_hop_by_hop, is_request_framing, is_sensitive_header,
};
use genesis_wiretap::proxy::{ProxyState, StoredRequest};
use genesis_wiretap::sanitize;
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;

type TestResult = Result<(), Box<dyn Error>>;

struct CountingAlloc;

thread_local! {
    static TRACK_ALLOCS: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
}

fn record_alloc_if_tracking() {
    // Ignore AccessError if TLS is unavailable during thread teardown.
    let _ = TRACK_ALLOCS.try_with(|tracking| {
        if tracking.get() {
            // Ignore AccessError if TLS is unavailable during thread teardown.
            let _ = ALLOC_COUNT.try_with(|count| {
                count.set(count.get().saturating_add(1));
            });
        }
    });
}

// SAFETY: Test-only `GlobalAlloc` delegation wrapper over `std::alloc::System`.
// Every allocation, zeroed allocation, reallocation, and deallocation forwards
// unchanged arguments to `System` while incrementing a thread-local counter
// when enabled on the current test thread.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc_if_tracking();
        // SAFETY: Direct delegation to `std::alloc::System::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Direct delegation to `std::alloc::System::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc_if_tracking();
        // SAFETY: Direct delegation to `std::alloc::System::alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc_if_tracking();
        // SAFETY: Direct delegation to `std::alloc::System::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn count_allocations<R>(operation: impl FnOnce() -> R) -> (R, usize) {
    struct ResetTracking;
    impl Drop for ResetTracking {
        fn drop(&mut self) {
            // Ignore AccessError if TLS is unavailable during thread teardown.
            let _ = TRACK_ALLOCS.try_with(|tracking| tracking.set(false));
        }
    }

    ALLOC_COUNT.with(|count| count.set(0));
    TRACK_ALLOCS.with(|tracking| tracking.set(true));
    let _reset = ResetTracking;
    let output = operation();
    TRACK_ALLOCS.with(|tracking| tracking.set(false));
    let allocations = ALLOC_COUNT.with(Cell::get);
    (output, allocations)
}

static DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let sequence = DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wiretap-mem-hardening-{tag}-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        // Best-effort temp directory cleanup after test exit.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default, Clone)]
struct SharedSink(Arc<Mutex<Vec<u8>>>);

impl SharedSink {
    fn contents(&self) -> io::Result<String> {
        let Ok(bytes) = self.0.lock() else {
            return Err(io::Error::other("test sink lock poisoned"));
        };
        String::from_utf8(bytes.clone()).map_err(io::Error::other)
    }
}

impl Write for SharedSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Ok(mut bytes) = self.0.lock() else {
            return Err(io::Error::other("test sink lock poisoned"));
        };
        bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FaultWriter {
    fail_on_flush: bool,
    write_calls: Arc<AtomicUsize>,
}

impl Write for FaultWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_on_flush {
            Ok(buf.len())
        } else {
            Err(io::Error::from(io::ErrorKind::WriteZero))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.fail_on_flush {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        } else {
            Ok(())
        }
    }
}

#[test]
fn broadcast_zero_subscribers_retains_zero_bytes() -> TestResult {
    const MAX_EVENTS: usize = 256;
    const PAYLOAD_BYTES: usize = 16 * 1024;

    let log = WireLog::new(None)?;
    let payload = "x".repeat(PAYLOAD_BYTES);
    for seq in 0..MAX_EVENTS {
        let event = WireEvent::Note {
            seq: u64::try_from(seq)?,
            t: u64::try_from(seq)?,
            text: payload.clone(),
        };
        log.try_emit(&event)?;
    }

    assert_eq!(log.broadcast_queued_bytes(), 0);
    log.check_health()?;
    Ok(())
}

#[tokio::test]
async fn broadcast_byte_cap_bounds_slow_subscriber_and_reclaims_on_drop() -> TestResult {
    const MAX_CAP_BYTES: usize = 64 * 1024;
    const PAYLOAD_BYTES: usize = 8 * 1024;
    const MAX_EMIT_EVENTS: usize = 64;
    const MAX_DRAIN_ITERS: usize = MAX_EMIT_EVENTS + 8;
    const MAX_RECLAIM_EVENTS: usize = 4;

    let log = WireLog::with_broadcast_byte_cap(None, MAX_CAP_BYTES)?;
    let mut feed = log.subscribe();

    let payload = "b".repeat(PAYLOAD_BYTES);
    for seq in 0..MAX_EMIT_EVENTS {
        let event = WireEvent::Note {
            seq: u64::try_from(seq)?,
            t: u64::try_from(seq)?,
            text: format!("seq-{seq}-{payload}"),
        };
        log.try_emit(&event)?;
    }

    let queued = log.broadcast_queued_bytes();
    assert!(
        queued > 0 && queued <= MAX_CAP_BYTES,
        "expected queued bytes in 1..={MAX_CAP_BYTES}, got {queued}"
    );

    let mut saw_lagged = false;
    let mut last_seen: Option<String> = None;
    for _ in 0..MAX_DRAIN_ITERS {
        match feed.recv().await {
            Ok(line) => {
                let parsed: WireEvent = serde_json::from_str(&line)?;
                if let WireEvent::Note { text, .. } = parsed {
                    last_seen = Some(text);
                }
                if feed.is_empty() {
                    break;
                }
            }
            Err(RecvError::Lagged(skipped)) => {
                assert!(skipped > 0);
                saw_lagged = true;
            }
            Err(RecvError::Closed) => {
                return Err("broadcast feed closed unexpectedly".into());
            }
        }
    }

    assert!(saw_lagged, "slow subscriber must observe RecvError::Lagged");
    let expected_prefix = format!("seq-{}-", MAX_EMIT_EVENTS - 1);
    assert!(
        last_seen
            .as_deref()
            .is_some_and(|text| text.starts_with(&expected_prefix)),
        "expected subscriber to resume through latest event {expected_prefix}, got {last_seen:?}"
    );

    for offset in 0..MAX_RECLAIM_EVENTS {
        let seq = u64::try_from(MAX_EMIT_EVENTS + offset)?;
        let event = WireEvent::Note {
            seq,
            t: seq,
            text: payload.clone(),
        };
        log.try_emit(&event)?;
    }
    assert!(log.broadcast_queued_bytes() > 0);

    drop(feed);
    assert_eq!(log.broadcast_queued_bytes(), 0);
    Ok(())
}

#[test]
fn trim_idle_reclaims_peak_capacity() -> TestResult {
    const MAX_LOG_BURST: usize = 32;
    const LOG_PAYLOAD_BYTES: usize = 4 * 1024;
    const MAX_RECENTS_BURST: usize = 513;

    // `crate::inspect::Capture` is crate-private; its `Capture::trim_idle()`
    // counterpart is exercised in `service::worker_and_hash_tests`.
    let log = Arc::new(WireLog::with_broadcast_byte_cap(None, 256 * 1024)?);
    let feed = log.subscribe();
    let payload = "t".repeat(LOG_PAYLOAD_BYTES);
    for seq in 0..MAX_LOG_BURST {
        let event = WireEvent::Note {
            seq: u64::try_from(seq)?,
            t: u64::try_from(seq)?,
            text: payload.clone(),
        };
        log.try_emit(&event)?;
    }
    assert!(log.broadcast_queued_bytes() > 0);
    drop(feed);
    log.trim_idle();
    assert_eq!(log.broadcast_queued_bytes(), 0);
    log.check_health()?;

    let mut fresh_feed = log.subscribe();
    log.try_emit(&WireEvent::Note {
        seq: u64::try_from(MAX_LOG_BURST)?,
        t: 0,
        text: "after-trim".to_string(),
    })?;
    let delivered = fresh_feed.try_recv()?;
    assert!(delivered.contains("after-trim"));
    drop(fresh_feed);

    let state = ProxyState::new("http://127.0.0.1:1".to_string(), Arc::clone(&log), None)
        .map_err(io::Error::other)?;
    let peak_recents_capacity = {
        let Ok(mut recents) = state.recents.lock() else {
            return Err("proxy recents lock poisoned".into());
        };
        for id in 0..MAX_RECENTS_BURST {
            recents.push_back((
                u64::try_from(id)?,
                StoredRequest {
                    method: "GET".to_string(),
                    path_query: "/health".to_string(),
                    headers: BTreeMap::new(),
                    body: Vec::new().into(),
                },
            ));
        }
        recents.clear();
        recents.capacity()
    };
    assert!(peak_recents_capacity >= MAX_RECENTS_BURST);

    state.trim_idle();

    let (after_len, after_capacity) = {
        let Ok(recents) = state.recents.lock() else {
            return Err("proxy recents lock poisoned".into());
        };
        (recents.len(), recents.capacity())
    };
    assert_eq!(after_len, 0);
    assert!(
        after_capacity < peak_recents_capacity,
        "expected ProxyState::trim_idle to shrink recents capacity below {peak_recents_capacity}, got {after_capacity}"
    );
    Ok(())
}

#[test]
fn sse_split_scales_linearly_on_large_chunked_payload() -> TestResult {
    const MAX_LF_FRAMES: usize = 4_096;
    const MAX_CRLF_FRAMES: usize = 512;

    let mut payload = Vec::with_capacity(MAX_LF_FRAMES * 64 + 32);
    for index in 0..MAX_LF_FRAMES {
        write!(
            &mut payload,
            "event: message\ndata: frame-{index}-payload-0123456789\n\n"
        )?;
    }
    let trailing = b"data: trailing-partial";
    payload.extend_from_slice(trailing);

    let started = Instant::now();
    let (frames, rest) = split_sse_frames(&payload);
    let elapsed = started.elapsed();

    assert_eq!(frames.len(), MAX_LF_FRAMES);
    assert_eq!(
        frames.first().map(Vec::as_slice),
        Some(b"event: message\ndata: frame-0-payload-0123456789\n\n".as_slice())
    );
    assert_eq!(
        frames.last().map(Vec::as_slice),
        Some(
            format!(
                "event: message\ndata: frame-{}-payload-0123456789\n\n",
                MAX_LF_FRAMES - 1
            )
            .as_bytes()
        )
    );
    assert_eq!(rest.as_slice(), trailing);
    assert!(
        elapsed < Duration::from_secs(2),
        "split_sse_frames took {elapsed:?} for {MAX_LF_FRAMES} frames"
    );

    let mut crlf_payload = Vec::with_capacity(MAX_CRLF_FRAMES * 32);
    for index in 0..MAX_CRLF_FRAMES {
        write!(&mut crlf_payload, "data: crlf-{index}\r\n\r\n")?;
    }
    let (crlf_frames, crlf_rest) = split_sse_frames(&crlf_payload);
    assert_eq!(crlf_frames.len(), MAX_CRLF_FRAMES);
    assert!(crlf_rest.is_empty());
    Ok(())
}

#[test]
fn is_sensitive_header_and_framing_are_zero_alloc() -> TestResult {
    const SENSITIVE_HEADERS: [&str; 38] = [
        "x-genesis-lease",
        "X-Genesis-Lease",
        "X-GENESIS-LEASE",
        "api-key",
        "API-KEY",
        "authorization",
        "Authorization",
        "proxy-authorization",
        "Proxy-Authorization",
        "x-access-token",
        "X-Access-Token",
        "x-amz-security-token",
        "X-Amz-Security-Token",
        "x-api-key",
        "X-Api-Key",
        "x-auth-token",
        "X-Auth-Token",
        "x-goog-api-key",
        "X-Goog-Api-Key",
        "cookie",
        "Cookie",
        "set-cookie",
        "Set-Cookie",
        "ApiKey",
        "XApiKey",
        "X-Password",
        "X-Refresh-Token",
        "X-Secret-Key",
        "X-Session",
        "X-Session-Id",
        "X-Session-Key",
        "X-Session-Token",
        "Ocp-Apim-Subscription-Key",
        "X-Functions-Key",
        "X-Ms-Master-Key",
        "X-Auth-Key",
        "X-Private-Key",
        "Cf-Access-Jwt-Assertion",
    ];
    const NON_SENSITIVE_HEADERS: [&str; 14] = [
        "content-type",
        "Content-Type",
        "Accept",
        "User-Agent",
        "X-Request-Id",
        "X-Author",
        "X-Session-Affinity",
        "X-Token-Count",
        "Idempotency-Key",
        "Sec-WebSocket-Key",
        "Surrogate-Key",
        "Cache-Control",
        "Host",
        "",
    ];
    const HOP_BY_HOP_HEADERS: [&str; 16] = [
        "connection",
        "Connection",
        "proxy-connection",
        "Proxy-Connection",
        "keep-alive",
        "Keep-Alive",
        "transfer-encoding",
        "Transfer-Encoding",
        "te",
        "TE",
        "trailer",
        "Trailer",
        "upgrade",
        "Upgrade",
        "content-length",
        "Content-Length",
    ];
    const FORWARDABLE_HEADERS: [&str; 4] = ["host", "content-type", "x-genesis-lease", "accept"];
    const FRAMING_HEADERS: [&str; 8] = [
        "host",
        "Host",
        "content-length",
        "Content-Length",
        "connection",
        "Connection",
        "transfer-encoding",
        "Transfer-Encoding",
    ];
    const NON_FRAMING_HEADERS: [&str; 6] = [
        "te",
        "trailer",
        "upgrade",
        "keep-alive",
        "proxy-connection",
        "content-type",
    ];

    // Prove the counting allocator records real heap allocations before asserting zero.
    let (canary, canary_allocs) = count_allocations(|| black_box(String::from("alloc-canary")));
    assert_eq!(canary, "alloc-canary");
    assert!(
        canary_allocs >= 1,
        "counting allocator failed to observe a heap allocation"
    );

    let (sensitive_ok, sensitive_allocs) = count_allocations(|| {
        let mut all_matched = true;
        for header in SENSITIVE_HEADERS {
            if !is_sensitive_header(black_box(header)) {
                all_matched = false;
            }
        }
        for header in NON_SENSITIVE_HEADERS {
            if is_sensitive_header(black_box(header)) {
                all_matched = false;
            }
        }
        all_matched
    });
    assert!(
        sensitive_ok,
        "is_sensitive_header parity mismatch across header matrix"
    );
    assert_eq!(
        sensitive_allocs, 0,
        "is_sensitive_header allocated {sensitive_allocs} times"
    );

    let (hop_ok, hop_allocs) = count_allocations(|| {
        let mut all_matched = true;
        for header in HOP_BY_HOP_HEADERS {
            if !is_hop_by_hop(black_box(header)) {
                all_matched = false;
            }
        }
        for header in FORWARDABLE_HEADERS {
            if is_hop_by_hop(black_box(header)) {
                all_matched = false;
            }
        }
        all_matched
    });
    assert!(hop_ok, "is_hop_by_hop parity mismatch across header matrix");
    assert_eq!(hop_allocs, 0, "is_hop_by_hop allocated {hop_allocs} times");

    let (framing_ok, framing_allocs) = count_allocations(|| {
        let mut all_matched = true;
        for header in FRAMING_HEADERS {
            if !is_request_framing(black_box(header)) {
                all_matched = false;
            }
        }
        for header in NON_FRAMING_HEADERS {
            if is_request_framing(black_box(header)) {
                all_matched = false;
            }
        }
        all_matched
    });
    assert!(
        framing_ok,
        "is_request_framing parity mismatch across header matrix"
    );
    assert_eq!(
        framing_allocs, 0,
        "is_request_framing allocated {framing_allocs} times"
    );
    Ok(())
}

#[test]
fn streaming_sanitize_preserves_parity_and_rejects_oversized_line() -> TestResult {
    const OVERSIZED_EVENT_BYTES: u64 = 96 * 1024 * 1024 + 1;
    const SECRET_CANARIES: [&str; 4] = [
        "header-secret-canary",
        "cookie-secret-canary",
        "lease-secret-canary",
        "query-secret-canary",
    ];

    let directory = TestDir::new("sanitize")?;
    let capture_path = directory.join("raw.jsonl");
    let output_path = directory.join("sanitized.jsonl");
    let receipt_path = directory.join("receipt.json");

    let fixture = include_str!("../assets/fixtures/capture.jsonl");
    let secret_event = json!({
        "ev": "request",
        "seq": 8,
        "t": 500,
        "id": 4,
        "method": "POST",
        "path": "/v1/items?token=query-secret-canary",
        "headers": {
            "Authorization": "Bearer header-secret-canary",
            "Cookie": "sid=cookie-secret-canary",
            "X-Genesis-Lease": "lease-secret-canary"
        },
        "body": "{\"ok\":true}",
        "side": "client"
    });
    let mut raw = String::from(fixture);
    if !raw.ends_with('\n') {
        raw.push('\n');
    }
    raw.push_str(&secret_event.to_string());
    raw.push('\n');
    let expected_events = u64::try_from(raw.lines().count())?;
    std::fs::write(&capture_path, &raw)?;

    let report = sanitize::run(&json!({
        "capture": capture_path,
        "output": output_path,
        "receipt": receipt_path
    }))?;
    assert_eq!(report.receipt.events.read, expected_events);
    assert_eq!(report.receipt.events.written, expected_events);
    assert!(report.receipt.source.reverified_unchanged);
    assert!(report.receipt.redactions.total >= 4);
    assert_eq!(std::fs::read_to_string(&capture_path)?, raw);

    let sanitized_text = std::fs::read_to_string(&output_path)?;
    let receipt_text = std::fs::read_to_string(&receipt_path)?;
    let parsed_lines: Vec<WireEvent> = sanitized_text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(u64::try_from(parsed_lines.len())?, expected_events);

    let mut clean_canaries = 0usize;
    for canary in SECRET_CANARIES {
        assert!(!sanitized_text.contains(canary));
        assert!(!receipt_text.contains(canary));
        clean_canaries += 1;
    }
    assert_eq!(clean_canaries, SECRET_CANARIES.len());

    let oversized_capture = directory.join("oversized.jsonl");
    let oversized_output = directory.join("oversized-out.jsonl");
    let oversized_receipt = directory.join("oversized-receipt.json");
    File::create(&oversized_capture)?.set_len(OVERSIZED_EVENT_BYTES)?;

    let error = sanitize::run(&json!({
        "capture": oversized_capture,
        "output": oversized_output,
        "receipt": oversized_receipt
    }))
    .err()
    .ok_or("oversized capture line must be rejected")?;
    assert!(
        error.to_string().contains("capture event exceeds"),
        "unexpected oversized-line error: {error}"
    );
    assert!(!oversized_output.exists());
    assert!(!oversized_receipt.exists());
    Ok(())
}

#[test]
fn async_wire_log_and_lossless_log_flush_and_error_barrier_parity() -> TestResult {
    const MAX_WIRE_EVENTS: usize = 64;
    const FAULT_CASES: [(bool, io::ErrorKind); 2] = [
        (false, io::ErrorKind::WriteZero),
        (true, io::ErrorKind::BrokenPipe),
    ];

    let directory = TestDir::new("flush-barrier")?;
    let wire_path = directory.join("wire.jsonl");
    let wire_path_str = wire_path.to_str().ok_or("wire path is not UTF-8")?;
    let wire_log = WireLog::new(Some(wire_path_str))?;
    for seq in 0..MAX_WIRE_EVENTS {
        wire_log.try_emit(&WireEvent::Note {
            seq: u64::try_from(seq)?,
            t: u64::try_from(seq)?,
            text: format!("wire-{seq}"),
        })?;
    }
    wire_log.flush_barrier()?;
    wire_log.check_health()?;

    let persisted = std::fs::read_to_string(&wire_path)?;
    let events: Vec<WireEvent> = persisted
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(events.len(), MAX_WIRE_EVENTS);

    let sink = SharedSink::default();
    let lossless = LosslessLog::new_async(Box::new(sink.clone()), 1024);
    let exchange = lossless.next_exchange();
    lossless.request(
        exchange,
        "GET",
        "/health",
        "HTTP/1.1",
        vec![RawHeader::new("Accept", "application/json")],
        b"",
        0,
    )?;
    lossless.response(exchange, 200, "OK", vec![], b"{\"ok\":true}", 11)?;
    lossless.note("async-barrier-ok")?;
    lossless.flush_barrier()?;
    lossless.check_health()?;

    let lossless_lines: Vec<LosslessEvent> = sink
        .contents()?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(lossless_lines.len(), 3);

    let mut fault_cases_verified = 0usize;
    for (fail_on_flush, expected_kind) in FAULT_CASES {
        let write_calls = Arc::new(AtomicUsize::new(0));
        let faulty = LosslessLog::new_async(
            Box::new(FaultWriter {
                fail_on_flush,
                write_calls: Arc::clone(&write_calls),
            }),
            1024,
        );
        if let Err(error) = faulty.note("trigger-fault") {
            assert_eq!(error.kind(), expected_kind);
        }
        let barrier_err = faulty
            .flush_barrier()
            .err()
            .ok_or("flush_barrier must surface the injected writer error")?;
        assert_eq!(barrier_err.kind(), expected_kind);
        let health_err = faulty
            .check_health()
            .err()
            .ok_or("check_health must surface the latched writer error")?;
        assert_eq!(health_err.kind(), expected_kind);

        let writes_after_fault = write_calls.load(Ordering::SeqCst);
        let followup_err = faulty
            .note("must-fail-closed")
            .err()
            .ok_or("follow-up write after writer failure must fail closed")?;
        assert_eq!(followup_err.kind(), expected_kind);
        assert_eq!(write_calls.load(Ordering::SeqCst), writes_after_fault);
        fault_cases_verified += 1;
    }
    assert_eq!(fault_cases_verified, FAULT_CASES.len());
    Ok(())
}

#[test]
fn sse_frame_buffer_is_linear_and_shrinks_pending_below_64kib() -> TestResult {
    use genesis_wiretap::intercept::SseFrameBuffer;
    use std::time::{Duration, Instant};

    const CHUNKS: usize = 4_096;
    const CHUNK_LEN: usize = 64;
    const FLOOR_BYTES: usize = 64 * 1024;
    const MAX_FRAME_BYTES: usize = 512 * 1024;

    let mut buffer = SseFrameBuffer::new(MAX_FRAME_BYTES);
    let chunk = vec![b'a'; CHUNK_LEN];
    let mut frames = 0usize;
    let started = Instant::now();
    for _ in 0..CHUNKS {
        buffer.push_chunk(&chunk, |_frame, _truncated| {
            frames += 1;
            Ok(())
        })?;
    }
    buffer.push_chunk(b"\n\n", |frame, truncated| {
        assert!(!truncated);
        assert_eq!(frame.len(), CHUNKS * CHUNK_LEN + 2);
        frames += 1;
        Ok(())
    })?;
    buffer.finish(|_frame| {
        frames += 1;
        Ok(())
    })?;
    let elapsed = started.elapsed();

    assert_eq!(frames, 1);
    assert!(
        elapsed < Duration::from_secs(2),
        "incremental SSE cursor scan must remain linear (elapsed={elapsed:?})"
    );
    buffer.trim_idle();
    assert!(
        buffer.pending_capacity() <= FLOOR_BYTES,
        "pending SSE buffer capacity {} exceeded 64 KiB floor after trim_idle",
        buffer.pending_capacity()
    );
    Ok(())
}

#[test]
fn intercept_global_inflight_byte_budget_bounds_and_releases() -> TestResult {
    use genesis_wiretap::intercept::{CaptureByteBudget, MAX_INFLIGHT_CAPTURE_BYTES};

    assert_eq!(MAX_INFLIGHT_CAPTURE_BYTES, 128 * 1024 * 1024);
    let budget = CaptureByteBudget::new(256 * 1024);
    assert_eq!(budget.max_bytes(), 256 * 1024);
    assert_eq!(budget.available_bytes(), 256 * 1024);

    let first = budget
        .try_reserve(128 * 1024)
        .ok_or("first 128 KiB reservation should succeed")?;
    let second = budget
        .try_reserve(128 * 1024)
        .ok_or("second 128 KiB reservation should succeed")?;
    assert_eq!(budget.available_bytes(), 0);
    assert!(
        budget.try_reserve(1).is_none(),
        "reservation beyond global byte budget must be refused"
    );

    drop(first);
    assert_eq!(budget.available_bytes(), 128 * 1024);
    drop(second);
    assert_eq!(budget.available_bytes(), 256 * 1024);
    Ok(())
}
