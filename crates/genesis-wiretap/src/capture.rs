//! Lossless capture schema for the API Harness tap layer.
//!
//! The shared `WireEvent` log is bounded by design — headers folded to a
//! sorted single-valued map, bodies truncated, streams recorded as scattered
//! notes. That is fine for a live console but lossy for a replay corpus,
//! where the log must be the source of truth (see GitHub #5, #6, and the
//! Genesis API Harness spec).
//!
//! This module defines a separate, versioned lossless format: request and
//! response heads with headers preserved in order and duplicates. Request name
//! case is preserved verbatim. Intercept response name case, line order, and
//! accepted value octets come from its bounded plaintext HTTP/1 response-head
//! tap before Hyper normalizes semantic framing; `value_base64` is authoritative
//! for non-sensitive value bytes. Bodies retain text verbatim or binary base64,
//! with truncation explicit, and streaming responses are first-class ordered
//! frames on a monotonic per-capture wire clock. It is additive and
//! producer-agnostic; the intercept mode is the first producer.

use std::io::{self, BufWriter, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::log::{CaptureHealth, capture_file};

/// Wire schema identifier for the lossless capture log.
pub const LOSSLESS_SCHEMA_V1: &str = "ai.tempext.wiretap.capture.lossless/v1";

/// Default ceiling on a captured body before it is marked truncated. High and
/// explicit rather than silent: a replay corpus needs full bodies, but memory
/// is still bounded. Callers may raise it.
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// One header line preserved exactly: original name case, position, and
/// duplicates are all significant to a byte-level comparator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawHeader {
    pub name: String,
    pub value: String,
    /// Authoritative accepted value octets for a non-sensitive header.  Older
    /// captures omit this field and remain valid through the serde default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_base64: Option<String>,
}

impl RawHeader {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            value_base64: None,
        }
    }

    pub fn with_value_bytes(name: impl Into<String>, bytes: &[u8]) -> Self {
        Self {
            name: name.into(),
            value: String::from_utf8_lossy(bytes).into_owned(),
            value_base64: Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
        }
    }
}

/// A captured body at full fidelity. Text is stored verbatim when the bytes
/// are valid UTF-8; otherwise base64. Truncation is explicit and carries the
/// original length, never silent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "encoding", rename_all = "snake_case")]
pub enum CaptureBody {
    Empty,
    Text {
        text: String,
    },
    Base64 {
        base64: String,
        len: usize,
    },
    /// The body exceeded the configured ceiling; `prefix` is what was kept.
    Truncated {
        base64: String,
        kept: usize,
        original_len: usize,
    },
}

impl CaptureBody {
    /// Encode captured bytes, keeping at most `max_bytes` (a larger body is
    /// marked truncated with its true length).
    pub fn encode(bytes: &[u8], max_bytes: usize) -> CaptureBody {
        Self::from_prefix(bytes, bytes.len(), max_bytes)
    }

    /// Encode from a possibly-already-capped `prefix` plus the body's TRUE
    /// total length. When `total_len` exceeds what the prefix holds (or the
    /// cap), the result is explicitly `Truncated` carrying `original_len` —
    /// so a producer that streams and stops buffering at a ceiling still
    /// records truncation honestly rather than as a complete body.
    pub fn from_prefix(prefix: &[u8], total_len: usize, max_bytes: usize) -> CaptureBody {
        if total_len == 0 {
            return CaptureBody::Empty;
        }
        let kept = prefix.len().min(max_bytes);
        if total_len > kept {
            return CaptureBody::Truncated {
                base64: base64::engine::general_purpose::STANDARD.encode(&prefix[..kept]),
                kept,
                original_len: total_len,
            };
        }
        match std::str::from_utf8(&prefix[..kept]) {
            Ok(text) => CaptureBody::Text {
                text: text.to_string(),
            },
            Err(_) => CaptureBody::Base64 {
                base64: base64::engine::general_purpose::STANDARD.encode(&prefix[..kept]),
                len: kept,
            },
        }
    }
}

/// Kind of a captured stream and its per-frame boundary semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    /// Server-Sent Events: one frame per `\n\n`-delimited event block.
    Sse,
    /// WebSocket: one frame per message.
    WebSocket,
    /// An opaque byte stream chunked by transport, no message semantics.
    Bytes,
}

/// One lossless capture event. Ordered by `seq` within a capture; `mono_us`
/// is a monotonic per-capture clock in microseconds from the first exchange
/// (a `std::time::Instant`, never wall time), so recordings compare across
/// machines and days. `seq` and `mono_us` are assigned together under the
/// writer lock, so their monotonicity is structural, not lucky. Tokenization
/// drops `mono_us`, so stamped and unstamped corpora stay byte-comparable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LosslessEvent {
    Request {
        schema: String,
        seq: u64,
        mono_us: u64,
        exchange: u64,
        method: String,
        target: String,
        http_version: String,
        headers: Vec<RawHeader>,
        body: CaptureBody,
    },
    /// A captured upstream response, not confirmation of client receipt.
    Response {
        schema: String,
        seq: u64,
        mono_us: u64,
        exchange: u64,
        status: u16,
        reason: String,
        headers: Vec<RawHeader>,
        body: CaptureBody,
    },
    /// The head of a streamed response; frames follow as `StreamFrame`.
    ResponseHead {
        schema: String,
        seq: u64,
        mono_us: u64,
        exchange: u64,
        status: u16,
        reason: String,
        headers: Vec<RawHeader>,
        stream: StreamKind,
    },
    /// One ordered frame of a streamed response.
    StreamFrame {
        schema: String,
        seq: u64,
        mono_us: u64,
        exchange: u64,
        stream: StreamKind,
        /// Frame index within the exchange's stream, from zero.
        index: u64,
        body: CaptureBody,
    },
    /// End of the upstream stream, not confirmation of client receipt.
    StreamEnd {
        schema: String,
        seq: u64,
        mono_us: u64,
        exchange: u64,
        stream: StreamKind,
        frames: u64,
    },
    /// Marks a failed exchange. A downstream disconnect on the final write
    /// can cause this marker to follow a captured `Response` or `StreamEnd`.
    ExchangeFailed {
        schema: String,
        seq: u64,
        mono_us: u64,
        exchange: u64,
        reason: String,
    },
    Note {
        schema: String,
        seq: u64,
        mono_us: u64,
        text: String,
    },
}

const LOSSLESS_WRITER_QUEUE_CAP: usize = 1024;
const LOSSLESS_WRITER_BUF_BYTES: usize = 64 * 1024;

enum LosslessCommand {
    Line(Vec<u8>),
    Flush(mpsc::SyncSender<io::Result<()>>),
}

struct HealthCheckedWriter<W> {
    inner: W,
    health: Arc<CaptureHealth>,
}

impl<W> HealthCheckedWriter<W> {
    fn new(inner: W, health: Arc<CaptureHealth>) -> Self {
        Self { inner, health }
    }
}

impl<W: Write> Write for HealthCheckedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Err(error) = self.health.check() {
            // Never return Interrupted from a latched failure: BufWriter retries EINTR.
            let kind = if error.kind() == io::ErrorKind::Interrupted {
                io::ErrorKind::Other
            } else {
                error.kind()
            };
            return Err(io::Error::new(kind, error.to_string()));
        }
        let result = self.inner.write(buf);
        if let Err(error) = &result
            && error.kind() != io::ErrorKind::Interrupted
        {
            self.health.fail(error);
        }
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Err(error) = self.health.check() {
            let kind = if error.kind() == io::ErrorKind::Interrupted {
                io::ErrorKind::Other
            } else {
                error.kind()
            };
            return Err(io::Error::new(kind, error.to_string()));
        }
        let result = self.inner.flush();
        if let Err(error) = &result
            && error.kind() != io::ErrorKind::Interrupted
        {
            self.health.fail(error);
        }
        result
    }
}

struct AsyncLosslessWriter {
    tx: Mutex<Option<mpsc::SyncSender<LosslessCommand>>>,
    handle: Mutex<Option<thread::JoinHandle<()>>>,
}

impl AsyncLosslessWriter {
    fn spawn(writer: Box<dyn Write + Send>, health: Arc<CaptureHealth>) -> Self {
        let (tx, rx) = mpsc::sync_channel::<LosslessCommand>(LOSSLESS_WRITER_QUEUE_CAP);
        let thread_health = Arc::clone(&health);
        let guarded = HealthCheckedWriter::new(writer, Arc::clone(&thread_health));
        match thread::Builder::new()
            .name("wiretap-lossless-writer".to_string())
            .spawn(move || {
                run_lossless_writer(
                    BufWriter::with_capacity(LOSSLESS_WRITER_BUF_BYTES, guarded),
                    rx,
                    thread_health,
                );
            }) {
            Ok(handle) => Self {
                tx: Mutex::new(Some(tx)),
                handle: Mutex::new(Some(handle)),
            },
            Err(error) => {
                health.fail(&error);
                Self {
                    tx: Mutex::new(None),
                    handle: Mutex::new(None),
                }
            }
        }
    }

    fn flush_barrier(&self, health: &CaptureHealth) -> io::Result<()> {
        let tx = {
            let guard = self.tx.lock().map_err(|error| {
                io::Error::other(format!("lossless writer lock poisoned: {error}"))
            })?;
            guard.clone()
        };
        let Some(tx) = tx else {
            health.check()?;
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "lossless writer closed",
            ));
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        tx.send(LosslessCommand::Flush(ack_tx)).map_err(|error| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("lossless writer channel closed: {error}"),
            )
        })?;
        ack_rx.recv().map_err(|error| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("lossless flush ack lost: {error}"),
            )
        })?
    }
}

impl Drop for AsyncLosslessWriter {
    fn drop(&mut self) {
        if let Ok(mut tx) = self.tx.lock() {
            tx.take();
        }
        if let Ok(mut handle) = self.handle.lock()
            && let Some(join) = handle.take()
        {
            // Join so queued lossless lines flush before the writer finishes dropping.
            let _ = join.join();
        }
    }
}

fn run_lossless_writer(
    mut writer: BufWriter<HealthCheckedWriter<Box<dyn Write + Send>>>,
    rx: mpsc::Receiver<LosslessCommand>,
    health: Arc<CaptureHealth>,
) {
    let mut failed = false;
    while let Ok(first) = rx.recv() {
        let mut dirty = false;
        handle_lossless_command(&mut writer, first, &health, &mut failed, &mut dirty);
        for _ in 0..LOSSLESS_WRITER_QUEUE_CAP {
            match rx.try_recv() {
                Ok(cmd) => {
                    handle_lossless_command(&mut writer, cmd, &health, &mut failed, &mut dirty);
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    flush_lossless_if_dirty(&mut writer, &health, &mut failed, &mut dirty);
                    return;
                }
            }
        }
        flush_lossless_if_dirty(&mut writer, &health, &mut failed, &mut dirty);
    }
}

fn handle_lossless_command(
    writer: &mut BufWriter<HealthCheckedWriter<Box<dyn Write + Send>>>,
    cmd: LosslessCommand,
    health: &CaptureHealth,
    failed: &mut bool,
    dirty: &mut bool,
) {
    match cmd {
        LosslessCommand::Line(line) => {
            if *failed || health.check().is_err() {
                *failed = true;
                *dirty = false;
                return;
            }
            if let Err(error) = writer.write_all(&line) {
                health.fail(&error);
                *failed = true;
                *dirty = false;
                return;
            }
            *dirty = true;
        }
        LosslessCommand::Flush(ack) => {
            let result = if *failed {
                Err(health
                    .check()
                    .err()
                    .unwrap_or_else(|| io::Error::other("lossless writer failed")))
            } else if let Err(error) = health.check() {
                *failed = true;
                *dirty = false;
                Err(error)
            } else {
                let flushed = writer.flush();
                *dirty = false;
                if let Err(error) = &flushed {
                    health.fail(error);
                    *failed = true;
                }
                flushed
            };
            // Caller may have dropped its ack receiver; ignore disconnected send.
            let _ = ack.send(result);
        }
    }
}

fn flush_lossless_if_dirty(
    writer: &mut BufWriter<HealthCheckedWriter<Box<dyn Write + Send>>>,
    health: &CaptureHealth,
    failed: &mut bool,
    dirty: &mut bool,
) {
    if !*dirty || *failed {
        return;
    }
    if health.check().is_err() {
        *failed = true;
        *dirty = false;
        return;
    }
    if let Err(error) = writer.flush() {
        health.fail(&error);
        *failed = true;
    }
    *dirty = false;
}

enum LosslessSink {
    Sync(Mutex<Box<dyn Write + Send>>),
    Async(AsyncLosslessWriter),
}

/// A lossless capture writer: assigns sequence numbers, exchange ids, and
/// monotonic wire-clock stamps, and appends one JSON object per line.
pub struct LosslessLog {
    sink: LosslessSink,
    health: Arc<CaptureHealth>,
    seq: AtomicU64,
    exchange: AtomicU64,
    start: std::time::Instant,
    max_body_bytes: usize,
}

impl LosslessLog {
    /// Create a synchronous writer over any sink (such as an in-memory buffer in tests).
    pub fn new(writer: Box<dyn Write + Send>, max_body_bytes: usize) -> LosslessLog {
        LosslessLog {
            sink: LosslessSink::Sync(Mutex::new(writer)),
            health: Arc::new(CaptureHealth::default()),
            seq: AtomicU64::new(0),
            exchange: AtomicU64::new(0),
            start: std::time::Instant::now(),
            max_body_bytes,
        }
    }

    /// Create a writer backed by a dedicated buffered writer thread.
    pub fn new_async(writer: Box<dyn Write + Send>, max_body_bytes: usize) -> LosslessLog {
        let health = Arc::new(CaptureHealth::default());
        let async_writer = AsyncLosslessWriter::spawn(writer, Arc::clone(&health));
        LosslessLog {
            sink: LosslessSink::Async(async_writer),
            health,
            seq: AtomicU64::new(0),
            exchange: AtomicU64::new(0),
            start: std::time::Instant::now(),
            max_body_bytes,
        }
    }

    /// Open a capture file. On unix the file is owner-only (`0600`) — a
    /// lossless capture holds full bodies, which may carry secrets.
    pub fn create(path: &str, max_body_bytes: usize) -> Result<LosslessLog, String> {
        let file = capture_file(path, false).map_err(|error| format!("{path}: {error}"))?;
        let log = Self::new_async(Box::new(file), max_body_bytes);
        log.check_health()
            .map_err(|error| format!("{path}: {error}"))?;
        Ok(log)
    }

    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Reserve a new exchange id correlating a request with its response and
    /// any stream frames.
    pub fn next_exchange(&self) -> u64 {
        self.exchange.fetch_add(1, Ordering::Relaxed)
    }

    /// Return the first failure. A damaged capture cannot resume in this writer.
    pub fn check_health(&self) -> io::Result<()> {
        self.health.check()
    }

    /// Flush all queued lossless records to the sink and verify writer health.
    pub fn flush_barrier(&self) -> io::Result<()> {
        match &self.sink {
            LosslessSink::Sync(mutex) => {
                let mut writer = mutex
                    .lock()
                    .map_err(|error| {
                        io::Error::other(format!("lossless writer lock poisoned: {error}"))
                    })
                    .inspect_err(|error| self.health.fail(error))?;
                self.check_health()?;
                writer
                    .flush()
                    .inspect_err(|error| self.health.fail(error))?;
                self.check_health()
            }
            LosslessSink::Async(writer) => {
                writer
                    .flush_barrier(&self.health)
                    .inspect_err(|error| self.health.fail(error))?;
                self.check_health()
            }
        }
    }

    /// Assign both clocks and commit the complete line under the same lock.
    fn emit<T: Serialize>(&self, build: impl FnOnce(u64, u64) -> T) -> io::Result<()> {
        match &self.sink {
            LosslessSink::Sync(mutex) => {
                let mut writer = mutex
                    .lock()
                    .map_err(|error| {
                        io::Error::other(format!("lossless writer lock poisoned: {error}"))
                    })
                    .inspect_err(|error| self.health.fail(error))?;
                self.check_health()?;
                let seq = self.seq.fetch_add(1, Ordering::Relaxed);
                let mono_us = u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX);
                let mut line = serde_json::to_vec(&build(seq, mono_us))
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                    .inspect_err(|error| self.health.fail(error))?;
                line.push(b'\n');
                writer
                    .write_all(&line)
                    .and_then(|()| writer.flush())
                    .inspect_err(|error| self.health.fail(error))
            }
            LosslessSink::Async(writer) => {
                let guard = writer
                    .tx
                    .lock()
                    .map_err(|error| {
                        io::Error::other(format!("lossless writer lock poisoned: {error}"))
                    })
                    .inspect_err(|error| self.health.fail(error))?;
                self.check_health()?;
                let tx = guard
                    .as_ref()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "lossless writer closed")
                    })
                    .inspect_err(|error| self.health.fail(error))?;
                let seq = self.seq.fetch_add(1, Ordering::Relaxed);
                let mono_us = u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX);
                let mut line = serde_json::to_vec(&build(seq, mono_us))
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
                    .inspect_err(|error| self.health.fail(error))?;
                line.push(b'\n');
                tx.send(LosslessCommand::Line(line))
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            format!("lossless writer channel closed: {error}"),
                        )
                    })
                    .inspect_err(|error| self.health.fail(error))
            }
        }
    }

    /// Record a request. `body_prefix` is the captured bytes (possibly capped
    /// upstream) and `body_len` is the body's TRUE total length, so a body
    /// larger than what was buffered is marked truncated, never recorded as
    /// complete.
    #[expect(
        clippy::too_many_arguments,
        reason = "P10R-10-EXC: preserve the public v1 request fields"
    )]
    pub fn request(
        &self,
        exchange: u64,
        method: &str,
        target: &str,
        http_version: &str,
        headers: Vec<RawHeader>,
        body_prefix: &[u8],
        body_len: usize,
    ) -> io::Result<()> {
        let body = CaptureBody::from_prefix(body_prefix, body_len, self.max_body_bytes);
        self.emit(|seq, mono_us| LosslessEvent::Request {
            schema: LOSSLESS_SCHEMA_V1.to_string(),
            seq,
            mono_us,
            exchange,
            method: method.to_string(),
            target: target.to_string(),
            http_version: http_version.to_string(),
            headers,
            body,
        })
    }

    /// Record a complete response. `body_prefix`/`body_len` follow the same
    /// truncation-honest contract as `request`.
    pub fn response(
        &self,
        exchange: u64,
        status: u16,
        reason: &str,
        headers: Vec<RawHeader>,
        body_prefix: &[u8],
        body_len: usize,
    ) -> io::Result<()> {
        let body = CaptureBody::from_prefix(body_prefix, body_len, self.max_body_bytes);
        self.emit(|seq, mono_us| LosslessEvent::Response {
            schema: LOSSLESS_SCHEMA_V1.to_string(),
            seq,
            mono_us,
            exchange,
            status,
            reason: reason.to_string(),
            headers,
            body,
        })
    }

    /// Record that an exchange ended without a clean response.
    pub fn exchange_failed(&self, exchange: u64, reason: &str) -> io::Result<()> {
        self.emit(|seq, mono_us| LosslessEvent::ExchangeFailed {
            schema: LOSSLESS_SCHEMA_V1.to_string(),
            seq,
            mono_us,
            exchange,
            reason: reason.to_string(),
        })
    }

    pub fn response_head(
        &self,
        exchange: u64,
        status: u16,
        reason: &str,
        headers: Vec<RawHeader>,
        stream: StreamKind,
    ) -> io::Result<()> {
        self.emit(|seq, mono_us| LosslessEvent::ResponseHead {
            schema: LOSSLESS_SCHEMA_V1.to_string(),
            seq,
            mono_us,
            exchange,
            status,
            reason: reason.to_string(),
            headers,
            stream,
        })
    }

    pub fn stream_frame(
        &self,
        exchange: u64,
        stream: StreamKind,
        index: u64,
        body: &[u8],
    ) -> io::Result<()> {
        let body = CaptureBody::encode(body, self.max_body_bytes);
        self.emit(|seq, mono_us| LosslessEvent::StreamFrame {
            schema: LOSSLESS_SCHEMA_V1.to_string(),
            seq,
            mono_us,
            exchange,
            stream,
            index,
            body,
        })
    }

    pub fn stream_end(&self, exchange: u64, stream: StreamKind, frames: u64) -> io::Result<()> {
        self.emit(|seq, mono_us| LosslessEvent::StreamEnd {
            schema: LOSSLESS_SCHEMA_V1.to_string(),
            seq,
            mono_us,
            exchange,
            stream,
            frames,
        })
    }

    pub fn note(&self, text: &str) -> io::Result<()> {
        self.emit(|seq, mono_us| LosslessEvent::Note {
            schema: LOSSLESS_SCHEMA_V1.to_string(),
            seq,
            mono_us,
            text: text.to_string(),
        })
    }
}

/// Scan monotonically from `from` for the next SSE event delimiter (`\n\n`
/// or `\r\n\r\n`), returning `(frame_end_exclusive, next_start_after_delim)`.
/// Callers processing incremental chunks back up at most 3 bytes from the
/// previous buffer length so delimiters split across chunk boundaries still match.
pub(crate) fn find_sse_frame_end(buffer: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while let Some(&byte) = buffer.get(i) {
        if byte == b'\n' && buffer.get(i + 1) == Some(&b'\n') {
            let end = i + 2;
            return Some((end, end));
        }
        if byte == b'\r' && buffer.get(i..i + 4) == Some(b"\r\n\r\n".as_slice()) {
            let end = i + 4;
            return Some((end, end));
        }
        i += 1;
    }
    None
}

/// Split a Server-Sent Events byte buffer into complete event frames on the
/// `\n\n` (or `\r\n\r\n`) boundary, returning the frames and any trailing
/// partial bytes for the next read. Frame boundaries are what a replayer
/// releases on (API Harness law 4), so they are recorded, not the arbitrary
/// network chunks.
pub fn split_sse_frames(buffer: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut frames = Vec::new();
    let mut start = 0usize;
    while let Some((frame_end, next_start)) = find_sse_frame_end(buffer, start) {
        frames.push(buffer[start..frame_end].to_vec());
        start = next_start;
    }
    (frames, buffer[start..].to_vec())
}

#[cfg(test)]
mod tests {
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
        let log =
            LosslessLog::create(&path.to_string_lossy(), 1024).map_err(std::io::Error::other)?;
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
}
