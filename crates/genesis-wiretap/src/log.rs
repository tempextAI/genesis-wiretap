//! Wire-event schema shared by every genesis-wiretap mode and the console UI.
//!
//! One JSONL event per line, append-only, identical shape to the capture the
//! TS-side tooling (`packages/opencode/test/port-capture/dual-wire-capture.ts`)
//! emits, so logs from either producer replay in the same console.

use crate::security::LEASE_HEADER;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufWriter, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Instant;
use tokio::sync::Notify;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};

/// Maximum WebSocket frame payload accepted on proxied or intercepted tunnels.
pub const MAX_WS_FRAME_BYTES: usize = crate::contracts::MAX_REQUEST_BYTES;
/// Maximum WebSocket frames logged per tunnel before emitting a truncation note.
pub const MAX_WS_LOGGED_FRAMES: u64 = 4096;
/// Maximum payload bytes retained in a single `WireEvent::WsFrame` preview.
pub const WS_FRAME_BODY_LIMIT: usize = BODY_LOG_LIMIT;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum WireEvent {
    Request {
        seq: u64,
        /// Milliseconds since capture start.
        t: u64,
        /// Correlates the request with its response(s).
        id: u64,
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
        /// Ordered redacted header pairs when repeated header names exist.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raw_headers: Option<Vec<(String, String)>>,
        /// Negotiated HTTP version when not HTTP/1.1 (for example "HTTP/2.0").
        #[serde(default, skip_serializing_if = "Option::is_none")]
        http_version: Option<String>,
        /// UTF-8 body prefix (bounded); None for empty bodies.
        body: Option<String>,
        /// Bounded base64 raw payload for binary wire protocols (for example gRPC/Protobuf).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_base64: Option<String>,
        /// Which upstream this went to ("a"/"b" in compare mode, "upstream" in proxy mode).
        side: String,
    },
    Response {
        seq: u64,
        t: u64,
        id: u64,
        side: String,
        status: u16,
        headers: BTreeMap<String, String>,
        /// Ordered redacted header pairs when repeated header names exist.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raw_headers: Option<Vec<(String, String)>>,
        /// Negotiated HTTP version when not HTTP/1.1 (for example "HTTP/2.0").
        #[serde(default, skip_serializing_if = "Option::is_none")]
        http_version: Option<String>,
        body: Option<String>,
        /// Bounded base64 raw payload for binary wire protocols (for example gRPC/Protobuf).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_base64: Option<String>,
        /// Wall time from request start to last body byte, milliseconds.
        ms: f64,
        /// True when the body was streamed through (SSE/WS) and `body` holds a prefix.
        streamed: bool,
    },
    WsFrame {
        seq: u64,
        t: u64,
        /// Correlates with the parent HTTP 101 Upgrade exchange `id`.
        id: u64,
        frame_index: u64,
        /// "client" (client -> server) or "server" (server -> client).
        side: String,
        /// "text" | "binary" | "ping" | "pong" | "close".
        opcode: String,
        masked: bool,
        /// Original payload byte length before any capture bound.
        len: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        close_code: Option<u16>,
    },
    Verdict {
        seq: u64,
        t: u64,
        id: u64,
        outcome: String, // "identical" | "diverged" | "status-match"
        reasons: Vec<String>,
    },
    Note {
        seq: u64,
        t: u64,
        text: String,
    },
}

/// Encode a bounded raw binary payload as standard base64 for wire capture.
pub fn bounded_body_base64(bytes: &[u8], limit: usize) -> Option<String> {
    if bytes.is_empty() || limit == 0 {
        return None;
    }
    let prefix = &bytes[..bytes.len().min(limit)];
    Some(base64::engine::general_purpose::STANDARD.encode(prefix))
}

/// True when `content-type` indicates a binary or gRPC wire payload whose raw
/// octets should be preserved in `body_base64` alongside the UTF-8 preview.
pub fn is_binary_or_grpc_content_type(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media.starts_with("application/grpc")
        || media == "application/protobuf"
        || media == "application/x-protobuf"
        || media == "application/octet-stream"
}

/// Credential headers with their own sanitizer rule. Each name is part of a
/// published rule ID.
pub(crate) const CREDENTIAL_HEADERS: &[&str] = &[
    "api-key",
    "authorization",
    "proxy-authorization",
    "x-access-token",
    "x-amz-security-token",
    "x-api-key",
    "x-auth-token",
    "x-goog-api-key",
];
pub(crate) const COOKIE_HEADERS: &[&str] = &["cookie", "set-cookie"];

/// True for credential-shaped HTTP headers that must not be replayed or
/// copied into a sanitized derivative unchanged. Includes the gmcp
/// capability-lease header, whose token authorizes privileged calls.
pub fn is_sensitive_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(LEASE_HEADER)
        || CREDENTIAL_HEADERS
            .iter()
            .any(|header| name.eq_ignore_ascii_case(header))
        || COOKIE_HEADERS
            .iter()
            .any(|header| name.eq_ignore_ascii_case(header))
        || is_credential_shaped_name(name)
}

/// Replace sensitive header values with a byte-length placeholder without
/// allocating when the header is not sensitive.
pub fn redact_header_value_cow<'a>(name: &str, value: &'a str) -> std::borrow::Cow<'a, str> {
    if is_sensitive_header(name) {
        std::borrow::Cow::Owned(format!("[redacted {} bytes]", value.len()))
    } else {
        std::borrow::Cow::Borrowed(value)
    }
}

/// Replace sensitive header values with a byte-length placeholder.
pub fn redact_header_value(name: &str, value: &str) -> String {
    redact_header_value_cow(name, value).into_owned()
}

/// Keep ordered header pairs only when at least one header name repeats.
pub fn raw_headers_if_duplicated(
    headers: &BTreeMap<String, String>,
    ordered: Vec<(String, String)>,
) -> Option<Vec<(String, String)>> {
    (ordered.len() > headers.len()).then_some(ordered)
}

/// Return ordered header pairs when recorded, or fall back to the map.
pub fn header_pairs<'a>(
    headers: &'a BTreeMap<String, String>,
    raw_headers: &'a Option<Vec<(String, String)>>,
) -> Vec<(&'a str, &'a str)> {
    match raw_headers {
        Some(raw) => raw.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect(),
        None => headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect(),
    }
}

fn eq_compact_ascii_ignore_case(name: &str, expected: &[u8]) -> bool {
    let mut filtered = name
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|byte| byte.to_ascii_lowercase());
    for &want in expected {
        if filtered.next() != Some(want) {
            return false;
        }
    }
    filtered.next().is_none()
}

fn matches_any_ascii_ci(candidate: &[u8], targets: &[&[u8]]) -> bool {
    targets
        .iter()
        .any(|target| candidate.eq_ignore_ascii_case(target))
}

pub(crate) fn is_credential_shaped_name(name: &str) -> bool {
    if eq_compact_ascii_ignore_case(name, b"apikey")
        || eq_compact_ascii_ignore_case(name, b"xapikey")
    {
        return true;
    }
    let mut prev: Option<&[u8]> = None;
    let mut last: Option<&[u8]> = None;
    for part in name
        .as_bytes()
        .split(|byte| !byte.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
    {
        if part.eq_ignore_ascii_case(b"jwt") {
            return true;
        }
        prev = last;
        last = Some(part);
    }
    let Some(last) = last else {
        return false;
    };
    if matches_any_ascii_ci(
        last,
        &[
            b"auth",
            b"authorization",
            b"credential",
            b"password",
            b"secret",
            b"session",
            b"token",
        ],
    ) {
        return true;
    }
    let Some(prev) = prev else {
        return false;
    };
    // Not every key is a secret. Idempotency and WebSocket keys stay.
    (last.eq_ignore_ascii_case(b"key")
        && matches_any_ascii_ci(
            prev,
            &[
                b"api",
                b"access",
                b"auth",
                b"function",
                b"functions",
                b"master",
                b"private",
                b"secret",
                b"subscription",
            ],
        ))
        || (prev.eq_ignore_ascii_case(b"session")
            && matches_any_ascii_ci(last, &[b"id", b"key", b"token"]))
}

/// Secure the opened file before appending or replacing sensitive content.
pub(crate) fn capture_file(path: &str, append: bool) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).append(append);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("capture requires a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.nlink() != 1 {
            return Err(io::Error::other("capture requires a single link"));
        }
        if metadata.mode() & 0o7777 != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    if !append {
        file.set_len(0)?;
    }
    Ok(file)
}

/// A failed write may leave a partial line. Never append another record after it.
#[derive(Default)]
pub(crate) struct CaptureHealth {
    failed: AtomicBool,
    error: OnceLock<(io::ErrorKind, String)>,
}

impl CaptureHealth {
    pub(crate) fn check(&self) -> io::Result<()> {
        if !self.failed.load(Ordering::Acquire) {
            return Ok(());
        }
        match self.error.get() {
            Some((kind, message)) => Err(io::Error::new(*kind, message.clone())),
            None => Err(io::Error::other("capture failed")),
        }
    }

    pub(crate) fn fail(&self, error: &io::Error) {
        self.error.get_or_init(|| (error.kind(), error.to_string()));
        self.failed.store(true, Ordering::Release);
    }
}

/// Default maximum queued events in the live console broadcast ring.
pub const MAX_BROADCAST_EVENTS: usize = 1024;
/// Default maximum queued bytes in the live console broadcast ring (16 MiB).
pub const MAX_BROADCAST_BYTES: usize = 16 * 1024 * 1024;
const LOG_WRITER_QUEUE_CAP: usize = 1024;
const LOG_WRITER_BUF_BYTES: usize = 64 * 1024;

#[derive(Default)]
struct FeedRing {
    entries: VecDeque<(u64, Arc<str>)>,
    queued_bytes: usize,
    next_seq: u64,
    closed: bool,
}

enum PollStep {
    Event(Arc<str>),
    Lagged(u64),
    Empty,
    Closed,
}

struct FeedHub {
    subscribers: AtomicUsize,
    max_events: usize,
    max_bytes: usize,
    ring: Mutex<FeedRing>,
    notify: Notify,
}

impl FeedHub {
    fn new(max_events: usize, max_bytes: usize) -> Self {
        Self {
            subscribers: AtomicUsize::new(0),
            max_events,
            max_bytes,
            ring: Mutex::new(FeedRing::default()),
            notify: Notify::new(),
        }
    }

    fn has_subscribers(&self) -> bool {
        self.subscribers.load(Ordering::Acquire) > 0
    }

    fn subscribe(self: &Arc<Self>) -> WireFeed {
        // Increment before locking so concurrent publishes serialize with this subscriber.
        self.subscribers.fetch_add(1, Ordering::AcqRel);
        let next_seq = self.ring.lock().map(|ring| ring.next_seq).unwrap_or(0);
        WireFeed {
            hub: Arc::clone(self),
            next_seq,
        }
    }

    fn publish(&self, payload: Arc<str>) {
        if !self.has_subscribers() {
            return;
        }
        {
            let Ok(mut ring) = self.ring.lock() else {
                return;
            };
            if !self.has_subscribers() {
                ring.entries.clear();
                ring.entries.shrink_to(0);
                ring.queued_bytes = 0;
                return;
            }
            let seq = ring.next_seq;
            ring.next_seq = ring.next_seq.saturating_add(1);
            let len = payload.len();
            if self.max_events > 0 && len <= self.max_bytes {
                while ring.entries.len() >= self.max_events
                    || ring.queued_bytes.saturating_add(len) > self.max_bytes
                {
                    let Some((_, evicted)) = ring.entries.pop_front() else {
                        break;
                    };
                    ring.queued_bytes = ring.queued_bytes.saturating_sub(evicted.len());
                }
                ring.queued_bytes = ring.queued_bytes.saturating_add(len);
                ring.entries.push_back((seq, payload));
            }
        }
        self.notify.notify_waiters();
    }

    fn close(&self) {
        if let Ok(mut ring) = self.ring.lock() {
            ring.closed = true;
        }
        self.notify.notify_waiters();
    }

    fn trim_idle(&self) {
        let Ok(mut ring) = self.ring.lock() else {
            return;
        };
        if !self.has_subscribers() {
            ring.entries.clear();
            ring.entries.shrink_to(0);
            ring.queued_bytes = 0;
        } else if ring.entries.is_empty() {
            ring.entries.shrink_to(0);
        } else if ring.entries.capacity() > ring.entries.len().saturating_mul(2) {
            ring.entries.shrink_to_fit();
        }
    }

    fn queued_bytes(&self) -> usize {
        self.ring.lock().map(|ring| ring.queued_bytes).unwrap_or(0)
    }
}

/// Byte-capped subscription handle for live [`WireLog`] events.
pub struct WireFeed {
    hub: Arc<FeedHub>,
    next_seq: u64,
}

impl WireFeed {
    fn poll_step(next_seq: &mut u64, ring: &FeedRing) -> PollStep {
        if *next_seq >= ring.next_seq {
            return if ring.closed {
                PollStep::Closed
            } else {
                PollStep::Empty
            };
        }
        // Fast O(1) lookup when buffered entries are contiguous from the front.
        if let Some((first_seq, _)) = ring.entries.front()
            && *next_seq >= *first_seq
            && let Ok(offset) = usize::try_from(*next_seq - *first_seq)
            && let Some((seq, payload)) = ring.entries.get(offset)
            && *seq == *next_seq
        {
            *next_seq = next_seq.saturating_add(1);
            return PollStep::Event(Arc::clone(payload));
        }
        let pos = ring.entries.partition_point(|(seq, _)| *seq < *next_seq);
        match ring.entries.get(pos) {
            Some((seq, payload)) if *seq == *next_seq => {
                *next_seq = next_seq.saturating_add(1);
                PollStep::Event(Arc::clone(payload))
            }
            Some((seq, _)) => {
                let skipped = *seq - *next_seq;
                *next_seq = *seq;
                PollStep::Lagged(skipped)
            }
            None => {
                let skipped = ring.next_seq - *next_seq;
                *next_seq = ring.next_seq;
                PollStep::Lagged(skipped)
            }
        }
    }

    pub async fn recv(&mut self) -> Result<Arc<str>, RecvError> {
        loop {
            let notified = self.hub.notify.notified();
            tokio::pin!(notified);
            // Register before reading the ring so concurrent publishes never drop a wakeup.
            notified.as_mut().enable();
            let step = match self.hub.ring.lock() {
                Ok(ring) => Self::poll_step(&mut self.next_seq, &ring),
                Err(_) => PollStep::Closed,
            };
            match step {
                PollStep::Event(line) => return Ok(line),
                PollStep::Lagged(skipped) => return Err(RecvError::Lagged(skipped)),
                PollStep::Closed => return Err(RecvError::Closed),
                PollStep::Empty => notified.await,
            }
        }
    }

    pub fn try_recv(&mut self) -> Result<Arc<str>, TryRecvError> {
        let step = match self.hub.ring.lock() {
            Ok(ring) => Self::poll_step(&mut self.next_seq, &ring),
            Err(_) => PollStep::Closed,
        };
        match step {
            PollStep::Event(line) => Ok(line),
            PollStep::Lagged(skipped) => Err(TryRecvError::Lagged(skipped)),
            PollStep::Empty => Err(TryRecvError::Empty),
            PollStep::Closed => Err(TryRecvError::Closed),
        }
    }

    pub fn is_empty(&self) -> bool {
        match self.hub.ring.lock() {
            Ok(ring) => self.next_seq >= ring.next_seq,
            Err(_) => true,
        }
    }
}

impl Drop for WireFeed {
    fn drop(&mut self) {
        if self.hub.subscribers.fetch_sub(1, Ordering::AcqRel) == 1
            && let Ok(mut ring) = self.hub.ring.lock()
            && self.hub.subscribers.load(Ordering::Acquire) == 0
        {
            ring.entries.clear();
            ring.entries.shrink_to(0);
            ring.queued_bytes = 0;
        }
    }
}

enum LogPayload {
    Owned(String),
    Shared(Arc<str>),
}

impl LogPayload {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Owned(line) => line.as_bytes(),
            Self::Shared(line) => line.as_bytes(),
        }
    }
}

enum LogCommand {
    Line(LogPayload),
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

struct AsyncFileWriter {
    tx: Option<mpsc::SyncSender<LogCommand>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl AsyncFileWriter {
    fn spawn(file: std::fs::File, health: Arc<CaptureHealth>) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<LogCommand>(LOG_WRITER_QUEUE_CAP);
        let guarded = HealthCheckedWriter::new(file, Arc::clone(&health));
        let handle = thread::Builder::new()
            .name("wiretap-log-writer".to_string())
            .spawn(move || {
                run_log_writer(
                    BufWriter::with_capacity(LOG_WRITER_BUF_BYTES, guarded),
                    rx,
                    health,
                )
            })?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    fn write_line(&self, payload: LogPayload) -> io::Result<()> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "wire log writer closed"))?;
        tx.send(LogCommand::Line(payload)).map_err(|error| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("wire log writer channel closed: {error}"),
            )
        })
    }

    fn flush_barrier(&self) -> io::Result<()> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "wire log writer closed"))?;
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        tx.send(LogCommand::Flush(ack_tx)).map_err(|error| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("wire log writer channel closed: {error}"),
            )
        })?;
        ack_rx.recv().map_err(|error| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("wire log flush ack lost: {error}"),
            )
        })?
    }
}

impl Drop for AsyncFileWriter {
    fn drop(&mut self) {
        // Close the sender first so the writer thread drains queued lines, flushes, and exits.
        self.tx.take();
        if let Some(handle) = self.handle.take()
            && handle.join().is_err()
        {
            eprintln!("wiretap: wire log writer thread panicked during shutdown");
        }
    }
}

fn run_log_writer(
    mut writer: BufWriter<HealthCheckedWriter<std::fs::File>>,
    rx: mpsc::Receiver<LogCommand>,
    health: Arc<CaptureHealth>,
) {
    let mut failed = false;
    while let Ok(first) = rx.recv() {
        let mut dirty = false;
        handle_log_command(&mut writer, first, &health, &mut failed, &mut dirty);
        for _ in 0..LOG_WRITER_QUEUE_CAP {
            match rx.try_recv() {
                Ok(cmd) => handle_log_command(&mut writer, cmd, &health, &mut failed, &mut dirty),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    flush_log_if_dirty(&mut writer, &health, &mut failed, &mut dirty);
                    return;
                }
            }
        }
        flush_log_if_dirty(&mut writer, &health, &mut failed, &mut dirty);
    }
}

fn handle_log_command(
    writer: &mut BufWriter<HealthCheckedWriter<std::fs::File>>,
    cmd: LogCommand,
    health: &CaptureHealth,
    failed: &mut bool,
    dirty: &mut bool,
) {
    match cmd {
        LogCommand::Line(payload) => {
            if *failed || health.check().is_err() {
                *failed = true;
                *dirty = false;
                return;
            }
            if let Err(error) = writer
                .write_all(payload.as_bytes())
                .and_then(|()| writer.write_all(b"\n"))
            {
                if !*failed {
                    eprintln!("wiretap: capture failed: {error}");
                }
                health.fail(&error);
                *failed = true;
                *dirty = false;
                return;
            }
            *dirty = true;
        }
        LogCommand::Flush(ack) => {
            let result = if *failed {
                Err(health
                    .check()
                    .err()
                    .unwrap_or_else(|| io::Error::other("wire log writer failed")))
            } else if let Err(error) = health.check() {
                *failed = true;
                *dirty = false;
                Err(error)
            } else {
                let flushed = writer.flush();
                *dirty = false;
                if let Err(error) = &flushed {
                    if !*failed {
                        eprintln!("wiretap: capture failed: {error}");
                    }
                    health.fail(error);
                    *failed = true;
                }
                flushed
            };
            if let Err(mpsc::SendError(Err(io_err))) = ack.send(result) {
                health.fail(&io_err);
                *failed = true;
            }
        }
    }
}

fn flush_log_if_dirty(
    writer: &mut BufWriter<HealthCheckedWriter<std::fs::File>>,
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
        if !*failed {
            eprintln!("wiretap: capture failed: {error}");
        }
        health.fail(&error);
        *failed = true;
    }
    *dirty = false;
}

/// Lightweight atomic event counters observed by a [`WireLog`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WireLogStats {
    pub events: u64,
    pub requests: u64,
    pub responses: u64,
    pub errors: u64,
    pub ws_frames: u64,
}

/// Append-only JSONL sink with a monotonically increasing sequence, safe to
/// share across the proxy's request tasks. Every event is also handed to the
/// broadcast hook so the live console sees it as it lands.
pub struct WireLog {
    started: Instant,
    seq: AtomicU64,
    ids: AtomicU64,
    events: AtomicU64,
    requests: AtomicU64,
    responses: AtomicU64,
    errors: AtomicU64,
    ws_frames: AtomicU64,
    file: Option<AsyncFileWriter>,
    feed: Arc<FeedHub>,
    health: Arc<CaptureHealth>,
}

impl WireLog {
    pub fn new(path: Option<&str>) -> std::io::Result<Self> {
        Self::with_broadcast_byte_cap(path, MAX_BROADCAST_BYTES)
    }

    pub fn with_broadcast_byte_cap(
        path: Option<&str>,
        max_broadcast_bytes: usize,
    ) -> io::Result<Self> {
        let health = Arc::new(CaptureHealth::default());
        let file = path
            .map(|p| {
                let file = capture_file(p, true)?;
                AsyncFileWriter::spawn(file, Arc::clone(&health))
            })
            .transpose()?;
        Ok(WireLog {
            started: Instant::now(),
            seq: AtomicU64::new(0),
            ids: AtomicU64::new(0),
            events: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            responses: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            ws_frames: AtomicU64::new(0),
            file,
            feed: Arc::new(FeedHub::new(MAX_BROADCAST_EVENTS, max_broadcast_bytes)),
            health,
        })
    }

    /// Snapshot of events emitted through this log so far.
    pub fn stats(&self) -> WireLogStats {
        WireLogStats {
            events: self.events.load(Ordering::Relaxed),
            requests: self.requests.load(Ordering::Relaxed),
            responses: self.responses.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            ws_frames: self.ws_frames.load(Ordering::Relaxed),
        }
    }

    pub fn next_id(&self) -> u64 {
        self.ids.fetch_add(1, Ordering::Relaxed)
    }

    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn subscribe(&self) -> WireFeed {
        self.feed.subscribe()
    }

    /// Broadcast one pre-serialized JSONL event line to live console subscribers
    /// without writing to disk (used by `workbench --follow`).
    pub fn publish_raw_line(&self, line: &str) {
        if self.feed.has_subscribers() {
            self.feed.publish(Arc::from(line));
        }
    }

    /// Close the live broadcast feed so open `/__wiretap/ws` sockets terminate
    /// cleanly during listener shutdown even while another `Arc<WireLog>` exists.
    pub fn close_feed(&self) {
        self.feed.close();
    }

    /// Flush all queued lines to the operating system and check capture health.
    pub fn flush_barrier(&self) -> io::Result<()> {
        if let Some(writer) = &self.file {
            writer
                .flush_barrier()
                .inspect_err(|error| self.health.fail(error))?;
        }
        self.check_health()
    }

    /// Reclaim idle broadcast ring capacity when empty or without subscribers.
    pub fn trim_idle(&self) {
        self.feed.trim_idle();
    }

    /// Bytes currently held in the live broadcast ring.
    pub fn broadcast_queued_bytes(&self) -> usize {
        self.feed.queued_bytes()
    }

    /// Observational taps continue forwarding. Check health before reporting success.
    pub fn emit(&self, event: &WireEvent) {
        if self.check_health().is_ok()
            && let Err(error) = self.try_emit(event)
        {
            eprintln!("wiretap: capture failed: {error}");
        }
    }

    pub fn fail_persist(&self) {
        self.health.fail(&io::ErrorKind::PermissionDenied.into());
    }

    pub fn check_health(&self) -> io::Result<()> {
        self.health.check()
    }

    pub fn try_emit(&self, event: &WireEvent) -> io::Result<()> {
        self.check_health()?;
        let line = serde_json::to_string(event)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
            .inspect_err(|error| self.health.fail(error))?;
        self.events.fetch_add(1, Ordering::Relaxed);
        match event {
            WireEvent::Request { .. } => {
                self.requests.fetch_add(1, Ordering::Relaxed);
            }
            WireEvent::Response { status, .. } => {
                self.responses.fetch_add(1, Ordering::Relaxed);
                if *status >= 400 {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            WireEvent::WsFrame { .. } => {
                self.ws_frames.fetch_add(1, Ordering::Relaxed);
            }
            WireEvent::Verdict { .. } | WireEvent::Note { .. } => {}
        }
        if self.feed.has_subscribers() {
            let shared: Arc<str> = Arc::from(line);
            if let Some(writer) = &self.file {
                writer
                    .write_line(LogPayload::Shared(Arc::clone(&shared)))
                    .inspect_err(|error| self.health.fail(error))?;
            }
            self.feed.publish(shared);
        } else if let Some(writer) = &self.file {
            writer
                .write_line(LogPayload::Owned(line))
                .inspect_err(|error| self.health.fail(error))?;
        }
        Ok(())
    }
}

impl Drop for WireLog {
    fn drop(&mut self) {
        self.feed.close();
    }
}

/// Bound a captured body: keep the first `limit` bytes of valid UTF-8.
pub fn bounded_body(bytes: &[u8], limit: usize) -> Option<String> {
    bounded_prefix(bytes, bytes.len(), limit)
}

/// Bound a body whose producer kept only `prefix` of its `total` bytes. The
/// marker is present whenever `limit` or the producer dropped bytes. Bytes lost
/// to invalid UTF-8 alone do not add one.
pub fn bounded_prefix(prefix: &[u8], total: usize, limit: usize) -> Option<String> {
    if total == 0 {
        return None;
    }
    if prefix.is_empty() {
        return Some(truncation_marker(total));
    }
    let kept = prefix.get(..limit).unwrap_or(prefix);
    let end = match std::str::from_utf8(kept) {
        Ok(_) => kept.len(),
        Err(error) => error.valid_up_to(),
    };
    let mut body = String::from_utf8_lossy(&kept[..end]).into_owned();
    if total > kept.len() {
        body.push_str(&truncation_marker(total));
    }
    Some(body)
}

const TRUNCATION_MARKER_PREFIX: &str = "…(";
/// Suffix of the marker produced from [`truncation_marker`].
pub const TRUNCATION_MARKER_SUFFIX: &str = " bytes)";

/// The `…(N bytes)` marker a producer appends when it cuts a body at its
/// bound. `total` is the length of the whole body.
pub fn truncation_marker(total: usize) -> String {
    format!("{TRUNCATION_MARKER_PREFIX}{total}{TRUNCATION_MARKER_SUFFIX}")
}

/// True when a captured body ends in a complete [`truncation_marker`]. A
/// whole body that ends in the same text cannot be told apart from a cut one.
pub fn is_truncated_marker(body: &str) -> bool {
    body.strip_suffix(TRUNCATION_MARKER_SUFFIX)
        .map(|head| {
            head.trim_end_matches(|digit: char| digit.is_ascii_digit())
                .len()
        })
        .is_some_and(|end| {
            let digits = body.len() - TRUNCATION_MARKER_SUFFIX.len() - end;
            digits > 0
                && body
                    .get(..end)
                    .is_some_and(|head| head.ends_with(TRUNCATION_MARKER_PREFIX))
        })
}

/// Body prefix kept by the reverse `proxy`. Its events feed the live console,
/// where one line must stay small enough to broadcast and render.
pub const BODY_LOG_LIMIT: usize = 64 * 1024;

/// Body prefix kept by `intercept`. Its log is the evidence for traffic that
/// nothing else can read, so it matches the service's response ceiling.
///
/// The two bounds differ on purpose. A longer body ends in a
/// [`truncation_marker`] with its full length whichever producer cut it, and
/// `replay` refuses to compare or send a body with that marker.
pub const BODY_CAPTURE_LIMIT: usize = crate::contracts::MAX_RESPONSE_BYTES;

/// True for hop-by-hop headers a forwarding proxy owns itself and must not
/// relay upstream (connection, proxy-connection, keep-alive,
/// transfer-encoding, te, trailer, upgrade, content-length).
pub fn is_hop_by_hop(name: &str) -> bool {
    const HOP_BY_HOP: &[&str] = &[
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "content-length",
    ];
    HOP_BY_HOP
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
}

/// True for the request-framing headers the reverse proxy re-derives itself
/// (host, content-length, connection, transfer-encoding) rather than
/// forwarding verbatim.
pub fn is_request_framing(name: &str) -> bool {
    const REQUEST_FRAMING: &[&str] = &["host", "content-length", "connection", "transfer-encoding"];
    REQUEST_FRAMING
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
}

#[cfg(test)]
mod tests;
