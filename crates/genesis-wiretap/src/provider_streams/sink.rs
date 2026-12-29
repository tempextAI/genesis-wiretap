//! Passive stream tap sink, per-exchange incremental driver, and offline
//! capture analyzer.
//!
//! Strictly passive: stream adapters observe copies of response chunks and
//! emit normalized, secret-free JSONL records (`ai.tempext.genesis-wiretap.stream/v1`).
//! Adapter failures or caps are counted and reported cleanly without mutating
//! or delaying live wire traffic.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::bounded_io::{
    DEFAULT_LINE_FLOOR_BYTES, JsonlStreamLimits, StreamControl, open_bounded_jsonl_reader,
    stream_jsonl_lines,
};
use crate::capture::{CaptureBody, LosslessEvent, StreamKind};
use crate::log::{WireEvent, capture_file};
use crate::plugin_sdk::Observation;

use super::adapters::{
    MAX_SUMMARY_TOOLS, NormalizedStreamEvent, ProviderAdapter, StreamSummary, TokenUsage,
    build_adapter,
};
use super::catalog::{
    ClassifiedStream, ProviderId, RequestHint, StreamFraming, WireProtocol, classify_exchange,
    extract_model_from_path, extract_request_hint, refine_provider_for_protocol,
    split_host_and_path,
};
use super::framers::{
    AwsEventStreamFramer, IncrementalSseFramer, MAX_EVENTSTREAM_FRAME_BYTES, MAX_NDJSON_LINE_BYTES,
    MAX_SSE_FRAME_BYTES, NdjsonFramer, StreamCadenceTracker, is_unexpected_sse_compression,
    parse_w3c_traceparent_id,
};
use super::wirepulse_bridge::{sanitize_error_text, sanitize_label, score_stream_cadence};

/// Wire schema identifier for passive stream tap JSONL logs.
pub const STREAM_TAP_SCHEMA_V1: &str = "ai.tempext.genesis-wiretap.stream/v1";
/// Maximum pending JSONL lines queued for the background passive-stream writer.
const STREAM_WRITER_QUEUE_CAP: usize = 2048;
/// Maximum in-memory completed summaries retained by a live `StreamTapSink`.
pub const MAX_RETAINED_SUMMARIES: usize = 512;
/// Maximum normalized events logged per stream before summarizing only.
pub const MAX_EVENTS_PER_STREAM: u64 = 16_384;
/// Maximum offline capture file size read by `analyze_capture_file`.
pub const MAX_ANALYZE_CAPTURE_BYTES: usize = 128 * 1024 * 1024;
/// Maximum events scanned per offline capture file.
const MAX_ANALYZE_LINES: usize = 500_000;
/// Maximum pending request entries retained during offline capture replay.
const MAX_REPLAY_PENDING_REQUESTS: usize = 16_384;
/// Maximum concurrently open streams tracked during offline capture replay.
const MAX_REPLAY_ACTIVE_STREAMS: usize = 256;
/// Maximum stream summaries retained in one offline `StreamAnalysisReport`.
const MAX_OFFLINE_SUMMARIES: usize = 16_384;

/// One JSONL record written to `--stream-log`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case")]
pub enum StreamTapRecord {
    Event {
        schema: String,
        seq: u64,
        t_ms: u64,
        exchange_id: u64,
        provider: ProviderId,
        protocol: WireProtocol,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        harness: Option<String>,
        event: NormalizedStreamEvent,
    },
    Summary {
        schema: String,
        seq: u64,
        t_ms: u64,
        summary: Box<StreamSummary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observation: Option<Box<Observation>>,
    },
}

/// Optional allowlist limiting which providers emit passive stream records.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProviderFilter {
    allowed: BTreeSet<ProviderId>,
}

impl ProviderFilter {
    pub fn allow_all() -> Self {
        Self {
            allowed: BTreeSet::new(),
        }
    }

    /// Parse a comma-separated `--providers` list (`all` or provider IDs/aliases).
    pub fn parse_csv(raw: &str) -> Result<Self, String> {
        let mut allowed = BTreeSet::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.eq_ignore_ascii_case("all") {
                return Ok(Self::allow_all());
            }
            let Some(id) = ProviderId::parse(trimmed) else {
                let valid = ProviderId::ALL
                    .iter()
                    .map(|p| p.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "unknown provider {trimmed:?} (expected all or one of: {valid})"
                ));
            };
            allowed.insert(id);
        }
        Ok(Self { allowed })
    }

    pub fn matches(&self, id: ProviderId) -> bool {
        self.allowed.is_empty() || self.allowed.contains(&id)
    }

    /// Match a classified exchange, allowing loopback router (`LocalRouter`)
    /// traffic whenever any allowlisted provider speaks the classified wire
    /// protocol (so `--router-url http://127.0.0.1:4096 --providers anthropic`
    /// captures `/v1/messages` fronted prior to a local model router).
    pub fn matches_classified(&self, classified: ClassifiedStream) -> bool {
        if self.matches(classified.provider) {
            return true;
        }
        classified.provider == ProviderId::LocalRouter
            && self
                .allowed
                .iter()
                .any(|provider| provider.spec().protocols.contains(&classified.protocol))
    }

    pub fn is_all(&self) -> bool {
        self.allowed.is_empty()
    }

    pub fn list(&self) -> Vec<ProviderId> {
        if self.allowed.is_empty() {
            ProviderId::ALL.to_vec()
        } else {
            self.allowed.iter().copied().collect()
        }
    }
}

enum WriterCommand {
    Line(Vec<u8>),
    Flush(mpsc::SyncSender<io::Result<()>>),
}

/// Shared passive stream tap sink attached to `proxy` and/or `intercept`.
pub struct StreamTapSink {
    filter: ProviderFilter,
    harness: Option<String>,
    source_name: String,
    started: Instant,
    seq: AtomicU64,
    dropped_records: AtomicU64,
    writer: Option<Mutex<mpsc::SyncSender<WriterCommand>>>,
    summaries: Mutex<VecDeque<StreamSummary>>,
}

impl StreamTapSink {
    /// Create a passive stream sink writing JSONL records to `path` (mode `0600`)
    /// or retaining summaries in memory only when `path` is `None`.
    pub fn open(
        path: Option<&str>,
        filter: ProviderFilter,
        harness: Option<String>,
    ) -> Result<Self, String> {
        let (writer, source_name) = match path {
            Some(file_path) => {
                let file = capture_file(file_path, true)
                    .map_err(|err| format!("open --stream-log {file_path}: {err}"))?;
                let (tx, rx) = mpsc::sync_channel::<WriterCommand>(STREAM_WRITER_QUEUE_CAP);
                thread::Builder::new()
                    .name("wiretap-stream-tap".to_string())
                    .spawn(move || {
                        let mut out = BufWriter::with_capacity(64 * 1024, file);
                        let mut failed: Option<String> = None;
                        while let Ok(cmd) = rx.recv() {
                            match cmd {
                                WriterCommand::Line(line) => {
                                    if failed.is_none()
                                        && let Err(err) = out.write_all(&line)
                                    {
                                        failed = Some(err.to_string());
                                    }
                                }
                                WriterCommand::Flush(ack) => {
                                    let res = match &failed {
                                        Some(msg) => Err(io::Error::other(msg.clone())),
                                        None => out.flush(),
                                    };
                                    // Receiver may already have dropped; ignore closed ack channel.
                                    if ack.send(res).is_err() {}
                                }
                            }
                        }
                        // Channel senders dropped on shutdown; final best-effort flush has no caller.
                        if out.flush().is_err() {}
                    })
                    .map_err(|err| format!("spawn stream tap writer: {err}"))?;
                (Some(Mutex::new(tx)), file_path.to_string())
            }
            None => (None, "memory".to_string()),
        };

        Ok(Self {
            filter,
            harness,
            source_name,
            started: Instant::now(),
            seq: AtomicU64::new(0),
            dropped_records: AtomicU64::new(0),
            writer,
            summaries: Mutex::new(VecDeque::new()),
        })
    }

    pub fn dropped_records(&self) -> u64 {
        self.dropped_records.load(Ordering::Relaxed)
    }

    pub fn summaries_snapshot(&self) -> Vec<StreamSummary> {
        self.summaries
            .lock()
            .map(|guard| guard.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Wait until all queued stream records reach disk.
    pub fn flush_barrier(&self) -> Result<(), String> {
        let Some(writer) = &self.writer else {
            return Ok(());
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let send_res = writer
            .lock()
            .map_err(|err| format!("stream tap writer lock poisoned: {err}"))?
            .send(WriterCommand::Flush(tx));
        if let Err(err) = send_res {
            return Err(format!(
                "stream tap writer thread exited unexpectedly: {err}"
            ));
        }
        rx.recv()
            .map_err(|err| format!("stream tap writer flush channel closed: {err}"))?
            .map_err(|err| format!("flush stream tap log: {err}"))
    }

    /// Begin a passive stream tap if this exchange matches a supported stream
    /// protocol and the configured provider allowlist.
    #[allow(clippy::too_many_arguments)]
    pub fn start_exchange(
        self: &Arc<Self>,
        exchange_id: u64,
        target: &str,
        host_header: Option<&str>,
        request_hint: RequestHint,
        trace_id: Option<String>,
        status: u16,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
        started: Instant,
    ) -> Option<ActiveStreamTap> {
        let mut classified = classify_exchange(target, host_header, content_type)?;
        classified.provider =
            refine_provider_for_protocol(classified.provider, classified.protocol);
        if !self.filter.matches_classified(classified) {
            return None;
        }
        let (host, path) = split_host_and_path(target, host_header);
        let initial_model = request_hint
            .model
            .map(|m| sanitize_label(&m, 160))
            .filter(|m| !m.is_empty())
            .or_else(|| extract_model_from_path(&path));
        let unexpected_compression = classified.framing == StreamFraming::Sse
            && is_unexpected_sse_compression(content_encoding);
        Some(ActiveStreamTap::new(
            Arc::clone(self),
            exchange_id,
            classified,
            host,
            path,
            status,
            initial_model,
            trace_id,
            started,
            unexpected_compression,
        ))
    }

    fn emit_record(&self, record: &StreamTapRecord) {
        let Some(writer) = &self.writer else {
            return;
        };
        let Ok(mut line) = serde_json::to_vec(record) else {
            self.dropped_records.fetch_add(1, Ordering::Relaxed);
            return;
        };
        line.push(b'\n');
        let Ok(tx) = writer.lock() else {
            self.dropped_records.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // Non-blocking try_send guarantees the passive tap can never stall live traffic.
        if tx.try_send(WriterCommand::Line(line)).is_err() {
            self.dropped_records.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_summary(&self, summary: StreamSummary) {
        if let Ok(mut guard) = self.summaries.lock() {
            if guard.len() >= MAX_RETAINED_SUMMARIES {
                guard.pop_front();
            }
            guard.push_back(summary.clone());
        }
        let now_epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(1);
        let observation = summary
            .to_plugin_observation(&self.source_name, now_epoch_ms)
            .ok()
            .map(Box::new);
        let record = StreamTapRecord::Summary {
            schema: STREAM_TAP_SCHEMA_V1.to_string(),
            seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            t_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            summary: Box::new(summary),
            observation,
        };
        self.emit_record(&record);
    }
}

enum ActiveFramer {
    Sse(IncrementalSseFramer),
    AwsEventStream(AwsEventStreamFramer),
    Ndjson(NdjsonFramer),
}

struct ActiveStreamState {
    sink: Arc<StreamTapSink>,
    exchange_id: u64,
    classified: ClassifiedStream,
    host: String,
    path: String,
    status: u16,
    model: Option<String>,
    response_id: Option<String>,
    upstream_provider: Option<String>,
    trace_id: Option<String>,
    stop_reason: Option<String>,
    text_deltas: u64,
    text_bytes: u64,
    reasoning_deltas: u64,
    reasoning_bytes: u64,
    tool_calls: Vec<String>,
    tool_call_deltas: u64,
    keepalives: u64,
    error_count: u64,
    last_error: Option<String>,
    usage: TokenUsage,
    emitted_events: u64,
    cadence: StreamCadenceTracker,
}

impl ActiveStreamState {
    fn ingest_event(&mut self, mut event: NormalizedStreamEvent) {
        if let NormalizedStreamEvent::StreamError { message, .. } = &mut event {
            *message = sanitize_error_text(message, 256);
        }
        match &event {
            NormalizedStreamEvent::StreamStart {
                model,
                response_id,
                upstream_provider,
            } => {
                if let Some(m) = model {
                    self.model = Some(m.clone());
                }
                if let Some(id) = response_id {
                    self.response_id = Some(id.clone());
                }
                if let Some(up) = upstream_provider {
                    self.upstream_provider = Some(up.clone());
                }
            }
            NormalizedStreamEvent::TextDelta { bytes, .. } => {
                self.text_deltas = self.text_deltas.saturating_add(1);
                self.text_bytes = self.text_bytes.saturating_add(*bytes as u64);
            }
            NormalizedStreamEvent::ReasoningDelta { bytes, .. } => {
                self.reasoning_deltas = self.reasoning_deltas.saturating_add(1);
                self.reasoning_bytes = self.reasoning_bytes.saturating_add(*bytes as u64);
            }
            NormalizedStreamEvent::ToolCallStart { name, .. } => {
                if self.tool_calls.len() < MAX_SUMMARY_TOOLS
                    && !self.tool_calls.iter().any(|existing| existing == name)
                {
                    self.tool_calls.push(name.clone());
                }
            }
            NormalizedStreamEvent::ToolCallDelta { .. } => {
                self.tool_call_deltas = self.tool_call_deltas.saturating_add(1);
            }
            NormalizedStreamEvent::ToolCallEnd { .. } => {}
            NormalizedStreamEvent::Usage { usage } => {
                self.usage.merge_from(usage);
            }
            NormalizedStreamEvent::Keepalive { .. } => {
                self.keepalives = self.keepalives.saturating_add(1);
            }
            NormalizedStreamEvent::StreamEnd { stop_reason, usage } => {
                if let Some(r) = stop_reason {
                    self.stop_reason = Some(r.clone());
                }
                if let Some(u) = usage {
                    self.usage.merge_from(u);
                }
            }
            NormalizedStreamEvent::StreamError { message, .. } => {
                self.error_count = self.error_count.saturating_add(1);
                self.last_error = Some(message.clone());
            }
        }

        if self.emitted_events < MAX_EVENTS_PER_STREAM {
            self.emitted_events = self.emitted_events.saturating_add(1);
            let record = StreamTapRecord::Event {
                schema: STREAM_TAP_SCHEMA_V1.to_string(),
                seq: self.sink.seq.fetch_add(1, Ordering::Relaxed) + 1,
                t_ms: u64::try_from(self.sink.started.elapsed().as_millis()).unwrap_or(u64::MAX),
                exchange_id: self.exchange_id,
                provider: self.classified.provider,
                protocol: self.classified.protocol,
                harness: self.sink.harness.clone(),
                event,
            };
            self.sink.emit_record(&record);
        }
    }

    fn build_summary(&self, completed: bool) -> StreamSummary {
        let cadence = self.cadence.finish();
        let transport_qos = score_stream_cadence(&cadence, completed && self.error_count == 0);
        StreamSummary {
            exchange_id: self.exchange_id,
            provider: self.classified.provider,
            protocol: self.classified.protocol,
            framing: self.classified.framing,
            harness: self.sink.harness.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            status: self.status,
            model: self.model.clone(),
            response_id: self.response_id.clone(),
            upstream_provider: self.upstream_provider.clone(),
            trace_id: self.trace_id.clone(),
            stop_reason: self.stop_reason.clone(),
            text_deltas: self.text_deltas,
            text_bytes: self.text_bytes,
            reasoning_deltas: self.reasoning_deltas,
            reasoning_bytes: self.reasoning_bytes,
            tool_calls: self.tool_calls.clone(),
            tool_call_deltas: self.tool_call_deltas,
            keepalives: self.keepalives,
            error_count: self.error_count,
            last_error: self.last_error.clone(),
            usage: self.usage.clone(),
            cadence,
            transport_qos,
            completed,
        }
    }
}

/// Per-exchange incremental passive stream decoder.
pub struct ActiveStreamTap {
    framer: ActiveFramer,
    adapter: Box<dyn ProviderAdapter>,
    state: ActiveStreamState,
    finished: bool,
}

impl ActiveStreamTap {
    #[allow(clippy::too_many_arguments)]
    fn new(
        sink: Arc<StreamTapSink>,
        exchange_id: u64,
        classified: ClassifiedStream,
        host: String,
        path: String,
        status: u16,
        initial_model: Option<String>,
        trace_id: Option<String>,
        started: Instant,
        unexpected_compression: bool,
    ) -> Self {
        let framer = match classified.framing {
            StreamFraming::Sse => ActiveFramer::Sse(IncrementalSseFramer::new(MAX_SSE_FRAME_BYTES)),
            StreamFraming::AwsEventStream => {
                ActiveFramer::AwsEventStream(AwsEventStreamFramer::new(MAX_EVENTSTREAM_FRAME_BYTES))
            }
            StreamFraming::Ndjson => ActiveFramer::Ndjson(NdjsonFramer::new(MAX_NDJSON_LINE_BYTES)),
        };
        let adapter = build_adapter(classified.protocol);
        Self {
            framer,
            adapter,
            state: ActiveStreamState {
                sink,
                exchange_id,
                classified,
                host: sanitize_label(&host, 253),
                path: sanitize_label(&path, 512),
                status,
                model: initial_model
                    .map(|m| sanitize_label(&m, 160))
                    .filter(|m| !m.is_empty()),
                response_id: None,
                upstream_provider: None,
                trace_id,
                stop_reason: None,
                text_deltas: 0,
                text_bytes: 0,
                reasoning_deltas: 0,
                reasoning_bytes: 0,
                tool_calls: Vec::new(),
                tool_call_deltas: 0,
                keepalives: 0,
                error_count: 0,
                last_error: None,
                usage: TokenUsage::default(),
                emitted_events: 0,
                cadence: StreamCadenceTracker::start(started, unexpected_compression),
            },
            finished: false,
        }
    }

    /// Passively observe one response body chunk as it streams downstream,
    /// ingesting normalized events inline without buffering a chunk-wide vector.
    pub fn on_chunk(&mut self, chunk: &[u8]) {
        if self.finished || chunk.is_empty() {
            return;
        }
        self.state.cadence.record_bytes(chunk.len());
        let adapter = &mut self.adapter;
        let state = &mut self.state;
        match &mut self.framer {
            ActiveFramer::Sse(framer) => {
                framer.push_chunk(chunk, |ev| {
                    state.cadence.record_event();
                    for parsed in adapter.on_sse(&ev) {
                        state.ingest_event(parsed);
                    }
                });
            }
            ActiveFramer::AwsEventStream(framer) => {
                framer.push_chunk(chunk, |msg| {
                    state.cadence.record_event();
                    match msg {
                        Ok(frame) => {
                            for parsed in adapter.on_aws_eventstream(&frame) {
                                state.ingest_event(parsed);
                            }
                        }
                        Err(err) => state.ingest_event(NormalizedStreamEvent::StreamError {
                            error_type: Some("eventstream_decode".to_string()),
                            code: None,
                            message: err,
                        }),
                    }
                });
            }
            ActiveFramer::Ndjson(framer) => {
                framer.push_chunk(chunk, |line| {
                    state.cadence.record_event();
                    for parsed in adapter.on_ndjson(line) {
                        state.ingest_event(parsed);
                    }
                });
            }
        }
    }

    /// Finalize the stream, flush any trailing buffered bytes, and emit the summary.
    pub fn finish(mut self, stream_error: Option<&str>) -> StreamSummary {
        self.finalize(stream_error)
    }

    fn finalize(&mut self, stream_error: Option<&str>) -> StreamSummary {
        if self.finished {
            return self.state.build_summary(stream_error.is_none());
        }
        self.finished = true;
        let adapter = &mut self.adapter;
        let state = &mut self.state;
        match &mut self.framer {
            ActiveFramer::Sse(framer) => {
                framer.finish(|ev| {
                    for parsed in adapter.on_sse(&ev) {
                        state.ingest_event(parsed);
                    }
                });
            }
            ActiveFramer::AwsEventStream(framer) => {
                framer.finish();
            }
            ActiveFramer::Ndjson(framer) => {
                framer.finish(|line| {
                    for parsed in adapter.on_ndjson(line) {
                        state.ingest_event(parsed);
                    }
                });
            }
        }
        if let Some(err) = stream_error {
            self.state.ingest_event(NormalizedStreamEvent::StreamError {
                error_type: Some("transport_error".to_string()),
                code: None,
                message: sanitize_error_text(err, 256),
            });
        }
        let completed = stream_error.is_none() && self.state.status < 400;
        let summary = self.state.build_summary(completed);
        self.state.sink.record_summary(summary.clone());
        summary
    }
}

impl Drop for ActiveStreamTap {
    fn drop(&mut self) {
        if !self.finished {
            drop(self.finalize(Some("stream dropped before completion")));
        }
    }
}

/// Extract a validated W3C `trace_id` from request headers if `traceparent` is present.
pub fn extract_trace_id_from_headers<'a, I>(headers: I) -> Option<String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("traceparent") {
            return parse_w3c_traceparent_id(value);
        }
    }
    None
}

/// Report returned by offline passive stream analysis (`genesis-wiretap streams inspect`).
#[derive(Clone, Debug, Serialize)]
pub struct StreamAnalysisReport {
    pub schema: String,
    pub source: String,
    pub streams: Vec<StreamSummary>,
    pub truncated: bool,
    pub provider_counts: BTreeMap<String, usize>,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_reasoning_tokens: u64,
    pub buffering_warnings: usize,
}

struct PendingRequest {
    target: String,
    host: Option<String>,
    hint: RequestHint,
    trace_id: Option<String>,
}

struct CaptureReplayer {
    sink: Arc<StreamTapSink>,
    requests: BTreeMap<u64, PendingRequest>,
    active_lossless: BTreeMap<u64, ActiveStreamTap>,
    active_wire_sse: BTreeMap<u64, ActiveStreamTap>,
    summaries: Vec<StreamSummary>,
    indexed: BTreeMap<(usize, u64), StreamSummary>,
    session_idx: usize,
    seen_wire_zero: bool,
    truncated: bool,
}

impl CaptureReplayer {
    fn new(sink: Arc<StreamTapSink>) -> Self {
        Self {
            sink,
            requests: BTreeMap::new(),
            active_lossless: BTreeMap::new(),
            active_wire_sse: BTreeMap::new(),
            summaries: Vec::new(),
            indexed: BTreeMap::new(),
            session_idx: 0,
            seen_wire_zero: false,
            truncated: false,
        }
    }

    fn record_completed(&mut self, summary: StreamSummary) {
        if self.summaries.len() < MAX_OFFLINE_SUMMARIES {
            self.indexed
                .insert((self.session_idx, summary.exchange_id), summary.clone());
            self.summaries.push(summary);
        } else {
            self.truncated = true;
        }
    }

    fn flush_wire_session(&mut self) {
        let active = std::mem::take(&mut self.active_wire_sse);
        for (_, tap) in active {
            let summary = tap.finish(None);
            self.record_completed(summary);
        }
        self.requests = BTreeMap::new();
    }

    fn insert_request(&mut self, id: u64, req: PendingRequest) {
        if self.requests.len() >= MAX_REPLAY_PENDING_REQUESTS
            && let Some((&oldest, _)) = self.requests.first_key_value()
        {
            self.requests.remove(&oldest);
        }
        self.requests.insert(id, req);
    }

    fn insert_active_stream(
        map: &mut BTreeMap<u64, ActiveStreamTap>,
        id: u64,
        tap: ActiveStreamTap,
        summaries: &mut Vec<StreamSummary>,
        truncated: &mut bool,
    ) {
        if map.len() >= MAX_REPLAY_ACTIVE_STREAMS
            && let Some((&oldest, _)) = map.first_key_value()
            && let Some(evicted) = map.remove(&oldest)
        {
            let summary = evicted.finish(Some("evicted due to offline concurrency cap"));
            if summaries.len() < MAX_OFFLINE_SUMMARIES {
                summaries.push(summary);
            } else {
                *truncated = true;
            }
        }
        map.insert(id, tap);
    }

    fn ingest_line(&mut self, line_no: usize, line: &str) -> Result<(), String> {
        if let Ok(event) = serde_json::from_str::<LosslessEvent>(line) {
            self.ingest_lossless(event);
            return Ok(());
        }
        if let Ok(event) = serde_json::from_str::<WireEvent>(line) {
            self.ingest_wire_event(&event);
            return Ok(());
        }
        Err(format!("line {line_no}: unrecognized capture record"))
    }

    fn ingest_lossless(&mut self, event: LosslessEvent) {
        match event {
            LosslessEvent::Request {
                exchange,
                target,
                headers,
                body,
                ..
            } => {
                let host = find_raw_header(&headers, "host").map(str::to_string);
                let trace_id = extract_trace_id_from_headers(
                    headers.iter().map(|h| (h.name.as_str(), h.value.as_str())),
                );
                let hint = match body {
                    CaptureBody::Text { text } => extract_request_hint(text.as_bytes()),
                    _ => RequestHint::default(),
                };
                self.insert_request(
                    exchange,
                    PendingRequest {
                        target,
                        host,
                        hint,
                        trace_id,
                    },
                );
            }
            LosslessEvent::ResponseHead {
                exchange,
                status,
                headers,
                ..
            } => {
                if let Some(tap) = self.start_from_raw_headers(exchange, status, &headers) {
                    Self::insert_active_stream(
                        &mut self.active_lossless,
                        exchange,
                        tap,
                        &mut self.summaries,
                        &mut self.truncated,
                    );
                }
            }
            LosslessEvent::StreamFrame {
                exchange,
                stream,
                body,
                ..
            } => {
                if let Some(tap) = self.active_lossless.get_mut(&exchange) {
                    let bytes = decode_capture_body(&body);
                    if !bytes.is_empty() {
                        tap.on_chunk(&bytes);
                        if stream == StreamKind::Sse && !bytes.ends_with(b"\n\n") {
                            tap.on_chunk(b"\n\n");
                        }
                    }
                }
            }
            LosslessEvent::StreamEnd { exchange, .. } => {
                self.requests.remove(&exchange);
                if let Some(tap) = self.active_lossless.remove(&exchange) {
                    let summary = tap.finish(None);
                    self.record_completed(summary);
                }
            }
            LosslessEvent::ExchangeFailed {
                exchange, reason, ..
            } => {
                self.requests.remove(&exchange);
                if let Some(tap) = self.active_lossless.remove(&exchange) {
                    let summary = tap.finish(Some(&reason));
                    self.record_completed(summary);
                }
            }
            LosslessEvent::Response {
                exchange,
                status,
                headers,
                body,
                ..
            } => {
                if let Some(mut tap) = self.start_from_raw_headers(exchange, status, &headers) {
                    let bytes = decode_capture_body(&body);
                    tap.on_chunk(&bytes);
                    let summary = tap.finish(None);
                    self.record_completed(summary);
                }
                self.requests.remove(&exchange);
            }
            LosslessEvent::Note { .. } => {}
        }
    }

    fn start_from_raw_headers(
        &self,
        exchange: u64,
        status: u16,
        headers: &[crate::capture::RawHeader],
    ) -> Option<ActiveStreamTap> {
        let req = self.requests.get(&exchange)?;
        let ct = find_raw_header(headers, "content-type");
        let ce = find_raw_header(headers, "content-encoding");
        self.sink.start_exchange(
            exchange,
            &req.target,
            req.host.as_deref(),
            req.hint.clone(),
            req.trace_id.clone(),
            status,
            ct,
            ce,
            Instant::now(),
        )
    }

    fn ingest_wire_event(&mut self, event: &WireEvent) {
        let is_zero = matches!(
            event,
            WireEvent::Request { seq: 0, .. }
                | WireEvent::Response { seq: 0, .. }
                | WireEvent::WsFrame { seq: 0, .. }
                | WireEvent::Verdict { seq: 0, .. }
                | WireEvent::Note { seq: 0, .. }
        );
        if is_zero {
            if self.seen_wire_zero {
                self.flush_wire_session();
                self.session_idx = self.session_idx.saturating_add(1);
            }
            self.seen_wire_zero = true;
        }
        match event {
            WireEvent::Request {
                id,
                path,
                headers,
                raw_headers,
                body,
                ..
            } => {
                let pairs = crate::log::header_pairs(headers, raw_headers);
                let host = find_header_ci(&pairs, "host").map(str::to_string);
                let trace_id = extract_trace_id_from_headers(pairs.iter().copied());
                let hint = body
                    .as_deref()
                    .map(|b| extract_request_hint(b.as_bytes()))
                    .unwrap_or_default();
                self.insert_request(
                    *id,
                    PendingRequest {
                        target: path.clone(),
                        host,
                        hint,
                        trace_id,
                    },
                );
            }
            WireEvent::Response {
                id,
                status,
                headers,
                raw_headers,
                body,
                body_base64,
                streamed,
                ..
            } => {
                if *status < 200 {
                    // Retain pending request across interim 1xx responses (e.g. 100 Continue).
                    return;
                }
                let Some(req) = self.requests.remove(id) else {
                    return;
                };
                let pairs = crate::log::header_pairs(headers, raw_headers);
                let ct = find_header_ci(&pairs, "content-type");
                let ce = find_header_ci(&pairs, "content-encoding");
                let Some(mut tap) = self.sink.start_exchange(
                    *id,
                    &req.target,
                    req.host.as_deref(),
                    req.hint,
                    req.trace_id,
                    *status,
                    ct,
                    ce,
                    Instant::now(),
                ) else {
                    return;
                };
                if *streamed && body.is_none() && body_base64.is_none() {
                    // Proxy-streamed SSE responses emit subsequent `WireEvent::Note` chunks (`sse[<id>] ...`).
                    if let Some(previous) = self.active_wire_sse.remove(id) {
                        let summary = previous.finish(None);
                        self.record_completed(summary);
                    }
                    Self::insert_active_stream(
                        &mut self.active_wire_sse,
                        *id,
                        tap,
                        &mut self.summaries,
                        &mut self.truncated,
                    );
                    return;
                }
                if let Some(b64) = body_base64
                    && let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64)
                {
                    tap.on_chunk(&raw);
                } else if let Some(text) = body {
                    tap.on_chunk(text.as_bytes());
                }
                let summary = tap.finish(None);
                self.record_completed(summary);
            }
            WireEvent::Note { text, .. } => {
                self.ingest_wire_sse_note(text);
            }
            WireEvent::WsFrame { .. } | WireEvent::Verdict { .. } => {}
        }
    }

    fn ingest_wire_sse_note(&mut self, text: &str) {
        let Some(rest) = text.strip_prefix("sse[") else {
            return;
        };
        let Some((id_str, payload)) = rest.split_once("] ") else {
            return;
        };
        let Ok(id) = id_str.parse::<u64>() else {
            return;
        };
        if payload.starts_with("note cap (") {
            return;
        }
        if payload.starts_with("idle timeout")
            || payload.starts_with("stream error:")
            || payload.starts_with("client stalled")
        {
            if let Some(tap) = self.active_wire_sse.remove(&id) {
                let summary = tap.finish(Some(payload));
                self.record_completed(summary);
            }
            return;
        }
        if let Some(tap) = self.active_wire_sse.get_mut(&id) {
            tap.on_chunk(payload.as_bytes());
        }
    }

    fn into_report(mut self, source: String) -> StreamAnalysisReport {
        for (_, tap) in std::mem::take(&mut self.active_lossless) {
            let summary = tap.finish(Some("lossless capture ended without stream_end"));
            self.record_completed(summary);
        }
        for (_, tap) in std::mem::take(&mut self.active_wire_sse) {
            let summary = tap.finish(None);
            self.record_completed(summary);
        }
        build_analysis_report(source, self.summaries, self.truncated)
    }
    fn into_indexed(mut self) -> BTreeMap<(usize, u64), StreamSummary> {
        for (_, tap) in std::mem::take(&mut self.active_lossless) {
            let summary = tap.finish(Some("lossless capture ended without stream_end"));
            self.record_completed(summary);
        }
        self.flush_wire_session();
        self.indexed
    }
}

fn find_header_ci<'a>(pairs: &[(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
}

fn find_raw_header<'a>(headers: &'a [crate::capture::RawHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn build_analysis_report(
    source: String,
    streams: Vec<StreamSummary>,
    truncated: bool,
) -> StreamAnalysisReport {
    let mut provider_counts = BTreeMap::new();
    let mut total_input_tokens = 0u64;
    let mut total_output_tokens = 0u64;
    let mut total_reasoning_tokens = 0u64;
    let mut buffering_warnings = 0usize;
    for s in &streams {
        *provider_counts
            .entry(s.provider.as_str().to_string())
            .or_insert(0) += 1;
        total_input_tokens = total_input_tokens.saturating_add(s.usage.input_tokens.unwrap_or(0));
        total_output_tokens =
            total_output_tokens.saturating_add(s.usage.output_tokens.unwrap_or(0));
        total_reasoning_tokens =
            total_reasoning_tokens.saturating_add(s.usage.reasoning_tokens.unwrap_or(0));
        if s.cadence.buffering_suspected {
            buffering_warnings += 1;
        }
    }
    StreamAnalysisReport {
        schema: STREAM_TAP_SCHEMA_V1.to_string(),
        source,
        streams,
        truncated,
        provider_counts,
        total_input_tokens,
        total_output_tokens,
        total_reasoning_tokens,
        buffering_warnings,
    }
}

/// Replay already-loaded `WireEvent` records through all matching provider
/// stream adapters in memory and index summaries by `(session_idx, exchange_id)`
/// so multi-session concatenated logs never misattribute streams across sessions.
pub fn analyze_wire_events_indexed(
    events: &[WireEvent],
) -> Result<BTreeMap<(usize, u64), StreamSummary>, String> {
    let sink = Arc::new(StreamTapSink::open(None, ProviderFilter::default(), None)?);
    let mut replayer = CaptureReplayer::new(sink);
    for event in events.iter().take(MAX_ANALYZE_LINES) {
        replayer.ingest_wire_event(event);
    }
    Ok(replayer.into_indexed())
}

/// Replay already-loaded `WireEvent` records through all matching provider
/// stream adapters in memory (bounded by `MAX_ANALYZE_LINES`, zero second disk read).
pub fn analyze_wire_events(
    events: &[WireEvent],
    source: &str,
) -> Result<StreamAnalysisReport, String> {
    let sink = Arc::new(StreamTapSink::open(None, ProviderFilter::default(), None)?);
    let mut replayer = CaptureReplayer::new(sink);
    for event in events.iter().take(MAX_ANALYZE_LINES) {
        replayer.ingest_wire_event(event);
    }
    Ok(replayer.into_report(source.to_string()))
}

/// Replay a saved `WireEvent` JSONL or `LosslessEvent` JSONL capture file
/// through all matching provider stream adapters offline.
pub fn analyze_capture_file(
    path: &Path,
    filter: &ProviderFilter,
    harness: Option<String>,
) -> Result<StreamAnalysisReport, String> {
    let path_str = path.to_string_lossy();
    let (mut reader, _) = open_bounded_jsonl_reader(&path_str, MAX_ANALYZE_CAPTURE_BYTES)?;
    let sink = Arc::new(StreamTapSink::open(None, filter.clone(), harness)?);
    let mut replayer = CaptureReplayer::new(sink);
    let mut lines_seen = 0usize;

    let limits = JsonlStreamLimits {
        max_total_bytes: MAX_ANALYZE_CAPTURE_BYTES,
        max_line_bytes: MAX_EVENTSTREAM_FRAME_BYTES.max(DEFAULT_LINE_FLOOR_BYTES),
        max_records: Some(MAX_ANALYZE_LINES),
        line_floor_bytes: DEFAULT_LINE_FLOOR_BYTES,
    };
    stream_jsonl_lines::<String, _>(&mut reader, &path_str, limits, |line_no, _raw, content| {
        lines_seen += 1;
        if lines_seen > MAX_ANALYZE_LINES {
            return Ok(StreamControl::Stop);
        }
        if content.iter().all(u8::is_ascii_whitespace) {
            return Ok(StreamControl::Continue);
        }
        let raw_line = std::str::from_utf8(content)
            .map_err(|err| format!("line {line_no}: invalid UTF-8: {err}"))?;
        replayer.ingest_line(line_no, raw_line.trim())?;
        Ok(StreamControl::Continue)
    })?;

    Ok(replayer.into_report(path_str.into_owned()))
}

fn decode_capture_body(body: &CaptureBody) -> Vec<u8> {
    match body {
        CaptureBody::Empty => Vec::new(),
        CaptureBody::Text { text } => text.as_bytes().to_vec(),
        CaptureBody::Base64 { base64, .. } | CaptureBody::Truncated { base64, .. } => {
            base64::engine::general_purpose::STANDARD
                .decode(base64)
                .unwrap_or_default()
        }
    }
}
