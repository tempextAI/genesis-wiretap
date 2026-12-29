//! Deterministic derived-capture sanitization with a hash-bound receipt.

mod engine;
mod headers;
mod literals;
mod policy;
mod publish;
mod target;

use engine::*;
use headers::*;
use literals::*;
use policy::*;
use publish::*;
use target::*;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::capture::{LOSSLESS_SCHEMA_V1, LosslessEvent};
use crate::contracts::{
    PLACEHOLDER_SCHEME, SANITIZE_POLICY_SCHEMA, SANITIZE_RECEIPT_SCHEMA, SanitizeAssurance,
    SanitizeCaptureReport, SanitizeCaptureRequest, SanitizeDigest, SanitizeEventSummary,
    SanitizePolicyIdentity, SanitizeReceipt, SanitizeRedactionSummary, SanitizeRuleCount,
    SanitizeSourceDigest,
};
use crate::log::{
    COOKIE_HEADERS, CREDENTIAL_HEADERS, WireEvent, is_credential_shaped_name, is_sensitive_header,
};

const MAX_PATH_BYTES: usize = 4096;
const MAX_SOURCE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_OUTPUT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 96 * 1024 * 1024;
const MAX_POLICY_BYTES: u64 = 1024 * 1024;
const MAX_EVENTS: u64 = 1_000_000;
const MAX_RULES: usize = 256;
const MAX_LITERAL_RULES: usize = 32;
const MAX_LITERAL_BYTES: usize = 64 * 1024;
const WORKER_TIMEOUT: Duration = Duration::from_secs(25);
const ASSURANCE_SCOPE: &str = "recognized_and_configured_secret_classes";
const BUILTIN_POLICY_ID: &str = "builtin";
const BUILTIN_POLICY_REVISION: &str = "1";
const GENERIC_CREDENTIAL_HEADER_RULE_ID: &str = "builtin.header.credential-shaped";
const GENERIC_SECRET_QUERY_RULE_ID: &str = "builtin.query.secret-shaped";

#[derive(Clone, Default)]
pub(crate) struct SanitizeCancellation(Arc<AtomicBool>);

impl SanitizeCancellation {
    pub(crate) fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub enum SanitizeError {
    InvalidArgument(String),
    Operation(String),
}

impl std::fmt::Display for SanitizeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(message) => formatter.write_str(message),
            Self::Operation(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for SanitizeError {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaptureFormat {
    WireEventV1,
    LosslessV1,
}

impl CaptureFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::WireEventV1 => "wire_event_v1",
            Self::LosslessV1 => "lossless_v1",
        }
    }
}

struct CountState {
    kind: RuleKind,
    count: u64,
}

struct Counters {
    rules: BTreeMap<String, CountState>,
    deadline: Instant,
    cancellation: SanitizeCancellation,
    generated_placeholder_bytes: u64,
    expansion_limit: u64,
}

impl Counters {
    fn new(
        policy: &PolicyRules,
        deadline: Instant,
        cancellation: SanitizeCancellation,
        expansion_limit: u64,
    ) -> Self {
        let mut rules = BTreeMap::new();
        for rule in policy
            .headers
            .iter()
            .chain(&policy.json_fields)
            .chain(&policy.query_parameters)
            .chain(&policy.literals)
        {
            rules.insert(
                rule.id.clone(),
                CountState {
                    kind: rule.kind,
                    count: 0,
                },
            );
        }
        Self {
            rules,
            deadline,
            cancellation,
            generated_placeholder_bytes: 0,
            expansion_limit,
        }
    }

    fn increment(&mut self, id: &str) -> Result<(), SanitizeError> {
        self.check_deadline()?;
        self.generated_placeholder_bytes = checked_expansion_size(
            self.generated_placeholder_bytes,
            byte_count(placeholder(id).len())?,
            self.expansion_limit,
        )?;
        let state = self.rules.get_mut(id).ok_or_else(|| {
            SanitizeError::Operation("sanitizer rule counter is unavailable".to_string())
        })?;
        state.count = state.count.checked_add(1).ok_or_else(|| {
            SanitizeError::Operation("sanitizer redaction count overflow".to_string())
        })?;
        Ok(())
    }

    fn check_deadline(&self) -> Result<(), SanitizeError> {
        check_deadline(self.deadline, &self.cancellation)
    }

    fn into_summary(self) -> SanitizeRedactionSummary {
        let mut total = 0u64;
        let by_rule = self
            .rules
            .into_iter()
            .map(|(id, state)| {
                total = total.saturating_add(state.count);
                SanitizeRuleCount {
                    id,
                    kind: state.kind.as_str().to_string(),
                    count: state.count,
                }
            })
            .collect();
        SanitizeRedactionSummary { total, by_rule }
    }
}

fn byte_count(len: usize) -> Result<u64, SanitizeError> {
    u64::try_from(len).map_err(|_| SanitizeError::Operation("byte count overflow".to_string()))
}

fn checked_expansion_size(current: u64, added: u64, limit: u64) -> Result<u64, SanitizeError> {
    let next = current
        .checked_add(added)
        .ok_or_else(|| SanitizeError::Operation("redaction expansion overflow".to_string()))?;
    if next > limit {
        return Err(SanitizeError::Operation(format!(
            "redaction expansion exceeds the {limit} byte limit"
        )));
    }
    Ok(next)
}

#[derive(Default)]
struct EventState {
    read: u64,
    written: u64,
    truncated_bodies: u64,
    failed_exchanges: u64,
}

struct HashState {
    bytes: u64,
    blake3: blake3::Hasher,
    sha256: Sha256,
}

impl HashState {
    fn new() -> Self {
        Self {
            bytes: 0,
            blake3: blake3::Hasher::new(),
            sha256: Sha256::new(),
        }
    }

    fn update(&mut self, bytes: &[u8]) -> Result<(), SanitizeError> {
        self.bytes = self
            .bytes
            .checked_add(byte_count(bytes.len())?)
            .ok_or_else(|| SanitizeError::Operation("artifact byte count overflow".to_string()))?;
        self.blake3.update(bytes);
        self.sha256.update(bytes);
        Ok(())
    }

    fn finish(self) -> SanitizeDigest {
        SanitizeDigest {
            bytes: self.bytes,
            blake3: self.blake3.finalize().to_hex().to_string(),
            sha256: crate::security::hex_lower(&self.sha256.finalize()),
        }
    }
}

/// Derive a sanitized capture and receipt without modifying the source capture.
pub fn run(arguments: &Value) -> Result<SanitizeCaptureReport, SanitizeError> {
    run_with_cancellation(arguments, SanitizeCancellation::default())
}

/// Sanitize bounded JSONL capture bytes in memory using the built-in default
/// redaction policy. Used by the Web Workbench `/__wiretap/export-sanitized`
/// route so captures can be exported safely without leaving temporary files.
pub fn sanitize_jsonl_bytes(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, SanitizeError> {
    if input.len() > max_output_bytes {
        return Err(SanitizeError::Operation(format!(
            "capture exceeds the {max_output_bytes} byte limit"
        )));
    }
    let output_limit = byte_count(max_output_bytes)?;
    let deadline = Instant::now() + WORKER_TIMEOUT;
    let policy = load_policy(None)?;
    let mut counters = Counters::new(
        &policy,
        deadline,
        SanitizeCancellation::default(),
        output_limit,
    );
    let mut output = Vec::with_capacity(input.len().min(max_output_bytes));
    let mut output_hashes = HashState::new();
    let mut event_state = EventState::default();
    let mut capture_format = None;

    let limits = crate::bounded_io::JsonlStreamLimits {
        max_total_bytes: max_output_bytes,
        max_line_bytes: MAX_EVENT_BYTES.saturating_add(2),
        max_records: None,
        line_floor_bytes: crate::bounded_io::DEFAULT_LINE_FLOOR_BYTES,
    };
    let mut reader = std::io::Cursor::new(input);
    crate::bounded_io::stream_jsonl_lines(
        &mut reader,
        "capture",
        limits,
        |_line_no,
         _raw,
         content|
         -> Result<crate::bounded_io::StreamControl, StreamSanitizeError> {
            counters.check_deadline()?;
            if content.iter().all(u8::is_ascii_whitespace) {
                return Ok(crate::bounded_io::StreamControl::Continue);
            }
            let (format, encoded) = encode_sanitized_event(
                content,
                capture_format,
                &mut event_state,
                &policy,
                &mut counters,
                MAX_EVENT_BYTES,
            )?;
            capture_format = Some(format);
            write_encoded_event(&mut output, &mut output_hashes, &encoded, output_limit)?;
            event_state.written = event_state.written.checked_add(1).ok_or_else(|| {
                SanitizeError::Operation("sanitized event count overflow".to_string())
            })?;
            Ok(crate::bounded_io::StreamControl::Continue)
        },
    )
    .map_err(|error| match error {
        StreamSanitizeError::Sanitize(error) => error,
        StreamSanitizeError::Stream(message) => {
            if message.contains(" line ") && message.contains(" exceeds the ") {
                SanitizeError::Operation(format!(
                    "capture event exceeds the {MAX_EVENT_BYTES} byte limit ({message})"
                ))
            } else {
                SanitizeError::Operation(message)
            }
        }
    })?;
    counters.check_deadline()?;
    Ok(output)
}

/// Shared HTTP status-code adapter over [`sanitize_jsonl_bytes`] for Layer-D
/// console surfaces (`proxy`, `console`, `workbench`, `stdio`, `service`).
pub fn sanitize_for_http_status(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, (u16, String)> {
    sanitize_jsonl_bytes(input, max_output_bytes).map_err(|error| match error {
        SanitizeError::InvalidArgument(msg) => (400, msg),
        SanitizeError::Operation(msg)
            if msg.contains("byte limit") || msg.contains("event limit") =>
        {
            (413, msg)
        }
        SanitizeError::Operation(msg) => (500, msg),
    })
}

pub(crate) fn run_with_cancellation(
    arguments: &Value,
    cancellation: SanitizeCancellation,
) -> Result<SanitizeCaptureReport, SanitizeError> {
    run_with_output_limit(arguments, cancellation, MAX_OUTPUT_BYTES)
}

fn validated_request(arguments: &Value) -> Result<SanitizeCaptureRequest, SanitizeError> {
    let Ok(request) = SanitizeCaptureRequest::deserialize(arguments) else {
        return Err(SanitizeError::InvalidArgument(
            "invalid sanitizer arguments".to_string(),
        ));
    };
    validate_path("capture", &request.capture)?;
    validate_path("output", &request.output)?;
    if let Some(path) = request.receipt.as_deref() {
        validate_path("receipt", path)?;
    }
    if let Some(path) = request.policy.as_deref() {
        validate_path("policy", path)?;
    }
    Ok(request)
}

fn run_with_output_limit(
    arguments: &Value,
    cancellation: SanitizeCancellation,
    output_limit: u64,
) -> Result<SanitizeCaptureReport, SanitizeError> {
    let request = validated_request(arguments)?;
    let source_path = PathBuf::from(&request.capture);
    let output_path = PathBuf::from(&request.output);
    let receipt_path = request
        .receipt
        .map(PathBuf::from)
        .unwrap_or_else(|| default_receipt_path(&output_path));
    let (output_path, receipt_path) =
        validate_destinations(&source_path, &output_path, &receipt_path)?;

    let deadline = Instant::now() + WORKER_TIMEOUT;
    let policy = load_policy(request.policy.as_deref().map(Path::new))?;
    let mut counters = Counters::new(&policy, deadline, cancellation.clone(), output_limit);
    let mut source = open_regular_readonly(&source_path, MAX_SOURCE_BYTES, "capture")?;
    let (output_file, mut output_temporary) = create_temporary(&output_path)?;
    let capture = write_sanitized_capture(
        &mut source,
        output_file,
        &policy,
        &mut counters,
        output_limit,
    )?;
    let receipt = verified_receipt(&source_path, capture, policy.identity, counters)?;
    let mut receipt_temporary = write_receipt(
        &receipt_path,
        &receipt,
        &policy.literals,
        deadline,
        &cancellation,
    )?;
    check_deadline(deadline, &cancellation)?;

    // Publish the receipt first so an interrupted two-file publish cannot leave
    // an apparently usable derivative without its integrity metadata.
    publish_temporary(&mut receipt_temporary, &receipt_path)?;
    check_deadline(deadline, &cancellation)?;
    publish_temporary(&mut output_temporary, &output_path)?;

    Ok(SanitizeCaptureReport {
        output: output_path.display().to_string(),
        receipt_path: receipt_path.display().to_string(),
        receipt,
    })
}

struct CaptureSummary {
    format: CaptureFormat,
    events: EventState,
    source: SanitizeDigest,
    output: SanitizeDigest,
}

enum StreamSanitizeError {
    Stream(String),
    Sanitize(SanitizeError),
}

impl From<String> for StreamSanitizeError {
    fn from(message: String) -> Self {
        Self::Stream(message)
    }
}

impl From<SanitizeError> for StreamSanitizeError {
    fn from(error: SanitizeError) -> Self {
        Self::Sanitize(error)
    }
}

/// Hash every source byte, including blank lines, but count and emit only events.
fn write_sanitized_capture(
    source: &mut File,
    output_file: File,
    policy: &PolicyRules,
    counters: &mut Counters,
    output_limit: u64,
) -> Result<CaptureSummary, SanitizeError> {
    let mut reader = BufReader::new(source.take(MAX_SOURCE_BYTES + 1));
    stream_sanitized_capture(
        &mut reader,
        output_file,
        policy,
        counters,
        output_limit,
        MAX_EVENT_BYTES,
    )
}

fn stream_sanitized_capture(
    reader: &mut dyn std::io::BufRead,
    output_file: File,
    policy: &PolicyRules,
    counters: &mut Counters,
    output_limit: u64,
    max_event_bytes: usize,
) -> Result<CaptureSummary, SanitizeError> {
    counters.check_deadline()?;
    let mut output_writer = BufWriter::new(output_file);
    let mut output_hashes = HashState::new();
    let mut source_hashes = HashState::new();
    let mut event_state = EventState::default();
    let mut capture_format = None;

    let max_source_bytes = usize::try_from(MAX_SOURCE_BYTES).map_err(|error| {
        SanitizeError::Operation(format!("source byte limit overflow: {error}"))
    })?;
    // Allow up to 2 EOL bytes (\r\n) on top of a max_event_bytes JSON event.
    let limits = crate::bounded_io::JsonlStreamLimits {
        max_total_bytes: max_source_bytes,
        max_line_bytes: max_event_bytes.saturating_add(2),
        max_records: None,
        line_floor_bytes: crate::bounded_io::DEFAULT_LINE_FLOOR_BYTES,
    };
    crate::bounded_io::stream_jsonl_lines(
        reader,
        "capture",
        limits,
        |_line_no, raw, content| -> Result<crate::bounded_io::StreamControl, StreamSanitizeError> {
            counters.check_deadline()?;
            source_hashes.update(raw)?;
            if source_hashes.bytes > MAX_SOURCE_BYTES {
                return Err(StreamSanitizeError::Sanitize(SanitizeError::Operation(
                    format!("capture exceeds the {MAX_SOURCE_BYTES} byte limit"),
                )));
            }
            if content.iter().all(u8::is_ascii_whitespace) {
                return Ok(crate::bounded_io::StreamControl::Continue);
            }
            let (format, encoded) = encode_sanitized_event(
                content,
                capture_format,
                &mut event_state,
                policy,
                counters,
                max_event_bytes,
            )?;
            capture_format = Some(format);
            write_encoded_event(
                &mut output_writer,
                &mut output_hashes,
                &encoded,
                output_limit,
            )?;
            event_state.written = event_state.written.checked_add(1).ok_or_else(|| {
                SanitizeError::Operation("sanitized event count overflow".to_string())
            })?;
            Ok(crate::bounded_io::StreamControl::Continue)
        },
    )
    .map_err(|error| match error {
        StreamSanitizeError::Sanitize(error) => error,
        StreamSanitizeError::Stream(message) => {
            if message.contains(" line ") && message.contains(" exceeds the ") {
                SanitizeError::Operation(format!(
                    "capture event exceeds the {max_event_bytes} byte limit ({message})"
                ))
            } else {
                SanitizeError::Operation(message)
            }
        }
    })?;

    let format = capture_format
        .ok_or_else(|| SanitizeError::InvalidArgument("capture contains no events".to_string()))?;
    sync_capture(output_writer)?;
    counters.check_deadline()?;
    Ok(CaptureSummary {
        format,
        events: event_state,
        source: source_hashes.finish(),
        output: output_hashes.finish(),
    })
}

fn encode_sanitized_event(
    content: &[u8],
    expected: Option<CaptureFormat>,
    events: &mut EventState,
    policy: &PolicyRules,
    counters: &mut Counters,
    max_event_bytes: usize,
) -> Result<(CaptureFormat, Vec<u8>), SanitizeError> {
    if content.len() > max_event_bytes {
        return Err(SanitizeError::Operation(format!(
            "capture event exceeds the {max_event_bytes} byte limit"
        )));
    }
    events.read = events
        .read
        .checked_add(1)
        .ok_or_else(|| SanitizeError::Operation("capture event count overflow".to_string()))?;
    if events.read > MAX_EVENTS {
        return Err(SanitizeError::Operation(format!(
            "capture exceeds the {MAX_EVENTS} event limit"
        )));
    }
    let Ok(mut event) = serde_json::from_slice::<Value>(content) else {
        return Err(SanitizeError::InvalidArgument(format!(
            "capture line {} is not valid JSON",
            events.read
        )));
    };
    let format = validate_event(&event, expected)?;
    update_event_summary(&event, events);
    sanitize_event(&mut event, policy, counters)?;
    validate_event(&event, Some(format))?;

    let mut encoded = serde_json::to_vec(&event)
        .map_err(|error| SanitizeError::Operation(format!("serialize event: {error}")))?;
    encoded.push(b'\n');
    ensure_no_forbidden_literals(
        &encoded,
        &policy.literals,
        counters.deadline,
        &counters.cancellation,
    )?;
    Ok((format, encoded))
}

/// Check the cumulative limit before writing and hash only a complete write.
fn write_encoded_event(
    writer: &mut impl Write,
    hashes: &mut HashState,
    encoded: &[u8],
    output_limit: u64,
) -> Result<(), SanitizeError> {
    let next_size = hashes
        .bytes
        .checked_add(byte_count(encoded.len())?)
        .ok_or_else(|| SanitizeError::Operation("output byte count overflow".to_string()))?;
    if next_size > output_limit {
        return Err(SanitizeError::Operation(format!(
            "sanitized capture exceeds the {output_limit} byte limit"
        )));
    }
    writer
        .write_all(encoded)
        .map_err(|error| SanitizeError::Operation(format!("write sanitized capture: {error}")))?;
    hashes.update(encoded)
}

fn check_deadline(
    deadline: Instant,
    cancellation: &SanitizeCancellation,
) -> Result<(), SanitizeError> {
    if cancellation.is_cancelled() {
        return Err(SanitizeError::Operation(
            "sanitizer operation was cancelled".to_string(),
        ));
    }
    if Instant::now() >= deadline {
        return Err(SanitizeError::Operation(
            "sanitizer exceeded its 25 second worker deadline".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod line_reader_tests {
    use super::*;
    use std::io::Cursor;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn stream_sanitized_capture_hashes_raw_crlf_and_rejects_oversized_event() -> TestResult {
        let policy = policy_rules(None)?;
        let mut counters = Counters::new(
            &policy,
            Instant::now() + WORKER_TIMEOUT,
            SanitizeCancellation::default(),
            MAX_OUTPUT_BYTES,
        );

        let large_text = "x".repeat(crate::bounded_io::DEFAULT_LINE_FLOOR_BYTES + 1024);
        let first_event = serde_json::json!({
            "ev": "note",
            "seq": 0,
            "t": 0,
            "text": large_text
        })
        .to_string();
        let second_event = r#"{"ev":"note","seq":1,"t":1,"text":"short"}"#;
        let raw = format!("  \r\n{first_event}\r\n\n{second_event}\n");

        let out_path = std::env::temp_dir().join(format!(
            "wiretap-sanitize-stream-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&out_path);
        let out_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&out_path)?;
        let mut reader = BufReader::with_capacity(4096, Cursor::new(raw.as_bytes()));
        let summary = stream_sanitized_capture(
            &mut reader,
            out_file,
            &policy,
            &mut counters,
            MAX_OUTPUT_BYTES,
            first_event.len(),
        );
        let _ = std::fs::remove_file(&out_path);
        let summary = summary?;
        assert_eq!(summary.events.read, 2);
        assert_eq!(summary.events.written, 2);
        assert_eq!(summary.source.bytes, u64::try_from(raw.len())?);
        assert_eq!(
            summary.source.blake3,
            blake3::hash(raw.as_bytes()).to_hex().to_string()
        );
        assert_eq!(
            summary.source.sha256,
            crate::security::hex_lower(&Sha256::digest(raw.as_bytes()))
        );

        // Oversized line without newline must fail closed before buffering past cap.
        let cap = 1024usize;
        let oversized = vec![b'z'; cap + 8192];
        let over_path = std::env::temp_dir().join(format!(
            "wiretap-sanitize-over-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&over_path);
        let over_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&over_path)?;
        let mut over_reader = BufReader::with_capacity(512, Cursor::new(oversized));
        let err = stream_sanitized_capture(
            &mut over_reader,
            over_file,
            &policy,
            &mut counters,
            MAX_OUTPUT_BYTES,
            cap,
        )
        .err()
        .ok_or("expected oversized line to fail")?;
        let _ = std::fs::remove_file(&over_path);
        assert!(err.to_string().contains("capture event exceeds"), "{err}");
        Ok(())
    }
}
