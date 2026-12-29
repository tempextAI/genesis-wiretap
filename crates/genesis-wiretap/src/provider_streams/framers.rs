//! Incremental, bounded wire stream framers (SSE, AWS EventStream, NDJSON),
//! W3C traceparent validation, and stream cadence / proxy-buffering analysis.

use std::collections::BTreeMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::capture::find_sse_frame_end;

/// Maximum buffered bytes for one SSE event block before forced overflow flush.
pub const MAX_SSE_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum buffered bytes for one binary AWS EventStream frame.
pub const MAX_EVENTSTREAM_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum header count parsed from one AWS EventStream frame.
pub const MAX_EVENTSTREAM_HEADERS: usize = 64;
/// Maximum buffered bytes for one NDJSON line before forced overflow drop.
pub const MAX_NDJSON_LINE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum inter-event timing gaps retained for percentile cadence analysis.
pub const MAX_CADENCE_GAPS: usize = 4096;
/// Idle buffer retention floor after frames drain.
const FRAMER_IDLE_FLOOR: usize = 64 * 1024;
/// Minimum binary AWS EventStream frame size: 12-byte prelude + 4-byte message CRC.
const AWS_EVENTSTREAM_MIN_FRAME_BYTES: usize = 16;
const AWS_EVENTSTREAM_PRELUDE_BYTES: usize = 12;
const TRACEPARENT_LEN: usize = 55;

/// One parsed Server-Sent Events block.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
    pub comment: Option<String>,
    pub is_done: bool,
}

/// Incremental bounded SSE event reassembler.
pub struct IncrementalSseFramer {
    pending: Vec<u8>,
    scan_pos: usize,
    max_frame_bytes: usize,
    overflow_count: u64,
    dropping_until_delimiter: bool,
    drop_tail: [u8; 3],
    drop_tail_len: usize,
}

impl IncrementalSseFramer {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            pending: Vec::new(),
            scan_pos: 0,
            max_frame_bytes: max_frame_bytes.max(1024),
            overflow_count: 0,
            dropping_until_delimiter: false,
            drop_tail: [0; 3],
            drop_tail_len: 0,
        }
    }

    pub fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    /// Push a transport chunk and invoke `on_event` for each completed SSE block.
    pub fn push_chunk(&mut self, chunk: &[u8], mut on_event: impl FnMut(SseEvent)) {
        self.push_chunk_inner(chunk, &mut on_event);
    }

    fn push_chunk_inner(&mut self, chunk: &[u8], on_event: &mut dyn FnMut(SseEvent)) {
        if chunk.is_empty() {
            return;
        }
        let mut offset = 0usize;
        while offset < chunk.len() {
            if self.dropping_until_delimiter {
                if let Some(resume_at) = self.skip_until_sse_delimiter(&chunk[offset..]) {
                    offset += resume_at;
                    self.dropping_until_delimiter = false;
                    self.drop_tail_len = 0;
                    continue;
                }
                return;
            }
            let room = self
                .max_frame_bytes
                .saturating_add(1)
                .saturating_sub(self.pending.len())
                .max(1);
            let take = (chunk.len() - offset).min(room);
            self.pending
                .extend_from_slice(&chunk[offset..offset + take]);
            offset += take;

            let mut consumed = 0usize;
            let mut cursor = self.scan_pos.saturating_sub(3);
            while let Some((frame_end, next_start)) =
                find_sse_frame_end(&self.pending, cursor.max(consumed))
            {
                let frame = &self.pending[consumed..frame_end];
                if frame.len() > self.max_frame_bytes {
                    self.overflow_count = self.overflow_count.saturating_add(1);
                } else if let Some(ev) = parse_sse_block(frame) {
                    on_event(ev);
                }
                consumed = next_start;
                cursor = next_start;
            }
            if consumed > 0 {
                let remaining = self.pending.len().saturating_sub(consumed);
                self.pending.copy_within(consumed.., 0);
                self.pending.truncate(remaining);
                self.scan_pos = 0;
                self.maybe_shrink();
            }
            self.scan_pos = self.pending.len();
            if self.pending.len() > self.max_frame_bytes {
                self.overflow_count = self.overflow_count.saturating_add(1);
                let snapshot = std::mem::take(&mut self.pending);
                self.scan_pos = 0;
                if let Some(ev) = parse_sse_block(&snapshot[..self.max_frame_bytes]) {
                    on_event(ev);
                }
                self.dropping_until_delimiter = true;
                self.remember_drop_tail(&snapshot);
                self.maybe_shrink();
            }
        }
    }

    fn remember_drop_tail(&mut self, bytes: &[u8]) {
        let keep = bytes.len().min(3);
        let start = bytes.len() - keep;
        self.drop_tail[..keep].copy_from_slice(&bytes[start..]);
        self.drop_tail_len = keep;
    }

    fn skip_until_sse_delimiter(&mut self, slice: &[u8]) -> Option<usize> {
        let prefix_len = self.drop_tail_len;
        if prefix_len > 0 {
            let head_take = slice.len().min(3);
            let mut probe = [0u8; 6];
            probe[..prefix_len].copy_from_slice(&self.drop_tail[..prefix_len]);
            probe[prefix_len..prefix_len + head_take].copy_from_slice(&slice[..head_take]);
            if let Some((_, next_start)) = find_sse_frame_end(&probe[..prefix_len + head_take], 0) {
                return Some(next_start.saturating_sub(prefix_len));
            }
        }
        if let Some((_, next_start)) = find_sse_frame_end(slice, 0) {
            return Some(next_start);
        }
        if slice.len() >= 3 {
            let src_start = slice.len() - 3;
            self.drop_tail.copy_from_slice(&slice[src_start..]);
            self.drop_tail_len = 3;
        } else {
            let mut combined = [0u8; 6];
            combined[..prefix_len].copy_from_slice(&self.drop_tail[..prefix_len]);
            let total = prefix_len + slice.len();
            combined[prefix_len..total].copy_from_slice(slice);
            let keep = total.min(3);
            self.drop_tail[..keep].copy_from_slice(&combined[total - keep..total]);
            self.drop_tail_len = keep;
        }
        None
    }

    /// Flush any remaining unterminated SSE bytes at end-of-stream.
    pub fn finish(&mut self, mut on_event: impl FnMut(SseEvent)) {
        self.dropping_until_delimiter = false;
        self.drop_tail_len = 0;
        if !self.pending.is_empty() {
            let snapshot = std::mem::take(&mut self.pending);
            self.scan_pos = 0;
            if let Some(ev) = parse_sse_block(&snapshot) {
                on_event(ev);
            }
        }
        self.maybe_shrink();
    }

    fn maybe_shrink(&mut self) {
        let target = self.pending.len().max(FRAMER_IDLE_FLOOR);
        if self.pending.capacity() > target.saturating_mul(4)
            || (self.pending.is_empty() && self.pending.capacity() > FRAMER_IDLE_FLOOR)
        {
            self.pending.shrink_to(target);
        }
    }
}

/// Parse one `\n\n`-delimited SSE block into structured fields.
pub fn parse_sse_block(raw: &[u8]) -> Option<SseEvent> {
    let text = String::from_utf8_lossy(raw);
    let mut event: Option<String> = None;
    let mut id: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut data_lines: Vec<&str> = Vec::new();

    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix(':') {
            let cleaned = super::wirepulse_bridge::sanitize_label(rest, 128);
            if !cleaned.is_empty() && comment.is_none() {
                comment = Some(cleaned);
            }
            continue;
        }
        let (field, value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => {
                let cleaned = super::wirepulse_bridge::sanitize_label(value, 128);
                if !cleaned.is_empty() {
                    event = Some(cleaned);
                }
            }
            "data" => data_lines.push(value),
            "id" if !value.contains('\0') && !value.is_empty() => {
                let cleaned = super::wirepulse_bridge::sanitize_label(value, 128);
                if !cleaned.is_empty() {
                    id = Some(cleaned);
                }
            }
            _ => {}
        }
    }

    if event.is_none() && data_lines.is_empty() && comment.is_none() && id.is_none() {
        return None;
    }
    let data = data_lines.join("\n");
    let is_done = data.trim() == "[DONE]";
    Some(SseEvent {
        event,
        data,
        id,
        comment,
        is_done,
    })
}

/// One decoded binary AWS EventStream frame (`application/vnd.amazon.eventstream`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AwsEventStreamMessage {
    pub message_type: Option<String>,
    pub event_type: Option<String>,
    pub exception_type: Option<String>,
    pub content_type: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub payload: Vec<u8>,
}

/// Incremental pure-Rust decoder for AWS binary EventStream frames.
pub struct AwsEventStreamFramer {
    pending: Vec<u8>,
    max_frame_bytes: usize,
    corrupt_frames: u64,
}

impl AwsEventStreamFramer {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            pending: Vec::new(),
            max_frame_bytes: max_frame_bytes.max(AWS_EVENTSTREAM_MIN_FRAME_BYTES),
            corrupt_frames: 0,
        }
    }

    pub fn corrupt_frames(&self) -> u64 {
        self.corrupt_frames
    }

    /// Push binary transport bytes and invoke `on_message` for each valid frame.
    pub fn push_chunk(
        &mut self,
        chunk: &[u8],
        mut on_message: impl FnMut(Result<AwsEventStreamMessage, String>),
    ) {
        self.push_chunk_inner(chunk, &mut on_message);
    }

    fn push_chunk_inner(
        &mut self,
        chunk: &[u8],
        on_message: &mut dyn FnMut(Result<AwsEventStreamMessage, String>),
    ) {
        if chunk.is_empty() {
            return;
        }
        let mut offset = 0usize;
        while offset < chunk.len() {
            let room = self
                .max_frame_bytes
                .saturating_add(1)
                .saturating_sub(self.pending.len())
                .max(1);
            let take = (chunk.len() - offset).min(room);
            self.pending
                .extend_from_slice(&chunk[offset..offset + take]);
            offset += take;

            let mut consumed = 0usize;
            loop {
                let available = self.pending.len().saturating_sub(consumed);
                if available < AWS_EVENTSTREAM_PRELUDE_BYTES {
                    break;
                }
                let slice = &self.pending[consumed..];
                let total_len = read_be_u32(slice, 0) as usize;
                let headers_len = read_be_u32(slice, 4) as usize;
                let expected_prelude_crc = read_be_u32(slice, 8);
                let actual_prelude_crc = crc32_ieee(&slice[..8]);

                if actual_prelude_crc != expected_prelude_crc {
                    self.corrupt_frames = self.corrupt_frames.saturating_add(1);
                    self.pending = Vec::new();
                    on_message(Err("aws eventstream prelude crc mismatch".to_string()));
                    return;
                }
                if total_len < AWS_EVENTSTREAM_MIN_FRAME_BYTES
                    || total_len > self.max_frame_bytes
                    || headers_len > total_len.saturating_sub(AWS_EVENTSTREAM_MIN_FRAME_BYTES)
                {
                    self.corrupt_frames = self.corrupt_frames.saturating_add(1);
                    self.pending = Vec::new();
                    on_message(Err(format!(
                        "aws eventstream frame length {total_len} exceeds bounds"
                    )));
                    return;
                }
                if available < total_len {
                    break;
                }
                let frame_crc_offset = total_len - 4;
                let expected_msg_crc = read_be_u32(slice, frame_crc_offset);
                let actual_msg_crc = crc32_ieee(&slice[..frame_crc_offset]);
                let parsed = if actual_msg_crc != expected_msg_crc {
                    self.corrupt_frames = self.corrupt_frames.saturating_add(1);
                    Err("aws eventstream message crc mismatch".to_string())
                } else {
                    decode_aws_eventstream_frame(
                        &slice[AWS_EVENTSTREAM_PRELUDE_BYTES..frame_crc_offset],
                        headers_len,
                    )
                };
                consumed += total_len;
                on_message(parsed);
            }
            if consumed > 0 {
                let remaining = self.pending.len().saturating_sub(consumed);
                self.pending.copy_within(consumed.., 0);
                self.pending.truncate(remaining);
                self.maybe_shrink();
            }
        }
    }

    pub fn finish(&mut self) {
        self.pending = Vec::new();
    }

    fn maybe_shrink(&mut self) {
        let target = self.pending.len().max(FRAMER_IDLE_FLOOR);
        if self.pending.capacity() > target.saturating_mul(4)
            || (self.pending.is_empty() && self.pending.capacity() > FRAMER_IDLE_FLOOR)
        {
            self.pending.shrink_to(target);
        }
    }
}

fn decode_aws_eventstream_frame(
    body: &[u8],
    headers_len: usize,
) -> Result<AwsEventStreamMessage, String> {
    if headers_len > body.len() {
        return Err("aws eventstream header length exceeds frame".to_string());
    }
    let header_bytes = &body[..headers_len];
    let payload = body[headers_len..].to_vec();
    let mut headers = BTreeMap::new();
    let mut pos = 0usize;
    let mut count = 0usize;

    while pos < header_bytes.len() {
        if count >= MAX_EVENTSTREAM_HEADERS {
            return Err("aws eventstream exceeded maximum header count".to_string());
        }
        let name_len = *header_bytes
            .get(pos)
            .ok_or_else(|| "truncated aws eventstream header name length".to_string())?
            as usize;
        pos += 1;
        let name_end = pos.saturating_add(name_len);
        let name_slice = header_bytes
            .get(pos..name_end)
            .ok_or_else(|| "truncated aws eventstream header name".to_string())?;
        let name = String::from_utf8_lossy(name_slice).into_owned();
        pos = name_end;

        let value_type = *header_bytes
            .get(pos)
            .ok_or_else(|| "truncated aws eventstream header value type".to_string())?;
        pos += 1;

        let value = match value_type {
            0 => "true".to_string(),
            1 => "false".to_string(),
            2 => {
                let v = *header_bytes
                    .get(pos)
                    .ok_or_else(|| "truncated aws eventstream byte header".to_string())?;
                pos += 1;
                (v as i8).to_string()
            }
            3 => {
                let slice = header_bytes
                    .get(pos..pos + 2)
                    .ok_or_else(|| "truncated aws eventstream int16 header".to_string())?;
                pos += 2;
                i16::from_be_bytes([slice[0], slice[1]]).to_string()
            }
            4 => {
                let slice = header_bytes
                    .get(pos..pos + 4)
                    .ok_or_else(|| "truncated aws eventstream int32 header".to_string())?;
                pos += 4;
                i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]).to_string()
            }
            5 => {
                let slice = header_bytes
                    .get(pos..pos + 8)
                    .ok_or_else(|| "truncated aws eventstream int64 header".to_string())?;
                pos += 8;
                i64::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ])
                .to_string()
            }
            6 | 7 => {
                let len_slice = header_bytes
                    .get(pos..pos + 2)
                    .ok_or_else(|| "truncated aws eventstream string/bytes length".to_string())?;
                pos += 2;
                let vlen = u16::from_be_bytes([len_slice[0], len_slice[1]]) as usize;
                let val_end = pos.saturating_add(vlen);
                let val_slice = header_bytes
                    .get(pos..val_end)
                    .ok_or_else(|| "truncated aws eventstream string/bytes value".to_string())?;
                pos = val_end;
                if value_type == 7 {
                    String::from_utf8_lossy(val_slice).into_owned()
                } else {
                    format!("[{} bytes]", val_slice.len())
                }
            }
            8 => {
                let slice = header_bytes
                    .get(pos..pos + 8)
                    .ok_or_else(|| "truncated aws eventstream timestamp header".to_string())?;
                pos += 8;
                i64::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ])
                .to_string()
            }
            9 => {
                if header_bytes.get(pos..pos + 16).is_none() {
                    return Err("truncated aws eventstream uuid header".to_string());
                }
                pos += 16;
                "[uuid]".to_string()
            }
            other => {
                return Err(format!(
                    "unsupported aws eventstream header value type {other}"
                ));
            }
        };
        headers.insert(name, value);
        count += 1;
    }

    Ok(AwsEventStreamMessage {
        message_type: headers.get(":message-type").cloned(),
        event_type: headers.get(":event-type").cloned(),
        exception_type: headers.get(":exception-type").cloned(),
        content_type: headers.get(":content-type").cloned(),
        headers,
        payload,
    })
}

/// Encode one binary AWS EventStream frame (for protocol tests and fixtures).
pub fn encode_aws_eventstream_frame(headers: &[(&str, &str)], payload: &[u8]) -> Vec<u8> {
    let mut header_buf = Vec::with_capacity(headers.len().saturating_mul(32));
    for (name, value) in headers {
        let name_bytes = name.as_bytes();
        let val_bytes = value.as_bytes();
        header_buf.push(u8::try_from(name_bytes.len()).unwrap_or(u8::MAX));
        header_buf.extend_from_slice(&name_bytes[..name_bytes.len().min(u8::MAX as usize)]);
        header_buf.push(7); // UTF-8 string header
        let vlen = u16::try_from(val_bytes.len()).unwrap_or(u16::MAX);
        header_buf.extend_from_slice(&vlen.to_be_bytes());
        header_buf.extend_from_slice(&val_bytes[..usize::from(vlen)]);
    }
    let headers_len = u32::try_from(header_buf.len()).unwrap_or(u32::MAX);
    let total_len = u32::try_from(
        AWS_EVENTSTREAM_PRELUDE_BYTES
            .saturating_add(header_buf.len())
            .saturating_add(payload.len())
            .saturating_add(4),
    )
    .unwrap_or(u32::MAX);

    let mut frame = Vec::with_capacity(total_len as usize);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&headers_len.to_be_bytes());
    let prelude_crc = crc32_ieee(&frame[..8]);
    frame.extend_from_slice(&prelude_crc.to_be_bytes());
    frame.extend_from_slice(&header_buf);
    frame.extend_from_slice(payload);
    let msg_crc = crc32_ieee(&frame);
    frame.extend_from_slice(&msg_crc.to_be_bytes());
    frame
}

fn read_be_u32(bytes: &[u8], offset: usize) -> u32 {
    let Some(slice) = bytes.get(offset..offset + 4) else {
        return 0;
    };
    u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
}

/// Standard IEEE 802.3 CRC-32 (polynomial `0xEDB8_8320`) used by AWS EventStream.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Incremental O(N) bounded newline-delimited JSON line framer (Ollama / local routers).
pub struct NdjsonFramer {
    pending: Vec<u8>,
    scan_pos: usize,
    max_line_bytes: usize,
    overflow_count: u64,
    dropping_until_newline: bool,
}

impl NdjsonFramer {
    pub fn new(max_line_bytes: usize) -> Self {
        Self {
            pending: Vec::new(),
            scan_pos: 0,
            max_line_bytes: max_line_bytes.max(1024),
            overflow_count: 0,
            dropping_until_newline: false,
        }
    }

    pub fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    pub fn push_chunk(&mut self, chunk: &[u8], mut on_line: impl FnMut(&str)) {
        self.push_chunk_inner(chunk, &mut on_line);
    }

    fn push_chunk_inner(&mut self, chunk: &[u8], on_line: &mut dyn FnMut(&str)) {
        if chunk.is_empty() {
            return;
        }
        let mut offset = 0usize;
        while offset < chunk.len() {
            if self.dropping_until_newline {
                if let Some(rel_nl) = chunk[offset..].iter().position(|&b| b == b'\n') {
                    offset += rel_nl + 1;
                    self.dropping_until_newline = false;
                    continue;
                }
                return;
            }
            let room = self
                .max_line_bytes
                .saturating_add(1)
                .saturating_sub(self.pending.len())
                .max(1);
            let take = (chunk.len() - offset).min(room);
            self.pending
                .extend_from_slice(&chunk[offset..offset + take]);
            offset += take;

            let mut consumed = 0usize;
            let mut search_from = self.scan_pos;
            while let Some(rel_nl) = self.pending[search_from..].iter().position(|&b| b == b'\n') {
                let end = search_from + rel_nl;
                let slice = &self.pending[consumed..end];
                let slice = slice.strip_suffix(b"\r").unwrap_or(slice);
                if slice.len() > self.max_line_bytes {
                    self.overflow_count = self.overflow_count.saturating_add(1);
                } else if !slice.is_empty() {
                    let text = String::from_utf8_lossy(slice);
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        on_line(trimmed);
                    }
                }
                consumed = end + 1;
                search_from = consumed;
            }
            if consumed > 0 {
                let remaining = self.pending.len().saturating_sub(consumed);
                self.pending.copy_within(consumed.., 0);
                self.pending.truncate(remaining);
                self.scan_pos = self.pending.len();
                self.maybe_shrink();
            } else {
                self.scan_pos = self.pending.len();
            }
            if self.pending.len() > self.max_line_bytes {
                self.overflow_count = self.overflow_count.saturating_add(1);
                self.pending = Vec::new();
                self.scan_pos = 0;
                self.dropping_until_newline = true;
            }
        }
    }

    pub fn finish(&mut self, mut on_line: impl FnMut(&str)) {
        self.dropping_until_newline = false;
        self.scan_pos = 0;
        if !self.pending.is_empty() {
            let snapshot = std::mem::take(&mut self.pending);
            let text = String::from_utf8_lossy(&snapshot);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                on_line(trimmed);
            }
        }
        self.maybe_shrink();
    }

    fn maybe_shrink(&mut self) {
        let target = self.pending.len().max(FRAMER_IDLE_FLOOR);
        if self.pending.capacity() > target.saturating_mul(4)
            || (self.pending.is_empty() && self.pending.capacity() > FRAMER_IDLE_FLOOR)
        {
            self.pending.shrink_to(target);
        }
    }
}

/// Passive stream arrival cadence and proxy-buffering diagnosis.
/// Aligned with WirePulse Wave 5 `SseReport` cadence semantics.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StreamCadenceReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttfe_ms: Option<f64>,
    pub elapsed_ms: f64,
    pub events_received: u64,
    pub bytes_read: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_gap_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_gap_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_gap_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_gap_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_ratio: Option<f64>,
    pub unexpected_compression: bool,
    pub buffering_suspected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffering_reason: Option<String>,
}

/// Incremental timing tracker for one passive stream exchange.
pub struct StreamCadenceTracker {
    started: Instant,
    last_event: Option<Instant>,
    ttfe_ms: Option<f64>,
    events_received: u64,
    bytes_read: u64,
    gaps_ms: Vec<f64>,
    unexpected_compression: bool,
}

impl StreamCadenceTracker {
    pub fn start(started: Instant, unexpected_compression: bool) -> Self {
        Self {
            started,
            last_event: None,
            ttfe_ms: None,
            events_received: 0,
            bytes_read: 0,
            gaps_ms: Vec::new(),
            unexpected_compression,
        }
    }

    pub fn record_bytes(&mut self, len: usize) {
        self.bytes_read = self.bytes_read.saturating_add(len as u64);
    }

    pub fn record_event_at(&mut self, now: Instant) {
        self.events_received = self.events_received.saturating_add(1);
        if self.ttfe_ms.is_none() {
            self.ttfe_ms = Some(round1(
                now.saturating_duration_since(self.started).as_secs_f64() * 1000.0,
            ));
        }
        if let Some(prev) = self.last_event
            && self.gaps_ms.len() < MAX_CADENCE_GAPS
        {
            let gap = now.saturating_duration_since(prev).as_secs_f64() * 1000.0;
            self.gaps_ms.push(gap);
        }
        self.last_event = Some(now);
    }

    pub fn record_event(&mut self) {
        self.record_event_at(Instant::now());
    }

    pub fn finish(&self) -> StreamCadenceReport {
        self.finish_at(Instant::now())
    }

    pub fn finish_at(&self, now: Instant) -> StreamCadenceReport {
        let elapsed_ms = round1(now.saturating_duration_since(self.started).as_secs_f64() * 1000.0);
        let mut sorted = self.gaps_ms.clone();
        sorted.sort_by(f64::total_cmp);
        let min_gap_ms = sorted.first().copied().map(round1);
        let p50_gap_ms = nearest_percentile(&sorted, 50);
        let p95_gap_ms = nearest_percentile(&sorted, 95);
        let max_gap_ms = sorted.last().copied().map(round1);

        let (burst_ratio, buffering_suspected, buffering_reason) =
            analyze_buffering(self.unexpected_compression, self.ttfe_ms, &sorted);

        StreamCadenceReport {
            ttfe_ms: self.ttfe_ms,
            elapsed_ms,
            events_received: self.events_received,
            bytes_read: self.bytes_read,
            min_gap_ms,
            p50_gap_ms,
            p95_gap_ms,
            max_gap_ms,
            burst_ratio,
            unexpected_compression: self.unexpected_compression,
            buffering_suspected,
            buffering_reason,
        }
    }
}

fn analyze_buffering(
    unexpected_compression: bool,
    ttfe_ms: Option<f64>,
    sorted_gaps: &[f64],
) -> (Option<f64>, bool, Option<String>) {
    if sorted_gaps.is_empty() {
        if unexpected_compression {
            return (
                None,
                true,
                Some("Response uses compressed Content-Encoding on text/event-stream".to_string()),
            );
        }
        return (None, false, None);
    }
    let burst_count = sorted_gaps.iter().filter(|&&g| g <= 2.0).count();
    let burst_ratio = round2(burst_count as f64 / sorted_gaps.len() as f64);
    let p50 = nearest_percentile(sorted_gaps, 50).unwrap_or(0.0);
    let max_gap = sorted_gaps.last().copied().unwrap_or(0.0);
    if unexpected_compression {
        return (
            Some(burst_ratio),
            true,
            Some("Response uses compressed Content-Encoding on text/event-stream".to_string()),
        );
    }
    if sorted_gaps.len() >= 3
        && burst_ratio >= 0.75
        && p50 <= 2.0
        && (ttfe_ms.unwrap_or(0.0) >= 50.0 || max_gap >= 50.0)
    {
        return (
            Some(burst_ratio),
            true,
            Some(
                "Events arrived in <= 2 ms bursts after a delay, consistent with proxy buffering"
                    .to_string(),
            ),
        );
    }
    (Some(burst_ratio), false, None)
}

fn round1(v: f64) -> f64 {
    if v.is_finite() {
        (v * 10.0).round() / 10.0
    } else {
        0.0
    }
}

fn round2(v: f64) -> f64 {
    if v.is_finite() {
        (v * 100.0).round() / 100.0
    } else {
        0.0
    }
}

fn nearest_percentile(sorted: &[f64], pct: usize) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let len = sorted.len();
    let rank = len.saturating_mul(pct).div_ceil(100);
    let idx = rank.saturating_sub(1).min(len.saturating_sub(1));
    sorted.get(idx).copied().map(round1)
}

/// Validate a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) and
/// extract its `(trace_id, parent_id)` pair in lowercase hex.
pub fn parse_w3c_traceparent(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.len() != TRACEPARENT_LEN || !trimmed.is_ascii() {
        return None;
    }
    let mut parts = trimmed.split('-');
    let (Some(ver), Some(trace_id), Some(parent_id), Some(flags), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    if ver != "00"
        || trace_id.len() != 32
        || parent_id.len() != 16
        || flags.len() != 2
        || !is_lower_hex(trace_id)
        || !is_lower_hex(parent_id)
        || !is_lower_hex(flags)
        || is_all_zero(trace_id)
        || is_all_zero(parent_id)
    {
        return None;
    }
    Some((trace_id.to_string(), parent_id.to_string()))
}

/// Validate a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) and
/// extract its 32-character lowercase hex `trace_id`.
pub fn parse_w3c_traceparent_id(raw: &str) -> Option<String> {
    parse_w3c_traceparent(raw).map(|(trace_id, _)| trace_id)
}

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_all_zero(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

/// True when `content_encoding` indicates compression applied to an SSE stream.
pub fn is_unexpected_sse_compression(content_encoding: Option<&str>) -> bool {
    let Some(raw) = content_encoding else {
        return false;
    };
    let lower = raw.trim().to_ascii_lowercase();
    !lower.is_empty() && lower != "identity"
}
