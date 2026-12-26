//! Bounded capture JSONL frame feed conversion for plugin runs.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::bounded_io::{
    DEFAULT_LINE_FLOOR_BYTES, JsonlStreamLimits, StreamControl, open_bounded_jsonl_reader,
    stream_jsonl_lines,
};
use crate::log::{WireEvent, is_truncated_marker};
use crate::plugin_sdk::{
    CaptureFrame, CapturedContent, ContentEncoding, Direction, Redaction, TimestampMs,
};

use super::MAX_CAPTURE_FEED_BYTES;

/// The frame feed built from one capture file.
pub struct CaptureFeed {
    pub frames: Vec<CaptureFrame>,
    /// Request/response entries that could not become frames (unparsable,
    /// invalid, or beyond the frame limit). Notes and verdicts are simply
    /// not frames and are not counted.
    pub skipped: usize,
    /// Provenance decisions made while building the feed, reported as
    /// policy entries so consumers see how timestamps were derived.
    pub notes: Vec<String>,
}

/// Zero-allocation string validator for tail `WireEvent` lines past `limit`.
struct ValidStr;

impl<'de> Deserialize<'de> for ValidStr {
    fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrVisitor;
        impl serde::de::Visitor<'_> for StrVisitor {
            type Value = ValidStr;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string")
            }
            fn visit_str<E: serde::de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(ValidStr)
            }
        }
        deserializer.deserialize_str(StrVisitor)
    }
}

struct ValidStrMap;

impl<'de> Deserialize<'de> for ValidStrMap {
    fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MapVisitor;
        impl<'de> serde::de::Visitor<'de> for MapVisitor {
            type Value = ValidStrMap;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map of strings")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map.next_entry::<ValidStr, ValidStr>()?.is_some() {}
                Ok(ValidStrMap)
            }
        }
        deserializer.deserialize_map(MapVisitor)
    }
}

struct ValidStrVec;

impl<'de> Deserialize<'de> for ValidStrVec {
    fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeqVisitor;
        impl<'de> serde::de::Visitor<'de> for SeqVisitor {
            type Value = ValidStrVec;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of strings")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<ValidStr>()?.is_some() {}
                Ok(ValidStrVec)
            }
        }
        deserializer.deserialize_seq(SeqVisitor)
    }
}

/// Zero-allocation validator for `Vec<(String, String)>` (`raw_headers`) on tail lines.
struct ValidHeaderPairs;

impl<'de> Deserialize<'de> for ValidHeaderPairs {
    fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PairsVisitor;
        impl<'de> serde::de::Visitor<'de> for PairsVisitor {
            type Value = ValidHeaderPairs;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of string header pairs")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<(ValidStr, ValidStr)>()?.is_some() {}
                Ok(ValidHeaderPairs)
            }
        }
        deserializer.deserialize_seq(PairsVisitor)
    }
}

/// Exact `WireEvent` schema mirror used past `limit` so malformed tail lines
/// are rejected identically without allocating body, header, or text strings.
#[derive(Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
enum TailWireEvent {
    Request {
        #[serde(rename = "seq")]
        _seq: u64,
        t: u64,
        #[serde(rename = "id")]
        _id: u64,
        #[serde(rename = "method")]
        _method: ValidStr,
        #[serde(rename = "path")]
        _path: ValidStr,
        #[serde(rename = "headers")]
        _headers: ValidStrMap,
        #[serde(default, rename = "raw_headers")]
        _raw_headers: Option<ValidHeaderPairs>,
        #[serde(default, rename = "http_version")]
        _http_version: Option<ValidStr>,
        #[serde(default, rename = "body")]
        _body: Option<ValidStr>,
        #[serde(default, rename = "body_base64")]
        _body_base64: Option<ValidStr>,
        #[serde(rename = "side")]
        _side: ValidStr,
    },
    Response {
        #[serde(rename = "seq")]
        _seq: u64,
        t: u64,
        #[serde(rename = "id")]
        _id: u64,
        #[serde(rename = "side")]
        _side: ValidStr,
        #[serde(rename = "status")]
        _status: u16,
        #[serde(rename = "headers")]
        _headers: ValidStrMap,
        #[serde(default, rename = "raw_headers")]
        _raw_headers: Option<ValidHeaderPairs>,
        #[serde(default, rename = "http_version")]
        _http_version: Option<ValidStr>,
        #[serde(default, rename = "body")]
        _body: Option<ValidStr>,
        #[serde(default, rename = "body_base64")]
        _body_base64: Option<ValidStr>,
        #[serde(rename = "ms")]
        _ms: f64,
        #[serde(rename = "streamed")]
        _streamed: bool,
    },
    WsFrame {
        #[serde(rename = "seq")]
        _seq: u64,
        t: u64,
        #[serde(rename = "id")]
        _id: u64,
        #[serde(rename = "frame_index")]
        _frame_index: u64,
        #[serde(rename = "side")]
        _side: ValidStr,
        #[serde(rename = "opcode")]
        _opcode: ValidStr,
        #[serde(rename = "masked")]
        _masked: bool,
        #[serde(rename = "len")]
        _len: usize,
        #[serde(default, rename = "body")]
        _body: Option<ValidStr>,
        #[serde(default, rename = "close_code")]
        _close_code: Option<u16>,
    },
    Verdict {
        #[serde(rename = "seq")]
        _seq: u64,
        t: u64,
        #[serde(rename = "id")]
        _id: u64,
        #[serde(rename = "outcome")]
        _outcome: ValidStr,
        #[serde(rename = "reasons")]
        _reasons: ValidStrVec,
    },
    Note {
        #[serde(rename = "seq")]
        _seq: u64,
        t: u64,
        #[serde(rename = "text")]
        _text: ValidStr,
    },
}

fn event_relative_ms(event: &WireEvent) -> u64 {
    match event {
        WireEvent::Request { t, .. }
        | WireEvent::Response { t, .. }
        | WireEvent::WsFrame { t, .. }
        | WireEvent::Note { t, .. }
        | WireEvent::Verdict { t, .. } => *t,
    }
}

/// Convert a capture JSONL log into validated plugin frames. Invalid
/// entries are skipped and counted, never repaired, so the raw capture
/// stays authoritative.
///
/// Timestamp derivation: `WireEvent.t` is milliseconds since capture start,
/// but the plugin contract requires positive Unix-epoch milliseconds. The
/// feed anchors the capture's last event to the capture file's modification
/// time and offsets every event from it — an explicit, recorded
/// approximation. The exact relative time is preserved verbatim in every
/// frame's `capture_relative_ms` attribute.
pub fn frames_from_capture(path: &str, limit: usize) -> Result<CaptureFeed, String> {
    let (mut reader, metadata) = open_bounded_jsonl_reader(path, MAX_CAPTURE_FEED_BYTES)?;
    let mtime_anchor_ms = metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|since_epoch| u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX));
    frames_from_reader(&mut reader, path, mtime_anchor_ms, limit)
}

pub(super) fn frames_from_reader(
    reader: &mut dyn std::io::BufRead,
    source: &str,
    mtime_anchor_ms: Option<u64>,
    limit: usize,
) -> Result<CaptureFeed, String> {
    let placeholder_ts = TimestampMs::new(1).map_err(|error| error.to_string())?;
    let mut last_relative_ms = 0u64;
    let mut skipped = 0usize;
    let mut pending: Vec<(CaptureFrame, u64)> = Vec::new();

    let limits = JsonlStreamLimits {
        max_total_bytes: MAX_CAPTURE_FEED_BYTES,
        max_line_bytes: MAX_CAPTURE_FEED_BYTES,
        max_records: None,
        line_floor_bytes: DEFAULT_LINE_FLOOR_BYTES,
    };

    // Stream once: decode full WireEvents only until `limit`, then extract only
    // the event kind and clock from remaining lines to anchor frame timestamps.
    let _read_bytes =
        stream_jsonl_lines::<String, _>(reader, source, limits, |_line_no, _raw, content| {
            let text = std::str::from_utf8(content)
                .map_err(|error| format!("{source} is not UTF-8: {error}"))?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(StreamControl::Continue);
            }
            if pending.len() < limit {
                let Ok(event) = serde_json::from_str::<WireEvent>(trimmed) else {
                    skipped += 1;
                    return Ok(StreamControl::Continue);
                };
                let rel_t = event_relative_ms(&event);
                last_relative_ms = last_relative_ms.max(rel_t);
                if !matches!(
                    event,
                    WireEvent::Request { .. }
                        | WireEvent::Response { .. }
                        | WireEvent::WsFrame { .. }
                ) {
                    return Ok(StreamControl::Continue);
                }
                match frame_from_event_with_ts(&event, placeholder_ts) {
                    Some(frame) if frame.validate().is_ok() => pending.push((frame, rel_t)),
                    _ => skipped += 1,
                }
            } else {
                let Ok(event) = serde_json::from_str::<TailWireEvent>(trimmed) else {
                    skipped += 1;
                    return Ok(StreamControl::Continue);
                };
                match event {
                    TailWireEvent::Request { t, .. }
                    | TailWireEvent::Response { t, .. }
                    | TailWireEvent::WsFrame { t, .. } => {
                        last_relative_ms = last_relative_ms.max(t);
                        skipped += 1;
                    }
                    TailWireEvent::Note { t, .. } | TailWireEvent::Verdict { t, .. } => {
                        last_relative_ms = last_relative_ms.max(t);
                    }
                }
            }
            Ok(StreamControl::Continue)
        })?;

    let anchor_ms = mtime_anchor_ms.unwrap_or(last_relative_ms);
    // Epoch of the capture start; +1 keeps a t=0 first event representable.
    let base_ms = anchor_ms.saturating_sub(last_relative_ms).saturating_add(1);
    let anchor_note = if mtime_anchor_ms.is_some() {
        format!(
            "frame timestamps anchored to the capture file modification time (base epoch {base_ms} ms); exact relative times are in the capture_relative_ms attribute"
        )
    } else {
        format!(
            "capture file modification time unavailable; frame timestamps are capture-relative plus {base_ms} ms and NOT wall-clock; exact relative times are in the capture_relative_ms attribute"
        )
    };

    let mut frames = Vec::with_capacity(pending.len());
    for (mut frame, rel_t) in pending {
        match TimestampMs::new(base_ms.saturating_add(rel_t)) {
            Ok(observed_at_ms) => {
                frame.observed_at_ms = observed_at_ms;
                frames.push(frame);
            }
            Err(_) => skipped += 1,
        }
    }

    let mut feed = CaptureFeed {
        frames,
        skipped,
        notes: vec![anchor_note],
    };
    if feed.skipped > 0 {
        feed.notes.push(format!(
            "{} capture entries were not fed (unparsable, invalid, or beyond the {limit} frame limit)",
            feed.skipped
        ));
    }
    Ok(feed)
}

pub(super) fn captured_content(body: Option<&String>) -> CapturedContent {
    match body {
        Some(text) => CapturedContent {
            encoding: ContentEncoding::Utf8,
            size_bytes: u64::try_from(text.len()).unwrap_or(u64::MAX),
            hash_blake3: blake3::hash(text.as_bytes()).to_hex().to_string(),
            redaction: Redaction::None,
            truncated: is_truncated_marker(text),
            data: Some(text.clone()),
        },
        None => CapturedContent {
            encoding: ContentEncoding::HashOnly,
            size_bytes: 0,
            hash_blake3: blake3::hash(b"").to_hex().to_string(),
            redaction: Redaction::None,
            truncated: false,
            data: None,
        },
    }
}

#[cfg(test)]
pub(super) fn frame_from_event(event: &WireEvent, base_ms: u64) -> Option<CaptureFrame> {
    let observed_at_ms = TimestampMs::new(base_ms.saturating_add(event_relative_ms(event))).ok()?;
    frame_from_event_with_ts(event, observed_at_ms)
}

fn frame_from_event_with_ts(
    event: &WireEvent,
    observed_at_ms: TimestampMs,
) -> Option<CaptureFrame> {
    match event {
        WireEvent::Request {
            seq,
            t,
            id,
            method,
            path,
            http_version,
            body,
            side,
            ..
        } => {
            let mut attributes = BTreeMap::new();
            attributes.insert("capture_relative_ms".to_string(), serde_json::json!(t));
            attributes.insert("method".to_string(), serde_json::json!(method));
            attributes.insert("path".to_string(), serde_json::json!(path));
            attributes.insert("exchange_id".to_string(), serde_json::json!(id));
            attributes.insert("side".to_string(), serde_json::json!(side));
            if let Some(version) = http_version {
                attributes.insert("http_version".to_string(), serde_json::json!(version));
            }
            Some(CaptureFrame {
                id: format!("req-{seq}"),
                observed_at_ms,
                source: side.clone(),
                direction: if side == "server" {
                    Direction::ServerToClient
                } else {
                    Direction::ClientToServer
                },
                transport: "wiretap-capture".to_string(),
                content: captured_content(body.as_ref()),
                attributes,
            })
        }
        WireEvent::Response {
            seq,
            t,
            id,
            side,
            status,
            http_version,
            body,
            ms,
            streamed,
            ..
        } => {
            let mut attributes = BTreeMap::new();
            attributes.insert("capture_relative_ms".to_string(), serde_json::json!(t));
            attributes.insert("status".to_string(), serde_json::json!(status));
            attributes.insert("exchange_id".to_string(), serde_json::json!(id));
            attributes.insert("side".to_string(), serde_json::json!(side));
            attributes.insert("elapsed_ms".to_string(), serde_json::json!(ms));
            attributes.insert("streamed".to_string(), serde_json::json!(streamed));
            if let Some(version) = http_version {
                attributes.insert("http_version".to_string(), serde_json::json!(version));
            }
            Some(CaptureFrame {
                id: format!("res-{seq}"),
                observed_at_ms,
                source: side.clone(),
                // `side` names the sender. Only a client-sent reply (to a
                // server-initiated request) travels client-to-server; server
                // and HTTP-upstream replies travel server-to-client.
                direction: if side == "client" {
                    Direction::ClientToServer
                } else {
                    Direction::ServerToClient
                },
                transport: "wiretap-capture".to_string(),
                content: captured_content(body.as_ref()),
                attributes,
            })
        }
        WireEvent::WsFrame {
            seq,
            t,
            id,
            frame_index,
            side,
            opcode,
            masked,
            len,
            body,
            close_code,
        } => {
            let mut attributes = BTreeMap::new();
            attributes.insert("capture_relative_ms".to_string(), serde_json::json!(t));
            attributes.insert("exchange_id".to_string(), serde_json::json!(id));
            attributes.insert("side".to_string(), serde_json::json!(side));
            attributes.insert("ws_opcode".to_string(), serde_json::json!(opcode));
            attributes.insert("ws_frame_index".to_string(), serde_json::json!(frame_index));
            attributes.insert("ws_len".to_string(), serde_json::json!(len));
            attributes.insert("ws_masked".to_string(), serde_json::json!(masked));
            if let Some(code) = close_code {
                attributes.insert("ws_close_code".to_string(), serde_json::json!(code));
            }
            Some(CaptureFrame {
                id: format!("ws-{seq}"),
                observed_at_ms,
                source: side.clone(),
                direction: if side == "server" {
                    Direction::ServerToClient
                } else {
                    Direction::ClientToServer
                },
                transport: "websocket".to_string(),
                content: captured_content(body.as_ref()),
                attributes,
            })
        }
        WireEvent::Note { .. } | WireEvent::Verdict { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn ws_frames_convert_to_websocket_plugin_frames_with_expected_attributes() -> TestResult {
        let lines = [
            r#"{"ev":"ws_frame","seq":1,"t":100,"id":9,"frame_index":0,"side":"client","opcode":"text","masked":true,"len":5,"body":"hello"}"#,
            r#"{"ev":"ws_frame","seq":2,"t":120,"id":9,"frame_index":1,"side":"server","opcode":"close","masked":false,"len":2,"body":null,"close_code":1000}"#,
        ]
        .join("\n");
        let mut reader = std::io::BufReader::new(lines.as_bytes());
        let feed = frames_from_reader(&mut reader, "ws.jsonl", Some(50_000), 10)?;
        assert_eq!(feed.skipped, 0);
        assert_eq!(feed.frames.len(), 2);

        let first = &feed.frames[0];
        assert_eq!(first.id, "ws-1");
        assert_eq!(first.transport, "websocket");
        assert_eq!(first.direction, Direction::ClientToServer);
        assert_eq!(
            first.attributes.get("ws_opcode"),
            Some(&serde_json::json!("text"))
        );
        assert_eq!(
            first.attributes.get("ws_frame_index"),
            Some(&serde_json::json!(0))
        );
        assert_eq!(first.attributes.get("ws_len"), Some(&serde_json::json!(5)));
        assert_eq!(
            first.attributes.get("ws_masked"),
            Some(&serde_json::json!(true))
        );
        assert!(!first.attributes.contains_key("ws_close_code"));

        let second = &feed.frames[1];
        assert_eq!(second.id, "ws-2");
        assert_eq!(second.transport, "websocket");
        assert_eq!(second.direction, Direction::ServerToClient);
        assert_eq!(
            second.attributes.get("ws_opcode"),
            Some(&serde_json::json!("close"))
        );
        assert_eq!(
            second.attributes.get("ws_close_code"),
            Some(&serde_json::json!(1000))
        );
        Ok(())
    }

    #[test]
    fn tail_wire_event_validates_ws_frame_http_version_and_body_base64() -> TestResult {
        let valid_lines = [
            r#"{"ev":"request","seq":0,"t":100,"id":1,"method":"POST","path":"/acme.Svc/Call","headers":{},"http_version":"HTTP/2.0","body":null,"body_base64":"AAAAAg==","side":"client"}"#,
            r#"{"ev":"response","seq":1,"t":200,"id":1,"side":"server","status":200,"headers":{},"http_version":"HTTP/2.0","body":null,"body_base64":"AAAAAg==","ms":1.0,"streamed":false}"#,
            r#"{"ev":"ws_frame","seq":2,"t":600,"id":2,"frame_index":0,"side":"client","opcode":"binary","masked":true,"len":4,"body":"abcd","close_code":null}"#,
        ]
        .join("\n");
        let mut reader = std::io::BufReader::new(valid_lines.as_bytes());
        let feed = frames_from_reader(&mut reader, "tail-valid.jsonl", Some(10_000), 1)?;
        assert_eq!(feed.frames.len(), 1);
        assert_eq!(feed.skipped, 2);
        // Anchor 10_000 - last_relative_ms (600) + 1 + rel_t (100) = 9501.
        assert_eq!(feed.frames[0].observed_at_ms.get(), 9501);

        let bad_lines = [
            r#"{"ev":"request","seq":0,"t":100,"id":1,"method":"GET","path":"/a","headers":{},"body":null,"side":"client"}"#,
            r#"{"ev":"ws_frame","seq":1,"t":9999,"id":2,"frame_index":"bad","side":"client","opcode":"text","masked":true,"len":1}"#,
            r#"{"ev":"response","seq":2,"t":8888,"id":1,"side":"server","status":200,"headers":{},"http_version":2,"body":null,"ms":1.0,"streamed":false}"#,
        ]
        .join("\n");
        let mut bad_reader = std::io::BufReader::new(bad_lines.as_bytes());
        let bad_feed = frames_from_reader(&mut bad_reader, "tail-bad.jsonl", Some(10_000), 1)?;
        assert_eq!(bad_feed.frames.len(), 1);
        assert_eq!(bad_feed.skipped, 2);
        // Malformed WsFrame and non-string http_version must not shift clock past 100 ms.
        assert_eq!(bad_feed.frames[0].observed_at_ms.get(), 10_001);
        Ok(())
    }
}
