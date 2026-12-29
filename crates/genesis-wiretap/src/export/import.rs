//! Bounded HAR 1.2 importer that converts HAR entries into WireEvent JSONL.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use super::{
    ImportSummary, MAX_IMPORT_BYTES, MAX_IMPORT_ENTRIES, ensure_distinct_paths,
    write_private_atomic,
};
use crate::log::{
    BODY_CAPTURE_LIMIT, WireEvent, bounded_body, raw_headers_if_duplicated, redact_header_value,
};

/// Import a HAR 1.2 JSON file into a `WireEvent` JSONL capture file.
///
/// Fails closed on malformed JSON, missing `log.entries`, oversized input,
/// excess entries, or `in_path == out_path`. Sensitive headers are redacted
/// via [`crate::log::redact_header_value`] and duplicate headers are preserved
/// in `raw_headers`. Output is written atomically with `0600` permissions on
/// Unix.
pub fn import_har(in_path: &str, out_path: &str) -> Result<ImportSummary, String> {
    ensure_distinct_paths(in_path, out_path)?;
    let meta = std::fs::metadata(in_path).map_err(|error| format!("{in_path}: {error}"))?;
    if !meta.is_file() {
        return Err(format!("{in_path} must be a regular file"));
    }

    let text = crate::bounded_io::read_text(in_path, MAX_IMPORT_BYTES)?;
    let root: Value = serde_json::from_str(&text)
        .map_err(|error| format!("{in_path}: malformed HAR JSON: {error}"))?;
    let entries = extract_har_entries(&root, in_path)?;
    let base_epoch_ms = entries
        .first()
        .and_then(|entry| entry.get("startedDateTime"))
        .and_then(Value::as_str)
        .and_then(parse_iso8601_ms);

    let mut jsonl = String::new();
    let mut seq = 0u64;
    let mut event_count = 0usize;

    for (idx, entry) in entries.iter().take(MAX_IMPORT_ENTRIES).enumerate() {
        let added = convert_har_entry(entry, idx, in_path, base_epoch_ms, &mut seq, &mut jsonl)?;
        event_count += added;
    }

    write_private_atomic(Path::new(out_path), jsonl.as_bytes())?;
    Ok(ImportSummary {
        format: "har",
        entries: entries.len(),
        events: event_count,
        out_path: out_path.to_string(),
    })
}

fn extract_har_entries<'a>(root: &'a Value, in_path: &str) -> Result<&'a [Value], String> {
    let log_obj = root
        .get("log")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{in_path}: HAR missing top-level \"log\" object"))?;
    let entries = log_obj
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{in_path}: HAR missing \"log.entries\" array"))?;
    if entries.len() > MAX_IMPORT_ENTRIES {
        return Err(format!(
            "{in_path}: HAR exceeds the {MAX_IMPORT_ENTRIES} entry limit ({} entries)",
            entries.len()
        ));
    }
    Ok(entries.as_slice())
}

fn convert_har_entry(
    entry: &Value,
    idx: usize,
    in_path: &str,
    base_epoch_ms: Option<u64>,
    seq: &mut u64,
    jsonl: &mut String,
) -> Result<usize, String> {
    let entry_obj = entry
        .as_object()
        .ok_or_else(|| format!("{in_path}: HAR entry {idx} must be a JSON object"))?;
    let req_t = entry_obj
        .get("startedDateTime")
        .and_then(Value::as_str)
        .and_then(parse_iso8601_ms)
        .zip(base_epoch_ms)
        .map_or(0u64, |(ts, base)| ts.saturating_sub(base));
    let exchange_id = u64::try_from(idx + 1).unwrap_or(u64::MAX);

    let req_event = build_request_event(entry_obj, idx, in_path, *seq, req_t, exchange_id)?;
    *seq = seq.saturating_add(1);
    append_wire_event(jsonl, &req_event)?;

    let Some(resp_event) = build_response_event(entry_obj, idx, in_path, *seq, req_t, exchange_id)?
    else {
        return Ok(1);
    };
    *seq = seq.saturating_add(1);
    append_wire_event(jsonl, &resp_event)?;
    Ok(2)
}

fn build_request_event(
    entry_obj: &serde_json::Map<String, Value>,
    idx: usize,
    in_path: &str,
    seq: u64,
    req_t: u64,
    exchange_id: u64,
) -> Result<WireEvent, String> {
    let req_obj = entry_obj
        .get("request")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{in_path}: HAR entry {idx} missing \"request\" object"))?;
    let method = req_obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{in_path}: HAR entry {idx} missing request \"method\""))?;
    let url = req_obj
        .get("url")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{in_path}: HAR entry {idx} missing request \"url\""))?;
    let (headers, raw_headers) = parse_har_headers(req_obj.get("headers"), idx)?;
    let body = req_obj
        .get("postData")
        .and_then(Value::as_object)
        .and_then(|post| post.get("text"))
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .and_then(|text| bounded_body(text.as_bytes(), BODY_CAPTURE_LIMIT));
    Ok(WireEvent::Request {
        seq,
        t: req_t,
        id: exchange_id,
        method: method.to_string(),
        path: url.to_string(),
        headers,
        raw_headers,
        http_version: None,
        body_base64: None,
        body,
        side: "client".to_string(),
    })
}

fn build_response_event(
    entry_obj: &serde_json::Map<String, Value>,
    idx: usize,
    in_path: &str,
    seq: u64,
    req_t: u64,
    exchange_id: u64,
) -> Result<Option<WireEvent>, String> {
    let resp_obj = entry_obj
        .get("response")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{in_path}: HAR entry {idx} missing \"response\" object"))?;
    let raw_status = resp_obj
        .get("status")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{in_path}: HAR entry {idx} missing numeric response status"))?;
    let status = u16::try_from(raw_status)
        .ok()
        .filter(|code| *code <= 599)
        .ok_or_else(|| {
            format!("{in_path}: HAR entry {idx} has invalid HTTP status {raw_status}")
        })?;
    if status == 0 {
        return Ok(None);
    }
    let (headers, raw_headers) = parse_har_headers(resp_obj.get("headers"), idx)?;
    let body = resp_obj
        .get("content")
        .and_then(Value::as_object)
        .and_then(|content| content.get("text"))
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .and_then(|text| bounded_body(text.as_bytes(), BODY_CAPTURE_LIMIT));
    let streamed = headers
        .get("content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));
    let ms = entry_obj
        .get("time")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite() && *value >= 0.0)
        .unwrap_or(0.0);
    let elapsed_ms = ms.round() as u64;
    Ok(Some(WireEvent::Response {
        seq,
        t: req_t.saturating_add(elapsed_ms),
        id: exchange_id,
        side: "server".to_string(),
        status,
        headers,
        raw_headers,
        http_version: None,
        body_base64: None,
        body,
        ms,
        streamed,
    }))
}

fn append_wire_event(out: &mut String, event: &WireEvent) -> Result<(), String> {
    let line = serde_json::to_string(event)
        .map_err(|error| format!("serialize imported wire event: {error}"))?;
    out.push_str(&line);
    out.push('\n');
    Ok(())
}

type ParsedHeaders = (BTreeMap<String, String>, Option<Vec<(String, String)>>);

fn parse_har_headers(value: Option<&Value>, entry_idx: usize) -> Result<ParsedHeaders, String> {
    let mut headers = BTreeMap::new();
    let Some(raw) = value else {
        return Ok((headers, None));
    };
    let list = raw
        .as_array()
        .ok_or_else(|| format!("HAR entry {entry_idx}: headers must be a JSON array"))?;
    let mut ordered = Vec::with_capacity(list.len());
    for header in list {
        let name = header
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("HAR entry {entry_idx}: header missing string \"name\""))?;
        let val = header
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("HAR entry {entry_idx}: header missing string \"value\""))?;
        let lower = name.to_ascii_lowercase();
        let redacted = redact_header_value(&lower, val);
        headers.insert(lower.clone(), redacted.clone());
        ordered.push((lower, redacted));
    }
    let raw_headers = raw_headers_if_duplicated(&headers, ordered);
    Ok((headers, raw_headers))
}

struct DateTimeParts {
    year: i64,
    month: u32,
    day: u32,
    hour: u64,
    minute: u64,
    second: u64,
}

fn parse_date_time_prefix(input: &str) -> Option<DateTimeParts> {
    let bytes = input.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = input.get(0..4)?.parse().ok()?;
    let month: u32 = input.get(5..7)?.parse().ok()?;
    let day: u32 = input.get(8..10)?.parse().ok()?;
    let hour: u64 = input.get(11..13)?.parse().ok()?;
    let minute: u64 = input.get(14..16)?.parse().ok()?;
    let second: u64 = input.get(17..19)?.parse().ok()?;
    let valid_date = (1..=12).contains(&month) && (1..=31).contains(&day);
    let valid_time = hour <= 23 && minute <= 59 && second <= 60;
    (valid_date && valid_time).then_some(DateTimeParts {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

fn parse_fractional_millis(input: &str, start: usize) -> Option<(u64, usize)> {
    let bytes = input.as_bytes();
    if bytes.get(start) != Some(&b'.') {
        return Some((0, start));
    }
    let frac_start = start + 1;
    let mut pos = frac_start;
    for _ in 0..9 {
        if bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        } else {
            break;
        }
    }
    let frac = input.get(frac_start..pos)?;
    if frac.is_empty() {
        return None;
    }
    let mut millis = 0u64;
    let mut scale = 100u64;
    for digit in frac.bytes().take(3) {
        millis += u64::from(digit - b'0') * scale;
        scale /= 10;
    }
    Some((millis, pos))
}

fn parse_tz_offset_secs(input: &str, pos: usize) -> Option<i64> {
    let bytes = input.as_bytes();
    match bytes.get(pos) {
        Some(b'Z' | b'z') | None => Some(0),
        Some(sign @ (b'+' | b'-')) => {
            let tz_h: i64 = input.get(pos + 1..pos + 3)?.parse().ok()?;
            let sep_len = usize::from(bytes.get(pos + 3) == Some(&b':'));
            let tz_m: i64 = input
                .get(pos + 3 + sep_len..pos + 5 + sep_len)?
                .parse()
                .ok()?;
            if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
                return None;
            }
            let total = tz_h * 3600 + tz_m * 60;
            Some(if *sign == b'+' { total } else { -total })
        }
        Some(_) => Some(0),
    }
}

/// Parse an RFC 3339 / ISO-8601 timestamp into milliseconds since Unix epoch.
fn parse_iso8601_ms(input: &str) -> Option<u64> {
    let parts = parse_date_time_prefix(input)?;
    let (millis, pos) = parse_fractional_millis(input, 19)?;
    let offset_secs = parse_tz_offset_secs(input, pos)?;
    let days = days_from_civil(parts.year, parts.month, parts.day);
    let time_secs = i64::try_from(parts.hour * 3600 + parts.minute * 60 + parts.second).ok()?;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(time_secs)?
        .checked_sub(offset_secs)?;
    u64::try_from(secs)
        .ok()?
        .checked_mul(1000)?
        .checked_add(millis)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}
