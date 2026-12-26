//! HAR 1.2 JSON exporter preserving duplicate headers and query strings.

use serde_json::{Map, Value, json};

use super::{
    PairedExchange, exchange_matches, header_value_ci, is_http_method, primary_response,
    resolve_http_url,
};
use crate::inspect::FilterExpr;
use crate::log::{WireEvent, header_pairs};

pub(super) fn render(
    exchanges: &[PairedExchange],
    filter: Option<&FilterExpr>,
) -> Result<String, String> {
    let mut entries = Vec::new();
    for exchange in exchanges {
        let WireEvent::Request {
            t,
            method,
            path,
            headers,
            raw_headers,
            http_version: req_http_version,
            body,
            ..
        } = &exchange.req
        else {
            continue;
        };
        if !is_http_method(method) {
            continue;
        }
        if let Some(expr) = filter
            && !exchange_matches(exchange, expr)
        {
            continue;
        }

        let url = resolve_http_url(path, headers, raw_headers);
        let req_headers: Vec<Value> = header_pairs(headers, raw_headers)
            .into_iter()
            .map(|(name, value)| json!({ "name": name, "value": value }))
            .collect();
        let query_string = extract_query_string(&url);
        let body_size = body.as_deref().map_or(0, str::len);
        let req_version = req_http_version.as_deref().unwrap_or("HTTP/1.1");

        let mut request_obj = Map::new();
        request_obj.insert("method".into(), json!(method));
        request_obj.insert("url".into(), json!(url));
        request_obj.insert("httpVersion".into(), json!(req_version));
        request_obj.insert("headers".into(), Value::Array(req_headers));
        request_obj.insert("queryString".into(), Value::Array(query_string));
        request_obj.insert("cookies".into(), json!([]));
        request_obj.insert("headersSize".into(), json!(-1));
        request_obj.insert("bodySize".into(), json!(body_size));
        if let Some(text) = body.as_deref().filter(|text| !text.is_empty()) {
            let mime = header_value_ci(headers, raw_headers, "content-type")
                .unwrap_or("application/octet-stream");
            request_obj.insert(
                "postData".into(),
                json!({
                    "mimeType": mime,
                    "text": text,
                }),
            );
        }

        let (resp_status, time_ms, response_obj) = match primary_response(exchange) {
            Some(WireEvent::Response {
                status,
                headers: resp_headers_map,
                raw_headers: resp_raw_headers,
                http_version: resp_http_version,
                body: resp_body,
                ms,
                ..
            }) => {
                let elapsed = if ms.is_finite() && *ms >= 0.0 {
                    *ms
                } else {
                    0.0
                };
                let resp_headers: Vec<Value> = header_pairs(resp_headers_map, resp_raw_headers)
                    .into_iter()
                    .map(|(name, value)| json!({ "name": name, "value": value }))
                    .collect();
                let resp_text = resp_body.as_deref().unwrap_or("");
                let resp_mime = header_value_ci(resp_headers_map, resp_raw_headers, "content-type")
                    .unwrap_or("");
                let redirect_url =
                    header_value_ci(resp_headers_map, resp_raw_headers, "location").unwrap_or("");
                let resp_version = resp_http_version
                    .as_deref()
                    .or(req_http_version.as_deref())
                    .unwrap_or("HTTP/1.1");
                let obj = json!({
                    "status": status,
                    "statusText": status_text(*status),
                    "httpVersion": resp_version,
                    "headers": resp_headers,
                    "cookies": [],
                    "content": {
                        "size": resp_text.len(),
                        "mimeType": resp_mime,
                        "text": resp_text,
                    },
                    "redirectURL": redirect_url,
                    "headersSize": -1,
                    "bodySize": resp_text.len(),
                });
                (Some(*status), elapsed, obj)
            }
            _ => (
                None,
                0.0,
                json!({
                    "status": 0,
                    "statusText": "",
                    "httpVersion": req_version,
                    "headers": [],
                    "cookies": [],
                    "content": {
                        "size": 0,
                        "mimeType": "",
                        "text": "",
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": 0,
                }),
            ),
        };

        let mut entry = Map::new();
        entry.insert("startedDateTime".into(), json!(format_iso8601_ms(*t)));
        entry.insert("time".into(), json!(time_ms));
        entry.insert("request".into(), Value::Object(request_obj));
        entry.insert("response".into(), response_obj);
        entry.insert("cache".into(), json!({}));
        entry.insert(
            "timings".into(),
            json!({
                "send": 0,
                "wait": time_ms,
                "receive": 0,
            }),
        );
        if resp_status == Some(101) && !exchange.ws_frames.is_empty() {
            entry.insert(
                "_webSocketMessages".into(),
                Value::Array(build_ws_messages(&exchange.ws_frames)),
            );
        }
        entries.push(Value::Object(entry));
    }

    let document = json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "genesis-wiretap",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "entries": entries,
        }
    });
    let mut rendered = serde_json::to_string_pretty(&document)
        .map_err(|error| format!("serialize HAR document: {error}"))?;
    rendered.push('\n');
    Ok(rendered)
}

fn extract_query_string(url: &str) -> Vec<Value> {
    let without_fragment = url.split_once('#').map_or(url, |(head, _)| head);
    let Some((_, query)) = without_fragment.split_once('?') else {
        return Vec::new();
    };
    if query.is_empty() {
        return Vec::new();
    }
    let mut pairs = Vec::new();
    for component in query.split('&') {
        if component.is_empty() {
            continue;
        }
        let (raw_name, raw_value) = component.split_once('=').unwrap_or((component, ""));
        pairs.push(json!({
            "name": percent_decode(raw_name),
            "value": percent_decode(raw_value),
        }));
    }
    pairs
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    for _ in 0..bytes.len() {
        if index >= bytes.len() {
            break;
        }
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
        {
            out.push((hi << 4) | lo);
            index += 3;
        } else if bytes[index] == b'+' {
            out.push(b' ');
            index += 1;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn build_ws_messages(frames: &[WireEvent]) -> Vec<Value> {
    let mut out = Vec::with_capacity(frames.len());
    for frame in frames {
        if let WireEvent::WsFrame {
            t,
            side,
            opcode,
            body,
            ..
        } = frame
        {
            let msg_type = if side == "client" { "send" } else { "receive" };
            let time_secs = (*t as f64) / 1000.0;
            out.push(json!({
                "type": msg_type,
                "time": time_secs,
                "opcode": ws_opcode_number(opcode),
                "data": body.as_deref().unwrap_or(""),
            }));
        }
    }
    out
}

fn ws_opcode_number(opcode: &str) -> u8 {
    if opcode.eq_ignore_ascii_case("text") {
        1
    } else if opcode.eq_ignore_ascii_case("binary") {
        2
    } else if opcode.eq_ignore_ascii_case("close") {
        8
    } else if opcode.eq_ignore_ascii_case("ping") {
        9
    } else if opcode.eq_ignore_ascii_case("pong") {
        10
    } else {
        0
    }
}

fn status_text(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// Format milliseconds since Unix epoch (or capture start) as UTC ISO-8601.
pub(super) fn format_iso8601_ms(ms_since_epoch: u64) -> String {
    let millis = ms_since_epoch % 1000;
    let total_secs = ms_since_epoch / 1000;
    let sec = total_secs % 60;
    let total_mins = total_secs / 60;
    let min = total_mins % 60;
    let total_hours = total_mins / 60;
    let hour = total_hours % 24;
    let days = i64::try_from(total_hours / 24).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Convert days since 1970-01-01 to proleptic Gregorian `(year, month, day)`.
fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}
