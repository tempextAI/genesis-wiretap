//! Helpers applying declarative HTTP rules and WebSocket replay validation in `proxy`.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::http::header::{CONTENT_LENGTH, HeaderName, HeaderValue, TRANSFER_ENCODING};
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;

use crate::http_client::parse_http_url;
use crate::rules::HttpMockResponse;

use super::ws::WsReplayFrame;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WsReplayBody {
    pub(super) id: Option<u64>,
    pub(super) frames: Vec<WsReplayFrame>,
}

pub(super) fn host_from_request(headers: &HeaderMap, upstream: &str) -> String {
    if let Some(host) = headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return strip_host_port(host).to_string();
    }
    parse_http_url(upstream)
        .map(|parsed| parsed.host)
        .unwrap_or_default()
}

fn strip_host_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[')
        && let Some((ipv6, _)) = rest.split_once(']')
    {
        return ipv6;
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => {
            name
        }
        _ => host,
    }
}

pub(super) fn header_pairs_from_map(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut pairs = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        pairs.push((
            name.as_str().to_string(),
            String::from_utf8_lossy(value.as_bytes()).into_owned(),
        ));
    }
    pairs
}

pub(super) fn apply_header_mutation(
    headers: &mut HeaderMap,
    set_headers: &BTreeMap<String, String>,
    remove_headers: &[String],
    body_changed: bool,
    new_body_len: usize,
) {
    for name in remove_headers {
        if let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(&header_name);
        }
    }
    for (name, value) in set_headers {
        if let (Ok(header_name), Ok(header_value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.insert(header_name, header_value);
        }
    }
    if body_changed {
        headers.remove(TRANSFER_ENCODING);
        if let Ok(len_value) = HeaderValue::from_str(&new_body_len.to_string()) {
            headers.insert(CONTENT_LENGTH, len_value);
        }
    }
}

pub(super) fn mock_response_to_axum(mock: &HttpMockResponse) -> (StatusCode, HeaderMap, Vec<u8>) {
    let status = StatusCode::from_u16(mock.status).unwrap_or(StatusCode::OK);
    let mut headers = HeaderMap::new();
    for (name, value) in &mock.headers {
        if let (Ok(header_name), Ok(header_value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.insert(header_name, header_value);
        }
    }
    if !headers.contains_key(CONTENT_LENGTH)
        && let Ok(len_value) = HeaderValue::from_str(&mock.body.len().to_string())
    {
        headers.insert(CONTENT_LENGTH, len_value);
    }
    (status, headers, mock.body.clone())
}

pub(super) async fn maybe_sleep(delay_ms: u64) {
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
}

pub(super) fn build_ws_replay_url(upstream: &str, path_query: &str) -> Result<String, String> {
    if !path_query.starts_with('/') || path_query.starts_with("//") {
        return Err(format!(
            "ws-replay: captured path must start with a single '/': {path_query:?}"
        ));
    }
    let parsed =
        parse_http_url(upstream).map_err(|error| format!("ws-replay upstream: {error}"))?;
    let ws_scheme = if parsed.is_https() { "wss" } else { "ws" };
    Ok(format!("{ws_scheme}://{}{}", parsed.authority, path_query))
}
