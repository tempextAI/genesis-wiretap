//! Bounded Edit-and-Replay payload validation and execution for `POST /__wiretap/replay`.

use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::contracts::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, REQUEST_TIMEOUT_MS};
use crate::http_client::HttpClient;
use crate::log::{is_hop_by_hop, is_request_framing, is_sensitive_header, redact_header_value};
use crate::mcp_client::validate_web_target_url;
use crate::security::LEASE_HEADER;

const MAX_REPLAY_HEADERS: usize = 64;
const MAX_REPLAY_PATH_BYTES: usize = 4000;
const MAX_REPLAY_METHOD_BYTES: usize = 16;
const MAX_REPLAY_PREVIEW_BYTES: usize = 256 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EditReplayBody {
    #[serde(default)]
    pub(super) id: Option<u64>,
    pub(super) method: String,
    pub(super) path: String,
    #[serde(default)]
    pub(super) headers: Vec<(String, String)>,
    #[serde(default)]
    pub(super) body: Option<String>,
}

#[derive(Debug)]
pub(super) struct ValidatedEditReplay {
    pub(super) source_id: Option<u64>,
    pub(super) method: Method,
    pub(super) path: String,
    pub(super) headers: Vec<(HeaderName, HeaderValue)>,
    pub(super) body: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub(super) struct EditReplayResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) source_id: Option<u64>,
    pub(super) status: u16,
    pub(super) ms: f64,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: String,
    pub(super) truncated: bool,
}

fn is_stripped_replay_header(name: &str) -> bool {
    is_hop_by_hop(name)
        || is_request_framing(name)
        || name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case(LEASE_HEADER)
}

fn validate_method(raw: &str) -> Result<Method, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_REPLAY_METHOD_BYTES {
        return Err("replay: method must be a non-empty HTTP token (<= 16 bytes)".to_string());
    }
    if trimmed.eq_ignore_ascii_case("CONNECT") || trimmed.eq_ignore_ascii_case("TRACE") {
        return Err(format!("replay: method {trimmed:?} is not permitted"));
    }
    Method::from_bytes(trimmed.as_bytes())
        .map_err(|error| format!("replay: invalid HTTP method {trimmed:?}: {error}"))
}

fn validate_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_REPLAY_PATH_BYTES {
        return Err(format!(
            "replay: path must be 1..={MAX_REPLAY_PATH_BYTES} bytes"
        ));
    }
    if !raw.starts_with('/') || raw.starts_with("//") {
        return Err("replay: path must start with a single '/'".to_string());
    }
    if raw
        .bytes()
        .any(|b| !(0x21..0x7f).contains(&b) || b == b'\\' || b == b'#')
    {
        return Err(
            "replay: path must be printable ASCII without whitespace, fragments, or control bytes"
                .to_string(),
        );
    }
    axum::http::uri::PathAndQuery::try_from(raw)
        .map_err(|error| format!("replay: invalid path {raw:?}: {error}"))?;
    Ok(raw.to_string())
}

fn validate_headers(raw: &[(String, String)]) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
    if raw.len() > MAX_REPLAY_HEADERS {
        return Err(format!(
            "replay: header count {} exceeds limit {MAX_REPLAY_HEADERS}",
            raw.len()
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for (name_str, val_str) in raw {
        let trimmed_name = name_str.trim();
        if trimmed_name.is_empty() {
            continue;
        }
        let name = HeaderName::from_bytes(trimmed_name.as_bytes())
            .map_err(|error| format!("replay: invalid header name {trimmed_name:?}: {error}"))?;
        if is_stripped_replay_header(name.as_str()) {
            continue;
        }
        if val_str.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(format!(
                "replay: header {trimmed_name:?} contains CR, LF, or NUL bytes"
            ));
        }
        let value = HeaderValue::from_str(val_str).map_err(|error| {
            format!("replay: invalid value for header {trimmed_name:?}: {error}")
        })?;
        out.push((name, value));
    }
    Ok(out)
}

pub(super) fn parse_and_validate(bytes: &[u8]) -> Result<ValidatedEditReplay, String> {
    let payload: EditReplayBody = serde_json::from_slice(bytes)
        .map_err(|error| format!("replay: invalid JSON payload: {error}"))?;
    let method = validate_method(&payload.method)?;
    let path = validate_path(&payload.path)?;
    let headers = validate_headers(&payload.headers)?;
    let body = payload.body.unwrap_or_default().into_bytes();
    if body.len() > MAX_REQUEST_BYTES {
        return Err(format!("replay: body exceeds {MAX_REQUEST_BYTES} bytes"));
    }
    Ok(ValidatedEditReplay {
        source_id: payload.id,
        method,
        path,
        headers,
        body,
    })
}

pub(super) fn build_axum_request(spec: &ValidatedEditReplay) -> Result<Request, String> {
    let mut builder = Request::builder()
        .method(spec.method.clone())
        .uri(&spec.path);
    for (name, value) in &spec.headers {
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from(spec.body.clone()))
        .map_err(|error| format!("replay: rebuild failed: {error}"))
}

fn summarize_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let key = name.as_str().to_string();
        let val = match value.to_str() {
            Ok(text) => redact_header_value(&key, text),
            Err(_) if is_sensitive_header(&key) => {
                format!("[redacted {} bytes]", value.as_bytes().len())
            }
            Err(_) => format!("[non-utf8 {} bytes]", value.as_bytes().len()),
        };
        out.push((key, val));
    }
    out
}

fn summarize_body(bytes: &[u8]) -> (String, bool) {
    let truncated = bytes.len() > MAX_REPLAY_PREVIEW_BYTES;
    let slice = bytes.get(..MAX_REPLAY_PREVIEW_BYTES).unwrap_or(bytes);
    (String::from_utf8_lossy(slice).into_owned(), truncated)
}

fn json_envelope(
    source_id: Option<u64>,
    status: u16,
    ms: f64,
    headers: Vec<(String, String)>,
    body_bytes: &[u8],
) -> Response {
    let (body, truncated) = summarize_body(body_bytes);
    (
        StatusCode::OK,
        [
            ("x-content-type-options", "nosniff"),
            ("cache-control", "no-store"),
        ],
        axum::Json(EditReplayResponse {
            source_id,
            status,
            ms,
            headers,
            body,
            truncated,
        }),
    )
        .into_response()
}

pub(super) async fn envelope_from_axum_response(
    source_id: Option<u64>,
    response: Response,
    started: Instant,
) -> Response {
    let status = response.status().as_u16();
    let headers = summarize_headers(response.headers());
    let deadline = Duration::from_millis(REQUEST_TIMEOUT_MS);
    let body_bytes = match timeout(
        deadline,
        axum::body::to_bytes(response.into_body(), MAX_RESPONSE_BYTES),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("replay: upstream response exceeded {MAX_RESPONSE_BYTES} bytes"),
            )
                .into_response();
        }
        Err(_elapsed) => {
            return (
                StatusCode::GATEWAY_TIMEOUT,
                format!("replay: upstream response body timed out after {REQUEST_TIMEOUT_MS} ms"),
            )
                .into_response();
        }
    };
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    json_envelope(source_id, status, ms, headers, &body_bytes)
}

async fn send_to_pinned_addrs(
    host: &str,
    addrs: &[std::net::SocketAddr],
    full_url: &str,
    spec: &ValidatedEditReplay,
) -> Result<crate::http_client::HttpResponse, crate::http_client::HttpError> {
    let mut last_err = None;
    for &pinned_addr in addrs {
        let client = HttpClient::builder()
            .connect_timeout(Duration::from_millis(REQUEST_TIMEOUT_MS))
            .timeout(Duration::from_millis(REQUEST_TIMEOUT_MS))
            .no_proxy()
            .resolve(host, pinned_addr)
            .build()?;
        let mut req = client.request(spec.method.clone(), full_url);
        for (name, value) in &spec.headers {
            req = req.header(name, value);
        }
        if !spec.body.is_empty() {
            req = req.body(spec.body.as_slice());
        }
        match req.send().await {
            Ok(resp) => return Ok(resp),
            Err(error) if error.is_connect() => {
                last_err = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(
        last_err.unwrap_or_else(|| crate::http_client::HttpError::Connect {
            url: full_url.to_string(),
            detail: "target resolved to no reachable addresses".to_string(),
        }),
    )
}

pub(super) async fn execute_target_replay(
    target_base: &str,
    spec: ValidatedEditReplay,
) -> Response {
    let full_url = format!("{}{}", target_base.trim_end_matches('/'), spec.path);
    let validated = match validate_web_target_url(&full_url, Some(target_base)).await {
        Ok(target) => target,
        Err(error) => return (StatusCode::BAD_REQUEST, format!("replay: {error}")).into_response(),
    };
    if validated.resolved_addrs.is_empty() {
        return (
            StatusCode::BAD_GATEWAY,
            "replay: target resolved to no addresses",
        )
            .into_response();
    }
    let started = Instant::now();
    let resp = match send_to_pinned_addrs(
        &validated.url.host,
        &validated.resolved_addrs,
        &full_url,
        &spec,
    )
    .await
    {
        Ok(resp) => resp,
        Err(error) if error.is_timeout() => {
            return (StatusCode::GATEWAY_TIMEOUT, format!("replay: {error}")).into_response();
        }
        Err(error) => {
            return (StatusCode::BAD_GATEWAY, format!("replay: {error}")).into_response();
        }
    };
    let status = resp.status().as_u16();
    let headers = summarize_headers(resp.headers());
    let body_bytes = match resp.bytes_bounded(MAX_RESPONSE_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) if error.is_timeout() => {
            return (StatusCode::GATEWAY_TIMEOUT, format!("replay: {error}")).into_response();
        }
        Err(error) => {
            return (StatusCode::BAD_GATEWAY, format!("replay: {error}")).into_response();
        }
    };
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    json_envelope(spec.source_id, status, ms, headers, &body_bytes)
}
