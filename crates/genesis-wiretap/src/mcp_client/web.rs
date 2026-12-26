//! Strictly secured `POST /__wiretap/mcp-invoke` HTTP handler for the Workbench UI.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use axum::Json;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::contracts::{MAX_REQUEST_BYTES, REQUEST_TIMEOUT_MS};
use crate::security::local::not_same_origin;
use crate::security::{LEASE_HEADER, LeaseAuthorizer};

use super::McpCallRequest;
use super::transport::{
    TargetError, TargetPolicy, execute_http_with_validated, validate_web_target_url,
};

const REQUIRED_LEASE_CAPABILITIES: &[&str] = &["net.http"];

#[derive(Clone)]
pub struct McpWebGuard {
    pub listen_addr: SocketAddr,
    pub lease: Option<Arc<LeaseAuthorizer>>,
    pub allowed_upstream: Option<String>,
    pub inflight: Arc<Semaphore>,
}

fn error_response(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let msg = message.into();
    (
        status,
        Json(json!({
            "ok": false,
            "error": msg,
            "code": code,
        })),
    )
        .into_response()
}

fn check_caller_authorization(
    guard: &McpWebGuard,
    uri: &http::Uri,
    headers: &http::HeaderMap,
) -> Option<Response> {
    if let Some(authorizer) = guard.lease.as_ref() {
        let token = headers
            .get(LEASE_HEADER)
            .and_then(|value| value.to_str().ok());
        if let Err(error) = authorizer.authorize(token, REQUIRED_LEASE_CAPABILITIES) {
            return Some(error_response(
                StatusCode::FORBIDDEN,
                "lease.denied",
                format!("wiretap: {error}"),
            ));
        }
        return None;
    }
    if !guard.listen_addr.ip().is_loopback() {
        return Some(error_response(
            StatusCode::FORBIDDEN,
            "lease.required",
            "wiretap: non-loopback MCP invoker requires a capability lease",
        ));
    }
    if let Some(reason) = not_same_origin(uri, headers) {
        return Some(error_response(
            StatusCode::FORBIDDEN,
            "caller.not_local",
            reason,
        ));
    }
    None
}

/// Handle `POST /__wiretap/mcp-invoke` with strict loopback/lease enforcement,
/// body size bounds, HTTP/HTTPS-only deserialization, pinned SSRF/DNS-rebinding
/// validation, bounded concurrency, and a hard timeout.
pub async fn handle_mcp_invoke(guard: McpWebGuard, request: Request) -> Response {
    let started = StdInstant::now();

    // 1. Loopback same-origin / single-use capability lease guard BEFORE reading any body bytes.
    if let Some(refused) = check_caller_authorization(&guard, request.uri(), request.headers()) {
        return refused;
    }

    // 2. Bounded request body read after authorization succeeds.
    let body = match axum::body::to_bytes(request.into_body(), MAX_REQUEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request.too_large",
                format!("request body exceeds {MAX_REQUEST_BYTES} byte limit"),
            );
        }
    };

    // 3. Strict HTTP/HTTPS-only request schema (never accepts stdio/exec).
    let req: McpCallRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "request.invalid",
                format!("invalid MCP invoke request: {error}"),
            );
        }
    };

    // 4. SSRF & DNS-rebinding guard: resolve once and pin the validated SocketAddrs.
    let validated =
        match validate_web_target_url(&req.target_url, guard.allowed_upstream.as_deref()).await {
            Ok(target) => target,
            Err(TargetError::InvalidUrl(msg)) => {
                return error_response(StatusCode::BAD_REQUEST, "target.invalid", msg);
            }
            Err(TargetError::BlockedByPolicy(msg)) => {
                return error_response(StatusCode::FORBIDDEN, "target.blocked", msg);
            }
            Err(TargetError::ResolveFailed(msg)) => {
                return error_response(StatusCode::BAD_GATEWAY, "target.resolve_failed", msg);
            }
        };

    // 5. Bounded concurrency and timeout.
    let Ok(_permit) = Arc::clone(&guard.inflight).try_acquire_owned() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "concurrency.exhausted",
            "too many concurrent MCP invocations",
        );
    };

    let policy = TargetPolicy::Web {
        allowed_upstream: guard.allowed_upstream,
    };
    let future = execute_http_with_validated(req, validated, policy, started);
    match timeout(Duration::from_millis(REQUEST_TIMEOUT_MS), future).await {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(_) => error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "request.timeout",
            format!("MCP invocation exceeded {REQUEST_TIMEOUT_MS} ms timeout"),
        ),
    }
}
