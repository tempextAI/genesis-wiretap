//! Capture proxy: sit between any Genesis/opencode client (TUI, web UI,
//! agent app, SDK) and a server, forward each HTTP exchange, and log
//! both directions as wire events. Point the client's base URL at the proxy;
//! nothing else changes.
//!
//! Console surface (never forwarded): `/__wiretap/` serves the live console
//! UI, `/__wiretap/ws` streams events as they land, `/__wiretap/log` returns
//! the JSONL captured so far (backlog for a console attaching mid-flight).

mod console;
mod large;
mod relay;
mod replay_edit;
mod rules_apply;
pub mod ws;

pub use console::{ConsoleRouter, ReplayRoute, SanitizeLogFn};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{FromRequest, Request, State, WebSocketUpgrade};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use futures::StreamExt;
use large::{Exchange, LargeResponse};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::bounded_io;
use crate::contracts::{
    MAX_CONCURRENCY, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, REQUEST_TIMEOUT_MS,
};
use crate::http_client::{HttpClient, HttpResponse};
use crate::log::{
    BODY_LOG_LIMIT, WireEvent, WireFeed, WireLog, bounded_body, bounded_body_base64,
    is_binary_or_grpc_content_type, is_hop_by_hop, is_request_framing, is_sensitive_header,
    raw_headers_if_duplicated, redact_header_value,
};
use crate::security::local::{foreign_caller, foreign_host, not_same_origin};
use crate::security::{KEY_ENV, LEASE_HEADER, LeaseAuthorizer};

// gma:allow(MEM-FOOT-002): single-binary offline console UI (76 KiB), required with zero external file dependencies
pub const CONSOLE_HTML: &str = include_str!("../assets/console.html");
/// The token the served console carries in place of the connector's shapes
/// and lint rules. Substituted once per page serve; never left raw.
const CONSOLE_ASSETS_PLACEHOLDER: &str = "__CONNECTOR_ASSETS__";
/// The token the served console carries for passive built-in preset auto-detection.
const CONSOLE_PRESETS_PLACEHOLDER: &str = "__CONNECTOR_PRESETS__";
/// The token the served console carries for the crate version in HAR exports.
const CONSOLE_VERSION_PLACEHOLDER: &str = "__WIRETAP_VERSION__";
/// The asset blob a console with no `--connector` gets: no shapes, no rules.
const EMPTY_CONSOLE_ASSETS: &str = r#"{"id":null,"shapes":[],"lint":[]}"#;
const RECENTS_CAP: usize = 1024;
const RECENTS_BYTE_BUDGET: usize = MAX_RESPONSE_BYTES;
const CONSOLE_LEASE_CAPABILITY: &str = "fs.read";
const TARGET_REPLAY_LEASE_CAPABILITY: &str = "net.http";
const SSE_MAX_NOTES: usize = 256;
const SSE_NOTE_BODY_LIMIT: usize = 4096;
const _: () = assert!(SSE_NOTE_BODY_LIMIT == 4096);
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct ProxyState {
    pub upstream: String,
    pub log: Arc<WireLog>,
    pub log_path: Option<String>,
    pub client: HttpClient,
    pub recents: Arc<std::sync::Mutex<std::collections::VecDeque<(u64, StoredRequest)>>>,
    /// Shapes and lint rules the console renders, from `--connector`.
    pub console_assets: Option<Arc<crate::connectors::ConsoleAssets>>,
    /// Optional declarative rewrite/mock/fault rule engine (`--rules`).
    pub rules: Option<Arc<crate::rules::RuleEngine>>,
    /// Optional passive LLM provider stream tap (`--stream-log` / `--providers`).
    pub stream_tap: Option<Arc<crate::provider_streams::StreamTapSink>>,
    sanitizer: Option<SanitizeLogFn>,
    max_response_bytes: usize,
    recents_bytes: Arc<std::sync::Mutex<usize>>,
    recents_byte_budget: usize,
    inflight: Arc<Semaphore>,
    request_timeout: Duration,
    console_lease: Option<LeaseAuthorizer>,
    listen_addr: SocketAddr,
}

#[derive(Clone)]
pub struct StoredRequest {
    pub method: String,
    pub path_query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Bytes,
}

impl ProxyState {
    pub fn new(
        upstream: String,
        log: Arc<WireLog>,
        log_path: Option<String>,
    ) -> Result<ProxyState, String> {
        let client = HttpClient::builder()
            .connect_timeout(Duration::from_millis(REQUEST_TIMEOUT_MS))
            .build()
            .map_err(|e| format!("build proxy HTTP client: {e}"))?;
        Ok(ProxyState {
            upstream,
            log,
            log_path,
            client,
            recents: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
            console_assets: None,
            rules: None,
            stream_tap: None,
            sanitizer: None,
            max_response_bytes: MAX_RESPONSE_BYTES,
            recents_bytes: Arc::new(std::sync::Mutex::new(0)),
            recents_byte_budget: RECENTS_BYTE_BUDGET,
            inflight: Arc::new(Semaphore::new(MAX_CONCURRENCY)),
            request_timeout: Duration::from_millis(REQUEST_TIMEOUT_MS),
            console_lease: None,
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        })
    }

    /// Buffer at most this many response bytes. A larger body streams to the
    /// client in full and its log entry keeps a marked prefix.
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> ProxyState {
        self.max_response_bytes = max_response_bytes;
        self
    }

    pub fn with_console_lease(mut self, authorizer: LeaseAuthorizer, required: bool) -> ProxyState {
        self.console_lease = required.then_some(authorizer);
        self
    }

    /// The console's wire shapes and lint rules, loaded from `--connector`.
    pub fn with_console_assets(
        mut self,
        assets: Arc<crate::connectors::ConsoleAssets>,
    ) -> ProxyState {
        self.console_assets = Some(assets);
        self
    }

    /// Attach a declarative HTTP/MCP rule engine (`--rules`).
    pub fn with_rules(mut self, rules: Arc<crate::rules::RuleEngine>) -> ProxyState {
        self.rules = Some(rules);
        self
    }

    /// Attach a passive LLM provider stream tap sink (`--stream-log`).
    pub fn with_stream_tap(
        mut self,
        stream_tap: Arc<crate::provider_streams::StreamTapSink>,
    ) -> ProxyState {
        self.stream_tap = Some(stream_tap);
        self
    }

    /// Attach a Layer-C sanitizer callback for `POST /__wiretap/export-sanitized`.
    pub fn with_sanitizer(mut self, sanitizer: SanitizeLogFn) -> ProxyState {
        self.sanitizer = Some(sanitizer);
        self
    }

    /// Record the listener's bound address for loopback/off-loopback policy checks.
    pub fn with_listen_addr(mut self, listen_addr: SocketAddr) -> ProxyState {
        self.listen_addr = listen_addr;
        self
    }

    pub fn with_concurrency(mut self, limit: usize) -> ProxyState {
        self.inflight = Arc::new(Semaphore::new(limit));
        self
    }

    pub fn with_request_timeout(mut self, request_timeout: Duration) -> ProxyState {
        self.request_timeout = request_timeout;
        self
    }

    pub fn with_recents_byte_budget(mut self, recents_byte_budget: usize) -> ProxyState {
        self.recents_byte_budget = recents_byte_budget;
        self
    }

    /// Reclaim idle memory in the broadcast ring and oversized recent-request deque.
    pub fn trim_idle(&self) {
        self.log.trim_idle();
        if let Ok(mut recents) = self.recents.lock() {
            if recents.is_empty() {
                recents.shrink_to(0);
            } else if recents.capacity() > recents.len().saturating_mul(2) {
                recents.shrink_to_fit();
            }
        }
    }
}

pub fn apply_bind_policy(state: ProxyState, bound: SocketAddr) -> Result<ProxyState, String> {
    let lease = console_lease(bound.ip())?;
    let _ = crate::security::require_off_loopback_tls(bound.ip())?;
    let state = state.with_listen_addr(bound);
    Ok(match lease {
        Some(authorizer) => state.with_console_lease(authorizer, true),
        None => state,
    })
}

/// Off loopback every console needs a lease and TLS for its data, so it needs
/// a lease key plus TLS certificate and key paths. Call this before serving on `ip`.
pub fn console_lease(ip: IpAddr) -> Result<Option<LeaseAuthorizer>, String> {
    if ip.is_loopback() {
        let _ = crate::security::require_off_loopback_tls(ip)?;
        return Ok(None);
    }
    let authorizer = LeaseAuthorizer::from_env()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("a console on a non-loopback address requires {KEY_ENV}"))?;
    let _ = crate::security::require_off_loopback_tls(ip)?;
    Ok(Some(authorizer))
}

/// Require TLS certificate and key material whenever a listener binds off loopback.
pub fn require_off_loopback_tls(
    ip: IpAddr,
) -> Result<Option<(std::path::PathBuf, std::path::PathBuf)>, String> {
    crate::security::require_off_loopback_tls(ip)
}

/// Install the shared TLS crypto provider if the process does not already have one.
pub fn ensure_tls_provider() -> Result<(), String> {
    crate::tls_ca::ensure_tls_provider()
}

/// Load a Rustls server configuration from configured PEM paths.
pub async fn load_tls_config(
    tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
) -> Result<Option<axum_server::tls_rustls::RustlsConfig>, String> {
    let Some((cert, key)) = tls else {
        return Ok(None);
    };
    crate::tls_ca::ensure_tls_provider()?;
    let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
        .await
        .map_err(|error| format!("load TLS certificate and key: {error}"))?;
    Ok(Some(config))
}

/// Serve a router on `listener` over plain HTTP or Rustls HTTPS when configured.
pub async fn serve_listener(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    tls: Option<axum_server::tls_rustls::RustlsConfig>,
) -> Result<(), String> {
    if let Some(config) = tls {
        let std_listener = listener.into_std().map_err(|error| error.to_string())?;
        return axum_server::from_tcp_rustls(std_listener, config)
            .map_err(|error| format!("TLS listener: {error}"))?
            .serve(app.into_make_service())
            .await
            .map_err(|error| error.to_string());
    }
    axum::serve(listener, app)
        .await
        .map_err(|error| error.to_string())
}

/// Remove all `GENESIS_WIRETAP_*` environment variables before spawning a child.
pub fn strip_wiretap_env(cmd: &mut std::process::Command) {
    crate::child_io::strip_wiretap_env(cmd);
}

/// Serve a router over plain HTTP or Rustls HTTPS until `shutdown` resolves.
pub async fn serve_listener_with_shutdown<F>(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    tls: Option<axum_server::tls_rustls::RustlsConfig>,
    shutdown: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    serve_listener_with_shutdown_boxed(listener, app, tls, Box::pin(shutdown)).await
}

async fn serve_listener_with_shutdown_boxed(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    tls: Option<axum_server::tls_rustls::RustlsConfig>,
    shutdown: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
) -> Result<(), String> {
    if let Some(config) = tls {
        let std_listener = listener.into_std().map_err(|error| error.to_string())?;
        let server = axum_server::from_tcp_rustls(std_listener, config)
            .map_err(|error| format!("TLS listener: {error}"))?;
        let handle: axum_server::Handle<SocketAddr> = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        let watcher = tokio::spawn(async move {
            shutdown.await;
            shutdown_handle.graceful_shutdown(Some(GRACEFUL_SHUTDOWN_TIMEOUT));
        });
        let served = server
            .handle(handle)
            .serve(app.into_make_service())
            .await
            .map_err(|error| error.to_string());
        watcher.abort();
        return served;
    }
    struct AbortOnDrop(Option<tokio::task::JoinHandle<Result<(), String>>>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            if let Some(handle) = self.0.take() {
                handle.abort();
            }
        }
    }
    let notify = Arc::new(tokio::sync::Notify::new());
    let serve_stop = Arc::clone(&notify);
    let mut serve_guard = AbortOnDrop(Some(tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                serve_stop.notified().await;
            })
            .await
            .map_err(|error| error.to_string())
    })));
    let Some(serve_task) = serve_guard.0.as_mut() else {
        return Ok(());
    };
    tokio::select! {
        res = &mut *serve_task => {
            serve_guard.0 = None;
            res.map_err(|join| format!("HTTP listener task failed: {join}"))?
        }
        () = shutdown => {
            notify.notify_one();
            match timeout(GRACEFUL_SHUTDOWN_TIMEOUT, &mut *serve_task).await {
                Ok(res) => {
                    serve_guard.0 = None;
                    res.map_err(|join| format!("HTTP listener task failed: {join}"))?
                }
                Err(_elapsed) => {
                    // Dropping `serve_guard` aborts the inner `axum::serve` task.
                    Ok(())
                }
            }
        }
    }
}

/// The console HTML with the connector's shapes and lint rules baked in.
///
/// The blob is escaped for a script context, so no string it carries can close
/// the element it sits in. With no connector the console gets an empty asset
/// set: the page renders no shapes rather than inventing any.
pub fn console_html(assets: Option<&crate::connectors::ConsoleAssets>) -> String {
    let blob = match assets.and_then(|assets| serde_json::to_string(assets).ok()) {
        Some(json) => escape_for_script(&json),
        None => EMPTY_CONSOLE_ASSETS.to_string(),
    };
    let presets = match serde_json::to_string(&crate::connectors::builtin_console_presets()) {
        Ok(json) => escape_for_script(&json),
        Err(_) => "[]".to_string(),
    };
    // Substitute placeholders in one left-to-right pass over the static template so
    // an untrusted connector asset containing `__CONNECTOR_PRESETS__` can never
    // match a later placeholder replacement.
    let mut out = String::with_capacity(CONSOLE_HTML.len() + blob.len() + presets.len());
    let mut rest = CONSOLE_HTML;
    if let Some((before, after)) = rest.split_once(CONSOLE_VERSION_PLACEHOLDER) {
        out.push_str(before);
        out.push_str(env!("CARGO_PKG_VERSION"));
        rest = after;
    }
    if let Some((before, after)) = rest.split_once(CONSOLE_ASSETS_PLACEHOLDER) {
        out.push_str(before);
        out.push_str(&blob);
        rest = after;
    }
    if let Some((before, after)) = rest.split_once(CONSOLE_PRESETS_PLACEHOLDER) {
        out.push_str(before);
        out.push_str(&presets);
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Escape a JSON blob for an HTML script element.
fn escape_for_script(json: &str) -> String {
    json.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
}

fn header_value_text(name: &str, value: &HeaderValue) -> String {
    match value.to_str() {
        Ok(text) => redact_header_value(name, text),
        Err(_) if is_sensitive_header(name) => {
            format!("[redacted {} bytes]", value.as_bytes().len())
        }
        Err(_) => format!("[non-utf8 {} bytes]", value.as_bytes().len()),
    }
}

type CapturedHeaders = (BTreeMap<String, String>, Option<Vec<(String, String)>>);

fn captured_headers(headers: &HeaderMap) -> CapturedHeaders {
    let mut map = BTreeMap::new();
    let mut ordered = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let key = name.as_str().to_string();
        let val = header_value_text(name.as_str(), value);
        ordered.push((key.clone(), val.clone()));
        map.insert(key, val);
    }
    let raw = raw_headers_if_duplicated(&map, ordered);
    (map, raw)
}

fn stored_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in headers {
        if is_sensitive_header(name.as_str()) {
            continue;
        }
        if let Ok(text) = value.to_str() {
            out.insert(name.as_str().to_string(), text.to_string());
        }
    }
    out
}

fn emit_event(state: &ProxyState, event: WireEvent) -> Result<(), String> {
    state
        .log
        .try_emit(&event)
        .map_err(|error| error.to_string())
}

fn persist_failed(error: impl std::fmt::Display) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        format!("wiretap: capture persist failed: {error}"),
    )
        .into_response()
}

pub fn router(state: ProxyState) -> axum::Router {
    let mut console = ConsoleRouter::new(console_html(state.console_assets.as_deref()))
        .with_log(state.log_path.clone(), "proxy started without --log")
        .with_feed(state.log.clone())
        .with_lease(state.console_lease.clone())
        .with_listen_addr(state.listen_addr)
        .with_allowed_upstream(Some(state.upstream.clone()));
    if let Some(sanitizer) = state.sanitizer.clone() {
        console = console.with_sanitizer(sanitizer);
    }
    console
        .router::<ProxyState>()
        .route("/__wiretap/replay", post(replay))
        .route("/__wiretap/ws-replay", post(ws_replay))
        .fallback(forward)
        .with_state(state)
}

async fn ws_replay(
    State(state): State<ProxyState>,
    axum::extract::Query(params): axum::extract::Query<BTreeMap<String, String>>,
    request: Request,
) -> Response {
    if let Some(refused) = refuse_action(
        request.uri(),
        request.headers(),
        state.console_lease.as_ref(),
    ) {
        return refused;
    }
    let body = match axum::body::to_bytes(request.into_body(), MAX_REQUEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("ws-replay: body exceeds {MAX_REQUEST_BYTES} bytes"),
            )
                .into_response();
        }
    };
    let payload: rules_apply::WsReplayBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("ws-replay: invalid JSON payload: {error}"),
            )
                .into_response();
        }
    };
    if payload.frames.len() > crate::log::MAX_WS_LOGGED_FRAMES as usize {
        return (
            StatusCode::BAD_REQUEST,
            format!(
                "ws-replay: frame count {} exceeds limit {}",
                payload.frames.len(),
                crate::log::MAX_WS_LOGGED_FRAMES
            ),
        )
            .into_response();
    }
    let id = payload
        .id
        .or_else(|| params.get("id").and_then(|v| v.parse::<u64>().ok()));
    let Some(id) = id else {
        return (
            StatusCode::BAD_REQUEST,
            "ws-replay: numeric id parameter required",
        )
            .into_response();
    };
    let stored = state
        .recents
        .lock()
        .ok()
        .and_then(|r| r.iter().find(|(rid, _)| *rid == id).map(|(_, s)| s.clone()));
    let Some(stored) = stored else {
        return (
            StatusCode::NOT_FOUND,
            format!("ws-replay: no captured request with id {id}"),
        )
            .into_response();
    };
    let ws_url = match rules_apply::build_ws_replay_url(&state.upstream, &stored.path_query) {
        Ok(url) => url,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    let Ok(_permit) = state.inflight.clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "wiretap: exceeded in-flight proxy exchanges",
        )
            .into_response();
    };
    match ws::replay_ws_frames(&ws_url, &payload.frames, state.request_timeout).await {
        Ok(report) => (StatusCode::OK, axum::Json(report)).into_response(),
        Err(error) => (StatusCode::BAD_GATEWAY, format!("ws-replay: {error}")).into_response(),
    }
}

async fn replay(
    State(state): State<ProxyState>,
    axum::extract::Query(params): axum::extract::Query<BTreeMap<String, String>>,
    request: Request,
) -> Response {
    if let Some(refused) = refuse_target_replay(
        request.uri(),
        request.headers(),
        state.console_lease.as_ref(),
    ) {
        return refused;
    }
    let body_bytes = match axum::body::to_bytes(request.into_body(), MAX_REQUEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("replay: body exceeds {MAX_REQUEST_BYTES} bytes"),
            )
                .into_response();
        }
    };
    if !body_bytes.is_empty() {
        let spec = match replay_edit::parse_and_validate(&body_bytes) {
            Ok(spec) => spec,
            Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
        };
        let source_id = spec.source_id;
        let built = match replay_edit::build_axum_request(&spec) {
            Ok(built) => built,
            Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
        };
        let started = Instant::now();
        let response = proxy_any(state, built).await;
        return replay_edit::envelope_from_axum_response(source_id, response, started).await;
    }
    let Some(id) = params.get("id").and_then(|v| v.parse::<u64>().ok()) else {
        return (
            StatusCode::BAD_REQUEST,
            "replay: numeric id query parameter required",
        )
            .into_response();
    };
    let stored = state
        .recents
        .lock()
        .ok()
        .and_then(|r| r.iter().find(|(rid, _)| *rid == id).map(|(_, s)| s.clone()));
    let Some(stored) = stored else {
        return (
            StatusCode::NOT_FOUND,
            format!("replay: no captured request with id {id}"),
        )
            .into_response();
    };
    let mut builder = Request::builder()
        .method(stored.method.as_str())
        .uri(&stored.path_query);
    for (k, v) in &stored.headers {
        builder = builder.header(k, v);
    }
    match builder.body(Body::from(stored.body.clone())) {
        Ok(request) => proxy_any(state, request).await,
        Err(e) => (
            StatusCode::BAD_REQUEST,
            format!("replay: rebuild failed: {e}"),
        )
            .into_response(),
    }
}

fn refuse(reason: Option<&'static str>) -> Option<Response> {
    reason.map(|reason| (StatusCode::FORBIDDEN, reason).into_response())
}

fn refuse_lease_cap(
    headers: &HeaderMap,
    lease: Option<&LeaseAuthorizer>,
    capability: &str,
) -> Option<Response> {
    let token = headers
        .get(LEASE_HEADER)
        .and_then(|value| value.to_str().ok());
    let error = lease?.authorize(token, &[capability]).err()?;
    Some((StatusCode::FORBIDDEN, format!("wiretap: {error}")).into_response())
}

fn refuse_lease(headers: &HeaderMap, lease: Option<&LeaseAuthorizer>) -> Option<Response> {
    refuse_lease_cap(headers, lease, CONSOLE_LEASE_CAPABILITY)
}

fn refuse_target_replay(
    uri: &Uri,
    headers: &HeaderMap,
    lease: Option<&LeaseAuthorizer>,
) -> Option<Response> {
    match lease {
        Some(_) => refuse_lease_cap(headers, lease, TARGET_REPLAY_LEASE_CAPABILITY),
        None => refuse(not_same_origin(uri, headers)),
    }
}

/// Reading captured data: a caller on this computer when loopback, or a lease
/// when off loopback.
fn refuse_read(
    uri: &Uri,
    headers: &HeaderMap,
    lease: Option<&LeaseAuthorizer>,
) -> Option<Response> {
    match lease {
        Some(_) => refuse_lease(headers, lease),
        None => refuse(foreign_caller(uri, headers)),
    }
}

/// The live feed and replay: same-origin on loopback, or a lease when off loopback.
fn refuse_action(
    uri: &Uri,
    headers: &HeaderMap,
    lease: Option<&LeaseAuthorizer>,
) -> Option<Response> {
    match lease {
        Some(_) => refuse_lease(headers, lease),
        None => refuse(not_same_origin(uri, headers)),
    }
}

fn skip_forwarded_request_header(name: &str) -> bool {
    is_hop_by_hop(name) || is_request_framing(name)
}

fn store_recent(state: &ProxyState, id: u64, stored: StoredRequest) {
    let added = stored.body.len().saturating_add(
        stored
            .headers
            .iter()
            .map(|(name, value)| name.len().saturating_add(value.len()))
            .sum::<usize>(),
    );
    let Ok(mut recents) = state.recents.lock() else {
        return;
    };
    let Ok(mut bytes) = state.recents_bytes.lock() else {
        return;
    };
    recents.push_back((id, stored));
    *bytes = bytes.saturating_add(added);
    while recents.len() > 1 && (recents.len() > RECENTS_CAP || *bytes > state.recents_byte_budget) {
        let Some((_, oldest)) = recents.pop_front() else {
            break;
        };
        let removed = oldest.body.len().saturating_add(
            oldest
                .headers
                .iter()
                .map(|(name, value)| name.len().saturating_add(value.len()))
                .sum::<usize>(),
        );
        *bytes = bytes.saturating_sub(removed);
    }
}

/// The server behind the proxy sees the proxy's request, never the name that
/// the caller used. Its own check for a rebound name cannot work, so check here.
/// `Origin` passes through, so the server still decides about that. Off
/// loopback, callers use the address they were given.
async fn forward(State(state): State<ProxyState>, request: Request) -> Response {
    if state.console_lease.is_none()
        && let Some(refused) = refuse(foreign_host(request.uri(), request.headers()))
    {
        return refused;
    }
    if ws::is_websocket_upgrade(request.headers(), request.method()) {
        return ws::handle_websocket_proxy_for_state(&state, request).await;
    }
    proxy_any(state, request).await
}

async fn proxy_any(state: ProxyState, request: Request) -> Response {
    let permit = match state.inflight.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "wiretap: exceeded in-flight proxy exchanges",
            )
                .into_response();
        }
    };
    proxy_exchange(state, request, permit).await
}

struct ExchangeRequest {
    id: u64,
    method: axum::http::Method,
    path_query: String,
    http_version: Option<String>,
    headers_raw: HeaderMap,
    captured_headers: BTreeMap<String, String>,
    captured_raw_headers: Option<Vec<(String, String)>>,
    stored_headers: BTreeMap<String, String>,
}

impl ExchangeRequest {
    fn from_parts(id: u64, parts: &axum::http::request::Parts) -> Self {
        let path_query = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| parts.uri.path().to_string());
        let http_version =
            (parts.version == axum::http::Version::HTTP_2).then(|| "HTTP/2.0".to_string());
        let (captured_headers, captured_raw_headers) = captured_headers(&parts.headers);
        Self {
            id,
            method: parts.method.clone(),
            path_query,
            http_version,
            headers_raw: parts.headers.clone(),
            captured_headers,
            captured_raw_headers,
            stored_headers: stored_headers(&parts.headers),
        }
    }
}

struct ResponseMeta {
    id: u64,
    started: Instant,
    budget: Duration,
    req_host: String,
    req_method: String,
    req_path: String,
    status: StatusCode,
    http_version: Option<String>,
    headers_raw: HeaderMap,
    captured_headers: BTreeMap<String, String>,
    captured_raw_headers: Option<Vec<(String, String)>>,
}

/// `permit` ends with this call, or with the body when a large one streams.
async fn proxy_exchange(
    state: ProxyState,
    request: Request,
    permit: OwnedSemaphorePermit,
) -> Response {
    let (parts, body) = request.into_parts();
    let mut req = ExchangeRequest::from_parts(state.log.next_id(), &parts);
    let mut body_bytes = match relay::read_request_body(&state, &mut req, body).await {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    if let Err(response) = relay::record_request(&state, &mut req, &body_bytes) {
        return *response;
    }
    let started = Instant::now();
    let req_host = rules_apply::host_from_request(&req.headers_raw, &state.upstream);
    if let Some(early) =
        relay::apply_proxy_request_rules(&state, &req_host, &mut req, &mut body_bytes, started)
            .await
    {
        return early;
    }
    let stream_meta = (
        crate::provider_streams::extract_request_hint(&body_bytes),
        crate::provider_streams::extract_trace_id_from_headers(
            req.headers_raw
                .iter()
                .filter_map(|(name, value)| value.to_str().ok().map(|v| (name.as_str(), v))),
        ),
    );
    let upstream_resp = match relay::send_upstream(&state, &req, body_bytes).await {
        Ok(response) => response,
        Err(response) => return *response,
    };
    relay::relay_upstream_response(
        state,
        req.id,
        req_host,
        req.method.to_string(),
        req.path_query,
        stream_meta.0,
        stream_meta.1,
        started,
        upstream_resp,
        permit,
    )
    .await
}

#[cfg(test)]
mod tests;
