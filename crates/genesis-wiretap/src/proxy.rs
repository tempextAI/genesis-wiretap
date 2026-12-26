//! Capture proxy: sit between any Genesis/opencode client (TUI, web UI,
//! agent app, SDK) and a server, forward each HTTP exchange, and log
//! both directions as wire events. Point the client's base URL at the proxy;
//! nothing else changes.
//!
//! Console surface (never forwarded): `/__wiretap/` serves the live console
//! UI, `/__wiretap/ws` streams events as they land, `/__wiretap/log` returns
//! the JSONL captured so far (backlog for a console attaching mid-flight).

mod large;
mod rules_apply;
pub mod ws;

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
/// The token the served console carries for the crate version in HAR exports.
const CONSOLE_VERSION_PLACEHOLDER: &str = "__WIRETAP_VERSION__";
/// The asset blob a console with no `--connector` gets: no shapes, no rules.
const EMPTY_CONSOLE_ASSETS: &str = r#"{"id":null,"shapes":[],"lint":[]}"#;
const RECENTS_CAP: usize = 1024;
const RECENTS_BYTE_BUDGET: usize = MAX_RESPONSE_BYTES;
const CONSOLE_LEASE_CAPABILITY: &str = "fs.read";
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
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|error| error.to_string())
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
    CONSOLE_HTML
        .replacen(CONSOLE_VERSION_PLACEHOLDER, env!("CARGO_PKG_VERSION"), 1)
        .replacen(CONSOLE_ASSETS_PLACEHOLDER, &blob, 1)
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
    ConsoleRouter::new(console_html(state.console_assets.as_deref()))
        .with_log(state.log_path.clone(), "proxy started without --log")
        .with_feed(state.log.clone())
        .with_lease(state.console_lease.clone())
        .with_listen_addr(state.listen_addr)
        .with_allowed_upstream(Some(state.upstream.clone()))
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
    uri: Uri,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<BTreeMap<String, String>>,
) -> Response {
    if let Some(refused) = refuse_action(&uri, &headers, state.console_lease.as_ref()) {
        return refused;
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

fn refuse_lease(headers: &HeaderMap, lease: Option<&LeaseAuthorizer>) -> Option<Response> {
    let token = headers
        .get(LEASE_HEADER)
        .and_then(|value| value.to_str().ok());
    let error = lease?.authorize(token, &[CONSOLE_LEASE_CAPABILITY]).err()?;
    Some((StatusCode::FORBIDDEN, format!("wiretap: {error}")).into_response())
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

const CONSOLE_NO_LOG: &str = "console started without --log";

/// What a surface serves at `POST /__wiretap/replay`.
#[derive(Clone, Copy)]
pub enum ReplayRoute {
    /// The caller assembles the live route itself; only the proxy holds the
    /// captured requests and the upstream a replay needs.
    Caller,
    /// The surface holds no captured requests. It answers `501` with this
    /// reason instead of fabricating a successful replay.
    Unavailable(&'static str),
}

/// The console surface every mode serves, assembled once.
///
/// Capability matrix. `X` = served; each surface assembles only routes its
/// process can actually serve:
///
/// | route               | proxy                    | console/workbench        | stdio tap                |
/// |---------------------|--------------------------|--------------------------|--------------------------|
/// | `/__wiretap/`       | X, connector shapes      | X, connector shapes      | X, no shapes             |
/// | `/__wiretap/log`    | X, bounded read          | X, bounded read          | X, bounded read          |
/// | `/__wiretap/ws`     | X, Lagged-tolerant feed  | absent: the process has no event feed | X, Lagged-tolerant feed |
/// | `/__wiretap/replay` | X, live from `recents`   | 501: no captured requests | 501: no captured requests |
///
/// The page, the bounded log read, and the feed loop are one implementation.
/// On loopback every surface refuses foreign hosts and sites. Off loopback
/// the listener requires TLS and every data route requires a capability lease.
pub struct ConsoleRouter {
    page: Bytes,
    log_path: Option<String>,
    log_absent: &'static str,
    feed: Option<Arc<WireLog>>,
    lease: Option<LeaseAuthorizer>,
    replay: ReplayRoute,
    listen_addr: SocketAddr,
    allowed_upstream: Option<String>,
    mcp_inflight: Arc<Semaphore>,
}

#[derive(Clone)]
struct ConsoleState {
    page: Bytes,
    log_path: Option<String>,
    log_absent: &'static str,
    feed: Option<Arc<WireLog>>,
    lease: Option<LeaseAuthorizer>,
    replay: ReplayRoute,
    listen_addr: SocketAddr,
    allowed_upstream: Option<String>,
    mcp_inflight: Arc<Semaphore>,
}

impl ConsoleRouter {
    pub fn new(page: String) -> ConsoleRouter {
        ConsoleRouter {
            page: Bytes::from(page),
            log_path: None,
            log_absent: CONSOLE_NO_LOG,
            feed: None,
            lease: None,
            replay: ReplayRoute::Caller,
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allowed_upstream: None,
            mcp_inflight: Arc::new(Semaphore::new(MAX_CONCURRENCY)),
        }
    }

    /// The capture file the log route serves, and the message for a surface
    /// started without one.
    pub fn with_log(mut self, path: Option<String>, absent: &'static str) -> ConsoleRouter {
        self.log_path = path;
        self.log_absent = absent;
        self
    }

    /// Adopt an in-process event feed, which adds the websocket route. A log
    /// instance that only writes cannot be handed here as a feed substitute:
    /// without a feed the route stays absent.
    pub fn with_feed(mut self, log: Arc<WireLog>) -> ConsoleRouter {
        self.feed = Some(log);
        self
    }

    pub fn with_replay(mut self, replay: ReplayRoute) -> ConsoleRouter {
        self.replay = replay;
        self
    }

    /// Require this lease for the log, the feed and replay. See [`console_lease`].
    pub fn with_lease(mut self, lease: Option<LeaseAuthorizer>) -> ConsoleRouter {
        self.lease = lease;
        self
    }

    /// Record the bound listener address for `/__wiretap/mcp-invoke` loopback checks.
    pub fn with_listen_addr(mut self, listen_addr: SocketAddr) -> ConsoleRouter {
        self.listen_addr = listen_addr;
        self
    }

    /// Allow `/__wiretap/mcp-invoke` to reach the proxy's configured upstream.
    pub fn with_allowed_upstream(mut self, allowed_upstream: Option<String>) -> ConsoleRouter {
        self.allowed_upstream = allowed_upstream;
        self
    }

    pub fn router<S>(&self) -> axum::Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        self.build_router().with_state(self.console_state())
    }

    fn console_state(&self) -> ConsoleState {
        ConsoleState {
            page: self.page.clone(),
            log_path: self.log_path.clone(),
            log_absent: self.log_absent,
            feed: self.feed.clone(),
            lease: self.lease.clone(),
            replay: self.replay,
            listen_addr: self.listen_addr,
            allowed_upstream: self.allowed_upstream.clone(),
            mcp_inflight: Arc::clone(&self.mcp_inflight),
        }
    }

    fn build_router(&self) -> axum::Router<ConsoleState> {
        let mut app = axum::Router::new()
            .route("/__wiretap/", get(console_page))
            .route("/__wiretap/log", get(console_log))
            .route("/__wiretap/mcp-invoke", post(console_mcp_invoke));
        if self.feed.is_some() {
            app = app.route("/__wiretap/ws", get(console_ws));
        }
        if matches!(self.replay, ReplayRoute::Unavailable(_)) {
            app = app
                .route("/__wiretap/replay", post(console_replay_unavailable))
                .route("/__wiretap/ws-replay", post(console_replay_unavailable));
        }
        app
    }
}

async fn console_mcp_invoke(State(console): State<ConsoleState>, request: Request) -> Response {
    let guard = crate::mcp_client::McpWebGuard {
        listen_addr: console.listen_addr,
        lease: console.lease.map(Arc::new),
        allowed_upstream: console.allowed_upstream,
        inflight: console.mcp_inflight,
    };
    crate::mcp_client::handle_mcp_invoke(guard, request).await
}

async fn console_page(
    State(console): State<ConsoleState>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    // The page holds no captured data, so it needs no lease.
    // On loopback, still refuse foreign Host/Origin callers.
    if console.lease.is_none()
        && let Some(refused) = refuse(foreign_caller(&uri, &headers))
    {
        return refused;
    }
    (
        [
            ("x-frame-options", "SAMEORIGIN"),
            ("content-security-policy", "frame-ancestors 'self'"),
        ],
        Html(console.page),
    )
        .into_response()
}

async fn console_log(
    State(console): State<ConsoleState>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if let Some(refused) = refuse_read(&uri, &headers, console.lease.as_ref()) {
        return refused;
    }
    log_download(
        console.log_path.as_deref(),
        console.log_absent,
        console.feed,
    )
    .await
}

async fn console_ws(State(console): State<ConsoleState>, request: Request) -> Response {
    if let Some(refused) = refuse_action(request.uri(), request.headers(), console.lease.as_ref()) {
        return refused;
    }
    let Some(feed) = console.feed else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match WebSocketUpgrade::from_request(request, &()).await {
        Ok(upgrade) => upgrade.on_upgrade(move |socket| ws_feed(socket, feed)),
        Err(rejection) => rejection.into_response(),
    }
}

async fn console_replay_unavailable(
    State(console): State<ConsoleState>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if let Some(refused) = refuse_action(&uri, &headers, console.lease.as_ref()) {
        return refused;
    }
    let ReplayRoute::Unavailable(reason) = console.replay else {
        return StatusCode::NOT_IMPLEMENTED.into_response();
    };
    (StatusCode::NOT_IMPLEMENTED, reason).into_response()
}

/// The one bounded log route. An absent file is `404`, a file over
/// `MAX_RESPONSE_BYTES` is `413` and any other read failure is `500`. A
/// failure never carries the file body.
async fn log_download(path: Option<&str>, absent: &str, feed: Option<Arc<WireLog>>) -> Response {
    let Some(path) = path else {
        return (StatusCode::NOT_FOUND, absent.to_string()).into_response();
    };
    if let Some(log) = feed {
        // Flush queued async lines before reading so the download reflects recent events;
        // still read whatever persisted on disk if capture health already failed.
        let _ = tokio::task::spawn_blocking(move || log.flush_barrier()).await;
    }
    match bounded_io::read_file(path, MAX_RESPONSE_BYTES).await {
        Ok(bytes) => ([("content-type", "application/x-ndjson")], bytes).into_response(),
        Err(error) => {
            let status = match error.kind() {
                std::io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
                std::io::ErrorKind::FileTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, error.to_string()).into_response()
        }
    }
}

/// The feed's receive step: `Some(line)` is the next event, `None` ends the
/// socket. A lagged receiver resumes with the events that remain; lag is
/// never an error that closes the socket.
async fn next_feed_line(feed: &mut WireFeed) -> Option<Arc<str>> {
    loop {
        match feed.recv().await {
            Ok(line) => return Some(line),
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
        }
    }
}

async fn ws_feed(mut socket: WebSocket, log: Arc<WireLog>) {
    let mut feed = log.subscribe();
    while let Some(line) = next_feed_line(&mut feed).await {
        if socket
            .send(Message::Text(line.as_ref().into()))
            .await
            .is_err()
        {
            return;
        }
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
    let mut body_bytes = match read_request_body(&state, &mut req, body).await {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    if let Err(response) = record_request(&state, &mut req, &body_bytes) {
        return *response;
    }
    let started = Instant::now();
    let req_host = rules_apply::host_from_request(&req.headers_raw, &state.upstream);
    let req_method = req.method.to_string();
    let req_path = req.path_query.clone();
    if let Some(early) =
        apply_proxy_request_rules(&state, &req_host, &mut req, &mut body_bytes, started).await
    {
        return early;
    }
    let upstream_resp = match send_upstream(&state, &req, body_bytes).await {
        Ok(response) => response,
        Err(response) => return *response,
    };
    relay_upstream_response(
        state,
        req.id,
        req_host,
        req_method,
        req_path,
        started,
        upstream_resp,
        permit,
    )
    .await
}

async fn apply_proxy_request_rules(
    state: &ProxyState,
    host: &str,
    req: &mut ExchangeRequest,
    body_bytes: &mut Bytes,
    started: Instant,
) -> Option<Response> {
    let rules = state.rules.as_deref()?;
    let header_pairs = rules_apply::header_pairs_from_map(&req.headers_raw);
    let method = req.method.to_string();
    let ctx = crate::rules::HttpRequestCtx {
        host,
        method: &method,
        path: &req.path_query,
        headers: &header_pairs,
        body: body_bytes.as_ref(),
    };
    match rules.eval_http_request(&ctx) {
        crate::rules::HttpRequestAction::Pass => None,
        crate::rules::HttpRequestAction::Delay { rule_id, delay_ms } => {
            if let Err(error) = emit_rule_note(state, &rule_id, &format!("delay {delay_ms}ms")) {
                return Some(persist_failed(error));
            }
            rules_apply::maybe_sleep(delay_ms).await;
            None
        }
        crate::rules::HttpRequestAction::Abort { rule_id, delay_ms } => {
            rules_apply::maybe_sleep(delay_ms).await;
            if let Err(error) = emit_rule_note(state, &rule_id, "aborted request") {
                return Some(persist_failed(error));
            }
            Some(
                (
                    StatusCode::BAD_GATEWAY,
                    format!("wiretap: request aborted by rule {rule_id}"),
                )
                    .into_response(),
            )
        }
        crate::rules::HttpRequestAction::Mock(mock) => {
            rules_apply::maybe_sleep(mock.delay_ms).await;
            if let Err(error) = emit_rule_note(
                state,
                &mock.rule_id,
                &format!("mock status {}", mock.status),
            ) {
                return Some(persist_failed(error));
            }
            let (status, headers_raw, body) = rules_apply::mock_response_to_axum(&mock);
            let (cap_headers, cap_raw) = captured_headers(&headers_raw);
            let body_base64 = headers_raw
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .filter(|ct| is_binary_or_grpc_content_type(ct))
                .and_then(|_| bounded_body_base64(&body, BODY_LOG_LIMIT));
            if let Err(error) = emit_event(
                state,
                WireEvent::Response {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    id: req.id,
                    side: "rule".to_string(),
                    status: status.as_u16(),
                    headers: cap_headers,
                    raw_headers: cap_raw,
                    http_version: req.http_version.clone(),
                    body_base64,
                    body: bounded_body(&body, BODY_LOG_LIMIT),
                    ms: started.elapsed().as_secs_f64() * 1000.0,
                    streamed: false,
                },
            ) {
                return Some(persist_failed(error));
            }
            Some(forwarded(status, &headers_raw, Body::from(body)))
        }
        crate::rules::HttpRequestAction::Rewrite(mutation) => {
            rules_apply::maybe_sleep(mutation.delay_ms).await;
            if let Err(error) = emit_rule_note(state, &mutation.rule_id, "rewrote request") {
                return Some(persist_failed(error));
            }
            let body_changed = mutation.body.is_some();
            if let Some(new_body) = mutation.body {
                *body_bytes = Bytes::from(new_body);
            }
            rules_apply::apply_header_mutation(
                &mut req.headers_raw,
                &mutation.set_headers,
                &mutation.remove_headers,
                body_changed,
                body_bytes.len(),
            );
            None
        }
    }
}

fn emit_rule_note(state: &ProxyState, rule_id: &str, detail: &str) -> Result<(), String> {
    emit_event(
        state,
        WireEvent::Note {
            seq: state.log.next_seq(),
            t: state.log.now_ms(),
            text: format!("[rule:{rule_id}] {detail}"),
        },
    )
}

async fn read_request_body(
    state: &ProxyState,
    req: &mut ExchangeRequest,
    body: Body,
) -> Result<Bytes, Box<Response>> {
    match axum::body::to_bytes(body, MAX_REQUEST_BYTES).await {
        Ok(bytes) => Ok(bytes),
        Err(err) => {
            if let Err(error) = emit_event(
                state,
                WireEvent::Request {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    id: req.id,
                    method: req.method.to_string(),
                    path: req.path_query.clone(),
                    headers: std::mem::take(&mut req.captured_headers),
                    raw_headers: req.captured_raw_headers.take(),
                    http_version: req.http_version.clone(),
                    body_base64: None,
                    body: None,
                    side: "upstream".to_string(),
                },
            ) {
                return Err(Box::new(persist_failed(error)));
            }
            if let Err(error) = emit_event(
                state,
                WireEvent::Note {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    text: format!(
                        "request body exceeds {MAX_REQUEST_BYTES} bytes or could not be read: {err}"
                    ),
                },
            ) {
                return Err(Box::new(persist_failed(error)));
            }
            Err(Box::new(
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "wiretap: request body exceeds {MAX_REQUEST_BYTES} bytes or could not be read: {err}"
                    ),
                )
                    .into_response(),
            ))
        }
    }
}

fn record_request(
    state: &ProxyState,
    req: &mut ExchangeRequest,
    body_bytes: &Bytes,
) -> Result<(), Box<Response>> {
    let body_base64 = req
        .headers_raw
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|ct| is_binary_or_grpc_content_type(ct))
        .and_then(|_| bounded_body_base64(body_bytes, BODY_LOG_LIMIT));
    if let Err(error) = emit_event(
        state,
        WireEvent::Request {
            seq: state.log.next_seq(),
            t: state.log.now_ms(),
            id: req.id,
            method: req.method.to_string(),
            path: req.path_query.clone(),
            headers: std::mem::take(&mut req.captured_headers),
            raw_headers: req.captured_raw_headers.take(),
            http_version: req.http_version.clone(),
            body_base64,
            body: bounded_body(body_bytes, BODY_LOG_LIMIT),
            side: "upstream".to_string(),
        },
    ) {
        return Err(Box::new(persist_failed(error)));
    }
    store_recent(
        state,
        req.id,
        StoredRequest {
            method: req.method.to_string(),
            path_query: req.path_query.clone(),
            headers: std::mem::take(&mut req.stored_headers),
            body: body_bytes.clone(),
        },
    );
    Ok(())
}

async fn send_upstream(
    state: &ProxyState,
    req: &ExchangeRequest,
    body_bytes: Bytes,
) -> Result<HttpResponse, Box<Response>> {
    let url = format!("{}{}", state.upstream.trim_end_matches('/'), req.path_query);
    let mut upstream_req = state
        .client
        .request(req.method.clone(), &url)
        .body(body_bytes);
    for (name, value) in req.headers_raw.iter() {
        if skip_forwarded_request_header(name.as_str()) {
            continue;
        }
        upstream_req = upstream_req.header(name.clone(), value.clone());
    }
    let budget = state.request_timeout;
    match timeout(budget, upstream_req.send()).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(err)) => {
            if let Err(error) = emit_event(
                state,
                WireEvent::Note {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    text: format!(
                        "upstream unreachable for {} {}: {err}",
                        req.method, req.path_query
                    ),
                },
            ) {
                return Err(Box::new(persist_failed(error)));
            }
            Err(Box::new(
                (
                    StatusCode::BAD_GATEWAY,
                    format!("wiretap: upstream unreachable: {err}"),
                )
                    .into_response(),
            ))
        }
        Err(_) => {
            if let Err(error) = emit_event(
                state,
                WireEvent::Note {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    text: format!(
                        "upstream timed out after {} ms for {} {}",
                        budget.as_millis(),
                        req.method,
                        req.path_query
                    ),
                },
            ) {
                return Err(Box::new(persist_failed(error)));
            }
            Err(Box::new(
                (
                    StatusCode::GATEWAY_TIMEOUT,
                    format!(
                        "wiretap: upstream timed out after {} ms",
                        budget.as_millis()
                    ),
                )
                    .into_response(),
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_upstream_response(
    state: ProxyState,
    id: u64,
    req_host: String,
    req_method: String,
    req_path: String,
    started: Instant,
    upstream_resp: HttpResponse,
    permit: OwnedSemaphorePermit,
) -> Response {
    let headers_raw = upstream_resp.headers().clone();
    let http_version =
        (upstream_resp.version() == axum::http::Version::HTTP_2).then(|| "HTTP/2.0".to_string());
    let (captured_headers, captured_raw_headers) = captured_headers(&headers_raw);
    let meta = ResponseMeta {
        id,
        started,
        budget: state.request_timeout,
        req_host,
        req_method,
        req_path,
        status: upstream_resp.status(),
        http_version,
        captured_headers,
        captured_raw_headers,
        headers_raw,
    };
    let streaming = meta
        .headers_raw
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .unwrap_or(ct)
                .trim()
                .eq_ignore_ascii_case("text/event-stream")
        });

    if streaming {
        if let Err(error) = emit_event(
            &state,
            WireEvent::Response {
                seq: state.log.next_seq(),
                t: state.log.now_ms(),
                id: meta.id,
                side: "upstream".to_string(),
                status: meta.status.as_u16(),
                headers: meta.captured_headers,
                raw_headers: meta.captured_raw_headers,
                http_version: meta.http_version,
                body_base64: None,
                body: None,
                ms: meta.started.elapsed().as_secs_f64() * 1000.0,
                streamed: true,
            },
        ) {
            return persist_failed(error);
        }
        let sse = SseStream {
            inner: Box::pin(upstream_resp.bytes_stream()),
            log: state.log.clone(),
            id: meta.id,
            idle: meta.budget,
            notes_emitted: 0,
            cap_noted: false,
            _permit: permit,
        };
        return forwarded(meta.status, &meta.headers_raw, sse.relay());
    }

    buffer_or_stream_response(state, meta, upstream_resp, permit).await
}

async fn buffer_or_stream_response(
    state: ProxyState,
    meta: ResponseMeta,
    upstream_resp: HttpResponse,
    permit: OwnedSemaphorePermit,
) -> Response {
    let mut response_stream = upstream_resp.bytes_stream();
    let mut body = Vec::new();
    loop {
        let remaining = meta.budget.saturating_sub(meta.started.elapsed());
        if remaining.is_zero() {
            if let Err(error) = emit_event(
                &state,
                WireEvent::Note {
                    seq: state.log.next_seq(),
                    t: state.log.now_ms(),
                    text: format!(
                        "incomplete exchange {}: body read exceeded {} ms after {} bytes",
                        meta.id,
                        meta.budget.as_millis(),
                        body.len()
                    ),
                },
            ) {
                return persist_failed(error);
            }
            return (
                StatusCode::GATEWAY_TIMEOUT,
                format!(
                    "wiretap: incomplete exchange exceeded {} ms",
                    meta.budget.as_millis()
                ),
            )
                .into_response();
        }
        match timeout(remaining, response_stream.next()).await {
            Err(_) => {
                if let Err(error) = emit_event(
                    &state,
                    WireEvent::Note {
                        seq: state.log.next_seq(),
                        t: state.log.now_ms(),
                        text: format!(
                            "incomplete exchange {}: body read timed out after {} bytes",
                            meta.id,
                            body.len()
                        ),
                    },
                ) {
                    return persist_failed(error);
                }
                return (
                    StatusCode::GATEWAY_TIMEOUT,
                    format!(
                        "wiretap: incomplete exchange exceeded {} ms",
                        meta.budget.as_millis()
                    ),
                )
                    .into_response();
            }
            Ok(None) => break,
            Ok(Some(Err(err))) => {
                if let Err(error) = emit_event(
                    &state,
                    WireEvent::Note {
                        seq: state.log.next_seq(),
                        t: state.log.now_ms(),
                        text: format!(
                            "incomplete exchange {}: upstream body read failed after {} bytes: {err}",
                            meta.id,
                            body.len()
                        ),
                    },
                ) {
                    return persist_failed(error);
                }
                return (
                    StatusCode::BAD_GATEWAY,
                    format!("wiretap: upstream body read failed: {err}"),
                )
                    .into_response();
            }
            Ok(Some(Ok(chunk))) => {
                if body.len().saturating_add(chunk.len()) > state.max_response_bytes {
                    // Without a length, an HTTP/1.0 client reads a broken
                    // transfer as a complete body. Chunked framing overrides
                    // a length, so forward one only when it stands alone.
                    let length = meta
                        .headers_raw
                        .get(CONTENT_LENGTH)
                        .filter(|_| !meta.headers_raw.contains_key(TRANSFER_ENCODING));
                    // Forward what we hold and stream the rest. Refusing it
                    // here would report a failure the upstream never had.
                    let large = LargeResponse::new(
                        &state,
                        permit,
                        Exchange {
                            id: meta.id,
                            status: meta.status,
                            headers: meta.captured_headers,
                            raw_headers: meta.captured_raw_headers,
                            started: meta.started,
                            known_length: length.is_some(),
                        },
                    );
                    let held = [Bytes::from(body), chunk].map(Ok);
                    let rest = futures::stream::iter(held).chain(response_stream);
                    let mut response =
                        forwarded(meta.status, &meta.headers_raw, large.relay(Box::pin(rest)));
                    if let Some(length) = length {
                        response
                            .headers_mut()
                            .insert(CONTENT_LENGTH, length.clone());
                    }
                    return response;
                }
                body.extend_from_slice(&chunk);
            }
        }
    }
    let mut meta = meta;
    if let Some(early) = apply_proxy_response_rules(&state, &mut meta, &mut body).await {
        return early;
    }
    let ms = meta.started.elapsed().as_secs_f64() * 1000.0;
    let body_base64 = meta
        .headers_raw
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|ct| is_binary_or_grpc_content_type(ct))
        .and_then(|_| bounded_body_base64(&body, BODY_LOG_LIMIT));
    if let Err(error) = emit_event(
        &state,
        WireEvent::Response {
            seq: state.log.next_seq(),
            t: state.log.now_ms(),
            id: meta.id,
            side: "upstream".to_string(),
            status: meta.status.as_u16(),
            headers: meta.captured_headers,
            raw_headers: meta.captured_raw_headers,
            http_version: meta.http_version,
            body_base64,
            body: bounded_body(&body, BODY_LOG_LIMIT),
            ms,
            streamed: false,
        },
    ) {
        return persist_failed(error);
    }

    forwarded(meta.status, &meta.headers_raw, Body::from(body))
}

async fn apply_proxy_response_rules(
    state: &ProxyState,
    meta: &mut ResponseMeta,
    body: &mut Vec<u8>,
) -> Option<Response> {
    let rules = state.rules.as_deref()?;
    let header_pairs = rules_apply::header_pairs_from_map(&meta.headers_raw);
    let ctx = crate::rules::HttpResponseCtx {
        host: &meta.req_host,
        method: &meta.req_method,
        path: &meta.req_path,
        status: meta.status.as_u16(),
        headers: &header_pairs,
        body: body.as_slice(),
    };
    match rules.eval_http_response(&ctx) {
        crate::rules::HttpResponseAction::Pass => None,
        crate::rules::HttpResponseAction::Delay { rule_id, delay_ms } => {
            if let Err(error) =
                emit_rule_note(state, &rule_id, &format!("delay response {delay_ms}ms"))
            {
                return Some(persist_failed(error));
            }
            rules_apply::maybe_sleep(delay_ms).await;
            None
        }
        crate::rules::HttpResponseAction::Abort { rule_id, delay_ms } => {
            rules_apply::maybe_sleep(delay_ms).await;
            if let Err(error) = emit_rule_note(state, &rule_id, "aborted response") {
                return Some(persist_failed(error));
            }
            Some(
                (
                    StatusCode::BAD_GATEWAY,
                    format!("wiretap: response aborted by rule {rule_id}"),
                )
                    .into_response(),
            )
        }
        crate::rules::HttpResponseAction::Rewrite(mutation) => {
            rules_apply::maybe_sleep(mutation.delay_ms).await;
            if let Err(error) = emit_rule_note(state, &mutation.rule_id, "rewrote response") {
                return Some(persist_failed(error));
            }
            let body_changed = mutation.body.is_some();
            if let Some(new_body) = mutation.body {
                *body = new_body;
            }
            rules_apply::apply_header_mutation(
                &mut meta.headers_raw,
                &mutation.set_headers,
                &mutation.remove_headers,
                body_changed,
                body.len(),
            );
            let (cap_headers, cap_raw) = captured_headers(&meta.headers_raw);
            meta.captured_headers = cap_headers;
            meta.captured_raw_headers = cap_raw;
            None
        }
    }
}

/// Holds the upstream SSE stream, note budget, idle deadline, and in-flight
/// concurrency permit until the stream finishes, times out, or drops.
///
/// A spawned pump task drives both upstream reads and downstream channel sends
/// under `self.idle` so a stalled client that stops reading cannot pin the
/// concurrency permit indefinitely.
struct SseStream<S> {
    inner: std::pin::Pin<Box<S>>,
    log: Arc<WireLog>,
    id: u64,
    idle: Duration,
    notes_emitted: usize,
    cap_noted: bool,
    _permit: OwnedSemaphorePermit,
}

enum SsePart {
    Data(Bytes),
    End,
    Err(std::io::Error),
}

impl<S, E> SseStream<S>
where
    S: futures::Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    fn relay(self) -> Body {
        let (client, parts) = tokio::sync::mpsc::channel::<SsePart>(1);
        tokio::spawn(self.pump(client));
        Body::from_stream(futures::stream::unfold(Some(parts), |parts| async move {
            let mut parts = parts?;
            match parts.recv().await {
                Some(SsePart::Data(chunk)) => Some((Ok(chunk), Some(parts))),
                Some(SsePart::End) => None,
                Some(SsePart::Err(error)) => Some((Err(error), None)),
                // Break the transfer. Dropping the pump without `End` must never look like clean EOF.
                None => Some((Err(std::io::Error::other("incomplete sse stream")), None)),
            }
        }))
    }

    async fn pump(mut self, client: tokio::sync::mpsc::Sender<SsePart>) {
        'p10_nonterminating: loop {
            let next = tokio::select! {
                () = client.closed() => break 'p10_nonterminating,
                next = timeout(self.idle, self.inner.next()) => next,
            };
            match next {
                Err(_) => {
                    let message = format!(
                        "sse[{}] idle timeout after {} ms",
                        self.id,
                        self.idle.as_millis()
                    );
                    if let Err(error) = self.log.try_emit(&WireEvent::Note {
                        seq: self.log.next_seq(),
                        t: self.log.now_ms(),
                        text: message.clone(),
                    }) {
                        crate::child_io::report_cleanup("proxy sse", &format!(": {error}"));
                    }
                    let _ = client.try_send(SsePart::Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        message,
                    )));
                    break 'p10_nonterminating;
                }
                Ok(None) => {
                    let _ = timeout(self.idle, client.send(SsePart::End)).await;
                    break 'p10_nonterminating;
                }
                Ok(Some(Err(error))) => {
                    let message = format!("sse[{}] stream error: {error}", self.id);
                    if let Err(log_error) = self.log.try_emit(&WireEvent::Note {
                        seq: self.log.next_seq(),
                        t: self.log.now_ms(),
                        text: message.clone(),
                    }) {
                        crate::child_io::report_cleanup("proxy sse", &format!(": {log_error}"));
                    }
                    let _ = client.try_send(SsePart::Err(std::io::Error::other(message)));
                    break 'p10_nonterminating;
                }
                Ok(Some(Ok(bytes))) => {
                    if self.notes_emitted < SSE_MAX_NOTES {
                        if let Some(text) = bounded_body(&bytes, SSE_NOTE_BODY_LIMIT) {
                            if let Err(error) = self.log.try_emit(&WireEvent::Note {
                                seq: self.log.next_seq(),
                                t: self.log.now_ms(),
                                text: format!("sse[{}] {text}", self.id),
                            }) {
                                let _ = client.try_send(SsePart::Err(std::io::Error::other(error)));
                                break 'p10_nonterminating;
                            }
                            self.notes_emitted += 1;
                        }
                    } else if !self.cap_noted && !bytes.is_empty() {
                        self.cap_noted = true;
                        if let Err(error) = self.log.try_emit(&WireEvent::Note {
                            seq: self.log.next_seq(),
                            t: self.log.now_ms(),
                            text: format!(
                                "sse[{}] note cap ({SSE_MAX_NOTES}) reached; remaining chunks forwarded without logging",
                                self.id
                            ),
                        }) {
                            let _ = client.try_send(SsePart::Err(std::io::Error::other(error)));
                            break 'p10_nonterminating;
                        }
                    }
                    match timeout(self.idle, client.send(SsePart::Data(bytes))).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => break 'p10_nonterminating,
                        Err(_) => {
                            let message = format!(
                                "sse[{}] client stalled after {} ms",
                                self.id,
                                self.idle.as_millis()
                            );
                            if let Err(error) = self.log.try_emit(&WireEvent::Note {
                                seq: self.log.next_seq(),
                                t: self.log.now_ms(),
                                text: message,
                            }) {
                                crate::child_io::report_cleanup("proxy sse", &format!(": {error}"));
                            }
                            break 'p10_nonterminating;
                        }
                    }
                }
            }
        }
    }
}

fn forwarded(status: StatusCode, headers: &HeaderMap, body: Body) -> Response {
    let mut builder = Response::builder().status(status);
    for (name, value) in headers {
        if !is_hop_by_hop(name.as_str()) {
            builder = builder.header(name, value);
        }
    }
    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::{ConsoleAssets, LintRule, Shape};

    fn assets() -> ConsoleAssets {
        ConsoleAssets {
            id: "opencode".to_string(),
            version: "0.1.0".to_string(),
            shapes: vec![Shape {
                name: "health".to_string(),
                test_field: Some("healthy".to_string()),
                all_of: Vec::new(),
                note: "the service reports itself".to_string(),
            }],
            lint: vec![LintRule {
                id: "console.http.server-error".to_string(),
                severity: "bad".to_string(),
                when: "http_status_at_least".to_string(),
                params: serde_json::Map::from_iter([(
                    "status".to_string(),
                    serde_json::json!(500),
                )]),
                group: Some("http-status".to_string()),
                message: "HTTP {status} server error".to_string(),
            }],
        }
    }

    /// Parse the asset blob the served page actually carries.
    fn served_assets(html: &str) -> std::io::Result<serde_json::Value> {
        let marker = r#"id="connector-assets">"#;
        let start = html
            .find(marker)
            .map(|at| at + marker.len())
            .ok_or_else(|| std::io::Error::other("connector-assets element missing"))?;
        let rest = &html[start..];
        let end = rest
            .find("</script>")
            .ok_or_else(|| std::io::Error::other("connector-assets element unclosed"))?;
        serde_json::from_str(&rest[..end])
            .map_err(|error| std::io::Error::other(format!("asset blob is not JSON: {error}")))
    }

    #[test]
    fn console_html_without_assets_carries_an_empty_asset_set() -> std::io::Result<()> {
        let html = console_html(None);
        assert!(
            !html.contains(CONSOLE_ASSETS_PLACEHOLDER),
            "the placeholder must be substituted, not served raw"
        );
        let blob = served_assets(&html)?;
        assert!(blob["id"].is_null(), "{blob}");
        assert_eq!(blob["shapes"].as_array().map(Vec::len), Some(0), "{blob}");
        assert_eq!(blob["lint"].as_array().map(Vec::len), Some(0), "{blob}");
        Ok(())
    }

    #[test]
    fn console_html_with_assets_carries_the_id_a_shape_and_a_rule() -> std::io::Result<()> {
        let assets = assets();
        let html = console_html(Some(&assets));
        assert!(!html.contains(CONSOLE_ASSETS_PLACEHOLDER));
        let blob = served_assets(&html)?;
        let expected = serde_json::to_value(&assets)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        assert_eq!(blob, expected, "the served blob must round-trip the assets");
        Ok(())
    }

    #[test]
    fn console_html_escapes_markup_that_reached_the_serializer() -> std::io::Result<()> {
        let mut crafted = assets();
        crafted.shapes[0].name = "a&b<c>d".to_string();
        let html = console_html(Some(&crafted));
        assert!(
            html.contains(r#""name":"a\u0026b\u003cc\u003ed""#),
            "the blob must be escaped for a script context"
        );
        assert!(
            !html.contains("a&b<c>d"),
            "raw markup reached the served page"
        );
        assert!(
            !html.contains("</script><script"),
            "a crafted value closed the element it sits in"
        );
        // Escaping must be lossless: the page's own JSON parse yields the text.
        let blob = served_assets(&html)?;
        assert_eq!(
            blob["shapes"][0]["name"].as_str(),
            Some("a&b<c>d"),
            "the decoded blob must carry the original text"
        );
        Ok(())
    }

    #[test]
    fn a_state_built_with_console_assets_serves_them() -> std::io::Result<()> {
        let log = Arc::new(WireLog::new(None)?);
        let state = ProxyState::new("http://127.0.0.1:1".to_string(), log, None)
            .map_err(std::io::Error::other)?
            .with_console_assets(Arc::new(assets()));
        let page = console_html(state.console_assets.as_deref());
        let blob = served_assets(&page)?;
        assert_eq!(blob["id"].as_str(), Some("opencode"));
        assert_eq!(blob["shapes"].as_array().map(Vec::len), Some(1));
        Ok(())
    }

    #[tokio::test]
    async fn lagged_feed_receiver_resumes_with_later_events() -> Result<(), String> {
        let log = WireLog::new(None).map_err(|error| error.to_string())?;
        let mut feed = log.subscribe();
        for seq in 0..1025u64 {
            log.emit(&WireEvent::Note {
                seq,
                t: 0,
                text: format!("burst-{seq}"),
            });
        }
        let resumed = next_feed_line(&mut feed)
            .await
            .ok_or_else(|| "a lagged feed must resume, not close the socket".to_string())?;
        match serde_json::from_str::<WireEvent>(&resumed).map_err(|error| error.to_string())? {
            WireEvent::Note { seq, t: _, text } => {
                assert!(seq >= 1, "the dropped prefix stays dropped: seq={seq}");
                assert_eq!(text, format!("burst-{seq}"), "events resume in order");
            }
            other => return Err(format!("expected a note event, got {other:?}")),
        }
        let next = next_feed_line(&mut feed)
            .await
            .ok_or_else(|| "the feed closed after a lag".to_string())?;
        match serde_json::from_str::<WireEvent>(&next).map_err(|error| error.to_string())? {
            WireEvent::Note { seq, .. } => assert!(seq >= 1),
            other => return Err(format!("expected a note event, got {other:?}")),
        }
        // Only a closed sender ends the feed loop.
        drop(log);
        const MAX_DRAINED: usize = 4096;
        let mut closed = false;
        for _ in 0..MAX_DRAINED {
            if next_feed_line(&mut feed).await.is_none() {
                closed = true;
                break;
            }
        }
        assert!(closed, "a closed feed never reported closed");
        Ok(())
    }

    #[test]
    fn proxy_state_trim_idle_reclaims_empty_recents_and_broadcast_ring() -> Result<(), String> {
        let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
        let state = ProxyState::new("http://127.0.0.1:1".to_string(), log, None)?;
        {
            let mut recents = state
                .recents
                .lock()
                .map_err(|error| format!("recents lock poisoned: {error}"))?;
            recents.reserve(256);
            assert!(recents.capacity() >= 256);
        }
        state.trim_idle();
        let cap = state
            .recents
            .lock()
            .map_err(|error| format!("recents lock poisoned: {error}"))?
            .capacity();
        assert_eq!(cap, 0, "trim_idle must reclaim empty recents capacity");
        assert_eq!(state.log.broadcast_queued_bytes(), 0);
        Ok(())
    }
}
