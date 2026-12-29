//! Shared console/workbench HTTP router, log backlog, live WebSocket feed, and sanitized export.

use super::*;

const CONSOLE_NO_LOG: &str = "console started without --log";

/// What a surface serves at `POST /__wiretap/replay`.
#[derive(Clone)]
pub enum ReplayRoute {
    /// The caller assembles the live route itself; only the proxy holds the
    /// captured requests and the upstream a replay needs.
    Caller,
    /// The surface holds no captured requests. It answers `501` with this
    /// reason instead of fabricating a successful replay.
    Unavailable(&'static str),
    /// Standalone workbench with an explicit `--replay-target URL`: accepts
    /// Edit-and-Replay JSON payloads and dispatches bounded requests to that
    /// validated origin (`net.http` lease off-loopback, same-origin on loopback).
    Target(String),
}

/// The console surface every mode serves, assembled once.
///
/// Capability matrix. `X` = served; each surface assembles only routes its
/// process can actually serve:
///
/// | route                        | proxy                    | console/workbench         | stdio tap                 |
/// |------------------------------|--------------------------|---------------------------|---------------------------|
/// | `/__wiretap/`                | X, connector shapes      | X, connector shapes       | X, no shapes              |
/// | `/__wiretap/log`             | X, bounded read          | X, bounded read           | X, bounded read           |
/// | `/__wiretap/export-sanitized`| X, bounded redaction     | X, bounded redaction      | X, bounded redaction      |
/// | `/__wiretap/ws`              | X, Lagged-tolerant feed  | absent: no event feed     | X, Lagged-tolerant feed   |
/// | `/__wiretap/replay`          | X, live from `recents`   | 501: no captured requests | 501: no captured requests |
///
/// The page, the bounded log read, and the feed loop are one implementation.
/// Bounded sanitizer callback injected by Layer D so Layer B (`proxy`) never
/// imports Layer C (`sanitize`) directly.
pub type SanitizeLogFn =
    Arc<dyn Fn(&[u8], usize) -> Result<Vec<u8>, (StatusCode, String)> + Send + Sync>;

/// Maximum concurrent `POST /__wiretap/export-sanitized` blocking jobs per console.
const MAX_EXPORT_CONCURRENCY: usize = 4;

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
    export_inflight: Arc<Semaphore>,
    sanitizer: Option<SanitizeLogFn>,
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
    export_inflight: Arc<Semaphore>,
    sanitizer: Option<SanitizeLogFn>,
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
            export_inflight: Arc::new(Semaphore::new(MAX_EXPORT_CONCURRENCY)),
            sanitizer: None,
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

    /// Enable `POST /__wiretap/export-sanitized` using a Layer-C sanitizer callback.
    pub fn with_sanitizer(mut self, sanitizer: SanitizeLogFn) -> ConsoleRouter {
        self.sanitizer = Some(sanitizer);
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
            replay: self.replay.clone(),
            listen_addr: self.listen_addr,
            allowed_upstream: self.allowed_upstream.clone(),
            mcp_inflight: Arc::clone(&self.mcp_inflight),
            export_inflight: Arc::clone(&self.export_inflight),
            sanitizer: self.sanitizer.clone(),
        }
    }

    fn build_router(&self) -> axum::Router<ConsoleState> {
        let mut app = axum::Router::new()
            .route("/__wiretap/", get(console_page))
            .route("/__wiretap/log", get(console_log))
            .route(
                "/__wiretap/export-sanitized",
                post(console_export_sanitized),
            )
            .route("/__wiretap/mcp-invoke", post(console_mcp_invoke));
        if self.feed.is_some() {
            app = app.route("/__wiretap/ws", get(console_ws));
        }
        match &self.replay {
            ReplayRoute::Unavailable(_) => {
                app = app
                    .route("/__wiretap/replay", post(console_replay_unavailable))
                    .route("/__wiretap/ws-replay", post(console_replay_unavailable));
            }
            ReplayRoute::Target(_) => {
                app = app
                    .route("/__wiretap/replay", post(console_target_replay))
                    .route("/__wiretap/ws-replay", post(console_replay_unavailable));
            }
            ReplayRoute::Caller => {}
        }
        app
    }
}

async fn console_export_sanitized(
    State(console): State<ConsoleState>,
    request: Request,
) -> Response {
    if let Some(refused) = refuse_action(request.uri(), request.headers(), console.lease.as_ref()) {
        return refused;
    }
    let Some(sanitizer) = console.sanitizer else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            "sanitized export is unavailable on this surface",
        )
            .into_response();
    };
    let Ok(_permit) = Arc::clone(&console.export_inflight).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "sanitized export concurrency limit reached; retry shortly",
        )
            .into_response();
    };
    let raw_bytes: Vec<u8> = if let Some(path) = console.log_path.as_deref() {
        // Drop the unread request body immediately when exporting from the server log file.
        drop(request);
        if let Some(log) = console.feed {
            match tokio::task::spawn_blocking(move || log.flush_barrier()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    eprintln!("wiretap: flush barrier error before sanitized export: {error}");
                }
                Err(join) => {
                    eprintln!("wiretap: flush barrier join failed before sanitized export: {join}");
                }
            }
        }
        match bounded_io::read_file(path, MAX_RESPONSE_BYTES).await {
            Ok(bytes) => bytes,
            Err(error) => {
                let status = match error.kind() {
                    std::io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
                    std::io::ErrorKind::FileTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
                    _ => StatusCode::INTERNAL_SERVER_ERROR,
                };
                return (status, error.to_string()).into_response();
            }
        }
    } else {
        let posted_body = match axum::body::to_bytes(request.into_body(), MAX_RESPONSE_BYTES).await
        {
            Ok(bytes) => bytes,
            Err(_) => {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("export-sanitized: body exceeds {MAX_RESPONSE_BYTES} bytes"),
                )
                    .into_response();
            }
        };
        if posted_body.is_empty() {
            return (StatusCode::NOT_FOUND, console.log_absent.to_string()).into_response();
        }
        posted_body.to_vec()
    };

    let outcome = tokio::task::spawn_blocking(move || sanitizer(&raw_bytes, MAX_RESPONSE_BYTES))
        .await
        .unwrap_or_else(|join| {
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("sanitizer worker failed: {join}"),
            ))
        });
    match outcome {
        Ok(sanitized) => (
            [
                ("content-type", "application/x-ndjson"),
                (
                    "content-disposition",
                    "attachment; filename=\"wiretap-sanitized.jsonl\"",
                ),
                ("x-content-type-options", "nosniff"),
                ("cache-control", "no-store"),
            ],
            sanitized,
        )
            .into_response(),
        Err((status, message)) => (status, message).into_response(),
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
    let reason = match console.replay {
        ReplayRoute::Unavailable(reason) => reason,
        ReplayRoute::Target(_) => "websocket replay requires a live proxy capture",
        ReplayRoute::Caller => return StatusCode::NOT_IMPLEMENTED.into_response(),
    };
    (StatusCode::NOT_IMPLEMENTED, reason).into_response()
}

async fn console_target_replay(State(console): State<ConsoleState>, request: Request) -> Response {
    if let Some(refused) =
        refuse_target_replay(request.uri(), request.headers(), console.lease.as_ref())
    {
        return refused;
    }
    let ReplayRoute::Target(target_base) = console.replay else {
        return StatusCode::NOT_IMPLEMENTED.into_response();
    };
    let Ok(_permit) = Arc::clone(&console.mcp_inflight).try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "wiretap: exceeded in-flight replay requests",
        )
            .into_response();
    };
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
    if body_bytes.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "replay: Edit-and-Replay JSON payload required on workbench --replay-target",
        )
            .into_response();
    }
    let spec = match replay_edit::parse_and_validate(&body_bytes) {
        Ok(spec) => spec,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    replay_edit::execute_target_replay(&target_base, spec).await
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
        match tokio::task::spawn_blocking(move || log.flush_barrier()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                crate::child_io::report_cleanup("proxy log download flush", &format!(": {error}"));
            }
            Err(join) => {
                crate::child_io::report_cleanup("proxy log download join", &format!(": {join}"));
            }
        }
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
pub(super) async fn next_feed_line(feed: &mut WireFeed) -> Option<Arc<str>> {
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
