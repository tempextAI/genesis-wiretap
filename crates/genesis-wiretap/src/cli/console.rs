//! Modes that serve the console over a saved capture.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::*;

const LIVE_CONSOLE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(12);
const FOLLOW_POLL_SLICES: usize = 6;
const FOLLOW_SLICE_MS: u64 = 50;

pub(super) async fn run_console(flags: Flags) -> Result<(), String> {
    serve_workbench(flags, false).await
}

/// `workbench` mode: serve the multi-screen workbench over a capture and
/// open it in a desktop app window (Chromium-family app mode when
/// installed, default browser otherwise).
pub(super) async fn run_workbench(flags: Flags) -> Result<(), String> {
    serve_workbench(flags, true).await
}

struct WorkbenchLaunch {
    flags: Flags,
    desktop: bool,
    log_path: String,
    lease: Option<LeaseAuthorizer>,
    page: String,
    replay_target: Option<String>,
    follow: bool,
}

pub(super) type LiveConsoleStop = Arc<tokio::sync::Notify>;
pub(super) type LiveConsoleTask = tokio::task::JoinHandle<Result<(), String>>;

/// Handle for a live console HTTP listener attached to `exec` or `intercept`.
pub(super) struct LiveConsoleHandle {
    stop_signal: Option<LiveConsoleStop>,
    task: Option<LiveConsoleTask>,
}

impl LiveConsoleHandle {
    pub(super) fn into_parts(mut self) -> (Option<LiveConsoleStop>, Option<LiveConsoleTask>) {
        (self.stop_signal.take(), self.task.take())
    }
}

impl Drop for LiveConsoleHandle {
    fn drop(&mut self) {
        if let Some(signal) = self.stop_signal.take() {
            signal.notify_one();
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub(super) fn parse_console_port_flag(flags: &Flags) -> Result<Option<u16>, String> {
    if let Some(raw) = flags.get("console-port") {
        let port = raw
            .parse::<u16>()
            .map_err(|error| format!("invalid --console-port {raw:?}: {error}"))?;
        return Ok(Some(port));
    }
    if flags.has("open") {
        return Ok(Some(0));
    }
    Ok(None)
}

pub(super) fn validate_console_port_flag(flags: &Flags) -> Result<(), String> {
    match parse_console_port_flag(flags) {
        Ok(_) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Validated, pre-bound live Web Workbench listener waiting to be started once
/// all fallible session setup succeeds (preventing stranded browser tabs or
/// half-initialized certs/logs on error).
pub(super) struct PreparedLiveConsole {
    listener: tokio::net::TcpListener,
    bound: SocketAddr,
    url: String,
    page: String,
    open_browser: bool,
    stderr_only: bool,
}

impl PreparedLiveConsole {
    pub(super) fn start(self, log: Arc<WireLog>, log_path: Option<String>) -> LiveConsoleHandle {
        let app = ConsoleRouter::new(self.page)
            .with_log(log_path, "capture started without --log")
            .with_feed(log)
            .with_listen_addr(self.bound)
            .with_sanitizer(default_http_sanitizer())
            .with_replay(ReplayRoute::Unavailable(
                "replay requires `proxy` mode or `workbench --replay-target URL`",
            ))
            .router();
        let stop_signal = Arc::new(tokio::sync::Notify::new());
        let task_signal = Arc::clone(&stop_signal);
        let listener = self.listener;
        let task = tokio::spawn(async move {
            genesis_wiretap::proxy::serve_listener_with_shutdown(listener, app, None, async move {
                task_signal.notified().await;
            })
            .await
        });
        if self.stderr_only {
            eprintln!("genesis-wiretap live console: {}", self.url);
        } else {
            println!("  live console: {}", self.url);
        }
        if self.open_browser {
            open_in_browser(&self.url);
        }
        LiveConsoleHandle {
            stop_signal: Some(stop_signal),
            task: Some(task),
        }
    }
}

/// Validate `--console-port`/`--open` and `--connector` assets, and bind the
/// loopback listener before writing CA files or launching browsers.
pub(super) async fn prepare_live_console(
    flags: &Flags,
    stderr_only: bool,
) -> Result<Option<PreparedLiveConsole>, String> {
    let Some(port) = parse_console_port_flag(flags)? else {
        return Ok(None);
    };
    let page = match console_assets_for(flags)? {
        Some(assets) => console_html(Some(assets.as_ref())),
        None => console_html(None),
    };
    let (listener, bound) = bind_host("127.0.0.1", port).await?;
    let url = format!("http://{bound}/__wiretap/");
    Ok(Some(PreparedLiveConsole {
        listener,
        bound,
        url,
        page,
        open_browser: flags.has("open"),
        stderr_only,
    }))
}

/// Close open `/__wiretap/ws` streams and gracefully stop a live console task
/// within a bounded deadline, aborting if a stalled client refuses to close.
pub(super) async fn shutdown_live_console(
    log: &WireLog,
    stop: Option<LiveConsoleStop>,
    task: Option<LiveConsoleTask>,
) -> Result<(), String> {
    log.close_feed();
    if let Some(signal) = stop {
        signal.notify_one();
    }
    let Some(mut handle) = task else {
        return Ok(());
    };
    match tokio::time::timeout(LIVE_CONSOLE_SHUTDOWN_TIMEOUT, &mut handle).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(join)) => Err(format!("live console task failed: {join}")),
        Err(_elapsed) => {
            handle.abort();
            Err(format!(
                "live console shutdown timed out after {}s",
                LIVE_CONSOLE_SHUTDOWN_TIMEOUT.as_secs()
            ))
        }
    }
}

pub(super) fn validate_workbench_replay_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = genesis_wiretap::http_client::parse_http_url(trimmed)
        .map_err(|error| format!("invalid --replay-target {trimmed:?}: {error}"))?;
    if parsed.path_and_query != "/" {
        return Err(format!(
            "invalid --replay-target {trimmed:?}: supply origin only (scheme://host[:port]) without path or query"
        ));
    }
    Ok(format!("{}://{}", parsed.scheme, parsed.authority))
}

pub(super) fn spawn_log_follower(
    log_path: String,
    feed_log: Arc<WireLog>,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(move || {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let mut reader = match genesis_wiretap::tail::LineReader::open_at_eof(&log_path) {
            Ok(reader) => reader,
            Err(error) => {
                eprintln!("genesis-wiretap workbench --follow: {error}");
                return;
            }
        };
        let slice = Duration::from_millis(FOLLOW_SLICE_MS);
        let mut last_error: Option<String> = None;
        while !stop.load(Ordering::Acquire) {
            match reader.pass() {
                Ok(pass) => {
                    last_error = None;
                    for line in &pass.lines {
                        if stop.load(Ordering::Acquire) {
                            return;
                        }
                        if !line.trim().is_empty() {
                            feed_log.publish_raw_line(line);
                        }
                    }
                    if pass.more {
                        continue;
                    }
                }
                Err(error) => {
                    if last_error.as_deref() != Some(error.as_str()) {
                        eprintln!("genesis-wiretap workbench --follow: {error}");
                        last_error = Some(error);
                    }
                }
            }
            for _ in 0..FOLLOW_POLL_SLICES {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(slice);
            }
        }
    })
}

/// Shared Layer-D callback wiring Layer-C `sanitize::sanitize_for_http_status`
/// into Layer-B `ConsoleRouter` and `ProxyState` without upward imports.
pub(super) fn default_http_sanitizer() -> genesis_wiretap::proxy::SanitizeLogFn {
    use axum::http::StatusCode;

    Arc::new(|input: &[u8], max_output_bytes: usize| {
        genesis_wiretap::sanitize::sanitize_for_http_status(input, max_output_bytes).map_err(
            |(code, msg)| {
                (
                    StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    msg,
                )
            },
        )
    })
}

impl WorkbenchLaunch {
    fn prepare(flags: Flags, desktop: bool) -> Result<Self, String> {
        let log_path = flags.require("log")?.to_string();
        std::fs::metadata(&log_path).map_err(|e| format!("--log {log_path}: {e}"))?;
        // Refuse an open address before the port accepts anyone.
        let ip = host_ip(&flags)?;
        let lease = console_lease(ip)?;
        let _ = genesis_wiretap::proxy::require_off_loopback_tls(ip)?;
        let replay_target = flags
            .get("replay-target")
            .map(validate_workbench_replay_target)
            .transpose()?;
        let follow = flags.has("follow");
        let page = match console_assets_for(&flags)? {
            Some(assets) => console_html(Some(assets.as_ref())),
            None => console_html(None),
        };
        Ok(Self {
            flags,
            desktop,
            log_path,
            lease,
            page,
            replay_target,
            follow,
        })
    }

    fn build_router(
        self,
        bound: SocketAddr,
        has_tls: bool,
        feed_log: Option<Arc<WireLog>>,
    ) -> axum::Router {
        let scheme = if has_tls { "https" } else { "http" };
        let url = format!("{scheme}://{bound}/__wiretap/");
        println!(
            "genesis-wiretap console on {url} (replaying {}{})",
            self.log_path,
            if self.follow { ", --follow" } else { "" }
        );
        if let Some(ref target) = self.replay_target {
            println!("  replay target: {target}");
        }
        if self.desktop {
            open_as_desktop_app(&url);
        } else if self.flags.has("open") {
            open_in_browser(&url);
        }
        let mut router = ConsoleRouter::new(self.page)
            .with_log(Some(self.log_path), "console started without --log")
            .with_lease(self.lease)
            .with_listen_addr(bound)
            .with_sanitizer(default_http_sanitizer());
        if let Some(feed) = feed_log {
            router = router.with_feed(feed);
        }
        match self.replay_target {
            Some(target) => {
                router = router
                    .with_allowed_upstream(Some(target.clone()))
                    .with_replay(ReplayRoute::Target(target));
            }
            None => {
                router = router.with_replay(ReplayRoute::Unavailable(
                    "replay needs a live proxy capture; this console holds no captured requests",
                ));
            }
        }
        router.router()
    }
}

pub(super) async fn serve_workbench(flags: Flags, desktop: bool) -> Result<(), String> {
    let launch = WorkbenchLaunch::prepare(flags, desktop)?;
    let (listener, bound) = bind_flags(&launch.flags).await?;
    let tls = genesis_wiretap::proxy::load_tls_config(
        genesis_wiretap::proxy::require_off_loopback_tls(bound.ip())?,
    )
    .await?;
    let follow_stop = Arc::new(AtomicBool::new(false));
    let (feed_log, follow_task) = if launch.follow {
        let log = Arc::new(WireLog::new(None).map_err(|e| e.to_string())?);
        let task = spawn_log_follower(
            launch.log_path.clone(),
            Arc::clone(&log),
            Arc::clone(&follow_stop),
        );
        (Some(log), Some(task))
    } else {
        (None, None)
    };
    let shutdown_feed = feed_log.clone();
    let shutdown_stop = Arc::clone(&follow_stop);
    let app = launch.build_router(bound, tls.is_some(), feed_log);
    let outcome =
        genesis_wiretap::proxy::serve_listener_with_shutdown(listener, app, tls, async move {
            shutdown_signal().await;
            shutdown_stop.store(true, Ordering::Release);
            if let Some(feed) = shutdown_feed {
                feed.close_feed();
            }
        })
        .await;
    follow_stop.store(true, Ordering::Release);
    if let Some(task) = follow_task
        && let Err(join) = task.await
    {
        eprintln!("genesis-wiretap workbench --follow stop: {join}");
    }
    outcome
}

/// The workbench console surface: the shared page and bounded log route. This
/// mode only reads a capture unless `--follow` or `--replay-target` is set.
#[cfg(test)]
pub(super) fn workbench_console_router(
    flags: &Flags,
    log_path: &str,
    lease: Option<LeaseAuthorizer>,
) -> Result<axum::Router, String> {
    let feed = if flags.has("follow") {
        Some(Arc::new(WireLog::new(None).map_err(|e| e.to_string())?))
    } else {
        None
    };
    workbench_console_router_with_feed(flags, log_path, lease, feed)
}

#[cfg(test)]
pub(super) fn workbench_console_router_with_feed(
    flags: &Flags,
    log_path: &str,
    lease: Option<LeaseAuthorizer>,
    feed: Option<Arc<WireLog>>,
) -> Result<axum::Router, String> {
    let page = match console_assets_for(flags)? {
        Some(assets) => console_html(Some(assets.as_ref())),
        None => console_html(None),
    };
    let mut router = ConsoleRouter::new(page)
        .with_log(Some(log_path.to_string()), "console started without --log")
        .with_lease(lease)
        .with_listen_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
        .with_sanitizer(default_http_sanitizer());
    if let Some(feed_log) = feed {
        router = router.with_feed(feed_log);
    }
    match flags.get("replay-target") {
        Some(raw) => {
            let target = validate_workbench_replay_target(raw)?;
            router = router
                .with_allowed_upstream(Some(target.clone()))
                .with_replay(ReplayRoute::Target(target));
        }
        None => {
            router = router.with_replay(ReplayRoute::Unavailable(
                "replay needs a live proxy capture; this console holds no captured requests",
            ));
        }
    }
    Ok(router.router())
}

/// Resolve the console's `--connector` shapes and lint rules across the 4-tier
/// catalog (or isolated `--connectors-dir`). A named connector that cannot be
/// loaded is an error, never a silent fallback.
pub(super) fn console_assets_for(
    flags: &Flags,
) -> Result<Option<Arc<genesis_wiretap::connectors::ConsoleAssets>>, String> {
    use genesis_wiretap::connectors;
    let Some(id) = flags.get("connector") else {
        return Ok(None);
    };
    let lookup = connectors::LookupRoots::resolve(flags.get("connectors-dir"));
    let assets =
        connectors::console_assets_in_catalog(&lookup, id).map_err(|error| error.to_string())?;
    Ok(Some(Arc::new(assets)))
}

/// Apply optional `[defaults]` (`harness`, `providers`) from `--connector`
/// without overriding flags explicitly supplied on the command line.
pub(super) fn apply_connector_defaults(
    flags: &mut Flags,
) -> Result<Option<genesis_wiretap::connectors::Connector>, String> {
    use genesis_wiretap::connectors;
    let connector = if let Some(id) = flags.get("connector").map(str::to_string) {
        let lookup = connectors::LookupRoots::resolve(flags.get("connectors-dir"));
        let loaded =
            connectors::find_in_catalog(&lookup, &id).map_err(|error| error.to_string())?;
        if let Some(defaults) = &loaded.manifest.defaults {
            if let Some(harness) = &defaults.harness {
                flags.insert_default("harness", harness.clone());
            }
            if !defaults.providers.is_empty() {
                flags.insert_default("providers", defaults.providers.join(","));
            }
        }
        Some(loaded)
    } else {
        None
    };
    if flags.has("router-url") && !flags.has("harness") {
        return Err("--router-url requires --harness <opencode|genesis-agent|claude>".to_string());
    }
    Ok(connector)
}

/// Load `--rules FILE` when explicitly provided, or fall back to a connector's
/// bundled `defaults.rules` preset when `--connector` is selected.
pub(super) fn load_rules_for_flags(
    flags: &Flags,
) -> Result<Option<Arc<genesis_wiretap::rules::RuleEngine>>, String> {
    if let Some(engine) = load_rules_flag(flags)? {
        return Ok(Some(engine));
    }
    let Some(id) = flags.get("connector") else {
        return Ok(None);
    };
    let lookup = genesis_wiretap::connectors::LookupRoots::resolve(flags.get("connectors-dir"));
    let connector = genesis_wiretap::connectors::find_in_catalog(&lookup, id)
        .map_err(|error| error.to_string())?;
    let Some(rule_name) = connector
        .manifest
        .defaults
        .as_ref()
        .and_then(|d| d.rules.as_deref())
    else {
        return Ok(None);
    };
    let engine = genesis_wiretap::connectors::load_rule_preset(&lookup, id, rule_name)
        .map_err(|error| error.to_string())?;
    Ok(Some(Arc::new(engine)))
}
