//! Modes that serve the console over a saved capture.

use super::*;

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
}

impl WorkbenchLaunch {
    fn prepare(flags: Flags, desktop: bool) -> Result<Self, String> {
        let log_path = flags.require("log")?.to_string();
        std::fs::metadata(&log_path).map_err(|e| format!("--log {log_path}: {e}"))?;
        // Refuse an open address before the port accepts anyone.
        let ip = host_ip(&flags)?;
        let lease = console_lease(ip)?;
        let _ = genesis_wiretap::proxy::require_off_loopback_tls(ip)?;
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
        })
    }

    fn announce(self, bound: SocketAddr, has_tls: bool) -> axum::Router {
        let scheme = if has_tls { "https" } else { "http" };
        let url = format!("{scheme}://{bound}/__wiretap/");
        println!(
            "genesis-wiretap console on {url} (replaying {})",
            self.log_path
        );
        if self.desktop {
            open_as_desktop_app(&url);
        } else if self.flags.has("open") {
            open_in_browser(&url);
        }
        ConsoleRouter::new(self.page)
            .with_log(Some(self.log_path), "console started without --log")
            .with_lease(self.lease)
            .with_listen_addr(bound)
            .with_replay(ReplayRoute::Unavailable(
                "replay needs a live proxy capture; this console holds no captured requests",
            ))
            .router()
    }
}

pub(super) async fn serve_workbench(flags: Flags, desktop: bool) -> Result<(), String> {
    let launch = WorkbenchLaunch::prepare(flags, desktop)?;
    let (listener, bound) = bind_flags(&launch.flags).await?;
    let tls = genesis_wiretap::proxy::load_tls_config(
        genesis_wiretap::proxy::require_off_loopback_tls(bound.ip())?,
    )
    .await?;
    let app = launch.announce(bound, tls.is_some());
    genesis_wiretap::proxy::serve_listener(listener, app, tls).await
}

/// The workbench console surface: the shared page and bounded log route. This
/// mode only reads a capture, so it assembles no websocket feed (nothing in
/// this process emits events) and no live replay.
#[cfg(test)]
pub(super) fn workbench_console_router(
    flags: &Flags,
    log_path: &str,
    lease: Option<LeaseAuthorizer>,
) -> Result<axum::Router, String> {
    let page = match console_assets_for(flags)? {
        Some(assets) => console_html(Some(assets.as_ref())),
        None => console_html(None),
    };
    Ok(ConsoleRouter::new(page)
        .with_log(Some(log_path.to_string()), "console started without --log")
        .with_lease(lease)
        .with_listen_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
        .with_replay(ReplayRoute::Unavailable(
            "replay needs a live proxy capture; this console holds no captured requests",
        ))
        .router())
}

/// Resolve the console's `--connector` shapes and lint rules. A named
/// connector that cannot be loaded is an error, never a silent fall back to a
/// console with no wire knowledge.
pub(super) fn console_assets_for(
    flags: &Flags,
) -> Result<Option<Arc<genesis_wiretap::connectors::ConsoleAssets>>, String> {
    use genesis_wiretap::connectors;
    let Some(id) = flags.get("connector") else {
        return Ok(None);
    };
    let roots = connectors::search_roots(flags.get("connectors-dir"));
    let assets = connectors::console_assets(&roots, id).map_err(|error| error.to_string())?;
    Ok(Some(Arc::new(assets)))
}
