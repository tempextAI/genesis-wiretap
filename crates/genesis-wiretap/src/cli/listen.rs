//! Listeners, browser launch and shutdown.

use super::*;

pub(super) fn host_ip(flags: &Flags) -> Result<IpAddr, String> {
    parse_ip(flags.get("host").unwrap_or("127.0.0.1"))
}

fn parse_ip(host: &str) -> Result<IpAddr, String> {
    host.parse()
        .map_err(|error| format!("invalid --host {host:?}: {error}"))
}

pub(super) async fn bind_host(
    host: &str,
    port: u16,
) -> Result<(tokio::net::TcpListener, SocketAddr), String> {
    let ip = parse_ip(host)?;
    let addr = SocketAddr::new(ip, port);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind {addr}: {e}"))?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    Ok((listener, bound))
}

/// Loopback unless --host is given (hub-and-spoke: bind the Thunderbolt
/// bridge / LAN address explicitly to expose a spoke; never implicit).
pub(super) async fn bind_flags(
    flags: &Flags,
) -> Result<(tokio::net::TcpListener, SocketAddr), String> {
    bind_host(flags.get("host").unwrap_or("127.0.0.1"), flags.port()?).await
}

/// Spoke self-identification: --label emits a startup note into the stream.
pub(super) fn emit_label(log: &WireLog, flags: &Flags, mode: &str) -> Result<(), String> {
    if let Some(label) = flags.get("label") {
        log.try_emit(&WireEvent::Note {
            seq: log.next_seq(),
            t: log.now_ms(),
            text: format!("spoke: {label} ({mode})"),
        })
        .map_err(|e| format!("capture startup label: {e}"))?;
    }
    Ok(())
}

/// Best-effort browser launch for --open (macOS `open`, else `xdg-open`).
pub(super) fn open_in_browser(url: &str) {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let mut cmd = std::process::Command::new(opener);
    genesis_wiretap::proxy::strip_wiretap_env(&mut cmd);
    if let Err(error) = cmd.arg(url).spawn() {
        eprintln!("genesis-wiretap: could not open the browser: {error}");
    }
}

/// Desktop window for the workbench: a chromeless app-mode window when a
/// Chromium-family browser is installed, else the default browser. The UI
/// is the same served workbench either way; this is a launcher, not a
/// separate runtime.
pub(super) fn open_as_desktop_app(url: &str) {
    let app_arg = format!("--app={url}");
    if cfg!(target_os = "macos") {
        for browser in [
            "Google Chrome",
            "Chromium",
            "Brave Browser",
            "Microsoft Edge",
        ] {
            let mut cmd = std::process::Command::new("open");
            genesis_wiretap::proxy::strip_wiretap_env(&mut cmd);
            let launched = cmd
                .args(["-na", browser, "--args"])
                .arg(&app_arg)
                .status()
                .map(|status| status.success())
                .unwrap_or(false);
            if launched {
                return;
            }
        }
    } else {
        for browser in ["google-chrome", "chromium", "brave", "microsoft-edge"] {
            let mut cmd = std::process::Command::new(browser);
            genesis_wiretap::proxy::strip_wiretap_env(&mut cmd);
            if cmd.arg(&app_arg).spawn().is_ok() {
                return;
            }
        }
    }
    open_in_browser(url);
}

pub(super) async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            wait_for_interrupt().await;
            return;
        };
        tokio::select! {
            () = wait_for_interrupt() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    wait_for_interrupt().await;
}

pub(super) async fn wait_for_interrupt() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        eprintln!("genesis-wiretap: cannot wait for Ctrl-C: {error}; stopping");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ip_preserves_parse_cause() -> Result<(), String> {
        let error = parse_ip("not-an-ip")
            .err()
            .ok_or_else(|| "invalid IP must fail".to_string())?;
        let prefix = "invalid --host \"not-an-ip\": ";
        assert!(error.starts_with(prefix), "{error}");
        assert!(error.len() > prefix.len());
        Ok(())
    }
}
