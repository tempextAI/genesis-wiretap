//! Interactive proxy-and-CA terminal launcher (`genesis-wiretap shell`).
//!
//! Spawns `$SHELL` with Wiretap's ephemeral intercept proxy and CA trust
//! variables active. Ctrl-C stays inside the interactive shell; `exit` or
//! Ctrl-D (or `SIGTERM`) flushes capture logs and removes the ephemeral CA.

use super::*;

pub(super) const SHELL_FLAGS: &[&str] = &[
    "shell",
    "log",
    "capture",
    "lossless",
    "stream-log",
    "providers",
    "harness",
    "router-url",
    "ca-dir",
    "no-proxy",
    "label",
    "rules",
    "connector",
    "connectors-dir",
    "allow-plain-http",
    "no-plain-http",
    "no-http2",
    "help",
];

fn resolve_shell_program(explicit: Option<&str>) -> Result<String, String> {
    if let Some(path) = explicit {
        if path.is_empty() {
            return Err("--shell must not be empty".to_string());
        }
        if path.len() > 4096 {
            return Err("--shell exceeds the 4096 byte limit".to_string());
        }
        return Ok(path.to_string());
    }
    #[cfg(unix)]
    {
        if let Ok(env_shell) = std::env::var("SHELL")
            && !env_shell.trim().is_empty()
        {
            return Ok(env_shell);
        }
        Ok("/bin/sh".to_string())
    }
    #[cfg(windows)]
    {
        if let Ok(comspec) = std::env::var("COMSPEC")
            && !comspec.trim().is_empty()
        {
            return Ok(comspec);
        }
        Ok("cmd.exe".to_string())
    }
}

pub(super) fn parse_shell_args(args: &[String]) -> Result<Flags, String> {
    let mut flags = Flags::parse_with_unique(
        args,
        &[
            "shell",
            "log",
            "capture",
            "lossless",
            "stream-log",
            "providers",
            "harness",
            "router-url",
            "ca-dir",
            "no-proxy",
            "label",
            "rules",
            "connector",
            "connectors-dir",
        ],
    )?;
    flags.ensure_only("shell", SHELL_FLAGS)?;
    flags.normalize_aliases(&[("log", "capture")])?;
    if flags.has("help") {
        return Ok(flags);
    }
    if flags.has("allow-plain-http") && flags.has("no-plain-http") {
        return Err("choose --allow-plain-http or --no-plain-http, not both".to_string());
    }
    if flags.has("router-url") && !flags.has("harness") && !flags.has("connector") {
        return Err("--router-url requires --harness <opencode|genesis-agent|claude>".to_string());
    }
    for name in [
        "shell",
        "log",
        "lossless",
        "stream-log",
        "ca-dir",
        "rules",
        "connector",
        "connectors-dir",
    ] {
        if let Some(path) = flags.get(name) {
            if path.is_empty() {
                return Err(format!("--{name} must not be empty"));
            }
            if path.len() > 4096 {
                return Err(format!("--{name} exceeds the 4096 byte limit"));
            }
        }
    }
    validate_stream_tap_flags(&flags)?;
    Ok(flags)
}

async fn shell_terminate_signal() {
    #[cfg(unix)]
    {
        let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
        let sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup());
        match (sigterm, sighup) {
            (Ok(mut term), Ok(mut hup)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = hup.recv() => {}
                }
                return;
            }
            (Ok(mut term), Err(_)) => {
                term.recv().await;
                return;
            }
            (Err(_), Ok(mut hup)) => {
                hup.recv().await;
                return;
            }
            (Err(_), Err(_)) => {}
        }
    }
    #[cfg(windows)]
    {
        if tokio::signal::ctrl_c().await.is_ok() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// On Unix, keep a Tokio `SIGINT` handler active while the child shell owns the
/// terminal. Tokio installs a C signal handler (not `SIG_IGN`), so the child
/// resets `SIGINT` to `SIG_DFL` across `execve` while `genesis-wiretap` survives
/// Ctrl-C and still flushes logs and removes its ephemeral CA on shell exit.
#[cfg(unix)]
fn spawn_shell_sigint_absorber() -> Option<tokio::task::JoinHandle<()>> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .ok()
        .map(|mut sigint| tokio::spawn(async move { while sigint.recv().await.is_some() {} }))
}

pub(super) async fn shell_command(args: &[String]) -> ! {
    let flags = checked(parse_shell_args(args));
    if flags.has("help") {
        print_mode_help(CliMode::Shell);
        std::process::exit(0);
    }
    match run_shell(flags).await {
        Ok(code) => std::process::exit(code),
        Err(error) => exit_error(1, &error),
    }
}

fn configure_shell_command(
    cmd: &mut tokio::process::Command,
    proxy_url: &str,
    cert_path: &str,
    flags: &Flags,
) {
    let base_ps1 = std::env::var("PS1").unwrap_or_else(|_| "$ ".to_string());
    let tagged_ps1 = if base_ps1.contains("[wiretap]") {
        base_ps1
    } else {
        format!("[wiretap] {base_ps1}")
    };
    cmd.env("WIRETAP_SHELL", "1")
        .env("WIRETAP_PROXY", proxy_url)
        .env("WIRETAP_CA_CERT", cert_path)
        .env("PS1", tagged_ps1);

    eprintln!("genesis-wiretap shell: proxy={proxy_url} ca={cert_path}");
    if let Some(log) = flags.get("log") {
        eprintln!("  capturing to {log}");
    }
    if flags.get("no-proxy").is_none() {
        eprintln!(
            "  note: localhost bypasses proxy by default (pass --no-proxy \"\" to capture loopback)."
        );
    }
    eprintln!("  type `exit` or press Ctrl-D to close the capture session.");
}

pub(super) async fn run_shell(mut flags: Flags) -> Result<i32, String> {
    apply_connector_defaults(&mut flags)?;
    let program = resolve_shell_program(flags.get("shell"))?;
    let (session, mut cmd) = start_exec_session(&flags, &program, &[]).await?;
    let proxy_url = session.proxy_url().to_string();
    let cert_path = session.cert_path().display().to_string();
    configure_shell_command(&mut cmd, &proxy_url, &cert_path, &flags);
    let _status_guard = ProgramStatusGuard::working(&format!("shell {proxy_url}"));

    #[cfg(unix)]
    let sigint_guard = spawn_shell_sigint_absorber();
    let child_outcome = run_child(cmd, &program, shell_terminate_signal()).await;
    #[cfg(unix)]
    if let Some(handle) = sigint_guard {
        handle.abort();
    }
    let (capture_outcome, stats) = session.finish().await;
    print_session_summary(
        "shell",
        stats,
        flags.get("log"),
        flags.get("no-proxy").unwrap_or(DEFAULT_NO_PROXY),
        &[],
    );
    match (child_outcome, capture_outcome) {
        (Ok(code), Ok(())) => Ok(code),
        (Ok(_), Err(capture_error)) => Err(capture_error),
        (Err(child_error), Ok(())) => Err(child_error),
        (Err(child_error), Err(capture_error)) => Err(format!("{child_error}; {capture_error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_parser_accepts_aliases_and_rejects_router_without_harness() -> Result<(), String> {
        let args = ["--capture", "sess.jsonl", "--no-proxy", ""].map(str::to_string);
        let flags = parse_shell_args(&args)?;
        assert_eq!(flags.get("log"), Some("sess.jsonl"));
        assert_eq!(flags.get("no-proxy"), Some(""));

        let bad_router = ["--router-url", "http://127.0.0.1:4096"].map(str::to_string);
        let err = parse_shell_args(&bad_router)
            .err()
            .ok_or_else(|| "router-url without harness must fail".to_string())?;
        assert!(err.contains("--harness"), "{err}");

        let dup = ["--log", "a.jsonl", "--capture", "b.jsonl"].map(str::to_string);
        let err = parse_shell_args(&dup)
            .err()
            .ok_or_else(|| "duplicate log/capture must fail".to_string())?;
        assert!(err.contains("not both"), "{err}");
        Ok(())
    }
}
