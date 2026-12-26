//! Modes that capture traffic, and the trust contract they need.

use super::*;

type TlsPaths = Option<(std::path::PathBuf, std::path::PathBuf)>;

pub(super) const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1";

pub(super) fn load_rules_flag(
    flags: &Flags,
) -> Result<Option<Arc<genesis_wiretap::rules::RuleEngine>>, String> {
    let Some(path) = flags.get("rules") else {
        return Ok(None);
    };
    let engine = genesis_wiretap::rules::RuleEngine::from_file(std::path::Path::new(path))?;
    Ok(Some(Arc::new(engine)))
}

pub(super) fn intercept_options(
    flags: &Flags,
) -> Result<genesis_wiretap::intercept::InterceptOptions, String> {
    if flags.has("allow-plain-http") && flags.has("no-plain-http") {
        return Err("choose --allow-plain-http or --no-plain-http, not both".to_string());
    }
    Ok(genesis_wiretap::intercept::InterceptOptions {
        allow_plain_http: !flags.has("no-plain-http"),
    })
}

pub(super) fn intercept_config(
    flags: &Flags,
) -> Result<genesis_wiretap::intercept::InterceptConfig, String> {
    let options = intercept_options(flags)?;
    let rules = load_rules_flag(flags)?;
    Ok(genesis_wiretap::intercept::InterceptConfig {
        allow_plain_http: options.allow_plain_http,
        allow_http2: !flags.has("no-http2"),
        rules,
    })
}

pub(super) fn finish_shutdown(
    served: Result<(), String>,
    log: &WireLog,
    extra: Option<Result<(), String>>,
) -> Result<(), String> {
    let flushed = log
        .flush_barrier()
        .map_err(|error| format!("flush capture log: {error}"));
    let mut combined: Option<String> = None;
    for result in [served, flushed].into_iter().chain(extra) {
        if let Err(error) = result {
            match &mut combined {
                Some(existing) => {
                    existing.push_str("; ");
                    existing.push_str(&error);
                }
                None => combined = Some(error),
            }
        }
    }
    match combined {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

struct ProxyLaunch {
    flags: Flags,
    upstream: String,
    log: Arc<WireLog>,
    state: Option<ProxyState>,
}

struct ProxyReady {
    app: axum::Router,
    log: Arc<WireLog>,
}

impl ProxyLaunch {
    fn prepare(flags: Flags) -> Result<Self, String> {
        let upstream = flags.require("upstream")?.to_string();
        let ip = host_ip(&flags)?;
        // Refuse an open address without lease + TLS before binding or creating logs.
        let _ = console_lease(ip)?;
        let _ = genesis_wiretap::proxy::require_off_loopback_tls(ip)?;
        let log_path = flags.get("log").map(str::to_string);
        let log = Arc::new(WireLog::new(log_path.as_deref()).map_err(|e| e.to_string())?);
        let mut state = ProxyState::new(upstream.clone(), Arc::clone(&log), log_path)?;
        if let Some(limit) = flags.get("max-body-bytes") {
            let limit = limit.parse().map_err(|error| {
                format!("--max-body-bytes must be a whole number, got {limit:?}: {error}")
            })?;
            state = state.with_max_response_bytes(limit);
        }
        if let Some(assets) = console_assets_for(&flags)? {
            state = state.with_console_assets(assets);
        }
        if let Some(rules) = load_rules_flag(&flags)? {
            state = state.with_rules(rules);
        }
        Ok(Self {
            flags,
            upstream,
            log,
            state: Some(state),
        })
    }

    fn prepare_tls(&mut self, bound: SocketAddr) -> Result<TlsPaths, String> {
        let state = self
            .state
            .take()
            .ok_or_else(|| "missing proxy state".to_string())?;
        self.state = Some(apply_bind_policy(state, bound)?);
        genesis_wiretap::proxy::require_off_loopback_tls(bound.ip())
    }

    fn finish_setup(mut self, bound: SocketAddr, has_tls: bool) -> Result<ProxyReady, String> {
        let state = self
            .state
            .take()
            .ok_or_else(|| "missing proxy state".to_string())?;
        let scheme = if has_tls { "https" } else { "http" };
        emit_label(&self.log, &self.flags, "proxy")?;
        println!(
            "genesis-wiretap proxy on {scheme}://{bound} -> {}",
            self.upstream
        );
        println!("  live console: {scheme}://{bound}/__wiretap/");
        if self.flags.has("open") {
            open_in_browser(&format!("{scheme}://{bound}/__wiretap/"));
        }
        Ok(ProxyReady {
            app: router(state),
            log: self.log,
        })
    }
}

pub(super) async fn run_proxy(flags: Flags) -> Result<(), String> {
    let mut launch = ProxyLaunch::prepare(flags)?;
    let (listener, bound) = bind_flags(&launch.flags).await?;
    let tls = genesis_wiretap::proxy::load_tls_config(launch.prepare_tls(bound)?).await?;
    let ready = launch.finish_setup(bound, tls.is_some())?;
    let served = genesis_wiretap::proxy::serve_listener_with_shutdown(
        listener,
        ready.app,
        tls,
        shutdown_signal(),
    )
    .await;
    finish_shutdown(served, &ready.log, None)
}

/// The `<ca-dir>/ca-cert.pem` path shared by `intercept` (writes it) and
/// `trust-env` (reads it), so both reference one CA.
pub(super) fn ca_cert_path(ca_dir: &str) -> std::path::PathBuf {
    std::path::Path::new(ca_dir).join("ca-cert.pem")
}

/// The zero-config trust contract a spawner injects into a harness.
pub(super) fn trust_env_contract(
    ca_pem_path: &str,
    proxy_url: &str,
    no_proxy: &str,
) -> serde_json::Value {
    serde_json::json!({
        "ca_pem_path": ca_pem_path,
        "proxy_url": proxy_url,
        "env": {
            "HTTPS_PROXY": proxy_url,
            "HTTP_PROXY": proxy_url,
            "ALL_PROXY": proxy_url,
            "https_proxy": proxy_url,
            "http_proxy": proxy_url,
            "all_proxy": proxy_url,
            "NO_PROXY": no_proxy,
            "no_proxy": no_proxy,
            "NODE_EXTRA_CA_CERTS": ca_pem_path,
            "SSL_CERT_FILE": ca_pem_path,
            "REQUESTS_CA_BUNDLE": ca_pem_path,
            "CURL_CA_BUNDLE": ca_pem_path
        },
        "note": "Session CA (public cert only). Set env on the spawned harness; do not add to system trust. The CA private key stays in the intercept process and never touches disk. Bodies are captured in full and may contain secrets — protect the log. Pinned clients cannot be intercepted; capture those at the stdio/MCP boundary."
    })
}

/// `trust-env`: emit the trust contract for the CA that `intercept` created
/// under `--ca-dir`. Reads the existing public cert; it does not mint its own
/// CA (that would not match the intercept listener's leaves).
/// See docs/TLS-INTERCEPT-DESIGN-2026-08-19.md.
pub(super) async fn run_trust_env(flags: Flags) -> Result<(), String> {
    let ca_dir = flags.require("ca-dir")?.to_string();
    let cert_path = ca_cert_path(&ca_dir);
    if !cert_path
        .metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
    {
        return Err(format!(
            "{} is missing or empty — start `genesis-wiretap intercept --ca-dir {ca_dir}` first; it creates the shared CA",
            cert_path.display()
        ));
    }
    let port = flags.get("proxy-port").unwrap_or("0");
    let proxy_url = format!("http://127.0.0.1:{port}");
    let no_proxy = flags.get("no-proxy").unwrap_or(DEFAULT_NO_PROXY);
    let contract = trust_env_contract(&cert_path.to_string_lossy(), &proxy_url, no_proxy);
    println!("{contract}");
    Ok(())
}

/// Resolve destination parents even when the files do not yet exist.
pub(super) fn distinct_outputs(
    flags: &Flags,
    cert: Option<&std::path::Path>,
) -> Result<(), String> {
    use std::path::Path;
    let mut paths = Vec::with_capacity(3);
    for path in [
        flags.get("log").map(Path::new),
        cert,
        flags.get("lossless").map(Path::new),
    ]
    .into_iter()
    .flatten()
    {
        let full = match path.canonicalize() {
            Ok(full) => full,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = path.file_name().ok_or("missing output filename")?;
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                parent
                    .canonicalize()
                    .map_err(|e| format!("{}: {e}", parent.display()))?
                    .join(name)
            }
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        // Reserve case variants in the same directory even before creation:
        // macOS may resolve both spellings to a single file.
        if paths.iter().any(|other: &std::path::PathBuf| {
            other.parent() == full.parent()
                && other
                    .file_name()
                    .zip(full.file_name())
                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        }) {
            return Err("--log, --lossless and the CA certificate require distinct files".into());
        }
        paths.push(full);
    }
    Ok(())
}

pub(super) fn write_public_cert(path: &std::path::Path, pem: &str) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(std::io::Error::other("expected a regular certificate file"));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    genesis_wiretap::atomic_io::replace(path, pem.as_bytes())
}

struct InterceptLaunch {
    flags: Flags,
    cert: Option<std::path::PathBuf>,
    config: genesis_wiretap::intercept::InterceptConfig,
}

struct InterceptReady {
    log: Arc<WireLog>,
    ca: Arc<genesis_wiretap::tls_ca::SessionCa>,
    lossless: Option<Arc<genesis_wiretap::capture::LosslessLog>>,
    config: genesis_wiretap::intercept::InterceptConfig,
}

impl InterceptLaunch {
    fn prepare(flags: Flags) -> Result<Self, String> {
        let config = intercept_config(&flags)?;
        genesis_wiretap::proxy::ensure_tls_provider()
            .map_err(|error| format!("intercept: {error}"))?;
        let host = flags.get("host").unwrap_or("127.0.0.1");
        if host != "127.0.0.1" && host != "::1" && host != "localhost" {
            // Decrypted traffic beyond loopback needs the same lease/TLS posture
            // as the sidecar; keep that gate explicit rather than exposing it.
            return Err(
                "non-loopback intercept exposes decrypted traffic; bind loopback, or route a hub over an SSH tunnel / the sidecar lease+TLS path"
                    .to_string(),
            );
        }
        // Publish only the public CA, after all capture sinks and the listener are ready.
        let cert = flags.get("ca-dir").map(ca_cert_path);
        if let Some(dir) = flags.get("ca-dir") {
            std::fs::create_dir_all(dir).map_err(|e| format!("--ca-dir {dir}: {e}"))?;
        }
        distinct_outputs(&flags, cert.as_deref())?;
        Ok(Self {
            flags,
            cert,
            config,
        })
    }

    fn finish_setup(self, bound: SocketAddr) -> Result<InterceptReady, String> {
        use genesis_wiretap::tls_ca::SessionCa;

        let ca = Arc::new(SessionCa::generate()?);
        let log = Arc::new(WireLog::new(self.flags.get("log")).map_err(|e| e.to_string())?);
        // Recheck after creation on filesystems with case-insensitive names.
        distinct_outputs(&self.flags, self.cert.as_deref())?;
        // Optional lossless capture: full-fidelity headers, full bodies, SSE
        // frames as first-class events — the raw log the API Harness consumes.
        let lossless = if let Some(path) = self.flags.get("lossless") {
            use genesis_wiretap::capture::{DEFAULT_MAX_BODY_BYTES, LosslessLog};
            Some(Arc::new(LosslessLog::create(path, DEFAULT_MAX_BODY_BYTES)?))
        } else {
            None
        };
        distinct_outputs(&self.flags, self.cert.as_deref())?;
        emit_label(&log, &self.flags, "intercept")?;
        if let Some(path) = &self.cert {
            write_public_cert(path, ca.ca_cert_pem())
                .map_err(|e| format!("write CA cert {}: {e}", path.display()))?;
        }
        println!("genesis-wiretap intercept (TLS MITM) on http://{bound}");
        if let Some(path) = self.flags.get("lossless") {
            println!("  lossless capture: {path}");
        }
        match &self.cert {
            Some(path) => {
                let proxy_url = format!("http://{bound}");
                println!("  shared session CA (public): {}", path.display());
                println!("  trust contract for the spawner:");
                println!(
                    "{}",
                    trust_env_contract(&path.to_string_lossy(), &proxy_url, DEFAULT_NO_PROXY)
                );
            }
            None => {
                println!("  pass --ca-dir <dir> to publish the CA the spawner trusts, or run:");
                println!(
                    "  genesis-wiretap trust-env --ca-dir <dir> --proxy-port {}",
                    bound.port()
                );
            }
        }
        Ok(InterceptReady {
            log,
            ca,
            lossless,
            config: self.config,
        })
    }
}

/// `intercept`: TLS-intercepting forward proxy. A harness pointed at this
/// with its trust env (from `trust-env`) has its outbound HTTPS decrypted,
/// logged, and re-originated. Loopback default; non-loopback reuses the
/// sidecar lease/TLS gate.
pub(super) async fn run_intercept(flags: Flags) -> Result<(), String> {
    let launch = InterceptLaunch::prepare(flags)?;
    let (listener, bound) = bind_flags(&launch.flags).await?;
    let ready = launch.finish_setup(bound)?;
    let served = genesis_wiretap::intercept::serve_with_config_and_shutdown(
        listener,
        Arc::clone(&ready.log),
        ready.ca,
        ready.lossless.clone(),
        ready.config,
        shutdown_signal(),
    )
    .await;
    let flush_lossless = ready.lossless.as_deref().map(|ll| {
        ll.flush_barrier()
            .map_err(|error| format!("flush lossless capture log: {error}"))
    });
    finish_shutdown(served, &ready.log, flush_lossless)
}

fn stop_on_setup_error(server: genesis_wiretap::server::RunningServer, error: String) -> String {
    match server.stop() {
        Ok(()) => error,
        Err(stop_error) => format!("{error}; stop server: {stop_error}"),
    }
}

struct UpPrepared {
    flags: Flags,
    spec: genesis_wiretap::server::ServerSpec,
    initial_tls: TlsPaths,
}

struct UpLaunch {
    flags: Flags,
    server: Option<genesis_wiretap::server::RunningServer>,
    log: Arc<WireLog>,
    state: Option<ProxyState>,
    tls: Option<axum_server::tls_rustls::RustlsConfig>,
}

struct UpReady {
    listener: tokio::net::TcpListener,
    app: axum::Router,
    tls: Option<axum_server::tls_rustls::RustlsConfig>,
    log: Arc<WireLog>,
    server: genesis_wiretap::server::RunningServer,
}

impl UpPrepared {
    fn parse(flags: Flags) -> Result<Self, String> {
        use genesis_wiretap::server::{Backend, ServerSpec};
        let backend = Backend::parse(flags.get("backend").unwrap_or("genesis"))?;
        let spec = ServerSpec {
            backend,
            port: flags
                .get("port")
                .map(|v| {
                    v.parse::<u16>()
                        .map_err(|error| format!("invalid --port {v:?}: {error}"))
                })
                .transpose()?
                .unwrap_or(0),
            directory: flags.get("directory").map(str::to_string),
            db: flags.get("db").map(str::to_string),
        };
        let ip = host_ip(&flags)?;
        let _ = console_lease(ip)?;
        let initial_tls = genesis_wiretap::proxy::require_off_loopback_tls(ip)?;
        Ok(Self {
            flags,
            spec,
            initial_tls,
        })
    }

    fn start(self, tls: Option<axum_server::tls_rustls::RustlsConfig>) -> Result<UpLaunch, String> {
        let console_assets = console_assets_for(&self.flags)?;
        let server = genesis_wiretap::server::start(&self.spec)?;
        println!(
            "genesis-wiretap up: {:?} server pid {} at {}",
            self.spec.backend, server.pid, server.base_url
        );
        let log_path = self.flags.get("log").map(str::to_string);
        let log = match WireLog::new(log_path.as_deref()) {
            Ok(log) => Arc::new(log),
            Err(error) => return Err(stop_on_setup_error(server, error.to_string())),
        };
        let mut state = match ProxyState::new(server.base_url.clone(), Arc::clone(&log), log_path) {
            Ok(state) => state,
            Err(error) => return Err(stop_on_setup_error(server, error)),
        };
        if let Some(assets) = console_assets {
            state = state.with_console_assets(assets);
        }
        if let Some(rules) = match load_rules_flag(&self.flags) {
            Ok(rules) => rules,
            Err(error) => return Err(stop_on_setup_error(server, error)),
        } {
            state = state.with_rules(rules);
        }
        Ok(UpLaunch {
            flags: self.flags,
            server: Some(server),
            log,
            state: Some(state),
            tls,
        })
    }
}

impl UpLaunch {
    fn abort(&mut self, error: String) -> String {
        match self.server.take() {
            Some(server) => stop_on_setup_error(server, error),
            None => error,
        }
    }

    fn prepare_bound_tls(&mut self, bound: SocketAddr) -> Result<Option<TlsPaths>, String> {
        let state = self
            .state
            .take()
            .ok_or_else(|| self.abort("missing proxy state".to_string()))?;
        match apply_bind_policy(state, bound) {
            Ok(updated) => self.state = Some(updated),
            Err(error) => return Err(self.abort(error)),
        }
        match genesis_wiretap::proxy::require_off_loopback_tls(bound.ip()) {
            Ok(Some(_)) if self.tls.is_some() => Ok(None),
            Ok(paths) => Ok(Some(paths)),
            Err(error) => Err(self.abort(error)),
        }
    }

    fn finish_setup(
        mut self,
        listener: tokio::net::TcpListener,
        bound: SocketAddr,
    ) -> Result<UpReady, String> {
        let state = self
            .state
            .take()
            .ok_or_else(|| self.abort("missing proxy state".to_string()))?;
        let server = self
            .server
            .take()
            .ok_or_else(|| "missing running server".to_string())?;
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        if let Err(error) = emit_label(&self.log, &self.flags, "up") {
            return Err(stop_on_setup_error(server, error));
        }
        println!("  proxy: {scheme}://{bound}  ->  {}", server.base_url);
        println!("  console: {scheme}://{bound}/__wiretap/");
        if self.flags.has("open") {
            open_in_browser(&format!("{scheme}://{bound}/__wiretap/"));
        }
        Ok(UpReady {
            listener,
            app: router(state),
            tls: self.tls,
            log: self.log,
            server,
        })
    }
}

pub(super) async fn run_up(flags: Flags) -> Result<(), String> {
    let mut prepared = UpPrepared::parse(flags)?;
    let initial_tls = genesis_wiretap::proxy::load_tls_config(prepared.initial_tls.take()).await?;
    let mut launch = prepared.start(initial_tls)?;
    let (listener, bound) = match bind_flags(&launch.flags).await {
        Ok(pair) => pair,
        Err(error) => return Err(launch.abort(error)),
    };
    if let Some(paths) = launch.prepare_bound_tls(bound)? {
        launch.tls = match genesis_wiretap::proxy::load_tls_config(paths).await {
            Ok(loaded) => loaded,
            Err(error) => return Err(launch.abort(error)),
        };
    }
    let ready = launch.finish_setup(listener, bound)?;
    // Tear the child server down on SIGINT and SIGTERM so a plain SIGTERM
    // never orphans the child server.
    let served = genesis_wiretap::proxy::serve_listener_with_shutdown(
        ready.listener,
        ready.app,
        ready.tls,
        shutdown_signal(),
    )
    .await;
    finish_shutdown(
        served,
        &ready.log,
        Some(
            ready
                .server
                .stop()
                .map_err(|error| format!("stop server: {error}")),
        ),
    )
}

pub(super) async fn stdio_command(args: &[String]) -> ! {
    let (flags, command, profile) = checked(parse_stdio_args(args));
    let console_port = flags.get("console").map_or(0, |v| {
        checked(
            v.parse::<u16>()
                .map_err(|error| format!("invalid --console {v:?}: {error}")),
        )
    });
    let rules = checked(load_rules_flag(&flags));
    let config = genesis_wiretap::stdio::StdioTapConfig {
        command,
        log_path: flags.get("log").map(str::to_string),
        console_port: (!flags.has("no-console")).then_some(console_port),
    };
    match genesis_wiretap::stdio::run_with_profile_and_rules(config, profile, rules).await {
        Ok(code) => std::process::exit(code),
        Err(e) => exit_error(1, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_launch_preserves_max_body_bytes_parse_cause() -> Result<(), String> {
        let zero = Flags::parse(&[
            "--upstream".to_string(),
            "http://127.0.0.1:9".to_string(),
            "--max-body-bytes".to_string(),
            "0".to_string(),
        ])?;
        assert!(ProxyLaunch::prepare(zero).is_ok());

        let flags = Flags::parse(&[
            "--upstream".to_string(),
            "http://127.0.0.1:9".to_string(),
            "--max-body-bytes".to_string(),
            "not-a-number".to_string(),
        ])?;
        let Err(error) = ProxyLaunch::prepare(flags) else {
            return Err("invalid --max-body-bytes must fail".to_string());
        };
        let prefix = "--max-body-bytes must be a whole number, got \"not-a-number\": ";
        assert!(error.starts_with(prefix), "{error}");
        assert!(error.len() > prefix.len());
        Ok(())
    }

    #[test]
    fn up_prepared_preserves_port_parse_cause() -> Result<(), String> {
        let zero = Flags::parse(&["--port".to_string(), "0".to_string()])?;
        assert_eq!(UpPrepared::parse(zero)?.spec.port, 0);

        let flags = Flags::parse(&["--port".to_string(), "65536".to_string()])?;
        let Err(error) = UpPrepared::parse(flags) else {
            return Err("out-of-range --port must fail".to_string());
        };
        let prefix = "invalid --port \"65536\": ";
        assert!(error.starts_with(prefix), "{error}");
        assert!(error.len() > prefix.len());
        Ok(())
    }

    #[test]
    fn finish_shutdown_flushes_and_preserves_errors() -> Result<(), String> {
        let log = WireLog::new(None).map_err(|error| error.to_string())?;
        assert_eq!(finish_shutdown(Ok(()), &log, None), Ok(()));
        let combined = finish_shutdown(
            Err("serve failed".to_string()),
            &log,
            Some(Err("stop failed".to_string())),
        )
        .err()
        .ok_or_else(|| "errors must propagate".to_string())?;
        assert_eq!(combined, "serve failed; stop failed");
        Ok(())
    }
}
