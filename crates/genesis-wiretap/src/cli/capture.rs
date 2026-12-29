//! Modes that capture traffic, and the trust contract they need.

use super::*;

type TlsPaths = Option<(std::path::PathBuf, std::path::PathBuf)>;

/// Removes an ephemeral private CA directory when an `intercept`, `exec`, or
/// `shell` session ends.
pub(super) struct TempDirGuard {
    path: Option<std::path::PathBuf>,
}

impl TempDirGuard {
    pub(super) fn create_ephemeral() -> Result<Self, String> {
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix)
            .map_err(|error| format!("generate ephemeral CA directory name: {error}"))?;
        let dir = std::env::temp_dir().join(format!(
            "wiretap-ca-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(suffix)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|error| format!("create ephemeral CA dir {}: {error}", dir.display()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir(&dir)
                .map_err(|error| format!("create ephemeral CA dir {}: {error}", dir.display()))?;
        }
        Ok(Self { path: Some(dir) })
    }

    pub(super) fn none() -> Self {
        Self { path: None }
    }

    pub(super) fn path(&self) -> Option<&std::path::Path> {
        self.path.as_deref()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && let Err(error) = std::fs::remove_dir_all(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!(
                "genesis-wiretap: remove ephemeral CA dir {}: {error}",
                path.display()
            );
        }
    }
}

/// Format an environment map as POSIX-safe `export KEY='VALUE'` lines.
pub(super) fn format_shell_exports(env: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(env.len().saturating_mul(48));
    for (key, value) in env {
        let mut bytes = key.bytes();
        let valid_first = bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
        let valid_rest = bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_first || !valid_rest {
            return Err(format!("invalid shell export variable name {key:?}"));
        }
        if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(format!(
                "refusing shell export for {key}: value contains control characters"
            ));
        }
        let escaped = value.replace('\'', "'\\''");
        out.push_str("export ");
        out.push_str(key);
        out.push_str("='");
        out.push_str(&escaped);
        out.push_str("'\n");
    }
    Ok(out)
}

pub(super) fn validate_trust_env_format(flags: &Flags) -> Result<&'static str, String> {
    match flags.get("format") {
        None | Some("json") => Ok("json"),
        Some("shell") => Ok("shell"),
        Some(other) => Err(format!(
            "unsupported trust-env --format {other:?}: expected json | shell"
        )),
    }
}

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
    validate_stream_tap_flags(flags)?;
    let rules = load_rules_for_flags(flags)?;
    Ok(genesis_wiretap::intercept::InterceptConfig {
        allow_plain_http: options.allow_plain_http,
        allow_http2: !flags.has("no-http2"),
        rules,
        stream_tap: None,
    })
}

pub(super) fn combine_shutdown_extras(
    results: impl IntoIterator<Item = Result<(), String>>,
) -> Option<Result<(), String>> {
    let mut combined: Option<String> = None;
    for result in results {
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
    combined.map(Err)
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
    stream_tap: Option<Arc<genesis_wiretap::provider_streams::StreamTapSink>>,
    state: Option<ProxyState>,
}

struct ProxyReady {
    app: axum::Router,
    log: Arc<WireLog>,
    stream_tap: Option<Arc<genesis_wiretap::provider_streams::StreamTapSink>>,
}

impl ProxyLaunch {
    fn prepare(mut flags: Flags) -> Result<Self, String> {
        let upstream = flags.require("upstream")?.to_string();
        let ip = host_ip(&flags)?;
        // Refuse an open address without lease + TLS before binding or creating logs.
        let _ = console_lease(ip)?;
        let _ = genesis_wiretap::proxy::require_off_loopback_tls(ip)?;
        apply_connector_defaults(&mut flags)?;
        validate_stream_tap_flags(&flags)?;
        distinct_outputs(&flags, None)?;
        let log_path = flags.get("log").map(str::to_string);
        let log = Arc::new(WireLog::new(log_path.as_deref()).map_err(|e| e.to_string())?);
        let mut state = ProxyState::new(upstream.clone(), Arc::clone(&log), log_path)?
            .with_sanitizer(default_http_sanitizer());
        if let Some(limit) = flags.get("max-body-bytes") {
            let limit = limit.parse().map_err(|error| {
                format!("--max-body-bytes must be a whole number, got {limit:?}: {error}")
            })?;
            state = state.with_max_response_bytes(limit);
        }
        if let Some(assets) = console_assets_for(&flags)? {
            state = state.with_console_assets(assets);
        }
        if let Some(rules) = load_rules_for_flags(&flags)? {
            state = state.with_rules(rules);
        }
        let stream_tap = open_stream_tap_from_flags(&flags)?;
        distinct_outputs(&flags, None)?;
        if let Some(tap) = &stream_tap {
            state = state.with_stream_tap(Arc::clone(tap));
        }
        Ok(Self {
            flags,
            upstream,
            log,
            stream_tap,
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
        if let Some(path) = self.flags.get("stream-log") {
            println!("  stream tap log: {path}");
        }
        if self.flags.has("open") {
            open_in_browser(&format!("{scheme}://{bound}/__wiretap/"));
        }
        Ok(ProxyReady {
            app: router(state),
            log: self.log,
            stream_tap: self.stream_tap,
        })
    }
}

pub(super) async fn run_proxy(flags: Flags) -> Result<(), String> {
    let mut launch = ProxyLaunch::prepare(flags)?;
    let (listener, bound) = bind_flags(&launch.flags).await?;
    let tls = genesis_wiretap::proxy::load_tls_config(launch.prepare_tls(bound)?).await?;
    let ready = launch.finish_setup(bound, tls.is_some())?;
    let _status_guard = ProgramStatusGuard::working(&format!("proxy :{port}", port = bound.port()));
    let served = genesis_wiretap::proxy::serve_listener_with_shutdown(
        listener,
        ready.app,
        tls,
        shutdown_signal(),
    )
    .await;
    let flush_stream = ready.stream_tap.as_deref().map(|tap| {
        tap.flush_barrier()
            .map_err(|error| format!("flush stream tap log: {error}"))
    });
    finish_shutdown(served, &ready.log, flush_stream)
}

/// The `<ca-dir>/ca-cert.pem` path shared by `intercept` (writes it) and
/// `trust-env` (reads it), so both reference one CA.
pub(super) fn ca_cert_path(ca_dir: &str) -> std::path::PathBuf {
    std::path::Path::new(ca_dir).join("ca-cert.pem")
}

/// Build the ordered proxy + CA trust environment variable map.
pub(super) fn trust_env_map(
    ca_pem_path: &str,
    proxy_url: &str,
    no_proxy: &str,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        env.insert(key.to_string(), proxy_url.to_string());
    }
    env.insert("NO_PROXY".to_string(), no_proxy.to_string());
    env.insert("no_proxy".to_string(), no_proxy.to_string());
    for key in genesis_wiretap::tls_ca::CA_ENV_VARS {
        env.insert(key.to_string(), ca_pem_path.to_string());
    }
    env
}

/// The zero-config trust contract a spawner injects into a harness.
pub(super) fn trust_env_contract(
    ca_pem_path: &str,
    proxy_url: &str,
    no_proxy: &str,
) -> serde_json::Value {
    let env = trust_env_map(ca_pem_path, proxy_url, no_proxy);
    serde_json::json!({
        "ca_pem_path": ca_pem_path,
        "proxy_url": proxy_url,
        "env": env,
        "note": "Session CA (public cert only). Set env on the spawned harness; do not add to system trust. The CA private key stays in the intercept process and never touches disk. Bodies are captured in full and may contain secrets — protect the log. Pinned clients cannot be intercepted; capture those at the stdio/MCP boundary. On macOS, stock /usr/bin/curl may ignore CURL_CA_BUNDLE; pass --cacert \"$SSL_CERT_FILE\" or use Homebrew curl."
    })
}

/// `trust-env`: emit the trust contract for the CA that `intercept` created
/// under `--ca-dir`. Reads the existing public cert; it does not mint its own
/// CA (that would not match the intercept listener's leaves).
/// See docs/TLS-INTERCEPT-DESIGN-2026-08-19.md.
pub(super) async fn run_trust_env(flags: Flags) -> Result<(), String> {
    let format = validate_trust_env_format(&flags)?;
    validate_stream_tap_flags(&flags)?;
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
    if let Some(harness_raw) = flags.get("harness") {
        let harness = genesis_wiretap::provider_streams::HarnessTarget::parse(harness_raw)?;
        let providers = match flags.get("providers") {
            Some(raw) => genesis_wiretap::provider_streams::ProviderFilter::parse_csv(raw)?.list(),
            None => Vec::new(),
        };
        let pre_router_proxy_url = match flags.get("router-proxy-port") {
            Some(raw) => {
                let rport = raw
                    .parse::<u16>()
                    .map_err(|error| format!("invalid --router-proxy-port {raw:?}: {error}"))?;
                if rport == 0 {
                    return Err(
                        "invalid --router-proxy-port \"0\": port must be 1..=65535".to_string()
                    );
                }
                Some(format!("http://127.0.0.1:{rport}"))
            }
            None => None,
        };
        let upstream_router_url = flags
            .get("router-url")
            .map(genesis_wiretap::provider_streams::validate_proxy_endpoint)
            .transpose()?;
        let contract = genesis_wiretap::provider_streams::build_harness_env_contract(
            &genesis_wiretap::provider_streams::HarnessEnvSpec {
                harness,
                intercept_proxy_url: proxy_url,
                ca_pem_path: cert_path.to_string_lossy().into_owned(),
                no_proxy: no_proxy.to_string(),
                pre_router_proxy_url,
                upstream_router_url,
                providers,
            },
        );
        if format == "shell" {
            write_stdout(&format_shell_exports(&contract.env)?)?;
        } else {
            let rendered = serde_json::to_string_pretty(&contract).map_err(|e| e.to_string())?;
            println!("{rendered}");
        }
        return Ok(());
    }
    if flags.has("router-url") || flags.has("router-proxy-port") || flags.has("providers") {
        return Err(
            "--router-url, --router-proxy-port, and --providers require --harness <opencode|genesis-agent|claude>"
                .to_string(),
        );
    }
    if format == "shell" {
        let env = trust_env_map(&cert_path.to_string_lossy(), &proxy_url, no_proxy);
        write_stdout(&format_shell_exports(&env)?)?;
    } else {
        let contract = trust_env_contract(&cert_path.to_string_lossy(), &proxy_url, no_proxy);
        println!("{contract}");
    }
    Ok(())
}

/// Resolve destination parents even when the files do not yet exist.
pub(super) fn distinct_outputs(
    flags: &Flags,
    cert: Option<&std::path::Path>,
) -> Result<(), String> {
    use std::path::Path;
    let mut paths = Vec::with_capacity(4);
    for path in [
        flags.get("log").map(Path::new),
        cert,
        flags.get("lossless").map(Path::new),
        flags.get("stream-log").map(Path::new),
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
            return Err(
                "--log, --lossless, --stream-log and the CA certificate require distinct files"
                    .into(),
            );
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

pub(super) struct InterceptLaunch {
    flags: Flags,
    ephemeral_ca: TempDirGuard,
    pub(super) ca_dir: std::path::PathBuf,
    cert: std::path::PathBuf,
    config: genesis_wiretap::intercept::InterceptConfig,
}

struct InterceptReady {
    _ephemeral_ca: TempDirGuard,
    log: Arc<WireLog>,
    ca: Arc<genesis_wiretap::tls_ca::SessionCa>,
    lossless: Option<Arc<genesis_wiretap::capture::LosslessLog>>,
    stream_tap: Option<Arc<genesis_wiretap::provider_streams::StreamTapSink>>,
    config: genesis_wiretap::intercept::InterceptConfig,
}

impl InterceptLaunch {
    pub(super) fn prepare(mut flags: Flags) -> Result<Self, String> {
        apply_connector_defaults(&mut flags)?;
        validate_console_port_flag(&flags)?;
        drop(console_assets_for(&flags)?);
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
        // Auto-create a private ephemeral CA directory when --ca-dir is omitted so
        // the printed trust-env command works immediately and cleans up on shutdown.
        let (ephemeral_ca, ca_dir, cert) = match flags.get("ca-dir") {
            Some(dir) => {
                std::fs::create_dir_all(dir).map_err(|e| format!("--ca-dir {dir}: {e}"))?;
                (
                    TempDirGuard::none(),
                    std::path::PathBuf::from(dir),
                    ca_cert_path(dir),
                )
            }
            None => {
                let guard = TempDirGuard::create_ephemeral()?;
                let dir = guard
                    .path()
                    .ok_or_else(|| "missing ephemeral CA directory".to_string())?
                    .to_path_buf();
                let cert = dir.join("ca-cert.pem");
                (guard, dir, cert)
            }
        };
        distinct_outputs(&flags, Some(&cert))?;
        Ok(Self {
            flags,
            ephemeral_ca,
            ca_dir,
            cert,
            config,
        })
    }

    fn finish_setup(self, bound: SocketAddr) -> Result<InterceptReady, String> {
        use genesis_wiretap::tls_ca::SessionCa;

        let ca = Arc::new(SessionCa::generate()?);
        let log = Arc::new(WireLog::new(self.flags.get("log")).map_err(|e| e.to_string())?);
        // Recheck after creation on filesystems with case-insensitive names.
        distinct_outputs(&self.flags, Some(&self.cert))?;
        // Optional lossless capture: full-fidelity headers, full bodies, SSE
        // frames as first-class events — the raw log the API Harness consumes.
        let lossless = if let Some(path) = self.flags.get("lossless") {
            use genesis_wiretap::capture::{DEFAULT_MAX_BODY_BYTES, LosslessLog};
            Some(Arc::new(LosslessLog::create(path, DEFAULT_MAX_BODY_BYTES)?))
        } else {
            None
        };
        let stream_tap = open_stream_tap_from_flags(&self.flags)?;
        distinct_outputs(&self.flags, Some(&self.cert))?;
        let mut config = self.config;
        config.stream_tap = stream_tap.clone();
        emit_label(&log, &self.flags, "intercept")?;
        write_public_cert(&self.cert, ca.ca_cert_pem())
            .map_err(|e| format!("write CA cert {}: {e}", self.cert.display()))?;
        println!("genesis-wiretap intercept (TLS MITM) on http://{bound}");
        if let Some(path) = self.flags.get("lossless") {
            println!("  lossless capture: {path}");
        }
        if let Some(path) = self.flags.get("stream-log") {
            println!("  stream tap log: {path}");
        }
        let proxy_url = format!("http://{bound}");
        println!("  shared session CA (public): {}", self.cert.display());
        let ca_dir_text = self.ca_dir.display().to_string();
        if !ca_dir_text.bytes().any(|b| b < 0x20 || b == 0x7f) {
            println!(
                "  shell setup: eval \"$(genesis-wiretap trust-env --format shell --ca-dir '{}' --proxy-port {})\"",
                ca_dir_text.replace('\'', "'\\''"),
                bound.port()
            );
        }
        println!("  trust contract for the spawner:");
        println!(
            "{}",
            trust_env_contract(&self.cert.to_string_lossy(), &proxy_url, DEFAULT_NO_PROXY)
        );
        Ok(InterceptReady {
            _ephemeral_ca: self.ephemeral_ca,
            log,
            ca,
            lossless,
            stream_tap,
            config,
        })
    }
}

/// `intercept`: TLS-intercepting forward proxy. A harness pointed at this
/// with its trust env (from `trust-env`) has its outbound HTTPS decrypted,
/// logged, and re-originated. Loopback default; non-loopback reuses the
/// sidecar lease/TLS gate.
pub(super) async fn run_intercept(flags: Flags) -> Result<(), String> {
    let launch = InterceptLaunch::prepare(flags)?;
    let console_flags_log = launch.flags.get("log").map(str::to_string);
    let prepared_console = prepare_live_console(&launch.flags, false).await?;
    let (listener, bound) = bind_flags(&launch.flags).await?;
    let ready = launch.finish_setup(bound)?;
    let live_console =
        prepared_console.map(|console| console.start(Arc::clone(&ready.log), console_flags_log));
    let _status_guard =
        ProgramStatusGuard::working(&format!("intercept :{port}", port = bound.port()));
    let served = genesis_wiretap::intercept::serve_with_config_and_shutdown(
        listener,
        Arc::clone(&ready.log),
        ready.ca,
        ready.lossless.clone(),
        ready.config,
        shutdown_signal(),
    )
    .await;
    let mut extras = Vec::new();
    if let Some(handle) = live_console {
        let (stop, task) = handle.into_parts();
        extras.push(shutdown_live_console(&ready.log, stop, task).await);
    }
    if let Some(ll) = ready.lossless.as_deref() {
        extras.push(
            ll.flush_barrier()
                .map_err(|error| format!("flush lossless capture log: {error}")),
        );
    }
    if let Some(tap) = ready.stream_tap.as_deref() {
        extras.push(
            tap.flush_barrier()
                .map_err(|error| format!("flush stream tap log: {error}")),
        );
    }
    finish_shutdown(served, &ready.log, combine_shutdown_extras(extras))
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
            Ok(state) => state.with_sanitizer(default_http_sanitizer()),
            Err(error) => return Err(stop_on_setup_error(server, error)),
        };
        if let Some(assets) = console_assets {
            state = state.with_console_assets(assets);
        }
        if let Some(rules) = match load_rules_for_flags(&self.flags) {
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
    let (mut flags, command, mut profile) = checked(parse_stdio_args(args));
    if flags.has("help") {
        print_mode_help(CliMode::Stdio);
        std::process::exit(0);
    }
    let connector = checked(apply_connector_defaults(&mut flags));
    if !flags.has("profile")
        && let Some(prof_name) = connector
            .as_ref()
            .and_then(|c| c.manifest.profile.as_deref())
    {
        profile = checked(genesis_wiretap::stdio::StdioProfile::parse(prof_name));
    }
    let console_port = flags.get("console").map_or(0, |v| {
        checked(
            v.parse::<u16>()
                .map_err(|error| format!("invalid --console {v:?}: {error}")),
        )
    });
    let rules = checked(load_rules_for_flags(&flags));
    let console_assets = checked(console_assets_for(&flags));
    let config = genesis_wiretap::stdio::StdioTapConfig {
        command,
        log_path: flags.get("log").map(str::to_string),
        console_port: (!flags.has("no-console")).then_some(console_port),
    };
    match genesis_wiretap::stdio::run_with_options(
        config,
        profile,
        rules,
        Some(default_http_sanitizer()),
        console_assets,
    )
    .await
    {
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
