//! One-shot auto-intercept launcher (`genesis-wiretap exec -- <cmd> [args...]`).

use super::*;
use std::path::{Path, PathBuf};

/// Entrypoint dispatched before generic flag parsing because `--` passes
/// remaining arguments verbatim to the child process.
pub(super) async fn exec_command(args: &[String]) -> ! {
    let (flags, command) = checked(parse_exec_args(args));
    if flags.has("help") {
        print_mode_help(CliMode::Exec);
        std::process::exit(0);
    }
    match run_exec(flags, command).await {
        Ok(code) => std::process::exit(code),
        Err(error) => exit_error(1, &error),
    }
}

pub(super) fn validate_exec_mode_conflicts(flags: &Flags) -> Result<(), String> {
    if flags.has("browser") && flags.has("docker") {
        return Err("choose --browser or --docker, not both".to_string());
    }
    if let Some(raw_browser) = flags.get("browser") {
        exec_wrappers::BrowserTarget::parse(raw_browser)?;
        if flags.has("harness") || flags.has("router-url") {
            return Err("--browser cannot be combined with --harness or --router-url".to_string());
        }
    }
    if flags.has("docker") && (flags.has("harness") || flags.has("router-url")) {
        return Err("--docker cannot be combined with --harness or --router-url".to_string());
    }
    Ok(())
}

pub(super) async fn run_exec(flags: Flags, command: Vec<String>) -> Result<i32, String> {
    run_exec_with_shutdown(flags, command, shutdown_signal()).await
}

pub(super) struct ExecSession {
    guard: TempDirGuard,
    extra_guard: TempDirGuard,
    proxy_url: String,
    cert_path: PathBuf,
    log: Arc<WireLog>,
    lossless: Option<Arc<genesis_wiretap::capture::LosslessLog>>,
    stream_tap: Option<Arc<genesis_wiretap::provider_streams::StreamTapSink>>,
    stop_signal: StopSignal,
    intercept_task: tokio::task::JoinHandle<Result<(), String>>,
    router_stop_signal: Option<StopSignal>,
    router_task: Option<tokio::task::JoinHandle<Result<(), String>>>,
    console_stop_signal: Option<StopSignal>,
    console_task: Option<tokio::task::JoinHandle<Result<(), String>>>,
}

impl ExecSession {
    pub(super) fn proxy_url(&self) -> &str {
        &self.proxy_url
    }

    pub(super) fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    pub(super) async fn finish(self) -> (Result<(), String>, genesis_wiretap::log::WireLogStats) {
        self.log.close_feed();
        self.stop_signal.notify_one();
        if let Some(router_signal) = self.router_stop_signal {
            router_signal.notify_one();
        }
        let console_outcome =
            shutdown_live_console(&self.log, self.console_stop_signal, self.console_task).await;
        let served = match self.intercept_task.await {
            Ok(outcome) => outcome,
            Err(join) => Err(format!("intercept task failed: {join}")),
        };
        let mut extras = Vec::new();
        if let Some(router_task) = self.router_task {
            let router_outcome = match router_task.await {
                Ok(outcome) => outcome,
                Err(join) => Err(format!("pre-router proxy task failed: {join}")),
            };
            extras.push(router_outcome);
        }
        extras.push(console_outcome);
        if let Some(ll) = self.lossless.as_deref() {
            extras.push(
                ll.flush_barrier()
                    .map_err(|error| format!("flush lossless capture log: {error}")),
            );
        }
        if let Some(tap) = self.stream_tap.as_deref() {
            extras.push(
                tap.flush_barrier()
                    .map_err(|error| format!("flush stream tap log: {error}")),
            );
        }
        let outcome = finish_shutdown(served, &self.log, combine_shutdown_extras(extras));
        let stats = self.log.stats();
        drop(self.extra_guard);
        drop(self.guard);
        (outcome, stats)
    }
}

struct ExecPrepared {
    config: genesis_wiretap::intercept::InterceptConfig,
    guard: TempDirGuard,
    cert_path: std::path::PathBuf,
    ca: Arc<genesis_wiretap::tls_ca::SessionCa>,
    log: Arc<WireLog>,
    lossless: Option<Arc<genesis_wiretap::capture::LosslessLog>>,
    stream_tap: Option<Arc<genesis_wiretap::provider_streams::StreamTapSink>>,
}

fn prepare_exec_inputs(flags: &Flags) -> Result<ExecPrepared, String> {
    use genesis_wiretap::tls_ca::SessionCa;

    let mut config = intercept_config(flags)?;
    genesis_wiretap::proxy::ensure_tls_provider().map_err(|error| format!("exec: {error}"))?;

    let (guard, cert_path) = match flags.get("ca-dir") {
        Some(dir) => {
            std::fs::create_dir_all(dir).map_err(|error| format!("--ca-dir {dir}: {error}"))?;
            (TempDirGuard::none(), ca_cert_path(dir))
        }
        None => {
            let guard = TempDirGuard::create_ephemeral()?;
            let dir = guard
                .path()
                .ok_or_else(|| "missing ephemeral CA directory".to_string())?;
            let cert = dir.join("ca-cert.pem");
            (guard, cert)
        }
    };

    distinct_outputs(flags, Some(&cert_path))?;

    let ca = Arc::new(SessionCa::generate()?);
    let log = Arc::new(WireLog::new(flags.get("log")).map_err(|error| error.to_string())?);
    distinct_outputs(flags, Some(&cert_path))?;

    let lossless = if let Some(path) = flags.get("lossless") {
        use genesis_wiretap::capture::{DEFAULT_MAX_BODY_BYTES, LosslessLog};
        Some(Arc::new(LosslessLog::create(path, DEFAULT_MAX_BODY_BYTES)?))
    } else {
        None
    };
    let stream_tap = open_stream_tap_from_flags(flags)?;
    distinct_outputs(flags, Some(&cert_path))?;
    config.stream_tap = stream_tap.clone();

    emit_label(&log, flags, "exec")?;
    write_public_cert(&cert_path, ca.ca_cert_pem())
        .map_err(|error| format!("write CA cert {}: {error}", cert_path.display()))?;

    Ok(ExecPrepared {
        config,
        guard,
        cert_path,
        ca,
        log,
        lossless,
        stream_tap,
    })
}

type StopSignal = Arc<tokio::sync::Notify>;
type ServerTask = tokio::task::JoinHandle<Result<(), String>>;

struct RouterProxyHandle {
    url: String,
    stop_signal: Option<StopSignal>,
    task: Option<ServerTask>,
}

impl RouterProxyHandle {
    fn into_parts(mut self) -> (String, Option<StopSignal>, Option<ServerTask>) {
        (
            std::mem::take(&mut self.url),
            self.stop_signal.take(),
            self.task.take(),
        )
    }
}

impl Drop for RouterProxyHandle {
    fn drop(&mut self) {
        if let Some(signal) = self.stop_signal.take() {
            signal.notify_one();
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn spawn_pre_router_proxy(
    router_url: &str,
    log: Arc<WireLog>,
    log_path: Option<String>,
    rules: Option<Arc<genesis_wiretap::rules::RuleEngine>>,
    stream_tap: Option<Arc<genesis_wiretap::provider_streams::StreamTapSink>>,
) -> Result<RouterProxyHandle, String> {
    let validated = genesis_wiretap::provider_streams::validate_proxy_endpoint(router_url)
        .map_err(|err| format!("invalid --router-url: {err}"))?;
    let (router_listener, router_bound) = bind_host("127.0.0.1", 0).await?;
    let mut state =
        ProxyState::new(validated, log, log_path)?.with_sanitizer(default_http_sanitizer());
    if let Some(rules) = rules {
        state = state.with_rules(rules);
    }
    if let Some(tap) = stream_tap {
        state = state.with_stream_tap(tap);
    }
    let state = apply_bind_policy(state, router_bound)?;
    let app = router(state);
    let stop_signal = Arc::new(tokio::sync::Notify::new());
    let task_signal = Arc::clone(&stop_signal);
    let task = tokio::spawn(async move {
        genesis_wiretap::proxy::serve_listener_with_shutdown(
            router_listener,
            app,
            None,
            async move {
                task_signal.notified().await;
            },
        )
        .await
    });
    Ok(RouterProxyHandle {
        url: format!("http://{router_bound}"),
        stop_signal: Some(stop_signal),
        task: Some(task),
    })
}

struct ExecSpawnExtras {
    router_proxy: Option<RouterProxyHandle>,
    prepared_console: Option<PreparedLiveConsole>,
}

fn finish_exec_spawn(
    flags: &Flags,
    prepared: ExecPrepared,
    listener: tokio::net::TcpListener,
    bound: std::net::SocketAddr,
    extras: ExecSpawnExtras,
    program: &str,
    program_args: &[String],
) -> Result<(ExecSession, tokio::process::Command, String), String> {
    use genesis_wiretap::provider_streams::{
        HarnessEnvSpec, HarnessTarget, ProviderFilter, build_harness_env_contract,
    };

    // Validate all fallible wrapper/harness inputs while `extras.router_proxy`'s
    // Drop guard is still armed and before starting/opening the live console.
    let no_proxy = flags.get("no-proxy").unwrap_or(DEFAULT_NO_PROXY);
    let proxy_url = format!("http://{bound}");
    let cert_str = prepared.cert_path.to_string_lossy().into_owned();
    let mut extra_guard = TempDirGuard::none();
    let (launch_program, launch_args): (String, Vec<String>) = if let Some(raw_browser) =
        flags.get("browser")
    {
        let target = exec_wrappers::BrowserTarget::parse(raw_browser)?;
        let mut extra = Vec::new();
        if !program.is_empty() {
            extra.push(program.to_string());
            extra.extend(program_args.iter().cloned());
        }
        let browser =
            exec_wrappers::prepare_browser_launch(target, bound.port(), &prepared.ca, &extra)?;
        extra_guard = browser.profile_guard;
        (browser.program, browser.args)
    } else if flags.has("docker") {
        let mut raw = Vec::with_capacity(1 + program_args.len());
        if !program.is_empty() {
            raw.push(program.to_string());
            raw.extend(program_args.iter().cloned());
        }
        exec_wrappers::build_docker_exec_args(bound.port(), no_proxy, &prepared.cert_path, &raw)?
    } else {
        (program.to_string(), program_args.to_vec())
    };

    let pre_router_proxy_url = extras
        .router_proxy
        .as_ref()
        .map(|handle| handle.url.clone());

    let std_cmd = if flags.has("docker") {
        let mut cmd = std::process::Command::new(&launch_program);
        cmd.args(&launch_args);
        genesis_wiretap::proxy::strip_wiretap_env(&mut cmd);
        cmd.env_remove("GENESIS_WIRETAP_LEASE_KEY")
            .env_remove("GENESIS_WIRETAP_TLS_CERT")
            .env_remove("GENESIS_WIRETAP_TLS_KEY")
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit());
        cmd
    } else if let Some(raw_harness) = flags.get("harness") {
        let harness = HarnessTarget::parse(raw_harness)?;
        let providers = match flags.get("providers") {
            Some(raw) => ProviderFilter::parse_csv(raw)?.list(),
            None => Vec::new(),
        };
        let upstream_router_url = flags
            .get("router-url")
            .map(genesis_wiretap::provider_streams::validate_proxy_endpoint)
            .transpose()?;
        let contract = build_harness_env_contract(&HarnessEnvSpec {
            harness,
            intercept_proxy_url: proxy_url.clone(),
            ca_pem_path: cert_str,
            no_proxy: no_proxy.to_string(),
            pre_router_proxy_url,
            upstream_router_url,
            providers,
        });
        build_child_command_with_env(&launch_program, &launch_args, &contract.env)
    } else {
        build_child_command(
            &launch_program,
            &launch_args,
            &proxy_url,
            no_proxy,
            &cert_str,
        )
    };

    // Every fallible step succeeded; now start background servers and open
    // the browser (if --open) before transferring handles into ExecSession.
    let stop_signal = Arc::new(tokio::sync::Notify::new());
    let task_signal = Arc::clone(&stop_signal);
    let intercept_log = Arc::clone(&prepared.log);
    let intercept_lossless = prepared.lossless.clone();
    let ca = prepared.ca;
    let config = prepared.config;
    let intercept_task = tokio::spawn(async move {
        genesis_wiretap::intercept::serve_with_config_and_shutdown(
            listener,
            intercept_log,
            ca,
            intercept_lossless,
            config,
            async move {
                task_signal.notified().await;
            },
        )
        .await
    });

    let (_, router_stop_signal, router_task) = match extras.router_proxy {
        Some(handle) => handle.into_parts(),
        None => (String::new(), None, None),
    };
    let live_console = extras.prepared_console.map(|console| {
        console.start(
            Arc::clone(&prepared.log),
            flags.get("log").map(str::to_string),
        )
    });
    let (console_stop_signal, console_task) = match live_console {
        Some(handle) => handle.into_parts(),
        None => (None, None),
    };

    let mut cmd = tokio::process::Command::from(std_cmd);
    cmd.kill_on_drop(true);
    Ok((
        ExecSession {
            guard: prepared.guard,
            extra_guard,
            proxy_url,
            cert_path: prepared.cert_path,
            log: prepared.log,
            lossless: prepared.lossless,
            stream_tap: prepared.stream_tap,
            stop_signal,
            intercept_task,
            router_stop_signal,
            router_task,
            console_stop_signal,
            console_task,
        },
        cmd,
        launch_program,
    ))
}

pub(super) async fn start_exec_session(
    flags: &Flags,
    program: &str,
    program_args: &[String],
) -> Result<(ExecSession, tokio::process::Command), String> {
    let (session, cmd, _) = start_exec_session_named(flags, program, program_args).await?;
    Ok((session, cmd))
}

async fn start_exec_session_named(
    flags: &Flags,
    program: &str,
    program_args: &[String],
) -> Result<(ExecSession, tokio::process::Command, String), String> {
    let prepared_console = prepare_live_console(flags, true).await?;
    let prepared = prepare_exec_inputs(flags)?;
    let (listener, bound) = bind_host("127.0.0.1", 0).await?;
    let router_proxy = match flags.get("router-url") {
        Some(router_url) => Some(
            spawn_pre_router_proxy(
                router_url,
                Arc::clone(&prepared.log),
                flags.get("log").map(str::to_string),
                prepared.config.rules.clone(),
                prepared.stream_tap.clone(),
            )
            .await?,
        ),
        None => None,
    };
    finish_exec_spawn(
        flags,
        prepared,
        listener,
        bound,
        ExecSpawnExtras {
            router_proxy,
            prepared_console,
        },
        program,
        program_args,
    )
}

pub(super) fn no_proxy_bypasses_loopback(no_proxy: &str) -> bool {
    no_proxy.split(',').any(|token| {
        matches!(
            token.trim().to_ascii_lowercase().as_str(),
            "*" | "localhost" | ".localhost" | "127.0.0.1" | "127.0.0.0/8" | "::1" | "[::1]"
        )
    })
}

pub(super) fn args_mention_loopback(args: &[String]) -> bool {
    args.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower.contains("localhost") || lower.contains("127.0.0.1") || lower.contains("[::1]")
    })
}

pub(super) fn print_session_summary(
    mode: &str,
    stats: genesis_wiretap::log::WireLogStats,
    log_path: Option<&str>,
    no_proxy: &str,
    command_args: &[String],
) {
    let dest = log_path.unwrap_or("(in-memory; pass --log FILE to save)");
    eprintln!(
        "genesis-wiretap {mode}: {} requests, {} responses ({} errors, {} events) -> {dest}",
        stats.requests, stats.responses, stats.errors, stats.events
    );
    if stats.requests == 0 && no_proxy_bypasses_loopback(no_proxy) {
        if args_mention_loopback(command_args) {
            eprintln!(
                "  hint: NO_PROXY={no_proxy:?} bypasses localhost; pass `--no-proxy \"\"` or use `genesis-wiretap proxy --upstream ...`."
            );
        } else {
            eprintln!(
                "  hint: 0 requests captured (default NO_PROXY bypasses localhost; pass `--no-proxy \"\"` for local URLs)."
            );
        }
    }
}

pub(super) async fn run_child<F>(
    mut cmd: tokio::process::Command,
    program: &str,
    shutdown: F,
) -> Result<i32, String>
where
    F: std::future::Future<Output = ()> + Send,
{
    let mut child = cmd
        .spawn()
        .map_err(|error| format!("spawn {program:?}: {error}"))?;
    tokio::select! {
        status = child.wait() => {
            status
                .map(exit_status_code)
                .map_err(|error| format!("wait for child {program:?}: {error}"))
        }
        () = shutdown => {
            let mut kill_note: Option<String> = None;
            if let Err(error) = child.start_kill()
                && error.kind() != std::io::ErrorKind::InvalidInput
            {
                kill_note = Some(format!("kill child {program:?}: {error}"));
            }
            match child.wait().await {
                Ok(status) => match kill_note {
                    Some(note) => Err(note),
                    None => Ok(exit_status_code(status)),
                },
                Err(error) => Err(match kill_note {
                    Some(note) => format!("{note}; reap child {program:?}: {error}"),
                    None => format!("reap child {program:?}: {error}"),
                }),
            }
        }
    }
}

pub(super) async fn run_exec_with_shutdown<F>(
    flags: Flags,
    command: Vec<String>,
    shutdown: F,
) -> Result<i32, String>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    run_exec_boxed(flags, command, Box::pin(shutdown)).await
}

async fn run_exec_boxed(
    mut flags: Flags,
    command: Vec<String>,
    shutdown: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
) -> Result<i32, String> {
    let (program, program_args): (&str, &[String]) = match command.split_first() {
        Some((prog, rest)) => (prog.as_str(), rest),
        None if flags.has("browser") => ("", &[]),
        None => {
            return Err(
                "exec requires `-- <command> [args...]` (see `genesis-wiretap --help`)".to_string(),
            );
        }
    };
    apply_connector_defaults(&mut flags)?;
    validate_exec_mode_conflicts(&flags)?;
    let no_proxy = flags
        .get("no-proxy")
        .unwrap_or(DEFAULT_NO_PROXY)
        .to_string();
    if !flags.has("router-url")
        && !flags.has("browser")
        && no_proxy_bypasses_loopback(&no_proxy)
        && args_mention_loopback(program_args)
    {
        eprintln!(
            "genesis-wiretap exec: warning: NO_PROXY={no_proxy:?} bypasses loopback URLs; pass `--no-proxy \"\"` or use `genesis-wiretap proxy --upstream ...`."
        );
    }
    #[cfg(target_os = "macos")]
    if !program.is_empty() && !flags.has("browser") && !flags.has("docker") {
        let bin = Path::new(program)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(program);
        if bin == "curl" && !program_args.iter().any(|a| a == "--cacert" || a == "-k") {
            eprintln!(
                "genesis-wiretap exec: note: macOS /usr/bin/curl may ignore CURL_CA_BUNDLE; pass `--cacert \"$SSL_CERT_FILE\"` or use Homebrew curl if TLS verification fails."
            );
        }
    }
    let (session, cmd, launched) = start_exec_session_named(&flags, program, program_args).await?;
    let _status_guard = ProgramStatusGuard::working(&format!("exec {launched}"));
    let child_outcome = run_child(cmd, &launched, shutdown).await;
    let log_path = flags.get("log").map(str::to_string);
    let (capture_outcome, stats) = session.finish().await;
    print_session_summary("exec", stats, log_path.as_deref(), &no_proxy, program_args);

    match (child_outcome, capture_outcome) {
        (Ok(code), Ok(())) => Ok(code),
        (Ok(_), Err(capture_error)) => Err(capture_error),
        (Err(child_error), Ok(())) => Err(child_error),
        (Err(child_error), Err(capture_error)) => Err(format!("{child_error}; {capture_error}")),
    }
}

fn build_child_command_with_env(
    program: &str,
    program_args: &[String],
    env_map: &BTreeMap<String, String>,
) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    cmd.args(program_args);
    genesis_wiretap::proxy::strip_wiretap_env(&mut cmd);
    cmd.env_remove("GENESIS_WIRETAP_LEASE_KEY")
        .env_remove("GENESIS_WIRETAP_TLS_CERT")
        .env_remove("GENESIS_WIRETAP_TLS_KEY");
    for (key, value) in env_map {
        cmd.env(key, value);
    }
    cmd.stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());
    cmd
}

fn build_child_command(
    program: &str,
    program_args: &[String],
    proxy_url: &str,
    no_proxy: &str,
    cert_str: &str,
) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    cmd.args(program_args);
    genesis_wiretap::proxy::strip_wiretap_env(&mut cmd);
    cmd.env_remove("GENESIS_WIRETAP_LEASE_KEY")
        .env_remove("GENESIS_WIRETAP_TLS_CERT")
        .env_remove("GENESIS_WIRETAP_TLS_KEY")
        .env("HTTP_PROXY", proxy_url)
        .env("HTTPS_PROXY", proxy_url)
        .env("ALL_PROXY", proxy_url)
        .env("http_proxy", proxy_url)
        .env("https_proxy", proxy_url)
        .env("all_proxy", proxy_url)
        .env("NO_PROXY", no_proxy)
        .env("no_proxy", no_proxy);
    for key in genesis_wiretap::tls_ca::CA_ENV_VARS {
        cmd.env(key, cert_str);
    }
    cmd.stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());
    cmd
}

fn exit_status_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128i32.saturating_add(signal);
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn build_child_command_strips_secrets_and_sets_all_twelve_proxy_env_vars() {
        let args = vec!["-c".to_string(), "true".to_string()];
        let cmd = build_child_command(
            "/bin/sh",
            &args,
            "http://127.0.0.1:43210",
            "localhost,127.0.0.1,::1,internal.local",
            "/tmp/ca-cert.pem",
        );
        let envs: BTreeMap<&OsStr, Option<&OsStr>> = cmd.get_envs().collect();

        for secret in [
            "GENESIS_WIRETAP_LEASE_KEY",
            "GENESIS_WIRETAP_TLS_CERT",
            "GENESIS_WIRETAP_TLS_KEY",
        ] {
            assert_eq!(
                envs.get(OsStr::new(secret)),
                Some(&None),
                "{secret} must be explicitly removed"
            );
        }
        for (key, expected) in [
            ("HTTP_PROXY", "http://127.0.0.1:43210"),
            ("HTTPS_PROXY", "http://127.0.0.1:43210"),
            ("ALL_PROXY", "http://127.0.0.1:43210"),
            ("http_proxy", "http://127.0.0.1:43210"),
            ("https_proxy", "http://127.0.0.1:43210"),
            ("all_proxy", "http://127.0.0.1:43210"),
            ("NO_PROXY", "localhost,127.0.0.1,::1,internal.local"),
            ("no_proxy", "localhost,127.0.0.1,::1,internal.local"),
        ] {
            assert_eq!(
                envs.get(OsStr::new(key)),
                Some(&Some(OsStr::new(expected))),
                "missing or mismatched env {key}"
            );
        }
        for ca_key in genesis_wiretap::tls_ca::CA_ENV_VARS {
            assert_eq!(
                envs.get(OsStr::new(ca_key)),
                Some(&Some(OsStr::new("/tmp/ca-cert.pem"))),
                "missing or mismatched CA env {ca_key}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_end_to_end_injects_env_propagates_exit_code_and_cleans_up_ephemeral_ca()
    -> Result<(), Box<dyn std::error::Error>> {
        let workdir = TempDirGuard::create_ephemeral()?;
        let root = workdir.path().ok_or("missing test workdir")?;
        let env_dump = root.join("child-env.txt");
        let log_file = root.join("capture.jsonl");

        let custom_no_proxy = "localhost,127.0.0.1,::1,corp.internal";
        let args = [
            "--log",
            &log_file.to_string_lossy(),
            "--label",
            "exec-e2e",
            "--no-proxy",
            custom_no_proxy,
            "--no-plain-http",
            "--",
            "/bin/sh",
            "-c",
            concat!(
                "test -f \"$SSL_CERT_FILE\" && ",
                "grep -q 'BEGIN CERTIFICATE' \"$SSL_CERT_FILE\" && ",
                "env > \"$1\" && ",
                "exit 42"
            ),
            "_",
            &env_dump.to_string_lossy(),
        ]
        .map(str::to_string);

        let (flags, command) = parse_exec_args(&args)?;
        let code = run_exec_with_shutdown(flags, command, std::future::pending::<()>()).await?;
        assert_eq!(code, 42, "child non-zero exit code must propagate verbatim");

        let dumped = std::fs::read_to_string(&env_dump)?;
        let mut child_env = BTreeMap::new();
        for line in dumped.lines() {
            if let Some((key, value)) = line.split_once('=') {
                child_env.insert(key.to_string(), value.to_string());
            }
        }
        assert!(
            !child_env.keys().any(|k| k.starts_with("GENESIS_WIRETAP_")),
            "GENESIS_WIRETAP_* variables must be stripped from child env"
        );

        let proxy = child_env
            .get("HTTP_PROXY")
            .ok_or("HTTP_PROXY missing in child env")?;
        assert!(proxy.starts_with("http://127.0.0.1:"), "{proxy}");
        assert_eq!(
            child_env.get("HTTPS_PROXY").map(String::as_str),
            Some(proxy.as_str())
        );
        assert_eq!(
            child_env.get("ALL_PROXY").map(String::as_str),
            Some(proxy.as_str())
        );
        assert_eq!(
            child_env.get("NO_PROXY").map(String::as_str),
            Some(custom_no_proxy)
        );
        assert_eq!(
            child_env.get("no_proxy").map(String::as_str),
            Some(custom_no_proxy)
        );

        let cert_path = child_env
            .get("SSL_CERT_FILE")
            .ok_or("SSL_CERT_FILE missing in child env")?;
        for ca_var in [
            "REQUESTS_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
            "CURL_CA_BUNDLE",
        ] {
            assert_eq!(
                child_env.get(ca_var).map(String::as_str),
                Some(cert_path.as_str()),
                "{ca_var} mismatch"
            );
        }

        // Ephemeral CA directory must be removed after exec exits.
        let cert_file = Path::new(cert_path);
        let ephemeral_dir = cert_file.parent().ok_or("missing ephemeral CA parent")?;
        assert!(
            !cert_file.exists() && !ephemeral_dir.exists(),
            "ephemeral CA dir {} must be cleaned up on exit",
            ephemeral_dir.display()
        );

        // Capture log must be flushed before exec returns.
        let log_text = std::fs::read_to_string(&log_file)?;
        assert!(log_text.contains("spoke: exec-e2e (exec)"), "{log_text}");
        Ok(())
    }
}
