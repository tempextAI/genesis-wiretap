//! One-shot auto-intercept launcher (`genesis-wiretap exec -- <cmd> [args...]`).

use super::*;
use std::path::{Path, PathBuf};

/// Removes an ephemeral private CA directory when the `exec` session ends.
struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn create_ephemeral() -> Result<Self, String> {
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix)
            .map_err(|error| format!("generate ephemeral CA directory name: {error}"))?;
        let dir = std::env::temp_dir().join(format!(
            "wiretap-exec-{}-{:016x}",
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

    fn none() -> Self {
        Self { path: None }
    }

    fn path(&self) -> Option<&Path> {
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

/// Entrypoint dispatched before generic flag parsing because `--` passes
/// remaining arguments verbatim to the child process.
pub(super) async fn exec_command(args: &[String]) -> ! {
    let (flags, command) = checked(parse_exec_args(args));
    if flags.has("help") {
        print_usage();
        std::process::exit(0);
    }
    match run_exec(flags, command).await {
        Ok(code) => std::process::exit(code),
        Err(error) => exit_error(1, &error),
    }
}

pub(super) async fn run_exec(flags: Flags, command: Vec<String>) -> Result<i32, String> {
    run_exec_with_shutdown(flags, command, shutdown_signal()).await
}

struct ExecSession {
    guard: TempDirGuard,
    log: Arc<WireLog>,
    lossless: Option<Arc<genesis_wiretap::capture::LosslessLog>>,
    stop_tx: tokio::sync::oneshot::Sender<()>,
    intercept_task: tokio::task::JoinHandle<Result<(), String>>,
}

impl ExecSession {
    async fn finish(self) -> Result<(), String> {
        let _ = self.stop_tx.send(());
        let served = match self.intercept_task.await {
            Ok(outcome) => outcome,
            Err(join) => Err(format!("intercept task failed: {join}")),
        };
        let flush_lossless = self.lossless.as_deref().map(|ll| {
            ll.flush_barrier()
                .map_err(|error| format!("flush lossless capture log: {error}"))
        });
        let outcome = finish_shutdown(served, &self.log, flush_lossless);
        drop(self.guard);
        outcome
    }
}

struct ExecPrepared {
    config: genesis_wiretap::intercept::InterceptConfig,
    guard: TempDirGuard,
    cert_path: std::path::PathBuf,
    ca: Arc<genesis_wiretap::tls_ca::SessionCa>,
    log: Arc<WireLog>,
    lossless: Option<Arc<genesis_wiretap::capture::LosslessLog>>,
}

fn prepare_exec_inputs(flags: &Flags) -> Result<ExecPrepared, String> {
    use genesis_wiretap::tls_ca::SessionCa;

    let config = intercept_config(flags)?;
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
    distinct_outputs(flags, Some(&cert_path))?;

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
    })
}

fn spawn_exec_session(
    prepared: ExecPrepared,
    listener: tokio::net::TcpListener,
    bound: std::net::SocketAddr,
    no_proxy: &str,
    program: &str,
    program_args: &[String],
) -> (ExecSession, tokio::process::Command) {
    let proxy_url = format!("http://{bound}");
    let cert_str = prepared.cert_path.to_string_lossy().into_owned();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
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
                let _ = stop_rx.await;
            },
        )
        .await
    });
    let std_cmd = build_child_command(program, program_args, &proxy_url, no_proxy, &cert_str);
    let mut cmd = tokio::process::Command::from(std_cmd);
    cmd.kill_on_drop(true);
    (
        ExecSession {
            guard: prepared.guard,
            log: prepared.log,
            lossless: prepared.lossless,
            stop_tx,
            intercept_task,
        },
        cmd,
    )
}

async fn start_exec_session(
    flags: &Flags,
    program: &str,
    program_args: &[String],
) -> Result<(ExecSession, tokio::process::Command), String> {
    let prepared = prepare_exec_inputs(flags)?;
    let (listener, bound) = bind_host("127.0.0.1", 0).await?;
    let no_proxy = flags.get("no-proxy").unwrap_or(DEFAULT_NO_PROXY);
    Ok(spawn_exec_session(
        prepared,
        listener,
        bound,
        no_proxy,
        program,
        program_args,
    ))
}

async fn run_child(
    mut cmd: tokio::process::Command,
    program: &str,
    shutdown: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
) -> Result<i32, String> {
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
    flags: Flags,
    command: Vec<String>,
    shutdown: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
) -> Result<i32, String> {
    let Some((program, program_args)) = command.split_first() else {
        return Err(
            "exec requires `-- <command> [args...]` (see `genesis-wiretap --help`)".to_string(),
        );
    };
    let (session, cmd) = start_exec_session(&flags, program, program_args).await?;
    let child_outcome = run_child(cmd, program, shutdown).await;
    let capture_outcome = session.finish().await;

    match (child_outcome, capture_outcome) {
        (Ok(code), Ok(())) => Ok(code),
        (Ok(_), Err(capture_error)) => Err(capture_error),
        (Err(child_error), Ok(())) => Err(child_error),
        (Err(child_error), Err(capture_error)) => Err(format!("{child_error}; {capture_error}")),
    }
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
        .env("no_proxy", no_proxy)
        .env("SSL_CERT_FILE", cert_str)
        .env("REQUESTS_CA_BUNDLE", cert_str)
        .env("NODE_EXTRA_CA_CERTS", cert_str)
        .env("CURL_CA_BUNDLE", cert_str)
        .stdin(std::process::Stdio::inherit())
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
            ("SSL_CERT_FILE", "/tmp/ca-cert.pem"),
            ("REQUESTS_CA_BUNDLE", "/tmp/ca-cert.pem"),
            ("NODE_EXTRA_CA_CERTS", "/tmp/ca-cert.pem"),
            ("CURL_CA_BUNDLE", "/tmp/ca-cert.pem"),
        ] {
            assert_eq!(
                envs.get(OsStr::new(key)),
                Some(&Some(OsStr::new(expected))),
                "missing or mismatched env {key}"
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
