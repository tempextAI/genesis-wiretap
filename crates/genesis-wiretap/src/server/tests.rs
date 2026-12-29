use super::*;

#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Squatter setup waits on the fixture's bound-ready barrier under this
/// outer cap; no verdict may depend on fast fixture startup.
#[cfg(unix)]
const SQUATTER_SETUP_BUDGET: Duration = Duration::from_secs(120);
/// Test-side retry budget over production starts: one starved fixture may
/// miss the product 10s health timeout, so timeouts retry within this.
#[cfg(unix)]
const START_RETRY_BUDGET: Duration = Duration::from_secs(60);
#[cfg(unix)]
const MAX_FIXTURE_ATTEMPTS: usize = 64;
/// Waits for deterministic fixture signals (descendant pid file, process
/// reaping) that must not depend on scheduler promptness.
#[cfg(unix)]
const FIXTURE_SIGNAL_BUDGET: Duration = Duration::from_secs(60);
/// Re-confirmation of a just-verified-healthy server; absorbs transient
/// loopback probe delays under load.
#[cfg(unix)]
const HEALTH_CONFIRM_BUDGET: Duration = Duration::from_secs(60);

#[test]
fn backend_parses_both_names_and_rejects_others() -> Result<(), String> {
    assert_eq!(Backend::parse("genesis")?, Backend::Genesis);
    assert_eq!(Backend::parse("opencode")?, Backend::Opencode);
    assert!(Backend::parse("upstream").is_err());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn group_leader_stays_waitable_until_cleanup() -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    let mut child = Command::new("/bin/sh")
        .args(["-c", "exit 7"])
        .process_group(0)
        .spawn()?;
    let id = child.id();
    tokio::time::timeout(Duration::from_secs(3), await_leader(id)).await??;
    let waitable = exited_before_health(&mut child).map_err(io::Error::other)?;
    assert!(waitable);
    let group = kill_child_group(Some(id));
    let status = child.wait()?;
    after_reap(id, group)?;
    let unexpected = after_reap(id, Err(io::ErrorKind::InvalidInput.into()));
    assert!(unexpected.is_err());
    assert_eq!(status.code(), Some(7));
    let stale = leader_exited(id);
    assert!(stale.is_err_and(|e| e.raw_os_error() == Some(libc::ECHILD)));
    Ok(())
}

#[cfg(unix)]
#[test]
fn denied_group_stop_prevents_retry_after_leader_exit() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    let pool = Arc::new(tokio::sync::Semaphore::new(1));
    let mut slot = Some(Arc::clone(&pool).try_acquire_owned()?);
    let child = Command::new("/bin/sh").args(["-c", "exit 0"]).spawn()?;
    let denied = Err(io::ErrorKind::PermissionDenied.into());
    let (wait, group) = wait_for_exit(child, &mut slot, denied);
    wait?;
    assert!(group.is_err());
    assert!(
        slot.is_none(),
        "startup could retry after a failed group stop"
    );
    assert_eq!(pool.available_permits(), 0);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn deferred_wait_keeps_the_last_managed_slot() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    let pool = Arc::new(tokio::sync::Semaphore::new(1));
    let mut slot = Some(Arc::clone(&pool).try_acquire_owned()?);
    // Closing stdin lets this child exit. Keep it alive past the reap grace.
    let mut child = Command::new("/bin/cat").stdin(Stdio::piped()).spawn()?;
    let input = child.stdin.take().ok_or("missing hold pipe")?;
    let (result, group) = wait_for_exit(child, &mut slot, Ok(()));
    group?;
    drop(slot);
    let available = pool.available_permits();
    drop(input);
    assert!(result.is_err_and(|error| error.kind() == io::ErrorKind::TimedOut));
    assert_eq!(
        available, 0,
        "admitted a second child before reaping the first"
    );
    let permit = tokio::time::timeout(Duration::from_secs(3), pool.acquire()).await??;
    drop(permit);
    Ok(())
}

#[test]
fn versions_reports_wiretap_version() {
    let v = versions();
    assert_eq!(v["genesis-wiretap"], env!("CARGO_PKG_VERSION"));
}

#[cfg(unix)]
struct TestDir(std::path::PathBuf);

#[cfg(unix)]
impl TestDir {
    fn new(label: &str) -> Result<Self, String> {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wiretap-server-{label}-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).map_err(|error| error.to_string())?;
        Ok(Self(path))
    }

    fn join(&self, path: &str) -> std::path::PathBuf {
        self.0.join(path)
    }
}

#[cfg(unix)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
const SERVE_FIXTURE: &str = r#"#!/usr/bin/env python3
import sys

port = 0
mode = "serve"
ready_path = None
rest = sys.argv[1:]
while rest:
    flag = rest.pop(0)
    if flag == "--port":
        port = int(rest.pop(0))
    elif flag == "--db":
        mode = rest.pop(0)
    elif flag == "--directory":
        rest.pop(0)
    elif flag == "--ready":
        ready_path = rest.pop(0)

if mode == "die":
    sys.exit(3)

import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/health":
            body = b"healthy"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


server = HTTPServer(("127.0.0.1", port), Handler)
# Bound-ready barrier: HTTPServer binds and listens in its constructor, so a
# ready file written here proves the fixture holds the port and is serving.
if ready_path:
    with open(ready_path, "w") as handle:
        handle.write(str(port))
if mode.startswith("spawn:"):
    child = subprocess.Popen(["sleep", "60"])
    with open(mode.split(":", 1)[1], "w") as handle:
        handle.write(str(child.pid))
server.serve_forever()
"#;

#[cfg(unix)]
fn write_serve_fixture(directory: &TestDir) -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;

    let path = directory.join("fake-genesis-serve");
    std::fs::write(&path, SERVE_FIXTURE).map_err(|error| error.to_string())?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    Ok(path)
}

#[cfg(unix)]
fn fixture_path(bin: &std::path::Path) -> Result<&str, String> {
    bin.to_str()
        .ok_or_else(|| format!("fixture path is not unicode: {}", bin.display()))
}

#[cfg(unix)]
fn base_port(base_url: &str) -> Result<u16, String> {
    let port_text = base_url
        .rsplit_once(':')
        .map(|(_, port)| port.to_string())
        .ok_or_else(|| format!("malformed base_url {base_url}"))?;
    port_text.parse::<u16>().map_err(|error| error.to_string())
}

#[cfg(unix)]
fn health_body(base_url: &str) -> Result<String, String> {
    ureq_get(&format!("{base_url}/api/health"))
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let target = pid.to_string();
    match Command::new("/bin/kill")
        .args(["-0", target.as_str()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) => status.success(),
        Err(_) => false,
    }
}

#[cfg(unix)]
fn wait_for_gone(pid: u32, timeout: Duration) -> bool {
    const MAX_GONE_POLLS: usize = 1_201; // 60 s at 50 ms plus final check.
    let deadline = Instant::now() + timeout;
    for _ in 0..MAX_GONE_POLLS {
        if !process_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    !process_alive(pid)
}

/// Production start with test-side starvation retry. The 10s genesis
/// health timeout is product behavior and stays untouched; a loaded box
/// can starve one fixture past it, so timeout-shaped failures retry
/// within an overall budget. Fast failures (spawn errors, immediate
/// exits) return at once and never retry.
#[cfg(unix)]
fn start_genesis_with_retry(
    spec: &ServerSpec,
    pick_port: &mut dyn FnMut() -> Result<u16, String>,
    genesis_program: Option<&str>,
) -> Result<RunningServer, String> {
    let deadline = Instant::now() + START_RETRY_BUDGET;
    for _ in 0..MAX_FIXTURE_ATTEMPTS {
        let slot = crate::child_io::reserve().map_err(|error| error.to_string())?;
        match start_with_port_picker(spec, pick_port, genesis_program, slot) {
            Ok(server) => return Ok(server),
            Err(message) if message.contains("did not become healthy within") => {
                if Instant::now() >= deadline {
                    return Err(message);
                }
            }
            Err(message) => return Err(message),
        }
    }
    Err("fixture start attempts exhausted".into())
}

/// Confirm a just-started server still answers. The start already
/// verified health, so this only absorbs transient probe delays.
#[cfg(unix)]
fn confirm_health_body(base_url: &str) -> Result<String, String> {
    const MAX_CONFIRM_POLLS: usize = 601; // 60 s at 100 ms plus final check.
    let deadline = Instant::now() + HEALTH_CONFIRM_BUDGET;
    let mut last_error = "health confirmation budget exhausted".to_string();
    for _ in 0..MAX_CONFIRM_POLLS {
        match health_body(base_url) {
            Ok(body) => return Ok(body),
            Err(error) => {
                if Instant::now() >= deadline {
                    return Err(error);
                }
                last_error = error;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(last_error)
}

/// Spawn a squatter fixture verified listening before return. Sync is
/// barrier-based: the fixture writes its ready file once bound (cheap
/// file poll, no HTTP probe), then a health answer is confirmed; one overall
/// deadline bounds both phases plus port-collision retries. A try_wait
/// IO error stops and reaps the candidate instead of dropping it live.
#[cfg(unix)]
fn spawn_healthy_squatter(
    directory: &TestDir,
    bin: &std::path::Path,
) -> Result<(Child, String), String> {
    const MAX_SQUATTER_ATTEMPTS: usize = 64;
    const MAX_SQUATTER_READY_POLLS: usize = 2_401; // 120 s at 50 ms.
    const MAX_SQUATTER_HEALTH_POLLS: usize = 1_201; // 120 s at 100 ms.
    let deadline = Instant::now() + SQUATTER_SETUP_BUDGET;
    for _ in 0..MAX_SQUATTER_ATTEMPTS {
        if Instant::now() >= deadline {
            return Err("squatter fixture never became healthy".to_string());
        }
        let port = free_port()?;
        let ready = directory.join(&format!("squatter-{port}.ready"));
        let _ = std::fs::remove_file(&ready);
        let mut candidate = Command::new(bin)
            .arg("--port")
            .arg(port.to_string())
            .arg("--ready")
            .arg(&ready)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| error.to_string())?;
        let candidate_url = format!("http://127.0.0.1:{port}");
        let mut bound = false;
        let mut exited = false;
        for _ in 0..MAX_SQUATTER_READY_POLLS {
            if Instant::now() >= deadline {
                break;
            }
            if ready.exists() {
                bound = true;
                break;
            }
            match candidate.try_wait() {
                Ok(Some(_)) => {
                    exited = true;
                    break;
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = candidate.kill();
                    let _ = candidate.wait();
                    return Err(format!("squatter try_wait failed: {error}"));
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if exited {
            let _ = candidate.wait();
            continue;
        }
        if !bound {
            let _ = candidate.kill();
            let _ = candidate.wait();
            return Err("squatter fixture never became healthy".to_string());
        }
        let mut healthy = false;
        let mut gone = false;
        for _ in 0..MAX_SQUATTER_HEALTH_POLLS {
            if Instant::now() >= deadline {
                break;
            }
            if health_ok(&candidate_url) {
                healthy = true;
                break;
            }
            match candidate.try_wait() {
                Ok(Some(_)) => {
                    gone = true;
                    break;
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = candidate.kill();
                    let _ = candidate.wait();
                    return Err(format!("squatter try_wait failed: {error}"));
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if healthy {
            return Ok((candidate, candidate_url));
        }
        if gone {
            let _ = candidate.wait();
            continue;
        }
        let _ = candidate.kill();
        let _ = candidate.wait();
        return Err("squatter fixture never became healthy".to_string());
    }
    Err("squatter fixture never became healthy".to_string())
}

/// True when the squatter is untouched: still running and still answering.
/// A try_wait IO error kills and reaps it, then fails loud.
#[cfg(unix)]
fn squatter_unharmed(squatter: &mut Child, base_url: &str) -> Result<bool, String> {
    match squatter.try_wait() {
        Ok(Some(_)) => Ok(false),
        Ok(None) => Ok(health_ok(base_url)),
        Err(error) => {
            let _ = squatter.kill();
            let _ = squatter.wait();
            Err(format!("squatter try_wait failed: {error}"))
        }
    }
}

#[cfg(unix)]
#[test]
fn clean_start_reports_a_verified_healthy_address() -> Result<(), String> {
    let directory = TestDir::new("clean-start")?;
    let bin = write_serve_fixture(&directory)?;
    let spec = ServerSpec {
        backend: Backend::Genesis,
        port: 0,
        directory: None,
        db: None,
    };
    let server = start_genesis_with_retry(&spec, &mut free_port, Some(fixture_path(&bin)?))?;
    let base_url = server.base_url.clone();
    assert_ne!(base_port(&base_url)?, 0);
    let body = confirm_health_body(&base_url)?;
    assert!(body.contains("healthy"));
    server.stop().map_err(|error| error.to_string())?;
    match health_body(&base_url) {
        Ok(_) => Err(format!("{base_url} still answers after stop")),
        Err(_) => Ok(()),
    }
}

#[cfg(unix)]
#[test]
fn auto_port_recovers_when_first_pick_is_occupied() -> Result<(), String> {
    let directory = TestDir::new("port-retry")?;
    let bin = write_serve_fixture(&directory)?;
    let held = std::net::TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let occupied = held.local_addr().map_err(|error| error.to_string())?.port();
    let spec = ServerSpec {
        backend: Backend::Genesis,
        port: 0,
        directory: None,
        db: None,
    };
    let mut first = true;
    let mut picker = || -> Result<u16, String> {
        if first {
            first = false;
            Ok(occupied)
        } else {
            free_port()
        }
    };
    let server = start_genesis_with_retry(&spec, &mut picker, Some(fixture_path(&bin)?))?;
    let base_url = server.base_url.clone();
    assert_ne!(base_port(&base_url)?, occupied);
    let body = confirm_health_body(&base_url)?;
    assert!(body.contains("healthy"));
    server.stop().map_err(|error| error.to_string())?;
    match health_body(&base_url) {
        Ok(_) => Err(format!("{base_url} still answers after stop")),
        Err(_) => Ok(()),
    }
}

#[cfg(unix)]
#[test]
fn explicit_port_with_healthy_squatter_is_an_error() -> Result<(), String> {
    let directory = TestDir::new("squatter")?;
    let bin = write_serve_fixture(&directory)?;
    let (mut squatter, base_url) = spawn_healthy_squatter(&directory, &bin)?;
    let spec = ServerSpec {
        backend: Backend::Genesis,
        port: base_port(&base_url)?,
        directory: None,
        db: Some("die".to_string()),
    };
    // A starved die-mode child can still be starting when the settle
    // window closes, so the squatter's answer is transiently claimed
    // (the recorded F3 shape). Retry false-Ok within a budget; every
    // other outcome is decided on the spot. The squatter is verified
    // unharmed after each attempt, before any claimed server is stopped,
    // so a start that kills the squatter can never retry into a pass.
    let deadline = Instant::now() + START_RETRY_BUDGET;
    for _ in 0..MAX_FIXTURE_ATTEMPTS {
        let slot = crate::child_io::reserve().map_err(|error| error.to_string())?;
        let result = start_with_port_picker(&spec, &mut free_port, Some(fixture_path(&bin)?), slot);
        match result {
            Ok(server) => {
                let claimed = server.base_url.clone();
                // On helper error the squatter is already reaped and the
                // `?` drops `server`, whose Drop stops the die-mode child.
                let unharmed = squatter_unharmed(&mut squatter, &base_url)?;
                let _ = server.stop();
                if !unharmed {
                    let _ = squatter.kill();
                    let _ = squatter.wait();
                    return Err("failed start killed the unrelated squatter".to_string());
                }
                if Instant::now() >= deadline {
                    let _ = squatter.kill();
                    let _ = squatter.wait();
                    return Err(format!(
                        "false success: start claimed {claimed} despite a healthy squatter"
                    ));
                }
            }
            Err(message) => {
                let unharmed = squatter_unharmed(&mut squatter, &base_url)?;
                let _ = squatter.kill();
                let _ = squatter.wait();
                if !unharmed {
                    return Err("failed start killed the unrelated squatter".to_string());
                }
                // Either the settle guard saw the exit ("had exited") or
                // a scheduling inversion let the child exit before the
                // first health poll ("server child exited ... before").
                if message.contains("had exited") || message.starts_with("server child exited") {
                    return Ok(());
                }
                return Err(format!("unexpected start error: {message}"));
            }
        }
    }
    squatter.kill().map_err(|error| error.to_string())?;
    squatter.wait().map_err(|error| error.to_string())?;
    Err("fixture exhausted retries after false success".into())
}

#[cfg(unix)]
#[test]
fn stop_kills_descendant_tree_within_deadline() -> Result<(), String> {
    let directory = TestDir::new("group-kill")?;
    let bin = write_serve_fixture(&directory)?;
    let pid_file = directory.join("descendant.pid");
    let spec = ServerSpec {
        backend: Backend::Genesis,
        port: 0,
        directory: None,
        db: Some(format!("spawn:{}", pid_file.display())),
    };
    let server = start_genesis_with_retry(&spec, &mut free_port, Some(fixture_path(&bin)?))?;
    let pid = server.pid;
    const MAX_PID_FILE_POLLS: usize = 1_201; // 60 s at 50 ms.
    let pid_deadline = Instant::now() + FIXTURE_SIGNAL_BUDGET;
    let mut descendant_pid = None;
    for _ in 0..MAX_PID_FILE_POLLS {
        if let Ok(text) = std::fs::read_to_string(&pid_file) {
            if let Ok(parsed) = text.trim().parse::<u32>() {
                descendant_pid = Some(parsed);
                break;
            }
        }
        if Instant::now() >= pid_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let Some(descendant_pid) = descendant_pid else {
        let _ = server.stop();
        return Err("fixture never recorded its descendant pid".to_string());
    };
    let descendant_text = descendant_pid.to_string();
    if !process_alive(descendant_pid) {
        let _ = server.stop();
        return Err("fixture descendant was never alive".to_string());
    }
    let started = Instant::now();
    server.stop().map_err(|error| error.to_string())?;
    assert!(started.elapsed() < Duration::from_secs(10));
    if !wait_for_gone(descendant_pid, FIXTURE_SIGNAL_BUDGET) {
        let _ = Command::new("/bin/kill")
            .args(["-KILL", descendant_text.as_str()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        return Err("descendant survived stop".to_string());
    }
    if process_alive(pid) {
        return Err("direct child survived stop".to_string());
    }
    Ok(())
}

#[test]
fn server_health_probe_uses_no_external_curl() -> Result<(), Box<dyn std::error::Error>> {
    const MAX_PROBE_SERVES: usize = 3;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let responses = [
        "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nhealthy",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nhealthy\r\n0\r\n\r\n",
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 9\r\n\r\nunhealthy",
    ];
    let responder = std::thread::spawn(move || {
        for response in responses.into_iter().take(MAX_PROBE_SERVES) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });

    let url = format!("http://{addr}/api/health");
    let plain = ureq_get(&url)?;
    let chunked = ureq_get(&url)?;
    let failed = ureq_get(&url);
    responder
        .join()
        .map_err(|_| "responder thread panicked".to_string())?;

    assert_eq!(plain, "healthy");
    assert_eq!(chunked, "healthy");
    assert_eq!(failed.err().as_deref(), Some("HTTP 500"));

    let stalled_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let stalled_addr = stalled_listener.local_addr()?;
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let stalled = std::thread::spawn(move || {
        if let Ok((stream, _)) = stalled_listener.accept() {
            let _ = release_rx.recv();
            drop(stream);
        }
    });
    let started = Instant::now();
    let timed_out = ureq_get_with_timeout(
        &format!("http://{stalled_addr}/api/health"),
        Duration::from_millis(120),
    );
    let elapsed = started.elapsed();
    let _ = release_tx.send(());
    stalled
        .join()
        .map_err(|_| "stalled listener thread panicked".to_string())?;

    assert!(timed_out.is_err(), "stalled probe unexpectedly succeeded");
    assert!(
        elapsed < Duration::from_secs(1),
        "stalled probe exceeded timeout: {elapsed:?}"
    );

    assert!(
        ureq_get("https://127.0.0.1:1/api/health")
            .err()
            .is_some_and(|error| error.contains("unsupported health URL scheme"))
    );
    assert!(
        ureq_get("file:///etc/passwd")
            .err()
            .is_some_and(|error| error.contains("unsupported health URL scheme"))
    );
    assert_eq!(
        parse_http_url("http://[::1]:4096/api/health")?,
        (
            "::1".to_string(),
            4096,
            "[::1]:4096".to_string(),
            "/api/health".to_string()
        )
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn spawned_children_do_not_inherit_wiretap_secrets() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    const LEASE_CANARY: &str = "lease-canary-for-server-env-strip";
    const TLS_CANARY: &str = "tls-canary-for-server-env-strip";

    if std::env::var_os("WIRETAP_TEST_CHILD_ENV_CHECK").is_some() {
        assert_eq!(
            std::env::var("GENESIS_WIRETAP_LEASE_KEY").as_deref(),
            Ok(LEASE_CANARY)
        );
        assert_eq!(
            std::env::var("GENESIS_WIRETAP_TLS_KEY").as_deref(),
            Ok(TLS_CANARY)
        );

        let mut direct = Command::new("/bin/sh");
        direct.args([
                "-c",
                r#"printf '%s|%s' "${GENESIS_WIRETAP_LEASE_KEY:-unset}" "${GENESIS_WIRETAP_TLS_KEY:-unset}""#,
            ]);
        crate::child_io::strip_wiretap_env(&mut direct);
        let direct_out = direct.output()?;
        assert!(direct_out.status.success());
        assert_eq!(String::from_utf8_lossy(&direct_out.stdout), "unset|unset");

        let version_report = versions();
        assert_eq!(
            version_report["opencode"],
            serde_json::json!("fake-opencode unset|unset")
        );

        let child_dir = std::path::PathBuf::from(
            std::env::var_os("WIRETAP_TEST_CHILD_DIR").ok_or("missing child dir")?,
        );
        let env_serve = child_dir.join("env-serve");
        let env_dump = child_dir.join("server-env.dump");
        let spec = ServerSpec {
            backend: Backend::Genesis,
            port: 0,
            directory: None,
            db: Some(env_dump.display().to_string()),
        };
        let running =
            start_genesis_with_retry(&spec, &mut free_port, Some(fixture_path(&env_serve)?))?;
        running.stop()?;
        let dumped = std::fs::read_to_string(&env_dump)?;
        assert_eq!(dumped, "unset|unset");
        return Ok(());
    }

    let directory = TestDir::new("env-strip")?;
    let fake_opencode = directory.join("opencode");
    std::fs::write(
        &fake_opencode,
        "#!/bin/sh\nprintf 'fake-opencode %s|%s\\n' \"${GENESIS_WIRETAP_LEASE_KEY:-unset}\" \"${GENESIS_WIRETAP_TLS_KEY:-unset}\"\n",
    )?;
    std::fs::set_permissions(&fake_opencode, std::fs::Permissions::from_mode(0o700))?;

    let env_serve = directory.join("env-serve");
    let env_serve_script = r#"#!/usr/bin/env python3
import os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

port = 0
dump_path = ""
rest = sys.argv[1:]
while rest:
    flag = rest.pop(0)
    if flag == "--port":
        port = int(rest.pop(0))
    elif flag == "--db":
        dump_path = rest.pop(0)

if dump_path:
    lease = os.environ.get("GENESIS_WIRETAP_LEASE_KEY", "unset")
    tls = os.environ.get("GENESIS_WIRETAP_TLS_KEY", "unset")
    with open(dump_path, "w") as handle:
        handle.write(f"{lease}|{tls}")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/health":
            body = b"healthy"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", port), Handler).serve_forever()
"#;
    std::fs::write(&env_serve, env_serve_script)?;
    std::fs::set_permissions(&env_serve, std::fs::Permissions::from_mode(0o700))?;

    let mut search_paths = vec![directory.0.clone()];
    if let Some(existing) = std::env::var_os("PATH") {
        search_paths.extend(std::env::split_paths(&existing));
    }
    let joined_path = std::env::join_paths(search_paths)?;

    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "server::tests::spawned_children_do_not_inherit_wiretap_secrets",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("WIRETAP_TEST_CHILD_ENV_CHECK", "1")
        .env("WIRETAP_TEST_CHILD_DIR", &directory.0)
        .env("PATH", joined_path)
        .env("GENESIS_WIRETAP_LEASE_KEY", LEASE_CANARY)
        .env("GENESIS_WIRETAP_TLS_KEY", TLS_CANARY)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child secret-strip test failed:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "child test binary did not run spawned_children_do_not_inherit_wiretap_secrets:\nstdout: {stdout}"
    );
    let dumped = std::fs::read_to_string(directory.join("server-env.dump"))?;
    assert_eq!(dumped, "unset|unset");
    Ok(())
}
