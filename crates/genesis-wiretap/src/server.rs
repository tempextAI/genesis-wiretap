//! Server-under-test lifecycle: start/stop a Genesis or opencode server so
//! the wiretap is a one-stop debugging front door (CLI `up`, MCP
//! `wiretap_start_server`/`wiretap_stop_server`/`wiretap_versions`).

mod lifecycle;

pub(crate) use lifecycle::{after_reap, kill_child_group, settle_group, wait_for_exit};
#[cfg(unix)]
pub(crate) use lifecycle::{await_leader, leader_exited};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::sync::OwnedSemaphorePermit;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Rust `genesis-serve` (the port).
    Genesis,
    /// TS `opencode serve` (the upstream oracle).
    Opencode,
}

impl Backend {
    pub fn parse(s: &str) -> Result<Backend, String> {
        match s {
            "genesis" => Ok(Backend::Genesis),
            "opencode" => Ok(Backend::Opencode),
            other => Err(format!(
                "unknown backend {other:?} (expected genesis|opencode)"
            )),
        }
    }
}

pub struct ServerSpec {
    pub backend: Backend,
    /// 0 = OS-assigned (genesis) / opencode's own default handling.
    pub port: u16,
    pub directory: Option<String>,
    pub db: Option<String>,
}

pub struct RunningServer {
    pub backend: Backend,
    pub base_url: String,
    pub pid: u32,
    child: Option<Child>,
    resource: Option<OwnedSemaphorePermit>,
}

impl RunningServer {
    pub fn stop(mut self) -> std::io::Result<()> {
        stop_child(&mut self.child, &mut self.resource)
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        report_cleanup(
            "stop server on drop",
            stop_child(&mut self.child, &mut self.resource),
        );
    }
}

fn report_cleanup(operation: &'static str, result: io::Result<()>) {
    if let Err(error) = result {
        crate::child_io::report_cleanup(operation, &format!(": {error}"));
    }
}

fn stop_child(
    child: &mut Option<Child>,
    resource: &mut Option<OwnedSemaphorePermit>,
) -> io::Result<()> {
    let Some(mut child) = child.take() else {
        return Ok(());
    };
    let id = child.id();
    let group = kill_child_group(Some(id));
    let kill = match child.kill() {
        // The group signal or a normal exit can beat the direct kill.
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => Ok(()),
        result => result,
    };
    let (wait, group) = wait_for_exit(child, resource, group);
    // Keep the public kill/wait error precedence and report any secondary failure.
    let mut primary = kill;
    for (operation, result) in [
        ("wait for server child", wait),
        ("stop server process group", group),
    ] {
        if primary.is_err() {
            report_cleanup(operation, result);
        } else {
            primary = result;
        }
    }
    primary
}

/// Locate the Rust serve binary: `GENESIS_SERVE_BIN` env, then PATH, then the
/// workspace target dirs relative to the current directory.
pub fn find_genesis_serve() -> Result<String, String> {
    if let Ok(bin) = std::env::var("GENESIS_SERVE_BIN") {
        if std::path::Path::new(&bin).exists() {
            return Ok(bin);
        }
        return Err(format!("GENESIS_SERVE_BIN={bin} does not exist"));
    }
    let mut which = Command::new("which");
    which.arg("genesis-serve");
    crate::child_io::strip_wiretap_env(&mut which);
    if let Ok(output) = which.output()
        && output.status.success()
    {
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !path.is_empty() {
            return Ok(path);
        }
    }
    for candidate in [
        "rust/target/release/genesis-serve",
        "rust/target/debug/genesis-serve",
        "target/release/genesis-serve",
        "target/debug/genesis-serve",
    ] {
        if std::path::Path::new(candidate).exists() {
            return Ok(candidate.to_string());
        }
    }
    Err(
        "genesis-serve not found: set GENESIS_SERVE_BIN, add it to PATH, or run from the workspace"
            .to_string(),
    )
}

const AUTO_PORT_ATTEMPTS: u32 = 3;
/// Post-health settle window: after the first healthy answer, the child must
/// stay alive for the whole window and health must still answer at the end.
/// A bind-failed loser exits during the window, exposing a squatter's answer.
/// (A child that stays alive without serving while a squatter answers is a
/// recorded limitation, not covered here.)
const HEALTH_SETTLE_WINDOW: Duration = Duration::from_secs(2);
const HEALTH_SETTLE_POLL: Duration = Duration::from_millis(50);

fn health_ok(base_url: &str) -> bool {
    match ureq_get(&format!("{base_url}/api/health")) {
        Ok(body) => body.contains("healthy"),
        Err(_) => false,
    }
}

fn exited_before_health(child: &mut Child) -> Result<bool, String> {
    #[cfg(unix)]
    let outcome = leader_exited(child.id());
    #[cfg(not(unix))]
    let outcome = child.try_wait().map(|status| status.is_some());
    outcome.map_err(|error| format!("check server child: {error}"))
}

fn wait_child_health(base_url: &str, timeout: Duration, child: &mut Child) -> Result<(), String> {
    const MAX_HEALTH_POLLS: usize = 301; // Longest startup deadline: 30 s at 100 ms.
    let deadline = Instant::now() + timeout;
    for _ in 0..MAX_HEALTH_POLLS {
        if exited_before_health(child)? {
            return Err(format!(
                "server child exited before {base_url} became healthy"
            ));
        }
        if health_ok(base_url) {
            return verify_settled_health(base_url, child);
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "{base_url} did not become healthy within {timeout:?}"
    ))
}

/// Settle check after a first healthy answer: the child must stay alive for
/// the whole window (a bind-failed loser exits mid-window) and health must
/// still answer at the end. Health is sampled only at the window ends so a
/// single transient probe failure mid-window cannot fail a healthy server.
fn verify_settled_health(base_url: &str, child: &mut Child) -> Result<(), String> {
    const MAX_SETTLE_POLLS: usize = 41; // 2 s at 50 ms plus the final check.
    let deadline = Instant::now() + HEALTH_SETTLE_WINDOW;
    for _ in 0..MAX_SETTLE_POLLS {
        if exited_before_health(child)? {
            return Err(format!(
                "{base_url} answered health but the server child had exited (another process may hold the port)"
            ));
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(HEALTH_SETTLE_POLL);
    }
    if health_ok(base_url) {
        Ok(())
    } else {
        Err(format!(
            "{base_url} stopped answering health during verification"
        ))
    }
}

const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HEALTH_RESPONSE_BYTES: usize = 64 * 1024;
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION_OUTPUT_LIMIT: usize = 64 * 1024;

fn parse_http_url(url: &str) -> Result<(String, u16, String, String), String> {
    if url.chars().any(char::is_control) {
        return Err(format!("invalid control character in health URL {url:?}"));
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported health URL scheme: {url:?}"))?;
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let path = raw_path.split('#').next().unwrap_or(raw_path);
    if path.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(format!("malformed path in health URL {url:?}"));
    }
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return Err(format!("malformed authority in health URL {url:?}"));
    }
    let (host, port, host_header) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (ipv6, tail) = bracketed
            .split_once(']')
            .ok_or_else(|| format!("malformed IPv6 authority in {url:?}"))?;
        if ipv6.is_empty() {
            return Err(format!("empty IPv6 host in {url:?}"));
        }
        let port = if tail.is_empty() {
            80
        } else if let Some(port_text) = tail.strip_prefix(':') {
            port_text
                .parse::<u16>()
                .map_err(|_| format!("invalid port in {url:?}"))?
        } else {
            return Err(format!("malformed IPv6 authority in {url:?}"));
        };
        let header = if tail.is_empty() {
            format!("[{ipv6}]")
        } else {
            format!("[{ipv6}]:{port}")
        };
        (ipv6.to_string(), port, header)
    } else if let Some((h, port_text)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(format!("malformed host in {url:?}"));
        }
        let port = port_text
            .parse::<u16>()
            .map_err(|_| format!("invalid port in {url:?}"))?;
        (h.to_string(), port, format!("{h}:{port}"))
    } else {
        (authority.to_string(), 80, authority.to_string())
    };
    Ok((host, port, host_header, path.to_string()))
}

fn header_content_length(raw: &[u8]) -> Option<usize> {
    let header_end = raw.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut content_length = None;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if name.trim().eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse::<usize>().ok();
        }
    }
    content_length.map(|len| header_end.saturating_add(4).saturating_add(len))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, String> {
    const MAX_CHUNKS: usize = MAX_HEALTH_RESPONSE_BYTES;
    let mut out = Vec::new();
    for _ in 0..MAX_CHUNKS {
        let crlf = input
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| "malformed chunked response: missing size delimiter".to_string())?;
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "malformed chunked response: non-UTF-8 size".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|error| format!("malformed chunk size: {size_hex:?} ({error})"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            if !input.starts_with(b"\r\n") && !input.windows(4).any(|window| window == b"\r\n\r\n")
            {
                return Err("malformed chunked response: missing terminal CRLF".to_string());
            }
            return Ok(out);
        }
        if input.len() < size.saturating_add(2) || &input[size..size + 2] != b"\r\n" {
            return Err("malformed chunked response: truncated chunk".to_string());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Err("chunked response exceeded chunk limit".to_string())
}

/// Bounded in-process blocking HTTP/1.1 GET for local health probes.
fn ureq_get(url: &str) -> Result<String, String> {
    ureq_get_with_timeout(url, HEALTH_PROBE_TIMEOUT)
}

fn ureq_get_with_timeout(url: &str, timeout: Duration) -> Result<String, String> {
    let (host, port, host_header, path) = parse_http_url(url)?;
    let deadline = Instant::now() + timeout;
    let mut stream = connect_http_stream(&host, port, deadline)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(format!("health probe to {url} timed out"));
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|error| format!("set read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|error| format!("set write timeout: {error}"))?;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("write health request: {error}"))?;

    let raw = read_http_response(&stream, url, deadline)?;
    parse_http_response(&raw)
}

fn connect_http_stream(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, String> {
    const MAX_CONNECT_ADDRS: usize = 16;

    let addrs: Vec<std::net::SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("resolve {host}:{port}: {error}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no socket address for {host}:{port}"));
    }

    let mut last_error = format!("connect to {host}:{port} failed");
    for addr in addrs.into_iter().take(MAX_CONNECT_ADDRS) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_error = format!("connect to {host}:{port} timed out");
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(connected) => return Ok(connected),
            Err(error) => last_error = format!("connect to {addr}: {error}"),
        }
    }
    Err(last_error)
}

fn read_http_response(stream: &TcpStream, url: &str, deadline: Instant) -> Result<Vec<u8>, String> {
    const MAX_READ_ITERATIONS: usize = MAX_HEALTH_RESPONSE_BYTES + 2;

    let mut raw = Vec::new();
    let mut reader = stream.take(crate::bounded_io::read_limit(MAX_HEALTH_RESPONSE_BYTES));
    let mut chunk = [0u8; 4096];
    for _ in 0..MAX_READ_ITERATIONS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("health probe to {url} timed out"));
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|error| format!("set read timeout: {error}"))?;
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                raw.extend_from_slice(&chunk[..count]);
                if raw.len() > MAX_HEALTH_RESPONSE_BYTES {
                    return Err(format!(
                        "health response exceeds {MAX_HEALTH_RESPONSE_BYTES} byte limit"
                    ));
                }
                if let Some(expected_total) = header_content_length(&raw) {
                    if expected_total > MAX_HEALTH_RESPONSE_BYTES {
                        return Err(format!(
                            "health response exceeds {MAX_HEALTH_RESPONSE_BYTES} byte limit"
                        ));
                    }
                    if raw.len() >= expected_total {
                        break;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("read health response: {error}")),
        }
    }
    if raw.len() > MAX_HEALTH_RESPONSE_BYTES {
        return Err(format!(
            "health response exceeds {MAX_HEALTH_RESPONSE_BYTES} byte limit"
        ));
    }
    Ok(raw)
}

fn parse_http_response(raw: &[u8]) -> Result<String, String> {
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response: missing header terminator".to_string())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "malformed HTTP response: non-UTF-8 headers".to_string())?;
    let body_bytes = &raw[header_end + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "malformed HTTP response: missing status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!(
            "unsupported HTTP version in status line: {status_line:?}"
        ));
    }
    let status_code = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status code in {status_line:?}"))?;
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP {status_code}"));
    }

    let is_chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        })
    });
    let decoded = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    Ok(String::from_utf8_lossy(&decoded).into_owned())
}

pub fn start(spec: &ServerSpec) -> Result<RunningServer, String> {
    let slot = crate::child_io::reserve().map_err(|error| error.to_string())?;
    start_managed(spec, slot)
}

pub(crate) fn start_managed(
    spec: &ServerSpec,
    slot: OwnedSemaphorePermit,
) -> Result<RunningServer, String> {
    start_with_port_picker(spec, &mut free_port, None, slot)
}

fn start_with_port_picker(
    spec: &ServerSpec,
    pick_port: &mut dyn FnMut() -> Result<u16, String>,
    genesis_program: Option<&str>,
    slot: OwnedSemaphorePermit,
) -> Result<RunningServer, String> {
    let mut resource = Some(slot);
    let attempts = if spec.port == 0 {
        AUTO_PORT_ATTEMPTS
    } else {
        1
    };
    let mut error = String::new();
    for _ in 0..attempts {
        let port = if spec.port == 0 {
            pick_port()?
        } else {
            spec.port
        };
        match start_once(spec, port, genesis_program, &mut resource) {
            Ok(server) => return Ok(server),
            Err(message) if resource.is_none() => return Err(message),
            Err(message) => error = message,
        }
    }
    Err(error)
}

fn start_once(
    spec: &ServerSpec,
    port: u16,
    genesis_program: Option<&str>,
    resource: &mut Option<OwnedSemaphorePermit>,
) -> Result<RunningServer, String> {
    let program = match spec.backend {
        Backend::Genesis => match genesis_program {
            Some(path) => path.to_string(),
            None => find_genesis_serve()?,
        },
        Backend::Opencode => "opencode".to_string(),
    };
    let mut cmd = Command::new(&program);
    crate::child_io::strip_wiretap_env(&mut cmd);
    match spec.backend {
        Backend::Genesis => {
            cmd.args(["--port", &port.to_string()]);
            if let Some(db) = &spec.db {
                cmd.args(["--db", db]);
            }
            if let Some(dir) = &spec.directory {
                cmd.args(["--directory", dir]);
            }
        }
        Backend::Opencode => {
            cmd.args(["serve", "--port", &port.to_string()]);
            if let Some(dir) = &spec.directory {
                cmd.current_dir(dir);
            }
        }
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let timeout = match spec.backend {
        Backend::Genesis => Duration::from_secs(10),
        Backend::Opencode => Duration::from_secs(30),
    };
    let mut child = cmd.spawn().map_err(|error| match spec.backend {
        Backend::Genesis => format!("spawn {program}: {error}"),
        Backend::Opencode => format!("spawn {program} serve: {error} (is opencode on PATH?)"),
    })?;
    let base_url = format!("http://127.0.0.1:{port}");
    if let Err(message) = wait_child_health(&base_url, timeout, &mut child) {
        let mut slot = Some(child);
        report_cleanup(
            "stop server after failed health check",
            stop_child(&mut slot, resource),
        );
        return Err(message);
    }
    let pid = child.id();
    Ok(RunningServer {
        backend: spec.backend,
        base_url,
        pid,
        child: Some(child),
        resource: resource.take(),
    })
}

fn free_port() -> Result<u16, String> {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|e| e.to_string())
}

fn probe_opencode_version() -> Option<String> {
    let slot = crate::child_io::reserve().ok()?;
    let mut cmd = Command::new("opencode");
    crate::child_io::strip_wiretap_env(&mut cmd);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let child = cmd.spawn().ok()?;
    let capture = crate::child_io::capture(
        child,
        slot,
        None,
        VERSION_OUTPUT_LIMIT,
        VERSION_PROBE_TIMEOUT,
    )
    .ok()?;
    if !capture.status.success() {
        return None;
    }
    let version = String::from_utf8_lossy(&capture.stdout).trim().to_string();
    (!version.is_empty()).then_some(version)
}

/// Version report across the toolchain: wiretap, genesis-serve, opencode.
pub fn versions() -> serde_json::Value {
    let genesis_serve = find_genesis_serve().ok().map(|bin| {
        let modified = std::fs::metadata(&bin)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        serde_json::json!({ "binary": bin, "modified_unix": modified })
    });
    let opencode = probe_opencode_version();
    serde_json::json!({
        "genesis-wiretap": env!("CARGO_PKG_VERSION"),
        "genesis-serve": genesis_serve,
        "opencode": opencode,
    })
}

#[cfg(test)]
mod tests;
