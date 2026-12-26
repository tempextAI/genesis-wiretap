//! Streamable HTTP (JSON + SSE) and Stdio MCP 2026 transports with SSRF and DNS-rebinding guards.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::bounded_io::{BoundedLine, LineOverflowPolicy, read_bounded_line};
use crate::contracts::REQUEST_TIMEOUT_MS;

use super::{
    DEFAULT_MCP_PROTOCOL_VERSION, MAX_MCP_RESPONSE_BYTES, MAX_MCP_SSE_EVENTS, MAX_MCP_STDIO_LINES,
    McpAction, McpCallRequest, McpCallResult,
};

const MAX_URL_BYTES: usize = 4096;
const MAX_RESOLVED_ADDRS: usize = 32;
const MAX_HTTP_BODY_FRAMES: usize = 65_536;
const MAX_STDERR_BYTES: usize = 64 * 1024;
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub enum TargetPolicy {
    /// CLI caller: permits any syntactically valid HTTP or HTTPS target.
    Cli,
    /// Web caller: permits only loopback targets or the configured upstream,
    /// and unconditionally refuses link-local, unspecified, and multicast IPs.
    Web { allowed_upstream: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetError {
    InvalidUrl(String),
    BlockedByPolicy(String),
    ResolveFailed(String),
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid target URL: {msg}"),
            Self::BlockedByPolicy(msg) => write!(f, "target refused by SSRF guard: {msg}"),
            Self::ResolveFailed(msg) => write!(f, "target host resolution failed: {msg}"),
        }
    }
}

impl std::error::Error for TargetError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: &'static str,
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub host_header: String,
    pub origin: String,
}

impl ParsedUrl {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        if raw.is_empty() || raw.len() > MAX_URL_BYTES {
            return Err(TargetError::InvalidUrl(format!(
                "URL must be 1..={MAX_URL_BYTES} bytes"
            )));
        }
        if raw
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
        {
            return Err(TargetError::InvalidUrl(
                "URL must not contain whitespace or control characters".to_string(),
            ));
        }
        let (scheme, tls, default_port, rest) = if let Some(rest) = raw.strip_prefix("https://") {
            ("https", true, 443u16, rest)
        } else if let Some(rest) = raw.strip_prefix("http://") {
            ("http", false, 80u16, rest)
        } else {
            return Err(TargetError::InvalidUrl(
                "only http:// and https:// URLs are permitted".to_string(),
            ));
        };
        let without_fragment = rest.split('#').next().unwrap_or(rest);
        let split_at = without_fragment
            .find(['/', '?'])
            .unwrap_or(without_fragment.len());
        let authority = &without_fragment[..split_at];
        let tail = &without_fragment[split_at..];
        if authority.is_empty() {
            return Err(TargetError::InvalidUrl("missing host".to_string()));
        }
        if authority.contains('@') {
            return Err(TargetError::InvalidUrl(
                "URL userinfo ('@') is forbidden".to_string(),
            ));
        }
        let (host, explicit_port) = split_authority(authority)?;
        let port = explicit_port.unwrap_or(default_port);
        if port == 0 {
            return Err(TargetError::InvalidUrl("port 0 is invalid".to_string()));
        }
        let path_and_query = if tail.is_empty() {
            "/".to_string()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_string()
        };
        let bracketed = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_header = if port == default_port {
            bracketed
        } else {
            format!("{bracketed}:{port}")
        };
        let origin = format!("{scheme}://{host_header}");
        Ok(Self {
            scheme,
            tls,
            host,
            port,
            path_and_query,
            host_header,
            origin,
        })
    }

    pub fn path_only(&self) -> &str {
        self.path_and_query
            .split('?')
            .next()
            .unwrap_or(&self.path_and_query)
    }
}

fn split_authority(authority: &str) -> Result<(String, Option<u16>), TargetError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return Err(TargetError::InvalidUrl(
                "unterminated IPv6 literal".to_string(),
            ));
        };
        if addr.parse::<Ipv6Addr>().is_err() {
            return Err(TargetError::InvalidUrl("invalid IPv6 literal".to_string()));
        }
        let port = parse_optional_port(after)?;
        return Ok((addr.to_string(), port));
    }
    let (host, port_part) = match authority.find(':') {
        Some(idx) => (&authority[..idx], &authority[idx..]),
        None => (authority, ""),
    };
    if host.is_empty()
        || host.contains('[')
        || host.contains(']')
        || host.contains('\\')
        || host.starts_with('.')
    {
        return Err(TargetError::InvalidUrl("invalid host name".to_string()));
    }
    let port = parse_optional_port(port_part)?;
    Ok((host.to_string(), port))
}

fn parse_optional_port(rest: &str) -> Result<Option<u16>, TargetError> {
    if rest.is_empty() {
        return Ok(None);
    }
    let Some(digits) = rest.strip_prefix(':') else {
        return Err(TargetError::InvalidUrl(
            "unexpected authority suffix".to_string(),
        ));
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TargetError::InvalidUrl("invalid port".to_string()));
    }
    let port = digits
        .parse::<u16>()
        .map_err(|_| TargetError::InvalidUrl("port out of range".to_string()))?;
    Ok(Some(port))
}

#[derive(Debug, Clone)]
pub struct ValidatedTarget {
    pub url: ParsedUrl,
    pub resolved_addrs: Vec<SocketAddr>,
}

/// Validate a web target URL against SSRF and DNS-rebinding rules and return
/// the pinned `SocketAddr` list to connect to directly.
pub async fn validate_web_target_url(
    raw_url: &str,
    allowed_upstream: Option<&str>,
) -> Result<ValidatedTarget, TargetError> {
    let parsed = ParsedUrl::parse(raw_url)?;
    let allowed = allowed_upstream.and_then(parse_allowed_upstream);
    let matches_allowed = allowed
        .as_ref()
        .is_some_and(|(h, p)| parsed.host.eq_ignore_ascii_case(h) && parsed.port == *p);

    let addrs = resolve_target_addrs(&parsed).await?;
    for addr in &addrs {
        check_web_ip_policy(addr.ip(), matches_allowed)?;
    }
    Ok(ValidatedTarget {
        url: parsed,
        resolved_addrs: addrs,
    })
}

pub(crate) async fn validate_target_with_policy(
    raw_url: &str,
    policy: &TargetPolicy,
) -> Result<ValidatedTarget, TargetError> {
    match policy {
        TargetPolicy::Web { allowed_upstream } => {
            validate_web_target_url(raw_url, allowed_upstream.as_deref()).await
        }
        TargetPolicy::Cli => {
            let parsed = ParsedUrl::parse(raw_url)?;
            let addrs = resolve_target_addrs(&parsed).await?;
            Ok(ValidatedTarget {
                url: parsed,
                resolved_addrs: addrs,
            })
        }
    }
}

fn parse_allowed_upstream(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = ParsedUrl::parse(trimmed).ok()?;
        return Some((parsed.host, parsed.port));
    }
    let (host, port) = split_authority(trimmed).ok()?;
    Some((host, port.unwrap_or(80)))
}

async fn resolve_target_addrs(parsed: &ParsedUrl) -> Result<Vec<SocketAddr>, TargetError> {
    // Check IP literals directly so blocked literals never trigger DNS traffic.
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, parsed.port)]);
    }
    let looked_up = timeout(
        DNS_RESOLVE_TIMEOUT,
        tokio::net::lookup_host((parsed.host.as_str(), parsed.port)),
    )
    .await
    .map_err(|elapsed| TargetError::ResolveFailed(format!("DNS lookup timed out ({elapsed})")))?
    .map_err(|error| TargetError::ResolveFailed(error.to_string()))?;

    let mut addrs = Vec::new();
    for addr in looked_up {
        if addrs.len() >= MAX_RESOLVED_ADDRS {
            break;
        }
        addrs.push(addr);
    }
    if addrs.is_empty() {
        return Err(TargetError::ResolveFailed(
            "host resolved to no addresses".to_string(),
        ));
    }
    Ok(addrs)
}

fn check_web_ip_policy(ip: IpAddr, matches_allowed_upstream: bool) -> Result<(), TargetError> {
    if is_unconditionally_blocked_ip(ip) {
        return Err(TargetError::BlockedByPolicy(format!(
            "address {ip} is link-local, unspecified, or multicast"
        )));
    }
    if is_loopback_ip(ip) {
        return Ok(());
    }
    if matches_allowed_upstream {
        return Ok(());
    }
    if is_private_or_cgnat_ip(ip) {
        return Err(TargetError::BlockedByPolicy(format!(
            "non-loopback private address {ip} is forbidden"
        )));
    }
    Err(TargetError::BlockedByPolicy(format!(
        "non-loopback address {ip} is not permitted without matching allowed_upstream"
    )))
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_unconditionally_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_unconditionally_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_unconditionally_blocked_v4(mapped);
            }
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_unspecified() || v6.is_multicast() || is_link_local
        }
    }
}

fn is_unconditionally_blocked_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_zero_net = octets[0] == 0;
    v4.is_unspecified()
        || is_zero_net
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
}

fn is_private_or_cgnat_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_cgnat_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_cgnat_v4(mapped);
            }
            (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn is_private_or_cgnat_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    v4.is_private() || is_cgnat
}

pub(crate) struct HttpRawResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

// genesis-analyzer: ignore[boxed-error] reason="I/O trait object, not an error type" issue="genesis-analyzer#145"
type BoxedIo = Box<dyn AsyncIo>;

struct ConnDriver(tokio::task::JoinHandle<()>);

impl Drop for ConnDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn shared_tls_config() -> Result<Arc<ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut tls = ClientConfig::builder_with_provider(crate::security::tls_provider())
                .with_safe_default_protocol_versions()
                .map_err(|error| format!("TLS versions: {error}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(Arc::new(tls))
        })
        .clone()
}

fn tls_server_name(host: &str) -> Result<ServerName<'static>, String> {
    if let Ok(addr) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(addr.into()));
    }
    ServerName::try_from(host.to_string()).map_err(|error| format!("invalid TLS host: {error}"))
}

async fn connect_validated(target: &ValidatedTarget, deadline: Instant) -> Result<BoxedIo, String> {
    let mut last_error = "no resolved addresses available".to_string();
    for addr in &target.resolved_addrs {
        let tcp = match timeout_at(deadline, TcpStream::connect(*addr)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                last_error = format!("connect {addr}: {error}");
                continue;
            }
            Err(_) => return Err("TCP connect timed out".to_string()),
        };
        if !target.url.tls {
            return Ok(Box::new(tcp));
        }
        let tls_cfg = shared_tls_config()?;
        let sni = tls_server_name(&target.url.host)?;
        let tls = timeout_at(deadline, TlsConnector::from(tls_cfg).connect(sni, tcp))
            .await
            .map_err(|elapsed| format!("TLS handshake timed out ({elapsed})"))?
            .map_err(|error| format!("TLS handshake failed: {error}"))?;
        return Ok(Box::new(tls));
    }
    Err(last_error)
}

fn build_http_wire_request(
    target: &ValidatedTarget,
    method: Method,
    extra_headers: &[(String, String)],
    body: Bytes,
) -> Result<Request<Full<Bytes>>, String> {
    let mut builder = Request::builder()
        .method(method)
        .uri(&target.url.path_and_query)
        .header("host", &target.url.host_header)
        .header(
            "user-agent",
            format!("genesis-wiretap/{}", env!("CARGO_PKG_VERSION")),
        )
        .header("connection", "close");
    for (name, value) in extra_headers {
        let hname = HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| format!("invalid header name {name:?}: {error}"))?;
        let hval = HeaderValue::from_str(value)
            .map_err(|error| format!("invalid header value for {name:?}: {error}"))?;
        builder = builder.header(hname, hval);
    }
    builder
        .body(Full::new(body))
        .map_err(|error| format!("build HTTP request: {error}"))
}

fn extract_response_meta(
    response: &hyper::Response<hyper::body::Incoming>,
) -> (u16, BTreeMap<String, String>) {
    let status = response.status().as_u16();
    let mut headers = BTreeMap::new();
    for (name, value) in response.headers() {
        if let Ok(text) = value.to_str() {
            headers.insert(name.as_str().to_ascii_lowercase(), text.to_string());
        }
    }
    (status, headers)
}

pub(crate) async fn send_http_request(
    target: &ValidatedTarget,
    method: Method,
    extra_headers: &[(String, String)],
    body: Bytes,
    deadline: Instant,
) -> Result<HttpRawResponse, String> {
    let request = build_http_wire_request(target, method, extra_headers, body)?;
    let stream = connect_validated(target, deadline).await?;
    let (mut sender, conn) = timeout_at(deadline, http1::handshake(TokioIo::new(stream)))
        .await
        .map_err(|elapsed| format!("HTTP handshake timed out ({elapsed})"))?
        .map_err(|error| format!("HTTP handshake failed: {error}"))?;
    let _driver = ConnDriver(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let response = timeout_at(deadline, sender.send_request(request))
        .await
        .map_err(|elapsed| format!("HTTP request timed out ({elapsed})"))?
        .map_err(|error| format!("HTTP request failed: {error}"))?;

    let (status, headers) = extract_response_meta(&response);
    let raw = read_incoming_bounded(response.into_body(), deadline).await?;
    Ok(HttpRawResponse {
        status,
        headers,
        body: raw,
    })
}

async fn read_incoming_bounded(
    mut incoming: hyper::body::Incoming,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    for _ in 0..MAX_HTTP_BODY_FRAMES {
        let next = timeout_at(deadline, incoming.frame())
            .await
            .map_err(|elapsed| format!("HTTP response body timed out ({elapsed})"))?;
        let Some(frame) = next else {
            return Ok(raw);
        };
        let frame = frame.map_err(|error| format!("read HTTP response body: {error}"))?;
        if let Ok(data) = frame.into_data() {
            if raw.len().saturating_add(data.len()) > MAX_MCP_RESPONSE_BYTES {
                return Err(format!(
                    "HTTP response exceeds {MAX_MCP_RESPONSE_BYTES} byte limit"
                ));
            }
            raw.extend_from_slice(&data);
        }
    }
    Err(format!(
        "HTTP response exceeded {MAX_HTTP_BODY_FRAMES} frame limit"
    ))
}

/// Parse an SSE `text/event-stream` response body and extract the JSON-RPC frame.
pub(crate) fn parse_sse_jsonrpc(body: &[u8], expected_id: Option<u64>) -> Result<Value, String> {
    let text =
        std::str::from_utf8(body).map_err(|error| format!("SSE payload is not UTF-8: {error}"))?;
    let mut data_lines: Vec<&str> = Vec::new();
    let mut matched: Option<Value> = None;
    let mut fallback: Option<Value> = None;
    let mut events_seen = 0usize;

    let mut flush_event = |lines: &mut Vec<&str>| {
        if lines.is_empty() {
            return;
        }
        let joined = lines.join("\n");
        lines.clear();
        let trimmed = joined.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed)
            && val.is_object()
        {
            let id_matches =
                expected_id.is_some_and(|want| val.get("id").and_then(Value::as_u64) == Some(want));
            if id_matches {
                matched = Some(val);
            } else if val.get("result").is_some() || val.get("error").is_some() {
                fallback = Some(val);
            }
        }
    };

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            flush_event(&mut data_lines);
            events_seen = events_seen.saturating_add(1);
            if events_seen >= MAX_MCP_SSE_EVENTS {
                break;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            data_lines.push(payload);
        }
    }
    flush_event(&mut data_lines);

    matched
        .or(fallback)
        .ok_or_else(|| "SSE stream contained no JSON-RPC response payload".to_string())
}

struct HttpSession {
    target: ValidatedTarget,
    protocol_version: String,
    session_id: Option<String>,
    bearer_token: Option<String>,
    deadline: Instant,
    next_id: u64,
    last_status: Option<u16>,
}

impl HttpSession {
    fn next_rpc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn rpc_headers(&self, method: &str) -> Vec<(String, String)> {
        let mut headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            (
                "accept".to_string(),
                "application/json, text/event-stream".to_string(),
            ),
            (
                "mcp-protocol-version".to_string(),
                self.protocol_version.clone(),
            ),
        ];
        if self.protocol_version == "2026-07-28" {
            headers.push(("mcp-method".to_string(), method.to_string()));
        }
        if let Some(sid) = &self.session_id
            && !sid.is_empty()
        {
            headers.push(("mcp-session-id".to_string(), sid.clone()));
        }
        if let Some(token) = &self.bearer_token
            && !token.is_empty()
        {
            headers.push(("authorization".to_string(), format!("Bearer {token}")));
        }
        headers
    }

    async fn send_rpc(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_rpc_id();
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let body = Bytes::from(
            serde_json::to_vec(&payload).map_err(|error| format!("encode JSON-RPC: {error}"))?,
        );
        let resp = send_http_request(
            &self.target,
            Method::POST,
            &self.rpc_headers(method),
            body,
            self.deadline,
        )
        .await?;
        self.last_status = Some(resp.status);
        if let Some(sid) = resp.headers.get("mcp-session-id")
            && !sid.is_empty()
        {
            self.session_id = Some(sid.clone());
        }
        if !(200..=299).contains(&resp.status) {
            return Err(format!("HTTP {}", resp.status));
        }
        let ct = resp
            .headers
            .get("content-type")
            .map(String::as_str)
            .unwrap_or("");
        if ct.to_ascii_lowercase().starts_with("text/event-stream") {
            parse_sse_jsonrpc(&resp.body, Some(id))
        } else {
            serde_json::from_slice(&resp.body)
                .map_err(|error| format!("decode JSON-RPC response: {error}"))
        }
    }

    async fn send_initialized_notification(&mut self) {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            // Notification delivery is best-effort; servers may return 202/204 with empty body.
            let _ = send_http_request(
                &self.target,
                Method::POST,
                &self.rpc_headers("notifications/initialized"),
                Bytes::from(bytes),
                self.deadline,
            )
            .await;
        }
    }

    async fn initialize(&mut self) -> Result<Value, String> {
        let params = json!({
            "protocolVersion": self.protocol_version,
            "capabilities": {},
            "clientInfo": {
                "name": "genesis-wiretap",
                "version": env!("CARGO_PKG_VERSION"),
            }
        });
        let resp = self.send_rpc("initialize", params).await?;
        if let Some(err) = resp.get("error") {
            return Err(format!("initialize failed: {err}"));
        }
        if let Some(ver) = resp
            .pointer("/result/protocolVersion")
            .and_then(Value::as_str)
            && !ver.is_empty()
        {
            self.protocol_version = ver.to_string();
        }
        self.send_initialized_notification().await;
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn list_optional(&mut self, method: &str, key: &str) -> Result<Value, String> {
        let resp = self.send_rpc(method, json!({})).await?;
        if let Some(err) = resp.get("error") {
            if err.get("code").and_then(Value::as_i64) == Some(-32601) {
                return Ok(Value::Array(Vec::new()));
            }
            return Err(format!("{method} failed: {err}"));
        }
        Ok(resp
            .get("result")
            .and_then(|r| r.get(key))
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new())))
    }
}

pub(crate) async fn execute_http_action(
    req: McpCallRequest,
    policy: TargetPolicy,
) -> McpCallResult {
    let started = StdInstant::now();
    let action_name = req.action.as_str().to_string();
    let target = match validate_target_with_policy(&req.target_url, &policy).await {
        Ok(target) => target,
        Err(error) => {
            return McpCallResult::failure(
                action_name,
                None,
                req.protocol_version,
                req.session_id,
                error.to_string(),
                started,
            );
        }
    };
    execute_http_with_validated(req, target, policy, started).await
}

pub(crate) async fn execute_http_with_validated(
    req: McpCallRequest,
    target: ValidatedTarget,
    policy: TargetPolicy,
    started: StdInstant,
) -> McpCallResult {
    let action_name = req.action.as_str().to_string();
    let deadline = Instant::now() + Duration::from_millis(REQUEST_TIMEOUT_MS);

    if matches!(req.action, McpAction::DiagnoseOAuth) {
        return super::oauth::diagnose_oauth(&req, target, &policy, deadline, started).await;
    }

    let mut session = HttpSession {
        target,
        protocol_version: req
            .protocol_version
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_MCP_PROTOCOL_VERSION.to_string()),
        session_id: req.session_id.filter(|v| !v.is_empty()),
        bearer_token: req.bearer_token.filter(|v| !v.is_empty()),
        deadline,
        next_id: 1,
        last_status: None,
    };

    let outcome = run_http_session_action(&mut session, req.action).await;
    let bearer_ref = session.bearer_token.as_deref();
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    match outcome {
        Ok(result) => {
            let rpc_err = result
                .get("error")
                .map(|err| super::oauth::scrub_token(&err.to_string(), bearer_ref));
            McpCallResult {
                ok: rpc_err.is_none(),
                status: session.last_status,
                protocol_version: Some(session.protocol_version),
                session_id: session.session_id,
                action: action_name,
                result,
                diagnostics: None,
                elapsed_ms,
                error: rpc_err,
            }
        }
        Err(error) => McpCallResult {
            ok: false,
            status: session.last_status,
            protocol_version: Some(session.protocol_version),
            session_id: session.session_id,
            action: action_name,
            result: Value::Null,
            diagnostics: None,
            elapsed_ms,
            error: Some(super::oauth::scrub_token(&error, bearer_ref)),
        },
    }
}

async fn run_http_session_action(
    session: &mut HttpSession,
    action: McpAction,
) -> Result<Value, String> {
    if matches!(action, McpAction::Inspect) {
        let init = session.initialize().await?;
        let tools = session.list_optional("tools/list", "tools").await?;
        let resources = session.list_optional("resources/list", "resources").await?;
        let prompts = session.list_optional("prompts/list", "prompts").await?;
        return Ok(json!({
            "protocolVersion": session.protocol_version,
            "serverInfo": init.get("serverInfo").cloned().unwrap_or(Value::Null),
            "capabilities": init.get("capabilities").cloned().unwrap_or(Value::Null),
            "sessionId": session.session_id,
            "tools": tools,
            "resources": resources,
            "prompts": prompts,
        }));
    }

    if session.session_id.is_none() {
        let _ = session.initialize().await?;
    }
    let (method, params) = action_to_rpc(&action)?;
    session.send_rpc(method, params).await
}

fn action_to_rpc(action: &McpAction) -> Result<(&'static str, Value), String> {
    match action {
        McpAction::ListTools => Ok(("tools/list", json!({}))),
        McpAction::CallTool { name, arguments } => Ok((
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )),
        McpAction::ListResources => Ok(("resources/list", json!({}))),
        McpAction::ReadResource { uri } => Ok(("resources/read", json!({ "uri": uri }))),
        McpAction::ListPrompts => Ok(("prompts/list", json!({}))),
        McpAction::GetPrompt { name, arguments } => Ok((
            "prompts/get",
            json!({ "name": name, "arguments": arguments }),
        )),
        McpAction::Inspect | McpAction::DiagnoseOAuth => {
            Err("internal dispatch error for compound MCP action".to_string())
        }
    }
}

/// CLI-only stdio MCP client. Strips `GENESIS_WIRETAP_*` env vars, uses
/// `kill_on_drop(true)`, and bounds all stdout/stderr reads and waits.
pub(crate) async fn execute_stdio_action(
    program: &str,
    args: &[String],
    protocol_version: Option<&str>,
    action: McpAction,
) -> McpCallResult {
    let started = StdInstant::now();
    let action_name = action.as_str().to_string();
    let requested_version = protocol_version
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION)
        .to_string();

    if matches!(action, McpAction::DiagnoseOAuth) {
        return McpCallResult::failure(
            action_name,
            None,
            Some(requested_version),
            None,
            "OAuth diagnostics require an HTTP or HTTPS target URL".to_string(),
            started,
        );
    }

    let deadline = Instant::now() + Duration::from_millis(REQUEST_TIMEOUT_MS);
    let mut cmd = Command::new(program);
    crate::child_io::strip_wiretap_env_tokio(&mut cmd);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            return McpCallResult::failure(
                action_name,
                None,
                Some(requested_version),
                None,
                format!("spawn stdio MCP server {program:?}: {error}"),
                started,
            );
        }
    };

    let outcome = run_stdio_session(&mut child, requested_version.clone(), action, deadline).await;
    let _ = child.start_kill();
    let _ = timeout(Duration::from_secs(2), child.wait()).await;

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    match outcome {
        Ok((negotiated, result)) => {
            let rpc_err = result.get("error").map(ToString::to_string);
            McpCallResult {
                ok: rpc_err.is_none(),
                status: None,
                protocol_version: Some(negotiated),
                session_id: None,
                action: action_name,
                result,
                diagnostics: None,
                elapsed_ms,
                error: rpc_err,
            }
        }
        Err(error) => McpCallResult {
            ok: false,
            status: None,
            protocol_version: Some(requested_version),
            session_id: None,
            action: action_name,
            result: Value::Null,
            diagnostics: None,
            elapsed_ms,
            error: Some(error),
        },
    }
}

struct StdioPipes {
    stdin: tokio::process::ChildStdin,
    reader: BufReader<tokio::process::ChildStdout>,
    _stderr_drain: ConnDriver,
    next_id: u64,
}

impl StdioPipes {
    fn open(child: &mut tokio::process::Child) -> Result<Self, String> {
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "stdio child stdin unavailable".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "stdio child stdout unavailable".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "stdio child stderr unavailable".to_string())?;
        let _stderr_drain = ConnDriver(tokio::spawn(async move {
            let _ = crate::child_io::read_bounded_pipe(stderr, MAX_STDERR_BYTES).await;
        }));
        Ok(Self {
            stdin,
            reader: BufReader::new(stdout),
            _stderr_drain,
            next_id: 1,
        })
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }
}

async fn run_stdio_session(
    child: &mut tokio::process::Child,
    mut protocol_version: String,
    action: McpAction,
    deadline: Instant,
) -> Result<(String, Value), String> {
    let mut pipes = StdioPipes::open(child)?;
    let init_id = pipes.alloc_id();
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": init_id,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": {
                "name": "genesis-wiretap",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    });
    let init_resp = stdio_rpc_call(
        &mut pipes.stdin,
        &mut pipes.reader,
        &init_req,
        init_id,
        deadline,
    )
    .await?;
    if let Some(err) = init_resp.get("error") {
        return Err(format!("stdio initialize failed: {err}"));
    }
    if let Some(ver) = init_resp
        .pointer("/result/protocolVersion")
        .and_then(Value::as_str)
        && !ver.is_empty()
    {
        protocol_version = ver.to_string();
    }
    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    });
    write_stdio_json(&mut pipes.stdin, &initialized, deadline).await?;

    if matches!(action, McpAction::Inspect) {
        return run_stdio_inspect(&mut pipes, protocol_version, &init_resp, deadline).await;
    }

    let (method, params) = action_to_rpc(&action)?;
    let call_id = pipes.alloc_id();
    let frame = json!({
        "jsonrpc": "2.0",
        "id": call_id,
        "method": method,
        "params": params,
    });
    let resp = stdio_rpc_call(
        &mut pipes.stdin,
        &mut pipes.reader,
        &frame,
        call_id,
        deadline,
    )
    .await?;
    Ok((protocol_version, resp))
}

async fn run_stdio_inspect(
    pipes: &mut StdioPipes,
    protocol_version: String,
    init_resp: &Value,
    deadline: Instant,
) -> Result<(String, Value), String> {
    let tools = stdio_list_optional(
        &mut pipes.stdin,
        &mut pipes.reader,
        &mut pipes.next_id,
        "tools/list",
        "tools",
        deadline,
    )
    .await?;
    let resources = stdio_list_optional(
        &mut pipes.stdin,
        &mut pipes.reader,
        &mut pipes.next_id,
        "resources/list",
        "resources",
        deadline,
    )
    .await?;
    let prompts = stdio_list_optional(
        &mut pipes.stdin,
        &mut pipes.reader,
        &mut pipes.next_id,
        "prompts/list",
        "prompts",
        deadline,
    )
    .await?;
    let init_result = init_resp.get("result").cloned().unwrap_or(Value::Null);
    Ok((
        protocol_version.clone(),
        json!({
            "protocolVersion": protocol_version,
            "serverInfo": init_result.get("serverInfo").cloned().unwrap_or(Value::Null),
            "capabilities": init_result.get("capabilities").cloned().unwrap_or(Value::Null),
            "sessionId": Value::Null,
            "tools": tools,
            "resources": resources,
            "prompts": prompts,
        }),
    ))
}

async fn stdio_list_optional(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut BufReader<tokio::process::ChildStdout>,
    next_id: &mut u64,
    method: &str,
    key: &str,
    deadline: Instant,
) -> Result<Value, String> {
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    let frame = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": {},
    });
    let resp = stdio_rpc_call(stdin, reader, &frame, id, deadline).await?;
    if let Some(err) = resp.get("error") {
        if err.get("code").and_then(Value::as_i64) == Some(-32601) {
            return Ok(Value::Array(Vec::new()));
        }
        return Err(format!("{method} failed: {err}"));
    }
    Ok(resp
        .get("result")
        .and_then(|r| r.get(key))
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new())))
}

async fn write_stdio_json(
    stdin: &mut tokio::process::ChildStdin,
    frame: &Value,
    deadline: Instant,
) -> Result<(), String> {
    let mut line =
        serde_json::to_vec(frame).map_err(|error| format!("encode stdio JSON-RPC: {error}"))?;
    line.push(b'\n');
    timeout_at(deadline, stdin.write_all(&line))
        .await
        .map_err(|elapsed| format!("stdio write timed out ({elapsed})"))?
        .map_err(|error| format!("stdio write failed: {error}"))?;
    timeout_at(deadline, stdin.flush())
        .await
        .map_err(|elapsed| format!("stdio flush timed out ({elapsed})"))?
        .map_err(|error| format!("stdio flush failed: {error}"))?;
    Ok(())
}

async fn stdio_rpc_call(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut BufReader<tokio::process::ChildStdout>,
    frame: &Value,
    expected_id: u64,
    deadline: Instant,
) -> Result<Value, String> {
    write_stdio_json(stdin, frame, deadline).await?;
    for _ in 0..MAX_MCP_STDIO_LINES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("stdio MCP response timed out".to_string());
        }
        let line = read_bounded_line(
            reader,
            MAX_MCP_RESPONSE_BYTES,
            LineOverflowPolicy::FailFast,
            Some(remaining),
        )
        .await
        .map_err(|error| format!("read stdio MCP response: {error}"))?;
        match line {
            BoundedLine::Eof => return Err("stdio MCP server exited before replying".to_string()),
            BoundedLine::Oversized { .. } => {
                return Err(format!(
                    "stdio MCP response exceeded {MAX_MCP_RESPONSE_BYTES} byte limit"
                ));
            }
            BoundedLine::Line { data, .. } => {
                let text = std::str::from_utf8(&data)
                    .map_err(|error| format!("stdio MCP line is not UTF-8: {error}"))?;
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                if value.get("id").and_then(Value::as_u64) == Some(expected_id) {
                    return Ok(value);
                }
            }
        }
    }
    Err(format!(
        "stdio MCP server exceeded {MAX_MCP_STDIO_LINES} lines without matching response id"
    ))
}
