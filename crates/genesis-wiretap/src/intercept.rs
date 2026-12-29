//! TLS-intercepting and plain-HTTP forward proxy for zero-config API capture.
//!
//! Unlike `proxy` (a reverse proxy), this is a forward proxy: a spawned
//! harness is pointed at it with `HTTPS_PROXY`/`HTTP_PROXY` plus the session
//! CA in its trust environment (see `docs/TLS-INTERCEPT-DESIGN-2026-08-19.md`).
//! For `CONNECT` tunnels it terminates the harness's TLS with a leaf minted by
//! the session CA, re-originates TLS to the real upstream, and logs each
//! decrypted exchange as the shared `WireEvent` schema. When
//! [`InterceptOptions::allow_plain_http`] is enabled (the default), it also
//! forwards absolute-URI `http://` requests over plain TCP through the same
//! logging and relay pipeline. The listener is loopback-only; remote operators
//! must use an authenticated tunnel.
//!
//! Leaf configs advertise `h2` and `http/1.1` over ALPN when HTTP/2
//! interception is enabled (the default), dispatching `h2` tunnels through
//! multiplexed HTTP/2 MITM (including gRPC trailers) and `http/1.1` tunnels
//! through the HTTP/1.1 and WebSocket relay. A client that insists on a
//! pinned certificate cannot be intercepted and is noted, not silently
//! dropped.

mod budget;
mod connect;
mod forward;
mod h2;
mod http;
mod relay;
mod tap;
#[cfg(test)]
mod tests;
mod ws;

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::capture::LosslessLog;
use crate::contracts::MAX_CONCURRENCY;
use crate::log::WireLog;
use crate::tls_ca::SessionCa;

pub use budget::{
    CaptureByteBudget, CaptureReservation, MAX_INFLIGHT_CAPTURE_BYTES, SseFrameBuffer,
};

use budget::InterceptBudget;
use connect::{BoxedIo, UpstreamClient};
use forward::ForwardOutcome;
use http::{
    CONNECT_TIMEOUT, HttpVersion, IDLE_TIMEOUT, MAX_HEAD_BYTES, RequestBodyFraming, RequestHead,
    normalize_target, parse_authority_host_port, parse_header_line, parse_request_line_any_version,
    read_line_bounded,
};
use relay::{capture_error, check_logs, note, write_simple_response};
use tap::TappedIo;

/// Configuration for the intercept forward proxy listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterceptOptions {
    /// Whether non-`CONNECT` plain-HTTP absolute-URI requests are forwarded.
    pub allow_plain_http: bool,
}

impl Default for InterceptOptions {
    fn default() -> Self {
        Self {
            allow_plain_http: true,
        }
    }
}

/// Extended configuration for the intercept forward proxy listener.
#[derive(Clone)]
pub struct InterceptConfig {
    /// Whether non-`CONNECT` plain-HTTP absolute-URI requests are forwarded.
    pub allow_plain_http: bool,
    /// Whether TLS `CONNECT` tunnels advertise HTTP/2 (`h2`) over ALPN.
    pub allow_http2: bool,
    /// Optional declarative rewrite/mock/fault rule engine (`--rules`).
    pub rules: Option<Arc<crate::rules::RuleEngine>>,
    /// Optional passive LLM provider stream tap sink (`--stream-log`).
    pub stream_tap: Option<Arc<crate::provider_streams::StreamTapSink>>,
}

impl Default for InterceptConfig {
    fn default() -> Self {
        Self {
            allow_plain_http: true,
            allow_http2: true,
            rules: None,
            stream_tap: None,
        }
    }
}

impl From<InterceptOptions> for InterceptConfig {
    fn from(options: InterceptOptions) -> Self {
        Self {
            allow_plain_http: options.allow_plain_http,
            allow_http2: true,
            rules: None,
            stream_tap: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ConnectAuthority {
    certificate_host: String,
    url_authority: String,
    port: u16,
}

impl ConnectAuthority {
    fn parse(target: &str) -> Result<Self, String> {
        let (certificate_host, url_authority, port) =
            parse_authority_host_port(target, 443, "CONNECT")?;
        Ok(Self {
            certificate_host,
            url_authority,
            port,
        })
    }

    fn url(&self, target: &str) -> String {
        format!("https://{}{}", self.url_authority, normalize_target(target))
    }

    fn proxy_connect_authority(&self) -> String {
        if self.certificate_host.contains(':') {
            format!("[{}]:{}", self.certificate_host, self.port)
        } else {
            format!("{}:{}", self.certificate_host, self.port)
        }
    }
}

async fn connect_upstream(
    authority: &ConnectAuthority,
    client: &UpstreamClient,
    deadline: Duration,
) -> Result<TappedIo<BoxedIo>, String> {
    connect::connect_upstream_tls(authority, client, deadline).await
}

async fn forward_request(
    reader: BufReader<BoxedIo>,
    authority: &ConnectAuthority,
    head: &RequestHead,
    client: &UpstreamClient,
    framing: RequestBodyFraming,
    capture_limit: usize,
    budget: &InterceptBudget,
) -> ForwardOutcome {
    forward::forward_request_impl(
        reader,
        authority,
        head,
        client,
        framing,
        capture_limit,
        budget,
    )
    .await
}

/// Serve the intercept forward proxy until the listener closes.
pub async fn serve(
    listener: TcpListener,
    log: Arc<WireLog>,
    ca: Arc<SessionCa>,
    lossless: Option<Arc<LosslessLog>>,
) -> Result<(), String> {
    serve_with_options_and_shutdown(
        listener,
        log,
        ca,
        lossless,
        InterceptOptions::default(),
        std::future::pending(),
    )
    .await
}

/// Serve the intercept forward proxy until `shutdown` resolves or capture health fails,
/// draining active connections and flushing both wire and lossless logs before returning.
pub async fn serve_with_shutdown<F>(
    listener: TcpListener,
    log: Arc<WireLog>,
    ca: Arc<SessionCa>,
    lossless: Option<Arc<LosslessLog>>,
    shutdown: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send,
{
    serve_with_options_and_shutdown(
        listener,
        log,
        ca,
        lossless,
        InterceptOptions::default(),
        shutdown,
    )
    .await
}

/// Serve the intercept forward proxy with explicit [`InterceptOptions`] until the listener closes.
pub async fn serve_with_options(
    listener: TcpListener,
    log: Arc<WireLog>,
    ca: Arc<SessionCa>,
    lossless: Option<Arc<LosslessLog>>,
    options: InterceptOptions,
) -> Result<(), String> {
    serve_with_options_and_shutdown(listener, log, ca, lossless, options, std::future::pending())
        .await
}

/// Serve the intercept forward proxy with explicit [`InterceptOptions`] until `shutdown` resolves
/// or capture health fails, draining active connections and flushing both logs before returning.
pub async fn serve_with_options_and_shutdown<F>(
    listener: TcpListener,
    log: Arc<WireLog>,
    ca: Arc<SessionCa>,
    lossless: Option<Arc<LosslessLog>>,
    options: InterceptOptions,
    shutdown: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send,
{
    serve_with_config_and_shutdown(
        listener,
        log,
        ca,
        lossless,
        InterceptConfig::from(options),
        shutdown,
    )
    .await
}

/// Serve the intercept forward proxy with explicit [`InterceptConfig`] until `shutdown` resolves
/// or capture health fails, draining active connections and flushing both logs before returning.
pub async fn serve_with_config_and_shutdown<F>(
    listener: TcpListener,
    log: Arc<WireLog>,
    ca: Arc<SessionCa>,
    lossless: Option<Arc<LosslessLog>>,
    config: InterceptConfig,
    shutdown: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send,
{
    let client = UpstreamClient::production()?;
    serve_with_timeouts_and_shutdown(
        listener,
        log,
        ca,
        lossless,
        client,
        InterceptBudget::new(CONNECT_TIMEOUT, IDLE_TIMEOUT),
        config,
        shutdown,
    )
    .await
}

#[cfg(test)]
async fn serve_with_timeouts(
    listener: TcpListener,
    log: Arc<WireLog>,
    ca: Arc<SessionCa>,
    lossless: Option<Arc<LosslessLog>>,
    client: UpstreamClient,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> Result<(), String> {
    serve_with_timeouts_and_shutdown(
        listener,
        log,
        ca,
        lossless,
        client,
        InterceptBudget::new(connect_timeout, idle_timeout),
        InterceptConfig::default(),
        std::future::pending(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_with_timeouts_and_shutdown<F>(
    listener: TcpListener,
    log: Arc<WireLog>,
    ca: Arc<SessionCa>,
    lossless: Option<Arc<LosslessLog>>,
    client: UpstreamClient,
    budget: InterceptBudget,
    config: InterceptConfig,
    shutdown: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send,
{
    // Drain the bounded set before reporting a fatal capture error.
    let mut connections = JoinSet::<Result<(), String>>::new();
    let mut health = check_logs(&log, lossless.as_deref());
    tokio::pin!(shutdown);
    while health.is_ok() {
        let outcome = tokio::select! {
            () = &mut shutdown => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => note(&log, format!("[intercept] connection error: {error}")),
                Err(error) => Err(format!("intercept task: {error}")),
            },
            accepted = listener.accept(), if connections.len() < MAX_CONCURRENCY => match accepted {
                Ok((socket, _)) => {
                    connections.spawn(handle_conn(
                        socket,
                        log.clone(),
                        ca.clone(),
                        client.clone(),
                        lossless.clone(),
                        budget.clone(),
                        config.clone(),
                    ));
                    Ok(())
                }
                Err(error) => note(&log, format!("[intercept] accept failed: {error}")),
            },
        };
        health = outcome.and_then(|()| check_logs(&log, lossless.as_deref()));
    }
    connections.shutdown().await;
    let flush_wire = log.flush_barrier().map_err(capture_error);
    let flush_lossless = lossless
        .as_deref()
        .map_or(Ok(()), |ll| ll.flush_barrier().map_err(capture_error));
    let flush_stream_tap = config.stream_tap.as_deref().map_or(
        Ok(()),
        crate::provider_streams::StreamTapSink::flush_barrier,
    );
    let final_health = check_logs(&log, lossless.as_deref());
    health
        .and(flush_wire)
        .and(flush_lossless)
        .and(flush_stream_tap)
        .and(final_health)
}

enum FirstRequest {
    Done,
    Degraded,
    Tls(ConnectAuthority, BoxedIo, connect::AlpnProtocol),
    PlainHttp {
        reader: BufReader<BoxedIo>,
        method: String,
        target: String,
        version: HttpVersion,
        first_line_len: usize,
    },
}

async fn handle_conn(
    socket: TcpStream,
    log: Arc<WireLog>,
    ca: Arc<SessionCa>,
    client: UpstreamClient,
    lossless: Option<Arc<LosslessLog>>,
    budget: InterceptBudget,
    config: InterceptConfig,
) -> Result<(), String> {
    let connect_timeout = budget.connect_timeout;
    let mut reader: BufReader<BoxedIo> = BufReader::new(Box::new(socket));
    let mut request_line = String::new();
    // Bound the initial request line plus any CONNECT header drain and TLS
    // handshake as one phase.
    let pre_tls = async {
        let first_line_len =
            read_line_bounded(&mut reader, &mut request_line, MAX_HEAD_BYTES).await?;
        if first_line_len == 0 {
            return Ok::<FirstRequest, String>(FirstRequest::Done);
        }
        let (method, target, version) = parse_request_line_any_version(&request_line)?;
        if !method.eq_ignore_ascii_case("CONNECT") {
            if !config.allow_plain_http {
                let safe_target = http::redact_target_for_log(&target);
                note(
                    &log,
                    format!(
                        "[intercept] non-CONNECT request {method} {safe_target} ignored (forward-proxy plaintext HTTP disabled; use `proxy` for plaintext)"
                    ),
                )?;
                log.flush_barrier().map_err(capture_error)?;
                write_simple_response(
                    &mut reader,
                    405,
                    "Method Not Allowed: forward-proxy plaintext HTTP is disabled",
                    true,
                )
                .await?;
                return Ok(FirstRequest::Done);
            }
            return Ok(FirstRequest::PlainHttp {
                reader,
                method,
                target,
                version,
                first_line_len,
            });
        }
        if version != HttpVersion::Http11 {
            return Err("malformed HTTP/1.1 request line".to_string());
        }
        // Drain the remaining CONNECT headers.
        let mut total = first_line_len;
        loop {
            let mut header = String::new();
            let n = read_line_bounded(&mut reader, &mut header, MAX_HEAD_BYTES).await?;
            total = total
                .checked_add(n)
                .ok_or_else(|| "CONNECT head length overflow".to_string())?;
            if total > MAX_HEAD_BYTES {
                return Err("CONNECT head exceeds bound".to_string());
            }
            if header == "\r\n" {
                break;
            }
            if n == 0 {
                return Err("unexpected EOF in CONNECT headers".to_string());
            }
            parse_header_line(&header)?;
        }
        let authority = ConnectAuthority::parse(&target)?;
        let tls_config = ca
            .server_config_for_alpn(&authority.certificate_host, config.allow_http2)
            .map_err(|error| {
                format!(
                    "cannot mint leaf for {}: {error}",
                    authority.certificate_host
                )
            })?;
        let mut socket = reader.into_inner();
        socket
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let acceptor = TlsAcceptor::from(tls_config);
        match acceptor.accept(socket).await {
            Ok(tls) => {
                let protocol = match tls.get_ref().1.alpn_protocol() {
                    Some(b"h2") if config.allow_http2 => connect::AlpnProtocol::Http2,
                    _ => connect::AlpnProtocol::Http1,
                };
                Ok(FirstRequest::Tls(authority, Box::new(tls), protocol))
            }
            Err(error) => {
                // A client that rejects our leaf is almost certainly pinning.
                note(
                    &log,
                    format!(
                        "[intercept] {}: client rejected the session leaf (likely certificate pinning) — capture this client at the stdio/MCP boundary instead: {error}",
                        authority.certificate_host
                    ),
                )?;
                Ok(FirstRequest::Degraded)
            }
        }
    };
    match timeout(connect_timeout, pre_tls).await {
        Ok(Ok(FirstRequest::Tls(authority, tls, connect::AlpnProtocol::Http2))) => {
            h2::serve_h2_connection(
                tls,
                &authority,
                &log,
                &client,
                lossless.as_ref(),
                &budget,
                config.rules.as_ref(),
                config.stream_tap.as_ref(),
            )
            .await
        }
        Ok(Ok(FirstRequest::Tls(authority, tls, connect::AlpnProtocol::Http1))) => {
            forward::serve_tls_requests_boxed(
                tls,
                &authority,
                &log,
                &client,
                lossless.as_deref(),
                &budget,
                config.rules.as_deref(),
                config.stream_tap.as_ref(),
            )
            .await
        }
        Ok(Ok(FirstRequest::PlainHttp {
            reader,
            method,
            target,
            version,
            first_line_len,
        })) => {
            forward::serve_plain_http_requests_boxed(
                reader,
                forward::FirstPlainRequest {
                    method,
                    target,
                    version,
                    line_len: first_line_len,
                },
                &log,
                lossless.as_deref(),
                &budget,
                config.rules.as_deref(),
                config.stream_tap.as_ref(),
            )
            .await
        }
        Ok(Ok(FirstRequest::Done | FirstRequest::Degraded)) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(elapsed) => note(
            &log,
            format!(
                "[intercept] pre-TLS phase timed out after {} ms ({elapsed})",
                connect_timeout.as_millis()
            ),
        ),
    }
}
