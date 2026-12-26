//! Custom TCP, HTTP CONNECT proxy, rustls TLS (ALPN h2/http1.1), and bounded
//! connection pool for the Layer-A internal HTTP client.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version, header::HOST};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};

use super::url::ParsedUrl;
use super::{HttpBody, HttpError};

const MAX_ROOT_CERTS_PER_PEM: usize = 256;
const MAX_RESOLVED_ADDRS: usize = 16;
const MAX_PROXY_HEAD_BYTES: usize = 16 * 1024;
const MAX_PROXY_HEAD_READS: usize = 256;
const MAX_POOL_HOSTS: usize = 64;
const MAX_IDLE_H1_PER_HOST: usize = 8;
const MAX_POOL_POP_TRIES: usize = 8;
const IDLE_CONN_TTL: Duration = Duration::from_secs(30);

static DEFAULT_TLS_H2: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
static DEFAULT_TLS_H1: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();

/// Marker supertrait for boxed async TCP and TLS streams.
pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

/// Type-erased async TCP or TLS byte stream.
pub type BoxedStream = Box<dyn AsyncIo>;

/// Negotiated transport metadata for an established connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectMeta {
    /// True when TLS ALPN negotiated `"h2"`.
    pub negotiated_h2: bool,
    /// True when the transport is wrapped in TLS.
    pub is_tls: bool,
    /// True when the transport speaks directly to an HTTP forward proxy.
    pub is_proxied: bool,
}

impl ConnectMeta {
    /// Convert transport metadata into `hyper-util`'s [`Connected`] descriptor,
    /// setting `negotiated_h2()` when rustls negotiated `h2` ALPN.
    pub fn to_connected(self) -> Connected {
        let mut connected = Connected::new().proxy(self.is_proxied);
        if self.negotiated_h2 {
            connected = connected.negotiated_h2();
        }
        connected
    }
}

/// Hyper-compatible connected stream carrying negotiated ALPN metadata.
pub struct ConnectedStream {
    io: TokioIo<BoxedStream>,
    meta: ConnectMeta,
}

impl ConnectedStream {
    fn new(stream: BoxedStream, meta: ConnectMeta) -> Self {
        Self {
            io: TokioIo::new(stream),
            meta,
        }
    }

    /// Transport metadata negotiated during connect.
    pub fn meta(&self) -> ConnectMeta {
        self.meta
    }

    /// Consume the wrapper and yield the hyper IO adapter and metadata.
    pub(super) fn into_parts(self) -> (TokioIo<BoxedStream>, ConnectMeta) {
        (self.io, self.meta)
    }

    /// Consume the wrapper and yield the raw boxed Tokio stream.
    pub fn into_stream(self) -> BoxedStream {
        self.io.into_inner()
    }
}

impl Connection for ConnectedStream {
    fn connected(&self) -> Connected {
        self.meta.to_connected()
    }
}

/// Configuration for building a [`Connector`].
#[derive(Debug, Clone)]
pub struct ConnectorConfig {
    pub connect_timeout: Duration,
    pub allow_http2: bool,
    pub https_proxy: Option<ParsedUrl>,
    pub overrides: HashMap<String, SocketAddr>,
    pub extra_root_pems: Vec<Vec<u8>>,
}

/// Concrete TCP/TLS connector with static DNS overrides, optional HTTPS
/// `CONNECT` proxy tunneling, and `webpki-roots` plus extra root PEM trust.
#[derive(Clone)]
pub struct Connector {
    connect_timeout: Duration,
    allow_http2: bool,
    https_proxy: Option<ParsedUrl>,
    overrides: Arc<HashMap<String, SocketAddr>>,
    tls_config: Arc<rustls::ClientConfig>,
}

impl Connector {
    /// Construct a connector from validated configuration.
    pub fn new(config: ConnectorConfig) -> Result<Self, HttpError> {
        let tls_config = if config.extra_root_pems.is_empty() {
            cached_default_tls_config(config.allow_http2)?
        } else {
            build_tls_config(config.allow_http2, &config.extra_root_pems)?
        };
        Ok(Self {
            connect_timeout: config.connect_timeout,
            allow_http2: config.allow_http2,
            https_proxy: config.https_proxy,
            overrides: Arc::new(config.overrides),
            tls_config,
        })
    }

    /// True when ALPN offers HTTP/2 (`h2`).
    pub fn allow_http2(&self) -> bool {
        self.allow_http2
    }

    /// Open a TCP (or TLS over TCP / HTTPS `CONNECT` tunnel) stream to `parsed`.
    pub async fn connect_stream(&self, parsed: &ParsedUrl) -> Result<BoxedStream, HttpError> {
        let full_url = format!(
            "{}://{}{}",
            parsed.scheme, parsed.authority, parsed.path_and_query
        );
        self.connect_with_meta(parsed, &full_url)
            .await
            .map(ConnectedStream::into_stream)
    }

    /// Open a transport stream and return its negotiated ALPN metadata.
    pub(super) async fn connect_with_meta(
        &self,
        parsed: &ParsedUrl,
        full_url: &str,
    ) -> Result<ConnectedStream, HttpError> {
        match timeout(self.connect_timeout, self.connect_inner(parsed, full_url)).await {
            Ok(result) => result,
            Err(_elapsed) => Err(HttpError::Timeout {
                url: full_url.to_string(),
            }),
        }
    }

    async fn connect_inner(
        &self,
        parsed: &ParsedUrl,
        full_url: &str,
    ) -> Result<ConnectedStream, HttpError> {
        if !parsed.is_https() {
            let tcp = self
                .connect_tcp(&parsed.host, parsed.port, full_url)
                .await?;
            return Ok(ConnectedStream::new(
                Box::new(tcp),
                ConnectMeta {
                    negotiated_h2: false,
                    is_tls: false,
                    is_proxied: false,
                },
            ));
        }

        let base_stream: BoxedStream = if let Some(proxy) = &self.https_proxy {
            let proxy_tcp = self.connect_tcp(&proxy.host, proxy.port, full_url).await?;
            open_connect_tunnel(proxy_tcp, parsed, full_url).await?
        } else {
            let tcp = self
                .connect_tcp(&parsed.host, parsed.port, full_url)
                .await?;
            Box::new(tcp)
        };

        let server_name =
            ServerName::try_from(parsed.host.clone()).map_err(|error| HttpError::Connect {
                url: full_url.to_string(),
                detail: format!("invalid TLS server name {:?}: {error}", parsed.host),
            })?;
        let tls_connector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tls_stream = tls_connector
            .connect(server_name, base_stream)
            .await
            .map_err(|error| HttpError::Connect {
                url: full_url.to_string(),
                detail: format!("TLS handshake failed: {error}"),
            })?;
        let (_, tls_state) = tls_stream.get_ref();
        let negotiated_h2 = self.allow_http2 && tls_state.alpn_protocol() == Some(b"h2".as_slice());
        Ok(ConnectedStream::new(
            Box::new(tls_stream),
            ConnectMeta {
                negotiated_h2,
                is_tls: true,
                is_proxied: false,
            },
        ))
    }

    async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        full_url: &str,
    ) -> Result<TcpStream, HttpError> {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(&override_addr) = self.overrides.get(&lower) {
            let target = if override_addr.port() == 0 {
                SocketAddr::new(override_addr.ip(), port)
            } else {
                override_addr
            };
            return dial_socket(target, full_url).await;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return dial_socket(SocketAddr::new(ip, port), full_url).await;
        }
        let resolved = tokio::net::lookup_host((host, port))
            .await
            .map_err(|error| HttpError::Connect {
                url: full_url.to_string(),
                detail: format!("DNS lookup failed: {error}"),
            })?;
        let mut last_error: Option<String> = None;
        for addr in resolved.take(MAX_RESOLVED_ADDRS) {
            match dial_socket(addr, full_url).await {
                Ok(stream) => return Ok(stream),
                Err(HttpError::Connect { detail, .. }) => last_error = Some(detail),
                Err(other) => return Err(other),
            }
        }
        Err(HttpError::Connect {
            url: full_url.to_string(),
            detail: last_error.unwrap_or_else(|| "DNS lookup returned no addresses".to_string()),
        })
    }
}

async fn dial_socket(addr: SocketAddr, full_url: &str) -> Result<TcpStream, HttpError> {
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|error| HttpError::Connect {
            url: full_url.to_string(),
            detail: error.to_string(),
        })?;
    stream
        .set_nodelay(true)
        .map_err(|error| HttpError::Connect {
            url: full_url.to_string(),
            detail: format!("set TCP_NODELAY: {error}"),
        })?;
    Ok(stream)
}

/// Stream wrapper preserving bytes read past a proxy `CONNECT` response head.
struct PrefixedStream {
    prefix: Bytes,
    inner: TcpStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            let chunk = self.prefix.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn open_connect_tunnel(
    mut stream: TcpStream,
    target: &ParsedUrl,
    full_url: &str,
) -> Result<BoxedStream, HttpError> {
    let authority = target.connect_authority();
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| HttpError::Connect {
            url: full_url.to_string(),
            detail: format!("write proxy CONNECT request: {error}"),
        })?;
    stream.flush().await.map_err(|error| HttpError::Connect {
        url: full_url.to_string(),
        detail: format!("flush proxy CONNECT request: {error}"),
    })?;

    let mut head = Vec::with_capacity(512);
    let mut buf = vec![0u8; 4096];
    for _ in 0..MAX_PROXY_HEAD_READS {
        let read = stream
            .read(&mut buf)
            .await
            .map_err(|error| HttpError::Connect {
                url: full_url.to_string(),
                detail: format!("read proxy CONNECT response: {error}"),
            })?;
        if read == 0 {
            return Err(HttpError::Connect {
                url: full_url.to_string(),
                detail: "proxy closed connection during CONNECT".to_string(),
            });
        }
        head.extend_from_slice(&buf[..read]);
        if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            if end + 4 > MAX_PROXY_HEAD_BYTES {
                return Err(HttpError::Connect {
                    url: full_url.to_string(),
                    detail: "proxy CONNECT response headers exceeded limit".to_string(),
                });
            }
            validate_connect_status(&head[..end], full_url)?;
            let trailing = &head[end + 4..];
            return if trailing.is_empty() {
                Ok(Box::new(stream))
            } else {
                Ok(Box::new(PrefixedStream {
                    prefix: Bytes::copy_from_slice(trailing),
                    inner: stream,
                }))
            };
        }
        if head.len() >= MAX_PROXY_HEAD_BYTES {
            return Err(HttpError::Connect {
                url: full_url.to_string(),
                detail: "proxy CONNECT response headers exceeded limit".to_string(),
            });
        }
    }
    Err(HttpError::Connect {
        url: full_url.to_string(),
        detail: "proxy CONNECT response did not terminate".to_string(),
    })
}

fn validate_connect_status(head: &[u8], full_url: &str) -> Result<(), HttpError> {
    let status_end = head
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap_or(head.len());
    let status_line = String::from_utf8_lossy(&head[..status_end]);
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    if !version.starts_with("HTTP/1.") || !(200..300).contains(&code) {
        return Err(HttpError::Connect {
            url: full_url.to_string(),
            detail: format!("proxy CONNECT rejected: {status_line}"),
        });
    }
    Ok(())
}

fn cached_default_tls_config(allow_http2: bool) -> Result<Arc<rustls::ClientConfig>, HttpError> {
    let slot = if allow_http2 {
        &DEFAULT_TLS_H2
    } else {
        &DEFAULT_TLS_H1
    };
    let result = slot.get_or_init(|| {
        build_tls_config(allow_http2, &[]).map_err(|error| error.detail().to_string())
    });
    match result {
        Ok(config) => Ok(Arc::clone(config)),
        Err(detail) => Err(HttpError::TlsConfig(detail.clone())),
    }
}

fn build_tls_config(
    allow_http2: bool,
    extra_root_pems: &[Vec<u8>],
) -> Result<Arc<rustls::ClientConfig>, HttpError> {
    let mut root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for pem in extra_root_pems {
        add_pem_roots(&mut root_store, pem)?;
    }
    let mut config = rustls::ClientConfig::builder_with_provider(crate::security::tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| HttpError::TlsConfig(format!("TLS protocol versions: {error}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = if allow_http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(Arc::new(config))
}

fn add_pem_roots(root_store: &mut rustls::RootCertStore, pem: &[u8]) -> Result<(), HttpError> {
    let mut added = 0usize;
    let mut iter = CertificateDer::pem_slice_iter(pem);
    for _ in 0..MAX_ROOT_CERTS_PER_PEM {
        let Some(entry) = iter.next() else {
            break;
        };
        let cert = entry.map_err(|error| {
            HttpError::TlsConfig(format!("parse root PEM certificate: {error}"))
        })?;
        root_store
            .add(cert)
            .map_err(|error| HttpError::TlsConfig(format!("add root certificate: {error}")))?;
        added += 1;
    }
    if iter.next().is_some() {
        return Err(HttpError::TlsConfig(format!(
            "root PEM exceeds {MAX_ROOT_CERTS_PER_PEM} certificates"
        )));
    }
    if added == 0 {
        return Err(HttpError::TlsConfig(
            "root PEM contained no certificates".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    is_https: bool,
    host: String,
    port: u16,
}

impl PoolKey {
    fn from_url(parsed: &ParsedUrl) -> Self {
        Self {
            is_https: parsed.is_https(),
            host: parsed.host.clone(),
            port: parsed.port,
        }
    }
}

struct IdleH1 {
    sender: http1::SendRequest<HttpBody>,
    idle_since: Instant,
}

struct H2Slot {
    sender: http2::SendRequest<HttpBody>,
    last_used: Instant,
}

#[derive(Default)]
struct PoolState {
    h1_idle: HashMap<PoolKey, VecDeque<IdleH1>>,
    h2_active: HashMap<PoolKey, H2Slot>,
}

/// Bounded HTTP/1.1 keep-alive and HTTP/2 multiplexed connection pool.
#[derive(Default)]
pub(super) struct ConnPool {
    state: Mutex<PoolState>,
}

impl ConnPool {
    fn take_h2(&self, key: &PoolKey) -> Option<http2::SendRequest<HttpBody>> {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        let is_closed = state
            .h2_active
            .get(key)
            .is_some_and(|slot| slot.sender.is_closed());
        if is_closed {
            state.h2_active.remove(key);
            return None;
        }
        let slot = state.h2_active.get_mut(key)?;
        slot.last_used = Instant::now();
        Some(slot.sender.clone())
    }

    fn put_h2(&self, key: PoolKey, sender: http2::SendRequest<HttpBody>) {
        if sender.is_closed() {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.h2_active.retain(|_, slot| !slot.sender.is_closed());
        if !state.h2_active.contains_key(&key) && state.h2_active.len() >= MAX_POOL_HOSTS {
            if let Some(oldest) = state
                .h2_active
                .iter()
                .min_by_key(|(_, slot)| slot.last_used)
                .map(|(entry_key, _)| entry_key.clone())
            {
                state.h2_active.remove(&oldest);
            }
        }
        state.h2_active.insert(
            key,
            H2Slot {
                sender,
                last_used: Instant::now(),
            },
        );
    }

    fn evict_h2(&self, key: &PoolKey) {
        if let Ok(mut state) = self.state.lock() {
            state.h2_active.remove(key);
        }
    }

    fn take_h1(&self, key: &PoolKey) -> Option<http1::SendRequest<HttpBody>> {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        let mut found = None;
        if let Some(queue) = state.h1_idle.get_mut(key) {
            for _ in 0..MAX_IDLE_H1_PER_HOST {
                let Some(entry) = queue.pop_back() else {
                    break;
                };
                if entry.idle_since.elapsed() < IDLE_CONN_TTL && !entry.sender.is_closed() {
                    found = Some(entry.sender);
                    break;
                }
            }
            if queue.is_empty() {
                state.h1_idle.remove(key);
            }
        }
        found
    }

    fn put_h1(&self, key: PoolKey, sender: http1::SendRequest<HttpBody>) {
        if sender.is_closed() {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if !state.h1_idle.contains_key(&key) && state.h1_idle.len() >= MAX_POOL_HOSTS {
            if let Some(oldest) = state
                .h1_idle
                .iter()
                .min_by_key(|(_, queue)| {
                    queue
                        .back()
                        .map_or_else(Instant::now, |entry| entry.idle_since)
                })
                .map(|(entry_key, _)| entry_key.clone())
            {
                state.h1_idle.remove(&oldest);
            }
        }
        let queue = state.h1_idle.entry(key).or_default();
        queue.push_back(IdleH1 {
            sender,
            idle_since: Instant::now(),
        });
        if queue.len() > MAX_IDLE_H1_PER_HOST {
            queue.pop_front();
        }
    }
}

fn spawn_h1_return(pool: Weak<ConnPool>, key: PoolKey, mut sender: http1::SendRequest<HttpBody>) {
    tokio::spawn(async move {
        if sender.ready().await.is_ok()
            && !sender.is_closed()
            && let Some(pool) = pool.upgrade()
        {
            pool.put_h1(key, sender);
        }
    });
}

fn build_h1_request(
    method: Method,
    parsed: &ParsedUrl,
    mut headers: HeaderMap,
    body: HttpBody,
) -> Result<(Request<HttpBody>, bool), HttpError> {
    let added_default_host = if !headers.contains_key(HOST) {
        let value = HeaderValue::try_from(parsed.host_for_header())
            .map_err(|error| HttpError::InvalidHeader(format!("Host header: {error}")))?;
        headers.insert(HOST, value);
        true
    } else {
        false
    };
    let uri = parsed.origin_uri()?;
    let mut req = Request::new(body);
    *req.method_mut() = method;
    *req.uri_mut() = uri;
    *req.version_mut() = Version::HTTP_11;
    *req.headers_mut() = headers;
    Ok((req, added_default_host))
}

fn should_strip_h2_request_header(name: &http::header::HeaderName, value: &HeaderValue) -> bool {
    let raw = name.as_str();
    if raw.eq_ignore_ascii_case("host")
        || raw.eq_ignore_ascii_case("connection")
        || raw.eq_ignore_ascii_case("keep-alive")
        || raw.eq_ignore_ascii_case("proxy-connection")
        || raw.eq_ignore_ascii_case("transfer-encoding")
        || raw.eq_ignore_ascii_case("upgrade")
    {
        return true;
    }
    if raw.eq_ignore_ascii_case("te") {
        return !value
            .to_str()
            .is_ok_and(|text| text.trim().eq_ignore_ascii_case("trailers"));
    }
    false
}

fn build_h2_request(
    method: Method,
    parsed: &ParsedUrl,
    headers: HeaderMap,
    body: HttpBody,
) -> Result<Request<HttpBody>, HttpError> {
    let uri = parsed.to_uri()?;
    let mut cleaned = HeaderMap::with_capacity(headers.len());
    for (name, value) in &headers {
        if !should_strip_h2_request_header(name, value) {
            cleaned.append(name.clone(), value.clone());
        }
    }
    let mut req = Request::new(body);
    *req.method_mut() = method;
    *req.uri_mut() = uri;
    *req.version_mut() = Version::HTTP_2;
    *req.headers_mut() = cleaned;
    Ok(req)
}

/// Validated request components passed into the pooled transport dispatcher.
pub(super) struct DispatchRequest {
    pub method: Method,
    pub headers: HeaderMap,
    pub body: HttpBody,
}

/// Dispatch one HTTP request over a pooled or fresh HTTP/1.1 or HTTP/2 connection.
pub(super) async fn send_pooled(
    connector: &Connector,
    pool: &Arc<ConnPool>,
    parsed: &ParsedUrl,
    full_url: &str,
    mut dispatch: DispatchRequest,
) -> Result<Response<Incoming>, HttpError> {
    let key = PoolKey::from_url(parsed);

    if parsed.is_https()
        && connector.allow_http2()
        && let Some(mut h2_tx) = pool.take_h2(&key)
    {
        if h2_tx.ready().await.is_ok() {
            let req = build_h2_request(dispatch.method, parsed, dispatch.headers, dispatch.body)?;
            match h2_tx.try_send_request(req).await {
                Ok(response) => return Ok(response),
                Err(mut err) => {
                    if let Some(unsent) = err.take_message() {
                        pool.evict_h2(&key);
                        let (parts, recovered_body) = unsent.into_parts();
                        dispatch = DispatchRequest {
                            method: parts.method,
                            headers: parts.headers,
                            body: recovered_body,
                        };
                    } else {
                        return Err(HttpError::Request {
                            url: full_url.to_string(),
                            detail: err.into_error().to_string(),
                        });
                    }
                }
            }
        } else {
            pool.evict_h2(&key);
        }
    }

    for _ in 0..MAX_POOL_POP_TRIES {
        let Some(mut h1_tx) = pool.take_h1(&key) else {
            break;
        };
        if h1_tx.ready().await.is_err() {
            continue;
        }
        let (req, added_default_host) =
            build_h1_request(dispatch.method, parsed, dispatch.headers, dispatch.body)?;
        match h1_tx.try_send_request(req).await {
            Ok(response) => {
                if response.status() != StatusCode::SWITCHING_PROTOCOLS {
                    spawn_h1_return(Arc::downgrade(pool), key, h1_tx);
                }
                return Ok(response);
            }
            Err(mut err) => {
                if let Some(unsent) = err.take_message() {
                    let (mut parts, recovered_body) = unsent.into_parts();
                    if added_default_host {
                        parts.headers.remove(HOST);
                    }
                    dispatch = DispatchRequest {
                        method: parts.method,
                        headers: parts.headers,
                        body: recovered_body,
                    };
                    break;
                }
                return Err(HttpError::Request {
                    url: full_url.to_string(),
                    detail: err.into_error().to_string(),
                });
            }
        }
    }

    send_fresh(connector, pool, key, parsed, full_url, dispatch).await
}

async fn send_fresh(
    connector: &Connector,
    pool: &Arc<ConnPool>,
    key: PoolKey,
    parsed: &ParsedUrl,
    full_url: &str,
    dispatch: DispatchRequest,
) -> Result<Response<Incoming>, HttpError> {
    let connected = connector.connect_with_meta(parsed, full_url).await?;
    let (io, meta) = connected.into_parts();
    if meta.negotiated_h2 {
        let mut h2_builder = http2::Builder::new(TokioExecutor::new());
        h2_builder.timer(TokioTimer::new());
        let (mut h2_tx, conn) =
            h2_builder
                .handshake(io)
                .await
                .map_err(|error| HttpError::Connect {
                    url: full_url.to_string(),
                    detail: format!("HTTP/2 handshake failed: {error}"),
                })?;
        tokio::spawn(async move {
            // Connection failures surface on active SendRequest and Incoming handles.
            drop(conn.await);
        });
        h2_tx.ready().await.map_err(|error| HttpError::Connect {
            url: full_url.to_string(),
            detail: format!("HTTP/2 connection closed: {error}"),
        })?;
        pool.put_h2(key, h2_tx.clone());
        let req = build_h2_request(dispatch.method, parsed, dispatch.headers, dispatch.body)?;
        return h2_tx
            .send_request(req)
            .await
            .map_err(|error| HttpError::Request {
                url: full_url.to_string(),
                detail: error.to_string(),
            });
    }

    let (mut h1_tx, conn) =
        http1::Builder::new()
            .handshake(io)
            .await
            .map_err(|error| HttpError::Connect {
                url: full_url.to_string(),
                detail: format!("HTTP/1.1 handshake failed: {error}"),
            })?;
    tokio::spawn(async move {
        // Connection failures surface on active SendRequest and Incoming handles.
        drop(conn.with_upgrades().await);
    });
    h1_tx.ready().await.map_err(|error| HttpError::Connect {
        url: full_url.to_string(),
        detail: format!("HTTP/1.1 connection closed: {error}"),
    })?;
    let (req, _) = build_h1_request(dispatch.method, parsed, dispatch.headers, dispatch.body)?;
    let response = h1_tx
        .send_request(req)
        .await
        .map_err(|error| HttpError::Request {
            url: full_url.to_string(),
            detail: error.to_string(),
        })?;
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        spawn_h1_return(Arc::downgrade(pool), key, h1_tx);
    }
    Ok(response)
}
