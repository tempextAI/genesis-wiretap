//! Upstream TCP, proxy tunnel, and TLS transport setup for intercept exchanges.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use hyper_util::client::proxy::matcher::{Intercept, Matcher};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use super::ConnectAuthority;
use super::http::MAX_HEAD_BYTES;
use super::tap::TappedIo;

pub(super) trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

// genesis-analyzer: ignore[boxed-error] reason="I/O trait object, not an error type" issue="genesis-analyzer#145"
pub(super) type BoxedIo = Box<dyn AsyncIo>;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AlpnProtocol {
    Http1,
    Http2,
}

#[derive(Clone)]
pub(super) struct UpstreamClient {
    pub(super) tls: Arc<ClientConfig>,
    pub(super) tls_h2: Arc<ClientConfig>,
    pub(super) proxy: Arc<Matcher>,
}

fn build_tls_client_config(
    roots: Arc<RootCertStore>,
    allow_h2: bool,
) -> Result<Arc<ClientConfig>, String> {
    let mut tls = ClientConfig::builder_with_provider(crate::tls_ca::tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS versions: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = if allow_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(Arc::new(tls))
}

impl UpstreamClient {
    pub(super) fn production() -> Result<Self, String> {
        let roots = Arc::new(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ));
        Ok(Self {
            tls: build_tls_client_config(Arc::clone(&roots), false)?,
            tls_h2: build_tls_client_config(roots, true)?,
            proxy: Arc::new(Matcher::from_env()),
        })
    }

    #[cfg(test)]
    pub(super) fn with_roots(roots: RootCertStore) -> Result<Self, String> {
        let roots = Arc::new(roots);
        Ok(Self {
            tls: build_tls_client_config(Arc::clone(&roots), false)?,
            tls_h2: build_tls_client_config(roots, true)?,
            proxy: Arc::new(Matcher::builder().build()),
        })
    }
}

pub(super) fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(address.into()));
    }
    ServerName::try_from(host.to_string())
        .map_err(|error| format!("invalid upstream DNS name: {error}"))
}

fn uri_host_port(uri: &hyper::Uri) -> Result<(String, u16), String> {
    let host = uri
        .host()
        .ok_or_else(|| "proxy URI has no host".to_string())?;
    let port = uri.port_u16().unwrap_or_else(|| {
        if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        }
    });
    Ok((host.to_string(), port))
}

struct ProxyTarget {
    host: String,
    port: u16,
    tls: bool,
    connect_request: Vec<u8>,
}

fn prepare_proxy_target(
    authority: &ConnectAuthority,
    proxy: &Intercept,
) -> Result<ProxyTarget, String> {
    let proxy_uri = proxy.uri();
    let scheme = proxy_uri.scheme_str().unwrap_or_default();
    if !matches!(scheme, "http" | "https") {
        return Err("configured upstream proxy scheme is unsupported".to_string());
    }
    let (host, port) = uri_host_port(proxy_uri)?;
    let connect_authority = authority.proxy_connect_authority();
    let mut request =
        format!("CONNECT {connect_authority} HTTP/1.1\r\nHost: {connect_authority}\r\n");
    if let Some(auth) = proxy.basic_auth() {
        let auth = auth
            .to_str()
            .map_err(|error| format!("proxy authorization is invalid: {error}"))?;
        request.push_str("Proxy-Authorization: ");
        request.push_str(auth);
        request.push_str("\r\n");
    }
    request.push_str("Connection: keep-alive\r\n\r\n");
    Ok(ProxyTarget {
        host,
        port,
        tls: scheme == "https",
        connect_request: request.into_bytes(),
    })
}

async fn open_proxy_transport(
    target: &ProxyTarget,
    client: &UpstreamClient,
    end: tokio::time::Instant,
) -> Result<BufReader<BoxedIo>, String> {
    let tcp = timeout_at(end, TcpStream::connect((target.host.as_str(), target.port)))
        .await
        .map_err(|elapsed| format!("proxy TCP connect timeout: {elapsed}"))?
        .map_err(|error| format!("proxy TCP connect: {error}"))?;
    let transport: BoxedIo = if target.tls {
        let tls = timeout_at(
            end,
            TlsConnector::from(client.tls.clone()).connect(server_name(&target.host)?, tcp),
        )
        .await
        .map_err(|elapsed| format!("proxy TLS handshake timeout: {elapsed}"))?
        .map_err(|error| format!("proxy TLS handshake: {error}"))?;
        Box::new(tls)
    } else {
        Box::new(tcp)
    };
    Ok(BufReader::new(transport))
}

async fn read_proxy_connect_head(
    transport: &mut BufReader<BoxedIo>,
    end: tokio::time::Instant,
) -> Result<Vec<u8>, String> {
    let mut head = Vec::new();
    loop {
        let prev_len = head.len();
        let remaining = MAX_HEAD_BYTES.saturating_sub(prev_len);
        let (chunk_len, take) = {
            let chunk = timeout_at(end, transport.fill_buf())
                .await
                .map_err(|elapsed| format!("proxy CONNECT response timeout: {elapsed}"))?
                .map_err(|error| format!("proxy CONNECT read: {error}"))?;
            if chunk.is_empty() {
                return Err("proxy closed before CONNECT response".to_string());
            }
            let take = chunk.len().min(remaining);
            head.extend_from_slice(&chunk[..take]);
            (chunk.len(), take)
        };
        let search_from = prev_len.saturating_sub(3);
        if let Some(rel) = head[search_from..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let head_end = search_from + rel + 4;
            let consume_len = head_end - prev_len;
            head.truncate(head_end);
            transport.consume(consume_len);
            return Ok(head);
        }
        if take < chunk_len {
            return Err("proxy CONNECT response exceeds 64 KiB".to_string());
        }
        transport.consume(take);
    }
}

fn parse_proxy_connect_response(head: &[u8]) -> Result<(), String> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut headers);
    match response
        .parse(head)
        .map_err(|error| format!("malformed proxy CONNECT response: {error}"))?
    {
        httparse::Status::Complete(_) if response.code == Some(200) => Ok(()),
        httparse::Status::Complete(_) => Err("proxy CONNECT was rejected".to_string()),
        httparse::Status::Partial => Err("incomplete proxy CONNECT response".to_string()),
    }
}

pub(super) async fn connect_proxy_tunnel(
    authority: &ConnectAuthority,
    proxy: &Intercept,
    client: &UpstreamClient,
    deadline: Duration,
) -> Result<BoxedIo, String> {
    let target = prepare_proxy_target(authority, proxy)?;
    let end = tokio::time::Instant::now() + deadline;
    let mut transport = open_proxy_transport(&target, client, end).await?;
    timeout_at(end, transport.write_all(&target.connect_request))
        .await
        .map_err(|elapsed| format!("proxy CONNECT write timeout: {elapsed}"))?
        .map_err(|error| format!("proxy CONNECT write: {error}"))?;
    timeout_at(end, transport.flush())
        .await
        .map_err(|elapsed| format!("proxy CONNECT flush timeout: {elapsed}"))?
        .map_err(|error| format!("proxy CONNECT flush: {error}"))?;
    let head = read_proxy_connect_head(&mut transport, end).await?;
    parse_proxy_connect_response(&head)?;
    Ok(Box::new(transport))
}

async fn open_upstream_transport(
    authority: &ConnectAuthority,
    client: &UpstreamClient,
    deadline: Duration,
) -> Result<BoxedIo, String> {
    let target: hyper::Uri = authority
        .url("/")
        .parse()
        .map_err(|error| format!("cannot form upstream URI: {error}"))?;
    match client.proxy.intercept(&target) {
        Some(proxy) => connect_proxy_tunnel(authority, &proxy, client, deadline).await,
        None => {
            let tcp = timeout(
                deadline,
                TcpStream::connect((authority.certificate_host.as_str(), authority.port)),
            )
            .await
            .map_err(|elapsed| format!("upstream DNS/TCP timeout: {elapsed}"))?
            .map_err(|error| format!("upstream DNS/TCP: {error}"))?;
            Ok(Box::new(tcp) as BoxedIo)
        }
    }
}

pub(super) async fn connect_upstream_tls(
    authority: &ConnectAuthority,
    client: &UpstreamClient,
    deadline: Duration,
) -> Result<TappedIo<BoxedIo>, String> {
    let (tls, _protocol) = connect_upstream_tls_alpn(authority, client, deadline, false).await?;
    Ok(TappedIo {
        inner: tls,
        tap: Arc::new(std::sync::Mutex::default()),
        done: AtomicBool::new(false),
    })
}

pub(super) async fn connect_upstream_tls_alpn(
    authority: &ConnectAuthority,
    client: &UpstreamClient,
    deadline: Duration,
    allow_h2: bool,
) -> Result<(BoxedIo, AlpnProtocol), String> {
    let transport = open_upstream_transport(authority, client, deadline).await?;
    let tls_config = if allow_h2 {
        client.tls_h2.clone()
    } else {
        client.tls.clone()
    };
    let tls = timeout(
        deadline,
        TlsConnector::from(tls_config)
            .connect(server_name(&authority.certificate_host)?, transport),
    )
    .await
    .map_err(|elapsed| format!("upstream TLS handshake timeout: {elapsed}"))?
    .map_err(|error| format!("upstream TLS handshake: {error}"))?;
    let protocol = match tls.get_ref().1.alpn_protocol() {
        Some(b"h2") if allow_h2 => AlpnProtocol::Http2,
        Some(b"http/1.1") | None => AlpnProtocol::Http1,
        Some(_) => return Err("upstream negotiated an unsupported ALPN protocol".to_string()),
    };
    Ok((Box::new(tls) as BoxedIo, protocol))
}

pub(super) async fn connect_upstream_tcp(
    host: &str,
    port: u16,
    deadline: Duration,
) -> Result<BoxedIo, String> {
    let tcp = timeout(deadline, TcpStream::connect((host, port)))
        .await
        .map_err(|elapsed| format!("upstream DNS/TCP timeout: {elapsed}"))?
        .map_err(|error| format!("upstream DNS/TCP: {error}"))?;
    Ok(Box::new(tcp) as BoxedIo)
}

pub(super) async fn connect_upstream_plain(
    host: &str,
    port: u16,
    deadline: Duration,
) -> Result<TappedIo<BoxedIo>, String> {
    let tcp = connect_upstream_tcp(host, port, deadline).await?;
    Ok(TappedIo {
        inner: tcp,
        tap: Arc::new(std::sync::Mutex::default()),
        done: AtomicBool::new(false),
    })
}
