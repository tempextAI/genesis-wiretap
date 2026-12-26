mod framing;
mod h2_ws;
mod persistence;
mod plain_http;
mod relay;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use hyper_util::client::proxy::matcher::Matcher;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::capture::LosslessLog;
use crate::contracts::MAX_CONCURRENCY;
use crate::log::{BODY_CAPTURE_LIMIT, WireLog};
use crate::tls_ca::SessionCa;

use super::connect::{UpstreamClient, connect_proxy_tunnel};
use super::forward::serve_tls_requests_with_timeout;
use super::http::{
    BODY_READ_CHUNK, BODY_STREAM_CHANNEL, BodyCapture, MAX_TRANSIT_BODY_BYTES, RequestBodyFraming,
    RequestHead, header_get, pump_request_body, read_request_head, request_body_framing,
};
use super::relay::{ResponseCapture, capture_error};
use super::tap::TappedResponseHead;
use super::*;

fn headers(entries: &[(&str, &str)]) -> Vec<(String, String)> {
    entries
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect()
}

fn tls_connector_for_ca(ca: &SessionCa) -> Result<TlsConnector, String> {
    let encoded: String = ca
        .ca_cert_pem()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| error.to_string())?;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(der))
        .map_err(|error| error.to_string())?;
    let mut config = ClientConfig::builder_with_provider(crate::tls_ca::tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS versions: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

fn upstream_client_for_ca(ca: &SessionCa) -> Result<UpstreamClient, String> {
    let encoded: String = ca
        .ca_cert_pem()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| error.to_string())?;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(der))
        .map_err(|error| error.to_string())?;
    UpstreamClient::with_roots(roots)
}

async fn collect_body_stream(
    mut receiver: mpsc::Receiver<Result<Vec<u8>, io::Error>>,
) -> Result<Vec<u8>, String> {
    const MAX_BODY_CHUNKS: usize = MAX_TRANSIT_BODY_BYTES;
    let mut body = Vec::new();
    for _ in 0..MAX_BODY_CHUNKS {
        let Some(item) = receiver.recv().await else {
            break;
        };
        body.extend_from_slice(&item.map_err(|error| error.to_string())?);
    }
    Ok(body)
}

async fn pump_and_collect<R: AsyncBufRead + Unpin + Send>(
    reader: R,
    framing: RequestBodyFraming,
    idle_timeout: Duration,
    capture_limit: usize,
) -> Result<(R, BodyCapture, Vec<u8>), String> {
    let (sender, receiver) = mpsc::channel(BODY_STREAM_CHANNEL);
    let pump = pump_request_body(reader, framing, sender, idle_timeout, capture_limit);
    let collect = collect_body_stream(receiver);
    let ((reader, capture), forwarded) = tokio::join!(pump, collect);
    Ok((reader, capture?, forwarded?))
}

async fn start_tls_upstream(
    bind: &str,
    certificate_host: &str,
    response: Vec<u8>,
) -> Result<
    (
        SocketAddr,
        UpstreamClient,
        oneshot::Receiver<Vec<u8>>,
        JoinHandle<Result<(), String>>,
    ),
    String,
> {
    start_tls_upstream_with(bind, certificate_host, |_| response).await
}

async fn start_tls_upstream_with(
    bind: &str,
    certificate_host: &str,
    respond: impl FnOnce(&RequestHead) -> Vec<u8> + Send + 'static,
) -> Result<
    (
        SocketAddr,
        UpstreamClient,
        oneshot::Receiver<Vec<u8>>,
        JoinHandle<Result<(), String>>,
    ),
    String,
> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let ca = SessionCa::generate()?;
    let server_config = ca.server_config_for(certificate_host)?;
    let client = upstream_client_for_ca(&ca)?;
    let (body_sender, body_receiver) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
        let tls = TlsAcceptor::from(server_config)
            .accept(socket)
            .await
            .map_err(|error| error.to_string())?;
        let mut reader = BufReader::new(tls);
        let head = read_request_head(&mut reader)
            .await?
            .ok_or_else(|| "upstream received no request".to_string())?;
        let response = respond(&head);
        let framing = request_body_framing(&head.headers)?;
        let (mut reader, _capture, body) = pump_and_collect(
            reader,
            framing,
            Duration::from_secs(2),
            MAX_TRANSIT_BODY_BYTES,
        )
        .await?;
        body_sender
            .send(body)
            .map_err(|_| "upstream body receiver closed".to_string())?;
        reader
            .write_all(&response)
            .await
            .map_err(|error| error.to_string())?;
        reader.shutdown().await.map_err(|error| error.to_string())
    });
    Ok((address, client, body_receiver, server))
}

async fn start_permit_test_upstream() -> Result<
    (
        SocketAddr,
        UpstreamClient,
        mpsc::Receiver<String>,
        JoinHandle<Result<(), String>>,
    ),
    String,
> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let ca = SessionCa::generate()?;
    let server_config = ca.server_config_for("localhost")?;
    let client = upstream_client_for_ca(&ca)?;
    let (accepted_sender, accepted_receiver) = mpsc::channel(MAX_CONCURRENCY + 1);
    let server = tokio::spawn(async move {
        const MAX_PERMIT_ACCEPTS: usize = MAX_CONCURRENCY + 8;
        for _ in 0..MAX_PERMIT_ACCEPTS {
            let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
            let server_config = server_config.clone();
            let accepted_sender = accepted_sender.clone();
            tokio::spawn(async move {
                let accepted = async {
                    let tls = TlsAcceptor::from(server_config)
                        .accept(socket)
                        .await
                        .map_err(|error| error.to_string())?;
                    let mut reader = BufReader::new(tls);
                    let head = read_request_head(&mut reader)
                        .await?
                        .ok_or_else(|| "upstream received no request".to_string())?;
                    accepted_sender
                        .send(head.method.clone())
                        .await
                        .map_err(|_| "permit-test receiver closed".to_string())?;
                    if head.method.eq_ignore_ascii_case("GET") {
                        reader
                            .write_all(
                                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                            )
                            .await
                            .map_err(|error| error.to_string())?;
                        return reader.shutdown().await.map_err(|error| error.to_string());
                    }
                    let framing = request_body_framing(&head.headers)?;
                    let (sender, mut receiver) = mpsc::channel(BODY_STREAM_CHANNEL);
                    let pump = pump_request_body(
                        reader,
                        framing,
                        sender,
                        Duration::from_secs(5),
                        BODY_CAPTURE_LIMIT,
                    );
                    let drain = async {
                        const MAX_DRAIN_CHUNKS: usize = 4096;
                        for _ in 0..MAX_DRAIN_CHUNKS {
                            if receiver.recv().await.is_none() {
                                break;
                            }
                        }
                    };
                    let _ = tokio::join!(pump, drain);
                    Ok::<(), String>(())
                }
                .await;
                let _ = accepted;
            });
        }
        Ok::<(), String>(())
    });
    Ok((address, client, accepted_receiver, server))
}

async fn run_decrypted_exchange(
    authority: &ConnectAuthority,
    upstream_client: &UpstreamClient,
    request_head: &[u8],
    request_body: &[u8],
    lossless: Option<&LosslessLog>,
) -> Result<(Vec<u8>, Vec<String>), String> {
    let log = WireLog::new(None).map_err(|error| error.to_string())?;
    let mut events = log.subscribe();
    let (mut harness, decrypted) = tokio::io::duplex(64 * 1024);
    let serve = serve_tls_requests_with_timeout(
        decrypted,
        authority,
        &log,
        upstream_client,
        lossless,
        Duration::from_secs(2),
    );
    let drive = async {
        harness
            .write_all(request_head)
            .await
            .map_err(|error| error.to_string())?;
        for chunk in request_body.chunks(BODY_READ_CHUNK) {
            harness
                .write_all(chunk)
                .await
                .map_err(|error| error.to_string())?;
        }
        harness.flush().await.map_err(|error| error.to_string())?;
        let mut response = Vec::new();
        harness
            .read_to_end(&mut response)
            .await
            .map_err(|error| error.to_string())?;
        Ok::<Vec<u8>, String>(response)
    };
    let (served, response) = tokio::join!(serve, drive);
    served?;
    let response = response?;
    const MAX_CAPTURED_EVENTS: usize = 4096;
    let mut captured = Vec::new();
    for _ in 0..MAX_CAPTURED_EVENTS {
        match events.try_recv() {
            Ok(event) => captured.push(event.to_string()),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            | Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(count)) => {
                return Err(format!("test event receiver lagged by {count}"));
            }
        }
    }
    Ok((response, captured))
}

async fn finish_server(server: JoinHandle<Result<(), String>>) -> Result<(), String> {
    server.await.map_err(|error| error.to_string())?
}

#[derive(Clone, Default)]
struct SharedCaptureSink(Arc<std::sync::Mutex<Vec<u8>>>);

impl SharedCaptureSink {
    fn bytes(&self) -> Result<Vec<u8>, String> {
        self.0
            .lock()
            .map(|bytes| bytes.clone())
            .map_err(|_| "capture sink lock poisoned".to_string())
    }
}

impl std::io::Write for SharedCaptureSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut sink = self
            .0
            .lock()
            .map_err(|_| io::Error::other("capture sink lock poisoned"))?;
        sink.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn lossless_events(sink: &SharedCaptureSink) -> Result<Vec<crate::capture::LosslessEvent>, String> {
    sink.bytes()?
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).map_err(|error| error.to_string()))
        .collect()
}

fn assert_failed_lossless_capture(sink: &SharedCaptureSink) -> Result<(), String> {
    let events = lossless_events(sink)?;
    assert!(
        events
            .iter()
            .any(|event| matches!(event, crate::capture::LosslessEvent::ExchangeFailed { .. }))
    );
    assert!(!events.iter().any(|event| matches!(
        event,
        crate::capture::LosslessEvent::Response { .. }
            | crate::capture::LosslessEvent::ResponseHead { .. }
    )));
    Ok(())
}

#[test]
fn connect_authority_preserves_non_default_ports_and_ipv6() -> Result<(), String> {
    let dns = ConnectAuthority::parse("example.com:8443")?;
    assert_eq!(dns.certificate_host, "example.com");
    assert_eq!(dns.url_authority, "example.com:8443");
    assert_eq!(dns.port, 8443);
    assert_eq!(dns.proxy_connect_authority(), "example.com:8443");
    assert_eq!(dns.url("/v1"), "https://example.com:8443/v1");

    let ipv6 = ConnectAuthority::parse("[2001:db8::1]:9443")?;
    assert_eq!(ipv6.certificate_host, "2001:db8::1");
    assert_eq!(ipv6.url_authority, "[2001:db8::1]:9443");
    assert_eq!(ipv6.port, 9443);

    let defaulted = ConnectAuthority::parse("example.com")?;
    assert_eq!(defaulted.port, 443);
    assert_eq!(defaulted.url_authority, "example.com");
    assert_eq!(defaulted.proxy_connect_authority(), "example.com:443");
    Ok(())
}

#[tokio::test]
async fn proxy_connect_always_includes_the_resolved_port() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let proxy_server = tokio::spawn(async move {
        let mut observed = Vec::with_capacity(2);
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
            let mut reader = BufReader::new(socket);
            let head = read_request_head(&mut reader)
                .await?
                .ok_or_else(|| "proxy received no CONNECT request".to_string())?;
            let host = header_get(&head.headers, "host")
                .ok_or_else(|| "proxy CONNECT omitted Host".to_string())?
                .to_string();
            observed.push((head.target, host));
            reader
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .map_err(|error| error.to_string())?;
            reader.shutdown().await.map_err(|error| error.to_string())?;
        }
        Ok::<_, String>(observed)
    });
    let matcher = Matcher::builder()
        .https(format!("http://{address}"))
        .build();
    let destination = "https://example.test/"
        .parse::<hyper::Uri>()
        .map_err(|error| error.to_string())?;
    let proxy = matcher
        .intercept(&destination)
        .ok_or_else(|| "test proxy did not match HTTPS".to_string())?;
    let client = UpstreamClient::with_roots(RootCertStore::empty())?;
    for target in ["example.com", "[2001:db8::1]"] {
        let authority = ConnectAuthority::parse(target)?;
        let tunnel =
            connect_proxy_tunnel(&authority, &proxy, &client, Duration::from_secs(1)).await?;
        drop(tunnel);
    }
    let observed = proxy_server.await.map_err(|error| error.to_string())??;
    assert_eq!(
        observed,
        [
            ("example.com:443".to_string(), "example.com:443".to_string()),
            (
                "[2001:db8::1]:443".to_string(),
                "[2001:db8::1]:443".to_string(),
            ),
        ]
    );
    Ok(())
}

#[test]
fn connect_authority_rejects_malformed_hosts_and_ports() {
    for target in [
        "",
        ":443",
        "example.com:0",
        "example.com:65536",
        "example.com:not-a-port",
        "::1:443",
        "[::1",
        "[::1]extra",
        concat!("user", "@", "example.com:443"),
        "https://example.com:443",
    ] {
        assert!(
            ConnectAuthority::parse(target).is_err(),
            "accepted malformed authority {target:?}"
        );
    }
}

#[tokio::test]
async fn listener_surfaces_capture_failure() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|e| e.to_string())?);
    log.fail_persist();
    let result = timeout(
        Duration::from_secs(1),
        serve(listener, log, Arc::new(SessionCa::generate()?), None),
    )
    .await
    .map_err(|_| "unhealthy listener kept accepting traffic")?;
    assert!(result.is_err_and(|error| error.contains("capture")));
    Ok(())
}

#[tokio::test]
async fn lossless_failure_prevents_clean_completion() -> Result<(), String> {
    struct FailFlush(usize);
    impl io::Write for FailFlush {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0 = self.0.saturating_sub(1);
            if self.0 == 0 {
                return Err(io::Error::other("fixture flush failed"));
            }
            Ok(())
        }
    }
    let mut verified = 0usize;
    for (fail_at, sse) in [(1, false), (2, false), (2, true), (3, true), (4, true)] {
        let media = if sse {
            "text/event-stream"
        } else {
            "text/plain"
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndata: x\n\n"
        );
        let (addr, client, body, server) =
            start_tls_upstream("127.0.0.1:0", "localhost", response.into_bytes()).await?;
        let authority = ConnectAuthority::parse(&format!("localhost:{}", addr.port()))?;
        let sink = LosslessLog::new(Box::new(FailFlush(fail_at)), BODY_CAPTURE_LIMIT);
        let log = WireLog::new(None).map_err(|e| e.to_string())?;
        let (mut harness, decrypted) = tokio::io::duplex(4096);
        harness
            .write_all(b"GET / HTTP/1.1\r\nhost: test\r\nconnection: close\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let result = serve_tls_requests_with_timeout(
            decrypted,
            &authority,
            &log,
            &client,
            Some(&sink),
            Duration::from_secs(2),
        )
        .await;
        assert!(body.await.map_err(|e| e.to_string())?.is_empty());
        finish_server(server).await?;
        let mut downstream = Vec::new();
        harness
            .read_to_end(&mut downstream)
            .await
            .map_err(|e| e.to_string())?;
        assert!(
            result.is_err_and(|e| e.contains("fixture flush failed")),
            "record {fail_at}, sse={sse}"
        );
        assert!(!downstream.ends_with(b"0\r\n\r\n"));
        if sse && fail_at == 3 {
            assert!(!downstream.windows(7).any(|chunk| chunk == b"data: x"));
        }
        verified += 1;
    }
    assert_eq!(verified, 5);
    Ok(())
}

#[tokio::test]
async fn malformed_connect_authority_never_receives_success() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let ca = Arc::new(SessionCa::generate()?);
    let client = UpstreamClient::production()?;
    let server = tokio::spawn(serve_with_timeouts(
        listener,
        log,
        ca,
        None,
        client,
        Duration::from_secs(1),
        Duration::from_secs(1),
    ));
    let mut socket = TcpStream::connect(address)
        .await
        .map_err(|error| error.to_string())?;
    socket
        .write_all(b"CONNECT ::1:443 HTTP/1.1\r\nhost: ::1:443\r\n\r\n")
        .await
        .map_err(|error| error.to_string())?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(1), socket.read_to_end(&mut response))
        .await
        .map_err(|_| "malformed CONNECT was not closed".to_string())?
        .map_err(|error| error.to_string())?;
    assert!(!response.starts_with(b"HTTP/1.1 200"));
    server.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn stalled_body_releases_all_intercept_permits() -> Result<(), String> {
    let (upstream_address, upstream_client, mut accepted, upstream_server) =
        start_permit_test_upstream().await?;
    let intercept_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let intercept_address = intercept_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let intercept_ca = Arc::new(SessionCa::generate()?);
    let harness_client = crate::http_client::HttpClient::builder()
        .add_root_pem(intercept_ca.ca_cert_pem().as_bytes())
        .https_proxy(format!("http://{intercept_address}"))
        .allow_http2(false)
        .build()
        .map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let intercept_server = tokio::spawn(serve_with_timeouts(
        intercept_listener,
        log,
        intercept_ca,
        None,
        upstream_client,
        Duration::from_secs(2),
        Duration::from_secs(1),
    ));
    let target = format!("https://localhost:{}/permit", upstream_address.port());
    let mut stalled = Vec::new();
    for _ in 0..MAX_CONCURRENCY {
        let client = harness_client.clone();
        let target = target.clone();
        stalled.push(tokio::spawn(async move {
            let pending = futures::stream::pending::<Result<bytes::Bytes, io::Error>>();
            client
                .post(target)
                .header(::http::header::CONTENT_LENGTH, "1")
                .body_stream(pending)
                .send()
                .await
                .map(|_| ())
                .map_err(|error| error.to_string())
        }));
    }
    for _ in 0..MAX_CONCURRENCY {
        let method = timeout(Duration::from_secs(2), accepted.recv())
            .await
            .map_err(|_| "not all stalled requests reached upstream".to_string())?
            .ok_or_else(|| "permit-test upstream stopped".to_string())?;
        assert_eq!(method, "POST");
    }

    let next_client = harness_client.clone();
    let next_target = target.clone();
    let next = tokio::spawn(async move {
        let response = next_client
            .get(next_target)
            .send()
            .await
            .map_err(|error| error.to_string())?;
        response.text().await.map_err(|error| error.to_string())
    });
    assert!(
        timeout(Duration::from_millis(50), accepted.recv())
            .await
            .is_err(),
        "33rd request bypassed the permit cap"
    );
    assert!(!next.is_finished(), "33rd request bypassed the permit cap");
    let next_body = timeout(Duration::from_secs(3), next)
        .await
        .map_err(|_| "33rd request did not proceed after body deadlines".to_string())?
        .map_err(|error| error.to_string())??;
    assert_eq!(next_body, "ok");
    let method = timeout(Duration::from_secs(1), accepted.recv())
        .await
        .map_err(|_| "33rd request did not reach upstream".to_string())?
        .ok_or_else(|| "permit-test upstream stopped".to_string())?;
    assert_eq!(method, "GET");

    for handle in stalled {
        let result = timeout(Duration::from_secs(2), handle)
            .await
            .map_err(|_| "stalled request outlived its deadline".to_string())?
            .map_err(|error| error.to_string())?;
        assert!(result.is_err(), "stalled request unexpectedly completed");
    }
    intercept_server.abort();
    upstream_server.abort();
    let _ = intercept_server.await;
    let _ = upstream_server.await;
    Ok(())
}

#[tokio::test]
async fn ipv6_connect_reaches_requested_tls_listener() -> Result<(), String> {
    let upstream_response =
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_vec();
    let (address, upstream_client, body_receiver, upstream_server) =
        start_tls_upstream("[::1]:0", "::1", upstream_response).await?;
    let intercept_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let intercept_address = intercept_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let intercept_ca = Arc::new(SessionCa::generate()?);
    let connector = tls_connector_for_ca(&intercept_ca)?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let intercept_server = tokio::spawn(serve_with_timeouts(
        intercept_listener,
        log,
        intercept_ca,
        None,
        upstream_client,
        Duration::from_secs(2),
        Duration::from_secs(2),
    ));
    let mut socket = TcpStream::connect(intercept_address)
        .await
        .map_err(|error| error.to_string())?;
    socket
        .write_all(
            format!(
                "CONNECT [::1]:{} HTTP/1.1\r\nhost: [::1]:{}\r\n\r\n",
                address.port(),
                address.port()
            )
            .as_bytes(),
        )
        .await
        .map_err(|error| error.to_string())?;
    let mut connect_response = BufReader::new(socket);
    let mut line = String::new();
    connect_response
        .read_line(&mut line)
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(line, "HTTP/1.1 200 Connection Established\r\n");
    const MAX_CONNECT_HEADER_LINES: usize = 64;
    let mut connect_done = false;
    for _ in 0..MAX_CONNECT_HEADER_LINES {
        line.clear();
        connect_response
            .read_line(&mut line)
            .await
            .map_err(|error| error.to_string())?;
        if line == "\r\n" {
            connect_done = true;
            break;
        }
        if line.is_empty() {
            return Err("CONNECT response ended before its header terminator".to_string());
        }
    }
    assert!(connect_done, "CONNECT response exceeded header line bound");
    let server_name = ServerName::IpAddress(
        "::1"
            .parse::<std::net::IpAddr>()
            .map_err(|error| error.to_string())?
            .into(),
    );
    let mut tls = connector
        .connect(server_name, connect_response.into_inner())
        .await
        .map_err(|error| error.to_string())?;
    tls.write_all(
        format!(
            "GET /ipv6 HTTP/1.1\r\nhost: [::1]:{}\r\nconnection: close\r\n\r\n",
            address.port()
        )
        .as_bytes(),
    )
    .await
    .map_err(|error| error.to_string())?;
    const MAX_RESPONSE_READS: usize = 1024;
    let mut response = Vec::new();
    let mut buffer = [0; 4096];
    let mut eof = false;
    for _ in 0..MAX_RESPONSE_READS {
        match tls.read(&mut buffer).await {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(read) => response.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof && !response.is_empty() => {
                eof = true;
                break;
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    assert!(eof, "IPv6 TLS response exceeded read bound");
    let upstream_body = body_receiver.await.map_err(|error| error.to_string())?;
    finish_server(upstream_server).await?;
    assert!(upstream_body.is_empty());
    assert!(response.windows(2).any(|window| window == b"ok"));
    intercept_server.abort();
    let _ = intercept_server.await;
    Ok(())
}

#[tokio::test]
async fn two_exchanges_open_two_verified_upstream_connections() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let ca = SessionCa::generate()?;
    let client = upstream_client_for_ca(&ca)?;
    let server_config = ca.server_config_for("localhost")?;
    let (accepted_sender, mut accepted_receiver) = mpsc::channel(2);
    let upstream = tokio::spawn(async move {
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
            let tls = TlsAcceptor::from(server_config.clone())
                .accept(socket)
                .await
                .map_err(|error| error.to_string())?;
            let alpn = tls.get_ref().1.alpn_protocol().map(|value| value.to_vec());
            let mut reader = BufReader::new(tls);
            read_request_head(&mut reader)
                .await?
                .ok_or_else(|| "upstream received no request".to_string())?;
            accepted_sender
                .send(alpn)
                .await
                .map_err(|_| "accept receiver closed".to_string())?;
            reader
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await
                .map_err(|error| error.to_string())?;
            reader.shutdown().await.map_err(|error| error.to_string())?;
        }
        Ok::<(), String>(())
    });
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let log = WireLog::new(None).map_err(|error| error.to_string())?;
    let (mut harness, decrypted) = tokio::io::duplex(16 * 1024);
    let serve = serve_tls_requests_with_timeout(
        decrypted,
        &authority,
        &log,
        &client,
        None,
        Duration::from_secs(2),
    );
    let drive = async {
        harness
            .write_all(
                b"GET /one HTTP/1.1\r\nhost: ignored\r\n\r\nGET /two HTTP/1.1\r\nhost: ignored\r\nconnection: close\r\n\r\n",
            )
            .await
            .map_err(|error| error.to_string())?;
        harness
            .shutdown()
            .await
            .map_err(|error| error.to_string())?;
        let mut response = Vec::new();
        harness
            .read_to_end(&mut response)
            .await
            .map_err(|error| error.to_string())?;
        Ok::<Vec<u8>, String>(response)
    };
    let (served, response) = tokio::join!(serve, drive);
    served?;
    assert_eq!(
        response?
            .windows(b"HTTP/1.1 200".len())
            .filter(|window| *window == b"HTTP/1.1 200")
            .count(),
        2
    );
    for _ in 0..2 {
        let alpn = timeout(Duration::from_secs(2), accepted_receiver.recv())
            .await
            .map_err(|_| "upstream accept timeout".to_string())?
            .ok_or_else(|| "upstream accept missing".to_string())?;
        assert_eq!(alpn.as_deref(), Some(b"http/1.1".as_slice()));
    }
    upstream.await.map_err(|error| error.to_string())??;
    Ok(())
}

#[tokio::test]
async fn upstream_tls_rejects_untrusted_and_wrong_name_certificates() -> Result<(), String> {
    let response =
        b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\nconnection: close\r\n\r\nsentinel".to_vec();
    let (address, trusted, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", response.clone()).await?;
    let matching = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let (positive, _) = run_decrypted_exchange(
        &matching,
        &trusted,
        b"GET /positive HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        b"",
        None,
    )
    .await?;
    assert!(
        positive
            .windows(b"sentinel".len())
            .any(|window| window == b"sentinel")
    );
    assert!(body.await.map_err(|error| error.to_string())?.is_empty());
    finish_server(server).await?;

    let (address, trusted, _body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", response.clone()).await?;
    let wrong_name = ConnectAuthority::parse(&format!("127.0.0.1:{}", address.port()))?;
    let wrong_name_sink = SharedCaptureSink::default();
    let wrong_name_lossless =
        LosslessLog::new(Box::new(wrong_name_sink.clone()), BODY_CAPTURE_LIMIT);
    let (negative, _) = run_decrypted_exchange(
        &wrong_name,
        &trusted,
        b"GET /wrong-name HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        b"",
        Some(&wrong_name_lossless),
    )
    .await?;
    assert!(negative.starts_with(b"HTTP/1.1 502"));
    assert!(
        !negative
            .windows(b"sentinel".len())
            .any(|window| window == b"sentinel")
    );
    assert_failed_lossless_capture(&wrong_name_sink)?;
    assert!(finish_server(server).await.is_err());

    let (address, _trusted, _body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", response).await?;
    let untrusted = UpstreamClient::with_roots(RootCertStore::empty())?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let untrusted_sink = SharedCaptureSink::default();
    let untrusted_lossless = LosslessLog::new(Box::new(untrusted_sink.clone()), BODY_CAPTURE_LIMIT);
    let (negative, _) = run_decrypted_exchange(
        &authority,
        &untrusted,
        b"GET /untrusted HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        b"",
        Some(&untrusted_lossless),
    )
    .await?;
    assert!(negative.starts_with(b"HTTP/1.1 502"));
    assert!(
        !negative
            .windows(b"sentinel".len())
            .any(|window| window == b"sentinel")
    );
    assert_failed_lossless_capture(&untrusted_sink)?;
    assert!(finish_server(server).await.is_err());
    Ok(())
}

#[tokio::test]
async fn connect_proxy_tunnel_enforces_total_deadline_under_trickle() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let trickle_server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
        let mut reader = BufReader::new(socket);
        let _ = read_request_head(&mut reader).await?;
        let response = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let step = Duration::from_millis(30);
        let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + step, step);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        for byte in response {
            interval.tick().await;
            if reader.write_all(&[*byte]).await.is_err() {
                break;
            }
            if reader.flush().await.is_err() {
                break;
            }
        }
        Ok::<(), String>(())
    });
    let matcher = Matcher::builder()
        .https(format!("http://{address}"))
        .build();
    let destination = "https://example.test/"
        .parse::<hyper::Uri>()
        .map_err(|error| error.to_string())?;
    let proxy = matcher
        .intercept(&destination)
        .ok_or_else(|| "test proxy did not match HTTPS".to_string())?;
    let client = UpstreamClient::with_roots(RootCertStore::empty())?;
    let authority = ConnectAuthority::parse("example.com:443")?;
    let trickle_result =
        connect_proxy_tunnel(&authority, &proxy, &client, Duration::from_millis(100)).await;
    trickle_server.abort();
    let _ = trickle_server.await;
    let error = trickle_result
        .err()
        .ok_or_else(|| "trickling CONNECT proxy bypassed total deadline".to_string())?;
    assert!(error.contains("timeout"), "unexpected error: {error}");

    let trailing_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let trailing_addr = trailing_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let trailing_payload = b"\x16\x03\x03TRAILING-HELLO";
    let trailing_server = tokio::spawn(async move {
        let (socket, _) = trailing_listener
            .accept()
            .await
            .map_err(|error| error.to_string())?;
        let mut reader = BufReader::new(socket);
        let _ = read_request_head(&mut reader).await?;
        let mut payload = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
        payload.extend_from_slice(trailing_payload);
        reader
            .write_all(&payload)
            .await
            .map_err(|error| error.to_string())?;
        reader.shutdown().await.map_err(|error| error.to_string())
    });
    let trailing_matcher = Matcher::builder()
        .https(format!("http://{trailing_addr}"))
        .build();
    let trailing_proxy = trailing_matcher
        .intercept(&destination)
        .ok_or_else(|| "trailing test proxy did not match HTTPS".to_string())?;
    let mut tunnel =
        connect_proxy_tunnel(&authority, &trailing_proxy, &client, Duration::from_secs(1)).await?;
    let mut remaining = Vec::new();
    tunnel
        .read_to_end(&mut remaining)
        .await
        .map_err(|error| error.to_string())?;
    trailing_server.await.map_err(|error| error.to_string())??;
    assert_eq!(remaining.as_slice(), trailing_payload);
    Ok(())
}
