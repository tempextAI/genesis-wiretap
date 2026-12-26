use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::header::LOCATION;
use axum::routing::get;
use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MAX_TEST_ACCEPTS: usize = 8;
const MAX_CONNECT_HEAD_READS: usize = 32;

struct TestTlsFixture {
    ca_pem: Vec<u8>,
    server_config: Arc<ServerConfig>,
}

fn build_tls_fixture(
    host: &str,
    alpn: Vec<Vec<u8>>,
) -> Result<TestTlsFixture, Box<dyn std::error::Error>> {
    let ca_key = rcgen::KeyPair::generate()?;
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let leaf_key = rcgen::KeyPair::generate()?;
    let mut leaf_params = rcgen::CertificateParams::new(vec![host.to_string()])?;
    leaf_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key)?;

    let chain = vec![leaf_cert.der().clone(), ca_cert.der().clone()];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let mut server_config = ServerConfig::builder_with_provider(crate::security::tls_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    server_config.alpn_protocols = alpn;
    Ok(TestTlsFixture {
        ca_pem: ca_cert.pem().into_bytes(),
        server_config: Arc::new(server_config),
    })
}

#[test]
fn url_parser_validates_and_normalizes_http_urls() -> TestResult {
    let simple = parse_http_url("HTTP://Example.COM")?;
    assert_eq!(simple.scheme, "http");
    assert_eq!(simple.host, "example.com");
    assert_eq!(simple.port, 80);
    assert_eq!(simple.authority, "example.com");
    assert_eq!(simple.host_for_header(), "example.com");
    assert_eq!(simple.path_and_query, "/");
    assert!(!simple.is_https());

    let query_only = parse_http_url("https://api.example.com?a=1&u=me@here")?;
    assert_eq!(query_only.scheme, "https");
    assert_eq!(query_only.port, 443);
    assert_eq!(query_only.authority, "api.example.com");
    assert_eq!(query_only.path_and_query, "/?a=1&u=me@here");
    assert!(query_only.is_https());

    let ipv6 = parse_http_url("http://[::1]:8080/status?ok=1")?;
    assert_eq!(ipv6.host, "::1");
    assert_eq!(ipv6.port, 8080);
    assert_eq!(ipv6.host_port(), ("::1", 8080));
    assert_eq!(ipv6.authority, "[::1]:8080");
    assert_eq!(ipv6.connect_authority(), "[::1]:8080");
    assert_eq!(ipv6.path_and_query, "/status?ok=1");

    let ipv6_default = parse_http_url("https://[::1]")?;
    assert_eq!(ipv6_default.port, 443);
    assert_eq!(ipv6_default.authority, "[::1]");
    assert_eq!(ipv6_default.path_and_query, "/");

    let short = parse_http_url("http://h:1/x")?;
    assert_eq!(short.authority, "h:1");
    assert_eq!(short.path_and_query, "/x");

    let invalid_cases = [
        "",
        "h:1",
        "file:///etc/passwd",
        "ftp://example.com/a",
        "http://user@127.0.0.1/",
        "http://user:pass@127.0.0.1:8080/a",
        "http://127.0.0.1/a b",
        "http://127.0.0.1/\r\n",
        "http://127.0.0.1/\x00",
        "http://127.0.0.1/a#frag",
        "http://127.0.0.1:+80/",
        "http://127.0.0.1:0/",
        "http://127.0.0.1:65536/",
        "http://127.0.0.1:/",
        "http://[not-ipv6]/",
        "http://[::1/",
        "http://::1/",
        "http://[::1]extra/",
        "http:///missing-host",
        "http://evil.com\\@good.com/",
        "http://-bad.example/",
        "http://bad..example/",
    ];
    let mut rejected = 0usize;
    for bad in invalid_cases {
        assert!(
            parse_http_url(bad).is_err(),
            "parse_http_url accepted invalid URL {bad:?}"
        );
        rejected += 1;
    }
    assert_eq!(rejected, invalid_cases.len());
    Ok(())
}

#[tokio::test]
async fn never_follows_redirect_and_trap_server_receives_zero_requests() -> TestResult {
    let trap_listener = TcpListener::bind("127.0.0.1:0").await?;
    let trap_addr = trap_listener.local_addr()?;
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_counter = Arc::clone(&trap_hits);
    let trap_server = tokio::spawn(async move {
        let app = Router::new().fallback(get(move || {
            let counter = Arc::clone(&trap_counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }));
        drop(axum::serve(trap_listener, app).await);
    });

    let redirect_target = format!("http://{trap_addr}/secret");
    let expected_location = redirect_target.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let app = Router::new().route(
            "/redirect",
            get(move || {
                let target = redirect_target.clone();
                async move {
                    let mut headers = HeaderMap::new();
                    if let Ok(value) = HeaderValue::from_str(&target) {
                        headers.insert(LOCATION, value);
                    }
                    (StatusCode::FOUND, headers, "redirecting")
                }
            }),
        );
        drop(axum::serve(listener, app).await);
    });

    let client = HttpClient::new()?;
    let response = client.get(format!("http://{addr}/redirect")).send().await?;
    let status = response.status();
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = response.text().await?;

    server.abort();
    trap_server.abort();

    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location.as_deref(), Some(expected_location.as_str()));
    assert_eq!(body, "redirecting");
    assert_eq!(trap_hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn timeout_enforced_against_stalled_server() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let stalled_server = tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..MAX_TEST_ACCEPTS {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        held.push(stream);
                    } else {
                        break;
                    }
                }
            }
        }
        if !*stop_rx.borrow() {
            drop(stop_rx.changed().await);
        }
        drop(held);
    });

    let client = HttpClient::builder()
        .timeout(Duration::from_millis(80))
        .build()?;
    let started = std::time::Instant::now();
    let outcome = client.get(format!("http://{addr}/stall")).send().await;
    let elapsed = started.elapsed();

    let _ = stop_tx.send(true);
    drop(stalled_server.await);

    let err = outcome
        .err()
        .ok_or("stalled server unexpectedly returned a response")?;
    assert!(matches!(err, HttpError::Timeout { .. }), "got: {err:?}");
    assert!(err.is_timeout());
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        elapsed < Duration::from_secs(2),
        "timeout took too long: {elapsed:?}"
    );
    Ok(())
}

#[tokio::test]
async fn bytes_bounded_accepts_exact_limit_and_fails_closed_at_limit_plus_one() -> TestResult {
    const LIMIT: usize = 64;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let app = Router::new()
            .route("/exact", get(|| async { vec![b'a'; LIMIT] }))
            .route("/over", get(|| async { vec![b'b'; LIMIT + 1] }));
        drop(axum::serve(listener, app).await);
    });

    let client = HttpClient::new()?;
    let exact = client
        .get(format!("http://{addr}/exact"))
        .send()
        .await?
        .bytes_bounded(LIMIT)
        .await?;
    let over = client
        .get(format!("http://{addr}/over"))
        .send()
        .await?
        .bytes_bounded(LIMIT)
        .await;

    server.abort();

    assert_eq!(exact.len(), LIMIT);
    let err = over
        .err()
        .ok_or("bytes_bounded accepted a limit + 1 response")?;
    assert!(
        matches!(err, HttpError::BodyTooLarge { limit } if limit == LIMIT),
        "unexpected error: {err:?}"
    );
    Ok(())
}

#[tokio::test]
async fn connect_error_display_matches_golden_format() -> TestResult {
    let url = "http://127.0.0.1:1/__wiretap/missing";
    let client = HttpClient::new()?;
    let err = client
        .get(url)
        .send()
        .await
        .err()
        .ok_or("unreachable port unexpectedly connected")?;
    assert!(err.is_connect(), "expected connect error, got {err:?}");
    assert_eq!(
        err.to_string(),
        format!("error sending request for url ({url})")
    );
    assert!(!err.detail().is_empty());
    Ok(())
}

#[tokio::test]
async fn https_with_custom_root_pem_and_dns_override_succeeds() -> TestResult {
    let fixture = build_tls_fixture("spoke.example", vec![b"http/1.1".to_vec()])?;
    let acceptor = TlsAcceptor::from(fixture.server_config);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        for _ in 0..MAX_TEST_ACCEPTS {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                    let body = format!("tls-h1:{}", req.uri().path());
                    Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from(body))))
                });
                drop(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await,
                );
            });
        }
    });

    // Red control: untrusted client without the custom root PEM must fail TLS verification.
    let untrusted = HttpClient::builder()
        .resolve("spoke.example", addr)
        .timeout(Duration::from_secs(5))
        .build()?;
    let untrusted_res = untrusted
        .get(format!("https://spoke.example:{}/probe", addr.port()))
        .send()
        .await;
    assert!(
        untrusted_res.is_err(),
        "untrusted HTTPS client must reject self-signed root"
    );

    let trusted = HttpClient::builder()
        .add_root_pem(&fixture.ca_pem)
        .resolve("spoke.example", addr)
        .allow_http2(false)
        .timeout(Duration::from_secs(5))
        .build()?;
    let response = trusted
        .get(format!("https://spoke.example:{}/probe", addr.port()))
        .send()
        .await?;
    let status = response.status();
    let version = response.version();
    let body = response.text().await?;

    server.abort();

    assert_eq!(status, StatusCode::OK);
    assert_eq!(version, Version::HTTP_11);
    assert_eq!(body, "tls-h1:/probe");
    Ok(())
}

#[tokio::test]
async fn http2_over_tls_alpn_negotiates_h2_end_to_end() -> TestResult {
    let meta = ConnectMeta {
        negotiated_h2: true,
        is_tls: true,
        is_proxied: false,
    };
    assert!(meta.to_connected().is_negotiated_h2());

    let fixture = build_tls_fixture("h2.example", vec![b"h2".to_vec()])?;
    let acceptor = TlsAcceptor::from(fixture.server_config);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        for _ in 0..MAX_TEST_ACCEPTS {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                    let body = format!("h2:{}:{:?}", req.uri().path(), req.version());
                    Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from(body))))
                });
                drop(
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await,
                );
            });
        }
    });

    let client = HttpClient::builder()
        .add_root_pem(&fixture.ca_pem)
        .resolve("h2.example", addr)
        .allow_http2(true)
        .timeout(Duration::from_secs(5))
        .build()?;
    let first = client
        .get(format!("https://h2.example:{}/one", addr.port()))
        .send()
        .await?;
    let first_version = first.version();
    let first_status = first.status();
    let first_body = first.text().await?;

    let second = client
        .get(format!("https://h2.example:{}/two", addr.port()))
        .send()
        .await?;
    let second_version = second.version();
    let second_body = second.text().await?;

    server.abort();

    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(first_version, Version::HTTP_2);
    assert_eq!(first_body, "h2:/one:HTTP/2.0");
    assert_eq!(second_version, Version::HTTP_2);
    assert_eq!(second_body, "h2:/two:HTTP/2.0");
    Ok(())
}

#[tokio::test]
async fn https_connect_proxy_tunnel_succeeds() -> TestResult {
    let fixture = build_tls_fixture("localhost", vec![b"http/1.1".to_vec()])?;
    let acceptor = TlsAcceptor::from(fixture.server_config);
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let target_server = tokio::spawn(async move {
        if let Ok((tcp, _)) = target_listener.accept().await
            && let Ok(tls) = acceptor.accept(tcp).await
        {
            let service = service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                let body = format!("tunneled:{}", req.uri().path());
                Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from(body))))
            });
            drop(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await,
            );
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let proxy_server = tokio::spawn(async move {
        let Ok((mut client_tcp, _)) = proxy_listener.accept().await else {
            return;
        };
        let mut head = Vec::new();
        let mut buf = [0u8; 512];
        for _ in 0..MAX_CONNECT_HEAD_READS {
            let Ok(read) = client_tcp.read(&mut buf).await else {
                return;
            };
            if read == 0 {
                return;
            }
            head.extend_from_slice(&buf[..read]);
            if head.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let head_text = String::from_utf8_lossy(&head);
        let Some(authority) = head_text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
        else {
            return;
        };
        let Ok(mut upstream_tcp) = tokio::net::TcpStream::connect(authority).await else {
            return;
        };
        if client_tcp
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        drop(tokio::io::copy_bidirectional(&mut client_tcp, &mut upstream_tcp).await);
    });

    let client = HttpClient::builder()
        .add_root_pem(&fixture.ca_pem)
        .https_proxy(format!("http://{proxy_addr}"))
        .timeout(Duration::from_secs(5))
        .build()?;
    let response = client
        .get(format!(
            "https://127.0.0.1:{}/via-proxy",
            target_addr.port()
        ))
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;

    proxy_server.abort();
    target_server.abort();

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "tunneled:/via-proxy");
    Ok(())
}

#[tokio::test]
async fn h2_request_strips_host_and_hop_by_hop_headers_and_matches_trailing_dot_override()
-> TestResult {
    let fixture = build_tls_fixture("h2hdr.example", vec![b"h2".to_vec()])?;
    let acceptor = TlsAcceptor::from(fixture.server_config);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        for _ in 0..MAX_TEST_ACCEPTS {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                    let has_host = req.headers().contains_key(http::header::HOST);
                    let has_conn = req.headers().contains_key(http::header::CONNECTION);
                    let has_keep = req.headers().contains_key("keep-alive");
                    let te_ok = req
                        .headers()
                        .get(http::header::TE)
                        .and_then(|v| v.to_str().ok())
                        == Some("trailers");
                    let custom = req
                        .headers()
                        .get("x-wiretap-test")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let body = format!(
                        "host={has_host},conn={has_conn},keep={has_keep},te={te_ok},custom={custom}"
                    );
                    Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from(body))))
                });
                drop(
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await,
                );
            });
        }
    });

    let client = HttpClient::builder()
        .add_root_pem(&fixture.ca_pem)
        .resolve("h2hdr.example.", addr)
        .timeout(Duration::from_secs(5))
        .build()?;
    let response = client
        .get(format!("https://h2hdr.example:{}/h2-check", addr.port()))
        .header("host", "127.0.0.1:4097")
        .header("connection", "keep-alive")
        .header("keep-alive", "timeout=5")
        .header("te", "trailers")
        .header("x-wiretap-test", "ok")
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    server.abort();

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "host=false,conn=false,keep=false,te=true,custom=ok");
    Ok(())
}
