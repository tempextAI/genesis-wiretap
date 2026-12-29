use std::sync::atomic::{AtomicBool, Ordering};

use ::http::header::{HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use ::http::{HeaderMap, StatusCode};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http2 as client_http2;
use hyper::server::conn::http2 as server_http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::sync::Barrier;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::frame::{CloseFrame, Utf8Bytes};
use tokio_tungstenite::tungstenite::protocol::{Message, Role};

use crate::capture::{LosslessEvent, StreamKind};
use crate::log::{MAX_WS_FRAME_BYTES, WireEvent};

use super::super::ws::{relay_ws_streams, ws_config};
use super::*;

type TestH2Body = UnsyncBoxBody<Bytes, io::Error>;

fn tls_connector_for_ca_alpn(ca: &SessionCa, allow_h2: bool) -> Result<TlsConnector, String> {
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
    config.alpn_protocols = if allow_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn open_connect_tls(
    proxy_addr: SocketAddr,
    target_authority: &str,
    ca: &SessionCa,
    allow_h2: bool,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let mut socket = TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    let connect_req =
        format!("CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\n\r\n");
    socket
        .write_all(connect_req.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let mut reader = BufReader::new(socket);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .map_err(|error| error.to_string())?;
    if !status_line.starts_with("HTTP/1.1 200") {
        return Err(format!("CONNECT rejected: {status_line:?}"));
    }
    const MAX_CONNECT_HEADER_LINES: usize = 64;
    let mut done = false;
    for _ in 0..MAX_CONNECT_HEADER_LINES {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|error| error.to_string())?;
        if line == "\r\n" {
            done = true;
            break;
        }
        if n == 0 {
            return Err("CONNECT response ended before header terminator".to_string());
        }
    }
    if !done {
        return Err("CONNECT response exceeded header line bound".to_string());
    }
    let connector = tls_connector_for_ca_alpn(ca, allow_h2)?;
    let sni = ServerName::try_from("localhost".to_string()).map_err(|error| error.to_string())?;
    connector
        .connect(sni, reader.into_inner())
        .await
        .map_err(|error| error.to_string())
}

fn drain_wire_events(feed: &mut crate::log::WireFeed) -> Result<Vec<WireEvent>, String> {
    const MAX_EVENTS: usize = 512;
    let mut events = Vec::new();
    for _ in 0..MAX_EVENTS {
        match feed.try_recv() {
            Ok(line) => {
                let parsed: WireEvent =
                    serde_json::from_str(&line).map_err(|error| error.to_string())?;
                events.push(parsed);
            }
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            | Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(count)) => {
                return Err(format!("wire feed lagged by {count}"));
            }
        }
    }
    Ok(events)
}

async fn collect_h2_body_and_trailers(mut body: Incoming) -> Result<(Vec<u8>, HeaderMap), String> {
    const MAX_H2_FRAMES: usize = 1024;
    let mut data = Vec::new();
    let mut trailers = HeaderMap::new();
    for _ in 0..MAX_H2_FRAMES {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(|error| error.to_string())?;
        match frame.into_data() {
            Ok(chunk) => data.extend_from_slice(&chunk),
            Err(frame) => {
                if let Ok(map) = frame.into_trailers() {
                    let mut last_name: Option<::http::header::HeaderName> = None;
                    for (name, value) in map {
                        if let Some(name) = name {
                            trailers.append(name.clone(), value);
                            last_name = Some(name);
                        } else if let Some(name) = last_name.as_ref() {
                            trailers.append(name.clone(), value);
                        }
                    }
                }
            }
        }
    }
    Ok((data, trailers))
}

#[tokio::test]
async fn tls_h2_multiplexed_concurrent_requests_preserve_version_and_raw_headers()
-> Result<(), String> {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let upstream_addr = upstream_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let upstream_ca = SessionCa::generate()?;
    let upstream_tls = upstream_ca.server_config_for_alpn("localhost", true)?;
    let upstream_client = upstream_client_for_ca(&upstream_ca)?;

    let barrier = Arc::new(Barrier::new(2));
    let upstream_task = tokio::spawn(async move {
        let (socket, _) = upstream_listener
            .accept()
            .await
            .map_err(|error| error.to_string())?;
        let tls = TlsAcceptor::from(upstream_tls)
            .accept(socket)
            .await
            .map_err(|error| error.to_string())?;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let barrier = Arc::clone(&barrier);
        let service = service_fn(move |req: hyper::Request<Incoming>| {
            let barrier = Arc::clone(&barrier);
            async move {
                let path = req.uri().path().to_string();
                // Both concurrent streams must arrive together to pass the barrier.
                barrier.wait().await;
                let payload = if path == "/one" {
                    "resp-one"
                } else {
                    "resp-two"
                };
                let body = Full::new(Bytes::from_static(payload.as_bytes()))
                    .map_err(|never| match never {})
                    .boxed_unsync();
                let resp = hyper::Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/plain")
                    .header("x-dup", "first")
                    .header("x-dup", "second")
                    .header("set-cookie", "sid=H2-SECRET-CANARY")
                    .body(body)
                    .map_err(io::Error::other)?;
                Ok::<hyper::Response<TestH2Body>, io::Error>(resp)
            }
        });
        server_http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
            .map_err(|error| error.to_string())
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let mut feed = log.subscribe();
    let sink = SharedCaptureSink::default();
    let lossless = Arc::new(LosslessLog::new(Box::new(sink.clone()), BODY_CAPTURE_LIMIT));
    let intercept_ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let intercept_task = tokio::spawn(serve_with_timeouts_and_shutdown(
        proxy_listener,
        Arc::clone(&log),
        Arc::clone(&intercept_ca),
        Some(Arc::clone(&lossless)),
        upstream_client,
        InterceptBudget::new(Duration::from_secs(3), Duration::from_secs(3)),
        InterceptConfig::default(),
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let authority = format!("localhost:{}", upstream_addr.port());
    let tls = open_connect_tls(proxy_addr, &authority, &intercept_ca, true).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let (mut sender, conn) = client_http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .map_err(|error| error.to_string())?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut sender2 = sender.clone();
    let req1 = hyper::Request::builder()
        .method("GET")
        .uri(format!("https://{authority}/one"))
        .header("x-req", "a")
        .header("x-req", "b")
        .header("authorization", "Bearer REQ-SECRET-CANARY")
        .body(Full::new(Bytes::new()))
        .map_err(|error| error.to_string())?;
    let req2 = hyper::Request::builder()
        .method("GET")
        .uri(format!("https://{authority}/two"))
        .body(Full::new(Bytes::new()))
        .map_err(|error| error.to_string())?;

    let (res1, res2) = timeout(Duration::from_secs(3), async {
        tokio::join!(sender.send_request(req1), sender2.send_request(req2))
    })
    .await
    .map_err(|_| {
        "multiplexed H2 requests deadlocked instead of running concurrently".to_string()
    })?;
    let res1 = res1.map_err(|error| error.to_string())?;
    let res2 = res2.map_err(|error| error.to_string())?;
    assert_eq!(res1.status(), StatusCode::OK);
    assert_eq!(res2.status(), StatusCode::OK);
    let (body1, _) = collect_h2_body_and_trailers(res1.into_body()).await?;
    let (body2, _) = collect_h2_body_and_trailers(res2.into_body()).await?;
    assert_eq!(body1, b"resp-one");
    assert_eq!(body2, b"resp-two");

    drop(sender);
    drop(sender2);
    let _ = timeout(Duration::from_secs(2), conn_task).await;
    let _ = shutdown_tx.send(());
    intercept_task.await.map_err(|error| error.to_string())??;
    upstream_task.await.map_err(|error| error.to_string())??;

    let events = drain_wire_events(&mut feed)?;
    let wire_json = serde_json::to_string(&events).map_err(|error| error.to_string())?;
    assert!(
        !wire_json.contains("H2-SECRET-CANARY") && !wire_json.contains("REQ-SECRET-CANARY"),
        "secret leaked into H2 wire log: {wire_json}"
    );
    let req_events: Vec<&WireEvent> = events
        .iter()
        .filter(|ev| matches!(ev, WireEvent::Request { .. }))
        .collect();
    let resp_events: Vec<&WireEvent> = events
        .iter()
        .filter(|ev| matches!(ev, WireEvent::Response { .. }))
        .collect();
    assert_eq!(req_events.len(), 2);
    assert_eq!(resp_events.len(), 2);
    assert!(req_events.iter().all(|ev| matches!(
        ev,
        WireEvent::Request {
            http_version: Some(ver),
            ..
        } if ver == "HTTP/2.0"
    )));
    assert!(resp_events.iter().all(|ev| matches!(
        ev,
        WireEvent::Response {
            http_version: Some(ver),
            status: 200,
            ..
        } if ver == "HTTP/2.0"
    )));
    assert!(req_events.iter().any(|ev| match ev {
        WireEvent::Request {
            path,
            raw_headers: Some(raw),
            ..
        } if path.ends_with("/one") => {
            let values: Vec<&str> = raw
                .iter()
                .filter(|(k, _)| k == "x-req")
                .map(|(_, v)| v.as_str())
                .collect();
            values == vec!["a", "b"]
        }
        _ => false,
    }));
    assert!(resp_events.iter().all(|ev| match ev {
        WireEvent::Response {
            raw_headers: Some(raw),
            ..
        } => {
            let values: Vec<&str> = raw
                .iter()
                .filter(|(k, _)| k == "x-dup")
                .map(|(_, v)| v.as_str())
                .collect();
            values == vec!["first", "second"]
        }
        _ => false,
    }));

    let ll_events = lossless_events(&sink)?;
    let ll_dump = format!("{ll_events:?}");
    assert!(!ll_dump.contains("H2-SECRET-CANARY") && !ll_dump.contains("REQ-SECRET-CANARY"));
    assert_eq!(
        ll_events
            .iter()
            .filter(|ev| matches!(
                ev,
                LosslessEvent::Request { http_version, .. } if http_version == "HTTP/2.0"
            ))
            .count(),
        2
    );
    assert_eq!(
        ll_events
            .iter()
            .filter(|ev| matches!(ev, LosslessEvent::Response { status: 200, .. }))
            .count(),
        2
    );
    Ok(())
}

#[tokio::test]
async fn tls_h2_grpc_preserves_binary_body_base64_and_trailers_including_error_red_control()
-> Result<(), String> {
    const GRPC_REQ_BYTES: [u8; 9] = [0x00, 0x00, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
    const GRPC_OK_RESP_BYTES: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0x03, 0xfe, 0xed, 0xfa];
    const GRPC_DENY_RESP_BYTES: [u8; 6] = [0x00, 0x00, 0x00, 0x00, 0x01, 0xff];

    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let upstream_addr = upstream_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let upstream_ca = SessionCa::generate()?;
    let upstream_tls = upstream_ca.server_config_for_alpn("localhost", true)?;
    let upstream_client = upstream_client_for_ca(&upstream_ca)?;

    let upstream_task = tokio::spawn(async move {
        let (socket, _) = upstream_listener
            .accept()
            .await
            .map_err(|error| error.to_string())?;
        let tls = TlsAcceptor::from(upstream_tls)
            .accept(socket)
            .await
            .map_err(|error| error.to_string())?;
        let service = service_fn(|req: hyper::Request<Incoming>| async move {
            let path = req.uri().path().to_string();
            let te_ok = req
                .headers()
                .get("te")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("trailers"));
            let (req_body, _) = collect_h2_body_and_trailers(req.into_body())
                .await
                .map_err(io::Error::other)?;
            if !te_ok || req_body != GRPC_REQ_BYTES {
                return Err(io::Error::other(
                    "unexpected gRPC request payload or missing te: trailers",
                ));
            }

            let mut trailers = HeaderMap::new();
            let payload: &'static [u8] = if path == "/pkg.Echo/Call" {
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                trailers.insert("x-grpc-meta", HeaderValue::from_static("ok-meta"));
                &GRPC_OK_RESP_BYTES
            } else {
                trailers.insert("grpc-status", HeaderValue::from_static("7"));
                trailers.insert("grpc-message", HeaderValue::from_static("denied"));
                trailers.insert(
                    "x-auth-token",
                    HeaderValue::from_static("TRAILER-SECRET-CANARY"),
                );
                &GRPC_DENY_RESP_BYTES
            };
            let frames: Vec<Result<Frame<Bytes>, io::Error>> = vec![
                Ok(Frame::data(Bytes::from_static(payload))),
                Ok(Frame::trailers(trailers)),
            ];
            let body = StreamBody::new(futures::stream::iter(frames)).boxed_unsync();
            hyper::Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/grpc")
                .body(body)
                .map_err(io::Error::other)
        });
        server_http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
            .map_err(|error| error.to_string())
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let mut feed = log.subscribe();
    let intercept_ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let intercept_task = tokio::spawn(serve_with_timeouts_and_shutdown(
        proxy_listener,
        Arc::clone(&log),
        Arc::clone(&intercept_ca),
        None,
        upstream_client,
        InterceptBudget::new(Duration::from_secs(3), Duration::from_secs(3)),
        InterceptConfig::default(),
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let authority = format!("localhost:{}", upstream_addr.port());
    let tls = open_connect_tls(proxy_addr, &authority, &intercept_ca, true).await?;
    let (mut sender, conn) = client_http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .map_err(|error| error.to_string())?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Green gRPC call (`grpc-status: 0`).
    let ok_req = hyper::Request::builder()
        .method("POST")
        .uri(format!("https://{authority}/pkg.Echo/Call"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(&GRPC_REQ_BYTES)))
        .map_err(|error| error.to_string())?;
    let ok_resp = sender
        .send_request(ok_req)
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let (ok_body, ok_trailers) = collect_h2_body_and_trailers(ok_resp.into_body()).await?;
    assert_eq!(ok_body, GRPC_OK_RESP_BYTES);
    assert_eq!(
        ok_trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0")
    );
    assert_eq!(
        ok_trailers.get("x-grpc-meta").and_then(|v| v.to_str().ok()),
        Some("ok-meta")
    );

    // Red control gRPC error call (`grpc-status: 7`, `grpc-message: denied`).
    let deny_req = hyper::Request::builder()
        .method("POST")
        .uri(format!("https://{authority}/pkg.Echo/Deny"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(&GRPC_REQ_BYTES)))
        .map_err(|error| error.to_string())?;
    let deny_resp = sender
        .send_request(deny_req)
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(deny_resp.status(), StatusCode::OK);
    let (deny_body, deny_trailers) = collect_h2_body_and_trailers(deny_resp.into_body()).await?;
    assert_eq!(deny_body, GRPC_DENY_RESP_BYTES);
    assert_eq!(
        deny_trailers
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("7")
    );
    assert_eq!(
        deny_trailers
            .get("grpc-message")
            .and_then(|v| v.to_str().ok()),
        Some("denied")
    );

    drop(sender);
    let _ = timeout(Duration::from_secs(2), conn_task).await;
    let _ = shutdown_tx.send(());
    intercept_task.await.map_err(|error| error.to_string())??;
    upstream_task.await.map_err(|error| error.to_string())??;

    let events = drain_wire_events(&mut feed)?;
    let wire_json = serde_json::to_string(&events).map_err(|error| error.to_string())?;
    assert!(
        !wire_json.contains("TRAILER-SECRET-CANARY"),
        "sensitive gRPC trailer leaked into wire log: {wire_json}"
    );

    let ok_req_b64 = events
        .iter()
        .find_map(|ev| match ev {
            WireEvent::Request {
                path,
                http_version,
                body_base64,
                ..
            } if path.ends_with("/pkg.Echo/Call") => {
                assert_eq!(http_version.as_deref(), Some("HTTP/2.0"));
                body_base64.clone()
            }
            _ => None,
        })
        .ok_or_else(|| "missing gRPC request body_base64".to_string())?;
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(ok_req_b64)
            .map_err(|error| error.to_string())?,
        GRPC_REQ_BYTES
    );

    let ok_resp_logged = events
        .iter()
        .find_map(|ev| match ev {
            WireEvent::Response {
                headers,
                body_base64,
                http_version,
                ..
            } if headers.get("grpc-status").map(String::as_str) == Some("0") => {
                Some((http_version.clone(), body_base64.clone(), headers.clone()))
            }
            _ => None,
        })
        .ok_or_else(|| "missing logged gRPC status=0 response".to_string())?;
    assert_eq!(ok_resp_logged.0.as_deref(), Some("HTTP/2.0"));
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(
                ok_resp_logged
                    .1
                    .ok_or_else(|| "missing gRPC ok body_base64".to_string())?
            )
            .map_err(|error| error.to_string())?,
        GRPC_OK_RESP_BYTES
    );
    assert_eq!(
        ok_resp_logged.2.get("x-grpc-meta").map(String::as_str),
        Some("ok-meta")
    );

    let deny_resp_logged = events
        .iter()
        .find_map(|ev| match ev {
            WireEvent::Response {
                headers,
                body_base64,
                http_version,
                ..
            } if headers.get("grpc-status").map(String::as_str) == Some("7") => {
                Some((http_version.clone(), body_base64.clone(), headers.clone()))
            }
            _ => None,
        })
        .ok_or_else(|| "missing logged gRPC status=7 red-control response".to_string())?;
    assert_eq!(deny_resp_logged.0.as_deref(), Some("HTTP/2.0"));
    assert_eq!(
        deny_resp_logged.2.get("grpc-message").map(String::as_str),
        Some("denied")
    );
    assert!(
        deny_resp_logged
            .2
            .get("x-auth-token")
            .is_some_and(|v| v.starts_with("[redacted ")),
        "sensitive gRPC trailer must be redacted: {:?}",
        deny_resp_logged.2
    );
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(
                deny_resp_logged
                    .1
                    .ok_or_else(|| "missing gRPC deny body_base64".to_string())?
            )
            .map_err(|error| error.to_string())?,
        GRPC_DENY_RESP_BYTES
    );
    Ok(())
}

#[tokio::test]
async fn tls_h2_falls_back_to_http11_upstream_cleanly() -> Result<(), String> {
    let response = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 16\r\nconnection: close\r\n\r\nfrom-h1-upstream".to_vec();
    let (upstream_addr, upstream_client, body_rx, upstream_server) =
        start_tls_upstream("127.0.0.1:0", "localhost", response).await?;

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let mut feed = log.subscribe();
    let intercept_ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let intercept_task = tokio::spawn(serve_with_timeouts_and_shutdown(
        proxy_listener,
        Arc::clone(&log),
        Arc::clone(&intercept_ca),
        None,
        upstream_client,
        InterceptBudget::new(Duration::from_secs(3), Duration::from_secs(3)),
        InterceptConfig::default(),
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let authority = format!("localhost:{}", upstream_addr.port());
    let tls = open_connect_tls(proxy_addr, &authority, &intercept_ca, true).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut sender, conn) = client_http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .map_err(|error| error.to_string())?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = hyper::Request::builder()
        .method("GET")
        .uri(format!("https://{authority}/fallback"))
        .body(Full::new(Bytes::new()))
        .map_err(|error| error.to_string())?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(resp.status(), StatusCode::OK);
    let (body, _) = collect_h2_body_and_trailers(resp.into_body()).await?;
    assert_eq!(body, b"from-h1-upstream");

    drop(sender);
    let _ = timeout(Duration::from_secs(2), conn_task).await;
    let _ = shutdown_tx.send(());
    intercept_task.await.map_err(|error| error.to_string())??;
    assert!(body_rx.await.map_err(|error| error.to_string())?.is_empty());
    finish_server(upstream_server).await?;

    let events = drain_wire_events(&mut feed)?;
    assert!(events.iter().any(|ev| matches!(
        ev,
        WireEvent::Response {
            status: 200,
            http_version: Some(ver),
            body: Some(body),
            ..
        } if ver == "HTTP/2.0" && body == "from-h1-upstream"
    )));
    Ok(())
}

#[tokio::test]
async fn tls_websocket_bidirectional_relay_lossless_and_oversized_frame_red_control()
-> Result<(), String> {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let upstream_addr = upstream_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let upstream_ca = SessionCa::generate()?;
    let upstream_tls = upstream_ca.server_config_for("localhost")?;
    let upstream_client = upstream_client_for_ca(&upstream_ca)?;
    let oversized_reached_upstream = Arc::new(AtomicBool::new(false));
    let oversized_flag = Arc::clone(&oversized_reached_upstream);

    let upstream_task = tokio::spawn(async move {
        // Connection 1: normal bidirectional text, binary, ping/pong, close exchange.
        let (socket1, _) = upstream_listener
            .accept()
            .await
            .map_err(|error| error.to_string())?;
        let tls1 = TlsAcceptor::from(Arc::clone(&upstream_tls))
            .accept(socket1)
            .await
            .map_err(|error| error.to_string())?;
        #[allow(clippy::result_large_err)]
        let callback = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                        mut resp: tokio_tungstenite::tungstenite::handshake::server::Response|
         -> Result<
            tokio_tungstenite::tungstenite::handshake::server::Response,
            tokio_tungstenite::tungstenite::handshake::server::ErrorResponse,
        > {
            if let Some(proto) = req.headers().get(SEC_WEBSOCKET_PROTOCOL) {
                resp.headers_mut()
                    .insert(SEC_WEBSOCKET_PROTOCOL, proto.clone());
            }
            Ok(resp)
        };
        let mut ws1 = tokio_tungstenite::accept_hdr_async(tls1, callback)
            .await
            .map_err(|error| error.to_string())?;
        const MAX_CONN1_FRAMES: usize = 16;
        for _ in 0..MAX_CONN1_FRAMES {
            let Some(item) = ws1.next().await else {
                break;
            };
            match item.map_err(|error| error.to_string())? {
                Message::Text(text) if text.as_str() == "hello-ws" => {
                    ws1.send(Message::text("echo:hello-ws"))
                        .await
                        .map_err(|error| error.to_string())?;
                }
                Message::Binary(bytes) => {
                    assert_eq!(bytes.as_ref(), &[0xde, 0xad, 0xbe, 0xef]);
                    ws1.send(Message::binary(vec![0xca, 0xfe]))
                        .await
                        .map_err(|error| error.to_string())?;
                }
                Message::Ping(_) => {
                    // Flush auto-queued Pong immediately before any subsequent frame.
                    ws1.flush().await.map_err(|error| error.to_string())?;
                }
                Message::Text(text) if text.as_str() == "after-ping" => {
                    ws1.send(Message::text("echo:after-ping"))
                        .await
                        .map_err(|error| error.to_string())?;
                    ws1.send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Normal,
                        reason: Utf8Bytes::from_static("done"),
                    })))
                    .await
                    .map_err(|error| error.to_string())?;
                    break;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }

        // Connection 2: oversized frame red control (must never receive oversized binary).
        let (socket2, _) = upstream_listener
            .accept()
            .await
            .map_err(|error| error.to_string())?;
        let tls2 = TlsAcceptor::from(upstream_tls)
            .accept(socket2)
            .await
            .map_err(|error| error.to_string())?;
        let mut ws2 = tokio_tungstenite::accept_async_with_config(
            tls2,
            Some(ws_config(MAX_WS_FRAME_BYTES + 4096)),
        )
        .await
        .map_err(|error| error.to_string())?;
        const MAX_CONN2_FRAMES: usize = 8;
        for _ in 0..MAX_CONN2_FRAMES {
            match ws2.next().await {
                Some(Ok(Message::Binary(bytes))) if bytes.len() > MAX_WS_FRAME_BYTES => {
                    oversized_flag.store(true, Ordering::Release);
                    break;
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                _ => {}
            }
        }
        Ok::<(), String>(())
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let mut feed = log.subscribe();
    let sink = SharedCaptureSink::default();
    let lossless = Arc::new(LosslessLog::new(Box::new(sink.clone()), BODY_CAPTURE_LIMIT));
    let intercept_ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let intercept_task = tokio::spawn(serve_with_timeouts_and_shutdown(
        proxy_listener,
        Arc::clone(&log),
        Arc::clone(&intercept_ca),
        Some(Arc::clone(&lossless)),
        upstream_client,
        InterceptBudget::new(Duration::from_secs(3), Duration::from_secs(3)),
        InterceptConfig::default(),
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let authority = format!("localhost:{}", upstream_addr.port());

    // Connection 1: bidirectional relay + lossless WebSocket verification.
    let tls1 = open_connect_tls(proxy_addr, &authority, &intercept_ca, false).await?;
    let mut req1 = format!("wss://{authority}/ws")
        .into_client_request()
        .map_err(|error| error.to_string())?;
    req1.headers_mut()
        .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("chat.v1"));
    req1.headers_mut().insert(
        "authorization",
        HeaderValue::from_static("Bearer WS-SECRET-CANARY"),
    );
    let (mut client_ws1, resp1) = tokio_tungstenite::client_async(req1, tls1)
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(resp1.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp1
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok()),
        Some("chat.v1")
    );

    client_ws1
        .send(Message::text("hello-ws"))
        .await
        .map_err(|error| error.to_string())?;
    client_ws1
        .send(Message::binary(vec![0xde, 0xad, 0xbe, 0xef]))
        .await
        .map_err(|error| error.to_string())?;
    client_ws1
        .send(Message::Ping(Bytes::from_static(&[1, 2, 3])))
        .await
        .map_err(|error| error.to_string())?;
    client_ws1
        .send(Message::text("after-ping"))
        .await
        .map_err(|error| error.to_string())?;

    let mut saw_text1 = false;
    let mut saw_bin = false;
    let mut saw_pong = false;
    let mut saw_text2 = false;
    let mut saw_close = false;
    const MAX_CLIENT_READS: usize = 16;
    for _ in 0..MAX_CLIENT_READS {
        let Some(item) = timeout(Duration::from_secs(3), client_ws1.next())
            .await
            .map_err(|_| "client WS receive timed out".to_string())?
        else {
            break;
        };
        match item.map_err(|error| error.to_string())? {
            Message::Text(text) if text.as_str() == "echo:hello-ws" => saw_text1 = true,
            Message::Binary(bytes) if bytes.as_ref() == [0xca, 0xfe] => saw_bin = true,
            Message::Pong(bytes) if bytes.as_ref() == [1, 2, 3] => saw_pong = true,
            Message::Text(text) if text.as_str() == "echo:after-ping" => saw_text2 = true,
            Message::Close(Some(cf)) if u16::from(cf.code) == 1000 && cf.reason == "done" => {
                saw_close = true;
                break;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    assert!(saw_text1 && saw_bin && saw_pong && saw_text2 && saw_close);
    drop(client_ws1);

    // Connection 2: MAX_WS_FRAME_BYTES + 1 red control.
    let tls2 = open_connect_tls(proxy_addr, &authority, &intercept_ca, false).await?;
    let client_large_cfg = ws_config(MAX_WS_FRAME_BYTES + 4096);
    let (mut client_ws2, resp2) = tokio_tungstenite::client_async_with_config(
        format!("wss://{authority}/ws-limit"),
        tls2,
        Some(client_large_cfg),
    )
    .await
    .map_err(|error| error.to_string())?;
    assert_eq!(resp2.status(), StatusCode::SWITCHING_PROTOCOLS);
    let oversized_payload = vec![0xABu8; MAX_WS_FRAME_BYTES + 1];
    let send_failed = client_ws2
        .send(Message::binary(oversized_payload))
        .await
        .is_err();
    let mut rejected = send_failed;
    if !rejected {
        const MAX_REJECT_READS: usize = 8;
        for _ in 0..MAX_REJECT_READS {
            match timeout(Duration::from_secs(3), client_ws2.next()).await {
                Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_))) | Ok(None) => {
                    rejected = true;
                    break;
                }
                Ok(Some(Ok(_))) => {}
                Err(_) => break,
            }
        }
    }
    assert!(rejected, "oversized WS frame was not rejected");
    drop(client_ws2);

    upstream_task.await.map_err(|error| error.to_string())??;
    assert!(
        !oversized_reached_upstream.load(Ordering::Acquire),
        "oversized WS frame leaked to upstream"
    );

    let _ = shutdown_tx.send(());
    intercept_task.await.map_err(|error| error.to_string())??;

    let events = drain_wire_events(&mut feed)?;
    let wire_json = serde_json::to_string(&events).map_err(|error| error.to_string())?;
    assert!(!wire_json.contains("WS-SECRET-CANARY"));

    let upgrade_id = events
        .iter()
        .find_map(|ev| match ev {
            WireEvent::Response {
                id,
                status: 101,
                streamed: true,
                ..
            } => Some(*id),
            _ => None,
        })
        .ok_or_else(|| "missing 101 WebSocket upgrade response".to_string())?;

    let frames: Vec<&WireEvent> = events
        .iter()
        .filter(|ev| matches!(ev, WireEvent::WsFrame { id, .. } if *id == upgrade_id))
        .collect();
    assert!(
        frames.len() >= 7,
        "expected >= 7 WsFrame events for session {upgrade_id}, got {}",
        frames.len()
    );
    assert!(frames.iter().any(|ev| matches!(
        ev,
        WireEvent::WsFrame {
            side,
            opcode,
            masked: true,
            body: Some(body),
            ..
        } if side == "client" && opcode == "text" && body == "hello-ws"
    )));
    let expected_client_bin =
        base64::engine::general_purpose::STANDARD.encode([0xdeu8, 0xad, 0xbe, 0xef]);
    assert!(frames.iter().any(|ev| matches!(
        ev,
        WireEvent::WsFrame {
            side,
            opcode,
            masked: true,
            len: 4,
            body: Some(body),
            ..
        } if side == "client" && opcode == "binary" && *body == expected_client_bin
    )));
    assert!(frames.iter().any(|ev| matches!(
        ev,
        WireEvent::WsFrame {
            side,
            opcode,
            masked: true,
            ..
        } if side == "client" && opcode == "ping"
    )));
    assert!(frames.iter().any(|ev| matches!(
        ev,
        WireEvent::WsFrame {
            side,
            opcode,
            masked: false,
            ..
        } if side == "server" && opcode == "pong"
    )));
    assert!(frames.iter().any(|ev| matches!(
        ev,
        WireEvent::WsFrame {
            side,
            opcode,
            masked: false,
            close_code: Some(1000),
            body: Some(body),
            ..
        } if side == "server" && opcode == "close" && body == "done"
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        WireEvent::Note { text, .. } if text.contains("exceeded") && text.contains("byte limit")
    )));

    let ll_events = lossless_events(&sink)?;
    assert!(!format!("{ll_events:?}").contains("WS-SECRET-CANARY"));
    assert!(ll_events.iter().any(|ev| matches!(
        ev,
        LosslessEvent::ResponseHead {
            status: 101,
            stream: StreamKind::WebSocket,
            ..
        }
    )));
    assert!(ll_events.iter().any(|ev| matches!(
        ev,
        LosslessEvent::StreamFrame {
            stream: StreamKind::WebSocket,
            ..
        }
    )));
    assert!(ll_events.iter().any(|ev| matches!(
        ev,
        LosslessEvent::StreamEnd {
            stream: StreamKind::WebSocket,
            ..
        }
    )));
    Ok(())
}

#[tokio::test]
async fn plain_http_websocket_upgrade_relays_bidirectionally() -> Result<(), String> {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let upstream_addr = upstream_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let upstream_task = tokio::spawn(async move {
        let (socket, _) = upstream_listener
            .accept()
            .await
            .map_err(|error| error.to_string())?;
        let mut ws = tokio_tungstenite::accept_async(socket)
            .await
            .map_err(|error| error.to_string())?;
        const MAX_PLAIN_WS_MSGS: usize = 8;
        for _ in 0..MAX_PLAIN_WS_MSGS {
            let Some(item) = ws.next().await else {
                break;
            };
            match item.map_err(|error| error.to_string())? {
                Message::Text(text) => {
                    ws.send(Message::text(format!("plain-echo:{text}")))
                        .await
                        .map_err(|error| error.to_string())?;
                }
                Message::Binary(bytes) => {
                    assert_eq!(bytes.as_ref(), &[1, 2, 3]);
                    ws.send(Message::binary(vec![4, 5]))
                        .await
                        .map_err(|error| error.to_string())?;
                    ws.send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Normal,
                        reason: Utf8Bytes::from_static("plain-done"),
                    })))
                    .await
                    .map_err(|error| error.to_string())?;
                    break;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        Ok::<(), String>(())
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let mut feed = log.subscribe();
    let intercept_ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let intercept_task = tokio::spawn(serve_with_options_and_shutdown(
        proxy_listener,
        Arc::clone(&log),
        intercept_ca,
        None,
        InterceptOptions {
            allow_plain_http: true,
        },
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let mut socket = TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    let key = generate_key();
    let expected_accept = derive_accept_key(key.as_bytes());
    let upgrade_req = format!(
        "GET http://{upstream_addr}/ws HTTP/1.1\r\nHost: {upstream_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    socket
        .write_all(upgrade_req.as_bytes())
        .await
        .map_err(|error| error.to_string())?;

    let mut reader = BufReader::new(socket);
    let mut head = String::new();
    const MAX_UPGRADE_HEADER_LINES: usize = 64;
    let mut head_done = false;
    for _ in 0..MAX_UPGRADE_HEADER_LINES {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|error| error.to_string())?;
        if n == 0 {
            return Err("unexpected EOF in plain-HTTP 101 response".to_string());
        }
        head.push_str(&line);
        if line == "\r\n" {
            head_done = true;
            break;
        }
    }
    assert!(head_done, "101 response head exceeded line bound");
    assert!(head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(head.contains(&format!("Sec-WebSocket-Accept: {expected_accept}\r\n")));

    let leftover = reader.buffer().to_vec();
    let mut client_ws = if leftover.is_empty() {
        WebSocketStream::from_raw_socket(reader.into_inner(), Role::Client, None).await
    } else {
        WebSocketStream::from_partially_read(reader.into_inner(), leftover, Role::Client, None)
            .await
    };
    client_ws
        .send(Message::text("plain-hi"))
        .await
        .map_err(|error| error.to_string())?;
    client_ws
        .send(Message::binary(vec![1, 2, 3]))
        .await
        .map_err(|error| error.to_string())?;

    let mut got_text = false;
    let mut got_bin = false;
    let mut got_close = false;
    const MAX_PLAIN_CLIENT_READS: usize = 8;
    for _ in 0..MAX_PLAIN_CLIENT_READS {
        let Some(item) = timeout(Duration::from_secs(3), client_ws.next())
            .await
            .map_err(|_| "plain WS receive timed out".to_string())?
        else {
            break;
        };
        match item.map_err(|error| error.to_string())? {
            Message::Text(text) if text.as_str() == "plain-echo:plain-hi" => got_text = true,
            Message::Binary(bytes) if bytes.as_ref() == [4, 5] => got_bin = true,
            Message::Close(Some(cf)) if u16::from(cf.code) == 1000 => {
                got_close = true;
                break;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    assert!(got_text && got_bin && got_close);
    drop(client_ws);

    upstream_task.await.map_err(|error| error.to_string())??;
    let _ = shutdown_tx.send(());
    intercept_task.await.map_err(|error| error.to_string())??;

    let events = drain_wire_events(&mut feed)?;
    let upgrade_id = events
        .iter()
        .find_map(|ev| match ev {
            WireEvent::Response {
                id,
                status: 101,
                streamed: true,
                ..
            } => Some(*id),
            _ => None,
        })
        .ok_or_else(|| "missing plain-HTTP 101 response event".to_string())?;
    assert!(events.iter().any(|ev| matches!(
        ev,
        WireEvent::WsFrame {
            id,
            side,
            opcode,
            body: Some(body),
            ..
        } if *id == upgrade_id && side == "client" && opcode == "text" && body == "plain-hi"
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        WireEvent::WsFrame {
            id,
            side,
            opcode,
            ..
        } if *id == upgrade_id && side == "server" && opcode == "binary"
    )));
    Ok(())
}

#[tokio::test]
async fn ws_frame_log_cap_emits_single_truncation_note_and_relays_all_frames() -> Result<(), String>
{
    const TEST_CAP: u64 = 3;
    const TOTAL_SENT: usize = 5;

    let (client_end, proxy_client_end) = tokio::io::duplex(64 * 1024);
    let (proxy_upstream_end, upstream_end) = tokio::io::duplex(64 * 1024);

    let client_ws = WebSocketStream::from_raw_socket(client_end, Role::Client, None).await;
    let proxy_client_ws =
        WebSocketStream::from_raw_socket(Box::new(proxy_client_end) as BoxedIo, Role::Server, None)
            .await;
    let proxy_upstream_ws = WebSocketStream::from_raw_socket(
        Box::new(proxy_upstream_end) as BoxedIo,
        Role::Client,
        None,
    )
    .await;
    let upstream_ws = WebSocketStream::from_raw_socket(upstream_end, Role::Server, None).await;

    let log = WireLog::new(None).map_err(|error| error.to_string())?;
    let mut feed = log.subscribe();

    let relay_fut = relay_ws_streams(
        proxy_client_ws,
        proxy_upstream_ws,
        77,
        &log,
        None,
        Duration::from_secs(3),
        TEST_CAP,
    );
    let client_fut = async move {
        let mut ws = client_ws;
        for index in 0..TOTAL_SENT {
            ws.send(Message::text(format!("f{index}")))
                .await
                .map_err(|error| error.to_string())?;
        }
        ws.send(Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: Utf8Bytes::from_static("end"),
        })))
        .await
        .map_err(|error| error.to_string())?;
        Ok::<(), String>(())
    };
    let upstream_fut = async move {
        let mut ws = upstream_ws;
        let mut received = Vec::new();
        const MAX_RECV: usize = 16;
        for _ in 0..MAX_RECV {
            let Some(item) = ws.next().await else {
                break;
            };
            match item.map_err(|error| error.to_string())? {
                Message::Text(text) => received.push(text.to_string()),
                Message::Close(_) => break,
                _ => {}
            }
        }
        Ok::<Vec<String>, String>(received)
    };

    let (relay_res, client_res, upstream_res) = tokio::join!(relay_fut, client_fut, upstream_fut);
    relay_res?;
    client_res?;
    let received = upstream_res?;
    assert_eq!(received, vec!["f0", "f1", "f2", "f3", "f4"]);

    let events = drain_wire_events(&mut feed)?;
    let frame_indices: Vec<u64> = events
        .iter()
        .filter_map(|ev| match ev {
            WireEvent::WsFrame {
                id: 77,
                frame_index,
                ..
            } => Some(*frame_index),
            _ => None,
        })
        .collect();
    assert_eq!(frame_indices, vec![0, 1, 2]);

    let cap_notes: Vec<&str> = events
        .iter()
        .filter_map(|ev| match ev {
            WireEvent::Note { text, .. } if text.contains("frame log cap (3)") => {
                Some(text.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        cap_notes.len(),
        1,
        "truncation note must be emitted exactly once, got {cap_notes:?}"
    );
    Ok(())
}

#[tokio::test]
async fn intercept_mock_closes_keep_alive_on_request_body_suppresses_head_body_and_logs_lossless()
-> Result<(), String> {
    let base_dir = std::env::temp_dir().join(format!(
        "wiretap-intercept-mock-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&base_dir).map_err(|error| error.to_string())?;
    let engine = Arc::new(
        crate::rules::RuleEngine::from_toml_str(
            concat!(
                "[[rules]]\n",
                "id = \"mock-body\"\n",
                "[rules.match]\n",
                "path = \"/mocked\"\n",
                "[rules.action.mock]\n",
                "status = 200\n",
                "headers = { \"content-type\" = \"text/plain\", \"content-length\" = \"9999\", \"set-cookie\" = \"sid=MOCK-SECRET\" }\n",
                "body = \"hello-mock\"\n",
            ),
            &base_dir,
        )
        .map_err(|error| error.to_string())?,
    );
    let lossless_path = base_dir.join("lossless.jsonl");
    let lossless_path_str = lossless_path.to_string_lossy().into_owned();
    let lossless = Arc::new(LosslessLog::create(&lossless_path_str, 1024 * 1024)?);
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy_addr = listener.local_addr().map_err(|error| error.to_string())?;
    let config = InterceptConfig {
        allow_http2: false,
        allow_plain_http: true,
        rules: Some(engine),
        stream_tap: None,
    };
    let proxy_log = Arc::clone(&log);
    let proxy_lossless = Arc::clone(&lossless);
    let proxy_task = tokio::spawn(async move {
        let _ = serve_with_config_and_shutdown(
            listener,
            proxy_log,
            ca,
            Some(proxy_lossless),
            config,
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await;
    });

    // 1. POST with a body containing a smuggled GET request line: mock MUST close keep-alive
    // and emit exact content-length (10, not the rule's bogus 9999) + connection: close.
    let smuggled = "GET http://example.test/smuggled HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let mut tcp1 = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    let post_req = format!(
        "POST http://example.test/mocked HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{smuggled}",
        smuggled.len()
    );
    tcp1.write_all(post_req.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    tcp1.flush().await.map_err(|error| error.to_string())?;
    let mut resp1 = Vec::new();
    timeout(Duration::from_secs(3), tcp1.read_to_end(&mut resp1))
        .await
        .map_err(|_| "POST mock response timed out waiting for EOF".to_string())?
        .map_err(|error| error.to_string())?;
    let resp1_text = String::from_utf8_lossy(&resp1);
    assert!(
        resp1_text.starts_with("HTTP/1.1 200 OK\r\n"),
        "{resp1_text}"
    );
    assert!(
        resp1_text
            .to_ascii_lowercase()
            .contains("content-length: 10\r\n"),
        "{resp1_text}"
    );
    assert!(
        resp1_text
            .to_ascii_lowercase()
            .contains("connection: close\r\n"),
        "{resp1_text}"
    );
    assert!(resp1_text.ends_with("\r\n\r\nhello-mock"), "{resp1_text}");
    assert_eq!(
        resp1_text.matches("HTTP/1.1 ").count(),
        1,
        "smuggled body must never be parsed as a second HTTP request: {resp1_text}"
    );

    // 2. HEAD request to mocked path MUST suppress response body bytes on the wire.
    let mut tcp2 = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    let head_req = "HEAD http://example.test/mocked HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    tcp2.write_all(head_req.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    tcp2.flush().await.map_err(|error| error.to_string())?;
    let mut resp2 = Vec::new();
    timeout(Duration::from_secs(3), tcp2.read_to_end(&mut resp2))
        .await
        .map_err(|_| "HEAD mock response timed out".to_string())?
        .map_err(|error| error.to_string())?;
    let resp2_text = String::from_utf8_lossy(&resp2);
    assert!(
        resp2_text.starts_with("HTTP/1.1 200 OK\r\n"),
        "{resp2_text}"
    );
    assert!(
        resp2_text.ends_with("\r\n\r\n"),
        "HEAD mock must not send body bytes: {resp2_text}"
    );

    let _ = shutdown_tx.send(());
    let _ = proxy_task.await;
    lossless
        .flush_barrier()
        .map_err(|error| error.to_string())?;

    let lossless_text =
        std::fs::read_to_string(&lossless_path).map_err(|error| error.to_string())?;
    let _ = std::fs::remove_dir_all(&base_dir);
    let req_count = lossless_text
        .lines()
        .filter(|line| line.contains("\"kind\":\"request\""))
        .count();
    let resp_count = lossless_text
        .lines()
        .filter(|line| line.contains("\"kind\":\"response\""))
        .count();
    assert_eq!(
        req_count, 2,
        "expected 2 lossless requests (no smuggled 3rd): {lossless_text}"
    );
    assert_eq!(
        resp_count, 2,
        "expected 2 lossless responses matching mocked requests: {lossless_text}"
    );
    assert!(
        !lossless_text.contains("MOCK-SECRET"),
        "lossless mock response must redact set-cookie value: {lossless_text}"
    );
    Ok(())
}

#[tokio::test]
async fn h2_tls_intercept_passively_captures_provider_sse_stream() -> Result<(), String> {
    use crate::provider_streams::{ProviderFilter, ProviderId, StreamTapSink, WireProtocol};

    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let upstream_addr = upstream_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let upstream_ca = SessionCa::generate()?;
    let upstream_tls = upstream_ca.server_config_for_alpn("localhost", true)?;
    let upstream_client = upstream_client_for_ca(&upstream_ca)?;

    let sse_chunks: Vec<&'static [u8]> = vec![
        b"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_h2\",\"model\":\"gpt-5.4\"}}\n\n",
        b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"h2-passive\"}\n\n",
        b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_h2\",\"status\":\"completed\",\"usage\":{\"input_tokens\":30,\"output_tokens\":10}}}\n\n",
    ];
    let expected_wire: Vec<u8> = sse_chunks.concat();

    let upstream_task = tokio::spawn(async move {
        let (socket, _) = upstream_listener
            .accept()
            .await
            .map_err(|error| error.to_string())?;
        let tls = TlsAcceptor::from(upstream_tls)
            .accept(socket)
            .await
            .map_err(|error| error.to_string())?;
        let chunks = sse_chunks.clone();
        let service = service_fn(move |_req: hyper::Request<Incoming>| {
            let chunks = chunks.clone();
            async move {
                let s =
                    futures::stream::iter(chunks.into_iter().map(|c| {
                        Ok::<Frame<Bytes>, io::Error>(Frame::data(Bytes::from_static(c)))
                    }));
                let body = StreamBody::new(s).boxed_unsync();
                let resp = hyper::Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(body)
                    .map_err(io::Error::other)?;
                Ok::<hyper::Response<TestH2Body>, io::Error>(resp)
            }
        });
        server_http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
            .map_err(|error| error.to_string())
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let intercept_ca = Arc::new(SessionCa::generate()?);
    let stream_tap = Arc::new(StreamTapSink::open(
        None,
        ProviderFilter::allow_all(),
        Some("opencode".to_string()),
    )?);
    let config = InterceptConfig {
        allow_plain_http: true,
        allow_http2: true,
        rules: None,
        stream_tap: Some(Arc::clone(&stream_tap)),
    };
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let intercept_task = tokio::spawn(serve_with_timeouts_and_shutdown(
        proxy_listener,
        Arc::clone(&log),
        Arc::clone(&intercept_ca),
        None,
        upstream_client,
        InterceptBudget::new(Duration::from_secs(3), Duration::from_secs(3)),
        config,
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let authority = format!("localhost:{}", upstream_addr.port());
    let tls = open_connect_tls(proxy_addr, &authority, &intercept_ca, true).await?;
    let (mut sender, conn) = client_http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .map_err(|error| error.to_string())?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = hyper::Request::builder()
        .method("POST")
        .uri(format!("https://{authority}/v1/responses"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(
            br#"{"model":"gpt-5.4","stream":true}"#,
        )))
        .map_err(|error| error.to_string())?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(resp.status(), StatusCode::OK);
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|error| error.to_string())?
        .to_bytes();
    assert_eq!(collected.as_ref(), expected_wire.as_slice());

    drop(sender);
    let _ = conn_task.await;
    let _ = shutdown_tx.send(());
    let _ = intercept_task.await;
    let _ = upstream_task.await;

    let summaries = stream_tap.summaries_snapshot();
    assert_eq!(summaries.len(), 1, "H2 stream tap should record 1 summary");
    let s = &summaries[0];
    assert_eq!(s.provider, ProviderId::LocalRouter);
    assert_eq!(s.protocol, WireProtocol::OpenAiResponses);
    assert_eq!(s.harness.as_deref(), Some("opencode"));
    assert_eq!(s.model.as_deref(), Some("gpt-5.4"));
    assert_eq!(s.usage.input_tokens, Some(30));
    assert_eq!(s.usage.output_tokens, Some(10));
    assert_eq!(s.text_bytes, 10);
    assert!(s.completed);
    Ok(())
}
