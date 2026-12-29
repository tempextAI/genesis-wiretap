use super::*;
use tokio::net::TcpListener;

#[test]
fn is_websocket_upgrade_checks_method_and_required_headers() -> Result<(), String> {
    let mut headers = HeaderMap::new();
    headers.insert("upgrade", HeaderValue::from_static("websocket"));
    headers.insert(
        "connection",
        HeaderValue::from_static("keep-alive, Upgrade"),
    );
    headers.insert(
        "sec-websocket-key",
        HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
    );
    assert!(is_websocket_upgrade(&headers, &Method::GET));
    assert!(!is_websocket_upgrade(&headers, &Method::POST));

    headers.remove("sec-websocket-key");
    assert!(!is_websocket_upgrade(&headers, &Method::GET));
    Ok(())
}

#[test]
fn parse_ws_target_rejects_userinfo_controls_and_bad_schemes() -> Result<(), String> {
    let valid = parse_ws_target("ws://127.0.0.1:8080")?;
    assert_eq!(valid.host, "127.0.0.1");
    assert_eq!(valid.port, 8080);
    assert!(!valid.tls);
    assert_eq!(valid.request_uri, "ws://127.0.0.1:8080/");

    let bad_urls = [
        "http://127.0.0.1:8080/ws",
        "ws://user:pass@127.0.0.1:8080/ws",
        "wss://127.0.0.1:0/ws",
        "ws://127.0.0.1:8080/ws#frag",
        "ws://127.0.0.1:8080/ws\r\nInjected: 1",
        "",
    ];
    let mut rejected = 0usize;
    for bad in bad_urls {
        assert!(
            parse_ws_target(bad).is_err(),
            "accepted invalid URL {bad:?}"
        );
        rejected += 1;
    }
    assert_eq!(rejected, bad_urls.len());
    Ok(())
}

#[tokio::test]
async fn replay_ws_frames_sends_and_collects_frames_and_rejects_bad_inputs() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let addr = listener.local_addr().map_err(|error| error.to_string())?;
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.map_err(|error| error.to_string())?;
        let mut ws = tokio_tungstenite::accept_async(socket)
            .await
            .map_err(|error| error.to_string())?;
        const MAX_SERVER_FRAMES: usize = 8;
        for _ in 0..MAX_SERVER_FRAMES {
            let Some(item) = ws.next().await else {
                break;
            };
            match item.map_err(|error| error.to_string())? {
                TsMessage::Text(text) => {
                    ws.send(TsMessage::text(format!("echo:{text}")))
                        .await
                        .map_err(|error| error.to_string())?;
                }
                TsMessage::Binary(bytes) => {
                    let mut reply = b"bin:".to_vec();
                    reply.extend_from_slice(&bytes);
                    ws.send(TsMessage::binary(reply))
                        .await
                        .map_err(|error| error.to_string())?;
                    ws.send(TsMessage::Close(Some(TsCloseFrame {
                        code: TsCloseCode::Normal,
                        reason: TsUtf8Bytes::from_static("done"),
                    })))
                    .await
                    .map_err(|error| error.to_string())?;
                    break;
                }
                _ => {}
            }
        }
        Ok::<(), String>(())
    });

    let bin_b64 = base64::engine::general_purpose::STANDARD.encode([0xdeu8, 0xad]);
    let report = replay_ws_frames(
        &format!("ws://{addr}/echo"),
        &[
            WsReplayFrame {
                opcode: "text".to_string(),
                body: "hello".to_string(),
            },
            WsReplayFrame {
                opcode: "binary".to_string(),
                body: bin_b64,
            },
        ],
        Duration::from_secs(3),
    )
    .await?;
    server.await.map_err(|error| error.to_string())??;

    assert_eq!(report.sent, 2);
    assert_eq!(report.received.len(), 3);
    assert_eq!(report.received[0].opcode, "text");
    assert_eq!(report.received[0].body, "echo:hello");
    assert_eq!(report.received[1].opcode, "binary");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&report.received[1].body)
            .map_err(|error| error.to_string())?,
        b"bin:\xde\xad"
    );
    assert_eq!(report.received[2].opcode, "close");
    assert_eq!(report.received[2].body, "done");

    // Red controls: invalid scheme and unknown opcode must fail.
    assert!(
        replay_ws_frames("http://127.0.0.1:1/ws", &[], Duration::from_secs(1))
            .await
            .is_err()
    );
    assert!(
        encode_replay_frame(&WsReplayFrame {
            opcode: "bogus".to_string(),
            body: String::new(),
        })
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn handle_websocket_proxy_relays_frames_and_enforces_semaphore_cap() -> Result<(), String> {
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
        let mut ws = tokio_tungstenite::accept_hdr_async(socket, callback)
            .await
            .map_err(|error| error.to_string())?;
        const MAX_UPSTREAM_MSGS: usize = 8;
        for _ in 0..MAX_UPSTREAM_MSGS {
            let Some(item) = ws.next().await else {
                break;
            };
            match item.map_err(|error| error.to_string())? {
                TsMessage::Text(text) => {
                    ws.send(TsMessage::text(format!("srv:{text}")))
                        .await
                        .map_err(|error| error.to_string())?;
                }
                TsMessage::Close(_) => {
                    ws.flush().await.map_err(|error| error.to_string())?;
                    break;
                }
                _ => {}
            }
        }
        Ok::<(), String>(())
    });

    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let mut feed = log.subscribe();
    let inflight = Arc::new(Semaphore::new(1));
    let upstream_base = format!("http://{upstream_addr}");

    let app_upstream = upstream_base.clone();
    let app_log = Arc::clone(&log);
    let app_inflight = Arc::clone(&inflight);
    let app = axum::Router::new().fallback(move |request: Request| {
        let u = app_upstream.clone();
        let l = Arc::clone(&app_log);
        let s = Arc::clone(&app_inflight);
        async move { handle_websocket_proxy(u, l, s, request).await }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let proxy_task = tokio::spawn(async move {
        // Test server task ends when aborted after assertions complete.
        let _ = axum::serve(proxy_listener, app).await;
    });

    // Connect first WebSocket client through proxy with subprotocol.
    let mut req = format!("ws://{proxy_addr}/chat")
        .into_client_request()
        .map_err(|error| error.to_string())?;
    req.headers_mut()
        .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("chat.v1"));
    let tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    let (mut client_ws, resp) = tokio_tungstenite::client_async(req, tcp)
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok()),
        Some("chat.v1")
    );

    // Red control: while first WS holds the only permit, a second WS upgrade gets 503.
    let tcp2 = TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    let second = tokio_tungstenite::client_async(format!("ws://{proxy_addr}/chat"), tcp2).await;
    match second {
        Err(WsError::Http(err_resp)) => {
            assert_eq!(err_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        other => {
            return Err(format!(
                "expected 503 when semaphore exhausted, got {other:?}"
            ));
        }
    }

    client_ws
        .send(TsMessage::text("ping-proxy"))
        .await
        .map_err(|error| error.to_string())?;
    let reply = client_ws
        .next()
        .await
        .ok_or_else(|| "missing proxy ws reply".to_string())?
        .map_err(|error| error.to_string())?;
    assert_eq!(reply, TsMessage::text("srv:ping-proxy"));
    client_ws
        .send(TsMessage::Close(Some(TsCloseFrame {
            code: TsCloseCode::Normal,
            reason: TsUtf8Bytes::from_static("bye"),
        })))
        .await
        .map_err(|error| error.to_string())?;
    drop(client_ws);

    upstream_task.await.map_err(|error| error.to_string())??;
    proxy_task.abort();
    // Aborted test server task returns JoinError::Cancelled.
    let _ = proxy_task.await;

    const MAX_EVENTS: usize = 64;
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
    assert!(events.iter().any(|ev| matches!(
        ev,
        WireEvent::Response {
            status: 101,
            streamed: true,
            ..
        }
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        WireEvent::WsFrame {
            side,
            opcode,
            body: Some(body),
            ..
        } if side == "client" && opcode == "text" && body == "ping-proxy"
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        WireEvent::WsFrame {
            side,
            opcode,
            body: Some(body),
            ..
        } if side == "server" && opcode == "text" && body == "srv:ping-proxy"
    )));
    Ok(())
}

#[tokio::test]
async fn proxy_ws_capture_is_recorded_and_replayable_via_ws_replay_endpoint() -> Result<(), String>
{
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let upstream_addr = upstream_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let upstream_task = tokio::spawn(async move {
        // Serve 2 sequential WebSocket connections: initial captured session + ws-replay.
        for _ in 0..2 {
            let (socket, _) = upstream_listener
                .accept()
                .await
                .map_err(|error| error.to_string())?;
            let mut ws = tokio_tungstenite::accept_async(socket)
                .await
                .map_err(|error| error.to_string())?;
            if let Some(Ok(TsMessage::Text(text))) = ws.next().await {
                ws.send(TsMessage::text(format!("echo:{text}")))
                    .await
                    .map_err(|error| error.to_string())?;
                ws.send(TsMessage::Close(None))
                    .await
                    .map_err(|error| error.to_string())?;
                ws.flush().await.map_err(|error| error.to_string())?;
            }
        }
        Ok::<(), String>(())
    });

    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let state = super::super::ProxyState::new(format!("http://{upstream_addr}"), log, None)
        .map_err(|error| error.to_string())?;
    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|error| error.to_string())?;
    let app = super::super::router(state.with_listen_addr(proxy_addr));
    let proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, app).await;
    });

    // 1. Capture a real WebSocket session through proxy::router.
    let client_tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    let (mut client_ws, _) =
        tokio_tungstenite::client_async(format!("ws://{proxy_addr}/ws-room"), client_tcp)
            .await
            .map_err(|error| error.to_string())?;
    client_ws
        .send(TsMessage::text("hello-1"))
        .await
        .map_err(|error| error.to_string())?;
    let reply = client_ws
        .next()
        .await
        .ok_or_else(|| "missing echo from proxy".to_string())?
        .map_err(|error| error.to_string())?;
    assert!(matches!(reply, TsMessage::Text(ref t) if t.as_str() == "echo:hello-1"));
    drop(client_ws);

    let http = crate::http_client::HttpClient::new().map_err(|error| error.to_string())?;
    let origin = format!("http://{proxy_addr}");

    // Red control 1: missing Origin with declared >2 MiB body fails closed with 403
    // BEFORE reading any body bytes (raw socket avoids loopback EPIPE during early close).
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut raw = TcpStream::connect(proxy_addr)
            .await
            .map_err(|error| error.to_string())?;
        let head = format!(
            "POST /__wiretap/ws-replay HTTP/1.1\r\nHost: {proxy_addr}\r\nContent-Length: 2097184\r\nConnection: close\r\n\r\n"
        );
        raw.write_all(head.as_bytes())
            .await
            .map_err(|error| error.to_string())?;
        let mut buf = vec![0u8; 512];
        let read = tokio::time::timeout(Duration::from_secs(3), raw.read(&mut buf))
            .await
            .map_err(|_| "timed out waiting for pre-body 403".to_string())?
            .map_err(|error| error.to_string())?;
        let head_reply = String::from_utf8_lossy(&buf[..read]);
        assert!(
            head_reply.starts_with("HTTP/1.1 403 "),
            "expected pre-body 403 Forbidden, got: {head_reply:?}"
        );
    }

    // Red control 2: exceeding MAX_WS_LOGGED_FRAMES fails closed with 400 Bad Request.
    let too_many: Vec<WsReplayFrame> = (0..=(MAX_WS_LOGGED_FRAMES as usize))
        .map(|_| WsReplayFrame {
            opcode: "text".to_string(),
            body: "x".to_string(),
        })
        .collect();
    let over_cap_body = serde_json::to_vec(&serde_json::json!({
        "id": 0,
        "frames": too_many,
    }))
    .map_err(|error| error.to_string())?;
    let over_cap = http
        .post(format!("{origin}/__wiretap/ws-replay"))
        .header("origin", &origin)
        .header("content-type", "application/json")
        .body(over_cap_body)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(over_cap.status(), StatusCode::BAD_REQUEST);

    // 2. Same-origin POST /__wiretap/ws-replay for captured WS id 0 succeeds with 200 OK.
    let replay_body = serde_json::to_vec(&serde_json::json!({
        "id": 0,
        "frames": [{ "opcode": "text", "body": "replayed-msg" }],
    }))
    .map_err(|error| error.to_string())?;
    let replay_resp = http
        .post(format!("{origin}/__wiretap/ws-replay"))
        .header("origin", &origin)
        .header("content-type", "application/json")
        .body(replay_body)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let report: WsReplayReport = serde_json::from_slice(
        &replay_resp
            .bytes()
            .await
            .map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    assert_eq!(report.sent, 1);
    assert!(
        report
            .received
            .iter()
            .any(|f| f.opcode == "text" && f.body == "echo:replayed-msg"),
        "unexpected replay frames: {:?}",
        report.received
    );

    upstream_task.await.map_err(|error| error.to_string())??;
    proxy_task.abort();
    let _ = proxy_task.await;
    Ok(())
}
