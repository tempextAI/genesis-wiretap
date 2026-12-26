//! Proxy round trip: spawn a tiny in-process upstream, run the wiretap proxy
//! in front of it, and prove (a) bodies pass unchanged, (b) the wire log
//! captured both directions with timing, (c) the console surface serves.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use futures::StreamExt;
use genesis_wiretap::contracts::MAX_REQUEST_BYTES;
use genesis_wiretap::http_client::{self, HttpClient};
use genesis_wiretap::log::{WireEvent, WireLog};
use genesis_wiretap::proxy::{ProxyState, router};
use genesis_wiretap::security::{LEASE_HEADER, LeaseAuthorizer};

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn spawn_app(app: axum::Router) -> std::io::Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        // Test fixture server runs until the test runtime drops.
        let _ = axum::serve(listener, app).await;
    });
    Ok(format!("http://{addr}"))
}

#[tokio::test]
async fn bodies_pass_unchanged_and_both_directions_are_logged() -> TestResult {
    // Upstream: one GET with a JSON body, one POST echoing its input.
    let upstream = axum::Router::new()
        .route(
            "/api/health",
            get(|| async { axum::Json(serde_json::json!({ "healthy": true })) }),
        )
        .route(
            "/api/echo",
            post(|body: String| async move { ([("content-type", "application/json")], body) }),
        );
    let upstream_url = spawn_app(upstream).await?;

    let dir = std::env::temp_dir().join(format!("wiretap-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let log = Arc::new(WireLog::new(Some(log_path_str))?);
    let proxy_url = spawn_app(router(ProxyState::new(
        upstream_url,
        log.clone(),
        Some(log_path_str.to_string()),
    )?))
    .await?;

    // GET through the proxy: the body is unchanged.
    let started = std::time::Instant::now();
    let resp = http_client::get(format!("{proxy_url}/api/health")).await?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.text().await?, r#"{"healthy":true}"#);

    // POST through the proxy: echo preserved, including key order.
    let payload = r#"{"zeta":1,"alpha":{"nested":true}}"#;
    let resp = HttpClient::new()?
        .post(format!("{proxy_url}/api/echo"))
        .header("content-type", "application/json")
        .body(payload)
        .send()
        .await?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.text().await?, payload);

    // Console surface serves the embedded UI.
    let console = http_client::get(format!("{proxy_url}/__wiretap/")).await?;
    assert_eq!(console.status().as_u16(), 200);
    assert!(console.text().await?.contains("genesis-wiretap"));

    // The wire log carries both directions with ids pairing them.
    log.flush_barrier()?;
    let text = std::fs::read_to_string(&log_path)?;
    let events: Vec<WireEvent> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let requests: Vec<&WireEvent> = events
        .iter()
        .filter(|e| matches!(e, WireEvent::Request { .. }))
        .collect();
    let responses: Vec<&WireEvent> = events
        .iter()
        .filter(|e| matches!(e, WireEvent::Response { .. }))
        .collect();
    assert_eq!(requests.len(), 2, "two requests logged");
    assert_eq!(responses.len(), 2, "two responses logged");
    match responses[0] {
        WireEvent::Response {
            status,
            body,
            ms,
            streamed,
            ..
        } => {
            assert_eq!(*status, 200);
            assert_eq!(body.as_deref(), Some(r#"{"healthy":true}"#));
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            assert!(*ms > 0.0 && *ms < elapsed, "{ms} of {elapsed} ms");
            assert!(!streamed);
        }
        _ => return Err("expected first response event".into()),
    }
    // Request/response ids pair up.
    let req_id = match requests[1] {
        WireEvent::Request { id, .. } => *id,
        _ => return Err("expected second request event".into()),
    };
    let resp_id = match responses[1] {
        WireEvent::Response { id, .. } => *id,
        _ => return Err("expected second response event".into()),
    };
    assert_eq!(req_id, resp_id);

    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn upstream_down_returns_bad_gateway_not_a_hang() -> TestResult {
    let log = Arc::new(WireLog::new(None)?);
    let proxy_url = spawn_app(router(ProxyState::new(
        "http://127.0.0.1:1".to_string(), // nothing listens here
        log,
        None,
    )?))
    .await?;
    let resp = http_client::get(format!("{proxy_url}/api/health")).await?;
    assert_eq!(resp.status().as_u16(), 502);
    Ok(())
}

fn host_port(url: &str) -> String {
    url.trim_start_matches("http://")
        .trim_start_matches("https://")
        .to_string()
}

async fn raw_exchange(
    addr: &str,
    request: &str,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    stream.write_all(request.as_bytes()).await?;
    let mut buf = vec![0u8; 8192];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await??;
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    Ok((status, text))
}

#[tokio::test]
async fn credentials_transit_but_are_absent_from_capture_and_replay() -> TestResult {
    let upstream = axum::Router::new().route(
        "/secure",
        get(|headers: HeaderMap| async move {
            let allowed = headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                == Some("Bearer TOKEN_CANARY")
                && headers.get("cookie").and_then(|value| value.to_str().ok())
                    == Some("session=COOKIE_CANARY")
                && headers
                    .get("x-api-key")
                    .and_then(|value| value.to_str().ok())
                    == Some("KEY_CANARY")
                && headers
                    .get(LEASE_HEADER)
                    .and_then(|value| value.to_str().ok())
                    == Some("LEASE_CANARY");
            let status = if allowed {
                axum::http::StatusCode::OK
            } else {
                axum::http::StatusCode::FORBIDDEN
            };
            (status, [("set-cookie", "session=COOKIE_CANARY")], "ok")
        }),
    );
    let upstream_url = spawn_app(upstream).await?;
    let dir = std::env::temp_dir().join(format!("wiretap-cred-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let log = Arc::new(WireLog::new(Some(log_path_str))?);
    let state = ProxyState::new(upstream_url, log.clone(), Some(log_path_str.to_string()))?;
    let recents = state.recents.clone();
    let proxy_url = spawn_app(router(state)).await?;

    let resp = HttpClient::new()?
        .get(format!("{proxy_url}/secure"))
        .header("authorization", "Bearer TOKEN_CANARY")
        .header("cookie", "session=COOKIE_CANARY")
        .header("x-api-key", "KEY_CANARY")
        .header(LEASE_HEADER, "LEASE_CANARY")
        .send()
        .await?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok()),
        Some("session=COOKIE_CANARY")
    );
    assert_eq!(resp.text().await?, "ok");

    log.flush_barrier()?;
    let log_text = std::fs::read_to_string(&log_path)?;
    for canary in [
        "TOKEN_CANARY",
        "COOKIE_CANARY",
        "KEY_CANARY",
        "LEASE_CANARY",
    ] {
        assert!(
            !log_text.contains(canary),
            "capture log leaked {canary}: {log_text}"
        );
    }

    let stored_headers = {
        let guard = recents.lock().map_err(|error| error.to_string())?;
        guard
            .front()
            .ok_or("missing stored request")?
            .1
            .headers
            .clone()
    };
    for name in ["authorization", "cookie", "x-api-key", LEASE_HEADER] {
        assert!(
            !stored_headers
                .keys()
                .any(|key| key.eq_ignore_ascii_case(name)),
            "stored replay headers retained {name}"
        );
    }

    let served = http_client::get(format!("{proxy_url}/__wiretap/log"))
        .await?
        .text()
        .await?;
    for canary in [
        "TOKEN_CANARY",
        "COOKIE_CANARY",
        "KEY_CANARY",
        "LEASE_CANARY",
    ] {
        assert!(!served.contains(canary), "log endpoint leaked {canary}");
    }

    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn vendor_key_headers_transit_but_are_not_logged() -> TestResult {
    const NAMES: [&str; 4] = [
        "Ocp-Apim-Subscription-Key",
        "X-Functions-Key",
        "X-Auth-Key",
        "Cf-Access-Jwt-Assertion",
    ];
    let upstream = axum::Router::new().route(
        "/keys",
        get(|headers: HeaderMap| async move {
            let arrived = NAMES
                .iter()
                .all(|name| headers.get(*name).is_some_and(|value| value == "CANARY"));
            if arrived {
                axum::http::StatusCode::OK
            } else {
                axum::http::StatusCode::FORBIDDEN
            }
        }),
    );
    let log = Arc::new(WireLog::new(None)?);
    let mut feed = log.subscribe();
    let state = ProxyState::new(spawn_app(upstream).await?, log, None)?;
    let recents = state.recents.clone();
    let url = spawn_app(router(state)).await?;
    let client = HttpClient::new()?;
    let mut request = client.get(format!("{url}/keys"));
    for name in NAMES {
        request = request.header(name, "CANARY");
    }
    assert_eq!(request.send().await?.status().as_u16(), 200);
    let logged = feed.try_recv()?;
    assert!(logged.contains("ocp-apim-subscription-key"), "{logged}");
    assert!(!logged.contains("CANARY"), "{logged}");
    let stored = recents.lock().map_err(|error| error.to_string())?;
    assert!(stored.iter().all(|(_, request)| {
        !request
            .headers
            .values()
            .any(|value| value.contains("CANARY"))
    }));
    Ok(())
}

#[tokio::test]
async fn duplicate_request_headers_arrive_in_order() -> TestResult {
    let upstream = axum::Router::new().route(
        "/trace",
        get(|headers: HeaderMap| async move {
            let values: Vec<String> = headers
                .get_all("x-trace")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .map(str::to_string)
                .collect();
            axum::Json(values)
        }),
    );
    let proxy_url = spawn_app(router(ProxyState::new(
        spawn_app(upstream).await?,
        Arc::new(WireLog::new(None)?),
        None,
    )?))
    .await?;
    let addr = host_port(&proxy_url);
    let (status, body) = raw_exchange(
        &addr,
        &format!(
            "GET /trace HTTP/1.1\r\nHost: {addr}\r\nX-Trace: one\r\nX-Trace: two\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(status, 200);
    assert!(
        body.contains(r#"["one","two"]"#),
        "duplicate headers were folded: {body}"
    );
    Ok(())
}

/// Decision 0002: replay needs the address that the client used.
#[tokio::test]
async fn urls_and_redirect_targets_stay_as_sent() -> TestResult {
    let dir = std::env::temp_dir().join(format!("wiretap-urls-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let upstream = axum::Router::new().route(
        "/go",
        get(|| async {
            let next = [("location", "/there?token=NEXT_CANARY")];
            (axum::http::StatusCode::FOUND, next, ())
        }),
    );
    let log = Arc::new(WireLog::new(log_path.to_str())?);
    let state = ProxyState::new(spawn_app(upstream).await?, log.clone(), None)?;
    let proxy_url = spawn_app(router(state)).await?;
    let nowhere = ProxyState::new("http://127.0.0.1:1".to_string(), log.clone(), None)?;
    let nowhere = spawn_app(router(nowhere)).await?;
    let refused = http_client::get(format!("{nowhere}/gone?token=NOTE_CANARY")).await?;
    assert_eq!(refused.status().as_u16(), 502);
    HttpClient::new()?
        .get(format!("{proxy_url}/go?token=QUERY_CANARY&page=2"))
        .send()
        .await?;
    log.flush_barrier()?;
    let text = std::fs::read_to_string(&log_path)?;
    std::fs::remove_dir_all(&dir)?;
    assert!(text.contains("/go?token=QUERY_CANARY&page=2"), "{text}");
    assert!(text.contains("/there?token=NEXT_CANARY"), "{text}");
    let note = text
        .lines()
        .find(|line| line.contains("upstream unreachable"))
        .ok_or("missing upstream unreachable note")?;
    assert!(note.contains("/gone?token=NOTE_CANARY"), "{text}");
    Ok(())
}

#[tokio::test]
async fn redirect_is_passed_through() -> TestResult {
    let upstream = axum::Router::new().route(
        "/go",
        get(|| async { (axum::http::StatusCode::FOUND, [("location", "/there")], ()) }),
    );
    let proxy_url = spawn_app(router(ProxyState::new(
        spawn_app(upstream).await?,
        Arc::new(WireLog::new(None)?),
        None,
    )?))
    .await?;
    let resp = HttpClient::new()?
        .get(format!("{proxy_url}/go"))
        .send()
        .await?;
    assert_eq!(resp.status().as_u16(), 302);
    assert_eq!(
        resp.headers()
            .get("location")
            .ok_or("missing location header")?
            .to_str()?,
        "/there"
    );
    Ok(())
}

#[tokio::test]
async fn oversized_request_is_logged_then_refused() -> TestResult {
    let dir = std::env::temp_dir().join(format!("wiretap-overreq-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let log = Arc::new(WireLog::new(Some(log_path_str))?);
    let proxy_url = spawn_app(router(ProxyState::new(
        spawn_app(axum::Router::new().route("/x", post(|| async { "ok" }))).await?,
        log.clone(),
        Some(log_path_str.to_string()),
    )?))
    .await?;
    let body = vec![b'a'; MAX_REQUEST_BYTES + 1];
    let resp = HttpClient::new()?
        .post(format!("{proxy_url}/x"))
        .body(body)
        .send()
        .await?;
    assert_eq!(resp.status().as_u16(), 413);
    log.flush_barrier()?;
    let log_text = std::fs::read_to_string(&log_path)?;
    assert!(log_text.contains("\"ev\":\"request\""), "{log_text}");
    assert!(
        log_text.contains(&format!("request body exceeds {MAX_REQUEST_BYTES} bytes")),
        "{log_text}"
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn proxy_console_separates_oversized_and_unreadable_logs() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("wiretap-log-status-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("wire.jsonl");
    let proxy_url = spawn_app(router(ProxyState::new(
        "http://127.0.0.1:1".to_string(),
        Arc::new(WireLog::new(None)?),
        Some(path.display().to_string()),
    )?))
    .await?;
    let mut statuses = Vec::new();
    let limit = genesis_wiretap::contracts::MAX_RESPONSE_BYTES;
    for (length, mode) in [
        (None, 0),
        (Some(limit), 0o600),
        (Some(limit + 1), 0o600),
        (Some(1), 0),
    ] {
        if let Some(length) = length {
            std::fs::write(&path, vec![b'a'; length])?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
        }
        let response = http_client::get(format!("{proxy_url}/__wiretap/log")).await?;
        statuses.push(response.status().as_u16());
    }
    std::fs::remove_dir_all(&dir)?;
    assert_eq!(statuses, [404, 200, 413, 500]);
    Ok(())
}

#[tokio::test]
async fn configured_bound_buffers_a_body_over_the_default() -> TestResult {
    let dir = std::env::temp_dir().join(format!("wiretap-overresp-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let large_len = 4 * 1024 * 1024 + 1;
    let large = spawn_app(router(
        ProxyState::new(
            spawn_app(
                axum::Router::new().route("/big", get(move || async move { vec![9u8; large_len] })),
            )
            .await?,
            Arc::new(WireLog::new(Some(log_path_str))?),
            Some(log_path_str.to_string()),
        )?
        .with_max_response_bytes(5 * 1024 * 1024),
    ))
    .await?;
    let allowed = http_client::get(format!("{large}/big")).await?;
    assert_eq!(allowed.status().as_u16(), 200);
    assert_eq!(allowed.bytes().await?.len(), large_len);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn incomplete_exchange_is_logged() -> TestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::AsyncWriteExt;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\npartial")
                .await;
        }
    });
    let dir = std::env::temp_dir().join(format!("wiretap-incomplete-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let log = Arc::new(WireLog::new(Some(log_path_str))?);
    let proxy_url = spawn_app(router(ProxyState::new(
        format!("http://{addr}"),
        log.clone(),
        Some(log_path_str.to_string()),
    )?))
    .await?;
    let resp = http_client::get(format!("{proxy_url}/hang")).await?;
    assert_eq!(resp.status().as_u16(), 502);
    log.flush_barrier()?;
    let log_text = std::fs::read_to_string(&log_path)?;
    assert!(log_text.contains("incomplete exchange"), "{log_text}");
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn hop_by_hop_headers_are_stripped_and_lease_stays_forwardable() -> TestResult {
    let upstream = axum::Router::new().route(
        "/hdrs",
        get(|headers: HeaderMap| async move {
            let names: Vec<String> = headers
                .keys()
                .map(|name| name.as_str().to_ascii_lowercase())
                .collect();
            axum::Json(serde_json::json!({
                "names": names,
                "lease": headers.get(LEASE_HEADER).and_then(|value| value.to_str().ok()),
                "content_type": headers.get("content-type").and_then(|value| value.to_str().ok()),
            }))
        }),
    );
    let proxy_url = spawn_app(router(ProxyState::new(
        spawn_app(upstream).await?,
        Arc::new(WireLog::new(None)?),
        None,
    )?))
    .await?;
    let resp = HttpClient::new()?
        .get(format!("{proxy_url}/hdrs"))
        .header("Keep-Alive", "timeout=5")
        .header("Proxy-Connection", "close")
        .header("TE", "trailers")
        .header("Trailer", "X-Unused")
        .header("content-type", "application/json")
        .header(LEASE_HEADER, "LEASE_FORWARD")
        .send()
        .await?;
    let body: serde_json::Value = serde_json::from_str(&resp.text().await?)?;
    let names = body["names"].as_array().ok_or("missing names array")?;
    for banned in ["keep-alive", "proxy-connection", "te", "trailer"] {
        assert!(
            !names.iter().any(|name| name.as_str() == Some(banned)),
            "hop-by-hop {banned} was forwarded: {body}"
        );
    }
    assert_eq!(body["lease"], "LEASE_FORWARD");
    assert_eq!(body["content_type"], "application/json");
    Ok(())
}

#[tokio::test]
async fn rebinding_host_and_foreign_origin_are_refused() -> TestResult {
    let dir = std::env::temp_dir().join(format!("wiretap-host-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    std::fs::write(&log_path, "{\"ev\":\"note\"}\n")?;
    let proxy_url = spawn_app(router(ProxyState::new(
        spawn_app(axum::Router::new().route("/ok", get(|| async { "ok" }))).await?,
        Arc::new(WireLog::new(Some(log_path_str))?),
        Some(log_path_str.to_string()),
    )?))
    .await?;
    let addr = host_port(&proxy_url);
    let (status, body) = raw_exchange(
        &addr,
        "GET /__wiretap/log HTTP/1.1\r\nHost: attacker.example\r\nConnection: close\r\n\r\n",
    )
    .await?;
    assert_eq!(status, 403);
    assert!(body.contains("non-local Host refused"), "{body}");

    let client = HttpClient::new()?;
    let replay = client
        .post(format!("{proxy_url}/__wiretap/replay?id=1"))
        .header("origin", "https://attacker.example")
        .send()
        .await?;
    assert_eq!(replay.status().as_u16(), 403);

    let other_port = client
        .post(format!("{proxy_url}/__wiretap/replay?id=1"))
        .header("origin", "http://127.0.0.1:1")
        .send()
        .await?;
    assert_eq!(other_port.status().as_u16(), 403);

    let unnamed = client
        .post(format!("{proxy_url}/__wiretap/replay?id=1"))
        .send()
        .await?;
    assert_eq!(unnamed.status().as_u16(), 403);

    let ws = client
        .get(format!("{proxy_url}/__wiretap/ws"))
        .header("origin", "https://attacker.example")
        .header("upgrade", "websocket")
        .header("connection", "upgrade")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .send()
        .await?;
    assert_eq!(ws.status().as_u16(), 403);

    // The server behind the proxy cannot see the name that the caller used.
    for (host, expected) in [("attacker.example", 403), ("localhost", 200)] {
        let request = format!("GET /ok HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let (status, _) = raw_exchange(&addr, &request).await?;
        assert_eq!(status, expected, "{host}");
    }

    let local = http_client::get(format!("{proxy_url}/__wiretap/")).await?;
    assert_eq!(local.status().as_u16(), 200);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn off_loopback_console_requires_lease_but_capture_still_proxies() -> TestResult {
    let key = "ab".repeat(32);
    let authorizer = LeaseAuthorizer::from_hex_key(&key)?;
    let token = authorizer.issue(&["fs.read"], Duration::from_secs(60))?;
    let remote_token = authorizer.issue(&["fs.read"], Duration::from_secs(60))?;
    let dir = std::env::temp_dir().join(format!("wiretap-lease-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    std::fs::write(&log_path, "{\"ev\":\"note\"}\n")?;
    let proxy_url = spawn_app(router(
        ProxyState::new(
            spawn_app(axum::Router::new().route("/ok", get(|| async { "spoke" }))).await?,
            Arc::new(WireLog::new(Some(log_path_str))?),
            Some(log_path_str.to_string()),
        )?
        .with_console_lease(authorizer, true),
    ))
    .await?;

    let client = HttpClient::new()?;
    let capture = client.get(format!("{proxy_url}/ok")).send().await?;
    assert_eq!(capture.status().as_u16(), 200);
    assert_eq!(capture.text().await?, "spoke");

    // Non-loopback console page accepts its own non-loopback Host without a lease.
    let remote_page = client
        .get(format!("{proxy_url}/__wiretap/"))
        .header("host", "spoke.example:4097")
        .send()
        .await?;
    assert_eq!(remote_page.status().as_u16(), 200);

    // Non-loopback log accepts its own non-loopback Host when carrying a valid lease.
    let remote_log = client
        .get(format!("{proxy_url}/__wiretap/log"))
        .header("host", "spoke.example:4097")
        .header(LEASE_HEADER, &remote_token)
        .send()
        .await?;
    assert_eq!(remote_log.status().as_u16(), 200);

    let missing = client
        .get(format!("{proxy_url}/__wiretap/log"))
        .send()
        .await?;
    assert_eq!(missing.status().as_u16(), 403);

    let invalid = client
        .get(format!("{proxy_url}/__wiretap/log"))
        .header(LEASE_HEADER, "not-a-lease")
        .send()
        .await?;
    assert_eq!(invalid.status().as_u16(), 403);

    let allowed = client
        .get(format!("{proxy_url}/__wiretap/log"))
        .header(LEASE_HEADER, &token)
        .send()
        .await?;
    assert_eq!(allowed.status().as_u16(), 200);
    let reused = client
        .get(format!("{proxy_url}/__wiretap/log"))
        .header(LEASE_HEADER, &token)
        .send()
        .await?;
    assert_eq!(reused.status().as_u16(), 403);
    assert!(reused.text().await?.contains("already used"));

    let replay_origin = proxy_url.as_str();
    for path in ["/__wiretap/replay?id=1", "/__wiretap/ws"] {
        let missing = client
            .request(
                if path.starts_with("/__wiretap/replay") {
                    axum::http::Method::POST
                } else {
                    axum::http::Method::GET
                },
                format!("{proxy_url}{path}"),
            )
            .header("origin", replay_origin)
            .send()
            .await?;
        assert_eq!(missing.status().as_u16(), 403, "missing lease on {path}");
        let invalid = client
            .request(
                if path.starts_with("/__wiretap/replay") {
                    axum::http::Method::POST
                } else {
                    axum::http::Method::GET
                },
                format!("{proxy_url}{path}"),
            )
            .header("origin", replay_origin)
            .header(LEASE_HEADER, "not-a-lease")
            .send()
            .await?;
        assert_eq!(invalid.status().as_u16(), 403, "invalid lease on {path}");
    }
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn persist_failure_fails_closed() -> TestResult {
    let dir = std::env::temp_dir().join(format!("wiretap-persist-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let log = Arc::new(WireLog::new(Some(log_path_str))?);
    log.fail_persist();
    let proxy_url = spawn_app(router(ProxyState::new(
        spawn_app(axum::Router::new().route("/ok", get(|| async { "ok" }))).await?,
        log,
        Some(log_path_str.to_string()),
    )?))
    .await?;
    let resp = http_client::get(format!("{proxy_url}/ok")).await?;
    assert_eq!(resp.status().as_u16(), 502);
    let body = resp.text().await?;
    assert!(body.contains("capture persist failed"), "{body}");
    let log_text = std::fs::read_to_string(&log_path)?;
    assert!(!log_text.contains("\"ev\":\"request\""), "{log_text}");
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn concurrency_bound_returns_429() -> TestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            let _ = accepted_tx.send(()); // Signal test once upstream holds the connection.
            let _ = release_rx.await; // Keep socket open until test releases it.
        }
    });
    let proxy_url = spawn_app(router(
        ProxyState::new(
            format!("http://{addr}"),
            Arc::new(WireLog::new(None)?),
            None,
        )?
        .with_concurrency(1)
        .with_request_timeout(Duration::from_secs(5)),
    ))
    .await?;
    let first = HttpClient::new()?.get(format!("{proxy_url}/hang"));
    let first = tokio::spawn(async move { first.send().await });
    tokio::time::timeout(Duration::from_secs(5), accepted_rx).await??;
    let second = http_client::get(format!("{proxy_url}/hang")).await?;
    assert_eq!(second.status().as_u16(), 429);
    let _ = release_tx.send(()); // Release held upstream connection before aborting task.
    first.abort();
    Ok(())
}

#[tokio::test]
async fn hung_upstream_returns_504() -> TestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            let _ = release_rx.await; // Keep socket open until proxy times out.
        }
    });
    let proxy_url = spawn_app(router(
        ProxyState::new(
            format!("http://{addr}"),
            Arc::new(WireLog::new(None)?),
            None,
        )?
        .with_request_timeout(Duration::from_millis(200)),
    ))
    .await?;
    let resp = http_client::get(format!("{proxy_url}/hang")).await?;
    let _ = release_tx.send(()); // Unblock upstream task after timeout response.
    assert_eq!(resp.status().as_u16(), 504);
    Ok(())
}

#[tokio::test]
async fn recents_evict_by_byte_budget() -> TestResult {
    let recents_state = ProxyState::new(
        spawn_app(axum::Router::new().route("/ok", get(|| async { "ok" }))).await?,
        Arc::new(WireLog::new(None)?),
        None,
    )?
    .with_recents_byte_budget(1);
    let recents = recents_state.recents.clone();
    let proxy_url = spawn_app(router(recents_state)).await?;
    http_client::get(format!("{proxy_url}/ok")).await?;
    http_client::get(format!("{proxy_url}/ok?x=1")).await?;
    let stored = recents.lock().map_err(|error| error.to_string())?;
    assert_eq!(stored.len(), 1);
    assert!(
        stored
            .front()
            .ok_or("missing recent request")?
            .1
            .path_query
            .contains("x=1")
    );
    Ok(())
}

#[tokio::test]
async fn sse_stream_holds_concurrency_permit_until_closed() -> TestResult {
    const MAX_SSE_READS: usize = 16;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tx.send(Ok(Bytes::from_static(b"data: first\n\n"))).await?;
    let rx = Arc::new(std::sync::Mutex::new(Some(rx)));
    let upstream = axum::Router::new()
        .route(
            "/sse",
            get(move || {
                let rx = rx.clone();
                async move {
                    let receiver = rx.lock().ok().and_then(|mut slot| slot.take());
                    let stream = futures::stream::unfold(receiver, |slot| async move {
                        let mut receiver = slot?;
                        receiver.recv().await.map(|item| (item, Some(receiver)))
                    });
                    (
                        [("content-type", "Text/Event-Stream; charset=utf-8")],
                        Body::from_stream(stream),
                    )
                }
            }),
        )
        .route("/ok", get(|| async { "ok" }));

    let dir = std::env::temp_dir().join(format!("wiretap-sse-permit-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let log = Arc::new(WireLog::new(Some(log_path_str))?);
    let proxy_url = spawn_app(router(
        ProxyState::new(
            spawn_app(upstream).await?,
            log.clone(),
            Some(log_path_str.to_string()),
        )?
        .with_concurrency(1)
        .with_request_timeout(Duration::from_secs(5)),
    ))
    .await?;

    let mut sse_resp = http_client::get(format!("{proxy_url}/sse")).await?;
    assert_eq!(sse_resp.status().as_u16(), 200);
    let first = tokio::time::timeout(Duration::from_secs(5), sse_resp.chunk())
        .await??
        .ok_or("missing first SSE chunk")?;
    assert_eq!(&first[..], b"data: first\n\n");

    // While the SSE stream remains open, the single concurrency slot is still held.
    let busy = http_client::get(format!("{proxy_url}/ok")).await?;
    assert_eq!(busy.status().as_u16(), 429);

    // Close the upstream SSE stream and read to EOF; the slot must then be released.
    drop(tx);
    let mut eof = false;
    for _ in 0..MAX_SSE_READS {
        if tokio::time::timeout(Duration::from_secs(5), sse_resp.chunk())
            .await??
            .is_none()
        {
            eof = true;
            break;
        }
    }
    assert!(eof, "SSE stream did not close cleanly");

    let recovered = http_client::get(format!("{proxy_url}/ok")).await?;
    assert_eq!(recovered.status().as_u16(), 200);
    assert_eq!(recovered.text().await?, "ok");

    log.flush_barrier()?;
    let text = std::fs::read_to_string(&log_path)?;
    let events: Vec<WireEvent> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert!(
        events
            .iter()
            .any(|event| matches!(event, WireEvent::Response { streamed: true, .. })),
        "mixed-case text/event-stream must log as streamed: {text}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            WireEvent::Note { text, .. } if text.contains("data: first")
        )),
        "SSE chunk note missing: {text}"
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn sse_stream_times_out_when_idle_and_caps_notes() -> TestResult {
    const BURST_CHUNKS: usize = 300;
    const EXPECTED_MAX_NOTES: usize = 256;
    const MAX_IDLE_DRAIN: usize = 4;

    let upstream = axum::Router::new()
        .route(
            "/burst",
            get(|| async {
                let chunks = (0..BURST_CHUNKS).map(|index| {
                    Ok::<_, std::io::Error>(Bytes::from(format!("data: chunk-{index}\n\n")))
                });
                (
                    [("content-type", "text/event-stream")],
                    Body::from_stream(futures::stream::iter(chunks)),
                )
            }),
        )
        .route(
            "/stall",
            get(|| async {
                let first = futures::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(
                    b"data: open\n\n",
                ))]);
                let stalled = futures::stream::pending::<Result<Bytes, std::io::Error>>();
                (
                    [("content-type", "text/event-stream")],
                    Body::from_stream(first.chain(stalled)),
                )
            }),
        )
        .route("/ok", get(|| async { "ok" }));
    let upstream_url = spawn_app(upstream).await?;

    // Part A: note cap stops logging after 256 chunk notes + 1 summary note while forwarding all chunks.
    let dir = std::env::temp_dir().join(format!("wiretap-sse-cap-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let burst_log = dir.join("burst.jsonl");
    let burst_log_str = burst_log.to_str().ok_or("non-utf8 burst log path")?;
    let burst_wire_log = Arc::new(WireLog::new(Some(burst_log_str))?);
    let burst_proxy = spawn_app(router(
        ProxyState::new(
            upstream_url.clone(),
            burst_wire_log.clone(),
            Some(burst_log_str.to_string()),
        )?
        .with_request_timeout(Duration::from_secs(5)),
    ))
    .await?;

    let body = http_client::get(format!("{burst_proxy}/burst"))
        .await?
        .text()
        .await?;
    assert_eq!(body.matches("data: chunk-").count(), BURST_CHUNKS);
    assert!(body.contains("data: chunk-299\n\n"));

    burst_wire_log.flush_barrier()?;
    let burst_text = std::fs::read_to_string(&burst_log)?;
    let sse_notes: Vec<String> = burst_text
        .lines()
        .map(serde_json::from_str::<WireEvent>)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter_map(|event| match event {
            WireEvent::Note { text, .. } if text.starts_with("sse[") => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(
        sse_notes.len(),
        EXPECTED_MAX_NOTES + 1,
        "expected {EXPECTED_MAX_NOTES} chunk notes plus 1 cap summary note, got {}",
        sse_notes.len()
    );
    assert!(
        sse_notes
            .last()
            .is_some_and(|note| note.contains("note cap (256)")),
        "missing SSE note cap summary: {:?}",
        sse_notes.last()
    );

    // Part B: idle SSE stream terminates after per-chunk idle timeout and releases concurrency permit.
    let idle_log = dir.join("idle.jsonl");
    let idle_log_str = idle_log.to_str().ok_or("non-utf8 idle log path")?;
    let idle_wire_log = Arc::new(WireLog::new(Some(idle_log_str))?);
    let idle_proxy = spawn_app(router(
        ProxyState::new(
            upstream_url,
            idle_wire_log.clone(),
            Some(idle_log_str.to_string()),
        )?
        .with_concurrency(1)
        .with_request_timeout(Duration::from_millis(200)),
    ))
    .await?;

    let mut stalled = http_client::get(format!("{idle_proxy}/stall")).await?;
    assert_eq!(stalled.status().as_u16(), 200);
    let opened = tokio::time::timeout(Duration::from_secs(5), stalled.chunk())
        .await??
        .ok_or("missing opening SSE chunk")?;
    assert_eq!(&opened[..], b"data: open\n\n");

    let mut timed_out = false;
    for _ in 0..MAX_IDLE_DRAIN {
        match tokio::time::timeout(Duration::from_secs(5), stalled.chunk()).await? {
            Err(_) => {
                timed_out = true;
                break;
            }
            Ok(None) => break,
            Ok(Some(_)) => {}
        }
    }
    assert!(timed_out, "idle SSE stream must abort with an error");
    drop(stalled);

    idle_wire_log.flush_barrier()?;
    let idle_text = std::fs::read_to_string(&idle_log)?;
    assert!(
        idle_text.contains("idle timeout"),
        "expected idle timeout note: {idle_text}"
    );
    let after_timeout = http_client::get(format!("{idle_proxy}/ok")).await?;
    assert_eq!(after_timeout.status().as_u16(), 200);

    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn console_page_sets_sameorigin_frame_headers() -> TestResult {
    let proxy_url = spawn_app(router(ProxyState::new(
        "http://127.0.0.1:1".to_string(),
        Arc::new(WireLog::new(None)?),
        None,
    )?))
    .await?;
    let resp = http_client::get(format!("{proxy_url}/__wiretap/")).await?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.headers()
            .get("x-frame-options")
            .and_then(|value| value.to_str().ok()),
        Some("SAMEORIGIN")
    );
    assert_eq!(
        resp.headers()
            .get("content-security-policy")
            .and_then(|value| value.to_str().ok()),
        Some("frame-ancestors 'self'")
    );
    Ok(())
}

#[tokio::test]
async fn har_export_uses_package_version() -> TestResult {
    let proxy_url = spawn_app(router(ProxyState::new(
        "http://127.0.0.1:1".to_string(),
        Arc::new(WireLog::new(None)?),
        None,
    )?))
    .await?;
    let resp = http_client::get(format!("{proxy_url}/__wiretap/")).await?;
    assert_eq!(resp.status().as_u16(), 200);
    let html = resp.text().await?;
    let expected_meta = format!(
        r#"<meta name="wiretap-version" content="{}">"#,
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        html.contains(&expected_meta),
        "console page must inject package version meta tag"
    );
    assert!(
        !html.contains("__WIRETAP_VERSION__"),
        "console page must not leave version placeholder raw"
    );
    assert!(
        !html.contains(r#"version: "0.5.1""#),
        "HAR export must not hardcode stale version 0.5.1"
    );
    Ok(())
}

#[tokio::test]
async fn sse_stalled_client_times_out_and_releases_permit() -> TestResult {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const MAX_CHUNKS: usize = 64;
    let upstream = spawn_app(
        axum::Router::new()
            .route(
                "/flood",
                get(|| async {
                    let payload = Bytes::from(format!("data: {}\n\n", "x".repeat(64 * 1024)));
                    let chunks =
                        (0..MAX_CHUNKS).map(move |_| Ok::<_, std::io::Error>(payload.clone()));
                    (
                        [("content-type", "text/event-stream")],
                        Body::from_stream(futures::stream::iter(chunks)),
                    )
                }),
            )
            .route("/ok", get(|| async { "ok" })),
    )
    .await?;

    let dir = std::env::temp_dir().join(format!("wiretap-sse-stall-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("stall.jsonl");
    let log_str = log_path.to_string_lossy().into_owned();

    let proxy_url = spawn_app(router(
        ProxyState::new(
            upstream,
            Arc::new(WireLog::new(Some(log_str.as_str()))?),
            Some(log_str),
        )?
        .with_concurrency(1)
        .with_request_timeout(Duration::from_millis(250)),
    ))
    .await?;

    let authority = proxy_url
        .strip_prefix("http://")
        .ok_or("expected http:// proxy url")?;
    let mut stalled_client = tokio::net::TcpStream::connect(authority).await?;
    stalled_client
        .write_all(format!("GET /flood HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await?;
    let mut header_probe = [0u8; 64];
    let n = stalled_client.read(&mut header_probe).await?;
    assert!(n > 0, "expected SSE response head");
    // Hold the socket open without reading any further bytes so TCP backpressure stalls writes.

    const MAX_RECOVERY_POLLS: usize = 40;
    let mut recovered = false;
    for _ in 0..MAX_RECOVERY_POLLS {
        let resp = http_client::get(format!("{proxy_url}/ok")).await?;
        if resp.status().as_u16() == 200 {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(stalled_client);
    assert!(
        recovered,
        "stalled SSE client must time out and release the concurrency permit"
    );

    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn repeated_response_headers_preserve_redacted_raw_headers_while_unique_omit_it() -> TestResult
{
    const COOKIE_ONE: &str = "a=SECRET_COOKIE_ONE; HttpOnly";
    const COOKIE_TWO: &str = "b=SECRET_COOKIE_TWO_LONG; Path=/";
    const MAX_LOG_LINES: usize = 32;

    let upstream = axum::Router::new()
        .route(
            "/multi",
            get(|| async {
                let mut headers = HeaderMap::new();
                if let Ok(first) = axum::http::HeaderValue::from_str(COOKIE_ONE) {
                    headers.append(axum::http::header::SET_COOKIE, first);
                }
                if let Ok(second) = axum::http::HeaderValue::from_str(COOKIE_TWO) {
                    headers.append(axum::http::header::SET_COOKIE, second);
                }
                headers.append("x-custom", axum::http::HeaderValue::from_static("alpha"));
                headers.append("x-custom", axum::http::HeaderValue::from_static("beta"));
                (axum::http::StatusCode::OK, headers, "multi")
            }),
        )
        .route(
            "/unique",
            get(|| async { ([("x-single", "only")], "unique") }),
        );
    let upstream_url = spawn_app(upstream).await?;

    let dir = std::env::temp_dir().join(format!("wiretap-raw-hdrs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let log = Arc::new(WireLog::new(Some(log_path_str))?);
    let proxy_url = spawn_app(router(ProxyState::new(
        upstream_url,
        log.clone(),
        Some(log_path_str.to_string()),
    )?))
    .await?;

    // Client receives both real Set-Cookie headers over the wire.
    let multi_resp = http_client::get(format!("{proxy_url}/multi")).await?;
    assert_eq!(multi_resp.status().as_u16(), 200);
    let wire_cookies: Vec<&str> = multi_resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(wire_cookies, vec![COOKIE_ONE, COOKIE_TWO]);
    assert_eq!(multi_resp.text().await?, "multi");

    let unique_resp = http_client::get(format!("{proxy_url}/unique")).await?;
    assert_eq!(unique_resp.status().as_u16(), 200);
    assert_eq!(unique_resp.text().await?, "unique");

    log.flush_barrier()?;
    let log_text = std::fs::read_to_string(&log_path)?;
    std::fs::remove_dir_all(&dir)?;

    assert!(
        !log_text.contains("SECRET_COOKIE_ONE") && !log_text.contains("SECRET_COOKIE_TWO_LONG"),
        "capture log leaked repeated Set-Cookie secret: {log_text}"
    );

    let mut multi_resp_line: Option<(&str, WireEvent)> = None;
    let mut unique_resp_line: Option<(&str, WireEvent)> = None;
    for line in log_text.lines().take(MAX_LOG_LINES) {
        let event: WireEvent = serde_json::from_str(line)?;
        if let WireEvent::Response { ref body, .. } = event {
            if body.as_deref() == Some("multi") {
                multi_resp_line = Some((line, event));
            } else if body.as_deref() == Some("unique") {
                unique_resp_line = Some((line, event));
            }
        }
    }

    let (multi_json, multi_event) = multi_resp_line.ok_or("missing /multi response event")?;
    assert!(
        multi_json.contains("\"raw_headers\""),
        "repeated response headers must emit raw_headers: {multi_json}"
    );
    let WireEvent::Response {
        raw_headers: Some(multi_raw),
        ..
    } = multi_event
    else {
        return Err("expected /multi Response with raw_headers".into());
    };
    let expected_one = format!("[redacted {} bytes]", COOKIE_ONE.len());
    let expected_two = format!("[redacted {} bytes]", COOKIE_TWO.len());
    let logged_cookies: Vec<&str> = multi_raw
        .iter()
        .filter(|(name, _)| name == "set-cookie")
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(
        logged_cookies,
        vec![expected_one.as_str(), expected_two.as_str()]
    );
    let logged_custom: Vec<&str> = multi_raw
        .iter()
        .filter(|(name, _)| name == "x-custom")
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(logged_custom, vec!["alpha", "beta"]);

    let (unique_json, unique_event) = unique_resp_line.ok_or("missing /unique response event")?;
    assert!(
        !unique_json.contains("\"raw_headers\""),
        "unique response headers must omit raw_headers in JSON: {unique_json}"
    );
    let WireEvent::Response {
        raw_headers: unique_raw,
        ..
    } = unique_event
    else {
        return Err("expected /unique Response event".into());
    };
    assert!(unique_raw.is_none());
    Ok(())
}

#[tokio::test]
async fn binary_grpc_payload_captures_body_base64_in_request_and_response() -> TestResult {
    const MAX_LOG_LINES: usize = 16;
    let req_payload: Vec<u8> = vec![0x00, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02, 0xff, 0xfe];
    let resp_payload: Vec<u8> = vec![0x00, 0x00, 0x00, 0x00, 0x03, 0x12, 0x80, 0x99];
    let expected_resp = resp_payload.clone();

    let upstream = axum::Router::new().route(
        "/pkg.Svc/Call",
        post(move |_body: Bytes| {
            let reply = expected_resp.clone();
            async move { ([("content-type", "application/grpc+proto")], reply) }
        }),
    );
    let upstream_url = spawn_app(upstream).await?;

    let dir = std::env::temp_dir().join(format!("wiretap-grpc-b64-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("wire.jsonl");
    let log_path_str = log_path.to_str().ok_or("non-utf8 log path")?;
    let log = Arc::new(WireLog::new(Some(log_path_str))?);
    let proxy_url = spawn_app(router(ProxyState::new(
        upstream_url,
        log.clone(),
        Some(log_path_str.to_string()),
    )?))
    .await?;

    let resp = HttpClient::new()?
        .post(format!("{proxy_url}/pkg.Svc/Call"))
        .header("content-type", "application/grpc")
        .body(req_payload.clone())
        .send()
        .await?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.bytes().await?.as_ref(), resp_payload.as_slice());

    log.flush_barrier()?;
    let log_text = std::fs::read_to_string(&log_path)?;
    std::fs::remove_dir_all(&dir)?;

    let mut req_b64 = None;
    let mut resp_b64 = None;
    for line in log_text.lines().take(MAX_LOG_LINES) {
        let event: WireEvent = serde_json::from_str(line)?;
        match event {
            WireEvent::Request { body_base64, .. } => req_b64 = body_base64,
            WireEvent::Response { body_base64, .. } => resp_b64 = body_base64,
            _ => {}
        }
    }
    let expected_req_b64 = genesis_wiretap::log::bounded_body_base64(
        &req_payload,
        genesis_wiretap::log::BODY_LOG_LIMIT,
    );
    let expected_resp_b64 = genesis_wiretap::log::bounded_body_base64(
        &resp_payload,
        genesis_wiretap::log::BODY_LOG_LIMIT,
    );
    assert_eq!(req_b64, expected_req_b64);
    assert_eq!(resp_b64, expected_resp_b64);
    Ok(())
}
