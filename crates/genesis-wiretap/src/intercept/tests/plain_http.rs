use crate::capture::LosslessEvent;
use crate::log::WireEvent;

use super::super::http::{HttpVersion, PlainHttpTarget, should_close_plain_http};
use super::*;

struct RecordedPlainRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn read_chunked_response(
    reader: &mut BufReader<TcpStream>,
) -> Result<(String, Vec<u8>), String> {
    const MAX_HEADER_LINES: usize = 128;
    const MAX_CHUNKS: usize = 128;
    let mut head = String::new();
    let mut head_done = false;
    for _ in 0..MAX_HEADER_LINES {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("unexpected EOF in chunked response head".to_string());
        }
        head.push_str(&line);
        if line == "\r\n" {
            head_done = true;
            break;
        }
    }
    if !head_done {
        return Err("response head exceeded header line bound".to_string());
    }
    let mut body = Vec::new();
    let mut done = false;
    for _ in 0..MAX_CHUNKS {
        let mut size_line = String::new();
        let read = reader
            .read_line(&mut size_line)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("unexpected EOF in chunked response size".to_string());
        }
        let size = usize::from_str_radix(size_line.trim(), 16)
            .map_err(|error| format!("bad chunk size {size_line:?}: {error}"))?;
        if size == 0 {
            let mut end = [0u8; 2];
            reader
                .read_exact(&mut end)
                .await
                .map_err(|error| error.to_string())?;
            if end != *b"\r\n" {
                return Err("missing final chunk CRLF".to_string());
            }
            done = true;
            break;
        }
        let mut chunk = vec![0u8; size];
        reader
            .read_exact(&mut chunk)
            .await
            .map_err(|error| error.to_string())?;
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|error| error.to_string())?;
        if crlf != *b"\r\n" {
            return Err("missing chunk CRLF".to_string());
        }
    }
    if !done {
        return Err("chunked response exceeded chunk bound".to_string());
    }
    Ok((head, body))
}

fn drain_wire_events(feed: &mut crate::log::WireFeed) -> Result<Vec<WireEvent>, String> {
    const MAX_EVENTS: usize = 256;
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

#[tokio::test]
async fn plain_http_forward_proxy_handles_get_post_keepalive_redaction_raw_headers_and_lossless()
-> Result<(), String> {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let upstream_addr = upstream_listener
        .local_addr()
        .map_err(|error| error.to_string())?;

    let upstream_task = tokio::spawn(async move {
        let mut seen = Vec::with_capacity(2);
        for index in 0..2 {
            let (socket, _) = upstream_listener
                .accept()
                .await
                .map_err(|error| error.to_string())?;
            let mut reader = BufReader::new(socket);
            let head = read_request_head(&mut reader)
                .await?
                .ok_or_else(|| "plain upstream received no request".to_string())?;
            let framing = request_body_framing(&head.headers)?;
            let (mut reader, _capture, body) = pump_and_collect(
                reader,
                framing,
                Duration::from_secs(2),
                MAX_TRANSIT_BODY_BYTES,
            )
            .await?;
            seen.push(RecordedPlainRequest {
                method: head.method,
                target: head.target,
                headers: head.headers,
                body,
            });
            let reply = if index == 0 {
                b"HTTP/1.1 200 OK\r\nSet-Cookie: sess=ONE-CANARY\r\nSet-Cookie: pref=TWO-CANARY\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                    .as_slice()
            } else {
                b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\ncreated"
                    .as_slice()
            };
            reader
                .write_all(reply)
                .await
                .map_err(|error| error.to_string())?;
            reader.shutdown().await.map_err(|error| error.to_string())?;
        }
        Ok::<Vec<RecordedPlainRequest>, String>(seen)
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
    let ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(serve_with_options_and_shutdown(
        proxy_listener,
        Arc::clone(&log),
        ca,
        Some(Arc::clone(&lossless)),
        InterceptOptions {
            allow_plain_http: true,
        },
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let socket = TcpStream::connect(proxy_addr)
        .await
        .map_err(|error| error.to_string())?;
    let mut client = BufReader::new(socket);

    let first_url = format!("http://127.0.0.1:{}/hello?k=1", upstream_addr.port());
    let first_req = format!(
        "GET {first_url} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic SECRET-PROXY-CANARY\r\nProxy-Connection: keep-alive\r\nX-Tag: first\r\nX-Tag: second\r\n\r\n",
        upstream_addr.port()
    );
    client
        .write_all(first_req.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    client.flush().await.map_err(|error| error.to_string())?;
    let (first_head, first_body) =
        timeout(Duration::from_secs(2), read_chunked_response(&mut client))
            .await
            .map_err(|_| "first plain-HTTP response timed out".to_string())??;
    assert!(
        first_head.starts_with("HTTP/1.1 200 OK\r\n"),
        "{first_head}"
    );
    assert!(first_head.contains("Set-Cookie: sess=ONE-CANARY"));
    assert!(first_head.contains("Set-Cookie: pref=TWO-CANARY"));
    assert_eq!(first_body, b"hello");

    let second_url = format!("http://127.0.0.1:{}/submit", upstream_addr.port());
    let post_body = br#"{"msg":"hi"}"#;
    let second_req = format!(
        "POST {second_url} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        upstream_addr.port(),
        post_body.len()
    );
    client
        .write_all(second_req.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    client
        .write_all(post_body)
        .await
        .map_err(|error| error.to_string())?;
    client.flush().await.map_err(|error| error.to_string())?;
    let (second_head, second_body) =
        timeout(Duration::from_secs(2), read_chunked_response(&mut client))
            .await
            .map_err(|_| "second keep-alive plain-HTTP response timed out".to_string())??;
    assert!(
        second_head.starts_with("HTTP/1.1 201 Created\r\n"),
        "{second_head}"
    );
    assert_eq!(second_body, b"created");
    let mut eof_tail = Vec::new();
    timeout(Duration::from_secs(2), client.read_to_end(&mut eof_tail))
        .await
        .map_err(|_| "proxy did not close after Connection: close".to_string())?
        .map_err(|error| error.to_string())?;
    assert!(eof_tail.is_empty());

    let _ = shutdown_tx.send(());
    server_task.await.map_err(|error| error.to_string())??;
    let upstream_seen = upstream_task.await.map_err(|error| error.to_string())??;
    assert_eq!(upstream_seen.len(), 2);

    // Upstream must receive origin-form targets and must never receive proxy-only headers.
    assert_eq!(upstream_seen[0].method, "GET");
    assert_eq!(upstream_seen[0].target, "/hello?k=1");
    assert!(upstream_seen[0].body.is_empty());
    assert!(
        !upstream_seen[0]
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization")),
        "Proxy-Authorization leaked to upstream: {:?}",
        upstream_seen[0].headers
    );
    assert!(
        !upstream_seen[0]
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("proxy-connection")),
        "Proxy-Connection leaked to upstream: {:?}",
        upstream_seen[0].headers
    );
    assert_eq!(upstream_seen[1].method, "POST");
    assert_eq!(upstream_seen[1].target, "/submit");
    assert_eq!(upstream_seen[1].body, post_body);

    let events = drain_wire_events(&mut feed)?;
    assert_eq!(events.len(), 4, "expected 2 request + 2 response events");

    let WireEvent::Request {
        method,
        path,
        headers,
        raw_headers,
        side,
        ..
    } = &events[0]
    else {
        return Err(format!(
            "expected first WireEvent::Request, got {:?}",
            events[0]
        ));
    };
    assert_eq!(method, "GET");
    assert_eq!(path, &first_url);
    assert_eq!(side, "client");
    assert!(
        headers
            .get("proxy-authorization")
            .is_some_and(|value| value.starts_with("[redacted ")),
        "Proxy-Authorization must be redacted in WireEvent::Request: {headers:?}"
    );
    let raw_req = raw_headers
        .as_ref()
        .ok_or_else(|| "duplicate X-Tag must populate raw_headers on request".to_string())?;
    let x_tags: Vec<&str> = raw_req
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("x-tag"))
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(x_tags, vec!["first", "second"]);
    assert!(
        raw_req
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
            .all(|(_, value)| value.starts_with("[redacted ") && !value.contains("CANARY")),
        "Proxy-Authorization must be redacted in raw_headers: {raw_req:?}"
    );

    let WireEvent::Response {
        side,
        status,
        raw_headers,
        body,
        ..
    } = &events[1]
    else {
        return Err(format!(
            "expected first WireEvent::Response, got {:?}",
            events[1]
        ));
    };
    assert_eq!(side, "server");
    assert_eq!(*status, 200);
    assert_eq!(body.as_deref(), Some("hello"));
    let raw_res = raw_headers
        .as_ref()
        .ok_or_else(|| "duplicate Set-Cookie must populate raw_headers on response".to_string())?;
    let cookies: Vec<&str> = raw_res
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(cookies.len(), 2);
    assert!(
        cookies
            .iter()
            .all(|value| value.starts_with("[redacted ") && !value.contains("CANARY")),
        "Set-Cookie entries must be redacted in raw_headers: {cookies:?}"
    );

    let WireEvent::Request {
        method,
        path,
        raw_headers,
        body,
        side,
        ..
    } = &events[2]
    else {
        return Err(format!(
            "expected second WireEvent::Request, got {:?}",
            events[2]
        ));
    };
    assert_eq!(method, "POST");
    assert_eq!(path, &second_url);
    assert_eq!(side, "client");
    assert_eq!(body.as_deref(), Some(r#"{"msg":"hi"}"#));
    assert_eq!(*raw_headers, None);

    let WireEvent::Response {
        side, status, body, ..
    } = &events[3]
    else {
        return Err(format!(
            "expected second WireEvent::Response, got {:?}",
            events[3]
        ));
    };
    assert_eq!(side, "server");
    assert_eq!(*status, 201);
    assert_eq!(body.as_deref(), Some("created"));

    let wire_dump = serde_json::to_string(&events).map_err(|error| error.to_string())?;
    assert!(
        !wire_dump.contains("CANARY"),
        "secret leaked to wire log: {wire_dump}"
    );

    let ll_events = lossless_events(&sink)?;
    let ll_dump = format!("{ll_events:?}");
    assert!(
        !ll_dump.contains("CANARY"),
        "secret leaked to lossless log: {ll_dump}"
    );
    assert_eq!(
        ll_events
            .iter()
            .filter(|event| matches!(event, LosslessEvent::Request { .. }))
            .count(),
        2
    );
    assert_eq!(
        ll_events
            .iter()
            .filter(|event| matches!(event, LosslessEvent::Response { .. }))
            .count(),
        2
    );
    Ok(())
}

#[tokio::test]
async fn plain_http_rejects_userinfo_ssrf_and_non_http_schemes_with_400() -> Result<(), String> {
    let mut unit_rejected = 0usize;
    for bad in [
        "http://user:pass@127.0.0.1/",
        "http://@127.0.0.1/",
        "ftp://example.com/a",
        "https://example.com/a",
        "http://127.0.0.1:0/a",
        "http:///no-host",
        "/relative/path",
        "http://127.0.0.1:80/a#frag",
    ] {
        assert!(
            PlainHttpTarget::parse(bad).is_err(),
            "PlainHttpTarget accepted invalid URI {bad:?}"
        );
        unit_rejected += 1;
    }
    assert_eq!(unit_rejected, 8);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let mut feed = log.subscribe();
    let ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(serve_with_options_and_shutdown(
        listener,
        Arc::clone(&log),
        ca,
        None,
        InterceptOptions {
            allow_plain_http: true,
        },
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let cases = [
        "GET http://user:supersecret@127.0.0.1/path?api_key=leak HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "GET ftp://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET https://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n",
    ];
    let mut rejected_400 = 0usize;
    for raw_request in cases {
        let mut socket = TcpStream::connect(address)
            .await
            .map_err(|error| error.to_string())?;
        socket
            .write_all(raw_request.as_bytes())
            .await
            .map_err(|error| error.to_string())?;
        let mut response = Vec::new();
        timeout(Duration::from_secs(2), socket.read_to_end(&mut response))
            .await
            .map_err(|_| "400 rejection response timed out".to_string())?
            .map_err(|error| error.to_string())?;
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "expected 400 for {raw_request:?}, got {text:?}"
        );
        assert!(text.contains("connection: close\r\n"));
        assert!(
            !text.contains("supersecret") && !text.contains("api_key=leak"),
            "credentials leaked into 400 response body: {text:?}"
        );
        rejected_400 += 1;
    }
    assert_eq!(rejected_400, 3);

    let _ = shutdown_tx.send(());
    server_task.await.map_err(|error| error.to_string())??;

    let events = drain_wire_events(&mut feed)?;
    let notes: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            WireEvent::Note { text, .. } if text.contains("plain-HTTP request rejected") => {
                Some(text.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        notes.len(),
        3,
        "expected a note for every rejected plain-HTTP URI"
    );
    for text in notes {
        assert!(
            !text.contains("supersecret") && !text.contains("api_key=leak"),
            "credentials leaked into note: {text:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn plain_http_disabled_returns_405_with_note() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let mut feed = log.subscribe();
    let ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(serve_with_options_and_shutdown(
        listener,
        Arc::clone(&log),
        ca,
        None,
        InterceptOptions {
            allow_plain_http: false,
        },
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let mut socket = TcpStream::connect(address)
        .await
        .map_err(|error| error.to_string())?;
    socket
        .write_all(b"GET http://127.0.0.1:80/hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .map_err(|error| error.to_string())?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), socket.read_to_end(&mut response))
        .await
        .map_err(|_| "405 rejection response timed out".to_string())?
        .map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "expected 405 Method Not Allowed, got {text:?}"
    );
    assert!(text.contains("connection: close\r\n"));

    let _ = shutdown_tx.send(());
    server_task.await.map_err(|error| error.to_string())??;

    let events = drain_wire_events(&mut feed)?;
    assert!(
        events.iter().any(|event| matches!(
            event,
            WireEvent::Note { text, .. }
                if text.contains("[intercept] non-CONNECT request") && text.contains("ignored")
        )),
        "expected non-CONNECT ignored note, got {events:?}"
    );
    Ok(())
}

#[test]
fn plain_http_keepalive_rules_respect_http10_and_proxy_connection() {
    let head = |version, hdrs: &[(&str, &str)]| RequestHead {
        method: "GET".to_string(),
        target: "http://example.com/".to_string(),
        version,
        headers: headers(hdrs),
    };
    assert!(!should_close_plain_http(&head(HttpVersion::Http11, &[])));
    assert!(should_close_plain_http(&head(
        HttpVersion::Http11,
        &[("Connection", "close")]
    )));
    assert!(should_close_plain_http(&head(
        HttpVersion::Http11,
        &[("Proxy-Connection", "close")]
    )));
    assert!(should_close_plain_http(&head(HttpVersion::Http10, &[])));
    // Streaming HTTP/1.0 responses always close (RFC 9112 §6.1 forbids chunked on HTTP/1.0).
    assert!(should_close_plain_http(&head(
        HttpVersion::Http10,
        &[("Connection", "keep-alive")]
    )));
    assert!(should_close_plain_http(&head(
        HttpVersion::Http10,
        &[("Proxy-Connection", "keep-alive")]
    )));
    assert!(should_close_plain_http(&head(
        HttpVersion::Http10,
        &[("Proxy-Connection", "keep-alive"), ("Connection", "close")]
    )));
}

#[tokio::test]
async fn plain_http_10_returns_http10_raw_close_delimited_body_without_chunked()
-> Result<(), String> {
    let origin = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let origin_addr = origin.local_addr().map_err(|error| error.to_string())?;
    let origin_task = tokio::spawn(async move {
        let (mut socket, _) = origin.accept().await.map_err(|e| e.to_string())?;
        let mut req_buf = vec![0u8; 4096];
        let _ = socket.read(&mut req_buf).await.map_err(|e| e.to_string())?;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello-1.0!!")
            .await
            .map_err(|e| e.to_string())?;
        socket.flush().await.map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    });

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let ca = Arc::new(SessionCa::generate()?);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(serve_with_options_and_shutdown(
        listener,
        Arc::clone(&log),
        ca,
        None,
        InterceptOptions {
            allow_plain_http: true,
        },
        async {
            let _ = shutdown_rx.await;
        },
    ));

    let mut socket = TcpStream::connect(address)
        .await
        .map_err(|error| error.to_string())?;
    let req = format!(
        "GET http://{origin_addr}/v1 HTTP/1.0\r\nHost: {origin_addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    socket
        .write_all(req.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let mut raw_resp = Vec::new();
    timeout(Duration::from_secs(3), socket.read_to_end(&mut raw_resp))
        .await
        .map_err(|_| "HTTP/1.0 response timed out instead of closing".to_string())?
        .map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&raw_resp);
    assert!(text.starts_with("HTTP/1.0 200 OK\r\n"), "{text:?}");
    assert!(text.contains("connection: close\r\n"), "{text:?}");
    assert!(
        !text.to_ascii_lowercase().contains("transfer-encoding"),
        "HTTP/1.0 response must not carry transfer-encoding: {text:?}"
    );
    let (_, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("missing header/body split in {text:?}"))?;
    assert_eq!(body, "hello-1.0!!");

    let _ = shutdown_tx.send(());
    server_task.await.map_err(|error| error.to_string())??;
    origin_task.await.map_err(|error| error.to_string())??;
    Ok(())
}
