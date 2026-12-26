use crate::log::{WireEvent, is_hop_by_hop, is_request_framing, truncation_marker};

use super::super::http::{MAX_HEAD_BYTES, redact_header};
use super::super::relay::{
    RelayHeader, response_header_views, write_bodiless_head, write_chunk, write_streaming_head,
    write_terminator,
};
use super::*;

#[tokio::test]
async fn non_default_connect_streams_large_upload_hash_identical() -> Result<(), String> {
    let upstream_response =
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_vec();
    let (address, client, body_receiver, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", upstream_response).await?;
    assert_ne!(address.port(), 443);
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    assert_eq!(authority.port, address.port());
    let body = vec![b'x'; BODY_CAPTURE_LIMIT + 1];
    let request_head = format!(
        "POST /upload HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let (response, events) =
        run_decrypted_exchange(&authority, &client, request_head.as_bytes(), &body, None).await?;
    let upstream_body = body_receiver.await.map_err(|error| error.to_string())?;
    finish_server(server).await?;
    assert_eq!(blake3::hash(&upstream_body), blake3::hash(&body));
    assert!(String::from_utf8_lossy(&response).ends_with("2\r\nok\r\n0\r\n\r\n"));
    assert!(
        events
            .iter()
            .any(|event| event.contains(&truncation_marker(body.len())))
    );
    Ok(())
}

#[tokio::test]
async fn large_download_is_marked_cut_with_its_full_length() -> Result<(), String> {
    let mut checked = 0usize;
    for extra in [0, 1000] {
        let length = BODY_CAPTURE_LIMIT + extra;
        let mut upstream =
            format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n")
                .into_bytes();
        upstream.resize(upstream.len() + length, b'y');
        let (address, client, body, server) =
            start_tls_upstream("127.0.0.1:0", "localhost", upstream).await?;
        let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
        let request = b"GET /big HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
        let (response, events) =
            run_decrypted_exchange(&authority, &client, request, b"", None).await?;
        body.await.map_err(|error| error.to_string())?;
        finish_server(server).await?;
        assert!(response.iter().filter(|byte| **byte == b'y').count() >= length);
        let logged = events
            .iter()
            .find_map(|event| match serde_json::from_str(event) {
                Ok(WireEvent::Response { body, .. }) => body,
                _ => None,
            })
            .ok_or("missing response body")?;
        assert_eq!(logged.ends_with(&truncation_marker(length)), extra > 0);
        checked += 1;
    }
    assert_eq!(checked, 2);
    Ok(())
}

#[tokio::test]
async fn credentials_reach_the_upstream_but_neither_log() -> Result<(), String> {
    let names = [
        "authorization",
        "Proxy-Authorization",
        "COOKIE",
        "x-api-key",
        "X-Auth-Token",
        "Ocp-Apim-Subscription-Key",
        "x-functions-key",
        "Cf-Access-Jwt-Assertion",
        "x-genesis-lease",
        "X-Genesis-Lease",
        "X-GENESIS-LEASE",
    ];
    let sent: Vec<_> = (0..names.len()).map(|at| format!("CANARY-{at}")).collect();
    let expected = sent.clone();
    // Answer 200 only if every credential arrived unchanged.
    let respond = move |head: &RequestHead| {
        let arrived = expected
            .iter()
            .all(|canary| head.headers.iter().any(|(_, value)| value == canary));
        let status = if arrived { "200 OK" } else { "403 Forbidden" };
        format!(
            "HTTP/1.1 {status}\r\nSet-Cookie: CANARY-reply\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
        )
        .into_bytes()
    };
    let (address, client, body, server) =
        start_tls_upstream_with("127.0.0.1:0", "localhost", respond).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let credentials: String = names
        .iter()
        .zip(&sent)
        .map(|(name, canary)| format!("{name}: {canary}\r\n"))
        .collect();
    let head = format!(
        "GET /secure HTTP/1.1\r\nhost: localhost\r\n{credentials}connection: close\r\n\r\n"
    );
    let sink = SharedCaptureSink::default();
    let lossless = LosslessLog::new(Box::new(sink.clone()), BODY_CAPTURE_LIMIT);
    let (response, events) =
        run_decrypted_exchange(&authority, &client, head.as_bytes(), b"", Some(&lossless)).await?;
    body.await.map_err(|error| error.to_string())?;
    finish_server(server).await?;
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("CANARY-reply"));

    let captured = format!("{:?}", lossless_events(&sink)?);
    for log in [events.join("\n"), captured] {
        assert!(log.contains("/secure"), "the exchange was not captured");
        assert!(!log.contains("CANARY"), "{log}");
    }
    let kept = lossless_events(&sink)?
        .into_iter()
        .find_map(|event| match event {
            crate::capture::LosslessEvent::Request { headers, .. } => Some(headers),
            _ => None,
        });
    let kept = kept.ok_or("missing lossless request")?;
    for name in names {
        assert!(kept.iter().any(|header| header.name == name), "lost {name}");
    }
    Ok(())
}

/// Decision 0002: a capture keeps addresses as sent.
#[tokio::test]
async fn urls_and_redirect_targets_stay_as_sent() -> Result<(), String> {
    let reply = b"HTTP/1.1 302 Found\r\nlocation: /next?token=NEXT-CANARY\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec();
    let (address, client, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", reply).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let sink = SharedCaptureSink::default();
    let lossless = LosslessLog::new(Box::new(sink.clone()), BODY_CAPTURE_LIMIT);
    let request = b"GET /go?token=QUERY-CANARY&page=2 HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
    let (_, events) =
        run_decrypted_exchange(&authority, &client, request, b"", Some(&lossless)).await?;
    body.await.map_err(|error| error.to_string())?;
    finish_server(server).await?;
    let mut verified = 0usize;
    for log in [events.join("\n"), format!("{:?}", lossless_events(&sink)?)] {
        assert!(log.contains("/go?token=QUERY-CANARY&page=2"), "{log}");
        assert!(log.contains("/next?token=NEXT-CANARY"), "{log}");
        verified += 1;
    }
    assert_eq!(verified, 2);
    Ok(())
}

#[tokio::test]
async fn duplicate_set_cookie_reaches_client_verbatim_and_log_is_redacted() -> Result<(), String> {
    let upstream_response = b"HTTP/1.1 200 OK\r\nset-cookie: audit=one\r\nset-cookie: audit=two\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_vec();
    let (address, client, body_receiver, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", upstream_response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let request_head = b"GET /cookies HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
    let (response, events) =
        run_decrypted_exchange(&authority, &client, request_head, b"", None).await?;
    let upstream_body = body_receiver.await.map_err(|error| error.to_string())?;
    finish_server(server).await?;
    assert!(upstream_body.is_empty());
    let response = String::from_utf8_lossy(&response);
    assert_eq!(response.matches("set-cookie:").count(), 2);
    assert!(response.contains("set-cookie: audit=one"));
    assert!(response.contains("set-cookie: audit=two"));
    assert!(
        response.find("set-cookie: audit=one") < response.find("set-cookie: audit=two"),
        "duplicate Set-Cookie order changed"
    );
    assert!(!response.contains("[redacted"));
    let response_event = events
        .iter()
        .find_map(|event| match serde_json::from_str::<WireEvent>(event) {
            Ok(WireEvent::Response {
                headers,
                raw_headers,
                ..
            }) => Some((headers, raw_headers)),
            _ => None,
        })
        .ok_or_else(|| "missing response event".to_string())?;
    assert_eq!(
        response_event.0.get("set-cookie").map(String::as_str),
        Some("[redacted 9 bytes]")
    );
    let raw = response_event
        .1
        .ok_or_else(|| "duplicate Set-Cookie must populate raw_headers".to_string())?;
    let set_cookies: Vec<&str> = raw
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(
        set_cookies,
        vec!["[redacted 9 bytes]", "[redacted 9 bytes]"]
    );
    Ok(())
}

#[tokio::test]
async fn global_response_header_order_and_value_octets_reach_client_and_capture()
-> Result<(), String> {
    let upstream_response = b"HTTP/1.1 200 OK\r\nX-First: one\r\nSet-Cookie: a=1\r\nx-Mixed: \xff\r\nSet-Cookie: b=2\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_vec();
    let (address, client, body_receiver, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", upstream_response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let sink = SharedCaptureSink::default();
    let lossless = LosslessLog::new(Box::new(sink.clone()), BODY_CAPTURE_LIMIT);
    let request = b"GET /headers HTTP/1.1\r\nhost: ignored.example\r\nconnection: close\r\n\r\n";
    let (downstream, _) =
        run_decrypted_exchange(&authority, &client, request, b"", Some(&lossless)).await?;
    assert!(
        body_receiver
            .await
            .map_err(|error| error.to_string())?
            .is_empty()
    );
    finish_server(server).await?;

    let expected_lines: [&[u8]; 4] = [
        b"X-First: one",
        b"Set-Cookie: a=1",
        b"x-Mixed: \xff",
        b"Set-Cookie: b=2",
    ];
    let positions = expected_lines
        .iter()
        .map(|line| {
            downstream
                .windows(line.len())
                .position(|window| window == *line)
                .ok_or_else(|| "downstream header missing".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));

    let event = lossless_events(&sink)?
        .into_iter()
        .find_map(|event| match event {
            crate::capture::LosslessEvent::Response { headers, .. } => Some(headers),
            _ => None,
        })
        .ok_or_else(|| "lossless response event missing".to_string())?;
    assert_eq!(event[0].name, "X-First");
    assert_eq!(event[1].name, "Set-Cookie");
    assert_eq!(event[2].name, "x-Mixed");
    assert_eq!(event[3].name, "Set-Cookie");
    assert_eq!(event[2].value_base64.as_deref(), Some("/w=="));
    assert_eq!(event[1].value, "[redacted 3 bytes]");
    assert!(event[1].value_base64.is_none());
    assert_eq!(event[3].value, "[redacted 3 bytes]");
    assert!(event[3].value_base64.is_none());
    Ok(())
}

#[tokio::test]
async fn bodyful_pre_send_failure_returns_502_without_draining_body() -> Result<(), String> {
    let response =
        b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\nconnection: close\r\n\r\nsentinel".to_vec();
    let (address, _trusted, _body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let untrusted = UpstreamClient::with_roots(RootCertStore::empty())?;
    let sink = SharedCaptureSink::default();
    let lossless = LosslessLog::new(Box::new(sink.clone()), BODY_CAPTURE_LIMIT);
    let exchange = timeout(
        Duration::from_secs(2),
        run_decrypted_exchange(
            &authority,
            &untrusted,
            b"POST /untrusted HTTP/1.1\r\nhost: localhost\r\ncontent-length: 1024\r\nconnection: keep-alive\r\n\r\n",
            b"",
            Some(&lossless),
        ),
    )
    .await
    .map_err(|_| "pre-send failure waited for the unread request body".to_string())??;
    let (downstream, wire_events) = exchange;
    assert!(downstream.starts_with(b"HTTP/1.1 502"));
    assert!(
        downstream
            .windows(b"connection: close".len())
            .any(|window| window == b"connection: close")
    );
    assert!(
        wire_events
            .iter()
            .any(|event| event.contains("\"status\":502"))
    );
    assert_failed_lossless_capture(&sink)?;
    assert!(finish_server(server).await.is_err());
    Ok(())
}

#[tokio::test]
async fn closed_downstream_head_is_captured_as_exchange_failure() -> Result<(), String> {
    let response = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\n".to_vec();
    let (address, client, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let log = WireLog::new(None).map_err(|error| error.to_string())?;
    let mut wire_events = log.subscribe();
    let sink = SharedCaptureSink::default();
    let lossless = LosslessLog::new(Box::new(sink.clone()), BODY_CAPTURE_LIMIT);
    let (mut harness, decrypted) = tokio::io::duplex(4096);
    let serve = serve_tls_requests_with_timeout(
        decrypted,
        &authority,
        &log,
        &client,
        Some(&lossless),
        Duration::from_secs(2),
    );
    let close = async move {
        harness
            .write_all(b"HEAD /closed HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
            .await
            .map_err(|error| error.to_string())?;
        harness.flush().await.map_err(|error| error.to_string())?;
        drop(harness);
        Ok::<(), String>(())
    };
    let (served, closed) = tokio::join!(serve, close);
    served?;
    closed?;
    assert!(body.await.map_err(|error| error.to_string())?.is_empty());
    finish_server(server).await?;
    assert_failed_lossless_capture(&sink)?;

    const MAX_OBSERVED_EVENTS: usize = 256;
    let mut observed = Vec::new();
    for _ in 0..MAX_OBSERVED_EVENTS {
        match wire_events.try_recv() {
            Ok(event) => observed.push(event.to_string()),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            | Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(count)) => {
                return Err(format!("test event receiver lagged by {count}"));
            }
        }
    }
    assert!(
        !observed
            .iter()
            .any(|event| event.contains("\"status\":200"))
    );
    assert!(
        observed
            .iter()
            .any(|event| event.contains("downstream response-head write"))
    );
    Ok(())
}

#[tokio::test]
async fn hyper_accepted_newline_forms_reach_downstream() -> Result<(), String> {
    let response =
        b"\r\n\r\nHTTP/1.1 200 OK\nX-Test: yes\ncontent-length: 2\nconnection: close\n\r\nok"
            .to_vec();
    let (address, client, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let (downstream, _) = run_decrypted_exchange(
        &authority,
        &client,
        b"GET /newlines HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        b"",
        None,
    )
    .await?;
    assert!(body.await.map_err(|error| error.to_string())?.is_empty());
    assert!(downstream.starts_with(b"HTTP/1.1 200"));
    assert!(downstream.ends_with(b"2\r\nok\r\n0\r\n\r\n"));
    finish_server(server).await?;
    Ok(())
}

#[tokio::test]
async fn informational_heads_do_not_consume_the_final_head_budget() -> Result<(), String> {
    let mut response = b"HTTP/1.1 103 Early Hints\r\nX-Hint: ".to_vec();
    response.extend(std::iter::repeat_n(b'h', MAX_HEAD_BYTES - 128));
    response.extend_from_slice(b"\r\n\r\n");
    let informational_len = response.len();
    let final_start = response.len();
    response.extend_from_slice(b"HTTP/1.1 200 OK\r\nX-Final: ");
    response.extend(std::iter::repeat_n(b'f', 8 * 1024));
    response.extend_from_slice(b"\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
    let final_head_len = response[final_start..]
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "final response head is incomplete".to_string())?
        + 4;
    assert!(informational_len <= MAX_HEAD_BYTES);
    assert!(final_head_len <= MAX_HEAD_BYTES);
    assert!(informational_len + final_head_len > MAX_HEAD_BYTES);

    let (address, client, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let (downstream, _) = run_decrypted_exchange(
        &authority,
        &client,
        b"GET /early-hints HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        b"",
        None,
    )
    .await?;
    assert!(body.await.map_err(|error| error.to_string())?.is_empty());
    assert!(downstream.starts_with(b"HTTP/1.1 200"));
    assert!(downstream.ends_with(b"2\r\nok\r\n0\r\n\r\n"));
    finish_server(server).await?;
    Ok(())
}

#[tokio::test]
async fn truncated_upstream_response_is_not_terminated_as_complete() -> Result<(), String> {
    let upstream_response =
        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhi".to_vec();
    let (address, client, body_receiver, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", upstream_response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", address.port()))?;
    let request_head = b"GET /truncated HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
    let (response, events) =
        run_decrypted_exchange(&authority, &client, request_head, b"", None).await?;
    let upstream_body = body_receiver.await.map_err(|error| error.to_string())?;
    finish_server(server).await?;
    assert!(upstream_body.is_empty());
    assert!(response.ends_with(b"2\r\nhi\r\n"));
    assert!(!response.ends_with(b"0\r\n\r\n"));
    assert!(
        events
            .iter()
            .any(|event| event.contains("upstream stream error"))
    );
    Ok(())
}

#[tokio::test]
async fn relay_writer_strips_only_shared_hop_by_hop_headers() -> Result<(), String> {
    let headers = vec![
        ("Set-Cookie".to_string(), b"audit=one".to_vec()),
        ("set-cookie".to_string(), b"audit=two".to_vec()),
        ("connection".to_string(), b"close".to_vec()),
        ("content-type".to_string(), b"text/plain".to_vec()),
    ];
    let views = response_header_views(&headers);
    let mut out = Vec::new();
    write_streaming_head(&mut out, 200, &views.relay).await?;
    let text = String::from_utf8_lossy(&out);
    let first = text
        .find("Set-Cookie: audit=one")
        .ok_or_else(|| "first Set-Cookie line missing".to_string())?;
    let second = text
        .find("set-cookie: audit=two")
        .ok_or_else(|| "second Set-Cookie line missing".to_string())?;
    assert!(first < second);
    assert!(!text.contains("connection: close"));
    assert!(text.contains("content-type: text/plain"));
    assert!(
        views
            .logged
            .get("set-cookie")
            .is_some_and(|value| value.starts_with("[redacted"))
    );
    assert!(is_hop_by_hop("TrAnSfEr-EnCoDiNg"));
    assert!(!is_hop_by_hop("content-type"));
    assert!(!is_request_framing("x-genesis-lease"));
    Ok(())
}

#[tokio::test]
async fn write_chunk_frames_bytes_and_terminates() -> Result<(), String> {
    let mut out = Vec::new();
    write_chunk(&mut out, b"hi").await?;
    write_terminator(&mut out, false).await?;
    assert_eq!(out, b"2\r\nhi\r\n0\r\n\r\n");
    Ok(())
}

#[tokio::test]
async fn bodiless_responses_keep_only_permitted_representation_length() -> Result<(), String> {
    let headers = vec![
        RelayHeader {
            name: "content-length".to_string(),
            value: b"12345".to_vec(),
        },
        RelayHeader {
            name: "transfer-encoding".to_string(),
            value: b"chunked".to_vec(),
        },
    ];
    for status in [200, 304] {
        let mut out = Vec::new();
        write_bodiless_head(&mut out, status, &headers, true).await?;
        assert!(!out.ends_with(b"\r\n\r\n"));
        write_terminator(&mut out, true).await?;
        assert!(out.ends_with(b"\r\n\r\n"));
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("content-length: 12345"));
        assert!(!text.contains("transfer-encoding"));
    }
    let mut no_content = Vec::new();
    write_bodiless_head(&mut no_content, 204, &headers, false).await?;
    write_terminator(&mut no_content, true).await?;
    let no_content = String::from_utf8_lossy(&no_content);
    assert!(!no_content.contains("content-length"));
    assert!(!no_content.contains("transfer-encoding"));
    Ok(())
}

#[test]
fn credential_headers_are_redacted() {
    assert!(redact_header("authorization", "Bearer sk-xyz").starts_with("[redacted"));
    assert!(redact_header("x-api-key", "sk-ant-123").starts_with("[redacted"));
    assert!(redact_header("cookie", "session=abc").starts_with("[redacted"));
    assert_eq!(
        redact_header("content-type", "application/json"),
        "application/json"
    );
}

#[tokio::test]
async fn intercept_marks_non_sse_responses_unstreamed_and_sse_streamed() -> Result<(), String> {
    let plain_response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let (addr, client, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", plain_response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", addr.port()))?;
    let (_, plain_events) = run_decrypted_exchange(
        &authority,
        &client,
        b"GET /plain HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        b"",
        None,
    )
    .await?;
    assert!(body.await.map_err(|error| error.to_string())?.is_empty());
    finish_server(server).await?;
    let plain_streamed = plain_events
        .iter()
        .find_map(|event| match serde_json::from_str::<WireEvent>(event) {
            Ok(WireEvent::Response { streamed, .. }) => Some(streamed),
            _ => None,
        })
        .ok_or_else(|| "missing plain response event".to_string())?;
    assert!(
        !plain_streamed,
        "non-SSE response must record streamed=false"
    );

    let sse_response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 10\r\nConnection: close\r\n\r\ndata: hi\n\n".to_vec();
    let (addr, client, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", sse_response).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", addr.port()))?;
    let (_, sse_events) = run_decrypted_exchange(
        &authority,
        &client,
        b"GET /events HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        b"",
        None,
    )
    .await?;
    assert!(body.await.map_err(|error| error.to_string())?.is_empty());
    finish_server(server).await?;
    let sse_streamed = sse_events
        .iter()
        .find_map(|event| match serde_json::from_str::<WireEvent>(event) {
            Ok(WireEvent::Response { streamed, .. }) => Some(streamed),
            _ => None,
        })
        .ok_or_else(|| "missing SSE response event".to_string())?;
    assert!(sse_streamed, "SSE response must record streamed=true");

    let head_sse =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n".to_vec();
    let (addr, client, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", head_sse).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", addr.port()))?;
    let (_, head_events) = run_decrypted_exchange(
        &authority,
        &client,
        b"HEAD /events HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        b"",
        None,
    )
    .await?;
    assert!(body.await.map_err(|error| error.to_string())?.is_empty());
    finish_server(server).await?;
    let head_streamed = head_events
        .iter()
        .find_map(|event| match serde_json::from_str::<WireEvent>(event) {
            Ok(WireEvent::Response { streamed, .. }) => Some(streamed),
            _ => None,
        })
        .ok_or_else(|| "missing HEAD response event".to_string())?;
    assert!(!head_streamed, "bodiless HEAD must record streamed=false");
    Ok(())
}
