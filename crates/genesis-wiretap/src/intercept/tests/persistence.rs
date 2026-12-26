use super::*;
use crate::capture::LosslessEvent;

struct RejectRecord {
    sink: SharedCaptureSink,
    kind: &'static str,
}

impl io::Write for RejectRecord {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if String::from_utf8_lossy(bytes).contains(self.kind) {
            return Err(io::Error::other("fixture rejected record"));
        }
        self.sink.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}

fn head() -> TappedResponseHead {
    TappedResponseHead {
        status: 200,
        reason: "OK".into(),
        headers: vec![],
    }
}

#[test]
fn partial_body_never_has_a_clean_terminal_record() -> Result<(), String> {
    for sse in [false, true] {
        for reject in [false, true] {
            let sink = SharedCaptureSink::default();
            let writer = RejectRecord {
                sink: sink.clone(),
                kind: if reject { "exchange_failed" } else { "unused" },
            };
            let log = LosslessLog::new(Box::new(writer), 128);
            let mut capture = ResponseCapture::begin(Some(&log), 1, &head(), vec![], sse)
                .map_err(capture_error)?;
            capture
                .record(b"data: first\n\npartial")
                .map_err(capture_error)?;
            let result = capture.finish(&head(), Some("upstream closed"));
            assert_eq!(result.is_err(), reject);
            assert_eq!(log.check_health().is_err(), reject);
            let events = lossless_events(&sink)?;
            assert_eq!(
                events
                    .iter()
                    .any(|e| matches!(e, LosslessEvent::ExchangeFailed { .. })),
                !reject
            );
            assert!(!events.iter().any(|e| matches!(
                e,
                LosslessEvent::Response { .. } | LosslessEvent::StreamEnd { .. }
            )));
        }
    }
    Ok(())
}

#[test]
fn fragmented_sse_and_failed_overflow_note() -> Result<(), String> {
    let sink = SharedCaptureSink::default();
    let log = LosslessLog::new(
        Box::new(RejectRecord {
            sink: sink.clone(),
            kind: "\"kind\":\"note\"",
        }),
        20,
    );
    let mut capture =
        ResponseCapture::begin(Some(&log), 1, &head(), vec![], true).map_err(capture_error)?;
    for bytes in [b"data: x\r".as_slice(), b"\n\r", b"\nlast"] {
        capture.record(bytes).map_err(capture_error)?;
    }
    capture.finish(&head(), None).map_err(capture_error)?;
    assert!(matches!(
        lossless_events(&sink)?.as_slice(),
        [
            LosslessEvent::ResponseHead { .. },
            LosslessEvent::StreamFrame { index: 0, .. },
            LosslessEvent::StreamFrame { index: 1, .. },
            LosslessEvent::StreamEnd { frames: 2, .. }
        ]
    ));
    let mut next =
        ResponseCapture::begin(Some(&log), 2, &head(), vec![], true).map_err(capture_error)?;
    assert!(next.record(&[b'x'; 21]).is_err());
    assert!(next.finish(&head(), None).is_err());
    assert!(
        !lossless_events(&sink)?
            .iter()
            .any(|e| matches!(e, LosslessEvent::StreamEnd { exchange: 2, .. }))
    );
    Ok(())
}

fn upstream_response(sse: bool) -> Vec<u8> {
    let media = if sse {
        "text/event-stream"
    } else {
        "text/plain"
    };
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndata: x\n\n"
    ).into_bytes()
}

#[tokio::test]
async fn wire_failure_marks_aborted_delivery_in_lossless_capture() -> Result<(), String> {
    for sse in [false, true] {
        for reject_marker in [true, false] {
            fail_wire_response(sse, reject_marker).await?;
        }
    }
    Ok(())
}

async fn fail_wire_response(sse: bool, reject_marker: bool) -> Result<(), String> {
    struct FailWireOnResponse(Arc<WireLog>, SharedCaptureSink, bool);
    impl io::Write for FailWireOnResponse {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let record = String::from_utf8_lossy(bytes);
            // The wire request is already recorded, so its next write is the response.
            if record.contains("\"kind\":\"request\"") {
                self.0.fail_persist();
            }
            if self.2 && record.contains("\"kind\":\"exchange_failed\"") {
                return Err(io::Error::other("fixture rejected marker"));
            }
            self.1.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (addr, client, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", upstream_response(sse)).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", addr.port()))?;
    let wire = Arc::new(WireLog::new(None).map_err(capture_error)?);
    let sink = SharedCaptureSink::default();
    let log = LosslessLog::new(
        Box::new(FailWireOnResponse(
            wire.clone(),
            sink.clone(),
            reject_marker,
        )),
        128,
    );
    let (mut peer, stream) = tokio::io::duplex(4096);
    peer.write_all(b"GET / HTTP/1.1\r\nhost: test\r\nconnection: close\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let result = serve_tls_requests_with_timeout(
        stream,
        &authority,
        &wire,
        &client,
        Some(&log),
        Duration::from_secs(2),
    )
    .await;
    assert!(body.await.map_err(|e| e.to_string())?.is_empty());
    finish_server(server).await?;
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes)
        .await
        .map_err(|e| e.to_string())?;
    assert!(result.is_err());
    assert!(!bytes.ends_with(b"0\r\n\r\n"));
    let events = lossless_events(&sink)?;
    assert_eq!(log.check_health().is_err(), reject_marker);
    assert_eq!(
        matches!(events.last(), Some(LosslessEvent::ExchangeFailed { .. })),
        !reject_marker
    );
    assert!(!events.iter().any(|e| matches!(
        e,
        LosslessEvent::Response { .. } | LosslessEvent::StreamEnd { .. }
    )));
    Ok(())
}

// Drop the client after recording the upstream response, before the final HTTP chunk.
struct DisconnectOnCapture {
    peer: Option<tokio::io::DuplexStream>,
    writer: RejectRecord,
}

impl io::Write for DisconnectOnCapture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let event: LosslessEvent = serde_json::from_slice(bytes)?;
        let written = self.writer.write(bytes)?;
        if matches!(
            event,
            LosslessEvent::Response { .. } | LosslessEvent::StreamEnd { .. }
        ) {
            self.peer = None;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

#[tokio::test]
async fn captured_response_does_not_prove_delivery() -> Result<(), String> {
    for sse in [false, true] {
        for reject_marker in [false, true] {
            disconnect_after_capture(sse, reject_marker).await?;
        }
    }
    Ok(())
}

async fn disconnect_after_capture(sse: bool, reject_marker: bool) -> Result<(), String> {
    let (addr, client, body, server) =
        start_tls_upstream("127.0.0.1:0", "localhost", upstream_response(sse)).await?;
    let authority = ConnectAuthority::parse(&format!("localhost:{}", addr.port()))?;
    let wire = WireLog::new(None).map_err(capture_error)?;
    let (mut peer, stream) = tokio::io::duplex(4096);
    peer.write_all(b"GET / HTTP/1.1\r\nhost: test\r\nconnection: close\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let sink = SharedCaptureSink::default();
    let writer = RejectRecord {
        sink: sink.clone(),
        kind: if reject_marker {
            "exchange_failed"
        } else {
            "unused"
        },
    };
    let log = LosslessLog::new(
        Box::new(DisconnectOnCapture {
            peer: Some(peer),
            writer,
        }),
        128,
    );
    let result = serve_tls_requests_with_timeout(
        stream,
        &authority,
        &wire,
        &client,
        Some(&log),
        Duration::from_secs(2),
    )
    .await;
    let request_body = body.await.map_err(|e| e.to_string())?;
    finish_server(server).await?;
    assert!(request_body.is_empty());
    let mut events = lossless_events(&sink)?;
    if reject_marker {
        let failure = result.err().ok_or("missing capture failure")?;
        assert!(failure.contains("fixture rejected record"));
        assert!(log.check_health().is_err());
    } else {
        result?;
        log.check_health().map_err(capture_error)?;
        let Some(LosslessEvent::ExchangeFailed { reason, .. }) = events.pop() else {
            return Err("missing failure marker after client disconnect".into());
        };
        assert!(reason.contains("client closed before response completed"));
    }
    assert!(matches!(
        (sse, events.last()),
        (false, Some(LosslessEvent::Response { status: 200, .. }))
            | (true, Some(LosslessEvent::StreamEnd { frames: 1, .. }))
    ));
    Ok(())
}

#[tokio::test]
async fn listener_drains_stalled_connections_on_capture_failure() -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(capture_error)?);
    let server = tokio::spawn(serve(
        listener,
        log.clone(),
        Arc::new(SessionCa::generate()?),
        None,
    ));
    let exercise = async {
        let mut stalled = TcpStream::connect(address)
            .await
            .map_err(|e| e.to_string())?;
        stalled
            .write_all(b"CONNECT localhost:443 HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let mut started = [0u8; 39];
        stalled
            .read_exact(&mut started)
            .await
            .map_err(|e| e.to_string())?;
        assert!(started.starts_with(b"HTTP/1.1 200"));
        log.fail_persist();
        let mut second = TcpStream::connect(address)
            .await
            .map_err(|e| e.to_string())?;
        second
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let result = server.await.map_err(|e| e.to_string())?;
        assert!(result.is_err_and(|e| e.contains("capture")));
        assert_eq!(Arc::strong_count(&log), 1);
        Ok(())
    };
    timeout(Duration::from_secs(3), exercise)
        .await
        .map_err(|_| "stalled listener")?
}
