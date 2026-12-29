mod sensitive_header_tests {
    use super::super::{LEASE_HEADER, is_sensitive_header};

    #[test]
    fn credential_tokens_are_terminal_not_substring_matches() {
        for name in [
            "ApiKey",
            "X-Api-Key",
            "x_api_key",
            "X-Password",
            "X-Refresh-Token",
            "X-Secret-Key",
            "X-Session",
            "X-Session-Id",
            "X-Session-Key",
            "X-Session-Token",
            "X-Access-Key",
            "X-Private-Key",
            "X-Function-Key",
            "Ocp-Apim-Subscription-Key",
            "X-Functions-Key",
            "X-Ms-Master-Key",
            "X-Auth-Key",
            "Cf-Access-Jwt-Assertion",
        ] {
            assert!(is_sensitive_header(name), "expected {name} to be sensitive");
        }
        for name in [
            "ApiKey2",
            "X-Author",
            "X-Session-Affinity",
            "X-Token-Count",
            "Idempotency-Key",
            "Sec-WebSocket-Key",
            "Surrogate-Key",
            "",
            "---",
        ] {
            assert!(
                !is_sensitive_header(name),
                "expected {name} to remain replayable"
            );
        }
    }

    #[test]
    fn gmcp_lease_header_is_sensitive() {
        assert_eq!(LEASE_HEADER, "x-genesis-lease");
        for name in ["x-genesis-lease", "X-Genesis-Lease", "X-GENESIS-LEASE"] {
            assert!(is_sensitive_header(name), "expected {name} to be sensitive");
        }
    }
}

mod capture_permission_tests {
    use super::super::{WireEvent, WireLog};

    #[test]
    fn the_file_and_feed_differ_by_one_newline_per_event() -> Result<(), Box<dyn std::error::Error>>
    {
        let path =
            std::env::temp_dir().join(format!("wiretap-record-{}.jsonl", std::process::id()));
        let log = WireLog::new(Some(&path.to_string_lossy()))?;
        let mut feed = log.subscribe();
        let mut expected = String::new();
        let note = WireEvent::Note {
            seq: 7,
            t: 1,
            text: "one\ntwo".into(),
        };
        for _ in 0..2 {
            log.try_emit(&note)?;
            log.flush_barrier()?;
            let message = feed.try_recv()?;
            assert_eq!(message.as_ref(), serde_json::to_string(&note)?);
            expected.push_str(&message);
            expected.push('\n');
            assert_eq!(std::fs::read_to_string(&path)?, expected);
        }
        log.fail_persist();
        assert!(log.try_emit(&note).is_err());
        assert!(feed.is_empty());
        drop(log);
        std::fs::remove_file(path)?;
        Ok(())
    }

    #[cfg(unix)]
    fn mode_of(path: &std::path::Path) -> std::io::Result<u32> {
        use std::os::unix::fs::PermissionsExt;
        Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
    }

    #[cfg(unix)]
    #[test]
    fn captures_reject_links_without_changing_the_target() -> std::io::Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!("wt-links-{}", std::process::id()));
        std::fs::create_dir(&dir)?;
        let path = dir.join("original");
        std::fs::write(&path, b"original")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        symlink(&path, dir.join("link"))?;
        let refused = |name: &str| {
            let link = dir.join(name);
            WireLog::new(Some(&link.to_string_lossy())).is_err()
                && crate::capture::LosslessLog::create(&link.to_string_lossy(), 128).is_err()
        };
        let symlink_refused = refused("link");
        std::fs::hard_link(&path, dir.join("hard"))?;
        let hard_link_refused = refused("hard");
        let mode = mode_of(&path)?;
        let bytes = std::fs::read(path)?;
        std::fs::remove_dir_all(&dir)?;
        assert!(symlink_refused && hard_link_refused);
        assert_eq!(mode, 0o644);
        assert_eq!(bytes, b"original");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_fresh_capture_is_owner_only() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("wiretap-perm-fresh-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("capture.jsonl");
        let name = path.to_string_lossy().to_string();
        let _log = WireLog::new(Some(&name))?;
        assert_eq!(mode_of(&path)?, 0o600, "a fresh capture must be 0600");
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_pre_existing_world_readable_capture_is_tightened() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wiretap-perm-old-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("capture.jsonl");
        std::fs::write(&path, b"{\"ev\":\"note\"}\n")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert_eq!(mode_of(&path)?, 0o644, "fixture must start world-readable");
        let _log = WireLog::new(Some(&path.to_string_lossy()))?;
        assert_eq!(
            mode_of(&path)?,
            0o600,
            "an existing 0644 capture must be tightened to 0600"
        );
        // Appending to an existing capture must not discard it.
        assert!(!std::fs::read(&path)?.is_empty(), "capture was truncated");
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}

mod bounded_body_tests {
    use std::time::{Duration, Instant};

    use super::super::bounded_body;

    #[test]
    fn keeps_bounded_valid_prefix_and_marks_the_cut() {
        let body = b"hello wiretap";
        assert_eq!(bounded_body(body, 5).as_deref(), Some("hello…(13 bytes)"));
        assert_eq!(
            bounded_body(body, body.len()).as_deref(),
            Some("hello wiretap")
        );
        assert_eq!(bounded_body(b"", 5), None);
    }

    #[test]
    fn pathological_invalid_utf8_trims_in_one_pass() {
        let mut bytes = vec![b'a'; 2 * 1024 * 1024];
        bytes.resize(4 * 1024 * 1024, 0xff);
        let started = Instant::now();
        let bounded = bounded_body(&bytes, 4 * 1024 * 1024);
        let elapsed = started.elapsed();
        let expected = "a".repeat(2 * 1024 * 1024);
        assert_eq!(bounded.as_deref(), Some(expected.as_str()));
        assert!(
            elapsed < Duration::from_secs(2),
            "bounded_body took {elapsed:?} on a 4 MiB body; UTF-8 trim regressed to quadratic"
        );
    }
}

mod credential_vocabulary_tests {
    use super::super::{COOKIE_HEADERS, CREDENTIAL_HEADERS, is_sensitive_header};

    #[test]
    fn every_sanitizer_header_is_redacted_at_capture() {
        for name in CREDENTIAL_HEADERS
            .iter()
            .chain(COOKIE_HEADERS)
            .chain(&["x-genesis-lease"])
        {
            assert!(is_sensitive_header(name), "{name}");
            assert!(is_sensitive_header(&name.to_ascii_uppercase()), "{name}");
        }
        for name in ["X-Author", "X-Token-Count", "X-Session-Affinity"] {
            assert!(!is_sensitive_header(name), "{name}");
        }
    }
}

mod truncation_marker_tests {
    use super::super::{
        TRUNCATION_MARKER_SUFFIX, bounded_body, is_truncated_marker, truncation_marker,
    };

    #[test]
    fn detects_the_producer_marker() {
        let marked = bounded_body(&[b'x'; 100], 10).unwrap_or_default();
        assert_eq!(marked, "xxxxxxxxxx…(100 bytes)");
        assert!(is_truncated_marker(&marked));
    }

    #[test]
    fn marks_a_body_its_producer_already_cut() {
        use super::super::bounded_prefix;
        let cut = bounded_prefix(b"abc", 10, 3).unwrap_or_default();
        assert_eq!(cut, "abc…(10 bytes)");
        assert_eq!(bounded_prefix(b"abc", 3, 3).as_deref(), Some("abc"));
        assert_eq!(bounded_prefix(b"", 0, 3), None);
    }

    #[test]
    fn rejects_lookalikes() {
        assert!(!is_truncated_marker("plain body"));
        assert!(!is_truncated_marker("ends in 5 bytes)"));
        assert!(!is_truncated_marker("…(5 bytes"));
        assert!(!is_truncated_marker("…( bytes)"));
        assert!(!is_truncated_marker("…(five bytes)"));
        assert!(!is_truncated_marker("…(5) then 7 bytes)"));
        assert!(!is_truncated_marker("text (5 bytes)"));
        assert!(is_truncated_marker(&truncation_marker(5)));
        assert!(!is_truncated_marker(""));
        assert_eq!(TRUNCATION_MARKER_SUFFIX, " bytes)");
    }
}

mod hop_by_hop_tests {
    use super::super::{is_hop_by_hop, is_request_framing};

    #[test]
    fn matches_intercept_vocabulary_case_insensitively() {
        for name in [
            "connection",
            "proxy-connection",
            "keep-alive",
            "transfer-encoding",
            "te",
            "trailer",
            "upgrade",
            "content-length",
        ] {
            assert!(is_hop_by_hop(name), "expected {name} to be hop-by-hop");
            assert!(
                is_hop_by_hop(&name.to_ascii_uppercase()),
                "expected {name} to match case-insensitively"
            );
        }
        for name in ["host", "content-type", "x-genesis-lease"] {
            assert!(!is_hop_by_hop(name), "expected {name} to stay forwarded");
        }
    }

    #[test]
    fn matches_reverse_proxy_request_framing() {
        for name in ["host", "content-length", "connection", "transfer-encoding"] {
            assert!(is_request_framing(name), "expected {name} to be framing");
            assert!(
                is_request_framing(&name.to_ascii_uppercase()),
                "expected {name} to match case-insensitively"
            );
        }
        for name in ["te", "trailer", "upgrade", "keep-alive", "proxy-connection"] {
            assert!(
                !is_request_framing(name),
                "expected {name} to remain forwardable"
            );
        }
    }
}

mod broadcast_and_async_writer_tests {
    use super::super::{WireEvent, WireLog};
    use std::sync::Arc;
    use tokio::sync::broadcast::error::{RecvError, TryRecvError};

    #[test]
    fn zero_subscribers_pins_zero_broadcast_bytes_and_drop_reclaims()
    -> Result<(), Box<dyn std::error::Error>> {
        const BURST_COUNT: u64 = 128;
        let log = WireLog::new(None)?;
        for seq in 0..BURST_COUNT {
            log.try_emit(&WireEvent::Note {
                seq,
                t: seq,
                text: "headless-payload".repeat(16),
            })?;
        }
        assert_eq!(
            log.broadcast_queued_bytes(),
            0,
            "zero subscribers must pin zero broadcast bytes"
        );

        let mut feed = log.subscribe();
        log.try_emit(&WireEvent::Note {
            seq: BURST_COUNT,
            t: BURST_COUNT,
            text: "live-event".to_string(),
        })?;
        assert!(
            log.broadcast_queued_bytes() > 0,
            "active subscriber must buffer live events"
        );
        let received = feed.try_recv()?;
        assert!(received.contains("live-event"));
        drop(feed);
        assert_eq!(
            log.broadcast_queued_bytes(),
            0,
            "dropping the final subscriber must clear queued broadcast bytes"
        );
        Ok(())
    }

    #[test]
    fn broadcast_byte_cap_evicts_and_reports_lag_without_exceeding_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        const CAP_BYTES: usize = 256;
        const EVENTS_SENT: u64 = 16;
        let log = WireLog::with_broadcast_byte_cap(None, CAP_BYTES)?;
        let mut feed = log.subscribe();
        for seq in 0..EVENTS_SENT {
            log.try_emit(&WireEvent::Note {
                seq,
                t: seq,
                text: format!("msg-{seq:02}-{}", "x".repeat(40)),
            })?;
            assert!(
                log.broadcast_queued_bytes() <= CAP_BYTES,
                "queued bytes exceeded configured cap"
            );
        }

        let lag = feed.try_recv();
        assert!(
            matches!(lag, Err(TryRecvError::Lagged(skipped)) if skipped > 0),
            "evicted prefix must report Lagged, got {lag:?}"
        );
        let resumed = feed.try_recv()?;
        let event: WireEvent = serde_json::from_str(&resumed)?;
        let WireEvent::Note { seq: first_seq, .. } = event else {
            return Err("expected Note after lag".into());
        };
        assert!(first_seq > 0, "resumed event must follow evicted prefix");

        // Drain to the head before testing a single event larger than the cap.
        const MAX_DRAIN: usize = 64;
        for _ in 0..MAX_DRAIN {
            if matches!(feed.try_recv(), Err(TryRecvError::Empty)) {
                break;
            }
        }
        assert!(feed.is_empty());

        log.try_emit(&WireEvent::Note {
            seq: 100,
            t: 100,
            text: "y".repeat(CAP_BYTES * 2),
        })?;
        assert!(
            log.broadcast_queued_bytes() <= CAP_BYTES,
            "oversized single event must never exceed cap"
        );
        log.try_emit(&WireEvent::Note {
            seq: 101,
            t: 101,
            text: "after-oversized".to_string(),
        })?;
        assert!(matches!(feed.try_recv(), Err(TryRecvError::Lagged(1))));
        let after = feed.try_recv()?;
        assert!(after.contains("after-oversized"));
        Ok(())
    }

    #[tokio::test]
    async fn async_recv_wakes_on_publish_and_reports_closed_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        let log = Arc::new(WireLog::new(None)?);
        let mut feed = log.subscribe();
        let ready = Arc::new(tokio::sync::Notify::new());
        let waiter_ready = Arc::clone(&ready);
        let reader = tokio::spawn(async move {
            waiter_ready.notify_one();
            let first = feed.recv().await?;
            let closed = feed.recv().await;
            Ok::<(Arc<str>, Result<Arc<str>, RecvError>), RecvError>((first, closed))
        });
        ready.notified().await;
        log.try_emit(&WireEvent::Note {
            seq: 0,
            t: 0,
            text: "wakeup".to_string(),
        })?;
        drop(log);
        let (first, closed) = reader.await??;
        assert!(first.contains("wakeup"));
        assert!(matches!(closed, Err(RecvError::Closed)));
        Ok(())
    }

    #[test]
    fn flush_barrier_persists_burst_and_trim_idle_clears_ring()
    -> Result<(), Box<dyn std::error::Error>> {
        const BURST_LINES: u64 = 64;
        let path =
            std::env::temp_dir().join(format!("wiretap-async-burst-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let log = WireLog::new(Some(&path.to_string_lossy()))?;
        for seq in 0..BURST_LINES {
            log.try_emit(&WireEvent::Note {
                seq,
                t: seq,
                text: format!("line-{seq}"),
            })?;
        }
        log.flush_barrier()?;
        let disk = std::fs::read_to_string(&path)?;
        let line_count = disk.lines().count();
        assert_eq!(line_count, BURST_LINES as usize);
        log.trim_idle();
        assert_eq!(log.broadcast_queued_bytes(), 0);
        drop(log);
        std::fs::remove_file(&path)?;
        Ok(())
    }
}

mod raw_headers_tests {
    use std::collections::BTreeMap;

    use super::super::{
        LEASE_HEADER, WireEvent, header_pairs, raw_headers_if_duplicated, redact_header_value,
    };

    #[test]
    fn raw_headers_omits_unique_headers_and_preserves_duplicates()
    -> Result<(), Box<dyn std::error::Error>> {
        let unique_map = BTreeMap::from([
            ("content-type".to_string(), "application/json".to_string()),
            ("x-trace".to_string(), "one".to_string()),
        ]);
        let unique_ordered = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("x-trace".to_string(), "one".to_string()),
        ];
        let unique_raw = raw_headers_if_duplicated(&unique_map, unique_ordered);
        assert!(unique_raw.is_none());

        let unique_event = WireEvent::Response {
            seq: 1,
            t: 10,
            id: 1,
            side: "upstream".to_string(),
            status: 200,
            headers: unique_map.clone(),
            raw_headers: unique_raw,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 1.5,
            streamed: false,
        };
        let unique_json = serde_json::to_string(&unique_event)?;
        assert!(
            !unique_json.contains("raw_headers"),
            "unique headers must omit raw_headers: {unique_json}"
        );

        let cookie_one = redact_header_value("set-cookie", "a=1; HttpOnly");
        let cookie_two = redact_header_value("set-cookie", "b=22; Path=/");
        let dup_ordered = vec![
            ("set-cookie".to_string(), cookie_one.clone()),
            ("set-cookie".to_string(), cookie_two.clone()),
            ("content-type".to_string(), "text/plain".to_string()),
        ];
        let dup_map = BTreeMap::from([
            ("set-cookie".to_string(), cookie_two.clone()),
            ("content-type".to_string(), "text/plain".to_string()),
        ]);
        let dup_raw = raw_headers_if_duplicated(&dup_map, dup_ordered.clone());
        assert_eq!(dup_raw.as_ref(), Some(&dup_ordered));

        let dup_event = WireEvent::Response {
            seq: 2,
            t: 20,
            id: 2,
            side: "upstream".to_string(),
            status: 200,
            headers: dup_map,
            raw_headers: dup_raw,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 2.0,
            streamed: false,
        };
        let dup_json = serde_json::to_string(&dup_event)?;
        assert!(
            dup_json.contains("\"raw_headers\""),
            "duplicate headers must serialize raw_headers: {dup_json}"
        );
        let round_trip: WireEvent = serde_json::from_str(&dup_json)?;
        let WireEvent::Response {
            headers: parsed_headers,
            raw_headers: parsed_raw,
            ..
        } = round_trip
        else {
            return Err("expected Response event after round trip".into());
        };
        assert_eq!(
            header_pairs(&parsed_headers, &parsed_raw),
            vec![
                ("set-cookie", cookie_one.as_str()),
                ("set-cookie", cookie_two.as_str()),
                ("content-type", "text/plain"),
            ]
        );
        Ok(())
    }

    #[test]
    fn legacy_wire_events_without_raw_headers_deserialize_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let legacy_req = r#"{"ev":"request","seq":0,"t":1,"id":5,"method":"GET","path":"/ok","headers":{"x-a":"1"},"body":null,"side":"upstream"}"#;
        let legacy_resp = r#"{"ev":"response","seq":1,"t":2,"id":5,"side":"upstream","status":200,"headers":{"content-type":"text/plain"},"body":"ok","ms":1.0,"streamed":false}"#;

        let req: WireEvent = serde_json::from_str(legacy_req)?;
        let WireEvent::Request {
            headers: req_headers,
            raw_headers: req_raw,
            ..
        } = req
        else {
            return Err("expected Request event".into());
        };
        assert!(req_raw.is_none());
        assert_eq!(header_pairs(&req_headers, &req_raw), vec![("x-a", "1")]);

        let resp: WireEvent = serde_json::from_str(legacy_resp)?;
        let WireEvent::Response {
            headers: resp_headers,
            raw_headers: resp_raw,
            ..
        } = resp
        else {
            return Err("expected Response event".into());
        };
        assert!(resp_raw.is_none());
        assert_eq!(
            header_pairs(&resp_headers, &resp_raw),
            vec![("content-type", "text/plain")]
        );
        Ok(())
    }

    #[test]
    fn redact_header_value_masks_credentials_and_lease_header() {
        assert_eq!(
            redact_header_value("Authorization", "Bearer top-secret"),
            "[redacted 17 bytes]"
        );
        assert_eq!(
            redact_header_value("X-Api-Key", "sk-12345"),
            "[redacted 8 bytes]"
        );
        assert_eq!(
            redact_header_value("Set-Cookie", "sid=abc"),
            "[redacted 7 bytes]"
        );
        assert_eq!(
            redact_header_value(LEASE_HEADER, "lease-token"),
            "[redacted 11 bytes]"
        );
        assert_eq!(
            redact_header_value("X-Genesis-Lease", "lease-token"),
            "[redacted 11 bytes]"
        );
        assert_eq!(
            redact_header_value("content-type", "application/json"),
            "application/json"
        );
        assert_eq!(redact_header_value("x-trace", "alpha"), "alpha");
    }
}
