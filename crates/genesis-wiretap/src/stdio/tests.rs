use super::*;
use crate::http_client::{self, HttpClient};

#[test]
fn bounded_respects_char_boundaries() {
    let text = "é".repeat(NOTE_BOUND); // 2 bytes per char
    let out = bounded(&text);
    assert!(crate::log::is_truncated_marker(&out));
}

#[test]
fn pairing_opens_and_closes_by_jsonrpc_id() -> std::io::Result<()> {
    let log = WireLog::new(None)?;
    let pairing = Pairing::new();
    let id = serde_json::json!(7);
    let wid = pairing.open(&log, &id, true);
    assert_eq!(pairing.close(&id, false), Some(wid));
    assert_eq!(pairing.close(&id, false), None, "closed ids do not re-pair");
    // String ids and number ids never collide (canonical string form).
    let sid = serde_json::json!("7");
    let wid2 = pairing.open(&log, &sid, true);
    assert_ne!(wid, wid2);
    Ok(())
}

#[test]
fn pairing_separates_bidirectional_requests_with_the_same_id() -> std::io::Result<()> {
    let log = WireLog::new(None)?;
    let pairing = Pairing::new();
    let id = serde_json::json!(1);
    let client_request = pairing.open(&log, &id, true);
    let server_request = pairing.open(&log, &id, false);
    assert_ne!(client_request, server_request);
    assert_eq!(pairing.close(&id, false), Some(client_request));
    assert_eq!(pairing.close(&id, true), Some(server_request));
    Ok(())
}

#[test]
fn pairing_bounds_outstanding_requests_by_evicting_the_oldest() -> std::io::Result<()> {
    let log = WireLog::new(None)?;
    let pairing = Pairing::new();
    let mut wids = Vec::new();
    for id in 0..=MAX_OUTSTANDING_REQUESTS {
        wids.push(pairing.open(&log, &serde_json::json!(id), true));
    }
    assert_eq!(
        pairing
            .map
            .lock()
            .map_err(|error| std::io::Error::other(error.to_string()))?
            .len(),
        MAX_OUTSTANDING_REQUESTS
    );
    // The oldest entry (id 0) was evicted; the newest still pairs.
    assert_eq!(pairing.close(&serde_json::json!(0), false), None);
    assert_eq!(
        pairing.close(&serde_json::json!(MAX_OUTSTANDING_REQUESTS), false),
        Some(wids[MAX_OUTSTANDING_REQUESTS])
    );
    Ok(())
}

#[tokio::test]
async fn bounded_reader_streams_oversized_frame_through_and_recovers() -> std::io::Result<()> {
    let payload = "x".repeat(9);
    let input = format!("{payload}\n{{\"id\":1}}\n");
    let mut reader = BufReader::new(input.as_bytes());
    let Some(InputLine::Oversized(prefix)) = read_bounded_line(&mut reader, 8).await? else {
        return Err(std::io::Error::other("oversized frame must be reported"));
    };
    let mut forwarded = Vec::new();
    let total = stream_remainder(&mut reader, &mut forwarded, &prefix).await?;
    assert_eq!(forwarded, format!("{payload}\n").as_bytes());
    assert_eq!(
        total,
        u64::try_from(forwarded.len()).map_err(std::io::Error::other)?
    );
    match read_bounded_line(&mut reader, 64).await? {
        Some(InputLine::Line(line)) if line.contains("\"id\":1") => Ok(()),
        _ => Err(std::io::Error::other(
            "reader must recover at the next newline",
        )),
    }
}

#[tokio::test]
async fn bounded_reader_preserves_non_utf8_frame_bytes() -> std::io::Result<()> {
    let input: &[u8] = b"\xff\xfe{\"raw\"}\n{\"id\":2}\n";
    let mut reader = BufReader::new(input);
    let Some(InputLine::Raw(bytes)) = read_bounded_line(&mut reader, 64).await? else {
        return Err(std::io::Error::other("non-UTF-8 frame must be preserved"));
    };
    assert_eq!(bytes, b"\xff\xfe{\"raw\"}");
    match read_bounded_line(&mut reader, 64).await? {
        Some(InputLine::Line(line)) if line.contains("\"id\":2") => Ok(()),
        _ => Err(std::io::Error::other(
            "reader must recover after a non-UTF-8 line",
        )),
    }
}

#[tokio::test]
async fn spawn_failure_releases_the_stdio_listener() -> Result<(), Box<dyn std::error::Error>> {
    let address = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await?
        .local_addr()?;
    let result = run(StdioTapConfig {
        command: vec![String::new()],
        log_path: None,
        console_port: Some(address.port()),
    })
    .await;
    assert!(result.is_err_and(|message| message.starts_with("spawn ")));
    let listener = tokio::net::TcpListener::bind(address).await?;
    assert_eq!(listener.local_addr()?, address);
    Ok(())
}

#[tokio::test]
async fn forwarding_reports_a_closed_output() -> std::io::Result<()> {
    let log = Arc::new(WireLog::new(None)?);
    let tap = StdioTap::new(Arc::clone(&log), StdioProfile::Auto);
    let (writer, reader) = tokio::io::duplex(16);
    drop(reader);
    let result = tap
        .forward(TapStream::Server, b"reply\n".as_slice(), writer)
        .await;
    let err = result
        .err()
        .ok_or_else(|| std::io::Error::other("expected broken pipe"))?;
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert!(!err.to_string().is_empty());
    assert!(log.check_health().is_ok());
    Ok(())
}

#[tokio::test]
async fn forwarding_preserves_raw_bytes_and_pairs_across_streams()
-> Result<(), Box<dyn std::error::Error>> {
    let tap = StdioTap::new(Arc::new(WireLog::new(None)?), StdioProfile::Mcp);
    let mut events = tap.log.subscribe();
    let mut output = Vec::new();
    let request = b"\xff\r\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\r\n";
    tap.forward(TapStream::Client, request.as_slice(), &mut output)
        .await?;
    assert_eq!(
        output,
        b"\xff\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n"
    );
    output.clear();
    let reply = br#"{"jsonrpc":"2.0","id":7,"result":{}}"#;
    tap.forward(TapStream::Server, reply.as_slice(), &mut output)
        .await?;
    assert_eq!(output, b"{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n");
    assert!(
        events
            .try_recv()?
            .contains("[client] non-UTF-8 stdio frame")
    );
    let request: serde_json::Value = serde_json::from_str(&events.try_recv()?)?;
    let response: serde_json::Value = serde_json::from_str(&events.try_recv()?)?;
    assert_eq!(request["side"], "client");
    assert_eq!(response["side"], "server");
    assert_eq!(request["ev"], "request");
    assert_eq!(response["ev"], "response");
    assert_eq!(request["id"], response["id"]);
    Ok(())
}

#[tokio::test]
async fn stderr_streams_oversized_lines_and_never_parses_protocol()
-> Result<(), Box<dyn std::error::Error>> {
    let tap = StdioTap::new(Arc::new(WireLog::new(None)?), StdioProfile::Auto);
    let mut events = tap.log.subscribe();
    let input = format!(
        "{}\r\n{{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}}\n",
        "x".repeat(NOTE_BOUND + 1)
    );
    let mut output = Vec::new();
    tap.forward(TapStream::Stderr, input.as_bytes(), &mut output)
        .await?;
    assert_eq!(output, input.as_bytes());
    assert!(
        events
            .try_recv()?
            .contains("[stderr] long line forwarded verbatim")
    );
    let note: serde_json::Value = serde_json::from_str(&events.try_recv()?)?;
    assert_eq!(
        note["text"],
        r#"[stderr] {"jsonrpc":"2.0","method":"tools/list"}"#
    );
    Ok(())
}

#[test]
fn auto_profile_pairs_id_bearing_jsonrpc_before_latch() -> Result<(), serde_json::Error> {
    let versioned: serde_json::Value =
        serde_json::from_str(r#"{"jsonrpc":"2.0","id":7,"method":"vendor/custom","params":{}}"#)?;
    let unversioned: serde_json::Value =
        serde_json::from_str(r#"{"id":8,"method":"vendor/custom"}"#)?;
    let response: serde_json::Value =
        serde_json::from_str(r#"{"jsonrpc":"2.0","id":7,"result":{}}"#)?;
    assert!(pairable(StdioProfile::Auto, &versioned));
    assert!(pairable(StdioProfile::Auto, &unversioned));
    assert!(pairable(StdioProfile::Auto, &response));
    Ok(())
}

#[test]
fn synthetic_sessions_match_the_stdio_tap() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = [
        (
            StdioProfile::Mcp,
            include_str!("../../assets/fixtures/mcp-session.jsonl"),
        ),
        (
            StdioProfile::Acp,
            include_str!("../../assets/fixtures/acp-session.jsonl"),
        ),
    ];
    let expected_events: usize = fixtures
        .iter()
        .map(|(_, session)| session.lines().count())
        .sum();
    let mut sessions_checked = 0usize;
    let mut events_checked = 0usize;
    for (profile, session) in fixtures {
        let log = WireLog::new(None)?;
        let mut events = log.subscribe();
        let pairing = Pairing::new();
        let profiles = ProfileState::new(profile);
        let mut session_events = 0usize;
        for line in session.lines() {
            let expected: serde_json::Value = serde_json::from_str(line)?;
            let body = expected["body"].as_str().ok_or("missing stdio frame")?;
            log_line(
                &log,
                &pairing,
                &profiles,
                body,
                expected["side"] == "client",
            );
            let mut actual: serde_json::Value = serde_json::from_str(&events.try_recv()?)?;
            // Only the clock is synthetic. The tap must reproduce the IDs and directions.
            actual["t"] = expected["t"].clone();
            assert_eq!(actual, expected);
            session_events += 1;
        }
        assert!(
            session_events > 0,
            "fixture for {profile:?} must not be empty"
        );
        sessions_checked += 1;
        events_checked += session_events;
    }
    assert_eq!(sessions_checked, fixtures.len());
    assert!(expected_events > 0);
    assert_eq!(events_checked, expected_events);
    Ok(())
}

#[test]
fn discovery_requires_a_modern_mcp_request_before_latching() {
    use serde_json::json;

    let state = ProfileState::new(StdioProfile::Auto);
    let discovery = json!({
        "jsonrpc":"2.0", "id":1, "method":"server/discover",
        "params":{"_meta":{
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientCapabilities":{}
        }}
    });
    for params in [
        json!({}),
        json!({"protocolVersion":"2026-07-28"}),
        json!({"_meta":{"io.modelcontextprotocol/protocolVersion":1}}),
        json!({"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}),
        json!({"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-99-99"}}),
    ] {
        let other = json!({"jsonrpc":"2.0", "id":1, "method":"server/discover", "params":params});
        assert_eq!(state.effective(&other), (StdioProfile::Auto, false));
    }
    let params = &discovery["params"];
    for other in [
        json!({"jsonrpc":"2.0", "method":"server/discover", "params":params}),
        json!({"id":1, "method":"server/discover", "params":params}),
        json!({"jsonrpc":"2.0", "id":1, "method":"server/list", "params":params}),
    ] {
        assert_eq!(state.effective(&other), (StdioProfile::Auto, false));
    }
    assert_eq!(state.effective(&discovery), (StdioProfile::Mcp, true));
    assert_eq!(state.effective(&discovery), (StdioProfile::Mcp, false));
}

#[test]
fn profiles_detect_distinct_initialization_shapes() -> Result<(), serde_json::Error> {
    let acp = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}}"#,
    )?;
    let mcp = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
    )?;
    let codex = serde_json::from_str(
        r#"{"id":0,"method":"initialize","params":{"clientInfo":{"name":"test","version":"1"}}}"#,
    )?;
    let claude =
        serde_json::from_str(r#"{"type":"system","subtype":"init","session_id":"session-1"}"#)?;
    let claude_control = serde_json::from_str(
        r#"{"type":"control_request","request_id":"req-1","request":{"subtype":"initialize"}}"#,
    )?;
    assert_eq!(detect_profile(&acp), Some(StdioProfile::Acp));
    assert_eq!(detect_profile(&mcp), Some(StdioProfile::Mcp));
    assert_eq!(detect_profile(&codex), Some(StdioProfile::CodexAppServer));
    assert_eq!(
        detect_profile(&claude),
        Some(StdioProfile::ClaudeStreamJson)
    );
    assert_eq!(
        detect_profile(&claude_control),
        Some(StdioProfile::ClaudeStreamJson)
    );
    assert!(profile_accepts(
        StdioProfile::ClaudeStreamJson,
        &claude_control
    ));
    Ok(())
}

#[test]
fn claude_profiles_validate_current_required_payloads() -> Result<(), serde_json::Error> {
    let assistant =
        serde_json::from_str(r#"{"type":"assistant","message":{"content":[],"model":"claude"}}"#)?;
    let task_updated = serde_json::from_str(
        r#"{"type":"system","subtype":"task_updated","task_id":"task-1","patch":{"status":"completed"}}"#,
    )?;
    let result = serde_json::from_str(
        r#"{"type":"result","subtype":"success","session_id":"session-1","duration_ms":2,"duration_api_ms":1,"is_error":false,"num_turns":1}"#,
    )?;
    let rate_limit = serde_json::from_str(
        r#"{"type":"rate_limit_event","uuid":"rate-1","session_id":"session-1","rate_limit_info":{"status":"rejected"}}"#,
    )?;
    let reset = serde_json::from_str(
        r#"{"type":"conversation_reset","uuid":"reset-1","session_id":"session-1","new_conversation_id":"conversation-2"}"#,
    )?;
    let auth_status = serde_json::from_str(
        r#"{"type":"auth_status","isAuthenticating":false,"output":[],"uuid":"auth-1","session_id":"session-1"}"#,
    )?;
    let tool_progress = serde_json::from_str(
        r#"{"type":"tool_progress","tool_use_id":"tool-1","tool_name":"Read","parent_tool_use_id":null,"elapsed_time_seconds":1,"uuid":"progress-1","session_id":"session-1"}"#,
    )?;
    let tool_summary = serde_json::from_str(
        r#"{"type":"tool_use_summary","summary":"read files","preceding_tool_use_ids":["tool-1"],"uuid":"summary-1","session_id":"session-1"}"#,
    )?;
    let prompt_suggestion = serde_json::from_str(
        r#"{"type":"prompt_suggestion","suggestion":"run tests","uuid":"suggestion-1","session_id":"session-1"}"#,
    )?;
    let incomplete_rate_limit =
        serde_json::from_str(r#"{"type":"rate_limit_event","session_id":"session-1"}"#)?;
    let incomplete_reset =
        serde_json::from_str(r#"{"type":"conversation_reset","session_id":"session-1"}"#)?;
    let incomplete_result = serde_json::from_str(
        r#"{"type":"result","subtype":"success","session_id":"session-1","is_error":false}"#,
    )?;
    for message in [
        &assistant,
        &task_updated,
        &result,
        &rate_limit,
        &reset,
        &auth_status,
        &tool_progress,
        &tool_summary,
        &prompt_suggestion,
    ] {
        assert!(profile_accepts(StdioProfile::ClaudeStreamJson, message));
    }
    assert_eq!(
        detect_profile(&assistant),
        Some(StdioProfile::ClaudeStreamJson)
    );
    assert_eq!(detect_profile(&task_updated), None);
    assert!(!profile_accepts(
        StdioProfile::ClaudeStreamJson,
        &incomplete_rate_limit
    ));
    assert!(!profile_accepts(
        StdioProfile::ClaudeStreamJson,
        &incomplete_reset
    ));
    assert!(!profile_accepts(
        StdioProfile::ClaudeStreamJson,
        &incomplete_result
    ));
    Ok(())
}

#[test]
fn claude_session_events_require_both_ids_and_exclude_rpc_envelopes() {
    let event =
        serde_json::json!({"type":"stream_event", "session_id":"s", "uuid":"u", "event":{}});
    assert!(is_claude_message(&event));
    for key in ["session_id", "uuid", "event", "method", "jsonrpc"] {
        let mut invalid = event.clone();
        invalid[key] = serde_json::Value::Null;
        assert!(!is_claude_message(&invalid), "invalid {key} accepted");
    }
    assert!(!is_claude_message(
        &serde_json::json!({"type":"unknown", "session_id":"s", "uuid":"u"})
    ));
    assert!(is_claude_message(
        &serde_json::json!({"type":"transcript_mirror", "filePath":"log", "entries":[]})
    ));
}

#[test]
fn claude_empty_session_input_stays_explicitly_unpaired() -> std::io::Result<()> {
    let log = WireLog::new(None)?;
    let mut rx = log.subscribe();
    let pairing = Pairing::new();
    let profiles = ProfileState::new(StdioProfile::ClaudeStreamJson);
    log_line(
        &log,
        &pairing,
        &profiles,
        r#"{"type":"user","session_id":"","message":{"role":"user","content":"hello"},"parent_tool_use_id":null}"#,
        true,
    );
    assert!(
        pairing
            .map
            .lock()
            .map_err(|error| std::io::Error::other(error.to_string()))?
            .is_empty()
    );
    let note_raw = rx
        .try_recv()
        .map_err(|err| std::io::Error::other(err.to_string()))?;
    let note: serde_json::Value =
        serde_json::from_str(&note_raw).map_err(|err| std::io::Error::other(err.to_string()))?;
    assert_eq!(note["ev"], "note");
    assert_eq!(
        note["text"],
        "[client] Claude user message has no stable correlation; left unpaired"
    );
    let request_raw = rx
        .try_recv()
        .map_err(|err| std::io::Error::other(err.to_string()))?;
    let request: serde_json::Value =
        serde_json::from_str(&request_raw).map_err(|err| std::io::Error::other(err.to_string()))?;
    assert_eq!(request["ev"], "request");
    assert_eq!(request["method"], "CLAUDE MESSAGE");
    assert_eq!(request["path"], "claude/user");
    assert!(
        request["body"]
            .as_str()
            .is_some_and(|body| body.contains("hello"))
    );
    assert!(log.check_health().is_ok());
    Ok(())
}

#[test]
fn claude_control_responses_pair_by_nested_request_id() -> Result<(), Box<dyn std::error::Error>> {
    let log = WireLog::new(None)?;
    let mut receiver = log.subscribe();
    let pairing = Pairing::new();
    let profiles = ProfileState::new(StdioProfile::ClaudeStreamJson);
    log_line(
        &log,
        &pairing,
        &profiles,
        r#"{"type":"control_request","request_id":"req-1","request":{"subtype":"initialize"}}"#,
        false,
    );
    log_line(
        &log,
        &pairing,
        &profiles,
        r#"{"type":"control_response","response":{"request_id":"req-1","subtype":"success","response":{}}}"#,
        true,
    );
    let request: serde_json::Value = serde_json::from_str(
        &receiver
            .try_recv()
            .map_err(|error| std::io::Error::other(error.to_string()))?,
    )?;
    let response: serde_json::Value = serde_json::from_str(
        &receiver
            .try_recv()
            .map_err(|error| std::io::Error::other(error.to_string()))?,
    )?;
    assert_eq!(
        request.get("ev").and_then(serde_json::Value::as_str),
        Some("request")
    );
    assert_eq!(
        response.get("ev").and_then(serde_json::Value::as_str),
        Some("response")
    );
    assert_eq!(request.get("id"), response.get("id"));
    Ok(())
}

#[test]
fn profiles_parse_cli_ids_and_aliases() {
    assert_eq!(StdioProfile::parse("auto"), Ok(StdioProfile::Auto));
    assert_eq!(StdioProfile::parse("mcp"), Ok(StdioProfile::Mcp));
    assert_eq!(StdioProfile::parse("acp"), Ok(StdioProfile::Acp));
    assert_eq!(
        StdioProfile::parse("codex-app-server"),
        Ok(StdioProfile::CodexAppServer)
    );
    assert_eq!(
        StdioProfile::parse("claude-stream-json"),
        Ok(StdioProfile::ClaudeStreamJson)
    );
    assert!(StdioProfile::parse("jsonrpc").is_err());
}

#[test]
fn auto_profile_stays_bound_after_initialization() -> Result<(), serde_json::Error> {
    let state = ProfileState::new(StdioProfile::Auto);
    let initialize = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}}"#,
    )?;
    let codex_frame = serde_json::from_str(r#"{"id":1,"method":"thread/start"}"#)?;
    assert_eq!(state.effective(&initialize), (StdioProfile::Acp, true));
    assert_eq!(state.effective(&codex_frame), (StdioProfile::Acp, false));
    assert!(!profile_accepts(StdioProfile::Acp, &codex_frame));
    Ok(())
}

#[test]
fn malformed_initialization_does_not_latch_auto_profile() -> Result<(), serde_json::Error> {
    let state = ProfileState::new(StdioProfile::Auto);
    let malformed_codex =
        serde_json::from_str(r#"{"id":{},"method":"initialize","params":{"clientInfo":null}}"#)?;
    let valid_mcp = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
    )?;
    let codex_notification =
        serde_json::from_str(r#"{"method":"initialize","params":{"clientInfo":{"name":"test"}}}"#)?;
    let acp_notification = serde_json::from_str(
        r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}}"#,
    )?;
    let mcp_notification = serde_json::from_str(
        r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
    )?;
    let fractional_acp = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1.5,"clientCapabilities":{}}}"#,
    )?;
    let incomplete_codex = serde_json::from_str(
        r#"{"id":1,"method":"initialize","params":{"clientInfo":{"name":"test"}}}"#,
    )?;
    let incomplete_mcp = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{}}}"#,
    )?;
    assert_eq!(
        state.effective(&malformed_codex),
        (StdioProfile::Auto, false)
    );
    for notification in [&codex_notification, &acp_notification, &mcp_notification] {
        assert_eq!(state.effective(notification), (StdioProfile::Auto, false));
    }
    for malformed in [&fractional_acp, &incomplete_codex, &incomplete_mcp] {
        assert_eq!(state.effective(malformed), (StdioProfile::Auto, false));
    }
    assert_eq!(state.effective(&valid_mcp), (StdioProfile::Mcp, true));
    Ok(())
}

#[test]
fn unknown_auto_frames_do_not_mutate_pairing() -> std::io::Result<()> {
    let log = WireLog::new(None)?;
    let pairing = Pairing::new();
    let profiles = ProfileState::new(StdioProfile::Auto);
    let known = pairing.open(&log, &serde_json::json!(7), true);
    // Frames that are not JSON-RPC shaped (no method/result envelope)
    // must not open, close, or evict pairing state in auto mode.
    log_line(
        &log,
        &pairing,
        &profiles,
        r#"{"vendor":"custom","id":7}"#,
        true,
    );
    log_line(
        &log,
        &pairing,
        &profiles,
        r#"{"type":"vendor-event","id":7,"payload":{}}"#,
        false,
    );
    assert_eq!(pairing.close(&serde_json::json!(7), false), Some(known));
    Ok(())
}

#[test]
fn auto_jsonrpc_frames_pair_before_latch() -> std::io::Result<()> {
    let log = WireLog::new(None)?;
    let pairing = Pairing::new();
    let profiles = ProfileState::new(StdioProfile::Auto);
    log_line(
        &log,
        &pairing,
        &profiles,
        r#"{"jsonrpc":"2.0","id":7,"method":"vendor/custom"}"#,
        true,
    );
    // The request opened pairing state; the matching response closes it.
    log_line(
        &log,
        &pairing,
        &profiles,
        r#"{"jsonrpc":"2.0","id":7,"result":{}}"#,
        false,
    );
    assert_eq!(pairing.close(&serde_json::json!(7), false), None);
    Ok(())
}

#[test]
fn detection_requires_profile_specific_envelopes() -> Result<(), serde_json::Error> {
    let typed_noise = serde_json::from_str(r#"{"type":"system"}"#)?;
    let incomplete_control =
        serde_json::from_str(r#"{"type":"control_request","request_id":"req-1"}"#)?;
    let untyped_control =
        serde_json::from_str(r#"{"type":"control_request","request_id":"req-1","request":{}}"#)?;
    let incomplete_control_error = serde_json::from_str(
        r#"{"type":"control_response","response":{"subtype":"error","request_id":"req-1"}}"#,
    )?;
    let untyped_control_response =
        serde_json::from_str(r#"{"type":"control_response","response":{"request_id":"req-1"}}"#)?;
    let headerless_acp =
        serde_json::from_str(r#"{"id":0,"method":"initialize","params":{"protocolVersion":1}}"#)?;
    let versionless_rpc =
        serde_json::from_str(r#"{"jsonrpc":"2.0","id":0,"method":"initialize"}"#)?;
    let rpc_codex = serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"method":"thread/start"}"#)?;
    let codex_section = serde_json::from_str(r#"{"id":2,"method":"threadSection/list"}"#)?;
    let mcp_task = serde_json::from_str(r#"{"jsonrpc":"2.0","id":2,"method":"tasks/get"}"#)?;
    let mcp_extension =
        serde_json::from_str(r#"{"jsonrpc":"2.0","id":3,"method":"vendor/custom"}"#)?;
    let arbitrary_headerless = serde_json::from_str(r#"{"id":4,"method":"vendor/custom"}"#)?;
    let headerless_response = serde_json::from_str(r#"{"id":1,"result":{}}"#)?;
    let malformed_response = serde_json::from_str(r#"{"jsonrpc":"2.0","id":1}"#)?;
    assert_eq!(detect_profile(&typed_noise), None);
    assert_eq!(detect_profile(&incomplete_control), None);
    assert_eq!(detect_profile(&untyped_control), None);
    assert_eq!(detect_profile(&incomplete_control_error), None);
    assert_eq!(detect_profile(&untyped_control_response), None);
    assert_eq!(detect_profile(&headerless_acp), None);
    assert_eq!(detect_profile(&versionless_rpc), None);
    assert_eq!(detect_profile(&rpc_codex), None);
    assert_eq!(
        detect_profile(&codex_section),
        Some(StdioProfile::CodexAppServer)
    );
    assert!(profile_accepts(
        StdioProfile::CodexAppServer,
        &codex_section
    ));
    assert_eq!(detect_profile(&mcp_task), Some(StdioProfile::Mcp));
    assert!(profile_accepts(StdioProfile::Mcp, &mcp_task));
    assert_eq!(detect_profile(&mcp_extension), None);
    assert!(profile_accepts(StdioProfile::Mcp, &mcp_extension));
    assert_eq!(detect_profile(&arbitrary_headerless), None);
    assert!(profile_accepts(
        StdioProfile::CodexAppServer,
        &arbitrary_headerless
    ));
    assert!(!profile_accepts(StdioProfile::Acp, &headerless_response));
    assert!(!profile_accepts(StdioProfile::CodexAppServer, &rpc_codex));
    assert!(!profile_accepts(StdioProfile::Mcp, &malformed_response));
    Ok(())
}

#[test]
fn explicit_profile_preserves_and_notes_mismatched_frames() -> std::io::Result<()> {
    let log = WireLog::new(None)?;
    let mut receiver = log.subscribe();
    let pairing = Pairing::new();
    let profiles = ProfileState::new(StdioProfile::Acp);
    let line = r#"{"id":1,"method":"thread/start","params":{}}"#;
    log_line(&log, &pairing, &profiles, line, true);

    let note = receiver
        .try_recv()
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let event = receiver
        .try_recv()
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    assert!(note.contains("does not match selected profile acp"));
    assert!(event.contains("thread/start"));
    assert!(event.contains("JSON RPC"));
    Ok(())
}

#[test]
fn mismatched_response_does_not_consume_valid_pairing() -> std::io::Result<()> {
    let log = WireLog::new(None)?;
    let pairing = Pairing::new();
    let profiles = ProfileState::new(StdioProfile::Acp);
    log_line(
        &log,
        &pairing,
        &profiles,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}"#,
        true,
    );
    log_line(&log, &pairing, &profiles, r#"{"id":1,"result":{}}"#, false);
    assert_eq!(
        pairing
            .map
            .lock()
            .map_err(|error| std::io::Error::other(error.to_string()))?
            .len(),
        1
    );
    log_line(
        &log,
        &pairing,
        &profiles,
        r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
        false,
    );
    assert!(
        pairing
            .map
            .lock()
            .map_err(|error| std::io::Error::other(error.to_string()))?
            .is_empty()
    );
    Ok(())
}

#[test]
fn profile_contracts_declare_identity_and_framing() {
    assert_eq!(
        profile_contracts(),
        vec![
            serde_json::json!({
                "id": "auto",
                "protocol": "auto-detect",
                "framing": "newline-json-auto-detect",
                "unknown_frames": "preserve-and-note"
            }),
            serde_json::json!({
                "id": "mcp",
                "protocol": "model-context-protocol",
                "framing": "json-rpc-2.0-jsonl",
                "unknown_frames": "preserve-and-note"
            }),
            serde_json::json!({
                "id": "acp",
                "protocol": "agent-client-protocol",
                "framing": "json-rpc-2.0-jsonl",
                "unknown_frames": "preserve-and-note"
            }),
            serde_json::json!({
                "id": "codex-app-server",
                "protocol": "codex-app-server",
                "framing": "json-rpc-like-jsonl-no-version-header",
                "unknown_frames": "preserve-and-note"
            }),
            serde_json::json!({
                "id": "claude-stream-json",
                "protocol": "claude-agent-sdk-stream-json",
                "framing": "typed-message-jsonl",
                "unknown_frames": "preserve-and-note"
            }),
        ]
    );
}

async fn spawn_console(app: axum::Router) -> Result<String, String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let addr = listener.local_addr().map_err(|error| error.to_string())?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(format!("http://{addr}"))
}

fn temp_capture(name: &str) -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
    let dir = std::env::temp_dir().join(format!("wiretap-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok((dir.clone(), dir.join("capture.jsonl")))
}

#[tokio::test]
async fn stdio_console_serves_an_in_bound_log_unchanged() -> Result<(), String> {
    let payload = concat!(
        "{\"ev\":\"note\",\"seq\":1,\"t\":0,\"text\":\"one\"}\n",
        "{\"ev\":\"note\",\"seq\":2,\"t\":0,\"text\":\"two\"}\n",
    );
    let (dir, path) = temp_capture("stdio-log")?;
    std::fs::write(&path, payload).map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let url = spawn_console(console_router(
        log,
        Some(path.to_string_lossy().to_string()),
    ))
    .await?;
    let response = http_client::get(format!("{url}/__wiretap/log"))
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/x-ndjson")
    );
    let body = response.bytes().await.map_err(|error| error.to_string())?;
    assert_eq!(
        &body[..],
        payload.as_bytes(),
        "the in-bound log is served byte-for-byte"
    );
    std::fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(())
}

#[tokio::test]
async fn stdio_console_refuses_an_over_bound_log_without_serving_it() -> Result<(), String> {
    let limit = crate::contracts::MAX_RESPONSE_BYTES;
    let marker = "TAIL-MARKER-PAST-THE-BOUND";
    let (dir, path) = temp_capture("stdio-over")?;
    let mut bytes = vec![b'a'; limit + 1];
    bytes[limit + 1 - marker.len()..].copy_from_slice(marker.as_bytes());
    std::fs::write(&path, &bytes).map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let url = spawn_console(console_router(
        log,
        Some(path.to_string_lossy().to_string()),
    ))
    .await?;
    let response = http_client::get(format!("{url}/__wiretap/log"))
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(
        response.status().as_u16(),
        413,
        "an over-bound log must follow the bounded reader's refusal"
    );
    let body = response.text().await.map_err(|error| error.to_string())?;
    assert!(body.contains(&format!("{limit} byte limit")), "{body}");
    assert!(!body.contains(marker), "the log body must not be echoed");
    assert!(
        body.len() < 4096,
        "the refusal stays bounded: {} bytes",
        body.len()
    );
    std::fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn stdio_console_reports_an_unreadable_log_as_a_read_failure() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let (dir, path) = temp_capture("stdio-unreadable")?;
    std::fs::write(&path, "PRIVATE").map_err(|error| error.to_string())?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
        .map_err(|error| error.to_string())?;
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let url = spawn_console(console_router(
        log,
        Some(path.to_string_lossy().to_string()),
    ))
    .await?;
    let response = http_client::get(format!("{url}/__wiretap/log"))
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(response.status().as_u16(), 500);
    let body = response.text().await.map_err(|error| error.to_string())?;
    assert!(
        !body.contains("PRIVATE") && !body.contains("byte limit"),
        "{body}"
    );
    std::fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(())
}

#[tokio::test]
async fn stdio_console_answers_replay_with_501() -> Result<(), String> {
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let url = spawn_console(console_router(log, None)).await?;
    let response = HttpClient::new()
        .map_err(|error| error.to_string())?
        .post(format!("{url}/__wiretap/replay?id=1"))
        .header("origin", &url)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(
        response.status().as_u16(),
        501,
        "a surface with no captured requests must not fake a replay"
    );
    let body = response.text().await.map_err(|error| error.to_string())?;
    assert!(body.contains("no captured HTTP requests"), "{body}");
    Ok(())
}

/// Read one unmasked server frame; a close frame or EOF ends the socket.
async fn read_ws_text(stream: &mut tokio::net::TcpStream) -> Result<String, String> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 2];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|error| error.to_string())?;
    let opcode = header[0] & 0x0f;
    if opcode == 0x8 {
        return Err("the console closed the websocket".to_string());
    }
    if opcode != 0x1 {
        return Err(format!("expected a text frame, got opcode {opcode}"));
    }
    let len = match header[1] & 0x7f {
        126 => {
            let mut extended = [0u8; 2];
            stream
                .read_exact(&mut extended)
                .await
                .map_err(|error| error.to_string())?;
            usize::from(u16::from_be_bytes(extended))
        }
        127 => return Err("unexpected 64-bit frame length".to_string()),
        short => usize::from(short),
    };
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|error| error.to_string())?;
    String::from_utf8(payload).map_err(|error| error.to_string())
}

/// The tap starts a console by default, and its feed carries live messages.
#[tokio::test]
async fn stdio_console_refuses_a_foreign_website() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!("wiretap-tap-site-{}", std::process::id()));
    std::fs::write(&path, "PRIVATE\n")?;
    let log = Arc::new(WireLog::new(None)?);
    let url = spawn_console(console_router(log, path.to_str().map(str::to_string))).await?;
    let own = url.trim_start_matches("http://");
    let client = HttpClient::new()?;
    let mut answers = Vec::new();
    for (host, origin) in [
        (own, Some(url.as_str())),
        (own, Some("https://attacker.example")),
        (own, None),
        ("attacker.example", Some("http://attacker.example")),
    ] {
        let mut request = client
            .get(format!("{url}/__wiretap/ws"))
            .header("host", host)
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13");
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        answers.push(request.send().await?.status().as_u16());
    }
    let rebound = client
        .get(format!("{url}/__wiretap/log"))
        .header("host", "attacker.example");
    let rebound = rebound.send().await?;
    let status = rebound.status().as_u16();
    let body = rebound.text().await?;
    std::fs::remove_file(path)?;
    assert_eq!(answers, [101, 403, 403, 403]);
    assert!(
        status == 403 && !body.contains("PRIVATE"),
        "{status} {body}"
    );
    Ok(())
}

#[tokio::test]
async fn stdio_console_ws_keeps_delivering_after_a_broadcast_burst() -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let url = spawn_console(console_router(log.clone(), None)).await?;
    let addr = url.trim_start_matches("http://").to_string();
    let mut stream = tokio::net::TcpStream::connect(&addr)
        .await
        .map_err(|error| error.to_string())?;
    let handshake = format!(
        "GET /__wiretap/ws HTTP/1.1\r\nHost: {addr}\r\nOrigin: {url}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream
        .write_all(handshake.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    const MAX_HANDSHAKE_BYTES: usize = 8192;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    for _ in 0..MAX_HANDSHAKE_BYTES {
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|error| error.to_string())?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !head.ends_with(b"\r\n\r\n") {
        return Err("websocket handshake response never terminated".to_string());
    }
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"),
        "the console websocket did not upgrade: {}",
        String::from_utf8_lossy(&head)
    );

    // Wait for ws_feed to subscribe before emitting the burst so its broadcast
    // receiver actually lags rather than subscribing after the burst.
    let (ready_tx, mut ready_rx) =
        tokio::sync::oneshot::channel::<Result<(tokio::net::TcpStream, String), String>>();
    let ready_task = tokio::spawn(async move {
        let outcome = read_ws_text(&mut stream).await.map(|frame| (stream, frame));
        let _ = ready_tx.send(outcome);
    });
    const MAX_READY_PROBES: usize = 250;
    let mut ready_stream = None;
    for probe in 0..MAX_READY_PROBES {
        log.emit(&WireEvent::Note {
            seq: u64::try_from(probe).map_err(|error| error.to_string())?,
            t: 0,
            text: format!("ws-ready-{probe}"),
        });
        if let Ok(received) =
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut ready_rx).await
        {
            let (stream_back, frame) = received.map_err(|error| error.to_string())??;
            assert!(frame.contains("ws-ready-"), "{frame}");
            ready_stream = Some(stream_back);
            break;
        }
    }
    let Some(mut stream) = ready_stream else {
        ready_task.abort();
        let _ = ready_task.await;
        return Err("console websocket did not subscribe within ready probes".to_string());
    };
    ready_task.await.map_err(|error| error.to_string())?;

    // A burst far past the broadcast capacity, read by nobody: the feed's
    // receiver lags. Lag must not close the socket, as it used to here.
    const BURST_EVENTS: u64 = 4096;
    let padding = "x".repeat(2048);
    for seq in 0..BURST_EVENTS {
        log.emit(&WireEvent::Note {
            seq: seq + 10_000,
            t: 0,
            text: format!("burst-{seq}-{padding}"),
        });
    }

    // Emit post-burst markers driven by reader progress instead of sleeping.
    let step = Arc::new(tokio::sync::Notify::new());
    let done = Arc::new(tokio::sync::Notify::new());
    let emitter_log = log.clone();
    let emitter_step = step.clone();
    let emitter_done = done.clone();
    let emitter = tokio::spawn(async move {
        const MAX_AFTER_BURST: u64 = 16;
        for offset in 0..MAX_AFTER_BURST {
            let seq = 1_000_000 + offset;
            emitter_log.emit(&WireEvent::Note {
                seq,
                t: 0,
                text: format!("after-burst-{seq}"),
            });
            tokio::select! {
                biased;
                _ = emitter_done.notified() => break,
                _ = emitter_step.notified() => {}
            }
        }
    });

    const MAX_READ_FRAMES: usize = 8192;
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        for _ in 0..MAX_READ_FRAMES {
            let frame = read_ws_text(&mut stream).await?;
            if frame.contains("after-burst-") {
                return Ok::<String, String>(frame);
            }
            step.notify_one();
        }
        Err("no event arrived after the burst within 8192 frames".to_string())
    })
    .await;
    done.notify_one();
    emitter.await.map_err(|error| error.to_string())?;
    let frame = outcome.map_err(|error| error.to_string())??;
    assert!(frame.contains("after-burst-"), "{frame}");
    Ok(())
}

#[tokio::test]
async fn bounded_line_stdio_policy() -> std::io::Result<()> {
    let mut reader = BufReader::new("{\"id\":1}\n".as_bytes());
    let line = match read_bounded_line(&mut reader, 64).await? {
        Some(InputLine::Line(line)) => line,
        _ => {
            return Err(std::io::Error::other("short frame must arrive as a line"));
        }
    };
    assert_eq!(line, "{\"id\":1}");
    let payload = "y".repeat(24);
    let input = format!("{payload}\n{{\"id\":2}}\n");
    let mut reader = BufReader::with_capacity(8, input.as_bytes());
    let Some(InputLine::Oversized(prefix)) = read_bounded_line(&mut reader, 8).await? else {
        return Err(std::io::Error::other(
            "over-cap frame must keep the stdio prefix policy",
        ));
    };
    assert_eq!(prefix, b"yyyyyyyy");
    let mut forwarded = Vec::new();
    stream_remainder(&mut reader, &mut forwarded, &prefix).await?;
    assert_eq!(forwarded, format!("{payload}\n").as_bytes());
    match read_bounded_line(&mut reader, 64).await? {
        Some(InputLine::Line(line)) if line.contains("\"id\":2") => Ok(()),
        _ => Err(std::io::Error::other(
            "reader must recover at the next newline",
        )),
    }
}
