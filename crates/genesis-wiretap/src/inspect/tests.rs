use super::{Capture, Reader, RpcInfo, Source, WireEvent, tshark};
use serde_json::{Value, json};
use std::io::{self, Write};

fn message() -> io::Result<(WireEvent, WireEvent)> {
    let (request, response) = include_str!("../../assets/fixtures/opencode-message.jsonl")
        .split_once('\n')
        .ok_or_else(|| io::Error::other("missing fixture event"))?;
    Ok((
        serde_json::from_str(request)?,
        serde_json::from_str(response)?,
    ))
}

#[test]
fn next_call_uses_request_position_for_interleaved_responses() -> io::Result<()> {
    let (request, response) = message()?;
    let mut capture = Capture::default();
    let mut concurrent = request.clone();
    if let WireEvent::Request { path, id, .. } = &mut concurrent {
        *id = 99;
        *path = "/session/ses_other/message".into();
    }
    capture.add(request)?;
    capture.add(concurrent)?;
    capture.add(response)?;
    assert_eq!(capture.next_call(2), Some(1));
    assert_eq!(capture.next_call(1), Some(0));
    assert_eq!(capture.routes.first().map(|r| r.unanswered), Some(1));
    Ok(())
}

#[test]
fn conversations_bind_to_session_paths_not_query_values_or_restarted_ids() -> io::Result<()> {
    let (request, response) = message()?;
    let mut capture = Capture::default();
    for (seq_no, target) in [
        (0, "/session/ses_A/message"),
        (1, "/session/ses_B/message?fake=/ses_A"),
        (2, "/api/session/ses_A"),
        (0, "/session/ses_A/message"),
    ] {
        let mut event = request.clone();
        if let WireEvent::Request { path, seq, .. } = &mut event {
            *seq = seq_no;
            *path = target.to_owned();
        }
        capture.add(event)?;
        capture.add(response.clone())?;
    }
    assert!(capture.ambiguous_runs);
    assert_eq!(capture.conversation(5), Some(&[0, 1, 4, 5][..]));
    assert_eq!(capture.conversation(2), Some(&[2, 3][..]));
    assert_eq!(capture.conversation(7), Some(&[6, 7][..]));
    assert_eq!(capture.related(5).count(), 2);
    Ok(())
}

#[test]
fn delayed_first_sequence_does_not_split_concurrent_requests() -> io::Result<()> {
    let (request, response) = message()?;
    let mut early = request.clone();
    if let WireEvent::Request { id, seq, .. } = &mut early {
        *id = 10;
        *seq = 0;
    }
    let mut capture = Capture::default();
    capture.add(request)?;
    capture.add(early)?;
    capture.add(response)?;
    assert_eq!(capture.orphan_responses, 0);
    assert_eq!(capture.related(0).count(), 2);
    assert_eq!(capture.related(1).count(), 1);
    Ok(())
}

#[test]
fn first_response_of_new_run_does_not_answer_an_old_request() -> io::Result<()> {
    let (request, mut failure) = message()?;
    if let WireEvent::Response { seq, status, .. } = &mut failure {
        *seq = 0;
        *status = 502;
    }
    let mut capture = Capture::default();
    capture.add(request)?;
    capture.add(failure)?;
    assert_eq!(capture.orphan_responses, 1);
    assert_eq!(capture.related(0).count(), 1);
    assert_eq!(capture.routes.first().map(|r| r.unanswered), Some(1));
    Ok(())
}

fn call(seq: u64, id: u64, marker: &str, path: &str, params: Value) -> WireEvent {
    let mut body = json!({"jsonrpc":"2.0", "method":path, "params":params});
    if !marker.ends_with("NOTIFY") {
        body["id"] = json!(id);
    }
    WireEvent::Request {
        seq,
        id,
        t: 0,
        method: marker.into(),
        path: path.into(),
        headers: Default::default(),
        raw_headers: None,
        http_version: None,
        body_base64: None,
        body: Some(body.to_string()),
        side: "client".into(),
    }
}

fn reply(seq: u64, id: u64, mut body: Value) -> WireEvent {
    body["jsonrpc"] = json!("2.0");
    body["id"] = json!(id);
    WireEvent::Response {
        seq,
        id,
        t: 0,
        side: "server".into(),
        headers: Default::default(),
        raw_headers: None,
        http_version: None,
        body_base64: None,
        status: if body.get("error").is_some() {
            500
        } else {
            200
        },
        body: Some(body.to_string()),
        ms: 0.0,
        streamed: false,
    }
}

fn info(capture: &Capture, index: usize) -> io::Result<&RpcInfo> {
    capture
        .rpc(index)
        .ok_or_else(|| io::Error::other(format!("missing RPC at {index}")))
}

#[test]
fn notifications_are_observations_not_unanswered_calls() -> io::Result<()> {
    let mut capture = Capture::default();
    for marker in [
        "ACP NOTIFY",
        "MCP NOTIFY",
        "JSON NOTIFY",
        "CODEX NOTIFY",
        "NOTIFY",
    ] {
        capture.add(call(1, 7, marker, "session/cancel", json!({})))?;
        let route = capture
            .routes
            .last()
            .ok_or_else(|| io::Error::other("missing notification"))?;
        assert_eq!((route.calls, route.unanswered), (1, 0), "{marker}");
    }
    assert!(info(&capture, 0)?.notification);
    assert!(info(&capture, 0)?.summary.contains("cancel"));
    assert!(info(&capture, 1)?.notification);
    assert!(capture.rpc(2).is_none());
    assert!(capture.rpc(3).is_none());
    capture.add(reply(2, 7, json!({"result":{}})))?;
    assert!(capture.rpc(5).is_none());
    assert_eq!(capture.orphan_responses, 1);
    capture.add(call(3, 8, "MCP RPC", "ping", json!({})))?;
    assert_eq!(capture.routes.last().map(|r| r.unanswered), Some(1));
    Ok(())
}

#[test]
fn mcp_tool_results_are_not_transport_statuses() -> io::Result<()> {
    for (payload, outcome, failed) in [
        (
            json!({"result":{"isError":true,"content":[{"text":"PRIVATE"}]}}),
            "isError",
            true,
        ),
        (
            json!({"result":{"resultType":"input_required","inputRequests":["PRIVATE"]}}),
            "input_required",
            false,
        ),
        (
            json!({"error":{"code":-32602,"message":"PRIVATE"}}),
            "RPC error -32602",
            true,
        ),
        (
            json!({"result":{"isError":false,"content":[]}}),
            "ok",
            false,
        ),
    ] {
        let mut capture = Capture::default();
        capture.add(call(
            0,
            5,
            "MCP RPC",
            "tools/call",
            json!({"name":"find_files","arguments":{"token":"PRIVATE"}}),
        ))?;
        capture.add(call(1, 6, "MCP RPC", "tools/list", json!({})))?;
        capture.add(reply(
            2,
            6,
            json!({"result":{"tools":[{"name":"PRIVATE"},{}]}}),
        ))?;
        capture.add(reply(3, 5, payload))?;
        assert_eq!(info(&capture, 2)?.summary, "2 tools");
        for index in [0, 3] {
            let rpc = info(&capture, index)?;
            assert_eq!((rpc.protocol, rpc.method.as_str()), ("MCP", "tools/call"));
            assert_eq!((rpc.failed, rpc.notification), (failed, false));
            assert!(rpc.summary.contains("find_files") && rpc.summary.contains(outcome));
            assert!(!rpc.summary.contains("PRIVATE"));
            assert!(!rpc.summary.contains("HTTP") && !rpc.summary.contains("0 ms"));
        }
        assert_eq!(capture.related(3).count(), 2);
        assert!(capture.routes.iter().all(|r| r.unanswered == 0));
    }
    Ok(())
}

#[test]
fn initialize_distinguishes_requested_and_negotiated_versions() -> io::Result<()> {
    for (marker, requested, negotiated, expected) in [
        (
            "MCP RPC",
            json!("2025-06-18"),
            json!("2025-11-25"),
            "requested 2025-06-18 · negotiated 2025-11-25",
        ),
        ("ACP RPC", json!(2), json!(1), "requested 2 · negotiated 1"),
    ] {
        let mut capture = Capture::default();
        capture.add(call(
            0,
            1,
            marker,
            "initialize",
            json!({"protocolVersion":requested}),
        ))?;
        capture.add(reply(
            1,
            1,
            json!({"result":{"protocolVersion":negotiated}}),
        ))?;
        assert_eq!(info(&capture, 1)?.summary, expected);
    }
    Ok(())
}

#[test]
fn discover_reports_advertised_versions_not_a_negotiated_session() -> io::Result<()> {
    for (versions, expected) in [
        (json!(["2026-07-28"]), "supports 2026-07-28"),
        (
            json!(["2026-07-28", "2025-11-25"]),
            "supports 2026-07-28, 2025-11-25",
        ),
        (
            json!(["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"]),
            "supports 2026-07-28, 2025-11-25, 2025-06-18 (+1)",
        ),
        (
            json!(["2026-07-28", "PRIVATE"]),
            "supported versions unknown",
        ),
        (json!([]), "supported versions unknown"),
        (json!(null), "supported versions unknown"),
    ] {
        let mut capture = Capture::default();
        capture.add(call(
            0,
            1,
            "MCP RPC",
            "server/discover",
            json!({
                "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}
            }),
        ))?;
        capture.add(reply(
            1,
            1,
            json!({"result":{"resultType":"complete", "supportedVersions":versions}}),
        ))?;
        assert_eq!(
            info(&capture, 0)?.summary,
            format!("request 2026-07-28 · {expected}")
        );
    }
    Ok(())
}

#[test]
fn acp_session_binds_the_opening_request_and_interleaved_updates_in_order() -> io::Result<()> {
    let mut capture = Capture::default();
    let session = json!({"sessionId":"ses_A"});
    capture.add(call(0, 8, "ACP RPC", "session/new", json!({})))?;
    capture.add(call(1, 9, "ACP NOTIFY", "session/update", json!({
        "sessionId":"ses_A", "update":{"sessionUpdate":"agent_message_chunk","content":{"text":"PRIVATE"}}
    })))?;
    capture.add(reply(2, 8, json!({"result":session})))?;
    capture.add(call(
        3,
        10,
        "ACP RPC",
        "session/prompt",
        json!({"sessionId":"ses_A","prompt":["PRIVATE"]}),
    ))?;
    capture.add(call(
        4,
        11,
        "ACP RPC",
        "session/request_permission",
        json!({"sessionId":"ses_A","toolCall":{"title":"PRIVATE"}}),
    ))?;
    assert!(info(&capture, 4)?.summary.contains("permission"));
    capture.add(reply(
        5,
        11,
        json!({"result":{"outcome":{"outcome":"selected","optionId":"PRIVATE"}}}),
    ))?;
    capture.add(call(6, 12, "ACP NOTIFY", "session/cancel", session))?;
    capture.add(reply(7, 10, json!({"result":{"stopReason":"cancelled"}})))?;
    assert!(info(&capture, 1)?.summary.contains("agent_message_chunk"));
    assert!(info(&capture, 5)?.summary.contains("selected"));
    assert!(info(&capture, 7)?.summary.contains("cancelled"));
    for i in 0..8 {
        assert_eq!(capture.conversation(i), Some(&[0, 1, 2, 3, 4, 5, 6, 7][..]));
        let rpc = info(&capture, i)?;
        assert_eq!(rpc.protocol, "ACP");
        assert!(!rpc.failed && !rpc.summary.contains("PRIVATE") && !rpc.summary.contains("ses_A"));
    }
    assert_eq!(capture.related(0).count(), 2);
    assert_eq!(capture.related(1).count(), 1);
    Ok(())
}

#[test]
fn acp_sessions_never_coalesce_with_http_other_profiles_or_restarted_runs() -> io::Result<()> {
    let mut capture = Capture::default();
    let session = json!({"sessionId":"ses_A"});
    for (seq, marker, path) in [
        (0, "ACP RPC", "session/prompt"),
        (1, "GET", "/session/ses_A/message"),
        (2, "MCP RPC", "/session/ses_A/message"),
        (3, "JSON RPC", "session/prompt"),
        (4, "ACP NOTIFY", "session/cancel"),
        (0, "ACP RPC", "session/prompt"),
    ] {
        capture.add(call(seq, seq, marker, path, session.clone()))?;
    }
    assert_eq!(capture.conversation(0), Some(&[0, 4][..]));
    assert!(capture.rpc(1).is_none());
    assert_eq!(capture.conversation(1), Some(&[1][..]));
    assert_eq!(capture.conversation(2), Some(&[2][..]));
    assert_eq!(capture.conversation(3), Some(&[3][..]));
    assert_eq!(capture.conversation(5), Some(&[5][..]));
    for id in [
        json!(false),
        json!(""),
        json!(" "),
        json!("ses/a"),
        json!("x".repeat(129)),
    ] {
        for seq in 1..=2 {
            let index = capture.events.len();
            capture.add(call(
                seq,
                seq,
                "ACP NOTIFY",
                "session/update",
                json!({"sessionId":id}),
            ))?;
            assert_eq!(capture.conversation(index), Some(&[index][..]));
        }
    }
    Ok(())
}

#[test]
fn only_valid_acp_session_creation_results_bind_the_exchange() -> io::Result<()> {
    let mut capture = Capture::default();
    let id = "a".repeat(128);
    let params = json!({"sessionId":id});
    capture.add(call(0, 1, "ACP RPC", "session/new", params.clone()))?;
    capture.add(reply(1, 1, json!({"error":{"code":-32000,"data":params}})))?;
    capture.add(call(2, 2, "ACP RPC", "session/new", json!({})))?;
    capture.add(reply(3, 2, json!({"result":params})))?;
    capture.add(call(4, 3, "ACP RPC", "session/request_permission", params))?;
    capture.add(reply(
        5,
        3,
        json!({"result":{"outcome":{"outcome":"cancelled"}}}),
    ))?;
    assert_eq!(capture.conversation(0), Some(&[0, 1][..]));
    assert!(info(&capture, 1)?.failed);
    assert_eq!(capture.conversation(3), Some(&[2, 3, 4, 5][..]));
    assert_eq!(info(&capture, 4)?.summary, "permission cancelled");
    Ok(())
}

#[test]
fn rpc_preview_and_name_limits_do_not_accept_partial_values() -> io::Result<()> {
    let name = "x".repeat(64);
    let mut capture = Capture::default();
    capture.add(call(0, 1, "MCP RPC", "tools/call", json!({"name":name})))?;
    capture.add(call(
        1,
        2,
        "MCP RPC",
        "tools/call",
        json!({"name":format!("{name}x")}),
    ))?;
    for (id, width) in [(1, super::MAX_PREVIEW), (2, super::MAX_PREVIEW + 1)] {
        let mut response = reply(2, id, json!({"result":{"isError":true}}));
        if let WireEvent::Response {
            body: Some(text), ..
        } = &mut response
        {
            text.push_str(&" ".repeat(width.saturating_sub(text.len())));
            assert_eq!(text.len(), width);
        }
        capture.add(response)?;
    }
    let complete = info(&capture, 2)?;
    assert!(complete.summary.starts_with(&name) && complete.failed);
    let oversized = info(&capture, 3)?;
    assert_eq!(oversized.summary, "tool unknown · outcome unknown");
    assert!(!oversized.failed);
    Ok(())
}

#[test]
fn rpc_orphans_and_incomplete_results_do_not_imply_success() -> io::Result<()> {
    let mut capture = Capture::default();
    capture.add(reply(0, 3, json!({"error":{"code":-1}})))?;
    assert!(capture.rpc(0).is_none());
    assert!(capture.rpc(usize::MAX).is_none());
    for preview in [
        None,
        Some(format!(
            r#"{{"result":{{"isError":true{}"#,
            crate::log::truncation_marker(5000)
        )),
        Some(r#"{"result":{},"error":{"code":-1}}"#.into()),
        Some(r#"{"result":{"isError":"true"}}"#.into()),
        Some(r#"{"result":{"isError":false,"content":"invalid"}}"#.into()),
        Some(r#"{"result":{"isError":false}}"#.into()),
    ] {
        let index = capture.events.len();
        capture.add(call(
            1,
            3,
            "MCP RPC",
            "tools/call",
            json!({"name":"PRIVATE\ntext"}),
        ))?;
        let mut response = reply(2, 3, json!({}));
        if let WireEvent::Response { body, .. } = &mut response {
            *body = preview;
        }
        capture.add(response)?;
        let rpc = info(&capture, index)?;
        assert_eq!(rpc.summary, "tool unknown · outcome unknown");
        assert!(!rpc.failed);
    }
    Ok(())
}

#[test]
fn tshark_rejects_orphans_and_nonfinite_times_without_inventing_frames() {
    for text in [
        "1\t\t\t200\t7\t0.1\t1.2",
        "1\tGET\t/x\t\t\t\tNaN",
        "",
        "1\tGET\t/x\t200\t1\t1\t1.2",
    ] {
        let mut capture = Capture::default();
        assert!(tshark::import(text, &mut capture).is_err());
        assert!(capture.events.is_empty());
    }
}

/// The TUI and `api` share this reader. A complete bad line stops both.
#[test]
fn reader_policy_is_bounded() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("wiretap-inspect-read-{}", std::process::id()));
    let refresh = |live| {
        let mut capture = Capture::default();
        Reader::new(Source::Log(path.to_string_lossy().into_owned())).refresh(&mut capture, live)
    };
    let note = r#"{"ev":"note","seq":1,"t":0,"text":""}"#;
    std::fs::write(&path, format!("{note}\n{{\"ev\":\"note\"\n{note}\n"))?;
    let malformed = [refresh(false), refresh(true)];
    std::fs::File::create(&path)?.set_len(32 * 1024 * 1024 + 1)?;
    let oversized = refresh(true);
    std::fs::remove_file(&path)?;
    for result in malformed {
        assert!(result.is_err_and(|error| error.to_string().contains("on line 2 (")));
    }
    assert!(oversized.is_err_and(|error| error.to_string().contains("at most 32 MiB")));
    Ok(())
}

#[test]
fn tail_retries_partial_record_and_follows_atomic_replacement() -> io::Result<()> {
    let root = std::env::temp_dir().join(format!("wiretap-inspect-{}", std::process::id()));
    std::fs::create_dir(&root)?;
    let path = root.join("live.jsonl");
    let new = root.join("next.jsonl");
    let mut capture = Capture::default();
    let mut reader = Reader::new(Source::Log(path.to_string_lossy().into_owned()));
    let text = include_str!("../../assets/fixtures/opencode-message.jsonl");
    let (partial, rest) = text.split_at(33);
    std::fs::write(&path, partial)?;
    assert!(!reader.refresh(&mut capture, true)?);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(rest.as_bytes())?;
    assert!(reader.refresh(&mut capture, true)?);
    assert_eq!(capture.events.len(), 2);
    assert!(!reader.refresh(&mut capture, true)?);
    std::fs::write(&new, text.replace("/message", "/changed"))?;
    std::fs::rename(new, &path)?;
    assert!(!reader.replaced);
    assert!(reader.refresh(&mut capture, true)?);
    assert!(reader.replaced);
    assert_eq!(capture.events.len(), 2);
    assert_eq!(
        capture.routes.first().map(|r| r.path.as_str()),
        Some("/session/{sessionID}/changed")
    );
    // An intercept preview can exceed the proxy's 64 KiB shape budget.
    let (request, mut response) = message()?;
    if let WireEvent::Response { body, .. } = &mut response {
        *body = Some("x".repeat(crate::log::BODY_CAPTURE_LIMIT));
    }
    let mut large = std::fs::File::create(&path)?;
    writeln!(large, "{}", serde_json::to_string(&request)?)?;
    writeln!(large, "{}", serde_json::to_string(&response)?)?;
    drop(large);
    let mut report = Vec::new();
    super::write_api(
        Source::Log(path.to_string_lossy().into_owned()),
        &mut report,
    )?;
    let inventory: serde_json::Value = serde_json::from_slice(&report)?;
    assert_eq!(
        inventory["routes"][0]["response_fields"],
        serde_json::json!(["$:oversized"])
    );
    assert_eq!(inventory["routes"][0]["statuses"], serde_json::json!([200]));
    std::fs::remove_file(path)?;
    std::fs::remove_dir(root)
}

#[test]
fn capture_indexes_graphql_grpc_h2_and_ws_frames_and_flags_protocol_issues() -> io::Result<()> {
    use base64::Engine as _;
    use std::collections::BTreeMap;

    let mut capture = Capture::default();

    // 0, 1: GraphQL mutation over HTTP/2 returning HTTP 200 with GraphQL errors.
    let mut gql_headers = BTreeMap::new();
    gql_headers.insert("content-type".into(), "application/json".into());
    capture.add(WireEvent::Request {
        seq: 0,
        t: 0,
        id: 100,
        method: "POST".into(),
        path: "/graphql".into(),
        headers: gql_headers.clone(),
        raw_headers: None,
        http_version: Some("HTTP/2.0".into()),
        body_base64: None,
        body: Some(
            json!({
                "operationName": "CreateOrder",
                "query": "mutation CreateOrder($secret: String!) { createOrder(secret: $secret) { id } }",
                "variables": { "secret": "NEVER_IN_SUMMARY" }
            })
            .to_string(),
        ),
        side: "upstream".into(),
    })?;
    capture.add(WireEvent::Response {
        seq: 1,
        t: 5,
        id: 100,
        side: "upstream".into(),
        status: 200,
        headers: gql_headers,
        raw_headers: None,
        http_version: Some("HTTP/2.0".into()),
        body_base64: None,
        body: Some(
            json!({
                "data": null,
                "errors": [{ "message": "denied", "path": ["createOrder"], "extensions": { "code": "FORBIDDEN" } }]
            })
            .to_string(),
        ),
        ms: 5.0,
        streamed: false,
    })?;
    let gql = capture
        .graphql(1)
        .ok_or_else(|| io::Error::other("missing GraphQL info"))?;
    assert!(gql.has_errors());
    assert!(capture.exchange_issue(0));
    assert!(capture.exchange_issue(1));
    assert!(capture.is_http2(0));
    assert!(!gql.summary().contains("NEVER_IN_SUMMARY"));

    // 2, 3: gRPC HTTP/2 call with body_base64 and HTTP 200 + grpc-status: 7.
    let proto_req = [0x00u8, 0x00, 0x00, 0x00, 0x02, 0x08, 0x2a];
    let proto_b64 = base64::engine::general_purpose::STANDARD.encode(proto_req);
    let mut grpc_req_h = BTreeMap::new();
    grpc_req_h.insert("content-type".into(), "application/grpc+proto".into());
    let mut grpc_resp_h = BTreeMap::new();
    grpc_resp_h.insert("content-type".into(), "application/grpc+proto".into());
    grpc_resp_h.insert("grpc-status".into(), "7".into());
    grpc_resp_h.insert("grpc-message".into(), "denied".into());
    capture.add(WireEvent::Request {
        seq: 2,
        t: 10,
        id: 101,
        method: "POST".into(),
        path: "/acme.Users/GetUser".into(),
        headers: grpc_req_h,
        raw_headers: None,
        http_version: Some("HTTP/2.0".into()),
        body_base64: Some(proto_b64),
        body: None,
        side: "upstream".into(),
    })?;
    capture.add(WireEvent::Response {
        seq: 3,
        t: 12,
        id: 101,
        side: "upstream".into(),
        status: 200,
        headers: grpc_resp_h,
        raw_headers: None,
        http_version: Some("HTTP/2.0".into()),
        body_base64: None,
        body: None,
        ms: 2.0,
        streamed: false,
    })?;
    let grpc_info = capture
        .grpc(3)
        .ok_or_else(|| io::Error::other("missing gRPC info"))?;
    assert!(grpc_info.has_error());
    assert!(capture.exchange_issue(2));
    assert!(capture.exchange_issue(3));
    assert_eq!(grpc_info.request_frames.len(), 1);
    assert_eq!(
        grpc_info.request_frames[0].fields[0].value,
        super::ProtoValue::Varint(42)
    );

    // 4, 5, 6: WebSocket upgrade + correlated frame + repeated seq 0 run marker.
    capture.add(WireEvent::Request {
        seq: 4,
        t: 20,
        id: 102,
        method: "GET".into(),
        path: "/ws".into(),
        headers: BTreeMap::new(),
        raw_headers: None,
        http_version: None,
        body_base64: None,
        body: None,
        side: "upstream".into(),
    })?;
    capture.add(WireEvent::Response {
        seq: 5,
        t: 21,
        id: 102,
        side: "upstream".into(),
        status: 101,
        headers: BTreeMap::new(),
        raw_headers: None,
        http_version: None,
        body_base64: None,
        body: None,
        ms: 1.0,
        streamed: true,
    })?;
    capture.add(WireEvent::WsFrame {
        seq: 6,
        t: 22,
        id: 102,
        frame_index: 0,
        side: "client".into(),
        opcode: "text".into(),
        masked: true,
        len: 5,
        body: Some("hello".into()),
        close_code: None,
    })?;
    assert_eq!(capture.ws_frames(4), 1);
    assert!(capture.is_ws_exchange(4));
    assert!(!capture.ambiguous_runs);

    capture.add(WireEvent::WsFrame {
        seq: 0,
        t: 0,
        id: 999,
        frame_index: 0,
        side: "server".into(),
        opcode: "binary".into(),
        masked: false,
        len: 2,
        body: None,
        close_code: None,
    })?;
    assert!(capture.ambiguous_runs);
    Ok(())
}
