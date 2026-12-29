use super::*;
use std::ffi::OsStr;

#[cfg(not(feature = "tui"))]
#[test]
fn tui_mode_explains_missing_feature_when_disabled() -> Result<(), String> {
    let error = inspect(Flags::parse(&[])?, true)
        .err()
        .ok_or_else(|| "tui must fail without tui feature".to_string())?;
    assert_eq!(
        error,
        "tui mode requires building with --features tui; use `console`, `workbench`, or `tail` instead"
    );
    Ok(())
}

#[test]
fn sanitize_terminal_text_neutralizes_controls_c1_and_bidi_overrides() {
    let input =
        "ok\x1b[31mred\x07\r\nforged\u{0080}\u{009b}2J\u{009f}\u{202e}rtl\u{2066}iso\u{2069}café";
    let clean = sanitize_terminal_text(input);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\r'));
    assert!(!clean.contains('\n'));
    assert!(!clean.contains('\x07'));
    assert!(!clean.chars().any(is_unsafe_terminal_char));
    assert!(clean.contains("ok"));
    assert!(clean.contains("café"));
    assert_eq!(
        sanitize_terminal_text("GET /v1/café?ok=1"),
        "GET /v1/café?ok=1"
    );
}

#[test]
fn tail_rendering_respects_no_color_sanitizes_fields_and_counts_bad_lines() -> Result<(), String> {
    assert!(!color_enabled_for(None, false));
    assert!(color_enabled_for(None, true));
    assert!(color_enabled_for(Some(OsStr::new("")), true));
    assert!(!color_enabled_for(Some(OsStr::new("1")), true));

    let events = [
        WireEvent::Request {
            seq: 1,
            t: 0,
            id: 1,
            method: "GET\x1b[31m".to_string(),
            path: "/p\nforged\u{202e}".to_string(),
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "client".to_string(),
        },
        WireEvent::Response {
            seq: 2,
            t: 1,
            id: 1,
            side: "server".to_string(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some("hi\x1b]0;title\x07\u{009b}31m".to_string()),
            ms: 1.5,
            streamed: false,
        },
        WireEvent::Verdict {
            seq: 3,
            t: 2,
            id: 1,
            outcome: "diverged\x1b[1m".to_string(),
            reasons: vec!["bad\nline\u{2066}".to_string()],
        },
        WireEvent::Note {
            seq: 4,
            t: 3,
            text: "note\x1b[2J\r\nfake".to_string(),
        },
    ];

    for event in &events {
        let plain = format_tail_event(event, false);
        assert!(
            !plain.contains('\x1b'),
            "plain output emitted ANSI: {plain:?}"
        );
        assert!(!plain.contains('\n'), "output forged newline: {plain:?}");
        assert!(!plain.chars().any(is_unsafe_terminal_char), "{plain:?}");

        let colored = format_tail_event(event, true);
        assert!(colored.contains('\x1b'), "colored output omitted ANSI");
        assert!(
            !colored.contains('\n'),
            "colored output forged newline: {colored:?}"
        );
    }

    let lines = vec![
        serde_json::to_string(&events[0]).map_err(|error| error.to_string())?,
        "{not valid json".to_string(),
        serde_json::to_string(&events[3]).map_err(|error| error.to_string())?,
        "{\"ev\":".to_string(),
    ];
    let (rendered, skipped) = render_tail_pass(&lines, false);
    assert_eq!(rendered.len(), 2);
    assert_eq!(skipped, 2);
    assert!(!rendered[0].contains('\x1b'));
    assert!(!rendered[1].contains('\x1b'));
    Ok(())
}

#[tokio::test]
async fn tail_filter_validates_strictly_before_opening_log() -> Result<(), String> {
    let flags = Flags::parse(&[
        "--log".to_string(),
        "/nonexistent/wiretap-tail-should-not-open.jsonl".to_string(),
        "--filter".to_string(),
        "ms>abc".to_string(),
    ])?;
    let error = run_tail(flags)
        .await
        .err()
        .ok_or_else(|| "invalid --filter must fail".to_string())?;
    assert!(error.contains("invalid ms value"), "{error}");
    Ok(())
}

#[test]
fn tail_filter_evaluates_structured_queries_with_request_context() -> Result<(), String> {
    let events = [
        WireEvent::Request {
            seq: 1,
            t: 0,
            id: 10,
            method: "POST".to_string(),
            path: "/api/orders".to_string(),
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some("{}".to_string()),
            side: "upstream".to_string(),
        },
        WireEvent::Response {
            seq: 2,
            t: 5,
            id: 10,
            side: "upstream".to_string(),
            status: 502,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some("bad gateway".to_string()),
            ms: 120.0,
            streamed: false,
        },
        WireEvent::Request {
            seq: 3,
            t: 10,
            id: 11,
            method: "GET".to_string(),
            path: "/health".to_string(),
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".to_string(),
        },
        WireEvent::Response {
            seq: 4,
            t: 11,
            id: 11,
            side: "upstream".to_string(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 1.0,
            streamed: false,
        },
        WireEvent::Note {
            seq: 5,
            t: 12,
            text: "startup note".to_string(),
        },
    ];
    let lines: Vec<String> = events
        .iter()
        .map(|event| serde_json::to_string(event).map_err(|error| error.to_string()))
        .collect::<Result<Vec<_>, _>>()?;

    let expr =
        genesis_wiretap::inspect::FilterExpr::parse_strict("method:POST path:/api/* status>=500")?;
    let mut ctx = TailExchangeContext::default();
    let (rendered, skipped) = render_tail_pass_filtered(&lines, false, Some(&expr), &mut ctx);
    assert_eq!(skipped, 0);
    assert_eq!(rendered.len(), 1);
    assert!(rendered[0].contains("502"), "{}", rendered[0]);

    let no_notes = genesis_wiretap::inspect::FilterExpr::parse_strict("-kind:note")?;
    let mut ctx2 = TailExchangeContext::default();
    let (rendered_no_notes, _) =
        render_tail_pass_filtered(&lines, false, Some(&no_notes), &mut ctx2);
    assert_eq!(rendered_no_notes.len(), 4);
    Ok(())
}

#[test]
fn tail_renders_and_filters_graphql_grpc_h2_and_ws_events() -> Result<(), String> {
    let events = [
        WireEvent::Request {
            seq: 1,
            t: 0,
            id: 1,
            method: "POST".to_string(),
            path: "/graphql".to_string(),
            headers: BTreeMap::from([("content-type".to_string(), "application/json".to_string())]),
            raw_headers: None,
            http_version: Some("HTTP/2.0".to_string()),
            body_base64: None,
            body: Some(
                r#"{"operationName":"GetUser","query":"query GetUser { user { id } }"}"#
                    .to_string(),
            ),
            side: "upstream".to_string(),
        },
        WireEvent::Response {
            seq: 2,
            t: 2,
            id: 1,
            side: "upstream".to_string(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: Some("HTTP/2.0".to_string()),
            body_base64: None,
            body: Some(r#"{"errors":[{"message":"forbidden"}]}"#.to_string()),
            ms: 2.0,
            streamed: false,
        },
        WireEvent::Request {
            seq: 3,
            t: 5,
            id: 2,
            method: "POST".to_string(),
            path: "/acme.Users/GetUser".to_string(),
            headers: BTreeMap::from([("content-type".to_string(), "application/grpc".to_string())]),
            raw_headers: None,
            http_version: Some("HTTP/2.0".to_string()),
            body_base64: None,
            body: None,
            side: "upstream".to_string(),
        },
        WireEvent::Response {
            seq: 4,
            t: 6,
            id: 2,
            side: "upstream".to_string(),
            status: 200,
            headers: BTreeMap::from([
                ("content-type".to_string(), "application/grpc".to_string()),
                ("grpc-status".to_string(), "7".to_string()),
            ]),
            raw_headers: None,
            http_version: Some("HTTP/2.0".to_string()),
            body_base64: None,
            body: None,
            ms: 1.0,
            streamed: false,
        },
        WireEvent::WsFrame {
            seq: 5,
            t: 7,
            id: 3,
            frame_index: 0,
            side: "client".to_string(),
            opcode: "text".to_string(),
            masked: true,
            len: 4,
            body: Some("ping".to_string()),
            close_code: None,
        },
        WireEvent::WsFrame {
            seq: 6,
            t: 8,
            id: 3,
            frame_index: 1,
            side: "server".to_string(),
            opcode: "binary".to_string(),
            masked: false,
            len: 2,
            body: None,
            close_code: None,
        },
    ];
    let lines: Vec<String> = events
        .iter()
        .map(|event| serde_json::to_string(event).map_err(|error| error.to_string()))
        .collect::<Result<Vec<_>, _>>()?;

    let (all, skipped) = render_tail_pass(&lines, false);
    assert_eq!(skipped, 0);
    assert_eq!(all.len(), 6);
    assert!(all[0].contains("H2 GQL query GetUser"), "{}", all[0]);
    assert!(
        all[1].contains("H2 200") && all[1].contains("[1 err]"),
        "{}",
        all[1]
    );
    assert!(
        all[3].contains("/acme.Users/GetUser [PERMISSION_DENIED]"),
        "{}",
        all[3]
    );
    assert!(all[4].contains("→ WS text (4 B) ping"), "{}", all[4]);
    assert!(all[5].contains("← WS binary (2 B)"), "{}", all[5]);

    let grpc_err = genesis_wiretap::inspect::FilterExpr::parse_strict("proto:grpc has:error")?;
    let mut ctx = TailExchangeContext::default();
    let (filtered, _) = render_tail_pass_filtered(&lines, false, Some(&grpc_err), &mut ctx);
    assert_eq!(filtered.len(), 1);
    assert!(filtered[0].contains("PERMISSION_DENIED"), "{}", filtered[0]);

    let gql_filter = genesis_wiretap::inspect::FilterExpr::parse_strict("proto:graphql proto:h2")?;
    let mut ctx_gql = TailExchangeContext::default();
    let (filtered_gql, _) =
        render_tail_pass_filtered(&lines, false, Some(&gql_filter), &mut ctx_gql);
    assert_eq!(filtered_gql.len(), 2);

    let ws_filter = genesis_wiretap::inspect::FilterExpr::parse_strict("proto:ws")?;
    let mut ctx_ws = TailExchangeContext::default();
    let (filtered_ws, _) = render_tail_pass_filtered(&lines, false, Some(&ws_filter), &mut ctx_ws);
    assert_eq!(filtered_ws.len(), 2);

    // Verify `--connector auto` passively detects graphql-api and emits inline `[BAD]`.
    let auto_flags = Flags::parse(&["--connector".to_string(), "auto".to_string()])?;
    let mut lint_state = TailLintState::from_flags(&auto_flags)?;
    let mut ctx_auto = TailExchangeContext::default();
    let (with_lint, _) = render_tail_pass_filtered_with_lint(
        &lines[..2],
        false,
        None,
        &mut ctx_auto,
        lint_state.as_mut(),
    );
    assert!(
        with_lint
            .iter()
            .any(|line| line.contains("graphql.errors.in-200")),
        "expected GraphQL inline lint finding: {with_lint:?}"
    );
    Ok(())
}
