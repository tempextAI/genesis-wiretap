use super::*;
use std::time::{Duration, Instant};

fn http_response<'a>() -> FilterSubject<'a> {
    FilterSubject {
        event_kind: "response",
        id: Some(42),
        method: Some("POST"),
        path: Some("/api/v1/messages"),
        status: Some(502),
        ms: Some(128.5),
        proto: "http",
        extra_protos: [""; 3],
        side: Some("upstream"),
        has_error: true,
        streamed: true,
        has_body: true,
        text: Some("bad gateway"),
    }
}

fn stdio_event<'a>() -> FilterSubject<'a> {
    FilterSubject {
        event_kind: "response",
        id: Some(7),
        method: Some("MCP RPC"),
        path: Some("tools/call"),
        status: None,
        ms: None,
        proto: "mcp",
        extra_protos: [""; 3],
        side: Some("server"),
        has_error: false,
        streamed: false,
        has_body: true,
        text: Some("find_files ok"),
    }
}

#[test]
fn matches_every_field_and_operator() -> Result<(), String> {
    let http = http_response();
    assert!(FilterExpr::parse_strict("")?.is_empty());
    assert!(FilterExpr::parse_strict("")?.matches(&http));

    // method
    assert!(FilterExpr::parse_strict("method:pos")?.matches(&http));
    assert!(FilterExpr::parse_strict("method:p*t")?.matches(&http));
    assert!(FilterExpr::parse_strict("method==post")?.matches(&http));
    assert!(!FilterExpr::parse_strict("method==pos")?.matches(&http));
    assert!(FilterExpr::parse_strict("method!=GET")?.matches(&http));
    assert!(!FilterExpr::parse_strict("method!=post")?.matches(&http));

    // path
    assert!(FilterExpr::parse_strict("path:/API/v1")?.matches(&http));
    assert!(FilterExpr::parse_strict("path:/api/*/messages")?.matches(&http));
    assert!(FilterExpr::parse_strict("path==/api/v1/messages")?.matches(&http));
    assert!(!FilterExpr::parse_strict("path==/API/v1/messages")?.matches(&http));
    assert!(FilterExpr::parse_strict("path==/api/*/messages")?.matches(&http));
    assert!(!FilterExpr::parse_strict("path==/API/*/messages")?.matches(&http));
    assert!(FilterExpr::parse_strict("path!=/api/v2/messages")?.matches(&http));
    assert!(!FilterExpr::parse_strict("path!=/api/v1/messages")?.matches(&http));

    // status exact, class, and numeric comparisons
    assert!(FilterExpr::parse_strict("status:502")?.matches(&http));
    assert!(FilterExpr::parse_strict("status:5xx")?.matches(&http));
    assert!(FilterExpr::parse_strict("status:5XX")?.matches(&http));
    assert!(!FilterExpr::parse_strict("status:4xx")?.matches(&http));
    assert!(FilterExpr::parse_strict("status==502")?.matches(&http));
    assert!(FilterExpr::parse_strict("status!=200")?.matches(&http));
    assert!(FilterExpr::parse_strict("status>=500")?.matches(&http));
    assert!(FilterExpr::parse_strict("status>501")?.matches(&http));
    assert!(FilterExpr::parse_strict("status<=502")?.matches(&http));
    assert!(FilterExpr::parse_strict("status<503")?.matches(&http));
    assert!(!FilterExpr::parse_strict("status<502")?.matches(&http));

    // ms comparisons
    assert!(FilterExpr::parse_strict("ms:128.5")?.matches(&http));
    assert!(FilterExpr::parse_strict("ms==128.5")?.matches(&http));
    assert!(FilterExpr::parse_strict("ms!=100")?.matches(&http));
    assert!(FilterExpr::parse_strict("ms>100")?.matches(&http));
    assert!(FilterExpr::parse_strict("ms>=128.5")?.matches(&http));
    assert!(FilterExpr::parse_strict("ms<=128.5")?.matches(&http));
    assert!(FilterExpr::parse_strict("ms<200")?.matches(&http));
    assert!(!FilterExpr::parse_strict("ms<128.5")?.matches(&http));

    // proto / protocol, side, id, kind / ev
    assert!(FilterExpr::parse_strict("proto:HTTP")?.matches(&http));
    assert!(FilterExpr::parse_strict("protocol==http")?.matches(&http));
    assert!(FilterExpr::parse_strict("proto!=mcp")?.matches(&http));
    assert!(FilterExpr::parse_strict("side:UPSTREAM")?.matches(&http));
    assert!(FilterExpr::parse_strict("side!=client")?.matches(&http));
    assert!(FilterExpr::parse_strict("id:42")?.matches(&http));
    assert!(FilterExpr::parse_strict("id>=42")?.matches(&http));
    assert!(FilterExpr::parse_strict("id<100")?.matches(&http));
    assert!(FilterExpr::parse_strict("id!=7")?.matches(&http));
    assert!(FilterExpr::parse_strict("kind:response")?.matches(&http));
    assert!(FilterExpr::parse_strict("ev==response")?.matches(&http));
    assert!(FilterExpr::parse_strict("kind!=note")?.matches(&http));

    // has / is predicates
    assert!(FilterExpr::parse_strict("has:error")?.matches(&http));
    assert!(FilterExpr::parse_strict("is:stream")?.matches(&http));
    assert!(FilterExpr::parse_strict("has:streamed")?.matches(&http));
    assert!(FilterExpr::parse_strict("has:body")?.matches(&http));
    assert!(!FilterExpr::parse_strict("has:verdict")?.matches(&http));
    assert!(FilterExpr::parse_strict("has!=verdict")?.matches(&http));

    let verdict = FilterSubject {
        event_kind: "verdict",
        id: Some(1),
        method: None,
        path: None,
        status: None,
        ms: None,
        proto: "verdict",
        extra_protos: [""; 3],
        side: None,
        has_error: true,
        streamed: false,
        has_body: false,
        text: Some("diverged"),
    };
    assert!(FilterExpr::parse_strict("has:verdict")?.matches(&verdict));
    assert!(FilterExpr::parse_strict("is:error")?.matches(&verdict));
    assert!(!FilterExpr::parse_strict("has:body")?.matches(&verdict));
    Ok(())
}

#[test]
fn absent_status_and_ms_never_match_numeric_predicates() -> Result<(), String> {
    let stdio = stdio_event();
    for query in [
        "status:200",
        "status:2xx",
        "status==200",
        "status!=200",
        "status>=0",
        "status<=999",
        "ms:0",
        "ms==0",
        "ms!=0",
        "ms>=0",
        "ms<1000",
    ] {
        let expr = FilterExpr::parse_strict(query)?;
        assert!(
            !expr.matches(&stdio),
            "expected {query:?} not to match stdio"
        );
    }
    assert!(FilterExpr::parse_strict("-status:200")?.matches(&stdio));
    assert!(FilterExpr::parse_strict("!ms>10")?.matches(&stdio));
    Ok(())
}

#[test]
fn negation_quotes_and_composition_work() -> Result<(), String> {
    let http = http_response();
    assert!(
        FilterExpr::parse_strict("method:POST path:/api/* status>=500 -status:503 !method:GET")?
            .matches(&http)
    );
    assert!(!FilterExpr::parse_strict("method:POST -has:error")?.matches(&http));
    assert!(!FilterExpr::parse_strict("method:POST !status:5xx")?.matches(&http));

    let spaced = FilterSubject {
        event_kind: "note",
        id: None,
        method: None,
        path: Some("/api/hello world"),
        status: None,
        ms: None,
        proto: "note",
        extra_protos: [""; 3],
        side: None,
        has_error: false,
        streamed: false,
        has_body: false,
        text: Some("status:404 \"quoted\" note"),
    };
    assert!(FilterExpr::parse_strict("path:\"/api/hello world\"")?.matches(&spaced));
    assert!(FilterExpr::parse_strict("\"status:404\"")?.matches(&spaced));
    assert!(FilterExpr::parse_strict("\"\\\"quoted\\\"\"")?.matches(&spaced));
    assert!(!FilterExpr::parse_strict("-\"status:404\"")?.matches(&spaced));
    Ok(())
}

#[test]
fn free_text_and_infallible_live_parse_fallback() {
    let http = http_response();
    assert!(FilterExpr::parse("502").matches(&http));
    assert!(FilterExpr::parse("42").matches(&http));
    assert!(FilterExpr::parse("gateway").matches(&http));
    assert!(FilterExpr::parse("upstream").matches(&http));
    assert!(!FilterExpr::parse("nonexistent").matches(&http));

    // Partial and invalid strict expressions degrade to free-text in live `parse`.
    let partial = FilterExpr::parse("status>=");
    assert!(!partial.is_empty());
    assert!(!partial.matches(&http));

    let unclosed = FilterExpr::parse("\"bad gateway");
    assert!(unclosed.matches(&http));

    // Oversized byte length truncates cleanly at a UTF-8 boundary.
    let unicode_over = "é".repeat(MAX_FILTER_BYTES);
    let parsed = FilterExpr::parse(&unicode_over);
    assert!(!parsed.is_empty());

    // Excess term count truncates to MAX_FILTER_TERMS.
    let many_terms = (0..(MAX_FILTER_TERMS + 5))
        .map(|_| "post")
        .collect::<Vec<_>>()
        .join(" ");
    let truncated = FilterExpr::parse(&many_terms);
    assert_eq!(truncated.terms.len(), MAX_FILTER_TERMS);
    assert!(truncated.matches(&http));
}

#[test]
fn glob_matcher_handles_pathological_repeated_stars_quickly() -> Result<(), String> {
    let pattern = "*a*a*a*a*a*a*a*a*a*a*a*a*b";
    let path = "a".repeat(2048);
    let expr = FilterExpr::parse_strict(&format!("path:{pattern}"))?;
    let subject = FilterSubject {
        event_kind: "request",
        id: Some(1),
        method: Some("GET"),
        path: Some(&path),
        status: None,
        ms: None,
        proto: "http",
        extra_protos: [""; 3],
        side: Some("client"),
        has_error: false,
        streamed: false,
        has_body: false,
        text: None,
    };
    let started = Instant::now();
    let matched = expr.matches(&subject);
    let elapsed = started.elapsed();
    assert!(!matched);
    assert!(
        elapsed < Duration::from_secs(1),
        "glob took {elapsed:?}; expected linear/polynomial bounded execution"
    );
    assert!(glob_match("***", "anything", true));
    assert!(glob_match("/café/*", "/CAFÉ/tea", true));
    assert!(!glob_match("/café/*", "/CAFÉ/tea", false));
    Ok(())
}

#[test]
fn matches_route_respects_protocol_and_status_sets() -> Result<(), String> {
    let mut statuses = BTreeSet::new();
    statuses.insert(200);
    statuses.insert(502);

    let expr = FilterExpr::parse_strict("method:POST path:/api/* status:5xx has:error")?;
    assert!(expr.matches_route("POST", "/api/v1/chat", "http", &statuses, true, false));
    assert!(!expr.matches_route("POST", "/api/v1/chat", "http", &statuses, false, false));

    // Stdio routes ignore synthetic status numbers.
    let status_only = FilterExpr::parse_strict("status:200")?;
    assert!(status_only.matches_route("GET", "/health", "http", &statuses, false, false));
    assert!(!status_only.matches_route("MCP RPC", "tools/call", "mcp", &statuses, false, false));

    let streamed = FilterExpr::parse_strict("has:stream -status:4xx")?;
    assert!(streamed.matches_route("POST", "/events", "http", &statuses, false, true));
    assert!(!streamed.matches_route("POST", "/events", "http", &statuses, false, false));
    Ok(())
}

#[test]
fn parse_strict_enforces_bounds_and_rejects_bad_expressions() -> Result<(), String> {
    // Exact byte limit passes; one byte over fails.
    let at_byte_limit = "a".repeat(MAX_FILTER_BYTES);
    assert!(FilterExpr::parse_strict(&at_byte_limit).is_ok());
    let over_byte_limit = "a".repeat(MAX_FILTER_BYTES + 1);
    let byte_err = FilterExpr::parse_strict(&over_byte_limit)
        .err()
        .ok_or("expected byte-limit error")?;
    assert!(byte_err.contains("byte limit"), "{byte_err}");

    // Exact term limit passes; one term over fails.
    let at_term_limit = (0..MAX_FILTER_TERMS)
        .map(|_| "a")
        .collect::<Vec<_>>()
        .join(" ");
    assert!(FilterExpr::parse_strict(&at_term_limit).is_ok());
    let over_term_limit = (0..(MAX_FILTER_TERMS + 1))
        .map(|_| "a")
        .collect::<Vec<_>>()
        .join(" ");
    let term_err = FilterExpr::parse_strict(&over_term_limit)
        .err()
        .ok_or("expected term-limit error")?;
    assert!(term_err.contains("term limit"), "{term_err}");

    for bad in [
        "ms>abc",
        "ms>NaN",
        "ms>=inf",
        "status:6xx",
        "status>=abc",
        "id:notanumber",
        "has:unknown",
        "status=404",
        "ms~10",
        "method>GET",
        "path<=foo",
        "proto>http",
        "status>=",
        "\"unclosed",
        "-",
        "!",
    ] {
        assert!(
            FilterExpr::parse_strict(bad).is_err(),
            "expected strict parse to reject {bad:?}"
        );
    }
    Ok(())
}

#[test]
fn extra_protos_match_grpc_h2_graphql_ws_and_http_together() -> Result<(), String> {
    let grpc_h2 = FilterSubject {
        event_kind: "response",
        id: Some(10),
        method: Some("POST"),
        path: Some("/acme.Users/GetUser"),
        status: Some(200),
        ms: Some(3.2),
        proto: "http",
        extra_protos: collect_extra_protos(true, false, true, false),
        side: Some("upstream"),
        has_error: true,
        streamed: false,
        has_body: true,
        text: Some("PERMISSION_DENIED"),
    };
    assert!(FilterExpr::parse_strict("proto:grpc")?.matches(&grpc_h2));
    assert!(FilterExpr::parse_strict("proto:h2")?.matches(&grpc_h2));
    assert!(FilterExpr::parse_strict("proto:http")?.matches(&grpc_h2));
    assert!(FilterExpr::parse_strict("proto:grpc proto:h2 has:error")?.matches(&grpc_h2));
    assert!(!FilterExpr::parse_strict("proto:graphql")?.matches(&grpc_h2));
    assert!(!FilterExpr::parse_strict("proto!=grpc")?.matches(&grpc_h2));
    assert!(!FilterExpr::parse_strict("-proto:h2")?.matches(&grpc_h2));
    assert!(FilterExpr::parse_strict("proto!=graphql")?.matches(&grpc_h2));

    let gql_ws = FilterSubject {
        event_kind: "request",
        id: Some(11),
        method: Some("POST"),
        path: Some("/graphql"),
        status: None,
        ms: None,
        proto: "http",
        extra_protos: collect_extra_protos(false, true, false, true),
        side: Some("upstream"),
        has_error: false,
        streamed: true,
        has_body: true,
        text: Some("GetUser"),
    };
    assert!(FilterExpr::parse_strict("proto:graphql")?.matches(&gql_ws));
    assert!(FilterExpr::parse_strict("proto:ws")?.matches(&gql_ws));
    assert!(!FilterExpr::parse_strict("proto:h2")?.matches(&gql_ws));

    let mut statuses = BTreeSet::new();
    statuses.insert(200);
    assert!(
        FilterExpr::parse_strict("proto:grpc proto:h2")?.matches_route_with_protos(
            "POST",
            "/acme.Users/GetUser",
            "http",
            collect_extra_protos(true, false, true, false),
            &statuses,
            true,
            false,
        )
    );
    assert!(is_http2_version(Some("HTTP/2.0")));
    assert!(!is_http2_version(Some("HTTP/1.1")));
    assert!(!is_http2_version(None));
    Ok(())
}
