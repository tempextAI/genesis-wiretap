use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;

use super::{
    ExportFormat, ExportOptions, ImportFormat, MAX_IMPORT_BYTES, export_capture, import_har,
};
use crate::inspect::FilterExpr;
use crate::log::{WireEvent, header_pairs};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> std::io::Result<Self> {
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(|error| std::io::Error::other(error.to_string()))?;
        let dir = std::env::temp_dir().join(format!(
            "wiretap-export-{label}-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(suffix)
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_events(path: &std::path::Path, events: &[WireEvent]) -> TestResult {
    let mut text = String::new();
    for event in events {
        text.push_str(&serde_json::to_string(event)?);
        text.push('\n');
    }
    std::fs::write(path, text)?;
    Ok(())
}

fn sample_events() -> Vec<WireEvent> {
    let mut req1_headers = BTreeMap::new();
    req1_headers.insert("host".into(), "api.example.test".into());
    req1_headers.insert("content-type".into(), "application/json".into());
    req1_headers.insert("authorization".into(), "Bearer super-secret-token".into());
    req1_headers.insert("x-tag".into(), "two".into());

    let mut resp1_headers = BTreeMap::new();
    resp1_headers.insert("content-type".into(), "application/json".into());
    resp1_headers.insert("set-cookie".into(), "b=2".into());

    let mut req2_headers = BTreeMap::new();
    req2_headers.insert("host".into(), "api.example.test".into());

    vec![
        WireEvent::Request {
            seq: 0,
            t: 1_000,
            id: 1,
            method: "POST".into(),
            path: "/v1/items?filter=a%20b&page=2".into(),
            headers: req1_headers,
            raw_headers: Some(vec![
                ("host".into(), "api.example.test".into()),
                ("content-type".into(), "application/json".into()),
                ("authorization".into(), "Bearer super-secret-token".into()),
                ("x-tag".into(), "one".into()),
                ("x-tag".into(), "two".into()),
            ]),
            http_version: None,
            body_base64: None,
            body: Some(r#"{"name":"o'reilly $(id); `uname`"}"#.into()),
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 1,
            t: 1_042,
            id: 1,
            side: "upstream".into(),
            status: 201,
            headers: resp1_headers,
            raw_headers: Some(vec![
                ("content-type".into(), "application/json".into()),
                ("set-cookie".into(), "a=1".into()),
                ("set-cookie".into(), "b=2".into()),
            ]),
            http_version: None,
            body_base64: None,
            body: Some(r#"{"id":99}"#.into()),
            ms: 42.5,
            streamed: false,
        },
        WireEvent::Request {
            seq: 2,
            t: 2_000,
            id: 2,
            method: "GET".into(),
            path: "/v1/health".into(),
            headers: req2_headers,
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 3,
            t: 2_015,
            id: 2,
            side: "upstream".into(),
            status: 503,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some("unavailable".into()),
            ms: 15.0,
            streamed: false,
        },
    ]
}

#[test]
fn har_export_and_import_round_trip_preserves_duplicates_and_redacts_secrets() -> TestResult {
    let dir = TempDir::new("har-roundtrip")?;
    let log_path = dir.0.join("capture.jsonl");
    let har_path = dir.0.join("capture.har");
    let imported_path = dir.0.join("imported.jsonl");
    write_events(&log_path, &sample_events())?;

    let rendered = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Har,
        out_path: Some(har_path.to_string_lossy().into_owned()),
        filter: None,
    })?;
    let har: Value = serde_json::from_str(&rendered)?;
    assert_eq!(har["log"]["version"], "1.2");
    assert_eq!(har["log"]["creator"]["name"], "genesis-wiretap");
    assert_eq!(har["log"]["creator"]["version"], env!("CARGO_PKG_VERSION"));
    let entries = har["log"]["entries"]
        .as_array()
        .ok_or("HAR entries missing")?;
    assert_eq!(entries.len(), 2);

    // Duplicate request headers and queryString preserved.
    let req_headers = entries[0]["request"]["headers"]
        .as_array()
        .ok_or("request headers missing")?;
    let x_tags: Vec<&str> = req_headers
        .iter()
        .filter(|h| h["name"] == "x-tag")
        .filter_map(|h| h["value"].as_str())
        .collect();
    assert_eq!(x_tags, ["one", "two"]);
    assert_eq!(entries[0]["request"]["queryString"][0]["name"], "filter");
    assert_eq!(entries[0]["request"]["queryString"][0]["value"], "a b");
    assert_eq!(
        entries[0]["request"]["postData"]["mimeType"],
        "application/json"
    );
    assert_eq!(entries[0]["time"], 42.5);
    assert_eq!(entries[0]["response"]["content"]["text"], r#"{"id":99}"#);

    // Duplicate response headers preserved.
    let resp_headers = entries[0]["response"]["headers"]
        .as_array()
        .ok_or("response headers missing")?;
    let cookies: Vec<&str> = resp_headers
        .iter()
        .filter(|h| h["name"] == "set-cookie")
        .filter_map(|h| h["value"].as_str())
        .collect();
    assert_eq!(cookies, ["a=1", "b=2"]);

    // Import HAR back into WireEvent JSONL.
    let summary = import_har(
        &har_path.to_string_lossy(),
        &imported_path.to_string_lossy(),
    )?;
    assert_eq!(summary.format, "har");
    assert_eq!(summary.entries, 2);
    assert_eq!(summary.events, 4);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&imported_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "imported capture must have 0600 permissions");
    }

    let imported_text = std::fs::read_to_string(&imported_path)?;
    let imported: Vec<WireEvent> = imported_text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(imported.len(), 4);

    let WireEvent::Request {
        side,
        headers,
        raw_headers,
        ..
    } = &imported[0]
    else {
        return Err("expected imported request at index 0".into());
    };
    assert_eq!(side, "client");
    // Sensitive authorization header must be redacted on import.
    let auth = headers
        .get("authorization")
        .ok_or("authorization header missing")?;
    assert!(
        !auth.contains("super-secret-token"),
        "secret leaked: {auth}"
    );
    // Duplicate x-tag headers preserved via raw_headers.
    let pairs = header_pairs(headers, raw_headers);
    let imported_tags: Vec<&str> = pairs
        .iter()
        .filter(|(k, _)| *k == "x-tag")
        .map(|(_, v)| *v)
        .collect();
    assert_eq!(imported_tags, ["one", "two"]);

    let WireEvent::Response {
        side: resp_side,
        headers: r_headers,
        raw_headers: r_raw,
        status,
        ..
    } = &imported[1]
    else {
        return Err("expected imported response at index 1".into());
    };
    assert_eq!(resp_side, "server");
    assert_eq!(*status, 201);
    let r_pairs = header_pairs(r_headers, r_raw);
    let imported_cookies: Vec<&str> = r_pairs
        .iter()
        .filter(|(k, _)| *k == "set-cookie")
        .map(|(_, v)| *v)
        .collect();
    assert_eq!(imported_cookies.len(), 2);
    for val in imported_cookies {
        assert!(!val.contains("a=1") && !val.contains("b=2"), "{val}");
    }
    Ok(())
}

#[test]
fn curl_export_escapes_shell_metacharacters_strips_secrets_and_repeats_headers() -> TestResult {
    let dir = TempDir::new("curl")?;
    let log_path = dir.0.join("capture.jsonl");
    write_events(&log_path, &sample_events())?;

    let rendered = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Curl,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("method:POST")?),
    })?;
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(lines.len(), 1);
    let cmd = lines[0];
    assert!(cmd.starts_with("curl -g -X 'POST' "), "{cmd}");
    assert!(
        cmd.ends_with(" -- 'http://api.example.test/v1/items?filter=a%20b&page=2'"),
        "{cmd}"
    );
    // Sensitive & framing headers stripped.
    assert!(!cmd.contains("super-secret-token"), "{cmd}");
    assert!(!cmd.contains("authorization"), "{cmd}");
    assert!(!cmd.contains("host:"), "{cmd}");
    // Duplicate non-sensitive headers emitted as repeated -H flags.
    assert!(cmd.contains("-H 'x-tag: one' -H 'x-tag: two'"), "{cmd}");
    // Single quote, $(), ;, and backticks safely single-quoted.
    assert!(
        cmd.contains(r#"--data-raw '{"name":"o'\''reilly $(id); `uname`"}'"#),
        "{cmd}"
    );
    Ok(())
}

#[test]
fn curl_export_hardens_methods_urls_invalid_headers_and_multiline_bodies() -> TestResult {
    let dir = TempDir::new("curl-harden")?;
    let log_path = dir.0.join("capture.jsonl");
    let bad_method = WireEvent::Request {
        seq: 0,
        t: 0,
        id: 1,
        method: "-evil\nsh".to_string(),
        path: "http://example.test/a".to_string(),
        headers: BTreeMap::new(),
        raw_headers: None,
        http_version: None,
        body_base64: None,
        body: None,
        side: "client".to_string(),
    };
    let mut headers = BTreeMap::new();
    headers.insert("@/etc/passwd".to_string(), "bad".to_string());
    headers.insert("bad:name".to_string(), "bad".to_string());
    headers.insert("x-clean".to_string(), "ok\x1b[31m\x00tail".to_string());
    let crafted = WireEvent::Request {
        seq: 1,
        t: 1,
        id: 2,
        method: "POST".to_string(),
        path: "http://example.test/a\nb\x1b[0m[1-2]".to_string(),
        headers,
        raw_headers: None,
        http_version: None,
        body_base64: None,
        body: Some("line1\n$(evil)\r\n\x1b[31m".to_string()),
        side: "client".to_string(),
    };
    write_events(&log_path, &[bad_method, crafted])?;

    let rendered = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Curl,
        out_path: None,
        filter: None,
    })?;
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "bad method skipped and body stays 1 line: {rendered:?}"
    );
    let cmd = lines[0];
    assert!(cmd.starts_with("curl -g -X 'POST' "), "{cmd}");
    assert!(!cmd.contains("@/etc/passwd"), "{cmd}");
    assert!(!cmd.contains("bad:name"), "{cmd}");
    assert!(!cmd.contains('\x1b') && !cmd.contains('\x00'), "{cmd:?}");
    assert!(
        cmd.contains(r"--data-raw $'line1\n$(evil)\r\n\033[31m'"),
        "{cmd}"
    );
    assert!(
        cmd.ends_with(" -- 'http://example.test/a%0Ab%1B[0m[1-2]'"),
        "{cmd}"
    );
    Ok(())
}

#[test]
fn url_export_percent_encodes_non_ascii_utf8_and_controls_without_mojibake() -> TestResult {
    let dir = TempDir::new("utf8-url")?;
    let log_path = dir.0.join("capture.jsonl");
    let req = WireEvent::Request {
        seq: 0,
        t: 0,
        id: 1,
        method: "GET".to_string(),
        path: "http://example.test/café a\nb\u{009b}?q=café 1".to_string(),
        headers: BTreeMap::new(),
        raw_headers: None,
        http_version: None,
        body_base64: None,
        body: None,
        side: "client".to_string(),
    };
    write_events(&log_path, &[req])?;

    let curl = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Curl,
        out_path: None,
        filter: None,
    })?;
    let expected_url = "http://example.test/caf%C3%A9%20a%0Ab%C2%9B?q=caf%C3%A9%201";
    assert_eq!(curl.lines().count(), 1, "{curl:?}");
    assert!(
        curl.trim().ends_with(&format!(" -- '{expected_url}'")),
        "cURL URL should preserve UTF-8 percent-encoding without Latin-1 mojibake: {curl}"
    );

    let har_text = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Har,
        out_path: None,
        filter: None,
    })?;
    let har: Value = serde_json::from_str(&har_text)?;
    let entry = &har["log"]["entries"][0];
    assert_eq!(entry["request"]["url"], expected_url);
    let qs = entry["request"]["queryString"]
        .as_array()
        .ok_or("missing queryString array")?;
    assert_eq!(qs.len(), 1);
    assert_eq!(qs[0]["name"], "q");
    assert_eq!(qs[0]["value"], "café 1");
    Ok(())
}

#[test]
fn openapi_and_jsonl_exports_respect_filters() -> TestResult {
    let dir = TempDir::new("openapi-jsonl")?;
    let log_path = dir.0.join("capture.jsonl");
    write_events(&log_path, &sample_events())?;

    let openapi_text = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::OpenApi,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("status>=500")?),
    })?;
    let doc: Value = serde_json::from_str(&openapi_text)?;
    assert_eq!(doc["openapi"], "3.1.0");
    assert!(doc["paths"]["/v1/health"]["get"].is_object());
    assert!(doc["paths"].get("/v1/items").is_none());

    let jsonl_text = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Jsonl,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("status>=500")?),
    })?;
    let rows: Vec<WireEvent> = jsonl_text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0], WireEvent::Response { status: 503, .. }));
    Ok(())
}

#[test]
fn import_and_export_fail_closed_on_malformed_aliasing_and_oversized_inputs() -> TestResult {
    let dir = TempDir::new("fail-closed")?;
    let log_path = dir.0.join("capture.jsonl");
    write_events(&log_path, &sample_events())?;

    // Export --out == --log refuses without clobbering input.
    let alias_err = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Jsonl,
        out_path: Some(log_path.to_string_lossy().into_owned()),
        filter: None,
    })
    .err()
    .ok_or("expected alias rejection")?;
    assert!(alias_err.contains("distinct"), "{alias_err}");

    // Import --in == --out refuses.
    let bad_har = dir.0.join("bad.har");
    std::fs::write(&bad_har, "{not json")?;
    let same_err = import_har(&bad_har.to_string_lossy(), &bad_har.to_string_lossy())
        .err()
        .ok_or("expected same-path import rejection")?;
    assert!(same_err.contains("distinct"), "{same_err}");

    // Malformed JSON and missing log.entries fail closed.
    let out_jsonl = dir.0.join("out.jsonl");
    let parse_err = import_har(&bad_har.to_string_lossy(), &out_jsonl.to_string_lossy())
        .err()
        .ok_or("expected malformed HAR error")?;
    assert!(parse_err.contains("malformed HAR JSON"), "{parse_err}");

    let no_entries = dir.0.join("missing-entries.har");
    std::fs::write(&no_entries, r#"{"log":{"version":"1.2"}}"#)?;
    let entries_err = import_har(&no_entries.to_string_lossy(), &out_jsonl.to_string_lossy())
        .err()
        .ok_or("expected missing entries error")?;
    assert!(entries_err.contains("log.entries"), "{entries_err}");

    // Oversized HAR file (MAX_IMPORT_BYTES + 1) fails closed.
    let oversized = dir.0.join("oversized.har");
    std::fs::File::create(&oversized)?.set_len(u64::try_from(MAX_IMPORT_BYTES)? + 1)?;
    let size_err = import_har(&oversized.to_string_lossy(), &out_jsonl.to_string_lossy())
        .err()
        .ok_or("expected oversized HAR error")?;
    assert!(size_err.contains("byte limit"), "{size_err}");

    // Format parsers reject unknown names.
    assert!(ExportFormat::parse("xml").is_err());
    assert!(ImportFormat::parse("pcap").is_err());
    assert_eq!(ExportFormat::parse("HAR")?, ExportFormat::Har);
    assert_eq!(ImportFormat::parse("har")?, ImportFormat::Har);
    Ok(())
}

#[test]
fn har_and_curl_preserve_http2_emit_ws_messages_and_filter_modern_protocols() -> TestResult {
    let dir = TempDir::new("modern-protocols")?;
    let log_path = dir.0.join("capture.jsonl");

    let events = vec![
        // 1: HTTP/2 gRPC exchange with HTTP 200 + grpc-status: 7 (error)
        WireEvent::Request {
            seq: 0,
            t: 1_000,
            id: 1,
            method: "POST".into(),
            path: "/acme.Users/GetUser".into(),
            headers: BTreeMap::from([
                ("host".into(), "rpc.example.test".into()),
                ("content-type".into(), "application/grpc+proto".into()),
            ]),
            raw_headers: None,
            http_version: Some("HTTP/2.0".into()),
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 1,
            t: 1_010,
            id: 1,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::from([
                ("content-type".into(), "application/grpc+proto".into()),
                ("grpc-status".into(), "7".into()),
            ]),
            raw_headers: None,
            http_version: Some("HTTP/2.0".into()),
            body_base64: None,
            body: None,
            ms: 10.0,
            streamed: false,
        },
        // 2: HTTP/1.1 GraphQL exchange returning HTTP 200 with GraphQL error
        WireEvent::Request {
            seq: 2,
            t: 2_000,
            id: 2,
            method: "POST".into(),
            path: "/graphql".into(),
            headers: BTreeMap::from([
                ("host".into(), "api.example.test".into()),
                ("content-type".into(), "application/json".into()),
            ]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(
                r#"{"operationName":"GetUser","query":"query GetUser { user { id } }"}"#.into(),
            ),
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 3,
            t: 2_005,
            id: 2,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(r#"{"data":null,"errors":[{"message":"denied"}]}"#.into()),
            ms: 5.0,
            streamed: false,
        },
        // 3: HTTP/1.1 WebSocket 101 upgrade with correlated client & server frames
        WireEvent::Request {
            seq: 4,
            t: 3_000,
            id: 3,
            method: "GET".into(),
            path: "/ws".into(),
            headers: BTreeMap::from([
                ("host".into(), "ws.example.test".into()),
                ("upgrade".into(), "websocket".into()),
            ]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 5,
            t: 3_001,
            id: 3,
            side: "upstream".into(),
            status: 101,
            headers: BTreeMap::from([("upgrade".into(), "websocket".into())]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 1.0,
            streamed: true,
        },
        WireEvent::WsFrame {
            seq: 6,
            t: 3_250,
            id: 3,
            frame_index: 0,
            side: "client".into(),
            opcode: "text".into(),
            masked: true,
            len: 5,
            body: Some("hello".into()),
            close_code: None,
        },
        WireEvent::WsFrame {
            seq: 7,
            t: 3_500,
            id: 3,
            frame_index: 1,
            side: "server".into(),
            opcode: "binary".into(),
            masked: false,
            len: 4,
            body: Some("dead".into()),
            close_code: None,
        },
    ];
    write_events(&log_path, &events)?;

    let log_str = log_path.to_string_lossy().into_owned();

    // Full HAR export checks HTTP/2.0 version and Chrome _webSocketMessages.
    let har_text = export_capture(&ExportOptions {
        log_path: log_str.clone(),
        format: ExportFormat::Har,
        out_path: None,
        filter: None,
    })?;
    let har: Value = serde_json::from_str(&har_text)?;
    let entries = har["log"]["entries"]
        .as_array()
        .ok_or("missing HAR entries")?;
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["request"]["httpVersion"], "HTTP/2.0");
    assert_eq!(entries[0]["response"]["httpVersion"], "HTTP/2.0");
    assert!(entries[0].get("_webSocketMessages").is_none());
    assert_eq!(entries[1]["request"]["httpVersion"], "HTTP/1.1");
    assert!(entries[1].get("_webSocketMessages").is_none());
    assert_eq!(entries[2]["response"]["status"], 101);
    assert_eq!(entries[2]["response"]["statusText"], "Switching Protocols");
    let ws_msgs = entries[2]["_webSocketMessages"]
        .as_array()
        .ok_or("missing _webSocketMessages on 101 entry")?;
    assert_eq!(ws_msgs.len(), 2);
    assert_eq!(ws_msgs[0]["type"], "send");
    assert_eq!(ws_msgs[0]["time"], 3.25);
    assert_eq!(ws_msgs[0]["opcode"], 1);
    assert_eq!(ws_msgs[0]["data"], "hello");
    assert_eq!(ws_msgs[1]["type"], "receive");
    assert_eq!(ws_msgs[1]["time"], 3.5);
    assert_eq!(ws_msgs[1]["opcode"], 2);
    assert_eq!(ws_msgs[1]["data"], "dead");

    // cURL export adds --http2 for HTTP/2.0 and omits it for HTTP/1.1.
    let curl_h2 = export_capture(&ExportOptions {
        log_path: log_str.clone(),
        format: ExportFormat::Curl,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("proto:grpc proto:h2 has:error")?),
    })?;
    assert_eq!(curl_h2.lines().count(), 1, "{curl_h2}");
    assert!(
        curl_h2.starts_with("curl -g --http2 -X 'POST' "),
        "{curl_h2}"
    );

    let curl_gql = export_capture(&ExportOptions {
        log_path: log_str.clone(),
        format: ExportFormat::Curl,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("proto:graphql has:error")?),
    })?;
    assert_eq!(curl_gql.lines().count(), 1, "{curl_gql}");
    assert!(curl_gql.starts_with("curl -g -X 'POST' "), "{curl_gql}");
    assert!(!curl_gql.contains("--http2"), "{curl_gql}");

    // HAR + JSONL filtering with proto:ws.
    let har_ws = export_capture(&ExportOptions {
        log_path: log_str.clone(),
        format: ExportFormat::Har,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("proto:ws")?),
    })?;
    let har_ws_doc: Value = serde_json::from_str(&har_ws)?;
    assert_eq!(
        har_ws_doc["log"]["entries"]
            .as_array()
            .ok_or("missing filtered ws HAR entries")?
            .len(),
        1
    );

    let jsonl_grpc = export_capture(&ExportOptions {
        log_path: log_str,
        format: ExportFormat::Jsonl,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("proto:grpc has:error")?),
    })?;
    let jsonl_rows: Vec<WireEvent> = jsonl_grpc
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(jsonl_rows.len(), 1);
    assert!(matches!(jsonl_rows[0], WireEvent::Response { id: 1, .. }));
    Ok(())
}

fn find_otlp_attr<'a>(span: &'a Value, key: &str) -> Option<&'a Value> {
    span["attributes"]
        .as_array()?
        .iter()
        .find(|attr| attr["key"].as_str() == Some(key))
        .map(|attr| &attr["value"])
}

#[test]
fn otlp_export_maps_http_llm_streams_graphql_grpc_ws_mcp_and_strips_secrets() -> TestResult {
    let dir = TempDir::new("otlp")?;
    let log_path = dir.0.join("capture.jsonl");
    let out_path = dir.0.join("traces.otlp.json");

    let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let mut anthropic_headers = BTreeMap::new();
    anthropic_headers.insert("host".into(), "api.anthropic.com".into());
    anthropic_headers.insert("content-type".into(), "application/json".into());
    anthropic_headers.insert("x-api-key".into(), "fixture-anthropic-key-999".into());
    anthropic_headers.insert("authorization".into(), "Bearer super-secret-bearer".into());
    anthropic_headers.insert("traceparent".into(), traceparent.into());

    let mut sse_resp_headers = BTreeMap::new();
    sse_resp_headers.insert("content-type".into(), "text/event-stream".into());
    sse_resp_headers.insert("set-cookie".into(), "session=super-secret-cookie".into());

    let events = vec![
        // 1. Anthropic SSE stream with W3C traceparent and secret query/headers.
        WireEvent::Request {
            seq: 1,
            t: 1_000,
            id: 10,
            method: "POST".into(),
            path: "/v1/messages?api_key=query-secret-123#frag".into(),
            headers: anthropic_headers,
            raw_headers: None,
            http_version: Some("HTTP/2.0".into()),
            body_base64: None,
            body: Some(r#"{"model":"claude-sonnet-4-5","stream":true,"messages":[{"role":"user","content":"secret prompt body"}]}"#.into()),
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 2,
            t: 1_250,
            id: 10,
            side: "upstream".into(),
            status: 200,
            headers: sse_resp_headers,
            raw_headers: None,
            http_version: Some("HTTP/2.0".into()),
            body_base64: None,
            body: None,
            ms: 250.5,
            streamed: true,
        },
        WireEvent::Note {
            seq: 3,
            t: 1_050,
            text: "sse[10] event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"model\":\"claude-sonnet-4-5-20260101\",\"usage\":{\"input_tokens\":42,\"cache_read_input_tokens\":7}}}\n\n".into(),
        },
        WireEvent::Note {
            seq: 4,
            t: 1_120,
            text: "sse[10] event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n".into(),
        },
        WireEvent::Note {
            seq: 5,
            t: 1_240,
            text: "sse[10] event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":19}}\n\n".into(),
        },
        WireEvent::Verdict {
            seq: 6,
            t: 1_260,
            id: 10,
            outcome: "diverged".into(),
            reasons: vec![
                "header authorization: Bearer leaked-secret".into(),
                "status differed".into(),
            ],
        },
        // 2. MCP stdio JSON-RPC error exchange (deterministic blake3 IDs).
        WireEvent::Request {
            seq: 7,
            t: 2_000,
            id: 11,
            method: "MCP RPC".into(),
            path: "tools/call".into(),
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect"}}"#.into()),
            side: "client".into(),
        },
        WireEvent::Response {
            seq: 8,
            t: 2_015,
            id: 11,
            side: "server".into(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"denied"}}"#.into()),
            ms: 15.0,
            streamed: false,
        },
        // 3. WebSocket exchange with close frame event.
        WireEvent::Request {
            seq: 9,
            t: 3_000,
            id: 12,
            method: "GET".into(),
            path: "/ws".into(),
            headers: BTreeMap::from([("upgrade".into(), "websocket".into())]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 10,
            t: 3_010,
            id: 12,
            side: "upstream".into(),
            status: 101,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 10.0,
            streamed: true,
        },
        WireEvent::WsFrame {
            seq: 11,
            t: 3_050,
            id: 12,
            frame_index: 0,
            side: "server".into(),
            opcode: "close".into(),
            masked: false,
            len: 2,
            body: None,
            close_code: Some(1000),
        },
    ];
    write_events(&log_path, &events)?;

    let rendered = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Otlp,
        out_path: Some(out_path.to_string_lossy().into_owned()),
        filter: None,
    })?;

    // Strict privacy: no secrets, query values, or raw bodies may appear in OTLP JSON.
    for secret in [
        "fixture-anthropic-key-999",
        "super-secret-bearer",
        "super-secret-cookie",
        "query-secret-123",
        "secret prompt body",
        "leaked-secret",
    ] {
        assert!(
            !rendered.contains(secret),
            "OTLP leaked {secret}: {rendered}"
        );
    }

    let doc: Value = serde_json::from_str(&rendered)?;
    let spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .ok_or("missing OTLP spans array")?;
    assert_eq!(spans.len(), 3);

    // Span 0: Anthropic SSE with W3C traceparent preserved + gen_ai.* attributes + redacted verdict.
    let s0 = &spans[0];
    assert_eq!(s0["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(s0["parentSpanId"], "00f067aa0ba902b7");
    assert_eq!(s0["spanId"].as_str().map(str::len), Some(16));
    assert_eq!(s0["name"], "POST /v1/messages");
    assert_eq!(s0["status"]["code"], 1);
    assert_eq!(
        find_otlp_attr(s0, "url.path").and_then(|v| v["stringValue"].as_str()),
        Some("/v1/messages")
    );
    assert_eq!(
        find_otlp_attr(s0, "gen_ai.system").and_then(|v| v["stringValue"].as_str()),
        Some("anthropic")
    );
    assert_eq!(
        find_otlp_attr(s0, "gen_ai.response.model").and_then(|v| v["stringValue"].as_str()),
        Some("claude-sonnet-4-5-20260101")
    );
    assert_eq!(
        find_otlp_attr(s0, "gen_ai.usage.input_tokens").and_then(|v| v["intValue"].as_str()),
        Some("42")
    );
    assert_eq!(
        find_otlp_attr(s0, "gen_ai.usage.output_tokens").and_then(|v| v["intValue"].as_str()),
        Some("19")
    );
    assert_eq!(
        find_otlp_attr(s0, "gen_ai.usage.cache_read_tokens").and_then(|v| v["intValue"].as_str()),
        Some("7")
    );
    assert_eq!(
        find_otlp_attr(s0, "wiretap.stream.ttfe_ms").and_then(|v| v["intValue"].as_str()),
        Some("50")
    );
    assert_eq!(s0["events"][0]["name"], "wiretap.verdict");

    // Span 1: MCP stdio JSON-RPC error => STATUS_CODE_ERROR (2) + deterministic 32-hex traceId.
    let s1 = &spans[1];
    assert_eq!(s1["traceId"].as_str().map(str::len), Some(32));
    assert!(s1.get("parentSpanId").is_none());
    assert_eq!(s1["name"], "MCP RPC tools/call");
    assert_eq!(s1["status"]["code"], 2);
    assert_eq!(
        find_otlp_attr(s1, "rpc.system").and_then(|v| v["stringValue"].as_str()),
        Some("mcp")
    );
    assert_eq!(
        find_otlp_attr(s1, "rpc.method").and_then(|v| v["stringValue"].as_str()),
        Some("tools/call")
    );

    // Span 2: WebSocket close event recorded.
    let s2 = &spans[2];
    assert_eq!(
        find_otlp_attr(s2, "network.protocol.name").and_then(|v| v["stringValue"].as_str()),
        Some("websocket")
    );
    assert_eq!(
        find_otlp_attr(s2, "wiretap.ws.frame_count").and_then(|v| v["intValue"].as_str()),
        Some("1")
    );
    assert_eq!(s2["events"][0]["name"], "websocket.close");

    // Deterministic output on repeat run + filter support.
    let again = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Otlp,
        out_path: None,
        filter: None,
    })?;
    assert_eq!(rendered, again);

    let filtered = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Otlp,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("proto:mcp")?),
    })?;
    let fdoc: Value = serde_json::from_str(&filtered)?;
    assert_eq!(
        fdoc["resourceSpans"][0]["scopeSpans"][0]["spans"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert!(out_path.is_file());
    assert_eq!(ExportFormat::parse("otlp")?, ExportFormat::Otlp);
    assert_eq!(ExportFormat::parse("OTLP")?, ExportFormat::Otlp);
    Ok(())
}

#[test]
fn otlp_export_maps_graphql_grpc_mcp_result_is_error_and_redacts_urls_and_verdicts() -> TestResult {
    let dir = TempDir::new("otlp-protocols")?;
    let log_path = dir.0.join("protocols.jsonl");

    let events = vec![
        // 1. GraphQL query returning HTTP 200 with GraphQL errors.
        WireEvent::Request {
            seq: 0,
            t: 1_000,
            id: 1,
            method: "POST".into(),
            path: "/graphql".into(),
            headers: BTreeMap::from([
                ("host".into(), "gql.example.test".into()),
                ("content-type".into(), "application/json".into()),
            ]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(
                r#"{"operationName":"GetUser","query":"query GetUser { user { id } }"}"#.into(),
            ),
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 1,
            t: 1_012,
            id: 1,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(r#"{"data":null,"errors":[{"message":"forbidden"}]}"#.into()),
            ms: 12.0,
            streamed: false,
        },
        // 2. HTTP/2 gRPC exchange returning nonzero grpc-status: 7.
        WireEvent::Request {
            seq: 2,
            t: 2_000,
            id: 2,
            method: "POST".into(),
            path: "/acme.Users/GetUser".into(),
            headers: BTreeMap::from([
                ("host".into(), "rpc.example.test".into()),
                ("content-type".into(), "application/grpc+proto".into()),
            ]),
            raw_headers: None,
            http_version: Some("HTTP/2.0".into()),
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 3,
            t: 2_025,
            id: 2,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::from([
                ("content-type".into(), "application/grpc+proto".into()),
                ("grpc-status".into(), "7".into()),
            ]),
            raw_headers: None,
            http_version: Some("HTTP/2.0".into()),
            body_base64: None,
            body: None,
            ms: 25.0,
            streamed: false,
        },
        // 3. MCP tool call returning nested result.isError = true (no top-level error).
        WireEvent::Request {
            seq: 4,
            t: 3_000,
            id: 3,
            method: "MCP RPC".into(),
            path: "tools/call".into(),
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(r#"{"jsonrpc":"2.0","id":9,"method":"tools/call"}"#.into()),
            side: "client".into(),
        },
        WireEvent::Response {
            seq: 5,
            t: 3_005,
            id: 3,
            side: "server".into(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(
                r#"{"jsonrpc":"2.0","id":9,"result":{"isError":true,"content":[{"type":"text","text":"boom"}]}}"#
                    .into(),
            ),
            ms: 5.0,
            streamed: false,
        },
        // 4. Uppercase scheme with userinfo + mixed-case header verdict + inline URL verdict.
        WireEvent::Request {
            seq: 6,
            t: 4_000,
            id: 4,
            method: "GET".into(),
            path: concat!(
                "HTTPS://alice:top-secret-pass",
                "@",
                "api.example.test:8443/v1/items?token=leak#frag"
            )
            .into(),
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 7,
            t: 4_005,
            id: 4,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: -5.0,
            streamed: false,
        },
        WireEvent::Verdict {
            seq: 8,
            t: 4_006,
            id: 4,
            outcome: "diverged".into(),
            reasons: vec![
                "Header Authorization: Bearer leaked-header-val".into(),
                concat!(
                    "upstream HTTPS://bob:inline-secret",
                    "@",
                    "internal.test/a?key=k1 failed"
                )
                .into(),
            ],
        },
    ];
    write_events(&log_path, &events)?;

    let rendered = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Otlp,
        out_path: None,
        filter: None,
    })?;

    for secret in [
        "top-secret-pass",
        "alice",
        "token=leak",
        "frag",
        "leaked-header-val",
        "inline-secret",
        "key=k1",
    ] {
        assert!(
            !rendered.contains(secret),
            "OTLP leaked {secret}: {rendered}"
        );
    }

    let doc: Value = serde_json::from_str(&rendered)?;
    let spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .ok_or("missing OTLP spans array")?;
    assert_eq!(spans.len(), 4);

    // GraphQL span
    assert_eq!(spans[0]["name"], "GraphQL query GetUser");
    assert_eq!(spans[0]["status"]["code"], 2);
    assert_eq!(
        find_otlp_attr(&spans[0], "graphql.operation.type").and_then(|v| v["stringValue"].as_str()),
        Some("query")
    );
    assert_eq!(
        find_otlp_attr(&spans[0], "graphql.operation.name").and_then(|v| v["stringValue"].as_str()),
        Some("GetUser")
    );
    assert_eq!(
        find_otlp_attr(&spans[0], "graphql.error.count").and_then(|v| v["intValue"].as_str()),
        Some("1")
    );

    // gRPC HTTP/2 span
    assert_eq!(spans[1]["name"], "gRPC /acme.Users/GetUser");
    assert_eq!(spans[1]["status"]["code"], 2);
    assert_eq!(
        find_otlp_attr(&spans[1], "network.protocol.name").and_then(|v| v["stringValue"].as_str()),
        Some("grpc")
    );
    assert_eq!(
        find_otlp_attr(&spans[1], "network.protocol.version")
            .and_then(|v| v["stringValue"].as_str()),
        Some("2.0")
    );
    assert_eq!(
        find_otlp_attr(&spans[1], "rpc.service").and_then(|v| v["stringValue"].as_str()),
        Some("acme.Users")
    );
    assert_eq!(
        find_otlp_attr(&spans[1], "rpc.method").and_then(|v| v["stringValue"].as_str()),
        Some("GetUser")
    );
    assert_eq!(
        find_otlp_attr(&spans[1], "rpc.grpc.status_code").and_then(|v| v["intValue"].as_str()),
        Some("7")
    );

    // MCP nested result.isError = true span
    assert_eq!(spans[2]["status"]["code"], 2);

    // Uppercase URL + negative duration clamped to startTimeUnixNano + redacted verdict
    assert_eq!(
        find_otlp_attr(&spans[3], "server.address").and_then(|v| v["stringValue"].as_str()),
        Some("api.example.test")
    );
    assert_eq!(
        find_otlp_attr(&spans[3], "url.path").and_then(|v| v["stringValue"].as_str()),
        Some("/v1/items")
    );
    assert_eq!(spans[3]["startTimeUnixNano"], "4000000000");
    assert_eq!(spans[3]["endTimeUnixNano"], "4000000000");
    let verdict_reasons = &spans[3]["events"][0]["attributes"][1]["value"]["arrayValue"]["values"];
    assert_eq!(
        verdict_reasons[0]["stringValue"],
        "header Authorization: [redacted]"
    );
    assert_eq!(
        verdict_reasons[1]["stringValue"],
        "upstream internal.test/a failed"
    );

    // Non-finite and overflowing durations clamp cleanly without panicking.
    let edge_exchanges = super::pair_exchanges(vec![
        WireEvent::Request {
            seq: 0,
            t: 100,
            id: 1,
            method: "GET".into(),
            path: "/nan".into(),
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 1,
            t: 101,
            id: 1,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: f64::NAN,
            streamed: false,
        },
        WireEvent::Request {
            seq: 2,
            t: 200,
            id: 2,
            method: "GET".into(),
            path: "/huge".into(),
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 3,
            t: 201,
            id: 2,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 1e30,
            streamed: false,
        },
    ]);
    let edge_json = super::otlp::render(&edge_exchanges, &BTreeMap::new(), None)?;
    let edge_doc: Value = serde_json::from_str(&edge_json)?;
    let edge_spans = edge_doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .ok_or("missing edge spans")?;
    assert_eq!(edge_spans[0]["startTimeUnixNano"], "100000000");
    assert_eq!(edge_spans[0]["endTimeUnixNano"], "100000000");
    assert_eq!(edge_spans[1]["endTimeUnixNano"], u64::MAX.to_string());
    Ok(())
}

#[test]
fn otlp_export_isolates_concatenated_sessions_with_reused_exchange_ids() -> TestResult {
    let dir = TempDir::new("otlp-multisession")?;
    let log_path = dir.0.join("concat.jsonl");

    let events = vec![
        // Session 0: exchange id = 1 is an Anthropic SSE stream.
        WireEvent::Request {
            seq: 0,
            t: 1_000,
            id: 1,
            method: "POST".into(),
            path: "/v1/messages".into(),
            headers: BTreeMap::from([
                ("Host".into(), "api.anthropic.com".into()),
                ("Content-Type".into(), "application/json".into()),
            ]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(r#"{"model":"claude-sonnet-4-5","stream":true}"#.into()),
            side: "upstream".into(),
        },
        // Interim 100 Continue must not consume the pending request in CaptureReplayer.
        WireEvent::Response {
            seq: 1,
            t: 1_005,
            id: 1,
            side: "upstream".into(),
            status: 100,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 5.0,
            streamed: false,
        },
        WireEvent::Response {
            seq: 2,
            t: 1_100,
            id: 1,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::from([("Content-Type".into(), "text/event-stream".into())]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 100.0,
            streamed: true,
        },
        WireEvent::Note {
            seq: 3,
            t: 1_035,
            text: "sse[1] event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_s0\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":10}}}\n\n".into(),
        },
        // Session 1 (seq resets to 0): reuses exchange id = 1 for an unrelated health check.
        WireEvent::Request {
            seq: 0,
            t: 5_000,
            id: 1,
            method: "GET".into(),
            path: "/v1/health".into(),
            headers: BTreeMap::from([("host".into(), "app.example.test".into())]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 1,
            t: 5_004,
            id: 1,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some("ok".into()),
            ms: 4.0,
            streamed: false,
        },
    ];
    write_events(&log_path, &events)?;

    let rendered = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Otlp,
        out_path: None,
        filter: None,
    })?;
    let doc: Value = serde_json::from_str(&rendered)?;
    let spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .ok_or("missing multi-session spans")?;
    assert_eq!(spans.len(), 2);

    // Session 0 gets Anthropic attributes + deterministic ttfe_ms (1035 - 1000 = 35).
    assert_eq!(
        find_otlp_attr(&spans[0], "gen_ai.system").and_then(|v| v["stringValue"].as_str()),
        Some("anthropic")
    );
    assert_eq!(
        find_otlp_attr(&spans[0], "wiretap.stream.ttfe_ms").and_then(|v| v["intValue"].as_str()),
        Some("35")
    );

    // Session 1 must NOT inherit Session 0's stream summary or share traceId/spanId.
    assert!(find_otlp_attr(&spans[1], "gen_ai.system").is_none());
    assert!(find_otlp_attr(&spans[1], "wiretap.stream.ttfe_ms").is_none());
    assert_ne!(spans[0]["spanId"], spans[1]["spanId"]);
    assert_ne!(spans[0]["traceId"], spans[1]["traceId"]);
    Ok(())
}

#[test]
fn mermaid_svg_export_renders_redacted_standalone_svg_with_fallback_parity() -> TestResult {
    let dir = TempDir::new("mermaid-svg")?;
    let log_path = dir.0.join("capture.jsonl");
    let out_path = dir.0.join("diagram.svg");
    let mut events = sample_events();
    events.push(WireEvent::Request {
        seq: 4,
        t: 3_000,
        id: 3,
        method: "GET".into(),
        path: concat!(
            "HTTPS://user:secret-userinfo",
            "@",
            "peer.example.test/v1/check?token=query-leak#frag"
        )
        .into(),
        headers: BTreeMap::from([("authorization".into(), "Bearer header-leak".into())]),
        raw_headers: None,
        http_version: Some("HTTP/2.0".into()),
        body_base64: None,
        body: Some("raw-body-secret-marker".into()),
        side: "upstream".into(),
    });
    events.push(WireEvent::Response {
        seq: 5,
        t: 3_020,
        id: 3,
        side: "upstream".into(),
        status: 200,
        headers: BTreeMap::new(),
        raw_headers: None,
        http_version: Some("HTTP/2.0".into()),
        body_base64: None,
        body: Some("raw-resp-secret-marker".into()),
        ms: 20.0,
        streamed: false,
    });
    write_events(&log_path, &events)?;

    assert_eq!(
        ExportFormat::parse("mermaid-svg")?,
        ExportFormat::MermaidSvg
    );

    let svg = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::MermaidSvg,
        out_path: Some(out_path.to_string_lossy().into_owned()),
        filter: None,
    })?;
    assert!(svg.contains("<svg"), "missing <svg root: {svg}");
    assert!(svg.contains("</svg>"), "missing </svg> close: {svg}");
    assert!(!svg.contains("<script"), "SVG must not contain scripts");
    assert!(svg.contains("api.example.test"), "missing endpoint host");
    assert!(svg.contains("peer.example.test"), "missing peer host");
    // Verify request labels actually rendered (not truncated by Mermaid `#` comments).
    assert!(
        svg.contains("/v1/items") && svg.contains("/v1/health") && svg.contains("/v1/check"),
        "request paths missing from rendered SVG: {svg}"
    );
    assert!(
        svg.contains("POST") && svg.contains("GET"),
        "HTTP methods missing from SVG"
    );
    for secret in [
        "super-secret-token",
        "secret-userinfo",
        "query-leak",
        "header-leak",
        "raw-body-secret-marker",
        "raw-resp-secret-marker",
        "o'reilly",
    ] {
        assert!(!svg.contains(secret), "mermaid-svg leaked {secret}");
    }
    assert!(out_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "exported SVG must have 0600 permissions");
    }

    // Exercise the pure-Rust fallback SVG renderer directly even when scene-export is active.
    let exchanges = super::pair_exchanges(events);
    let (participants, rows) =
        super::mermaid::collect_sequence_rows(&exchanges, &BTreeMap::new(), None, 64);
    let fallback_svg = super::mermaid::render_fallback_svg(&participants, &rows);
    assert!(fallback_svg.starts_with("<svg "));
    assert!(fallback_svg.contains("api.example.test"));
    assert!(fallback_svg.contains("503"));
    assert!(!fallback_svg.contains("query-leak"));

    // Filter narrows exported exchanges.
    let filtered_svg = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::MermaidSvg,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("status>=500")?),
    })?;
    assert!(filtered_svg.contains("503"));
    assert!(!filtered_svg.contains("peer.example.test"));

    // Adversarial Mermaid directive injection & uppercase-scheme gRPC userinfo redaction.
    let adv_path = dir.0.join("adversarial.jsonl");
    let adv_events = vec![
        WireEvent::Request {
            seq: 0,
            t: 1_000,
            id: 1,
            method: "POST".into(),
            path: "/v1/%%{wrap}%%/%%{unclosed !\u{2028}-->end#bad;semi".into(),
            headers: BTreeMap::from([("host".into(), "first.example.test".into())]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 1,
            t: 1_010,
            id: 1,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 10.0,
            streamed: false,
        },
        WireEvent::Request {
            seq: 2,
            t: 2_000,
            id: 2,
            method: "POST".into(),
            path: concat!(
                "HTTPS://grpcuser:grpc-secret-pass",
                "@",
                "rpc.example.test/acme.Users/GetUser?token=grpc-query-leak"
            )
            .into(),
            headers: BTreeMap::from([("content-type".into(), "application/grpc+proto".into())]),
            raw_headers: None,
            http_version: Some("HTTP/2.0".into()),
            body_base64: None,
            body: None,
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 3,
            t: 2_015,
            id: 2,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::from([
                ("content-type".into(), "application/grpc+proto".into()),
                ("grpc-status".into(), "0".into()),
            ]),
            raw_headers: None,
            http_version: Some("HTTP/2.0".into()),
            body_base64: None,
            body: None,
            ms: 15.0,
            streamed: false,
        },
    ];
    write_events(&adv_path, &adv_events)?;

    let adv_svg = export_capture(&ExportOptions {
        log_path: adv_path.to_string_lossy().into_owned(),
        format: ExportFormat::MermaidSvg,
        out_path: None,
        filter: None,
    })?;
    assert!(
        adv_svg.contains("acme.Users/GetUser"),
        "trailing exchange after %%{{ injection must still render: {adv_svg}"
    );
    assert!(!adv_svg.contains("grpc-secret-pass"));
    assert!(!adv_svg.contains("grpcuser"));
    assert!(!adv_svg.contains("grpc-query-leak"));

    let adv_pdf = super::export_capture_bytes(&ExportOptions {
        log_path: adv_path.to_string_lossy().into_owned(),
        format: ExportFormat::Pdf,
        out_path: None,
        filter: None,
    })?;
    let adv_pdf_text = String::from_utf8_lossy(&adv_pdf);
    assert!(adv_pdf_text.contains("acme.Users/GetUser"));
    assert!(!adv_pdf_text.contains("grpc-secret-pass"));
    assert!(!adv_pdf_text.contains("grpcuser"));
    assert!(!adv_pdf_text.contains("grpc-query-leak"));
    Ok(())
}

#[test]
fn pdf_export_builds_valid_multipage_redacted_report_with_exact_xref() -> TestResult {
    let dir = TempDir::new("pdf-report")?;
    let log_path = dir.0.join("many.jsonl");
    let out_path = dir.0.join("report.pdf");

    let mut events = Vec::with_capacity(44);
    for idx in 0..22u64 {
        let id = idx + 1;
        events.push(WireEvent::Request {
            seq: idx * 2,
            t: 1_000 + idx * 50,
            id,
            method: "POST".into(),
            path: format!("/v1/op/{id}?api_key=pdf-query-secret-{id}#frag"),
            headers: BTreeMap::from([
                ("host".into(), "api.example.test".into()),
                ("authorization".into(), "Bearer pdf-header-secret".into()),
            ]),
            raw_headers: None,
            http_version: Some("HTTP/1.1".into()),
            body_base64: None,
            body: Some(format!("pdf-body-secret-{id}")),
            side: "upstream".into(),
        });
        events.push(WireEvent::Response {
            seq: idx * 2 + 1,
            t: 1_020 + idx * 50,
            id,
            side: "upstream".into(),
            status: if idx == 5 { 502 } else { 200 },
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: Some("HTTP/1.1".into()),
            body_base64: None,
            body: Some("pdf-resp-secret".into()),
            ms: 10.0 + (idx as f64) * 3.5,
            streamed: false,
        });
    }
    write_events(&log_path, &events)?;

    assert_eq!(ExportFormat::parse("pdf")?, ExportFormat::Pdf);
    assert!(ExportFormat::Pdf.is_binary());

    // String API rejects binary PDF explicitly.
    let err = export_capture(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Pdf,
        out_path: None,
        filter: None,
    })
    .err()
    .ok_or("expected export_capture to reject binary PDF")?;
    assert!(err.contains("binary"), "{err}");

    let bytes = super::export_capture_bytes(&ExportOptions {
        log_path: log_path.to_string_lossy().into_owned(),
        format: ExportFormat::Pdf,
        out_path: Some(out_path.to_string_lossy().into_owned()),
        filter: None,
    })?;
    assert!(bytes.starts_with(b"%PDF-1.4\n"));
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("/Type /Catalog"));
    assert!(
        text.contains("/Count 2 "),
        "expected 2 pages for 22 rows: {text}"
    );
    assert!(text.contains("Genesis Wiretap - Protocol Incident Report"));
    assert!(
        text.contains("#1)") && text.contains("#22)"),
        "all 22 exchanges must appear across pages"
    );
    assert!(text.ends_with("%%EOF\n"));

    // Verify startxref points directly to "xref\n" and every xref object offset points to "<n> 0 obj".
    let startxref_marker = "startxref\n";
    let sx_pos = text.rfind(startxref_marker).ok_or("missing startxref")?;
    let sx_val: usize = text[sx_pos + startxref_marker.len()..]
        .lines()
        .next()
        .ok_or("missing xref offset value")?
        .trim()
        .parse()?;
    assert!(
        bytes
            .get(sx_val..)
            .is_some_and(|s| s.starts_with(b"xref\n")),
        "startxref offset {sx_val} did not point to xref"
    );
    let xref_block = &text[sx_val..sx_pos];
    let mut obj_num = 1usize;
    for line in xref_block.lines().skip(3) {
        if line.starts_with("trailer") {
            break;
        }
        if line.ends_with(" n ") || line.ends_with(" n") {
            let off: usize = line
                .split_whitespace()
                .next()
                .ok_or("missing xref offset")?
                .parse()?;
            let expected = format!("{obj_num} 0 obj\n");
            assert!(
                bytes
                    .get(off..)
                    .is_some_and(|slice| slice.starts_with(expected.as_bytes())),
                "object {obj_num} offset {off} mismatch"
            );
            obj_num += 1;
        }
    }
    assert_eq!(
        obj_num, 11,
        "expected 6 base + 2*2 page objects = 10 objects"
    );

    // Privacy: zero secrets leaked.
    for secret in [
        "pdf-query-secret-1",
        "pdf-header-secret",
        "pdf-body-secret-1",
        "pdf-resp-secret",
    ] {
        assert!(!text.contains(secret), "PDF leaked {secret}");
    }
    assert!(out_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "exported PDF must have 0600 permissions");
    }

    // Filtered PDF must exclude LLM stream counts/tokens from filtered-out exchanges.
    let llm_log = dir.0.join("llm-filter.jsonl");
    let llm_events = vec![
        WireEvent::Request {
            seq: 0,
            t: 1_000,
            id: 1,
            method: "POST".into(),
            path: "/v1/messages".into(),
            headers: BTreeMap::from([
                ("host".into(), "api.anthropic.com".into()),
                ("content-type".into(), "application/json".into()),
            ]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(r#"{"model":"claude-sonnet-4-5","stream":true}"#.into()),
            side: "upstream".into(),
        },
        WireEvent::Response {
            seq: 1,
            t: 1_050,
            id: 1,
            side: "upstream".into(),
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            ms: 50.0,
            streamed: true,
        },
        WireEvent::Note {
            seq: 2,
            t: 1_020,
            text: "sse[1] event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":77}}}\n\n".into(),
        },
        WireEvent::Note {
            seq: 3,
            t: 1_045,
            text: "sse[1] event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":33}}\n\n".into(),
        },
    ];
    write_events(&llm_log, &llm_events)?;
    let filtered_pdf = super::export_capture_bytes(&ExportOptions {
        log_path: llm_log.to_string_lossy().into_owned(),
        format: ExportFormat::Pdf,
        out_path: None,
        filter: Some(FilterExpr::parse_strict("status>=500")?),
    })?;
    let filtered_pdf_text = String::from_utf8_lossy(&filtered_pdf);
    assert!(
        filtered_pdf_text.contains("Exchanges: 0") && filtered_pdf_text.contains("LLM streams: 0"),
        "filtered-out LLM stream leaked into PDF summary: {filtered_pdf_text}"
    );
    assert!(
        filtered_pdf_text.contains("LLM tokens: in=0 out=0"),
        "filtered-out LLM tokens leaked into PDF summary: {filtered_pdf_text}"
    );
    Ok(())
}
