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
