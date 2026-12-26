//! Deterministic replay of captured HTTP exchanges against a test target.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::bounded_io;
use crate::compare::{Captured, compare};
use crate::contracts::{MAX_RESPONSE_BYTES, REQUEST_TIMEOUT_MS};
use crate::http_client::HttpClient;
use crate::log::{
    WireEvent, header_pairs, is_hop_by_hop, is_request_framing, is_sensitive_header,
    is_truncated_marker,
};

fn is_valid_replay_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//")
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_replayable_http_method(method: &str) -> bool {
    !method.is_empty()
        && !method.eq_ignore_ascii_case("RPC")
        && !method.eq_ignore_ascii_case("NOTIFY")
        && method.bytes().all(is_http_token_byte)
        && http::Method::from_bytes(method.as_bytes()).is_ok()
}

fn extract_replay_path(path: &str) -> Option<String> {
    if path.starts_with('/') {
        return is_valid_replay_path(path).then(|| path.to_string());
    }
    let uri = path.parse::<axum::http::Uri>().ok()?;
    let scheme = uri.scheme_str()?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = uri.authority()?;
    if authority.host().is_empty() || authority.as_str().contains('@') {
        return None;
    }
    let path_and_query = uri
        .path_and_query()
        .map(axum::http::uri::PathAndQuery::as_str)
        .unwrap_or("/");
    let normalized = if path_and_query.is_empty() {
        "/"
    } else {
        path_and_query
    };
    is_valid_replay_path(normalized).then(|| normalized.to_string())
}

#[derive(Clone)]
struct CapturedRequest {
    id: u64,
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    raw_headers: Option<Vec<(String, String)>>,
    body: Option<String>,
}

struct CapturedExchange {
    request: CapturedRequest,
    expected: Option<Captured>,
}

pub async fn run(target: &str, capture_path: &str) -> Result<Value, String> {
    let mut exchanges = Vec::new();
    let mut pending: HashMap<u64, VecDeque<usize>> = HashMap::new();
    bounded_io::stream_wire_events_from_path(
        capture_path,
        MAX_RESPONSE_BYTES,
        bounded_io::MAX_JSONL_RECORDS,
        |_line_no, event| {
            match event {
                WireEvent::Request {
                    id,
                    method,
                    path,
                    headers,
                    raw_headers,
                    body,
                    side,
                    ..
                } => {
                    let replay_path = if side == "upstream" {
                        is_valid_replay_path(&path).then_some(path)
                    } else if matches!(side.as_str(), "client" | "intercept")
                        && is_replayable_http_method(&method)
                    {
                        extract_replay_path(&path)
                    } else {
                        None
                    };
                    if let Some(replay_path) = replay_path {
                        // IDs are unique within one WireLog. A still-pending duplicate
                        // can only come from a later process appending to the file.
                        pending.remove(&id);
                        let index = exchanges.len();
                        exchanges.push(CapturedExchange {
                            request: CapturedRequest {
                                id,
                                method,
                                path: replay_path,
                                headers,
                                raw_headers,
                                body,
                            },
                            expected: None,
                        });
                        pending.entry(id).or_default().push_back(index);
                    }
                }
                WireEvent::Response {
                    id,
                    status,
                    headers,
                    body,
                    side,
                    streamed,
                    ..
                } if !streamed && matches!(side.as_str(), "upstream" | "server" | "intercept") => {
                    let index = pending.get_mut(&id).and_then(VecDeque::pop_front);
                    if let Some(exchange) = index.and_then(|index| exchanges.get_mut(index)) {
                        exchange.expected = Some(Captured {
                            status,
                            headers,
                            body: body.unwrap_or_default(),
                        });
                    }
                }
                _ => {}
            }
            Ok(())
        },
    )
    .map_err(|error| match error.strip_prefix(capture_path) {
        Some(rest) if rest.starts_with(" line ") => format!("capture{rest}"),
        _ => error,
    })?;
    if exchanges.is_empty() {
        return Err("capture has no replayable HTTP request events".to_string());
    }

    let total = u32::try_from(exchanges.len()).map_err(|_| "too many replay exchanges")?;
    let client = HttpClient::builder()
        .timeout(Duration::from_millis(REQUEST_TIMEOUT_MS))
        .build()
        .map_err(|error| error.to_string())?;
    let mut steps = Vec::new();
    let mut passed = 0u32;
    let mut errors = 0u32;
    for exchange in &exchanges {
        let request = &exchange.request;
        let Some(expected) = &exchange.expected else {
            errors += 1;
            steps.push(json!({
                "id": request.id,
                "method": request.method,
                "path": request.path,
                "ok": false,
                "failures": ["captured response is missing"]
            }));
            continue;
        };
        if is_truncated_marker(&expected.body) {
            errors += 1;
            steps.push(json!({
                "id": request.id,
                "method": request.method,
                "path": request.path,
                "ok": false,
                "failures": ["captured response body was truncated and is not comparable"]
            }));
            continue;
        }
        if request.body.as_deref().is_some_and(is_truncated_marker) {
            errors += 1;
            steps.push(json!({
                "id": request.id,
                "method": request.method,
                "path": request.path,
                "ok": false,
                "failures": ["captured request body was truncated and cannot be replayed"]
            }));
            continue;
        }

        if !is_valid_replay_path(&request.path) {
            errors += 1;
            steps.push(json!({
                "id": request.id,
                "method": request.method,
                "path": request.path,
                "ok": false,
                "failures": [format!("invalid captured path {:?}: path must start with '/' and not '//'", request.path)]
            }));
            continue;
        }
        let url = format!("{}{}", target.trim_end_matches('/'), request.path);
        let method = request
            .method
            .parse::<http::Method>()
            .map_err(|error| format!("invalid captured method {:?}: {error}", request.method))?;
        let mut builder = client.request(method, &url);
        let mut stripped_headers = Vec::new();
        for (name, value) in header_pairs(&request.headers, &request.raw_headers) {
            if is_sensitive_header(name) {
                stripped_headers.push(name.to_string());
            } else if !is_hop_by_hop(name) && !is_request_framing(name) {
                builder = builder.header(name, value);
            }
        }
        if let Some(body) = &request.body {
            builder = builder.body(body.clone());
        }

        let started = Instant::now();
        match builder.send().await {
            Ok(response) => {
                let status = response.status().as_u16();
                let headers = response
                    .headers()
                    .iter()
                    .filter_map(|(name, value)| {
                        value
                            .to_str()
                            .ok()
                            .map(|value| (name.as_str().to_string(), value.to_string()))
                    })
                    .collect();
                let body = bounded_io::response_text(response, MAX_RESPONSE_BYTES).await?;
                let actual = Captured {
                    status,
                    headers,
                    body,
                };
                let comparison = compare(expected, &actual);
                if comparison.matched {
                    passed += 1;
                }
                steps.push(json!({
                    "id": request.id,
                    "method": request.method,
                    "path": request.path,
                    "ok": comparison.matched,
                    "status": status,
                    "ms": (started.elapsed().as_secs_f64() * 100_000.0).round() / 100.0,
                    "stripped_headers": stripped_headers,
                    "failures": comparison.reasons,
                }));
            }
            Err(error) => {
                errors += 1;
                steps.push(json!({
                    "id": request.id,
                    "method": request.method,
                    "path": request.path,
                    "ok": false,
                    "failures": [format!("request failed: {error}")]
                }));
            }
        }
    }

    let score = (f64::from(passed) / f64::from(total)) * 100.0;
    Ok(json!({
        "target": target,
        "source_capture": capture_path,
        "passed": passed,
        "total": total,
        "errors": errors,
        "score_percent": (score * 10.0).round() / 10.0,
        "steps": steps,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::http::HeaderMap;
    use axum::routing::get;
    use axum::{Json, Router};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    async fn target(headers: HeaderMap) -> (axum::http::StatusCode, Json<Value>) {
        let framing = |name| headers.get(name).and_then(|value| value.to_str().ok());
        if headers.contains_key("keep-alive")
            || framing("host") == Some("captured.invalid")
            || framing("content-length") == Some("999")
        {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "captured framing" })),
            );
        }
        if headers.contains_key("authorization") {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false })),
            );
        }
        (axum::http::StatusCode::OK, Json(json!({ "ok": true })))
    }

    /// A capture that cannot be read in full sends nothing.
    #[tokio::test]
    async fn reader_policy_is_bounded() -> TestResult {
        let path = std::env::temp_dir().join(format!("wiretap-replay-read-{}", std::process::id()));
        let file = path.to_str().ok_or("path not utf-8")?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("http://{}", listener.local_addr()?);
        // The first line is executable, so only the bad line can stop it.
        std::fs::write(
            &path,
            concat!(
                r#"{"ev":"request","seq":1,"t":0,"id":1,"method":"GET","path":"/","headers":{},"side":"upstream"}"#,
                "\n{\"ev\":\"response\"\n"
            ),
        )?;
        let malformed = tokio::select! {
            incoming = listener.accept() => Err(format!("a request was sent: {incoming:?}")),
            result = run(&target, file) => result,
        };
        std::fs::File::create(&path)?.set_len(u64::try_from(MAX_RESPONSE_BYTES)? + 1)?;
        let oversized = run(&target, file).await;
        std::fs::remove_file(&path)?;
        assert!(malformed.is_err_and(|error| error.contains("capture line 2:")));
        assert!(oversized.is_err_and(|error| error.contains("4194304 byte limit")));
        Ok(())
    }

    #[tokio::test]
    async fn replay_counts_notes_but_not_blank_lines() -> TestResult {
        use std::io::Write;

        let path = std::env::temp_dir().join(format!("wiretap-replay-cap-{}", std::process::id()));
        let file = path.to_str().ok_or("path not utf-8")?;
        let mut capture = std::fs::File::create_new(&path)?;
        // The prefix is executable. Even this first pair must not reach the
        // listener when the final note exceeds the record budget.
        capture.write_all(br#"{"ev":"request","seq":1,"t":0,"id":1,"method":"GET","path":"/","headers":{},"side":"upstream"}"#)?;
        capture.write_all(b"\n")?;
        capture.write_all(br#"{"ev":"response","seq":2,"t":1,"id":1,"status":200,"headers":{},"ms":1,"streamed":false,"side":"upstream"}"#)?;
        let note = "\n{\"ev\":\"note\",\"seq\":0,\"t\":0,\"text\":\"\"}\n";
        capture.write_all(note.repeat(99_998).as_bytes())?;
        let exact = run("", file).await;
        capture.write_all(note.as_bytes())?;
        drop(capture);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("http://{}", listener.local_addr()?);
        let excess = tokio::select! {
            incoming = listener.accept() => Err(format!("unexpected connection: {incoming:?}")),
            result = run(&target, file) => result,
        };
        let expected_excess = format!("{file} exceeds the 100000 record limit");
        std::fs::remove_file(&path)?;
        let report = exact?;
        assert_eq!(report.get("total"), Some(&json!(1)));
        assert_eq!(report.get("errors"), Some(&json!(1)));
        assert_eq!(excess.err().as_deref(), Some(expected_excess.as_str()));
        Ok(())
    }

    #[tokio::test]
    async fn replay_refuses_cut_bodies_without_sending_them() -> TestResult {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("http://{}", listener.local_addr()?);
        let cut = format!("prefix{}", crate::log::truncation_marker(9_000_000));
        let event = |ev: &str, id: u64, body: &str| {
            json!({"ev": ev, "seq": id, "t": 0, "id": id, "side": "upstream", "headers": {},
                "body": body, "method": "POST", "path": "/", "status": 200, "ms": 1.0,
                "streamed": false})
        };
        let rows = [
            event("request", 1, "whole"),
            event("response", 1, &cut),
            event("request", 2, &cut),
            event("response", 2, "whole"),
        ];
        let path = std::env::temp_dir().join(format!("wiretap-cut-{}", std::process::id()));
        std::fs::write(&path, rows.map(|row| row.to_string()).join("\n"))?;
        let file = path.to_str().ok_or("path not utf-8")?;
        let report = tokio::select! {
            incoming = listener.accept() => Err(format!("a cut body was sent: {incoming:?}")),
            result = run(&target, file) => result,
        };
        std::fs::remove_file(&path)?;
        let report = report?;
        assert_eq!(report["errors"], 2);
        for (step, part) in [
            (0, "response body was truncated"),
            (1, "request body was truncated"),
        ] {
            let reason = report["steps"][step]["failures"][0].as_str();
            assert!(
                reason.is_some_and(|reason| reason.contains(part)),
                "{report}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn replay_strips_credentials_and_matches_the_baseline() -> TestResult {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, Router::new().route("/probe", get(target))).await;
        });
        let capture_path = std::env::temp_dir().join(format!(
            "genesis-wiretap-replay-{}-{}.jsonl",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let request = WireEvent::Request {
            seq: 1,
            t: 0,
            id: 7,
            method: "GET".to_string(),
            path: "/probe".to_string(),
            // The client frames the new request. A captured length or host
            // would corrupt it, whatever case the producer recorded.
            headers: BTreeMap::from(
                [
                    ("authorization", "Bearer captured-secret"),
                    ("Host", "captured.invalid"),
                    ("Content-Length", "999"),
                    ("Keep-Alive", "timeout=9"),
                ]
                .map(|(name, value)| (name.to_string(), value.to_string())),
            ),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".to_string(),
        };
        let response = WireEvent::Response {
            seq: 2,
            t: 1,
            id: 7,
            side: "upstream".to_string(),
            status: 200,
            headers: BTreeMap::from([("content-type".to_string(), "application/json".to_string())]),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(r#"{"ok":true}"#.to_string()),
            ms: 1.0,
            streamed: false,
        };
        std::fs::write(
            &capture_path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&request)?,
                serde_json::to_string(&response)?
            ),
        )?;

        let report = run(&format!("http://{addr}"), &capture_path.to_string_lossy()).await;
        let _ = std::fs::remove_file(&capture_path);
        server.abort();
        let report = report?;
        if report.get("score_percent").and_then(Value::as_f64) != Some(100.0) {
            return Err(format!("replay did not match baseline: {report}").into());
        }
        if report
            .pointer("/steps/0/stripped_headers/0")
            .and_then(Value::as_str)
            != Some("authorization")
        {
            return Err("replay did not report credential stripping".into());
        }
        Ok(())
    }

    #[tokio::test]
    async fn replay_refuses_redirects_and_scheme_relative_paths() -> TestResult {
        use axum::http::{HeaderValue, StatusCode, header::LOCATION};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let trap_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let trap_addr = trap_listener.local_addr()?;
        let trap_hits = Arc::new(AtomicUsize::new(0));
        let trap_hits_server = Arc::clone(&trap_hits);
        let trap_server = tokio::spawn(async move {
            let app = Router::new().fallback(get(move || {
                let counter = Arc::clone(&trap_hits_server);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }));
            let _ = axum::serve(trap_listener, app).await;
        });

        let redirect_target = format!("http://{trap_addr}/escaped");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/redirect",
                get(move || {
                    let location = redirect_target.clone();
                    async move {
                        let mut headers = HeaderMap::new();
                        if let Ok(value) = HeaderValue::from_str(&location) {
                            headers.insert(LOCATION, value);
                        }
                        (StatusCode::FOUND, headers, "redirecting")
                    }
                }),
            );
            let _ = axum::serve(listener, app).await;
        });

        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let mixed_path = std::env::temp_dir().join(format!(
            "wiretap-replay-redirect-{}-{stamp}.jsonl",
            std::process::id()
        ));
        let scheme_rel_only_path = std::env::temp_dir().join(format!(
            "wiretap-replay-scheme-rel-{}-{stamp}.jsonl",
            std::process::id()
        ));

        let mixed_events = [
            WireEvent::Request {
                seq: 1,
                t: 0,
                id: 1,
                method: "GET".to_string(),
                path: "/redirect".to_string(),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "upstream".to_string(),
            },
            WireEvent::Response {
                seq: 2,
                t: 1,
                id: 1,
                side: "upstream".to_string(),
                status: 302,
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "text/plain; charset=utf-8".to_string(),
                )]),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some("redirecting".to_string()),
                ms: 1.0,
                streamed: false,
            },
            WireEvent::Request {
                seq: 3,
                t: 2,
                id: 2,
                method: "GET".to_string(),
                path: format!("//{trap_addr}/scheme-relative"),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "upstream".to_string(),
            },
            WireEvent::Response {
                seq: 4,
                t: 3,
                id: 2,
                side: "upstream".to_string(),
                status: 200,
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some("ok".to_string()),
                ms: 1.0,
                streamed: false,
            },
        ];
        let mut mixed_body = String::new();
        for event in &mixed_events {
            mixed_body.push_str(&serde_json::to_string(event)?);
            mixed_body.push('\n');
        }
        std::fs::write(&mixed_path, mixed_body)?;

        let only_bad_events = [
            WireEvent::Request {
                seq: 1,
                t: 0,
                id: 1,
                method: "GET".to_string(),
                path: format!("//{trap_addr}/scheme-relative"),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "upstream".to_string(),
            },
            WireEvent::Response {
                seq: 2,
                t: 1,
                id: 1,
                side: "upstream".to_string(),
                status: 200,
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some("ok".to_string()),
                ms: 1.0,
                streamed: false,
            },
        ];
        let mut only_bad_body = String::new();
        for event in &only_bad_events {
            only_bad_body.push_str(&serde_json::to_string(event)?);
            only_bad_body.push('\n');
        }
        std::fs::write(&scheme_rel_only_path, only_bad_body)?;

        let base = format!("http://{addr}");
        let mixed_report = run(&base, mixed_path.to_str().ok_or("path not utf-8")?).await;
        let only_bad_result = run(
            &base,
            scheme_rel_only_path.to_str().ok_or("path not utf-8")?,
        )
        .await;
        let _ = std::fs::remove_file(&mixed_path);
        let _ = std::fs::remove_file(&scheme_rel_only_path);
        server.abort();
        trap_server.abort();

        let report = mixed_report?;
        assert_eq!(report["total"], json!(1));
        assert_eq!(report["passed"], json!(1));
        assert_eq!(report["errors"], json!(0));
        assert_eq!(report["steps"][0]["status"], json!(302));
        assert!(
            only_bad_result
                .err()
                .is_some_and(|error| error.contains("no replayable HTTP request events"))
        );
        assert!(!is_valid_replay_path("//evil.example/path"));
        assert!(!is_valid_replay_path("@evil.example/path"));
        assert!(is_valid_replay_path("/ok"));
        assert_eq!(trap_hits.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn replay_executes_intercept_capture_with_absolute_url_and_duplicate_raw_headers()
    -> TestResult {
        async fn items_handler(
            axum::extract::Query(query): axum::extract::Query<BTreeMap<String, String>>,
            headers: HeaderMap,
        ) -> (axum::http::StatusCode, Json<Value>) {
            if headers.contains_key("authorization")
                || headers.get("host").and_then(|v| v.to_str().ok()) == Some("api.example.com")
            {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "unexpected sensitive or framing header" })),
                );
            }
            let traces: Vec<String> = headers
                .get_all("x-trace")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .map(str::to_string)
                .collect();
            (
                axum::http::StatusCode::OK,
                Json(json!({
                    "a": query.get("a").cloned().unwrap_or_default(),
                    "traces": traces
                })),
            )
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                Router::new().route("/v1/items", get(items_handler)),
            )
            .await;
        });

        let expected_body = r#"{"a":"1","traces":["first","second"]}"#.to_string();
        let raw_hdrs = vec![
            ("x-trace".to_string(), "first".to_string()),
            ("x-trace".to_string(), "second".to_string()),
            ("authorization".to_string(), "Bearer secret".to_string()),
            ("host".to_string(), "api.example.com".to_string()),
        ];
        let map_hdrs = BTreeMap::from([
            ("x-trace".to_string(), "second".to_string()),
            ("authorization".to_string(), "Bearer secret".to_string()),
            ("host".to_string(), "api.example.com".to_string()),
        ]);
        let events = [
            WireEvent::Request {
                seq: 1,
                t: 0,
                id: 10,
                method: "GET".to_string(),
                path: "https://api.example.com/v1/items?a=1".to_string(),
                headers: map_hdrs.clone(),
                raw_headers: Some(raw_hdrs.clone()),
                http_version: None,
                body_base64: None,
                body: None,
                side: "client".to_string(),
            },
            WireEvent::Response {
                seq: 2,
                t: 2,
                id: 10,
                side: "server".to_string(),
                status: 200,
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "application/json".to_string(),
                )]),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some(expected_body.clone()),
                ms: 2.0,
                streamed: false,
            },
            WireEvent::Request {
                seq: 3,
                t: 4,
                id: 11,
                method: "GET".to_string(),
                path: "http://api.example.com/v1/items?a=1".to_string(),
                headers: map_hdrs,
                raw_headers: Some(raw_hdrs),
                http_version: None,
                body_base64: None,
                body: None,
                side: "intercept".to_string(),
            },
            WireEvent::Response {
                seq: 4,
                t: 6,
                id: 11,
                side: "intercept".to_string(),
                status: 200,
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "application/json".to_string(),
                )]),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some(expected_body),
                ms: 2.0,
                streamed: false,
            },
        ];

        let capture_path = std::env::temp_dir().join(format!(
            "wiretap-replay-intercept-{}-{}.jsonl",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let mut content = String::new();
        for event in &events {
            content.push_str(&serde_json::to_string(event)?);
            content.push('\n');
        }
        std::fs::write(&capture_path, content)?;

        let report = run(&format!("http://{addr}"), &capture_path.to_string_lossy()).await;
        let _ = std::fs::remove_file(&capture_path);
        server.abort();

        let report = report?;
        assert_eq!(report["score_percent"], json!(100.0), "{report}");
        assert_eq!(report["passed"], json!(2), "{report}");
        assert_eq!(report["total"], json!(2), "{report}");
        assert_eq!(report["errors"], json!(0), "{report}");
        assert_eq!(
            report.pointer("/steps/0/stripped_headers/0"),
            Some(&json!("authorization"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn replay_rejects_userinfo_urls_scheme_relative_paths_and_stdio_methods() -> TestResult {
        assert_eq!(
            extract_replay_path("https://api.example.com/v1/items?a=1").as_deref(),
            Some("/v1/items?a=1")
        );
        assert_eq!(
            extract_replay_path("https://api.example.com").as_deref(),
            Some("/")
        );
        assert_eq!(extract_replay_path("/ok").as_deref(), Some("/ok"));
        assert!(extract_replay_path(concat!("https://user", "@", "evil.com/x")).is_none());
        assert!(extract_replay_path(concat!("https://user:pass", "@", "evil.com/x")).is_none());
        assert!(extract_replay_path("//evil/x").is_none());
        assert!(extract_replay_path("https://api.example.com//evil/x").is_none());
        assert!(extract_replay_path("ftp://api.example.com/x").is_none());
        assert!(extract_replay_path("tools/list").is_none());

        assert!(is_replayable_http_method("GET"));
        assert!(is_replayable_http_method("POST"));
        assert!(!is_replayable_http_method("MCP RPC"));
        assert!(!is_replayable_http_method("MCP NOTIFY"));
        assert!(!is_replayable_http_method("RPC"));
        assert!(!is_replayable_http_method("NOTIFY"));
        assert!(!is_replayable_http_method("CLAUDE MESSAGE"));
        assert!(!is_replayable_http_method(""));

        let events = [
            WireEvent::Request {
                seq: 1,
                t: 0,
                id: 1,
                method: "GET".to_string(),
                path: concat!("https://user", "@", "evil.com/x").to_string(),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "client".to_string(),
            },
            WireEvent::Request {
                seq: 2,
                t: 1,
                id: 2,
                method: "GET".to_string(),
                path: "//evil/x".to_string(),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "client".to_string(),
            },
            WireEvent::Request {
                seq: 3,
                t: 2,
                id: 3,
                method: "MCP RPC".to_string(),
                path: "/tools/list".to_string(),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "client".to_string(),
            },
            WireEvent::Request {
                seq: 4,
                t: 3,
                id: 4,
                method: "RPC".to_string(),
                path: "https://api.example.com/rpc".to_string(),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "client".to_string(),
            },
            WireEvent::Request {
                seq: 5,
                t: 4,
                id: 5,
                method: "NOTIFY".to_string(),
                path: "https://api.example.com/notify".to_string(),
                headers: BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: None,
                side: "client".to_string(),
            },
        ];

        let capture_path = std::env::temp_dir().join(format!(
            "wiretap-replay-reject-{}-{}.jsonl",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let mut content = String::new();
        for event in &events {
            content.push_str(&serde_json::to_string(event)?);
            content.push('\n');
        }
        std::fs::write(&capture_path, content)?;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("http://{}", listener.local_addr()?);
        let result = tokio::select! {
            incoming = listener.accept() => Err(format!("unexpected connection: {incoming:?}")),
            outcome = run(&target, capture_path.to_str().ok_or("path not utf-8")?) => outcome,
        };
        let _ = std::fs::remove_file(&capture_path);

        let err = result
            .err()
            .ok_or("expected rejected capture to return error")?;
        assert!(
            err.contains("no replayable HTTP request events"),
            "unexpected error: {err}"
        );
        Ok(())
    }
}
