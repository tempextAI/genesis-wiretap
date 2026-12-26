//! Shared dual-server compare runner used by both the CLI `compare` mode and
//! the MCP `wiretap_compare` tool. Replays a request JSONL at two servers and
//! reports the comparator verdicts.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Value, json};

use crate::bounded_io;
use crate::compare::{Captured, HEADER_ALLOWLIST, compare};
use crate::contracts::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, REQUEST_TIMEOUT_MS};
use crate::http_client::HttpClient;

#[derive(serde::Deserialize)]
struct RequestSpec {
    method: Option<String>,
    path: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    body: Option<Value>,
}

fn validate_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(format!(
            "invalid request path {path:?}: path must start with '/' and not '//'"
        ));
    }
    Ok(())
}

fn build_client(timeout: Duration) -> Result<HttpClient, String> {
    HttpClient::builder()
        .timeout(timeout)
        .build()
        .map_err(|error| format!("build HTTP client: {error}"))
}

async fn fire(
    client: &HttpClient,
    base: &str,
    spec: &RequestSpec,
) -> Result<(Captured, f64), String> {
    validate_path(&spec.path)?;
    let method = spec.method.as_deref().unwrap_or("GET");
    let url = format!("{}{}", base.trim_end_matches('/'), spec.path);
    let parsed_method = method
        .parse()
        .map_err(|error| format!("bad method {method:?}: {error}"))?;
    let mut req = client.request(parsed_method, &url);
    let has_content_type = spec
        .headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("content-type"));
    for (k, v) in &spec.headers {
        req = req.header(k, v);
    }
    if let Some(body) = &spec.body {
        if !has_content_type {
            req = req.header("content-type", "application/json");
        }
        req = req.body(body.to_string());
    }
    let started = std::time::Instant::now();
    let resp = req.send().await.map_err(|e| {
        if e.is_timeout() {
            format!("request timed out: {e}")
        } else {
            e.to_string()
        }
    })?;
    let status = resp.status().as_u16();
    let mut headers = BTreeMap::new();
    for h in HEADER_ALLOWLIST {
        if let Some(v) = resp.headers().get(h).and_then(|v| v.to_str().ok()) {
            headers.insert(h.to_string(), v.to_string());
        }
    }
    let body = bounded_io::response_text(resp, MAX_RESPONSE_BYTES).await?;
    Ok((
        Captured {
            status,
            headers,
            body,
        },
        started.elapsed().as_secs_f64() * 1000.0,
    ))
}

/// Run the compare; returns a JSON report:
/// `{ matched, diverged, errors, verdicts: [{path, outcome, reasons, a_ms, b_ms}] }`.
pub async fn run(a: &str, b: &str, requests_path: &str) -> Result<Value, String> {
    run_with_timeout(
        a,
        b,
        requests_path,
        Duration::from_millis(REQUEST_TIMEOUT_MS),
    )
    .await
}

async fn run_with_timeout(
    a: &str,
    b: &str,
    requests_path: &str,
    timeout: Duration,
) -> Result<Value, String> {
    let text = bounded_io::read_text(requests_path, MAX_REQUEST_BYTES)?;
    let requests = bounded_io::jsonl_records(&text, Some("//"))?;
    let client = build_client(timeout)?;
    let mut matched = 0u32;
    let mut diverged = 0u32;
    let mut errors = 0u32;
    let mut verdicts = Vec::new();
    for (index, line) in requests {
        let spec: RequestSpec = match serde_json::from_str(line) {
            Ok(s) => s,
            Err(e) => {
                errors += 1;
                verdicts.push(
                    json!({ "outcome": "error", "reasons": [format!("bad request line {}: {e}", index + 1)] }),
                );
                continue;
            }
        };
        match (fire(&client, a, &spec).await, fire(&client, b, &spec).await) {
            (Ok((ca, a_ms)), Ok((cb, b_ms))) => {
                let result = compare(&ca, &cb);
                if result.matched {
                    matched += 1
                } else {
                    diverged += 1
                }
                verdicts.push(json!({
                    "method": spec.method.as_deref().unwrap_or("GET"),
                    "path": spec.path,
                    "outcome": if result.matched { "identical" } else { "diverged" },
                    "reasons": result.reasons,
                    "a": { "status": ca.status, "ms": (a_ms * 100.0).round() / 100.0 },
                    "b": { "status": cb.status, "ms": (b_ms * 100.0).round() / 100.0 },
                }));
            }
            (ra, rb) => {
                errors += 1;
                verdicts.push(json!({
                    "method": spec.method.as_deref().unwrap_or("GET"),
                    "path": spec.path,
                    "outcome": "error",
                    "reasons": [format!("a={:?} b={:?}", ra.err(), rb.err())],
                }));
            }
        }
    }
    if verdicts.is_empty() {
        return Err("comparison corpus has no executable requests".into());
    }
    Ok(json!({ "matched": matched, "diverged": diverged, "errors": errors, "verdicts": verdicts }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use axum::Router;
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header::LOCATION};
    use axum::routing::{get, post};

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    static CORPUS_SEQ: AtomicU64 = AtomicU64::new(0);

    fn write_corpus(tag: &str, contents: &str) -> Result<std::path::PathBuf, std::io::Error> {
        let seq = CORPUS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wiretap-compare-{tag}-{}-{seq}.jsonl",
            std::process::id()
        ));
        std::fs::write(&path, contents)?;
        Ok(path)
    }

    #[tokio::test]
    async fn compare_refuses_redirects_and_rejects_userinfo_ssrf_paths() -> TestResult {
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

        let redirect_target = format!("http://{trap_addr}/secret");
        let observed_content_types: Arc<tokio::sync::Mutex<Vec<Vec<String>>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let observed_ct_server = Arc::clone(&observed_content_types);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let app = Router::new()
                .route(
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
                )
                .route(
                    "/echo-ct",
                    post(move |headers: HeaderMap| {
                        let recorder = Arc::clone(&observed_ct_server);
                        async move {
                            let values: Vec<String> = headers
                                .get_all("content-type")
                                .iter()
                                .filter_map(|v| v.to_str().ok().map(str::to_string))
                                .collect();
                            recorder.lock().await.push(values);
                            (StatusCode::OK, r#"{"ok":true}"#)
                        }
                    }),
                );
            let _ = axum::serve(listener, app).await;
        });

        let corpus_lines = [
            json!({"method": "GET", "path": "/redirect"}).to_string(),
            json!({"method": "GET", "path": format!("@{trap_addr}/userinfo-ssrf")}).to_string(),
            json!({"method": "GET", "path": format!("//{trap_addr}/scheme-relative")}).to_string(),
            json!({
                "method": "POST",
                "path": "/echo-ct",
                "headers": {"Content-Type": "application/merge-patch+json"},
                "body": {"k": "v"}
            })
            .to_string(),
        ]
        .join("\n");
        let corpus_path = write_corpus("redirect-ssrf", &corpus_lines)?;
        let base = format!("http://{addr}");
        let report = run(
            &base,
            &base,
            corpus_path.to_str().ok_or("path is not UTF-8")?,
        )
        .await;
        let _ = std::fs::remove_file(&corpus_path);
        server.abort();
        trap_server.abort();

        let report = report?;
        assert_eq!(report["matched"], json!(2));
        assert_eq!(report["diverged"], json!(0));
        assert_eq!(report["errors"], json!(2));
        assert_eq!(report["verdicts"][0]["outcome"], json!("identical"));
        assert_eq!(report["verdicts"][0]["a"]["status"], json!(302));
        assert_eq!(report["verdicts"][0]["b"]["status"], json!(302));
        assert_eq!(report["verdicts"][1]["outcome"], json!("error"));
        assert!(
            report["verdicts"][1]["reasons"][0]
                .as_str()
                .is_some_and(|reason| reason.contains("invalid request path"))
        );
        assert_eq!(report["verdicts"][2]["outcome"], json!("error"));
        assert!(
            report["verdicts"][2]["reasons"][0]
                .as_str()
                .is_some_and(|reason| reason.contains("invalid request path"))
        );
        assert_eq!(report["verdicts"][3]["outcome"], json!("identical"));
        assert_eq!(trap_hits.load(Ordering::SeqCst), 0);

        let recorded = observed_content_types.lock().await;
        assert_eq!(recorded.len(), 2);
        assert_eq!(
            recorded[0],
            vec!["application/merge-patch+json".to_string()]
        );
        assert_eq!(
            recorded[1],
            vec!["application/merge-patch+json".to_string()]
        );
        Ok(())
    }

    #[tokio::test]
    async fn compare_enforces_request_timeout() -> TestResult {
        const MAX_STALLED_ACCEPTS: usize = 4;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let stalled_server = tokio::spawn(async move {
            let mut held = Vec::new();
            for _ in 0..MAX_STALLED_ACCEPTS {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        if let Ok((stream, _)) = accepted {
                            held.push(stream);
                        } else {
                            break;
                        }
                    }
                }
            }
            if !*stop_rx.borrow() {
                let _ = stop_rx.changed().await;
            }
            drop(held);
        });

        let corpus_path = write_corpus("timeout", r#"{"method":"GET","path":"/slow"}"#)?;
        let base = format!("http://{addr}");
        let started = std::time::Instant::now();
        let report = tokio::time::timeout(
            Duration::from_secs(5),
            run_with_timeout(
                &base,
                &base,
                corpus_path.to_str().ok_or("path is not UTF-8")?,
                Duration::from_millis(100),
            ),
        )
        .await;
        let elapsed = started.elapsed();
        let _ = stop_tx.send(true);
        let _ = stalled_server.await;
        let _ = std::fs::remove_file(&corpus_path);

        let report = report??;
        assert_eq!(report["matched"], json!(0));
        assert_eq!(report["errors"], json!(1));
        assert_eq!(report["verdicts"][0]["outcome"], json!("error"));
        assert!(
            report["verdicts"][0]["reasons"][0]
                .as_str()
                .is_some_and(|reason| reason.contains("timed out")),
            "expected timeout reason in verdict: {report}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "compare timeout took {elapsed:?}"
        );
        Ok(())
    }
}
