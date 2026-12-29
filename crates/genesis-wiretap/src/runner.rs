//! Scripted test runner with scoring: execute a SEQUENCE of requests against
//! a server, assert expectations per step, carry state between steps, and
//! score the run.
//!
//! Script format (JSONL, `//` comments allowed), one step per line:
//! ```json
//! {"name":"health","path":"/api/health","expect":{"status":200,"json":{"healthy":true}}}
//! {"name":"create","method":"POST","path":"/api/session","body":{...},
//!  "expect":{"status":200},"save":{"sid":"data.id"}}
//! {"name":"read back","path":"/api/session/{{sid}}","expect":{"status":200,"contains":"{{sid}}"}}
//! ```
//! Expectations: `status` (exact), `contains` (substring of raw body),
//! `json` (object of dot-path -> expected value, e.g. `{"data.id":"ses_1"}`).
//! `save` extracts dot-path values into variables; `{{var}}` substitutes into
//! later paths, bodies, and expectations. Steps run in order; state carries.
//!
//! `sleep_ms` delays a step before its request goes out — for waiting out an
//! asynchronous turn the previous step started. A step with `sleep_ms` and no
//! `path` only sleeps; it scores as passed and rejects any other field, so a
//! forgotten assertion cannot hide inside a wait line:
//! ```json
//! {"name":"let the turn finish","sleep_ms":1500}
//! ```
//!
//! Scoring: each step scores pass/fail on ALL its expectations; the run
//! reports passed/total and a percentage, and exits nonzero below 100%.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::bounded_io;
use crate::contracts::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
use crate::http_client::{HttpClient, HttpRequestBuilder};

const MAX_SLEEP_MS: u64 = crate::contracts::REQUEST_TIMEOUT_MS;

#[derive(serde::Deserialize)]
struct Step {
    name: Option<String>,
    method: Option<String>,
    path: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    body: Option<Value>,
    #[serde(default)]
    expect: Expect,
    #[serde(default)]
    save: BTreeMap<String, String>,
    /// Delay before the request (or the whole step, when `path` is absent).
    sleep_ms: Option<u64>,
}

#[derive(serde::Deserialize, Default)]
struct Expect {
    status: Option<u16>,
    contains: Option<String>,
    json: Option<BTreeMap<String, Value>>,
}

impl Expect {
    fn has_assertion(&self) -> bool {
        self.status.is_some()
            || self.contains.is_some()
            || self
                .json
                .as_ref()
                .is_some_and(|expectations| !expectations.is_empty())
    }
}

fn validate_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(format!(
            "invalid request path {path:?}: path must start with '/' and not '//'"
        ));
    }
    Ok(())
}

fn substitute_with<'a>(
    text: &'a str,
    lookup: impl Fn(&str) -> Option<String>,
) -> std::borrow::Cow<'a, str> {
    if !text.contains("{{") {
        return std::borrow::Cow::Borrowed(text);
    }
    const MAX_SUBSTITUTIONS: usize = MAX_REQUEST_BYTES;
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    for _ in 0..MAX_SUBSTITUTIONS {
        let Some(open) = rest.find("{{") else {
            out.push_str(rest);
            return std::borrow::Cow::Owned(out);
        };
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            out.push_str(&rest[open..]);
            return std::borrow::Cow::Owned(out);
        };
        let key = &after_open[..close];
        if let Some(value) = lookup(key) {
            out.push_str(&value);
            rest = &after_open[close + 2..];
        } else {
            out.push('{');
            rest = &rest[open + 1..];
        }
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

fn substitute(text: &str, vars: &BTreeMap<String, String>) -> String {
    if vars.is_empty() {
        return text.to_string();
    }
    substitute_with(text, |key| vars.get(key).cloned()).into_owned()
}

fn substitute_value_text(text: &str, vars: &BTreeMap<String, Value>) -> String {
    if vars.is_empty() {
        return text.to_string();
    }
    substitute_with(text, |key| vars.get(key).map(value_to_var)).into_owned()
}

fn substitute_json(body: &Value, vars: &BTreeMap<String, Value>) -> Value {
    match body {
        Value::String(text) => {
            if let Some(name) = text
                .strip_prefix("{{")
                .and_then(|rest| rest.strip_suffix("}}"))
                && !name.contains("{{")
                && !name.contains("}}")
                && let Some(replacement) = vars.get(name)
            {
                return replacement.clone();
            }
            Value::String(substitute_value_text(text, vars))
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| substitute_json(item, vars))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, value) in map {
                out.insert(
                    substitute_value_text(key, vars),
                    substitute_json(value, vars),
                );
            }
            Value::Object(out)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => body.clone(),
    }
}

/// Dot-path lookup: `data.id`, `data.items.0.name`.
fn dot_path<'v>(value: &'v Value, path: &str) -> Option<&'v Value> {
    let mut cur = value;
    for part in path.split('.') {
        cur = match cur {
            Value::Object(map) => map.get(part)?,
            Value::Array(items) => items.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn value_to_var(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Run the script; returns the report:
/// `{ passed, total, score_percent, steps: [{name, ok, failures, status, ms}] }`.
pub async fn run(target: &str, script_path: &str) -> Result<Value, String> {
    let text = bounded_io::read_text(script_path, MAX_REQUEST_BYTES)?;
    let steps = bounded_io::jsonl_records(&text, Some("//"))?;
    let client = HttpClient::builder()
        .timeout(std::time::Duration::from_millis(
            crate::contracts::REQUEST_TIMEOUT_MS,
        ))
        .build()
        .map_err(|error| format!("build HTTP client: {error}"))?;
    let mut vars: BTreeMap<String, Value> = BTreeMap::new();
    let mut text_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut steps_report = Vec::with_capacity(16);
    let mut passed = 0u32;
    let mut total = 0u32;

    for (index, line) in steps {
        let line_no = index.saturating_add(1);
        let step: Step = serde_json::from_str(line).map_err(|e| format!("line {line_no}: {e}"))?;
        total += 1;
        let name = step
            .name
            .clone()
            .unwrap_or_else(|| format!("step {}", total));

        if let Some(ms) = step.sleep_ms
            && ms > MAX_SLEEP_MS
        {
            return Err(format!(
                "line {line_no}: sleep_ms {ms} exceeds {MAX_SLEEP_MS} ms limit"
            ));
        }
        let (ok, report) = if let Some(step_path) = &step.path {
            execute_http_step(
                &client,
                target,
                line_no,
                &name,
                &step,
                step_path,
                &mut vars,
                &mut text_vars,
            )
            .await?
        } else {
            execute_wait_step(&name, &step).await
        };
        if ok {
            passed += 1;
        }
        steps_report.push(report);
    }

    if total == 0 {
        return Err("script has no executable test steps".to_string());
    }
    let score = (f64::from(passed) / f64::from(total)) * 100.0;
    Ok(json!({
        "target": target,
        "passed": passed,
        "total": total,
        "score_percent": (score * 10.0).round() / 10.0,
        "steps": steps_report,
    }))
}

async fn execute_wait_step(name: &str, step: &Step) -> (bool, Value) {
    // Pure wait step. Validate prohibited fields before sleeping so
    // invalid wait steps fail immediately without delaying the run.
    let mut failures: Vec<String> = Vec::new();
    if step.sleep_ms.is_none() {
        failures.push("step has neither path nor sleep_ms".to_string());
    }
    if step.method.is_some()
        || step.body.is_some()
        || !step.headers.is_empty()
        || step.expect.has_assertion()
        || !step.save.is_empty()
    {
        failures.push("a wait step allows only name and sleep_ms".to_string());
    }
    let ok = failures.is_empty();
    if ok && let Some(ms) = step.sleep_ms {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    (
        ok,
        json!({
            "name": name,
            "sleep_ms": step.sleep_ms,
            "ok": ok,
            "failures": failures,
        }),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "P10R-10-EXC: internal step runner shares caller buffers to avoid cloning step state"
)]
async fn execute_http_step(
    client: &HttpClient,
    target: &str,
    line_no: usize,
    name: &str,
    step: &Step,
    step_path: &str,
    vars: &mut BTreeMap<String, Value>,
    text_vars: &mut BTreeMap<String, String>,
) -> Result<(bool, Value), String> {
    let method = step.method.as_deref().unwrap_or("GET");
    let path = substitute(step_path, text_vars);
    validate_path(&path).map_err(|error| format!("line {line_no}: {error}"))?;
    let parsed_method: http::Method = method
        .parse()
        .map_err(|error| format!("{name}: bad method {method:?}: {error}"))?;
    if let Some(ms) = step.sleep_ms {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    let url = format!("{}{}", target.trim_end_matches('/'), path);
    let req = build_step_request(client, parsed_method, &url, name, step, vars, text_vars)?;

    let started = std::time::Instant::now();
    let mut failures: Vec<String> = Vec::new();
    if !step.expect.has_assertion() {
        failures.push("step has no expectations".to_string());
    }
    let (status, body_text) = match req.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            match bounded_io::response_text(resp, MAX_RESPONSE_BYTES).await {
                Ok(body) => (Some(status), body),
                Err(error) => {
                    failures.push(error);
                    (Some(status), String::new())
                }
            }
        }
        Err(e) => {
            failures.push(format!("request failed: {e}"));
            (None, String::new())
        }
    };
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    let parsed: Option<Value> = serde_json::from_str(&body_text).ok();
    evaluate_step_expectations(
        step,
        status,
        &body_text,
        parsed.as_ref(),
        vars,
        text_vars,
        &mut failures,
    );
    let ok = failures.is_empty();
    Ok((
        ok,
        json!({
            "name": name,
            "method": method,
            "path": path,
            "ok": ok,
            "status": status,
            "ms": (ms * 100.0).round() / 100.0,
            "failures": failures,
        }),
    ))
}

fn build_step_request(
    client: &HttpClient,
    method: http::Method,
    url: &str,
    name: &str,
    step: &Step,
    vars: &BTreeMap<String, Value>,
    text_vars: &BTreeMap<String, String>,
) -> Result<HttpRequestBuilder, String> {
    let mut req = client.request(method, url);
    let has_content_type = step
        .headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("content-type"));
    for (k, v) in &step.headers {
        req = req.header(k, substitute(v, text_vars));
    }
    if let Some(body) = &step.body {
        let substituted = substitute_json(body, vars);
        let encoded = serde_json::to_string(&substituted)
            .map_err(|error| format!("{name}: serialize body: {error}"))?;
        if !has_content_type {
            req = req.header("content-type", "application/json");
        }
        req = req.body(encoded);
    }
    Ok(req)
}

fn evaluate_step_expectations(
    step: &Step,
    status: Option<u16>,
    body_text: &str,
    parsed: Option<&Value>,
    vars: &mut BTreeMap<String, Value>,
    text_vars: &mut BTreeMap<String, String>,
    failures: &mut Vec<String>,
) {
    if let (Some(expected), Some(actual)) = (step.expect.status, status)
        && expected != actual
    {
        failures.push(format!("status: expected {expected}, got {actual}"));
    }
    if let Some(needle) = &step.expect.contains {
        let needle = substitute(needle, text_vars);
        if !body_text.contains(&needle) {
            failures.push(format!("contains: {needle:?} not found in body"));
        }
    }
    if let Some(json_expects) = &step.expect.json {
        match parsed {
            Some(parsed) => {
                for (path, expected) in json_expects {
                    let expected_sub = substitute_json(expected, vars);
                    match dot_path(parsed, path) {
                        Some(actual) if *actual == expected_sub => {}
                        Some(actual) => failures.push(format!(
                            "json {path}: expected {expected_sub}, got {actual}"
                        )),
                        None => failures.push(format!("json {path}: missing")),
                    }
                }
            }
            None => failures.push("json expectations set but body is not JSON".to_string()),
        }
    }
    // Saves run even on failed expectations (later steps may still probe).
    if let Some(parsed) = parsed {
        for (var, path) in &step.save {
            match dot_path(parsed, path) {
                Some(v) => {
                    vars.insert(var.clone(), v.clone());
                    text_vars.insert(var.clone(), value_to_var(v));
                }
                None => failures.push(format!("save {var}: path {path} missing")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_path_walks_objects_and_arrays() -> Result<(), serde_json::Error> {
        let v: Value = serde_json::from_str(r#"{"data":{"items":[{"id":"a"},{"id":"b"}]}}"#)?;
        assert_eq!(
            dot_path(&v, "data.items.1.id"),
            Some(&Value::String("b".into()))
        );
        assert!(dot_path(&v, "data.missing").is_none());
        Ok(())
    }

    #[test]
    fn substitution_replaces_all_occurrences() {
        let mut vars = BTreeMap::new();
        vars.insert("sid".to_string(), "ses_1".to_string());
        assert_eq!(
            substitute("/api/session/{{sid}}/x/{{sid}}", &vars),
            "/api/session/ses_1/x/ses_1"
        );
    }

    #[test]
    fn expectation_free_steps_are_not_falsifiable() {
        let empty = Expect::default();
        assert!(!empty.has_assertion());
        let status = Expect {
            status: Some(200),
            ..Expect::default()
        };
        assert!(status.has_assertion());
    }

    fn write_script(tag: &str, lines: &str) -> Result<std::path::PathBuf, String> {
        let path =
            std::env::temp_dir().join(format!("wiretap-runner-{tag}-{}.jsonl", std::process::id()));
        std::fs::write(&path, lines).map_err(|e| e.to_string())?;
        Ok(path)
    }

    #[tokio::test]
    async fn skipped_lines_preserve_the_record_budget_and_line_numbers() -> Result<(), String> {
        let mut text = "\n  //\n".repeat(100_000);
        text.push_str(&"{\n".repeat(100_000));
        let path = write_script("line-numbers", &text)?;
        let result = run("", path.to_str().ok_or("path not utf-8")?).await;
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
        let error = result.err().ok_or("malformed script accepted")?;
        assert!(error.starts_with("line 200001:"), "{error}");
        Ok(())
    }

    #[tokio::test]
    async fn malformed_input_identifies_the_physical_row() -> Result<(), String> {
        let path = write_script("malformed-input", "\n \n{\n")?;
        let file = path.to_str().ok_or("path not utf-8")?;
        let replay = crate::replay::run("", file).await;
        let comparison = crate::compare_runner::run("", "", file).await;
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
        assert!(replay.is_err_and(|e| e.starts_with("capture line 3:")));
        let report = comparison?;
        assert!(
            report["verdicts"][0]["reasons"][0]
                .as_str()
                .is_some_and(|s| s.starts_with("bad request line 3:"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn excess_rows_block_run_and_compare_before_http()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("http://{}", listener.local_addr()?);
        // The first row can send a request. The remaining objects fit under 1 MiB.
        let text = format!("{{\"path\":\"/\"}}\n{}", "{}\n".repeat(100_000));
        let path = write_script("over-cap", &text)?;
        let input = path.to_str().ok_or("path not utf-8")?;
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_branch = std::sync::Arc::clone(&accepted);
        let reports = tokio::select! {
            incoming = listener.accept() => {
                accepted_branch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(format!("unexpected connection: {incoming:?}"))
            }
            results = async {
                let script = run(&target, input).await;
                let corpus = crate::compare_runner::run(&target, &target, input).await;
                [script, corpus]
            } => Ok(results),
        };
        std::fs::remove_file(path)?;
        let reports = reports?;
        assert_eq!(reports.len(), 2);
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
        let [script, corpus] = reports;
        assert_eq!(
            script.err().as_deref(),
            Some("JSONL input exceeds the 100000 record limit")
        );
        assert_eq!(
            corpus.err().as_deref(),
            Some("JSONL input exceeds the 100000 record limit")
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_wait_step_sleeps_and_passes_without_a_server() -> Result<(), String> {
        let path = write_script(
            "wait",
            "{\"name\":\"let the turn finish\",\"sleep_ms\":10}\n",
        )?;
        // Port 1 answers nothing; a wait step must never issue a request.
        let report = run("http://127.0.0.1:1", path.to_str().ok_or("path not utf-8")?).await?;
        let _ = std::fs::remove_file(&path);
        assert_eq!(report["passed"], json!(1));
        assert_eq!(report["total"], json!(1));
        assert_eq!(report["steps"][0]["sleep_ms"], json!(10));
        Ok(())
    }

    #[tokio::test]
    async fn a_wait_step_rejects_hidden_assertions() -> Result<(), String> {
        let path = write_script(
            "badwait",
            "{\"name\":\"bad\",\"sleep_ms\":1,\"expect\":{\"status\":200}}\n",
        )?;
        let report = run("http://127.0.0.1:1", path.to_str().ok_or("path not utf-8")?).await?;
        let _ = std::fs::remove_file(&path);
        assert_eq!(report["passed"], json!(0));
        let failures = report["steps"][0]["failures"].to_string();
        assert!(failures.contains("only name and sleep_ms"), "{failures}");
        Ok(())
    }

    #[tokio::test]
    async fn a_step_with_neither_path_nor_sleep_fails_not_errors() -> Result<(), String> {
        let path = write_script("empty", "{\"name\":\"empty\"}\n")?;
        let report = run("http://127.0.0.1:1", path.to_str().ok_or("path not utf-8")?).await?;
        let _ = std::fs::remove_file(&path);
        assert_eq!(report["passed"], json!(0));
        let failures = report["steps"][0]["failures"].to_string();
        assert!(failures.contains("neither path nor sleep_ms"), "{failures}");
        Ok(())
    }

    #[tokio::test]
    async fn runner_rejects_sleep_ms_above_limit() -> Result<(), Box<dyn std::error::Error>> {
        let over_limit = MAX_SLEEP_MS + 1;
        let wait_over_path = write_script(
            "sleep-over-wait",
            &format!("{{\"name\":\"too-long\",\"sleep_ms\":{over_limit}}}\n"),
        )?;
        let started = std::time::Instant::now();
        let wait_over = run(
            "http://127.0.0.1:1",
            wait_over_path.to_str().ok_or("path not utf-8")?,
        )
        .await;
        let wait_over_elapsed = started.elapsed();
        let _ = std::fs::remove_file(&wait_over_path);

        let wait_err = wait_over.err().ok_or("over-limit wait step accepted")?;
        assert!(wait_err.contains("sleep_ms"), "{wait_err}");
        assert!(wait_err.contains(&MAX_SLEEP_MS.to_string()), "{wait_err}");
        assert!(
            wait_over_elapsed < std::time::Duration::from_secs(1),
            "rejected wait step slept for {wait_over_elapsed:?}"
        );

        let req_over_path = write_script(
            "sleep-over-req",
            &format!(
                "{{\"name\":\"too-long-req\",\"path\":\"/ok\",\"sleep_ms\":{over_limit},\"expect\":{{\"status\":200}}}}\n"
            ),
        )?;
        let started = std::time::Instant::now();
        let req_over = run(
            "http://127.0.0.1:1",
            req_over_path.to_str().ok_or("path not utf-8")?,
        )
        .await;
        let req_over_elapsed = started.elapsed();
        let _ = std::fs::remove_file(&req_over_path);

        let req_err = req_over.err().ok_or("over-limit request sleep accepted")?;
        assert!(req_err.contains("sleep_ms"), "{req_err}");
        assert!(
            req_over_elapsed < std::time::Duration::from_secs(1),
            "rejected request sleep delayed {req_over_elapsed:?}"
        );

        // Prohibited wait-step fields must fail before sleeping.
        let bad_wait_path = write_script(
            "bad-wait-no-sleep",
            "{\"name\":\"bad\",\"sleep_ms\":5000,\"expect\":{\"status\":200}}\n",
        )?;
        let started = std::time::Instant::now();
        let bad_wait = run(
            "http://127.0.0.1:1",
            bad_wait_path.to_str().ok_or("path not utf-8")?,
        )
        .await?;
        let bad_wait_elapsed = started.elapsed();
        let _ = std::fs::remove_file(&bad_wait_path);

        assert_eq!(bad_wait["passed"], json!(0));
        assert!(
            bad_wait["steps"][0]["failures"]
                .to_string()
                .contains("only name and sleep_ms")
        );
        assert!(
            bad_wait_elapsed < std::time::Duration::from_secs(1),
            "invalid wait step slept before validation: {bad_wait_elapsed:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn runner_rejects_userinfo_ssrf_paths_and_refuses_redirects()
    -> Result<(), Box<dyn std::error::Error>> {
        use axum::Router;
        use axum::http::{HeaderMap, HeaderValue, StatusCode, header::LOCATION};
        use axum::routing::get;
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
        let seed_body = json!({ "next": format!("@{trap_addr}/from-var") }).to_string();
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
                            (StatusCode::FOUND, headers, "redirect")
                        }
                    }),
                )
                .route(
                    "/seed",
                    get(move || {
                        let body = seed_body.clone();
                        async move { (StatusCode::OK, body) }
                    }),
                );
            let _ = axum::serve(listener, app).await;
        });

        let base = format!("http://{addr}");

        let userinfo_script = write_script(
            "ssrf-userinfo",
            &json!({
                "name": "userinfo",
                "path": format!("@{trap_addr}/pwn"),
                "expect": {"status": 200}
            })
            .to_string(),
        )?;
        let userinfo_res = run(&base, userinfo_script.to_str().ok_or("path not utf-8")?).await;
        let _ = std::fs::remove_file(&userinfo_script);

        let scheme_rel_script = write_script(
            "ssrf-scheme-rel",
            &json!({
                "name": "scheme-relative",
                "path": format!("//{trap_addr}/pwn"),
                "expect": {"status": 200}
            })
            .to_string(),
        )?;
        let scheme_rel_res = run(&base, scheme_rel_script.to_str().ok_or("path not utf-8")?).await;
        let _ = std::fs::remove_file(&scheme_rel_script);

        let substituted_script = write_script(
            "ssrf-sub",
            &format!(
                "{}\n{}\n",
                json!({
                    "name": "seed",
                    "path": "/seed",
                    "expect": {"status": 200},
                    "save": {"next": "next"}
                }),
                json!({
                    "name": "follow-var",
                    "path": "{{next}}",
                    "expect": {"status": 200}
                })
            ),
        )?;
        let substituted_res =
            run(&base, substituted_script.to_str().ok_or("path not utf-8")?).await;
        let _ = std::fs::remove_file(&substituted_script);

        let redirect_script = write_script(
            "redirect-refuse",
            &json!({
                "name": "redirect",
                "path": "/redirect",
                "expect": {"status": 302}
            })
            .to_string(),
        )?;
        let redirect_res = run(&base, redirect_script.to_str().ok_or("path not utf-8")?).await;
        let _ = std::fs::remove_file(&redirect_script);

        server.abort();
        trap_server.abort();

        assert!(
            userinfo_res
                .err()
                .is_some_and(|error| error.contains("invalid request path"))
        );
        assert!(
            scheme_rel_res
                .err()
                .is_some_and(|error| error.contains("invalid request path"))
        );
        assert!(
            substituted_res
                .err()
                .is_some_and(|error| error.contains("invalid request path"))
        );
        let redirect_report = redirect_res?;
        assert_eq!(redirect_report["passed"], json!(1));
        assert_eq!(redirect_report["steps"][0]["status"], json!(302));
        assert_eq!(trap_hits.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn runner_substitutes_json_values_without_injection_and_keeps_content_type()
    -> Result<(), Box<dyn std::error::Error>> {
        use axum::Router;
        use axum::body::Bytes;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::{get, post};
        use std::sync::Arc;

        let evil = "a\",\"admin\":true,\"b\":\"c\\d";
        let seed_payload = json!({
            "evil": evil,
            "count": 42,
            "meta": {"ok": true}
        })
        .to_string();

        type CapturedRequest = (Vec<String>, Value);
        let captured: Arc<tokio::sync::Mutex<Option<CapturedRequest>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let captured_server = Arc::clone(&captured);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let app = Router::new()
                .route(
                    "/seed",
                    get(move || {
                        let body = seed_payload.clone();
                        async move { (StatusCode::OK, body) }
                    }),
                )
                .route(
                    "/echo",
                    post(move |headers: HeaderMap, body: Bytes| {
                        let recorder = Arc::clone(&captured_server);
                        async move {
                            let content_types: Vec<String> = headers
                                .get_all("content-type")
                                .iter()
                                .filter_map(|v| v.to_str().ok().map(str::to_string))
                                .collect();
                            let parsed: Value = serde_json::from_slice(&body)
                                .unwrap_or_else(|_| json!({"parse_error": true}));
                            *recorder.lock().await = Some((content_types.clone(), parsed.clone()));
                            let response = json!({
                                "content_type": content_types.join(","),
                                "body": parsed
                            })
                            .to_string();
                            (StatusCode::OK, response)
                        }
                    }),
                );
            let _ = axum::serve(listener, app).await;
        });

        let script_text = format!(
            "{}\n{}\n",
            json!({
                "name": "seed",
                "path": "/seed",
                "expect": {"status": 200},
                "save": {"evil": "evil", "count": "count", "meta": "meta"}
            }),
            json!({
                "name": "echo",
                "method": "POST",
                "path": "/echo",
                "headers": {"Content-Type": "application/merge-patch+json"},
                "body": {
                    "exact": "{{evil}}",
                    "embedded": "prefix {{evil}}",
                    "count": "{{count}}",
                    "embedded_count": "n={{count}}",
                    "meta": "{{meta}}"
                },
                "expect": {
                    "status": 200,
                    "json": {
                        "content_type": "application/merge-patch+json",
                        "body.exact": "{{evil}}",
                        "body.embedded": "prefix {{evil}}",
                        "body.count": "{{count}}",
                        "body.embedded_count": "n={{count}}",
                        "body.meta": "{{meta}}"
                    }
                }
            })
        );

        let script_path = write_script("json-sub-ct", &script_text)?;
        let report = run(
            &format!("http://{addr}"),
            script_path.to_str().ok_or("path not utf-8")?,
        )
        .await;
        let _ = std::fs::remove_file(&script_path);
        server.abort();

        let report = report?;
        assert_eq!(report["passed"], json!(2), "{report}");
        assert_eq!(report["total"], json!(2));

        let (content_types, sent_body) = captured
            .lock()
            .await
            .clone()
            .ok_or("server did not record POST /echo")?;
        assert_eq!(
            content_types,
            vec!["application/merge-patch+json".to_string()]
        );
        assert!(
            sent_body.get("admin").is_none(),
            "JSON injection added unexpected key: {sent_body}"
        );
        assert_eq!(sent_body["exact"], json!(evil));
        assert_eq!(sent_body["embedded"], json!(format!("prefix {evil}")));
        assert_eq!(sent_body["count"], json!(42));
        assert_eq!(sent_body["embedded_count"], json!("n=42"));
        assert_eq!(sent_body["meta"], json!({"ok": true}));
        Ok(())
    }
}
