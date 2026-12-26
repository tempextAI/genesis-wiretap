use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::capture::RawHeader;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wiretap-sanitize-{label}-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn temporary_cleanup_reports_failure_without_path_and_retries_on_drop() -> TestResult {
    let dir = TestDir::new("private-canary")?;
    let (file, mut temporary) = create_temporary(&dir.join("target"))?;
    drop(file);
    let path = temporary.path.clone();
    let saved = dir.join("saved");
    std::fs::rename(&path, &saved)?;
    std::fs::create_dir(&path)?;
    let mut diagnostics = Vec::new();
    temporary.cleanup(&mut diagnostics);
    let warning = String::from_utf8(diagnostics)?;
    assert!(warning.contains("remove sanitizer temporary file"));
    assert!(!warning.contains("private-canary"));
    temporary.cleanup([0u8; 0].as_mut_slice()); // The diagnostic sink can also fail.
    std::fs::remove_dir(&path)?;
    std::fs::rename(saved, &path)?;
    drop(temporary);
    assert!(!path.try_exists()?);
    Ok(())
}

#[test]
fn encoded_query_escapes_utf8_and_propagates_format_errors() -> TestResult {
    struct Reject;
    impl std::fmt::Write for Reject {
        fn write_str(&mut self, _: &str) -> std::fmt::Result {
            Err(std::fmt::Error)
        }
    }
    let mut encoded = String::new();
    percent_encode("a%? &é", &mut encoded)?;
    assert_eq!(encoded, "a%25%3F%20%26%C3%A9");
    let rejected = percent_encode("%", &mut Reject);
    assert!(rejected.is_err());
    Ok(())
}

// Receipts name these rules. A changed ID, order or kind breaks readers.
#[test]
fn builtin_header_rules_are_stable() -> TestResult {
    let rules: Vec<_> = policy_rules(None)?
        .headers
        .into_iter()
        .map(|rule| (rule.id, matches!(rule.kind, RuleKind::Cookie)))
        .collect();
    let expected = [
        ("api-key", false),
        ("authorization", false),
        ("cookie", true),
        ("credential-shaped", false),
        ("proxy-authorization", false),
        ("set-cookie", true),
        ("x-access-token", false),
        ("x-amz-security-token", false),
        ("x-api-key", false),
        ("x-auth-token", false),
        ("x-goog-api-key", false),
    ]
    .map(|(name, cookie)| (format!("builtin.header.{name}"), cookie));
    assert_eq!(rules, expected);
    Ok(())
}

#[test]
fn missing_temporary_file_disarms_cleanup_before_name_reuse() -> TestResult {
    let dir = TestDir::new("missing")?;
    let (file, mut temporary) = create_temporary(&dir.join("target"))?;
    drop(file);
    let path = temporary.path.clone();
    std::fs::remove_file(&path)?;
    let mut diagnostics = Vec::new();
    temporary.cleanup(&mut diagnostics);
    assert!(diagnostics.is_empty());
    std::fs::write(&path, b"replacement")?;
    drop(temporary);
    assert_eq!(std::fs::read(path)?, b"replacement");
    Ok(())
}

fn write_policy(path: &Path, literal: &str) -> TestResult {
    let policy = serde_json::json!({
        "schema": SANITIZE_POLICY_SCHEMA,
        "id": "fixture-policy",
        "revision": "1",
        "json_fields": [
            { "id": "client-secret", "name": "client_secret" }
        ],
        "query_parameters": [
            { "id": "custom-token", "name": "custom" }
        ],
        "literals": [
            { "id": "literal-canary", "value": literal }
        ]
    });
    std::fs::write(path, serde_json::to_vec(&policy)?)?;
    Ok(())
}

fn request(capture: &Path, output: &Path, receipt: &Path, policy: Option<&Path>) -> Value {
    let mut request = serde_json::json!({
        "capture": capture,
        "output": output,
        "receipt": receipt
    });
    if let Some(policy) = policy {
        request["policy"] = Value::String(policy.display().to_string());
    }
    request
}

fn must_fail(
    result: Result<SanitizeCaptureReport, SanitizeError>,
) -> Result<SanitizeError, Box<dyn std::error::Error>> {
    match result {
        Ok(_) => Err("test expected sanitization to fail".into()),
        Err(error) => Ok(error),
    }
}

fn wire_capture() -> Result<Vec<u8>, serde_json::Error> {
    let body = serde_json::json!({
        "client_secret": "json-secret-canary",
        "nested": { "note": "literal-secret-canary" },
        "keep": true
    })
    .to_string();
    let events = [
        serde_json::json!({
            "ev": "request",
            "seq": 0,
            "t": 0,
            "id": 7,
            "method": "POST",
            "path": "/v1/run?access_token=query-secret-canary&%63ustom=custom-secret-canary&x-refresh-token=generic-query-secret-canary&secret_key=compound-query-secret-canary&token_count=7&keep=yes",
            "headers": {
                "ApiKey": "compact-api-key-secret-canary",
                "Authorization": "Bearer auth-secret-canary",
                "X-Api-Key": "api-key-secret-canary",
                "X-Password": "password-header-secret-canary",
                "X-Refresh-Token": "refresh-header-secret-canary",
                "X-Secret-Key": "compound-header-secret-canary",
                "X-Session": "session-header-secret-canary",
                "Cookie": "session=cookie-secret-canary; theme=dark",
                "Content-Length": body.len().to_string(),
                "Link": "<https://example.test/page?token=link-query-secret-canary>; rel=next",
                "Location": "https://example.test/next?refresh_token=location-query-secret-canary",
                "X-Author": "Ada",
                "X-Session-Affinity": "zone-a",
                "X-Trace": "literal-secret-canary"
            },
            "body": body,
            "side": "upstream",
            "future": {
                "body": "literal-secret-canary",
                "client_secret": "extension-json-secret-canary"
            }
        }),
        serde_json::json!({
            "ev": "response",
            "seq": 1,
            "t": 1,
            "id": 7,
            "side": "upstream",
            "status": 200,
            "headers": { "Set-Cookie": "sid=response-cookie-canary; HttpOnly; Secure" },
            "body": "literal-secret-canary",
            "ms": 1.0,
            "streamed": false
        }),
    ];
    let mut capture = Vec::new();
    for event in events {
        capture.extend(serde_json::to_vec(&event)?);
        capture.push(b'\n');
    }
    Ok(capture)
}

#[test]
fn rule_count_schema_bound_matches_runtime_capacity() -> TestResult {
    let policy = policy_rules(None)?;
    let builtin = policy.headers.len()
        + policy.json_fields.len()
        + policy.query_parameters.len()
        + policy.literals.len();
    assert_eq!(
        builtin + MAX_RULES,
        crate::contracts::SANITIZE_MAX_RULE_COUNTS
    );
    let placeholder_bytes = placeholder("policy.literal.expansion").len() as u64;
    assert_eq!(
        checked_expansion_size(0, placeholder_bytes, placeholder_bytes)?,
        placeholder_bytes
    );
    assert!(checked_expansion_size(1, placeholder_bytes, placeholder_bytes).is_err());
    Ok(())
}

#[test]
fn wire_export_is_deterministic_replayable_and_secret_bounded() -> TestResult {
    let directory = TestDir::new("wire")?;
    let capture_path = directory.join("raw.jsonl");
    let policy_path = directory.join("policy.json");
    let output_a = directory.join("sanitized-a.jsonl");
    let output_b = directory.join("sanitized-b.jsonl");
    let receipt_a = directory.join("sanitized-a.receipt.json");
    let receipt_b = directory.join("sanitized-b.receipt.json");
    let raw = wire_capture()?;
    std::fs::write(&capture_path, &raw)?;
    write_policy(&policy_path, "literal-secret-canary")?;

    let canaries = [
        "auth-secret-canary",
        "api-key-secret-canary",
        "compact-api-key-secret-canary",
        "compound-header-secret-canary",
        "password-header-secret-canary",
        "refresh-header-secret-canary",
        "session-header-secret-canary",
        "cookie-secret-canary",
        "response-cookie-canary",
        "query-secret-canary",
        "generic-query-secret-canary",
        "compound-query-secret-canary",
        "location-query-secret-canary",
        "link-query-secret-canary",
        "custom-secret-canary",
        "json-secret-canary",
        "extension-json-secret-canary",
        "literal-secret-canary",
    ];
    let raw_text = String::from_utf8(raw.clone())?;
    for canary in canaries {
        assert!(
            raw_text.contains(canary),
            "negative control missing {canary}"
        );
    }

    let report_a = run(&request(
        &capture_path,
        &output_a,
        &receipt_a,
        Some(&policy_path),
    ))?;
    let report_b = run(&request(
        &capture_path,
        &output_b,
        &receipt_b,
        Some(&policy_path),
    ))?;

    assert_eq!(std::fs::read(&capture_path)?, raw);
    let output_bytes = std::fs::read(&output_a)?;
    assert_eq!(output_bytes, std::fs::read(&output_b)?);
    assert_eq!(std::fs::read(&receipt_a)?, std::fs::read(&receipt_b)?);
    assert_eq!(report_a.receipt, report_b.receipt);
    assert_eq!(report_a.receipt.capture_format, "wire_event_v1");
    assert_eq!(report_a.receipt.events.read, 2);
    assert_eq!(report_a.receipt.events.written, 2);
    assert!(report_a.receipt.redactions.total >= 21);
    assert_eq!(report_a.receipt.source.digest.bytes, raw.len() as u64);
    assert_eq!(
        report_a.receipt.source.digest.blake3,
        blake3::hash(&raw).to_hex().to_string()
    );
    assert_eq!(
        report_a.receipt.source.digest.sha256,
        crate::security::hex_lower(&Sha256::digest(&raw))
    );
    assert_eq!(report_a.receipt.output.bytes, output_bytes.len() as u64);
    assert_eq!(
        report_a.receipt.output.blake3,
        blake3::hash(&output_bytes).to_hex().to_string()
    );
    assert_eq!(
        report_a.receipt.output.sha256,
        crate::security::hex_lower(&Sha256::digest(&output_bytes))
    );
    let rebuilt_id = receipt_id(&report_a.receipt)?;
    assert_eq!(report_a.receipt.receipt_id, rebuilt_id);
    let mut mutated = report_a.receipt.clone();
    mutated.sanitizer_version = "different-sanitizer-version".to_string();
    assert_ne!(report_a.receipt.receipt_id, receipt_id(&mutated)?);
    let mut mutated = report_a.receipt.clone();
    mutated.output.sha256 = "0".repeat(64);
    assert_ne!(report_a.receipt.receipt_id, receipt_id(&mutated)?);
    let mut mutated = report_a.receipt.clone();
    mutated.source.digest.bytes += 1;
    assert_ne!(report_a.receipt.receipt_id, receipt_id(&mutated)?);
    let mut mutated = report_a.receipt.clone();
    mutated.schema = "tampered-schema".to_string();
    assert_ne!(report_a.receipt.receipt_id, receipt_id(&mutated)?);

    let output = std::fs::read_to_string(&output_a)?;
    let receipt = std::fs::read_to_string(&receipt_a)?;
    for canary in canaries {
        assert!(!output.contains(canary), "output leaked {canary}");
        assert!(!receipt.contains(canary), "receipt leaked {canary}");
    }
    let events = output
        .lines()
        .map(serde_json::from_str::<WireEvent>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(events.len(), 2);
    let WireEvent::Request {
        path,
        headers,
        body: Some(body),
        ..
    } = &events[0]
    else {
        return Err("first sanitized event is not a request".into());
    };
    assert!(path.contains("access_token=__WIRETAP_REDACTED_V1_"));
    assert!(path.contains("%63ustom=__WIRETAP_REDACTED_V1_"));
    assert!(path.contains("x-refresh-token=__WIRETAP_REDACTED_V1_"));
    assert!(path.contains("secret_key=__WIRETAP_REDACTED_V1_"));
    assert!(path.contains("token_count=7"));
    assert!(path.ends_with("keep=yes"));
    assert_eq!(
        headers.get("Authorization").map(String::as_str),
        Some("__WIRETAP_REDACTED_V1_builtin.header.authorization__")
    );
    assert_eq!(
        headers.get("X-Api-Key").map(String::as_str),
        Some("__WIRETAP_REDACTED_V1_builtin.header.x-api-key__")
    );
    assert_eq!(
        headers.get("X-Refresh-Token").map(String::as_str),
        Some("__WIRETAP_REDACTED_V1_builtin.header.credential-shaped__")
    );
    assert_eq!(
        headers.get("ApiKey").map(String::as_str),
        Some("__WIRETAP_REDACTED_V1_builtin.header.credential-shaped__")
    );
    assert_eq!(
        headers.get("X-Password").map(String::as_str),
        Some("__WIRETAP_REDACTED_V1_builtin.header.credential-shaped__")
    );
    assert_eq!(
        headers.get("X-Secret-Key").map(String::as_str),
        Some("__WIRETAP_REDACTED_V1_builtin.header.credential-shaped__")
    );
    assert_eq!(
        headers.get("X-Session").map(String::as_str),
        Some("__WIRETAP_REDACTED_V1_builtin.header.credential-shaped__")
    );
    assert_eq!(headers.get("X-Author").map(String::as_str), Some("Ada"));
    assert_eq!(
        headers.get("X-Session-Affinity").map(String::as_str),
        Some("zone-a")
    );
    assert!(
        headers
            .get("Link")
            .is_some_and(|value| value.contains("token=__WIRETAP_REDACTED_V1_")
                && value.ends_with(">; rel=next"))
    );
    assert!(
        headers
            .get("Location")
            .is_some_and(|value| value.contains("refresh_token=__WIRETAP_REDACTED_V1_"))
    );
    assert!(
        headers
            .get("Cookie")
            .is_some_and(|value| value.contains("session=__WIRETAP_REDACTED_V1_"))
    );
    let body: Value = serde_json::from_str(body)?;
    assert_eq!(body["keep"], true);
    assert_eq!(
        body["client_secret"],
        "__WIRETAP_REDACTED_V1_policy.json.client-secret__"
    );
    assert_eq!(
        headers
            .get("Content-Length")
            .and_then(|value| value.parse().ok()),
        Some(serde_json::to_string(&body)?.len())
    );
    let first_value: Value =
        serde_json::from_str(output.lines().next().ok_or("sanitized output is empty")?)?;
    assert_eq!(
        first_value["future"]["body"],
        "__WIRETAP_REDACTED_V1_policy.literal.literal-canary__"
    );
    assert_eq!(
        first_value["future"]["client_secret"],
        "__WIRETAP_REDACTED_V1_policy.json.client-secret__"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&output_a)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&receipt_a)?.permissions().mode() & 0o777,
            0o600
        );
    }
    Ok(())
}

#[tokio::test]
async fn sanitized_wire_capture_executes_through_replay() -> TestResult {
    let directory = TestDir::new("replay")?;
    let capture = directory.join("raw.jsonl");
    let output = directory.join("sanitized.jsonl");
    let receipt = directory.join("receipt.json");
    let events = [
        serde_json::json!({
            "ev": "request",
            "seq": 0,
            "t": 0,
            "id": 1,
            "method": "GET",
            "path": "/probe?token=query-secret-canary",
            "headers": { "Authorization": "Bearer header-secret-canary" },
            "body": null,
            "side": "upstream"
        }),
        serde_json::json!({
            "ev": "response",
            "seq": 1,
            "t": 1,
            "id": 1,
            "side": "upstream",
            "status": 200,
            "headers": { "content-type": "application/json" },
            "body": "{\"ok\":true}",
            "ms": 1.0,
            "streamed": false
        }),
    ];
    let mut raw = Vec::new();
    for event in events {
        raw.extend(serde_json::to_vec(&event)?);
        raw.push(b'\n');
    }
    std::fs::write(&capture, raw)?;
    run(&request(&capture, &output, &receipt, None))?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let router = axum::Router::new().route(
            "/probe",
            axum::routing::get(|| async { axum::Json(serde_json::json!({ "ok": true })) }),
        );
        let _ = axum::serve(listener, router).await;
    });
    let report = crate::replay::run(&format!("http://{address}"), &output.to_string_lossy()).await;
    server.abort();
    let report = report?;
    assert_eq!(report["score_percent"], 100.0);
    assert_eq!(report["errors"], 0);
    Ok(())
}

#[test]
fn lossless_export_preserves_order_and_redacts_binary_literals() -> TestResult {
    let directory = TestDir::new("lossless")?;
    let capture_path = directory.join("raw.jsonl");
    let policy_path = directory.join("policy.json");
    let output_path = directory.join("sanitized.jsonl");
    let receipt_path = directory.join("receipt.json");
    write_policy(&policy_path, "literal-secret-canary")?;
    let binary = b"\x00literal-secret-canary\xff";
    let event = serde_json::json!({
        "kind": "request",
        "schema": LOSSLESS_SCHEMA_V1,
        "seq": 0,
        "mono_us": 0,
        "exchange": 1,
        "method": "POST",
        "target": "https://example.test/v1?token=query-secret-canary",
        "http_version": "HTTP/1.1",
        "headers": [
            { "name": "Authorization", "value": "Bearer auth-secret-canary" },
            { "name": "X-Dup", "value": "one" },
            { "name": "X-Dup", "value": "two" },
            { "name": "Content-Length", "value": binary.len().to_string() }
        ],
        "body": {
            "encoding": "base64",
            "base64": base64::engine::general_purpose::STANDARD.encode(binary),
            "len": binary.len()
        }
    });
    let stream_frame = serde_json::json!({
        "kind": "stream_frame",
        "schema": LOSSLESS_SCHEMA_V1,
        "seq": 1,
        "mono_us": 1,
        "exchange": 1,
        "stream": "sse",
        "index": 0,
        "body": {
            "encoding": "text",
            "text": "data: literal-secret-canary\n\n"
        }
    });
    let mut raw = serde_json::to_vec(&event)?;
    raw.push(b'\n');
    raw.extend(serde_json::to_vec(&stream_frame)?);
    raw.push(b'\n');
    std::fs::write(&capture_path, &raw)?;

    let report = run(&request(
        &capture_path,
        &output_path,
        &receipt_path,
        Some(&policy_path),
    ))?;
    assert_eq!(report.receipt.capture_format, "lossless_v1");
    assert_eq!(report.receipt.events.read, 2);
    assert_eq!(report.receipt.events.written, 2);
    let output = std::fs::read_to_string(&output_path)?;
    assert!(!output.contains("auth-secret-canary"));
    assert!(!output.contains("query-secret-canary"));
    let events = output
        .lines()
        .map(serde_json::from_str::<LosslessEvent>)
        .collect::<Result<Vec<_>, _>>()?;
    let event = events
        .first()
        .ok_or("sanitized lossless capture is empty")?
        .clone();
    let LosslessEvent::Request {
        target,
        headers,
        body,
        ..
    } = event
    else {
        return Err("sanitized lossless event is not a request".into());
    };
    assert!(target.contains("token=__WIRETAP_REDACTED_V1_"));
    assert_eq!(headers[1].name, "X-Dup");
    assert_eq!(headers[1].value, "one");
    assert_eq!(headers[2].name, "X-Dup");
    assert_eq!(headers[2].value, "two");
    let crate::capture::CaptureBody::Base64 { base64, len } = body else {
        return Err("sanitized binary body changed encoding".into());
    };
    let decoded = base64::engine::general_purpose::STANDARD.decode(base64)?;
    assert_eq!(decoded.len(), len);
    assert!(
        !decoded
            .windows("literal-secret-canary".len())
            .any(|window| { window == "literal-secret-canary".as_bytes() })
    );
    let stream_frame = events
        .get(1)
        .ok_or("sanitized stream frame is missing")?
        .clone();
    let LosslessEvent::StreamFrame { body, .. } = stream_frame else {
        return Err("second sanitized event is not a stream frame".into());
    };
    let crate::capture::CaptureBody::Text { text } = body else {
        return Err("sanitized stream frame changed encoding".into());
    };
    assert_eq!(
        text,
        "data: __WIRETAP_REDACTED_V1_policy.literal.literal-canary__\n\n"
    );
    assert_eq!(std::fs::read(&capture_path)?, raw);
    Ok(())
}

#[test]
fn invalid_or_mixed_captures_publish_nothing() -> TestResult {
    let directory = TestDir::new("invalid")?;
    let capture_path = directory.join("raw.jsonl");
    let output_path = directory.join("sanitized.jsonl");
    let receipt_path = directory.join("receipt.json");
    std::fs::write(&capture_path, b"not-json\n")?;
    let error = must_fail(run(&request(
        &capture_path,
        &output_path,
        &receipt_path,
        None,
    )))?;
    assert!(error.to_string().contains("not valid JSON"));
    assert!(!output_path.exists());
    assert!(!receipt_path.exists());

    let mut mixed = wire_capture()?;
    let lossless = serde_json::json!({
        "kind": "note",
        "schema": LOSSLESS_SCHEMA_V1,
        "seq": 2,
        "mono_us": 2,
        "text": "note"
    });
    mixed.extend(serde_json::to_vec(&lossless)?);
    mixed.push(b'\n');
    std::fs::write(&capture_path, mixed)?;
    let error = must_fail(run(&request(
        &capture_path,
        &output_path,
        &receipt_path,
        None,
    )))?;
    assert!(error.to_string().contains("mixes incompatible"));
    assert!(!output_path.exists());
    assert!(!receipt_path.exists());
    Ok(())
}

#[test]
fn malformed_json_and_invalid_lossless_lengths_fail_closed() -> TestResult {
    let directory = TestDir::new("invalid-body")?;
    let capture = directory.join("raw.jsonl");
    let policy = directory.join("policy.json");
    let output = directory.join("sanitized.jsonl");
    let receipt = directory.join("receipt.json");
    write_policy(&policy, "literal-secret-canary")?;

    let malformed_json = serde_json::json!({
        "ev": "request",
        "seq": 0,
        "t": 0,
        "id": 1,
        "method": "POST",
        "path": "/v1",
        "headers": { "Content-Type": "application/problem+json" },
        "body": "{\"client_secret\":\"json-secret-canary\"",
        "side": "upstream"
    });
    std::fs::write(&capture, format!("{malformed_json}\n"))?;
    let error = must_fail(run(&request(&capture, &output, &receipt, Some(&policy))))?;
    assert!(error.to_string().contains("cannot be safely sanitized"));
    assert!(!output.exists());
    assert!(!receipt.exists());

    let untyped_malformed_json = serde_json::json!({
        "ev": "request",
        "seq": 0,
        "t": 0,
        "id": 1,
        "method": "POST",
        "path": "/v1",
        "headers": {},
        "body": "prefix \"client\\u005fsecret\":\"json-secret-canary\"",
        "side": "upstream"
    });
    std::fs::write(&capture, format!("{untyped_malformed_json}\n"))?;
    let error = must_fail(run(&request(&capture, &output, &receipt, Some(&policy))))?;
    assert!(error.to_string().contains("cannot be safely sanitized"));
    assert!(!output.exists());
    assert!(!receipt.exists());

    let non_json_braces = serde_json::json!({
        "ev": "request",
        "seq": 0,
        "t": 0,
        "id": 1,
        "method": "POST",
        "path": "/v1",
        "headers": { "Content-Type": "text/css" },
        "body": "body { color: red; }",
        "side": "upstream"
    });
    std::fs::write(&capture, format!("{non_json_braces}\n"))?;
    run(&request(&capture, &output, &receipt, Some(&policy)))?;
    assert!(std::fs::read_to_string(&output)?.contains("body { color: red; }"));
    std::fs::remove_file(&output)?;
    std::fs::remove_file(&receipt)?;

    let invalid_length = serde_json::json!({
        "kind": "request",
        "schema": LOSSLESS_SCHEMA_V1,
        "seq": 0,
        "mono_us": 0,
        "exchange": 1,
        "method": "POST",
        "target": "/v1",
        "http_version": "HTTP/1.1",
        "headers": [],
        "body": {
            "encoding": "base64",
            "base64": base64::engine::general_purpose::STANDARD.encode(b"abc"),
            "len": 4
        }
    });
    std::fs::write(&capture, format!("{invalid_length}\n"))?;
    let error = must_fail(run(&request(&capture, &output, &receipt, None)))?;
    assert!(error.to_string().contains("does not match its bytes"));
    assert!(!output.exists());
    assert!(!receipt.exists());

    let prefix = b"literal-secret-canary";
    let truncated_secret = serde_json::json!({
        "kind": "request",
        "schema": LOSSLESS_SCHEMA_V1,
        "seq": 0,
        "mono_us": 0,
        "exchange": 1,
        "method": "POST",
        "target": "/v1",
        "http_version": "HTTP/1.1",
        "headers": [],
        "body": {
            "encoding": "truncated",
            "base64": base64::engine::general_purpose::STANDARD.encode(prefix),
            "kept": prefix.len(),
            "original_len": prefix.len() + 1
        }
    });
    std::fs::write(&capture, format!("{truncated_secret}\n"))?;
    let error = must_fail(run(&request(&capture, &output, &receipt, Some(&policy))))?;
    assert!(error.to_string().contains("cannot be safely derived"));
    assert!(!output.exists());
    assert!(!receipt.exists());
    Ok(())
}

#[test]
fn forbidden_literals_in_structural_fields_and_keys_fail_closed() -> TestResult {
    let directory = TestDir::new("literal-postcondition")?;
    let capture = directory.join("raw.jsonl");
    let policy = directory.join("policy.json");
    let output = directory.join("sanitized.jsonl");
    let receipt = directory.join("receipt.json");
    write_policy(&policy, "literal-secret-canary")?;

    let structural = serde_json::json!({
        "ev": "request",
        "seq": 0,
        "t": 0,
        "id": 1,
        "method": "GET",
        "path": "/v1",
        "headers": {},
        "body": null,
        "side": "literal-secret-canary"
    });
    std::fs::write(&capture, format!("{structural}\n"))?;
    let error = must_fail(run(&request(&capture, &output, &receipt, Some(&policy))))?;
    assert!(
        error
            .to_string()
            .contains("still contains configured literal")
    );
    assert!(!output.exists());
    assert!(!receipt.exists());

    let extension_key = serde_json::json!({
        "ev": "request",
        "seq": 0,
        "t": 0,
        "id": 1,
        "method": "GET",
        "path": "/v1",
        "headers": {},
        "body": null,
        "side": "upstream",
        "future": { "literal-secret-canary-key": "safe" }
    });
    std::fs::write(&capture, format!("{extension_key}\n"))?;
    let error = must_fail(run(&request(&capture, &output, &receipt, Some(&policy))))?;
    assert!(
        error
            .to_string()
            .contains("still contains configured literal")
    );
    assert!(!output.exists());
    assert!(!receipt.exists());
    Ok(())
}

#[test]
fn malformed_cookie_header_is_redacted_as_a_whole() -> TestResult {
    let policy = policy_rules(None)?;
    let mut counters = Counters::new(
        &policy,
        Instant::now() + WORKER_TIMEOUT,
        SanitizeCancellation::default(),
        MAX_OUTPUT_BYTES,
    );

    let sanitized = sanitize_header_value(
        "Cookie",
        "session=public; bearer-secret-canary",
        &policy,
        &mut counters,
    )?;

    assert_eq!(sanitized, "__WIRETAP_REDACTED_V1_builtin.header.cookie__");
    assert!(!sanitized.contains("bearer-secret-canary"));
    Ok(())
}

#[test]
fn lossless_header_value_and_base64_stay_consistent() -> TestResult {
    let policy = policy_rules(None)?;
    let mut counters = Counters::new(
        &policy,
        Instant::now() + WORKER_TIMEOUT,
        SanitizeCancellation::default(),
        MAX_OUTPUT_BYTES,
    );
    let raw = RawHeader::with_value_bytes("X-Trace", b"safe");
    let mut headers = serde_json::to_value([raw])?;
    sanitize_headers(&mut headers, &policy, &mut counters)?;
    let header = headers
        .as_array()
        .and_then(|headers| headers.first())
        .ok_or("header missing")?;
    let display = header
        .get("value")
        .and_then(Value::as_str)
        .ok_or("display missing")?;
    let encoded = header
        .get("value_base64")
        .and_then(Value::as_str)
        .ok_or("base64 missing")?;
    assert_eq!(
        base64::engine::general_purpose::STANDARD.decode(encoded)?,
        display.as_bytes()
    );

    let mut ambiguous = serde_json::json!([{
        "name": "X-Trace", "value": "one", "value_base64": "dHdv"
    }]);
    assert!(sanitize_headers(&mut ambiguous, &policy, &mut counters).is_err());
    Ok(())
}

#[test]
fn changed_lossless_body_rewrites_content_length_base64() -> TestResult {
    let literals = vec![LiteralRule {
        id: "literal-canary".to_string(),
        value: "literal-secret-canary".to_string(),
    }];
    let policy = policy_rules(Some(PolicyFile {
        schema: SANITIZE_POLICY_SCHEMA.to_string(),
        id: "length-coherence".to_string(),
        revision: "1".to_string(),
        json_fields: Vec::new(),
        query_parameters: Vec::new(),
        literals,
    }))?;
    let mut counters = Counters::new(
        &policy,
        Instant::now() + WORKER_TIMEOUT,
        SanitizeCancellation::default(),
        MAX_OUTPUT_BYTES,
    );
    let body = "literal-secret-canary";
    let length = body.len().to_string();
    let mut event = serde_json::json!({
        "headers": [RawHeader::with_value_bytes("Content-Length", length.as_bytes())],
        "body": { "encoding": "text", "text": body }
    });
    sanitize_event(&mut event, &policy, &mut counters)?;

    let sanitized_body = event["body"]["text"]
        .as_str()
        .ok_or("sanitized body missing")?;
    let header = event["headers"]
        .as_array()
        .and_then(|headers| headers.first())
        .ok_or("content-length header missing")?;
    let display = header
        .get("value")
        .and_then(Value::as_str)
        .ok_or("content-length display missing")?;
    let encoded = header
        .get("value_base64")
        .and_then(Value::as_str)
        .ok_or("content-length base64 missing")?;
    assert_eq!(display, sanitized_body.len().to_string());
    assert_eq!(
        base64::engine::general_purpose::STANDARD.decode(encoded)?,
        display.as_bytes()
    );
    Ok(())
}

#[test]
fn sensitive_binary_header_base64_never_survives_sanitization() -> TestResult {
    let policy = policy_rules(None)?;
    let mut counters = Counters::new(
        &policy,
        Instant::now() + WORKER_TIMEOUT,
        SanitizeCancellation::default(),
        MAX_OUTPUT_BYTES,
    );
    let secret = b"secret\xffcanary";
    let encoded = base64::engine::general_purpose::STANDARD.encode(secret);
    let mut headers = serde_json::json!([{
        "name": "Authorization",
        "value": String::from_utf8_lossy(secret),
        "value_base64": encoded,
    }]);
    sanitize_headers(&mut headers, &policy, &mut counters)?;
    let output = serde_json::to_string(&headers)?;
    assert!(!output.contains("secret"));
    assert!(!output.contains(&base64::engine::general_purpose::STANDARD.encode(secret)));
    assert!(!output.contains("value_base64"));
    Ok(())
}

#[test]
fn cancelled_worker_publishes_nothing() -> TestResult {
    let directory = TestDir::new("cancelled")?;
    let capture = directory.join("raw.jsonl");
    let output = directory.join("sanitized.jsonl");
    let receipt = directory.join("receipt.json");
    std::fs::write(&capture, wire_capture()?)?;
    let cancellation = SanitizeCancellation::default();
    cancellation.cancel();

    let error = must_fail(run_with_cancellation(
        &request(&capture, &output, &receipt, None),
        cancellation,
    ))?;
    assert_eq!(error.to_string(), "sanitizer operation was cancelled");
    assert!(!output.exists());
    assert!(!receipt.exists());
    Ok(())
}

/// The derivative is evidence, so one bad or oversized event publishes nothing.
#[test]
fn reader_policy_is_strict() -> TestResult {
    let directory = TestDir::new("reader")?;
    let [capture, output, receipt] =
        ["raw.jsonl", "sanitized.jsonl", "receipt.json"].map(|name| directory.join(name));
    let sanitize = || must_fail(run(&request(&capture, &output, &receipt, None)));
    let mut raw = wire_capture()?;
    raw.extend_from_slice(b"{\"ev\":\"note\"\n");
    std::fs::write(&capture, &raw)?;
    let malformed = sanitize()?.to_string();
    assert!(malformed.contains("is not valid JSON"), "{malformed}");
    File::create(&capture)?.set_len(u64::try_from(MAX_EVENT_BYTES)? + 1)?;
    let oversized = sanitize()?.to_string();
    assert!(oversized.contains("capture event exceeds"), "{oversized}");
    assert!(!output.exists() && !receipt.exists());
    Ok(())
}

#[test]
fn existing_destinations_and_oversized_sources_fail_closed() -> TestResult {
    let directory = TestDir::new("bounds")?;
    let capture_path = directory.join("raw.jsonl");
    let output_path = directory.join("sanitized.jsonl");
    let receipt_path = directory.join("receipt.json");
    let raw = wire_capture()?;
    std::fs::write(&capture_path, &raw)?;
    std::fs::write(&output_path, b"existing-output")?;
    let error = must_fail(run(&request(
        &capture_path,
        &output_path,
        &receipt_path,
        None,
    )))?;
    assert!(error.to_string().contains("already exists"));
    assert_eq!(std::fs::read(&output_path)?, b"existing-output");
    assert!(!receipt_path.exists());

    std::fs::remove_file(&output_path)?;
    let file = File::create(&capture_path)?;
    file.set_len(MAX_SOURCE_BYTES + 1)?;
    drop(file);
    let error = must_fail(run(&request(
        &capture_path,
        &output_path,
        &receipt_path,
        None,
    )))?;
    assert!(error.to_string().contains("byte limit"));
    assert!(!output_path.exists());
    assert!(!receipt_path.exists());
    Ok(())
}

#[test]
fn output_limit_counts_event_newlines_but_not_blank_source_lines() -> TestResult {
    let directory = TestDir::new("output-limit")?;
    let capture = directory.join("raw.jsonl");
    let output = directory.join("sanitized.jsonl");
    let receipt = directory.join("receipt.json");
    let event = r#"{"ev":"note","seq":0,"t":0,"text":"hello"}"#;
    let raw = format!(" \r\n{event}\r\n\n{event}");
    std::fs::write(&capture, &raw)?;
    let expected = format!("{event}\n{event}\n");
    let limit = expected.len() as u64;
    let args = request(&capture, &output, &receipt, None);
    let error = must_fail(run_with_output_limit(
        &args,
        SanitizeCancellation::default(),
        limit - 1,
    ))?;
    assert_eq!(
        error.to_string(),
        format!("sanitized capture exceeds the {} byte limit", limit - 1)
    );
    assert!(!output.exists());
    assert!(!receipt.exists());

    let report = run_with_output_limit(&args, SanitizeCancellation::default(), limit)?;
    assert_eq!(std::fs::read_to_string(output)?, expected);
    assert_eq!(report.receipt.source.digest.bytes, raw.len() as u64);
    assert_eq!(report.receipt.output.bytes, limit);
    assert_eq!(report.receipt.events.read, 2);
    assert_eq!(report.receipt.events.written, 2);
    Ok(())
}

#[test]
fn placeholder_expansion_over_output_limit_publishes_nothing() -> TestResult {
    let directory = TestDir::new("output-expansion")?;
    let capture = directory.join("raw.jsonl");
    let policy = directory.join("policy.json");
    let output = directory.join("sanitized.jsonl");
    let receipt = directory.join("receipt.json");
    write_policy(&policy, "literal-secret-canary")?;
    let event = serde_json::json!({
        "ev": "request",
        "seq": 0,
        "t": 0,
        "id": 1,
        "method": "POST",
        "path": "/v1",
        "headers": {},
        "body": "literal-secret-canary".repeat(20),
        "side": "upstream"
    });
    std::fs::write(&capture, format!("{event}\n"))?;

    let error = must_fail(run_with_output_limit(
        &request(&capture, &output, &receipt, Some(&policy)),
        SanitizeCancellation::default(),
        512,
    ))?;
    assert!(error.to_string().contains("redaction expansion exceeds"));
    assert!(!output.exists());
    assert!(!receipt.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_and_fifo_inputs_are_rejected_without_blocking() -> TestResult {
    use std::os::unix::fs::symlink;

    let directory = TestDir::new("special-input")?;
    let real = directory.join("real.jsonl");
    let linked = directory.join("linked.jsonl");
    let fifo = directory.join("capture.fifo");
    let output = directory.join("sanitized.jsonl");
    let receipt = directory.join("receipt.json");
    std::fs::write(&real, wire_capture()?)?;
    symlink(&real, &linked)?;
    let error = must_fail(run(&request(&linked, &output, &receipt, None)))?;
    assert!(error.to_string().contains("non-symlink"));

    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let fifo_name = CString::new(fifo.as_os_str().as_bytes())?;
    // SAFETY: fifo_name is a valid NUL-terminated path and mode has no invalid bits.
    let created = unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) };
    if created != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let started = Instant::now();
    let error = must_fail(run(&request(&fifo, &output, &receipt, None)))?;
    assert!(error.to_string().contains("regular"));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(!output.exists());
    assert!(!receipt.exists());
    Ok(())
}

#[test]
fn malformed_policy_does_not_reflect_secret_source() -> TestResult {
    let directory = TestDir::new("policy-redaction")?;
    let capture = directory.join("raw.jsonl");
    let output = directory.join("sanitized.jsonl");
    let receipt = directory.join("receipt.json");
    let policy = directory.join("policy.json");
    let canary = "policy-secret-canary";
    std::fs::write(&capture, wire_capture()?)?;
    std::fs::write(&policy, format!("{{\"unknown-{canary}\":\"{canary}\"}}"))?;
    let error = must_fail(run(&request(&capture, &output, &receipt, Some(&policy))))?;
    assert_eq!(error.to_string(), "sanitize policy is invalid");
    assert!(!error.to_string().contains(canary));
    assert!(!output.exists());
    assert!(!receipt.exists());
    Ok(())
}

#[test]
fn destination_aliases_are_rejected_after_parent_normalization() -> TestResult {
    let directory = TestDir::new("destination-alias")?;
    let child = directory.join("child");
    std::fs::create_dir(&child)?;
    let capture = directory.join("raw.jsonl");
    let output = directory.join("sanitized.jsonl");
    let receipt = child.join("..").join("sanitized.jsonl");
    std::fs::write(&capture, wire_capture()?)?;

    let error = must_fail(run(&request(&capture, &output, &receipt, None)))?;
    assert_eq!(
        error.to_string(),
        "output and receipt must be different paths"
    );
    assert!(!output.exists());
    assert_eq!(
        parent_directory(Path::new("relative.jsonl")),
        Path::new(".")
    );
    Ok(())
}

#[test]
fn wire_raw_headers_redacts_credentials_cookies_literals_and_updates_content_length() -> TestResult
{
    let directory = TestDir::new("raw-headers")?;
    let capture_path = directory.join("raw.jsonl");
    let policy_path = directory.join("policy.json");
    let output_path = directory.join("sanitized.jsonl");
    let receipt_path = directory.join("receipt.json");
    write_policy(&policy_path, "literal-secret-canary")?;

    let req_body = serde_json::json!({
        "client_secret": "raw-json-secret-canary",
        "keep": true
    })
    .to_string();
    let resp_body = "body-literal-secret-canary";

    let events = [
        serde_json::json!({
            "ev": "request",
            "seq": 0,
            "t": 0,
            "id": 9,
            "method": "POST",
            "path": "/v1/items",
            "headers": {
                "Authorization": "Bearer raw-auth-secret-canary",
                "X-Genesis-Lease": "raw-lease-secret-canary",
                "Cookie": "session=raw-req-cookie-canary; theme=dark",
                "X-Custom": "second-keep",
                "Location": "https://example.test/next?token=raw-location-secret-canary",
                "Content-Type": "application/json",
                "Content-Length": req_body.len().to_string()
            },
            "raw_headers": [
                ["Authorization", "Bearer raw-auth-secret-canary"],
                ["X-Genesis-Lease", "raw-lease-secret-canary"],
                ["Cookie", "session=raw-req-cookie-canary; theme=dark"],
                ["X-Custom", "first-literal-secret-canary"],
                ["X-Custom", "second-keep"],
                ["Location", "https://example.test/next?token=raw-location-secret-canary"],
                ["Content-Type", "application/json"],
                ["Content-Length", req_body.len().to_string()]
            ],
            "body": req_body,
            "side": "upstream"
        }),
        serde_json::json!({
            "ev": "response",
            "seq": 1,
            "t": 5,
            "id": 9,
            "side": "upstream",
            "status": 200,
            "headers": {
                "Set-Cookie": "prefs=raw-resp-cookie-two-canary; Path=/; Secure",
                "X-Note": "resp-literal-secret-canary",
                "Content-Length": resp_body.len().to_string()
            },
            "raw_headers": [
                ["Set-Cookie", "sid=raw-resp-cookie-one-canary; HttpOnly"],
                ["Set-Cookie", "prefs=raw-resp-cookie-two-canary; Path=/; Secure"],
                ["X-Note", "resp-literal-secret-canary"],
                ["Content-Length", resp_body.len().to_string()]
            ],
            "body": resp_body,
            "ms": 5.0,
            "streamed": false
        }),
    ];
    let mut raw = Vec::new();
    for event in &events {
        raw.extend(serde_json::to_vec(event)?);
        raw.push(b'\n');
    }
    let raw_text = String::from_utf8(raw.clone())?;
    const CANARIES: [&str; 8] = [
        "raw-auth-secret-canary",
        "raw-lease-secret-canary",
        "raw-req-cookie-canary",
        "raw-location-secret-canary",
        "raw-resp-cookie-one-canary",
        "raw-resp-cookie-two-canary",
        "raw-json-secret-canary",
        "literal-secret-canary",
    ];
    for canary in CANARIES {
        assert!(
            raw_text.contains(canary),
            "negative control missing {canary}"
        );
    }
    std::fs::write(&capture_path, &raw)?;

    let report = run(&request(
        &capture_path,
        &output_path,
        &receipt_path,
        Some(&policy_path),
    ))?;
    let output_text = std::fs::read_to_string(&output_path)?;
    let receipt_text = std::fs::read_to_string(&receipt_path)?;
    for canary in CANARIES {
        assert!(!output_text.contains(canary), "output leaked {canary}");
        assert!(!receipt_text.contains(canary), "receipt leaked {canary}");
    }

    let parsed: Vec<WireEvent> = output_text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(parsed.len(), 2);

    let WireEvent::Request {
        raw_headers: Some(req_raw),
        body: Some(sanitized_req_body),
        ..
    } = &parsed[0]
    else {
        return Err("expected sanitized Request with raw_headers".into());
    };
    assert_eq!(
        req_raw.as_slice(),
        &[
            (
                "Authorization".to_string(),
                "__WIRETAP_REDACTED_V1_builtin.header.authorization__".to_string(),
            ),
            (
                "X-Genesis-Lease".to_string(),
                "__WIRETAP_REDACTED_V1_builtin.header.credential-shaped__".to_string(),
            ),
            (
                "Cookie".to_string(),
                "session=__WIRETAP_REDACTED_V1_builtin.header.cookie__; theme=__WIRETAP_REDACTED_V1_builtin.header.cookie__".to_string(),
            ),
            (
                "X-Custom".to_string(),
                "first-__WIRETAP_REDACTED_V1_policy.literal.literal-canary__".to_string(),
            ),
            ("X-Custom".to_string(), "second-keep".to_string()),
            (
                "Location".to_string(),
                "https://example.test/next?token=__WIRETAP_REDACTED_V1_builtin.query.token__"
                    .to_string(),
            ),
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Content-Length".to_string(),
                sanitized_req_body.len().to_string(),
            ),
        ]
    );

    let WireEvent::Response {
        raw_headers: Some(resp_raw),
        body: Some(sanitized_resp_body),
        ..
    } = &parsed[1]
    else {
        return Err("expected sanitized Response with raw_headers".into());
    };
    assert_eq!(
        resp_raw.as_slice(),
        &[
            (
                "Set-Cookie".to_string(),
                "sid=__WIRETAP_REDACTED_V1_builtin.header.set-cookie__; HttpOnly".to_string(),
            ),
            (
                "Set-Cookie".to_string(),
                "prefs=__WIRETAP_REDACTED_V1_builtin.header.set-cookie__; Path=/; Secure"
                    .to_string(),
            ),
            (
                "X-Note".to_string(),
                "resp-__WIRETAP_REDACTED_V1_policy.literal.literal-canary__".to_string(),
            ),
            (
                "Content-Length".to_string(),
                sanitized_resp_body.len().to_string(),
            ),
        ]
    );

    let rule_count = |id: &str| {
        report
            .receipt
            .redactions
            .by_rule
            .iter()
            .find(|rule| rule.id == id)
            .map(|rule| rule.count)
    };
    assert_eq!(rule_count("builtin.header.authorization"), Some(2));
    assert_eq!(rule_count("builtin.header.set-cookie"), Some(3));
    assert_eq!(rule_count("policy.literal.literal-canary"), Some(4));
    Ok(())
}

#[test]
fn ws_frame_redacts_secrets_and_body_base64_is_scrubbed_on_secret_hit() -> TestResult {
    let directory = TestDir::new("ws-and-base64")?;
    let capture_path = directory.join("raw.jsonl");
    let policy_path = directory.join("policy.json");
    let output_path = directory.join("sanitized.jsonl");
    let receipt_path = directory.join("receipt.json");
    write_policy(&policy_path, "literal-secret-canary")?;

    let secret_json_body = serde_json::json!({
        "client_secret": "req-json-secret-canary",
        "ok": true
    })
    .to_string();
    let secret_json_b64 = base64::engine::general_purpose::STANDARD.encode(&secret_json_body);
    let binary_secret = b"\x00\x00\x00\x00\x16literal-secret-canary!";
    let binary_secret_b64 = base64::engine::general_purpose::STANDARD.encode(binary_secret);
    let clean_proto = b"\x00\x00\x00\x00\x02\x08\x2a";
    let clean_proto_b64 = base64::engine::general_purpose::STANDARD.encode(clean_proto);

    let events = [
        // 0: Request with secret in body AND raw body_base64 -> body redacted, body_base64 cleared.
        serde_json::json!({
            "ev": "request",
            "seq": 0,
            "t": 0,
            "id": 1,
            "method": "POST",
            "path": "/v1/auth",
            "headers": { "content-type": "application/json" },
            "http_version": "HTTP/2.0",
            "body": secret_json_body,
            "body_base64": secret_json_b64,
            "side": "upstream"
        }),
        // 1: Response with body=null and literal secret inside binary body_base64 -> body_base64 scrubbed.
        serde_json::json!({
            "ev": "response",
            "seq": 1,
            "t": 2,
            "id": 1,
            "side": "upstream",
            "status": 200,
            "headers": { "content-type": "application/grpc+proto" },
            "http_version": "HTTP/2.0",
            "body": null,
            "body_base64": binary_secret_b64,
            "ms": 2.0,
            "streamed": false
        }),
        // 2: Clean gRPC response with no secrets -> body_base64 preserved.
        serde_json::json!({
            "ev": "response",
            "seq": 2,
            "t": 3,
            "id": 2,
            "side": "upstream",
            "status": 200,
            "headers": { "content-type": "application/grpc+proto" },
            "http_version": "HTTP/2.0",
            "body": null,
            "body_base64": clean_proto_b64,
            "ms": 1.0,
            "streamed": false
        }),
        // 3: WsFrame with JSON field secret + literal secret -> body redacted, metadata preserved.
        serde_json::json!({
            "ev": "ws_frame",
            "seq": 3,
            "t": 10,
            "id": 3,
            "frame_index": 7,
            "side": "client",
            "opcode": "text",
            "masked": true,
            "len": 64,
            "body": r#"{"client_secret":"ws-json-secret-canary","note":"literal-secret-canary"}"#,
            "close_code": null
        }),
        // 4: WsFrame close frame with literal secret in close reason -> body redacted, close_code preserved.
        serde_json::json!({
            "ev": "ws_frame",
            "seq": 4,
            "t": 12,
            "id": 3,
            "frame_index": 8,
            "side": "server",
            "opcode": "close",
            "masked": false,
            "len": 25,
            "body": "bye literal-secret-canary",
            "close_code": 1000
        }),
    ];
    let mut raw = Vec::new();
    for event in &events {
        raw.extend(serde_json::to_vec(event)?);
        raw.push(b'\n');
    }
    std::fs::write(&capture_path, &raw)?;

    let report = run(&request(
        &capture_path,
        &output_path,
        &receipt_path,
        Some(&policy_path),
    ))?;
    assert_eq!(report.receipt.events.written, 5);
    let output_text = std::fs::read_to_string(&output_path)?;
    for leaked in [
        "req-json-secret-canary",
        "ws-json-secret-canary",
        "literal-secret-canary",
        &secret_json_b64,
        &binary_secret_b64,
    ] {
        assert!(
            !output_text.contains(leaked),
            "leaked {leaked}: {output_text}"
        );
    }

    let parsed: Vec<WireEvent> = output_text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(parsed.len(), 5);

    let WireEvent::Request {
        body: Some(req_body),
        body_base64: req_b64,
        ..
    } = &parsed[0]
    else {
        return Err("expected sanitized request at index 0".into());
    };
    assert!(req_body.contains("__WIRETAP_REDACTED_V1_policy.json.client-secret__"));
    assert!(
        req_b64.is_none(),
        "body_base64 must be scrubbed when body changed"
    );

    let WireEvent::Response {
        body_base64: scrubbed_b64,
        ..
    } = &parsed[1]
    else {
        return Err("expected sanitized response at index 1".into());
    };
    assert!(
        scrubbed_b64.is_none(),
        "body_base64 must be scrubbed when decoded bytes match a literal rule"
    );

    let WireEvent::Response {
        body_base64: kept_b64,
        ..
    } = &parsed[2]
    else {
        return Err("expected clean response at index 2".into());
    };
    assert_eq!(kept_b64.as_deref(), Some(clean_proto_b64.as_str()));

    let WireEvent::WsFrame {
        frame_index,
        side,
        opcode,
        masked,
        len,
        body: Some(ws_body),
        close_code,
        ..
    } = &parsed[3]
    else {
        return Err("expected sanitized WsFrame at index 3".into());
    };
    assert_eq!(
        (
            *frame_index,
            side.as_str(),
            opcode.as_str(),
            *masked,
            *len,
            *close_code
        ),
        (7, "client", "text", true, 64, None)
    );
    assert!(ws_body.contains("__WIRETAP_REDACTED_V1_policy.json.client-secret__"));
    assert!(ws_body.contains("__WIRETAP_REDACTED_V1_policy.literal.literal-canary__"));

    let WireEvent::WsFrame {
        frame_index: c_idx,
        side: c_side,
        opcode: c_op,
        masked: c_masked,
        body: Some(c_body),
        close_code: c_code,
        ..
    } = &parsed[4]
    else {
        return Err("expected sanitized close WsFrame at index 4".into());
    };
    assert_eq!(
        (*c_idx, c_side.as_str(), c_op.as_str(), *c_masked, *c_code),
        (8, "server", "close", false, Some(1000))
    );
    assert_eq!(
        c_body,
        "bye __WIRETAP_REDACTED_V1_policy.literal.literal-canary__"
    );
    Ok(())
}

#[test]
fn sanitize_redacts_base64_binary_ping_pong_ws_frames_and_scrubs_truncated() -> TestResult {
    use base64::Engine as _;

    let dir = TestDir::new("ws-bin")?;
    let capture_path = dir.join("ws-bin.jsonl");
    let output_path = dir.join("ws-bin.sanitized.jsonl");
    let receipt_path = dir.join("ws-bin.receipt.json");
    let policy_path = dir.join("policy.json");
    write_policy(&policy_path, "ws-binary-secret-canary")?;

    let bin_literal = b"\x00\x01ws-binary-secret-canary\xff";
    let bin_literal_b64 = base64::engine::general_purpose::STANDARD.encode(bin_literal);
    let ping_json = br#"{"client_secret":"ws-ping-json-secret","ok":true}"#;
    let ping_json_b64 = base64::engine::general_purpose::STANDARD.encode(ping_json);
    let pong_clean = b"\xde\xad\xbe\xef";
    let pong_clean_b64 = base64::engine::general_purpose::STANDARD.encode(pong_clean);

    let events = vec![
        serde_json::json!({
            "ev": "ws_frame",
            "seq": 0,
            "t": 1,
            "id": 10,
            "frame_index": 0,
            "side": "client",
            "opcode": "binary",
            "masked": true,
            "len": bin_literal.len(),
            "body": bin_literal_b64,
            "close_code": null
        }),
        serde_json::json!({
            "ev": "ws_frame",
            "seq": 1,
            "t": 2,
            "id": 10,
            "frame_index": 1,
            "side": "client",
            "opcode": "ping",
            "masked": true,
            "len": ping_json.len(),
            "body": ping_json_b64,
            "close_code": null
        }),
        serde_json::json!({
            "ev": "ws_frame",
            "seq": 2,
            "t": 3,
            "id": 10,
            "frame_index": 2,
            "side": "server",
            "opcode": "pong",
            "masked": false,
            "len": pong_clean.len(),
            "body": pong_clean_b64,
            "close_code": null
        }),
        // Truncated binary frame (len > decoded.len()) containing secret -> body scrubbed to null.
        serde_json::json!({
            "ev": "ws_frame",
            "seq": 3,
            "t": 4,
            "id": 10,
            "frame_index": 3,
            "side": "server",
            "opcode": "binary",
            "masked": false,
            "len": 128_000,
            "body": bin_literal_b64,
            "close_code": null
        }),
    ];
    let mut raw = Vec::new();
    for event in &events {
        raw.extend(serde_json::to_vec(event)?);
        raw.push(b'\n');
    }
    std::fs::write(&capture_path, &raw)?;

    let report = run(&request(
        &capture_path,
        &output_path,
        &receipt_path,
        Some(&policy_path),
    ))?;
    assert_eq!(report.receipt.events.written, 4);
    let output_text = std::fs::read_to_string(&output_path)?;
    assert!(!output_text.contains(&bin_literal_b64));
    assert!(!output_text.contains(&ping_json_b64));

    let parsed: Vec<WireEvent> = output_text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;

    let WireEvent::WsFrame {
        body: Some(redacted_bin_b64),
        ..
    } = &parsed[0]
    else {
        return Err("expected redacted binary ws_frame".into());
    };
    let redacted_bin = base64::engine::general_purpose::STANDARD.decode(redacted_bin_b64)?;
    let redacted_bin_str = String::from_utf8_lossy(&redacted_bin);
    assert!(!redacted_bin_str.contains("ws-binary-secret-canary"));
    assert!(redacted_bin_str.contains("__WIRETAP_REDACTED_V1_policy.literal.literal-canary__"));

    let WireEvent::WsFrame {
        body: Some(redacted_ping_b64),
        ..
    } = &parsed[1]
    else {
        return Err("expected redacted ping ws_frame".into());
    };
    let redacted_ping = base64::engine::general_purpose::STANDARD.decode(redacted_ping_b64)?;
    let redacted_ping_str = String::from_utf8(redacted_ping)?;
    assert!(!redacted_ping_str.contains("ws-ping-json-secret"));
    assert!(redacted_ping_str.contains("__WIRETAP_REDACTED_V1_policy.json.client-secret__"));

    let WireEvent::WsFrame {
        body: Some(kept_pong_b64),
        ..
    } = &parsed[2]
    else {
        return Err("expected clean pong ws_frame".into());
    };
    assert_eq!(kept_pong_b64, &pong_clean_b64);

    let WireEvent::WsFrame {
        body: scrubbed_trunc,
        ..
    } = &parsed[3]
    else {
        return Err("expected truncated binary ws_frame".into());
    };
    assert!(
        scrubbed_trunc.is_none(),
        "truncated binary ws_frame with secret must scrub body to null"
    );
    Ok(())
}
