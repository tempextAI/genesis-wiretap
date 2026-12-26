//! Event, body and JSON redaction.

use super::*;

pub(super) struct BodyResult {
    pub(super) bytes: Option<usize>,
    pub(super) changed: bool,
}

pub(super) fn validate_event(
    event: &Value,
    expected: Option<CaptureFormat>,
) -> Result<CaptureFormat, SanitizeError> {
    let format = if event.get("ev").and_then(Value::as_str).is_some() {
        if WireEvent::deserialize(event).is_err() {
            return Err(SanitizeError::InvalidArgument(
                "capture contains an invalid WireEvent".to_string(),
            ));
        }
        CaptureFormat::WireEventV1
    } else if event.get("kind").and_then(Value::as_str).is_some() {
        if event.get("schema").and_then(Value::as_str) != Some(LOSSLESS_SCHEMA_V1) {
            return Err(SanitizeError::InvalidArgument(
                "capture contains an unsupported lossless schema".to_string(),
            ));
        }
        if LosslessEvent::deserialize(event).is_err() {
            return Err(SanitizeError::InvalidArgument(
                "capture contains an invalid lossless event".to_string(),
            ));
        }
        CaptureFormat::LosslessV1
    } else {
        return Err(SanitizeError::InvalidArgument(
            "capture contains an unsupported event format".to_string(),
        ));
    };
    if expected.is_some_and(|expected| expected != format) {
        return Err(SanitizeError::InvalidArgument(
            "capture mixes incompatible event formats".to_string(),
        ));
    }
    Ok(format)
}

pub(super) fn update_event_summary(event: &Value, state: &mut EventState) {
    if event.get("kind").and_then(Value::as_str) == Some("exchange_failed") {
        state.failed_exchanges = state.failed_exchanges.saturating_add(1);
    }
    if event
        .get("body")
        .and_then(Value::as_object)
        .and_then(|body| body.get("encoding"))
        .and_then(Value::as_str)
        == Some("truncated")
    {
        state.truncated_bodies = state.truncated_bodies.saturating_add(1);
    }
}

pub(super) fn sanitize_event(
    event: &mut Value,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<(), SanitizeError> {
    let json_expected = event
        .get("headers")
        .is_some_and(headers_indicate_json_content)
        || event
            .get("raw_headers")
            .is_some_and(raw_headers_indicate_json_content);
    let body = if is_binary_ws_frame(event) {
        sanitize_ws_binary_body(event, policy, counters)?
    } else {
        event
            .get_mut("body")
            .map(|body| sanitize_body(body, json_expected, policy, counters))
            .transpose()?
            .unwrap_or(BodyResult {
                bytes: Some(0),
                changed: false,
            })
    };
    sanitize_body_base64(event, body.changed, json_expected, policy, counters)?;
    if let Some(headers) = event.get_mut("headers") {
        sanitize_headers(headers, policy, counters)?;
        if body.changed {
            if let Some(bytes) = body.bytes {
                update_content_length(headers, bytes);
            }
        }
    }
    if let Some(raw_headers) = event.get_mut("raw_headers")
        && !raw_headers.is_null()
    {
        sanitize_raw_headers(raw_headers, policy, counters)?;
        if body.changed
            && let Some(bytes) = body.bytes
        {
            update_raw_content_length(raw_headers, bytes);
        }
    }
    for key in ["path", "target"] {
        if let Some(target) = event
            .get_mut(key)
            .and_then(|value| value.as_str())
            .map(str::to_string)
        {
            let sanitized = sanitize_target(&target, policy, counters)?;
            event[key] = Value::String(sanitized);
        }
    }
    let note_field = match (
        event.get("ev").and_then(Value::as_str),
        event.get("kind").and_then(Value::as_str),
    ) {
        (Some("note"), _) | (_, Some("note")) => Some("text"),
        (_, Some("exchange_failed")) => Some("reason"),
        _ => None,
    };
    let mut skip_top_field = None;
    if let Some(field) = note_field
        && !policy.json_fields.iter().any(|rule| rule.selector == field)
        && let Some(text) = event.get(field).and_then(Value::as_str).map(str::to_string)
    {
        let sanitized = sanitize_note_text(&text, policy, counters)?;
        event[field] = Value::String(sanitized);
        skip_top_field = Some(field);
    }
    sanitize_other_strings(event, policy, counters, true, skip_top_field)
}

fn is_query_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '<' | '>' | ',' | ';' | ')' | ']' | '}' | '#' | '?'
        )
}

fn sanitize_note_text(
    text: &str,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<String, SanitizeError> {
    const SENTENCE_END_PUNCTUATION: &[char] = &['.', '!', ':'];

    if !text.contains('?') {
        return redact_literals(text, &policy.literals, counters)
            .map(|(value, _)| value.into_owned());
    }

    let mut after_queries = String::with_capacity(text.len());
    let mut protected: Vec<(usize, usize)> = Vec::new();
    let mut copied_until = 0usize;
    let mut scan_from = 0usize;

    while let Some(rel_q) = text[scan_from..].find('?') {
        counters.check_deadline()?;
        let q_start = scan_from + rel_q + 1;
        let q_raw_end = text[q_start..]
            .find(is_query_delimiter)
            .map_or(text.len(), |offset| q_start + offset);
        let q_trimmed = text[q_start..q_raw_end].trim_end_matches(SENTENCE_END_PUNCTUATION);
        let q_end = q_start + q_trimmed.len();

        let mut part_start = q_start;
        for component in q_trimmed.split('&') {
            counters.check_deadline()?;
            if let Some((name, value)) = component.split_once('=')
                && let Some(rule) = matching_query_rule(name, policy)
            {
                let value_start = part_start + name.len() + 1;
                let value_end = value_start + value.len();
                after_queries.push_str(&text[copied_until..value_start]);
                counters.increment(&rule.id)?;
                let ph = placeholder(&rule.id);
                let ph_start = after_queries.len();
                after_queries.push_str(&ph);
                protected.push((ph_start, after_queries.len()));
                copied_until = value_end;
            }
            part_start += component.len() + 1;
        }
        scan_from = q_end.max(q_start);
    }

    if protected.is_empty() {
        return redact_literals(text, &policy.literals, counters)
            .map(|(value, _)| value.into_owned());
    }

    after_queries.push_str(&text[copied_until..]);
    let mut output = String::with_capacity(after_queries.len());
    let mut plain_start = 0usize;
    for (ph_start, ph_end) in protected {
        let (plain, _) = redact_literals(
            &after_queries[plain_start..ph_start],
            &policy.literals,
            counters,
        )?;
        output.push_str(&plain);
        output.push_str(&after_queries[ph_start..ph_end]);
        plain_start = ph_end;
    }
    let (tail, _) = redact_literals(&after_queries[plain_start..], &policy.literals, counters)?;
    output.push_str(&tail);
    Ok(output)
}

pub(super) fn sanitize_body(
    body: &mut Value,
    json_expected: bool,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<BodyResult, SanitizeError> {
    if body.is_null() {
        return Ok(BodyResult {
            bytes: Some(0),
            changed: false,
        });
    }
    if let Some(text) = body.as_str() {
        let (sanitized, changed) = sanitize_body_text(text, json_expected, policy, counters)?;
        let bytes = sanitized.len();
        if changed {
            *body = Value::String(sanitized.into_owned());
        }
        return Ok(BodyResult {
            bytes: Some(bytes),
            changed,
        });
    }
    let object = body.as_object_mut().ok_or_else(|| {
        SanitizeError::InvalidArgument("capture body has an unsupported shape".to_string())
    })?;
    let encoding = object
        .get("encoding")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SanitizeError::InvalidArgument("capture body is missing its encoding".to_string())
        })?
        .to_string();
    match encoding.as_str() {
        "empty" => Ok(BodyResult {
            bytes: Some(0),
            changed: false,
        }),
        "text" => {
            let (bytes, replacement) = {
                let text = object.get("text").and_then(Value::as_str).ok_or_else(|| {
                    SanitizeError::InvalidArgument("text body is invalid".to_string())
                })?;
                let (sanitized, changed) =
                    sanitize_body_text(text, json_expected, policy, counters)?;
                let bytes = sanitized.len();
                (bytes, changed.then(|| sanitized.into_owned()))
            };
            let changed = replacement.is_some();
            if let Some(sanitized) = replacement {
                object.insert("text".to_string(), Value::String(sanitized));
            }
            Ok(BodyResult {
                bytes: Some(bytes),
                changed,
            })
        }
        "base64" | "truncated" => {
            let encoded = object
                .get("base64")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    SanitizeError::InvalidArgument("base64 body is invalid".to_string())
                })?;
            let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
                return Err(SanitizeError::InvalidArgument(
                    "capture body contains invalid base64".to_string(),
                ));
            };
            let length_field = if encoding == "base64" { "len" } else { "kept" };
            let declared = object
                .get(length_field)
                .and_then(Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .ok_or_else(|| {
                    SanitizeError::InvalidArgument(format!("{encoding} body length is invalid"))
                })?;
            if declared != bytes.len() {
                return Err(SanitizeError::InvalidArgument(format!(
                    "{encoding} body length does not match its bytes"
                )));
            }
            if encoding == "truncated" {
                let original_len = object
                    .get("original_len")
                    .and_then(Value::as_u64)
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or_else(|| {
                        SanitizeError::InvalidArgument(
                            "truncated body original length is invalid".to_string(),
                        )
                    })?;
                if original_len <= declared {
                    return Err(SanitizeError::InvalidArgument(
                        "truncated body original length must exceed kept bytes".to_string(),
                    ));
                }
            }
            let (sanitized, changed) =
                sanitize_body_bytes(&bytes, json_expected, policy, counters)?;
            if encoding == "truncated" && changed {
                return Err(SanitizeError::InvalidArgument(
                    "truncated body contains redactable material and cannot be safely derived"
                        .to_string(),
                ));
            }
            if changed {
                object.insert(
                    "base64".to_string(),
                    Value::String(base64::engine::general_purpose::STANDARD.encode(&sanitized)),
                );
                object.insert(length_field.to_string(), Value::from(sanitized.len()));
            }
            Ok(BodyResult {
                bytes: (encoding == "base64").then_some(sanitized.len()),
                changed,
            })
        }
        _ => Err(SanitizeError::InvalidArgument(
            "capture body encoding is unsupported".to_string(),
        )),
    }
}

pub(super) fn sanitize_body_text<'a>(
    text: &'a str,
    json_expected: bool,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<(Cow<'a, str>, bool), SanitizeError> {
    if let Ok(mut json) = serde_json::from_str::<Value>(text) {
        let changed = sanitize_json(&mut json, policy, counters)?;
        if changed {
            let encoded = serde_json::to_string(&json).map_err(|error| {
                SanitizeError::Operation(format!("serialize sanitized JSON body: {error}"))
            })?;
            return Ok((Cow::Owned(encoded), true));
        }
        return Ok((Cow::Borrowed(text), false));
    }
    if !policy.json_fields.is_empty()
        && (json_expected
            || contains_configured_json_key(text.as_bytes(), &policy.json_fields, counters)?)
    {
        return Err(SanitizeError::InvalidArgument(
            "configured JSON fields cannot be safely sanitized from an invalid or truncated JSON body"
                .to_string(),
        ));
    }
    redact_literals(text, &policy.literals, counters)
}

pub(super) fn sanitize_body_bytes<'a>(
    bytes: &'a [u8],
    json_expected: bool,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<(Cow<'a, [u8]>, bool), SanitizeError> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let (sanitized, changed) = sanitize_body_text(text, json_expected, policy, counters)?;
        let out = match sanitized {
            Cow::Borrowed(_) => Cow::Borrowed(bytes),
            Cow::Owned(owned) => Cow::Owned(owned.into_bytes()),
        };
        return Ok((out, changed));
    }
    if !policy.json_fields.is_empty()
        && (json_expected || contains_configured_json_key(bytes, &policy.json_fields, counters)?)
    {
        return Err(SanitizeError::InvalidArgument(
            "configured JSON fields cannot be safely sanitized from a non-UTF-8 JSON body"
                .to_string(),
        ));
    }
    redact_literal_bytes(bytes, &policy.literals, counters)
}

pub(super) fn sanitize_json(
    value: &mut Value,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<bool, SanitizeError> {
    match value {
        Value::Object(object) => {
            let mut changed = false;
            for (key, value) in object {
                counters.check_deadline()?;
                if let Some(rule) = policy
                    .json_fields
                    .iter()
                    .find(|rule| rule.selector == *key)
                    .cloned()
                {
                    counters.increment(&rule.id)?;
                    *value = Value::String(placeholder(&rule.id));
                    changed = true;
                } else {
                    changed |= sanitize_json(value, policy, counters)?;
                }
            }
            Ok(changed)
        }
        Value::Array(array) => {
            let mut changed = false;
            for value in array {
                counters.check_deadline()?;
                changed |= sanitize_json(value, policy, counters)?;
            }
            Ok(changed)
        }
        Value::String(text) => {
            let (sanitized, changed) = redact_literals(text, &policy.literals, counters)?;
            if changed {
                *text = sanitized.into_owned();
            }
            Ok(changed)
        }
        _ => Ok(false),
    }
}

fn is_binary_ws_frame(event: &Value) -> bool {
    event.get("ev").and_then(Value::as_str) == Some("ws_frame")
        && event
            .get("opcode")
            .and_then(Value::as_str)
            .is_some_and(|op| {
                op.eq_ignore_ascii_case("binary")
                    || op.eq_ignore_ascii_case("ping")
                    || op.eq_ignore_ascii_case("pong")
            })
}

fn sanitize_ws_binary_body(
    event: &mut Value,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<BodyResult, SanitizeError> {
    let Some(object) = event.as_object_mut() else {
        return Ok(BodyResult {
            bytes: Some(0),
            changed: false,
        });
    };
    let declared_len = object.get("len").and_then(Value::as_u64);
    let Some(raw_value) = object.get("body") else {
        return Ok(BodyResult {
            bytes: Some(0),
            changed: false,
        });
    };
    if raw_value.is_null() {
        return Ok(BodyResult {
            bytes: Some(0),
            changed: false,
        });
    }
    let encoded = raw_value.as_str().ok_or_else(|| {
        SanitizeError::InvalidArgument("ws_frame binary body must be a base64 string".to_string())
    })?;
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return Err(SanitizeError::InvalidArgument(
            "ws_frame binary body contains invalid base64".to_string(),
        ));
    };
    let (sanitized, changed) = sanitize_body_bytes(&decoded, false, policy, counters)?;
    if changed {
        let truncated = declared_len.is_some_and(|len| len > decoded.len() as u64);
        if truncated {
            object.insert("body".to_string(), Value::Null);
            return Ok(BodyResult {
                bytes: None,
                changed: true,
            });
        }
        let reencoded = base64::engine::general_purpose::STANDARD.encode(sanitized.as_ref());
        object.insert("body".to_string(), Value::String(reencoded));
        return Ok(BodyResult {
            bytes: Some(sanitized.len()),
            changed: true,
        });
    }
    Ok(BodyResult {
        bytes: Some(decoded.len()),
        changed: false,
    })
}

fn sanitize_body_base64(
    event: &mut Value,
    body_changed: bool,
    json_expected: bool,
    policy: &PolicyRules,
    counters: &mut Counters,
) -> Result<(), SanitizeError> {
    let Some(object) = event.as_object_mut() else {
        return Ok(());
    };
    let Some(raw_value) = object.get("body_base64") else {
        return Ok(());
    };
    if raw_value.is_null() {
        return Ok(());
    }
    if body_changed {
        object.remove("body_base64");
        return Ok(());
    }
    let encoded = raw_value.as_str().ok_or_else(|| {
        SanitizeError::InvalidArgument("capture body_base64 must be a string".to_string())
    })?;
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return Err(SanitizeError::InvalidArgument(
            "capture body_base64 contains invalid base64".to_string(),
        ));
    };
    let (_sanitized, b64_changed) = sanitize_body_bytes(&decoded, json_expected, policy, counters)?;
    if b64_changed {
        object.remove("body_base64");
    }
    Ok(())
}

pub(super) fn sanitize_other_strings(
    value: &mut Value,
    policy: &PolicyRules,
    counters: &mut Counters,
    top_level: bool,
    skip_top_field: Option<&str>,
) -> Result<(), SanitizeError> {
    const STRUCTURAL_FIELDS: &[&str] = &[
        "body",
        "body_base64",
        "encoding",
        "ev",
        "headers",
        "http_version",
        "kind",
        "method",
        "opcode",
        "outcome",
        "path",
        "raw_headers",
        "schema",
        "side",
        "stream",
        "target",
    ];
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                counters.check_deadline()?;
                if top_level && skip_top_field == Some(key.as_str()) {
                    continue;
                }
                if !top_level || !STRUCTURAL_FIELDS.contains(&key.as_str()) {
                    if let Some(rule) = policy
                        .json_fields
                        .iter()
                        .find(|rule| rule.selector == *key)
                        .cloned()
                    {
                        counters.increment(&rule.id)?;
                        *value = Value::String(placeholder(&rule.id));
                    } else {
                        sanitize_other_strings(value, policy, counters, false, None)?;
                    }
                }
            }
        }
        Value::Array(array) => {
            for value in array {
                counters.check_deadline()?;
                sanitize_other_strings(value, policy, counters, false, None)?;
            }
        }
        Value::String(text) => {
            let (sanitized, changed) = redact_literals(text, &policy.literals, counters)?;
            if changed {
                *text = sanitized.into_owned();
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn contains_configured_json_key(
    bytes: &[u8],
    rules: &[Rule],
    counters: &Counters,
) -> Result<bool, SanitizeError> {
    const MAX_ESCAPED_SELECTOR_BYTES: usize = 2 + (6 * 256);

    counters.check_deadline()?;
    let mut position = 0usize;
    let mut scanned_since_check = 0usize;
    while position < bytes.len() {
        poll_json_scan(counters, &mut scanned_since_check)?;
        if bytes[position] != b'"' {
            position += 1;
            continue;
        }
        let start = position;
        let mut end = start + 1;
        while end < bytes.len() {
            poll_json_scan(counters, &mut scanned_since_check)?;
            match bytes[end] {
                b'\\' => end = end.saturating_add(2),
                b'"' => break,
                _ => end += 1,
            }
        }
        if end >= bytes.len() {
            break;
        }
        let mut colon = end + 1;
        while colon < bytes.len() && bytes[colon].is_ascii_whitespace() {
            poll_json_scan(counters, &mut scanned_since_check)?;
            colon += 1;
        }
        if bytes.get(colon) == Some(&b':')
            && end - start < MAX_ESCAPED_SELECTOR_BYTES
            && let Ok(key) = serde_json::from_slice::<String>(&bytes[start..=end])
            && rules.iter().any(|rule| rule.selector == key)
        {
            return Ok(true);
        }
        position = end + 1;
    }
    Ok(false)
}

pub(super) fn poll_json_scan(
    counters: &Counters,
    scanned_since_check: &mut usize,
) -> Result<(), SanitizeError> {
    *scanned_since_check += 1;
    if *scanned_since_check >= 4096 {
        counters.check_deadline()?;
        *scanned_since_check = 0;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn sanitize_note_redacts_all_builtin_secret_query_names_and_keeps_plain_notes() -> TestResult {
        let policy = policy_rules(None)?;
        assert!(!SECRET_QUERY_PARAMETERS.is_empty());

        for name in SECRET_QUERY_PARAMETERS {
            let canary = format!("CANARY-{name}");
            let expected = placeholder(&format!("builtin.query.{name}"));
            let mut counters = Counters::new(
                &policy,
                Instant::now() + WORKER_TIMEOUT,
                SanitizeCancellation::default(),
                MAX_OUTPUT_BYTES,
            );

            let mut relative = serde_json::json!({
                "ev": "note",
                "seq": 1,
                "t": 10,
                "text": format!(
                    "upstream unreachable for GET /x?{name}={canary}&keep=ok: connection refused"
                )
            });
            sanitize_event(&mut relative, &policy, &mut counters)?;
            let relative_text = relative["text"].as_str().ok_or("missing relative text")?;
            assert!(
                !relative_text.contains(&canary),
                "relative note leaked {name}: {relative_text}"
            );
            assert_eq!(
                relative_text,
                format!(
                    "upstream unreachable for GET /x?{name}={expected}&keep=ok: connection refused"
                )
            );

            let mut full = serde_json::json!({
                "ev": "note",
                "seq": 2,
                "t": 20,
                "text": format!("failed  (https://host.example/x?{name}={canary}),  retry")
            });
            sanitize_event(&mut full, &policy, &mut counters)?;
            let full_text = full["text"].as_str().ok_or("missing full URL text")?;
            assert!(
                !full_text.contains(&canary),
                "full URL note leaked {name}: {full_text}"
            );
            assert_eq!(
                full_text,
                format!("failed  (https://host.example/x?{name}={expected}),  retry")
            );
            assert_eq!(counters.into_summary().total, 2);
        }

        let plain_original = "plain note without query params: status ok  (kept)";
        let mut plain = serde_json::json!({
            "ev": "note",
            "seq": 3,
            "t": 30,
            "text": plain_original
        });
        let mut plain_counters = Counters::new(
            &policy,
            Instant::now() + WORKER_TIMEOUT,
            SanitizeCancellation::default(),
            MAX_OUTPUT_BYTES,
        );
        sanitize_event(&mut plain, &policy, &mut plain_counters)?;
        assert_eq!(plain["text"].as_str(), Some(plain_original));
        assert_eq!(plain_counters.into_summary().total, 0);
        Ok(())
    }

    #[test]
    fn sanitize_note_handles_multi_url_fragments_lossless_and_cross_boundary_literals() -> TestResult
    {
        let mut policy = policy_rules(None)?;
        policy.literals.push(Rule {
            id: "custom.literal.secret_colon".to_string(),
            kind: RuleKind::Literal,
            selector: "SECRET:".to_string(),
            case_insensitive: false,
        });
        let mut counters = Counters::new(
            &policy,
            Instant::now() + WORKER_TIMEOUT,
            SanitizeCancellation::default(),
            MAX_OUTPUT_BYTES,
        );

        let mut multi = serde_json::json!({
            "ev": "note",
            "seq": 1,
            "t": 10,
            "text": r#"sse[1] {"a":"https://a/x?keep=1","b":"https://b/y?token=S1"} why?https://c/z?api_key=S2 https://d/#/cb?access_token=S3. GET /x?keep=SECRET: err"#
        });
        sanitize_event(&mut multi, &policy, &mut counters)?;
        let multi_text = multi["text"].as_str().ok_or("missing multi text")?;
        for leaked in ["S1", "S2", "S3", "SECRET:"] {
            assert!(
                !multi_text.contains(leaked),
                "leaked {leaked} in: {multi_text}"
            );
        }
        let access_ph = placeholder("builtin.query.access_token");
        let literal_ph = placeholder("custom.literal.secret_colon");
        assert!(
            multi_text.contains(&format!("{access_ph}. ")),
            "sentence period must stay outside placeholder: {multi_text}"
        );
        assert!(
            multi_text.contains(&format!("{literal_ph} err")),
            "cross-punctuation literal must redact cleanly: {multi_text}"
        );

        let mut lossless_note = serde_json::json!({
            "kind": "note",
            "seq": 2,
            "text": "upstream https://e/x?token=LOSSLESS_NOTE"
        });
        sanitize_event(&mut lossless_note, &policy, &mut counters)?;
        assert!(
            !lossless_note["text"]
                .as_str()
                .ok_or("missing lossless note text")?
                .contains("LOSSLESS_NOTE")
        );

        let mut lossless_fail = serde_json::json!({
            "kind": "exchange_failed",
            "seq": 3,
            "reason": "timeout on /v1/run?api_key=LOSSLESS_FAIL"
        });
        sanitize_event(&mut lossless_fail, &policy, &mut counters)?;
        assert!(
            !lossless_fail["reason"]
                .as_str()
                .ok_or("missing lossless fail reason")?
                .contains("LOSSLESS_FAIL")
        );
        Ok(())
    }
}
