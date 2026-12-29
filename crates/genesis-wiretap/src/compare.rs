//! Dual-response comparator — a faithful Rust port of the WP-A4 harness's
//! `compareResponses` semantics (`gate3-dual-server-harness.ts`): status +
//! header allowlist + canonical JSON with cursor fields compared DECODED
//! (base64url JSON payloads), so cursor byte-encoding differences never mask
//! or fake a divergence.

use base64::Engine;
use serde_json::Value;
use std::collections::BTreeMap;

pub const HEADER_ALLOWLIST: [&str; 2] = ["content-type", "www-authenticate"];

#[derive(Debug, Clone, PartialEq)]
pub struct Captured {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct CompareResult {
    pub matched: bool,
    pub reasons: Vec<String>,
}

fn try_decode_cursor(value: &str) -> Option<Value> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = engine
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(value))
        .ok()?;
    serde_json::from_slice::<Value>(&bytes).ok()
}

/// Replace any string under a key containing "cursor" (case-insensitive) with
/// `{"__cursor__": <decoded json>}` when it decodes; leave it alone otherwise.
pub fn decode_cursors_deep(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let decoded = if k.to_lowercase().contains("cursor") {
                    match v {
                        Value::String(s) if !s.is_empty() => match try_decode_cursor(s) {
                            Some(inner) => {
                                let mut wrap = serde_json::Map::new();
                                wrap.insert("__cursor__".to_string(), inner);
                                Value::Object(wrap)
                            }
                            None => decode_cursors_deep(v),
                        },
                        _ => decode_cursors_deep(v),
                    }
                } else {
                    decode_cursors_deep(v)
                };
                out.insert(k.clone(), decoded);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(decode_cursors_deep).collect()),
        other => other.clone(),
    }
}

/// Key-order-insensitive canonical form: objects re-emitted with sorted keys.
pub fn canonical_sort(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut pairs: Vec<(&String, &Value)> = map.iter().collect();
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::new();
            for (k, v) in pairs {
                out.insert(k.clone(), canonical_sort(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_sort).collect()),
        other => other.clone(),
    }
}

fn canonical_body(body: &str) -> Option<String> {
    let parsed: Value = serde_json::from_str(body).ok()?;
    Some(canonical_sort(&decode_cursors_deep(&parsed)).to_string())
}

pub fn compare(a: &Captured, b: &Captured) -> CompareResult {
    let mut reasons = Vec::new();
    if a.status != b.status {
        reasons.push(format!("status {} vs {}", a.status, b.status));
    }
    for h in HEADER_ALLOWLIST {
        let av = a.headers.get(h);
        let bv = b.headers.get(h);
        if av != bv {
            reasons.push(format!("header {h}: {av:?} vs {bv:?}"));
        }
    }
    match (canonical_body(&a.body), canonical_body(&b.body)) {
        (Some(ac), Some(bc)) => {
            if ac != bc {
                reasons.push("body (canonical JSON, cursors decoded) differs".to_string());
            }
        }
        _ => {
            if a.body != b.body {
                reasons.push("body (raw bytes) differs".to_string());
            }
        }
    }
    CompareResult {
        matched: reasons.is_empty(),
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap(status: u16, ct: &str, body: &str) -> Captured {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), ct.to_string());
        Captured {
            status,
            headers,
            body: body.to_string(),
        }
    }

    // Ported from the harness's own comparator self-tests.
    #[test]
    fn identical_responses_match_key_order_insensitive() {
        let a = cap(
            200,
            "application/json",
            r#"{"a":1,"b":{"x":true,"y":[1,2]}}"#,
        );
        let b = cap(
            200,
            "application/json",
            r#"{"b":{"y":[1,2],"x":true},"a":1}"#,
        );
        assert!(compare(&a, &b).matched);
    }

    #[test]
    fn decoded_cursor_equivalence_matches() {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let payload = serde_json::json!({"seq": 42}).to_string();
        let c1 = engine.encode(payload.as_bytes());
        // Same JSON re-serialized with whitespace: different bytes, same decoded value.
        let c2 = engine.encode(b"{ \"seq\": 42 }" as &[u8]);
        let a = cap(200, "application/json", &format!(r#"{{"cursor":"{c1}"}}"#));
        let b = cap(200, "application/json", &format!(r#"{{"cursor":"{c2}"}}"#));
        assert!(compare(&a, &b).matched);
    }

    #[test]
    fn status_difference_diverges_with_reason() {
        let a = cap(200, "application/json", r#"{"ok":true}"#);
        let b = cap(500, "application/json", r#"{"ok":true}"#);
        let r = compare(&a, &b);
        assert!(!r.matched);
        assert_eq!(r.reasons, vec!["status 200 vs 500"]);
    }

    #[test]
    fn body_value_difference_diverges() {
        let a = cap(200, "application/json", r#"{"n":1.5}"#);
        let b = cap(200, "application/json", r#"{"n":1.6}"#);
        assert!(!compare(&a, &b).matched);
    }

    #[test]
    fn non_json_bodies_compare_raw() {
        let a = cap(200, "text/plain", "hello");
        let b = cap(200, "text/plain", "hello ");
        let diff = compare(&a, &b);
        assert!(!diff.matched);
        assert!(
            diff.reasons.iter().any(|reason| reason.contains("body")),
            "expected raw body diff reason, got {:?}",
            diff.reasons
        );
        let same = compare(&a, &a.clone());
        assert!(same.matched);
        assert!(same.reasons.is_empty());
    }
}
