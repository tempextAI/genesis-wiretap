//! Turns protocol lines into wire events.

use super::*;

pub(super) fn log_rule_note(log: &WireLog, rule_id: &str, detail: &str) {
    log.emit(&WireEvent::Note {
        seq: log.next_seq(),
        t: log.now_ms(),
        text: format!("[rule:{rule_id}] {detail}"),
    });
}

pub(super) fn log_claude_message(
    log: &WireLog,
    pairing: &Pairing,
    message: &serde_json::Value,
    line: &str,
    from_client: bool,
) {
    let side = if from_client { "client" } else { "server" };
    let kind = message
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let subtype = message.get("subtype").and_then(serde_json::Value::as_str);
    let path = subtype.map_or_else(
        || format!("claude/{kind}"),
        |subtype| format!("claude/{kind}/{subtype}"),
    );
    let session_id = non_empty_string(message, "session_id");
    if kind == "control_response" {
        let request_id = message.pointer("/response/request_id");
        let paired = request_id.and_then(|request_id| pairing.close(request_id, from_client));
        if paired.is_none() {
            log.emit(&WireEvent::Note {
                seq: log.next_seq(),
                t: log.now_ms(),
                text: format!(
                    "[{side}] Claude control response has no matching request; left unpaired"
                ),
            });
        }
        let id = paired.unwrap_or_else(|| pairing.anon());
        log.emit(&WireEvent::Response {
            seq: log.next_seq(),
            t: log.now_ms(),
            id,
            side: side.to_string(),
            status: if message.pointer("/response/error").is_some()
                || message
                    .pointer("/response/subtype")
                    .and_then(serde_json::Value::as_str)
                    == Some("error")
            {
                500
            } else {
                200
            },
            headers: std::collections::BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(bounded(line).into_owned()),
            ms: 0.0,
            streamed: false,
        });
        return;
    }
    if kind == "result" {
        // Close by the user turn's uuid when the result names it, falling
        // back to the session id — the same fallback the user-message open
        // path used — so a result without user_message_uuid still pairs.
        let paired = non_empty_string(message, "user_message_uuid")
            .and_then(|correlation| pairing.close(correlation, from_client))
            .or_else(|| session_id.and_then(|correlation| pairing.close(correlation, from_client)));
        if paired.is_none() {
            log.emit(&WireEvent::Note {
                seq: log.next_seq(),
                t: log.now_ms(),
                text: format!(
                    "[{side}] Claude result has no matching stable user correlation; left unpaired"
                ),
            });
        }
        let id = paired.unwrap_or_else(|| pairing.anon());
        log.emit(&WireEvent::Response {
            seq: log.next_seq(),
            t: log.now_ms(),
            id,
            side: side.to_string(),
            status: if message.get("is_error").and_then(serde_json::Value::as_bool) == Some(true) {
                500
            } else {
                200
            },
            headers: std::collections::BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: Some(bounded(line).into_owned()),
            ms: 0.0,
            streamed: false,
        });
        return;
    }
    let correlation = (kind == "user" && from_client)
        .then(|| non_empty_string(message, "uuid").or(session_id))
        .flatten();
    if kind == "user" && from_client && correlation.is_none() {
        log.emit(&WireEvent::Note {
            seq: log.next_seq(),
            t: log.now_ms(),
            text: "[client] Claude user message has no stable correlation; left unpaired"
                .to_string(),
        });
    }
    let id = match kind {
        "control_request" => non_empty_string(message, "request_id")
            .map_or_else(|| pairing.anon(), |id| pairing.open(log, id, from_client)),
        "control_cancel_request" => non_empty_string(message, "request_id")
            .and_then(|id| pairing.cancel(id, from_client))
            .unwrap_or_else(|| pairing.anon()),
        "user" if from_client => correlation.map_or_else(
            || pairing.anon(),
            |correlation| pairing.open(log, correlation, from_client),
        ),
        _ => pairing.anon(),
    };
    log.emit(&WireEvent::Request {
        seq: log.next_seq(),
        t: log.now_ms(),
        id,
        method: if from_client {
            "CLAUDE MESSAGE".to_string()
        } else {
            "CLAUDE EVENT".to_string()
        },
        path,
        headers: std::collections::BTreeMap::new(),
        raw_headers: None,
        http_version: None,
        body_base64: None,
        body: Some(bounded(line).into_owned()),
        side: side.to_string(),
    });
}

/// Classify and log one protocol line. `from_client` = parent→child.
pub(super) fn log_line(
    log: &WireLog,
    pairing: &Pairing,
    profiles: &ProfileState,
    line: &str,
    from_client: bool,
) {
    let side = if from_client { "client" } else { "server" };
    let parsed: Option<serde_json::Value> = serde_json::from_str(line).ok();
    let Some(msg) = parsed else {
        if line.starts_with("Content-Length:") {
            log.emit(&WireEvent::Note {
                seq: log.next_seq(),
                t: log.now_ms(),
                text: format!(
                    "[{side}] LSP-style Content-Length framing detected — passed through unparsed"
                ),
            });
        } else {
            log.emit(&WireEvent::Note {
                seq: log.next_seq(),
                t: log.now_ms(),
                text: format!("[{side}] non-JSON line: {}", bounded(line)),
            });
        }
        return;
    };
    let (profile, newly_detected) = profiles.effective(&msg);
    if newly_detected {
        log.emit(&WireEvent::Note {
            seq: log.next_seq(),
            t: log.now_ms(),
            text: format!(
                "[profile] detected {} protocol={} framing={}",
                profile.id(),
                profile.protocol(),
                profile.framing()
            ),
        });
    }
    let accepted = profile_accepts(profile, &msg);
    if !accepted {
        log.emit(&WireEvent::Note {
            seq: log.next_seq(),
            t: log.now_ms(),
            text: format!(
                "[{side}] frame preserved but does not match selected profile {}: {}",
                profile.id(),
                bounded(line)
            ),
        });
    }
    if profile == StdioProfile::ClaudeStreamJson && accepted {
        log_claude_message(log, pairing, &msg, line, from_client);
        return;
    }
    let event_profile = if accepted {
        profile
    } else {
        StdioProfile::Auto
    };
    let pairable = accepted && pairable(profile, &msg);
    let method = msg.get("method").and_then(serde_json::Value::as_str);
    let id = msg.get("id").filter(|v| !v.is_null());
    match (method, id) {
        // A call (has method): request event; open pairing when it has an id.
        (Some(method), _) => {
            let wid = match (id, pairable) {
                (Some(id), true) => pairing.open(log, id, from_client),
                (Some(_), false) => pairing.anon(),
                _ => pairing.anon(), // notifications and invalid frames stay unpaired
            };
            log.emit(&WireEvent::Request {
                seq: log.next_seq(),
                t: log.now_ms(),
                id: wid,
                method: if id.is_some() {
                    format!("{} RPC", event_profile.event_prefix())
                } else {
                    format!("{} NOTIFY", event_profile.event_prefix())
                },
                path: method.to_string(),
                headers: std::collections::BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some(bounded(line).into_owned()),
                side: side.to_string(),
            });
        }
        // A reply (no method, has id): response event paired to the call.
        (None, Some(id)) => {
            let wid = if pairable {
                pairing
                    .close(id, from_client)
                    .unwrap_or_else(|| pairing.anon())
            } else {
                pairing.anon()
            };
            let is_error = msg.get("error").is_some();
            log.emit(&WireEvent::Response {
                seq: log.next_seq(),
                t: log.now_ms(),
                id: wid,
                side: side.to_string(),
                // Semantic mapping (documented above): result=200, error=500.
                status: if is_error { 500 } else { 200 },
                headers: std::collections::BTreeMap::new(),
                raw_headers: None,
                http_version: None,
                body_base64: None,
                body: Some(bounded(line).into_owned()),
                ms: 0.0, // per-message latency is not measurable at a byte tap
                streamed: false,
            });
        }
        _ => {
            log.emit(&WireEvent::Note {
                seq: log.next_seq(),
                t: log.now_ms(),
                text: format!("[{side}] JSON without method or id: {}", bounded(line)),
            });
        }
    }
}
