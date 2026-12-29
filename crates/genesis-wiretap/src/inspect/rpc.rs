//! Semantic fields for stdio exchanges. Use the bounded inventory parse, never
//! retain JSON or render arbitrary content, option IDs, session IDs or errors.

use serde_json::Value;

const MAX_IDENTIFIER: usize = 128;
const MAX_TOOL_NAME: usize = 64;

pub(crate) struct RpcInfo {
    pub protocol: &'static str,
    pub method: String,
    pub summary: String,
    pub failed: bool,
    #[cfg(any(feature = "tui", test))]
    pub notification: bool,
}

// Older taps used the bare marker. JSON and CODEX also use the suffix, but
// neither is sufficient evidence for MCP or ACP semantics.
pub(super) fn notification(marker: &str) -> bool {
    marker == "NOTIFY" || marker.ends_with(" NOTIFY")
}

pub(super) fn request<'a>(
    marker: &str,
    path: &str,
    body: Option<&'a Value>,
) -> (Option<RpcInfo>, Option<&'a str>) {
    let protocol = match marker {
        "MCP RPC" | "MCP NOTIFY" => "MCP",
        "ACP RPC" | "ACP NOTIFY" => "ACP",
        _ => return (None, None),
    };
    let notification = notification(marker);
    let method = if identifier(path, b"/") {
        path
    } else {
        "unknown"
    };
    let frame = body.filter(|v| {
        envelope(v)
            && v.get("method").is_none_or(|m| m == path)
            && v.get("result").is_none()
            && v.get("error").is_none()
    });
    let params = frame.and_then(|v| v.get("params"));
    // session/new creates an ID. Only its reply can establish the binding.
    let session = match (protocol, method) {
        ("ACP", "session/new" | "unknown") => None,
        ("ACP", _) => params.and_then(session_id),
        _ => None,
    };
    let mut failed = false;
    let summary = match (protocol, method) {
        (_, "initialize") => format!("requested {}", revision(protocol, params)),
        ("MCP", "server/discover") => {
            let version = params
                .and_then(|p| p.get("_meta"))
                .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
                .and_then(Value::as_str)
                .filter(|date| revision_date(date))
                .unwrap_or("unknown");
            format!("request {version}")
        }
        ("MCP", "tools/call") => {
            tool_name(params).map_or_else(|| "tool unknown".into(), str::to_owned)
        }
        ("ACP", "session/update") => {
            let kind = update_kind(params);
            failed = matches!(kind, "tool_call" | "tool_call_update")
                && params
                    .and_then(|p| p.pointer("/update/status"))
                    .is_some_and(|s| s == "failed");
            if failed {
                format!("failed · {kind}")
            } else {
                kind.into()
            }
        }
        ("ACP", "session/cancel") => "cancel".into(),
        ("ACP", "session/request_permission") => "permission requested".into(),
        _ if frame.is_none() || method == "unknown" => "unknown".into(),
        _ if notification => "notification".into(),
        _ => "pending".into(),
    };
    let info = RpcInfo {
        protocol,
        method: method.to_owned(),
        summary,
        #[cfg(any(feature = "tui", test))]
        notification,
        failed,
    };
    (Some(info), session)
}

impl RpcInfo {
    /// Apply the first paired response. Only session/new can supply a new binding.
    pub(super) fn answer<'a>(&mut self, body: Option<&'a Value>) -> Option<&'a str> {
        let frame = body.filter(|v| envelope(v) && v.get("method").is_none());
        let error = frame.and_then(|v| v.get("error"));
        let result = frame.and_then(|v| v.get("result"));
        let (outcome, session) = match (error, result) {
            (Some(e), None) if e.is_object() => {
                self.failed = true;
                let summary = e.get("code").and_then(Value::as_i64).map_or_else(
                    || "RPC error (code unknown)".into(),
                    |code| format!("RPC error {code}"),
                );
                (summary, None)
            }
            (None, Some(r)) if r.is_object() => self.result(r),
            _ => ("outcome unknown".into(), None),
        };
        if self.method == "initialize"
            || (self.protocol == "MCP"
                && matches!(self.method.as_str(), "tools/call" | "server/discover"))
        {
            self.summary.push_str(" · ");
            self.summary.push_str(&outcome);
        } else {
            self.summary = outcome;
        }
        session
    }

    fn result<'a>(&mut self, result: &'a Value) -> (String, Option<&'a str>) {
        let summary = match (self.protocol, self.method.as_str()) {
            ("MCP", _) if result.get("isError").and_then(Value::as_bool) == Some(true) => {
                self.failed = true;
                "tool error (isError=true)".into()
            }
            ("MCP", _)
                if result.get("resultType").and_then(Value::as_str) == Some("input_required") =>
            {
                "input_required".into()
            }
            (_, "initialize") => format!("negotiated {}", revision(self.protocol, Some(result))),
            ("MCP", "server/discover") => supported_versions(result),
            ("MCP", "tools/list") => match result.get("tools").and_then(Value::as_array) {
                Some(tools) if tools.len() == 1 => "1 tool".into(),
                Some(tools) => format!("{} tools", tools.len()),
                None => "tool count unknown".into(),
            },
            ("MCP", "tools/call") => tool_result(result).into(),
            ("ACP", "session/new") => match session_id(result) {
                Some(id) => return ("session created".into(), Some(id)),
                None => "session unknown".into(),
            },
            ("ACP", "session/request_permission") => permission(result).into(),
            ("ACP", "session/prompt") => stop_reason(result).into(),
            _ => "result".into(),
        };
        (summary, None)
    }
}

fn envelope(value: &Value) -> bool {
    value.is_object() && value.get("jsonrpc").is_none_or(|version| version == "2.0")
}

fn identifier(text: &str, extra: &[u8]) -> bool {
    (1..=MAX_IDENTIFIER).contains(&text.len())
        && text.bytes().any(|b| b.is_ascii_alphanumeric())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b) || extra.contains(&b))
}

fn session_id(object: &Value) -> Option<&str> {
    object
        .get("sessionId")?
        .as_str()
        .filter(|id| identifier(id, b":"))
}

fn tool_name(params: Option<&Value>) -> Option<&str> {
    params?
        .get("name")?
        .as_str()
        .filter(|name| name.len() <= MAX_TOOL_NAME && identifier(name, b""))
}

fn revision(protocol: &str, object: Option<&Value>) -> String {
    let version = object.and_then(|v| v.get("protocolVersion"));
    match (protocol, version) {
        ("ACP", Some(v)) if v.is_u64() => v.to_string(),
        ("MCP", Some(Value::String(date))) if revision_date(date) => date.to_owned(),
        _ => "unknown".into(),
    }
}

fn revision_date(date: &str) -> bool {
    date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
}

// Stateless discovery advertises revisions. It does not establish a session.
fn supported_versions(result: &Value) -> String {
    const DISPLAY: usize = 3;
    let Some(versions) = result
        .get("supportedVersions")
        .and_then(Value::as_array)
        .filter(|list| {
            !list.is_empty() && list.iter().all(|v| v.as_str().is_some_and(revision_date))
        })
    else {
        return "supported versions unknown".into();
    };
    let dates: Vec<_> = versions
        .iter()
        .take(DISPLAY)
        .filter_map(Value::as_str)
        .collect();
    let mut summary = format!("supports {}", dates.join(", "));
    if versions.len() > DISPLAY
        && std::fmt::Write::write_fmt(
            &mut summary,
            format_args!(" (+{})", versions.len() - DISPLAY),
        )
        .is_err()
    {
        summary.push_str(" (+more)");
    }
    summary
}

fn tool_result(result: &Value) -> &'static str {
    let content = result.get("content");
    let structured = result.get("structuredContent");
    if result.get("isError").is_none_or(|value| value == false)
        && result
            .get("resultType")
            .is_none_or(|value| value == "complete")
        && (content.is_some() || structured.is_some())
        && content.is_none_or(|v| {
            v.as_array()
                .is_some_and(|blocks| blocks.iter().all(Value::is_object))
        })
        && structured.is_none_or(Value::is_object)
    {
        "ok"
    } else {
        "outcome unknown"
    }
}

fn update_kind(params: Option<&Value>) -> &str {
    match params
        .and_then(|p| p.pointer("/update/sessionUpdate"))
        .and_then(Value::as_str)
    {
        Some(
            kind @ ("agent_message_chunk"
            | "agent_thought_chunk"
            | "user_message_chunk"
            | "tool_call"
            | "tool_call_update"
            | "plan"
            | "available_commands_update"
            | "current_mode_update"
            | "config_option_update"
            | "session_info_update"
            | "usage_update"),
        ) => kind,
        _ => "update unknown",
    }
}

fn permission(result: &Value) -> &'static str {
    match result.pointer("/outcome/outcome").and_then(Value::as_str) {
        Some("selected") => "permission selected",
        Some("cancelled") => "permission cancelled",
        _ => "permission unknown",
    }
}

fn stop_reason(result: &Value) -> &'static str {
    match result.get("stopReason").and_then(Value::as_str) {
        Some("end_turn") => "stopReason=end_turn",
        Some("max_tokens") => "stopReason=max_tokens",
        Some("max_turn_requests") => "stopReason=max_turn_requests",
        Some("refusal") => "stopReason=refusal",
        Some("cancelled") => "stopReason=cancelled",
        _ => "stopReason unknown",
    }
}
