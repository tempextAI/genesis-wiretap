//! Protocol profiles and message recognition.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioProfile {
    Auto,
    Mcp,
    Acp,
    CodexAppServer,
    ClaudeStreamJson,
}

impl StdioProfile {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "auto" => Ok(Self::Auto),
            "mcp" => Ok(Self::Mcp),
            "acp" => Ok(Self::Acp),
            "codex" | "codex-app-server" => Ok(Self::CodexAppServer),
            "claude" | "claude-stream-json" => Ok(Self::ClaudeStreamJson),
            _ => Err(format!(
                "unknown stdio profile {value:?} (expected auto|mcp|acp|codex|claude)"
            )),
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Mcp => "mcp",
            Self::Acp => "acp",
            Self::CodexAppServer => "codex-app-server",
            Self::ClaudeStreamJson => "claude-stream-json",
        }
    }

    pub fn protocol(self) -> &'static str {
        match self {
            Self::Auto => "auto-detect",
            Self::Mcp => "model-context-protocol",
            Self::Acp => "agent-client-protocol",
            Self::CodexAppServer => "codex-app-server",
            Self::ClaudeStreamJson => "claude-agent-sdk-stream-json",
        }
    }

    pub fn framing(self) -> &'static str {
        match self {
            Self::Auto => "newline-json-auto-detect",
            Self::Mcp | Self::Acp => "json-rpc-2.0-jsonl",
            Self::CodexAppServer => "json-rpc-like-jsonl-no-version-header",
            Self::ClaudeStreamJson => "typed-message-jsonl",
        }
    }

    pub(super) fn event_prefix(self) -> &'static str {
        match self {
            Self::Auto => "JSON",
            Self::Mcp => "MCP",
            Self::Acp => "ACP",
            Self::CodexAppServer => "CODEX",
            Self::ClaudeStreamJson => "CLAUDE",
        }
    }
}

pub fn profile_contracts() -> Vec<serde_json::Value> {
    [
        StdioProfile::Auto,
        StdioProfile::Mcp,
        StdioProfile::Acp,
        StdioProfile::CodexAppServer,
        StdioProfile::ClaudeStreamJson,
    ]
    .into_iter()
    .map(|profile| {
        serde_json::json!({
            "id": profile.id(),
            "protocol": profile.protocol(),
            "framing": profile.framing(),
            "unknown_frames": "preserve-and-note"
        })
    })
    .collect()
}

pub(super) struct ProfileState {
    pub(super) selected: StdioProfile,
    pub(super) detected: Mutex<Option<StdioProfile>>,
}

impl ProfileState {
    pub(super) fn new(selected: StdioProfile) -> Self {
        Self {
            selected,
            detected: Mutex::new(None),
        }
    }

    pub(super) fn effective(&self, message: &serde_json::Value) -> (StdioProfile, bool) {
        if self.selected != StdioProfile::Auto {
            return (self.selected, false);
        }
        let Ok(mut detected) = self.detected.lock() else {
            return (StdioProfile::Auto, false);
        };
        if let Some(profile) = *detected {
            return (profile, false);
        }
        let Some(profile) = detect_profile(message) else {
            return (StdioProfile::Auto, false);
        };
        if !profile_accepts(profile, message) {
            return (StdioProfile::Auto, false);
        }
        *detected = Some(profile);
        (profile, true)
    }
}

pub(super) fn is_jsonrpc_2(message: &serde_json::Value) -> bool {
    message.get("jsonrpc").and_then(serde_json::Value::as_str) == Some("2.0")
}

pub(super) fn has_string(message: &serde_json::Value, key: &str) -> bool {
    message.get(key).is_some_and(serde_json::Value::is_string)
}

pub(super) fn non_empty_string<'a>(
    message: &'a serde_json::Value,
    key: &str,
) -> Option<&'a serde_json::Value> {
    message
        .get(key)
        .filter(|value| value.as_str().is_some_and(|text| !text.is_empty()))
}

pub(super) fn valid_rpc_id(id: &serde_json::Value) -> bool {
    id.is_string() || id.is_number()
}

pub(super) fn valid_client_info(params: &serde_json::Value) -> bool {
    params
        .get("clientInfo")
        .is_some_and(|info| has_string(info, "name") && has_string(info, "version"))
}

pub(super) fn valid_rpc_params(message: &serde_json::Value) -> bool {
    message
        .get("params")
        .is_none_or(|params| params.is_object() || params.is_array())
}

pub(super) fn is_rpc_call(message: &serde_json::Value, versioned: bool) -> bool {
    (!versioned || is_jsonrpc_2(message))
        && (versioned || message.get("jsonrpc").is_none())
        && has_string(message, "method")
        && message.get("result").is_none()
        && message.get("error").is_none()
        && valid_rpc_params(message)
        && message.get("id").is_none_or(valid_rpc_id)
}

pub(super) fn is_rpc_request(message: &serde_json::Value, versioned: bool) -> bool {
    is_rpc_call(message, versioned) && message.get("id").is_some_and(valid_rpc_id)
}

pub(super) fn is_rpc_response(message: &serde_json::Value, versioned: bool) -> bool {
    let has_result = message.get("result").is_some();
    let has_error = message
        .get("error")
        .is_some_and(serde_json::Value::is_object);
    (!versioned || is_jsonrpc_2(message))
        && (versioned || message.get("jsonrpc").is_none())
        && message.get("method").is_none()
        && message.get("id").is_some_and(valid_rpc_id)
        && has_result != has_error
}

pub(super) fn is_claude_message(message: &serde_json::Value) -> bool {
    if message.get("jsonrpc").is_some() || message.get("method").is_some() {
        return false;
    }
    match message.get("type").and_then(serde_json::Value::as_str) {
        // Require the Messages-format role alongside content: a bare
        // {"type":"user","message":{...}} is generic enough to false-latch
        // other typed-message JSONL protocols in sticky auto mode.
        Some("user") => message.get("message").is_some_and(|payload| {
            payload.is_object() && payload.get("content").is_some() && has_string(payload, "role")
        }),
        Some("assistant") => message.get("message").is_some_and(|payload| {
            payload
                .get("content")
                .is_some_and(serde_json::Value::is_array)
                && has_string(payload, "model")
        }),
        Some("system") => has_string(message, "subtype"),
        Some("result") => is_claude_result(message),
        Some("control_request") => {
            non_empty_string(message, "request_id").is_some()
                && message
                    .get("request")
                    .is_some_and(|request| request.is_object() && has_string(request, "subtype"))
        }
        Some("control_response") => message
            .get("response")
            .is_some_and(is_claude_control_response),
        Some("control_cancel_request") => non_empty_string(message, "request_id").is_some(),
        Some("transcript_mirror") => {
            has_string(message, "filePath")
                && message
                    .get("entries")
                    .is_some_and(serde_json::Value::is_array)
        }
        Some(kind) => is_claude_session_event(kind, message),
        None => false,
    }
}

pub(super) fn is_claude_result(message: &serde_json::Value) -> bool {
    has_string(message, "session_id")
        && has_string(message, "subtype")
        && message
            .get("is_error")
            .is_some_and(serde_json::Value::is_boolean)
        && ["duration_ms", "duration_api_ms", "num_turns"]
            .into_iter()
            .all(|key| message.get(key).is_some_and(serde_json::Value::is_number))
}

pub(super) fn is_claude_control_response(response: &serde_json::Value) -> bool {
    if non_empty_string(response, "request_id").is_none() {
        return false;
    }
    match response.get("subtype").and_then(serde_json::Value::as_str) {
        Some("success") => true,
        Some("error") => has_string(response, "error"),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaudeSessionEventKind {
    StreamEvent,
    RateLimitEvent,
    ConversationReset,
    AuthStatus,
    ToolProgress,
    ToolUseSummary,
    PromptSuggestion,
}

impl ClaudeSessionEventKind {
    const WIRE_NAMES: [(&'static str, Self); 7] = [
        ("stream_event", Self::StreamEvent),
        ("rate_limit_event", Self::RateLimitEvent),
        ("conversation_reset", Self::ConversationReset),
        ("auth_status", Self::AuthStatus),
        ("tool_progress", Self::ToolProgress),
        ("tool_use_summary", Self::ToolUseSummary),
        ("prompt_suggestion", Self::PromptSuggestion),
    ];

    fn parse(kind: &str) -> Option<Self> {
        Self::WIRE_NAMES
            .iter()
            .find_map(|&(wire, variant)| (wire == kind).then_some(variant))
    }
}

/// Only these event types require both identifiers. A result, for example, needs no uuid.
pub(super) fn is_claude_session_event(kind: &str, message: &serde_json::Value) -> bool {
    if !has_string(message, "session_id") || !has_string(message, "uuid") {
        return false;
    }
    let Some(event_kind) = ClaudeSessionEventKind::parse(kind) else {
        return false;
    };
    match event_kind {
        ClaudeSessionEventKind::StreamEvent => message
            .get("event")
            .is_some_and(serde_json::Value::is_object),
        ClaudeSessionEventKind::RateLimitEvent => message
            .get("rate_limit_info")
            .is_some_and(|info| info.is_object() && has_string(info, "status")),
        ClaudeSessionEventKind::ConversationReset => has_string(message, "new_conversation_id"),
        ClaudeSessionEventKind::AuthStatus => {
            message
                .get("isAuthenticating")
                .is_some_and(serde_json::Value::is_boolean)
                && message
                    .get("output")
                    .is_some_and(serde_json::Value::is_array)
        }
        ClaudeSessionEventKind::ToolProgress => {
            has_string(message, "tool_use_id")
                && has_string(message, "tool_name")
                && message
                    .get("elapsed_time_seconds")
                    .is_some_and(serde_json::Value::is_number)
        }
        ClaudeSessionEventKind::ToolUseSummary => {
            has_string(message, "summary")
                && message
                    .get("preceding_tool_use_ids")
                    .is_some_and(serde_json::Value::is_array)
        }
        ClaudeSessionEventKind::PromptSuggestion => has_string(message, "suggestion"),
    }
}

pub(super) fn is_codex_method(method: &str) -> bool {
    method == "initialized"
        || [
            "thread/",
            "threadSection/",
            "turn/",
            "item/",
            "command/",
            "process/",
            "fs/",
            "model/",
            "modelProvider/",
            "experimentalFeature/",
            "permissionProfile/",
            "environment/",
            "collaborationMode/",
            "skills/",
            "hooks/",
            "marketplace/",
            "plugin/",
            "app/",
            "remoteControl/",
            "mcpServer/",
            "config/",
            "feedback/",
            "tool/",
            "windowsSandbox/",
            "memory/",
        ]
        .iter()
        .any(|prefix| method.starts_with(prefix))
}

pub(super) fn detect_profile(message: &serde_json::Value) -> Option<StdioProfile> {
    if is_claude_message(message)
        && (message.get("type").and_then(serde_json::Value::as_str) != Some("system")
            || has_string(message, "session_id"))
    {
        return Some(StdioProfile::ClaudeStreamJson);
    }
    let method = message.get("method").and_then(serde_json::Value::as_str)?;
    if method == "server/discover" {
        // The method alone is generic. Only the known stateless revision identifies MCP.
        let revision = message
            .pointer("/params/_meta")
            .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
            .and_then(serde_json::Value::as_str);
        return (revision == Some("2026-07-28") && is_rpc_request(message, true))
            .then_some(StdioProfile::Mcp);
    }
    if method == "initialize" {
        let params = message.get("params").unwrap_or(&serde_json::Value::Null);
        if is_rpc_request(message, true)
            && params
                .get("protocolVersion")
                .is_some_and(|version| version.is_i64() || version.is_u64())
            && params
                .get("clientCapabilities")
                .is_some_and(serde_json::Value::is_object)
        {
            return Some(StdioProfile::Acp);
        }
        if is_rpc_request(message, false) && valid_client_info(params) {
            return Some(StdioProfile::CodexAppServer);
        }
        if is_rpc_request(message, true)
            && params
                .get("protocolVersion")
                .is_some_and(serde_json::Value::is_string)
            && params
                .get("capabilities")
                .is_some_and(serde_json::Value::is_object)
            && valid_client_info(params)
        {
            return Some(StdioProfile::Mcp);
        }
        return None;
    }
    if is_rpc_call(message, true)
        && (method.starts_with("session/")
            || method.starts_with("fs/")
            || method.starts_with("terminal/")
            || method == "authenticate")
    {
        Some(StdioProfile::Acp)
    } else if is_rpc_call(message, false) && is_codex_method(method) {
        Some(StdioProfile::CodexAppServer)
    } else if is_rpc_call(message, true)
        && (method.starts_with("tools/")
            || method.starts_with("resources/")
            || method.starts_with("prompts/")
            || method.starts_with("tasks/")
            || method.starts_with("notifications/")
            // Server-initiated and utility families, so a tap attached
            // mid-session still latches. Bare "ping" stays out: too generic.
            || method.starts_with("sampling/")
            || method.starts_with("roots/")
            || method.starts_with("elicitation/")
            || method.starts_with("logging/")
            || method.starts_with("completion/"))
    {
        Some(StdioProfile::Mcp)
    } else {
        None
    }
}

pub(super) fn profile_accepts(profile: StdioProfile, message: &serde_json::Value) -> bool {
    match profile {
        StdioProfile::Auto => true,
        StdioProfile::ClaudeStreamJson => is_claude_message(message),
        StdioProfile::Mcp | StdioProfile::Acp => {
            is_rpc_call(message, true) || is_rpc_response(message, true)
        }
        StdioProfile::CodexAppServer => {
            is_rpc_call(message, false) || is_rpc_response(message, false)
        }
    }
}

pub(super) fn pairable(profile: StdioProfile, message: &serde_json::Value) -> bool {
    match profile {
        // Before a profile latches, pair every id-bearing JSON-RPC-shaped
        // frame (versioned or not) so generic servers still get pairing.
        StdioProfile::Auto => {
            is_rpc_call(message, true)
                || is_rpc_response(message, true)
                || is_rpc_call(message, false)
                || is_rpc_response(message, false)
        }
        StdioProfile::Mcp | StdioProfile::Acp => {
            is_rpc_call(message, true) || is_rpc_response(message, true)
        }
        StdioProfile::CodexAppServer => {
            is_rpc_call(message, false) || is_rpc_response(message, false)
        }
        StdioProfile::ClaudeStreamJson => false,
    }
}
