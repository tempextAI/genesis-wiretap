//! Active MCP 2026 client, OAuth/session diagnostics, and secured web invoker endpoint.

mod oauth;
#[cfg(test)]
mod tests;
mod transport;
mod web;

use std::fmt;
use std::time::Instant as StdInstant;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroize;

pub use oauth::{OAuthCheck, OAuthDiagnostics};
pub use transport::{
    ParsedUrl, TargetError, TargetPolicy, ValidatedTarget, validate_web_target_url,
};
pub use web::{McpWebGuard, handle_mcp_invoke};

/// Default MCP protocol revision advertised by active Wiretap probes.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-11-25";
/// Maximum SSE events scanned in one Streamable HTTP MCP response.
pub const MAX_MCP_SSE_EVENTS: usize = 256;
/// Maximum authorization servers retained from RFC 9728 metadata.
pub const MAX_OAUTH_AUTH_SERVERS: usize = 8;
/// Maximum response bytes accepted from an MCP server.
pub const MAX_MCP_RESPONSE_BYTES: usize = crate::contracts::MAX_RESPONSE_BYTES;
/// Maximum stdio lines read while awaiting one JSON-RPC response id.
pub const MAX_MCP_STDIO_LINES: usize = 128;

fn default_empty_object() -> Value {
    Value::Object(Map::new())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum McpAction {
    Inspect,
    ListTools,
    CallTool {
        name: String,
        #[serde(default = "default_empty_object")]
        arguments: Value,
    },
    ListResources,
    ReadResource {
        uri: String,
    },
    ListPrompts,
    GetPrompt {
        name: String,
        #[serde(default = "default_empty_object")]
        arguments: Value,
    },
    #[serde(rename = "diagnose_oauth")]
    DiagnoseOAuth,
}

impl McpAction {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::ListTools => "list_tools",
            Self::CallTool { .. } => "call_tool",
            Self::ListResources => "list_resources",
            Self::ReadResource { .. } => "read_resource",
            Self::ListPrompts => "list_prompts",
            Self::GetPrompt { .. } => "get_prompt",
            Self::DiagnoseOAuth => "diagnose_oauth",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCallRequest {
    pub target_url: String,
    #[serde(default)]
    pub protocol_version: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    pub action: McpAction,
}

impl fmt::Debug for McpCallRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpCallRequest")
            .field("target_url", &self.target_url)
            .field("protocol_version", &self.protocol_version)
            .field("session_id", &self.session_id)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("action", &self.action)
            .finish()
    }
}

impl Drop for McpCallRequest {
    fn drop(&mut self) {
        if let Some(token) = self.bearer_token.as_mut() {
            token.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCallResult {
    pub ok: bool,
    pub status: Option<u16>,
    pub protocol_version: Option<String>,
    pub session_id: Option<String>,
    pub action: String,
    pub result: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<OAuthDiagnostics>,
    pub elapsed_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl McpCallResult {
    pub(crate) fn failure(
        action: String,
        status: Option<u16>,
        protocol_version: Option<String>,
        session_id: Option<String>,
        error: String,
        started: StdInstant,
    ) -> Self {
        Self {
            ok: false,
            status,
            protocol_version,
            session_id,
            action,
            result: Value::Null,
            diagnostics: None,
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            error: Some(error),
        }
    }
}

/// Execute an active Streamable HTTP MCP 2026 request for CLI callers.
pub async fn call_http(req: McpCallRequest) -> McpCallResult {
    transport::execute_http_action(req, TargetPolicy::Cli).await
}

/// Execute an active Streamable HTTP MCP 2026 request under an explicit target policy.
pub async fn call_http_with_policy(req: McpCallRequest, policy: TargetPolicy) -> McpCallResult {
    transport::execute_http_action(req, policy).await
}

/// Execute an active Stdio MCP 2026 request for CLI callers only.
pub async fn call_stdio(
    program: &str,
    args: &[String],
    protocol_version: Option<&str>,
    action: McpAction,
) -> McpCallResult {
    transport::execute_stdio_action(program, args, protocol_version, action).await
}
