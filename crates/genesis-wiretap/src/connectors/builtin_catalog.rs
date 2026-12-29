//! Compiled-in public predefined connector catalog (18 presets across 4 families).
//!
//! Single source of truth for the clean-room public built-in presets.
//! Validated at runtime and in unit tests through `ConnectorManifest::validate`,
//! `parse_shapes_checked`, `parse_lint_checked`, `refuse_markup`, and `RuleEngine`.

use super::builtin::EmbeddedPreset;

pub(super) const PUBLIC_PRESETS: &[EmbeddedPreset] = &[
    EmbeddedPreset {
        id: "acp",
        manifest_toml: r#"id = "acp"
name = "Agent Client Protocol"
version = "1.1.0"
family = "ai-agent"
summary = "Stdio JSON-RPC handshake, session updates, and permission relay for ACP"
tags = ["acp", "agent", "stdio", "jsonrpc"]
owner_repo = "github.com/agentclientprotocol/agent-client-protocol"
protocols = ["agent-client-protocol"]
profile = "acp"
transports = ["stdio"]

blind_spots = [
  "MCP server entries inside session/new show configuration, not traffic to those servers",
  "permission answers and tool updates report decisions, not filesystem mutations",
  "long frames above the capture bound carry a truncation marker",
]

[defaults]
mode = "stdio"

[detect]
paths = ["session/new", "session/prompt", "session/update"]

[[examples]]
label = "Tap an ACP agent over stdio"
command = "genesis-wiretap stdio --connector acp --log acp.jsonl -- your-acp-agent"
"#,
        shapes_jsonl: r#"{"name": "initialize request", "all_of": ["params.protocolVersion", "params.clientCapabilities"], "note": "client proposes ACP revision and capabilities"}
{"name": "initialize result", "all_of": ["result.protocolVersion", "result.agentCapabilities"], "note": "agent returns ACP revision and capabilities"}
{"name": "MCP transports", "test_field": "result.agentCapabilities.mcpCapabilities", "note": "optional MCP transports advertised by agent"}
{"name": "session/new request", "all_of": ["params.cwd", "params.mcpServers"], "note": "client supplies cwd and MCP server configs"}
{"name": "session/new result", "test_field": "result.sessionId", "note": "session id linking prompt turns and updates"}
{"name": "session/prompt request", "all_of": ["params.sessionId", "params.prompt"], "note": "client sends content blocks to the agent"}
{"name": "session/update notification", "all_of": ["params.sessionId", "params.update.sessionUpdate"], "note": "streaming message chunks and tool activity"}
{"name": "tool update", "all_of": ["params.update.sessionUpdate", "params.update.toolCallId"], "note": "links initial tool call and status updates"}
{"name": "session/request_permission request", "all_of": ["params.sessionId", "params.toolCall.toolCallId", "params.options"], "note": "agent asks client to approve a tool call"}
{"name": "permission result", "test_field": "result.outcome.outcome", "note": "client permission choice or cancellation"}
{"name": "session/prompt result", "test_field": "result.stopReason", "note": "how the prompt turn ended"}
{"name": "JSON-RPC error", "all_of": ["error.code", "error.message"], "note": "protocol error returned instead of result"}
"#,
        lint_jsonl: r#"{"id": "acp.rpc.error", "severity": "warn", "when": "http_status_at_least", "params": {"status": 500}, "message": "tap mapped an agent JSON-RPC error to status {status}"}
{"id": "acp.frame.truncated", "severity": "warn", "when": "body_contains", "params": {"text": "…("}, "message": "reply hit the capture bound; check full frame length"}
{"id": "acp.mcp.capabilities", "severity": "info", "when": "body_contains", "params": {"text": "\"mcpCapabilities\""}, "message": "agent reported MCP capabilities"}
{"id": "acp.prompt.stop", "severity": "info", "when": "body_contains", "params": {"text": "\"stopReason\""}, "message": "check stopReason to separate normal completion from cancellation"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "anthropic",
        manifest_toml: r#"id = "anthropic"
name = "Anthropic Messages API"
version = "1.1.0"
family = "llm-provider"
summary = "Anthropic /v1/messages SSE stream, anthropic-version, prompt cache, and 529 overload checks"
tags = ["anthropic", "claude", "llm", "sse"]
owner_repo = "docs.anthropic.com"
protocols = ["https", "sse", "json"]
transports = ["https", "http"]

blind_spots = [
  "API key headers (x-api-key) are redacted before logging",
  "prompt-cache hit metrics come strictly from provider usage fields in wire events",
]

[defaults]
mode = "exec"
providers = ["anthropic"]

[detect]
headers = ["anthropic-version", "anthropic-ratelimit-requests-remaining"]
hosts = ["api.anthropic.com"]
paths = ["/v1/messages"]
env_vars = ["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"]

[[examples]]
label = "Capture Anthropic API calls with passive stream decoding"
command = "genesis-wiretap exec --connector anthropic --stream-log anthropic.jsonl -- your-app"
"#,
        shapes_jsonl: r#"{"name": "message response", "all_of": ["id", "content", "usage"], "note": "Anthropic Messages API response with usage"}
{"name": "token count", "test_field": "input_tokens", "note": "Anthropic count_tokens response"}
{"name": "anthropic error", "all_of": ["type", "error.message"], "note": "Anthropic API error object"}
"#,
        lint_jsonl: r#"{"id": "anthropic.overload.529", "severity": "bad", "when": "http_status_at_least", "params": {"status": 529}, "group": "http-status", "message": "HTTP {status} Anthropic overloaded_error"}
{"id": "anthropic.server.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} Anthropic server error"}
{"id": "anthropic.client.4xx", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} Anthropic client or auth error"}
{"id": "anthropic.header.version", "severity": "bad", "when": "header_missing", "params": {"side": "request", "name": "anthropic-version", "when_path_prefix": "/v1/messages"}, "message": "request to /v1/messages omitted required anthropic-version header"}
{"id": "anthropic.ratelimit.no-retry-after", "severity": "warn", "when": "header_missing", "params": {"side": "response", "name": "retry-after", "when_status_min": 429, "when_status_max": 429}, "message": "HTTP 429 response omitted Retry-After header"}
{"id": "anthropic.sse.buffered", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 2000}, "message": "Anthropic SSE response was buffered or compressed"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "bedrock",
        manifest_toml: r#"id = "bedrock"
name = "Amazon Bedrock Runtime"
version = "1.1.0"
family = "llm-provider"
summary = "Bedrock Converse, InvokeModel, and binary AWS EventStream diagnostics"
tags = ["bedrock", "aws", "eventstream", "llm"]
owner_repo = "docs.aws.amazon.com/bedrock"
protocols = ["https", "aws-eventstream", "json"]
transports = ["https"]

blind_spots = [
  "AWS SigV4 Authorization and X-Amz-Security-Token headers are redacted before logging",
  "binary EventStream frames are decoded passively by --stream-log and verified by IEEE CRC32",
]

[defaults]
mode = "exec"
providers = ["amazon-bedrock"]

[detect]
headers = ["x-amzn-requestid", "x-amz-target"]
hosts = ["*.amazonaws.com"]
paths = ["/model/"]
content_types = ["application/vnd.amazon.eventstream"]
env_vars = ["AWS_REGION", "AWS_DEFAULT_REGION"]

[[examples]]
label = "Capture Bedrock binary EventStream traffic"
command = "genesis-wiretap exec --connector bedrock --stream-log bedrock-streams.jsonl -- your-app"
"#,
        shapes_jsonl: r#"{"name": "converse output", "all_of": ["output.message", "stopReason"], "note": "Bedrock Converse response"}
{"name": "bedrock error", "test_field": "message", "note": "AWS error message payload"}
"#,
        lint_jsonl: r#"{"id": "bedrock.server.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} Bedrock service error"}
{"id": "bedrock.client.4xx", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} Bedrock SigV4, IAM, or throttling error"}
{"id": "bedrock.throttled", "severity": "warn", "when": "body_contains", "params": {"text": "ThrottlingException"}, "message": "Bedrock returned ThrottlingException; reduce concurrency or add jittered backoff"}
{"id": "bedrock.latency.high", "severity": "warn", "when": "response_latency_at_least", "params": {"ms": 15000}, "message": "Bedrock request latency exceeded 15000 ms"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "claude-code",
        manifest_toml: r#"id = "claude-code"
name = "Claude Code Harness and MCP"
version = "1.1.0"
family = "ai-agent"
summary = "Pre-router Anthropic API, Bedrock, Vertex, and MCP capture for Claude Code"
tags = ["claude", "anthropic", "agent", "mcp"]
owner_repo = "github.com/anthropics/claude-code"
protocols = ["http", "sse", "model-context-protocol"]
transports = ["https", "http", "stdio"]

blind_spots = [
  "captures HTTP, SSE, and wrapped MCP stdio frames; never modifies ~/.claude settings",
  "pinned native binaries that ignore SSL_CERT_FILE require a pre-router base URL",
  "prompt caching and billing totals reflect provider wire events only",
]

[defaults]
mode = "exec"
harness = "claude"
providers = ["anthropic"]

[detect]
headers = ["anthropic-version", "anthropic-beta"]
hosts = ["api.anthropic.com"]
paths = ["/v1/messages", "/v1/messages/count_tokens"]
env_vars = ["ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX"]

[[examples]]
label = "Capture Claude Code API calls passively"
command = "genesis-wiretap exec --connector claude-code --stream-log claude-streams.jsonl -- claude"

[[examples]]
label = "Intercept Claude Code before a local router"
command = "genesis-wiretap exec --connector claude-code --router-url http://127.0.0.1:4096 --stream-log claude-streams.jsonl -- claude"
"#,
        shapes_jsonl: r#"{"name": "anthropic message", "all_of": ["id", "content", "model"], "note": "completed Anthropic Messages API response"}
{"name": "token count", "test_field": "input_tokens", "note": "Messages token-count response"}
{"name": "anthropic error", "all_of": ["type", "error.type"], "note": "Anthropic error envelope including overload or rate limits"}
{"name": "mcp tools list", "test_field": "result.tools", "note": "MCP server tools/list response"}
"#,
        lint_jsonl: r#"{"id": "claude.overload.529", "severity": "bad", "when": "http_status_at_least", "params": {"status": 529}, "group": "http-status", "message": "HTTP {status} Anthropic API overloaded; expect backoff retries"}
{"id": "claude.server.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} upstream server error"}
{"id": "claude.client.4xx", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} API client or rate-limit error"}
{"id": "claude.header.anthropic-version", "severity": "warn", "when": "header_missing", "params": {"side": "request", "name": "anthropic-version", "when_path_prefix": "/v1/messages"}, "message": "request to /v1/messages omitted the anthropic-version header"}
{"id": "claude.sse.buffered", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 2000}, "message": "Anthropic SSE stream arrived compressed or buffered"}
{"id": "claude.mcp.call-before-init", "severity": "bad", "when": "tools_call_before_initialize", "message": "MCP tools/call sent before initialize handshake"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "gemini-vertex",
        manifest_toml: r#"id = "gemini-vertex"
name = "Google Gemini and Vertex AI"
version = "1.1.0"
family = "llm-provider"
summary = "Gemini API and Vertex AI generateContent, Interactions, and SSE stream diagnostics"
tags = ["gemini", "vertex", "google", "llm"]
owner_repo = "ai.google.dev"
protocols = ["https", "sse", "json"]
transports = ["https"]

blind_spots = [
  "API keys in query strings are stripped from stream summaries and redacted by sanitize",
  "gRPC Vertex endpoints require HTTP/2 capture without --no-http2",
]

[defaults]
mode = "exec"
providers = ["google-gemini"]

[detect]
headers = ["x-goog-api-key", "x-goog-user-project"]
hosts = ["generativelanguage.googleapis.com", "*.aiplatform.googleapis.com"]
paths = ["/v1beta/models/", "/v1/projects/"]
env_vars = ["GEMINI_API_KEY", "GOOGLE_API_KEY"]

[[examples]]
label = "Capture Gemini or Vertex AI requests"
command = "genesis-wiretap exec --connector gemini-vertex --stream-log gemini.jsonl -- your-app"
"#,
        shapes_jsonl: r#"{"name": "generateContent response", "test_field": "candidates", "note": "Gemini candidates response"}
{"name": "usage metadata", "test_field": "usageMetadata", "note": "Gemini token usage breakdown"}
{"name": "google rpc error", "all_of": ["error.code", "error.status"], "note": "Google API error envelope"}
"#,
        lint_jsonl: r#"{"id": "gemini.server.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} Gemini or Vertex server error"}
{"id": "gemini.client.4xx", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} Gemini quota, auth, or request error"}
{"id": "gemini.safety.block", "severity": "warn", "when": "body_contains", "params": {"text": "\"SAFETY\""}, "message": "Gemini candidate blocked or annotated with SAFETY finish reason"}
{"id": "gemini.sse.buffered", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 2000}, "message": "Gemini SSE stream arrived buffered or compressed"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "genesis",
        manifest_toml: r#"id = "genesis"
name = "Genesis Agent and Router"
version = "1.1.0"
family = "ai-agent"
summary = "Pre-router stream, HTTP, and MCP diagnostics for Genesis agents and routers"
tags = ["genesis", "agent", "router", "mcp"]
owner_repo = "github.com/tempextAI/genesis-wiretap"
protocols = ["http", "json", "sse", "model-context-protocol"]
transports = ["http", "https", "stdio"]

blind_spots = [
  "network and stdio boundaries only; never reads in-memory agent state or host secrets",
  "pinned TLS peers outside the session CA cannot be decrypted; tap those at stdio",
  "bodies larger than --max-body-bytes carry a capture truncation marker",
]

[defaults]
mode = "exec"
listen = 4097
harness = "genesis-agent"

[detect]
headers = ["x-genesis-lease", "mcp-session-id"]
paths = ["/global/health", "/v1/events", "/v1/traces", "/mcp"]
ports = [4096]
env_vars = ["GENESIS_ROUTER_URL", "GENESIS_AGENT_URL"]

[[examples]]
label = "Tap genesis-agent before its local model router"
command = "genesis-wiretap exec --connector genesis --router-url http://127.0.0.1:4096 --stream-log genesis-streams.jsonl -- genesis-agent"

[[examples]]
label = "Proxy a local Genesis HTTP server"
command = "genesis-wiretap proxy --upstream http://127.0.0.1:4096 --listen 4097 --connector genesis --open"
"#,
        shapes_jsonl: r#"{"name": "health", "test_field": "healthy", "note": "service health readiness payload"}
{"name": "service descriptor", "all_of": ["service", "version"], "note": "service describe metadata payload"}
{"name": "mcp initialize", "test_field": "result.protocolVersion", "note": "negotiated MCP protocol revision"}
{"name": "structured error", "test_field": "error", "note": "HTTP or JSON-RPC error envelope"}
"#,
        lint_jsonl: r#"{"id": "genesis.http.server-error", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} server error"}
{"id": "genesis.http.client-error", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} client error"}
{"id": "genesis.mcp.session-missing", "severity": "bad", "when": "http_request_after_initialize_without_session_id", "message": "Streamable HTTP request after initialize lacked Mcp-Session-Id"}
{"id": "genesis.mcp.call-before-init", "severity": "bad", "when": "tools_call_before_initialize", "message": "tools/call arrived before initialize completed"}
{"id": "genesis.sse.buffered", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 1500}, "message": "SSE stream buffered or compressed in transit"}
{"id": "genesis.latency.slow", "severity": "warn", "when": "response_latency_at_least", "params": {"ms": 10000}, "message": "slow response exceeded 10000 ms"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "graphql-api",
        manifest_toml: r#"id = "graphql-api"
name = "GraphQL HTTP and Subscriptions"
version = "1.1.0"
family = "web-stack"
summary = "Surfaces HTTP 200 GraphQL errors arrays, slow resolvers, and subscription WebSocket upgrade failures"
tags = ["graphql", "apollo", "websocket", "api"]
owner_repo = "spec.graphql.org"
protocols = ["http", "graphql", "websocket"]
transports = ["http", "https"]

blind_spots = [
  "does not validate queries against a remote GraphQL schema SDL",
  "persisted-query hashes without query text cannot display operation root fields",
]

[defaults]
mode = "proxy"
listen = 4097

[detect]
paths = ["/graphql", "/api/graphql"]
content_types = ["application/graphql", "application/graphql-response+json"]

[[examples]]
label = "Watch GraphQL HTTP 200 errors live"
command = "genesis-wiretap proxy --upstream http://127.0.0.1:4000 --listen 4097 --connector graphql-api --open"
"#,
        shapes_jsonl: r#"{"name": "graphql data", "test_field": "data", "note": "GraphQL execution data payload"}
{"name": "graphql errors", "test_field": "errors", "note": "GraphQL execution or validation errors array"}
"#,
        lint_jsonl: r#"{"id": "graphql.errors.in-200", "severity": "bad", "when": "graphql_errors_present", "message": "GraphQL response returned non-empty errors[] (even on HTTP {status})"}
{"id": "graphql.http.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} GraphQL transport error"}
{"id": "graphql.http.4xx", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} GraphQL client or auth error"}
{"id": "graphql.ws.upgrade-failed", "severity": "bad", "when": "ws_upgrade_failed", "message": "GraphQL subscription WebSocket upgrade did not return HTTP 101"}
{"id": "graphql.resolver.slow", "severity": "warn", "when": "response_latency_at_least", "params": {"ms": 2000}, "message": "GraphQL resolver latency exceeded 2000 ms"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "grpc-service",
        manifest_toml: r#"id = "grpc-service"
name = "gRPC and gRPC-Web Services"
version = "1.1.0"
family = "web-stack"
summary = "HTTP/2 gRPC non-zero status trailers, stripped trailer detection, and latency checks"
tags = ["grpc", "protobuf", "http2", "rpc"]
owner_repo = "grpc.io"
protocols = ["http2", "grpc", "protobuf"]
transports = ["https", "http"]

blind_spots = [
  "decodes raw protobuf wire types without .proto field names",
  "HTTP/2 trailers require TLS ALPN h2 capture (do not pass --no-http2)",
  "compressed gRPC frames report compressed length without decompressing",
]

[defaults]
mode = "intercept"

[detect]
headers = ["grpc-status", "te:trailers"]
content_types = ["application/grpc", "application/grpc-web"]

[[examples]]
label = "Intercept HTTP/2 gRPC calls with ephemeral TLS"
command = "genesis-wiretap exec --connector grpc-service --log grpc.jsonl -- your-grpc-client"
"#,
        shapes_jsonl: r#"{"name": "connect error", "all_of": ["code", "message"], "note": "Connect/gRPC-JSON structured error"}
"#,
        lint_jsonl: r#"{"id": "grpc.status.nonzero", "severity": "bad", "when": "grpc_status_nonzero", "params": {"require_trailer": true}, "message": "gRPC call failed with non-zero grpc-status or missing HTTP/2 grpc-status trailer"}
{"id": "grpc.http.error", "severity": "bad", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} transport error before gRPC status"}
{"id": "grpc.latency.slow", "severity": "warn", "when": "response_latency_at_least", "params": {"ms": 3000}, "message": "gRPC call latency exceeded 3000 ms"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "llm-providers",
        manifest_toml: r#"id = "llm-providers"
name = "All 15 LLM Providers (Catch-All)"
version = "1.1.0"
family = "llm-provider"
summary = "Passive multi-provider LLM stream tap across SSE, Bedrock EventStream, and NDJSON"
tags = ["llm", "ai", "sse", "streaming"]
owner_repo = "github.com/tempextAI/genesis-wiretap"
protocols = ["http", "https", "sse", "ndjson", "aws-eventstream"]
transports = ["https", "http"]

blind_spots = [
  "passive wire observation only; does not modify prompts, headers, or model parameters",
  "pinned SDK binaries that ignore CA env vars must route through a local base URL",
  "credential headers are redacted at capture; inspect auth failures by status and response body",
]

[defaults]
mode = "exec"
rules = "rate-limit-429"

[detect]
hosts = [
  "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com",
  "api.x.ai", "openrouter.ai", "api.mistral.ai", "api.deepseek.com", "api.groq.com"
]
paths = ["/v1/messages", "/v1/responses", "/v1/chat/completions", "/api/chat"]

[[rules]]
name = "rate-limit-429"
purpose = "Optional fault-injection preset simulating 429 rate limits with Retry-After"

[[examples]]
label = "Capture any CLI or agent calling LLM APIs"
command = "genesis-wiretap exec --connector llm-providers --stream-log streams.jsonl -- your-agent"

[[examples]]
label = "Inspect captured LLM streams offline"
command = "genesis-wiretap streams inspect --log streams.jsonl"
"#,
        shapes_jsonl: r#"{"name": "openai chat completion", "all_of": ["id", "choices"], "note": "OpenAI-compatible chat completion response"}
{"name": "openai responses", "all_of": ["id", "output"], "note": "OpenAI Responses API payload"}
{"name": "anthropic message", "all_of": ["id", "content", "role"], "note": "Anthropic Messages API payload"}
{"name": "gemini candidates", "test_field": "candidates", "note": "Google Gemini generateContent payload"}
{"name": "provider error", "test_field": "error", "note": "structured upstream LLM API error"}
"#,
        lint_jsonl: r#"{"id": "llm.overload.529", "severity": "bad", "when": "http_status_at_least", "params": {"status": 529}, "group": "http-status", "message": "HTTP {status} provider overloaded"}
{"id": "llm.server.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} upstream LLM server error"}
{"id": "llm.client.4xx", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} LLM auth, quota, or request error"}
{"id": "llm.ratelimit.no-retry-after", "severity": "warn", "when": "header_missing", "params": {"side": "response", "name": "retry-after", "when_status_min": 429, "when_status_max": 429}, "message": "HTTP 429 rate limit omitted Retry-After header"}
{"id": "llm.sse.buffered", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 2000}, "message": "LLM SSE token stream was compressed or buffered instead of streaming"}
{"id": "llm.latency.high", "severity": "warn", "when": "response_latency_at_least", "params": {"ms": 15000}, "message": "LLM response took at least 15000 ms"}
"#,
        rules: &[(
            "rate-limit-429",
            r#"# Starter fault preset: disabled by default; set enabled = true to test 429 backoff handling.
[[rules]]
id = "llm-simulate-429"
enabled = false

[rules.match]
method = "POST"
path = "/v1/*"

[rules.action.fault]
status = 429
body = '{"error":{"type":"rate_limit_error","message":"simulated by wiretap connector preset"}}'
"#,
        )],
    },
    EmbeddedPreset {
        id: "mcp",
        manifest_toml: r#"id = "mcp"
name = "Model Context Protocol"
version = "1.1.0"
family = "ai-agent"
summary = "MCP stdio and Streamable HTTP 2025-11-25 / 2026-07-28 contract diagnostics"
tags = ["mcp", "jsonrpc", "stdio", "oauth"]
owner_repo = "github.com/modelcontextprotocol/specification"
protocols = ["model-context-protocol"]
profile = "mcp"
transports = ["stdio", "streamable-http"]

blind_spots = [
  "control exchanges only: captures newline JSON-RPC and HTTP frames, never child process internals",
  "the negotiated protocolVersion is the server answer, not proof of full revision conformance",
  "frames above --max-body-bytes carry a capture truncation marker",
]

[defaults]
mode = "stdio"

[detect]
headers = ["mcp-session-id", "mcp-protocol-version"]
paths = ["/mcp"]

[[examples]]
label = "Tap a local stdio MCP server"
command = "genesis-wiretap stdio --connector mcp --log mcp.jsonl -- npx -y @modelcontextprotocol/server-everything"

[[examples]]
label = "Generate MCP client config snippet"
command = "genesis-wiretap mcp-setup --client claude --log mcp.jsonl -- your-mcp-server"
"#,
        shapes_jsonl: r#"{"name": "initialize result", "test_field": "result.protocolVersion", "note": "negotiated MCP revision"}
{"name": "serverInfo", "test_field": "result.serverInfo.name", "note": "MCP server identity"}
{"name": "tools/list result", "test_field": "result.tools", "note": "advertised MCP tool contracts"}
{"name": "resources/list result", "test_field": "result.resources", "note": "advertised MCP resources"}
{"name": "jsonrpc error", "test_field": "error.code", "note": "JSON-RPC error code and message"}
"#,
        lint_jsonl: r#"{"id": "mcp.session.missing", "severity": "bad", "when": "http_request_after_initialize_without_session_id", "message": "Streamable HTTP request after initialize carried no Mcp-Session-Id"}
{"id": "mcp.protocol.mismatch", "severity": "warn", "when": "protocol_version_header_disagrees_with_negotiated", "message": "MCP-Protocol-Version header disagrees with negotiated initialize version"}
{"id": "mcp.call.before.initialize", "severity": "bad", "when": "tools_call_before_initialize", "message": "tools/call arrived before initialize completed"}
{"id": "mcp.oauth.www-authenticate", "severity": "warn", "when": "header_missing", "params": {"side": "response", "name": "www-authenticate", "when_status_min": 401, "when_status_max": 401}, "message": "HTTP 401 on MCP endpoint omitted WWW-Authenticate RFC 9728 metadata header"}
{"id": "mcp.frame.truncated", "severity": "warn", "when": "body_contains", "params": {"text": "…("}, "message": "MCP frame hit capture bound; raise --max-body-bytes"}
{"id": "mcp.error.returned", "severity": "warn", "when": "body_contains", "params": {"text": "\"error\""}, "message": "server returned a JSON-RPC error; inspect error.code"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "ollama-local",
        manifest_toml: r#"id = "ollama-local"
name = "Ollama and Local LLM Servers"
version = "1.1.0"
family = "llm-provider"
summary = "Local Ollama NDJSON, vLLM, and OpenAI-compatible loopback inference diagnostics"
tags = ["ollama", "local-llm", "ndjson", "vllm"]
owner_repo = "github.com/ollama/ollama"
protocols = ["http", "ndjson", "sse", "json"]
transports = ["http"]

blind_spots = [
  "sees HTTP requests and streaming tokens only; GPU VRAM utilization is not observed",
  "when using exec against 127.0.0.1 pass --no-proxy empty string or prefer reverse proxy mode",
]

[defaults]
mode = "proxy"
listen = 11435
providers = ["local-router"]

[detect]
paths = ["/api/chat", "/api/generate", "/api/tags", "/api/show"]
ports = [11434]
content_types = ["application/x-ndjson"]
env_vars = ["OLLAMA_HOST"]

[[examples]]
label = "Reverse-proxy local Ollama with zero CA setup"
command = "genesis-wiretap proxy --upstream http://127.0.0.1:11434 --listen 11435 --connector ollama-local --stream-log ollama.jsonl --open"
"#,
        shapes_jsonl: r#"{"name": "ollama chat chunk", "all_of": ["model", "message"], "note": "Ollama /api/chat response or NDJSON chunk"}
{"name": "ollama generate chunk", "all_of": ["model", "response"], "note": "Ollama /api/generate response chunk"}
{"name": "ollama models list", "test_field": "models", "note": "Ollama /api/tags installed model list"}
{"name": "ollama error", "test_field": "error", "note": "local server error such as missing model"}
"#,
        lint_jsonl: r#"{"id": "ollama.server.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} local inference server failure"}
{"id": "ollama.model.missing", "severity": "warn", "when": "http_status_at_least", "params": {"status": 404}, "group": "http-status", "message": "HTTP {status} endpoint or model not found; verify model name with /api/tags"}
{"id": "ollama.cold-load.slow", "severity": "warn", "when": "response_latency_at_least", "params": {"ms": 10000}, "message": "local inference exceeded 10000 ms (possible cold model weight load)"}
{"id": "ollama.error.body", "severity": "bad", "when": "body_contains", "params": {"text": "\"error\""}, "message": "local inference payload reported an error"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "openai",
        manifest_toml: r#"id = "openai"
name = "OpenAI Responses and Chat API"
version = "1.1.0"
family = "llm-provider"
summary = "OpenAI /v1/responses and /v1/chat/completions SSE, truncation, and rate-limit diagnostics"
tags = ["openai", "chatgpt", "codex", "llm", "sse"]
owner_repo = "platform.openai.com"
protocols = ["https", "sse", "json"]
transports = ["https", "http"]

blind_spots = [
  "Authorization bearer tokens are redacted before hitting disk",
  "Azure OpenAI deployments on custom hostnames match by path when host differs",
]

[defaults]
mode = "exec"
providers = ["openai-responses", "openai-chat"]

[detect]
headers = ["openai-organization", "x-ratelimit-remaining-tokens"]
hosts = ["api.openai.com", "*.openai.azure.com"]
paths = ["/v1/responses", "/v1/chat/completions"]
env_vars = ["OPENAI_API_KEY", "OPENAI_BASE_URL"]

[[examples]]
label = "Capture OpenAI SDK traffic"
command = "genesis-wiretap exec --connector openai --stream-log openai.jsonl -- your-app"
"#,
        shapes_jsonl: r#"{"name": "responses output", "all_of": ["id", "output", "status"], "note": "OpenAI Responses API object"}
{"name": "chat completion", "all_of": ["id", "choices", "model"], "note": "OpenAI Chat Completions payload"}
{"name": "models list", "all_of": ["object", "data"], "note": "OpenAI list envelope"}
{"name": "openai error", "all_of": ["error.message", "error.type"], "note": "OpenAI API error"}
"#,
        lint_jsonl: r#"{"id": "openai.server.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} OpenAI server error"}
{"id": "openai.client.4xx", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} OpenAI client or quota error"}
{"id": "openai.finish.length", "severity": "warn", "when": "body_contains", "params": {"text": "\"finish_reason\":\"length\""}, "message": "completion stopped due to max token limit (finish_reason length)"}
{"id": "openai.ratelimit.no-retry-after", "severity": "warn", "when": "header_missing", "params": {"side": "response", "name": "retry-after", "when_status_min": 429, "when_status_max": 429}, "message": "HTTP 429 response omitted Retry-After header"}
{"id": "openai.sse.buffered", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 2000}, "message": "OpenAI SSE stream was buffered or compressed"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "opencode",
        manifest_toml: r#"id = "opencode"
name = "OpenCode Serve and Agent Router"
version = "1.1.0"
family = "ai-agent"
summary = "HTTP, SSE, and pre-router LLM stream tap for OpenCode servers"
tags = ["opencode", "agent", "sse", "router"]
owner_repo = "github.com/sst/opencode"
protocols = ["http", "json", "sse"]
transports = ["http", "https"]

blind_spots = [
  "control exchanges only: sees HTTP and pre-router streams, never in-process session or file state",
  "bodies above --max-body-bytes are truncated with a capture marker",
  "unrecognized JSON envelopes report info until added to shapes.jsonl",
]

[defaults]
mode = "exec"
listen = 4097
harness = "opencode"

[detect]
paths = ["/global/health", "/api/info", "/api/session", "/session/", "/api/event"]
ports = [4096]
env_vars = ["OPENCODE_SERVER_URL"]

[[examples]]
label = "Watch OpenCode before its local model router"
command = "genesis-wiretap exec --connector opencode --router-url http://127.0.0.1:4096 --stream-log streams.jsonl -- opencode"

[[examples]]
label = "Reverse-proxy an OpenCode server"
command = "genesis-wiretap proxy --upstream http://127.0.0.1:4096 --listen 4097 --connector opencode --open"
"#,
        shapes_jsonl: r#"{"name": "health", "test_field": "healthy", "note": "liveness payload carrying healthy boolean"}
{"name": "data envelope", "test_field": "data", "note": "JSON payload wrapped in a data object"}
{"name": "location envelope", "all_of": ["location", "data"], "note": "response naming both location and data"}
{"name": "bare location", "all_of": ["directory", "project"], "note": "directory and project pair with no envelope"}
{"name": "session summary", "all_of": ["id", "title"], "note": "OpenCode session descriptor"}
{"name": "openapi", "test_field": "openapi", "note": "OpenAPI schema served by the spec route"}
"#,
        lint_jsonl: r#"{"id": "opencode.http.server-error", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} server error from OpenCode"}
{"id": "opencode.http.client-error", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} client error on OpenCode route"}
{"id": "opencode.sse.buffered", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 1500}, "message": "SSE event stream was compressed or buffered instead of streaming live"}
{"id": "opencode.body.truncated", "severity": "warn", "when": "body_contains", "params": {"text": "…("}, "message": "body truncated at capture bound; raise --max-body-bytes"}
{"id": "opencode.json.unparsed", "severity": "bad", "when": "json_body_unparsed", "message": "content-type is JSON but response body did not parse"}
{"id": "opencode.envelope.unknown", "severity": "info", "when": "json_200_object_matches_no_shape", "message": "unrecognized JSON envelope shape"}
{"id": "opencode.verdict.divergence", "severity": "bad", "when": "verdict_outcome_not", "params": {"outcome": "identical"}, "message": "comparator: {outcome} — {reasons}"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "rest-openapi",
        manifest_toml: r#"id = "rest-openapi"
name = "REST and OpenAPI JSON Services"
version = "1.1.0"
family = "web-stack"
summary = "Generic JSON REST and RFC 9457 Problem Details checks paired with export --format openapi"
tags = ["rest", "openapi", "json", "http"]
owner_repo = "spec.openapis.org"
protocols = ["http", "json"]
transports = ["http", "https"]

blind_spots = [
  "checks observed wire payloads only; does not validate responses against an external OpenAPI YAML file",
  "sensitive headers are redacted before capture",
]

[defaults]
mode = "proxy"
listen = 4097

[detect]
paths = ["/openapi.json", "/swagger.json"]
content_types = ["application/problem+json"]

[[examples]]
label = "Capture REST traffic and infer an OpenAPI spec"
command = "genesis-wiretap proxy --upstream http://127.0.0.1:8080 --listen 4097 --connector rest-openapi --log api.jsonl"
"#,
        shapes_jsonl: r#"{"name": "problem details", "all_of": ["title", "status"], "note": "RFC 9457 Problem Details error object"}
{"name": "data envelope", "test_field": "data", "note": "JSON data wrapper"}
{"name": "items list", "test_field": "items", "note": "paginated collection response"}
{"name": "openapi spec", "test_field": "openapi", "note": "OpenAPI document"}
"#,
        lint_jsonl: r#"{"id": "rest.http.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} server error"}
{"id": "rest.http.4xx", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} client error"}
{"id": "rest.json.unparsed", "severity": "bad", "when": "json_body_unparsed", "message": "response declared application/json but failed JSON parsing"}
{"id": "rest.ratelimit.no-retry-after", "severity": "warn", "when": "header_missing", "params": {"side": "response", "name": "retry-after", "when_status_min": 429, "when_status_max": 429}, "message": "HTTP 429 response omitted Retry-After header"}
{"id": "rest.latency.slow", "severity": "warn", "when": "response_latency_at_least", "params": {"ms": 3000}, "message": "REST endpoint latency exceeded 3000 ms"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "webui-apache",
        manifest_toml: r#"id = "webui-apache"
name = "Web UI through Apache httpd Reverse Proxy"
version = "1.1.0"
family = "web-stack"
summary = "Apache ProxyPass diagnostics: X-Forwarded headers, ProxyPassReverse redirects, mod_deflate SSE, and 502 reuse"
tags = ["apache", "httpd", "reverse-proxy", "webui"]
owner_repo = "httpd.apache.org"
protocols = ["http", "sse", "websocket"]
transports = ["http", "https"]

blind_spots = [
  "sees traffic entering and leaving the tapped hop; place Wiretap between Apache and the backend to verify forwarded headers",
  "TLS termination inside Apache httpd is outside the tap when Wiretap sits on the backend loopback hop",
]

[defaults]
mode = "proxy"
listen = 4097

[detect]
headers = ["server:apache", "x-forwarded-server", "via:apache"]

[[examples]]
label = "Place Wiretap between Apache ProxyPass and backend :8080"
command = "genesis-wiretap proxy --upstream http://127.0.0.1:8080 --listen 4097 --connector webui-apache --open"
"#,
        shapes_jsonl: r#"{"name": "health", "test_field": "status", "note": "backend health payload"}
{"name": "problem details", "all_of": ["title", "status"], "note": "RFC 9457 error payload"}
"#,
        lint_jsonl: r#"{"id": "apache.forwarded-proto.missing", "severity": "warn", "when": "header_missing", "params": {"side": "request", "name": "x-forwarded-proto"}, "message": "request omitted X-Forwarded-Proto; set RequestHeader set X-Forwarded-Proto https so secure cookies and URLs work"}
{"id": "apache.forwarded-host.missing", "severity": "info", "when": "header_missing", "params": {"side": "request", "name": "x-forwarded-host"}, "message": "request omitted X-Forwarded-Host; enable ProxyPreserveHost On if backend builds absolute links"}
{"id": "apache.redirect.loopback", "severity": "bad", "when": "redirect_host_mismatch", "message": "3xx Location leaked a loopback backend address; add ProxyPassReverse in Apache VirtualHost"}
{"id": "apache.sse.buffered", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 1000}, "message": "SSE response was compressed by mod_deflate or buffered; set flushpackets=on and SetEnv no-gzip 1"}
{"id": "apache.ws.upgrade-failed", "severity": "bad", "when": "ws_upgrade_failed", "message": "WebSocket upgrade did not return 101; enable mod_proxy_wstunnel or ProxyPass upgrade=websocket"}
{"id": "apache.bad-gateway.502", "severity": "bad", "when": "http_status_at_least", "params": {"status": 502}, "group": "http-status", "message": "HTTP {status} gateway error; check Apache keepalive races (disablereuse=on) or backend health"}
{"id": "apache.http.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} backend server error"}
"#,
        rules: &[],
    },
    EmbeddedPreset {
        id: "webui-axum-tower",
        manifest_toml: r#"id = "webui-axum-tower"
name = "Web UI to Axum and Tower Backend"
version = "1.1.0"
family = "web-stack"
summary = "Browser SPA or HTMX talking to a Rust Axum/Tower server: CORS, 2 MiB 413, gzip-SSE, and WebSocket upgrades"
tags = ["axum", "tower", "rust", "webui", "cors", "sse"]
owner_repo = "github.com/tokio-rs/axum"
protocols = ["http", "json", "sse", "websocket"]
transports = ["http", "https"]

blind_spots = [
  "observes browser-to-Axum HTTP, SSE, and WebSocket traffic; never reads Tower middleware internals",
  "same-origin browser CORS blocks happen inside the browser when OPTIONS response headers fail",
  "bodies above --max-body-bytes carry a capture truncation marker",
]

[defaults]
mode = "proxy"
listen = 4097
rules = "slow-backend"

[detect]
headers = ["origin", "access-control-request-method", "hx-request"]
ports = [3000, 8000, 8080]

[[rules]]
name = "slow-backend"
purpose = "Optional latency-injection preset (disabled by default) to test Web UI loading spinners"

[[examples]]
label = "Watch Browser (Vite) talking to Axum on :3000"
command = "genesis-wiretap proxy --upstream http://127.0.0.1:3000 --listen 4097 --connector webui-axum-tower --open"
"#,
        shapes_jsonl: r#"{"name": "health", "test_field": "status", "note": "service health payload"}
{"name": "json data", "test_field": "data", "note": "JSON API data envelope"}
{"name": "error response", "test_field": "error", "note": "structured JSON error"}
"#,
        lint_jsonl: r#"{"id": "axum.cors.preflight-failed", "severity": "bad", "when": "cors_preflight_failed", "message": "OPTIONS CORS preflight failed or missed Access-Control-Allow-Origin/Methods; check tower-http CorsLayer"}
{"id": "axum.body.default-limit", "severity": "bad", "when": "request_body_too_large", "params": {"max_bytes": 2097152}, "message": "request hit Axum 2 MiB DefaultBodyLimit (or HTTP 413); raise DefaultBodyLimit::max if uploads need more"}
{"id": "axum.sse.gzip-or-buffered", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 1000}, "message": "text/event-stream was compressed or buffered; exclude SSE routes from tower-http CompressionLayer"}
{"id": "axum.ws.upgrade-failed", "severity": "bad", "when": "ws_upgrade_failed", "message": "WebSocket Upgrade request did not receive HTTP 101 Switching Protocols"}
{"id": "axum.http.server-error", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} Axum handler error"}
{"id": "axum.http.client-error", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} extractor rejection or client error"}
{"id": "axum.json.unparsed", "severity": "bad", "when": "json_body_unparsed", "message": "JSON content-type response failed to parse"}
"#,
        rules: &[(
            "slow-backend",
            r#"# Starter latency preset: disabled by default; set enabled = true to test UI timeouts and spinners.
[[rules]]
id = "axum-slow-api"
enabled = false

[rules.match]
path = "/api/*"

[rules.action.fault]
delay_ms = 2500
"#,
        )],
    },
    EmbeddedPreset {
        id: "webui-nginx",
        manifest_toml: r#"id = "webui-nginx"
name = "Web UI through Nginx Reverse Proxy"
version = "1.1.0"
family = "web-stack"
summary = "Nginx proxy_pass diagnostics: X-Accel-Buffering SSE stalls, HTTP/1.0 WS drops, 1 MiB 413, and 504 timeouts"
tags = ["nginx", "reverse-proxy", "webui", "sse", "websocket"]
owner_repo = "nginx.org"
protocols = ["http", "sse", "websocket"]
transports = ["http", "https"]

blind_spots = [
  "sees the HTTP hop where Wiretap stands; place Wiretap between Nginx and upstream to inspect exact proxy_pass headers",
  "Nginx config files themselves are not read by this connector",
]

[defaults]
mode = "proxy"
listen = 4097
rules = "disable-buffering"

[detect]
headers = ["server:nginx", "x-accel-buffering", "x-real-ip"]

[[rules]]
name = "disable-buffering"
purpose = "Optional response rewrite preset (disabled by default) adding X-Accel-Buffering: no for SSE verification"

[[examples]]
label = "Place Wiretap between Nginx proxy_pass and backend :3000"
command = "genesis-wiretap proxy --upstream http://127.0.0.1:3000 --listen 4097 --connector webui-nginx --open"
"#,
        shapes_jsonl: r#"{"name": "health", "test_field": "status", "note": "backend health payload"}
{"name": "error", "test_field": "error", "note": "JSON API error payload"}
"#,
        lint_jsonl: r#"{"id": "nginx.sse.buffering", "severity": "bad", "when": "sse_buffered_stall", "params": {"ms": 1000, "require_no_buffering": true}, "message": "SSE response lacked X-Accel-Buffering: no or was buffered/compressed; set proxy_buffering off or X-Accel-Buffering: no"}
{"id": "nginx.ws.upgrade-failed", "severity": "bad", "when": "ws_upgrade_failed", "message": "WebSocket upgrade failed; set proxy_http_version 1.1 and forward Upgrade and Connection headers in Nginx"}
{"id": "nginx.body.1m-limit", "severity": "bad", "when": "request_body_too_large", "params": {"max_bytes": 1048576}, "message": "request exceeded Nginx default 1 MiB client_max_body_size (or returned HTTP 413)"}
{"id": "nginx.redirect.loopback", "severity": "bad", "when": "redirect_host_mismatch", "message": "redirect Location leaked loopback backend host; configure proxy_redirect and Host forwarding"}
{"id": "nginx.gateway-timeout.504", "severity": "bad", "when": "http_status_at_least", "params": {"status": 504}, "group": "http-status", "message": "HTTP {status} Nginx gateway timeout; check proxy_read_timeout against slow backend or SSE"}
{"id": "nginx.http.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} upstream error behind Nginx"}
"#,
        rules: &[(
            "disable-buffering",
            r#"# Starter rewrite preset: disabled by default; set enabled = true to test injecting X-Accel-Buffering: no.
[[rules]]
id = "nginx-no-accel-buffering"
enabled = false

[rules.match]
path = "/events*"

[rules.action.rewrite]
set_headers = { "x-accel-buffering" = "no" }
"#,
        )],
    },
    EmbeddedPreset {
        id: "wirepulse",
        manifest_toml: r#"id = "wirepulse"
name = "WirePulse Network and Env Diagnostics"
version = "1.1.0"
family = "network-probe"
summary = "Network latency, proxy/CA environment conflicts, and reachability probe diagnostics"
tags = ["wirepulse", "network", "latency", "tls", "proxy"]
owner_repo = "github.com/tempextAI/wirepulse"
protocols = ["http", "https", "tls"]
transports = ["http", "https"]

blind_spots = [
  "observes HTTP probe responses and WirePulse diagnostics, not kernel packet captures",
  "DNS resolution and TCP connect timings outside proxied requests require doctor --env",
  "corporate middleboxes outside the session CA are seen as upstream TLS failures",
]

[defaults]
mode = "exec"

[detect]
headers = ["x-wirepulse-probe", "via", "x-forwarded-for"]
paths = ["/health", "/readyz", "/livez", "/probe"]
env_vars = ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"]

[[examples]]
label = "Check proxy, CA, PATH shadowing, and port health"
command = "genesis-wiretap doctor --env"

[[examples]]
label = "Capture outbound probe latency"
command = "genesis-wiretap exec --connector wirepulse --log probes.jsonl -- curl -sS https://api.openai.com/v1/models"
"#,
        shapes_jsonl: r#"{"name": "wirepulse probe report", "all_of": ["status", "latency_ms"], "note": "structured probe health and latency result"}
{"name": "health ready", "test_field": "ok", "note": "boolean endpoint health response"}
"#,
        lint_jsonl: r#"{"id": "wirepulse.http.5xx", "severity": "bad", "when": "http_status_at_least", "params": {"status": 500}, "group": "http-status", "message": "HTTP {status} upstream or gateway failure during probe"}
{"id": "wirepulse.http.4xx", "severity": "warn", "when": "http_status_at_least", "params": {"status": 400}, "group": "http-status", "message": "HTTP {status} proxy auth or client error"}
{"id": "wirepulse.latency.high", "severity": "warn", "when": "response_latency_at_least", "params": {"ms": 3000}, "message": "high probe latency exceeded 3000 ms; inspect DNS, TLS, or proxy hops"}
{"id": "wirepulse.redirect.loopback", "severity": "warn", "when": "redirect_host_mismatch", "message": "redirect Location leaked an internal loopback host"}
"#,
        rules: &[],
    },
];
