//! Stable service contracts shared by the SDK, CLI, HTTP, and MCP adapters.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const SERVICE_ID: &str = "ai.tempext.genesis-wiretap";
pub const INTERFACE_VERSION: &str = "1.1";
pub const CAPTURE_SCHEMA: &str = "ai.tempext.wiretap.capture/v1";
pub const TEST_RUN_SCHEMA: &str = "ai.tempext.wiretap.test-run/v1";
pub const DOCTOR_SCHEMA: &str = "ai.tempext.wiretap.doctor/v1";
pub const SANITIZE_POLICY_SCHEMA: &str = "ai.tempext.wiretap.sanitize-policy/v1";
pub const SANITIZE_RECEIPT_SCHEMA: &str = "ai.tempext.wiretap.sanitize-receipt/v1";
pub(crate) const PLACEHOLDER_SCHEME: &str = "ai.tempext.wiretap.redaction-placeholder/v1";
pub(crate) const SANITIZE_MAX_RULE_COUNTS: usize = 288;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONCURRENCY: usize = 32;
pub const REQUEST_TIMEOUT_MS: u64 = 30_000;
pub const RATE_LIMIT_RPS: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Pass,
    Warning,
    Fail,
    Skipped,
}

impl DoctorStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warning => "warning",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorRequest {
    #[serde(default)]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub listen: Option<u16>,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    #[serde(default)]
    pub osm_path: Option<String>,
    #[serde(default)]
    pub project_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub category: String,
    pub required: bool,
    pub status: DoctorStatus,
    pub message: String,
    pub evidence: Vec<String>,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorSummary {
    pub total: usize,
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
    pub skipped: usize,
    pub required_failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema: String,
    pub service: String,
    pub version: String,
    pub status: DoctorStatus,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizeCaptureRequest {
    pub capture: String,
    pub output: String,
    #[serde(default)]
    pub receipt: Option<String>,
    #[serde(default)]
    pub policy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeDigest {
    pub bytes: u64,
    pub blake3: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeSourceDigest {
    #[serde(flatten)]
    pub digest: SanitizeDigest,
    pub reverified_unchanged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizePolicyIdentity {
    pub schema: String,
    pub id: String,
    pub revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeEventSummary {
    pub read: u64,
    pub written: u64,
    pub truncated_bodies: u64,
    pub failed_exchanges: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeRuleCount {
    pub id: String,
    pub kind: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeRedactionSummary {
    pub total: u64,
    pub by_rule: Vec<SanitizeRuleCount>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeAssurance {
    pub scope: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub sanitizer_version: String,
    pub capture_format: String,
    pub placeholder_scheme: String,
    pub policy: SanitizePolicyIdentity,
    pub source: SanitizeSourceDigest,
    pub output: SanitizeDigest,
    pub events: SanitizeEventSummary,
    pub redactions: SanitizeRedactionSummary,
    pub assurance: SanitizeAssurance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizeCaptureReport {
    pub output: String,
    pub receipt_path: String,
    pub receipt: SanitizeReceipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceHealth {
    pub status: String,
    pub ready: bool,
    pub service: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceVersion {
    /// Legacy service key, retained for existing clients.
    pub service: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub version: String,
    pub interface_version: String,
    pub mcp_http: String,
    pub mcp_stdio: String,
    pub acp_stdio: String,
    pub build: String,
    pub hashes: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDescription {
    pub service: ServiceVersion,
    pub execution_modes: Vec<String>,
    pub transports: Vec<String>,
    pub tools: Vec<Value>,
    pub output_formats: Vec<String>,
    pub security: Value,
    pub limits: Value,
    pub events: Value,
    pub state: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct InvokeContext {
    pub run_id: String,
    pub session_id: String,
    pub agent_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvokeRequest {
    pub tool: String,
    #[serde(default)]
    pub arguments: Value,
    pub context: InvokeContext,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvokeResponse {
    pub correlation_id: String,
    pub ok: bool,
    pub result: Option<Value>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ToolContract {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub output_schema: Value,
    pub read_only: bool,
    pub required_capabilities: &'static [&'static str],
    pub side_effects: &'static [&'static str],
}

impl ToolContract {
    pub fn to_wire(&self) -> Value {
        let mut wire = json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "outputSchema": self.output_schema,
            "annotations": { "readOnlyHint": self.read_only }
        });
        if self.name == "gmcp.echo" {
            wire["title"] = Value::String("Echo".to_string());
            wire["annotations"] = json!({
                "readOnlyHint": true,
                "idempotentHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            });
        }
        wire
    }
}

fn object_output(required: &[&str], properties: Value) -> Value {
    json!({
        "type": "object",
        "required": required,
        "properties": properties,
        "additionalProperties": false
    })
}

fn test_report_output(replay: bool) -> Value {
    let mut required = vec!["target", "passed", "total", "score_percent", "steps"];
    if replay {
        required.extend(["source_capture", "errors"]);
    }
    object_output(
        &required,
        json!({
            "target": { "type": "string", "format": "uri" },
            "source_capture": { "type": "string" },
            "passed": { "type": "integer", "minimum": 0 },
            "total": { "type": "integer", "minimum": 1 },
            "errors": { "type": "integer", "minimum": 0 },
            "score_percent": { "type": "number", "minimum": 0, "maximum": 100 },
            "steps": { "type": "array", "items": { "type": "object" } },
            "output": { "type": "object" }
        }),
    )
}

/// Check arguments against the tool's advertised schema. `None` means the tool
/// does not exist.
pub(crate) fn check_arguments(tool: &str, arguments: &Value) -> Option<Result<(), String>> {
    static CONTRACTS: std::sync::OnceLock<Vec<ToolContract>> = std::sync::OnceLock::new();
    CONTRACTS
        .get_or_init(tool_contracts)
        .iter()
        .find(|contract| contract.name == tool)
        .map(|contract| crate::schema::check(&contract.input_schema, arguments))
}

pub fn tool_contracts() -> Vec<ToolContract> {
    vec![
        ToolContract {
            name: "gmcp.echo",
            description: "Echo a message back as text and structured content",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "message": { "type": "string", "description": "Message to echo back" }
                },
                "required": ["message"],
                "additionalProperties": false
            }),
            output_schema: json!({
                "type": "object",
                "properties": {
                    "echo": { "type": "string", "description": "The echoed message" }
                },
                "required": ["echo"],
                "additionalProperties": false
            }),
            read_only: true,
            required_capabilities: &[],
            side_effects: &[],
        },
        ToolContract {
            name: "wiretap_start_proxy",
            description: "Start a bounded capture proxy in front of a Genesis or opencode server.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "upstream": { "type": "string", "format": "uri" },
                    "listen": { "type": "integer", "minimum": 0, "maximum": 65535 },
                    "log": { "type": "string" }
                },
                "required": ["upstream"],
                "additionalProperties": false
            }),
            output_schema: object_output(
                &["proxy", "console", "upstream", "log"],
                json!({
                    "proxy": { "type": "string", "format": "uri" },
                    "console": { "type": "string", "format": "uri" },
                    "upstream": { "type": "string", "format": "uri" },
                    "log": { "type": ["string", "null"] }
                }),
            ),
            read_only: false,
            required_capabilities: &["net.http", "net.listen", "fs.write"],
            side_effects: &["fs.write", "net.http", "net.listen"],
        },
        ToolContract {
            name: "wiretap_stop_proxy",
            description: "Stop a proxy owned by this service process.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "proxy": { "type": "string", "format": "uri" }
                },
                "required": ["proxy"],
                "additionalProperties": false
            }),
            output_schema: object_output(
                &["stopped", "log", "console_was"],
                json!({
                    "stopped": { "type": "string", "format": "uri" },
                    "log": { "type": ["string", "null"] },
                    "console_was": { "type": "string", "format": "uri" }
                }),
            ),
            read_only: false,
            required_capabilities: &["process.manage"],
            side_effects: &["process.manage"],
        },
        ToolContract {
            name: "wiretap_tail",
            description: "Return the final bounded set of events from a capture log.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "log": { "type": "string" },
                    "n": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "required": ["log"],
                "additionalProperties": false
            }),
            output_schema: object_output(
                &["total", "events"],
                json!({
                    "total": { "type": "integer", "minimum": 0 },
                    "events": { "type": "array", "items": { "type": "object" } }
                }),
            ),
            read_only: true,
            required_capabilities: &["fs.read"],
            side_effects: &[],
        },
        ToolContract {
            name: "wiretap_summarize",
            description: "Summarize request counts, latency quantiles, and status classes.",
            input_schema: json!({
                "type": "object",
                "properties": { "log": { "type": "string" } },
                "required": ["log"],
                "additionalProperties": false
            }),
            output_schema: object_output(
                &["paths", "events"],
                json!({
                    "paths": { "type": "object" },
                    "events": { "type": "integer", "minimum": 0 }
                }),
            ),
            read_only: true,
            required_capabilities: &["fs.read"],
            side_effects: &[],
        },
        ToolContract {
            name: "wiretap_compare",
            description: "Replay request JSONL at two servers and compare every response.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "a": { "type": "string", "format": "uri" },
                    "b": { "type": "string", "format": "uri" },
                    "requests": { "type": "string" }
                },
                "required": ["a", "b", "requests"],
                "additionalProperties": false
            }),
            output_schema: object_output(
                &["matched", "diverged", "errors", "verdicts"],
                json!({
                    "matched": { "type": "integer", "minimum": 0 },
                    "diverged": { "type": "integer", "minimum": 0 },
                    "errors": { "type": "integer", "minimum": 0 },
                    "verdicts": { "type": "array", "items": { "type": "object" } }
                }),
            ),
            read_only: false,
            required_capabilities: &["fs.read", "net.http"],
            side_effects: &["net.http"],
        },
        ToolContract {
            name: "wiretap_start_server",
            description: "Start a Genesis or opencode server under test.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "backend": { "type": "string", "enum": ["genesis", "opencode"] },
                    "port": { "type": "integer", "minimum": 0, "maximum": 65535 },
                    "directory": { "type": "string" },
                    "db": { "type": "string" }
                },
                "additionalProperties": false
            }),
            output_schema: object_output(
                &["url", "pid", "backend"],
                json!({
                    "url": { "type": "string", "format": "uri" },
                    "pid": { "type": "integer", "minimum": 1 },
                    "backend": { "type": "string" }
                }),
            ),
            read_only: false,
            required_capabilities: &["exec", "process.manage"],
            side_effects: &["exec", "process.manage"],
        },
        ToolContract {
            name: "wiretap_stop_server",
            description: "Stop a server owned by this service process.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "format": "uri" }
                },
                "required": ["url"],
                "additionalProperties": false
            }),
            output_schema: object_output(
                &["stopped"],
                json!({ "stopped": { "type": "string", "format": "uri" } }),
            ),
            read_only: false,
            required_capabilities: &["process.manage"],
            side_effects: &["process.manage"],
        },
        ToolContract {
            name: "wiretap_versions",
            description: "Return Wiretap and supported backend version information.",
            input_schema: json!({ "type": "object", "additionalProperties": false }),
            output_schema: object_output(
                &["genesis-wiretap", "genesis-serve", "opencode"],
                json!({
                    "genesis-wiretap": { "type": "string" },
                    "genesis-serve": { "type": ["object", "null"] },
                    "opencode": { "type": ["string", "null"] }
                }),
            ),
            read_only: true,
            required_capabilities: &["exec", "fs.read"],
            side_effects: &[],
        },
        ToolContract {
            name: "wiretap_doctor",
            description: "Run bounded, read-only diagnostics for Wiretap's manifest, runtime, security, listeners, dependencies, and Genesis OSM readiness.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "manifest_path": { "type": "string", "maxLength": 4096, "default": "genesis.toml" },
                    "host": { "type": "string", "maxLength": 64, "default": "127.0.0.1" },
                    "listen": { "type": "integer", "minimum": 0, "maximum": 65535, "default": 0 },
                    "tls_cert": { "type": "string", "maxLength": 4096 },
                    "tls_key": { "type": "string", "maxLength": 4096 },
                    "osm_path": { "type": "string", "maxLength": 4096 },
                    "project_path": { "type": "string", "maxLength": 4096 }
                },
                "additionalProperties": false
            }),
            output_schema: doctor_output(),
            read_only: true,
            required_capabilities: &["exec", "fs.read", "net.listen", "secrets.handle"],
            side_effects: &[],
        },
        ToolContract {
            name: "wiretap_sanitize_capture",
            description: "Derive a bounded deterministic sanitized capture and integrity receipt without modifying the raw source.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "capture": { "type": "string", "minLength": 1, "maxLength": 4096 },
                    "output": { "type": "string", "minLength": 1, "maxLength": 4096 },
                    "receipt": { "type": "string", "minLength": 1, "maxLength": 4096 },
                    "policy": { "type": "string", "minLength": 1, "maxLength": 4096 }
                },
                "required": ["capture", "output"],
                "additionalProperties": false
            }),
            output_schema: sanitize_output(),
            read_only: false,
            required_capabilities: &["fs.read", "fs.write", "secrets.handle"],
            side_effects: &["fs.write"],
        },
        ToolContract {
            name: "wiretap_run_script",
            description: "Run a stateful scored test script and optionally persist the report as JSON or OSM.",
            input_schema: test_run_schema("script"),
            output_schema: test_report_output(false),
            read_only: false,
            required_capabilities: &["fs.read", "fs.write", "net.http", "exec"],
            side_effects: &["exec", "fs.write", "net.http"],
        },
        ToolContract {
            name: "wiretap_replay_capture",
            description: "Replay a saved WireEvent capture and compare responses with the captured baseline.",
            input_schema: test_run_schema("capture"),
            output_schema: test_report_output(true),
            read_only: false,
            required_capabilities: &["fs.read", "fs.write", "net.http", "exec"],
            side_effects: &["exec", "fs.write", "net.http"],
        },
        ToolContract {
            name: "wiretap_plugin_inspect",
            description: "Launch a protocol plugin executable (absolute path, no shell), negotiate the v1 contract, and return its descriptor and policy record.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "executable": { "type": "string" },
                    "arguments": { "type": "array", "items": { "type": "string" } },
                    "timeout_ms": { "type": "integer", "minimum": 1 }
                },
                "required": ["executable"],
                "additionalProperties": false
            }),
            output_schema: plugin_inspect_output(),
            read_only: false,
            required_capabilities: &["exec", "process.manage"],
            side_effects: &["exec", "process.manage"],
        },
        ToolContract {
            name: "wiretap_plugin_run",
            description: "Stream frames from a saved capture through a protocol plugin and return bounded observations, diagnostics, receipt, and policy decisions. The capture is read-only and always retained.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "executable": { "type": "string" },
                    "arguments": { "type": "array", "items": { "type": "string" } },
                    "capture": { "type": "string" },
                    "frames": { "type": "integer", "minimum": 1 },
                    "timeout_ms": { "type": "integer", "minimum": 1 }
                },
                "required": ["executable", "capture"],
                "additionalProperties": false
            }),
            output_schema: plugin_run_output(),
            read_only: false,
            required_capabilities: &["exec", "fs.read", "process.manage"],
            side_effects: &["exec", "process.manage"],
        },
    ]
}

fn doctor_output() -> Value {
    let status = json!({
        "type": "string",
        "enum": ["pass", "warning", "fail", "skipped"]
    });
    object_output(
        &[
            "schema", "service", "version", "status", "summary", "checks",
        ],
        json!({
            "schema": { "type": "string", "const": DOCTOR_SCHEMA },
            "service": { "type": "string", "const": SERVICE_ID },
            "version": { "type": "string" },
            "status": { "type": "string", "enum": ["pass", "warning", "fail"] },
            "summary": {
                "type": "object",
                "required": ["total", "passed", "warnings", "failed", "skipped", "required_failed"],
                "properties": {
                    "total": { "type": "integer", "minimum": 0, "maximum": 32 },
                    "passed": { "type": "integer", "minimum": 0, "maximum": 32 },
                    "warnings": { "type": "integer", "minimum": 0, "maximum": 32 },
                    "failed": { "type": "integer", "minimum": 0, "maximum": 32 },
                    "skipped": { "type": "integer", "minimum": 0, "maximum": 32 },
                    "required_failed": { "type": "integer", "minimum": 0, "maximum": 32 }
                },
                "additionalProperties": false
            },
            "checks": {
                "type": "array",
                "maxItems": 32,
                "items": {
                    "type": "object",
                    "required": ["id", "category", "required", "status", "message", "evidence", "remediation"],
                    "properties": {
                        "id": { "type": "string", "maxLength": 128 },
                        "category": { "type": "string", "maxLength": 64 },
                        "required": { "type": "boolean" },
                        "status": status,
                        "message": { "type": "string", "maxLength": 512 },
                        "evidence": {
                            "type": "array",
                            "maxItems": 16,
                            "items": { "type": "string", "maxLength": 512 }
                        },
                        "remediation": { "type": ["string", "null"], "maxLength": 512 }
                    },
                    "additionalProperties": false
                }
            }
        }),
    )
}

fn sanitize_output() -> Value {
    let digest = json!({
        "type": "object",
        "required": ["bytes", "blake3", "sha256"],
        "properties": {
            "bytes": { "type": "integer", "minimum": 0, "maximum": 134217728 },
            "blake3": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
            "sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" }
        },
        "additionalProperties": false
    });
    object_output(
        &["output", "receipt_path", "receipt"],
        json!({
            "output": { "type": "string", "maxLength": 4096 },
            "receipt_path": { "type": "string", "maxLength": 4096 },
            "receipt": {
                "type": "object",
                "required": ["schema", "receipt_id", "sanitizer_version", "capture_format", "placeholder_scheme", "policy", "source", "output", "events", "redactions", "assurance"],
                "properties": {
                    "schema": { "type": "string", "const": SANITIZE_RECEIPT_SCHEMA },
                    "receipt_id": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
                    "sanitizer_version": { "type": "string", "maxLength": 64 },
                    "capture_format": { "type": "string", "enum": ["wire_event_v1", "lossless_v1"] },
                    "placeholder_scheme": { "type": "string", "const": PLACEHOLDER_SCHEME },
                    "policy": {
                        "type": "object",
                        "required": ["schema", "id", "revision"],
                        "properties": {
                            "schema": { "type": "string", "const": SANITIZE_POLICY_SCHEMA },
                            "id": { "type": "string", "maxLength": 64 },
                            "revision": { "type": "string", "maxLength": 64 }
                        },
                        "additionalProperties": false
                    },
                    "source": {
                        "type": "object",
                        "required": ["bytes", "blake3", "sha256", "reverified_unchanged"],
                        "properties": {
                            "bytes": { "type": "integer", "minimum": 0, "maximum": 134217728 },
                            "blake3": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
                            "sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
                            "reverified_unchanged": { "type": "boolean", "const": true }
                        },
                        "additionalProperties": false
                    },
                    "output": digest,
                    "events": {
                        "type": "object",
                        "required": ["read", "written", "truncated_bodies", "failed_exchanges"],
                        "properties": {
                            "read": { "type": "integer", "minimum": 1, "maximum": 1000000 },
                            "written": { "type": "integer", "minimum": 1, "maximum": 1000000 },
                            "truncated_bodies": { "type": "integer", "minimum": 0, "maximum": 1000000 },
                            "failed_exchanges": { "type": "integer", "minimum": 0, "maximum": 1000000 }
                        },
                        "additionalProperties": false
                    },
                    "redactions": {
                        "type": "object",
                        "required": ["total", "by_rule"],
                        "properties": {
                            "total": { "type": "integer", "minimum": 0 },
                            "by_rule": { "type": "array", "maxItems": SANITIZE_MAX_RULE_COUNTS, "items": {
                                "type": "object",
                                "required": ["id", "kind", "count"],
                                "properties": {
                                    "id": { "type": "string", "maxLength": 96 },
                                    "kind": { "type": "string", "enum": ["credential_header", "cookie", "json_field", "query_parameter", "literal"] },
                                    "count": { "type": "integer", "minimum": 0 }
                                },
                                "additionalProperties": false
                            } }
                        },
                        "additionalProperties": false
                    },
                    "assurance": {
                        "type": "object",
                        "required": ["scope", "signature"],
                        "properties": {
                            "scope": { "type": "string", "const": "recognized_and_configured_secret_classes" },
                            "signature": { "type": "string", "const": "none" }
                        },
                        "additionalProperties": false
                    }
                },
                "additionalProperties": false
            }
        }),
    )
}

fn plugin_inspect_output() -> Value {
    object_output(
        &[
            "schema", "plugin", "limits", "policy", "stderr", "exit", "outcome", "failure",
        ],
        json!({
            "schema": { "type": "string" },
            "plugin": { "type": ["object", "null"] },
            "limits": { "type": "object" },
            "policy": { "type": "array", "items": { "type": "string" } },
            "stderr": { "type": "array", "items": { "type": "string" } },
            "exit": { "type": "object" },
            "outcome": { "type": "string", "enum": ["complete", "failed"] },
            "failure": { "type": ["string", "null"] }
        }),
    )
}

fn plugin_run_output() -> Value {
    object_output(
        &[
            "schema",
            "plugin",
            "source_capture",
            "frames_sent",
            "frames_skipped",
            "observations",
            "diagnostics",
            "receipt",
            "policy",
            "stderr",
            "exit",
            "outcome",
            "failure",
        ],
        json!({
            "schema": { "type": "string" },
            "plugin": { "type": ["object", "null"] },
            "source_capture": { "type": "string" },
            "frames_sent": { "type": "integer", "minimum": 0 },
            "frames_skipped": { "type": "integer", "minimum": 0 },
            "observations": { "type": "array", "items": { "type": "object" } },
            "diagnostics": { "type": "array", "items": { "type": "object" } },
            "receipt": { "type": ["object", "null"] },
            "policy": { "type": "array", "items": { "type": "string" } },
            "stderr": { "type": "array", "items": { "type": "string" } },
            "exit": { "type": "object" },
            "outcome": { "type": "string", "enum": ["complete", "failed"] },
            "failure": { "type": ["string", "null"] }
        }),
    )
}

pub fn required_capabilities(tool_name: &str) -> Option<&'static [&'static str]> {
    tool_contracts()
        .into_iter()
        .find(|contract| contract.name == tool_name)
        .map(|contract| contract.required_capabilities)
}

fn test_run_schema(input_name: &str) -> Value {
    #[cfg(not(feature = "internal-fleet"))]
    {
        json!({
            "type": "object",
            "properties": {
                "target": { "type": "string", "format": "uri" },
                input_name: { "type": "string" },
                "format": { "type": "string", "enum": ["json", "jsonl"], "default": "json" },
                "output": { "type": "string" }
            },
            "required": ["target", input_name],
            "additionalProperties": false
        })
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn every_input_schema_is_enforceable() -> TestResult {
        for tool in tool_contracts() {
            let properties = tool.input_schema.get("properties");
            let mut arguments = serde_json::Map::new();
            for (name, rule) in properties.and_then(Value::as_object).into_iter().flatten() {
                let value = match rule["type"].as_str() {
                    Some("integer") => rule.get("minimum").cloned().unwrap_or(json!(1)),
                    Some("array") => json!(["x"]),
                    _ if rule.get("enum").is_some() => rule["enum"][0].clone(),
                    _ if rule.get("format").is_some() => json!("http://127.0.0.1:1"),
                    _ => json!("x"),
                };
                arguments.insert(name.clone(), value);
            }
            let check = |value: Value| check_arguments(tool.name, &value).ok_or("missing tool");
            assert_eq!(check(json!(arguments))?, Ok(()), "{}", tool.name);
            assert_eq!(tool.input_schema["additionalProperties"], false);
            arguments.insert("undeclared".to_string(), json!(1));
            assert!(check(json!(arguments))?.is_err(), "{}", tool.name);
            for required in tool.input_schema["required"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let mut partial = arguments.clone();
                partial.remove("undeclared");
                partial.remove(required.as_str().ok_or("required name")?);
                assert!(check(json!(partial))?.is_err(), "{} {required}", tool.name);
            }
        }
        assert!(check_arguments("missing", &json!({})).is_none());
        Ok(())
    }

    #[cfg(not(feature = "internal-fleet"))]
    #[test]
    fn internal_fleet_tools_are_excluded_when_disabled() {
        let contracts = tool_contracts();
        assert_eq!(contracts.len(), 15);
        assert!(!contracts.iter().any(|tool| tool.name.ends_with("_convert")));
    }







}
