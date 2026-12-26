//! Host-to-plugin and plugin-to-host message envelopes, descriptors, and frames.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::identifiers::{PluginId, PluginVersion, ProtocolId, TimestampMs};
use super::observations::{FacetKind, Observation};
use super::{
    ContractError, MAX_FREEFORM_TEXT_BYTES, MAX_OBSERVATIONS_PER_FRAME, MAX_PLUGIN_LINE_BYTES,
    MAX_SHORT_TEXT_BYTES, PLUGIN_SCHEMA_V1, bounded_text, json_safe_u64, nonempty_option,
};

/// Host-to-plugin JSONL messages.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum HostMessage {
    Hello {
        schema: String,
        host: HostDescriptor,
    },
    Frame {
        schema: String,
        frame: CaptureFrame,
    },
    Flush {
        schema: String,
        request_id: String,
    },
    Shutdown {
        schema: String,
        reason: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum HostMessageWire {
    Hello {
        schema: String,
        host: HostDescriptor,
    },
    Frame {
        schema: String,
        frame: CaptureFrame,
    },
    Flush {
        schema: String,
        request_id: String,
    },
    Shutdown {
        schema: String,
        reason: String,
    },
}

impl From<HostMessageWire> for HostMessage {
    fn from(message: HostMessageWire) -> Self {
        match message {
            HostMessageWire::Hello { schema, host } => Self::Hello { schema, host },
            HostMessageWire::Frame { schema, frame } => Self::Frame { schema, frame },
            HostMessageWire::Flush { schema, request_id } => Self::Flush { schema, request_id },
            HostMessageWire::Shutdown { schema, reason } => Self::Shutdown { schema, reason },
        }
    }
}

impl HostMessage {
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_schema(self.schema())?;
        match self {
            Self::Hello { host, .. } => host.validate(),
            Self::Frame { frame, .. } => frame.validate(),
            Self::Flush { request_id, .. } if request_id.is_empty() => {
                Err(ContractError::InvalidField {
                    field: "request_id",
                    reason: "must not be empty",
                })
            }
            Self::Shutdown { reason, .. } if reason.is_empty() => {
                Err(ContractError::InvalidField {
                    field: "shutdown reason",
                    reason: "must not be empty",
                })
            }
            Self::Flush { .. } | Self::Shutdown { .. } => Ok(()),
        }
    }

    fn schema(&self) -> &str {
        match self {
            Self::Hello { schema, .. }
            | Self::Frame { schema, .. }
            | Self::Flush { schema, .. }
            | Self::Shutdown { schema, .. } => schema,
        }
    }
}

/// Plugin-to-host JSONL messages.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum PluginMessage {
    Ready {
        schema: String,
        plugin: PluginDescriptor,
    },
    Observations {
        schema: String,
        frame_id: String,
        observations: Vec<Observation>,
    },
    Diagnostic {
        schema: String,
        diagnostic: Diagnostic,
    },
    Flushed {
        schema: String,
        request_id: String,
    },
    Stopped {
        schema: String,
        receipt: LifecycleReceipt,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum PluginMessageWire {
    Ready {
        schema: String,
        plugin: PluginDescriptor,
    },
    Observations {
        schema: String,
        frame_id: String,
        observations: Vec<Observation>,
    },
    Diagnostic {
        schema: String,
        diagnostic: Diagnostic,
    },
    Flushed {
        schema: String,
        request_id: String,
    },
    Stopped {
        schema: String,
        receipt: LifecycleReceipt,
    },
}

impl From<PluginMessageWire> for PluginMessage {
    fn from(message: PluginMessageWire) -> Self {
        match message {
            PluginMessageWire::Ready { schema, plugin } => Self::Ready { schema, plugin },
            PluginMessageWire::Observations {
                schema,
                frame_id,
                observations,
            } => Self::Observations {
                schema,
                frame_id,
                observations,
            },
            PluginMessageWire::Diagnostic { schema, diagnostic } => {
                Self::Diagnostic { schema, diagnostic }
            }
            PluginMessageWire::Flushed { schema, request_id } => {
                Self::Flushed { schema, request_id }
            }
            PluginMessageWire::Stopped { schema, receipt } => Self::Stopped { schema, receipt },
        }
    }
}

impl PluginMessage {
    pub fn validate(&self) -> Result<(), ContractError> {
        self.validate_with_limits(&PluginLimits::default())
    }

    pub fn validate_with_limits(&self, limits: &PluginLimits) -> Result<(), ContractError> {
        limits.validate()?;
        validate_schema(self.schema())?;
        match self {
            Self::Ready { plugin, .. } => plugin.validate(),
            Self::Observations {
                frame_id,
                observations,
                ..
            } => {
                if frame_id.is_empty() {
                    return Err(ContractError::InvalidField {
                        field: "frame_id",
                        reason: "must not be empty",
                    });
                }
                if observations.len() > limits.max_observations_per_frame {
                    return Err(ContractError::TooManyObservations {
                        actual: observations.len(),
                        maximum: limits.max_observations_per_frame,
                    });
                }
                let mut ids = BTreeSet::new();
                for observation in observations {
                    observation.validate()?;
                    if !ids.insert(observation.id.as_str()) {
                        return Err(ContractError::InvalidField {
                            field: "observation id",
                            reason: "must be unique within a frame response",
                        });
                    }
                }
                Ok(())
            }
            Self::Diagnostic { diagnostic, .. } => diagnostic.validate(),
            Self::Flushed { request_id, .. } if request_id.is_empty() => {
                Err(ContractError::InvalidField {
                    field: "request_id",
                    reason: "must not be empty",
                })
            }
            Self::Stopped { receipt, .. } => receipt.validate(),
            Self::Flushed { .. } => Ok(()),
        }
    }

    fn schema(&self) -> &str {
        match self {
            Self::Ready { schema, .. }
            | Self::Observations { schema, .. }
            | Self::Diagnostic { schema, .. }
            | Self::Flushed { schema, .. }
            | Self::Stopped { schema, .. } => schema,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDescriptor {
    pub name: String,
    pub version: String,
    pub supported_schemas: Vec<String>,
    pub limits: PluginLimits,
}

impl Default for HostDescriptor {
    fn default() -> Self {
        Self {
            name: "genesis-wiretap".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            supported_schemas: vec![PLUGIN_SCHEMA_V1.to_string()],
            limits: PluginLimits::default(),
        }
    }
}

impl HostDescriptor {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.name.is_empty() || self.version.is_empty() {
            return Err(ContractError::InvalidField {
                field: "host descriptor",
                reason: "name and version must not be empty",
            });
        }
        if !self
            .supported_schemas
            .iter()
            .any(|schema| schema == PLUGIN_SCHEMA_V1)
        {
            return Err(ContractError::InvalidField {
                field: "supported_schemas",
                reason: "must include the v1 schema used by the hello envelope",
            });
        }
        self.limits.validate()
    }
}

/// Negotiated limits. Runtime values may be stricter than the v1 hard caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginLimits {
    pub max_line_bytes: usize,
    pub max_observations_per_frame: usize,
}

impl PluginLimits {
    pub fn new(
        max_line_bytes: usize,
        max_observations_per_frame: usize,
    ) -> Result<Self, ContractError> {
        let limits = Self {
            max_line_bytes,
            max_observations_per_frame,
        };
        limits.validate()?;
        Ok(limits)
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        if self.max_line_bytes == 0 || self.max_line_bytes > MAX_PLUGIN_LINE_BYTES {
            return Err(ContractError::InvalidField {
                field: "max_line_bytes",
                reason: "must be positive and no greater than the v1 hard cap",
            });
        }
        if self.max_observations_per_frame == 0
            || self.max_observations_per_frame > MAX_OBSERVATIONS_PER_FRAME
        {
            return Err(ContractError::InvalidField {
                field: "max_observations_per_frame",
                reason: "must be positive and no greater than the v1 hard cap",
            });
        }
        Ok(())
    }
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: MAX_PLUGIN_LINE_BYTES,
            max_observations_per_frame: MAX_OBSERVATIONS_PER_FRAME,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDescriptor {
    pub id: PluginId,
    pub name: String,
    pub version: PluginVersion,
    pub protocols: Vec<ProtocolDescriptor>,
    #[serde(default)]
    pub capabilities: PluginCapabilities,
}

impl PluginDescriptor {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(ContractError::InvalidField {
                field: "plugin name",
                reason: "must be 1-128 characters",
            });
        }
        if self.protocols.is_empty() {
            return Err(ContractError::InvalidField {
                field: "protocols",
                reason: "must contain at least one protocol",
            });
        }
        let mut protocol_ids = BTreeSet::new();
        for protocol in &self.protocols {
            protocol.validate()?;
            if !protocol_ids.insert(protocol.id.as_str()) {
                return Err(ContractError::InvalidField {
                    field: "protocols",
                    reason: "protocol identifiers must be unique",
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolDescriptor {
    pub id: ProtocolId,
    pub name: String,
    #[serde(default)]
    pub source_schemas: Vec<String>,
}

impl ProtocolDescriptor {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(ContractError::InvalidField {
                field: "protocol name",
                reason: "must be 1-128 characters",
            });
        }
        if self.source_schemas.iter().any(|schema| schema.is_empty()) {
            return Err(ContractError::InvalidField {
                field: "source_schemas",
                reason: "schema identifiers must not be empty",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCapabilities {
    #[serde(default)]
    pub streaming: bool,
    #[serde(default)]
    pub flush: bool,
    #[serde(default)]
    pub facets: Vec<FacetKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Direction {
    ClientToServer,
    ServerToClient,
    CoordinatorToWorker,
    WorkerToCoordinator,
    Internal,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureFrame {
    pub id: String,
    pub observed_at_ms: TimestampMs,
    pub source: String,
    pub direction: Direction,
    pub transport: String,
    pub content: CapturedContent,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
}

impl CaptureFrame {
    pub fn validate(&self) -> Result<(), ContractError> {
        for (field, value) in [
            ("frame id", self.id.as_str()),
            ("source", self.source.as_str()),
            ("transport", self.transport.as_str()),
        ] {
            if value.is_empty() {
                return Err(ContractError::InvalidField {
                    field,
                    reason: "must not be empty",
                });
            }
        }
        self.content.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedContent {
    pub encoding: ContentEncoding,
    pub size_bytes: u64,
    pub hash_blake3: String,
    pub redaction: Redaction,
    pub truncated: bool,
    pub data: Option<String>,
}

impl CapturedContent {
    pub fn validate(&self) -> Result<(), ContractError> {
        json_safe_u64("content size_bytes", self.size_bytes)?;
        if self.hash_blake3.len() != 64
            || !self
                .hash_blake3
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(ContractError::InvalidField {
                field: "hash_blake3",
                reason: "must be a 64-character hexadecimal digest",
            });
        }
        if matches!(
            self.encoding,
            ContentEncoding::HashOnly | ContentEncoding::Redacted
        ) && self.data.is_some()
        {
            return Err(ContractError::InvalidField {
                field: "content data",
                reason: "hash-only and redacted content must not include data",
            });
        }
        if matches!(self.redaction, Redaction::Full) && self.data.is_some() {
            return Err(ContractError::InvalidField {
                field: "content data",
                reason: "fully redacted content must not include data",
            });
        }
        if matches!(self.encoding, ContentEncoding::Redacted)
            && !matches!(self.redaction, Redaction::Full)
        {
            return Err(ContractError::InvalidField {
                field: "content redaction",
                reason: "redacted encoding requires full redaction",
            });
        }
        if let Some(data) = &self.data {
            match self.encoding {
                ContentEncoding::Json => {
                    serde_json::from_str::<Value>(data).map_err(ContractError::Json)?;
                }
                ContentEncoding::Base64 => {
                    if base64::engine::general_purpose::STANDARD
                        .decode(data)
                        .is_err()
                    {
                        return Err(ContractError::InvalidField {
                            field: "content data",
                            reason: "must be canonical base64 for base64 encoding",
                        });
                    }
                }
                ContentEncoding::Utf8 | ContentEncoding::HashOnly | ContentEncoding::Redacted => {}
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ContentEncoding {
    Utf8,
    Json,
    Base64,
    HashOnly,
    Redacted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Redaction {
    None,
    Partial,
    Full,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Completeness {
    Complete,
    Partial,
    Gap,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Severity {
    Debug,
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: String,
    pub message: String,
    pub frame_id: Option<String>,
    pub retryable: bool,
}

impl Diagnostic {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.code.is_empty() || self.message.is_empty() {
            return Err(ContractError::InvalidField {
                field: "diagnostic",
                reason: "code and message must not be empty",
            });
        }
        bounded_text("diagnostic code", &self.code, MAX_SHORT_TEXT_BYTES)?;
        bounded_text("diagnostic message", &self.message, MAX_FREEFORM_TEXT_BYTES)?;
        nonempty_option("diagnostic frame_id", self.frame_id.as_deref())?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LifecycleState {
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleReceipt {
    pub state: LifecycleState,
    pub processed_frames: u64,
    pub emitted_observations: u64,
    pub diagnostics: u64,
    pub reason: Option<String>,
}

impl LifecycleReceipt {
    pub fn validate(&self) -> Result<(), ContractError> {
        if matches!(self.state, LifecycleState::Failed)
            && self.reason.as_deref().unwrap_or("").is_empty()
        {
            return Err(ContractError::InvalidField {
                field: "lifecycle reason",
                reason: "failed receipts require a reason",
            });
        }
        json_safe_u64("lifecycle processed_frames", self.processed_frames)?;
        json_safe_u64("lifecycle emitted_observations", self.emitted_observations)?;
        json_safe_u64("lifecycle diagnostics", self.diagnostics)?;
        if let Some(reason) = &self.reason {
            bounded_text("lifecycle reason", reason, MAX_FREEFORM_TEXT_BYTES)?;
        }
        Ok(())
    }
}

fn validate_schema(schema: &str) -> Result<(), ContractError> {
    if schema == PLUGIN_SCHEMA_V1 {
        Ok(())
    } else {
        Err(ContractError::UnsupportedSchema {
            actual: schema.to_string(),
        })
    }
}
