//! Plugin observations, facets, provenance references, and sensitive-field guards.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::identifiers::{ProtocolId, TimestampMs};
use super::messages::{Completeness, Direction, Redaction, Severity};
use super::{
    ContractError, MAX_FREEFORM_TEXT_BYTES, MAX_SHORT_TEXT_BYTES, bounded_text, json_safe_u64,
    nonempty_option,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub id: String,
    pub observed_at_ms: TimestampMs,
    pub protocol: ProtocolId,
    pub kind: String,
    pub summary: String,
    pub severity: Severity,
    pub direction: Direction,
    #[serde(default)]
    pub correlation: Correlation,
    #[serde(default)]
    pub participants: Vec<Participant>,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
    #[serde(default)]
    pub facets: Vec<Facet>,
    pub evidence: EvidenceRef,
}

impl Observation {
    pub fn validate(&self) -> Result<(), ContractError> {
        for (field, value) in [
            ("observation id", self.id.as_str()),
            ("observation kind", self.kind.as_str()),
            ("observation summary", self.summary.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(ContractError::InvalidField {
                    field,
                    reason: "must not be empty",
                });
            }
        }
        bounded_text("observation id", &self.id, MAX_SHORT_TEXT_BYTES)?;
        bounded_text("observation kind", &self.kind, MAX_SHORT_TEXT_BYTES)?;
        bounded_text(
            "observation summary",
            &self.summary,
            MAX_FREEFORM_TEXT_BYTES,
        )?;
        for key in self.attributes.keys() {
            bounded_text("observation attribute key", key, MAX_SHORT_TEXT_BYTES)?;
        }
        self.correlation.validate()?;
        for participant in &self.participants {
            participant.validate()?;
        }
        for facet in &self.facets {
            facet.validate()?;
        }
        self.evidence.validate()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Correlation {
    pub request_id: Option<String>,
    pub message_id: Option<String>,
    pub parent_id: Option<String>,
    pub conversation_id: Option<String>,
    pub task_id: Option<String>,
    pub trace_id: Option<String>,
}

impl Correlation {
    pub fn validate(&self) -> Result<(), ContractError> {
        for (field, value) in [
            ("correlation request_id", &self.request_id),
            ("correlation message_id", &self.message_id),
            ("correlation parent_id", &self.parent_id),
            ("correlation conversation_id", &self.conversation_id),
            ("correlation task_id", &self.task_id),
            ("correlation trace_id", &self.trace_id),
        ] {
            nonempty_option(field, value.as_deref())?;
            if let Some(value) = value {
                bounded_text(field, value, MAX_SHORT_TEXT_BYTES)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Participant {
    pub id: String,
    pub role: String,
    pub identity: IdentityConfidence,
}

impl Participant {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.id.is_empty() || self.role.is_empty() {
            return Err(ContractError::InvalidField {
                field: "participant",
                reason: "id and role must not be empty",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum IdentityConfidence {
    Verified,
    Claimed,
    Inferred,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub source: String,
    pub source_schema: String,
    pub source_id: Option<String>,
    pub sequence: Option<u64>,
    pub captured_at_ms: TimestampMs,
    pub completeness: Completeness,
    pub redaction: Redaction,
    pub hash_blake3: Option<String>,
}

impl EvidenceRef {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.source.is_empty() || self.source_schema.is_empty() {
            return Err(ContractError::InvalidField {
                field: "evidence provenance",
                reason: "source and source_schema must not be empty",
            });
        }
        if let Some(sequence) = self.sequence {
            json_safe_u64("evidence sequence", sequence)?;
        }
        if let Some(hash) = &self.hash_blake3
            && (hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(ContractError::InvalidField {
                field: "evidence hash_blake3",
                reason: "must be a 64-character hexadecimal digest",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FacetKind {
    Metric,
    Conversation,
    Topology,
    Task,
    Failure,
}

/// Data-only hints consumed by Wiretap's trusted renderer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Facet {
    Metric {
        name: String,
        value: f64,
        unit: Option<String>,
    },
    Conversation {
        phase: String,
        state: String,
    },
    Topology {
        node_id: String,
        role: String,
        state: String,
        peer_id: Option<String>,
        mediated_by: Option<String>,
    },
    Task {
        task_id: String,
        state: String,
        repository: Option<String>,
        lane: Option<String>,
    },
    Failure {
        code: String,
        retryable: bool,
        cause: Option<String>,
    },
}

impl Facet {
    pub fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::Metric { name, value, .. } => {
                validate_nonempty(&[("metric name", name)])?;
                if value.is_finite() {
                    Ok(())
                } else {
                    Err(ContractError::InvalidField {
                        field: "metric value",
                        reason: "must be finite",
                    })
                }
            }
            Self::Conversation { phase, state } => {
                validate_nonempty(&[("conversation phase", phase), ("conversation state", state)])
            }
            Self::Topology {
                node_id,
                role,
                state,
                ..
            } => validate_nonempty(&[
                ("topology node_id", node_id),
                ("topology role", role),
                ("topology state", state),
            ]),
            Self::Task { task_id, state, .. } => {
                validate_nonempty(&[("task id", task_id), ("task state", state)])
            }
            Self::Failure { code, .. } => validate_nonempty(&[("failure code", code)]),
        }
    }
}

fn validate_nonempty(fields: &[(&'static str, &str)]) -> Result<(), ContractError> {
    if let Some((field, _)) = fields.iter().find(|(_, value)| value.is_empty()) {
        Err(ContractError::InvalidField {
            field,
            reason: "must not be empty",
        })
    } else {
        Ok(())
    }
}

/// Reject C0/C1 control characters (and DEL) in every string of a plugin
/// message, keys included, so an untrusted plugin cannot smuggle ANSI/OSC
/// escape sequences into the trusted console/TUI renderer. Ordinary text
/// whitespace (`\n`, `\r`, `\t`) stays legal for captured multi-line bodies.
fn contains_forbidden_control(text: &str) -> bool {
    text.chars()
        .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
}

pub(super) fn control_character_path(value: &Value, path: String) -> Option<String> {
    match value {
        Value::String(text) => contains_forbidden_control(text).then_some(path),
        Value::Object(object) => object.iter().find_map(|(key, value)| {
            let child = format!("{path}.{key}");
            if contains_forbidden_control(key) {
                Some(child)
            } else {
                control_character_path(value, child)
            }
        }),
        Value::Array(values) => values
            .iter()
            .enumerate()
            .find_map(|(index, value)| control_character_path(value, format!("{path}[{index}]"))),
        _ => None,
    }
}

pub(super) fn sensitive_field_path(value: &Value, path: String) -> Option<String> {
    match value {
        Value::Object(object) => object.iter().find_map(|(key, value)| {
            let child = format!("{path}.{key}");
            if is_sensitive_key(key) {
                Some(child)
            } else if normalize_key(key).contains("header") {
                sensitive_header_path(value, child)
            } else {
                sensitive_field_path(value, child)
            }
        }),
        Value::Array(values) => values
            .iter()
            .enumerate()
            .find_map(|(index, value)| sensitive_field_path(value, format!("{path}[{index}]"))),
        _ => None,
    }
}

fn is_sensitive_key(key: &str) -> bool {
    if crate::log::is_sensitive_header(key) {
        return true;
    }
    let normalized = normalize_key(key);
    matches!(
        normalized.as_str(),
        "authorization"
            | "cookie"
            | "setcookie"
            | "password"
            | "passwd"
            | "secret"
            | "apikey"
            | "accesstoken"
            | "refreshtoken"
            | "bearertoken"
            | "controltoken"
            | "xgenesislease"
            | "privatekey"
            | "credential"
            | "credentials"
    ) || normalized.ends_with("password")
        || normalized.ends_with("passwd")
        || normalized.ends_with("secret")
        || normalized.ends_with("apikey")
        || normalized.ends_with("accesstoken")
        || normalized.ends_with("refreshtoken")
        || normalized.ends_with("bearertoken")
        || normalized.ends_with("controltoken")
        || normalized.ends_with("authtoken")
        || normalized.ends_with("sessiontoken")
        || normalized.ends_with("authorization")
        || normalized.ends_with("privatekey")
        || normalized.ends_with("credential")
        || normalized.ends_with("credentials")
        || normalized.ends_with("sessioncookie")
}

fn sensitive_header_path(value: &Value, path: String) -> Option<String> {
    match value {
        Value::String(name) if is_sensitive_key(name) => Some(path),
        Value::Object(object) => object.iter().find_map(|(key, value)| {
            let child = format!("{path}.{key}");
            if is_sensitive_key(key) {
                Some(child)
            } else {
                sensitive_header_path(value, child)
            }
        }),
        Value::Array(values) => values
            .iter()
            .enumerate()
            .find_map(|(index, value)| sensitive_header_path(value, format!("{path}[{index}]"))),
        _ => None,
    }
}

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}
