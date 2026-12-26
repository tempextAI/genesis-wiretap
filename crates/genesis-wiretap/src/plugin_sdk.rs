//! Stable, protocol-neutral contracts for out-of-process Wiretap plugins.
//!
//! Plugins exchange one bounded JSON object per line. This module is the SDK
//! boundary: plugins should not depend on Wiretap's internal capture types.

mod codec;
mod identifiers;
mod messages;
mod observations;
#[cfg(test)]
mod tests;

use std::error::Error;
use std::fmt;

pub use codec::{
    decode_host_message, decode_host_message_with_limits, decode_plugin_message,
    decode_plugin_message_with_limits, encode_host_message, encode_host_message_with_limits,
    encode_plugin_message, encode_plugin_message_with_limits,
};
pub use identifiers::{PluginId, PluginVersion, ProtocolId, TimestampMs};
pub use messages::{
    CaptureFrame, CapturedContent, Completeness, ContentEncoding, Diagnostic, Direction,
    HostDescriptor, HostMessage, LifecycleReceipt, LifecycleState, PluginCapabilities,
    PluginDescriptor, PluginLimits, PluginMessage, ProtocolDescriptor, Redaction, Severity,
};
pub use observations::{
    Correlation, EvidenceRef, Facet, FacetKind, IdentityConfidence, Observation, Participant,
};

/// Wire schema spoken between Wiretap and protocol plugins.
pub const PLUGIN_SCHEMA_V1: &str = "ai.tempext.genesis-wiretap.plugin/v1";
/// Maximum encoded request or response line, including an optional newline.
pub const MAX_PLUGIN_LINE_BYTES: usize = 1024 * 1024;
/// Maximum observations a plugin may return for one input frame.
pub const MAX_OBSERVATIONS_PER_FRAME: usize = 1024;
/// Largest integer represented exactly by interoperable JSON number consumers.
pub const MAX_JSON_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Cap for short identifier-like freeform fields (kinds, roles, keys).
pub const MAX_SHORT_TEXT_BYTES: usize = 128;

/// Cap for freeform prose fields (summaries, diagnostic messages, reasons).
pub const MAX_FREEFORM_TEXT_BYTES: usize = 4096;

fn json_safe_u64(field: &'static str, value: u64) -> Result<(), ContractError> {
    if value > MAX_JSON_SAFE_INTEGER {
        return Err(ContractError::InvalidField {
            field,
            reason: "must not exceed the JSON-safe integer maximum",
        });
    }
    Ok(())
}

fn bounded_text(field: &'static str, value: &str, maximum: usize) -> Result<(), ContractError> {
    if value.len() > maximum {
        return Err(ContractError::InvalidField {
            field,
            reason: "exceeds the field length cap",
        });
    }
    Ok(())
}

fn nonempty_option(field: &'static str, value: Option<&str>) -> Result<(), ContractError> {
    if value == Some("") {
        return Err(ContractError::InvalidField {
            field,
            reason: "must be omitted rather than empty",
        });
    }
    Ok(())
}

#[derive(Debug)]
pub enum ContractError {
    LineTooLarge {
        actual: usize,
        maximum: usize,
    },
    Json(serde_json::Error),
    UnsupportedSchema {
        actual: String,
    },
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    TooManyObservations {
        actual: usize,
        maximum: usize,
    },
    SensitiveField {
        path: String,
    },
    ControlCharacter {
        path: String,
    },
}

impl fmt::Display for ContractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LineTooLarge { actual, maximum } => {
                write!(
                    formatter,
                    "plugin line is {actual} bytes; maximum is {maximum}"
                )
            }
            Self::Json(error) => write!(formatter, "invalid plugin JSON: {error}"),
            Self::UnsupportedSchema { actual } => {
                write!(formatter, "unsupported plugin schema {actual:?}")
            }
            Self::InvalidField { field, reason } => write!(formatter, "invalid {field}: {reason}"),
            Self::TooManyObservations { actual, maximum } => write!(
                formatter,
                "plugin emitted {actual} observations; maximum is {maximum}"
            ),
            Self::SensitiveField { path } => {
                write!(
                    formatter,
                    "plugin output contains sensitive field at {path}"
                )
            }
            Self::ControlCharacter { path } => {
                write!(
                    formatter,
                    "plugin output contains a control character at {path} (only \\n, \\r, and \\t are allowed)"
                )
            }
        }
    }
}

impl Error for ContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<serde_json::Error> for ContractError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}
