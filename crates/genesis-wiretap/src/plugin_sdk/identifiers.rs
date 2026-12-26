//! Validated identifier and timestamp newtypes for the plugin wire contract.

use serde::{Deserialize, Serialize};

use super::{ContractError, MAX_JSON_SAFE_INTEGER};

/// Positive Unix epoch milliseconds used by frames, observations, and evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct TimestampMs(u64);

impl TimestampMs {
    pub fn new(value: u64) -> Result<Self, ContractError> {
        if value == 0 || value > MAX_JSON_SAFE_INTEGER {
            Err(ContractError::InvalidField {
                field: "timestamp",
                reason: "must be positive Unix epoch milliseconds within the JSON exact-integer range",
            })
        } else {
            Ok(Self(value))
        }
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<u64> for TimestampMs {
    type Error = ContractError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TimestampMs> for u64 {
    fn from(value: TimestampMs) -> Self {
        value.0
    }
}

/// A validated reverse-DNS-style plugin identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PluginId(String);

impl PluginId {
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        let value = value.into();
        validate_identifier("plugin id", &value, true)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PluginId {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PluginId> for String {
    fn from(value: PluginId) -> Self {
        value.0
    }
}

/// A validated protocol identifier such as `mcp` or `genesis.nexus`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProtocolId(String);

impl ProtocolId {
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        let value = value.into();
        validate_identifier("protocol id", &value, false)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProtocolId {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ProtocolId> for String {
    fn from(value: ProtocolId) -> Self {
        value.0
    }
}

/// A validated plugin version token. Semantic versions are recommended but
/// not required so adapters can mirror upstream version vocabularies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PluginVersion(String);

impl PluginVersion {
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
            || !value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !value
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
        {
            return Err(ContractError::InvalidField {
                field: "plugin version",
                reason: "must be 1-64 ASCII letters, digits, dots, hyphens, or plus signs",
            });
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PluginVersion {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PluginVersion> for String {
    fn from(value: PluginVersion) -> Self {
        value.0
    }
}

fn validate_identifier(
    field: &'static str,
    value: &str,
    require_dot: bool,
) -> Result<(), ContractError> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && (!require_dot || value.contains('.'))
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
        })
        && !matches!(value.as_bytes().first(), Some(b'.' | b'-' | b'_'))
        && !matches!(value.as_bytes().last(), Some(b'.' | b'-' | b'_'))
        && !value.as_bytes().windows(2).any(|pair| {
            matches!(pair[0], b'.' | b'-' | b'_') && matches!(pair[1], b'.' | b'-' | b'_')
        });
    if valid {
        Ok(())
    } else {
        Err(ContractError::InvalidField {
            field,
            reason: "must be 1-128 lowercase ASCII identifier characters",
        })
    }
}
