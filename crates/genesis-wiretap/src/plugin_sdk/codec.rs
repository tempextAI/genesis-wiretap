//! Bounded JSONL encoding and decoding for host and plugin messages.

use serde::Serialize;
use serde_json::Value;

use super::ContractError;
use super::messages::{
    HostMessage, HostMessageWire, PluginLimits, PluginMessage, PluginMessageWire,
};
use super::observations::{control_character_path, sensitive_field_path};

/// Decode and validate one host-to-plugin line.
pub fn decode_host_message(line: &[u8]) -> Result<HostMessage, ContractError> {
    decode_host_message_with_limits(line, &PluginLimits::default())
}

/// Decode a host request under limits negotiated in the hello handshake.
pub fn decode_host_message_with_limits(
    line: &[u8],
    limits: &PluginLimits,
) -> Result<HostMessage, ContractError> {
    limits.validate()?;
    let line = bounded_line(line, limits.max_line_bytes)?;
    let message = HostMessage::from(serde_json::from_slice::<HostMessageWire>(line)?);
    message.validate()?;
    Ok(message)
}

/// Decode and validate one plugin-to-host line, rejecting credential-shaped
/// output before it reaches logs or UI state.
pub fn decode_plugin_message(line: &[u8]) -> Result<PluginMessage, ContractError> {
    decode_plugin_message_with_limits(line, &PluginLimits::default())
}

/// Decode a plugin response under limits negotiated in the hello handshake.
pub fn decode_plugin_message_with_limits(
    line: &[u8],
    limits: &PluginLimits,
) -> Result<PluginMessage, ContractError> {
    limits.validate()?;
    let line = bounded_line(line, limits.max_line_bytes)?;
    let value: Value = serde_json::from_slice(line)?;
    if let Some(path) = sensitive_field_path(&value, "$".to_string()) {
        return Err(ContractError::SensitiveField { path });
    }
    if let Some(path) = control_character_path(&value, "$".to_string()) {
        return Err(ContractError::ControlCharacter { path });
    }
    let message = PluginMessage::from(serde_json::from_value::<PluginMessageWire>(value)?);
    message.validate_with_limits(limits)?;
    Ok(message)
}

/// Encode one validated host request as newline-terminated JSONL.
pub fn encode_host_message(message: &HostMessage) -> Result<Vec<u8>, ContractError> {
    encode_host_message_with_limits(message, &PluginLimits::default())
}

/// Encode a host request under limits negotiated in the hello handshake, so
/// the host honors the same caps it advertised to the plugin.
pub fn encode_host_message_with_limits(
    message: &HostMessage,
    limits: &PluginLimits,
) -> Result<Vec<u8>, ContractError> {
    limits.validate()?;
    message.validate()?;
    encode_line(message, false, limits.max_line_bytes)
}

/// Encode one validated plugin response as newline-terminated JSONL.
pub fn encode_plugin_message(message: &PluginMessage) -> Result<Vec<u8>, ContractError> {
    encode_plugin_message_with_limits(message, &PluginLimits::default())
}

/// Encode a plugin response under limits negotiated in the hello handshake.
pub fn encode_plugin_message_with_limits(
    message: &PluginMessage,
    limits: &PluginLimits,
) -> Result<Vec<u8>, ContractError> {
    limits.validate()?;
    message.validate_with_limits(limits)?;
    encode_line(message, true, limits.max_line_bytes)
}

fn encode_line<T: Serialize>(
    message: &T,
    reject_sensitive: bool,
    max_line_bytes: usize,
) -> Result<Vec<u8>, ContractError> {
    let value = serde_json::to_value(message)?;
    if reject_sensitive {
        if let Some(path) = sensitive_field_path(&value, "$".to_string()) {
            return Err(ContractError::SensitiveField { path });
        }
        if let Some(path) = control_character_path(&value, "$".to_string()) {
            return Err(ContractError::ControlCharacter { path });
        }
    }
    let mut line = serde_json::to_vec(&value)?;
    line.push(b'\n');
    if line.len() > max_line_bytes {
        return Err(ContractError::LineTooLarge {
            actual: line.len(),
            maximum: max_line_bytes,
        });
    }
    Ok(line)
}

fn bounded_line(line: &[u8], max_line_bytes: usize) -> Result<&[u8], ContractError> {
    if line.len() > max_line_bytes {
        return Err(ContractError::LineTooLarge {
            actual: line.len(),
            maximum: max_line_bytes,
        });
    }
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    Ok(line.strip_suffix(b"\r").unwrap_or(line))
}
