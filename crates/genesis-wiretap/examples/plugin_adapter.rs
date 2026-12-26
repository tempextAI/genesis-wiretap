//! Minimal standalone Wiretap protocol plugin.

use std::error::Error;
use std::io::{self, BufRead, BufReader, ErrorKind, Write};

use genesis_wiretap::plugin_sdk::{
    HostMessage, LifecycleReceipt, LifecycleState, MAX_PLUGIN_LINE_BYTES, PLUGIN_SCHEMA_V1,
    PluginCapabilities, PluginDescriptor, PluginId, PluginLimits, PluginMessage, PluginVersion,
    ProtocolDescriptor, ProtocolId, decode_host_message_with_limits,
    encode_plugin_message_with_limits,
};

fn main() -> Result<(), Box<dyn Error>> {
    let mut stdin = BufReader::new(io::stdin().lock());
    let mut stdout = io::stdout().lock();
    let mut processed_frames = 0;
    let mut limits = PluginLimits::default();

    while let Some(line) = read_bounded_line(&mut stdin, limits.max_line_bytes)? {
        if line == b"\n" || line == b"\r\n" {
            continue;
        }
        match decode_host_message_with_limits(&line, &limits)? {
            HostMessage::Hello { host, .. } => {
                limits = host.limits;
                write_message(
                    &mut stdout,
                    &PluginMessage::Ready {
                        schema: PLUGIN_SCHEMA_V1.to_string(),
                        plugin: descriptor()?,
                    },
                    &limits,
                )?;
            }
            HostMessage::Frame { frame, .. } => {
                processed_frames += 1;
                write_message(
                    &mut stdout,
                    &PluginMessage::Observations {
                        schema: PLUGIN_SCHEMA_V1.to_string(),
                        frame_id: frame.id,
                        observations: Vec::new(),
                    },
                    &limits,
                )?;
            }
            HostMessage::Flush { request_id, .. } => {
                write_message(
                    &mut stdout,
                    &PluginMessage::Flushed {
                        schema: PLUGIN_SCHEMA_V1.to_string(),
                        request_id,
                    },
                    &limits,
                )?;
            }
            HostMessage::Shutdown { reason, .. } => {
                write_message(
                    &mut stdout,
                    &PluginMessage::Stopped {
                        schema: PLUGIN_SCHEMA_V1.to_string(),
                        receipt: LifecycleReceipt {
                            state: LifecycleState::Completed,
                            processed_frames,
                            emitted_observations: 0,
                            diagnostics: 0,
                            reason: Some(reason),
                        },
                    },
                    &limits,
                )?;
                break;
            }
            _ => {}
        }
    }
    Ok(())
}

fn write_message(
    writer: &mut impl Write,
    message: &PluginMessage,
    limits: &PluginLimits,
) -> Result<(), Box<dyn Error>> {
    writer.write_all(&encode_plugin_message_with_limits(message, limits)?)?;
    writer.flush()?;
    Ok(())
}

fn read_bounded_line(reader: &mut impl BufRead, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(line))
            };
        }
        let consumed = buffer
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(buffer.len(), |index| index + 1);
        if line.len() + consumed > max_bytes.min(MAX_PLUGIN_LINE_BYTES) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "plugin request exceeds the v1 line limit",
            ));
        }
        line.extend_from_slice(&buffer[..consumed]);
        reader.consume(consumed);
        if line.ends_with(b"\n") {
            return Ok(Some(line));
        }
    }
}

fn descriptor() -> Result<PluginDescriptor, Box<dyn Error>> {
    Ok(PluginDescriptor {
        id: PluginId::new("ai.tempext.example")?,
        name: "Example adapter".to_string(),
        version: PluginVersion::new("1.0.0")?,
        protocols: vec![ProtocolDescriptor {
            id: ProtocolId::new("example")?,
            name: "Example".to_string(),
            source_schemas: vec!["example.events/v1".to_string()],
        }],
        capabilities: PluginCapabilities {
            streaming: true,
            flush: true,
            facets: Vec::new(),
        },
    })
}
