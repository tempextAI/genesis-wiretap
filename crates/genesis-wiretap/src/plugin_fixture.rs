//! Built-in reference plugin: `genesis-wiretap plugin fixture`.
//!
//! Speaks the v1 plugin contract over stdio so the host can be exercised
//! end-to-end with no external executable. The default behavior is a
//! well-behaved observer that turns each capture frame into one
//! observation. The misbehavior modes deliberately break the contract —
//! from outside the SDK encoder — so host policy (timeouts, kills, caps,
//! deterministic violations) can be proven against a real child process.

use std::io::{self, BufRead, BufReader, ErrorKind, Write};

use crate::contracts::CAPTURE_SCHEMA;
use crate::plugin_sdk::{
    CaptureFrame, HostMessage, LifecycleReceipt, LifecycleState, MAX_PLUGIN_LINE_BYTES,
    Observation, PLUGIN_SCHEMA_V1, PluginCapabilities, PluginDescriptor, PluginId, PluginLimits,
    PluginMessage, PluginVersion, ProtocolDescriptor, ProtocolId, Severity,
    decode_host_message_with_limits, encode_plugin_message_with_limits,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureBehavior {
    /// Well-behaved observer: one observation per frame, clean lifecycle.
    Normal,
    /// Emits a non-JSON line after ready.
    Malformed,
    /// Emits a line above the v1 hard cap after ready.
    Oversize,
    /// Completes the handshake, then never answers again (still reads).
    Hang,
    /// Completes the handshake, then stops reading stdin without exiting,
    /// so the host's writes eventually fill the pipe.
    Deaf,
    /// Exits with code 3 right after ready, no receipt.
    Crash,
    /// Claims an unsupported schema in ready.
    WrongSchema,
    /// Streams observation messages endlessly after the first frame.
    Flood,
}

impl FixtureBehavior {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "normal" => Ok(Self::Normal),
            "malformed" => Ok(Self::Malformed),
            "oversize" => Ok(Self::Oversize),
            "hang" => Ok(Self::Hang),
            "deaf" => Ok(Self::Deaf),
            "crash" => Ok(Self::Crash),
            "wrong-schema" => Ok(Self::WrongSchema),
            "flood" => Ok(Self::Flood),
            _ => Err(format!(
                "unknown fixture behavior {value:?} (expected normal|malformed|oversize|hang|deaf|crash|wrong-schema|flood)"
            )),
        }
    }
}

fn descriptor() -> Result<PluginDescriptor, String> {
    Ok(PluginDescriptor {
        id: PluginId::new("ai.tempext.wiretap.fixture").map_err(|error| error.to_string())?,
        name: "Wiretap fixture plugin".to_string(),
        version: PluginVersion::new(env!("CARGO_PKG_VERSION"))
            .map_err(|error| error.to_string())?,
        protocols: vec![ProtocolDescriptor {
            id: ProtocolId::new("wiretap.capture").map_err(|error| error.to_string())?,
            name: "Wiretap capture".to_string(),
            source_schemas: vec![CAPTURE_SCHEMA.to_string()],
        }],
        capabilities: PluginCapabilities {
            streaming: true,
            flush: true,
            facets: Vec::new(),
        },
    })
}

fn observation_for(frame: &CaptureFrame) -> Result<Observation, String> {
    use crate::plugin_sdk::{Completeness, Correlation, EvidenceRef};
    Ok(Observation {
        id: format!("obs-{}", frame.id),
        observed_at_ms: frame.observed_at_ms,
        protocol: ProtocolId::new("wiretap.capture").map_err(|error| error.to_string())?,
        kind: "frame".to_string(),
        summary: format!("captured {} frame {}", frame.transport, frame.id),
        severity: Severity::Info,
        direction: frame.direction,
        correlation: Correlation::default(),
        participants: Vec::new(),
        attributes: std::collections::BTreeMap::new(),
        facets: Vec::new(),
        evidence: EvidenceRef {
            source: "wiretap-capture".to_string(),
            source_schema: CAPTURE_SCHEMA.to_string(),
            source_id: Some(frame.id.clone()),
            sequence: None,
            captured_at_ms: frame.observed_at_ms,
            completeness: Completeness::Complete,
            redaction: frame.content.redaction,
            hash_blake3: Some(frame.content.hash_blake3.clone()),
        },
    })
}

fn write_message(
    stdout: &mut impl Write,
    message: &PluginMessage,
    limits: &PluginLimits,
) -> Result<(), String> {
    let line =
        encode_plugin_message_with_limits(message, limits).map_err(|error| error.to_string())?;
    stdout
        .write_all(&line)
        .and_then(|()| stdout.flush())
        .map_err(|error| error.to_string())
}

fn read_bounded_line(reader: &mut impl BufRead, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Ok(Some(line));
        }
        let consumed = buffer
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(buffer.len(), |index| index + 1);
        if line.len() + consumed > max_bytes.min(MAX_PLUGIN_LINE_BYTES) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "host line exceeds the v1 line limit",
            ));
        }
        line.extend_from_slice(&buffer[..consumed]);
        reader.consume(consumed);
        if line.ends_with(b"\n") {
            return Ok(Some(line));
        }
    }
}

/// Drain until EOF without retaining frames or replying. Only EOF is a clean exit.
fn drain_hang_input(reader: &mut impl io::Read) -> Result<i32, String> {
    io::copy(reader, &mut io::sink())
        .map(|_| 0)
        .map_err(|error| format!("drain hang fixture stdin: {}", error.kind()))
}

/// Run the fixture over the process's stdin/stdout. Returns the exit code.
pub fn run(behavior: FixtureBehavior) -> Result<i32, String> {
    let mut stdin = BufReader::new(io::stdin().lock());
    let mut stdout = io::stdout().lock();
    let mut limits = PluginLimits::default();
    let mut processed_frames = 0u64;
    let mut emitted_observations = 0u64;

    while let Some(line) =
        read_bounded_line(&mut stdin, limits.max_line_bytes).map_err(|error| error.to_string())?
    {
        if line == b"\n" || line == b"\r\n" {
            continue;
        }
        let message =
            decode_host_message_with_limits(&line, &limits).map_err(|error| error.to_string())?;
        match message {
            HostMessage::Hello { host, .. } => {
                limits = host.limits;
                if behavior == FixtureBehavior::WrongSchema {
                    // Deliberately outside the SDK encoder: an SDK-built
                    // ready cannot carry an unsupported schema.
                    stdout
                        .write_all(b"{\"type\":\"ready\",\"schema\":\"ai.tempext.bogus/v9\",\"plugin\":{\"id\":\"ai.tempext.wiretap.fixture\",\"name\":\"x\",\"version\":\"0\",\"protocols\":[],\"capabilities\":{\"streaming\":false,\"flush\":false,\"facets\":[]}}}\n")
                        .and_then(|()| stdout.flush())
                        .map_err(|error| error.to_string())?;
                    continue;
                }
                write_message(
                    &mut stdout,
                    &PluginMessage::Ready {
                        schema: PLUGIN_SCHEMA_V1.to_string(),
                        plugin: descriptor()?,
                    },
                    &limits,
                )?;
                match behavior {
                    FixtureBehavior::Malformed => {
                        stdout
                            .write_all(b"this is not a plugin message\n")
                            .and_then(|()| stdout.flush())
                            .map_err(|error| error.to_string())?;
                    }
                    FixtureBehavior::Oversize => {
                        let mut line = vec![b'x'; MAX_PLUGIN_LINE_BYTES + 1024];
                        line.push(b'\n');
                        stdout
                            .write_all(&line)
                            .and_then(|()| stdout.flush())
                            .map_err(|error| error.to_string())?;
                    }
                    FixtureBehavior::Crash => return Ok(3),
                    FixtureBehavior::Hang => return drain_hang_input(&mut stdin),
                    FixtureBehavior::Deaf => {
                        // Neither read nor write; the host's stdin writes
                        // back up until its write deadline fires and kills
                        // this process.
                        loop {
                            std::thread::sleep(std::time::Duration::from_secs(3600));
                        }
                    }
                    _ => {}
                }
            }
            HostMessage::Frame { frame, .. } => {
                processed_frames += 1;
                if behavior == FixtureBehavior::Flood {
                    let template = observation_for(&frame)?;
                    let mut serial = 0u64;
                    loop {
                        // Observation ids must be unique within a message,
                        // so the flood numbers every clone.
                        let observations = (0..64)
                            .map(|_| {
                                serial += 1;
                                let mut observation = template.clone();
                                observation.id = format!("obs-{}-{serial}", frame.id);
                                observation
                            })
                            .collect();
                        let burst = PluginMessage::Observations {
                            schema: PLUGIN_SCHEMA_V1.to_string(),
                            frame_id: frame.id.clone(),
                            observations,
                        };
                        if write_message(&mut stdout, &burst, &limits).is_err() {
                            // The host killed us; that is the expected end.
                            return Ok(0);
                        }
                    }
                }
                let observation = observation_for(&frame)?;
                emitted_observations += 1;
                write_message(
                    &mut stdout,
                    &PluginMessage::Observations {
                        schema: PLUGIN_SCHEMA_V1.to_string(),
                        frame_id: frame.id.clone(),
                        observations: vec![observation],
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
            HostMessage::Shutdown { .. } => {
                write_message(
                    &mut stdout,
                    &PluginMessage::Stopped {
                        schema: PLUGIN_SCHEMA_V1.to_string(),
                        receipt: LifecycleReceipt {
                            state: LifecycleState::Completed,
                            processed_frames,
                            emitted_observations,
                            diagnostics: 0,
                            reason: None,
                        },
                    },
                    &limits,
                )?;
                return Ok(0);
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hang_fixture_distinguishes_eof_from_read_failure() {
        struct BrokenInput;
        impl io::Read for BrokenInput {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(ErrorKind::BrokenPipe.into())
            }
        }

        let mut frames = b"first\nsecond\n".as_slice();
        assert_eq!(drain_hang_input(&mut frames), Ok(0));
        assert!(frames.is_empty());
        assert!(
            drain_hang_input(&mut BrokenInput)
                .is_err_and(|error| error.contains("drain hang fixture stdin"))
        );
    }

    #[test]
    fn behaviors_parse_and_reject() {
        assert_eq!(
            FixtureBehavior::parse("normal"),
            Ok(FixtureBehavior::Normal)
        );
        assert_eq!(
            FixtureBehavior::parse("wrong-schema"),
            Ok(FixtureBehavior::WrongSchema)
        );
        assert!(FixtureBehavior::parse("chaotic").is_err());
    }

    #[test]
    fn fixture_descriptor_is_contract_valid() -> Result<(), String> {
        let descriptor = descriptor()?;
        assert_eq!(descriptor.id.as_str(), "ai.tempext.wiretap.fixture");
        assert!(descriptor.capabilities.flush);
        Ok(())
    }
}
