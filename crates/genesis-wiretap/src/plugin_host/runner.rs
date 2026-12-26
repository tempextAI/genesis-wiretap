//! Plugin protocol handshake, frame streaming, output collection, and report assembly.

use std::time::Duration;

use crate::plugin_sdk::{
    Diagnostic, HostDescriptor, HostMessage, LifecycleReceipt, LifecycleState, Observation,
    PLUGIN_SCHEMA_V1, PluginDescriptor, PluginLimits, PluginMessage,
};

use super::feed::CaptureFeed;
use super::process::{HostSession, PluginEvent};
use super::{PluginHostConfig, PluginInspectReport, PluginRunReport, RunOutcome};

pub(super) fn hello(limits: PluginLimits) -> HostMessage {
    HostMessage::Hello {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        host: HostDescriptor {
            limits,
            ..HostDescriptor::default()
        },
    }
}

/// Handshake with the plugin: send `hello`, require a valid `ready` for the
/// v1 schema as the first message.
async fn handshake(session: &mut HostSession, timeout_ms: u64) -> Result<PluginDescriptor, String> {
    session.send(&hello(session.limits)).await?;
    match session.next_event(timeout_ms, "handshake").await? {
        PluginEvent::Message(message) => match *message {
            // The SDK decoder already rejects any non-v1 schema, so a Ready
            // that reaches this point is guaranteed to carry the v1 schema.
            PluginMessage::Ready { plugin, .. } => Ok(plugin),
            other => Err(format!("plugin sent {} before ready", message_kind(&other))),
        },
        PluginEvent::Contract(violation) => Err(violation),
        PluginEvent::Eof => Err("plugin exited before completing the handshake".to_string()),
    }
}

fn message_kind(message: &PluginMessage) -> &'static str {
    match message {
        PluginMessage::Ready { .. } => "ready",
        PluginMessage::Observations { .. } => "observations",
        PluginMessage::Diagnostic { .. } => "diagnostic",
        PluginMessage::Flushed { .. } => "flushed",
        PluginMessage::Stopped { .. } => "stopped",
    }
}

pub(super) struct Collector {
    observations: Vec<Observation>,
    diagnostics: Vec<Diagnostic>,
    receipt: Option<LifecycleReceipt>,
    max_observations: usize,
    max_diagnostics: usize,
    /// Serialized bytes retained so far; bounds memory (and, in the service
    /// profile, keeps the report under the invoke response cap).
    collected_bytes: usize,
    max_collected_bytes: usize,
}

impl Collector {
    pub(super) fn new(config: &PluginHostConfig) -> Collector {
        Collector {
            observations: Vec::new(),
            diagnostics: Vec::new(),
            receipt: None,
            max_observations: config.max_observations,
            max_diagnostics: config.max_diagnostics,
            collected_bytes: 0,
            max_collected_bytes: config.max_collected_bytes,
        }
    }

    fn charge_bytes(&mut self, value: &impl serde::Serialize) -> Result<(), String> {
        let bytes = serde_json::to_vec(value)
            .map(|line| line.len())
            .unwrap_or(0);
        self.collected_bytes = self.collected_bytes.saturating_add(bytes);
        if self.collected_bytes > self.max_collected_bytes {
            return Err(format!(
                "collected output byte cap {} exceeded",
                self.max_collected_bytes
            ));
        }
        Ok(())
    }

    /// Absorb one message. Returns an error naming the violated bound when
    /// a cap is exceeded — the caller kills the plugin.
    pub(super) fn absorb(&mut self, message: PluginMessage) -> Result<Absorbed, String> {
        match message {
            PluginMessage::Observations { observations, .. } => {
                if self.observations.len().saturating_add(observations.len())
                    > self.max_observations
                {
                    return Err(format!(
                        "observation cap {} exceeded",
                        self.max_observations
                    ));
                }
                self.charge_bytes(&observations)?;
                self.observations.extend(observations);
                Ok(Absorbed::Data)
            }
            PluginMessage::Diagnostic { diagnostic, .. } => {
                if self.diagnostics.len() >= self.max_diagnostics {
                    return Err(format!("diagnostic cap {} exceeded", self.max_diagnostics));
                }
                self.charge_bytes(&diagnostic)?;
                self.diagnostics.push(diagnostic);
                Ok(Absorbed::Data)
            }
            PluginMessage::Flushed { request_id, .. } => Ok(Absorbed::Flushed(request_id)),
            PluginMessage::Stopped { receipt, .. } => {
                self.receipt = Some(receipt);
                Ok(Absorbed::Stopped)
            }
            PluginMessage::Ready { .. } => Err("plugin sent a second ready".to_string()),
        }
    }
}

pub(super) enum Absorbed {
    Data,
    Flushed(String),
    Stopped,
}

/// Handshake-only inspection of a plugin executable.
pub async fn inspect(config: &PluginHostConfig) -> Result<PluginInspectReport, String> {
    let mut session = HostSession::spawn(config).await?;
    let handshake_result = handshake(&mut session, config.handshake_timeout_ms).await;
    let (plugin, mut failure) = match handshake_result {
        Ok(plugin) => (Some(plugin), None),
        Err(error) => (None, Some(error)),
    };
    if plugin.is_some() {
        let shutdown = HostMessage::Shutdown {
            schema: PLUGIN_SCHEMA_V1.to_string(),
            reason: "inspection complete".to_string(),
        };
        if let Err(error) = session.send(&shutdown).await {
            failure = Some(format!("shutdown send failed: {error}"));
        }
    } else {
        session.kill("handshake failed").await;
    }
    let (exit, policy, stderr) = session.finish(config.shutdown_grace_ms, &mut failure).await;
    Ok(PluginInspectReport {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        plugin,
        limits: config.limits,
        policy,
        stderr,
        exit,
        outcome: if failure.is_none() {
            RunOutcome::Complete
        } else {
            RunOutcome::Failed
        },
        failure,
    })
}

/// Stream frames from a capture file through the plugin and collect its
/// output. Misbehavior fails the run deterministically; the raw capture is
/// never modified.
pub async fn run(
    config: &PluginHostConfig,
    source_capture: &str,
    feed: CaptureFeed,
) -> Result<PluginRunReport, String> {
    let CaptureFeed {
        frames,
        skipped: frames_skipped,
        notes: feed_notes,
    } = feed;
    let mut session = HostSession::spawn(config).await?;
    session.policy.extend(feed_notes);
    let mut collector = Collector::new(config);
    let mut frames_sent = 0usize;
    let mut failure: Option<String> = None;
    let run_deadline = tokio::time::Instant::now() + Duration::from_millis(config.run_timeout_ms);

    let plugin = match handshake(&mut session, config.handshake_timeout_ms).await {
        Ok(plugin) => Some(plugin),
        Err(error) => {
            session.kill("handshake failed").await;
            failure = Some(error);
            None
        }
    };

    if failure.is_none() {
        // One wall-clock ceiling over streaming, flush, and shutdown so a
        // plugin trickling data under every per-event deadline still ends.
        let drive = async {
            'stream: {
                for frame in frames.iter().take(config.max_frames) {
                    let message = HostMessage::Frame {
                        schema: PLUGIN_SCHEMA_V1.to_string(),
                        frame: frame.clone(),
                    };
                    if let Err(error) = session.send(&message).await {
                        failure = Some(error);
                        session.kill("frame delivery failed").await;
                        break 'stream;
                    }
                    frames_sent += 1;
                    // Drain whatever already arrived so neither pipe backs up.
                    loop {
                        match session.events.try_recv() {
                            Ok(PluginEvent::Message(message)) => {
                                if let Err(violation) = collector.absorb(*message) {
                                    failure = Some(violation.clone());
                                    session.kill(&violation).await;
                                    break 'stream;
                                }
                            }
                            Ok(PluginEvent::Contract(violation)) => {
                                failure = Some(violation.clone());
                                session.kill(&violation).await;
                                break 'stream;
                            }
                            Ok(PluginEvent::Eof) => {
                                failure =
                                    Some("plugin exited while frames were streaming".to_string());
                                break 'stream;
                            }
                            Err(_) => break,
                        }
                    }
                }

                // Flush, then drain until the plugin acknowledges.
                let request_id = format!("flush-{frames_sent}");
                let flush = HostMessage::Flush {
                    schema: PLUGIN_SCHEMA_V1.to_string(),
                    request_id: request_id.clone(),
                };
                if let Err(error) = session.send(&flush).await {
                    failure = Some(error);
                    session.kill("flush delivery failed").await;
                    break 'stream;
                }
                loop {
                    match session
                        .next_event(config.response_timeout_ms, "flush")
                        .await
                    {
                        Ok(PluginEvent::Message(message)) => match collector.absorb(*message) {
                            Ok(Absorbed::Flushed(id)) if id == request_id => break,
                            Ok(Absorbed::Flushed(id)) => {
                                let violation =
                                    format!("plugin acknowledged unknown flush id {id:?}");
                                failure = Some(violation.clone());
                                session.kill(&violation).await;
                                break 'stream;
                            }
                            Ok(Absorbed::Stopped) => {
                                let violation = "plugin stopped before acknowledging the flush";
                                failure = Some(violation.to_string());
                                break 'stream;
                            }
                            Ok(Absorbed::Data) => {}
                            Err(violation) => {
                                failure = Some(violation.clone());
                                session.kill(&violation).await;
                                break 'stream;
                            }
                        },
                        Ok(PluginEvent::Contract(violation)) => {
                            failure = Some(violation.clone());
                            session.kill(&violation).await;
                            break 'stream;
                        }
                        Ok(PluginEvent::Eof) => {
                            failure =
                                Some("plugin exited before acknowledging the flush".to_string());
                            break 'stream;
                        }
                        Err(timeout_error) => {
                            failure = Some(timeout_error.clone());
                            session.kill(&timeout_error).await;
                            break 'stream;
                        }
                    }
                }

                // Shutdown, then drain until the lifecycle receipt arrives.
                let shutdown = HostMessage::Shutdown {
                    schema: PLUGIN_SCHEMA_V1.to_string(),
                    reason: "run complete".to_string(),
                };
                if let Err(error) = session.send(&shutdown).await {
                    failure = Some(error);
                    session.kill("shutdown delivery failed").await;
                    break 'stream;
                }
                loop {
                    match session
                        .next_event(config.response_timeout_ms, "shutdown")
                        .await
                    {
                        Ok(PluginEvent::Message(message)) => match collector.absorb(*message) {
                            Ok(Absorbed::Stopped) => break 'stream,
                            Ok(Absorbed::Data) => {}
                            Ok(Absorbed::Flushed(_)) => {}
                            Err(violation) => {
                                failure = Some(violation.clone());
                                session.kill(&violation).await;
                                break 'stream;
                            }
                        },
                        Ok(PluginEvent::Contract(violation)) => {
                            failure = Some(violation.clone());
                            session.kill(&violation).await;
                            break 'stream;
                        }
                        Ok(PluginEvent::Eof) => {
                            failure = Some("plugin exited without a lifecycle receipt".to_string());
                            break 'stream;
                        }
                        Err(timeout_error) => {
                            failure = Some(timeout_error.clone());
                            session.kill(&timeout_error).await;
                            break 'stream;
                        }
                    }
                }
            }
        };
        if tokio::time::timeout_at(run_deadline, drive).await.is_err() {
            let reason = format!(
                "run wall-clock deadline {} ms exceeded",
                config.run_timeout_ms
            );
            failure = Some(reason.clone());
            session.kill(&reason).await;
        }
    }
    if failure.is_none() {
        failure = receipt_failure(collector.receipt.as_ref().map(|receipt| receipt.state));
    }
    let (exit, policy, stderr) = session.finish(config.shutdown_grace_ms, &mut failure).await;
    Ok(PluginRunReport {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        plugin,
        source_capture: source_capture.to_string(),
        frames_sent,
        frames_skipped,
        observations: collector.observations,
        diagnostics: collector.diagnostics,
        receipt: collector.receipt,
        policy,
        stderr,
        exit,
        outcome: if failure.is_none() {
            RunOutcome::Complete
        } else {
            RunOutcome::Failed
        },
        failure,
    })
}

pub(super) fn receipt_failure(state: Option<LifecycleState>) -> Option<String> {
    match state {
        Some(LifecycleState::Completed) => None,
        Some(other) => Some(format!("plugin reported {other:?}")),
        None => Some("missing plugin lifecycle receipt".into()),
    }
}
