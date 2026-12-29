use std::time::Duration;

use tokio::io::{AsyncReadExt, BufReader};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::log::WireEvent;
use crate::plugin_sdk::{
    ContentEncoding, Diagnostic, Direction, LifecycleState, PLUGIN_SCHEMA_V1, PluginCapabilities,
    PluginDescriptor, PluginId, PluginLimits, PluginMessage, PluginVersion, ProtocolDescriptor,
    ProtocolId, Severity, encode_host_message_with_limits, encode_plugin_message,
};

use super::feed::{captured_content, frame_from_event, frames_from_reader};
#[cfg(unix)]
use super::process::{HostSession, kill_child_group};
use super::process::{
    PluginEvent, plugin_child_env, pump_plugin_messages, pump_plugin_stderr, read_plugin_line,
};
use super::runner::{Collector, hello, receipt_failure};
use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn plugin_env_drops_parent_secrets_and_keeps_the_allowlist() {
    // A parent environment as a harness leaves it: credentials, the
    // sidecar lease, and the few names a child legitimately needs.
    let parent = vec![
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/Users/test"),
        ("TMPDIR", "/tmp/"),
        ("LANG", "en_US.UTF-8"),
        ("ANTHROPIC_API_KEY", "PARENT_SECRET_CANARY"),
        ("OPENAI_API_KEY", "PARENT_SECRET_CANARY"),
        ("X_GENESIS_LEASE", "LEASE_KEY_FIXTURE"),
        ("GENESIS_LEASE", "LEASE_KEY_FIXTURE"),
        ("AWS_SECRET_ACCESS_KEY", "PARENT_SECRET_CANARY"),
        ("GITHUB_TOKEN", "PARENT_SECRET_CANARY"),
    ];
    let child = plugin_child_env(parent);
    let names: Vec<&str> = child.iter().map(|(k, _)| k.as_str()).collect();
    let values = child
        .iter()
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join("\u{1}");

    assert_eq!(
        names,
        vec!["PATH", "HOME", "TMPDIR", "LANG"],
        "only allowlisted names reach the child, in parent order"
    );
    assert!(
        !values.contains("PARENT_SECRET_CANARY"),
        "a parent secret reached the plugin environment: {values}"
    );
    assert!(
        !values.contains("LEASE_KEY_FIXTURE"),
        "the sidecar lease reached the plugin environment: {values}"
    );
    assert!(
        !names.contains(&"X_GENESIS_LEASE") && !names.contains(&"GENESIS_LEASE"),
        "a lease variable name reached the plugin environment"
    );
}

#[test]
fn plugin_env_drops_relative_path_components() {
    let child = plugin_child_env(vec![("PATH", "/usr/bin:.:relative/bin:/bin")]);
    assert_eq!(
        child,
        vec![("PATH".to_string(), "/usr/bin:/bin".to_string())],
        "relative PATH components must not reach a plugin"
    );

    // A PATH with nothing absolute in it is dropped rather than passed empty.
    assert!(
        plugin_child_env(vec![("PATH", ".:relative/bin")]).is_empty(),
        "an entirely relative PATH must be dropped"
    );
}

fn ready_line() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let message = PluginMessage::Ready {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        plugin: fixture_descriptor()?,
    };
    Ok(encode_plugin_message(&message)?)
}

fn fixture_descriptor() -> Result<PluginDescriptor, Box<dyn std::error::Error>> {
    Ok(PluginDescriptor {
        id: PluginId::new("ai.tempext.test")?,
        name: "Test plugin".to_string(),
        version: PluginVersion::new("1.0.0")?,
        protocols: vec![ProtocolDescriptor {
            id: ProtocolId::new("test")?,
            name: "Test".to_string(),
            source_schemas: vec!["test/v1".to_string()],
        }],
        capabilities: PluginCapabilities {
            streaming: true,
            flush: true,
            facets: Vec::new(),
        },
    })
}

#[tokio::test]
async fn plugin_line_reader_rejects_oversize_deterministically() -> TestResult {
    let payload = format!("{}\n{{\"next\":true}}\n", "x".repeat(64));
    let mut reader = BufReader::new(payload.as_bytes());
    let Some(Err(bytes)) = read_plugin_line(&mut reader, 16).await? else {
        return Err("oversize must be reported".into());
    };
    assert!(bytes >= 64);
    // The remainder of the oversized line was consumed; the next line
    // is intact.
    let Some(Ok(line)) = read_plugin_line(&mut reader, 64).await? else {
        return Err("reader must recover".into());
    };
    assert_eq!(line, b"{\"next\":true}\n");
    Ok(())
}

#[tokio::test]
async fn message_pump_reports_contract_violation_and_stops() -> TestResult {
    let mut input = ready_line()?;
    input.extend_from_slice(b"this is not json\n");
    input.extend_from_slice(&ready_line()?);
    let (sender, mut events) = mpsc::channel(8);
    pump_plugin_messages(
        BufReader::new(input.as_slice()),
        PluginLimits::default(),
        sender,
    )
    .await;
    assert!(matches!(events.recv().await, Some(PluginEvent::Message(_))));
    assert!(matches!(
        events.recv().await,
        Some(PluginEvent::Contract(_))
    ));
    // The pump stopped at the violation; nothing after it is decoded.
    assert!(events.recv().await.is_none());
    Ok(())
}

#[tokio::test]
async fn stderr_pump_bounds_lines() -> TestResult {
    let noisy = format!("{}\nshort\n", "y".repeat(4096));
    let lines = pump_plugin_stderr(BufReader::new(noisy.as_bytes())).await?;
    assert!(lines[0].contains("dropped"));
    assert_eq!(lines[1], "short");
    Ok(())
}

#[test]
fn capture_frames_convert_and_skip_deterministically() -> TestResult {
    let dir = std::env::temp_dir().join(format!("wiretap-host-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("capture.jsonl");
    let lines = [
        r#"{"ev":"request","seq":1,"t":1000,"id":1,"method":"POST","path":"/x","headers":{},"body":"{\"a\":1}","side":"client"}"#,
        r#"{"ev":"response","seq":2,"t":1001,"id":1,"side":"upstream","status":200,"headers":{},"body":null,"ms":1.5,"streamed":false}"#,
        r#"{"ev":"note","seq":3,"t":1002,"text":"ignored"}"#,
        r#"{"ev":"request","seq":4,"t":0,"id":2,"method":"GET","path":"/y","headers":{},"body":null,"side":"client"}"#,
        "not json at all",
    ];
    std::fs::write(&path, lines.join("\n"))?;
    let feed = frames_from_capture(path.to_str().ok_or("path")?, 100)?;
    // The unparsable line is skipped; the note is not a frame; the
    // zero-relative-timestamp request survives via epoch anchoring.
    assert_eq!(feed.frames.len(), 3);
    assert_eq!(feed.skipped, 1);
    assert!(feed.notes[0].contains("anchored"));
    let frames = &feed.frames;
    assert_eq!(frames[0].id, "req-1");
    assert_eq!(frames[0].direction, Direction::ClientToServer);
    assert_eq!(frames[0].content.encoding, ContentEncoding::Utf8);
    assert!(frames[0].content.data.is_some());
    assert_eq!(
        frames[0].attributes.get("capture_relative_ms"),
        Some(&serde_json::json!(1000))
    );
    assert_eq!(frames[1].id, "res-2");
    assert_eq!(frames[1].direction, Direction::ServerToClient);
    assert_eq!(frames[1].content.encoding, ContentEncoding::HashOnly);
    assert_eq!(frames[1].content.size_bytes, 0);
    // Anchored timestamps preserve relative order and spacing.
    assert_eq!(
        frames[1].observed_at_ms.get() - frames[0].observed_at_ms.get(),
        1
    );
    assert_eq!(frames[2].id, "req-4");
    let limited = frames_from_capture(path.to_str().ok_or("path")?, 1)?;
    assert_eq!(limited.frames.len(), 1);
    assert_eq!(limited.skipped, 3);
    assert_eq!(limited.frames[0].observed_at_ms, frames[0].observed_at_ms);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn single_pass_capture_feed_anchors_clock_past_frame_limit() -> TestResult {
    let path = std::env::temp_dir().join(format!(
        "wiretap-plugin-single-pass-{}.jsonl",
        std::process::id()
    ));
    let big_body = "p".repeat(128 * 1024);
    let lines = [
        r#"{"ev":"request","seq":1,"t":100,"id":1,"method":"GET","path":"/a","headers":{},"body":null,"side":"client"}"#.to_string(),
        format!(
            r#"{{"ev":"response","seq":2,"t":250,"id":1,"side":"upstream","status":200,"headers":{{}},"body":"{big_body}","ms":2.0,"streamed":false}}"#
        ),
        r#"{"ev":"note","seq":3,"t":9000,"text":"tail clock"}"#.to_string(),
        "not-json".to_string(),
    ];
    std::fs::write(&path, lines.join("\n"))?;
    let file = path.to_str().ok_or("path not utf-8")?;
    let full = frames_from_capture(file, 100)?;
    let capped = frames_from_capture(file, 1)?;
    std::fs::remove_file(&path)?;

    assert_eq!(full.frames.len(), 2);
    assert_eq!(full.skipped, 1);
    assert_eq!(capped.frames.len(), 1);
    assert_eq!(capped.skipped, 2);
    assert_eq!(
        capped.frames[0].observed_at_ms,
        full.frames[0].observed_at_ms
    );
    Ok(())
}

/// A bad line is counted, never hidden. A file over the cap yields no frames.
#[test]
fn reader_policy_is_bounded() -> TestResult {
    let path = std::env::temp_dir().join(format!("wiretap-plugin-read-{}", std::process::id()));
    let file = path.to_str().ok_or("path not utf-8")?;
    let request = r#"{"ev":"request","seq":1,"t":1,"id":1,"method":"GET","path":"/","headers":{},"side":"client"}"#;
    std::fs::write(
        &path,
        format!("{request}\n{{\"ev\":\"request\"\n{request}\n"),
    )?;
    let malformed = frames_from_capture(file, 10);
    std::fs::File::create(&path)?.set_len(u64::try_from(MAX_CAPTURE_FEED_BYTES)? + 1)?;
    let oversized = frames_from_capture(file, 10);
    std::fs::remove_file(&path)?;
    let malformed = malformed?;
    assert_eq!((malformed.frames.len(), malformed.skipped), (2, 1));
    assert!(oversized.is_err_and(|error| error.contains("67108864 byte limit")));
    Ok(())
}

/// Repeated in-memory line source to test the exact `MAX_CAPTURE_FEED_BYTES`
/// boundary through `bounded_io::stream_jsonl_lines` without allocating 64 MiB.
struct RepeatingFeedReader {
    line: Vec<u8>,
    offset: usize,
    lines_remaining: usize,
    extra_byte: Option<u8>,
}

impl std::io::Read for RepeatingFeedReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.lines_remaining > 0 {
            let remaining = &self.line[self.offset..];
            let count = remaining.len().min(buf.len());
            buf[..count].copy_from_slice(&remaining[..count]);
            self.offset += count;
            if self.offset >= self.line.len() {
                self.offset = 0;
                self.lines_remaining -= 1;
            }
            return Ok(count);
        }
        if let Some(byte) = self.extra_byte.take() {
            buf[0] = byte;
            return Ok(1);
        }
        Ok(0)
    }
}

#[test]
fn bounded_jsonl_stream_accepts_exact_cap_and_rejects_one_byte_over() -> TestResult {
    const LINE_BYTES: usize = 64 * 1024;
    const EXACT_LINES: usize = MAX_CAPTURE_FEED_BYTES / LINE_BYTES;
    let prefix = r#"{"ev":"note","seq":1,"t":10,"text":""#;
    let suffix = "\"}\n";
    let pad_len = LINE_BYTES - prefix.len() - suffix.len();
    let mut line = Vec::with_capacity(LINE_BYTES);
    line.extend_from_slice(prefix.as_bytes());
    line.resize(prefix.len() + pad_len, b'a');
    line.extend_from_slice(suffix.as_bytes());
    assert_eq!(line.len(), LINE_BYTES);
    assert_eq!(line.len() * EXACT_LINES, MAX_CAPTURE_FEED_BYTES);

    let mut exact = std::io::BufReader::new(RepeatingFeedReader {
        line: line.clone(),
        offset: 0,
        lines_remaining: EXACT_LINES,
        extra_byte: None,
    });
    let accepted = frames_from_reader(&mut exact, "exact.jsonl", Some(1_000_000), 10)?;
    assert_eq!(accepted.frames.len(), 0);
    assert_eq!(accepted.skipped, 0);

    let mut over = std::io::BufReader::new(RepeatingFeedReader {
        line,
        offset: 0,
        lines_remaining: EXACT_LINES,
        extra_byte: Some(b'\n'),
    });
    let rejected = frames_from_reader(&mut over, "over.jsonl", Some(1_000_000), 10);
    let Err(error) = rejected else {
        return Err("one byte past MAX_CAPTURE_FEED_BYTES must fail".into());
    };
    assert!(
        error.contains(&format!("{MAX_CAPTURE_FEED_BYTES} byte limit")),
        "unexpected error: {error}"
    );
    Ok(())
}

#[test]
fn tail_wire_event_validates_raw_headers_without_shifting_clock() -> TestResult {
    let valid_lines = [
        r#"{"ev":"request","seq":0,"t":100,"id":1,"method":"GET","path":"/a","headers":{},"body":null,"side":"client"}"#,
        r#"{"ev":"response","seq":1,"t":500,"id":1,"side":"server","status":200,"headers":{"set-cookie":"[redacted 3 bytes]"},"raw_headers":[["set-cookie","[redacted 3 bytes]"],["set-cookie","[redacted 3 bytes]"]],"body":null,"ms":1.0,"streamed":false}"#,
    ]
    .join("\n");
    let mut reader = std::io::BufReader::new(valid_lines.as_bytes());
    let valid_feed = frames_from_reader(&mut reader, "valid.jsonl", Some(10_000), 1)?;
    assert_eq!(valid_feed.frames.len(), 1);
    assert_eq!(valid_feed.skipped, 1);
    // Anchor 10_000 - last_relative_ms (500) + 1 + rel_t (100) = 9601.
    assert_eq!(valid_feed.frames[0].observed_at_ms.get(), 9601);

    let bad_lines = [
        r#"{"ev":"request","seq":0,"t":100,"id":1,"method":"GET","path":"/a","headers":{},"body":null,"side":"client"}"#,
        r#"{"ev":"response","seq":1,"t":9999,"id":1,"side":"server","status":200,"headers":{},"raw_headers":[["only-one"]],"body":null,"ms":1.0,"streamed":false}"#,
    ]
    .join("\n");
    let mut bad_reader = std::io::BufReader::new(bad_lines.as_bytes());
    let bad_feed = frames_from_reader(&mut bad_reader, "bad.jsonl", Some(10_000), 1)?;
    assert_eq!(bad_feed.frames.len(), 1);
    assert_eq!(bad_feed.skipped, 1);
    // Malformed raw_headers must not shift last_relative_ms past 100 ms.
    assert_eq!(bad_feed.frames[0].observed_at_ms.get(), 10_001);
    Ok(())
}

#[test]
fn stdio_capture_sides_map_to_sender_directions() -> TestResult {
    let server_reply: WireEvent = serde_json::from_str(
        r#"{"ev":"response","seq":9,"t":50,"id":3,"side":"server","status":200,"headers":{},"body":null,"ms":0.1,"streamed":false}"#,
    )?;
    let client_reply: WireEvent = serde_json::from_str(
        r#"{"ev":"response","seq":10,"t":60,"id":4,"side":"client","status":200,"headers":{},"body":null,"ms":0.1,"streamed":false}"#,
    )?;
    let server_request: WireEvent = serde_json::from_str(
        r#"{"ev":"request","seq":11,"t":70,"id":5,"method":"sampling/create","path":"sampling/create","headers":{},"body":null,"side":"server"}"#,
    )?;
    let base = 1_000_000;
    assert_eq!(
        frame_from_event(&server_reply, base)
            .ok_or("frame")?
            .direction,
        Direction::ServerToClient
    );
    assert_eq!(
        frame_from_event(&client_reply, base)
            .ok_or("frame")?
            .direction,
        Direction::ClientToServer
    );
    assert_eq!(
        frame_from_event(&server_request, base)
            .ok_or("frame")?
            .direction,
        Direction::ServerToClient
    );
    Ok(())
}

#[test]
fn collector_byte_budget_kills_before_memory_grows() {
    let mut config = PluginHostConfig::new("/bin/ls");
    config.max_collected_bytes = 512;
    let mut collector = Collector::new(&config);
    let small = PluginMessage::Diagnostic {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        diagnostic: Diagnostic {
            severity: Severity::Info,
            code: "small".to_string(),
            message: "ok".to_string(),
            frame_id: None,
            retryable: false,
        },
    };
    assert!(collector.absorb(small).is_ok());
    let big = PluginMessage::Diagnostic {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        diagnostic: Diagnostic {
            severity: Severity::Info,
            code: "big".to_string(),
            message: "m".repeat(600),
            frame_id: None,
            retryable: false,
        },
    };
    let err = collector.absorb(big);
    assert!(err.is_err_and(|violation| violation.contains("byte cap")));
    let tiny = PluginMessage::Diagnostic {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        diagnostic: Diagnostic {
            severity: Severity::Info,
            code: "tiny".to_string(),
            message: "ok".to_string(),
            frame_id: None,
            retryable: false,
        },
    };
    assert!(
        collector
            .absorb(tiny)
            .is_err_and(|violation| violation.contains("byte cap"))
    );
}

#[test]
fn config_allowlist_requires_absolute_existing_file() {
    let relative = PluginHostConfig::new("plugin");
    assert!(relative.validate().is_err());
    let missing = PluginHostConfig::new("/definitely/not/here/plugin-xyz");
    assert!(missing.validate().is_err());
    let dir = PluginHostConfig::new("/tmp");
    assert!(dir.validate().is_err());
}

#[tokio::test]
async fn hello_is_encodable_under_negotiated_limits() -> TestResult {
    let limits = PluginLimits::default();
    let line = encode_host_message_with_limits(&hello(limits), &limits)?;
    let mut reader = BufReader::new(line.as_slice());
    let mut text = String::new();
    reader.read_to_string(&mut text).await?;
    assert!(text.contains("\"type\":\"hello\""));
    Ok(())
}

#[tokio::test]
async fn bounded_line_plugin_policy() -> TestResult {
    let mut reader = BufReader::new("{\"a\":1}\n".as_bytes());
    let Some(Ok(line)) = read_plugin_line(&mut reader, 64).await? else {
        return Err("short line must arrive intact".into());
    };
    assert_eq!(line, b"{\"a\":1}\n");
    let input = format!("{}\n{{\"next\":true}}\n", "z".repeat(64));
    let mut reader = BufReader::new(input.as_bytes());
    let Some(Err(bytes)) = read_plugin_line(&mut reader, 16).await? else {
        return Err("over-cap line must keep the plugin drain policy".into());
    };
    assert_eq!(bytes, 64);
    let Some(Ok(line)) = read_plugin_line(&mut reader, 64).await? else {
        return Err("reader must recover at the next line".into());
    };
    assert_eq!(line, b"{\"next\":true}\n");
    Ok(())
}

#[test]
fn a_cut_body_reaches_plugins_marked_truncated() {
    let whole = "whole".to_string();
    let cut = format!("{whole}{}", crate::log::truncation_marker(9_000_000));
    let cut_content = captured_content(Some(&cut));
    assert!(cut_content.truncated);
    assert!(
        cut_content
            .data
            .as_deref()
            .is_some_and(|t| t.starts_with("whole"))
    );
    let whole_content = captured_content(Some(&whole));
    assert!(!whole_content.truncated);
    assert_eq!(whole_content.data.as_deref(), Some("whole"));
    assert_eq!(whole_content.size_bytes, 5);
    let empty_content = captured_content(None);
    assert!(!empty_content.truncated);
    assert!(empty_content.data.is_none());
    assert_eq!(empty_content.size_bytes, 0);
}

#[test]
fn only_a_completed_receipt_allows_success() {
    for state in [
        None,
        Some(LifecycleState::Cancelled),
        Some(LifecycleState::Failed),
    ] {
        assert!(receipt_failure(state).is_some());
    }
    assert!(receipt_failure(Some(LifecycleState::Completed)).is_none());
}

#[cfg(unix)]
#[test]
fn group_cleanup_reports_invalid_target_but_not_reaped_child() {
    let mut policy = Vec::new();
    kill_child_group(None, &mut policy);
    assert!(policy.is_empty());
    // An unrepresentable pid exercises the failure path without sending a signal.
    kill_child_group(Some(u32::MAX), &mut policy);
    assert_eq!(policy.len(), 1);
    assert!(
        policy
            .first()
            .is_some_and(|line| line.contains("stop plugin process group failed"))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn waitable_at_deadline_is_not_a_forced_stop() -> TestResult {
    let mut config = PluginHostConfig::new("/bin/sh");
    config.args = vec!["-c".into(), "exit 0".into()];
    let mut session = HostSession::spawn(&config).await?;
    let id = session.child.id().ok_or("missing group leader")?;
    timeout(Duration::from_secs(3), crate::server::await_leader(id)).await??;
    let mut errors = Vec::new();
    let status = session.reap_at_deadline(250, &mut errors).await??;
    assert!(status.success());
    assert!(!session.killed);
    assert!(errors.is_empty(), "{errors:?}");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn cancelled_finish_stops_plugin_descendants() -> TestResult {
    use rustix::process::{Pid, test_kill_process_group};
    let mut config = PluginHostConfig::new("/bin/sh");
    config.args = vec!["-c".into(), "/bin/sleep 6 & echo started; wait".into()];
    let mut session = HostSession::spawn(&config).await?;
    let raw = session.child.id().ok_or("missing group leader")?;
    let id = Pid::from_raw(i32::try_from(raw)?).ok_or("invalid group")?;
    // The fixture writes a non-protocol line after spawning its descendant.
    let event = session.next_event(2_000, "fixture startup").await?;
    assert!(matches!(event, PluginEvent::Contract(_)));
    // Model drains whose upstream never closes. A dropped JoinHandle alone
    // would detach them, even if the fixture group disappeared.
    let (stdout, stdout_done, stderr, stderr_done) = session.replace_drains_with_pending().await;
    let mut failure = None;
    let mut stop = Box::pin(session.finish(4_000, &mut failure));
    let progress = futures::poll!(&mut stop);
    assert!(progress.is_pending());
    drop(stop);
    let stdout_cancelled = timeout(Duration::from_secs(2), stdout_done).await;
    let stderr_cancelled = timeout(Duration::from_secs(2), stderr_done).await;
    assert!(
        matches!(stdout_cancelled, Ok(Err(_))),
        "stdout drain survived cancellation: {stdout_cancelled:?}"
    );
    assert!(
        matches!(stderr_cancelled, Ok(Err(_))),
        "stderr drain survived cancellation: {stderr_cancelled:?}"
    );
    const MAX_POLLS: usize = 100;
    let mut group_gone = false;
    for _ in 0..MAX_POLLS {
        if test_kill_process_group(id) == Err(rustix::io::Errno::SRCH)
            && stdout.is_finished()
            && stderr.is_finished()
        {
            group_gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        stdout.is_finished() && stderr.is_finished(),
        "plugin drains survived cancellation"
    );
    assert!(
        group_gone,
        "plugin group survived cancellation: {:?}",
        test_kill_process_group(id)
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn finish_rejects_a_forced_stop_even_without_protocol_errors() -> TestResult {
    let mut config = PluginHostConfig::new("/bin/sleep");
    config.args = vec!["5".into()];
    let session = HostSession::spawn(&config).await?;
    let mut failure = None;
    let (exit, _, _) = session.finish(250, &mut failure).await;
    assert!(exit.killed);
    assert!(failure.is_some_and(|error| error.contains("did not exit")));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn finish_reaps_descendants_holding_pipes() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("wiretap-group-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let script = dir.join("holdout.sh");
    let pidfile = dir.join("grandchild.pid");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nsleep 300 &\necho $! > \"{}\"\nexit 0\n",
            pidfile.display()
        ),
    )?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;
    let mut config = PluginHostConfig::new("/bin/sh");
    config.args = vec![script.to_str().ok_or("script path")?.to_string()];
    let session = HostSession::spawn(&config).await?;
    let mut failure = None;
    let (exit, policy, _) = timeout(
        Duration::from_secs(120),
        session.finish(30_000, &mut failure),
    )
    .await
    .map_err(|_| "finish hung on pipes held by a descendant")?;
    assert_eq!(exit.code, Some(0));
    assert_eq!(failure, None);
    assert!(
        !policy.iter().any(|entry| entry.contains("abandoned")),
        "stderr drain must close via EOF, not the abort backstop: {policy:?}"
    );
    let pid: i32 = std::fs::read_to_string(&pidfile)?
        .trim()
        .parse()
        .map_err(|_| "grandchild pid missing")?;
    const MAX_REAP_POLLS: usize = 750;
    let mut reaped = false;
    for _ in 0..MAX_REAP_POLLS {
        // SAFETY: signal 0 is never delivered; it only probes existence.
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        if !alive {
            reaped = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    std::fs::remove_dir_all(&dir).ok();
    assert!(reaped, "plugin descendant survived the group kill");
    Ok(())
}

#[test]
fn frames_from_capture_rejects_malformed_tail_lines_without_shifting_clock()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("wiretap-tail-clock-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let clean = dir.join("clean.jsonl");
    let poisoned = dir.join("poisoned.jsonl");
    let req = r#"{"ev":"request","seq":0,"t":100,"id":1,"method":"GET","path":"/a","headers":{},"body":null,"side":"upstream"}"#;
    let valid_note = r#"{"ev":"note","seq":1,"t":200,"text":"ok"}"#;
    let malformed_note = r#"{"ev":"note","t":999999}"#;
    let malformed_req = r#"{"ev":"request","seq":2,"t":888888}"#;
    std::fs::write(&clean, format!("{req}\n{valid_note}\n"))?;
    std::fs::write(
        &poisoned,
        format!("{req}\n{valid_note}\n{malformed_note}\n{malformed_req}\n"),
    )?;

    let clean_feed = frames_from_capture(clean.to_str().ok_or("path")?, 1)?;
    let poisoned_feed = frames_from_capture(poisoned.to_str().ok_or("path")?, 1)?;
    std::fs::remove_dir_all(&dir).ok();

    assert_eq!(clean_feed.frames.len(), 1);
    assert_eq!(poisoned_feed.frames.len(), 1);
    assert_eq!(clean_feed.skipped, 0);
    assert_eq!(poisoned_feed.skipped, 2);
    // Malformed tail lines must not advance last_relative_ms past 200 ms.
    assert_eq!(
        clean_feed.frames[0].observed_at_ms.get() / 10_000,
        poisoned_feed.frames[0].observed_at_ms.get() / 10_000
    );
    Ok(())
}
