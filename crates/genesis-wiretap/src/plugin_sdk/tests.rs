use std::collections::BTreeMap;
use std::error::Error;

use serde_json::Value;

use super::*;

type TestResult = Result<(), Box<dyn Error>>;

fn descriptor() -> Result<PluginDescriptor, ContractError> {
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
            facets: vec![FacetKind::Conversation],
        },
    })
}

fn sample_observation() -> Result<Observation, ContractError> {
    Ok(Observation {
        id: "observation-1".to_string(),
        observed_at_ms: TimestampMs::new(1)?,
        protocol: ProtocolId::new("example")?,
        kind: "message".to_string(),
        summary: "example message".to_string(),
        severity: Severity::Info,
        direction: Direction::ClientToServer,
        correlation: Correlation::default(),
        participants: Vec::new(),
        attributes: BTreeMap::new(),
        facets: Vec::new(),
        evidence: EvidenceRef {
            source: "fixture".to_string(),
            source_schema: "example.events/v1".to_string(),
            source_id: None,
            sequence: None,
            captured_at_ms: TimestampMs::new(1)?,
            completeness: Completeness::Complete,
            redaction: Redaction::None,
            hash_blake3: None,
        },
    })
}

#[test]
fn control_characters_are_rejected_on_encode_and_decode() -> TestResult {
    let mut observation = sample_observation()?;
    observation.summary = "own the terminal \u{1b}]2;owned\u{07}\u{1b}[2J".to_string();
    let message = PluginMessage::Observations {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        frame_id: "frame-1".to_string(),
        observations: vec![observation],
    };
    assert!(matches!(
        encode_plugin_message(&message),
        Err(ContractError::ControlCharacter { .. })
    ));
    let line = format!(
        "{{\"type\":\"log\",\"schema\":\"{PLUGIN_SCHEMA_V1}\",\"diagnostic\":{{\"severity\":\"info\",\"code\":\"x\",\"message\":\"\\u001b[31mred\",\"frame_id\":null,\"retryable\":false}}}}\n"
    );
    assert!(matches!(
        decode_plugin_message(line.as_bytes()),
        Err(ContractError::ControlCharacter { .. })
    ));
    Ok(())
}

#[test]
fn ordinary_whitespace_survives_the_control_character_filter() -> TestResult {
    let mut observation = sample_observation()?;
    observation.summary = "line one\nline two\twith tabs\r\n".to_string();
    let message = PluginMessage::Observations {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        frame_id: "frame-1".to_string(),
        observations: vec![observation],
    };
    let line = encode_plugin_message(&message)?;
    assert!(matches!(
        decode_plugin_message(&line)?,
        PluginMessage::Observations { .. }
    ));
    Ok(())
}

#[test]
fn host_encode_honors_negotiated_limits() -> TestResult {
    let limits = PluginLimits::new(96, 1)?;
    let message = HostMessage::Shutdown {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        reason: "x".repeat(200),
    };
    assert!(matches!(
        encode_host_message_with_limits(&message, &limits),
        Err(ContractError::LineTooLarge { .. })
    ));
    let short = HostMessage::Shutdown {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        reason: "done".to_string(),
    };
    assert!(encode_host_message_with_limits(&short, &limits).is_ok());
    Ok(())
}

#[test]
fn json_unsafe_integers_are_rejected() -> TestResult {
    let mut observation = sample_observation()?;
    observation.evidence.sequence = Some(MAX_JSON_SAFE_INTEGER + 1);
    assert!(matches!(
        observation.validate(),
        Err(ContractError::InvalidField {
            field: "evidence sequence",
            ..
        })
    ));
    let receipt = LifecycleReceipt {
        state: LifecycleState::Completed,
        processed_frames: u64::MAX,
        emitted_observations: 0,
        diagnostics: 0,
        reason: None,
    };
    assert!(matches!(
        receipt.validate(),
        Err(ContractError::InvalidField {
            field: "lifecycle processed_frames",
            ..
        })
    ));
    Ok(())
}

#[test]
fn empty_optional_correlation_ids_are_rejected() -> TestResult {
    let mut observation = sample_observation()?;
    observation.correlation.request_id = Some(String::new());
    assert!(matches!(
        observation.validate(),
        Err(ContractError::InvalidField {
            field: "correlation request_id",
            ..
        })
    ));
    let diagnostic = Diagnostic {
        severity: Severity::Info,
        code: "code".to_string(),
        message: "message".to_string(),
        frame_id: Some(String::new()),
        retryable: false,
    };
    assert!(matches!(
        diagnostic.validate(),
        Err(ContractError::InvalidField {
            field: "diagnostic frame_id",
            ..
        })
    ));
    Ok(())
}

#[test]
fn oversized_freeform_fields_are_rejected() -> TestResult {
    let mut observation = sample_observation()?;
    observation.summary = "x".repeat(MAX_FREEFORM_TEXT_BYTES + 1);
    assert!(matches!(
        observation.validate(),
        Err(ContractError::InvalidField {
            field: "observation summary",
            ..
        })
    ));
    Ok(())
}

#[test]
fn ready_message_round_trips_as_jsonl() -> TestResult {
    let message = PluginMessage::Ready {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        plugin: descriptor()?,
    };
    let line = encode_plugin_message(&message)?;
    assert_eq!(
        line,
        include_bytes!("../../tests/fixtures/plugin/ready-v1.jsonl")
    );
    assert_eq!(line.last(), Some(&b'\n'));
    assert_eq!(decode_plugin_message(&line)?, message);
    Ok(())
}

#[test]
fn additive_unknown_fields_are_accepted() -> TestResult {
    let line = format!(
        "{{\"type\":\"ready\",\"schema\":\"{PLUGIN_SCHEMA_V1}\",\"future_envelope\":true,\"plugin\":{{\"id\":\"ai.tempext.example\",\"name\":\"Example\",\"version\":\"1.0.0\",\"protocols\":[{{\"id\":\"example\",\"name\":\"Example\",\"source_schemas\":[],\"future_protocol\":42}}],\"capabilities\":{{\"streaming\":false,\"flush\":false,\"facets\":[]}},\"future_plugin\":{{}}}}}}"
    );
    assert!(matches!(
        decode_plugin_message(line.as_bytes())?,
        PluginMessage::Ready { .. }
    ));
    Ok(())
}

#[test]
fn unsupported_schema_is_explicit() -> TestResult {
    let mut value = serde_json::to_value(PluginMessage::Ready {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        plugin: descriptor()?,
    })?;
    value["schema"] = Value::String("ai.tempext.genesis-wiretap.plugin/v2".to_string());
    let error = decode_plugin_message(&serde_json::to_vec(&value)?)
        .err()
        .ok_or("v2 schema must fail")?;
    let rendered = error.to_string();
    assert!(
        rendered.contains("ai.tempext.genesis-wiretap.plugin/v2"),
        "expected rejected schema version in error message, got {rendered}"
    );
    match error {
        ContractError::UnsupportedSchema { actual } => {
            assert_eq!(actual, "ai.tempext.genesis-wiretap.plugin/v2");
        }
        other => return Err(format!("expected UnsupportedSchema, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn malformed_and_oversized_lines_are_rejected() {
    assert!(matches!(
        decode_plugin_message(b"{not json}"),
        Err(ContractError::Json(_))
    ));
    let line = vec![b' '; MAX_PLUGIN_LINE_BYTES + 1];
    assert!(matches!(
        decode_plugin_message(&line),
        Err(ContractError::LineTooLarge { .. })
    ));
}

#[test]
fn credential_shaped_plugin_output_is_rejected() -> TestResult {
    let value = serde_json::to_value(PluginMessage::Ready {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        plugin: descriptor()?,
    })?;
    for field in [
        "control_token",
        "client_secret",
        "bearer_token",
        "session_cookie",
        "x-api-key",
        "x-genesis-lease",
        "x_genesis_lease",
        "x-amz-security-token",
        "x-functions-key",
        "ocp-apim-subscription-key",
        "cf-access-jwt-assertion",
        "x-session-id",
        "proxy_authorization",
        "auth_token",
        "session_token",
    ] {
        let mut candidate = value.clone();
        candidate["plugin"][field] = Value::String("must-not-land".to_string());
        let error = decode_plugin_message(&serde_json::to_vec(&candidate)?)
            .err()
            .ok_or("credential output must fail")?;
        assert!(matches!(error, ContractError::SensitiveField { .. }));
        assert!(error.to_string().contains(field));
    }
    let mut headers = value;
    headers["request_headers"] = serde_json::json!([["Authorization", "Bearer must-not-land"]]);
    assert!(matches!(
        decode_plugin_message(&serde_json::to_vec(&headers)?),
        Err(ContractError::SensitiveField { .. })
    ));
    Ok(())
}

#[test]
fn invalid_identifiers_and_versions_fail_during_deserialization() {
    assert!(PluginId::new("Example").is_err());
    assert!(PluginId::new("example").is_err());
    assert!(PluginId::new("ai..example").is_err());
    assert!(ProtocolId::new("MCP").is_err());
    assert!(PluginVersion::new("1.0.0 dirty").is_err());
    assert!(PluginVersion::new(".").is_err());
    assert!(PluginVersion::new("+++").is_err());
    assert!(TimestampMs::new(0).is_err());
    assert!(TimestampMs::new(MAX_JSON_SAFE_INTEGER + 1).is_err());
}

#[test]
fn observation_limit_is_enforced() -> TestResult {
    let observation = Observation {
        id: "observation-1".to_string(),
        observed_at_ms: TimestampMs::new(1)?,
        protocol: ProtocolId::new("example")?,
        kind: "message".to_string(),
        summary: "example message".to_string(),
        severity: Severity::Info,
        direction: Direction::ClientToServer,
        correlation: Correlation::default(),
        participants: Vec::new(),
        attributes: BTreeMap::new(),
        facets: Vec::new(),
        evidence: EvidenceRef {
            source: "fixture".to_string(),
            source_schema: "example.events/v1".to_string(),
            source_id: None,
            sequence: None,
            captured_at_ms: TimestampMs::new(1)?,
            completeness: Completeness::Complete,
            redaction: Redaction::None,
            hash_blake3: None,
        },
    };
    let message = PluginMessage::Observations {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        frame_id: "frame-1".to_string(),
        observations: vec![observation; MAX_OBSERVATIONS_PER_FRAME + 1],
    };
    assert!(matches!(
        message.validate(),
        Err(ContractError::TooManyObservations { .. })
    ));
    Ok(())
}

#[test]
fn fully_redacted_frame_cannot_carry_data() -> TestResult {
    let message = HostMessage::Frame {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        frame: CaptureFrame {
            id: "frame-1".to_string(),
            observed_at_ms: TimestampMs::new(1)?,
            source: "fixture".to_string(),
            direction: Direction::Unknown,
            transport: "jsonl".to_string(),
            content: CapturedContent {
                encoding: ContentEncoding::Utf8,
                size_bytes: 6,
                hash_blake3: "0".repeat(64),
                redaction: Redaction::Full,
                truncated: false,
                data: Some("secret".to_string()),
            },
            attributes: BTreeMap::new(),
        },
    };
    assert!(matches!(
        message.validate(),
        Err(ContractError::InvalidField { .. })
    ));
    Ok(())
}

#[test]
fn negotiated_limits_can_be_stricter_than_v1_caps() -> TestResult {
    let message = PluginMessage::Ready {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        plugin: descriptor()?,
    };
    let limits = PluginLimits::new(64, 1)?;
    assert!(matches!(
        encode_plugin_message_with_limits(&message, &limits),
        Err(ContractError::LineTooLarge { maximum: 64, .. })
    ));
    assert!(PluginLimits::new(MAX_PLUGIN_LINE_BYTES + 1, 1).is_err());
    Ok(())
}

#[test]
fn metric_values_must_be_finite() {
    let facet = Facet::Metric {
        name: "latency".to_string(),
        value: f64::NAN,
        unit: Some("ms".to_string()),
    };
    assert!(matches!(
        facet.validate(),
        Err(ContractError::InvalidField {
            field: "metric value",
            ..
        })
    ));
}
