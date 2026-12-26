//! The console's Nexus report fixture must stay contract-true: every
//! observation and diagnostic in it decodes through the SDK validators, so
//! the workbench screenshots prove rendering of data the real plugin host
//! could produce.

use genesis_wiretap::plugin_sdk::{PluginMessage, decode_plugin_message};

const NEXUS_REPORT: &str = include_str!("fixtures/console/nexus-report.json");

#[test]
fn nexus_console_fixture_observations_are_contract_valid() -> Result<(), Box<dyn std::error::Error>>
{
    let report: serde_json::Value = serde_json::from_str(NEXUS_REPORT)?;
    let observations = report["observations"]
        .as_array()
        .ok_or("observations array")?;
    assert_eq!(observations.len(), 3);
    let message = serde_json::json!({
        "type": "observations",
        "schema": "ai.tempext.genesis-wiretap.plugin/v1",
        "frame_id": "fixture",
        "observations": observations,
    });
    let mut line = serde_json::to_vec(&message)?;
    line.push(b'\n');
    let decoded = decode_plugin_message(&line)?;
    let PluginMessage::Observations { observations, .. } = decoded else {
        return Err("fixture must decode as observations".into());
    };
    // The fixture deliberately carries the cross-protocol signals the
    // console screens must render: coordinator mediation, claimed identity,
    // a task lane, a retryable failure facet, and an evidence gap.
    assert!(observations.iter().any(|observation| {
        observation
            .participants
            .iter()
            .any(|participant| format!("{:?}", participant.identity) == "Claimed")
    }));
    assert!(
        observations
            .iter()
            .any(|observation| format!("{:?}", observation.evidence.completeness) == "Gap")
    );

    let diagnostic = serde_json::json!({
        "type": "diagnostic",
        "schema": "ai.tempext.genesis-wiretap.plugin/v1",
        "diagnostic": report["diagnostics"][0],
    });
    let mut line = serde_json::to_vec(&diagnostic)?;
    line.push(b'\n');
    assert!(matches!(
        decode_plugin_message(&line)?,
        PluginMessage::Diagnostic { .. }
    ));
    Ok(())
}
