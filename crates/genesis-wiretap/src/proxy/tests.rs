use super::*;
use crate::connectors::{ConsoleAssets, LintRule, Shape};

fn assets() -> ConsoleAssets {
    ConsoleAssets {
        id: "opencode".to_string(),
        version: "0.1.0".to_string(),
        shapes: vec![Shape {
            name: "health".to_string(),
            test_field: Some("healthy".to_string()),
            all_of: Vec::new(),
            note: "the service reports itself".to_string(),
        }],
        lint: vec![LintRule {
            id: "console.http.server-error".to_string(),
            severity: "bad".to_string(),
            when: "http_status_at_least".to_string(),
            params: serde_json::Map::from_iter([("status".to_string(), serde_json::json!(500))]),
            group: Some("http-status".to_string()),
            message: "HTTP {status} server error".to_string(),
        }],
    }
}

/// Parse the asset blob the served page actually carries.
fn served_assets(html: &str) -> std::io::Result<serde_json::Value> {
    let marker = r#"id="connector-assets">"#;
    let start = html
        .find(marker)
        .map(|at| at + marker.len())
        .ok_or_else(|| std::io::Error::other("connector-assets element missing"))?;
    let rest = &html[start..];
    let end = rest
        .find("</script>")
        .ok_or_else(|| std::io::Error::other("connector-assets element unclosed"))?;
    serde_json::from_str(&rest[..end])
        .map_err(|error| std::io::Error::other(format!("asset blob is not JSON: {error}")))
}

#[test]
fn console_html_without_assets_carries_an_empty_asset_set() -> std::io::Result<()> {
    let html = console_html(None);
    assert!(
        !html.contains(CONSOLE_ASSETS_PLACEHOLDER),
        "the placeholder must be substituted, not served raw"
    );
    let blob = served_assets(&html)?;
    assert!(blob["id"].is_null(), "{blob}");
    assert_eq!(blob["shapes"].as_array().map(Vec::len), Some(0), "{blob}");
    assert_eq!(blob["lint"].as_array().map(Vec::len), Some(0), "{blob}");
    Ok(())
}

#[test]
fn console_html_with_assets_carries_the_id_a_shape_and_a_rule() -> std::io::Result<()> {
    let assets = assets();
    let html = console_html(Some(&assets));
    assert!(!html.contains(CONSOLE_ASSETS_PLACEHOLDER));
    let blob = served_assets(&html)?;
    let expected =
        serde_json::to_value(&assets).map_err(|error| std::io::Error::other(error.to_string()))?;
    assert_eq!(blob, expected, "the served blob must round-trip the assets");
    Ok(())
}

#[test]
fn console_html_escapes_markup_that_reached_the_serializer() -> std::io::Result<()> {
    let mut crafted = assets();
    crafted.shapes[0].name = "a&b<c>d".to_string();
    let html = console_html(Some(&crafted));
    assert!(
        html.contains(r#""name":"a\u0026b\u003cc\u003ed""#),
        "the blob must be escaped for a script context"
    );
    assert!(
        !html.contains("a&b<c>d"),
        "raw markup reached the served page"
    );
    assert!(
        !html.contains("</script><script"),
        "a crafted value closed the element it sits in"
    );
    // Escaping must be lossless: the page's own JSON parse yields the text.
    let blob = served_assets(&html)?;
    assert_eq!(
        blob["shapes"][0]["name"].as_str(),
        Some("a&b<c>d"),
        "the decoded blob must carry the original text"
    );
    Ok(())
}

#[test]
fn a_state_built_with_console_assets_serves_them() -> std::io::Result<()> {
    let log = Arc::new(WireLog::new(None)?);
    let state = ProxyState::new("http://127.0.0.1:1".to_string(), log, None)
        .map_err(std::io::Error::other)?
        .with_console_assets(Arc::new(assets()));
    let page = console_html(state.console_assets.as_deref());
    let blob = served_assets(&page)?;
    assert_eq!(blob["id"].as_str(), Some("opencode"));
    assert_eq!(blob["shapes"].as_array().map(Vec::len), Some(1));
    Ok(())
}

#[tokio::test]
async fn lagged_feed_receiver_resumes_with_later_events() -> Result<(), String> {
    let log = WireLog::new(None).map_err(|error| error.to_string())?;
    let mut feed = log.subscribe();
    for seq in 0..1025u64 {
        log.emit(&WireEvent::Note {
            seq,
            t: 0,
            text: format!("burst-{seq}"),
        });
    }
    let resumed = console::next_feed_line(&mut feed)
        .await
        .ok_or_else(|| "a lagged feed must resume, not close the socket".to_string())?;
    match serde_json::from_str::<WireEvent>(&resumed).map_err(|error| error.to_string())? {
        WireEvent::Note { seq, t: _, text } => {
            assert!(seq >= 1, "the dropped prefix stays dropped: seq={seq}");
            assert_eq!(text, format!("burst-{seq}"), "events resume in order");
        }
        other => return Err(format!("expected a note event, got {other:?}")),
    }
    let next = console::next_feed_line(&mut feed)
        .await
        .ok_or_else(|| "the feed closed after a lag".to_string())?;
    match serde_json::from_str::<WireEvent>(&next).map_err(|error| error.to_string())? {
        WireEvent::Note { seq, .. } => assert!(seq >= 1),
        other => return Err(format!("expected a note event, got {other:?}")),
    }
    // Only a closed sender ends the feed loop.
    drop(log);
    const MAX_DRAINED: usize = 4096;
    let mut closed = false;
    for _ in 0..MAX_DRAINED {
        if console::next_feed_line(&mut feed).await.is_none() {
            closed = true;
            break;
        }
    }
    assert!(closed, "a closed feed never reported closed");
    Ok(())
}

#[test]
fn proxy_state_trim_idle_reclaims_empty_recents_and_broadcast_ring() -> Result<(), String> {
    let log = Arc::new(WireLog::new(None).map_err(|error| error.to_string())?);
    let state = ProxyState::new("http://127.0.0.1:1".to_string(), log, None)?;
    {
        let mut recents = state
            .recents
            .lock()
            .map_err(|error| format!("recents lock poisoned: {error}"))?;
        recents.reserve(256);
        assert!(recents.capacity() >= 256);
    }
    state.trim_idle();
    let cap = state
        .recents
        .lock()
        .map_err(|error| format!("recents lock poisoned: {error}"))?
        .capacity();
    assert_eq!(cap, 0, "trim_idle must reclaim empty recents capacity");
    assert_eq!(state.log.broadcast_queued_bytes(), 0);
    Ok(())
}
