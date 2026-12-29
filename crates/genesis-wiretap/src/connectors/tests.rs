use std::path::{Component, Path, PathBuf};

use super::console::asset_objects;
use super::loader::validate_jsonl;
use super::*;

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(label: &str) -> std::io::Result<Self> {
        let path =
            std::env::temp_dir().join(format!("wiretap-connectors-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, body: &str) -> std::io::Result<PathBuf> {
        let target = self.0.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, body)?;
        Ok(target)
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const GOOD_MANIFEST: &str = r#"
id = "probe"
name = "Probe Application"
version = "0.1.0"
owner_repo = "tempext.ai/genesis-wiretap"
protocols = ["model-context-protocol"]
profile = "mcp"
transports = ["stdio"]
blind_spots = ["no raw PTY bytes; control exchanges only"]

[[scripts]]
name = "health"
purpose = "the service answers and reports itself"

[[compare]]
name = "parity"
red_control = "parity-mutant"
red_control_note = "one character of the status field differs"
"#;

const GOOD_SHAPES: &str = "{\"name\":\"health\",\"test_field\":\"healthy\",\"note\":\"the service reports itself\"}\n\
    {\"name\":\"bare location\",\"all_of\":[\"directory\",\"project\"],\"note\":\"a directory and project pair\"}\n";

const GOOD_LINT: &str = "{\"id\":\"probe.http.server-error\",\"severity\":\"bad\",\"when\":\"http_status_at_least\",\"params\":{\"status\":500},\"group\":\"http-status\",\"message\":\"HTTP {status} server error\"}\n\
    {\"id\":\"probe.verdict.divergence\",\"severity\":\"bad\",\"when\":\"verdict_outcome_not\",\"params\":{\"outcome\":\"identical\"},\"message\":\"comparator: {outcome} — {reasons}\"}\n";

fn good_connector(root: &TestRoot) -> std::io::Result<()> {
    root.write("probe/connector.toml", GOOD_MANIFEST)?;
    root.write("probe/shapes.jsonl", GOOD_SHAPES)?;
    root.write("probe/lint.jsonl", GOOD_LINT)?;
    root.write(
        "probe/scripts/health.jsonl",
        "{\"name\":\"health\",\"path\":\"/health\"}\n",
    )?;
    root.write(
        "probe/requests/parity.jsonl",
        "{\"method\":\"GET\",\"path\":\"/health\"}\n",
    )?;
    root.write(
        "probe/requests/parity-mutant.jsonl",
        "{\"method\":\"GET\",\"path\":\"/health\"}\n",
    )?;
    Ok(())
}

#[test]
fn a_valid_connector_loads_with_its_assets_and_blind_spots() -> std::io::Result<()> {
    let root = TestRoot::new("valid")?;
    good_connector(&root)?;
    let roots = vec![root.path().to_path_buf()];
    let connector = find(&roots, "probe")
        .map_err(|error| std::io::Error::other(format!("expected connector to load: {error}")))?;
    assert_eq!(connector.manifest.id, "probe");
    assert_eq!(connector.manifest.profile.as_deref(), Some("mcp"));
    assert_eq!(connector.manifest.blind_spots.len(), 1);
    assert_eq!(
        connector.assets,
        vec![
            "lint.jsonl".to_string(),
            "requests/parity-mutant.jsonl".to_string(),
            "requests/parity.jsonl".to_string(),
            "scripts/health.jsonl".to_string(),
            "shapes.jsonl".to_string(),
        ]
    );
    assert!(connector.missing_assets().is_empty());
    let (report, code) = check(&roots, "probe");
    assert_eq!(code, 0, "{report}");
    assert!(report.contains("OK"), "{report}");

    let listed = load_all(root.path())
        .map_err(|error| std::io::Error::other(format!("expected root to list: {error}")))?;
    assert_eq!(listed.len(), 1);
    Ok(())
}

#[test]
fn a_malformed_manifest_is_refused_with_a_typed_error() -> std::io::Result<()> {
    let root = TestRoot::new("malformed")?;
    root.write("probe/connector.toml", "id = \"probe\"\nname = ")?;
    let roots = vec![root.path().to_path_buf()];
    let outcome = find(&roots, "probe");
    let Err(ConnectorError::InvalidManifest { path, .. }) = outcome else {
        return Err(std::io::Error::other(format!(
            "expected InvalidManifest, got {outcome:?}"
        )));
    };
    assert_eq!(path, "connector.toml");
    let (report, code) = check(&roots, "probe");
    assert_eq!(code, 1, "{report}");
    Ok(())
}

#[test]
fn a_manifest_without_blind_spots_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("blind")?;
    root.write(
        "probe/connector.toml",
        "id = \"probe\"\nname = \"P\"\nversion = \"0.1.0\"\nblind_spots = []\n",
    )?;
    let roots = vec![root.path().to_path_buf()];
    let outcome = find(&roots, "probe");
    let Err(ConnectorError::InvalidManifest { reason, .. }) = outcome else {
        return Err(std::io::Error::other(format!(
            "expected InvalidManifest, got {outcome:?}"
        )));
    };
    assert!(reason.contains("blind_spots"), "{reason}");
    Ok(())
}

#[test]
fn a_compare_corpus_without_a_red_control_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("nored")?;
    root.write(
        "probe/connector.toml",
        "id = \"probe\"\nname = \"P\"\nversion = \"0.1.0\"\n\
         blind_spots = [\"none stated\"]\n\n\
         [[compare]]\nname = \"parity\"\nred_control = \"\"\n",
    )?;
    let roots = vec![root.path().to_path_buf()];
    let outcome = find(&roots, "probe");
    let Err(ConnectorError::MissingRedControl { corpus }) = outcome else {
        return Err(std::io::Error::other(format!(
            "expected MissingRedControl, got {outcome:?}"
        )));
    };
    assert_eq!(corpus, "parity");

    // A corpus naming itself as its own control is the same defect wearing
    // a disguise, and is refused too.
    let root = TestRoot::new("selfred")?;
    root.write(
        "probe/connector.toml",
        "id = \"probe\"\nname = \"P\"\nversion = \"0.1.0\"\n\
         blind_spots = [\"none stated\"]\n\n\
         [[compare]]\nname = \"parity\"\nred_control = \"parity\"\n",
    )?;
    let roots = vec![root.path().to_path_buf()];
    let outcome = find(&roots, "probe");
    let Err(ConnectorError::InvalidManifest { reason, .. }) = outcome else {
        return Err(std::io::Error::other(format!(
            "expected InvalidManifest, got {outcome:?}"
        )));
    };
    assert!(reason.contains("own red control"), "{reason}");
    Ok(())
}

#[test]
fn a_declared_asset_that_is_not_shipped_fails_check() -> std::io::Result<()> {
    let root = TestRoot::new("missing")?;
    root.write("probe/connector.toml", GOOD_MANIFEST)?;
    // Ship the corpus but not its red control.
    root.write(
        "probe/requests/parity.jsonl",
        "{\"method\":\"GET\",\"path\":\"/health\"}\n",
    )?;
    let roots = vec![root.path().to_path_buf()];
    let connector = find(&roots, "probe").map_err(|error| {
        std::io::Error::other(format!("manifest is valid, so it should load: {error}"))
    })?;
    let missing = connector.missing_assets();
    assert!(
        missing.contains(&"requests/parity-mutant.jsonl".to_string()),
        "{missing:?}"
    );
    assert!(
        missing.contains(&"scripts/health.jsonl".to_string()),
        "{missing:?}"
    );
    let (report, code) = check(&roots, "probe");
    assert_eq!(code, 1, "{report}");
    assert!(report.contains("declared but not shipped"), "{report}");
    Ok(())
}

#[test]
fn asset_readers_never_hide_overflow_behind_blank_lines() -> Result<(), ConnectorError> {
    let mut text = "\n".repeat(MAX_ASSET_BYTES - 2);
    text.push_str("{}");
    validate_jsonl(&text, "fixture")?;
    let objects = asset_objects(&text, "fixture")?;
    assert_eq!(
        objects.first().map(|item| item.0),
        Some(MAX_ASSET_BYTES - 1)
    );
    text.push('\n');
    assert!(validate_jsonl(&text, "fixture").is_err());
    assert!(asset_objects(&text, "fixture").is_err());
    Ok(())
}

#[test]
fn an_asset_above_its_byte_bound_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("oversize")?;
    good_connector(&root)?;
    const PAD_LINE: &str = "{\"pad\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n";
    let oversized = PAD_LINE.repeat(MAX_ASSET_BYTES / PAD_LINE.len() + 1);
    assert!(oversized.len() > MAX_ASSET_BYTES);
    root.write("probe/fixtures/big.jsonl", &oversized)?;
    let roots = vec![root.path().to_path_buf()];
    let outcome = find(&roots, "probe");
    let Err(ConnectorError::Unreadable { path, reason }) = outcome else {
        return Err(std::io::Error::other(format!(
            "expected Unreadable, got {outcome:?}"
        )));
    };
    assert_eq!(path, "fixtures/big.jsonl");
    assert!(reason.contains("byte bound"), "{reason}");
    Ok(())
}

#[test]
fn an_asset_that_is_not_jsonl_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("notjsonl")?;
    good_connector(&root)?;
    root.write("probe/fixtures/bad.jsonl", "this is not json\n")?;
    let roots = vec![root.path().to_path_buf()];
    let outcome = find(&roots, "probe");
    let Err(ConnectorError::InvalidAsset { path, .. }) = outcome else {
        return Err(std::io::Error::other(format!(
            "expected InvalidAsset, got {outcome:?}"
        )));
    };
    assert_eq!(path, "fixtures/bad.jsonl");
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_symlink_escaping_the_root_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("symlink")?;
    good_connector(&root)?;
    // A secret outside the library, reached by a link inside it.
    let outside = std::env::temp_dir().join(format!(
        "wiretap-connectors-outside-{}.jsonl",
        std::process::id()
    ));
    std::fs::write(&outside, "{\"secret\":\"parent-secret-canary\"}\n")?;
    let link = root.path().join("probe/fixtures/escape.jsonl");
    std::fs::create_dir_all(root.path().join("probe/fixtures"))?;
    std::os::unix::fs::symlink(&outside, &link)?;

    let roots = vec![root.path().to_path_buf()];
    let outcome = find(&roots, "probe");
    let _ = std::fs::remove_file(&outside);
    let Err(error) = outcome else {
        return Err(std::io::Error::other(format!(
            "expected Containment, got {outcome:?}"
        )));
    };
    let rendered = error.to_string();
    let ConnectorError::Containment { path, reason } = error else {
        return Err(std::io::Error::other(format!(
            "expected Containment, got {error:?}"
        )));
    };
    assert_eq!(path, "fixtures/escape.jsonl");
    assert!(!reason.contains("parent-secret-canary"), "{reason}");
    // The refusal must not leak what the link pointed at.
    assert!(
        !rendered.contains("parent-secret-canary"),
        "the error text leaked the linked file: {rendered}"
    );
    Ok(())
}

#[test]
fn an_unknown_connector_and_a_bad_id_are_distinct_refusals() -> std::io::Result<()> {
    let root = TestRoot::new("unknown")?;
    good_connector(&root)?;
    let roots = vec![root.path().to_path_buf()];
    let missing = find(&roots, "nope");
    let Err(ConnectorError::NotFound { id }) = missing else {
        return Err(std::io::Error::other(format!(
            "expected NotFound, got {missing:?}"
        )));
    };
    assert_eq!(id, "nope");
    let mut refused_bad_ids = 0usize;
    for bad in ["../escape", "Probe", "probe/x", "-probe", ""] {
        let outcome = find(&roots, bad);
        if !matches!(outcome, Err(ConnectorError::InvalidId { .. })) {
            return Err(std::io::Error::other(format!(
                "expected InvalidId for {bad:?}, got {outcome:?}"
            )));
        }
        refused_bad_ids += 1;
    }
    assert_eq!(refused_bad_ids, 5);
    Ok(())
}

#[test]
fn search_roots_prefers_an_explicit_directory() {
    assert_eq!(
        search_roots(Some("/tmp/lib")),
        vec![PathBuf::from("/tmp/lib")]
    );
    assert_eq!(search_roots(None), vec![PathBuf::from("connectors")]);
}

#[test]
fn an_explicit_root_with_a_parent_component_still_resolves_a_connector() -> std::io::Result<()> {
    let root = TestRoot::new("parentdir")?;
    good_connector(&root)?;
    let nested = root.path().join("nested");
    std::fs::create_dir_all(&nested)?;
    // Exactly the shape the Playwright config passes: a real directory
    // followed by a parent component.
    let explicit = format!("{}/../", nested.display());
    let roots = search_roots(Some(&explicit));
    let connector = find(&roots, "probe").map_err(|error| {
        std::io::Error::other(format!(
            "a parent component in an explicit root must still resolve: {error}"
        ))
    })?;
    assert_eq!(connector.manifest.id, "probe");
    assert!(
        !roots[0]
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    );
    Ok(())
}

#[test]
fn console_lint_tokens_match_the_asset_that_evaluates_them() {
    // The console's evaluator and this loader must agree on the token set,
    // or the loader admits a rule the console silently drops. Read the
    // tokens back out of the asset rather than trusting the constant.
    let console = crate::proxy::CONSOLE_HTML;
    let mut implemented: Vec<String> = Vec::new();
    for fragment in console.split("case \"").skip(1) {
        if let Some(token) = fragment.split('"').next()
            && !token.is_empty()
            && token
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            && !implemented.iter().any(|seen| seen == token)
        {
            implemented.push(token.to_string());
        }
    }
    implemented.sort();
    let mut declared: Vec<String> = KNOWN_LINT_TOKENS.iter().map(|t| (*t).to_string()).collect();
    declared.sort();
    assert_eq!(
        declared, implemented,
        "KNOWN_LINT_TOKENS and the console's ruleFires switch disagree; a token in one \
         and not the other is a rule that cannot fire or a rule refused for no reason"
    );
}

#[test]
fn a_lint_rule_the_console_cannot_evaluate_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("unknowntoken")?;
    good_connector(&root)?;
    root.write(
        "probe/lint.jsonl",
        "{\"id\":\"probe.invented\",\"severity\":\"bad\",\"when\":\"invention_without_follower\",\"message\":\"unverified action\"}\n",
    )?;
    let roots = vec![root.path().to_path_buf()];
    // The typed lint parse runs where the console's assets are read, which
    // is the path `check` exercises.
    let outcome = console_assets(&roots, "probe");
    let Err(ConnectorError::InvalidAsset { path, reason }) = outcome else {
        return Err(std::io::Error::other(format!(
            "expected InvalidAsset, got {outcome:?}"
        )));
    };
    assert_eq!(path, "lint.jsonl");
    assert!(reason.contains("not one the console evaluates"), "{reason}");
    assert!(reason.contains("body_contains"), "{reason}");
    let (report, code) = check(&roots, "probe");
    assert_eq!(code, 1, "{report}");
    assert!(report.contains("lint.jsonl"), "{report}");
    Ok(())
}

#[test]
fn the_cross_exchange_and_header_tokens_are_accepted() -> std::io::Result<()> {
    // The four tokens xfxd9n.6 adds must round-trip through the loader:
    // each one is in KNOWN_LINT_TOKENS, the console's ruleFires switch
    // implements it, and a lint.jsonl naming it parses without error.
    let root = TestRoot::new("xfxtokens")?;
    good_connector(&root)?;
    root.write(
        "probe/lint.jsonl",
        "{\"id\":\"probe.session\",\"severity\":\"bad\",\"when\":\"http_request_after_initialize_without_session_id\",\"message\":\"no session id\"}\n\
         {\"id\":\"probe.protocol\",\"severity\":\"warn\",\"when\":\"protocol_version_header_disagrees_with_negotiated\",\"message\":\"protocol mismatch\"}\n\
         {\"id\":\"probe.before\",\"severity\":\"bad\",\"when\":\"tools_call_before_initialize\",\"message\":\"call before init\"}\n\
         {\"id\":\"probe.unverified\",\"severity\":\"bad\",\"when\":\"interact_without_get_screen\",\"message\":\"no get_screen\"}\n",
    )?;
    let roots = vec![root.path().to_path_buf()];
    let connector = console_assets(&roots, "probe").map_err(|error| {
        std::io::Error::other(format!("the four xfxd9n.6 tokens must load: {error}"))
    })?;
    assert_eq!(connector.lint.len(), 4, "{:?}", connector.lint);
    let ids: Vec<&str> = connector.lint.iter().map(|r| r.id.as_str()).collect();
    assert!(ids.contains(&"probe.session"), "{ids:?}");
    assert!(ids.contains(&"probe.protocol"), "{ids:?}");
    assert!(ids.contains(&"probe.before"), "{ids:?}");
    assert!(ids.contains(&"probe.unverified"), "{ids:?}");
    let (report, code) = check(&roots, "probe");
    assert_eq!(code, 0, "{report}");
    Ok(())
}

#[test]
fn the_committed_mcp_connector_uses_the_cross_exchange_tokens() -> std::io::Result<()> {
    // Guard the committed mcp connector: HISTORY [041] refused three
    // session-contract rules; HISTORY [042] moves them back in with new
    // evaluator tokens. If someone reverts one to an inert token without
    // restoring the evaluator, the rule is a clean capture in disguise
    // and this test catches it.
    let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = crate_root
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| std::io::Error::other("workspace root not found"))?;
    let library_root = workspace_root.join("connectors");
    let roots = vec![library_root];
    let connector = console_assets(&roots, "mcp").map_err(|error| {
        std::io::Error::other(format!("the committed mcp connector must load: {error}"))
    })?;
    let by_when: Vec<&str> = connector.lint.iter().map(|r| r.when.as_str()).collect();
    assert!(
        by_when.contains(&"http_request_after_initialize_without_session_id"),
        "the session-missing rule must be live: {by_when:?}"
    );
    assert!(
        by_when.contains(&"protocol_version_header_disagrees_with_negotiated"),
        "the protocol-mismatch rule must be live: {by_when:?}"
    );
    assert!(
        by_when.contains(&"tools_call_before_initialize"),
        "the call-before-init rule must be live: {by_when:?}"
    );
    Ok(())
}

#[test]
fn an_asset_name_resolves_to_the_file_the_connector_ships() -> std::io::Result<()> {
    let root = TestRoot::new("resolve")?;
    good_connector(&root)?;
    let roots = vec![root.path().to_path_buf()];

    let script = resolve_asset(&roots, "probe", AssetKind::Script, "health")
        .map_err(|error| std::io::Error::other(format!("expected health to resolve: {error}")))?;
    assert!(script.ends_with("probe/scripts/health.jsonl"), "{script:?}");
    assert!(script.is_file());

    let corpus = resolve_asset(&roots, "probe", AssetKind::Requests, "parity")
        .map_err(|error| std::io::Error::other(format!("expected parity to resolve: {error}")))?;
    assert!(
        corpus.ends_with("probe/requests/parity.jsonl"),
        "{corpus:?}"
    );
    Ok(())
}

#[test]
fn a_path_given_where_a_name_belongs_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("pathname")?;
    good_connector(&root)?;
    let roots = vec![root.path().to_path_buf()];
    // Each of these is a path, not a name. Accepting any of them would mean
    // --connector and an explicit file silently competing.
    let mut refused_count = 0usize;
    for candidate in [
        "scripts/health.jsonl",
        "health.jsonl",
        "../probe/scripts/health",
        "/tmp/health",
    ] {
        let outcome = resolve_asset(&roots, "probe", AssetKind::Script, candidate);
        let Err(ConnectorError::InvalidAsset { reason, .. }) = outcome else {
            return Err(std::io::Error::other(format!(
                "expected a refusal for {candidate:?}, got {outcome:?}"
            )));
        };
        assert!(
            reason.contains("asset name, not a path"),
            "{candidate:?}: {reason}"
        );
        refused_count += 1;
    }
    assert_eq!(refused_count, 4);
    Ok(())
}

#[test]
fn an_unknown_asset_names_what_the_connector_does_ship() -> std::io::Result<()> {
    let root = TestRoot::new("unknownasset")?;
    good_connector(&root)?;
    let roots = vec![root.path().to_path_buf()];
    let outcome = resolve_asset(&roots, "probe", AssetKind::Script, "nope");
    let Err(ConnectorError::InvalidAsset { path, reason }) = outcome else {
        return Err(std::io::Error::other(format!(
            "expected InvalidAsset, got {outcome:?}"
        )));
    };
    assert_eq!(path, "scripts/nope.jsonl");
    assert!(reason.contains("scripts/health.jsonl"), "{reason}");

    let absent = resolve_asset(&roots, "absent", AssetKind::Script, "health");
    let Err(ConnectorError::NotFound { id }) = absent else {
        return Err(std::io::Error::other(format!(
            "expected NotFound, got {absent:?}"
        )));
    };
    assert_eq!(id, "absent");
    Ok(())
}

fn load_assets(root: &TestRoot) -> Result<ConsoleAssets, ConnectorError> {
    console_assets(&[root.path().to_path_buf()], "probe")
}

/// A refusal is an expected outcome in these tests, not a panic.
fn refused(root: &TestRoot, context: &str) -> std::io::Result<ConnectorError> {
    match load_assets(root) {
        Err(error) => Ok(error),
        Ok(_) => Err(std::io::Error::other(format!(
            "{context}: the console assets must be refused"
        ))),
    }
}

fn asset_refusal(error: &ConnectorError) -> std::io::Result<(&str, &str)> {
    match error {
        ConnectorError::InvalidAsset { path, reason } => Ok((path.as_str(), reason.as_str())),
        other => Err(std::io::Error::other(format!(
            "expected InvalidAsset, got {other:?}"
        ))),
    }
}

#[test]
fn a_console_connector_carries_the_shapes_and_lint_it_ships() -> std::io::Result<()> {
    let root = TestRoot::new("consoleassets")?;
    good_connector(&root)?;
    let assets = load_assets(&root).map_err(|error| std::io::Error::other(error.to_string()))?;
    assert_eq!(assets.id, "probe");
    assert_eq!(assets.version, "0.1.0");
    assert_eq!(assets.shapes.len(), 2);
    assert_eq!(assets.lint.len(), 2);
    assert_eq!(assets.shapes[0].name, "health");
    assert_eq!(assets.shapes[0].test_field.as_deref(), Some("healthy"));
    assert_eq!(
        assets.shapes[1].all_of,
        vec!["directory".to_string(), "project".to_string()]
    );
    assert_eq!(assets.lint[0].when, "http_status_at_least");
    assert_eq!(assets.lint[0].group.as_deref(), Some("http-status"));
    assert_eq!(
        assets.lint[0]
            .params
            .get("status")
            .and_then(|value| value.as_u64()),
        Some(500)
    );
    Ok(())
}

#[test]
fn a_lint_rule_carrying_markup_or_a_script_payload_is_refused() -> std::io::Result<()> {
    let mut verified = 0usize;
    for (label, message) in [
        ("markup", "<img src=x onerror=alert(1)>"),
        ("markup", "flip the flag with &amp;"),
        ("script", "JavaScript:window.__XSS_FIRED=1"),
    ] {
        let root = TestRoot::new(&format!("lintpayload-{label}"))?;
        good_connector(&root)?;
        root.write(
            "probe/lint.jsonl",
            &format!(
                "{{\"id\":\"probe.xss\",\"severity\":\"bad\",\"when\":\"body_contains\",\
                 \"params\":{{\"text\":\"x\"}},\"message\":\"{message}\"}}\n"
            ),
        )?;
        // List and show stay permissive: the refusal belongs to the
        // console path, not to loading.
        assert!(
            find(&[root.path().to_path_buf()], "probe").is_ok(),
            "{label}: the connector must still load for list/show"
        );
        let error = refused(&root, label)?;
        let (path, reason) = asset_refusal(&error)?;
        assert_eq!(path, "lint.jsonl", "{label}: {reason}");
        assert!(reason.contains("line 1"), "{label}: {reason}");
        verified += 1;
    }
    assert_eq!(verified, 3);
    Ok(())
}

#[test]
fn a_shape_naming_no_field_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("shapefield")?;
    good_connector(&root)?;
    root.write(
        "probe/shapes.jsonl",
        "{\"name\":\"health\",\"note\":\"no path\"}\n",
    )?;
    let error = refused(&root, "shape with no field")?;
    let (path, reason) = asset_refusal(&error)?;
    assert_eq!(path, "shapes.jsonl");
    assert!(reason.contains("line 1"), "{reason}");
    assert!(reason.contains("no field"), "{reason}");
    Ok(())
}

#[test]
fn check_fails_on_a_markup_lint_rule_and_passes_on_a_clean_connector() -> std::io::Result<()> {
    let clean = TestRoot::new("checkclean")?;
    good_connector(&clean)?;
    let roots = vec![clean.path().to_path_buf()];
    let (report, code) = check(&roots, "probe");
    assert_eq!(code, 0, "{report}");
    assert!(report.contains("OK"), "{report}");

    let dirty = TestRoot::new("checkdirty")?;
    good_connector(&dirty)?;
    dirty.write(
        "probe/lint.jsonl",
        "{\"id\":\"probe.xss\",\"severity\":\"bad\",\"when\":\"body_contains\",\
         \"params\":{\"text\":\"x\"},\"message\":\"<img src=x onerror=alert(1)>\"}\n",
    )?;
    let roots = vec![dirty.path().to_path_buf()];
    let (report, code) = check(&roots, "probe");
    assert_eq!(code, 1, "{report}");
    assert!(report.contains("lint.jsonl"), "{report}");
    assert!(report.contains("line 1"), "{report}");
    assert!(!report.contains("declared but not shipped"), "{report}");
    Ok(())
}

#[test]
fn an_unknown_lint_severity_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("severity")?;
    good_connector(&root)?;
    root.write(
        "probe/lint.jsonl",
        "{\"id\":\"probe.x\",\"severity\":\"error\",\"when\":\"body_contains\",\
         \"message\":\"boom\"}\n",
    )?;
    let error = refused(&root, "unknown severity")?;
    let (path, reason) = asset_refusal(&error)?;
    assert_eq!(path, "lint.jsonl");
    assert!(reason.contains("severity"), "{reason}");
    Ok(())
}

#[test]
fn markup_nested_in_lint_params_is_refused() -> std::io::Result<()> {
    let root = TestRoot::new("lintparams")?;
    good_connector(&root)?;
    root.write(
        "probe/lint.jsonl",
        "{\"id\":\"probe.xss\",\"severity\":\"bad\",\"when\":\"body_contains\",\
         \"params\":{\"text\":\"<img src=x onerror=alert(1)>\"},\"message\":\"probe\"}\n",
    )?;
    let error = refused(&root, "markup nested in lint params")?;
    let (path, reason) = asset_refusal(&error)?;
    assert_eq!(path, "lint.jsonl");
    assert!(reason.contains("line 1"), "{reason}");
    assert!(reason.contains("markup character"), "{reason}");
    Ok(())
}

#[test]
fn all_builtin_connectors_validate_and_pass_check() -> Result<(), ConnectorError> {
    let builtins = builtin_connectors()?;
    #[cfg(not(feature = "internal-fleet"))]
    assert_eq!(builtins.len(), 18, "expected 18 public presets");

    let lookup = LookupRoots {
        fs_roots: Vec::new(),
        include_builtins: true,
    };
    for connector in &builtins {
        assert_eq!(connector.source, ConnectorSource::BuiltIn);
        assert!(
            connector.missing_assets().is_empty(),
            "{} missing assets: {:?}",
            connector.manifest.id,
            connector.missing_assets()
        );
        let (report, code) = check_in_catalog(&lookup, &connector.manifest.id);
        assert_eq!(code, 0, "{} failed check:\n{report}", connector.manifest.id);
        let assets = console_assets_in_catalog(&lookup, &connector.manifest.id)?;
        assert_eq!(assets.id, connector.manifest.id);
        assert!(!assets.lint.is_empty(), "{} has no lint rules", assets.id);
    }

    let presets = builtin_console_presets();
    assert_eq!(presets.len(), builtins.len());
    for (id, rule_name) in [
        ("webui-axum-tower", "slow-backend"),
        ("webui-nginx", "disable-buffering"),
        ("llm-providers", "rate-limit-429"),
    ] {
        let engine = load_rule_preset(&lookup, id, rule_name)?;
        assert!(engine.rule_count() >= 1, "{id}/{rule_name} had no rules");
    }
    Ok(())
}

#[test]
fn four_tier_catalog_precedence_and_explicit_isolation() -> std::io::Result<()> {
    let ws = TestRoot::new("tier-ws")?;
    let explicit = TestRoot::new("tier-explicit")?;
    ws.write(
        "webui-nginx/connector.toml",
        "id = \"webui-nginx\"\nname = \"Workspace Nginx Override\"\nversion = \"9.9.9\"\nblind_spots = [\"override\"]\n",
    )?;

    let layered = LookupRoots {
        fs_roots: vec![(ConnectorSource::Workspace, ws.path().to_path_buf())],
        include_builtins: true,
    };
    let merged = load_catalog(&layered).map_err(|e| std::io::Error::other(e.to_string()))?;
    assert!(merged.len() >= 18);
    let nginx = merged
        .iter()
        .find(|c| c.manifest.id == "webui-nginx")
        .ok_or_else(|| std::io::Error::other("webui-nginx missing"))?;
    assert_eq!(nginx.source, ConnectorSource::Workspace);
    assert_eq!(nginx.manifest.version, "9.9.9");

    let anthropic = merged
        .iter()
        .find(|c| c.manifest.id == "anthropic")
        .ok_or_else(|| std::io::Error::other("anthropic built-in missing"))?;
    assert_eq!(anthropic.source, ConnectorSource::BuiltIn);

    // Explicit `--connectors-dir` must stay strictly isolated (zero built-ins).
    let isolated = LookupRoots::explicit_dir(explicit.path().to_path_buf());
    let empty_list = load_catalog(&isolated).map_err(|e| std::io::Error::other(e.to_string()))?;
    assert!(empty_list.is_empty());
    assert!(matches!(
        find_in_catalog(&isolated, "anthropic"),
        Err(ConnectorError::NotFound { .. })
    ));
    Ok(())
}

#[test]
fn connectors_init_scaffolds_forks_and_refuses_overwrite_or_traversal() -> std::io::Result<()> {
    let out = TestRoot::new("init-out")?;
    let lookup = LookupRoots {
        fs_roots: Vec::new(),
        include_builtins: true,
    };

    // Scaffold fresh custom connector.
    let created = init_connector(&lookup, "my-service", None, out.path())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    assert!(created.join("connector.toml").is_file());
    let (report, code) = check(&[out.path().to_path_buf()], "my-service");
    assert_eq!(code, 0, "{report}");

    // Fork a built-in connector including its bundled rules/*.toml preset.
    let forked = init_connector(&lookup, "my-axum", Some("webui-axum-tower"), out.path())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    assert!(forked.join("rules/slow-backend.toml").is_file());
    let (fork_report, fork_code) = check(&[out.path().to_path_buf()], "my-axum");
    assert_eq!(fork_code, 0, "{fork_report}");

    // Refuse overwriting an existing connector directory.
    assert!(matches!(
        init_connector(&lookup, "my-axum", None, out.path()),
        Err(ConnectorError::Containment { .. })
    ));
    // Refuse parent-directory traversal in target id or output directory.
    assert!(matches!(
        init_connector(&lookup, "../escape", None, out.path()),
        Err(ConnectorError::InvalidId { .. })
    ));
    assert!(matches!(
        init_connector(&lookup, "ok-id", None, Path::new("../outside")),
        Err(ConnectorError::Containment { .. })
    ));
    Ok(())
}

#[test]
fn shared_rust_evaluator_covers_all_ten_new_tokens_positive_and_negative()
-> Result<(), ConnectorError> {
    use crate::log::WireEvent;
    use std::collections::BTreeMap;

    let req = |id, method: &str, path: &str, hdrs: &[(&str, &str)], body: Option<&str>| {
        WireEvent::Request {
            seq: id * 2 - 1,
            t: id * 10,
            id,
            method: method.to_string(),
            path: path.to_string(),
            headers: hdrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect::<BTreeMap<_, _>>(),
            raw_headers: None,
            http_version: Some("HTTP/1.1".to_string()),
            body_base64: None,
            body: body.map(str::to_string),
            side: "client".to_string(),
        }
    };
    let resp =
        |id, status, hdrs: &[(&str, &str)], body: Option<&str>, ms, streamed| WireEvent::Response {
            seq: id * 2,
            t: id * 10 + 1,
            id,
            side: "upstream".to_string(),
            status,
            headers: hdrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect::<BTreeMap<_, _>>(),
            raw_headers: None,
            http_version: Some("HTTP/1.1".to_string()),
            body_base64: None,
            body: body.map(str::to_string),
            ms,
            streamed,
        };

    let lookup = LookupRoots {
        fs_roots: Vec::new(),
        include_builtins: true,
    };

    // 1. cors_preflight_failed + request_body_too_large + sse_buffered_stall + ws_upgrade_failed
    let axum = console_assets_in_catalog(&lookup, "webui-axum-tower")?;
    let bad_events = vec![
        req(
            1,
            "OPTIONS",
            "/api/items",
            &[
                ("origin", "http://localhost:5173"),
                ("access-control-request-method", "POST"),
            ],
            None,
        ),
        resp(1, 204, &[], None, 2.0, false),
        req(2, "POST", "/api/upload", &[], Some("x")),
        resp(2, 413, &[], None, 5.0, false),
        req(3, "GET", "/events", &[], None),
        resp(
            3,
            200,
            &[
                ("content-type", "text/event-stream"),
                ("content-encoding", "gzip"),
            ],
            None,
            10.0,
            true,
        ),
        req(4, "GET", "/ws", &[("upgrade", "websocket")], None),
        resp(4, 400, &[], None, 3.0, false),
    ];
    let axum_findings = evaluate_events(&bad_events, &axum);
    assert!(
        axum_findings[&1]
            .iter()
            .any(|f| f.when == "cors_preflight_failed")
    );
    assert!(
        axum_findings[&2]
            .iter()
            .any(|f| f.when == "request_body_too_large")
    );
    assert!(
        axum_findings[&3]
            .iter()
            .any(|f| f.when == "sse_buffered_stall")
    );
    assert!(
        axum_findings[&4]
            .iter()
            .any(|f| f.when == "ws_upgrade_failed")
    );

    // Negative controls (clean exchanges must NOT fire).
    let good_events = vec![
        req(
            10,
            "OPTIONS",
            "/api/items",
            &[
                ("origin", "http://localhost:5173"),
                ("access-control-request-method", "POST"),
            ],
            None,
        ),
        resp(
            10,
            204,
            &[
                ("access-control-allow-origin", "http://localhost:5173"),
                ("access-control-allow-methods", "POST, GET"),
            ],
            None,
            1.0,
            false,
        ),
        req(11, "GET", "/ws", &[("upgrade", "websocket")], None),
        resp(11, 101, &[], None, 1.0, false),
    ];
    let clean = evaluate_events(&good_events, &axum);
    assert!(clean.is_empty(), "clean controls fired: {clean:?}");

    // 2. header_missing + redirect_host_mismatch (webui-apache)
    let apache = console_assets_in_catalog(&lookup, "webui-apache")?;
    let apache_events = vec![
        req(20, "GET", "/login", &[("host", "app.example.com")], None),
        resp(
            20,
            302,
            &[("location", "http://127.0.0.1:8080/dashboard")],
            None,
            4.0,
            false,
        ),
    ];
    let apache_findings = evaluate_events(&apache_events, &apache);
    assert!(
        apache_findings[&20]
            .iter()
            .any(|f| f.when == "header_missing")
    );
    assert!(
        apache_findings[&20]
            .iter()
            .any(|f| f.when == "redirect_host_mismatch")
    );

    // 3. graphql_errors_present + response_latency_at_least
    let gql = console_assets_in_catalog(&lookup, "graphql-api")?;
    let gql_events = vec![
        req(
            30,
            "POST",
            "/graphql",
            &[("content-type", "application/json")],
            Some(r#"{"query":"query { viewer { id } }"}"#),
        ),
        resp(
            30,
            200,
            &[("content-type", "application/json")],
            Some(r#"{"data":null,"errors":[{"message":"forbidden"}]}"#),
            2500.0,
            false,
        ),
    ];
    let gql_findings = evaluate_events(&gql_events, &gql);
    assert!(
        gql_findings[&30]
            .iter()
            .any(|f| f.when == "graphql_errors_present")
    );
    assert!(
        gql_findings[&30]
            .iter()
            .any(|f| f.when == "response_latency_at_least")
    );

    // 4. grpc_status_nonzero (both non-zero code and missing trailer)
    let grpc = console_assets_in_catalog(&lookup, "grpc-service")?;
    let grpc_events = vec![
        req(
            40,
            "POST",
            "/acme.Auth/Login",
            &[("content-type", "application/grpc")],
            None,
        ),
        resp(
            40,
            200,
            &[("content-type", "application/grpc"), ("grpc-status", "7")],
            None,
            5.0,
            false,
        ),
        req(
            41,
            "POST",
            "/acme.Auth/Ping",
            &[("content-type", "application/grpc")],
            None,
        ),
        resp(
            41,
            200,
            &[("content-type", "application/grpc"), ("grpc-status", "0")],
            None,
            5.0,
            false,
        ),
    ];
    let grpc_findings = evaluate_events(&grpc_events, &grpc);
    assert!(
        grpc_findings[&40]
            .iter()
            .any(|f| f.when == "grpc_status_nonzero")
    );
    assert!(!grpc_findings.contains_key(&41));

    // 5. header_matches
    let custom = ConsoleAssets {
        id: "probe-hdr".to_string(),
        version: "0.1.0".to_string(),
        shapes: Vec::new(),
        lint: vec![LintRule {
            id: "probe.nginx".to_string(),
            severity: "info".to_string(),
            when: "header_matches".to_string(),
            params: serde_json::Map::from_iter([
                ("side".to_string(), serde_json::json!("response")),
                ("name".to_string(), serde_json::json!("server")),
                ("contains".to_string(), serde_json::json!("nginx")),
            ]),
            group: None,
            message: "detected nginx".to_string(),
        }],
    };
    let hdr_events = vec![
        req(50, "GET", "/", &[], None),
        resp(50, 200, &[("server", "nginx/1.27")], None, 1.0, false),
    ];
    let hdr_findings = evaluate_events(&hdr_events, &custom);
    assert_eq!(hdr_findings[&50].len(), 1);
    assert_eq!(hdr_findings[&50][0].id, "probe.nginx");
    Ok(())
}

#[cfg(unix)]
#[test]
fn rules_subdir_symlink_and_nospace_id_fork_are_hardened() -> std::io::Result<()> {
    let root = TestRoot::new("rules-symlink")?;
    good_connector(&root)?;
    let evil_dir = root.path().join("evil");
    std::fs::create_dir_all(&evil_dir)?;
    std::fs::write(
        evil_dir.join("connector.toml"),
        "id=\"evil\"\nname=\"Evil\"\nversion=\"0.1.0\"\nblind_spots=[\"test\"]\n",
    )?;
    // Symlink rules/ -> parent library root must be rejected as Containment.
    std::os::unix::fs::symlink(root.path(), evil_dir.join("rules"))?;
    let res = find(&[root.path().to_path_buf()], "evil");
    assert!(
        matches!(res, Err(ConnectorError::Containment { .. })),
        "symlinked rules/ dir must fail closed: {res:?}"
    );
    std::fs::remove_file(evil_dir.join("rules"))?;

    // No-space `id="evil"` must fork cleanly without producing duplicate-key TOML.
    let fork_out = TestRoot::new("nospace-fork")?;
    let lookup = LookupRoots::explicit_dir(root.path().to_path_buf());
    let forked = init_connector(&lookup, "forked-evil", Some("evil"), fork_out.path())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    assert!(forked.join("connector.toml").is_file());
    let (report, code) = check(&[fork_out.path().to_path_buf()], "forked-evil");
    assert_eq!(code, 0, "{report}");
    Ok(())
}
