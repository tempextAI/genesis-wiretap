use super::*;
use genesis_wiretap::http_client::{self, HttpClient};

async fn spawn_console(app: axum::Router) -> Result<String, String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let addr = listener.local_addr().map_err(|error| error.to_string())?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(format!("http://{addr}"))
}

fn temp_log(name: &str) -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
    let dir = std::env::temp_dir().join(format!("wiretap-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let path = dir.join("capture.jsonl");
    Ok((dir, path))
}

#[tokio::test]
async fn failed_intercept_start_does_not_publish_a_certificate() -> Result<(), String> {
    let (dir, _) = temp_log("cert-failure")?;
    let cert = ca_cert_path(dir.to_str().ok_or("test directory")?);
    let mut flags = Flags::parse(&[
        "--ca-dir".into(),
        dir.display().to_string(),
        "--listen".into(),
        "invalid".into(),
    ])?;
    assert!(run_intercept(flags).await.is_err());
    let created = cert.exists();
    let alias = Flags::parse(&[
        "--ca-dir".into(),
        dir.display().to_string(),
        "--lossless".into(),
        dir.join("./ca-cert.pem").display().to_string(),
    ])?;
    assert!(
        run_intercept(alias)
            .await
            .is_err_and(|e| e.contains("distinct"))
    );
    assert!(!cert.exists());
    for flag in ["--log", "--lossless"] {
        let alias = Flags::parse(&[
            "--ca-dir".into(),
            dir.display().to_string(),
            flag.into(),
            dir.join("CA-CERT.PEM").display().to_string(),
            "--listen".into(),
            "invalid".into(),
        ])?;
        assert!(
            run_intercept(alias)
                .await
                .is_err_and(|error| error.contains("distinct"))
        );
        assert!(!dir.join("CA-CERT.PEM").exists());
    }
    std::fs::write(&cert, b"").map_err(|e| e.to_string())?;
    let trust = Flags::parse(&["--ca-dir".into(), dir.display().to_string()])?;
    assert!(run_trust_env(trust).await.is_err());
    std::fs::write(&cert, b"previous").map_err(|e| e.to_string())?;
    flags = Flags::parse(&[
        "--ca-dir".into(),
        dir.display().to_string(),
        "--lossless".into(),
        dir.display().to_string(),
    ])?;
    let refused = run_intercept(flags).await.is_err();
    let content = std::fs::read(&cert).map_err(|e| e.to_string())?;
    std::fs::remove_dir_all(dir).map_err(|e| e.to_string())?;
    assert!(refused && !created);
    assert_eq!(content, b"previous");
    Ok(())
}

#[tokio::test]
async fn intercept_refuses_overlapping_outputs_before_truncation() -> Result<(), String> {
    let (dir, path) = temp_log("intercept-paths")?;
    let cert = dir.join("ca-cert.pem");
    for file in [&path, &cert] {
        std::fs::write(file, b"original").map_err(|error| error.to_string())?;
    }
    let mut outcomes = Vec::new();
    for (wire, lossless) in [(&path, &path), (&path, &cert), (&cert, &path)] {
        let flags = Flags::parse(&[
            "--log".into(),
            wire.display().to_string(),
            "--lossless".into(),
            dir.join(".")
                .join(lossless.file_name().ok_or("missing name")?)
                .display()
                .to_string(),
            "--ca-dir".into(),
            dir.display().to_string(),
            "--listen".into(),
            "invalid".into(),
        ])?;
        outcomes.push(run_intercept(flags).await);
    }
    let wire = std::fs::read(&path).map_err(|e| e.to_string())?;
    let ca = std::fs::read(&cert).map_err(|e| e.to_string())?;
    std::fs::remove_dir_all(dir).map_err(|error| error.to_string())?;
    assert_eq!(wire, b"original");
    assert_eq!(ca, b"original");
    for outcome in outcomes {
        assert!(outcome.is_err_and(|e| e.contains("distinct")));
    }
    Ok(())
}

#[tokio::test]
async fn workbench_console_serves_an_in_bound_log_unchanged() -> Result<(), String> {
    let payload = concat!(
        "{\"ev\":\"note\",\"seq\":1,\"t\":0,\"text\":\"one\"}\n",
        "{\"ev\":\"note\",\"seq\":2,\"t\":0,\"text\":\"two\"}\n",
    );
    let (dir, path) = temp_log("wb-log")?;
    std::fs::write(&path, payload).map_err(|error| error.to_string())?;
    let path_text = path.to_string_lossy().to_string();
    let flags = Flags::parse(&["--log".to_string(), path_text.clone()])?;
    let url = spawn_console(workbench_console_router(&flags, &path_text, None)?).await?;
    let response = http_client::get(format!("{url}/__wiretap/log"))
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/x-ndjson")
    );
    let body = response.bytes().await.map_err(|error| error.to_string())?;
    assert_eq!(
        &body[..],
        payload.as_bytes(),
        "the in-bound log is served byte-for-byte"
    );
    std::fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(())
}

#[tokio::test]
async fn workbench_console_refuses_an_over_bound_log_without_serving_it() -> Result<(), String> {
    let limit = genesis_wiretap::contracts::MAX_RESPONSE_BYTES;
    let marker = "TAIL-MARKER-PAST-THE-BOUND";
    let (dir, path) = temp_log("wb-over")?;
    let mut bytes = vec![b'a'; limit + 1];
    bytes[limit + 1 - marker.len()..].copy_from_slice(marker.as_bytes());
    std::fs::write(&path, &bytes).map_err(|error| error.to_string())?;
    let path_text = path.to_string_lossy().to_string();
    let flags = Flags::parse(&["--log".to_string(), path_text.clone()])?;
    let url = spawn_console(workbench_console_router(&flags, &path_text, None)?).await?;
    let response = http_client::get(format!("{url}/__wiretap/log"))
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(
        response.status().as_u16(),
        413,
        "an over-bound log must follow the bounded reader's refusal"
    );
    let body = response.text().await.map_err(|error| error.to_string())?;
    assert!(body.contains(&format!("{limit} byte limit")), "{body}");
    assert!(!body.contains(marker), "the log body must not be echoed");
    assert!(
        body.len() < 4096,
        "the refusal stays bounded: {} bytes",
        body.len()
    );
    std::fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn workbench_console_reports_an_unreadable_log_as_a_read_failure() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let (dir, path) = temp_log("wb-unreadable")?;
    std::fs::write(&path, "PRIVATE").map_err(|error| error.to_string())?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
        .map_err(|error| error.to_string())?;
    let path_text = path.to_string_lossy().to_string();
    let flags = Flags::parse(&["--log".to_string(), path_text.clone()])?;
    let url = spawn_console(workbench_console_router(&flags, &path_text, None)?).await?;
    let response = http_client::get(format!("{url}/__wiretap/log"))
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(response.status().as_u16(), 500);
    let body = response.text().await.map_err(|error| error.to_string())?;
    assert!(
        !body.contains("PRIVATE") && !body.contains("byte limit"),
        "{body}"
    );
    std::fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(())
}

/// A site can point its own name at this computer. `Host` still shows the name.
#[tokio::test]
async fn workbench_console_refuses_a_foreign_website() -> Result<(), Box<dyn std::error::Error>> {
    let (dir, path) = temp_log("wb-site")?;
    std::fs::write(&path, "PRIVATE\n")?;
    let path_text = path.to_string_lossy().to_string();
    let flags = Flags::parse(&["--log".to_string(), path_text.clone()])?;
    let url = spawn_console(workbench_console_router(&flags, &path_text, None)?).await?;
    let client = HttpClient::new()?;
    for (route, name, value) in [
        ("", "host", "attacker.example"),
        ("log", "host", "attacker.example"),
        ("log", "origin", "https://attacker.example"),
    ] {
        let request = client.get(format!("{url}/__wiretap/{route}"));
        let refused = request.header(name, value).send().await?;
        assert_eq!(refused.status().as_u16(), 403, "{route} {name}");
        assert!(!refused.text().await?.contains("PRIVATE"));
    }
    let replay = client.post(format!("{url}/__wiretap/replay?id=1"));
    assert_eq!(replay.send().await?.status().as_u16(), 403);
    let own = client.get(format!("{url}/__wiretap/")).send().await?;
    assert_eq!(own.status().as_u16(), 200);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn workbench_console_with_a_lease_serves_each_lease_once()
-> Result<(), Box<dyn std::error::Error>> {
    let (dir, path) = temp_log("wb-lease")?;
    std::fs::write(&path, "PRIVATE\n")?;
    let path_text = path.to_string_lossy().to_string();
    let flags = Flags::parse(&["--log".to_string(), path_text.clone()])?;
    let lease = LeaseAuthorizer::from_hex_key(&"ab".repeat(32))?;
    let token = lease.issue(&["fs.read"], std::time::Duration::from_secs(60))?;
    let url = spawn_console(workbench_console_router(&flags, &path_text, Some(lease))?).await?;
    let client = HttpClient::new()?;
    let mut answers = Vec::new();
    for token in [None, Some(&token), Some(&token)] {
        let mut request = client.get(format!("{url}/__wiretap/log"));
        if let Some(token) = token {
            request = request.header(genesis_wiretap::security::LEASE_HEADER, token);
        }
        answers.push(request.send().await?.status().as_u16());
    }
    std::fs::remove_dir_all(&dir)?;
    assert_eq!(answers, [403, 200, 403]);
    Ok(())
}

#[tokio::test]
async fn workbench_console_answers_replay_with_501() -> Result<(), String> {
    let (dir, path) = temp_log("wb-replay")?;
    let path_text = path.to_string_lossy().to_string();
    let flags = Flags::parse(&["--log".to_string(), path_text.clone()])?;
    let url = spawn_console(workbench_console_router(&flags, &path_text, None)?).await?;
    let response = HttpClient::new()
        .map_err(|error| error.to_string())?
        .post(format!("{url}/__wiretap/replay?id=1"))
        .header("origin", &url)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(
        response.status().as_u16(),
        501,
        "a surface with no captured requests must not fake a replay"
    );
    let body = response.text().await.map_err(|error| error.to_string())?;
    assert!(body.contains("no captured requests"), "{body}");
    std::fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(())
}

#[test]
fn stdio_cli_parser_preserves_command_arguments() -> Result<(), String> {
    let args = [
        "--profile",
        "codex",
        "--log",
        "capture.jsonl",
        "--",
        "codex",
        "app-server",
        "--stdio",
    ]
    .map(str::to_string);
    let (flags, command, profile) = parse_stdio_args(&args)?;
    assert_eq!(flags.get("log"), Some("capture.jsonl"));
    assert_eq!(
        profile,
        genesis_wiretap::stdio::StdioProfile::CodexAppServer
    );
    assert_eq!(
        command,
        ["codex", "app-server", "--stdio"].map(str::to_string)
    );
    Ok(())
}

#[test]
fn headless_stdio_is_explicit_and_stops_parsing_at_the_child() -> Result<(), String> {
    let args = ["--no-console", "--", "server", "--console", "9000"].map(str::to_string);
    let (flags, command, _) = parse_stdio_args(&args)?;
    assert!(flags.has("no-console"));
    assert_eq!(command, ["server", "--console", "9000"]);
    for args in [
        vec!["--console", "42", "--no-console"],
        vec!["--no-console=false"],
        vec!["--typo", "--no-console"],
        vec!["--log", "--no-console"],
    ] {
        let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
        assert!(parse_stdio_args(&args).is_err());
    }
    Ok(())
}

#[test]
fn stdio_cli_parser_defaults_and_rejects_invalid_profiles() -> Result<(), String> {
    let args = ["--", "server"].map(str::to_string);
    let (_, command, profile) = parse_stdio_args(&args)?;
    assert_eq!(profile, genesis_wiretap::stdio::StdioProfile::Auto);
    assert_eq!(command, ["server"].map(str::to_string));

    let invalid = ["--profile", "jsonrpc", "--", "server"].map(str::to_string);
    assert!(parse_stdio_args(&invalid).is_err());
    Ok(())
}

#[tokio::test]
async fn trust_env_contract_includes_default_and_custom_no_proxy() -> Result<(), String> {
    let default_contract = trust_env_contract(
        "/tmp/ca-cert.pem",
        "http://127.0.0.1:4100",
        DEFAULT_NO_PROXY,
    );
    assert_eq!(default_contract["env"]["NO_PROXY"], DEFAULT_NO_PROXY);
    assert_eq!(default_contract["env"]["no_proxy"], DEFAULT_NO_PROXY);
    assert_eq!(
        default_contract["env"]["HTTPS_PROXY"],
        "http://127.0.0.1:4100"
    );
    assert_eq!(default_contract["env"]["SSL_CERT_FILE"], "/tmp/ca-cert.pem");

    let custom = "localhost,127.0.0.1,::1,.corp.local";
    let custom_contract = trust_env_contract("/tmp/ca-cert.pem", "http://127.0.0.1:4100", custom);
    assert_eq!(custom_contract["env"]["NO_PROXY"], custom);
    assert_eq!(custom_contract["env"]["no_proxy"], custom);

    let (dir, _) = temp_log("trust-env-no-proxy")?;
    let cert = ca_cert_path(&dir.to_string_lossy());
    std::fs::write(
        &cert,
        b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
    )
    .map_err(|error| error.to_string())?;
    let flags = Flags::parse(&[
        "--ca-dir".to_string(),
        dir.to_string_lossy().into_owned(),
        "--proxy-port".to_string(),
        "4100".to_string(),
        "--no-proxy".to_string(),
        custom.to_string(),
    ])?;
    flags.ensure_only(
        "trust-env",
        CliMode::TrustEnv.allowed_flags().unwrap_or_default(),
    )?;
    run_trust_env(flags).await?;
    std::fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(())
}

#[test]
fn intercept_options_default_to_allow_plain_http_and_reject_conflict() -> Result<(), String> {
    let default_flags = Flags::parse(&[])?;
    assert!(intercept_options(&default_flags)?.allow_plain_http);

    let allow_flags = Flags::parse(&["--allow-plain-http".to_string()])?;
    assert!(intercept_options(&allow_flags)?.allow_plain_http);

    let deny_flags = Flags::parse(&["--no-plain-http".to_string()])?;
    assert!(!intercept_options(&deny_flags)?.allow_plain_http);

    let both = Flags::parse(&[
        "--allow-plain-http".to_string(),
        "--no-plain-http".to_string(),
    ])?;
    assert!(intercept_options(&both).is_err());

    let valued = Flags::parse(&["--no-plain-http=true".to_string()]);
    assert!(valued.is_err());
    Ok(())
}

#[test]
fn exec_cli_parser_validates_flags_and_preserves_child_args() -> Result<(), String> {
    let args = [
        "--log",
        "api.jsonl",
        "--no-proxy",
        "localhost,internal",
        "--no-plain-http",
        "--",
        "node",
        "script.mjs",
        "--log",
        "child-arg",
    ]
    .map(str::to_string);
    let (flags, command) = parse_exec_args(&args)?;
    assert_eq!(flags.get("log"), Some("api.jsonl"));
    assert_eq!(flags.get("no-proxy"), Some("localhost,internal"));
    assert!(flags.has("no-plain-http"));
    assert_eq!(
        command,
        ["node", "script.mjs", "--log", "child-arg"].map(str::to_string)
    );

    // Missing child command must fail cleanly.
    for bad in [
        vec!["--log", "api.jsonl"],
        vec!["--log", "api.jsonl", "--"],
        vec!["--unknown", "--", "true"],
        vec!["--allow-plain-http", "--no-plain-http", "--", "true"],
        vec!["--log", "a", "--log", "b", "--", "true"],
    ] {
        let bad_args: Vec<String> = bad.into_iter().map(str::to_string).collect();
        assert!(parse_exec_args(&bad_args).is_err(), "{bad_args:?}");
    }

    // --help works without a child command.
    let help = ["--help".to_string()];
    let (help_flags, _) = parse_exec_args(&help)?;
    assert!(help_flags.has("help"));

    // Pre-router harness stream flags validate cleanly and reject bad values.
    let harness_args = [
        "--stream-log",
        "streams.jsonl",
        "--harness",
        "opencode",
        "--router-url",
        "http://127.0.0.1:4096",
        "--providers",
        "anthropic,openai-responses,local-router",
        "--",
        "opencode",
        "run",
    ]
    .map(str::to_string);
    let (h_flags, h_cmd) = parse_exec_args(&harness_args)?;
    assert_eq!(h_flags.get("harness"), Some("opencode"));
    assert_eq!(h_flags.get("router-url"), Some("http://127.0.0.1:4096"));
    assert_eq!(h_cmd, ["opencode", "run"].map(str::to_string));

    for bad_stream in [
        vec!["--harness", "unknown-cli", "--", "true"],
        vec!["--providers", "not-a-provider", "--", "true"],
        vec!["--router-url", "ftp://127.0.0.1:4096", "--", "true"],
    ] {
        let bad_args: Vec<String> = bad_stream.into_iter().map(str::to_string).collect();
        assert!(parse_exec_args(&bad_args).is_err(), "{bad_args:?}");
    }
    Ok(())
}

#[tokio::test]
async fn trust_env_harness_contract_emits_pre_router_overrides_and_rejects_orphan_flags()
-> Result<(), String> {
    let (dir, _) = temp_log("trust-env-harness")?;
    let cert = ca_cert_path(&dir.to_string_lossy());
    std::fs::write(
        &cert,
        b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
    )
    .map_err(|error| error.to_string())?;

    let valid = Flags::parse(&[
        "--ca-dir".to_string(),
        dir.to_string_lossy().into_owned(),
        "--proxy-port".to_string(),
        "4100".to_string(),
        "--harness".to_string(),
        "claude".to_string(),
        "--router-url".to_string(),
        "http://127.0.0.1:4096".to_string(),
        "--router-proxy-port".to_string(),
        "4097".to_string(),
        "--providers".to_string(),
        "anthropic,bedrock".to_string(),
    ])?;
    valid.ensure_only(
        "trust-env",
        CliMode::TrustEnv.allowed_flags().unwrap_or_default(),
    )?;
    run_trust_env(valid).await?;

    let orphan = Flags::parse(&[
        "--ca-dir".to_string(),
        dir.to_string_lossy().into_owned(),
        "--router-url".to_string(),
        "http://127.0.0.1:4096".to_string(),
    ])?;
    assert!(run_trust_env(orphan).await.is_err());

    std::fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(())
}

#[test]
fn transfer_flag_validators_reject_invalid_formats_and_filters() -> Result<(), String> {
    let bad_export = Flags::parse(&[
        "--log".to_string(),
        "in.jsonl".to_string(),
        "--format".to_string(),
        "har".to_string(),
        "--filter".to_string(),
        "ms>abc".to_string(),
    ])?;
    assert!(validate_export_flags(&bad_export).is_err());

    let bad_format = Flags::parse(&[
        "--log".to_string(),
        "in.jsonl".to_string(),
        "--format".to_string(),
        "csv".to_string(),
    ])?;
    assert!(validate_export_flags(&bad_format).is_err());

    let ok_export = Flags::parse(&[
        "--log".to_string(),
        "in.jsonl".to_string(),
        "--format".to_string(),
        "curl".to_string(),
        "--filter".to_string(),
        "method:POST status>=400".to_string(),
    ])?;
    validate_export_flags(&ok_export)?;

    let bad_import = Flags::parse(&[
        "--in".to_string(),
        "in.har".to_string(),
        "--format".to_string(),
        "pcap".to_string(),
        "--out".to_string(),
        "out.jsonl".to_string(),
    ])?;
    assert!(validate_import_flags(&bad_import).is_err());

    let ok_import = Flags::parse(&[
        "--in".to_string(),
        "in.har".to_string(),
        "--format".to_string(),
        "har".to_string(),
        "--out".to_string(),
        "out.jsonl".to_string(),
    ])?;
    validate_import_flags(&ok_import)?;
    Ok(())
}

#[test]
fn meta_format_and_connectors_json_flags_validate_cleanly() -> Result<(), String> {
    let parse_meta = |args: &[&str]| {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        Flags::parse_with_unique(&owned, &["format"])
    };
    let parse_conn = |args: &[&str]| {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        Flags::parse_with_unique(&owned, &["connectors-dir", "format"])
    };

    assert_eq!(
        parse_meta_format("version", &parse_meta(&[])?, true)?,
        MetaFormat::Json
    );
    assert_eq!(
        parse_meta_format("version", &parse_meta(&["--json"])?, true)?,
        MetaFormat::Json
    );
    assert_eq!(
        parse_meta_format("version", &parse_meta(&["--format", "json"])?, true)?,
        MetaFormat::Json
    );
    assert_eq!(
        parse_meta_format("version", &parse_meta(&["--format=json"])?, true)?,
        MetaFormat::Json
    );
    assert!(parse_meta(&["-h"])?.has("help"));
    assert!(parse_meta(&["--format", "--help"]).is_err());
    assert!(parse_meta(&["--format", "--json"]).is_err());
    assert!(parse_meta(&["--format", "json", "--format", "plain"]).is_err());
    assert!(parse_meta(&["--json=true"]).is_err());
    for fmt in ["human", "plain"] {
        assert_eq!(
            parse_meta_format("version", &parse_meta(&["--format", fmt])?, true)?,
            MetaFormat::Human
        );
        assert!(
            parse_meta_format("version", &parse_meta(&["--json", "--format", fmt])?, true).is_err()
        );
        assert!(parse_meta_format("describe", &parse_meta(&["--format", fmt])?, false).is_err());
    }
    assert!(parse_meta_format("version", &parse_meta(&["--format", "xml"])?, true).is_err());
    assert!(parse_meta_format("version", &parse_meta(&["--format", "-h"])?, true).is_err());

    assert!(!connectors_want_json(&parse_conn(&[])?)?);
    assert!(connectors_want_json(&parse_conn(&["--json"])?)?);
    assert!(connectors_want_json(&parse_conn(&["--format", "json"])?)?);
    assert!(connectors_want_json(&parse_conn(&["--format=json"])?)?);
    assert!(connectors_want_json(&parse_conn(&[
        "--json", "--format", "json"
    ])?)?);
    assert!(!connectors_want_json(&parse_conn(&["--format", "human"])?)?);
    assert!(!connectors_want_json(&parse_conn(&["--format", "plain"])?)?);
    assert!(connectors_want_json(&parse_conn(&["--json", "--format", "human"])?).is_err());
    assert!(connectors_want_json(&parse_conn(&["--format", "yaml"])?).is_err());
    assert!(connectors_want_json(&parse_conn(&["--format", "-h"])?).is_err());
    assert!(parse_conn(&["--connectors-dir", "--help"]).is_err());
    assert!(parse_conn(&["--connectors-dir", "a", "--connectors-dir", "b"]).is_err());
    assert!(parse_conn(&["--format", "json", "--format", "plain"]).is_err());
    let dir_h = parse_conn(&["--connectors-dir", "-h"])?;
    assert_eq!(dir_h.get("connectors-dir"), Some("-h"));
    assert!(!dir_h.has("help"));
    Ok(())
}

#[test]
fn phase_a_cli_fixes_aliases_positionals_and_shell_trust_env() -> Result<(), String> {
    // 1. stdio --help is accepted without exiting 2.
    let (stdio_flags, _, _) = parse_stdio_args(&["--help".to_string()])?;
    assert!(stdio_flags.has("help"));
    let (stdio_listen, _, _) = parse_stdio_args(&[
        "--listen".to_string(),
        "4099".to_string(),
        "--capture".to_string(),
        "mcp.jsonl".to_string(),
        "--".to_string(),
        "demo".to_string(),
    ])?;
    assert_eq!(stdio_listen.get("console"), Some("4099"));
    assert_eq!(stdio_listen.get("log"), Some("mcp.jsonl"));

    // 2. exec rejects --router-url without --harness.
    let orphan_router =
        ["--router-url", "http://127.0.0.1:4096", "--", "/bin/true"].map(str::to_string);
    let err = parse_exec_args(&orphan_router)
        .err()
        .ok_or_else(|| "exec must reject --router-url without --harness".to_string())?;
    assert!(err.contains("--harness"), "{err}");

    // 3. positional capture argument and alias normalization + conflict rejection.
    let tail_args = ["session.jsonl".to_string(), "--follow".to_string()];
    let tail_flags = Flags::parse_with_options(&tail_args, &[], CliMode::Tail.positional_flag())?;
    assert_eq!(tail_flags.get("log"), Some("session.jsonl"));
    assert!(tail_flags.has("follow"));

    let dup_pos = [
        "a.jsonl".to_string(),
        "--log".to_string(),
        "b.jsonl".to_string(),
    ];
    assert!(Flags::parse_with_options(&dup_pos, &[], CliMode::Tail.positional_flag()).is_err());

    let extra_pos = ["a.jsonl".to_string(), "b.jsonl".to_string()];
    assert!(Flags::parse_with_options(&extra_pos, &[], CliMode::Tail.positional_flag()).is_err());

    let mut conflict = Flags::parse(&[
        "--log".to_string(),
        "a.jsonl".to_string(),
        "--capture".to_string(),
        "b.jsonl".to_string(),
    ])?;
    let conflict_err = conflict
        .normalize_aliases(CliMode::Tail.flag_aliases())
        .err()
        .ok_or_else(|| "conflicting aliases must fail".to_string())?;
    assert!(conflict_err.contains("not both"), "{conflict_err}");

    // 4. trust-env --format shell quoting and control-char rejection.
    let mut env = BTreeMap::new();
    env.insert(
        "SSL_CERT_FILE".to_string(),
        "/tmp/o'reilly/ca.pem".to_string(),
    );
    env.insert(
        "HTTP_PROXY".to_string(),
        "http://127.0.0.1:4097".to_string(),
    );
    let rendered = format_shell_exports(&env)?;
    assert!(rendered.contains("export HTTP_PROXY='http://127.0.0.1:4097'\n"));
    assert!(rendered.contains("export SSL_CERT_FILE='/tmp/o'\\''reilly/ca.pem'\n"));

    let mut bad_env = BTreeMap::new();
    bad_env.insert(
        "HTTP_PROXY".to_string(),
        "http://127.0.0.1\nrm -rf /".to_string(),
    );
    assert!(format_shell_exports(&bad_env).is_err());

    let mut esc_env = BTreeMap::new();
    esc_env.insert(
        "HTTP_PROXY".to_string(),
        "http://127.0.0.1\x1b[31m".to_string(),
    );
    assert!(format_shell_exports(&esc_env).is_err());

    let mut digit_key = BTreeMap::new();
    digit_key.insert("0BAD".to_string(), "ok".to_string());
    assert!(format_shell_exports(&digit_key).is_err());

    let sanitize_pos = [
        "raw.jsonl".to_string(),
        "--output".to_string(),
        "clean.jsonl".to_string(),
    ];
    let sanitize_flags =
        Flags::parse_with_options(&sanitize_pos, &[], CliMode::Sanitize.positional_flag())?;
    assert_eq!(sanitize_flags.get("capture"), Some("raw.jsonl"));
    assert_eq!(sanitize_flags.get("output"), Some("clean.jsonl"));

    // 5. intercept without --ca-dir creates an ephemeral CA dir and cleans it up on Drop.
    let launch = InterceptLaunch::prepare(Flags::parse(&[])?)?;
    let ephemeral_dir = launch.ca_dir.clone();
    assert!(ephemeral_dir.is_dir());
    drop(launch);
    assert!(!ephemeral_dir.exists());

    // 6. trust_env_map carries all 9 shared CA env vars.
    let full = trust_env_map("/tmp/ca.pem", "http://127.0.0.1:4097", DEFAULT_NO_PROXY);
    for ca_var in genesis_wiretap::tls_ca::CA_ENV_VARS {
        assert_eq!(full.get(ca_var).map(String::as_str), Some("/tmp/ca.pem"));
    }
    Ok(())
}

#[tokio::test]
async fn workbench_export_sanitized_redacts_secrets_and_enforces_same_origin() -> Result<(), String>
{
    let (dir, log_path) = temp_log("export-sanitized")?;
    let raw_event = serde_json::json!({
        "ev": "request",
        "seq": 1,
        "t": 10,
        "id": 1,
        "method": "GET",
        "path": "/v1/items?api_key=super-secret-token",
        "headers": {
            "authorization": "Bearer sk-live-secret-999",
            "x-ok": "visible"
        },
        "side": "upstream"
    });
    std::fs::write(&log_path, format!("{raw_event}\n")).map_err(|e| e.to_string())?;

    let url = spawn_console(workbench_console_router(
        &Flags::parse(&[])?,
        &log_path.to_string_lossy(),
        None,
    )?)
    .await?;
    let client = http_client::HttpClient::new().map_err(|e| e.to_string())?;

    // Foreign Origin must be refused 403 before touching the capture.
    let foreign = client
        .post(format!("{url}/__wiretap/export-sanitized"))
        .header("origin", "https://attacker.example")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(foreign.status().as_u16(), 403);

    // Same-origin POST returns redacted NDJSON with nosniff + no-store headers.
    let ok = client
        .post(format!("{url}/__wiretap/export-sanitized"))
        .header("origin", &url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(ok.status().as_u16(), 200);
    assert_eq!(
        ok.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let text = ok.text().await.map_err(|e| e.to_string())?;
    assert!(!text.contains("sk-live-secret-999"), "{text}");
    assert!(!text.contains("super-secret-token"), "{text}");
    assert!(text.contains("visible"), "{text}");

    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(())
}

#[tokio::test]
async fn workbench_follow_and_replay_target_enforce_guards_and_execute_edit_replay()
-> Result<(), String> {
    use axum::routing::post;

    let (dir, log_path) = temp_log("wb-b2")?;
    std::fs::write(&log_path, "").map_err(|e| e.to_string())?;
    let path_str = log_path.to_string_lossy().to_string();

    // Start a tiny local echo target for Edit & Replay.
    let target_app = axum::Router::new().route(
        "/v1/echo",
        post(|headers: axum::http::HeaderMap, body: String| async move {
            let hdr = headers
                .get("x-edited")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            (
                axum::http::StatusCode::CREATED,
                [("x-echo-hdr", hdr.to_string())],
                format!("echo:{body}"),
            )
        }),
    );
    let target_url = spawn_console(target_app).await?;

    let flags = Flags::parse(&[
        "--log".to_string(),
        path_str.clone(),
        "--follow".to_string(),
        "--replay-target".to_string(),
        target_url.clone(),
    ])?;
    let wb_url = spawn_console(workbench_console_router(&flags, &path_str, None)?).await?;
    let client = http_client::HttpClient::new().map_err(|e| e.to_string())?;

    // 1. --follow mounts /__wiretap/ws (non-404; regular GET without WS upgrade gets 400/426).
    let ws_probe = client
        .get(format!("{wb_url}/__wiretap/ws"))
        .header("origin", &wb_url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_ne!(ws_probe.status().as_u16(), 404);

    // 2. Foreign origin is refused 403 on Edit & Replay.
    let foreign = client
        .post(format!("{wb_url}/__wiretap/replay"))
        .header("origin", "https://evil.example")
        .header("content-type", "application/json")
        .body(r#"{"method":"POST","path":"/v1/echo","headers":[],"body":"hi"}"#)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(foreign.status().as_u16(), 403);

    // 3. Disallowed methods (CONNECT) and protocol-relative paths (//evil) return 400.
    for bad in [
        r#"{"method":"CONNECT","path":"/v1/echo","headers":[]}"#,
        r#"{"method":"GET","path":"//evil.example/p","headers":[]}"#,
    ] {
        let resp = client
            .post(format!("{wb_url}/__wiretap/replay"))
            .header("origin", &wb_url)
            .header("content-type", "application/json")
            .body(bad)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(resp.status().as_u16(), 400, "{bad}");
    }

    // 4. Valid same-origin Edit & Replay returns JSON envelope with status, ms, headers, body.
    let ok = client
        .post(format!("{wb_url}/__wiretap/replay"))
        .header("origin", &wb_url)
        .header("content-type", "application/json")
        .body(r#"{"id":1,"method":"POST","path":"/v1/echo","headers":[["x-edited","yes"]],"body":"hello"}"#)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(ok.status().as_u16(), 200);
    let json: serde_json::Value =
        serde_json::from_str(&ok.text().await.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    assert_eq!(json["status"], 201);
    assert_eq!(json["body"], "echo:hello");
    assert_eq!(json["truncated"], false);

    // 5. Reject path/query in --replay-target.
    assert!(validate_workbench_replay_target("http://127.0.0.1:4096/subpath").is_err());

    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn exec_parser_validates_browser_docker_and_console_port_flags() -> Result<(), String> {
    // --browser allows omitting `-- <cmd>`.
    let (flags, cmd) = parse_exec_args(&["--browser".to_string(), "chrome".to_string()])?;
    assert_eq!(flags.get("browser"), Some("chrome"));
    assert!(cmd.is_empty());

    // --browser and --docker conflict; --browser and --harness conflict.
    assert!(
        parse_exec_args(&[
            "--browser".to_string(),
            "chrome".to_string(),
            "--docker".to_string(),
            "--".to_string(),
            "alpine".to_string(),
        ])
        .is_err()
    );
    assert!(
        parse_exec_args(&[
            "--browser".to_string(),
            "firefox".to_string(),
            "--harness".to_string(),
            "claude".to_string(),
        ])
        .is_err()
    );
    assert!(
        parse_exec_args(&[
            "--console-port".to_string(),
            "not-a-port".to_string(),
            "--".to_string(),
            "true".to_string(),
        ])
        .is_err()
    );
    let (live_flags, _) = parse_exec_args(&[
        "--console-port".to_string(),
        "0".to_string(),
        "--".to_string(),
        "true".to_string(),
    ])?;
    assert_eq!(parse_console_port_flag(&live_flags)?, Some(0));
    Ok(())
}

#[tokio::test]
async fn edit_replay_redacts_sensitive_headers_strips_forbidden_and_enforces_net_http_lease()
-> Result<(), String> {
    use axum::http::header::{HeaderName, HeaderValue};
    use axum::routing::post;
    use genesis_wiretap::security::LEASE_HEADER;

    let (dir, log_path) = temp_log("edit-replay-sec")?;
    std::fs::write(&log_path, "").map_err(|e| e.to_string())?;
    let path_str = log_path.to_string_lossy().to_string();

    // Target verifies forbidden Host / X-Genesis-Lease were stripped and returns
    // duplicate Set-Cookie + Authorization headers to verify redaction + preservation.
    let target_app = axum::Router::new().route(
        "/v1/check",
        post(|headers: axum::http::HeaderMap, body: String| async move {
            let saw_lease = headers.contains_key(LEASE_HEADER);
            let saw_spoof_host = headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("spoofed.example"));
            let mut resp_headers = axum::http::HeaderMap::new();
            resp_headers.append(
                HeaderName::from_static("set-cookie"),
                HeaderValue::from_static("sid=secret-cookie-1; HttpOnly"),
            );
            resp_headers.append(
                HeaderName::from_static("set-cookie"),
                HeaderValue::from_static("csrf=secret-cookie-2; Secure"),
            );
            resp_headers.insert(
                HeaderName::from_static("authorization"),
                HeaderValue::from_static("Bearer top-secret-token"),
            );
            resp_headers.insert(
                HeaderName::from_static("x-visible"),
                HeaderValue::from_static("plain-ok"),
            );
            (
                axum::http::StatusCode::OK,
                resp_headers,
                format!("lease={saw_lease},spoof_host={saw_spoof_host},body={body}"),
            )
        }),
    );
    let target_url = spawn_console(target_app).await?;

    // 1. Off-loopback lease enforcement on workbench --replay-target:
    //    fs.read lease must be rejected (403); net.http lease must succeed (200).
    let wb_lease = LeaseAuthorizer::from_hex_key(&"cd".repeat(32)).map_err(|e| e.to_string())?;
    let fs_read_tok = wb_lease
        .issue(&["fs.read"], std::time::Duration::from_secs(60))
        .map_err(|e| e.to_string())?;
    let net_http_tok = wb_lease
        .issue(&["net.http"], std::time::Duration::from_secs(60))
        .map_err(|e| e.to_string())?;
    let wb_flags = Flags::parse(&[
        "--log".to_string(),
        path_str.clone(),
        "--replay-target".to_string(),
        target_url.clone(),
    ])?;
    let wb_url = spawn_console(workbench_console_router(
        &wb_flags,
        &path_str,
        Some(wb_lease),
    )?)
    .await?;
    let client = HttpClient::new().map_err(|e| e.to_string())?;

    let valid_payload = serde_json::json!({
        "id": 7,
        "method": "POST",
        "path": "/v1/check",
        "headers": [
            ["Host", "spoofed.example"],
            [LEASE_HEADER, "leaked-lease-value"],
            ["x-custom", "kept"]
        ],
        "body": "ping"
    })
    .to_string();

    let denied_fs_read = client
        .post(format!("{wb_url}/__wiretap/replay"))
        .header("origin", &wb_url)
        .header("content-type", "application/json")
        .header(LEASE_HEADER, &fs_read_tok)
        .body(valid_payload.as_str())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(denied_fs_read.status().as_u16(), 403);

    // CRLF / NUL header values must be rejected with 400 (after lease authorization).
    let crlf_tok = LeaseAuthorizer::from_hex_key(&"cd".repeat(32))
        .map_err(|e| e.to_string())?
        .issue(&["net.http"], std::time::Duration::from_secs(60))
        .map_err(|e| e.to_string())?;
    let bad_crlf = client
        .post(format!("{wb_url}/__wiretap/replay"))
        .header("origin", &wb_url)
        .header("content-type", "application/json")
        .header(LEASE_HEADER, &crlf_tok)
        .body(r#"{"method":"POST","path":"/v1/check","headers":[["x-bad","a\r\nb"]]}"#)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(bad_crlf.status().as_u16(), 400);

    // Authorized net.http replay succeeds, strips Host/X-Genesis-Lease, redacts sensitive
    // response headers, and preserves duplicate Set-Cookie headers.
    let ok = client
        .post(format!("{wb_url}/__wiretap/replay"))
        .header("origin", &wb_url)
        .header("content-type", "application/json")
        .header(LEASE_HEADER, &net_http_tok)
        .body(valid_payload.as_str())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(ok.status().as_u16(), 200);
    let json: serde_json::Value =
        serde_json::from_str(&ok.text().await.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    assert_eq!(json["source_id"], 7);
    assert_eq!(json["status"], 200);
    assert_eq!(json["body"], "lease=false,spoof_host=false,body=ping");
    let headers = json["headers"]
        .as_array()
        .ok_or("missing response headers array")?;
    let cookie_vals: Vec<&str> = headers
        .iter()
        .filter(|pair| pair[0] == "set-cookie")
        .filter_map(|pair| pair[1].as_str())
        .collect();
    assert_eq!(
        cookie_vals.len(),
        2,
        "duplicate Set-Cookie headers must be preserved"
    );
    for val in cookie_vals {
        assert!(!val.contains("secret-cookie"), "Set-Cookie leaked: {val}");
    }
    let raw_json = json.to_string();
    assert!(!raw_json.contains("top-secret-token"), "{raw_json}");
    assert!(raw_json.contains("plain-ok"), "{raw_json}");

    // 2. SSRF rejection on link-local metadata IP (169.254.169.254).
    let ssrf_flags = Flags::parse(&[
        "--log".to_string(),
        path_str.clone(),
        "--replay-target".to_string(),
        "http://169.254.169.254".to_string(),
    ])?;
    let ssrf_url = spawn_console(workbench_console_router(&ssrf_flags, &path_str, None)?).await?;
    let ssrf_resp = client
        .post(format!("{ssrf_url}/__wiretap/replay"))
        .header("origin", &ssrf_url)
        .header("content-type", "application/json")
        .body(r#"{"method":"GET","path":"/latest/meta-data/","headers":[]}"#)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(ssrf_resp.status().as_u16(), 400);

    // 3. Live proxy Edit & Replay JSON payload + empty-body ?id=N parity + net.http lease.
    let proxy_log = Arc::new(WireLog::new(None).map_err(|e| e.to_string())?);
    let proxy_lease = LeaseAuthorizer::from_hex_key(&"ef".repeat(32)).map_err(|e| e.to_string())?;
    let proxy_fs_tok = proxy_lease
        .issue(&["fs.read"], std::time::Duration::from_secs(60))
        .map_err(|e| e.to_string())?;
    let proxy_net_tok_1 = proxy_lease
        .issue(&["net.http"], std::time::Duration::from_secs(60))
        .map_err(|e| e.to_string())?;
    let proxy_net_tok_2 = proxy_lease
        .issue(&["net.http"], std::time::Duration::from_secs(60))
        .map_err(|e| e.to_string())?;
    let proxy_state = ProxyState::new(target_url.clone(), Arc::clone(&proxy_log), None)?
        .with_sanitizer(default_http_sanitizer())
        .with_console_lease(proxy_lease, true);
    let proxy_url = spawn_console(router(proxy_state)).await?;

    // Prime one captured request (id = 1) through the proxy.
    let prime = client
        .post(format!("{proxy_url}/v1/check"))
        .body("initial")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(prime.status().as_u16(), 200);

    // Live proxy refuses fs.read lease on POST /__wiretap/replay.
    let proxy_denied = client
        .post(format!("{proxy_url}/__wiretap/replay"))
        .header("origin", &proxy_url)
        .header("content-type", "application/json")
        .header(LEASE_HEADER, &proxy_fs_tok)
        .body(valid_payload.as_str())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(proxy_denied.status().as_u16(), 403);

    // Live proxy accepts Edit & Replay JSON with net.http lease.
    let proxy_edit = client
        .post(format!("{proxy_url}/__wiretap/replay"))
        .header("origin", &proxy_url)
        .header("content-type", "application/json")
        .header(LEASE_HEADER, &proxy_net_tok_1)
        .body(valid_payload.as_str())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(proxy_edit.status().as_u16(), 200);
    let proxy_json: serde_json::Value =
        serde_json::from_str(&proxy_edit.text().await.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    assert_eq!(proxy_json["source_id"], 7);
    assert_eq!(proxy_json["body"], "lease=false,spoof_host=false,body=ping");

    // Live proxy preserves empty-body ?id=0 replay compatibility with net.http lease.
    let proxy_id = client
        .post(format!("{proxy_url}/__wiretap/replay?id=0"))
        .header("origin", &proxy_url)
        .header(LEASE_HEADER, &proxy_net_tok_2)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(proxy_id.status().as_u16(), 200);
    let replay_body = proxy_id.text().await.map_err(|e| e.to_string())?;
    assert!(replay_body.contains("body=initial"), "{replay_body}");

    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(())
}

#[tokio::test]
async fn workbench_follow_streams_appended_lines_and_stops_cleanly() -> Result<(), String> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicBool, Ordering};

    let (dir, log_path) = temp_log("wb-follow-stream")?;
    std::fs::write(
        &log_path,
        "{\"ev\":\"note\",\"seq\":1,\"t\":1,\"text\":\"old\"}\n",
    )
    .map_err(|e| e.to_string())?;
    let feed_log = Arc::new(WireLog::new(None).map_err(|e| e.to_string())?);
    let mut sub = feed_log.subscribe();
    let stop = Arc::new(AtomicBool::new(false));
    let task = spawn_log_follower(
        log_path.to_string_lossy().to_string(),
        Arc::clone(&feed_log),
        Arc::clone(&stop),
    );

    // Give open_at_eof a moment to position at EOF, then append a fresh line.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let appended = "{\"ev\":\"note\",\"seq\":2,\"t\":2,\"text\":\"live-followed\"}";
    std::fs::OpenOptions::new()
        .append(true)
        .open(&log_path)
        .map_err(|e| e.to_string())?
        .write_all(format!("{appended}\n").as_bytes())
        .map_err(|e| e.to_string())?;

    let received = tokio::time::timeout(std::time::Duration::from_secs(3), sub.recv())
        .await
        .map_err(|_| "timed out waiting for followed line".to_string())?
        .map_err(|err| format!("feed closed before followed line arrived: {err:?}"))?;
    assert_eq!(&*received, appended);

    stop.store(true, Ordering::Release);
    feed_log.close_feed();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(1), sub.recv())
            .await
            .map_err(|_| "feed did not terminate on close_feed".to_string())?
            .is_err(),
        "close_feed must terminate open subscribers"
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), task)
        .await
        .map_err(|_| "follower task did not exit after stop flag".to_string())?
        .map_err(|e| e.to_string())?;

    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(())
}

#[tokio::test]
async fn exec_rejects_browser_with_harness_connector_and_intercept_fails_before_cert_on_bad_console_port()
-> Result<(), String> {
    // Connector `opencode` injects default `harness=opencode`; --browser must fail closed.
    let (flags, cmd) = parse_exec_args(&[
        "--browser".to_string(),
        "chrome".to_string(),
        "--connector".to_string(),
        "opencode".to_string(),
    ])?;
    let err = run_exec_with_shutdown(flags, cmd, std::future::pending::<()>())
        .await
        .err()
        .ok_or("expected --browser + harness connector conflict error")?;
    assert!(
        err.contains("--browser cannot be combined with --harness"),
        "{err}"
    );

    // Invalid --console-port on intercept must fail before writing ca-cert.pem.
    let (dir, _) = temp_log("intercept-bad-console-port")?;
    let cert = ca_cert_path(dir.to_str().ok_or("test dir")?);
    let flags = Flags::parse(&[
        "--ca-dir".to_string(),
        dir.display().to_string(),
        "--console-port".to_string(),
        "not-a-port".to_string(),
    ])?;
    assert!(run_intercept(flags).await.is_err());
    assert!(
        !cert.exists(),
        "ca-cert.pem must not be published on invalid --console-port"
    );
    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(())
}
