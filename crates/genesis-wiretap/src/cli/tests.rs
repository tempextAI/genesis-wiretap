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
