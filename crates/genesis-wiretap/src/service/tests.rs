use super::*;

#[tokio::test]
async fn invocation_stops_at_its_deadline() -> Result<(), Box<dyn std::error::Error>> {
    // The listener never accepts, so the script's only request cannot finish.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let script = std::env::temp_dir().join(format!("wiretap-hang-{}", std::process::id()));
    std::fs::write(
        &script,
        r#"{"name":"hang","method":"GET","path":"/","expect":{"status":200}}"#,
    )?;
    let args = json!({
        "target": format!("http://{}", listener.local_addr()?),
        "script": script
    });
    let service = WiretapService::new();
    let limit = Duration::from_millis(200);
    let guarded = tokio::time::timeout(
        Duration::from_secs(10),
        service.invoke_within("wiretap_run_script", &args, limit),
    )
    .await;
    std::fs::remove_file(script)?;
    assert!(
        matches!(guarded, Ok(Err(ServiceError::Timeout))),
        "{guarded:?}"
    );
    assert_eq!(service.operations.available_permits(), MAX_CONCURRENCY);
    Ok(())
}

#[tokio::test]
async fn invalid_arguments_stop_before_any_side_effect() -> Result<(), Box<dyn std::error::Error>> {
    let service = WiretapService::new();
    let log = std::env::temp_dir().join(format!("wiretap-invalid-{}", std::process::id()));
    for arguments in [
        json!({"upstream": "http://127.0.0.1:1", "log": log, "listen": "4097"}),
        json!({"upstream": "http://127.0.0.1:1", "log": log, "lissten": 0}),
        json!({"upstream": "127.0.0.1:1", "log": log}),
        json!({"log": log}),
    ] {
        let result = service.invoke("wiretap_start_proxy", &arguments).await;
        assert!(
            matches!(result, Err(ServiceError::InvalidArgument(_))),
            "{arguments}"
        );
        assert!(!log.try_exists()?, "{arguments} created the log");
        assert!(service.proxies.lock().await.is_empty());
    }
    let versions = service.invoke("wiretap_versions", &Value::Null).await?;
    assert!(versions.get("genesis-wiretap").is_some());
    let unknown = service.invoke("missing", &json!({})).await;
    assert!(matches!(unknown, Err(ServiceError::UnknownTool(_))));
    Ok(())
}

// Literal on purpose: a changed owner constant must fail this contract.
#[test]
fn description_keeps_the_published_owner_values() {
    let description = WiretapService::new().describe();
    let security = &description.security;
    assert_eq!(security["lease_issuer"], "genesis-wiretap");
    assert_eq!(security["lease_audience"], "genesis-wiretap");
    assert_eq!(
        security["lease_format"],
        "v2:issuer:audience:expiry:capabilities:nonce:blake3-keyed-mac"
    );
    let profiles: Vec<_> = description.state["stdio_profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|profile| profile["id"].as_str())
        .collect();
    assert_eq!(
        profiles,
        [
            "auto",
            "mcp",
            "acp",
            "codex-app-server",
            "claude-stream-json"
        ]
    );
    assert_eq!(crate::security::KEY_ENV, "GENESIS_WIRETAP_LEASE_KEY");
    assert_eq!(crate::security::TLS_CERT_ENV, "GENESIS_WIRETAP_TLS_CERT");
    assert_eq!(crate::security::TLS_KEY_ENV, "GENESIS_WIRETAP_TLS_KEY");
    #[cfg(feature = "gmcp-sidecar")]
    {
        assert_eq!(crate::sidecar::TLS_CERT_ENV, crate::security::TLS_CERT_ENV);
        assert_eq!(crate::sidecar::TLS_KEY_ENV, crate::security::TLS_KEY_ENV);
    }
}

#[test]
fn service_log_readers_check_record_count_and_line_numbers()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!("wiretap-rows-{}.jsonl", std::process::id()));
    let mut file = std::fs::File::create_new(&path)?;
    let args = json!({"log":path, "n":u64::MAX});
    let note = "{\"ev\":\"note\",\"seq\":1,\"t\":0,\"text\":\"\"}\n";
    file.write_all(note.repeat(100_000).as_bytes())?;
    let exact = tail(&args);
    file.write_all(note.as_bytes())?;
    let excess = summarize_log(&args);
    drop(file);
    std::fs::write(&path, "\n  \ninvalid\n")?;
    let malformed = tail(&args);
    std::fs::remove_file(&path)?;
    let result = exact?;
    assert_eq!(result["total"], 100_000);
    assert_eq!(result["events"].as_array().map(Vec::len), Some(200));
    assert!(excess.is_err_and(|e| e.to_string().contains("100000 record limit")));
    assert!(malformed.is_err_and(|e| e.to_string().contains("line 3:")));
    Ok(())
}

/// One bad line fails the call. A partial result would look complete.
#[test]
fn reader_policy_is_bounded() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!("wiretap-service-read-{}", std::process::id()));
    let note = r#"{"ev":"note","seq":1,"t":0,"text":""}"#;
    std::fs::write(&path, format!("{note}\n{{\"ev\":\"note\"\n{note}\n"))?;
    let malformed = summarize_log(&json!({"log": path}));
    let file = std::fs::File::create(&path)?;
    file.set_len(u64::try_from(MAX_RESPONSE_BYTES)? + 1)?;
    let oversized = tail(&json!({"log": path}));
    std::fs::remove_file(&path)?;
    assert!(malformed.is_err_and(|error| error.to_string().contains("line 2:")));
    assert!(oversized.is_err_and(|error| error.to_string().contains("4194304 byte limit")));
    Ok(())
}

#[test]
fn summary_uses_the_existing_upper_rank_for_even_samples() {
    let response = |id: u64, ms: f64, status: u16| WireEvent::Response {
        seq: 1,
        t: 0,
        id,
        side: "upstream".to_string(),
        status,
        headers: BTreeMap::new(),
        raw_headers: None,
        http_version: None,
        body_base64: None,
        body: None,
        ms,
        streamed: false,
    };
    let mut events = vec![
        WireEvent::Request {
            seq: 0,
            t: 0,
            id: 1,
            method: "GET".to_string(),
            path: "/x?ignored".to_string(),
            headers: BTreeMap::new(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "upstream".to_string(),
        },
        WireEvent::Note {
            seq: 1,
            t: 0,
            text: "ignored".to_string(),
        },
        response(2, 900.0, 500), // No request with this ID.
    ];
    for ms in (1..=20u16).rev() {
        let status = if ms == 1 { 404 } else { 200 };
        events.push(response(1, f64::from(ms), status));
    }
    assert_eq!(
        summarize(&events),
        json!({"/x": {
            "count": 20,
            "median_ms": 11.0,
            "p95_ms": 20.0,
            "statuses": {"200": 19, "404": 1}
        }})
    );
}

async fn managed_proxy(service: &WiretapService) -> Result<String, ServiceError> {
    let started = service
        .invoke(
            "wiretap_start_proxy",
            &json!({"upstream": "http://127.0.0.1:1"}),
        )
        .await?;
    Ok(required_str(&started, "proxy")?.to_owned())
}

#[tokio::test]
async fn proxy_stop_releases_the_listener_before_success() -> Result<(), Box<dyn std::error::Error>>
{
    let service = WiretapService::new();
    let proxy = managed_proxy(&service).await?;
    let args = json!({"proxy":proxy});
    let stopped = service.invoke("wiretap_stop_proxy", &args).await?;
    let addr = proxy.strip_prefix("http://").ok_or("invalid proxy URL")?;
    let listener = std::net::TcpListener::bind(addr)?;
    assert_eq!(required_str(&stopped, "stopped")?, proxy);
    let again = service.invoke("wiretap_stop_proxy", &args).await;
    assert!(matches!(again, Err(ServiceError::NotFound(_))));
    drop(listener);
    Ok(())
}

#[tokio::test]
async fn proxy_stop_rejects_a_closed_shutdown_channel() -> Result<(), Box<dyn std::error::Error>> {
    let service = WiretapService::new();
    let proxy = managed_proxy(&service).await?;
    let (closed, receiver) = tokio::sync::oneshot::channel();
    drop(receiver);
    service
        .proxies
        .lock()
        .await
        .get_mut(&proxy)
        .ok_or("missing proxy")?
        .shutdown = closed;
    let stopped = service
        .invoke("wiretap_stop_proxy", &json!({"proxy":proxy}))
        .await;
    assert!(
        matches!(stopped, Err(ServiceError::Operation(ref reason)) if reason.contains("shutdown"))
    );
    Ok(())
}

#[tokio::test]
async fn proxy_stop_reports_failed_capture_and_returns_slot()
-> Result<(), Box<dyn std::error::Error>> {
    let service = WiretapService::new();
    let proxy = managed_proxy(&service).await?;
    service
        .proxies
        .lock()
        .await
        .get(&proxy)
        .ok_or("missing proxy")?
        .log
        .fail_persist();
    let stopped = service
        .invoke("wiretap_stop_proxy", &json!({"proxy":proxy}))
        .await;
    assert!(
        matches!(stopped, Err(ServiceError::Operation(ref reason)) if reason.contains("proxy capture"))
    );
    assert_eq!(
        service.managed_resources.available_permits(),
        MAX_CONCURRENCY
    );
    Ok(())
}

#[tokio::test]
async fn proxy_stop_reports_listener_errors() -> Result<(), Box<dyn std::error::Error>> {
    let service = WiretapService::new();
    let proxy = managed_proxy(&service).await?;
    let mut task = JoinSet::new();
    task.spawn(async { Err(std::io::Error::other("listener fault")) });
    service
        .proxies
        .lock()
        .await
        .get_mut(&proxy)
        .ok_or("missing proxy")?
        .task = task;
    let stopped = service
        .invoke("wiretap_stop_proxy", &json!({"proxy":proxy}))
        .await;
    assert!(
        matches!(stopped, Err(ServiceError::Operation(ref reason)) if reason.contains("serve proxy: listener fault"))
    );
    Ok(())
}

#[tokio::test]
async fn cancelling_proxy_stop_aborts_the_task_and_releases_capacity()
-> Result<(), Box<dyn std::error::Error>> {
    let service = WiretapService::new();
    let proxy = managed_proxy(&service).await?;
    let addr = proxy.strip_prefix("http://").ok_or("invalid proxy URL")?;
    let remaining = u32::try_from(MAX_CONCURRENCY - 1)?;
    let reserved = service.managed_resources.try_acquire_many(remaining)?;
    let args = json!({"proxy":proxy});
    let mut stop = Box::pin(service.invoke("wiretap_stop_proxy", &args));
    let progress = futures::poll!(&mut stop);
    assert!(progress.is_pending());
    let free_registry = service.proxies.try_lock()?.is_empty();
    assert!(free_registry);
    drop(stop);
    // The current-thread runtime cannot poll the cancelled task until we yield.
    let bound = std::net::TcpListener::bind(addr);
    assert!(bound.is_err_and(|error| error.kind() == std::io::ErrorKind::AddrInUse));
    let capacity = service.reserve_resource();
    assert!(matches!(capacity, Err(ServiceError::Busy)));
    let slot =
        tokio::time::timeout(Duration::from_secs(2), service.managed_resources.acquire()).await??;
    let listener = std::net::TcpListener::bind(addr)?;
    drop((listener, reserved, slot));
    assert_eq!(
        service.managed_resources.available_permits(),
        MAX_CONCURRENCY
    );
    Ok(())
}

#[test]
fn managed_resources_are_bounded() -> Result<(), ServiceError> {
    let service = WiretapService::new();
    let mut reservations = Vec::new();
    for _ in 0..MAX_CONCURRENCY {
        reservations.push(service.reserve_resource()?);
    }
    if !matches!(service.reserve_resource(), Err(ServiceError::Busy)) {
        return Err(ServiceError::Operation(
            "managed resource limit was not enforced".to_string(),
        ));
    }
    drop(reservations);
    drop(service.reserve_resource()?);
    Ok(())
}
