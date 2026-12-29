//! Canonical Wiretap service core used by every transport adapter.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::bounded_io;
use crate::contracts::{
    INTERFACE_VERSION, MAX_CONCURRENCY, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, RATE_LIMIT_RPS,
    REQUEST_TIMEOUT_MS, SERVICE_ID, ServiceDescription, ServiceHealth, ServiceVersion,
    tool_contracts,
};
use crate::log::{WireEvent, WireLog};
use crate::output::{OutputFormat, OutputOptions, persist_test_run};
use crate::proxy::{ProxyState, router};

// Field order closes the socket before returning capacity even if Tokio
// cancels serve before its first poll. During serve, the task holds the permit.
struct ProxyListener {
    listener: tokio::net::TcpListener,
    _resource: OwnedSemaphorePermit,
}

impl ProxyListener {
    async fn serve(
        self,
        state: ProxyState,
        shutdown: tokio::sync::oneshot::Receiver<()>,
    ) -> std::io::Result<()> {
        axum::serve(self.listener, router(state))
            // Dropping the service requests shutdown just like an explicit signal.
            .with_graceful_shutdown(async move { shutdown.await.unwrap_or_default() })
            .await
    }
}

struct RunningProxy {
    console: String,
    log_path: Option<String>,
    log: Arc<WireLog>,
    shutdown: tokio::sync::oneshot::Sender<()>,
    // Dropping a cancelled stop must abort the listener, not detach it.
    task: JoinSet<std::io::Result<()>>,
}

struct CountingWriter {
    count: usize,
}

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.count = self.count.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ProxyStartPlan {
    upstream: String,
    listen: u16,
    resource: OwnedSemaphorePermit,
    log_path: Option<String>,
    log: Arc<WireLog>,
    state: ProxyState,
}

impl ProxyStartPlan {
    fn prepare(service: &WiretapService, args: &Value) -> Result<Self, ServiceError> {
        let upstream = required_str(args, "upstream")?.to_string();
        let listen = args.get("listen").and_then(Value::as_u64).unwrap_or(0);
        let listen = match u16::try_from(listen) {
            Ok(port) => port,
            Err(_) => {
                return Err(ServiceError::InvalidArgument(
                    "listen must be <= 65535".to_string(),
                ));
            }
        };
        let resource = service.reserve_resource()?;
        let log_path = args.get("log").and_then(Value::as_str).map(str::to_string);
        let log = Arc::new(
            WireLog::new(log_path.as_deref())
                .map_err(|error| ServiceError::Operation(format!("open log: {error}")))?,
        );
        let sanitizer: crate::proxy::SanitizeLogFn =
            Arc::new(|input: &[u8], max_output_bytes: usize| {
                crate::sanitize::sanitize_for_http_status(input, max_output_bytes).map_err(
                    |(code, msg)| {
                        (
                            axum::http::StatusCode::from_u16(code)
                                .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR),
                            msg,
                        )
                    },
                )
            });
        let state = ProxyState::new(upstream.clone(), Arc::clone(&log), log_path.clone())
            .map_err(ServiceError::Operation)?
            .with_sanitizer(sanitizer);
        Ok(Self {
            upstream,
            listen,
            resource,
            log_path,
            log,
            state,
        })
    }

    fn spawn(
        self,
        listener: tokio::net::TcpListener,
    ) -> Result<(String, RunningProxy, Value), ServiceError> {
        let bound = listener
            .local_addr()
            .map_err(|error| ServiceError::Operation(error.to_string()))?;
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let mut task = JoinSet::new();
        let socket = ProxyListener {
            listener,
            _resource: self.resource,
        };
        task.spawn(socket.serve(self.state, shutdown_rx));
        let base = format!("http://{bound}");
        let console = format!("{base}/__wiretap/");
        let response = json!({
            "proxy": base,
            "console": console,
            "upstream": self.upstream,
            "log": self.log_path
        });
        let running = RunningProxy {
            console,
            log_path: self.log_path,
            log: self.log,
            shutdown,
            task,
        };
        Ok((base, running, response))
    }
}

struct RateWindow {
    started: Instant,
    count: u64,
}

struct CancelSanitizerOnDrop(Option<crate::sanitize::SanitizeCancellation>);

impl CancelSanitizerOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CancelSanitizerOnDrop {
    fn drop(&mut self) {
        if let Some(cancellation) = self.0.take() {
            cancellation.cancel();
        }
    }
}

#[derive(Debug)]
pub enum ServiceError {
    Busy,
    RateLimited,
    InvalidArgument(String),
    NotFound(String),
    Operation(String),
    ResponseTooLarge(usize),
    Timeout,
    UnknownTool(String),
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => write!(f, "service concurrency limit reached"),
            Self::RateLimited => write!(f, "service request rate limit reached"),
            Self::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            Self::NotFound(message) => write!(f, "not found: {message}"),
            Self::Operation(message) => write!(f, "operation failed: {message}"),
            // Keep the wording MCP clients already receive for this failure.
            Self::ResponseTooLarge(bytes) => write!(
                f,
                "operation failed: result is {bytes} bytes; limit is {MAX_RESPONSE_BYTES}"
            ),
            Self::Timeout => write!(f, "operation exceeded the {REQUEST_TIMEOUT_MS} ms timeout"),
            Self::UnknownTool(name) => write!(f, "unknown tool {name:?}"),
        }
    }
}

impl std::error::Error for ServiceError {}

pub struct WiretapService {
    operations: Arc<Semaphore>,
    managed_resources: Arc<Semaphore>,
    // Tokio guards protect only the window update and registry edits, never I/O.
    rate_window: tokio::sync::Mutex<RateWindow>,
    proxies: tokio::sync::Mutex<HashMap<String, RunningProxy>>,
    servers: tokio::sync::Mutex<HashMap<String, crate::server::RunningServer>>,
}

impl Default for WiretapService {
    fn default() -> Self {
        Self {
            operations: Arc::new(Semaphore::new(MAX_CONCURRENCY)),
            managed_resources: Arc::new(Semaphore::new(MAX_CONCURRENCY)),
            rate_window: tokio::sync::Mutex::new(RateWindow {
                started: Instant::now(),
                count: 0,
            }),
            proxies: tokio::sync::Mutex::new(HashMap::new()),
            servers: tokio::sync::Mutex::new(HashMap::new()),
        }
    }
}

impl WiretapService {
    pub fn new() -> Self {
        Self::default()
    }

    fn reserve_resource(&self) -> Result<OwnedSemaphorePermit, ServiceError> {
        match Arc::clone(&self.managed_resources).try_acquire_owned() {
            Ok(permit) => Ok(permit),
            Err(tokio::sync::TryAcquireError::NoPermits) => Err(ServiceError::Busy),
            Err(tokio::sync::TryAcquireError::Closed) => Err(ServiceError::Operation(
                "managed resource semaphore closed".to_string(),
            )),
        }
    }

    pub fn health(&self) -> ServiceHealth {
        ServiceHealth {
            status: "ok".to_string(),
            ready: true,
            service: SERVICE_ID.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    pub fn version(&self) -> ServiceVersion {
        ServiceVersion {
            service: SERVICE_ID.to_string(),
            id: SERVICE_ID.to_string(),
            name: "Genesis Wiretap".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            interface_version: INTERFACE_VERSION.to_string(),
            mcp_http: "streamable-http".to_string(),
            mcp_stdio: "newline-jsonrpc".to_string(),
            acp_stdio: "protocol-observation".to_string(),
            build: if cfg!(debug_assertions) {
                "debug".to_string()
            } else {
                "release".to_string()
            },
            hashes: executable_hashes(),
        }
    }

    pub fn describe(&self) -> ServiceDescription {
        ServiceDescription {
            service: self.version(),
            execution_modes: vec!["embedded".to_string(), "sidecar".to_string()],
            transports: vec![
                "stdio".to_string(),
                "streamable-http".to_string(),
                "http-proxy".to_string(),
                "websocket".to_string(),
            ],
            tools: tool_contracts()
                .iter()
                .map(|tool| {
                    let mut wire = tool.to_wire();
                    wire["requiredCapabilities"] = json!(tool.required_capabilities);
                    wire["sideEffects"] = json!(tool.side_effects);
                    wire
                })
                .collect(),
            output_formats: vec![
                "json".to_string(),
                "jsonl".to_string(),
            ],
            security: json!({
                "loopback_default": true,
                "sidecar_remote_requires_lease_key": true,
                "sidecar_remote_requires_tls_cert_and_key": true,
                "legacy_capture_remote_security": "operator-managed trusted link or secure tunnel",
                "lease_issuer": crate::security::LEASE_ISSUER,
                "lease_audience": crate::security::LEASE_AUDIENCE,
                "lease_format": crate::security::LEASE_FORMAT
            }),
            limits: json!({
                "max_request_bytes": MAX_REQUEST_BYTES,
                "max_response_bytes": MAX_RESPONSE_BYTES,
                "max_concurrency": MAX_CONCURRENCY,
                "max_managed_resources": MAX_CONCURRENCY,
                "max_outstanding_stdio_requests": MAX_CONCURRENCY,
                "max_stdio_frame_bytes": MAX_RESPONSE_BYTES,
                "max_queue_depth": 0,
                "timeout_ms": REQUEST_TIMEOUT_MS,
                "rate_limit_rps": RATE_LIMIT_RPS
            }),
            events: json!({
                "produces": ["wiretap.capture.event", "wiretap.test-run.completed"],
                "subscribes": []
            }),
            state: json!({
                "owned_keys": ["proxies", "servers", "capture-events", "test-runs"],
                "persistence": if cfg!(feature = "internal-fleet") {
                    "optional-jsonl-or-osm"
                } else {
                    "optional-jsonl"
                },
                "stdio_profiles": crate::stdio::profile_contracts()
            }),
        }
    }

    pub async fn invoke(&self, name: &str, args: &Value) -> Result<Value, ServiceError> {
        self.invoke_within(name, args, Duration::from_millis(REQUEST_TIMEOUT_MS))
            .await
    }

    async fn invoke_within(
        &self,
        name: &str,
        args: &Value,
        limit: Duration,
    ) -> Result<Value, ServiceError> {
        static EMPTY_ARGS: OnceLock<Value> = OnceLock::new();
        let permit = match Arc::clone(&self.operations).try_acquire_owned() {
            Ok(permit) => permit,
            Err(tokio::sync::TryAcquireError::NoPermits) => return Err(ServiceError::Busy),
            Err(tokio::sync::TryAcquireError::Closed) => {
                return Err(ServiceError::Operation(
                    "service operation semaphore closed".to_string(),
                ));
            }
        };
        let mut rate_window = self.rate_window.lock().await;
        if rate_window.started.elapsed() >= Duration::from_secs(1) {
            rate_window.started = Instant::now();
            rate_window.count = 0;
        }
        if rate_window.count >= RATE_LIMIT_RPS {
            return Err(ServiceError::RateLimited);
        }
        rate_window.count += 1;
        drop(rate_window);
        // One check for every adapter, before anything has a side effect.
        let args = if args.is_null() {
            EMPTY_ARGS.get_or_init(|| json!({}))
        } else {
            args
        };
        crate::contracts::check_arguments(name, args)
            .ok_or_else(|| ServiceError::UnknownTool(name.to_string()))?
            .map_err(ServiceError::InvalidArgument)?;
        let Ok(dispatched) = tokio::time::timeout(limit, self.dispatch(name, args, permit)).await
        else {
            return Err(ServiceError::Timeout);
        };
        let value = dispatched?;
        let mut counter = CountingWriter { count: 0 };
        serde_json::to_writer(&mut counter, &value)
            .map_err(|error| ServiceError::Operation(format!("serialize result: {error}")))?;
        if counter.count > MAX_RESPONSE_BYTES {
            return Err(ServiceError::ResponseTooLarge(counter.count));
        }
        Ok(value)
    }

    async fn dispatch(
        &self,
        name: &str,
        args: &Value,
        permit: OwnedSemaphorePermit,
    ) -> Result<Value, ServiceError> {
        match name {
            "gmcp.echo" => echo(args),
            "wiretap_start_proxy" => self.start_proxy(args).await,
            "wiretap_stop_proxy" => self.stop_proxy(args, permit).await,
            "wiretap_tail" => {
                let args = args.clone();
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    tail(&args)
                })
                .await
                .map_err(|error| ServiceError::Operation(format!("join tail: {error}")))?
            }
            "wiretap_summarize" => {
                let args = args.clone();
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    summarize_log(&args)
                })
                .await
                .map_err(|error| ServiceError::Operation(format!("join summarize: {error}")))?
            }
            "wiretap_compare" => compare(args).await,
            "wiretap_start_server" => self.start_server(args, permit).await,
            "wiretap_stop_server" => self.stop_server(args, permit).await,
            "wiretap_versions" => tokio::task::spawn_blocking(move || {
                let _permit = permit;
                crate::server::versions()
            })
            .await
            .map_err(|error| ServiceError::Operation(format!("join versions: {error}"))),
            "wiretap_doctor" => run_doctor_with(args, permit, crate::doctor::run).await,
            "wiretap_sanitize_capture" => {
                let args = args.clone();
                let cancellation = crate::sanitize::SanitizeCancellation::default();
                let worker_cancellation = cancellation.clone();
                let mut cancel_on_drop = CancelSanitizerOnDrop(Some(cancellation));
                let joined = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    crate::sanitize::run_with_cancellation(&args, worker_cancellation)
                })
                .await;
                cancel_on_drop.disarm();
                let report = joined
                    .map_err(|error| ServiceError::Operation(format!("join sanitizer: {error}")))?
                    .map_err(|error| match error {
                        crate::sanitize::SanitizeError::InvalidArgument(message) => {
                            ServiceError::InvalidArgument(message)
                        }
                        crate::sanitize::SanitizeError::Operation(message) => {
                            ServiceError::Operation(message)
                        }
                    })?;
                serde_json::to_value(report).map_err(|error| {
                    ServiceError::Operation(format!("serialize sanitizer report: {error}"))
                })
            }
            "wiretap_run_script" => run_script(args, permit).await,
            "wiretap_replay_capture" => replay_capture(args, permit).await,
            "wiretap_plugin_inspect" => plugin_inspect(args).await,
            "wiretap_plugin_run" => plugin_run(args).await,
            other => Err(ServiceError::UnknownTool(other.to_string())),
        }
    }

    async fn start_proxy(&self, args: &Value) -> Result<Value, ServiceError> {
        let plan = ProxyStartPlan::prepare(self, args)?;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", plan.listen))
            .await
            .map_err(|error| ServiceError::Operation(format!("bind proxy: {error}")))?;
        let (base, running, response) = plan.spawn(listener)?;
        self.proxies.lock().await.insert(base, running);
        Ok(response)
    }

    async fn stop_proxy(
        &self,
        args: &Value,
        permit: OwnedSemaphorePermit,
    ) -> Result<Value, ServiceError> {
        let proxy = required_str(args, "proxy")?;
        let mut running = self
            .proxies
            .lock()
            .await
            .remove(proxy)
            .ok_or_else(|| ServiceError::NotFound(format!("proxy {proxy}")))?;
        // Join even if the receiver closed. A failed listener is the more precise error.
        let signal = running.shutdown.send(());
        running
            .task
            .join_next()
            .await
            .ok_or_else(|| ServiceError::Operation("missing proxy task".into()))?
            .map_err(|error| ServiceError::Operation(format!("join proxy: {error}")))?
            .map_err(|error| ServiceError::Operation(format!("serve proxy: {error}")))?;
        signal.map_err(|()| ServiceError::Operation("proxy shutdown channel closed".into()))?;
        let log = running.log;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            log.flush_barrier()?;
            log.check_health()
        })
        .await
        .map_err(|error| ServiceError::Operation(format!("join proxy capture flush: {error}")))?
        .map_err(|error| ServiceError::Operation(format!("proxy capture: {error}")))?;
        Ok(json!({ "stopped": proxy, "log": running.log_path, "console_was": running.console }))
    }

    async fn start_server(
        &self,
        args: &Value,
        permit: OwnedSemaphorePermit,
    ) -> Result<Value, ServiceError> {
        let backend = crate::server::Backend::parse(
            args.get("backend")
                .and_then(Value::as_str)
                .unwrap_or("genesis"),
        )
        .map_err(ServiceError::InvalidArgument)?;
        let port = args.get("port").and_then(Value::as_u64).unwrap_or(0);
        let port = u16::try_from(port)
            .map_err(|_| ServiceError::InvalidArgument("port must be <= 65535".to_string()))?;
        let resource = self.reserve_resource()?;
        let spec = crate::server::ServerSpec {
            backend,
            port,
            directory: args
                .get("directory")
                .and_then(Value::as_str)
                .map(str::to_string),
            db: args.get("db").and_then(Value::as_str).map(str::to_string),
        };
        let server = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            crate::server::start_managed(&spec, resource)
        })
        .await
        .map_err(|error| ServiceError::Operation(format!("join server start: {error}")))?
        .map_err(ServiceError::Operation)?;
        let info = json!({
            "url": server.base_url,
            "pid": server.pid,
            "backend": format!("{:?}", server.backend)
        });
        let previous = self
            .servers
            .lock()
            .await
            .insert(server.base_url.clone(), server);
        // Replacing a stale entry can stop a child. Do not hold the registry lock.
        drop(previous);
        Ok(info)
    }

    async fn stop_server(
        &self,
        args: &Value,
        permit: OwnedSemaphorePermit,
    ) -> Result<Value, ServiceError> {
        let url = required_str(args, "url")?;
        let server = self
            .servers
            .lock()
            .await
            .remove(url)
            .ok_or_else(|| ServiceError::NotFound(format!("server {url}")))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            server.stop()
        })
        .await
        .map_err(|error| ServiceError::Operation(format!("join server stop: {error}")))?
        .map_err(|error| ServiceError::Operation(format!("stop server: {error}")))?;
        Ok(json!({ "stopped": url }))
    }
}

const HASH_CHUNK_BYTES: usize = 64 * 1024;
const MAX_EXECUTABLE_HASH_BYTES: u64 = 512 * 1024 * 1024;

async fn run_doctor_with<F>(
    args: &Value,
    permit: OwnedSemaphorePermit,
    runner: F,
) -> Result<Value, ServiceError>
where
    F: FnOnce(&Value) -> Result<crate::contracts::DoctorReport, String> + Send + 'static,
{
    let args = args.clone();
    let report = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        runner(&args)
    })
    .await
    .map_err(|error| ServiceError::Operation(format!("join doctor: {error}")))?
    .map_err(ServiceError::InvalidArgument)?;
    serde_json::to_value(report)
        .map_err(|error| ServiceError::Operation(format!("serialize doctor report: {error}")))
}

fn hash_file_streaming(path: &Path) -> Result<Value, String> {
    const MAX_HASH_READS: usize = 65_536;
    let file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let mut reader = BufReader::with_capacity(HASH_CHUNK_BYTES, file);
    let mut blake3_hasher = blake3::Hasher::new();
    let mut sha256_hasher = Sha256::new();
    let mut buffer = [0u8; HASH_CHUNK_BYTES];
    let mut total_bytes = 0u64;
    for _ in 0..MAX_HASH_READS {
        match reader.read(&mut buffer) {
            Ok(0) => {
                let blake3 = blake3_hasher.finalize().to_hex().to_string();
                let sha256 = crate::security::hex_lower(&sha256_hasher.finalize());
                return Ok(json!({ "blake3": blake3, "sha256": sha256 }));
            }
            Ok(count) => {
                total_bytes = total_bytes.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
                if total_bytes > MAX_EXECUTABLE_HASH_BYTES {
                    return Err(format!(
                        "executable exceeds {MAX_EXECUTABLE_HASH_BYTES} byte hashing limit"
                    ));
                }
                if let Some(chunk) = buffer.get(..count) {
                    blake3_hasher.update(chunk);
                    sha256_hasher.update(chunk);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.to_string()),
        }
    }
    Err("executable hash read iteration limit reached".to_string())
}

fn executable_hashes() -> Value {
    static HASHES: OnceLock<Value> = OnceLock::new();
    HASHES
        .get_or_init(|| {
            let result = std::env::current_exe()
                .map_err(|error| error.to_string())
                .and_then(|path| hash_file_streaming(&path));
            match result {
                Ok(hashes) => hashes,
                Err(error) => json!({ "error": error }),
            }
        })
        .clone()
}

fn echo(args: &Value) -> Result<Value, ServiceError> {
    let message = required_str(args, "message")?;
    Ok(json!({ "echo": message }))
}

fn plugin_config_from_args(
    args: &Value,
) -> Result<crate::plugin_host::PluginHostConfig, ServiceError> {
    let executable = required_str(args, "executable")?;
    let mut config = crate::plugin_host::PluginHostConfig::new(executable);
    if let Some(arguments) = args.get("arguments") {
        let list = arguments.as_array().ok_or_else(|| {
            ServiceError::InvalidArgument("arguments must be an array of strings".to_string())
        })?;
        for argument in list {
            config.args.push(
                argument
                    .as_str()
                    .ok_or_else(|| {
                        ServiceError::InvalidArgument(
                            "arguments must be an array of strings".to_string(),
                        )
                    })?
                    .to_string(),
            );
        }
    }
    // Cold-spawning an arbitrary executable varies with machine load, so the
    // service profile allows a generous handshake within the 30-second invoke
    // ceiling rather than the CLI's tighter default.
    config.handshake_timeout_ms = 15_000;
    if let Some(value) = args.get("timeout_ms") {
        let ms = value.as_u64().filter(|ms| *ms > 0).ok_or_else(|| {
            ServiceError::InvalidArgument("timeout_ms must be a positive integer".to_string())
        })?;
        config.handshake_timeout_ms = ms;
        config.response_timeout_ms = ms;
    }
    // Service responses are capped at MAX_RESPONSE_BYTES and invoke has a
    // 30-second ceiling, so the service profile retains less than the CLI.
    config.max_observations = 4_096;
    config.max_diagnostics = 256;
    config.max_collected_bytes = 2 * 1024 * 1024;
    config.run_timeout_ms = 25_000;
    config.validate().map_err(ServiceError::InvalidArgument)?;
    Ok(config)
}

async fn plugin_inspect(args: &Value) -> Result<Value, ServiceError> {
    let config = plugin_config_from_args(args)?;
    let report = crate::plugin_host::inspect(&config)
        .await
        .map_err(ServiceError::Operation)?;
    Ok(json!(report))
}

async fn plugin_run(args: &Value) -> Result<Value, ServiceError> {
    let mut config = plugin_config_from_args(args)?;
    let capture = required_str(args, "capture")?;
    if let Some(value) = args.get("frames") {
        let frames = value.as_u64().filter(|frames| *frames > 0).ok_or_else(|| {
            ServiceError::InvalidArgument("frames must be a positive integer".to_string())
        })?;
        config.max_frames = usize::try_from(frames)
            .map_err(|_| ServiceError::InvalidArgument("frames is out of range".to_string()))?;
        config.validate().map_err(ServiceError::InvalidArgument)?;
    }
    let feed = crate::plugin_host::frames_from_capture(capture, config.max_frames)
        .map_err(ServiceError::Operation)?;
    let report = crate::plugin_host::run(&config, capture, feed)
        .await
        .map_err(ServiceError::Operation)?;
    Ok(json!(report))
}

fn required_str<'a>(args: &'a Value, name: &str) -> Result<&'a str, ServiceError> {
    args.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| ServiceError::InvalidArgument(format!("{name} is required")))
}

const MAX_LOG_BYTES: usize = MAX_RESPONSE_BYTES;
const MAX_LOG_RECORDS: usize = bounded_io::MAX_JSONL_RECORDS;

fn stream_wire_events(
    path: &str,
    on_event: &mut dyn FnMut(WireEvent),
) -> Result<usize, ServiceError> {
    bounded_io::stream_wire_events_from_path(
        path,
        MAX_LOG_BYTES,
        MAX_LOG_RECORDS,
        |_line_no, event| {
            on_event(event);
            Ok(())
        },
    )
    .map_err(ServiceError::Operation)
}

fn tail(args: &Value) -> Result<Value, ServiceError> {
    let log = required_str(args, "log")?;
    let rows = args.get("n").and_then(Value::as_u64).unwrap_or(20);
    let n = usize::try_from(rows.clamp(1, 200)).unwrap_or(200);
    let mut window: VecDeque<WireEvent> = VecDeque::with_capacity(n);
    let total = stream_wire_events(log, &mut |event| {
        if window.len() == n {
            window.pop_front();
        }
        window.push_back(event);
    })?;
    Ok(json!({ "total": total, "events": window }))
}

fn summarize_log(args: &Value) -> Result<Value, ServiceError> {
    let log = required_str(args, "log")?;
    let mut accumulator = SummaryAccumulator::default();
    let total = stream_wire_events(log, &mut |event| accumulator.observe(&event))?;
    Ok(json!({ "paths": accumulator.finish(), "events": total }))
}


#[derive(Default)]
struct RouteAggregate {
    times: Vec<f64>,
    statuses: BTreeMap<u16, u64>,
}

#[derive(Default)]
struct SummaryAccumulator {
    route_ids: BTreeMap<String, usize>,
    routes: Vec<RouteAggregate>,
    request_route: HashMap<u64, usize>,
}

impl SummaryAccumulator {
    fn observe(&mut self, event: &WireEvent) {
        // Name every variant so a new one cannot drop out of the summary unseen.
        match event {
            WireEvent::Request { id, path, .. } => {
                let route = path.split('?').next().unwrap_or(path);
                let index = if let Some(&existing) = self.route_ids.get(route) {
                    existing
                } else {
                    let next = self.routes.len();
                    self.routes.push(RouteAggregate::default());
                    self.route_ids.insert(route.to_string(), next);
                    next
                };
                self.request_route.insert(*id, index);
            }
            WireEvent::Response { id, ms, status, .. } => {
                let Some(&index) = self.request_route.get(id) else {
                    return;
                };
                if let Some(aggregate) = self.routes.get_mut(index) {
                    aggregate.times.push(*ms);
                    *aggregate.statuses.entry(*status).or_insert(0) += 1;
                }
            }
            WireEvent::Verdict { .. } | WireEvent::Note { .. } | WireEvent::WsFrame { .. } => {}
        }
    }

    fn finish(mut self) -> Value {
        let mut output = serde_json::Map::new();
        for (path, index) in self.route_ids {
            let Some(aggregate) = self.routes.get_mut(index) else {
                continue;
            };
            if aggregate.times.is_empty() {
                continue;
            }
            aggregate.times.sort_by(|left, right| left.total_cmp(right));
            // Keep the existing zero-based rank, including the upper median.
            let quantile = |percent: usize| -> f64 {
                let rank = aggregate.times.len().saturating_mul(percent) / 100;
                aggregate.times.get(rank).copied().unwrap_or_default()
            };
            let statuses: BTreeMap<String, u64> = aggregate
                .statuses
                .iter()
                .map(|(code, count)| (code.to_string(), *count))
                .collect();
            output.insert(
                path,
                json!({
                    "count": aggregate.times.len(),
                    "median_ms": (quantile(50) * 100.0).round() / 100.0,
                    "p95_ms": (quantile(95) * 100.0).round() / 100.0,
                    "statuses": statuses
                }),
            );
        }
        Value::Object(output)
    }
}

#[cfg(test)]
fn summarize(events: &[WireEvent]) -> Value {
    let mut accumulator = SummaryAccumulator::default();
    for event in events {
        accumulator.observe(event);
    }
    accumulator.finish()
}

async fn compare(args: &Value) -> Result<Value, ServiceError> {
    let a = required_str(args, "a")?;
    let b = required_str(args, "b")?;
    let requests = required_str(args, "requests")?;
    crate::compare_runner::run(a, b, requests)
        .await
        .map_err(ServiceError::Operation)
}

async fn run_script(args: &Value, permit: OwnedSemaphorePermit) -> Result<Value, ServiceError> {
    let target = required_str(args, "target")?;
    let script = required_str(args, "script")?;
    let mut report = crate::runner::run(target, script)
        .await
        .map_err(ServiceError::Operation)?;
    attach_output(&mut report, script, args, permit).await?;
    Ok(report)
}

async fn replay_capture(args: &Value, permit: OwnedSemaphorePermit) -> Result<Value, ServiceError> {
    let target = required_str(args, "target")?;
    let capture = required_str(args, "capture")?;
    let mut report = crate::replay::run(target, capture)
        .await
        .map_err(ServiceError::Operation)?;
    attach_output(&mut report, capture, args, permit).await?;
    Ok(report)
}

async fn attach_output(
    report: &mut Value,
    source: &str,
    args: &Value,
    permit: OwnedSemaphorePermit,
) -> Result<(), ServiceError> {
    let format = OutputFormat::parse(args.get("format").and_then(Value::as_str))
        .map_err(|error| ServiceError::InvalidArgument(error.to_string()))?;
    let output = args
        .get("output")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let partition = args.get("partition").and_then(Value::as_u64);
    let osm_path = args
        .get("osm_path")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    if format.is_file_format() && output.is_none() {
        return Ok(());
    }
    let options = OutputOptions {
        format,
        output,
        partition,
        osm_path,
    };
    let report_clone = report.clone();
    let source = source.to_string();
    let receipt = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        persist_test_run(&report_clone, &source, &options)
    })
    .await
    .map_err(|error| ServiceError::Operation(error.to_string()))?
    .map_err(|error| ServiceError::Operation(error.to_string()))?;
    report["output"] = serde_json::to_value(receipt)
        .map_err(|error| ServiceError::Operation(error.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod worker_and_hash_tests {
    use super::*;

    #[tokio::test]
    async fn doctor_timeout_holds_concurrency_permit_until_worker_exits()
    -> Result<(), Box<dyn std::error::Error>> {
        let service = WiretapService::new();
        let permit = Arc::clone(&service.operations).try_acquire_owned()?;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let args = json!({});
        let timed_out = tokio::select! {
            result = run_doctor_with(&args, permit, move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                Err("worker finished after timeout".to_string())
            }) => Err(format!("doctor worker exited before timeout: {result:?}")),
            started = started_rx => {
                started?;
                Ok(ServiceError::Timeout)
            }
        };

        assert!(matches!(timed_out, Ok(ServiceError::Timeout)));
        assert_eq!(
            service.operations.available_permits(),
            MAX_CONCURRENCY - 1,
            "concurrency permit was released before the blocking doctor worker exited"
        );
        let full_capacity = u32::try_from(MAX_CONCURRENCY)?;
        assert!(service.operations.try_acquire_many(full_capacity).is_err());

        release_tx.send(())?;
        let reclaimed = tokio::time::timeout(
            Duration::from_secs(3),
            service.operations.acquire_many(full_capacity),
        )
        .await??;
        drop(reclaimed);
        assert_eq!(service.operations.available_permits(), MAX_CONCURRENCY);
        Ok(())
    }

    #[test]
    fn executable_hashes_matches_full_file_digest_streaming()
    -> Result<(), Box<dyn std::error::Error>> {
        // Larger than 3 * HASH_CHUNK_BYTES with an uneven tail to exercise multi-chunk streaming.
        const TEST_PAYLOAD_BYTES: usize = HASH_CHUNK_BYTES * 3 + 137;
        let mut payload = Vec::with_capacity(TEST_PAYLOAD_BYTES);
        for index in 0..TEST_PAYLOAD_BYTES {
            let byte = u8::try_from((index.wrapping_mul(31).wrapping_add(17)) & 0xff)?;
            payload.push(byte);
        }

        let path =
            std::env::temp_dir().join(format!("wiretap-stream-hash-{}.bin", std::process::id()));
        std::fs::write(&path, &payload)?;
        let streamed = hash_file_streaming(&path);
        let _ = std::fs::remove_file(&path);
        let streamed = streamed?;

        let expected_blake3 = blake3::hash(&payload).to_hex().to_string();
        let expected_sha256 = crate::security::hex_lower(&Sha256::digest(&payload));
        assert_eq!(streamed["blake3"], json!(expected_blake3));
        assert_eq!(streamed["sha256"], json!(expected_sha256));

        let current_exe = std::env::current_exe()?;
        let direct_exe = hash_file_streaming(&current_exe)?;
        assert_eq!(executable_hashes(), direct_exe);
        assert_eq!(direct_exe["blake3"].as_str().map(str::len), Some(64));
        assert_eq!(direct_exe["sha256"].as_str().map(str::len), Some(64));
        Ok(())
    }

    #[test]
    fn counting_writer_matches_serialized_json_byte_length()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut empty_counter = CountingWriter { count: 0 };
        serde_json::to_writer(&mut empty_counter, &json!({}))?;
        assert_eq!(empty_counter.count, 2);

        let value = json!({
            "nested": [1, true, "é€wiretap", { "key": "value" }],
            "count": 42
        });
        let expected = serde_json::to_vec(&value)?.len();
        let mut counter = CountingWriter { count: 0 };
        serde_json::to_writer(&mut counter, &value)?;
        assert_eq!(counter.count, expected);
        assert!(counter.count <= MAX_RESPONSE_BYTES);
        Ok(())
    }

    #[test]
    fn capture_trim_idle_reclaims_peak_capacity() -> Result<(), Box<dyn std::error::Error>> {
        const MAX_BURST_EVENTS: usize = 513;
        let mut capture = crate::inspect::Capture::default();
        for seq in 0..MAX_BURST_EVENTS {
            capture.add(WireEvent::Note {
                seq: u64::try_from(seq)?,
                t: u64::try_from(seq)?,
                text: format!("burst-{seq}"),
            })?;
        }
        let peak_capacity = capture.events.capacity();
        assert!(peak_capacity > MAX_BURST_EVENTS);
        capture.trim_idle();
        assert_eq!(capture.events.len(), MAX_BURST_EVENTS);
        assert!(capture.events.capacity() < peak_capacity);
        Ok(())
    }
}
