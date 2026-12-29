//! End-to-end integration tests for passive LLM provider stream adapters and
//! pre-model-router harness interception (`opencode`, `genesis-agent`, `claude`).

use std::error::Error;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::post;
use bytes::Bytes;
use futures::stream;
use serde_json::Value;

use genesis_wiretap::http_client::HttpClient;
use genesis_wiretap::intercept::{InterceptConfig, serve_with_config_and_shutdown};
use genesis_wiretap::log::WireLog;
use genesis_wiretap::provider_streams::{
    ProviderFilter, ProviderId, STREAM_TAP_SCHEMA_V1, StreamTapRecord, StreamTapSink, WireProtocol,
    encode_aws_eventstream_frame, wirepulse_enabled,
};
use genesis_wiretap::proxy::{ProxyState, apply_bind_policy, router, serve_listener_with_shutdown};
use genesis_wiretap::tls_ca::SessionCa;

type TestResult = Result<(), Box<dyn Error>>;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(|e| std::io::Error::other(e.to_string()))?;
        let path = std::env::temp_dir().join(format!(
            "wiretap-pstreams-{tag}-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(suffix)
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

const ANTHROPIC_CHUNKS: &[&[u8]] = &[
    b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_e2e_1\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":140,\"cache_read_input_tokens\":20}}}\n\n",
    b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\"}}\n\n",
    b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"plan\"}}\n\n",
    b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read_file\"}}\n\n",
    b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}}\n\n",
    b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello \"}}\n\n",
    b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"text_delta\",\"text\":\"world\"}}\n\n",
    b"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":33}}\n\n",
    b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
];

const OPENAI_CHAT_CHUNKS: &[&[u8]] = &[
    b"data: {\"id\":\"chatcmpl_e2e\",\"model\":\"deepseek-reasoner\",\"provider\":\"DeepSeek\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"think\"}}]}\n\n",
    b"data: {\"id\":\"chatcmpl_e2e\",\"model\":\"deepseek-reasoner\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"answer\"}}]}\n\n",
    b"data: {\"id\":\"chatcmpl_e2e\",\"model\":\"deepseek-reasoner\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":12,\"completion_tokens_details\":{\"reasoning_tokens\":7}}}\n\n",
    b"data: [DONE]\n\n",
];

const OPENAI_RESPONSES_CHUNKS: &[&[u8]] = &[
    b"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_e2e\",\"model\":\"gpt-5.4\"}}\n\n",
    b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"codex\"}\n\n",
    b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_e2e\",\"status\":\"completed\",\"usage\":{\"input_tokens\":88,\"output_tokens\":19}}}\n\n",
];

const GEMINI_CHUNKS: &[&[u8]] = &[
    b"data: {\"modelVersion\":\"gemini-2.5-pro\",\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"gem\"}]}}]}\n\n",
    b"data: {\"modelVersion\":\"gemini-2.5-pro\",\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"name\":\"search\",\"args\":{}}}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":25,\"candidatesTokenCount\":9,\"thoughtsTokenCount\":4}}\n\n",
];

const MISTRAL_CHUNKS: &[&[u8]] = &[
    b"event: conversation.response.started\ndata: {\"conversation_id\":\"conv_e2e\",\"model\":\"mistral-large-latest\"}\n\n",
    b"event: message.output.delta\ndata: {\"content\":\"bonjour\"}\n\n",
    b"event: conversation.response.done\ndata: {\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":5}}\n\n",
];

const OLLAMA_NDJSON_CHUNKS: &[&[u8]] = &[
    b"{\"model\":\"qwen3:32b\",\"message\":{\"role\":\"assistant\",\"thinking\":\"hmm\",\"content\":\"local\"},\"done\":false}\n",
    b"{\"model\":\"qwen3:32b\",\"message\":{\"role\":\"assistant\",\"content\":\" ok\"},\"done\":true,\"done_reason\":\"stop\",\"prompt_eval_count\":42,\"eval_count\":18}\n",
];

fn bedrock_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&encode_aws_eventstream_frame(
        &[(":message-type", "event"), (":event-type", "messageStart")],
        br#"{"role":"assistant"}"#,
    ));
    out.extend_from_slice(&encode_aws_eventstream_frame(
        &[
            (":message-type", "event"),
            (":event-type", "contentBlockDelta"),
        ],
        br#"{"contentBlockIndex":0,"delta":{"text":"bedrock"}}"#,
    ));
    out.extend_from_slice(&encode_aws_eventstream_frame(
        &[(":message-type", "event"), (":event-type", "messageStop")],
        br#"{"stopReason":"end_turn"}"#,
    ));
    out.extend_from_slice(&encode_aws_eventstream_frame(
        &[(":message-type", "event"), (":event-type", "metadata")],
        br#"{"usage":{"inputTokens":64,"outputTokens":16}}"#,
    ));
    out
}

fn chunked_response(content_type: &'static str, chunks: Vec<Vec<u8>>) -> Response {
    let s = stream::iter(
        chunks
            .into_iter()
            .map(|c| Ok::<Bytes, std::io::Error>(Bytes::from(c))),
    );
    let mut resp = Response::new(Body::from_stream(s));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

async fn spawn_mock_router() -> Result<(String, tokio::task::JoinHandle<()>), Box<dyn Error>> {
    let bedrock_payload = bedrock_bytes();
    let app = Router::new()
        .route(
            "/v1/messages",
            post(|| async {
                chunked_response(
                    "text/event-stream",
                    ANTHROPIC_CHUNKS.iter().map(|c| c.to_vec()).collect(),
                )
            }),
        )
        .route(
            "/v1/chat/completions",
            post(|| async {
                chunked_response(
                    "text/event-stream",
                    OPENAI_CHAT_CHUNKS.iter().map(|c| c.to_vec()).collect(),
                )
            }),
        )
        .route(
            "/v1/responses",
            post(|| async {
                chunked_response(
                    "text/event-stream",
                    OPENAI_RESPONSES_CHUNKS.iter().map(|c| c.to_vec()).collect(),
                )
            }),
        )
        .route(
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
            post(|| async {
                chunked_response(
                    "text/event-stream",
                    GEMINI_CHUNKS.iter().map(|c| c.to_vec()).collect(),
                )
            }),
        )
        .route(
            "/v1/conversations",
            post(|| async {
                chunked_response(
                    "text/event-stream",
                    MISTRAL_CHUNKS.iter().map(|c| c.to_vec()).collect(),
                )
            }),
        )
        .route(
            "/model/anthropic.claude-sonnet/converse-stream",
            post(move || {
                let bytes = bedrock_payload.clone();
                async move {
                    let mid = bytes.len() / 2;
                    chunked_response(
                        "application/vnd.amazon.eventstream",
                        vec![bytes[..mid].to_vec(), bytes[mid..].to_vec()],
                    )
                }
            }),
        )
        .route(
            "/api/chat",
            post(|| async {
                chunked_response(
                    "application/x-ndjson",
                    OLLAMA_NDJSON_CHUNKS.iter().map(|c| c.to_vec()).collect(),
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((format!("http://{addr}"), task))
}

fn read_stream_records(path: &std::path::Path) -> Result<Vec<StreamTapRecord>, Box<dyn Error>> {
    let raw = std::fs::read_to_string(path)?;
    let mut records = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        records.push(serde_json::from_str::<StreamTapRecord>(line)?);
    }
    Ok(records)
}

#[tokio::test]
async fn proxy_passively_captures_all_streaming_protocols_prior_to_model_router() -> TestResult {
    let dir = TempDir::new("proxy-all")?;
    let wire_log_path = dir.path.join("wire.jsonl");
    let stream_log_path = dir.path.join("streams.jsonl");

    let (router_url, router_task) = spawn_mock_router().await?;
    let wire_log = Arc::new(WireLog::new(Some(&wire_log_path.to_string_lossy()))?);
    let stream_tap = Arc::new(StreamTapSink::open(
        Some(&stream_log_path.to_string_lossy()),
        ProviderFilter::allow_all(),
        Some("opencode".to_string()),
    )?);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;
    let state = apply_bind_policy(
        ProxyState::new(
            router_url,
            Arc::clone(&wire_log),
            Some(wire_log_path.to_string_lossy().into_owned()),
        )?
        .with_stream_tap(Arc::clone(&stream_tap)),
        proxy_addr,
    )?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        let _ = serve_listener_with_shutdown(listener, router(state), None, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    let client = HttpClient::new()?;
    let trace_id = "0123456789abcdef0123456789abcdef";
    let traceparent = format!("00-{trace_id}-0123456789abcdef-01");

    let expected_anthropic: Vec<u8> = ANTHROPIC_CHUNKS.concat();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/messages"))
        .header("content-type", "application/json")
        .header("traceparent", &traceparent)
        .body(r#"{"model":"claude-sonnet-4-6","stream":true}"#)
        .send()
        .await?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.bytes().await?.as_ref(), expected_anthropic.as_slice());

    let expected_chat: Vec<u8> = OPENAI_CHAT_CHUNKS.concat();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(r#"{"model":"deepseek-reasoner","stream":true}"#)
        .send()
        .await?;
    assert_eq!(resp.bytes().await?.as_ref(), expected_chat.as_slice());

    let expected_responses: Vec<u8> = OPENAI_RESPONSES_CHUNKS.concat();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/responses"))
        .header("content-type", "application/json")
        .body(r#"{"model":"gpt-5.4","stream":true}"#)
        .send()
        .await?;
    assert_eq!(resp.bytes().await?.as_ref(), expected_responses.as_slice());

    let expected_gemini: Vec<u8> = GEMINI_CHUNKS.concat();
    let resp = client
        .post(format!(
            "http://{proxy_addr}/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
        ))
        .header("content-type", "application/json")
        .body(r#"{"contents":[]}"#)
        .send()
        .await?;
    assert_eq!(resp.bytes().await?.as_ref(), expected_gemini.as_slice());

    let expected_mistral: Vec<u8> = MISTRAL_CHUNKS.concat();
    let resp = client
        .post(format!("http://{proxy_addr}/v1/conversations"))
        .header("content-type", "application/json")
        .body(r#"{"model":"mistral-large-latest","stream":true}"#)
        .send()
        .await?;
    assert_eq!(resp.bytes().await?.as_ref(), expected_mistral.as_slice());

    let expected_bedrock = bedrock_bytes();
    let resp = client
        .post(format!(
            "http://{proxy_addr}/model/anthropic.claude-sonnet/converse-stream"
        ))
        .header("content-type", "application/json")
        .body(r#"{}"#)
        .send()
        .await?;
    assert_eq!(resp.bytes().await?.as_ref(), expected_bedrock.as_slice());

    let expected_ollama: Vec<u8> = OLLAMA_NDJSON_CHUNKS.concat();
    let resp = client
        .post(format!("http://{proxy_addr}/api/chat"))
        .header("content-type", "application/json")
        .body(r#"{"model":"qwen3:32b","stream":true}"#)
        .send()
        .await?;
    assert_eq!(resp.bytes().await?.as_ref(), expected_ollama.as_slice());

    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), proxy_task).await;
    router_task.abort();
    stream_tap.flush_barrier()?;
    wire_log.flush_barrier()?;

    let records = read_stream_records(&stream_log_path)?;
    let summaries: Vec<_> = records
        .iter()
        .filter_map(|rec| match rec {
            StreamTapRecord::Summary {
                schema,
                summary,
                observation,
                ..
            } => {
                assert_eq!(schema, STREAM_TAP_SCHEMA_V1);
                assert!(observation.is_some(), "every summary emits an Observation");
                Some(summary)
            }
            _ => None,
        })
        .collect();
    assert_eq!(summaries.len(), 7, "all 7 protocols captured");

    let anthropic = summaries
        .iter()
        .find(|s| s.protocol == WireProtocol::AnthropicMessages)
        .ok_or("missing anthropic summary")?;
    assert_eq!(anthropic.provider, ProviderId::LocalRouter);
    assert_eq!(anthropic.harness.as_deref(), Some("opencode"));
    assert_eq!(anthropic.trace_id.as_deref(), Some(trace_id));
    assert_eq!(anthropic.usage.input_tokens, Some(140));
    assert_eq!(anthropic.usage.output_tokens, Some(33));
    assert_eq!(anthropic.tool_calls, vec!["read_file".to_string()]);
    assert_eq!(anthropic.text_bytes, 11);
    assert_eq!(anthropic.reasoning_bytes, 4);
    assert!(anthropic.completed);
    let expected_qos_source = if wirepulse_enabled() {
        "wirepulse-engine"
    } else {
        "builtin-fallback"
    };
    assert_eq!(anthropic.transport_qos.source, expected_qos_source);

    let chat = summaries
        .iter()
        .find(|s| s.protocol == WireProtocol::OpenAiChatCompletions)
        .ok_or("missing chat summary")?;
    assert_eq!(chat.provider, ProviderId::LocalRouter);
    assert_eq!(chat.upstream_provider.as_deref(), Some("DeepSeek"));
    assert_eq!(chat.usage.reasoning_tokens, Some(7));

    let responses = summaries
        .iter()
        .find(|s| s.protocol == WireProtocol::OpenAiResponses)
        .ok_or("missing responses summary")?;
    assert_eq!(responses.provider, ProviderId::LocalRouter);
    assert_eq!(responses.usage.output_tokens, Some(19));

    let gemini = summaries
        .iter()
        .find(|s| s.protocol == WireProtocol::GoogleGenerateContent)
        .ok_or("missing gemini summary")?;
    assert_eq!(gemini.provider, ProviderId::LocalRouter);
    assert_eq!(gemini.tool_calls, vec!["search".to_string()]);
    assert_eq!(gemini.usage.reasoning_tokens, Some(4));

    let mistral = summaries
        .iter()
        .find(|s| s.protocol == WireProtocol::MistralConversations)
        .ok_or("missing mistral summary")?;
    assert_eq!(mistral.provider, ProviderId::LocalRouter);
    assert_eq!(mistral.text_bytes, 7);

    let bedrock = summaries
        .iter()
        .find(|s| s.protocol == WireProtocol::AwsBedrockConverse)
        .ok_or("missing bedrock summary")?;
    assert_eq!(bedrock.provider, ProviderId::AmazonBedrock);
    assert_eq!(bedrock.usage.input_tokens, Some(64));
    assert_eq!(bedrock.usage.output_tokens, Some(16));

    let ollama = summaries
        .iter()
        .find(|s| s.protocol == WireProtocol::OllamaNdjson)
        .ok_or("missing ollama summary")?;
    assert_eq!(ollama.provider, ProviderId::LocalRouter);
    assert_eq!(ollama.usage.input_tokens, Some(42));
    assert_eq!(ollama.usage.output_tokens, Some(18));
    assert_eq!(ollama.text_bytes, 8);
    assert_eq!(ollama.reasoning_bytes, 3);

    // Offline `streams inspect` over the proxy WireEvent log must
    // also reconstruct proxy-captured SSE streams (from `sse[id]` notes) cleanly.
    let inspect_out = Command::new(env!("CARGO_BIN_EXE_genesis-wiretap"))
        .args([
            "streams",
            "inspect",
            "--log",
            &wire_log_path.to_string_lossy(),
            "--json",
        ])
        .output()?;
    assert!(
        inspect_out.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let report: Value = serde_json::from_slice(&inspect_out.stdout)?;
    assert_eq!(report["schema"], STREAM_TAP_SCHEMA_V1);
    assert_eq!(report["truncated"], false);
    let offline_streams = report["streams"]
        .as_array()
        .ok_or("missing streams array in offline report")?;
    assert!(
        offline_streams.len() >= 5,
        "expected proxy SSE streams reconstructed offline, got {}: {report}",
        offline_streams.len()
    );
    assert!(
        report["total_input_tokens"].as_u64().unwrap_or(0) > 0,
        "expected reconstructed token totals: {report}"
    );
    Ok(())
}

#[tokio::test]
async fn intercept_plain_http_passively_captures_sse_stream_without_mutation() -> TestResult {
    let dir = TempDir::new("intercept-http")?;
    let stream_log_path = dir.path.join("intercept-streams.jsonl");
    let (router_url, router_task) = spawn_mock_router().await?;
    let wire_log = Arc::new(WireLog::new(None)?);
    let ca = Arc::new(SessionCa::generate()?);
    let stream_tap = Arc::new(StreamTapSink::open(
        Some(&stream_log_path.to_string_lossy()),
        ProviderFilter::allow_all(),
        Some("genesis-agent".to_string()),
    )?);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let config = InterceptConfig {
        allow_plain_http: true,
        allow_http2: true,
        rules: None,
        stream_tap: Some(Arc::clone(&stream_tap)),
    };
    let task = tokio::spawn(serve_with_config_and_shutdown(
        listener,
        Arc::clone(&wire_log),
        ca,
        None,
        config,
        async move {
            let _ = stop_rx.await;
        },
    ));

    // Send an absolute-URI HTTP/1.1 proxy request directly to the forward proxy.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut conn = tokio::net::TcpStream::connect(proxy_addr).await?;
    let req_body = r#"{"model":"claude-sonnet-4-6","stream":true}"#;
    let host_port = router_url
        .strip_prefix("http://")
        .ok_or("expected http router url")?;
    let raw_req = format!(
        "POST {router_url}/v1/messages HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    conn.write_all(raw_req.as_bytes()).await?;
    let mut raw_resp = Vec::new();
    conn.read_to_end(&mut raw_resp).await?;
    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(resp_text.starts_with("HTTP/1.1 200"), "{resp_text}");
    assert!(resp_text.contains("msg_e2e_1"), "{resp_text}");
    assert!(resp_text.contains("read_file"), "{resp_text}");

    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    router_task.abort();
    stream_tap.flush_barrier()?;

    let records = read_stream_records(&stream_log_path)?;
    let summary = records
        .iter()
        .find_map(|r| match r {
            StreamTapRecord::Summary { summary, .. } => Some(summary),
            _ => None,
        })
        .ok_or("missing intercept stream summary")?;
    assert_eq!(summary.provider, ProviderId::LocalRouter);
    assert_eq!(summary.protocol, WireProtocol::AnthropicMessages);
    assert_eq!(summary.harness.as_deref(), Some("genesis-agent"));
    assert_eq!(summary.usage.input_tokens, Some(140));
    assert_eq!(summary.usage.output_tokens, Some(33));
    assert_eq!(summary.tool_calls, vec!["read_file".to_string()]);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn exec_harness_claude_intercepts_pre_router_stream_end_to_end() -> TestResult {
    let dir = TempDir::new("exec-claude")?;
    let stream_log_path = dir.path.join("claude-streams.jsonl");
    let wire_log_path = dir.path.join("claude-wire.jsonl");
    let (router_url, router_task) = spawn_mock_router().await?;

    let py_script = concat!(
        "import os, sys, urllib.request\n",
        "base = os.environ.get('ANTHROPIC_BASE_URL', '')\n",
        "assert base.startswith('http://127.0.0.1:'), f'bad base {base}'\n",
        "assert base != sys.argv[1], 'ANTHROPIC_BASE_URL must point to Wiretap pre-router proxy, not router directly'\n",
        "req = urllib.request.Request(\n",
        "    base + '/v1/messages',\n",
        "    data=b'{\"model\":\"claude-sonnet-4-6\",\"stream\":true}',\n",
        "    headers={'Content-Type': 'application/json'},\n",
        "    method='POST',\n",
        ")\n",
        "with urllib.request.urlopen(req, timeout=10) as resp:\n",
        "    body = resp.read().decode('utf-8')\n",
        "    assert resp.status == 200\n",
        "    assert 'msg_e2e_1' in body and 'read_file' in body\n",
    );

    let bin = env!("CARGO_BIN_EXE_genesis-wiretap").to_string();
    let router_url_clone = router_url.clone();
    let stream_str = stream_log_path.to_string_lossy().into_owned();
    let wire_str = wire_log_path.to_string_lossy().into_owned();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args([
                "exec",
                "--harness",
                "claude",
                "--router-url",
                &router_url_clone,
                "--log",
                &wire_str,
                "--stream-log",
                &stream_str,
                "--",
                "python3",
                "-c",
                py_script,
                &router_url_clone,
            ])
            .output()
    })
    .await??;

    router_task.abort();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let records = read_stream_records(&stream_log_path)?;
    let summary = records
        .iter()
        .find_map(|r| match r {
            StreamTapRecord::Summary { summary, .. } => Some(summary),
            _ => None,
        })
        .ok_or("missing exec pre-router summary")?;
    assert_eq!(summary.provider, ProviderId::LocalRouter);
    assert_eq!(summary.protocol, WireProtocol::AnthropicMessages);
    assert_eq!(summary.harness.as_deref(), Some("claude"));
    assert_eq!(summary.usage.input_tokens, Some(140));
    assert_eq!(summary.usage.output_tokens, Some(33));
    assert_eq!(summary.tool_calls, vec!["read_file".to_string()]);
    assert!(summary.completed);
    Ok(())
}

#[test]
fn cli_providers_and_trust_env_harness_contracts_succeed() -> TestResult {
    let list_out = Command::new(env!("CARGO_BIN_EXE_genesis-wiretap"))
        .args(["providers", "list", "--json"])
        .output()?;
    assert!(
        list_out.status.success(),
        "{}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: Value = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(list_json["wirepulse_engine"], wirepulse_enabled());
    let providers = list_json["providers"].as_array().ok_or("providers array")?;
    assert_eq!(providers.len(), ProviderId::ALL.len());

    let check_out = Command::new(env!("CARGO_BIN_EXE_genesis-wiretap"))
        .args(["providers", "check", "--json"])
        .output()?;
    let check_json: Value = serde_json::from_slice(&check_out.stdout)?;
    assert_eq!(check_json["provider_count"], ProviderId::ALL.len());
    assert!(check_json["env_diagnostics"].is_object());

    // Verify trust-env --harness for all three harnesses.
    let dir = TempDir::new("trust-env-cli")?;
    let cert = dir.path.join("ca-cert.pem");
    std::fs::write(
        &cert,
        b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
    )?;
    for (harness, expected_key) in [
        ("opencode", "GENESIS_ROUTER_URL"),
        ("genesis-agent", "GEMINI_BASE_URL"),
        ("claude", "ANTHROPIC_BASE_URL"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_genesis-wiretap"))
            .args([
                "trust-env",
                "--ca-dir",
                &dir.path.to_string_lossy(),
                "--proxy-port",
                "4100",
                "--harness",
                harness,
                "--router-url",
                "http://127.0.0.1:4096",
                "--router-proxy-port",
                "4097",
            ])
            .output()?;
        assert!(
            out.status.success(),
            "{harness}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let contract: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(contract["harness"], harness);
        assert!(
            contract["env"][expected_key].is_string(),
            "{harness} missing {expected_key}: {contract}"
        );
        assert!(contract["env_diagnostics"].is_object());
    }

    // Strict CLI negative controls: extra args on --help, bogus subcommand --help,
    // --router-proxy-port 0, and credentialed --router-url must all exit nonzero.
    for bad in [
        vec!["providers", "--help", "extra"],
        vec!["providers", "bogus", "--help"],
        vec!["streams", "bogus", "--help"],
        vec![
            "trust-env",
            "--ca-dir",
            dir.path.to_str().unwrap_or(""),
            "--harness",
            "claude",
            "--router-proxy-port",
            "0",
        ],
        vec![
            "trust-env",
            "--ca-dir",
            dir.path.to_str().unwrap_or(""),
            "--harness",
            "claude",
            "--router-url",
            "http://user:secret@127.0.0.1:4096",
        ],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_genesis-wiretap"))
            .args(&bad)
            .output()?;
        assert!(
            !out.status.success(),
            "expected failure for {bad:?}, got stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("user:secret"),
            "error must not echo embedded credentials: {stderr}"
        );
    }
    Ok(())
}
