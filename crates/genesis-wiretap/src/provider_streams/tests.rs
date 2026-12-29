use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;

use crate::capture::{LosslessLog, RawHeader, StreamKind};
use crate::log::{WireEvent, WireLog};
use crate::plugin_sdk::{
    PLUGIN_SCHEMA_V1, PluginLimits, PluginMessage, decode_plugin_message_with_limits,
    encode_plugin_message_with_limits,
};

use super::*;

#[test]
fn provider_catalog_classifies_all_significant_providers_and_local_routers() {
    let cases = [
        (
            "https://api.anthropic.com/v1/messages?beta=true",
            None,
            "text/event-stream",
            ProviderId::Anthropic,
            WireProtocol::AnthropicMessages,
            StreamFraming::Sse,
        ),
        (
            "https://api.openai.com/v1/responses",
            None,
            "text/event-stream",
            ProviderId::OpenAiResponses,
            WireProtocol::OpenAiResponses,
            StreamFraming::Sse,
        ),
        (
            "https://chatgpt.com/backend-api/codex/responses",
            None,
            "text/event-stream",
            ProviderId::OpenAiResponses,
            WireProtocol::OpenAiResponses,
            StreamFraming::Sse,
        ),
        (
            "https://api.openai.com/v1/chat/completions",
            None,
            "text/event-stream",
            ProviderId::OpenAiChat,
            WireProtocol::OpenAiChatCompletions,
            StreamFraming::Sse,
        ),
        (
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
            None,
            "text/event-stream",
            ProviderId::GoogleGemini,
            WireProtocol::GoogleGenerateContent,
            StreamFraming::Sse,
        ),
        (
            "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
            None,
            "text/event-stream",
            ProviderId::GoogleGemini,
            WireProtocol::GoogleGenerateContent,
            StreamFraming::Sse,
        ),
        (
            "https://api.x.ai/v1/responses",
            None,
            "text/event-stream",
            ProviderId::Xai,
            WireProtocol::OpenAiResponses,
            StreamFraming::Sse,
        ),
        (
            "https://openrouter.ai/api/v1/chat/completions",
            None,
            "text/event-stream",
            ProviderId::OpenRouter,
            WireProtocol::OpenAiChatCompletions,
            StreamFraming::Sse,
        ),
        (
            "https://openrouter.ai/api/v1/messages",
            None,
            "text/event-stream",
            ProviderId::OpenRouter,
            WireProtocol::AnthropicMessages,
            StreamFraming::Sse,
        ),
        (
            "https://api.mistral.ai/v1/conversations",
            None,
            "text/event-stream",
            ProviderId::Mistral,
            WireProtocol::MistralConversations,
            StreamFraming::Sse,
        ),
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-sonnet/converse-stream",
            None,
            "application/vnd.amazon.eventstream",
            ProviderId::AmazonBedrock,
            WireProtocol::AwsBedrockConverse,
            StreamFraming::AwsEventStream,
        ),
        (
            "https://api.deepseek.com/v1/chat/completions",
            None,
            "text/event-stream",
            ProviderId::DeepSeek,
            WireProtocol::OpenAiChatCompletions,
            StreamFraming::Sse,
        ),
        (
            "https://api.groq.com/openai/v1/chat/completions",
            None,
            "text/event-stream",
            ProviderId::Groq,
            WireProtocol::OpenAiChatCompletions,
            StreamFraming::Sse,
        ),
        (
            "https://api.kimi.com/coding/v1/chat/completions",
            None,
            "text/event-stream",
            ProviderId::Kimi,
            WireProtocol::OpenAiChatCompletions,
            StreamFraming::Sse,
        ),
        (
            "https://api.minimax.io/anthropic/v1/messages",
            None,
            "text/event-stream",
            ProviderId::MiniMax,
            WireProtocol::AnthropicMessages,
            StreamFraming::Sse,
        ),
        (
            "https://api.z.ai/api/coding/paas/v4/chat/completions",
            None,
            "text/event-stream",
            ProviderId::Zai,
            WireProtocol::OpenAiChatCompletions,
            StreamFraming::Sse,
        ),
        (
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/chat/completions",
            None,
            "text/event-stream",
            ProviderId::Qwen,
            WireProtocol::OpenAiChatCompletions,
            StreamFraming::Sse,
        ),
        // Local loopback model routers (prior to genesis-router / omlx / ollama).
        (
            "/v1/messages",
            Some("127.0.0.1:8317"),
            "text/event-stream",
            ProviderId::LocalRouter,
            WireProtocol::AnthropicMessages,
            StreamFraming::Sse,
        ),
        (
            "/v1/chat/completions",
            Some("127.0.0.1:8008"),
            "text/event-stream",
            ProviderId::LocalRouter,
            WireProtocol::OpenAiChatCompletions,
            StreamFraming::Sse,
        ),
        (
            "/api/chat",
            Some("127.0.0.1:11434"),
            "application/x-ndjson",
            ProviderId::LocalRouter,
            WireProtocol::OllamaNdjson,
            StreamFraming::Ndjson,
        ),
    ];

    for (target, host, ct, want_provider, want_protocol, want_framing) in cases {
        let mut classified = classify_exchange(target, host, Some(ct))
            .unwrap_or_else(|| panic!("expected classification for {target}"));
        classified.provider =
            refine_provider_for_protocol(classified.provider, classified.protocol);
        assert_eq!(classified.provider, want_provider, "target={target}");
        assert_eq!(classified.protocol, want_protocol, "target={target}");
        assert_eq!(classified.framing, want_framing, "target={target}");
    }
}

#[test]
fn anthropic_stream_adapter_parses_chunked_sse_and_validates_plugin_observation()
-> Result<(), String> {
    let sink = Arc::new(StreamTapSink::open(
        None,
        ProviderFilter::allow_all(),
        Some("claude".to_string()),
    )?);
    let mut tap = sink
        .start_exchange(
            1,
            "https://api.anthropic.com/v1/messages?beta=true",
            None,
            extract_request_hint(br#"{"model":"claude-sonnet-4-6","stream":true}"#),
            parse_w3c_traceparent_id("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            200,
            Some("text/event-stream; charset=utf-8"),
            None,
            Instant::now(),
        )
        .ok_or_else(|| "expected anthropic tap".to_string())?;

    let stream = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":120,\"cache_read_input_tokens\":80,\"cache_creation_input_tokens\":10}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"checking\"}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read_file\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"a\\\"}\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n",
        "event: ping\n",
        "data: {\"type\":\"ping\"}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":45}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    );

    // Feed arbitrary 17-byte transport chunks to prove chunk-boundary independence.
    for chunk in stream.as_bytes().chunks(17) {
        tap.on_chunk(chunk);
    }
    let summary = tap.finish(None);
    assert_eq!(summary.provider, ProviderId::Anthropic);
    assert_eq!(summary.model.as_deref(), Some("claude-sonnet-4-6"));
    assert_eq!(summary.response_id.as_deref(), Some("msg_01"));
    assert_eq!(summary.stop_reason.as_deref(), Some("tool_use"));
    assert_eq!(summary.reasoning_deltas, 1);
    assert_eq!(summary.reasoning_bytes, 8);
    assert_eq!(summary.text_deltas, 1);
    assert_eq!(summary.text_bytes, 5);
    assert_eq!(summary.tool_calls, vec!["read_file".to_string()]);
    assert_eq!(summary.tool_call_deltas, 1);
    assert_eq!(summary.keepalives, 1);
    assert_eq!(summary.usage.input_tokens, Some(120));
    assert_eq!(summary.usage.output_tokens, Some(45));
    assert_eq!(summary.usage.cache_read_tokens, Some(80));
    assert_eq!(summary.usage.cache_write_tokens, Some(10));
    assert_eq!(
        summary.trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert!(summary.completed);

    // Round-trip through strict plugin_sdk sensitive-field & control-char codec.
    let obs = summary.to_plugin_observation("test", 1_700_000_000_000)?;
    let msg = PluginMessage::Observations {
        schema: PLUGIN_SCHEMA_V1.to_string(),
        frame_id: "ex-1".to_string(),
        observations: vec![obs],
    };
    let limits = PluginLimits::default();
    let encoded = encode_plugin_message_with_limits(&msg, &limits).map_err(|e| e.to_string())?;
    let decoded =
        decode_plugin_message_with_limits(&encoded, &limits).map_err(|e| e.to_string())?;
    assert!(matches!(decoded, PluginMessage::Observations { .. }));
    Ok(())
}

#[test]
fn openai_responses_and_codex_stream_adapter_extracts_reasoning_tools_and_usage()
-> Result<(), String> {
    let sink = Arc::new(StreamTapSink::open(
        None,
        ProviderFilter::allow_all(),
        Some("genesis-agent".to_string()),
    )?);
    let mut tap = sink
        .start_exchange(
            2,
            "https://chatgpt.com/backend-api/codex/responses",
            None,
            RequestHint::default(),
            None,
            200,
            Some("text/event-stream"),
            None,
            Instant::now(),
        )
        .ok_or_else(|| "expected codex tap".to_string())?;

    let payload = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.4\"}}\n\n",
        "event: response.reasoning_summary_text.delta\n",
        "data: {\"type\":\"response.reasoning_summary_text.delta\",\"output_index\":0,\"delta\":\"plan\"}\n\n",
        "event: response.output_item.added\n",
        "data: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_9\",\"name\":\"run_command\"}}\n\n",
        "event: response.function_call_arguments.delta\n",
        "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}\n\n",
        "event: response.output_item.done\n",
        "data: {\"type\":\"response.output_item.done\",\"output_index\":1}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":2,\"delta\":\"done\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":500,\"output_tokens\":90,\"total_tokens\":590,\"input_tokens_details\":{\"cached_tokens\":300},\"output_tokens_details\":{\"reasoning_tokens\":30}}}}\n\n"
    );

    tap.on_chunk(payload.as_bytes());
    let summary = tap.finish(None);
    assert_eq!(summary.provider, ProviderId::OpenAiResponses);
    assert_eq!(summary.model.as_deref(), Some("gpt-5.4"));
    assert_eq!(summary.tool_calls, vec!["run_command".to_string()]);
    assert_eq!(summary.reasoning_bytes, 4);
    assert_eq!(summary.text_bytes, 4);
    assert_eq!(summary.usage.input_tokens, Some(500));
    assert_eq!(summary.usage.output_tokens, Some(90));
    assert_eq!(summary.usage.cache_read_tokens, Some(300));
    assert_eq!(summary.usage.reasoning_tokens, Some(30));
    assert_eq!(summary.stop_reason.as_deref(), Some("completed"));
    Ok(())
}

#[test]
fn openrouter_deepseek_groq_and_ollama_ndjson_adapters_parse_extensions() -> Result<(), String> {
    let sink = Arc::new(StreamTapSink::open(
        None,
        ProviderFilter::allow_all(),
        None,
    )?);

    // OpenRouter keepalive comment + upstream provider + reasoning + cost.
    let mut or_tap = sink
        .start_exchange(
            3,
            "https://openrouter.ai/api/v1/chat/completions",
            None,
            RequestHint::default(),
            None,
            200,
            Some("text/event-stream"),
            None,
            Instant::now(),
        )
        .ok_or_else(|| "expected openrouter tap".to_string())?;
    or_tap.on_chunk(
        concat!(
            ": OPENROUTER PROCESSING\n\n",
            "data: {\"id\":\"gen-42\",\"model\":\"deepseek/deepseek-r1\",\"provider\":\"DeepSeek\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"hmm\",\"content\":\"ok\"}}]}\n\n",
            "data: {\"id\":\"gen-42\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20,\"prompt_cache_hit_tokens\":5,\"cost\":0.0012}}\n\n",
            "data: [DONE]\n\n"
        )
        .as_bytes(),
    );
    let or_summary = or_tap.finish(None);
    assert_eq!(or_summary.provider, ProviderId::OpenRouter);
    assert_eq!(or_summary.upstream_provider.as_deref(), Some("DeepSeek"));
    assert_eq!(or_summary.keepalives, 1);
    assert_eq!(or_summary.reasoning_bytes, 3);
    assert_eq!(or_summary.text_bytes, 2);
    assert_eq!(or_summary.usage.cache_read_tokens, Some(5));
    assert_eq!(or_summary.usage.cost_usd, Some(0.0012));

    // Groq x_groq.usage extraction.
    let mut groq_tap = sink
        .start_exchange(
            4,
            "https://api.groq.com/openai/v1/chat/completions",
            None,
            RequestHint::default(),
            None,
            200,
            Some("text/event-stream"),
            None,
            Instant::now(),
        )
        .ok_or_else(|| "expected groq tap".to_string())?;
    groq_tap.on_chunk(
        concat!(
            "data: {\"id\":\"chatcmpl-1\",\"model\":\"llama-3.3-70b\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"fast\"}}]}\n\n",
            "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"x_groq\":{\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":8,\"total_tokens\":20}}}\n\n",
            "data: [DONE]\n\n"
        )
        .as_bytes(),
    );
    let groq_summary = groq_tap.finish(None);
    assert_eq!(groq_summary.provider, ProviderId::Groq);
    assert_eq!(groq_summary.usage.total_tokens, Some(20));

    // Ollama NDJSON over local loopback router.
    let mut ollama_tap = sink
        .start_exchange(
            5,
            "/api/chat",
            Some("127.0.0.1:11434"),
            RequestHint::default(),
            None,
            200,
            Some("application/x-ndjson"),
            None,
            Instant::now(),
        )
        .ok_or_else(|| "expected ollama tap".to_string())?;
    ollama_tap.on_chunk(
        concat!(
            "{\"model\":\"qwen3:32b\",\"message\":{\"role\":\"assistant\",\"thinking\":\"step\",\"content\":\"hi\"},\"done\":false}\n",
            "{\"model\":\"qwen3:32b\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"stop\",\"prompt_eval_count\":40,\"eval_count\":15}\n"
        )
        .as_bytes(),
    );
    let ollama_summary = ollama_tap.finish(None);
    assert_eq!(ollama_summary.provider, ProviderId::LocalRouter);
    assert_eq!(ollama_summary.protocol, WireProtocol::OllamaNdjson);
    assert_eq!(ollama_summary.model.as_deref(), Some("qwen3:32b"));
    assert_eq!(ollama_summary.reasoning_bytes, 4);
    assert_eq!(ollama_summary.text_bytes, 2);
    assert_eq!(ollama_summary.usage.input_tokens, Some(40));
    assert_eq!(ollama_summary.usage.output_tokens, Some(15));
    Ok(())
}

#[test]
fn google_gemini_and_mistral_conversations_adapters_parse_streams() -> Result<(), String> {
    let sink = Arc::new(StreamTapSink::open(
        None,
        ProviderFilter::allow_all(),
        None,
    )?);

    // Google Gemini streamGenerateContent with thought part + functionCall + usageMetadata.
    let mut gem = sink
        .start_exchange(
            6,
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
            None,
            RequestHint::default(),
            None,
            200,
            Some("text/event-stream"),
            None,
            Instant::now(),
        )
        .ok_or_else(|| "expected gemini tap".to_string())?;
    gem.on_chunk(
        br#"data: {"modelVersion":"gemini-2.5-pro","responseId":"g_1","candidates":[{"content":{"parts":[{"thought":true,"text":"think"},{"text":"answer"},{"functionCall":{"name":"lookup"}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":70,"candidatesTokenCount":25,"thoughtsTokenCount":12,"cachedContentTokenCount":30,"totalTokenCount":95}}

"#,
    );
    let gem_summary = gem.finish(None);
    assert_eq!(gem_summary.provider, ProviderId::GoogleGemini);
    assert_eq!(gem_summary.model.as_deref(), Some("gemini-2.5-pro"));
    assert_eq!(gem_summary.reasoning_bytes, 5);
    assert_eq!(gem_summary.text_bytes, 6);
    assert_eq!(gem_summary.tool_calls, vec!["lookup".to_string()]);
    assert_eq!(gem_summary.usage.reasoning_tokens, Some(12));
    assert_eq!(gem_summary.usage.cache_read_tokens, Some(30));

    // Mistral Conversations API.
    let mut mis = sink
        .start_exchange(
            7,
            "https://api.mistral.ai/v1/conversations",
            None,
            RequestHint::default(),
            None,
            200,
            Some("text/event-stream"),
            None,
            Instant::now(),
        )
        .ok_or_else(|| "expected mistral tap".to_string())?;
    mis.on_chunk(
        concat!(
            "event: conversation.response.started\n",
            "data: {\"type\":\"conversation.response.started\",\"conversation_id\":\"conv_1\",\"model\":\"mistral-large-latest\"}\n\n",
            "event: message.output.delta\n",
            "data: {\"type\":\"message.output.delta\",\"content\":\"bonjour\"}\n\n",
            "event: function.call.delta\n",
            "data: {\"type\":\"function.call.delta\",\"tool_call_id\":\"tc_1\",\"name\":\"search\",\"arguments\":\"{}\"}\n\n",
            "event: conversation.response.done\n",
            "data: {\"type\":\"conversation.response.done\",\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":10,\"total_tokens\":40}}\n\n"
        )
        .as_bytes(),
    );
    let mis_summary = mis.finish(None);
    assert_eq!(mis_summary.provider, ProviderId::Mistral);
    assert_eq!(mis_summary.protocol, WireProtocol::MistralConversations);
    assert_eq!(mis_summary.text_bytes, 7);
    assert_eq!(mis_summary.tool_calls, vec!["search".to_string()]);
    assert_eq!(mis_summary.usage.total_tokens, Some(40));
    Ok(())
}

#[test]
fn bedrock_binary_eventstream_parses_converse_and_invoke_and_rejects_bad_crc() -> Result<(), String>
{
    let sink = Arc::new(StreamTapSink::open(
        None,
        ProviderFilter::allow_all(),
        None,
    )?);

    // ConverseStream binary frames.
    let mut tap = sink
        .start_exchange(
            8,
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-sonnet-4-6-v1%3A0/converse-stream",
            None,
            RequestHint::default(),
            None,
            200,
            Some("application/vnd.amazon.eventstream"),
            None,
            Instant::now(),
        )
        .ok_or_else(|| "expected bedrock tap".to_string())?;

    let mut wire = Vec::new();
    wire.extend(encode_aws_eventstream_frame(
        &[(":message-type", "event"), (":event-type", "messageStart")],
        br#"{"role":"assistant"}"#,
    ));
    wire.extend(encode_aws_eventstream_frame(
        &[
            (":message-type", "event"),
            (":event-type", "contentBlockStart"),
        ],
        br#"{"contentBlockIndex":0,"start":{"toolUse":{"toolUseId":"tu_1","name":"bash"}}}"#,
    ));
    wire.extend(encode_aws_eventstream_frame(
        &[
            (":message-type", "event"),
            (":event-type", "contentBlockDelta"),
        ],
        br#"{"contentBlockIndex":1,"delta":{"text":"bedrock_ok"}}"#,
    ));
    wire.extend(encode_aws_eventstream_frame(
        &[(":message-type", "event"), (":event-type", "messageStop")],
        br#"{"stopReason":"end_turn"}"#,
    ));
    wire.extend(encode_aws_eventstream_frame(
        &[(":message-type", "event"), (":event-type", "metadata")],
        br#"{"usage":{"inputTokens":200,"outputTokens":50,"totalTokens":250,"cacheReadInputTokens":100}}"#,
    ));
    for chunk in wire.chunks(13) {
        tap.on_chunk(chunk);
    }
    let summary = tap.finish(None);
    assert_eq!(summary.provider, ProviderId::AmazonBedrock);
    assert_eq!(
        summary.model.as_deref(),
        Some("anthropic.claude-sonnet-4-6-v1:0")
    );
    assert_eq!(summary.tool_calls, vec!["bash".to_string()]);
    assert_eq!(summary.text_bytes, 10);
    assert_eq!(summary.usage.input_tokens, Some(200));
    assert_eq!(summary.usage.cache_read_tokens, Some(100));

    // InvokeModelWithResponseStream wrapping base64 Anthropic delta.
    let inner = base64::engine::general_purpose::STANDARD.encode(
        br#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"wrapped"}}"#,
    );
    let mut invoke_tap = sink
        .start_exchange(
            9,
            "https://bedrock-runtime.us-west-2.amazonaws.com/model/anthropic.claude/invoke-with-response-stream",
            None,
            RequestHint::default(),
            None,
            200,
            Some("application/vnd.amazon.eventstream"),
            None,
            Instant::now(),
        )
        .ok_or_else(|| "expected bedrock invoke tap".to_string())?;
    let frame = encode_aws_eventstream_frame(
        &[(":message-type", "event"), (":event-type", "chunk")],
        format!(r#"{{"bytes":"{inner}"}}"#).as_bytes(),
    );
    invoke_tap.on_chunk(&frame);
    let invoke_summary = invoke_tap.finish(None);
    assert_eq!(invoke_summary.text_bytes, 7);

    // Corrupt CRC triggers clean decode error without panic.
    let mut bad = encode_aws_eventstream_frame(&[(":event-type", "messageStart")], b"{}");
    let last = bad.len() - 1;
    bad[last] ^= 0xFF;
    let mut framer = AwsEventStreamFramer::new(MAX_EVENTSTREAM_FRAME_BYTES);
    let mut errors = 0usize;
    framer.push_chunk(&bad, |res| {
        if res.is_err() {
            errors += 1;
        }
    });
    assert_eq!(errors, 1);
    assert_eq!(framer.corrupt_frames(), 1);
    Ok(())
}

#[test]
fn framer_bounds_buffering_detection_and_traceparent_guards_enforce_limits() {
    // SSE frame past MAX_SSE_FRAME_BYTES flushes cleanly without unbounded growth.
    let mut sse = IncrementalSseFramer::new(1024);
    let mut oversized = b"data: ".to_vec();
    oversized.extend(vec![b'a'; 1020]);
    let mut emitted = 0usize;
    sse.push_chunk(&oversized, |_| emitted += 1);
    assert_eq!(sse.overflow_count(), 1);
    assert_eq!(emitted, 1);

    // NDJSON line past bound is dropped and counted.
    let mut ndjson = NdjsonFramer::new(1024);
    let mut lines = 0usize;
    ndjson.push_chunk(&vec![b'x'; 1025], |_| lines += 1);
    assert_eq!(ndjson.overflow_count(), 1);
    assert_eq!(lines, 0);

    // Cadence buffering detection: delayed first event + tight <=2ms bursts.
    let start = Instant::now();
    let mut tracker = StreamCadenceTracker::start(start, false);
    let t0 = start + Duration::from_millis(120);
    for i in 0..5u64 {
        tracker.record_event_at(t0 + Duration::from_millis(i));
    }
    let report = tracker.finish_at(t0 + Duration::from_millis(10));
    assert!(report.buffering_suspected);
    assert_eq!(report.burst_ratio, Some(1.0));

    // Unexpected compression on SSE immediately flags buffering_suspected.
    let compressed = StreamCadenceTracker::start(start, true).finish_at(start);
    assert!(compressed.unexpected_compression);
    assert!(compressed.buffering_suspected);

    // Traceparent validation accepts valid W3C and rejects uppercase/zero/injected.
    assert_eq!(
        parse_w3c_traceparent_id("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(
        parse_w3c_traceparent_id("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
        None
    );
    assert_eq!(
        parse_w3c_traceparent_id("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"),
        None
    );
}

#[test]
fn harness_contracts_wire_pre_router_base_urls_and_run_wirepulse_env_diagnostics() {
    for harness in HarnessTarget::ALL {
        let contract = build_harness_env_contract(&HarnessEnvSpec {
            harness,
            intercept_proxy_url: "http://127.0.0.1:41000".to_string(),
            ca_pem_path: String::new(),
            no_proxy: "localhost,127.0.0.1,::1".to_string(),
            pre_router_proxy_url: Some("http://127.0.0.1:41001".to_string()),
            upstream_router_url: Some("http://127.0.0.1:8317".to_string()),
            providers: Vec::new(),
        });
        assert_eq!(
            contract.env.get("ANTHROPIC_BASE_URL").map(String::as_str),
            Some("http://127.0.0.1:41001")
        );
        assert_eq!(
            contract.env.get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:41000")
        );
        assert!(contract.env_diagnostics.proxy_env_present);
        assert!(contract.env_diagnostics.proxy_case_conflicts.is_empty());
        assert!(
            contract
                .env_diagnostics
                .no_proxy_missing_loopback
                .is_empty()
        );
        if wirepulse_enabled() {
            assert_eq!(contract.env_diagnostics.source, "wirepulse-engine");
        }
        if harness != HarnessTarget::Claude {
            assert_eq!(
                contract.env.get("OPENAI_BASE_URL").map(String::as_str),
                Some("http://127.0.0.1:41001/v1")
            );
            assert_eq!(
                contract.env.get("GENESIS_ROUTER_URL").map(String::as_str),
                Some("http://127.0.0.1:41001")
            );
        }
    }
}

#[test]
fn offline_analyzer_reads_both_lossless_and_wire_event_captures() -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!(
        "wiretap-stream-analyze-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let lossless_path = dir.join("lossless.jsonl");
    let wire_path = dir.join("wire.jsonl");

    // 1. Lossless SSE capture.
    let ll = LosslessLog::create(&lossless_path.to_string_lossy(), 1024 * 1024)?;
    ll.request(
        1,
        "POST",
        "https://api.anthropic.com/v1/messages",
        "HTTP/1.1",
        vec![RawHeader::new("host", "api.anthropic.com")],
        br#"{"model":"claude-sonnet-4-6","stream":true}"#,
        43,
    )
    .map_err(|e| e.to_string())?;
    ll.response_head(
        1,
        200,
        "OK",
        vec![RawHeader::new("content-type", "text/event-stream")],
        StreamKind::Sse,
    )
    .map_err(|e| e.to_string())?;
    ll.stream_frame(
        1,
        StreamKind::Sse,
        0,
        br#"event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}"#,
    )
    .map_err(|e| e.to_string())?;
    ll.stream_end(1, StreamKind::Sse, 1)
        .map_err(|e| e.to_string())?;
    ll.flush_barrier().map_err(|e| e.to_string())?;

    let report = analyze_capture_file(&lossless_path, &ProviderFilter::allow_all(), None)?;
    assert_eq!(report.streams.len(), 1);
    assert_eq!(report.streams[0].provider, ProviderId::Anthropic);
    assert_eq!(report.streams[0].text_bytes, 2);

    // 2. WireEvent capture.
    let wl = WireLog::new(Some(wire_path.to_str().unwrap_or(""))).map_err(|e| e.to_string())?;
    wl.try_emit(&WireEvent::Request {
        seq: 1,
        t: 0,
        id: 2,
        method: "POST".to_string(),
        path: "https://api.deepseek.com/v1/chat/completions".to_string(),
        headers: std::collections::BTreeMap::new(),
        raw_headers: None,
        http_version: None,
        body: Some(r#"{"model":"deepseek-reasoner","stream":true}"#.to_string()),
        body_base64: None,
        side: "client".to_string(),
    })
    .map_err(|e| e.to_string())?;
    let mut resp_headers = std::collections::BTreeMap::new();
    resp_headers.insert("content-type".to_string(), "text/event-stream".to_string());
    wl.try_emit(&WireEvent::Response {
        seq: 2,
        t: 50,
        id: 2,
        side: "server".to_string(),
        status: 200,
        headers: resp_headers,
        raw_headers: None,
        http_version: None,
        body: Some(
            "data: {\"id\":\"cmpl_1\",\"model\":\"deepseek-reasoner\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"abc\",\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"
                .to_string(),
        ),
        body_base64: None,
        ms: 50.0,
        streamed: true,
    })
    .map_err(|e| e.to_string())?;
    wl.flush_barrier().map_err(|e| e.to_string())?;

    let wire_report = analyze_capture_file(&wire_path, &ProviderFilter::allow_all(), None)?;
    assert_eq!(wire_report.streams.len(), 1);
    assert_eq!(wire_report.streams[0].provider, ProviderId::DeepSeek);
    assert_eq!(wire_report.streams[0].reasoning_bytes, 3);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn adversarial_security_bounds_and_pre_router_filter_regressions() -> Result<(), String> {
    // 1. Secret query params, userinfo, fragments, and ANSI escapes are stripped from host/path.
    let fake_gemini_key = ["AI", "zaSyFixtureKey123456"].concat();
    let at = '@';
    let raw_target = format!(
        "https://user:secret{at}generativelanguage.googleapis.com:443/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key={fake_gemini_key}#frag"
    );
    let (host, path) = split_host_and_path(&raw_target, None);
    assert_eq!(host, "generativelanguage.googleapis.com");
    assert_eq!(path, "/v1beta/models/gemini-2.5-pro:streamGenerateContent");
    assert!(!path.contains(&fake_gemini_key));
    assert!(!host.contains("secret"));

    // 2. Proxy URL validation uniformly rejects credentials and fragments across feature builds.
    assert!(validate_proxy_endpoint("http://user:pass@127.0.0.1:4096").is_err());
    assert!(validate_proxy_endpoint("http://127.0.0.1:4096#frag").is_err());
    assert!(validate_proxy_endpoint("http://127.0.0.1:4096").is_ok());

    // 3. Inline credential tokens in upstream stream errors are redacted.
    let fake_api_key = ["sk", "-ant-fixture-1234567890"].concat();
    let fake_bearer = ["tok", "_fixture123456"].concat();
    let raw_err = format!("upstream rejected key {fake_api_key} with Bearer {fake_bearer}");
    let scrubbed = sanitize_error_text(&raw_err, 256);
    assert!(!scrubbed.contains(&fake_api_key));
    assert!(!scrubbed.contains(&fake_bearer));
    assert!(scrubbed.contains("[REDACTED]"));

    // 4. Pre-router --providers filter matches loopback router traffic speaking that protocol.
    let anthropic_only = ProviderFilter::parse_csv("anthropic")?;
    let local_anthropic = classify_exchange(
        "http://127.0.0.1:4096/v1/messages",
        Some("127.0.0.1:4096"),
        Some("text/event-stream"),
    )
    .ok_or("expected local anthropic classification")?;
    let local_responses = classify_exchange(
        "http://127.0.0.1:4096/v1/responses",
        Some("127.0.0.1:4096"),
        Some("text/event-stream"),
    )
    .ok_or("expected local responses classification")?;
    assert!(anthropic_only.matches_classified(local_anthropic));
    assert!(!anthropic_only.matches_classified(local_responses));

    // 5. Non-LLM NDJSON paths are not misclassified as Ollama streams.
    assert!(
        classify_exchange(
            "http://127.0.0.1:4096/logs/export",
            Some("127.0.0.1:4096"),
            Some("application/x-ndjson"),
        )
        .is_none()
    );
    assert!(
        classify_exchange(
            "http://127.0.0.1:4096/api/chat",
            Some("127.0.0.1:4096"),
            Some("application/x-ndjson"),
        )
        .is_some()
    );

    // 6. SSE and NDJSON overflow skip remaining bytes of the oversized frame without tail-bleed.
    let mut sse = IncrementalSseFramer::new(1024);
    let mut sse_events = Vec::new();
    let mut big_sse = b"data: ".to_vec();
    big_sse.extend(vec![b'a'; 1500]);
    big_sse.extend_from_slice(b"\n\ndata: {\"ok\":true}\n\n");
    for chunk in big_sse.chunks(64) {
        sse.push_chunk(chunk, |ev| sse_events.push(ev.data));
    }
    assert_eq!(sse.overflow_count(), 1);
    assert_eq!(
        sse_events.len(),
        2,
        "flushed prefix + next valid event only"
    );
    assert_eq!(sse_events[1], "{\"ok\":true}");

    let mut ndjson = NdjsonFramer::new(1024);
    let mut ndjson_lines = Vec::new();
    let mut big_line = b"{\"x\":\"".to_vec();
    big_line.extend(vec![b'z'; 1500]);
    big_line.extend_from_slice(b"\"}\n{\"done\":true}\n");
    for chunk in big_line.chunks(64) {
        ndjson.push_chunk(chunk, |line| ndjson_lines.push(line.to_string()));
    }
    assert_eq!(ndjson.overflow_count(), 1);
    assert_eq!(ndjson_lines, vec!["{\"done\":true}".to_string()]);

    // 7. AwsEventStreamFramer decodes hundreds of minimal frames in one chunk cleanly.
    let mut batch = Vec::new();
    for _ in 0..200 {
        batch.extend_from_slice(&encode_aws_eventstream_frame(
            &[(":message-type", "event"), (":event-type", "messageStart")],
            b"{}",
        ));
    }
    let mut es = AwsEventStreamFramer::new(MAX_EVENTSTREAM_FRAME_BYTES);
    let mut decoded = 0usize;
    es.push_chunk(&batch, |res| {
        if res.is_ok() {
            decoded += 1;
        }
    });
    assert_eq!(decoded, 200);
    assert_eq!(es.corrupt_frames(), 0);
    Ok(())
}
