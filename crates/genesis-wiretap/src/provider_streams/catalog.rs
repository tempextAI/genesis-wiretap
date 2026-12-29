//! Canonical provider catalog, wire protocol taxonomy, and deterministic
//! exchange classification for passive LLM stream interception.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum request-body bytes inspected for safe non-secret request hints
/// (`model`, `stream`, `tool_count`).
pub const MAX_REQUEST_HINT_BYTES: usize = 256 * 1024;

/// Significant LLM providers supported as first-class passive stream adapters.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderId {
    Anthropic,
    OpenAiResponses,
    OpenAiChat,
    GoogleGemini,
    Xai,
    OpenRouter,
    Mistral,
    AmazonBedrock,
    DeepSeek,
    Groq,
    Kimi,
    MiniMax,
    Zai,
    Qwen,
    LocalRouter,
}

impl ProviderId {
    pub const ALL: [Self; 15] = [
        Self::Anthropic,
        Self::OpenAiResponses,
        Self::OpenAiChat,
        Self::GoogleGemini,
        Self::Xai,
        Self::OpenRouter,
        Self::Mistral,
        Self::AmazonBedrock,
        Self::DeepSeek,
        Self::Groq,
        Self::Kimi,
        Self::MiniMax,
        Self::Zai,
        Self::Qwen,
        Self::LocalRouter,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAiResponses => "openai-responses",
            Self::OpenAiChat => "openai-chat",
            Self::GoogleGemini => "google-gemini",
            Self::Xai => "xai",
            Self::OpenRouter => "openrouter",
            Self::Mistral => "mistral",
            Self::AmazonBedrock => "amazon-bedrock",
            Self::DeepSeek => "deepseek",
            Self::Groq => "groq",
            Self::Kimi => "kimi",
            Self::MiniMax => "minimax",
            Self::Zai => "zai",
            Self::Qwen => "qwen",
            Self::LocalRouter => "local-router",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Anthropic => "Anthropic",
            Self::OpenAiResponses => "OpenAI Responses & Codex",
            Self::OpenAiChat => "OpenAI Chat & Compatible",
            Self::GoogleGemini => "Google Gemini & Vertex AI",
            Self::Xai => "xAI (Grok)",
            Self::OpenRouter => "OpenRouter",
            Self::Mistral => "Mistral AI",
            Self::AmazonBedrock => "Amazon Bedrock",
            Self::DeepSeek => "DeepSeek",
            Self::Groq => "Groq",
            Self::Kimi => "Kimi / Moonshot",
            Self::MiniMax => "MiniMax",
            Self::Zai => "Z.AI / GLM",
            Self::Qwen => "Alibaba Qwen",
            Self::LocalRouter => "Local Model Router (genesis-router / omlx / ollama)",
        }
    }

    /// Parse a provider ID or common alias (`openai`, `google`, `gemini`, `vertex`,
    /// `bedrock`, `moonshot`, `glm`, `alibaba`, `codex`, `ollama`, `omlx`, `router`).
    pub fn parse(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "anthropic" | "claude" => Some(Self::Anthropic),
            "openai-responses" | "openai-codex" | "codex" | "responses" => {
                Some(Self::OpenAiResponses)
            }
            "openai" | "openai-chat" | "openai-completions" | "copilot" | "github-copilot" => {
                Some(Self::OpenAiChat)
            }
            "google" | "gemini" | "google-gemini" | "google-vertex" | "vertex"
            | "google-ai-plan" => Some(Self::GoogleGemini),
            "xai" | "x.ai" | "grok" => Some(Self::Xai),
            "openrouter" => Some(Self::OpenRouter),
            "mistral" => Some(Self::Mistral),
            "bedrock" | "amazon-bedrock" | "aws-bedrock" => Some(Self::AmazonBedrock),
            "deepseek" => Some(Self::DeepSeek),
            "groq" => Some(Self::Groq),
            "kimi" | "kimi-for-coding" | "kimi-coding" | "moonshot" | "moonshotai" => {
                Some(Self::Kimi)
            }
            "minimax" | "minimax-coding-plan" | "minimax-cn" => Some(Self::MiniMax),
            "zai" | "z.ai" | "zai-coding-plan" | "zhipu" | "zhipuai" | "glm" => Some(Self::Zai),
            "qwen" | "alibaba" | "alibaba-coding-plan" | "dashscope" => Some(Self::Qwen),
            "local" | "local-router" | "router" | "genesis-router" | "ollama" | "omlx" => {
                Some(Self::LocalRouter)
            }
            _ => None,
        }
    }

    pub fn spec(self) -> ProviderSpec {
        match self {
            Self::Anthropic => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["api.anthropic.com"],
                protocols: &[WireProtocol::AnthropicMessages],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["ANTHROPIC_BASE_URL"],
                harnesses: &["claude", "opencode", "genesis-agent"],
            },
            Self::OpenAiResponses => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &[
                    "api.openai.com",
                    "chatgpt.com",
                    "*.openai.azure.com",
                    "api.meta.ai",
                ],
                protocols: &[WireProtocol::OpenAiResponses],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["OPENAI_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::OpenAiChat => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &[
                    "api.openai.com",
                    "api.individual.githubcopilot.com",
                    "integrate.api.nvidia.com",
                    "api.together.xyz",
                    "api.together.ai",
                    "api.fireworks.ai",
                    "api.cerebras.ai",
                    "gateway.ai.cloudflare.com",
                ],
                protocols: &[WireProtocol::OpenAiChatCompletions],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["OPENAI_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::GoogleGemini => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &[
                    "generativelanguage.googleapis.com",
                    "*-aiplatform.googleapis.com",
                    "aiplatform.googleapis.com",
                ],
                protocols: &[
                    WireProtocol::GoogleGenerateContent,
                    WireProtocol::GoogleInteractions,
                ],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &[
                    "GOOGLE_GENERATIVE_AI_BASE_URL",
                    "GEMINI_BASE_URL",
                    "ANTHROPIC_VERTEX_BASE_URL",
                ],
                harnesses: &["opencode", "genesis-agent", "claude"],
            },
            Self::Xai => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["api.x.ai"],
                protocols: &[
                    WireProtocol::OpenAiResponses,
                    WireProtocol::OpenAiChatCompletions,
                ],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["XAI_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::OpenRouter => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["openrouter.ai"],
                protocols: &[
                    WireProtocol::OpenAiChatCompletions,
                    WireProtocol::AnthropicMessages,
                ],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["OPENROUTER_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::Mistral => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["api.mistral.ai"],
                protocols: &[
                    WireProtocol::MistralConversations,
                    WireProtocol::OpenAiChatCompletions,
                ],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["MISTRAL_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::AmazonBedrock => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["bedrock-runtime.*.amazonaws.com"],
                protocols: &[
                    WireProtocol::AwsBedrockConverse,
                    WireProtocol::AwsBedrockInvoke,
                ],
                framings: &[StreamFraming::AwsEventStream],
                base_url_env_vars: &["ANTHROPIC_BEDROCK_BASE_URL"],
                harnesses: &["claude", "genesis-agent"],
            },
            Self::DeepSeek => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["api.deepseek.com"],
                protocols: &[WireProtocol::OpenAiChatCompletions],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["DEEPSEEK_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::Groq => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["api.groq.com"],
                protocols: &[WireProtocol::OpenAiChatCompletions],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["GROQ_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::Kimi => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["api.kimi.com", "api.moonshot.ai", "api.moonshot.cn"],
                protocols: &[WireProtocol::OpenAiChatCompletions],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["MOONSHOT_BASE_URL", "KIMI_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::MiniMax => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["api.minimax.io", "api.minimaxi.com"],
                protocols: &[
                    WireProtocol::AnthropicMessages,
                    WireProtocol::OpenAiChatCompletions,
                ],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["MINIMAX_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::Zai => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["api.z.ai", "open.bigmodel.cn"],
                protocols: &[WireProtocol::OpenAiChatCompletions],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["ZAI_BASE_URL", "ZHIPU_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::Qwen => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &[
                    "dashscope-intl.aliyuncs.com",
                    "coding-intl.dashscope.aliyuncs.com",
                    "token-plan.maas.qwencloudapi.com",
                    "token-plan.maas.qianwenaiapi.com",
                    "token-plan.ap-southeast-1.maas.aliyuncs.com",
                    "token-plan.cn-beijing.maas.aliyuncs.com",
                ],
                protocols: &[WireProtocol::OpenAiChatCompletions],
                framings: &[StreamFraming::Sse],
                base_url_env_vars: &["DASHSCOPE_BASE_URL", "QWEN_BASE_URL"],
                harnesses: &["opencode", "genesis-agent"],
            },
            Self::LocalRouter => ProviderSpec {
                id: self,
                display_name: self.display_name(),
                hosts: &["127.0.0.1", "localhost", "[::1]"],
                protocols: &[
                    WireProtocol::AnthropicMessages,
                    WireProtocol::OpenAiResponses,
                    WireProtocol::OpenAiChatCompletions,
                    WireProtocol::OllamaNdjson,
                ],
                framings: &[StreamFraming::Sse, StreamFraming::Ndjson],
                base_url_env_vars: &[
                    "GENESIS_ROUTER_URL",
                    "ANTHROPIC_BASE_URL",
                    "OPENAI_BASE_URL",
                    "OLLAMA_HOST",
                ],
                harnesses: &["opencode", "genesis-agent", "claude"],
            },
        }
    }
}

/// Wire protocol family spoken inside a provider stream.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WireProtocol {
    AnthropicMessages,
    OpenAiResponses,
    OpenAiChatCompletions,
    GoogleGenerateContent,
    GoogleInteractions,
    MistralConversations,
    AwsBedrockConverse,
    AwsBedrockInvoke,
    OllamaNdjson,
}

impl WireProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AnthropicMessages => "anthropic-messages",
            Self::OpenAiResponses => "openai-responses",
            Self::OpenAiChatCompletions => "openai-completions",
            Self::GoogleGenerateContent => "google-generative-ai",
            Self::GoogleInteractions => "google-interactions",
            Self::MistralConversations => "mistral-conversations",
            Self::AwsBedrockConverse => "bedrock-converse-stream",
            Self::AwsBedrockInvoke => "bedrock-invoke-stream",
            Self::OllamaNdjson => "ollama-ndjson",
        }
    }
}

/// Transport-level framing used to split a passive response byte stream into frames.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StreamFraming {
    Sse,
    AwsEventStream,
    Ndjson,
}

impl StreamFraming {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sse => "sse",
            Self::AwsEventStream => "aws-eventstream",
            Self::Ndjson => "ndjson",
        }
    }
}

/// Static descriptor for one provider adapter.
#[derive(Clone, Debug, Serialize)]
pub struct ProviderSpec {
    pub id: ProviderId,
    pub display_name: &'static str,
    pub hosts: &'static [&'static str],
    pub protocols: &'static [WireProtocol],
    pub framings: &'static [StreamFraming],
    pub base_url_env_vars: &'static [&'static str],
    pub harnesses: &'static [&'static str],
}

/// Non-secret metadata parsed from a request JSON body before streaming starts.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RequestHint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
}

/// Extract allowlisted non-secret request fields (`model`, `stream`, `tools.len()`,
/// `max_tokens`/`max_output_tokens`) without ever retaining prompt text or secrets.
pub fn extract_request_hint(body: &[u8]) -> RequestHint {
    if body.is_empty() || body.len() > MAX_REQUEST_HINT_BYTES {
        return RequestHint::default();
    }
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else {
        return RequestHint::default();
    };
    let model = map
        .get("model")
        .and_then(Value::as_str)
        .map(|s| super::wirepulse_bridge::sanitize_label(s, 160))
        .filter(|s| !s.is_empty());
    let stream = map.get("stream").and_then(Value::as_bool);
    let tool_count = map
        .get("tools")
        .and_then(Value::as_array)
        .map(Vec::len)
        .filter(|&n| n > 0);
    let max_tokens = map
        .get("max_tokens")
        .or_else(|| map.get("max_output_tokens"))
        .or_else(|| map.get("max_completion_tokens"))
        .and_then(Value::as_u64);
    RequestHint {
        model,
        stream,
        tool_count,
        max_tokens,
    }
}

/// Resolved classification of an intercepted streaming HTTP exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClassifiedStream {
    pub provider: ProviderId,
    pub protocol: WireProtocol,
    pub framing: StreamFraming,
}

/// Detect whether an HTTP response `content-type` indicates a passive stream
/// supported by our framers.
pub fn detect_stream_framing(content_type: Option<&str>) -> Option<StreamFraming> {
    let raw = content_type?;
    let media = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match media.as_str() {
        "text/event-stream" => Some(StreamFraming::Sse),
        "application/vnd.amazon.eventstream" => Some(StreamFraming::AwsEventStream),
        "application/x-ndjson" | "application/ndjson" | "application/jsonl" => {
            Some(StreamFraming::Ndjson)
        }
        _ => None,
    }
}

/// Split an authority or URL string into a sanitized lowercase host (with
/// userinfo and port stripped) and sanitized path (with query string and
/// fragment stripped so URL API keys such as `?key=...` never leak into logs).
fn strip_supported_scheme(target: &str) -> Option<&str> {
    for prefix in ["https://", "http://", "wss://", "ws://"] {
        if let Some(head) = target.get(..prefix.len())
            && head.eq_ignore_ascii_case(prefix)
        {
            return Some(&target[prefix.len()..]);
        }
    }
    target.strip_prefix("//")
}

pub fn split_host_and_path(target: &str, host_header: Option<&str>) -> (String, String) {
    if let Some(after_scheme) = strip_supported_scheme(target) {
        let (authority, raw_path) = match after_scheme.find(['/', '?', '#']) {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, "/"),
        };
        let host =
            super::wirepulse_bridge::sanitize_label(strip_port(strip_userinfo(authority)), 253)
                .to_ascii_lowercase();
        let path = sanitize_path_no_query(raw_path);
        return (host, path);
    }
    if !target.starts_with('/') && target.contains('@') {
        // Authority form such as `CONNECT user:secret@host:443`.
        let stripped = strip_userinfo(target);
        let host =
            super::wirepulse_bridge::sanitize_label(strip_port(stripped), 253).to_ascii_lowercase();
        return (host, sanitize_path_no_query(stripped));
    }
    let host = host_header
        .map(|h| super::wirepulse_bridge::sanitize_label(strip_port(strip_userinfo(h)), 253))
        .unwrap_or_default()
        .to_ascii_lowercase();
    (host, sanitize_path_no_query(target))
}

fn strip_userinfo(authority: &str) -> &str {
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port)
}

fn sanitize_path_no_query(raw: &str) -> String {
    let without_query = raw.split(['?', '#']).next().unwrap_or("");
    let cleaned = super::wirepulse_bridge::sanitize_label(without_query, 512);
    if cleaned.is_empty() {
        "/".to_string()
    } else {
        cleaned
    }
}

/// True when the response framing and path identify a streaming LLM endpoint
/// (`text/event-stream`, `application/vnd.amazon.eventstream`, or Ollama NDJSON
/// on `/api/chat` or `/api/generate`). Independent of whether `--stream-log` is attached.
pub fn is_known_stream_response(path: &str, content_type: Option<&str>) -> bool {
    let Some(framing) = detect_stream_framing(content_type) else {
        return false;
    };
    match framing {
        StreamFraming::Sse | StreamFraming::AwsEventStream => true,
        StreamFraming::Ndjson => {
            let path_only = path
                .split(['?', '#'])
                .next()
                .unwrap_or(path)
                .to_ascii_lowercase();
            path_only.contains("/api/chat") || path_only.contains("/api/generate")
        }
    }
}

fn strip_port(authority: &str) -> &str {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        return rest
            .find(']')
            .map_or(authority, |end| &authority[..=end + 1]);
    }
    authority
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(authority, |(host, _)| host)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1") || host.ends_with(".localhost")
}

/// Classify a passive response stream into `(ProviderId, WireProtocol, StreamFraming)`
/// using host, request path, and response `content-type`.
pub fn classify_exchange(
    target: &str,
    host_header: Option<&str>,
    content_type: Option<&str>,
) -> Option<ClassifiedStream> {
    let framing = detect_stream_framing(content_type)?;
    let (host, path) = split_host_and_path(target, host_header);
    let path_only = path
        .split_once('?')
        .map_or(path.as_str(), |(p, _)| p)
        .to_ascii_lowercase();

    if framing == StreamFraming::AwsEventStream {
        let protocol = if path_only.contains("converse-stream") {
            WireProtocol::AwsBedrockConverse
        } else {
            WireProtocol::AwsBedrockInvoke
        };
        return Some(ClassifiedStream {
            provider: ProviderId::AmazonBedrock,
            protocol,
            framing,
        });
    }
    if is_bedrock_host(&host) {
        // Non-EventStream responses from Bedrock fall back to path-based protocol detection.
        let protocol = resolve_protocol_by_path(&path_only, framing)?;
        return Some(ClassifiedStream {
            provider: ProviderId::AmazonBedrock,
            protocol,
            framing,
        });
    }

    if let Some(provider) = match_remote_provider(&host) {
        let protocol = resolve_protocol_for_provider(provider, &path_only, framing);
        return Some(ClassifiedStream {
            provider,
            protocol,
            framing,
        });
    }

    // Loopback model routers (genesis-router, omlx, ollama) or custom base URLs.
    let protocol = resolve_protocol_by_path(&path_only, framing)?;
    let provider = if host.is_empty() || is_loopback_host(&host) {
        ProviderId::LocalRouter
    } else {
        match protocol {
            WireProtocol::AnthropicMessages => ProviderId::Anthropic,
            WireProtocol::OpenAiResponses => ProviderId::OpenAiResponses,
            WireProtocol::OpenAiChatCompletions => ProviderId::OpenAiChat,
            WireProtocol::GoogleGenerateContent | WireProtocol::GoogleInteractions => {
                ProviderId::GoogleGemini
            }
            WireProtocol::MistralConversations => ProviderId::Mistral,
            WireProtocol::AwsBedrockConverse | WireProtocol::AwsBedrockInvoke => {
                ProviderId::AmazonBedrock
            }
            WireProtocol::OllamaNdjson => ProviderId::LocalRouter,
        }
    };
    Some(ClassifiedStream {
        provider,
        protocol,
        framing,
    })
}

fn is_bedrock_host(host: &str) -> bool {
    host.starts_with("bedrock-runtime.") && host.ends_with(".amazonaws.com")
}

fn match_remote_provider(host: &str) -> Option<ProviderId> {
    if host == "api.anthropic.com" {
        return Some(ProviderId::Anthropic);
    }
    if host == "chatgpt.com" || host.ends_with(".openai.azure.com") || host == "api.meta.ai" {
        return Some(ProviderId::OpenAiResponses);
    }
    if host == "api.openai.com" {
        return Some(ProviderId::OpenAiChat);
    }
    if host == "generativelanguage.googleapis.com"
        || host == "aiplatform.googleapis.com"
        || host.ends_with("-aiplatform.googleapis.com")
    {
        return Some(ProviderId::GoogleGemini);
    }
    if host == "api.x.ai" {
        return Some(ProviderId::Xai);
    }
    if host == "openrouter.ai" {
        return Some(ProviderId::OpenRouter);
    }
    if host == "api.mistral.ai" {
        return Some(ProviderId::Mistral);
    }
    if host == "api.deepseek.com" {
        return Some(ProviderId::DeepSeek);
    }
    if host == "api.groq.com" {
        return Some(ProviderId::Groq);
    }
    if host == "api.kimi.com" || host == "api.moonshot.ai" || host == "api.moonshot.cn" {
        return Some(ProviderId::Kimi);
    }
    if host == "api.minimax.io" || host == "api.minimaxi.com" {
        return Some(ProviderId::MiniMax);
    }
    if host == "api.z.ai" || host == "open.bigmodel.cn" {
        return Some(ProviderId::Zai);
    }
    if host.ends_with(".aliyuncs.com")
        || host == "token-plan.maas.qwencloudapi.com"
        || host == "token-plan.maas.qianwenaiapi.com"
    {
        return Some(ProviderId::Qwen);
    }
    if matches!(
        host,
        "api.individual.githubcopilot.com"
            | "integrate.api.nvidia.com"
            | "api.together.xyz"
            | "api.together.ai"
            | "api.fireworks.ai"
            | "api.cerebras.ai"
            | "gateway.ai.cloudflare.com"
            | "ai-gateway.vercel.sh"
    ) {
        return Some(ProviderId::OpenAiChat);
    }
    None
}

fn resolve_protocol_for_provider(
    provider: ProviderId,
    path_only: &str,
    framing: StreamFraming,
) -> WireProtocol {
    if framing == StreamFraming::Ndjson {
        return WireProtocol::OllamaNdjson;
    }
    match provider {
        ProviderId::Anthropic => WireProtocol::AnthropicMessages,
        ProviderId::OpenAiResponses => {
            if path_only.contains("/chat/completions") {
                WireProtocol::OpenAiChatCompletions
            } else {
                WireProtocol::OpenAiResponses
            }
        }
        ProviderId::OpenAiChat => {
            if path_only.contains("/responses") {
                WireProtocol::OpenAiResponses
            } else if path_only.contains("/messages") {
                WireProtocol::AnthropicMessages
            } else {
                WireProtocol::OpenAiChatCompletions
            }
        }
        ProviderId::GoogleGemini => {
            if path_only.contains("createperuserquota") || path_only.contains("/interactions") {
                WireProtocol::GoogleInteractions
            } else {
                WireProtocol::GoogleGenerateContent
            }
        }
        ProviderId::Xai => {
            if path_only.contains("/responses") {
                WireProtocol::OpenAiResponses
            } else {
                WireProtocol::OpenAiChatCompletions
            }
        }
        ProviderId::OpenRouter | ProviderId::MiniMax => {
            if path_only.contains("/messages") || path_only.contains("/anthropic") {
                WireProtocol::AnthropicMessages
            } else {
                WireProtocol::OpenAiChatCompletions
            }
        }
        ProviderId::Mistral => {
            if path_only.contains("/conversations") {
                WireProtocol::MistralConversations
            } else {
                WireProtocol::OpenAiChatCompletions
            }
        }
        ProviderId::AmazonBedrock => {
            if path_only.contains("converse-stream") {
                WireProtocol::AwsBedrockConverse
            } else {
                WireProtocol::AwsBedrockInvoke
            }
        }
        ProviderId::DeepSeek
        | ProviderId::Groq
        | ProviderId::Kimi
        | ProviderId::Zai
        | ProviderId::Qwen => WireProtocol::OpenAiChatCompletions,
        ProviderId::LocalRouter => resolve_protocol_by_path(path_only, framing)
            .unwrap_or(WireProtocol::OpenAiChatCompletions),
    }
}

fn resolve_protocol_by_path(path_only: &str, framing: StreamFraming) -> Option<WireProtocol> {
    if framing == StreamFraming::Ndjson {
        return if path_only.contains("/api/chat") || path_only.contains("/api/generate") {
            Some(WireProtocol::OllamaNdjson)
        } else {
            None
        };
    }
    if path_only.contains("/messages") {
        Some(WireProtocol::AnthropicMessages)
    } else if path_only.contains("/responses") {
        Some(WireProtocol::OpenAiResponses)
    } else if path_only.contains("/chat/completions") || path_only.contains("/completions") {
        Some(WireProtocol::OpenAiChatCompletions)
    } else if path_only.contains("streamgeneratecontent") {
        Some(WireProtocol::GoogleGenerateContent)
    } else if path_only.contains("createperuserquota") || path_only.contains("/interactions") {
        Some(WireProtocol::GoogleInteractions)
    } else if path_only.contains("/conversations") {
        Some(WireProtocol::MistralConversations)
    } else if path_only.contains("converse-stream") {
        Some(WireProtocol::AwsBedrockConverse)
    } else if path_only.contains("invoke-with-response-stream") {
        Some(WireProtocol::AwsBedrockInvoke)
    } else {
        None
    }
}

/// Extract model name from Gemini / Vertex / Bedrock URL paths when absent from JSON.
pub fn extract_model_from_path(path: &str) -> Option<String> {
    let path_only = path.split(['?', '#']).next().unwrap_or(path);
    // Gemini / Vertex: .../models/<model>:streamGenerateContent
    if let Some(after) = path_only.split("/models/").nth(1) {
        let model = super::wirepulse_bridge::sanitize_label(
            after.split([':', '/']).next().unwrap_or(""),
            160,
        );
        if !model.is_empty() {
            return Some(model);
        }
    }
    // Bedrock: /model/<model-id>/converse-stream
    if let Some(after) = path_only.split("/model/").nth(1) {
        let raw_model = after.split('/').next().unwrap_or("").trim();
        let decoded =
            super::wirepulse_bridge::sanitize_label(&percent_decode_simple(raw_model), 160);
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }
    None
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Promote `OpenAiChat` to `OpenAiResponses` when `api.openai.com` serves `/v1/responses`.
pub fn refine_provider_for_protocol(provider: ProviderId, protocol: WireProtocol) -> ProviderId {
    if provider == ProviderId::OpenAiChat && protocol == WireProtocol::OpenAiResponses {
        ProviderId::OpenAiResponses
    } else {
        provider
    }
}
