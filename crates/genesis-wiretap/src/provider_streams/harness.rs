//! Pre-model-router harness environment contracts for `opencode`,
//! `genesis-agent`, and `claude` (Claude Code).
//!
//! Generates non-secret environment variable maps and static config hints that
//! place Wiretap's passive stream tap strictly prior to a local model router
//! (such as `genesis-router`) and/or direct HTTPS provider endpoints without
//! mutating host harness configuration files.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::catalog::ProviderId;
use super::wirepulse_bridge::{AgentEnvDiagnostics, inspect_harness_env};

/// Supported agent harnesses for pre-router passive stream interception.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessTarget {
    Opencode,
    GenesisAgent,
    Claude,
}

impl HarnessTarget {
    pub const ALL: [Self; 3] = [Self::Opencode, Self::GenesisAgent, Self::Claude];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Opencode => "opencode",
            Self::GenesisAgent => "genesis-agent",
            Self::Claude => "claude",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "opencode" => Ok(Self::Opencode),
            "genesis-agent" | "genesis" | "pi" => Ok(Self::GenesisAgent),
            "claude" | "claude-code" => Ok(Self::Claude),
            other => Err(format!(
                "unsupported --harness {other:?}: expected opencode | genesis-agent | claude"
            )),
        }
    }

    /// Providers this harness commonly routes through or calls directly.
    pub fn default_providers(self) -> &'static [ProviderId] {
        match self {
            Self::Claude => &[
                ProviderId::Anthropic,
                ProviderId::AmazonBedrock,
                ProviderId::GoogleGemini,
                ProviderId::LocalRouter,
            ],
            Self::Opencode | Self::GenesisAgent => &ProviderId::ALL,
        }
    }
}

/// Parameters for building a harness pre-router interception contract.
#[derive(Clone, Debug)]
pub struct HarnessEnvSpec {
    pub harness: HarnessTarget,
    /// Forward TLS-intercept proxy URL (`http://127.0.0.1:<port>`).
    pub intercept_proxy_url: String,
    /// Path to Wiretap's ephemeral public CA PEM file.
    pub ca_pem_path: String,
    /// `NO_PROXY` list applied alongside `HTTPS_PROXY`.
    pub no_proxy: String,
    /// Optional Wiretap loopback reverse-proxy URL fronting a local model router
    /// (`http://127.0.0.1:<port>` -> `--router-url`).
    pub pre_router_proxy_url: Option<String>,
    /// Upstream model router URL being fronted (for diagnostics only; never secret).
    pub upstream_router_url: Option<String>,
    /// Active provider filter (empty means harness default providers).
    pub providers: Vec<ProviderId>,
}

/// Complete environment and diagnostics contract for launching or configuring a harness.
#[derive(Clone, Debug, Serialize)]
pub struct HarnessEnvContract {
    pub harness: HarnessTarget,
    pub intercept_proxy_url: String,
    pub ca_pem_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_router_proxy_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_router_url: Option<String>,
    pub providers: Vec<ProviderId>,
    pub env: BTreeMap<String, String>,
    pub config_hint: Value,
    pub env_diagnostics: AgentEnvDiagnostics,
    pub note: String,
}

/// Build the non-secret pre-model-router environment contract for a harness and
/// run WirePulse environment diagnostics over the resulting variable set.
pub fn build_harness_env_contract(spec: &HarnessEnvSpec) -> HarnessEnvContract {
    let providers = if spec.providers.is_empty() {
        spec.harness.default_providers().to_vec()
    } else {
        spec.providers.clone()
    };

    let mut env = BTreeMap::new();
    // Standard forward-proxy + session CA trust variables for direct HTTPS provider traffic.
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        env.insert(key.to_string(), spec.intercept_proxy_url.clone());
    }
    env.insert("NO_PROXY".to_string(), spec.no_proxy.clone());
    env.insert("no_proxy".to_string(), spec.no_proxy.clone());
    for key in crate::tls_ca::CA_ENV_VARS {
        env.insert(key.to_string(), spec.ca_pem_path.clone());
    }

    // Pre-model-router base URL overrides: route harness provider calls through
    // Wiretap's loopback reverse proxy BEFORE requests enter the model router.
    if let Some(router_tap) = spec.pre_router_proxy_url.as_deref() {
        let base = router_tap.trim_end_matches('/');
        let base_v1 = format!("{base}/v1");
        match spec.harness {
            HarnessTarget::Claude => {
                env.insert("ANTHROPIC_BASE_URL".to_string(), base.to_string());
                if providers.contains(&ProviderId::AmazonBedrock) {
                    env.insert("ANTHROPIC_BEDROCK_BASE_URL".to_string(), base.to_string());
                }
                if providers.contains(&ProviderId::GoogleGemini) {
                    env.insert("ANTHROPIC_VERTEX_BASE_URL".to_string(), base.to_string());
                }
            }
            HarnessTarget::Opencode => {
                env.insert("GENESIS_ROUTER_URL".to_string(), base.to_string());
                for &provider in &providers {
                    match provider {
                        ProviderId::Anthropic | ProviderId::MiniMax => {
                            env.insert("ANTHROPIC_BASE_URL".to_string(), base.to_string());
                        }
                        ProviderId::OpenAiResponses | ProviderId::OpenAiChat => {
                            env.insert("OPENAI_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::GoogleGemini => {
                            env.insert(
                                "GOOGLE_GENERATIVE_AI_BASE_URL".to_string(),
                                base_v1.clone(),
                            );
                        }
                        ProviderId::Xai => {
                            env.insert("XAI_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::OpenRouter => {
                            env.insert("OPENROUTER_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Mistral => {
                            env.insert("MISTRAL_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::DeepSeek => {
                            env.insert("DEEPSEEK_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Groq => {
                            env.insert("GROQ_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Kimi => {
                            env.insert("MOONSHOT_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Zai => {
                            env.insert("ZAI_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Qwen => {
                            env.insert("DASHSCOPE_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::LocalRouter => {
                            env.insert("OLLAMA_HOST".to_string(), base.to_string());
                        }
                        ProviderId::AmazonBedrock => {}
                    }
                }
            }
            HarnessTarget::GenesisAgent => {
                env.insert("GENESIS_ROUTER_URL".to_string(), base.to_string());
                for &provider in &providers {
                    match provider {
                        ProviderId::Anthropic | ProviderId::MiniMax => {
                            env.insert("ANTHROPIC_BASE_URL".to_string(), base.to_string());
                        }
                        ProviderId::OpenAiResponses | ProviderId::OpenAiChat => {
                            env.insert("OPENAI_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::GoogleGemini => {
                            env.insert("GEMINI_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Xai => {
                            env.insert("XAI_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::OpenRouter => {
                            env.insert("OPENROUTER_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Mistral => {
                            env.insert("MISTRAL_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::DeepSeek => {
                            env.insert("DEEPSEEK_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Groq => {
                            env.insert("GROQ_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Kimi => {
                            env.insert("MOONSHOT_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Zai => {
                            env.insert("ZAI_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::Qwen => {
                            env.insert("DASHSCOPE_BASE_URL".to_string(), base_v1.clone());
                        }
                        ProviderId::LocalRouter => {
                            env.insert("OLLAMA_HOST".to_string(), base.to_string());
                        }
                        ProviderId::AmazonBedrock => {}
                    }
                }
            }
        }
    }

    let env_pairs: Vec<(String, String)> =
        env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let ca_certs = if spec.ca_pem_path.is_empty() {
        Vec::new()
    } else {
        vec![PathBuf::from(&spec.ca_pem_path)]
    };
    let env_diagnostics = inspect_harness_env(&env_pairs, &ca_certs);

    let config_hint = build_config_hint(spec.harness, spec.pre_router_proxy_url.as_deref());
    let note = match spec.pre_router_proxy_url.as_deref() {
        Some(tap) => format!(
            "Pre-router passive tap active for {}: provider base URLs point to {} before forwarding to the model router, and HTTPS_PROXY captures direct upstream provider streams.",
            spec.harness.as_str(),
            tap
        ),
        None => format!(
            "Direct HTTPS passive tap active for {}: HTTPS_PROXY + ephemeral session CA capture provider streams without modifying host harness config files.",
            spec.harness.as_str()
        ),
    };

    HarnessEnvContract {
        harness: spec.harness,
        intercept_proxy_url: spec.intercept_proxy_url.clone(),
        ca_pem_path: spec.ca_pem_path.clone(),
        pre_router_proxy_url: spec.pre_router_proxy_url.clone(),
        upstream_router_url: spec.upstream_router_url.clone(),
        providers,
        env,
        config_hint,
        env_diagnostics,
        note,
    }
}

fn build_config_hint(harness: HarnessTarget, pre_router_proxy_url: Option<&str>) -> Value {
    let tap = pre_router_proxy_url.unwrap_or("http://127.0.0.1:4097");
    let tap_clean = tap.trim_end_matches('/');
    match harness {
        HarnessTarget::Opencode => json!({
            "file": "~/.config/opencode/opencode.json (do not commit secrets)",
            "provider": {
                "anthropic": { "options": { "baseURL": tap_clean } },
                "openai": { "options": { "baseURL": format!("{tap_clean}/v1") } },
                "openrouter": { "options": { "baseURL": format!("{tap_clean}/v1") } }
            }
        }),
        HarnessTarget::GenesisAgent => json!({
            "file": "~/.genesis/agent/models.json (optional static override)",
            "providers": {
                "local-router": {
                    "api": "openai-completions",
                    "baseUrl": format!("{tap_clean}/v1")
                }
            }
        }),
        HarnessTarget::Claude => json!({
            "file": "shell env or ~/.claude/settings.json env (optional)",
            "env": {
                "ANTHROPIC_BASE_URL": tap_clean
            }
        }),
    }
}
