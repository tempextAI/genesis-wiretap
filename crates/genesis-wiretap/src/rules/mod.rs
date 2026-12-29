//! Declarative inline rewrite, mock, Map Local, and fault-injection engine (`--rules`).
//!
//! Covers both HTTP (`proxy`/`intercept`) and MCP (`stdio`) traffic from one
//! strict TOML rule file with bounded memory and Map Local path containment.

mod http;
mod mcp;
mod parse;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub use http::{
    HttpMockResponse, HttpRequestAction, HttpRequestCtx, HttpResponseAction, HttpResponseCtx,
    HttpRewriteMutation,
};
pub use mcp::McpRuleAction;
pub use parse::{
    FaultSpec, InlineReplySpec, ReplaceSpec, RewriteSpec, RuleAction, RuleMatch, RuleSpec,
    RulesFile,
};

use http::RateBucket;
use mcp::{McpCallCache, McpCallMeta};
use parse::{parse_rules_file, parse_rules_str};

/// Maximum UTF-8 byte length of a rules TOML file (1 MiB).
pub const MAX_RULES_FILE_BYTES: usize = crate::contracts::MAX_REQUEST_BYTES;
/// Maximum number of rules permitted in one rules file.
pub const MAX_RULES: usize = 256;
/// Maximum per-rule artificial delay (30 seconds).
pub const MAX_RULE_DELAY_MS: u64 = crate::contracts::REQUEST_TIMEOUT_MS;
/// Maximum bytes read from a Map Local file or inline mock body (4 MiB).
pub const MAX_MAP_LOCAL_BYTES: usize = crate::contracts::MAX_RESPONSE_BYTES;
/// Maximum string replacements in one rule's `body_replace` list.
pub const MAX_REPLACEMENTS_PER_RULE: usize = 16;

/// Compiled declarative rule set with fixed-size rate-limit buckets.
pub struct RuleEngine {
    pub(super) base_dir: PathBuf,
    pub(super) rules: Vec<RuleSpec>,
    rate_buckets: Vec<Mutex<RateBucket>>,
    mcp_calls: Mutex<McpCallCache>,
}

impl RuleEngine {
    /// Load and validate a rules TOML file from disk, resolving Map Local paths
    /// relative to the rules file's parent directory.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let (parsed, base_dir) = parse_rules_file(path)?;
        Ok(Self::from_validated(parsed, base_dir))
    }

    /// Parse and validate rules TOML text with `base_dir` as the containment
    /// root for any `map_local` entries.
    pub fn from_toml_str(toml_text: &str, base_dir: &Path) -> Result<Self, String> {
        let parsed = parse_rules_str(toml_text, base_dir)?;
        Ok(Self::from_validated(parsed, base_dir.to_path_buf()))
    }

    /// Parse and validate inline rules TOML text while forbidding any `map_local`
    /// filesystem references (used for compiled-in connector presets).
    pub fn from_toml_str_without_map_local(toml_text: &str) -> Result<Self, String> {
        let parsed = parse_rules_str(toml_text, Path::new(""))?;
        for rule in &parsed.rules {
            if rule
                .action
                .mock
                .as_ref()
                .and_then(|m| m.map_local.as_ref())
                .is_some()
            {
                return Err(format!(
                    "rule {:?}: map_local is forbidden in built-in rule presets",
                    rule.id
                ));
            }
        }
        Ok(Self::from_validated(parsed, PathBuf::new()))
    }

    fn from_validated(file: RulesFile, base_dir: PathBuf) -> Self {
        let mut rate_buckets = Vec::with_capacity(file.rules.len());
        for _ in 0..file.rules.len() {
            rate_buckets.push(Mutex::new(RateBucket::new()));
        }
        Self {
            base_dir,
            rules: file.rules,
            rate_buckets,
            mcp_calls: Mutex::new(McpCallCache::default()),
        }
    }

    /// Total number of rules loaded in this engine.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluate HTTP request rules (mock, Map Local, fault, rate limit, or rewrite).
    pub fn eval_http_request(&self, ctx: &HttpRequestCtx<'_>) -> HttpRequestAction {
        http::eval_request(self, ctx)
    }

    /// Evaluate HTTP response rewrite rules.
    pub fn eval_http_response(&self, ctx: &HttpResponseCtx<'_>) -> HttpResponseAction {
        http::eval_response(self, ctx)
    }

    /// Evaluate a client-to-server MCP JSON-RPC line.
    pub fn eval_mcp_request(&self, line: &str) -> McpRuleAction {
        mcp::eval_request(self, line)
    }

    /// Evaluate a server-to-client MCP JSON-RPC line.
    pub fn eval_mcp_response(&self, line: &str) -> McpRuleAction {
        mcp::eval_response(self, line)
    }

    pub(super) fn allow_rate(&self, rule_idx: usize, rps: u32) -> bool {
        let Some(bucket) = self.rate_buckets.get(rule_idx) else {
            return false;
        };
        match bucket.lock() {
            Ok(mut guard) => guard.try_take(rps),
            Err(_) => false,
        }
    }

    fn record_mcp_call(&self, id_key: String, meta: McpCallMeta) {
        if let Ok(mut cache) = self.mcp_calls.lock() {
            cache.record(id_key, meta);
        }
    }

    fn take_mcp_call(&self, id_key: &str) -> Option<McpCallMeta> {
        self.mcp_calls
            .lock()
            .ok()
            .and_then(|mut cache| cache.take(id_key))
    }
}
