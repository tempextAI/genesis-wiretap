//! MCP JSON-RPC request/response rule evaluation, bounded call correlation, and JSON merge patch.

use std::collections::VecDeque;

use serde_json::{Map, Value, json};

use super::RuleEngine;
use super::http::apply_body_replace;
use super::parse::{MAX_PATCH_DEPTH, RuleAction, RuleSpec, glob_match};

const MAX_CORRELATED_MCP_IDS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpRuleAction {
    Pass,
    MockReply {
        json_line: String,
        rule_id: String,
        delay_ms: u64,
    },
    DelayAndRewrite {
        json_line: String,
        rule_id: String,
        delay_ms: u64,
    },
    Abort {
        rule_id: String,
        delay_ms: u64,
        json_line: String,
    },
}

#[derive(Debug, Clone)]
pub(super) struct McpCallMeta {
    pub(super) method: String,
    pub(super) tool: Option<String>,
}

#[derive(Debug, Default)]
pub(super) struct McpCallCache {
    entries: VecDeque<(String, McpCallMeta)>,
}

impl McpCallCache {
    pub(super) fn record(&mut self, id_key: String, meta: McpCallMeta) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &id_key) {
            self.entries.remove(pos);
        } else if self.entries.len() >= MAX_CORRELATED_MCP_IDS {
            self.entries.pop_front();
        }
        self.entries.push_back((id_key, meta));
    }

    pub(super) fn take(&mut self, id_key: &str) -> Option<McpCallMeta> {
        let pos = self.entries.iter().position(|(k, _)| k == id_key)?;
        self.entries.remove(pos).map(|(_, meta)| meta)
    }
}

pub(super) fn extract_mcp_request_meta(line: &str) -> Option<(String, Option<String>)> {
    let value: Value = serde_json::from_str(line).ok()?;
    let obj = value.as_object()?;
    let method = obj.get("method")?.as_str()?.to_string();
    let tool = if method == "tools/call" {
        obj.get("params")
            .and_then(Value::as_object)
            .and_then(|params| params.get("name"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
    } else {
        None
    };
    Some((method, tool))
}

pub(super) fn eval_request(engine: &RuleEngine, line: &str) -> McpRuleAction {
    let Ok(mut msg) = serde_json::from_str::<Value>(line) else {
        return McpRuleAction::Pass;
    };
    let Some(obj) = msg.as_object() else {
        return McpRuleAction::Pass;
    };
    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return McpRuleAction::Pass;
    };
    let tool = if method == "tools/call" {
        obj.get("params")
            .and_then(Value::as_object)
            .and_then(|params| params.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string)
    } else {
        None
    };
    let req_id = obj.get("id").filter(|id| !id.is_null()).cloned();

    if let Some(id_val) = &req_id {
        engine.record_mcp_call(
            id_val.to_string(),
            McpCallMeta {
                method: method.clone(),
                tool: tool.clone(),
            },
        );
    }

    for (idx, rule) in engine.rules.iter().enumerate() {
        if !mcp_rule_matches(rule, Some(&method), tool.as_deref()) {
            continue;
        }
        if !has_mcp_request_action(&rule.action) {
            continue;
        }
        let delay_ms = rule
            .action
            .fault
            .as_ref()
            .and_then(|fault| fault.delay_ms)
            .unwrap_or(0);

        if let Some(fault) = &rule.action.fault {
            if let Some(rps) = fault.rate_limit_rps {
                if !engine.allow_rate(idx, rps) {
                    return McpRuleAction::Abort {
                        rule_id: rule.id.clone(),
                        delay_ms,
                        json_line: synthetic_error_line(
                            req_id.as_ref(),
                            &format!("rate limit exceeded by wiretap rule {}", rule.id),
                        ),
                    };
                }
            } else if fault.abort == Some(true) {
                return McpRuleAction::Abort {
                    rule_id: rule.id.clone(),
                    delay_ms,
                    json_line: synthetic_error_line(
                        req_id.as_ref(),
                        &format!("aborted by wiretap rule {}", rule.id),
                    ),
                };
            }
        }

        if let Some(mock) = &rule.action.mock {
            if let Some(result) = &mock.mcp_result {
                let reply = json!({
                    "jsonrpc": "2.0",
                    "id": req_id.clone().unwrap_or(Value::Null),
                    "result": result,
                });
                if let Ok(json_line) = serde_json::to_string(&reply) {
                    return McpRuleAction::MockReply {
                        json_line,
                        rule_id: rule.id.clone(),
                        delay_ms,
                    };
                }
            }
            if let Some(error) = &mock.mcp_error {
                let reply = json!({
                    "jsonrpc": "2.0",
                    "id": req_id.clone().unwrap_or(Value::Null),
                    "error": error,
                });
                if let Ok(json_line) = serde_json::to_string(&reply) {
                    return McpRuleAction::MockReply {
                        json_line,
                        rule_id: rule.id.clone(),
                        delay_ms,
                    };
                }
            }
        }

        if let Some(rewrite) = &rule.action.rewrite {
            let mut mutated = false;
            if let Some(patch) = &rewrite.mcp_args_patch {
                apply_mcp_args_patch(&mut msg, &method, patch);
                mutated = true;
            }
            let serialized = if mutated {
                serde_json::to_string(&msg).unwrap_or_else(|_| line.to_string())
            } else {
                line.to_string()
            };
            let final_line = match apply_body_replace(serialized.as_bytes(), &rewrite.body_replace)
            {
                Some(bytes) => {
                    mutated = true;
                    String::from_utf8(bytes).unwrap_or(serialized)
                }
                None => serialized,
            };
            if mutated || delay_ms > 0 {
                return McpRuleAction::DelayAndRewrite {
                    json_line: final_line,
                    rule_id: rule.id.clone(),
                    delay_ms,
                };
            }
        }

        if delay_ms > 0 {
            return McpRuleAction::DelayAndRewrite {
                json_line: line.to_string(),
                rule_id: rule.id.clone(),
                delay_ms,
            };
        }
    }
    McpRuleAction::Pass
}

pub(super) fn eval_response(engine: &RuleEngine, line: &str) -> McpRuleAction {
    let Ok(mut msg) = serde_json::from_str::<Value>(line) else {
        return McpRuleAction::Pass;
    };
    let Some(obj) = msg.as_object() else {
        return McpRuleAction::Pass;
    };
    if obj.get("method").is_some() {
        return McpRuleAction::Pass;
    }
    if obj.get("result").is_none() && obj.get("error").is_none() {
        return McpRuleAction::Pass;
    }
    let meta = obj
        .get("id")
        .filter(|id| !id.is_null())
        .and_then(|id| engine.take_mcp_call(&id.to_string()));
    let method = meta.as_ref().map(|item| item.method.as_str());
    let tool = meta.as_ref().and_then(|item| item.tool.as_deref());

    for rule in &engine.rules {
        if !mcp_rule_matches(rule, method, tool) {
            continue;
        }
        let Some(rewrite) = &rule.action.rewrite else {
            continue;
        };
        if rewrite.mcp_result_patch.is_none() && rewrite.body_replace.is_empty() {
            continue;
        }
        let mut mutated = false;
        if let Some(patch) = &rewrite.mcp_result_patch
            && let Some(result_slot) = msg.as_object_mut().and_then(|map| map.get_mut("result"))
        {
            apply_json_merge_patch(result_slot, patch, 0);
            mutated = true;
        }
        let serialized = if mutated {
            serde_json::to_string(&msg).unwrap_or_else(|_| line.to_string())
        } else {
            line.to_string()
        };
        let final_line = match apply_body_replace(serialized.as_bytes(), &rewrite.body_replace) {
            Some(bytes) => {
                mutated = true;
                String::from_utf8(bytes).unwrap_or(serialized)
            }
            None => serialized,
        };
        if mutated {
            return McpRuleAction::DelayAndRewrite {
                json_line: final_line,
                rule_id: rule.id.clone(),
                delay_ms: 0,
            };
        }
    }
    McpRuleAction::Pass
}

fn mcp_rule_matches(rule: &RuleSpec, method: Option<&str>, tool: Option<&str>) -> bool {
    if !rule.enabled {
        return false;
    }
    let m = &rule.matcher;
    // HTTP-only matchers never apply to stdio JSON-RPC frames.
    if m.host.is_some() || m.method.is_some() || m.path.is_some() || !m.header.is_empty() {
        return false;
    }
    if m.mcp_method.is_none() && m.mcp_tool.is_none() {
        return false;
    }
    if let Some(want_method) = &m.mcp_method {
        if want_method == "*" && m.mcp_tool.is_none() {
            return true;
        }
        let Some(actual) = method else {
            return false;
        };
        if !glob_match(want_method, actual, false) {
            return false;
        }
    }
    if let Some(want_tool) = &m.mcp_tool {
        let Some(actual) = tool else {
            return false;
        };
        if !glob_match(want_tool, actual, false) {
            return false;
        }
    }
    true
}

fn has_mcp_request_action(action: &RuleAction) -> bool {
    let has_fault = action.fault.as_ref().is_some_and(|fault| {
        fault.abort == Some(true)
            || fault.rate_limit_rps.is_some()
            || fault.delay_ms.unwrap_or(0) > 0
    });
    let has_mock = action
        .mock
        .as_ref()
        .is_some_and(|mock| mock.mcp_result.is_some() || mock.mcp_error.is_some());
    let has_rewrite = action.rewrite.as_ref().is_some_and(|rewrite| {
        rewrite.mcp_args_patch.is_some() || !rewrite.body_replace.is_empty()
    });
    has_fault || has_mock || has_rewrite
}

fn apply_mcp_args_patch(msg: &mut Value, method: &str, patch: &Value) {
    let Some(root) = msg.as_object_mut() else {
        return;
    };
    let params = root
        .entry("params".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !params.is_object() {
        *params = Value::Object(Map::new());
    }
    if method == "tools/call" {
        if let Some(params_obj) = params.as_object_mut() {
            let args = params_obj
                .entry("arguments".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if !args.is_object() {
                *args = Value::Object(Map::new());
            }
            apply_json_merge_patch(args, patch, 0);
        }
    } else {
        apply_json_merge_patch(params, patch, 0);
    }
}

fn apply_json_merge_patch(target: &mut Value, patch: &Value, depth: usize) {
    if depth >= MAX_PATCH_DEPTH {
        return;
    }
    let Some(patch_obj) = patch.as_object() else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    let Some(target_obj) = target.as_object_mut() else {
        return;
    };
    for (key, value) in patch_obj {
        if value.is_null() {
            target_obj.remove(key);
        } else {
            let slot = target_obj.entry(key.clone()).or_insert(Value::Null);
            apply_json_merge_patch(slot, value, depth + 1);
        }
    }
}

fn synthetic_error_line(req_id: Option<&Value>, message: &str) -> String {
    let frame = json!({
        "jsonrpc": "2.0",
        "id": req_id.cloned().unwrap_or(Value::Null),
        "error": {
            "code": -32000,
            "message": message,
        }
    });
    serde_json::to_string(&frame).unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"rule abort\"}}"
            .to_string()
    })
}
