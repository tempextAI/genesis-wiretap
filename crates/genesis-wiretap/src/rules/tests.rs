//! Unit and red-control tests for the declarative rules engine.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempRuleDir(PathBuf);

impl TempRuleDir {
    fn new(label: &str) -> std::io::Result<Self> {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wiretap-rules-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
        let target = self.0.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, bytes)?;
        Ok(target)
    }
}

impl Drop for TempRuleDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn deny_unknown_fields_rejects_typos_at_every_schema_level() -> TestResult {
    let dir = TempRuleDir::new("unknown-fields")?;
    const CASES: [&str; 7] = [
        "bogus = 1\n",
        r#"
[[rules]]
id = "r1"
extra = true
[rules.match]
path = "/a"
[rules.action.mock]
status = 200
"#,
        r#"
[[rules]]
id = "r2"
[rules.match]
path = "/a"
unknown_matcher = "x"
[rules.action.mock]
status = 200
"#,
        r#"
[[rules]]
id = "r3"
[rules.match]
path = "/a"
[rules.action]
unknown_action = {}
"#,
        r#"
[[rules]]
id = "r4"
[rules.match]
path = "/a"
[rules.action.mock]
status = 200
unknown_mock = "x"
"#,
        r#"
[[rules]]
id = "r5"
[rules.match]
path = "/a"
[rules.action.rewrite]
remove_headers = ["x-a"]
unknown_rw = 1
"#,
        r#"
[[rules]]
id = "r6"
[rules.match]
path = "/a"
[rules.action.fault]
delay_ms = 10
unknown_fault = 1
"#,
    ];

    const MAX_CASES: usize = 16;
    let mut rejected = 0usize;
    for idx in 0..MAX_CASES {
        let Some(&toml_text) = CASES.get(idx) else {
            break;
        };
        let err = RuleEngine::from_toml_str(toml_text, dir.path())
            .err()
            .ok_or_else(|| format!("case {idx} must be rejected"))?;
        assert!(err.contains("parse rules TOML"), "case {idx}: {err}");
        rejected += 1;
    }
    assert_eq!(rejected, CASES.len());
    Ok(())
}

#[test]
fn rejects_empty_matcher_invalid_delay_invalid_status_and_bad_headers() -> TestResult {
    let dir = TempRuleDir::new("validation")?;
    let empty_match = r#"
[[rules]]
id = "empty"
[rules.match]
[rules.action.mock]
status = 200
"#;
    let err = RuleEngine::from_toml_str(empty_match, dir.path())
        .err()
        .ok_or("empty match must fail")?;
    assert!(err.contains("at least one matcher"), "{err}");

    let over_delay = format!(
        "[[rules]]\nid = \"slow\"\n[rules.match]\npath = \"/x\"\n[rules.action.fault]\ndelay_ms = {}\n",
        MAX_RULE_DELAY_MS + 1
    );
    let delay_err = RuleEngine::from_toml_str(&over_delay, dir.path())
        .err()
        .ok_or("delay past 30000ms must fail")?;
    assert!(delay_err.contains("exceeds"), "{delay_err}");

    let bad_status = r#"
[[rules]]
id = "bad-status"
[rules.match]
path = "/x"
[rules.action.fault]
status = 99
"#;
    assert!(RuleEngine::from_toml_str(bad_status, dir.path()).is_err());

    let crlf_header = r#"
[[rules]]
id = "crlf"
[rules.match]
path = "/x"
[rules.action.rewrite]
set_headers = { "x-test" = "ok\r\nX-Injected: bad" }
"#;
    let hdr_err = RuleEngine::from_toml_str(crlf_header, dir.path())
        .err()
        .ok_or("CRLF header must fail")?;
    assert!(hdr_err.contains("CR, LF"), "{hdr_err}");

    let bad_header_name = r#"
[[rules]]
id = "bad-name"
[rules.match]
path = "/x"
[rules.action.rewrite]
set_headers = { "bad header" = "ok" }
"#;
    assert!(RuleEngine::from_toml_str(bad_header_name, dir.path()).is_err());

    let mut too_many_replacements = String::from(
        "[[rules]]\nid = \"many-repl\"\n[rules.match]\npath = \"/x\"\n[rules.action.rewrite]\nbody_replace = [\n",
    );
    const OVER_REPLACE: usize = MAX_REPLACEMENTS_PER_RULE + 1;
    for i in 0..OVER_REPLACE {
        too_many_replacements.push_str(&format!("  {{ find = \"a{i}\", replace = \"b{i}\" }},\n"));
    }
    too_many_replacements.push_str("]\n");
    let repl_err = RuleEngine::from_toml_str(&too_many_replacements, dir.path())
        .err()
        .ok_or("too many replacements must fail")?;
    assert!(repl_err.contains("body_replace exceeds"), "{repl_err}");
    Ok(())
}

#[test]
fn http_mock_rewrite_fault_and_rate_limit_work_end_to_end() -> TestResult {
    let dir = TempRuleDir::new("http-ops")?;
    let toml_text = r#"
[[rules]]
id = "mock-health"
[rules.match]
host = "api.example.com"
method = "get"
path = "/v1/health*"
header = { "x-env" = "staging*" }
[rules.action.mock]
status = 201
headers = { "x-mocked" = "yes" }
body = "{\"ok\":true}"

[[rules]]
id = "rewrite-items"
[rules.match]
path = "/v1/items/*"
[rules.action.rewrite]
set_headers = { "x-trace" = "wiretap" }
remove_headers = ["x-legacy"]
body_replace = [{ find = "alpha", replace = "beta" }]

[[rules]]
id = "rate-limit-search"
[rules.match]
path = "/v1/search"
[rules.action.fault]
rate_limit_rps = 2
status = 429
body = "slow down"

[[rules]]
id = "abort-crash"
[rules.match]
path = "/v1/crash"
[rules.action.fault]
abort = true
delay_ms = 25
"#;

    let engine = RuleEngine::from_toml_str(toml_text, dir.path())?;
    assert_eq!(engine.rule_count(), 4);

    let headers = vec![("X-Env".to_string(), "staging-us".to_string())];
    let mock_action = engine.eval_http_request(&HttpRequestCtx {
        host: "api.example.com:443",
        method: "GET",
        path: "/v1/health?verbose=1",
        headers: &headers,
        body: b"",
    });
    assert!(matches!(
        mock_action,
        HttpRequestAction::Mock(ref mock)
            if mock.rule_id == "mock-health"
                && mock.status == 201
                && mock.headers.get("x-mocked").map(String::as_str) == Some("yes")
                && mock.body == b"{\"ok\":true}"
    ));

    let rw_req = engine.eval_http_request(&HttpRequestCtx {
        host: "127.0.0.1:8080",
        method: "POST",
        path: "/v1/items/42",
        headers: &[],
        body: b"hello alpha world",
    });
    assert!(matches!(
        rw_req,
        HttpRequestAction::Rewrite(ref rw)
            if rw.rule_id == "rewrite-items"
                && rw.body.as_deref() == Some(b"hello beta world".as_slice())
                && rw.set_headers.get("x-trace").map(String::as_str) == Some("wiretap")
                && rw.remove_headers == vec!["x-legacy".to_string()]
    ));

    let rw_resp = engine.eval_http_response(&HttpResponseCtx {
        host: "127.0.0.1:8080",
        method: "POST",
        path: "/v1/items/42",
        status: 200,
        headers: &[],
        body: b"alpha response",
    });
    assert!(matches!(
        rw_resp,
        HttpResponseAction::Rewrite(ref rw)
            if rw.body.as_deref() == Some(b"beta response".as_slice())
    ));

    let search_ctx = HttpRequestCtx {
        host: "127.0.0.1:8080",
        method: "GET",
        path: "/v1/search",
        headers: &[],
        body: b"",
    };
    assert_eq!(
        engine.eval_http_request(&search_ctx),
        HttpRequestAction::Pass
    );
    assert_eq!(
        engine.eval_http_request(&search_ctx),
        HttpRequestAction::Pass
    );
    assert!(matches!(
        engine.eval_http_request(&search_ctx),
        HttpRequestAction::Mock(ref mock)
            if mock.rule_id == "rate-limit-search"
                && mock.status == 429
                && mock.body == b"slow down"
    ));

    let abort_action = engine.eval_http_request(&HttpRequestCtx {
        host: "127.0.0.1:8080",
        method: "GET",
        path: "/v1/crash",
        headers: &[],
        body: b"",
    });
    assert_eq!(
        abort_action,
        HttpRequestAction::Abort {
            rule_id: "abort-crash".to_string(),
            delay_ms: 25,
        }
    );
    Ok(())
}

#[test]
fn map_local_loads_contained_file_and_blocks_traversal_symlink_and_oversize() -> TestResult {
    let dir = TempRuleDir::new("map-local")?;
    dir.write("fixtures/response.json", b"{\"local\":true}")?;

    let valid_toml = r#"
[[rules]]
id = "local-fixture"
[rules.match]
path = "/local"
[rules.action.mock]
status = 200
map_local = "fixtures/response.json"
"#;
    let rules_file = dir.write("rules.toml", valid_toml.as_bytes())?;
    let engine = RuleEngine::from_file(&rules_file)?;
    let action = engine.eval_http_request(&HttpRequestCtx {
        host: "127.0.0.1:8080",
        method: "GET",
        path: "/local",
        headers: &[],
        body: b"",
    });
    assert!(matches!(
        action,
        HttpRequestAction::Mock(ref mock)
            if mock.status == 200 && mock.body == b"{\"local\":true}"
    ));

    // Red control 1: path traversal via `../secret`.
    let traversal = r#"
[[rules]]
id = "escape"
[rules.match]
path = "/escape"
[rules.action.mock]
map_local = "../secret.txt"
"#;
    let trav_err = RuleEngine::from_toml_str(traversal, dir.path())
        .err()
        .ok_or("traversal must be rejected")?;
    assert!(trav_err.contains("traversal"), "{trav_err}");

    // Red control 2: absolute path.
    let absolute = r#"
[[rules]]
id = "abs"
[rules.match]
path = "/abs"
[rules.action.mock]
map_local = "/etc/passwd"
"#;
    assert!(RuleEngine::from_toml_str(absolute, dir.path()).is_err());

    // Red control 3: oversized file (MAX_MAP_LOCAL_BYTES + 1).
    let oversized = vec![b'a'; MAX_MAP_LOCAL_BYTES + 1];
    dir.write("fixtures/huge.bin", &oversized)?;
    let huge_toml = r#"
[[rules]]
id = "huge"
[rules.match]
path = "/huge"
[rules.action.mock]
map_local = "fixtures/huge.bin"
"#;
    let huge_err = RuleEngine::from_toml_str(huge_toml, dir.path())
        .err()
        .ok_or("oversized map_local must be rejected")?;
    assert!(huge_err.contains("byte limit"), "{huge_err}");

    // Red control 4: symlink escape at load time AND post-load symlink swap.
    #[cfg(unix)]
    {
        let outside = TempRuleDir::new("map-local-outside")?;
        let secret_file = outside.write("secret.txt", b"TOP-SECRET-CANARY")?;
        let escape_link = dir.path().join("fixtures/escape.json");
        std::os::unix::fs::symlink(&secret_file, &escape_link)?;
        let symlink_toml = r#"
[[rules]]
id = "sym"
[rules.match]
path = "/sym"
[rules.action.mock]
map_local = "fixtures/escape.json"
"#;
        let sym_err = RuleEngine::from_toml_str(symlink_toml, dir.path())
            .err()
            .ok_or("symlink escape must be rejected")?;
        assert!(sym_err.contains("symlink"), "{sym_err}");
        assert!(!sym_err.contains("TOP-SECRET-CANARY"));

        // Post-load swap: replace previously valid file with symlink to outside secret.
        let valid_path = dir.path().join("fixtures/response.json");
        std::fs::remove_file(&valid_path)?;
        std::os::unix::fs::symlink(&secret_file, &valid_path)?;
        let swapped = engine.eval_http_request(&HttpRequestCtx {
            host: "127.0.0.1:8080",
            method: "GET",
            path: "/local",
            headers: &[],
            body: b"",
        });
        assert!(matches!(
            swapped,
            HttpRequestAction::Mock(ref mock)
                if mock.status == 500
                    && !String::from_utf8_lossy(&mock.body).contains("TOP-SECRET-CANARY")
        ));
    }
    Ok(())
}

#[test]
fn mcp_mock_args_patch_result_patch_and_abort_work_on_tools_call() -> TestResult {
    let dir = TempRuleDir::new("mcp-rules")?;
    let toml_text = r#"
[[rules]]
id = "mock-weather"
[rules.match]
mcp_method = "tools/call"
mcp_tool = "weather_*"
[rules.action.mock]
mcp_result = { content = [{ type = "text", text = "sunny" }] }

[[rules]]
id = "patch-echo"
[rules.match]
mcp_method = "tools/call"
mcp_tool = "gmcp.echo"
[rules.action.rewrite]
mcp_args_patch = { injected = true }
mcp_result_patch = { patched = "yes" }

[[rules]]
id = "abort-danger"
[rules.match]
mcp_method = "tools/call"
mcp_tool = "drop_db"
[rules.action.fault]
abort = true
delay_ms = 5
"#;

    let engine = RuleEngine::from_toml_str(toml_text, dir.path())?;

    // 1. Mock tools/call.
    let weather_req = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"weather_now","arguments":{}}}"#;
    let mock_act = engine.eval_mcp_request(weather_req);
    let McpRuleAction::MockReply {
        json_line,
        rule_id,
        delay_ms,
    } = mock_act
    else {
        return Err(format!("expected MockReply, got {mock_act:?}").into());
    };
    assert_eq!(rule_id, "mock-weather");
    assert_eq!(delay_ms, 0);
    let parsed_mock: serde_json::Value = serde_json::from_str(&json_line)?;
    assert_eq!(parsed_mock["id"], 7);
    assert_eq!(parsed_mock["result"]["content"][0]["text"], "sunny");

    // 2. Patch request arguments AND paired response result.
    let echo_req = r#"{"jsonrpc":"2.0","id":"req-9","method":"tools/call","params":{"name":"gmcp.echo","arguments":{"message":"hi"}}}"#;
    let req_act = engine.eval_mcp_request(echo_req);
    let McpRuleAction::DelayAndRewrite {
        json_line: rewritten_req,
        rule_id: req_rule,
        ..
    } = req_act
    else {
        return Err(format!("expected DelayAndRewrite on request, got {req_act:?}").into());
    };
    assert_eq!(req_rule, "patch-echo");
    let parsed_req: serde_json::Value = serde_json::from_str(&rewritten_req)?;
    assert_eq!(parsed_req["params"]["arguments"]["message"], "hi");
    assert_eq!(parsed_req["params"]["arguments"]["injected"], true);

    let echo_resp = r#"{"jsonrpc":"2.0","id":"req-9","result":{"echo":"hi"}}"#;
    let resp_act = engine.eval_mcp_response(echo_resp);
    let McpRuleAction::DelayAndRewrite {
        json_line: rewritten_resp,
        rule_id: resp_rule,
        ..
    } = resp_act
    else {
        return Err(format!("expected DelayAndRewrite on response, got {resp_act:?}").into());
    };
    assert_eq!(resp_rule, "patch-echo");
    let parsed_resp: serde_json::Value = serde_json::from_str(&rewritten_resp)?;
    assert_eq!(parsed_resp["result"]["echo"], "hi");
    assert_eq!(parsed_resp["result"]["patched"], "yes");

    // 3. Abort produces synthetic JSON-RPC -32000 error preserving request id.
    let danger_req = r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"drop_db","arguments":{}}}"#;
    let abort_act = engine.eval_mcp_request(danger_req);
    let McpRuleAction::Abort {
        rule_id: abort_rule,
        delay_ms: abort_delay,
        json_line: err_line,
    } = abort_act
    else {
        return Err(format!("expected Abort, got {abort_act:?}").into());
    };
    assert_eq!(abort_rule, "abort-danger");
    assert_eq!(abort_delay, 5);
    let parsed_err: serde_json::Value = serde_json::from_str(&err_line)?;
    assert_eq!(parsed_err["id"], 42);
    assert_eq!(parsed_err["error"]["code"], -32000);
    Ok(())
}
