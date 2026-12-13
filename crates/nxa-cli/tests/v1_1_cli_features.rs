use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn nxa_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nxa"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn temp_har(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("nxa_v11_{name}.har"));
    let har = r#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-10T10:00:00.000Z","time":22.0,"request":{"method":"POST","url":"https://api.test/checkout","headers":[{"name":"Authorization","value":"Bearer sk_live_cli_test_secret_777"}],"bodySize":10},"response":{"status":401,"statusText":"Unauthorized","headers":[{"name":"Content-Type","value":"application/json"}],"content":{"size":25,"text":"{\"error\":\"token_expired\"}"},"bodySize":25}}]}}"#;
    std::fs::write(&p, har).unwrap();
    p
}

#[test]
fn v11_implicit_default_subcommand_critiques_har() {
    let har = temp_har("implicit");
    let out = Command::new(nxa_bin()).arg(&har).output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("NXA CRITIQUE") || s.contains("OK:"));
    assert!(!s.contains("sk_live_cli_test_secret_777"));
    let _ = std::fs::remove_file(har);
}

#[test]
fn v11_inspect_accepts_at_f_hash_and_reversed_order() {
    let har = temp_har("inspect");
    for args in [
        vec![
            "inspect".to_string(),
            "@f1".to_string(),
            har.to_string_lossy().to_string(),
        ],
        vec![
            "inspect".to_string(),
            "#1".to_string(),
            har.to_string_lossy().to_string(),
        ],
        vec![
            "inspect".to_string(),
            har.to_string_lossy().to_string(),
            "1".to_string(),
        ],
    ] {
        let out = Command::new(nxa_bin()).args(&args).output().unwrap();
        assert!(out.status.success(), "failed for {args:?}");
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(s.contains("FLOW #1"));
        assert!(!s.contains("sk_live_cli_test_secret_777"));
    }
    let _ = std::fs::remove_file(har);
}

#[test]
fn v11_query_forgiving_where_grep_head_tail() {
    let har = temp_har("query");
    for expr in [
        "flows | where status == 401 | head(5)",
        "flows | filter status >= 400 | tail(1)",
        "flows | status = 401",
        "flows | grep(\"token_expired\")",
        "flows | search(\"checkout\")",
        "flows | contains(\"401\")",
    ] {
        let out = Command::new(nxa_bin())
            .args(["query", expr, &har.to_string_lossy()])
            .output()
            .unwrap();
        assert!(out.status.success(), "query failed: {expr}");
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(s.contains("@f1"), "expected @f1 for {expr}, got: {s}");
    }
    let _ = std::fs::remove_file(har);
}

#[test]
fn v11_hook_blocks_raw_read_of_har_and_returns_critique() {
    let har = temp_har("hook_read");
    let payload = serde_json::json!({
        "tool_name": "Read",
        "tool_input": { "file_path": har.to_string_lossy() }
    })
    .to_string();
    let mut child = Command::new(nxa_bin())
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("\"permissionDecision\":\"deny\""));
    assert!(!s.contains("sk_live_cli_test_secret_777"));
    let _ = std::fs::remove_file(har);
}

#[test]
fn v11_hook_blocks_bash_cat_har_and_allows_nxa_and_normal_files() {
    let har = temp_har("hook_bash");
    let block_payload = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": format!("cat {}", har.display()) }
    })
    .to_string();
    let mut c1 = Command::new(nxa_bin())
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c1.stdin
        .as_mut()
        .unwrap()
        .write_all(block_payload.as_bytes())
        .unwrap();
    let o1 = c1.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&o1.stdout).contains("deny"));

    let allow_payload = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": format!("nxa critique {}", har.display()) }
    })
    .to_string();
    let mut c2 = Command::new(nxa_bin())
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c2.stdin
        .as_mut()
        .unwrap()
        .write_all(allow_payload.as_bytes())
        .unwrap();
    let o2 = c2.wait_with_output().unwrap();
    assert!(o2.stdout.is_empty());
    let _ = std::fs::remove_file(har);
}

#[test]
fn v11_skills_list_and_get_core_match_binary_version() {
    let out = Command::new(nxa_bin())
        .args(["skills", "get", "core"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains(env!("CARGO_PKG_VERSION")));
    assert!(s.contains("nxa inspect"));
}

#[test]
fn v11_setup_with_hooks_emits_pre_tool_use_config() {
    let out = Command::new(nxa_bin())
        .args(["setup", "--client", "claude", "--with-hooks", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("PreToolUse"));
    assert!(s.contains("nxa hook"));
}

#[test]
fn v11_plugin_hooks_gemini_extension_and_skills_sh_exist() {
    let root = repo_root();
    assert!(root.join(".claude-plugin/hooks/hooks.json").exists());
    assert!(root.join("gemini-extension.json").exists());
    assert!(root.join("skills/nxa/SKILL.md").exists());
    assert!(root.join("docs/assets/agent-ab-eval.svg").exists());
    assert!(root.join("docs/evals/empirical-agent-study.md").exists());
}
