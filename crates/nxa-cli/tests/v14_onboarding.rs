//! v1.4.0 Agent onboarding, dual-mode setup, handshake doctor, and SKILL.md sync tests.
//! All setup/install tests run strictly in isolated temporary HOME directories.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn nxa_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nxa")
}

#[test]
fn v14_skill_md_copies_cli_and_mcp_resource_are_100_percent_synced() {
    let root = repo_root();
    let root_skill = fs::read_to_string(root.join("SKILL.md")).unwrap();
    let skills_copy = fs::read_to_string(root.join("skills/nxa/SKILL.md")).unwrap();
    let agents_copy = fs::read_to_string(root.join(".agents/skills/nxa/SKILL.md")).unwrap();

    assert_eq!(root_skill, skills_copy, "skills/nxa/SKILL.md out of sync");
    assert_eq!(
        root_skill, agents_copy,
        ".agents/skills/nxa/SKILL.md out of sync"
    );
    assert!(root_skill.contains("Self-Bootstrap"));
    assert!(root_skill.contains("MCP_JSONRPC_FAULT"));

    // CLI `nxa skills get core` matches
    let out = Command::new(nxa_bin())
        .args(["skills", "get", "core"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), root_skill);

    // MCP `resources/read` for nxa://skill/SKILL.md matches
    let req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "resources/read",
        "params": { "uri": "nxa://skill/SKILL.md" }
    });
    let resp = nxa_mcp::handle_request(&req).unwrap();
    let text = resp
        .pointer("/result/contents/0/text")
        .and_then(|v| v.as_str())
        .unwrap();
    assert_eq!(text, root_skill);
}

#[test]
fn v14_setup_auto_detect_merge_doctor_and_uninstall_in_isolated_home() {
    let tmp = std::env::temp_dir().join(format!("nxa_v14_setup_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // Pre-populate realistic existing client configs
    fs::create_dir_all(tmp.join(".claude")).unwrap();
    fs::write(
        tmp.join(".claude.json"),
        r#"{"mcpServers":{"other":{"command":"/usr/bin/other","args":[]}},"theme":"dark"}"#,
    )
    .unwrap();
    fs::write(
        tmp.join(".claude/settings.json"),
        r#"{"permissions":{"allow":["Bash(git status)"]}}"#,
    )
    .unwrap();

    fs::create_dir_all(tmp.join(".codex")).unwrap();
    let codex_orig = "# User Codex config\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"/usr/bin/other\"\nargs = []\n";
    fs::write(tmp.join(".codex/config.toml"), codex_orig).unwrap();

    fs::create_dir_all(tmp.join(".cursor")).unwrap();
    fs::write(
        tmp.join(".cursor/mcp.json"),
        r#"{"mcpServers":{"existing":{"command":"foo"}}}"#,
    )
    .unwrap();

    fs::create_dir_all(tmp.join(".codeium/windsurf")).unwrap();
    fs::create_dir_all(tmp.join(".gemini/antigravity")).unwrap();

    // 1. Run default `nxa setup` (both MCP + Skill, no hooks)
    let setup = Command::new(nxa_bin())
        .arg("setup")
        .env("HOME", &tmp)
        .output()
        .unwrap();
    assert!(
        setup.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let setup_out = String::from_utf8_lossy(&setup.stdout);
    assert!(setup_out.contains("Ready immediately: CLI + Skill work right now"));

    // Verify Claude Code MCP merged cleanly & existing keys preserved
    let claude_json: Value =
        serde_json::from_str(&fs::read_to_string(tmp.join(".claude.json")).unwrap()).unwrap();
    assert_eq!(claude_json["theme"], "dark");
    assert_eq!(
        claude_json["mcpServers"]["other"]["command"],
        "/usr/bin/other"
    );
    let nxa_cmd = claude_json["mcpServers"]["nxa"]["command"]
        .as_str()
        .unwrap();
    assert!(
        Path::new(nxa_cmd).is_absolute(),
        "expected abs path, got {nxa_cmd}"
    );
    assert_eq!(claude_json["mcpServers"]["nxa"]["type"], "stdio");
    assert!(tmp.join(".claude/skills/nxa/SKILL.md").exists());

    // Default setup must NOT install hooks
    let claude_settings = fs::read_to_string(tmp.join(".claude/settings.json")).unwrap();
    assert!(!claude_settings.contains("PreToolUse"));

    // Verify Codex TOML preserved comments & [mcp_servers.other]
    let codex_toml = fs::read_to_string(tmp.join(".codex/config.toml")).unwrap();
    assert!(codex_toml.contains("# User Codex config"));
    assert!(codex_toml.contains("[mcp_servers.other]"));
    assert!(codex_toml.contains("[mcp_servers.nxa]"));
    assert!(tmp.join(".codex/skills/nxa/SKILL.md").exists());

    // Verify Cursor, Windsurf, Antigravity, Gemini, Universal Skills
    let cursor_json: Value =
        serde_json::from_str(&fs::read_to_string(tmp.join(".cursor/mcp.json")).unwrap()).unwrap();
    assert_eq!(cursor_json["mcpServers"]["existing"]["command"], "foo");
    assert!(cursor_json["mcpServers"]["nxa"]["command"].is_string());
    assert!(tmp.join(".cursor/skills/nxa/SKILL.md").exists());
    assert!(tmp.join(".codeium/windsurf/mcp_config.json").exists());
    assert!(tmp.join(".gemini/antigravity/mcp_config.json").exists());
    assert!(tmp.join(".gemini/settings.json").exists());
    assert!(tmp.join(".agents/skills/nxa/SKILL.md").exists());

    // 2. Run `nxa setup --with-hooks`
    let hooks = Command::new(nxa_bin())
        .args(["setup", "--client", "claude", "--with-hooks"])
        .env("HOME", &tmp)
        .output()
        .unwrap();
    assert!(hooks.status.success());
    let claude_settings_after = fs::read_to_string(tmp.join(".claude/settings.json")).unwrap();
    assert!(claude_settings_after.contains("PreToolUse"));
    assert!(claude_settings_after.contains("Bash(git status)"));

    // 3. Run `nxa doctor --verify-handshake` and `--json`
    let doc = Command::new(nxa_bin())
        .args(["doctor", "--verify-handshake"])
        .env("HOME", &tmp)
        .output()
        .unwrap();
    assert!(
        doc.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc.stderr)
    );
    let doc_out = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_out.contains("MCP live stdio handshake"));
    assert!(doc_out.contains("instructions=true"));
    assert!(doc_out.contains("tools=4"));
    assert!(doc_out.contains("nxa://skill/SKILL.md=true"));

    let doc_json = Command::new(nxa_bin())
        .args(["doctor", "--verify-handshake", "--json"])
        .env("HOME", &tmp)
        .output()
        .unwrap();
    assert!(doc_json.status.success());
    let parsed: Value = serde_json::from_slice(&doc_json.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["handshake"]["ok"], true);
    assert!(parsed["clients"].as_array().unwrap().len() >= 6);

    // 4. Run `nxa setup --uninstall` and verify zero clobbering
    let uninst = Command::new(nxa_bin())
        .args(["setup", "--uninstall"])
        .env("HOME", &tmp)
        .output()
        .unwrap();
    assert!(uninst.status.success());

    let claude_after: Value =
        serde_json::from_str(&fs::read_to_string(tmp.join(".claude.json")).unwrap()).unwrap();
    assert!(claude_after["mcpServers"].get("nxa").is_none());
    assert_eq!(
        claude_after["mcpServers"]["other"]["command"],
        "/usr/bin/other"
    );
    assert_eq!(claude_after["theme"], "dark");
    assert!(!tmp.join(".claude/skills/nxa/SKILL.md").exists());

    let codex_after = fs::read_to_string(tmp.join(".codex/config.toml")).unwrap();
    assert!(!codex_after.contains("[mcp_servers.nxa]"));
    assert!(codex_after.contains("[mcp_servers.other]"));
    assert!(codex_after.contains("# User Codex config"));

    let settings_after = fs::read_to_string(tmp.join(".claude/settings.json")).unwrap();
    assert!(!settings_after.contains("nxa"));
    assert!(settings_after.contains("Bash(git status)"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v14_setup_skill_only_mcp_only_and_project_modes() {
    let tmp = std::env::temp_dir().join(format!("nxa_v14_modes_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join(".claude")).unwrap();

    // --skill only writes SKILL.md, no .claude.json
    let skill_only = Command::new(nxa_bin())
        .args(["setup", "--skill"])
        .env("HOME", &tmp)
        .output()
        .unwrap();
    assert!(skill_only.status.success());
    assert!(tmp.join(".claude/skills/nxa/SKILL.md").exists());
    assert!(tmp.join(".agents/skills/nxa/SKILL.md").exists());
    assert!(!tmp.join(".claude.json").exists());

    // --project writes .mcp.json and .agents/skills/nxa/SKILL.md in cwd
    let proj = tmp.join("my_repo");
    fs::create_dir_all(&proj).unwrap();
    let proj_out = Command::new(nxa_bin())
        .args(["setup", "--project"])
        .current_dir(&proj)
        .env("HOME", &tmp)
        .output()
        .unwrap();
    assert!(proj_out.status.success());
    assert!(proj.join(".mcp.json").exists());
    assert!(proj.join(".agents/skills/nxa/SKILL.md").exists());

    let _ = fs::remove_dir_all(&tmp);
}
