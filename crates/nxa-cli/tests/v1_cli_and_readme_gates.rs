//! CLI v1.0.0 integration tests + 23-language README link/symmetry gate + website/plugin gates.

use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs;
use std::io::Write;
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

fn sample_har_bytes() -> Vec<u8> {
    br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-09T12:00:00.000Z","time":42.0,"request":{"method":"POST","url":"https://api.example.test/v1/chat","headers":[{"name":"Authorization","value":"Bearer sk_cli_secret_99887766"}]},"response":{"status":200,"statusText":"OK","headers":[{"name":"Content-Type","value":"text/event-stream"}],"content":{"size":60,"text":"event: error\ndata: {\"error\":\"overloaded\"}\n\n"}},"timings":{"wait":42}}]}}"#.to_vec()
}

#[test]
fn cli_version_is_1_0_0() {
    let out = Command::new(nxa_bin()).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn cli_doctor_passes() {
    let out = Command::new(nxa_bin()).arg("doctor").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[OK] Core parser"));
    assert!(stdout.contains("[OK] Zero-Leak Vault"));
    assert!(stdout.contains("[OK] MCP stdio"));
}

#[test]
fn cli_spec_gbnf_includes_v1_stages() {
    let out = Command::new(nxa_bin())
        .args(["spec", "--gbnf"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("group_by("));
    assert!(s.contains("curl("));
}

#[test]
fn cli_sanitize_exports_zero_leak_har() {
    let tmp = std::env::temp_dir().join("nxa_test_sanitize_in.har");
    let out_p = std::env::temp_dir().join("nxa_test_sanitize_out.har");
    fs::write(&tmp, sample_har_bytes()).unwrap();
    let out = Command::new(nxa_bin())
        .args([
            "sanitize",
            tmp.to_str().unwrap(),
            "--out",
            out_p.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let clean = fs::read_to_string(&out_p).unwrap();
    assert!(!clean.contains("sk_cli_secret_99887766"));
    assert!(clean.contains("<BEARER#1"));
    let _ = fs::remove_file(&tmp);
    let _ = fs::remove_file(&out_p);
}

#[test]
fn cli_curl_exports_env_placeholder() {
    let tmp = std::env::temp_dir().join("nxa_test_curl_in.har");
    fs::write(&tmp, sample_har_bytes()).unwrap();
    let out = Command::new(nxa_bin())
        .args(["curl", "1", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("curl -i -X POST"));
    assert!(s.contains("$NXA_BEARER_1"));
    assert!(!s.contains("sk_cli_secret_99887766"));
    let _ = fs::remove_file(&tmp);
}

#[test]
fn cli_critique_transparent_gzip_har() {
    let tmp = std::env::temp_dir().join("nxa_test_critique.har.gz");
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&sample_har_bytes()).unwrap();
    fs::write(&tmp, enc.finish().unwrap()).unwrap();
    let out = Command::new(nxa_bin())
        .args(["critique", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("SSE_STREAM_MID_FLIGHT_FAULT"));
    assert!(!s.contains("sk_cli_secret_99887766"));
    let _ = fs::remove_file(&tmp);
}

#[test]
fn cli_critique_jsonl_file() {
    let tmp = std::env::temp_dir().join("nxa_test_critique.jsonl");
    let line = r#"{"method":"POST","url":"http://dev.test/login","status":200,"res_headers":{"Set-Cookie":"sid=secret_jsonl_99; Secure"}}"#;
    fs::write(&tmp, line).unwrap();
    let out = Command::new(nxa_bin())
        .args(["critique", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("COOKIE_POLICY_REJECTION"));
    assert!(!s.contains("secret_jsonl_99"));
    let _ = fs::remove_file(&tmp);
}

#[test]
fn cli_setup_dry_run_claude() {
    let out = Command::new(nxa_bin())
        .args(["setup", "--client", "claude", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("Claude Code"));
    assert!(s.contains("mcpServers"));
}

#[test]
fn cli_setup_dry_run_cursor() {
    let out = Command::new(nxa_bin())
        .args(["setup", "--client", "cursor", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Cursor"));
}

#[test]
fn cli_setup_dry_run_codex() {
    let out = Command::new(nxa_bin())
        .args(["setup", "--client", "codex", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Codex CLI"));
}

#[test]
fn cli_setup_dry_run_windsurf() {
    let out = Command::new(nxa_bin())
        .args(["setup", "--client", "windsurf", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Windsurf"));
}

#[test]
fn cli_setup_dry_run_vscode() {
    let out = Command::new(nxa_bin())
        .args(["setup", "--client", "vscode", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("VS Code"));
}

#[test]
fn mcp_strictly_4_tools_and_under_650_schema_tokens() {
    let schemas = nxa_mcp::tool_schemas();
    assert_eq!(schemas.as_array().unwrap().len(), 4);
    let approx_tokens = serde_json::to_string(&schemas).unwrap().len() / 4;
    assert!(
        approx_tokens < 650,
        "MCP schema tokens {approx_tokens} exceeded 650"
    );
}

#[test]
fn gate_all_23_readmes_exist_and_have_symmetric_switchers() {
    let root = repo_root();
    let files = [
        "README.md",
        "docs/readme/README_zh.md",
        "docs/readme/README_zh-TW.md",
        "docs/readme/README_ja.md",
        "docs/readme/README_ko.md",
        "docs/readme/README_tr.md",
        "docs/readme/README_ru.md",
        "docs/readme/README_vi.md",
        "docs/readme/README_th.md",
        "docs/readme/README_de.md",
        "docs/readme/README_es.md",
        "docs/readme/README_fr.md",
        "docs/readme/README_uk.md",
        "docs/readme/README_pl.md",
        "docs/readme/README_pt-BR.md",
        "docs/readme/README_ar.md",
        "docs/readme/README_fa.md",
        "docs/readme/README_id.md",
        "docs/readme/README_it.md",
        "docs/readme/README_el.md",
        "docs/readme/README_ml.md",
        "docs/readme/README_ur-Latn.md",
        "docs/readme/README_ro.md",
    ];
    assert_eq!(files.len(), 23);

    for rel in files {
        let full = root.join(rel);
        assert!(full.exists(), "Missing README: {rel}");
        let content = fs::read_to_string(&full).unwrap();
        assert!(
            !content.contains("v0.1.0"),
            "Stale v0.1.0 version found in {rel}"
        );
        assert!(
            content.contains("https://qybaihe.github.io/nxa/"),
            "Missing live website link in {rel}"
        );
        // Verify switcher bar has all 23 languages (22 separators)
        let switcher_line = content
            .lines()
            .find(|l| l.contains("简体中文") && l.contains("Română"))
            .unwrap_or_else(|| panic!("Missing 23-language switcher in {rel}"));
        assert_eq!(
            switcher_line.matches(" · ").count(),
            22,
            "Expected 22 separators in switcher of {rel}"
        );
    }
}

#[test]
fn gate_all_23_readmes_relative_links_and_images_resolve() {
    let root = repo_root();
    let mut paths = vec![root.join("README.md")];
    for entry in fs::read_dir(root.join("docs/readme")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("md") {
            paths.push(p);
        }
    }
    assert_eq!(paths.len(), 23);

    for md_path in paths {
        let dir = md_path.parent().unwrap();
        let text = fs::read_to_string(&md_path).unwrap();
        // Check markdown links ](target)
        let mut rest = text.as_str();
        while let Some(idx) = rest.find("](") {
            rest = &rest[idx + 2..];
            if let Some(end) = rest.find(')') {
                let target = &rest[..end];
                if !target.starts_with("http://")
                    && !target.starts_with("https://")
                    && !target.starts_with('#')
                {
                    let file_part = target.split('#').next().unwrap_or("");
                    if !file_part.is_empty() {
                        let resolved = dir.join(file_part);
                        assert!(
                            resolved.exists(),
                            "Broken relative link '{}' in {}",
                            target,
                            md_path.display()
                        );
                    }
                }
            }
        }
        // Check <img src="...">
        let mut r2 = text.as_str();
        while let Some(idx) = r2.find("src=\"") {
            r2 = &r2[idx + 5..];
            if let Some(end) = r2.find('"') {
                let src = &r2[..end];
                if !src.starts_with("http://") && !src.starts_with("https://") {
                    let resolved = dir.join(src);
                    assert!(
                        resolved.exists(),
                        "Broken image src '{}' in {}",
                        src,
                        md_path.display()
                    );
                }
            }
        }
    }
}

#[test]
fn gate_rtl_readmes_have_rtl_and_ltr_wrappers() {
    let root = repo_root();
    for f in ["docs/readme/README_ar.md", "docs/readme/README_fa.md"] {
        let content = fs::read_to_string(root.join(f)).unwrap();
        assert!(content.contains("dir=\"rtl\""), "Missing dir=rtl in {f}");
        assert!(content.contains("dir=\"ltr\""), "Missing dir=ltr in {f}");
    }
}

#[test]
fn gate_website_and_pages_workflow_exist() {
    let root = repo_root();
    let html = fs::read_to_string(root.join("website/index.html")).unwrap();
    assert!(html.contains("nxa_wasm.wasm"));
    assert!(root.join("website/logo.png").exists());
    assert!(root.join(".github/workflows/pages.yml").exists());
}

#[test]
fn gate_plugin_manifests_are_valid_v1_json() {
    let root = repo_root();
    for rel in [
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".codex-plugin/plugin.json",
        ".mcp.json",
        "package.json",
    ] {
        let raw = fs::read_to_string(root.join(rel)).unwrap();
        let val: serde_json::Value =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("Invalid JSON in {rel}: {e}"));
        if rel != ".mcp.json" && rel != ".claude-plugin/marketplace.json" {
            assert_eq!(
                val["version"].as_str(),
                Some("1.1.0"),
                "Expected 1.1.0 in {rel}"
            );
        }
    }
    assert!(root.join(".agents/skills/nxa/SKILL.md").exists());
}
