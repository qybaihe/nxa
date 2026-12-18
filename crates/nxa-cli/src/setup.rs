use crate::skills::CORE_SKILL;
use nxa_core::{critique, format_critique, parse_capture, CritiqueFocus};
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetupMode {
    Both,
    SkillOnly,
    McpOnly,
}

impl SetupMode {
    fn wants_mcp(self) -> bool {
        matches!(self, SetupMode::Both | SetupMode::McpOnly)
    }
    fn wants_skill(self) -> bool {
        matches!(self, SetupMode::Both | SetupMode::SkillOnly)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ClientKind {
    Claude,
    Codex,
    Cursor,
    Windsurf,
    Antigravity,
    Gemini,
    Vscode,
    Agents,
}

impl ClientKind {
    fn label(self) -> &'static str {
        match self {
            ClientKind::Claude => "Claude Code",
            ClientKind::Codex => "Codex CLI",
            ClientKind::Cursor => "Cursor",
            ClientKind::Windsurf => "Windsurf",
            ClientKind::Antigravity => "Antigravity",
            ClientKind::Gemini => "Gemini CLI",
            ClientKind::Vscode => "VS Code",
            ClientKind::Agents => "Universal Agent Skills",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(ClientKind::Claude),
            "codex" | "codex-cli" => Some(ClientKind::Codex),
            "cursor" => Some(ClientKind::Cursor),
            "windsurf" => Some(ClientKind::Windsurf),
            "antigravity" | "agy" => Some(ClientKind::Antigravity),
            "gemini" | "gemini-cli" => Some(ClientKind::Gemini),
            "vscode" | "vs-code" => Some(ClientKind::Vscode),
            "agents" | "universal" => Some(ClientKind::Agents),
            _ => None,
        }
    }
}

fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn resolved_nxa_exe() -> String {
    env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "nxa".to_string())
}

fn detect_installed_clients(home: &Path) -> Vec<ClientKind> {
    let mut clients = Vec::new();
    if home.join(".claude").exists() || home.join(".claude.json").exists() {
        clients.push(ClientKind::Claude);
    }
    if home.join(".codex").exists() {
        clients.push(ClientKind::Codex);
    }
    if home.join(".cursor").exists() {
        clients.push(ClientKind::Cursor);
    }
    if home.join(".codeium").join("windsurf").exists() {
        clients.push(ClientKind::Windsurf);
    }
    if home.join(".gemini").join("antigravity").exists() {
        clients.push(ClientKind::Antigravity);
    }
    if home.join(".gemini").exists() {
        clients.push(ClientKind::Gemini);
    }
    clients.push(ClientKind::Agents);
    clients
}

fn mcp_entry_json(bin_path: &str, include_type: bool) -> Value {
    if include_type {
        json!({
            "type": "stdio",
            "command": bin_path,
            "args": ["mcp"]
        })
    } else {
        json!({
            "command": bin_path,
            "args": ["mcp"]
        })
    }
}

fn read_json_object(path: &Path) -> Result<Value, String> {
    if !path.exists() {
        return Ok(json!({}));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(json!({}));
    }
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
    if !val.is_object() {
        return Err(format!("{} is not a JSON object", path.display()));
    }
    Ok(val)
}

fn write_json_file(path: &Path, doc: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let mut text = serde_json::to_string_pretty(doc)
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    text.push('\n');
    fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))
}

fn merge_json_mcp(
    path: &Path,
    top_key: &str,
    entry: Value,
    dry_run: bool,
) -> Result<String, String> {
    let mut doc = read_json_object(path)?;
    if !doc.get(top_key).map(|v| v.is_object()).unwrap_or(false) {
        doc[top_key] = json!({});
    }
    doc[top_key]["nxa"] = entry.clone();
    if dry_run {
        let preview = json!({ top_key: { "nxa": entry } });
        return Ok(serde_json::to_string_pretty(&preview).unwrap_or_default());
    }
    write_json_file(path, &doc)?;
    Ok(format!("merged {top_key}.nxa"))
}

fn remove_json_mcp(path: &Path, top_key: &str, dry_run: bool) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    let mut doc = read_json_object(path)?;
    let removed = doc
        .get_mut(top_key)
        .and_then(|v| v.as_object_mut())
        .and_then(|obj| obj.remove("nxa"))
        .is_some();
    if removed && !dry_run {
        write_json_file(path, &doc)?;
    }
    Ok(removed)
}

fn toml_escape_basic(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Idempotently insert or update `[mcp_servers.nxa]` in a TOML file without
/// disturbing any other sections, keys, or comments.
pub fn upsert_codex_toml(existing: &str, bin_path: &str) -> String {
    let escaped = toml_escape_basic(bin_path);
    let block = format!("[mcp_servers.nxa]\ncommand = \"{escaped}\"\nargs = [\"mcp\"]\n");
    let stripped = remove_codex_toml_section(existing);
    if stripped.trim().is_empty() {
        block
    } else if stripped.ends_with("\n\n") {
        format!("{stripped}{block}")
    } else if stripped.ends_with('\n') {
        format!("{stripped}\n{block}")
    } else {
        format!("{stripped}\n\n{block}")
    }
}

/// Remove only `[mcp_servers.nxa]` (and its key-value lines) from a TOML file,
/// preserving all other sections and comments.
pub fn remove_codex_toml_section(existing: &str) -> String {
    let mut out = Vec::new();
    let mut skipping = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let header = trimmed[1..trimmed.len() - 1].trim();
            if header == "mcp_servers.nxa" || header.starts_with("mcp_servers.nxa.") {
                skipping = true;
                continue;
            } else {
                skipping = false;
            }
        }
        if !skipping {
            out.push(line);
        }
    }
    while out.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        out.pop();
    }
    if out.is_empty() {
        String::new()
    } else {
        format!("{}\n", out.join("\n"))
    }
}

fn merge_codex_toml(path: &Path, bin_path: &str, dry_run: bool) -> Result<String, String> {
    let existing = if path.exists() {
        fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?
    } else {
        String::new()
    };
    let updated = upsert_codex_toml(&existing, bin_path);
    if dry_run {
        let escaped = toml_escape_basic(bin_path);
        return Ok(format!(
            "[mcp_servers.nxa]\ncommand = \"{escaped}\"\nargs = [\"mcp\"]"
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    fs::write(path, updated).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok("merged [mcp_servers.nxa]".to_string())
}

fn remove_codex_toml(path: &Path, dry_run: bool) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    let existing = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let updated = remove_codex_toml_section(&existing);
    if updated == existing || (updated.trim() == existing.trim()) {
        return Ok(false);
    }
    if !dry_run {
        fs::write(path, updated).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(true)
}

fn write_skill_file(path: &Path, dry_run: bool) -> Result<(), String> {
    if dry_run {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    fs::write(path, CORE_SKILL).map_err(|e| format!("write {}: {e}", path.display()))
}

fn remove_skill_file(path: &Path, dry_run: bool) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    if !dry_run {
        fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display()))?;
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
    Ok(true)
}

fn is_nxa_hook_entry(entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter().any(|h| {
                h.get("command")
                    .and_then(|c| c.as_str())
                    .map(|cmd| cmd.contains("nxa") && cmd.contains("hook"))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

fn merge_claude_hook(path: &Path, bin_path: &str, dry_run: bool) -> Result<String, String> {
    let hook_cmd = format!("{bin_path} hook");
    let hook_entry = json!({
        "matcher": "Read|View|Bash",
        "hooks": [{
            "type": "command",
            "command": hook_cmd
        }]
    });
    if dry_run {
        let preview = json!({ "hooks": { "PreToolUse": [hook_entry] } });
        return Ok(serde_json::to_string_pretty(&preview).unwrap_or_default());
    }
    let mut doc = read_json_object(path)?;
    if !doc.get("hooks").map(|v| v.is_object()).unwrap_or(false) {
        doc["hooks"] = json!({});
    }
    if !doc["hooks"]
        .get("PreToolUse")
        .map(|v| v.is_array())
        .unwrap_or(false)
    {
        doc["hooks"]["PreToolUse"] = json!([]);
    }
    let arr = doc["hooks"]["PreToolUse"].as_array_mut().unwrap();
    arr.retain(|e| !is_nxa_hook_entry(e));
    arr.push(hook_entry);
    write_json_file(path, &doc)?;
    Ok("configured PreToolUse hook".to_string())
}

fn remove_claude_hook(path: &Path, dry_run: bool) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    let mut doc = read_json_object(path)?;
    let Some(arr) = doc
        .pointer_mut("/hooks/PreToolUse")
        .and_then(|v| v.as_array_mut())
    else {
        return Ok(false);
    };
    let before = arr.len();
    arr.retain(|e| !is_nxa_hook_entry(e));
    let removed = arr.len() != before;
    if removed && !dry_run {
        write_json_file(path, &doc)?;
    }
    Ok(removed)
}

pub fn cmd_setup(args: &[String]) -> i32 {
    let mut mode = SetupMode::Both;
    let mut explicit_clients: Vec<String> = Vec::new();
    let mut project = false;
    let mut dry_run = false;
    let mut with_hooks = false;
    let mut uninstall = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--client" => {
                i += 1;
                if let Some(c) = args.get(i) {
                    for part in c.split(',') {
                        let p = part.trim().to_ascii_lowercase();
                        if !p.is_empty() {
                            explicit_clients.push(p);
                        }
                    }
                } else {
                    eprintln!("Missing value for --client");
                    return 2;
                }
            }
            "--mode" => {
                i += 1;
                match args.get(i).map(|s| s.to_ascii_lowercase()).as_deref() {
                    Some("both") => mode = SetupMode::Both,
                    Some("skill") | Some("skill-only") => mode = SetupMode::SkillOnly,
                    Some("mcp") | Some("mcp-only") => mode = SetupMode::McpOnly,
                    other => {
                        eprintln!(
                            "Invalid --mode '{}' (expected both|skill|mcp)",
                            other.unwrap_or("")
                        );
                        return 2;
                    }
                }
            }
            "--skill" | "--skill-only" => mode = SetupMode::SkillOnly,
            "--mcp" | "--mcp-only" => mode = SetupMode::McpOnly,
            "--project" => project = true,
            "--dry-run" => dry_run = true,
            "--with-hooks" => with_hooks = true,
            "--uninstall" => uninstall = true,
            "-h" | "--help" => {
                println!(
                    "Usage: nxa setup [--mode both|skill|mcp] [--skill|--mcp] [--client auto|claude|codex|cursor|windsurf|antigravity|gemini|vscode|agents|all] [--project] [--with-hooks] [--dry-run] [--uninstall]"
                );
                return 0;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let bin_path = resolved_nxa_exe();
    let home = home_dir();

    if project {
        return run_project_setup(&bin_path, mode, dry_run, uninstall);
    }

    let clients: Vec<ClientKind> = if explicit_clients.is_empty()
        || explicit_clients.iter().any(|c| c == "auto")
    {
        detect_installed_clients(&home)
    } else if explicit_clients.iter().any(|c| c == "all") {
        vec![
            ClientKind::Claude,
            ClientKind::Codex,
            ClientKind::Cursor,
            ClientKind::Windsurf,
            ClientKind::Antigravity,
            ClientKind::Gemini,
            ClientKind::Agents,
        ]
    } else {
        let mut parsed = Vec::new();
        for c in &explicit_clients {
            match ClientKind::parse(c) {
                Some(kind) => {
                    if !parsed.contains(&kind) {
                        parsed.push(kind);
                    }
                }
                None => {
                    eprintln!(
                        "Unsupported client '{c}' (expected auto|claude|codex|cursor|windsurf|antigravity|gemini|vscode|agents|all)"
                    );
                    return 2;
                }
            }
        }
        parsed
    };

    let mut errors = 0;
    let action_verb = if uninstall {
        if dry_run {
            "Would remove"
        } else {
            "Removed"
        }
    } else if dry_run {
        "Would configure"
    } else {
        "Configured"
    };

    println!(
        "[nxa setup] Binary: {bin_path}{}",
        if dry_run { " (dry-run)" } else { "" }
    );

    for client in clients {
        let label = client.label();
        match client {
            ClientKind::Claude => {
                let mcp_path = home.join(".claude.json");
                let skill_path = home
                    .join(".claude")
                    .join("skills")
                    .join("nxa")
                    .join("SKILL.md");
                let settings_path = home.join(".claude").join("settings.json");

                if uninstall {
                    match remove_json_mcp(&mcp_path, "mcpServers", dry_run) {
                        Ok(true) => {
                            println!("  [OK] {label} MCP: {action_verb} {}", mcp_path.display())
                        }
                        Ok(false) => {}
                        Err(e) => {
                            eprintln!("  [ERR] {label} MCP: {e}");
                            errors += 1;
                        }
                    }
                    match remove_skill_file(&skill_path, dry_run) {
                        Ok(true) => println!(
                            "  [OK] {label} Skill: {action_verb} {}",
                            skill_path.display()
                        ),
                        Ok(false) => {}
                        Err(e) => {
                            eprintln!("  [ERR] {label} Skill: {e}");
                            errors += 1;
                        }
                    }
                    match remove_claude_hook(&settings_path, dry_run) {
                        Ok(true) => println!(
                            "  [OK] {label} Hook: {action_verb} {}",
                            settings_path.display()
                        ),
                        Ok(false) => {}
                        Err(e) => {
                            eprintln!("  [ERR] {label} Hook: {e}");
                            errors += 1;
                        }
                    }
                } else {
                    if mode.wants_mcp() {
                        match merge_json_mcp(
                            &mcp_path,
                            "mcpServers",
                            mcp_entry_json(&bin_path, true),
                            dry_run,
                        ) {
                            Ok(detail) => {
                                println!(
                                    "  [OK] {label} MCP: {action_verb} {}",
                                    mcp_path.display()
                                );
                                if dry_run {
                                    println!("{detail}");
                                }
                            }
                            Err(e) => {
                                eprintln!("  [ERR] {label} MCP: {e}");
                                errors += 1;
                            }
                        }
                    }
                    if mode.wants_skill() {
                        match write_skill_file(&skill_path, dry_run) {
                            Ok(()) => println!(
                                "  [OK] {label} Skill: {action_verb} {}",
                                skill_path.display()
                            ),
                            Err(e) => {
                                eprintln!("  [ERR] {label} Skill: {e}");
                                errors += 1;
                            }
                        }
                    }
                    if with_hooks {
                        match merge_claude_hook(&settings_path, &bin_path, dry_run) {
                            Ok(detail) => {
                                println!(
                                    "  [OK] {label} Hook: {action_verb} {}",
                                    settings_path.display()
                                );
                                if dry_run {
                                    println!("{detail}");
                                }
                            }
                            Err(e) => {
                                eprintln!("  [ERR] {label} Hook: {e}");
                                errors += 1;
                            }
                        }
                    }
                }
            }
            ClientKind::Codex => {
                let mcp_path = home.join(".codex").join("config.toml");
                let skill_path = home
                    .join(".codex")
                    .join("skills")
                    .join("nxa")
                    .join("SKILL.md");
                if uninstall {
                    match remove_codex_toml(&mcp_path, dry_run) {
                        Ok(true) => {
                            println!("  [OK] {label} MCP: {action_verb} {}", mcp_path.display())
                        }
                        Ok(false) => {}
                        Err(e) => {
                            eprintln!("  [ERR] {label} MCP: {e}");
                            errors += 1;
                        }
                    }
                    match remove_skill_file(&skill_path, dry_run) {
                        Ok(true) => println!(
                            "  [OK] {label} Skill: {action_verb} {}",
                            skill_path.display()
                        ),
                        Ok(false) => {}
                        Err(e) => {
                            eprintln!("  [ERR] {label} Skill: {e}");
                            errors += 1;
                        }
                    }
                } else {
                    if mode.wants_mcp() {
                        match merge_codex_toml(&mcp_path, &bin_path, dry_run) {
                            Ok(detail) => {
                                println!(
                                    "  [OK] {label} MCP: {action_verb} {}",
                                    mcp_path.display()
                                );
                                if dry_run {
                                    println!("{detail}");
                                }
                            }
                            Err(e) => {
                                eprintln!("  [ERR] {label} MCP: {e}");
                                errors += 1;
                            }
                        }
                    }
                    if mode.wants_skill() {
                        match write_skill_file(&skill_path, dry_run) {
                            Ok(()) => println!(
                                "  [OK] {label} Skill: {action_verb} {}",
                                skill_path.display()
                            ),
                            Err(e) => {
                                eprintln!("  [ERR] {label} Skill: {e}");
                                errors += 1;
                            }
                        }
                    }
                }
            }
            ClientKind::Cursor => {
                let mcp_path = home.join(".cursor").join("mcp.json");
                let skill_path = home
                    .join(".cursor")
                    .join("skills")
                    .join("nxa")
                    .join("SKILL.md");
                if uninstall {
                    if let Ok(true) = remove_json_mcp(&mcp_path, "mcpServers", dry_run) {
                        println!("  [OK] {label} MCP: {action_verb} {}", mcp_path.display());
                    }
                    if let Ok(true) = remove_skill_file(&skill_path, dry_run) {
                        println!(
                            "  [OK] {label} Skill: {action_verb} {}",
                            skill_path.display()
                        );
                    }
                } else {
                    if mode.wants_mcp() {
                        match merge_json_mcp(
                            &mcp_path,
                            "mcpServers",
                            mcp_entry_json(&bin_path, false),
                            dry_run,
                        ) {
                            Ok(detail) => {
                                println!(
                                    "  [OK] {label} MCP: {action_verb} {}",
                                    mcp_path.display()
                                );
                                if dry_run {
                                    println!("{detail}");
                                }
                            }
                            Err(e) => {
                                eprintln!("  [ERR] {label} MCP: {e}");
                                errors += 1;
                            }
                        }
                    }
                    if mode.wants_skill() {
                        match write_skill_file(&skill_path, dry_run) {
                            Ok(()) => println!(
                                "  [OK] {label} Skill: {action_verb} {}",
                                skill_path.display()
                            ),
                            Err(e) => {
                                eprintln!("  [ERR] {label} Skill: {e}");
                                errors += 1;
                            }
                        }
                    }
                }
            }
            ClientKind::Windsurf => {
                let mcp_path = home
                    .join(".codeium")
                    .join("windsurf")
                    .join("mcp_config.json");
                if uninstall {
                    if let Ok(true) = remove_json_mcp(&mcp_path, "mcpServers", dry_run) {
                        println!("  [OK] {label} MCP: {action_verb} {}", mcp_path.display());
                    }
                } else if mode.wants_mcp() {
                    match merge_json_mcp(
                        &mcp_path,
                        "mcpServers",
                        mcp_entry_json(&bin_path, false),
                        dry_run,
                    ) {
                        Ok(detail) => {
                            println!("  [OK] {label} MCP: {action_verb} {}", mcp_path.display());
                            if dry_run {
                                println!("{detail}");
                            }
                        }
                        Err(e) => {
                            eprintln!("  [ERR] {label} MCP: {e}");
                            errors += 1;
                        }
                    }
                }
            }
            ClientKind::Antigravity => {
                let mcp_path = home
                    .join(".gemini")
                    .join("antigravity")
                    .join("mcp_config.json");
                let skill_path = home
                    .join(".gemini")
                    .join("antigravity")
                    .join("skills")
                    .join("nxa")
                    .join("SKILL.md");
                if uninstall {
                    if let Ok(true) = remove_json_mcp(&mcp_path, "mcpServers", dry_run) {
                        println!("  [OK] {label} MCP: {action_verb} {}", mcp_path.display());
                    }
                    if let Ok(true) = remove_skill_file(&skill_path, dry_run) {
                        println!(
                            "  [OK] {label} Skill: {action_verb} {}",
                            skill_path.display()
                        );
                    }
                } else {
                    if mode.wants_mcp() {
                        match merge_json_mcp(
                            &mcp_path,
                            "mcpServers",
                            mcp_entry_json(&bin_path, false),
                            dry_run,
                        ) {
                            Ok(detail) => {
                                println!(
                                    "  [OK] {label} MCP: {action_verb} {}",
                                    mcp_path.display()
                                );
                                if dry_run {
                                    println!("{detail}");
                                }
                            }
                            Err(e) => {
                                eprintln!("  [ERR] {label} MCP: {e}");
                                errors += 1;
                            }
                        }
                    }
                    if mode.wants_skill() {
                        match write_skill_file(&skill_path, dry_run) {
                            Ok(()) => println!(
                                "  [OK] {label} Skill: {action_verb} {}",
                                skill_path.display()
                            ),
                            Err(e) => {
                                eprintln!("  [ERR] {label} Skill: {e}");
                                errors += 1;
                            }
                        }
                    }
                }
            }
            ClientKind::Gemini => {
                let mcp_path = home.join(".gemini").join("settings.json");
                let skill_path = home
                    .join(".gemini")
                    .join("skills")
                    .join("nxa")
                    .join("SKILL.md");
                if uninstall {
                    if let Ok(true) = remove_json_mcp(&mcp_path, "mcpServers", dry_run) {
                        println!("  [OK] {label} MCP: {action_verb} {}", mcp_path.display());
                    }
                    if let Ok(true) = remove_skill_file(&skill_path, dry_run) {
                        println!(
                            "  [OK] {label} Skill: {action_verb} {}",
                            skill_path.display()
                        );
                    }
                } else {
                    if mode.wants_mcp() {
                        match merge_json_mcp(
                            &mcp_path,
                            "mcpServers",
                            mcp_entry_json(&bin_path, false),
                            dry_run,
                        ) {
                            Ok(detail) => {
                                println!(
                                    "  [OK] {label} MCP: {action_verb} {}",
                                    mcp_path.display()
                                );
                                if dry_run {
                                    println!("{detail}");
                                }
                            }
                            Err(e) => {
                                eprintln!("  [ERR] {label} MCP: {e}");
                                errors += 1;
                            }
                        }
                    }
                    if mode.wants_skill() {
                        match write_skill_file(&skill_path, dry_run) {
                            Ok(()) => println!(
                                "  [OK] {label} Skill: {action_verb} {}",
                                skill_path.display()
                            ),
                            Err(e) => {
                                eprintln!("  [ERR] {label} Skill: {e}");
                                errors += 1;
                            }
                        }
                    }
                }
            }
            ClientKind::Vscode => {
                let mcp_path = PathBuf::from(".vscode").join("mcp.json");
                if uninstall {
                    if let Ok(true) = remove_json_mcp(&mcp_path, "servers", dry_run) {
                        println!("  [OK] {label} MCP: {action_verb} {}", mcp_path.display());
                    }
                } else if mode.wants_mcp() {
                    match merge_json_mcp(
                        &mcp_path,
                        "servers",
                        mcp_entry_json(&bin_path, true),
                        dry_run,
                    ) {
                        Ok(detail) => {
                            println!("  [OK] {label} MCP: {action_verb} {}", mcp_path.display());
                            if dry_run {
                                println!("{detail}");
                            }
                        }
                        Err(e) => {
                            eprintln!("  [ERR] {label} MCP: {e}");
                            errors += 1;
                        }
                    }
                }
            }
            ClientKind::Agents => {
                let skill_path = home
                    .join(".agents")
                    .join("skills")
                    .join("nxa")
                    .join("SKILL.md");
                if uninstall {
                    if let Ok(true) = remove_skill_file(&skill_path, dry_run) {
                        println!("  [OK] {label}: {action_verb} {}", skill_path.display());
                    }
                } else if mode.wants_skill() {
                    match write_skill_file(&skill_path, dry_run) {
                        Ok(()) => {
                            println!("  [OK] {label}: {action_verb} {}", skill_path.display())
                        }
                        Err(e) => {
                            eprintln!("  [ERR] {label}: {e}");
                            errors += 1;
                        }
                    }
                }
            }
        }
    }

    if !uninstall && !dry_run && errors == 0 {
        println!();
        println!("Ready immediately: CLI + Skill work right now in this session.");
        if mode.wants_mcp() {
            println!(
                "MCP tools activate automatically on existing or newly reloaded client sessions."
            );
        }
    }

    if errors == 0 {
        0
    } else {
        1
    }
}

fn run_project_setup(bin_path: &str, mode: SetupMode, dry_run: bool, uninstall: bool) -> i32 {
    let mcp_path = PathBuf::from(".mcp.json");
    let skill_path = PathBuf::from(".agents")
        .join("skills")
        .join("nxa")
        .join("SKILL.md");
    let mut errors = 0;
    let verb = if uninstall {
        if dry_run {
            "Would remove"
        } else {
            "Removed"
        }
    } else if dry_run {
        "Would configure"
    } else {
        "Configured"
    };

    println!("[nxa setup --project] Binary: {bin_path}");
    if uninstall {
        if let Ok(true) = remove_json_mcp(&mcp_path, "mcpServers", dry_run) {
            println!("  [OK] Project MCP: {verb} {}", mcp_path.display());
        }
        if let Ok(true) = remove_skill_file(&skill_path, dry_run) {
            println!("  [OK] Project Skill: {verb} {}", skill_path.display());
        }
    } else {
        if mode.wants_mcp() {
            match merge_json_mcp(
                &mcp_path,
                "mcpServers",
                mcp_entry_json(bin_path, true),
                dry_run,
            ) {
                Ok(detail) => {
                    println!("  [OK] Project MCP: {verb} {}", mcp_path.display());
                    if dry_run {
                        println!("{detail}");
                    }
                }
                Err(e) => {
                    eprintln!("  [ERR] Project MCP: {e}");
                    errors += 1;
                }
            }
        }
        if mode.wants_skill() {
            match write_skill_file(&skill_path, dry_run) {
                Ok(()) => println!("  [OK] Project Skill: {verb} {}", skill_path.display()),
                Err(e) => {
                    eprintln!("  [ERR] Project Skill: {e}");
                    errors += 1;
                }
            }
        }
    }
    if errors == 0 {
        0
    } else {
        1
    }
}

struct HandshakeResult {
    ok: bool,
    tool_count: usize,
    has_instructions: bool,
    has_skill_resource: bool,
    error: Option<String>,
}

fn verify_stdio_handshake() -> HandshakeResult {
    let exe = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            return HandshakeResult {
                ok: false,
                tool_count: 0,
                has_instructions: false,
                has_skill_resource: false,
                error: Some(format!("current_exe: {e}")),
            };
        }
    };

    let mut child = match Command::new(&exe)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return HandshakeResult {
                ok: false,
                tool_count: 0,
                has_instructions: false,
                has_skill_resource: false,
                error: Some(format!("spawn mcp: {e}")),
            };
        }
    };

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"nxa-doctor","version":env!("CARGO_PKG_VERSION")}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"resources/list"}),
        json!({"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"nxa://skill/SKILL.md"}}),
    ];

    for r in &reqs {
        if let Err(e) = writeln!(stdin, "{r}") {
            let _ = child.kill();
            return HandshakeResult {
                ok: false,
                tool_count: 0,
                has_instructions: false,
                has_skill_resource: false,
                error: Some(format!("write stdin: {e}")),
            };
        }
    }
    let _ = stdin.flush();
    drop(stdin);

    let mut responses: Vec<Value> = Vec::new();
    for line in (&mut reader).lines().map_while(Result::ok) {
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            responses.push(v);
        }
    }
    let _ = child.wait();

    let init_resp = responses.iter().find(|r| r.get("id") == Some(&json!(1)));
    let tools_resp = responses.iter().find(|r| r.get("id") == Some(&json!(2)));
    let res_list_resp = responses.iter().find(|r| r.get("id") == Some(&json!(3)));
    let res_read_resp = responses.iter().find(|r| r.get("id") == Some(&json!(4)));

    let has_instructions = init_resp
        .and_then(|r| r.pointer("/result/instructions"))
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let tool_count = tools_resp
        .and_then(|r| r.pointer("/result/tools"))
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let listed_skill = res_list_resp
        .and_then(|r| r.pointer("/result/resources"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter().any(|item| {
                item.get("uri").and_then(|u| u.as_str()) == Some("nxa://skill/SKILL.md")
            })
        })
        .unwrap_or(false);
    let read_skill = res_read_resp
        .and_then(|r| r.pointer("/result/contents/0/text"))
        .and_then(|v| v.as_str())
        .map(|s| s.contains("# nxa"))
        .unwrap_or(false);

    let has_skill_resource = listed_skill && read_skill;
    let ok = has_instructions && tool_count == 4 && has_skill_resource;

    HandshakeResult {
        ok,
        tool_count,
        has_instructions,
        has_skill_resource,
        error: if ok {
            None
        } else {
            Some("MCP stdio handshake incomplete".to_string())
        },
    }
}

fn audit_client_registrations(home: &Path) -> Vec<Value> {
    let mut audits = Vec::new();
    let json_checks: [(&str, PathBuf, &str); 5] = [
        ("Claude Code", home.join(".claude.json"), "mcpServers"),
        (
            "Cursor",
            home.join(".cursor").join("mcp.json"),
            "mcpServers",
        ),
        (
            "Windsurf",
            home.join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            "mcpServers",
        ),
        (
            "Antigravity",
            home.join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
            "mcpServers",
        ),
        (
            "Gemini CLI",
            home.join(".gemini").join("settings.json"),
            "mcpServers",
        ),
    ];

    for (name, path, top_key) in json_checks {
        if let Ok(doc) = read_json_object(&path) {
            if let Some(cmd) = doc
                .get(top_key)
                .and_then(|m| m.get("nxa"))
                .and_then(|e| e.get("command"))
                .and_then(|c| c.as_str())
            {
                let bin_exists = cmd == "nxa" || Path::new(cmd).exists();
                audits.push(json!({
                    "client": name,
                    "kind": "mcp",
                    "path": path.display().to_string(),
                    "command": cmd,
                    "ok": bin_exists
                }));
            }
        }
    }

    let codex_toml = home.join(".codex").join("config.toml");
    if let Ok(raw) = fs::read_to_string(&codex_toml) {
        if raw.contains("[mcp_servers.nxa]") {
            let cmd = raw
                .split("[mcp_servers.nxa]")
                .nth(1)
                .and_then(|sec| sec.lines().find(|l| l.trim().starts_with("command")))
                .and_then(|l| l.split('=').nth(1))
                .map(|s| s.trim().trim_matches('"').to_string())
                .unwrap_or_default();
            let bin_exists = cmd == "nxa" || (!cmd.is_empty() && Path::new(&cmd).exists());
            audits.push(json!({
                "client": "Codex CLI",
                "kind": "mcp",
                "path": codex_toml.display().to_string(),
                "command": cmd,
                "ok": bin_exists
            }));
        }
    }

    let skill_checks: [(&str, PathBuf); 6] = [
        (
            "Universal Agent Skills",
            home.join(".agents")
                .join("skills")
                .join("nxa")
                .join("SKILL.md"),
        ),
        (
            "Claude Code",
            home.join(".claude")
                .join("skills")
                .join("nxa")
                .join("SKILL.md"),
        ),
        (
            "Codex CLI",
            home.join(".codex")
                .join("skills")
                .join("nxa")
                .join("SKILL.md"),
        ),
        (
            "Cursor",
            home.join(".cursor")
                .join("skills")
                .join("nxa")
                .join("SKILL.md"),
        ),
        (
            "Antigravity",
            home.join(".gemini")
                .join("antigravity")
                .join("skills")
                .join("nxa")
                .join("SKILL.md"),
        ),
        (
            "Gemini CLI",
            home.join(".gemini")
                .join("skills")
                .join("nxa")
                .join("SKILL.md"),
        ),
    ];
    for (name, path) in skill_checks {
        if path.exists() {
            audits.push(json!({
                "client": name,
                "kind": "skill",
                "path": path.display().to_string(),
                "ok": true
            }));
        }
    }

    audits
}

pub fn cmd_doctor(args: &[String]) -> i32 {
    let mut verify_handshake = false;
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--verify-handshake" => verify_handshake = true,
            "--json" => as_json = true,
            "-h" | "--help" => {
                println!("Usage: nxa doctor [--verify-handshake] [--json]");
                return 0;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
    }

    let version = env!("CARGO_PKG_VERSION");
    let sample_har = br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-09T12:00:00.000Z","time":12.0,"request":{"method":"GET","url":"https://api.example.test/health","headers":[{"name":"Authorization","value":"Bearer sk_doctor_self_test_secret_123456"}],"bodySize":0},"response":{"status":200,"statusText":"OK","headers":[],"content":{"size":11,"text":"{\"ok\":true}"},"bodySize":11},"timings":{"wait":12}}]}}"#;

    let cap = match parse_capture(sample_har) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("FAIL: core parser self-test: {e}");
            return 1;
        }
    };
    let report = critique(&cap, CritiqueFocus::All);
    let text = format_critique(&report);
    let vault_ok =
        !text.contains("sk_doctor_self_test_secret_123456") && report.vault.total_redacted() >= 1;

    let mcp_init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    });
    let mcp_resp = nxa_mcp::handle_request(&mcp_init);
    let tool_count = mcp_resp
        .as_ref()
        .and_then(|r| r.pointer("/result/tools"))
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let schema_bytes = serde_json::to_string(&nxa_mcp::tool_schemas())
        .map(|s| s.len())
        .unwrap_or(0);

    let handshake = if verify_handshake || as_json {
        Some(verify_stdio_handshake())
    } else {
        None
    };
    let home = home_dir();
    let client_audits = if verify_handshake || as_json {
        audit_client_registrations(&home)
    } else {
        Vec::new()
    };

    let handshake_ok = handshake.as_ref().map(|h| h.ok).unwrap_or(true);
    let all_ok = vault_ok && tool_count == 4 && handshake_ok;

    if as_json {
        let out = json!({
            "version": version,
            "ok": all_ok,
            "core_parser": { "ok": true, "flows": report.total_flows },
            "vault": { "ok": vault_ok, "redacted": report.vault.total_redacted() },
            "mcp_schema": { "ok": tool_count == 4, "tools": tool_count, "approx_tokens": schema_bytes / 4 },
            "handshake": handshake.as_ref().map(|h| json!({
                "ok": h.ok,
                "tools": h.tool_count,
                "instructions": h.has_instructions,
                "skill_resource": h.has_skill_resource,
                "error": h.error
            })),
            "clients": client_audits
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return if all_ok { 0 } else { 1 };
    }

    println!("nxa doctor v{version}");
    println!(
        "  [OK] Core parser & critique self-test ({} flow, 0 anomalies)",
        report.total_flows
    );
    println!(
        "  [{}] Zero-Leak Vault self-test ({} secret redacted, 0 raw survivors)",
        if vault_ok { "OK" } else { "FAIL" },
        report.vault.total_redacted()
    );
    println!(
        "  [{}] MCP stdio JSON-RPC self-test ({} tools, ~{} schema tokens)",
        if tool_count == 4 { "OK" } else { "FAIL" },
        tool_count,
        schema_bytes / 4
    );

    if let Some(h) = handshake {
        println!(
            "  [{}] MCP live stdio handshake (initialize + instructions={}, tools={}, nxa://skill/SKILL.md={})",
            if h.ok { "OK" } else { "FAIL" },
            h.has_instructions,
            h.tool_count,
            h.has_skill_resource
        );
        if !client_audits.is_empty() {
            println!("  Registered clients:");
            for item in &client_audits {
                let ok = item.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                let client = item.get("client").and_then(|v| v.as_str()).unwrap_or("");
                let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let path = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
                println!(
                    "    [{}] {} ({}) -> {}",
                    if ok { "OK" } else { "WARN" },
                    client,
                    kind,
                    path
                );
            }
        }
        println!("  Ready: CLI + Skill work immediately in this session; MCP tools activate on existing or reloaded client sessions.");
    }

    if all_ok {
        0
    } else {
        1
    }
}
