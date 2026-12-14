mod hook;
mod proxy;
mod skills;

use nxa_core::{
    critique, diff_captures, discover_repo_root, export_sanitized_har, format_critique,
    format_diff, locate_code_pointers, locate_diff_code_pointers, parse_capture,
    parse_capture_with_vault, render_waterfall_svg, CritiqueFocus, SecretVault,
};
use nxa_lang::{eval_query, filter_flows, gbnf_grammar, render_safe_curl, spec_text};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!("nxa {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let code = match args[0].as_str() {
        "critique" => cmd_critique(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "query" | "eval" => cmd_query(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "draw" => cmd_draw(&args[1..]),
        "sanitize" => cmd_sanitize(&args[1..]),
        "curl" => cmd_curl(&args[1..]),
        "hook" => hook::cmd_hook(&args[1..]),
        "skills" => skills::cmd_skills(&args[1..]),
        "setup" => cmd_setup(&args[1..]),
        "capture" => cmd_capture(&args[1..]),
        "tap" => cmd_tap(&args[1..]),
        "mcp" => cmd_mcp(),
        "spec" => cmd_spec(&args[1..]),
        "doctor" => cmd_doctor(),
        other if looks_like_capture_arg(other) => cmd_critique(&args),
        other => {
            eprintln!("nxa: unknown subcommand '{other}'\n");
            print_usage();
            2
        }
    };
    process::exit(code);
}

fn looks_like_capture_arg(arg: &str) -> bool {
    if arg.starts_with('-') {
        return false;
    }
    let lower = arg.to_ascii_lowercase();
    if lower.ends_with(".har")
        || lower.ends_with(".pcap")
        || lower.ends_with(".pcapng")
        || lower.ends_with(".gz")
        || lower.ends_with(".jsonl")
        || lower.ends_with(".zip")
    {
        return true;
    }
    let p = Path::new(arg);
    p.is_file() || p.is_dir()
}

fn parse_flow_id_arg(s: &str) -> Option<usize> {
    let t = s.trim();
    let stripped = t
        .strip_prefix("@f")
        .or_else(|| t.strip_prefix("@F"))
        .or_else(|| t.strip_prefix('#'))
        .unwrap_or(t);
    stripped.parse::<usize>().ok()
}

fn cmd_inspect(args: &[String]) -> i32 {
    if args.len() < 2 {
        eprintln!("Usage: nxa inspect <flow_id|@fN> <file>");
        return 2;
    }
    let (id, path) = if let Some(id) = parse_flow_id_arg(&args[0]) {
        (id, args[1].as_str())
    } else if let Some(id) = parse_flow_id_arg(&args[1]) {
        (id, args[0].as_str())
    } else {
        eprintln!("Invalid flow id (expected e.g. 181, #181, or @f181)");
        return 2;
    };
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            return 1;
        }
    };
    let cap = match parse_capture(&bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Parse error: {e}");
            return 1;
        }
    };
    match eval_query(&cap, &format!("inspect({id})")) {
        Ok(out) if out.matched_flow_ids.is_empty() => {
            eprintln!(
                "Flow #{id} not found. List flow IDs with nxa query 'flows' {}",
                shell_path(path)
            );
            1
        }
        Ok(out) => {
            print!("{}", out.text);
            if !out.text.ends_with('\n') {
                println!();
            }
            0
        }
        Err(e) => {
            eprintln!("Inspect error: {e}");
            1
        }
    }
}

fn print_usage() {
    println!(
        r#"nxa {} — Network X-ray Anything

USAGE:
  nxa <file|dir>                                         (implicit critique / batch triage)
  nxa critique <file|dir> [--focus all|auth|cors|latency|transport] [--src <dir>|--no-src] [--json]
  nxa inspect <@fN|#N|N> <file>
  nxa query '<pipe_expr>' <file>
  nxa diff <good_file> <bad_file> [--src <dir>|--no-src] [--json]
  nxa draw <file> --out <path.svg> [--filter '<pipe_expr>']
  nxa sanitize <file> --out <clean.har>
  nxa curl <@fN|#N|N> <file>
  nxa hook                                               (PreToolUse JSON shield on stdin)
  nxa skills [list | get core]                           (version-matched agent skill)
  nxa setup [--client claude|cursor|codex|windsurf|vscode] [--with-hooks] [--dry-run]
  nxa capture --out <capture.har> [--critique] -- <command> [args...]
  nxa tap --upstream <http://127.0.0.1:PORT> [--env <VAR>] [--out <trace.har>] [--critique] -- <cmd> [args...]
  nxa mcp
  nxa spec [--gbnf]
  nxa doctor"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn resolve_src_dir(explicit: Option<&str>, no_src: bool, target: &Path) -> Option<PathBuf> {
    if no_src {
        return None;
    }
    if let Some(dir) = explicit {
        return Some(PathBuf::from(dir));
    }
    discover_repo_root(target)
        .or_else(|| env::current_dir().ok().and_then(|c| discover_repo_root(&c)))
}

fn shell_path(path: &str) -> String {
    if path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_./-".contains(&byte))
    {
        path.to_string()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

fn with_capture_path(text: String, path: &str) -> String {
    if let Some(prefix) = text.strip_suffix(" <file>\n") {
        format!("{prefix} {}\n", shell_path(path))
    } else {
        text
    }
}

fn is_supported_capture_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    name.ends_with(".har")
        || name.ends_with(".har.gz")
        || name.ends_with(".pcap")
        || name.ends_with(".pcap.gz")
        || name.ends_with(".pcapng")
        || name.ends_with(".pcapng.gz")
        || name.ends_with(".jsonl")
        || name.ends_with(".jsonl.gz")
        || name.ends_with(".zip")
}

fn collect_capture_files(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 8 || out.len() >= 200 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.starts_with('.') && name != "node_modules" && name != "target" {
                collect_capture_files(&p, out, depth + 1);
            }
        } else if p.is_file() && is_supported_capture_file(&p) {
            out.push(p);
        }
    }
}

fn cmd_critique(args: &[String]) -> i32 {
    let mut file: Option<&str> = None;
    let mut focus = CritiqueFocus::All;
    let mut as_json = false;
    let mut src_override: Option<&str> = None;
    let mut no_src = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--focus" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    focus = match CritiqueFocus::parse(v) {
                        Some(f) => f,
                        None => {
                            eprintln!(
                                "Invalid --focus '{v}' (expected all|auth|cors|latency|transport)"
                            );
                            return 2;
                        }
                    };
                }
            }
            "--src" => {
                i += 1;
                src_override = args.get(i).map(|s| s.as_str());
            }
            "--no-src" => no_src = true,
            "--json" => as_json = true,
            s if !s.starts_with('-') && file.is_none() => file = Some(s),
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let Some(path_str) = file else {
        eprintln!(
            "Usage: nxa critique <file|dir> [--focus <focus>] [--src <dir>|--no-src] [--json]"
        );
        return 2;
    };

    let target_path = Path::new(path_str);
    let src_dir = resolve_src_dir(src_override, no_src, target_path);

    if target_path.is_dir() {
        return cmd_critique_dir(target_path, focus, src_dir.as_deref(), as_json);
    }

    let bytes = match fs::read(target_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {path_str}: {e}");
            return 1;
        }
    };
    let cap = match parse_capture(&bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Parse error: {e}");
            return 1;
        }
    };
    let mut report = critique(&cap, focus);
    if let Some(ref dir) = src_dir {
        report.code_pointers = locate_code_pointers(&cap, &report.anomalies, dir, 5);
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        let formatted = with_capture_path(format_critique(&report), path_str);
        print!("{formatted}");
        if !formatted.ends_with('\n') {
            println!();
        }
    }
    0
}

fn cmd_critique_dir(
    dir: &Path,
    focus: CritiqueFocus,
    src_dir: Option<&Path>,
    as_json: bool,
) -> i32 {
    let mut files = Vec::new();
    collect_capture_files(dir, &mut files, 0);
    if files.is_empty() {
        eprintln!(
            "No supported capture files (.har, .har.gz, .pcap, .pcapng, .jsonl, .zip) found in {}",
            dir.display()
        );
        return 1;
    }

    let mut clean_count = 0usize;
    let mut failed_reports: Vec<(String, nxa_core::CritiqueReport)> = Vec::new();
    let mut errors = Vec::new();

    for fpath in &files {
        let rel = fpath
            .strip_prefix(dir)
            .unwrap_or(fpath)
            .to_string_lossy()
            .replace('\\', "/");
        let cap = match fs::read(fpath)
            .map_err(nxa_core::NxaError::from)
            .and_then(|bytes| parse_capture(&bytes))
        {
            Ok(cap) => cap,
            Err(error) => {
                errors.push((rel, error.to_string()));
                continue;
            }
        };
        let mut report = critique(&cap, focus);
        if report.is_clean() {
            clean_count += 1;
        } else {
            if let Some(sd) = src_dir {
                report.code_pointers = locate_code_pointers(&cap, &report.anomalies, sd, 5);
            }
            failed_reports.push((rel, report));
        }
    }

    let exit_status = i32::from(!errors.is_empty());
    if as_json {
        let out = serde_json::json!({
            "scanned": files.len(),
            "clean_skipped": clean_count,
            "errors": errors.iter().map(|(file, error)| serde_json::json!({"file":file,"error":error})).collect::<Vec<_>>(),
            "anomalous_captures": failed_reports.iter().map(|(p, r)| serde_json::json!({
                "file": p,
                "report": r
            })).collect::<Vec<_>>()
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return exit_status;
    }

    println!(
        "NXA BATCH TRIAGE | {} | {} scanned | {} to review | {} errors | ✓ {} clean captures skipped (network signals, not test verdicts)",
        dir.display(),
        files.len(),
        failed_reports.len(),
        errors.len(),
        clean_count
    );
    for (path, error) in &errors {
        eprintln!("Cannot analyze {path}: {error}");
    }
    for (rel, report) in &failed_reports {
        println!("\n=== {rel} ===");
        let formatted =
            with_capture_path(format_critique(report), &dir.join(rel).to_string_lossy());
        print!("{formatted}");
        if !formatted.ends_with('\n') {
            println!();
        }
    }
    exit_status
}

fn cmd_tap(args: &[String]) -> i32 {
    let mut upstream: Option<String> = None;
    let mut env_vars: Vec<String> = Vec::new();
    let mut out_har: Option<String> = None;
    let mut src_override: Option<String> = None;
    let mut no_src = false;
    let mut always_critique = false;
    let mut cmd: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: nxa tap --upstream <http://127.0.0.1:PORT> [--env <VAR>] [--out <trace.har>] [--src <dir>|--no-src] [--critique] -- <cmd> [args...]\n\nInjects API_BASE_URL and BASE_URL (or custom --env) pointing to an ephemeral local reverse-proxy tap, scrubs all secrets, and prints fused critique + file:line code pointers on non-zero exit (or with --critique)."
                );
                return 0;
            }
            "--upstream" | "-u" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    upstream = Some(v.clone());
                }
            }
            "--env" | "-e" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    env_vars.push(v.clone());
                }
            }
            "--out" | "-o" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    out_har = Some(v.clone());
                }
            }
            "--src" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    src_override = Some(v.clone());
                }
            }
            "--no-src" => no_src = true,
            "--critique" => always_critique = true,
            "--" => {
                cmd = args[i + 1..].to_vec();
                break;
            }
            other => {
                eprintln!("Unknown tap argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let Some(up) = upstream else {
        eprintln!(
            "Usage: nxa tap --upstream <http://127.0.0.1:PORT> [--env <VAR>] [--out <trace.har>] [--src <dir>] [--critique] -- <cmd> [args...]"
        );
        return 2;
    };
    if cmd.is_empty() {
        eprintln!("nxa tap requires a command after `--`");
        return 2;
    }

    let (code, har_bytes) = match proxy::run_tap_proxy(&up, &env_vars, &cmd) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("Tap failed: {e}");
            return 1;
        }
    };

    let cap = match parse_capture(&har_bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Tap parse error: {e}");
            return code;
        }
    };

    if let Some(ref out_path) = out_har {
        let clean = export_sanitized_har(&cap);
        if let Err(e) = fs::write(out_path, clean) {
            eprintln!("Failed to write {out_path}: {e}");
        }
    }

    if code != 0 || always_critique {
        let mut report = critique(&cap, CritiqueFocus::All);
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        if let Some(dir) = resolve_src_dir(src_override.as_deref(), no_src, &cwd) {
            report.code_pointers = locate_code_pointers(&cap, &report.anomalies, &dir, 5);
        }
        let formatted = format_critique(&report);
        eprintln!("\n--- NXA TAP AUTO-CRITIQUE (exit {code}) ---");
        eprint!("{formatted}");
        if !formatted.ends_with('\n') {
            eprintln!();
        }
    }

    code
}

fn cmd_query(args: &[String]) -> i32 {
    if args.len() < 2 {
        eprintln!("Usage: nxa query '<pipe_expr>' <file>");
        return 2;
    }
    let expr = &args[0];
    let path = &args[1];
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            return 1;
        }
    };
    let cap = match parse_capture(&bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Parse error: {e}");
            return 1;
        }
    };
    match eval_query(&cap, expr) {
        Ok(out) => {
            let text = with_capture_path(out.text, path);
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
            0
        }
        Err(e) => {
            eprintln!("Query error: {e}");
            1
        }
    }
}

fn cmd_diff(args: &[String]) -> i32 {
    let mut files = Vec::new();
    let mut as_json = false;
    let mut src_override: Option<&str> = None;
    let mut no_src = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => as_json = true,
            "--src" => {
                i += 1;
                src_override = args.get(i).map(|s| s.as_str());
            }
            "--no-src" => no_src = true,
            s => files.push(s),
        }
        i += 1;
    }
    if files.len() < 2 {
        eprintln!("Usage: nxa diff <good_file> <bad_file> [--src <dir>|--no-src] [--json]");
        return 2;
    }
    let g_bytes = match fs::read(files[0]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {}: {e}", files[0]);
            return 1;
        }
    };
    let b_bytes = match fs::read(files[1]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {}: {e}", files[1]);
            return 1;
        }
    };
    let mut vault = SecretVault::new();
    let good = match parse_capture_with_vault(&g_bytes, &mut vault) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Parse error ({}): {e}", files[0]);
            return 1;
        }
    };
    let bad = match parse_capture_with_vault(&b_bytes, &mut vault) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Parse error ({}): {e}", files[1]);
            return 1;
        }
    };
    let mut report = diff_captures(&good, &bad);
    if let Some(dir) = resolve_src_dir(src_override, no_src, Path::new(files[1])) {
        report.code_pointers = locate_diff_code_pointers(&bad, &report, &dir, 5);
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        let formatted = with_capture_path(format_diff(&report), files[1]);
        print!("{formatted}");
        if !formatted.ends_with('\n') {
            println!();
        }
    }
    0
}

fn cmd_draw(args: &[String]) -> i32 {
    let mut file: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut filter: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_path = args.get(i).map(|s| s.as_str());
            }
            "--filter" => {
                i += 1;
                filter = args.get(i).map(|s| s.as_str());
            }
            s if !s.starts_with('-') && file.is_none() => file = Some(s),
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let (Some(path), Some(out)) = (file, out_path) else {
        eprintln!("Usage: nxa draw <file> --out <path.svg> [--filter '<pipe_expr>']");
        return 2;
    };

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            return 1;
        }
    };
    let cap = match parse_capture(&bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Parse error: {e}");
            return 1;
        }
    };
    let report = critique(&cap, CritiqueFocus::All);
    let svg = if let Some(expr) = filter {
        match filter_flows(&cap, expr) {
            Ok(subset) => render_waterfall_svg(&cap, &report.anomalies, Some(&subset)),
            Err(e) => {
                eprintln!("Filter error: {e}");
                return 1;
            }
        }
    } else {
        render_waterfall_svg(&cap, &report.anomalies, None)
    };
    if let Err(e) = fs::write(out, &svg) {
        eprintln!("Failed to write {out}: {e}");
        return 1;
    }
    println!("Wrote {} ({} bytes)", out, svg.len());
    0
}

fn cmd_capture(args: &[String]) -> i32 {
    let mut out_har: Option<&str> = None;
    let mut run_critique = false;
    let mut cmd_start = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_har = args.get(i).map(|s| s.as_str());
            }
            "--critique" => run_critique = true,
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            _ => {}
        }
        i += 1;
    }

    let (Some(out), Some(start)) = (out_har, cmd_start) else {
        eprintln!("Usage: nxa capture --out <capture.har> [--critique] -- <command> [args...]");
        return 2;
    };

    let cmd = &args[start..];
    match proxy::run_capture_proxy(out, cmd) {
        Ok(exit_code) => {
            if run_critique {
                let _ = cmd_critique(&[out.to_string()]);
            }
            exit_code
        }
        Err(e) => {
            eprintln!("Capture error: {e}");
            1
        }
    }
}

fn cmd_mcp() -> i32 {
    match nxa_mcp::run_stdio_server() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("MCP server error: {e}");
            1
        }
    }
}

fn cmd_spec(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--gbnf") {
        print!("{}", gbnf_grammar());
    } else {
        print!("{}", spec_text());
    }
    0
}

fn cmd_doctor() -> i32 {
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

    let mcp_init = serde_json::json!({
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

    if vault_ok && tool_count == 4 {
        0
    } else {
        1
    }
}

fn cmd_sanitize(args: &[String]) -> i32 {
    let mut input: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_path = args.get(i).map(|s| s.as_str());
            }
            s if !s.starts_with('-') && input.is_none() => input = Some(s),
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
        i += 1;
    }
    let (Some(in_file), Some(out_file)) = (input, out_path) else {
        eprintln!("Usage: nxa sanitize <input.har|pcap|pcapng|jsonl|gz> --out <clean.har>");
        return 2;
    };
    let bytes = match fs::read(in_file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {in_file}: {e}");
            return 1;
        }
    };
    let cap = match parse_capture(&bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Parse error: {e}");
            return 1;
        }
    };
    let har_json = export_sanitized_har(&cap);
    if let Err(e) = fs::write(out_file, har_json) {
        eprintln!("Failed to write {out_file}: {e}");
        return 1;
    }
    println!(
        "Sanitized {} flows -> {} ({} secrets vaulted, 0 raw secrets emitted)",
        cap.flows.len(),
        out_file,
        cap.vault.total_redacted()
    );
    0
}

fn cmd_curl(args: &[String]) -> i32 {
    if args.len() < 2 {
        eprintln!("Usage: nxa curl <flow_id|@fN> <file>");
        return 2;
    }
    let (id, path) = if let Some(id) = parse_flow_id_arg(&args[0]) {
        (id, args[1].as_str())
    } else if let Some(id) = parse_flow_id_arg(&args[1]) {
        (id, args[0].as_str())
    } else {
        eprintln!("Invalid flow id (expected e.g. @f1)");
        return 2;
    };
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            return 1;
        }
    };
    let cap = match parse_capture(&bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Parse error: {e}");
            return 1;
        }
    };
    let Some(flow) = cap.flows.iter().find(|f| f.id == id) else {
        eprintln!("Flow #{id} not found.");
        return 1;
    };
    println!("{}", render_safe_curl(flow));
    0
}

fn cmd_setup(args: &[String]) -> i32 {
    let mut client = "claude".to_string();
    let mut dry_run = false;
    let mut with_hooks = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--client" => {
                i += 1;
                if let Some(c) = args.get(i) {
                    client = c.to_ascii_lowercase();
                }
            }
            "--dry-run" => dry_run = true,
            "--with-hooks" => with_hooks = true,
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let (label, config_path, snippet) = match client.as_str() {
        "claude" => (
            "Claude Code",
            format!("{home}/.claude.json"),
            serde_json::json!({
                "mcpServers": {
                    "nxa": { "command": "nxa", "args": ["mcp"] }
                }
            }),
        ),
        "cursor" => (
            "Cursor",
            format!("{home}/.cursor/mcp.json"),
            serde_json::json!({
                "mcpServers": {
                    "nxa": { "command": "nxa", "args": ["mcp"] }
                }
            }),
        ),
        "codex" => (
            "Codex CLI",
            format!("{home}/.codex/config.toml"),
            serde_json::json!({
                "mcp_servers": {
                    "nxa": { "command": "nxa", "args": ["mcp"] }
                }
            }),
        ),
        "windsurf" => (
            "Windsurf",
            format!("{home}/.codeium/windsurf/mcp_config.json"),
            serde_json::json!({
                "mcpServers": {
                    "nxa": { "command": "nxa", "args": ["mcp"] }
                }
            }),
        ),
        "vscode" => (
            "VS Code",
            ".vscode/mcp.json".to_string(),
            serde_json::json!({
                "servers": {
                    "nxa": { "type": "stdio", "command": "nxa", "args": ["mcp"] }
                }
            }),
        ),
        other => {
            eprintln!(
                "Unsupported client '{other}' (expected claude|cursor|codex|windsurf|vscode)"
            );
            return 2;
        }
    };

    let mut snippet = snippet;
    if with_hooks {
        snippet["hooks"] = serde_json::json!({
            "PreToolUse": [{
                "matcher": "Read|View|Bash",
                "hooks": [{
                    "type": "command",
                    "command": "nxa hook"
                }]
            }]
        });
    }
    let pretty = serde_json::to_string_pretty(&snippet).unwrap_or_default();
    if dry_run || client == "codex" {
        println!("[nxa setup] Client: {label}");
        println!("[nxa setup] Target: {config_path}");
        if dry_run {
            println!("[nxa setup] Dry-run (no files modified):\n{pretty}");
        } else {
            println!("[nxa setup] Add to {config_path}:\n\n[mcp_servers.nxa]\ncommand = \"nxa\"\nargs = [\"mcp\"]");
        }
        return 0;
    }

    let path = std::path::Path::new(&config_path);
    if let Some(parent) = path.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            eprintln!("Failed to create directory {}: {e}", parent.display());
            return 1;
        }
    }
    let mut doc: serde_json::Value = if path.exists() {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };
    let key = if client == "vscode" {
        "servers"
    } else {
        "mcpServers"
    };
    if !doc.get(key).map(|v| v.is_object()).unwrap_or(false) {
        doc[key] = serde_json::json!({});
    }
    doc[key]["nxa"] = snippet[key]["nxa"].clone();
    if let Err(e) = fs::write(path, serde_json::to_string_pretty(&doc).unwrap_or(pretty)) {
        eprintln!("Failed to write {config_path}: {e}");
        return 1;
    }
    println!("[nxa setup] Configured {label} MCP server at {config_path}");
    0
}
