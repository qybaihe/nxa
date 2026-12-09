mod proxy;

use nxa_core::{
    critique, diff_captures, format_critique, format_diff, parse_capture, parse_capture_with_vault,
    render_waterfall_svg, CritiqueFocus, SecretVault,
};
use nxa_lang::{eval_query, filter_flows, gbnf_grammar, spec_text};
use std::env;
use std::fs;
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
        "query" | "eval" => cmd_query(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "draw" => cmd_draw(&args[1..]),
        "capture" => cmd_capture(&args[1..]),
        "mcp" => cmd_mcp(),
        "spec" => cmd_spec(&args[1..]),
        "doctor" => cmd_doctor(),
        other => {
            eprintln!("nxa: unknown subcommand '{other}'\n");
            print_usage();
            2
        }
    };
    process::exit(code);
}

fn print_usage() {
    println!(
        r#"nxa {} — Network X-ray Anything

USAGE:
  nxa critique <file> [--focus all|auth|cors|latency|transport] [--json]
  nxa query '<pipe_expr>' <file>
  nxa diff <good_file> <bad_file> [--json]
  nxa draw <file> --out <path.svg> [--filter '<pipe_expr>']
  nxa capture --out <capture.har> [--critique] -- <command> [args...]
  nxa mcp
  nxa spec [--gbnf]
  nxa doctor"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_critique(args: &[String]) -> i32 {
    let mut file: Option<&str> = None;
    let mut focus = CritiqueFocus::All;
    let mut as_json = false;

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
            "--json" => as_json = true,
            s if !s.starts_with('-') && file.is_none() => file = Some(s),
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let Some(path) = file else {
        eprintln!("Usage: nxa critique <file> [--focus <focus>] [--json]");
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
    let report = critique(&cap, focus);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        print!("{}", format_critique(&report));
        if !format_critique(&report).ends_with('\n') {
            println!();
        }
    }
    0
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
            print!("{}", out.text);
            if !out.text.ends_with('\n') {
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
    for a in args {
        if a == "--json" {
            as_json = true;
        } else {
            files.push(a.as_str());
        }
    }
    if files.len() < 2 {
        eprintln!("Usage: nxa diff <good_file> <bad_file> [--json]");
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
    let report = diff_captures(&good, &bad);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        print!("{}", format_diff(&report));
        if !format_diff(&report).ends_with('\n') {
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
