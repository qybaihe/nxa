//! Zero-tokio synchronous stdio JSON-RPC 2.0 MCP server exposing 4 tools:
//! `critique`, `query`, `diff`, `draw`.

use nxa_core::{
    critique, diff_captures, discover_repo_root, format_critique, format_diff,
    locate_code_pointers, locate_diff_code_pointers, parse_capture, parse_capture_with_vault,
    render_waterfall_svg, CritiqueFocus, SecretVault,
};
use nxa_lang::{eval_query, filter_flows};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

pub const SKILL_RESOURCE_URI: &str = "nxa://skill/SKILL.md";
pub const SKILL_MARKDOWN: &str = include_str!("../../../SKILL.md");
pub const MCP_INSTRUCTIONS: &str = "Never read raw .har/.pcap/.pcapng/.jsonl/.gz or Playwright trace.zip files directly (wastes tokens and leaks secrets). Call critique first for @f<id> refs, causal chains, and file:line pointers; then use query, diff, or draw. Full playbook: read MCP resource nxa://skill/SKILL.md.";

pub fn run_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(out, "{err}")?;
                out.flush()?;
                continue;
            }
        };

        if let Some(resp) = handle_request(&req) {
            writeln!(out, "{resp}")?;
            out.flush()?;
        }
    }
    Ok(())
}

pub fn handle_request(req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id = req.get("id").cloned();

    // Notifications (no id) get no response
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let id_val = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {}, "resources": {} },
            "serverInfo": { "name": "nxa-mcp", "version": env!("CARGO_PKG_VERSION") },
            "instructions": MCP_INSTRUCTIONS
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_schemas() })),
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            call_tool(name, args)
        }
        "resources/list" => Ok(json!({
            "resources": [
                {
                    "uri": SKILL_RESOURCE_URI,
                    "name": "nxa Agent Skill",
                    "description": "Complete zero-leak network forensics workflow and CLI/MCP playbook for nxa",
                    "mimeType": "text/markdown"
                }
            ]
        })),
        "resources/read" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            if uri == SKILL_RESOURCE_URI {
                Ok(json!({
                    "contents": [
                        {
                            "uri": SKILL_RESOURCE_URI,
                            "mimeType": "text/markdown",
                            "text": SKILL_MARKDOWN
                        }
                    ]
                }))
            } else {
                Err((-32602, format!("Unknown resource URI: {uri}")))
            }
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id_val, "result": res }),
        Err((code, msg)) => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": { "code": code, "message": msg }
        }),
    })
}

pub fn tool_schemas() -> Value {
    json!([
        {
            "name": "critique",
            "description": "Run deterministic root-cause autopsy on a .har/.pcap/.pcapng/trace.zip capture with zero-leak secret redaction and optional codebase file:line pointers.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to capture file" },
                    "focus": { "type": "string", "enum": ["all", "auth", "cors", "latency", "transport"] },
                    "src_dir": { "type": "string", "description": "Optional repo root for file:line pointers" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "query",
            "description": "Run an Nxa-Pipe query (e.g. 'flows | failed | trace | top(10)' or 'inspect(#14)') on a capture.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to capture file" },
                    "expr": { "type": "string", "description": "Nxa-Pipe expression" }
                },
                "required": ["path", "expr"]
            }
        },
        {
            "name": "diff",
            "description": "Diff a baseline (good) capture against a failing (bad) capture for status, header, token, and timing regressions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "good_path": { "type": "string", "description": "Baseline capture path" },
                    "bad_path": { "type": "string", "description": "Failing capture path" },
                    "src_dir": { "type": "string", "description": "Optional repo root for file:line pointers" }
                },
                "required": ["good_path", "bad_path"]
            }
        },
        {
            "name": "draw",
            "description": "Render a compact waterfall & causal SVG diagram from a capture.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to capture file" },
                    "out_path": { "type": "string", "description": "Output SVG file path" },
                    "filter": { "type": "string", "description": "Optional Nxa-Pipe filter" }
                },
                "required": ["path", "out_path"]
            }
        }
    ])
}

fn call_tool(name: &str, args: &Value) -> Result<Value, (i32, String)> {
    let text_res = match name {
        "critique" => {
            let path = req_str(args, "path")?;
            let focus_str = args.get("focus").and_then(|v| v.as_str()).unwrap_or("all");
            let focus = CritiqueFocus::parse(focus_str).ok_or_else(|| {
                (
                    -32602,
                    "Unknown focus; use all, auth, cors, latency or transport".into(),
                )
            })?;
            let bytes = fs::read(path).map_err(|e| (-32000, format!("read {path}: {e}")))?;
            let cap = parse_capture(&bytes).map_err(|e| (-32000, e.to_string()))?;
            let mut report = critique(&cap, focus);
            let src_dir = args
                .get("src_dir")
                .and_then(|v| v.as_str())
                .map(|s| Path::new(s).to_path_buf())
                .or_else(|| discover_repo_root(Path::new(path)));
            if let Some(dir) = src_dir {
                report.code_pointers = locate_code_pointers(&cap, &report.anomalies, &dir, 5);
            }
            Ok(format_critique(&report))
        }
        "query" => {
            let path = req_str(args, "path")?;
            let expr = req_str(args, "expr")?;
            let bytes = fs::read(path).map_err(|e| (-32000, format!("read {path}: {e}")))?;
            let cap = parse_capture(&bytes).map_err(|e| (-32000, e.to_string()))?;
            let out = eval_query(&cap, expr).map_err(|e| (-32000, e.to_string()))?;
            Ok(out.text)
        }
        "diff" => {
            let good_path = req_str(args, "good_path")?;
            let bad_path = req_str(args, "bad_path")?;
            let g_bytes =
                fs::read(good_path).map_err(|e| (-32000, format!("read {good_path}: {e}")))?;
            let b_bytes =
                fs::read(bad_path).map_err(|e| (-32000, format!("read {bad_path}: {e}")))?;
            let mut vault = SecretVault::new();
            let good = parse_capture_with_vault(&g_bytes, &mut vault)
                .map_err(|e| (-32000, e.to_string()))?;
            let bad = parse_capture_with_vault(&b_bytes, &mut vault)
                .map_err(|e| (-32000, e.to_string()))?;
            let mut report = diff_captures(&good, &bad);
            let src_dir = args
                .get("src_dir")
                .and_then(|v| v.as_str())
                .map(|s| Path::new(s).to_path_buf())
                .or_else(|| discover_repo_root(Path::new(bad_path)));
            if let Some(dir) = src_dir {
                report.code_pointers = locate_diff_code_pointers(&bad, &report, &dir, 5);
            }
            Ok(format_diff(&report))
        }
        "draw" => {
            let path = req_str(args, "path")?;
            let out_path = req_str(args, "out_path")?;
            let bytes = fs::read(path).map_err(|e| (-32000, format!("read {path}: {e}")))?;
            let cap = parse_capture(&bytes).map_err(|e| (-32000, e.to_string()))?;
            let report = critique(&cap, CritiqueFocus::All);
            let svg = if let Some(filter) = args.get("filter").and_then(|v| v.as_str()) {
                let subset = filter_flows(&cap, filter).map_err(|e| (-32000, e.to_string()))?;
                render_waterfall_svg(&cap, &report.anomalies, Some(&subset))
            } else {
                render_waterfall_svg(&cap, &report.anomalies, None)
            };
            fs::write(out_path, &svg).map_err(|e| (-32000, format!("write {out_path}: {e}")))?;
            Ok(format!(
                "Wrote waterfall SVG ({} bytes) to {out_path}",
                svg.len()
            ))
        }
        _ => return Err((-32602, format!("Unknown tool: {name}"))),
    }?;

    Ok(json!({
        "content": [{ "type": "text", "text": text_res }]
    }))
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, (i32, String)> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| (-32602, format!("Missing required string argument '{key}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_has_strictly_4_tools_and_is_compact() {
        let schemas = tool_schemas();
        let arr = schemas.as_array().unwrap();
        assert_eq!(arr.len(), 4);
        let bytes = serde_json::to_string(&schemas).unwrap();
        // ~4 bytes per token -> < 800 tokens means < 3200 bytes
        assert!(
            bytes.len() < 2400,
            "schema too large: {} bytes",
            bytes.len()
        );
    }
}
