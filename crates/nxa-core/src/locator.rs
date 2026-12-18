//! Pure-Rust fast Wire-to-Codebase `file:line` Pinpointer.
//!
//! Extracts high-signal tokens from detected network anomalies (normalized routes,
//! custom headers, cookie names, GraphQL operation names, error codes, schema field names)
//! and scans source files to rank the top 3–5 matching `file:line` locations.
//!
//! Zero external dependencies, `wasm32-unknown-unknown` compatible (filesystem scanning
//! is gated on `#[cfg(not(target_arch = "wasm32"))]`).

use crate::critique::normalize_path;
use crate::model::{Anomaly, Capture, CodePointer, Flow};
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SignalToken {
    pub token: String,
    pub weight: usize,
}

/// Extract high-signal searchable tokens from a capture's detected anomalies.
pub fn extract_signal_tokens(capture: &Capture, anomalies: &[Anomaly]) -> Vec<SignalToken> {
    let ids = anomalies
        .iter()
        .filter_map(|anomaly| anomaly.primary_flow_id)
        .take(4);
    signal_tokens(capture, anomalies, ids)
}

fn signal_tokens(
    capture: &Capture,
    anomalies: &[Anomaly],
    flow_ids: impl Iterator<Item = usize>,
) -> Vec<SignalToken> {
    let flow_map: HashMap<usize, &Flow> = capture.flows.iter().map(|f| (f.id, f)).collect();
    let mut scores: HashMap<String, usize> = HashMap::new();

    let mut add_token = |tok: &str, weight: usize| {
        let t = tok.trim();
        if !(4..=120).contains(&t.len()) || t.contains(['<', '>', '\n', '\r']) || is_noise_token(t)
        {
            return;
        }
        let entry = scores.entry(t.to_string()).or_insert(0);
        if weight > *entry {
            *entry = weight;
        }
    };

    for a in anomalies.iter().take(4) {
        // Extract error enum codes like TENANT_MISMATCH, INVALID_TOKEN, etc. from title/evidence
        for word in
            a.title
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '/')
                .chain(a.evidence.split(|c: char| {
                    !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '/'
                }))
        {
            if is_upper_snake_code(word) {
                add_token(word, 12);
            }
        }

        // Extract single-quoted field/header/cookie names from title & evidence
        for quoted in extract_single_quoted(&a.title)
            .into_iter()
            .chain(extract_single_quoted(&a.evidence))
        {
            if quoted.len() >= 4 && !quoted.contains(' ') {
                add_token(&quoted, 10);
            }
        }
    }

    for fid in flow_ids.take(4) {
        let Some(&f) = flow_map.get(&fid) else {
            continue;
        };
        if f.is_static_asset() {
            continue;
        }

        // 1. Normalized route path (e.g., /v2/billing/checkout)
        let norm_path = normalize_path(&f.path);
        if norm_path.len() >= 4 && norm_path != "/" {
            add_token(&norm_path, 14);
            // Also add trailing 2-segment suffix if path has >= 3 segments (e.g., /billing/checkout)
            let segs: Vec<&str> = norm_path
                .split('/')
                .filter(|s| !s.is_empty() && *s != "{id}")
                .collect();
            if segs.len() >= 2 {
                let tail2 = format!("/{}/{}", segs[segs.len() - 2], segs[segs.len() - 1]);
                add_token(&tail2, 11);
            }
        }

        // 2. Non-standard request headers (e.g., X-Workspace-Slug, X-Tenant-Id)
        for h in &f.req_headers {
            let lower = h.name.to_ascii_lowercase();
            if lower.starts_with("x-")
                && !matches!(
                    lower.as_str(),
                    "x-request-id"
                        | "x-correlation-id"
                        | "x-forwarded-for"
                        | "x-forwarded-host"
                        | "x-powered-by"
                )
            {
                add_token(&h.name, 15);
            }
        }

        // 3. Cookie names from Set-Cookie
        for h in &f.res_headers {
            if h.name.eq_ignore_ascii_case("set-cookie") {
                if let Some(cname) = h.value.split('=').next() {
                    add_token(cname.trim(), 11);
                }
            }
        }

        // 4. GraphQL operationName or error codes from req/res JSON bodies
        for body in [&f.req_body_preview, &f.res_body_preview]
            .into_iter()
            .flatten()
        {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
                if let Some(code) = val
                    .get("code")
                    .or_else(|| val.pointer("/error/code"))
                    .and_then(|code| code.as_str())
                {
                    if is_upper_snake_code(code) {
                        add_token(code, 20);
                    }
                }
                if let Some(op) = val.get("operationName").and_then(|v| v.as_str()) {
                    add_token(op, 15);
                }
                if let Some(q) = val.get("query").and_then(|v| v.as_str()) {
                    for prefix in ["query ", "mutation ", "subscription "] {
                        if let Some(rest) = q.trim_start().strip_prefix(prefix) {
                            let op_name: String = rest
                                .chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                                .collect();
                            if op_name.len() >= 4 {
                                add_token(&op_name, 14);
                            }
                        }
                    }
                }
                if val.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0") {
                    if let Some(method) = val.get("method").and_then(|v| v.as_str()) {
                        if method == "tools/call" {
                            if let Some(tool) = val.pointer("/params/name").and_then(|v| v.as_str())
                            {
                                add_token(tool, 16);
                            }
                        } else {
                            add_token(method, 14);
                        }
                    }
                }
                if let Some(errs) = val.get("errors").and_then(|v| v.as_array()) {
                    for err in errs {
                        if let Some(code) = err
                            .get("extensions")
                            .and_then(|e| e.get("code"))
                            .and_then(|c| c.as_str())
                        {
                            add_token(code, 20);
                        }
                        if let Some(code) = err.get("code").and_then(|c| c.as_str()) {
                            add_token(code, 20);
                        }
                    }
                }
            }
        }

        // 5. Special protocol/header hints
        if let Some(ct) = f.req_header("content-type") {
            if ct.to_ascii_lowercase().starts_with("multipart/form-data")
                && !ct.to_ascii_lowercase().contains("boundary=")
            {
                add_token("multipart/form-data", 13);
            }
        }
        if let Some(res_ct) = f.res_header("content-type") {
            if res_ct.to_ascii_lowercase().contains("text/event-stream") {
                add_token("text/event-stream", 9);
                add_token("event: error", 10);
            }
        }
        if !f.host.is_empty()
            && !f.host.starts_with("127.0.0.1")
            && !f.host.starts_with("localhost")
        {
            add_token(&f.host, 6);
        }
    }

    let mut out: Vec<SignalToken> = scores
        .into_iter()
        .map(|(token, weight)| SignalToken { token, weight })
        .collect();
    out.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.token.cmp(&b.token)));
    out.truncate(16);
    out
}

fn is_upper_snake_code(s: &str) -> bool {
    s.len() >= 5
        && s.contains('_')
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !matches!(
            s,
            "AUTH_REFRESH_RACE"
                | "REDIRECT_AUTH_STRIP"
                | "CORS_PREFLIGHT_FAILURE"
                | "SILENT_HTTP200_FAULT"
                | "N_PLUS_ONE_WATERFALL"
                | "TRANSPORT_TLS_DNS_FAULT"
                | "PAYLOAD_TRUNCATION_OR_CORRUPTION"
                | "TAIL_LATENCY_BOTTLENECK"
                | "SSE_STREAM_MID_FLIGHT_FAULT"
                | "RATE_LIMIT_RETRY_STORM"
                | "COOKIE_POLICY_REJECTION"
                | "HAPPY_EYEBALLS_IPV6_FALLBACK_STALL"
                | "CONTENT_TYPE_BODY_MISMATCH"
                | "SCHEMA_VALIDATION_REJECT"
                | "REDIRECT_LOOP_OR_PROTO_MISMATCH"
                | "MCP_JSONRPC_FAULT"
        )
}

fn extract_single_quoted(s: &str) -> Vec<String> {
    let mut res = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('\'') {
        rest = &rest[start + 1..];
        if let Some(end) = rest.find('\'') {
            let item = &rest[..end];
            if !item.is_empty() {
                res.push(item.to_string());
            }
            rest = &rest[end + 1..];
        } else {
            break;
        }
    }
    res
}

fn is_noise_token(t: &str) -> bool {
    matches!(
        t.to_ascii_lowercase().as_str(),
        "http"
            | "https"
            | "json"
            | "error"
            | "errors"
            | "status"
            | "data"
            | "body"
            | "true"
            | "false"
            | "null"
            | "none"
            | "unknown"
            | "application/json"
            | "text/plain"
            | "content-type"
            | "authorization"
            | "cookie"
    )
}

#[cfg(not(target_arch = "wasm32"))]
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    "__pycache__",
    "vendor",
    ".venv",
    "venv",
    ".idea",
    ".vscode",
    "test-results",
];

#[cfg(not(target_arch = "wasm32"))]
const SOURCE_EXTS: &[&str] = &[
    "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "rs", "go", "java", "rb", "php",
];

/// Auto-discover the nearest parent directory containing a repo root marker
/// (`package.json`, `Cargo.toml`, `pyproject.toml`, `go.mod`, or `.git`).
#[cfg(not(target_arch = "wasm32"))]
pub fn discover_repo_root(start_path: &Path) -> Option<PathBuf> {
    let mut cur = if start_path.is_file() {
        start_path.parent()?.to_path_buf()
    } else {
        start_path.to_path_buf()
    };
    let markers = [
        "package.json",
        "Cargo.toml",
        "pyproject.toml",
        "go.mod",
        ".git",
    ];
    for _ in 0..8 {
        if markers.iter().any(|m| cur.join(m).exists()) {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

/// Scan `src_dir` for the top `max_results` (default 5) `file:line` code pointers
/// matching the anomaly signal tokens.
#[cfg(not(target_arch = "wasm32"))]
pub fn locate_code_pointers(
    capture: &Capture,
    anomalies: &[Anomaly],
    src_dir: &Path,
    max_results: usize,
) -> Vec<CodePointer> {
    let tokens = if anomalies.is_empty() {
        let relevant = |flow: &&Flow| {
            !flow.is_static_asset()
                && (flow.status == 0
                    || flow.status >= 500
                    || (flow.status >= 400
                        && matches!(flow.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")))
        };
        let mut candidates = capture.flows.iter().filter(relevant).peekable();
        if candidates.peek().is_none() {
            return Vec::new();
        }
        let successes = capture.later_successes();
        let ids = candidates
            .filter(|flow| !successes.contains_key(&flow.id))
            .map(|flow| flow.id);
        signal_tokens(capture, anomalies, ids)
    } else {
        extract_signal_tokens(capture, anomalies)
    };
    locate_tokens(tokens, src_dir, max_results)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn locate_diff_code_pointers(
    capture: &Capture,
    report: &crate::DiffReport,
    src_dir: &Path,
    max_results: usize,
) -> Vec<CodePointer> {
    let ids = report
        .regressions
        .iter()
        .filter_map(|regression| regression.bad_flow_id);
    locate_tokens(signal_tokens(capture, &[], ids), src_dir, max_results)
}

pub(crate) fn format_code_pointers(output: &mut String, pointers: &[CodePointer]) {
    if !pointers.is_empty() {
        output.push_str("\nCODE POINTERS (search candidates only; verify the executed path):\n");
        for pointer in pointers {
            output.push_str(&format!(
                "  {}:{} | {}\n",
                pointer.file, pointer.line, pointer.preview
            ));
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn locate_tokens(tokens: Vec<SignalToken>, src_dir: &Path, max_results: usize) -> Vec<CodePointer> {
    if tokens.is_empty() || max_results == 0 {
        return Vec::new();
    }

    let lower_tokens: Vec<(String, &str, usize)> = tokens
        .iter()
        .map(|t| (t.token.to_ascii_lowercase(), t.token.as_str(), t.weight))
        .collect();

    let mut files = Vec::new();
    collect_source_files(src_dir, &mut files, 0);

    let mut candidates: Vec<CodePointer> = Vec::new();
    for file_path in files {
        let Ok(meta) = std::fs::metadata(&file_path) else {
            continue;
        };
        if meta.len() > 256 * 1024 {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&file_path) else {
            continue;
        };

        let rel_path = file_path
            .strip_prefix(src_dir)
            .unwrap_or(&file_path)
            .to_string_lossy()
            .replace('\\', "/");

        // Slight penalty for test files so production client/server code ranks first
        let is_test_file = rel_path.contains("/test")
            || rel_path.contains(".test.")
            || rel_path.contains(".spec.")
            || rel_path.starts_with("test");

        let mut best_line_for_file: Option<CodePointer> = None;

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.len() > 400
                || trimmed.starts_with("//")
                || trimmed.starts_with('#')
            {
                continue;
            }
            let line_lower = trimmed.to_ascii_lowercase();
            let mut score = 0usize;
            let mut matched = Vec::new();

            for (ltok, orig, weight) in &lower_tokens {
                let boundary = |ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '_' | '-');
                if line_lower.match_indices(ltok.as_str()).any(|(offset, _)| {
                    (ltok.starts_with('/')
                        || line_lower[..offset]
                            .chars()
                            .next_back()
                            .is_none_or(boundary))
                        && line_lower[offset + ltok.len()..]
                            .chars()
                            .next()
                            .is_none_or(boundary)
                }) {
                    score += *weight;
                    matched.push((*orig).to_string());
                }
            }

            if score < 9 {
                continue;
            }

            // Bonus if line looks like a route definition, fetch/axios call, or header assignment
            if line_lower.contains("fetch(")
                || line_lower.contains("axios")
                || line_lower.contains("headers")
                || line_lower.contains("app.")
                || line_lower.contains("router.")
                || line_lower.contains("endpoint")
            {
                score += 2;
            }
            if is_test_file {
                score = score.saturating_sub(3);
            }

            if score == 0 {
                continue;
            }

            let preview = format!("candidate matched: {}", matched.join(", "));

            let cp = CodePointer {
                file: rel_path.clone(),
                line: idx + 1,
                preview,
                matched_tokens: matched,
                score,
            };

            if best_line_for_file
                .as_ref()
                .map(|b| cp.score > b.score)
                .unwrap_or(true)
            {
                best_line_for_file = Some(cp);
            }
        }

        if let Some(cp) = best_line_for_file {
            candidates.push(cp);
        }
    }

    candidates.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    candidates.truncate(max_results);
    candidates
}

#[cfg(not(target_arch = "wasm32"))]
fn collect_source_files(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 8 || out.len() >= 1500 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if out.len() >= 1500 {
            break;
        }
        if path.is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if SKIP_DIRS.contains(&name) || name.starts_with('.') {
                continue;
            }
            collect_source_files(&path, out, depth + 1);
        } else if path.is_file() {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if SOURCE_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
                    out.push(path);
                }
            }
        }
    }
}
