use nxa_core::{critique, format_critique, parse_capture, CritiqueFocus};
use std::fs;
use std::io::{self, Read};

pub fn cmd_hook(_args: &[String]) -> i32 {
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() || input.trim().is_empty() {
        return 0;
    }

    if let Some(decision) = evaluate_pre_tool_use(&input) {
        println!("{decision}");
    }
    0
}

pub fn evaluate_pre_tool_use(stdin_json: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(stdin_json).ok()?;
    let tool_name = val
        .get("tool_name")
        .or_else(|| val.get("toolName"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let tool_input = val
        .get("tool_input")
        .or_else(|| val.get("toolInput"))
        .unwrap_or(&serde_json::Value::Null);

    let target_file = match tool_name.to_ascii_lowercase().as_str() {
        "read" | "view" | "read_file" | "view_file" | "cat" => {
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
                .or_else(|| tool_input.get("Path"))
                .and_then(|v| v.as_str())?;
            if is_capture_path(path) {
                Some(path.to_string())
            } else {
                None
            }
        }
        "bash" | "shell" | "run_command" | "execute" | "terminal" => {
            let cmd = tool_input
                .get("command")
                .or_else(|| tool_input.get("CommandLine"))
                .or_else(|| tool_input.get("cmd"))
                .and_then(|v| v.as_str())?;
            extract_raw_capture_from_bash(cmd)
        }
        _ => None,
    }?;

    let reason = build_intercept_message(&target_file);
    let out = serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason
        }
    });
    serde_json::to_string(&out).ok()
}

pub fn is_capture_path(path: &str) -> bool {
    let lower = path
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    if lower.ends_with(".har")
        || lower.ends_with(".har.gz")
        || lower.ends_with(".pcap")
        || lower.ends_with(".pcapng")
        || lower.ends_with(".pcap.gz")
        || lower.ends_with(".pcapng.gz")
    {
        return true;
    }
    if lower.ends_with(".zip") && lower.contains("trace") {
        return true;
    }
    false
}

fn extract_raw_capture_from_bash(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    // Never block commands that already invoke nxa
    if trimmed.starts_with("nxa ")
        || trimmed.contains("/nxa ")
        || trimmed.contains("&& nxa ")
        || trimmed.contains("| nxa ")
    {
        return None;
    }

    let raw_readers = [
        "cat", "head", "tail", "grep", "rg", "jq", "python", "python3", "tshark", "tcpdump",
        "strings", "less", "more", "sed", "awk", "zcat", "gzcat", "unzip",
    ];
    let first_word = trimmed.split_whitespace().next()?;
    let cmd_base = first_word.rsplit('/').next().unwrap_or(first_word);
    let uses_raw_reader = raw_readers.iter().any(|r| cmd_base.eq_ignore_ascii_case(r))
        || raw_readers
            .iter()
            .any(|r| trimmed.contains(&format!("| {r} ")) || trimmed.contains(&format!("&& {r} ")));
    if !uses_raw_reader {
        return None;
    }

    for tok in trimmed.split_whitespace() {
        let clean = tok.trim_matches(|c| matches!(c, '"' | '\'' | ';' | ')' | '(' | ','));
        if is_capture_path(clean) {
            return Some(clean.to_string());
        }
    }
    None
}

fn build_intercept_message(path: &str) -> String {
    let summary = match fs::read(path) {
        Ok(bytes) => match parse_capture(&bytes) {
            Ok(cap) => {
                let report = critique(&cap, CritiqueFocus::All);
                format_critique(&report)
            }
            Err(e) => format!("(nxa could not parse '{path}': {e})"),
        },
        Err(_) => format!(
            "(File '{path}' not found on disk yet — run `nxa critique {path}` once present.)"
        ),
    };

    format!(
        "[nxa hook] Blocked raw read of capture file `{path}` to protect your context window and prevent raw secret leakage.\n\n\
         Zero-Leak nxa critique:\n{summary}\n\
         Next steps:\n  nxa inspect @f1 {path}\n  nxa query 'flows | failed' {path}"
    )
}
