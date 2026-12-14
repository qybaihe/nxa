//! NDJSON / JSONL structured HTTP & MCP trace ingestion.

use crate::error::{NxaError, Result};
use crate::ingest::har::split_url;
use crate::model::{Capture, CaptureFormat, Flow, Header, TimingPhases};
use crate::vault::SecretVault;
use serde_json::Value;

pub fn parse_jsonl(bytes: &[u8], vault: &mut SecretVault) -> Result<Capture> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| NxaError::HarParse(format!("invalid UTF-8 in jsonl: {e}")))?;

    let mut flows = Vec::new();
    let mut base_ms: Option<f64> = None;

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let invalid_record = || {
            NxaError::HarParse(format!(
                "JSONL line {}: expected an HTTP record with url or path and numeric status",
                line_idx + 1
            ))
        };
        let val: Value = serde_json::from_str(line).map_err(|_| invalid_record())?;
        let obj = val.as_object().ok_or_else(invalid_record)?;
        if !obj
            .get("url")
            .or_else(|| obj.get("path"))
            .and_then(Value::as_str)
            .is_some_and(|path| !path.trim().is_empty())
        {
            return Err(invalid_record());
        }
        let status = match obj.get("status").and_then(Value::as_u64) {
            Some(status @ (0 | 100..=599)) => status as u16,
            _ => return Err(invalid_record()),
        };

        let ts_ms = obj
            .get("started_ms")
            .or_else(|| obj.get("timestamp_ms"))
            .and_then(|v| v.as_f64())
            .unwrap_or((flows.len() as f64) * 10.0);
        let ts_sec = obj
            .get("timestamp_sec")
            .or_else(|| obj.get("ts"))
            .and_then(|v| v.as_i64())
            .unwrap_or((ts_ms / 1000.0) as i64);

        let b = *base_ms.get_or_insert(ts_ms);
        let started_ms = (ts_ms - b).max(0.0);

        let duration_ms = obj
            .get("duration_ms")
            .or_else(|| obj.get("latency_ms"))
            .or_else(|| obj.get("time"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
            .max(0.0);

        let method = obj
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("POST")
            .to_ascii_uppercase();

        let (scheme, host, path, raw_query) =
            if let Some(url) = obj.get("url").and_then(|v| v.as_str()) {
                split_url(url)
            } else {
                let s = obj
                    .get("scheme")
                    .and_then(|v| v.as_str())
                    .unwrap_or("https")
                    .to_string();
                let h = obj
                    .get("host")
                    .and_then(|v| v.as_str())
                    .unwrap_or("localhost")
                    .to_string();
                let p = obj
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/")
                    .to_string();
                let q = obj
                    .get("query")
                    .and_then(|v| v.as_str())
                    .map(|x| x.to_string());
                let (path, query) = p.split_once('?').map_or((p.as_str(), q), |(path, query)| {
                    (path, Some(query.to_string()))
                });
                (s, h, path.to_string(), query)
            };

        let (path, mut req_tokens) = vault.scrub_text(&path, ts_sec);
        let query = raw_query.map(|query| {
            let (clean, tokens) = vault.scrub_query(query.trim_start_matches('?'), ts_sec);
            req_tokens.extend(tokens);
            clean
        });
        let status_text = obj
            .get("status_text")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let (status_text, mut res_tokens) = vault.scrub_text(status_text, ts_sec);
        let protocol = obj
            .get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("HTTP/1.1")
            .to_string();

        let req_headers = extract_headers(
            obj.get("req_headers")
                .or_else(|| obj.get("request_headers")),
            vault,
            ts_sec,
            &mut req_tokens,
        );
        let res_headers = extract_headers(
            obj.get("res_headers")
                .or_else(|| obj.get("response_headers")),
            vault,
            ts_sec,
            &mut res_tokens,
        );

        let req_body_raw = obj
            .get("req_body")
            .or_else(|| obj.get("request_body"))
            .and_then(value_to_string);
        let res_body_raw = obj
            .get("res_body")
            .or_else(|| obj.get("response_body"))
            .and_then(value_to_string);

        let req_bytes = req_body_raw.as_ref().map(|s| s.len()).unwrap_or(0);
        let res_bytes = res_body_raw.as_ref().map(|s| s.len()).unwrap_or(0);

        let req_body_preview = req_body_raw.map(|b| {
            let (clean, toks) = vault.scrub_request_body(&b, ts_sec);
            req_tokens.extend(toks);
            clean
        });
        let res_body_preview = res_body_raw.map(|b| {
            let (clean, toks) = vault.scrub_body(&b, ts_sec);
            res_tokens.extend(toks);
            clean
        });

        let server_ip = obj
            .get("server_ip")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let grpc_status = res_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("grpc-status"))
            .map(|h| h.value.clone());

        flows.push(Flow {
            id: flows.len() + 1,
            started_ms,
            timestamp_sec: ts_sec,
            duration_ms,
            method,
            scheme,
            host,
            path,
            query,
            protocol,
            status,
            status_text,
            req_headers,
            res_headers,
            req_body_preview,
            res_body_preview,
            req_bytes,
            res_bytes,
            server_ip,
            timings: TimingPhases {
                wait_ms: duration_ms,
                ..TimingPhases::default()
            },
            transport_fault: None,
            payload_fault: None,
            grpc_status,
            ws_close_code: None,
            ws_error: None,
            req_tokens,
            res_tokens,
        });
    }

    if flows.is_empty() {
        return Err(NxaError::HarParse(
            "jsonl contained no valid flow records".to_string(),
        ));
    }

    Ok(Capture {
        format: CaptureFormat::Jsonl,
        flows,
        dns_records: Vec::new(),
        tls_handshakes: Vec::new(),
        vault: vault.summary(),
    })
}

fn value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn extract_headers(
    val: Option<&Value>,
    vault: &mut SecretVault,
    ts_sec: i64,
    tokens: &mut Vec<String>,
) -> Vec<Header> {
    let mut out = Vec::new();
    let Some(v) = val else {
        return out;
    };
    if let Some(map) = v.as_object() {
        for (k, hv) in map {
            let raw = hv
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| hv.to_string());
            let (clean, toks) = vault.scrub_header(k, &raw, ts_sec);
            tokens.extend(toks);
            out.push(Header {
                name: k.clone(),
                value: clean,
            });
        }
    } else if let Some(arr) = v.as_array() {
        for item in arr {
            if let (Some(name), Some(value)) = (
                item.get("name").and_then(|x| x.as_str()),
                item.get("value").and_then(|x| x.as_str()),
            ) {
                let (clean, toks) = vault.scrub_header(name, value, ts_sec);
                tokens.extend(toks);
                out.push(Header {
                    name: name.to_string(),
                    value: clean,
                });
            }
        }
    }
    out
}
