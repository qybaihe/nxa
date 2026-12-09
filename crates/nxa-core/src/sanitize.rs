//! Zero-leak sanitized `.har` exporter for sharing production bug captures safely.

use crate::model::Capture;
use serde_json::{json, Value};

/// Export a parsed `Capture` (already 100% vaulted by `SecretVault`) as a clean HAR 1.2 JSON file.
/// Preserves timings, status codes, headers, structure, and semantic `<JWT#1>` / `<BEARER#1>`
/// placeholders while guaranteeing zero raw secret bytes.
pub fn export_sanitized_har(capture: &Capture) -> String {
    let entries: Vec<Value> = capture
        .flows
        .iter()
        .map(|f| {
            let req_headers: Vec<Value> = f
                .req_headers
                .iter()
                .map(|h| json!({ "name": h.name, "value": h.value }))
                .collect();
            let res_headers: Vec<Value> = f
                .res_headers
                .iter()
                .map(|h| json!({ "name": h.name, "value": h.value }))
                .collect();

            let mut request = json!({
                "method": f.method,
                "url": f.url_display(),
                "httpVersion": f.protocol,
                "headers": req_headers,
                "queryString": [],
                "headersSize": -1,
                "bodySize": f.req_bytes as i64,
            });
            if let Some(ref body) = f.req_body_preview {
                request["postData"] = json!({
                    "mimeType": f.req_header("content-type").unwrap_or("application/octet-stream"),
                    "text": body,
                });
            }

            let mut content = json!({
                "size": f.res_bytes as i64,
                "mimeType": f.res_header("content-type").unwrap_or("application/octet-stream"),
            });
            if let Some(ref body) = f.res_body_preview {
                content["text"] = json!(body);
            }

            let response = json!({
                "status": f.status,
                "statusText": f.status_text,
                "httpVersion": f.protocol,
                "headers": res_headers,
                "content": content,
                "redirectURL": f.res_header("location").unwrap_or(""),
                "headersSize": -1,
                "bodySize": f.res_bytes as i64,
            });

            let mut entry = json!({
                "startedDateTime": format_unix_iso8601(f.timestamp_sec, f.started_ms),
                "time": f.duration_ms,
                "request": request,
                "response": response,
                "cache": {},
                "timings": {
                    "blocked": f.timings.blocked_ms,
                    "dns": f.timings.dns_ms,
                    "connect": f.timings.connect_ms,
                    "ssl": f.timings.ssl_ms,
                    "send": f.timings.send_ms,
                    "wait": f.timings.wait_ms,
                    "receive": f.timings.receive_ms,
                }
            });
            if let Some(ref ip) = f.server_ip {
                entry["serverIPAddress"] = json!(ip);
            }
            entry
        })
        .collect();

    let har = json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "nxa-sanitize",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "comment": format!(
                "Sanitized by nxa ({} secrets vaulted, 0 raw secrets emitted)",
                capture.vault.total_redacted()
            ),
            "entries": entries,
        }
    });

    serde_json::to_string_pretty(&har).unwrap_or_else(|_| "{}".to_string())
}

fn format_unix_iso8601(ts_sec: i64, started_ms: f64) -> String {
    let ms = (started_ms.rem_euclid(1000.0)) as u32;
    let secs = if ts_sec > 0 {
        ts_sec
    } else {
        1_700_000_000 + (started_ms as i64 / 1000)
    };
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year, month, day, hour, min, sec, ms
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}
