use crate::error::{NxaError, Result};
use crate::model::{Capture, CaptureFormat, Flow, Header, PayloadFault, TimingPhases};
use crate::vault::SecretVault;
use serde::Deserialize;

#[derive(Deserialize)]
struct HarRoot {
    log: HarLog,
}

#[derive(Deserialize)]
struct HarLog {
    #[serde(default)]
    entries: Vec<HarEntry>,
}

#[derive(Deserialize)]
pub(crate) struct HarEntry {
    #[serde(rename = "startedDateTime", default)]
    started_date_time: String,
    #[serde(default)]
    time: f64,
    request: HarRequest,
    response: HarResponse,
    #[serde(rename = "serverIPAddress")]
    server_ip_address: Option<String>,
    #[serde(default)]
    timings: Option<HarTimings>,
    #[serde(rename = "_webSocketMessages", default)]
    ws_messages: Vec<HarWsMessage>,
}

#[derive(Deserialize)]
struct HarWsMessage {
    #[serde(rename = "type", default)]
    msg_type: String,
    #[serde(default)]
    data: String,
    #[serde(default)]
    #[allow(dead_code)]
    opcode: Option<u8>,
    #[serde(default)]
    #[allow(dead_code)]
    time: Option<f64>,
}

#[derive(Deserialize)]
struct HarRequest {
    method: String,
    url: String,
    #[serde(rename = "httpVersion", default)]
    http_version: String,
    #[serde(default)]
    headers: Vec<HarNameValue>,
    #[serde(rename = "postData")]
    post_data: Option<HarPostData>,
    #[serde(rename = "bodySize", default)]
    body_size: i64,
}

#[derive(Deserialize)]
struct HarResponse {
    status: u16,
    #[serde(rename = "statusText", default)]
    status_text: String,
    #[serde(default)]
    headers: Vec<HarNameValue>,
    #[serde(default)]
    content: Option<HarContent>,
    #[serde(rename = "bodySize", default)]
    body_size: i64,
}

#[derive(Deserialize)]
struct HarNameValue {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct HarPostData {
    text: Option<String>,
}

#[derive(Deserialize)]
struct HarContent {
    #[serde(default)]
    size: i64,
    text: Option<String>,
}

#[derive(Deserialize)]
struct HarTimings {
    #[serde(default)]
    blocked: Option<f64>,
    #[serde(default)]
    dns: Option<f64>,
    #[serde(default)]
    connect: Option<f64>,
    #[serde(default)]
    ssl: Option<f64>,
    #[serde(default)]
    send: Option<f64>,
    #[serde(default)]
    wait: Option<f64>,
    #[serde(default)]
    receive: Option<f64>,
}

pub fn parse_har(bytes: &[u8], vault: &mut SecretVault) -> Result<Capture> {
    let root: HarRoot =
        serde_json::from_slice(bytes).map_err(|e| NxaError::HarParse(e.to_string()))?;
    Ok(parse_har_entries(
        root.log.entries,
        CaptureFormat::Har,
        vault,
    ))
}

pub(crate) fn parse_har_entries(
    entries: Vec<HarEntry>,
    format: CaptureFormat,
    vault: &mut SecretVault,
) -> Capture {
    let mut parsed_times: Vec<(i64, f64)> = Vec::with_capacity(entries.len());
    for entry in &entries {
        let (sec, ms_frac) = parse_iso8601_unix(&entry.started_date_time).unwrap_or((0, 0.0));
        parsed_times.push((sec, (sec as f64) * 1000.0 + ms_frac));
    }

    let min_ms = parsed_times
        .iter()
        .map(|(_, ms)| *ms)
        .filter(|ms| *ms > 0.0)
        .fold(f64::INFINITY, f64::min);
    let base_ms = if min_ms.is_finite() { min_ms } else { 0.0 };

    let mut flows = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.into_iter().enumerate() {
        let (ts_sec, abs_ms) = parsed_times[idx];
        let started_ms = if abs_ms > 0.0 {
            (abs_ms - base_ms).max(0.0)
        } else {
            idx as f64
        };

        let (scheme, host, path, raw_query) = split_url(&entry.request.url);
        let mut req_tokens = Vec::new();
        let mut res_tokens = Vec::new();

        let query = raw_query.map(|q| {
            let (sq, toks) = vault.scrub_query(&q, ts_sec);
            req_tokens.extend(toks);
            sq
        });

        let mut req_headers = Vec::with_capacity(entry.request.headers.len());
        for h in entry.request.headers {
            let (sv, toks) = vault.scrub_header(&h.name, &h.value, ts_sec);
            req_tokens.extend(toks);
            req_headers.push(Header {
                name: h.name,
                value: sv,
            });
        }

        let mut res_headers = Vec::with_capacity(entry.response.headers.len());
        let mut grpc_status = None;
        let mut expected_content_length: Option<usize> = None;
        for h in entry.response.headers {
            if h.name.eq_ignore_ascii_case("grpc-status") {
                grpc_status = Some(h.value.trim().to_string());
            }
            if h.name.eq_ignore_ascii_case("content-length") {
                if let Ok(cl) = h.value.trim().parse::<usize>() {
                    expected_content_length = Some(cl);
                }
            }
            let (sv, toks) = vault.scrub_header(&h.name, &h.value, ts_sec);
            res_tokens.extend(toks);
            res_headers.push(Header {
                name: h.name,
                value: sv,
            });
        }

        let req_body_preview = entry.request.post_data.and_then(|pd| pd.text).map(|t| {
            let (sb, toks) = vault.scrub_body(&t, ts_sec);
            req_tokens.extend(toks);
            truncate_preview(sb, 512)
        });

        let (res_body_raw_len, mut res_body_preview) = match entry.response.content {
            Some(c) => {
                let actual_len = c
                    .text
                    .as_ref()
                    .map(|t| t.len())
                    .unwrap_or_else(|| c.size.max(0) as usize);
                let preview = c.text.map(|t| {
                    let (sb, toks) = vault.scrub_body(&t, ts_sec);
                    res_tokens.extend(toks);
                    truncate_preview(sb, 1024)
                });
                (actual_len, preview)
            }
            None => (entry.response.body_size.max(0) as usize, None),
        };

        let mut ws_error: Option<String> = None;
        if !entry.ws_messages.is_empty() {
            let mut ws_snippets = Vec::new();
            for msg in &entry.ws_messages {
                let (scrubbed, toks) = vault.scrub_body(&msg.data, ts_sec);
                if msg.msg_type.eq_ignore_ascii_case("send") {
                    req_tokens.extend(toks);
                } else {
                    res_tokens.extend(toks);
                    if ws_error.is_none() {
                        ws_error = detect_ws_frame_error(&scrubbed);
                    }
                }
                if ws_snippets.len() < 4 || detect_ws_frame_error(&scrubbed).is_some() {
                    let dir = if msg.msg_type.eq_ignore_ascii_case("send") {
                        "SEND"
                    } else {
                        "RECV"
                    };
                    ws_snippets.push(format!("[WS {dir}] {}", truncate_preview(scrubbed, 160)));
                }
            }
            if !ws_snippets.is_empty() {
                let joined = ws_snippets.join(" | ");
                res_body_preview = Some(match res_body_preview {
                    Some(existing) if !existing.is_empty() => {
                        truncate_preview(format!("{existing}\n{joined}"), 1024)
                    }
                    _ => truncate_preview(joined, 1024),
                });
            }
        }

        let payload_fault = if let Some(expected) = expected_content_length {
            if expected > 0 && res_body_preview.is_some() && res_body_raw_len < expected {
                Some(PayloadFault::Truncated {
                    expected,
                    actual: res_body_raw_len,
                })
            } else {
                None
            }
        } else {
            None
        };

        let timings = match entry.timings {
            Some(t) => TimingPhases {
                blocked_ms: clamp_timing(t.blocked),
                dns_ms: clamp_timing(t.dns),
                connect_ms: clamp_timing(t.connect),
                ssl_ms: clamp_timing(t.ssl),
                send_ms: clamp_timing(t.send),
                wait_ms: clamp_timing(t.wait),
                receive_ms: clamp_timing(t.receive),
            },
            None => TimingPhases {
                wait_ms: entry.time.max(0.0),
                ..Default::default()
            },
        };

        let duration_ms = if entry.time > 0.0 {
            entry.time
        } else {
            timings.blocked_ms
                + timings.dns_ms
                + timings.connect_ms
                + timings.ssl_ms
                + timings.send_ms
                + timings.wait_ms
                + timings.receive_ms
        };

        flows.push(Flow {
            id: idx + 1,
            started_ms,
            timestamp_sec: ts_sec,
            duration_ms,
            method: entry.request.method,
            scheme,
            host,
            path,
            query,
            protocol: if entry.request.http_version.is_empty() {
                "HTTP/1.1".to_string()
            } else {
                entry.request.http_version
            },
            status: entry.response.status,
            status_text: entry.response.status_text,
            req_headers,
            res_headers,
            req_body_preview,
            res_body_preview,
            req_bytes: entry.request.body_size.max(0) as usize,
            res_bytes: res_body_raw_len,
            server_ip: entry.server_ip_address,
            timings,
            transport_fault: None,
            payload_fault,
            grpc_status,
            ws_close_code: None,
            ws_error,
            req_tokens,
            res_tokens,
        });
    }

    Capture {
        format,
        flows,
        dns_records: Vec::new(),
        tls_handshakes: Vec::new(),
        vault: vault.summary(),
    }
}

fn detect_ws_frame_error(scrubbed: &str) -> Option<String> {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(scrubbed) {
        if let Some(obj) = val.as_object() {
            if let Some(err) = obj.get("error") {
                if !err.is_null() && err.as_str().map(|s| !s.is_empty()).unwrap_or(true) {
                    return Some(truncate_preview(err.to_string(), 120));
                }
            }
            if let Some(t) = obj.get("type").and_then(|v| v.as_str()) {
                let tl = t.to_ascii_lowercase();
                if tl.contains("error") || tl.contains("auth_failed") || tl.contains("unauthorized")
                {
                    return Some(truncate_preview(scrubbed.to_string(), 120));
                }
            }
        }
    }
    let lower = scrubbed.to_ascii_lowercase();
    if lower.contains("token_expired")
        || lower.contains("auth_drop")
        || lower.contains("unauthorized")
    {
        return Some(truncate_preview(scrubbed.to_string(), 120));
    }
    None
}

fn clamp_timing(v: Option<f64>) -> f64 {
    match v {
        Some(x) if x > 0.0 => x,
        _ => 0.0,
    }
}

fn truncate_preview(s: String, max_len: usize) -> String {
    if s.len() <= max_len {
        s
    } else {
        let mut end = max_len;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &s[..end])
    }
}

pub fn split_url(url: &str) -> (String, String, String, Option<String>) {
    let (scheme, rest) = if let Some((s, r)) = url.split_once("://") {
        (s.to_string(), r)
    } else {
        ("http".to_string(), url)
    };
    let (host_port, path_query) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    let (path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (path_query.to_string(), None),
    };
    (scheme, host_port.to_string(), path, query)
}

/// Minimal zero-dependency RFC3339 / ISO8601 UTC timestamp parser returning `(unix_sec, subsec_ms)`.
pub fn parse_iso8601_unix(s: &str) -> Option<(i64, f64)> {
    // Expected: YYYY-MM-DDTHH:MM:SS(.sss)?Z
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;

    let mut ms = 0.0;
    if b.get(19) == Some(&b'.') {
        let frac_str: String = s[20..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if !frac_str.is_empty() {
            let denom = 10_f64.powi(frac_str.len() as i32);
            if let Ok(v) = frac_str.parse::<f64>() {
                ms = (v / denom) * 1000.0;
            }
        }
    }

    let days = days_from_civil(year, month, day);
    let unix_sec = days * 86400 + hour * 3600 + min * 60 + sec;
    Some((unix_sec, ms))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
