use crate::error::{NxaError, Result};
use crate::model::{Capture, CaptureFormat, Flow, Header, PayloadFault, TimingPhases};
use crate::vault::SecretVault;
use base64::Engine;
use serde::Deserialize;

#[derive(Deserialize)]
struct HarRoot {
    log: HarLog,
}

#[derive(Deserialize)]
struct HarLog {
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
    post_data: Option<HarContent>,
    #[serde(rename = "bodySize", default)]
    body_size: i64,
}

#[derive(Deserialize)]
struct HarResponse {
    status: i32,
    #[serde(rename = "_failureText")]
    failure_text: Option<String>,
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
struct HarContent {
    #[serde(default)]
    size: i64,
    text: Option<String>,
    #[serde(rename = "mimeType", default)]
    mime_type: String,
    encoding: Option<String>,
    #[serde(rename = "_sha1")]
    sha1: Option<String>,
    #[serde(rename = "_file")]
    file: Option<String>,
}

impl HarContent {
    fn resolve_text(
        &mut self,
        read_resource: &mut impl FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<()> {
        let mime = self.mime_type.to_ascii_lowercase();
        let encoding = self.encoding.as_deref().unwrap_or_default();
        let resource = self
            .sha1
            .as_ref()
            .map(|hash| format!("resources/{hash}"))
            .or_else(|| self.file.take())
            .filter(|_| self.text.as_deref().unwrap_or_default().is_empty());
        if resource.is_none() && encoding.is_empty() {
            return Ok(());
        }
        if !mime.is_empty()
            && !mime.contains("json")
            && !mime.starts_with("text/plain")
            && !mime.starts_with("text/event-stream")
            && !mime.contains("graphql")
            && !mime.contains("x-www-form-urlencoded")
        {
            self.text = None;
            return Ok(());
        }
        let bytes = if let Some(name) = resource {
            read_resource(&name)?
        } else if encoding.eq_ignore_ascii_case("base64") {
            base64::engine::general_purpose::STANDARD
                .decode(self.text.take().unwrap_or_default())
                .map_err(|_| NxaError::HarParse("invalid base64 HAR response".into()))?
        } else {
            return Err(NxaError::HarParse(
                "unsupported HAR response encoding".into(),
            ));
        };
        self.size = bytes.len() as i64;
        self.text = match String::from_utf8(bytes) {
            Ok(text) => Some(text),
            Err(_) if mime.contains("json") => {
                return Err(NxaError::HarParse("invalid UTF-8 in JSON response".into()))
            }
            Err(_) => None,
        };
        Ok(())
    }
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
    parse_har_entries(har_entries(bytes)?, CaptureFormat::Har, vault, |_| {
        Err(NxaError::HarParse(
            "external HAR response; use the complete ZIP or export with embedded content".into(),
        ))
    })
}

pub(crate) fn har_entries(bytes: &[u8]) -> Result<Vec<HarEntry>> {
    let root: HarRoot = serde_json::from_slice(bytes).map_err(|error| {
        NxaError::HarParse(format!("HAR JSON or schema error at line {}, column {}; check log.entries, request and response", error.line(), error.column()))
    })?;
    Ok(root.log.entries)
}

pub(crate) fn parse_har_entries(
    entries: Vec<HarEntry>,
    format: CaptureFormat,
    vault: &mut SecretVault,
    mut read_resource: impl FnMut(&str) -> Result<Vec<u8>>,
) -> Result<Capture> {
    if entries.is_empty() {
        return Err(NxaError::EmptyCapture);
    }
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
    for (idx, mut entry) in entries.into_iter().enumerate() {
        if entry.request.method.trim().is_empty()
            || entry.request.url.trim().is_empty()
            || !matches!(entry.response.status, -1 | 0 | 100..=599)
        {
            return Err(NxaError::HarParse(format!(
                "invalid request or response status in entry {}",
                idx + 1
            )));
        }
        let (ts_sec, abs_ms) = parsed_times[idx];
        let started_ms = if abs_ms > 0.0 {
            (abs_ms - base_ms).max(0.0)
        } else {
            idx as f64
        };

        let (scheme, host, path, raw_query) = split_url(&entry.request.url);
        let (path, mut req_tokens) = vault.scrub_text(&path, ts_sec);
        let status = entry.response.status.max(0) as u16;
        let status_text = entry
            .response
            .failure_text
            .unwrap_or(entry.response.status_text);
        let (status_text, mut res_tokens) = vault.scrub_text(&status_text, ts_sec);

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
            if h.name.eq_ignore_ascii_case("content-length") {
                if let Ok(cl) = h.value.trim().parse::<usize>() {
                    expected_content_length = Some(cl);
                }
            }
            let (sv, toks) = vault.scrub_header(&h.name, &h.value, ts_sec);
            if h.name.eq_ignore_ascii_case("grpc-status") {
                grpc_status = Some(sv.trim().to_string());
            }
            res_tokens.extend(toks);
            res_headers.push(Header {
                name: h.name,
                value: sv,
            });
        }

        if let Some(data) = &mut entry.request.post_data {
            data.resolve_text(&mut read_resource)?;
        }
        let req_body_preview = entry.request.post_data.and_then(|pd| pd.text).map(|t| {
            let (sb, toks) = vault.scrub_request_body(&t, ts_sec);
            req_tokens.extend(toks);
            truncate_preview(sb, 512)
        });

        let (res_body_raw_len, mut res_body_preview) = match entry.response.content {
            Some(mut c) => {
                c.resolve_text(&mut read_resource)?;
                let actual_len = c
                    .text
                    .as_ref()
                    .map(|t| t.len())
                    .unwrap_or_else(|| c.size.max(0) as usize);
                let preview = c.text.map(|t| {
                    let (sb, toks) = vault.scrub_body(&t, ts_sec);
                    res_tokens.extend(toks);
                    response_preview(sb)
                });
                (actual_len, preview)
            }
            None => (entry.response.body_size.max(0) as usize, None),
        };

        let mut ws_error: Option<String> = None;
        if !entry.ws_messages.is_empty() {
            let mut ws_snippets = Vec::new();
            for msg in &entry.ws_messages {
                let sending = msg.msg_type.eq_ignore_ascii_case("send");
                let (scrubbed, toks) = if sending {
                    vault.scrub_request_body(&msg.data, ts_sec)
                } else {
                    vault.scrub_body(&msg.data, ts_sec)
                };
                if sending {
                    req_tokens.extend(toks);
                } else {
                    res_tokens.extend(toks);
                    if ws_error.is_none() {
                        ws_error = detect_ws_frame_error(&scrubbed);
                    }
                }
                if ws_snippets.len() < 4 || detect_ws_frame_error(&scrubbed).is_some() {
                    let dir = if sending { "SEND" } else { "RECV" };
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
            if expected > 0
                && res_body_preview.is_some()
                && res_body_raw_len < expected
                && !entry.request.method.eq_ignore_ascii_case("HEAD")
                && !matches!(entry.response.status, 204 | 304)
                && !res_headers.iter().any(|header| {
                    header.name.eq_ignore_ascii_case("content-encoding")
                        && !header.value.eq_ignore_ascii_case("identity")
                })
            {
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
            status,
            status_text,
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

    Ok(Capture {
        format,
        flows,
        dns_records: Vec::new(),
        tls_handshakes: Vec::new(),
        vault: vault.summary(),
    })
}

fn detect_ws_frame_error(scrubbed: &str) -> Option<String> {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(scrubbed) {
        if let Some(obj) = val.as_object() {
            if crate::model::json_has_error(&val) {
                return Some(truncate_preview(scrubbed.to_string(), 120));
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

pub(super) fn response_preview(body: String) -> String {
    use serde_json::Value;
    if body.len() > 1024 {
        if let Ok(mut value) = serde_json::from_str::<Value>(&body) {
            if crate::model::json_has_error(&value) {
                let mut sample = serde_json::Map::new();
                for key in ["code", "success", "ok", "error", "errors", "message"] {
                    if let Some(field) = value.get_mut(key) {
                        if let Some(items) = field.as_array_mut() {
                            items.truncate(1);
                        }
                        let text = field.to_string();
                        let preview = if text.len() <= 180 {
                            field.take()
                        } else if key == "errors" {
                            serde_json::json!([truncate_preview(field[0].to_string(), 160)])
                        } else {
                            Value::String(truncate_preview(text, 120))
                        };
                        sample.insert(key.to_string(), preview);
                    }
                }
                return Value::Object(sample).to_string();
            }
        }
    }
    truncate_preview(body, 1024)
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
    let url = url.split('#').next().unwrap_or_default();
    let (url, query) = match url.split_once('?') {
        Some((base, query)) => (base, Some(query.to_string())),
        None => (url, None),
    };
    let (scheme, rest) = if let Some((s, r)) = url.split_once("://") {
        (s.to_string(), r)
    } else {
        ("http".to_string(), url)
    };
    let (host_port, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    let host = host_port.rsplit('@').next().unwrap_or_default();
    (scheme, host.to_string(), path.to_string(), query)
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
