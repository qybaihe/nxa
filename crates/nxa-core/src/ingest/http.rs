//! Pure-Rust HTTP/1.x, cleartext HTTP/2 (h2c / gRPC), and WebSocket stream parser.

use crate::model::{Header, PayloadFault};
use crate::vault::SecretVault;
use flate2::read::{DeflateDecoder, GzDecoder};
use std::io::Read;

#[derive(Debug, Clone)]
pub struct ParsedHttpExchange {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub host: String,
    pub protocol: String,
    pub status: u16,
    pub status_text: String,
    pub req_headers: Vec<Header>,
    pub res_headers: Vec<Header>,
    pub req_body_preview: Option<String>,
    pub res_body_preview: Option<String>,
    pub req_bytes: usize,
    pub res_bytes: usize,
    pub payload_fault: Option<PayloadFault>,
    pub grpc_status: Option<String>,
    pub ws_close_code: Option<u16>,
    pub req_tokens: Vec<String>,
    pub res_tokens: Vec<String>,
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub fn parse_http_stream(
    client_bytes: &[u8],
    server_bytes: &[u8],
    default_host: &str,
    now_sec: i64,
    vault: &mut SecretVault,
) -> Vec<ParsedHttpExchange> {
    if client_bytes.starts_with(H2_PREFACE) {
        return parse_h2c_stream(client_bytes, server_bytes, default_host);
    }

    let mut exchanges = Vec::new();
    let mut req_off = 0;
    let mut res_off = 0;

    while req_off < client_bytes.len() {
        let Some((req, next_req_off)) = parse_http1_request(&client_bytes[req_off..]) else {
            break;
        };
        req_off += next_req_off;

        let (res, next_res_off) = if res_off < server_bytes.len() {
            match parse_http1_response(&server_bytes[res_off..]) {
                Some((r, n)) => (Some(r), n),
                None => (None, 0),
            }
        } else {
            (None, 0)
        };
        res_off += next_res_off;

        let mut res_tokens = Vec::new();

        let (path, raw_query) = match req.path.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (req.path.clone(), None),
        };
        let (path, mut req_tokens) = vault.scrub_text(&path, now_sec);
        let query = raw_query.map(|q| {
            let (sq, toks) = vault.scrub_query(&q, now_sec);
            req_tokens.extend(toks);
            sq
        });

        let mut host = default_host.to_string();
        let mut req_headers = Vec::new();
        for (name, val) in req.headers {
            if name.eq_ignore_ascii_case("host") && !val.is_empty() {
                host = val.clone();
            }
            let (sv, toks) = vault.scrub_header(&name, &val, now_sec);
            req_tokens.extend(toks);
            req_headers.push(Header { name, value: sv });
        }

        let req_body_preview = if !req.body.is_empty() {
            let s = String::from_utf8_lossy(&req.body).to_string();
            let (sb, toks) = vault.scrub_request_body(&s, now_sec);
            req_tokens.extend(toks);
            Some(truncate(sb, 512))
        } else {
            None
        };

        let (
            status,
            status_text,
            res_headers,
            res_body_preview,
            res_bytes,
            payload_fault,
            grpc_status,
            ws_close_code,
        ) = if let Some(r) = res {
            let mut rh = Vec::new();
            let mut gs = None;
            for (name, val) in r.headers {
                let (sv, toks) = vault.scrub_header(&name, &val, now_sec);
                if name.eq_ignore_ascii_case("grpc-status") {
                    gs = Some(sv.trim().to_string());
                }
                res_tokens.extend(toks);
                rh.push(Header { name, value: sv });
            }
            let ws_code = if r.status == 101 && res_off < server_bytes.len() {
                detect_ws_close_code(&server_bytes[res_off..])
            } else {
                None
            };
            let preview = if !r.body.is_empty() {
                let s = String::from_utf8_lossy(&r.body).to_string();
                let (sb, toks) = vault.scrub_body(&s, now_sec);
                res_tokens.extend(toks);
                Some(super::har::response_preview(sb))
            } else {
                None
            };
            (
                r.status,
                vault.scrub_text(&r.reason, now_sec).0,
                rh,
                preview,
                r.body.len(),
                r.payload_fault,
                gs,
                ws_code,
            )
        } else {
            (0, String::new(), Vec::new(), None, 0, None, None, None)
        };

        exchanges.push(ParsedHttpExchange {
            method: req.method,
            path,
            query,
            host,
            protocol: format!("HTTP/1.{}", req.version),
            status,
            status_text,
            req_headers,
            res_headers,
            req_body_preview,
            res_body_preview,
            req_bytes: req.body.len(),
            res_bytes,
            payload_fault,
            grpc_status,
            ws_close_code,
            req_tokens,
            res_tokens,
        });

        // If WebSocket upgraded, remaining bytes are frames, not HTTP/1.x requests
        if status == 101 {
            break;
        }
    }

    exchanges
}

struct RawReq {
    method: String,
    path: String,
    version: u8,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct RawRes {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    payload_fault: Option<PayloadFault>,
}

fn parse_http1_request(buf: &[u8]) -> Option<(RawReq, usize)> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let body_start = match req.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return None,
    };
    let method = req.method?.to_string();
    let path = req.path?.to_string();
    let version = req.version.unwrap_or(1);

    let mut hdrs = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for h in req.headers.iter() {
        let name = h.name.to_string();
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        if name.eq_ignore_ascii_case("content-length") {
            content_len = val.parse().ok();
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        hdrs.push((name, val));
    }

    let rest = &buf[body_start..];
    let (body, consumed) = if is_chunked {
        match decode_chunked(rest) {
            Ok((b, c)) => (b, body_start + c),
            Err(_) => (rest.to_vec(), buf.len()),
        }
    } else if let Some(cl) = content_len {
        let take = cl.min(rest.len());
        (rest[..take].to_vec(), body_start + take)
    } else {
        (Vec::new(), body_start)
    };

    Some((
        RawReq {
            method,
            path,
            version,
            headers: hdrs,
            body,
        },
        consumed,
    ))
}

fn parse_http1_response(buf: &[u8]) -> Option<(RawRes, usize)> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut res = httparse::Response::new(&mut headers);
    let body_start = match res.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return None,
    };
    let status = res.code?;
    let reason = res.reason.unwrap_or("").to_string();

    let mut hdrs = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut encoding = None;
    for h in res.headers.iter() {
        let name = h.name.to_string();
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        if name.eq_ignore_ascii_case("content-length") {
            content_len = val.parse().ok();
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        if name.eq_ignore_ascii_case("content-encoding") {
            encoding = Some(val.to_ascii_lowercase());
        }
        hdrs.push((name, val));
    }

    let rest = &buf[body_start..];
    let mut fault = None;
    let (raw_body, consumed) = if is_chunked {
        match decode_chunked(rest) {
            Ok((b, c)) => (b, body_start + c),
            Err(_) => {
                fault = Some(PayloadFault::MalformedChunked);
                (rest.to_vec(), buf.len())
            }
        }
    } else if let Some(cl) = content_len {
        if rest.len() < cl {
            fault = Some(PayloadFault::Truncated {
                expected: cl,
                actual: rest.len(),
            });
            (rest.to_vec(), buf.len())
        } else {
            (rest[..cl].to_vec(), body_start + cl)
        }
    } else if status == 101 || status == 204 || status == 304 {
        (Vec::new(), body_start)
    } else {
        (rest.to_vec(), buf.len())
    };

    let body = match encoding.as_deref() {
        Some("gzip") if !raw_body.is_empty() => {
            let mut dec = GzDecoder::new(&raw_body[..]);
            let mut out = Vec::new();
            match dec.read_to_end(&mut out) {
                Ok(_) => out,
                Err(e) => {
                    fault = Some(PayloadFault::DecompressionFailed(format!("gzip: {e}")));
                    raw_body
                }
            }
        }
        Some("deflate") if !raw_body.is_empty() => {
            let mut dec = DeflateDecoder::new(&raw_body[..]);
            let mut out = Vec::new();
            match dec.read_to_end(&mut out) {
                Ok(_) => out,
                Err(e) => {
                    fault = Some(PayloadFault::DecompressionFailed(format!("deflate: {e}")));
                    raw_body
                }
            }
        }
        _ => raw_body,
    };

    Some((
        RawRes {
            status,
            reason,
            headers: hdrs,
            body,
            payload_fault: fault,
        },
        consumed,
    ))
}

fn decode_chunked(buf: &[u8]) -> std::result::Result<(Vec<u8>, usize), ()> {
    let mut out = Vec::new();
    let mut off = 0;
    loop {
        let crlf = find_crlf(&buf[off..]).ok_or(())?;
        let line = std::str::from_utf8(&buf[off..off + crlf]).map_err(|_| ())?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;
        off += crlf + 2;
        if size == 0 {
            if off + 2 <= buf.len() && &buf[off..off + 2] == b"\r\n" {
                off += 2;
            }
            return Ok((out, off));
        }
        if off + size + 2 > buf.len() {
            return Err(());
        }
        out.extend_from_slice(&buf[off..off + size]);
        off += size + 2;
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn detect_ws_close_code(buf: &[u8]) -> Option<u16> {
    let mut off = 0;
    while off + 2 <= buf.len() {
        let opcode = buf[off] & 0x0F;
        let masked = (buf[off + 1] & 0x80) != 0;
        let mut len = (buf[off + 1] & 0x7F) as usize;
        off += 2;
        if len == 126 {
            if off + 2 > buf.len() {
                break;
            }
            len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
            off += 2;
        } else if len == 127 {
            if off + 8 > buf.len() {
                break;
            }
            len = u64::from_be_bytes(buf[off..off + 8].try_into().ok()?) as usize;
            off += 8;
        }
        if masked {
            off += 4;
        }
        if opcode == 8 && len >= 2 && off + 2 <= buf.len() {
            return Some(u16::from_be_bytes([buf[off], buf[off + 1]]));
        }
        off = off.saturating_add(len);
    }
    None
}

fn parse_h2c_stream(
    client_bytes: &[u8],
    server_bytes: &[u8],
    default_host: &str,
) -> Vec<ParsedHttpExchange> {
    // Lightweight cleartext HTTP/2 frame scanner for HEADERS and grpc-status
    let mut grpc_status = None;
    let mut off = 0;
    while off + 9 <= server_bytes.len() {
        let len = ((server_bytes[off] as usize) << 16)
            | ((server_bytes[off + 1] as usize) << 8)
            | (server_bytes[off + 2] as usize);
        let ftype = server_bytes[off + 3];
        off += 9;
        if off + len > server_bytes.len() {
            break;
        }
        if ftype == 0x01 {
            // HEADERS frame — scan for literal "grpc-status"
            let payload = &server_bytes[off..off + len];
            if let Some(pos) = find_subslice(payload, b"grpc-status") {
                let after = &payload[pos + 11..];
                if let Some(code_byte) = after.iter().copied().find(|b| b.is_ascii_digit()) {
                    grpc_status = Some((code_byte as char).to_string());
                }
            }
        }
        off += len;
    }

    vec![ParsedHttpExchange {
        method: "POST".to_string(),
        path: "/h2c".to_string(),
        query: None,
        host: default_host.to_string(),
        protocol: "HTTP/2".to_string(),
        status: 200,
        status_text: "OK".to_string(),
        req_headers: Vec::new(),
        res_headers: Vec::new(),
        req_body_preview: None,
        res_body_preview: None,
        req_bytes: client_bytes.len(),
        res_bytes: server_bytes.len(),
        payload_fault: None,
        grpc_status,
        ws_close_code: None,
        req_tokens: Vec::new(),
        res_tokens: Vec::new(),
    }]
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn truncate(s: String, max_len: usize) -> String {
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
