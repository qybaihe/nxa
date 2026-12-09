//! Pure-Rust zero-dependency TLS record & handshake inspector.

#[derive(Debug, Clone, Default)]
pub struct TlsInspect {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub version: Option<String>,
    pub cipher_suite: Option<String>,
    pub alert: Option<String>,
}

pub fn inspect_tls_records(data: &[u8], out: &mut TlsInspect) -> bool {
    let mut off = 0;
    let mut found = false;

    while off + 5 <= data.len() {
        let content_type = data[off];
        let major = data[off + 1];
        let minor = data[off + 2];
        let rec_len = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
        if major != 3 || minor > 4 || rec_len == 0 || rec_len > 16384 + 2048 {
            break;
        }
        if off + 5 + rec_len > data.len() {
            break;
        }
        let payload = &data[off + 5..off + 5 + rec_len];
        match content_type {
            21 => {
                // Alert record
                found = true;
                if payload.len() >= 2 {
                    let level = match payload[0] {
                        1 => "warning",
                        2 => "fatal",
                        _ => "unknown",
                    };
                    let desc = tls_alert_name(payload[1]);
                    out.alert = Some(format!("{level}:{desc}"));
                }
            }
            22 => {
                // Handshake record
                found = true;
                parse_handshake(payload, out);
            }
            _ => {}
        }
        off += 5 + rec_len;
    }

    found
}

fn parse_handshake(payload: &[u8], out: &mut TlsInspect) {
    if payload.len() < 4 {
        return;
    }
    let hs_type = payload[0];
    let hs_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let body = payload.get(4..4 + hs_len).unwrap_or(&payload[4..]);

    match hs_type {
        1 => parse_client_hello(body, out),
        2 => parse_server_hello(body, out),
        _ => {}
    }
}

fn parse_client_hello(body: &[u8], out: &mut TlsInspect) {
    // version(2) + random(32) + session_id_len(1)
    if body.len() < 35 {
        return;
    }
    let mut off = 34;
    let sid_len = body[off] as usize;
    off += 1 + sid_len;
    if off + 2 > body.len() {
        return;
    }
    let cs_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2 + cs_len;
    if off + 1 > body.len() {
        return;
    }
    let comp_len = body[off] as usize;
    off += 1 + comp_len;
    if off + 2 > body.len() {
        return;
    }
    let ext_total = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    let ext_end = (off + ext_total).min(body.len());

    while off + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[off], body[off + 1]]);
        let ext_len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + ext_len > ext_end {
            break;
        }
        let ext_data = &body[off..off + ext_len];
        match ext_type {
            0x0000 => {
                // SNI (server_name)
                if ext_data.len() >= 5 {
                    let name_type = ext_data[2];
                    let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                    if name_type == 0 && 5 + name_len <= ext_data.len() {
                        out.sni =
                            Some(String::from_utf8_lossy(&ext_data[5..5 + name_len]).to_string());
                    }
                }
            }
            0x0010 => {
                // ALPN
                if ext_data.len() >= 2 {
                    let mut aoff = 2;
                    while aoff < ext_data.len() {
                        let plen = ext_data[aoff] as usize;
                        aoff += 1;
                        if aoff + plen <= ext_data.len() {
                            out.alpn.push(
                                String::from_utf8_lossy(&ext_data[aoff..aoff + plen]).to_string(),
                            );
                        }
                        aoff += plen;
                    }
                }
            }
            0x002b => {
                // supported_versions
                if ext_data.len() >= 3 {
                    let mut voff = 1;
                    while voff + 2 <= ext_data.len() {
                        let ver = u16::from_be_bytes([ext_data[voff], ext_data[voff + 1]]);
                        if ver == 0x0304 && out.version.is_none() {
                            out.version = Some("TLS 1.3".to_string());
                        }
                        voff += 2;
                    }
                }
            }
            _ => {}
        }
        off += ext_len;
    }
}

fn parse_server_hello(body: &[u8], out: &mut TlsInspect) {
    if body.len() < 35 {
        return;
    }
    let legacy_ver = u16::from_be_bytes([body[0], body[1]]);
    out.version = Some(tls_version_name(legacy_ver).to_string());

    let mut off = 34;
    let sid_len = body[off] as usize;
    off += 1 + sid_len;
    if off + 3 > body.len() {
        return;
    }
    let cs = u16::from_be_bytes([body[off], body[off + 1]]);
    out.cipher_suite = Some(format!("0x{:04x}", cs));
    off += 3; // cipher_suite(2) + compression_method(1)

    if off + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 2;
        let ext_end = (off + ext_total).min(body.len());
        while off + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[off], body[off + 1]]);
            let ext_len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
            off += 4;
            if off + ext_len > ext_end {
                break;
            }
            if ext_type == 0x002b && ext_len == 2 {
                let ver = u16::from_be_bytes([body[off], body[off + 1]]);
                out.version = Some(tls_version_name(ver).to_string());
            }
            off += ext_len;
        }
    }
}

fn tls_version_name(v: u16) -> &'static str {
    match v {
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "TLS",
    }
}

fn tls_alert_name(code: u8) -> &'static str {
    match code {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        112 => "unrecognized_name",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => "alert_unknown",
    }
}
