use flate2::write::DeflateEncoder;
use flate2::Compression;
use nxa_core::{
    critique, diff_captures, format_critique, parse_capture, parse_capture_with_vault, AnomalyKind,
    CaptureFormat, CritiqueFocus, SecretVault,
};
use std::io::Write;

fn make_zip(filename: &str, data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    let comp = enc.finish().unwrap();
    let name = filename.as_bytes();
    let mut z = Vec::new();
    z.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
    z.extend_from_slice(&20u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&8u16.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(name);
    z.extend_from_slice(&comp);
    let cd_off = z.len() as u32;
    z.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
    z.extend_from_slice(&20u16.to_le_bytes());
    z.extend_from_slice(&20u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&8u16.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(name);
    let cd_size = (z.len() as u32) - cd_off;
    z.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&cd_size.to_le_bytes());
    z.extend_from_slice(&cd_off.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z
}

#[test]
fn v11_playwright_zip_network_parsed_and_detected() {
    let ndjson = br#"{"type":"resource-snapshot","snapshot":{"startedDateTime":"2026-12-10T10:00:00.000Z","time":25.0,"request":{"method":"POST","url":"https://app.test/graphql","httpVersion":"HTTP/2","headers":[{"name":"Authorization","value":"Bearer sk_live_pw_secret_99999"}],"bodySize":12},"response":{"status":200,"statusText":"OK","headers":[{"name":"Content-Type","value":"application/json"}],"content":{"size":60,"text":"{\"errors\":[{\"message\":\"bad\",\"extensions\":{\"code\":\"TENANT_MISMATCH\"}}]}"},"bodySize":60}}}"#;
    let zip = make_zip("trace.network", ndjson);
    let cap = parse_capture(&zip).unwrap();
    assert_eq!(cap.format, CaptureFormat::PlaywrightZip);
    assert_eq!(cap.flows.len(), 1);
    let body = cap.flows[0].res_body_preview.as_deref().unwrap();
    assert!(body.contains("TENANT_MISMATCH"));
    assert!(!body.contains("sk_live_pw_secret_99999"));
    let report = critique(&cap, CritiqueFocus::All);
    assert!(report
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::SilentHttp200Fault));
}

#[test]
fn v11_playwright_zip_embedded_har_supported() {
    let har = br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-10T10:00:00.000Z","time":10.0,"request":{"method":"GET","url":"https://api.test/ok","headers":[],"bodySize":0},"response":{"status":200,"statusText":"OK","headers":[],"content":{"size":2,"text":"{}"},"bodySize":2}}]}}"#;
    let zip = make_zip("capture.har", har);
    let cap = parse_capture(&zip).unwrap();
    assert_eq!(cap.format, CaptureFormat::PlaywrightZip);
    assert_eq!(cap.flows.len(), 1);
}

#[test]
fn v11_playwright_zip_empty_archive_errors_cleanly() {
    let zip = make_zip("readme.txt", b"hello");
    assert!(parse_capture(&zip).is_err());
}

#[test]
fn v11_har_websocket_messages_scrubbed_and_error_detected() {
    let har = br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-10T10:00:00.000Z","time":120.0,"request":{"method":"GET","url":"wss://rt.test/ws","headers":[],"bodySize":0},"response":{"status":101,"statusText":"Switching Protocols","headers":[],"content":{"size":0,"text":""},"bodySize":0},"_webSocketMessages":[{"type":"send","opcode":1,"data":"{\"token\":\"sk_live_ws_secret_123456\"}"},{"type":"receive","opcode":1,"data":"{\"error\":\"token_expired\",\"code\":\"WS_AUTH_DROP\"}"}]}]}}"#;
    let cap = parse_capture(har).unwrap();
    assert_eq!(cap.flows.len(), 1);
    let f = &cap.flows[0];
    assert!(f.ws_error.is_some());
    assert!(f.has_silent_fault());
    let body = f.res_body_preview.as_deref().unwrap();
    assert!(!body.contains("sk_live_ws_secret_123456"));
    let report = critique(&cap, CritiqueFocus::All);
    assert!(report
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::SilentHttp200Fault));
}

#[test]
fn v11_har_websocket_clean_messages_no_false_positive() {
    let har = br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-10T10:00:00.000Z","time":50.0,"request":{"method":"GET","url":"wss://rt.test/ws","headers":[],"bodySize":0},"response":{"status":101,"statusText":"Switching Protocols","headers":[],"content":{"size":0,"text":""},"bodySize":0},"_webSocketMessages":[{"type":"send","opcode":1,"data":"{\"ping\":1}"},{"type":"receive","opcode":1,"data":"{\"pong\":1}"}]}]}}"#;
    let cap = parse_capture(har).unwrap();
    assert!(cap.flows[0].ws_error.is_none());
    let report = critique(&cap, CritiqueFocus::All);
    assert!(report.anomalies.is_empty());
}

#[test]
fn v11_diff_catches_200_to_307_and_new_failing_host() {
    let good = br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-10T10:00:00.000Z","time":20.0,"request":{"method":"POST","url":"https://api.test/sync","headers":[],"bodySize":0},"response":{"status":200,"statusText":"OK","headers":[],"content":{"size":2,"text":"{}"},"bodySize":2}}]}}"#;
    let bad = br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-10T10:00:00.000Z","time":10.0,"request":{"method":"POST","url":"https://api.test/sync","headers":[],"bodySize":0},"response":{"status":307,"statusText":"Temporary Redirect","headers":[{"name":"Location","value":"https://eu.test/sync"}],"content":{"size":0,"text":""},"bodySize":0}},{"startedDateTime":"2026-12-10T10:00:00.020Z","time":15.0,"request":{"method":"POST","url":"https://eu.test/sync","headers":[],"bodySize":0},"response":{"status":403,"statusText":"Forbidden","headers":[],"content":{"size":2,"text":"{}"},"bodySize":2}}]}}"#;
    let mut vault = SecretVault::new();
    let g = parse_capture_with_vault(good, &mut vault).unwrap();
    let b = parse_capture_with_vault(bad, &mut vault).unwrap();
    let d = diff_captures(&g, &b);
    assert_eq!(d.regressions.len(), 2);
}

#[test]
fn v11_vault_preserves_screaming_snake_error_code_but_redacts_oauth_code() {
    let mut vault = SecretVault::new();
    let (s1, _) = vault.scrub_body(r#"{"code":"TENANT_MISMATCH"}"#, 0);
    assert!(s1.contains("TENANT_MISMATCH"));
    let (s2, _) = vault.scrub_body(r#"{"code":"a8f9c2d1e4b7_oauth_secret"}"#, 0);
    assert!(!s2.contains("a8f9c2d1e4b7_oauth_secret"));
    assert!(s2.contains("<SECRET:code#"));
}

#[test]
fn v11_critique_emits_at_f_refs_and_drilldown_hint() {
    let har = br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-10T10:00:00.000Z","time":10.0,"request":{"method":"POST","url":"https://api.test/graphql","headers":[],"bodySize":0},"response":{"status":200,"statusText":"OK","headers":[],"content":{"size":30,"text":"{\"errors\":[{\"message\":\"boom\"}]}"},"bodySize":30}}]}}"#;
    let cap = parse_capture(har).unwrap();
    let text = format_critique(&critique(&cap, CritiqueFocus::All));
    assert!(text.contains("@f1"));
    assert!(text.contains("Drill down: nxa inspect @f1 <file>"));
}
