use flate2::write::DeflateEncoder;
use flate2::Compression;
use nxa_core::{
    critique, diff_captures, format_critique, parse_capture, parse_capture_with_vault, AnomalyKind,
    CaptureFormat, CritiqueFocus, SecretVault,
};
use std::io::Write;

fn make_zip(filename: &str, data: &[u8]) -> Vec<u8> {
    make_archive(&[(filename, data)])
}

fn make_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut directory = Vec::new();
    for (filename, data) in files {
        let offset = archive.len() as u32;
        let name = filename.as_bytes();
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        let compressed = enc.finish().unwrap();
        let mut header = Vec::new();
        header.extend_from_slice(&20u16.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(&8u16.to_le_bytes());
        header.extend_from_slice(&0u64.to_le_bytes());
        header.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        header.extend_from_slice(&(data.len() as u32).to_le_bytes());
        header.extend_from_slice(&(name.len() as u16).to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(b"PK\x03\x04");
        archive.extend_from_slice(&header);
        archive.extend_from_slice(name);
        archive.extend_from_slice(&compressed);
        directory.extend_from_slice(b"PK\x01\x02");
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&header);
        directory.extend_from_slice(&[0; 10]);
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name);
    }
    let offset = archive.len() as u32;
    let count = files.len() as u16;
    archive.extend_from_slice(&directory);
    archive.extend_from_slice(b"PK\x05\x06");
    archive.extend_from_slice(&0u32.to_le_bytes());
    archive.extend_from_slice(&count.to_le_bytes());
    archive.extend_from_slice(&count.to_le_bytes());
    archive.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    archive.extend_from_slice(&offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
}

#[test]
fn triage_external_playwright_response_is_scrubbed_before_diagnosis() {
    let network = br#"{"type":"resource-snapshot","snapshot":{"request":{"method":"POST","url":"https://app.test/graphql"},"response":{"status":200,"content":{"mimeType":"application/json","_sha1":"abc.json"}}}}"#;
    let payload =
        br#"{"errors":[{"extensions":{"code":"TENANT_MISMATCH"}}],"token":"FAKE_RESOURCE_MARKER"}"#;
    let zip = make_archive(&[
        ("0-trace.network", network),
        ("resources/abc.json", payload),
        ("resources/unused.json", b"FAKE_UNUSED_MARKER"),
    ]);
    let cap = parse_capture(&zip).unwrap();
    let report = critique(&cap, CritiqueFocus::All);
    assert_eq!(report.failed_flows, 1);
    assert!(format_critique(&report).contains("TENANT_MISMATCH"));
    assert!(!serde_json::to_string(&cap).unwrap().contains("MARKER"));
    assert!(parse_capture(&make_zip("trace.network", network)).is_err());
}

#[test]
fn triage_playwright_keeps_aborted_requests_and_distinct_post_operations() {
    let network = br#"{"snapshot":{"request":{"method":"GET","url":"https://local.test/cancelled"},"response":{"status":-1,"_failureText":"net::ERR_EMPTY_RESPONSE"}}}
{"snapshot":{"request":{"method":"POST","url":"https://local.test/graphql","postData":{"_sha1":"first.json","text":"","mimeType":"application/json"}},"response":{"status":503}}}
{"snapshot":{"request":{"method":"POST","url":"https://local.test/graphql","postData":{"_sha1":"second.json","text":"","mimeType":"application/json"}},"response":{"status":200}}}"#;
    let zip = make_archive(&[
        ("trace.network", network),
        (
            "resources/first.json",
            br#"{"operationName":"Checkout","apiKey":"FAKE_BODY_MARKER"}"#,
        ),
        (
            "resources/second.json",
            br#"{"operationName":"FetchSettings"}"#,
        ),
    ]);
    let cap = parse_capture(&zip).unwrap();
    assert_eq!(cap.flows.len(), 3);
    assert_eq!(cap.flows[0].status, 0);
    assert_eq!(cap.flows[0].status_text, "net::ERR_EMPTY_RESPONSE");
    let report = critique(&cap, CritiqueFocus::All);
    assert_eq!(report.failed_flows, 2);
    assert!(!format_critique(&report).contains("later success"));
    let serialized = serde_json::to_string(&cap).unwrap();
    assert!(serialized.contains("Checkout") && !serialized.contains("MARKER"));
}

#[test]
fn triage_rejects_empty_malformed_and_partial_networks() {
    for data in ["", "not json", "{}", "{\"snapshot\":{}}", "{\"request\":{\"method\":\"GET\",\"url\":\"https://local.test/\"},\"response\":{\"status\":200}}\ninvalid"] {
        assert!(parse_capture(&make_zip("trace.network", data.as_bytes())).is_err());
    }
}

#[test]
fn triage_base64_and_large_json_keep_fault_evidence() {
    use base64::Engine;
    for encoding in ["", "base64"] {
        let body =
            serde_json::json!({"data":"a".repeat(2000),"success":false,"code":"PAYMENT_REFUSED"})
                .to_string();
        let text = if encoding.is_empty() {
            body
        } else {
            base64::engine::general_purpose::STANDARD.encode(body)
        };
        let har = serde_json::json!({"log":{"entries":[{
            "request":{"url":"https://app.test/pay","method":"POST"},
            "response":{"status":200,"content":{"encoding":encoding,"text":text,"mimeType":"application/json"}}
        }]}});
        let cap = parse_capture(har.to_string().as_bytes()).unwrap();
        assert!(cap.flows[0].is_failed());
        assert!(format_critique(&critique(&cap, CritiqueFocus::All)).contains("PAYMENT_REFUSED"));
    }
}

#[test]
fn triage_omitted_json_body_is_unknown_not_an_http_failure() {
    let har = br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://app.test/total"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"mimeType":"application/json","size":45}}}]}}"#;
    let cap = parse_capture(har).unwrap();
    let report = critique(&cap, CritiqueFocus::All);
    assert_eq!(report.failed_flows, 0);
    assert!(report.anomalies.is_empty());
    assert!(!report.is_clean());
    assert!(format_critique(&report).contains("export a HAR with response bodies"));
}

#[test]
fn triage_expected_success_flags_are_clean() {
    for error in ["false", "null", "0", "{}", "[]", "\"\""] {
        let record = format!(
            r#"{{"url":"https://app.test","status":200,"res_body":{{"error":{error},"errors":[],"success":true}}}}"#
        );
        let cap = parse_capture(record.as_bytes()).unwrap();
        assert!(!cap.flows[0].is_failed());
    }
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
