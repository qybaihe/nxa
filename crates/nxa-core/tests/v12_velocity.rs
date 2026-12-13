use nxa_core::{
    critique, discover_repo_root, extract_signal_tokens, format_critique, locate_code_pointers,
    parse_capture, AnomalyKind, CritiqueFocus,
};
use serde_json::json;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

fn make_har(entries: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "test", "version": "1.2" },
            "entries": entries
        }
    }))
    .unwrap()
}

fn entry(
    method: &str,
    url: &str,
    req_headers: serde_json::Value,
    req_body: Option<&str>,
    status: u16,
    res_headers: serde_json::Value,
    res_body: Option<&str>,
) -> serde_json::Value {
    let mut req = json!({
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": req_headers,
        "bodySize": req_body.map(|s| s.len()).unwrap_or(0)
    });
    if let Some(b) = req_body {
        req["postData"] = json!({ "text": b });
    }
    json!({
        "startedDateTime": "2026-12-13T10:00:00.000Z",
        "time": 42.0,
        "request": req,
        "response": {
            "status": status,
            "statusText": "ERR",
            "httpVersion": "HTTP/1.1",
            "headers": res_headers,
            "content": { "size": res_body.map(|s| s.len()).unwrap_or(0), "text": res_body },
            "bodySize": res_body.map(|s| s.len()).unwrap_or(0)
        },
        "timings": { "blocked": 0, "dns": 0, "connect": 5, "ssl": 0, "send": 1, "wait": 35, "receive": 1 }
    })
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nxa_v12_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn detects_multipart_missing_boundary() {
    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v1/uploads",
        json!([{"name": "Content-Type", "value": "multipart/form-data"}]),
        Some("--boundary\r\nContent-Disposition: form-data; name=\"file\""),
        400,
        json!([{"name": "Content-Type", "value": "application/json"}]),
        Some(r#"{"error":"Multipart: Boundary not found"}"#)
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(rep
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::ContentTypeBodyMismatch));
    assert!(format_critique(&rep).contains("missing boundary"));
}

#[test]
fn ignores_valid_multipart_with_boundary() {
    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v1/uploads",
        json!([{"name": "Content-Type", "value": "multipart/form-data; boundary=----WebKitFormBoundary123"}]),
        Some("------WebKitFormBoundary123\r\n"),
        200,
        json!([]),
        Some(r#"{"ok":true}"#)
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(!rep
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::ContentTypeBodyMismatch));
}

#[test]
fn detects_json_body_sent_as_text_plain() {
    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v1/orders",
        json!([{"name": "Content-Type", "value": "text/plain;charset=UTF-8"}]),
        Some(r#"{"sku":"abc","qty":2}"#),
        415,
        json!([]),
        Some(r#"{"error":"Unsupported Media Type"}"#)
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(rep
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::ContentTypeBodyMismatch));
}

#[test]
fn detects_json_body_with_missing_content_type() {
    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v1/orders",
        json!([]),
        Some(r#"{"sku":"abc","qty":2}"#),
        400,
        json!([]),
        Some(r#"{"error":"Expected JSON"}"#)
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(rep
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::ContentTypeBodyMismatch));
}

#[test]
fn detects_form_urlencoded_sent_as_application_json() {
    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v1/login",
        json!([{"name": "Content-Type", "value": "application/json"}]),
        Some("username=alice&grant_type=password"),
        400,
        json!([]),
        Some(r#"{"error":"Invalid JSON"}"#)
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(rep
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::ContentTypeBodyMismatch));
}

#[test]
fn detects_fastapi_pydantic_schema_reject_and_camel_snake_mismatch() {
    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v2/invoices",
        json!([{"name": "Content-Type", "value": "application/json"}]),
        Some(r#"{"customerId":"cus_123","amountCents":5000}"#),
        422,
        json!([{"name": "Content-Type", "value": "application/json"}]),
        Some(
            r#"{"detail":[{"loc":["body","customer_id"],"msg":"Field required","type":"missing"}]}"#
        )
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    let a = rep
        .anomalies
        .iter()
        .find(|a| a.kind == AnomalyKind::SchemaValidationReject)
        .expect("should detect SchemaValidationReject");
    assert!(a.evidence.contains("customerId"));
    assert!(a.evidence.contains("customer_id"));
}

#[test]
fn detects_zod_schema_validation_reject() {
    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v2/users",
        json!([{"name": "Content-Type", "value": "application/json"}]),
        Some(r#"{"emailAddress":"a@b.com"}"#),
        400,
        json!([]),
        Some(r#"{"issues":[{"path":["email_address"],"message":"Required"}]}"#)
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    let a = rep
        .anomalies
        .iter()
        .find(|a| a.kind == AnomalyKind::SchemaValidationReject)
        .unwrap();
    assert!(a.title.contains("emailAddress"));
    assert!(a.title.contains("email_address"));
}

#[test]
fn detects_stripe_param_validation_reject() {
    let har = make_har(json!([entry(
        "POST",
        "https://api.stripe.test/v1/charges",
        json!([{"name": "Content-Type", "value": "application/json"}]),
        Some(r#"{"paymentMethod":"pm_123"}"#),
        400,
        json!([]),
        Some(
            r#"{"error":{"param":"payment_method","message":"Missing required param: payment_method"}}"#
        )
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(rep
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::SchemaValidationReject));
}

#[test]
fn detects_nestjs_message_array_validation_reject() {
    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v1/projects",
        json!([{"name": "Content-Type", "value": "application/json"}]),
        Some(r#"{"projectName":"demo"}"#),
        400,
        json!([]),
        Some(r#"{"statusCode":400,"message":["project_name should not be empty"]}"#)
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(rep
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::SchemaValidationReject));
}

#[test]
fn detects_redirect_loop_301_proto_mismatch() {
    let e = |ms: u32| {
        let mut v = entry(
            "GET",
            "http://app.example.test/dashboard",
            json!([]),
            None,
            301,
            json!([{"name": "Location", "value": "https://app.example.test/dashboard"}]),
            None,
        );
        v["startedDateTime"] = json!(format!("2026-12-13T10:00:00.{ms:03}Z"));
        v
    };
    let har = make_har(json!([e(10), e(40), e(70), e(100)]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    let a = rep
        .anomalies
        .iter()
        .find(|a| a.kind == AnomalyKind::RedirectLoopOrProtoMismatch)
        .expect("should detect redirect loop");
    assert!(a.title.contains("X-Forwarded-Proto"));
}

#[test]
fn detects_421_misdirected_request() {
    let har = make_har(json!([entry(
        "GET",
        "https://tenant-b.example.test/api/me",
        json!([]),
        None,
        421,
        json!([]),
        Some("Misdirected Request")
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(rep
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::RedirectLoopOrProtoMismatch));
}

#[test]
fn fused_evidence_inlines_headers_and_scrubbed_payload() {
    let secret = "sk_synth_supersecret999888777666555";
    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v2/billing/checkout",
        json!([
            {"name": "Authorization", "value": format!("Bearer {secret}")},
            {"name": "X-Workspace-Slug", "value": "acme-staging"},
            {"name": "Content-Type", "value": "application/json"}
        ]),
        Some(r#"{"operationName":"CreateCheckout"}"#),
        200,
        json!([{"name": "Content-Type", "value": "application/json"}]),
        Some(
            r#"{"errors":[{"message":"Tenant mismatch","extensions":{"code":"TENANT_MISMATCH"}}]}"#
        )
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    let text = format_critique(&rep);
    assert!(text.contains("Headers:"));
    assert!(text.contains("X-Workspace-Slug"));
    assert!(text.contains("Payload:"));
    assert!(text.contains("TENANT_MISMATCH"));
    assert!(!text.contains(secret), "secret leaked in fused evidence!");
}

#[test]
fn locator_pinpoints_client_and_server_files() {
    let dir = temp_dir("locator");
    fs::write(dir.join("package.json"), r#"{"name":"demo"}"#).unwrap();
    fs::create_dir_all(dir.join("client/headers")).unwrap();
    fs::create_dir_all(dir.join("server/routes")).unwrap();
    fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();

    fs::write(
        dir.join("client/headers/workspace.ts"),
        "export function buildHeaders() {\n  return { 'X-Workspace-Slug': 'wrong-slug' };\n}\n",
    )
    .unwrap();
    fs::write(
        dir.join("server/routes/checkout.ts"),
        "app.post('/v2/billing/checkout', (req, res) => {\n  if (bad) return res.json({ code: 'TENANT_MISMATCH' });\n});\n",
    )
    .unwrap();
    // Distractor in node_modules must be skipped
    fs::write(
        dir.join("node_modules/pkg/index.js"),
        "const x = 'X-Workspace-Slug /v2/billing/checkout TENANT_MISMATCH';\n",
    )
    .unwrap();

    let har = make_har(json!([entry(
        "POST",
        "https://api.example.test/v2/billing/checkout",
        json!([{"name": "X-Workspace-Slug", "value": "wrong-slug"}]),
        None,
        200,
        json!([]),
        Some(r#"{"errors":[{"extensions":{"code":"TENANT_MISMATCH"}}]}"#)
    )]));
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    let tokens = extract_signal_tokens(&cap, &rep.anomalies);
    assert!(tokens.iter().any(|t| t.token == "/v2/billing/checkout"));
    assert!(tokens.iter().any(|t| t.token == "X-Workspace-Slug"));
    assert!(tokens.iter().any(|t| t.token == "TENANT_MISMATCH"));

    let ptrs = locate_code_pointers(&cap, &rep.anomalies, &dir, 5);
    assert!(ptrs
        .iter()
        .any(|p| p.file == "client/headers/workspace.ts" && p.line == 2));
    assert!(ptrs.iter().any(|p| p.file == "server/routes/checkout.ts"));
    assert!(!ptrs.iter().any(|p| p.file.contains("node_modules")));

    assert_eq!(
        discover_repo_root(&dir.join("client/headers/workspace.ts")),
        Some(dir.clone())
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn focus_filtering_includes_new_detectors() {
    assert!(AnomalyKind::ContentTypeBodyMismatch.matches_focus(CritiqueFocus::Transport));
    assert!(AnomalyKind::SchemaValidationReject.matches_focus(CritiqueFocus::Transport));
    assert!(AnomalyKind::RedirectLoopOrProtoMismatch.matches_focus(CritiqueFocus::Auth));
    assert!(AnomalyKind::RedirectLoopOrProtoMismatch.matches_focus(CritiqueFocus::Transport));
    assert!(!AnomalyKind::ContentTypeBodyMismatch.matches_focus(CritiqueFocus::Cors));
}
