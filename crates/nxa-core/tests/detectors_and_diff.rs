use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nxa_core::{
    critique, diff_captures, format_critique, format_diff, parse_capture, parse_capture_with_vault,
    AnomalyKind, CritiqueFocus, SecretVault,
};
use serde_json::json;

fn make_jwt(sub: &str, exp: i64) -> String {
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let p = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#));
    format!("{h}.{p}.sigXYZ123")
}

#[test]
fn clean_capture_produces_zero_noise_single_line() {
    let har = serde_json::to_vec(&json!({
        "log": {
            "version": "1.2",
            "entries": [{
                "startedDateTime": "2026-12-09T12:00:00.000Z",
                "time": 25.0,
                "request": {
                    "method": "GET",
                    "url": "https://api.example.test/health",
                    "httpVersion": "HTTP/2.0",
                    "headers": [{"name": "Authorization", "value": "Bearer super_secret_token_value"}],
                    "bodySize": 0
                },
                "response": {
                    "status": 200,
                    "statusText": "OK",
                    "headers": [],
                    "content": {"size": 11, "text": r#"{"ok":true}"#},
                    "bodySize": 11
                },
                "timings": {"wait": 25}
            }]
        }
    }))
    .unwrap();

    let cap = parse_capture(&har).unwrap();
    let report = critique(&cap, CritiqueFocus::All);
    assert!(report.anomalies.is_empty());
    let text = format_critique(&report);
    assert!(text.starts_with("OK: 1 flows clean (0 anomalies, 1 secrets vaulted)"));
    assert!(!text.contains("super_secret_token_value"));
}

#[test]
fn diff_detects_status_and_header_regression_with_shared_vault() {
    let now = 1_796_817_600_i64;
    let tok_ok = make_jwt("u1", now + 600);
    let tok_exp = make_jwt("u1", now - 30);

    let good_har = serde_json::to_vec(&json!({
        "log": {
            "entries": [{
                "startedDateTime": "2026-12-09T12:00:00.000Z",
                "time": 40.0,
                "request": {
                    "method": "GET",
                    "url": "https://api.example.test/api/v1/orders/9812",
                    "headers": [
                        {"name": "Authorization", "value": format!("Bearer {tok_ok}")},
                        {"name": "X-Tenant-Id", "value": "acme"}
                    ],
                    "bodySize": 0
                },
                "response": { "status": 200, "statusText": "OK", "headers": [], "bodySize": 10 },
                "timings": {"wait": 40}
            }]
        }
    }))
    .unwrap();

    let bad_har = serde_json::to_vec(&json!({
        "log": {
            "entries": [{
                "startedDateTime": "2026-12-09T12:00:00.000Z",
                "time": 45.0,
                "request": {
                    "method": "GET",
                    "url": "https://api.example.test/api/v1/orders/4421",
                    "headers": [
                        {"name": "Authorization", "value": format!("Bearer {tok_exp}")}
                    ],
                    "bodySize": 0
                },
                "response": { "status": 401, "statusText": "Unauthorized", "headers": [], "bodySize": 10 },
                "timings": {"wait": 45}
            }]
        }
    }))
    .unwrap();

    let mut vault = SecretVault::new();
    let good = parse_capture_with_vault(&good_har, &mut vault).unwrap();
    let bad = parse_capture_with_vault(&bad_har, &mut vault).unwrap();
    let diff = diff_captures(&good, &bad);
    assert_eq!(diff.regressions.len(), 1);
    let txt = format_diff(&diff);
    assert!(txt.contains("/api/v1/orders/{id}"));
    assert!(txt.contains("200 -> 401"));
    assert!(txt.contains("Missing header X-Tenant-Id"));
    assert!(txt.contains("<JWT#1"));
    assert!(txt.contains("<JWT#2"));
    assert!(!txt.contains(&tok_ok));
    assert!(!txt.contains(&tok_exp));
}

#[test]
fn critique_detects_cors_failure() {
    let har = serde_json::to_vec(&json!({
        "log": {
            "entries": [{
                "startedDateTime": "2026-12-09T12:00:00.000Z",
                "time": 12.0,
                "request": {
                    "method": "OPTIONS",
                    "url": "https://api.example.test/v1/pay",
                    "headers": [
                        {"name": "Origin", "value": "https://shop.example.test"},
                        {"name": "Access-Control-Request-Method", "value": "POST"}
                    ],
                    "bodySize": 0
                },
                "response": { "status": 403, "statusText": "Forbidden", "headers": [], "bodySize": 0 },
                "timings": {"wait": 12}
            }]
        }
    }))
    .unwrap();

    let cap = parse_capture(&har).unwrap();
    let report = critique(&cap, CritiqueFocus::Cors);
    assert_eq!(report.anomalies.len(), 1);
    assert_eq!(report.anomalies[0].kind, AnomalyKind::CorsPreflightFailure);
}
