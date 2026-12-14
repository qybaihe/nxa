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
fn triage_distinguishes_retry_from_stale_token_race() {
    let capture = parse_capture(br#"{"method":"GET","url":"https://local.test/orders","status":401,"started_ms":0,"duration_ms":8}
{"method":"POST","url":"https://local.test/auth/refresh","status":200,"started_ms":12,"duration_ms":20,"res_body":{"access_token":"FAKE_REFRESH_MARKER"}}
{"method":"GET","url":"https://local.test/orders","status":200,"started_ms":34}"#).unwrap();
    let report = critique(&capture, CritiqueFocus::All);
    assert!(report.anomalies.is_empty());
    assert_eq!(report.failed_flows, 1);
    let text = format_critique(&report);
    assert!(text.contains("401") && text.contains("@f3") && !text.contains("clean"));
    let good = parse_capture(br#"{"method":"GET","url":"https://local.test/orders","status":200}"#)
        .unwrap();
    assert!(diff_captures(&good, &capture).regressions.is_empty());
}

#[test]
fn triage_diff_compares_repeated_endpoints_and_application_errors() {
    let first = r#"{"url":"https://local.test/api/1","status":200}"#;
    let expected = r#"{"url":"https://local.test/api/2","status":404}"#;
    let failure = r#"{"url":"https://local.test/api/1","status":200,"res_body":{"success":false,"code":"TENANT_MISMATCH"}}"#;
    let good = parse_capture(format!("{first}\n{expected}").as_bytes()).unwrap();
    assert!(diff_captures(&good, &good).regressions.is_empty());
    let changed = parse_capture(format!("{expected}\n{failure}").as_bytes()).unwrap();
    let diff = diff_captures(&good, &changed);
    assert_eq!(diff.regressions.len(), 1);
    let text = format_diff(&diff);
    assert!(
        text.contains("200 -> 200") && text.contains("@f2") && text.contains("TENANT_MISMATCH")
    );
    let extra = parse_capture(format!("{first}\n{expected}\n{failure}").as_bytes()).unwrap();
    assert!(format_diff(&diff_captures(&good, &extra)).contains("@f3"));
}

#[test]
fn triage_network_findings_are_not_test_verdicts() {
    let expected = parse_capture(br#"{"url":"https://local.test/standby","status":200,"res_body":{"success":false,"error":{"code":"FULL","message":"Waitlist full"}}}"#).unwrap();
    let text = format_critique(&critique(&expected, CritiqueFocus::All));
    assert!(text.contains("FULL") && text.contains("expected"));
    assert!(!text.contains("[HIGH]") && !text.contains("Fix:"));
    let clean = parse_capture(
        br#"{"url":"https://local.test/total","status":200,"res_body":{"totalCents":1234}}"#,
    )
    .unwrap();
    assert!(format_critique(&critique(&clean, CritiqueFocus::All)).contains("not a test verdict"));
}

#[test]
fn triage_repeated_post_diff_compares_types_without_values() {
    let common = r#"{"method":"POST","url":"https://local.test/quote","status":200,"req_body":{"postalCode":12345}}"#;
    let before = r#"{"method":"POST","url":"https://local.test/quote","status":200,"req_body":{"postalCode":"05678","amount":89999,"api_key":"FAKE_KEY_MARKER"}}"#;
    let after = r#"{"method":"POST","url":"https://local.test/quote","status":422,"req_body":{"postalCode":5678,"amount":80000,"api_key":"FAKE_SECOND_MARKER"}}"#;
    let good = parse_capture(format!("{common}\n{before}").as_bytes()).unwrap();
    let bad = parse_capture(format!("{common}\n{after}").as_bytes()).unwrap();
    let diff = diff_captures(&good, &bad);
    assert_eq!(diff.regressions.len(), 1);
    assert_eq!(diff.regressions[0].good_flow_id, Some(2));
    for result in [format_diff(&diff), serde_json::to_string(&diff).unwrap()] {
        assert!(result.contains("postalCode: string -> number"));
        assert!(
            !result.contains("5678") && !result.contains("MARKER") && !result.contains("amount")
        );
    }
}

#[test]
fn triage_suggests_rejected_submission_before_missing_optional_read() {
    let capture = parse_capture(
        br#"{"method":"GET","url":"https://local.test/offers","status":404}
{"method":"POST","url":"https://local.test/quote","status":422}"#,
    )
    .unwrap();
    let report = critique(&capture, CritiqueFocus::All);
    assert!(report.anomalies.is_empty());
    let text = format_critique(&report);
    assert!(text.contains("404") && text.contains("422") && text.contains("inspect @f2"));
}

#[test]
fn triage_prioritizes_unexplained_api_failures_over_static_assets() {
    let capture = parse_capture(
        br#"{"method":"GET","url":"https://local.test/favicon.ico","status":404}
{"method":"GET","url":"https://local.test/orders","status":500}"#,
    )
    .unwrap();
    let report = critique(&capture, CritiqueFocus::All);
    assert_eq!(report.failed_flows, 2);
    assert!(report.anomalies.is_empty());
    let text = format_critique(&report);
    assert!(text.contains("inspect @f2") && text.contains("500"));
    let clean =
        parse_capture(br#"{"method":"GET","url":"https://local.test/orders","status":200}"#)
            .unwrap();
    assert_eq!(diff_captures(&clean, &capture).regressions.len(), 1);
}

#[test]
fn triage_concurrent_requests_are_not_retries() {
    let capture = parse_capture(br#"{"method":"GET","url":"https://local.test/orders/1","status":429,"res_headers":{"Retry-After":"3"},"duration_ms":60}
{"method":"GET","url":"https://local.test/orders/2","status":200,"started_ms":20}"#).unwrap();
    let report = critique(&capture, CritiqueFocus::All);
    assert!(report.anomalies.is_empty());
    let same_url = parse_capture(
        br#"{"url":"https://local.test/pay","status":503,"duration_ms":60}
{"url":"https://local.test/pay","status":200,"started_ms":20}"#,
    )
    .unwrap();
    assert!(!format_critique(&critique(&same_url, CritiqueFocus::All)).contains("later success"));
}

#[test]
fn triage_diff_only_compares_the_same_named_operation() {
    let profile = r#"{"url":"https://local.test/graphql","status":200,"req_body":{"operationName":"Profile"}}"#;
    let checkout = r#"{"url":"https://local.test/graphql","status":503,"req_body":{"operationName":"Checkout"},"res_body":{"code":"UPSTREAM_DOWN"}}"#;
    let good = parse_capture(profile.as_bytes()).unwrap();
    let bad = parse_capture(format!("{checkout}\n{profile}").as_bytes()).unwrap();
    let report = diff_captures(&good, &bad);
    assert_eq!(report.regressions.len(), 1);
    assert_eq!(report.regressions[0].good_status, None);
    assert!(format_diff(&report).contains("UPSTREAM_DOWN"));
}

#[test]
fn triage_lost_retry_success_is_a_regression() {
    let initial = r#"{"url":"https://local.test/profile","status":401}"#;
    let success = r#"{"url":"https://local.test/profile","status":200}"#;
    let baseline = parse_capture(format!("{initial}\n{success}").as_bytes()).unwrap();
    let failed = parse_capture(initial.as_bytes()).unwrap();
    assert!(format_diff(&diff_captures(&baseline, &failed)).contains("200 -> 401"));
    assert!(diff_captures(&baseline, &baseline).regressions.is_empty());
}

#[test]
fn triage_parallel_loads_and_slow_static_assets_do_not_blame_the_api() {
    let mut requests = vec![
        r#"{"method":"GET","url":"https://local.test/app.js","duration_ms":1200,"status":200}"#
            .to_string(),
    ];
    requests.extend((1..=8).map(|id| format!(r#"{{"method":"GET","url":"https://local.test/api/items/{id}","started_ms":5,"duration_ms":30,"status":200}}"#)));
    requests
        .push(r#"{"method":"POST","url":"https://local.test/checkout","status":500}"#.to_string());
    let capture = parse_capture(requests.join("\n").as_bytes()).unwrap();
    let report = critique(&capture, CritiqueFocus::All);
    assert!(!report
        .anomalies
        .iter()
        .any(|anomaly| anomaly.kind == AnomalyKind::NPlusOneWaterfall));
    assert!(format_critique(&report).contains("inspect @f10"));
}

#[test]
fn triage_unknown_records_never_default_to_a_healthy_flow() {
    for invalid in [
        r#"{"log":{"entries":[]}}"#,
        r#"{"event":"unrelated"}"#,
        r#"{"url":"https://local.test/","status":"oops"}"#,
        r#"{"url":"https://local.test/","status":65736}"#,
        r#"{"url":"https://local.test/","status":200}
{}"#,
    ] {
        assert!(parse_capture(invalid.as_bytes()).is_err());
    }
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
