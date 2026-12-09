use nxa_core::parse_capture;
use nxa_lang::{eval_query, filter_flows, gbnf_grammar, parse_pipeline, spec_text};
use serde_json::json;

fn sample_har() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "startedDateTime": "2026-12-09T12:00:00.000Z",
                    "time": 25.0,
                    "request": { "method": "GET", "url": "https://cdn.example.test/app.js", "headers": [], "bodySize": 0 },
                    "response": { "status": 200, "statusText": "OK", "headers": [], "bodySize": 100 },
                    "timings": { "wait": 25 }
                },
                {
                    "startedDateTime": "2026-12-09T12:00:00.100Z",
                    "time": 320.0,
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.test/v1/orders",
                        "headers": [{"name": "Authorization", "value": "Bearer secret_abc123456789"}],
                        "bodySize": 20
                    },
                    "response": { "status": 401, "statusText": "Unauthorized", "headers": [], "bodySize": 20 },
                    "timings": { "wait": 320 }
                },
                {
                    "startedDateTime": "2026-12-09T12:00:00.150Z",
                    "time": 60.0,
                    "request": { "method": "POST", "url": "https://api.example.test/auth/refresh", "headers": [], "bodySize": 0 },
                    "response": { "status": 200, "statusText": "OK", "headers": [], "bodySize": 50 },
                    "timings": { "wait": 60 }
                },
                {
                    "startedDateTime": "2026-12-09T12:00:00.300Z",
                    "time": 1200.0,
                    "request": { "method": "GET", "url": "https://api.example.test/v1/reports", "headers": [], "bodySize": 0 },
                    "response": { "status": 503, "statusText": "Unavailable", "headers": [], "bodySize": 10 },
                    "timings": { "wait": 1200 }
                }
            ]
        }
    }))
    .unwrap()
}

#[test]
fn query_failed_and_status_operators() {
    let cap = parse_capture(&sample_har()).unwrap();
    assert_eq!(
        eval_query(&cap, "flows | failed").unwrap().matched_flow_ids,
        vec![2, 4]
    );
    assert_eq!(
        eval_query(&cap, "flows | status(401)")
            .unwrap()
            .matched_flow_ids,
        vec![2]
    );
    assert_eq!(
        eval_query(&cap, "flows | status(>=500)")
            .unwrap()
            .matched_flow_ids,
        vec![4]
    );
    assert_eq!(
        eval_query(&cap, "flows | status(<=200)")
            .unwrap()
            .matched_flow_ids,
        vec![1, 3]
    );
    assert_eq!(
        eval_query(&cap, "flows | status(>400)")
            .unwrap()
            .matched_flow_ids,
        vec![2, 4]
    );
    assert_eq!(
        eval_query(&cap, "flows | status(<300)")
            .unwrap()
            .matched_flow_ids,
        vec![1, 3]
    );
}

#[test]
fn query_method_host_path_slow_sort_limit() {
    let cap = parse_capture(&sample_har()).unwrap();
    assert_eq!(
        eval_query(&cap, r#"flows | method(POST)"#)
            .unwrap()
            .matched_flow_ids,
        vec![2, 3]
    );
    assert_eq!(
        eval_query(&cap, r#"flows | host("api.")"#)
            .unwrap()
            .matched_flow_ids,
        vec![2, 3, 4]
    );
    assert_eq!(
        eval_query(&cap, r#"flows | path("/orders")"#)
            .unwrap()
            .matched_flow_ids,
        vec![2]
    );
    assert_eq!(
        eval_query(&cap, "flows | slow(200ms)")
            .unwrap()
            .matched_flow_ids,
        vec![2, 4]
    );
    assert_eq!(
        eval_query(&cap, "flows | slow(1s)")
            .unwrap()
            .matched_flow_ids,
        vec![4]
    );
    assert_eq!(
        eval_query(&cap, "flows | sort(dur_desc) | top(2)")
            .unwrap()
            .matched_flow_ids,
        vec![4, 2]
    );
    assert_eq!(
        eval_query(&cap, "flows | sort(time_asc) | limit(1)")
            .unwrap()
            .matched_flow_ids,
        vec![1]
    );
}

#[test]
fn query_trace_expands_auth_refresh_neighbor() {
    let cap = parse_capture(&sample_har()).unwrap();
    let res = eval_query(&cap, "flows | status(401) | trace").unwrap();
    assert!(res.matched_flow_ids.contains(&2));
    assert!(res.matched_flow_ids.contains(&3)); // /auth/refresh neighbor
}

#[test]
fn query_all_sources_and_inspect() {
    let cap = parse_capture(&sample_har()).unwrap();
    assert!(eval_query(&cap, "stats").unwrap().text.contains("flows:4"));
    assert!(eval_query(&cap, "secrets").unwrap().text.contains("VAULT"));
    assert!(eval_query(&cap, "dns").unwrap().text.contains("No DNS"));
    assert!(eval_query(&cap, "tls").unwrap().text.contains("No TLS"));
    assert!(!eval_query(&cap, "anomalies").unwrap().text.is_empty());
    let insp = eval_query(&cap, "inspect(#2)").unwrap();
    assert!(insp.text.contains("FLOW #2"));
    assert!(!insp.text.contains("secret_abc123456789"));
    assert!(eval_query(&cap, "inspect(#999)")
        .unwrap()
        .text
        .contains("not found"));
}

#[test]
fn filter_flows_and_error_handling() {
    let cap = parse_capture(&sample_har()).unwrap();
    assert_eq!(filter_flows(&cap, "flows | failed").unwrap().len(), 2);
    assert!(parse_pipeline("").is_err());
    assert!(parse_pipeline("bogus").is_err());
    assert!(parse_pipeline("flows | bogus(1)").is_err());
    assert!(parse_pipeline("flows | status(abc)").is_err());
    assert!(parse_pipeline("flows | sort(nope)").is_err());
    assert!(spec_text().contains("Nxa-Pipe"));
    assert!(gbnf_grammar().contains("root"));
}
