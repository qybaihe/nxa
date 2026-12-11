//! Exhaustive Nxa-Pipe DSL test suite covering group_by, curl, filters, sorting, and error cases.

use nxa_core::{Capture, CaptureFormat, Flow, Header, TimingPhases, VaultSummary};
use nxa_lang::{
    eval_query, filter_flows, gbnf_grammar, parse_pipeline, render_safe_curl, spec_text,
};

fn sample_capture() -> Capture {
    let make = |id, method: &str, host: &str, path: &str, status: u16, dur: f64| Flow {
        id,
        started_ms: (id as f64) * 100.0,
        timestamp_sec: 1_700_000_000,
        duration_ms: dur,
        method: method.into(),
        scheme: "https".into(),
        host: host.into(),
        path: path.into(),
        query: None,
        protocol: "HTTP/1.1".into(),
        status,
        status_text: "OK".into(),
        req_headers: vec![
            Header {
                name: "Authorization".into(),
                value: "Bearer <BEARER#1>".into(),
            },
            Header {
                name: "Cookie".into(),
                value: "sid=<COOKIE:sid#1>".into(),
            },
            Header {
                name: "X-Trace".into(),
                value: "abc-123".into(),
            },
        ],
        res_headers: Vec::new(),
        req_body_preview: Some(r#"{"token":"<SECRET#1>","ok":true}"#.into()),
        res_body_preview: None,
        req_bytes: 32,
        res_bytes: 64,
        server_ip: Some("203.0.113.10".into()),
        timings: TimingPhases {
            wait_ms: dur,
            ..TimingPhases::default()
        },
        transport_fault: None,
        payload_fault: None,
        grpc_status: None,
        ws_close_code: None,
        ws_error: None,
        req_tokens: vec!["<BEARER#1>".into()],
        res_tokens: Vec::new(),
    };
    Capture {
        format: CaptureFormat::Har,
        flows: vec![
            make(1, "GET", "api.a.test", "/v1/users/1", 200, 20.0),
            make(2, "GET", "api.a.test", "/v1/users/2", 200, 40.0),
            make(3, "GET", "api.a.test", "/v1/users/3", 500, 350.0),
            make(4, "POST", "api.b.test", "/v1/orders", 201, 120.0),
            make(5, "POST", "api.b.test", "/v1/orders", 429, 800.0),
        ],
        dns_records: Vec::new(),
        tls_handshakes: Vec::new(),
        vault: VaultSummary::default(),
    }
}

#[test]
fn q01_group_by_host() {
    let out = eval_query(&sample_capture(), "flows | group_by(host)").unwrap();
    assert!(out.text.contains("GROUP_BY(host)"));
    assert!(out.text.contains("api.a.test"));
    assert!(out.text.contains("api.b.test"));
    assert!(out.text.contains("p50:"));
    assert!(out.text.contains("p95:"));
    assert!(out.text.contains("p99:"));
}

#[test]
fn q02_group_by_status() {
    let out = eval_query(&sample_capture(), "flows | group_by(status)").unwrap();
    assert!(out.text.contains("GROUP_BY(status)"));
    assert!(out.text.contains("200"));
    assert!(out.text.contains("500"));
}

#[test]
fn q03_group_by_method() {
    let out = eval_query(&sample_capture(), "flows | group_by(method)").unwrap();
    assert!(out.text.contains("GROUP_BY(method)"));
    assert!(out.text.contains("GET"));
    assert!(out.text.contains("POST"));
}

#[test]
fn q04_group_by_route_normalizes_ids() {
    let out = eval_query(&sample_capture(), "flows | group_by(route)").unwrap();
    assert!(out.text.contains("GET /v1/users/{id}"));
    assert!(out.text.contains("POST /v1/orders"));
}

#[test]
fn q05_curl_source_by_id_replaces_vault_tokens_with_env_vars() {
    let out = eval_query(&sample_capture(), "curl(#3)").unwrap();
    assert!(out.text.contains("curl -i -X GET"));
    assert!(out.text.contains("$NXA_BEARER_1"));
    assert!(out.text.contains("$NXA_COOKIE_SID_1"));
    assert!(out.text.contains("$NXA_SECRET_1"));
    assert!(!out.text.contains("<BEARER#1>"));
    assert!(!out.text.contains("<COOKIE:sid#1>"));
}

#[test]
fn q06_curl_source_missing_id() {
    let out = eval_query(&sample_capture(), "curl(#999)").unwrap();
    assert!(out.text.contains("not found"));
}

#[test]
fn q07_flows_piped_to_curl_stage() {
    let out = eval_query(&sample_capture(), "flows | failed | curl").unwrap();
    assert_eq!(out.matched_flow_ids, vec![3, 5]);
    assert!(out.text.contains("# Flow #3"));
    assert!(out.text.contains("# Flow #5"));
}

#[test]
fn q08_status_eq() {
    let out = eval_query(&sample_capture(), "flows | status(429)").unwrap();
    assert_eq!(out.matched_flow_ids, vec![5]);
}

#[test]
fn q09_status_ge() {
    let out = eval_query(&sample_capture(), "flows | status(>=400)").unwrap();
    assert_eq!(out.matched_flow_ids, vec![3, 5]);
}

#[test]
fn q10_status_lt() {
    let out = eval_query(&sample_capture(), "flows | status(<300)").unwrap();
    assert_eq!(out.matched_flow_ids, vec![1, 2, 4]);
}

#[test]
fn q11_status_le() {
    let out = eval_query(&sample_capture(), "flows | status(<=200)").unwrap();
    assert_eq!(out.matched_flow_ids, vec![1, 2]);
}

#[test]
fn q12_status_gt() {
    let out = eval_query(&sample_capture(), "flows | status(>450)").unwrap();
    assert_eq!(out.matched_flow_ids, vec![3]);
}

#[test]
fn q13_method_filter() {
    let out = eval_query(&sample_capture(), "flows | method(post)").unwrap();
    assert_eq!(out.matched_flow_ids, vec![4, 5]);
}

#[test]
fn q14_host_filter() {
    let out = eval_query(&sample_capture(), r#"flows | host("api.b")"#).unwrap();
    assert_eq!(out.matched_flow_ids, vec![4, 5]);
}

#[test]
fn q15_path_filter() {
    let out = eval_query(&sample_capture(), r#"flows | path("/orders")"#).unwrap();
    assert_eq!(out.matched_flow_ids, vec![4, 5]);
}

#[test]
fn q16_slow_ms_and_seconds() {
    let out_ms = eval_query(&sample_capture(), "flows | slow(300ms)").unwrap();
    assert_eq!(out_ms.matched_flow_ids, vec![3, 5]);
    let out_s = eval_query(&sample_capture(), "flows | slow(0.5s)").unwrap();
    assert_eq!(out_s.matched_flow_ids, vec![5]);
}

#[test]
fn q17_sort_dur_desc_and_top() {
    let out = eval_query(&sample_capture(), "flows | sort(dur_desc) | top(2)").unwrap();
    assert_eq!(out.matched_flow_ids, vec![5, 3]);
}

#[test]
fn q18_sort_time_asc_and_limit() {
    let out = eval_query(&sample_capture(), "flows | sort(time_asc) | limit(2)").unwrap();
    assert_eq!(out.matched_flow_ids, vec![1, 2]);
}

#[test]
fn q19_inspect_flow() {
    let out = eval_query(&sample_capture(), "inspect(#4)").unwrap();
    assert!(out.text.contains("FLOW #4"));
    assert!(out.text.contains("POST https://api.b.test/v1/orders"));
}

#[test]
fn q20_stats_and_secrets_and_anomalies() {
    let cap = sample_capture();
    assert!(eval_query(&cap, "stats")
        .unwrap()
        .text
        .contains("STATS | flows:5"));
    assert!(eval_query(&cap, "secrets").unwrap().text.contains("VAULT"));
    assert!(!eval_query(&cap, "anomalies").unwrap().text.is_empty());
}

#[test]
fn q21_filter_flows_helper() {
    let cap = sample_capture();
    let matched = filter_flows(&cap, "flows | failed").unwrap();
    assert_eq!(matched.len(), 2);
}

#[test]
fn q22_render_safe_curl_direct() {
    let cap = sample_capture();
    let cmd = render_safe_curl(&cap.flows[0]);
    assert!(cmd.starts_with("curl -i -X GET"));
    assert!(cmd.contains("X-Trace: abc-123"));
}

#[test]
fn q23_invalid_queries_return_err() {
    assert!(parse_pipeline("").is_err());
    assert!(parse_pipeline("unknown_source").is_err());
    assert!(parse_pipeline("flows | unknown_stage()").is_err());
    assert!(parse_pipeline("flows | group_by(invalid)").is_err());
    assert!(parse_pipeline("flows | sort(invalid)").is_err());
    assert!(parse_pipeline("curl(abc)").is_err());
}

#[test]
fn q24_gbnf_grammar_includes_v1_stages() {
    let g = gbnf_grammar();
    assert!(g.contains("group_by("));
    assert!(g.contains("curl("));
}

#[test]
fn q25_spec_text_non_empty() {
    assert!(!spec_text().is_empty());
}
