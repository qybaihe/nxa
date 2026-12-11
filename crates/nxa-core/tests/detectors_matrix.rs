//! Positive + Negative Precision Matrix for all 12 Causal Root-Cause Detectors.
//! Verifies true positives AND 0 false positives on tricky near-miss clean traffic.

use nxa_core::{
    critique, AnomalyKind, Capture, CaptureFormat, CritiqueFocus, DnsRecord, Flow, Header,
    PayloadFault, TimingPhases, TransportFault, VaultSummary,
};

fn base_flow(id: usize, method: &str, host: &str, path: &str, status: u16) -> Flow {
    Flow {
        id,
        started_ms: (id as f64) * 50.0,
        timestamp_sec: 1_700_000_000,
        duration_ms: 40.0,
        method: method.to_string(),
        scheme: "https".to_string(),
        host: host.to_string(),
        path: path.to_string(),
        query: None,
        protocol: "HTTP/1.1".to_string(),
        status,
        status_text: "OK".to_string(),
        req_headers: Vec::new(),
        res_headers: Vec::new(),
        req_body_preview: None,
        res_body_preview: None,
        req_bytes: 0,
        res_bytes: 0,
        server_ip: Some("203.0.113.10".to_string()),
        timings: TimingPhases {
            wait_ms: 35.0,
            receive_ms: 5.0,
            ..TimingPhases::default()
        },
        transport_fault: None,
        payload_fault: None,
        grpc_status: None,
        ws_close_code: None,
        ws_error: None,
        req_tokens: Vec::new(),
        res_tokens: Vec::new(),
    }
}

fn wrap(flows: Vec<Flow>) -> Capture {
    Capture {
        format: CaptureFormat::Har,
        flows,
        dns_records: Vec::new(),
        tls_handshakes: Vec::new(),
        vault: VaultSummary::default(),
    }
}

fn has_kind(cap: &Capture, kind: AnomalyKind) -> bool {
    critique(cap, CritiqueFocus::All)
        .anomalies
        .iter()
        .any(|a| a.kind == kind)
}

// --- 1. AUTH_REFRESH_RACE ---
#[test]
fn det01_auth_refresh_race_positive_concurrent_refresh() {
    let mut f1 = base_flow(1, "GET", "api.app.test", "/v1/orders", 401);
    f1.req_tokens
        .push("<JWT#1 sub:abc exp:EXPIRED(-5s)>".to_string());
    let mut f2 = base_flow(2, "POST", "api.app.test", "/oauth/refresh", 200);
    f2.res_tokens
        .push("<JWT#2 sub:abc exp:OK(+3600s)>".to_string());
    assert!(has_kind(&wrap(vec![f1, f2]), AnomalyKind::AuthRefreshRace));
}

#[test]
fn det01_auth_refresh_race_positive_expired_jwt_solo() {
    let mut f1 = base_flow(1, "GET", "api.app.test", "/v1/me", 403);
    f1.req_tokens
        .push("<JWT#1 sub:abc exp:EXPIRED(-120s)>".to_string());
    assert!(has_kind(&wrap(vec![f1]), AnomalyKind::AuthRefreshRace));
}

#[test]
fn det01_auth_refresh_race_negative_clean_refresh_then_200() {
    let mut f1 = base_flow(1, "POST", "api.app.test", "/oauth/refresh", 200);
    f1.res_tokens
        .push("<JWT#2 sub:abc exp:OK(+3600s)>".to_string());
    let mut f2 = base_flow(2, "GET", "api.app.test", "/v1/orders", 200);
    f2.req_tokens
        .push("<JWT#2 sub:abc exp:OK(+3600s)>".to_string());
    assert!(!has_kind(&wrap(vec![f1, f2]), AnomalyKind::AuthRefreshRace));
}

// --- 2. REDIRECT_AUTH_STRIP ---
#[test]
fn det02_redirect_auth_strip_positive_302_cross_origin() {
    let mut f1 = base_flow(1, "GET", "old.app.test", "/v1/data", 302);
    f1.req_headers.push(Header {
        name: "Authorization".into(),
        value: "<BEARER#1>".into(),
    });
    f1.res_headers.push(Header {
        name: "Location".into(),
        value: "https://new.app.test/v1/data".into(),
    });
    let f2 = base_flow(2, "GET", "new.app.test", "/v1/data", 401);
    assert!(has_kind(
        &wrap(vec![f1, f2]),
        AnomalyKind::RedirectAuthStrip
    ));
}

#[test]
fn det02_redirect_auth_strip_negative_same_origin_redirect() {
    let mut f1 = base_flow(1, "GET", "api.app.test", "/v1/old", 302);
    f1.req_headers.push(Header {
        name: "Authorization".into(),
        value: "<BEARER#1>".into(),
    });
    f1.res_headers.push(Header {
        name: "Location".into(),
        value: "https://api.app.test/v1/new".into(),
    });
    let mut f2 = base_flow(2, "GET", "api.app.test", "/v1/new", 200);
    f2.req_headers.push(Header {
        name: "Authorization".into(),
        value: "<BEARER#1>".into(),
    });
    assert!(!has_kind(
        &wrap(vec![f1, f2]),
        AnomalyKind::RedirectAuthStrip
    ));
}

// --- 3. CORS_PREFLIGHT_FAILURE ---
#[test]
fn det03_cors_preflight_positive_missing_acao() {
    let mut f1 = base_flow(1, "OPTIONS", "api.app.test", "/v1/submit", 204);
    f1.req_headers.push(Header {
        name: "Origin".into(),
        value: "https://web.app.test".into(),
    });
    f1.req_headers.push(Header {
        name: "Access-Control-Request-Method".into(),
        value: "POST".into(),
    });
    assert!(has_kind(&wrap(vec![f1]), AnomalyKind::CorsPreflightFailure));
}

#[test]
fn det03_cors_preflight_positive_missing_acah_header() {
    let mut f1 = base_flow(1, "OPTIONS", "api.app.test", "/v1/submit", 204);
    f1.req_headers.push(Header {
        name: "Origin".into(),
        value: "https://web.app.test".into(),
    });
    f1.req_headers.push(Header {
        name: "Access-Control-Request-Method".into(),
        value: "POST".into(),
    });
    f1.req_headers.push(Header {
        name: "Access-Control-Request-Headers".into(),
        value: "x-trace-id".into(),
    });
    f1.res_headers.push(Header {
        name: "Access-Control-Allow-Origin".into(),
        value: "https://web.app.test".into(),
    });
    f1.res_headers.push(Header {
        name: "Access-Control-Allow-Headers".into(),
        value: "content-type".into(),
    });
    assert!(has_kind(&wrap(vec![f1]), AnomalyKind::CorsPreflightFailure));
}

#[test]
fn det03_cors_preflight_negative_valid_preflight() {
    let mut f1 = base_flow(1, "OPTIONS", "api.app.test", "/v1/submit", 204);
    f1.req_headers.push(Header {
        name: "Origin".into(),
        value: "https://web.app.test".into(),
    });
    f1.req_headers.push(Header {
        name: "Access-Control-Request-Method".into(),
        value: "POST".into(),
    });
    f1.res_headers.push(Header {
        name: "Access-Control-Allow-Origin".into(),
        value: "https://web.app.test".into(),
    });
    assert!(!has_kind(
        &wrap(vec![f1]),
        AnomalyKind::CorsPreflightFailure
    ));
}

// --- 4. SILENT_HTTP200_FAULT ---
#[test]
fn det04_silent_http200_positive_graphql_errors() {
    let mut f1 = base_flow(1, "POST", "api.app.test", "/graphql", 200);
    f1.res_body_preview = Some(r#"{"data":null,"errors":[{"message":"Unauthorized"}]}"#.into());
    assert!(has_kind(&wrap(vec![f1]), AnomalyKind::SilentHttp200Fault));
}

#[test]
fn det04_silent_http200_positive_grpc_status_and_ws_close() {
    let mut f1 = base_flow(1, "POST", "grpc.app.test", "/svc.Auth/Verify", 200);
    f1.grpc_status = Some("16".into());
    let mut f2 = base_flow(2, "GET", "ws.app.test", "/stream", 101);
    f2.ws_close_code = Some(1008);
    let rep = critique(&wrap(vec![f1, f2]), CritiqueFocus::All);
    assert_eq!(
        rep.anomalies
            .iter()
            .filter(|a| a.kind == AnomalyKind::SilentHttp200Fault)
            .count(),
        2
    );
}

#[test]
fn det04_silent_http200_negative_clean_json_200() {
    let mut f1 = base_flow(1, "POST", "api.app.test", "/graphql", 200);
    f1.res_body_preview = Some(r#"{"data":{"ok":true},"errors":[]}"#.into());
    assert!(!has_kind(&wrap(vec![f1]), AnomalyKind::SilentHttp200Fault));
}

// --- 5. N_PLUS_ONE_WATERFALL ---
#[test]
fn det05_n_plus_one_positive_repeated_parameterized_endpoint() {
    let flows: Vec<Flow> = (1..=8)
        .map(|i| base_flow(i, "GET", "api.app.test", &format!("/api/users/{i}"), 200))
        .collect();
    assert!(has_kind(&wrap(flows), AnomalyKind::NPlusOneWaterfall));
}

#[test]
fn det05_n_plus_one_negative_below_threshold() {
    let flows: Vec<Flow> = (1..=4)
        .map(|i| base_flow(i, "GET", "api.app.test", &format!("/api/users/{i}"), 200))
        .collect();
    assert!(!has_kind(&wrap(flows), AnomalyKind::NPlusOneWaterfall));
}

// --- 6. TRANSPORT_TLS_DNS_FAULT ---
#[test]
fn det06_transport_fault_positive_dns_tls_tcp() {
    let mut f1 = base_flow(1, "DNS", "missing.test", "/", 0);
    f1.transport_fault = Some(TransportFault::DnsFailure {
        qname: "missing.test".into(),
        rcode: "NXDOMAIN".into(),
    });
    let mut f2 = base_flow(2, "TLS", "badcert.test", "/", 0);
    f2.transport_fault = Some(TransportFault::TlsAlert {
        sni: Some("badcert.test".into()),
        alert: "certificate_unknown".into(),
    });
    let mut f3 = base_flow(3, "TCP", "rst.test", "/", 0);
    f3.transport_fault = Some(TransportFault::TcpReset);
    let rep = critique(&wrap(vec![f1, f2, f3]), CritiqueFocus::Transport);
    assert_eq!(rep.anomalies.len(), 3);
}

#[test]
fn det06_transport_fault_negative_healthy_flow() {
    let f1 = base_flow(1, "GET", "api.app.test", "/health", 200);
    assert!(!has_kind(
        &wrap(vec![f1]),
        AnomalyKind::TransportTlsDnsFault
    ));
}

// --- 7. PAYLOAD_TRUNCATION_OR_CORRUPTION ---
#[test]
fn det07_payload_fault_positive_truncated() {
    let mut f1 = base_flow(1, "GET", "api.app.test", "/v1/export", 200);
    f1.payload_fault = Some(PayloadFault::Truncated {
        expected: 10000,
        actual: 4200,
    });
    assert!(has_kind(
        &wrap(vec![f1]),
        AnomalyKind::PayloadTruncationOrCorruption
    ));
}

#[test]
fn det07_payload_fault_negative_complete_body() {
    let f1 = base_flow(1, "GET", "api.app.test", "/v1/export", 200);
    assert!(!has_kind(
        &wrap(vec![f1]),
        AnomalyKind::PayloadTruncationOrCorruption
    ));
}

// --- 8. TAIL_LATENCY_BOTTLENECK ---
#[test]
fn det08_tail_latency_positive_outlier() {
    let mut flows = vec![
        base_flow(1, "GET", "api.app.test", "/a", 200),
        base_flow(2, "GET", "api.app.test", "/b", 200),
        base_flow(3, "GET", "api.app.test", "/c", 200),
    ];
    let mut slow = base_flow(4, "GET", "api.app.test", "/slow", 200);
    slow.duration_ms = 1800.0;
    slow.timings.wait_ms = 1750.0;
    flows.push(slow);
    assert!(has_kind(&wrap(flows), AnomalyKind::TailLatencyBottleneck));
}

#[test]
fn det08_tail_latency_negative_uniform_fast_flows() {
    let flows = vec![
        base_flow(1, "GET", "api.app.test", "/a", 200),
        base_flow(2, "GET", "api.app.test", "/b", 200),
        base_flow(3, "GET", "api.app.test", "/c", 200),
    ];
    assert!(!has_kind(&wrap(flows), AnomalyKind::TailLatencyBottleneck));
}

// --- 9. SSE_STREAM_MID_FLIGHT_FAULT ---
#[test]
fn det09_sse_fault_positive_event_error() {
    let mut f1 = base_flow(1, "POST", "api.openai.test", "/v1/chat/completions", 200);
    f1.res_headers.push(Header {
        name: "Content-Type".into(),
        value: "text/event-stream".into(),
    });
    f1.res_body_preview = Some(
        "data: {\"delta\":\"hi\"}\n\nevent: error\ndata: {\"message\":\"overloaded\"}\n\n".into(),
    );
    assert!(has_kind(
        &wrap(vec![f1]),
        AnomalyKind::SseStreamMidFlightFault
    ));
}

#[test]
fn det09_sse_fault_positive_data_json_error() {
    let mut f1 = base_flow(1, "POST", "api.anthropic.test", "/v1/messages", 200);
    f1.res_headers.push(Header {
        name: "Content-Type".into(),
        value: "text/event-stream; charset=utf-8".into(),
    });
    f1.res_body_preview =
        Some("data: {\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\"}}\n\n".into());
    assert!(has_kind(
        &wrap(vec![f1]),
        AnomalyKind::SseStreamMidFlightFault
    ));
}

#[test]
fn det09_sse_fault_positive_unclosed_json_chunk() {
    let mut f1 = base_flow(1, "POST", "api.llm.test", "/v1/stream", 200);
    f1.res_headers.push(Header {
        name: "Content-Type".into(),
        value: "text/event-stream".into(),
    });
    f1.res_body_preview = Some("data: {\"delta\":\"ok\"}\n\ndata: {\"delta\":\"trun".into());
    assert!(has_kind(
        &wrap(vec![f1]),
        AnomalyKind::SseStreamMidFlightFault
    ));
}

#[test]
fn det09_sse_fault_negative_clean_sse_stream() {
    let mut f1 = base_flow(1, "POST", "api.openai.test", "/v1/chat/completions", 200);
    f1.res_headers.push(Header {
        name: "Content-Type".into(),
        value: "text/event-stream".into(),
    });
    f1.res_body_preview = Some("data: {\"delta\":\"hello\"}\n\ndata: [DONE]\n\n".into());
    let cap = wrap(vec![f1]);
    assert!(!has_kind(&cap, AnomalyKind::SseStreamMidFlightFault));
    assert!(!has_kind(&cap, AnomalyKind::SilentHttp200Fault));
}

// --- 10. RATE_LIMIT_RETRY_STORM ---
#[test]
fn det10_rate_limit_storm_positive_retry_after_violation() {
    let mut f1 = base_flow(1, "POST", "api.stripe.test", "/v1/charges", 429);
    f1.started_ms = 100.0;
    f1.res_headers.push(Header {
        name: "Retry-After".into(),
        value: "5".into(),
    });
    let mut f2 = base_flow(2, "POST", "api.stripe.test", "/v1/charges", 429);
    f2.started_ms = 150.0; // 50ms < 5000ms Retry-After!
    assert!(has_kind(
        &wrap(vec![f1, f2]),
        AnomalyKind::RateLimitRetryStorm
    ));
}

#[test]
fn det10_rate_limit_storm_positive_rapid_hammer_without_header() {
    let mut f1 = base_flow(1, "GET", "api.svc.test", "/v1/search", 503);
    f1.started_ms = 100.0;
    let mut f2 = base_flow(2, "GET", "api.svc.test", "/v1/search", 503);
    f2.started_ms = 130.0;
    let mut f3 = base_flow(3, "GET", "api.svc.test", "/v1/search", 503);
    f3.started_ms = 160.0;
    assert!(has_kind(
        &wrap(vec![f1, f2, f3]),
        AnomalyKind::RateLimitRetryStorm
    ));
}

#[test]
fn det10_rate_limit_storm_negative_respectful_backoff() {
    let mut f1 = base_flow(1, "POST", "api.stripe.test", "/v1/charges", 429);
    f1.started_ms = 100.0;
    f1.res_headers.push(Header {
        name: "Retry-After".into(),
        value: "2".into(),
    });
    let mut f2 = base_flow(2, "POST", "api.stripe.test", "/v1/charges", 200);
    f2.started_ms = 2500.0; // waited 2.4s > 2s
    assert!(!has_kind(
        &wrap(vec![f1, f2]),
        AnomalyKind::RateLimitRetryStorm
    ));
}

// --- 11. COOKIE_POLICY_REJECTION ---
#[test]
fn det11_cookie_policy_positive_secure_over_http() {
    let mut f1 = base_flow(1, "POST", "local.app.test", "/login", 200);
    f1.scheme = "http".into();
    f1.res_headers.push(Header {
        name: "Set-Cookie".into(),
        value: "sid=<COOKIE:sid#1>; Path=/; HttpOnly; Secure".into(),
    });
    assert!(has_kind(
        &wrap(vec![f1]),
        AnomalyKind::CookiePolicyRejection
    ));
}

#[test]
fn det11_cookie_policy_positive_samesite_none_without_secure() {
    let mut f1 = base_flow(1, "POST", "api.app.test", "/login", 200);
    f1.res_headers.push(Header {
        name: "Set-Cookie".into(),
        value: "sid=<COOKIE:sid#1>; Path=/; SameSite=None".into(),
    });
    assert!(has_kind(
        &wrap(vec![f1]),
        AnomalyKind::CookiePolicyRejection
    ));
}

#[test]
fn det11_cookie_policy_positive_expired_max_age_on_auth() {
    let mut f1 = base_flow(1, "POST", "api.app.test", "/auth/login", 200);
    f1.res_headers.push(Header {
        name: "Set-Cookie".into(),
        value: "sid=<COOKIE:sid#1>; Max-Age=0; Secure".into(),
    });
    assert!(has_kind(
        &wrap(vec![f1]),
        AnomalyKind::CookiePolicyRejection
    ));
}

#[test]
fn det11_cookie_policy_positive_samesite_strict_cross_origin_drop() {
    let mut f1 = base_flow(1, "POST", "api.app.test", "/login", 200);
    f1.res_headers.push(Header {
        name: "Set-Cookie".into(),
        value: "sid=<COOKIE:sid#1>; Path=/; Secure; SameSite=Strict".into(),
    });
    let mut f2 = base_flow(2, "GET", "api.app.test", "/v1/profile", 401);
    f2.req_headers.push(Header {
        name: "Origin".into(),
        value: "https://partner.other.test".into(),
    });
    assert!(has_kind(
        &wrap(vec![f1, f2]),
        AnomalyKind::CookiePolicyRejection
    ));
}

#[test]
fn det11_cookie_policy_negative_clean_https_cookie() {
    let mut f1 = base_flow(1, "POST", "api.app.test", "/login", 200);
    f1.res_headers.push(Header {
        name: "Set-Cookie".into(),
        value: "sid=<COOKIE:sid#1>; Path=/; HttpOnly; Secure; SameSite=Lax".into(),
    });
    let mut f2 = base_flow(2, "GET", "api.app.test", "/v1/profile", 200);
    f2.req_headers.push(Header {
        name: "Cookie".into(),
        value: "sid=<COOKIE:sid#1>".into(),
    });
    assert!(!has_kind(
        &wrap(vec![f1, f2]),
        AnomalyKind::CookiePolicyRejection
    ));
}

// --- 12. HAPPY_EYEBALLS_IPV6_FALLBACK_STALL ---
#[test]
fn det12_happy_eyeballs_positive_ipv6_timeout_then_ipv4_ok() {
    let mut f1 = base_flow(1, "GET", "edge.app.test", "/v1/ping", 0);
    f1.server_ip = Some("2001:db8::1".into());
    f1.duration_ms = 650.0;
    f1.transport_fault = Some(TransportFault::SynTimeout);

    let mut f2 = base_flow(2, "GET", "edge.app.test", "/v1/ping", 200);
    f2.started_ms = 700.0;
    f2.server_ip = Some("203.0.113.42".into());
    f2.duration_ms = 25.0;

    let mut cap = wrap(vec![f1, f2]);
    cap.dns_records.push(DnsRecord {
        id: 1,
        started_ms: 0.0,
        rtt_ms: 8.0,
        qname: "edge.app.test".into(),
        qtype: "AAAA".into(),
        rcode: "NOERROR".into(),
        answers: vec!["2001:db8::1".into()],
    });
    assert!(has_kind(&cap, AnomalyKind::HappyEyeballsIpv6FallbackStall));
}

#[test]
fn det12_happy_eyeballs_negative_fast_ipv6_success() {
    let mut f1 = base_flow(1, "GET", "edge.app.test", "/v1/ping", 200);
    f1.server_ip = Some("2001:db8::1".into());
    f1.duration_ms = 22.0;
    assert!(!has_kind(
        &wrap(vec![f1]),
        AnomalyKind::HappyEyeballsIpv6FallbackStall
    ));
}

// --- FOCUS FILTERING ---
#[test]
fn focus_filtering_isolates_new_detectors() {
    let mut f1 = base_flow(1, "POST", "local.app.test", "/login", 200);
    f1.scheme = "http".into();
    f1.res_headers.push(Header {
        name: "Set-Cookie".into(),
        value: "sid=<COOKIE:sid#1>; Secure".into(),
    });
    let mut f2 = base_flow(2, "POST", "api.openai.test", "/v1/chat", 200);
    f2.res_headers.push(Header {
        name: "Content-Type".into(),
        value: "text/event-stream".into(),
    });
    f2.res_body_preview = Some("event: error\ndata: {\"err\":1}\n\n".into());

    let cap = wrap(vec![f1, f2]);
    let auth_rep = critique(&cap, CritiqueFocus::Auth);
    assert_eq!(auth_rep.anomalies.len(), 1);
    assert_eq!(
        auth_rep.anomalies[0].kind,
        AnomalyKind::CookiePolicyRejection
    );

    let transport_rep = critique(&cap, CritiqueFocus::Transport);
    assert_eq!(transport_rep.anomalies.len(), 1);
    assert_eq!(
        transport_rep.anomalies[0].kind,
        AnomalyKind::SseStreamMidFlightFault
    );
}
