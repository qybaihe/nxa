//! 20-scenario deterministic benchmark suite for nxa.
//! Run with: `cargo run --release -p nxa-cli --example bench_suite`

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use etherparse::PacketBuilder;
use flate2::write::GzEncoder;
use flate2::Compression;
use nxa_core::{
    critique, format_critique, parse_capture, render_waterfall_svg, AnomalyKind, CritiqueFocus,
};
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
use pcap_file::pcapng::PcapNgWriter;
use pcap_file::DataLink;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::fs;
use std::io::Write;
use std::time::{Duration, Instant};

struct Scenario {
    name: &'static str,
    format: &'static str,
    expected: AnomalyKind,
    bytes: Vec<u8>,
    planted_secrets: Vec<String>,
}

fn synth_jwt(sub: &str, exp: i64) -> String {
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let p = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#));
    format!("{h}.{p}.synthSig998877665544")
}

fn noisy_har_entries(count: usize, base_sec: i64, jwt: &str, api_key: &str) -> Vec<Value> {
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let ms = i * 4;
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, ms as u64),
            "time": 28.0 + (i % 15) as f64,
            "request": {
                "method": "GET",
                "url": format!("https://cdn.example.test/assets/chunk-{i}.js?v=1"),
                "httpVersion": "HTTP/2.0",
                "headers": [
                    {"name": "Authorization", "value": format!("Bearer {jwt}")},
                    {"name": "X-Api-Key", "value": api_key},
                    {"name": "Accept", "value": "*/*"}
                ],
                "bodySize": 0
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "httpVersion": "HTTP/2.0",
                "headers": [
                    {"name": "Content-Type", "value": "application/javascript"},
                    {"name": "Cache-Control", "value": "public, max-age=31536000"}
                ],
                "content": {
                    "size": 1200,
                    "text": format!("/* synthetic bundle chunk {i} */ console.log('ok-{i}');")
                },
                "bodySize": 1200
            },
            "timings": { "blocked": 1, "dns": 0, "connect": 0, "ssl": 0, "send": 1, "wait": 20, "receive": 6 }
        }));
    }
    entries
}

fn wrap_har(entries: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "log": { "version": "1.2", "creator": { "name": "nxa-bench", "version": "0.1" }, "entries": entries }
    }))
    .unwrap()
}

fn format_ts(base_sec: i64, offset_ms: u64) -> String {
    let total_sec = base_sec + (offset_ms / 1000) as i64;
    let ms = offset_ms % 1000;
    let sec = total_sec % 60;
    let min = (total_sec / 60) % 60;
    format!("2026-12-09T12:{min:02}:{sec:02}.{ms:03}Z")
}

fn build_scenarios() -> Vec<Scenario> {
    let base_sec = 1_796_817_600_i64; // 2026-12-09T12:00:00Z
    let valid_jwt = synth_jwt("usr-8f2a", base_sec + 2880);
    let expired_jwt = synth_jwt("usr-8f2a", base_sec - 14);
    let api_key = "sk_synth_99a8b7c6d5e4f3a2b1c0d9e8f7";
    let session_cookie = "sess_synth_00112233445566778899aabb";

    let mut scenarios = Vec::new();

    // 1. AUTH_REFRESH_RACE (HAR)
    {
        let mut entries = noisy_har_entries(180, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 1000),
            "time": 42.0,
            "request": {
                "method": "GET",
                "url": "https://api.example.test/v1/orders",
                "httpVersion": "HTTP/2.0",
                "headers": [
                    {"name": "Authorization", "value": format!("Bearer {expired_jwt}")},
                    {"name": "Cookie", "value": format!("session_id={session_cookie}")}
                ],
                "bodySize": 0
            },
            "response": {
                "status": 401,
                "statusText": "Unauthorized",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 32, "text": r#"{"error":"token_expired"}"#},
                "bodySize": 32
            },
            "timings": {"dns": 2, "connect": 8, "ssl": 12, "wait": 18, "receive": 2}
        }));
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 1014),
            "time": 65.0,
            "request": {
                "method": "POST",
                "url": "https://api.example.test/auth/refresh",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Cookie", "value": format!("session_id={session_cookie}")}],
                "bodySize": 0
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 120, "text": format!(r#"{{"access_token":"{valid_jwt}"}}"#)},
                "bodySize": 120
            },
            "timings": {"dns": 0, "connect": 0, "ssl": 0, "wait": 60, "receive": 5}
        }));
        scenarios.push(Scenario {
            name: "01_auth_refresh_race",
            format: "HAR",
            expected: AnomalyKind::AuthRefreshRace,
            bytes: wrap_har(entries),
            planted_secrets: vec![
                valid_jwt.clone(),
                expired_jwt.clone(),
                api_key.into(),
                session_cookie.into(),
            ],
        });
    }

    // 2. REDIRECT_AUTH_STRIP (HAR)
    {
        let mut entries = noisy_har_entries(160, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 900),
            "time": 24.0,
            "request": {
                "method": "GET",
                "url": "https://legacy.example.test/v1/profile",
                "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 0
            },
            "response": {
                "status": 302,
                "statusText": "Found",
                "headers": [{"name": "Location", "value": "https://api.example.test/v1/profile"}],
                "content": {"size": 0, "text": ""},
                "bodySize": 0
            },
            "timings": {"wait": 24}
        }));
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 930),
            "time": 19.0,
            "request": {
                "method": "GET",
                "url": "https://api.example.test/v1/profile",
                "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Accept", "value": "application/json"}],
                "bodySize": 0
            },
            "response": {
                "status": 401,
                "statusText": "Unauthorized",
                "headers": [],
                "content": {"size": 18, "text": r#"{"error":"no_auth"}"#},
                "bodySize": 18
            },
            "timings": {"wait": 19}
        }));
        scenarios.push(Scenario {
            name: "02_redirect_auth_strip",
            format: "HAR",
            expected: AnomalyKind::RedirectAuthStrip,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 3. CORS_PREFLIGHT_FAILURE (HAR)
    {
        let mut entries = noisy_har_entries(150, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 800),
            "time": 15.0,
            "request": {
                "method": "OPTIONS",
                "url": "https://api.example.test/v1/checkout",
                "httpVersion": "HTTP/2.0",
                "headers": [
                    {"name": "Origin", "value": "https://app.example.test"},
                    {"name": "Access-Control-Request-Method", "value": "POST"},
                    {"name": "Access-Control-Request-Headers", "value": "authorization, x-tenant-id"}
                ],
                "bodySize": 0
            },
            "response": {
                "status": 204,
                "statusText": "No Content",
                "headers": [
                    {"name": "Access-Control-Allow-Origin", "value": "https://app.example.test"},
                    {"name": "Access-Control-Allow-Headers", "value": "authorization"}
                ],
                "content": {"size": 0, "text": ""},
                "bodySize": 0
            },
            "timings": {"wait": 15}
        }));
        scenarios.push(Scenario {
            name: "03_cors_preflight_failure",
            format: "HAR",
            expected: AnomalyKind::CorsPreflightFailure,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 4. SILENT_HTTP200_FAULT (GraphQL)
    {
        let mut entries = noisy_har_entries(150, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 850),
            "time": 55.0,
            "request": {
                "method": "POST",
                "url": "https://api.example.test/graphql",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 40
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 80, "text": r#"{"data":null,"errors":[{"message":"FORBIDDEN: missing scope orders:write"}]}"#},
                "bodySize": 80
            },
            "timings": {"wait": 55}
        }));
        scenarios.push(Scenario {
            name: "04_silent_http200_graphql",
            format: "HAR",
            expected: AnomalyKind::SilentHttp200Fault,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 5. SILENT_HTTP200_FAULT (gRPC)
    {
        let mut entries = noisy_har_entries(140, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 900),
            "time": 34.0,
            "request": {
                "method": "POST",
                "url": "https://grpc.example.test/orders.OrderService/Create",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 64
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [
                    {"name": "Content-Type", "value": "application/grpc"},
                    {"name": "grpc-status", "value": "7"},
                    {"name": "grpc-message", "value": "PERMISSION_DENIED"}
                ],
                "content": {"size": 0, "text": ""},
                "bodySize": 0
            },
            "timings": {"wait": 34}
        }));
        scenarios.push(Scenario {
            name: "05_silent_http200_grpc",
            format: "HAR",
            expected: AnomalyKind::SilentHttp200Fault,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 6. N_PLUS_ONE_WATERFALL
    {
        let mut entries = noisy_har_entries(140, base_sec, &valid_jwt, api_key);
        for id in 1001..1013 {
            entries.push(json!({
                "startedDateTime": format_ts(base_sec, 1000 + (id - 1001) * 40),
                "time": 38.0,
                "request": {
                    "method": "GET",
                    "url": format!("https://api.example.test/api/v1/items/{id}"),
                    "httpVersion": "HTTP/2.0",
                    "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                    "bodySize": 0
                },
                "response": {
                    "status": 200,
                    "statusText": "OK",
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {"size": 24, "text": r#"{"ok":true}"#},
                    "bodySize": 24
                },
                "timings": {"wait": 36, "receive": 2}
            }));
        }
        scenarios.push(Scenario {
            name: "06_n_plus_one_waterfall",
            format: "HAR",
            expected: AnomalyKind::NPlusOneWaterfall,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 7. TAIL_LATENCY_BOTTLENECK
    {
        let mut entries = noisy_har_entries(150, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 1200),
            "time": 1850.0,
            "request": {
                "method": "GET",
                "url": "https://api.example.test/v1/reports/monthly",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 0
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 200, "text": r#"{"rows":42}"#},
                "bodySize": 200
            },
            "timings": {"dns": 4, "connect": 12, "ssl": 18, "wait": 1800, "receive": 16}
        }));
        scenarios.push(Scenario {
            name: "07_tail_latency_bottleneck",
            format: "HAR",
            expected: AnomalyKind::TailLatencyBottleneck,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 8. PAYLOAD_TRUNCATION_OR_CORRUPTION
    {
        let mut entries = noisy_har_entries(140, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 1100),
            "time": 90.0,
            "request": {
                "method": "GET",
                "url": "https://api.example.test/v1/export.json",
                "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 0
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Length", "value": "4096"}],
                "content": {"size": 28, "text": r#"{"partial":true,"trunc"#},
                "bodySize": 28
            },
            "timings": {"wait": 85, "receive": 5}
        }));
        scenarios.push(Scenario {
            name: "08_payload_truncation",
            format: "HAR",
            expected: AnomalyKind::PayloadTruncationOrCorruption,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 9. DNS NXDOMAIN (PCAP)
    scenarios.push(Scenario {
        name: "09_dns_nxdomain_pcap",
        format: "PCAP",
        expected: AnomalyKind::TransportTlsDnsFault,
        bytes: synth_pcap_dns_nxdomain(),
        planted_secrets: vec![],
    });

    // 10. TCP SYN TIMEOUT (PCAP)
    scenarios.push(Scenario {
        name: "10_tcp_syn_timeout_pcap",
        format: "PCAP",
        expected: AnomalyKind::TransportTlsDnsFault,
        bytes: synth_pcap_syn_timeout(),
        planted_secrets: vec![],
    });

    // 11. TLS HANDSHAKE ALERT (PCAPNG)
    scenarios.push(Scenario {
        name: "11_tls_alert_pcapng",
        format: "PCAPNG",
        expected: AnomalyKind::TransportTlsDnsFault,
        bytes: synth_pcapng_tls_alert(),
        planted_secrets: vec![],
    });

    // 12. TCP RST MID-STREAM (PCAP)
    scenarios.push(Scenario {
        name: "12_tcp_rst_pcap",
        format: "PCAP",
        expected: AnomalyKind::TransportTlsDnsFault,
        bytes: synth_pcap_tcp_rst(&valid_jwt),
        planted_secrets: vec![valid_jwt.clone()],
    });

    // 13. WEBSOCKET 1008 POLICY CLOSE (PCAP)
    scenarios.push(Scenario {
        name: "13_ws_policy_close_pcap",
        format: "PCAP",
        expected: AnomalyKind::SilentHttp200Fault,
        bytes: synth_pcap_ws_close(),
        planted_secrets: vec![],
    });

    // 14. TLS UNKNOWN_CA ALERT (PCAPNG)
    scenarios.push(Scenario {
        name: "14_tls_unknown_ca_pcapng",
        format: "PCAPNG",
        expected: AnomalyKind::TransportTlsDnsFault,
        bytes: synth_pcapng_tls_unknown_ca(),
        planted_secrets: vec![],
    });

    // 15. GRPC UNAVAILABLE (14) OVER HTTP 200 (HAR)
    {
        let mut entries = noisy_har_entries(150, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 1050),
            "time": 48.0,
            "request": {
                "method": "POST",
                "url": "https://grpc.example.test/billing.BillingService/Charge",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 96
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [
                    {"name": "Content-Type", "value": "application/grpc"},
                    {"name": "grpc-status", "value": "14"},
                    {"name": "grpc-message", "value": "UNAVAILABLE"}
                ],
                "content": {"size": 0, "text": ""},
                "bodySize": 0
            },
            "timings": {"wait": 48}
        }));
        scenarios.push(Scenario {
            name: "15_grpc_unavailable_har",
            format: "HAR",
            expected: AnomalyKind::SilentHttp200Fault,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 16. SILENT HTTP 200 SUCCESS:FALSE (HAR)
    {
        let mut entries = noisy_har_entries(160, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 1150),
            "time": 62.0,
            "request": {
                "method": "POST",
                "url": "https://api.example.test/v1/webhooks/dispatch",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 128
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 68, "text": r#"{"success":false,"code":"RATE_LIMIT","message":"quota exceeded"}"#},
                "bodySize": 68
            },
            "timings": {"wait": 62}
        }));
        scenarios.push(Scenario {
            name: "16_silent_success_false",
            format: "HAR",
            expected: AnomalyKind::SilentHttp200Fault,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 17. SSE_STREAM_MID_FLIGHT_FAULT (JSONL)
    {
        let mut lines = Vec::new();
        for i in 0..80 {
            lines.push(format!(
                r#"{{"started_ms":{},"duration_ms":18,"method":"GET","url":"https://api.llm.test/v1/health/{}","status":200,"req_headers":{{"Authorization":"Bearer {}"}}}}"#,
                i * 10,
                i,
                valid_jwt
            ));
        }
        lines.push(format!(
            r#"{{"started_ms":900,"duration_ms":420,"method":"POST","url":"https://api.llm.test/v1/chat/completions","status":200,"req_headers":{{"Authorization":"Bearer {}"}},"res_headers":{{"Content-Type":"text/event-stream"}},"res_body":"data: {{\"delta\":\"hello\"}}\n\nevent: error\ndata: {{\"error\":\"context_length_exceeded\"}}\n\n"}}"#,
            api_key
        ));
        scenarios.push(Scenario {
            name: "17_sse_llm_midstream_err",
            format: "JSONL",
            expected: AnomalyKind::SseStreamMidFlightFault,
            bytes: lines.join("\n").into_bytes(),
            planted_secrets: vec![valid_jwt.clone(), api_key.to_string()],
        });
    }

    // 18. RATE_LIMIT_RETRY_STORM (HAR.GZ)
    {
        let mut entries = noisy_har_entries(120, base_sec, &valid_jwt, api_key);
        for k in 0..4 {
            entries.push(json!({
                "startedDateTime": format_ts(base_sec, 1000 + k * 25),
                "time": 12.0,
                "request": {
                    "method": "POST",
                    "url": "https://api.stripe.test/v1/charges",
                    "httpVersion": "HTTP/2.0",
                    "headers": [{"name": "Authorization", "value": format!("Bearer {api_key}")}],
                    "bodySize": 0
                },
                "response": {
                    "status": 429,
                    "statusText": "Too Many Requests",
                    "headers": [{"name": "Retry-After", "value": "5"}],
                    "content": {"size": 24, "text": r#"{"error":"rate_limited"}"#},
                    "bodySize": 24
                },
                "timings": {"wait": 12}
            }));
        }
        let raw = wrap_har(entries);
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        let gz = enc.finish().unwrap();
        scenarios.push(Scenario {
            name: "18_rate_limit_retry_storm",
            format: "HAR.GZ",
            expected: AnomalyKind::RateLimitRetryStorm,
            bytes: gz,
            planted_secrets: vec![valid_jwt.clone(), api_key.to_string()],
        });
    }

    // 19. COOKIE_POLICY_REJECTION (HAR)
    {
        let mut entries = noisy_har_entries(120, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 1200),
            "time": 22.0,
            "request": {
                "method": "POST",
                "url": "http://dev.example.test/auth/login",
                "httpVersion": "HTTP/1.1",
                "headers": [],
                "bodySize": 0
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Set-Cookie", "value": format!("sid={session_cookie}; Path=/; HttpOnly; Secure")}],
                "content": {"size": 11, "text": r#"{"ok":true}"#},
                "bodySize": 11
            },
            "timings": {"wait": 22}
        }));
        scenarios.push(Scenario {
            name: "19_cookie_secure_over_http",
            format: "HAR",
            expected: AnomalyKind::CookiePolicyRejection,
            bytes: wrap_har(entries),
            planted_secrets: vec![
                valid_jwt.clone(),
                api_key.to_string(),
                session_cookie.to_string(),
            ],
        });
    }

    // 20. HAPPY_EYEBALLS_IPV6_FALLBACK_STALL (HAR)
    {
        let mut entries = noisy_har_entries(120, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 1400),
            "time": 680.0,
            "serverIPAddress": "2001:db8::443",
            "request": {
                "method": "GET",
                "url": "https://edge.example.test/v1/feed",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 0
            },
            "response": {
                "status": 0,
                "statusText": "",
                "headers": [],
                "content": {"size": 0},
                "bodySize": 0
            },
            "timings": {"connect": 680}
        }));
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 2100),
            "time": 24.0,
            "serverIPAddress": "203.0.113.80",
            "request": {
                "method": "GET",
                "url": "https://edge.example.test/v1/feed",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 0
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 11, "text": r#"{"ok":true}"#},
                "bodySize": 11
            },
            "timings": {"wait": 24}
        }));
        scenarios.push(Scenario {
            name: "20_happy_eyeballs_v6_stall",
            format: "HAR",
            expected: AnomalyKind::HappyEyeballsIpv6FallbackStall,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.to_string()],
        });
    }

    // 21. PLAYWRIGHT_TRACE_ZIP (GraphQL Silent 200 inside .zip)
    {
        let mut entries = noisy_har_entries(120, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 910),
            "time": 28.0,
            "request": {
                "method": "POST",
                "url": "https://app.example.test/graphql",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 48
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 76, "text": r#"{"data":null,"errors":[{"message":"Tenant mismatch","extensions":{"code":"TENANT_MISMATCH"}}]}"#},
                "bodySize": 76
            },
            "timings": {"wait": 28}
        }));
        let mut ndjson = String::new();
        for e in entries {
            ndjson.push_str(&format!(
                "{{\"type\":\"resource-snapshot\",\"snapshot\":{}}}\n",
                e
            ));
        }
        scenarios.push(Scenario {
            name: "21_playwright_trace_zip",
            format: "ZIP",
            expected: AnomalyKind::SilentHttp200Fault,
            bytes: wrap_zip_single("trace.network", ndjson.as_bytes()),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 22. HAR_WEBSOCKET_ERROR_FRAME (_webSocketMessages)
    {
        let mut entries = noisy_har_entries(120, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 920),
            "time": 110.0,
            "request": {
                "method": "GET",
                "url": "wss://rt.example.test/socket",
                "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 0
            },
            "response": {
                "status": 101,
                "statusText": "Switching Protocols",
                "headers": [],
                "content": {"size": 0, "text": ""},
                "bodySize": 0
            },
            "_webSocketMessages": [
                {"type": "send", "opcode": 1, "data": format!("{{\"token\":\"{api_key}\"}}")},
                {"type": "receive", "opcode": 1, "data": "{\"error\":\"token_expired\",\"code\":\"WS_AUTH_DROP\"}"}
            ],
            "timings": {"wait": 110}
        }));
        scenarios.push(Scenario {
            name: "22_har_websocket_error",
            format: "HAR",
            expected: AnomalyKind::SilentHttp200Fault,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 23. PLAYWRIGHT_ZIP_REDIRECT_STRIP
    {
        let mut entries = noisy_har_entries(120, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 930),
            "time": 14.0,
            "request": {
                "method": "POST",
                "url": "https://api.example.test/v1/sync",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 16
            },
            "response": {
                "status": 307,
                "statusText": "Temporary Redirect",
                "headers": [{"name": "Location", "value": "https://eu.example.test/v1/sync"}],
                "content": {"size": 0, "text": ""},
                "bodySize": 0
            },
            "timings": {"wait": 14}
        }));
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 955),
            "time": 19.0,
            "request": {
                "method": "POST",
                "url": "https://eu.example.test/v1/sync",
                "httpVersion": "HTTP/2.0",
                "headers": [],
                "bodySize": 16
            },
            "response": {
                "status": 403,
                "statusText": "Forbidden",
                "headers": [],
                "content": {"size": 24, "text": "{\"error\":\"missing_auth\"}"},
                "bodySize": 24
            },
            "timings": {"wait": 19}
        }));
        scenarios.push(Scenario {
            name: "23_zip_redirect_strip",
            format: "ZIP",
            expected: AnomalyKind::RedirectAuthStrip,
            bytes: wrap_zip_single("capture.har", &wrap_har(entries)),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 24. SANITIZE_HAR_ROUNDTRIP (Zero-Leak Vault verification on sanitized HAR)
    {
        let mut entries = noisy_har_entries(120, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 970),
            "time": 25.0,
            "request": {
                "method": "POST",
                "url": "https://api.example.test/graphql",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 32
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 45, "text": r#"{"errors":[{"message":"sanitize_check"}]}"#},
                "bodySize": 45
            },
            "timings": {"wait": 25}
        }));
        let raw_har = wrap_har(entries);
        let cap = parse_capture(&raw_har).unwrap();
        let clean_har = nxa_core::export_sanitized_har(&cap);
        scenarios.push(Scenario {
            name: "24_sanitize_roundtrip",
            format: "HAR",
            expected: AnomalyKind::SilentHttp200Fault,
            bytes: clean_har.into_bytes(),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 25. CONTENT_TYPE_BODY_MISMATCH (multipart missing boundary)
    {
        let mut entries = noisy_har_entries(180, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 900),
            "time": 34.0,
            "request": {
                "method": "POST",
                "url": "https://api.example.test/v1/attachments",
                "httpVersion": "HTTP/1.1",
                "headers": [
                    {"name": "Authorization", "value": format!("Bearer {valid_jwt}")},
                    {"name": "Content-Type", "value": "multipart/form-data"}
                ],
                "postData": {"text": "------FormBoundary\r\nContent-Disposition: form-data; name=\"file\""},
                "bodySize": 64
            },
            "response": {
                "status": 400,
                "statusText": "Bad Request",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 42, "text": r#"{"error":"Multipart: Boundary not found"}"#},
                "bodySize": 42
            },
            "timings": {"wait": 28}
        }));
        scenarios.push(Scenario {
            name: "25_multipart_no_boundary",
            format: "HAR",
            expected: AnomalyKind::ContentTypeBodyMismatch,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 26. SCHEMA_VALIDATION_REJECT (camelCase vs snake_case)
    {
        let mut entries = noisy_har_entries(180, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 950),
            "time": 29.0,
            "request": {
                "method": "POST",
                "url": "https://api.example.test/v2/invoices",
                "httpVersion": "HTTP/2.0",
                "headers": [
                    {"name": "Authorization", "value": format!("Bearer {valid_jwt}")},
                    {"name": "Content-Type", "value": "application/json"}
                ],
                "postData": {"text": r#"{"customerId":"cus_99","amountCents":4900}"#},
                "bodySize": 42
            },
            "response": {
                "status": 422,
                "statusText": "Unprocessable Entity",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {"size": 82, "text": r#"{"detail":[{"loc":["body","customer_id"],"msg":"Field required","type":"missing"}]}"#},
                "bodySize": 82
            },
            "timings": {"wait": 22}
        }));
        scenarios.push(Scenario {
            name: "26_schema_camel_snake",
            format: "HAR",
            expected: AnomalyKind::SchemaValidationReject,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 27. REDIRECT_LOOP_OR_PROTO_MISMATCH (301 http -> https loop)
    {
        let mut entries = noisy_har_entries(180, base_sec, &valid_jwt, api_key);
        for hop in 0..4u64 {
            entries.push(json!({
                "startedDateTime": format_ts(base_sec, 1000 + hop * 25),
                "time": 12.0,
                "request": {
                    "method": "GET",
                    "url": "http://app.example.test/dashboard",
                    "httpVersion": "HTTP/1.1",
                    "headers": [{"name": "Cookie", "value": format!("sid={session_cookie}")}],
                    "bodySize": 0
                },
                "response": {
                    "status": 301,
                    "statusText": "Moved Permanently",
                    "headers": [{"name": "Location", "value": "https://app.example.test/dashboard"}],
                    "content": {"size": 0, "text": ""},
                    "bodySize": 0
                },
                "timings": {"wait": 10}
            }));
        }
        scenarios.push(Scenario {
            name: "27_redirect_proto_loop",
            format: "HAR",
            expected: AnomalyKind::RedirectLoopOrProtoMismatch,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into(), session_cookie.into()],
        });
    }

    // 28. REDIRECT_LOOP_OR_PROTO_MISMATCH (421 Misdirected Request)
    {
        let mut entries = noisy_har_entries(180, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 1100),
            "time": 19.0,
            "request": {
                "method": "GET",
                "url": "https://tenant-b.example.test/api/profile",
                "httpVersion": "HTTP/2.0",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "bodySize": 0
            },
            "response": {
                "status": 421,
                "statusText": "Misdirected Request",
                "headers": [],
                "content": {"size": 19, "text": "Misdirected Request"},
                "bodySize": 19
            },
            "timings": {"wait": 15}
        }));
        scenarios.push(Scenario {
            name: "28_http2_421_misdirected",
            format: "HAR",
            expected: AnomalyKind::RedirectLoopOrProtoMismatch,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 29. MCP_JSONRPC_FAULT (Streamable HTTP SSE tools/call isError=true)
    {
        let mut entries = noisy_har_entries(160, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 900),
            "time": 42.0,
            "request": {
                "method": "POST",
                "url": "https://mcp.example.test/mcp",
                "headers": [
                    {"name": "Authorization", "value": format!("Bearer {valid_jwt}")},
                    {"name": "X-Tenant-Id", "value": "acme-prod"}
                ],
                "postData": {"text": r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"query_database","arguments":{"sql":"SELECT * FROM invoices"}}}"#}
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "text/event-stream"}],
                "content": {
                    "size": 160,
                    "text": "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"relation invoices does not exist\"}]}}\n\n"
                },
                "bodySize": 160
            },
            "timings": {"wait": 42}
        }));
        scenarios.push(Scenario {
            name: "29_mcp_streamable_sse_is_error",
            format: "HAR",
            expected: AnomalyKind::McpJsonrpcFault,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 30. MCP_JSONRPC_FAULT (JSON-RPC 2.0 batch partial error)
    {
        let mut entries = noisy_har_entries(160, base_sec, &valid_jwt, api_key);
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 920),
            "time": 28.0,
            "request": {
                "method": "POST",
                "url": "https://mcp.example.test/rpc",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}],
                "postData": {"text": r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"billing.charge"}]"#}
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {
                    "size": 140,
                    "text": r#"[{"jsonrpc":"2.0","id":1,"result":"pong"},{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"Insufficient quota"}}]"#
                },
                "bodySize": 140
            },
            "timings": {"wait": 28}
        }));
        scenarios.push(Scenario {
            name: "30_jsonrpc_batch_partial_error",
            format: "HAR",
            expected: AnomalyKind::McpJsonrpcFault,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 31. SSE_STREAM_MID_FLIGHT_FAULT (Anthropic max_tokens truncating input_json_delta)
    {
        let mut entries = noisy_har_entries(160, base_sec, &valid_jwt, api_key);
        let sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"sql\\\":\\\"SELECT * FROM orders\"}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 940),
            "time": 115.0,
            "request": {
                "method": "POST",
                "url": "https://api.anthropic.com/v1/messages",
                "headers": [{"name": "X-Api-Key", "value": api_key}]
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "text/event-stream"}],
                "content": {"size": sse.len(), "text": sse},
                "bodySize": sse.len()
            },
            "timings": {"wait": 115}
        }));
        scenarios.push(Scenario {
            name: "31_anthropic_max_tokens_tool_trunc",
            format: "HAR",
            expected: AnomalyKind::SseStreamMidFlightFault,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    // 32. SSE_STREAM_MID_FLIGHT_FAULT (OpenAI finish_reason=length truncating tool_calls arguments)
    {
        let mut entries = noisy_har_entries(160, base_sec, &valid_jwt, api_key);
        let sse = concat!(
            "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"create_pr\",\"arguments\":\"{\\\"title\\\":\\\"Fix bug\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        entries.push(json!({
            "startedDateTime": format_ts(base_sec, 960),
            "time": 130.0,
            "request": {
                "method": "POST",
                "url": "https://api.openai.com/v1/chat/completions",
                "headers": [{"name": "Authorization", "value": format!("Bearer {valid_jwt}")}]
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "text/event-stream"}],
                "content": {"size": sse.len(), "text": sse},
                "bodySize": sse.len()
            },
            "timings": {"wait": 130}
        }));
        scenarios.push(Scenario {
            name: "32_openai_length_tool_trunc",
            format: "HAR",
            expected: AnomalyKind::SseStreamMidFlightFault,
            bytes: wrap_har(entries),
            planted_secrets: vec![valid_jwt.clone(), api_key.into()],
        });
    }

    scenarios
}

fn wrap_zip_single(filename: &str, data: &[u8]) -> Vec<u8> {
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;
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

fn write_bg_pcap_packets<W: Write>(writer: &mut PcapWriter<W>, pairs: usize) {
    for i in 0..pairs {
        let port = 40000 + (i as u16);
        let req = format!(
            "GET /assets/chunk-{i}.js HTTP/1.1\r\nHost: cdn.example.test\r\nAccept: */*\r\nUser-Agent: nxa-bench/1.0\r\n\r\n"
        );
        let res = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nCache-Control: public, max-age=31536000\r\nContent-Length: 48\r\n\r\n/* synthetic bundle chunk {i:03} */ console.log(1);"
        );
        let mut p_req = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 2], [203, 0, 113, 50], 64)
            .tcp(port, 80, 1000, 65535)
            .write(&mut p_req, req.as_bytes())
            .unwrap();
        writer
            .write_packet(&PcapPacket::new(
                Duration::from_millis(500 + (i as u64) * 4),
                p_req.len() as u32,
                &p_req,
            ))
            .unwrap();

        let mut p_res = Vec::new();
        PacketBuilder::ethernet2([6, 5, 4, 3, 2, 1], [1, 2, 3, 4, 5, 6])
            .ipv4([203, 0, 113, 50], [10, 0, 0, 2], 64)
            .tcp(80, port, 2000, 65535)
            .write(&mut p_res, res.as_bytes())
            .unwrap();
        writer
            .write_packet(&PcapPacket::new(
                Duration::from_millis(502 + (i as u64) * 4),
                p_res.len() as u32,
                &p_res,
            ))
            .unwrap();
    }
}

fn write_bg_pcapng_packets<W: Write>(writer: &mut PcapNgWriter<W>, pairs: usize) {
    for i in 0..pairs {
        let port = 40000 + (i as u16);
        let req = format!(
            "GET /assets/chunk-{i}.js HTTP/1.1\r\nHost: cdn.example.test\r\nAccept: */*\r\nUser-Agent: nxa-bench/1.0\r\n\r\n"
        );
        let res = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nCache-Control: public, max-age=31536000\r\nContent-Length: 48\r\n\r\n/* synthetic bundle chunk {i:03} */ console.log(1);"
        );
        let mut p_req = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 2], [203, 0, 113, 50], 64)
            .tcp(port, 80, 1000, 65535)
            .write(&mut p_req, req.as_bytes())
            .unwrap();
        writer
            .write_pcapng_block(EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_millis(500 + (i as u64) * 4),
                original_len: p_req.len() as u32,
                data: Cow::Owned(p_req),
                options: vec![],
            })
            .unwrap();

        let mut p_res = Vec::new();
        PacketBuilder::ethernet2([6, 5, 4, 3, 2, 1], [1, 2, 3, 4, 5, 6])
            .ipv4([203, 0, 113, 50], [10, 0, 0, 2], 64)
            .tcp(80, port, 2000, 65535)
            .write(&mut p_res, res.as_bytes())
            .unwrap();
        writer
            .write_pcapng_block(EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_millis(502 + (i as u64) * 4),
                original_len: p_res.len() as u32,
                data: Cow::Owned(p_res),
                options: vec![],
            })
            .unwrap();
    }
}

fn synth_pcap_dns_nxdomain() -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = PcapWriter::with_header(
        &mut out,
        PcapHeader {
            datalink: DataLink::ETHERNET,
            ..Default::default()
        },
    )
    .unwrap();

    // DNS query for bad.internal.test (tx=0x1234)
    let mut q = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for lbl in ["bad", "internal", "test"] {
        q.push(lbl.len() as u8);
        q.extend_from_slice(lbl.as_bytes());
    }
    q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);

    // DNS response NXDOMAIN (rcode=3)
    let mut r = q.clone();
    r[2] = 0x81;
    r[3] = 0x83;

    let mut pkt1 = Vec::new();
    PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
        .ipv4([10, 0, 0, 2], [8, 8, 8, 8], 64)
        .udp(54321, 53)
        .write(&mut pkt1, &q)
        .unwrap();
    writer
        .write_packet(&PcapPacket::new(
            Duration::from_millis(100),
            pkt1.len() as u32,
            &pkt1,
        ))
        .unwrap();

    let mut pkt2 = Vec::new();
    PacketBuilder::ethernet2([6, 5, 4, 3, 2, 1], [1, 2, 3, 4, 5, 6])
        .ipv4([8, 8, 8, 8], [10, 0, 0, 2], 64)
        .udp(53, 54321)
        .write(&mut pkt2, &r)
        .unwrap();
    writer
        .write_packet(&PcapPacket::new(
            Duration::from_millis(118),
            pkt2.len() as u32,
            &pkt2,
        ))
        .unwrap();

    write_bg_pcap_packets(&mut writer, 160);
    let _ = writer;
    out
}

fn synth_pcap_syn_timeout() -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = PcapWriter::with_header(
        &mut out,
        PcapHeader {
            datalink: DataLink::ETHERNET,
            ..Default::default()
        },
    )
    .unwrap();

    for t_ms in [0u64, 1000, 3000] {
        let mut pkt = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 2], [198, 51, 100, 42], 64)
            .tcp(51000, 443, 1000, 65535)
            .syn()
            .write(&mut pkt, &[])
            .unwrap();
        writer
            .write_packet(&PcapPacket::new(
                Duration::from_millis(t_ms),
                pkt.len() as u32,
                &pkt,
            ))
            .unwrap();
    }
    write_bg_pcap_packets(&mut writer, 160);
    let _ = writer;
    out
}

fn synth_pcapng_tls_alert() -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = PcapNgWriter::new(&mut out).unwrap();
    writer
        .write_pcapng_block(InterfaceDescriptionBlock {
            linktype: DataLink::ETHERNET,
            snaplen: 65535,
            options: vec![],
        })
        .unwrap();

    // Minimal TLS ClientHello with SNI "payments.example.test"
    let sni = b"payments.example.test";
    let mut ch_body = vec![0x03, 0x03];
    ch_body.extend_from_slice(&[0u8; 32]); // random
    ch_body.push(0); // session_id len
    ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suite
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression
    let sni_ext_len = (sni.len() + 5) as u16;
    let total_ext_len = sni_ext_len + 4;
    ch_body.extend_from_slice(&total_ext_len.to_be_bytes());
    ch_body.extend_from_slice(&[0x00, 0x00]); // SNI ext type
    ch_body.extend_from_slice(&sni_ext_len.to_be_bytes());
    ch_body.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
    ch_body.push(0x00); // host_name
    ch_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(sni);

    let mut hs = vec![0x01, 0x00, (ch_body.len() >> 8) as u8, ch_body.len() as u8];
    hs.extend_from_slice(&ch_body);
    let mut tls_ch = vec![22, 0x03, 0x01, (hs.len() >> 8) as u8, hs.len() as u8];
    tls_ch.extend_from_slice(&hs);

    // Fatal TLS Alert: handshake_failure (40)
    let tls_alert = vec![21, 0x03, 0x03, 0x00, 0x02, 2, 40];

    let mut p1 = Vec::new();
    PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
        .ipv4([10, 0, 0, 2], [203, 0, 113, 9], 64)
        .tcp(52000, 443, 1, 65535)
        .write(&mut p1, &tls_ch)
        .unwrap();
    writer
        .write_pcapng_block(EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_millis(10),
            original_len: p1.len() as u32,
            data: Cow::Owned(p1),
            options: vec![],
        })
        .unwrap();

    let mut p2 = Vec::new();
    PacketBuilder::ethernet2([6, 5, 4, 3, 2, 1], [1, 2, 3, 4, 5, 6])
        .ipv4([203, 0, 113, 9], [10, 0, 0, 2], 64)
        .tcp(443, 52000, 1, 65535)
        .write(&mut p2, &tls_alert)
        .unwrap();
    writer
        .write_pcapng_block(EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_millis(35),
            original_len: p2.len() as u32,
            data: Cow::Owned(p2),
            options: vec![],
        })
        .unwrap();

    write_bg_pcapng_packets(&mut writer, 160);
    let _ = writer;
    out
}

fn synth_pcap_tcp_rst(jwt: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = PcapWriter::with_header(
        &mut out,
        PcapHeader {
            datalink: DataLink::ETHERNET,
            ..Default::default()
        },
    )
    .unwrap();

    let req = format!(
        "GET /v1/stream HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer {jwt}\r\n\r\n"
    );
    let mut p1 = Vec::new();
    PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
        .ipv4([10, 0, 0, 2], [203, 0, 113, 10], 64)
        .tcp(53000, 80, 100, 65535)
        .write(&mut p1, req.as_bytes())
        .unwrap();
    writer
        .write_packet(&PcapPacket::new(
            Duration::from_millis(50),
            p1.len() as u32,
            &p1,
        ))
        .unwrap();

    let mut p2 = Vec::new();
    PacketBuilder::ethernet2([6, 5, 4, 3, 2, 1], [1, 2, 3, 4, 5, 6])
        .ipv4([203, 0, 113, 10], [10, 0, 0, 2], 64)
        .tcp(80, 53000, 200, 65535)
        .rst()
        .write(&mut p2, &[])
        .unwrap();
    writer
        .write_packet(&PcapPacket::new(
            Duration::from_millis(120),
            p2.len() as u32,
            &p2,
        ))
        .unwrap();

    write_bg_pcap_packets(&mut writer, 160);
    let _ = writer;
    out
}

fn synth_pcap_ws_close() -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = PcapWriter::with_header(
        &mut out,
        PcapHeader {
            datalink: DataLink::ETHERNET,
            ..Default::default()
        },
    )
    .unwrap();

    let req = b"GET /ws/events HTTP/1.1\r\nHost: rt.example.test\r\nUpgrade: websocket\r\n\r\n";
    let mut res = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".to_vec();
    res.extend_from_slice(&[0x88, 0x02, 0x03, 0xf0]); // close code 1008

    let mut p1 = Vec::new();
    PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
        .ipv4([10, 0, 0, 2], [203, 0, 113, 15], 64)
        .tcp(54000, 80, 1, 65535)
        .write(&mut p1, req)
        .unwrap();
    writer
        .write_packet(&PcapPacket::new(
            Duration::from_millis(10),
            p1.len() as u32,
            &p1,
        ))
        .unwrap();

    let mut p2 = Vec::new();
    PacketBuilder::ethernet2([6, 5, 4, 3, 2, 1], [1, 2, 3, 4, 5, 6])
        .ipv4([203, 0, 113, 15], [10, 0, 0, 2], 64)
        .tcp(80, 54000, 1, 65535)
        .write(&mut p2, &res)
        .unwrap();
    writer
        .write_packet(&PcapPacket::new(
            Duration::from_millis(45),
            p2.len() as u32,
            &p2,
        ))
        .unwrap();

    write_bg_pcap_packets(&mut writer, 160);
    let _ = writer;
    out
}

fn synth_pcapng_tls_unknown_ca() -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = PcapNgWriter::new(&mut out).unwrap();
    writer
        .write_pcapng_block(InterfaceDescriptionBlock {
            linktype: DataLink::ETHERNET,
            snaplen: 65535,
            options: vec![],
        })
        .unwrap();

    let tls_alert = vec![21, 0x03, 0x03, 0x00, 0x02, 2, 48]; // fatal:unknown_ca
    let mut p = Vec::new();
    PacketBuilder::ethernet2([6, 5, 4, 3, 2, 1], [1, 2, 3, 4, 5, 6])
        .ipv4([203, 0, 113, 20], [10, 0, 0, 2], 64)
        .tcp(443, 52100, 1, 65535)
        .write(&mut p, &tls_alert)
        .unwrap();
    writer
        .write_pcapng_block(EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_millis(25),
            original_len: p.len() as u32,
            data: Cow::Owned(p),
            options: vec![],
        })
        .unwrap();
    write_bg_pcapng_packets(&mut writer, 160);
    let _ = writer;
    out
}

fn main() {
    let scenarios = build_scenarios();
    let mut passed = 0usize;
    let mut leaked = 0usize;
    let mut total_raw_tokens = 0usize;
    let mut total_out_tokens = 0usize;

    println!(
        "{:<28} {:<7} {:>8} {:>9} {:>9} {:>8} {:>6}",
        "SCENARIO", "FORMAT", "LAT(ms)", "RAW_TOK", "NXA_TOK", "REDUCT", "MATCH"
    );
    println!("{}", "-".repeat(82));

    for (idx, sc) in scenarios.iter().enumerate() {
        let t0 = Instant::now();
        let cap = parse_capture(&sc.bytes).expect("parse failed");
        let report = critique(&cap, CritiqueFocus::All);
        let text = format_critique(&report);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // Generate hero SVG from scenario 1
        if idx == 0 {
            let _ = fs::create_dir_all("assets");
            let _ = fs::create_dir_all("docs/assets");
            let svg = render_waterfall_svg(&cap, &report.anomalies, None);
            let _ = fs::write("assets/hero-waterfall.svg", &svg);
            let _ = fs::write("docs/assets/hero-waterfall.svg", &svg);
        }

        let matched = report.anomalies.iter().any(|a| a.kind == sc.expected);
        if matched {
            passed += 1;
        }
        for secret in &sc.planted_secrets {
            if text.contains(secret) {
                leaked += 1;
                eprintln!("SECRET LEAK in {}: {}", sc.name, secret);
            }
        }

        // Raw token baseline:
        // - HAR / JSONL: raw UTF-8 text bytes / 4
        // - HAR.GZ: uncompressed HAR UTF-8 text bytes / 4 (LLMs cannot read gzip binary)
        // - PCAP / PCAPNG: equivalent `tshark -T json` verbose packet dump (~3x binary wire size) / 4
        let raw_bytes = match sc.format {
            "HAR.GZ" => {
                use flate2::read::GzDecoder;
                use std::io::Read;
                let mut dec = GzDecoder::new(&sc.bytes[..]);
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf)
                    .map(|_| buf.len())
                    .unwrap_or(sc.bytes.len())
            }
            "PCAP" | "PCAPNG" => sc.bytes.len() * 3,
            _ => sc.bytes.len(),
        };
        let raw_tok = (raw_bytes / 4).max(1);
        let out_tok = (text.len() / 4).max(1);
        total_raw_tokens += raw_tok;
        total_out_tokens += out_tok;
        let reduction = (1.0 - (out_tok as f64 / raw_tok as f64)) * 100.0;

        println!(
            "{:<28} {:<7} {:>8.2} {:>9} {:>9} {:>7.1}% {:>6}",
            sc.name,
            sc.format,
            elapsed_ms,
            raw_tok,
            out_tok,
            reduction,
            if matched { "OK" } else { "FAIL" }
        );
    }

    let overall_red = (1.0 - (total_out_tokens as f64 / total_raw_tokens as f64)) * 100.0;
    println!("{}", "-".repeat(82));
    println!(
        "SUMMARY: {}/{} recall | {} raw secrets leaked | total tokens: {} -> {} ({:.2}% reduction)",
        passed,
        scenarios.len(),
        leaked,
        total_raw_tokens,
        total_out_tokens,
        overall_red
    );

    assert_eq!(passed, scenarios.len(), "Expected 28/28 recall");
    assert_eq!(leaked, 0, "Expected 0 leaked secrets");
}
