//! 12 Deterministic Causal Root-Cause Detectors + Compact Agent Formatter.

use crate::model::{
    Anomaly, AnomalyKind, Capture, CritiqueFocus, CritiqueReport, DnsRecord, Flow, PayloadFault,
    Severity, TransportFault,
};
use std::collections::HashMap;

pub fn critique(capture: &Capture, focus: CritiqueFocus) -> CritiqueReport {
    let mut anomalies = Vec::new();

    detect_auth_refresh_race(&capture.flows, &mut anomalies);
    detect_redirect_auth_strip(&capture.flows, &mut anomalies);
    detect_cors_preflight_failure(&capture.flows, &mut anomalies);
    detect_silent_http200_fault(&capture.flows, &mut anomalies);
    detect_n_plus_one_waterfall(&capture.flows, &mut anomalies);
    detect_transport_tls_dns_fault(&capture.flows, &mut anomalies);
    detect_payload_fault(&capture.flows, &mut anomalies);
    detect_tail_latency_bottleneck(&capture.flows, &mut anomalies);
    detect_sse_stream_mid_flight_fault(&capture.flows, &mut anomalies);
    detect_rate_limit_retry_storm(&capture.flows, &mut anomalies);
    detect_cookie_policy_rejection(&capture.flows, &mut anomalies);
    detect_happy_eyeballs_ipv6_fallback_stall(&capture.flows, &capture.dns_records, &mut anomalies);

    anomalies.retain(|a| a.kind.matches_focus(focus));
    anomalies.sort_by_key(|a| match a.severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
    });

    let failed_flows = capture.flows.iter().filter(|f| f.is_failed()).count();

    CritiqueReport {
        total_flows: capture.flows.len(),
        failed_flows,
        duration_ms: capture.total_duration_ms(),
        anomalies,
        vault: capture.vault.clone(),
    }
}

pub fn format_critique(report: &CritiqueReport) -> String {
    if report.anomalies.is_empty() {
        return format!(
            "OK: {} flows clean (0 anomalies, {} secrets vaulted)",
            report.total_flows,
            report.vault.total_redacted()
        );
    }

    let mut out = String::new();
    out.push_str(&format!(
        "NXA CRITIQUE | {} flows ({} failed) | {:.0}ms window | {} root-cause anomalies\n",
        report.total_flows,
        report.failed_flows,
        report.duration_ms,
        report.anomalies.len()
    ));

    for (idx, a) in report.anomalies.iter().enumerate() {
        let sev = match a.severity {
            Severity::Critical => "CRIT",
            Severity::High => "HIGH",
            Severity::Medium => "MED",
        };
        let flow_ref = match a.primary_flow_id {
            Some(id) => format!(" @f{}", id),
            None => String::new(),
        };
        out.push_str(&format!(
            "\n{}. [{}][{}]{} {}\n   Evidence: {}\n   Fix: {}\n",
            idx + 1,
            sev,
            a.kind.as_str(),
            flow_ref,
            a.title,
            a.evidence,
            a.fix_hint
        ));
    }

    out.push_str(&format!(
        "\n[VAULT] Redacted {} secrets (jwt:{} bearer:{} cookie:{} other:{}) | 0 raw secrets emitted\n",
        report.vault.total_redacted(),
        report.vault.jwt_count,
        report.vault.bearer_count,
        report.vault.cookie_count,
        report.vault.secret_count
    ));
    if let Some(first_id) = report.anomalies.iter().find_map(|a| a.primary_flow_id) {
        out.push_str(&format!("Drill down: nxa inspect @f{first_id} <file>\n"));
    }

    out
}

/// Normalize UUIDs, hex IDs, and numeric path segments to `{id}`.
pub fn normalize_path(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.is_empty() {
                return seg;
            }
            if seg.chars().all(|c| c.is_ascii_digit()) {
                return "{id}";
            }
            if is_uuid_like(seg) {
                return "{id}";
            }
            if seg.len() >= 16 && seg.chars().all(|c| c.is_ascii_hexdigit()) {
                return "{id}";
            }
            seg
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn is_uuid_like(s: &str) -> bool {
    s.len() == 36
        && s.as_bytes()[8] == b'-'
        && s.as_bytes()[13] == b'-'
        && s.as_bytes()[18] == b'-'
        && s.as_bytes()[23] == b'-'
        && s.bytes()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

fn is_auth_endpoint(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.contains("/auth")
        || p.contains("/token")
        || p.contains("/refresh")
        || p.contains("/oauth")
        || p.contains("/session")
        || p.contains("/login")
}

// 1. AUTH_REFRESH_RACE
fn detect_auth_refresh_race(flows: &[Flow], out: &mut Vec<Anomaly>) {
    let auth_flows: Vec<&Flow> = flows
        .iter()
        .filter(|f| {
            is_auth_endpoint(&f.path) && (200..300).contains(&f.status) && !f.res_tokens.is_empty()
        })
        .collect();

    for f in flows {
        if f.status != 401 && f.status != 403 {
            continue;
        }
        let expired_tok = f.req_tokens.iter().find(|t| t.contains("EXPIRED("));
        let nearby_refresh = auth_flows.iter().find(|af| {
            let delta = (f.started_ms - af.started_ms).abs();
            delta <= 5000.0 && af.res_tokens.iter().any(|nt| !f.req_tokens.contains(nt))
        });

        if let Some(af) = nearby_refresh {
            let sent = f
                .req_tokens
                .first()
                .cloned()
                .unwrap_or_else(|| "<none>".to_string());
            let issued = af
                .res_tokens
                .first()
                .cloned()
                .unwrap_or_else(|| "<new>".to_string());
            let delta_ms = (af.started_ms + af.duration_ms) - f.started_ms;
            let timing_note = if delta_ms >= 0.0 {
                format!("{:.0}ms before #{} finished refreshing", delta_ms, af.id)
            } else {
                format!("{:.0}ms after #{} issued new token", -delta_ms, af.id)
            };
            out.push(Anomaly {
                kind: AnomalyKind::AuthRefreshRace,
                severity: Severity::Critical,
                primary_flow_id: Some(f.id),
                related_flow_ids: vec![af.id],
                title: format!(
                    "{} {} -> {} (stale token race with #{})",
                    f.method, f.path, f.status, af.id
                ),
                evidence: format!(
                    "Flow #{} sent {} {} ({} {} -> {}), which issued {}.",
                    f.id, sent, timing_note, af.method, af.path, af.status, issued
                ),
                fix_hint: "Await single-flight token refresh promise before dispatching concurrent API requests, or retry once on 401 with the newly issued token.".to_string(),
            });
        } else if let Some(exp) = expired_tok {
            out.push(Anomaly {
                kind: AnomalyKind::AuthRefreshRace,
                severity: Severity::Critical,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!("{} {} -> {} with expired JWT", f.method, f.path, f.status),
                evidence: format!("Flow #{} sent expired token {}.", f.id, exp),
                fix_hint: "Proactively refresh access tokens before exp skew window (e.g. 30s before expiry).".to_string(),
            });
        }
    }
}

// 2. REDIRECT_AUTH_STRIP
fn detect_redirect_auth_strip(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for (i, f) in flows.iter().enumerate() {
        if !matches!(f.status, 301 | 302 | 303 | 307 | 308) {
            continue;
        }
        let had_auth = f.req_header("authorization").is_some() || f.req_header("cookie").is_some();
        if !had_auth {
            continue;
        }
        let Some(loc) = f.res_header("location") else {
            continue;
        };
        let (_, target_host, target_path, _) = crate::ingest::har::split_url(loc);
        if target_host.is_empty() || target_host.eq_ignore_ascii_case(&f.host) {
            continue;
        }
        // Look ahead for follow-up request to target_host/target_path that lost auth and got 401/403
        if let Some(next) = flows[i + 1..].iter().take(15).find(|nf| {
            nf.host.eq_ignore_ascii_case(&target_host)
                && nf.path == target_path
                && (nf.status == 401 || nf.status == 403)
                && nf.req_header("authorization").is_none()
        }) {
            out.push(Anomaly {
                kind: AnomalyKind::RedirectAuthStrip,
                severity: Severity::Critical,
                primary_flow_id: Some(next.id),
                related_flow_ids: vec![f.id],
                title: format!(
                    "Cross-origin {} redirect ({} -> {}) stripped Authorization",
                    f.status, f.host, target_host
                ),
                evidence: format!(
                    "Flow #{} ({} {} -> {}) redirected to {}://{}{}; follow-up #{} omitted Authorization and returned {}.",
                    f.id, f.method, f.path, f.status, next.scheme, target_host, target_path, next.id, next.status
                ),
                fix_hint: "Call the canonical target host directly (avoiding cross-origin redirect) or use a same-origin proxy so Authorization headers are preserved.".to_string(),
            });
        }
    }
}

// 3. CORS_PREFLIGHT_FAILURE
fn detect_cors_preflight_failure(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for f in flows {
        if !f.method.eq_ignore_ascii_case("OPTIONS") {
            continue;
        }
        let Some(origin) = f.req_header("origin") else {
            continue;
        };
        let Some(req_method) = f.req_header("access-control-request-method") else {
            continue;
        };

        let mut reasons = Vec::new();
        if f.status >= 400 || f.status == 0 {
            reasons.push(format!("preflight returned HTTP {}", f.status));
        }
        match f.res_header("access-control-allow-origin") {
            None => reasons.push("missing Access-Control-Allow-Origin".to_string()),
            Some(acao) if acao != "*" && !acao.eq_ignore_ascii_case(origin) => {
                reasons.push(format!(
                    "ACAO '{}' does not match Origin '{}'",
                    acao, origin
                ));
            }
            _ => {}
        }
        if let Some(req_hdrs) = f.req_header("access-control-request-headers") {
            let allowed = f
                .res_header("access-control-allow-headers")
                .unwrap_or("")
                .to_ascii_lowercase();
            if allowed != "*" {
                for rh in req_hdrs.split(',').map(|s| s.trim().to_ascii_lowercase()) {
                    if !rh.is_empty() && !allowed.split(',').any(|a| a.trim() == rh) {
                        reasons.push(format!("requested header '{}' not in ACAH", rh));
                    }
                }
            }
        }

        if !reasons.is_empty() {
            out.push(Anomaly {
                kind: AnomalyKind::CorsPreflightFailure,
                severity: Severity::High,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!(
                    "CORS preflight failed for {} {} (Origin: {})",
                    req_method, f.path, origin
                ),
                evidence: format!("Flow #{} OPTIONS {} -> {}: {}.", f.id, f.path, f.status, reasons.join("; ")),
                fix_hint: "Configure server CORS middleware to allow this Origin, method, and requested headers on OPTIONS preflight responses.".to_string(),
            });
        }
    }
}

// 4. SILENT_HTTP200_FAULT
fn detect_silent_http200_fault(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for f in flows {
        if let Some(ref ws_err) = f.ws_error {
            out.push(Anomaly {
                kind: AnomalyKind::SilentHttp200Fault,
                severity: Severity::High,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!(
                    "WebSocket mid-session error frame on {} {}",
                    f.method, f.path
                ),
                evidence: format!(
                    "Flow #{} received WebSocket error payload: {}.",
                    f.id, ws_err
                ),
                fix_hint: "Inspect the WebSocket auth/session lifecycle and handle mid-session error frames with reconnect + token refresh.".to_string(),
            });
            continue;
        }
        if let Some(code) = f.ws_close_code {
            if code >= 1002 {
                out.push(Anomaly {
                    kind: AnomalyKind::SilentHttp200Fault,
                    severity: Severity::High,
                    primary_flow_id: Some(f.id),
                    related_flow_ids: Vec::new(),
                    title: format!("WebSocket abnormal close ({code}) on {} {}", f.method, f.path),
                    evidence: format!(
                        "Flow #{} upgraded via HTTP 101 but closed with WebSocket status code {code}.",
                        f.id
                    ),
                    fix_hint: "Inspect server WebSocket close reason (1006=abnormal, 1008=policy violation, 1011=server error) and auth/heartbeat handling.".to_string(),
                });
                continue;
            }
        }
        if let Some(ref gs) = f.grpc_status {
            if gs != "0" {
                let msg = f
                    .res_header("grpc-message")
                    .unwrap_or("non-zero grpc-status");
                out.push(Anomaly {
                    kind: AnomalyKind::SilentHttp200Fault,
                    severity: Severity::High,
                    primary_flow_id: Some(f.id),
                    related_flow_ids: Vec::new(),
                    title: format!(
                        "gRPC failure over HTTP {} ({} {})",
                        f.status, f.method, f.path
                    ),
                    evidence: format!(
                        "Flow #{} returned HTTP {} with grpc-status={} ({}).",
                        f.id, f.status, gs, msg
                    ),
                    fix_hint:
                        "Check gRPC status trailers instead of relying solely on HTTP 200 status."
                            .to_string(),
                });
                continue;
            }
        }
        if f.status == 200 && f.has_silent_fault() && !is_sse_flow(f) {
            let snippet = f
                .res_body_preview
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(140)
                .collect::<String>();
            out.push(Anomaly {
                kind: AnomalyKind::SilentHttp200Fault,
                severity: Severity::High,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!("Silent error payload inside HTTP 200 ({} {})", f.method, f.path),
                evidence: format!("Flow #{} returned 200 OK with error body: {}", f.id, snippet),
                fix_hint: "Inspect application-level error fields (GraphQL errors / success:false / error) and map them to explicit error handling.".to_string(),
            });
        }
    }
}

// 5. N_PLUS_ONE_WATERFALL
fn detect_n_plus_one_waterfall(flows: &[Flow], out: &mut Vec<Anomaly>) {
    let mut groups: HashMap<(String, String, String), Vec<&Flow>> = HashMap::new();
    for f in flows {
        if f.method == "DNS" || f.method == "TCP" || f.method == "TLS" {
            continue;
        }
        let norm = normalize_path(&f.path);
        // Only flag parameterized or repeated API-like endpoints
        if norm.contains("{id}") || f.path.starts_with("/api") || f.path.starts_with("/v1") {
            groups
                .entry((f.method.clone(), f.host.clone(), norm))
                .or_default()
                .push(f);
        }
    }

    for ((method, host, norm_path), mut group) in groups {
        if group.len() < 6 {
            continue;
        }
        group.sort_by(|a, b| {
            a.started_ms
                .partial_cmp(&b.started_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let first_start = group.first().map(|f| f.started_ms).unwrap_or(0.0);
        let last_end = group
            .iter()
            .map(|f| f.started_ms + f.duration_ms)
            .fold(0.0_f64, f64::max);
        let wall_ms = (last_end - first_start).max(1.0);
        let sum_ms: f64 = group.iter().map(|f| f.duration_ms).sum();
        let max_single_ms = group.iter().map(|f| f.duration_ms).fold(0.0_f64, f64::max);

        if wall_ms <= 30_000.0 {
            let ids: Vec<usize> = group.iter().map(|f| f.id).collect();
            out.push(Anomaly {
                kind: AnomalyKind::NPlusOneWaterfall,
                severity: Severity::Medium,
                primary_flow_id: ids.first().copied(),
                related_flow_ids: ids.iter().skip(1).copied().collect(),
                title: format!("N+1 waterfall: {}x {} {}", group.len(), method, norm_path),
                evidence: format!(
                    "{} requests to {}{} totaled {:.0}ms cumulative ({:.0}ms wall time vs ~{:.0}ms if batched/parallelized).",
                    group.len(), host, norm_path, sum_ms, wall_ms, max_single_ms
                ),
                fix_hint: "Batch IDs into a single bulk endpoint (e.g. ?ids=...) or use DataLoader/GraphQL batching.".to_string(),
            });
        }
    }
}

// 6. TRANSPORT_TLS_DNS_FAULT
fn detect_transport_tls_dns_fault(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for f in flows {
        let Some(ref fault) = f.transport_fault else {
            continue;
        };
        let (title, evidence, hint) = match fault {
            TransportFault::DnsFailure { qname, rcode } => (
                format!("DNS resolution failed for {} ({})", qname, rcode),
                format!("Flow #{} DNS lookup for '{}' returned {} in {:.1}ms.", f.id, qname, rcode, f.duration_ms),
                "Verify hostname spelling, DNS zone records, and upstream resolver configuration.",
            ),
            TransportFault::SynTimeout => (
                format!("TCP SYN timeout connecting to {}", f.host),
                format!("Flow #{} retransmitted SYN to {} with no SYN-ACK over {:.0}ms.", f.id, f.host, f.duration_ms),
                "Check firewall/security-group rules, target port availability, and routing.",
            ),
            TransportFault::TcpReset => (
                format!("TCP connection reset (RST) on {}", f.host),
                format!("Flow #{} to {} aborted mid-stream with TCP RST after {:.0}ms.", f.id, f.host, f.duration_ms),
                "Check upstream server crashes, load balancer idle timeouts, or connection pool reuse of half-closed sockets.",
            ),
            TransportFault::ZeroWindowStall => (
                format!("TCP zero-window stall on {}", f.host),
                format!("Flow #{} observed TCP receive window=0 on {}.", f.id, f.host),
                "Investigate receiver backpressure or slow consumer reading from the socket.",
            ),
            TransportFault::TlsAlert { sni, alert } => (
                format!("TLS handshake alert ({}) for {}", alert, sni.as_deref().unwrap_or(&f.host)),
                format!("Flow #{} SNI={} received TLS alert '{}'.", f.id, sni.as_deref().unwrap_or(&f.host), alert),
                "Verify server certificate chain, SNI hostname, CA trust store, and supported TLS versions/ciphers.",
            ),
        };
        out.push(Anomaly {
            kind: AnomalyKind::TransportTlsDnsFault,
            severity: Severity::Critical,
            primary_flow_id: Some(f.id),
            related_flow_ids: Vec::new(),
            title,
            evidence,
            fix_hint: hint.to_string(),
        });
    }
}

// 7. PAYLOAD_TRUNCATION_OR_CORRUPTION
fn detect_payload_fault(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for f in flows {
        let Some(ref fault) = f.payload_fault else {
            continue;
        };
        let (title, evidence) = match fault {
            PayloadFault::Truncated { expected, actual } => (
                format!("Truncated response body on {} {}", f.method, f.path),
                format!(
                    "Flow #{} declared Content-Length: {} but received only {} bytes.",
                    f.id, expected, actual
                ),
            ),
            PayloadFault::MalformedChunked => (
                format!(
                    "Malformed chunked transfer encoding on {} {}",
                    f.method, f.path
                ),
                format!("Flow #{} failed chunked framing decode.", f.id),
            ),
            PayloadFault::DecompressionFailed(msg) => (
                format!("Payload decompression failed on {} {}", f.method, f.path),
                format!("Flow #{} failed content decoding: {}.", f.id, msg),
            ),
        };
        out.push(Anomaly {
            kind: AnomalyKind::PayloadTruncationOrCorruption,
            severity: Severity::High,
            primary_flow_id: Some(f.id),
            related_flow_ids: Vec::new(),
            title,
            evidence,
            fix_hint: "Check reverse proxy buffering/timeout limits and Content-Encoding / Content-Length header consistency.".to_string(),
        });
    }
}

// 8. TAIL_LATENCY_BOTTLENECK
fn detect_tail_latency_bottleneck(flows: &[Flow], out: &mut Vec<Anomaly>) {
    let mut durs: Vec<f64> = flows
        .iter()
        .filter(|f| f.duration_ms > 0.0 && f.transport_fault.is_none())
        .map(|f| f.duration_ms)
        .collect();
    if durs.len() < 3 {
        return;
    }
    durs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = durs[durs.len() / 2].max(1.0);

    let mut outliers: Vec<&Flow> = flows
        .iter()
        .filter(|f| {
            f.transport_fault.is_none() && f.duration_ms >= 500.0 && f.duration_ms >= median * 3.0
        })
        .collect();
    outliers.sort_by(|a, b| {
        b.duration_ms
            .partial_cmp(&a.duration_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    // Report top 3 tail outliers to keep report concise
    for f in outliers.into_iter().take(3) {
        let (phase, phase_ms) = f.timings.dominant_phase();
        let pct = if f.duration_ms > 0.0 {
            (phase_ms / f.duration_ms * 100.0).min(100.0)
        } else {
            0.0
        };
        out.push(Anomaly {
            kind: AnomalyKind::TailLatencyBottleneck,
            severity: Severity::Medium,
            primary_flow_id: Some(f.id),
            related_flow_ids: Vec::new(),
            title: format!(
                "Tail latency outlier: {} {} took {:.0}ms ({:.1}x median)",
                f.method,
                f.path,
                f.duration_ms,
                f.duration_ms / median
            ),
            evidence: format!(
                "Flow #{} duration {:.0}ms vs median {:.0}ms; dominant phase: {} ({:.0}ms, {:.0}%).",
                f.id, f.duration_ms, median, phase, phase_ms, pct
            ),
            fix_hint: format!("Optimize the {} phase for {} {}.", phase, f.method, f.path),
        });
    }
}

fn is_sse_flow(f: &Flow) -> bool {
    f.res_header("content-type")
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false)
}

// 9. SSE_STREAM_MID_FLIGHT_FAULT
fn detect_sse_stream_mid_flight_fault(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for f in flows {
        if f.status != 200 || !is_sse_flow(f) {
            continue;
        }
        let mut reason: Option<String> = None;
        if let Some(ref body) = f.res_body_preview {
            let mut has_event_error = false;
            let mut has_data_error = false;
            let mut has_unclosed_json = false;
            for raw_line in body.lines() {
                let line = raw_line.trim();
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("event:") {
                    let ev = lower.trim_start_matches("event:").trim();
                    if ev == "error" || ev.ends_with(".error") {
                        has_event_error = true;
                    }
                } else if lower.starts_with("data:") {
                    let payload = line[5..].trim();
                    if payload.is_empty() || payload == "[DONE]" {
                        continue;
                    }
                    if payload.starts_with('{') {
                        match serde_json::from_str::<serde_json::Value>(payload) {
                            Ok(val) => {
                                if let Some(obj) = val.as_object() {
                                    if obj.get("error").map(|e| !e.is_null()).unwrap_or(false)
                                        || obj.get("type").and_then(|v| v.as_str()) == Some("error")
                                    {
                                        has_data_error = true;
                                    }
                                }
                            }
                            Err(_) => {
                                has_unclosed_json = true;
                            }
                        }
                    }
                }
            }
            if has_event_error {
                reason = Some("SSE stream emitted mid-flight 'event: error'".to_string());
            } else if has_data_error {
                reason = Some("SSE stream emitted JSON error payload in data chunk".to_string());
            } else if has_unclosed_json {
                reason =
                    Some("SSE stream terminated with unclosed/malformed JSON chunk".to_string());
            }
        }
        if reason.is_none() && (f.payload_fault.is_some() || f.transport_fault.is_some()) {
            reason = Some("SSE stream aborted prematurely mid-flight".to_string());
        }

        if let Some(why) = reason {
            out.push(Anomaly {
                kind: AnomalyKind::SseStreamMidFlightFault,
                severity: Severity::High,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!(
                    "SSE mid-stream fault over HTTP 200 ({} {})",
                    f.method, f.path
                ),
                evidence: format!("Flow #{} ({} {} -> 200 text/event-stream): {}.", f.id, f.method, f.path, why),
                fix_hint: "Parse SSE event/data frames for mid-stream errors and truncated JSON chunks; implement resumable stream retry with Last-Event-ID.".to_string(),
            });
        }
    }
}

// 10. RATE_LIMIT_RETRY_STORM
fn detect_rate_limit_retry_storm(flows: &[Flow], out: &mut Vec<Anomaly>) {
    let mut groups: HashMap<(String, String, String), Vec<&Flow>> = HashMap::new();
    for f in flows {
        if f.method == "DNS" || f.method == "TCP" || f.method == "TLS" {
            continue;
        }
        groups
            .entry((f.method.clone(), f.host.clone(), normalize_path(&f.path)))
            .or_default()
            .push(f);
    }

    for ((method, host, norm_path), mut group) in groups {
        group.sort_by(|a, b| {
            a.started_ms
                .partial_cmp(&b.started_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let rate_limited: Vec<usize> = group
            .iter()
            .enumerate()
            .filter(|(_, f)| f.status == 429 || f.status == 503)
            .map(|(i, _)| i)
            .collect();
        if rate_limited.is_empty() {
            continue;
        }

        let mut retry_after_violations = 0usize;
        let mut rapid_hammer_retries = 0usize;
        let mut min_delta_ms = f64::INFINITY;
        let mut retry_after_ms_seen: Option<f64> = None;
        let mut storm_ids = Vec::new();

        for &idx in &rate_limited {
            let f = group[idx];
            storm_ids.push(f.id);
            let retry_after_ms = f
                .res_header("retry-after")
                .and_then(|v| v.trim().parse::<f64>().ok())
                .map(|secs| secs * 1000.0);
            if let Some(ra) = retry_after_ms {
                retry_after_ms_seen = Some(ra);
            }
            if let Some(next) = group.get(idx + 1) {
                let delta = (next.started_ms - f.started_ms).max(0.0);
                if delta < min_delta_ms {
                    min_delta_ms = delta;
                }
                if let Some(ra) = retry_after_ms {
                    if delta + 1.0 < ra {
                        retry_after_violations += 1;
                    }
                } else if delta < 100.0 {
                    rapid_hammer_retries += 1;
                }
            }
        }

        if retry_after_violations > 0 || (rate_limited.len() >= 2 && rapid_hammer_retries >= 2) {
            let primary = storm_ids.first().copied();
            let related = storm_ids.iter().skip(1).copied().collect();
            let detail = if retry_after_violations > 0 {
                format!(
                    "{} retries violated Retry-After ({:.0}ms) with min interval {:.0}ms",
                    retry_after_violations,
                    retry_after_ms_seen.unwrap_or(0.0),
                    min_delta_ms
                )
            } else {
                format!(
                    "{} rapid retries hammered <100ms apart (min {:.0}ms) without backoff",
                    rapid_hammer_retries, min_delta_ms
                )
            };
            out.push(Anomaly {
                kind: AnomalyKind::RateLimitRetryStorm,
                severity: Severity::High,
                primary_flow_id: primary,
                related_flow_ids: related,
                title: format!(
                    "Rate-limit retry storm: {}x 429/503 on {} {}",
                    rate_limited.len(),
                    method,
                    norm_path
                ),
                evidence: format!(
                    "{} failed responses on {}{}; {} ({}x retry amplification).",
                    rate_limited.len(),
                    host,
                    norm_path,
                    detail,
                    group.len()
                ),
                fix_hint: "Honor the Retry-After response header and apply exponential backoff with jitter + circuit breaking.".to_string(),
            });
        }
    }
}

// 11. COOKIE_POLICY_REJECTION
fn detect_cookie_policy_rejection(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for (i, f) in flows.iter().enumerate() {
        let set_cookies: Vec<&str> = f
            .res_headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
            .map(|h| h.value.as_str())
            .collect();
        if set_cookies.is_empty() {
            continue;
        }

        for sc in set_cookies {
            let parts: Vec<&str> = sc.split(';').map(|s| s.trim()).collect();
            let cookie_name = parts
                .first()
                .and_then(|p| p.split('=').next())
                .unwrap_or("cookie")
                .trim();
            let mut has_secure = false;
            let mut samesite: Option<String> = None;
            let mut max_age: Option<i64> = None;
            let mut domain: Option<String> = None;
            let mut path: Option<String> = None;

            for attr in parts.iter().skip(1) {
                let lower = attr.to_ascii_lowercase();
                if lower == "secure" {
                    has_secure = true;
                } else if let Some(v) = lower.strip_prefix("samesite=") {
                    samesite = Some(v.trim().to_string());
                } else if let Some(v) = lower.strip_prefix("max-age=") {
                    max_age = v.trim().parse::<i64>().ok();
                } else if let Some(v) = lower.strip_prefix("domain=") {
                    domain = Some(v.trim().trim_start_matches('.').to_string());
                } else if let Some(v) = lower.strip_prefix("path=") {
                    path = Some(v.trim().to_string());
                }
            }

            let mut reason: Option<String> = None;
            let mut related_id: Option<usize> = None;

            if has_secure && f.scheme.eq_ignore_ascii_case("http") {
                reason = Some(format!(
                    "Set-Cookie '{}' has Secure attribute over insecure http://",
                    cookie_name
                ));
            } else if samesite.as_deref() == Some("none") && !has_secure {
                reason = Some(format!(
                    "Set-Cookie '{}' has SameSite=None without required Secure attribute",
                    cookie_name
                ));
            } else if let Some(ma) = max_age {
                if ma <= 0 && is_auth_endpoint(&f.path) {
                    reason = Some(format!(
                        "Set-Cookie '{}' on auth endpoint has expired Max-Age={}",
                        cookie_name, ma
                    ));
                }
            }

            // Check subsequent request to same host that omitted Cookie
            if reason.is_none() {
                if let Some(next) = flows[i + 1..].iter().take(10).find(|nf| {
                    nf.host.eq_ignore_ascii_case(&f.host)
                        && nf.req_header("cookie").is_none()
                        && (nf.status == 401 || nf.status == 403)
                }) {
                    if let Some(ref d) = domain {
                        if !next.host.to_ascii_lowercase().ends_with(d) {
                            reason = Some(format!(
                                "Set-Cookie '{}' Domain='{}' does not match follow-up host '{}'",
                                cookie_name, d, next.host
                            ));
                            related_id = Some(next.id);
                        }
                    }
                    if reason.is_none() {
                        if let Some(ref p) = path {
                            if !next.path.starts_with(p) {
                                reason = Some(format!(
                                    "Set-Cookie '{}' Path='{}' does not match follow-up path '{}'",
                                    cookie_name, p, next.path
                                ));
                                related_id = Some(next.id);
                            }
                        }
                    }
                    if reason.is_none()
                        && matches!(samesite.as_deref(), Some("strict") | Some("lax"))
                    {
                        if let Some(origin) = next.req_header("origin") {
                            if !origin
                                .to_ascii_lowercase()
                                .contains(&f.host.to_ascii_lowercase())
                            {
                                reason = Some(format!(
                                    "Set-Cookie '{}' SameSite={} blocked on cross-origin request from '{}'",
                                    cookie_name,
                                    samesite.as_deref().unwrap_or(""),
                                    origin
                                ));
                                related_id = Some(next.id);
                            }
                        }
                    }
                }
            }

            if let Some(why) = reason {
                out.push(Anomaly {
                    kind: AnomalyKind::CookiePolicyRejection,
                    severity: Severity::High,
                    primary_flow_id: Some(f.id),
                    related_flow_ids: related_id.into_iter().collect(),
                    title: format!("Cookie policy rejection for '{}' on {} {}", cookie_name, f.method, f.path),
                    evidence: format!("Flow #{} ({}://{}{}): {}.", f.id, f.scheme, f.host, f.path, why),
                    fix_hint: "Align Set-Cookie Secure, SameSite, Domain, Path, and Max-Age attributes with the request scheme and origin.".to_string(),
                });
                break;
            }
        }
    }
}

// 12. HAPPY_EYEBALLS_IPV6_FALLBACK_STALL
fn detect_happy_eyeballs_ipv6_fallback_stall(
    flows: &[Flow],
    dns_records: &[DnsRecord],
    out: &mut Vec<Anomaly>,
) {
    let mut ipv6_hosts: HashMap<String, bool> = HashMap::new();
    for d in dns_records {
        if d.qtype.eq_ignore_ascii_case("AAAA") && d.rcode.eq_ignore_ascii_case("NOERROR") {
            ipv6_hosts.insert(d.qname.to_ascii_lowercase(), true);
        }
    }

    for (i, f) in flows.iter().enumerate() {
        let is_ipv6_ip = f
            .server_ip
            .as_deref()
            .map(|ip| ip.contains(':'))
            .unwrap_or(false);
        let failed_connect =
            matches!(f.transport_fault, Some(TransportFault::SynTimeout)) || f.status == 0;
        if !is_ipv6_ip || !failed_connect || f.duration_ms < 150.0 {
            continue;
        }

        if let Some(v4) = flows[i + 1..].iter().take(10).find(|nf| {
            nf.host.eq_ignore_ascii_case(&f.host)
                && (nf.started_ms - f.started_ms).abs() <= 10_000.0
                && nf.status > 0
                && nf
                    .server_ip
                    .as_deref()
                    .map(|ip| ip.contains('.') && !ip.contains(':'))
                    .unwrap_or(false)
        }) {
            let dns_note = if ipv6_hosts.contains_key(&f.host.to_ascii_lowercase()) {
                "after dual-stack AAAA+A DNS resolution"
            } else {
                "on dual-stack connection attempt"
            };
            out.push(Anomaly {
                kind: AnomalyKind::HappyEyeballsIpv6FallbackStall,
                severity: Severity::High,
                primary_flow_id: Some(f.id),
                related_flow_ids: vec![v4.id],
                title: format!(
                    "Happy Eyeballs IPv6 fallback stall on {} ({:.0}ms wasted)",
                    f.host, f.duration_ms
                ),
                evidence: format!(
                    "Flow #{} timed out connecting to IPv6 {} ({:.0}ms) {} before flow #{} succeeded on IPv4 {} ({:.0}ms).",
                    f.id,
                    f.server_ip.as_deref().unwrap_or("ipv6"),
                    f.duration_ms,
                    dns_note,
                    v4.id,
                    v4.server_ip.as_deref().unwrap_or("ipv4"),
                    v4.duration_ms
                ),
                fix_hint: "Fix broken IPv6 routing/firewall on the target host or remove unreachable AAAA DNS records.".to_string(),
            });
        }
    }
}
