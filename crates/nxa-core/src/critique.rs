//! 16 Deterministic Causal Root-Cause Detectors + Compact Agent Formatter.

use crate::model::{
    Anomaly, AnomalyKind, Capture, CausalLink, CritiqueFocus, CritiqueReport, DnsRecord,
    FailureObservation, Flow, FusedEvidence, PayloadFault, Severity, TransportFault,
};
use std::collections::{HashMap, HashSet};

pub fn critique(capture: &Capture, focus: CritiqueFocus) -> CritiqueReport {
    let mut anomalies = Vec::new();

    let successes = capture.later_successes();
    detect_auth_refresh_race(&capture.flows, &successes, &mut anomalies);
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
    detect_content_type_body_mismatch(&capture.flows, &mut anomalies);
    detect_schema_validation_reject(&capture.flows, &mut anomalies);
    detect_redirect_loop_or_proto_mismatch(&capture.flows, &mut anomalies);
    detect_mcp_jsonrpc_fault(&capture.flows, &mut anomalies);

    let causal_chains = build_causal_links(&capture.flows);

    let total_anomalies = anomalies.len();
    anomalies.retain(|a| a.kind.matches_focus(focus));
    anomalies.sort_by_key(|a| match a.severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
    });

    populate_fused_evidence(&capture.flows, &mut anomalies);

    let covered: HashSet<_> = anomalies
        .iter()
        .flat_map(|anomaly| {
            anomaly
                .primary_flow_id
                .into_iter()
                .chain(anomaly.related_flow_ids.iter().copied())
        })
        .collect();
    let mut failed: Vec<_> = capture
        .flows
        .iter()
        .filter(|flow| flow.is_failed())
        .collect();
    let failed_flows = failed.len();
    failed.retain(|flow| !covered.contains(&flow.id));
    failed.sort_by_key(|flow| {
        (
            flow.is_static_asset(),
            successes.contains_key(&flow.id),
            (400..500).contains(&flow.status),
            matches!(flow.method.as_str(), "GET" | "HEAD"),
        )
    });
    let observations = failed
        .into_iter()
        .take(3)
        .map(|flow| FailureObservation {
            flow_id: flow.id,
            method: flow.method.clone(),
            path: flow.path.clone(),
            status: flow.status,
            static_asset: flow.is_static_asset(),
            later_success: successes.get(&flow.id).copied(),
            response: flow
                .res_body_preview
                .as_deref()
                .or_else(|| (flow.status == 0).then_some(flow.status_text.as_str()))
                .filter(|body| !body.trim().is_empty())
                .map(|body| truncate_inline(body, 160)),
        })
        .collect();

    CritiqueReport {
        total_flows: capture.flows.len(),
        failed_flows,
        duration_ms: capture.total_duration_ms(),
        filtered_out: anomalies.len() != total_anomalies,
        first_missing_body_id: capture
            .flows
            .iter()
            .find(|flow| flow.missing_response_body())
            .map(|flow| flow.id),
        observations,
        anomalies,
        vault: capture.vault.clone(),
        causal_chains,
        code_pointers: Vec::new(),
    }
}

pub fn format_critique(report: &CritiqueReport) -> String {
    if report.total_flows == 0 && report.anomalies.is_empty() {
        return "No analyzable flows. Check DNS/TLS metadata or export a HAR with response bodies."
            .into();
    }
    if report.is_clean() {
        return format!(
            "OK: {} flows clean (0 anomalies, {} secrets vaulted); network evidence only, not a test verdict",
            report.total_flows,
            report.vault.total_redacted()
        );
    }

    let mut out = String::new();
    out.push_str(&format!(
        "NXA CRITIQUE | {} flows ({} with error signals) | {:.0}ms window | detector matches: {}\nNetwork evidence only, not a test verdict.\n",
        report.total_flows,
        report.failed_flows,
        report.duration_ms,
        report.anomalies.len()
    ));
    if report.filtered_out {
        out.push_str("Some matches hidden by --focus; use --focus all for the full report.\n");
    }
    if let Some(id) = report.first_missing_body_id {
        out.push_str(&format!("Incomplete evidence: response body unavailable at @f{id}; export a HAR with response bodies to check application errors.\n"));
    }
    if !report.observations.is_empty() {
        out.push_str("\nObserved responses (sample; verify expected status and retries):\n");
        for observation in &report.observations {
            out.push_str(&format!(
                "  @f{} {} {} -> {}",
                observation.flow_id, observation.method, observation.path, observation.status
            ));
            if observation.status == 0 {
                out.push_str(" (no response)");
            }
            if observation.static_asset {
                out.push_str(" (static asset)");
            }
            if let Some(id) = observation.later_success {
                out.push_str(&format!(" (later success @f{id})"));
            }
            if let Some(response) = &observation.response {
                out.push_str(&format!(" | {response}"));
            }
            out.push('\n');
        }
    }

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
            "\n{}. [{}][{}]{} {}\n   Evidence: {}\n",
            idx + 1,
            sev,
            a.kind.as_str(),
            flow_ref,
            a.title,
            a.evidence
        ));
        if let Some(ref fe) = a.fused_evidence {
            if !fe.key_headers.is_empty() {
                out.push_str(&format!("   Headers: {}\n", fe.key_headers.join(" | ")));
            }
            if let Some(ref snippet) = fe.error_snippet {
                if !a.evidence.contains(snippet) {
                    out.push_str(&format!("   Payload: {}\n", snippet));
                }
            }
        }
        out.push_str(&format!("   Next: {}\n", a.fix_hint));
    }

    if !report.causal_chains.is_empty() {
        out.push_str("\nCausal chains:\n");
        for link in report.causal_chains.iter().take(5) {
            out.push_str(&format!("  {} ({})\n", link.summary, link.reason));
        }
    }

    crate::locator::format_code_pointers(&mut out, &report.code_pointers);

    out.push_str(&format!(
        "\n[VAULT] Redacted {} secrets (jwt:{} bearer:{} cookie:{} other:{})\n",
        report.vault.total_redacted(),
        report.vault.jwt_count,
        report.vault.bearer_count,
        report.vault.cookie_count,
        report.vault.secret_count
    ));
    let urgent = report.observations.iter().find(|item| {
        !item.static_asset
            && item.later_success.is_none()
            && (item.status >= 500 || item.status == 0)
    });
    if let Some(first_id) = report
        .anomalies
        .iter()
        .filter(|anomaly| anomaly.severity != Severity::Medium)
        .find_map(|a| a.primary_flow_id)
        .or_else(|| urgent.map(|item| item.flow_id))
        .or_else(|| report.anomalies.iter().find_map(|a| a.primary_flow_id))
        .or_else(|| report.observations.first().map(|item| item.flow_id))
    {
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
fn detect_auth_refresh_race(
    flows: &[Flow],
    successes: &HashMap<usize, usize>,
    out: &mut Vec<Anomaly>,
) {
    let auth_flows: Vec<&Flow> = flows
        .iter()
        .filter(|f| {
            is_auth_endpoint(&f.path) && (200..300).contains(&f.status) && !f.res_tokens.is_empty()
        })
        .collect();

    for f in flows {
        if !matches!(f.status, 401 | 403) || successes.contains_key(&f.id) || f.is_static_asset() {
            continue;
        }
        let Some(sent) = f
            .req_tokens
            .iter()
            .find(|token| token.starts_with("<JWT#") && token.contains("EXPIRED("))
        else {
            continue;
        };
        let subject = sent.split_whitespace().nth(1);
        let nearby_refresh = auth_flows.iter().find_map(|af| {
            if !af.host.eq_ignore_ascii_case(&f.host)
                || af.started_ms > f.started_ms + f.duration_ms
                || f.started_ms > af.started_ms + af.duration_ms
                || subject == Some("sub:none")
            {
                return None;
            }
            af.res_tokens
                .iter()
                .find(|issued| {
                    issued.starts_with("<JWT#")
                        && issued.contains("exp:VALID(")
                        && issued.split_whitespace().nth(1) == subject
                })
                .map(|issued| (af, issued))
        });

        if let Some((af, issued)) = nearby_refresh {
            let delta_ms = (af.started_ms + af.duration_ms) - f.started_ms;
            let timing_note = format!("{:.0}ms before #{} finished refreshing", delta_ms, af.id);
            out.push(Anomaly {
                fused_evidence: None,
                kind: AnomalyKind::AuthRefreshRace,
                severity: Severity::Critical,
                primary_flow_id: Some(f.id),
                related_flow_ids: vec![af.id],
                title: format!(
                    "{} {} -> {} (possible stale token race with #{})",
                    f.method, f.path, f.status, af.id
                ),
                evidence: format!(
                    "Flow #{} sent {} {} ({} {} -> {}), which issued {}.",
                    f.id, sent, timing_note, af.method, af.path, af.status, issued
                ),
                fix_hint: "Await single-flight token refresh promise before dispatching concurrent API requests, or retry once on 401 with the newly issued token.".to_string(),
            });
        } else {
            out.push(Anomaly {
                fused_evidence: None,
                kind: AnomalyKind::AuthRefreshRace,
                severity: Severity::Medium,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!("{} {} -> {} with expired JWT", f.method, f.path, f.status),
                evidence: format!("Flow #{} sent expired token {}; no matching overlapping refresh observed.", f.id, sent),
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
                fused_evidence: None,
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
                fused_evidence: None,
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
                fused_evidence: None,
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
                fused_evidence: None,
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
                    fused_evidence: None,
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
        if f.status == 200 && f.has_silent_fault() && !is_sse_flow(f) && !has_mcp_jsonrpc_fault(f) {
            let snippet = f
                .res_body_preview
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(140)
                .collect::<String>();
            let relay_hint = f
                .res_body_preview
                .as_deref()
                .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                .and_then(|v| {
                    let err = v.get("error")?.as_object()?;
                    let etype = err.get("type").and_then(|t| t.as_str());
                    let emsg = err.get("message").and_then(|m| m.as_str());
                    match (etype, emsg) {
                        (Some(t), Some(m)) => Some(format!("{}: {}", t, truncate_inline(m, 96))),
                        (Some(t), None) => Some(t.to_string()),
                        (None, Some(m)) => Some(truncate_inline(m, 96)),
                        (None, None) => None,
                    }
                });
            let title = match &relay_hint {
                Some(h) => format!(
                    "Application/relay error in HTTP 200 ({} {}): {}",
                    f.method, f.path, h
                ),
                None => format!(
                    "Application error signal in HTTP 200 ({} {})",
                    f.method, f.path
                ),
            };
            out.push(Anomaly {
                fused_evidence: None,
                kind: AnomalyKind::SilentHttp200Fault,
                severity: Severity::Medium,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title,
                evidence: format!("Flow #{} returned 200 OK. Payload: {}", f.id, snippet),
                fix_hint: "Check whether the rejection was expected by the test or API contract. If not, compare the submitted fields with the caller and response.".to_string(),
            });
        }
    }
}

// 5. N_PLUS_ONE_WATERFALL
fn detect_n_plus_one_waterfall(flows: &[Flow], out: &mut Vec<Anomaly>) {
    let mut groups: HashMap<(String, String, String), Vec<&Flow>> = HashMap::new();
    for f in flows {
        if f.method == "DNS" || f.method == "TCP" || f.method == "TLS" || f.is_static_asset() {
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
        if group.len() < 6
            || group
                .iter()
                .all(|flow| flow.path == group[0].path && flow.query == group[0].query)
        {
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

        if max_single_ms > 0.0 && wall_ms >= 2.0 * max_single_ms && wall_ms <= 30_000.0 {
            let ids: Vec<usize> = group.iter().map(|f| f.id).collect();
            out.push(Anomaly {
                fused_evidence: None,
                kind: AnomalyKind::NPlusOneWaterfall,
                severity: Severity::Medium,
                primary_flow_id: ids.first().copied(),
                related_flow_ids: ids.iter().skip(1).copied().collect(),
                title: format!("Possible N+1 waterfall: {}x {} {}", group.len(), method, norm_path),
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
            fused_evidence: None,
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
                fused_evidence: None,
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
                fused_evidence: None,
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
        if f.status != 200 || !is_sse_flow(f) || has_mcp_jsonrpc_fault(f) {
            continue;
        }
        let mut reason: Option<String> = None;
        if let Some(ref body) = f.res_body_preview {
            let mut has_event_error = false;
            let mut data_error_detail: Option<String> = None;
            let mut has_unclosed_json = false;
            let mut response_status_fault: Option<String> = None;

            // Anthropic SSE tracking
            let mut saw_anthropic_start = false;
            let mut saw_anthropic_stop = false;
            let mut anthropic_stop_reason: Option<String> = None;
            let mut anthropic_tool_json = String::new();

            // OpenAI Chat / Responses SSE tracking
            let mut saw_openai_chunk = false;
            let mut saw_done = false;
            let mut openai_finish_reason: Option<String> = None;
            let mut openai_tool_args: HashMap<usize, String> = HashMap::new();

            for raw_line in body.lines() {
                let line = raw_line.trim();
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("event:") {
                    let ev = lower.trim_start_matches("event:").trim();
                    if ev == "error" || ev.ends_with(".error") {
                        has_event_error = true;
                    } else if ev == "response.failed" || ev == "response.incomplete" {
                        response_status_fault =
                            Some(format!("OpenAI Responses SSE emitted '{}'", ev));
                    } else if ev == "message_start" || ev == "content_block_start" {
                        saw_anthropic_start = true;
                    } else if ev == "message_stop" {
                        saw_anthropic_stop = true;
                    }
                } else if lower.starts_with("data:") {
                    let payload = line[5..].trim();
                    if payload.is_empty() {
                        continue;
                    }
                    if payload == "[DONE]" {
                        saw_done = true;
                        continue;
                    }
                    if payload.starts_with('{') {
                        match serde_json::from_str::<serde_json::Value>(payload) {
                            Ok(val) => {
                                if let Some(obj) = val.as_object() {
                                    let ev_type =
                                        obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                    if matches!(
                                        ev_type,
                                        "message_start"
                                            | "content_block_start"
                                            | "content_block_delta"
                                    ) {
                                        saw_anthropic_start = true;
                                    }
                                    if ev_type == "message_stop" {
                                        saw_anthropic_stop = true;
                                    }
                                    if ev_type == "content_block_delta" {
                                        if let Some(delta) =
                                            obj.get("delta").and_then(|d| d.as_object())
                                        {
                                            if delta.get("type").and_then(|t| t.as_str())
                                                == Some("input_json_delta")
                                            {
                                                if let Some(pj) = delta
                                                    .get("partial_json")
                                                    .and_then(|p| p.as_str())
                                                {
                                                    anthropic_tool_json.push_str(pj);
                                                }
                                            }
                                        }
                                    }
                                    if ev_type == "message_delta" {
                                        if let Some(sr) = val
                                            .pointer("/delta/stop_reason")
                                            .and_then(|s| s.as_str())
                                        {
                                            anthropic_stop_reason = Some(sr.to_string());
                                        }
                                    }
                                    if ev_type == "response.failed"
                                        || ev_type == "response.incomplete"
                                    {
                                        let detail = val
                                            .pointer("/response/error/message")
                                            .or_else(|| {
                                                val.pointer("/response/incomplete_details/reason")
                                            })
                                            .and_then(|v| v.as_str())
                                            .map(|m| format!(" ({})", truncate_inline(m, 80)))
                                            .unwrap_or_default();
                                        response_status_fault = Some(format!(
                                            "OpenAI Responses SSE emitted '{}'{}",
                                            ev_type, detail
                                        ));
                                    }
                                    if obj.get("object").and_then(|v| v.as_str())
                                        == Some("chat.completion.chunk")
                                    {
                                        saw_openai_chunk = true;
                                    }
                                    if let Some(choices) =
                                        obj.get("choices").and_then(|c| c.as_array())
                                    {
                                        for ch in choices {
                                            if let Some(fr) =
                                                ch.get("finish_reason").and_then(|v| v.as_str())
                                            {
                                                openai_finish_reason = Some(fr.to_string());
                                            }
                                            if let Some(tcs) = ch
                                                .pointer("/delta/tool_calls")
                                                .and_then(|v| v.as_array())
                                            {
                                                for tc in tcs {
                                                    let idx = tc
                                                        .get("index")
                                                        .and_then(|i| i.as_u64())
                                                        .unwrap_or(0)
                                                        as usize;
                                                    if let Some(args) = tc
                                                        .pointer("/function/arguments")
                                                        .and_then(|a| a.as_str())
                                                    {
                                                        openai_tool_args
                                                            .entry(idx)
                                                            .or_default()
                                                            .push_str(args);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if obj.get("error").map(|e| !e.is_null()).unwrap_or(false)
                                        || ev_type == "error"
                                    {
                                        let etype = val
                                            .pointer("/error/type")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("error");
                                        let emsg = val
                                            .pointer("/error/message")
                                            .or_else(|| obj.get("error").filter(|e| e.is_string()))
                                            .and_then(|v| v.as_str())
                                            .map(|m| format!(": {}", truncate_inline(m, 80)))
                                            .unwrap_or_default();
                                        data_error_detail = Some(format!(
                                            "SSE stream emitted mid-flight {} payload{}",
                                            etype, emsg
                                        ));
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

            let anthropic_truncated_tool = !anthropic_tool_json.is_empty()
                && serde_json::from_str::<serde_json::Value>(&anthropic_tool_json).is_err()
                && (anthropic_stop_reason.as_deref() == Some("max_tokens") || !saw_anthropic_stop);

            let openai_truncated_tool = openai_tool_args.values().any(|args| {
                !args.trim().is_empty() && serde_json::from_str::<serde_json::Value>(args).is_err()
            }) && matches!(
                openai_finish_reason.as_deref(),
                Some("length") | Some("content_filter") | None
            );

            if let Some(detail) = data_error_detail {
                reason = Some(detail);
            } else if let Some(resp_fault) = response_status_fault {
                reason = Some(resp_fault);
            } else if anthropic_truncated_tool {
                let sr = anthropic_stop_reason.as_deref().unwrap_or("abrupt_end");
                reason = Some(format!(
                    "Anthropic SSE truncated tool input_json_delta (stop_reason={}) into invalid/unclosed JSON",
                    sr
                ));
            } else if openai_truncated_tool {
                let fr = openai_finish_reason.as_deref().unwrap_or("abrupt_end");
                reason = Some(format!(
                    "OpenAI SSE truncated tool_calls[].function.arguments (finish_reason={}) into invalid/unclosed JSON",
                    fr
                ));
            } else if has_event_error {
                reason = Some("SSE stream emitted mid-flight 'event: error'".to_string());
            } else if has_unclosed_json {
                reason =
                    Some("SSE stream terminated with unclosed/malformed JSON chunk".to_string());
            } else if saw_anthropic_start && !saw_anthropic_stop {
                reason = Some(
                    "Anthropic SSE stream terminated abruptly without 'message_stop'".to_string(),
                );
            } else if saw_openai_chunk && !saw_done && openai_finish_reason.is_none() {
                reason = Some(
                    "OpenAI SSE stream terminated abruptly without '[DONE]' or finish_reason"
                        .to_string(),
                );
            }
        }
        if reason.is_none() && (f.payload_fault.is_some() || f.transport_fault.is_some()) {
            reason = Some("SSE stream aborted prematurely mid-flight".to_string());
        }

        if let Some(why) = reason {
            out.push(Anomaly {
                fused_evidence: None,
                kind: AnomalyKind::SseStreamMidFlightFault,
                severity: Severity::High,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!(
                    "SSE mid-stream fault over HTTP 200 ({} {})",
                    f.method, f.path
                ),
                evidence: format!("Flow #{} ({} {} -> 200 text/event-stream): {}.", f.id, f.method, f.path, why),
                fix_hint: "Parse SSE event/data frames for mid-stream errors, max_tokens/length tool-call JSON truncation, and missing [DONE]/message_stop; increase max_tokens or implement resumable retry.".to_string(),
            });
        }
    }
}

// 10. RATE_LIMIT_RETRY_STORM
fn detect_rate_limit_retry_storm(flows: &[Flow], out: &mut Vec<Anomaly>) {
    let mut groups = HashMap::new();
    for f in flows {
        if f.method == "DNS" || f.method == "TCP" || f.method == "TLS" {
            continue;
        }
        groups
            .entry((&f.method, &f.host, &f.path, &f.query, &f.req_body_preview))
            .or_insert_with(Vec::new)
            .push(f);
    }

    for ((method, host, norm_path, _, _), mut group) in groups {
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
                    if delta + 1.0 >= f.duration_ms && delta - f.duration_ms + 1.0 < ra {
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
                fused_evidence: None,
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
                fused_evidence: None,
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
                fused_evidence: None,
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

// 13. CONTENT_TYPE_BODY_MISMATCH
fn detect_content_type_body_mismatch(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for f in flows {
        let ct_raw = f.req_header("content-type").unwrap_or("");
        let ct_lower = ct_raw.to_ascii_lowercase();
        let body = f.req_body_preview.as_deref().unwrap_or("").trim();

        // Case 1: multipart/form-data without boundary=
        if ct_lower.starts_with("multipart/form-data") && !ct_lower.contains("boundary=") {
            out.push(Anomaly {
                kind: AnomalyKind::ContentTypeBodyMismatch,
                severity: Severity::Critical,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!(
                    "{} {} -> {} (multipart/form-data missing boundary)",
                    f.method, f.path, f.status
                ),
                evidence: format!(
                    "Flow #{} sent Content-Type '{}' without a '; boundary=...' parameter; server cannot parse multipart body.",
                    f.id, ct_raw
                ),
                fix_hint: "Remove manual 'Content-Type: multipart/form-data' header so fetch/HTTP client auto-generates the multipart boundary.".to_string(),
                fused_evidence: None,
            });
            continue;
        }

        if !matches!(f.status, 400 | 415 | 422) || body.is_empty() {
            continue;
        }

        // Case 2: JSON-shaped body sent with text/plain or missing Content-Type
        let looks_json = (body.starts_with('{') && body.contains(':'))
            || (body.starts_with('[') && (body.contains('{') || body.contains('"')));
        if looks_json && (ct_lower.is_empty() || ct_lower.starts_with("text/plain")) {
            let ct_desc = if ct_raw.is_empty() {
                "<missing>"
            } else {
                ct_raw
            };
            out.push(Anomaly {
                kind: AnomalyKind::ContentTypeBodyMismatch,
                severity: Severity::High,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!(
                    "{} {} -> {} (JSON body sent as {})",
                    f.method, f.path, f.status, ct_desc
                ),
                evidence: format!(
                    "Flow #{} sent a JSON-shaped payload with Content-Type '{}' and received HTTP {}.",
                    f.id, ct_desc, f.status
                ),
                fix_hint: "Set 'Content-Type: application/json' header when sending JSON payloads."
                    .to_string(),
                fused_evidence: None,
            });
            continue;
        }

        // Case 3: form-urlencoded body sent as application/json
        let looks_form = !body.starts_with('{')
            && !body.starts_with('[')
            && body.contains('=')
            && !body.contains('\n')
            && body
                .split('&')
                .all(|pair| pair.contains('=') && !pair.starts_with('='));
        if looks_form && ct_lower.contains("application/json") {
            out.push(Anomaly {
                kind: AnomalyKind::ContentTypeBodyMismatch,
                severity: Severity::High,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!(
                    "{} {} -> {} (form-urlencoded body sent as application/json)",
                    f.method, f.path, f.status
                ),
                evidence: format!(
                    "Flow #{} sent form-urlencoded body ('key=val') with Content-Type '{}' and received HTTP {}.",
                    f.id, ct_raw, f.status
                ),
                fix_hint: "Send JSON.stringify(payload) for 'application/json' or switch Content-Type to 'application/x-www-form-urlencoded'.".to_string(),
                fused_evidence: None,
            });
        }
    }
}

// 14. SCHEMA_VALIDATION_REJECT
fn detect_schema_validation_reject(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for f in flows {
        if !matches!(f.status, 400 | 422) {
            continue;
        }
        let Some(ref res_body) = f.res_body_preview else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(res_body) else {
            continue;
        };

        let mut field_errors: Vec<(Option<String>, String)> = Vec::new();

        // FastAPI / Pydantic: {"detail": [{"loc": ["body", "customer_id"], "msg": "Field required"}]}
        if let Some(arr) = val.get("detail").and_then(|v| v.as_array()) {
            for item in arr {
                let field = item
                    .get("loc")
                    .and_then(|v| v.as_array())
                    .and_then(|loc| loc.last())
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string());
                let msg = item
                    .get("msg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("validation error")
                    .to_string();
                if field.is_some() || !msg.is_empty() {
                    field_errors.push((field, msg));
                }
            }
        }

        // Zod: {"issues": [{"path": ["customer_id"], "message": "Required"}]} or {"error": {"issues": [...]}}
        let zod_issues = val.get("issues").and_then(|v| v.as_array()).or_else(|| {
            val.get("error")
                .and_then(|e| e.get("issues"))
                .and_then(|v| v.as_array())
        });
        if let Some(arr) = zod_issues {
            for item in arr {
                let field = item
                    .get("path")
                    .and_then(|v| v.as_array())
                    .and_then(|p| p.last())
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string());
                let msg = item
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("validation error")
                    .to_string();
                field_errors.push((field, msg));
            }
        }

        // Stripe / OpenAI: {"error": {"param": "customer_id", "message": "..."}}
        if field_errors.is_empty() {
            if let Some(err_obj) = val.get("error").and_then(|v| v.as_object()) {
                let param = err_obj
                    .get("param")
                    .or_else(|| err_obj.get("field"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let msg = err_obj
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if param.is_some() {
                    field_errors.push((param, msg));
                }
            }
        }

        // NestJS / Express: {"message": ["customer_id should not be empty"]}
        if field_errors.is_empty() {
            if let Some(arr) = val.get("message").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let first_word = s.split_whitespace().next().map(|w| {
                            w.trim_matches(|c: char| !c.is_alphanumeric() && c != '_')
                                .to_string()
                        });
                        field_errors.push((first_word, s.to_string()));
                    }
                }
            }
        }

        if field_errors.is_empty() {
            continue;
        }

        // Check camelCase vs snake_case mismatch against request JSON keys
        let req_keys: Vec<String> = f
            .req_body_preview
            .as_deref()
            .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
            .and_then(|v| v.as_object().cloned())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();

        let mut case_mismatches = Vec::new();
        for (field_opt, _) in &field_errors {
            if let Some(expected) = field_opt {
                let expected_norm = normalize_case_key(expected);
                for sent in &req_keys {
                    if sent != expected && normalize_case_key(sent) == expected_norm {
                        case_mismatches.push(format!("sent '{}' instead of '{}'", sent, expected));
                    }
                }
            }
        }

        let summary_fields: Vec<String> = field_errors
            .iter()
            .take(3)
            .map(|(f_opt, msg)| match f_opt {
                Some(name) => format!("'{}' ({})", name, msg),
                None => msg.clone(),
            })
            .collect();

        let title = if !case_mismatches.is_empty() {
            format!(
                "{} {} -> {} schema reject ({})",
                f.method,
                f.path,
                f.status,
                case_mismatches.join(", ")
            )
        } else {
            format!(
                "{} {} -> {} schema validation reject ({})",
                f.method,
                f.path,
                f.status,
                summary_fields.join("; ")
            )
        };

        let evidence = if !case_mismatches.is_empty() {
            format!(
                "Flow #{} failed schema validation: {}. Naming mismatch detected: {}.",
                f.id,
                summary_fields.join("; "),
                case_mismatches.join(", ")
            )
        } else {
            format!(
                "Flow #{} rejected with HTTP {}: {}.",
                f.id,
                f.status,
                summary_fields.join("; ")
            )
        };

        let fix_hint = if !case_mismatches.is_empty() {
            format!(
                "Rename request payload key(s) to match server schema ({}).",
                case_mismatches.join(", ")
            )
        } else {
            "Fix the rejected request payload field(s) to match the server validation schema."
                .to_string()
        };

        out.push(Anomaly {
            kind: AnomalyKind::SchemaValidationReject,
            severity: Severity::High,
            primary_flow_id: Some(f.id),
            related_flow_ids: Vec::new(),
            title,
            evidence,
            fix_hint,
            fused_evidence: None,
        });
    }
}

fn normalize_case_key(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

// 15. REDIRECT_LOOP_OR_PROTO_MISMATCH
fn detect_redirect_loop_or_proto_mismatch(flows: &[Flow], out: &mut Vec<Anomaly>) {
    // Case 1: 421 Misdirected Request
    for f in flows {
        if f.status == 421 {
            out.push(Anomaly {
                kind: AnomalyKind::RedirectLoopOrProtoMismatch,
                severity: Severity::High,
                primary_flow_id: Some(f.id),
                related_flow_ids: Vec::new(),
                title: format!("{} {} -> 421 Misdirected Request", f.method, f.path),
                evidence: format!(
                    "Flow #{} to {} returned HTTP 421 Misdirected Request (HTTP/2 connection coalescing / SNI host mismatch).",
                    f.id, f.host
                ),
                fix_hint: "Ensure TLS certificate SANs and virtual-host routing match the requested Host/SNI, or disable HTTP/2 coalescing for mismatched origins.".to_string(),
                fused_evidence: None,
            });
        }
    }

    // Case 2: >= 3 repeated 301/302/307/308 redirects to same/oscillating target
    let mut redirect_groups: HashMap<(String, String), Vec<&Flow>> = HashMap::new();
    for f in flows {
        if matches!(f.status, 301 | 302 | 307 | 308) {
            let key = (f.host.to_ascii_lowercase(), normalize_path(&f.path));
            redirect_groups.entry(key).or_default().push(f);
        }
    }

    for ((host, norm_path), group) in redirect_groups {
        if group.len() < 3 {
            continue;
        }
        let first = group[0];
        let last = group[group.len() - 1];
        if (last.started_ms - first.started_ms).abs() > 15_000.0 {
            continue;
        }
        let loc = first.res_header("location").unwrap_or("<unknown>");
        let proto_hint = if first.scheme.eq_ignore_ascii_case("http")
            && loc.to_ascii_lowercase().starts_with("https://")
        {
            " (likely missing X-Forwarded-Proto: https behind reverse proxy)"
        } else {
            ""
        };
        out.push(Anomaly {
            kind: AnomalyKind::RedirectLoopOrProtoMismatch,
            severity: Severity::Critical,
            primary_flow_id: Some(first.id),
            related_flow_ids: group.iter().skip(1).map(|f| f.id).collect(),
            title: format!(
                "Redirect loop on {}{} ({}x HTTP {}){}",
                host,
                norm_path,
                group.len(),
                first.status,
                proto_hint
            ),
            evidence: format!(
                "{} consecutive HTTP {} redirects on {}{} -> Location: '{}' within {:.0}ms.",
                group.len(),
                first.status,
                host,
                norm_path,
                loc,
                last.started_ms - first.started_ms
            ),
            fix_hint: "Break the redirect cycle by forwarding X-Forwarded-Proto: https at the proxy or fixing the canonical URL / auth redirect guard.".to_string(),
            fused_evidence: None,
        });
    }
}

fn populate_fused_evidence(flows: &[Flow], anomalies: &mut [Anomaly]) {
    let flow_map: HashMap<usize, &Flow> = flows.iter().map(|f| (f.id, f)).collect();
    for a in anomalies.iter_mut().take(3) {
        let Some(fid) = a.primary_flow_id else {
            continue;
        };
        let Some(&f) = flow_map.get(&fid) else {
            continue;
        };

        let mut key_headers = Vec::new();
        for name in ["content-type", "authorization", "origin"] {
            if let Some(val) = f.req_header(name) {
                key_headers.push(format!("req.{}: {}", name, truncate_inline(val, 64)));
            }
        }
        // Include up to 2 custom X-* request headers (high signal for tenant/workspace/auth bugs)
        for h in &f.req_headers {
            if key_headers.len() >= 4 {
                break;
            }
            let lower = h.name.to_ascii_lowercase();
            if lower.starts_with("x-")
                && !matches!(
                    lower.as_str(),
                    "x-request-id" | "x-correlation-id" | "x-forwarded-for"
                )
            {
                key_headers.push(format!("req.{}: {}", h.name, truncate_inline(&h.value, 48)));
            }
        }
        for name in [
            "location",
            "access-control-allow-origin",
            "retry-after",
            "set-cookie",
        ] {
            if key_headers.len() >= 5 {
                break;
            }
            if let Some(val) = f.res_header(name) {
                key_headers.push(format!("res.{}: {}", name, truncate_inline(val, 64)));
            }
        }

        let error_snippet = f
            .ws_error
            .as_deref()
            .or(f.res_body_preview.as_deref())
            .or(f.req_body_preview.as_deref())
            .map(|s| truncate_inline(s, 220))
            .filter(|s| !s.is_empty());

        if !key_headers.is_empty() || error_snippet.is_some() {
            a.fused_evidence = Some(FusedEvidence {
                key_headers,
                error_snippet,
            });
        }
    }
}

fn truncate_inline(s: &str, max_chars: usize) -> String {
    let single: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() <= max_chars {
        single
    } else {
        let mut out: String = single.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

struct McpJsonrpcFaultInfo {
    method_label: String,
    detail: String,
    transport_label: &'static str,
}

fn extract_jsonrpc_req_label(f: &Flow) -> String {
    let Some(body) = f.req_body_preview.as_deref() else {
        return "jsonrpc".to_string();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return "jsonrpc".to_string();
    };
    if let Some(arr) = val.as_array() {
        return format!("batch({})", arr.len());
    }
    let method = val.get("method").and_then(|v| v.as_str());
    let tool = val.pointer("/params/name").and_then(|v| v.as_str());
    match (method, tool) {
        (Some("tools/call"), Some(t)) => format!("tools/call '{}'", truncate_inline(t, 48)),
        (Some(m), _) => format!("'{}'", truncate_inline(m, 48)),
        _ => "jsonrpc".to_string(),
    }
}

fn inspect_jsonrpc_value(val: &serde_json::Value) -> Option<String> {
    if let Some(arr) = val.as_array() {
        let total = arr.len();
        let mut failed = 0usize;
        let mut first_detail: Option<String> = None;
        for item in arr {
            if let Some(d) = inspect_jsonrpc_object(item) {
                failed += 1;
                if first_detail.is_none() {
                    first_detail = Some(d);
                }
            }
        }
        if failed > 0 {
            return Some(format!(
                "JSON-RPC batch {}/{} failed ({})",
                failed,
                total,
                first_detail.unwrap_or_default()
            ));
        }
        return None;
    }
    inspect_jsonrpc_object(val)
}

fn inspect_jsonrpc_object(val: &serde_json::Value) -> Option<String> {
    let obj = val.as_object()?;
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return None;
    }
    if let Some(err) = obj.get("error").and_then(|e| e.as_object()) {
        let code = err
            .get("code")
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let msg = err
            .get("message")
            .and_then(|m| m.as_str())
            .map(|m| truncate_inline(m, 96))
            .unwrap_or_else(|| "JSON-RPC error".to_string());
        return Some(format!("JSON-RPC error code {}: {}", code, msg));
    }
    if val.pointer("/result/isError").and_then(|v| v.as_bool()) == Some(true) {
        let msg = val
            .pointer("/result/content/0/text")
            .and_then(|v| v.as_str())
            .map(|m| truncate_inline(m, 96))
            .unwrap_or_else(|| "result.isError=true".to_string());
        return Some(format!("MCP tool returned isError=true: {}", msg));
    }
    None
}

fn analyze_mcp_jsonrpc_fault(f: &Flow) -> Option<McpJsonrpcFaultInfo> {
    if f.status != 200 {
        return None;
    }
    let body = f.res_body_preview.as_deref()?;
    let method_label = extract_jsonrpc_req_label(f);

    if is_sse_flow(f) {
        for raw_line in body.lines() {
            let line = raw_line.trim();
            let Some(rest) = line
                .strip_prefix("data:")
                .or_else(|| line.strip_prefix("DATA:"))
            else {
                continue;
            };
            let payload = rest.trim();
            if !(payload.starts_with('{') || payload.starts_with('[')) {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) {
                if let Some(detail) = inspect_jsonrpc_value(&val) {
                    return Some(McpJsonrpcFaultInfo {
                        method_label,
                        detail,
                        transport_label: "Streamable HTTP SSE",
                    });
                }
            }
        }
        return None;
    }

    let val = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let detail = inspect_jsonrpc_value(&val)?;
    Some(McpJsonrpcFaultInfo {
        method_label,
        detail,
        transport_label: "application/json",
    })
}

fn has_mcp_jsonrpc_fault(f: &Flow) -> bool {
    analyze_mcp_jsonrpc_fault(f).is_some()
}

// 16. MCP_JSONRPC_FAULT
fn detect_mcp_jsonrpc_fault(flows: &[Flow], out: &mut Vec<Anomaly>) {
    for f in flows {
        let Some(info) = analyze_mcp_jsonrpc_fault(f) else {
            continue;
        };
        out.push(Anomaly {
            fused_evidence: None,
            kind: AnomalyKind::McpJsonrpcFault,
            severity: Severity::High,
            primary_flow_id: Some(f.id),
            related_flow_ids: Vec::new(),
            title: format!(
                "MCP / JSON-RPC 2.0 fault in {} on {} {}",
                info.method_label, f.method, f.path
            ),
            evidence: format!(
                "Flow #{} ({} {} -> 200 {}): {}.",
                f.id, f.method, f.path, info.transport_label, info.detail
            ),
            fix_hint: "Inspect the JSON-RPC 2.0 error code or MCP tool result.isError payload instead of trusting HTTP 200 status; verify method/tool schema and session state.".to_string(),
        });
    }
}

fn token_base_id(tok: &str) -> &str {
    tok.split_whitespace().next().unwrap_or(tok)
}

fn cookie_names_from_set_cookie(f: &Flow) -> Vec<String> {
    f.res_headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|h| h.value.split('=').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn cookie_names_from_cookie(f: &Flow) -> Vec<String> {
    f.req_headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("cookie"))
        .flat_map(|h| h.value.split(';'))
        .filter_map(|part| part.split('=').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Build cross-flow upstream -> downstream causal links across a capture.
pub fn build_causal_links(flows: &[Flow]) -> Vec<CausalLink> {
    let mut links = Vec::new();
    let mut seen: HashSet<(usize, usize)> = HashSet::new();

    for (i, up) in flows.iter().enumerate() {
        let up_res_tokens: HashSet<&str> = up.res_tokens.iter().map(|t| token_base_id(t)).collect();
        let up_set_cookies = cookie_names_from_set_cookie(up);
        let up_req_id = up
            .req_header("x-request-id")
            .or_else(|| up.res_header("x-request-id"))
            .or_else(|| up.req_header("traceparent"));
        let up_location = matches!(up.status, 301 | 302 | 303 | 307 | 308)
            .then(|| up.res_header("location"))
            .flatten();

        for down in &flows[i + 1..] {
            if seen.contains(&(up.id, down.id)) {
                continue;
            }
            let dt = down.started_ms - up.started_ms;
            if dt < -1.0 || dt > 15_000.0 {
                continue;
            }

            let mut reasons: Vec<String> = Vec::new();

            // 1. Vault token handoff (res_tokens -> req_tokens)
            for dt_tok in &down.req_tokens {
                let base = token_base_id(dt_tok);
                if up_res_tokens.contains(base) {
                    reasons.push(format!("shared {}", base));
                    break;
                }
            }

            // 2. Set-Cookie -> Cookie handoff
            if !up_set_cookies.is_empty() && up.host == down.host {
                let down_cookies = cookie_names_from_cookie(down);
                if let Some(cname) = up_set_cookies.iter().find(|c| down_cookies.contains(c)) {
                    reasons.push(format!("Set-Cookie '{}' -> Cookie", cname));
                }
            }

            // 3. 30x redirect hop
            if let Some(loc) = up_location {
                let loc_path = loc
                    .split("://")
                    .nth(1)
                    .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
                    .unwrap_or(loc);
                let loc_path_no_q = loc_path.split('?').next().unwrap_or(loc_path);
                if !loc_path_no_q.is_empty() && down.path == loc_path_no_q {
                    reasons.push(format!("{} redirect", up.status));
                }
            }

            // 4. OAuth/session issuance -> downstream auth/tenant rejection
            if reasons.is_empty()
                && is_auth_endpoint(&up.path)
                && (200..300).contains(&up.status)
                && up.host == down.host
                && (matches!(down.status, 401 | 403) || down.has_silent_fault())
            {
                reasons.push(format!("auth issuance -> {}", down.status));
            }

            // 5. x-request-id / traceparent correlation
            if let Some(rid) = up_req_id {
                let down_rid = down
                    .req_header("x-request-id")
                    .or_else(|| down.res_header("x-request-id"))
                    .or_else(|| down.req_header("traceparent"));
                if down_rid == Some(rid) && (up.is_failed() || down.is_failed()) {
                    reasons.push(format!(
                        "shared trace/request-id '{}'",
                        truncate_inline(rid, 24)
                    ));
                }
            }

            if !reasons.is_empty() && (up.is_failed() || down.is_failed() || up_location.is_some())
            {
                seen.insert((up.id, down.id));
                links.push(CausalLink {
                    upstream_flow_id: up.id,
                    downstream_flow_id: down.id,
                    reason: reasons.join("; "),
                    summary: format!(
                        "@f{} {} {} -> @f{} {} {}",
                        up.id, up.method, up.path, down.id, down.method, down.path
                    ),
                });
            }
        }
    }

    links
}
