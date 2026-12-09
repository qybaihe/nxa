use crate::parser::{parse_pipeline, CmpOp, SortKey, Source, Stage};
use nxa_core::{critique, format_critique, Capture, CritiqueFocus, Flow, Result};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct QueryOutput {
    pub text: String,
    pub matched_flow_ids: Vec<usize>,
}

pub fn filter_flows<'a>(capture: &'a Capture, expr: &str) -> Result<Vec<&'a Flow>> {
    let pipe = parse_pipeline(expr)?;
    let mut flows: Vec<&'a Flow> = capture.flows.iter().collect();
    apply_stages(capture, &mut flows, &pipe.stages);
    Ok(flows)
}

pub fn eval_query(capture: &Capture, expr: &str) -> Result<QueryOutput> {
    let pipe = parse_pipeline(expr)?;
    match pipe.source {
        Source::Anomalies => {
            let report = critique(capture, CritiqueFocus::All);
            let ids = report
                .anomalies
                .iter()
                .filter_map(|a| a.primary_flow_id)
                .collect();
            Ok(QueryOutput {
                text: format_critique(&report),
                matched_flow_ids: ids,
            })
        }
        Source::Dns => {
            if capture.dns_records.is_empty() {
                return Ok(QueryOutput {
                    text: "No DNS records in capture.".to_string(),
                    matched_flow_ids: Vec::new(),
                });
            }
            let mut out = format!("DNS ({} records)\n", capture.dns_records.len());
            for d in &capture.dns_records {
                out.push_str(&format!(
                    "  tx:0x{:04x} {} {} -> {} ({:.1}ms) [{}]\n",
                    d.id,
                    d.qtype,
                    d.qname,
                    d.rcode,
                    d.rtt_ms,
                    d.answers.join(", ")
                ));
            }
            Ok(QueryOutput {
                text: out,
                matched_flow_ids: Vec::new(),
            })
        }
        Source::Tls => {
            if capture.tls_handshakes.is_empty() {
                return Ok(QueryOutput {
                    text: "No TLS handshakes in capture.".to_string(),
                    matched_flow_ids: Vec::new(),
                });
            }
            let mut out = format!("TLS ({} handshakes)\n", capture.tls_handshakes.len());
            for t in &capture.tls_handshakes {
                out.push_str(&format!(
                    "  sni:{} ver:{} cipher:{} alpn:[{}] alert:{}\n",
                    t.sni.as_deref().unwrap_or("-"),
                    t.version.as_deref().unwrap_or("-"),
                    t.cipher_suite.as_deref().unwrap_or("-"),
                    t.alpn.join(","),
                    t.alert.as_deref().unwrap_or("none")
                ));
            }
            Ok(QueryOutput {
                text: out,
                matched_flow_ids: Vec::new(),
            })
        }
        Source::Secrets => {
            let mut out = format!(
                "VAULT ({} redacted: jwt:{} bearer:{} cookie:{} other:{})\n",
                capture.vault.total_redacted(),
                capture.vault.jwt_count,
                capture.vault.bearer_count,
                capture.vault.cookie_count,
                capture.vault.secret_count
            );
            for e in &capture.vault.entries {
                out.push_str(&format!(
                    "  {} [{}] x{}\n",
                    e.fingerprint, e.category, e.occurrences
                ));
            }
            Ok(QueryOutput {
                text: out,
                matched_flow_ids: Vec::new(),
            })
        }
        Source::Stats => {
            let total = capture.flows.len();
            let failed = capture.flows.iter().filter(|f| f.is_failed()).count();
            let mut durs: Vec<f64> = capture.flows.iter().map(|f| f.duration_ms).collect();
            durs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let p50 = durs.get(durs.len() / 2).copied().unwrap_or(0.0);
            let p95 = durs.get((durs.len() * 95) / 100).copied().unwrap_or(0.0);
            let text = format!(
                "STATS | flows:{} failed:{} dns:{} tls:{} | window:{:.0}ms p50:{:.0}ms p95:{:.0}ms | secrets_vaulted:{}",
                total,
                failed,
                capture.dns_records.len(),
                capture.tls_handshakes.len(),
                capture.total_duration_ms(),
                p50,
                p95,
                capture.vault.total_redacted()
            );
            Ok(QueryOutput {
                text,
                matched_flow_ids: Vec::new(),
            })
        }
        Source::Inspect(id) => {
            let Some(f) = capture.flows.iter().find(|f| f.id == id) else {
                return Ok(QueryOutput {
                    text: format!("Flow #{id} not found."),
                    matched_flow_ids: Vec::new(),
                });
            };
            let mut out = format!(
                "FLOW #{} | {} {} -> {} {} ({:.1}ms @ +{:.0}ms)\n",
                f.id,
                f.method,
                f.url_display(),
                f.status,
                f.status_text,
                f.duration_ms,
                f.started_ms
            );
            out.push_str(&format!(
                "  Timings: dns:{:.0}ms tcp:{:.0}ms tls:{:.0}ms wait:{:.0}ms recv:{:.0}ms\n",
                f.timings.dns_ms,
                f.timings.connect_ms,
                f.timings.ssl_ms,
                f.timings.wait_ms,
                f.timings.receive_ms
            ));
            if !f.req_headers.is_empty() {
                out.push_str("  Request Headers:\n");
                for h in &f.req_headers {
                    out.push_str(&format!("    {}: {}\n", h.name, h.value));
                }
            }
            if !f.res_headers.is_empty() {
                out.push_str("  Response Headers:\n");
                for h in &f.res_headers {
                    out.push_str(&format!("    {}: {}\n", h.name, h.value));
                }
            }
            if let Some(ref b) = f.res_body_preview {
                out.push_str(&format!("  Response Body: {}\n", b));
            }
            Ok(QueryOutput {
                text: out,
                matched_flow_ids: vec![f.id],
            })
        }
        Source::Flows => {
            let mut flows: Vec<&Flow> = capture.flows.iter().collect();
            apply_stages(capture, &mut flows, &pipe.stages);
            let ids: Vec<usize> = flows.iter().map(|f| f.id).collect();
            let mut out = format!(
                "FLOWS ({} matched / {} total)\n",
                flows.len(),
                capture.flows.len()
            );
            for f in flows {
                let tok = f
                    .req_tokens
                    .first()
                    .map(|t| format!(" {t}"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  #{:<4} {:<6} {:<3} {:>6.0}ms  {}{}{}\n",
                    f.id, f.method, f.status, f.duration_ms, f.host, f.path, tok
                ));
            }
            Ok(QueryOutput {
                text: out,
                matched_flow_ids: ids,
            })
        }
    }
}

fn apply_stages<'a>(capture: &'a Capture, flows: &mut Vec<&'a Flow>, stages: &[Stage]) {
    for stage in stages {
        match stage {
            Stage::Failed => flows.retain(|f| f.is_failed()),
            Stage::Status(op, code) => flows.retain(|f| match op {
                CmpOp::Eq => f.status == *code,
                CmpOp::Ge => f.status >= *code,
                CmpOp::Le => f.status <= *code,
                CmpOp::Gt => f.status > *code,
                CmpOp::Lt => f.status < *code,
            }),
            Stage::Method(m) => flows.retain(|f| f.method.eq_ignore_ascii_case(m)),
            Stage::Host(sub) => flows.retain(|f| {
                f.host
                    .to_ascii_lowercase()
                    .contains(&sub.to_ascii_lowercase())
            }),
            Stage::Path(sub) => flows.retain(|f| {
                f.path
                    .to_ascii_lowercase()
                    .contains(&sub.to_ascii_lowercase())
            }),
            Stage::Slow(ms) => flows.retain(|f| f.duration_ms >= *ms),
            Stage::Trace => {
                // Expand matched flows to include causally linked DNS, redirect, and auth-refresh neighbors
                let seed_ids: HashSet<usize> = flows.iter().map(|f| f.id).collect();
                let mut expanded: HashSet<usize> = seed_ids.clone();
                for seed in flows.iter() {
                    for cand in &capture.flows {
                        if expanded.contains(&cand.id) {
                            continue;
                        }
                        let close_in_time = (cand.started_ms - seed.started_ms).abs() <= 5000.0;
                        if !close_in_time {
                            continue;
                        }
                        let is_auth = cand.path.to_ascii_lowercase().contains("/auth")
                            || cand.path.to_ascii_lowercase().contains("/token")
                            || cand.path.to_ascii_lowercase().contains("/refresh");
                        let is_redirect = matches!(cand.status, 301 | 302 | 303 | 307 | 308);
                        let is_dns = cand.method == "DNS" && cand.host == seed.host;
                        if is_auth || is_redirect || is_dns {
                            expanded.insert(cand.id);
                        }
                    }
                }
                *flows = capture
                    .flows
                    .iter()
                    .filter(|f| expanded.contains(&f.id))
                    .collect();
            }
            Stage::Sort(SortKey::DurDesc) => {
                flows.sort_by(|a, b| {
                    b.duration_ms
                        .partial_cmp(&a.duration_ms)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            Stage::Sort(SortKey::TimeAsc) => {
                flows.sort_by(|a, b| {
                    a.started_ms
                        .partial_cmp(&b.started_ms)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            Stage::Limit(n) => flows.truncate(*n),
        }
    }
}
