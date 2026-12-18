use crate::parser::{parse_pipeline, CmpOp, GroupKey, SortKey, Source, Stage};
use nxa_core::{critique, format_critique, normalize_path, Capture, CritiqueFocus, Flow, Result};
use std::collections::{BTreeMap, HashSet};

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
        Source::Curl(id) => {
            let Some(f) = capture.flows.iter().find(|f| f.id == id) else {
                return Ok(QueryOutput {
                    text: format!("Flow #{id} not found."),
                    matched_flow_ids: Vec::new(),
                });
            };
            Ok(QueryOutput {
                text: render_safe_curl(f),
                matched_flow_ids: vec![f.id],
            })
        }
        Source::Flows => {
            let mut flows: Vec<&Flow> = capture.flows.iter().collect();
            apply_stages(capture, &mut flows, &pipe.stages);
            let ids: Vec<usize> = flows.iter().map(|f| f.id).collect();

            if let Some(Stage::GroupBy(key)) = pipe
                .stages
                .iter()
                .rev()
                .find(|s| matches!(s, Stage::GroupBy(_)))
            {
                return Ok(QueryOutput {
                    text: render_group_by(&flows, *key),
                    matched_flow_ids: ids,
                });
            }

            if pipe.stages.iter().any(|s| matches!(s, Stage::Curl)) {
                let text = if flows.is_empty() {
                    "No flows matched for curl export.".to_string()
                } else {
                    flows
                        .iter()
                        .map(|f| format!("# Flow #{}\n{}", f.id, render_safe_curl(f)))
                        .collect::<Vec<_>>()
                        .join("\n\n")
                };
                return Ok(QueryOutput {
                    text,
                    matched_flow_ids: ids,
                });
            }

            let mut out = format!(
                "FLOWS ({} matched / {} total)\n",
                flows.len(),
                capture.flows.len()
            );
            for f in &flows {
                let tok = f
                    .req_tokens
                    .first()
                    .map(|t| format!(" {t}"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  @f{:<4} {:<6} {:<3} {:>6.0}ms  {}{}{}\n",
                    f.id, f.method, f.status, f.duration_ms, f.host, f.path, tok
                ));
            }
            if let Some(first) = flows.first() {
                out.push_str(&format!("Drill down: nxa inspect @f{} <file>\n", first.id));
            }
            if pipe.stages.iter().any(|s| matches!(s, Stage::Trace)) {
                let matched_set: HashSet<usize> = ids.iter().copied().collect();
                let links: Vec<_> = nxa_core::critique::build_causal_links(&capture.flows)
                    .into_iter()
                    .filter(|l| {
                        matched_set.contains(&l.upstream_flow_id)
                            || matched_set.contains(&l.downstream_flow_id)
                    })
                    .take(5)
                    .collect();
                if !links.is_empty() {
                    out.push_str("\nCausal links:\n");
                    for link in links {
                        out.push_str(&format!("  {} ({})\n", link.summary, link.reason));
                    }
                }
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
                // Expand matched flows to include causally linked DNS, redirect, auth-refresh, and token/cookie/trace neighbors
                let seed_ids: HashSet<usize> = flows.iter().map(|f| f.id).collect();
                let mut expanded: HashSet<usize> = seed_ids.clone();
                for link in nxa_core::critique::build_causal_links(&capture.flows) {
                    if seed_ids.contains(&link.upstream_flow_id)
                        || seed_ids.contains(&link.downstream_flow_id)
                    {
                        expanded.insert(link.upstream_flow_id);
                        expanded.insert(link.downstream_flow_id);
                    }
                }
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
            Stage::Tail(n) => {
                if flows.len() > *n {
                    let keep_from = flows.len() - *n;
                    flows.drain(0..keep_from);
                }
            }
            Stage::Grep(pat) => {
                let needle = pat.to_ascii_lowercase();
                flows.retain(|f| flow_matches_grep(f, &needle));
            }
            Stage::GroupBy(_) | Stage::Curl => {}
        }
    }
}

fn percentile(sorted: &[f64], pct: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

fn render_group_by(flows: &[&Flow], key: GroupKey) -> String {
    let mut buckets: BTreeMap<String, Vec<&Flow>> = BTreeMap::new();
    for f in flows {
        let k = match key {
            GroupKey::Host => f.host.clone(),
            GroupKey::Status => f.status.to_string(),
            GroupKey::Method => f.method.clone(),
            GroupKey::Route => format!("{} {}", f.method, normalize_path(&f.path)),
        };
        buckets.entry(k).or_default().push(f);
    }

    let key_name = match key {
        GroupKey::Host => "host",
        GroupKey::Status => "status",
        GroupKey::Method => "method",
        GroupKey::Route => "route",
    };
    let mut out = format!(
        "GROUP_BY({}) | {} groups | {} flows\n",
        key_name,
        buckets.len(),
        flows.len()
    );
    let mut rows: Vec<(String, usize, usize, f64, f64, f64)> = buckets
        .into_iter()
        .map(|(k, group)| {
            let count = group.len();
            let failed = group.iter().filter(|f| f.is_failed()).count();
            let mut durs: Vec<f64> = group.iter().map(|f| f.duration_ms).collect();
            durs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            (
                k,
                count,
                failed,
                percentile(&durs, 50),
                percentile(&durs, 95),
                percentile(&durs, 99),
            )
        })
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    for (k, count, failed, p50, p95, p99) in rows {
        let err_pct = if count > 0 {
            (failed as f64 / count as f64) * 100.0
        } else {
            0.0
        };
        out.push_str(&format!(
            "  {:<32} count:{:<4} err:{:>5.1}%  p50:{:>6.0}ms  p95:{:>6.0}ms  p99:{:>6.0}ms\n",
            k, count, err_pct, p50, p95, p99
        ));
    }
    out
}

/// Render a ready-to-run, secret-safe `curl` reproduction command where vaulted
/// credentials (`<JWT#1 ...>`, `<BEARER#1>`, `<COOKIE:sid#1>`, etc.) become
/// safe `$NXA_*` environment variable placeholders.
pub fn render_safe_curl(f: &Flow) -> String {
    let mut parts = vec![format!("curl -i -X {}", f.method)];
    for h in &f.req_headers {
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "content-length" | "host" | "connection" | "accept-encoding"
        ) {
            continue;
        }
        let val = vault_tokens_to_env_vars(&h.value);
        let quote = if val.contains("$NXA_") { '"' } else { '\'' };
        parts.push(format!("  -H {}{}: {}{}", quote, h.name, val, quote));
    }
    if let Some(ref body) = f.req_body_preview {
        let clean = vault_tokens_to_env_vars(body);
        let escaped = clean.replace('\'', "'\\''");
        parts.push(format!("  --data-raw '{}'", escaped));
    }
    let url = vault_tokens_to_env_vars(&f.url_display());
    let quote = if url.contains("$NXA_") { '"' } else { '\'' };
    parts.push(format!("  {}{}{}", quote, url, quote));
    parts.join(" \\\n")
}

fn vault_tokens_to_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if let Some(end_rel) = input[i..].find('>') {
                let inner = &input[i + 1..i + end_rel];
                if let Some(env_var) = token_inner_to_env(inner) {
                    out.push_str(&env_var);
                    i += end_rel + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn token_inner_to_env(inner: &str) -> Option<String> {
    let head = inner.split_whitespace().next()?;
    let (prefix, id) = head.split_once('#')?;
    if !id.chars().all(|c| c.is_ascii_digit()) || id.is_empty() {
        return None;
    }
    let normalized: String = prefix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    Some(format!("$NXA_{}_{}", normalized, id))
}

fn flow_matches_grep(f: &Flow, needle: &str) -> bool {
    if f.method.to_ascii_lowercase().contains(needle)
        || f.url_display().to_ascii_lowercase().contains(needle)
        || f.status.to_string().contains(needle)
        || f.status_text.to_ascii_lowercase().contains(needle)
    {
        return true;
    }
    if f.req_headers.iter().any(|h| {
        h.name.to_ascii_lowercase().contains(needle)
            || h.value.to_ascii_lowercase().contains(needle)
    }) {
        return true;
    }
    if f.res_headers.iter().any(|h| {
        h.name.to_ascii_lowercase().contains(needle)
            || h.value.to_ascii_lowercase().contains(needle)
    }) {
        return true;
    }
    if f.req_body_preview
        .as_deref()
        .map(|b| b.to_ascii_lowercase().contains(needle))
        .unwrap_or(false)
    {
        return true;
    }
    if f.res_body_preview
        .as_deref()
        .map(|b| b.to_ascii_lowercase().contains(needle))
        .unwrap_or(false)
    {
        return true;
    }
    false
}
