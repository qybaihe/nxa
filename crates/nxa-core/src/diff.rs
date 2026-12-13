//! Good-vs-Bad Capture Diff Engine with path normalization & shared Vault IDs.

use crate::critique::normalize_path;
use crate::model::{Capture, CodePointer, Flow, VaultSummary};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderDiff {
    pub name: String,
    pub good: Option<String>,
    pub bad: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRegression {
    pub endpoint: String,
    pub good_status: Option<u16>,
    pub bad_status: Option<u16>,
    pub good_duration_ms: Option<f64>,
    pub bad_duration_ms: Option<f64>,
    pub timing_delta: Option<String>,
    pub header_diffs: Vec<HeaderDiff>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub good_flows: usize,
    pub bad_flows: usize,
    pub regressions: Vec<FlowRegression>,
    pub vault: VaultSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_pointers: Vec<CodePointer>,
}

pub fn diff_captures(good: &Capture, bad: &Capture) -> DiffReport {
    let mut good_map: BTreeMap<String, Vec<&Flow>> = BTreeMap::new();
    for f in &good.flows {
        let key = format!("{} {}{}", f.method, f.host, normalize_path(&f.path));
        good_map.entry(key).or_default().push(f);
    }

    let mut bad_map: BTreeMap<String, Vec<&Flow>> = BTreeMap::new();
    for f in &bad.flows {
        let key = format!("{} {}{}", f.method, f.host, normalize_path(&f.path));
        bad_map.entry(key).or_default().push(f);
    }

    let mut regressions = Vec::new();

    for (endpoint, g_flows) in &good_map {
        let g = g_flows[0];
        match bad_map.get(endpoint) {
            None => {
                // Missing downstream call
                regressions.push(FlowRegression {
                    endpoint: endpoint.clone(),
                    good_status: Some(g.status),
                    bad_status: None,
                    good_duration_ms: Some(g.duration_ms),
                    bad_duration_ms: None,
                    timing_delta: Some("MISSING in bad capture".to_string()),
                    header_diffs: Vec::new(),
                });
            }
            Some(b_flows) => {
                // Prefer a failing flow in bad if one exists
                let b = b_flows
                    .iter()
                    .copied()
                    .find(|f| f.is_failed())
                    .unwrap_or(b_flows[0]);
                let status_regressed = g.status != b.status
                    && (b.status >= 400 || b.status == 0 || (g.status < 300 && b.status >= 300));
                let dur_delta = b.duration_ms - g.duration_ms;
                let timing_regressed = dur_delta >= 200.0 && b.duration_ms >= g.duration_ms * 2.0;

                if status_regressed || timing_regressed {
                    let header_diffs = diff_request_headers(g, b);
                    let timing_delta = if timing_regressed {
                        let (phase, _) = b.timings.dominant_phase();
                        Some(format!("{phase} +{:.0}ms", dur_delta))
                    } else {
                        None
                    };
                    regressions.push(FlowRegression {
                        endpoint: endpoint.clone(),
                        good_status: Some(g.status),
                        bad_status: Some(b.status),
                        good_duration_ms: Some(g.duration_ms),
                        bad_duration_ms: Some(b.duration_ms),
                        timing_delta,
                        header_diffs,
                    });
                }
            }
        }
    }

    // Also surface brand-new failing endpoints that only appeared in the bad capture (e.g. cross-host redirects)
    for (endpoint, b_flows) in &bad_map {
        if good_map.contains_key(endpoint) {
            continue;
        }
        if let Some(b) = b_flows.iter().copied().find(|f| f.is_failed()) {
            regressions.push(FlowRegression {
                endpoint: endpoint.clone(),
                good_status: None,
                bad_status: Some(b.status),
                good_duration_ms: None,
                bad_duration_ms: Some(b.duration_ms),
                timing_delta: Some("NEW FAILING in bad capture".to_string()),
                header_diffs: Vec::new(),
            });
        }
    }

    DiffReport {
        good_flows: good.flows.len(),
        bad_flows: bad.flows.len(),
        regressions,
        vault: bad.vault.clone(),
        code_pointers: Vec::new(),
    }
}

fn diff_request_headers(good: &Flow, bad: &Flow) -> Vec<HeaderDiff> {
    let mut g_hdrs: HashMap<String, (&str, &str)> = HashMap::new();
    for h in &good.req_headers {
        g_hdrs.insert(h.name.to_ascii_lowercase(), (&h.name, &h.value));
    }
    let mut b_hdrs: HashMap<String, (&str, &str)> = HashMap::new();
    for h in &bad.req_headers {
        b_hdrs.insert(h.name.to_ascii_lowercase(), (&h.name, &h.value));
    }

    let mut diffs = Vec::new();
    for (k, (orig_name, gv)) in &g_hdrs {
        match b_hdrs.get(k) {
            None => diffs.push(HeaderDiff {
                name: (*orig_name).to_string(),
                good: Some((*gv).to_string()),
                bad: None,
            }),
            Some((_, bv)) if bv != gv => diffs.push(HeaderDiff {
                name: (*orig_name).to_string(),
                good: Some((*gv).to_string()),
                bad: Some((*bv).to_string()),
            }),
            _ => {}
        }
    }
    for (k, (orig_name, bv)) in &b_hdrs {
        if !g_hdrs.contains_key(k) {
            diffs.push(HeaderDiff {
                name: (*orig_name).to_string(),
                good: None,
                bad: Some((*bv).to_string()),
            });
        }
    }
    diffs.sort_by(|a, b| a.name.cmp(&b.name));
    diffs
}

pub fn format_diff(report: &DiffReport) -> String {
    if report.regressions.is_empty() {
        return format!(
            "OK: 0 regressions between baseline ({} flows) and target ({} flows)",
            report.good_flows, report.bad_flows
        );
    }

    let mut out = format!(
        "NXA DIFF | baseline {} flows -> target {} flows | {} regressions\n",
        report.good_flows,
        report.bad_flows,
        report.regressions.len()
    );

    for (i, r) in report.regressions.iter().enumerate() {
        let status_str = match (r.good_status, r.bad_status) {
            (Some(gs), Some(bs)) => format!("{gs} -> {bs}"),
            (Some(gs), None) => format!("{gs} -> MISSING"),
            (None, Some(bs)) => format!("NEW -> {bs}"),
            (None, None) => "-".to_string(),
        };
        let timing_str = r
            .timing_delta
            .as_deref()
            .map(|t| format!(" | {t}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "\n{}. {} [{}]{}\n",
            i + 1,
            r.endpoint,
            status_str,
            timing_str
        ));
        for hd in &r.header_diffs {
            match (&hd.good, &hd.bad) {
                (Some(g), None) => {
                    out.push_str(&format!("   - Missing header {}: {}\n", hd.name, g))
                }
                (None, Some(b)) => out.push_str(&format!("   + Added header {}: {}\n", hd.name, b)),
                (Some(g), Some(b)) => out.push_str(&format!(
                    "   ~ Changed header {}: {} -> {}\n",
                    hd.name, g, b
                )),
                _ => {}
            }
        }
    }

    if !report.code_pointers.is_empty() {
        out.push_str("\nCODE POINTERS (wire -> repo):\n");
        for cp in &report.code_pointers {
            out.push_str(&format!("  {}:{} | {}\n", cp.file, cp.line, cp.preview));
        }
    }

    out
}
