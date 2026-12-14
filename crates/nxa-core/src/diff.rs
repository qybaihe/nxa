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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub good_flow_id: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bad_flow_id: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    pub good_status: Option<u16>,
    pub bad_status: Option<u16>,
    pub good_duration_ms: Option<f64>,
    pub bad_duration_ms: Option<f64>,
    pub timing_delta: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_type_changes: Vec<String>,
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

fn endpoints(capture: &Capture) -> BTreeMap<String, Vec<&Flow>> {
    let mut groups = BTreeMap::new();
    for flow in &capture.flows {
        let mut key = format!(
            "{} {}{}",
            flow.method,
            flow.host,
            normalize_path(&flow.path)
        );
        if let Some(operation) = flow.operation_name() {
            key.push_str(&format!(" ({operation})"));
        }
        groups.entry(key).or_insert_with(Vec::new).push(flow);
    }
    groups
}

fn trim_extra_attempts(flows: &mut Vec<&Flow>, compared: usize, successes: &HashMap<usize, usize>) {
    let mut extra = flows.len().saturating_sub(compared);
    flows.retain(|flow| {
        if extra > 0 && successes.contains_key(&flow.id) {
            extra -= 1;
            return false;
        }
        true
    });
}

pub fn diff_captures(good: &Capture, bad: &Capture) -> DiffReport {
    let mut good_map = endpoints(good);
    let bad_map = endpoints(bad);
    let mut regressions = Vec::new();
    let good_successes = good.later_successes();
    let bad_successes = bad.later_successes();

    for (endpoint, g_flows) in &good_map {
        if !bad_map.contains_key(endpoint) && !g_flows[0].is_static_asset() {
            let baseline = g_flows[0];
            regressions.push(FlowRegression {
                endpoint: endpoint.clone(),
                good_flow_id: Some(baseline.id),
                bad_flow_id: None,
                evidence: None,
                good_status: Some(baseline.status),
                bad_status: None,
                good_duration_ms: Some(baseline.duration_ms),
                bad_duration_ms: None,
                timing_delta: Some("MISSING in bad capture".to_string()),
                request_type_changes: Vec::new(),
                header_diffs: Vec::new(),
            });
        }
    }

    for (endpoint, mut b_flows) in bad_map {
        let mut baseline = good_map.remove(&endpoint).unwrap_or_default();
        trim_extra_attempts(&mut baseline, b_flows.len(), &good_successes);
        trim_extra_attempts(&mut b_flows, baseline.len(), &bad_successes);
        let mut by_request = HashMap::new();
        for &flow in &baseline {
            by_request
                .entry((&flow.path, &flow.query))
                .or_insert_with(Vec::new)
                .push(flow);
        }
        let mut occurrences = HashMap::new();
        for (index, &target) in b_flows.iter().enumerate() {
            let key = (&target.path, &target.query);
            let reference = if let Some(exact) = by_request.get(&key) {
                let position = occurrences.entry(key).or_insert(0usize);
                let matched = exact.get(*position).or_else(|| exact.last());
                *position += 1;
                matched
            } else {
                baseline.get(index).or_else(|| baseline.last())
            }
            .copied();
            let failed = target.is_failed();
            let status_changed = match reference {
                Some(previous) => {
                    (failed && (!previous.is_failed() || previous.status != target.status))
                        || (previous.status < 300 && (300..400).contains(&target.status))
                }
                None => failed,
            };
            let timing_delta = reference.and_then(|previous| {
                let delta = target.duration_ms - previous.duration_ms;
                (delta >= 200.0 && target.duration_ms >= previous.duration_ms * 2.0).then(|| {
                    let (phase, _) = target.timings.dominant_phase();
                    format!("{phase} +{delta:.0}ms")
                })
            });
            if (!status_changed && timing_delta.is_none())
                || (target.is_static_asset() && reference.is_none() && target.status == 404)
            {
                continue;
            }
            regressions.push(FlowRegression {
                endpoint: endpoint.clone(),
                good_flow_id: reference.map(|flow| flow.id),
                bad_flow_id: Some(target.id),
                evidence: failed.then(|| failure_evidence(target)).flatten(),
                good_status: reference.map(|flow| flow.status),
                bad_status: Some(target.status),
                good_duration_ms: reference.map(|flow| flow.duration_ms),
                bad_duration_ms: Some(target.duration_ms),
                timing_delta: if reference.is_none() {
                    Some("NEW FAILING in bad capture".into())
                } else {
                    timing_delta
                },
                request_type_changes: reference
                    .map(|flow| diff_request_types(flow, target))
                    .unwrap_or_default(),
                header_diffs: reference
                    .map(|flow| diff_request_headers(flow, target))
                    .unwrap_or_default(),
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

fn failure_evidence(flow: &Flow) -> Option<String> {
    if flow.payload_fault.is_some() {
        return Some("Payload failure".into());
    }
    let detail = flow
        .ws_error
        .as_ref()
        .or(flow.grpc_status.as_ref().filter(|status| *status != "0"))
        .or(flow.res_body_preview.as_ref())
        .unwrap_or(&flow.status_text);
    let snippet: String = detail.chars().take(160).collect();
    if flow.has_silent_fault() {
        Some(format!("Application error signal: {snippet}"))
    } else if !snippet.is_empty() {
        Some(format!("Response: {snippet}"))
    } else {
        None
    }
}

fn diff_request_types(good: &Flow, bad: &Flow) -> Vec<String> {
    use serde_json::Value;
    fn json_type(value: &Value) -> &'static str {
        match value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
    let body = |flow: &Flow| serde_json::from_str::<Value>(flow.req_body_preview.as_deref()?).ok();
    let (Some(Value::Object(before)), Some(Value::Object(after))) = (body(good), body(bad)) else {
        return Vec::new();
    };
    before
        .iter()
        .filter_map(|(field, value)| {
            let previous = json_type(value);
            let current = json_type(after.get(field)?);
            if previous == current
                || field.is_empty()
                || field.len() > 48
                || !field
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || crate::vault::sensitive_key(&field.to_ascii_lowercase())
            {
                return None;
            }
            Some(format!("{field}: {previous} -> {current}"))
        })
        .take(5)
        .collect()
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
        if let Some(id) = r.bad_flow_id {
            out.push_str(&format!("   Target @f{id}"));
            if let Some(evidence) = &r.evidence {
                out.push_str(&format!(" | {evidence}"));
            }
            out.push('\n');
        }
        for change in &r.request_type_changes {
            out.push_str(&format!("   ~ Request JSON {change}\n"));
        }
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

    crate::locator::format_code_pointers(&mut out, &report.code_pointers);
    if let Some(id) = report
        .regressions
        .iter()
        .find_map(|regression| regression.bad_flow_id)
    {
        out.push_str(&format!("Drill down: nxa inspect @f{id} <file>\n"));
    }

    out
}
