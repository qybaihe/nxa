//! Zero-dependency pure-Rust Waterfall & Causal SVG Renderer (< 50 KB output).

use crate::model::{Anomaly, Capture, Flow};
use std::collections::HashMap;

pub fn render_waterfall_svg(
    capture: &Capture,
    anomalies: &[Anomaly],
    flows_subset: Option<&[&Flow]>,
) -> String {
    let flows: Vec<&Flow> = match flows_subset {
        Some(slice) => slice.to_vec(),
        None => {
            // Keep SVG crisp and < 50 KB: show up to 24 most relevant flows (anomalous + neighbors)
            if capture.flows.len() <= 24 {
                capture.flows.iter().collect()
            } else {
                let mut important: Vec<&Flow> = capture
                    .flows
                    .iter()
                    .filter(|f| {
                        f.is_failed()
                            || anomalies.iter().any(|a| {
                                a.primary_flow_id == Some(f.id)
                                    || a.related_flow_ids.contains(&f.id)
                            })
                    })
                    .collect();
                for f in &capture.flows {
                    if important.len() >= 20 {
                        break;
                    }
                    if !important.iter().any(|x| x.id == f.id) {
                        important.push(f);
                    }
                }
                important.sort_by_key(|f| f.id);
                important
            }
        }
    };

    let anomaly_by_flow: HashMap<usize, &Anomaly> = anomalies
        .iter()
        .filter_map(|a| a.primary_flow_id.map(|id| (id, a)))
        .collect();

    let width = 960.0_f64;
    let label_w = 300.0_f64;
    let timeline_x = label_w + 16.0;
    let timeline_w = width - timeline_x - 32.0;
    let row_h = 28.0_f64;
    let header_h = 72.0_f64;
    let footer_h = 44.0_f64;
    let height = header_h + (flows.len().max(1) as f64) * row_h + footer_h;

    let min_t = flows
        .iter()
        .map(|f| f.started_ms)
        .fold(f64::INFINITY, f64::min);
    let min_t = if min_t.is_finite() { min_t } else { 0.0 };
    let max_t = flows
        .iter()
        .map(|f| f.started_ms + f.duration_ms.max(1.0))
        .fold(min_t + 10.0, f64::max);
    let span_t = (max_t - min_t).max(1.0);

    let mut svg = String::with_capacity(8192);
    svg.push_str(&format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:.0} {height:.0}" width="{width:.0}" height="{height:.0}">
<style>
  :root {{
    --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3; --muted: #8b949e;
    --dns: #a371f7; --tcp: #f0883e; --tls: #d2a8ff; --wait: #388bfd; --recv: #3fb950;
    --err: #f85149; --err-bg: rgba(248,81,73,0.14);
  }}
  @media (prefers-color-scheme: light) {{
    :root {{
      --bg: #ffffff; --panel: #f6f8fa; --border: #d0d7de; --text: #1f2328; --muted: #656d76;
      --err-bg: rgba(207,34,46,0.10);
    }}
  }}
  text {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; fill: var(--text); font-size: 11px; }}
  .title {{ font-size: 14px; font-weight: 700; }}
  .muted {{ fill: var(--muted); font-size: 10px; }}
  .badge {{ font-size: 9.5px; font-weight: 700; fill: #fff; }}
  .callout {{ fill: var(--err); font-size: 10px; font-weight: 600; }}
</style>
<rect width="100%" height="100%" rx="8" fill="var(--bg)" stroke="var(--border)"/>
<text x="16" y="26" class="title">nxa waterfall — {} flows ({} anomalies, {} secrets vaulted)</text>
<text x="16" y="44" class="muted">Window: {:.0}ms | Phases: DNS (purple) · TCP (orange) · TLS (lavender) · Wait/TTFB (blue) · Recv (green)</text>
<line x1="16" y1="56" x2="{:.0}" y2="56" stroke="var(--border)"/>
"##,
        capture.flows.len(),
        anomalies.len(),
        capture.vault.total_redacted(),
        span_t,
        width - 16.0
    ));

    // Grid lines
    for step in 0..=4 {
        let frac = step as f64 / 4.0;
        let gx = timeline_x + frac * timeline_w;
        let ms_label = frac * span_t;
        svg.push_str(&format!(
            r##"<line x1="{gx:.1}" y1="58" x2="{gx:.1}" y2="{:.1}" stroke="var(--border)" stroke-dasharray="2,3"/>
<text x="{:.1}" y="68" class="muted">{:.0}ms</text>
"##,
            height - footer_h,
            gx + 2.0,
            ms_label
        ));
    }

    for (idx, f) in flows.iter().enumerate() {
        let y = header_h + (idx as f64) * row_h;
        let anom = anomaly_by_flow.get(&f.id);
        if anom.is_some() || f.is_failed() {
            svg.push_str(&format!(
                r##"<rect x="8" y="{:.1}" width="{:.1}" height="{:.1}" rx="4" fill="var(--err-bg)"/>
"##,
                y,
                width - 16.0,
                row_h - 3.0
            ));
        }

        let short_path: String = f.path.chars().take(24).collect();
        let label = format!("#{} {} {}", f.id, f.method, short_path);
        svg.push_str(&format!(
            r##"<text x="16" y="{:.1}">{}</text>
"##,
            y + 16.0,
            xml_escape(&label)
        ));

        let badge_color = if f.status == 0 || f.status >= 400 || anom.is_some() {
            "var(--err)"
        } else if f.status >= 300 {
            "var(--tcp)"
        } else {
            "var(--recv)"
        };
        let status_lbl = if f.status == 0 {
            "ERR".to_string()
        } else {
            f.status.to_string()
        };
        svg.push_str(&format!(
            r##"<rect x="262" y="{:.1}" width="36" height="16" rx="3" fill="{badge_color}"/>
<text x="280" y="{:.1}" text-anchor="middle" class="badge">{status_lbl}</text>
"##,
            y + 4.0,
            y + 15.5
        ));

        let bar_x = timeline_x + ((f.started_ms - min_t) / span_t) * timeline_w;
        let total_w = ((f.duration_ms.max(1.0)) / span_t * timeline_w).max(3.0);

        // Draw phase segments
        let phases = [
            (f.timings.dns_ms, "var(--dns)"),
            (f.timings.connect_ms, "var(--tcp)"),
            (f.timings.ssl_ms, "var(--tls)"),
            (
                f.timings.wait_ms + f.timings.send_ms + f.timings.blocked_ms,
                "var(--wait)",
            ),
            (f.timings.receive_ms, "var(--recv)"),
        ];
        let phase_sum: f64 = phases.iter().map(|(v, _)| *v).sum();
        if phase_sum > 0.0 {
            let mut cur_x = bar_x;
            for (ms, color) in phases {
                if ms > 0.0 {
                    let seg_w = (ms / phase_sum) * total_w;
                    svg.push_str(&format!(
                        r##"<rect x="{cur_x:.1}" y="{:.1}" width="{:.1}" height="12" rx="2" fill="{color}"/>
"##,
                        y + 6.0,
                        seg_w.max(1.5)
                    ));
                    cur_x += seg_w;
                }
            }
        } else {
            svg.push_str(&format!(
                r##"<rect x="{bar_x:.1}" y="{:.1}" width="{total_w:.1}" height="12" rx="2" fill="{badge_color}"/>
"##,
                y + 6.0
            ));
        }

        // Duration label + causal callout
        let text_x = (bar_x + total_w + 6.0).min(width - 140.0);
        if let Some(a) = anom {
            let short_title: String = a.title.chars().take(48).collect();
            svg.push_str(&format!(
                r##"<text x="{text_x:.1}" y="{:.1}" class="callout">{:.0}ms · {}</text>
"##,
                y + 15.5,
                f.duration_ms,
                xml_escape(&short_title)
            ));
        } else {
            svg.push_str(&format!(
                r##"<text x="{text_x:.1}" y="{:.1}" class="muted">{:.0}ms</text>
"##,
                y + 15.5,
                f.duration_ms
            ));
        }
    }

    // Footer
    svg.push_str(&format!(
        r##"<text x="16" y="{:.1}" class="muted">Generated by nxa (Network X-ray Anything) · Zero-Leak Vault active (0 raw secrets)</text>
</svg>
"##,
        height - 16.0
    ));

    svg
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
