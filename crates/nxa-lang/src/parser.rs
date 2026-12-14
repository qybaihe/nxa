use nxa_core::{NxaError, Result};

#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    Flows,
    Anomalies,
    Dns,
    Tls,
    Secrets,
    Stats,
    Inspect(usize),
    Curl(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ge,
    Le,
    Gt,
    Lt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    DurDesc,
    TimeAsc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKey {
    Host,
    Status,
    Method,
    Route,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stage {
    Failed,
    Status(CmpOp, u16),
    Method(String),
    Host(String),
    Path(String),
    Slow(f64),
    Trace,
    Sort(SortKey),
    Limit(usize),
    Tail(usize),
    Grep(String),
    GroupBy(GroupKey),
    Curl,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pipeline {
    pub source: Source,
    pub stages: Vec<Stage>,
}

pub fn parse_pipeline(input: &str) -> Result<Pipeline> {
    let parts: Vec<&str> = input
        .split('|')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(NxaError::InvalidQuery("empty query".to_string()));
    }

    let source = parse_source(parts[0])?;
    let mut stages = Vec::new();
    for p in &parts[1..] {
        stages.push(parse_stage(p)?);
    }
    Ok(Pipeline { source, stages })
}

fn parse_source(s: &str) -> Result<Source> {
    let lower = s.to_ascii_lowercase();
    match lower.as_str() {
        "flows" => Ok(Source::Flows),
        "anomalies" => Ok(Source::Anomalies),
        "dns" => Ok(Source::Dns),
        "tls" => Ok(Source::Tls),
        "secrets" => Ok(Source::Secrets),
        "stats" => Ok(Source::Stats),
        _ => {
            if let Some(inner) = strip_call(s, "inspect") {
                let id = parse_flow_id(inner)?;
                Ok(Source::Inspect(id))
            } else if let Some(inner) = strip_call(s, "curl") {
                let id = parse_flow_id(inner)?;
                Ok(Source::Curl(id))
            } else {
                Err(NxaError::InvalidQuery(
                    "unknown source; see nxa spec".into(),
                ))
            }
        }
    }
}

fn parse_flow_id(inner: &str) -> Result<usize> {
    let t = inner.trim();
    let stripped = t
        .strip_prefix("@f")
        .or_else(|| t.strip_prefix("@F"))
        .or_else(|| t.strip_prefix('#'))
        .unwrap_or(t);
    stripped
        .parse::<usize>()
        .map_err(|_| NxaError::InvalidQuery("invalid flow id; try @f1".into()))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.get(..prefix.len())?.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_stage(raw: &str) -> Result<Stage> {
    let mut s = raw.trim();
    if let Some(rest) = strip_prefix_ci(s, "where ") {
        s = rest.trim();
    } else if let Some(rest) = strip_prefix_ci(s, "filter ") {
        s = rest.trim();
    }
    let lower = s.to_ascii_lowercase();
    if lower == "failed" {
        return Ok(Stage::Failed);
    }
    if lower == "trace" {
        return Ok(Stage::Trace);
    }
    if lower == "curl" {
        return Ok(Stage::Curl);
    }
    if let Some(inner) = strip_call(s, "group_by") {
        return match unquote(inner).to_ascii_lowercase().as_str() {
            "host" => Ok(Stage::GroupBy(GroupKey::Host)),
            "status" => Ok(Stage::GroupBy(GroupKey::Status)),
            "method" => Ok(Stage::GroupBy(GroupKey::Method)),
            "route" | "path" => Ok(Stage::GroupBy(GroupKey::Route)),
            _ => Err(NxaError::InvalidQuery(
                "group_by expects host, status, method or route".into(),
            )),
        };
    }
    if let Some(inner) = strip_call(s, "status") {
        let t = inner.trim();
        let (op, num_str) = if let Some(r) = t.strip_prefix(">=") {
            (CmpOp::Ge, r)
        } else if let Some(r) = t.strip_prefix("<=") {
            (CmpOp::Le, r)
        } else if let Some(r) = t.strip_prefix('>') {
            (CmpOp::Gt, r)
        } else if let Some(r) = t.strip_prefix('<') {
            (CmpOp::Lt, r)
        } else {
            (CmpOp::Eq, t)
        };
        let code = num_str
            .trim()
            .parse::<u16>()
            .map_err(|_| NxaError::InvalidQuery("invalid status; try status(>=400)".into()))?;
        return Ok(Stage::Status(op, code));
    }
    if let Some(inner) = strip_call(s, "method") {
        return Ok(Stage::Method(unquote(inner).to_ascii_uppercase()));
    }
    if let Some(inner) = strip_call(s, "host") {
        return Ok(Stage::Host(unquote(inner)));
    }
    if let Some(inner) = strip_call(s, "path") {
        return Ok(Stage::Path(unquote(inner)));
    }
    if let Some(inner) = strip_call(s, "slow") {
        let t = inner.trim().to_ascii_lowercase();
        let ms = if let Some(ms_str) = t.strip_suffix("ms") {
            ms_str.trim().parse::<f64>()
        } else if let Some(s_str) = t.strip_suffix('s') {
            s_str.trim().parse::<f64>().map(|v| v * 1000.0)
        } else {
            t.parse::<f64>()
        }
        .map_err(|_| NxaError::InvalidQuery("invalid duration; try slow(200ms)".into()))?;
        return Ok(Stage::Slow(ms));
    }
    if let Some(inner) = strip_call(s, "sort") {
        return match inner.trim().to_ascii_lowercase().as_str() {
            "dur_desc" => Ok(Stage::Sort(SortKey::DurDesc)),
            "time_asc" => Ok(Stage::Sort(SortKey::TimeAsc)),
            _ => Err(NxaError::InvalidQuery(
                "sort expects dur_desc or time_asc".into(),
            )),
        };
    }
    if let Some(inner) = strip_call(s, "limit")
        .or_else(|| strip_call(s, "top"))
        .or_else(|| strip_call(s, "head"))
    {
        let n = inner
            .trim()
            .parse::<usize>()
            .map_err(|_| NxaError::InvalidQuery("limit expects a positive integer".into()))?;
        return Ok(Stage::Limit(n));
    }
    if let Some(inner) = strip_call(s, "tail") {
        let n = inner
            .trim()
            .parse::<usize>()
            .map_err(|_| NxaError::InvalidQuery("tail expects a positive integer".into()))?;
        return Ok(Stage::Tail(n));
    }
    if let Some(inner) = strip_call(s, "grep")
        .or_else(|| strip_call(s, "search"))
        .or_else(|| strip_call(s, "contains"))
    {
        return Ok(Stage::Grep(unquote(inner)));
    }
    // Forgiving infix expressions: `status == 401`, `status = 401`, `status >= 400`,
    // `method == POST`, `host == api.example.com`, `path == /api`
    if let Some(rest) = strip_prefix_ci(s, "status") {
        let r = rest.trim();
        let (op, num_str) = if let Some(n) = r.strip_prefix("==") {
            (CmpOp::Eq, n)
        } else if let Some(n) = r.strip_prefix(">=") {
            (CmpOp::Ge, n)
        } else if let Some(n) = r.strip_prefix("<=") {
            (CmpOp::Le, n)
        } else if let Some(n) = r.strip_prefix('>') {
            (CmpOp::Gt, n)
        } else if let Some(n) = r.strip_prefix('<') {
            (CmpOp::Lt, n)
        } else if let Some(n) = r.strip_prefix('=') {
            (CmpOp::Eq, n)
        } else {
            return Err(NxaError::InvalidQuery(
                "invalid comparison; try status >= 400".into(),
            ));
        };
        let code = num_str
            .trim()
            .parse::<u16>()
            .map_err(|_| NxaError::InvalidQuery("invalid status; try status >= 400".into()))?;
        return Ok(Stage::Status(op, code));
    }
    for (field, ctor) in [("method", 0u8), ("host", 1u8), ("path", 2u8)] {
        if let Some(rest) = strip_prefix_ci(s, field) {
            let r = rest.trim();
            if let Some(val) = r.strip_prefix("==").or_else(|| r.strip_prefix('=')) {
                let u = unquote(val);
                return Ok(match ctor {
                    0 => Stage::Method(u.to_ascii_uppercase()),
                    1 => Stage::Host(u),
                    _ => Stage::Path(u),
                });
            }
        }
    }
    Err(NxaError::InvalidQuery("unknown stage; see nxa spec".into()))
}

fn strip_call<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let trimmed = s.trim();
    if trimmed.len() < name.len() + 2 {
        return None;
    }
    let rest = strip_prefix_ci(trimmed, name)?.trim();
    if rest.starts_with('(') && rest.ends_with(')') {
        Some(&rest[1..rest.len() - 1])
    } else {
        None
    }
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_complex_pipeline() {
        let p = parse_pipeline(
            r#"flows | failed | host("api.") | slow(200ms) | trace | sort(dur_desc) | top(5)"#,
        )
        .unwrap();
        assert_eq!(p.source, Source::Flows);
        assert_eq!(p.stages.len(), 6);
    }
}
