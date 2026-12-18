use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureFormat {
    Har,
    Pcap,
    Pcapng,
    Jsonl,
    PlaywrightZip,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capture {
    pub format: CaptureFormat,
    pub flows: Vec<Flow>,
    pub dns_records: Vec<DnsRecord>,
    pub tls_handshakes: Vec<TlsHandshake>,
    pub vault: VaultSummary,
}

impl Capture {
    pub(crate) fn later_successes(&self) -> HashMap<usize, usize> {
        let mut successes = HashMap::new();
        let mut pairs = HashMap::new();
        for flow in self.flows.iter().rev() {
            let key = (
                &flow.method,
                &flow.scheme,
                &flow.host,
                &flow.path,
                &flow.query,
                &flow.req_body_preview,
            );
            if !flow.is_failed() {
                if (200..300).contains(&flow.status) && !flow.missing_response_body() {
                    successes.insert(key, flow);
                }
            } else if let Some(next) = successes.get(&key) {
                let elapsed = next.started_ms - flow.started_ms;
                if (0.0..=30_000.0).contains(&elapsed) && elapsed + 1.0 >= flow.duration_ms {
                    pairs.insert(flow.id, next.id);
                }
            }
        }
        pairs
    }

    pub fn total_duration_ms(&self) -> f64 {
        let min_start = self
            .flows
            .iter()
            .map(|f| f.started_ms)
            .fold(f64::INFINITY, f64::min);
        let max_end = self
            .flows
            .iter()
            .map(|f| f.started_ms + f.duration_ms)
            .fold(0.0_f64, f64::max);
        if min_start.is_finite() && max_end >= min_start {
            max_end - min_start
        } else {
            0.0
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimingPhases {
    pub blocked_ms: f64,
    pub dns_ms: f64,
    pub connect_ms: f64,
    pub ssl_ms: f64,
    pub send_ms: f64,
    pub wait_ms: f64,
    pub receive_ms: f64,
}

impl TimingPhases {
    pub fn dominant_phase(&self) -> (&'static str, f64) {
        let phases = [
            ("DNS", self.dns_ms),
            ("TCP", self.connect_ms),
            ("TLS", self.ssl_ms),
            ("TTFB/Server Wait", self.wait_ms),
            ("Download", self.receive_ms),
            ("Blocked", self.blocked_ms),
            ("Send", self.send_ms),
        ];
        phases
            .into_iter()
            .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            .unwrap_or(("TTFB/Server Wait", 0.0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportFault {
    SynTimeout,
    TcpReset,
    ZeroWindowStall,
    TlsAlert { sni: Option<String>, alert: String },
    DnsFailure { qname: String, rcode: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadFault {
    Truncated { expected: usize, actual: usize },
    MalformedChunked,
    DecompressionFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    pub id: usize,
    /// Relative start time in milliseconds from capture epoch (0.0 for earliest)
    pub started_ms: f64,
    /// Unix timestamp in seconds when this flow occurred (used for JWT exp checks)
    pub timestamp_sec: i64,
    pub duration_ms: f64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub query: Option<String>,
    pub protocol: String,
    pub status: u16,
    pub status_text: String,
    pub req_headers: Vec<Header>,
    pub res_headers: Vec<Header>,
    pub req_body_preview: Option<String>,
    pub res_body_preview: Option<String>,
    pub req_bytes: usize,
    pub res_bytes: usize,
    pub server_ip: Option<String>,
    pub timings: TimingPhases,
    pub transport_fault: Option<TransportFault>,
    pub payload_fault: Option<PayloadFault>,
    pub grpc_status: Option<String>,
    pub ws_close_code: Option<u16>,
    #[serde(default)]
    pub ws_error: Option<String>,
    /// Fingerprints of auth tokens sent in this request (e.g. "<JWT#1 sub:8f2a exp:EXPIRED(-14s)>")
    pub req_tokens: Vec<String>,
    /// Fingerprints of auth tokens issued in this response (Set-Cookie / JSON access_token)
    pub res_tokens: Vec<String>,
}

impl Flow {
    pub(crate) fn missing_response_body(&self) -> bool {
        self.status == 200
            && self.res_bytes > 0
            && self.res_body_preview.is_none()
            && !self.method.eq_ignore_ascii_case("HEAD")
            && !self.is_static_asset()
            && self
                .res_header("content-type")
                .is_none_or(|mime| mime.to_ascii_lowercase().contains("json"))
    }

    pub(crate) fn operation_name(&self) -> Option<String> {
        let body = self.req_body_preview.as_deref()?;
        if !body.contains("\"operationName\"") {
            return None;
        }
        let payload: serde_json::Value = serde_json::from_str(body).ok()?;
        let name = payload.get("operationName")?.as_str()?;
        (!name.is_empty()
            && name.len() <= 80
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
        .then(|| name.to_string())
    }

    pub(crate) fn is_static_asset(&self) -> bool {
        self.method.eq_ignore_ascii_case("GET")
            && self.path.rsplit_once('.').is_some_and(|(_, extension)| {
                matches!(
                    extension.to_ascii_lowercase().as_str(),
                    "ico"
                        | "png"
                        | "jpg"
                        | "jpeg"
                        | "gif"
                        | "webp"
                        | "svg"
                        | "woff"
                        | "woff2"
                        | "css"
                        | "js"
                        | "map"
                )
            })
    }

    pub fn url_display(&self) -> String {
        match &self.query {
            Some(q) if !q.is_empty() => {
                format!("{}://{}{}?{}", self.scheme, self.host, self.path, q)
            }
            _ => format!("{}://{}{}", self.scheme, self.host, self.path),
        }
    }

    pub fn req_header(&self, name: &str) -> Option<&str> {
        self.req_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    pub fn res_header(&self, name: &str) -> Option<&str> {
        self.res_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    pub fn is_failed(&self) -> bool {
        self.status >= 400
            || self.status == 0
            || self.transport_fault.is_some()
            || self.payload_fault.is_some()
            || self.has_silent_fault()
    }

    pub fn has_silent_fault(&self) -> bool {
        if self.ws_error.is_some() {
            return true;
        }
        if let Some(ref gs) = self.grpc_status {
            if gs != "0" {
                return true;
            }
        }
        if self.status != 200 {
            return false;
        }
        let Some(body) = self.res_body_preview.as_deref() else {
            return false;
        };
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
            if json_has_error(&val) {
                return true;
            }
        }
        if self
            .res_header("content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        {
            for line in body.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed
                    .strip_prefix("data:")
                    .or_else(|| trimmed.strip_prefix("DATA:"))
                {
                    let payload = rest.trim();
                    if payload.starts_with('{') || payload.starts_with('[') {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) {
                            if json_has_error(&val) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }
}

pub(crate) fn json_has_error(value: &serde_json::Value) -> bool {
    use serde_json::Value;
    if let Some(arr) = value.as_array() {
        return arr.iter().any(json_has_error);
    }
    value
        .get("errors")
        .and_then(Value::as_array)
        .is_some_and(|errors| !errors.is_empty())
        || value.get("error").is_some_and(|error| match error {
            Value::Null => false,
            Value::Bool(flag) => *flag,
            Value::Number(number) => number.as_f64() != Some(0.0),
            Value::String(message) => !message.trim().is_empty(),
            Value::Array(entries) => !entries.is_empty(),
            Value::Object(fields) => !fields.is_empty(),
        })
        || value.pointer("/result/isError").and_then(Value::as_bool) == Some(true)
        || ["success", "ok"]
            .iter()
            .any(|key| value.get(key).and_then(Value::as_bool) == Some(false))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub id: u16,
    pub started_ms: f64,
    pub rtt_ms: f64,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    pub answers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsHandshake {
    pub started_ms: f64,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub version: Option<String>,
    pub cipher_suite: Option<String>,
    pub alert: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultSummary {
    pub jwt_count: usize,
    pub bearer_count: usize,
    pub cookie_count: usize,
    pub secret_count: usize,
    pub entries: Vec<VaultEntry>,
}

impl VaultSummary {
    pub fn total_redacted(&self) -> usize {
        self.jwt_count + self.bearer_count + self.cookie_count + self.secret_count
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub fingerprint: String,
    pub category: String,
    pub occurrences: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AnomalyKind {
    AuthRefreshRace,
    RedirectAuthStrip,
    CorsPreflightFailure,
    SilentHttp200Fault,
    NPlusOneWaterfall,
    TransportTlsDnsFault,
    PayloadTruncationOrCorruption,
    TailLatencyBottleneck,
    SseStreamMidFlightFault,
    RateLimitRetryStorm,
    CookiePolicyRejection,
    HappyEyeballsIpv6FallbackStall,
    ContentTypeBodyMismatch,
    SchemaValidationReject,
    RedirectLoopOrProtoMismatch,
    McpJsonrpcFault,
}

impl AnomalyKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AuthRefreshRace => "AUTH_REFRESH_RACE",
            Self::RedirectAuthStrip => "REDIRECT_AUTH_STRIP",
            Self::CorsPreflightFailure => "CORS_PREFLIGHT_FAILURE",
            Self::SilentHttp200Fault => "SILENT_HTTP200_FAULT",
            Self::NPlusOneWaterfall => "N_PLUS_ONE_WATERFALL",
            Self::TransportTlsDnsFault => "TRANSPORT_TLS_DNS_FAULT",
            Self::PayloadTruncationOrCorruption => "PAYLOAD_TRUNCATION_OR_CORRUPTION",
            Self::TailLatencyBottleneck => "TAIL_LATENCY_BOTTLENECK",
            Self::SseStreamMidFlightFault => "SSE_STREAM_MID_FLIGHT_FAULT",
            Self::RateLimitRetryStorm => "RATE_LIMIT_RETRY_STORM",
            Self::CookiePolicyRejection => "COOKIE_POLICY_REJECTION",
            Self::HappyEyeballsIpv6FallbackStall => "HAPPY_EYEBALLS_IPV6_FALLBACK_STALL",
            Self::ContentTypeBodyMismatch => "CONTENT_TYPE_BODY_MISMATCH",
            Self::SchemaValidationReject => "SCHEMA_VALIDATION_REJECT",
            Self::RedirectLoopOrProtoMismatch => "REDIRECT_LOOP_OR_PROTO_MISMATCH",
            Self::McpJsonrpcFault => "MCP_JSONRPC_FAULT",
        }
    }

    pub fn matches_focus(&self, focus: CritiqueFocus) -> bool {
        match focus {
            CritiqueFocus::All => true,
            CritiqueFocus::Auth => matches!(
                self,
                Self::AuthRefreshRace
                    | Self::RedirectAuthStrip
                    | Self::CookiePolicyRejection
                    | Self::RedirectLoopOrProtoMismatch
            ),
            CritiqueFocus::Cors => matches!(self, Self::CorsPreflightFailure),
            CritiqueFocus::Latency => matches!(
                self,
                Self::NPlusOneWaterfall
                    | Self::TailLatencyBottleneck
                    | Self::RateLimitRetryStorm
                    | Self::HappyEyeballsIpv6FallbackStall
            ),
            CritiqueFocus::Transport => matches!(
                self,
                Self::TransportTlsDnsFault
                    | Self::PayloadTruncationOrCorruption
                    | Self::SilentHttp200Fault
                    | Self::SseStreamMidFlightFault
                    | Self::HappyEyeballsIpv6FallbackStall
                    | Self::ContentTypeBodyMismatch
                    | Self::SchemaValidationReject
                    | Self::RedirectLoopOrProtoMismatch
                    | Self::McpJsonrpcFault
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CritiqueFocus {
    All,
    Auth,
    Cors,
    Latency,
    Transport,
}

impl CritiqueFocus {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "auth" => Some(Self::Auth),
            "cors" => Some(Self::Cors),
            "latency" => Some(Self::Latency),
            "transport" => Some(Self::Transport),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FusedEvidence {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodePointer {
    pub file: String,
    pub line: usize,
    pub preview: String,
    pub matched_tokens: Vec<String>,
    pub score: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    pub kind: AnomalyKind,
    pub severity: Severity,
    pub primary_flow_id: Option<usize>,
    pub related_flow_ids: Vec<usize>,
    pub title: String,
    pub evidence: String,
    pub fix_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fused_evidence: Option<FusedEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailureObservation {
    pub flow_id: usize,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub static_asset: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub later_success: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CausalLink {
    pub upstream_flow_id: usize,
    pub downstream_flow_id: usize,
    pub reason: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CritiqueReport {
    pub total_flows: usize,
    pub failed_flows: usize,
    pub duration_ms: f64,
    pub anomalies: Vec<Anomaly>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<FailureObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_missing_body_id: Option<usize>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub filtered_out: bool,
    pub vault: VaultSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causal_chains: Vec<CausalLink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_pointers: Vec<CodePointer>,
}

impl CritiqueReport {
    pub fn is_clean(&self) -> bool {
        self.total_flows > 0
            && self.failed_flows == 0
            && self.anomalies.is_empty()
            && !self.filtered_out
            && self.first_missing_body_id.is_none()
    }
}
