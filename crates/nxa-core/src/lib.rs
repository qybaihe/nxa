pub mod critique;
pub mod diff;
pub mod error;
pub mod ingest;
pub mod locator;
pub mod model;
pub mod sanitize;
pub mod svg;
pub mod vault;

pub use critique::{critique, format_critique, normalize_path};
pub use diff::{diff_captures, format_diff, DiffReport, FlowRegression, HeaderDiff};
pub use error::{NxaError, Result};
pub use ingest::{detect_format, parse_capture, parse_capture_with_vault};
#[cfg(not(target_arch = "wasm32"))]
pub use locator::{discover_repo_root, locate_code_pointers, locate_diff_code_pointers};
pub use locator::{extract_signal_tokens, SignalToken};
pub use model::{
    Anomaly, AnomalyKind, Capture, CaptureFormat, CodePointer, CritiqueFocus, CritiqueReport,
    DnsRecord, FailureObservation, Flow, FusedEvidence, Header, PayloadFault, Severity,
    TimingPhases, TlsHandshake, TransportFault, VaultEntry, VaultSummary,
};
pub use sanitize::export_sanitized_har;
pub use svg::render_waterfall_svg;
pub use vault::SecretVault;
