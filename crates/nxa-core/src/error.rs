use thiserror::Error;

#[derive(Debug, Error)]
pub enum NxaError {
    #[error(
        "unsupported capture format; use HAR, Playwright trace.zip, HTTP JSONL, PCAP or PCAPNG"
    )]
    UnsupportedFormat,
    #[error("empty capture: no usable records; record a request and export the capture again")]
    EmptyCapture,
    #[error("invalid capture: {0}")]
    HarParse(String),
    #[error("failed to parse PCAP/PCAPNG: {0}")]
    PcapParse(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid query or filter: {0}")]
    InvalidQuery(String),
}

pub type Result<T> = std::result::Result<T, NxaError>;
