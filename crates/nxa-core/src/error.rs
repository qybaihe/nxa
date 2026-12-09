use thiserror::Error;

#[derive(Debug, Error)]
pub enum NxaError {
    #[error("unsupported or unrecognized capture format")]
    UnsupportedFormat,
    #[error("failed to parse HAR JSON: {0}")]
    HarParse(String),
    #[error("failed to parse PCAP/PCAPNG: {0}")]
    PcapParse(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid query or filter: {0}")]
    InvalidQuery(String),
}

pub type Result<T> = std::result::Result<T, NxaError>;
