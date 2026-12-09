pub mod dns;
pub mod har;
pub mod http;
pub mod pcap;
pub mod tls;

use crate::error::{NxaError, Result};
use crate::model::{Capture, CaptureFormat};
use crate::vault::SecretVault;

pub fn detect_format(bytes: &[u8]) -> Result<CaptureFormat> {
    if bytes.len() >= 4 {
        let magic = &bytes[..4];
        // PCAPNG Section Header Block magic
        if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
            return Ok(CaptureFormat::Pcapng);
        }
        // PCAP magic (big/little endian, microsecond/nanosecond)
        if magic == [0xa1, 0xb2, 0xc3, 0xd4]
            || magic == [0xd4, 0xc3, 0xb2, 0xa1]
            || magic == [0xa1, 0xb2, 0x3c, 0x4d]
            || magic == [0x4d, 0x3c, 0xb2, 0xa1]
        {
            return Ok(CaptureFormat::Pcap);
        }
    }
    let trimmed = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
    if trimmed == Some(b'{') {
        return Ok(CaptureFormat::Har);
    }
    Err(NxaError::UnsupportedFormat)
}

pub fn parse_capture(bytes: &[u8]) -> Result<Capture> {
    let mut vault = SecretVault::new();
    parse_capture_with_vault(bytes, &mut vault)
}

pub fn parse_capture_with_vault(bytes: &[u8], vault: &mut SecretVault) -> Result<Capture> {
    match detect_format(bytes)? {
        CaptureFormat::Har => har::parse_har(bytes, vault),
        CaptureFormat::Pcap => pcap::parse_pcap(bytes, false, vault),
        CaptureFormat::Pcapng => pcap::parse_pcap(bytes, true, vault),
    }
}
