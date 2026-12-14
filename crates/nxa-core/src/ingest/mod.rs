pub mod dns;
pub mod har;
pub mod http;
pub mod jsonl;
pub mod pcap;
pub mod tls;
pub mod zip;

use crate::error::{NxaError, Result};
use crate::model::{Capture, CaptureFormat};
use crate::vault::SecretVault;
use flate2::read::GzDecoder;
use std::io::Read;

/// Maximum decompressed size for transparent `.gz` auto-decompression (64 MB).
const MAX_GZIP_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

fn maybe_gunzip(bytes: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut decoder = GzDecoder::new(bytes);
        let mut out = Vec::new();
        let mut limited = decoder
            .by_ref()
            .take((MAX_GZIP_DECOMPRESSED_BYTES + 1) as u64);
        limited
            .read_to_end(&mut out)
            .map_err(|e| NxaError::HarParse(format!("gzip decompression failed: {e}")))?;
        if out.len() > MAX_GZIP_DECOMPRESSED_BYTES {
            return Err(NxaError::HarParse(
                "gzip payload exceeds 64 MB safety limit".to_string(),
            ));
        }
        return Ok(std::borrow::Cow::Owned(out));
    }
    Ok(std::borrow::Cow::Borrowed(bytes))
}

pub fn detect_format(bytes: &[u8]) -> Result<CaptureFormat> {
    let raw = maybe_gunzip(bytes)?;
    detect_format_uncompressed(&raw)
}

fn detect_format_uncompressed(bytes: &[u8]) -> Result<CaptureFormat> {
    if bytes.len() >= 4 {
        let magic = &bytes[..4];
        // ZIP magic (Playwright trace.zip / zipped HAR/JSONL)
        if magic == [0x50, 0x4b, 0x03, 0x04] {
            return Ok(CaptureFormat::PlaywrightZip);
        }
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
    if trimmed.is_none() {
        return Err(NxaError::EmptyCapture);
    }
    if trimmed == Some(b'{') {
        if let Ok(text) = std::str::from_utf8(bytes) {
            let non_empty: Vec<&str> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .take(2)
                .collect();
            if let Some(first) = non_empty.first() {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(first) {
                    if val.get("log").is_some() {
                        return Ok(CaptureFormat::Har);
                    }
                    if val.is_object() {
                        return Ok(CaptureFormat::Jsonl);
                    }
                }
            }
        }
        return Ok(CaptureFormat::Har);
    }
    Err(NxaError::UnsupportedFormat)
}

pub fn parse_capture(bytes: &[u8]) -> Result<Capture> {
    let mut vault = SecretVault::new();
    parse_capture_with_vault(bytes, &mut vault)
}

pub fn parse_capture_with_vault(bytes: &[u8], vault: &mut SecretVault) -> Result<Capture> {
    let raw = maybe_gunzip(bytes)?;
    let capture = match detect_format_uncompressed(&raw)? {
        CaptureFormat::Har => har::parse_har(&raw, vault),
        CaptureFormat::Pcap => pcap::parse_pcap(&raw, false, vault),
        CaptureFormat::Pcapng => pcap::parse_pcap(&raw, true, vault),
        CaptureFormat::Jsonl => jsonl::parse_jsonl(&raw, vault),
        CaptureFormat::PlaywrightZip => zip::parse_playwright_zip(&raw, vault),
    }?;
    if capture.flows.is_empty()
        && capture.dns_records.is_empty()
        && capture.tls_handshakes.is_empty()
    {
        return Err(NxaError::EmptyCapture);
    }
    Ok(capture)
}
