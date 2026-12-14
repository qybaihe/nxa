use crate::error::{NxaError, Result};
use crate::ingest::har::{har_entries, parse_har_entries, HarEntry};
use crate::ingest::jsonl::parse_jsonl;
use crate::model::{Capture, CaptureFormat};
use crate::vault::SecretVault;
use flate2::read::DeflateDecoder;
use std::collections::HashMap;
use std::io::Read;

const MAX_ZIP_ENTRY_BYTES: usize = 64 * 1024 * 1024;
const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const CD_SIG: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
const LFH_SIG: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];

struct ZipEntry {
    name: String,
    compression_method: u16,
    compressed_size: usize,
    local_header_offset: usize,
}

pub fn parse_playwright_zip(bytes: &[u8], vault: &mut SecretVault) -> Result<Capture> {
    let entries = list_zip_entries(bytes)?;
    let index: HashMap<_, _> = entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry))
        .collect();
    let mut remaining = MAX_ZIP_ENTRY_BYTES;
    let mut read = |name: &str| {
        let entry = index.get(name).ok_or_else(|| {
            NxaError::HarParse(
                "missing body resource; export the complete ZIP with snapshots enabled".into(),
            )
        })?;
        let data = extract_entry(bytes, entry, remaining)?;
        remaining -= data.len();
        Ok(data)
    };

    // Priority 1: Playwright *.network NDJSON traces
    let mut network_har_entries: Vec<HarEntry> = Vec::new();
    let mut found_network = false;
    for entry in &entries {
        if entry.name.ends_with(".network") {
            found_network = true;
            let raw = read(&entry.name)?;
            let text = std::str::from_utf8(&raw)
                .map_err(|_| NxaError::HarParse("invalid UTF-8 in trace.network".into()))?;
            for (line_number, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let invalid = |_| {
                    NxaError::HarParse(format!(
                        "invalid trace.network record at line {}; re-export the trace",
                        line_number + 1
                    ))
                };
                let mut record: serde_json::Value =
                    serde_json::from_str(trimmed).map_err(invalid)?;
                let snapshot = record
                    .get_mut("snapshot")
                    .map(serde_json::Value::take)
                    .unwrap_or(record);
                network_har_entries.push(serde_json::from_value(snapshot).map_err(invalid)?);
            }
        }
    }
    if found_network {
        return parse_har_entries(
            network_har_entries,
            CaptureFormat::PlaywrightZip,
            vault,
            read,
        );
    }

    // Priority 2: Embedded .har file
    for entry in &entries {
        if entry.name.ends_with(".har") {
            let raw = read(&entry.name)?;
            return parse_har_entries(
                har_entries(&raw)?,
                CaptureFormat::PlaywrightZip,
                vault,
                read,
            );
        }
    }

    // Priority 3: Embedded .jsonl file
    for entry in &entries {
        if entry.name.ends_with(".jsonl") {
            let raw = read(&entry.name)?;
            let mut cap = parse_jsonl(&raw, vault)?;
            cap.format = CaptureFormat::PlaywrightZip;
            return Ok(cap);
        }
    }

    Err(NxaError::HarParse(
        "ZIP archive contains no .network, .har, or .jsonl capture entries".to_string(),
    ))
}

fn list_zip_entries(bytes: &[u8]) -> Result<Vec<ZipEntry>> {
    if bytes.len() < 22 {
        return Err(NxaError::HarParse("ZIP archive too small".to_string()));
    }
    let search_start = bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for i in (search_start..=bytes.len() - 22).rev() {
        if bytes[i..i + 4] == EOCD_SIG {
            eocd_pos = Some(i);
            break;
        }
    }
    let eocd = eocd_pos
        .ok_or_else(|| NxaError::HarParse("ZIP End of Central Directory not found".to_string()))?;

    let entry_count = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        bytes[eocd + 12],
        bytes[eocd + 13],
        bytes[eocd + 14],
        bytes[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;

    if cd_offset.saturating_add(cd_size) > eocd {
        return Err(NxaError::HarParse(
            "ZIP Central Directory out of bounds".to_string(),
        ));
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut pos = cd_offset;
    let end = cd_offset + cd_size;

    while pos + 46 <= end && entries.len() < entry_count {
        if bytes[pos..pos + 4] != CD_SIG {
            break;
        }
        let compression_method = u16::from_le_bytes([bytes[pos + 10], bytes[pos + 11]]);
        let compressed_size = u32::from_le_bytes([
            bytes[pos + 20],
            bytes[pos + 21],
            bytes[pos + 22],
            bytes[pos + 23],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 30], bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[pos + 32], bytes[pos + 33]]) as usize;
        let local_header_offset = u32::from_le_bytes([
            bytes[pos + 42],
            bytes[pos + 43],
            bytes[pos + 44],
            bytes[pos + 45],
        ]) as usize;

        let name_start = pos + 46;
        let name_end = name_start + name_len;
        if name_end > bytes.len() {
            return Err(NxaError::HarParse(
                "ZIP entry filename out of bounds".to_string(),
            ));
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();

        entries.push(ZipEntry {
            name,
            compression_method,
            compressed_size,
            local_header_offset,
        });

        pos = name_end + extra_len + comment_len;
    }

    if entries.len() != entry_count || pos > end {
        return Err(NxaError::HarParse("incomplete ZIP directory".into()));
    }
    Ok(entries)
}

fn extract_entry(bytes: &[u8], entry: &ZipEntry, limit: usize) -> Result<Vec<u8>> {
    let off = entry.local_header_offset;
    if off.saturating_add(30) > bytes.len() || bytes[off..off + 4] != LFH_SIG {
        return Err(NxaError::HarParse("invalid ZIP local file header".into()));
    }
    let name_len = u16::from_le_bytes([bytes[off + 26], bytes[off + 27]]) as usize;
    let extra_len = u16::from_le_bytes([bytes[off + 28], bytes[off + 29]]) as usize;
    let data_start = off.saturating_add(30 + name_len + extra_len);
    let data_end = data_start.saturating_add(entry.compressed_size);
    if data_end > bytes.len() {
        return Err(NxaError::HarParse("ZIP entry data out of bounds".into()));
    }
    let compressed = &bytes[data_start..data_end];
    match entry.compression_method {
        0 => {
            if compressed.len() > limit {
                return Err(NxaError::HarParse(
                    "ZIP content exceeds 64 MB safety limit".to_string(),
                ));
            }
            Ok(compressed.to_vec())
        }
        8 => {
            let mut decoder = DeflateDecoder::new(compressed);
            let mut out = Vec::new();
            let mut limited = decoder.by_ref().take((limit + 1) as u64);
            limited
                .read_to_end(&mut out)
                .map_err(|e| NxaError::HarParse(format!("ZIP deflate failed: {e}")))?;
            if out.len() > limit {
                return Err(NxaError::HarParse(
                    "ZIP content exceeds 64 MB safety limit".to_string(),
                ));
            }
            Ok(out)
        }
        other => Err(NxaError::HarParse(format!(
            "Unsupported ZIP compression method {other}"
        ))),
    }
}
