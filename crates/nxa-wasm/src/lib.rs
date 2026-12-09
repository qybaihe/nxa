//! Pure-Rust WASM entrypoints for `nxa-core` and `nxa-lang`.
//! Compiles cleanly to `wasm32-unknown-unknown` with zero extra dependencies.

use nxa_core::{
    critique, diff_captures, format_critique, format_diff, parse_capture, parse_capture_with_vault,
    render_waterfall_svg, CritiqueFocus, SecretVault,
};
use nxa_lang::eval_query;

pub fn critique_bytes(bytes: &[u8], focus: &str) -> Result<String, String> {
    let cap = parse_capture(bytes).map_err(|e| e.to_string())?;
    let f = CritiqueFocus::parse(focus).unwrap_or(CritiqueFocus::All);
    let report = critique(&cap, f);
    Ok(format_critique(&report))
}

pub fn query_bytes(bytes: &[u8], expr: &str) -> Result<String, String> {
    let cap = parse_capture(bytes).map_err(|e| e.to_string())?;
    eval_query(&cap, expr)
        .map(|o| o.text)
        .map_err(|e| e.to_string())
}

pub fn diff_bytes(good_bytes: &[u8], bad_bytes: &[u8]) -> Result<String, String> {
    let mut vault = SecretVault::new();
    let good = parse_capture_with_vault(good_bytes, &mut vault).map_err(|e| e.to_string())?;
    let bad = parse_capture_with_vault(bad_bytes, &mut vault).map_err(|e| e.to_string())?;
    let report = diff_captures(&good, &bad);
    Ok(format_diff(&report))
}

pub fn draw_bytes(bytes: &[u8]) -> Result<String, String> {
    let cap = parse_capture(bytes).map_err(|e| e.to_string())?;
    let report = critique(&cap, CritiqueFocus::All);
    Ok(render_waterfall_svg(&cap, &report.anomalies, None))
}

/// Minimal C-ABI allocator for raw `wasm32-unknown-unknown` hosts.
#[no_mangle]
pub extern "C" fn nxa_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn nxa_version_ptr() -> *const u8 {
    env!("CARGO_PKG_VERSION").as_ptr()
}

#[no_mangle]
pub extern "C" fn nxa_version_len() -> usize {
    env!("CARGO_PKG_VERSION").len()
}
