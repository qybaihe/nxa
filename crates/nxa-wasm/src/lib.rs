//! Pure-Rust WASM entrypoints for `nxa-core` and `nxa-lang`.
//! Compiles cleanly to `wasm32-unknown-unknown` with zero extra dependencies.

use nxa_core::{
    critique, diff_captures, export_sanitized_har, format_critique, format_diff, parse_capture,
    parse_capture_with_vault, render_waterfall_svg, CritiqueFocus, SecretVault,
};
use nxa_lang::eval_query;
use std::cell::RefCell;

thread_local! {
    static LAST_RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn store_result(s: String) -> usize {
    let bytes = s.into_bytes();
    let len = bytes.len();
    LAST_RESULT.with(|cell| {
        *cell.borrow_mut() = bytes;
    });
    len
}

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

pub fn sanitize_bytes(bytes: &[u8]) -> Result<String, String> {
    let cap = parse_capture(bytes).map_err(|e| e.to_string())?;
    Ok(export_sanitized_har(&cap))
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
pub extern "C" fn nxa_result_ptr() -> *const u8 {
    LAST_RESULT.with(|cell| cell.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn nxa_result_len() -> usize {
    LAST_RESULT.with(|cell| cell.borrow().len())
}

#[no_mangle]
pub extern "C" fn nxa_version_ptr() -> *const u8 {
    env!("CARGO_PKG_VERSION").as_ptr()
}

#[no_mangle]
pub extern "C" fn nxa_version_len() -> usize {
    env!("CARGO_PKG_VERSION").len()
}

/// # Safety
/// `ptr` must point to `len` valid bytes allocated via `nxa_alloc`.
#[no_mangle]
pub unsafe extern "C" fn nxa_critique(ptr: *const u8, len: usize) -> usize {
    let slice = std::slice::from_raw_parts(ptr, len);
    let out = match critique_bytes(slice, "all") {
        Ok(s) => s,
        Err(e) => format!("ERROR: {e}"),
    };
    store_result(out)
}

/// # Safety
/// `ptr`/`len` and `q_ptr`/`q_len` must point to valid byte slices allocated via `nxa_alloc`.
#[no_mangle]
pub unsafe extern "C" fn nxa_query(
    ptr: *const u8,
    len: usize,
    q_ptr: *const u8,
    q_len: usize,
) -> usize {
    let slice = std::slice::from_raw_parts(ptr, len);
    let q_slice = std::slice::from_raw_parts(q_ptr, q_len);
    let expr = std::str::from_utf8(q_slice).unwrap_or("stats");
    let out = match query_bytes(slice, expr) {
        Ok(s) => s,
        Err(e) => format!("ERROR: {e}"),
    };
    store_result(out)
}

/// # Safety
/// `ptr` must point to `len` valid bytes allocated via `nxa_alloc`.
#[no_mangle]
pub unsafe extern "C" fn nxa_draw_svg(ptr: *const u8, len: usize) -> usize {
    let slice = std::slice::from_raw_parts(ptr, len);
    let out = match draw_bytes(slice) {
        Ok(s) => s,
        Err(e) => format!("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"600\" height=\"60\"><text x=\"16\" y=\"36\" fill=\"#f87171\">{e}</text></svg>"),
    };
    store_result(out)
}

/// # Safety
/// `ptr` must point to `len` valid bytes allocated via `nxa_alloc`.
#[no_mangle]
pub unsafe extern "C" fn nxa_sanitize_har(ptr: *const u8, len: usize) -> usize {
    let slice = std::slice::from_raw_parts(ptr, len);
    let out = match sanitize_bytes(slice) {
        Ok(s) => s,
        Err(e) => format!("ERROR: {e}"),
    };
    store_result(out)
}
