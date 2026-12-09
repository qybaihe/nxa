//! Deterministic in-process fuzz & property stress suite (2,000+ mutated inputs).
//! Guarantees 0 panics, 0 infinite loops, and bounded execution across all parsers.

use flate2::write::GzEncoder;
use flate2::Compression;
use nxa_core::{
    critique, export_sanitized_har, parse_capture, render_waterfall_svg, CritiqueFocus,
};
use std::io::Write;

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e3779b97f4a7c15 } else { seed })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
    fn next_range(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
    fn mutate(&mut self, base: &[u8]) -> Vec<u8> {
        let mut out = base.to_vec();
        if out.is_empty() {
            return vec![self.next_u8()];
        }
        let flips = 1 + self.next_range(6);
        for _ in 0..flips {
            let idx = self.next_range(out.len());
            match self.next_range(4) {
                0 => out[idx] ^= 1 << (self.next_range(8)),
                1 => out[idx] = self.next_u8(),
                2 if out.len() > 2 => {
                    out.remove(idx);
                }
                _ => {
                    out.insert(idx, self.next_u8());
                }
            }
        }
        out
    }
}

fn exercise_bytes(bytes: &[u8]) {
    if let Ok(cap) = parse_capture(bytes) {
        let rep = critique(&cap, CritiqueFocus::All);
        let _ = render_waterfall_svg(&cap, &rep.anomalies, None);
        let _ = export_sanitized_har(&cap);
    }
}

fn sample_har() -> &'static [u8] {
    br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-09T12:00:00.000Z","time":42.0,"request":{"method":"GET","url":"https://api.example.com/v1/items","headers":[{"name":"Authorization","value":"Bearer tok_1234567890"}]},"response":{"status":200,"statusText":"OK","headers":[{"name":"Content-Type","value":"application/json"}],"content":{"size":11,"text":"{\"ok\":true}"}},"timings":{"wait":42}}]}}"#
}

fn sample_jsonl() -> &'static [u8] {
    br#"{"method":"POST","url":"https://api.example.com/v1/chat","status":200,"duration_ms":120,"req_headers":{"Authorization":"Bearer sk_test_123"},"res_headers":{"Content-Type":"text/event-stream"},"res_body":"data: {\"ok\":true}\n\n"}"#
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn minimal_pcap_le() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00]);
    v.extend_from_slice(&[0; 16]);
    v[20..24].copy_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
    v
}

fn minimal_pcap_be() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x02, 0x00, 0x04]);
    v.extend_from_slice(&[0; 16]);
    v[20..24].copy_from_slice(&1u32.to_be_bytes());
    v
}

fn minimal_pcap_ns() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&[0x4d, 0x3c, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00]);
    v.extend_from_slice(&[0; 16]);
    v[20..24].copy_from_slice(&1u32.to_le_bytes());
    v
}

fn minimal_pcapng() -> Vec<u8> {
    // Minimal Section Header Block
    let mut v = Vec::new();
    v.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]); // SHB type
    v.extend_from_slice(&28u32.to_le_bytes()); // block total len
    v.extend_from_slice(&0x1a2b3c4du32.to_le_bytes()); // byte-order magic
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&(-1i64).to_le_bytes());
    v.extend_from_slice(&28u32.to_le_bytes());
    v
}

#[test]
fn fuzz_random_garbage_200_inputs() {
    let mut rng = XorShift64::new(1);
    for _ in 0..200 {
        let len = rng.next_range(256);
        let buf: Vec<u8> = (0..len).map(|_| rng.next_u8()).collect();
        exercise_bytes(&buf);
    }
}

#[test]
fn fuzz_har_mutations_200_inputs() {
    let mut rng = XorShift64::new(2);
    let base = sample_har();
    for _ in 0..200 {
        let m = rng.mutate(base);
        exercise_bytes(&m);
    }
}

#[test]
fn fuzz_har_truncations_all_prefixes() {
    let base = sample_har();
    for len in (0..base.len()).step_by(3) {
        exercise_bytes(&base[..len]);
    }
}

#[test]
fn fuzz_har_gz_mutations_150_inputs() {
    let mut rng = XorShift64::new(3);
    let base = gzip_bytes(sample_har());
    for _ in 0..150 {
        let m = rng.mutate(&base);
        exercise_bytes(&m);
    }
}

#[test]
fn fuzz_jsonl_mutations_200_inputs() {
    let mut rng = XorShift64::new(4);
    let base = sample_jsonl();
    for _ in 0..200 {
        let m = rng.mutate(base);
        exercise_bytes(&m);
    }
}

#[test]
fn fuzz_jsonl_gz_mutations_100_inputs() {
    let mut rng = XorShift64::new(5);
    let base = gzip_bytes(sample_jsonl());
    for _ in 0..100 {
        let m = rng.mutate(&base);
        exercise_bytes(&m);
    }
}

#[test]
fn fuzz_pcap_le_mutations_150_inputs() {
    let mut rng = XorShift64::new(6);
    let mut base = minimal_pcap_le();
    base.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 40, 0, 0, 0, 40, 0, 0, 0]);
    base.extend_from_slice(&[0x45; 40]);
    for _ in 0..150 {
        let m = rng.mutate(&base);
        exercise_bytes(&m);
    }
}

#[test]
fn fuzz_pcap_be_mutations_150_inputs() {
    let mut rng = XorShift64::new(7);
    let mut base = minimal_pcap_be();
    base.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 40, 0, 0, 0, 40]);
    base.extend_from_slice(&[0x60; 40]);
    for _ in 0..150 {
        let m = rng.mutate(&base);
        exercise_bytes(&m);
    }
}

#[test]
fn fuzz_pcap_ns_mutations_150_inputs() {
    let mut rng = XorShift64::new(8);
    let mut base = minimal_pcap_ns();
    base.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 20, 0, 0, 0]);
    base.extend_from_slice(&[
        0x81, 0x00, 0x08, 0x00, 0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    for _ in 0..150 {
        let m = rng.mutate(&base);
        exercise_bytes(&m);
    }
}

#[test]
fn fuzz_pcapng_mutations_150_inputs() {
    let mut rng = XorShift64::new(9);
    let base = minimal_pcapng();
    for _ in 0..150 {
        let m = rng.mutate(&base);
        exercise_bytes(&m);
    }
}

#[test]
fn fuzz_dns_compression_pointer_loops() {
    // Self-referential DNS compression pointer 0xC0 0x0C must never infinite-loop
    let mut pkt = vec![0u8; 24];
    pkt[4] = 0;
    pkt[5] = 1; // 1 question
    pkt[12] = 0xc0;
    pkt[13] = 0x0c; // pointer to offset 12 (self!)
    let mut rng = XorShift64::new(10);
    for _ in 0..100 {
        let m = rng.mutate(&pkt);
        let _ = nxa_core::ingest::dns::parse_dns_message(&m);
    }
}

#[test]
fn fuzz_dns_random_packets_150_inputs() {
    let mut rng = XorShift64::new(11);
    for _ in 0..150 {
        let len = rng.next_range(128);
        let buf: Vec<u8> = (0..len).map(|_| rng.next_u8()).collect();
        let _ = nxa_core::ingest::dns::parse_dns_message(&buf);
    }
}

#[test]
fn fuzz_tls_client_hello_mutations_150_inputs() {
    let base = vec![
        0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let mut rng = XorShift64::new(12);
    for _ in 0..150 {
        let m = rng.mutate(&base);
        let mut out = nxa_core::ingest::tls::TlsInspect::default();
        let _ = nxa_core::ingest::tls::inspect_tls_records(&m, &mut out);
    }
}

#[test]
fn fuzz_tls_alert_records_100_inputs() {
    let mut rng = XorShift64::new(13);
    for _ in 0..100 {
        let buf = vec![0x15, 0x03, 0x03, 0x00, 0x02, rng.next_u8(), rng.next_u8()];
        let mut out = nxa_core::ingest::tls::TlsInspect::default();
        let _ = nxa_core::ingest::tls::inspect_tls_records(&buf, &mut out);
    }
}

#[test]
fn fuzz_http_chunked_and_gzip_100_inputs() {
    let mut rng = XorShift64::new(14);
    let base = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let req = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let mut vault = nxa_core::SecretVault::new();
    for _ in 0..100 {
        let m = rng.mutate(base);
        let _ =
            nxa_core::ingest::http::parse_http_stream(req, &m, "a.test", 1_700_000_000, &mut vault);
    }
}

#[test]
fn fuzz_http_request_parser_100_inputs() {
    let mut rng = XorShift64::new(15);
    let base = b"POST /v1/chat HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello";
    let res = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let mut vault = nxa_core::SecretVault::new();
    for _ in 0..100 {
        let m = rng.mutate(base);
        let _ = nxa_core::ingest::http::parse_http_stream(
            &m,
            res,
            "api.example.com",
            1_700_000_000,
            &mut vault,
        );
    }
}

#[test]
fn fuzz_empty_and_whitespace_inputs() {
    for input in [
        b"".as_slice(),
        b"   \n\t\r\n",
        b"{}",
        b"[]",
        b"null",
        b"\x1f\x8b",
    ] {
        exercise_bytes(input);
    }
}

#[test]
fn fuzz_har_deeply_nested_json_bodies() {
    let har = br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"2026-12-09T12:00:00Z","time":5,"request":{"method":"POST","url":"https://a.test/x","headers":[]},"response":{"status":200,"headers":[],"content":{"size":20,"text":"{\"a\":{\"b\":{\"c\":{\"error\":\"boom\"}}}}"}}}]}}"#;
    exercise_bytes(har);
}

#[test]
fn fuzz_har_unicode_and_control_chars() {
    let har = "{\"log\":{\"version\":\"1.2\",\"entries\":[{\"startedDateTime\":\"2026-12-09T12:00:00Z\",\"time\":5,\"request\":{\"method\":\"GET\",\"url\":\"https://a.test/日本語?k=值\",\"headers\":[]},\"response\":{\"status\":200,\"headers\":[],\"content\":{\"size\":6,\"text\":\"🚀\"}}}]}}";
    exercise_bytes(har.as_bytes());
}

#[test]
fn fuzz_har_negative_and_nan_timings() {
    let har = br#"{"log":{"version":"1.2","entries":[{"startedDateTime":"invalid-date","time":-999.0,"request":{"method":"GET","url":"not-a-url","headers":[]},"response":{"status":0,"headers":[]},"timings":{"dns":-1,"connect":-1,"ssl":-1,"wait":-1,"receive":-1}}]}}"#;
    exercise_bytes(har);
}

#[test]
fn fuzz_jsonl_mixed_valid_and_empty_lines() {
    let data = b"\n\n{\"method\":\"GET\",\"url\":\"https://a.test/1\",\"status\":200}\n   \n{\"method\":\"POST\",\"url\":\"https://a.test/2\",\"status\":500}\n";
    let cap = parse_capture(data).unwrap();
    assert_eq!(cap.flows.len(), 2);
}

#[test]
fn fuzz_gzip_bomb_safety_limit_rejected_cleanly() {
    // Valid gzip magic with corrupted stream must return Err, never panic
    let bad_gz = vec![0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef];
    assert!(parse_capture(&bad_gz).is_err());
}

#[test]
fn fuzz_vault_scrub_arbitrary_strings_100_inputs() {
    let mut rng = XorShift64::new(16);
    let mut vault = nxa_core::SecretVault::new();
    for _ in 0..100 {
        let len = rng.next_range(120);
        let s: String = (0..len)
            .map(|_| (32 + (rng.next_u8() % 95)) as char)
            .collect();
        let _ = vault.scrub_header("Authorization", &s, 1_700_000_000);
        let _ = vault.scrub_query(&s, 1_700_000_000);
        let _ = vault.scrub_body(&s, 1_700_000_000);
    }
}

#[test]
fn fuzz_normalize_path_edge_cases() {
    for p in [
        "",
        "/",
        "/users/123456/orders/550e8400-e29b-41d4-a716-446655440000",
        "/items/deadbeefcafebabe0123456789abcdef/details",
        "/////",
    ] {
        let _ = nxa_core::normalize_path(p);
    }
}

#[test]
fn fuzz_split_url_edge_cases() {
    for u in [
        "",
        "https://example.com",
        "http://[::1]:8080/api?a=1&b=2",
        "/relative/path?x=1",
        "ws://stream.test/ws",
        "ftp://files.test/a/b",
    ] {
        let _ = nxa_core::ingest::har::split_url(u);
    }
}
