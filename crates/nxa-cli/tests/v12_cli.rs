use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

fn nxa_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nxa")
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nxa_cli_v12_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn directory_batch_triage_skips_clean_and_pinpoints_code() {
    let dir = temp_dir("batch");
    fs::write(dir.join("package.json"), r#"{"name":"batch-demo"}"#).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/upload.ts"),
        "export const hdrs = { 'Content-Type': 'multipart/form-data' }; // /api/upload\n",
    )
    .unwrap();

    let tr = dir.join("test-results");
    fs::create_dir_all(tr.join("test-clean-1")).unwrap();
    fs::create_dir_all(tr.join("test-clean-2")).unwrap();
    fs::create_dir_all(tr.join("test-broken")).unwrap();

    let clean_har = serde_json::to_vec(&json!({
        "log": {
            "version": "1.2",
            "entries": [{
                "startedDateTime": "2026-12-13T10:00:00.000Z",
                "time": 12.0,
                "request": { "method": "GET", "url": "https://app.test/health", "httpVersion": "HTTP/1.1", "headers": [], "bodySize": 0 },
                "response": { "status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [], "content": { "size": 2, "text": "ok" }, "bodySize": 2 },
                "timings": { "wait": 10 }
            }]
        }
    }))
    .unwrap();
    fs::write(tr.join("test-clean-1/trace.har"), &clean_har).unwrap();
    fs::write(tr.join("test-clean-2/trace.har"), &clean_har).unwrap();

    let broken_har = serde_json::to_vec(&json!({
        "log": {
            "version": "1.2",
            "entries": [{
                "startedDateTime": "2026-12-13T10:00:00.000Z",
                "time": 20.0,
                "request": {
                    "method": "POST",
                    "url": "https://app.test/api/upload",
                    "httpVersion": "HTTP/1.1",
                    "headers": [{ "name": "Content-Type", "value": "multipart/form-data" }],
                    "bodySize": 10
                },
                "response": {
                    "status": 400,
                    "statusText": "Bad Request",
                    "httpVersion": "HTTP/1.1",
                    "headers": [],
                    "content": { "size": 25, "text": "{\"error\":\"no boundary\"}" },
                    "bodySize": 25
                },
                "timings": { "wait": 15 }
            }]
        }
    }))
    .unwrap();
    fs::write(tr.join("test-broken/trace.har"), &broken_har).unwrap();

    let out = Command::new(nxa_bin()).arg(&tr).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("✓ 2 clean captures skipped"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("test-broken/trace.har"), "stdout: {stdout}");
    assert!(
        stdout.contains("CONTENT_TYPE_BODY_MISMATCH"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("src/upload.ts:1"), "stdout: {stdout}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tap_reverse_proxy_captures_and_auto_critiques_on_failure() {
    let dir = temp_dir("tap");
    fs::write(dir.join("package.json"), r#"{"name":"tap-demo"}"#).unwrap();
    fs::create_dir_all(dir.join("client")).unwrap();
    fs::write(
        dir.join("client/invoice.js"),
        "fetch(`${BASE_URL}/v2/invoices`, { body: JSON.stringify({ customerId: '1' }) });\n",
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = r#"{"detail":[{"loc":["body","customer_id"],"msg":"Field required"}]}"#;
            let resp = format!(
                "HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let out_har = dir.join("tap.har");
    let out = Command::new(nxa_bin())
        .current_dir(&dir)
        .args([
            "tap",
            "--upstream",
            &format!("http://{addr}"),
            "--out",
            out_har.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            r#"curl -s -X POST "$BASE_URL/v2/invoices" -H "Authorization: Bearer sk_synth_tap_secret_1234567890" -H "Content-Type: application/json" -d '{"customerId":"c1"}' >/dev/null; exit 1"#,
        ])
        .output()
        .unwrap();

    let _ = server.join();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("SCHEMA_VALIDATION_REJECT"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("customerId"), "stderr: {stderr}");
    assert!(stderr.contains("customer_id"), "stderr: {stderr}");
    assert!(stderr.contains("client/invoice.js:1"), "stderr: {stderr}");
    assert!(
        !stderr.contains("sk_synth_tap_secret_1234567890"),
        "secret leaked!"
    );

    let saved = fs::read_to_string(&out_har).unwrap();
    assert!(
        !saved.contains("sk_synth_tap_secret_1234567890"),
        "secret leaked in saved HAR!"
    );

    let _ = fs::remove_dir_all(&dir);
}
