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
fn triage_batch_accounts_for_every_capture_and_keeps_usable_results() {
    let dir = temp_dir("mixed");
    let clean = r#"{"url":"https://local.test/api","status":200}"#;
    let failed =
        r#"{"url":"https://local.test/api","status":503,"res_body":{"code":"UPSTREAM_DOWN"}}"#;
    for (file, data) in [
        ("clean.jsonl", clean),
        ("failed.jsonl", failed),
        ("empty.har", r#"{"log":{"entries":[]}}"#),
        ("unrelated.jsonl", r#"{"event":"log"}"#),
        ("unsupported.zip", "not a capture"),
    ] {
        fs::write(dir.join(file), data).unwrap();
    }
    let output = Command::new(nxa_bin())
        .arg(&dir)
        .args(["--no-src", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let batch: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(batch["scanned"], 5);
    assert_eq!(batch["clean_skipped"], 1);
    assert_eq!(batch["errors"].as_array().unwrap().len(), 3);
    assert_eq!(batch["anomalous_captures"][0]["report"]["failed_flows"], 1);
    let result = Command::new(nxa_bin())
        .current_dir(&dir)
        .args(["failed.jsonl", "--no-src"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(!text.contains("clean"));
    assert!(text.contains("503") && text.contains("UPSTREAM_DOWN"));
    assert!(text.contains("nxa inspect @f1 failed.jsonl"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn triage_single_rejection_and_missing_flow_have_distinct_exit_codes() {
    let dir = temp_dir("rejection");
    fs::write(
        dir.join("sample.jsonl"),
        r#"{"url":"https://local.test/notes","status":422,"res_body":{"message":"tag required"}}"#,
    )
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(nxa_bin())
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap()
    };
    let result = run(&["sample.jsonl", "--no-src"]);
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("422") && text.contains("tag required") && !text.contains("clean"));
    let missing = run(&["inspect", "@f181", "sample.jsonl"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8(missing.stderr)
        .unwrap()
        .contains("nxa query 'flows' sample.jsonl"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn triage_code_candidates_and_errors_never_echo_raw_values() {
    let dir = temp_dir("evidence");
    fs::write(
        dir.join("route.ts"),
        "fetch('/checkout', {apiKey: 'FAKE_SOURCE_MARKER'});\nthrow new Error('TENANT_MISMATCH');",
    )
    .unwrap();
    fs::write(dir.join("noise.ts"), "const checkoutButton = true;").unwrap();
    fs::write(
        dir.join("client.ts"),
        "fetch('/checkout', {apiKey: 'FAKE_SOURCE_MARKER'});",
    )
    .unwrap();
    let record = json!({
        "method":"POST", "url":"https://local.test/checkout?api-key=FAKE_QUERY_MARKER", "status":200,
        "req_headers":{"X-Access-Token":"FAKE_HEADER_MARKER","Referer":"https://local.test/?token=FAKE_REF_MARKER"},
        "req_body":{"code":"FAKE_OAUTH_MARKER","clientSecret":"FAKE_CLIENT_MARKER"},
        "res_headers":{"Location":"/next?code=FAKE_NEXT_MARKER"},
        "res_body":{"success":false,"code":"TENANT_MISMATCH","message":"Bearer FAKE_TEXT_MARKER","cookie":"FAKE_COOKIE_MARKER"}
    });
    fs::write(dir.join("case.jsonl"), record.to_string()).unwrap();
    fs::write(
        dir.join("good.jsonl"),
        r#"{"method":"POST","url":"https://local.test/checkout","status":200}"#,
    )
    .unwrap();
    fs::write(dir.join("bad.har"), r#"{"log":{"entries":[{"request":{"method":"GET","url":"https://local.test/"},"response":{"status":"FAKE_PARSE_MARKER"}}]}}"#).unwrap();
    for args in [
        vec!["case.jsonl", "--src", "."],
        vec!["case.jsonl", "--src", ".", "--json"],
        vec!["inspect", "@f1", "case.jsonl"],
        vec!["curl", "@f1", "case.jsonl"],
        vec!["diff", "good.jsonl", "case.jsonl", "--src", ".", "--json"],
        vec!["sanitize", "case.jsonl", "--out", "clean.har"],
        vec!["bad.har"],
        vec![
            "query",
            "flows | invalid(Bearer FAKE_PIPE_MARKER)",
            "case.jsonl",
        ],
    ] {
        let out = Command::new(nxa_bin())
            .current_dir(&dir)
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            !matches!(args[0], "bad.har" | "query")
        );
        let output = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!output.contains("MARKER"), "raw marker in {}", args[0]);
        if args[0] == "case.jsonl" {
            assert!(output.contains("TENANT_MISMATCH") && output.contains("route.ts"));
            assert!(output.contains("client.ts") && !output.contains("noise.ts"));
            if !args.contains(&"--json") {
                assert!(output.contains("candidate") && output.contains("route.ts:2"));
            }
        }
    }
    assert!(!fs::read_to_string(dir.join("clean.har"))
        .unwrap()
        .contains("MARKER"));
    let response = nxa_mcp::handle_request(
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"critique", "arguments":{"path":dir.join("case.jsonl"), "src_dir":dir}
        }}),
    )
    .unwrap()
    .to_string();
    assert!(response.contains("TENANT_MISMATCH") && !response.contains("MARKER"));
    fs::remove_dir_all(dir).unwrap();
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
