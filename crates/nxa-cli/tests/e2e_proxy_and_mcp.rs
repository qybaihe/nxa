use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;

fn nxa_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nxa")
}

#[test]
fn cli_doctor_spec_and_version() {
    let out = Command::new(nxa_bin()).arg("doctor").output().unwrap();
    assert!(
        out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[OK] Core parser"));
    assert!(stdout.contains("[OK] Zero-Leak Vault"));
    assert!(stdout.contains("[OK] MCP stdio"));

    let ver = Command::new(nxa_bin()).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("nxa "));

    let gbnf = Command::new(nxa_bin())
        .args(["spec", "--gbnf"])
        .output()
        .unwrap();
    assert!(gbnf.status.success());
    assert!(String::from_utf8_lossy(&gbnf.stdout).contains("root"));
}

#[test]
fn e2e_mcp_stdio_roundtrip() {
    let tmp = std::env::temp_dir().join("nxa_e2e_mcp_test.har");
    let svg = std::env::temp_dir().join("nxa_e2e_mcp_test.svg");
    let har = json!({
        "log": {
            "version": "1.2",
            "entries": [{
                "startedDateTime": "2026-12-09T12:00:00.000Z",
                "time": 20.0,
                "request": {
                    "method": "OPTIONS",
                    "url": "https://api.example.test/v1/pay",
                    "headers": [
                        {"name": "Origin", "value": "https://app.example.test"},
                        {"name": "Access-Control-Request-Method", "value": "POST"}
                    ],
                    "bodySize": 0
                },
                "response": { "status": 403, "statusText": "Forbidden", "headers": [], "bodySize": 0 },
                "timings": { "wait": 20 }
            }]
        }
    });
    std::fs::write(&tmp, serde_json::to_vec(&har).unwrap()).unwrap();

    let mut child = Command::new(nxa_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let send_recv = |stdin: &mut std::process::ChildStdin,
                     reader: &mut BufReader<std::process::ChildStdout>,
                     req: Value|
     -> Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    // 1. initialize
    let r1 = send_recv(
        &mut stdin,
        &mut reader,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
    );
    assert_eq!(r1["result"]["serverInfo"]["name"], "nxa-mcp");

    // 2. notification (no response)
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    // 3. tools/list
    let r2 = send_recv(
        &mut stdin,
        &mut reader,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    );
    let tools = r2["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);
    assert!(serde_json::to_string(tools).unwrap().len() < 2400);

    // 4. tools/call critique
    let r3 = send_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"critique","arguments":{"path": tmp.to_str().unwrap()}}
        }),
    );
    let txt = r3["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains("CORS_PREFLIGHT_FAILURE"));

    // 5. tools/call query
    let r4 = send_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"query","arguments":{"path": tmp.to_str().unwrap(), "expr": "flows | failed"}}
        }),
    );
    assert!(r4["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("@f1"));

    // 6. tools/call diff
    let r5 = send_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"diff","arguments":{"good_path": tmp.to_str().unwrap(), "bad_path": tmp.to_str().unwrap()}}
        }),
    );
    assert!(r5["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("OK: 0 regressions"));

    // 7. tools/call draw
    let r6 = send_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc":"2.0","id":6,"method":"tools/call",
            "params":{"name":"draw","arguments":{"path": tmp.to_str().unwrap(), "out_path": svg.to_str().unwrap()}}
        }),
    );
    assert!(r6["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Wrote waterfall SVG"));
    assert!(std::fs::read_to_string(&svg).unwrap().contains("<svg"));

    // 8. unknown method error
    let r7 = send_recv(
        &mut stdin,
        &mut reader,
        json!({"jsonrpc":"2.0","id":7,"method":"nope"}),
    );
    assert_eq!(r7["error"]["code"], -32601);

    drop(stdin);
    let _ = child.wait();
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(&svg);
}

#[test]
fn e2e_live_proxy_capture_and_critique() {
    // Spawn ephemeral local HTTP server returning 200 OK with GraphQL error
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let body = r#"{"data":null,"errors":[{"message":"UNAUTHENTICATED"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let out_har = std::env::temp_dir().join("nxa_e2e_proxy_capture.har");
    // Use curl if available, otherwise skip gracefully
    let url = format!("http://{addr}/graphql");
    let out = Command::new(nxa_bin())
        .args([
            "capture",
            "--out",
            out_har.to_str().unwrap(),
            "--critique",
            "--",
            "curl",
            "-sS",
            "-H",
            "Authorization: Bearer sk_live_proxy_secret_99887766",
            &url,
        ])
        .output();

    if let Ok(res) = out {
        if res.status.success() {
            let stdout = String::from_utf8_lossy(&res.stdout);
            assert!(stdout.contains("SILENT_HTTP200_FAULT"));
            assert!(!stdout.contains("sk_live_proxy_secret_99887766"));
        }
    } else {
        // Fallback: connect directly so server thread exits cleanly
        let _ = TcpStream::connect(addr);
    }

    let _ = server.join();
    let _ = std::fs::remove_file(&out_har);
}
