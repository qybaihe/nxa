//! Lightweight std::net local HTTP/1.1 + HTTPS CONNECT tunnel capture proxy.

use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn run_capture_proxy(out_har: &str, cmd: &[String]) -> io::Result<i32> {
    if cmd.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "capture requires a command after `--`",
        ));
    }

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let proxy_url = format!("http://{addr}");

    let entries: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));

    let stop_bg = Arc::clone(&stop);
    let entries_bg = Arc::clone(&entries);
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let entries_c = Arc::clone(&entries_bg);
                    thread::spawn(move || {
                        let _ = handle_client(stream, entries_c);
                    });
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let status = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("NODE_USE_ENV_PROXY", "1")
        .status()?;

    // Give in-flight proxy threads a brief moment to flush
    thread::sleep(Duration::from_millis(50));
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    let collected = entries.lock().map(|g| g.clone()).unwrap_or_default();
    let har = json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "nxa-capture", "version": env!("CARGO_PKG_VERSION") },
            "entries": collected
        }
    });
    fs::write(out_har, serde_json::to_string_pretty(&har)?)?;

    Ok(status.code().unwrap_or(1))
}

/// Start an ephemeral local HTTP/1.1 reverse-proxy tap forwarding to `upstream`
/// (e.g. `http://127.0.0.1:8080`), inject `env_vars` (default `API_BASE_URL` + `BASE_URL`)
/// into `cmd`, and return `(exit_code, raw_har_bytes)`.
pub fn run_tap_proxy(
    upstream: &str,
    env_vars: &[String],
    cmd: &[String],
) -> io::Result<(i32, Vec<u8>)> {
    if cmd.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tap requires a command after `--`",
        ));
    }

    let (upstream_host_port, upstream_scheme) = parse_upstream_target(upstream);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let tap_url = format!("http://{addr}");

    let entries: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));

    let stop_bg = Arc::clone(&stop);
    let entries_bg = Arc::clone(&entries);
    let up_hp = upstream_host_port.clone();
    let up_scheme = upstream_scheme.clone();
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let entries_c = Arc::clone(&entries_bg);
                    let hp = up_hp.clone();
                    let sch = up_scheme.clone();
                    thread::spawn(move || {
                        let _ = handle_tap_client(stream, &hp, &sch, entries_c);
                    });
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]);
    if env_vars.is_empty() {
        command
            .env("API_BASE_URL", &tap_url)
            .env("BASE_URL", &tap_url);
    } else {
        for var in env_vars {
            command.env(var, &tap_url);
        }
    }
    let status = command.status()?;

    thread::sleep(Duration::from_millis(50));
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    let collected = entries.lock().map(|g| g.clone()).unwrap_or_default();
    let har = json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "nxa-tap", "version": env!("CARGO_PKG_VERSION") },
            "entries": collected
        }
    });
    let har_bytes = serde_json::to_vec_pretty(&har)?;
    Ok((status.code().unwrap_or(1), har_bytes))
}

fn parse_upstream_target(upstream: &str) -> (String, String) {
    let trimmed = upstream.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let host_port = rest.split('/').next().unwrap_or(rest);
        let hp = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        (hp, "http".to_string())
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        let host_port = rest.split('/').next().unwrap_or(rest);
        let hp = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:443")
        };
        (hp, "https".to_string())
    } else {
        let hp = if trimmed.contains(':') {
            trimmed.to_string()
        } else {
            format!("{trimmed}:80")
        };
        (hp, "http".to_string())
    }
}

fn handle_tap_client(
    mut client: TcpStream,
    upstream_host_port: &str,
    upstream_scheme: &str,
    entries: Arc<Mutex<Vec<Value>>>,
) -> io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(15)))?;
    let start = Instant::now();
    let started_iso = now_iso8601();

    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();
    let http_ver = parts[2].to_string();

    let mut req_headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;
    let mut is_chunked = false;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.trim().split_once(':') {
            let k = k.trim().to_string();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            req_headers.push((k, v));
        }
    }

    let mut req_body = Vec::new();
    if is_chunked {
        req_body = read_chunked_body(&mut reader)?;
    } else if content_length > 0 {
        req_body.resize(content_length, 0);
        reader.read_exact(&mut req_body)?;
    }

    let connect_start = Instant::now();
    let mut upstream = TcpStream::connect(upstream_host_port)?;
    let connect_ms = connect_start.elapsed().as_secs_f64() * 1000.0;
    upstream.set_read_timeout(Some(Duration::from_secs(15)))?;

    let mut out_req = format!("{method} {path} {http_ver}\r\n");
    for (k, v) in &req_headers {
        if k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("host")
        {
            continue;
        }
        out_req.push_str(&format!("{k}: {v}\r\n"));
    }
    out_req.push_str(&format!("Host: {upstream_host_port}\r\n"));
    if !req_body.is_empty() {
        out_req.push_str(&format!("Content-Length: {}\r\n", req_body.len()));
    }
    out_req.push_str("Connection: close\r\n\r\n");
    upstream.write_all(out_req.as_bytes())?;
    if !req_body.is_empty() {
        upstream.write_all(&req_body)?;
    }
    upstream.flush()?;

    let mut res_buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match upstream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                res_buf.extend_from_slice(&tmp[..n]);
                let _ = client.write_all(&tmp[..n]);
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    let _ = client.flush();

    let total_ms = start.elapsed().as_secs_f64() * 1000.0;
    let (status, status_text, res_headers, raw_res_body) = parse_raw_response(&res_buf);
    let res_body = raw_res_body.map(|b| {
        let is_res_chunked = res_headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        if is_res_chunked {
            decode_chunked_str(&b)
        } else {
            b
        }
    });

    let full_url = format!("{upstream_scheme}://{upstream_host_port}{path}");
    let req_body_str = if req_body.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&req_body).to_string())
    };
    record_entry_with_body(
        &entries,
        &started_iso,
        total_ms,
        connect_ms,
        &method,
        &full_url,
        &http_ver,
        &req_headers,
        req_body_str,
        status,
        &status_text,
        &res_headers,
        res_body,
    );
    Ok(())
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line)? == 0 {
            break;
        }
        let hex = size_line.trim().split(';').next().unwrap_or("0");
        let size = usize::from_str_radix(hex, 16).unwrap_or(0);
        if size == 0 {
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer);
            break;
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk)?;
        out.extend_from_slice(&chunk);
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
    }
    Ok(out)
}

fn decode_chunked_str(s: &str) -> String {
    let mut cursor = io::Cursor::new(s.as_bytes());
    match read_chunked_body(&mut cursor) {
        Ok(bytes) if !bytes.is_empty() => String::from_utf8_lossy(&bytes).to_string(),
        _ => s.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_entry_with_body(
    entries: &Arc<Mutex<Vec<Value>>>,
    started_iso: &str,
    total_ms: f64,
    connect_ms: f64,
    method: &str,
    url: &str,
    http_ver: &str,
    req_headers: &[(String, String)],
    req_body: Option<String>,
    status: u16,
    status_text: &str,
    res_headers: &[(String, String)],
    res_body: Option<String>,
) {
    let req_h: Vec<Value> = req_headers
        .iter()
        .map(|(k, v)| json!({ "name": k, "value": v }))
        .collect();
    let res_h: Vec<Value> = res_headers
        .iter()
        .map(|(k, v)| json!({ "name": k, "value": v }))
        .collect();
    let req_size = req_body.as_ref().map(|s| s.len()).unwrap_or(0);
    let body_size = res_body.as_ref().map(|s| s.len()).unwrap_or(0);
    let mut req_obj = json!({
        "method": method,
        "url": url,
        "httpVersion": http_ver,
        "headers": req_h,
        "bodySize": req_size
    });
    if let Some(ref rb) = req_body {
        req_obj["postData"] = json!({ "text": rb });
    }
    let entry = json!({
        "startedDateTime": started_iso,
        "time": total_ms,
        "request": req_obj,
        "response": {
            "status": status,
            "statusText": status_text,
            "httpVersion": http_ver,
            "headers": res_h,
            "content": { "size": body_size, "text": res_body },
            "bodySize": body_size
        },
        "timings": {
            "blocked": 0,
            "dns": 0,
            "connect": connect_ms,
            "ssl": 0,
            "send": 0,
            "wait": (total_ms - connect_ms).max(0.0),
            "receive": 0
        }
    });
    if let Ok(mut g) = entries.lock() {
        g.push(entry);
    }
}

fn handle_client(mut client: TcpStream, entries: Arc<Mutex<Vec<Value>>>) -> io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(15)))?;
    let start = Instant::now();
    let started_iso = now_iso8601();

    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let http_ver = parts[2].to_string();

    let mut req_headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.trim().split_once(':') {
            let k = k.trim().to_string();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            }
            req_headers.push((k, v));
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let connect_start = Instant::now();
        match TcpStream::connect(&target) {
            Ok(mut upstream) => {
                let connect_ms = connect_start.elapsed().as_secs_f64() * 1000.0;
                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
                client.flush()?;

                let mut c_read = client.try_clone()?;
                let mut u_write = upstream.try_clone()?;
                let t1 = thread::spawn(move || {
                    let _ = io::copy(&mut c_read, &mut u_write);
                });
                let _ = io::copy(&mut upstream, &mut client);
                let _ = t1.join();

                let total_ms = start.elapsed().as_secs_f64() * 1000.0;
                record_entry(
                    &entries,
                    &started_iso,
                    total_ms,
                    connect_ms,
                    &method,
                    &format!("https://{target}/"),
                    &http_ver,
                    &req_headers,
                    200,
                    "Connection Established",
                    &[],
                    None,
                );
            }
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                let total_ms = start.elapsed().as_secs_f64() * 1000.0;
                record_entry(
                    &entries,
                    &started_iso,
                    total_ms,
                    total_ms,
                    &method,
                    &format!("https://{target}/"),
                    &http_ver,
                    &req_headers,
                    502,
                    "Bad Gateway",
                    &[],
                    None,
                );
            }
        }
        return Ok(());
    }

    // Cleartext HTTP/1.1 proxy
    let mut req_body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut req_body)?;
    }

    let (host_port, path) = parse_http_target(&target, &req_headers);
    let connect_start = Instant::now();
    let mut upstream = match TcpStream::connect(&host_port) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            let total_ms = start.elapsed().as_secs_f64() * 1000.0;
            record_entry(
                &entries,
                &started_iso,
                total_ms,
                total_ms,
                &method,
                &target,
                &http_ver,
                &req_headers,
                502,
                "Bad Gateway",
                &[],
                None,
            );
            return Ok(());
        }
    };
    let connect_ms = connect_start.elapsed().as_secs_f64() * 1000.0;
    upstream.set_read_timeout(Some(Duration::from_secs(15)))?;

    let mut out_req = format!("{method} {path} {http_ver}\r\n");
    for (k, v) in &req_headers {
        if k.eq_ignore_ascii_case("proxy-connection") {
            continue;
        }
        out_req.push_str(&format!("{k}: {v}\r\n"));
    }
    out_req.push_str("Connection: close\r\n\r\n");
    upstream.write_all(out_req.as_bytes())?;
    if !req_body.is_empty() {
        upstream.write_all(&req_body)?;
    }
    upstream.flush()?;

    let mut raw_resp = Vec::new();
    let _ = upstream.read_to_end(&mut raw_resp);
    let _ = client.write_all(&raw_resp);
    let _ = client.flush();

    let total_ms = start.elapsed().as_secs_f64() * 1000.0;
    let (status, status_text, res_headers, res_body) = parse_raw_response(&raw_resp);
    record_entry(
        &entries,
        &started_iso,
        total_ms,
        connect_ms,
        &method,
        &target,
        &http_ver,
        &req_headers,
        status,
        &status_text,
        &res_headers,
        res_body,
    );
    Ok(())
}

fn parse_http_target(target: &str, headers: &[(String, String)]) -> (String, String) {
    if let Some(rest) = target.strip_prefix("http://") {
        let (hp, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let host_port = if hp.contains(':') {
            hp.to_string()
        } else {
            format!("{hp}:80")
        };
        return (host_port, path.to_string());
    }
    let host = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("127.0.0.1");
    let host_port = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:80")
    };
    (host_port, target.to_string())
}

fn parse_raw_response(buf: &[u8]) -> (u16, String, Vec<(String, String)>, Option<String>) {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut res = httparse::Response::new(&mut headers);
    match res.parse(buf) {
        Ok(httparse::Status::Complete(body_off)) => {
            let status = res.code.unwrap_or(0);
            let reason = res.reason.unwrap_or("").to_string();
            let hdrs = res
                .headers
                .iter()
                .map(|h| {
                    (
                        h.name.to_string(),
                        String::from_utf8_lossy(h.value).trim().to_string(),
                    )
                })
                .collect();
            let body = if body_off < buf.len() {
                Some(String::from_utf8_lossy(&buf[body_off..]).to_string())
            } else {
                None
            };
            (status, reason, hdrs, body)
        }
        _ => (0, "PARSE_ERR".to_string(), Vec::new(), None),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_entry(
    entries: &Arc<Mutex<Vec<Value>>>,
    started_iso: &str,
    total_ms: f64,
    connect_ms: f64,
    method: &str,
    url: &str,
    http_ver: &str,
    req_headers: &[(String, String)],
    status: u16,
    status_text: &str,
    res_headers: &[(String, String)],
    res_body: Option<String>,
) {
    let req_h: Vec<Value> = req_headers
        .iter()
        .map(|(k, v)| json!({ "name": k, "value": v }))
        .collect();
    let res_h: Vec<Value> = res_headers
        .iter()
        .map(|(k, v)| json!({ "name": k, "value": v }))
        .collect();
    let body_size = res_body.as_ref().map(|s| s.len()).unwrap_or(0);
    let entry = json!({
        "startedDateTime": started_iso,
        "time": total_ms,
        "request": {
            "method": method,
            "url": url,
            "httpVersion": http_ver,
            "headers": req_h,
            "bodySize": 0
        },
        "response": {
            "status": status,
            "statusText": status_text,
            "httpVersion": http_ver,
            "headers": res_h,
            "content": { "size": body_size, "text": res_body },
            "bodySize": body_size
        },
        "timings": {
            "blocked": 0,
            "dns": 0,
            "connect": connect_ms,
            "ssl": 0,
            "send": 0,
            "wait": (total_ms - connect_ms).max(0.0),
            "receive": 0
        }
    });
    if let Ok(mut g) = entries.lock() {
        g.push(entry);
    }
}

fn now_iso8601() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let ms = dur.subsec_millis();
    let (y, m, d) = civil_from_days(secs.div_euclid(86400));
    let rem = secs.rem_euclid(86400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{ms:03}Z")
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}
