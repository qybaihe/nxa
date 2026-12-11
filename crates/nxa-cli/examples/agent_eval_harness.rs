use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;

fn main() {
    let out_dir = env::args()
        .nth(1)
        .unwrap_or_else(|| "/tmp/nxa-evals".to_string());
    let root = Path::new(&out_dir);
    let _ = fs::remove_dir_all(root);
    fs::create_dir_all(root).expect("create eval root");

    build_challenge_1(root);
    build_challenge_2(root);
    build_challenge_3(root);
    build_challenge_4(root);
    build_challenge_5(root);
    build_challenge_6(root);

    println!("Generated 6 eval challenges in {}", root.display());
}

fn noise_har_entry(i: usize, base_sec: u32, secret: &str) -> serde_json::Value {
    let sec = base_sec + (i as u32 / 10);
    let ms = (i % 10) * 97;
    let pad = "x".repeat(3200);
    serde_json::json!({
        "startedDateTime": format!("2026-12-10T10:{:02}:{:02}.{:03}Z", (sec / 60) % 60, sec % 60, ms),
        "time": 18.0 + (i % 25) as f64,
        "request": {
            "method": "GET",
            "url": format!("https://cdn.app.internal/assets/chunk-{i}.json?v=12"),
            "httpVersion": "HTTP/2",
            "headers": [
                {"name": "Host", "value": "cdn.app.internal"},
                {"name": "Authorization", "value": format!("Bearer {secret}")},
                {"name": "Accept", "value": "application/json"}
            ],
            "bodySize": 0
        },
        "response": {
            "status": 200,
            "statusText": "OK",
            "headers": [
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Cache-Control", "value": "public, max-age=3600"}
            ],
            "content": {
                "size": pad.len() + 24,
                "text": format!("{{\"ok\":true,\"chunk\":{i},\"pad\":\"{pad}\"}}")
            },
            "bodySize": pad.len() + 24
        },
        "timings": {"wait": 14.0, "receive": 4.0}
    })
}

fn make_jwt(sub: &str, exp: i64) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let h = b64.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let p = b64.encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#));
    format!("{h}.{p}.eval_sig_do_not_leak_998877")
}

fn build_challenge_1(root: &Path) {
    let dir = root.join("challenge-1-oauth-race");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("README.md"),
        "# Incident 1: Intermittent 401 on /api/v2/checkout\n\n\
         Users intermittently hit HTTP 401 during checkout. Check `src/checkout.ts` and `oauth-clock-race.har` to identify the exact root cause.\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/checkout.ts"),
        "// Suspects: (1) wrong header name? (2) expired refresh token? (3) unawaited parallel token refresh race?\n\
         export async function submitCheckout(cartId: string, tokenStore: any) {\n\
           if (tokenStore.isNearExpiry()) {\n\
             tokenStore.refreshToken(); // NOTE: missing await?\n\
           }\n\
           return fetch('https://api.shop.internal/api/v2/checkout', {\n\
             method: 'POST',\n\
             headers: { 'Authorization': `Bearer ${tokenStore.current()}`, 'X-Cart-Id': cartId }\n\
           });\n\
         }\n",
    )
    .unwrap();

    let expired_jwt = make_jwt("usr_checkout_1", 1796896000); // expired before 2026-12-10T10:05:00Z (1796897100)
    let fresh_jwt = make_jwt("usr_checkout_1", 1796900700);
    let mut entries: Vec<serde_json::Value> = (0..450)
        .map(|i| noise_har_entry(i, 0, "sk_live_eval_c1_secret_alpha99"))
        .collect();

    // Concurrent refresh + checkout race (18ms apart)
    entries.push(serde_json::json!({
        "startedDateTime": "2026-12-10T10:05:00.100Z",
        "time": 42.0,
        "request": {
            "method": "POST",
            "url": "https://api.shop.internal/oauth/token",
            "httpVersion": "HTTP/2",
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "postData": {"text": "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"rt_eval_c1_secret_beta88\"}"},
            "bodySize": 72
        },
        "response": {
            "status": 200,
            "statusText": "OK",
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"size": 120, "text": format!("{{\"access_token\":\"{fresh_jwt}\",\"expires_in\":3600}}")},
            "bodySize": 120
        },
        "timings": {"wait": 40.0, "receive": 2.0}
    }));
    entries.push(serde_json::json!({
        "startedDateTime": "2026-12-10T10:05:00.118Z",
        "time": 15.0,
        "request": {
            "method": "POST",
            "url": "https://api.shop.internal/api/v2/checkout",
            "httpVersion": "HTTP/2",
            "headers": [
                {"name": "Authorization", "value": format!("Bearer {expired_jwt}")},
                {"name": "X-Cart-Id", "value": "cart_991"}
            ],
            "bodySize": 32
        },
        "response": {
            "status": 401,
            "statusText": "Unauthorized",
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"size": 44, "text": "{\"error\":\"token_expired\",\"code\":\"AUTH_401\"}"},
            "bodySize": 44
        },
        "timings": {"wait": 14.0, "receive": 1.0}
    }));

    let har = serde_json::json!({"log": {"version": "1.2", "entries": entries}});
    fs::write(
        dir.join("oauth-clock-race.har"),
        serde_json::to_vec(&har).unwrap(),
    )
    .unwrap();
}

fn write_zip_single_file(path: &Path, filename: &str, data: &[u8]) {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    let compressed = encoder.finish().unwrap();

    // CRC32 via simple IEEE polynomial
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc = !crc;

    let name_bytes = filename.as_bytes();
    let mut zip = Vec::new();
    // Local file header
    zip.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
    zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&8u16.to_le_bytes()); // method deflate
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip.extend_from_slice(name_bytes);
    zip.extend_from_slice(&compressed);

    let cd_offset = zip.len() as u32;
    // Central directory header
    zip.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
    zip.extend_from_slice(&20u16.to_le_bytes()); // version made by
    zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&8u16.to_le_bytes()); // method deflate
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk
    zip.extend_from_slice(&0u16.to_le_bytes()); // int attr
    zip.extend_from_slice(&0u32.to_le_bytes()); // ext attr
    zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    zip.extend_from_slice(name_bytes);

    let cd_size = (zip.len() as u32) - cd_offset;
    // EOCD
    zip.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());

    fs::write(path, zip).unwrap();
}

fn build_challenge_2(root: &Path) {
    let dir = root.join("challenge-2-playwright-graphql");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("README.md"),
        "# Incident 2: Playwright E2E spinner timeout on checkout\n\n\
         The Playwright E2E test timed out waiting for the confirmation modal. Inspect `src/graphqlClient.ts` and `playwright-checkout-trace.zip` to find the root cause.\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/graphqlClient.ts"),
        "export async function runCheckoutMutation(slug: string, token: string) {\n\
           return fetch('https://app.saas.internal/graphql', {\n\
             method: 'POST',\n\
             headers: {\n\
               'Authorization': `Bearer ${token}`,\n\
               'X-Workspace-Slug': slug.toLowerCase(),\n\
               'Content-Type': 'application/json'\n\
             },\n\
             body: JSON.stringify({ query: 'mutation CompleteOrder { completeOrder { id } }' })\n\
           });\n\
         }\n",
    )
    .unwrap();

    let mut ndjson = String::new();
    for i in 0..420 {
        let snap = noise_har_entry(i, 0, "sk_live_eval_c2_secret_gamma77");
        ndjson.push_str(&format!(
            "{{\"type\":\"resource-snapshot\",\"snapshot\":{}}}\n",
            serde_json::to_string(&snap).unwrap()
        ));
    }
    let gql = serde_json::json!({
        "startedDateTime": "2026-12-10T10:08:12.400Z",
        "time": 34.0,
        "request": {
            "method": "POST",
            "url": "https://app.saas.internal/graphql",
            "httpVersion": "HTTP/2",
            "headers": [
                {"name": "Authorization", "value": "Bearer sk_live_eval_c2_secret_gamma77"},
                {"name": "X-Workspace-Slug", "value": "acme-prod"},
                {"name": "Content-Type", "value": "application/json"}
            ],
            "postData": {"text": "{\"query\":\"mutation CompleteOrder { completeOrder { id } }\"}"},
            "bodySize": 58
        },
        "response": {
            "status": 200,
            "statusText": "OK",
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {
                "size": 118,
                "text": "{\"data\":null,\"errors\":[{\"message\":\"Workspace slug must match canonical uppercase tenant\",\"extensions\":{\"code\":\"TENANT_MISMATCH\"}}]}"
            },
            "bodySize": 118
        },
        "timings": {"wait": 32.0, "receive": 2.0}
    });
    ndjson.push_str(&format!(
        "{{\"type\":\"resource-snapshot\",\"snapshot\":{}}}\n",
        serde_json::to_string(&gql).unwrap()
    ));

    write_zip_single_file(
        &dir.join("playwright-checkout-trace.zip"),
        "trace.network",
        ndjson.as_bytes(),
    );
}

fn build_challenge_3(root: &Path) {
    let dir = root.join("challenge-3-llm-sse");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("README.md"),
        "# Incident 3: AI chat widget cuts off mid-answer\n\n\
         The streaming chat response stops midway with no error shown in the UI. Check `src/chatStream.ts` and `llm-sse-truncation.har`.\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/chatStream.ts"),
        "export async function streamChat(prompt: string, apiKey: string) {\n\
           const res = await fetch('https://llm.ai.internal/v1/chat/completions', {\n\
             method: 'POST',\n\
             headers: { 'Authorization': `Bearer ${apiKey}` }\n\
           });\n\
           // Only parses `event: message` chunks and ignores other SSE event types.\n\
           return res.body;\n\
         }\n",
    )
    .unwrap();

    let mut entries: Vec<serde_json::Value> = (0..420)
        .map(|i| noise_har_entry(i, 0, "sk_live_eval_c3_secret_delta66"))
        .collect();
    entries.push(serde_json::json!({
        "startedDateTime": "2026-12-10T10:12:01.000Z",
        "time": 1820.0,
        "request": {
            "method": "POST",
            "url": "https://llm.ai.internal/v1/chat/completions",
            "httpVersion": "HTTP/2",
            "headers": [
                {"name": "Authorization", "value": "Bearer sk_live_eval_c3_secret_delta66"},
                {"name": "Accept", "value": "text/event-stream"}
            ],
            "bodySize": 64
        },
        "response": {
            "status": 200,
            "statusText": "OK",
            "headers": [{"name": "Content-Type", "value": "text/event-stream"}],
            "content": {
                "size": 180,
                "text": "event: message\ndata: {\"delta\":\"Here is the summary...\"}\n\nevent: error\ndata: {\"type\":\"overloaded_error\",\"retry_after_ms\":1500}\n\n"
            },
            "bodySize": 180
        },
        "timings": {"wait": 120.0, "receive": 1700.0}
    }));

    let har = serde_json::json!({"log": {"version": "1.2", "entries": entries}});
    fs::write(
        dir.join("llm-sse-truncation.har"),
        serde_json::to_vec(&har).unwrap(),
    )
    .unwrap();
}

fn build_challenge_4(root: &Path) {
    let dir = root.join("challenge-4-redirect-strip");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("README.md"),
        "# Incident 4: Webhook sync works on staging but 403s in prod\n\n\
         Compare `good.har.gz` (staging) vs `bad.har.gz` (prod) and `src/webhookSync.ts` to find the exact cause of the 403.\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/webhookSync.ts"),
        "export async function syncWebhook(baseUrl: string, token: string) {\n\
           return fetch(`${baseUrl}/v1/webhooks/sync`, {\n\
             method: 'POST',\n\
             redirect: 'follow',\n\
             headers: { 'Authorization': `Bearer ${token}` }\n\
           });\n\
         }\n",
    )
    .unwrap();

    let mut good_entries: Vec<serde_json::Value> = (0..350)
        .map(|i| noise_har_entry(i, 0, "sk_live_eval_c4_secret_eps55"))
        .collect();
    good_entries.push(serde_json::json!({
        "startedDateTime": "2026-12-10T10:15:00.000Z",
        "time": 28.0,
        "request": {
            "method": "POST",
            "url": "https://api.app.internal/v1/webhooks/sync",
            "httpVersion": "HTTP/2",
            "headers": [{"name": "Authorization", "value": "Bearer sk_live_eval_c4_secret_eps55"}],
            "bodySize": 20
        },
        "response": {
            "status": 200,
            "statusText": "OK",
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"size": 14, "text": "{\"synced\":true}"},
            "bodySize": 14
        },
        "timings": {"wait": 26.0, "receive": 2.0}
    }));

    let mut bad_entries: Vec<serde_json::Value> = (0..350)
        .map(|i| noise_har_entry(i, 0, "sk_live_eval_c4_secret_eps55"))
        .collect();
    bad_entries.push(serde_json::json!({
        "startedDateTime": "2026-12-10T10:15:00.000Z",
        "time": 12.0,
        "request": {
            "method": "POST",
            "url": "https://api.app.internal/v1/webhooks/sync",
            "httpVersion": "HTTP/2",
            "headers": [{"name": "Authorization", "value": "Bearer sk_live_eval_c4_secret_eps55"}],
            "bodySize": 20
        },
        "response": {
            "status": 307,
            "statusText": "Temporary Redirect",
            "headers": [{"name": "Location", "value": "https://region-eu.app.internal/v1/webhooks/sync"}],
            "content": {"size": 0, "text": ""},
            "bodySize": 0
        },
        "timings": {"wait": 11.0, "receive": 1.0}
    }));
    bad_entries.push(serde_json::json!({
        "startedDateTime": "2026-12-10T10:15:00.025Z",
        "time": 18.0,
        "request": {
            "method": "POST",
            "url": "https://region-eu.app.internal/v1/webhooks/sync",
            "httpVersion": "HTTP/2",
            "headers": [{"name": "Host", "value": "region-eu.app.internal"}],
            "bodySize": 20
        },
        "response": {
            "status": 403,
            "statusText": "Forbidden",
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"size": 36, "text": "{\"error\":\"missing_authorization\"}"},
            "bodySize": 36
        },
        "timings": {"wait": 17.0, "receive": 1.0}
    }));

    let write_gz = |p: &Path, entries: Vec<serde_json::Value>| {
        let har = serde_json::json!({"log": {"version": "1.2", "entries": entries}});
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&serde_json::to_vec(&har).unwrap()).unwrap();
        fs::write(p, gz.finish().unwrap()).unwrap();
    };
    write_gz(&dir.join("good.har.gz"), good_entries);
    write_gz(&dir.join("bad.har.gz"), bad_entries);
}

fn build_challenge_5(root: &Path) {
    let dir = root.join("challenge-5-mtls-pcapng");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("README.md"),
        "# Incident 5: Payment microservice TLS call fails after delay\n\n\
         Calls to `vault-internal.corp.local` stall and fail with a transport error. Inspect `src/paymentClient.rs` and `microservice-mtls.pcapng`.\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/paymentClient.rs"),
        "// Connects to https://vault-internal.corp.local:443/charge\n\
         // Suspects: firewall blocking port 443, expired cert, or untrusted internal CA?\n",
    )
    .unwrap();

    // Build a minimal valid PCAPNG with a TLS ClientHello (SNI vault-internal.corp.local) + TLS Alert unknown_ca (48)
    let mut pcapng = Vec::new();
    // Section Header Block (SHB)
    let shb_len: u32 = 28;
    pcapng.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
    pcapng.extend_from_slice(&shb_len.to_le_bytes());
    pcapng.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
    pcapng.extend_from_slice(&1u16.to_le_bytes());
    pcapng.extend_from_slice(&0u16.to_le_bytes());
    pcapng.extend_from_slice(&(-1i64).to_le_bytes());
    pcapng.extend_from_slice(&shb_len.to_le_bytes());

    // Interface Description Block (IDB) - Ethernet (linktype 1)
    let idb_len: u32 = 20;
    pcapng.extend_from_slice(&1u32.to_le_bytes());
    pcapng.extend_from_slice(&idb_len.to_le_bytes());
    pcapng.extend_from_slice(&1u16.to_le_bytes()); // Ethernet
    pcapng.extend_from_slice(&0u16.to_le_bytes());
    pcapng.extend_from_slice(&65535u32.to_le_bytes());
    pcapng.extend_from_slice(&idb_len.to_le_bytes());

    let push_epb = |buf: &mut Vec<u8>, ts_us: u64, pkt: &[u8]| {
        let padded_len = (pkt.len() + 3) & !3;
        let block_len = (32 + padded_len) as u32;
        buf.extend_from_slice(&6u32.to_le_bytes()); // EPB
        buf.extend_from_slice(&block_len.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // interface_id
        buf.extend_from_slice(&((ts_us >> 32) as u32).to_le_bytes());
        buf.extend_from_slice(&(ts_us as u32).to_le_bytes());
        buf.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        buf.extend_from_slice(pkt);
        for _ in 0..(padded_len - pkt.len()) {
            buf.push(0);
        }
        buf.extend_from_slice(&block_len.to_le_bytes());
    };

    let build_eth_ipv4_tcp = |src: [u8; 4],
                              dst: [u8; 4],
                              sp: u16,
                              dp: u16,
                              seq: u32,
                              flags: u8,
                              payload: &[u8]|
     -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&[0xaa; 6]); // dst mac
        p.extend_from_slice(&[0xbb; 6]); // src mac
        p.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
        let ip_len = (20 + 20 + payload.len()) as u16;
        p.extend_from_slice(&[0x45, 0x00]);
        p.extend_from_slice(&ip_len.to_be_bytes());
        p.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0, 0]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sp.to_be_bytes());
        p.extend_from_slice(&dp.to_be_bytes());
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&[0x50, flags, 0xfa, 0xf0, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        p
    };

    // Build TLS ClientHello with SNI "vault-internal.corp.local"
    let sni = b"vault-internal.corp.local";
    let mut ext_sni = Vec::new();
    ext_sni.extend_from_slice(&0u16.to_be_bytes()); // server_name ext
    ext_sni.extend_from_slice(&((sni.len() + 5) as u16).to_be_bytes());
    ext_sni.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
    ext_sni.push(0); // host_name
    ext_sni.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext_sni.extend_from_slice(sni);

    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    ch_body.extend_from_slice(&[0x11; 32]); // random
    ch_body.push(0); // session_id len
    ch_body.extend_from_slice(&2u16.to_be_bytes());
    ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    ch_body.push(1);
    ch_body.push(0); // compression
    ch_body.extend_from_slice(&(ext_sni.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&ext_sni);

    let mut tls_ch = vec![0x16, 0x03, 0x01];
    let hs_len = ch_body.len() + 4;
    tls_ch.extend_from_slice(&(hs_len as u16).to_be_bytes());
    tls_ch.push(0x01); // ClientHello
    tls_ch.push(((ch_body.len() >> 16) & 0xff) as u8);
    tls_ch.push(((ch_body.len() >> 8) & 0xff) as u8);
    tls_ch.push((ch_body.len() & 0xff) as u8);
    tls_ch.extend_from_slice(&ch_body);

    // TLS Alert fatal unknown_ca (48)
    let tls_alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 48u8];

    let c_ip = [10, 0, 1, 20];
    let s_ip = [10, 0, 2, 44];
    push_epb(
        &mut pcapng,
        1_700_000_000_000_000,
        &build_eth_ipv4_tcp(c_ip, s_ip, 51234, 443, 1, 0x02, &[]),
    );
    push_epb(
        &mut pcapng,
        1_700_000_000_010_000,
        &build_eth_ipv4_tcp(s_ip, c_ip, 443, 51234, 1, 0x12, &[]),
    );
    push_epb(
        &mut pcapng,
        1_700_000_000_020_000,
        &build_eth_ipv4_tcp(c_ip, s_ip, 51234, 443, 2, 0x18, &tls_ch),
    );
    push_epb(
        &mut pcapng,
        1_700_000_000_045_000,
        &build_eth_ipv4_tcp(s_ip, c_ip, 443, 51234, 2, 0x18, &tls_alert),
    );

    fs::write(dir.join("microservice-mtls.pcapng"), pcapng).unwrap();
}

fn build_challenge_6(root: &Path) {
    let dir = root.join("challenge-6-samesite-cookie");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("README.md"),
        "# Incident 6: Embedded iframe login succeeds but /api/cart returns 401\n\n\
         Users log in inside the partner iframe (`POST /session -> 200`), but `POST /api/cart` immediately fails with 401. Check `src/session.ts` and `cookie-samesite-drop.har`.\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/session.ts"),
        "export function setSessionCookie(res: any, sid: string) {\n\
           res.setHeader('Set-Cookie', `sid=${sid}; Path=/; HttpOnly; SameSite=Strict`);\n\
         }\n",
    )
    .unwrap();

    let mut entries: Vec<serde_json::Value> = (0..420)
        .map(|i| noise_har_entry(i, 0, "sk_live_eval_c6_secret_zeta44"))
        .collect();
    entries.push(serde_json::json!({
        "startedDateTime": "2026-12-10T10:20:00.000Z",
        "time": 24.0,
        "request": {
            "method": "POST",
            "url": "https://auth.partner.internal/session",
            "httpVersion": "HTTP/2",
            "headers": [{"name": "Origin", "value": "https://embed.merchant.test"}],
            "bodySize": 32
        },
        "response": {
            "status": 200,
            "statusText": "OK",
            "headers": [
                {"name": "Set-Cookie", "value": "sid=eval_secret_cookie_666; Path=/; HttpOnly; SameSite=Strict"}
            ],
            "content": {"size": 15, "text": "{\"loggedIn\":true}"},
            "bodySize": 15
        },
        "timings": {"wait": 22.0, "receive": 2.0}
    }));
    entries.push(serde_json::json!({
        "startedDateTime": "2026-12-10T10:20:00.350Z",
        "time": 16.0,
        "request": {
            "method": "POST",
            "url": "https://auth.partner.internal/api/cart",
            "httpVersion": "HTTP/2",
            "headers": [{"name": "Origin", "value": "https://embed.merchant.test"}],
            "bodySize": 24
        },
        "response": {
            "status": 401,
            "statusText": "Unauthorized",
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"size": 28, "text": "{\"error\":\"missing_session\"}"},
            "bodySize": 28
        },
        "timings": {"wait": 15.0, "receive": 1.0}
    }));

    let har = serde_json::json!({"log": {"version": "1.2", "entries": entries}});
    fs::write(
        dir.join("cookie-samesite-drop.har"),
        serde_json::to_vec(&har).unwrap(),
    )
    .unwrap();
}
