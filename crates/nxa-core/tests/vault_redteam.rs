use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nxa_core::{
    critique, diff_captures, format_critique, format_diff, parse_capture, parse_capture_with_vault,
    render_waterfall_svg, CritiqueFocus, SecretVault,
};
use serde_json::json;

fn jwt(sub: &str, exp: Option<i64>, nbf: Option<i64>) -> String {
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let mut obj = serde_json::Map::new();
    obj.insert("sub".into(), json!(sub));
    if let Some(e) = exp {
        obj.insert("exp".into(), json!(e));
    }
    if let Some(n) = nbf {
        obj.insert("nbf".into(), json!(n));
    }
    let p = URL_SAFE_NO_PAD.encode(serde_json::Value::Object(obj).to_string());
    format!("{h}.{p}.redteamSig999999")
}

#[test]
fn redteam_vault_scrubs_25_plus_secret_formats_with_zero_leaks() {
    let now = 1_796_817_600_i64;
    let jwt_valid = jwt("alice", Some(now + 3600), None);
    let jwt_expired = jwt("alice", Some(now - 90), None);
    let jwt_nbf = jwt("bob", None, Some(now + 600));
    let jwt_malformed = "eyJhbGciOiJIUzI1NiJ9.eyJub3RfanNvbg.badSig123456";
    let bearer_raw = "opaque_bearer_secret_99887766554433";
    let basic_raw = "dXNlcjpzdXBlcl9zZWNyZXRfcGFzc3dvcmQ=";
    let digest_raw =
        r#"username="Mufasa", realm="test", response="6629fae49393a05397450978507c4ef1""#;
    let api_key_raw = "sk-live-99887766554433221100aabbccdd";
    let ghp_raw = "ghp_1234567890abcdefABCDEF1234567890";
    let akia_raw = "AKIAIOSFODNN7EXAMPLE99";
    let client_secret_raw = "cs_super_secret_oauth_0011223344";
    let password_raw = "P@ssw0rd!RedTeam2026";
    let priv_key_raw = "privkey_0xdeadbeefcafebabe12345678";
    let c1 = "sess_val_11111111";
    let c2 = "csrf_val_22222222";
    let c3 = "refresh_val_33333333";
    let c4 = "id_val_44444444";
    let c5 = "prefs_val_55555555";
    let set_cookie_raw = "new_session_secret_66666666";
    let q_sig = "hmac_sha256_sig_77777777";
    let q_code = "oauth_auth_code_88888888";

    let all_secrets = vec![
        jwt_valid.as_str(),
        jwt_expired.as_str(),
        jwt_nbf.as_str(),
        jwt_malformed,
        bearer_raw,
        basic_raw,
        digest_raw,
        api_key_raw,
        ghp_raw,
        akia_raw,
        client_secret_raw,
        password_raw,
        priv_key_raw,
        c1,
        c2,
        c3,
        c4,
        c5,
        set_cookie_raw,
        q_sig,
        q_code,
    ];

    let har = serde_json::to_vec(&json!({
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "startedDateTime": "2026-12-09T12:00:00.000Z",
                    "time": 40.0,
                    "request": {
                        "method": "POST",
                        "url": format!("https://api.example.test/v1/login?sig={q_sig}&code={q_code}&token={jwt_valid}"),
                        "headers": [
                            {"name": "Authorization", "value": format!("Bearer {jwt_expired}")},
                            {"name": "Proxy-Authorization", "value": format!("Basic {basic_raw}")},
                            {"name": "X-Api-Key", "value": api_key_raw},
                            {"name": "Cookie", "value": format!("s1={c1}; s2={c2}; s3={c3}; s4={c4}; s5={c5}")}
                        ],
                        "postData": {
                            "text": format!("grant_type=password&client_secret={client_secret_raw}&password={password_raw}")
                        },
                        "bodySize": 100
                    },
                    "response": {
                        "status": 401,
                        "statusText": "Unauthorized",
                        "headers": [
                            {"name": "Set-Cookie", "value": format!("sid={set_cookie_raw}; HttpOnly; Secure")}
                        ],
                        "content": {
                            "size": 300,
                            "text": json!({
                                "error": "invalid_credentials",
                                "nested": [{
                                    "access_token": jwt_nbf,
                                    "refresh_token": bearer_raw,
                                    "apiKey": ghp_raw,
                                    "private_key": priv_key_raw,
                                    "aws": format!("key={akia_raw}"),
                                    "broken_jwt": jwt_malformed
                                }]
                            }).to_string()
                        },
                        "bodySize": 300
                    },
                    "timings": {"wait": 40}
                },
                {
                    "startedDateTime": "2026-12-09T12:00:00.050Z",
                    "time": 20.0,
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.test/v1/digest",
                        "headers": [
                            {"name": "Authorization", "value": format!("Digest {digest_raw}")}
                        ],
                        "bodySize": 0
                    },
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "headers": [],
                        "content": {"size": 10, "text": r#"{"ok":true}"#},
                        "bodySize": 10
                    },
                    "timings": {"wait": 20}
                }
            ]
        }
    }))
    .unwrap();

    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    let critique_txt = format_critique(&rep);
    let critique_json = serde_json::to_string(&rep).unwrap();
    let cap_json = serde_json::to_string(&cap).unwrap();
    let svg = render_waterfall_svg(&cap, &rep.anomalies, None);

    let mut v = SecretVault::new();
    let g = parse_capture_with_vault(&har, &mut v).unwrap();
    let b = parse_capture_with_vault(&har, &mut v).unwrap();
    let diff_txt = format_diff(&diff_captures(&g, &b));

    for secret in &all_secrets {
        assert!(
            !critique_txt.contains(secret),
            "LEAK in critique text: {secret}"
        );
        assert!(
            !critique_json.contains(secret),
            "LEAK in critique json: {secret}"
        );
        assert!(!cap_json.contains(secret), "LEAK in capture json: {secret}");
        assert!(!svg.contains(secret), "LEAK in svg: {secret}");
        assert!(!diff_txt.contains(secret), "LEAK in diff: {secret}");
    }

    assert!(cap.vault.total_redacted() >= 15);
}

#[test]
fn vault_nbf_and_malformed_jwt_formatting() {
    let mut v = SecretVault::new();
    let now = 1_796_817_600_i64;
    let nbf_tok = jwt("carol", None, Some(now + 120));
    let fp = v.fingerprint_jwt(&nbf_tok, now);
    assert!(fp.contains("exp:NOT_YET_VALID(+"));

    let bad = "eyJhbGciOiJIUzI1NiJ9.eyJub3RfanNvbg.sig123";
    let fp_bad = v.fingerprint_jwt(bad, now);
    assert!(fp_bad.starts_with("<JWT#2 "));
    assert!(!fp_bad.contains(bad));
}
