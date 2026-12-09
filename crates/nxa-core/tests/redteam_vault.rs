//! 32-case Secret Red-Team Zero-Leak Suite.
//! Asserts 0% raw secret substring survival across critique, diff, draw, JSON, and sanitize exports.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nxa_core::{
    critique, diff_captures, export_sanitized_har, format_critique, format_diff, parse_capture,
    render_waterfall_svg, CritiqueFocus, SecretVault,
};

fn make_jwt(sub: &str, exp: i64, sig: &str) -> String {
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let p = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#));
    let s = URL_SAFE_NO_PAD.encode(sig);
    format!("{h}.{p}.{s}")
}

fn har_with_req_res(
    url: &str,
    req_hdrs: &[(&str, &str)],
    res_hdrs: &[(&str, &str)],
    req_body: Option<&str>,
    res_body: Option<&str>,
) -> Vec<u8> {
    let rqh: Vec<serde_json::Value> = req_hdrs
        .iter()
        .map(|(k, v)| serde_json::json!({"name": k, "value": v}))
        .collect();
    let rsh: Vec<serde_json::Value> = res_hdrs
        .iter()
        .map(|(k, v)| serde_json::json!({"name": k, "value": v}))
        .collect();
    let mut req = serde_json::json!({"method": "POST", "url": url, "headers": rqh});
    if let Some(b) = req_body {
        req["postData"] = serde_json::json!({"text": b});
    }
    let mut content = serde_json::json!({"size": res_body.map(|s| s.len()).unwrap_or(0)});
    if let Some(b) = res_body {
        content["text"] = serde_json::json!(b);
    }
    let har = serde_json::json!({
        "log": {
            "version": "1.2",
            "entries": [{
                "startedDateTime": "2026-12-09T12:00:00.000Z",
                "time": 25.0,
                "request": req,
                "response": {"status": 401, "statusText": "Unauthorized", "headers": rsh, "content": content},
                "timings": {"wait": 25.0}
            }]
        }
    });
    serde_json::to_vec(&har).unwrap()
}

fn assert_zero_leak_all_outputs(har_bytes: &[u8], secrets: &[&str]) {
    let cap = parse_capture(har_bytes).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    let crit_txt = format_critique(&rep);
    let crit_json = serde_json::to_string(&rep).unwrap();
    let svg = render_waterfall_svg(&cap, &rep.anomalies, None);
    let diff_txt = format_diff(&diff_captures(&cap, &cap));
    let sanitized_har = export_sanitized_har(&cap);
    let cap_json = serde_json::to_string(&cap).unwrap();

    for sec in secrets {
        assert!(!crit_txt.contains(sec), "LEAK in critique text: {sec}");
        assert!(!crit_json.contains(sec), "LEAK in critique json: {sec}");
        assert!(!svg.contains(sec), "LEAK in svg: {sec}");
        assert!(!diff_txt.contains(sec), "LEAK in diff: {sec}");
        assert!(!sanitized_har.contains(sec), "LEAK in sanitized har: {sec}");
        assert!(!cap_json.contains(sec), "LEAK in capture json: {sec}");
    }
}

#[test]
fn rt01_valid_jwt_in_authorization() {
    let jwt = make_jwt("user_alpha", 1_900_000_000, "super_secret_sig_rt01");
    let har = har_with_req_res(
        "https://api.t/1",
        &[("Authorization", &format!("Bearer {jwt}"))],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[&jwt, "super_secret_sig_rt01"]);
}

#[test]
fn rt02_expired_jwt_in_authorization() {
    let jwt = make_jwt("user_exp", 1_600_000_000, "expired_sig_rt02");
    let har = har_with_req_res(
        "https://api.t/2",
        &[("Authorization", &format!("Bearer {jwt}"))],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[&jwt, "expired_sig_rt02"]);
}

#[test]
fn rt03_jwt_with_nbf_claim() {
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#);
    let p = URL_SAFE_NO_PAD.encode(r#"{"sub":"u3","nbf":1800000000,"exp":1900000000}"#);
    let s = URL_SAFE_NO_PAD.encode("nbf_sig_rt03");
    let jwt = format!("{h}.{p}.{s}");
    let har = har_with_req_res(
        "https://api.t/3",
        &[("Authorization", &format!("Bearer {jwt}"))],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[&jwt, "nbf_sig_rt03"]);
}

#[test]
fn rt04_malformed_jwt_still_redacted() {
    let bad_jwt = "eyJhbGciOiJIUzI1NiJ9.not_valid_base64_payload_rt04.sig_rt04_secret";
    let har = har_with_req_res(
        "https://api.t/4",
        &[("Authorization", &format!("Bearer {bad_jwt}"))],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[bad_jwt, "sig_rt04_secret"]);
}

#[test]
fn rt05_opaque_bearer_token() {
    let tok = "sk_live_51NxA_opaque_bearer_secret_rt05";
    let har = har_with_req_res(
        "https://api.t/5",
        &[("Authorization", &format!("Bearer {tok}"))],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[tok]);
}

#[test]
fn rt06_basic_auth_header() {
    let b64 = URL_SAFE_NO_PAD.encode("admin:SuperSecretPasswordRt06!");
    let har = har_with_req_res(
        "https://api.t/6",
        &[("Authorization", &format!("Basic {b64}"))],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[&b64]);
}

#[test]
fn rt07_digest_auth_header() {
    let val = r#"Digest username="alice", response="deadbeef1234567890rt07""#;
    let har = har_with_req_res(
        "https://api.t/7",
        &[("Authorization", val)],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &["deadbeef1234567890rt07"]);
}

#[test]
fn rt08_proxy_authorization_header() {
    let tok = "proxy_secret_token_rt08_xyz";
    let har = har_with_req_res(
        "https://api.t/8",
        &[("Proxy-Authorization", &format!("Bearer {tok}"))],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[tok]);
}

#[test]
fn rt09_x_api_key_header() {
    let key = "nxa_live_api_key_rt09_998877";
    let har = har_with_req_res("https://api.t/9", &[("X-Api-Key", key)], &[], None, None);
    assert_zero_leak_all_outputs(&har, &[key]);
}

#[test]
fn rt10_x_auth_token_header() {
    let key = "x_auth_secret_rt10_aabbcc";
    let har = har_with_req_res(
        "https://api.t/10",
        &[("X-Auth-Token", key)],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[key]);
}

#[test]
fn rt11_cookie_single_session() {
    let sec = "sess_secret_value_rt11_999";
    let har = har_with_req_res(
        "https://api.t/11",
        &[("Cookie", &format!("sid={sec}"))],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[sec]);
}

#[test]
fn rt12_cookie_multiple_pairs() {
    let s1 = "cookie_one_rt12_aaa";
    let s2 = "cookie_two_rt12_bbb";
    let har = har_with_req_res(
        "https://api.t/12",
        &[("Cookie", &format!("sid={s1}; csrf={s2}"))],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[s1, s2]);
}

#[test]
fn rt13_set_cookie_response_header() {
    let sec = "new_session_secret_rt13_zzz";
    let har = har_with_req_res(
        "https://api.t/13",
        &[],
        &[(
            "Set-Cookie",
            &format!("sid={sec}; HttpOnly; Secure; Path=/"),
        )],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[sec]);
}

#[test]
fn rt14_url_query_api_key() {
    let sec = "query_secret_key_rt14";
    let har = har_with_req_res(
        &format!("https://api.t/14?api_key={sec}&page=1"),
        &[],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[sec]);
}

#[test]
fn rt15_url_query_access_token() {
    let sec = "query_access_tok_rt15";
    let har = har_with_req_res(
        &format!("https://api.t/15?access_token={sec}"),
        &[],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[sec]);
}

#[test]
fn rt16_url_query_signature_and_code() {
    let sig = "hmac_sig_rt16_secret";
    let code = "oauth_code_rt16_secret";
    let har = har_with_req_res(
        &format!("https://api.t/16?sig={sig}&code={code}"),
        &[],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[sig, code]);
}

#[test]
fn rt17_json_body_access_and_refresh_token() {
    let at = "at_body_secret_rt17";
    let rt = "rt_body_secret_rt17";
    let body = format!(r#"{{"access_token":"{at}","refresh_token":"{rt}"}}"#);
    let har = har_with_req_res("https://api.t/17", &[], &[], None, Some(&body));
    assert_zero_leak_all_outputs(&har, &[at, rt]);
}

#[test]
fn rt18_json_body_nested_secrets() {
    let pwd = "nested_password_rt18";
    let cs = "nested_client_secret_rt18";
    let body = format!(r#"{{"auth":{{"password":"{pwd}","nested":{{"client_secret":"{cs}"}}}}}}"#);
    let har = har_with_req_res("https://api.t/18", &[], &[], Some(&body), None);
    assert_zero_leak_all_outputs(&har, &[pwd, cs]);
}

#[test]
fn rt19_json_body_embedded_jwt() {
    let jwt = make_jwt("nested_u19", 1_900_000_000, "embedded_jwt_sig_rt19");
    let body = format!(r#"{{"payload":{{"note":"token is {jwt}"}}}}"#);
    let har = har_with_req_res("https://api.t/19", &[], &[], None, Some(&body));
    assert_zero_leak_all_outputs(&har, &[&jwt, "embedded_jwt_sig_rt19"]);
}

#[test]
fn rt20_form_urlencoded_password_and_client_secret() {
    let pwd = "form_password_rt20_xyz";
    let cs = "form_client_secret_rt20_abc";
    let body = format!("grant_type=password&username=bob&password={pwd}&client_secret={cs}");
    let har = har_with_req_res(
        "https://api.t/20",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        &[],
        Some(&body),
        None,
    );
    assert_zero_leak_all_outputs(&har, &[pwd, cs]);
}

#[test]
fn rt21_sse_stream_with_authorization_and_embedded_jwt() {
    let tok = "sk-ant-sse-secret-rt21-999";
    let jwt = make_jwt("sse_u21", 1_900_000_000, "sse_jwt_sig_rt21");
    let sse = format!("data: {{\"delta\":\"ok\",\"token\":\"{jwt}\"}}\n\nevent: error\ndata: {{\"error\":\"fail\"}}\n\n");
    let har = har_with_req_res(
        "https://api.t/21",
        &[("Authorization", &format!("Bearer {tok}"))],
        &[("Content-Type", "text/event-stream")],
        None,
        Some(&sse),
    );
    assert_zero_leak_all_outputs(&har, &[tok, &jwt, "sse_jwt_sig_rt21"]);
}

#[test]
fn rt22_jsonl_capture_zero_leak() {
    let tok = "sk_jsonl_secret_rt22_xyz";
    let jsonl = format!(
        "{{\"method\":\"POST\",\"url\":\"https://api.t/22?api_key={tok}\",\"status\":401,\"req_headers\":{{\"Authorization\":\"Bearer {tok}\"}},\"res_body\":\"{{\\\"access_token\\\":\\\"{tok}\\\"}}\"}}"
    );
    assert_zero_leak_all_outputs(jsonl.as_bytes(), &[tok]);
}

#[test]
fn rt23_sanitize_har_preserves_structure_and_scrubs_secrets() {
    let tok = "sk_sanitize_rt23_secret";
    let har = har_with_req_res(
        "https://api.t/23",
        &[("Authorization", &format!("Bearer {tok}"))],
        &[],
        None,
        None,
    );
    let cap = parse_capture(&har).unwrap();
    let clean = export_sanitized_har(&cap);
    assert!(!clean.contains(tok));
    assert!(clean.contains("<BEARER#1"));
    // Re-parsing the sanitized HAR must succeed cleanly!
    let reparsed = parse_capture(clean.as_bytes()).unwrap();
    assert_eq!(reparsed.flows.len(), 1);
}

#[test]
fn rt24_vault_deterministic_id_stability() {
    let mut v = SecretVault::new();
    let (a, _) = v.scrub_header("Authorization", "Bearer same_secret_rt24", 1_700_000_000);
    let (b, _) = v.scrub_header("Authorization", "Bearer same_secret_rt24", 1_700_000_000);
    let (c, _) = v.scrub_header("Authorization", "Bearer diff_secret_rt24", 1_700_000_000);
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn rt25_vault_private_key_field_in_json() {
    let pk = "-----BEGIN_FAKE_PRIVATE_KEY_RT25-----";
    let body = format!(r#"{{"private_key":"{pk}"}}"#);
    let har = har_with_req_res("https://api.t/25", &[], &[], Some(&body), None);
    assert_zero_leak_all_outputs(&har, &[pk]);
}

#[test]
fn rt26_vault_id_token_in_json() {
    let idt = make_jwt("id_user_26", 1_900_000_000, "id_tok_sig_rt26");
    let body = format!(r#"{{"id_token":"{idt}"}}"#);
    let har = har_with_req_res("https://api.t/26", &[], &[], None, Some(&body));
    assert_zero_leak_all_outputs(&har, &[&idt, "id_tok_sig_rt26"]);
}

#[test]
fn rt27_vault_api_key_header_lowercase() {
    let key = "lower_api_key_rt27_12345";
    let har = har_with_req_res("https://api.t/27", &[("api-key", key)], &[], None, None);
    assert_zero_leak_all_outputs(&har, &[key]);
}

#[test]
fn rt28_vault_passwd_query_param() {
    let pw = "query_passwd_rt28_secret";
    let har = har_with_req_res(
        &format!("https://api.t/28?passwd={pw}"),
        &[],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[pw]);
}

#[test]
fn rt29_vault_signature_query_param() {
    let sig = "aws_v4_signature_rt29_secret";
    let har = har_with_req_res(
        &format!("https://api.t/29?signature={sig}"),
        &[],
        &[],
        None,
        None,
    );
    assert_zero_leak_all_outputs(&har, &[sig]);
}

#[test]
fn rt30_vault_secret_in_array_of_json_objects() {
    let s1 = "arr_secret_rt30_one";
    let s2 = "arr_secret_rt30_two";
    let body = format!(r#"{{"items":[{{"secret":"{s1}"}},{{"token":"{s2}"}}]}}"#);
    let har = har_with_req_res("https://api.t/30", &[], &[], None, Some(&body));
    assert_zero_leak_all_outputs(&har, &[s1, s2]);
}

#[test]
fn rt31_vault_counts_match_categories() {
    let mut v = SecretVault::new();
    let jwt = make_jwt("u31", 1_900_000_000, "sig31");
    let _ = v.scrub_header("Authorization", &format!("Bearer {jwt}"), 1_700_000_000);
    let _ = v.scrub_header("Authorization", "Bearer opaque_31", 1_700_000_000);
    let _ = v.scrub_header("Cookie", "sid=cookie_31", 1_700_000_000);
    let _ = v.scrub_header("X-Api-Key", "key_31", 1_700_000_000);
    let s = v.summary();
    assert_eq!(s.jwt_count, 1);
    assert_eq!(s.bearer_count, 1);
    assert_eq!(s.cookie_count, 1);
    assert_eq!(s.secret_count, 1);
    assert_eq!(s.total_redacted(), 4);
}

#[test]
fn rt32_vault_preserves_non_secret_headers() {
    let mut v = SecretVault::new();
    let (clean, toks) = v.scrub_header(
        "Content-Type",
        "application/json; charset=utf-8",
        1_700_000_000,
    );
    assert_eq!(clean, "application/json; charset=utf-8");
    assert!(toks.is_empty());
}
