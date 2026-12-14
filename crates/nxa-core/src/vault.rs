use crate::model::{VaultEntry, VaultSummary};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
];

const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "cookie",
    "set_cookie",
    "session",
    "sessionid",
    "session_id",
    "x_api_key",
    "token",
    "access_token",
    "accesstoken",
    "refresh_token",
    "refreshtoken",
    "id_token",
    "idtoken",
    "api_key",
    "apikey",
    "key",
    "secret",
    "sig",
    "signature",
    "password",
    "passwd",
    "code",
    "client_secret",
    "clientsecret",
    "private_key",
    "privatekey",
];

pub(crate) fn sensitive_key(key: &str) -> bool {
    let normalized = key.replace('-', "_");
    SENSITIVE_KEYS.contains(&normalized.as_str())
        || [
            "_token",
            "_secret",
            "_password",
            "_api_key",
            "_signature",
            "_authorization",
        ]
        .iter()
        .any(|suffix| normalized.ends_with(suffix))
}

fn query_key(key: &str) -> String {
    let mut decoded = String::new();
    let mut rest = key;
    while let Some((before, after)) = rest.split_once('%') {
        decoded.push_str(before);
        if let Some(byte) = after
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            decoded.push(char::from(byte));
            rest = &after[2..];
        } else {
            decoded.push('%');
            rest = after;
        }
    }
    decoded.push_str(rest);
    decoded.to_ascii_lowercase()
}

/// Zero-Leak Semantic Fingerprint Vault.
/// Deterministically maps identical raw secrets to stable `#N` tokens
/// across a capture session (and across `diff` pairs).
#[derive(Debug, Default)]
pub struct SecretVault {
    jwt_ids: HashMap<String, usize>,
    bearer_ids: HashMap<String, usize>,
    cookie_ids: HashMap<String, usize>,
    secret_ids: HashMap<String, usize>,
    occurrences: HashMap<String, (String, usize)>,
    jwt_count: usize,
    bearer_count: usize,
    cookie_count: usize,
    secret_count: usize,
}

impl SecretVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn summary(&self) -> VaultSummary {
        let mut entries: Vec<VaultEntry> = self
            .occurrences
            .iter()
            .map(|(fp, (cat, count))| VaultEntry {
                fingerprint: fp.clone(),
                category: cat.clone(),
                occurrences: *count,
            })
            .collect();
        entries.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        VaultSummary {
            jwt_count: self.jwt_count,
            bearer_count: self.bearer_count,
            cookie_count: self.cookie_count,
            secret_count: self.secret_count,
            entries,
        }
    }

    fn record(&mut self, category: &str, fp: &str) {
        let entry = self
            .occurrences
            .entry(fp.to_string())
            .or_insert_with(|| (category.to_string(), 0));
        entry.1 += 1;
    }

    /// Scrub a header value and return `(scrubbed_value, extracted_token_fingerprints)`.
    pub fn scrub_header(&mut self, name: &str, value: &str, now_sec: i64) -> (String, Vec<String>) {
        let lower = name.trim().to_ascii_lowercase();
        let mut tokens = Vec::new();

        if lower == "authorization" || lower == "proxy-authorization" {
            let trimmed = value.trim();
            if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) {
                let rest = rest.trim();
                if is_jwt(rest) {
                    let fp = self.fingerprint_jwt(rest, now_sec);
                    tokens.push(fp.clone());
                    return (format!("{scheme} {fp}"), tokens);
                }
                let fp = self.fingerprint_bearer(scheme, rest);
                tokens.push(fp.clone());
                return (fp, tokens);
            }
            let fp = self.fingerprint_bearer("AUTH", trimmed);
            tokens.push(fp.clone());
            return (fp, tokens);
        }

        if lower == "cookie" {
            let mut parts = Vec::new();
            for pair in value.split(';') {
                let pair = pair.trim();
                if pair.is_empty() {
                    continue;
                }
                if let Some((k, v)) = pair.split_once('=') {
                    let k = k.trim();
                    let v = v.trim();
                    let fp = if is_jwt(v) {
                        self.fingerprint_jwt(v, now_sec)
                    } else {
                        self.fingerprint_cookie(k, v)
                    };
                    tokens.push(fp.clone());
                    parts.push(format!("{k}={fp}"));
                } else {
                    let fp = self.fingerprint_cookie("cookie", pair);
                    tokens.push(fp.clone());
                    parts.push(fp);
                }
            }
            return (parts.join("; "), tokens);
        }

        if lower == "set-cookie" {
            let mut segs = value.split(';');
            if let Some(first) = segs.next() {
                let first = first.trim();
                let scrubbed_first = if let Some((k, v)) = first.split_once('=') {
                    let k = k.trim();
                    let v = v.trim();
                    let fp = if is_jwt(v) {
                        self.fingerprint_jwt(v, now_sec)
                    } else {
                        self.fingerprint_cookie(k, v)
                    };
                    tokens.push(fp.clone());
                    format!("{k}={fp}")
                } else {
                    let fp = self.fingerprint_cookie("cookie", first);
                    tokens.push(fp.clone());
                    fp
                };
                let rest: Vec<&str> = segs.map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
                if rest.is_empty() {
                    return (scrubbed_first, tokens);
                }
                return (format!("{scrubbed_first}; {}", rest.join("; ")), tokens);
            }
        }

        if SENSITIVE_HEADERS.contains(&lower.as_str()) || sensitive_key(&lower) {
            let trimmed = value.trim();
            let fp = if is_jwt(trimmed) {
                self.fingerprint_jwt(trimmed, now_sec)
            } else {
                self.fingerprint_secret(&lower, trimmed)
            };
            tokens.push(fp.clone());
            return (fp, tokens);
        }

        if matches!(
            lower.as_str(),
            "location" | "referer" | "referrer" | "content-location"
        ) {
            let url = value.split('#').next().unwrap_or_default();
            let (base, query) = url
                .split_once('?')
                .map_or((url, None), |(base, query)| (base, Some(query)));
            let mut base = base.to_string();
            if let Some((scheme, rest)) = base.split_once("://") {
                if let Some((_, host)) = rest.split_once('@') {
                    base = format!("{scheme}://{host}");
                }
            }
            let (mut clean, mut tokens) = self.scrub_text(&base, now_sec);
            if let Some(query) = query {
                let (query, found) = self.scrub_query(query, now_sec);
                clean.push('?');
                clean.push_str(&query);
                tokens.extend(found);
            }
            return (clean, tokens);
        }
        self.scrub_text(value, now_sec)
    }

    /// Scrub query string parameters, returning `(scrubbed_query, extracted_tokens)`.
    pub fn scrub_query(&mut self, query: &str, now_sec: i64) -> (String, Vec<String>) {
        let mut tokens = Vec::new();
        let mut out = Vec::new();
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                let kl = query_key(k);
                if is_jwt(v) {
                    let fp = self.fingerprint_jwt(v, now_sec);
                    tokens.push(fp.clone());
                    out.push(format!("{k}={fp}"));
                } else if sensitive_key(&kl) {
                    let fp = self.fingerprint_secret(&kl, v);
                    tokens.push(fp.clone());
                    out.push(format!("{k}={fp}"));
                } else {
                    let (value, found) = self.scrub_text(v, now_sec);
                    tokens.extend(found);
                    out.push(format!("{k}={value}"));
                }
            } else {
                let (clean, found) = self.scrub_text(pair, now_sec);
                tokens.extend(found);
                out.push(clean);
            }
        }
        (out.join("&"), tokens)
    }

    /// Scrub a text, JSON, or form-urlencoded body, returning `(scrubbed_body, extracted_tokens)`.
    pub fn scrub_body(&mut self, body: &str, now_sec: i64) -> (String, Vec<String>) {
        self.scrub_payload(body, now_sec, true)
    }

    pub(crate) fn scrub_request_body(&mut self, body: &str, now_sec: i64) -> (String, Vec<String>) {
        self.scrub_payload(body, now_sec, false)
    }

    fn scrub_payload(
        &mut self,
        body: &str,
        now_sec: i64,
        preserve_error_codes: bool,
    ) -> (String, Vec<String>) {
        let mut tokens = Vec::new();
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(body) {
            self.scrub_json_value(&mut val, now_sec, &mut tokens, preserve_error_codes);
            return (val.to_string(), tokens);
        }
        // Handle application/x-www-form-urlencoded bodies
        if body.split_once('=').is_some_and(|(key, _)| {
            !key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.%[]".contains(&byte))
        }) && !body.contains('\n')
        {
            return self.scrub_query(body, now_sec);
        }
        self.scrub_text(body, now_sec)
    }

    pub(crate) fn scrub_text(&mut self, text: &str, now_sec: i64) -> (String, Vec<String>) {
        if text.contains('\n') {
            let mut tokens = Vec::new();
            let lines = text
                .split('\n')
                .map(|line| {
                    let (clean, found) = self.scrub_text(line, now_sec);
                    tokens.extend(found);
                    clean
                })
                .collect::<Vec<_>>();
            return (lines.join("\n"), tokens);
        }
        let (scrubbed, mut tokens) = self.scrub_embedded_jwts(text, now_sec);
        let (final_s, pref_toks) = self.scrub_prefixed_secrets(&scrubbed);
        tokens.extend(pref_toks);
        let lower = final_s.to_ascii_lowercase();
        for (separator, delimiter) in lower.match_indices(['=', ':', ' ', '\t']) {
            let assignment = matches!(delimiter, "=" | ":");
            let mut prefix = &lower[..separator];
            if assignment {
                prefix = prefix.trim_end_matches([' ', '\t', '\'', '"']);
            }
            let key = prefix
                .rsplit(|ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '-' | '_'))
                .next()
                .unwrap_or_default();
            let value = &final_s[separator + 1..];
            let fp = if !assignment && matches!(key, "bearer" | "basic") {
                self.fingerprint_bearer(key, value)
            } else if assignment && key != "code" && sensitive_key(key) {
                self.fingerprint_secret(key, value)
            } else {
                continue;
            };
            tokens.push(fp.clone());
            return (format!("{}{fp}", &final_s[..=separator]), tokens);
        }
        (final_s, tokens)
    }

    /// Scrub well-known high-entropy secret prefixes (`sk-`, `sk_`, `ghp_`, `AKIA`) in freeform text.
    fn scrub_prefixed_secrets(&mut self, text: &str) -> (String, Vec<String>) {
        let prefixes = ["sk-", "sk_", "ghp_", "AKIA"];
        if !prefixes.iter().any(|p| text.contains(p)) {
            return (text.to_string(), Vec::new());
        }
        let mut tokens = Vec::new();
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let matched_prefix = prefixes.iter().find(|p| text[i..].starts_with(*p));
            if let Some(pref) = matched_prefix {
                let start = i;
                let mut end = i + pref.len();
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'_'
                        || bytes[end] == b'-')
                {
                    end += 1;
                }
                if end - start >= 12 {
                    let raw = &text[start..end];
                    let fp = self.fingerprint_secret("token", raw);
                    tokens.push(fp.clone());
                    out.push_str(&fp);
                    i = end;
                    continue;
                }
            }
            if let Some(ch) = text[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        (out, tokens)
    }

    fn scrub_json_value(
        &mut self,
        val: &mut serde_json::Value,
        now_sec: i64,
        tokens: &mut Vec<String>,
        preserve_error_codes: bool,
    ) {
        match val {
            serde_json::Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    let kl = k.to_ascii_lowercase();
                    if sensitive_key(&kl) {
                        if let Some(s) = v.as_str() {
                            // Preserve non-secret SCREAMING_SNAKE_CASE error codes (e.g. GraphQL extensions.code = "TENANT_MISMATCH")
                            let is_error_enum_code = preserve_error_codes
                                && kl == "code"
                                && !s.is_empty()
                                && s.len() <= 48
                                && s.chars().all(|c| {
                                    c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'
                                })
                                && s.chars().any(|c| c.is_ascii_uppercase());
                            if !is_error_enum_code {
                                let fp = if is_jwt(s) {
                                    self.fingerprint_jwt(s, now_sec)
                                } else {
                                    self.fingerprint_secret(&kl, s)
                                };
                                tokens.push(fp.clone());
                                *v = serde_json::Value::String(fp);
                                continue;
                            }
                        } else if (!preserve_error_codes || kl != "code" || !v.is_number())
                            && !v.is_null()
                        {
                            let fp = self.fingerprint_secret(&kl, &v.to_string());
                            tokens.push(fp.clone());
                            *v = serde_json::Value::String(fp);
                            continue;
                        }
                    }
                    self.scrub_json_value(v, now_sec, tokens, preserve_error_codes);
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr.iter_mut() {
                    self.scrub_json_value(item, now_sec, tokens, preserve_error_codes);
                }
            }
            serde_json::Value::String(s) => {
                if is_jwt(s) {
                    let fp = self.fingerprint_jwt(s, now_sec);
                    tokens.push(fp.clone());
                    *s = fp;
                } else {
                    let (final_s, found) = self.scrub_text(s, now_sec);
                    tokens.extend(found);
                    *s = final_s;
                }
            }
            _ => {}
        }
    }

    pub fn scrub_embedded_jwts(&mut self, text: &str, now_sec: i64) -> (String, Vec<String>) {
        if !text.contains("eyJ") {
            return (text.to_string(), Vec::new());
        }
        let mut tokens = Vec::new();
        let mut result = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i..].starts_with(b"eyJ") {
                let start = i;
                let mut end = i;
                while end < bytes.len() && is_jwt_char(bytes[end]) {
                    end += 1;
                }
                let candidate = &text[start..end];
                if is_jwt(candidate) {
                    let fp = self.fingerprint_jwt(candidate, now_sec);
                    tokens.push(fp.clone());
                    result.push_str(&fp);
                    i = end;
                    continue;
                }
            }
            if let Some(ch) = text[i..].chars().next() {
                result.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        (result, tokens)
    }

    pub fn fingerprint_jwt(&mut self, raw: &str, now_sec: i64) -> String {
        let next_id = self.jwt_ids.len() + 1;
        let id = *self.jwt_ids.entry(raw.to_string()).or_insert(next_id);
        self.jwt_count += 1;

        let parts: Vec<&str> = raw.split('.').collect();
        let mut sub_hash = String::from("none");
        let mut exp_str = String::from("NO_EXP");

        if parts.len() >= 2 {
            if let Some(payload_bytes) = decode_b64url(parts[1]) {
                if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&payload_bytes) {
                    if let Some(sub) = json
                        .get("sub")
                        .and_then(|v| v.as_str())
                        .or_else(|| json.get("iss").and_then(|v| v.as_str()))
                    {
                        sub_hash = short_hash(sub);
                    }
                    if let Some(exp) = json.get("exp").and_then(|v| v.as_i64()) {
                        let diff = exp - now_sec;
                        if diff < 0 {
                            exp_str = format!("EXPIRED(-{})", fmt_delta(-diff));
                        } else {
                            exp_str = format!("VALID(+{})", fmt_delta(diff));
                        }
                    } else if let Some(nbf) = json.get("nbf").and_then(|v| v.as_i64()) {
                        if nbf > now_sec {
                            exp_str = format!("NOT_YET_VALID(+{})", fmt_delta(nbf - now_sec));
                        }
                    }
                }
            }
        }

        let fp = format!("<JWT#{id} sub:{sub_hash} exp:{exp_str}>");
        self.record("jwt", &fp);
        fp
    }

    pub fn fingerprint_bearer(&mut self, scheme: &str, raw: &str) -> String {
        let next_id = self.bearer_ids.len() + 1;
        let id = *self.bearer_ids.entry(raw.to_string()).or_insert(next_id);
        self.bearer_count += 1;
        let tag = scheme.to_ascii_uppercase();
        let fp = format!("<{tag}#{id} len:{}>", raw.len());
        self.record("bearer", &fp);
        fp
    }

    pub fn fingerprint_cookie(&mut self, name: &str, raw: &str) -> String {
        let key = format!("{name}={raw}");
        let next_id = self.cookie_ids.len() + 1;
        let id = *self.cookie_ids.entry(key).or_insert(next_id);
        self.cookie_count += 1;
        let fp = format!("<COOKIE:{name}#{id}>");
        self.record("cookie", &fp);
        fp
    }

    pub fn fingerprint_secret(&mut self, name: &str, raw: &str) -> String {
        let key = format!("{name}={raw}");
        let next_id = self.secret_ids.len() + 1;
        let id = *self.secret_ids.entry(key).or_insert(next_id);
        self.secret_count += 1;
        let fp = format!("<SECRET:{name}#{id}>");
        self.record("secret", &fp);
        fp
    }
}

pub fn is_jwt(s: &str) -> bool {
    let mut parts = s.split('.');
    let (Some(h), Some(p), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    h.starts_with("eyJ")
        && p.starts_with("eyJ")
        && h.len() >= 10
        && p.len() >= 10
        && h.bytes().all(is_b64url_char)
        && p.bytes().all(is_b64url_char)
        && sig.bytes().all(is_b64url_char)
}

fn is_jwt_char(b: u8) -> bool {
    is_b64url_char(b) || b == b'.'
}

fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn decode_b64url(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .ok()
}

fn short_hash(s: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    let digest = hasher.finalize();
    format!("{:02x}{:02x}", digest[0], digest[1])
}

fn fmt_delta(secs: i64) -> String {
    if secs < 120 {
        format!("{secs}s")
    } else if secs < 7200 {
        format!("{}m", secs / 60)
    } else if secs < 172_800 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_jwt(sub: &str, exp: i64) -> String {
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let p = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#));
        format!("{h}.{p}.fakeSig123456")
    }

    #[test]
    fn jwt_fingerprint_expired_and_valid() {
        let mut vault = SecretVault::new();
        let now = 1_700_000_000;
        let expired = make_jwt("user-42", now - 14);
        let valid = make_jwt("user-42", now + 2880);

        let (h1, _) = vault.scrub_header("Authorization", &format!("Bearer {expired}"), now);
        assert!(h1.contains("<JWT#1 "));
        assert!(h1.contains("exp:EXPIRED(-14s)>"));
        assert!(!h1.contains(&expired));

        let (h2, _) = vault.scrub_header("Authorization", &format!("Bearer {valid}"), now);
        assert!(h2.contains("<JWT#2 "));
        assert!(h2.contains("exp:VALID(+48m)>"));
        assert!(!h2.contains(&valid));
    }

    #[test]
    fn identical_tokens_get_same_id() {
        let mut vault = SecretVault::new();
        let now = 1_700_000_000;
        let tok = make_jwt("alice", now + 300);
        let fp1 = vault.fingerprint_jwt(&tok, now);
        let fp2 = vault.fingerprint_jwt(&tok, now);
        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("<JWT#1 "));
    }
}
