// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use crate::json::JsonValue;

const AUTH_KEYWORDS: &[&str] = &[
    "code",
    "otp",
    "pin",
    "verify",
    "verification",
    "passcode",
    "login",
    "sign-in",
    "sign in",
    "signin",
    "2fa",
    "mfa",
    "one-time",
    "onetime",
    "security",
    "confirm",
    "confirmation",
    "auth",
    "token",
    "код",
    "пароль",
    "подтверж",
    "вход",
    "авториз",
    "смс",
    "認証",
    "確認コード",
    "ワンタイム",
    "パスコード",
    "ログイン",
];

fn inc(counts: &mut BTreeMap<String, u32>, kind: &str) {
    *counts.entry(kind.to_string()).or_insert(0) += 1;
}

fn is_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b'+' | b'=')
}

fn is_word_boundary_byte(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 || idx >= bytes.len() {
        return true;
    }
    !bytes[idx].is_ascii_alphanumeric() && bytes[idx] != b'_'
}

pub fn luhn_valid(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    if digits.iter().all(|&d| d == b'0') {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &b in digits.iter().rev() {
        if !b.is_ascii_digit() {
            return false;
        }
        let mut d = (b - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn scrub_pem_blocks(input: &str, counts: &mut BTreeMap<String, u32>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        let rest = &input[pos..];
        let Some(rel_begin) = rest.find("-----BEGIN ") else {
            out.push_str(rest);
            break;
        };
        let begin_idx = pos + rel_begin;
        let after_begin = &input[begin_idx + 11..];
        let Some(header_end_rel) = after_begin.find("-----") else {
            out.push_str(rest);
            break;
        };
        let label = &after_begin[..header_end_rel];
        if label.contains("PRIVATE KEY") && label.len() <= 48 {
            out.push_str(&input[pos..begin_idx]);
            out.push_str("[REDACTED:PRIVATE_KEY]");
            inc(counts, "PRIVATE_KEY");
            let body_start = begin_idx + 11 + header_end_rel + 5;
            if let Some(end_rel) = input[body_start..].find("-----END ") {
                let end_start = body_start + end_rel + 9;
                if let Some(end_tail) = input[end_start..].find("-----") {
                    pos = end_start + end_tail + 5;
                    continue;
                }
            }
            pos = body_start;
        } else {
            out.push_str(&input[pos..begin_idx + 11]);
            pos = begin_idx + 11;
        }
    }
    out
}

fn scrub_jwts(input: &str, counts: &mut BTreeMap<String, u32>) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"eyJ") && (i == 0 || !is_b64url(bytes[i - 1])) {
            let mut j = i;
            while j < bytes.len() && is_b64url(bytes[j]) {
                j += 1;
            }
            let seg1_len = j - i;
            if seg1_len >= 8 && j < bytes.len() && bytes[j] == b'.' {
                let s2_start = j + 1;
                if bytes[s2_start..].starts_with(b"eyJ") {
                    let mut k = s2_start;
                    while k < bytes.len() && is_b64url(bytes[k]) {
                        k += 1;
                    }
                    let seg2_len = k - s2_start;
                    if seg2_len >= 8 && k < bytes.len() && bytes[k] == b'.' {
                        let s3_start = k + 1;
                        let mut m = s3_start;
                        while m < bytes.len() && is_b64url(bytes[m]) {
                            m += 1;
                        }
                        if m - s3_start >= 8 {
                            out.push_str("[REDACTED:JWT]");
                            inc(counts, "JWT");
                            i = m;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_secret_prefix(bytes: &[u8], i: usize) -> Option<(usize, &'static str)> {
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    let rest = &bytes[i..];
    let prefixes: &[(&[u8], usize)] = &[
        (b"sk-ant-", 24),
        (b"sk-proj-", 24),
        (b"sk_live_", 16),
        (b"rk_live_", 16),
        (b"sk-", 24),
        (b"ghp_", 24),
        (b"gho_", 24),
        (b"ghu_", 24),
        (b"ghs_", 24),
        (b"ghr_", 24),
        (b"github_pat_", 24),
        (b"npm_", 30),
        (b"AIza", 35),
        (b"xoxb-", 16),
        (b"xoxp-", 16),
        (b"xoxa-", 16),
        (b"xoxr-", 16),
        (b"xoxs-", 16),
    ];
    for &(prefix, min_tail) in prefixes {
        if rest.starts_with(prefix) {
            let mut end = i + prefix.len();
            while end < bytes.len() && is_key_char(bytes[end]) {
                end += 1;
            }
            if end - (i + prefix.len()) >= min_tail {
                return Some((end, "SECRET"));
            }
        }
    }
    if rest.len() >= 20
        && (rest.starts_with(b"AKIA")
            || rest.starts_with(b"ASIA")
            || rest.starts_with(b"ABIA")
            || rest.starts_with(b"ACCA"))
    {
        let tail = &rest[4..20];
        if tail
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && is_word_boundary_byte(bytes, i + 20)
        {
            return Some((i + 20, "SECRET"));
        }
    }
    None
}

fn scrub_api_secrets(input: &str, counts: &mut BTreeMap<String, u32>) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some((end, kind)) = match_secret_prefix(bytes, i) {
            out.push_str("[REDACTED:");
            out.push_str(kind);
            out.push(']');
            inc(counts, kind);
            i = end;
            continue;
        }
        if bytes.len() - i >= 28 && input[i..].len() >= 28 {
            let slice = &bytes[i..];
            if slice.len() >= 7 && slice[..7].eq_ignore_ascii_case(b"bearer ") {
                let mut tstart = i + 7;
                while tstart < bytes.len() && bytes[tstart] == b' ' {
                    tstart += 1;
                }
                let mut tend = tstart;
                while tend < bytes.len()
                    && (bytes[tend].is_ascii_alphanumeric()
                        || matches!(bytes[tend], b'.' | b'_' | b'-' | b'+' | b'/' | b'='))
                {
                    tend += 1;
                }
                if tend - tstart >= 20 {
                    out.push_str("Bearer [REDACTED:TOKEN]");
                    inc(counts, "TOKEN");
                    i = tend;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scrub_luhn_pans(input: &str, counts: &mut BTreeMap<String, u32>) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && (i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric()
                    && bytes[i - 1] != b'+'
                    && bytes[i - 1] != b'.'))
        {
            let mut j = i;
            let mut digits = Vec::with_capacity(20);
            let mut last_digit_end = i;
            let mut prev_sep = false;
            while j < bytes.len() && digits.len() <= 20 {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    digits.push(b);
                    last_digit_end = j + 1;
                    prev_sep = false;
                    j += 1;
                } else if (b == b' ' || b == b'-') && !prev_sep && !digits.is_empty() {
                    prev_sep = true;
                    j += 1;
                } else {
                    break;
                }
            }
            if (13..=19).contains(&digits.len())
                && is_word_boundary_byte(bytes, last_digit_end)
                && luhn_valid(&digits)
            {
                out.push_str("[REDACTED:PAN]");
                inc(counts, "PAN");
                i = last_digit_end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn contains_auth_context(input: &str) -> bool {
    let lower = input.to_lowercase();
    AUTH_KEYWORDS.iter().any(|&kw| lower.contains(kw))
}

fn scrub_otp_codes_with_context(
    input: &str,
    inherited_auth_ctx: bool,
    counts: &mut BTreeMap<String, u32>,
) -> String {
    let has_auth_kw = inherited_auth_ctx || contains_auth_context(input);
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"G-") && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let dstart = i + 2;
            let mut dend = dstart;
            while dend < bytes.len() && bytes[dend].is_ascii_digit() {
                dend += 1;
            }
            let dlen = dend - dstart;
            if (4..=8).contains(&dlen) && is_word_boundary_byte(bytes, dend) {
                out.push_str("[REDACTED:OTP]");
                inc(counts, "OTP");
                i = dend;
                continue;
            }
        }
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) && input.contains('@')
        {
            let dstart = i + 1;
            let mut dend = dstart;
            while dend < bytes.len() && bytes[dend].is_ascii_digit() {
                dend += 1;
            }
            let dlen = dend - dstart;
            if (4..=8).contains(&dlen) && is_word_boundary_byte(bytes, dend) {
                out.push_str("#[REDACTED:OTP]");
                inc(counts, "OTP");
                i = dend;
                continue;
            }
        }
        if has_auth_kw
            && bytes[i].is_ascii_digit()
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'+'))
        {
            let mut d1 = i;
            while d1 < bytes.len() && bytes[d1].is_ascii_digit() {
                d1 += 1;
            }
            let len1 = d1 - i;
            if (len1 == 3 || len1 == 4)
                && d1 + 1 < bytes.len()
                && (bytes[d1] == b'-' || bytes[d1] == b' ')
                && bytes[d1 + 1].is_ascii_digit()
            {
                let mut d2 = d1 + 1;
                while d2 < bytes.len() && bytes[d2].is_ascii_digit() {
                    d2 += 1;
                }
                let len2 = d2 - (d1 + 1);
                if len2 == len1 && is_word_boundary_byte(bytes, d2) {
                    out.push_str("[REDACTED:OTP]");
                    inc(counts, "OTP");
                    i = d2;
                    continue;
                }
            }
            if (4..=8).contains(&len1) && is_word_boundary_byte(bytes, d1) {
                out.push_str("[REDACTED:OTP]");
                inc(counts, "OTP");
                i = d1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

const METADATA_KEYS: &[&str] = &[
    "package",
    "conversation_id",
    "id",
    "cls",
    "res_id",
    "format",
    "path",
    "op",
    "status",
    "code",
    "lease_id",
    "kind",
];

fn is_metadata_key(key: &str) -> bool {
    METADATA_KEYS.contains(&key)
}

pub fn scrub_text_with_context(
    input: &str,
    inherited_auth_ctx: bool,
) -> (String, BTreeMap<String, u32>) {
    let mut counts = BTreeMap::new();
    let step1 = scrub_pem_blocks(input, &mut counts);
    let step2 = scrub_jwts(&step1, &mut counts);
    let step3 = scrub_api_secrets(&step2, &mut counts);
    let step4 = scrub_luhn_pans(&step3, &mut counts);
    let step5 = scrub_otp_codes_with_context(&step4, inherited_auth_ctx, &mut counts);
    (step5, counts)
}

pub fn scrub_text(input: &str) -> (String, BTreeMap<String, u32>) {
    scrub_text_with_context(input, false)
}

fn value_contains_auth_context(value: &JsonValue, skip_metadata: bool) -> bool {
    match value {
        JsonValue::String(s) => contains_auth_context(s),
        JsonValue::Array(items) => items
            .iter()
            .any(|item| value_contains_auth_context(item, skip_metadata)),
        JsonValue::Object(members) => members.iter().any(|(k, v)| {
            if skip_metadata && is_metadata_key(k) {
                false
            } else {
                value_contains_auth_context(v, skip_metadata)
            }
        }),
        _ => false,
    }
}

fn object_direct_auth_context(members: &[(String, JsonValue)]) -> bool {
    members.iter().any(|(k, v)| {
        if is_metadata_key(k) {
            return false;
        }
        match v {
            JsonValue::String(s) => contains_auth_context(s),
            JsonValue::Array(items) if matches!(k.as_str(), "nodes" | "messages") => items
                .iter()
                .any(|item| value_contains_auth_context(item, true)),
            _ => false,
        }
    })
}

pub fn scrub_json_value(value: &JsonValue) -> (JsonValue, BTreeMap<String, u32>) {
    let mut totals = BTreeMap::new();
    let scrubbed = scrub_value_inner(value, false, &mut totals);
    (scrubbed, totals)
}

fn scrub_value_inner(
    value: &JsonValue,
    inherited_auth_ctx: bool,
    totals: &mut BTreeMap<String, u32>,
) -> JsonValue {
    match value {
        JsonValue::String(s) => {
            let (clean, counts) = scrub_text_with_context(s, inherited_auth_ctx);
            for (k, v) in counts {
                *totals.entry(k).or_insert(0) += v;
            }
            JsonValue::String(clean)
        }
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .map(|item| scrub_value_inner(item, inherited_auth_ctx, totals))
                .collect(),
        ),
        JsonValue::Object(members) => {
            let obj_auth_ctx = inherited_auth_ctx || object_direct_auth_context(members);
            JsonValue::Object(
                members
                    .iter()
                    .map(|(k, v)| {
                        let field_ctx = if is_metadata_key(k)
                            || matches!(k.as_str(), "notifications" | "threads")
                        {
                            false
                        } else if matches!(k.as_str(), "nodes" | "messages") {
                            obj_auth_ctx || value_contains_auth_context(v, true)
                        } else {
                            obj_auth_ctx
                        };
                        (k.clone(), scrub_value_inner(v, field_ctx, totals))
                    })
                    .collect(),
            )
        }
        other => other.clone(),
    }
}
