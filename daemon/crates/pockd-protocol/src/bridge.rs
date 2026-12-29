// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::handoff::{
    validate_show_qr_payload, BRIEF_MODE, BUNDLE_MODE, MAX_EXPIRES_SECONDS, MIN_EXPIRES_SECONDS,
};
use crate::json::{json_quote, parse_json, JsonValue};
use crate::phone::{
    parse_phone_rpc_from_doc, parse_phone_rpc_poll_from_doc, PhoneRpcPollRequest, PhoneRpcRequest,
};
use crate::protocol::is_valid_session_name;

pub const MAX_URL_LENGTH: usize = 2048;
pub const MAX_TITLE_LENGTH: usize = 120;
pub const MAX_BODY_LENGTH: usize = 500;
pub const MAX_TAG_LENGTH: usize = 64;
pub const MAX_CHOICES: usize = 3;
pub const MAX_CHOICE_LENGTH: usize = 40;
pub const MAX_REPLY_LENGTH: usize = 500;
pub const MAX_CONTEXT_LENGTH: usize = 20000;
pub const CONTEXT_START_MARKER: &str = "<!-- pockd-context:start -->";
pub const CONTEXT_END_MARKER: &str = "<!-- pockd-context:end -->";
pub const CONTEXT_OPT_OUT_MARKER: &str = "<!-- pockd-context:off -->";
pub const MAX_KIT_PROBE_LENGTH: usize = 16384;
pub const MIN_ASK_TIMEOUT_SECONDS: i32 = 1;
pub const MAX_ASK_TIMEOUT_SECONDS: i32 = 3600;
pub const DEFAULT_ASK_TIMEOUT_SECONDS: i32 = 300;
pub const DEFAULT_SHOW_QR_EXPIRES_SECONDS: i32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeCommandKind {
    OpenUrl,
    Notify,
    KeepAwake,
    Ask,
    FocusApp,
    ShowQr,
    PhoneRpc,
    PhoneRpcPoll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepAwakeAction {
    On,
    Off,
    Status,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BridgeRequest {
    pub kind: BridgeCommandKind,
    pub url: String,
    pub has_url: bool,
    pub title: String,
    pub body: String,
    pub tag: String,
    pub has_tag: bool,
    pub action: KeepAwakeAction,
    pub choices: Vec<String>,
    pub allow_text: bool,
    pub timeout_sec: i32,
    pub session: String,
    pub has_session: bool,
    pub qr_mode: String,
    pub qr_payload: String,
    pub expires_sec: i32,
    pub phone_rpc: Option<PhoneRpcRequest>,
    pub phone_rpc_poll: Option<PhoneRpcPollRequest>,
}

impl Default for BridgeRequest {
    fn default() -> Self {
        Self {
            kind: BridgeCommandKind::OpenUrl,
            url: String::new(),
            has_url: false,
            title: String::new(),
            body: String::new(),
            tag: String::new(),
            has_tag: false,
            action: KeepAwakeAction::Status,
            choices: Vec::new(),
            allow_text: true,
            timeout_sec: DEFAULT_ASK_TIMEOUT_SECONDS,
            session: String::new(),
            has_session: false,
            qr_mode: String::new(),
            qr_payload: String::new(),
            expires_sec: DEFAULT_SHOW_QR_EXPIRES_SECONDS,
            phone_rpc: None,
            phone_rpc_poll: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BridgeReply {
    pub id: String,
    pub reply: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncContextRequest {
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    refill_per_second: f64,
    available: f64,
    last_refill_ms: i64,
    initialized: bool,
}

impl TokenBucket {
    pub fn new(capacity: f64, refill_per_second: f64) -> Self {
        Self {
            capacity,
            refill_per_second,
            available: capacity,
            last_refill_ms: 0,
            initialized: false,
        }
    }

    pub fn try_consume(&mut self, now_ms: i64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.last_refill_ms = now_ms;
            self.available = self.capacity;
        } else if now_ms > self.last_refill_ms {
            let elapsed_sec = (now_ms - self.last_refill_ms) as f64 / 1000.0;
            self.available =
                (self.available + elapsed_sec * self.refill_per_second).min(self.capacity);
            self.last_refill_ms = now_ms;
        }
        if self.available < 1.0 {
            return false;
        }
        self.available -= 1.0;
        true
    }
}

fn is_disallowed_text_codepoint(cp: u32) -> bool {
    (0x0080..=0x009F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2066..=0x2069).contains(&cp)
}

pub fn validate_scalars_bytes(
    bytes: &[u8],
    field: &str,
    allow_lf: bool,
    allow_cr: bool,
    allow_tab: bool,
) -> Result<(), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| format!("{field} is not valid UTF-8"))?;
    for ch in text.chars() {
        let cp = ch as u32;
        if cp == 0x0A {
            if !allow_lf {
                return Err(format!("{field} contains a control character"));
            }
            continue;
        }
        if cp == 0x0D {
            if !allow_cr {
                return Err(format!("{field} contains a control character"));
            }
            continue;
        }
        if cp == 0x09 {
            if !allow_tab {
                return Err(format!("{field} contains a control character"));
            }
            continue;
        }
        if cp < 0x20 || cp == 0x7F {
            return Err(format!("{field} contains a control character"));
        }
        if is_disallowed_text_codepoint(cp) {
            return Err(format!(
                "{field} contains a disallowed control or bidi codepoint"
            ));
        }
    }
    Ok(())
}

pub fn validate_text(
    text: &str,
    max_len: usize,
    field: &str,
    allow_newlines: bool,
) -> Result<(), String> {
    if text.len() > max_len {
        return Err(format!("{field} exceeds {max_len} characters"));
    }
    validate_scalars_bytes(text.as_bytes(), field, allow_newlines, false, false)
}

fn is_valid_url_port(port: &str) -> bool {
    if port.is_empty() || port.len() > 5 {
        return false;
    }
    let mut value: u32 = 0;
    for &b in port.as_bytes() {
        if !b.is_ascii_digit() {
            return false;
        }
        value = value * 10 + (b - b'0') as u32;
    }
    (1..=65535).contains(&value)
}

fn is_valid_registered_name(host: &str) -> bool {
    let bytes = host.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return false;
    }
    if bytes[0] == b'.' || bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    let mut prev_dot = false;
    for &b in bytes {
        let ok = b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
        if !ok {
            return false;
        }
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    true
}

fn has_non_empty_host(authority: &str) -> bool {
    if authority.is_empty() {
        return false;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return false;
        };
        if close == 0 {
            return false;
        }
        let inside = &after_open[..close];
        if !inside
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.' | b'%'))
        {
            return false;
        }
        let rest = &after_open[close + 1..];
        if rest.is_empty() {
            return true;
        }
        return rest.strip_prefix(':').is_some_and(is_valid_url_port);
    }
    let colon_count = authority.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        return false;
    }
    if let Some(colon) = authority.find(':') {
        let host = &authority[..colon];
        let port = &authority[colon + 1..];
        return is_valid_registered_name(host) && is_valid_url_port(port);
    }
    is_valid_registered_name(authority)
}

pub fn validate_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("url is empty".to_string());
    }
    if url.len() > MAX_URL_LENGTH {
        return Err(format!("url exceeds {MAX_URL_LENGTH} characters"));
    }
    let lower_prefix_len = if url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://") {
        7
    } else if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        8
    } else {
        return Err("url scheme must be http or https".to_string());
    };
    for &b in url.as_bytes() {
        if b <= 0x20
            || b >= 0x7F
            || matches!(
                b,
                b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            )
        {
            return Err("url contains a control, whitespace or unsafe character".to_string());
        }
    }
    let rest = &url[lower_prefix_len..];
    let authority_end = rest
        .bytes()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("url has no host".to_string());
    }
    if authority.contains('@') {
        return Err("url must not carry userinfo before the host".to_string());
    }
    if !has_non_empty_host(authority) {
        return Err("url has no host".to_string());
    }
    Ok(())
}

pub fn validate_tag(tag: &str) -> Result<(), String> {
    if tag.is_empty() {
        return Err("tag is empty".to_string());
    }
    if tag.len() > MAX_TAG_LENGTH {
        return Err(format!("tag exceeds {MAX_TAG_LENGTH} characters"));
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(
            "tag allows only letters, digits, dot, underscore, hyphen and colon".to_string(),
        );
    }
    Ok(())
}

fn reject_unknown_keys(doc: &JsonValue, allowed: &[&str]) -> Result<(), String> {
    if let Some(members) = doc.as_object() {
        for (k, _) in members {
            if !allowed.iter().any(|&a| a == k) {
                return Err(format!("unexpected field {k}"));
            }
        }
    }
    Ok(())
}

pub fn parse_request(raw_json: &str) -> Result<BridgeRequest, String> {
    let doc = parse_json(raw_json)?;
    if doc.as_object().is_none() {
        return Err("request must be a json object".to_string());
    }
    let cmd = doc
        .find("cmd")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string field cmd".to_string())?;
    let mut out = BridgeRequest::default();
    match cmd {
        "open_url" => {
            reject_unknown_keys(&doc, &["cmd", "url"])?;
            let url = doc
                .find("url")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing string field url".to_string())?;
            validate_url(url)?;
            out.kind = BridgeCommandKind::OpenUrl;
            out.url = url.to_string();
            out.has_url = true;
            Ok(out)
        }
        "notify" => {
            reject_unknown_keys(&doc, &["cmd", "title", "body", "url", "tag"])?;
            let title = doc
                .find("title")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing string field title".to_string())?;
            if title.is_empty() {
                return Err("title must have at least 1 character".to_string());
            }
            validate_text(title, MAX_TITLE_LENGTH, "title", false)?;
            out.kind = BridgeCommandKind::Notify;
            out.title = title.to_string();
            if let Some(v) = doc.find("body") {
                if !v.is_null() {
                    let body = v
                        .as_str()
                        .ok_or_else(|| "field body must be a string".to_string())?;
                    validate_text(body, MAX_BODY_LENGTH, "body", true)?;
                    out.body = body.to_string();
                }
            }
            if let Some(v) = doc.find("url") {
                if !v.is_null() {
                    let url = v
                        .as_str()
                        .ok_or_else(|| "field url must be a string".to_string())?;
                    validate_url(url)?;
                    out.url = url.to_string();
                    out.has_url = true;
                }
            }
            if let Some(v) = doc.find("tag") {
                if !v.is_null() {
                    let tag = v
                        .as_str()
                        .ok_or_else(|| "field tag must be a string".to_string())?;
                    validate_tag(tag)?;
                    out.tag = tag.to_string();
                    out.has_tag = true;
                }
            }
            Ok(out)
        }
        "keep_awake" => {
            reject_unknown_keys(&doc, &["cmd", "action"])?;
            let action = doc
                .find("action")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing string field action".to_string())?;
            out.kind = BridgeCommandKind::KeepAwake;
            out.action = match action {
                "on" => KeepAwakeAction::On,
                "off" => KeepAwakeAction::Off,
                "status" => KeepAwakeAction::Status,
                _ => return Err("action must be on, off or status".to_string()),
            };
            Ok(out)
        }
        "ask" => {
            reject_unknown_keys(
                &doc,
                &[
                    "cmd",
                    "title",
                    "body",
                    "choices",
                    "allow_text",
                    "timeout_sec",
                    "tag",
                    "session",
                ],
            )?;
            let title = doc
                .find("title")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing string field title".to_string())?;
            if title.is_empty() {
                return Err("title must have at least 1 character".to_string());
            }
            validate_text(title, MAX_TITLE_LENGTH, "title", false)?;
            out.kind = BridgeCommandKind::Ask;
            out.title = title.to_string();
            if let Some(v) = doc.find("body") {
                if !v.is_null() {
                    let body = v
                        .as_str()
                        .ok_or_else(|| "field body must be a string".to_string())?;
                    validate_text(body, MAX_BODY_LENGTH, "body", true)?;
                    out.body = body.to_string();
                }
            }
            if let Some(v) = doc.find("choices") {
                if !v.is_null() {
                    let items = v
                        .as_array()
                        .ok_or_else(|| "field choices must be an array".to_string())?;
                    if items.len() > MAX_CHOICES {
                        return Err(format!("choices cannot exceed {MAX_CHOICES} items"));
                    }
                    for item in items {
                        let choice = item
                            .as_str()
                            .ok_or_else(|| "each choice must be a string".to_string())?;
                        if choice.is_empty() {
                            return Err("choice must have at least 1 character".to_string());
                        }
                        validate_text(choice, MAX_CHOICE_LENGTH, "choice", false)?;
                        out.choices.push(choice.to_string());
                    }
                }
            }
            if let Some(v) = doc.find("allow_text") {
                if !v.is_null() {
                    out.allow_text = v
                        .as_bool()
                        .ok_or_else(|| "field allow_text must be a boolean".to_string())?;
                }
            }
            if !out.allow_text && out.choices.is_empty() {
                return Err("ask requires choices when allow_text is false".to_string());
            }
            if let Some(v) = doc.find("timeout_sec") {
                if !v.is_null() {
                    let n = v
                        .as_number()
                        .ok_or_else(|| "field timeout_sec must be an integer".to_string())?;
                    if !n.is_finite()
                        || n.fract() != 0.0
                        || n < MIN_ASK_TIMEOUT_SECONDS as f64
                        || n > MAX_ASK_TIMEOUT_SECONDS as f64
                    {
                        return Err(format!(
                            "timeout_sec must be an integer between {MIN_ASK_TIMEOUT_SECONDS} and {MAX_ASK_TIMEOUT_SECONDS}"
                        ));
                    }
                    out.timeout_sec = n as i32;
                }
            }
            if let Some(v) = doc.find("tag") {
                if !v.is_null() {
                    let tag = v
                        .as_str()
                        .ok_or_else(|| "field tag must be a string".to_string())?;
                    validate_tag(tag)?;
                    out.tag = tag.to_string();
                    out.has_tag = true;
                }
            }
            if let Some(v) = doc.find("session") {
                if !v.is_null() {
                    let session = v
                        .as_str()
                        .ok_or_else(|| "field session must be a string".to_string())?;
                    if !session.is_empty() {
                        if !is_valid_session_name(session) {
                            return Err("field session must be a valid session name".to_string());
                        }
                        out.session = session.to_string();
                        out.has_session = true;
                    }
                }
            }
            Ok(out)
        }
        "focus_app" => {
            reject_unknown_keys(&doc, &["cmd"])?;
            out.kind = BridgeCommandKind::FocusApp;
            Ok(out)
        }
        "show_qr" => {
            reject_unknown_keys(&doc, &["cmd", "mode", "payload", "title", "expires_sec"])?;
            let mode = doc
                .find("mode")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing string field mode".to_string())?;
            if mode != BRIEF_MODE && mode != BUNDLE_MODE {
                return Err("field mode must be brief or bundle".to_string());
            }
            let payload = doc
                .find("payload")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing string field payload".to_string())?;
            validate_show_qr_payload(payload)?;
            out.kind = BridgeCommandKind::ShowQr;
            out.qr_mode = mode.to_string();
            out.qr_payload = payload.to_string();
            if let Some(v) = doc.find("title") {
                if !v.is_null() {
                    let title = v
                        .as_str()
                        .ok_or_else(|| "field title must be a string".to_string())?;
                    validate_text(title, MAX_TITLE_LENGTH, "title", false)?;
                    out.title = title.to_string();
                }
            }
            if let Some(v) = doc.find("expires_sec") {
                if !v.is_null() {
                    let n = v
                        .as_number()
                        .ok_or_else(|| "field expires_sec must be a number".to_string())?;
                    if !n.is_finite()
                        || n.fract() != 0.0
                        || n < MIN_EXPIRES_SECONDS as f64
                        || n > MAX_EXPIRES_SECONDS as f64
                    {
                        return Err(format!(
                            "expires_sec must be an integer between {MIN_EXPIRES_SECONDS} and {MAX_EXPIRES_SECONDS}"
                        ));
                    }
                    out.expires_sec = n as i32;
                }
            }
            Ok(out)
        }
        "phone_rpc" => {
            let parsed = parse_phone_rpc_from_doc(&doc)?;
            out.kind = BridgeCommandKind::PhoneRpc;
            out.phone_rpc = Some(parsed);
            Ok(out)
        }
        "phone_rpc_poll" => {
            let parsed = parse_phone_rpc_poll_from_doc(&doc)?;
            out.kind = BridgeCommandKind::PhoneRpcPoll;
            out.phone_rpc_poll = Some(parsed);
            Ok(out)
        }
        _ => Err(
            "unsupported cmd, expected open_url, notify, keep_awake, ask, focus_app, show_qr, phone_rpc or phone_rpc_poll"
                .to_string(),
        ),
    }
}

pub fn parse_bridge_reply(raw_json: &str) -> Result<BridgeReply, String> {
    let doc = parse_json(raw_json)?;
    if doc.as_object().is_none() {
        return Err("reply must be a json object".to_string());
    }
    reject_unknown_keys(&doc, &["id", "reply"])?;
    let id = doc
        .find("id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string field id".to_string())?;
    validate_tag(id)?;
    let reply = doc
        .find("reply")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string field reply".to_string())?;
    if reply.is_empty() {
        return Err("reply must have at least 1 character".to_string());
    }
    validate_text(reply, MAX_REPLY_LENGTH, "reply", true)?;
    Ok(BridgeReply {
        id: id.to_string(),
        reply: reply.to_string(),
    })
}

pub fn parse_sync_context(raw_json: &str) -> Result<SyncContextRequest, String> {
    let doc = parse_json(raw_json)?;
    if doc.as_object().is_none() {
        return Err("context payload must be a json object".to_string());
    }
    reject_unknown_keys(&doc, &["content"])?;
    let content = doc
        .find("content")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string field content".to_string())?;
    if content.len() > MAX_CONTEXT_LENGTH {
        return Err(format!("context exceeds {MAX_CONTEXT_LENGTH} bytes"));
    }
    validate_scalars_bytes(content.as_bytes(), "context", true, true, true)?;
    if content.contains(CONTEXT_START_MARKER)
        || content.contains(CONTEXT_END_MARKER)
        || content.contains(CONTEXT_OPT_OUT_MARKER)
    {
        return Err("context must not contain a pockd-context marker".to_string());
    }
    let normalized = normalize_line_endings(content);
    Ok(SyncContextRequest {
        content: normalized,
    })
}

fn normalize_line_endings(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push('\n');
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            let rest = &input[i..];
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub fn parse_kit_probe_reply(raw_output: &str) -> Result<String, String> {
    let trimmed = raw_output.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
    if trimmed.is_empty() {
        return Err("kit probe produced no output".to_string());
    }
    if trimmed.len() > MAX_KIT_PROBE_LENGTH {
        return Err(format!(
            "kit probe output exceeds {MAX_KIT_PROBE_LENGTH} bytes"
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("kit probe output must be a single json line".to_string());
    }
    let doc = parse_json(trimmed)?;
    if doc.as_object().is_none() {
        return Err("kit probe output must be a json object".to_string());
    }
    match doc.find("schema") {
        Some(v) if v.as_number().is_some() => Ok(trimmed.to_string()),
        _ => Err("kit probe output has no schema field".to_string()),
    }
}

pub fn serialize_failure(message: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", json_quote(message))
}

pub fn serialize_success(fields: &[(&str, &str)]) -> String {
    let mut out = String::from("{\"ok\":true");
    for (k, raw_v) in fields {
        out.push(',');
        out.push_str(&json_quote(k));
        out.push(':');
        out.push_str(raw_v);
    }
    out.push('}');
    out
}
