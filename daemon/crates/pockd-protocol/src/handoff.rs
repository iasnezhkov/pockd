// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::protocol::{parse_bounded_unsigned, split_whitespace};

pub const HANDOFF_ID_LENGTH: usize = 16;
pub const MAX_BRIEF_BYTES: usize = 65536;
pub const MAX_BUNDLE_BYTES: usize = 8388608;
pub const MIN_SHOW_QR_PAYLOAD: usize = 16;
pub const MAX_SHOW_QR_PAYLOAD: usize = 2800;
pub const MAX_POINTER_PAYLOAD: usize = 512;
pub const MIN_EXPIRES_SECONDS: i32 = 1;
pub const MAX_EXPIRES_SECONDS: i32 = 300;
pub const QR_PREFIX: &str = "PKD1:";
pub const TEXT_PREFIX: &str = "PKD1B:";
pub const POINTER_PREFIX: &str = "pockd-handoff://v1/";
pub const BRIEF_MODE: &str = "brief";
pub const BUNDLE_MODE: &str = "bundle";
pub const BRIEF_SUFFIX: &str = ".json";
pub const BUNDLE_SUFFIX: &str = ".pkdz";
pub const HANDOFF_RELATIVE_DIR: &str = ".cache/pockd/handoff";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffKind {
    Brief,
    Bundle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffWriteRequest {
    pub id: String,
    pub kind: HandoffKind,
    pub size: usize,
    pub file_name: String,
}

pub fn is_valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() != HANDOFF_ID_LENGTH {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn parse_write(argument: &str) -> Result<HandoffWriteRequest, String> {
    let words = split_whitespace(argument);
    if words.len() != 3 {
        return Err("expected HANDOFF_WRITE <id> <brief|bundle> <bytes>".to_string());
    }
    if !is_valid_id(words[0]) {
        return Err("handoff id must be exactly 16 lower-case hex characters".to_string());
    }
    let (kind, cap, suffix) = match words[1] {
        BRIEF_MODE => (HandoffKind::Brief, MAX_BRIEF_BYTES, BRIEF_SUFFIX),
        BUNDLE_MODE => (HandoffKind::Bundle, MAX_BUNDLE_BYTES, BUNDLE_SUFFIX),
        _ => return Err("handoff kind must be brief or bundle".to_string()),
    };
    let size = match parse_bounded_unsigned(words[2], cap as u64) {
        Some(v) if v > 0 => v as usize,
        _ => return Err(format!("handoff size must be between 1 and {cap} bytes")),
    };
    Ok(HandoffWriteRequest {
        id: words[0].to_string(),
        kind,
        size,
        file_name: format!("{}{}", words[0], suffix),
    })
}

fn is_base45_byte(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'A'..=b'Z'
            | b' '
            | b'$'
            | b'%'
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'/'
            | b':'
    )
}

fn is_base64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_safe_pointer_byte(b: u8) -> bool {
    if !(0x21..=0x7E).contains(&b) {
        return false;
    }
    !matches!(
        b,
        b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
    )
}

pub fn validate_show_qr_payload(payload: &str) -> Result<(), String> {
    if payload.len() < MIN_SHOW_QR_PAYLOAD {
        return Err(format!(
            "payload must be at least {MIN_SHOW_QR_PAYLOAD} bytes"
        ));
    }
    if payload.len() > MAX_SHOW_QR_PAYLOAD {
        return Err(format!("payload exceeds {MAX_SHOW_QR_PAYLOAD} bytes"));
    }
    if let Some(rest) = payload.strip_prefix(QR_PREFIX) {
        if !rest.bytes().all(is_base45_byte) {
            return Err("payload leaves the rfc 9285 base45 alphabet".to_string());
        }
        return Ok(());
    }
    if let Some(rest) = payload.strip_prefix(TEXT_PREFIX) {
        if !rest.bytes().all(is_base64url_byte) {
            return Err("payload leaves the base64url alphabet".to_string());
        }
        return Ok(());
    }
    if payload.starts_with(POINTER_PREFIX) {
        if payload.len() > MAX_POINTER_PAYLOAD {
            return Err(format!(
                "pointer payload exceeds {MAX_POINTER_PAYLOAD} bytes"
            ));
        }
        if !payload.bytes().all(is_safe_pointer_byte) {
            return Err("pointer payload contains an unsafe or non printable byte".to_string());
        }
        return Ok(());
    }
    Err("payload must start with PKD1:, PKD1B: or pockd-handoff://v1/".to_string())
}
