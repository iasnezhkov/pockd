// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::time::{SystemTime, UNIX_EPOCH};

pub const FRAME_HEADER_SIZE: usize = 5;
pub const MAX_FRAME_PAYLOAD: usize = 1048576;
pub const MAX_CONTROL_LINE: usize = 65536;
pub const MAX_TERMINAL_COLS: u16 = 1000;
pub const MAX_TERMINAL_ROWS: u16 = 1000;
pub const MAX_SESSION_NAME_LENGTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Data = 0x01,
    Resize = 0x02,
    Heartbeat = 0x03,
    Exit = 0x04,
    Error = 0x05,
}

impl FrameType {
    pub fn from_byte(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::Data),
            0x02 => Some(Self::Resize),
            0x03 => Some(Self::Heartbeat),
            0x04 => Some(Self::Exit),
            0x05 => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameDecodeStatus {
    Ok,
    NeedMore,
    InvalidType,
    PayloadTooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub payload: Vec<u8>,
}

impl Default for Frame {
    fn default() -> Self {
        Self {
            frame_type: FrameType::Data,
            payload: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControlCommand {
    pub verb: String,
    pub argument: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachRequest {
    pub session: String,
    pub cols: u16,
    pub rows: u16,
}

impl Default for AttachRequest {
    fn default() -> Self {
        Self {
            session: String::new(),
            cols: 80,
            rows: 24,
        }
    }
}

pub fn is_valid_frame_type(raw: u8) -> bool {
    FrameType::from_byte(raw).is_some()
}

pub fn encode_frame(frame_type: FrameType, payload: &[u8]) -> Vec<u8> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Vec::new();
    }
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(FRAME_HEADER_SIZE + payload.len());
    out.push(frame_type as u8);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn encode_data_frame(payload: &[u8]) -> Vec<u8> {
    encode_frame(FrameType::Data, payload)
}

pub fn encode_heartbeat_frame() -> Vec<u8> {
    encode_frame(FrameType::Heartbeat, &[])
}

pub fn encode_resize_frame(cols: u16, rows: u16) -> Vec<u8> {
    let mut payload = [0u8; 4];
    payload[0..2].copy_from_slice(&cols.to_be_bytes());
    payload[2..4].copy_from_slice(&rows.to_be_bytes());
    encode_frame(FrameType::Resize, &payload)
}

pub fn encode_exit_frame(code: i32) -> Vec<u8> {
    let payload = (code as u32).to_be_bytes();
    encode_frame(FrameType::Exit, &payload)
}

pub fn encode_error_frame(message: &str) -> Vec<u8> {
    let bytes = message.as_bytes();
    let capped = if bytes.len() > MAX_FRAME_PAYLOAD {
        &bytes[..MAX_FRAME_PAYLOAD]
    } else {
        bytes
    };
    encode_frame(FrameType::Error, capped)
}

pub fn decode_frame(buffer: &mut Vec<u8>, out: &mut Frame) -> FrameDecodeStatus {
    if buffer.len() < FRAME_HEADER_SIZE {
        return FrameDecodeStatus::NeedMore;
    }
    let Some(frame_type) = FrameType::from_byte(buffer[0]) else {
        return FrameDecodeStatus::InvalidType;
    };
    let payload_len = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
    if payload_len > MAX_FRAME_PAYLOAD {
        return FrameDecodeStatus::PayloadTooLarge;
    }
    let total = FRAME_HEADER_SIZE + payload_len;
    if buffer.len() < total {
        return FrameDecodeStatus::NeedMore;
    }
    out.frame_type = frame_type;
    out.payload.clear();
    out.payload
        .extend_from_slice(&buffer[FRAME_HEADER_SIZE..total]);
    buffer.drain(0..total);
    FrameDecodeStatus::Ok
}

pub fn parse_resize_payload(payload: &[u8]) -> Option<(u16, u16)> {
    if payload.len() != 4 {
        return None;
    }
    let cols = u16::from_be_bytes([payload[0], payload[1]]);
    let rows = u16::from_be_bytes([payload[2], payload[3]]);
    if cols == 0 || rows == 0 || cols > MAX_TERMINAL_COLS || rows > MAX_TERMINAL_ROWS {
        return None;
    }
    Some((cols, rows))
}

pub fn parse_exit_payload(payload: &[u8]) -> Option<i32> {
    if payload.len() != 4 {
        return None;
    }
    Some(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as i32)
}

pub fn is_ascii_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C)
}

pub fn trim_ascii(input: &str) -> &str {
    let bytes = input.as_bytes();
    let mut start = 0;
    while start < bytes.len() && is_ascii_space(bytes[start]) {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && is_ascii_space(bytes[end - 1]) {
        end -= 1;
    }
    &input[start..end]
}

pub fn parse_control_command(line: &str) -> ControlCommand {
    let trimmed = trim_ascii(line);
    let bytes = trimmed.as_bytes();
    let mut split = 0;
    while split < bytes.len() && !is_ascii_space(bytes[split]) {
        split += 1;
    }
    let verb = trimmed[..split].to_ascii_uppercase();
    let argument = trim_ascii(&trimmed[split..]).to_string();
    ControlCommand { verb, argument }
}

pub fn split_whitespace(input: &str) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && is_ascii_space(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && !is_ascii_space(bytes[i]) {
            i += 1;
        }
        if i > start {
            parts.push(&input[start..i]);
        }
    }
    parts
}

pub fn parse_bounded_unsigned(text: &str, max_value: u64) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 10 {
        return None;
    }
    let mut value: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((b - b'0') as u64)?;
        if value > max_value {
            return None;
        }
    }
    Some(value)
}

pub fn is_valid_session_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SESSION_NAME_LENGTH {
        return false;
    }
    if bytes[0] == b'-' || bytes[0] == b'.' {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

pub fn parse_attach_argument(argument: &str) -> Result<AttachRequest, String> {
    let words = split_whitespace(argument);
    if words.len() != 3 {
        return Err("expected ATTACH <session> <cols> <rows>".to_string());
    }
    if !is_valid_session_name(words[0]) {
        return Err("invalid session name".to_string());
    }
    let cols = match parse_bounded_unsigned(words[1], MAX_TERMINAL_COLS as u64) {
        Some(v) if v > 0 => v as u16,
        _ => return Err("invalid cols".to_string()),
    };
    let rows = match parse_bounded_unsigned(words[2], MAX_TERMINAL_ROWS as u64) {
        Some(v) if v > 0 => v as u16,
        _ => return Err("invalid rows".to_string()),
    };
    Ok(AttachRequest {
        session: words[0].to_string(),
        cols,
        rows,
    })
}

pub fn sanitize_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(480));
    for ch in message.chars() {
        if out.len() >= 480 {
            break;
        }
        let cp = ch as u32;
        let sanitized = if cp < 0x20 || cp == 0x7F { ' ' } else { ch };
        if out.len() + sanitized.len_utf8() > 480 {
            break;
        }
        out.push(sanitized);
    }
    if out.is_empty() {
        return "unspecified error".to_string();
    }
    out
}

pub fn sanitize_diagnostic(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(512));
    for &b in raw.as_bytes() {
        if out.len() >= 512 {
            break;
        }
        if (0x20..0x7F).contains(&b) {
            out.push(b as char);
        } else {
            out.push(' ');
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

pub fn monotonic_ms_now() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    #[allow(clippy::unnecessary_cast)]
    let secs = ts.tv_sec as i64;
    #[allow(clippy::unnecessary_cast)]
    let nanos = ts.tv_nsec as i64;
    secs.saturating_mul(1000).saturating_add(nanos / 1_000_000)
}

pub fn epoch_seconds_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct LineReader {
    max_line_length: usize,
    buffer: Vec<u8>,
}

impl LineReader {
    pub fn new(max_line_length: usize) -> Self {
        Self {
            max_line_length,
            buffer: Vec::new(),
        }
    }

    pub fn append(&mut self, data: &[u8]) -> bool {
        self.buffer.extend_from_slice(data);
        let mut segment_start = 0usize;
        while let Some(rel) = self.buffer[segment_start..]
            .iter()
            .position(|&b| b == b'\n')
        {
            if rel > self.max_line_length {
                return false;
            }
            segment_start += rel + 1;
        }
        self.buffer.len() - segment_start <= self.max_line_length
    }

    pub fn next_line(&mut self) -> Option<String> {
        let nl = self.buffer.iter().position(|&b| b == b'\n')?;
        let end = if nl > 0 && self.buffer[nl - 1] == b'\r' {
            nl - 1
        } else {
            nl
        };
        let line = String::from_utf8_lossy(&self.buffer[..end]).into_owned();
        self.buffer.drain(0..=nl);
        Some(line)
    }

    pub fn take_remainder(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buffer)
    }

    pub fn restore_remainder(&mut self, remainder: Vec<u8>) -> bool {
        let mut combined = remainder;
        combined.extend_from_slice(&self.buffer);
        self.buffer.clear();
        self.append(&combined)
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }
}
