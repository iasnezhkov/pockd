// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

pub const JSON_MAX_DEPTH: usize = 32;
pub const JSON_MAX_LENGTH: usize = 65536;
pub const JSON_MAX_OBJECT_MEMBERS: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_number(&self) -> Option<f64> {
        match self {
            Self::Number(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        let v = self.as_number()?;
        if !v.is_finite() || v.fract() != 0.0 || v < i64::MIN as f64 || v > i64::MAX as f64 {
            return None;
        }
        Some(v as i64)
    }

    pub fn as_u64(&self) -> Option<u64> {
        let v = self.as_number()?;
        if !v.is_finite() || v.fract() != 0.0 || !(0.0..=9_007_199_254_740_991.0).contains(&v) {
            return None;
        }
        Some(v as u64)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(members) => Some(members.as_slice()),
            _ => None,
        }
    }

    pub fn find(&self, key: &str) -> Option<&JsonValue> {
        let members = self.as_object()?;
        members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0C => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            c if c < 0x20 || c == 0x7F => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(HEX[(c >> 4) as usize] as char);
                out.push(HEX[(c & 0x0F) as usize] as char);
            }
            _ => {}
        }
        if b >= 0x20 && b != 0x7F && b != b'"' && b != b'\\' {
            if b < 0x80 {
                out.push(b as char);
            } else {
                break;
            }
        }
    }
    if input.bytes().any(|b| b >= 0x80) {
        let mut utf8_out = String::with_capacity(input.len());
        for ch in input.chars() {
            match ch {
                '"' => utf8_out.push_str("\\\""),
                '\\' => utf8_out.push_str("\\\\"),
                '\u{0008}' => utf8_out.push_str("\\b"),
                '\u{000C}' => utf8_out.push_str("\\f"),
                '\n' => utf8_out.push_str("\\n"),
                '\r' => utf8_out.push_str("\\r"),
                '\t' => utf8_out.push_str("\\t"),
                c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
                    let b = c as u8;
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    utf8_out.push_str("\\u00");
                    utf8_out.push(HEX[(b >> 4) as usize] as char);
                    utf8_out.push(HEX[(b & 0x0F) as usize] as char);
                }
                c => utf8_out.push(c),
            }
        }
        return utf8_out;
    }
    out
}

pub fn json_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    out.push_str(&json_escape(input));
    out.push('"');
    out
}

pub fn json_bool(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

pub fn json_number(value: i64) -> String {
    value.to_string()
}

pub fn serialize_json_value(value: &JsonValue) -> String {
    let mut out = String::new();
    append_json_value(&mut out, value);
    out
}

fn append_json_value(out: &mut String, value: &JsonValue) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(json_bool(*b)),
        JsonValue::Number(n) => {
            if n.is_finite() {
                if n.fract() == 0.0
                    && *n >= -9_007_199_254_740_991.0
                    && *n <= 9_007_199_254_740_991.0
                {
                    out.push_str(&(*n as i64).to_string());
                } else {
                    out.push_str(&n.to_string());
                }
            } else {
                out.push_str("null");
            }
        }
        JsonValue::String(s) => out.push_str(&json_quote(s)),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                append_json_value(out, item);
            }
            out.push(']');
        }
        JsonValue::Object(members) => {
            out.push('{');
            for (idx, (k, v)) in members.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&json_quote(k));
                out.push(':');
                append_json_value(out, v);
            }
            out.push('}');
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    if input.len() > JSON_MAX_LENGTH {
        return Err("json document too large".to_string());
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing content after json value".to_string());
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > JSON_MAX_DEPTH {
            return Err("json nesting too deep".to_string());
        }
        self.skip_ws();
        let ch = self
            .peek()
            .ok_or_else(|| "unexpected end of json".to_string())?;
        match ch {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("invalid json literal".to_string()),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err("invalid json literal".to_string())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        self.skip_ws();
        let mut members: Vec<(String, JsonValue)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(members));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected json object key".to_string());
            }
            if members.len() >= JSON_MAX_OBJECT_MEMBERS {
                return Err("json object has too many members".to_string());
            }
            let key = self.parse_string()?;
            if members.iter().any(|(existing, _)| existing == &key) {
                return Err("duplicate json object key".to_string());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected colon in json object".to_string());
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            members.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(members));
                }
                None => return Err("unterminated json object".to_string()),
                _ => return Err("expected comma or closing brace in json object".to_string()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                None => return Err("unterminated json array".to_string()),
                _ => return Err("expected comma or closing bracket in json array".to_string()),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated json unicode escape".to_string());
        }
        let mut value: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid json unicode escape".to_string()),
            };
            value = (value << 4) | nibble;
        }
        self.pos += 4;
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("raw control character in json string".to_string());
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated json escape".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&unit) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err("unpaired json high surrogate".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid json low surrogate".to_string());
                            }
                            let cp =
                                0x10000 + (((unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid json unicode escape".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&unit) {
                            return Err("unexpected json low surrogate".to_string());
                        } else {
                            let ch = char::from_u32(unit as u32)
                                .ok_or_else(|| "invalid json unicode escape".to_string())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("invalid json string escape".to_string()),
                }
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid json string escape".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unterminated json string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated json string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid json number".to_string()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid json number fraction".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid json number exponent".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid json number".to_string())?;
        let parsed: f64 = slice
            .parse()
            .map_err(|_| "invalid json number".to_string())?;
        if !parsed.is_finite() {
            return Err("invalid json number".to_string());
        }
        Ok(JsonValue::Number(parsed))
    }
}
