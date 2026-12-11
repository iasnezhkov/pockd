// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

pub const FALLBACK_PRIMARY: &str = "8.8.8.8";
pub const FALLBACK_SECONDARY: &str = "1.1.1.1";
pub const MAX_SERVERS: usize = 4;

pub fn is_valid_ipv4(input: &str) -> bool {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return false;
    }
    let parts: Vec<&str> = input.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    for part in parts {
        let pb = part.as_bytes();
        if pb.is_empty() || pb.len() > 3 {
            return false;
        }
        if pb.len() > 1 && pb[0] == b'0' {
            return false;
        }
        let mut val: u16 = 0;
        for &b in pb {
            if !b.is_ascii_digit() {
                return false;
            }
            val = val * 10 + (b - b'0') as u16;
        }
        if val > 255 {
            return false;
        }
    }
    true
}

pub fn is_valid_zone_id(zone: &str) -> bool {
    let bytes = zone.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn count_hex_groups(slice: &str) -> Option<usize> {
    if slice.is_empty() {
        return Some(0);
    }
    let mut count = 0usize;
    for group in slice.split(':') {
        let gb = group.as_bytes();
        if gb.is_empty() || gb.len() > 4 || !gb.iter().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        count += 1;
    }
    Some(count)
}

fn is_valid_hex_group_address(addr: &str) -> bool {
    if let Some(pos) = addr.find("::") {
        if addr[pos + 1..].contains("::") {
            return false;
        }
        let head = &addr[..pos];
        let tail = &addr[pos + 2..];
        if head.ends_with(':') || tail.starts_with(':') {
            return false;
        }
        let (Some(h), Some(t)) = (count_hex_groups(head), count_hex_groups(tail)) else {
            return false;
        };
        h + t <= 7
    } else {
        if addr.starts_with(':') || addr.ends_with(':') {
            return false;
        }
        count_hex_groups(addr) == Some(8)
    }
}

pub fn is_valid_ipv6(input: &str) -> bool {
    if input.is_empty() || input.len() > 46 {
        return false;
    }
    let addr = if let Some(pct) = input.find('%') {
        let zone = &input[pct + 1..];
        if !is_valid_zone_id(zone) {
            return false;
        }
        &input[..pct]
    } else {
        input
    };
    if !addr.contains(':') {
        return false;
    }
    if let Some(last_colon) = addr.rfind(':') {
        let tail = &addr[last_colon + 1..];
        if tail.contains('.') {
            if !is_valid_ipv4(tail) {
                return false;
            }
            let rewritten = format!("{}0:0", &addr[..=last_colon]);
            return is_valid_hex_group_address(&rewritten);
        }
    }
    is_valid_hex_group_address(addr)
}

pub fn is_valid_ip(candidate: &str) -> bool {
    is_valid_ipv4(candidate) || is_valid_ipv6(candidate)
}

fn trim_dns_candidate(raw: &str) -> &str {
    raw.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '\0'))
}

pub fn select_servers<S: AsRef<str>>(candidates: &[S]) -> Vec<String> {
    let mut selected: Vec<String> = Vec::new();
    for raw in candidates {
        let trimmed = trim_dns_candidate(raw.as_ref());
        if !is_valid_ip(trimmed) {
            continue;
        }
        if selected.iter().any(|existing| existing == trimmed) {
            continue;
        }
        selected.push(trimmed.to_string());
        if selected.len() >= MAX_SERVERS {
            break;
        }
    }
    if selected.is_empty() {
        selected.push(FALLBACK_PRIMARY.to_string());
        selected.push(FALLBACK_SECONDARY.to_string());
    }
    selected
}

pub fn build_dns_candidate_list<S1: AsRef<str>, S2: AsRef<str>>(
    extra: &[S1],
    system_or_override: &[S2],
) -> Vec<String> {
    let mut combined: Vec<String> = Vec::with_capacity(extra.len() + system_or_override.len());
    for item in extra {
        combined.push(item.as_ref().to_string());
    }
    for item in system_or_override {
        combined.push(item.as_ref().to_string());
    }
    select_servers(&combined)
}

pub fn format_resolv_conf<S: AsRef<str>>(candidates: &[S]) -> String {
    let servers = select_servers(candidates);
    let mut out = String::new();
    for server in servers {
        out.push_str("nameserver ");
        out.push_str(&server);
        out.push('\n');
    }
    out.push_str("options timeout:1 attempts:2\n");
    out
}
