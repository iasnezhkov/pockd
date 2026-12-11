// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::json::{json_bool, json_number, json_quote};

pub const MAX_TOP_PROCESSES: usize = 3;
pub const MAX_PROCESS_COMM_BYTES: usize = 32;
pub const MAX_LISTENING_PORTS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerProcessStat {
    pub pid: i32,
    pub comm: String,
    pub rss_bytes: u64,
    pub cpu_tenths: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContainerStatsSnapshot {
    pub process_count: u32,
    pub cpu_cores: u32,
    pub cpu_tenths: u32,
    pub total_rss_bytes: u64,
    pub total_pss_bytes: i64,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub top: Vec<ContainerProcessStat>,
}

pub fn sanitize_comm(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_PROCESS_COMM_BYTES));
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch.is_ascii_control() || !ch.is_ascii() {
            pending_space = !out.is_empty();
            continue;
        }
        if ch == ' ' {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            if out.len() + 1 >= MAX_PROCESS_COMM_BYTES {
                break;
            }
            out.push(' ');
            pending_space = false;
        }
        if out.len() >= MAX_PROCESS_COMM_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

pub fn parse_proc_stat_line(line: &str) -> Option<(String, u64, u64)> {
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = sanitize_comm(&line[open + 1..close]);
    let rest = line[close + 1..].trim_start();
    let mut fields = rest.split_whitespace();
    let utime = fields.nth(11)?.parse::<u64>().ok()?;
    let stime = fields.next()?.parse::<u64>().ok()?;
    Some((comm, utime, stime))
}

pub fn parse_proc_statm_rss_bytes(line: &str, page_size: u64) -> Option<u64> {
    if page_size == 0 {
        return None;
    }
    let mut fields = line.split_whitespace();
    let _size = fields.next()?;
    let resident_pages = fields.next()?.parse::<u64>().ok()?;
    resident_pages.checked_mul(page_size)
}

pub fn parse_smaps_rollup_pss_bytes(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Pss:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return kb.checked_mul(1024);
        }
    }
    None
}

pub fn parse_meminfo_bytes(content: &str) -> (u64, u64) {
    let mut total = 0u64;
    let mut available = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                total = kb.saturating_mul(1024);
            }
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                available = kb.saturating_mul(1024);
            }
        }
    }
    (total, available)
}

pub fn compute_cpu_tenths(
    delta_ticks: u64,
    elapsed_ms: u64,
    ticks_per_sec: u64,
    cpu_cores: u32,
) -> u32 {
    if delta_ticks == 0 || elapsed_ms == 0 || ticks_per_sec == 0 {
        return 0;
    }
    let numerator = (delta_ticks as u128).saturating_mul(1_000_000u128);
    let denominator = (elapsed_ms as u128).saturating_mul(ticks_per_sec as u128);
    if denominator == 0 {
        return 0;
    }
    let tenths = numerator / denominator;
    let max_tenths = (cpu_cores.max(1) as u128).saturating_mul(1000u128);
    tenths.min(max_tenths) as u32
}

pub fn serialize_container_stats(stats: &ContainerStatsSnapshot) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("{\"process_count\":");
    out.push_str(&json_number(stats.process_count as i64));
    out.push_str(",\"cpu_cores\":");
    out.push_str(&json_number(stats.cpu_cores as i64));
    out.push_str(",\"cpu_tenths\":");
    out.push_str(&json_number(stats.cpu_tenths as i64));
    out.push_str(",\"total_rss_bytes\":");
    out.push_str(&json_number(
        stats.total_rss_bytes.min(i64::MAX as u64) as i64
    ));
    out.push_str(",\"total_pss_bytes\":");
    out.push_str(&json_number(stats.total_pss_bytes));
    out.push_str(",\"mem_total_bytes\":");
    out.push_str(&json_number(
        stats.mem_total_bytes.min(i64::MAX as u64) as i64
    ));
    out.push_str(",\"mem_available_bytes\":");
    out.push_str(&json_number(
        stats.mem_available_bytes.min(i64::MAX as u64) as i64
    ));
    out.push_str(",\"top\":[");
    for (idx, proc_stat) in stats.top.iter().take(MAX_TOP_PROCESSES).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"pid\":");
        out.push_str(&json_number(proc_stat.pid as i64));
        out.push_str(",\"comm\":");
        out.push_str(&json_quote(&sanitize_comm(&proc_stat.comm)));
        out.push_str(",\"rss_bytes\":");
        out.push_str(&json_number(proc_stat.rss_bytes.min(i64::MAX as u64) as i64));
        out.push_str(",\"cpu_tenths\":");
        out.push_str(&json_number(proc_stat.cpu_tenths as i64));
        out.push('}');
    }
    out.push_str("]}");
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcTcpEntry {
    pub proto: String,
    pub bind: String,
    pub loopback: bool,
    pub port: u16,
    pub inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningPort {
    pub port: u16,
    pub proto: String,
    pub bind: String,
    pub loopback: bool,
    pub pid: i32,
    pub comm: String,
}

pub fn parse_socket_inode(link_target: &str) -> Option<u64> {
    let rest = link_target.strip_prefix("socket:[")?;
    let digits = rest.strip_suffix(']')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&v| v > 0)
}

fn parse_proc_ipv4(hex: &str) -> Option<(String, bool)> {
    if hex.len() != 8 {
        return None;
    }
    let word = u32::from_str_radix(hex, 16).ok()?;
    let bytes = word.to_le_bytes();
    let addr = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
    Some((addr.to_string(), addr.is_loopback()))
}

fn parse_proc_ipv6(hex: &str) -> Option<(String, bool)> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for chunk in 0..4 {
        let part = &hex[chunk * 8..(chunk + 1) * 8];
        let word = u32::from_str_radix(part, 16).ok()?;
        let le = word.to_le_bytes();
        bytes[chunk * 4..chunk * 4 + 4].copy_from_slice(&le);
    }
    if bytes[..10] == [0u8; 10] && bytes[10] == 0xFF && bytes[11] == 0xFF {
        let v4 = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
        return Some((v4.to_string(), v4.is_loopback()));
    }
    let addr = Ipv6Addr::from(bytes);
    Some((addr.to_string(), addr.is_loopback()))
}

pub fn parse_proc_net_tcp(content: &str, ipv6: bool) -> Vec<ProcTcpEntry> {
    let proto = if ipv6 { "tcp6" } else { "tcp" };
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if !cols[3].eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((addr_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let parsed_addr = if ipv6 {
            parse_proc_ipv6(addr_hex)
        } else {
            parse_proc_ipv4(addr_hex)
        };
        let Some((bind, loopback)) = parsed_addr else {
            continue;
        };
        out.push(ProcTcpEntry {
            proto: proto.to_string(),
            bind,
            loopback,
            port,
            inode,
        });
    }
    out
}

pub fn serialize_listening_ports(ports: &[ListeningPort]) -> String {
    let mut out = String::with_capacity(128);
    out.push_str("{\"ports\":[");
    for (idx, item) in ports.iter().take(MAX_LISTENING_PORTS).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"port\":");
        out.push_str(&json_number(item.port as i64));
        out.push_str(",\"proto\":");
        out.push_str(&json_quote(&item.proto));
        out.push_str(",\"bind\":");
        out.push_str(&json_quote(&item.bind));
        out.push_str(",\"loopback\":");
        out.push_str(json_bool(item.loopback));
        out.push_str(",\"pid\":");
        out.push_str(&json_number(item.pid as i64));
        out.push_str(",\"comm\":");
        out.push_str(&json_quote(&sanitize_comm(&item.comm)));
        out.push('}');
    }
    out.push_str("]}");
    out
}
