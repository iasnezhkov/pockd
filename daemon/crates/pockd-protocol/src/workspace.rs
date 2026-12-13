// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashSet};

use crate::json::{json_number, json_quote, parse_json, JsonValue, JSON_MAX_LENGTH};
use crate::protocol::is_valid_session_name;

pub const WORKSPACE_SNAPSHOT_SCHEMA: u32 = 1;
pub const WORKSPACE_SNAPSHOT_FILE: &str = "session-snapshot.json";
pub const MAX_WORKSPACE_TABS: usize = 16;
pub const MAX_WORKSPACE_CWD_BYTES: usize = 512;
pub const MAX_WORKSPACE_SCROLLBACK_LINES: usize = 200;
pub const MAX_WORKSPACE_SCROLLBACK_LINE_BYTES: usize = 1024;
pub const MAX_WORKSPACE_TOTAL_SCROLLBACK_BYTES: usize = 36864;
pub const MAX_WORKSPACE_WIRE_JSON_BYTES: usize = JSON_MAX_LENGTH - 64;
pub const MAX_WORKSPACE_SNAPSHOT_BYTES: usize = MAX_WORKSPACE_WIRE_JSON_BYTES;
pub const WORKSPACE_PERIODIC_INTERVAL_MS: i64 = 45000;

pub const ALLOWED_AGENTS: &[&str] = &["claude", "codex", "agy", "gemini", "opencode"];
pub const ALLOWED_TAB_COLORS: &[&str] = &["blue", "emerald", "amber", "rose", "violet", "cyan"];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkspaceTab {
    pub session: String,
    pub cwd: String,
    pub agent: String,
    pub agent_session_id: String,
    pub scrollback: Vec<String>,
    pub color: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSnapshot {
    pub schema: u32,
    pub saved_at: i64,
    pub active_tab: String,
    pub tabs: Vec<WorkspaceTab>,
}

impl Default for WorkspaceSnapshot {
    fn default() -> Self {
        Self {
            schema: WORKSPACE_SNAPSHOT_SCHEMA,
            saved_at: 0,
            active_tab: String::new(),
            tabs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceSnapshotAction {
    Get,
    Save {
        active_tab: String,
        tab_order: Vec<String>,
        tab_colors: Option<BTreeMap<String, String>>,
    },
    Clear,
}

pub fn is_allowed_agent(agent: &str) -> bool {
    ALLOWED_AGENTS.contains(&agent)
}

pub fn is_valid_tab_color(color: &str) -> bool {
    color.is_empty() || ALLOWED_TAB_COLORS.contains(&color)
}

pub fn is_valid_uuid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn is_valid_agent_session_id(agent: &str, id: &str) -> bool {
    if id.is_empty() {
        return true;
    }
    if agent == "claude" {
        return is_valid_uuid(id);
    }
    if !is_allowed_agent(agent) {
        return false;
    }
    let bytes = id.as_bytes();
    if bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

fn is_forbidden_char(ch: char) -> bool {
    let code = ch as u32;
    code < 0x20
        || code == 0x7F
        || (0x80..=0x9F).contains(&code)
        || code == 0x061C
        || (0x200B..=0x200F).contains(&code)
        || (0x2028..=0x202E).contains(&code)
        || (0x2066..=0x2069).contains(&code)
        || code == 0xFEFF
}

pub fn is_safe_cwd(cwd: &str) -> bool {
    if cwd.is_empty() || cwd.len() > MAX_WORKSPACE_CWD_BYTES || !cwd.starts_with('/') {
        return false;
    }
    if cwd.chars().any(is_forbidden_char) {
        return false;
    }
    for seg in cwd.split('/') {
        if seg == ".." {
            return false;
        }
    }
    true
}

const MAX_SGR_PARAM_BYTES: usize = 60;

fn is_safe_sgr_params(params: &[u8]) -> bool {
    params.len() <= MAX_SGR_PARAM_BYTES
        && params
            .iter()
            .all(|b| b.is_ascii_digit() || *b == b';' || *b == b':')
}

fn push_sanitized_text_chunk(
    chunk: &[u8],
    out: &mut String,
    has_visible_non_space: &mut bool,
) -> bool {
    let text = String::from_utf8_lossy(chunk);
    for ch in text.chars() {
        let clean = if ch == '\t' {
            ' '
        } else if is_forbidden_char(ch) {
            continue;
        } else {
            ch
        };
        if out.len() + clean.len_utf8() > MAX_WORKSPACE_SCROLLBACK_LINE_BYTES {
            return false;
        }
        if clean != ' ' {
            *has_visible_non_space = true;
        }
        out.push(clean);
    }
    true
}

pub fn sanitize_scrollback_line(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len().min(MAX_WORKSPACE_SCROLLBACK_LINE_BYTES));
    let mut has_visible_non_space = false;
    let mut chunk_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            if chunk_start < i
                && !push_sanitized_text_chunk(
                    &bytes[chunk_start..i],
                    &mut out,
                    &mut has_visible_non_space,
                )
            {
                chunk_start = bytes.len();
                break;
            }
            let esc_start = i;
            i += 1;
            if i >= bytes.len() {
                chunk_start = i;
                break;
            }
            match bytes[i] {
                b'[' => {
                    i += 1;
                    let param_start = i;
                    while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        let final_byte = bytes[i];
                        let params = &bytes[param_start..i];
                        i += 1;
                        if final_byte == b'm' && is_safe_sgr_params(params) {
                            let seq = &bytes[esc_start..i];
                            if out.len() + seq.len() <= MAX_WORKSPACE_SCROLLBACK_LINE_BYTES {
                                if let Ok(sgr) = std::str::from_utf8(seq) {
                                    out.push_str(sgr);
                                }
                            } else {
                                chunk_start = bytes.len();
                                break;
                            }
                        }
                    }
                }
                b']' | b'P' | b'X' | b'^' | b'_' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    i += 1;
                }
            }
            chunk_start = i;
            continue;
        }
        i += 1;
    }
    if chunk_start < bytes.len() {
        push_sanitized_text_chunk(&bytes[chunk_start..], &mut out, &mut has_visible_non_space);
    }
    if !has_visible_non_space {
        return String::new();
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

pub fn sanitize_scrollback(raw_text: &str) -> Vec<String> {
    let mut lines: Vec<String> = raw_text
        .split('\n')
        .map(|l| sanitize_scrollback_line(l.trim_end_matches('\r')))
        .collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.len() > MAX_WORKSPACE_SCROLLBACK_LINES {
        lines = lines.split_off(lines.len() - MAX_WORKSPACE_SCROLLBACK_LINES);
    }
    lines
}

pub fn enforce_scrollback_budget(tabs: &mut [WorkspaceTab]) {
    if tabs.is_empty() {
        return;
    }
    let per_tab_cap = (MAX_WORKSPACE_TOTAL_SCROLLBACK_BYTES / tabs.len()).max(512);
    for tab in tabs.iter_mut() {
        if tab.scrollback.len() > MAX_WORKSPACE_SCROLLBACK_LINES {
            let drop_count = tab.scrollback.len() - MAX_WORKSPACE_SCROLLBACK_LINES;
            tab.scrollback.drain(0..drop_count);
        }
        let mut total_bytes: usize = tab.scrollback.iter().map(|l| json_quote(l).len() + 1).sum();
        if total_bytes > per_tab_cap {
            let mut drop_count = 0usize;
            for line in &tab.scrollback {
                if total_bytes <= per_tab_cap {
                    break;
                }
                total_bytes = total_bytes.saturating_sub(json_quote(line).len() + 1);
                drop_count += 1;
            }
            if drop_count > 0 {
                tab.scrollback.drain(0..drop_count);
            }
        }
    }
}

pub fn fit_snapshot_to_wire_limit(snap: &mut WorkspaceSnapshot) {
    enforce_scrollback_budget(&mut snap.tabs);
    while serialize_snapshot(snap).len() > MAX_WORKSPACE_WIRE_JSON_BYTES {
        let Some((idx, _)) = snap
            .tabs
            .iter()
            .enumerate()
            .filter(|(_, t)| !t.scrollback.is_empty())
            .max_by_key(|(_, t)| {
                t.scrollback
                    .iter()
                    .map(|l| json_quote(l).len() + 1)
                    .sum::<usize>()
            })
        else {
            break;
        };
        let drop_n = (snap.tabs[idx].scrollback.len() / 4).max(1);
        snap.tabs[idx].scrollback.drain(0..drop_n);
    }
}

pub fn compute_claude_slug(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    out
}

fn path_basename(raw: &str) -> &str {
    let trimmed = raw.trim();
    match trimmed.rsplit_once('/') {
        Some((_, base)) => base,
        None => trimmed,
    }
}

pub fn detect_agent_from_comm(comm: &str) -> Option<&'static str> {
    let base = path_basename(comm);
    ALLOWED_AGENTS.iter().copied().find(|&agent| base == agent)
}

pub fn detect_agent_from_cmdline(argv: &[&str]) -> Option<(String, String)> {
    if argv.is_empty() {
        return None;
    }
    let mut matched_agent: Option<&'static str> = None;
    let mut agent_arg_idx = 0usize;

    let first_base = path_basename(argv[0]);
    if let Some(a) = detect_agent_from_comm(first_base) {
        matched_agent = Some(a);
        agent_arg_idx = 0;
    } else if matches!(
        first_base,
        "node" | "nodejs" | "bun" | "python" | "python3" | "env"
    ) {
        for (idx, &arg) in argv.iter().enumerate().skip(1).take(3) {
            if arg.starts_with('-') {
                continue;
            }
            if let Some(a) = detect_agent_from_comm(path_basename(arg)) {
                matched_agent = Some(a);
                agent_arg_idx = idx;
                break;
            }
        }
    }

    let agent = matched_agent?;
    let mut session_id = String::new();
    let rest = &argv[agent_arg_idx + 1..];
    let mut i = 0usize;
    while i < rest.len() {
        let token = rest[i];
        if (token == "--resume" || token == "-r") && i + 1 < rest.len() {
            let candidate = rest[i + 1];
            if is_valid_agent_session_id(agent, candidate) && !candidate.is_empty() {
                session_id = candidate.to_string();
                break;
            }
        } else if let Some(val) = token.strip_prefix("--resume=") {
            if is_valid_agent_session_id(agent, val) && !val.is_empty() {
                session_id = val.to_string();
                break;
            }
        } else if agent == "codex" && token == "resume" && i + 1 < rest.len() {
            let candidate = rest[i + 1];
            if candidate != "--last" && is_valid_agent_session_id(agent, candidate) {
                session_id = candidate.to_string();
                break;
            }
        } else if agent == "opencode"
            && (token == "--session" || token == "-s")
            && i + 1 < rest.len()
        {
            let candidate = rest[i + 1];
            if is_valid_agent_session_id(agent, candidate) && !candidate.is_empty() {
                session_id = candidate.to_string();
                break;
            }
        } else if agent == "opencode" {
            if let Some(val) = token.strip_prefix("--session=") {
                if is_valid_agent_session_id(agent, val) && !val.is_empty() {
                    session_id = val.to_string();
                    break;
                }
            }
        }
        i += 1;
    }
    Some((agent.to_string(), session_id))
}

pub fn order_tabs(tabs: Vec<WorkspaceTab>, preferred_order: &[String]) -> Vec<WorkspaceTab> {
    let mut by_name: Vec<(String, WorkspaceTab)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for tab in tabs {
        if !is_valid_session_name(&tab.session) || !seen.insert(tab.session.clone()) {
            continue;
        }
        by_name.push((tab.session.clone(), tab));
    }

    let mut ordered = Vec::with_capacity(by_name.len().min(MAX_WORKSPACE_TABS));
    let mut emitted: HashSet<String> = HashSet::new();
    for name in preferred_order {
        if ordered.len() >= MAX_WORKSPACE_TABS {
            break;
        }
        if emitted.contains(name) {
            continue;
        }
        if let Some((_, tab)) = by_name.iter().find(|(n, _)| n == name) {
            emitted.insert(name.clone());
            ordered.push(tab.clone());
        }
    }
    for (name, tab) in by_name {
        if ordered.len() >= MAX_WORKSPACE_TABS {
            break;
        }
        if emitted.insert(name) {
            ordered.push(tab);
        }
    }
    ordered
}

pub fn snapshots_semantically_equal(a: &WorkspaceSnapshot, b: &WorkspaceSnapshot) -> bool {
    a.active_tab == b.active_tab && a.tabs == b.tabs
}

pub fn serialize_tab(tab: &WorkspaceTab) -> String {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"session\":");
    out.push_str(&json_quote(&tab.session));
    out.push_str(",\"cwd\":");
    out.push_str(&json_quote(&tab.cwd));
    out.push_str(",\"agent\":");
    out.push_str(&json_quote(&tab.agent));
    out.push_str(",\"agent_session_id\":");
    out.push_str(&json_quote(&tab.agent_session_id));
    if !tab.color.is_empty() && is_valid_tab_color(&tab.color) {
        out.push_str(",\"color\":");
        out.push_str(&json_quote(&tab.color));
    }
    out.push_str(",\"scrollback\":[");
    for (idx, line) in tab.scrollback.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_quote(line));
    }
    out.push_str("]}");
    out
}

pub fn serialize_snapshot(snap: &WorkspaceSnapshot) -> String {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"schema\":");
    out.push_str(&json_number(WORKSPACE_SNAPSHOT_SCHEMA as i64));
    out.push_str(",\"saved_at\":");
    out.push_str(&json_number(snap.saved_at));
    out.push_str(",\"active_tab\":");
    out.push_str(&json_quote(&snap.active_tab));
    out.push_str(",\"tabs\":[");
    for (idx, tab) in snap.tabs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&serialize_tab(tab));
    }
    out.push_str("]}");
    out
}

pub fn serialize_restore_reply(tabs: &[WorkspaceTab], active_tab: &str) -> String {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"active_tab\":");
    out.push_str(&json_quote(active_tab));
    out.push_str(",\"restored\":[");
    for (idx, tab) in tabs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&serialize_tab(tab));
    }
    out.push_str("]}");
    out
}

fn parse_tab_json(value: &JsonValue) -> Result<WorkspaceTab, String> {
    let Some(fields) = value.as_object() else {
        return Err("workspace tab must be a json object".to_string());
    };
    let mut session = String::new();
    let mut cwd = String::new();
    let mut agent = String::new();
    let mut agent_session_id = String::new();
    let mut color = String::new();
    let mut scrollback = Vec::new();
    for (k, v) in fields {
        match k.as_str() {
            "session" => {
                session = v
                    .as_str()
                    .ok_or_else(|| "workspace tab session must be a string".to_string())?
                    .to_string();
            }
            "cwd" => {
                cwd = v
                    .as_str()
                    .ok_or_else(|| "workspace tab cwd must be a string".to_string())?
                    .to_string();
            }
            "agent" => {
                agent = v
                    .as_str()
                    .ok_or_else(|| "workspace tab agent must be a string".to_string())?
                    .to_string();
            }
            "agent_session_id" => {
                agent_session_id = v
                    .as_str()
                    .ok_or_else(|| "workspace tab agent_session_id must be a string".to_string())?
                    .to_string();
            }
            "color" => {
                color = v
                    .as_str()
                    .ok_or_else(|| "workspace tab color must be a string".to_string())?
                    .to_string();
            }
            "scrollback" => {
                let arr = v
                    .as_array()
                    .ok_or_else(|| "workspace tab scrollback must be an array".to_string())?;
                if arr.len() > MAX_WORKSPACE_SCROLLBACK_LINES {
                    return Err("workspace tab scrollback exceeds line limit".to_string());
                }
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| "scrollback entry must be a string".to_string())?;
                    scrollback.push(sanitize_scrollback_line(s));
                }
            }
            other => {
                return Err(format!("unknown workspace tab field {other}"));
            }
        }
    }
    if !is_valid_session_name(&session) {
        return Err("invalid session name in workspace snapshot".to_string());
    }
    if !is_safe_cwd(&cwd) {
        return Err("invalid cwd in workspace snapshot".to_string());
    }
    if !agent.is_empty() && !is_allowed_agent(&agent) {
        return Err(format!("disallowed agent {agent} in workspace snapshot"));
    }
    if !agent_session_id.is_empty()
        && (agent.is_empty() || !is_valid_agent_session_id(&agent, &agent_session_id))
    {
        return Err("invalid agent_session_id in workspace snapshot".to_string());
    }
    if !is_valid_tab_color(&color) {
        return Err("invalid color in workspace snapshot".to_string());
    }
    Ok(WorkspaceTab {
        session,
        cwd,
        agent,
        agent_session_id,
        scrollback,
        color,
    })
}

pub fn parse_snapshot(raw: &str) -> Result<WorkspaceSnapshot, String> {
    if raw.len() > MAX_WORKSPACE_SNAPSHOT_BYTES {
        return Err("workspace snapshot exceeds size limit".to_string());
    }
    let parsed = parse_json(raw)?;
    let Some(fields) = parsed.as_object() else {
        return Err("workspace snapshot must be a json object".to_string());
    };
    let mut schema: Option<u32> = None;
    let mut saved_at: i64 = 0;
    let mut active_tab = String::new();
    let mut tabs = Vec::new();

    for (k, v) in fields {
        match k.as_str() {
            "schema" => {
                let n = v
                    .as_number()
                    .ok_or_else(|| "workspace snapshot schema must be a number".to_string())?;
                if n != WORKSPACE_SNAPSHOT_SCHEMA as f64 {
                    return Err("unsupported workspace snapshot schema".to_string());
                }
                schema = Some(WORKSPACE_SNAPSHOT_SCHEMA);
            }
            "saved_at" => {
                let n = v
                    .as_number()
                    .ok_or_else(|| "workspace snapshot saved_at must be a number".to_string())?;
                if !n.is_finite() || n < 0.0 {
                    return Err("invalid saved_at in workspace snapshot".to_string());
                }
                saved_at = n as i64;
            }
            "active_tab" => {
                let s = v
                    .as_str()
                    .ok_or_else(|| "workspace snapshot active_tab must be a string".to_string())?;
                if !s.is_empty() && !is_valid_session_name(s) {
                    return Err("invalid active_tab in workspace snapshot".to_string());
                }
                active_tab = s.to_string();
            }
            "tabs" => {
                let arr = v
                    .as_array()
                    .ok_or_else(|| "workspace snapshot tabs must be an array".to_string())?;
                if arr.len() > MAX_WORKSPACE_TABS {
                    return Err("workspace snapshot exceeds tab limit".to_string());
                }
                let mut seen = HashSet::new();
                for item in arr {
                    let tab = parse_tab_json(item)?;
                    if !seen.insert(tab.session.clone()) {
                        return Err("duplicate session in workspace snapshot".to_string());
                    }
                    tabs.push(tab);
                }
            }
            other => {
                return Err(format!("unknown workspace snapshot field {other}"));
            }
        }
    }
    if schema != Some(WORKSPACE_SNAPSHOT_SCHEMA) {
        return Err("missing schema in workspace snapshot".to_string());
    }
    if !active_tab.is_empty() && !tabs.iter().any(|t| t.session == active_tab) {
        active_tab = tabs.first().map(|t| t.session.clone()).unwrap_or_default();
    }
    let mut snap = WorkspaceSnapshot {
        schema: WORKSPACE_SNAPSHOT_SCHEMA,
        saved_at,
        active_tab,
        tabs,
    };
    fit_snapshot_to_wire_limit(&mut snap);
    Ok(snap)
}

pub fn parse_snapshot_action(argument: &str) -> Result<WorkspaceSnapshotAction, String> {
    let trimmed = argument.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("get") {
        return Ok(WorkspaceSnapshotAction::Get);
    }
    if trimmed.eq_ignore_ascii_case("clear") {
        return Ok(WorkspaceSnapshotAction::Clear);
    }
    let (head, rest) = match trimmed.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    };
    if !head.eq_ignore_ascii_case("save") {
        return Err("expected WORKSPACE_SNAPSHOT [get|save [json]|clear]".to_string());
    }
    if rest.is_empty() {
        return Ok(WorkspaceSnapshotAction::Save {
            active_tab: String::new(),
            tab_order: Vec::new(),
            tab_colors: None,
        });
    }
    let parsed = parse_json(rest)?;
    let Some(fields) = parsed.as_object() else {
        return Err("WORKSPACE_SNAPSHOT save argument must be a json object".to_string());
    };
    let mut active_tab = String::new();
    let mut tab_order = Vec::new();
    let mut tab_colors: Option<BTreeMap<String, String>> = None;
    for (k, v) in fields {
        match k.as_str() {
            "active_tab" => {
                let s = v
                    .as_str()
                    .ok_or_else(|| "active_tab must be a string".to_string())?;
                if !s.is_empty() && !is_valid_session_name(s) {
                    return Err("invalid active_tab".to_string());
                }
                active_tab = s.to_string();
            }
            "tab_order" => {
                let arr = v
                    .as_array()
                    .ok_or_else(|| "tab_order must be an array".to_string())?;
                if arr.len() > MAX_WORKSPACE_TABS {
                    return Err("tab_order exceeds tab limit".to_string());
                }
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| "tab_order entry must be a string".to_string())?;
                    if !is_valid_session_name(s) {
                        return Err("invalid session name in tab_order".to_string());
                    }
                    tab_order.push(s.to_string());
                }
            }
            "tab_colors" => {
                let obj = v
                    .as_object()
                    .ok_or_else(|| "tab_colors must be a json object".to_string())?;
                if obj.len() > MAX_WORKSPACE_TABS {
                    return Err("tab_colors exceeds tab limit".to_string());
                }
                let mut parsed_colors = BTreeMap::new();
                for (name, val) in obj {
                    if !is_valid_session_name(name) {
                        return Err("invalid session name in tab_colors".to_string());
                    }
                    let color = val
                        .as_str()
                        .ok_or_else(|| "tab_colors value must be a string".to_string())?;
                    if !is_valid_tab_color(color) {
                        return Err("invalid color in tab_colors".to_string());
                    }
                    parsed_colors.insert(name.clone(), color.to_string());
                }
                tab_colors = Some(parsed_colors);
            }
            other => {
                return Err(format!("unknown field {other} in WORKSPACE_SNAPSHOT save"));
            }
        }
    }
    Ok(WorkspaceSnapshotAction::Save {
        active_tab,
        tab_order,
        tab_colors,
    })
}

pub fn parse_restore_options(argument: &str) -> Result<bool, String> {
    let trimmed = argument.trim();
    if trimmed.is_empty() {
        return Ok(true);
    }
    let parsed = parse_json(trimmed)?;
    let Some(fields) = parsed.as_object() else {
        return Err("WORKSPACE_RESTORE argument must be a json object".to_string());
    };
    let mut scrollback = true;
    for (k, v) in fields {
        match k.as_str() {
            "scrollback" => {
                scrollback = v
                    .as_bool()
                    .ok_or_else(|| "WORKSPACE_RESTORE scrollback must be a boolean".to_string())?;
            }
            other => {
                return Err(format!("unknown field {other} in WORKSPACE_RESTORE"));
            }
        }
    }
    Ok(scrollback)
}

pub fn format_restore_preview_bytes(scrollback: &[String]) -> Vec<u8> {
    if scrollback.is_empty() {
        return Vec::new();
    }
    let mut cleaned: Vec<String> = scrollback
        .iter()
        .take(MAX_WORKSPACE_SCROLLBACK_LINES)
        .map(|line| sanitize_scrollback_line(line))
        .collect();
    while cleaned.last().is_some_and(|line| line.is_empty()) {
        cleaned.pop();
    }
    if cleaned.is_empty() {
        return Vec::new();
    }
    let mut out = String::new();
    for clean in cleaned {
        let has_sgr = clean.contains('\x1b');
        out.push_str(&clean);
        if has_sgr && !clean.ends_with("\x1b[0m") && !clean.ends_with("\x1b[m") {
            out.push_str("\x1b[0m");
        }
        out.push('\n');
    }
    out.into_bytes()
}
