// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::collections::VecDeque;
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, CString};

use pockd_protocol::mount_plan::join_path;
use pockd_protocol::protocol::is_valid_session_name;
#[cfg(any(target_os = "linux", target_os = "android"))]
use pockd_protocol::workspace::detect_agent_from_comm;
use pockd_protocol::workspace::{
    compute_claude_slug, fit_snapshot_to_wire_limit, is_safe_cwd, is_valid_uuid, parse_snapshot,
    serialize_snapshot, WorkspaceSnapshot, MAX_WORKSPACE_SNAPSHOT_BYTES, WORKSPACE_SNAPSHOT_FILE,
};

use crate::fs_ops::{
    open_rootfs_root, open_subtree_no_follow, read_bounded_file_at, write_file_atomic,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedPane {
    pub session: String,
    pub cwd: String,
    pub command: String,
    pub pid: i32,
    pub active: bool,
    pub pane_id: String,
}

pub fn is_valid_pane_id(raw: &str) -> bool {
    let Some(digits) = raw.strip_prefix('%') else {
        return false;
    };
    !digits.is_empty() && digits.len() <= 10 && digits.bytes().all(|b| b.is_ascii_digit())
}

pub fn load_workspace_snapshot(state_dir: &str) -> Result<Option<WorkspaceSnapshot>, String> {
    if state_dir.is_empty() {
        return Ok(None);
    }
    let cdir =
        CString::new(state_dir).map_err(|_| format!("invalid state directory {state_dir}"))?;
    let dir_fd = unsafe {
        libc::open(
            cdir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(format!("cannot open state directory {state_dir}: {err}"));
    }
    let read_res = read_bounded_file_at(
        dir_fd,
        WORKSPACE_SNAPSHOT_FILE,
        WORKSPACE_SNAPSHOT_FILE,
        MAX_WORKSPACE_SNAPSHOT_BYTES,
    );
    unsafe { libc::close(dir_fd) };
    let Some(bytes) = read_res? else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "workspace snapshot is not valid utf-8".to_string())?;
    let snap = parse_snapshot(text)?;
    Ok(Some(snap))
}

pub fn save_workspace_snapshot(state_dir: &str, snap: &WorkspaceSnapshot) -> Result<(), String> {
    if state_dir.is_empty() {
        return Err("state directory is not configured".to_string());
    }
    let mut normalized = snap.clone();
    fit_snapshot_to_wire_limit(&mut normalized);
    let json = serialize_snapshot(&normalized);
    if json.len() > MAX_WORKSPACE_SNAPSHOT_BYTES {
        return Err("workspace snapshot exceeds size limit".to_string());
    }
    let path = join_path(state_dir, WORKSPACE_SNAPSHOT_FILE);
    write_file_atomic(&path, json.as_bytes(), 0o600)
        .map_err(|e| format!("cannot save workspace snapshot: {e}"))
}

pub fn clear_workspace_snapshot(state_dir: &str) -> Result<(), String> {
    if state_dir.is_empty() {
        return Ok(());
    }
    let cdir =
        CString::new(state_dir).map_err(|_| format!("invalid state directory {state_dir}"))?;
    let dir_fd = unsafe {
        libc::open(
            cdir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(format!("cannot open state directory {state_dir}: {err}"));
    }
    let cname = CString::new(WORKSPACE_SNAPSHOT_FILE).unwrap();
    let rc = unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), 0) };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(dir_fd) };
    if rc != 0 && err.raw_os_error() != Some(libc::ENOENT) {
        return Err(format!("cannot remove workspace snapshot: {err}"));
    }
    Ok(())
}

pub fn parse_tmux_panes_output(raw: &str, fallback_home: &str) -> Vec<CapturedPane> {
    let mut order: Vec<String> = Vec::new();
    let mut chosen: BTreeMap<String, CapturedPane> = BTreeMap::new();
    for line in raw.lines() {
        let mut parts = line.split('\t');
        let Some(session_raw) = parts.next() else {
            continue;
        };
        let session = session_raw.trim();
        if !is_valid_session_name(session) {
            continue;
        }
        let cwd_raw = parts.next().unwrap_or("").trim();
        let cwd = if is_safe_cwd(cwd_raw) {
            cwd_raw.to_string()
        } else if is_safe_cwd(fallback_home) {
            fallback_home.to_string()
        } else {
            "/".to_string()
        };
        let command = parts.next().unwrap_or("").trim().to_string();
        let pid = parts
            .next()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(0);
        let win_active = parts.next().map(|s| s.trim() == "1").unwrap_or(false);
        let pane_active = parts.next().map(|s| s.trim() == "1").unwrap_or(false);
        let pane_id_raw = parts.next().unwrap_or("").trim();
        let pane_id = if is_valid_pane_id(pane_id_raw) {
            pane_id_raw.to_string()
        } else {
            String::new()
        };
        let active = win_active && pane_active;

        let candidate = CapturedPane {
            session: session.to_string(),
            cwd,
            command,
            pid,
            active,
            pane_id,
        };
        match chosen.get(session) {
            None => {
                order.push(session.to_string());
                chosen.insert(session.to_string(), candidate);
            }
            Some(existing) if !existing.active && active => {
                chosen.insert(session.to_string(), candidate);
            }
            _ => {}
        }
    }
    order
        .into_iter()
        .filter_map(|name| chosen.remove(&name))
        .collect()
}

pub fn prioritize_panes(panes: Vec<CapturedPane>, preferred_order: &[String]) -> Vec<CapturedPane> {
    let mut by_session: BTreeMap<String, CapturedPane> = BTreeMap::new();
    let mut original_order: Vec<String> = Vec::with_capacity(panes.len());
    for pane in panes {
        if !by_session.contains_key(&pane.session) {
            original_order.push(pane.session.clone());
            by_session.insert(pane.session.clone(), pane);
        }
    }
    let mut out = Vec::with_capacity(by_session.len());
    let mut emitted: HashSet<String> = HashSet::new();
    for name in preferred_order {
        if let Some(pane) = by_session.remove(name) {
            emitted.insert(name.clone());
            out.push(pane);
        }
    }
    for name in original_order {
        if !emitted.contains(&name) {
            if let Some(pane) = by_session.remove(&name) {
                out.push(pane);
            }
        }
    }
    out
}

pub fn find_latest_claude_session_under(root_dir: &str, relative_home: &str, cwd: &str) -> String {
    let Ok((root_fd, root_dev)) = open_rootfs_root(root_dir) else {
        return String::new();
    };
    let slug = compute_claude_slug(cwd);
    let rel_base = relative_home.trim_start_matches('/');
    let rel_path = if rel_base.is_empty() {
        format!(".claude/projects/{slug}")
    } else {
        format!("{rel_base}/.claude/projects/{slug}")
    };
    let dir_res = open_subtree_no_follow(root_fd, &rel_path, false, false, 0, 0, true, root_dev);
    unsafe { libc::close(root_fd) };
    let Ok(Some(proj_fd)) = dir_res else {
        return String::new();
    };
    let dir = unsafe { libc::fdopendir(proj_fd) };
    if dir.is_null() {
        unsafe { libc::close(proj_fd) };
        return String::new();
    }
    let dir_fd = unsafe { libc::dirfd(dir) };
    let mut best_id = String::new();
    let mut best_mtime: (i64, i64) = (-1, -1);
    let mut inspected = 0usize;
    while inspected < 1024 {
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            break;
        }
        let cname = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let Ok(name) = cname.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        inspected += 1;
        let Some(stem) = name.strip_suffix(".jsonl") else {
            continue;
        };
        if !is_valid_uuid(stem) {
            continue;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0
            || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        {
            continue;
        }
        #[allow(clippy::unnecessary_cast)]
        let mtime = (st.st_mtime as i64, st.st_mtime_nsec as i64);
        if mtime >= best_mtime {
            best_mtime = mtime;
            best_id = stem.to_string();
        }
    }
    unsafe { libc::closedir(dir) };
    best_id
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_proc_cmdline(pid: libc::pid_t) -> Vec<String> {
    let Ok(bytes) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct ContainerProcMeta {
    pub pid: i32,
    pub ppid: i32,
    pub container_ns_pid: i32,
    pub is_container_root_ns: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_proc_meta(pid: libc::pid_t, pid_ns_active: bool) -> ContainerProcMeta {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return ContainerProcMeta {
            pid,
            ppid: 0,
            container_ns_pid: 0,
            is_container_root_ns: false,
        };
    };
    let mut ppid = 0i32;
    let mut container_ns_pid = if pid_ns_active { 0 } else { pid };
    let mut is_container_root_ns = !pid_ns_active;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.trim().parse::<i32>().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("NSpid:") {
            let cols: Vec<i32> = rest
                .split_whitespace()
                .filter_map(|s| s.parse::<i32>().ok())
                .collect();
            if pid_ns_active {
                if cols.len() >= 2 {
                    container_ns_pid = cols[1];
                    is_container_root_ns = cols.len() == 2;
                }
            } else if let Some(&first) = cols.first() {
                container_ns_pid = first;
                is_container_root_ns = cols.len() == 1;
            }
        }
    }
    ContainerProcMeta {
        pid,
        ppid,
        container_ns_pid,
        is_container_root_ns,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn snapshot_container_proc_meta(
    mnt_ns_dev: libc::dev_t,
    mnt_ns_ino: libc::ino_t,
    supervisor_pid: libc::pid_t,
    container_pid: libc::pid_t,
    pid_ns_active: bool,
) -> Vec<ContainerProcMeta> {
    let procs = crate::linux_ns::scan_container_processes(
        mnt_ns_dev,
        mnt_ns_ino,
        supervisor_pid,
        container_pid,
        true,
    );
    procs
        .into_iter()
        .map(|pid| read_proc_meta(pid, pid_ns_active))
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn detect_pane_agent_linux(
    proc_meta: &[ContainerProcMeta],
    pane_ns_pid: i32,
    pane_comm: &str,
    mount_point: &str,
    container_home: &str,
    cwd: &str,
) -> (String, String) {
    let mut detected_agent = String::new();
    let mut detected_id = String::new();

    if pane_ns_pid > 0 {
        let host_pane_pid = proc_meta
            .iter()
            .find(|m| m.is_container_root_ns && m.container_ns_pid == pane_ns_pid)
            .map(|m| m.pid)
            .unwrap_or(0);

        if host_pane_pid > 0 {
            let mut visited: HashSet<i32> = HashSet::new();
            let mut queue: VecDeque<i32> = VecDeque::new();
            let mut descendants: Vec<i32> = Vec::new();
            visited.insert(host_pane_pid);
            queue.push_back(host_pane_pid);
            while let Some(parent) = queue.pop_front() {
                if descendants.len() >= 64 {
                    break;
                }
                for m in proc_meta {
                    if m.ppid == parent && visited.insert(m.pid) {
                        descendants.push(m.pid);
                        queue.push_back(m.pid);
                        if descendants.len() >= 64 {
                            break;
                        }
                    }
                }
            }
            descendants.push(host_pane_pid);
            for pid in descendants {
                let owned = read_proc_cmdline(pid);
                let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
                if let Some((agent, sid)) =
                    pockd_protocol::workspace::detect_agent_from_cmdline(&refs)
                {
                    detected_agent = agent;
                    detected_id = sid;
                    break;
                }
            }
        }
    }

    if detected_agent.is_empty() {
        if let Some(agent) = detect_agent_from_comm(pane_comm) {
            detected_agent = agent.to_string();
        }
    }
    if detected_agent == "claude" && detected_id.is_empty() {
        detected_id = find_latest_claude_session_under(mount_point, container_home, cwd);
    }
    (detected_agent, detected_id)
}
