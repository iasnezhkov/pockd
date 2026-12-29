// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::{AtomicBool, Ordering};

use pockd_protocol::phone::{sanitize_display_text, CallerIdentity};
use pockd_protocol::protocol::{monotonic_ms_now, LineReader};

pub fn set_close_on_exec(fd: i32) {
    unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
}

pub fn set_nonblocking(fd: i32, enabled: bool) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            let next = if enabled {
                flags | libc::O_NONBLOCK
            } else {
                flags & !libc::O_NONBLOCK
            };
            libc::fcntl(fd, libc::F_SETFL, next);
        }
    }
}

pub fn set_send_timeout(fd: i32, timeout_ms: i64) {
    let tv = libc::timeval {
        tv_sec: (timeout_ms / 1000) as libc::time_t,
        tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&tv as *const libc::timeval) as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

pub fn set_tcp_nodelay(fd: i32) {
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&one as *const libc::c_int) as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

pub fn send_flags_no_sigpipe() -> libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        libc::MSG_NOSIGNAL
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0
    }
}

pub fn write_all_socket(fd: i32, data: &[u8]) -> bool {
    let mut offset = 0usize;
    let flags = send_flags_no_sigpipe();
    while offset < data.len() {
        let n = unsafe {
            libc::send(
                fd,
                data[offset..].as_ptr() as *const libc::c_void,
                data.len() - offset,
                flags,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        offset += n as usize;
    }
    true
}

pub fn send_nonblocking_notice(fd: i32, data: &[u8]) {
    let flags = send_flags_no_sigpipe() | libc::MSG_DONTWAIT;
    unsafe {
        libc::send(fd, data.as_ptr() as *const libc::c_void, data.len(), flags);
    }
}

pub enum LineReadResult {
    Line(String),
    EofOrError,
    Timeout,
    Overflow,
}

pub fn read_line_with_timeout(
    fd: i32,
    reader: &mut LineReader,
    timeout_ms: i64,
    stop: &AtomicBool,
) -> LineReadResult {
    if let Some(line) = reader.next_line() {
        return LineReadResult::Line(line);
    }
    let deadline = if timeout_ms >= 0 {
        Some(monotonic_ms_now() + timeout_ms)
    } else {
        None
    };
    let mut buf = [0u8; 4096];
    loop {
        if stop.load(Ordering::Relaxed) {
            return LineReadResult::EofOrError;
        }
        let poll_ms: i32 = match deadline {
            Some(dl) => {
                let rem = dl - monotonic_ms_now();
                if rem <= 0 {
                    return LineReadResult::Timeout;
                }
                rem.min(200) as i32
            }
            None => 200,
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, poll_ms) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return LineReadResult::EofOrError;
        }
        if rc == 0 {
            continue;
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            return LineReadResult::EofOrError;
        }
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return LineReadResult::EofOrError;
        }
        if n == 0 {
            return LineReadResult::EofOrError;
        }
        if !reader.append(&buf[..n as usize]) {
            return LineReadResult::Overflow;
        }
        if let Some(line) = reader.next_line() {
            return LineReadResult::Line(line);
        }
    }
}

pub enum ExactReadResult {
    Ok(Vec<u8>),
    Timeout,
    Closed,
}

pub fn read_exact_with_timeout(
    fd: i32,
    prefill: &mut Vec<u8>,
    exact_len: usize,
    timeout_ms: i64,
    stop: &AtomicBool,
) -> ExactReadResult {
    let mut out = Vec::with_capacity(exact_len);
    if !prefill.is_empty() {
        let take = prefill.len().min(exact_len);
        out.extend_from_slice(&prefill[..take]);
        prefill.drain(0..take);
    }
    let deadline = monotonic_ms_now() + timeout_ms;
    let mut buf = [0u8; 16384];
    while out.len() < exact_len {
        if stop.load(Ordering::Relaxed) {
            return ExactReadResult::Closed;
        }
        let rem = deadline - monotonic_ms_now();
        if rem <= 0 {
            return ExactReadResult::Timeout;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem.min(200) as i32) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return ExactReadResult::Closed;
        }
        if rc == 0 {
            continue;
        }
        let want = (exact_len - out.len()).min(buf.len());
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, want, 0) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return ExactReadResult::Closed;
        }
        if n == 0 {
            return ExactReadResult::Closed;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    ExactReadResult::Ok(out)
}

pub fn reject_and_drain(
    fd: i32,
    err_line: &str,
    drain_bytes: usize,
    drain_ms: i64,
    should_drain: bool,
) {
    let _ = write_all_socket(fd, err_line.as_bytes());
    if !should_drain {
        return;
    }
    unsafe {
        libc::shutdown(fd, libc::SHUT_WR);
    }
    let deadline = monotonic_ms_now() + drain_ms;
    let mut drained = 0usize;
    let mut buf = [0u8; 8192];
    while drained < drain_bytes {
        let rem = deadline - monotonic_ms_now();
        if rem <= 0 {
            break;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem.min(50) as i32) };
        if rc <= 0 {
            if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        let n = unsafe {
            libc::recv(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            break;
        }
        drained += n as usize;
    }
}

pub fn check_peer_uid(fd: i32, allowed_uid: i64) -> bool {
    if allowed_uid < 0 {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred) as *mut libc::c_void,
                &mut len,
            )
        } != 0
        {
            return false;
        }
        cred.uid == 0 || (cred.uid as i64) == allowed_uid
    }
    #[cfg(target_os = "macos")]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 {
            return false;
        }
        euid == 0 || (euid as i64) == allowed_uid
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = fd;
        false
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_proc_comm(pid: i32) -> String {
    if pid <= 0 {
        return "unknown".to_string();
    }
    let path = format!("/proc/{pid}/comm");
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let clean = sanitize_display_text(raw.trim(), 32, false);
    if clean.is_empty() {
        format!("pid-{pid}")
    } else {
        clean
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_parent_pid(pid: i32) -> Option<i32> {
    if pid <= 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<i32>().ok()?;
    if ppid > 1 {
        Some(ppid)
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn resolve_caller_comm(pid: i32) -> String {
    let direct = read_proc_comm(pid);
    if direct.starts_with("python") || direct == "pockd-phone" {
        if let Some(ppid) = read_parent_pid(pid) {
            let parent = read_proc_comm(ppid);
            if !parent.is_empty() && parent != "init" && parent != "pockd-init" {
                return sanitize_display_text(&format!("{parent}/{direct}"), 48, false);
            }
        }
    }
    direct
}

#[cfg(target_os = "macos")]
fn resolve_caller_comm(pid: i32) -> String {
    extern "C" {
        fn proc_name(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
    }
    if pid <= 0 {
        return "unknown".to_string();
    }
    let mut buf = [0u8; 64];
    let n = unsafe { proc_name(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if n > 0 {
        let len = (n as usize).min(buf.len());
        let raw = String::from_utf8_lossy(&buf[..len]);
        let clean = sanitize_display_text(raw.trim_end_matches('\0').trim(), 32, false);
        if !clean.is_empty() {
            return clean;
        }
    }
    format!("pid-{pid}")
}

pub fn read_unix_peer_identity(fd: i32, session: &str) -> CallerIdentity {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred) as *mut libc::c_void,
                &mut len,
            )
        } == 0
        {
            return CallerIdentity {
                pid: cred.pid,
                uid: cred.uid,
                gid: cred.gid,
                comm: resolve_caller_comm(cred.pid),
                session: session.to_string(),
            };
        }
    }
    #[cfg(target_os = "macos")]
    {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 0x002;
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let mut peer_pid: libc::pid_t = 0;
        let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let _ = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
        let _ = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                (&mut peer_pid as *mut libc::pid_t) as *mut libc::c_void,
                &mut pid_len,
            )
        };
        return CallerIdentity {
            pid: peer_pid,
            uid: euid,
            gid: egid,
            comm: resolve_caller_comm(peer_pid),
            session: session.to_string(),
        };
    }
    #[allow(unreachable_code)]
    CallerIdentity {
        pid: 0,
        uid: 0,
        gid: 0,
        comm: "unknown".to_string(),
        session: session.to_string(),
    }
}

pub fn inherited_android_socket(socket_path: &str) -> Option<i32> {
    let base = pockd_protocol::mount_plan::base_name(socket_path);
    if base.is_empty() {
        return None;
    }
    let key = format!("ANDROID_SOCKET_{base}");
    let raw = std::env::var(&key).ok()?;
    let fd: i32 = raw.trim().parse().ok()?;
    if !(0..=65535).contains(&fd) {
        return None;
    }
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut info) } != 0 || (info.st_mode & libc::S_IFMT) != libc::S_IFSOCK
    {
        return None;
    }
    set_close_on_exec(fd);
    if unsafe { libc::listen(fd, 16) } != 0 {
        return None;
    }
    Some(fd)
}

pub fn accept_cloexec(listen_fd: i32) -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let fd = unsafe {
            libc::accept4(
                listen_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if fd >= 0 {
            return fd;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
            return -1;
        }
    }
    let fd = unsafe { libc::accept(listen_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
    if fd >= 0 {
        set_close_on_exec(fd);
    }
    fd
}
