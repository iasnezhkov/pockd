// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{CStr, CString};
use std::io::Write;

use crate::mount_plan::is_same_or_ancestor_path;
use crate::protocol::monotonic_ms_now;

pub const LOG_MIN_MAX_BYTES: usize = 65536;
pub const LOG_MAX_MAX_BYTES: usize = 16777216;
pub const LOG_DEFAULT_MAX_BYTES: usize = 1048576;
pub const LOG_DEFAULT_KEEP: i32 = 1;
pub const LOG_MAX_KEEP: i32 = 3;
pub const LOG_ROTATE_INTERVAL_MS: i64 = 60000;

pub fn clamp_max_bytes(requested: usize) -> usize {
    if requested == 0 {
        return 0;
    }
    requested.clamp(LOG_MIN_MAX_BYTES, LOG_MAX_MAX_BYTES)
}

pub fn clamp_keep(requested: i32) -> i32 {
    requested.clamp(1, LOG_MAX_KEEP)
}

pub fn disk_bound_for(max_bytes: usize, keep: i32) -> u64 {
    if max_bytes == 0 {
        return 0;
    }
    (max_bytes as u64).saturating_mul((clamp_keep(keep) + 1) as u64)
}

fn realpath_str(path: &str) -> Option<String> {
    let cpath = CString::new(path).ok()?;
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    let ptr = unsafe { libc::realpath(cpath.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char) };
    if ptr.is_null() {
        return None;
    }
    let resolved = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    Some(resolved)
}

pub fn canonical_log_path(path: &str) -> String {
    if path.is_empty() || !path.starts_with('/') {
        return path.to_string();
    }
    let mut head = path.to_string();
    let mut tail = String::new();
    loop {
        if let Some(mut base) = realpath_str(&head) {
            while base.len() > 1 && base.ends_with('/') {
                base.pop();
            }
            if tail.is_empty() {
                return base;
            }
            return if base == "/" {
                format!("{base}{tail}")
            } else {
                format!("{base}/{tail}")
            };
        }
        let Some(slash) = head.rfind('/') else {
            return path.to_string();
        };
        if head == "/" {
            return path.to_string();
        }
        let leaf = head[slash + 1..].to_string();
        head = if slash == 0 {
            "/".to_string()
        } else {
            head[..slash].to_string()
        };
        if leaf.is_empty() || leaf == "." {
            continue;
        }
        tail = if tail.is_empty() {
            leaf
        } else {
            format!("{leaf}/{tail}")
        };
    }
}

pub fn path_collides(
    log_path: &str,
    runtime_host_path: &str,
    token_file_path: &str,
    rootfs_path: &str,
) -> Option<String> {
    let log = canonical_log_path(log_path);
    let runtime = canonical_log_path(runtime_host_path);
    let token = canonical_log_path(token_file_path);
    let rootfs = canonical_log_path(rootfs_path);
    if is_same_or_ancestor_path(&runtime, &log) {
        return Some(format!(
            "the bridge runtime directory {runtime_host_path} must not contain the log file {log_path}"
        ));
    }
    if !token.is_empty() && log == token {
        return Some(format!(
            "the log file {log_path} must not be the token file"
        ));
    }
    if !rootfs.is_empty() && (log == rootfs || is_same_or_ancestor_path(&rootfs, &log)) {
        return Some(format!(
            "the log file {log_path} must not be inside the rootfs {rootfs_path}"
        ));
    }
    None
}

fn errno_string() -> String {
    std::io::Error::last_os_error().to_string()
}

pub struct LogSink {
    fd: i32,
    path: String,
    max_bytes: usize,
    keep: i32,
    last_check_ms: i64,
}

impl Default for LogSink {
    fn default() -> Self {
        Self::new()
    }
}

impl LogSink {
    pub fn new() -> Self {
        Self {
            fd: -1,
            path: String::new(),
            max_bytes: LOG_DEFAULT_MAX_BYTES,
            keep: LOG_DEFAULT_KEEP,
            last_check_ms: 0,
        }
    }

    pub fn is_open(&self) -> bool {
        self.fd >= 0
    }

    pub fn descriptor(&self) -> i32 {
        self.fd
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn keep(&self) -> i32 {
        self.keep
    }

    pub fn disk_bound(&self) -> u64 {
        disk_bound_for(self.max_bytes, self.keep)
    }

    pub fn close(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }

    pub fn open(&mut self, path: &str, max_bytes: usize, keep: i32) -> Result<(), String> {
        if path.is_empty() || !path.starts_with('/') {
            return Err("the log file path must be absolute".to_string());
        }
        let cap = clamp_max_bytes(max_bytes);
        let bounded = clamp_keep(keep);
        let mut fd = Self::open_append_only(path)
            .map_err(|e| format!("cannot open the log file {path}: {e}"))?;
        if let Err(err) = Self::inspect_and_secure(fd, path) {
            unsafe { libc::close(fd) };
            return Err(err);
        }
        if Self::exceeds_disk_bound(fd, cap, bounded) {
            unsafe { libc::close(fd) };
            if let Ok(cpath) = CString::new(path) {
                unsafe { libc::unlink(cpath.as_ptr()) };
            }
            fd = Self::open_append_only(path)
                .map_err(|e| format!("cannot reopen the log file {path}: {e}"))?;
            if let Err(err) = Self::inspect_and_secure(fd, path) {
                unsafe { libc::close(fd) };
                return Err(err);
            }
        }
        let saved_out = unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
        if unsafe { libc::dup2(fd, libc::STDOUT_FILENO) } < 0 {
            let err = format!("cannot redirect diagnostics to {path}: {}", errno_string());
            if saved_out >= 0 {
                unsafe { libc::close(saved_out) };
            }
            unsafe { libc::close(fd) };
            return Err(err);
        }
        if unsafe { libc::dup2(fd, libc::STDERR_FILENO) } < 0 {
            let err = format!("cannot redirect diagnostics to {path}: {}", errno_string());
            if saved_out >= 0 {
                unsafe {
                    libc::dup2(saved_out, libc::STDOUT_FILENO);
                    libc::close(saved_out);
                }
            }
            unsafe { libc::close(fd) };
            return Err(err);
        }
        if saved_out >= 0 {
            unsafe { libc::close(saved_out) };
        }
        self.close();
        self.fd = fd;
        self.path = path.to_string();
        self.max_bytes = cap;
        self.keep = bounded;
        self.last_check_ms = 0;
        self.prune_oversized_generations();
        Ok(())
    }

    pub fn maybe_rotate(&mut self, force: bool) -> bool {
        if self.fd < 0 || self.max_bytes == 0 {
            return false;
        }
        let now = monotonic_ms_now();
        if !force && self.last_check_ms != 0 && now - self.last_check_ms < LOG_ROTATE_INTERVAL_MS {
            return false;
        }
        self.last_check_ms = if now == 0 { 1 } else { now };
        let mut info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(self.fd, &mut info) } != 0 {
            return false;
        }
        if (info.st_mode & libc::S_IFMT) != libc::S_IFREG || info.st_size < 0 {
            return false;
        }
        if (info.st_size as u64) < (self.max_bytes as u64) {
            return false;
        }
        self.rotate()
    }

    fn open_append_only(path: &str) -> Result<i32, String> {
        let cpath = CString::new(path).map_err(|_| "invalid path".to_string())?;
        let mut fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_APPEND
                    | libc::O_CLOEXEC
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(errno_string());
        }
        if fd <= libc::STDERR_FILENO {
            let raised = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            let saved_err = errno_string();
            unsafe { libc::close(fd) };
            if raised < 0 {
                return Err(saved_err);
            }
            fd = raised;
        }
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
        if flags >= 0 {
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
        }
        Ok(fd)
    }

    fn inspect_and_secure(fd: i32, path: &str) -> Result<(), String> {
        let mut info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut info) } != 0 {
            return Err(format!(
                "cannot inspect the log file {path}: {}",
                errno_string()
            ));
        }
        if (info.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(format!("the log file {path} is not a regular file"));
        }
        if unsafe { libc::geteuid() } != 0 {
            return Ok(());
        }
        if (info.st_uid != 0 || info.st_gid != 0) && unsafe { libc::fchown(fd, 0, 0) } != 0 {
            return Err(format!(
                "cannot take ownership of the log file {path}: {}",
                errno_string()
            ));
        }
        if (info.st_mode & 0o7777) != 0o600 && unsafe { libc::fchmod(fd, 0o600) } != 0 {
            return Err(format!(
                "cannot restrict the log file {path}: {}",
                errno_string()
            ));
        }
        Ok(())
    }

    fn exceeds_disk_bound(fd: i32, max_bytes: usize, keep: i32) -> bool {
        let bound = disk_bound_for(max_bytes, keep);
        if bound == 0 {
            return false;
        }
        let mut info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut info) } != 0
            || (info.st_mode & libc::S_IFMT) != libc::S_IFREG
            || info.st_size < 0
        {
            return false;
        }
        (info.st_size as u64) > bound
    }

    fn generation(&self, index: i32) -> String {
        format!("{}.{index}", self.path)
    }

    fn unlink_if_oversized(&self, candidate: &str) -> bool {
        let bound = self.disk_bound();
        if bound == 0 {
            return false;
        }
        let Ok(cpath) = CString::new(candidate) else {
            return false;
        };
        let mut info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(cpath.as_ptr(), &mut info) } != 0
            || (info.st_mode & libc::S_IFMT) != libc::S_IFREG
            || info.st_size < 0
        {
            return false;
        }
        if (info.st_size as u64) <= bound {
            return false;
        }
        unsafe { libc::unlink(cpath.as_ptr()) == 0 }
    }

    fn prune_oversized_generations(&self) {
        for index in 1..=LOG_MAX_KEEP {
            let _ = self.unlink_if_oversized(&self.generation(index));
        }
    }

    fn rotate(&mut self) -> bool {
        self.prune_oversized_generations();
        let first = self.generation(1);
        if let Ok(last) = CString::new(self.generation(self.keep)) {
            unsafe { libc::unlink(last.as_ptr()) };
        }
        for index in (1..self.keep).rev() {
            if let (Ok(src), Ok(dst)) = (
                CString::new(self.generation(index)),
                CString::new(self.generation(index + 1)),
            ) {
                unsafe { libc::rename(src.as_ptr(), dst.as_ptr()) };
            }
        }
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        let (Ok(cur_c), Ok(first_c)) = (
            CString::new(self.path.as_str()),
            CString::new(first.as_str()),
        ) else {
            return false;
        };
        if unsafe { libc::rename(cur_c.as_ptr(), first_c.as_ptr()) } != 0 {
            return false;
        }
        let Ok(fresh) = Self::open_append_only(&self.path) else {
            unsafe { libc::rename(first_c.as_ptr(), cur_c.as_ptr()) };
            return false;
        };
        unsafe {
            libc::dup2(fresh, libc::STDOUT_FILENO);
            libc::dup2(fresh, libc::STDERR_FILENO);
            libc::close(self.fd);
        }
        self.fd = fresh;
        let _ = self.unlink_if_oversized(&first);
        let _ = writeln!(
            std::io::stderr(),
            "pockd: rotated {} above {} bytes, keeping {} generations",
            self.path,
            self.max_bytes,
            self.keep
        );
        let _ = std::io::stderr().flush();
        true
    }
}

impl Drop for LogSink {
    fn drop(&mut self) {
        self.close();
    }
}
