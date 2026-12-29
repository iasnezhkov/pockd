// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicU64, Ordering};

use pockd_protocol::bridge::{CONTEXT_END_MARKER, CONTEXT_OPT_OUT_MARKER, CONTEXT_START_MARKER};
use pockd_protocol::mount_plan::parent_directory;
pub use pockd_protocol::proc_util::{close_descriptors_above, reset_child_signals};
use pockd_protocol::proc_util::{
    format_proc_self_fd_cstr, get_errno, relocate_fd_above_stderr, set_process_name_bytes,
};
use pockd_protocol::protocol::monotonic_ms_now;

pub const FSCK_OUTPUT_LIMIT: usize = 4096;
pub const FSCK_MESSAGE_LIMIT: usize = 200;
pub const MAX_EXISTING_CONTEXT_BYTES: usize = 262144;
pub const MAX_KIT_HELPER_BYTES: usize = 262144;
pub const RESIZE_SAFETY_RESERVE_BYTES: u64 = 512 * 1024 * 1024;
pub const WARN_FREE_BYTES: u64 = 256 * 1024 * 1024;
pub const REFUSE_FREE_BYTES: u64 = 32 * 1024 * 1024;

pub const CONTEXT_TARGETS: &[&str] = &[
    ".config/pockd/agent-context.md",
    ".claude/CLAUDE.md",
    ".gemini/GEMINI.md",
    ".gemini/config/GEMINI.md",
    ".codex/AGENTS.md",
    "AGENTS.md",
];

pub const TOOL_SEARCH_DIRS: &[&str] = &[
    "/system/bin",
    "/vendor/bin",
    "/sbin",
    "/usr/sbin",
    "/usr/bin",
    "/bin",
];

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsckStatus {
    None,
    Clean,
    Repaired,
    Skipped,
    Failed,
}

impl FsckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Clean => "clean",
            Self::Repaired => "repaired",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ToolRunResult {
    pub exited: bool,
    pub signaled: bool,
    pub timed_out: bool,
    pub exit_code: i32,
    pub term_signal: i32,
    pub output: String,
}

pub fn ensure_directory(path: &str, mode: libc::mode_t) -> bool {
    if path.is_empty() {
        return false;
    }
    let mut current = String::new();
    if path.starts_with('/') {
        current.push('/');
    }
    for part in path.split('/') {
        if part.is_empty() {
            continue;
        }
        if !current.is_empty() && !current.ends_with('/') {
            current.push('/');
        }
        current.push_str(part);
        let Ok(cpath) = CString::new(current.as_str()) else {
            return false;
        };
        let rc = unsafe { libc::mkdir(cpath.as_ptr(), mode) };
        if rc == 0 {
            let dfd = unsafe {
                libc::open(
                    cpath.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if dfd >= 0 {
                unsafe {
                    libc::fchmod(dfd, mode);
                    libc::close(dfd);
                }
            }
        } else if std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return false;
        }
    }
    let Ok(cpath) = CString::new(path) else {
        return false;
    };
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    unsafe {
        libc::stat(cpath.as_ptr(), &mut info) == 0 && (info.st_mode & libc::S_IFMT) == libc::S_IFDIR
    }
}

pub fn fsync_directory(path: &str) {
    let Ok(cpath) = CString::new(path) else {
        return;
    };
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        unsafe {
            libc::fsync(fd);
            libc::close(fd);
        }
    }
}

pub fn open_rootfs_root(mount_point: &str) -> Result<(i32, libc::dev_t), String> {
    let cpath = CString::new(mount_point)
        .map_err(|_| format!("cannot open rootfs directory {mount_point}"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open rootfs directory {mount_point}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut info) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("cannot stat rootfs directory {mount_point}: {err}"));
    }
    Ok((fd, info.st_dev))
}

#[allow(clippy::too_many_arguments, clippy::result_unit_err)]
pub fn open_subtree_no_follow(
    root_fd: i32,
    relative_dir: &str,
    create_missing: bool,
    set_ownership: bool,
    uid: u32,
    gid: u32,
    enforce_device: bool,
    expected_device: libc::dev_t,
) -> Result<Option<i32>, ()> {
    let mut cur_fd = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if cur_fd < 0 {
        return Err(());
    }
    for part in relative_dir.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.len() >= 256 || part.as_bytes().contains(&0) {
            unsafe { libc::close(cur_fd) };
            return Err(());
        }
        let mut part_buf = [0u8; 256];
        part_buf[..part.len()].copy_from_slice(part.as_bytes());
        part_buf[part.len()] = 0;
        let cpart_ptr = part_buf.as_ptr() as *const libc::c_char;
        let mut next_fd = unsafe {
            libc::openat(
                cur_fd,
                cpart_ptr,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = get_errno();
            if err == libc::ENOENT {
                if !create_missing {
                    unsafe { libc::close(cur_fd) };
                    return Ok(None);
                }
                let mk = unsafe { libc::mkdirat(cur_fd, cpart_ptr, 0o755) };
                let created_here = mk == 0;
                if mk != 0 && get_errno() != libc::EEXIST {
                    unsafe { libc::close(cur_fd) };
                    return Err(());
                }
                if created_here && set_ownership {
                    unsafe {
                        libc::fchownat(
                            cur_fd,
                            cpart_ptr,
                            uid as libc::uid_t,
                            gid as libc::gid_t,
                            libc::AT_SYMLINK_NOFOLLOW,
                        );
                    }
                }
                next_fd = unsafe {
                    libc::openat(
                        cur_fd,
                        cpart_ptr,
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next_fd < 0 {
                    unsafe { libc::close(cur_fd) };
                    return Err(());
                }
            } else {
                unsafe { libc::close(cur_fd) };
                return Err(());
            }
        }
        if enforce_device {
            let mut info: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(next_fd, &mut info) } != 0 || info.st_dev != expected_device {
                unsafe {
                    libc::close(next_fd);
                    libc::close(cur_fd);
                }
                return Err(());
            }
        }
        unsafe { libc::close(cur_fd) };
        cur_fd = next_fd;
    }
    Ok(Some(cur_fd))
}

fn is_atomically_replaceable(mode: libc::mode_t, allow_replace_symlink: bool) -> bool {
    let kind = mode & libc::S_IFMT;
    kind == libc::S_IFREG || (allow_replace_symlink && kind == libc::S_IFLNK)
}

#[allow(clippy::too_many_arguments)]
pub fn write_file_atomic_in_dir(
    dir_fd: i32,
    name: &str,
    content: &[u8],
    mode: libc::mode_t,
    set_ownership: bool,
    uid: u32,
    gid: u32,
    allow_replace_symlink: bool,
) -> std::io::Result<()> {
    if dir_fd < 0 || name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    let cname = CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let mut existing: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            cname.as_ptr(),
            &mut existing,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
        && !is_atomically_replaceable(existing.st_mode, allow_replace_symlink)
    {
        return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
    }

    let pid = unsafe { libc::getpid() };
    let mut temp_fd = -1i32;
    let mut temp_name = String::new();
    for _ in 0..4 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        temp_name = format!(".pockd-tmp-{pid}-{seq}");
        let ctemp = CString::new(temp_name.as_str()).unwrap();
        let fd = unsafe {
            libc::openat(
                dir_fd,
                ctemp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if fd >= 0 {
            temp_fd = fd;
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            unsafe { libc::unlinkat(dir_fd, ctemp.as_ptr(), 0) };
            continue;
        }
        return Err(err);
    }
    if temp_fd < 0 {
        return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
    }
    let ctemp = CString::new(temp_name.as_str()).unwrap();
    let mut written = 0usize;
    while written < content.len() {
        let n = unsafe {
            libc::write(
                temp_fd,
                content[written..].as_ptr() as *const libc::c_void,
                content.len() - written,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            unsafe {
                libc::close(temp_fd);
                libc::unlinkat(dir_fd, ctemp.as_ptr(), 0);
            }
            return Err(err);
        }
        written += n as usize;
    }
    if unsafe { libc::fsync(temp_fd) } != 0 || unsafe { libc::fchmod(temp_fd, mode) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(temp_fd);
            libc::unlinkat(dir_fd, ctemp.as_ptr(), 0);
        }
        return Err(err);
    }
    if set_ownership {
        unsafe {
            libc::fchown(temp_fd, uid as libc::uid_t, gid as libc::gid_t);
        }
    }
    unsafe { libc::close(temp_fd) };

    let mut recheck: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir_fd,
            cname.as_ptr(),
            &mut recheck,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
        && !is_atomically_replaceable(recheck.st_mode, allow_replace_symlink)
    {
        unsafe { libc::unlinkat(dir_fd, ctemp.as_ptr(), 0) };
        return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
    }
    if unsafe { libc::renameat(dir_fd, ctemp.as_ptr(), dir_fd, cname.as_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::unlinkat(dir_fd, ctemp.as_ptr(), 0) };
        return Err(err);
    }
    unsafe { libc::fsync(dir_fd) };
    Ok(())
}

pub fn write_file_atomic(path: &str, content: &[u8], mode: libc::mode_t) -> std::io::Result<()> {
    let parent = parent_directory(path);
    let name = pockd_protocol::mount_plan::base_name(path);
    let cparent = CString::new(parent.as_str())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let dir_fd = unsafe {
        libc::open(
            cparent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let res = write_file_atomic_in_dir(dir_fd, &name, content, mode, false, 0, 0, false);
    unsafe { libc::close(dir_fd) };
    res
}

pub fn read_bounded_file_at(
    dir_fd: i32,
    name: &str,
    label: &str,
    limit: usize,
) -> Result<Option<Vec<u8>>, String> {
    let Ok(cname) = CString::new(name) else {
        return Err(format!("invalid path {label}"));
    };
    let fd = unsafe {
        libc::openat(
            dir_fd,
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(format!("cannot open {label}: {err}"));
    }
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut info) } != 0 || (info.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        unsafe { libc::close(fd) };
        return Err(format!("refusing to read non-regular file {label}"));
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            unsafe { libc::close(fd) };
            return Err(format!("cannot read {label}: {err}"));
        }
        if n == 0 {
            break;
        }
        if out.len() + (n as usize) > limit {
            unsafe { libc::close(fd) };
            return Err(format!("file exceeds limit: {label}"));
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    unsafe { libc::close(fd) };
    Ok(Some(out))
}

pub fn chmod_without_following_cstr(dir_fd: i32, cname: &CStr, mode: libc::mode_t) -> bool {
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut info, libc::AT_SYMLINK_NOFOLLOW) } != 0
        || (info.st_mode & libc::S_IFMT) == libc::S_IFLNK
    {
        return false;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let fd = unsafe {
            libc::openat(
                dir_fd,
                cname.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return false;
        }
        let mut proc_buf = [0u8; 64];
        let rc = match format_proc_self_fd_cstr(fd, &mut proc_buf) {
            Some(proc_ptr) => unsafe { libc::chmod(proc_ptr, mode) },
            None => -1,
        };
        unsafe { libc::close(fd) };
        rc == 0
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = format_proc_self_fd_cstr;
        unsafe { libc::fchmodat(dir_fd, cname.as_ptr(), mode, libc::AT_SYMLINK_NOFOLLOW) == 0 }
    }
}

pub fn chmod_without_following(dir_fd: i32, name: &str, mode: libc::mode_t) -> bool {
    let Ok(cname) = CString::new(name) else {
        return false;
    };
    chmod_without_following_cstr(dir_fd, cname.as_c_str(), mode)
}

pub fn is_all_whitespace(text: &str) -> bool {
    text.bytes()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
}

pub fn merge_managed_block(existing: &str, content: &str) -> String {
    let empty_content = is_all_whitespace(content);
    let block = if empty_content {
        String::new()
    } else {
        let mut b = String::new();
        b.push_str(CONTEXT_START_MARKER);
        b.push('\n');
        b.push_str(content);
        if !content.ends_with('\n') {
            b.push('\n');
        }
        b.push_str(CONTEXT_END_MARKER);
        b.push('\n');
        b
    };

    if let Some(start_pos) = existing.find(CONTEXT_START_MARKER) {
        if let Some(rel_end) = existing[start_pos..].find(CONTEXT_END_MARKER) {
            let mut after_end = start_pos + rel_end + CONTEXT_END_MARKER.len();
            if existing.as_bytes().get(after_end) == Some(&b'\n') {
                after_end += 1;
            }
            let prefix = &existing[..start_pos];
            let suffix = &existing[after_end..];
            if empty_content {
                let mut trimmed_suffix = suffix;
                if prefix.is_empty() {
                    trimmed_suffix = trimmed_suffix.trim_start_matches('\n');
                } else if prefix.ends_with('\n') && trimmed_suffix.starts_with('\n') {
                    trimmed_suffix = &trimmed_suffix[1..];
                }
                return format!("{prefix}{trimmed_suffix}");
            }
            return format!("{prefix}{block}{suffix}");
        }
    }

    if empty_content {
        return existing.to_string();
    }
    if existing.is_empty() {
        return block;
    }
    if existing.starts_with('\n') {
        format!("{block}{existing}")
    } else {
        format!("{block}\n{existing}")
    }
}

pub fn has_context_opt_out(existing: &str) -> bool {
    existing.contains(CONTEXT_OPT_OUT_MARKER)
}

pub fn short_fsck_message(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(FSCK_MESSAGE_LIMIT));
    let mut prev_space = false;
    for &b in raw.as_bytes() {
        let ch = if (0x20..0x7F).contains(&b) {
            b as char
        } else {
            ' '
        };
        if ch == ' ' {
            if !out.is_empty() && !prev_space {
                if out.len() >= FSCK_MESSAGE_LIMIT {
                    break;
                }
                out.push(' ');
                prev_space = true;
            }
        } else {
            if out.len() >= FSCK_MESSAGE_LIMIT {
                break;
            }
            out.push(ch);
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

pub fn classify_e2fsck_exit(result: &ToolRunResult) -> FsckStatus {
    if result.timed_out || result.signaled || !result.exited {
        return FsckStatus::Failed;
    }
    if result.exit_code == 0 {
        return FsckStatus::Clean;
    }
    if (result.exit_code & !0x3) == 0 {
        return FsckStatus::Repaired;
    }
    FsckStatus::Failed
}

pub fn locate_tool(override_path: &str, binary_name: &str) -> Option<String> {
    if !override_path.is_empty() {
        return Some(override_path.to_string());
    }
    for dir in TOOL_SEARCH_DIRS {
        let candidate = format!("{dir}/{binary_name}");
        let Ok(cpath) = CString::new(candidate.as_str()) else {
            continue;
        };
        let mut info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(cpath.as_ptr(), &mut info) } == 0
            && (info.st_mode & libc::S_IFMT) == libc::S_IFREG
        {
            return Some(candidate);
        }
    }
    None
}

pub fn available_bytes_at(path: &str) -> i64 {
    let Ok(cpath) = CString::new(path) else {
        return -1;
    };
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut vfs) } != 0 {
        return -1;
    }
    #[allow(clippy::unnecessary_cast)]
    let unit = if vfs.f_frsize > 0 {
        vfs.f_frsize as u64
    } else {
        vfs.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let avail = (vfs.f_bavail as u64).saturating_mul(unit);
    avail.min(i64::MAX as u64) as i64
}

pub fn set_process_name(name: &str) {
    set_process_name_bytes(name.as_bytes());
}

pub fn reap_child_bounded(pid: libc::pid_t, timeout_ms: i64) -> Option<libc::c_int> {
    let deadline = monotonic_ms_now() + timeout_ms;
    let mut status: libc::c_int = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid {
            return Some(status);
        }
        if r < 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err == Some(libc::EINTR) {
                continue;
            }
            return None;
        }
        if monotonic_ms_now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
}

pub fn run_captured_tool(
    binary_path: &str,
    args: &[&str],
    proc_name: &str,
    timeout_ms: i64,
    output_limit: usize,
) -> Result<ToolRunResult, String> {
    let c_bin = CString::new(binary_path).map_err(|_| "invalid binary path".to_string())?;
    let mut c_args: Vec<CString> = Vec::with_capacity(args.len() + 1);
    c_args.push(c_bin.clone());
    for a in args {
        c_args.push(CString::new(*a).map_err(|_| "invalid tool arg".to_string())?);
    }
    let mut pipe_fds = [-1i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe failed: {}", std::io::Error::last_os_error()));
    }
    unsafe {
        libc::fcntl(pipe_fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(pipe_fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());
    let envp = [
        c"PATH=/system/bin:/sbin:/usr/sbin:/bin".as_ptr(),
        c"LANG=C".as_ptr(),
        c"LC_ALL=C".as_ptr(),
        std::ptr::null(),
    ];

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }
        return Err(format!("fork failed: {err}"));
    }
    if pid == 0 {
        set_process_name_bytes(proc_name.as_bytes());
        reset_child_signals();
        unsafe {
            libc::close(pipe_fds[0]);
            let mut out_fd = pipe_fds[1];
            if !relocate_fd_above_stderr(&mut out_fd) {
                libc::_exit(8);
            }
            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if devnull >= 0 {
                libc::dup2(devnull, libc::STDIN_FILENO);
                if devnull > libc::STDERR_FILENO {
                    libc::close(devnull);
                }
            }
            libc::dup2(out_fd, libc::STDOUT_FILENO);
            libc::dup2(out_fd, libc::STDERR_FILENO);
            if out_fd > libc::STDERR_FILENO {
                libc::close(out_fd);
            }
            close_descriptors_above(libc::STDERR_FILENO, -1, -1);
            libc::execve(c_bin.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(8);
        }
    }

    unsafe {
        libc::close(pipe_fds[1]);
        let fl = libc::fcntl(pipe_fds[0], libc::F_GETFL, 0);
        if fl >= 0 {
            libc::fcntl(pipe_fds[0], libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }

    let deadline = monotonic_ms_now() + timeout_ms;
    let mut output = Vec::new();
    let mut timed_out = false;
    let mut buf = [0u8; 512];
    loop {
        let remaining = deadline - monotonic_ms_now();
        if remaining <= 0 {
            timed_out = true;
            break;
        }
        let mut pfd = libc::pollfd {
            fd: pipe_fds[0],
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, remaining.min(100) as libc::c_int) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        let n = unsafe {
            libc::read(
                pipe_fds[0],
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n > 0 {
            if output.len() < output_limit {
                let keep = (output_limit - output.len()).min(n as usize);
                output.extend_from_slice(&buf[..keep]);
            }
        } else if n == 0 {
            break;
        } else {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err == Some(libc::EAGAIN)
                || err == Some(libc::EWOULDBLOCK)
                || err == Some(libc::EINTR)
            {
                continue;
            }
            break;
        }
    }
    unsafe { libc::close(pipe_fds[0]) };

    if timed_out {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    let status = match reap_child_bounded(
        pid,
        if timed_out {
            1000
        } else {
            (deadline - monotonic_ms_now()).max(500)
        },
    ) {
        Some(s) => s,
        None => {
            timed_out = true;
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let mut s: libc::c_int = 0;
            unsafe { libc::waitpid(pid, &mut s, 0) };
            s
        }
    };

    let mut result = ToolRunResult {
        timed_out,
        output: String::from_utf8_lossy(&output).into_owned(),
        ..Default::default()
    };
    if !timed_out {
        if libc::WIFEXITED(status) {
            result.exited = true;
            result.exit_code = libc::WEXITSTATUS(status);
        } else if libc::WIFSIGNALED(status) {
            result.signaled = true;
            result.term_signal = libc::WTERMSIG(status);
        }
    }
    Ok(result)
}

pub fn decode_mountinfo_path(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'7').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn is_mount_point_active(mount_point: &str) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let Ok(content) = std::fs::read_to_string("/proc/self/mountinfo") else {
            return false;
        };
        for line in content.lines() {
            let mut fields = line.split(' ');
            if let Some(mp) = fields.nth(4) {
                if decode_mountinfo_path(mp) == mount_point {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = mount_point;
        false
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod linux_loop {
    use std::ffi::{CStr, CString};

    pub const LOOP_SET_FD: libc::c_int = 0x4C00;
    pub const LOOP_CLR_FD: libc::c_int = 0x4C01;
    pub const LOOP_SET_STATUS64: libc::c_int = 0x4C04;
    pub const LOOP_GET_STATUS64: libc::c_int = 0x4C05;
    pub const LOOP_SET_DIRECT_IO: libc::c_int = 0x4C08;
    pub const LOOP_SET_BLOCK_SIZE: libc::c_int = 0x4C09;
    pub const LOOP_CONFIGURE: libc::c_int = 0x4C0A;
    pub const LOOP_CTL_GET_FREE: libc::c_int = 0x4C82;

    pub const LO_FLAGS_AUTOCLEAR: u32 = 4;
    pub const LO_FLAGS_DIRECT_IO: u32 = 16;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct LoopInfo64 {
        pub lo_device: u64,
        pub lo_inode: u64,
        pub lo_rdevice: u64,
        pub lo_offset: u64,
        pub lo_sizelimit: u64,
        pub lo_number: u32,
        pub lo_encrypt_type: u32,
        pub lo_encrypt_key_size: u32,
        pub lo_flags: u32,
        pub lo_file_name: [u8; 64],
        pub lo_crypt_name: [u8; 64],
        pub lo_encrypt_key: [u8; 32],
        pub lo_init: [u64; 2],
    }

    impl Default for LoopInfo64 {
        fn default() -> Self {
            unsafe { std::mem::zeroed() }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct LoopConfig {
        pub fd: u32,
        pub block_size: u32,
        pub info: LoopInfo64,
        pub reserved: [u64; 8],
    }

    impl Default for LoopConfig {
        fn default() -> Self {
            unsafe { std::mem::zeroed() }
        }
    }

    pub fn is_loop_device_name(name: &str) -> bool {
        let Some(rest) = name.strip_prefix("loop") else {
            return false;
        };
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
    }

    pub fn find_loop_device_for_image(dev: libc::dev_t, ino: libc::ino_t) -> Option<String> {
        for dir_path in ["/dev/block", "/dev"] {
            let Ok(cdir) = CString::new(dir_path) else {
                continue;
            };
            let dir = unsafe { libc::opendir(cdir.as_ptr()) };
            if dir.is_null() {
                continue;
            }
            let mut found = None;
            loop {
                let entry = unsafe { libc::readdir(dir) };
                if entry.is_null() {
                    break;
                }
                let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
                    .to_string_lossy()
                    .into_owned();
                if !is_loop_device_name(&name) {
                    continue;
                }
                let full = format!("{dir_path}/{name}");
                let Ok(cfull) = CString::new(full.as_str()) else {
                    continue;
                };
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::stat(cfull.as_ptr(), &mut st) } != 0
                    || (st.st_mode & libc::S_IFMT) != libc::S_IFBLK
                {
                    continue;
                }
                let fd = unsafe {
                    libc::open(
                        cfull.as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    )
                };
                if fd < 0 {
                    continue;
                }
                let mut info = LoopInfo64::default();
                let rc = unsafe { libc::ioctl(fd, LOOP_GET_STATUS64 as _, &mut info) };
                unsafe { libc::close(fd) };
                #[allow(clippy::unnecessary_cast)]
                if rc == 0 && info.lo_device == dev as u64 && info.lo_inode == ino as u64 {
                    found = Some(full);
                    break;
                }
            }
            unsafe { libc::closedir(dir) };
            if found.is_some() {
                return found;
            }
        }
        None
    }

    pub fn detach_loop_device_at(
        loop_path: &str,
        expected_dev: libc::dev_t,
        expected_ino: libc::ino_t,
    ) -> bool {
        let Ok(cpath) = CString::new(loop_path) else {
            return false;
        };
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return false;
        }
        let mut info = LoopInfo64::default();
        let got = unsafe { libc::ioctl(fd, LOOP_GET_STATUS64 as _, &mut info) } == 0;
        #[allow(clippy::unnecessary_cast)]
        let ok =
            if got && info.lo_device == expected_dev as u64 && info.lo_inode == expected_ino as u64
            {
                unsafe { libc::ioctl(fd, LOOP_CLR_FD as _, 0) == 0 }
            } else {
                false
            };
        unsafe { libc::close(fd) };
        ok
    }
}
