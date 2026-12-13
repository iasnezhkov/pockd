// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::cmp::Ordering;
#[cfg(target_os = "macos")]
use std::ffi::CStr;
use std::ffi::CString;

use pockd_protocol::mount_plan::{join_path, parent_directory};
use pockd_protocol::proc_util::{
    close_descriptors_above, relocate_fd_above_stderr, reset_child_signals, set_process_name_cstr,
};
use pockd_protocol::protocol::{monotonic_ms_now, sanitize_diagnostic, trim_ascii};

use crate::ed25519::{ED25519_PUBLIC_KEY_SIZE, ED25519_SIGNATURE_SIZE};
use crate::token_auth::{random_bytes, to_hex_lower, SHA256_DIGEST_SIZE};

pub const DEFAULT_RELEASE_UPDATE_PUBKEY_HEX: &str =
    "32231490284849ac39addd75148f6728df1c7ec53c553310a63245cafd49fee8";

pub const RELEASE_UPDATE_PUBKEY_HEX: &str = match option_env!("POCKD_UPDATE_PUBKEY_HEX") {
    Some(value) => value,
    None => DEFAULT_RELEASE_UPDATE_PUBKEY_HEX,
};

#[used]
pub static PINNED_RELEASE_UPDATE_PUBKEY_BYTES: &[u8] = RELEASE_UPDATE_PUBKEY_HEX.as_bytes();

pub const DEFAULT_DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DAEMON_VERSION: &str = match option_env!("POCKD_DAEMON_VERSION") {
    Some(value) => value,
    None => DEFAULT_DAEMON_VERSION,
};

pub const UPDATE_MANIFEST_HEADER: &str = "pockd-daemon-update-v1";
pub const UPDATE_STAGE_PREFIX: &str = "pockd.update.";
pub const UPDATE_STAGE_SUFFIX: &str = ".tmp";
pub const PREVIOUS_BINARY_NAME: &str = "pockd.prev";
pub const MIN_UPDATE_SIGNATURE_BYTES: usize = 1;
pub const MAX_UPDATE_SIGNATURE_BYTES: usize = 2048;
pub const MAX_UPDATE_BINARY_BYTES: usize = 16 * 1024 * 1024;
pub const MIN_UPDATE_BINARY_BYTES_DEVICE: usize = 65536;
pub const MIN_UPDATE_BINARY_BYTES_HOST: usize = 4096;
pub const UPDATE_HEADER_PROBE_BYTES: usize = 64;
pub const UPDATE_PROBE_OUTPUT_LIMIT: usize = 256;
pub const MAX_SEMVER_IDENTIFIERS: usize = 8;
pub const MAX_SEMVER_NUMBER_DIGITS: usize = 9;
pub const UPDATE_MANIFEST_READ_TIMEOUT_MS: i32 = 10000;
pub const UPDATE_STREAM_TIMEOUT_MS: i32 = 60000;
pub const UPDATE_PROBE_TIMEOUT_MS: i32 = 3000;
pub const ELF_MACHINE_AARCH64: u16 = 183;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Semver {
    pub core: [u64; 3],
    pub prerelease: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateManifest {
    pub version: String,
    pub arch: String,
    pub size: u64,
    pub sha256_hex: String,
    pub sha256: [u8; SHA256_DIGEST_SIZE],
    pub signature: [u8; ED25519_SIGNATURE_SIZE],
    pub signed_payload: Vec<u8>,
}

pub fn decode_hex_lower(hex: &str, out: &mut [u8]) -> bool {
    let bytes = hex.as_bytes();
    if bytes.len() != out.len() * 2 {
        return false;
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            _ => return false,
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            _ => return false,
        };
        *slot = (hi << 4) | lo;
    }
    true
}

pub fn decode_pubkey_hex(hex: &str) -> Option<[u8; ED25519_PUBLIC_KEY_SIZE]> {
    let mut key = [0u8; ED25519_PUBLIC_KEY_SIZE];
    if decode_hex_lower(hex, &mut key) {
        Some(key)
    } else {
        None
    }
}

pub fn parse_semver(text: &str) -> Option<Semver> {
    let (core_str, pre_opt) = match text.find('-') {
        Some(idx) => {
            let pre = &text[idx + 1..];
            if pre.is_empty() {
                return None;
            }
            (&text[..idx], Some(pre))
        }
        None => (text, None),
    };
    let core_parts: Vec<&str> = core_str.split('.').collect();
    if core_parts.len() != 3 {
        return None;
    }
    let mut core = [0u64; 3];
    for (slot, part) in core.iter_mut().zip(core_parts.iter()) {
        if part.is_empty()
            || part.len() > MAX_SEMVER_NUMBER_DIGITS
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        *slot = part.parse::<u64>().ok()?;
    }
    let mut prerelease = Vec::new();
    if let Some(pre) = pre_opt {
        for ident in pre.split('.') {
            if ident.is_empty()
                || prerelease.len() >= MAX_SEMVER_IDENTIFIERS
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
            prerelease.push(ident.to_string());
        }
    }
    Some(Semver { core, prerelease })
}

pub fn is_valid_semver(text: &str) -> bool {
    parse_semver(text).is_some()
}

fn compare_prerelease_ident(a: &str, b: &str) -> Ordering {
    let a_num = a.bytes().all(|c| c.is_ascii_digit());
    let b_num = b.bytes().all(|c| c.is_ascii_digit());
    match (a_num, b_num) {
        (true, true) => {
            let a_trim = a.trim_start_matches('0');
            let b_trim = b.trim_start_matches('0');
            let a_norm = if a_trim.is_empty() { "0" } else { a_trim };
            let b_norm = if b_trim.is_empty() { "0" } else { b_trim };
            a_norm
                .len()
                .cmp(&b_norm.len())
                .then_with(|| a_norm.cmp(b_norm))
        }
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.as_bytes().cmp(b.as_bytes()),
    }
}

pub fn compare_semver(left: &str, right: &str) -> i32 {
    let (Some(l), Some(r)) = (parse_semver(left), parse_semver(right)) else {
        return 0;
    };
    for i in 0..3 {
        match l.core[i].cmp(&r.core[i]) {
            Ordering::Less => return -1,
            Ordering::Greater => return 1,
            Ordering::Equal => {}
        }
    }
    match (l.prerelease.is_empty(), r.prerelease.is_empty()) {
        (true, true) => return 0,
        (true, false) => return 1,
        (false, true) => return -1,
        (false, false) => {}
    }
    let shared = l.prerelease.len().min(r.prerelease.len());
    for i in 0..shared {
        match compare_prerelease_ident(&l.prerelease[i], &r.prerelease[i]) {
            Ordering::Less => return -1,
            Ordering::Greater => return 1,
            Ordering::Equal => {}
        }
    }
    match l.prerelease.len().cmp(&r.prerelease.len()) {
        Ordering::Less => -1,
        Ordering::Greater => 1,
        Ordering::Equal => 0,
    }
}

pub fn parse_manifest(raw: &[u8]) -> Result<UpdateManifest, String> {
    if raw.is_empty() || *raw.last().unwrap() != b'\n' {
        return Err("update manifest must end with a newline".to_string());
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| "update manifest header is not pockd-daemon-update-v1".to_string())?;
    let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
    if lines.len() != 6 {
        return Err("update manifest must have exactly six lines".to_string());
    }
    if lines[0] != UPDATE_MANIFEST_HEADER {
        return Err("update manifest header is not pockd-daemon-update-v1".to_string());
    }
    let keys = ["version", "arch", "size", "sha256", "sig"];
    let mut values = [""; 5];
    for (idx, key) in keys.iter().enumerate() {
        let line = lines[idx + 1];
        let prefix = format!("{key}=");
        match line.strip_prefix(&prefix) {
            Some(val) if !val.is_empty() => values[idx] = val,
            _ => {
                return Err(format!(
                    "update manifest line {} must start with {key}=",
                    idx + 2
                ));
            }
        }
    }
    let version = values[0];
    if !is_valid_semver(version) {
        return Err("update manifest version is not a semantic version".to_string());
    }
    let arch = values[1];
    if arch != "arm64" && arch != "host" {
        return Err("update manifest arch must be arm64 or host".to_string());
    }
    let size_str = values[2];
    if size_str.is_empty() || size_str.len() > 11 {
        return Err("update manifest size is out of range".to_string());
    }
    if !size_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("update manifest size is not a decimal number".to_string());
    }
    let size = size_str
        .parse::<u64>()
        .map_err(|_| "update manifest size is out of range".to_string())?;
    if size == 0 {
        return Err("update manifest size must be positive".to_string());
    }
    let mut sha256 = [0u8; SHA256_DIGEST_SIZE];
    if !decode_hex_lower(values[3], &mut sha256) {
        return Err("update manifest sha256 must be 64 lower case hex characters".to_string());
    }
    let mut signature = [0u8; ED25519_SIGNATURE_SIZE];
    if !decode_hex_lower(values[4], &mut signature) {
        return Err("update manifest sig must be 128 lower case hex characters".to_string());
    }
    let payload_len = raw.len() - (lines[5].len() + 1);
    Ok(UpdateManifest {
        version: version.to_string(),
        arch: arch.to_string(),
        size,
        sha256_hex: values[3].to_string(),
        sha256,
        signature,
        signed_payload: raw[..payload_len].to_vec(),
    })
}

pub fn expected_arch() -> &'static str {
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        "arm64"
    }
    #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
    {
        "host"
    }
}

pub fn minimum_binary_bytes() -> usize {
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        MIN_UPDATE_BINARY_BYTES_DEVICE
    }
    #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
    {
        MIN_UPDATE_BINARY_BYTES_HOST
    }
}

fn is_elf64_le_exec_or_dyn(head: &[u8]) -> Option<u16> {
    if head.len() < 20 {
        return None;
    }
    if &head[0..4] != b"\x7fELF" || head[4] != 2 || head[5] != 1 {
        return None;
    }
    let e_type = u16::from_le_bytes([head[16], head[17]]);
    if e_type != 2 && e_type != 3 {
        return None;
    }
    Some(u16::from_le_bytes([head[18], head[19]]))
}

pub fn has_expected_executable_header(head: &[u8]) -> bool {
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        is_elf64_le_exec_or_dyn(head) == Some(ELF_MACHINE_AARCH64)
    }
    #[cfg(all(
        target_os = "linux",
        not(all(target_os = "android", target_arch = "aarch64"))
    ))]
    {
        is_elf64_le_exec_or_dyn(head).is_some()
    }
    #[cfg(target_os = "macos")]
    {
        if head.len() < 4 {
            return false;
        }
        let magic = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        if matches!(magic, 0xFEED_FACF | 0xCFFA_EDFE | 0xCAFE_BABE | 0xBEBA_FECA) {
            return true;
        }
        is_elf64_le_exec_or_dyn(head).is_some()
    }
    #[cfg(not(any(target_os = "android", target_os = "linux", target_os = "macos")))]
    {
        let _ = head;
        false
    }
}

#[cfg(target_os = "macos")]
extern "C" {
    fn _NSGetExecutablePath(buf: *mut libc::c_char, bufsize: *mut u32) -> libc::c_int;
}

pub fn resolve_self_exe_path() -> Option<String> {
    let raw_path = {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut buf = vec![0u8; 4096];
            let cpath = CString::new("/proc/self/exe").ok()?;
            let n = unsafe {
                libc::readlink(
                    cpath.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_char,
                    buf.len(),
                )
            };
            if n <= 0 || (n as usize) >= buf.len() {
                return None;
            }
            String::from_utf8(buf[..n as usize].to_vec()).ok()?
        }
        #[cfg(target_os = "macos")]
        {
            let mut size: u32 = 4096;
            let mut buf = vec![0u8; size as usize];
            if unsafe { _NSGetExecutablePath(buf.as_mut_ptr() as *mut libc::c_char, &mut size) }
                != 0
            {
                buf.resize(size as usize, 0);
                if unsafe { _NSGetExecutablePath(buf.as_mut_ptr() as *mut libc::c_char, &mut size) }
                    != 0
                {
                    return None;
                }
            }
            let cstr = unsafe { CStr::from_ptr(buf.as_ptr() as *const libc::c_char) };
            let mut resolved = vec![0u8; libc::PATH_MAX as usize];
            let ptr = unsafe {
                libc::realpath(cstr.as_ptr(), resolved.as_mut_ptr() as *mut libc::c_char)
            };
            if ptr.is_null() {
                return None;
            }
            unsafe { CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned()
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        {
            return None;
        }
    };
    if raw_path.is_empty() || !raw_path.starts_with('/') || raw_path.ends_with(" (deleted)") {
        return None;
    }
    let cpath = CString::new(raw_path.as_str()).ok()?;
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(cpath.as_ptr(), &mut info) } != 0
        || (info.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        return None;
    }
    Some(raw_path)
}

fn check_linux_proc_self_exe_match(exe_info: &libc::stat) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let Ok(proc_exe) = CString::new("/proc/self/exe") else {
            return false;
        };
        let mut proc_info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(proc_exe.as_ptr(), &mut proc_info) } != 0 {
            return false;
        }
        proc_info.st_dev == exe_info.st_dev && proc_info.st_ino == exe_info.st_ino
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = exe_info;
        true
    }
}

pub fn supported(state_dir: &str, self_exe_path: &str) -> bool {
    if state_dir.is_empty() || self_exe_path.is_empty() || !self_exe_path.starts_with('/') {
        return false;
    }
    let (Ok(exe_c), Ok(state_c)) = (CString::new(self_exe_path), CString::new(state_dir)) else {
        return false;
    };
    let mut exe_info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(exe_c.as_ptr(), &mut exe_info) } != 0
        || (exe_info.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        return false;
    }
    if !check_linux_proc_self_exe_match(&exe_info) {
        return false;
    }
    let parent = parent_directory(self_exe_path);
    let Ok(parent_c) = CString::new(parent.as_str()) else {
        return false;
    };
    if unsafe { libc::access(parent_c.as_ptr(), libc::W_OK) } != 0 {
        return false;
    }
    let mut parent_info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(parent_c.as_ptr(), &mut parent_info) } != 0 {
        return false;
    }
    let mut parent_vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(parent_c.as_ptr(), &mut parent_vfs) } != 0
        || (parent_vfs.f_flag & libc::ST_RDONLY) != 0
    {
        return false;
    }
    let mut state_info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(state_c.as_ptr(), &mut state_info) } != 0
        || (state_info.st_mode & libc::S_IFMT) != libc::S_IFDIR
    {
        return false;
    }
    if unsafe { libc::access(state_c.as_ptr(), libc::W_OK) } != 0 {
        return false;
    }
    let mut state_vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(state_c.as_ptr(), &mut state_vfs) } != 0 {
        return false;
    }
    if (state_vfs.f_flag & libc::ST_RDONLY) != 0 {
        return false;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if (state_vfs.f_flag & libc::ST_NOEXEC) != 0 {
        return false;
    }
    state_info.st_dev == parent_info.st_dev
}

pub fn prune_stale_stage_files(state_dir: &str) {
    if state_dir.is_empty() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(state_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(UPDATE_STAGE_PREFIX)
            || !name_str.ends_with(UPDATE_STAGE_SUFFIX)
            || name_str.len() <= UPDATE_STAGE_PREFIX.len() + UPDATE_STAGE_SUFFIX.len()
        {
            continue;
        }
        let full = join_path(state_dir, name_str);
        let Ok(cpath) = CString::new(full.as_str()) else {
            continue;
        };
        let mut info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(cpath.as_ptr(), &mut info) } == 0
            && (info.st_mode & libc::S_IFMT) == libc::S_IFREG
        {
            unsafe { libc::unlink(cpath.as_ptr()) };
        }
    }
}

pub fn create_staged_file(state_dir: &str) -> Result<(i32, String), String> {
    for _ in 0..8 {
        let mut rand_buf = [0u8; 8];
        if random_bytes(&mut rand_buf).is_err() {
            let mix = (monotonic_ms_now() as u64) ^ ((unsafe { libc::getpid() } as u64) << 32);
            rand_buf = mix.to_le_bytes();
        }
        let name = format!(
            "{}{}{}",
            UPDATE_STAGE_PREFIX,
            to_hex_lower(&rand_buf),
            UPDATE_STAGE_SUFFIX
        );
        let candidate = join_path(state_dir, &name);
        let Ok(cpath) = CString::new(candidate.as_str()) else {
            continue;
        };
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd >= 0 {
            return Ok((fd, candidate));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!(
                "cannot create a staged update file in {state_dir}: {err}"
            ));
        }
    }
    Err(format!(
        "cannot create a unique staged update file in {state_dir}"
    ))
}

pub fn probe_staged_binary(staged_path: &str, expected_version: &str) -> Result<(), String> {
    let mut pipe_fds = [-1i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err(format!(
            "pipe for the update probe failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        libc::fcntl(pipe_fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(pipe_fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let c_staged = CString::new(staged_path).map_err(|_| "invalid staged path".to_string())?;
    let argv = [c_staged.as_ptr(), c"--version".as_ptr(), std::ptr::null()];
    let envp = [
        c"PATH=/system/bin:/sbin:/usr/sbin:/usr/bin:/bin".as_ptr(),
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
        return Err(format!("fork for the update probe failed: {err}"));
    }
    if pid == 0 {
        set_process_name_cstr(c"pockd-probe");
        reset_child_signals();
        unsafe {
            libc::close(pipe_fds[0]);
            let mut out_fd = pipe_fds[1];
            if !relocate_fd_above_stderr(&mut out_fd) {
                libc::_exit(126);
            }
            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if devnull >= 0 {
                libc::dup2(devnull, libc::STDIN_FILENO);
                libc::dup2(devnull, libc::STDERR_FILENO);
                if devnull > libc::STDERR_FILENO {
                    libc::close(devnull);
                }
            }
            libc::dup2(out_fd, libc::STDOUT_FILENO);
            if out_fd > libc::STDERR_FILENO {
                libc::close(out_fd);
            }
            close_descriptors_above(libc::STDERR_FILENO, -1, -1);
            libc::execve(c_staged.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }

    unsafe {
        libc::close(pipe_fds[1]);
        let fl = libc::fcntl(pipe_fds[0], libc::F_GETFL, 0);
        if fl >= 0 {
            libc::fcntl(pipe_fds[0], libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }

    let deadline = monotonic_ms_now() + UPDATE_PROBE_TIMEOUT_MS as i64;
    let mut output = Vec::new();
    let mut truncated = false;
    let mut timed_out = false;
    let mut buf = [0u8; 256];

    loop {
        let now = monotonic_ms_now();
        let remaining = deadline - now;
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
            let chunk = &buf[..n as usize];
            if output.len() + chunk.len() > UPDATE_PROBE_OUTPUT_LIMIT {
                let keep = UPDATE_PROBE_OUTPUT_LIMIT.saturating_sub(output.len());
                output.extend_from_slice(&chunk[..keep]);
                truncated = true;
                break;
            }
            output.extend_from_slice(chunk);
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

    if timed_out || truncated {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }

    let mut status: libc::c_int = 0;
    let reap_deadline = monotonic_ms_now() + 1000;
    let mut reaped = false;
    while monotonic_ms_now() < reap_deadline {
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid {
            reaped = true;
            break;
        }
        if r < 0 {
            break;
        }
        let wait_left = deadline - monotonic_ms_now();
        if !timed_out && wait_left <= 0 {
            timed_out = true;
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if !reaped {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &mut status, 0);
        }
    }

    if timed_out {
        return Err(format!(
            "the staged binary did not answer --version within {UPDATE_PROBE_TIMEOUT_MS} ms"
        ));
    }
    if truncated {
        return Err(format!(
            "the staged binary printed more than {UPDATE_PROBE_OUTPUT_LIMIT} bytes during the --version probe"
        ));
    }
    if !libc::WIFEXITED(status) {
        return Err(
            "the staged binary did not exit normally during the --version probe".to_string(),
        );
    }
    let code = libc::WEXITSTATUS(status);
    if code != 0 {
        return Err(format!(
            "the staged binary answered --version with exit code {code}"
        ));
    }
    let out_str = String::from_utf8_lossy(&output);
    let trimmed = trim_ascii(&out_str);
    let expected = format!("pockd {expected_version}");
    if trimmed != expected {
        return Err(format!(
            "the staged binary reported [{}] instead of [{}]",
            sanitize_diagnostic(trimmed),
            expected
        ));
    }
    Ok(())
}

fn copy_regular_file(source: &str, dest: &str, mode: libc::mode_t) -> bool {
    let (Ok(src_c), Ok(dst_c)) = (CString::new(source), CString::new(dest)) else {
        return false;
    };
    let in_fd = unsafe {
        libc::open(
            src_c.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if in_fd < 0 {
        return false;
    }
    let mut in_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(in_fd, &mut in_stat) } != 0
        || (in_stat.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        unsafe { libc::close(in_fd) };
        return false;
    }
    let out_fd = unsafe {
        libc::open(
            dst_c.as_ptr(),
            libc::O_CREAT | libc::O_TRUNC | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if out_fd < 0 {
        unsafe { libc::close(in_fd) };
        return false;
    }
    let mut out_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(out_fd, &mut out_stat) } != 0
        || (out_stat.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        unsafe {
            libc::close(in_fd);
            libc::close(out_fd);
        }
        return false;
    }
    let mut ok = true;
    let mut buf = [0u8; 65536];
    loop {
        let n = unsafe { libc::read(in_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        if n == 0 {
            break;
        }
        let mut written = 0usize;
        while written < n as usize {
            let w = unsafe {
                libc::write(
                    out_fd,
                    buf[written..].as_ptr() as *const libc::c_void,
                    n as usize - written,
                )
            };
            if w < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                ok = false;
                break;
            }
            written += w as usize;
        }
        if !ok {
            break;
        }
    }
    if ok && unsafe { libc::fsync(out_fd) } != 0 {
        ok = false;
    }
    unsafe {
        libc::close(out_fd);
        libc::close(in_fd);
    }
    if !ok {
        unsafe { libc::unlink(dst_c.as_ptr()) };
    }
    ok
}

fn fsync_directory(dir_path: &str) {
    let Ok(cpath) = CString::new(dir_path) else {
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

pub fn install_staged_binary(
    staged_path: &str,
    self_exe_path: &str,
    state_dir: &str,
) -> Result<i32, String> {
    let exe_c = CString::new(self_exe_path).map_err(|_| "invalid exe path".to_string())?;
    let staged_c = CString::new(staged_path).map_err(|_| "invalid staged path".to_string())?;

    let mut exe_info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(exe_c.as_ptr(), &mut exe_info) } != 0
        || (exe_info.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        return Err(format!(
            "the running binary {self_exe_path} is not a regular file"
        ));
    }
    if !check_linux_proc_self_exe_match(&exe_info) {
        return Err(format!(
            "{self_exe_path} no longer refers to the running binary"
        ));
    }
    let target_mode = ((exe_info.st_mode & 0o777) | 0o700) as libc::mode_t;

    let prev_path = join_path(state_dir, PREVIOUS_BINARY_NAME);
    if let Ok(prev_c) = CString::new(prev_path.as_str()) {
        unsafe { libc::unlink(prev_c.as_ptr()) };
        if unsafe { libc::link(exe_c.as_ptr(), prev_c.as_ptr()) } != 0
            && !copy_regular_file(self_exe_path, &prev_path, 0o700)
        {
            eprintln!("pockd: warning could not back up {self_exe_path} to {prev_path}");
        }
    }

    if unsafe { libc::chmod(staged_c.as_ptr(), target_mode) } != 0 {
        return Err(format!(
            "cannot set the installed mode on {staged_path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut staged_lstat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(staged_c.as_ptr(), &mut staged_lstat) } != 0
        || (staged_lstat.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        return Err(format!(
            "the staged binary {staged_path} is not a regular file"
        ));
    }
    let verified_fd = unsafe {
        libc::open(
            staged_c.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if verified_fd < 0 {
        return Err(format!(
            "cannot pin the staged binary {staged_path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut staged_fstat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(verified_fd, &mut staged_fstat) } != 0
        || (staged_fstat.st_mode & libc::S_IFMT) != libc::S_IFREG
        || staged_fstat.st_dev != staged_lstat.st_dev
        || staged_fstat.st_ino != staged_lstat.st_ino
    {
        unsafe { libc::close(verified_fd) };
        return Err(format!(
            "the staged binary {staged_path} changed before it could be installed"
        ));
    }
    if unsafe { libc::rename(staged_c.as_ptr(), exe_c.as_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(verified_fd) };
        return Err(format!(
            "cannot install {staged_path} over {self_exe_path}: {err}"
        ));
    }
    fsync_directory(&parent_directory(self_exe_path));
    Ok(verified_fd)
}

pub fn restore_previous_binary(state_dir: &str, self_exe_path: &str) -> bool {
    let prev_path = join_path(state_dir, PREVIOUS_BINARY_NAME);
    let (Ok(prev_c), Ok(exe_c)) = (
        CString::new(prev_path.as_str()),
        CString::new(self_exe_path),
    ) else {
        return false;
    };
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(prev_c.as_ptr(), &mut info) } != 0
        || (info.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        return false;
    }
    if unsafe { libc::rename(prev_c.as_ptr(), exe_c.as_ptr()) } != 0 {
        return false;
    }
    fsync_directory(&parent_directory(self_exe_path));
    true
}
