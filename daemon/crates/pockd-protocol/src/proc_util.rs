// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::ffi::CStr;
use std::sync::atomic::{AtomicI32, Ordering};

static SIGNAL_STOP_FD: AtomicI32 = AtomicI32::new(-1);

pub fn set_signal_stop_fd(fd: i32) {
    SIGNAL_STOP_FD.store(fd, Ordering::SeqCst);
}

pub fn clear_signal_stop_fd() {
    SIGNAL_STOP_FD.store(-1, Ordering::SeqCst);
}

pub fn signal_stop_fd() -> i32 {
    SIGNAL_STOP_FD.load(Ordering::Relaxed)
}

#[cfg(target_os = "android")]
#[inline]
unsafe fn errno_ptr() -> *mut libc::c_int {
    libc::__errno()
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
#[inline]
unsafe fn errno_ptr() -> *mut libc::c_int {
    libc::__errno_location()
}

#[cfg(target_os = "macos")]
#[inline]
unsafe fn errno_ptr() -> *mut libc::c_int {
    libc::__error()
}

#[inline]
pub fn get_errno() -> i32 {
    unsafe { *errno_ptr() }
}

#[inline]
pub fn set_errno(val: i32) {
    unsafe {
        *errno_ptr() = val;
    }
}

#[repr(C)]
pub union CmsgBuf<const N: usize> {
    pub _align: libc::cmsghdr,
    pub bytes: [u8; N],
}

impl<const N: usize> CmsgBuf<N> {
    pub fn zeroed() -> Self {
        Self { bytes: [0u8; N] }
    }

    pub fn as_mut_ptr(&mut self) -> *mut libc::c_void {
        unsafe { self.bytes.as_mut_ptr() as *mut libc::c_void }
    }

    pub const fn capacity(&self) -> usize {
        N
    }
}

pub fn reset_child_signals() {
    clear_signal_stop_fd();
    unsafe {
        for sig in [
            libc::SIGTERM,
            libc::SIGINT,
            libc::SIGHUP,
            libc::SIGPIPE,
            libc::SIGCHLD,
        ] {
            libc::signal(sig, libc::SIG_DFL);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            libc::signal(libc::SIGPWR, libc::SIG_DFL);
        }
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
    }
}

pub fn set_process_name_cstr(name: &CStr) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        libc::prctl(libc::PR_SET_NAME, name.as_ptr() as libc::c_ulong, 0, 0, 0);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = name;
    }
}

pub fn set_process_name_bytes(name: &[u8]) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut buf = [0u8; 16];
        let mut n = 0usize;
        for &b in name.iter().take(15) {
            if b == 0 {
                break;
            }
            buf[n] = b;
            n += 1;
        }
        buf[n] = 0;
        unsafe {
            libc::prctl(libc::PR_SET_NAME, buf.as_ptr() as libc::c_ulong, 0, 0, 0);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = name;
    }
}

pub fn relocate_fd_above_stderr(fd: &mut i32) -> bool {
    if *fd < 0 {
        return false;
    }
    if *fd > libc::STDERR_FILENO {
        return true;
    }
    let moved = unsafe { libc::fcntl(*fd, libc::F_DUPFD_CLOEXEC, libc::STDERR_FILENO + 1) };
    if moved < 0 {
        return false;
    }
    unsafe { libc::close(*fd) };
    *fd = moved;
    true
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn try_close_range_excluding(highest_kept: i32, first_kept: i32, second_kept: i32) -> bool {
    let start = highest_kept.saturating_add(1).max(0) as u32;
    let mut kept = [u32::MAX; 2];
    let mut kept_len = 0usize;
    for fd in [first_kept, second_kept] {
        if fd >= 0 && (fd as u32) >= start {
            kept[kept_len] = fd as u32;
            kept_len += 1;
        }
    }
    if kept_len == 2 && kept[0] > kept[1] {
        kept.swap(0, 1);
    }
    if kept_len == 2 && kept[0] == kept[1] {
        kept_len = 1;
    }
    let mut cur = start;
    for &k in &kept[..kept_len] {
        if cur < k {
            let rc = unsafe { libc::syscall(libc::SYS_close_range, cur, k - 1, 0u32) };
            if rc != 0 {
                return false;
            }
        }
        cur = k.saturating_add(1);
    }
    let rc = unsafe { libc::syscall(libc::SYS_close_range, cur, u32::MAX, 0u32) };
    rc == 0
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_positive_fd_bytes(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val: i32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as i32)?;
    }
    Some(val)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn try_close_via_proc_self_fd(highest_kept: i32, first_kept: i32, second_kept: i32) -> bool {
    let dir_fd = unsafe {
        libc::open(
            c"/proc/self/fd".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return false;
    }
    #[repr(C)]
    struct AlignedBuf([u64; 512]);
    let mut aligned = AlignedBuf([0u64; 512]);
    let buf_ptr = aligned.0.as_mut_ptr() as *mut u8;
    let buf_len = std::mem::size_of::<AlignedBuf>();
    let mut ok = true;
    loop {
        let nread = unsafe { libc::syscall(libc::SYS_getdents64, dir_fd, buf_ptr, buf_len) };
        if nread < 0 {
            if get_errno() == libc::EINTR {
                continue;
            }
            ok = false;
            break;
        }
        if nread == 0 {
            break;
        }
        let mut offset = 0usize;
        while offset + 19 <= nread as usize {
            let reclen = unsafe {
                let lo = *buf_ptr.add(offset + 16) as u16;
                let hi = *buf_ptr.add(offset + 17) as u16;
                u16::from_ne_bytes([lo as u8, hi as u8]) as usize
            };
            if reclen < 19 || offset + reclen > nread as usize {
                ok = false;
                break;
            }
            let name_start = offset + 19;
            let mut name_end = name_start;
            let limit = offset + reclen;
            while name_end < limit && unsafe { *buf_ptr.add(name_end) } != 0 {
                name_end += 1;
            }
            let name_slice = unsafe {
                std::slice::from_raw_parts(buf_ptr.add(name_start), name_end - name_start)
            };
            if let Some(fd) = parse_positive_fd_bytes(name_slice) {
                if fd > highest_kept && fd != dir_fd && fd != first_kept && fd != second_kept {
                    unsafe { libc::close(fd) };
                }
            }
            offset += reclen;
        }
        if !ok {
            break;
        }
    }
    unsafe { libc::close(dir_fd) };
    ok
}

pub fn close_descriptors_above(highest_kept: i32, first_kept: i32, second_kept: i32) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if try_close_range_excluding(highest_kept, first_kept, second_kept) {
            return;
        }
        if try_close_via_proc_self_fd(highest_kept, first_kept, second_kept) {
            return;
        }
    }
    let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
    let limit = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0
        && rl.rlim_cur != libc::RLIM_INFINITY
        && rl.rlim_cur > 0
    {
        (rl.rlim_cur as u64).clamp(1024, 65536) as i32
    } else {
        let max_fd = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        if max_fd <= 0 {
            4096
        } else {
            (max_fd as u64).clamp(1024, 65536) as i32
        }
    };
    for fd in (highest_kept + 1)..limit {
        if fd != first_kept && fd != second_kept {
            unsafe { libc::close(fd) };
        }
    }
}

pub fn format_u64_stack(mut val: u64, buf: &mut [u8; 24]) -> &[u8] {
    if val == 0 {
        buf[23] = b'0';
        return &buf[23..24];
    }
    let mut pos = 24usize;
    while val > 0 && pos > 0 {
        pos -= 1;
        buf[pos] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    &buf[pos..24]
}

pub fn format_i32_stack(val: i32, buf: &mut [u8; 24]) -> &[u8] {
    let neg = val < 0;
    let abs_val = val.unsigned_abs() as u64;
    let mut pos = 24usize;
    let mut v = abs_val;
    if v == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while v > 0 && pos > 0 {
            pos -= 1;
            buf[pos] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    if neg && pos > 0 {
        pos -= 1;
        buf[pos] = b'-';
    }
    &buf[pos..24]
}

pub fn format_proc_self_fd_cstr(fd: i32, buf: &mut [u8; 64]) -> Option<*const libc::c_char> {
    if fd < 0 {
        return None;
    }
    let prefix = b"/proc/self/fd/";
    let mut num_buf = [0u8; 24];
    let digits = format_u64_stack(fd as u64, &mut num_buf);
    let total = prefix.len() + digits.len();
    if total + 1 > buf.len() {
        return None;
    }
    buf[..prefix.len()].copy_from_slice(prefix);
    buf[prefix.len()..total].copy_from_slice(digits);
    buf[total] = 0;
    Some(buf.as_ptr() as *const libc::c_char)
}

pub fn write_all_fd_raw(fd: i32, bytes: &[u8]) {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let n = unsafe {
            libc::write(
                fd,
                bytes[pos..].as_ptr() as *const libc::c_void,
                bytes.len() - pos,
            )
        };
        if n <= 0 {
            if n < 0 && get_errno() == libc::EINTR {
                continue;
            }
            break;
        }
        pos += n as usize;
    }
}
