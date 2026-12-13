// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::ffi::{CStr, CString};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicI32, Ordering};

#[cfg(any(target_os = "linux", target_os = "android"))]
use pockd_protocol::mount_plan::{
    xdg_runtime_guest_path, MountEntry, MountScope, MountType, ANDROID_INET_GID,
    ANDROID_MEDIA_RW_GID,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use pockd_protocol::proc_util::{
    format_i32_stack, format_u64_stack, get_errno, relocate_fd_above_stderr, set_process_name_cstr,
    write_all_fd_raw, CmsgBuf,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use pockd_protocol::protocol::monotonic_ms_now;
#[cfg(any(target_os = "linux", target_os = "android"))]
use pockd_protocol::usb_policy::{
    padded_triple, UsbKind, UsbNodeSpec, USB_BUS_RELATIVE_ROOT, USB_DEVICE_CONTEXT, USB_MAX_GRANTS,
    USB_MAX_INSPECTED_FDS_PER_PROCESS, USB_NODE_HELPER_BUDGET_MS,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::fs_ops::{
    chmod_without_following_cstr, close_descriptors_above, linux_loop, open_subtree_no_follow,
    reap_child_bounded, reset_child_signals,
};

pub const DAEMON_OOM_SCORE_ADJUST: i32 = -800;
pub const CONTAINER_INIT_OOM_SCORE_ADJUST: i32 = 0;
pub const CONTAINER_WORKLOAD_OOM_SCORE_ADJUST: i32 = 300;
pub const UNMOUNT_RETRY_ATTEMPTS: usize = 20;
pub const LOOP_ATTACH_ATTEMPTS: usize = 8;

#[cfg(target_os = "android")]
extern "C" {
    fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
}

pub fn read_android_property(name: &str) -> String {
    #[cfg(target_os = "android")]
    {
        let Ok(cname) = CString::new(name) else {
            return String::new();
        };
        let mut buf = [0u8; 96];
        let len =
            unsafe { __system_property_get(cname.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char) };
        if len <= 0 {
            return String::new();
        }
        String::from_utf8_lossy(&buf[..(len as usize).min(buf.len())]).into_owned()
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = name;
        String::new()
    }
}

pub fn apply_oom_score_adjust(score: i32) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let fd = unsafe {
            libc::open(
                c"/proc/self/oom_score_adj".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            let mut buf = [0u8; 24];
            let text = format_i32_stack(score, &mut buf);
            write_all_fd_raw(fd, text);
            unsafe { libc::close(fd) };
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = score;
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CAP_CHOWN: u32 = 0;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CAP_DAC_OVERRIDE: u32 = 1;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CAP_FOWNER: u32 = 3;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CAP_FSETID: u32 = 4;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CAP_KILL: u32 = 5;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CAP_SETGID: u32 = 6;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CAP_SETUID: u32 = 7;

#[cfg(any(target_os = "linux", target_os = "android"))]
const PR_SET_KEEPCAPS: libc::c_int = 8;
#[cfg(any(target_os = "linux", target_os = "android"))]
const PR_CAPBSET_DROP: libc::c_int = 24;
#[cfg(any(target_os = "linux", target_os = "android"))]
const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
#[cfg(any(target_os = "linux", target_os = "android"))]
const PR_CAP_AMBIENT: libc::c_int = 47;
#[cfg(any(target_os = "linux", target_os = "android"))]
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

#[cfg(any(target_os = "linux", target_os = "android"))]
const TIOCSPTLCK: u32 = 0x4004_5431;
#[cfg(any(target_os = "linux", target_os = "android"))]
const TIOCGPTN: u32 = 0x8004_5430;
#[cfg(any(target_os = "linux", target_os = "android"))]
const TIOCGPTPEER: u32 = 0x5441;
#[cfg(any(target_os = "linux", target_os = "android"))]
const TIOCVHANGUP: u32 = 0x5437;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
static CONTAINER_INIT_STOP: AtomicI32 = AtomicI32::new(0);

#[cfg(any(target_os = "linux", target_os = "android"))]
extern "C" fn on_init_stop(_sig: libc::c_int) {
    CONTAINER_INIT_STOP.store(1, Ordering::Relaxed);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
extern "C" fn on_init_sigchld(_sig: libc::c_int) {}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn read_last_capability() -> u32 {
    let fd = unsafe {
        libc::open(
            c"/proc/sys/kernel/cap_last_cap".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return 63;
    }
    let mut buf = [0u8; 32];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    unsafe { libc::close(fd) };
    if n <= 0 {
        return 63;
    }
    let mut val: u32 = 0;
    let mut saw_digit = false;
    for &b in &buf[..n as usize] {
        if b.is_ascii_digit() {
            saw_digit = true;
            val = match val
                .checked_mul(10)
                .and_then(|v| v.checked_add((b - b'0') as u32))
            {
                Some(v) => v,
                None => return 63,
            };
        } else if saw_digit {
            break;
        }
    }
    if saw_digit && (30..=127).contains(&val) {
        val
    } else {
        63
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn apply_capability_lockdown(
    allow_sudo: bool,
    last_cap: u32,
    pid_ns_active: bool,
    clear_permitted: bool,
) -> Result<(), &'static str> {
    for cap in 0..=last_cap {
        let keep = allow_sudo
            && (matches!(
                cap,
                CAP_CHOWN | CAP_DAC_OVERRIDE | CAP_FOWNER | CAP_FSETID | CAP_SETUID | CAP_SETGID
            ) || (pid_ns_active && cap == CAP_KILL));
        if keep {
            continue;
        }
        let rc = unsafe { libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
        if rc != 0 && get_errno() != libc::EINVAL {
            return Err("prctl(PR_CAPBSET_DROP) failed");
        }
    }
    if unsafe { libc::prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) } != 0 && get_errno() != libc::EINVAL {
        return Err("prctl(PR_SET_KEEPCAPS) failed");
    }
    if unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) } != 0
        && get_errno() != libc::EINVAL
    {
        return Err("prctl(PR_CAP_AMBIENT_CLEAR_ALL) failed");
    }
    if !allow_sudo && unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err("prctl(PR_SET_NO_NEW_PRIVS) failed");
    }
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    if unsafe { libc::syscall(libc::SYS_capget, &mut header as *mut _, data.as_mut_ptr()) } != 0 {
        return Err("capget failed");
    }
    for slot in &mut data {
        slot.inheritable = 0;
        if clear_permitted {
            slot.effective = 0;
            slot.permitted = 0;
        }
    }
    if unsafe { libc::syscall(libc::SYS_capset, &mut header as *mut _, data.as_ptr()) } != 0 {
        return Err("capset failed");
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn drop_privileges(uid: u32, gid: u32) -> bool {
    let groups: [libc::gid_t; 3] = [
        gid as libc::gid_t,
        ANDROID_MEDIA_RW_GID as libc::gid_t,
        ANDROID_INET_GID as libc::gid_t,
    ];
    let single = [gid as libc::gid_t];
    unsafe {
        if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0
            && libc::setgroups(1, single.as_ptr()) != 0
            && libc::setgroups(0, std::ptr::null()) != 0
        {
            return false;
        }
        if libc::setresgid(gid as libc::gid_t, gid as libc::gid_t, gid as libc::gid_t) != 0 {
            return false;
        }
        if libc::setresuid(uid as libc::uid_t, uid as libc::uid_t, uid as libc::uid_t) != 0 {
            return false;
        }
    }
    true
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn existing_mount_flags_cstr(ctarget: *const libc::c_char) -> libc::c_ulong {
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(ctarget, &mut vfs) } != 0 {
        return 0;
    }
    let mut flags: libc::c_ulong = 0;
    if (vfs.f_flag & libc::ST_RDONLY) != 0 {
        flags |= libc::MS_RDONLY;
    }
    if (vfs.f_flag & libc::ST_NOSUID) != 0 {
        flags |= libc::MS_NOSUID;
    }
    if (vfs.f_flag & libc::ST_NODEV) != 0 {
        flags |= libc::MS_NODEV;
    }
    if (vfs.f_flag & libc::ST_NOEXEC) != 0 {
        flags |= libc::MS_NOEXEC;
    }
    if (vfs.f_flag & libc::ST_NOATIME) != 0 {
        flags |= libc::MS_NOATIME;
    }
    if (vfs.f_flag & libc::ST_NODIRATIME) != 0 {
        flags |= libc::MS_NODIRATIME;
    }
    if (vfs.f_flag & libc::ST_RELATIME) != 0 {
        flags |= libc::MS_RELATIME;
    }
    flags
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn existing_mount_flags(target: &str) -> libc::c_ulong {
    let Ok(ctarget) = CString::new(target) else {
        return 0;
    };
    existing_mount_flags_cstr(ctarget.as_ptr())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn entry_security_flags(entry: &MountEntry) -> libc::c_ulong {
    let mut flags: libc::c_ulong = 0;
    if entry.read_only {
        flags |= libc::MS_RDONLY;
    }
    if entry.no_suid {
        flags |= libc::MS_NOSUID;
    }
    if entry.no_dev {
        flags |= libc::MS_NODEV;
    }
    if entry.no_exec {
        flags |= libc::MS_NOEXEC;
    }
    if entry.no_atime {
        flags |= libc::MS_NOATIME;
    }
    flags
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn apply_mount(entry: &MountEntry, source_override: &str) -> Result<bool, String> {
    let source = if source_override.is_empty() {
        entry.source.as_str()
    } else {
        source_override
    };
    let c_src = CString::new(source).map_err(|_| format!("invalid mount source {source}"))?;
    let c_tgt = CString::new(entry.target.as_str())
        .map_err(|_| format!("invalid mount target {}", entry.target))?;
    let sec_flags = entry_security_flags(entry);

    match entry.mount_type {
        MountType::BindDirectory | MountType::RecursiveBind => {
            let bind_flags = if entry.mount_type == MountType::RecursiveBind {
                libc::MS_BIND | libc::MS_REC
            } else {
                libc::MS_BIND
            };
            if unsafe {
                libc::mount(
                    c_src.as_ptr(),
                    c_tgt.as_ptr(),
                    std::ptr::null(),
                    bind_flags,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(format!(
                    "bind mount {} -> {} failed: {}",
                    source,
                    entry.target,
                    std::io::Error::last_os_error()
                ));
            }
            if sec_flags != 0 {
                let mut preserved = existing_mount_flags(&entry.target);
                if (sec_flags & libc::MS_NOSUID) == 0 {
                    preserved &= !libc::MS_NOSUID;
                }
                if (sec_flags & libc::MS_NOEXEC) == 0 {
                    preserved &= !libc::MS_NOEXEC;
                }
                if unsafe {
                    libc::mount(
                        std::ptr::null(),
                        c_tgt.as_ptr(),
                        std::ptr::null(),
                        libc::MS_REMOUNT | bind_flags | preserved | sec_flags,
                        std::ptr::null(),
                    )
                } != 0
                {
                    let err = std::io::Error::last_os_error();
                    unsafe { libc::umount2(c_tgt.as_ptr(), libc::MNT_DETACH) };
                    return Err(format!("security remount {} failed: {err}", entry.target));
                }
            }
            Ok(false)
        }
        MountType::Proc => {
            let c_fs = CString::new("proc").unwrap();
            let c_data = CString::new(entry.data.as_str()).unwrap();
            let data_ptr = if entry.data.is_empty() {
                std::ptr::null()
            } else {
                c_data.as_ptr() as *const libc::c_void
            };
            if unsafe {
                libc::mount(
                    c_src.as_ptr(),
                    c_tgt.as_ptr(),
                    c_fs.as_ptr(),
                    sec_flags,
                    data_ptr,
                )
            } == 0
            {
                return Ok(entry.data.contains("hidepid"));
            }
            if !entry.data.is_empty()
                && unsafe {
                    libc::mount(
                        c_src.as_ptr(),
                        c_tgt.as_ptr(),
                        c_fs.as_ptr(),
                        sec_flags,
                        std::ptr::null(),
                    )
                } == 0
            {
                return Ok(false);
            }
            Err(format!(
                "mount proc on {} failed: {}",
                entry.target,
                std::io::Error::last_os_error()
            ))
        }
        _ => {
            let c_fs = CString::new(entry.mount_type.fs_type_name()).unwrap();
            let c_data = CString::new(entry.data.as_str()).unwrap();
            let data_ptr = if entry.data.is_empty() {
                std::ptr::null()
            } else {
                c_data.as_ptr() as *const libc::c_void
            };
            if unsafe {
                libc::mount(
                    c_src.as_ptr(),
                    c_tgt.as_ptr(),
                    c_fs.as_ptr(),
                    sec_flags,
                    data_ptr,
                )
            } != 0
            {
                return Err(format!(
                    "mount {} ({}) on {} failed: {}",
                    source,
                    entry.mount_type.fs_type_name(),
                    entry.target,
                    std::io::Error::last_os_error()
                ));
            }
            Ok(false)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn await_loop_node(index: i32) -> Option<String> {
    let deadline = monotonic_ms_now() + 500;
    let candidates = [
        format!("/dev/block/loop{index}"),
        format!("/dev/loop{index}"),
    ];
    while monotonic_ms_now() <= deadline {
        for cand in &candidates {
            if let Ok(cpath) = CString::new(cand.as_str()) {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::stat(cpath.as_ptr(), &mut st) } == 0
                    && (st.st_mode & libc::S_IFMT) == libc::S_IFBLK
                {
                    return Some(cand.clone());
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn attach_loop_device(image_path: &str, image_fd: i32) -> Result<(String, i32, bool), String> {
    let mut last_err = String::from("cannot attach loop device");
    for attempt in 0..LOOP_ATTACH_ATTEMPTS {
        let mut control_fd = -1i32;
        for ctrl in ["/dev/loop-control", "/dev/block/loop-control"] {
            if let Ok(cctrl) = CString::new(ctrl) {
                let fd = unsafe { libc::open(cctrl.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
                if fd >= 0 {
                    control_fd = fd;
                    break;
                }
            }
        }
        if control_fd < 0 {
            return Err(format!(
                "cannot open /dev/loop-control: {}",
                std::io::Error::last_os_error()
            ));
        }
        let idx = unsafe { libc::ioctl(control_fd, linux_loop::LOOP_CTL_GET_FREE as _) };
        let ctl_errno = std::io::Error::last_os_error().raw_os_error();
        unsafe { libc::close(control_fd) };
        if idx < 0 {
            last_err = format!(
                "LOOP_CTL_GET_FREE failed: {}",
                std::io::Error::from_raw_os_error(ctl_errno.unwrap_or(0))
            );
            if matches!(ctl_errno, Some(libc::EBUSY | libc::EAGAIN | libc::EINTR)) {
                std::thread::sleep(std::time::Duration::from_millis(20 * (attempt as u64 + 1)));
                continue;
            }
            return Err(last_err);
        }
        let Some(dev_path) = await_loop_node(idx) else {
            last_err = format!("loop device loop{idx} did not appear");
            std::thread::sleep(std::time::Duration::from_millis(20 * (attempt as u64 + 1)));
            continue;
        };
        let Ok(cdev) = CString::new(dev_path.as_str()) else {
            return Err("invalid loop device path".to_string());
        };
        let loop_fd = unsafe { libc::open(cdev.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if loop_fd < 0 {
            let err = std::io::Error::last_os_error();
            last_err = format!("cannot open {dev_path}: {err}");
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOENT | libc::EACCES | libc::EBUSY)
            ) {
                std::thread::sleep(std::time::Duration::from_millis(20 * (attempt as u64 + 1)));
                continue;
            }
            return Err(last_err);
        }

        let mut configured = false;
        let mut direct_io = false;
        let mut retryable = false;

        for pass in 0..2 {
            let mut cfg = linux_loop::LoopConfig {
                fd: image_fd as u32,
                block_size: 4096,
                ..Default::default()
            };
            cfg.info.lo_flags = linux_loop::LO_FLAGS_AUTOCLEAR
                | if pass == 0 {
                    linux_loop::LO_FLAGS_DIRECT_IO
                } else {
                    0
                };
            let name_bytes = image_path.as_bytes();
            let copy_len = name_bytes.len().min(63);
            cfg.info.lo_file_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
            let rc = unsafe { libc::ioctl(loop_fd, linux_loop::LOOP_CONFIGURE as _, &cfg) };
            if rc == 0 {
                configured = true;
                direct_io = pass == 0;
                break;
            }
            let e = std::io::Error::last_os_error().raw_os_error();
            if matches!(e, Some(libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP)) {
                continue;
            }
            last_err = format!(
                "LOOP_CONFIGURE on {dev_path} failed: {}",
                std::io::Error::from_raw_os_error(e.unwrap_or(0))
            );
            if matches!(e, Some(libc::EBUSY | libc::EAGAIN)) {
                retryable = true;
            }
            break;
        }

        if configured {
            return Ok((dev_path, loop_fd, direct_io));
        }
        if retryable {
            unsafe { libc::close(loop_fd) };
            std::thread::sleep(std::time::Duration::from_millis(20 * (attempt as u64 + 1)));
            continue;
        }

        if unsafe { libc::ioctl(loop_fd, linux_loop::LOOP_SET_FD as _, image_fd) } != 0 {
            let err = std::io::Error::last_os_error();
            last_err = format!("LOOP_SET_FD on {dev_path} failed: {err}");
            unsafe { libc::close(loop_fd) };
            if err.raw_os_error() == Some(libc::EBUSY) {
                std::thread::sleep(std::time::Duration::from_millis(20 * (attempt as u64 + 1)));
                continue;
            }
            return Err(last_err);
        }

        let mut info = linux_loop::LoopInfo64 {
            lo_flags: linux_loop::LO_FLAGS_AUTOCLEAR,
            ..Default::default()
        };
        let name_bytes = image_path.as_bytes();
        let copy_len = name_bytes.len().min(63);
        info.lo_file_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

        let mut status_ok = false;
        for _ in 0..8 {
            if unsafe { libc::ioctl(loop_fd, linux_loop::LOOP_SET_STATUS64 as _, &info) } == 0 {
                status_ok = true;
                break;
            }
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN) {
                std::thread::sleep(std::time::Duration::from_millis(20));
                continue;
            }
            break;
        }
        if !status_ok {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::ioctl(loop_fd, linux_loop::LOOP_CLR_FD as _, 0);
                libc::close(loop_fd);
            }
            return Err(format!("LOOP_SET_STATUS64 on {dev_path} failed: {err}"));
        }

        let _ = unsafe { libc::ioctl(loop_fd, linux_loop::LOOP_SET_BLOCK_SIZE as _, 4096usize) };
        if unsafe { libc::ioctl(loop_fd, linux_loop::LOOP_SET_DIRECT_IO as _, 1usize) } == 0 {
            direct_io = true;
        }
        return Ok((dev_path, loop_fd, direct_io));
    }
    Err(last_err)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn unmount_one_target(target: &str, allow_lazy: bool) -> (bool, bool) {
    let Ok(ctarget) = CString::new(target) else {
        return (false, false);
    };
    let dir_fd = unsafe {
        libc::open(
            ctarget.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd >= 0 {
        unsafe {
            libc::syncfs(dir_fd);
            libc::close(dir_fd);
        }
    }
    for _ in 0..UNMOUNT_RETRY_ATTEMPTS {
        if unsafe { libc::umount2(ctarget.as_ptr(), 0) } == 0 {
            return (true, false);
        }
        let err = std::io::Error::last_os_error().raw_os_error();
        if matches!(err, Some(libc::EINVAL | libc::ENOENT)) {
            return (true, false);
        }
        if err != Some(libc::EBUSY) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if allow_lazy {
        let ok = unsafe { libc::umount2(ctarget.as_ptr(), libc::MNT_DETACH) } == 0;
        return (ok, true);
    }
    (false, false)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct PreparedContainerMount {
    rel_path: String,
    is_under_dev: bool,
    dev_subpath: String,
    is_dev_entry: bool,
    optional: bool,
    create_target: bool,
    mount_type: MountType,
    sec_flags: libc::c_ulong,
    has_hidepid: bool,
    c_source: CString,
    c_target: CString,
    c_fstype: CString,
    c_data: Option<CString>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct PreparedDevNode {
    c_target: CString,
    c_host: CString,
    major: u32,
    minor: u32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct PreparedDevLink {
    c_link: CString,
    target: &'static CStr,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct PreparedContainerInit {
    c_mount_point: CString,
    c_old_root: CString,
    c_dev_null: CString,
    c_proc_sys: CString,
    dev_nodes: Vec<PreparedDevNode>,
    dev_links: Vec<PreparedDevLink>,
    mask_paths: Vec<CString>,
    mounts: Vec<PreparedContainerMount>,
    last_cap: u32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl PreparedContainerInit {
    fn build(mount_point: &str, entries: &[MountEntry]) -> Result<Self, String> {
        let c_mount_point =
            CString::new(mount_point).map_err(|_| format!("invalid mount point {mount_point}"))?;
        let c_old_root = CString::new(format!("{mount_point}/.pivot_old"))
            .map_err(|_| "invalid pivot_old path".to_string())?;
        let c_dev_null = CString::new(format!("{mount_point}/dev/null"))
            .map_err(|_| "invalid dev/null path".to_string())?;
        let c_proc_sys = CString::new(format!("{mount_point}/proc/sys"))
            .map_err(|_| "invalid proc/sys path".to_string())?;

        let dev_dir = format!("{mount_point}/dev");
        let raw_nodes: [(&str, u32, u32); 6] = [
            ("null", 1, 3),
            ("zero", 1, 5),
            ("full", 1, 7),
            ("random", 1, 8),
            ("urandom", 1, 9),
            ("tty", 5, 0),
        ];
        let mut dev_nodes = Vec::with_capacity(raw_nodes.len());
        for (name, major, minor) in raw_nodes {
            dev_nodes.push(PreparedDevNode {
                c_target: CString::new(format!("{dev_dir}/{name}"))
                    .map_err(|_| format!("invalid dev node {name}"))?,
                c_host: CString::new(format!("/dev/{name}")).unwrap(),
                major,
                minor,
            });
        }

        let raw_links: [(&str, &'static CStr); 5] = [
            ("fd", c"/proc/self/fd"),
            ("stdin", c"/proc/self/fd/0"),
            ("stdout", c"/proc/self/fd/1"),
            ("stderr", c"/proc/self/fd/2"),
            ("ptmx", c"pts/ptmx"),
        ];
        let mut dev_links = Vec::with_capacity(raw_links.len());
        for (name, target) in raw_links {
            dev_links.push(PreparedDevLink {
                c_link: CString::new(format!("{dev_dir}/{name}"))
                    .map_err(|_| format!("invalid dev symlink {name}"))?,
                target,
            });
        }

        let raw_masks = [
            "proc/sysrq-trigger",
            "proc/kcore",
            "proc/kmsg",
            "proc/sched_debug",
            "proc/timer_list",
            "proc/latency_stats",
            "proc/kallsyms",
            "proc/keys",
            "proc/bus",
            "proc/fs",
            "proc/irq",
            "proc/scsi",
            "sys/firmware",
        ];
        let mut mask_paths = Vec::with_capacity(raw_masks.len());
        for rel in raw_masks {
            mask_paths.push(
                CString::new(format!("{mount_point}/{rel}"))
                    .map_err(|_| format!("invalid mask path {rel}"))?,
            );
        }

        let mp_prefix = format!("{mount_point}/");
        let mut mounts = Vec::new();
        for entry in entries.iter().filter(|e| e.scope == MountScope::Container) {
            let Some(rel) = entry.target.strip_prefix(&mp_prefix) else {
                if entry.optional {
                    continue;
                }
                return Err(format!("mount target escapes rootfs: {}", entry.target));
            };
            let (is_under_dev, dev_subpath) = match rel.strip_prefix("dev/") {
                Some(sub) => (true, sub.to_string()),
                None => (false, String::new()),
            };
            let c_source = CString::new(entry.source.as_str())
                .map_err(|_| format!("invalid mount source {}", entry.source))?;
            let c_target = CString::new(entry.target.as_str())
                .map_err(|_| format!("invalid mount target {}", entry.target))?;
            let c_fstype = CString::new(entry.mount_type.fs_type_name())
                .map_err(|_| "invalid mount fstype".to_string())?;
            let c_data = if entry.data.is_empty() {
                None
            } else {
                Some(
                    CString::new(entry.data.as_str())
                        .map_err(|_| format!("invalid mount options {}", entry.data))?,
                )
            };
            mounts.push(PreparedContainerMount {
                rel_path: rel.to_string(),
                is_under_dev,
                dev_subpath,
                is_dev_entry: entry.label == "dev",
                optional: entry.optional,
                create_target: entry.create_target,
                mount_type: entry.mount_type,
                sec_flags: entry_security_flags(entry),
                has_hidepid: entry.data.contains("hidepid"),
                c_source,
                c_target,
                c_fstype,
                c_data,
            });
        }

        Ok(Self {
            c_mount_point,
            c_old_root,
            c_dev_null,
            c_proc_sys,
            dev_nodes,
            dev_links,
            mask_paths,
            mounts,
            last_cap: read_last_capability(),
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn write_child_err(fd: i32, msg: &[u8]) {
    write_all_fd_raw(fd, b"err ");
    write_all_fd_raw(fd, msg);
    write_all_fd_raw(fd, b"\n");
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_prepared_mount_no_alloc(entry: &PreparedContainerMount) -> Result<bool, &'static str> {
    let sec_flags = entry.sec_flags;
    match entry.mount_type {
        MountType::BindDirectory | MountType::RecursiveBind => {
            let bind_flags = if entry.mount_type == MountType::RecursiveBind {
                libc::MS_BIND | libc::MS_REC
            } else {
                libc::MS_BIND
            };
            if unsafe {
                libc::mount(
                    entry.c_source.as_ptr(),
                    entry.c_target.as_ptr(),
                    std::ptr::null(),
                    bind_flags,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err("bind mount failed");
            }
            if sec_flags != 0 {
                let mut preserved = existing_mount_flags_cstr(entry.c_target.as_ptr());
                if (sec_flags & libc::MS_NOSUID) == 0 {
                    preserved &= !libc::MS_NOSUID;
                }
                if (sec_flags & libc::MS_NOEXEC) == 0 {
                    preserved &= !libc::MS_NOEXEC;
                }
                if unsafe {
                    libc::mount(
                        std::ptr::null(),
                        entry.c_target.as_ptr(),
                        std::ptr::null(),
                        libc::MS_REMOUNT | bind_flags | preserved | sec_flags,
                        std::ptr::null(),
                    )
                } != 0
                {
                    unsafe { libc::umount2(entry.c_target.as_ptr(), libc::MNT_DETACH) };
                    return Err("security remount failed");
                }
            }
            Ok(false)
        }
        MountType::Proc => {
            let data_ptr = match &entry.c_data {
                Some(d) => d.as_ptr() as *const libc::c_void,
                None => std::ptr::null(),
            };
            if unsafe {
                libc::mount(
                    entry.c_source.as_ptr(),
                    entry.c_target.as_ptr(),
                    c"proc".as_ptr(),
                    sec_flags,
                    data_ptr,
                )
            } == 0
            {
                return Ok(entry.has_hidepid);
            }
            if entry.c_data.is_some()
                && unsafe {
                    libc::mount(
                        entry.c_source.as_ptr(),
                        entry.c_target.as_ptr(),
                        c"proc".as_ptr(),
                        sec_flags,
                        std::ptr::null(),
                    )
                } == 0
            {
                return Ok(false);
            }
            Err("mount proc failed")
        }
        _ => {
            let data_ptr = match &entry.c_data {
                Some(d) => d.as_ptr() as *const libc::c_void,
                None => std::ptr::null(),
            };
            if unsafe {
                libc::mount(
                    entry.c_source.as_ptr(),
                    entry.c_target.as_ptr(),
                    entry.c_fstype.as_ptr(),
                    sec_flags,
                    data_ptr,
                )
            } != 0
            {
                return Err("container mount failed");
            }
            Ok(false)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn populate_private_dev_no_alloc(plan: &PreparedContainerInit) -> Result<(), &'static str> {
    for node in &plan.dev_nodes {
        let dev = libc::makedev(node.major, node.minor);
        let rc = unsafe { libc::mknod(node.c_target.as_ptr(), libc::S_IFCHR | 0o666, dev) };
        if rc == 0 {
            if unsafe { libc::chmod(node.c_target.as_ptr(), 0o666) } != 0 {
                return Err("cannot chmod private /dev node");
            }
            continue;
        }
        if get_errno() == libc::EEXIST {
            continue;
        }
        let fd = unsafe {
            libc::open(
                node.c_target.as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
        if unsafe {
            libc::mount(
                node.c_host.as_ptr(),
                node.c_target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            return Err("cannot populate private /dev node");
        }
    }
    for link in &plan.dev_links {
        if unsafe { libc::symlink(link.target.as_ptr(), link.c_link.as_ptr()) } != 0
            && get_errno() != libc::EEXIST
        {
            return Err("cannot create /dev symlink");
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn mask_sensitive_proc_paths_no_alloc(plan: &PreparedContainerInit) {
    let dev_null_ptr = plan.c_dev_null.as_ptr();
    let tmpfs_ptr = c"tmpfs".as_ptr();
    let tmpfs_opts_ptr = c"mode=0000,size=4k".as_ptr() as *const libc::c_void;
    for cfull in &plan.mask_paths {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(cfull.as_ptr(), &mut st) } != 0 {
            continue;
        }
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFREG {
            unsafe {
                libc::mount(
                    dev_null_ptr,
                    cfull.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                );
            }
        } else if kind == libc::S_IFDIR {
            let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
            if unsafe { libc::mount(tmpfs_ptr, cfull.as_ptr(), tmpfs_ptr, flags, tmpfs_opts_ptr) }
                == 0
            {
                unsafe {
                    libc::mount(
                        std::ptr::null(),
                        cfull.as_ptr(),
                        std::ptr::null(),
                        libc::MS_REMOUNT | libc::MS_RDONLY | flags,
                        std::ptr::null(),
                    );
                }
            }
        }
    }
    let cps = plan.c_proc_sys.as_ptr();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(cps, &mut st) } == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        && unsafe {
            libc::mount(
                cps,
                cps,
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            )
        } == 0
    {
        unsafe {
            libc::mount(
                std::ptr::null(),
                cps,
                std::ptr::null(),
                libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_RDONLY
                    | libc::MS_NOSUID
                    | libc::MS_NODEV
                    | libc::MS_NOEXEC,
                std::ptr::null(),
            );
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn pivot_into_root_no_alloc(
    plan: &PreparedContainerInit,
    allow_chroot_fallback: bool,
) -> Result<bool, &'static str> {
    let mk = unsafe { libc::mkdir(plan.c_old_root.as_ptr(), 0o700) };
    if mk != 0 && get_errno() != libc::EEXIST {
        return Err("cannot create /.pivot_old directory");
    }
    let mut old_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(plan.c_old_root.as_ptr(), &mut old_st) } != 0
        || (old_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
    {
        return Err("invalid /.pivot_old directory");
    }
    if unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            plan.c_mount_point.as_ptr(),
            plan.c_old_root.as_ptr(),
        )
    } == 0
    {
        if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
            return Err("chdir(/) after pivot_root failed");
        }
        if unsafe { libc::umount2(c"/.pivot_old".as_ptr(), libc::MNT_DETACH) } != 0 {
            return Err("umount2(/.pivot_old) after pivot_root failed");
        }
        unsafe { libc::rmdir(c"/.pivot_old".as_ptr()) };
        return Ok(true);
    }
    unsafe { libc::rmdir(plan.c_old_root.as_ptr()) };
    if !allow_chroot_fallback {
        return Err("pivot_root failed");
    }
    if unsafe { libc::chroot(plan.c_mount_point.as_ptr()) } != 0
        || unsafe { libc::chdir(c"/".as_ptr()) } != 0
    {
        return Err("chroot fallback failed");
    }
    Ok(false)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn unshare_supported_namespaces_no_alloc(
    allow_degraded: bool,
) -> Result<libc::c_int, &'static str> {
    let mut supported: libc::c_int = libc::CLONE_NEWNS;
    let probes: [(&'static CStr, libc::c_int); 3] = [
        (c"/proc/self/ns/uts", libc::CLONE_NEWUTS),
        (c"/proc/self/ns/pid", libc::CLONE_NEWPID),
        (c"/proc/self/ns/ipc", libc::CLONE_NEWIPC),
    ];
    for (cpath, flag) in probes {
        if unsafe { libc::access(cpath.as_ptr(), libc::F_OK) } == 0 {
            supported |= flag;
        }
    }
    if unsafe { libc::unshare(supported) } == 0 {
        return Ok(supported);
    }
    if !allow_degraded {
        return Err("unshare of kernel-supported namespaces failed");
    }
    let fallbacks = [
        supported & (libc::CLONE_NEWNS | libc::CLONE_NEWUTS),
        libc::CLONE_NEWNS,
    ];
    for flags in fallbacks {
        if flags == supported {
            continue;
        }
        if unsafe { libc::unshare(flags) } == 0 {
            return Ok(flags);
        }
        let e = get_errno();
        if !matches!(e, libc::EINVAL | libc::EPERM | libc::ENOSYS) {
            break;
        }
    }
    Err("unshare failed")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_line_fd_timeout(fd: i32, limit: usize, timeout_ms: i64) -> Result<String, String> {
    let deadline = monotonic_ms_now() + timeout_ms;
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let rem = deadline - monotonic_ms_now();
        if rem <= 0 {
            return Err("timeout".to_string());
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem.min(100) as libc::c_int) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err("poll error".to_string());
        }
        if rc == 0 {
            continue;
        }
        let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, 1) };
        if n == 0 {
            break;
        }
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if b[0] == b'\n' {
            break;
        }
        if out.len() < limit {
            out.push(b[0]);
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct SpawnedInit {
    pub supervisor_pid: libc::pid_t,
    pub container_pid: libc::pid_t,
    pub pivoted: bool,
    pub hidepid: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub fn spawn_container_init(
    mount_point: &str,
    entries: &[MountEntry],
    hostname: &str,
    allow_sudo: bool,
    allow_chroot_fallback: bool,
    allow_degraded_ns: bool,
) -> Result<SpawnedInit, String> {
    let plan = PreparedContainerInit::build(mount_point, entries)?;
    let mut pid_pipe = [-1i32; 2];
    let mut ready_pipe = [-1i32; 2];
    if unsafe { libc::pipe(pid_pipe.as_mut_ptr()) } != 0 {
        return Err(format!("pipe failed: {}", std::io::Error::last_os_error()));
    }
    if unsafe { libc::pipe(ready_pipe.as_mut_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(pid_pipe[0]);
            libc::close(pid_pipe[1]);
        }
        return Err(format!("pipe failed: {err}"));
    }
    for fd in [pid_pipe[0], pid_pipe[1], ready_pipe[0], ready_pipe[1]] {
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }

    let sup_pid = unsafe { libc::fork() };
    if sup_pid < 0 {
        let err = std::io::Error::last_os_error();
        for fd in [pid_pipe[0], pid_pipe[1], ready_pipe[0], ready_pipe[1]] {
            unsafe { libc::close(fd) };
        }
        return Err(format!("fork supervisor failed: {err}"));
    }
    if sup_pid == 0 {
        set_process_name_cstr(c"pockd-sup");
        reset_child_signals();
        close_descriptors_above(libc::STDERR_FILENO, pid_pipe[1], ready_pipe[1]);
        let active_ns = match unshare_supported_namespaces_no_alloc(allow_degraded_ns) {
            Ok(flags) => flags,
            Err(msg) => {
                write_child_err(ready_pipe[1], msg.as_bytes());
                unsafe { libc::_exit(1) };
            }
        };
        let init_pid = unsafe { libc::fork() };
        if init_pid < 0 {
            write_child_err(ready_pipe[1], b"fork init failed");
            unsafe { libc::_exit(1) };
        }
        if init_pid > 0 {
            let mut pid_buf = [0u8; 24];
            let pid_text = format_i32_stack(init_pid, &mut pid_buf);
            write_all_fd_raw(pid_pipe[1], pid_text);
            write_all_fd_raw(pid_pipe[1], b"\n");
            unsafe {
                libc::close(pid_pipe[1]);
                libc::close(ready_pipe[1]);
                let mut status: libc::c_int = 0;
                loop {
                    let r = libc::waitpid(init_pid, &mut status, 0);
                    if r < 0 {
                        if get_errno() == libc::EINTR {
                            continue;
                        }
                        libc::_exit(1);
                    }
                    break;
                }
                if libc::WIFEXITED(status) {
                    libc::_exit(libc::WEXITSTATUS(status));
                }
                libc::_exit(0);
            }
        }
        unsafe { libc::close(pid_pipe[1]) };
        run_container_init_child(
            ready_pipe[1],
            &plan,
            hostname,
            allow_sudo,
            allow_chroot_fallback,
            active_ns,
        );
    }

    unsafe {
        libc::close(pid_pipe[1]);
        libc::close(ready_pipe[1]);
    }
    let pid_line = read_line_fd_timeout(pid_pipe[0], 64, 30000);
    unsafe { libc::close(pid_pipe[0]) };
    let ready_line = read_line_fd_timeout(ready_pipe[0], 512, 30000);
    unsafe { libc::close(ready_pipe[0]) };

    let reported_pid: libc::pid_t = pid_line
        .as_deref()
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(-1);

    let ready = match ready_line {
        Ok(line) if line.starts_with("ready") && reported_pid > 0 => line,
        Ok(line) => {
            abandon_container(reported_pid, sup_pid);
            let msg = line.strip_prefix("err ").unwrap_or(line.as_str()).trim();
            return Err(if msg.is_empty() {
                "container init exited before reporting ready".to_string()
            } else {
                msg.to_string()
            });
        }
        Err(_) => {
            abandon_container(reported_pid, sup_pid);
            return Err("container init timed out".to_string());
        }
    };

    Ok(SpawnedInit {
        supervisor_pid: sup_pid,
        container_pid: reported_pid,
        pivoted: ready.contains("pivot_root"),
        hidepid: ready.contains("hidepid"),
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn abandon_container(init_pid: libc::pid_t, sup_pid: libc::pid_t) {
    if init_pid > 0 {
        unsafe { libc::kill(init_pid, libc::SIGKILL) };
    }
    if sup_pid > 0 {
        unsafe { libc::kill(sup_pid, libc::SIGKILL) };
        let _ = reap_child_bounded(sup_pid, 1000);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_container_init_child(
    ready_fd: i32,
    plan: &PreparedContainerInit,
    hostname: &str,
    allow_sudo: bool,
    allow_chroot_fallback: bool,
    active_ns: libc::c_int,
) -> ! {
    set_process_name_cstr(c"pockd-init");
    reset_child_signals();
    unsafe { libc::umask(0o022) };
    close_descriptors_above(libc::STDERR_FILENO, ready_fd, -1);
    apply_oom_score_adjust(CONTAINER_INIT_OOM_SCORE_ADJUST);

    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        write_child_err(ready_fd, b"cannot make mount propagation private");
        unsafe { libc::_exit(1) };
    }

    let mount_fd = unsafe {
        libc::open(
            plan.c_mount_point.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if mount_fd < 0 {
        write_child_err(ready_fd, b"cannot open rootfs directory");
        unsafe { libc::_exit(1) };
    }
    let mut mp_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(mount_fd, &mut mp_stat) } != 0 {
        write_child_err(ready_fd, b"cannot stat rootfs directory");
        unsafe { libc::_exit(1) };
    }
    let rootfs_dev = mp_stat.st_dev;

    let mut dev_fd: i32 = -1;
    let mut dev_dev: libc::dev_t = 0;
    let mut hidepid_applied = false;

    for entry in &plan.mounts {
        let target_ok = if dev_fd >= 0 && entry.is_under_dev {
            match open_subtree_no_follow(
                dev_fd,
                &entry.dev_subpath,
                entry.create_target,
                false,
                0,
                0,
                true,
                dev_dev,
            ) {
                Ok(Some(fd)) => {
                    unsafe { libc::close(fd) };
                    true
                }
                _ => false,
            }
        } else {
            match open_subtree_no_follow(
                mount_fd,
                &entry.rel_path,
                entry.create_target,
                false,
                0,
                0,
                true,
                rootfs_dev,
            ) {
                Ok(Some(fd)) => {
                    unsafe { libc::close(fd) };
                    true
                }
                _ => false,
            }
        };
        if !target_ok {
            if entry.optional {
                continue;
            }
            write_child_err(ready_fd, b"refusing unsafe mount target");
            unsafe { libc::_exit(1) };
        }
        if matches!(
            entry.mount_type,
            MountType::BindDirectory | MountType::RecursiveBind
        ) {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::stat(entry.c_source.as_ptr(), &mut st) } != 0 {
                if entry.optional {
                    continue;
                }
                write_child_err(ready_fd, b"missing bind mount source");
                unsafe { libc::_exit(1) };
            }
        }
        match apply_prepared_mount_no_alloc(entry) {
            Ok(hp) => {
                if hp {
                    hidepid_applied = true;
                }
                if entry.is_dev_entry {
                    let dfd = unsafe {
                        libc::openat(
                            mount_fd,
                            c"dev".as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if dfd >= 0 {
                        let mut st: libc::stat = unsafe { std::mem::zeroed() };
                        if unsafe { libc::fstat(dfd, &mut st) } == 0 {
                            dev_fd = dfd;
                            dev_dev = st.st_dev;
                        } else {
                            unsafe { libc::close(dfd) };
                        }
                    }
                }
            }
            Err(msg) => {
                if entry.optional {
                    continue;
                }
                write_child_err(ready_fd, msg.as_bytes());
                unsafe { libc::_exit(1) };
            }
        }
    }
    if dev_fd >= 0 {
        unsafe { libc::close(dev_fd) };
    }
    unsafe { libc::close(mount_fd) };

    if let Err(msg) = populate_private_dev_no_alloc(plan) {
        write_child_err(ready_fd, msg.as_bytes());
        unsafe { libc::_exit(1) };
    }
    mask_sensitive_proc_paths_no_alloc(plan);

    if (active_ns & libc::CLONE_NEWUTS) != 0 && !hostname.is_empty() {
        unsafe {
            libc::sethostname(
                hostname.as_ptr() as *const libc::c_char,
                hostname.len() as _,
            );
        }
    }

    let pivoted = match pivot_into_root_no_alloc(plan, allow_chroot_fallback) {
        Ok(p) => p,
        Err(msg) => {
            write_child_err(ready_fd, msg.as_bytes());
            unsafe { libc::_exit(1) };
        }
    };

    let has_pid_ns = (active_ns & libc::CLONE_NEWPID) != 0;
    if let Err(msg) = apply_capability_lockdown(allow_sudo, plan.last_cap, has_pid_ns, true) {
        write_child_err(ready_fd, msg.as_bytes());
        unsafe { libc::_exit(1) };
    }

    unsafe {
        let mut sa_stop: libc::sigaction = std::mem::zeroed();
        sa_stop.sa_sigaction = on_init_stop as *const () as usize;
        libc::sigemptyset(&mut sa_stop.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa_stop, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa_stop, std::ptr::null_mut());

        let mut sa_chld: libc::sigaction = std::mem::zeroed();
        sa_chld.sa_sigaction = on_init_sigchld as *const () as usize;
        libc::sigemptyset(&mut sa_chld.sa_mask);
        libc::sigaction(libc::SIGCHLD, &sa_chld, std::ptr::null_mut());
    }

    let ready_bytes: &[u8] = match (pivoted, hidepid_applied) {
        (true, true) => b"ready pivot_root hidepid\n",
        (true, false) => b"ready pivot_root\n",
        (false, true) => b"ready chroot hidepid\n",
        (false, false) => b"ready chroot\n",
    };
    write_all_fd_raw(ready_fd, ready_bytes);
    unsafe { libc::close(ready_fd) };

    let null_fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR) };
    if null_fd >= 0 {
        unsafe {
            libc::dup2(null_fd, libc::STDIN_FILENO);
            libc::dup2(null_fd, libc::STDOUT_FILENO);
            libc::dup2(null_fd, libc::STDERR_FILENO);
            if null_fd > libc::STDERR_FILENO {
                libc::close(null_fd);
            }
        }
    } else {
        unsafe {
            libc::close(libc::STDIN_FILENO);
            libc::close(libc::STDOUT_FILENO);
            libc::close(libc::STDERR_FILENO);
        }
    }

    while CONTAINER_INIT_STOP.load(Ordering::Relaxed) == 0 {
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(-1, &mut status, 0) };
        if r < 0 && get_errno() == libc::ECHILD {
            unsafe { libc::pause() };
        }
    }
    unsafe { libc::_exit(0) }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn namespace_stat(pid: libc::pid_t, ns_name: &str) -> Option<(libc::dev_t, libc::ino_t)> {
    let path = if pid == 0 {
        format!("/proc/self/ns/{ns_name}")
    } else {
        format!("/proc/{pid}/ns/{ns_name}")
    };
    let cpath = CString::new(path).ok()?;
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(cpath.as_ptr(), &mut info) } != 0 {
        return None;
    }
    Some((info.st_dev, info.st_ino))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn scan_container_processes(
    mnt_ns_dev: libc::dev_t,
    mnt_ns_ino: libc::ino_t,
    supervisor_pid: libc::pid_t,
    container_pid: libc::pid_t,
    exclude_init: bool,
) -> Vec<libc::pid_t> {
    let mut out = Vec::new();
    let self_pid = unsafe { libc::getpid() };
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = s.parse::<libc::pid_t>() else {
            continue;
        };
        if pid <= 1 || pid == self_pid || pid == supervisor_pid {
            continue;
        }
        if exclude_init && pid == container_pid {
            continue;
        }
        if let Some((dev, ino)) = namespace_stat(pid, "mnt") {
            if dev == mnt_ns_dev && ino == mnt_ns_ino {
                out.push(pid);
            }
        }
    }
    out
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn open_verified_mount_namespace(
    container_pid: libc::pid_t,
    expected_dev: libc::dev_t,
    expected_ino: libc::ino_t,
) -> Result<i32, String> {
    let path = format!("/proc/{container_pid}/ns/mnt");
    let cpath = CString::new(path).map_err(|_| "container is not running".to_string())?;
    let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err("container is not running".to_string());
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0
        || st.st_dev != expected_dev
        || st.st_ino != expected_ino
    {
        unsafe { libc::close(fd) };
        return Err("container is not running".to_string());
    }
    Ok(fd)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn send_fd(sock: i32, fd: i32) -> bool {
    let mut byte = [b'F'; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cmsg_buf = CmsgBuf::<64>::zeroed();
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr();
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) };
    msg.msg_controllen = cmsg_space as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return false;
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&fd as *const i32) as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<i32>(),
        );
        loop {
            let n = libc::sendmsg(sock, &msg, 0);
            if n == 1 {
                return true;
            }
            if n < 0 && get_errno() == libc::EINTR {
                continue;
            }
            return false;
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn recv_fd(sock: i32, timeout_ms: i32) -> Option<i32> {
    let deadline = monotonic_ms_now() + timeout_ms as i64;
    loop {
        let rem = deadline - monotonic_ms_now();
        if rem <= 0 {
            return None;
        }
        let mut pfd = libc::pollfd {
            fd: sock,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem.min(i32::MAX as i64) as libc::c_int) };
        if rc < 0 {
            if get_errno() == libc::EINTR {
                continue;
            }
            return None;
        }
        if rc == 0 {
            continue;
        }
        break;
    }
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cmsg_buf = CmsgBuf::<64>::zeroed();
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr();
    msg.msg_controllen = cmsg_buf.capacity() as _;
    let n = loop {
        let r = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 && get_errno() == libc::EINTR {
            continue;
        }
        break r;
    };
    if n <= 0 || (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return None;
    }
    unsafe {
        let expected_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as usize;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            #[allow(clippy::unnecessary_cast)]
            let actual_len = (*cmsg).cmsg_len as usize;
            if actual_len < std::mem::size_of::<libc::cmsghdr>() {
                break;
            }
            if (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                && actual_len == expected_len
            {
                let mut fd: i32 = -1;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&mut fd as *mut i32) as *mut u8,
                    std::mem::size_of::<i32>(),
                );
                return if fd >= 0 { Some(fd) } else { None };
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn join_c_path_stack(
    prefix: &[u8],
    suffix: &[u8],
    buf: &mut [u8; 512],
) -> Option<*const libc::c_char> {
    let total = prefix.len() + suffix.len();
    if total + 1 > buf.len() || prefix.contains(&0) || suffix.contains(&0) {
        return None;
    }
    buf[..prefix.len()].copy_from_slice(prefix);
    buf[prefix.len()..total].copy_from_slice(suffix);
    buf[total] = 0;
    Some(buf.as_ptr() as *const libc::c_char)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn open_container_pty_no_alloc(
    base: &str,
    uid: u32,
    gid: u32,
    cols: u16,
    rows: u16,
) -> Option<(i32, i32)> {
    let prefix = if base == "/" {
        b"".as_slice()
    } else {
        base.as_bytes()
    };
    let mut path_buf = [0u8; 512];
    let mut master = -1i32;
    for suffix in [b"/dev/ptmx".as_slice(), b"/dev/pts/ptmx".as_slice()] {
        if let Some(cpath) = join_c_path_stack(prefix, suffix, &mut path_buf) {
            let fd = unsafe { libc::open(cpath, libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
            if fd >= 0 {
                master = fd;
                break;
            }
        }
    }
    if master < 0 {
        return None;
    }
    let unlock: libc::c_int = 0;
    if unsafe { libc::ioctl(master, TIOCSPTLCK as libc::Ioctl, &unlock) } != 0
        && unsafe { libc::unlockpt(master) } != 0
    {
        unsafe { libc::close(master) };
        return None;
    }
    let mut slave = unsafe {
        libc::ioctl(
            master,
            TIOCGPTPEER as libc::Ioctl,
            (libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) as libc::c_int,
        )
    };
    if slave < 0 {
        let mut pty_num: libc::c_uint = 0;
        if unsafe { libc::ioctl(master, TIOCGPTN as libc::Ioctl, &mut pty_num) } != 0 {
            unsafe { libc::close(master) };
            return None;
        }
        let mut num_buf = [0u8; 24];
        let num_bytes = format_u64_stack(pty_num as u64, &mut num_buf);
        let mid = b"/dev/pts/";
        let total = prefix.len() + mid.len() + num_bytes.len();
        if total + 1 > path_buf.len() || prefix.contains(&0) {
            unsafe { libc::close(master) };
            return None;
        }
        path_buf[..prefix.len()].copy_from_slice(prefix);
        path_buf[prefix.len()..prefix.len() + mid.len()].copy_from_slice(mid);
        path_buf[prefix.len() + mid.len()..total].copy_from_slice(num_bytes);
        path_buf[total] = 0;
        slave = unsafe {
            libc::open(
                path_buf.as_ptr() as *const libc::c_char,
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if slave < 0 {
            unsafe { libc::close(master) };
            return None;
        }
    }
    unsafe {
        if libc::fchown(slave, uid as libc::uid_t, gid as libc::gid_t) != 0
            || libc::fchmod(slave, 0o620) != 0
        {
            libc::close(slave);
            libc::close(master);
            return None;
        }
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let _ = libc::ioctl(master, libc::TIOCSWINSZ as libc::Ioctl, &ws);
    }
    Some((master, slave))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn prepare_namespace_paths(container_pid: libc::pid_t) -> Vec<String> {
    let mut paths = Vec::new();
    for ns in ["ipc", "uts", "pid"] {
        if let (Some(c_stat), Some(h_stat)) =
            (namespace_stat(container_pid, ns), namespace_stat(0, ns))
        {
            if c_stat != h_stat {
                paths.push(format!("/proc/{container_pid}/ns/{ns}"));
            }
        }
    }
    paths.push(format!("/proc/{container_pid}/ns/mnt"));
    paths
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub fn run_container_program_captured(
    container_pid: libc::pid_t,
    mount_point: &str,
    pivoted: bool,
    allow_sudo: bool,
    pid_ns_active: bool,
    uid: u32,
    gid: u32,
    container_home: &str,
    container_user: &str,
    container_path: &str,
    program: &str,
    args: &[&str],
    timeout_ms: i64,
    output_limit: usize,
) -> Option<String> {
    run_container_program_captured_with_env(
        container_pid,
        mount_point,
        pivoted,
        allow_sudo,
        pid_ns_active,
        uid,
        gid,
        container_home,
        container_user,
        container_path,
        program,
        args,
        &[],
        timeout_ms,
        output_limit,
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub fn run_container_program_captured_with_env(
    container_pid: libc::pid_t,
    mount_point: &str,
    pivoted: bool,
    allow_sudo: bool,
    pid_ns_active: bool,
    uid: u32,
    gid: u32,
    container_home: &str,
    container_user: &str,
    container_path: &str,
    program: &str,
    args: &[&str],
    custom_env: &[String],
    timeout_ms: i64,
    output_limit: usize,
) -> Option<String> {
    let ns_paths = prepare_namespace_paths(container_pid);
    let last_cap = read_last_capability();
    let c_prog = CString::new(program).ok()?;
    let mut c_args = Vec::with_capacity(args.len() + 1);
    c_args.push(c_prog.clone());
    for a in args {
        c_args.push(CString::new(*a).ok()?);
    }
    let c_env: Vec<CString> = if custom_env.is_empty() {
        vec![
            CString::new(format!("HOME={container_home}")).ok()?,
            CString::new(format!("USER={container_user}")).ok()?,
            CString::new(format!("LOGNAME={container_user}")).ok()?,
            CString::new(format!("PATH={container_path}")).ok()?,
            CString::new(format!("XDG_RUNTIME_DIR={}", xdg_runtime_guest_path(uid))).ok()?,
            CString::new("LANG=C.UTF-8").unwrap(),
            CString::new("LC_ALL=C.UTF-8").unwrap(),
        ]
    } else {
        let mut out = Vec::with_capacity(custom_env.len());
        for entry in custom_env {
            out.push(CString::new(entry.as_str()).ok()?);
        }
        out
    };
    let c_mp = CString::new(mount_point).ok()?;
    let c_home = CString::new(container_home).ok()?;
    let c_ns: Vec<CString> = ns_paths
        .iter()
        .filter_map(|p| CString::new(p.as_str()).ok())
        .collect();
    let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut envp: Vec<*const libc::c_char> = c_env.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());
    let clear_permitted = !allow_sudo && uid == 0;

    let mut pipe_fds = [-1i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return None;
    }
    unsafe {
        libc::fcntl(pipe_fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(pipe_fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }

    let outer = unsafe { libc::fork() };
    if outer < 0 {
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }
        return None;
    }
    if outer == 0 {
        set_process_name_cstr(c"pockd-run");
        reset_child_signals();
        close_descriptors_above(libc::STDERR_FILENO, pipe_fds[1], -1);
        for nsp in &c_ns {
            let nfd = unsafe { libc::open(nsp.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if nfd < 0 || unsafe { libc::setns(nfd, 0) } != 0 {
                unsafe { libc::_exit(126) };
            }
            unsafe { libc::close(nfd) };
        }
        let inner = unsafe { libc::fork() };
        if inner < 0 {
            unsafe { libc::_exit(126) };
        }
        if inner > 0 {
            unsafe {
                libc::close(pipe_fds[1]);
                let inner_deadline = monotonic_ms_now() + timeout_ms + 500;
                let mut status: libc::c_int = 0;
                let mut reaped = false;
                loop {
                    let r = libc::waitpid(inner, &mut status, libc::WNOHANG);
                    if r == inner {
                        reaped = true;
                        break;
                    }
                    if r < 0 {
                        if get_errno() == libc::EINTR {
                            continue;
                        }
                        break;
                    }
                    if monotonic_ms_now() >= inner_deadline {
                        break;
                    }
                    let ts = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 15_000_000,
                    };
                    libc::nanosleep(&ts, std::ptr::null_mut());
                }
                if !reaped {
                    libc::kill(inner, libc::SIGKILL);
                    loop {
                        let r = libc::waitpid(inner, &mut status, 0);
                        if r < 0 && get_errno() == libc::EINTR {
                            continue;
                        }
                        break;
                    }
                    libc::_exit(126);
                }
                if libc::WIFEXITED(status) {
                    libc::_exit(libc::WEXITSTATUS(status));
                }
                libc::_exit(126);
            }
        }
        if !pivoted
            && (unsafe { libc::chroot(c_mp.as_ptr()) } != 0
                || unsafe { libc::chdir(c"/".as_ptr()) } != 0)
        {
            unsafe { libc::_exit(126) };
        }
        apply_oom_score_adjust(CONTAINER_WORKLOAD_OOM_SCORE_ADJUST);
        if apply_capability_lockdown(allow_sudo, last_cap, pid_ns_active, clear_permitted).is_err()
        {
            unsafe { libc::_exit(126) };
        }
        if !drop_privileges(uid, gid) {
            unsafe { libc::_exit(126) };
        }
        unsafe {
            if libc::chdir(c_home.as_ptr()) != 0 {
                let _ = libc::chdir(c"/".as_ptr());
            }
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
            libc::execve(c_prog.as_ptr(), argv.as_ptr(), envp.as_ptr());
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
    let deadline = monotonic_ms_now() + timeout_ms;
    let mut output = Vec::new();
    let mut timed_out = false;
    let mut buf = [0u8; 512];
    loop {
        let rem = deadline - monotonic_ms_now();
        if rem <= 0 {
            timed_out = true;
            break;
        }
        let mut pfd = libc::pollfd {
            fd: pipe_fds[0],
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem.min(100) as libc::c_int) };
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
            let e = std::io::Error::last_os_error().raw_os_error();
            if e == Some(libc::EAGAIN) || e == Some(libc::EWOULDBLOCK) || e == Some(libc::EINTR) {
                continue;
            }
            break;
        }
    }
    unsafe { libc::close(pipe_fds[0]) };

    if timed_out {
        unsafe { libc::kill(outer, libc::SIGKILL) };
    }
    let status = match reap_child_bounded(
        outer,
        if timed_out {
            500
        } else {
            (deadline - monotonic_ms_now()).max(500)
        },
    ) {
        Some(s) => s,
        None => {
            unsafe { libc::kill(outer, libc::SIGKILL) };
            let mut s: libc::c_int = 0;
            unsafe { libc::waitpid(outer, &mut s, 0) };
            return None;
        }
    };
    if timed_out || !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&output).into_owned())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn write_fscreate_context(context: Option<&str>) -> bool {
    let fd = unsafe {
        libc::open(
            c"/proc/thread-self/attr/fscreate".as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return false;
    }
    let ok = match context {
        None => unsafe { libc::write(fd, b"".as_ptr() as *const libc::c_void, 0) >= 0 },
        Some(ctx) => unsafe {
            libc::write(fd, ctx.as_ptr() as *const libc::c_void, ctx.len()) == ctx.len() as isize
        },
    };
    unsafe { libc::close(fd) };
    ok
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub fn create_usb_node_linux(
    container_pid: libc::pid_t,
    mnt_ns_dev: libc::dev_t,
    mnt_ns_ino: libc::ino_t,
    mount_point: &str,
    pivoted: bool,
    uid: u32,
    gid: u32,
    spec: &UsbNodeSpec,
) -> Result<String, String> {
    let ns_fd = open_verified_mount_namespace(container_pid, mnt_ns_dev, mnt_ns_ino)?;
    let rdev = libc::makedev(spec.major_number, spec.minor_number);
    let bus_dir = padded_triple(spec.busnum);
    let dev_name = padded_triple(spec.devnum);
    let c_mp = CString::new(mount_point).unwrap();
    let c_bus_dir = CString::new(bus_dir.as_str()).unwrap();
    let c_leaf_name = CString::new(if spec.kind == UsbKind::Tty {
        spec.tty_name.as_str()
    } else {
        dev_name.as_str()
    })
    .unwrap();

    let child = unsafe { libc::fork() };
    if child < 0 {
        unsafe { libc::close(ns_fd) };
        return Err("cannot create the usb node inside the container".to_string());
    }
    if child == 0 {
        set_process_name_cstr(c"pockd-usb");
        reset_child_signals();
        close_descriptors_above(libc::STDERR_FILENO, ns_fd, -1);
        if unsafe { libc::setns(ns_fd, libc::CLONE_NEWNS) } != 0 {
            unsafe { libc::_exit(125) };
        }
        unsafe { libc::close(ns_fd) };
        if !pivoted
            && (unsafe { libc::chroot(c_mp.as_ptr()) } != 0
                || unsafe { libc::chdir(c"/".as_ptr()) } != 0)
        {
            unsafe { libc::_exit(125) };
        }
        let dev_fd = unsafe {
            libc::open(
                c"/dev".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dev_fd < 0 {
            unsafe { libc::_exit(125) };
        }
        let mut dev_info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dev_fd, &mut dev_info) } != 0 {
            unsafe { libc::_exit(125) };
        }
        let leaf_fd = if spec.kind == UsbKind::Usbfs {
            let Ok(Some(bus_fd)) = open_subtree_no_follow(
                dev_fd,
                USB_BUS_RELATIVE_ROOT,
                true,
                false,
                uid,
                gid,
                true,
                dev_info.st_dev,
            ) else {
                unsafe { libc::_exit(20) };
            };
            if unsafe { libc::mkdirat(bus_fd, c_bus_dir.as_ptr(), 0o755) } != 0
                && get_errno() != libc::EEXIST
            {
                unsafe { libc::_exit(20) };
            }
            let lfd = unsafe {
                libc::openat(
                    bus_fd,
                    c_bus_dir.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if lfd < 0 {
                unsafe { libc::_exit(20) };
            }
            let mut leaf_info: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(lfd, &mut leaf_info) } != 0
                || leaf_info.st_dev != dev_info.st_dev
            {
                unsafe { libc::_exit(20) };
            }
            lfd
        } else {
            dev_fd
        };
        let labelled = write_fscreate_context(Some(USB_DEVICE_CONTEXT));
        let created =
            unsafe { libc::mknodat(leaf_fd, c_leaf_name.as_ptr(), libc::S_IFCHR | 0o660, rdev) };
        let created_err = get_errno();
        let _ = write_fscreate_context(None);
        if created != 0 {
            unsafe { libc::_exit(if created_err == libc::EEXIST { 17 } else { 21 }) };
        }
        if unsafe {
            libc::fchownat(
                leaf_fd,
                c_leaf_name.as_ptr(),
                uid as libc::uid_t,
                gid as libc::gid_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || !chmod_without_following_cstr(leaf_fd, c_leaf_name.as_c_str(), 0o660)
        {
            unsafe {
                libc::unlinkat(leaf_fd, c_leaf_name.as_ptr(), 0);
                libc::_exit(22);
            }
        }
        unsafe { libc::_exit(if labelled { 0 } else { 1 }) }
    }
    unsafe { libc::close(ns_fd) };
    let Some(status) = reap_child_bounded(child, USB_NODE_HELPER_BUDGET_MS as i64) else {
        unsafe { libc::kill(child, libc::SIGKILL) };
        let _ = reap_child_bounded(child, 500);
        return Err("cannot create the usb node inside the container".to_string());
    };
    if !libc::WIFEXITED(status) {
        return Err("cannot create the usb node inside the container".to_string());
    }
    match libc::WEXITSTATUS(status) {
        0 => Ok("usb_device".to_string()),
        1 => Ok("default".to_string()),
        17 => Err("usb device is already granted".to_string()),
        _ => Err("cannot create the usb node inside the container".to_string()),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
pub fn remove_usb_node_linux(
    container_pid: libc::pid_t,
    mnt_ns_dev: libc::dev_t,
    mnt_ns_ino: libc::ino_t,
    mount_point: &str,
    pivoted: bool,
    uid: u32,
    gid: u32,
    spec: &UsbNodeSpec,
) -> Result<(), String> {
    let ns_fd = open_verified_mount_namespace(container_pid, mnt_ns_dev, mnt_ns_ino)?;
    let bus_dir = padded_triple(spec.busnum);
    let dev_name = padded_triple(spec.devnum);
    let c_mp = CString::new(mount_point).unwrap();
    let c_bus_dir = CString::new(bus_dir.as_str()).unwrap();
    let c_leaf = CString::new(if spec.kind == UsbKind::Tty {
        spec.tty_name.as_str()
    } else {
        dev_name.as_str()
    })
    .unwrap();

    let child = unsafe { libc::fork() };
    if child < 0 {
        unsafe { libc::close(ns_fd) };
        return Err("cannot create the usb node inside the container".to_string());
    }
    if child == 0 {
        set_process_name_cstr(c"pockd-usb");
        reset_child_signals();
        close_descriptors_above(libc::STDERR_FILENO, ns_fd, -1);
        if unsafe { libc::setns(ns_fd, libc::CLONE_NEWNS) } != 0 {
            unsafe { libc::_exit(125) };
        }
        unsafe { libc::close(ns_fd) };
        if !pivoted
            && (unsafe { libc::chroot(c_mp.as_ptr()) } != 0
                || unsafe { libc::chdir(c"/".as_ptr()) } != 0)
        {
            unsafe { libc::_exit(125) };
        }
        let dev_fd = unsafe {
            libc::open(
                c"/dev".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dev_fd < 0 {
            unsafe { libc::_exit(125) };
        }
        let mut dev_info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dev_fd, &mut dev_info) } != 0 {
            unsafe { libc::_exit(125) };
        }
        if spec.kind == UsbKind::Tty {
            let ok = unsafe { libc::unlinkat(dev_fd, c_leaf.as_ptr(), 0) } == 0
                || get_errno() == libc::ENOENT;
            unsafe { libc::_exit(if ok { 0 } else { 23 }) };
        }
        let Ok(Some(bus_fd)) = open_subtree_no_follow(
            dev_fd,
            USB_BUS_RELATIVE_ROOT,
            false,
            false,
            uid,
            gid,
            true,
            dev_info.st_dev,
        ) else {
            unsafe { libc::_exit(0) };
        };
        let leaf_fd = unsafe {
            libc::openat(
                bus_fd,
                c_bus_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if leaf_fd < 0 {
            unsafe { libc::_exit(0) };
        }
        let ok = unsafe { libc::unlinkat(leaf_fd, c_leaf.as_ptr(), 0) } == 0
            || get_errno() == libc::ENOENT;
        unsafe {
            libc::close(leaf_fd);
            libc::unlinkat(bus_fd, c_bus_dir.as_ptr(), libc::AT_REMOVEDIR);
            libc::_exit(if ok { 0 } else { 23 });
        }
    }
    unsafe { libc::close(ns_fd) };
    let Some(status) = reap_child_bounded(child, USB_NODE_HELPER_BUDGET_MS as i64) else {
        unsafe { libc::kill(child, libc::SIGKILL) };
        let _ = reap_child_bounded(child, 500);
        return Err("cannot remove the usb node inside the container".to_string());
    };
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err("cannot remove the usb node inside the container".to_string());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn hangup_usb_tty_linux(host_path: &str, major_num: u32, minor_num: u32) -> Result<(), String> {
    let cpath = CString::new(host_path).map_err(|_| "invalid tty path".to_string())?;
    let target = libc::makedev(major_num, minor_num);
    let mut before: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(cpath.as_ptr(), &mut before) } != 0 {
        return Err(format!(
            "cannot inspect the usb tty: {}",
            std::io::Error::last_os_error()
        ));
    }
    if (before.st_mode & libc::S_IFMT) != libc::S_IFCHR || before.st_rdev != target {
        return Err("the usb tty no longer addresses the granted device".to_string());
    }
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open the usb tty: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut opened: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut opened) } != 0
        || (opened.st_mode & libc::S_IFMT) != libc::S_IFCHR
        || opened.st_rdev != target
    {
        unsafe { libc::close(fd) };
        return Err("the usb tty changed identity before the hangup".to_string());
    }
    let rc = unsafe { libc::ioctl(fd, TIOCVHANGUP as _) };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(fd) };
    if rc != 0 {
        return Err(format!("cannot hang up the usb tty: {err}"));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn usb_node_holders_linux(
    mnt_ns_dev: libc::dev_t,
    mnt_ns_ino: libc::ino_t,
    supervisor_pid: libc::pid_t,
    container_pid: libc::pid_t,
    major_num: u32,
    minor_num: u32,
) -> Vec<i32> {
    let mut holders = Vec::new();
    let target = libc::makedev(major_num, minor_num);
    for candidate in
        scan_container_processes(mnt_ns_dev, mnt_ns_ino, supervisor_pid, container_pid, false)
    {
        let dir_path = format!("/proc/{candidate}/fd");
        let Ok(cdir) = CString::new(dir_path) else {
            continue;
        };
        let dir = unsafe { libc::opendir(cdir.as_ptr()) };
        if dir.is_null() {
            continue;
        }
        let dir_fd = unsafe { libc::dirfd(dir) };
        if dir_fd < 0 {
            unsafe { libc::closedir(dir) };
            continue;
        }
        let mut found = false;
        let mut inspected = 0usize;
        while !found && inspected < USB_MAX_INSPECTED_FDS_PER_PROCESS {
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                break;
            }
            let name_c = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if name_c.to_bytes().first() == Some(&b'.') {
                continue;
            }
            inspected += 1;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd, name_c.as_ptr(), &mut st, 0) } == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFCHR
                && st.st_rdev == target
            {
                found = true;
            }
        }
        unsafe { libc::closedir(dir) };
        if found {
            holders.push(candidate);
            if holders.len() >= USB_MAX_GRANTS * 2 {
                break;
            }
        }
    }
    holders
}
