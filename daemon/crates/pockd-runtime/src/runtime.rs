// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicBool, Ordering};

use pockd_crypto::token_auth::sha256_hex;
use pockd_protocol::dns::{build_dns_candidate_list, format_resolv_conf};
use pockd_protocol::handoff::HANDOFF_RELATIVE_DIR;
use pockd_protocol::mount_plan::{
    base_name, join_path, parent_directory, unmount_order, xdg_runtime_guest_path, MountEntry,
    MountPlanConfig, MountScope, RootfsKind,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use pockd_protocol::mount_plan::{build as build_mount_plan, validate as validate_mount_plan};
use pockd_protocol::phone::PHONE_STAGE_RELATIVE_DIR;
#[cfg(any(target_os = "linux", target_os = "android"))]
use pockd_protocol::proc_util::{get_errno, set_process_name_cstr};
use pockd_protocol::protocol::{epoch_seconds_now, is_valid_session_name, monotonic_ms_now};
use pockd_protocol::usb_policy::{
    is_valid_tty_name, UsbKind, UsbNodeSpec, TTY_ACM_MAJOR, TTY_USB_MAJOR, USBFS_MAJOR,
    USB_MAX_BUS_NUMBER, USB_MAX_DEVICE_NUMBER, USB_MAX_GRANTS,
};
use pockd_protocol::workspace::{
    enforce_scrollback_budget, fit_snapshot_to_wire_limit, is_safe_cwd, order_tabs,
    WorkspaceSnapshot, WorkspaceTab, MAX_WORKSPACE_TABS, WORKSPACE_SNAPSHOT_SCHEMA,
};

use crate::fs_ops::{
    available_bytes_at, classify_e2fsck_exit, close_descriptors_above, ensure_directory,
    fsync_directory, has_context_opt_out, locate_tool, merge_managed_block, open_rootfs_root,
    open_subtree_no_follow, read_bounded_file_at, reset_child_signals, run_captured_tool,
    short_fsck_message, write_file_atomic, write_file_atomic_in_dir, FsckStatus, ToolRunResult,
    CONTEXT_TARGETS, FSCK_OUTPUT_LIMIT, MAX_EXISTING_CONTEXT_BYTES, MAX_KIT_HELPER_BYTES,
    RESIZE_SAFETY_RESERVE_BYTES,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::fs_ops::{reap_child_bounded, REFUSE_FREE_BYTES, WARN_FREE_BYTES};
use crate::helpers::{
    parse_kit_helper_version, BRIDGE_HELPERS, HANDOFF_HELPER_BYTES, HANDOFF_HELPER_SHA256,
    KIT_HELPER_SCRIPT, KIT_HELPER_VERSION, PHONE_SKILL_BYTES, PHONE_SKILL_SHA256,
};
use crate::linux_ns::read_android_property;

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::fs_ops::{is_mount_point_active, linux_loop};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::linux_ns::{
    apply_capability_lockdown, apply_mount, apply_oom_score_adjust, attach_loop_device,
    create_usb_node_linux, drop_privileges, hangup_usb_tty_linux, namespace_stat,
    open_container_pty_no_alloc, prepare_namespace_paths, read_last_capability, recv_fd,
    remove_usb_node_linux, run_container_program_captured, run_container_program_captured_with_env,
    scan_container_processes, send_fd, spawn_container_init, unmount_one_target,
    usb_node_holders_linux, CONTAINER_WORKLOAD_OOM_SCORE_ADJUST, LOOP_ATTACH_ATTEMPTS,
};

pub const DEFAULT_CONTAINER_UID: u32 = 6500;
pub const DEFAULT_CONTAINER_GID: u32 = 6500;
pub const DEFAULT_E2FSCK_TIMEOUT_MS: i64 = 60000;
pub const DEFAULT_RESIZE_TOOL_TIMEOUT_MS: i64 = 180000;
pub const STOP_GRACE_MS: i64 = 2500;
pub const URGENT_STOP_GRACE_MS: i64 = 1200;
pub const STOP_KILL_GRACE_MS: i64 = 800;
pub const INIT_STOP_GRACE_MS: i64 = 500;
pub const SUPERVISOR_REAP_BUDGET_MS: i64 = 1500;
pub const KIT_PROBE_TIMEOUT_MS: i64 = 3000;
pub const MAX_KIT_PROBE_BYTES: usize = 16384;

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub host_pty_mode: bool,
    pub host_shell: String,
    pub distro: String,
    pub mount: MountPlanConfig,
    pub bridge_socket_host_path: String,
    pub bridge_socket_guest_path: String,
    pub resolv_conf_path: String,
    pub context_home_path: String,
    pub tmux_path: String,
    pub tmux_config_path: String,
    pub login_shell: String,
    pub container_user: String,
    pub container_home: String,
    pub container_path: String,
    pub hostname: String,
    pub e2fsck_path: String,
    pub resize2fs_path: String,
    pub e2fsck_timeout_ms: i64,
    pub resize_fsck_timeout_ms: i64,
    pub resize2fs_timeout_ms: i64,
    pub container_uid: u32,
    pub container_gid: u32,
    pub allow_sudo: bool,
    pub allow_chroot_fallback: bool,
    pub allow_degraded_namespaces: bool,
    pub usb_enabled: bool,
    pub usb_hard_revoke: bool,
    pub usb_enforce_sysfs_magic: bool,
    pub usb_sysfs_root: String,
    pub usb_dev_root: String,
    pub usb_max_grants: usize,
    #[cfg(feature = "test-hooks")]
    pub usb_test_node_path: String,
    #[cfg(feature = "test-hooks")]
    pub usb_test_node_major: u32,
    pub dns_override: Vec<String>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            host_pty_mode: false,
            host_shell: "/bin/sh".to_string(),
            distro: "debian".to_string(),
            mount: MountPlanConfig::default(),
            bridge_socket_host_path: String::new(),
            bridge_socket_guest_path: "/run/pockd/bridge.sock".to_string(),
            resolv_conf_path: String::new(),
            context_home_path: String::new(),
            tmux_path: "/usr/bin/tmux".to_string(),
            tmux_config_path: "/etc/tmux.conf".to_string(),
            login_shell: "/bin/bash".to_string(),
            container_user: "pockd".to_string(),
            container_home: "/home/pockd".to_string(),
            container_path: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                .to_string(),
            hostname: "pockd".to_string(),
            e2fsck_path: String::new(),
            resize2fs_path: String::new(),
            e2fsck_timeout_ms: DEFAULT_E2FSCK_TIMEOUT_MS,
            resize_fsck_timeout_ms: DEFAULT_RESIZE_TOOL_TIMEOUT_MS,
            resize2fs_timeout_ms: DEFAULT_RESIZE_TOOL_TIMEOUT_MS,
            container_uid: DEFAULT_CONTAINER_UID,
            container_gid: DEFAULT_CONTAINER_GID,
            allow_sudo: true,
            allow_chroot_fallback: false,
            allow_degraded_namespaces: false,
            usb_enabled: true,
            usb_hard_revoke: false,
            usb_enforce_sysfs_magic: true,
            usb_sysfs_root: "/sys".to_string(),
            usb_dev_root: "/dev".to_string(),
            usb_max_grants: USB_MAX_GRANTS,
            #[cfg(feature = "test-hooks")]
            usb_test_node_path: String::new(),
            #[cfg(feature = "test-hooks")]
            usb_test_node_major: 0,
            dns_override: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RootfsUsage {
    pub total_bytes: i64,
    pub used_bytes: i64,
    pub free_bytes: i64,
    pub image_bytes: i64,
    pub data_free_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSessionInfo {
    pub name: String,
    pub activity_epoch: i64,
}

#[derive(Debug)]
pub struct PtySession {
    pub master_fd: i32,
    pub pid: libc::pid_t,
}

#[derive(Debug, Clone)]
pub struct WorkspaceRuntimeContext {
    pub config: RuntimeConfig,
    pub running: bool,
    pub supervisor_pid: libc::pid_t,
    pub container_pid: libc::pid_t,
    pub pivoted: bool,
    pub active_allow_sudo: bool,
    pub pid_ns_active: bool,
    pub mnt_ns_dev: libc::dev_t,
    pub mnt_ns_ino: libc::ino_t,
}

#[derive(Debug, Clone)]
struct ExecSpec {
    program: String,
    arguments: Vec<String>,
    environment: Vec<String>,
}

pub fn is_safe_timezone(tz: &str) -> bool {
    let bytes = tz.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || bytes[0] == b'/' || tz.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
}

pub fn read_system_timezone() -> String {
    let tz = read_android_property("persist.sys.timezone");
    if is_safe_timezone(&tz) {
        tz
    } else {
        String::new()
    }
}

pub fn read_system_dns_servers() -> Vec<String> {
    let mut servers = Vec::new();
    for idx in 1..=4 {
        let val = read_android_property(&format!("net.dns{idx}"));
        if !val.is_empty() {
            servers.push(val);
        }
    }
    servers
}

pub fn set_window_size(master_fd: i32, cols: u16, rows: u16) -> bool {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe { libc::ioctl(master_fd, libc::TIOCSWINSZ as _, &ws) == 0 }
}

pub fn parse_live_session_line(line: &str) -> Option<LiveSessionInfo> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let name = parts.next()?;
    if !is_valid_session_name(name) {
        return None;
    }
    let activity_epoch = parts
        .next()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(0);
    Some(LiveSessionInfo {
        name: name.to_string(),
        activity_epoch,
    })
}

pub struct ContainerRuntime {
    config: RuntimeConfig,
    entries: Vec<MountEntry>,
    host_mounted: Vec<String>,
    supervisor_pid: libc::pid_t,
    container_pid: libc::pid_t,
    pivoted: bool,
    hidepid_active: bool,
    direct_io_active: bool,
    unmount_dirty: bool,
    active_allow_sudo: bool,
    pid_ns_active: bool,
    ipc_ns_active: bool,
    uts_ns_active: bool,
    has_mnt_ns: bool,
    mnt_ns_dev: libc::dev_t,
    mnt_ns_ino: libc::ino_t,
    image_lock_fd: i32,
    loop_device: String,
    loop_image: String,
    loop_image_dev: libc::dev_t,
    loop_image_ino: libc::ino_t,
    fsck_status: FsckStatus,
    fsck_message: String,
    cached_rootfs_total: i64,
    cached_rootfs_used: i64,
    cached_rootfs_free: i64,
    started_at: i64,
    started_monotonic_ms: i64,
}

impl ContainerRuntime {
    pub fn new(config: RuntimeConfig) -> Self {
        let active_allow_sudo = config.allow_sudo;
        Self {
            config,
            entries: Vec::new(),
            host_mounted: Vec::new(),
            supervisor_pid: -1,
            container_pid: -1,
            pivoted: false,
            hidepid_active: false,
            direct_io_active: false,
            unmount_dirty: false,
            active_allow_sudo,
            pid_ns_active: false,
            ipc_ns_active: false,
            uts_ns_active: false,
            has_mnt_ns: false,
            mnt_ns_dev: 0,
            mnt_ns_ino: 0,
            image_lock_fd: -1,
            loop_device: String::new(),
            loop_image: String::new(),
            loop_image_dev: 0,
            loop_image_ino: 0,
            fsck_status: FsckStatus::None,
            fsck_message: String::new(),
            cached_rootfs_total: -1,
            cached_rootfs_used: -1,
            cached_rootfs_free: -1,
            started_at: 0,
            started_monotonic_ms: 0,
        }
    }

    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    pub fn config_mut(&mut self) -> &mut RuntimeConfig {
        &mut self.config
    }

    pub fn allow_sudo(&self) -> bool {
        self.config.allow_sudo
    }

    pub fn active_allow_sudo(&self) -> bool {
        if self.config.host_pty_mode {
            self.config.allow_sudo
        } else {
            self.active_allow_sudo
        }
    }

    pub fn set_allow_sudo(&mut self, allow: bool) {
        self.config.allow_sudo = allow;
        self.config.mount.allow_sudo = allow;
    }

    pub fn pivoted(&self) -> bool {
        self.pivoted
    }

    pub fn pid_ns_active(&self) -> bool {
        self.pid_ns_active
    }

    pub fn ipc_ns_active(&self) -> bool {
        self.ipc_ns_active
    }

    pub fn uts_ns_active(&self) -> bool {
        self.uts_ns_active
    }

    pub fn hidepid_active(&self) -> bool {
        self.hidepid_active
    }

    pub fn direct_io_active(&self) -> bool {
        self.direct_io_active
    }

    pub fn unmount_dirty(&self) -> bool {
        self.unmount_dirty
    }

    pub fn fsck_status(&self) -> FsckStatus {
        self.fsck_status
    }

    pub fn fsck_message(&self) -> &str {
        &self.fsck_message
    }

    pub fn started_at_monotonic_ms(&self) -> i64 {
        self.started_monotonic_ms
    }

    pub fn container_pid(&self) -> libc::pid_t {
        if self.config.host_pty_mode {
            unsafe { libc::getpid() }
        } else {
            self.container_pid
        }
    }

    pub fn running(&mut self) -> bool {
        if self.config.host_pty_mode {
            return true;
        }
        self.reap_supervisor();
        self.container_pid > 0
    }

    fn clear_container_identity(&mut self) {
        self.has_mnt_ns = false;
        self.mnt_ns_dev = 0;
        self.mnt_ns_ino = 0;
        self.pid_ns_active = false;
        self.ipc_ns_active = false;
        self.uts_ns_active = false;
        self.hidepid_active = false;
    }

    fn release_rootfs_image_lock(&mut self) {
        if self.image_lock_fd >= 0 {
            unsafe {
                libc::flock(self.image_lock_fd, libc::LOCK_UN);
                libc::close(self.image_lock_fd);
            }
            self.image_lock_fd = -1;
        }
        self.loop_image_dev = 0;
        self.loop_image_ino = 0;
    }

    fn reap_supervisor(&mut self) {
        if self.supervisor_pid <= 0 {
            return;
        }
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(self.supervisor_pid, &mut status, libc::WNOHANG) };
        if r == self.supervisor_pid
            || (r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
        {
            self.supervisor_pid = -1;
            self.container_pid = -1;
            self.pivoted = false;
            self.unmount_host_scope();
            self.clear_container_identity();
            self.started_at = 0;
            self.started_monotonic_ms = 0;
        }
    }

    pub fn rootfs_usage(&mut self) -> RootfsUsage {
        let mut usage = RootfsUsage {
            total_bytes: 0,
            used_bytes: -1,
            free_bytes: -1,
            image_bytes: 0,
            data_free_bytes: available_bytes_at(&parent_directory(&self.config.mount.rootfs_path)),
        };
        if self.config.mount.rootfs_kind != RootfsKind::Ext4Image {
            return usage;
        }
        if let Ok(cpath) = CString::new(self.config.mount.rootfs_path.as_str()) {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::stat(cpath.as_ptr(), &mut st) } == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && st.st_size >= 0
            {
                usage.image_bytes = st.st_size;
            }
        }
        if !self.config.host_pty_mode && !self.host_mounted.is_empty() && self.running() {
            self.refresh_mounted_rootfs_usage();
        }
        usage.total_bytes = if self.cached_rootfs_total >= 0 {
            self.cached_rootfs_total
        } else {
            usage.image_bytes
        };
        usage.used_bytes = self.cached_rootfs_used;
        usage.free_bytes = self.cached_rootfs_free;
        usage
    }

    fn refresh_mounted_rootfs_usage(&mut self) {
        let Ok(cpath) = CString::new(self.config.mount.mount_point.as_str()) else {
            return;
        };
        let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(cpath.as_ptr(), &mut vfs) } != 0 {
            return;
        }
        #[allow(clippy::unnecessary_cast)]
        let unit = if vfs.f_frsize > 0 {
            vfs.f_frsize as u64
        } else {
            vfs.f_bsize as u64
        };
        #[allow(clippy::unnecessary_cast)]
        let blocks = vfs.f_blocks as u64;
        #[allow(clippy::unnecessary_cast)]
        let bfree = vfs.f_bfree as u64;
        #[allow(clippy::unnecessary_cast)]
        let bavail = vfs.f_bavail as u64;
        let total = blocks.saturating_mul(unit);
        let used = blocks.saturating_sub(bfree).saturating_mul(unit);
        let free = bavail.saturating_mul(unit);
        self.cached_rootfs_total = total.min(i64::MAX as u64) as i64;
        self.cached_rootfs_used = used.min(i64::MAX as u64) as i64;
        self.cached_rootfs_free = free.min(i64::MAX as u64) as i64;
    }

    pub fn start(&mut self) -> Result<(), String> {
        if self.config.host_pty_mode {
            self.started_at = epoch_seconds_now();
            self.started_monotonic_ms = monotonic_ms_now();
            return Ok(());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Err("container start requires Linux, use --host-pty for host testing".to_string())
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.container_pid > 0 {
                return Ok(());
            }
            if unsafe { libc::geteuid() } != 0 {
                return Err("container start requires uid 0".to_string());
            }
            self.config.mount.allow_sudo = self.config.allow_sudo;
            self.config.mount.container_uid = self.config.container_uid;
            self.config.mount.container_gid = self.config.container_gid;
            validate_mount_plan(&self.config.mount)?;
            self.entries = build_mount_plan(&self.config.mount);
            self.active_allow_sudo = self.config.allow_sudo;

            if !ensure_directory(&self.config.mount.mount_point, 0o755) {
                return Err(format!(
                    "cannot create mount point {}",
                    self.config.mount.mount_point
                ));
            }
            if self.config.mount.mount_shared
                && !self.config.mount.shared_host_path.is_empty()
                && !ensure_directory(&self.config.mount.shared_host_path, 0o775)
            {
                eprintln!(
                    "pockd: shared folder {} is unavailable",
                    self.config.mount.shared_host_path
                );
            }

            self.unmount_dirty = false;
            self.fsck_status = FsckStatus::None;
            self.fsck_message.clear();

            if self.config.mount.rootfs_kind == RootfsKind::Ext4Image {
                if let Err(err) = self.prepare_rootfs_image() {
                    self.release_rootfs_image_lock();
                    return Err(err);
                }
            }
            if let Err(err) = self.mount_host_scope() {
                self.unmount_host_scope();
                return Err(err);
            }
            let spawned = match spawn_container_init(
                &self.config.mount.mount_point,
                &self.entries,
                &self.config.hostname,
                self.active_allow_sudo,
                self.config.allow_chroot_fallback,
                self.config.allow_degraded_namespaces,
            ) {
                Ok(s) => s,
                Err(err) => {
                    self.unmount_host_scope();
                    return Err(err);
                }
            };
            self.supervisor_pid = spawned.supervisor_pid;
            self.container_pid = spawned.container_pid;
            self.pivoted = spawned.pivoted;
            self.hidepid_active = spawned.hidepid;

            self.cache_container_identity();
            if let Err(e) = self.sync_dns(&[]) {
                eprintln!("pockd: warning sync_dns on start: {e}");
            }
            if let Err(e) = self.install_kit_helper() {
                eprintln!("pockd: warning install_kit_helper on start: {e}");
            }
            if let Err(e) = self.install_handoff_helper() {
                eprintln!("pockd: warning install_handoff_helper on start: {e}");
            }
            if let Err(e) = self.install_bridge_helpers() {
                eprintln!("pockd: warning install_bridge_helpers on start: {e}");
            }
            self.started_at = epoch_seconds_now();
            self.started_monotonic_ms = monotonic_ms_now();
            Ok(())
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn cache_container_identity(&mut self) {
        self.clear_container_identity();
        if self.container_pid <= 0 {
            return;
        }
        if let (Some(c_mnt), Some(h_mnt)) = (
            namespace_stat(self.container_pid, "mnt"),
            namespace_stat(0, "mnt"),
        ) {
            if c_mnt != h_mnt {
                self.has_mnt_ns = true;
                self.mnt_ns_dev = c_mnt.0;
                self.mnt_ns_ino = c_mnt.1;
            }
        }
        self.pid_ns_active = namespace_stat(self.container_pid, "pid") != namespace_stat(0, "pid");
        self.ipc_ns_active = namespace_stat(self.container_pid, "ipc") != namespace_stat(0, "ipc");
        self.uts_ns_active = namespace_stat(self.container_pid, "uts") != namespace_stat(0, "uts");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn prepare_rootfs_image(&mut self) -> Result<(), String> {
        let image_path = self.config.mount.rootfs_path.clone();
        let parent = parent_directory(&image_path);
        let avail = available_bytes_at(&parent);
        if avail >= 0 {
            let avail_u = avail as u64;
            let mib = avail_u / (1024 * 1024);
            if avail_u < REFUSE_FREE_BYTES {
                return Err(format!(
                    "refusing to start: only {mib} MiB free on {parent}, at least 32 MiB is required"
                ));
            }
            if avail_u < WARN_FREE_BYTES {
                eprintln!("pockd: warning low free space on {parent}: {mib} MiB remaining");
            }
        }

        let cpath = CString::new(image_path.as_str())
            .map_err(|_| format!("cannot open rootfs image {image_path}"))?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(format!(
                "cannot open rootfs image {image_path}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        {
            unsafe { libc::close(fd) };
            return Err(format!("rootfs image {image_path} is not a regular file"));
        }
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!(
                "rootfs image {image_path} is locked by another pockd instance: {err}"
            ));
        }
        self.image_lock_fd = fd;
        self.loop_image_dev = st.st_dev;
        self.loop_image_ino = st.st_ino;

        let mp = self.config.mount.mount_point.clone();
        if is_mount_point_active(&mp) {
            eprintln!("pockd: recovering stale mount at {mp}");
            let _ = unmount_one_target(&mp, false);
        }
        for _ in 0..LOOP_ATTACH_ATTEMPTS {
            if let Some(loop_dev) =
                linux_loop::find_loop_device_for_image(self.loop_image_dev, self.loop_image_ino)
            {
                eprintln!("pockd: detaching stale loop device {loop_dev}");
                let _ = linux_loop::detach_loop_device_at(
                    &loop_dev,
                    self.loop_image_dev,
                    self.loop_image_ino,
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            } else {
                break;
            }
        }
        if is_mount_point_active(&mp) {
            return Err(format!(
                "refusing to mount: {mp} is still mounted, unmount it before starting the container"
            ));
        }
        if let Some(loop_dev) =
            linux_loop::find_loop_device_for_image(self.loop_image_dev, self.loop_image_ino)
        {
            return Err(format!(
                "refusing to mount: loop device {loop_dev} still backs the rootfs image, detach it before starting the container"
            ));
        }

        let Some(e2fsck_bin) = locate_tool(&self.config.e2fsck_path, "e2fsck") else {
            self.fsck_status = FsckStatus::Skipped;
            self.fsck_message = "e2fsck not found".to_string();
            eprintln!("pockd: warning e2fsck not found, skipping rootfs check");
            return Ok(());
        };
        let c_fsck = CString::new(e2fsck_bin.as_str()).unwrap();
        let mut fsck_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(c_fsck.as_ptr(), &mut fsck_st) } != 0 {
            let e = std::io::Error::last_os_error().raw_os_error();
            if matches!(e, Some(libc::ENOENT | libc::ENOTDIR)) {
                self.fsck_status = FsckStatus::Skipped;
                self.fsck_message = "e2fsck not found".to_string();
                eprintln!("pockd: warning e2fsck not found, skipping rootfs check");
                return Ok(());
            }
        }
        let res = run_captured_tool(
            &e2fsck_bin,
            &["-p", &image_path],
            "pockd-fsck",
            self.config.e2fsck_timeout_ms,
            FSCK_OUTPUT_LIMIT,
        )?;
        let status = classify_e2fsck_exit(&res);
        self.fsck_status = status;
        self.fsck_message = format_e2fsck_message(&res, status);
        match status {
            FsckStatus::Clean => Ok(()),
            FsckStatus::Repaired => {
                eprintln!("pockd: e2fsck repaired {image_path}: {}", self.fsck_message);
                Ok(())
            }
            _ => Err(format!(
                "e2fsck failed on {image_path}: {}",
                self.fsck_message
            )),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn mount_host_scope(&mut self) -> Result<(), String> {
        let host_entries: Vec<MountEntry> = self
            .entries
            .iter()
            .filter(|e| e.scope == MountScope::Host)
            .cloned()
            .collect();
        for entry in host_entries {
            if !ensure_directory(&entry.target, 0o755) {
                return Err(format!("cannot create mount target {}", entry.target));
            }
            if entry.mount_type == pockd_protocol::mount_plan::MountType::Ext4Image {
                let (loop_dev, loop_fd, direct_io) =
                    attach_loop_device(&entry.source, self.image_lock_fd)?;
                let mounted = apply_mount(&entry, &loop_dev);
                if mounted.is_err() {
                    unsafe {
                        libc::ioctl(loop_fd, linux_loop::LOOP_CLR_FD as _, 0);
                        libc::close(loop_fd);
                    }
                    return mounted.map(|_| ());
                }
                unsafe { libc::close(loop_fd) };
                self.loop_device = loop_dev;
                self.loop_image = entry.source.clone();
                self.direct_io_active = direct_io;
            } else {
                apply_mount(&entry, "")?;
            }
            self.host_mounted.push(entry.target.clone());
        }
        Ok(())
    }

    fn unmount_host_scope(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let targets: Vec<String> = self.host_mounted.drain(..).rev().collect();
            for target in targets {
                let (_, dirty) = unmount_one_target(&target, true);
                if dirty {
                    self.unmount_dirty = true;
                    eprintln!("pockd: warning lazy unmount was needed for {target}");
                }
            }
            if !self.loop_device.is_empty() {
                let _ = linux_loop::detach_loop_device_at(
                    &self.loop_device,
                    self.loop_image_dev,
                    self.loop_image_ino,
                );
            }
            self.loop_device.clear();
            self.loop_image.clear();
            self.direct_io_active = false;
            if self.image_lock_fd >= 0 {
                unsafe { libc::fsync(self.image_lock_fd) };
                fsync_directory(&parent_directory(&self.config.mount.rootfs_path));
            }
            self.release_rootfs_image_lock();
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            self.host_mounted.clear();
            self.loop_device.clear();
            self.loop_image.clear();
            self.direct_io_active = false;
            self.release_rootfs_image_lock();
        }
    }

    pub fn stop(&mut self, grace_ms: i64) {
        if self.config.host_pty_mode {
            return;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.reap_supervisor();
            if self.container_pid > 0 || self.supervisor_pid > 0 {
                self.terminate_container_workload(grace_ms);
            }
            self.pivoted = false;
            self.unmount_host_scope();
            self.clear_container_identity();
            self.started_at = 0;
            self.started_monotonic_ms = 0;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = grace_ms;
            self.started_at = 0;
            self.started_monotonic_ms = 0;
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn terminate_container_workload(&mut self, grace_ms: i64) {
        if self.has_mnt_ns {
            let procs = scan_container_processes(
                self.mnt_ns_dev,
                self.mnt_ns_ino,
                self.supervisor_pid,
                self.container_pid,
                true,
            );
            for pid in &procs {
                unsafe { libc::kill(*pid, libc::SIGTERM) };
            }
            let deadline = monotonic_ms_now() + grace_ms;
            while monotonic_ms_now() < deadline {
                let alive = scan_container_processes(
                    self.mnt_ns_dev,
                    self.mnt_ns_ino,
                    self.supervisor_pid,
                    self.container_pid,
                    true,
                );
                if alive.is_empty() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let survivors = scan_container_processes(
                self.mnt_ns_dev,
                self.mnt_ns_ino,
                self.supervisor_pid,
                self.container_pid,
                true,
            );
            if !survivors.is_empty() {
                for pid in &survivors {
                    unsafe { libc::kill(*pid, libc::SIGKILL) };
                }
                let kill_deadline = monotonic_ms_now() + STOP_KILL_GRACE_MS;
                while monotonic_ms_now() < kill_deadline {
                    if scan_container_processes(
                        self.mnt_ns_dev,
                        self.mnt_ns_ino,
                        self.supervisor_pid,
                        self.container_pid,
                        true,
                    )
                    .is_empty()
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
        }
        if self.container_pid > 0 {
            unsafe { libc::kill(self.container_pid, libc::SIGTERM) };
            let init_deadline = monotonic_ms_now() + INIT_STOP_GRACE_MS;
            while monotonic_ms_now() < init_deadline {
                if unsafe { libc::kill(self.container_pid, 0) } != 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            if unsafe { libc::kill(self.container_pid, 0) } == 0 {
                unsafe { libc::kill(self.container_pid, libc::SIGKILL) };
            }
            self.container_pid = -1;
        }
        if self.supervisor_pid > 0 {
            if reap_child_bounded(self.supervisor_pid, SUPERVISOR_REAP_BUDGET_MS).is_none() {
                unsafe { libc::kill(self.supervisor_pid, libc::SIGKILL) };
                let _ = reap_child_bounded(self.supervisor_pid, 500);
            }
            self.supervisor_pid = -1;
        }
    }

    fn write_inside_rootfs(
        &self,
        relative_dir: &str,
        file_name: &str,
        content: &[u8],
        mode: libc::mode_t,
        allow_replace_symlink: bool,
        owned_by_container: bool,
    ) -> Result<(), String> {
        let (root_fd, root_dev) = open_rootfs_root(&self.config.mount.mount_point)?;
        let set_dir_owner = owned_by_container && unsafe { libc::geteuid() } == 0;
        let parent_res = open_subtree_no_follow(
            root_fd,
            relative_dir,
            true,
            set_dir_owner,
            self.config.container_uid,
            self.config.container_gid,
            true,
            root_dev,
        );
        unsafe { libc::close(root_fd) };
        let parent_fd = match parent_res {
            Ok(Some(fd)) => fd,
            _ => {
                return Err(format!(
                    "refusing to traverse non-directory rootfs path {relative_dir}"
                ));
            }
        };
        let write_res = write_file_atomic_in_dir(
            parent_fd,
            file_name,
            content,
            mode,
            false,
            0,
            0,
            allow_replace_symlink,
        );
        unsafe { libc::close(parent_fd) };
        write_res.map_err(|e| format!("cannot write {relative_dir}/{file_name}: {e}"))
    }

    fn read_inside_rootfs(
        &self,
        relative_dir: &str,
        file_name: &str,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        let (root_fd, root_dev) = open_rootfs_root(&self.config.mount.mount_point)?;
        let parent_res =
            open_subtree_no_follow(root_fd, relative_dir, false, false, 0, 0, true, root_dev);
        unsafe { libc::close(root_fd) };
        let parent_fd = match parent_res {
            Ok(Some(fd)) => fd,
            Ok(None) => return Ok(None),
            Err(()) => {
                return Err(format!(
                    "refusing to traverse non-directory rootfs path {relative_dir}"
                ));
            }
        };
        let label = format!("{relative_dir}/{file_name}");
        let res = read_bounded_file_at(parent_fd, file_name, &label, limit);
        unsafe { libc::close(parent_fd) };
        res
    }

    pub fn installed_kit_helper_version(&self) -> i32 {
        if self.config.host_pty_mode || self.config.mount.mount_point.is_empty() {
            return -1;
        }
        match self.read_inside_rootfs("usr/local/bin", "pockd-kit", MAX_KIT_HELPER_BYTES) {
            Ok(Some(bytes)) => {
                let text = String::from_utf8_lossy(&bytes);
                parse_kit_helper_version(&text)
            }
            _ => -1,
        }
    }

    pub fn install_kit_helper(&self) -> Result<(), String> {
        if self.config.host_pty_mode || self.config.mount.mount_point.is_empty() {
            return Ok(());
        }
        if self.installed_kit_helper_version() >= KIT_HELPER_VERSION {
            return Ok(());
        }
        self.write_inside_rootfs(
            "usr/local/bin",
            "pockd-kit",
            KIT_HELPER_SCRIPT,
            0o755,
            false,
            false,
        )
    }

    pub fn install_handoff_helper(&self) -> Result<(), String> {
        if self.config.host_pty_mode || self.config.mount.mount_point.is_empty() {
            return Ok(());
        }
        if let Ok(Some(existing)) = self.read_inside_rootfs(
            "usr/local/bin",
            "pockd-handoff",
            HANDOFF_HELPER_BYTES.len() + 1,
        ) {
            if existing.len() == HANDOFF_HELPER_BYTES.len()
                && sha256_hex(&existing) == HANDOFF_HELPER_SHA256
            {
                return Ok(());
            }
        }
        self.write_inside_rootfs(
            "usr/local/bin",
            "pockd-handoff",
            HANDOFF_HELPER_BYTES,
            0o755,
            false,
            false,
        )
    }

    pub fn install_bridge_helpers(&self) -> Result<(), String> {
        if self.config.host_pty_mode || self.config.mount.mount_point.is_empty() {
            return Ok(());
        }
        let (root_fd, root_dev) = open_rootfs_root(&self.config.mount.mount_point)?;
        let parent_res =
            open_subtree_no_follow(root_fd, "usr/local/bin", true, false, 0, 0, true, root_dev);
        unsafe { libc::close(root_fd) };
        let parent_fd = match parent_res {
            Ok(Some(fd)) => fd,
            _ => {
                return Err(
                    "refusing to traverse non-directory rootfs path usr/local/bin".to_string(),
                )
            }
        };

        let mut needs_write = vec![false; BRIDGE_HELPERS.len()];
        for (idx, spec) in BRIDGE_HELPERS.iter().enumerate() {
            let cname = CString::new(spec.file_name).unwrap();
            let mut info: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    parent_fd,
                    cname.as_ptr(),
                    &mut info,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
            {
                if (info.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    unsafe { libc::close(parent_fd) };
                    return Err(format!(
                        "refusing to overwrite non-regular bridge helper usr/local/bin/{}",
                        spec.file_name
                    ));
                }
                let perms_ok = ((info.st_mode & 0o777) as u32) == spec.mode;
                let size_ok = info.st_size >= 0 && (info.st_size as usize) == spec.data.len();
                let hash_ok = if perms_ok && size_ok {
                    match read_bounded_file_at(
                        parent_fd,
                        spec.file_name,
                        spec.file_name,
                        spec.data.len() + 1,
                    ) {
                        Ok(Some(existing)) => sha256_hex(&existing) == spec.sha256,
                        _ => false,
                    }
                } else {
                    false
                };
                needs_write[idx] = !(perms_ok && size_ok && hash_ok);
            } else {
                needs_write[idx] = true;
            }
        }

        for (idx, spec) in BRIDGE_HELPERS.iter().enumerate() {
            if !needs_write[idx] {
                continue;
            }
            if let Err(err) = write_file_atomic_in_dir(
                parent_fd,
                spec.file_name,
                spec.data,
                spec.mode as libc::mode_t,
                false,
                0,
                0,
                false,
            ) {
                unsafe { libc::close(parent_fd) };
                return Err(format!(
                    "cannot write usr/local/bin/{}: {err}",
                    spec.file_name
                ));
            }
        }
        unsafe { libc::close(parent_fd) };
        Ok(())
    }

    pub fn sync_dns(&self, extra_servers: &[String]) -> Result<(), String> {
        let base_servers = if !self.config.dns_override.is_empty() {
            self.config.dns_override.clone()
        } else {
            read_system_dns_servers()
        };
        let selected = build_dns_candidate_list(extra_servers, &base_servers);
        let content = format_resolv_conf(&selected);
        if !self.config.resolv_conf_path.is_empty() {
            let parent = parent_directory(&self.config.resolv_conf_path);
            if !ensure_directory(&parent, 0o755) {
                return Err(format!("cannot create directory {parent}"));
            }
            return write_file_atomic(&self.config.resolv_conf_path, content.as_bytes(), 0o644)
                .map_err(|e| format!("cannot write {}: {e}", self.config.resolv_conf_path));
        }
        if self.config.host_pty_mode {
            return Ok(());
        }
        self.write_inside_rootfs("etc", "resolv.conf", content.as_bytes(), 0o644, true, true)
    }

    fn open_context_home(&self) -> Result<Option<(i32, bool, libc::dev_t)>, String> {
        if self.config.context_home_path.is_empty() && !self.config.host_pty_mode {
            if let Err(e) = self.install_handoff_helper() {
                eprintln!("pockd: warning install_handoff_helper: {e}");
            }
            if let Err(e) = self.install_bridge_helpers() {
                eprintln!("pockd: warning install_bridge_helpers: {e}");
            }
        }
        open_container_home_only(&self.config)
    }

    pub fn sync_context(&self, content: &str) -> Result<(), String> {
        let Some((home_fd, enforce_dev, expected_dev)) = self.open_context_home()? else {
            return Ok(());
        };
        let res = self.sync_context_targets(home_fd, enforce_dev, expected_dev, content);
        if res.is_ok() {
            if let Err(err) = self.install_phone_skill_in_home(home_fd, enforce_dev, expected_dev) {
                eprintln!("pockd: warning install_phone_skill: {err}");
            }
        }
        unsafe { libc::close(home_fd) };
        res
    }

    fn install_phone_skill_in_home(
        &self,
        home_fd: i32,
        enforce_dev: bool,
        expected_dev: libc::dev_t,
    ) -> Result<(), String> {
        let set_owner = unsafe { libc::geteuid() } == 0;
        let skill_dir_fd = match open_subtree_no_follow(
            home_fd,
            ".agents/skills/pockd-phone",
            true,
            set_owner,
            self.config.container_uid,
            self.config.container_gid,
            enforce_dev,
            expected_dev,
        ) {
            Ok(Some(fd)) => fd,
            _ => {
                return Err(
                    "refusing to traverse .agents/skills/pockd-phone inside home".to_string(),
                );
            }
        };
        let mut need_write = true;
        if let Ok(Some(existing)) = read_bounded_file_at(
            skill_dir_fd,
            "SKILL.md",
            "SKILL.md",
            PHONE_SKILL_BYTES.len() + 1,
        ) {
            if existing.len() == PHONE_SKILL_BYTES.len()
                && sha256_hex(&existing) == PHONE_SKILL_SHA256
            {
                need_write = false;
            }
        }
        let write_res = if need_write {
            write_file_atomic_in_dir(
                skill_dir_fd,
                "SKILL.md",
                PHONE_SKILL_BYTES,
                0o644,
                set_owner,
                self.config.container_uid,
                self.config.container_gid,
                false,
            )
            .map_err(|e| format!("cannot write pockd-phone SKILL.md: {e}"))
        } else {
            Ok(())
        };
        unsafe { libc::close(skill_dir_fd) };
        write_res?;

        let symlink_specs = [
            (".claude/skills", "../../.agents/skills/pockd-phone"),
            (".gemini/skills", "../../.agents/skills/pockd-phone"),
            (
                ".config/opencode/skills",
                "../../../.agents/skills/pockd-phone",
            ),
        ];
        for (parent_rel, target) in symlink_specs {
            let Ok(Some(pfd)) = open_subtree_no_follow(
                home_fd,
                parent_rel,
                true,
                set_owner,
                self.config.container_uid,
                self.config.container_gid,
                enforce_dev,
                expected_dev,
            ) else {
                continue;
            };
            let link_name = CString::new("pockd-phone").unwrap();
            let mut info: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    pfd,
                    link_name.as_ptr(),
                    &mut info,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                if let Ok(ctarget) = CString::new(target) {
                    let _ = unsafe { libc::symlinkat(ctarget.as_ptr(), pfd, link_name.as_ptr()) };
                    if set_owner {
                        let _ = unsafe {
                            libc::fchownat(
                                pfd,
                                link_name.as_ptr(),
                                self.config.container_uid,
                                self.config.container_gid,
                                libc::AT_SYMLINK_NOFOLLOW,
                            )
                        };
                    }
                }
            }
            unsafe { libc::close(pfd) };
        }
        Ok(())
    }

    fn sync_context_targets(
        &self,
        home_fd: i32,
        enforce_dev: bool,
        expected_dev: libc::dev_t,
        content: &str,
    ) -> Result<(), String> {
        struct TargetPlan {
            rel_dir: String,
            file_name: String,
            existed: bool,
            opted_out: bool,
            merged: String,
        }
        let mut plans = Vec::with_capacity(CONTEXT_TARGETS.len());
        for &rel in CONTEXT_TARGETS {
            let (rel_dir, file_name) = match rel.rfind('/') {
                Some(idx) => (&rel[..idx], &rel[idx + 1..]),
                None => ("", rel),
            };
            let parent_opt = match open_subtree_no_follow(
                home_fd,
                rel_dir,
                false,
                false,
                0,
                0,
                enforce_dev,
                expected_dev,
            ) {
                Ok(opt) => opt,
                Err(()) => {
                    return Err(format!(
                        "refusing to traverse non-directory context path {rel}"
                    ));
                }
            };
            let mut existed = false;
            let mut existing = String::new();
            if let Some(pfd) = parent_opt {
                let cname = CString::new(file_name).unwrap();
                let mut info: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(pfd, cname.as_ptr(), &mut info, libc::AT_SYMLINK_NOFOLLOW)
                } == 0
                {
                    let kind = info.st_mode & libc::S_IFMT;
                    if kind != libc::S_IFREG {
                        unsafe { libc::close(pfd) };
                        return Err(format!(
                            "refusing to overwrite non-regular context target {rel}"
                        ));
                    }
                    existed = true;
                    match read_bounded_file_at(pfd, file_name, rel, MAX_EXISTING_CONTEXT_BYTES) {
                        Ok(Some(bytes)) => {
                            existing = String::from_utf8_lossy(&bytes).into_owned();
                        }
                        Ok(None) => {}
                        Err(err) => {
                            unsafe { libc::close(pfd) };
                            return Err(err);
                        }
                    }
                }
                unsafe { libc::close(pfd) };
            }
            let opted_out = existed && has_context_opt_out(&existing);
            let merged = if opted_out {
                String::new()
            } else {
                merge_managed_block(&existing, content)
            };
            plans.push(TargetPlan {
                rel_dir: rel_dir.to_string(),
                file_name: file_name.to_string(),
                existed,
                opted_out,
                merged,
            });
        }

        let set_owner = unsafe { libc::geteuid() } == 0;
        for plan in plans {
            if plan.opted_out || (!plan.existed && plan.merged.is_empty()) {
                continue;
            }
            let create_missing = !plan.merged.is_empty();
            let parent_fd = match open_subtree_no_follow(
                home_fd,
                &plan.rel_dir,
                create_missing,
                set_owner,
                self.config.container_uid,
                self.config.container_gid,
                enforce_dev,
                expected_dev,
            ) {
                Ok(Some(fd)) => fd,
                Ok(None) => continue,
                Err(()) => {
                    return Err(format!(
                        "refusing to traverse non-directory context path {}",
                        plan.rel_dir
                    ));
                }
            };
            let res = if plan.existed && plan.merged.is_empty() {
                let cname = CString::new(plan.file_name.as_str()).unwrap();
                let rc = unsafe { libc::unlinkat(parent_fd, cname.as_ptr(), 0) };
                if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
                    Err(format!(
                        "cannot remove {}: {}",
                        plan.file_name,
                        std::io::Error::last_os_error()
                    ))
                } else {
                    Ok(())
                }
            } else {
                write_file_atomic_in_dir(
                    parent_fd,
                    &plan.file_name,
                    plan.merged.as_bytes(),
                    0o644,
                    set_owner,
                    self.config.container_uid,
                    self.config.container_gid,
                    false,
                )
                .map_err(|e| format!("cannot write {}: {e}", plan.file_name))
            };
            unsafe { libc::close(parent_fd) };
            res?;
        }
        Ok(())
    }

    pub fn handoff_file_path(&self, file_name: &str) -> String {
        join_path(
            &join_path(&self.config.container_home, HANDOFF_RELATIVE_DIR),
            file_name,
        )
    }

    pub fn write_handoff_file(&self, file_name: &str, content: &[u8]) -> Result<(), String> {
        if file_name.is_empty() || file_name.contains('/') || file_name == "." || file_name == ".."
        {
            return Err("invalid handoff file name".to_string());
        }
        let Some((home_fd, enforce_dev, expected_dev)) = self.open_context_home()? else {
            return Err("handoff writes need a running container or --context-home".to_string());
        };
        let set_owner = unsafe { libc::geteuid() } == 0;
        let handoff_res = open_subtree_no_follow(
            home_fd,
            HANDOFF_RELATIVE_DIR,
            true,
            set_owner,
            self.config.container_uid,
            self.config.container_gid,
            enforce_dev,
            expected_dev,
        );
        unsafe { libc::close(home_fd) };
        let parent_fd = match handoff_res {
            Ok(Some(fd)) => fd,
            _ => {
                return Err(format!(
                    "refusing to traverse {HANDOFF_RELATIVE_DIR} inside the home"
                ));
            }
        };
        if unsafe { libc::fchmod(parent_fd, 0o700) } != 0 {
            unsafe { libc::close(parent_fd) };
            return Err("cannot tighten the handoff directory mode".to_string());
        }
        let write_res = write_file_atomic_in_dir(
            parent_fd,
            file_name,
            content,
            0o600,
            set_owner,
            self.config.container_uid,
            self.config.container_gid,
            false,
        );
        unsafe { libc::close(parent_fd) };
        write_res.map_err(|e| format!("cannot write {HANDOFF_RELATIVE_DIR}/{file_name}: {e}"))
    }

    pub fn phone_stage_file_path(&self, file_name: &str) -> String {
        join_path(
            &join_path(&self.config.container_home, PHONE_STAGE_RELATIVE_DIR),
            file_name,
        )
    }

    pub fn write_phone_stage_file(&self, file_name: &str, content: &[u8]) -> Result<(), String> {
        if file_name.is_empty() || file_name.contains('/') || file_name == "." || file_name == ".."
        {
            return Err("invalid phone stage file name".to_string());
        }
        let Some((home_fd, enforce_dev, expected_dev)) = self.open_context_home()? else {
            return Err(
                "phone stage writes need a running container or --context-home".to_string(),
            );
        };
        let set_owner = unsafe { libc::geteuid() } == 0;
        let stage_res = open_subtree_no_follow(
            home_fd,
            PHONE_STAGE_RELATIVE_DIR,
            true,
            set_owner,
            self.config.container_uid,
            self.config.container_gid,
            enforce_dev,
            expected_dev,
        );
        unsafe { libc::close(home_fd) };
        let parent_fd = match stage_res {
            Ok(Some(fd)) => fd,
            _ => {
                return Err(format!(
                    "refusing to traverse {PHONE_STAGE_RELATIVE_DIR} inside the home"
                ));
            }
        };
        if unsafe { libc::fchmod(parent_fd, 0o700) } != 0 {
            unsafe { libc::close(parent_fd) };
            return Err("cannot tighten the phone stage directory mode".to_string());
        }
        let write_res = write_file_atomic_in_dir(
            parent_fd,
            file_name,
            content,
            0o600,
            set_owner,
            self.config.container_uid,
            self.config.container_gid,
            false,
        );
        unsafe { libc::close(parent_fd) };
        write_res.map_err(|e| format!("cannot write {PHONE_STAGE_RELATIVE_DIR}/{file_name}: {e}"))
    }

    pub fn apply_resize_outcome(&mut self, outcome: &ResizeOutcome) {
        if let Some(status) = outcome.fsck_status {
            self.fsck_status = status;
        }
        if let Some(msg) = &outcome.fsck_message {
            self.fsck_message = msg.clone();
        }
        if outcome.invalidated_cache {
            self.cached_rootfs_total = -1;
            self.cached_rootfs_used = -1;
            self.cached_rootfs_free = -1;
        }
        if let Ok(usage) = &outcome.result {
            self.cached_rootfs_total = usage.total_bytes;
            self.cached_rootfs_used = -1;
            self.cached_rootfs_free = -1;
        }
    }

    pub fn resize_rootfs_image(&mut self, target_bytes: u64) -> Result<RootfsUsage, String> {
        let outcome = resize_rootfs_image_detached(&self.config, target_bytes);
        self.apply_resize_outcome(&outcome);
        outcome.result
    }

    pub fn run_kit_probe(&mut self, deep: bool) -> Result<String, String> {
        if self.config.host_pty_mode {
            return Err("kits are not available in host-pty mode".to_string());
        }
        if !self.running() {
            return Err("container is not running".to_string());
        }
        if let Err(e) = self.install_kit_helper() {
            eprintln!("pockd: warning install_kit_helper: {e}");
        }
        if let Err(e) = self.install_handoff_helper() {
            eprintln!("pockd: warning install_handoff_helper: {e}");
        }
        if let Err(e) = self.install_bridge_helpers() {
            eprintln!("pockd: warning install_bridge_helpers: {e}");
        }
        if self.installed_kit_helper_version() < 0 {
            return Err("kit helper is missing, update the daemon".to_string());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = deep;
            Err("kits require Linux".to_string())
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let timeout = if deep {
                KIT_PROBE_TIMEOUT_MS * 6
            } else {
                KIT_PROBE_TIMEOUT_MS
            };
            let args: &[&str] = if deep {
                &["probe", "--json", "--deep"]
            } else {
                &["probe", "--json"]
            };
            run_container_program_captured(
                self.container_pid,
                &self.config.mount.mount_point,
                self.pivoted,
                self.active_allow_sudo,
                self.pid_ns_active,
                self.config.container_uid,
                self.config.container_gid,
                &self.config.container_home,
                &self.config.container_user,
                &self.config.container_path,
                "/usr/local/bin/pockd-kit",
                args,
                timeout,
                MAX_KIT_PROBE_BYTES,
            )
            .ok_or_else(|| "kit probe did not complete".to_string())
        }
    }

    fn build_container_session_env(&self, session: &str) -> Vec<String> {
        build_container_session_env_for_config(&self.config, session)
    }

    fn build_session_exec(&self, session: &str) -> (ExecSpec, ExecSpec) {
        if self.config.host_pty_mode {
            let mut env = vec![
                "TERM=xterm-256color".to_string(),
                "COLORTERM=truecolor".to_string(),
                format!("POCKD_SESSION={session}"),
                format!("POCKD_DISTRO={}", self.config.distro),
                "LANG=C.UTF-8".to_string(),
                "LC_ALL=C.UTF-8".to_string(),
                format!("POCKD_BRIDGE_SOCK={}", self.config.bridge_socket_host_path),
                "POCKD_HOST_PTY=1".to_string(),
            ];
            let tz = read_system_timezone();
            if !tz.is_empty() {
                env.push(format!("TZ={tz}"));
            }
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            let path = std::env::var("PATH")
                .unwrap_or_else(|_| "/usr/bin:/bin:/usr/sbin:/sbin".to_string());
            env.push(format!("HOME={home}"));
            env.push(format!("PATH={path}"));
            let primary = ExecSpec {
                program: self.config.host_shell.clone(),
                arguments: vec![self.config.host_shell.clone()],
                environment: env.clone(),
            };
            let fallback = ExecSpec {
                program: "/bin/sh".to_string(),
                arguments: vec!["/bin/sh".to_string()],
                environment: env,
            };
            return (primary, fallback);
        }
        let env = self.build_container_session_env(session);
        let primary = ExecSpec {
            program: self.config.tmux_path.clone(),
            arguments: vec![
                self.config.tmux_path.clone(),
                "-u".to_string(),
                "-f".to_string(),
                self.config.tmux_config_path.clone(),
                "new-session".to_string(),
                "-A".to_string(),
                "-s".to_string(),
                session.to_string(),
                "-e".to_string(),
                format!("POCKD_SESSION={session}"),
            ],
            environment: env.clone(),
        };
        let fallback = ExecSpec {
            program: self.config.login_shell.clone(),
            arguments: vec![self.config.login_shell.clone(), "-l".to_string()],
            environment: env,
        };
        (primary, fallback)
    }

    pub fn spawn_session(
        &mut self,
        session: &str,
        cols: u16,
        rows: u16,
    ) -> Result<PtySession, String> {
        let (primary, fallback) = self.build_session_exec(session);
        if self.config.host_pty_mode {
            return spawn_host_session(cols, rows, &primary, &fallback);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (cols, rows, primary, fallback);
            Err("container sessions require Linux, use --host-pty for host testing".to_string())
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if !self.running() {
                return Err("container is not running".to_string());
            }
            self.spawn_container_session(cols, rows, &primary, &fallback)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn spawn_container_session(
        &self,
        cols: u16,
        rows: u16,
        primary: &ExecSpec,
        fallback: &ExecSpec,
    ) -> Result<PtySession, String> {
        let mut socks = [-1i32; 2];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                socks.as_mut_ptr(),
            )
        } != 0
        {
            return Err(format!(
                "socketpair failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let ns_paths = prepare_namespace_paths(self.container_pid);
        let c_ns: Vec<CString> = ns_paths
            .iter()
            .filter_map(|p| CString::new(p.as_str()).ok())
            .collect();
        let last_cap = read_last_capability();
        let base_str = if self.pivoted {
            "/"
        } else {
            self.config.mount.mount_point.as_str()
        };
        let c_mp = CString::new(self.config.mount.mount_point.as_str()).unwrap();
        let c_home = CString::new(self.config.container_home.as_str()).unwrap();
        let c_slash = CString::new("/").unwrap();
        let uid = self.config.container_uid;
        let gid = self.config.container_gid;
        let allow_sudo = self.active_allow_sudo;
        let pid_ns_active = self.pid_ns_active;
        let pivoted = self.pivoted;

        let clear_permitted = !allow_sudo && uid == 0;

        let p_c = prepare_c_exec(primary);
        let f_c = prepare_c_exec(fallback);

        let outer = unsafe { libc::fork() };
        if outer < 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(socks[0]);
                libc::close(socks[1]);
            }
            return Err(format!("fork failed: {err}"));
        }
        if outer == 0 {
            set_process_name_cstr(c"pockd-pty");
            reset_child_signals();
            close_descriptors_above(libc::STDERR_FILENO, socks[1], -1);
            for nsp in &c_ns {
                let nfd = unsafe { libc::open(nsp.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                if nfd < 0 || unsafe { libc::setns(nfd, 0) } != 0 {
                    unsafe { libc::_exit(126) };
                }
                unsafe { libc::close(nfd) };
            }
            let Some((master, slave)) = open_container_pty_no_alloc(base_str, uid, gid, cols, rows)
            else {
                unsafe { libc::_exit(126) };
            };
            if !send_fd(socks[1], master) {
                unsafe { libc::_exit(126) };
            }
            unsafe {
                libc::close(master);
                libc::close(socks[1]);
            }
            close_descriptors_above(libc::STDERR_FILENO, slave, -1);
            let inner = unsafe { libc::fork() };
            if inner < 0 {
                unsafe { libc::_exit(126) };
            }
            if inner > 0 {
                unsafe {
                    libc::close(slave);
                    let mut status: libc::c_int = 0;
                    loop {
                        let r = libc::waitpid(inner, &mut status, 0);
                        if r < 0 {
                            if get_errno() == libc::EINTR {
                                continue;
                            }
                            libc::_exit(126);
                        }
                        break;
                    }
                    if libc::WIFEXITED(status) {
                        libc::_exit(libc::WEXITSTATUS(status));
                    }
                    if libc::WIFSIGNALED(status) {
                        libc::_exit(128 + libc::WTERMSIG(status));
                    }
                    libc::_exit(126);
                }
            }
            if !pivoted
                && (unsafe { libc::chroot(c_mp.as_ptr()) } != 0
                    || unsafe { libc::chdir(c_slash.as_ptr()) } != 0)
            {
                unsafe { libc::_exit(126) };
            }
            apply_oom_score_adjust(CONTAINER_WORKLOAD_OOM_SCORE_ADJUST);
            if apply_capability_lockdown(allow_sudo, last_cap, pid_ns_active, clear_permitted)
                .is_err()
            {
                unsafe { libc::_exit(126) };
            }
            if !drop_privileges(uid, gid) {
                unsafe { libc::_exit(126) };
            }
            unsafe {
                if libc::chdir(c_home.as_ptr()) != 0 {
                    let _ = libc::chdir(c_slash.as_ptr());
                }
            }
            exec_session_in_child(slave, &p_c, &f_c, false);
        }

        unsafe { libc::close(socks[1]) };
        let master_opt = recv_fd(socks[0], 5000);
        unsafe { libc::close(socks[0]) };
        match master_opt {
            Some(master_fd) => Ok(PtySession {
                master_fd,
                pid: outer,
            }),
            None => {
                unsafe { libc::kill(outer, libc::SIGKILL) };
                let _ = reap_child_bounded(outer, 1000);
                Err("container session failed to open pty".to_string())
            }
        }
    }

    pub fn list_live_sessions_detailed(&self) -> Option<Vec<LiveSessionInfo>> {
        if self.config.host_pty_mode {
            return None;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            None
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.container_pid <= 0 {
                return None;
            }
            let mut out = Vec::new();
            let Some(output) = run_container_program_captured(
                self.container_pid,
                &self.config.mount.mount_point,
                self.pivoted,
                self.active_allow_sudo,
                self.pid_ns_active,
                self.config.container_uid,
                self.config.container_gid,
                &self.config.container_home,
                &self.config.container_user,
                &self.config.container_path,
                &self.config.tmux_path,
                &["list-sessions", "-F", "#{session_name} #{session_activity}"],
                800,
                16384,
            ) else {
                return Some(out);
            };
            for line in output.lines() {
                if out.len() >= 64 {
                    break;
                }
                if let Some(entry) = parse_live_session_line(line) {
                    out.push(entry);
                }
            }
            Some(out)
        }
    }

    pub fn kill_session(&self, session: &str) -> Result<(), String> {
        if self.config.host_pty_mode {
            return Ok(());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = session;
            Err("container sessions require Linux".to_string())
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.container_pid <= 0 {
                return Ok(());
            }
            let exact_target = format!("={session}:");
            let _ = run_container_program_captured(
                self.container_pid,
                &self.config.mount.mount_point,
                self.pivoted,
                self.active_allow_sudo,
                self.pid_ns_active,
                self.config.container_uid,
                self.config.container_gid,
                &self.config.container_home,
                &self.config.container_user,
                &self.config.container_path,
                &self.config.tmux_path,
                &["kill-session", "-t", exact_target.as_str()],
                1500,
                4096,
            );
            Ok(())
        }
    }

    pub fn workspace_snapshot_context(&mut self) -> WorkspaceRuntimeContext {
        let running = self.running();
        WorkspaceRuntimeContext {
            config: self.config.clone(),
            running,
            supervisor_pid: self.supervisor_pid,
            container_pid: self.container_pid,
            pivoted: self.pivoted,
            active_allow_sudo: self.active_allow_sudo,
            pid_ns_active: self.pid_ns_active,
            mnt_ns_dev: self.mnt_ns_dev,
            mnt_ns_ino: self.mnt_ns_ino,
        }
    }

    pub fn usb_extra_major(&self) -> u32 {
        #[cfg(feature = "test-hooks")]
        {
            self.config.usb_test_node_major
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            0
        }
    }

    pub fn is_safe_usb_relative_node(&self, spec: &UsbNodeSpec) -> bool {
        if spec.major_number == 0 || spec.major_number > 999 || spec.minor_number > 999 {
            return false;
        }
        let extra = self.usb_extra_major();
        let pinned = matches!(
            spec.major_number,
            USBFS_MAJOR | TTY_ACM_MAJOR | TTY_USB_MAJOR
        );
        if !pinned && (extra == 0 || spec.major_number != extra) {
            return false;
        }
        if spec.kind == UsbKind::Tty {
            return is_valid_tty_name(&spec.tty_name);
        }
        spec.tty_name.is_empty()
            && spec.busnum >= 1
            && spec.busnum <= USB_MAX_BUS_NUMBER
            && spec.devnum >= 1
            && spec.devnum <= USB_MAX_DEVICE_NUMBER
    }

    pub fn create_usb_node(&self, spec: &UsbNodeSpec) -> Result<String, String> {
        if !self.is_safe_usb_relative_node(spec) {
            return Err("usb node does not belong to this device".to_string());
        }
        if self.config.host_pty_mode {
            return Ok("host-pty".to_string());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Err("usb passthrough requires Linux".to_string())
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.container_pid <= 0 {
                return Err("container is not running".to_string());
            }
            create_usb_node_linux(
                self.container_pid,
                self.mnt_ns_dev,
                self.mnt_ns_ino,
                &self.config.mount.mount_point,
                self.pivoted,
                self.config.container_uid,
                self.config.container_gid,
                spec,
            )
        }
    }

    pub fn remove_usb_node(&self, spec: &UsbNodeSpec) -> Result<(), String> {
        if !self.is_safe_usb_relative_node(spec) {
            return Err("usb node does not belong to this device".to_string());
        }
        if self.config.host_pty_mode {
            return Ok(());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Err("usb passthrough requires Linux".to_string())
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.container_pid <= 0 {
                return Ok(());
            }
            remove_usb_node_linux(
                self.container_pid,
                self.mnt_ns_dev,
                self.mnt_ns_ino,
                &self.config.mount.mount_point,
                self.pivoted,
                self.config.container_uid,
                self.config.container_gid,
                spec,
            )
        }
    }

    pub fn hangup_usb_tty(
        &self,
        host_path: &str,
        major_num: u32,
        minor_num: u32,
    ) -> Result<(), String> {
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (host_path, major_num, minor_num);
            Err("usb passthrough requires Linux".to_string())
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            hangup_usb_tty_linux(host_path, major_num, minor_num)
        }
    }

    pub fn usb_node_holders(&self, major_num: u32, minor_num: u32) -> Vec<i32> {
        if self.config.host_pty_mode {
            return Vec::new();
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (major_num, minor_num);
            Vec::new()
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if !self.has_mnt_ns {
                return Vec::new();
            }
            usb_node_holders_linux(
                self.mnt_ns_dev,
                self.mnt_ns_ino,
                self.supervisor_pid,
                self.container_pid,
                major_num,
                minor_num,
            )
        }
    }

    pub fn host_unmount_order(&self) -> Vec<String> {
        unmount_order(&self.entries, Some(MountScope::Host))
    }

    pub fn bridge_socket_name(&self) -> String {
        base_name(&self.config.bridge_socket_host_path)
    }
}

impl Drop for ContainerRuntime {
    fn drop(&mut self) {
        self.stop(URGENT_STOP_GRACE_MS);
    }
}

pub struct ResizeOutcome {
    pub fsck_status: Option<FsckStatus>,
    pub fsck_message: Option<String>,
    pub invalidated_cache: bool,
    pub result: Result<RootfsUsage, String>,
}

fn format_e2fsck_message(res: &ToolRunResult, status: FsckStatus) -> String {
    let short = short_fsck_message(&res.output);
    if !short.is_empty() || status != FsckStatus::Failed {
        return short;
    }
    if res.timed_out {
        "e2fsck timed out".to_string()
    } else if res.signaled {
        format!("e2fsck killed by signal {}", res.term_signal)
    } else if !res.exited {
        "e2fsck did not exit normally".to_string()
    } else {
        format!("exit code {}", res.exit_code)
    }
}

fn extend_image_file_detached(
    image_fd: i32,
    image_path: &str,
    current_bytes: u64,
    target_bytes: u64,
) -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let delta = (target_bytes - current_bytes) as libc::off_t;
        let offset = current_bytes as libc::off_t;
        loop {
            let rc = unsafe { libc::fallocate(image_fd, 0, offset, delta) };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EOPNOTSUPP | libc::ENOSYS) => break,
                _ => {
                    let mib = (target_bytes - current_bytes) / (1024 * 1024);
                    return Err(format!("cannot reserve {mib} MiB for {image_path}: {err}"));
                }
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = current_bytes;

    if unsafe { libc::ftruncate(image_fd, target_bytes as libc::off_t) } != 0 {
        return Err(format!(
            "cannot grow {image_path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub fn resize_rootfs_image_detached(config: &RuntimeConfig, target_bytes: u64) -> ResizeOutcome {
    let mut outcome = ResizeOutcome {
        fsck_status: None,
        fsck_message: None,
        invalidated_cache: false,
        result: Err(String::new()),
    };
    if config.mount.rootfs_kind != RootfsKind::Ext4Image {
        outcome.result = Err(
            "resizing requires a rootfs image, a rootfs directory grows with /data".to_string(),
        );
        return outcome;
    }
    let image_path = config.mount.rootfs_path.clone();
    let cpath = match CString::new(image_path.as_str()) {
        Ok(c) => c,
        Err(_) => {
            outcome.result = Err(format!("cannot open rootfs image {image_path}"));
            return outcome;
        }
    };
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        outcome.result = Err(format!(
            "cannot open rootfs image {image_path}: {}",
            std::io::Error::last_os_error()
        ));
        return outcome;
    }
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        outcome.result = Err(format!("rootfs image {image_path} is busy: {err}"));
        return outcome;
    }
    outcome.result =
        grow_locked_rootfs_image_detached(config, fd, &image_path, target_bytes, &mut outcome);
    unsafe {
        libc::flock(fd, libc::LOCK_UN);
        libc::close(fd);
    }
    outcome
}

fn grow_locked_rootfs_image_detached(
    config: &RuntimeConfig,
    image_fd: i32,
    image_path: &str,
    target_bytes: u64,
    outcome: &mut ResizeOutcome,
) -> Result<RootfsUsage, String> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(image_fd, &mut st) } != 0
        || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
    {
        return Err(format!("rootfs image {image_path} is not a regular file"));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(loop_dev) = linux_loop::find_loop_device_for_image(st.st_dev, st.st_ino) {
        return Err(format!(
            "rootfs image {image_path} is still attached to {loop_dev}"
        ));
    }
    let current_bytes = st.st_size.max(0) as u64;
    if target_bytes <= current_bytes {
        let cur_mib = current_bytes / (1024 * 1024);
        return Err(format!(
            "shrinking rootfs is not supported, {image_path} is already {cur_mib} MiB"
        ));
    }
    let allocated_bytes = current_bytes.min((st.st_blocks.max(0) as u64).saturating_mul(512));
    let required = target_bytes
        .saturating_sub(allocated_bytes)
        .saturating_add(RESIZE_SAFETY_RESERVE_BYTES);
    let parent = parent_directory(image_path);
    let avail = available_bytes_at(&parent);
    if avail < 0 || (avail as u64) < required {
        let avail_mib = avail.max(0) as u64 / (1024 * 1024);
        let req_mib = required / (1024 * 1024);
        return Err(format!(
            "insufficient free space on {parent}: {avail_mib} MiB available, {req_mib} MiB required"
        ));
    }

    let e2fsck_bin = locate_tool(&config.e2fsck_path, "e2fsck");
    let fsck_ok = match e2fsck_bin {
        None => {
            outcome.fsck_status = Some(FsckStatus::Skipped);
            outcome.fsck_message = Some("e2fsck not found".to_string());
            false
        }
        Some(bin) => {
            let cbin = CString::new(bin.as_str()).unwrap();
            let mut fst: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::stat(cbin.as_ptr(), &mut fst) } != 0 {
                outcome.fsck_status = Some(FsckStatus::Skipped);
                outcome.fsck_message = Some("e2fsck not found".to_string());
                false
            } else {
                let run = run_captured_tool(
                    &bin,
                    &["-f", "-p", image_path],
                    "pockd-fsck",
                    config.resize_fsck_timeout_ms,
                    FSCK_OUTPUT_LIMIT,
                )?;
                let st_code = classify_e2fsck_exit(&run);
                let msg = format_e2fsck_message(&run, st_code);
                outcome.fsck_status = Some(st_code);
                outcome.fsck_message = Some(msg);
                matches!(st_code, FsckStatus::Clean | FsckStatus::Repaired)
            }
        }
    };
    if !fsck_ok {
        let diag = outcome
            .fsck_message
            .as_deref()
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| {
                outcome
                    .fsck_status
                    .map(FsckStatus::as_str)
                    .unwrap_or("failed")
            });
        return Err(format!(
            "e2fsck -f -p did not confirm the rootfs image {image_path}: {diag}"
        ));
    }

    let Some(resize_bin) = locate_tool(&config.resize2fs_path, "resize2fs") else {
        return Err(format!(
            "no resize2fs binary found, cannot grow {image_path}"
        ));
    };
    let c_resize = CString::new(resize_bin.as_str()).unwrap();
    let mut rst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(c_resize.as_ptr(), &mut rst) } != 0
        || (rst.st_mode & libc::S_IFMT) != libc::S_IFREG
        || unsafe { libc::access(c_resize.as_ptr(), libc::X_OK) } != 0
    {
        return Err(format!(
            "resize2fs binary {resize_bin} is not an executable regular file"
        ));
    }

    extend_image_file_detached(image_fd, image_path, current_bytes, target_bytes)?;
    outcome.invalidated_cache = true;
    if unsafe { libc::fsync(image_fd) } != 0 {
        return Err(format!(
            "fsync after growing {image_path} failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let run = run_captured_tool(
        &resize_bin,
        &["-f", image_path],
        "pockd-resize",
        config.resize2fs_timeout_ms,
        FSCK_OUTPUT_LIMIT,
    )?;
    if run.timed_out || run.signaled || !run.exited || run.exit_code != 0 {
        let reason = if run.timed_out {
            "timed out".to_string()
        } else if run.signaled {
            "killed by a signal".to_string()
        } else {
            format!("exit code {}", run.exit_code)
        };
        return Err(format!(
            "resize2fs failed: {reason}: {}",
            short_fsck_message(&run.output)
        ));
    }
    if unsafe { libc::fsync(image_fd) } != 0 {
        return Err(format!(
            "fsync after resize2fs on {image_path} failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    fsync_directory(&parent);
    let mut final_st: libc::stat = unsafe { std::mem::zeroed() };
    let image_bytes = if unsafe { libc::fstat(image_fd, &mut final_st) } == 0 {
        final_st.st_size.max(0) as i64
    } else {
        target_bytes.min(i64::MAX as u64) as i64
    };
    let total_bytes = target_bytes.min(i64::MAX as u64) as i64;
    Ok(RootfsUsage {
        total_bytes,
        used_bytes: -1,
        free_bytes: -1,
        image_bytes,
        data_free_bytes: available_bytes_at(&parent),
    })
}

struct PreparedCExec {
    program: CString,
    _args: Vec<CString>,
    _env: Vec<CString>,
    argv_ptrs: Vec<*const libc::c_char>,
    envp_ptrs: Vec<*const libc::c_char>,
}

fn prepare_c_exec(spec: &ExecSpec) -> PreparedCExec {
    let program =
        CString::new(spec.program.as_str()).unwrap_or_else(|_| CString::new("/bin/sh").unwrap());
    let args: Vec<CString> = spec
        .arguments
        .iter()
        .filter_map(|s| CString::new(s.as_str()).ok())
        .collect();
    let env: Vec<CString> = spec
        .environment
        .iter()
        .filter_map(|s| CString::new(s.as_str()).ok())
        .collect();
    let mut argv_ptrs: Vec<*const libc::c_char> = args.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut envp_ptrs: Vec<*const libc::c_char> = env.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());
    PreparedCExec {
        program,
        _args: args,
        _env: env,
        argv_ptrs,
        envp_ptrs,
    }
}

fn open_host_pty(cols: u16, rows: u16) -> Result<(i32, i32), String> {
    let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if master < 0 {
        return Err(format!(
            "openpty failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        if libc::grantpt(master) != 0 || libc::unlockpt(master) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(master);
            return Err(format!("openpty failed: {err}"));
        }
        let name_ptr = libc::ptsname(master);
        if name_ptr.is_null() {
            let err = std::io::Error::last_os_error();
            libc::close(master);
            return Err(format!("openpty failed: {err}"));
        }
        let slave_name = CStr::from_ptr(name_ptr).to_owned();
        let slave = libc::open(slave_name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
        if slave < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(master);
            return Err(format!("openpty failed: {err}"));
        }
        libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let _ = libc::ioctl(master, libc::TIOCSWINSZ as _, &ws);
        Ok((master, slave))
    }
}

fn spawn_host_session(
    cols: u16,
    rows: u16,
    primary: &ExecSpec,
    fallback: &ExecSpec,
) -> Result<PtySession, String> {
    let (master, slave) = open_host_pty(cols, rows)?;
    let p_c = prepare_c_exec(primary);
    let f_c = prepare_c_exec(fallback);
    let child = unsafe { libc::fork() };
    if child < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
        return Err(format!("fork failed: {err}"));
    }
    if child == 0 {
        unsafe { libc::close(master) };
        exec_session_in_child(slave, &p_c, &f_c, true);
    }
    unsafe { libc::close(slave) };
    Ok(PtySession {
        master_fd: master,
        pid: child,
    })
}

fn exec_session_in_child(
    slave_fd: i32,
    primary: &PreparedCExec,
    fallback: &PreparedCExec,
    host_mode: bool,
) -> ! {
    reset_child_signals();
    unsafe {
        if libc::setsid() < 0 && !host_mode {
            libc::_exit(126);
        }
        let _ = libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0);
        libc::dup2(slave_fd, libc::STDIN_FILENO);
        libc::dup2(slave_fd, libc::STDOUT_FILENO);
        libc::dup2(slave_fd, libc::STDERR_FILENO);
        if slave_fd > libc::STDERR_FILENO {
            libc::close(slave_fd);
        }
        close_descriptors_above(libc::STDERR_FILENO, -1, -1);

        if libc::access(primary.program.as_ptr(), libc::X_OK) == 0 {
            libc::execve(
                primary.program.as_ptr(),
                primary.argv_ptrs.as_ptr(),
                primary.envp_ptrs.as_ptr(),
            );
        }
        libc::execve(
            fallback.program.as_ptr(),
            fallback.argv_ptrs.as_ptr(),
            fallback.envp_ptrs.as_ptr(),
        );
        libc::_exit(127);
    }
}

fn open_container_home_only(
    config: &RuntimeConfig,
) -> Result<Option<(i32, bool, libc::dev_t)>, String> {
    if !config.context_home_path.is_empty() {
        if !ensure_directory(&config.context_home_path, 0o755) {
            return Err(format!(
                "cannot create home directory {}",
                config.context_home_path
            ));
        }
        let cpath = CString::new(config.context_home_path.as_str()).unwrap();
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "refusing to follow symlink home directory {}",
                config.context_home_path
            ));
        }
        return Ok(Some((fd, false, 0)));
    }
    if config.host_pty_mode {
        return Ok(None);
    }
    let (root_fd, root_dev) = open_rootfs_root(&config.mount.mount_point)?;
    let set_owner = unsafe { libc::geteuid() } == 0;
    let home_res = open_subtree_no_follow(
        root_fd,
        &config.container_home,
        true,
        set_owner,
        config.container_uid,
        config.container_gid,
        true,
        root_dev,
    );
    unsafe { libc::close(root_fd) };
    match home_res {
        Ok(Some(fd)) => Ok(Some((fd, true, root_dev))),
        _ => Err(format!(
            "refusing to traverse container home directory {}",
            config.container_home
        )),
    }
}

pub fn build_container_session_env_for_config(
    config: &RuntimeConfig,
    session: &str,
) -> Vec<String> {
    let mut env = vec![
        "TERM=xterm-256color".to_string(),
        "COLORTERM=truecolor".to_string(),
        format!("POCKD_SESSION={session}"),
        format!("POCKD_DISTRO={}", config.distro),
        "LANG=C.UTF-8".to_string(),
        "LC_ALL=C.UTF-8".to_string(),
        format!("POCKD_BRIDGE_SOCK={}", config.bridge_socket_guest_path),
        format!(
            "XDG_RUNTIME_DIR={}",
            xdg_runtime_guest_path(config.container_uid)
        ),
        "BROWSER=/usr/local/bin/xdg-open".to_string(),
        "DISPLAY=:0".to_string(),
        "NODE_OPTIONS=--dns-result-order=ipv4first".to_string(),
        format!("npm_config_prefix={}/.local", config.container_home),
        format!("npm_config_cache={}/.cache/npm", config.container_home),
        format!("HOME={}", config.container_home),
        format!("USER={}", config.container_user),
        format!("LOGNAME={}", config.container_user),
        format!("SHELL={}", config.login_shell),
        format!(
            "PATH={}/.local/bin:{}",
            config.container_home, config.container_path
        ),
    ];
    let tz = read_system_timezone();
    if !tz.is_empty() {
        env.push(format!("TZ={tz}"));
    }
    env
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn write_restore_preview_file_for_config(
    config: &RuntimeConfig,
    session: &str,
    scrollback: &[String],
) -> Option<String> {
    let bytes = pockd_protocol::workspace::format_restore_preview_bytes(scrollback);
    if bytes.is_empty() || !is_valid_session_name(session) {
        return None;
    }
    let Ok(Some((home_fd, enforce_dev, expected_dev))) = open_container_home_only(config) else {
        return None;
    };
    let set_owner = unsafe { libc::geteuid() } == 0;
    let dir_res = open_subtree_no_follow(
        home_fd,
        ".cache/pockd/restore",
        true,
        set_owner,
        config.container_uid,
        config.container_gid,
        enforce_dev,
        expected_dev,
    );
    unsafe { libc::close(home_fd) };
    let Ok(Some(parent_fd)) = dir_res else {
        return None;
    };
    if unsafe { libc::fchmod(parent_fd, 0o700) } != 0 {
        unsafe { libc::close(parent_fd) };
        return None;
    }
    let file_name = format!("{session}.txt");
    let write_ok = write_file_atomic_in_dir(
        parent_fd,
        &file_name,
        &bytes,
        0o600,
        set_owner,
        config.container_uid,
        config.container_gid,
        false,
    )
    .is_ok();
    unsafe { libc::close(parent_fd) };
    if !write_ok {
        return None;
    }
    Some(join_path(
        &join_path(&config.container_home, ".cache/pockd/restore"),
        &file_name,
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn unlink_restore_preview_file_for_config(config: &RuntimeConfig, session: &str) {
    if !is_valid_session_name(session) {
        return;
    }
    let Ok(Some((home_fd, enforce_dev, expected_dev))) = open_container_home_only(config) else {
        return;
    };
    let dir_res = open_subtree_no_follow(
        home_fd,
        ".cache/pockd/restore",
        false,
        false,
        0,
        0,
        enforce_dev,
        expected_dev,
    );
    unsafe { libc::close(home_fd) };
    let Ok(Some(parent_fd)) = dir_res else {
        return;
    };
    if let Ok(cname) = CString::new(format!("{session}.txt")) {
        unsafe {
            libc::unlinkat(parent_fd, cname.as_ptr(), 0);
        }
    }
    unsafe { libc::close(parent_fd) };
}

pub fn capture_workspace_snapshot_detached(
    ctx: &WorkspaceRuntimeContext,
    active_tab: &str,
    tab_order: &[String],
    known_sessions: &[String],
    stop_requested: &AtomicBool,
) -> Option<WorkspaceSnapshot> {
    if stop_requested.load(Ordering::Relaxed) {
        return None;
    }
    if ctx.config.host_pty_mode {
        let fallback_cwd = if !ctx.config.context_home_path.is_empty()
            && is_safe_cwd(&ctx.config.context_home_path)
        {
            ctx.config.context_home_path.clone()
        } else if is_safe_cwd(&ctx.config.container_home) {
            ctx.config.container_home.clone()
        } else {
            "/".to_string()
        };
        let source_names: Vec<String> = if !known_sessions.is_empty() {
            known_sessions.to_vec()
        } else if !tab_order.is_empty() {
            tab_order.to_vec()
        } else {
            vec!["main".to_string()]
        };
        let raw_tabs: Vec<WorkspaceTab> = source_names
            .into_iter()
            .filter(|name| is_valid_session_name(name))
            .map(|session| WorkspaceTab {
                session,
                cwd: fallback_cwd.clone(),
                agent: String::new(),
                agent_session_id: String::new(),
                scrollback: Vec::new(),
                color: String::new(),
            })
            .collect();
        let mut tabs = order_tabs(raw_tabs, tab_order);
        if tabs.is_empty() {
            return None;
        }
        enforce_scrollback_budget(&mut tabs);
        let resolved_active =
            if !active_tab.is_empty() && tabs.iter().any(|t| t.session == active_tab) {
                active_tab.to_string()
            } else {
                tabs[0].session.clone()
            };
        let mut snap = WorkspaceSnapshot {
            schema: WORKSPACE_SNAPSHOT_SCHEMA,
            saved_at: epoch_seconds_now(),
            active_tab: resolved_active,
            tabs,
        };
        fit_snapshot_to_wire_limit(&mut snap);
        return Some(snap);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (active_tab, tab_order, known_sessions);
        None
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = known_sessions;
        if !ctx.running || ctx.container_pid <= 0 {
            return None;
        }
        let output = run_container_program_captured(
            ctx.container_pid,
            &ctx.config.mount.mount_point,
            ctx.pivoted,
            ctx.active_allow_sudo,
            ctx.pid_ns_active,
            ctx.config.container_uid,
            ctx.config.container_gid,
            &ctx.config.container_home,
            &ctx.config.container_user,
            &ctx.config.container_path,
            &ctx.config.tmux_path,
            &[
                "list-panes",
                "-a",
                "-F",
                "#{session_name}\t#{pane_current_path}\t#{pane_current_command}\t#{pane_pid}\t#{window_active}\t#{pane_active}\t#{pane_id}",
            ],
            1500,
            32768,
        )?;
        let panes = crate::workspace_ops::prioritize_panes(
            crate::workspace_ops::parse_tmux_panes_output(&output, &ctx.config.container_home),
            tab_order,
        );
        if panes.is_empty() {
            return None;
        }
        let proc_meta = crate::workspace_ops::snapshot_container_proc_meta(
            ctx.mnt_ns_dev,
            ctx.mnt_ns_ino,
            ctx.supervisor_pid,
            ctx.container_pid,
            ctx.pid_ns_active,
        );
        let mut raw_tabs = Vec::with_capacity(panes.len().min(MAX_WORKSPACE_TABS));
        for pane in panes.into_iter().take(MAX_WORKSPACE_TABS) {
            if stop_requested.load(Ordering::Relaxed) {
                return None;
            }
            let (agent, agent_session_id) = crate::workspace_ops::detect_pane_agent_linux(
                &proc_meta,
                pane.pid,
                &pane.command,
                &ctx.config.mount.mount_point,
                &ctx.config.container_home,
                &pane.cwd,
            );
            let target = if !pane.pane_id.is_empty() {
                pane.pane_id.clone()
            } else {
                format!("={}:", pane.session)
            };
            let scrollback = run_container_program_captured(
                ctx.container_pid,
                &ctx.config.mount.mount_point,
                ctx.pivoted,
                ctx.active_allow_sudo,
                ctx.pid_ns_active,
                ctx.config.container_uid,
                ctx.config.container_gid,
                &ctx.config.container_home,
                &ctx.config.container_user,
                &ctx.config.container_path,
                &ctx.config.tmux_path,
                &[
                    "capture-pane",
                    "-p",
                    "-e",
                    "-t",
                    target.as_str(),
                    "-S",
                    "-200",
                ],
                800,
                32768,
            )
            .map(|raw| pockd_protocol::workspace::sanitize_scrollback(&raw))
            .unwrap_or_default();
            raw_tabs.push(WorkspaceTab {
                session: pane.session,
                cwd: pane.cwd,
                agent,
                agent_session_id,
                scrollback,
                color: String::new(),
            });
        }
        let mut tabs = order_tabs(raw_tabs, tab_order);
        if tabs.is_empty() {
            return None;
        }
        enforce_scrollback_budget(&mut tabs);
        let resolved_active =
            if !active_tab.is_empty() && tabs.iter().any(|t| t.session == active_tab) {
                active_tab.to_string()
            } else {
                tabs[0].session.clone()
            };
        let mut snap = WorkspaceSnapshot {
            schema: WORKSPACE_SNAPSHOT_SCHEMA,
            saved_at: epoch_seconds_now(),
            active_tab: resolved_active,
            tabs,
        };
        fit_snapshot_to_wire_limit(&mut snap);
        Some(snap)
    }
}

pub fn restore_workspace_tabs_detached(
    ctx: &WorkspaceRuntimeContext,
    snapshot: &WorkspaceSnapshot,
    include_scrollback: bool,
) -> Result<Vec<WorkspaceTab>, String> {
    let mut restored = Vec::with_capacity(snapshot.tabs.len().min(MAX_WORKSPACE_TABS));
    if ctx.config.host_pty_mode {
        for tab in snapshot.tabs.iter().take(MAX_WORKSPACE_TABS) {
            if !is_valid_session_name(&tab.session) {
                continue;
            }
            let effective_cwd = if is_safe_cwd(&tab.cwd) {
                tab.cwd.clone()
            } else {
                ctx.config.container_home.clone()
            };
            restored.push(WorkspaceTab {
                session: tab.session.clone(),
                cwd: effective_cwd,
                agent: tab.agent.clone(),
                agent_session_id: tab.agent_session_id.clone(),
                scrollback: if include_scrollback {
                    tab.scrollback.clone()
                } else {
                    Vec::new()
                },
                color: tab.color.clone(),
            });
        }
        return Ok(restored);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Err("container sessions require Linux".to_string())
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if !ctx.running || ctx.container_pid <= 0 {
            return Err("container is not running".to_string());
        }
        let fallback_home = if is_safe_cwd(&ctx.config.container_home) {
            ctx.config.container_home.clone()
        } else {
            "/".to_string()
        };
        for tab in snapshot.tabs.iter().take(MAX_WORKSPACE_TABS) {
            if !is_valid_session_name(&tab.session) {
                continue;
            }
            let exact_target = format!("={}:", tab.session);
            let pane_target = exact_target.clone();
            let already_exists = run_container_program_captured(
                ctx.container_pid,
                &ctx.config.mount.mount_point,
                ctx.pivoted,
                ctx.active_allow_sudo,
                ctx.pid_ns_active,
                ctx.config.container_uid,
                ctx.config.container_gid,
                &ctx.config.container_home,
                &ctx.config.container_user,
                &ctx.config.container_path,
                &ctx.config.tmux_path,
                &["has-session", "-t", exact_target.as_str()],
                800,
                256,
            )
            .is_some();

            let mut effective_cwd = if is_safe_cwd(&tab.cwd) {
                tab.cwd.clone()
            } else {
                fallback_home.clone()
            };

            if !already_exists {
                let session_env = build_container_session_env_for_config(&ctx.config, &tab.session);
                let session_env_flag = format!("POCKD_SESSION={}", tab.session);
                let preview_path = if include_scrollback && !tab.scrollback.is_empty() {
                    write_restore_preview_file_for_config(
                        &ctx.config,
                        &tab.session,
                        &tab.scrollback,
                    )
                } else {
                    None
                };
                let build_args = |cwd_str: &str| -> Vec<String> {
                    let mut args = vec![
                        "-u".to_string(),
                        "-f".to_string(),
                        ctx.config.tmux_config_path.clone(),
                        "new-session".to_string(),
                        "-d".to_string(),
                        "-s".to_string(),
                        tab.session.clone(),
                        "-e".to_string(),
                        session_env_flag.clone(),
                        "-c".to_string(),
                        cwd_str.to_string(),
                    ];
                    if let Some(ref ppath) = preview_path {
                        args.push("--".to_string());
                        args.push("/bin/sh".to_string());
                        args.push("-c".to_string());
                        args.push(
                            "cat -- \"$1\" 2>/dev/null; rm -f -- \"$1\"; exec \"$2\" -l"
                                .to_string(),
                        );
                        args.push("_".to_string());
                        args.push(ppath.clone());
                        args.push(ctx.config.login_shell.clone());
                    }
                    args
                };
                let primary_owned = build_args(effective_cwd.as_str());
                let primary_args: Vec<&str> = primary_owned.iter().map(String::as_str).collect();
                let created_in_cwd = run_container_program_captured_with_env(
                    ctx.container_pid,
                    &ctx.config.mount.mount_point,
                    ctx.pivoted,
                    ctx.active_allow_sudo,
                    ctx.pid_ns_active,
                    ctx.config.container_uid,
                    ctx.config.container_gid,
                    &ctx.config.container_home,
                    &ctx.config.container_user,
                    &ctx.config.container_path,
                    &ctx.config.tmux_path,
                    &primary_args,
                    &session_env,
                    1500,
                    1024,
                )
                .is_some();
                if !created_in_cwd && effective_cwd != fallback_home {
                    let fallback_owned = build_args(fallback_home.as_str());
                    let fallback_args: Vec<&str> =
                        fallback_owned.iter().map(String::as_str).collect();
                    let created_in_home = run_container_program_captured_with_env(
                        ctx.container_pid,
                        &ctx.config.mount.mount_point,
                        ctx.pivoted,
                        ctx.active_allow_sudo,
                        ctx.pid_ns_active,
                        ctx.config.container_uid,
                        ctx.config.container_gid,
                        &ctx.config.container_home,
                        &ctx.config.container_user,
                        &ctx.config.container_path,
                        &ctx.config.tmux_path,
                        &fallback_args,
                        &session_env,
                        1500,
                        1024,
                    )
                    .is_some();
                    if !created_in_home {
                        if preview_path.is_some() {
                            unlink_restore_preview_file_for_config(&ctx.config, &tab.session);
                        }
                        continue;
                    }
                    effective_cwd = fallback_home.clone();
                } else if !created_in_cwd {
                    if preview_path.is_some() {
                        unlink_restore_preview_file_for_config(&ctx.config, &tab.session);
                    }
                    continue;
                }
            }

            if let Some(actual_cwd_raw) = run_container_program_captured(
                ctx.container_pid,
                &ctx.config.mount.mount_point,
                ctx.pivoted,
                ctx.active_allow_sudo,
                ctx.pid_ns_active,
                ctx.config.container_uid,
                ctx.config.container_gid,
                &ctx.config.container_home,
                &ctx.config.container_user,
                &ctx.config.container_path,
                &ctx.config.tmux_path,
                &[
                    "display-message",
                    "-p",
                    "-t",
                    pane_target.as_str(),
                    "#{pane_current_path}",
                ],
                600,
                1024,
            ) {
                let trimmed = actual_cwd_raw.trim();
                if is_safe_cwd(trimmed) {
                    effective_cwd = trimmed.to_string();
                }
            }

            restored.push(WorkspaceTab {
                session: tab.session.clone(),
                cwd: effective_cwd,
                agent: tab.agent.clone(),
                agent_session_id: tab.agent_session_id.clone(),
                scrollback: if include_scrollback {
                    tab.scrollback.clone()
                } else {
                    Vec::new()
                },
                color: tab.color.clone(),
            });
        }
        Ok(restored)
    }
}

pub fn rename_session_detached(
    ctx: &WorkspaceRuntimeContext,
    old_name: &str,
    new_name: &str,
) -> Result<(), String> {
    if ctx.config.host_pty_mode {
        return Ok(());
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (old_name, new_name);
        Err("container sessions require Linux".to_string())
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if !ctx.running || ctx.container_pid <= 0 {
            return Err("container is not running".to_string());
        }
        let Some(listing) = run_container_program_captured(
            ctx.container_pid,
            &ctx.config.mount.mount_point,
            ctx.pivoted,
            ctx.active_allow_sudo,
            ctx.pid_ns_active,
            ctx.config.container_uid,
            ctx.config.container_gid,
            &ctx.config.container_home,
            &ctx.config.container_user,
            &ctx.config.container_path,
            &ctx.config.tmux_path,
            &["list-sessions", "-F", "#{session_name}"],
            1500,
            16384,
        ) else {
            return Err("cannot query tmux sessions".to_string());
        };
        let mut old_exists = false;
        for line in listing.lines() {
            let trimmed = line.trim();
            if trimmed == new_name {
                return Err("session already exists".to_string());
            }
            if trimmed == old_name {
                old_exists = true;
            }
        }
        if !old_exists {
            return Ok(());
        }
        let old_target = format!("={old_name}:");
        if run_container_program_captured(
            ctx.container_pid,
            &ctx.config.mount.mount_point,
            ctx.pivoted,
            ctx.active_allow_sudo,
            ctx.pid_ns_active,
            ctx.config.container_uid,
            ctx.config.container_gid,
            &ctx.config.container_home,
            &ctx.config.container_user,
            &ctx.config.container_path,
            &ctx.config.tmux_path,
            &["rename-session", "-t", old_target.as_str(), "--", new_name],
            1500,
            1024,
        )
        .is_none()
        {
            return Err("cannot rename tmux session".to_string());
        }
        Ok(())
    }
}
