// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use pockd_crypto::ed25519::{is_acceptable_public_key, verify as ed25519_verify};
use pockd_crypto::self_update::{
    compare_semver, create_staged_file, decode_pubkey_hex, expected_arch,
    has_expected_executable_header, install_staged_binary, minimum_binary_bytes, parse_manifest,
    probe_staged_binary, prune_stale_stage_files, resolve_self_exe_path, restore_previous_binary,
    supported as self_update_supported, DAEMON_VERSION, MAX_UPDATE_BINARY_BYTES,
    MAX_UPDATE_SIGNATURE_BYTES, MIN_UPDATE_SIGNATURE_BYTES, PINNED_RELEASE_UPDATE_PUBKEY_BYTES,
    UPDATE_HEADER_PROBE_BYTES, UPDATE_MANIFEST_READ_TIMEOUT_MS, UPDATE_STREAM_TIMEOUT_MS,
};
use pockd_crypto::token_auth::{
    build_proof, is_valid_hex_token, load_from_file, normalize as normalize_token, random_hex,
    verify as verify_bearer_token, verify_hmac_proof, CLIENT_PROOF_LABEL, SERVER_PROOF_LABEL,
};
use pockd_protocol::bridge::{
    parse_kit_probe_reply, parse_request, parse_sync_context, BridgeCommandKind, TokenBucket,
};
use pockd_protocol::dns::is_valid_ip;
use pockd_protocol::handoff::parse_write as parse_handoff_write;
use pockd_protocol::json::{json_bool, json_number, json_quote};
use pockd_protocol::log_sink::LogSink;
use pockd_protocol::mount_plan::parent_directory;
use pockd_protocol::phone::PhonePolicyEngine;
use pockd_protocol::proc_util::{
    clear_signal_stop_fd, get_errno, set_errno, set_signal_stop_fd, signal_stop_fd,
};
use pockd_protocol::protocol::{
    decode_frame, encode_data_frame, encode_error_frame, encode_exit_frame, encode_heartbeat_frame,
    epoch_seconds_now, is_valid_session_name, monotonic_ms_now, parse_attach_argument,
    parse_bounded_unsigned, parse_control_command, parse_resize_payload, sanitize_message,
    split_whitespace, Frame, FrameDecodeStatus, FrameType, LineReader, MAX_CONTROL_LINE,
    MAX_FRAME_PAYLOAD,
};
use pockd_protocol::telemetry::{serialize_container_stats, serialize_listening_ports};
use pockd_protocol::usb_policy::policy_name;
use pockd_protocol::workspace::{
    fit_snapshot_to_wire_limit, parse_restore_options, parse_snapshot_action,
    serialize_restore_reply, serialize_snapshot, snapshots_semantically_equal, WorkspaceSnapshot,
    WorkspaceSnapshotAction, WORKSPACE_PERIODIC_INTERVAL_MS,
};
use pockd_runtime::fs_ops::{ensure_directory, reap_child_bounded, write_file_atomic};
use pockd_runtime::runtime::{
    capture_workspace_snapshot_detached, rename_session_detached, resize_rootfs_image_detached,
    restore_workspace_tabs_detached, set_window_size, ContainerRuntime, LiveSessionInfo,
    STOP_GRACE_MS, URGENT_STOP_GRACE_MS,
};
use pockd_runtime::telemetry_ops::{
    collect_container_stats, collect_listening_ports, CpuSampleState,
};
use pockd_runtime::usb::{UsbGrantTable, UsbSysfs, UsbUeventMonitor};
use pockd_runtime::workspace_ops::{
    clear_workspace_snapshot, load_workspace_snapshot, save_workspace_snapshot,
};
use sha2::{Digest, Sha256};

use crate::cli::{reconcile_sudo_argument, ServerConfig};
use crate::event_bus::EventBus;
use crate::io_util::{
    accept_cloexec, check_peer_uid, inherited_android_socket, read_exact_with_timeout,
    read_line_with_timeout, reject_and_drain, send_nonblocking_notice, set_close_on_exec,
    set_nonblocking, set_send_timeout, set_tcp_nodelay, write_all_socket, ExactReadResult,
    LineReadResult,
};
use crate::phone_audit::PhoneAuditLog;
use crate::phone_server::PendingPhoneRpcState;

pub const MAX_CLIENTS: usize = 32;
pub const MAX_UNAUTH_CLIENTS: usize = 8;
pub const MAX_BRIDGE_CLIENTS: usize = 16;
pub const MAX_PENDING_ASKS: usize = 16;
pub const AUTH_TIMEOUT_MS: i64 = 5000;
pub const CLIENT_WRITE_TIMEOUT_MS: i64 = 5000;
pub const BRIDGE_IDLE_TIMEOUT_MS: i64 = 30000;
pub const SUBSCRIBER_HEARTBEAT_SEC: i64 = 15;
pub const ATTACH_HEARTBEAT_SEC: i64 = 20;
pub const KIT_PROBE_CACHE_MS: i64 = 1500;
pub const STATS_CACHE_MS: i64 = 1000;
pub const SESSIONS_CACHE_MS: i64 = 2000;
pub const PTY_CHUNK_SIZE: usize = 32768;
pub const PTY_WRITE_QUEUE_LIMIT: usize = 2 * 1024 * 1024;
pub const FOCUS_APP_MIN_INTERVAL_MS: i64 = 3000;
pub const UPDATE_REJECT_DRAIN_MS: i64 = 250;
pub const UPDATE_REJECT_DRAIN_BYTES: usize = 262144;
pub const HANDOFF_BODY_READ_TIMEOUT_MS: i64 = 20000;
pub const MAX_ROOTFS_TARGET_MB: u64 = 131072;

extern "C" fn on_termination_signal(_sig: libc::c_int) {
    let saved_errno = get_errno();
    let fd = signal_stop_fd();
    if fd >= 0 {
        let b = [b's'; 1];
        unsafe {
            libc::write(fd, b.as_ptr() as *const libc::c_void, 1);
        }
    }
    set_errno(saved_errno);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonPhase {
    Stopped,
    Starting,
    Running,
    Stopping,
    HostPty,
}

impl DaemonPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::HostPty => "host-pty",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub name: String,
    pub clients: usize,
    pub cols: u16,
    pub rows: u16,
    pub activity_epoch: i64,
}

#[derive(Debug, Default)]
pub struct PendingAskState {
    pub answered: bool,
    pub cancelled: bool,
    pub reply: String,
}

pub struct RateLimiters {
    pub open_url: TokenBucket,
    pub notify: TokenBucket,
    pub kit_progress: TokenBucket,
    pub ask: TokenBucket,
    pub keep_awake: TokenBucket,
    pub show_qr: TokenBucket,
    pub handoff_write: TokenBucket,
    pub phone_stage_write: TokenBucket,
    pub phone_poll: TokenBucket,
}

impl Default for RateLimiters {
    fn default() -> Self {
        Self {
            open_url: TokenBucket::new(3.0, 0.5),
            notify: TokenBucket::new(5.0, 2.0),
            kit_progress: TokenBucket::new(8.0, 4.0),
            ask: TokenBucket::new(3.0, 0.5),
            keep_awake: TokenBucket::new(3.0, 1.0),
            show_qr: TokenBucket::new(2.0, 0.2),
            handoff_write: TokenBucket::new(4.0, 0.5),
            phone_stage_write: TokenBucket::new(6.0, 1.0),
            phone_poll: TokenBucket::new(20.0, 5.0),
        }
    }
}

#[derive(Default)]
struct KitProbeCache {
    in_flight: bool,
    cached_json: String,
    cached_at_ms: i64,
}

#[derive(Default)]
struct ContainerStatsCache {
    cached_json: String,
    cached_at_ms: i64,
    cpu_state: CpuSampleState,
    generation: u64,
}

#[derive(Default)]
struct WorkspaceRuntimeState {
    last_snapshot: Option<WorkspaceSnapshot>,
    preferred_order: Vec<String>,
    preferred_active: String,
    tab_colors: BTreeMap<String, String>,
    last_periodic_capture_ms: i64,
    last_persisted_ms: i64,
    periodic_in_flight: bool,
    generation: u64,
}

struct Listeners {
    tcp_fd: i32,
    unix_fd: i32,
    bridge_fd: i32,
    unix_bound: bool,
    bridge_bound: bool,
    unix_inherited: bool,
    bridge_inherited: bool,
    port_file_written: bool,
    bound_tcp_port: u16,
    stop_read_fd: i32,
    stop_write_fd: i32,
    lock_fd: i32,
}

impl Default for Listeners {
    fn default() -> Self {
        Self {
            tcp_fd: -1,
            unix_fd: -1,
            bridge_fd: -1,
            unix_bound: false,
            bridge_bound: false,
            unix_inherited: false,
            bridge_inherited: false,
            port_file_written: false,
            bound_tcp_port: 0,
            stop_read_fd: -1,
            stop_write_fd: -1,
            lock_fd: -1,
        }
    }
}

pub struct MutationGuard<'a> {
    daemon: &'a DaemonInner,
}

impl Drop for MutationGuard<'_> {
    fn drop(&mut self) {
        self.daemon.mutation_busy.store(false, Ordering::SeqCst);
    }
}

pub struct DaemonInner {
    pub config: ServerConfig,
    pub token: String,
    pub update_public_key: [u8; 32],
    pub self_exe_path: String,
    pub boot_nonce: String,
    pub runtime: Mutex<ContainerRuntime>,
    pub phase: Mutex<DaemonPhase>,
    pub keep_awake: AtomicBool,
    pub stop_requested: AtomicBool,
    pub shutdown_done: AtomicBool,
    pub mutation_busy: AtomicBool,
    pub event_bus: EventBus,
    pub sessions: Mutex<BTreeMap<String, SessionInfo>>,
    next_attach_id: AtomicU64,
    active_attaches: Mutex<BTreeMap<u64, Arc<Mutex<String>>>>,
    pub last_sessions_poll_ms: AtomicU64,
    pub rate_limiters: Mutex<RateLimiters>,
    pub pending_asks: Mutex<BTreeMap<String, PendingAskState>>,
    pub pending_asks_cv: Condvar,
    pub next_ask_id: AtomicU64,
    pub phone_policy: Mutex<PhonePolicyEngine>,
    pub phone_audit: Mutex<PhoneAuditLog>,
    pub pinned_attestation_pubkey: Mutex<Option<Vec<u8>>>,
    pub pending_phone_rpcs: Mutex<BTreeMap<String, PendingPhoneRpcState>>,
    pub pending_phone_rpcs_cv: Condvar,
    pub next_phone_rpc_id: AtomicU64,
    pub phone_rpc_bridge_fds: Mutex<BTreeMap<u64, i32>>,
    pub last_focus_ms: Mutex<i64>,
    pub focus_helper_active: Arc<AtomicBool>,
    pub focus_helper_thread: Mutex<Option<JoinHandle<()>>>,
    kit_probe_cache: Mutex<KitProbeCache>,
    kit_probe_cv: Condvar,
    stats_cache: Mutex<ContainerStatsCache>,
    pub usb_supported: bool,
    pub usb_sysfs: UsbSysfs,
    pub usb_grants: UsbGrantTable,
    pub usb_mutex: Mutex<()>,
    pub usb_monitor: Mutex<UsbUeventMonitor>,
    listeners: Mutex<Listeners>,
    next_client_id: AtomicU64,
    unauth_clients: Mutex<BTreeMap<u64, i32>>,
    clients: Mutex<BTreeMap<u64, i32>>,
    bridge_clients: Mutex<BTreeMap<u64, i32>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    log_sink: Mutex<LogSink>,
    reexec_state: Mutex<(String, i32)>,
    workspace_state: Mutex<WorkspaceRuntimeState>,
    workspace_io_mutex: Mutex<()>,
}

pub struct Daemon {
    inner: Arc<DaemonInner>,
}

impl Daemon {
    pub fn initialize(config: ServerConfig, log_sink: LogSink) -> Result<Self, String> {
        let _ = std::hint::black_box(PINNED_RELEASE_UPDATE_PUBKEY_BYTES);
        if config.token_file_path.is_empty() {
            return Err("token file path is required".to_string());
        }
        let pubkey = decode_pubkey_hex(&config.update_public_key_hex)
            .filter(is_acceptable_public_key)
            .ok_or_else(|| "the daemon update public key is not a valid Ed25519 key".to_string())?;
        let self_exe_path = resolve_self_exe_path().unwrap_or_default();

        let mut listeners = Listeners::default();
        if !config.lock_file_path.is_empty() {
            listeners.lock_fd = acquire_singleton_lock(&config.lock_file_path)?;
        }
        if !config.state_dir.is_empty() {
            prune_stale_stage_files(&config.state_dir);
        }

        let loaded = match load_from_file(&config.token_file_path, config.strict_token_mode) {
            Ok(v) => v,
            Err(err) => {
                release_lock_fd(&mut listeners.lock_fd);
                return Err(err);
            }
        };
        if let Some(warn) = loaded.warning {
            eprintln!("pockd: warning {warn}");
        }

        let mut pipe_fds = [-1i32; 2];
        if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
            release_lock_fd(&mut listeners.lock_fd);
            return Err(format!("pipe failed: {}", std::io::Error::last_os_error()));
        }
        for fd in pipe_fds {
            set_close_on_exec(fd);
            set_nonblocking(fd, true);
        }
        listeners.stop_read_fd = pipe_fds[0];
        listeners.stop_write_fd = pipe_fds[1];
        set_signal_stop_fd(pipe_fds[1]);

        let boot_nonce = random_hex(8).unwrap_or_else(|_| format!("{:016x}", monotonic_ms_now()));

        #[cfg(feature = "test-hooks")]
        let test_node_path = config.runtime.usb_test_node_path.clone();
        #[cfg(not(feature = "test-hooks"))]
        let test_node_path = String::new();

        let usb_sysfs = UsbSysfs::new(
            config.runtime.usb_sysfs_root.clone(),
            config.runtime.usb_dev_root.clone(),
            config.runtime.usb_enforce_sysfs_magic,
            test_node_path,
        );
        let usb_supported = config.runtime.usb_enabled && usb_sysfs.supported();
        let initial_phase = if config.runtime.host_pty_mode {
            DaemonPhase::HostPty
        } else {
            DaemonPhase::Stopped
        };
        let initial_workspace = load_workspace_snapshot(&config.state_dir).ok().flatten();
        let workspace_state = WorkspaceRuntimeState {
            preferred_order: initial_workspace
                .as_ref()
                .map(|s| s.tabs.iter().map(|t| t.session.clone()).collect())
                .unwrap_or_default(),
            preferred_active: initial_workspace
                .as_ref()
                .map(|s| s.active_tab.clone())
                .unwrap_or_default(),
            tab_colors: initial_workspace
                .as_ref()
                .map(|s| {
                    s.tabs
                        .iter()
                        .filter(|t| !t.color.is_empty())
                        .map(|t| (t.session.clone(), t.color.clone()))
                        .collect()
                })
                .unwrap_or_default(),
            last_snapshot: initial_workspace,
            last_periodic_capture_ms: monotonic_ms_now(),
            last_persisted_ms: 0,
            periodic_in_flight: false,
            generation: 0,
        };
        let phone_audit = PhoneAuditLog::open(&config.state_dir);
        let pinned_attestation_pubkey =
            crate::phone_server::load_pinned_attestation_pubkey(&config.state_dir);
        let runtime = ContainerRuntime::new(config.runtime.clone());

        let inner = Arc::new(DaemonInner {
            config,
            token: loaded.token,
            update_public_key: pubkey,
            self_exe_path,
            boot_nonce,
            runtime: Mutex::new(runtime),
            phase: Mutex::new(initial_phase),
            keep_awake: AtomicBool::new(false),
            stop_requested: AtomicBool::new(false),
            shutdown_done: AtomicBool::new(false),
            mutation_busy: AtomicBool::new(false),
            event_bus: EventBus::new(),
            sessions: Mutex::new(BTreeMap::new()),
            next_attach_id: AtomicU64::new(1),
            active_attaches: Mutex::new(BTreeMap::new()),
            last_sessions_poll_ms: AtomicU64::new(0),
            rate_limiters: Mutex::new(RateLimiters::default()),
            pending_asks: Mutex::new(BTreeMap::new()),
            pending_asks_cv: Condvar::new(),
            next_ask_id: AtomicU64::new(1),
            phone_policy: Mutex::new(PhonePolicyEngine::new()),
            phone_audit: Mutex::new(phone_audit),
            pinned_attestation_pubkey: Mutex::new(pinned_attestation_pubkey),
            pending_phone_rpcs: Mutex::new(BTreeMap::new()),
            pending_phone_rpcs_cv: Condvar::new(),
            next_phone_rpc_id: AtomicU64::new(1),
            phone_rpc_bridge_fds: Mutex::new(BTreeMap::new()),
            last_focus_ms: Mutex::new(0),
            focus_helper_active: Arc::new(AtomicBool::new(false)),
            focus_helper_thread: Mutex::new(None),
            kit_probe_cache: Mutex::new(KitProbeCache::default()),
            kit_probe_cv: Condvar::new(),
            stats_cache: Mutex::new(ContainerStatsCache::default()),
            usb_supported,
            usb_sysfs,
            usb_grants: UsbGrantTable::default(),
            usb_mutex: Mutex::new(()),
            usb_monitor: Mutex::new(UsbUeventMonitor::new()),
            listeners: Mutex::new(listeners),
            next_client_id: AtomicU64::new(1),
            unauth_clients: Mutex::new(BTreeMap::new()),
            clients: Mutex::new(BTreeMap::new()),
            bridge_clients: Mutex::new(BTreeMap::new()),
            workers: Mutex::new(Vec::new()),
            log_sink: Mutex::new(log_sink),
            reexec_state: Mutex::new((String::new(), -1)),
            workspace_state: Mutex::new(workspace_state),
            workspace_io_mutex: Mutex::new(()),
        });

        let init_res = (|| -> Result<(), String> {
            inner.bind_bridge()?;
            if inner.config.auto_start {
                inner.start_container()?;
            }
            if inner.config.enable_tcp {
                inner.bind_tcp()?;
            }
            if inner.config.enable_unix {
                inner.bind_unix()?;
            }
            if !inner.config.port_file_path.is_empty() && inner.config.enable_tcp {
                let port = inner.listeners.lock().unwrap().bound_tcp_port;
                let parent = parent_directory(&inner.config.port_file_path);
                let _ = ensure_directory(&parent, 0o755);
                write_file_atomic(
                    &inner.config.port_file_path,
                    format!("{port}\n").as_bytes(),
                    0o600,
                )
                .map_err(|e| format!("cannot write port file: {e}"))?;
                inner.listeners.lock().unwrap().port_file_written = true;
            }
            inner.start_usb_monitor();
            Ok(())
        })();

        if let Err(err) = init_res {
            inner.shutdown();
            return Err(err);
        }

        let (tcp_port, unix_on, bridge_on) = {
            let l = inner.listeners.lock().unwrap();
            (l.bound_tcp_port, l.unix_fd >= 0, l.bridge_fd >= 0)
        };
        if inner.config.enable_tcp {
            println!("pockd: listening tcp 127.0.0.1:{tcp_port}");
        }
        if unix_on {
            println!("pockd: listening unix {}", inner.config.unix_path);
        }
        if bridge_on {
            println!(
                "pockd: bridge {}",
                inner.config.runtime.bridge_socket_host_path
            );
        }
        let _ = std::io::stdout().flush();

        Ok(Self { inner })
    }

    pub fn install_signal_handlers() {
        unsafe {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_termination_signal as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
            #[cfg(any(target_os = "linux", target_os = "android"))]
            libc::sigaction(libc::SIGPWR, &sa, std::ptr::null_mut());
        }
    }

    pub fn bound_tcp_port(&self) -> u16 {
        self.inner.listeners.lock().unwrap().bound_tcp_port
    }

    pub fn request_stop(&self) {
        self.inner.request_stop();
    }

    pub fn run(&self) {
        self.inner.run();
    }

    pub fn shutdown(&self) {
        self.inner.shutdown();
    }

    pub fn has_pending_reexec(&self) -> bool {
        !self.inner.reexec_state.lock().unwrap().0.is_empty()
    }

    pub fn perform_reexec(&self) -> ! {
        let (reexec_path, verified_fd) = {
            let mut guard = self.inner.reexec_state.lock().unwrap();
            let p = std::mem::take(&mut guard.0);
            let fd = guard.1;
            guard.1 = -1;
            (p, fd)
        };
        let allow_sudo = self.inner.runtime.lock().unwrap().allow_sudo();
        let mut new_args = reconcile_sudo_argument(&self.inner.config.original_args, allow_sudo);
        if new_args.is_empty() {
            new_args.push(reexec_path.clone());
        }
        let c_args: Vec<CString> = new_args
            .iter()
            .filter_map(|s| CString::new(s.as_str()).ok())
            .collect();
        let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
        argv.push(std::ptr::null());

        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();

        let mut exec_err = std::io::Error::from_raw_os_error(libc::ENOENT);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            extern "C" {
                static environ: *const *const libc::c_char;
            }
            if verified_fd >= 0 {
                unsafe {
                    libc::syscall(
                        libc::SYS_execveat,
                        verified_fd,
                        c"".as_ptr(),
                        argv.as_ptr(),
                        environ,
                        libc::AT_EMPTY_PATH,
                    );
                }
                exec_err = std::io::Error::last_os_error();
                unsafe { libc::close(verified_fd) };
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            if verified_fd >= 0 {
                unsafe { libc::close(verified_fd) };
            }
            if let Ok(c_path) = CString::new(reexec_path.as_str()) {
                unsafe {
                    libc::execv(c_path.as_ptr(), argv.as_ptr());
                }
                exec_err = std::io::Error::last_os_error();
            }
        }

        eprintln!("pockd: self-update exec failed ({exec_err}), rolling back");
        if restore_previous_binary(&self.inner.config.state_dir, &reexec_path) {
            if let Ok(c_path) = CString::new(reexec_path.as_str()) {
                unsafe {
                    libc::execv(c_path.as_ptr(), argv.as_ptr());
                }
            }
        }
        std::process::exit(1);
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.inner.shutdown();
        let mut reexec = self.inner.reexec_state.lock().unwrap();
        if reexec.1 >= 0 {
            unsafe { libc::close(reexec.1) };
            reexec.1 = -1;
        }
    }
}

impl DaemonInner {
    pub fn begin_mutation(&self) -> Result<MutationGuard<'_>, String> {
        if self
            .mutation_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("another operation is in progress".to_string());
        }
        Ok(MutationGuard { daemon: self })
    }

    pub fn invalidate_kit_probe_cache(&self) {
        let mut cache = self.kit_probe_cache.lock().unwrap();
        cache.cached_json.clear();
        cache.cached_at_ms = 0;
    }

    pub fn invalidate_stats_cache(&self) {
        let mut cache = self.stats_cache.lock().unwrap();
        cache.cached_json.clear();
        cache.cached_at_ms = 0;
        cache.cpu_state.reset();
        cache.generation = cache.generation.wrapping_add(1);
    }

    pub fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        let fd = self.listeners.lock().unwrap().stop_write_fd;
        if fd >= 0 {
            let b = [b's'; 1];
            unsafe {
                libc::write(fd, b.as_ptr() as *const libc::c_void, 1);
            }
        }
        self.event_bus.wake_all();
        self.pending_asks_cv.notify_all();
        self.pending_phone_rpcs_cv.notify_all();
    }

    fn bind_tcp(&self) -> Result<(), String> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(format!(
                "socket(AF_INET) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        set_close_on_exec(fd);
        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int) as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = self.config.tcp_port.to_be();
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
        };
        if unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_in) as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!(
                "bind 127.0.0.1:{} failed: {err}",
                self.config.tcp_port
            ));
        }
        if unsafe { libc::listen(fd, 16) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("listen TCP failed: {err}"));
        }
        let mut bound: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if unsafe {
            libc::getsockname(
                fd,
                (&mut bound as *mut libc::sockaddr_in) as *mut libc::sockaddr,
                &mut len,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("getsockname failed: {err}"));
        }
        let mut l = self.listeners.lock().unwrap();
        l.tcp_fd = fd;
        l.bound_tcp_port = u16::from_be(bound.sin_port);
        Ok(())
    }

    fn bind_unix_socket(path: &str, chown_gid: Option<u32>) -> Result<(i32, bool), String> {
        if let Some(inherited) = inherited_android_socket(path) {
            return Ok((inherited, true));
        }
        let parent = parent_directory(path);
        if !ensure_directory(&parent, 0o755) {
            return Err(format!("cannot create socket directory {parent}"));
        }
        if chown_gid.is_some() {
            if let Ok(cparent) = CString::new(parent.as_str()) {
                let pfd = unsafe {
                    libc::open(
                        cparent.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if pfd >= 0 {
                    unsafe {
                        libc::fchmod(pfd, 0o755);
                        libc::close(pfd);
                    }
                }
            }
        }
        let cpath = CString::new(path).map_err(|_| format!("invalid unix path {path}"))?;
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = path.as_bytes();
        if bytes.len() >= addr.sun_path.len() {
            return Err(format!("unix socket path too long: {path}"));
        }
        for (idx, &b) in bytes.iter().enumerate() {
            addr.sun_path[idx] = b as libc::c_char;
        }
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(format!(
                "socket(AF_UNIX) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        set_close_on_exec(fd);
        unsafe { libc::unlink(cpath.as_ptr()) };
        let old_mask = unsafe { libc::umask(0o077) };
        let bind_rc = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_un) as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        let bind_err = std::io::Error::last_os_error();
        unsafe { libc::umask(old_mask) };
        if bind_rc != 0 {
            unsafe { libc::close(fd) };
            return Err(format!("bind {path} failed: {bind_err}"));
        }
        if unsafe { libc::chmod(cpath.as_ptr(), 0o660) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
                libc::unlink(cpath.as_ptr());
            }
            return Err(format!("chmod {path} failed: {err}"));
        }
        unsafe {
            if let Some(gid) = chown_gid {
                if libc::geteuid() == 0 {
                    libc::chown(cpath.as_ptr(), 0, gid as libc::gid_t);
                }
            }
        }
        if unsafe { libc::listen(fd, 16) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
                libc::unlink(cpath.as_ptr());
            }
            return Err(format!("listen {path} failed: {err}"));
        }
        Ok((fd, false))
    }

    fn bind_unix(&self) -> Result<(), String> {
        let (fd, inherited) = Self::bind_unix_socket(&self.config.unix_path, None)?;
        let mut l = self.listeners.lock().unwrap();
        l.unix_fd = fd;
        l.unix_bound = true;
        l.unix_inherited = inherited;
        Ok(())
    }

    fn bind_bridge(&self) -> Result<(), String> {
        if self.config.runtime.bridge_socket_host_path.is_empty() {
            return Ok(());
        }
        let (fd, inherited) = Self::bind_unix_socket(
            &self.config.runtime.bridge_socket_host_path,
            Some(self.config.runtime.container_gid),
        )?;
        let mut l = self.listeners.lock().unwrap();
        l.bridge_fd = fd;
        l.bridge_bound = true;
        l.bridge_inherited = inherited;
        Ok(())
    }

    pub fn run(self: &Arc<Self>) {
        loop {
            if self.stop_requested.load(Ordering::Relaxed) {
                break;
            }
            let _ = self.log_sink.lock().unwrap().maybe_rotate(false);
            self.reap_finished_workers();
            self.maybe_schedule_periodic_workspace_snapshot();

            let (stop_fd, tcp_fd, unix_fd, bridge_fd) = {
                let l = self.listeners.lock().unwrap();
                (l.stop_read_fd, l.tcp_fd, l.unix_fd, l.bridge_fd)
            };
            let mut pfds = Vec::with_capacity(4);
            if stop_fd >= 0 {
                pfds.push(libc::pollfd {
                    fd: stop_fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            if tcp_fd >= 0 {
                pfds.push(libc::pollfd {
                    fd: tcp_fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            if unix_fd >= 0 {
                pfds.push(libc::pollfd {
                    fd: unix_fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            if bridge_fd >= 0 {
                pfds.push(libc::pollfd {
                    fd: bridge_fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            if pfds.is_empty() {
                break;
            }
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 500) };
            if rc < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if rc == 0 {
                continue;
            }
            for pfd in &pfds {
                if (pfd.revents & libc::POLLIN) == 0 {
                    continue;
                }
                if pfd.fd == stop_fd {
                    let mut buf = [0u8; 32];
                    unsafe {
                        libc::read(stop_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len());
                    }
                    self.stop_requested.store(true, Ordering::SeqCst);
                    break;
                }
                if pfd.fd == tcp_fd {
                    self.accept_control_connection(tcp_fd, false);
                } else if pfd.fd == unix_fd {
                    self.accept_control_connection(unix_fd, true);
                } else if pfd.fd == bridge_fd {
                    self.accept_bridge_connection(bridge_fd);
                }
            }
        }
        self.shutdown();
    }

    fn reap_finished_workers(&self) {
        let mut workers = self.workers.lock().unwrap();
        let mut idx = 0;
        while idx < workers.len() {
            if workers[idx].is_finished() {
                let h = workers.swap_remove(idx);
                let _ = h.join();
            } else {
                idx += 1;
            }
        }
    }

    fn accept_control_connection(self: &Arc<Self>, listen_fd: i32, unix_peer: bool) {
        let fd = accept_cloexec(listen_fd);
        if fd < 0 {
            return;
        }
        set_send_timeout(fd, CLIENT_WRITE_TIMEOUT_MS);
        if !unix_peer {
            set_tcp_nodelay(fd);
        }
        let unauth_cap = MAX_CLIENTS.min(MAX_UNAUTH_CLIENTS);
        let client_id = {
            let mut unauth = self.unauth_clients.lock().unwrap();
            let auth_count = self.clients.lock().unwrap().len();
            if unauth.len() >= unauth_cap || auth_count >= MAX_CLIENTS {
                drop(unauth);
                send_nonblocking_notice(fd, b"ERR too many clients\n");
                unsafe {
                    libc::shutdown(fd, libc::SHUT_RDWR);
                    libc::close(fd);
                }
                return;
            }
            let id = self.next_client_id.fetch_add(1, Ordering::Relaxed);
            unauth.insert(id, fd);
            id
        };
        let this = Arc::clone(self);
        let handle = thread::spawn(move || {
            this.handle_control_client(client_id, fd, unix_peer);
        });
        self.workers.lock().unwrap().push(handle);
    }

    fn accept_bridge_connection(self: &Arc<Self>, listen_fd: i32) {
        let fd = accept_cloexec(listen_fd);
        if fd < 0 {
            return;
        }
        set_send_timeout(fd, CLIENT_WRITE_TIMEOUT_MS);
        let client_id = {
            let mut bridge = self.bridge_clients.lock().unwrap();
            if bridge.len() >= MAX_BRIDGE_CLIENTS {
                drop(bridge);
                send_nonblocking_notice(fd, b"{\"ok\":false,\"error\":\"too many clients\"}\n");
                unsafe {
                    libc::shutdown(fd, libc::SHUT_RDWR);
                    libc::close(fd);
                }
                return;
            }
            let id = self.next_client_id.fetch_add(1, Ordering::Relaxed);
            bridge.insert(id, fd);
            id
        };
        let this = Arc::clone(self);
        let handle = thread::spawn(move || {
            this.handle_bridge_client(client_id, fd);
        });
        self.workers.lock().unwrap().push(handle);
    }

    pub fn remove_bridge_client(&self, client_id: u64, fd: i32) {
        self.bridge_clients.lock().unwrap().remove(&client_id);
        unsafe { libc::close(fd) };
    }

    fn remove_control_client(&self, client_id: u64, fd: i32) {
        self.unauth_clients.lock().unwrap().remove(&client_id);
        self.clients.lock().unwrap().remove(&client_id);
        unsafe { libc::close(fd) };
    }

    fn promote_client(&self, client_id: u64, fd: i32) -> bool {
        let mut unauth = self.unauth_clients.lock().unwrap();
        let mut auth = self.clients.lock().unwrap();
        unauth.remove(&client_id);
        if auth.len() >= MAX_CLIENTS {
            return false;
        }
        auth.insert(client_id, fd);
        true
    }

    pub fn shutdown(&self) {
        if self.shutdown_done.swap(true, Ordering::SeqCst) {
            return;
        }
        self.stop_requested.store(true, Ordering::SeqCst);
        let _ = self.log_sink.lock().unwrap().maybe_rotate(false);

        {
            let mut l = self.listeners.lock().unwrap();
            let l_ref = &mut *l;
            for fd in [&mut l_ref.tcp_fd, &mut l_ref.unix_fd, &mut l_ref.bridge_fd] {
                if *fd >= 0 {
                    unsafe {
                        libc::shutdown(*fd, libc::SHUT_RDWR);
                        libc::close(*fd);
                    }
                    *fd = -1;
                }
            }
            if l.unix_bound && !l.unix_inherited && !self.config.unix_path.is_empty() {
                if let Ok(c) = CString::new(self.config.unix_path.as_str()) {
                    unsafe { libc::unlink(c.as_ptr()) };
                }
                l.unix_bound = false;
            }
            if l.bridge_bound
                && !l.bridge_inherited
                && !self.config.runtime.bridge_socket_host_path.is_empty()
            {
                if let Ok(c) = CString::new(self.config.runtime.bridge_socket_host_path.as_str()) {
                    unsafe { libc::unlink(c.as_ptr()) };
                }
                l.bridge_bound = false;
            }
            if l.port_file_written && !self.config.port_file_path.is_empty() {
                if let Ok(c) = CString::new(self.config.port_file_path.as_str()) {
                    unsafe { libc::unlink(c.as_ptr()) };
                }
                l.port_file_written = false;
            }
        }

        self.cancel_all_pending_asks("cancelled");
        self.cancel_all_pending_phone_rpcs("E_STOPPING", "daemon shutting down", true);
        self.stop_usb_monitor();
        self.event_bus.wake_all();

        let all_fds: Vec<i32> = {
            let mut out = Vec::new();
            out.extend(self.unauth_clients.lock().unwrap().values().copied());
            out.extend(self.clients.lock().unwrap().values().copied());
            out.extend(self.bridge_clients.lock().unwrap().values().copied());
            out
        };
        for fd in all_fds {
            unsafe { libc::shutdown(fd, libc::SHUT_RDWR) };
        }

        let handles: Vec<JoinHandle<()>> = std::mem::take(&mut *self.workers.lock().unwrap());
        for h in handles {
            let _ = h.join();
        }

        {
            let _usb = self.usb_mutex.lock().unwrap();
            self.drop_all_usb_grants("revoked");
        }
        let recently_persisted = {
            let ws = self.workspace_state.lock().unwrap();
            ws.last_persisted_ms > 0
                && monotonic_ms_now().saturating_sub(ws.last_persisted_ms) < 5000
        };
        if !recently_persisted {
            self.capture_workspace_before_stop();
        }
        self.runtime.lock().unwrap().stop(URGENT_STOP_GRACE_MS);

        {
            let mut l = self.listeners.lock().unwrap();
            clear_signal_stop_fd();
            if l.stop_read_fd >= 0 {
                unsafe { libc::close(l.stop_read_fd) };
                l.stop_read_fd = -1;
            }
            if l.stop_write_fd >= 0 {
                unsafe { libc::close(l.stop_write_fd) };
                l.stop_write_fd = -1;
            }
        }
        self.await_focus_helper();
        {
            let mut l = self.listeners.lock().unwrap();
            release_lock_fd(&mut l.lock_fd);
        }
    }

    fn publish_state_event(&self, state: &str) {
        let ts = epoch_seconds_now();
        let event = format!(
            "{{\"event\":\"state\",\"state\":{},\"ts\":{}}}",
            json_quote(state),
            ts
        );
        self.event_bus.publish(&event);
    }

    fn refresh_runtime_state(&self) {
        if self.config.runtime.host_pty_mode {
            return;
        }
        let is_running = self.runtime.lock().unwrap().running();
        let crashed = {
            let mut phase = self.phase.lock().unwrap();
            if !is_running && matches!(*phase, DaemonPhase::Running | DaemonPhase::Starting) {
                *phase = DaemonPhase::Stopped;
                true
            } else {
                false
            }
        };
        if crashed {
            self.invalidate_stats_cache();
            self.sessions.lock().unwrap().clear();
            {
                let _usb = self.usb_mutex.lock().unwrap();
                self.drop_all_usb_grants("unplugged");
            }
            self.publish_state_event("stopped");
        }
    }

    fn start_container(&self) -> Result<(), String> {
        self.invalidate_kit_probe_cache();
        self.invalidate_stats_cache();
        if self.config.runtime.host_pty_mode {
            let _ = self.runtime.lock().unwrap().start();
            return Ok(());
        }
        {
            let mut phase = self.phase.lock().unwrap();
            if *phase == DaemonPhase::Running && self.runtime.lock().unwrap().running() {
                return Ok(());
            }
            *phase = DaemonPhase::Starting;
        }
        self.publish_state_event("starting");
        let start_res = self.runtime.lock().unwrap().start();
        match start_res {
            Ok(()) => {
                *self.phase.lock().unwrap() = DaemonPhase::Running;
                self.publish_state_event("running");
                Ok(())
            }
            Err(err) => {
                *self.phase.lock().unwrap() = DaemonPhase::Stopped;
                self.publish_state_event("stopped");
                Err(err)
            }
        }
    }

    fn stop_container_under_mutation(&self) {
        self.invalidate_kit_probe_cache();
        self.invalidate_stats_cache();
        self.cancel_all_pending_asks("cancelled");
        let _ = self.phone_policy.lock().unwrap().trigger_kill();
        self.cancel_all_pending_phone_rpcs("E_STOPPING", "container stopping", true);
        if self.config.runtime.host_pty_mode {
            return;
        }
        *self.phase.lock().unwrap() = DaemonPhase::Stopping;
        self.publish_state_event("stopping");
        {
            let _usb = self.usb_mutex.lock().unwrap();
            self.drop_all_usb_grants("revoked");
        }
        self.capture_workspace_before_stop();
        self.runtime.lock().unwrap().stop(STOP_GRACE_MS);
        self.invalidate_stats_cache();
        self.sessions.lock().unwrap().clear();
        *self.phase.lock().unwrap() = DaemonPhase::Stopped;
        self.publish_state_event("stopped");
    }

    fn reconcile_live_sessions(&self, live: &[LiveSessionInfo]) {
        let mut sessions = self.sessions.lock().unwrap();
        let live_names: Vec<&str> = live.iter().map(|s| s.name.as_str()).collect();
        sessions.retain(|name, info| info.clients > 0 || live_names.contains(&name.as_str()));
        for item in live {
            sessions
                .entry(item.name.clone())
                .and_modify(|info| {
                    if item.activity_epoch > 0 {
                        info.activity_epoch = item.activity_epoch;
                    }
                })
                .or_insert(SessionInfo {
                    name: item.name.clone(),
                    clients: 0,
                    cols: 80,
                    rows: 24,
                    activity_epoch: item.activity_epoch,
                });
        }
    }

    fn poll_live_sessions_if_stale(&self) {
        if self.config.runtime.host_pty_mode {
            return;
        }
        let is_running = self.runtime.lock().unwrap().running();
        if !is_running {
            return;
        }
        let now = monotonic_ms_now() as u64;
        let last = self.last_sessions_poll_ms.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < SESSIONS_CACHE_MS as u64 {
            return;
        }
        self.last_sessions_poll_ms.store(now, Ordering::Relaxed);
        let live_opt = self.runtime.lock().unwrap().list_live_sessions_detailed();
        if let Some(live) = live_opt {
            self.reconcile_live_sessions(&live);
        }
    }

    fn status_json(&self) -> String {
        self.refresh_runtime_state();
        self.poll_live_sessions_if_stale();
        let phase = *self.phase.lock().unwrap();
        let (
            is_running,
            distro,
            rootfs,
            allow_sudo,
            active_allow_sudo,
            pivoted,
            pid_ns,
            ipc_ns,
            uts_ns,
            hidepid,
            direct_io,
            fsck_status,
            fsck_msg,
            usage,
            uid,
            pid,
            uptime_sec,
        ) = {
            let mut rt = self.runtime.lock().unwrap();
            let running = rt.running();
            let usage = rt.rootfs_usage();
            let started = rt.started_at_monotonic_ms();
            let uptime = if running && started > 0 {
                ((monotonic_ms_now() - started).max(0)) / 1000
            } else {
                0
            };
            let host_pty = rt.config().host_pty_mode;
            let show_iso = running && !host_pty;
            (
                running,
                rt.config().distro.clone(),
                rt.config().mount.rootfs_path.clone(),
                rt.allow_sudo(),
                rt.active_allow_sudo(),
                show_iso && rt.pivoted(),
                show_iso && rt.pid_ns_active(),
                show_iso && rt.ipc_ns_active(),
                show_iso && rt.uts_ns_active(),
                show_iso && rt.hidepid_active(),
                show_iso && rt.direct_io_active(),
                if host_pty {
                    "none"
                } else {
                    rt.fsck_status().as_str()
                },
                if host_pty {
                    String::new()
                } else {
                    rt.fsck_message().to_string()
                },
                usage,
                rt.config().container_uid,
                if running { rt.container_pid() } else { 0 },
                uptime,
            )
        };
        let usb_policy = policy_name(self.usb_policy_mode());
        let usb_grants = if is_running { self.usb_grants.len() } else { 0 };
        let usb_revision = self.usb_grants.revision();
        let usb_uevents = self.usb_monitor.lock().unwrap().netlink_active();
        let update_supported = self_update_supported(&self.config.state_dir, &self.self_exe_path);
        let workspace_tabs = self
            .workspace_state
            .lock()
            .unwrap()
            .last_snapshot
            .as_ref()
            .map(|s| s.tabs.len())
            .unwrap_or(0);
        let (phone_enabled, phone_leases, phone_pending) = self.phone_status_summary();

        let session_names: Vec<String> = self.sessions.lock().unwrap().keys().cloned().collect();
        let mut sessions_arr = String::from("[");
        for (idx, name) in session_names.iter().enumerate() {
            if idx > 0 {
                sessions_arr.push(',');
            }
            sessions_arr.push_str(&json_quote(name));
        }
        sessions_arr.push(']');

        format!(
            "{{\"state\":{},\"version\":{},\"distro\":{},\"rootfs\":{},\"keep_awake\":{},\"allow_sudo\":{},\"active_allow_sudo\":{},\"pivot_root\":{},\"pid_ns\":{},\"ipc_ns\":{},\"uts_ns\":{},\"hidepid\":{},\"direct_io\":{},\"fsck_status\":{},\"fsck_message\":{},\"rootfs_total_bytes\":{},\"rootfs_used_bytes\":{},\"rootfs_free_bytes\":{},\"rootfs_image_bytes\":{},\"data_free_bytes\":{},\"self_update_supported\":{},\"usb_supported\":{},\"usb_policy\":{},\"usb_grants\":{},\"usb_revision\":{},\"usb_uevents\":{},\"workspace_tabs\":{},\"phone_control_enabled\":{},\"phone_leases\":{},\"phone_pending_rpcs\":{},\"uid\":{},\"sessions\":{},\"pid\":{},\"uptime_sec\":{}}}",
            json_quote(phase.as_str()),
            json_quote(DAEMON_VERSION),
            json_quote(&distro),
            json_quote(&rootfs),
            json_bool(self.keep_awake.load(Ordering::Relaxed)),
            json_bool(allow_sudo),
            json_bool(active_allow_sudo),
            json_bool(pivoted),
            json_bool(pid_ns),
            json_bool(ipc_ns),
            json_bool(uts_ns),
            json_bool(hidepid),
            json_bool(direct_io),
            json_quote(fsck_status),
            json_quote(&fsck_msg),
            json_number(usage.total_bytes),
            json_number(usage.used_bytes),
            json_number(usage.free_bytes),
            json_number(usage.image_bytes),
            json_number(usage.data_free_bytes),
            json_bool(update_supported),
            json_bool(self.usb_supported),
            json_quote(usb_policy),
            json_number(usb_grants as i64),
            json_number(usb_revision as i64),
            json_bool(usb_uevents),
            json_number(workspace_tabs as i64),
            json_bool(phone_enabled),
            json_number(phone_leases as i64),
            json_number(phone_pending as i64),
            json_number(uid as i64),
            sessions_arr,
            json_number(pid as i64),
            json_number(uptime_sec),
        )
    }

    fn list_sessions_json(&self) -> String {
        self.refresh_runtime_state();
        if !self.config.runtime.host_pty_mode {
            let live_opt = self.runtime.lock().unwrap().list_live_sessions_detailed();
            if let Some(live) = live_opt {
                self.reconcile_live_sessions(&live);
            }
        }
        let sessions = self.sessions.lock().unwrap();
        let mut out = String::from("{\"sessions\":[");
        for (idx, info) in sessions.values().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"name\":{},\"clients\":{},\"cols\":{},\"rows\":{}",
                json_quote(&info.name),
                info.clients,
                info.cols,
                info.rows
            ));
            if info.activity_epoch > 0 {
                out.push_str(&format!(",\"activity\":{}", info.activity_epoch));
            }
            out.push('}');
        }
        out.push_str("]}");
        out
    }

    fn probe_kits_cached(&self) -> Result<String, String> {
        if self.config.runtime.host_pty_mode {
            return Err("kits are not available in host-pty mode".to_string());
        }
        let mut guard = self.kit_probe_cache.lock().unwrap();
        loop {
            let now = monotonic_ms_now();
            if !guard.cached_json.is_empty() && now - guard.cached_at_ms < KIT_PROBE_CACHE_MS {
                return Ok(guard.cached_json.clone());
            }
            if !guard.in_flight {
                guard.in_flight = true;
                break;
            }
            guard = self.kit_probe_cv.wait(guard).unwrap();
        }
        drop(guard);

        let raw_res = self.runtime.lock().unwrap().run_kit_probe(false);
        let parsed = raw_res.and_then(|out| parse_kit_probe_reply(&out));

        let mut guard = self.kit_probe_cache.lock().unwrap();
        guard.in_flight = false;
        if let Ok(ref valid) = parsed {
            guard.cached_json = valid.clone();
            guard.cached_at_ms = monotonic_ms_now();
        }
        self.kit_probe_cv.notify_all();
        parsed
    }

    fn handle_container_stats_command(
        &self,
        argument: &str,
        mutually_authenticated: bool,
    ) -> String {
        if !mutually_authenticated {
            return "ERR mutual authentication required for container stats\n".to_string();
        }
        if !argument.is_empty() {
            return "ERR CONTAINER_STATS takes no argument\n".to_string();
        }
        let ctx = self.runtime.lock().unwrap().workspace_snapshot_context();
        if !ctx.config.host_pty_mode && !ctx.running {
            return "ERR container is not running\n".to_string();
        }
        let (mut local_cpu, start_gen) = {
            let cache = self.stats_cache.lock().unwrap();
            let now = monotonic_ms_now();
            if !cache.cached_json.is_empty()
                && now.saturating_sub(cache.cached_at_ms) < STATS_CACHE_MS
            {
                return format!("OK {}\n", cache.cached_json);
            }
            (cache.cpu_state.clone(), cache.generation)
        };
        let sample_now = monotonic_ms_now();
        match collect_container_stats(&ctx, &mut local_cpu, sample_now) {
            Ok(snap) => {
                let json = serialize_container_stats(&snap);
                let mut cache = self.stats_cache.lock().unwrap();
                if cache.generation == start_gen {
                    cache.cached_json = json.clone();
                    cache.cached_at_ms = sample_now;
                    cache.cpu_state = local_cpu;
                }
                format!("OK {json}\n")
            }
            Err(e) => format!("ERR {}\n", sanitize_message(&e)),
        }
    }

    fn handle_list_ports_command(&self, argument: &str, mutually_authenticated: bool) -> String {
        if !mutually_authenticated {
            return "ERR mutual authentication required for listening ports\n".to_string();
        }
        if !argument.is_empty() {
            return "ERR LIST_PORTS takes no argument\n".to_string();
        }
        let exclude_port = self.listeners.lock().unwrap().bound_tcp_port;
        let ctx = self.runtime.lock().unwrap().workspace_snapshot_context();
        match collect_listening_ports(&ctx, exclude_port) {
            Ok(ports) => format!("OK {}\n", serialize_listening_ports(&ports)),
            Err(e) => format!("ERR {}\n", sanitize_message(&e)),
        }
    }

    fn handle_control_client(self: &Arc<Self>, client_id: u64, fd: i32, unix_peer: bool) {
        if unix_peer && !check_peer_uid(fd, self.config.allowed_uid) {
            let _ = write_all_socket(fd, b"ERR unauthorized\n");
            self.remove_control_client(client_id, fd);
            return;
        }
        let mut reader = LineReader::new(MAX_CONTROL_LINE);
        let auth_deadline = monotonic_ms_now() + AUTH_TIMEOUT_MS;
        let first_line =
            match read_line_with_timeout(fd, &mut reader, AUTH_TIMEOUT_MS, &self.stop_requested) {
                LineReadResult::Line(l) => l,
                _ => {
                    let _ = write_all_socket(fd, b"ERR unauthorized\n");
                    self.remove_control_client(client_id, fd);
                    return;
                }
            };
        let first_cmd = parse_control_command(&first_line);
        let mutually_authenticated = match first_cmd.verb.as_str() {
            "AUTH" => {
                if !verify_bearer_token(&self.token, &first_cmd.argument) {
                    let _ = write_all_socket(fd, b"ERR unauthorized\n");
                    self.remove_control_client(client_id, fd);
                    return;
                }
                false
            }
            "AUTH_CHALLENGE" => {
                let client_nonce = normalize_token(&first_cmd.argument);
                if !is_valid_hex_token(&client_nonce) {
                    let _ = write_all_socket(fd, b"ERR unauthorized\n");
                    self.remove_control_client(client_id, fd);
                    return;
                }
                let Ok(server_nonce) = random_hex(32) else {
                    let _ = write_all_socket(fd, b"ERR unauthorized\n");
                    self.remove_control_client(client_id, fd);
                    return;
                };
                let server_proof = build_proof(
                    &self.token,
                    SERVER_PROOF_LABEL,
                    &client_nonce,
                    &server_nonce,
                );
                let challenge = format!("CHALLENGE {server_nonce} {server_proof}\n");
                if !write_all_socket(fd, challenge.as_bytes()) {
                    self.remove_control_client(client_id, fd);
                    return;
                }
                let remaining = (auth_deadline - monotonic_ms_now()).max(0);
                let proof_line = match read_line_with_timeout(
                    fd,
                    &mut reader,
                    remaining,
                    &self.stop_requested,
                ) {
                    LineReadResult::Line(l) => l,
                    _ => {
                        let _ = write_all_socket(fd, b"ERR unauthorized\n");
                        self.remove_control_client(client_id, fd);
                        return;
                    }
                };
                let proof_cmd = parse_control_command(&proof_line);
                if proof_cmd.verb != "AUTH_PROOF"
                    || !verify_hmac_proof(
                        &self.token,
                        CLIENT_PROOF_LABEL,
                        &client_nonce,
                        &server_nonce,
                        &proof_cmd.argument,
                    )
                {
                    let _ = write_all_socket(fd, b"ERR unauthorized\n");
                    self.remove_control_client(client_id, fd);
                    return;
                }
                true
            }
            _ => {
                let _ = write_all_socket(fd, b"ERR unauthorized\n");
                self.remove_control_client(client_id, fd);
                return;
            }
        };

        if !self.promote_client(client_id, fd) {
            let _ = write_all_socket(fd, b"ERR too many clients\n");
            self.remove_control_client(client_id, fd);
            return;
        }
        if !write_all_socket(fd, b"OK\n") {
            self.remove_control_client(client_id, fd);
            return;
        }

        while !self.stop_requested.load(Ordering::Relaxed) {
            let line = match read_line_with_timeout(fd, &mut reader, -1, &self.stop_requested) {
                LineReadResult::Line(l) => l,
                _ => break,
            };
            let cmd = parse_control_command(&line);
            if cmd.verb.is_empty() {
                continue;
            }
            match cmd.verb.as_str() {
                "PING" => {
                    if !write_all_socket(fd, b"PONG\n") {
                        break;
                    }
                }
                "STATUS" => {
                    let resp = format!("OK {}\n", self.status_json());
                    if !write_all_socket(fd, resp.as_bytes()) {
                        break;
                    }
                }
                "START" => {
                    let reply = match self.begin_mutation() {
                        Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                        Ok(_m) => match self.start_container() {
                            Ok(()) => format!("OK {}\n", self.status_json()),
                            Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                        },
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "STOP" => {
                    let reply = match self.begin_mutation() {
                        Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                        Ok(_m) => {
                            self.stop_container_under_mutation();
                            "OK\n".to_string()
                        }
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "SYNC_DNS" => {
                    let reply = self.handle_sync_dns_command(&cmd.argument);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "SYNC_CONTEXT" => {
                    let reply = self.handle_sync_context_command(&cmd.argument);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "PROBE_KITS" => {
                    let reply = if !cmd.argument.is_empty() {
                        "ERR PROBE_KITS takes no argument\n".to_string()
                    } else {
                        match self.probe_kits_cached() {
                            Ok(j) => format!("OK {j}\n"),
                            Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                        }
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "CONTAINER_STATS" => {
                    let reply =
                        self.handle_container_stats_command(&cmd.argument, mutually_authenticated);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "LIST_PORTS" => {
                    let reply =
                        self.handle_list_ports_command(&cmd.argument, mutually_authenticated);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "KEEP_AWAKE" => {
                    let reply = match cmd.argument.as_str() {
                        "on" => {
                            self.keep_awake.store(true, Ordering::Relaxed);
                            self.publish_keep_awake_event(true);
                            "OK {\"keep_awake\":true}\n".to_string()
                        }
                        "off" => {
                            self.keep_awake.store(false, Ordering::Relaxed);
                            self.publish_keep_awake_event(false);
                            "OK {\"keep_awake\":false}\n".to_string()
                        }
                        "status" => {
                            let cur = self.keep_awake.load(Ordering::Relaxed);
                            self.publish_keep_awake_event(cur);
                            format!("OK {{\"keep_awake\":{}}}\n", json_bool(cur))
                        }
                        _ => "ERR expected on, off or status\n".to_string(),
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "SET_SUDO" => {
                    let reply = self.handle_set_sudo_command(&cmd.argument);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "LIST_SESSIONS" => {
                    let resp = format!("OK {}\n", self.list_sessions_json());
                    if !write_all_socket(fd, resp.as_bytes()) {
                        break;
                    }
                }
                "KILL_SESSION" => {
                    let reply = if !is_valid_session_name(&cmd.argument) {
                        "ERR invalid session name\n".to_string()
                    } else {
                        let kill_res = self.runtime.lock().unwrap().kill_session(&cmd.argument);
                        match kill_res {
                            Ok(()) => {
                                self.sessions.lock().unwrap().remove(&cmd.argument);
                                let mut ws = self.workspace_state.lock().unwrap();
                                ws.preferred_order.retain(|n| n != &cmd.argument);
                                ws.tab_colors.remove(&cmd.argument);
                                if ws.preferred_active == cmd.argument {
                                    ws.preferred_active.clear();
                                }
                                ws.generation = ws.generation.wrapping_add(1);
                                "OK\n".to_string()
                            }
                            Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                        }
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "RENAME_SESSION" => {
                    let reply =
                        self.handle_rename_session_command(&cmd.argument, mutually_authenticated);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "RESIZE_ROOTFS" => {
                    let reply = self.handle_resize_rootfs_command(&cmd.argument);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "WORKSPACE_SNAPSHOT" => {
                    let reply = self
                        .handle_workspace_snapshot_command(&cmd.argument, mutually_authenticated);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "WORKSPACE_RESTORE" => {
                    let reply = self
                        .handle_workspace_restore_command(&cmd.argument, mutually_authenticated);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "USB_LIST" => {
                    let reply = match self.handle_usb_list(&cmd.argument) {
                        Ok(j) => format!("OK {j}\n"),
                        Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "USB_GRANT" => {
                    let reply = match self.handle_usb_grant(&cmd.argument, mutually_authenticated) {
                        Ok(j) => format!("OK {j}\n"),
                        Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "USB_REVOKE" => {
                    let reply = match self.handle_usb_revoke(&cmd.argument, mutually_authenticated)
                    {
                        Ok(j) => format!("OK {j}\n"),
                        Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "HANDOFF_WRITE" => {
                    if !self.handle_handoff_write_command(
                        fd,
                        &mut reader,
                        &cmd.argument,
                        mutually_authenticated,
                    ) {
                        break;
                    }
                }
                "PHONE_STAGE_WRITE" => {
                    if !self.handle_phone_stage_write_command(
                        fd,
                        &mut reader,
                        &cmd.argument,
                        mutually_authenticated,
                    ) {
                        break;
                    }
                }
                "PHONE_CONTROL" => {
                    let reply =
                        self.handle_phone_control_command(&cmd.argument, mutually_authenticated);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "PENDING_REQUESTS" => {
                    let reply =
                        self.handle_pending_requests_command(&cmd.argument, mutually_authenticated);
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "SELF_UPDATE" => {
                    self.handle_self_update_command(
                        fd,
                        &mut reader,
                        &cmd.argument,
                        mutually_authenticated,
                    );
                    break;
                }
                "BRIDGE_EMIT" => {
                    let reply = match parse_request(&cmd.argument) {
                        Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                        Ok(req) if req.kind == BridgeCommandKind::Ask => {
                            "ERR ask must be sent on the bridge socket\n".to_string()
                        }
                        Ok(req)
                            if matches!(
                                req.kind,
                                BridgeCommandKind::PhoneRpc | BridgeCommandKind::PhoneRpcPoll
                            ) =>
                        {
                            "ERR phone_rpc must be sent on the bridge socket\n".to_string()
                        }
                        Ok(req) => {
                            let _ = self.dispatch_non_blocking_bridge(&req);
                            "OK\n".to_string()
                        }
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "BRIDGE_REPLY" => {
                    let reply = match self.handle_bridge_reply_command(&cmd.argument) {
                        Ok(()) => "OK\n".to_string(),
                        Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "BRIDGE_RPC_REPLY" => {
                    let reply = match self
                        .handle_bridge_rpc_reply_command(&cmd.argument, mutually_authenticated)
                    {
                        Ok(()) => "OK\n".to_string(),
                        Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                    };
                    if !write_all_socket(fd, reply.as_bytes()) {
                        break;
                    }
                }
                "SUBSCRIBE" => {
                    if write_all_socket(fd, b"OK\n") {
                        self.run_subscribe_loop(fd);
                    }
                    break;
                }
                "ATTACH" => match parse_attach_argument(&cmd.argument) {
                    Err(e) => {
                        let resp = format!("ERR {}\n", sanitize_message(&e));
                        if !write_all_socket(fd, resp.as_bytes()) {
                            break;
                        }
                    }
                    Ok(req) => {
                        if !write_all_socket(fd, b"OK\n") {
                            break;
                        }
                        let remainder = reader.take_remainder();
                        self.run_attach_loop(fd, &req.session, req.cols, req.rows, remainder);
                        break;
                    }
                },
                _ => {
                    if !write_all_socket(fd, b"ERR unknown command\n") {
                        break;
                    }
                }
            }
        }
        self.remove_control_client(client_id, fd);
    }

    fn handle_sync_dns_command(&self, argument: &str) -> String {
        let mut extra = Vec::new();
        for tok in argument.split([' ', ',', '\t']) {
            if tok.is_empty() {
                continue;
            }
            if !is_valid_ip(tok) {
                return "ERR invalid dns server\n".to_string();
            }
            extra.push(tok.to_string());
        }
        let mut rt = self.runtime.lock().unwrap();
        if !rt.config().host_pty_mode && rt.config().resolv_conf_path.is_empty() && !rt.running() {
            return "ERR container is not running\n".to_string();
        }
        match rt.sync_dns(&extra) {
            Ok(()) => "OK\n".to_string(),
            Err(e) => format!("ERR {}\n", sanitize_message(&e)),
        }
    }

    fn handle_sync_context_command(&self, argument: &str) -> String {
        let req = match parse_sync_context(argument) {
            Ok(r) => r,
            Err(e) => return format!("ERR {}\n", sanitize_message(&e)),
        };
        let mut rt = self.runtime.lock().unwrap();
        if !rt.config().host_pty_mode && rt.config().context_home_path.is_empty() && !rt.running() {
            return "ERR container is not running\n".to_string();
        }
        match rt.sync_context(&req.content) {
            Ok(()) => "OK\n".to_string(),
            Err(e) => format!("ERR {}\n", sanitize_message(&e)),
        }
    }

    fn handle_set_sudo_command(&self, argument: &str) -> String {
        let mut rt = self.runtime.lock().unwrap();
        match argument {
            "on" => rt.set_allow_sudo(true),
            "off" => rt.set_allow_sudo(false),
            "status" => {}
            _ => return "ERR expected on, off or status\n".to_string(),
        }
        let configured = rt.allow_sudo();
        let active = rt.active_allow_sudo();
        let restart_required = !rt.config().host_pty_mode && rt.running() && active != configured;
        drop(rt);
        self.invalidate_kit_probe_cache();
        format!(
            "OK {{\"allow_sudo\":{},\"active_allow_sudo\":{},\"restart_required\":{}}}\n",
            json_bool(configured),
            json_bool(active),
            json_bool(restart_required)
        )
    }

    fn handle_resize_rootfs_command(&self, argument: &str) -> String {
        let words = split_whitespace(argument);
        if words.len() != 1 {
            return format!(
                "ERR expected RESIZE_ROOTFS <target_mb> from 1 to {MAX_ROOTFS_TARGET_MB}\n"
            );
        }
        let Some(target_mb) = parse_bounded_unsigned(words[0], MAX_ROOTFS_TARGET_MB) else {
            return format!(
                "ERR expected RESIZE_ROOTFS <target_mb> from 1 to {MAX_ROOTFS_TARGET_MB}\n"
            );
        };
        if target_mb == 0 {
            return format!(
                "ERR expected RESIZE_ROOTFS <target_mb> from 1 to {MAX_ROOTFS_TARGET_MB}\n"
            );
        }
        let _mutation = match self.begin_mutation() {
            Ok(m) => m,
            Err(e) => return format!("ERR {}\n", sanitize_message(&e)),
        };
        let cfg = {
            let mut rt = self.runtime.lock().unwrap();
            if !rt.config().host_pty_mode && rt.running() {
                return "ERR stop container before resizing rootfs\n".to_string();
            }
            rt.config().clone()
        };
        let target_bytes = target_mb * 1024 * 1024;
        let outcome = resize_rootfs_image_detached(&cfg, target_bytes);
        {
            let mut rt = self.runtime.lock().unwrap();
            rt.apply_resize_outcome(&outcome);
        }
        match outcome.result {
            Ok(usage) => format!(
                "OK {{\"rootfs_total_bytes\":{},\"rootfs_used_bytes\":-1,\"rootfs_free_bytes\":-1,\"rootfs_image_bytes\":{},\"data_free_bytes\":{}}}\n",
                usage.total_bytes, usage.image_bytes, usage.data_free_bytes
            ),
            Err(e) => format!("ERR {}\n", sanitize_message(&e)),
        }
    }

    fn maybe_schedule_periodic_workspace_snapshot(self: &Arc<Self>) {
        if self.config.runtime.host_pty_mode || self.stop_requested.load(Ordering::Relaxed) {
            return;
        }
        let is_running = *self.phase.lock().unwrap() == DaemonPhase::Running;
        if !is_running {
            return;
        }
        let now = monotonic_ms_now();
        let start_gen = {
            let mut ws = self.workspace_state.lock().unwrap();
            if ws.periodic_in_flight
                || now.saturating_sub(ws.last_periodic_capture_ms) < WORKSPACE_PERIODIC_INTERVAL_MS
            {
                return;
            }
            ws.periodic_in_flight = true;
            ws.last_periodic_capture_ms = now;
            ws.generation
        };
        let this = Arc::clone(self);
        match thread::Builder::new()
            .name("pockd-ws".to_string())
            .spawn(move || {
                if let Err(err) =
                    this.capture_and_persist_workspace("", &[], None, false, Some(start_gen))
                {
                    eprintln!("pockd: periodic workspace snapshot failed: {err}");
                }
                this.workspace_state.lock().unwrap().periodic_in_flight = false;
            }) {
            Ok(handle) => {
                self.workers.lock().unwrap().push(handle);
            }
            Err(err) => {
                eprintln!("pockd: cannot spawn workspace snapshot thread: {err}");
                self.workspace_state.lock().unwrap().periodic_in_flight = false;
            }
        }
    }

    fn capture_workspace_before_stop(&self) {
        if self.config.runtime.host_pty_mode {
            return;
        }
        let running = self.runtime.lock().unwrap().running();
        if !running {
            return;
        }
        if let Err(err) = self.capture_and_persist_workspace("", &[], None, true, None) {
            eprintln!("pockd: pre-stop workspace snapshot failed: {err}");
        }
    }

    fn handle_rename_session_command(
        &self,
        argument: &str,
        mutually_authenticated: bool,
    ) -> String {
        if !mutually_authenticated {
            return "ERR mutual authentication required for rename session\n".to_string();
        }
        let words = split_whitespace(argument);
        if words.len() != 2 {
            return "ERR expected RENAME_SESSION <old> <new>\n".to_string();
        }
        let old_name = words[0];
        let new_name = words[1];
        if !is_valid_session_name(old_name) || !is_valid_session_name(new_name) {
            return "ERR invalid session name\n".to_string();
        }
        if old_name == new_name {
            return "ERR session name is unchanged\n".to_string();
        }
        if self.sessions.lock().unwrap().contains_key(new_name) {
            return "ERR session already exists\n".to_string();
        }
        let ctx = self.runtime.lock().unwrap().workspace_snapshot_context();
        if let Err(e) = rename_session_detached(&ctx, old_name, new_name) {
            return format!("ERR {}\n", sanitize_message(&e));
        }
        {
            let mut sessions = self.sessions.lock().unwrap();
            if let Some(mut info) = sessions.remove(old_name) {
                info.name = new_name.to_string();
                sessions.insert(new_name.to_string(), info);
            }
        }
        {
            let attaches = self.active_attaches.lock().unwrap();
            for name_arc in attaches.values() {
                let mut current = name_arc.lock().unwrap();
                if *current == old_name {
                    *current = new_name.to_string();
                }
            }
        }
        {
            let _io_guard = self.workspace_io_mutex.lock().unwrap();
            let snapshot_to_save = {
                let mut ws = self.workspace_state.lock().unwrap();
                ws.preferred_order.retain(|entry| entry != new_name);
                for entry in &mut ws.preferred_order {
                    if entry == old_name {
                        *entry = new_name.to_string();
                    }
                }
                if ws.preferred_active == old_name {
                    ws.preferred_active = new_name.to_string();
                }
                ws.tab_colors.remove(new_name);
                if let Some(color) = ws.tab_colors.remove(old_name) {
                    ws.tab_colors.insert(new_name.to_string(), color);
                }
                if let Some(ref mut snap) = ws.last_snapshot {
                    snap.tabs.retain(|tab| tab.session != new_name);
                    if snap.active_tab == old_name {
                        snap.active_tab = new_name.to_string();
                    }
                    for tab in &mut snap.tabs {
                        if tab.session == old_name {
                            tab.session = new_name.to_string();
                        }
                    }
                }
                ws.generation = ws.generation.wrapping_add(1);
                ws.last_snapshot.clone()
            };
            if let Some(ref snap) = snapshot_to_save {
                let mut ws = self.workspace_state.lock().unwrap();
                if save_workspace_snapshot(&self.config.state_dir, snap).is_ok() {
                    ws.last_persisted_ms = monotonic_ms_now();
                } else {
                    ws.last_persisted_ms = 0;
                }
            }
        }
        format!(
            "OK {{\"old\":{},\"name\":{}}}\n",
            json_quote(old_name),
            json_quote(new_name)
        )
    }

    fn capture_and_persist_workspace(
        &self,
        active_override: &str,
        order_override: &[String],
        colors_override: Option<&BTreeMap<String, String>>,
        force_write: bool,
        expected_periodic_gen: Option<u64>,
    ) -> Result<WorkspaceSnapshot, String> {
        let (active_tab, tab_order, tab_colors, prev_snapshot) = {
            let mut ws = self.workspace_state.lock().unwrap();
            if expected_periodic_gen.is_none() {
                if !active_override.is_empty() {
                    ws.preferred_active = active_override.to_string();
                }
                if !order_override.is_empty() {
                    ws.preferred_order = order_override.to_vec();
                }
                if let Some(colors) = colors_override {
                    ws.tab_colors.clear();
                    for (name, color) in colors {
                        if !color.is_empty() {
                            ws.tab_colors.insert(name.clone(), color.clone());
                        }
                    }
                }
                ws.generation = ws.generation.wrapping_add(1);
            }
            (
                ws.preferred_active.clone(),
                ws.preferred_order.clone(),
                ws.tab_colors.clone(),
                ws.last_snapshot.clone(),
            )
        };
        let known_sessions: Vec<String> = self.sessions.lock().unwrap().keys().cloned().collect();
        let ctx = self.runtime.lock().unwrap().workspace_snapshot_context();
        if !ctx.config.host_pty_mode && !ctx.running {
            return Err("container is not running".to_string());
        }
        let abort_flag = AtomicBool::new(false);
        let stop_ref = if expected_periodic_gen.is_some() {
            &self.stop_requested
        } else {
            &abort_flag
        };
        let captured = capture_workspace_snapshot_detached(
            &ctx,
            &active_tab,
            &tab_order,
            &known_sessions,
            stop_ref,
        );
        let Some(mut snap) = captured else {
            return Ok(prev_snapshot.unwrap_or_default());
        };
        if snap.tabs.is_empty() {
            return Ok(prev_snapshot.unwrap_or_default());
        }
        for tab in &mut snap.tabs {
            if let Some(color) = tab_colors.get(&tab.session) {
                tab.color = color.clone();
            }
        }
        fit_snapshot_to_wire_limit(&mut snap);

        let _io_guard = self.workspace_io_mutex.lock().unwrap();
        if let Some(expected_gen) = expected_periodic_gen {
            if self.stop_requested.load(Ordering::Relaxed)
                || *self.phase.lock().unwrap() != DaemonPhase::Running
            {
                return Ok(snap);
            }
            let current_gen = self.workspace_state.lock().unwrap().generation;
            if current_gen != expected_gen {
                return Ok(snap);
            }
        }
        let changed = {
            let ws = self.workspace_state.lock().unwrap();
            ws.last_snapshot
                .as_ref()
                .map(|prev| !snapshots_semantically_equal(prev, &snap))
                .unwrap_or(true)
        };
        if force_write || changed {
            save_workspace_snapshot(&self.config.state_dir, &snap)?;
        }
        {
            let mut ws = self.workspace_state.lock().unwrap();
            if expected_periodic_gen.is_none() {
                ws.preferred_order = snap.tabs.iter().map(|t| t.session.clone()).collect();
                ws.preferred_active = snap.active_tab.clone();
            }
            if colors_override.is_none() {
                ws.tab_colors
                    .retain(|name, _| snap.tabs.iter().any(|t| t.session == *name));
            }
            ws.last_snapshot = Some(snap.clone());
            ws.last_persisted_ms = monotonic_ms_now();
        }
        Ok(snap)
    }

    fn handle_workspace_snapshot_command(
        &self,
        argument: &str,
        mutually_authenticated: bool,
    ) -> String {
        if !mutually_authenticated {
            return "ERR mutual authentication required for workspace snapshot\n".to_string();
        }
        let action = match parse_snapshot_action(argument) {
            Ok(a) => a,
            Err(e) => return format!("ERR {}\n", sanitize_message(&e)),
        };
        match action {
            WorkspaceSnapshotAction::Get => {
                let _io_guard = self.workspace_io_mutex.lock().unwrap();
                let loaded = match load_workspace_snapshot(&self.config.state_dir) {
                    Ok(opt) => opt.unwrap_or_default(),
                    Err(e) => return format!("ERR {}\n", sanitize_message(&e)),
                };
                if !loaded.tabs.is_empty() {
                    self.workspace_state.lock().unwrap().last_snapshot = Some(loaded.clone());
                }
                format!("OK {}\n", serialize_snapshot(&loaded))
            }
            WorkspaceSnapshotAction::Save {
                active_tab,
                tab_order,
                tab_colors,
            } => {
                match self.capture_and_persist_workspace(
                    &active_tab,
                    &tab_order,
                    tab_colors.as_ref(),
                    true,
                    None,
                ) {
                    Ok(snap) => format!("OK {}\n", serialize_snapshot(&snap)),
                    Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                }
            }
            WorkspaceSnapshotAction::Clear => {
                let _io_guard = self.workspace_io_mutex.lock().unwrap();
                match clear_workspace_snapshot(&self.config.state_dir) {
                    Ok(()) => {
                        let mut ws = self.workspace_state.lock().unwrap();
                        ws.last_snapshot = None;
                        ws.preferred_order.clear();
                        ws.preferred_active.clear();
                        ws.tab_colors.clear();
                        ws.last_persisted_ms = 0;
                        ws.generation = ws.generation.wrapping_add(1);
                        "OK {\"cleared\":true}\n".to_string()
                    }
                    Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                }
            }
        }
    }

    fn handle_workspace_restore_command(
        &self,
        argument: &str,
        mutually_authenticated: bool,
    ) -> String {
        if !mutually_authenticated {
            return "ERR mutual authentication required for workspace restore\n".to_string();
        }
        let include_scrollback = match parse_restore_options(argument) {
            Ok(v) => v,
            Err(e) => return format!("ERR {}\n", sanitize_message(&e)),
        };
        let _mutation = match self.begin_mutation() {
            Ok(m) => m,
            Err(e) => return format!("ERR {}\n", sanitize_message(&e)),
        };
        let snap = {
            let _io_guard = self.workspace_io_mutex.lock().unwrap();
            match load_workspace_snapshot(&self.config.state_dir) {
                Ok(Some(s)) => s,
                Ok(None) => return format!("OK {}\n", serialize_restore_reply(&[], "")),
                Err(e) => return format!("ERR {}\n", sanitize_message(&e)),
            }
        };
        let ctx = self.runtime.lock().unwrap().workspace_snapshot_context();
        if !ctx.config.host_pty_mode && !ctx.running {
            return "ERR container is not running\n".to_string();
        }
        let restored = match restore_workspace_tabs_detached(&ctx, &snap, include_scrollback) {
            Ok(tabs) => tabs,
            Err(e) => return format!("ERR {}\n", sanitize_message(&e)),
        };
        {
            let mut sessions = self.sessions.lock().unwrap();
            for tab in &restored {
                sessions.entry(tab.session.clone()).or_insert(SessionInfo {
                    name: tab.session.clone(),
                    clients: 0,
                    cols: 80,
                    rows: 24,
                    activity_epoch: 0,
                });
            }
        }
        let active_tab = if !snap.active_tab.is_empty()
            && restored.iter().any(|t| t.session == snap.active_tab)
        {
            snap.active_tab.clone()
        } else {
            restored
                .first()
                .map(|t| t.session.clone())
                .unwrap_or_default()
        };
        {
            let mut ws = self.workspace_state.lock().unwrap();
            ws.preferred_order = restored.iter().map(|t| t.session.clone()).collect();
            ws.preferred_active = active_tab.clone();
            ws.tab_colors = restored
                .iter()
                .filter(|t| !t.color.is_empty())
                .map(|t| (t.session.clone(), t.color.clone()))
                .collect();
            ws.generation = ws.generation.wrapping_add(1);
        }
        format!("OK {}\n", serialize_restore_reply(&restored, &active_tab))
    }

    fn handle_handoff_write_command(
        &self,
        fd: i32,
        reader: &mut LineReader,
        argument: &str,
        mutually_authenticated: bool,
    ) -> bool {
        if !mutually_authenticated {
            reject_and_drain(
                fd,
                "ERR mutual authentication required for handoff write\n",
                UPDATE_REJECT_DRAIN_BYTES,
                UPDATE_REJECT_DRAIN_MS,
                true,
            );
            return false;
        }
        let req = match parse_handoff_write(argument) {
            Ok(r) => r,
            Err(e) => {
                reject_and_drain(
                    fd,
                    &format!("ERR {}\n", sanitize_message(&e)),
                    UPDATE_REJECT_DRAIN_BYTES,
                    UPDATE_REJECT_DRAIN_MS,
                    true,
                );
                return false;
            }
        };
        let allowed = self
            .rate_limiters
            .lock()
            .unwrap()
            .handoff_write
            .try_consume(monotonic_ms_now());
        if !allowed {
            reject_and_drain(
                fd,
                "ERR handoff rate limit exceeded\n",
                UPDATE_REJECT_DRAIN_BYTES,
                UPDATE_REJECT_DRAIN_MS,
                true,
            );
            return false;
        }
        let can_write = {
            let mut rt = self.runtime.lock().unwrap();
            !rt.config().context_home_path.is_empty()
                || (!rt.config().host_pty_mode && rt.running())
        };
        if !can_write {
            reject_and_drain(
                fd,
                "ERR container is not running\n",
                UPDATE_REJECT_DRAIN_BYTES,
                UPDATE_REJECT_DRAIN_MS,
                true,
            );
            return false;
        }

        let mut prefill = reader.take_remainder();
        let body = match read_exact_with_timeout(
            fd,
            &mut prefill,
            req.size,
            HANDOFF_BODY_READ_TIMEOUT_MS,
            &self.stop_requested,
        ) {
            ExactReadResult::Ok(b) => b,
            ExactReadResult::Timeout | ExactReadResult::Closed => {
                let _ = write_all_socket(fd, b"ERR cannot read the handoff body from the client\n");
                return false;
            }
        };
        if !reader.restore_remainder(prefill) {
            let _ = write_all_socket(
                fd,
                b"ERR pipelined command exceeds the control line limit\n",
            );
            return false;
        }

        let (write_res, guest_path) = {
            let mut rt = self.runtime.lock().unwrap();
            let still_ready = !rt.config().context_home_path.is_empty()
                || (!rt.config().host_pty_mode && rt.running());
            if !still_ready {
                (
                    Err("container is not running".to_string()),
                    rt.handoff_file_path(&req.file_name),
                )
            } else {
                (
                    rt.write_handoff_file(&req.file_name, &body),
                    rt.handoff_file_path(&req.file_name),
                )
            }
        };
        match write_res {
            Ok(()) => {
                let resp = format!(
                    "OK {{\"path\":{},\"bytes\":{}}}\n",
                    json_quote(&guest_path),
                    body.len()
                );
                write_all_socket(fd, resp.as_bytes())
            }
            Err(e) => {
                let resp = format!("ERR {}\n", sanitize_message(&e));
                write_all_socket(fd, resp.as_bytes())
            }
        }
    }

    fn handle_self_update_command(
        &self,
        fd: i32,
        reader: &mut LineReader,
        argument: &str,
        mutually_authenticated: bool,
    ) {
        let reject = |msg: &str, drain: bool| {
            let line = format!("ERR {}\n", sanitize_message(msg));
            reject_and_drain(
                fd,
                &line,
                UPDATE_REJECT_DRAIN_BYTES,
                UPDATE_REJECT_DRAIN_MS,
                drain,
            );
        };

        if !mutually_authenticated {
            reject("mutual authentication required for self-update", true);
            return;
        }
        let words = split_whitespace(argument);
        if words.len() != 2 {
            reject(
                "expected SELF_UPDATE <binary_size> <sig_size> within the size limits",
                true,
            );
            return;
        }
        let (Some(binary_size), Some(sig_size)) = (
            parse_bounded_unsigned(words[0], MAX_UPDATE_BINARY_BYTES as u64),
            parse_bounded_unsigned(words[1], MAX_UPDATE_SIGNATURE_BYTES as u64),
        ) else {
            reject(
                "expected SELF_UPDATE <binary_size> <sig_size> within the size limits",
                true,
            );
            return;
        };
        if (sig_size as usize) < MIN_UPDATE_SIGNATURE_BYTES {
            reject("the update manifest size is out of range", true);
            return;
        }
        if (binary_size as usize) < minimum_binary_bytes() {
            reject("the update binary size is out of range", true);
            return;
        }
        if !self_update_supported(&self.config.state_dir, &self.self_exe_path) {
            reject("self-update not supported on this installation", true);
            return;
        }
        let _mutation = match self.begin_mutation() {
            Ok(m) => m,
            Err(e) => {
                reject(&e, true);
                return;
            }
        };

        let mut prefill = reader.take_remainder();
        let raw_manifest = match read_exact_with_timeout(
            fd,
            &mut prefill,
            sig_size as usize,
            UPDATE_MANIFEST_READ_TIMEOUT_MS as i64,
            &self.stop_requested,
        ) {
            ExactReadResult::Ok(b) => b,
            ExactReadResult::Timeout | ExactReadResult::Closed => {
                reject("cannot read the update manifest from the client", false);
                return;
            }
        };
        let manifest = match parse_manifest(&raw_manifest) {
            Ok(m) => m,
            Err(e) => {
                reject(&e, true);
                return;
            }
        };
        if manifest.arch != expected_arch() {
            reject(
                &format!(
                    "the update manifest targets arch {} instead of {}",
                    manifest.arch,
                    expected_arch()
                ),
                true,
            );
            return;
        }
        if manifest.size != binary_size {
            reject(
                &format!(
                    "the update manifest declares {} bytes instead of {binary_size}",
                    manifest.size
                ),
                true,
            );
            return;
        }
        if compare_semver(&manifest.version, DAEMON_VERSION) <= 0 {
            reject(
                &format!(
                    "the update version {} is not newer than {DAEMON_VERSION}",
                    manifest.version
                ),
                true,
            );
            return;
        }
        if !ed25519_verify(
            &self.update_public_key,
            &manifest.signed_payload,
            &manifest.signature,
        ) {
            reject(
                "the update manifest signature does not match the pinned release key",
                true,
            );
            return;
        }

        let (staged_fd, staged_path) = match create_staged_file(&self.config.state_dir) {
            Ok(v) => v,
            Err(e) => {
                reject(&e, true);
                return;
            }
        };
        let unlink_staged = |path: &str| {
            if let Ok(c) = CString::new(path) {
                unsafe { libc::unlink(c.as_ptr()) };
            }
        };

        let mut hasher = Sha256::new();
        let mut head = Vec::with_capacity(UPDATE_HEADER_PROBE_BYTES);
        let mut written_total: u64 = 0;
        let deadline = monotonic_ms_now() + UPDATE_STREAM_TIMEOUT_MS as i64;
        let mut chunk_buf = [0u8; 65536];

        let write_staged = |bytes: &[u8],
                            hasher: &mut Sha256,
                            head: &mut Vec<u8>,
                            written_total: &mut u64|
         -> Result<(), String> {
            hasher.update(bytes);
            if head.len() < UPDATE_HEADER_PROBE_BYTES {
                let take = (UPDATE_HEADER_PROBE_BYTES - head.len()).min(bytes.len());
                head.extend_from_slice(&bytes[..take]);
            }
            let mut pos = 0usize;
            while pos < bytes.len() {
                let n = unsafe {
                    libc::write(
                        staged_fd,
                        bytes[pos..].as_ptr() as *const libc::c_void,
                        bytes.len() - pos,
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(format!("cannot write the staged update binary: {err}"));
                }
                pos += n as usize;
            }
            *written_total += bytes.len() as u64;
            Ok(())
        };

        if !prefill.is_empty() {
            let take = prefill.len().min(binary_size as usize);
            if let Err(e) =
                write_staged(&prefill[..take], &mut hasher, &mut head, &mut written_total)
            {
                unsafe { libc::close(staged_fd) };
                unlink_staged(&staged_path);
                reject(&e, true);
                return;
            }
        }

        while written_total < binary_size {
            if self.stop_requested.load(Ordering::Relaxed) {
                unsafe { libc::close(staged_fd) };
                unlink_staged(&staged_path);
                return;
            }
            let rem = deadline - monotonic_ms_now();
            if rem <= 0 {
                unsafe { libc::close(staged_fd) };
                unlink_staged(&staged_path);
                reject("timed out while receiving the update binary", false);
                return;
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
                unsafe { libc::close(staged_fd) };
                unlink_staged(&staged_path);
                reject(
                    "the client closed the connection while sending the update binary",
                    false,
                );
                return;
            }
            if rc == 0 {
                continue;
            }
            let want = ((binary_size - written_total) as usize).min(chunk_buf.len());
            let n = unsafe { libc::recv(fd, chunk_buf.as_mut_ptr() as *mut libc::c_void, want, 0) };
            if n < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                unsafe { libc::close(staged_fd) };
                unlink_staged(&staged_path);
                reject(
                    "the client closed the connection while sending the update binary",
                    false,
                );
                return;
            }
            if n == 0 {
                unsafe { libc::close(staged_fd) };
                unlink_staged(&staged_path);
                reject(
                    "the client closed the connection while sending the update binary",
                    false,
                );
                return;
            }
            if let Err(e) = write_staged(
                &chunk_buf[..n as usize],
                &mut hasher,
                &mut head,
                &mut written_total,
            ) {
                unsafe { libc::close(staged_fd) };
                unlink_staged(&staged_path);
                reject(&e, true);
                return;
            }
        }

        let digest = hasher.finalize();
        if digest.as_slice() != manifest.sha256.as_slice() {
            unsafe { libc::close(staged_fd) };
            unlink_staged(&staged_path);
            reject(
                "the update binary does not match the sha256 in the manifest",
                false,
            );
            return;
        }
        if !has_expected_executable_header(&head) {
            unsafe { libc::close(staged_fd) };
            unlink_staged(&staged_path);
            reject(
                "the update binary is not a native executable for this platform",
                false,
            );
            return;
        }
        if unsafe { libc::fchmod(staged_fd, 0o700) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(staged_fd) };
            unlink_staged(&staged_path);
            reject(
                &format!("cannot make the staged update binary executable: {err}"),
                false,
            );
            return;
        }
        if unsafe { libc::fsync(staged_fd) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(staged_fd) };
            unlink_staged(&staged_path);
            reject(
                &format!("cannot flush the staged update binary: {err}"),
                false,
            );
            return;
        }
        unsafe { libc::close(staged_fd) };

        if let Err(e) = probe_staged_binary(&staged_path, &manifest.version) {
            unlink_staged(&staged_path);
            reject(&e, false);
            return;
        }

        self.stop_container_under_mutation();

        let verified_fd = match install_staged_binary(
            &staged_path,
            &self.self_exe_path,
            &self.config.state_dir,
        ) {
            Ok(vfd) => vfd,
            Err(e) => {
                unlink_staged(&staged_path);
                reject(&e, false);
                return;
            }
        };

        {
            let mut reexec = self.reexec_state.lock().unwrap();
            reexec.0 = self.self_exe_path.clone();
            reexec.1 = verified_fd;
        }
        let ok = format!(
            "OK {{\"version\":{},\"restarting\":true}}\n",
            json_quote(&manifest.version)
        );
        let _ = write_all_socket(fd, ok.as_bytes());
        std::mem::forget(_mutation);
        self.request_stop();
    }

    fn run_subscribe_loop(&self, fd: i32) {
        let Some(sub) = self.event_bus.subscribe() else {
            return;
        };
        let mut last_ping_ms = monotonic_ms_now();
        let mut discard = [0u8; 512];
        while !self.stop_requested.load(Ordering::Relaxed) {
            for event in sub.pop_all() {
                let line = format!("{event}\n");
                if !write_all_socket(fd, line.as_bytes()) {
                    self.event_bus.unsubscribe(sub.id());
                    return;
                }
            }
            let now = monotonic_ms_now();
            if now - last_ping_ms >= SUBSCRIBER_HEARTBEAT_SEC * 1000 {
                last_ping_ms = now;
                let ping = format!("{{\"event\":\"ping\",\"ts\":{}}}\n", epoch_seconds_now());
                if !write_all_socket(fd, ping.as_bytes()) {
                    break;
                }
            }
            let mut pfds = [
                libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: sub.wake_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 1000) };
            if rc < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if rc == 0 {
                continue;
            }
            if (pfds[1].revents & libc::POLLIN) != 0 {
                sub.drain_wake_pipe();
            }
            if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                break;
            }
            if (pfds[0].revents & libc::POLLIN) != 0 {
                let n = unsafe {
                    libc::recv(
                        fd,
                        discard.as_mut_ptr() as *mut libc::c_void,
                        discard.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n == 0 {
                    break;
                }
                if n < 0 {
                    let e = std::io::Error::last_os_error().raw_os_error();
                    if e != Some(libc::EAGAIN)
                        && e != Some(libc::EWOULDBLOCK)
                        && e != Some(libc::EINTR)
                    {
                        break;
                    }
                }
            }
        }
        self.event_bus.unsubscribe(sub.id());
    }

    fn register_session(&self, name: &str, cols: u16, rows: u16) {
        let mut sessions = self.sessions.lock().unwrap();
        sessions
            .entry(name.to_string())
            .and_modify(|s| {
                s.clients += 1;
                s.cols = cols;
                s.rows = rows;
            })
            .or_insert(SessionInfo {
                name: name.to_string(),
                clients: 1,
                cols,
                rows,
                activity_epoch: 0,
            });
        drop(sessions);
        let mut ws = self.workspace_state.lock().unwrap();
        ws.preferred_active = name.to_string();
        if !ws.preferred_order.iter().any(|n| n == name) {
            ws.preferred_order.push(name.to_string());
        }
        ws.generation = ws.generation.wrapping_add(1);
    }

    fn update_session_size(&self, name: &str, cols: u16, rows: u16) {
        if let Some(s) = self.sessions.lock().unwrap().get_mut(name) {
            s.cols = cols;
            s.rows = rows;
        }
    }

    fn unregister_session(&self, name: &str, keep_detached: bool) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(s) = sessions.get_mut(name) {
            s.clients = s.clients.saturating_sub(1);
            if s.clients == 0 && !keep_detached {
                sessions.remove(name);
            }
        }
    }

    fn run_attach_loop(
        &self,
        client_fd: i32,
        session_name: &str,
        cols: u16,
        rows: u16,
        initial_remainder: Vec<u8>,
    ) {
        let spawn_res = self
            .runtime
            .lock()
            .unwrap()
            .spawn_session(session_name, cols, rows);
        let pty = match spawn_res {
            Ok(p) => p,
            Err(err) => {
                let frame = encode_error_frame(&sanitize_message(&err));
                let _ = write_all_socket(client_fd, &frame);
                return;
            }
        };
        set_nonblocking(pty.master_fd, true);
        self.register_session(session_name, cols, rows);
        let attach_id = self.next_attach_id.fetch_add(1, Ordering::Relaxed);
        let tracked_name = Arc::new(Mutex::new(session_name.to_string()));
        self.active_attaches
            .lock()
            .unwrap()
            .insert(attach_id, Arc::clone(&tracked_name));

        let mut frame_buf = initial_remainder;
        let mut pty_write_queue: VecDeque<u8> = VecDeque::new();
        let mut client_alive = true;
        let mut child_alive = true;
        let mut last_hb_ms = monotonic_ms_now();
        let mut pty_read_buf = [0u8; PTY_CHUNK_SIZE];
        let mut sock_read_buf = [0u8; 16384];

        let process_frames = |frame_buf: &mut Vec<u8>,
                              pty_write_queue: &mut VecDeque<u8>,
                              client_alive: &mut bool| {
            let mut decoded = Frame::default();
            loop {
                match decode_frame(frame_buf, &mut decoded) {
                    FrameDecodeStatus::Ok => match decoded.frame_type {
                        FrameType::Data => {
                            pty_write_queue.extend(&decoded.payload);
                        }
                        FrameType::Resize => {
                            if let Some((c, r)) = parse_resize_payload(&decoded.payload) {
                                let _ = set_window_size(pty.master_fd, c, r);
                                let current_name = tracked_name.lock().unwrap().clone();
                                self.update_session_size(&current_name, c, r);
                            }
                        }
                        FrameType::Heartbeat => {
                            let hb = encode_heartbeat_frame();
                            if !write_all_socket(client_fd, &hb) {
                                *client_alive = false;
                                break;
                            }
                        }
                        FrameType::Exit | FrameType::Error => {
                            *client_alive = false;
                            break;
                        }
                    },
                    FrameDecodeStatus::NeedMore => {
                        if frame_buf.len() > 5 + MAX_FRAME_PAYLOAD {
                            let ef = encode_error_frame("frame buffer overflow");
                            let _ = write_all_socket(client_fd, &ef);
                            *client_alive = false;
                        }
                        break;
                    }
                    FrameDecodeStatus::InvalidType | FrameDecodeStatus::PayloadTooLarge => {
                        let ef = encode_error_frame("malformed frame");
                        let _ = write_all_socket(client_fd, &ef);
                        *client_alive = false;
                        break;
                    }
                }
            }
        };

        process_frames(&mut frame_buf, &mut pty_write_queue, &mut client_alive);

        while client_alive && child_alive && !self.stop_requested.load(Ordering::Relaxed) {
            let mut client_events: i16 = 0;
            if pty_write_queue.len() < PTY_WRITE_QUEUE_LIMIT {
                client_events |= libc::POLLIN;
            }
            let mut pty_events: i16 = libc::POLLIN;
            if !pty_write_queue.is_empty() {
                pty_events |= libc::POLLOUT;
            }
            let mut pfds = [
                libc::pollfd {
                    fd: client_fd,
                    events: client_events,
                    revents: 0,
                },
                libc::pollfd {
                    fd: pty.master_fd,
                    events: pty_events,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 250) };
            if rc < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }

            if (pfds[1].revents & libc::POLLOUT) != 0 && !pty_write_queue.is_empty() {
                let (slice, _) = pty_write_queue.as_slices();
                if !slice.is_empty() {
                    let n = unsafe {
                        libc::write(
                            pty.master_fd,
                            slice.as_ptr() as *const libc::c_void,
                            slice.len(),
                        )
                    };
                    if n > 0 {
                        pty_write_queue.drain(0..n as usize);
                    } else if n < 0 {
                        let e = std::io::Error::last_os_error().raw_os_error();
                        if e != Some(libc::EAGAIN)
                            && e != Some(libc::EWOULDBLOCK)
                            && e != Some(libc::EINTR)
                        {
                            child_alive = false;
                        }
                    }
                }
            }

            if (pfds[1].revents & libc::POLLIN) != 0 {
                let n = unsafe {
                    libc::read(
                        pty.master_fd,
                        pty_read_buf.as_mut_ptr() as *mut libc::c_void,
                        pty_read_buf.len(),
                    )
                };
                if n > 0 {
                    let frame = encode_data_frame(&pty_read_buf[..n as usize]);
                    if !write_all_socket(client_fd, &frame) {
                        client_alive = false;
                    }
                } else if n == 0 {
                    child_alive = false;
                } else {
                    let e = std::io::Error::last_os_error().raw_os_error();
                    if e != Some(libc::EAGAIN)
                        && e != Some(libc::EWOULDBLOCK)
                        && e != Some(libc::EINTR)
                    {
                        child_alive = false;
                    }
                }
            } else if (pfds[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                child_alive = false;
            }

            if client_alive && (pfds[0].revents & libc::POLLIN) != 0 {
                let n = unsafe {
                    libc::recv(
                        client_fd,
                        sock_read_buf.as_mut_ptr() as *mut libc::c_void,
                        sock_read_buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n > 0 {
                    frame_buf.extend_from_slice(&sock_read_buf[..n as usize]);
                    process_frames(&mut frame_buf, &mut pty_write_queue, &mut client_alive);
                } else if n == 0 {
                    client_alive = false;
                } else {
                    let e = std::io::Error::last_os_error().raw_os_error();
                    if e != Some(libc::EAGAIN)
                        && e != Some(libc::EWOULDBLOCK)
                        && e != Some(libc::EINTR)
                    {
                        client_alive = false;
                    }
                }
            } else if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                client_alive = false;
            }

            if client_alive && child_alive {
                let now = monotonic_ms_now();
                if now - last_hb_ms >= ATTACH_HEARTBEAT_SEC * 1000 {
                    last_hb_ms = now;
                    let hb = encode_heartbeat_frame();
                    if !write_all_socket(client_fd, &hb) {
                        client_alive = false;
                    }
                }
            }
        }

        let mut exit_code: i32 = 0;
        if child_alive {
            drain_pty_tail(pty.master_fd, client_fd, client_alive);
            unsafe { libc::close(pty.master_fd) };
            unsafe { libc::kill(pty.pid, libc::SIGHUP) };
            if reap_child_bounded(pty.pid, 1000).is_none() {
                unsafe { libc::kill(pty.pid, libc::SIGKILL) };
                let _ = reap_child_bounded(pty.pid, 1000);
            }
        } else {
            let status = match reap_child_bounded(pty.pid, 5000) {
                Some(s) => s,
                None => {
                    unsafe { libc::kill(pty.pid, libc::SIGKILL) };
                    reap_child_bounded(pty.pid, 1000).unwrap_or(0)
                }
            };
            if libc::WIFEXITED(status) {
                exit_code = libc::WEXITSTATUS(status);
            } else if libc::WIFSIGNALED(status) {
                exit_code = 128 + libc::WTERMSIG(status);
            }
            drain_pty_tail(pty.master_fd, client_fd, client_alive);
            unsafe { libc::close(pty.master_fd) };
            if client_alive {
                let ef = encode_exit_frame(exit_code);
                let _ = write_all_socket(client_fd, &ef);
            }
        }

        self.active_attaches.lock().unwrap().remove(&attach_id);
        let final_name = tracked_name.lock().unwrap().clone();
        let keep_detached = !self.config.runtime.host_pty_mode && child_alive;
        self.unregister_session(&final_name, keep_detached);
    }
}

fn drain_pty_tail(master_fd: i32, client_fd: i32, mut send_to_client: bool) {
    let mut buf = [0u8; 8192];
    for _ in 0..16 {
        let n = unsafe { libc::read(master_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        if send_to_client {
            let frame = encode_data_frame(&buf[..n as usize]);
            if !write_all_socket(client_fd, &frame) {
                send_to_client = false;
            }
        }
    }
}

fn acquire_singleton_lock(path: &str) -> Result<i32, String> {
    let parent = parent_directory(path);
    if !ensure_directory(&parent, 0o700) {
        return Err(format!("cannot create lock directory {parent}"));
    }
    let cpath = CString::new(path).map_err(|_| format!("invalid lock path {path}"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open lock file {path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!(
            "another pockd instance already holds {path}: {err}"
        ));
    }
    let pid_line = format!("{}\n", unsafe { libc::getpid() });
    unsafe {
        let _ = libc::ftruncate(fd, 0);
        let _ = libc::lseek(fd, 0, libc::SEEK_SET);
        let _ = libc::write(fd, pid_line.as_ptr() as *const libc::c_void, pid_line.len());
    }
    Ok(fd)
}

fn release_lock_fd(fd: &mut i32) {
    if *fd >= 0 {
        unsafe {
            libc::flock(*fd, libc::LOCK_UN);
            libc::close(*fd);
        }
        *fd = -1;
    }
}
