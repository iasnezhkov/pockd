// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use pockd_crypto::self_update::{DAEMON_VERSION, RELEASE_UPDATE_PUBKEY_HEX};
use pockd_protocol::log_sink::{
    clamp_keep, clamp_max_bytes, path_collides, LOG_DEFAULT_KEEP, LOG_DEFAULT_MAX_BYTES,
    LOG_MAX_MAX_BYTES,
};
use pockd_protocol::mount_plan::{
    base_name, is_same_or_ancestor_path, join_path, parent_directory, RootfsKind,
};
use pockd_protocol::usb_policy::USB_MAX_GRANTS;
use pockd_runtime::runtime::{RuntimeConfig, DEFAULT_CONTAINER_GID, DEFAULT_CONTAINER_UID};

#[cfg(feature = "test-hooks")]
use pockd_crypto::self_update::decode_hex_lower;
#[cfg(feature = "test-hooks")]
use pockd_protocol::protocol::trim_ascii;
#[cfg(feature = "test-hooks")]
use std::ffi::CString;

pub const DEFAULT_TCP_PORT: u16 = 47351;
pub const DEFAULT_STATE_DIR: &str = "/data/local/tmp/pockd-state";

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub enable_tcp: bool,
    pub tcp_port: u16,
    pub enable_unix: bool,
    pub unix_path: String,
    pub allowed_uid: i64,
    pub token_file_path: String,
    pub strict_token_mode: bool,
    pub port_file_path: String,
    pub state_dir: String,
    pub lock_file_path: String,
    pub auto_start: bool,
    pub log_file_path: String,
    pub log_max_bytes: usize,
    pub log_keep: i32,
    pub update_public_key_hex: String,
    pub original_args: Vec<String>,
    pub runtime: RuntimeConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            enable_tcp: true,
            tcp_port: DEFAULT_TCP_PORT,
            enable_unix: false,
            unix_path: String::new(),
            allowed_uid: -1,
            token_file_path: String::new(),
            strict_token_mode: true,
            port_file_path: String::new(),
            state_dir: DEFAULT_STATE_DIR.to_string(),
            lock_file_path: String::new(),
            auto_start: false,
            log_file_path: String::new(),
            log_max_bytes: LOG_DEFAULT_MAX_BYTES,
            log_keep: LOG_DEFAULT_KEEP,
            update_public_key_hex: RELEASE_UPDATE_PUBKEY_HEX.to_string(),
            original_args: Vec::new(),
            runtime: RuntimeConfig::default(),
        }
    }
}

pub enum CliAction {
    Run(Box<ServerConfig>),
    Exit(i32),
}

pub fn print_usage() {
    eprint!(
        "Usage: pockd [options]\n\
\n\
Control options:\n\
  --tcp <port>                 Listen on 127.0.0.1:<port> (default 47351, 0 for ephemeral)\n\
  --no-tcp                     Disable the loopback TCP listener\n\
  --unix <path>                Listen on a Unix domain socket\n\
  --allowed-uid <uid>          Restrict --unix peers to uid (root is always allowed)\n\
  --token-file <path>          Required 64-hex shared secret file (mode 0600)\n\
  --allow-loose-token-mode     Warn instead of failing when token file mode is not 0600\n\
  --port-file <path>           Write bound TCP port atomically after listen\n\
  --bridge-socket <path>       Container bridge Unix socket path\n\
  --state-dir <path>           Daemon state directory (default /data/local/tmp/pockd-state)\n\
  --log-file <path>            Redirect stdout/stderr to a bounded rotating log file\n\
  --log-max-bytes <n>          Log rotation threshold (0 disables, 65536..16777216)\n\
  --log-keep <n>               Number of rotated log generations to keep (1..3)\n\
\n\
Container options:\n\
  --rootfs-image <path>        ext4 rootfs image file\n\
  --rootfs-dir <path>          Rootfs directory (mutually exclusive with --rootfs-image)\n\
  --mount-point <path>         Rootfs mount point (default <state-dir>/root)\n\
  --distro <name>              Distro label reported in STATUS (default debian)\n\
  --shared-host <path>         Shared storage host directory\n\
  --shared-guest <path>        Shared storage guest mount target\n\
  --no-shared                  Do not bind-mount shared storage\n\
  --runtime-guest <path>       Container mount target for runtime dir (default /run/pockd)\n\
  --user <name>                Container user name (default pockd)\n\
  --home <path>                Container home directory (default /home/<user>)\n\
  --hostname <name>            Container hostname (default pockd)\n\
  --uid <uid>                  Container UID (default 6500)\n\
  --gid <gid>                  Container GID (default 6500)\n\
  --no-sudo                    Start in Lockdown mode (MS_NOSUID, zero caps, no_new_privs)\n\
  --allow-chroot-fallback      Permit chroot if pivot_root fails\n\
  --allow-degraded-ns          Permit starting without full PID/IPC/UTS namespaces\n\
  --tmux <path>                Path to tmux inside container\n\
  --login-shell <path>         Fallback login shell inside container\n\
  --resolv-path <path>         Override resolv.conf target path\n\
  --context-home <path>        Override home directory for SYNC_CONTEXT and HANDOFF_WRITE\n\
  --dns <address>              Override DNS server (repeatable)\n\
  --auto-start                 Start container automatically on daemon startup\n\
  --no-usb                     Disable USB passthrough\n\
  --usb-max-grants <n>         Maximum concurrent USB device grants (1..8)\n\
  --usb-hard-revoke            Call TIOCVHANGUP on granted serial port during revoke\n\
\n\
Testing & info:\n\
  --host-pty                   Run without a Linux container, serving --host-shell\n\
  --host-shell <path>          Shell for --host-pty mode (default /bin/sh)\n\
  -V, --version                Print daemon version and exit\n\
  -h, --help                   Print this help message and exit\n"
    );
}

fn parse_u64_strict(raw: &str, max_value: u64) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v = raw.parse::<u64>().ok()?;
    if v > max_value {
        return None;
    }
    Some(v)
}

fn parse_log_max_bytes(raw: &str) -> Option<usize> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val: u64 = 0;
    for &b in raw.as_bytes() {
        val = val
            .saturating_mul(10)
            .saturating_add((b - b'0') as u64)
            .min(LOG_MAX_MAX_BYTES as u64);
    }
    Some(clamp_max_bytes(val as usize))
}

#[cfg(feature = "test-hooks")]
fn read_test_pubkey_file(path: &str) -> Result<String, String> {
    let cpath = CString::new(path).map_err(|_| format!("cannot open {path}"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open --update-pubkey-file {path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut buf = [0u8; 255];
    let mut len = 0usize;
    while len < buf.len() {
        let n = unsafe {
            libc::read(
                fd,
                buf[len..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - len,
            )
        };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            unsafe { libc::close(fd) };
            return Err(format!("cannot read --update-pubkey-file {path}"));
        }
        if n == 0 {
            break;
        }
        len += n as usize;
    }
    unsafe { libc::close(fd) };
    let text = String::from_utf8_lossy(&buf[..len]);
    let trimmed = trim_ascii(&text);
    let mut decoded = [0u8; 32];
    if !decode_hex_lower(trimmed, &mut decoded) {
        return Err("--update-pubkey-file must hold 64 lower case hex chars".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn parse_args(args: &[String]) -> CliAction {
    let mut cfg = ServerConfig {
        original_args: args.to_vec(),
        ..Default::default()
    };
    cfg.runtime.container_uid = DEFAULT_CONTAINER_UID;
    cfg.runtime.container_gid = DEFAULT_CONTAINER_GID;

    let mut home_explicit = false;
    let mut mount_point_explicit = false;
    let mut bridge_explicit = false;
    let mut has_rootfs_image = false;
    let mut has_rootfs_dir = false;

    let mut idx = 1usize;
    while idx < args.len() {
        let opt = args[idx].as_str();
        let mut next_val = || -> Result<String, i32> {
            idx += 1;
            if idx >= args.len() {
                eprintln!("pockd: missing value for option {opt}");
                return Err(2);
            }
            Ok(args[idx].clone())
        };

        match opt {
            "-h" | "--help" => {
                print_usage();
                return CliAction::Exit(0);
            }
            "-V" | "--version" => {
                println!("pockd {DAEMON_VERSION}");
                return CliAction::Exit(0);
            }
            "--tcp" => {
                let raw = match next_val() {
                    Ok(v) => v,
                    Err(c) => return CliAction::Exit(c),
                };
                let Some(port) = parse_u64_strict(&raw, 65535) else {
                    eprintln!("pockd: invalid --tcp port {raw}");
                    return CliAction::Exit(2);
                };
                cfg.enable_tcp = true;
                cfg.tcp_port = port as u16;
            }
            "--no-tcp" => cfg.enable_tcp = false,
            "--unix" => {
                let raw = match next_val() {
                    Ok(v) => v,
                    Err(c) => return CliAction::Exit(c),
                };
                cfg.enable_unix = true;
                cfg.unix_path = raw;
            }
            "--allowed-uid" => {
                let raw = match next_val() {
                    Ok(v) => v,
                    Err(c) => return CliAction::Exit(c),
                };
                let Some(uid) = parse_u64_strict(&raw, 4_294_967_294) else {
                    eprintln!("pockd: invalid --allowed-uid {raw}");
                    return CliAction::Exit(2);
                };
                cfg.allowed_uid = uid as i64;
            }
            "--token-file" => match next_val() {
                Ok(v) => cfg.token_file_path = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--allow-loose-token-mode" => cfg.strict_token_mode = false,
            "--port-file" => match next_val() {
                Ok(v) => cfg.port_file_path = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--bridge-socket" => match next_val() {
                Ok(v) => {
                    cfg.runtime.bridge_socket_host_path = v;
                    bridge_explicit = true;
                }
                Err(c) => return CliAction::Exit(c),
            },
            "--state-dir" => match next_val() {
                Ok(v) => cfg.state_dir = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--mount-point" => match next_val() {
                Ok(v) => {
                    cfg.runtime.mount.mount_point = v;
                    mount_point_explicit = true;
                }
                Err(c) => return CliAction::Exit(c),
            },
            "--rootfs-image" => match next_val() {
                Ok(v) => {
                    cfg.runtime.mount.rootfs_kind = RootfsKind::Ext4Image;
                    cfg.runtime.mount.rootfs_path = v;
                    has_rootfs_image = true;
                }
                Err(c) => return CliAction::Exit(c),
            },
            "--rootfs-dir" => match next_val() {
                Ok(v) => {
                    cfg.runtime.mount.rootfs_kind = RootfsKind::Directory;
                    cfg.runtime.mount.rootfs_path = v;
                    has_rootfs_dir = true;
                }
                Err(c) => return CliAction::Exit(c),
            },
            "--distro" => match next_val() {
                Ok(v) => cfg.runtime.distro = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--shared-host" => match next_val() {
                Ok(v) => cfg.runtime.mount.shared_host_path = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--shared-guest" => match next_val() {
                Ok(v) => cfg.runtime.mount.shared_guest_path = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--no-shared" => cfg.runtime.mount.mount_shared = false,
            "--user" => match next_val() {
                Ok(v) => {
                    if !home_explicit {
                        cfg.runtime.container_home = format!("/home/{v}");
                    }
                    cfg.runtime.container_user = v;
                }
                Err(c) => return CliAction::Exit(c),
            },
            "--home" => match next_val() {
                Ok(v) => {
                    cfg.runtime.container_home = v;
                    home_explicit = true;
                }
                Err(c) => return CliAction::Exit(c),
            },
            "--runtime-guest" => match next_val() {
                Ok(v) => cfg.runtime.mount.runtime_guest_path = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--hostname" => match next_val() {
                Ok(v) => cfg.runtime.hostname = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--uid" => {
                let raw = match next_val() {
                    Ok(v) => v,
                    Err(c) => return CliAction::Exit(c),
                };
                let Some(uid) = parse_u64_strict(&raw, 1_000_000) else {
                    eprintln!("pockd: invalid --uid {raw}");
                    return CliAction::Exit(2);
                };
                cfg.runtime.container_uid = uid as u32;
            }
            "--gid" => {
                let raw = match next_val() {
                    Ok(v) => v,
                    Err(c) => return CliAction::Exit(c),
                };
                let Some(gid) = parse_u64_strict(&raw, 1_000_000) else {
                    eprintln!("pockd: invalid --gid {raw}");
                    return CliAction::Exit(2);
                };
                cfg.runtime.container_gid = gid as u32;
            }
            "--no-sudo" => {
                cfg.runtime.allow_sudo = false;
                cfg.runtime.mount.allow_sudo = false;
            }
            "--allow-chroot-fallback" => cfg.runtime.allow_chroot_fallback = true,
            "--allow-degraded-ns" => cfg.runtime.allow_degraded_namespaces = true,
            "--tmux" => match next_val() {
                Ok(v) => cfg.runtime.tmux_path = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--login-shell" => match next_val() {
                Ok(v) => cfg.runtime.login_shell = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--resolv-path" => match next_val() {
                Ok(v) => cfg.runtime.resolv_conf_path = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--context-home" => match next_val() {
                Ok(v) => cfg.runtime.context_home_path = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--dns" => match next_val() {
                Ok(v) => cfg.runtime.dns_override.push(v),
                Err(c) => return CliAction::Exit(c),
            },
            "--auto-start" => cfg.auto_start = true,
            "--no-usb" => cfg.runtime.usb_enabled = false,
            "--usb-max-grants" => {
                let raw = match next_val() {
                    Ok(v) => v,
                    Err(c) => return CliAction::Exit(c),
                };
                let Some(n) = parse_u64_strict(&raw, USB_MAX_GRANTS as u64) else {
                    eprintln!("pockd: invalid --usb-max-grants {raw}");
                    return CliAction::Exit(2);
                };
                if n == 0 {
                    eprintln!("pockd: invalid --usb-max-grants {raw}");
                    return CliAction::Exit(2);
                }
                cfg.runtime.usb_max_grants = n as usize;
            }
            "--usb-hard-revoke" => cfg.runtime.usb_hard_revoke = true,
            "--log-file" => match next_val() {
                Ok(v) => cfg.log_file_path = v,
                Err(c) => return CliAction::Exit(c),
            },
            "--log-max-bytes" => {
                let raw = match next_val() {
                    Ok(v) => v,
                    Err(c) => return CliAction::Exit(c),
                };
                let Some(cap) = parse_log_max_bytes(&raw) else {
                    eprintln!("pockd: invalid --log-max-bytes {raw}");
                    return CliAction::Exit(2);
                };
                cfg.log_max_bytes = cap;
            }
            "--log-keep" => {
                let raw = match next_val() {
                    Ok(v) => v,
                    Err(c) => return CliAction::Exit(c),
                };
                let Some(keep) = parse_u64_strict(&raw, 65535) else {
                    eprintln!("pockd: invalid --log-keep {raw}");
                    return CliAction::Exit(2);
                };
                cfg.log_keep = clamp_keep(keep as i32);
            }
            "--host-pty" => {
                cfg.runtime.host_pty_mode = true;
                cfg.strict_token_mode = false;
                cfg.runtime.mount.mount_shared = false;
            }
            "--host-shell" => match next_val() {
                Ok(v) => cfg.runtime.host_shell = v,
                Err(c) => return CliAction::Exit(c),
            },
            #[cfg(feature = "test-hooks")]
            "--update-pubkey-file" => {
                let raw = match next_val() {
                    Ok(v) => v,
                    Err(c) => return CliAction::Exit(c),
                };
                match read_test_pubkey_file(&raw) {
                    Ok(hex) => cfg.update_public_key_hex = hex,
                    Err(msg) => {
                        eprintln!("pockd: {msg}");
                        return CliAction::Exit(2);
                    }
                }
            }
            #[cfg(feature = "test-hooks")]
            "--usb-sysfs-root" => match next_val() {
                Ok(v) => {
                    cfg.runtime.usb_sysfs_root = v;
                    cfg.runtime.usb_enforce_sysfs_magic = false;
                }
                Err(c) => return CliAction::Exit(c),
            },
            #[cfg(feature = "test-hooks")]
            "--usb-dev-root" => match next_val() {
                Ok(v) => {
                    cfg.runtime.usb_dev_root = v;
                    cfg.runtime.usb_enforce_sysfs_magic = false;
                }
                Err(c) => return CliAction::Exit(c),
            },
            unknown => {
                eprintln!("pockd: unknown option {unknown}");
                print_usage();
                return CliAction::Exit(2);
            }
        }
        idx += 1;
    }

    if cfg.token_file_path.is_empty() {
        eprintln!("pockd: --token-file is required");
        return CliAction::Exit(2);
    }
    if !cfg.enable_tcp && !cfg.enable_unix {
        eprintln!("pockd: at least one listener (--tcp or --unix) must be enabled");
        return CliAction::Exit(2);
    }
    if has_rootfs_image && has_rootfs_dir {
        eprintln!("pockd: --rootfs-image and --rootfs-dir are mutually exclusive");
        return CliAction::Exit(2);
    }
    if !cfg.runtime.host_pty_mode && !has_rootfs_image && !has_rootfs_dir {
        eprintln!("pockd: --rootfs-image or --rootfs-dir is required unless --host-pty is set");
        return CliAction::Exit(2);
    }

    if !mount_point_explicit {
        cfg.runtime.mount.mount_point = join_path(&cfg.state_dir, "root");
    }
    if bridge_explicit {
        cfg.runtime.mount.runtime_host_path =
            parent_directory(&cfg.runtime.bridge_socket_host_path);
    } else {
        cfg.runtime.mount.runtime_host_path = join_path(&cfg.state_dir, "run");
        cfg.runtime.bridge_socket_host_path =
            join_path(&cfg.runtime.mount.runtime_host_path, "bridge.sock");
    }
    cfg.runtime.bridge_socket_guest_path = join_path(
        &cfg.runtime.mount.runtime_guest_path,
        &base_name(&cfg.runtime.bridge_socket_host_path),
    );
    if !cfg.runtime.host_pty_mode {
        cfg.lock_file_path = join_path(&cfg.state_dir, "pockd.lock");
        if is_same_or_ancestor_path(&cfg.runtime.mount.runtime_host_path, &cfg.token_file_path) {
            eprintln!("pockd: bridge runtime directory must not contain --token-file");
            return CliAction::Exit(2);
        }
        if is_same_or_ancestor_path(
            &cfg.runtime.mount.runtime_host_path,
            &cfg.runtime.mount.rootfs_path,
        ) {
            eprintln!("pockd: bridge runtime directory must not contain rootfs");
            return CliAction::Exit(2);
        }
    }
    if !cfg.log_file_path.is_empty() {
        if let Some(reason) = path_collides(
            &cfg.log_file_path,
            &cfg.runtime.mount.runtime_host_path,
            &cfg.token_file_path,
            &cfg.runtime.mount.rootfs_path,
        ) {
            eprintln!("pockd: {reason}");
            return CliAction::Exit(2);
        }
    }
    cfg.runtime.mount.container_uid = cfg.runtime.container_uid;
    cfg.runtime.mount.container_gid = cfg.runtime.container_gid;
    CliAction::Run(Box::new(cfg))
}

pub fn reconcile_sudo_argument(original_args: &[String], allow_sudo: bool) -> Vec<String> {
    let mut out: Vec<String> = original_args
        .iter()
        .filter(|a| *a != "--no-sudo")
        .cloned()
        .collect();
    if !allow_sudo {
        out.push("--no-sudo".to_string());
    }
    out
}
