// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

pub const DEFAULT_SHARED_HOST_PATH: &str = "/data/media/0/Linux";
pub const DEV_TMPFS_OPTIONS: &str = "mode=0755,size=16m";
pub const DEV_PTS_OPTIONS: &str = "newinstance,ptmxmode=0666,gid=5,mode=620";
pub const DEV_SHM_OPTIONS: &str = "mode=1777,size=256m";
pub const XDG_RUNTIME_TMPFS_SIZE: &str = "64m";
pub const DEFAULT_XDG_RUNTIME_UID: u32 = 6500;
pub const DEFAULT_XDG_RUNTIME_GID: u32 = 6500;
pub const EXT4_ROOTFS_OPTIONS: &str = "errors=remount-ro";
pub const ANDROID_MEDIA_RW_GID: u32 = 1023;
pub const ANDROID_INET_GID: u32 = 3003;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootfsKind {
    Ext4Image,
    Directory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountScope {
    Host,
    Container,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountType {
    Ext4Image,
    BindDirectory,
    RecursiveBind,
    Proc,
    Sysfs,
    DevPts,
    Tmpfs,
}

impl MountType {
    pub fn fs_type_name(self) -> &'static str {
        match self {
            Self::Ext4Image => "ext4",
            Self::BindDirectory => "bind",
            Self::RecursiveBind => "rbind",
            Self::Proc => "proc",
            Self::Sysfs => "sysfs",
            Self::DevPts => "devpts",
            Self::Tmpfs => "tmpfs",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountPlanConfig {
    pub mount_point: String,
    pub rootfs_kind: RootfsKind,
    pub rootfs_path: String,
    pub shared_host_path: String,
    pub shared_guest_path: String,
    pub runtime_host_path: String,
    pub runtime_guest_path: String,
    pub mount_shared: bool,
    pub mount_sysfs: bool,
    pub allow_sudo: bool,
    pub container_uid: u32,
    pub container_gid: u32,
}

impl Default for MountPlanConfig {
    fn default() -> Self {
        Self {
            mount_point: String::new(),
            rootfs_kind: RootfsKind::Ext4Image,
            rootfs_path: String::new(),
            shared_host_path: DEFAULT_SHARED_HOST_PATH.to_string(),
            shared_guest_path: "/home/pockd/shared".to_string(),
            runtime_host_path: String::new(),
            runtime_guest_path: "/run/pockd".to_string(),
            mount_shared: true,
            mount_sysfs: true,
            allow_sudo: true,
            container_uid: DEFAULT_XDG_RUNTIME_UID,
            container_gid: DEFAULT_XDG_RUNTIME_GID,
        }
    }
}

pub fn xdg_runtime_guest_path(uid: u32) -> String {
    format!("/run/user/{uid}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub label: String,
    pub scope: MountScope,
    pub mount_type: MountType,
    pub source: String,
    pub target: String,
    pub data: String,
    pub read_only: bool,
    pub no_suid: bool,
    pub no_dev: bool,
    pub no_exec: bool,
    pub no_atime: bool,
    pub optional: bool,
    pub create_target: bool,
}

pub fn join_path(base: &str, relative: &str) -> String {
    let mut left = base;
    while left.len() > 1 && left.ends_with('/') {
        left = &left[..left.len() - 1];
    }
    let right = relative.trim_start_matches('/');
    if right.is_empty() {
        return left.to_string();
    }
    if left.is_empty() {
        return right.to_string();
    }
    if left.ends_with('/') {
        format!("{left}{right}")
    } else {
        format!("{left}/{right}")
    }
}

pub fn parent_directory(path: &str) -> String {
    let mut trimmed = path;
    while trimmed.len() > 1 && trimmed.ends_with('/') {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    match trimmed.rfind('/') {
        None => ".".to_string(),
        Some(0) => "/".to_string(),
        Some(pos) => trimmed[..pos].to_string(),
    }
}

pub fn base_name(path: &str) -> String {
    let mut trimmed = path;
    while trimmed.len() > 1 && trimmed.ends_with('/') {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    match trimmed.rfind('/') {
        None => trimmed.to_string(),
        Some(pos) => trimmed[pos + 1..].to_string(),
    }
}

pub fn is_safe_absolute_path(path: &str) -> bool {
    if path.is_empty() || !path.starts_with('/') || path.len() > 4096 {
        return false;
    }
    if path.contains("..") {
        return false;
    }
    !path.bytes().any(|b| b < 0x20 || b == 0x7F)
}

pub fn is_same_or_ancestor_path(directory: &str, path: &str) -> bool {
    if directory.is_empty() || path.empty_compat() {
        return false;
    }
    let mut base = directory;
    while base.len() > 1 && base.ends_with('/') {
        base = &base[..base.len() - 1];
    }
    if path == base {
        return true;
    }
    if base == "/" {
        return path.len() > 1 && path.starts_with('/');
    }
    path.len() > base.len() && path.starts_with(base) && path.as_bytes()[base.len()] == b'/'
}

trait StrEmptyCompat {
    fn empty_compat(&self) -> bool;
}

impl StrEmptyCompat for str {
    fn empty_compat(&self) -> bool {
        self.is_empty()
    }
}

pub fn validate(config: &MountPlanConfig) -> Result<(), String> {
    if !is_safe_absolute_path(&config.mount_point) {
        return Err("mount point must be an absolute path without parent references".to_string());
    }
    if config.mount_point == "/" {
        return Err("mount point must not be the host root".to_string());
    }
    if !is_safe_absolute_path(&config.rootfs_path) {
        return Err("rootfs path must be an absolute path without parent references".to_string());
    }
    if !is_safe_absolute_path(&config.runtime_guest_path) {
        return Err(
            "runtime guest path must be an absolute path without parent references".to_string(),
        );
    }
    if !config.runtime_host_path.is_empty() && !is_safe_absolute_path(&config.runtime_host_path) {
        return Err(
            "runtime host path must be an absolute path without parent references".to_string(),
        );
    }
    if config.mount_shared {
        if !is_safe_absolute_path(&config.shared_host_path) {
            return Err(
                "shared host path must be an absolute path without parent references".to_string(),
            );
        }
        if !is_safe_absolute_path(&config.shared_guest_path) {
            return Err(
                "shared guest path must be an absolute path without parent references".to_string(),
            );
        }
    }
    Ok(())
}

pub fn build(config: &MountPlanConfig) -> Vec<MountEntry> {
    let mut entries = Vec::with_capacity(8);
    let is_ext4 = config.rootfs_kind == RootfsKind::Ext4Image;
    entries.push(MountEntry {
        label: "rootfs".to_string(),
        scope: MountScope::Host,
        mount_type: if is_ext4 {
            MountType::Ext4Image
        } else {
            MountType::BindDirectory
        },
        source: config.rootfs_path.clone(),
        target: config.mount_point.clone(),
        data: if is_ext4 {
            EXT4_ROOTFS_OPTIONS.to_string()
        } else {
            String::new()
        },
        read_only: false,
        no_suid: !config.allow_sudo,
        no_dev: is_ext4,
        no_exec: false,
        no_atime: true,
        optional: false,
        create_target: true,
    });
    entries.push(MountEntry {
        label: "proc".to_string(),
        scope: MountScope::Container,
        mount_type: MountType::Proc,
        source: "proc".to_string(),
        target: join_path(&config.mount_point, "proc"),
        data: "hidepid=2".to_string(),
        read_only: false,
        no_suid: true,
        no_dev: true,
        no_exec: true,
        no_atime: false,
        optional: false,
        create_target: true,
    });
    if config.mount_sysfs {
        entries.push(MountEntry {
            label: "sys".to_string(),
            scope: MountScope::Container,
            mount_type: MountType::Sysfs,
            source: "sysfs".to_string(),
            target: join_path(&config.mount_point, "sys"),
            data: String::new(),
            read_only: true,
            no_suid: true,
            no_dev: true,
            no_exec: true,
            no_atime: false,
            optional: false,
            create_target: true,
        });
    }
    entries.push(MountEntry {
        label: "dev".to_string(),
        scope: MountScope::Container,
        mount_type: MountType::Tmpfs,
        source: "tmpfs".to_string(),
        target: join_path(&config.mount_point, "dev"),
        data: DEV_TMPFS_OPTIONS.to_string(),
        read_only: false,
        no_suid: true,
        no_dev: false,
        no_exec: false,
        no_atime: false,
        optional: false,
        create_target: true,
    });
    entries.push(MountEntry {
        label: "dev-pts".to_string(),
        scope: MountScope::Container,
        mount_type: MountType::DevPts,
        source: "devpts".to_string(),
        target: join_path(&config.mount_point, "dev/pts"),
        data: DEV_PTS_OPTIONS.to_string(),
        read_only: false,
        no_suid: true,
        no_dev: false,
        no_exec: true,
        no_atime: false,
        optional: false,
        create_target: true,
    });
    entries.push(MountEntry {
        label: "dev-shm".to_string(),
        scope: MountScope::Container,
        mount_type: MountType::Tmpfs,
        source: "tmpfs".to_string(),
        target: join_path(&config.mount_point, "dev/shm"),
        data: DEV_SHM_OPTIONS.to_string(),
        read_only: false,
        no_suid: true,
        no_dev: true,
        no_exec: false,
        no_atime: false,
        optional: false,
        create_target: true,
    });
    if config.mount_shared {
        entries.push(MountEntry {
            label: "shared".to_string(),
            scope: MountScope::Container,
            mount_type: MountType::BindDirectory,
            source: config.shared_host_path.clone(),
            target: join_path(&config.mount_point, &config.shared_guest_path),
            data: String::new(),
            read_only: false,
            no_suid: true,
            no_dev: true,
            no_exec: true,
            no_atime: false,
            optional: true,
            create_target: true,
        });
    }
    let runtime_source = if config.runtime_host_path.is_empty() {
        config.runtime_guest_path.clone()
    } else {
        config.runtime_host_path.clone()
    };
    entries.push(MountEntry {
        label: "runtime".to_string(),
        scope: MountScope::Container,
        mount_type: MountType::BindDirectory,
        source: runtime_source,
        target: join_path(&config.mount_point, &config.runtime_guest_path),
        data: String::new(),
        read_only: false,
        no_suid: true,
        no_dev: true,
        no_exec: true,
        no_atime: false,
        optional: false,
        create_target: true,
    });
    let xdg_guest_path = xdg_runtime_guest_path(config.container_uid);
    entries.push(MountEntry {
        label: "xdg-runtime".to_string(),
        scope: MountScope::Container,
        mount_type: MountType::Tmpfs,
        source: "tmpfs".to_string(),
        target: join_path(&config.mount_point, &xdg_guest_path),
        data: format!(
            "mode=0700,uid={},gid={},size={XDG_RUNTIME_TMPFS_SIZE}",
            config.container_uid, config.container_gid
        ),
        read_only: false,
        no_suid: true,
        no_dev: true,
        no_exec: true,
        no_atime: false,
        optional: false,
        create_target: true,
    });
    entries
}

pub fn unmount_order(entries: &[MountEntry], scope: Option<MountScope>) -> Vec<String> {
    entries
        .iter()
        .rev()
        .filter(|e| scope.is_none_or(|s| e.scope == s))
        .map(|e| e.target.clone())
        .collect()
}
