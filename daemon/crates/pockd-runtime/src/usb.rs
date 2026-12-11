// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use pockd_protocol::mount_plan::join_path;
use pockd_protocol::usb_policy::{
    classify, find_tty, is_hex_quad, is_input_child_name, is_interface_name, is_root_hub_name,
    is_valid_sysname, is_valid_tty_name, padded_triple, parse_bounded_decimal,
    parse_bounded_hex_byte, parse_uevent_blob, sanitize_text, uevent_value, UsbDeviceInfo,
    UsbEligibility, UsbGrant, UsbInterfaceInfo, UsbKind, UsbTtyInfo, UsbUevent,
    USB_ATTR_READ_LIMIT, USB_BUS_RELATIVE_ROOT, USB_MAX_BUS_NUMBER, USB_MAX_DEVICES,
    USB_MAX_DEVICE_NUMBER, USB_MAX_ENUMERATED_NAMES, USB_MAX_INTERFACES_PER_DEVICE,
    USB_MAX_TTY_PER_DEVICE, USB_MONITOR_POLL_MS, USB_NUMBER_READ_LIMIT, USB_SWEEP_INTERVAL_MS,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub const USB_SYSFS_MAGIC: u64 = 0x6265_6572;
pub const USB_UEVENT_MESSAGE_LIMIT: usize = 8192;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const USB_NETLINK_KOBJECT_UEVENT: i32 = 15;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const USB_NETLINK_KERNEL_GROUP: u32 = 1;

pub fn usb_base_name(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

pub fn usb_trim_trailing(raw: &str) -> &str {
    raw.trim_end_matches(['\n', '\r', ' ', '\t', '\0'])
}

pub fn usb_resolve_within_root(base: &str, target: &str, root: &str) -> Option<String> {
    let combined = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("{base}/{target}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in combined.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            parts.pop()?;
        } else {
            parts.push(part);
        }
    }
    let resolved = if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    };
    let mut normalized_root = root;
    while normalized_root.len() > 1 && normalized_root.ends_with('/') {
        normalized_root = &normalized_root[..normalized_root.len() - 1];
    }
    if normalized_root != "/"
        && resolved != normalized_root
        && !resolved.starts_with(&format!("{normalized_root}/"))
    {
        return None;
    }
    Some(resolved)
}

#[derive(Debug, Clone)]
pub struct UsbSysfs {
    sysfs_root: String,
    dev_root: String,
    test_node_path: String,
    enforce_magic: bool,
}

impl Default for UsbSysfs {
    fn default() -> Self {
        Self::new("/sys".to_string(), "/dev".to_string(), true, String::new())
    }
}

impl UsbSysfs {
    pub fn new(
        sysfs_root: String,
        dev_root: String,
        enforce_magic: bool,
        test_node_path: String,
    ) -> Self {
        Self {
            sysfs_root,
            dev_root,
            test_node_path,
            enforce_magic,
        }
    }

    pub fn devices_path(&self) -> String {
        join_path(&self.sysfs_root, "bus/usb/devices")
    }

    pub fn supported(&self) -> bool {
        match self.open_devices_dir() {
            Ok(fd) => {
                unsafe { libc::close(fd) };
                true
            }
            Err(_) => false,
        }
    }

    pub fn host_node_path(&self, device: &UsbDeviceInfo, kind: UsbKind, tty_name: &str) -> String {
        if !self.test_node_path.is_empty() {
            return self.test_node_path.clone();
        }
        match kind {
            UsbKind::Tty => join_path(&self.dev_root, tty_name),
            UsbKind::Usbfs => join_path(
                &self.dev_root,
                &format!(
                    "{}/{}/{}",
                    USB_BUS_RELATIVE_ROOT,
                    padded_triple(device.busnum),
                    padded_triple(device.devnum)
                ),
            ),
        }
    }

    pub fn stat_host_node(
        &self,
        device: &UsbDeviceInfo,
        kind: UsbKind,
        tty_name: &str,
    ) -> Result<(libc::stat, String), String> {
        let resolved_path = self.host_node_path(device, kind, tty_name);
        let cpath = CString::new(resolved_path.as_str())
            .map_err(|_| "usb node does not belong to this device".to_string())?;
        let mut info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                libc::AT_FDCWD,
                cpath.as_ptr(),
                &mut info,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err("usb node does not belong to this device".to_string());
        }
        Ok((info, resolved_path))
    }

    pub fn enumerate(&self) -> Result<(Vec<UsbDeviceInfo>, usize), String> {
        let devices_fd = self.open_devices_dir()?;
        let names = match self.collect_device_names(devices_fd) {
            Some(n) => n,
            None => {
                unsafe { libc::close(devices_fd) };
                return Err("usb passthrough is not supported on this kernel".to_string());
            }
        };
        let mut sorted = names;
        sorted.sort();
        let mut devices = Vec::new();
        let mut hidden = 0usize;
        for name in sorted {
            if devices.len() >= USB_MAX_DEVICES {
                break;
            }
            if is_root_hub_name(&name) || !is_valid_sysname(&name) {
                hidden += 1;
                continue;
            }
            match self.read_device_at(devices_fd, &name) {
                Ok(dev) if classify(&dev) == UsbEligibility::Allowed => devices.push(dev),
                _ => hidden += 1,
            }
        }
        unsafe { libc::close(devices_fd) };
        Ok((devices, hidden))
    }

    pub fn read_device(&self, sysname: &str) -> Result<UsbDeviceInfo, String> {
        if !is_valid_sysname(sysname) {
            return Err("invalid usb device id".to_string());
        }
        let devices_fd = self.open_devices_dir()?;
        let res = self.read_device_at(devices_fd, sysname);
        unsafe { libc::close(devices_fd) };
        res.map_err(|e| {
            if e.is_empty() {
                "unknown usb device".to_string()
            } else {
                e
            }
        })
    }

    fn open_devices_dir(&self) -> Result<i32, String> {
        let path = self.devices_path();
        let cpath = CString::new(path.as_str())
            .map_err(|_| "usb passthrough is not supported on this kernel".to_string())?;
        let opened = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if opened < 0 {
            return Err("usb passthrough is not supported on this kernel".to_string());
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.enforce_magic {
            let mut fs_info: libc::statfs = unsafe { std::mem::zeroed() };
            #[allow(clippy::unnecessary_cast)]
            let magic_ok = unsafe { libc::fstatfs(opened, &mut fs_info) } == 0
                && (fs_info.f_type as u64) == USB_SYSFS_MAGIC;
            if !magic_ok {
                unsafe { libc::close(opened) };
                return Err("usb passthrough is not supported on this kernel".to_string());
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = self.enforce_magic;
        Ok(opened)
    }

    fn collect_device_names(&self, devices_fd: i32) -> Option<Vec<String>> {
        let dup_fd = unsafe { libc::dup(devices_fd) };
        if dup_fd < 0 {
            return None;
        }
        let dir = unsafe { libc::fdopendir(dup_fd) };
        if dir.is_null() {
            unsafe { libc::close(dup_fd) };
            return None;
        }
        let mut names = Vec::new();
        loop {
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                break;
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            if name == "." || name == ".." || name.contains(':') {
                continue;
            }
            if names.len() >= USB_MAX_ENUMERATED_NAMES {
                break;
            }
            names.push(name);
        }
        unsafe { libc::closedir(dir) };
        Some(names)
    }

    fn entry_stays_inside_root(&self, devices_fd: i32, name: &str) -> bool {
        let Ok(cname) = CString::new(name) else {
            return false;
        };
        let mut buf = [0u8; 1024];
        let len = unsafe {
            libc::readlinkat(
                devices_fd,
                cname.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len() - 1,
            )
        };
        if len <= 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL);
        }
        let target = String::from_utf8_lossy(&buf[..len as usize]);
        usb_resolve_within_root(&self.devices_path(), &target, &self.sysfs_root).is_some()
    }

    fn read_device_at(&self, devices_fd: i32, sysname: &str) -> Result<UsbDeviceInfo, String> {
        if !self.entry_stays_inside_root(devices_fd, sysname) {
            return Err("unknown usb device".to_string());
        }
        let cname = CString::new(sysname).map_err(|_| "unknown usb device".to_string())?;
        let device_fd = unsafe {
            libc::openat(
                devices_fd,
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if device_fd < 0 {
            return Err("unknown usb device".to_string());
        }
        let mut device = UsbDeviceInfo {
            sysname: sysname.to_string(),
            ..Default::default()
        };
        let ok = Self::read_hex_quad(device_fd, "idVendor", &mut device.id_vendor)
            && Self::read_hex_quad(device_fd, "idProduct", &mut device.id_product)
            && Self::read_decimal(device_fd, "busnum", USB_MAX_BUS_NUMBER, &mut device.busnum)
            && Self::read_decimal(
                device_fd,
                "devnum",
                USB_MAX_DEVICE_NUMBER,
                &mut device.devnum,
            )
            && Self::read_hex_byte(device_fd, "bDeviceClass", &mut device.device_class);
        if ok {
            let _ = Self::read_hex_byte(device_fd, "bDeviceSubClass", &mut device.device_sub_class);
            let _ = Self::read_hex_byte(device_fd, "bDeviceProtocol", &mut device.device_protocol);
            let _ = Self::read_sanitized(device_fd, "serial", &mut device.serial);
            let _ = Self::read_sanitized(device_fd, "manufacturer", &mut device.manufacturer);
            let _ = Self::read_sanitized(device_fd, "product", &mut device.product);
            let _ = Self::read_sanitized(device_fd, "speed", &mut device.speed);
            let _ = Self::read_driver_link_at(device_fd, &mut device.driver);
            if let Some(blob) = Self::read_attr_at(device_fd, "uevent", USB_ATTR_READ_LIMIT) {
                if let Some(pairs) = parse_uevent_blob(&blob) {
                    if let Some(v) = uevent_value(&pairs, "MAJOR") {
                        if let Some(m) = parse_bounded_decimal(v, 999) {
                            device.major_number = m;
                        }
                    }
                    if let Some(v) = uevent_value(&pairs, "MINOR") {
                        if let Some(m) = parse_bounded_decimal(v, 999) {
                            device.minor_number = m;
                        }
                    }
                    if let Some(v) = uevent_value(&pairs, "DEVNAME") {
                        device.devname = sanitize_text(v);
                    }
                    if let Some(v) = uevent_value(&pairs, "DEVPATH") {
                        device.devpath = sanitize_text(v);
                    }
                }
            }
            self.read_interfaces(device_fd, sysname, &mut device);
        }
        unsafe { libc::close(device_fd) };
        if !ok {
            return Err("unknown usb device".to_string());
        }
        Ok(device)
    }

    fn read_interfaces(&self, device_fd: i32, sysname: &str, device: &mut UsbDeviceInfo) {
        let dup_fd = unsafe { libc::dup(device_fd) };
        if dup_fd < 0 {
            return;
        }
        let dir = unsafe { libc::fdopendir(dup_fd) };
        if dir.is_null() {
            unsafe { libc::close(dup_fd) };
            return;
        }
        let mut iface_names = Vec::new();
        loop {
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                break;
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            if !is_interface_name(&name, sysname) {
                continue;
            }
            if iface_names.len() >= USB_MAX_INTERFACES_PER_DEVICE {
                break;
            }
            iface_names.push(name);
        }
        unsafe { libc::closedir(dir) };
        iface_names.sort();
        for name in iface_names {
            let Ok(cname) = CString::new(name.as_str()) else {
                continue;
            };
            let iface_fd = unsafe {
                libc::openat(
                    device_fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if iface_fd < 0 {
                continue;
            }
            let mut info = UsbInterfaceInfo::default();
            if Self::read_hex_byte(iface_fd, "bInterfaceClass", &mut info.class_code) {
                let _ = Self::read_hex_byte(iface_fd, "bInterfaceSubClass", &mut info.sub_class);
                let _ = Self::read_hex_byte(iface_fd, "bInterfaceProtocol", &mut info.protocol);
                let _ = Self::read_driver_link_at(iface_fd, &mut info.driver);
                info.has_input_child = Self::has_input_child(iface_fd);
                let drv = info.driver.clone();
                device.interfaces.push(info);
                self.read_ttys(iface_fd, &drv, device);
            }
            unsafe { libc::close(iface_fd) };
        }
    }

    fn has_input_child(interface_fd: i32) -> bool {
        for parent in ["input", "."] {
            let Ok(cparent) = CString::new(parent) else {
                continue;
            };
            let parent_fd = unsafe {
                libc::openat(
                    interface_fd,
                    cparent.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if parent_fd < 0 {
                continue;
            }
            let dir = unsafe { libc::fdopendir(parent_fd) };
            if dir.is_null() {
                unsafe { libc::close(parent_fd) };
                continue;
            }
            let mut found = false;
            while !found {
                let entry = unsafe { libc::readdir(dir) };
                if entry.is_null() {
                    break;
                }
                let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_string_lossy();
                if is_input_child_name(&name) {
                    found = true;
                }
            }
            unsafe { libc::closedir(dir) };
            if found {
                return true;
            }
        }
        false
    }

    fn read_ttys(&self, interface_fd: i32, driver: &str, device: &mut UsbDeviceInfo) {
        let ctty = CString::new("tty").unwrap();
        let tty_parent_fd = unsafe {
            libc::openat(
                interface_fd,
                ctty.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if tty_parent_fd >= 0 {
            self.scan_tty_directory(tty_parent_fd, driver, device);
            unsafe { libc::close(tty_parent_fd) };
        }
        self.scan_tty_directory(interface_fd, driver, device);
    }

    fn scan_tty_directory(&self, parent_fd: i32, driver: &str, device: &mut UsbDeviceInfo) {
        let dup_fd = unsafe { libc::dup(parent_fd) };
        if dup_fd < 0 {
            return;
        }
        let dir = unsafe { libc::fdopendir(dup_fd) };
        if dir.is_null() {
            unsafe { libc::close(dup_fd) };
            return;
        }
        let mut tty_names = Vec::new();
        loop {
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                break;
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            if !is_valid_tty_name(&name) {
                continue;
            }
            if tty_names.len() >= USB_MAX_TTY_PER_DEVICE * 4 {
                break;
            }
            tty_names.push(name);
        }
        unsafe { libc::closedir(dir) };
        tty_names.sort();
        for name in tty_names {
            if device.ttys.len() >= USB_MAX_TTY_PER_DEVICE {
                return;
            }
            if find_tty(device, &name).is_some() {
                continue;
            }
            let Ok(cname) = CString::new(name.as_str()) else {
                continue;
            };
            let tty_fd = unsafe {
                libc::openat(
                    parent_fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if tty_fd < 0 {
                continue;
            }
            if let Some(raw) = Self::read_attr_at(tty_fd, "dev", USB_NUMBER_READ_LIMIT) {
                let raw_str = String::from_utf8_lossy(&raw);
                let trimmed = usb_trim_trailing(&raw_str);
                if let Some((maj_s, min_s)) = trimmed.split_once(':') {
                    if let (Some(maj), Some(min)) = (
                        parse_bounded_decimal(maj_s, 999),
                        parse_bounded_decimal(min_s, 999),
                    ) {
                        device.ttys.push(UsbTtyInfo {
                            name,
                            driver: driver.to_string(),
                            major_number: maj,
                            minor_number: min,
                        });
                    }
                }
            }
            unsafe { libc::close(tty_fd) };
        }
    }

    fn read_attr_at(dir_fd: i32, name: &str, limit: usize) -> Option<Vec<u8>> {
        let cname = CString::new(name).ok()?;
        let fd = unsafe {
            libc::openat(
                dir_fd,
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return None;
        }
        let mut info: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut info) } != 0
            || (info.st_mode & libc::S_IFMT) != libc::S_IFREG
        {
            unsafe { libc::close(fd) };
            return None;
        }
        let mut content = Vec::new();
        let mut buf = [0u8; 512];
        while content.len() < limit {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                unsafe { libc::close(fd) };
                return None;
            }
            if n == 0 {
                break;
            }
            content.extend_from_slice(&buf[..n as usize]);
        }
        unsafe { libc::close(fd) };
        if content.len() > limit {
            content.truncate(limit);
        }
        Some(content)
    }

    fn read_hex_quad(dir_fd: i32, name: &str, out: &mut String) -> bool {
        let Some(raw) = Self::read_attr_at(dir_fd, name, USB_NUMBER_READ_LIMIT) else {
            return false;
        };
        let raw_str = String::from_utf8_lossy(&raw);
        let trimmed = usb_trim_trailing(&raw_str).to_ascii_lowercase();
        if !is_hex_quad(&trimmed) {
            return false;
        }
        *out = trimmed;
        true
    }

    fn read_decimal(dir_fd: i32, name: &str, max_val: u32, out: &mut u32) -> bool {
        let Some(raw) = Self::read_attr_at(dir_fd, name, USB_NUMBER_READ_LIMIT) else {
            return false;
        };
        let raw_str = String::from_utf8_lossy(&raw);
        match parse_bounded_decimal(usb_trim_trailing(&raw_str), max_val) {
            Some(v) => {
                *out = v;
                true
            }
            None => false,
        }
    }

    fn read_hex_byte(dir_fd: i32, name: &str, out: &mut u32) -> bool {
        let Some(raw) = Self::read_attr_at(dir_fd, name, USB_NUMBER_READ_LIMIT) else {
            return false;
        };
        let raw_str = String::from_utf8_lossy(&raw);
        match parse_bounded_hex_byte(usb_trim_trailing(&raw_str)) {
            Some(v) => {
                *out = v;
                true
            }
            None => false,
        }
    }

    fn read_sanitized(dir_fd: i32, name: &str, out: &mut String) -> bool {
        let Some(raw) = Self::read_attr_at(dir_fd, name, USB_ATTR_READ_LIMIT) else {
            return false;
        };
        let raw_str = String::from_utf8_lossy(&raw);
        *out = sanitize_text(usb_trim_trailing(&raw_str));
        true
    }

    fn read_driver_link_at(dir_fd: i32, out: &mut String) -> bool {
        let cdriver = CString::new("driver").unwrap();
        let mut buf = [0u8; 1024];
        let len = unsafe {
            libc::readlinkat(
                dir_fd,
                cdriver.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len() - 1,
            )
        };
        if len <= 0 {
            return false;
        }
        let target = String::from_utf8_lossy(&buf[..len as usize]);
        let clean = sanitize_text(usb_base_name(&target));
        if clean.is_empty() {
            return false;
        }
        *out = clean;
        true
    }
}

#[derive(Default)]
pub struct UsbGrantTable {
    grants: Mutex<BTreeMap<String, UsbGrant>>,
    revision: AtomicU64,
}

impl UsbGrantTable {
    pub fn insert(&self, grant: UsbGrant, max_grants: usize) -> Result<(), String> {
        let mut map = self.grants.lock().unwrap();
        if map.contains_key(&grant.sysname) {
            return Err("usb device is already granted".to_string());
        }
        if map.len() >= max_grants {
            return Err("too many usb grants, revoke one first".to_string());
        }
        map.insert(grant.sysname.clone(), grant);
        Ok(())
    }

    pub fn erase(&self, sysname: &str) -> Option<UsbGrant> {
        let mut map = self.grants.lock().unwrap();
        map.remove(sysname)
    }

    pub fn clear_all(&self) -> Vec<UsbGrant> {
        let mut map = self.grants.lock().unwrap();
        let values: Vec<UsbGrant> = map.values().cloned().collect();
        map.clear();
        values
    }

    pub fn snapshot(&self) -> Vec<UsbGrant> {
        let map = self.grants.lock().unwrap();
        map.values().cloned().collect()
    }

    pub fn contains(&self, sysname: &str) -> bool {
        let map = self.grants.lock().unwrap();
        map.contains_key(sysname)
    }

    pub fn find(&self, sysname: &str) -> Option<UsbGrant> {
        let map = self.grants.lock().unwrap();
        map.get(sysname).cloned()
    }

    pub fn len(&self) -> usize {
        self.grants.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    pub fn bump_revision(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::Relaxed) + 1
    }
}

pub struct UsbUeventMonitor {
    socket_fd: i32,
    stop: Arc<AtomicBool>,
    spoofed_messages: Arc<AtomicU64>,
    worker: Option<JoinHandle<()>>,
}

impl Default for UsbUeventMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl UsbUeventMonitor {
    pub fn new() -> Self {
        Self {
            socket_fd: -1,
            stop: Arc::new(AtomicBool::new(false)),
            spoofed_messages: Arc::new(AtomicU64::new(0)),
            worker: None,
        }
    }

    pub fn parse_message(message: &[u8]) -> Option<UsbUevent> {
        if message.is_empty() || message.len() > USB_UEVENT_MESSAGE_LIMIT {
            return None;
        }
        let header = message.iter().position(|&b| b == 0)?;
        let pairs = parse_uevent_blob(&message[header + 1..])?;
        let action = uevent_value(&pairs, "ACTION")?.to_string();
        let subsystem = uevent_value(&pairs, "SUBSYSTEM").unwrap_or("").to_string();
        let devpath = uevent_value(&pairs, "DEVPATH").unwrap_or("").to_string();
        let devname = uevent_value(&pairs, "DEVNAME").unwrap_or("").to_string();
        let mut major_number = 0;
        let mut minor_number = 0;
        let mut has_node = false;
        if let (Some(maj_s), Some(min_s)) =
            (uevent_value(&pairs, "MAJOR"), uevent_value(&pairs, "MINOR"))
        {
            if let (Some(maj), Some(min)) = (
                parse_bounded_decimal(maj_s, 999),
                parse_bounded_decimal(min_s, 999),
            ) {
                major_number = maj;
                minor_number = min;
                has_node = true;
            }
        }
        Some(UsbUevent {
            action,
            subsystem,
            devpath,
            devname,
            major_number,
            minor_number,
            has_node,
        })
    }

    pub fn netlink_active(&self) -> bool {
        self.socket_fd >= 0
    }

    pub fn spoofed_messages(&self) -> u64 {
        self.spoofed_messages.load(Ordering::Relaxed)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn is_kernel_sender(
        source: &libc::sockaddr_nl,
        source_len: libc::socklen_t,
        message: &libc::msghdr,
    ) -> bool {
        if source_len as usize != std::mem::size_of::<libc::sockaddr_nl>()
            || source.nl_family != libc::AF_NETLINK as libc::sa_family_t
        {
            return false;
        }
        if source.nl_pid != 0 || source.nl_groups != USB_NETLINK_KERNEL_GROUP {
            return false;
        }
        if (message.msg_flags & libc::MSG_TRUNC) != 0 || (message.msg_flags & libc::MSG_CTRUNC) != 0
        {
            return false;
        }
        unsafe {
            let mut control = libc::CMSG_FIRSTHDR(message);
            while !control.is_null() {
                #[allow(clippy::unnecessary_cast)]
                let expected_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as usize;
                #[allow(clippy::unnecessary_cast)]
                let actual_len = (*control).cmsg_len as usize;
                if actual_len < std::mem::size_of::<libc::cmsghdr>() {
                    break;
                }
                if (*control).cmsg_level == libc::SOL_SOCKET
                    && (*control).cmsg_type == libc::SCM_CREDENTIALS
                    && actual_len == expected_len
                {
                    let mut cred: libc::ucred = std::mem::zeroed();
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(control),
                        (&mut cred as *mut libc::ucred) as *mut u8,
                        std::mem::size_of::<libc::ucred>(),
                    );
                    return cred.uid == 0 && cred.gid == 0 && cred.pid == 0;
                }
                control = libc::CMSG_NXTHDR(message, control);
            }
        }
        false
    }

    pub fn start<F1, F2>(&mut self, on_event: F1, on_sweep: F2) -> Result<(), String>
    where
        F1: Fn(&UsbUevent) + Send + 'static,
        F2: Fn() + Send + 'static,
    {
        if self.worker.is_some() {
            return Err("usb monitor is already running".to_string());
        }
        self.stop.store(false, Ordering::SeqCst);
        let sock_fd = Self::open_netlink_socket();
        self.socket_fd = sock_fd;
        let stop = Arc::clone(&self.stop);
        let spoofed = Arc::clone(&self.spoofed_messages);
        let handle = thread::spawn(move || {
            let mut ticks = 0i32;
            while !stop.load(Ordering::Relaxed) {
                let mut force_sweep = false;
                if sock_fd >= 0 {
                    let mut pfd = libc::pollfd {
                        fd: sock_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let ready = unsafe { libc::poll(&mut pfd, 1, USB_MONITOR_POLL_MS) };
                    if ready > 0 && (pfd.revents & libc::POLLIN) != 0 {
                        force_sweep = drain_netlink(sock_fd, &spoofed, &on_event);
                    }
                } else {
                    thread::sleep(std::time::Duration::from_millis(USB_MONITOR_POLL_MS as u64));
                }
                ticks += 1;
                let sweep_ticks = if sock_fd >= 0 {
                    USB_SWEEP_INTERVAL_MS / USB_MONITOR_POLL_MS
                } else {
                    1
                };
                if force_sweep || ticks >= sweep_ticks {
                    ticks = 0;
                    on_sweep();
                }
            }
        });
        self.worker = Some(handle);
        Ok(())
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        if self.socket_fd >= 0 {
            unsafe { libc::close(self.socket_fd) };
            self.socket_fd = -1;
        }
    }

    fn open_netlink_socket() -> i32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    USB_NETLINK_KOBJECT_UEVENT,
                )
            };
            if fd < 0 {
                return -1;
            }
            let pass_cred: libc::c_int = 1;
            let ok_opt = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PASSCRED,
                    (&pass_cred as *const libc::c_int) as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            } == 0;
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            addr.nl_groups = USB_NETLINK_KERNEL_GROUP;
            let ok_bind = ok_opt
                && unsafe {
                    libc::bind(
                        fd,
                        (&addr as *const libc::sockaddr_nl) as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                    )
                } == 0;
            if ok_bind {
                return fd;
            }
            unsafe { libc::close(fd) };
            -1
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            -1
        }
    }
}

impl Drop for UsbUeventMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn drain_netlink<F: Fn(&UsbUevent)>(sock_fd: i32, spoofed: &AtomicU64, on_event: &F) -> bool {
    let mut force_sweep = false;
    for _ in 0..32 {
        let mut buffer = [0u8; USB_UEVENT_MESSAGE_LIMIT];
        let mut control = pockd_protocol::proc_util::CmsgBuf::<128>::zeroed();
        let mut source: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr() as *mut libc::c_void,
            iov_len: buffer.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut source as *mut libc::sockaddr_nl) as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr();
        msg.msg_controllen = control.capacity() as _;
        let received = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_DONTWAIT) };
        if received <= 0 {
            if received < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOBUFS)
            {
                force_sweep = true;
                continue;
            }
            break;
        }
        if !UsbUeventMonitor::is_kernel_sender(&source, msg.msg_namelen, &msg) {
            spoofed.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if let Some(event) = UsbUeventMonitor::parse_message(&buffer[..received as usize]) {
            let is_add = event.action == "add";
            on_event(&event);
            if is_add {
                force_sweep = true;
            }
        }
    }
    force_sweep
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn drain_netlink<F: Fn(&UsbUevent)>(_sock_fd: i32, _spoofed: &AtomicU64, _on_event: &F) -> bool {
    false
}
