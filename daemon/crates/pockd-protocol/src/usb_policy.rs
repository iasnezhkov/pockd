// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha256};

use crate::json::{json_bool, json_number, json_quote, parse_json, JsonValue};

pub const USBFS_MAJOR: u32 = 189;
pub const TTY_ACM_MAJOR: u32 = 166;
pub const TTY_USB_MAJOR: u32 = 188;
pub const USB_MAX_GRANTS: usize = 8;
pub const USB_MAX_DEVICES: usize = 128;
pub const USB_MAX_ENUMERATED_NAMES: usize = 1024;
pub const USB_MAX_INTERFACES_PER_DEVICE: usize = 32;
pub const USB_MAX_TTY_PER_DEVICE: usize = 8;
pub const USB_TEXT_LIMIT: usize = 64;
pub const USB_ATTR_READ_LIMIT: usize = 4096;
pub const USB_NUMBER_READ_LIMIT: usize = 16;
pub const USB_MAX_SYSNAME_LENGTH: usize = 32;
pub const USB_MAX_TTY_NAME_LENGTH: usize = 16;
pub const USB_FINGERPRINT_LENGTH: usize = 32;
pub const USB_UEVENT_BLOB_LIMIT: usize = 65536;
pub const USB_UEVENT_MAX_PAIRS: usize = 64;
pub const USB_MAX_BUS_NUMBER: u32 = 255;
pub const USB_MAX_DEVICE_NUMBER: u32 = 999;
pub const USB_SWEEP_INTERVAL_MS: i32 = 2000;
pub const USB_MONITOR_POLL_MS: i32 = 500;
pub const USB_NODE_HELPER_BUDGET_MS: i32 = 3000;
pub const USB_MAX_INSPECTED_FDS_PER_PROCESS: usize = 256;
pub const USB_FINGERPRINT_LABEL: &str = "pockd-usb-v1:";
pub const USB_DEVICE_CONTEXT: &str = "u:object_r:usb_device:s0";
pub const USB_BUS_RELATIVE_ROOT: &str = "bus/usb";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbKind {
    Usbfs,
    Tty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbPolicyMode {
    Off,
    SerialOnly,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbEligibility {
    Allowed,
    RootHub,
    Hub,
    Storage,
    InputBoot,
    Network,
    Wireless,
    AudioVideo,
    DebugBridge,
    ClassNotAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsbInterfaceInfo {
    pub class_code: u32,
    pub sub_class: u32,
    pub protocol: u32,
    pub has_input_child: bool,
    pub driver: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsbTtyInfo {
    pub name: String,
    pub driver: String,
    pub major_number: u32,
    pub minor_number: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsbDeviceInfo {
    pub sysname: String,
    pub id_vendor: String,
    pub id_product: String,
    pub serial: String,
    pub manufacturer: String,
    pub product: String,
    pub speed: String,
    pub devpath: String,
    pub devname: String,
    pub driver: String,
    pub device_class: u32,
    pub device_sub_class: u32,
    pub device_protocol: u32,
    pub busnum: u32,
    pub devnum: u32,
    pub major_number: u32,
    pub minor_number: u32,
    pub granted: bool,
    pub interfaces: Vec<UsbInterfaceInfo>,
    pub ttys: Vec<UsbTtyInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbGrantRequest {
    pub sysname: String,
    pub fingerprint: String,
    pub node: String,
    pub kind: UsbKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbRevokeRequest {
    pub sysname: String,
    pub all: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbGrant {
    pub sysname: String,
    pub fingerprint: String,
    pub container_node: String,
    pub host_node: String,
    pub label: String,
    pub id_vendor: String,
    pub id_product: String,
    pub tty_name: String,
    pub devpath: String,
    pub kind: UsbKind,
    pub busnum: u32,
    pub devnum: u32,
    pub major_number: u32,
    pub minor_number: u32,
    pub since_monotonic_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbNodeSpec {
    pub kind: UsbKind,
    pub busnum: u32,
    pub devnum: u32,
    pub major_number: u32,
    pub minor_number: u32,
    pub tty_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbInventory {
    pub supported: bool,
    pub policy: UsbPolicyMode,
    pub revision: u64,
    pub hidden: usize,
    pub devices: Vec<UsbDeviceInfo>,
    pub grants: Vec<UsbGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsbUevent {
    pub action: String,
    pub subsystem: String,
    pub devpath: String,
    pub devname: String,
    pub major_number: u32,
    pub minor_number: u32,
    pub has_node: bool,
}

pub fn is_lower_hex_digit(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

pub fn is_hex_quad(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 4 && bytes.iter().copied().all(is_lower_hex_digit)
}

pub fn is_valid_fingerprint(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == USB_FINGERPRINT_LENGTH && bytes.iter().copied().all(is_lower_hex_digit)
}

fn consume_digits(bytes: &[u8], index: &mut usize, max_digits: usize) -> bool {
    let begin = *index;
    while *index < bytes.len() && bytes[*index].is_ascii_digit() && *index - begin < max_digits {
        *index += 1;
    }
    *index > begin
}

fn consume_number_group(bytes: &[u8], index: &mut usize) -> bool {
    let begin = *index;
    if !consume_digits(bytes, index, 3) {
        return false;
    }
    if *index < bytes.len() && bytes[*index].is_ascii_digit() {
        return false;
    }
    *index > begin
}

pub fn is_valid_sysname(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > USB_MAX_SYSNAME_LENGTH {
        return false;
    }
    let mut index = 0usize;
    if !consume_number_group(bytes, &mut index) {
        return false;
    }
    if index >= bytes.len() || bytes[index] != b'-' {
        return false;
    }
    index += 1;
    if !consume_number_group(bytes, &mut index) {
        return false;
    }
    let mut depth = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'.' {
            return false;
        }
        index += 1;
        if !consume_number_group(bytes, &mut index) {
            return false;
        }
        depth += 1;
        if depth > 5 {
            return false;
        }
    }
    true
}

pub fn is_root_hub_name(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("usb") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_valid_tty_name(text: &str) -> bool {
    if text.len() > USB_MAX_TTY_NAME_LENGTH {
        return false;
    }
    let digits = if let Some(d) = text.strip_prefix("ttyACM") {
        d
    } else if let Some(d) = text.strip_prefix("ttyUSB") {
        d
    } else {
        return false;
    };
    !digits.is_empty() && digits.len() <= 3 && digits.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_input_child_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("input") else {
        return false;
    };
    rest.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_interface_name(text: &str, sysname: &str) -> bool {
    let Some(rest) = text.strip_prefix(sysname) else {
        return false;
    };
    let Some(after_colon) = rest.strip_prefix(':') else {
        return false;
    };
    let bytes = after_colon.as_bytes();
    let mut index = 0usize;
    if !consume_digits(bytes, &mut index, 3) {
        return false;
    }
    if index >= bytes.len() || bytes[index] != b'.' {
        return false;
    }
    index += 1;
    if !consume_digits(bytes, &mut index, 3) {
        return false;
    }
    index == bytes.len()
}

pub fn parse_bounded_decimal(text: &str, max_value: u32) -> Option<u32> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    let mut value = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (b - b'0') as u32;
    }
    if value > max_value {
        return None;
    }
    Some(value)
}

pub fn parse_bounded_hex_byte(text: &str) -> Option<u32> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 2 {
        return None;
    }
    let mut value = 0u32;
    for &raw in bytes {
        let c = raw.to_ascii_lowercase();
        let digit = match c {
            b'0'..=b'9' => (c - b'0') as u32,
            b'a'..=b'f' => (c - b'a' + 10) as u32,
            _ => return None,
        };
        value = (value << 4) | digit;
    }
    Some(value)
}

pub fn is_usb_serial_major(major_number: u32) -> bool {
    major_number == TTY_ACM_MAJOR || major_number == TTY_USB_MAJOR
}

pub fn sanitize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(USB_TEXT_LIMIT));
    let mut pending_space = false;
    for &byte in raw.as_bytes() {
        let printable = (0x20..=0x7E).contains(&byte);
        if !printable || byte == 0x20 {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            if out.len() + 1 >= USB_TEXT_LIMIT {
                break;
            }
            out.push(' ');
            pending_space = false;
        }
        if out.len() >= USB_TEXT_LIMIT {
            break;
        }
        out.push(byte as char);
    }
    out
}

fn is_storage_driver(driver: &str) -> bool {
    matches!(driver, "usb-storage" | "uas")
}

fn is_network_driver(driver: &str) -> bool {
    matches!(
        driver,
        "cdc_ether"
            | "cdc_ncm"
            | "cdc_mbim"
            | "r8152"
            | "asix"
            | "ax88179_178a"
            | "smsc95xx"
            | "rndis_host"
    )
}

fn is_wireless_driver(driver: &str) -> bool {
    driver == "btusb"
}

fn classify_class_denial(class_code: u32, sub_class: u32, protocol: u32) -> UsbEligibility {
    if class_code == 0x08 {
        return UsbEligibility::Storage;
    }
    if class_code == 0x03 && (protocol == 0x01 || protocol == 0x02) {
        return UsbEligibility::InputBoot;
    }
    if class_code == 0xE0 {
        return UsbEligibility::Wireless;
    }
    if class_code == 0x02 && matches!(sub_class, 0x06 | 0x0C | 0x0D | 0x0E) {
        return UsbEligibility::Network;
    }
    if matches!(class_code, 0x01 | 0x0E | 0x10) {
        return UsbEligibility::AudioVideo;
    }
    if class_code == 0xFF && sub_class == 0x42 {
        return UsbEligibility::DebugBridge;
    }
    UsbEligibility::Allowed
}

fn classify_interface_denial(entry: &UsbInterfaceInfo) -> UsbEligibility {
    if is_storage_driver(&entry.driver) {
        return UsbEligibility::Storage;
    }
    if is_network_driver(&entry.driver) {
        return UsbEligibility::Network;
    }
    if is_wireless_driver(&entry.driver) {
        return UsbEligibility::Wireless;
    }
    if entry.class_code == 0x03 && entry.has_input_child {
        return UsbEligibility::InputBoot;
    }
    classify_class_denial(entry.class_code, entry.sub_class, entry.protocol)
}

fn is_allowed_class(class_code: u32, sub_class: u32) -> bool {
    match class_code {
        0x02 => !matches!(sub_class, 0x06 | 0x0C | 0x0D | 0x0E),
        0x03 | 0x0A | 0x0B | 0xFE => true,
        0xFF => sub_class != 0x42,
        _ => false,
    }
}

pub fn classify(device: &UsbDeviceInfo) -> UsbEligibility {
    if is_root_hub_name(&device.sysname) || !is_valid_sysname(&device.sysname) {
        return UsbEligibility::RootHub;
    }
    if device.device_class == 0x09 {
        return UsbEligibility::Hub;
    }
    if is_storage_driver(&device.driver) {
        return UsbEligibility::Storage;
    }
    if is_network_driver(&device.driver) {
        return UsbEligibility::Network;
    }
    if is_wireless_driver(&device.driver) {
        return UsbEligibility::Wireless;
    }
    for entry in &device.interfaces {
        let denied = classify_interface_denial(entry);
        if denied != UsbEligibility::Allowed {
            return denied;
        }
    }
    let device_denied = classify_class_denial(
        device.device_class,
        device.device_sub_class,
        device.device_protocol,
    );
    if device_denied != UsbEligibility::Allowed {
        return device_denied;
    }
    if device.device_class == 0x00 || device.device_class == 0xEF {
        if device.interfaces.is_empty() {
            return UsbEligibility::ClassNotAllowed;
        }
        for entry in &device.interfaces {
            if !is_allowed_class(entry.class_code, entry.sub_class) {
                return UsbEligibility::ClassNotAllowed;
            }
        }
        return UsbEligibility::Allowed;
    }
    if is_allowed_class(device.device_class, device.device_sub_class) {
        return UsbEligibility::Allowed;
    }
    UsbEligibility::ClassNotAllowed
}

pub fn is_deny_listed(eligibility: UsbEligibility) -> bool {
    !matches!(
        eligibility,
        UsbEligibility::Allowed | UsbEligibility::ClassNotAllowed
    )
}

pub fn allows_kind(mode: UsbPolicyMode, kind: UsbKind) -> bool {
    match mode {
        UsbPolicyMode::Off => false,
        UsbPolicyMode::SerialOnly => kind == UsbKind::Tty,
        UsbPolicyMode::Full => true,
    }
}

pub fn is_acceptable_node(
    info: &libc::stat,
    sysfs_major: u32,
    sysfs_minor: u32,
    kind: UsbKind,
    extra_major: u32,
) -> Result<(), String> {
    if (info.st_mode & libc::S_IFMT) != libc::S_IFCHR {
        return Err("usb node is not a character device".to_string());
    }
    let actual_major = libc::major(info.st_rdev) as u32;
    let actual_minor = libc::minor(info.st_rdev) as u32;
    if actual_major != sysfs_major || actual_minor != sysfs_minor {
        return Err("usb node does not belong to this device".to_string());
    }
    let expected = match kind {
        UsbKind::Usbfs => actual_major == USBFS_MAJOR,
        UsbKind::Tty => is_usb_serial_major(actual_major),
    };
    if !expected && (extra_major == 0 || actual_major != extra_major) {
        return Err(format!(
            "usb node major {actual_major} is not a usb device node"
        ));
    }
    Ok(())
}

pub fn hex_byte(value: u32) -> String {
    format!("{:02x}", value & 0xFF)
}

pub fn padded_triple(value: u32) -> String {
    format!("{value:03}")
}

pub fn fingerprint(device: &UsbDeviceInfo) -> String {
    let mut tty_names = String::new();
    for entry in &device.ttys {
        if !tty_names.is_empty() {
            tty_names.push(',');
        }
        tty_names.push_str(&entry.name);
    }
    let message = format!(
        "{}{}:{}:{}:{}:{}:{}:{}:{}",
        USB_FINGERPRINT_LABEL,
        device.sysname,
        device.id_vendor,
        device.id_product,
        device.busnum,
        device.devnum,
        device.serial,
        hex_byte(device.device_class),
        tty_names
    );
    let digest = Sha256::digest(message.as_bytes());
    let mut out = String::with_capacity(USB_FINGERPRINT_LENGTH);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &digest[..USB_FINGERPRINT_LENGTH / 2] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn find_tty<'a>(device: &'a UsbDeviceInfo, name: &str) -> Option<&'a UsbTtyInfo> {
    device.ttys.iter().find(|entry| entry.name == name)
}

pub fn parse_uevent_blob(blob: &[u8]) -> Option<Vec<(String, String)>> {
    if blob.len() > USB_UEVENT_BLOB_LIMIT {
        return None;
    }
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < blob.len() {
        let mut end = index;
        while end < blob.len() && blob[end] != 0 && blob[end] != b'\n' {
            end += 1;
        }
        if end == blob.len() {
            return None;
        }
        let segment = &blob[index..end];
        index = end + 1;
        if segment.is_empty() {
            continue;
        }
        let eq = segment.iter().position(|&b| b == b'=')?;
        if eq == 0 || out.len() >= USB_UEVENT_MAX_PAIRS {
            return None;
        }
        let key = String::from_utf8_lossy(&segment[..eq]).into_owned();
        let val = String::from_utf8_lossy(&segment[eq + 1..]).into_owned();
        out.push((key, val));
    }
    Some(out)
}

pub fn uevent_value<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn reject_unknown_usb_keys(doc: &JsonValue, allowed: &[&str]) -> Result<(), String> {
    if let Some(members) = doc.as_object() {
        for (k, _) in members {
            if !allowed.iter().any(|&a| a == k) {
                return Err(format!("unknown field {k} in usb request"));
            }
        }
    }
    Ok(())
}

pub fn parse_grant_request(raw_json: &str) -> Result<UsbGrantRequest, String> {
    let doc = parse_json(raw_json)?;
    if doc.as_object().is_none() {
        return Err("usb request must be a json object".to_string());
    }
    reject_unknown_usb_keys(&doc, &["id", "fingerprint", "kind", "node"])?;
    let id = doc
        .find("id")
        .and_then(JsonValue::as_str)
        .filter(|s| is_valid_sysname(s))
        .ok_or_else(|| "invalid usb device id".to_string())?;
    let fp = doc
        .find("fingerprint")
        .and_then(JsonValue::as_str)
        .filter(|s| is_valid_fingerprint(s))
        .ok_or_else(|| "usb device changed since it was listed".to_string())?;
    let kind_str = doc
        .find("kind")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "usb device class is not eligible for passthrough".to_string())?;
    let kind = match kind_str {
        "usbfs" => UsbKind::Usbfs,
        "tty" => UsbKind::Tty,
        _ => return Err("usb device class is not eligible for passthrough".to_string()),
    };
    let node = match (kind, doc.find("node")) {
        (UsbKind::Tty, Some(v)) => v
            .as_str()
            .filter(|s| is_valid_tty_name(s))
            .map(str::to_string)
            .ok_or_else(|| "usb node does not belong to this device".to_string())?,
        (UsbKind::Tty, None) => return Err("usb node does not belong to this device".to_string()),
        (UsbKind::Usbfs, Some(_)) => {
            return Err("unknown field node in usb request".to_string());
        }
        (UsbKind::Usbfs, None) => String::new(),
    };
    Ok(UsbGrantRequest {
        sysname: id.to_string(),
        fingerprint: fp.to_string(),
        node,
        kind,
    })
}

pub fn parse_revoke_request(raw_json: &str) -> Result<UsbRevokeRequest, String> {
    let doc = parse_json(raw_json)?;
    if doc.as_object().is_none() {
        return Err("usb request must be a json object".to_string());
    }
    reject_unknown_usb_keys(&doc, &["id", "all"])?;
    let id = doc.find("id");
    let all = doc.find("all");
    if id.is_some() && all.is_some() {
        return Err("invalid usb device id".to_string());
    }
    if let Some(all_val) = all {
        if all_val.as_bool() != Some(true) {
            return Err("invalid usb device id".to_string());
        }
        return Ok(UsbRevokeRequest {
            sysname: String::new(),
            all: true,
        });
    }
    let id_str = id
        .and_then(JsonValue::as_str)
        .filter(|s| is_valid_sysname(s))
        .ok_or_else(|| "invalid usb device id".to_string())?;
    Ok(UsbRevokeRequest {
        sysname: id_str.to_string(),
        all: false,
    })
}

pub fn container_node_path(kind: UsbKind, busnum: u32, devnum: u32, tty_name: &str) -> String {
    match kind {
        UsbKind::Tty => tty_name.to_string(),
        UsbKind::Usbfs => format!(
            "{}/{}/{}",
            USB_BUS_RELATIVE_ROOT,
            padded_triple(busnum),
            padded_triple(devnum)
        ),
    }
}

pub fn policy_name(mode: UsbPolicyMode) -> &'static str {
    match mode {
        UsbPolicyMode::Off => "off",
        UsbPolicyMode::SerialOnly => "serial",
        UsbPolicyMode::Full => "full",
    }
}

pub fn kind_name(kind: UsbKind) -> &'static str {
    match kind {
        UsbKind::Tty => "tty",
        UsbKind::Usbfs => "usbfs",
    }
}

pub fn eligibility_name(eligibility: UsbEligibility) -> &'static str {
    match eligibility {
        UsbEligibility::Allowed => "allowed",
        UsbEligibility::RootHub => "root-hub",
        UsbEligibility::Hub => "hub",
        UsbEligibility::Storage => "storage",
        UsbEligibility::InputBoot => "input-boot",
        UsbEligibility::Network => "network",
        UsbEligibility::Wireless => "wireless",
        UsbEligibility::AudioVideo => "audio-video",
        UsbEligibility::DebugBridge => "debug-bridge",
        UsbEligibility::ClassNotAllowed => "class-not-allowed",
    }
}

fn serialize_device(device: &UsbDeviceInfo) -> String {
    let mut out = String::from("{\"id\":");
    out.push_str(&json_quote(&device.sysname));
    out.push_str(",\"vid\":");
    out.push_str(&json_quote(&device.id_vendor));
    out.push_str(",\"pid\":");
    out.push_str(&json_quote(&device.id_product));
    out.push_str(",\"vendor\":");
    out.push_str(&json_quote(&sanitize_text(&device.manufacturer)));
    out.push_str(",\"product\":");
    out.push_str(&json_quote(&sanitize_text(&device.product)));
    out.push_str(",\"serial\":");
    out.push_str(&json_quote(&sanitize_text(&device.serial)));
    out.push_str(",\"class\":");
    out.push_str(&json_quote(&hex_byte(device.device_class)));
    out.push_str(",\"bus\":");
    out.push_str(&json_number(device.busnum as i64));
    out.push_str(",\"dev\":");
    out.push_str(&json_number(device.devnum as i64));
    out.push_str(",\"speed\":");
    out.push_str(&json_quote(&sanitize_text(&device.speed)));
    out.push_str(",\"driver\":");
    out.push_str(&json_quote(&sanitize_text(&device.driver)));
    out.push_str(",\"kinds\":[\"usbfs\"");
    if !device.ttys.is_empty() {
        out.push_str(",\"tty\"");
    }
    out.push_str("],\"tty\":[");
    for (idx, entry) in device.ttys.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        out.push_str(&json_quote(&entry.name));
        out.push_str(",\"major\":");
        out.push_str(&json_number(entry.major_number as i64));
        out.push_str(",\"minor\":");
        out.push_str(&json_number(entry.minor_number as i64));
        out.push_str(",\"driver\":");
        out.push_str(&json_quote(&sanitize_text(&entry.driver)));
        out.push('}');
    }
    out.push_str("],\"fingerprint\":");
    out.push_str(&json_quote(&fingerprint(device)));
    out.push_str(",\"granted\":");
    out.push_str(json_bool(device.granted));
    out.push('}');
    out
}

pub fn serialize_inventory(inventory: &UsbInventory) -> String {
    let mut out = String::from("{\"supported\":");
    out.push_str(json_bool(inventory.supported));
    out.push_str(",\"policy\":");
    out.push_str(&json_quote(policy_name(inventory.policy)));
    out.push_str(",\"revision\":");
    out.push_str(&json_number(inventory.revision as i64));
    out.push_str(",\"hidden\":");
    out.push_str(&json_number(inventory.hidden as i64));
    out.push_str(",\"devices\":[");
    for (idx, device) in inventory.devices.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&serialize_device(device));
    }
    out.push_str("],\"grants\":[");
    for (idx, grant) in inventory.grants.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        out.push_str(&json_quote(&grant.sysname));
        out.push_str(",\"kind\":");
        out.push_str(&json_quote(kind_name(grant.kind)));
        out.push_str(",\"node\":");
        out.push_str(&json_quote(&grant.container_node));
        out.push_str(",\"vid\":");
        out.push_str(&json_quote(&grant.id_vendor));
        out.push_str(",\"pid\":");
        out.push_str(&json_quote(&grant.id_product));
        out.push_str(",\"since_sec\":");
        out.push_str(&json_number(grant.since_monotonic_ms / 1000));
        out.push_str(",\"label\":");
        out.push_str(&json_quote(&grant.label));
        out.push('}');
    }
    out.push_str("]}");
    out
}

pub fn serialize_grant(grant: &UsbGrant, revision: u64, uid: u32, gid: u32) -> String {
    format!(
        "{{\"revision\":{},\"granted\":{{\"id\":{},\"kind\":{},\"node\":{},\"major\":{},\"minor\":{},\"path\":{},\"uid\":{},\"gid\":{},\"mode\":\"0660\",\"label\":{}}}}}",
        revision,
        json_quote(&grant.sysname),
        json_quote(kind_name(grant.kind)),
        json_quote(&grant.container_node),
        grant.major_number,
        grant.minor_number,
        json_quote(&format!("/dev/{}", grant.container_node)),
        uid,
        gid,
        json_quote(&grant.label)
    )
}

pub fn serialize_revoke(revision: u64, revoked: usize, holders: &[i32]) -> String {
    let mut out = format!("{{\"revision\":{revision},\"revoked\":{revoked},\"holders\":[");
    for (idx, holder) in holders.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&holder.to_string());
    }
    out.push_str("]}");
    out
}
