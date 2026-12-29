// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use sha2::{Digest, Sha256};

use crate::bridge::{validate_scalars_bytes, validate_tag, validate_url, TokenBucket};
use crate::handoff::is_valid_id;
use crate::json::{
    json_bool, json_number, json_quote, parse_json, serialize_json_value, JsonValue,
};
use crate::protocol::{is_valid_session_name, parse_bounded_unsigned, split_whitespace};

pub const PHONE_STAGE_RELATIVE_DIR: &str = ".cache/pockd/phone";
pub const MAX_PHONE_STAGE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PHONE_RPC_REPLY_BYTES: usize = 60 * 1024;
pub const MAX_PHONE_RPC_DATA_BYTES: usize = 48 * 1024;
pub const MAX_PHONE_RPC_TIMEOUT_SEC: i32 = 300;
pub const MIN_PHONE_RPC_TIMEOUT_SEC: i32 = 1;
pub const DEFAULT_PHONE_RPC_TIMEOUT_SEC: i32 = 60;
pub const MAX_PHONE_POLL_WAIT_SEC: i32 = 60;
pub const MAX_PHONE_LEASES: usize = 16;
pub const MAX_LEASE_TTL_SEC: u64 = 3600;
pub const MIN_LEASE_TTL_SEC: u64 = 10;
pub const MAX_LEASE_CALLS: u32 = 500;
pub const MAX_LEASE_PACKAGES: usize = 16;
pub const MAX_PENDING_PHONE_RPCS: usize = 16;
pub const CIRCUIT_BREAKER_THRESHOLD: usize = 3;
pub const CIRCUIT_BREAKER_WINDOW_MS: i64 = 5 * 60 * 1000;
pub const DEFAULT_TAINT_TTL_MS: i64 = 10 * 60 * 1000;
pub const MAX_TAINT_ENTRIES: usize = 64;
pub const MIN_SWIPE_DISTANCE_PX: u64 = 24;
pub const GENESIS_AUDIT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const TIER4_HARD_DENY_EXACT: &[&str] = &[
    "dev.nonbiri.pockd",
    "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
    "com.android.packageinstaller",
    "com.google.android.packageinstaller",
    "com.android.systemui",
    "com.android.keychain",
    "com.android.vpndialogs",
    "com.android.certinstaller",
    "com.android.managedprovisioning",
    "com.android.settings",
    "com.android.nfc",
    "com.topjohnwu.magisk",
    "io.github.vvb2060.magisk",
    "me.weishu.kernelsu",
    "com.rifsxd.ksunext",
    "me.bmax.apatch",
    "eu.chainfire.supersu",
    "com.x8bit.bitwarden",
    "com.bitwarden.desktop",
    "com.onepassword.android",
    "com.agilebits.onepassword",
    "com.lastpass.lpandroid",
    "com.dashlane",
    "keepass2android.keepass2android",
    "com.kunzisoft.keepass.free",
    "com.kunzisoft.keepass.pro",
    "com.google.android.apps.authenticator2",
    "com.authy.authy",
    "com.beemdevelopment.aegis",
    "org.fedorahosted.freeotp",
    "com.yubico.yubioath",
    "com.duo.mobile",
    "com.microsoft.azureauthenticator",
    "io.ente.auth",
    "com.google.android.apps.walletnfcrel",
    "com.google.android.apps.nbu.paisa.user",
    "com.paypal.android.p2pmobile",
    "com.venmo",
    "com.squareup.cash",
    "com.revolut.revolut",
    "com.transferwise.android",
    "com.coinbase.android",
    "io.metamask",
    "com.wallet.crypto.trustapp",
    "com.binance.dev",
    "ru.sberbankmobile",
    "com.idamob.tinkoff.android",
    "ru.alfabank.mobile.android",
    "ru.vtb24.mobilebanking.android",
    "jp.co.rakuten_bank.rakutenbank",
    "jp.co.smbc.direct",
    "com.chase.sig.android",
    "com.wf.wellsfargomobile",
    "com.infonow.bofa",
    "com.citi.citimobile",
];

const TIER4_FORBIDDEN_SEGMENTS: &[&str] = &[
    "bank",
    "banking",
    "mobilebanking",
    "wallet",
    "authenticator",
    "passman",
    "password",
    "keepass",
    "keypass",
    "keystore",
    "keychain",
    "magisk",
    "kernelsu",
    "apatch",
    "supersu",
    "permissioncontroller",
    "packageinstaller",
    "lockscreen",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PhoneTier {
    Tier0 = 0,
    Tier1 = 1,
    Tier2 = 2,
    Tier3 = 3,
    Tier4 = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PhoneCategory {
    Telemetry,
    Intents,
    Notify,
    Chat,
    Ui,
    Location,
    Clipboard,
    AppFunctions,
}

impl PhoneCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Telemetry => "telemetry",
            Self::Intents => "intents",
            Self::Notify => "notify",
            Self::Chat => "chat",
            Self::Ui => "ui",
            Self::Location => "location",
            Self::Clipboard => "clipboard",
            Self::AppFunctions => "appfunctions",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "telemetry" => Some(Self::Telemetry),
            "intents" => Some(Self::Intents),
            "notify" => Some(Self::Notify),
            "chat" => Some(Self::Chat),
            "ui" => Some(Self::Ui),
            "location" => Some(Self::Location),
            "clipboard" => Some(Self::Clipboard),
            "appfunctions" => Some(Self::AppFunctions),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhoneOpSpec {
    pub op: &'static str,
    pub tier: PhoneTier,
    pub category: PhoneCategory,
    pub requires_lease: bool,
    pub requires_package_allowlist: bool,
    pub requires_approval: bool,
    pub requires_biometric: bool,
    pub untrusted_read: bool,
}

pub const PHONE_OPS: &[PhoneOpSpec] = &[
    PhoneOpSpec {
        op: "ops.list",
        tier: PhoneTier::Tier0,
        category: PhoneCategory::Telemetry,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "session.state",
        tier: PhoneTier::Tier0,
        category: PhoneCategory::Telemetry,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "device.state",
        tier: PhoneTier::Tier0,
        category: PhoneCategory::Telemetry,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "device.battery",
        tier: PhoneTier::Tier0,
        category: PhoneCategory::Telemetry,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "device.network",
        tier: PhoneTier::Tier0,
        category: PhoneCategory::Telemetry,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "device.volume",
        tier: PhoneTier::Tier0,
        category: PhoneCategory::Telemetry,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "notify.rich",
        tier: PhoneTier::Tier2,
        category: PhoneCategory::Notify,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "media.control",
        tier: PhoneTier::Tier2,
        category: PhoneCategory::Intents,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "flashlight.set",
        tier: PhoneTier::Tier2,
        category: PhoneCategory::Intents,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "intent.open",
        tier: PhoneTier::Tier2,
        category: PhoneCategory::Intents,
        requires_lease: false,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "clipboard.read",
        tier: PhoneTier::Tier1,
        category: PhoneCategory::Clipboard,
        requires_lease: true,
        requires_package_allowlist: false,
        requires_approval: true,
        requires_biometric: false,
        untrusted_read: true,
    },
    PhoneOpSpec {
        op: "notify.list",
        tier: PhoneTier::Tier1,
        category: PhoneCategory::Notify,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: true,
    },
    PhoneOpSpec {
        op: "chat.list",
        tier: PhoneTier::Tier1,
        category: PhoneCategory::Chat,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: true,
    },
    PhoneOpSpec {
        op: "chat.read",
        tier: PhoneTier::Tier1,
        category: PhoneCategory::Chat,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: true,
    },
    PhoneOpSpec {
        op: "chat.reply",
        tier: PhoneTier::Tier3,
        category: PhoneCategory::Chat,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: true,
        requires_biometric: true,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "ui.tree",
        tier: PhoneTier::Tier1,
        category: PhoneCategory::Ui,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: true,
    },
    PhoneOpSpec {
        op: "ui.screenshot",
        tier: PhoneTier::Tier1,
        category: PhoneCategory::Ui,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: true,
    },
    PhoneOpSpec {
        op: "app.open",
        tier: PhoneTier::Tier2,
        category: PhoneCategory::Ui,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "ui.tap",
        tier: PhoneTier::Tier3,
        category: PhoneCategory::Ui,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "ui.swipe",
        tier: PhoneTier::Tier3,
        category: PhoneCategory::Ui,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "ui.type",
        tier: PhoneTier::Tier3,
        category: PhoneCategory::Ui,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "ui.back",
        tier: PhoneTier::Tier2,
        category: PhoneCategory::Ui,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "location.get",
        tier: PhoneTier::Tier1,
        category: PhoneCategory::Location,
        requires_lease: true,
        requires_package_allowlist: false,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "appfunction.list",
        tier: PhoneTier::Tier1,
        category: PhoneCategory::AppFunctions,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: false,
        requires_biometric: false,
        untrusted_read: false,
    },
    PhoneOpSpec {
        op: "appfunction.execute",
        tier: PhoneTier::Tier3,
        category: PhoneCategory::AppFunctions,
        requires_lease: true,
        requires_package_allowlist: true,
        requires_approval: true,
        requires_biometric: true,
        untrusted_read: true,
    },
];

pub fn lookup_phone_op(op: &str) -> Option<PhoneOpSpec> {
    PHONE_OPS.iter().copied().find(|spec| spec.op == op)
}

pub fn is_valid_package_name(pkg: &str) -> bool {
    if pkg.len() < 3 || pkg.len() > 128 {
        return false;
    }
    let parts: Vec<&str> = pkg.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    for part in parts {
        let bytes = part.as_bytes();
        if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
    }
    true
}

pub fn is_tier4_forbidden_package(pkg: &str) -> bool {
    let lower = pkg.to_ascii_lowercase();
    if TIER4_HARD_DENY_EXACT.iter().any(|&d| d == lower) {
        return true;
    }
    for seg in lower.split(['.', '_', '-']) {
        if TIER4_FORBIDDEN_SEGMENTS.contains(&seg)
            || seg.starts_with("bank")
            || seg.ends_with("bank")
            || seg.contains("banking")
            || seg.contains("wallet")
            || seg.contains("authenticator")
            || seg.contains("keepass")
            || seg.contains("keypass")
            || seg.contains("passman")
            || seg.contains("keystore")
            || seg.contains("keychain")
            || seg.contains("magisk")
            || seg.contains("kernelsu")
        {
            return true;
        }
    }
    false
}

pub fn matches_payment_or_irreversible_text(text: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "pay now",
        "confirm payment",
        "complete booking",
        "book now",
        "reserve now",
        "place order",
        "buy now",
        "checkout",
        "credit card",
        "card number",
        "cvv",
        "cvc",
        "delete account",
        "transfer money",
        "send money",
        "оплатить",
        "забронировать",
        "подтвердить оплату",
        "удалить аккаунт",
        "今すぐ支払う",
        "予約を確定",
        "購入する",
    ];
    if text.is_empty() {
        return false;
    }
    let lower = text.to_lowercase();
    KEYWORDS.iter().any(|&kw| lower.contains(kw))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBiometricAttestation {
    pub pubkey_b64: String,
    pub sig_b64: String,
    pub challenge_payload: Vec<u8>,
}

pub fn build_biometric_challenge_payload(rpc_id: &str, op: &str, nonce: &str) -> Vec<u8> {
    format!("pockd-phone-approval-v1\n{rpc_id}\n{op}\n{nonce}").into_bytes()
}

pub fn parse_biometric_attestation(
    attestation: Option<&JsonValue>,
    expected_rpc_id: &str,
    expected_op: &str,
    expected_nonce: &str,
) -> Result<ParsedBiometricAttestation, String> {
    let Some(att) = attestation else {
        return Err("missing biometric attestation for sensitive approval".to_string());
    };
    if att.as_object().is_none() {
        return Err("biometric attestation must be an object".to_string());
    }
    reject_unknown_keys(
        att,
        &[
            "alg",
            "rpc_id",
            "op",
            "nonce",
            "validity_sec",
            "pubkey_b64",
            "sig_b64",
        ],
    )?;
    let alg = att
        .find("alg")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "attestation missing alg".to_string())?;
    if alg != "ES256" {
        return Err("biometric attestation must use Keystore-signed ES256".to_string());
    }
    let rpc_id = att
        .find("rpc_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "attestation missing rpc_id".to_string())?;
    if expected_rpc_id.is_empty() || rpc_id != expected_rpc_id {
        return Err("biometric attestation rpc_id mismatch".to_string());
    }
    let op = att
        .find("op")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "attestation missing op".to_string())?;
    if expected_op.is_empty() || op != expected_op {
        return Err("biometric attestation op mismatch".to_string());
    }
    let nonce = att
        .find("nonce")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "attestation missing nonce".to_string())?;
    if nonce != expected_nonce || expected_nonce.is_empty() {
        return Err("biometric attestation nonce mismatch".to_string());
    }
    let validity = att
        .find("validity_sec")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| "attestation missing validity_sec".to_string())?;
    if validity != 0 {
        return Err("biometric attestation key must enforce validity_sec=0".to_string());
    }
    let sig = att
        .find("sig_b64")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let pk = att
        .find("pubkey_b64")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if sig.len() < 32 || sig.len() > 256 || pk.len() < 32 || pk.len() > 256 {
        return Err("ES256 biometric attestation missing signature or public key".to_string());
    }
    Ok(ParsedBiometricAttestation {
        pubkey_b64: pk.to_string(),
        sig_b64: sig.to_string(),
        challenge_payload: build_biometric_challenge_payload(
            expected_rpc_id,
            expected_op,
            expected_nonce,
        ),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecureWindowProbe {
    Clear,
    SecureVisible { window: String },
    Unavailable(String),
}

fn parse_bool_field(line: &str, key: &str) -> Option<bool> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn parse_hex_u64_prefix(raw: &str) -> Option<u64> {
    let hex = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))?;
    let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    u64::from_str_radix(&digits, 16).ok()
}

fn window_block_has_flag_secure(block_lines: &[&str]) -> bool {
    const FLAG_SECURE_BIT: u64 = 0x0000_2000;
    let joined = block_lines.join(" ");
    if joined.contains("isSecure=true") {
        return true;
    }
    let mut search_from = 0usize;
    while let Some(rel) = joined[search_from..].find("fl=") {
        let start = search_from + rel;
        let boundary_ok = start == 0 || {
            let prev = joined.as_bytes()[start - 1];
            prev.is_ascii_whitespace() || prev == b'{' || prev == b'(' || prev == b','
        };
        let after = &joined[start + 3..];
        search_from = start + 3;
        if !boundary_ok {
            continue;
        }
        let end = after.find('}').unwrap_or(after.len());
        let segment = &after[..end];
        for token in segment.split_whitespace() {
            if token.contains('=') {
                break;
            }
            let clean = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            if clean == "SECURE" || clean == "FLAG_SECURE" {
                return true;
            }
            if let Some(mask) = parse_hex_u64_prefix(clean) {
                if (mask & FLAG_SECURE_BIT) != 0 {
                    return true;
                }
            }
        }
    }
    false
}

fn window_block_is_visible(block_lines: &[&str]) -> bool {
    let mut is_on_screen: Option<bool> = None;
    let mut is_visible: Option<bool> = None;
    let mut has_surface: Option<bool> = None;
    let mut view_visibility: Option<u64> = None;
    for &line in block_lines {
        if let Some(v) = parse_bool_field(line, "isOnScreen=") {
            is_on_screen = Some(v);
        }
        if let Some(v) = parse_bool_field(line, "isVisible=") {
            is_visible = Some(v);
        }
        if let Some(v) = parse_bool_field(line, "mHasSurface=") {
            has_surface = Some(v);
        }
        if let Some(idx) = line.find("mViewVisibility=") {
            let rest = &line[idx + "mViewVisibility=".len()..];
            if let Some(v) = parse_hex_u64_prefix(rest) {
                view_visibility = Some(v);
            } else if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(v) = tok.parse::<u64>() {
                    view_visibility = Some(v);
                }
            }
        }
    }
    if is_on_screen == Some(true) || is_visible == Some(true) {
        return true;
    }
    if is_on_screen == Some(false) || is_visible == Some(false) {
        return false;
    }
    if let Some(vis) = view_visibility {
        return vis == 0 && has_surface != Some(false);
    }
    if let Some(surf) = has_surface {
        return surf;
    }
    true
}

pub fn parse_dumpsys_window_secure(output: &str) -> SecureWindowProbe {
    let mut blocks: Vec<(String, Vec<&str>)> = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Window #") {
            let label = sanitize_display_text(trimmed, 128, false);
            blocks.push((label, vec![line]));
        } else if let Some((_, lines)) = blocks.last_mut() {
            lines.push(line);
        }
    }
    if blocks.is_empty() {
        return SecureWindowProbe::Unavailable(
            "no window entries found in dumpsys window output".to_string(),
        );
    }
    for (label, lines) in blocks {
        if window_block_has_flag_secure(&lines) && window_block_is_visible(&lines) {
            return SecureWindowProbe::SecureVisible { window: label };
        }
    }
    SecureWindowProbe::Clear
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiWindowBinding {
    pub package: String,
    pub window_generation: u64,
    pub secure: bool,
    pub observed_at_ms: i64,
}

const UI_TOCTOU_MAX_AGE_MS: i64 = 30_000;

pub fn sanitize_display_text(raw: &str, max_bytes: usize, allow_newlines: bool) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut bytes = 0usize;
    for ch in raw.chars() {
        let cp = ch as u32;
        if cp == 0x0A && allow_newlines {
            if bytes + 1 > max_bytes {
                break;
            }
            out.push('\n');
            bytes += 1;
            continue;
        }
        if cp < 0x20
            || cp == 0x7F
            || (0x0080..=0x009F).contains(&cp)
            || cp == 0x061C
            || (0x200B..=0x200F).contains(&cp)
            || (0x2028..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || cp == 0xFEFF
        {
            continue;
        }
        let width = ch.len_utf8();
        if bytes + width > max_bytes {
            break;
        }
        out.push(ch);
        bytes += width;
    }
    out
}

pub fn validate_draft_intent_uri(uri: &str) -> Result<(), String> {
    if uri.is_empty() || uri.len() > 2048 {
        return Err("intent uri length out of range".to_string());
    }
    validate_scalars_bytes(uri.as_bytes(), "uri", false, false, false)?;
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return validate_url(uri);
    }
    if lower.starts_with("geo:") {
        let rest = &uri[4..];
        if rest.is_empty() || rest.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err("invalid geo uri".to_string());
        }
        return Ok(());
    }
    if lower.starts_with("tel:") {
        let rest = &uri[4..];
        if rest.is_empty()
            || rest.len() > 32
            || !rest
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b' ' | b'(' | b')'))
        {
            return Err("invalid tel uri for dialer draft".to_string());
        }
        return Ok(());
    }
    if lower.starts_with("mailto:") || lower.starts_with("smsto:") {
        let colon = uri.find(':').unwrap();
        let rest = &uri[colon + 1..];
        if rest.is_empty() || rest.len() > 512 {
            return Err("invalid draft recipient uri".to_string());
        }
        return Ok(());
    }
    Err("intent uri scheme must be https, http, geo, tel, mailto, or smsto".to_string())
}

#[derive(Debug, Clone, PartialEq)]
pub struct PhoneRpcRequest {
    pub op: String,
    pub params: JsonValue,
    pub timeout_sec: i32,
    pub wait: bool,
    pub session: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneRpcPollRequest {
    pub id: String,
    pub wait_sec: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PhoneRpcReply {
    pub id: String,
    pub status: String,
    pub code: String,
    pub error: String,
    pub data: JsonValue,
    pub attestation: Option<JsonValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneStageKind {
    Png,
    Webp,
    Jpg,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneStageWriteRequest {
    pub id: String,
    pub kind: PhoneStageKind,
    pub size: usize,
    pub file_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    pub session: String,
}

impl CallerIdentity {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"pid\":{},\"uid\":{},\"gid\":{},\"comm\":{},\"session\":{}}}",
            self.pid,
            self.uid,
            self.gid,
            json_quote(&self.comm),
            json_quote(&self.session),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatScopeLease {
    pub package: String,
    pub conversation_id: String,
    pub max_messages: u32,
    pub used_messages: u32,
}

impl ChatScopeLease {
    pub fn remaining(&self) -> u32 {
        self.max_messages.saturating_sub(self.used_messages)
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"package\":{},\"conversation_id\":{},\"max_messages\":{},\"used_messages\":{},\"remaining_messages\":{}}}",
            json_quote(&self.package),
            json_quote(&self.conversation_id),
            self.max_messages,
            self.used_messages,
            self.remaining(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneLease {
    pub id: String,
    pub categories: BTreeSet<PhoneCategory>,
    pub packages: BTreeSet<String>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub max_calls: u32,
    pub used_calls: u32,
    pub revoke_on_screen_lock: bool,
    pub kill_epoch: u64,
    pub chat_scope: Option<ChatScopeLease>,
    pub location_precision: Option<String>,
}

impl PhoneLease {
    pub fn is_active(&self, now_ms: i64, current_kill_epoch: u64) -> bool {
        self.kill_epoch == current_kill_epoch
            && now_ms < self.expires_at_ms
            && self.used_calls < self.max_calls
    }

    pub fn to_json(&self, now_ms: i64) -> String {
        let mut cats = String::from("[");
        for (idx, cat) in self.categories.iter().enumerate() {
            if idx > 0 {
                cats.push(',');
            }
            cats.push_str(&json_quote(cat.as_str()));
        }
        cats.push(']');

        let mut pkgs = String::from("[");
        for (idx, pkg) in self.packages.iter().enumerate() {
            if idx > 0 {
                pkgs.push(',');
            }
            pkgs.push_str(&json_quote(pkg));
        }
        pkgs.push(']');

        let remaining_sec = ((self.expires_at_ms - now_ms).max(0)) / 1000;
        let mut out = format!(
            "{{\"id\":{},\"categories\":{},\"packages\":{},\"remaining_sec\":{},\"used_calls\":{},\"max_calls\":{},\"revoke_on_screen_lock\":{}",
            json_quote(&self.id),
            cats,
            pkgs,
            remaining_sec,
            self.used_calls,
            self.max_calls,
            json_bool(self.revoke_on_screen_lock),
        );
        if let Some(ref scope) = self.chat_scope {
            out.push_str(",\"chat_scope\":");
            out.push_str(&scope.to_json());
        }
        if let Some(ref prec) = self.location_precision {
            out.push_str(",\"location_precision\":");
            out.push_str(&json_quote(prec));
        }
        out.push('}');
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintState {
    pub source_package: String,
    pub source_conversation: String,
    pub source_op: String,
    pub armed_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintSnapshot {
    pub active: bool,
    pub age_sec: i64,
    pub package: String,
    pub conversation_id: String,
    pub op: String,
}

impl TaintSnapshot {
    pub fn inactive() -> Self {
        Self {
            active: false,
            age_sec: 0,
            package: String::new(),
            conversation_id: String::new(),
            op: String::new(),
        }
    }

    pub fn to_json(&self) -> String {
        if !self.active {
            return "{\"active\":false}".to_string();
        }
        format!(
            "{{\"active\":true,\"age_sec\":{},\"package\":{},\"conversation_id\":{},\"op\":{}}}",
            self.age_sec,
            json_quote(&self.package),
            json_quote(&self.conversation_id),
            json_quote(&self.op),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseGrantRequest {
    pub categories: BTreeSet<PhoneCategory>,
    pub packages: BTreeSet<String>,
    pub ttl_sec: u64,
    pub max_calls: u32,
    pub revoke_on_screen_lock: bool,
    pub chat_scope: Option<ChatScopeLease>,
    pub location_precision: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneControlCommand {
    Status,
    Enable {
        enabled: bool,
        categories: Option<BTreeSet<PhoneCategory>>,
    },
    LeaseGrant(LeaseGrantRequest),
    LeaseRevoke {
        id: Option<String>,
        all: bool,
    },
    Kill,
    ScreenLock,
    ApprovalState {
        active: bool,
    },
    AuditTail {
        limit: usize,
    },
    ResetAttestationKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PepDecision {
    pub spec: PhoneOpSpec,
    pub lease_id: String,
    pub target_package: String,
    pub allowed_packages: Vec<String>,
    pub requires_approval: bool,
    pub requires_biometric: bool,
    pub auto_reply: bool,
    pub location_precision: String,
    pub taint: TaintSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PepDenial {
    pub code: &'static str,
    pub message: String,
    pub circuit_breaker_tripped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneAuditRecord {
    pub seq: u64,
    pub ts: i64,
    pub prev_hash: String,
    pub event: String,
    pub op: String,
    pub tier: u8,
    pub decision: String,
    pub code: String,
    pub caller_pid: i32,
    pub caller_comm: String,
    pub package: String,
    pub lease_id: String,
    pub tainted: bool,
    pub redactions: u32,
    pub hash: String,
}

impl PhoneAuditRecord {
    pub fn canonical_body(&self) -> String {
        format!(
            "{{\"seq\":{},\"ts\":{},\"prev_hash\":{},\"event\":{},\"op\":{},\"tier\":{},\"decision\":{},\"code\":{},\"caller_pid\":{},\"caller_comm\":{},\"package\":{},\"lease_id\":{},\"tainted\":{},\"redactions\":{}}}",
            self.seq,
            self.ts,
            json_quote(&self.prev_hash),
            json_quote(&self.event),
            json_quote(&self.op),
            self.tier,
            json_quote(&self.decision),
            json_quote(&self.code),
            self.caller_pid,
            json_quote(&self.caller_comm),
            json_quote(&self.package),
            json_quote(&self.lease_id),
            json_bool(self.tainted),
            self.redactions,
        )
    }

    pub fn compute_hash(&self) -> String {
        compute_audit_hash(&self.prev_hash, &self.canonical_body())
    }

    pub fn to_json(&self) -> String {
        let body = self.canonical_body();
        format!(
            "{},\"hash\":{}}}",
            &body[..body.len() - 1],
            json_quote(&self.hash)
        )
    }
}

pub fn compute_audit_hash(prev_hash: &str, canonical_body: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(canonical_body.as_bytes());
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn parse_audit_record_line(line: &str) -> Result<PhoneAuditRecord, String> {
    let doc = parse_json(line)?;
    if doc.as_object().is_none() {
        return Err("audit entry must be an object".to_string());
    }
    let seq = doc
        .find("seq")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| "missing seq".to_string())?;
    let ts = doc
        .find("ts")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| "missing ts".to_string())?;
    let prev_hash = doc
        .find("prev_hash")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing prev_hash".to_string())?
        .to_string();
    let event = doc
        .find("event")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing event".to_string())?
        .to_string();
    let op = doc
        .find("op")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let tier = doc
        .find("tier")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0)
        .min(4) as u8;
    let decision = doc
        .find("decision")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let code = doc
        .find("code")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let caller_pid = doc
        .find("caller_pid")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0) as i32;
    let caller_comm = doc
        .find("caller_comm")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let package = doc
        .find("package")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let lease_id = doc
        .find("lease_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let tainted = doc
        .find("tainted")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let redactions = doc
        .find("redactions")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let hash = doc
        .find("hash")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing hash".to_string())?
        .to_string();
    Ok(PhoneAuditRecord {
        seq,
        ts,
        prev_hash,
        event,
        op,
        tier,
        decision,
        code,
        caller_pid,
        caller_comm,
        package,
        lease_id,
        tainted,
        redactions,
        hash,
    })
}

pub fn verify_audit_chain_from(
    records: &[PhoneAuditRecord],
    start_seq: u64,
    initial_prev_hash: &str,
) -> bool {
    let mut expected_prev = initial_prev_hash.to_string();
    let mut expected_seq = start_seq;
    for rec in records {
        if rec.seq != expected_seq {
            return false;
        }
        if rec.prev_hash != expected_prev {
            return false;
        }
        if rec.hash != rec.compute_hash() {
            return false;
        }
        expected_prev = rec.hash.clone();
        expected_seq = expected_seq.saturating_add(1);
    }
    true
}

pub fn verify_audit_chain(records: &[PhoneAuditRecord]) -> bool {
    verify_audit_chain_from(records, 1, GENESIS_AUDIT_HASH)
}

pub fn canonical_taint_key(caller_uid: u32, kill_epoch: u64) -> String {
    format!("uid:{caller_uid}:epoch:{kill_epoch}")
}

pub struct PhonePolicyEngine {
    pub enabled: bool,
    pub enabled_categories: BTreeSet<PhoneCategory>,
    pub leases: BTreeMap<String, PhoneLease>,
    pub next_lease_seq: u64,
    pub kill_epoch: u64,
    pub approval_ui_active: bool,
    pub tier4_denials: VecDeque<i64>,
    pub circuit_breaker_trips: u64,
    pub taints: BTreeMap<String, TaintState>,
    pub last_ui_window: Option<UiWindowBinding>,
    rate_telemetry: TokenBucket,
    rate_tier1: TokenBucket,
    rate_tier2: TokenBucket,
    rate_tier3: TokenBucket,
}

impl Default for PhonePolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PhonePolicyEngine {
    pub fn new() -> Self {
        Self {
            enabled: false,
            enabled_categories: BTreeSet::new(),
            leases: BTreeMap::new(),
            next_lease_seq: 1,
            kill_epoch: 0,
            approval_ui_active: false,
            tier4_denials: VecDeque::new(),
            circuit_breaker_trips: 0,
            taints: BTreeMap::new(),
            last_ui_window: None,
            rate_telemetry: TokenBucket::new(15.0, 5.0),
            rate_tier1: TokenBucket::new(8.0, 2.0),
            rate_tier2: TokenBucket::new(6.0, 1.0),
            rate_tier3: TokenBucket::new(4.0, 0.5),
        }
    }

    pub fn prune_expired(&mut self, now_ms: i64) {
        let epoch = self.kill_epoch;
        self.leases
            .retain(|_, lease| lease.is_active(now_ms, epoch));
        self.taints
            .retain(|_, t| now_ms.saturating_sub(t.armed_at_ms) < DEFAULT_TAINT_TTL_MS);
        while let Some(&front) = self.tier4_denials.front() {
            if now_ms.saturating_sub(front) > CIRCUIT_BREAKER_WINDOW_MS {
                self.tier4_denials.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn set_enabled(
        &mut self,
        enabled: bool,
        categories: Option<BTreeSet<PhoneCategory>>,
    ) -> bool {
        let killed = !enabled && self.enabled;
        self.enabled = enabled;
        if let Some(cats) = categories {
            self.enabled_categories = cats;
        } else if enabled && self.enabled_categories.is_empty() {
            self.enabled_categories.insert(PhoneCategory::Telemetry);
            self.enabled_categories.insert(PhoneCategory::Notify);
        }
        if !enabled {
            self.trigger_kill();
        }
        killed
    }

    pub fn grant_lease(
        &mut self,
        req: LeaseGrantRequest,
        now_ms: i64,
    ) -> Result<PhoneLease, String> {
        self.prune_expired(now_ms);
        if !self.enabled {
            return Err("enable phone control before granting a lease".to_string());
        }
        if self.leases.len() >= MAX_PHONE_LEASES {
            return Err("too many active phone leases, revoke one first".to_string());
        }
        for pkg in &req.packages {
            if !is_valid_package_name(pkg) {
                return Err(format!("invalid package name {pkg}"));
            }
            if is_tier4_forbidden_package(pkg) {
                return Err(format!(
                    "package {pkg} is hard-forbidden by tier-4 security policy"
                ));
            }
        }
        let mut packages = req.packages;
        if let Some(ref scope) = req.chat_scope {
            if !is_valid_package_name(&scope.package) {
                return Err(format!("invalid chat_scope package {}", scope.package));
            }
            if is_tier4_forbidden_package(&scope.package) {
                return Err(format!(
                    "chat_scope package {} is hard-forbidden by tier-4 security policy",
                    scope.package
                ));
            }
            if scope.conversation_id.is_empty() || scope.conversation_id.len() > 128 {
                return Err("chat_scope conversation_id must be 1..128 bytes".to_string());
            }
            if scope.max_messages == 0 || scope.max_messages > 50 {
                return Err("chat_scope max_messages must be 1..50".to_string());
            }
            packages.insert(scope.package.clone());
        }
        let location_precision = match req.location_precision {
            Some(ref p) => {
                if p != "coarse" && p != "fine" {
                    return Err("location_precision must be coarse or fine".to_string());
                }
                Some(p.clone())
            }
            None if req.categories.contains(&PhoneCategory::Location) => Some("coarse".to_string()),
            None => None,
        };
        let seq = self.next_lease_seq;
        self.next_lease_seq += 1;
        let id = format!("lease-{seq}");
        let lease = PhoneLease {
            id: id.clone(),
            categories: req.categories,
            packages,
            created_at_ms: now_ms,
            expires_at_ms: now_ms + (req.ttl_sec as i64) * 1000,
            max_calls: req.max_calls,
            used_calls: 0,
            revoke_on_screen_lock: req.revoke_on_screen_lock,
            kill_epoch: self.kill_epoch,
            chat_scope: req.chat_scope,
            location_precision,
        };
        self.leases.insert(id, lease.clone());
        Ok(lease)
    }

    pub fn revoke_lease(&mut self, id: Option<&str>, all: bool) -> usize {
        if all {
            let n = self.leases.len();
            self.leases.clear();
            return n;
        }
        match id {
            Some(target) => usize::from(self.leases.remove(target).is_some()),
            None => 0,
        }
    }

    pub fn trigger_kill(&mut self) -> usize {
        let revoked = self.leases.len();
        self.leases.clear();
        self.taints.clear();
        self.kill_epoch = self.kill_epoch.wrapping_add(1);
        self.approval_ui_active = false;
        self.last_ui_window = None;
        revoked
    }

    pub fn on_screen_lock(&mut self) -> usize {
        let before = self.leases.len();
        self.leases.retain(|_, lease| !lease.revoke_on_screen_lock);
        self.last_ui_window = None;
        before.saturating_sub(self.leases.len())
    }

    pub fn clear_ui_window(&mut self) {
        self.last_ui_window = None;
    }

    pub fn try_consume_telemetry(&mut self, now_ms: i64) -> bool {
        self.rate_telemetry.try_consume(now_ms)
    }

    pub fn record_ui_window(
        &mut self,
        package: &str,
        window_generation: u64,
        secure: bool,
        now_ms: i64,
    ) {
        if window_generation == 0 || package.is_empty() {
            return;
        }
        self.last_ui_window = Some(UiWindowBinding {
            package: package.to_string(),
            window_generation,
            secure,
            observed_at_ms: now_ms,
        });
    }

    pub fn arm_taint(
        &mut self,
        caller_uid: u32,
        package: &str,
        conversation_id: &str,
        op: &str,
        now_ms: i64,
    ) {
        self.taints
            .retain(|_, t| now_ms.saturating_sub(t.armed_at_ms) < DEFAULT_TAINT_TTL_MS);
        let key = canonical_taint_key(caller_uid, self.kill_epoch);
        let (merged_pkg, merged_conv) = match self.taints.get(&key) {
            Some(existing)
                if now_ms.saturating_sub(existing.armed_at_ms) < DEFAULT_TAINT_TTL_MS =>
            {
                if existing.source_package != package {
                    ("*".to_string(), "*".to_string())
                } else if existing.source_conversation != conversation_id {
                    (package.to_string(), "*".to_string())
                } else {
                    (package.to_string(), conversation_id.to_string())
                }
            }
            _ => (package.to_string(), conversation_id.to_string()),
        };
        if !self.taints.contains_key(&key) && self.taints.len() >= MAX_TAINT_ENTRIES {
            if let Some(oldest_key) = self
                .taints
                .iter()
                .min_by_key(|(_, state)| state.armed_at_ms)
                .map(|(k, _)| k.clone())
            {
                self.taints.remove(&oldest_key);
            }
        }
        self.taints.insert(
            key,
            TaintState {
                source_package: merged_pkg,
                source_conversation: merged_conv,
                source_op: op.to_string(),
                armed_at_ms: now_ms,
            },
        );
    }

    pub fn taint_for(&self, caller_uid: u32, now_ms: i64) -> TaintSnapshot {
        let key = canonical_taint_key(caller_uid, self.kill_epoch);
        let Some(state) = self.taints.get(&key) else {
            return TaintSnapshot::inactive();
        };
        let elapsed_ms = now_ms.saturating_sub(state.armed_at_ms);
        if elapsed_ms >= DEFAULT_TAINT_TTL_MS {
            return TaintSnapshot::inactive();
        }
        TaintSnapshot {
            active: true,
            age_sec: elapsed_ms / 1000,
            package: state.source_package.clone(),
            conversation_id: state.source_conversation.clone(),
            op: state.source_op.clone(),
        }
    }

    fn record_tier4_denial(&mut self, now_ms: i64) -> bool {
        self.tier4_denials.push_back(now_ms);
        while let Some(&front) = self.tier4_denials.front() {
            if now_ms.saturating_sub(front) > CIRCUIT_BREAKER_WINDOW_MS {
                self.tier4_denials.pop_front();
            } else {
                break;
            }
        }
        if self.tier4_denials.len() >= CIRCUIT_BREAKER_THRESHOLD {
            self.tier4_denials.clear();
            self.circuit_breaker_trips += 1;
            self.trigger_kill();
            return true;
        }
        false
    }

    pub fn evaluate_rpc(
        &mut self,
        req: &PhoneRpcRequest,
        caller_uid: u32,
        now_ms: i64,
    ) -> Result<PepDecision, PepDenial> {
        self.prune_expired(now_ms);
        if !self.enabled {
            return Err(PepDenial {
                code: "E_DISABLED",
                message: "phone control is disabled in pockd Controls".to_string(),
                circuit_breaker_tripped: false,
            });
        }
        let Some(spec) = lookup_phone_op(&req.op) else {
            return Err(PepDenial {
                code: "E_UNKNOWN_OP",
                message: format!("unsupported phone rpc op {}", req.op),
                circuit_breaker_tripped: false,
            });
        };
        let target_package = extract_target_package(&req.params).unwrap_or_default();
        if !target_package.is_empty() {
            if !is_valid_package_name(&target_package) {
                return Err(PepDenial {
                    code: "E_INVALID_PARAMS",
                    message: format!("invalid target package {target_package}"),
                    circuit_breaker_tripped: false,
                });
            }
            if is_tier4_forbidden_package(&target_package) {
                let tripped = self.record_tier4_denial(now_ms);
                return Err(PepDenial {
                    code: "E_TIER4_FORBIDDEN",
                    message: format!("package {target_package} is hard-forbidden by tier-4 policy"),
                    circuit_breaker_tripped: tripped,
                });
            }
        }
        if self.approval_ui_active && spec.category == PhoneCategory::Ui {
            return Err(PepDenial {
                code: "E_APPROVAL_ACTIVE",
                message: "ui automation is blocked while an approval prompt is active".to_string(),
                circuit_breaker_tripped: false,
            });
        }
        if !self.enabled_categories.contains(&spec.category) {
            return Err(PepDenial {
                code: "E_CATEGORY_DISABLED",
                message: format!(
                    "category {} is disabled in pockd Controls",
                    spec.category.as_str()
                ),
                circuit_breaker_tripped: false,
            });
        }
        let bucket_ok = match spec.tier {
            PhoneTier::Tier0 => self.rate_telemetry.try_consume(now_ms),
            PhoneTier::Tier1 => self.rate_tier1.try_consume(now_ms),
            PhoneTier::Tier2 => self.rate_tier2.try_consume(now_ms),
            PhoneTier::Tier3 | PhoneTier::Tier4 => self.rate_tier3.try_consume(now_ms),
        };
        if !bucket_ok {
            return Err(PepDenial {
                code: "E_RATE_LIMITED",
                message: "phone rpc rate limit exceeded".to_string(),
                circuit_breaker_tripped: false,
            });
        }

        let taint = self.taint_for(caller_uid, now_ms);
        let mut matched_lease_id = String::new();
        let mut allowed_packages = Vec::new();
        let mut requires_approval = spec.requires_approval;
        let mut requires_biometric = spec.requires_biometric;
        let mut auto_reply = false;
        let mut granted_location_precision = String::new();

        if spec.op == "chat.reply" {
            let conv_id = req
                .params
                .find("conversation_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let mode = req
                .params
                .find("mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("draft");
            let epoch = self.kill_epoch;
            let scoped_id = self
                .leases
                .values()
                .find(|lease| {
                    lease.is_active(now_ms, epoch)
                        && lease.categories.contains(&PhoneCategory::Chat)
                        && lease.chat_scope.as_ref().is_some_and(|sc| {
                            sc.package == target_package
                                && sc.conversation_id == conv_id
                                && sc.remaining() > 0
                        })
                })
                .map(|l| l.id.clone());

            let cross_boundary_tainted = taint.active
                && (taint.package.is_empty()
                    || taint.package == "*"
                    || taint.package != target_package
                    || (!taint.conversation_id.is_empty() && taint.conversation_id != conv_id));

            if mode == "auto" {
                let Some(lid) = scoped_id else {
                    return Err(PepDenial {
                        code: "E_NO_SCOPED_CHAT_LEASE",
                        message: format!(
                            "no active scoped chat auto-reply lease for {target_package}:{conv_id}"
                        ),
                        circuit_breaker_tripped: false,
                    });
                };
                if cross_boundary_tainted {
                    return Err(PepDenial {
                        code: "E_CROSS_APP_TAINT",
                        message: format!(
                            "auto-reply blocked: session was tainted by {} and cannot auto-send to {}:{}",
                            taint.package, target_package, conv_id
                        ),
                        circuit_breaker_tripped: false,
                    });
                }
                if let Some(lease) = self.leases.get_mut(&lid) {
                    lease.used_calls = lease.used_calls.saturating_add(1);
                    if let Some(ref mut sc) = lease.chat_scope {
                        sc.used_messages = sc.used_messages.saturating_add(1);
                    }
                    allowed_packages = lease.packages.iter().cloned().collect();
                }
                matched_lease_id = lid;
                requires_approval = false;
                requires_biometric = false;
                auto_reply = true;
            } else {
                let pkg_lease_id = scoped_id.or_else(|| {
                    self.leases
                        .values()
                        .find(|lease| {
                            lease.is_active(now_ms, epoch)
                                && lease.categories.contains(&PhoneCategory::Chat)
                                && lease.packages.contains(&target_package)
                        })
                        .map(|l| l.id.clone())
                });
                let Some(lid) = pkg_lease_id else {
                    return Err(PepDenial {
                        code: "E_NO_LEASE",
                        message: format!("no active chat lease covers package {target_package}"),
                        circuit_breaker_tripped: false,
                    });
                };
                if let Some(lease) = self.leases.get_mut(&lid) {
                    lease.used_calls = lease.used_calls.saturating_add(1);
                    allowed_packages = lease.packages.iter().cloned().collect();
                }
                matched_lease_id = lid;
                requires_approval = true;
                requires_biometric = cross_boundary_tainted;
            }
        } else if spec.op == "location.get" {
            let requested = req
                .params
                .find("precision")
                .and_then(JsonValue::as_str)
                .unwrap_or("coarse");
            let epoch = self.kill_epoch;
            let has_any_loc = self.leases.values().any(|lease| {
                lease.is_active(now_ms, epoch)
                    && lease.categories.contains(&PhoneCategory::Location)
            });
            let found_id = self
                .leases
                .values()
                .find(|lease| {
                    lease.is_active(now_ms, epoch)
                        && lease.categories.contains(&PhoneCategory::Location)
                        && (requested == "coarse"
                            || lease.location_precision.as_deref() == Some("fine"))
                })
                .map(|l| l.id.clone());
            let Some(lid) = found_id else {
                if has_any_loc && requested == "fine" {
                    return Err(PepDenial {
                        code: "E_LOCATION_PRECISION_DENIED",
                        message: "active location lease only permits coarse precision".to_string(),
                        circuit_breaker_tripped: false,
                    });
                }
                return Err(PepDenial {
                    code: "E_NO_LEASE",
                    message: "no active lease covers category location".to_string(),
                    circuit_breaker_tripped: false,
                });
            };
            if let Some(lease) = self.leases.get_mut(&lid) {
                lease.used_calls = lease.used_calls.saturating_add(1);
                granted_location_precision = requested.to_string();
            }
            matched_lease_id = lid;
        } else if spec.requires_lease {
            let epoch = self.kill_epoch;
            let found_id = self
                .leases
                .values()
                .find(|lease| {
                    lease.is_active(now_ms, epoch)
                        && lease.categories.contains(&spec.category)
                        && (!spec.requires_package_allowlist
                            || (target_package.is_empty() && !lease.packages.is_empty())
                            || (!target_package.is_empty()
                                && lease.packages.contains(&target_package)))
                })
                .map(|l| l.id.clone());
            let Some(lid) = found_id else {
                return Err(PepDenial {
                    code: "E_NO_LEASE",
                    message: format!(
                        "no active lease covers category {}{}",
                        spec.category.as_str(),
                        if target_package.is_empty() {
                            if spec.requires_package_allowlist {
                                " with allow-listed packages".to_string()
                            } else {
                                String::new()
                            }
                        } else {
                            format!(" for package {target_package}")
                        }
                    ),
                    circuit_breaker_tripped: false,
                });
            };
            if let Some(lease) = self.leases.get_mut(&lid) {
                lease.used_calls = lease.used_calls.saturating_add(1);
                allowed_packages = lease.packages.iter().cloned().collect();
            }
            matched_lease_id = lid;
        }

        if spec.op == "intent.open" {
            let uri_lower = req
                .params
                .find("uri")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let has_explicit_pkg = !target_package.is_empty();
            if taint.active
                || ((uri_lower.starts_with("http://") || uri_lower.starts_with("https://"))
                    && has_explicit_pkg)
            {
                requires_approval = true;
            }
        }

        if matches!(spec.op, "ui.tap" | "ui.swipe" | "ui.type") {
            let expected_pkg = req
                .params
                .find("expected_package")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let expected_gen = req
                .params
                .find("window_generation")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let Some(ref binding) = self.last_ui_window else {
                return Err(PepDenial {
                    code: "E_TOCTOU_NO_SNAPSHOT",
                    message: "call ui.tree before performing ui gestures".to_string(),
                    circuit_breaker_tripped: false,
                });
            };
            if binding.secure {
                return Err(PepDenial {
                    code: "E_PROTECTED_WINDOW",
                    message: "active window is marked FLAG_SECURE".to_string(),
                    circuit_breaker_tripped: false,
                });
            }
            if now_ms.saturating_sub(binding.observed_at_ms) > UI_TOCTOU_MAX_AGE_MS {
                return Err(PepDenial {
                    code: "E_TOCTOU_STALE",
                    message: "ui snapshot expired; capture a fresh ui.tree first".to_string(),
                    circuit_breaker_tripped: false,
                });
            }
            if binding.package != expected_pkg || binding.window_generation != expected_gen {
                return Err(PepDenial {
                    code: "E_TOCTOU_WINDOW_CHANGED",
                    message: format!(
                        "window changed (expected {}:{} but observed {}:{})",
                        expected_pkg, expected_gen, binding.package, binding.window_generation
                    ),
                    circuit_breaker_tripped: false,
                });
            }
        }

        if matches!(spec.op, "ui.tap" | "ui.swipe" | "ui.type" | "app.open") {
            let text_param = req
                .params
                .find("text")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let confirm_sensitive = req
                .params
                .find("confirm_sensitive")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let cross_app_tainted = taint.active
                && (taint.package.is_empty()
                    || taint.package == "*"
                    || (!target_package.is_empty() && taint.package != target_package));
            if confirm_sensitive || matches_payment_or_irreversible_text(text_param) {
                requires_approval = true;
                requires_biometric = true;
            } else if cross_app_tainted {
                requires_approval = true;
                if matches!(spec.op, "ui.tap" | "ui.swipe" | "ui.type") {
                    requires_biometric = true;
                }
            }
        }

        Ok(PepDecision {
            spec,
            lease_id: matched_lease_id,
            target_package,
            allowed_packages,
            requires_approval,
            requires_biometric,
            auto_reply,
            location_precision: granted_location_precision,
            taint,
        })
    }

    pub fn status_json(
        &mut self,
        now_ms: i64,
        pending_count: usize,
        audit_head_hash: &str,
    ) -> String {
        self.prune_expired(now_ms);
        let mut cats = String::from("[");
        for (idx, c) in self.enabled_categories.iter().enumerate() {
            if idx > 0 {
                cats.push(',');
            }
            cats.push_str(&json_quote(c.as_str()));
        }
        cats.push(']');

        let mut leases = String::from("[");
        for (idx, lease) in self.leases.values().enumerate() {
            if idx > 0 {
                leases.push(',');
            }
            leases.push_str(&lease.to_json(now_ms));
        }
        leases.push(']');

        format!(
            "{{\"enabled\":{},\"categories\":{},\"leases\":{},\"pending_count\":{},\"kill_epoch\":{},\"approval_ui_active\":{},\"circuit_breaker_trips\":{},\"recent_tier4_denials\":{},\"audit_head_hash\":{}}}",
            json_bool(self.enabled),
            cats,
            leases,
            pending_count,
            self.kill_epoch,
            json_bool(self.approval_ui_active),
            self.circuit_breaker_trips,
            self.tier4_denials.len(),
            json_quote(audit_head_hash),
        )
    }
}

fn extract_target_package(params: &JsonValue) -> Option<String> {
    if let Some(pkg) = params.find("package").and_then(JsonValue::as_str) {
        if !pkg.is_empty() {
            return Some(pkg.to_string());
        }
    }
    if let Some(pkg) = params.find("expected_package").and_then(JsonValue::as_str) {
        if !pkg.is_empty() {
            return Some(pkg.to_string());
        }
    }
    None
}

fn reject_unknown_keys(doc: &JsonValue, allowed: &[&str]) -> Result<(), String> {
    if let Some(members) = doc.as_object() {
        for (k, _) in members {
            if !allowed.iter().any(|&a| a == k) {
                return Err(format!("unexpected field {k}"));
            }
        }
    }
    Ok(())
}

pub fn validate_phone_op_params(op: &str, params: &JsonValue) -> Result<(), String> {
    if params.as_object().is_none() {
        return Err("field params must be a json object".to_string());
    }
    match op {
        "ops.list" | "session.state" | "device.state" | "device.battery" | "device.network"
        | "device.volume" | "clipboard.read" => {
            reject_unknown_keys(params, &[])?;
            Ok(())
        }
        "notify.rich" => {
            reject_unknown_keys(params, &["title", "body", "url", "tag", "priority"])?;
            let title = params
                .find("title")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "notify.rich requires string field title".to_string())?;
            if title.is_empty() || title.len() > 120 {
                return Err("notify.rich title must be 1..120 bytes".to_string());
            }
            validate_scalars_bytes(title.as_bytes(), "title", false, false, false)?;
            if let Some(body_val) = params.find("body") {
                if !body_val.is_null() {
                    let body = body_val
                        .as_str()
                        .ok_or_else(|| "field body must be a string".to_string())?;
                    if body.len() > 500 {
                        return Err("notify.rich body exceeds 500 bytes".to_string());
                    }
                    validate_scalars_bytes(body.as_bytes(), "body", true, false, false)?;
                }
            }
            if let Some(url_val) = params.find("url") {
                if !url_val.is_null() {
                    let url = url_val
                        .as_str()
                        .ok_or_else(|| "field url must be a string".to_string())?;
                    validate_url(url)?;
                }
            }
            if let Some(tag_val) = params.find("tag") {
                if !tag_val.is_null() {
                    let tag = tag_val
                        .as_str()
                        .ok_or_else(|| "field tag must be a string".to_string())?;
                    validate_tag(tag)?;
                }
            }
            if let Some(prio_val) = params.find("priority") {
                if !prio_val.is_null() {
                    let prio = prio_val
                        .as_str()
                        .ok_or_else(|| "field priority must be a string".to_string())?;
                    if !matches!(prio, "low" | "default" | "high") {
                        return Err("priority must be low, default, or high".to_string());
                    }
                }
            }
            Ok(())
        }
        "media.control" => {
            reject_unknown_keys(params, &["action"])?;
            let action = params
                .find("action")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "media.control requires string field action".to_string())?;
            if !matches!(
                action,
                "play" | "pause" | "toggle" | "next" | "previous" | "stop"
            ) {
                return Err(
                    "media.control action must be play, pause, toggle, next, previous, or stop"
                        .to_string(),
                );
            }
            Ok(())
        }
        "flashlight.set" => {
            reject_unknown_keys(params, &["enabled"])?;
            params
                .find("enabled")
                .and_then(JsonValue::as_bool)
                .ok_or_else(|| "flashlight.set requires boolean field enabled".to_string())?;
            Ok(())
        }
        "intent.open" => {
            reject_unknown_keys(params, &["action", "uri", "subject", "body", "package"])?;
            let action = params
                .find("action")
                .and_then(JsonValue::as_str)
                .unwrap_or("view");
            if !matches!(action, "view" | "geo" | "dial" | "sendto") {
                return Err(
                    "intent.open action must be draft-only view, geo, dial, or sendto".to_string(),
                );
            }
            let uri = params
                .find("uri")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "intent.open requires string field uri".to_string())?;
            validate_draft_intent_uri(uri)?;
            let lower = uri.to_ascii_lowercase();
            match action {
                "geo" if !lower.starts_with("geo:") => {
                    return Err("geo action requires geo: uri".to_string());
                }
                "dial" if !lower.starts_with("tel:") => {
                    return Err("dial action requires tel: uri".to_string());
                }
                "sendto" if !(lower.starts_with("mailto:") || lower.starts_with("smsto:")) => {
                    return Err("sendto action requires mailto: or smsto: uri".to_string());
                }
                "view"
                    if !(lower.starts_with("http://")
                        || lower.starts_with("https://")
                        || lower.starts_with("geo:")) =>
                {
                    return Err("view action requires http, https, or geo uri".to_string());
                }
                _ => {}
            }
            if let Some(sub) = params.find("subject").and_then(JsonValue::as_str) {
                if sub.len() > 200 {
                    return Err("intent subject exceeds 200 bytes".to_string());
                }
                validate_scalars_bytes(sub.as_bytes(), "subject", false, false, false)?;
            }
            if let Some(body) = params.find("body").and_then(JsonValue::as_str) {
                if body.len() > 1000 {
                    return Err("intent body exceeds 1000 bytes".to_string());
                }
                validate_scalars_bytes(body.as_bytes(), "body", true, false, false)?;
            }
            if let Some(pkg) = params.find("package").and_then(JsonValue::as_str) {
                if !is_valid_package_name(pkg) {
                    return Err("invalid package name in intent.open".to_string());
                }
            }
            Ok(())
        }
        "notify.list" | "chat.list" => {
            reject_unknown_keys(params, &["package", "limit"])?;
            if let Some(pv) = params.find("package") {
                if !pv.is_null() {
                    let pkg = pv
                        .as_str()
                        .ok_or_else(|| "field package must be a string".to_string())?;
                    if !is_valid_package_name(pkg) {
                        return Err("invalid package name".to_string());
                    }
                }
            }
            if let Some(lv) = params.find("limit") {
                if !lv.is_null() {
                    let n = lv
                        .as_u64()
                        .ok_or_else(|| "field limit must be an integer".to_string())?;
                    if !(1..=50).contains(&n) {
                        return Err("limit must be between 1 and 50".to_string());
                    }
                }
            }
            Ok(())
        }
        "chat.read" => {
            reject_unknown_keys(params, &["package", "conversation_id", "limit"])?;
            let pkg = params
                .find("package")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "chat.read requires string field package".to_string())?;
            if !is_valid_package_name(pkg) {
                return Err("invalid package name in chat.read".to_string());
            }
            let conv = params
                .find("conversation_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "chat.read requires string field conversation_id".to_string())?;
            if conv.is_empty() || conv.len() > 128 {
                return Err("conversation_id must be 1..128 bytes".to_string());
            }
            validate_scalars_bytes(conv.as_bytes(), "conversation_id", false, false, false)?;
            if let Some(lv) = params.find("limit") {
                if !lv.is_null() {
                    let n = lv
                        .as_u64()
                        .ok_or_else(|| "field limit must be an integer".to_string())?;
                    if !(1..=50).contains(&n) {
                        return Err("limit must be between 1 and 50".to_string());
                    }
                }
            }
            Ok(())
        }
        "chat.reply" => {
            reject_unknown_keys(params, &["package", "conversation_id", "text", "mode"])?;
            let pkg = params
                .find("package")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "chat.reply requires string field package".to_string())?;
            if !is_valid_package_name(pkg) {
                return Err("invalid package name in chat.reply".to_string());
            }
            let conv = params
                .find("conversation_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "chat.reply requires string field conversation_id".to_string())?;
            if conv.is_empty() || conv.len() > 128 {
                return Err("conversation_id must be 1..128 bytes".to_string());
            }
            validate_scalars_bytes(conv.as_bytes(), "conversation_id", false, false, false)?;
            let text = params
                .find("text")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "chat.reply requires string field text".to_string())?;
            if text.is_empty() || text.len() > 1000 {
                return Err("chat.reply text must be 1..1000 bytes".to_string());
            }
            validate_scalars_bytes(text.as_bytes(), "text", true, false, false)?;
            if let Some(mv) = params.find("mode") {
                if !mv.is_null() {
                    let mode = mv
                        .as_str()
                        .ok_or_else(|| "field mode must be a string".to_string())?;
                    if !matches!(mode, "draft" | "auto") {
                        return Err("chat.reply mode must be draft or auto".to_string());
                    }
                }
            }
            Ok(())
        }
        "ui.tree" => {
            reject_unknown_keys(params, &["package", "max_nodes"])?;
            if let Some(pv) = params.find("package") {
                if !pv.is_null() {
                    let pkg = pv
                        .as_str()
                        .ok_or_else(|| "field package must be a string".to_string())?;
                    if !is_valid_package_name(pkg) {
                        return Err("invalid package name in ui.tree".to_string());
                    }
                }
            }
            if let Some(mv) = params.find("max_nodes") {
                if !mv.is_null() {
                    let n = mv
                        .as_u64()
                        .ok_or_else(|| "field max_nodes must be an integer".to_string())?;
                    if !(1..=250).contains(&n) {
                        return Err("max_nodes must be between 1 and 250".to_string());
                    }
                }
            }
            Ok(())
        }
        "ui.screenshot" => {
            reject_unknown_keys(params, &["package", "format", "max_width"])?;
            if let Some(pv) = params.find("package") {
                if !pv.is_null() {
                    let pkg = pv
                        .as_str()
                        .ok_or_else(|| "field package must be a string".to_string())?;
                    if !is_valid_package_name(pkg) {
                        return Err("invalid package name in ui.screenshot".to_string());
                    }
                }
            }
            if let Some(fv) = params.find("format") {
                if !fv.is_null() {
                    let fmt = fv
                        .as_str()
                        .ok_or_else(|| "field format must be a string".to_string())?;
                    if !matches!(fmt, "png" | "webp" | "jpg") {
                        return Err("screenshot format must be png, webp, or jpg".to_string());
                    }
                }
            }
            if let Some(wv) = params.find("max_width") {
                if !wv.is_null() {
                    let w = wv
                        .as_u64()
                        .ok_or_else(|| "field max_width must be an integer".to_string())?;
                    if !(240..=1440).contains(&w) {
                        return Err("max_width must be between 240 and 1440".to_string());
                    }
                }
            }
            Ok(())
        }
        "app.open" => {
            reject_unknown_keys(params, &["package"])?;
            let pkg = params
                .find("package")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "app.open requires string field package".to_string())?;
            if !is_valid_package_name(pkg) {
                return Err("invalid package name in app.open".to_string());
            }
            Ok(())
        }
        "ui.tap" => {
            reject_unknown_keys(
                params,
                &[
                    "expected_package",
                    "window_generation",
                    "x",
                    "y",
                    "node_id",
                    "text",
                    "confirm_sensitive",
                ],
            )?;
            let pkg = params
                .find("expected_package")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "ui.tap requires expected_package".to_string())?;
            if !is_valid_package_name(pkg) {
                return Err("invalid expected_package in ui.tap".to_string());
            }
            let gen = params
                .find("window_generation")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| "ui.tap requires positive integer window_generation".to_string())?;
            if gen == 0 {
                return Err("window_generation must be >= 1".to_string());
            }
            let has_xy = params.find("x").is_some() || params.find("y").is_some();
            if has_xy {
                let x = params
                    .find("x")
                    .and_then(JsonValue::as_u64)
                    .ok_or_else(|| "ui.tap x must be an integer 0..4096".to_string())?;
                let y = params
                    .find("y")
                    .and_then(JsonValue::as_u64)
                    .ok_or_else(|| "ui.tap y must be an integer 0..4096".to_string())?;
                if x > 4096 || y > 4096 {
                    return Err("ui.tap coordinates out of bounds".to_string());
                }
            }
            let has_node = if let Some(nv) = params.find("node_id") {
                if nv.is_null() {
                    false
                } else {
                    let s = nv
                        .as_str()
                        .ok_or_else(|| "node_id must be a string".to_string())?;
                    if s.is_empty() || s.len() > 64 {
                        return Err("node_id must be 1..64 bytes".to_string());
                    }
                    validate_scalars_bytes(s.as_bytes(), "node_id", false, false, false)?;
                    true
                }
            } else {
                false
            };
            let has_text = if let Some(tv) = params.find("text") {
                if tv.is_null() {
                    false
                } else {
                    let s = tv
                        .as_str()
                        .ok_or_else(|| "text must be a string".to_string())?;
                    if s.is_empty() || s.len() > 120 {
                        return Err("ui.tap text must be 1..120 bytes".to_string());
                    }
                    validate_scalars_bytes(s.as_bytes(), "text", false, false, false)?;
                    true
                }
            } else {
                false
            };
            if !has_xy && !has_node && !has_text {
                return Err("ui.tap requires (x, y), node_id, or text".to_string());
            }
            if let Some(cv) = params.find("confirm_sensitive") {
                if !cv.is_null() && cv.as_bool().is_none() {
                    return Err("confirm_sensitive must be a boolean".to_string());
                }
            }
            Ok(())
        }
        "ui.swipe" => {
            reject_unknown_keys(
                params,
                &[
                    "expected_package",
                    "window_generation",
                    "x1",
                    "y1",
                    "x2",
                    "y2",
                    "duration_ms",
                    "confirm_sensitive",
                ],
            )?;
            let pkg = params
                .find("expected_package")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "ui.swipe requires expected_package".to_string())?;
            if !is_valid_package_name(pkg) {
                return Err("invalid expected_package in ui.swipe".to_string());
            }
            let gen = params
                .find("window_generation")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| {
                    "ui.swipe requires positive integer window_generation".to_string()
                })?;
            if gen == 0 {
                return Err("window_generation must be >= 1".to_string());
            }
            let mut coords = [0u64; 4];
            for (idx, coord) in ["x1", "y1", "x2", "y2"].iter().enumerate() {
                let v = params
                    .find(coord)
                    .and_then(JsonValue::as_u64)
                    .ok_or_else(|| format!("ui.swipe requires integer {coord}"))?;
                if v > 4096 {
                    return Err(format!("ui.swipe {coord} out of bounds"));
                }
                coords[idx] = v;
            }
            let dx = coords[0].abs_diff(coords[2]);
            let dy = coords[1].abs_diff(coords[3]);
            if dx * dx + dy * dy < MIN_SWIPE_DISTANCE_PX * MIN_SWIPE_DISTANCE_PX {
                return Err(format!(
                    "ui.swipe distance must be at least {MIN_SWIPE_DISTANCE_PX} pixels"
                ));
            }
            if let Some(dv) = params.find("duration_ms") {
                if !dv.is_null() {
                    let ms = dv
                        .as_u64()
                        .ok_or_else(|| "duration_ms must be an integer".to_string())?;
                    if !(50..=2000).contains(&ms) {
                        return Err("duration_ms must be between 50 and 2000".to_string());
                    }
                }
            }
            if let Some(cv) = params.find("confirm_sensitive") {
                if !cv.is_null() && cv.as_bool().is_none() {
                    return Err("confirm_sensitive must be a boolean".to_string());
                }
            }
            Ok(())
        }
        "ui.type" => {
            reject_unknown_keys(
                params,
                &[
                    "expected_package",
                    "window_generation",
                    "text",
                    "node_id",
                    "clear",
                ],
            )?;
            let pkg = params
                .find("expected_package")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "ui.type requires expected_package".to_string())?;
            if !is_valid_package_name(pkg) {
                return Err("invalid expected_package in ui.type".to_string());
            }
            let gen = params
                .find("window_generation")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| "ui.type requires positive integer window_generation".to_string())?;
            if gen == 0 {
                return Err("window_generation must be >= 1".to_string());
            }
            let text = params
                .find("text")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "ui.type requires string field text".to_string())?;
            if text.is_empty() || text.len() > 1000 {
                return Err("ui.type text must be 1..1000 bytes".to_string());
            }
            validate_scalars_bytes(text.as_bytes(), "text", true, false, false)?;
            if let Some(nv) = params.find("node_id") {
                if !nv.is_null() {
                    let s = nv
                        .as_str()
                        .ok_or_else(|| "node_id must be a string".to_string())?;
                    if s.is_empty() || s.len() > 64 {
                        return Err("node_id must be 1..64 bytes".to_string());
                    }
                    validate_scalars_bytes(s.as_bytes(), "node_id", false, false, false)?;
                }
            }
            if let Some(cv) = params.find("clear") {
                if !cv.is_null() && cv.as_bool().is_none() {
                    return Err("clear must be a boolean".to_string());
                }
            }
            Ok(())
        }
        "ui.back" => {
            reject_unknown_keys(params, &["expected_package", "window_generation"])?;
            if let Some(pv) = params.find("expected_package") {
                if !pv.is_null() {
                    let pkg = pv
                        .as_str()
                        .ok_or_else(|| "expected_package must be a string".to_string())?;
                    if !is_valid_package_name(pkg) {
                        return Err("invalid expected_package in ui.back".to_string());
                    }
                }
            }
            if let Some(gv) = params.find("window_generation") {
                if !gv.is_null() {
                    let g = gv
                        .as_u64()
                        .ok_or_else(|| "window_generation must be an integer".to_string())?;
                    if g == 0 {
                        return Err("window_generation must be >= 1".to_string());
                    }
                }
            }
            Ok(())
        }
        "location.get" => {
            reject_unknown_keys(params, &["precision"])?;
            if let Some(pv) = params.find("precision") {
                if !pv.is_null() {
                    let prec = pv
                        .as_str()
                        .ok_or_else(|| "field precision must be a string".to_string())?;
                    if !matches!(prec, "coarse" | "fine") {
                        return Err("location precision must be coarse or fine".to_string());
                    }
                }
            }
            Ok(())
        }
        "appfunction.list" => {
            reject_unknown_keys(params, &["package"])?;
            if let Some(pv) = params.find("package") {
                if !pv.is_null() {
                    let pkg = pv
                        .as_str()
                        .ok_or_else(|| "field package must be a string".to_string())?;
                    if !is_valid_package_name(pkg) {
                        return Err("invalid package name in appfunction.list".to_string());
                    }
                }
            }
            Ok(())
        }
        "appfunction.execute" => {
            reject_unknown_keys(params, &["package", "function_id", "arguments"])?;
            let pkg = params
                .find("package")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "appfunction.execute requires string field package".to_string())?;
            if !is_valid_package_name(pkg) {
                return Err("invalid package name in appfunction.execute".to_string());
            }
            let fid = params
                .find("function_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    "appfunction.execute requires string field function_id".to_string()
                })?;
            if fid.is_empty() || fid.len() > 128 {
                return Err("function_id must be 1..128 bytes".to_string());
            }
            validate_scalars_bytes(fid.as_bytes(), "function_id", false, false, false)?;
            if let Some(av) = params.find("arguments") {
                if !av.is_null() {
                    if av.as_object().is_none() {
                        return Err("arguments must be a json object".to_string());
                    }
                    if serialize_json_value(av).len() > 4096 {
                        return Err("appfunction arguments exceed 4096 bytes".to_string());
                    }
                }
            }
            Ok(())
        }
        _ => Err(format!("unsupported phone rpc op {op}")),
    }
}

pub fn parse_phone_rpc_from_doc(doc: &JsonValue) -> Result<PhoneRpcRequest, String> {
    reject_unknown_keys(
        doc,
        &["cmd", "op", "params", "timeout_sec", "wait", "session"],
    )?;
    let op = doc
        .find("op")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string field op".to_string())?;
    if lookup_phone_op(op).is_none() {
        return Err(format!("unsupported phone rpc op {op}"));
    }
    let params = match doc.find("params") {
        None => JsonValue::Object(Vec::new()),
        Some(v) if v.is_null() => JsonValue::Object(Vec::new()),
        Some(v) => v.clone(),
    };
    validate_phone_op_params(op, &params)?;

    let mut timeout_sec = DEFAULT_PHONE_RPC_TIMEOUT_SEC;
    if let Some(v) = doc.find("timeout_sec") {
        if !v.is_null() {
            let n = v
                .as_i64()
                .ok_or_else(|| "field timeout_sec must be an integer".to_string())?;
            if !(MIN_PHONE_RPC_TIMEOUT_SEC as i64..=MAX_PHONE_RPC_TIMEOUT_SEC as i64).contains(&n) {
                return Err(format!(
                    "timeout_sec must be between {MIN_PHONE_RPC_TIMEOUT_SEC} and {MAX_PHONE_RPC_TIMEOUT_SEC}"
                ));
            }
            timeout_sec = n as i32;
        }
    }

    let mut wait = true;
    if let Some(v) = doc.find("wait") {
        if !v.is_null() {
            wait = v
                .as_bool()
                .ok_or_else(|| "field wait must be a boolean".to_string())?;
        }
    }

    let mut session = String::new();
    if let Some(v) = doc.find("session") {
        if !v.is_null() {
            let s = v
                .as_str()
                .ok_or_else(|| "field session must be a string".to_string())?;
            if !s.is_empty() {
                if !is_valid_session_name(s) {
                    return Err("field session must be a valid session name".to_string());
                }
                session = s.to_string();
            }
        }
    }

    Ok(PhoneRpcRequest {
        op: op.to_string(),
        params,
        timeout_sec,
        wait,
        session,
    })
}

pub fn parse_phone_rpc_poll_from_doc(doc: &JsonValue) -> Result<PhoneRpcPollRequest, String> {
    reject_unknown_keys(doc, &["cmd", "id", "wait_sec"])?;
    let id = doc
        .find("id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string field id".to_string())?;
    validate_tag(id)?;
    let mut wait_sec = 0i32;
    if let Some(v) = doc.find("wait_sec") {
        if !v.is_null() {
            let n = v
                .as_i64()
                .ok_or_else(|| "field wait_sec must be an integer".to_string())?;
            if !(0..=MAX_PHONE_POLL_WAIT_SEC as i64).contains(&n) {
                return Err(format!(
                    "wait_sec must be between 0 and {MAX_PHONE_POLL_WAIT_SEC}"
                ));
            }
            wait_sec = n as i32;
        }
    }
    Ok(PhoneRpcPollRequest {
        id: id.to_string(),
        wait_sec,
    })
}

pub fn parse_bridge_rpc_reply(raw_json: &str) -> Result<PhoneRpcReply, String> {
    if raw_json.len() > MAX_PHONE_RPC_REPLY_BYTES {
        return Err(format!(
            "rpc reply exceeds {MAX_PHONE_RPC_REPLY_BYTES} bytes"
        ));
    }
    let doc = parse_json(raw_json)?;
    if doc.as_object().is_none() {
        return Err("rpc reply must be a json object".to_string());
    }
    reject_unknown_keys(
        &doc,
        &["id", "status", "code", "error", "data", "attestation"],
    )?;
    let id = doc
        .find("id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string field id".to_string())?;
    validate_tag(id)?;
    let status = doc
        .find("status")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing string field status".to_string())?;
    if !matches!(status, "approved" | "denied" | "unavailable" | "error") {
        return Err("status must be approved, denied, unavailable, or error".to_string());
    }
    let code = match doc.find("code") {
        None => String::new(),
        Some(v) if v.is_null() => String::new(),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "field code must be a string".to_string())?;
            if !s.is_empty() {
                validate_tag(s)?;
            }
            s.to_string()
        }
    };
    let error = match doc.find("error") {
        None => String::new(),
        Some(v) if v.is_null() => String::new(),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "field error must be a string".to_string())?;
            if s.len() > 500 {
                return Err("field error exceeds 500 bytes".to_string());
            }
            validate_scalars_bytes(s.as_bytes(), "error", false, false, false)?;
            s.to_string()
        }
    };
    let data = match doc.find("data") {
        None => JsonValue::Object(Vec::new()),
        Some(v) if v.is_null() => JsonValue::Object(Vec::new()),
        Some(v) => {
            let serialized = serialize_json_value(v);
            if serialized.len() > MAX_PHONE_RPC_DATA_BYTES {
                return Err(format!(
                    "rpc reply data exceeds {MAX_PHONE_RPC_DATA_BYTES} bytes"
                ));
            }
            v.clone()
        }
    };
    let attestation = match doc.find("attestation") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => {
            if v.as_object().is_none() {
                return Err("field attestation must be a json object".to_string());
            }
            Some(v.clone())
        }
    };
    Ok(PhoneRpcReply {
        id: id.to_string(),
        status: status.to_string(),
        code,
        error,
        data,
        attestation,
    })
}

pub fn parse_phone_stage_write(argument: &str) -> Result<PhoneStageWriteRequest, String> {
    let words = split_whitespace(argument);
    if words.len() != 3 {
        return Err("expected PHONE_STAGE_WRITE <id> <png|webp|jpg|json> <bytes>".to_string());
    }
    if !is_valid_id(words[0]) {
        return Err("stage id must be exactly 16 lower-case hex characters".to_string());
    }
    let (kind, suffix) = match words[1] {
        "png" => (PhoneStageKind::Png, ".png"),
        "webp" => (PhoneStageKind::Webp, ".webp"),
        "jpg" => (PhoneStageKind::Jpg, ".jpg"),
        "json" => (PhoneStageKind::Json, ".json"),
        _ => return Err("stage kind must be png, webp, jpg, or json".to_string()),
    };
    let size = match parse_bounded_unsigned(words[2], MAX_PHONE_STAGE_BYTES as u64) {
        Some(v) if v > 0 => v as usize,
        _ => {
            return Err(format!(
                "stage size must be between 1 and {MAX_PHONE_STAGE_BYTES} bytes"
            ));
        }
    };
    Ok(PhoneStageWriteRequest {
        id: words[0].to_string(),
        kind,
        size,
        file_name: format!("{}{}", words[0], suffix),
    })
}

fn parse_category_list(val: &JsonValue) -> Result<BTreeSet<PhoneCategory>, String> {
    let items = val
        .as_array()
        .ok_or_else(|| "field categories must be an array".to_string())?;
    let mut out = BTreeSet::new();
    for item in items {
        let name = item
            .as_str()
            .ok_or_else(|| "category entries must be strings".to_string())?;
        let cat = PhoneCategory::parse(name)
            .ok_or_else(|| format!("unknown phone control category {name}"))?;
        out.insert(cat);
    }
    Ok(out)
}

pub fn parse_phone_control_command(argument: &str) -> Result<PhoneControlCommand, String> {
    let trimmed = argument.trim();
    if trimmed.is_empty() || trimmed == "status" {
        return Ok(PhoneControlCommand::Status);
    }
    let (sub, rest) = match trimmed.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    };
    match sub {
        "status" => {
            if !rest.is_empty() {
                return Err("PHONE_CONTROL status takes no argument".to_string());
            }
            Ok(PhoneControlCommand::Status)
        }
        "kill" => {
            if !rest.is_empty() {
                return Err("PHONE_CONTROL kill takes no argument".to_string());
            }
            Ok(PhoneControlCommand::Kill)
        }
        "screen_lock" => {
            if !rest.is_empty() {
                return Err("PHONE_CONTROL screen_lock takes no argument".to_string());
            }
            Ok(PhoneControlCommand::ScreenLock)
        }
        "enable" => {
            let doc = parse_json(rest)?;
            if doc.as_object().is_none() {
                return Err("PHONE_CONTROL enable expects a json object".to_string());
            }
            reject_unknown_keys(&doc, &["enabled", "categories"])?;
            let enabled = doc
                .find("enabled")
                .and_then(JsonValue::as_bool)
                .ok_or_else(|| "missing boolean field enabled".to_string())?;
            let categories = match doc.find("categories") {
                None => None,
                Some(v) if v.is_null() => None,
                Some(v) => Some(parse_category_list(v)?),
            };
            Ok(PhoneControlCommand::Enable {
                enabled,
                categories,
            })
        }
        "lease_grant" => {
            let doc = parse_json(rest)?;
            if doc.as_object().is_none() {
                return Err("PHONE_CONTROL lease_grant expects a json object".to_string());
            }
            reject_unknown_keys(
                &doc,
                &[
                    "categories",
                    "packages",
                    "ttl_sec",
                    "max_calls",
                    "revoke_on_screen_lock",
                    "chat_scope",
                    "location_precision",
                ],
            )?;
            let cat_val = doc
                .find("categories")
                .ok_or_else(|| "lease_grant requires field categories".to_string())?;
            let categories = parse_category_list(cat_val)?;
            if categories.is_empty() {
                return Err("lease_grant requires at least one category".to_string());
            }
            let mut packages = BTreeSet::new();
            if let Some(pv) = doc.find("packages") {
                if !pv.is_null() {
                    let items = pv
                        .as_array()
                        .ok_or_else(|| "field packages must be an array".to_string())?;
                    if items.len() > MAX_LEASE_PACKAGES {
                        return Err(format!(
                            "packages cannot exceed {MAX_LEASE_PACKAGES} entries"
                        ));
                    }
                    for item in items {
                        let pkg = item
                            .as_str()
                            .ok_or_else(|| "package entries must be strings".to_string())?;
                        if !is_valid_package_name(pkg) {
                            return Err(format!("invalid package name {pkg}"));
                        }
                        if is_tier4_forbidden_package(pkg) {
                            return Err(format!(
                                "package {pkg} is hard-forbidden by tier-4 security policy"
                            ));
                        }
                        packages.insert(pkg.to_string());
                    }
                }
            }
            let ttl_sec = match doc.find("ttl_sec") {
                None => 900u64,
                Some(v) if v.is_null() => 900u64,
                Some(v) => {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| "field ttl_sec must be an integer".to_string())?;
                    if !(MIN_LEASE_TTL_SEC..=MAX_LEASE_TTL_SEC).contains(&n) {
                        return Err(format!(
                            "ttl_sec must be between {MIN_LEASE_TTL_SEC} and {MAX_LEASE_TTL_SEC}"
                        ));
                    }
                    n
                }
            };
            let max_calls = match doc.find("max_calls") {
                None => 60u32,
                Some(v) if v.is_null() => 60u32,
                Some(v) => {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| "field max_calls must be an integer".to_string())?;
                    if n == 0 || n > MAX_LEASE_CALLS as u64 {
                        return Err(format!("max_calls must be between 1 and {MAX_LEASE_CALLS}"));
                    }
                    n as u32
                }
            };
            let revoke_on_screen_lock = match doc.find("revoke_on_screen_lock") {
                None => true,
                Some(v) if v.is_null() => true,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| "field revoke_on_screen_lock must be a boolean".to_string())?,
            };
            let chat_scope = match doc.find("chat_scope") {
                None => None,
                Some(v) if v.is_null() => None,
                Some(v) => {
                    if v.as_object().is_none() {
                        return Err("field chat_scope must be a json object".to_string());
                    }
                    reject_unknown_keys(v, &["package", "conversation_id", "max_messages"])?;
                    let pkg = v
                        .find("package")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| "chat_scope requires string field package".to_string())?;
                    if !is_valid_package_name(pkg) {
                        return Err(format!("invalid chat_scope package {pkg}"));
                    }
                    if is_tier4_forbidden_package(pkg) {
                        return Err(format!(
                            "chat_scope package {pkg} is hard-forbidden by tier-4 security policy"
                        ));
                    }
                    let conv = v
                        .find("conversation_id")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| {
                            "chat_scope requires string field conversation_id".to_string()
                        })?;
                    if conv.is_empty() || conv.len() > 128 {
                        return Err("chat_scope conversation_id must be 1..128 bytes".to_string());
                    }
                    validate_scalars_bytes(
                        conv.as_bytes(),
                        "conversation_id",
                        false,
                        false,
                        false,
                    )?;
                    let max_messages = match v.find("max_messages") {
                        None => 10u32,
                        Some(mv) if mv.is_null() => 10u32,
                        Some(mv) => {
                            let n = mv.as_u64().ok_or_else(|| {
                                "chat_scope max_messages must be an integer".to_string()
                            })?;
                            if !(1..=50).contains(&n) {
                                return Err("chat_scope max_messages must be 1..50".to_string());
                            }
                            n as u32
                        }
                    };
                    Some(ChatScopeLease {
                        package: pkg.to_string(),
                        conversation_id: conv.to_string(),
                        max_messages,
                        used_messages: 0,
                    })
                }
            };
            let location_precision = match doc.find("location_precision") {
                None => None,
                Some(v) if v.is_null() => None,
                Some(v) => {
                    let prec = v
                        .as_str()
                        .ok_or_else(|| "field location_precision must be a string".to_string())?;
                    if !matches!(prec, "coarse" | "fine") {
                        return Err("location_precision must be coarse or fine".to_string());
                    }
                    Some(prec.to_string())
                }
            };
            Ok(PhoneControlCommand::LeaseGrant(LeaseGrantRequest {
                categories,
                packages,
                ttl_sec,
                max_calls,
                revoke_on_screen_lock,
                chat_scope,
                location_precision,
            }))
        }
        "lease_revoke" => {
            let doc = parse_json(rest)?;
            if doc.as_object().is_none() {
                return Err("PHONE_CONTROL lease_revoke expects a json object".to_string());
            }
            reject_unknown_keys(&doc, &["id", "all"])?;
            let id = match doc.find("id") {
                None => None,
                Some(v) if v.is_null() => None,
                Some(v) => {
                    let s = v
                        .as_str()
                        .ok_or_else(|| "field id must be a string".to_string())?;
                    validate_tag(s)?;
                    Some(s.to_string())
                }
            };
            let all = match doc.find("all") {
                None => false,
                Some(v) if v.is_null() => false,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| "field all must be a boolean".to_string())?,
            };
            if (id.is_some() && all) || (id.is_none() && !all) {
                return Err("lease_revoke requires either id or all=true".to_string());
            }
            Ok(PhoneControlCommand::LeaseRevoke { id, all })
        }
        "approval_state" => {
            let doc = parse_json(rest)?;
            if doc.as_object().is_none() {
                return Err("PHONE_CONTROL approval_state expects a json object".to_string());
            }
            reject_unknown_keys(&doc, &["active"])?;
            let active = doc
                .find("active")
                .and_then(JsonValue::as_bool)
                .ok_or_else(|| "missing boolean field active".to_string())?;
            Ok(PhoneControlCommand::ApprovalState { active })
        }
        "audit_tail" => {
            let mut limit = 50usize;
            if !rest.is_empty() {
                let doc = parse_json(rest)?;
                if doc.as_object().is_none() {
                    return Err("PHONE_CONTROL audit_tail expects a json object".to_string());
                }
                reject_unknown_keys(&doc, &["limit"])?;
                if let Some(v) = doc.find("limit") {
                    if !v.is_null() {
                        let n = v
                            .as_u64()
                            .ok_or_else(|| "field limit must be an integer".to_string())?;
                        limit = (n as usize).clamp(1, 200);
                    }
                }
            }
            Ok(PhoneControlCommand::AuditTail { limit })
        }
        "reset_attestation_key" => {
            if !rest.is_empty() {
                return Err("PHONE_CONTROL reset_attestation_key takes no argument".to_string());
            }
            Ok(PhoneControlCommand::ResetAttestationKey)
        }
        _ => Err(format!("unknown PHONE_CONTROL subcommand {sub}")),
    }
}

pub fn serialize_ops_catalog() -> String {
    let mut out = String::from("{\"ops\":[");
    for (idx, spec) in PHONE_OPS.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"op\":{},\"tier\":{},\"category\":{},\"requires_lease\":{},\"requires_approval\":{},\"requires_biometric\":{}}}",
            json_quote(spec.op),
            json_number(spec.tier as i64),
            json_quote(spec.category.as_str()),
            json_bool(spec.requires_lease),
            json_bool(spec.requires_approval),
            json_bool(spec.requires_biometric),
        ));
    }
    out.push_str("]}");
    out
}
