// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

const BRIDGE_HELPERS: &[(&str, u32)] = &[
    ("pockd_bridge.py", 0o644),
    ("pockd_phone.py", 0o644),
    ("pockd_phone_mcp.py", 0o644),
    ("pockd_phone_helpers.py", 0o644),
    ("open-url", 0o755),
    ("notify-android", 0o755),
    ("ask-android", 0o755),
    ("keep-awake", 0o755),
    ("xdg-open", 0o755),
    ("pockd-phone", 0o755),
];

const HANDOFF_SOURCES: &[&str] = &[
    "rootfs/bin/pockd_handoff.py",
    "rootfs/bin/pockd_qr.py",
    "rootfs/bin/pockd_secrets.py",
    "rootfs/bin/pockd_aesgcm.py",
    "rootfs/bin/pockd_bridge.py",
    "rootfs/bin/pockd-handoff",
    "skills/pockd-handoff/SKILL.md",
    "tools/build-handoff-pyz.py",
];

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn parse_helper_version(script: &str) -> i32 {
    for line in script.lines() {
        if let Some(rest) = line.strip_prefix("HELPER_VERSION = ") {
            let trimmed = rest.trim();
            if !trimmed.is_empty()
                && trimmed.len() <= 6
                && trimmed.bytes().all(|b| b.is_ascii_digit())
            {
                if let Ok(v) = trimmed.parse::<i32>() {
                    return v;
                }
            }
        }
    }
    panic!("HELPER_VERSION not found in rootfs/bin/pockd-kit");
}

fn find_repo_root(manifest_dir: &Path) -> PathBuf {
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("pockd-runtime must live under <repo>/daemon/crates/pockd-runtime")
        .to_path_buf()
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let repo_root = find_repo_root(&manifest_dir);
    let bin_dir = repo_root.join("rootfs").join("bin");

    let kit_path = bin_dir.join("pockd-kit");
    println!("cargo:rerun-if-changed={}", kit_path.display());
    let kit_bytes = fs::read(&kit_path).expect("cannot read rootfs/bin/pockd-kit");
    let kit_text = String::from_utf8(kit_bytes.clone()).expect("pockd-kit must be UTF-8");
    let kit_version = parse_helper_version(&kit_text);
    let kit_out = out_dir.join("pockd-kit");
    fs::write(&kit_out, &kit_bytes).expect("cannot write staged pockd-kit");

    let handoff_pyz_out = out_dir.join("pockd-handoff.pyz");
    for rel in HANDOFF_SOURCES {
        let p = repo_root.join(rel);
        println!("cargo:rerun-if-changed={}", p.display());
    }
    let builder = repo_root.join("tools").join("build-handoff-pyz.py");
    let status = Command::new("python3")
        .arg(&builder)
        .arg("--output")
        .arg(&handoff_pyz_out)
        .status()
        .expect("failed to execute python3 tools/build-handoff-pyz.py");
    assert!(status.success(), "tools/build-handoff-pyz.py failed");
    let handoff_bytes = fs::read(&handoff_pyz_out).expect("cannot read built pockd-handoff.pyz");
    assert!(
        handoff_bytes.starts_with(b"#!/usr/bin/env python3\n"),
        "handoff zipapp must start with python3 shebang"
    );
    let handoff_sha = sha256_hex(&handoff_bytes);

    let phone_skill_path = repo_root
        .join("skills")
        .join("pockd-phone")
        .join("SKILL.md");
    println!("cargo:rerun-if-changed={}", phone_skill_path.display());
    let phone_skill_bytes =
        fs::read(&phone_skill_path).expect("cannot read skills/pockd-phone/SKILL.md");
    assert!(
        !phone_skill_bytes.is_empty(),
        "pockd-phone SKILL.md is empty"
    );
    assert!(
        !phone_skill_bytes.contains(&b'\r'),
        "pockd-phone SKILL.md must use unix line endings"
    );
    let phone_skill_sha = sha256_hex(&phone_skill_bytes);
    fs::write(out_dir.join("pockd-phone-skill.md"), &phone_skill_bytes)
        .expect("cannot stage pockd-phone SKILL.md");

    let mut generated = String::new();
    generated.push_str("pub const KIT_HELPER_VERSION: i32 = ");
    generated.push_str(&kit_version.to_string());
    generated.push_str(";\n");
    generated.push_str("pub const KIT_HELPER_SCRIPT: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/pockd-kit\"));\n\n");

    generated.push_str("pub const HANDOFF_HELPER_SHA256: &str = \"");
    generated.push_str(&handoff_sha);
    generated.push_str("\";\n");
    generated.push_str("pub const HANDOFF_HELPER_BYTES: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/pockd-handoff.pyz\"));\n\n");

    generated.push_str("pub const PHONE_SKILL_SHA256: &str = \"");
    generated.push_str(&phone_skill_sha);
    generated.push_str("\";\n");
    generated.push_str("pub const PHONE_SKILL_BYTES: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/pockd-phone-skill.md\"));\n\n");

    generated.push_str("#[derive(Debug, Clone, Copy)]\n");
    generated.push_str("pub struct BridgeHelperSpec {\n");
    generated.push_str("    pub file_name: &'static str,\n");
    generated.push_str("    pub sha256: &'static str,\n");
    generated.push_str("    pub mode: u32,\n");
    generated.push_str("    pub data: &'static [u8],\n");
    generated.push_str("}\n\n");

    let mut max_bridge_bytes = 0usize;
    let mut entries_src = String::new();
    for &(name, mode) in BRIDGE_HELPERS {
        let src_path = bin_dir.join(name);
        println!("cargo:rerun-if-changed={}", src_path.display());
        let bytes = fs::read(&src_path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", src_path.display()));
        assert!(!bytes.is_empty(), "bridge helper {name} is empty");
        assert!(
            !bytes.contains(&b'\r'),
            "bridge helper {name} must use unix line endings"
        );
        max_bridge_bytes = max_bridge_bytes.max(bytes.len());
        let sha = sha256_hex(&bytes);
        let staged_name = format!("bridge-{name}");
        fs::write(out_dir.join(&staged_name), &bytes).expect("cannot stage bridge helper");
        entries_src.push_str(&format!(
            "    BridgeHelperSpec {{ file_name: \"{name}\", sha256: \"{sha}\", mode: 0o{mode:o}, data: include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{staged_name}\")) }},\n"
        ));
    }

    generated.push_str(&format!(
        "pub const BRIDGE_HELPER_MAX_BYTES: usize = {max_bridge_bytes};\n"
    ));
    generated.push_str("pub const BRIDGE_HELPERS: &[BridgeHelperSpec] = &[\n");
    generated.push_str(&entries_src);
    generated.push_str("];\n");

    fs::write(out_dir.join("embedded_helpers.rs"), generated)
        .expect("cannot write embedded_helpers.rs");
}
