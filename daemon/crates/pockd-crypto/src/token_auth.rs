// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::ffi::CString;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const TOKEN_HEX_LENGTH: usize = 64;
pub const TOKEN_FILE_READ_LIMIT: usize = 4096;
pub const SHA256_DIGEST_SIZE: usize = 32;
pub const SHA256_BLOCK_SIZE: usize = 64;
pub const SERVER_PROOF_LABEL: &str = "pockd-server-v1:";
pub const CLIENT_PROOF_LABEL: &str = "pockd-client-v1:";

type HmacSha256 = Hmac<Sha256>;

pub fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn sha256_raw(data: &[u8]) -> [u8; SHA256_DIGEST_SIZE] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; SHA256_DIGEST_SIZE];
    out.copy_from_slice(&digest);
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex_lower(&sha256_raw(data))
}

pub fn hmac_sha256_raw(key: &[u8], message: &[u8]) -> [u8; SHA256_DIGEST_SIZE] {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key size");
    mac.update(message);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; SHA256_DIGEST_SIZE];
    out.copy_from_slice(&result);
    out
}

pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    to_hex_lower(&hmac_sha256_raw(key, message))
}

pub fn constant_time_equals(lhs: &[u8], rhs: &[u8]) -> bool {
    let longest = lhs.len().max(rhs.len());
    let mut diff = lhs.len() ^ rhs.len();
    let mut folded = 0u8;
    while diff != 0 {
        folded |= (diff & 0xFF) as u8;
        diff >>= 8;
    }
    let mut acc = folded;
    for i in 0..longest {
        let a = if i < lhs.len() { lhs[i] } else { 0 };
        let b = if i < rhs.len() { rhs[i] } else { 0 };
        acc |= a ^ b;
    }
    bool::from(acc.ct_eq(&0u8))
}

fn is_token_trim_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C | 0x00)
}

pub fn normalize(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut start = 0;
    while start < bytes.len() && is_token_trim_byte(bytes[start]) {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && is_token_trim_byte(bytes[end - 1]) {
        end -= 1;
    }
    bytes[start..end]
        .iter()
        .map(|&b| {
            if (b'A'..=b'F').contains(&b) {
                (b + 32) as char
            } else {
                b as char
            }
        })
        .collect()
}

pub fn is_valid_hex_token(token: &str) -> bool {
    token.len() == TOKEN_HEX_LENGTH && token.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn verify(expected_token: &str, presented_token: &str) -> bool {
    if expected_token.len() != TOKEN_HEX_LENGTH {
        return false;
    }
    let normalized = normalize(presented_token);
    let well_formed = is_valid_hex_token(&normalized);
    let equal = constant_time_equals(expected_token.as_bytes(), normalized.as_bytes());
    well_formed && equal
}

pub fn random_bytes(buf: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(buf).map_err(|e| format!("failed to read random bytes: {e}"))
}

pub fn random_hex(byte_count: usize) -> Result<String, String> {
    let mut buf = vec![0u8; byte_count];
    random_bytes(&mut buf)?;
    Ok(to_hex_lower(&buf))
}

pub fn build_proof(token: &str, label: &str, client_nonce: &str, server_nonce: &str) -> String {
    let mut message =
        String::with_capacity(label.len() + client_nonce.len() + 1 + server_nonce.len());
    message.push_str(label);
    message.push_str(client_nonce);
    message.push(':');
    message.push_str(server_nonce);
    hmac_sha256_hex(token.as_bytes(), message.as_bytes())
}

pub fn verify_hmac_proof(
    token: &str,
    label: &str,
    client_nonce: &str,
    server_nonce: &str,
    presented_proof: &str,
) -> bool {
    let normalized = normalize(presented_proof);
    let expected = build_proof(token, label, client_nonce, server_nonce);
    let well_formed = is_valid_hex_token(&normalized);
    let equal = constant_time_equals(expected.as_bytes(), normalized.as_bytes());
    well_formed && equal
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedToken {
    pub token: String,
    pub warning: Option<String>,
}

pub fn load_from_file(path: &str, require_strict_mode: bool) -> Result<LoadedToken, String> {
    let cpath =
        CString::new(path).map_err(|_| format!("cannot open token file {path}: invalid path"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open token file {path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let result = read_opened_token_fd(fd, path, require_strict_mode);
    unsafe {
        libc::close(fd);
    }
    result
}

fn read_opened_token_fd(
    fd: i32,
    path: &str,
    require_strict_mode: bool,
) -> Result<LoadedToken, String> {
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut info) } != 0 {
        return Err(format!(
            "cannot stat token file {path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if (info.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!("token file {path} is not a regular file"));
    }
    if require_strict_mode && unsafe { libc::geteuid() } == 0 && info.st_uid != 0 {
        return Err(format!("token file {path} must be owned by uid 0"));
    }
    let perms = (info.st_mode & 0o777) as u32;
    let mut warning = None;
    if (perms & 0o077) != 0 {
        let octal = format!("0{perms:03o}");
        if require_strict_mode {
            return Err(format!(
                "token file {path} must be mode 0600, found {octal}"
            ));
        }
        warning = Some(format!(
            "token file {path} is mode {octal}, expected 0600 outside host test mode"
        ));
    }
    let mut raw = Vec::new();
    let mut chunk = [0u8; 512];
    while raw.len() < TOKEN_FILE_READ_LIMIT {
        let to_read = (TOKEN_FILE_READ_LIMIT - raw.len()).min(chunk.len());
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut libc::c_void, to_read) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("cannot read token file {path}: {err}"));
        }
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n as usize]);
    }
    let raw_str = String::from_utf8_lossy(&raw);
    let normalized = normalize(&raw_str);
    if !is_valid_hex_token(&normalized) {
        return Err(format!(
            "token file {path} must contain exactly 64 hex characters"
        ));
    }
    Ok(LoadedToken {
        token: normalized,
        warning,
    })
}
