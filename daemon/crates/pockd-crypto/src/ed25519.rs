// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use ed25519_dalek::{Signature, VerifyingKey};

pub const ED25519_PUBLIC_KEY_SIZE: usize = 32;
pub const ED25519_SIGNATURE_SIZE: usize = 64;

const FIELD_PRIME_LE: [u8; 32] = [
    0xED, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
];

fn is_canonical_point_encoding(encoded: &[u8; 32]) -> bool {
    let mut y = *encoded;
    let sign = (y[31] >> 7) & 1;
    y[31] &= 0x7F;
    let mut less_than_p = false;
    for i in (0..32).rev() {
        if y[i] < FIELD_PRIME_LE[i] {
            less_than_p = true;
            break;
        }
        if y[i] > FIELD_PRIME_LE[i] {
            return false;
        }
    }
    if !less_than_p {
        return false;
    }
    let is_one = y[0] == 1 && y[1..].iter().all(|&b| b == 0);
    let is_neg_one = y[0] == 0xEC && y[1..31].iter().all(|&b| b == 0xFF) && y[31] == 0x7F;
    if sign == 1 && (is_one || is_neg_one) {
        return false;
    }
    true
}

pub fn is_acceptable_public_key(public_key: &[u8; ED25519_PUBLIC_KEY_SIZE]) -> bool {
    if !is_canonical_point_encoding(public_key) {
        return false;
    }
    match VerifyingKey::from_bytes(public_key) {
        Ok(vk) => !vk.is_weak(),
        Err(_) => false,
    }
}

pub fn verify(
    public_key: &[u8; ED25519_PUBLIC_KEY_SIZE],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_SIZE],
) -> bool {
    if !is_acceptable_public_key(public_key) {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(message, &sig).is_ok()
}
