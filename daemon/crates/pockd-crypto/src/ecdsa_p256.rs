// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::cmp::Ordering;

use pockd_protocol::json::JsonValue;
use pockd_protocol::phone::parse_biometric_attestation;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const P256_SPKI_DER_LEN: usize = 91;

const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

const P_MOD: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
const P_R: [u64; 4] = [
    0x0000_0000_0000_0001,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_fffe,
];
const P_R2: [u64; 4] = [
    0x0000_0000_0000_0003,
    0xffff_fffb_ffff_ffff,
    0xffff_ffff_ffff_fffe,
    0x0000_0004_ffff_fffd,
];
const P_MINUS_2: [u64; 4] = [
    0xffff_ffff_ffff_fffd,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
const P_M0_INV: u64 = 0x0000_0000_0000_0001;

const N_MOD: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];
const N_R: [u64; 4] = [
    0x0c46_353d_039c_daaf,
    0x4319_0552_58e8_617b,
    0x0000_0000_0000_0000,
    0x0000_0000_ffff_ffff,
];
const N_R2: [u64; 4] = [
    0x8324_4c95_be79_eea2,
    0x4699_799c_49bd_6fa6,
    0x2845_b239_2b6b_ec59,
    0x66e1_2d94_f3d9_5620,
];
const N_MINUS_2: [u64; 4] = [
    0xf3b9_cac2_fc63_254f,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];
const N_M0_INV: u64 = 0xccd1_c8aa_ee00_bc4f;

const P256_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];
const P256_GX: [u64; 4] = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];
const P256_GY: [u64; 4] = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

const ZERO: [u64; 4] = [0, 0, 0, 0];
const ONE: [u64; 4] = [1, 0, 0, 0];

fn is_zero(a: &[u64; 4]) -> bool {
    a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0
}

fn cmp_u256(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }
    Ordering::Equal
}

fn add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry as u64)
}

fn sub_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 || b2);
    }
    (out, borrow)
}

fn add_mod(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (sum, carry) = add_raw(&a, &b);
    if carry != 0 || cmp_u256(&sum, &m) != Ordering::Less {
        sub_raw(&sum, &m).0
    } else {
        sum
    }
}

fn sub_mod(a: [u64; 4], b: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (diff, borrow) = sub_raw(&a, &b);
    if borrow != 0 {
        add_raw(&diff, &m).0
    } else {
        diff
    }
}

fn mont_mul(a: [u64; 4], b: [u64; 4], m: [u64; 4], m0_inv: u64) -> [u64; 4] {
    let mut t = [0u64; 5];
    for &ai in &a {
        let mut carry = 0u128;
        for j in 0..4 {
            let prod = (t[j] as u128) + (ai as u128) * (b[j] as u128) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let sum = (t[4] as u128) + carry;
        t[4] = sum as u64;
        let t5 = (sum >> 64) as u64;

        let u = t[0].wrapping_mul(m0_inv);
        let mut rcarry = ((t[0] as u128) + (u as u128) * (m[0] as u128)) >> 64;
        for j in 1..4 {
            let prod = (t[j] as u128) + (u as u128) * (m[j] as u128) + rcarry;
            t[j - 1] = prod as u64;
            rcarry = prod >> 64;
        }
        let sum2 = (t[4] as u128) + rcarry;
        t[3] = sum2 as u64;
        t[4] = t5 + ((sum2 >> 64) as u64);
    }
    let out = [t[0], t[1], t[2], t[3]];
    if t[4] != 0 || cmp_u256(&out, &m) != Ordering::Less {
        sub_raw(&out, &m).0
    } else {
        out
    }
}

fn mont_pow(
    base_m: [u64; 4],
    exp: [u64; 4],
    r_one: [u64; 4],
    m: [u64; 4],
    m0_inv: u64,
) -> [u64; 4] {
    let mut acc = r_one;
    for limb_idx in (0..4).rev() {
        let limb = exp[limb_idx];
        for bit in (0..64).rev() {
            acc = mont_mul(acc, acc, m, m0_inv);
            if ((limb >> bit) & 1) == 1 {
                acc = mont_mul(acc, base_m, m, m0_inv);
            }
        }
    }
    acc
}

fn fp_to_mont(a: [u64; 4]) -> [u64; 4] {
    mont_mul(a, P_R2, P_MOD, P_M0_INV)
}

fn fp_from_mont(a: [u64; 4]) -> [u64; 4] {
    mont_mul(a, ONE, P_MOD, P_M0_INV)
}

fn fp_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    add_mod(a, b, P_MOD)
}

fn fp_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    sub_mod(a, b, P_MOD)
}

fn fp_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    mont_mul(a, b, P_MOD, P_M0_INV)
}

fn fp_sq(a: [u64; 4]) -> [u64; 4] {
    fp_mul(a, a)
}

fn fp_inv(a: [u64; 4]) -> [u64; 4] {
    mont_pow(a, P_MINUS_2, P_R, P_MOD, P_M0_INV)
}

fn fn_to_mont(a: [u64; 4]) -> [u64; 4] {
    mont_mul(a, N_R2, N_MOD, N_M0_INV)
}

fn fn_from_mont(a: [u64; 4]) -> [u64; 4] {
    mont_mul(a, ONE, N_MOD, N_M0_INV)
}

fn fn_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    mont_mul(a, b, N_MOD, N_M0_INV)
}

fn fn_inv(a: [u64; 4]) -> [u64; 4] {
    mont_pow(a, N_MINUS_2, N_R, N_MOD, N_M0_INV)
}

fn from_be_bytes_32(bytes: &[u8]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let start = (3 - i) * 8;
        *slot = u64::from_be_bytes([
            bytes[start],
            bytes[start + 1],
            bytes[start + 2],
            bytes[start + 3],
            bytes[start + 4],
            bytes[start + 5],
            bytes[start + 6],
            bytes[start + 7],
        ]);
    }
    out
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: [u64; 4],
    y: [u64; 4],
    z: [u64; 4],
    infinity: bool,
}

impl JacobianPoint {
    fn infinity() -> Self {
        Self {
            x: ZERO,
            y: ZERO,
            z: ZERO,
            infinity: true,
        }
    }

    fn from_affine_mont(x: [u64; 4], y: [u64; 4]) -> Self {
        Self {
            x,
            y,
            z: P_R,
            infinity: false,
        }
    }
}

fn point_double(p: JacobianPoint) -> JacobianPoint {
    if p.infinity || is_zero(&p.y) {
        return JacobianPoint::infinity();
    }
    let delta = fp_sq(p.z);
    let gamma = fp_sq(p.y);
    let beta = fp_mul(p.x, gamma);
    let t1 = fp_sub(p.x, delta);
    let t2 = fp_add(p.x, delta);
    let prod = fp_mul(t1, t2);
    let alpha = fp_add(fp_add(prod, prod), prod);

    let beta2 = fp_add(beta, beta);
    let beta4 = fp_add(beta2, beta2);
    let beta8 = fp_add(beta4, beta4);
    let x3 = fp_sub(fp_sq(alpha), beta8);

    let yz = fp_add(p.y, p.z);
    let z3 = fp_sub(fp_sub(fp_sq(yz), gamma), delta);

    let gamma_sq = fp_sq(gamma);
    let g2 = fp_add(gamma_sq, gamma_sq);
    let g4 = fp_add(g2, g2);
    let g8 = fp_add(g4, g4);
    let y3 = fp_sub(fp_mul(alpha, fp_sub(beta4, x3)), g8);

    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

fn point_add(p: JacobianPoint, q: JacobianPoint) -> JacobianPoint {
    if p.infinity {
        return q;
    }
    if q.infinity {
        return p;
    }
    let z1z1 = fp_sq(p.z);
    let z2z2 = fp_sq(q.z);
    let u1 = fp_mul(p.x, z2z2);
    let u2 = fp_mul(q.x, z1z1);
    let s1 = fp_mul(p.y, fp_mul(q.z, z2z2));
    let s2 = fp_mul(q.y, fp_mul(p.z, z1z1));

    let h = fp_sub(u2, u1);
    let r = fp_sub(s2, s1);
    if is_zero(&h) {
        if is_zero(&r) {
            return point_double(p);
        }
        return JacobianPoint::infinity();
    }
    let hh = fp_sq(h);
    let hhh = fp_mul(h, hh);
    let v = fp_mul(u1, hh);
    let v2 = fp_add(v, v);
    let x3 = fp_sub(fp_sub(fp_sq(r), hhh), v2);
    let y3 = fp_sub(fp_mul(r, fp_sub(v, x3)), fp_mul(s1, hhh));
    let z3 = fp_mul(fp_mul(p.z, q.z), h);
    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

fn scalar_mul_dual(
    u1: [u64; 4],
    g: JacobianPoint,
    u2: [u64; 4],
    q: JacobianPoint,
) -> JacobianPoint {
    let g_plus_q = point_add(g, q);
    let mut acc = JacobianPoint::infinity();
    for limb_idx in (0..4).rev() {
        let l1 = u1[limb_idx];
        let l2 = u2[limb_idx];
        for bit in (0..64).rev() {
            acc = point_double(acc);
            let b1 = ((l1 >> bit) & 1) == 1;
            let b2 = ((l2 >> bit) & 1) == 1;
            match (b1, b2) {
                (true, true) => acc = point_add(acc, g_plus_q),
                (true, false) => acc = point_add(acc, g),
                (false, true) => acc = point_add(acc, q),
                (false, false) => {}
            }
        }
    }
    acc
}

fn is_on_p256_curve(x: [u64; 4], y: [u64; 4]) -> bool {
    if cmp_u256(&x, &P_MOD) != Ordering::Less || cmp_u256(&y, &P_MOD) != Ordering::Less {
        return false;
    }
    let xm = fp_to_mont(x);
    let ym = fp_to_mont(y);
    let bm = fp_to_mont(P256_B);
    let lhs = fp_sq(ym);
    let x2 = fp_sq(xm);
    let x3 = fp_mul(x2, xm);
    let three_x = fp_add(fp_add(xm, xm), xm);
    let rhs = fp_add(fp_sub(x3, three_x), bm);
    lhs == rhs
}

pub fn decode_base64_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for i in 0..4 {
            let b = chunk[i];
            if b == b'=' {
                if !is_last || i < 2 {
                    return None;
                }
                if i == 2 && chunk[3] != b'=' {
                    return None;
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return None;
                }
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
            }
        }
        match pad {
            0 => {
                out.push((vals[0] << 2) | (vals[1] >> 4));
                out.push((vals[1] << 4) | (vals[2] >> 2));
                out.push((vals[2] << 6) | vals[3]);
            }
            1 => {
                if (vals[2] & 0x03) != 0 {
                    return None;
                }
                out.push((vals[0] << 2) | (vals[1] >> 4));
                out.push((vals[1] << 4) | (vals[2] >> 2));
            }
            2 => {
                if (vals[1] & 0x0F) != 0 {
                    return None;
                }
                out.push((vals[0] << 2) | (vals[1] >> 4));
            }
            _ => return None,
        }
    }
    Some(out)
}

pub fn parse_p256_spki_der(der: &[u8]) -> Option<([u64; 4], [u64; 4])> {
    if der.len() != P256_SPKI_DER_LEN || !der.starts_with(&P256_SPKI_PREFIX) {
        return None;
    }
    let x = from_be_bytes_32(&der[27..59]);
    let y = from_be_bytes_32(&der[59..91]);
    if !is_on_p256_curve(x, y) {
        return None;
    }
    Some((x, y))
}

pub fn is_valid_p256_spki_der(der: &[u8]) -> bool {
    parse_p256_spki_der(der).is_some()
}

fn parse_der_integer_u256(bytes: &[u8], offset: &mut usize) -> Option<[u64; 4]> {
    if *offset + 2 > bytes.len() || bytes[*offset] != 0x02 {
        return None;
    }
    let len = bytes[*offset + 1] as usize;
    *offset += 2;
    if len == 0 || len > 33 || *offset + len > bytes.len() {
        return None;
    }
    let raw = &bytes[*offset..*offset + len];
    *offset += len;
    if (raw[0] & 0x80) != 0 {
        return None;
    }
    let trimmed = if raw[0] == 0x00 {
        if raw.len() == 1 || (raw[1] & 0x80) == 0 {
            return None;
        }
        &raw[1..]
    } else {
        raw
    };
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    let mut padded = [0u8; 32];
    padded[32 - trimmed.len()..].copy_from_slice(trimmed);
    Some(from_be_bytes_32(&padded))
}

fn parse_der_ecdsa_sig(sig_der: &[u8]) -> Option<([u64; 4], [u64; 4])> {
    if sig_der.len() < 8 || sig_der.len() > 74 || sig_der[0] != 0x30 {
        return None;
    }
    let seq_len = sig_der[1] as usize;
    if (seq_len & 0x80) != 0 || 2 + seq_len != sig_der.len() {
        return None;
    }
    let mut offset = 2usize;
    let r = parse_der_integer_u256(sig_der, &mut offset)?;
    let s = parse_der_integer_u256(sig_der, &mut offset)?;
    if offset != sig_der.len() {
        return None;
    }
    if is_zero(&r)
        || is_zero(&s)
        || cmp_u256(&r, &N_MOD) != Ordering::Less
        || cmp_u256(&s, &N_MOD) != Ordering::Less
    {
        return None;
    }
    Some((r, s))
}

pub fn verify_p256_spki_der_sha256(spki_der: &[u8], message: &[u8], sig_der: &[u8]) -> bool {
    let Some((qx, qy)) = parse_p256_spki_der(spki_der) else {
        return false;
    };
    let Some((r, s)) = parse_der_ecdsa_sig(sig_der) else {
        return false;
    };
    let digest = Sha256::digest(message);
    let mut e = from_be_bytes_32(&digest);
    if cmp_u256(&e, &N_MOD) != Ordering::Less {
        e = sub_raw(&e, &N_MOD).0;
    }

    let s_m = fn_to_mont(s);
    let w_m = fn_inv(s_m);
    let u1 = fn_from_mont(fn_mul(fn_to_mont(e), w_m));
    let u2 = fn_from_mont(fn_mul(fn_to_mont(r), w_m));

    let g_pt = JacobianPoint::from_affine_mont(fp_to_mont(P256_GX), fp_to_mont(P256_GY));
    let q_pt = JacobianPoint::from_affine_mont(fp_to_mont(qx), fp_to_mont(qy));
    let sum = scalar_mul_dual(u1, g_pt, u2, q_pt);
    if sum.infinity || is_zero(&sum.z) {
        return false;
    }

    let z_inv = fp_inv(sum.z);
    let z_inv2 = fp_sq(z_inv);
    let rx_affine = fp_from_mont(fp_mul(sum.x, z_inv2));
    let v = if cmp_u256(&rx_affine, &N_MOD) != Ordering::Less {
        sub_raw(&rx_affine, &N_MOD).0
    } else {
        rx_affine
    };
    v == r
}

pub fn verify_biometric_attestation(
    attestation: Option<&JsonValue>,
    expected_rpc_id: &str,
    expected_op: &str,
    expected_nonce: &str,
    pinned_pubkey_der: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let parsed =
        parse_biometric_attestation(attestation, expected_rpc_id, expected_op, expected_nonce)?;
    let pubkey_der = decode_base64_strict(&parsed.pubkey_b64)
        .ok_or_else(|| "biometric attestation pubkey_b64 is not valid base64".to_string())?;
    let sig_der = decode_base64_strict(&parsed.sig_b64)
        .ok_or_else(|| "biometric attestation sig_b64 is not valid base64".to_string())?;
    if !is_valid_p256_spki_der(&pubkey_der) {
        return Err("biometric attestation public key is not a valid P-256 SPKI key".to_string());
    }
    if let Some(pinned) = pinned_pubkey_der {
        if pinned.len() != pubkey_der.len() || !bool::from(pinned.ct_eq(&pubkey_der)) {
            return Err(
                "biometric attestation public key does not match pinned keystore key".to_string(),
            );
        }
    }
    if !verify_p256_spki_der_sha256(&pubkey_der, &parsed.challenge_payload, &sig_der) {
        return Err("biometric attestation ES256 signature verification failed".to_string());
    }
    Ok(pubkey_der)
}
