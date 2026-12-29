// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::os::unix::fs::PermissionsExt;

use pockd_crypto::ed25519::{
    is_acceptable_public_key, verify as ed25519_verify, ED25519_PUBLIC_KEY_SIZE,
    ED25519_SIGNATURE_SIZE,
};
use pockd_crypto::self_update::{
    compare_semver, create_staged_file, decode_hex_lower, is_valid_semver, parse_manifest,
    probe_staged_binary, prune_stale_stage_files, RELEASE_UPDATE_PUBKEY_HEX,
};
use pockd_crypto::token_auth::{
    build_proof, constant_time_equals, hmac_sha256_hex, is_valid_hex_token, load_from_file,
    normalize, sha256_hex, verify as verify_token, verify_hmac_proof, CLIENT_PROOF_LABEL,
    SERVER_PROOF_LABEL,
};

fn decode_hex_vec(hex: &str) -> Vec<u8> {
    let mut out = vec![0u8; hex.len() / 2];
    assert!(decode_hex_lower(hex, &mut out));
    out
}

#[test]
fn sha256_and_hmac_rfc_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );

    let key1 = [0x0bu8; 20];
    assert_eq!(
        hmac_sha256_hex(&key1, b"Hi There"),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn token_auth_and_file_mode_checks() {
    let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(is_valid_hex_token(tok));
    assert_eq!(
        normalize(&format!("  {}\r\n\0", tok.to_ascii_uppercase())),
        tok
    );
    assert!(constant_time_equals(tok.as_bytes(), tok.as_bytes()));
    assert!(!constant_time_equals(tok.as_bytes(), b"short"));
    assert!(verify_token(tok, &tok.to_ascii_uppercase()));
    assert!(!verify_token(tok, "deadbeef"));

    let c_nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let s_nonce = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let s_proof = build_proof(tok, SERVER_PROOF_LABEL, c_nonce, s_nonce);
    let c_proof = build_proof(tok, CLIENT_PROOF_LABEL, c_nonce, s_nonce);
    assert_ne!(s_proof, c_proof);
    assert!(verify_hmac_proof(
        tok,
        SERVER_PROOF_LABEL,
        c_nonce,
        s_nonce,
        &s_proof
    ));
    assert!(!verify_hmac_proof(
        tok,
        CLIENT_PROOF_LABEL,
        c_nonce,
        s_nonce,
        &s_proof
    ));

    let dir = std::env::temp_dir().join(format!("pockd-tok-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let tok_path = dir.join("pockd.token");
    fs::write(&tok_path, format!("{tok}\n")).unwrap();
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();

    let loaded = load_from_file(tok_path.to_str().unwrap(), true).unwrap();
    assert_eq!(loaded.token, tok);
    assert!(loaded.warning.is_none());

    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load_from_file(tok_path.to_str().unwrap(), true)
        .unwrap_err()
        .contains("must be mode 0600, found 0644"));
    let loose = load_from_file(tok_path.to_str().unwrap(), false).unwrap();
    assert!(loose.warning.is_some());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ed25519_rfc8032_and_strict_rejections() {
    let vectors = [
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
        (
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        ),
    ];

    for (pk_hex, msg_hex, sig_hex) in vectors {
        let mut pk = [0u8; ED25519_PUBLIC_KEY_SIZE];
        let mut sig = [0u8; ED25519_SIGNATURE_SIZE];
        assert!(decode_hex_lower(pk_hex, &mut pk));
        assert!(decode_hex_lower(sig_hex, &mut sig));
        let msg = decode_hex_vec(msg_hex);
        assert!(is_acceptable_public_key(&pk));
        assert!(ed25519_verify(&pk, &msg, &sig));

        sig[0] ^= 1;
        assert!(!ed25519_verify(&pk, &msg, &sig));
        sig[0] ^= 1;
        sig[40] ^= 8;
        assert!(!ed25519_verify(&pk, &msg, &sig));
    }

    let mut malleable_pk = [0u8; 32];
    let mut malleable_sig = [0u8; 64];
    assert!(decode_hex_lower(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        &mut malleable_pk
    ));
    assert!(decode_hex_lower(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69daf52db7415978abc61b2c2eb6aeebfca0387b2eaeb4302aeeb00d291612bb0c10",
        &mut malleable_sig
    ));
    assert!(!ed25519_verify(&malleable_pk, b"\x72", &malleable_sig));

    let rejected_keys = [
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ];
    for hex in rejected_keys {
        let mut pk = [0u8; 32];
        assert!(decode_hex_lower(hex, &mut pk));
        assert!(
            !is_acceptable_public_key(&pk),
            "expected rejection for {hex}"
        );
        assert!(!ed25519_verify(&pk, b"payload", &[0u8; 64]));
    }

    let mut release_pk = [0u8; 32];
    assert!(decode_hex_lower(RELEASE_UPDATE_PUBKEY_HEX, &mut release_pk));
    assert!(is_acceptable_public_key(&release_pk));
}

#[test]
fn semver_manifest_and_staging_helpers() {
    assert!(is_valid_semver("0.4.0"));
    assert!(is_valid_semver("0.4.0-rc.1"));
    assert!(!is_valid_semver("0.4.0+build"));
    assert_eq!(compare_semver("0.4.0", "0.4.0-rc.1"), 1);
    assert_eq!(compare_semver("0.4.0-rc.2", "0.4.0-rc.10"), -1);
    assert_eq!(compare_semver("0.4.0-alpha.1", "0.4.0-alpha.beta"), -1);
    assert_eq!(compare_semver("invalid", "0.4.0"), 0);

    let sha = "a".repeat(64);
    let sig = "b".repeat(128);
    let raw = format!(
        "pockd-daemon-update-v1\nversion=0.4.1\narch=host\nsize=8192\nsha256={sha}\nsig={sig}\n"
    );
    let m = parse_manifest(raw.as_bytes()).unwrap();
    assert_eq!(m.version, "0.4.1");
    assert_eq!(m.arch, "host");
    assert_eq!(m.size, 8192);
    assert_eq!(
        String::from_utf8_lossy(&m.signed_payload),
        format!("pockd-daemon-update-v1\nversion=0.4.1\narch=host\nsize=8192\nsha256={sha}\n")
    );

    let dir = std::env::temp_dir().join(format!("pockd-stage-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (fd, path) = create_staged_file(dir.to_str().unwrap()).unwrap();
    unsafe { libc::close(fd) };
    assert!(fs::metadata(&path).is_ok());
    prune_stale_stage_files(dir.to_str().unwrap());
    assert!(fs::metadata(&path).is_err());

    let script = dir.join("fake-bin.sh");
    fs::write(&script, "#!/bin/sh\necho 'pockd 9.9.9'\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(probe_staged_binary(script.to_str().unwrap(), "9.9.9").is_ok());
    assert!(probe_staged_binary(script.to_str().unwrap(), "9.9.8").is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ecdsa_p256_sha256_verification_and_biometric_attestation_pinning() {
    use pockd_crypto::ecdsa_p256::{
        decode_base64_strict, is_valid_p256_spki_der, verify_biometric_attestation,
        verify_p256_spki_der_sha256,
    };
    use pockd_protocol::json::parse_json;

    let k1_pub_b64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOKlxRhk+M78uJ901oEKShCr5ya2c5TXVGcQjPNVg4QRIutaPfZ9GusWhDEA0+YIFxj1bwhORx1gQMnTQPu35pA==";
    let k1_sig_b64 = "MEQCIE5C0jdGchT3uPTCcszAD+JwUmlqCIt7HO8vQ+vbRzJAAiAC0o5t9XZDSu5An3KSc3myZ9zeCMvS/SYYghYzxCSUgQ==";
    let k2_pub_b64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEd2hOAEVfPTq78enc08SPuLFMYoMuBvFaY2Rf9BUQcE+lvQvWNOC2Y3qnnwrSJQHeRPwTf7Jy6hARcP4gZnIGgA==";
    let k2_sig_b64 = "MEYCIQC4BKQNYKaHY2bxX9XxLAcaMWB+T6ulGVccHUpC3HR9QAIhAKEsnA0cvLqlnxDyOdzlwM6B5QROfyI4bkNzCte1iqyX";

    let k1_pub = decode_base64_strict(k1_pub_b64).unwrap();
    let k1_sig = decode_base64_strict(k1_sig_b64).unwrap();
    let k2_pub = decode_base64_strict(k2_pub_b64).unwrap();
    let k2_sig = decode_base64_strict(k2_sig_b64).unwrap();

    assert!(is_valid_p256_spki_der(&k1_pub));
    assert!(is_valid_p256_spki_der(&k2_pub));

    let msg1 = b"pockd-phone-approval-v1\nrpc-test-1\nui.tap\nnonce-1";
    let msg2 = b"pockd-phone-approval-v1\nrpc-test-2\nui.tap\nnonce-2";
    assert!(verify_p256_spki_der_sha256(&k1_pub, msg1, &k1_sig));
    assert!(verify_p256_spki_der_sha256(&k2_pub, msg2, &k2_sig));
    assert!(!verify_p256_spki_der_sha256(&k1_pub, msg2, &k1_sig));
    assert!(!verify_p256_spki_der_sha256(&k2_pub, msg1, &k1_sig));

    let mut bad_sig = k1_sig.clone();
    bad_sig[10] ^= 0x01;
    assert!(!verify_p256_spki_der_sha256(&k1_pub, msg1, &bad_sig));

    let mut trailing_sig = k1_sig.clone();
    trailing_sig.push(0x00);
    assert!(!verify_p256_spki_der_sha256(&k1_pub, msg1, &trailing_sig));

    let mut off_curve = k1_pub.clone();
    off_curve[90] ^= 0x01;
    assert!(!is_valid_p256_spki_der(&off_curve));
    assert!(!verify_p256_spki_der_sha256(&off_curve, msg1, &k1_sig));

    let att1 = parse_json(&format!(
        "{{\"alg\":\"ES256\",\"rpc_id\":\"rpc-test-1\",\"op\":\"ui.tap\",\"nonce\":\"nonce-1\",\"validity_sec\":0,\"pubkey_b64\":\"{k1_pub_b64}\",\"sig_b64\":\"{k1_sig_b64}\"}}"
    ))
    .unwrap();
    let pinned =
        verify_biometric_attestation(Some(&att1), "rpc-test-1", "ui.tap", "nonce-1", None).unwrap();
    assert_eq!(pinned, k1_pub);
    assert!(verify_biometric_attestation(
        Some(&att1),
        "rpc-test-1",
        "ui.tap",
        "nonce-1",
        Some(&pinned)
    )
    .is_ok());
    assert!(verify_biometric_attestation(
        Some(&att1),
        "rpc-other",
        "ui.tap",
        "nonce-1",
        Some(&pinned)
    )
    .is_err());
    assert!(verify_biometric_attestation(
        Some(&att1),
        "rpc-test-1",
        "chat.reply",
        "nonce-1",
        Some(&pinned)
    )
    .is_err());

    let att2 = parse_json(&format!(
        "{{\"alg\":\"ES256\",\"rpc_id\":\"rpc-test-2\",\"op\":\"ui.tap\",\"nonce\":\"nonce-2\",\"validity_sec\":0,\"pubkey_b64\":\"{k2_pub_b64}\",\"sig_b64\":\"{k2_sig_b64}\"}}"
    ))
    .unwrap();
    assert!(verify_biometric_attestation(
        Some(&att2),
        "rpc-test-2",
        "ui.tap",
        "nonce-2",
        Some(&pinned)
    )
    .is_err());

    let unsigned_dc = parse_json(
        "{\"alg\":\"DEVICE_CREDENTIAL\",\"rpc_id\":\"rpc-test-1\",\"op\":\"ui.tap\",\"nonce\":\"nonce-1\",\"validity_sec\":0}",
    )
    .unwrap();
    assert!(verify_biometric_attestation(
        Some(&unsigned_dc),
        "rpc-test-1",
        "ui.tap",
        "nonce-1",
        None
    )
    .is_err());
}
