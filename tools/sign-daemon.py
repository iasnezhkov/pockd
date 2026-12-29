#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import base64
import hashlib
import os
import re
import subprocess
import sys
import tempfile

ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
MANIFEST_HEADER = "pockd-daemon-update-v1"
SEMVER_RE = re.compile(
    r"[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+){0,7})?"
)
HEX64_RE = re.compile(r"[0-9a-f]{64}")
HEX128_RE = re.compile(r"[0-9a-f]{128}")
VALID_ARCHES = ("arm64", "host")
HEADER_PUBKEY_RE = re.compile(
    r'(?:kReleaseUpdatePubKeyHex|DEFAULT_RELEASE_UPDATE_PUBKEY_HEX|RELEASE_UPDATE_PUBKEY_HEX)'
    r'(?:\s*:\s*&str)?\s*=\s*"([0-9a-f]{64})"'
)


def sha256_and_size(path: str) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def raw_pubkey_from_private_pem(key_path: str) -> bytes:
    proc = subprocess.run(
        ["openssl", "pkey", "-in", key_path, "-pubout", "-outform", "DER"],
        capture_output=True,
        check=True,
    )
    der = proc.stdout
    if len(der) != 44 or not der.startswith(ED25519_SPKI_PREFIX):
        raise ValueError("private key is not a valid Ed25519 key")
    return der[len(ED25519_SPKI_PREFIX):]


def pubkey_pem_from_raw(raw_pub: bytes) -> bytes:
    if len(raw_pub) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    b64 = base64.encodebytes(ED25519_SPKI_PREFIX + raw_pub).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n".encode("ascii")


def pubkey_hex_from_header(header_path: str) -> str:
    with open(header_path, "r", encoding="utf-8") as fh:
        content = fh.read()
    match = HEADER_PUBKEY_RE.search(content)
    if not match:
        raise ValueError(f"pinned release update public key not found in {header_path}")
    return match.group(1)


def build_payload(version: str, arch: str, size: int, sha256_hex: str) -> bytes:
    if not SEMVER_RE.fullmatch(version):
        raise ValueError(f"invalid semver version: {version}")
    if arch not in VALID_ARCHES:
        raise ValueError(f"invalid arch: {arch}")
    if size <= 0:
        raise ValueError("binary file is empty")
    if not HEX64_RE.fullmatch(sha256_hex):
        raise ValueError("invalid sha256 hex")
    text = (
        f"{MANIFEST_HEADER}\n"
        f"version={version}\n"
        f"arch={arch}\n"
        f"size={size}\n"
        f"sha256={sha256_hex}\n"
    )
    return text.encode("ascii")


def parse_manifest(raw: bytes) -> tuple[bytes, dict[str, str], bytes]:
    text = raw.decode("ascii")
    if not text.endswith("\n"):
        raise ValueError("signature manifest must end with newline")
    lines = text.split("\n")[:-1]
    if len(lines) != 6 or lines[0] != MANIFEST_HEADER:
        raise ValueError("signature manifest must have exact 6-line v1 format")
    expected_keys = ("version", "arch", "size", "sha256", "sig")
    fields: dict[str, str] = {}
    for line, key in zip(lines[1:], expected_keys):
        prefix = f"{key}="
        if not line.startswith(prefix):
            raise ValueError(f"expected {key}= line")
        fields[key] = line[len(prefix):]
    if not SEMVER_RE.fullmatch(fields["version"]):
        raise ValueError("invalid version field")
    if fields["arch"] not in VALID_ARCHES:
        raise ValueError("invalid arch field")
    if not fields["size"].isdigit() or int(fields["size"]) <= 0:
        raise ValueError("invalid size field")
    if not HEX64_RE.fullmatch(fields["sha256"]):
        raise ValueError("invalid sha256 field")
    if not HEX128_RE.fullmatch(fields["sig"]):
        raise ValueError("invalid sig field")
    payload = ("\n".join(lines[:5]) + "\n").encode("ascii")
    return payload, fields, bytes.fromhex(fields["sig"])


def resolve_verify_pubkey_hex(args: argparse.Namespace) -> str:
    if args.pubkey_hex:
        pub_hex = args.pubkey_hex.strip().lower()
    elif args.header:
        pub_hex = pubkey_hex_from_header(args.header)
    elif args.key:
        pub_hex = raw_pubkey_from_private_pem(args.key).hex()
    else:
        raise ValueError("provide one of --pubkey-hex, --header, or --key")
    if not HEX64_RE.fullmatch(pub_hex):
        raise ValueError("invalid 64-hex Ed25519 public key")
    return pub_hex


def write_bytes_atomic(output_path: str, data: bytes) -> None:
    out_dir = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(out_dir, exist_ok=True)
    tmp_out = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=out_dir,
            prefix=".sign-daemon.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_out = fh.name
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_out, output_path)
        tmp_out = None
    finally:
        if tmp_out and os.path.exists(tmp_out):
            try:
                os.unlink(tmp_out)
            except OSError:
                pass


def cmd_sign(args: argparse.Namespace) -> int:
    sha256_hex, size = sha256_and_size(args.binary)
    payload = build_payload(args.version, args.arch, size, sha256_hex)
    with tempfile.TemporaryDirectory() as td:
        msg_path = os.path.join(td, "payload")
        sig_path = os.path.join(td, "sig.bin")
        with open(msg_path, "wb") as fh:
            fh.write(payload)
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                args.key,
                "-rawin",
                "-in",
                msg_path,
                "-out",
                sig_path,
            ],
            check=True,
        )
        with open(sig_path, "rb") as fh:
            sig_bytes = fh.read()
    if len(sig_bytes) != 64:
        raise ValueError(f"expected 64-byte Ed25519 signature, got {len(sig_bytes)}")
    manifest = payload + f"sig={sig_bytes.hex()}\n".encode("ascii")
    write_bytes_atomic(args.output, manifest)
    print(f"signed {args.binary} -> {args.output} ({size} bytes, sha256={sha256_hex[:12]}...)")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    with open(args.sig, "rb") as fh:
        raw_manifest = fh.read()
    payload, fields, sig_bytes = parse_manifest(raw_manifest)
    sha256_hex, size = sha256_and_size(args.binary)
    if int(fields["size"]) != size:
        raise ValueError(f"size mismatch: manifest={fields['size']} binary={size}")
    if fields["sha256"] != sha256_hex:
        raise ValueError("sha256 mismatch")
    if args.expected_version and fields["version"] != args.expected_version:
        raise ValueError(
            f"version mismatch: manifest={fields['version']} expected={args.expected_version}"
        )
    if args.expected_arch and fields["arch"] != args.expected_arch:
        raise ValueError(f"arch mismatch: manifest={fields['arch']} expected={args.expected_arch}")
    pub_hex = resolve_verify_pubkey_hex(args)
    pub_pem = pubkey_pem_from_raw(bytes.fromhex(pub_hex))
    with tempfile.TemporaryDirectory() as td:
        pub_path = os.path.join(td, "pub.pem")
        msg_path = os.path.join(td, "payload")
        sig_path = os.path.join(td, "sig.bin")
        with open(pub_path, "wb") as fh:
            fh.write(pub_pem)
        with open(msg_path, "wb") as fh:
            fh.write(payload)
        with open(sig_path, "wb") as fh:
            fh.write(sig_bytes)
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                pub_path,
                "-rawin",
                "-in",
                msg_path,
                "-sigfile",
                sig_path,
            ],
            check=True,
            capture_output=True,
        )
    print(f"verified {args.binary} ({fields['version']} {fields['arch']}, {size} bytes)")
    return 0


def cmd_sign_file(args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory() as td:
        sig_path = os.path.join(td, "sig.bin")
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                args.key,
                "-rawin",
                "-in",
                args.input,
                "-out",
                sig_path,
            ],
            check=True,
        )
        with open(sig_path, "rb") as fh:
            sig_bytes = fh.read()
    if len(sig_bytes) != 64:
        raise ValueError(f"expected 64-byte Ed25519 signature, got {len(sig_bytes)}")
    write_bytes_atomic(args.output, sig_bytes)
    sha256_hex, size = sha256_and_size(args.input)
    print(f"signed file {args.input} -> {args.output} ({size} bytes, sha256={sha256_hex[:12]}...)")
    return 0


def cmd_verify_file(args: argparse.Namespace) -> int:
    with open(args.sig, "rb") as fh:
        sig_bytes = fh.read()
    if len(sig_bytes) != 64:
        raise ValueError(f"detached signature must be 64 bytes, got {len(sig_bytes)}")
    pub_hex = resolve_verify_pubkey_hex(args)
    pub_pem = pubkey_pem_from_raw(bytes.fromhex(pub_hex))
    with tempfile.TemporaryDirectory() as td:
        pub_path = os.path.join(td, "pub.pem")
        sig_path = os.path.join(td, "sig.bin")
        with open(pub_path, "wb") as fh:
            fh.write(pub_pem)
        with open(sig_path, "wb") as fh:
            fh.write(sig_bytes)
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                pub_path,
                "-rawin",
                "-in",
                args.input,
                "-sigfile",
                sig_path,
            ],
            check=True,
            capture_output=True,
        )
    print(f"verified file {args.input} against {args.sig}")
    return 0


def cmd_pubkey_hex(args: argparse.Namespace) -> int:
    print(raw_pubkey_from_private_pem(args.key).hex())
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="sign-daemon.py",
        description="Sign and verify pockd daemon update manifests with Ed25519.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sign = sub.add_parser("sign", help="Create a canonical .sig manifest for a daemon binary.")
    p_sign.add_argument("--key", required=True, help="Path to Ed25519 private key PEM.")
    p_sign.add_argument("--binary", required=True, help="Path to daemon binary.")
    p_sign.add_argument("--version", required=True, help="Semantic version string (e.g. 0.2.0).")
    p_sign.add_argument("--arch", required=True, choices=VALID_ARCHES, help="Target architecture.")
    p_sign.add_argument("--output", required=True, help="Destination .sig manifest path.")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="Verify a daemon binary against a .sig manifest.")
    p_verify.add_argument("--binary", required=True, help="Path to daemon binary.")
    p_verify.add_argument("--sig", required=True, help="Path to .sig manifest.")
    key_group = p_verify.add_mutually_exclusive_group(required=True)
    key_group.add_argument("--pubkey-hex", help="Expected 64-hex raw Ed25519 public key.")
    key_group.add_argument(
        "--header",
        help="Path to daemon/crates/pockd-crypto/src/self_update.rs to read pinned key from.",
    )
    key_group.add_argument("--key", help="Path to Ed25519 private key PEM to derive public key.")
    p_verify.add_argument("--expected-version", help="Expected version string.")
    p_verify.add_argument("--expected-arch", choices=VALID_ARCHES, help="Expected arch string.")
    p_verify.set_defaults(func=cmd_verify)

    p_sign_file = sub.add_parser("sign-file", help="Create a raw 64-byte detached Ed25519 signature for any file.")
    p_sign_file.add_argument("--key", required=True, help="Path to Ed25519 private key PEM.")
    p_sign_file.add_argument("--input", required=True, help="Path to input file to sign.")
    p_sign_file.add_argument("--output", required=True, help="Destination detached .sig path.")
    p_sign_file.set_defaults(func=cmd_sign_file)

    p_verify_file = sub.add_parser("verify-file", help="Verify a detached 64-byte Ed25519 signature for any file.")
    p_verify_file.add_argument("--input", required=True, help="Path to signed file.")
    p_verify_file.add_argument("--sig", required=True, help="Path to detached .sig file.")
    file_key_group = p_verify_file.add_mutually_exclusive_group(required=True)
    file_key_group.add_argument("--pubkey-hex", help="Expected 64-hex raw Ed25519 public key.")
    file_key_group.add_argument(
        "--header",
        help="Path to daemon/crates/pockd-crypto/src/self_update.rs to read pinned key from.",
    )
    file_key_group.add_argument("--key", help="Path to Ed25519 private key PEM to derive public key.")
    p_verify_file.set_defaults(func=cmd_verify_file)

    p_pub = sub.add_parser("pubkey-hex", help="Print 64-hex raw Ed25519 public key from PEM.")
    p_pub.add_argument("--key", required=True, help="Path to Ed25519 private key PEM.")
    p_pub.set_defaults(func=cmd_pubkey_hex)

    args = parser.parse_args()
    try:
        return args.func(args)
    except Exception as exc:
        sys.stderr.write(f"sign-daemon.py: ERROR {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
