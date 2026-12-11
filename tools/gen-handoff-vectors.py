#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "rootfs", "bin"))

import pockd_handoff as handoff

PAIR_KEY_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
BUNDLE_KEY_HEX = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
BUNDLE_NONCE_HEX = "404142434445464748494a4b"
CREATED = 1796947200
EXPIRES_AT = 1796947260


def build():
    pair_key = bytes.fromhex(PAIR_KEY_HEX)
    brief = handoff.build_brief(
        repo="pockd",
        branch="release/0.3.0",
        agent="claude",
        prompt="Finish track 2.\nKeep the tests green.",
        commit="a" * 40,
        url="https://example.invalid/pockd.git",
        cwd_hint="pockd",
        title="QR handoff",
        done=["wrote the codec"],
        next_steps=["wire the ui"],
        created=CREATED,
    )
    brief_json = json.dumps(brief, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    tar = handoff.pack_bundle({
        "manifest.json": json.dumps({
            "v": 1,
            "t": "bundle",
            "repo": "pockd",
            "branch": "release/0.3.0",
            "commit": "b" * 40,
            "dirty": True,
            "agent": "claude",
            "created": CREATED,
            "diff": {"files": 1, "added": 2, "removed": 1},
            "files": ["daemon/Server.h"],
        }, separators=(",", ":"), sort_keys=True).encode("utf-8"),
        "brief.md": b"# pockd handoff\n\n- repo: pockd\n",
        "diff/work.patch": b"diff --git a/x b/x\n--- a/x\n+++ b/x\n+new\n+more\n-old\n",
    })
    key = bytes.fromhex(BUNDLE_KEY_HEX)
    nonce = bytes.fromhex(BUNDLE_NONCE_HEX)
    kid_hex = handoff.derive_kid(pair_key).hex()
    frame = handoff.seal_for_upload(tar, key, nonce, EXPIRES_AT, kid_hex)
    pointer = handoff.build_pointer("get", "192.168.1.42", 49173, key, nonce,
                                    handoff.hashlib.sha256(frame).digest(), len(frame),
                                    EXPIRES_AT, pair_key)
    return {
        "pair_key_hex": PAIR_KEY_HEX,
        "kid_hex": kid_hex,
        "path_token": handoff.derive_path_token(key),
        "brief_json": brief_json,
        "brief_qr": handoff.encode_brief(brief, pair_key),
        "brief_qr_unsigned": handoff.encode_brief(brief),
        "brief_text": handoff.encode_brief(brief, pair_key, text_form=True),
        "bundle_key_hex": BUNDLE_KEY_HEX,
        "bundle_nonce_hex": BUNDLE_NONCE_HEX,
        "bundle_expires_at": EXPIRES_AT,
        "bundle_tar_sha256": handoff.hashlib.sha256(tar).hexdigest(),
        "bundle_tar_len": len(tar),
        "bundle_frame_hex": frame.hex(),
        "bundle_frame_sha256": handoff.hashlib.sha256(frame).hexdigest(),
        "pointer": pointer,
        "created": CREATED,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate the python/kotlin handoff parity vectors.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    vectors = build()
    if args.json:
        sys.stdout.write(json.dumps(vectors, indent=2, sort_keys=True) + "\n")
        return 0
    for name in sorted(vectors):
        sys.stdout.write("%s = %r\n" % (name, vectors[name]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
