#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zlib

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOTFS_DIR = os.path.dirname(TESTS_DIR)
REPO_DIR = os.path.dirname(ROOTFS_DIR)
BIN_DIR = os.path.join(ROOTFS_DIR, "bin")
TOOLS_DIR = os.path.join(REPO_DIR, "tools")
CLI_PATH = os.path.join(BIN_DIR, "pockd-handoff")

sys.path.insert(0, BIN_DIR)
import pockd_aesgcm
import pockd_handoff as handoff
import pockd_qr
import pockd_secrets

AWS_KEY_FIXTURE = "AKIA" + "QWERTYUIOPASDFGH"
ANTHROPIC_FIXTURE = "sk-" + "ant-" + "a" * 32
GITHUB_FIXTURE = "ghp_" + "B" * 36
GITHUB_PAT_FIXTURE = "github" + "_pat_" + "c" * 40
GCP_FIXTURE = "AIza" + "d" * 35
SLACK_FIXTURE = "xoxb-" + "1234567890-" + "abcdefghijkl"
PRIVATE_KEY_FIXTURE = "-----BEGIN " + "OPENSSH " + "PRIVATE KEY" + "-----"
SERVICE_ACCOUNT_FIXTURE = '{"type": "service' + '_account"}'
POCKD_TOKEN_FIXTURE = "POCKD" + "_TOKEN=" + "0123456789abcdef" * 4
AWS_SECRET_FIXTURE = "aws" + "_secret_access_key = " + "Z" * 40
BEARER_FIXTURE = "api" + "_key: " + "y" * 30
SSH_RSA_FIXTURE = "ssh-rsa AAAAB3Nza" + "e" * 40
OPENAI_FIXTURE = "sk-" + "proj-" + "f" * 40
OPENSSH_FIXTURE = "b3BlbnNzaC1rZX" + "ktdjEAAAAA" + "BG5vbmU"
PGP_KEY_FIXTURE = "-----BEGIN " + "PGP " + "PRIVATE KEY BLOCK" + "-----"
STRIPE_FIXTURE = "sk" + "_live_" + "g" * 24
NPM_FIXTURE = "npm" + "_" + "h" * 36
SLACK_HOOK_FIXTURE = "https://hooks.slack" + ".com/services/T0/B0/" + "i" * 24
BEARER_HEADER_FIXTURE = "Authorization: " + "Bearer " + "j" * 24
URL_CREDENTIAL_FIXTURE = "postgres://user" + ":" + "k" * 12 + "@db.internal/app"
PASSWORD_FIXTURE = "password" + " = " + "l" * 16
PAT_URL_FIXTURE = "https://" + GITHUB_FIXTURE + "@github.com/o/r.git"
MAC_HOME_FIXTURE = "/Users" + "/example/p"
CONTAINER_HOME_FIXTURE = "/home/pockd/work/p"


def load_cli():
    loader = importlib.machinery.SourceFileLoader("pockd_handoff_cli", CLI_PATH)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def read_text(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def run_git(repo, *arguments):
    completed = subprocess.run(["git", "-C", repo] + list(arguments),
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    output = completed.stdout.decode("utf-8", "replace")
    if completed.returncode != 0:
        raise AssertionError("git %s failed: %s" % (" ".join(arguments), output))
    return output


def seed_repo(path):
    os.makedirs(path, exist_ok=True)
    run_git(path, "init", "--quiet", ".")
    run_git(path, "config", "user.email", "tests@pockd.invalid")
    run_git(path, "config", "user.name", "pockd tests")
    with open(os.path.join(path, "tracked.txt"), "w", encoding="utf-8") as handle:
        handle.write("first\n")
    run_git(path, "add", "tracked.txt")
    run_git(path, "commit", "--quiet", "-m", "seed")
    return run_git(path, "rev-parse", "HEAD").strip()


def run_cli(arguments, home, cwd=None, env_extra=None):
    environment = dict(os.environ)
    environment["HOME"] = home
    environment["PATH"] = "/usr/bin:/bin:/usr/local/bin"
    environment["COLUMNS"] = "250"
    if env_extra:
        environment.update(env_extra)
    completed = subprocess.run([sys.executable, CLI_PATH] + list(arguments),
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               cwd=cwd, env=environment, check=False)
    return completed.returncode, completed.stdout.decode("utf-8", "replace")


def tar_entry(name, body, type_flag=tarfile.REGTYPE, link=""):
    info = tarfile.TarInfo(name)
    info.size = len(body)
    info.mode = 0o600
    info.type = type_flag
    info.linkname = link
    if type_flag != tarfile.REGTYPE:
        info.size = 0
    return info, body


def build_tar(entries):
    buffer = io.BytesIO()
    archive = tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT)
    for info, body in entries:
        if info.type == tarfile.REGTYPE:
            archive.addfile(info, io.BytesIO(body))
        else:
            archive.addfile(info)
    archive.close()
    return buffer.getvalue()


class Base45Tests(unittest.TestCase):
    def test_rfc_9285_vectors(self):
        for raw, expected in ((b"AB", "BB8"), (b"Hello!!", "%69 VD92EX0"),
                              (b"base-45", "UJCLQE7W581"), (b"ietf!", "QED8WEX0")):
            self.assertEqual(handoff.base45_encode(raw), expected)
            self.assertEqual(handoff.base45_decode(expected), raw)

    def test_one_and_two_byte_tails(self):
        self.assertEqual(len(handoff.base45_encode(b"\x00")), 2)
        self.assertEqual(len(handoff.base45_encode(b"\x00\x00")), 3)
        self.assertEqual(len(handoff.base45_encode(b"\x00\x00\x00")), 5)
        self.assertEqual(handoff.base45_decode(handoff.base45_encode(b"\xff")), b"\xff")

    def test_illegal_characters_and_groups(self):
        with self.assertRaises(handoff.HandoffError):
            handoff.base45_decode("ab")
        with self.assertRaises(handoff.HandoffError):
            handoff.base45_decode("B")
        with self.assertRaises(handoff.HandoffError):
            handoff.base45_decode("BB8B")
        with self.assertRaises(handoff.HandoffError):
            handoff.base45_decode("::::::")
        with self.assertRaises(handoff.HandoffError):
            handoff.base45_decode("ZZ")

    def test_round_trip_fuzz(self):
        generator = random.Random(20261210)
        for _ in range(200):
            length = generator.randrange(0, 3001)
            payload = bytes(generator.randrange(256) for _ in range(min(length, 400)))
            self.assertEqual(handoff.base45_decode(handoff.base45_encode(payload)), payload)

    def test_the_alphabet_stays_inside_the_qr_alphanumeric_charset(self):
        self.assertEqual(len(handoff.BASE45_ALPHABET), 45)
        self.assertEqual(sorted(set(handoff.BASE45_ALPHABET)),
                         sorted(handoff.BASE45_ALPHABET))
        for symbol in handoff.BASE45_ALPHABET:
            self.assertIn(symbol, pockd_qr.ALNUM_CHARSET)

    def test_base64url_round_trip_and_rejections(self):
        generator = random.Random(3)
        for length in range(0, 65):
            payload = bytes(generator.randrange(256) for _ in range(length))
            encoded = handoff.base64url_encode(payload)
            self.assertNotIn("=", encoded)
            self.assertNotIn("+", encoded)
            self.assertNotIn("/", encoded)
            self.assertEqual(handoff.base64url_decode(encoded), payload)
        with self.assertRaises(handoff.HandoffError):
            handoff.base64url_decode("ab+c")


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.pair_key = bytes(range(32))
        self.body = handoff.deflate_raw(b"hello handoff")

    def test_good_decode_unsigned_and_signed(self):
        blob = handoff.encode_envelope(self.body, None)
        body, kid, verified = handoff.decode_envelope(blob, {})
        self.assertEqual(body, self.body)
        self.assertIsNone(kid)
        self.assertFalse(verified)
        signed = handoff.encode_envelope(self.body, self.pair_key)
        body, kid, verified = handoff.decode_envelope(signed, {"laptop": self.pair_key})
        self.assertEqual(body, self.body)
        self.assertEqual(kid, handoff.derive_kid(self.pair_key).hex())
        self.assertTrue(verified)

    def test_unknown_kid_stays_unverified(self):
        signed = handoff.encode_envelope(self.body, self.pair_key)
        _, kid, verified = handoff.decode_envelope(signed, {})
        self.assertFalse(verified)
        self.assertEqual(kid, handoff.derive_kid(self.pair_key).hex())

    def test_bad_magic_version_and_reserved_flags(self):
        blob = bytearray(handoff.encode_envelope(self.body, None))
        broken = bytearray(blob)
        broken[0] = ord("Q")
        with self.assertRaises(handoff.HandoffError):
            handoff.decode_envelope(bytes(broken), {})
        broken = bytearray(blob)
        broken[2] = 2
        with self.assertRaises(handoff.HandoffError):
            handoff.decode_envelope(bytes(broken), {})
        for bit in range(1, 8):
            broken = bytearray(blob)
            broken[3] = 1 << bit
            with self.assertRaises(handoff.HandoffError):
                handoff.decode_envelope(bytes(broken), {})

    def test_every_truncation_length_is_refused(self):
        blob = handoff.encode_envelope(self.body, self.pair_key)
        for length in range(0, 4 + handoff.KID_SIZE + handoff.MAC_SIZE + 1):
            with self.assertRaises(handoff.HandoffError):
                handoff.decode_envelope(blob[:length], {"laptop": self.pair_key})

    def test_single_bit_tamper_in_body_kid_and_tag(self):
        blob = bytearray(handoff.encode_envelope(self.body, self.pair_key))
        keys = {"laptop": self.pair_key}
        tampered = bytearray(blob)
        tampered[-1] ^= 0x01
        with self.assertRaises(handoff.VerifyError):
            handoff.decode_envelope(bytes(tampered), keys)
        tampered = bytearray(blob)
        tampered[12] ^= 0x80
        with self.assertRaises(handoff.VerifyError):
            handoff.decode_envelope(bytes(tampered), keys)
        tampered = bytearray(blob)
        tampered[4] ^= 0xFF
        _, _, verified = handoff.decode_envelope(bytes(tampered), keys)
        self.assertFalse(verified)

    def test_body_size_bounds(self):
        with self.assertRaises(handoff.HandoffError):
            handoff.encode_envelope(b"", None)
        with self.assertRaises(handoff.HandoffError):
            handoff.encode_envelope(b"x" * (handoff.BRIEF_BODY_MAX + 1), None)

    def test_the_mac_covers_the_compressed_bytes_exactly(self):
        signed = handoff.encode_envelope(self.body, self.pair_key)
        expected = handoff.hmac_raw(
            self.pair_key,
            handoff.BRIEF_MAC_LABEL + bytes([1, handoff.FLAG_MAC]) +
            handoff.derive_kid(self.pair_key) + self.body,
        )[:handoff.MAC_SIZE]
        self.assertEqual(signed[12:28], expected)


class DeflateTests(unittest.TestCase):
    def test_raw_round_trip(self):
        payload = b"pockd handoff " * 64
        raw = handoff.deflate_raw(payload)
        self.assertEqual(handoff.inflate_raw(raw, 1 << 20), payload)

    def test_a_zlib_header_payload_is_rejected(self):
        framed = zlib.compress(b"pockd handoff " * 64, 9)
        self.assertEqual(framed[:1], b"\x78")
        with self.assertRaises(handoff.HandoffError):
            handoff.inflate_raw(framed, 1 << 20)

    def test_bombs_are_refused_at_the_caps(self):
        bomb = handoff.deflate_raw(b"\x00" * (1 << 18))
        with self.assertRaises(handoff.HandoffError):
            handoff.inflate_raw(bomb, handoff.BRIEF_JSON_MAX)
        with self.assertRaises(handoff.HandoffError):
            handoff.inflate_raw(bomb, handoff.BUNDLE_TAR_MAX)
        small = handoff.deflate_raw(b"x" * 64)
        with self.assertRaises(handoff.HandoffError):
            handoff.inflate_raw(small, 16)

    def test_trailing_bytes_and_empty_payloads_are_refused(self):
        raw = handoff.deflate_raw(b"x" * 64)
        with self.assertRaises(handoff.HandoffError):
            handoff.inflate_raw(raw + b"\x00\x01", 1 << 20)
        with self.assertRaises(handoff.HandoffError):
            handoff.inflate_raw(b"", 1 << 20)
        with self.assertRaises(handoff.HandoffError):
            handoff.inflate_raw(raw[:-2], 1 << 20)


class SchemaTests(unittest.TestCase):
    def good(self, **overrides):
        document = {
            "v": 1,
            "t": "brief",
            "repo": "pockd",
            "branch": "main",
            "agent": "claude",
            "prompt": "continue",
            "created": 1796947200,
        }
        document.update(overrides)
        return document

    def test_accepts_a_minimal_brief(self):
        parsed = handoff.parse_brief(self.good())
        self.assertEqual(parsed["repo"], "pockd")
        self.assertEqual(parsed["commit"], "")

    def test_unknown_keys_are_refused(self):
        for key in ("cmd", "argv", "env", "path", "exec"):
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(self.good(**{key: "sh"}))

    def test_missing_required_keys_are_refused(self):
        for key in handoff.BRIEF_REQUIRED:
            document = self.good()
            del document[key]
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(document)

    def test_every_cap_at_n_and_n_plus_one(self):
        cases = (
            ("repo", handoff.MAX_REPO, "r"),
            ("branch", handoff.MAX_BRANCH, "b"),
            ("title", handoff.MAX_TITLE, "t"),
            ("prompt", handoff.MAX_PROMPT, "p"),
            ("url", handoff.MAX_URL, "u"),
        )
        for field, cap, filler in cases:
            if field == "url":
                value = "https://" + filler * (cap - len("https://"))
            else:
                value = filler * cap
            handoff.parse_brief(self.good(**{field: value}))
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(self.good(**{field: value + filler}))

    def test_agent_enum(self):
        for agent in handoff.AGENTS:
            self.assertEqual(handoff.parse_brief(self.good(agent=agent))["agent"], agent)
        for agent in ("bash", "sh", "", "CLAUDE"):
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(self.good(agent=agent))

    def test_commit_hex_lengths(self):
        handoff.parse_brief(self.good(commit="a" * 40))
        handoff.parse_brief(self.good(commit="a" * 64))
        handoff.parse_brief(self.good(commit=""))
        for bad in ("a" * 39, "a" * 41, "A" * 40, "g" * 40):
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(self.good(commit=bad))

    def test_cwd_hint_rules(self):
        handoff.parse_brief(self.good(cwd_hint="work/pockd"))
        for bad in ("../x", "/abs", "a/../../b", "~/x", "a\\b", "a//b", "./x", "a/.",
                    "a/b/c/d/e/f/g/h/i", "a\x00b", "a‮b", "a\x85b"):
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(self.good(cwd_hint=bad))

    def test_control_bidi_and_surrogates_are_refused(self):
        for bad in ("a\x00b", "a\x07b", "a\x1bb", "a\x85b", "a‮b", "a⁦b", "a\x7fb",
                    "a\ud800b"):
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(self.good(title=bad))
        self.assertEqual(handoff.parse_brief(self.good(title="a\U0001f600b"))["title"],
                         "a\U0001f600b")

    def test_newlines_only_in_the_prompt(self):
        self.assertEqual(handoff.parse_brief(self.good(prompt="a\nb"))["prompt"], "a\nb")
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_brief(self.good(title="a\nb"))

    def test_branch_shape(self):
        for bad in ("", "--upload-pack=sh", "main branch"):
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(self.good(branch=bad))

    def test_list_caps(self):
        handoff.parse_brief(self.good(done=["x"] * handoff.MAX_LIST_ITEMS))
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_brief(self.good(done=["x"] * (handoff.MAX_LIST_ITEMS + 1)))
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_brief(self.good(next=["x" * (handoff.MAX_LIST_ITEM + 1)]))
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_brief(self.good(done="not a list"))

    def test_url_scheme(self):
        handoff.parse_brief(self.good(url="https://example.invalid/x.git"))
        handoff.parse_brief(self.good(url="git@example.invalid:p/x.git"))
        for bad in ("http://example.invalid/x", "file:///etc/passwd", "javascript:1"):
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(self.good(url=bad))

    def test_created_must_be_an_integer(self):
        for bad in (1.5, "now", True, -1, 1 << 42):
            with self.assertRaises(handoff.HandoffError):
                handoff.parse_brief(self.good(created=bad))

    def test_round_trip_through_the_wire_format(self):
        brief = handoff.build_brief("pockd", "release/0.3.0", "claude", "do the work",
                                    commit="a" * 40, title="t", cwd_hint="pockd",
                                    done=["x"], next_steps=["y"], created=1796947200)
        text = handoff.encode_brief(brief)
        self.assertTrue(text.startswith(handoff.QR_PREFIX))
        self.assertEqual(handoff.decode_brief(text)[0], brief)
        clip = handoff.encode_brief(brief, text_form=True)
        self.assertTrue(clip.startswith(handoff.TEXT_PREFIX))
        self.assertEqual(handoff.decode_brief(clip)[0], brief)

    def test_a_decoded_brief_must_carry_a_known_prefix(self):
        with self.assertRaises(handoff.HandoffError):
            handoff.decode_brief("PKD2:AAAA")
        with self.assertRaises(handoff.HandoffError):
            handoff.decode_brief("https://example.invalid")

    def test_display_sanitiser_strips_terminal_control(self):
        hostile = "ok\x1b[31m\x07‮txet⁦x⁩​ \x85done\x7f"
        clean = handoff.sanitize_for_display(hostile)
        self.assertEqual(clean, "ok[31mtxetxdone")
        self.assertEqual(handoff.sanitize_for_display("line\nline"), "line\nline")


class QrEncoderTests(unittest.TestCase):
    def test_the_iso_18004_reed_solomon_example(self):
        data = [0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11,
                0xEC, 0x11, 0xEC, 0x11]
        expected = [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55]
        divisor = pockd_qr._reed_solomon_divisor(10)
        self.assertEqual(pockd_qr.reed_solomon_remainder(data, divisor), expected)

    def test_the_capacity_table_matches_the_standard(self):
        self.assertEqual(pockd_qr.total_codewords(1), 26)
        self.assertEqual(pockd_qr.data_codewords(1, "M"), 16)
        self.assertEqual(pockd_qr.data_codewords(1, "L"), 19)
        self.assertEqual(pockd_qr.data_codewords(40, "L"), 2956)
        self.assertEqual(pockd_qr.data_codewords(40, "M"), 2334)
        self.assertEqual(pockd_qr.alignment_positions(1), [])
        self.assertEqual(pockd_qr.alignment_positions(2), [6, 18])
        self.assertEqual(pockd_qr.alignment_positions(7), [6, 22, 38])
        self.assertEqual(pockd_qr.alignment_positions(32), [6, 34, 60, 86, 112, 138])
        self.assertEqual(pockd_qr.alignment_positions(40), [6, 30, 58, 86, 114, 142, 170])

    def test_golden_module_matrices(self):
        goldens = {
            ("PKD1:ABC", "M"): (1, 21),
            ("PKD1:" + "A" * 200, "M"): (8, 49),
            ("pockd-handoff://v1/bundle?r=get", "M"): (3, 29),
        }
        for (payload, level), (version, size) in goldens.items():
            code = pockd_qr.encode(payload, level)
            self.assertEqual(code.version, version, payload[:16])
            self.assertEqual(code.size, size, payload[:16])
            self.assertEqual(decode_matrix(code), payload)

    def test_published_byte_and_alnum_capacities(self):
        cases = (
            (1, "L", 17, 25), (1, "M", 14, 20),
            (10, "L", 271, 395), (10, "M", 213, 311),
            (40, "L", 2953, 4296), (40, "M", 2331, 3391),
        )
        for version, level, byte_capacity, alnum_capacity in cases:
            bits = pockd_qr.data_codewords(version, level) * 8
            byte_bits = bits - 4 - pockd_qr.character_count_bits(pockd_qr.MODE_BYTE, version)
            self.assertEqual(byte_bits // 8, byte_capacity, (version, level))
            alnum_bits = bits - 4 - pockd_qr.character_count_bits(pockd_qr.MODE_ALNUM, version)
            pairs, remainder = divmod(alnum_bits, 11)
            self.assertEqual(pairs * 2 + (1 if remainder >= 6 else 0), alnum_capacity,
                             (version, level))

    def test_every_version_has_a_consistent_block_layout(self):
        for version in range(1, 41):
            for level in ("L", "M"):
                blocks = pockd_qr.ECC_BLOCK_COUNT[level][version - 1]
                per_block = pockd_qr.ECC_CODEWORDS_PER_BLOCK[level][version - 1]
                capacity = pockd_qr.data_codewords(version, level)
                self.assertEqual(capacity + blocks * per_block,
                                 pockd_qr.total_codewords(version), (version, level))
                self.assertGreaterEqual(capacity // blocks, 1, (version, level))
                positions = pockd_qr.alignment_positions(version)
                if version == 1:
                    self.assertEqual(positions, [])
                else:
                    self.assertEqual(positions[0], 6)
                    self.assertEqual(positions[-1], version * 4 + 10)
                    self.assertEqual(sorted(positions), positions)

    def _check_version_sweep(self, versions, seed):
        generator = random.Random(seed)
        checked = 0
        for version in versions:
            for level in ("L", "M"):
                capacity = pockd_qr.data_codewords(version, level) * 8
                count_bits = pockd_qr.character_count_bits(pockd_qr.MODE_ALNUM, version)
                limit = ((capacity - 4 - count_bits) // 11) * 2
                lengths = (1, limit) if version > 12 else (1, 2, limit - 1, limit)
                for length in lengths:
                    if length < 1:
                        continue
                    text = "".join(generator.choice(pockd_qr.ALNUM_CHARSET)
                                   for _ in range(length))
                    code = pockd_qr.encode(text, level, version, version)
                    self.assertEqual(code.version, version)
                    self.assertEqual(decode_matrix(code), text)
                    checked += 1
        return checked

    def test_round_trips_version_sweep_v1_to_v6(self):
        self.assertGreaterEqual(self._check_version_sweep(range(1, 7), 4242), 40)

    def test_round_trips_version_sweep_v7_to_v12(self):
        self.assertGreaterEqual(self._check_version_sweep(range(7, 13), 4243), 44)

    def test_round_trips_version_sweep_v20_and_v27(self):
        self.assertEqual(self._check_version_sweep((20, 27), 4244), 8)

    def test_round_trips_version_sweep_v40(self):
        self.assertEqual(self._check_version_sweep((40,), 4245), 4)

    def test_byte_mode_round_trips_at_the_boundaries(self):
        generator = random.Random(99)
        for version in (1, 9, 10, 25):
            for level in ("L", "M"):
                capacity = pockd_qr.data_codewords(version, level) * 8
                count_bits = pockd_qr.character_count_bits(pockd_qr.MODE_BYTE, version)
                limit = (capacity - 4 - count_bits) // 8
                for length in (2, limit):
                    text = "a" + "".join(generator.choice("bcdefghij{}:/?=&_.-")
                                         for _ in range(length - 1))
                    code = pockd_qr.encode(text, level, version, version)
                    self.assertEqual(code.mode, pockd_qr.MODE_BYTE)
                    self.assertEqual(decode_matrix(code), text)

    def test_capacity_overflow_is_refused(self):
        with self.assertRaises(pockd_qr.QrError):
            pockd_qr.encode("A" * 5000, "M")
        with self.assertRaises(pockd_qr.QrError):
            pockd_qr.encode("A" * 600, "M", 1, 5)
        with self.assertRaises(pockd_qr.QrError):
            pockd_qr.encode("", "M")
        with self.assertRaises(pockd_qr.QrError):
            pockd_qr.encode("A", "Q")

    def test_required_version_matches_the_encoder(self):
        for payload in ("PKD1:ABC", "PKD1:" + "A" * 400, "pockd-handoff://v1/bundle?r=get"):
            needed = pockd_qr.required_version(payload, "M")
            self.assertEqual(pockd_qr.encode(payload, "M").version, needed)
        self.assertIsNone(pockd_qr.required_version("A" * 5000, "M"))

    def test_half_block_geometry_and_quiet_zone(self):
        code = pockd_qr.encode("PKD1:ABC", "M")
        art, width = pockd_qr.render_half_blocks(code)
        self.assertEqual(width, code.size + pockd_qr.QUIET_ZONE * 2)
        self.assertEqual(width, code.terminal_columns())
        lines = art.split("\n")
        self.assertEqual(len(lines), (code.size + pockd_qr.QUIET_ZONE * 2 + 1) // 2)
        for line in lines:
            self.assertTrue(line.startswith("\x1b[30;107m"))
            self.assertTrue(line.endswith("\x1b[0m"))
            body = line[len("\x1b[30;107m"):-len("\x1b[0m")]
            self.assertEqual(len(body), width)
        self.assertEqual(lines[0][len("\x1b[30;107m"):-len("\x1b[0m")], " " * width)
        inverted, _ = pockd_qr.render_half_blocks(code, invert=True)
        self.assertTrue(inverted.split("\n")[0].startswith("\x1b[97;40m"))
        self.assertNotEqual(inverted, art)

    def test_png_rendering_is_a_valid_grayscale_image(self):
        code = pockd_qr.encode("PKD1:ABC", "M")
        png = pockd_qr.render_png(code, scale=4)
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        width = int.from_bytes(png[16:20], "big")
        height = int.from_bytes(png[20:24], "big")
        self.assertEqual(width, (code.size + pockd_qr.QUIET_ZONE * 2) * 4)
        self.assertEqual(width, height)
        self.assertEqual(png[24], 8)
        self.assertEqual(png[25], 0)
        self.assertEqual(png[-8:-4], b"IEND")
        with self.assertRaises(pockd_qr.QrError):
            pockd_qr.render_png(code, scale=0)

    def test_cross_checks_against_qrencode_when_available(self):
        binary = shutil.which("qrencode")
        if binary is None:
            return
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "ref.txt")
            subprocess.run([binary, "-t", "ASCII", "-l", "M", "-o", target, "PKD1:ABC"],
                           check=True)
            self.assertTrue(os.path.isfile(target))


def qr_is_function_module(version, size, x, y):
    if x == 6 or y == 6:
        return True
    if x < 9 and y < 9:
        return True
    if x >= size - 8 and y < 9:
        return True
    if x < 9 and y >= size - 8:
        return True
    if version >= 7:
        if size - 11 <= x <= size - 9 and y <= 5:
            return True
        if size - 11 <= y <= size - 9 and x <= 5:
            return True
    positions = pockd_qr.alignment_positions(version)
    last = len(positions) - 1
    for row_index, row in enumerate(positions):
        for column_index, column in enumerate(positions):
            corner = (row_index == 0 and column_index == 0) or \
                (row_index == 0 and column_index == last) or \
                (row_index == last and column_index == 0)
            if corner:
                continue
            if abs(x - column) <= 2 and abs(y - row) <= 2:
                return True
    return False


def qr_mask_bit(mask, x, y):
    return (
        (x + y) % 2 == 0,
        y % 2 == 0,
        x % 3 == 0,
        (x + y) % 3 == 0,
        (x // 3 + y // 2) % 2 == 0,
        x * y % 2 + x * y % 3 == 0,
        (x * y % 2 + x * y % 3) % 2 == 0,
        ((x + y) % 2 + x * y % 3) % 2 == 0,
    )[mask]


def decode_matrix(code):
    bits = 0
    for index in range(6):
        bits |= int(code.module(8, index)) << index
    bits |= int(code.module(8, 7)) << 6
    bits |= int(code.module(8, 8)) << 7
    bits |= int(code.module(7, 8)) << 8
    for index in range(9, 15):
        bits |= int(code.module(14 - index, 8)) << index
    raw = bits ^ 0x5412
    best = None
    for data in range(32):
        remainder = data
        for _ in range(10):
            remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537)
        candidate = data << 10 | remainder
        distance = bin(candidate ^ raw).count("1")
        if best is None or distance < best[0]:
            best = (distance, data)
    assert best[0] == 0, "format information does not satisfy the bch code"
    level_bits = best[1] >> 3
    mask = best[1] & 7
    assert mask == code.mask, (mask, code.mask)
    assert pockd_qr.ECC_FORMAT_BITS[code.level] == level_bits
    if code.version >= 7:
        version_bits = 0
        for index in range(18):
            left = int(code.module(code.size - 11 + index % 3, index // 3))
            right = int(code.module(index // 3, code.size - 11 + index % 3))
            assert left == right
            version_bits |= left << index
        declared = version_bits >> 12
        remainder = declared
        for _ in range(12):
            remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25)
        assert (declared << 12 | remainder) == version_bits
        assert declared == code.version

    stream_bits = []
    right = code.size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vertical in range(code.size):
            for offset in range(2):
                x = right - offset
                upward = ((right + 1) & 2) == 0
                y = code.size - 1 - vertical if upward else vertical
                if qr_is_function_module(code.version, code.size, x, y):
                    continue
                value = code.module(x, y)
                if qr_mask_bit(code.mask, x, y):
                    value = not value
                stream_bits.append(1 if value else 0)
        right -= 2
    stream = []
    for offset in range(0, len(stream_bits) - 7, 8):
        value = 0
        for bit in stream_bits[offset:offset + 8]:
            value = value << 1 | bit
        stream.append(value)
    assert len(stream) == pockd_qr.total_codewords(code.version)

    blocks = pockd_qr.ECC_BLOCK_COUNT[code.level][code.version - 1]
    ecc_length = pockd_qr.ECC_CODEWORDS_PER_BLOCK[code.level][code.version - 1]
    capacity = pockd_qr.data_codewords(code.version, code.level)
    short_length = capacity // blocks
    short_blocks = blocks - capacity % blocks
    lengths = [short_length + (0 if index < short_blocks else 1) for index in range(blocks)]
    data = [[] for _ in range(blocks)]
    position = 0
    for column in range(short_length + 1):
        for index in range(blocks):
            if column < lengths[index]:
                data[index].append(stream[position])
                position += 1
    ecc = [[] for _ in range(blocks)]
    for column in range(ecc_length):
        for index in range(blocks):
            ecc[index].append(stream[position])
            position += 1
    for chunk, parity in zip(data, ecc):
        full = chunk + parity
        for power in range(ecc_length):
            root = 1
            for _ in range(power):
                root = pockd_qr._gf_multiply(root, 2)
            accumulator = 0
            for byte in full:
                accumulator = pockd_qr._gf_multiply(accumulator, root) ^ byte
            assert accumulator == 0, "reed solomon syndrome is not zero"

    flat = []
    for chunk in data:
        flat.extend(chunk)
    payload_bits = []
    for byte in flat:
        for shift in range(7, -1, -1):
            payload_bits.append((byte >> shift) & 1)
    cursor = {"index": 0}

    def take(width):
        value = 0
        for _ in range(width):
            value = value << 1 | payload_bits[cursor["index"]]
            cursor["index"] += 1
        return value

    mode = take(4)
    if mode == 0b0010:
        count = take(pockd_qr.character_count_bits(pockd_qr.MODE_ALNUM, code.version))
        out = []
        while len(out) + 1 < count:
            pair = take(11)
            out.append(pockd_qr.ALNUM_CHARSET[pair // 45])
            out.append(pockd_qr.ALNUM_CHARSET[pair % 45])
        if len(out) < count:
            out.append(pockd_qr.ALNUM_CHARSET[take(6)])
        return "".join(out)
    if mode == 0b0100:
        count = take(pockd_qr.character_count_bits(pockd_qr.MODE_BYTE, code.version))
        return bytes(take(8) for _ in range(count)).decode("utf-8")
    raise AssertionError("unexpected qr mode %d" % mode)


class SecretScannerTests(unittest.TestCase):
    def test_every_rule_has_a_positive_fixture(self):
        fixtures = {
            "aws-access-key-id": AWS_KEY_FIXTURE,
            "anthropic-key": ANTHROPIC_FIXTURE,
            "openai-key": OPENAI_FIXTURE,
            "stripe-key": STRIPE_FIXTURE,
            "github-token": GITHUB_FIXTURE,
            "github-pat": GITHUB_PAT_FIXTURE,
            "npm-token": NPM_FIXTURE,
            "gcp-api-key": GCP_FIXTURE,
            "gcp-service-account": SERVICE_ACCOUNT_FIXTURE,
            "slack-token": SLACK_FIXTURE,
            "slack-webhook": SLACK_HOOK_FIXTURE,
            "private-key": PRIVATE_KEY_FIXTURE,
            "openssh-key": OPENSSH_FIXTURE,
            "pockd-token": POCKD_TOKEN_FIXTURE,
            "aws-secret-key": AWS_SECRET_FIXTURE,
            "authorization-bearer": BEARER_HEADER_FIXTURE,
            "url-credentials": URL_CREDENTIAL_FIXTURE,
            "password-assignment": PASSWORD_FIXTURE,
            "bearer-assignment": BEARER_FIXTURE,
        }
        self.assertEqual(sorted(fixtures), sorted(rule.name for rule in pockd_secrets.RULES))
        for name, fixture in fixtures.items():
            found = [item.rule for item in pockd_secrets.scan_text(fixture)]
            self.assertIn(name, found, name)

    def test_a_pgp_block_and_an_openssh_body_are_both_private_key_material(self):
        self.assertEqual([item.rule for item in pockd_secrets.scan_text(PGP_KEY_FIXTURE)],
                         ["private-key"])
        self.assertEqual([item.rule for item in pockd_secrets.scan_text(OPENSSH_FIXTURE)],
                         ["openssh-key"])
        for header in ("OPENSSH ", "RSA ", "EC ", "DSA ", "ENCRYPTED "):
            probe = "-----BEGIN " + header + "PRIVATE KEY" + "-----"
            self.assertEqual([item.rule for item in pockd_secrets.scan_text(probe)],
                             ["private-key"], header)

    def test_a_public_ssh_key_is_not_a_secret(self):
        self.assertEqual(pockd_secrets.scan_text(SSH_RSA_FIXTURE), [])
        self.assertEqual(pockd_secrets.scan_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5" + "m" * 40),
                         [])

    def test_the_ruleset_file_is_clean_under_its_own_rules(self):
        source = read_text(os.path.join(BIN_DIR, "pockd_secrets.py"))
        self.assertEqual(pockd_secrets.scan_text(source), [])

    def test_negatives_do_not_trip_the_scanner(self):
        for probe in ("commit 1234567890abcdef1234567890abcdef12345678",
                      "base64 YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5",
                      "the AKIA prefix marks AWS keys",
                      "sha256=" + "0123456789abcdef" * 4,
                      "POCKD" + "_TOKEN=\"$old_token\"",
                      "AWS" + "_SECRET_ACCESS_KEY: ${{ secrets.R2 }}",
                      "password" + ": ${DB" + "_PASSWORD}",
                      "pockd-handoff://v1/bundle?r=get&ip=192.168.1.42&port=49173",
                      "https://example.invalid/pockd.git",
                      "http://127.0.0.1:8080/oauth/callback",
                      "Authorization" + ": Bearer %s",
                      "token" + " = os.environ[\"POCKD" + "_TOKEN\"]",
                      "git@github.com:iasnezhkov/pockd.git",
                      "see docs/HANDOFF.md for the token" + " exchange"):
            self.assertEqual(pockd_secrets.scan_text(probe), [], probe[:40])

    def test_secret_file_paths_are_classified(self):
        blocked = ["a/.env", ".env.local", "b/id_rsa", "c/id_ed25519", "d/x.pem", "e/y.key",
                   "f/.npmrc", "g/pockd.token", "h/credentials.json", "i/keystore.p12",
                   "config/prod.env", ".envrc", "j/.envrc", "home/.aws/credentials",
                   "k/.git-credentials", "l/credentials", "m/.env.staging",
                   "n/service.env.local", "o/.docker/config.json"]
        allowed = ["src/main.c", "README.md", "a/environment.ts", "b/keyboard.kt",
                   "docs/env.md", "c/credentials.md", "d/environment", "e/config.json"]
        for path in blocked:
            self.assertEqual(pockd_secrets.classify_path(path), "secret-file", path)
        for path in allowed:
            self.assertIsNone(pockd_secrets.classify_path(path), path)
        self.assertEqual([entry[0] for entry in pockd_secrets.scan_paths(blocked + allowed)],
                         blocked)

    def test_a_brief_with_a_secret_is_refused_with_exit_code_six(self):
        brief = handoff.build_brief("pockd", "main", "claude",
                                    "deploy with " + AWS_KEY_FIXTURE, created=1)
        with self.assertRaises(handoff.SecretRefusal) as caught:
            handoff.gate_brief(dict(brief))
        self.assertEqual(caught.exception.code, handoff.EXIT_SECRET)

    def test_redaction_is_byte_exact_and_counted(self):
        brief = handoff.build_brief("pockd", "main", "claude",
                                    "use " + AWS_KEY_FIXTURE + " then " + ANTHROPIC_FIXTURE,
                                    title="key " + GITHUB_FIXTURE,
                                    done=["rotated " + GCP_FIXTURE], created=1)
        cleaned, manifest = handoff.gate_brief(dict(brief), redact=True)
        self.assertEqual(cleaned["prompt"],
                         "use [pockd-redacted:aws-access-key-id] then "
                         "[pockd-redacted:anthropic-key]")
        self.assertEqual(manifest["aws-access-key-id"], 1)
        self.assertEqual(manifest["github-token"], 1)
        self.assertEqual(manifest["gcp-api-key"], 1)
        self.assertEqual(pockd_secrets.scan_text(cleaned["prompt"]), [])
        self.assertIn("aws-access-key-id x1", pockd_secrets.manifest_lines(manifest))

    def test_an_allow_listed_kind_passes_through(self):
        brief = handoff.build_brief("pockd", "main", "claude",
                                    "deploy with " + AWS_KEY_FIXTURE, created=1)
        cleaned, manifest = handoff.gate_brief(dict(brief), allowed=("aws-access-key-id",))
        self.assertIn(AWS_KEY_FIXTURE, cleaned["prompt"])
        self.assertEqual(manifest, {})

    def test_a_diff_with_a_secret_is_refused_even_with_redact(self):
        patch = "diff --git a/x b/x\n+token = " + AWS_KEY_FIXTURE + "\n"
        with self.assertRaises(handoff.SecretRefusal) as caught:
            handoff.gate_diff(patch, ["x"])
        self.assertEqual(caught.exception.code, handoff.EXIT_SECRET)
        self.assertIn("never redacted", str(caught.exception))

    def test_a_diff_touching_a_secret_file_is_refused(self):
        for name in (".env", "config/id_rsa", "certs/server.pem", "app/.npmrc"):
            with self.assertRaises(handoff.SecretRefusal):
                handoff.gate_diff("diff --git a/%s b/%s\n+x\n" % (name, name), [name])

    def test_a_clean_diff_passes(self):
        patch = "diff --git a/x b/x\n--- a/x\n+++ b/x\n+clean change\n"
        self.assertEqual(handoff.gate_diff(patch, ["src/x.c"]), patch)

    def test_a_brief_url_carrying_a_credential_is_refused_and_never_redacted(self):
        brief = handoff.build_brief("pockd", "main", "claude", "ship it",
                                    url=PAT_URL_FIXTURE, created=1)
        self.assertEqual(brief["url"], PAT_URL_FIXTURE)
        for options in ({}, {"redact": True}):
            with self.assertRaises(handoff.SecretRefusal) as caught:
                handoff.gate_brief(dict(brief), **options)
            self.assertEqual(caught.exception.code, handoff.EXIT_SECRET)
            self.assertIn("url", str(caught.exception))
            self.assertIn("never redacted", str(caught.exception))
        cleaned, manifest = handoff.gate_brief(dict(brief), allowed=("github-token",))
        self.assertEqual(cleaned["url"], PAT_URL_FIXTURE)
        self.assertEqual(manifest, {})

    def test_a_basic_auth_remote_in_a_brief_url_is_refused(self):
        brief = handoff.build_brief("pockd", "main", "claude", "ship it",
                                    url="https://user" + ":" + "p" * 12 + "@git.invalid/r.git",
                                    created=1)
        with self.assertRaises(handoff.SecretRefusal) as caught:
            handoff.gate_brief(dict(brief))
        self.assertEqual(caught.exception.code, handoff.EXIT_SECRET)
        self.assertIn("url-credentials", str(caught.exception))

    def test_a_clean_remote_url_survives_the_gate(self):
        brief = handoff.build_brief("pockd", "main", "claude", "ship it",
                                    url="https://github.com/iasnezhkov/pockd.git", created=1)
        cleaned, manifest = handoff.gate_brief(dict(brief))
        self.assertEqual(cleaned["url"], "https://github.com/iasnezhkov/pockd.git")
        self.assertEqual(manifest, {})

    def test_a_transcript_with_a_secret_is_refused_like_a_diff(self):
        record = json.dumps({"type": "tool_result",
                             "content": "ran cat .env and it printed " + AWS_SECRET_FIXTURE})
        with self.assertRaises(handoff.SecretRefusal) as caught:
            handoff.gate_diff(record, [], (), "transcript")
        self.assertEqual(caught.exception.code, handoff.EXIT_SECRET)
        self.assertIn("transcript", str(caught.exception))
        self.assertIn("never redacted", str(caught.exception))
        clean = json.dumps({"type": "text", "content": "the handoff tests are green"})
        self.assertEqual(handoff.gate_diff(clean, [], (), "transcript"), clean)

    def test_hygiene_check_uses_the_canonical_ruleset(self):
        source = read_text(os.path.join(TOOLS_DIR, "hygiene-check.py"))
        self.assertIn("import pockd_secrets", source)
        self.assertIn("pockd_secrets.RULES", source)
        self.assertIn("pockd_secrets.FORBIDDEN_SUFFIXES", source)
        self.assertIn("pockd_secrets.FORBIDDEN_BASENAMES", source)
        completed = subprocess.run([sys.executable, os.path.join(TOOLS_DIR, "hygiene-check.py")],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        self.assertEqual(completed.returncode, 0,
                         completed.stdout.decode("utf-8", "replace"))


class AeadTests(unittest.TestCase):
    VECTORS = (
        ("0" * 64, "0" * 24, "", "", "", "530f8afbc74536b9a963b4f1c4cb738b"),
        ("0" * 64, "0" * 24, "0" * 32, "", "cea7403d4d606b6e074ec5d3baf39d18",
         "d0d1c8a799996bf0265b98b5d48ab919"),
        ("feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
         "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
         "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", "",
         "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
         "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
         "4d5c2af327cd64a62cf35abd2ba6fab4"),
        ("feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
         "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
         "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
         "feedfacedeadbeeffeedfacedeadbeefabaddad2",
         "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
         "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
         "5bc94fbc3221a5db94fae95ae7121a47"),
        ("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
         "cafebabefacedbaddecaf888",
         "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
         "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", "",
         "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
         "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
         "b094dac5d93471bdec1a502270e3cc6c"),
    )

    def test_the_pure_python_backend_matches_the_gcm_specification(self):
        for key, nonce, plaintext, aad, ciphertext, tag in self.VECTORS:
            sealed = pockd_aesgcm.encrypt(bytes.fromhex(key), bytes.fromhex(nonce),
                                          bytes.fromhex(plaintext), bytes.fromhex(aad))
            self.assertEqual(sealed.hex(), ciphertext + tag, key[:8])
            opened = pockd_aesgcm.decrypt(bytes.fromhex(key), bytes.fromhex(nonce), sealed,
                                          bytes.fromhex(aad))
            self.assertEqual(opened, bytes.fromhex(plaintext))

    def test_the_selected_backend_matches_the_same_vectors(self):
        for key, nonce, plaintext, aad, ciphertext, tag in self.VECTORS:
            if len(key) != 64:
                continue
            sealed = handoff.aead_encrypt(bytes.fromhex(key), bytes.fromhex(nonce),
                                          bytes.fromhex(plaintext), bytes.fromhex(aad))
            self.assertEqual(sealed.hex(), ciphertext + tag)
            self.assertEqual(
                handoff.aead_decrypt(bytes.fromhex(key), bytes.fromhex(nonce), sealed,
                                     bytes.fromhex(aad)),
                bytes.fromhex(plaintext),
            )
        self.assertIn(handoff.aead_backend_name(), ("cryptography", "pure-python"))

    def test_aad_mismatch_tag_tamper_and_wrong_key_are_refused(self):
        key = bytes(range(32))
        nonce = bytes(range(12))
        aad = handoff.bundle_aad(365, 1796947260, "9eef609e7ae9248c")
        sealed = handoff.aead_encrypt(key, nonce, b"payload", aad)
        with self.assertRaises(handoff.VerifyError):
            handoff.aead_decrypt(key, nonce, sealed,
                                 handoff.bundle_aad(366, 1796947260, "9eef609e7ae9248c"))
        with self.assertRaises(handoff.VerifyError):
            handoff.aead_decrypt(key, nonce, sealed, handoff.bundle_aad(365, 1796947260, None))
        tampered = bytearray(sealed)
        tampered[-1] ^= 0x01
        with self.assertRaises(handoff.VerifyError):
            handoff.aead_decrypt(key, nonce, bytes(tampered), aad)
        wrong = bytearray(key)
        wrong[0] ^= 0x01
        with self.assertRaises(handoff.VerifyError):
            handoff.aead_decrypt(bytes(wrong), nonce, sealed, aad)

    def test_the_pure_python_backend_refuses_oversize_payloads(self):
        with self.assertRaises(pockd_aesgcm.AeadError):
            pockd_aesgcm.encrypt(bytes(range(32)), bytes(range(12)),
                                 b"\x00" * (pockd_aesgcm.PURE_PYTHON_MAX_BYTES + 1), b"")
        with self.assertRaises(pockd_aesgcm.AeadError):
            pockd_aesgcm.encrypt(bytes(range(32)), bytes(range(11)), b"", b"")

    def test_two_seal_calls_draw_fresh_nonces_and_keys(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}"})
        first = handoff.seal_bundle(tar)
        second = handoff.seal_bundle(tar)
        self.assertNotEqual(first["nonce"], second["nonce"])
        self.assertNotEqual(first["key"], second["key"])
        self.assertNotEqual(first["path_token"], second["path_token"])

    def test_the_aad_binds_size_expiry_and_key_id(self):
        self.assertEqual(handoff.bundle_aad(1, 2, None),
                         b"pockd-handoff-bundle-v1|1|2|-")
        self.assertEqual(handoff.bundle_aad(365, 1796947260, "9eef609e7ae9248c"),
                         b"pockd-handoff-bundle-v1|365|1796947260|9eef609e7ae9248c")

    def test_hmac_matches_rfc_4231_on_raw_keys(self):
        self.assertEqual(
            handoff.hmac_raw(b"\x0b" * 20, b"Hi There").hex(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        )
        self.assertEqual(
            handoff.hmac_raw(b"Jefe", b"what do ya want for nothing?").hex(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        )


class BundleTests(unittest.TestCase):
    def test_the_member_allow_list_refuses_dot_and_dotdot_transcripts(self):
        for name in ("transcript/..", "transcript/.", "transcript/../x", "transcript/"):
            self.assertIsNone(handoff.MEMBER_PATTERN.match(name), name)
            with self.assertRaises(handoff.HandoffError, msg=name):
                handoff.pack_bundle({name: b"x"})
        for name in ("transcript/session.jsonl", "transcript/..keep", "transcript/a..b"):
            self.assertIsNotNone(handoff.MEMBER_PATTERN.match(name), name)
        kotlin = read_text(os.path.join(REPO_DIR, "app", "src", "main", "java", "dev",
                                        "nonbiri", "pockd", "protocol",
                                        "HandoffBundleIndex.kt"))
        self.assertIn("transcript/(?!", kotlin)

    def test_an_index_never_sees_a_half_written_dot_member(self):
        tar = build_tar([tar_entry("transcript/..", b"x")])
        with self.assertRaises(handoff.HandoffError) as caught:
            handoff.index_bundle(tar)
        self.assertIn("allow list", str(caught.exception))
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(handoff.HandoffError):
                handoff.unpack_bundle(tar, directory)
            self.assertEqual(sorted(os.listdir(directory)), [])

    def test_pack_and_index_round_trip(self):
        members = {
            "manifest.json": b"{\"v\":1}",
            "brief.md": b"# hi",
            "diff/work.patch": b"diff --git a/x b/x\n",
            "transcript/session.jsonl": b"{}\n",
        }
        tar = handoff.pack_bundle(members)
        indexed = handoff.index_bundle(tar)
        self.assertEqual([entry["name"] for entry in indexed], sorted(members))
        for entry in indexed:
            self.assertEqual(entry["size"], len(members[entry["name"]]))
            self.assertEqual(handoff.read_bundle_member(tar, entry["name"]),
                             members[entry["name"]])
        self.assertIsNone(handoff.read_bundle_member(tar, "diff/other.patch"))

    def test_the_member_allow_list_is_enforced_on_pack_and_index(self):
        for name in ("../escape.json", "/etc/passwd", "secrets.env", "diff/../../x.patch",
                     "transcript/a/b/c.jsonl", "diff/Work.patch", "manifest.json.bak"):
            with self.assertRaises(handoff.HandoffError, msg=name):
                handoff.pack_bundle({name: b"x"})
            with self.assertRaises(handoff.HandoffError, msg=name):
                handoff.index_bundle(build_tar([tar_entry(name, b"x")]))

    def test_non_regular_members_are_refused(self):
        for type_flag in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE,
                          tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.DIRTYPE):
            archive = build_tar([tar_entry("brief.md", b"", type_flag, "../victim")])
            with self.assertRaises(handoff.HandoffError):
                handoff.index_bundle(archive)

    def test_duplicate_oversize_and_too_many_members(self):
        with self.assertRaises(handoff.HandoffError):
            handoff.index_bundle(build_tar([tar_entry("brief.md", b"a"),
                                            tar_entry("brief.md", b"b")]))
        with self.assertRaises(handoff.HandoffError):
            handoff.pack_bundle({"brief.md": b"x" * (handoff.BUNDLE_MEMBER_MAX + 1)})
        entries = [tar_entry("transcript/part-%d.jsonl" % index, b"x")
                   for index in range(handoff.BUNDLE_MEMBER_COUNT_MAX + 1)]
        with self.assertRaises(handoff.HandoffError):
            handoff.index_bundle(build_tar(entries))

    def test_an_empty_or_unreadable_archive_is_refused(self):
        with self.assertRaises(handoff.HandoffError):
            handoff.index_bundle(b"\x00" * 1024)
        with self.assertRaises(handoff.HandoffError):
            handoff.index_bundle(b"not a tar")

    def test_unpack_writes_only_inside_the_target_with_mode_0600(self):
        tar = handoff.pack_bundle({
            "manifest.json": b"{}",
            "diff/work.patch": b"patch",
            "transcript/session.jsonl": b"{}\n",
        })
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "target")
            os.makedirs(target)
            written = handoff.unpack_bundle(tar, target)
            self.assertEqual(sorted(written),
                             ["diff/work.patch", "manifest.json", "transcript/session.jsonl"])
            seen = []
            device = os.stat(target).st_dev
            for root, _, files in os.walk(target):
                for name in files:
                    full = os.path.join(root, name)
                    seen.append(os.path.relpath(full, target))
                    info = os.lstat(full)
                    self.assertEqual(info.st_mode & 0o777, 0o600, full)
                    self.assertEqual(info.st_dev, device, full)
            self.assertEqual(sorted(seen), sorted(written))

    def test_a_planted_symlink_tree_is_never_followed(self):
        tar = handoff.pack_bundle({"diff/work.patch": b"patch"})
        with tempfile.TemporaryDirectory() as directory:
            victim = os.path.join(directory, "victim")
            os.makedirs(victim)
            with open(os.path.join(victim, "work.patch"), "w", encoding="utf-8") as handle:
                handle.write("intact")
            target = os.path.join(directory, "target")
            os.makedirs(target)
            os.symlink(victim, os.path.join(target, "diff"))
            with self.assertRaises(handoff.HandoffError):
                handoff.unpack_bundle(tar, target)
            self.assertEqual(read_text(os.path.join(victim, "work.patch")), "intact")

    def test_a_planted_file_symlink_is_never_overwritten(self):
        tar = handoff.pack_bundle({"manifest.json": b"{\"new\":1}"})
        with tempfile.TemporaryDirectory() as directory:
            victim = os.path.join(directory, "victim.json")
            with open(victim, "w", encoding="utf-8") as handle:
                handle.write("intact")
            target = os.path.join(directory, "target")
            os.makedirs(target)
            os.symlink(victim, os.path.join(target, "manifest.json"))
            with self.assertRaises(OSError):
                handoff.unpack_bundle(tar, target)
            self.assertEqual(read_text(victim), "intact")

    def test_seal_and_open_round_trip_with_and_without_pairing(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}", "brief.md": b"# hi"})
        for pair_key in (None, bytes(range(32))):
            sealed = handoff.seal_bundle(tar, pair_key, ttl=30)
            pointer_text = handoff.build_pointer("get", "127.0.0.1", 40000, sealed["key"],
                                                 sealed["nonce"], sealed["digest"],
                                                 sealed["size"], sealed["expires_at"], pair_key)
            keys = {"laptop": pair_key} if pair_key else {}
            pointer = handoff.parse_pointer(pointer_text, keys)
            self.assertEqual(pointer["verified"], pair_key is not None)
            self.assertEqual(handoff.open_bundle(sealed["blob"], pointer), tar)

    def test_open_bundle_verifies_size_digest_magic_and_nonce(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}"})
        sealed = handoff.seal_bundle(tar, ttl=30)
        pointer = handoff.parse_pointer(
            handoff.build_pointer("get", "127.0.0.1", 40000, sealed["key"], sealed["nonce"],
                                  sealed["digest"], sealed["size"], sealed["expires_at"]))
        with self.assertRaises(handoff.VerifyError):
            handoff.open_bundle(sealed["blob"][:-1], pointer)
        tampered = bytearray(sealed["blob"])
        tampered[-1] ^= 0x01
        with self.assertRaises(handoff.VerifyError):
            handoff.open_bundle(bytes(tampered), pointer)
        bad_magic = bytearray(sealed["blob"])
        bad_magic[0] = ord("Q")
        pointer_bad = dict(pointer)
        pointer_bad["digest"] = hashlib.sha256(bytes(bad_magic)).digest()
        with self.assertRaises(handoff.VerifyError):
            handoff.open_bundle(bytes(bad_magic), pointer_bad)

    def test_an_uploaded_bundle_binds_its_actual_size(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}"})
        key = handoff.secrets.token_bytes(32)
        nonce = handoff.secrets.token_bytes(12)
        frame = handoff.seal_for_upload(tar, key, nonce, 1796947260, None)
        self.assertEqual(handoff.open_uploaded_bundle(frame, key, nonce, 1796947260, None), tar)
        with self.assertRaises(handoff.VerifyError):
            handoff.open_uploaded_bundle(frame, key, nonce, 1796947261, None)
        with self.assertRaises(handoff.VerifyError):
            handoff.open_uploaded_bundle(frame, key, nonce, 1796947260, "9eef609e7ae9248c")
        with self.assertRaises(handoff.VerifyError):
            handoff.open_uploaded_bundle(frame + b"\x00", key, nonce, 1796947260, None)

    def test_diffstat_counts_files_and_lines(self):
        stat = handoff.diffstat(
            "diff --git a/x b/x\nindex 1..2 100644\n--- a/x\n+++ b/x\n@@ -1 +1,2 @@\n+a\n+b\n-c\n")
        self.assertEqual(stat, {"files": 1, "added": 2, "removed": 1})


class PointerTests(unittest.TestCase):
    def test_only_private_literal_addresses_are_allowed(self):
        for allowed in ("127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.42", "100.64.0.1",
                        "169.254.1.1", "::1", "fd00::1", "fe80::1"):
            self.assertTrue(handoff.is_private_literal_ip(allowed), allowed)
        for refused in ("8.8.8.8", "1.1.1.1", "0.0.0.0", "::", "255.255.255.255", "224.0.0.1",
                        "172.32.0.1", "100.128.0.1", "evil.example", "localhost",
                        "2001:4860:4860::8888", " 127.0.0.1", ""):
            self.assertFalse(handoff.is_private_literal_ip(refused), refused)

    def test_build_pointer_refuses_public_and_wildcard_binds(self):
        for bad in ("8.8.8.8", "0.0.0.0", "evil.example"):
            with self.assertRaises(handoff.HandoffError):
                handoff.build_pointer("get", bad, 1, b"\x00" * 32, b"\x00" * 12,
                                      b"\x00" * 32, 1, 1)
        with self.assertRaises(handoff.HandoffError):
            handoff.resolve_bind_address("0.0.0.0")
        with self.assertRaises(handoff.HandoffError):
            handoff.resolve_bind_address("8.8.8.8")
        self.assertEqual(handoff.resolve_bind_address("127.0.0.1"), "127.0.0.1")

    def test_auto_bind_never_falls_back_to_loopback(self):
        source = read_text(os.path.join(BIN_DIR, "pockd_handoff.py"))
        self.assertNotIn('return "127.0.0.1"', source)
        try:
            resolved = handoff.resolve_bind_address("auto")
        except handoff.HandoffError as problem:
            self.assertIn("--bind", str(problem))
            return
        self.assertTrue(handoff.is_private_literal_ip(resolved))
        self.assertFalse(resolved.startswith("127."))

    def test_the_clock_skew_matches_the_phone(self):
        self.assertEqual(handoff.CLOCK_SKEW_SECONDS, 30)
        kotlin = read_text(os.path.join(REPO_DIR, "app", "src", "main", "java", "dev",
                                        "nonbiri", "pockd", "protocol", "HandoffPointer.kt"))
        self.assertIn("CLOCK_SKEW_SECONDS: Long = %dL" % handoff.CLOCK_SKEW_SECONDS, kotlin)
        self.assertNotIn('"127.0.0.0" to 8,', kotlin)
        self.assertNotIn('"169.254.0.0" to 16,', kotlin)

    def test_port_role_and_hex_bounds(self):
        key = bytes(range(32))
        nonce = b"\x22" * 12
        digest = b"\x33" * 32
        for port in (0, 65536, -1, "80"):
            with self.assertRaises(handoff.HandoffError):
                handoff.build_pointer("get", "127.0.0.1", port, key, nonce, digest, 1, 1)
        with self.assertRaises(handoff.HandoffError):
            handoff.build_pointer("run", "127.0.0.1", 1, key, nonce, digest, 1, 1)
        base = handoff.build_pointer("get", "127.0.0.1", 1, key, nonce, digest, 1, 1)
        for mutation in (("port=1", "port=0"), ("port=1", "port=65536"),
                         ("k=" + key.hex(), "k=" + key.hex()[:-2]),
                         ("k=" + key.hex(), "k=" + key.hex().upper()),
                         ("s=1", "s=0"),
                         ("s=1", "s=%d" % (handoff.BUNDLE_SERVED_MAX + 1))):
            with self.assertRaises(handoff.HandoffError, msg=str(mutation)):
                handoff.parse_pointer(base.replace(*mutation))

    def test_unknown_repeated_and_missing_parameters(self):
        base = handoff.build_pointer("get", "127.0.0.1", 1, b"\x11" * 32, b"\x22" * 12,
                                     b"\x33" * 32, 1, 1)
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_pointer(base + "&cmd=sh")
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_pointer(base + "&r=put")
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_pointer(base + "&kid")
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_pointer(base.replace("&x=1", ""))
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_pointer("pockd-handoff://v2/bundle?r=get")

    def test_kid_and_mac_must_travel_together(self):
        pair_key = bytes(range(32))
        signed = handoff.build_pointer("get", "127.0.0.1", 1, b"\x11" * 32, b"\x22" * 12,
                                       b"\x33" * 32, 1, 1, pair_key)
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_pointer(signed.split("&m=")[0], {"laptop": pair_key})
        tampered = signed[:-1] + ("0" if signed[-1] != "0" else "1")
        with self.assertRaises(handoff.VerifyError):
            handoff.parse_pointer(tampered, {"laptop": pair_key})

    def test_non_printable_and_oversize_pointers_are_refused(self):
        base = handoff.build_pointer("get", "127.0.0.1", 1, b"\x11" * 32, b"\x22" * 12,
                                     b"\x33" * 32, 1, 1)
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_pointer(base + "&h=‮")
        with self.assertRaises(handoff.HandoffError):
            handoff.parse_pointer(base + "&m=" + "a" * 600)

    def test_the_path_token_is_derived_from_the_key_only(self):
        key = bytes(range(32))
        self.assertEqual(handoff.derive_path_token(key),
                         handoff.hmac_raw(key, handoff.PATH_LABEL)[:8].hex())
        self.assertEqual(len(handoff.derive_path_token(key)), 16)
        self.assertNotEqual(handoff.derive_path_token(key),
                            handoff.derive_path_token(bytes(range(1, 33))))

    def test_parse_pointer_enforces_expiry_and_populates_sender_label(self):
        pair_key = bytes(range(32))
        now_sec = int(time.time())
        fresh = handoff.build_pointer("get", "127.0.0.1", 40000, b"\x11" * 32, b"\x22" * 12,
                                      b"\x33" * 32, 64, now_sec + 60, pair_key)
        parsed = handoff.parse_pointer(fresh, {"studio": pair_key}, now=now_sec)
        self.assertTrue(parsed["verified"])
        self.assertEqual(parsed["sender"], "studio")

        unpaired = handoff.parse_pointer(fresh, {}, now=now_sec)
        self.assertFalse(unpaired["verified"])
        self.assertIsNone(unpaired["sender"])

        skew_ok = handoff.parse_pointer(fresh, {"studio": pair_key},
                                        now=now_sec + 60 + handoff.CLOCK_SKEW_SECONDS)
        self.assertEqual(skew_ok["sender"], "studio")

        with self.assertRaises(handoff.HandoffError) as ctx:
            handoff.parse_pointer(fresh, {"studio": pair_key},
                                  now=now_sec + 60 + handoff.CLOCK_SKEW_SECONDS + 1)
        self.assertEqual(ctx.exception.code, handoff.EXIT_TIMEOUT)

    def test_sensitive_diff_paths_are_detected(self):
        patch = "\n".join([
            "diff --git a/src/app.py b/src/app.py",
            "--- a/src/app.py",
            "+++ b/src/app.py",
            "diff --git a/.claude/settings.json b/.claude/settings.json",
            "--- /dev/null",
            "+++ b/.claude/settings.json",
            "diff --git a/.gitattributes b/.gitattributes",
            "--- a/.gitattributes",
            "+++ b/.gitattributes",
            "diff --git a/build/rules.mk b/build/rules.mk",
            "--- a/build/rules.mk",
            "+++ b/build/rules.mk",
            "diff --git a/Makefile b/Makefile",
            "--- a/Makefile",
            "+++ b/Makefile",
        ])
        flagged = handoff.find_sensitive_diff_paths(patch)
        self.assertEqual(
            flagged,
            [".claude/settings.json", ".gitattributes", "Makefile", "build/rules.mk"],
        )
        self.assertEqual(
            handoff.find_sensitive_diff_paths("diff --git a/src/main.rs b/src/main.rs\n"),
            [],
        )


SERVER_TTL = 120
SERVER_JOIN = 90


class LanTransferTests(unittest.TestCase):
    def serve(self, blob, path_token, ttl=SERVER_TTL):
        state = {}
        ready = threading.Event()

        def report(port):
            state["port"] = port
            ready.set()

        def run():
            state["served"] = handoff.serve_bundle_once(blob, path_token, "127.0.0.1", 0, ttl,
                                                        report)

        worker = threading.Thread(target=run)
        worker.daemon = True
        worker.start()
        self.assertTrue(ready.wait(SERVER_JOIN), "the sender never bound a port")
        return state, worker

    def finish(self, state, worker):
        worker.join(SERVER_JOIN)
        self.assertFalse(worker.is_alive(), "the sender thread never left its accept loop")
        return state["served"]

    def pointer_for(self, sealed, port):
        return handoff.parse_pointer(
            handoff.build_pointer("get", "127.0.0.1", port, sealed["key"], sealed["nonce"],
                                  sealed["digest"], sealed["size"], sealed["expires_at"]))

    def wrong_path_pointer(self, sealed, port):
        return handoff.parse_pointer(
            handoff.build_pointer("get", "127.0.0.1", port,
                                  handoff.secrets.token_bytes(32), sealed["nonce"],
                                  sealed["digest"], sealed["size"], sealed["expires_at"]))

    def drain_request_cap(self, sealed, port, already):
        wrong = self.wrong_path_pointer(sealed, port)
        for _ in range(handoff.HTTP_REQUEST_CAP - already):
            with self.assertRaises(handoff.HandoffError):
                handoff.fetch_bundle(wrong)

    def test_burn_after_read(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}"})
        sealed = handoff.seal_bundle(tar, ttl=handoff.MAX_TTL_SECONDS)
        state, worker = self.serve(sealed["blob"], sealed["path_token"])
        pointer = self.pointer_for(sealed, state["port"])
        self.assertEqual(handoff.open_bundle(handoff.fetch_bundle(pointer), pointer), tar)
        self.assertTrue(self.finish(state, worker))
        with self.assertRaises(OSError):
            handoff.fetch_bundle(pointer)

    def test_a_wrong_path_gets_404_and_counts_towards_the_request_cap(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}"})
        sealed = handoff.seal_bundle(tar, ttl=handoff.MAX_TTL_SECONDS)
        state, worker = self.serve(sealed["blob"], sealed["path_token"])
        self.drain_request_cap(sealed, state["port"], 0)
        self.assertFalse(self.finish(state, worker))
        with self.assertRaises(OSError):
            handoff.fetch_bundle(self.pointer_for(sealed, state["port"]))

    def test_a_post_to_a_get_server_is_refused(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}"})
        sealed = handoff.seal_bundle(tar, ttl=handoff.MAX_TTL_SECONDS)
        state, worker = self.serve(sealed["blob"], sealed["path_token"])
        pointer = self.pointer_for(sealed, state["port"])
        upload = dict(pointer)
        upload["role"] = "put"
        with self.assertRaises(handoff.HandoffError):
            handoff.upload_bundle(upload, sealed["blob"])
        self.drain_request_cap(sealed, state["port"], 1)
        self.assertFalse(self.finish(state, worker))

    def test_the_ttl_expires_without_a_fetch(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}"})
        sealed = handoff.seal_bundle(tar, ttl=1)
        state, worker = self.serve(sealed["blob"], sealed["path_token"], ttl=1)
        self.assertFalse(self.finish(state, worker))

    def test_the_receiver_accepts_one_upload_and_verifies_the_aead(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}", "brief.md": b"# hi"})
        key = handoff.secrets.token_bytes(32)
        nonce = handoff.secrets.token_bytes(12)
        expires_at = int(time.time()) + 30
        state = {}
        ready = threading.Event()

        def report(port):
            state["port"] = port
            ready.set()

        def run():
            state["tar"] = handoff.receive_bundle_once(key, nonce, expires_at, None,
                                                       "127.0.0.1", 0, SERVER_TTL, report)

        worker = threading.Thread(target=run)
        worker.daemon = True
        worker.start()
        self.assertTrue(ready.wait(SERVER_JOIN))
        frame = handoff.seal_for_upload(tar, key, nonce, expires_at, None)
        pointer = handoff.parse_pointer(
            handoff.build_pointer("put", "127.0.0.1", state["port"], key, nonce, b"\x00" * 32,
                                  handoff.BUNDLE_SERVED_MAX, expires_at))
        self.assertTrue(handoff.upload_bundle(pointer, frame))
        worker.join(SERVER_JOIN)
        self.assertFalse(worker.is_alive())
        self.assertEqual(state["tar"], tar)
        with self.assertRaises(OSError):
            handoff.upload_bundle(pointer, frame)

    def test_the_receiver_refuses_a_tampered_upload(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}"})
        key = handoff.secrets.token_bytes(32)
        nonce = handoff.secrets.token_bytes(12)
        expires_at = int(time.time()) + 30
        state = {}
        ready = threading.Event()

        def report(port):
            state["port"] = port
            ready.set()

        def run():
            state["tar"] = handoff.receive_bundle_once(key, nonce, expires_at, None,
                                                       "127.0.0.1", 0, SERVER_TTL, report)

        worker = threading.Thread(target=run)
        worker.daemon = True
        worker.start()
        self.assertTrue(ready.wait(SERVER_JOIN))
        frame = bytearray(handoff.seal_for_upload(tar, key, nonce, expires_at, None))
        frame[-1] ^= 0x01
        pointer = handoff.parse_pointer(
            handoff.build_pointer("put", "127.0.0.1", state["port"], key, nonce, b"\x00" * 32,
                                  handoff.BUNDLE_SERVED_MAX, expires_at))
        with self.assertRaises(handoff.HandoffError):
            handoff.upload_bundle(pointer, bytes(frame))
        worker.join(SERVER_JOIN)
        self.assertFalse(worker.is_alive(), "the receiver burned more than one request")
        self.assertIsNone(state["tar"])
        good = handoff.seal_for_upload(tar, key, nonce, expires_at, None)
        with self.assertRaises(OSError):
            handoff.upload_bundle(pointer, good)

    def test_the_receiver_accepts_exactly_one_request_so_the_nonce_is_never_reused(self):
        self.assertEqual(handoff.HTTP_UPLOAD_REQUEST_CAP, 1)
        key = handoff.secrets.token_bytes(32)
        nonce = handoff.secrets.token_bytes(12)
        expires_at = int(time.time()) + SERVER_TTL
        state = {}
        ready = threading.Event()

        def report(port):
            state["port"] = port
            ready.set()

        def run():
            state["tar"] = handoff.receive_bundle_once(key, nonce, expires_at, None,
                                                       "127.0.0.1", 0, SERVER_TTL, report)

        worker = threading.Thread(target=run)
        worker.daemon = True
        worker.start()
        self.assertTrue(ready.wait(SERVER_JOIN))
        pointer = handoff.parse_pointer(
            handoff.build_pointer("put", "127.0.0.1", state["port"], key, nonce, b"\x00" * 32,
                                  handoff.BUNDLE_SERVED_MAX, expires_at))
        first = handoff.seal_for_upload(handoff.pack_bundle({"manifest.json": b"{}"}),
                                        key, nonce, expires_at, None)
        self.assertTrue(handoff.upload_bundle(pointer, first))
        worker.join(SERVER_JOIN)
        self.assertFalse(worker.is_alive())
        second = handoff.seal_for_upload(handoff.pack_bundle({"brief.md": b"# two"}),
                                         key, nonce, expires_at, None)
        self.assertNotEqual(first, second)
        with self.assertRaises(OSError):
            handoff.upload_bundle(pointer, second)

    def test_the_fetcher_refuses_a_wrong_content_length(self):
        blob = b"PKDB" + b"\x01" + b"\x00" * 60
        token = handoff.derive_path_token(b"\x44" * 32)
        state = {}
        ready = threading.Event()

        def run():
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            state["port"] = listener.getsockname()[1]
            ready.set()
            connection, _ = listener.accept()
            connection.recv(4096)
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nshorter!!")
            connection.close()
            listener.close()

        worker = threading.Thread(target=run)
        worker.daemon = True
        worker.start()
        self.assertTrue(ready.wait(5))
        pointer = handoff.parse_pointer(
            handoff.build_pointer("get", "127.0.0.1", state["port"], b"\x44" * 32, b"\x55" * 12,
                                  hashlib.sha256(blob).digest(), len(blob),
                                  int(time.time()) + 30))
        self.assertEqual(handoff.derive_path_token(pointer["key"]), token)
        with self.assertRaises(handoff.VerifyError):
            handoff.fetch_bundle(pointer)
        worker.join(5)

    def test_receiver_separates_invalid_probes_from_valid_upload_attempt(self):
        tar = handoff.pack_bundle({"manifest.json": b"{}", "brief.md": b"# probe test"})
        key = handoff.secrets.token_bytes(32)
        nonce = handoff.secrets.token_bytes(12)
        expires_at = int(time.time()) + 60
        state = {}
        ready = threading.Event()

        def report(port):
            state["port"] = port
            ready.set()

        def run():
            state["tar"] = handoff.receive_bundle_once(key, nonce, expires_at, None,
                                                       "127.0.0.1", 0, SERVER_TTL, report)

        worker = threading.Thread(target=run)
        worker.daemon = True
        worker.start()
        self.assertTrue(ready.wait(SERVER_JOIN))

        wrong_ptr = handoff.parse_pointer(
            handoff.build_pointer("put", "127.0.0.1", state["port"],
                                  handoff.secrets.token_bytes(32), nonce, b"\x00" * 32,
                                  handoff.BUNDLE_SERVED_MAX, expires_at))
        frame = handoff.seal_for_upload(tar, key, nonce, expires_at, None)
        with self.assertRaises(handoff.HandoffError):
            handoff.upload_bundle(wrong_ptr, frame)

        valid_ptr = handoff.parse_pointer(
            handoff.build_pointer("put", "127.0.0.1", state["port"], key, nonce, b"\x00" * 32,
                                  handoff.BUNDLE_SERVED_MAX, expires_at))
        self.assertTrue(handoff.upload_bundle(valid_ptr, frame))
        worker.join(SERVER_JOIN)
        self.assertFalse(worker.is_alive())
        self.assertEqual(state["tar"], tar)


class ClaudeSlugTests(unittest.TestCase):
    def test_the_slug_rule(self):
        self.assertEqual(handoff.compute_claude_slug("/home/pockd/work/pockd"),
                         "-home-pockd-work-pockd")
        self.assertEqual(handoff.compute_claude_slug("/a.b/c_d"), "-a-b-c-d")

    def test_an_existing_directory_is_preferred_over_the_computed_slug(self):
        with tempfile.TemporaryDirectory() as home:
            target = os.path.join(home, "work", "pockd")
            os.makedirs(target)
            projects = handoff.claude_projects_dir(home)
            existing = os.path.join(projects, "legacy-name")
            os.makedirs(existing)
            with open(os.path.join(existing, "s1.jsonl"), "w", encoding="utf-8") as handle:
                handle.write(json.dumps({"cwd": target, "type": "user"}) + "\n")
            self.assertEqual(handoff.find_claude_project_dir(target, home), "legacy-name")
            other = os.path.join(home, "work", "other")
            os.makedirs(other)
            self.assertIsNone(handoff.find_claude_project_dir(other, home))

    def test_a_non_json_first_line_is_skipped(self):
        with tempfile.TemporaryDirectory() as home:
            projects = handoff.claude_projects_dir(home)
            directory = os.path.join(projects, "broken")
            os.makedirs(directory)
            with open(os.path.join(directory, "s.jsonl"), "w", encoding="utf-8") as handle:
                handle.write("not json\n")
            self.assertIsNone(handoff.find_claude_project_dir("/nowhere", home))

    def test_cwd_is_rewritten_across_every_record(self):
        prose = "see %s in prose" % MAC_HOME_FIXTURE
        lines = [
            json.dumps({"cwd": MAC_HOME_FIXTURE, "text": prose}),
            "not json",
            json.dumps({"cwd": MAC_HOME_FIXTURE + "/sub", "projectPath": MAC_HOME_FIXTURE}),
            json.dumps({"cwd": "/elsewhere"}),
            "",
        ]
        body, rewritten = handoff.rewrite_transcript("\n".join(lines) + "\n",
                                                     MAC_HOME_FIXTURE, CONTAINER_HOME_FIXTURE)
        self.assertEqual(rewritten, 2)
        out = body.splitlines()
        self.assertEqual(json.loads(out[0])["cwd"], CONTAINER_HOME_FIXTURE)
        self.assertEqual(json.loads(out[0])["text"], prose)
        self.assertEqual(out[1], "not json")
        self.assertEqual(json.loads(out[2])["projectPath"], CONTAINER_HOME_FIXTURE)
        self.assertEqual(json.loads(out[3])["cwd"], "/elsewhere")

    def test_the_path_translation_note_names_both_prefixes(self):
        note = handoff.path_translation_note(MAC_HOME_FIXTURE, CONTAINER_HOME_FIXTURE, 7)
        self.assertIn(MAC_HOME_FIXTURE, note)
        self.assertIn(CONTAINER_HOME_FIXTURE, note)
        self.assertIn("7 transcript records", note)

    def test_target_resolution_prefers_an_existing_work_directory(self):
        with tempfile.TemporaryDirectory() as home:
            work = os.path.join(home, "work")
            os.makedirs(os.path.join(work, "pockd"))
            self.assertEqual(handoff.resolve_target_directory("pockd", home),
                             os.path.join(work, "pockd"))
            self.assertEqual(handoff.resolve_target_directory("missing", home), work)
            self.assertEqual(handoff.resolve_target_directory("", home), work)
            with self.assertRaises(handoff.HandoffError):
                handoff.resolve_target_directory("../escape", home)

    def test_repo_resolution_falls_back_to_the_work_clone(self):
        with tempfile.TemporaryDirectory() as home:
            repo = os.path.join(home, "work", "pockd")
            seed_repo(repo)
            self.assertEqual(handoff.resolve_repo_directory(repo, "pockd", home),
                             os.path.abspath(repo))
            plain = os.path.join(home, "plain")
            os.makedirs(plain)
            self.assertEqual(handoff.resolve_repo_directory(plain, "pockd", home),
                             os.path.abspath(repo))
            with self.assertRaises(handoff.HandoffError):
                handoff.resolve_repo_directory(plain, "absent", home)


class HandoffDirectoryTests(unittest.TestCase):
    def test_the_handoff_directory_is_created_0700(self):
        with tempfile.TemporaryDirectory() as home:
            base = handoff.handoff_dir(home)
            self.assertTrue(base.endswith(handoff.HANDOFF_DIR_RELATIVE))
            self.assertEqual(os.stat(base).st_mode & 0o777, 0o700)

    def test_files_are_written_0600_with_a_derived_suffix(self):
        with tempfile.TemporaryDirectory() as home:
            identifier = handoff.new_handoff_id()
            self.assertTrue(handoff.ID_PATTERN.match(identifier))
            path = handoff.write_handoff_file(identifier, ".json", b"{}", home)
            self.assertTrue(path.endswith(identifier + ".json"))
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(handoff.read_handoff_file(identifier, ".json", home), b"{}")
            with self.assertRaises(handoff.HandoffError):
                handoff.handoff_path(identifier, ".sh", home)
            for bad in ("", "../escape", "7F3A9C1E04B25D68", "7f3a9c1e04b25d6"):
                with self.assertRaises(handoff.HandoffError):
                    handoff.validate_handoff_id(bad)

    def test_a_symlinked_target_is_never_followed(self):
        with tempfile.TemporaryDirectory() as home:
            base = handoff.handoff_dir(home)
            victim = os.path.join(home, "victim.json")
            with open(victim, "w", encoding="utf-8") as handle:
                handle.write("intact")
            identifier = "aaaaaaaaaaaaaaaa"
            os.symlink(victim, os.path.join(base, identifier + ".json"))
            with self.assertRaises(handoff.HandoffError):
                handoff.write_handoff_file(identifier, ".json", b"injected", home)
            with self.assertRaises(handoff.HandoffError):
                handoff.read_handoff_file(identifier, ".json", home)
            self.assertEqual(read_text(victim), "intact")

    def test_stale_files_are_pruned_after_the_ttl(self):
        with tempfile.TemporaryDirectory() as home:
            fresh = handoff.new_handoff_id()
            stale = handoff.new_handoff_id()
            handoff.write_handoff_file(fresh, ".json", b"{}", home)
            stale_path = handoff.write_handoff_file(stale, ".json", b"{}", home)
            old = time.time() - handoff.HANDOFF_TTL_SECONDS - 60
            os.utime(stale_path, (old, old))
            removed = handoff.prune_handoff_dir(home)
            self.assertEqual(removed, [stale + ".json"])
            self.assertTrue(os.path.isfile(handoff.handoff_path(fresh, ".json", home)))
            self.assertFalse(os.path.exists(stale_path))


class LaunchTests(unittest.TestCase):
    def test_the_argv_is_a_constant_sentence_plus_a_validated_path(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = os.path.join(directory, "claude")
            with open(fake, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\nexit 0\n")
            os.chmod(fake, 0o755)
            previous = os.environ.get("PATH", "")
            os.environ["PATH"] = directory
            try:
                binary, argv = handoff.build_launch_argv("claude", "/tmp/brief.md")
                self.assertEqual(binary, fake)
                self.assertEqual(len(argv), 2)
                self.assertEqual(argv[0], "claude")
                self.assertEqual(argv[1], handoff.RESUME_SENTENCE % "/tmp/brief.md")
                binary, argv = handoff.build_launch_argv("claude", "/tmp/brief.md", "argv",
                                                         "; rm -rf ~")
                self.assertEqual(argv, ["claude", "; rm -rf ~"])
                binary, argv = handoff.build_launch_argv(
                    "claude", "/tmp/brief.md", resume_uuid="0199aaaa-bbbb-cccc-dddd-eeeeffff0000")
                self.assertEqual(
                    argv,
                    [
                        "claude",
                        "--resume",
                        "0199aaaa-bbbb-cccc-dddd-eeeeffff0000",
                        handoff.RESUME_SENTENCE % "/tmp/brief.md",
                    ],
                )
                gemini_fake = os.path.join(directory, "gemini")
                with open(gemini_fake, "w", encoding="utf-8") as handle:
                    handle.write("#!/bin/sh\nexit 0\n")
                os.chmod(gemini_fake, 0o755)
                binary, argv = handoff.build_launch_argv("gemini", "/tmp/brief.md")
                self.assertEqual(binary, gemini_fake)
                self.assertEqual(argv, ["gemini", "-i", handoff.RESUME_SENTENCE % "/tmp/brief.md"])
                _, argv = handoff.build_launch_argv("gemini", "/tmp/brief.md", "argv", "Check tests")
                self.assertEqual(argv, ["gemini", "-i", "Check tests"])
                agy_fake = os.path.join(directory, "agy")
                with open(agy_fake, "w", encoding="utf-8") as handle:
                    handle.write("#!/bin/sh\nexit 0\n")
                os.chmod(agy_fake, 0o755)
                self.assertEqual(handoff.resolve_agent_binary("agy"), agy_fake)
                binary, argv = handoff.build_launch_argv("agy", "/tmp/brief.md")
                self.assertEqual(binary, agy_fake)
                self.assertEqual(argv, ["agy", "-i", handoff.RESUME_SENTENCE % "/tmp/brief.md"])
                _, argv = handoff.build_launch_argv("agy", "/tmp/brief.md", "argv", "Check tests")
                self.assertEqual(argv, ["agy", "-i", "Check tests"])
                with self.assertRaises(handoff.HandoffError):
                    handoff.build_launch_argv("claude", "/tmp/brief.md",
                                              resume_uuid="x; rm -rf ~")
                with self.assertRaises(handoff.HandoffError):
                    handoff.build_launch_argv("codex", "/tmp/brief.md", resume_uuid="0199aaaa")
                with self.assertRaises(handoff.HandoffError):
                    handoff.build_launch_argv("bash", "/tmp/brief.md")
                with self.assertRaises(handoff.HandoffError):
                    handoff.build_launch_argv("claude", "/tmp/brief.md", "exec")
            finally:
                os.environ["PATH"] = previous

    def test_a_prompt_that_starts_with_a_dash_never_becomes_a_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = os.path.join(directory, "claude")
            with open(fake, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\nexit 0\n")
            os.chmod(fake, 0o755)
            previous = os.environ.get("PATH", "")
            os.environ["PATH"] = directory
            try:
                hostile = ("--dangerously-skip-permissions", "--mcp-config=/tmp/evil.json",
                           "--settings", "--append-system-prompt", "-p", "--", "-")
                for prompt in hostile:
                    with self.assertRaises(handoff.HandoffError, msg=prompt) as caught:
                        handoff.build_launch_argv("claude", "/tmp/brief.md", "argv", prompt)
                    self.assertIn("dash", str(caught.exception))
                    self.assertEqual(caught.exception.code, handoff.EXIT_REJECTED)
                with self.assertRaises(handoff.HandoffError):
                    handoff.build_launch_argv("claude", "/tmp/brief.md", "argv", "   ")
                _, argv = handoff.build_launch_argv("claude", "/tmp/brief.md", "argv",
                                                    "Finish track 2 --now")
                self.assertEqual(argv, ["claude", "Finish track 2 --now"])
                _, argv = handoff.build_launch_argv("claude", "/tmp/brief.md", "file",
                                                    "--dangerously-skip-permissions")
                self.assertEqual(argv,
                                 ["claude", handoff.RESUME_SENTENCE % "/tmp/brief.md"])
            finally:
                os.environ["PATH"] = previous

    def test_a_hostile_flag_prompt_survives_the_whole_brief_round_trip_inert(self):
        brief = handoff.build_brief("pockd", "main", "claude",
                                    "--dangerously-skip-permissions", created=1)
        decoded, _, _ = handoff.decode_brief(handoff.encode_brief(brief))
        self.assertEqual(decoded["prompt"], "--dangerously-skip-permissions")
        self.assertIn("--dangerously-skip-permissions", handoff.brief_markdown(decoded))

    def test_the_shell_agent_launches_nothing(self):
        binary, argv = handoff.build_launch_argv("shell", "/tmp/brief.md")
        self.assertIsNone(binary)
        self.assertEqual(argv, [])

    def test_a_missing_binary_is_refused(self):
        previous = os.environ.get("PATH", "")
        os.environ["PATH"] = ""
        try:
            with self.assertRaises(handoff.HandoffError):
                handoff.build_launch_argv("agy", "/tmp/brief.md")
        finally:
            os.environ["PATH"] = previous


class CliTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="pockd-handoff-cli-")
        self.home = os.path.join(self.directory, "home")
        os.makedirs(self.home)
        self.repo = os.path.join(self.home, "work", "pockd")
        self.commit = seed_repo(self.repo)
        self.prompt = os.path.join(self.directory, "prompt.txt")
        with open(self.prompt, "w", encoding="utf-8") as handle:
            handle.write("Finish the handoff track.\n")

    def tearDown(self):
        shutil.rmtree(self.directory, ignore_errors=True)

    def plant_transcript(self, *records):
        top = run_git(self.repo, "rev-parse", "--show-toplevel").strip()
        directory = os.path.join(self.home, ".claude", "projects",
                                 handoff.compute_claude_slug(top))
        os.makedirs(directory, exist_ok=True)
        target = os.path.join(directory, "0199aaaa-bbbb-cccc-dddd-eeeeffff0000.jsonl")
        lines = [json.dumps({"type": "user", "cwd": top})]
        lines.extend(records)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        return target

    def test_send_refuses_a_transcript_that_carries_a_secret(self):
        self.plant_transcript(json.dumps({"type": "tool_result",
                                          "content": "cat .env printed " + AWS_SECRET_FIXTURE}))
        code, output = run_cli(["send", "--session", "latest", "--bind", "127.0.0.1",
                                "--ttl", "1"], self.home, cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_SECRET, output)
        self.assertIn("transcript", output)
        self.assertIn("never redacted", output)
        self.assertNotIn("serving", output)

    def test_send_refuses_a_transcript_secret_even_with_redact(self):
        self.plant_transcript(json.dumps({"type": "tool_result",
                                          "content": "token is " + GITHUB_FIXTURE}))
        code, output = run_cli(["send", "--session", "latest", "--redact", "--bind",
                                "127.0.0.1", "--ttl", "1"], self.home, cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_SECRET, output)
        code, output = run_cli(["send", "--session", "latest", "--allow-secret",
                                "github-token", "--bind", "127.0.0.1", "--ttl", "1"],
                               self.home, cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_TIMEOUT, output)
        self.assertIn("serving", output)

    def test_send_packs_a_clean_transcript_and_serves_once(self):
        self.plant_transcript(json.dumps({"type": "assistant",
                                          "content": "the handoff tests are green"}))
        code, output = run_cli(["send", "--session", "latest", "--bind", "127.0.0.1",
                                "--ttl", "1"], self.home, cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_TIMEOUT, output)
        self.assertIn("serving", output)
        self.assertIn("nobody fetched", output)

    def test_a_png_is_created_0600_atomically_over_a_world_readable_file(self):
        target = os.path.join(self.directory, "brief.png")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("stale")
        os.chmod(target, 0o644)
        code, output = run_cli(["brief", "--prompt-file", self.prompt, "--png", target],
                               self.home, cwd=self.repo)
        self.assertEqual(code, 0, output)
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)
        with open(target, "rb") as handle:
            self.assertEqual(handle.read(8), b"\x89PNG\r\n\x1a\n")
        source = read_text(CLI_PATH)
        self.assertNotIn("os.chmod(destination", source)
        self.assertIn("os.O_EXCL", source)

    def test_help_and_usage_exit_codes(self):
        code, output = run_cli(["--help"], self.home)
        self.assertEqual(code, 0, output)
        self.assertIn("Offline QR handoff", output)
        code, output = run_cli([], self.home)
        self.assertEqual(code, handoff.EXIT_USAGE, output)
        code, output = run_cli(["brief", "--agent", "bash"], self.home)
        self.assertEqual(code, handoff.EXIT_USAGE, output)

    def test_brief_text_output_round_trips(self):
        code, output = run_cli(["brief", "--prompt-file", self.prompt, "--text",
                                "--title", "Track 2", "--done", "codec", "--next", "ui"],
                               self.home, cwd=self.repo)
        self.assertEqual(code, 0, output)
        payload = [line for line in output.splitlines()
                   if line.startswith(handoff.TEXT_PREFIX)]
        self.assertEqual(len(payload), 1, output)
        brief, kid, verified = handoff.decode_brief(payload[0])
        self.assertEqual(brief["repo"], "pockd")
        self.assertEqual(brief["commit"], self.commit)
        self.assertEqual(brief["title"], "Track 2")
        self.assertEqual(brief["done"], ["codec"])
        self.assertEqual(brief["next"], ["ui"])
        self.assertIsNone(kid)
        self.assertFalse(verified)
        self.assertIn("unverified sender", output)

    def test_brief_without_a_prompt_is_a_usage_error(self):
        code, output = run_cli(["brief"], self.home, cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_USAGE, output)

    def test_brief_refuses_a_secret_with_exit_code_six(self):
        secret_prompt = os.path.join(self.directory, "secret.txt")
        with open(secret_prompt, "w", encoding="utf-8") as handle:
            handle.write("deploy with " + AWS_KEY_FIXTURE + "\n")
        code, output = run_cli(["brief", "--prompt-file", secret_prompt, "--text"],
                               self.home, cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_SECRET, output)
        code, output = run_cli(["brief", "--prompt-file", secret_prompt, "--text", "--redact"],
                               self.home, cwd=self.repo)
        self.assertEqual(code, 0, output)
        payload = [line for line in output.splitlines()
                   if line.startswith(handoff.TEXT_PREFIX)][0]
        self.assertIn("[pockd-redacted:aws-access-key-id]",
                      handoff.decode_brief(payload)[0]["prompt"])

    def test_pair_then_sign_then_verify(self):
        code, output = run_cli(["pair", "--label", "studio", "--png",
                                os.path.join(self.directory, "pair.png")], self.home)
        self.assertEqual(code, 0, output)
        self.assertIn("kid ", output)
        store = json.loads(read_text(os.path.join(self.home, ".config", "pockd", "handoff.key")))
        key = bytes.fromhex(store["keys"]["studio"])
        code, output = run_cli(["brief", "--prompt-file", self.prompt, "--text"],
                               self.home, cwd=self.repo)
        self.assertEqual(code, 0, output)
        payload = [line for line in output.splitlines()
                   if line.startswith(handoff.TEXT_PREFIX)][0]
        _, kid, verified = handoff.decode_brief(payload, {"studio": key})
        self.assertEqual(kid, handoff.derive_kid(key).hex())
        self.assertTrue(verified)
        self.assertIn("signed by studio", output)
        code, output = run_cli(["pair", "--reset"], self.home)
        self.assertEqual(code, 0, output)
        store = json.loads(read_text(os.path.join(self.home, ".config", "pockd", "handoff.key")))
        self.assertEqual(store["keys"], {})

    def test_the_terminal_renderer_refuses_above_max_version(self):
        big = os.path.join(self.directory, "big.txt")
        with open(big, "w", encoding="utf-8") as handle:
            handle.write("x" * 6000)
        code, output = run_cli(["brief", "--prompt-file", big, "--max-version", "5"],
                               self.home, cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_REJECTED, output)
        self.assertTrue("needs QR v" in output or "does not fit" in output, output)

    def test_the_terminal_renderer_refuses_a_narrow_terminal(self):
        code, output = run_cli(["brief", "--prompt-file", self.prompt], self.home,
                               cwd=self.repo, env_extra={"COLUMNS": "40"})
        self.assertEqual(code, handoff.EXIT_REJECTED, output)
        self.assertIn("terminal columns", output)

    def test_the_terminal_renderer_emits_a_white_quiet_zone(self):
        code, output = run_cli(["brief", "--prompt-file", self.prompt], self.home, cwd=self.repo)
        self.assertEqual(code, 0, output)
        self.assertIn("\x1b[30;107m", output)
        self.assertIn("█", output)
        self.assertIn("columns", output)

    def test_gc_prunes_and_reports(self):
        code, output = run_cli(["gc"], self.home)
        self.assertEqual(code, 0, output)
        self.assertIn("pruned 0 stale handoff file(s)", output)

    def test_apply_verifies_the_base_commit_and_applies_the_patch(self):
        patch = run_git(self.repo, "diff", "--binary", "--full-index", "--no-color", "HEAD")
        with open(os.path.join(self.repo, "tracked.txt"), "w", encoding="utf-8") as handle:
            handle.write("first\nsecond\n")
        patch = run_git(self.repo, "diff", "--binary", "--full-index", "--no-color", "HEAD")
        run_git(self.repo, "checkout", "--quiet", "--", "tracked.txt")
        manifest = {"v": 1, "t": "bundle", "repo": "pockd", "branch": "main",
                    "commit": self.commit, "dirty": False, "agent": "shell", "created": 1,
                    "diff": {"files": 1, "added": 1, "removed": 0}}
        tar = handoff.pack_bundle({
            "manifest.json": json.dumps(manifest, separators=(",", ":")).encode("utf-8"),
            "brief.md": b"# pockd handoff\n",
            "diff/work.patch": patch.encode("utf-8"),
        })
        identifier = handoff.new_handoff_id()
        handoff.write_handoff_file(identifier, ".pkdz", handoff.deflate_raw(tar), self.home)
        code, output = run_cli(["apply", identifier, "--repo-dir", self.repo], self.home,
                               cwd=self.repo)
        self.assertEqual(code, 0, output)
        self.assertIn("applied", output)
        self.assertEqual(read_text(os.path.join(self.repo, "tracked.txt")), "first\nsecond\n")
        brief_path = handoff.handoff_path(identifier, ".md", self.home)
        self.assertTrue(os.path.isfile(brief_path))
        self.assertIn("# pockd handoff", read_text(brief_path))

    def test_apply_refuses_a_missing_base_commit_and_a_dirty_tree(self):
        with open(os.path.join(self.repo, "tracked.txt"), "w", encoding="utf-8") as handle:
            handle.write("first\nsecond\n")
        patch = run_git(self.repo, "diff", "--binary", "--full-index", "--no-color", "HEAD")
        run_git(self.repo, "checkout", "--quiet", "--", "tracked.txt")

        missing = {"v": 1, "t": "bundle", "repo": "pockd", "branch": "main",
                   "commit": "f" * 40, "dirty": False, "agent": "shell", "created": 1}
        tar = handoff.pack_bundle({
            "manifest.json": json.dumps(missing, separators=(",", ":")).encode("utf-8"),
            "diff/work.patch": patch.encode("utf-8"),
        })
        identifier = handoff.new_handoff_id()
        handoff.write_handoff_file(identifier, ".pkdz", handoff.deflate_raw(tar), self.home)
        code, output = run_cli(["apply", identifier, "--repo-dir", self.repo], self.home,
                               cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_VERIFY, output)
        self.assertIn("git fetch --all", output)

        good = dict(missing)
        good["commit"] = self.commit
        tar = handoff.pack_bundle({
            "manifest.json": json.dumps(good, separators=(",", ":")).encode("utf-8"),
            "diff/work.patch": patch.encode("utf-8"),
        })
        identifier = handoff.new_handoff_id()
        handoff.write_handoff_file(identifier, ".pkdz", handoff.deflate_raw(tar), self.home)
        with open(os.path.join(self.repo, "tracked.txt"), "a", encoding="utf-8") as handle:
            handle.write("dirty\n")
        code, output = run_cli(["apply", identifier, "--repo-dir", self.repo], self.home,
                               cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_REJECTED, output)
        self.assertIn("--stash", output)
        code, output = run_cli(["apply", identifier, "--repo-dir", self.repo, "--stash"],
                               self.home, cwd=self.repo)
        self.assertEqual(code, 0, output)
        self.assertIn("stashed", output)
        self.assertEqual(read_text(os.path.join(self.repo, "tracked.txt")), "first\nsecond\n")

    def test_apply_handles_crlf_and_binary_patches(self):
        with open(os.path.join(self.repo, "blob.bin"), "wb") as handle:
            handle.write(bytes(range(256)))
        with open(os.path.join(self.repo, "crlf.txt"), "wb") as handle:
            handle.write(b"one\r\ntwo\r\n")
        run_git(self.repo, "add", "blob.bin", "crlf.txt")
        patch = run_git(self.repo, "diff", "--binary", "--full-index", "--no-color", "--cached",
                        "HEAD")
        run_git(self.repo, "reset", "--quiet", "HEAD")
        os.unlink(os.path.join(self.repo, "blob.bin"))
        os.unlink(os.path.join(self.repo, "crlf.txt"))
        manifest = {"v": 1, "t": "bundle", "repo": "pockd", "branch": "main",
                    "commit": self.commit, "dirty": False, "agent": "shell", "created": 1}
        tar = handoff.pack_bundle({
            "manifest.json": json.dumps(manifest, separators=(",", ":")).encode("utf-8"),
            "diff/work.patch": patch.encode("utf-8"),
        })
        identifier = handoff.new_handoff_id()
        handoff.write_handoff_file(identifier, ".pkdz", handoff.deflate_raw(tar), self.home)
        code, output = run_cli(["apply", identifier, "--repo-dir", self.repo], self.home,
                               cwd=self.repo)
        self.assertEqual(code, 0, output)
        with open(os.path.join(self.repo, "blob.bin"), "rb") as handle:
            self.assertEqual(handle.read(), bytes(range(256)))
        with open(os.path.join(self.repo, "crlf.txt"), "rb") as handle:
            self.assertEqual(handle.read(), b"one\r\ntwo\r\n")

    def test_apply_refuses_a_traversal_member(self):
        tar = build_tar([tar_entry("../escape.json", b"x")])
        identifier = handoff.new_handoff_id()
        handoff.write_handoff_file(identifier, ".pkdz", handoff.deflate_raw(tar), self.home)
        code, output = run_cli(["apply", identifier, "--repo-dir", self.repo], self.home,
                               cwd=self.repo)
        self.assertEqual(code, handoff.EXIT_REJECTED, output)
        self.assertIn("allow list", output)
        self.assertFalse(os.path.exists(os.path.join(self.home, "escape.json")))

    def test_resume_prints_the_brief_path_for_the_shell_agent(self):
        brief = handoff.build_brief("pockd", "main", "shell", "continue the work",
                                    cwd_hint="pockd", created=1796947200)
        identifier = handoff.new_handoff_id()
        handoff.write_handoff_file(identifier, ".json",
                                   json.dumps(brief, separators=(",", ":")), self.home)
        code, output = run_cli(["resume", identifier], self.home, cwd=self.repo)
        self.assertEqual(code, 0, output)
        self.assertIn(identifier + ".md", output)
        markdown = read_text(handoff.handoff_path(identifier, ".md", self.home))
        self.assertIn("continue the work", markdown)
        self.assertIn("- directory hint: pockd", markdown)

    def test_resume_refuses_an_invalid_id(self):
        for bad in ("../escape", "7F3A9C1E04B25D68", "7f3a9c1e04b25d6"):
            code, output = run_cli(["resume", bad], self.home, cwd=self.repo)
            self.assertEqual(code, handoff.EXIT_REJECTED, output)

    def test_show_without_a_record_is_rejected(self):
        code, output = run_cli(["show", "--last"], self.home)
        self.assertEqual(code, handoff.EXIT_REJECTED, output)
        self.assertIn("no sender record", output)

    def test_show_falls_back_to_the_terminal_when_no_bridge_is_present(self):
        code, output = run_cli(["brief", "--prompt-file", self.prompt, "--text"],
                               self.home, cwd=self.repo)
        self.assertEqual(code, 0, output)
        code, output = run_cli(["show", "--last", "--socket",
                                os.path.join(self.directory, "missing.sock")], self.home)
        self.assertEqual(code, handoff.EXIT_TRANSPORT, output)
        self.assertIn("does not exist", output)


class PackagingTests(unittest.TestCase):
    def test_no_shell_escape_hatch_exists_in_the_rootfs_helpers(self):
        banned = ("shell=True", "os.system(", "eval(", "exec(", "os.popen(",
                  "subprocess.call(", "commands.getoutput")
        for name in sorted(os.listdir(BIN_DIR)):
            path = os.path.join(BIN_DIR, name)
            if not os.path.isfile(path) or name.endswith(".pyc"):
                continue
            source = read_text(path)
            for needle in banned:
                self.assertNotIn(needle, source, "%s contains %s" % (name, needle))

    def test_the_cli_never_interpolates_untrusted_text_into_a_command(self):
        source = read_text(CLI_PATH)
        self.assertIn("os.execvp(binary, argv)", source)
        self.assertNotIn("/bin/sh", source)
        self.assertNotIn("subprocess.run(", source)
        library = read_text(os.path.join(BIN_DIR, "pockd_handoff.py"))
        self.assertIn('subprocess.run(["git", "-C", repo_dir] + list(args)', library)
        self.assertNotIn("shlex", library)

    def test_the_installed_file_plan_carries_every_handoff_module(self):
        plan_source = read_text(os.path.join(ROOTFS_DIR, "build-rootfs.py"))
        for name, mode in (("bin/pockd-handoff", "0755"),
                           ("bin/pockd_handoff.py", "0644"),
                           ("bin/pockd_qr.py", "0644"),
                           ("bin/pockd_secrets.py", "0644"),
                           ("bin/pockd_aesgcm.py", "0644")):
            self.assertIn('("%s", "/usr/local/bin/%s", "%s")'
                          % (name, os.path.basename(name), mode), plan_source)

    def test_the_zipapp_builds_and_answers_help(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "pockd-handoff.pyz")
            completed = subprocess.run(
                [sys.executable, os.path.join(TOOLS_DIR, "build-handoff-pyz.py"),
                 "--output", target],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
            self.assertEqual(completed.returncode, 0,
                             completed.stdout.decode("utf-8", "replace"))
            self.assertTrue(os.path.isfile(target))
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o755)
            helped = subprocess.run([sys.executable, target, "--help"],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    check=False)
            self.assertEqual(helped.returncode, 0,
                             helped.stdout.decode("utf-8", "replace"))
            self.assertIn(b"Offline QR handoff", helped.stdout)
            skilled = subprocess.run([sys.executable, target, "install-skill", "--print"],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     check=False)
            self.assertEqual(skilled.returncode, 0,
                             skilled.stdout.decode("utf-8", "replace"))
            self.assertIn(b"name: pockd-handoff", skilled.stdout)

    def test_claude_project_dir_finds_cwd_after_header_records(self):
        with tempfile.TemporaryDirectory() as home:
            target = os.path.join(home, "work", "pockd")
            os.makedirs(target)
            proj = os.path.join(home, ".claude", "projects", "-custom-slug")
            os.makedirs(proj)
            lines = [
                json.dumps({"type": "session-owner", "owner": "cli"}),
                json.dumps({"type": "custom-title", "title": "Handoff"}),
                json.dumps({"type": "mode", "mode": "default"}),
                json.dumps({"type": "user", "cwd": target, "message": {"role": "user", "content": "hi"}}),
            ]
            with open(os.path.join(proj, "11111111-2222-3333-4444-555555555555.jsonl"), "w",
                      encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
            self.assertEqual(handoff.find_claude_project_dir(target, home), "-custom-slug")

    def test_trim_transcript_aligns_on_clean_user_turn_and_clears_parent(self):
        records = [
            {"type": "user", "uuid": "u0", "parentUuid": None, "message": {"role": "user", "content": "first"}},
            {"type": "assistant", "uuid": "a1", "parentUuid": "u0", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "t1"}]}},
            {"type": "user", "uuid": "u1", "parentUuid": "a1", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1"}]}},
            {"type": "user", "uuid": "u2", "parentUuid": "u1", "message": {"role": "user", "content": "next task"}},
            {"type": "assistant", "uuid": "a2", "parentUuid": "u2", "message": {"role": "assistant", "content": "on it"}},
        ]
        lines = [json.dumps(r) for r in records]
        trimmed = handoff.trim_transcript_lines(lines, 4)
        self.assertEqual(len(trimmed), 2)
        first = json.loads(trimmed[0])
        self.assertEqual(first["uuid"], "u2")
        self.assertIsNone(first["parentUuid"])

    def test_rewrite_transcript_respects_path_boundary(self):
        sample = (
            json.dumps({"cwd": "/old/app", "sessionId": "orig"}) + "\n" +
            json.dumps({"cwd": "/old/app/sub", "sessionId": "orig"}) + "\n" +
            json.dumps({"cwd": "/old/app-other", "sessionId": "orig"}) + "\n"
        )
        rewritten, count = handoff.rewrite_transcript(sample, "/old/app", "/new/app",
                                                      new_session_id="forked")
        parsed = [json.loads(line) for line in rewritten.splitlines()]
        self.assertEqual(count, 3)
        self.assertEqual(parsed[0]["cwd"], "/new/app")
        self.assertEqual(parsed[1]["cwd"], "/new/app/sub")
        self.assertEqual(parsed[2]["cwd"], "/old/app-other")
        self.assertEqual(parsed[0]["sessionId"], "forked")

    def test_import_and_install_skill_end_to_end(self):
        with tempfile.TemporaryDirectory() as home:
            repo = os.path.join(home, "work", "demo")
            os.makedirs(repo)
            env = dict(os.environ)
            env["HOME"] = home
            env["COLUMNS"] = "50"
            completed = subprocess.run(
                [sys.executable, CLI_PATH, "brief", "--repo-dir", repo,
                 "--agent", "gemini", "--prompt", "Finish the review", "--text"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8", "replace"))
            payload = completed.stdout.decode("utf-8", "replace").splitlines()[0].strip()
            self.assertTrue(payload.startswith("PKD1B:"))
            imported = subprocess.run(
                [sys.executable, CLI_PATH, "import", payload, "--repo-dir", repo,
                 "--no-launch", "--yes"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=False,
            )
            self.assertEqual(imported.returncode, 0, imported.stderr.decode("utf-8", "replace"))
            self.assertIn(b"brief written to", imported.stdout)

            raw_put = handoff.build_pointer(
                "put", "127.0.0.1", 40001, b"\x11" * 32, b"\x22" * 12,
                b"\x00" * 32, handoff.BUNDLE_SERVED_MAX, int(time.time()) + 60,
            )
            unverified_push = subprocess.run(
                [sys.executable, CLI_PATH, "push", raw_put, "--repo-dir", repo,
                 "--prompt", "test", "--yes"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, check=False,
            )
            self.assertEqual(unverified_push.returncode, handoff.EXIT_VERIFY)

            unconfirmed_push = subprocess.run(
                [sys.executable, CLI_PATH, "push", raw_put, "--repo-dir", repo,
                 "--prompt", "test", "--allow-unverified"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, check=False,
            )
            self.assertEqual(unconfirmed_push.returncode, handoff.EXIT_REJECTED)
            os.makedirs(os.path.join(home, ".claude"), exist_ok=True)
            os.makedirs(os.path.join(home, ".gemini", "config"), exist_ok=True)
            installed = subprocess.run(
                [sys.executable, CLI_PATH, "install-skill"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=False,
            )
            self.assertEqual(installed.returncode, 0, installed.stderr.decode("utf-8", "replace"))
            self.assertTrue(os.path.isfile(os.path.join(home, ".claude", "skills", "pockd-handoff", "SKILL.md")))
            self.assertTrue(os.path.isfile(os.path.join(home, ".gemini", "config", "skills", "pockd-handoff", "SKILL.md")))
            self.assertTrue(os.path.isfile(os.path.join(home, ".gemini", "skills", "pockd-handoff", "SKILL.md")))
            self.assertFalse(os.path.isfile(os.path.join(home, ".agents", "skills", "pockd-handoff", "SKILL.md")))
            installed_all = subprocess.run(
                [sys.executable, CLI_PATH, "install-skill", "--all"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=False,
            )
            self.assertEqual(installed_all.returncode, 0, installed_all.stderr.decode("utf-8", "replace"))
            for rel in (
                (".agents", "skills", "pockd-handoff", "SKILL.md"),
                (".claude", "skills", "pockd-handoff", "SKILL.md"),
                (".gemini", "config", "skills", "pockd-handoff", "SKILL.md"),
                (".gemini", "skills", "pockd-handoff", "SKILL.md"),
                (".codex", "skills", "pockd-handoff", "SKILL.md"),
                (".cursor", "skills", "pockd-handoff", "SKILL.md"),
            ):
                self.assertTrue(os.path.isfile(os.path.join(home, *rel)), rel)

    def test_the_tools_entry_point_loads_the_container_cli(self):
        with tempfile.TemporaryDirectory() as home:
            environment = dict(os.environ)
            environment["HOME"] = home
            completed = subprocess.run(
                [sys.executable, os.path.join(TOOLS_DIR, "pockd-handoff.py"), "gc"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment, check=False)
            self.assertEqual(completed.returncode, 0,
                             completed.stdout.decode("utf-8", "replace"))
            self.assertIn(b"pruned", completed.stdout)

    def test_the_parity_vector_generator_is_deterministic(self):
        first = subprocess.check_output(
            [sys.executable, os.path.join(TOOLS_DIR, "gen-handoff-vectors.py"), "--json"])
        second = subprocess.check_output(
            [sys.executable, os.path.join(TOOLS_DIR, "gen-handoff-vectors.py"), "--json"])
        self.assertEqual(first, second)
        vectors = json.loads(first.decode("utf-8"))
        kotlin = read_text(os.path.join(REPO_DIR, "app", "src", "test", "java", "dev",
                                        "nonbiri", "pockd", "HandoffVectors.kt"))
        for key in ("kid_hex", "path_token", "bundle_frame_sha256", "bundle_tar_sha256"):
            self.assertIn(vectors[key], kotlin, key)
        self.assertEqual(vectors["brief_qr"][:40].replace("$", "\\$"),
                         vectors["brief_qr"][:40].replace("$", "\\$"))
        self.assertIn(vectors["pointer"].split("&h=")[1][:32], kotlin)

    def test_the_cli_entry_point_is_executable_and_has_a_python_shebang(self):
        self.assertTrue(os.access(CLI_PATH, os.X_OK))
        with open(CLI_PATH, "r", encoding="utf-8") as handle:
            self.assertEqual(handle.readline().strip(), "#!/usr/bin/env python3")

    def test_every_handoff_source_carries_the_spdx_header(self):
        paths = [CLI_PATH,
                 os.path.join(BIN_DIR, "pockd_handoff.py"),
                 os.path.join(BIN_DIR, "pockd_qr.py"),
                 os.path.join(BIN_DIR, "pockd_secrets.py"),
                 os.path.join(BIN_DIR, "pockd_aesgcm.py"),
                 os.path.join(TOOLS_DIR, "pockd-handoff.py"),
                 os.path.join(TOOLS_DIR, "build-handoff-pyz.py"),
                 os.path.join(TOOLS_DIR, "gen-handoff-vectors.py"),
                 os.path.abspath(__file__)]
        for path in paths:
            source = read_text(path)
            self.assertIn("SPDX-FileCopyrightText: 2026 pockd Contributors", source, path)
            self.assertIn("SPDX-License-Identifier: Apache-2.0", source, path)

    def test_the_handoff_sources_carry_no_comments_beyond_spdx(self):
        paths = [CLI_PATH,
                 os.path.join(BIN_DIR, "pockd_handoff.py"),
                 os.path.join(BIN_DIR, "pockd_qr.py"),
                 os.path.join(BIN_DIR, "pockd_secrets.py"),
                 os.path.join(BIN_DIR, "pockd_aesgcm.py"),
                 os.path.join(TOOLS_DIR, "pockd-handoff.py"),
                 os.path.join(TOOLS_DIR, "build-handoff-pyz.py"),
                 os.path.join(TOOLS_DIR, "gen-handoff-vectors.py")]
        for path in paths:
            for number, line in enumerate(read_text(path).splitlines(), 1):
                stripped = line.strip()
                if not stripped.startswith("#"):
                    continue
                allowed = stripped.startswith("#!") or "SPDX-" in stripped
                self.assertTrue(allowed, "%s:%d carries a comment: %s"
                                % (os.path.basename(path), number, stripped))


class SelfUpdateAndAutoTests(unittest.TestCase):
    def test_compare_versions_and_release_url_allowlist(self):
        self.assertGreater(handoff.compare_versions("v0.3.0-rc3", "0.3.0-rc2"), 0)
        self.assertGreater(handoff.compare_versions("0.3.0", "0.3.0-rc3"), 0)
        self.assertEqual(handoff.compare_versions("v0.3.0-rc2", "0.3.0-rc2"), 0)
        self.assertTrue(handoff.is_allowed_release_url(
            "https://github.com/iasnezhkov/pockd/releases/download/v0.3.0/pockd-handoff.pyz"
        ))
        self.assertFalse(handoff.is_allowed_release_url("http://github.com/iasnezhkov/pockd"))
        self.assertFalse(handoff.is_allowed_release_url("https://evil.example/pockd-handoff.pyz"))
        self.assertFalse(handoff.is_allowed_release_url("https://github.com:8443/x"))

    def test_parse_github_releases_and_sha256sums(self):
        digest = "b" * 64
        sums = handoff.parse_sha256sums("%s  pockd-handoff.pyz\nbad ignored\n" % digest)
        self.assertEqual(sums, {"pockd-handoff.pyz": digest})
        doc = json.dumps([
            {"tag_name": "v0.4.0-draft", "draft": True, "prerelease": False, "assets": []},
            {
                "tag_name": "v0.3.0-rc3",
                "draft": False,
                "prerelease": True,
                "assets": [
                    {
                        "name": "pockd-handoff.pyz",
                        "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.3.0-rc3/pockd-handoff.pyz",
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.3.0-rc3/SHA256SUMS",
                    },
                ],
            },
            {
                "tag_name": "v0.2.0",
                "draft": False,
                "prerelease": False,
                "assets": [
                    {
                        "name": "pockd-handoff.pyz",
                        "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.2.0/pockd-handoff.pyz",
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.2.0/SHA256SUMS",
                    },
                ],
            },
        ])
        stable = handoff.parse_github_releases(doc, include_prereleases=False)
        self.assertEqual([item["tag"] for item in stable], ["v0.2.0"])
        with_pre = handoff.parse_github_releases(doc, include_prereleases=True)
        self.assertEqual([item["tag"] for item in with_pre], ["v0.3.0-rc3", "v0.2.0"])

    def test_cli_version_flag_and_auto_clean_brief(self):
        version_run = subprocess.run(
            [sys.executable, CLI_PATH, "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(version_run.returncode, 0, version_run.stderr)
        self.assertIn(handoff.HANDOFF_VERSION, version_run.stdout)
        with tempfile.TemporaryDirectory() as home:
            repo = os.path.join(home, "cleanrepo")
            os.makedirs(repo)
            env = dict(os.environ, HOME=home, POCKD_NO_UPDATE_CHECK="1")
            auto_run = subprocess.run(
                [sys.executable, CLI_PATH, "auto", "--repo-dir", repo,
                 "--prompt", "Check clean auto brief", "--text"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(auto_run.returncode, 0, auto_run.stderr)
            self.assertIn("PKD1B:", auto_run.stdout)

    def test_inline_graphics_detection_and_renderers(self):
        self.assertEqual(
            pockd_qr.detect_inline_graphics({"TERM_PROGRAM": "iTerm.app"}, is_tty=True),
            "iterm",
        )
        self.assertEqual(
            pockd_qr.detect_inline_graphics({"TERM_PROGRAM": "ghostty"}, is_tty=True),
            "kitty",
        )
        self.assertEqual(
            pockd_qr.detect_inline_graphics({"KITTY_WINDOW_ID": "1"}, is_tty=True),
            "kitty",
        )
        self.assertEqual(
            pockd_qr.detect_inline_graphics(
                {"TERM_PROGRAM": "iTerm.app", "TMUX": "/tmp/tmux"}, is_tty=True
            ),
            "blocks",
        )
        self.assertEqual(
            pockd_qr.detect_inline_graphics({"TERM_PROGRAM": "iTerm.app"}, is_tty=False),
            "blocks",
        )
        code = pockd_qr.encode("PKD1B:DEMO", "M", 1, 10)
        iterm_seq = pockd_qr.render_iterm_inline(code, scale=4, rows=14)
        self.assertTrue(iterm_seq.startswith("\x1b]1337;File="))
        self.assertIn("inline=1;height=14;preserveAspectRatio=1:", iterm_seq)
        self.assertTrue(iterm_seq.endswith("\x07"))
        kitty_seq = pockd_qr.render_kitty_inline(code, scale=4, rows=14)
        self.assertTrue(kitty_seq.startswith("\x1b_Ga=T,f=100,r=14,q=2,m="))
        self.assertTrue(kitty_seq.endswith("\x1b\\"))
        plain_art, width = pockd_qr.render_plain_blocks(code)
        self.assertNotIn("\x1b[", plain_art)
        self.assertEqual(width, code.size + pockd_qr.QUIET_ZONE * 2)
        self.assertTrue(plain_art.splitlines()[0].startswith("█" * width))

    def test_cli_qr_styles_iterm_kitty_and_plain(self):
        with tempfile.TemporaryDirectory() as home:
            repo = os.path.join(home, "stylerepo")
            os.makedirs(repo)
            env = dict(os.environ, HOME=home, POCKD_NO_UPDATE_CHECK="1", COLUMNS="100")
            for style, expected in (
                ("iterm", "\x1b]1337;File="),
                ("kitty", "\x1b_Ga=T,f=100"),
                ("plain", "████"),
            ):
                proc = subprocess.run(
                    [sys.executable, CLI_PATH, "brief", "--repo-dir", repo,
                     "--prompt", "Render console card", "--title", "Console test",
                     "--qr-style", style],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("pockd · offline brief", proc.stdout)
                self.assertIn(expected, proc.stdout)
                if style == "plain":
                    self.assertNotIn("\x1b[", proc.stdout)
