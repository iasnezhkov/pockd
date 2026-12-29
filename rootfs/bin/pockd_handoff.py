# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import base64
import errno
import hashlib
import hmac
import io
import json
import ipaddress
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

import pockd_secrets

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_TRANSPORT = 3
EXIT_REJECTED = 4
EXIT_TIMEOUT = 5
EXIT_SECRET = 6
EXIT_VERIFY = 7

HANDOFF_VERSION = "0.5.0-rc1"
UPDATE_REPO_DEFAULT = "iasnezhkov/pockd"
UPDATE_ALLOWED_HOSTS = frozenset({
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "dl.nonbiri.dev",
})
UPDATE_MAX_PYZ_BYTES = 2 * 1024 * 1024
UPDATE_MAX_SUMS_BYTES = 256 * 1024
UPDATE_MAX_RELEASES_BYTES = 1024 * 1024
UPDATE_CHECK_TTL_SECONDS = 86400
UPDATE_CHECK_FILE = "update-check.json"

SCHEMA_VERSION = 1
ENVELOPE_VERSION = 1
ENVELOPE_MAGIC = b"PK"
FLAG_MAC = 0x01
FLAG_RESERVED = 0xFE
QR_PREFIX = "PKD1:"
TEXT_PREFIX = "PKD1B:"
POINTER_PREFIX = "pockd-handoff://v1/bundle?"

BRIEF_BODY_MIN = 1
BRIEF_BODY_MAX = 1800
BRIEF_JSON_MAX = 262144
BUNDLE_TAR_MAX = 25165824
BUNDLE_SERVED_MAX = 8388608
INFLATE_RATIO_MAX = 200
BUNDLE_MEMBER_MAX = 8388608
BUNDLE_MEMBER_COUNT_MAX = 64

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
KID_SIZE = 8
MAC_SIZE = 16
PATH_TOKEN_SIZE = 8
HANDOFF_ID_SIZE = 8

BRIEF_MAC_LABEL = b"pockd-handoff-brief-v1"
POINTER_MAC_LABEL = b"pockd-handoff-pointer-v1"
KID_LABEL = b"pockd-handoff-kid-v1"
PATH_LABEL = b"pockd-handoff-path-v1"
BUNDLE_AAD_LABEL = b"pockd-handoff-bundle-v1|"
BUNDLE_MAGIC = b"PKDB"

AGENTS = ("claude", "codex", "gemini", "agy", "shell")
RESUME_SENTENCE = "Read the pockd handoff brief at %s and continue that work."

MAX_REPO = 64
MAX_URL = 256
MAX_BRANCH = 128
MAX_CWD_HINT = 128
MAX_TITLE = 120
MAX_PROMPT = 8192
MAX_LIST_ITEMS = 16
MAX_LIST_ITEM = 200

BRIEF_KEYS = ("v", "t", "repo", "url", "branch", "commit", "agent", "cwd_hint", "title",
              "prompt", "done", "next", "created")
BRIEF_REQUIRED = ("v", "t", "repo", "branch", "agent", "prompt", "created")

REPO_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
COMMIT_PATTERN = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
ID_PATTERN = re.compile(r"^[0-9a-f]{16}$")
HEX_PATTERN = re.compile(r"^[0-9a-f]+$")
MEMBER_PATTERN = re.compile(
    r"^(?:manifest\.json|brief\.md|diff/[a-z]+\.patch"
    r"|transcript/(?!\.{1,2}$)[A-Za-z0-9._-]{1,80})$"
)
SESSION_UUID_PATTERN = re.compile(r"^[0-9a-fA-F-]{8,64}$")

BASE45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
BASE45_INDEX = {character: index for index, character in enumerate(BASE45_ALPHABET)}

HANDOFF_DIR_RELATIVE = ".cache/pockd/handoff"
HANDOFF_TTL_SECONDS = 86400
DEFAULT_TTL_SECONDS = 60
MAX_TTL_SECONDS = 300
HTTP_HEADER_MAX = 8192
HTTP_REQUEST_CAP = 3
HTTP_UPLOAD_REQUEST_CAP = 1
HTTP_INVALID_PROBE_CAP = 3
HTTP_HEAD_TIMEOUT_SECONDS = 5.0
HTTP_BODY_TIMEOUT_SECONDS = 15.0
CLOCK_SKEW_SECONDS = 30

SENSITIVE_DIFF_DIR_PARTS = frozenset({
    ".claude",
    ".agents",
    ".git",
    ".githooks",
    ".husky",
    ".vscode",
})
SENSITIVE_DIFF_BASENAMES = frozenset({
    ".gitattributes",
    ".gitmodules",
    ".gitconfig",
    ".envrc",
    "makefile",
    "gnumakefile",
})


class HandoffError(Exception):
    def __init__(self, message, code=EXIT_REJECTED):
        Exception.__init__(self, message)
        self.code = code


class SecretRefusal(HandoffError):
    def __init__(self, message):
        HandoffError.__init__(self, message, EXIT_SECRET)


class VerifyError(HandoffError):
    def __init__(self, message):
        HandoffError.__init__(self, message, EXIT_VERIFY)


def base45_encode(payload):
    out = []
    for offset in range(0, len(payload) - 1, 2):
        value = payload[offset] * 256 + payload[offset + 1]
        for _ in range(3):
            out.append(BASE45_ALPHABET[value % 45])
            value //= 45
    if len(payload) % 2:
        value = payload[-1]
        for _ in range(2):
            out.append(BASE45_ALPHABET[value % 45])
            value //= 45
    return "".join(out)


def base45_decode(text):
    if any(character not in BASE45_INDEX for character in text):
        raise HandoffError("base45 payload has a character outside the rfc 9285 alphabet")
    remainder = len(text) % 3
    if remainder == 1:
        raise HandoffError("base45 payload length is not a valid group sequence")
    out = bytearray()
    for offset in range(0, len(text) - remainder, 3):
        value = BASE45_INDEX[text[offset]] + BASE45_INDEX[text[offset + 1]] * 45 + \
            BASE45_INDEX[text[offset + 2]] * 2025
        if value > 0xFFFF:
            raise HandoffError("base45 group decodes above 65535")
        out.append(value >> 8)
        out.append(value & 0xFF)
    if remainder == 2:
        value = BASE45_INDEX[text[-2]] + BASE45_INDEX[text[-1]] * 45
        if value > 0xFF:
            raise HandoffError("base45 tail group decodes above 255")
        out.append(value)
    return bytes(out)


def base64url_encode(payload):
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def base64url_decode(text):
    if any(character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
           for character in text):
        raise HandoffError("base64url payload has an invalid character")
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, TypeError):
        raise HandoffError("base64url payload is malformed")


def deflate_raw(payload):
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    return compressor.compress(payload) + compressor.flush()


def inflate_raw(payload, limit):
    if not payload:
        raise HandoffError("compressed body is empty")
    decompressor = zlib.decompressobj(-15)
    try:
        out = decompressor.decompress(payload, limit + 1)
    except zlib.error:
        raise HandoffError("compressed body is not a raw deflate stream")
    if decompressor.unconsumed_tail or len(out) > limit:
        raise HandoffError("compressed body inflates above the %d byte cap" % limit)
    if not decompressor.eof:
        raise HandoffError("compressed body is truncated")
    if decompressor.unused_data:
        raise HandoffError("compressed body carries trailing bytes")
    if len(out) > len(payload) * INFLATE_RATIO_MAX:
        raise HandoffError("compressed body exceeds the %d:1 ratio cap" % INFLATE_RATIO_MAX)
    return out


def hmac_raw(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def derive_kid(pair_key):
    return hmac_raw(pair_key, KID_LABEL)[:KID_SIZE]


def derive_path_token(key):
    return hmac_raw(key, PATH_LABEL)[:PATH_TOKEN_SIZE].hex()


def bundle_aad(size, expires_at, kid_hex):
    return BUNDLE_AAD_LABEL + ("%d|%d|%s" % (size, expires_at, kid_hex or "-")).encode("ascii")


def aead_encrypt(key, nonce, plaintext, aad):
    backend = _aead_backend()
    return backend[0](key, nonce, plaintext, aad)


def aead_decrypt(key, nonce, payload, aad):
    backend = _aead_backend()
    return backend[1](key, nonce, payload, aad)


def _aead_backend():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        import pockd_aesgcm

        def fallback_encrypt(key, nonce, plaintext, aad):
            try:
                return pockd_aesgcm.encrypt(key, nonce, plaintext, aad)
            except pockd_aesgcm.AeadError as problem:
                raise HandoffError(str(problem))

        def fallback_decrypt(key, nonce, payload, aad):
            try:
                return pockd_aesgcm.decrypt(key, nonce, payload, aad)
            except pockd_aesgcm.AeadError as problem:
                raise VerifyError(str(problem))

        return fallback_encrypt, fallback_decrypt

    def library_encrypt(key, nonce, plaintext, aad):
        return AESGCM(key).encrypt(nonce, plaintext, aad)

    def library_decrypt(key, nonce, payload, aad):
        try:
            return AESGCM(key).decrypt(nonce, payload, aad)
        except Exception:
            raise VerifyError("aes-gcm authentication tag mismatch")

    return library_encrypt, library_decrypt


def aead_backend_name():
    try:
        import cryptography  # noqa: F401
    except ImportError:
        return "pure-python"
    return "cryptography"


def is_forbidden_scalar(code, allow_newline):
    if allow_newline and code == 0x0A:
        return False
    if code < 0x20 or code == 0x7F:
        return True
    if 0x80 <= code <= 0x9F:
        return True
    if 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
        return True
    return 0xD800 <= code <= 0xDFFF


def validate_scalars(text, field, allow_newline):
    for character in text:
        if is_forbidden_scalar(ord(character), allow_newline):
            raise HandoffError("%s contains a control, bidi or surrogate codepoint" % field)
    return text


TERMINAL_STRIP = set([0x1B, 0x9B, 0x9D, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2028, 0x2029,
                      0xFEFF])


def sanitize_for_display(text):
    out = []
    for character in text:
        code = ord(character)
        if code == 0x0A:
            out.append("\n")
            continue
        if code in TERMINAL_STRIP or is_forbidden_scalar(code, False):
            continue
        out.append(character)
    return "".join(out)


def encode_envelope(body, pair_key=None):
    if not BRIEF_BODY_MIN <= len(body) <= BRIEF_BODY_MAX:
        raise HandoffError(
            "compressed brief body is %d bytes, outside 1..%d" % (len(body), BRIEF_BODY_MAX)
        )
    flags = FLAG_MAC if pair_key else 0
    head = ENVELOPE_MAGIC + bytes([ENVELOPE_VERSION, flags])
    if not pair_key:
        return head + body
    kid = derive_kid(pair_key)
    tag = hmac_raw(pair_key, BRIEF_MAC_LABEL + bytes([ENVELOPE_VERSION, flags]) + kid + body)
    return head + kid + tag[:MAC_SIZE] + body


def decode_envelope(blob, pair_keys=None):
    if len(blob) < 4:
        raise HandoffError("handoff envelope is truncated")
    if blob[0:2] != ENVELOPE_MAGIC:
        raise HandoffError("handoff envelope has a bad magic")
    if blob[2] != ENVELOPE_VERSION:
        raise HandoffError("handoff envelope version %d is not supported" % blob[2])
    flags = blob[3]
    if flags & FLAG_RESERVED:
        raise HandoffError("handoff envelope sets a reserved flag bit")
    offset = 4
    kid_hex = None
    verified = False
    if flags & FLAG_MAC:
        if len(blob) < offset + KID_SIZE + MAC_SIZE + BRIEF_BODY_MIN:
            raise HandoffError("handoff envelope is truncated before the mac")
        kid = blob[offset:offset + KID_SIZE]
        tag = blob[offset + KID_SIZE:offset + KID_SIZE + MAC_SIZE]
        offset += KID_SIZE + MAC_SIZE
        kid_hex = kid.hex()
        body = blob[offset:]
        for pair_key in (pair_keys or {}).values():
            if not hmac.compare_digest(derive_kid(pair_key), kid):
                continue
            expected = hmac_raw(pair_key,
                                BRIEF_MAC_LABEL + bytes([ENVELOPE_VERSION, flags]) + kid + body)
            if not hmac.compare_digest(expected[:MAC_SIZE], tag):
                raise VerifyError("handoff brief mac does not match the paired sender key")
            verified = True
            break
    body = blob[offset:]
    if not BRIEF_BODY_MIN <= len(body) <= BRIEF_BODY_MAX:
        raise HandoffError(
            "compressed brief body is %d bytes, outside 1..%d" % (len(body), BRIEF_BODY_MAX)
        )
    return body, kid_hex, verified


def encode_brief(brief, pair_key=None, text_form=False):
    payload = json.dumps(brief, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    body = deflate_raw(payload.encode("utf-8"))
    blob = encode_envelope(body, pair_key)
    if text_form:
        return TEXT_PREFIX + base64url_encode(blob)
    return QR_PREFIX + base45_encode(blob).upper()


def decode_brief(text, pair_keys=None):
    stripped = text.strip()
    if stripped.startswith(TEXT_PREFIX):
        blob = base64url_decode(stripped[len(TEXT_PREFIX):])
    elif stripped.startswith(QR_PREFIX):
        blob = base45_decode(stripped[len(QR_PREFIX):])
    else:
        raise HandoffError("handoff text must start with %s or %s" % (QR_PREFIX, TEXT_PREFIX))
    body, kid_hex, verified = decode_envelope(blob, pair_keys)
    document = inflate_raw(body, BRIEF_JSON_MAX)
    try:
        parsed = json.loads(document.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise HandoffError("handoff brief is not valid utf-8 json")
    return parse_brief(parsed), kid_hex, verified


def _require_text(value, field, limit, allow_newline=False):
    if not isinstance(value, str):
        raise HandoffError("field %s must be a string" % field)
    if len(value.encode("utf-8", "surrogatepass")) > limit:
        raise HandoffError("field %s exceeds %d bytes" % (field, limit))
    return validate_scalars(value, field, allow_newline)


def _require_list(value, field):
    if not isinstance(value, list):
        raise HandoffError("field %s must be an array" % field)
    if len(value) > MAX_LIST_ITEMS:
        raise HandoffError("field %s exceeds %d items" % (field, MAX_LIST_ITEMS))
    return [_require_text(item, field, MAX_LIST_ITEM) for item in value]


def validate_cwd_hint(value):
    hint = _require_text(value, "cwd_hint", MAX_CWD_HINT)
    if hint.startswith("/") or hint.startswith("~"):
        raise HandoffError("field cwd_hint must be relative")
    if "\\" in hint:
        raise HandoffError("field cwd_hint must not contain a backslash")
    parts = hint.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise HandoffError("field cwd_hint must not contain an empty or dot component")
    if len(parts) > 8:
        raise HandoffError("field cwd_hint has more than 8 components")
    return hint


def parse_brief(parsed):
    if not isinstance(parsed, dict):
        raise HandoffError("handoff brief must be a json object")
    unknown = sorted(set(parsed) - set(BRIEF_KEYS))
    if unknown:
        raise HandoffError("handoff brief carries unknown field %s" % unknown[0])
    missing = [key for key in BRIEF_REQUIRED if key not in parsed]
    if missing:
        raise HandoffError("handoff brief is missing field %s" % missing[0])
    if parsed["v"] != SCHEMA_VERSION:
        raise HandoffError("handoff brief schema version must be %d" % SCHEMA_VERSION)
    if parsed["t"] != "brief":
        raise HandoffError("handoff brief type must be brief")
    out = {"v": SCHEMA_VERSION, "t": "brief"}
    repo = _require_text(parsed["repo"], "repo", MAX_REPO)
    if not REPO_PATTERN.match(repo):
        raise HandoffError("field repo allows only letters, digits, dot, underscore and hyphen")
    out["repo"] = repo
    branch = _require_text(parsed["branch"], "branch", MAX_BRANCH)
    if not branch or branch.startswith("-") or " " in branch:
        raise HandoffError("field branch must be a single non-empty token without a leading dash")
    out["branch"] = branch
    agent = parsed["agent"]
    if agent not in AGENTS:
        raise HandoffError("field agent must be one of %s" % ", ".join(AGENTS))
    out["agent"] = agent
    out["prompt"] = _require_text(parsed["prompt"], "prompt", MAX_PROMPT, allow_newline=True)
    created = parsed["created"]
    if not isinstance(created, int) or isinstance(created, bool) or not 0 <= created <= 1 << 41:
        raise HandoffError("field created must be a unix second count")
    out["created"] = created
    commit = parsed.get("commit", "")
    commit = _require_text(commit, "commit", 64)
    if commit and not COMMIT_PATTERN.match(commit):
        raise HandoffError("field commit must be empty or 40/64 lower-case hex")
    out["commit"] = commit
    if "url" in parsed:
        url = _require_text(parsed["url"], "url", MAX_URL)
        if url and not (url.startswith("https://") or url.startswith("git@")):
            raise HandoffError("field url must be an https or git@ remote")
        out["url"] = url
    if "cwd_hint" in parsed:
        out["cwd_hint"] = validate_cwd_hint(parsed["cwd_hint"])
    if "title" in parsed:
        out["title"] = _require_text(parsed["title"], "title", MAX_TITLE)
    for key in ("done", "next"):
        if key in parsed:
            out[key] = _require_list(parsed[key], key)
    return out


def build_brief(repo, branch, agent, prompt, commit="", url="", cwd_hint="", title="",
                done=None, next_steps=None, created=None):
    brief = {
        "v": SCHEMA_VERSION,
        "t": "brief",
        "repo": repo,
        "branch": branch,
        "agent": agent,
        "prompt": prompt,
        "commit": commit,
        "created": int(created if created is not None else time.time()),
    }
    if url:
        brief["url"] = url
    if cwd_hint:
        brief["cwd_hint"] = cwd_hint
    if title:
        brief["title"] = title
    if done:
        brief["done"] = list(done)
    if next_steps:
        brief["next"] = list(next_steps)
    return parse_brief(brief)


def brief_markdown(brief):
    lines = ["# pockd handoff", ""]
    if brief.get("title"):
        lines.extend(["## " + brief["title"], ""])
    lines.append("- repo: %s" % brief["repo"])
    lines.append("- branch: %s" % brief["branch"])
    if brief.get("commit"):
        lines.append("- commit: %s" % brief["commit"])
    if brief.get("url"):
        lines.append("- remote: %s" % brief["url"])
    lines.append("- agent: %s" % brief["agent"])
    if brief.get("cwd_hint"):
        lines.append("- directory hint: %s" % brief["cwd_hint"])
    if brief.get("done"):
        lines.extend(["", "## Done"] + ["- %s" % item for item in brief["done"]])
    if brief.get("next"):
        lines.extend(["", "## Next"] + ["- %s" % item for item in brief["next"]])
    lines.extend(["", "## Prompt", "", brief["prompt"], ""])
    return "\n".join(lines)


POINTER_KEYS = ("r", "ip", "port", "k", "n", "h", "s", "x", "kid", "m")
POINTER_CANONICAL = ("r", "ip", "port", "k", "n", "h", "s", "x", "kid")
POINTER_REQUIRED = ("r", "ip", "port", "k", "n", "h", "s", "x")


ALLOWED_POINTER_NETWORKS = tuple(
    ipaddress.ip_network(entry) for entry in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)


def is_private_literal_ip(text):
    if not text or text.strip() != text:
        return False
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    for network in ALLOWED_POINTER_NETWORKS:
        if address.version == network.version and address in network:
            return True
    return False


def validate_pointer_ip(text):
    if not is_private_literal_ip(text):
        raise HandoffError(
            "pointer ip must be a literal loopback, private, cgnat or link-local address"
        )
    return text


def _require_hex(value, field, nibbles):
    if len(value) != nibbles or not HEX_PATTERN.match(value):
        raise HandoffError("pointer field %s must be %d lower-case hex digits" % (field, nibbles))
    return bytes.fromhex(value)


def _require_decimal(value, field, low, high):
    if not value.isdigit() or len(value) > 12:
        raise HandoffError("pointer field %s must be a decimal number" % field)
    number = int(value)
    if not low <= number <= high:
        raise HandoffError("pointer field %s must be between %d and %d" % (field, low, high))
    return number


def build_pointer(role, ip, port, key, nonce, digest, size, expires_at, pair_key=None):
    if role not in ("get", "put"):
        raise HandoffError("pointer role must be get or put")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise HandoffError("pointer port must be between 1 and 65535")
    fields = {
        "r": role,
        "ip": validate_pointer_ip(ip),
        "port": str(port),
        "k": key.hex(),
        "n": nonce.hex(),
        "h": digest.hex(),
        "s": str(size),
        "x": str(expires_at),
    }
    if pair_key:
        fields["kid"] = derive_kid(pair_key).hex()
    canonical = "&".join("%s=%s" % (name, fields[name]) for name in POINTER_CANONICAL
                         if name in fields)
    if pair_key:
        fields["m"] = hmac_raw(pair_key, POINTER_MAC_LABEL + canonical.encode("ascii"))[
            :MAC_SIZE].hex()
    return POINTER_PREFIX + "&".join("%s=%s" % (name, fields[name]) for name in POINTER_KEYS
                                     if name in fields)


def parse_pointer(text, pair_keys=None, now=None):
    stripped = text.strip()
    if not stripped.startswith(POINTER_PREFIX):
        raise HandoffError("handoff pointer must start with %s" % POINTER_PREFIX)
    query = stripped[len(POINTER_PREFIX):]
    if len(query) > 512:
        raise HandoffError("handoff pointer exceeds 512 characters")
    for character in query:
        if not 0x21 <= ord(character) <= 0x7E:
            raise HandoffError("handoff pointer contains a non printable ascii character")
    fields = {}
    for chunk in query.split("&"):
        if "=" not in chunk:
            raise HandoffError("handoff pointer has a parameter without a value")
        name, value = chunk.split("=", 1)
        if name not in POINTER_KEYS:
            raise HandoffError("handoff pointer carries unknown parameter %s" % name)
        if name in fields:
            raise HandoffError("handoff pointer repeats parameter %s" % name)
        fields[name] = value
    missing = [name for name in POINTER_REQUIRED if name not in fields]
    if missing:
        raise HandoffError("handoff pointer is missing parameter %s" % missing[0])
    if fields["r"] not in ("get", "put"):
        raise HandoffError("pointer field r must be get or put")
    pointer = {
        "role": fields["r"],
        "ip": validate_pointer_ip(fields["ip"]),
        "port": _require_decimal(fields["port"], "port", 1, 65535),
        "key": _require_hex(fields["k"], "k", KEY_SIZE * 2),
        "nonce": _require_hex(fields["n"], "n", NONCE_SIZE * 2),
        "digest": _require_hex(fields["h"], "h", 32 * 2),
        "size": _require_decimal(fields["s"], "s", 1, BUNDLE_SERVED_MAX),
        "expires_at": _require_decimal(fields["x"], "x", 1, 1 << 41),
        "kid": None,
        "verified": False,
        "sender": None,
    }
    if ("kid" in fields) != ("m" in fields):
        raise HandoffError("handoff pointer must carry kid and m together")
    if "kid" in fields:
        kid = _require_hex(fields["kid"], "kid", KID_SIZE * 2)
        mac = _require_hex(fields["m"], "m", MAC_SIZE * 2)
        pointer["kid"] = kid.hex()
        canonical = "&".join("%s=%s" % (name, fields[name]) for name in POINTER_CANONICAL
                             if name in fields)
        for label, pair_key in (pair_keys or {}).items():
            if not hmac.compare_digest(derive_kid(pair_key), kid):
                continue
            expected = hmac_raw(pair_key, POINTER_MAC_LABEL + canonical.encode("ascii"))
            if not hmac.compare_digest(expected[:MAC_SIZE], mac):
                raise VerifyError("handoff pointer mac does not match the paired sender key")
            pointer["verified"] = True
            pointer["sender"] = label
            break
    now_sec = int(time.time()) if now is None else int(now)
    if now_sec - CLOCK_SKEW_SECONDS > pointer["expires_at"]:
        raise HandoffError("handoff pointer has expired", EXIT_TIMEOUT)
    return pointer


def seal_for_upload(tar_bytes, key, nonce, expires_at, kid_hex):
    if len(tar_bytes) > BUNDLE_TAR_MAX:
        raise HandoffError("bundle tar exceeds %d bytes" % BUNDLE_TAR_MAX)
    plaintext = deflate_raw(tar_bytes)
    size = len(BUNDLE_MAGIC) + 1 + NONCE_SIZE + len(plaintext) + TAG_SIZE
    if size > BUNDLE_SERVED_MAX:
        raise HandoffError("sealed bundle exceeds %d bytes" % BUNDLE_SERVED_MAX)
    ciphertext = aead_encrypt(key, nonce, plaintext, bundle_aad(size, expires_at, kid_hex))
    return BUNDLE_MAGIC + bytes([ENVELOPE_VERSION]) + nonce + ciphertext


def seal_bundle(tar_bytes, pair_key=None, ttl=DEFAULT_TTL_SECONDS):
    if not 1 <= ttl <= MAX_TTL_SECONDS:
        raise HandoffError("ttl must be between 1 and %d seconds" % MAX_TTL_SECONDS)
    if len(tar_bytes) > BUNDLE_TAR_MAX:
        raise HandoffError("bundle tar exceeds %d bytes" % BUNDLE_TAR_MAX)
    plaintext = deflate_raw(tar_bytes)
    key = secrets.token_bytes(KEY_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    expires_at = int(time.time()) + ttl
    size = len(BUNDLE_MAGIC) + 1 + NONCE_SIZE + len(plaintext) + TAG_SIZE
    if size > BUNDLE_SERVED_MAX:
        raise HandoffError("sealed bundle exceeds %d bytes" % BUNDLE_SERVED_MAX)
    kid_hex = derive_kid(pair_key).hex() if pair_key else None
    ciphertext = aead_encrypt(key, nonce, plaintext, bundle_aad(size, expires_at, kid_hex))
    blob = BUNDLE_MAGIC + bytes([ENVELOPE_VERSION]) + nonce + ciphertext
    if len(blob) != size:
        raise HandoffError("sealed bundle length does not match the declared size")
    return {
        "blob": blob,
        "key": key,
        "nonce": nonce,
        "digest": hashlib.sha256(blob).digest(),
        "size": size,
        "expires_at": expires_at,
        "path_token": derive_path_token(key),
    }


def open_bundle(blob, pointer):
    if len(blob) != pointer["size"]:
        raise VerifyError("served bundle is %d bytes, expected %d" % (len(blob), pointer["size"]))
    if not hmac.compare_digest(hashlib.sha256(blob).digest(), pointer["digest"]):
        raise VerifyError("served bundle sha256 does not match the pointer")
    if blob[:len(BUNDLE_MAGIC)] != BUNDLE_MAGIC:
        raise VerifyError("served bundle has a bad magic")
    if blob[len(BUNDLE_MAGIC)] != ENVELOPE_VERSION:
        raise VerifyError("served bundle version is not supported")
    offset = len(BUNDLE_MAGIC) + 1
    nonce = blob[offset:offset + NONCE_SIZE]
    if not hmac.compare_digest(nonce, pointer["nonce"]):
        raise VerifyError("served bundle nonce does not match the pointer")
    payload = blob[offset + NONCE_SIZE:]
    aad = bundle_aad(pointer["size"], pointer["expires_at"], pointer["kid"])
    plaintext = aead_decrypt(pointer["key"], nonce, payload, aad)
    return inflate_raw(plaintext, BUNDLE_TAR_MAX)


def pack_bundle(members):
    buffer = io.BytesIO()
    archive = tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT)
    for name in sorted(members):
        payload = members[name]
        if not MEMBER_PATTERN.match(name):
            raise HandoffError("bundle member %s is not on the allow list" % name)
        if len(payload) > BUNDLE_MEMBER_MAX:
            raise HandoffError("bundle member %s exceeds %d bytes" % (name, BUNDLE_MEMBER_MAX))
        info = tarfile.TarInfo(name)
        info.size = len(payload)
        info.mode = 0o600
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        info.mtime = 0
        info.type = tarfile.REGTYPE
        archive.addfile(info, io.BytesIO(payload))
    archive.close()
    return buffer.getvalue()


def index_bundle(tar_bytes):
    entries = []
    seen = set()
    try:
        archive = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
    except tarfile.TarError:
        raise HandoffError("bundle is not a readable tar archive")
    try:
        for info in archive:
            if len(entries) >= BUNDLE_MEMBER_COUNT_MAX:
                raise HandoffError("bundle carries more than %d members"
                                   % BUNDLE_MEMBER_COUNT_MAX)
            if info.type != tarfile.REGTYPE:
                raise HandoffError("bundle member %s is not a regular file" % info.name)
            name = info.name
            if not MEMBER_PATTERN.match(name):
                raise HandoffError("bundle member %s is not on the allow list" % name)
            if name in seen:
                raise HandoffError("bundle repeats member %s" % name)
            if info.size > BUNDLE_MEMBER_MAX:
                raise HandoffError("bundle member %s exceeds %d bytes" % (name,
                                                                          BUNDLE_MEMBER_MAX))
            seen.add(name)
            entries.append({"name": name, "size": info.size})
    finally:
        archive.close()
    if not entries:
        raise HandoffError("bundle carries no members")
    return entries


def read_bundle_member(tar_bytes, name):
    index_bundle(tar_bytes)
    archive = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
    try:
        try:
            info = archive.getmember(name)
        except KeyError:
            return None
        handle = archive.extractfile(info)
        if handle is None:
            return None
        return handle.read(BUNDLE_MEMBER_MAX + 1)
    finally:
        archive.close()


def _open_directory_nofollow(parent_fd, name, same_device):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        child = os.open(name, flags, dir_fd=parent_fd)
    except OSError as problem:
        if problem.errno == errno.ENOENT:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
            child = os.open(name, flags, dir_fd=parent_fd)
        else:
            raise HandoffError("refusing to traverse %s: %s" % (name, problem.strerror))
    info = os.fstat(child)
    if info.st_dev != same_device:
        os.close(child)
        raise HandoffError("refusing to cross a filesystem boundary at %s" % name)
    return child


def unpack_bundle(tar_bytes, target_dir):
    entries = index_bundle(tar_bytes)
    root_fd = os.open(target_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    device = os.fstat(root_fd).st_dev
    written = []
    try:
        archive = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
        try:
            for entry in entries:
                parts = entry["name"].split("/")
                parent_fd = root_fd
                opened = []
                for component in parts[:-1]:
                    parent_fd = _open_directory_nofollow(parent_fd, component, device)
                    opened.append(parent_fd)
                try:
                    handle = archive.extractfile(archive.getmember(entry["name"]))
                    payload = handle.read(BUNDLE_MEMBER_MAX + 1) if handle else b""
                    if len(payload) > BUNDLE_MEMBER_MAX:
                        raise HandoffError("bundle member %s exceeds the member cap"
                                           % entry["name"])
                    fd = os.open(parts[-1],
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=parent_fd)
                    try:
                        os.write(fd, payload)
                    finally:
                        os.close(fd)
                    written.append(entry["name"])
                finally:
                    for fd in reversed(opened):
                        os.close(fd)
        finally:
            archive.close()
    finally:
        os.close(root_fd)
    return written


def pick_lan_address():
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("10.255.255.255", 1))
        candidate = probe.getsockname()[0]
    except OSError:
        candidate = ""
    finally:
        probe.close()
    if is_private_literal_ip(candidate):
        return candidate
    raise HandoffError(
        "no private lan address was found on this machine; join the same wi-fi as the "
        "phone or pass --bind <private ip>"
    )


def resolve_bind_address(requested):
    if not requested or requested == "auto":
        return pick_lan_address()
    if requested in ("0.0.0.0", "::"):
        raise HandoffError("refusing to bind every interface, pass --bind <private ip>")
    return validate_pointer_ip(requested)


def _read_http_head(connection, deadline):
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        if len(buffer) > HTTP_HEADER_MAX:
            raise HandoffError("http head exceeds %d bytes" % HTTP_HEADER_MAX)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise HandoffError("http head timed out")
        connection.settimeout(remaining)
        chunk = connection.recv(4096)
        if not chunk:
            break
        buffer += chunk
    if b"\r\n\r\n" not in buffer:
        raise HandoffError("http head is truncated")
    head, rest = buffer.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise HandoffError("http request line is malformed")
    headers = {}
    for line in lines[1:]:
        if ":" not in line:
            raise HandoffError("http header line is malformed")
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    return parts[0], parts[1], headers, rest


def _recv_exact(connection, prefix, length, deadline):
    buffer = bytearray(prefix[:length])
    while len(buffer) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise HandoffError("http body timed out")
        connection.settimeout(remaining)
        chunk = connection.recv(min(65536, length - len(buffer)))
        if not chunk:
            raise HandoffError("http body is truncated")
        buffer += chunk
    return bytes(buffer)


def _normalize_diff_path(raw_path):
    cleaned = raw_path.strip()
    if cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2:
        cleaned = cleaned[1:-1]
    if cleaned in ("", "/dev/null"):
        return ""
    if cleaned.startswith("a/") or cleaned.startswith("b/"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _is_sensitive_diff_path(rel_path):
    if not rel_path:
        return False
    norm = rel_path.replace("\\", "/")
    parts = [part for part in norm.split("/") if part]
    if not parts:
        return False
    lower_parts = [part.lower() for part in parts]
    if any(part in SENSITIVE_DIFF_DIR_PARTS for part in lower_parts[:-1]):
        return True
    if len(lower_parts) >= 2 and lower_parts[0] == ".github" and lower_parts[1] == "workflows":
        return True
    base = lower_parts[-1]
    if base in SENSITIVE_DIFF_BASENAMES or base.endswith(".mk"):
        return True
    return False


def find_sensitive_diff_paths(patch_text):
    touched = set()
    for line in patch_text.splitlines():
        if line.startswith("diff --git "):
            tokens = line[len("diff --git "):].split()
            for token in tokens[:2]:
                rel = _normalize_diff_path(token)
                if _is_sensitive_diff_path(rel):
                    touched.add(rel)
        elif line.startswith("--- ") or line.startswith("+++ "):
            rel = _normalize_diff_path(line[4:].split("\t", 1)[0])
            if _is_sensitive_diff_path(rel):
                touched.add(rel)
        elif line.startswith("rename from ") or line.startswith("rename to "):
            rel = _normalize_diff_path(line.split(" ", 2)[2])
            if _is_sensitive_diff_path(rel):
                touched.add(rel)
    return sorted(touched)


def serve_bundle_once(blob, path_token, bind_ip, port, ttl, report=None, on_tick=None):
    listener = socket.socket(socket.AF_INET6 if ":" in bind_ip else socket.AF_INET,
                             socket.SOCK_STREAM)
    try:
        listener.bind((bind_ip, port))
        listener.listen(1)
        bound_port = listener.getsockname()[1]
        if report is not None:
            report(bound_port)
        deadline = time.monotonic() + ttl
        served = False
        invalid_probes = 0
        valid_attempts = 0
        while invalid_probes < HTTP_INVALID_PROBE_CAP and valid_attempts < 1:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            listener.settimeout(min(remaining, 0.2) if on_tick is not None else remaining)
            try:
                connection, _ = listener.accept()
            except (socket.timeout, TimeoutError):
                if on_tick is not None:
                    on_tick(max(0.0, deadline - time.monotonic()))
                    continue
                return False
            now = time.monotonic()
            head_deadline = min(deadline, now + HTTP_HEAD_TIMEOUT_SECONDS)
            body_deadline = min(deadline, now + HTTP_BODY_TIMEOUT_SECONDS)
            counted_valid = False
            try:
                method, path, _, _ = _read_http_head(connection, head_deadline)
                if method != "GET":
                    invalid_probes += 1
                    _write_http(connection, 405, b"", head_deadline)
                elif path != "/h/" + path_token:
                    invalid_probes += 1
                    _write_http(connection, 404, b"", head_deadline)
                elif served:
                    valid_attempts += 1
                    counted_valid = True
                    _write_http(connection, 410, b"", head_deadline)
                else:
                    valid_attempts += 1
                    counted_valid = True
                    _write_http(connection, 200, blob, body_deadline)
                    served = True
            except HandoffError:
                if not counted_valid:
                    invalid_probes += 1
            finally:
                connection.close()
            if served:
                return True
        return served
    finally:
        listener.close()


def open_uploaded_bundle(blob, key, nonce, expires_at, kid_hex):
    if len(blob) < len(BUNDLE_MAGIC) + 1 + NONCE_SIZE + TAG_SIZE:
        raise VerifyError("uploaded bundle is too short to carry an aead frame")
    if blob[:len(BUNDLE_MAGIC)] != BUNDLE_MAGIC:
        raise VerifyError("uploaded bundle has a bad magic")
    if blob[len(BUNDLE_MAGIC)] != ENVELOPE_VERSION:
        raise VerifyError("uploaded bundle version is not supported")
    offset = len(BUNDLE_MAGIC) + 1
    carried = blob[offset:offset + NONCE_SIZE]
    if not hmac.compare_digest(carried, nonce):
        raise VerifyError("uploaded bundle nonce does not match the published pointer")
    aad = bundle_aad(len(blob), expires_at, kid_hex)
    plaintext = aead_decrypt(key, nonce, blob[offset + NONCE_SIZE:], aad)
    return inflate_raw(plaintext, BUNDLE_TAR_MAX)


def receive_bundle_once(key, nonce, expires_at, kid_hex, bind_ip, port, ttl, report=None,
                        on_tick=None):
    path_token = derive_path_token(key)
    listener = socket.socket(socket.AF_INET6 if ":" in bind_ip else socket.AF_INET,
                             socket.SOCK_STREAM)
    try:
        listener.bind((bind_ip, port))
        listener.listen(1)
        if report is not None:
            report(listener.getsockname()[1])
        deadline = time.monotonic() + ttl
        upload_attempts = 0
        invalid_probes = 0
        while upload_attempts < HTTP_UPLOAD_REQUEST_CAP and invalid_probes < HTTP_INVALID_PROBE_CAP:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            listener.settimeout(min(remaining, 0.2) if on_tick is not None else remaining)
            try:
                connection, _ = listener.accept()
            except (socket.timeout, TimeoutError):
                if on_tick is not None:
                    on_tick(max(0.0, deadline - time.monotonic()))
                    continue
                return None
            now = time.monotonic()
            head_deadline = min(deadline, now + HTTP_HEAD_TIMEOUT_SECONDS)
            body_deadline = min(deadline, now + HTTP_BODY_TIMEOUT_SECONDS)
            counted_upload = False
            try:
                method, path, headers, rest = _read_http_head(connection, head_deadline)
                if method != "POST":
                    invalid_probes += 1
                    _write_http(connection, 405, b"", head_deadline)
                elif path != "/h/" + path_token:
                    invalid_probes += 1
                    _write_http(connection, 404, b"", head_deadline)
                else:
                    upload_attempts += 1
                    counted_upload = True
                    declared = headers.get("content-length", "")
                    if not declared.isdigit() or not 1 <= int(declared) <= BUNDLE_SERVED_MAX:
                        _write_http(connection, 400, b"", head_deadline)
                    else:
                        blob = _recv_exact(connection, rest, int(declared), body_deadline)
                        tar_bytes = open_uploaded_bundle(blob, key, nonce, expires_at, kid_hex)
                        _write_http(connection, 204, b"", body_deadline)
                        return tar_bytes
            except HandoffError:
                if not counted_upload:
                    invalid_probes += 1
                _write_http(connection, 400, b"", min(deadline, time.monotonic() + HTTP_HEAD_TIMEOUT_SECONDS))
            finally:
                connection.close()
        return None
    finally:
        listener.close()


def _write_http(connection, status, body, deadline=None):
    reason = {200: "OK", 204: "No Content", 400: "Bad Request", 404: "Not Found",
              405: "Method Not Allowed", 410: "Gone"}.get(status, "Error")
    head = "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n" \
           "Content-Type: application/octet-stream\r\nCache-Control: no-store\r\n\r\n" % (
               status, reason, len(body))
    try:
        if deadline is not None:
            connection.settimeout(max(0.05, deadline - time.monotonic()))
        connection.sendall(head.encode("ascii") + body)
    except OSError:
        pass


def fetch_bundle(pointer, timeout=10.0):
    family = socket.AF_INET6 if ":" in pointer["ip"] else socket.AF_INET
    connection = socket.socket(family, socket.SOCK_STREAM)
    deadline = time.monotonic() + timeout
    try:
        connection.settimeout(timeout)
        connection.connect((pointer["ip"], pointer["port"]))
        request = "GET /h/%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (
            derive_path_token(pointer["key"]), pointer["ip"])
        connection.sendall(request.encode("ascii"))
        buffer = b""
        while b"\r\n\r\n" not in buffer:
            if len(buffer) > HTTP_HEADER_MAX:
                raise HandoffError("http response head exceeds %d bytes" % HTTP_HEADER_MAX)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HandoffError("http response timed out", EXIT_TIMEOUT)
            connection.settimeout(remaining)
            chunk = connection.recv(4096)
            if not chunk:
                break
            buffer += chunk
        if b"\r\n\r\n" not in buffer:
            raise HandoffError("http response head is truncated")
        head, rest = buffer.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        if not lines[0].startswith("HTTP/1.1 200") and not lines[0].startswith("HTTP/1.0 200"):
            raise HandoffError("sender answered %s" % lines[0].strip())
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        if "transfer-encoding" in headers:
            raise HandoffError("sender used a chunked transfer encoding")
        declared = headers.get("content-length", "")
        if not declared.isdigit() or int(declared) != pointer["size"]:
            raise VerifyError("sender declared %r bytes instead of %d" % (declared,
                                                                         pointer["size"]))
        return _recv_exact(connection, rest, pointer["size"], deadline)
    finally:
        connection.close()


def upload_bundle(pointer, blob, timeout=10.0):
    family = socket.AF_INET6 if ":" in pointer["ip"] else socket.AF_INET
    connection = socket.socket(family, socket.SOCK_STREAM)
    try:
        connection.settimeout(timeout)
        connection.connect((pointer["ip"], pointer["port"]))
        head = "POST /h/%s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n" \
               "Connection: close\r\n\r\n" % (derive_path_token(pointer["key"]), pointer["ip"],
                                              len(blob))
        connection.sendall(head.encode("ascii") + blob)
        reply = connection.recv(512).decode("latin-1")
        if " 204" not in reply.split("\r\n")[0]:
            raise HandoffError("receiver answered %s" % reply.split("\r\n")[0].strip())
        return True
    finally:
        connection.close()


def gate_prose(text, field, allowed, redact):
    findings = [item for item in pockd_secrets.scan_text(text) if item.rule not in allowed]
    if not findings:
        return text, {}
    if not redact:
        raise SecretRefusal(
            "%s matches the secret scanner (%s); pass --redact or --allow-secret %s"
            % (field, findings[0].describe(), findings[0].rule)
        )
    cleaned, manifest = pockd_secrets.redact_text(text)
    remaining = [item for item in pockd_secrets.scan_text(cleaned) if item.rule not in allowed]
    if remaining:
        raise SecretRefusal("%s still matches the secret scanner after redaction" % field)
    return cleaned, manifest


def gate_literal(text, field, allowed):
    findings = [item for item in pockd_secrets.scan_text(text) if item.rule not in allowed]
    if findings:
        raise SecretRefusal(
            "%s matches the secret scanner (%s); a credential is never redacted out of a "
            "%s, strip it or pass --allow-secret %s"
            % (field, findings[0].describe(), field, findings[0].rule)
        )
    return text


def gate_brief(brief, allowed=(), redact=False):
    manifest = {}
    if brief.get("url"):
        gate_literal(brief["url"], "url", allowed)
    for field in ("title", "prompt"):
        if brief.get(field):
            brief[field], found = gate_prose(brief[field], field, allowed, redact)
            for name in found:
                manifest[name] = manifest.get(name, 0) + found[name]
    for field in ("done", "next"):
        items = brief.get(field)
        if not items:
            continue
        cleaned = []
        for item in items:
            text, found = gate_prose(item, field, allowed, redact)
            cleaned.append(text)
            for name in found:
                manifest[name] = manifest.get(name, 0) + found[name]
        brief[field] = cleaned
    return parse_brief(brief), manifest


def gate_diff(text, names, allowed=(), label="diff"):
    blocked = [entry for entry in pockd_secrets.scan_paths(names)
               if "secret-file" not in allowed]
    if blocked:
        raise SecretRefusal(
            "the %s touches %s, which the secret scanner never exports" % (label, blocked[0][0])
        )
    findings = [item for item in pockd_secrets.scan_text(text) if item.rule not in allowed]
    if findings:
        raise SecretRefusal(
            "the %s matches the secret scanner (%s); a %s is never redacted, drop the offending "
            "content or pass --allow-secret %s"
            % (label, findings[0].describe(), label, findings[0].rule)
        )
    return text


def open_image_file(path):
    opener = "open" if sys.platform == "darwin" else shutil.which("xdg-open")
    if not opener:
        return False, "no desktop opener found"
    try:
        subprocess.Popen(
            [opener, path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True, ""
    except OSError as problem:
        return False, str(problem)


def read_clipboard_text():
    commands = (
        [["pbpaste"]] if sys.platform == "darwin"
        else [["wl-paste", "-n"], ["xclip", "-selection", "clipboard", "-o"], ["xsel", "-ob"]]
    )
    for cmd in commands:
        if not shutil.which(cmd[0]):
            continue
        completed = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if completed.returncode == 0:
            return completed.stdout.decode("utf-8", "replace")
    raise HandoffError("cannot read clipboard on this host; pass the payload directly or via stdin")


def git_output(args, repo_dir, allow_failure=False):
    try:
        completed = subprocess.run(["git", "-C", repo_dir] + list(args),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    except FileNotFoundError:
        raise HandoffError("git is not installed")
    if completed.returncode != 0 and not allow_failure:
        detail = completed.stderr.decode("utf-8", "replace").strip().splitlines()
        raise HandoffError("git %s failed: %s" % (args[0], detail[0] if detail else "unknown"))
    return completed.returncode, completed.stdout.decode("utf-8", "replace")


def repo_snapshot(repo_dir, allow_non_git=False):
    code, top = git_output(["rev-parse", "--show-toplevel"], repo_dir, allow_failure=allow_non_git)
    top = top.strip() if code == 0 else ""
    if not top:
        if not allow_non_git:
            raise HandoffError("%s is not inside a git work tree" % repo_dir)
        resolved = os.path.abspath(repo_dir)
        if not os.path.isdir(resolved):
            raise HandoffError("%s is not a directory" % repo_dir)
        name = os.path.basename(resolved.rstrip("/")) or "workspace"
        if not REPO_PATTERN.match(name):
            name = re.sub(r"[^A-Za-z0-9._-]", "-", name)[:MAX_REPO] or "workspace"
        return {
            "top": resolved,
            "repo": name,
            "branch": "none",
            "commit": "",
            "dirty": False,
            "url": "",
            "is_git": False,
        }
    _, branch = git_output(["rev-parse", "--abbrev-ref", "HEAD"], repo_dir)
    _, commit = git_output(["rev-parse", "HEAD"], repo_dir, allow_failure=True)
    status_code, status = git_output(["status", "--porcelain"], repo_dir, allow_failure=True)
    remote_code, remote = git_output(["remote", "get-url", "origin"], repo_dir,
                                     allow_failure=True)
    name = os.path.basename(top.rstrip("/")) or "repo"
    if not REPO_PATTERN.match(name):
        name = re.sub(r"[^A-Za-z0-9._-]", "-", name)[:MAX_REPO] or "repo"
    url = remote.strip() if remote_code == 0 else ""
    if url and not (url.startswith("https://") or url.startswith("git@")):
        url = ""
    return {
        "top": top,
        "repo": name,
        "branch": branch.strip() or "HEAD",
        "commit": commit.strip() if COMMIT_PATTERN.match(commit.strip()) else "",
        "dirty": bool(status.strip()) if status_code == 0 else False,
        "url": url[:MAX_URL],
        "is_git": True,
    }


def collect_diff(repo_dir, staged=False):
    args = ["diff", "--binary", "--full-index", "--no-color"]
    if staged:
        args.append("--cached")
    args.append("HEAD")
    _, patch = git_output(args, repo_dir)
    _, listing = git_output(["diff", "--name-only", "--no-color"] +
                            (["--cached"] if staged else []) + ["HEAD"], repo_dir)
    names = [line.strip() for line in listing.splitlines() if line.strip()]
    return patch, names


def diffstat(patch):
    files = 0
    added = 0
    removed = 0
    for line in patch.splitlines():
        if line.startswith("diff --git "):
            files += 1
        elif line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return {"files": files, "added": added, "removed": removed}


def claude_projects_dir(home=None):
    return os.path.join(home or os.path.expanduser("~"), ".claude", "projects")


def compute_claude_slug(path):
    return re.sub(r"[^A-Za-z0-9]", "-", os.path.abspath(path))


CLAUDE_CWD_SCAN_LINES = 40


def find_claude_project_dir(target_path, home=None):
    root = claude_projects_dir(home)
    wanted = {os.path.abspath(target_path), os.path.realpath(target_path)}
    if not os.path.isdir(root):
        return None
    for name in sorted(os.listdir(root)):
        candidate = os.path.join(root, name)
        if not os.path.isdir(candidate):
            continue
        for entry in sorted(os.listdir(candidate)):
            if not entry.endswith(".jsonl"):
                continue
            try:
                with open(os.path.join(candidate, entry), "r", encoding="utf-8",
                          errors="replace") as handle:
                    seen = 0
                    for line in handle:
                        line = line.strip()
                        if not line:
                            continue
                        seen += 1
                        if seen > CLAUDE_CWD_SCAN_LINES:
                            break
                        try:
                            record = json.loads(line)
                        except ValueError:
                            break
                        if not isinstance(record, dict):
                            continue
                        cwd = record.get("cwd")
                        if isinstance(cwd, str) and cwd:
                            if cwd in wanted or os.path.realpath(cwd) in wanted:
                                return name
                            break
            except OSError:
                continue
    return None


def _is_clean_user_turn(line):
    try:
        record = json.loads(line)
    except ValueError:
        return False
    if not isinstance(record, dict) or record.get("type") != "user":
        return False
    message = record.get("message")
    if isinstance(message, dict):
        content = message.get("content")
        if isinstance(content, list) and any(
            isinstance(part, dict) and part.get("type") == "tool_result" for part in content
        ):
            return False
    return True


def trim_transcript_lines(lines, tail):
    if len(lines) <= tail:
        return list(lines)
    cut = len(lines) - tail
    chosen = cut
    for index in range(cut, len(lines)):
        if _is_clean_user_turn(lines[index]):
            chosen = index
            break
    sliced = list(lines[chosen:])
    if sliced:
        try:
            first = json.loads(sliced[0])
        except ValueError:
            first = None
        if isinstance(first, dict) and first.get("parentUuid") is not None:
            first["parentUuid"] = None
            sliced[0] = json.dumps(first, ensure_ascii=False, separators=(",", ":"))
    return sliced


def rewrite_transcript(text, old_prefix, new_prefix, new_session_id=""):
    rewritten = 0
    clean_old = old_prefix.rstrip("/") if old_prefix != "/" else "/"
    clean_new = new_prefix.rstrip("/") if new_prefix != "/" else "/"
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            out.append(line)
            continue
        try:
            record = json.loads(stripped)
        except ValueError:
            out.append(line)
            continue
        if not isinstance(record, dict):
            out.append(line)
            continue
        changed = False
        for key in ("cwd", "projectPath", "workspacePath", "originalCwd"):
            value = record.get(key)
            if isinstance(value, str) and (
                value == clean_old or value.startswith(clean_old + "/")
            ):
                record[key] = clean_new + value[len(clean_old):]
                changed = True
        if new_session_id and isinstance(record.get("sessionId"), str):
            record["sessionId"] = new_session_id
            changed = True
        if changed:
            rewritten += 1
            out.append(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
        else:
            out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") else ""), rewritten


def path_translation_note(old_prefix, new_prefix, rewritten):
    return (
        "\n## Path translation\n\n"
        "Paths in the imported transcript refer to `%s` on the sending machine; the same tree is "
        "`%s` here. %d transcript records had their structured path fields rewritten; prose and "
        "code blocks were left byte-identical, so translate any remaining reference yourself.\n"
        % (old_prefix, new_prefix, rewritten)
    )


def handoff_dir(home=None):
    base = os.path.join(home or os.path.expanduser("~"), HANDOFF_DIR_RELATIVE)
    os.makedirs(base, mode=0o700, exist_ok=True)
    os.chmod(base, 0o700)
    return base


def new_handoff_id():
    return secrets.token_bytes(HANDOFF_ID_SIZE).hex()


def validate_handoff_id(value):
    if not ID_PATTERN.match(value or ""):
        raise HandoffError("handoff id must be exactly 16 lower-case hex characters")
    return value


def handoff_path(identifier, suffix, home=None):
    validate_handoff_id(identifier)
    if suffix not in (".json", ".md", ".pkdz", ".patch", ".png"):
        raise HandoffError("unsupported handoff file suffix")
    return os.path.join(handoff_dir(home), identifier + suffix)


def write_handoff_file(identifier, suffix, payload, home=None):
    target = handoff_path(identifier, suffix, home)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    try:
        descriptor = os.open(target, flags, 0o600)
    except OSError as problem:
        raise HandoffError("cannot write %s: %s" % (target, problem.strerror))
    try:
        os.write(descriptor, payload if isinstance(payload, bytes)
                 else payload.encode("utf-8"))
    finally:
        os.close(descriptor)
    os.chmod(target, 0o600)
    return target


def read_handoff_file(identifier, suffix, home=None):
    target = handoff_path(identifier, suffix, home)
    try:
        descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as problem:
        raise HandoffError("cannot read %s: %s" % (target, problem.strerror))
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise HandoffError("handoff file %s is not a regular file" % target)
        if info.st_size > BUNDLE_SERVED_MAX:
            raise HandoffError("handoff file %s is larger than the transfer cap" % target)
        return os.read(descriptor, info.st_size)
    finally:
        os.close(descriptor)


def prune_handoff_dir(home=None, now=None):
    base = handoff_dir(home)
    cutoff = (now if now is not None else time.time()) - HANDOFF_TTL_SECONDS
    removed = []
    for name in sorted(os.listdir(base)):
        target = os.path.join(base, name)
        try:
            info = os.lstat(target)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        if info.st_mtime < cutoff:
            try:
                os.unlink(target)
                removed.append(name)
            except OSError:
                continue
    return removed


def refuse_root():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise HandoffError("pockd-handoff refuses to run as root")


def resolve_agent_binary(agent):
    if agent not in AGENTS:
        raise HandoffError("unknown agent %s" % agent)
    if agent == "shell":
        return None
    for directory in (os.environ.get("PATH") or "").split(os.pathsep):
        if not directory:
            continue
        candidate = os.path.join(directory, agent)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            info = os.stat(candidate)
            if stat.S_ISREG(info.st_mode):
                return candidate
    raise HandoffError("the %s binary is not on PATH" % agent)


WORK_ROOT = "work"


def resolve_target_directory(cwd_hint, home=None):
    base = os.path.join(home or os.path.expanduser("~"), WORK_ROOT)
    if cwd_hint:
        candidate = os.path.join(base, validate_cwd_hint(cwd_hint))
        if os.path.isdir(candidate):
            return candidate
    if os.path.isdir(base):
        return base
    return home or os.path.expanduser("~")


def is_git_worktree(path):
    if not os.path.isdir(path):
        return False
    code, _ = git_output(["rev-parse", "--show-toplevel"], path, allow_failure=True)
    return code == 0


def resolve_repo_directory(requested, repo_name, home=None, require_git=True):
    candidate = os.path.abspath(requested)
    if is_git_worktree(candidate):
        return candidate
    if repo_name and REPO_PATTERN.match(repo_name):
        fallback = os.path.join(home or os.path.expanduser("~"), WORK_ROOT, repo_name)
        if is_git_worktree(fallback):
            return fallback
        if not require_git and os.path.isdir(fallback):
            return fallback
    if not require_git:
        if os.path.isdir(candidate):
            return candidate
        return resolve_target_directory(repo_name or "", home)
    raise HandoffError(
        "%s is not a git work tree and no clone of %s was found under ~/%s"
        % (candidate, repo_name or "the bundle repo", WORK_ROOT)
    )


def build_launch_argv(agent, brief_path, prompt_mode="file", prompt_text="", resume_uuid=""):
    refuse_root()
    binary = resolve_agent_binary(agent)
    if binary is None:
        return None, []
    if prompt_mode not in ("file", "argv"):
        raise HandoffError("prompt mode must be file or argv")
    if resume_uuid:
        if agent != "claude":
            raise HandoffError("native resume is only supported for the claude agent")
        if not SESSION_UUID_PATTERN.match(resume_uuid):
            raise HandoffError("resume session id is not a plain uuid")
        return binary, [agent, "--resume", resume_uuid, RESUME_SENTENCE % brief_path]
    if prompt_mode == "argv":
        if prompt_text.startswith("-"):
            raise HandoffError(
                "a handoff prompt must not start with a dash in argv mode, it would reach "
                "%s as a command line flag" % agent
            )
        if not prompt_text.strip():
            raise HandoffError("a handoff prompt is empty, nothing to pass in argv mode")
        if agent in ("gemini", "agy"):
            return binary, [agent, "-i", prompt_text]
        return binary, [agent, prompt_text]
    if agent in ("gemini", "agy"):
        return binary, [agent, "-i", RESUME_SENTENCE % brief_path]
    return binary, [agent, RESUME_SENTENCE % brief_path]


def normalize_version(raw):
    text = (raw or "").strip()
    if text.startswith(("v", "V")):
        text = text[1:]
    return text


def compare_versions(left_raw, right_raw):
    left_clean = normalize_version(left_raw).split("+", 1)[0]
    right_clean = normalize_version(right_raw).split("+", 1)[0]
    left_main, _, left_pre = left_clean.partition("-")
    right_main, _, right_pre = right_clean.partition("-")
    left_parts = [int(p) if p.isdigit() else 0 for p in left_main.split(".")]
    right_parts = [int(p) if p.isdigit() else 0 for p in right_main.split(".")]
    width = max(len(left_parts), len(right_parts), 3)
    for index in range(width):
        l_val = left_parts[index] if index < len(left_parts) else 0
        r_val = right_parts[index] if index < len(right_parts) else 0
        if l_val != r_val:
            return -1 if l_val < r_val else 1
    if left_pre and not right_pre:
        return -1
    if not left_pre and right_pre:
        return 1
    if left_pre == right_pre:
        return 0
    left_ids = left_pre.split(".")
    right_ids = right_pre.split(".")
    for index in range(max(len(left_ids), len(right_ids))):
        if index >= len(left_ids):
            return -1
        if index >= len(right_ids):
            return 1
        l_id = left_ids[index]
        r_id = right_ids[index]
        l_num = int(l_id) if l_id.isdigit() else None
        r_num = int(r_id) if r_id.isdigit() else None
        if l_num is not None and r_num is not None:
            if l_num != r_num:
                return -1 if l_num < r_num else 1
        elif l_num is not None:
            return -1
        elif r_num is not None:
            return 1
        elif l_id != r_id:
            return -1 if l_id < r_id else 1
    return 0


def is_allowed_release_url(raw_url):
    if not isinstance(raw_url, str) or not raw_url:
        return False
    try:
        parsed = urllib.parse.urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None or port is not None:
        return False
    host = (parsed.hostname or "").lower()
    return host in UPDATE_ALLOWED_HOSTS


def parse_sha256sums(content):
    result = {}
    for raw_line in (content or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        digest = parts[0].lower()
        if len(digest) != 64 or not HEX_PATTERN.match(digest):
            continue
        name = parts[1].strip().lstrip("*").rsplit("/", 1)[-1]
        if name:
            result[name] = digest
    return result


def parse_github_releases(json_text, include_prereleases=False):
    try:
        items = json.loads(json_text)
    except ValueError:
        raise HandoffError("GitHub releases response is not valid json", EXIT_TRANSPORT)
    if not isinstance(items, list):
        raise HandoffError("GitHub releases response is not a list", EXIT_TRANSPORT)
    out = []
    for entry in items:
        if not isinstance(entry, dict) or entry.get("draft"):
            continue
        prerelease = bool(entry.get("prerelease", False))
        if prerelease and not include_prereleases:
            continue
        tag = str(entry.get("tag_name") or "").strip()
        if not tag:
            continue
        pyz_name = None
        pyz_url = None
        sums_url = None
        for asset in entry.get("assets") or ():
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "").strip()
            url = str(asset.get("browser_download_url") or "").strip()
            if not name or not is_allowed_release_url(url):
                continue
            lower = name.lower()
            if lower == "pockd-handoff.pyz" and pyz_url is None:
                pyz_name = name
                pyz_url = url
            elif lower in ("sha256sums", "sha256sums.txt"):
                sums_url = url
        out.append({
            "tag": tag,
            "version": normalize_version(tag),
            "prerelease": prerelease,
            "pyz_name": pyz_name,
            "pyz_url": pyz_url,
            "sums_url": sums_url,
        })
    out.sort(key=lambda item: _version_sort_key(item["version"]), reverse=True)
    return out


class _VersionSortKey:
    def __init__(self, version):
        self.version = version

    def __lt__(self, other):
        return compare_versions(self.version, other.version) < 0

    def __eq__(self, other):
        return compare_versions(self.version, other.version) == 0


def _version_sort_key(version):
    return _VersionSortKey(version)


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not is_allowed_release_url(resolved):
            raise HandoffError("refused redirect to disallowed host", EXIT_REJECTED)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def https_fetch_bytes(url, max_bytes, timeout=15.0, accept=None):
    if not is_allowed_release_url(url):
        raise HandoffError("refused release url %s" % url, EXIT_REJECTED)
    headers = {"User-Agent": "pockd-handoff/%s" % HANDOFF_VERSION}
    if accept:
        headers["Accept"] = accept
    opener = urllib.request.build_opener(_AllowlistedRedirectHandler())
    request = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(request, timeout=timeout) as response:
            final_url = response.geturl()
            if not is_allowed_release_url(final_url):
                raise HandoffError("refused final release url host", EXIT_REJECTED)
            chunks = []
            total = 0
            while True:
                piece = response.read(32768)
                if not piece:
                    break
                total += len(piece)
                if total > max_bytes:
                    raise HandoffError("downloaded release asset exceeds limit", EXIT_REJECTED)
                chunks.append(piece)
            return b"".join(chunks)
    except HandoffError:
        raise
    except urllib.error.HTTPError as error:
        raise HandoffError("HTTP %d from release server" % error.code, EXIT_TRANSPORT)
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise HandoffError("release download failed: %s" % error, EXIT_TRANSPORT)


def update_check_cache_path(home=None):
    base = os.path.join(home or os.path.expanduser("~"), ".cache", "pockd")
    os.makedirs(base, mode=0o700, exist_ok=True)
    return os.path.join(base, UPDATE_CHECK_FILE)


def has_tracked_changes(repo_dir):
    code, output = git_output(
        ["status", "--porcelain", "--untracked-files=no"], repo_dir, allow_failure=True
    )
    return code == 0 and bool(output.strip())


def try_auto_fetch_commit(repo_dir, commit, timeout=15):
    if not commit or not COMMIT_PATTERN.match(commit):
        return False
    code, _ = git_output(["cat-file", "-e", commit + "^{commit}"], repo_dir, allow_failure=True)
    if code == 0:
        return True
    try:
        fetch_env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        completed = subprocess.run(
            ["git", "-C", repo_dir, "fetch", "--no-tags", "origin"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=fetch_env,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if completed.returncode != 0:
        return False
    code, _ = git_output(["cat-file", "-e", commit + "^{commit}"], repo_dir, allow_failure=True)
    return code == 0


ALLOWED_SELF_SUBCOMMANDS = ("--version", "install-skill")


def run_self_subcommand(binary_path, subcommand, timeout=15):
    if subcommand not in ALLOWED_SELF_SUBCOMMANDS:
        raise HandoffError("unsupported self subcommand %s" % subcommand, EXIT_USAGE)
    try:
        completed = subprocess.run(
            [sys.executable, binary_path, subcommand],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
        return completed.returncode, completed.stdout, ""
    except (OSError, subprocess.SubprocessError) as error:
        return None, "", str(error)
