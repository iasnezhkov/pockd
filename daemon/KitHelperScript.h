// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
#ifndef POCKD_KIT_HELPER_SCRIPT_H
#define POCKD_KIT_HELPER_SCRIPT_H

#include <cstddef>

namespace pockd {

inline constexpr int kKitHelperVersion = 7;
inline constexpr const char* kKitHelperPath = "usr/local/bin/pockd-kit";
inline constexpr const char* kKitHelperSha256 = "07973a543e9eb4668a6a42dbb1808ed1fbc025d980bd27be64d8d157ec64e061";

inline constexpr const char* kKitHelperScript = R"POCKDKIT(#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import hashlib
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import time

HELPER_VERSION = 7
CATALOG_VERSION = 3
PROBE_SCHEMA = 1

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_FAILED = 3
EXIT_REFUSED = 4
EXIT_ABORTED = 5

ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{1,18}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
SHA512_PATTERN = re.compile(r"^[0-9a-f]{128}$")
CODEX_DIGEST_PATTERN = re.compile(r"^sha256:([0-9a-f]{64})$")
SEMVER_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?$")
VERSION_PATTERN = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$")
SAFE_HTTPS_URL_PATTERN = re.compile(r"^https://[^\s\x00-\x1f\x7f]+$")

METHOD_NPM_HOME = "npm-home"
METHOD_VENDOR_RELEASE = "vendor-release"
METHOD_NATIVE_TARBALL = "native-tarball"
METHOD_DISTRO_PACKAGES = "distro-packages"

VENDOR_KINDS = ("claude", "codex", "agy")

CLAUDE_RELEASES_BASE = "https://downloads.claude.ai/claude-code-releases"
CODEX_RELEASE_API = "https://api.github.com/repos/openai/codex/releases/latest"
CODEX_DOWNLOAD_PREFIX = "https://github.com/openai/codex/releases/download/"
CODEX_ASSET_NAME = "codex-aarch64-unknown-linux-musl.tar.gz"
CODEX_BINARY_MEMBER = "codex-aarch64-unknown-linux-musl"
AGY_MANIFEST_BASE = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests"
AGY_DOWNLOAD_PREFIX = "https://storage.googleapis.com/antigravity-public/antigravity-cli/"
AGY_BINARY_MEMBER = "antigravity"

GLOBAL_MIN_FREE_BYTES = 512 * 1024 * 1024
GLOBAL_MIN_FREE_INODES = 20000
NODE22_BOOTSTRAP_EXTRA_BYTES = 200 * 1024 * 1024

PINNED_NODE_MAJOR = 22
PINNED_NODE_VERSION = "22.24.0"
PINNED_NODE_TARBALL = "node-v%s-linux-arm64.tar.xz" % PINNED_NODE_VERSION
PINNED_NODE_URL = "https://nodejs.org/dist/v%s/%s" % (PINNED_NODE_VERSION, PINNED_NODE_TARBALL)
PINNED_NODE_SHA256 = "2c80687029b236cb3db838be270e061391b6cee0bf32ac9aa303a3f15c405152"

CONFIRM_GRACE_SECONDS = 1
METADATA_TIMEOUT_SECONDS = 60
DOWNLOAD_CONNECT_TIMEOUT_SECONDS = 30
DOWNLOAD_SPEED_LIMIT_BYTES = 10240
DOWNLOAD_SPEED_TIME_SECONDS = 60
DOWNLOAD_TIMEOUT_SECONDS = 1800
STEP_TIMEOUT_SECONDS = 1800
DEEP_PROBE_TIMEOUT_SECONDS = 5
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_TARBALL_BYTES = 256 * 1024 * 1024
MAX_VENDOR_TARBALL_BYTES = 384 * 1024 * 1024
MAX_BINARY_BYTES = 512 * 1024 * 1024
BRIDGE_SOCKET_DEFAULT = "/run/pockd/bridge.sock"
BRIDGE_SOCKET_ENV = "POCKD_BRIDGE_SOCK"
PROGRESS_TAG_PREFIX = "pockd-kit:progress:"
PROGRESS_THROTTLE_SECONDS = 0.6
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
BIDI_CONTROL_CODES = {
    0x061C,
    0x200E,
    0x200F,
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
}

PATH_BLOCK_BEGIN = "# >>> pockd path >>>"
PATH_BLOCK_END = "# <<< pockd path <<<"
PATH_BLOCK_BODY = (
    'case ":$PATH:" in *":$HOME/.local/bin:"*) ;; '
    '*) PATH="$HOME/.local/bin:$PATH" ;; esac\nexport PATH\n'
)

KITS = [
    {
        "id": "claude-code",
        "title": "Claude Code",
        "method": METHOD_VENDOR_RELEASE,
        "vendor": "claude",
        "binary": "claude",
        "version": "latest",
        "distros": ["debian", "alpine"],
        "requires_sudo": False,
        "min_free_bytes": 700 * 1024 * 1024,
        "min_free_inodes": 10000,
        "min_node_major": 0,
        "allow_scripts": False,
    },
    {
        "id": "codex",
        "title": "Codex CLI",
        "method": METHOD_VENDOR_RELEASE,
        "vendor": "codex",
        "binary": "codex",
        "version": "latest",
        "distros": ["debian", "alpine"],
        "requires_sudo": False,
        "min_free_bytes": 384 * 1024 * 1024,
        "min_free_inodes": 5000,
        "min_node_major": 0,
        "allow_scripts": False,
    },
    {
        "id": "agy",
        "title": "Antigravity CLI",
        "method": METHOD_VENDOR_RELEASE,
        "vendor": "agy",
        "binary": "agy",
        "version": "latest",
        "distros": ["debian", "alpine"],
        "requires_sudo": False,
        "min_free_bytes": 384 * 1024 * 1024,
        "min_free_inodes": 5000,
        "min_node_major": 0,
        "allow_scripts": False,
    },
    {
        "id": "zai-glm",
        "title": "Z.ai GLM Helper",
        "method": METHOD_NPM_HOME,
        "package": "@z_ai/coding-helper",
        "binary": "chelper",
        "version": "0.2.1",
        "distros": ["debian", "alpine"],
        "requires_sudo": False,
        "min_free_bytes": 200 * 1024 * 1024,
        "min_free_inodes": 15000,
        "min_node_major": 18,
        "allow_scripts": False,
    },
    {
        "id": "core-dev-stack",
        "title": "Core dev stack",
        "method": METHOD_DISTRO_PACKAGES,
        "binary": "cc",
        "version": "1",
        "distros": ["debian", "alpine"],
        "requires_sudo": True,
        "min_free_bytes": 1200 * 1024 * 1024,
        "min_free_inodes": 30000,
        "min_node_major": 0,
        "allow_scripts": False,
        "packages": {
            "debian": ["build-essential", "pkg-config"],
            "alpine": ["build-base", "pkgconf"],
        },
        "provides": ["cc", "make", "pkg-config"],
    },
]

VERIFIED_CORE_TOOLS = ["git", "rg", "tmux", "python3", "node", "npm", "curl", "jq"]

SYSTEM_BINARY_DIRECTORIES = ["/usr/bin", "/bin"]
_ACTIVE_PROGRESS = None
_LAST_ERROR = ""


def report(message):
    global _LAST_ERROR
    _LAST_ERROR = str(message)
    if _ACTIVE_PROGRESS is not None and _ACTIVE_PROGRESS.is_tty and _ACTIVE_PROGRESS.drawn_lines > 0:
        return
    try:
        sys.stderr.write("pockd-kit: %s\n" % message)
        sys.stderr.flush()
    except (BrokenPipeError, OSError):
        pass


def emit(message):
    try:
        sys.stdout.write("%s\n" % message)
        sys.stdout.flush()
    except (BrokenPipeError, OSError):
        pass


def format_size(num_bytes):
    value = float(max(0, num_bytes))
    if value >= 1024.0 * 1024.0 * 1024.0:
        return "%.2f GB" % (value / (1024.0 * 1024.0 * 1024.0))
    if value >= 1024.0 * 1024.0:
        return "%.1f MB" % (value / (1024.0 * 1024.0))
    if value >= 1024.0:
        return "%.0f KB" % (value / 1024.0)
    return "%d B" % int(value)


def format_duration(seconds):
    total = max(0, int(seconds))
    minutes, secs = divmod(total, 60)
    if minutes >= 60:
        hours, minutes = divmod(minutes, 60)
        return "%dh%02dm" % (hours, minutes)
    if minutes > 0:
        return "%02d:%02d" % (minutes, secs)
    return "%ds" % secs


def sanitize_bridge_text(value, max_bytes):
    text = ANSI_ESCAPE_RE.sub("", str(value or ""))
    out = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F) or code in BIDI_CONTROL_CODES:
            out.append(" ")
        else:
            out.append(ch)
    collapsed = " ".join("".join(out).split())
    encoded = collapsed.encode("utf-8")
    if len(encoded) <= max_bytes:
        return collapsed
    return encoded[:max_bytes].decode("utf-8", errors="ignore").rstrip()


def send_bridge_notify(title, body, tag):
    sock_path = os.environ.get(BRIDGE_SOCKET_ENV) or BRIDGE_SOCKET_DEFAULT
    if not sock_path or not os.path.exists(sock_path):
        return False
    clean_title = sanitize_bridge_text(title, 120) or "pockd-kit"
    clean_body = str(body or "")
    if len(clean_body.encode("utf-8")) > 500:
        clean_body = sanitize_bridge_text(clean_body, 500)
    clean_tag = str(tag)[:64]
    payload = (
        json.dumps(
            {"cmd": "notify", "title": clean_title, "body": clean_body, "tag": clean_tag},
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")
    conn = None
    try:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(0.25)
        conn.connect(sock_path)
        conn.sendall(payload)
        try:
            reply = conn.recv(256)
            return b'"ok":true' in reply
        except OSError:
            return False
    except OSError:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def parse_content_length(header_path):
    if not header_path or not os.path.isfile(header_path):
        return 0
    try:
        with open(header_path, "r", encoding="latin-1", errors="ignore") as handle:
            text = handle.read(65536)
    except OSError:
        return 0
    found = 0
    for line in text.splitlines():
        lowered = line.strip().lower()
        if lowered.startswith("content-length:"):
            value = lowered.split(":", 1)[1].strip()
            if value.isdigit():
                parsed = int(value)
                if 0 < parsed <= MAX_BINARY_BYTES:
                    found = parsed
    return found


SPINNER_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
ANSI_RESET = "\x1b[0m"
ANSI_BOLD = "\x1b[1m"
ANSI_DIM = "\x1b[2m"
ANSI_GREEN = "\x1b[32m"
ANSI_CYAN = "\x1b[36m"
ANSI_RED = "\x1b[31m"


def visible_trim(text, limit):
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit <= 1:
        return text[:limit]
    return text[: limit - 1] + "…"


def default_step_labels(entry, steps):
    method = entry["method"]
    if method == METHOD_VENDOR_RELEASE:
        return [
            "Fetch release manifest",
            "Download %s" % entry["title"],
            "Verify checksum",
            "Install binary & PATH",
        ]
    if method == METHOD_NATIVE_TARBALL:
        return [
            "Download %s" % entry["title"],
            "Verify checksum",
            "Extract & install binary",
        ]
    if method == METHOD_NPM_HOME:
        if any(step.get("bootstrap_node22") for step in steps):
            return [
                "Install Node.js %s" % PINNED_NODE_VERSION,
                "Install %s" % entry["title"],
            ]
        return ["Install %s" % entry["title"]]
    return [
        "Update package index",
        "Install %s" % entry["title"],
        "Clean package cache",
    ][: max(1, len(steps))]


class ProgressReporter:
    def __init__(self, kit_id, title, total_steps, step_labels=None, subtitle=""):
        self.kit_id = kit_id
        self.title = title
        self.subtitle = subtitle
        self.total_steps = max(1, int(total_steps))
        self.step = 0
        self.phase = "init"
        self.label = ""
        self.detail = ""
        self.expected_bytes = 0
        self.downloaded_bytes = 0
        self.speed_bps = 0
        self.download_active = False
        self.last_bridge_at = 0.0
        self.last_bridge_pct = -2
        self.bar_drawn = False
        self.is_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
        self.drawn_lines = 0
        self.cursor_hidden = False
        self.spinner_idx = 0
        self.tail_lines = []
        self.error_reason = ""
        self.finished = False
        self.failed = False
        labels = list(step_labels or ())
        self.steps = []
        for idx in range(self.total_steps):
            lbl = labels[idx] if idx < len(labels) else ("Step %d" % (idx + 1))
            self.steps.append({"label": lbl, "state": "pending", "detail": ""})

    def _term_cols(self):
        cols = None
        if os.environ.get("COLUMNS", "").isdigit():
            cols = int(os.environ["COLUMNS"])
        elif self.is_tty:
            try:
                cols = os.get_terminal_size(sys.stdout.fileno()).columns
            except (OSError, ValueError):
                cols = None
        if cols is None:
            try:
                cols = shutil.get_terminal_size((56, 24)).columns
            except OSError:
                cols = 56
        return max(20, min(120, cols))

    def _clear_bar(self):
        if self.bar_drawn and not self.is_tty:
            try:
                sys.stdout.write("\n")
                sys.stdout.flush()
            except (BrokenPipeError, OSError):
                pass
            self.bar_drawn = False

    def clear_download_bar(self):
        self._clear_bar()

    def suspend_live(self):
        if not self.is_tty:
            return
        if self.cursor_hidden:
            try:
                sys.stdout.write("\x1b[?25h")
                sys.stdout.flush()
            except (BrokenPipeError, OSError):
                pass
            self.cursor_hidden = False
        self.drawn_lines = 0

    def close(self):
        if self.is_tty and self.cursor_hidden:
            try:
                sys.stdout.write("\x1b[?25h")
                sys.stdout.flush()
            except (BrokenPipeError, OSError):
                pass
            self.cursor_hidden = False

    def _build_live_lines(self):
        cols = self._term_cols()
        max_w = cols - 1
        lines = []
        head = "pockd-kit · %s" % self.title
        if self.subtitle and len(head) + len(self.subtitle) + 4 <= max_w:
            lines.append(
                "%s%s%s  %s%s%s"
                % (ANSI_BOLD, head, ANSI_RESET, ANSI_DIM, self.subtitle, ANSI_RESET)
            )
        else:
            lines.append("%s%s%s" % (ANSI_BOLD, visible_trim(head, max_w), ANSI_RESET))

        spin = SPINNER_FRAMES[self.spinner_idx % len(SPINNER_FRAMES)]
        for idx, item in enumerate(self.steps):
            state = item["state"]
            lbl = item["label"]
            det = item["detail"]
            if state == "done":
                glyph = "%s✓%s" % (ANSI_GREEN, ANSI_RESET)
                text_style = ""
            elif state == "running":
                glyph = "%s%s%s" % (ANSI_CYAN, spin, ANSI_RESET)
                text_style = ANSI_BOLD
            elif state == "failed":
                glyph = "%s✕%s" % (ANSI_RED, ANSI_RESET)
                text_style = ANSI_RED
            else:
                glyph = "%s○%s" % (ANSI_DIM, ANSI_RESET)
                text_style = ANSI_DIM
            avail = max_w - 4
            if det and avail > 18:
                det_trim = visible_trim(det, min(22, avail // 2))
                lbl_trim = visible_trim(lbl, max(8, avail - len(det_trim) - 2))
                pad = max(2, avail - len(lbl_trim) - len(det_trim))
                lines.append(
                    "  %s %s%s%s%s%s%s%s"
                    % (glyph, text_style, lbl_trim, ANSI_RESET, " " * pad, ANSI_DIM, det_trim, ANSI_RESET)
                )
            else:
                lines.append(
                    "  %s %s%s%s" % (glyph, text_style, visible_trim(lbl, avail), ANSI_RESET)
                )
            if state == "running" and self.download_active and (idx + 1) == self.step:
                bar_w = max(10, min(22, max_w - 26))
                if self.expected_bytes > 0:
                    ratio = min(1.0, float(self.downloaded_bytes) / float(self.expected_bytes))
                    pct = int(ratio * 100)
                    filled = int(ratio * bar_w)
                    if filled >= bar_w:
                        bar = "━" * bar_w
                    else:
                        bar = "━" * filled + "╺" + "─" * max(0, bar_w - filled - 1)
                    eta = ""
                    if self.speed_bps > 0 and self.expected_bytes > self.downloaded_bytes:
                        eta = " · %s" % format_duration(
                            (self.expected_bytes - self.downloaded_bytes) / float(self.speed_bps)
                        )
                    stat_line = "%3d%% %s/%s" % (
                        pct,
                        format_size(self.downloaded_bytes),
                        format_size(self.expected_bytes),
                    )
                    lines.append(
                        "    %s%s%s %s"
                        % (ANSI_CYAN, bar, ANSI_RESET, visible_trim(stat_line, max(6, max_w - bar_w - 5)))
                    )
                    if self.speed_bps > 0:
                        speed_line = "%s/s%s" % (format_size(self.speed_bps), eta)
                        lines.append(
                            "    %s%s%s" % (ANSI_DIM, visible_trim(speed_line, max_w - 4), ANSI_RESET)
                        )
                elif self.downloaded_bytes > 0:
                    stat_line = "%s · %s/s" % (
                        format_size(self.downloaded_bytes),
                        format_size(self.speed_bps),
                    )
                    lines.append(
                        "    %s%s%s" % (ANSI_CYAN, visible_trim(stat_line, max_w - 4), ANSI_RESET)
                    )

        if not self.finished and not self.failed:
            for tail in self.tail_lines[-2:]:
                lines.append("  %s› %s%s" % (ANSI_DIM, visible_trim(tail, max_w - 4), ANSI_RESET))
            if not self.tail_lines:
                lines.append("  %sCtrl+C to cancel%s" % (ANSI_DIM, ANSI_RESET))
        elif self.failed and self.error_reason:
            lines.append(
                "  %s%s%s" % (ANSI_RED, visible_trim(self.error_reason, max_w - 2), ANSI_RESET)
            )
        return lines

    def _render_live(self, restore_cursor=False):
        if not self.is_tty:
            return
        lines = self._build_live_lines()
        buf = []
        if not restore_cursor and not self.cursor_hidden:
            buf.append("\x1b[?25l")
            self.cursor_hidden = True
        if self.drawn_lines > 0:
            buf.append("\x1b[%dA" % self.drawn_lines)
        for line in lines:
            buf.append("\r\x1b[2K" + line + "\n")
        extra = self.drawn_lines - len(lines)
        if extra > 0:
            for _ in range(extra):
                buf.append("\r\x1b[2K\n")
            buf.append("\x1b[%dA" % extra)
        if restore_cursor and self.cursor_hidden:
            buf.append("\x1b[?25h")
            self.cursor_hidden = False
        self.drawn_lines = len(lines)
        try:
            sys.stdout.write("".join(buf))
            sys.stdout.flush()
        except (BrokenPipeError, OSError):
            pass

    def tick_spinner(self):
        self.spinner_idx += 1
        self._render_live()

    def note_output(self, raw_line):
        cleaned = sanitize_bridge_text(raw_line, 120)
        if not cleaned:
            return
        self.tail_lines.append(cleaned)
        if len(self.tail_lines) > 20:
            self.tail_lines = self.tail_lines[-20:]
        self.spinner_idx += 1
        self._render_live()

    def _publish(self, state, detail="", force=False):
        now = time.monotonic()
        pct = -1
        if state == "done":
            pct = 100
        elif self.download_active and self.expected_bytes > 0:
            pct = min(100, max(0, int((self.downloaded_bytes * 100) // self.expected_bytes)))
        if not force and now - self.last_bridge_at < PROGRESS_THROTTLE_SECONDS:
            return
        self.last_bridge_at = now
        self.last_bridge_pct = pct
        clean_label = sanitize_bridge_text(self.label, 60)
        clean_detail = sanitize_bridge_text(detail or self.detail, 120)
        doc = {
            "v": 1,
            "s": self.step,
            "n": self.total_steps,
            "p": self.phase,
            "l": clean_label,
            "d": int(self.downloaded_bytes),
            "t": int(self.expected_bytes),
            "r": int(self.speed_bps),
            "pct": pct,
            "st": state,
            "m": clean_detail,
        }
        body = json.dumps(doc, separators=(",", ":"), ensure_ascii=True)
        while len(body.encode("utf-8")) > 480 and doc["m"]:
            doc["m"] = doc["m"][: max(0, len(doc["m"]) - 20)]
            body = json.dumps(doc, separators=(",", ":"), ensure_ascii=True)
        if len(body.encode("utf-8")) > 480:
            doc["l"] = doc["l"][:30]
            body = json.dumps(doc, separators=(",", ":"), ensure_ascii=True)
        send_bridge_notify(self.title, body, PROGRESS_TAG_PREFIX + self.kit_id)

    def begin_step(self, step_num, phase, label, detail="", expected_bytes=0, download=False):
        self._clear_bar()
        self.step = max(1, min(self.total_steps, int(step_num)))
        self.phase = phase
        self.label = label
        self.detail = detail
        self.expected_bytes = max(0, int(expected_bytes or 0))
        self.downloaded_bytes = 0
        self.speed_bps = 0
        self.download_active = bool(download)
        self.tail_lines = []
        for idx, item in enumerate(self.steps):
            if idx + 1 < self.step:
                item["state"] = "done"
            elif idx + 1 == self.step:
                item["label"] = label
                item["state"] = "running"
                item["detail"] = detail
            else:
                item["state"] = "pending"
        if self.is_tty:
            self._render_live()
        else:
            suffix = (" (%s)" % detail) if detail else ""
            if self.download_active and self.expected_bytes > 0 and not suffix:
                suffix = " (%s)" % format_size(self.expected_bytes)
            emit("  [%d/%d] %s%s" % (self.step, self.total_steps, self.label, suffix))
        self._publish("running", detail=detail, force=True)

    def update_download(self, downloaded, total, speed_bps):
        self.downloaded_bytes = max(0, int(downloaded))
        if total and total > 0:
            self.expected_bytes = int(total)
        self.speed_bps = max(0, int(speed_bps))
        self.spinner_idx += 1
        if self.is_tty:
            self._render_live()
        self._publish("running", force=False)

    def finish_step(self, summary=""):
        was_download = self.download_active
        final_bytes = self.downloaded_bytes
        final_total = self.expected_bytes
        self._clear_bar()
        self.download_active = False
        final_detail = summary
        if not final_detail and was_download and final_bytes > 0:
            final_detail = format_size(final_total or final_bytes)
        if 1 <= self.step <= len(self.steps):
            self.steps[self.step - 1]["state"] = "done"
            if final_detail:
                self.steps[self.step - 1]["detail"] = final_detail
        if self.is_tty:
            self._render_live()
        elif final_detail:
            emit("        ok · %s" % final_detail)
        self._publish("running", detail=final_detail or self.detail, force=True)

    def finish(self, version):
        self._clear_bar()
        self.download_active = False
        self.finished = True
        self.step = self.total_steps
        self.phase = "done"
        self.label = "Ready"
        for item in self.steps:
            item["state"] = "done"
        if self.is_tty:
            self._render_live(restore_cursor=True)
            self.close()
        self._publish("done", detail="v%s" % version if version else "ready", force=True)

    def fail(self, reason):
        self._clear_bar()
        self.download_active = False
        self.failed = True
        full_reason = str(reason or "install failed")
        self.error_reason = sanitize_bridge_text(full_reason, 140)
        if 1 <= self.step <= len(self.steps):
            self.steps[self.step - 1]["state"] = "failed"
        if self.is_tty:
            self._render_live(restore_cursor=True)
            self.close()
            try:
                sys.stderr.write("pockd-kit: %s\n" % full_reason)
                sys.stderr.flush()
            except (BrokenPipeError, OSError):
                pass
        self._publish("failed", detail=full_reason, force=True)


def active_progress():
    return _ACTIVE_PROGRESS


def detect_handoff_helper():
    for candidate in binary_candidates("pockd-handoff", system=True):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return True
    return False


def home_directory():
    value = os.environ.get("HOME") or ""
    if value.startswith("/"):
        return value
    return os.path.expanduser("~")


def local_prefix():
    return os.path.join(home_directory(), ".local")


def receipt_directory():
    return os.path.join(local_prefix(), "share", "pockd-kit")


def binary_candidates(name, system=False):
    home = home_directory()
    paths = [
        os.path.join(home, ".local", "bin", name),
        os.path.join(home, ".npm-global", "bin", name),
        os.path.join("/usr", "local", "bin", name),
    ]
    if system:
        for directory in SYSTEM_BINARY_DIRECTORIES:
            paths.append(os.path.join(directory, name))
    return paths


def system_owned_candidates(entry):
    return entry["method"] == METHOD_DISTRO_PACKAGES


def provided_binaries(entry):
    names = [entry["binary"]]
    for name in entry.get("provides") or []:
        if name not in names:
            names.append(name)
    return names


def resolve_provided_binary(name):
    for candidate in binary_candidates(name, system=True):
        if os.access(candidate, os.X_OK) and os.path.isfile(candidate):
            return candidate
    return None


def catalog_entry(kit_id):
    for entry in KITS:
        if entry["id"] == kit_id:
            return entry
    return None


def validate_catalog():
    seen = set()
    for entry in KITS:
        if not ID_PATTERN.match(entry["id"]) or entry["id"] in seen:
            return "catalog contains an invalid or duplicate id"
        seen.add(entry["id"])
        if entry["method"] not in (
            METHOD_NPM_HOME,
            METHOD_VENDOR_RELEASE,
            METHOD_NATIVE_TARBALL,
            METHOD_DISTRO_PACKAGES,
        ):
            return "catalog entry %s has an unknown method" % entry["id"]
        if not VERSION_PATTERN.match(entry["version"]):
            return "catalog entry %s has an invalid version" % entry["id"]
        if entry["method"] == METHOD_VENDOR_RELEASE and entry.get("vendor") not in VENDOR_KINDS:
            return "catalog entry %s has an unknown vendor" % entry["id"]
        for name in entry["distros"]:
            if name not in ("debian", "alpine"):
                return "catalog entry %s targets an unknown distro" % entry["id"]
        if entry["min_free_bytes"] <= 0 or entry["min_free_inodes"] <= 0:
            return "catalog entry %s has an empty space budget" % entry["id"]
        url = entry.get("url")
        if url is not None:
            if not url.startswith("https://"):
                return "catalog entry %s uses a non-https url" % entry["id"]
            if not SHA256_PATTERN.match(entry.get("sha256") or ""):
                return "catalog entry %s has no pinned sha256" % entry["id"]
    return None


def read_json_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    return document


def detect_distro_and_libc():
    manifest = read_json_file("/etc/pockd-rootfs.json")
    distro = ""
    libc = ""
    if manifest is not None:
        if isinstance(manifest.get("distro"), str):
            distro = manifest["distro"]
        if isinstance(manifest.get("libc"), str):
            libc = manifest["libc"]
    if not libc:
        libc = "musl" if os.path.exists("/lib/ld-musl-aarch64.so.1") else "glibc"
    if not distro:
        if os.path.exists("/etc/alpine-release"):
            distro = "alpine"
        elif os.path.exists("/etc/debian_version"):
            distro = "debian"
    return distro, libc


def node_runtime_root():
    return os.path.join(local_prefix(), "share", "pockd-node")


def detect_node_major():
    header_candidates = (
        os.path.join(node_runtime_root(), "current", "include", "node", "node_version.h"),
        "/usr/local/include/node/node_version.h",
        "/usr/include/node/node_version.h",
    )
    for path in header_candidates:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if line.startswith("#define NODE_MAJOR_VERSION"):
                        parts = line.split()
                        if len(parts) >= 3 and parts[2].isdigit():
                            return int(parts[2])
        except OSError:
            continue
    try:
        with open("/etc/pockd-packages.txt", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                lowered = line.strip().lower()
                if lowered.startswith("nodejs=") or lowered.startswith("nodejs-"):
                    digits = re.search(r"(\d+)", lowered[7:])
                    if digits is not None:
                        return int(digits.group(1))
    except OSError:
        pass
    return -1


def can_bootstrap_node22(entry, libc, node_major):
    return (
        entry["method"] == METHOD_NPM_HOME
        and libc == "glibc"
        and 20 <= node_major < PINNED_NODE_MAJOR
        and node_major < entry["min_node_major"] <= PINNED_NODE_MAJOR
    )


def detect_sudo_usable():
    nosuid = False
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) < 6:
                    continue
                if fields[4] != "/":
                    continue
                if "nosuid" in fields[5].split(","):
                    nosuid = True
    except OSError:
        pass
    if nosuid:
        return False
    for path in ("/usr/bin/sudo", "/bin/sudo"):
        try:
            info = os.stat(path)
        except OSError:
            continue
        if info.st_mode & stat.S_ISUID:
            return True
    return False


def filesystem_room():
    try:
        stats = os.statvfs("/")
    except OSError:
        return -1, -1
    return stats.f_bavail * stats.f_frsize, stats.f_favail


def npm_package_version(package):
    path = os.path.join(local_prefix(), "lib", "node_modules")
    for part in package.split("/"):
        path = os.path.join(path, part)
    document = read_json_file(os.path.join(path, "package.json"))
    if document is None:
        return None
    value = document.get("version")
    if isinstance(value, str) and VERSION_PATTERN.match(value):
        return value
    return None


def receipt_version(kit_id):
    document = read_json_file(os.path.join(receipt_directory(), "%s.json" % kit_id))
    if document is None:
        return None
    value = document.get("version")
    if isinstance(value, str) and VERSION_PATTERN.match(value):
        return value
    return None


def spawn_version(path):
    try:
        completed = subprocess.run(
            [path, "--version"],
            capture_output=True,
            text=True,
            timeout=DEEP_PROBE_TIMEOUT_SECONDS,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    for token in (completed.stdout or "").split():
        candidate = token.strip().lstrip("v")
        if VERSION_PATTERN.match(candidate) and any(ch.isdigit() for ch in candidate):
            return candidate
    return None


def symlink_version(path):
    if not os.path.islink(path):
        return None
    try:
        target = os.readlink(path)
    except OSError:
        return None
    parts = target.replace("\\", "/").split("/")
    for index, part in enumerate(parts):
        if part == "versions" and index + 1 < len(parts):
            candidate = parts[index + 1]
            if SEMVER_PATTERN.match(candidate):
                return candidate
    return None


def probe_kit(entry, deep):
    resolved = None
    for candidate in binary_candidates(entry["binary"], system=system_owned_candidates(entry)):
        if os.access(candidate, os.X_OK) and os.path.isfile(candidate):
            resolved = candidate
            break
    if resolved is None:
        return {"id": entry["id"], "installed": False}
    version = None
    source = None
    if entry["method"] == METHOD_NPM_HOME:
        version = npm_package_version(entry["package"])
        if version is not None:
            source = "package.json"
    elif entry.get("vendor") == "claude":
        version = symlink_version(resolved)
        if version is not None:
            source = "symlink"
    if version is None:
        version = receipt_version(entry["id"])
        if version is not None:
            source = "receipt"
    if version is None and deep:
        version = spawn_version(resolved)
        if version is not None:
            source = "spawn"
    record = {
        "id": entry["id"],
        "installed": True,
        "version": version,
        "method": entry["method"],
        "path": resolved,
    }
    if source is not None:
        record["source"] = source
    return record


def build_probe(deep):
    distro, libc = detect_distro_and_libc()
    free_bytes, free_inodes = filesystem_room()
    document = {
        "schema": PROBE_SCHEMA,
        "helper_version": HELPER_VERSION,
        "catalog_version": CATALOG_VERSION,
        "distro": distro,
        "libc": libc,
        "node_major": detect_node_major(),
        "npm_prefix": local_prefix(),
        "free_bytes": free_bytes,
        "free_inodes": free_inodes,
        "sudo_usable": detect_sudo_usable(),
        "handoff_helper": detect_handoff_helper(),
        "kits": [probe_kit(entry, deep) for entry in sorted(KITS, key=lambda item: item["id"])],
    }
    return document


def probe_line(deep):
    return json.dumps(build_probe(deep), separators=(",", ":"), sort_keys=True)


def quote_argv(argv):
    out = []
    for item in argv:
        if re.match(r"^[A-Za-z0-9_@%+=:,./-]+$", item):
            out.append(item)
        else:
            out.append("'" + item.replace("'", "'\\''") + "'")
    return " ".join(out)


def run_curl_monitored(argv, merged, progress):
    destination = argv[-2]
    header_path = None
    for index, token in enumerate(argv):
        if token == "--dump-header" and index + 1 < len(argv):
            header_path = argv[index + 1]
            break
    stderr_path = destination + ".stderr"
    stderr_handle = None
    proc = None
    try:
        try:
            stderr_handle = open(stderr_path, "wb")
            proc = subprocess.Popen(
                argv,
                env=merged,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr_handle,
            )
        except OSError as error:
            report("cannot run %s: %s" % (argv[0], error))
            return False
        finally:
            if stderr_handle is not None:
                try:
                    stderr_handle.close()
                except OSError:
                    pass
                stderr_handle = None
        started = time.monotonic()
        last_sample_time = started
        last_sample_bytes = 0
        smoothed_bps = 0.0
        total_bytes = progress.expected_bytes
        while True:
            code = proc.poll()
            try:
                current_bytes = os.path.getsize(destination)
            except OSError:
                current_bytes = 0
            if total_bytes <= 0 and header_path:
                total_bytes = parse_content_length(header_path)
            now = time.monotonic()
            dt = now - last_sample_time
            if dt >= 0.4:
                instant_bps = max(0.0, float(current_bytes - last_sample_bytes) / dt)
                if smoothed_bps <= 0.0:
                    smoothed_bps = instant_bps
                else:
                    smoothed_bps = smoothed_bps * 0.65 + instant_bps * 0.35
                last_sample_time = now
                last_sample_bytes = current_bytes
            if current_bytes > 0 or total_bytes > 0:
                elapsed = max(0.2, now - started)
                avg_bps = float(current_bytes) / elapsed
                shown_bps = smoothed_bps if smoothed_bps > 0.0 else avg_bps
                progress.update_download(current_bytes, total_bytes, int(shown_bps))
            else:
                progress.tick_spinner()
            if code is not None:
                break
            if now - started >= STEP_TIMEOUT_SECONDS:
                proc.kill()
                proc.wait()
                report("download timed out after %ds" % STEP_TIMEOUT_SECONDS)
                return False
            time.sleep(0.25)
        stderr_text = ""
        try:
            with open(stderr_path, "rb") as err_in:
                stderr_text = err_in.read(8192).decode("utf-8", errors="replace").strip()
        except OSError:
            stderr_text = ""
        if proc.returncode != 0:
            first_line = stderr_text.splitlines()[-1] if stderr_text else ""
            if first_line:
                report(first_line)
            else:
                report("download failed with exit %d: curl" % proc.returncode)
            return False
        try:
            final_bytes = os.path.getsize(destination)
        except OSError:
            final_bytes = 0
        if final_bytes > 0:
            elapsed = max(0.1, time.monotonic() - started)
            progress.update_download(
                final_bytes, total_bytes or final_bytes, int(final_bytes / elapsed)
            )
        return True
    except BaseException:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait()
            except OSError:
                pass
        raise
    finally:
        try:
            os.unlink(stderr_path)
        except OSError:
            pass


SUDO_NOISE_PREFIXES = (
    "sudo: unable to resolve host",
    "sudo: unable to send audit message",
)


def is_sudo_noise_line(line):
    lower = (line or "").strip().lower()
    return any(lower.startswith(prefix) for prefix in SUDO_NOISE_PREFIXES)


def sudo_is_noninteractive():
    try:
        completed = subprocess.run(
            ["sudo", "-n", "true"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=5,
        )
        return completed.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def run_step_live(argv, merged, progress):
    proc = None
    try:
        proc = subprocess.Popen(
            argv,
            env=merged,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
    except OSError as error:
        report("cannot run %s: %s" % (argv[0], error))
        return False
    started = time.monotonic()
    pending = b""
    captured = []
    stream = proc.stdout
    try:
        while True:
            now = time.monotonic()
            if now - started >= STEP_TIMEOUT_SECONDS:
                proc.kill()
                proc.wait()
                report("step timed out: %s" % argv[0])
                return False
            ready, _, _ = select.select([stream], [], [], 0.15)
            if ready:
                chunk = os.read(stream.fileno(), 4096)
                if not chunk:
                    break
                pending += chunk
                while b"\n" in pending or b"\r" in pending:
                    nl = pending.find(b"\n")
                    cr = pending.find(b"\r")
                    cut = nl if (nl >= 0 and (cr < 0 or nl < cr)) else cr
                    raw_line = pending[:cut].decode("utf-8", errors="replace")
                    pending = pending[cut + 1 :]
                    clean = sanitize_bridge_text(raw_line, 140)
                    if clean and not is_sudo_noise_line(clean):
                        captured.append(clean)
                        if len(captured) > 20:
                            captured = captured[-20:]
                        progress.note_output(clean)
            else:
                if proc.poll() is not None:
                    break
                progress.tick_spinner()
        if pending:
            clean = sanitize_bridge_text(pending.decode("utf-8", errors="replace"), 140)
            if clean and not is_sudo_noise_line(clean):
                captured.append(clean)
                progress.note_output(clean)
        proc.wait()
    except BaseException:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait()
            except OSError:
                pass
        raise
    finally:
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    if proc.returncode != 0:
        detail = captured[-1] if captured else ("step failed with exit %d: %s" % (proc.returncode, argv[0]))
        report(detail)
        return False
    return True


def run_step(argv, environment, interactive=False):
    progress = active_progress()
    merged = dict(os.environ)
    merged.update(environment or {})
    if (
        progress is not None
        and progress.download_active
        and len(argv) >= 3
        and argv[0] == "curl"
        and argv[-3] == "--output"
    ):
        return run_curl_monitored(argv, merged, progress)
    if progress is not None and progress.is_tty:
        if not interactive:
            return run_step_live(argv, merged, progress)
        if argv and argv[0] == "sudo" and sudo_is_noninteractive():
            noninteractive_argv = argv if (len(argv) > 1 and argv[1] == "-n") else ["sudo", "-n"] + list(argv[1:])
            return run_step_live(noninteractive_argv, merged, progress)
    if progress is not None and interactive:
        progress.suspend_live()
    if progress is None:
        emit("+ %s" % quote_argv(argv))
    try:
        completed = subprocess.run(
            argv,
            env=merged,
            check=False,
            timeout=STEP_TIMEOUT_SECONDS,
            stdin=None if interactive else subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        report("step timed out: %s" % argv[0])
        return False
    except OSError as error:
        report("cannot run %s: %s" % (argv[0], error))
        return False
    if completed.returncode != 0:
        report("step failed with exit %d: %s" % (completed.returncode, argv[0]))
        return False
    return True


def validate_https_url(url, required_prefix):
    if not isinstance(url, str) or not url.startswith(required_prefix):
        return None
    if not SAFE_HTTPS_URL_PATTERN.match(url):
        return None
    path_part = url.split("://", 1)[1].split("?", 1)[0].split("#", 1)[0]
    if ".." in path_part.split("/"):
        return None
    return url


def hash_file(path, algorithm):
    digest = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path):
    return hash_file(path, "sha256")


def sha512_file(path):
    return hash_file(path, "sha512")


def download_text(url, destination, headers=None, max_bytes=MAX_MANIFEST_BYTES):
    if not isinstance(url, str) or not url.startswith("https://"):
        report("refusing non-https url %s" % url)
        return None
    if not run_step(curl_argv(url, destination, headers=headers, metadata=True), {}):
        return None
    try:
        size = os.path.getsize(destination)
    except OSError as error:
        report("cannot read downloaded metadata: %s" % error)
        return None
    if size <= 0 or size > max_bytes:
        report("downloaded metadata size %d is outside 1..%d bytes" % (size, max_bytes))
        return None
    try:
        with open(destination, "r", encoding="utf-8", errors="strict") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError) as error:
        report("cannot decode downloaded metadata: %s" % error)
        return None


def download_verified(
    url,
    expected_digest,
    destination,
    algorithm="sha256",
    max_bytes=MAX_TARBALL_BYTES,
    expected_size=None,
    headers=None,
    verify_step_num=None,
):
    if not isinstance(url, str) or not url.startswith("https://"):
        report("refusing non-https url %s" % url)
        return False
    header_file = destination + ".headers"
    if not run_step(curl_argv(url, destination, headers=headers, dump_header=header_file), {}):
        try:
            os.unlink(header_file)
        except OSError:
            pass
        return False
    try:
        os.unlink(header_file)
    except OSError:
        pass
    progress = active_progress()
    if progress is not None:
        if verify_step_num is not None:
            progress.finish_step()
        else:
            progress.clear_download_bar()
    try:
        size = os.path.getsize(destination)
    except OSError as error:
        report("cannot read the downloaded artifact: %s" % error)
        return False
    if size <= 0 or size > max_bytes:
        report("downloaded artifact exceeds %d bytes" % max_bytes)
        return False
    if expected_size is not None and size != expected_size:
        report("downloaded artifact size %d does not match expected %d bytes" % (size, expected_size))
        return False
    if progress is not None and verify_step_num is not None:
        progress.begin_step(verify_step_num, "verify", "Verifying %s checksum" % algorithm.upper())
    actual = hash_file(destination, algorithm)
    if progress is None:
        emit("%s %s" % (algorithm, actual))
    if actual != expected_digest:
        report("checksum mismatch for %s (expected %s)" % (url, expected_digest))
        return False
    if progress is not None and verify_step_num is not None:
        progress.finish_step("%s %s..." % (algorithm, actual[:12]))
    return True


def download_pinned(url, digest, destination):
    return download_verified(
        url,
        digest,
        destination,
        algorithm="sha256",
        max_bytes=MAX_TARBALL_BYTES,
    )


def is_safe_member(name):
    if not name or name.startswith("/") or name.startswith("~"):
        return False
    parts = name.replace("\\", "/").split("/")
    return ".." not in parts and "" not in parts[:-1]


def extract_tarball(archive, target):
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            members = bundle.getmembers()
            for member in members:
                if not is_safe_member(member.name):
                    report("refusing archive member %s" % member.name)
                    return False
                if member.issym() or member.islnk():
                    report("refusing archive link member %s" % member.name)
                    return False
                if not (member.isfile() or member.isdir()):
                    report("refusing archive special member %s" % member.name)
                    return False
            if hasattr(tarfile, "data_filter"):
                bundle.extractall(target, members=members, filter="data")
            else:
                bundle.extractall(target, members=members)
    except (OSError, tarfile.TarError) as error:
        report("cannot extract %s: %s" % (archive, error))
        return False
    return True


def fresh_directory(path):
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path, exist_ok=True)
    return path


def staging_root(kit_id):
    return os.path.join(home_directory(), ".cache", "pockd", "kits", kit_id)


def ensure_path_block(extra_exports=None):
    home = home_directory()
    targets = [os.path.join(home, ".bashrc")]
    profile = os.path.join(home, ".bash_profile")
    if os.path.isfile(profile):
        targets.append(profile)
    else:
        targets.append(os.path.join(home, ".profile"))
    extra = ""
    if extra_exports:
        for key in sorted(extra_exports):
            extra += "export %s=%s\n" % (key, extra_exports[key])
    block = "%s\n%s%s%s\n" % (PATH_BLOCK_BEGIN, PATH_BLOCK_BODY, extra, PATH_BLOCK_END)
    written = []
    for path in targets:
        existing = ""
        if os.path.isfile(path) and not os.path.islink(path):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    existing = handle.read()
            except OSError as error:
                report("cannot read %s: %s" % (path, error))
                continue
        elif os.path.exists(path):
            report("refusing to edit non-regular file %s" % path)
            continue
        merged = merge_path_block(existing, block)
        if merged == existing:
            written.append(path)
            continue
        if not replace_file_atomically(path, merged):
            continue
        written.append(path)
    return written


def replace_file_atomically(path, content):
    temporary = path + ".pockd-tmp"
    descriptor = None
    try:
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            descriptor = None
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
        return True
    except OSError as error:
        report("cannot write %s: %s" % (path, error))
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        try:
            os.unlink(temporary)
        except OSError:
            pass
        return False


def merge_path_block(existing, block):
    begin = existing.find(PATH_BLOCK_BEGIN)
    if begin >= 0:
        end = existing.find(PATH_BLOCK_END, begin + len(PATH_BLOCK_BEGIN))
        if end >= 0:
            after = end + len(PATH_BLOCK_END)
            if after < len(existing) and existing[after] == "\n":
                after += 1
            return existing[:begin] + block + existing[after:]
    if not existing:
        return block
    separator = "" if existing.endswith("\n") else "\n"
    return existing + separator + block


def write_receipt(entry, version, url, digest, digest_alg="sha256"):
    directory = receipt_directory()
    try:
        os.makedirs(directory, exist_ok=True)
        payload = {
            "id": entry["id"],
            "version": version,
            "method": entry["method"],
            "sha256": (digest or "") if digest_alg == "sha256" else "",
            "url": url or "",
            "installed_at": int(time.time()),
        }
        if digest_alg == "sha512" and digest:
            payload["sha512"] = digest
        path = os.path.join(directory, "%s.json" % entry["id"])
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
        os.chmod(path, 0o644)
    except OSError as error:
        report("cannot write the install receipt: %s" % error)
        return False
    return True


def npm_environment(entry, libc):
    local_bin = os.path.join(local_prefix(), "bin")
    current_path = os.environ.get("PATH", "")
    merged_path = "%s:%s" % (local_bin, current_path) if current_path else local_bin
    environment = {
        "PATH": merged_path,
        "npm_config_prefix": local_prefix(),
        "npm_config_cache": os.path.join(home_directory(), ".cache", "npm"),
        "npm_config_update_notifier": "false",
    }
    if libc == "musl":
        for key, value in (entry.get("musl_env") or {}).items():
            environment[key] = value
    return environment


def curl_argv(url, destination, headers=None, metadata=False, dump_header=None):
    argv = [
        "curl",
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--connect-timeout",
        str(DOWNLOAD_CONNECT_TIMEOUT_SECONDS),
    ]
    if metadata:
        argv.extend(["--max-time", str(METADATA_TIMEOUT_SECONDS)])
    else:
        argv.extend([
            "--speed-limit",
            str(DOWNLOAD_SPEED_LIMIT_BYTES),
            "--speed-time",
            str(DOWNLOAD_SPEED_TIME_SECONDS),
            "--max-time",
            str(DOWNLOAD_TIMEOUT_SECONDS),
        ])
    for header in headers or ():
        argv.extend(["--header", header])
    if dump_header:
        argv.extend(["--dump-header", dump_header])
    argv.extend(["--output", destination, url])
    return argv


def parse_claude_version(raw_text):
    if not isinstance(raw_text, str):
        return None
    version = raw_text.strip()
    if not SEMVER_PATTERN.match(version):
        return None
    return version


def parse_claude_manifest(document, platform, expected_version):
    if not isinstance(document, dict):
        return None
    declared = document.get("version")
    if declared is not None and declared != expected_version:
        return None
    platforms = document.get("platforms")
    if not isinstance(platforms, dict):
        return None
    info = platforms.get(platform)
    if not isinstance(info, dict):
        return None
    checksum = info.get("checksum")
    if not isinstance(checksum, str) or not SHA256_PATTERN.match(checksum):
        return None
    size = info.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 < size <= MAX_BINARY_BYTES:
        return None
    binary_name = info.get("binary", "claude")
    if binary_name != "claude":
        return None
    return {"checksum": checksum, "size": size}


def parse_codex_release(document):
    if not isinstance(document, dict):
        return None
    tag = document.get("tag_name")
    if not isinstance(tag, str) or not tag:
        return None
    if tag.startswith("rust-v"):
        version = tag[len("rust-v"):]
    elif tag.startswith("v"):
        version = tag[1:]
    else:
        version = tag
    if not SEMVER_PATTERN.match(version):
        return None
    assets = document.get("assets")
    if not isinstance(assets, list):
        return None
    asset = None
    for item in assets:
        if isinstance(item, dict) and item.get("name") == CODEX_ASSET_NAME:
            asset = item
            break
    if asset is None:
        return None
    url = validate_https_url(asset.get("browser_download_url"), CODEX_DOWNLOAD_PREFIX)
    if url is None:
        return None
    digest_raw = asset.get("digest")
    if not isinstance(digest_raw, str):
        return None
    match = CODEX_DIGEST_PATTERN.match(digest_raw)
    if match is None:
        return None
    size = asset.get("size")
    if size is not None:
        if (
            isinstance(size, bool)
            or not isinstance(size, int)
            or not 0 < size <= MAX_VENDOR_TARBALL_BYTES
        ):
            return None
    return {"version": version, "url": url, "sha256": match.group(1), "size": size}


def parse_agy_manifest(document):
    if not isinstance(document, dict):
        return None
    version = document.get("version")
    if not isinstance(version, str) or not SEMVER_PATTERN.match(version):
        return None
    url = validate_https_url(document.get("url"), AGY_DOWNLOAD_PREFIX)
    if url is None:
        return None
    sha512 = document.get("sha512")
    if not isinstance(sha512, str) or not SHA512_PATTERN.match(sha512):
        return None
    return {"version": version, "url": url, "sha512": sha512}


def find_extracted_file(unpacked, filename):
    for directory, _folders, files in os.walk(unpacked):
        if filename in files:
            candidate = os.path.join(directory, filename)
            if not os.path.islink(candidate) and os.path.isfile(candidate):
                return candidate
    return None


def local_bin_environment():
    local_bin = os.path.join(local_prefix(), "bin")
    current_path = os.environ.get("PATH", "")
    merged_path = "%s:%s" % (local_bin, current_path) if current_path else local_bin
    return {
        "HOME": home_directory(),
        "PATH": merged_path,
    }


def plan_for(entry, distro, libc, node_major=-1):
    steps = []
    if entry["method"] == METHOD_NPM_HOME:
        if can_bootstrap_node22(entry, libc, node_major):
            stage = os.path.join(staging_root("node22"), "<attempt>", PINNED_NODE_TARBALL)
            target = os.path.join(node_runtime_root(), "v%s" % PINNED_NODE_VERSION)
            steps.append(
                {
                    "argv": curl_argv(PINNED_NODE_URL, stage),
                    "sudo": False,
                    "env": {},
                    "bootstrap_node22": True,
                }
            )
            steps.append(
                {
                    "argv": ["sha256sum", "--check", "pinned:%s" % PINNED_NODE_SHA256],
                    "sudo": False,
                    "env": {},
                    "bootstrap_node22": True,
                }
            )
            steps.append(
                {
                    "argv": [
                        "tar",
                        "-xJf",
                        stage,
                        "--strip-components=1",
                        "--no-same-owner",
                        "-C",
                        target,
                    ],
                    "sudo": False,
                    "env": {},
                    "bootstrap_node22": True,
                }
            )
        if libc == "musl" and entry.get("musl_packages"):
            steps.append(
                {
                    "argv": ["sudo", "apk", "add", "--no-cache"] + list(entry["musl_packages"]),
                    "sudo": True,
                    "env": {},
                }
            )
        scripts = "--ignore-scripts" if not entry["allow_scripts"] else "--foreground-scripts"
        npm_bin = (
            os.path.join(local_prefix(), "bin", "npm")
            if can_bootstrap_node22(entry, libc, node_major)
            else "npm"
        )
        steps.append(
            {
                "argv": [
                    npm_bin,
                    "install",
                    "--global",
                    scripts,
                    "--no-fund",
                    "--no-audit",
                    "%s@%s" % (entry["package"], entry["version"]),
                ],
                "sudo": False,
                "env": npm_environment(entry, libc),
            }
        )
    elif entry["method"] == METHOD_VENDOR_RELEASE:
        root = staging_root(entry["id"])
        attempt = os.path.join(root, "<attempt>")
        vendor = entry.get("vendor")
        if vendor == "claude":
            platform = "linux-arm64-musl" if libc == "musl" else "linux-arm64"
            staged = os.path.join(attempt, "claude")
            steps.append({
                "argv": curl_argv(CLAUDE_RELEASES_BASE + "/latest", os.path.join(attempt, "latest")),
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": curl_argv(
                    CLAUDE_RELEASES_BASE + "/<version>/manifest.json",
                    os.path.join(attempt, "manifest.json"),
                ),
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": curl_argv(
                    "%s/<version>/%s/claude" % (CLAUDE_RELEASES_BASE, platform),
                    staged,
                ),
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": ["sha256sum", "--check", "manifest:%s" % platform],
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": [staged, "install"],
                "sudo": False,
                "env": {},
            })
        elif vendor == "codex":
            archive = os.path.join(attempt, CODEX_ASSET_NAME)
            unpacked = os.path.join(attempt, "unpacked")
            steps.append({
                "argv": curl_argv(
                    CODEX_RELEASE_API,
                    os.path.join(attempt, "release.json"),
                    headers=["Accept: application/vnd.github+json"],
                ),
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": curl_argv(
                    CODEX_DOWNLOAD_PREFIX + "<tag>/" + CODEX_ASSET_NAME,
                    archive,
                ),
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": ["sha256sum", "--check", "release-digest:" + CODEX_ASSET_NAME],
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": ["tar", "-xzf", archive, "--no-same-owner", "-C", unpacked],
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": [
                    "install",
                    "-m",
                    "0755",
                    os.path.join(unpacked, CODEX_BINARY_MEMBER),
                    os.path.join(local_prefix(), "bin", entry["binary"]),
                ],
                "sudo": False,
                "env": {},
            })
        elif vendor == "agy":
            platform = "linux_arm64_musl" if libc == "musl" else "linux_arm64"
            archive = os.path.join(attempt, "artifact.tar.gz")
            unpacked = os.path.join(attempt, "unpacked")
            target_bin = os.path.join(local_prefix(), "bin", entry["binary"])
            steps.append({
                "argv": curl_argv(
                    "%s/%s.json" % (AGY_MANIFEST_BASE, platform),
                    os.path.join(attempt, "manifest.json"),
                ),
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": curl_argv(
                    "%s<version>/%s.tar.gz" % (AGY_DOWNLOAD_PREFIX, platform),
                    archive,
                ),
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": ["sha512sum", "--check", "manifest:%s" % platform],
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": ["tar", "-xzf", archive, "--no-same-owner", "-C", unpacked],
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": [
                    "install",
                    "-m",
                    "0755",
                    os.path.join(unpacked, AGY_BINARY_MEMBER),
                    target_bin,
                ],
                "sudo": False,
                "env": {},
            })
            steps.append({
                "argv": [target_bin, "install"],
                "sudo": False,
                "env": {},
            })
    elif entry["method"] == METHOD_NATIVE_TARBALL:
        root = staging_root(entry["id"])
        archive = os.path.join(root, "<attempt>", "artifact.tar.gz")
        unpacked = os.path.join(root, "<attempt>", "unpacked")
        steps.append({"argv": curl_argv(entry.get("url") or "", archive),
                      "sudo": False, "env": {}})
        steps.append({"argv": ["sha256sum", "--check", "pinned:%s" % (entry.get("sha256") or "")],
                      "sudo": False, "env": {}})
        steps.append({"argv": ["tar", "-xzf", archive, "--no-same-owner", "-C", unpacked],
                      "sudo": False, "env": {}})
        steps.append({"argv": ["install", "-m", "0755",
                               os.path.join(unpacked, entry["binary"]),
                               os.path.join(local_prefix(), "bin", entry["binary"])],
                      "sudo": False, "env": {}})
    elif entry["method"] == METHOD_DISTRO_PACKAGES:
        packages = list((entry.get("packages") or {}).get(distro) or [])
        if distro == "alpine":
            steps.append({"argv": ["sudo", "apk", "add", "--no-cache"] + packages,
                          "sudo": True, "env": {}})
        else:
            steps.append({"argv": ["sudo", "apt-get", "update"], "sudo": True, "env": {}})
            steps.append(
                {
                    "argv": ["sudo", "apt-get", "install", "--yes", "--no-install-recommends"]
                    + packages,
                    "sudo": True,
                    "env": {"DEBIAN_FRONTEND": "noninteractive"},
                }
            )
            steps.append({"argv": ["sudo", "apt-get", "clean"], "sudo": True, "env": {}})
    return steps


def preflight(entry, distro, libc, probe):
    if not entry["distros"]:
        return "%s has no verified installer for this image yet" % entry["title"]
    if distro and distro not in entry["distros"]:
        return "%s is not supported on %s" % (entry["title"], distro)
    if entry["method"] == METHOD_NPM_HOME and libc == "musl" and not entry.get("musl_packages"):
        if "alpine" not in entry["distros"]:
            return "%s needs glibc; this image is musl" % entry["title"]
    if entry["method"] == METHOD_NATIVE_TARBALL and not entry.get("url"):
        return "%s has no pinned artifact to verify" % entry["title"]
    node_major = probe["node_major"]
    if (
        entry["min_node_major"] > 0
        and 0 <= node_major < entry["min_node_major"]
        and not can_bootstrap_node22(entry, libc, node_major)
    ):
        return "%s needs Node.js %d or newer, found %d" % (
            entry["title"],
            entry["min_node_major"],
            node_major,
        )
    needs_sudo = entry["requires_sudo"] or (
        libc == "musl" and bool(entry.get("musl_packages"))
    )
    if needs_sudo and not probe["sudo_usable"]:
        return "%s needs sudo, which is disabled on this container" % entry["title"]
    free_bytes = probe["free_bytes"]
    free_inodes = probe["free_inodes"]
    if free_bytes < 0 or free_inodes < 0:
        return "cannot measure free space inside the container"
    extra_bytes = (
        NODE22_BOOTSTRAP_EXTRA_BYTES
        if can_bootstrap_node22(entry, libc, node_major)
        else 0
    )
    required_bytes = max(GLOBAL_MIN_FREE_BYTES, entry["min_free_bytes"] + extra_bytes)
    if free_bytes < required_bytes:
        return "not enough free space: %d MB free, %d MB required" % (
            free_bytes // (1024 * 1024),
            required_bytes // (1024 * 1024),
        )
    if free_inodes < GLOBAL_MIN_FREE_INODES or free_inodes < entry["min_free_inodes"]:
        return "not enough free inodes: %d available, %d required; expand rootfs.img" % (
            free_inodes,
            max(GLOBAL_MIN_FREE_INODES, entry["min_free_inodes"]),
        )
    return None


def confirm_sudo(steps):
    if not any(step["sudo"] for step in steps):
        return True
    emit("")
    emit("This kit runs the sudo steps above as root inside the container.")
    emit("Type y and press Enter to continue, anything else aborts.")
    try:
        answer = sys.stdin.readline()
    except (OSError, KeyboardInterrupt):
        return False
    return answer.strip().lower() in ("y", "yes")


def replace_symlink(target, link_path):
    temporary = link_path + ".pockd-link"
    try:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        os.symlink(target, temporary)
        os.replace(temporary, link_path)
        return True
    except OSError as error:
        report("cannot link %s: %s" % (link_path, error))
        try:
            os.unlink(temporary)
        except OSError:
            pass
        return False


def bootstrap_node22():
    arch = os.uname().machine
    if arch not in ("aarch64", "arm64"):
        report("pinned Node.js %s bootstrap requires arm64, found %s" % (PINNED_NODE_VERSION, arch))
        return False
    root = staging_root("node22")
    try:
        os.makedirs(root, exist_ok=True)
    except OSError as error:
        report("cannot create the Node.js staging directory: %s" % error)
        return False
    attempt = fresh_directory(os.path.join(root, str(int(time.time()))))
    archive = os.path.join(attempt, PINNED_NODE_TARBALL)
    if not download_pinned(PINNED_NODE_URL, PINNED_NODE_SHA256, archive):
        shutil.rmtree(attempt, ignore_errors=True)
        return False
    install_base = node_runtime_root()
    version_dir = os.path.join(install_base, "v%s" % PINNED_NODE_VERSION)
    staging_target = os.path.join(install_base, "v%s.pockd-tmp" % PINNED_NODE_VERSION)
    try:
        os.makedirs(install_base, exist_ok=True)
    except OSError as error:
        report("cannot create %s: %s" % (install_base, error))
        shutil.rmtree(attempt, ignore_errors=True)
        return False
    fresh_directory(staging_target)
    if not run_step(
        [
            "tar",
            "-xJf",
            archive,
            "--strip-components=1",
            "--no-same-owner",
            "-C",
            staging_target,
        ],
        {},
    ):
        shutil.rmtree(staging_target, ignore_errors=True)
        shutil.rmtree(attempt, ignore_errors=True)
        return False
    shutil.rmtree(attempt, ignore_errors=True)
    shutil.rmtree(version_dir, ignore_errors=True)
    try:
        os.replace(staging_target, version_dir)
    except OSError as error:
        report("cannot activate %s: %s" % (version_dir, error))
        shutil.rmtree(staging_target, ignore_errors=True)
        return False
    current_link = os.path.join(install_base, "current")
    if not replace_symlink("v%s" % PINNED_NODE_VERSION, current_link):
        return False
    bin_dir = os.path.join(local_prefix(), "bin")
    try:
        os.makedirs(bin_dir, exist_ok=True)
    except OSError as error:
        report("cannot create %s: %s" % (bin_dir, error))
        return False
    for tool in ("node", "npm", "npx"):
        tool_target = os.path.join(current_link, "bin", tool)
        if not os.path.exists(tool_target):
            report("Node.js archive missing bin/%s" % tool)
            return False
        if not replace_symlink(tool_target, os.path.join(bin_dir, tool)):
            return False
    progress = active_progress()
    if progress is None or not progress.is_tty:
        emit("Node.js %s ready in %s" % (PINNED_NODE_VERSION, bin_dir))
    return True


def install_npm_home(entry, steps):
    progress = active_progress()
    needs_node = any(step.get("bootstrap_node22") for step in steps)
    step_num = 1
    if needs_node:
        if progress is not None:
            progress.begin_step(
                step_num,
                "node",
                "Installing Node.js %s" % PINNED_NODE_VERSION,
                download=True,
            )
        if not bootstrap_node22():
            return None
        if progress is not None:
            progress.finish_step("Node.js %s" % PINNED_NODE_VERSION)
        step_num += 1
    if progress is not None:
        progress.begin_step(
            step_num,
            "install",
            "Installing %s" % entry["title"],
            detail="%s@%s" % (entry["package"], entry["version"]),
        )
    for step in steps:
        if step.get("bootstrap_node22"):
            continue
        if not run_step(step["argv"], step["env"], interactive=step["sudo"]):
            return None
    if progress is not None:
        progress.finish_step()
    shutil.rmtree(os.path.join(home_directory(), ".cache", "npm"), ignore_errors=True)
    version = npm_package_version(entry["package"]) or entry["version"]
    return version


def install_vendor_claude(entry, libc):
    progress = active_progress()
    platform = "linux-arm64-musl" if libc == "musl" else "linux-arm64"
    root = staging_root(entry["id"])
    try:
        os.makedirs(root, exist_ok=True)
    except OSError as error:
        report("cannot create the staging directory: %s" % error)
        return None
    attempt = fresh_directory(os.path.join(root, str(int(time.time()))))
    try:
        if progress is not None:
            progress.begin_step(1, "manifest", "Fetching release manifest")
        latest_raw = download_text(
            CLAUDE_RELEASES_BASE + "/latest",
            os.path.join(attempt, "latest"),
        )
        if latest_raw is None:
            return None
        version = parse_claude_version(latest_raw)
        if version is None:
            report("invalid Claude Code latest version response")
            return None
        manifest_url = "%s/%s/manifest.json" % (CLAUDE_RELEASES_BASE, version)
        manifest_raw = download_text(manifest_url, os.path.join(attempt, "manifest.json"))
        if manifest_raw is None:
            return None
        try:
            manifest_doc = json.loads(manifest_raw)
        except ValueError:
            report("Claude Code manifest is not valid json")
            return None
        meta = parse_claude_manifest(manifest_doc, platform, version)
        if meta is None:
            report("Claude Code manifest missing verified %s entry" % platform)
            return None
        if progress is not None:
            progress.finish_step("v%s (%s)" % (version, format_size(meta["size"])))
            progress.begin_step(
                2,
                "download",
                "Downloading %s" % entry["title"],
                detail="v%s" % version,
                expected_bytes=meta["size"],
                download=True,
            )
        binary_url = "%s/%s/%s/claude" % (CLAUDE_RELEASES_BASE, version, platform)
        staged_binary = os.path.join(attempt, "claude")
        if not download_verified(
            binary_url,
            meta["checksum"],
            staged_binary,
            algorithm="sha256",
            max_bytes=MAX_BINARY_BYTES,
            expected_size=meta["size"],
            verify_step_num=3,
        ):
            return None
        try:
            os.chmod(staged_binary, 0o755)
        except OSError as error:
            report("cannot chmod staged Claude Code binary: %s" % error)
            return None
        if progress is not None:
            progress.begin_step(4, "install", "Installing binary and PATH")
        if not run_step([staged_binary, "install"], local_bin_environment()):
            return None
        if progress is not None:
            progress.finish_step("v%s" % version)
        return version, binary_url, meta["checksum"], "sha256"
    finally:
        shutil.rmtree(attempt, ignore_errors=True)


def install_vendor_codex(entry):
    progress = active_progress()
    root = staging_root(entry["id"])
    try:
        os.makedirs(root, exist_ok=True)
    except OSError as error:
        report("cannot create the staging directory: %s" % error)
        return None
    attempt = fresh_directory(os.path.join(root, str(int(time.time()))))
    try:
        if progress is not None:
            progress.begin_step(1, "manifest", "Fetching release metadata")
        release_raw = download_text(
            CODEX_RELEASE_API,
            os.path.join(attempt, "release.json"),
            headers=["Accept: application/vnd.github+json"],
        )
        if release_raw is None:
            return None
        try:
            release_doc = json.loads(release_raw)
        except ValueError:
            report("Codex CLI release response is not valid json")
            return None
        meta = parse_codex_release(release_doc)
        if meta is None:
            report("Codex CLI release metadata missing verified arm64 asset or sha256 digest")
            return None
        if progress is not None:
            size_hint = (" (%s)" % format_size(meta["size"])) if meta.get("size") else ""
            progress.finish_step("v%s%s" % (meta["version"], size_hint))
            progress.begin_step(
                2,
                "download",
                "Downloading %s" % entry["title"],
                detail="v%s" % meta["version"],
                expected_bytes=meta.get("size") or 0,
                download=True,
            )
        archive = os.path.join(attempt, CODEX_ASSET_NAME)
        if not download_verified(
            meta["url"],
            meta["sha256"],
            archive,
            algorithm="sha256",
            max_bytes=MAX_VENDOR_TARBALL_BYTES,
            expected_size=meta["size"],
            verify_step_num=3,
        ):
            return None
        if progress is not None:
            progress.begin_step(4, "install", "Extracting and installing binary")
        unpacked = fresh_directory(os.path.join(attempt, "unpacked"))
        if not extract_tarball(archive, unpacked):
            return None
        located = find_extracted_file(unpacked, CODEX_BINARY_MEMBER)
        if located is None:
            report("the archive does not contain %s" % CODEX_BINARY_MEMBER)
            return None
        target_dir = os.path.join(local_prefix(), "bin")
        try:
            os.makedirs(target_dir, exist_ok=True)
        except OSError as error:
            report("cannot create %s: %s" % (target_dir, error))
            return None
        target_bin = os.path.join(target_dir, entry["binary"])
        if not run_step(["install", "-m", "0755", located, target_bin], {}):
            return None
        if progress is not None:
            progress.finish_step("v%s" % meta["version"])
        return meta["version"], meta["url"], meta["sha256"], "sha256"
    finally:
        shutil.rmtree(attempt, ignore_errors=True)


def install_vendor_agy(entry, libc):
    progress = active_progress()
    platform = "linux_arm64_musl" if libc == "musl" else "linux_arm64"
    root = staging_root(entry["id"])
    try:
        os.makedirs(root, exist_ok=True)
    except OSError as error:
        report("cannot create the staging directory: %s" % error)
        return None
    attempt = fresh_directory(os.path.join(root, str(int(time.time()))))
    try:
        if progress is not None:
            progress.begin_step(1, "manifest", "Fetching release manifest")
        manifest_url = "%s/%s.json" % (AGY_MANIFEST_BASE, platform)
        manifest_raw = download_text(manifest_url, os.path.join(attempt, "manifest.json"))
        if manifest_raw is None:
            return None
        try:
            manifest_doc = json.loads(manifest_raw)
        except ValueError:
            report("Antigravity CLI manifest is not valid json")
            return None
        meta = parse_agy_manifest(manifest_doc)
        if meta is None:
            report("Antigravity CLI manifest missing verified url or sha512 for %s" % platform)
            return None
        if progress is not None:
            progress.finish_step("v%s" % meta["version"])
            progress.begin_step(
                2,
                "download",
                "Downloading %s" % entry["title"],
                detail="v%s" % meta["version"],
                download=True,
            )
        archive = os.path.join(attempt, "artifact.tar.gz")
        if not download_verified(
            meta["url"],
            meta["sha512"],
            archive,
            algorithm="sha512",
            max_bytes=MAX_VENDOR_TARBALL_BYTES,
            verify_step_num=3,
        ):
            return None
        if progress is not None:
            progress.begin_step(4, "install", "Extracting and installing binary")
        unpacked = fresh_directory(os.path.join(attempt, "unpacked"))
        if not extract_tarball(archive, unpacked):
            return None
        located = find_extracted_file(unpacked, AGY_BINARY_MEMBER)
        if located is None:
            report("the archive does not contain %s" % AGY_BINARY_MEMBER)
            return None
        target_dir = os.path.join(local_prefix(), "bin")
        try:
            os.makedirs(target_dir, exist_ok=True)
        except OSError as error:
            report("cannot create %s: %s" % (target_dir, error))
            return None
        target_bin = os.path.join(target_dir, entry["binary"])
        if not run_step(["install", "-m", "0755", located, target_bin], {}):
            return None
        if not run_step([target_bin, "install"], local_bin_environment()):
            warn = (
                "Antigravity CLI post-install setup returned non-zero; binary installed at %s"
                % target_bin
            )
            report(warn)
            if progress is not None and progress.is_tty:
                progress.note_output(warn)
        if progress is not None:
            progress.finish_step("v%s" % meta["version"])
        return meta["version"], meta["url"], meta["sha512"], "sha512"
    finally:
        shutil.rmtree(attempt, ignore_errors=True)


def install_vendor_release(entry, libc):
    vendor = entry.get("vendor")
    if vendor == "claude":
        return install_vendor_claude(entry, libc)
    if vendor == "codex":
        return install_vendor_codex(entry)
    if vendor == "agy":
        return install_vendor_agy(entry, libc)
    report("unknown vendor release %s" % vendor)
    return None


def install_native_tarball(entry, _steps):
    progress = active_progress()
    root = staging_root(entry["id"])
    try:
        os.makedirs(root, exist_ok=True)
    except OSError as error:
        report("cannot create the staging directory: %s" % error)
        return None
    attempt = fresh_directory(os.path.join(root, str(int(time.time()))))
    try:
        if progress is not None:
            progress.begin_step(1, "download", "Downloading %s" % entry["title"], download=True)
        archive = os.path.join(attempt, "artifact.tar.gz")
        if not download_verified(
            entry["url"],
            entry["sha256"],
            archive,
            algorithm="sha256",
            max_bytes=MAX_TARBALL_BYTES,
            verify_step_num=2,
        ):
            return None
        if progress is not None:
            progress.begin_step(3, "install", "Extracting and installing binary")
        unpacked = fresh_directory(os.path.join(attempt, "unpacked"))
        if not extract_tarball(archive, unpacked):
            return None
        located = None
        for directory, _folders, files in os.walk(unpacked):
            if entry["binary"] in files:
                located = os.path.join(directory, entry["binary"])
                break
        if located is None:
            report("the archive does not contain %s" % entry["binary"])
            return None
        target_dir = os.path.join(local_prefix(), "bin")
        try:
            os.makedirs(target_dir, exist_ok=True)
        except OSError as error:
            report("cannot create %s: %s" % (target_dir, error))
            return None
        if not run_step(
            ["install", "-m", "0755", located, os.path.join(target_dir, entry["binary"])], {}
        ):
            return None
        if progress is not None:
            progress.finish_step()
        return entry["version"]
    finally:
        shutil.rmtree(attempt, ignore_errors=True)


def install_distro_packages(entry, steps):
    progress = active_progress()
    for index, step in enumerate(steps, start=1):
        if progress is not None:
            argv = step["argv"]
            label = "Installing distro packages"
            if "update" in argv:
                label = "Updating package index"
            elif "clean" in argv:
                label = "Cleaning package cache"
            progress.begin_step(index, "packages", label)
        if not run_step(step["argv"], step["env"], interactive=step["sudo"]):
            return None
        if progress is not None:
            progress.finish_step()
    missing = [
        name for name in provided_binaries(entry) if resolve_provided_binary(name) is None
    ]
    if missing:
        report("this kit did not deliver: %s" % " ".join(missing))
        return None
    absent = [tool for tool in VERIFIED_CORE_TOOLS if shutil.which(tool) is None]
    if absent:
        warn = "base tools this kit does not install are absent: %s" % " ".join(absent)
        report(warn)
        if progress is not None and progress.is_tty:
            progress.note_output(warn)
    return entry["version"]


def step_count_for(entry, steps):
    if entry["method"] == METHOD_VENDOR_RELEASE:
        return 4
    if entry["method"] == METHOD_NATIVE_TARBALL:
        return 3
    if entry["method"] == METHOD_NPM_HOME:
        return 2 if any(step.get("bootstrap_node22") for step in steps) else 1
    return max(1, len(steps))


def announce_done(entry, version):
    body = (
        "build tools ready - run '%s' or 'make'" % entry["binary"]
        if entry["method"] == METHOD_DISTRO_PACKAGES
        else "v%s ready - run '%s'" % (version, entry["binary"])
    )
    argv = [
        "notify-android",
        "%s installed" % entry["title"],
        body,
        "--tag",
        "pockd-kit:done:%s" % entry["id"],
    ]
    if shutil.which(argv[0]) is None:
        return
    try:
        subprocess.run(
            argv,
            check=False,
            timeout=DEEP_PROBE_TIMEOUT_SECONDS,
            stdin=subprocess.DEVNULL,
            capture_output=True,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def announce_failed(entry, detail=""):
    raw_reason = detail or _LAST_ERROR or ("open tab kit-%s to inspect the error" % entry["id"])
    reason = sanitize_bridge_text(raw_reason, 240) or ("open tab kit-%s to inspect the error" % entry["id"])
    title = sanitize_bridge_text("%s install failed" % entry["title"], 120)
    tag = "pockd-kit:fail:%s" % entry["id"]
    argv = [
        "notify-android",
        "--quiet",
        "--tag",
        tag,
        "--body=" + reason,
        "--",
        title,
    ]
    if shutil.which(argv[0]) is not None:
        try:
            result = subprocess.run(
                argv,
                check=False,
                timeout=DEEP_PROBE_TIMEOUT_SECONDS,
                stdin=subprocess.DEVNULL,
                capture_output=True,
            )
            if result.returncode == 0:
                return
        except (OSError, subprocess.SubprocessError):
            pass
    send_bridge_notify(title, reason, tag)


def command_install(arguments):
    global _ACTIVE_PROGRESS, _LAST_ERROR
    _LAST_ERROR = ""
    entry = catalog_entry(arguments.kit)
    if entry is None:
        report("unknown kit %s" % arguments.kit)
        return EXIT_USAGE
    distro, libc = detect_distro_and_libc()
    probe = build_probe(False)
    refusal = preflight(entry, distro, libc, probe)
    if refusal is not None:
        report(refusal)
        announce_failed(entry, refusal)
        return EXIT_REFUSED
    steps = plan_for(entry, distro, libc, probe["node_major"])
    if not steps:
        reason = "%s has no install plan for %s" % (entry["title"], distro or "this image")
        report(reason)
        announce_failed(entry, reason)
        return EXIT_REFUSED

    if not arguments.confirmed:
        emit("pockd-kit %s - install plan for %s" % (HELPER_VERSION, entry["title"]))
        emit("user: %s (uid %d) - prefix: %s" % (os.environ.get("USER", "pockd"), os.getuid(),
                                                 local_prefix()))
        emit("image: %s (%s) - free %d MB, %d inodes" % (distro or "unknown", libc,
                                                         probe["free_bytes"] // (1024 * 1024),
                                                         probe["free_inodes"]))
        emit("")
        for step in steps:
            emit("  %s" % quote_argv(step["argv"]))
        emit("")
        emit("Re-run with --confirmed to execute this plan.")
        return EXIT_OK

    subtitle = "%s (%s) · %s free" % (
        distro or "linux",
        libc,
        format_size(probe["free_bytes"]),
    )
    has_sudo = any(step["sudo"] for step in steps)
    if not getattr(sys.stdout, "isatty", lambda: False)() or has_sudo:
        emit("")
        emit("pockd-kit · Installing %s" % entry["title"])
        emit("  %s · Ctrl+C to cancel" % subtitle)
        if has_sudo:
            for step in steps:
                if step["sudo"]:
                    emit("  %s" % quote_argv(step["argv"]))
        emit("")
    try:
        time.sleep(CONFIRM_GRACE_SECONDS)
    except KeyboardInterrupt:
        report("aborted before the first step")
        announce_failed(entry, "cancelled")
        return EXIT_ABORTED
    if not confirm_sudo(steps):
        report("aborted at the sudo confirmation")
        announce_failed(entry, "cancelled at sudo")
        return EXIT_ABORTED

    resolved_url = entry.get("url")
    resolved_digest = entry.get("sha256")
    digest_alg = "sha256"
    labels = default_step_labels(entry, steps)
    progress = ProgressReporter(
        entry["id"],
        entry["title"],
        step_count_for(entry, steps),
        step_labels=labels,
        subtitle=subtitle,
    )
    _ACTIVE_PROGRESS = progress
    prev_handlers = {}

    def _on_term_signal(_signum, _frame):
        progress.close()
        raise KeyboardInterrupt()

    for sig in (signal.SIGTERM, signal.SIGHUP):
        try:
            prev_handlers[sig] = signal.signal(sig, _on_term_signal)
        except (OSError, ValueError):
            pass
    try:
        if entry["method"] == METHOD_NPM_HOME:
            version = install_npm_home(entry, steps)
        elif entry["method"] == METHOD_VENDOR_RELEASE:
            outcome = install_vendor_release(entry, libc)
            if outcome is None:
                version = None
            else:
                version, resolved_url, resolved_digest, digest_alg = outcome
        elif entry["method"] == METHOD_NATIVE_TARBALL:
            version = install_native_tarball(entry, steps)
        else:
            version = install_distro_packages(entry, steps)
    except KeyboardInterrupt:
        report("aborted by Ctrl+C")
        progress.fail("cancelled")
        announce_failed(entry, "cancelled")
        return EXIT_ABORTED
    finally:
        for sig, prev in prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
        progress.close()
        _ACTIVE_PROGRESS = None
    if version is None:
        progress.fail(_LAST_ERROR or "install failed")
        announce_failed(entry, _LAST_ERROR)
        return EXIT_FAILED

    if not write_receipt(entry, version, resolved_url, resolved_digest, digest_alg):
        progress.fail(_LAST_ERROR or "failed to write receipt")
        announce_failed(entry, _LAST_ERROR)
        return EXIT_FAILED
    extra_exports = entry.get("musl_env") if libc == "musl" and entry.get("musl_env") else None
    ensure_path_block(extra_exports)
    resolved = None
    for candidate in binary_candidates(entry["binary"], system=system_owned_candidates(entry)):
        if os.access(candidate, os.X_OK):
            resolved = candidate
            break
    progress.finish(version)
    emit("")
    emit("%s %s ready" % (entry["title"], version))
    if resolved is not None:
        emit("  binary: %s" % resolved)
    emit("  run '%s' to start" % entry["binary"])
    announce_done(entry, version)
    return EXIT_OK


def command_probe(arguments):
    emit(probe_line(arguments.deep))
    return EXIT_OK


def command_list(_arguments):
    for entry in sorted(KITS, key=lambda item: item["id"]):
        emit("%-16s %-16s %s" % (entry["id"], entry["method"], entry["title"]))
    return EXIT_OK


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pockd-kit",
        description="Install and inspect curated pockd agent and dev kits.",
    )
    subparsers = parser.add_subparsers(dest="command")

    probe = subparsers.add_parser("probe", help="print a single line of kit status json")
    probe.add_argument("--json", action="store_true", help="accepted for symmetry, always json")
    probe.add_argument("--deep", action="store_true", help="also run <binary> --version")
    probe.set_defaults(handler=command_probe)

    install = subparsers.add_parser("install", help="print and optionally run an install plan")
    install.add_argument("kit")
    install.add_argument("--confirmed", action="store_true", help="execute the printed plan")
    install.set_defaults(handler=command_install)

    listing = subparsers.add_parser("list", help="list catalog ids")
    listing.set_defaults(handler=command_list)
    return parser


def main(argv):
    problem = validate_catalog()
    if problem is not None:
        report(problem)
        return EXIT_FAILED
    parser = build_parser()
    arguments = parser.parse_args(argv)
    handler = getattr(arguments, "handler", None)
    if handler is None:
        parser.print_usage(sys.stderr)
        return EXIT_USAGE
    return handler(arguments)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
)POCKDKIT";

inline constexpr std::size_t kKitHelperScriptBytes = 93447;

}

#endif
