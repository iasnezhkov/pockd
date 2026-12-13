#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "rootfs", "bin"))

import pockd_secrets

LOCAL_PATTERNS = [
    (re.compile(r"PolyForm-Noncommercial", re.I), "forbidden non-commercial license marker"),
    (re.compile(r"/Users/[A-Za-z0-9._-]+/"), "local macOS home path"),
    (re.compile(r"/Volumes/[A-Za-z0-9._-]+/"), "local macOS volume path"),
    (re.compile(r"/home/runner/[A-Za-z0-9._-]+/"), "CI runner absolute path"),
    (re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\"), "local Windows home path"),
]

FORBIDDEN_PATTERNS = LOCAL_PATTERNS + [
    (rule.pattern, "secret scanner rule %s: %s" % (rule.name, rule.reason))
    for rule in pockd_secrets.RULES
]

ARTIFACT_EXTS = {
    ".apk",
    ".img",
    ".zst",
    ".gz",
    ".xz",
}

FORBIDDEN_EXTS = ARTIFACT_EXTS | pockd_secrets.FORBIDDEN_SUFFIXES

FORBIDDEN_BASENAMES = pockd_secrets.FORBIDDEN_BASENAMES

BINARY_EXTS = {".ttf", ".jar", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".pdf"}
SELF_PATH = "tools/hygiene-check.py"


def list_files(root):
    try:
        out = subprocess.check_output(
            ["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        )
        return [entry.decode("utf-8", "surrogateescape") for entry in out.split(b"\x00") if entry]
    except (subprocess.CalledProcessError, FileNotFoundError):
        found = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in {".git", ".gradle", "build", "target", "__pycache__"}]
            for name in filenames:
                found.append(os.path.relpath(os.path.join(dirpath, name), root))
        return found


def main():
    failures = []
    root_real = os.path.realpath(ROOT)
    for rel in list_files(ROOT):
        if rel == SELF_PATH:
            continue
        full = os.path.join(ROOT, rel)
        base = os.path.basename(rel)
        ext = os.path.splitext(rel)[1].lower()
        if base.lower() in FORBIDDEN_BASENAMES or ext in FORBIDDEN_EXTS:
            failures.append(f"{rel}: forbidden secret or binary artifact in repository")
            continue
        if os.path.islink(full):
            target = os.path.realpath(full)
            if not (target == root_real or target.startswith(root_real + os.sep)):
                failures.append(f"{rel}: symlink escapes repository root")
            continue
        if not os.path.isfile(full):
            continue
        if ext in BINARY_EXTS:
            continue
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError as exc:
            failures.append(f"{rel}: unreadable file ({exc})")
            continue
        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern, reason in FORBIDDEN_PATTERNS:
                if pattern.search(line):
                    failures.append(f"{rel}:{lineno}: {reason}: {line.strip()[:120]}")
    if failures:
        sys.stderr.write("pockd hygiene check FAILED:\n")
        for item in failures[:50]:
            sys.stderr.write(f"  {item}\n")
        if len(failures) > 50:
            sys.stderr.write(f"  ... and {len(failures) - 50} more\n")
        return 1
    print("pockd hygiene check OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
