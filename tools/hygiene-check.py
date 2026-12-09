#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FORBIDDEN_PATTERNS = [
    (re.compile(r"PolyForm-Noncommercial", re.I), "forbidden non-commercial license marker"),
    (re.compile(r"/Users/[A-Za-z0-9._-]+/"), "local macOS home path"),
    (re.compile(r"/Volumes/mind_one"), "internal volume path"),
    (re.compile(r"\bmind_one\b"), "internal monorepo name"),
    (re.compile(r"\bTaiki\b|\btaiki\b"), "internal tracker reference"),
    (re.compile(r"\bthinboot\b|\bmboot-switchd\b|\bandroid-switcher\b|\bports/multiboot\b"), "unrelated private project reference"),
    (re.compile(r"\bMSV-\d+|\bPSIRT\b"), "embargoed security identifier"),
    (re.compile(r"org\.mindone\.linux|mindone-linuxd|mindone_linuxd|MINDONE_"), "legacy mindone identifier"),
    (re.compile(r"iasnezhkov@gmail\.com"), "personal email address"),
]

BINARY_EXTS = {".ttf", ".jar", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".pdf", ".zst", ".gz", ".xz"}
SELF_PATH = "tools/hygiene-check.py"


def list_files(root):
    try:
        out = subprocess.check_output(
            ["git", "-C", root, "ls-files", "--cached", "--others", "--exclude-standard"],
            text=True,
        )
        return [line for line in out.splitlines() if line]
    except subprocess.CalledProcessError:
        found = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in {".git", ".gradle", "build", "__pycache__"}]
            for name in filenames:
                found.append(os.path.relpath(os.path.join(dirpath, name), root))
        return found


def main():
    failures = []
    for rel in list_files(ROOT):
        if rel == SELF_PATH:
            continue
        full = os.path.join(ROOT, rel)
        if not os.path.isfile(full):
            continue
        if os.path.splitext(rel)[1].lower() in BINARY_EXTS:
            continue
        try:
            with open(full, "r", encoding="utf-8") as fh:
                content = fh.read()
        except UnicodeDecodeError:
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
