#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import hashlib
import importlib.util
import io
import os
import re
import sys
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DAEMON_DIR = os.path.dirname(SCRIPT_DIR)
ROOT_DIR = os.path.dirname(DAEMON_DIR)
BUILDER_PATH = os.path.join(ROOT_DIR, "tools", "build-handoff-pyz.py")
DEFAULT_OUTPUT = os.path.join(DAEMON_DIR, "HandoffHelperBundle.h")
BYTES_PER_LINE = 16

EXIT_OK = 0
EXIT_FAILED = 3


def load_builder():
    spec = importlib.util.spec_from_file_location("pockd_build_handoff_pyz", BUILDER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load %s" % BUILDER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def format_bytes(payload):
    lines = []
    for offset in range(0, len(payload), BYTES_PER_LINE):
        chunk = payload[offset : offset + BYTES_PER_LINE]
        row = ", ".join("0x%02x" % byte for byte in chunk)
        lines.append("    " + row + ",")
    return "\n".join(lines)


def render(payload):
    if not payload or not payload.startswith(b"#!/usr/bin/env python3\n"):
        raise RuntimeError("handoff zipapp must start with a python3 shebang")
    digest = hashlib.sha256(payload).hexdigest()
    size = len(payload)
    lines = [
        "// SPDX-FileCopyrightText: 2026 pockd Contributors",
        "// SPDX-License-Identifier: Apache-2.0",
        "#ifndef POCKD_HANDOFF_HELPER_BUNDLE_H",
        "#define POCKD_HANDOFF_HELPER_BUNDLE_H",
        "",
        "#include <cstddef>",
        "",
        "namespace pockd {",
        "",
        'inline constexpr const char* kHandoffHelperPath = "usr/local/bin/pockd-handoff";',
        'inline constexpr const char* kHandoffHelperSha256 = "%s";' % digest,
        "inline constexpr std::size_t kHandoffHelperBytes = %d;" % size,
        "",
        "inline constexpr unsigned char kHandoffHelperData[%d] = {" % size,
        format_bytes(payload),
        "};",
        "",
        "}",
        "",
        "#endif",
        "",
    ]
    return "\n".join(lines)


def extract_header_payload(text):
    sha_match = re.search(r'kHandoffHelperSha256\s*=\s*"([0-9a-f]{64})";', text)
    size_match = re.search(r"kHandoffHelperBytes\s*=\s*(\d+);", text)
    data_match = re.search(r"kHandoffHelperData\[\d+\]\s*=\s*\{(.*?)\};", text, re.DOTALL)
    if not sha_match or not size_match or not data_match:
        return None
    expected_sha = sha_match.group(1)
    expected_size = int(size_match.group(1))
    hex_bytes = re.findall(r"0x([0-9a-fA-F]{2})", data_match.group(1))
    payload = bytes(int(token, 16) for token in hex_bytes)
    if len(payload) != expected_size:
        return None
    if hashlib.sha256(payload).hexdigest() != expected_sha:
        return None
    return payload


def zipapp_contents(payload):
    prefix = b"#!/usr/bin/env python3\n"
    if not payload or not payload.startswith(prefix):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(payload[len(prefix) :]), "r") as zf:
            names = sorted(zf.namelist())
            return [(name, zf.read(name)) for name in names]
    except (zipfile.BadZipFile, OSError):
        return None


def header_matches_semantically(existing_text, expected_payload):
    if existing_text is None:
        return False
    existing_payload = extract_header_payload(existing_text)
    if existing_payload is None:
        return False
    existing_items = zipapp_contents(existing_payload)
    expected_items = zipapp_contents(expected_payload)
    return existing_items is not None and existing_items == expected_items


def main(argv):
    parser = argparse.ArgumentParser(
        prog="embed-handoff-helper.py",
        description="Generate daemon/HandoffHelperBundle.h from pockd-handoff sources.",
    )
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="fail instead of rewriting the header")
    arguments = parser.parse_args(argv)

    try:
        builder = load_builder()
        payload = builder.build_bytes()
        rendered = render(payload)
    except Exception as error:
        sys.stderr.write("embed-handoff-helper: %s\n" % error)
        return EXIT_FAILED

    existing = None
    if os.path.isfile(arguments.output):
        with open(arguments.output, "r", encoding="utf-8", newline="") as handle:
            existing = handle.read()
    if existing == rendered or (
        arguments.check and header_matches_semantically(existing, payload)
    ):
        sys.stdout.write(
            "embed-handoff-helper: %s is current\n" % os.path.basename(arguments.output)
        )
        return EXIT_OK
    if arguments.check:
        sys.stderr.write(
            "embed-handoff-helper: %s is stale, run daemon/tools/embed-handoff-helper.py\n"
            % os.path.basename(arguments.output)
        )
        return EXIT_FAILED
    with open(arguments.output, "w", encoding="utf-8", newline="") as handle:
        handle.write(rendered)
    sys.stdout.write("embed-handoff-helper: wrote %s\n" % os.path.basename(arguments.output))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
