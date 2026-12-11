#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import hashlib
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DAEMON_DIR = os.path.dirname(SCRIPT_DIR)
ROOT_DIR = os.path.dirname(DAEMON_DIR)
DEFAULT_BIN_DIR = os.path.join(ROOT_DIR, "rootfs", "bin")
DEFAULT_OUTPUT = os.path.join(DAEMON_DIR, "BridgeHelperBundle.h")
DELIMITER = "POCKDBRIDGE"

BRIDGE_HELPERS = (
    ("pockd_bridge.py", 0o644),
    ("open-url", 0o755),
    ("notify-android", 0o755),
    ("ask-android", 0o755),
    ("keep-awake", 0o755),
    ("xdg-open", 0o755),
)

EXIT_OK = 0
EXIT_FAILED = 3


def render(entries):
    if not entries:
        raise RuntimeError("bridge helper list must not be empty")
    closing = ")" + DELIMITER + '"'
    max_bytes = 0
    rendered_entries = []
    for name, mode, body in entries:
        if not body:
            raise RuntimeError("bridge helper %s is empty" % name)
        if "\r" in body:
            raise RuntimeError("bridge helper %s must use unix line endings" % name)
        if closing in body:
            raise RuntimeError(
                "bridge helper %s collides with the raw string delimiter" % name
            )
        raw = body.encode("utf-8")
        size = len(raw)
        if size > max_bytes:
            max_bytes = size
        digest = hashlib.sha256(raw).hexdigest()
        rendered_entries.append(
            "    {\n"
            '        "%s",\n'
            '        "%s",\n'
            "        0%o,\n"
            '        R"%s(%s)%s",\n'
            "        %d,\n"
            "    },"
            % (name, digest, mode, DELIMITER, body, DELIMITER, size)
        )

    lines = [
        "// SPDX-FileCopyrightText: 2026 pockd Contributors",
        "// SPDX-License-Identifier: Apache-2.0",
        "#ifndef POCKD_BRIDGE_HELPER_BUNDLE_H",
        "#define POCKD_BRIDGE_HELPER_BUNDLE_H",
        "",
        "#include <sys/types.h>",
        "",
        "#include <cstddef>",
        "",
        "namespace pockd {",
        "",
        "struct BridgeHelperSpec {",
        "  const char* fileName;",
        "  const char* sha256;",
        "  mode_t mode;",
        "  const char* data;",
        "  std::size_t size;",
        "};",
        "",
        "inline constexpr std::size_t kBridgeHelperCount = %d;" % len(entries),
        "inline constexpr std::size_t kBridgeHelperMaxBytes = %d;" % max_bytes,
        "",
        "inline constexpr BridgeHelperSpec kBridgeHelpers[kBridgeHelperCount] = {",
        "\n".join(rendered_entries),
        "};",
        "",
        "}",
        "",
        "#endif",
        "",
    ]
    return "\n".join(lines)


def main(argv):
    parser = argparse.ArgumentParser(
        prog="embed-bridge-helpers.py",
        description="Generate daemon/BridgeHelperBundle.h from rootfs/bin bridge helpers.",
    )
    parser.add_argument("--bin-dir", default=DEFAULT_BIN_DIR)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="fail instead of rewriting the header")
    arguments = parser.parse_args(argv)

    entries = []
    for name, mode in BRIDGE_HELPERS:
        source_path = os.path.join(arguments.bin_dir, name)
        try:
            with open(source_path, "r", encoding="utf-8", newline="") as handle:
                body = handle.read()
        except OSError as error:
            sys.stderr.write(
                "embed-bridge-helpers: cannot read %s: %s\n" % (source_path, error)
            )
            return EXIT_FAILED
        entries.append((name, mode, body))

    try:
        rendered = render(entries)
    except RuntimeError as error:
        sys.stderr.write("embed-bridge-helpers: %s\n" % error)
        return EXIT_FAILED

    existing = None
    if os.path.isfile(arguments.output):
        with open(arguments.output, "r", encoding="utf-8", newline="") as handle:
            existing = handle.read()
    if existing == rendered:
        sys.stdout.write(
            "embed-bridge-helpers: %s is current\n" % os.path.basename(arguments.output)
        )
        return EXIT_OK
    if arguments.check:
        sys.stderr.write(
            "embed-bridge-helpers: %s is stale, run daemon/tools/embed-bridge-helpers.py\n"
            % os.path.basename(arguments.output)
        )
        return EXIT_FAILED
    with open(arguments.output, "w", encoding="utf-8", newline="") as handle:
        handle.write(rendered)
    sys.stdout.write("embed-bridge-helpers: wrote %s\n" % os.path.basename(arguments.output))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
