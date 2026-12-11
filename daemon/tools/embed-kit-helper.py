#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import hashlib
import os
import re
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DAEMON_DIR = os.path.dirname(SCRIPT_DIR)
ROOT_DIR = os.path.dirname(DAEMON_DIR)
DEFAULT_SOURCE = os.path.join(ROOT_DIR, "rootfs", "bin", "pockd-kit")
DEFAULT_OUTPUT = os.path.join(DAEMON_DIR, "KitHelperScript.h")
DELIMITER = "POCKDKIT"
VERSION_PATTERN = re.compile(r"^HELPER_VERSION\s*=\s*(\d{1,6})\s*$", re.M)

EXIT_OK = 0
EXIT_FAILED = 3

HEADER_TEMPLATE = """// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
#ifndef POCKD_KIT_HELPER_SCRIPT_H
#define POCKD_KIT_HELPER_SCRIPT_H

#include <cstddef>

namespace pockd {{

inline constexpr int kKitHelperVersion = {version};
inline constexpr const char* kKitHelperPath = "usr/local/bin/pockd-kit";
inline constexpr const char* kKitHelperSha256 = "{digest}";

inline constexpr const char* kKitHelperScript = R"{delimiter}({body}){delimiter}";

inline constexpr std::size_t kKitHelperScriptBytes = {size};

}}

#endif
"""


def render(body):
    match = VERSION_PATTERN.search(body)
    if match is None:
        raise RuntimeError("the helper script does not declare HELPER_VERSION")
    closing = ")" + DELIMITER + '"'
    if closing in body:
        raise RuntimeError("the helper script collides with the raw string delimiter")
    if "\r" in body:
        raise RuntimeError("the helper script must use unix line endings")
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return HEADER_TEMPLATE.format(
        version=int(match.group(1)),
        digest=digest,
        delimiter=DELIMITER,
        body=body,
        size=len(body.encode("utf-8")),
    )


def main(argv):
    parser = argparse.ArgumentParser(
        prog="embed-kit-helper.py",
        description="Generate daemon/KitHelperScript.h from rootfs/bin/pockd-kit.",
    )
    parser.add_argument("--source", default=DEFAULT_SOURCE)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="fail instead of rewriting the header")
    arguments = parser.parse_args(argv)

    try:
        with open(arguments.source, "r", encoding="utf-8", newline="") as handle:
            body = handle.read()
    except OSError as error:
        sys.stderr.write("embed-kit-helper: cannot read %s: %s\n" % (arguments.source, error))
        return EXIT_FAILED
    try:
        rendered = render(body)
    except RuntimeError as error:
        sys.stderr.write("embed-kit-helper: %s\n" % error)
        return EXIT_FAILED

    existing = None
    if os.path.isfile(arguments.output):
        with open(arguments.output, "r", encoding="utf-8", newline="") as handle:
            existing = handle.read()
    if existing == rendered:
        sys.stdout.write("embed-kit-helper: %s is current\n" % os.path.basename(arguments.output))
        return EXIT_OK
    if arguments.check:
        sys.stderr.write(
            "embed-kit-helper: %s is stale, run daemon/tools/embed-kit-helper.py\n"
            % os.path.basename(arguments.output)
        )
        return EXIT_FAILED
    with open(arguments.output, "w", encoding="utf-8", newline="") as handle:
        handle.write(rendered)
    sys.stdout.write("embed-kit-helper: wrote %s\n" % os.path.basename(arguments.output))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
