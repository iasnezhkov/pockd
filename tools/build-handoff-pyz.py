#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import io
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(ROOT, "rootfs", "bin")
SKILL_PATH = os.path.join(ROOT, "skills", "pockd-handoff", "SKILL.md")
MODULES = ("pockd_handoff.py", "pockd_qr.py", "pockd_secrets.py", "pockd_aesgcm.py",
           "pockd_bridge.py")
CLI_NAME = "pockd-handoff"
ENTRY_MODULE = "pockd_handoff_cli.py"
SKILL_MODULE = "pockd_handoff_skill.py"
FIXED_TIMESTAMP = (2026, 1, 1, 0, 0, 0)
MAIN_TEMPLATE = """# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import sys

import pockd_handoff_cli

if __name__ == "__main__":
    raise SystemExit(pockd_handoff_cli.main(sys.argv[1:]))
"""


def build_bytes(interpreter="/usr/bin/env python3"):
    files = {}
    for name in MODULES:
        source = os.path.join(BIN_DIR, name)
        if not os.path.isfile(source):
            raise SystemExit("missing %s" % source)
        with open(source, "rb") as handle:
            files[name] = handle.read()
    cli_source = os.path.join(BIN_DIR, CLI_NAME)
    if not os.path.isfile(cli_source):
        raise SystemExit("missing %s" % cli_source)
    with open(cli_source, "rb") as handle:
        files[ENTRY_MODULE] = handle.read()
    if not os.path.isfile(SKILL_PATH):
        raise SystemExit("missing %s" % SKILL_PATH)
    with open(SKILL_PATH, "r", encoding="utf-8") as handle:
        skill_text = handle.read()
    skill_source = (
        "# SPDX-FileCopyrightText: 2026 pockd Contributors\n"
        "# SPDX-License-Identifier: Apache-2.0\n\n"
        "SKILL_TEXT = %r\n" % skill_text
    )
    files[SKILL_MODULE] = skill_source.encode("utf-8")
    files["__main__.py"] = MAIN_TEMPLATE.encode("utf-8")

    buffer = io.BytesIO()
    if interpreter:
        buffer.write(("#!%s\n" % interpreter).encode("utf-8"))
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name in sorted(files):
            info = zipfile.ZipInfo(filename=name, date_time=FIXED_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, files[name])
    return buffer.getvalue()


def build(destination, interpreter):
    payload = build_bytes(interpreter)
    parent = os.path.dirname(os.path.abspath(destination))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(destination, "wb") as handle:
        handle.write(payload)
    os.chmod(destination, 0o755)
    return destination


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Build the standalone stdlib-only pockd-handoff.pyz desktop CLI."
    )
    parser.add_argument("--output", default=os.path.join(ROOT, "pockd-handoff.pyz"))
    parser.add_argument("--python", default="/usr/bin/env python3")
    args = parser.parse_args(argv)
    path = build(args.output, args.python)
    size = os.path.getsize(path)
    sys.stdout.write("wrote %s (%d bytes)\n" % (path, size))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
