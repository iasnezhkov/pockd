#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import os
import shutil
import sys
import tempfile
import zipapp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(ROOT, "rootfs", "bin")
SKILL_PATH = os.path.join(ROOT, "skills", "pockd-handoff", "SKILL.md")
MODULES = ("pockd_handoff.py", "pockd_qr.py", "pockd_secrets.py", "pockd_aesgcm.py",
           "pockd_bridge.py")
CLI_NAME = "pockd-handoff"
ENTRY_MODULE = "pockd_handoff_cli.py"
SKILL_MODULE = "pockd_handoff_skill.py"
MAIN_TEMPLATE = """# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import sys

import pockd_handoff_cli

if __name__ == "__main__":
    raise SystemExit(pockd_handoff_cli.main(sys.argv[1:]))
"""


def build(destination, interpreter):
    staging = tempfile.mkdtemp(prefix="pockd-pyz-")
    try:
        for name in MODULES:
            source = os.path.join(BIN_DIR, name)
            if not os.path.isfile(source):
                raise SystemExit("missing %s" % source)
            shutil.copyfile(source, os.path.join(staging, name))
        shutil.copyfile(os.path.join(BIN_DIR, CLI_NAME), os.path.join(staging, ENTRY_MODULE))
        if not os.path.isfile(SKILL_PATH):
            raise SystemExit("missing %s" % SKILL_PATH)
        with open(SKILL_PATH, "r", encoding="utf-8") as handle:
            skill_text = handle.read()
        with open(os.path.join(staging, SKILL_MODULE), "w", encoding="utf-8") as handle:
            handle.write("# SPDX-FileCopyrightText: 2026 pockd Contributors\n")
            handle.write("# SPDX-License-Identifier: Apache-2.0\n\n")
            handle.write("SKILL_TEXT = %r\n" % skill_text)
        with open(os.path.join(staging, "__main__.py"), "w", encoding="utf-8") as handle:
            handle.write(MAIN_TEMPLATE)
        zipapp.create_archive(staging, target=destination, interpreter=interpreter,
                              compressed=True)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    os.chmod(destination, 0o755)
    return destination


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Bundle pockd-handoff into one stdlib-only zipapp for the laptop.")
    parser.add_argument("--output", default=os.path.join(ROOT, "pockd-handoff.pyz"))
    parser.add_argument("--interpreter", default="/usr/bin/env python3")
    args = parser.parse_args(argv)
    if sys.version_info < (3, 9):
        raise SystemExit("building the zipapp needs python 3.9 or newer")
    target = build(args.output, args.interpreter)
    sys.stdout.write("wrote %s (%d bytes)\n" % (target, os.path.getsize(target)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
