#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import importlib.machinery
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(ROOT, "rootfs", "bin")
CLI_PATH = os.path.join(BIN_DIR, "pockd-handoff")


def load_cli():
    if BIN_DIR not in sys.path:
        sys.path.insert(0, BIN_DIR)
    loader = importlib.machinery.SourceFileLoader("pockd_handoff_cli", CLI_PATH)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def main(argv=None):
    if not os.path.isfile(CLI_PATH):
        sys.stderr.write("pockd-handoff: missing %s\n" % CLI_PATH)
        return 3
    return load_cli().main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
