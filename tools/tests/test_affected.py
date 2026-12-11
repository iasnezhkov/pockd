#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest

TOOLS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AFFECTED_PATH = os.path.join(TOOLS_DIR, "affected.py")
RUN_PYTESTS_PATH = os.path.join(TOOLS_DIR, "run-pytests.py")


def load_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


affected = load_module("pockd_affected", AFFECTED_PATH)
run_pytests = load_module("pockd_run_pytests", RUN_PYTESTS_PATH)


class AffectedClassificationTests(unittest.TestCase):
    def test_docs_only_runs_only_hygiene(self):
        res = affected.classify_paths(["README.md", "docs/PROTOCOL.md", "SECURITY.md"])
        self.assertFalse(res["all"])
        self.assertFalse(res["daemon"])
        self.assertFalse(res["rootfs"])
        self.assertFalse(res["tools"])
        self.assertFalse(res["app"])
        self.assertFalse(res["web"])
        self.assertFalse(res["shell"])
        self.assertFalse(res["python_syntax"])
        self.assertTrue(res["hygiene"])
        self.assertEqual(res["daemon_crates"], [])

    def test_app_only_does_not_trigger_daemon_or_web(self):
        res = affected.classify_paths(["app/src/main/java/dev/nonbiri/pockd/ui/MainActivity.kt"])
        self.assertTrue(res["app"])
        self.assertFalse(res["daemon"])
        self.assertFalse(res["rootfs"])
        self.assertFalse(res["web"])
        self.assertFalse(res["shell"])
        self.assertTrue(res["hygiene"])

    def test_web_installer_only_skips_daemon_and_app(self):
        res = affected.classify_paths(["web-installer/src/manifest.mjs"])
        self.assertTrue(res["web"])
        self.assertFalse(res["daemon"])
        self.assertFalse(res["app"])
        self.assertFalse(res["rootfs"])

    def test_daemon_protocol_propagates_to_all_crates_and_app_and_rootfs(self):
        res = affected.classify_paths(["daemon/crates/pockd-protocol/src/protocol.rs"])
        self.assertTrue(res["daemon"])
        self.assertEqual(res["daemon_crates"], list(affected.ALL_CRATES))
        self.assertTrue(res["app"])
        self.assertTrue(res["rootfs"])
        self.assertFalse(res["web"])

    def test_daemon_runtime_scopes_crates_and_triggers_live_clients(self):
        res = affected.classify_paths(["daemon/crates/pockd-runtime/src/linux_ns.rs"])
        self.assertTrue(res["daemon"])
        self.assertEqual(res["daemon_crates"], ["pockd-runtime", "pockd-daemon"])
        self.assertTrue(res["rootfs"])
        self.assertTrue(res["app"])

    def test_bridge_helper_triggers_app_and_rootfs(self):
        res = affected.classify_paths(["rootfs/bin/pockd_bridge.py"])
        self.assertTrue(res["daemon"])
        self.assertTrue(res["rootfs"])
        self.assertTrue(res["app"])
        self.assertTrue(res["python_syntax"])

    def test_detect_changed_files_fails_closed_on_bad_ref(self):
        repo_root = os.path.dirname(TOOLS_DIR)
        paths, failed = affected.detect_changed_files(
            repo_root, "nonexistent-ref-deadbeef", "HEAD"
        )
        self.assertTrue(failed)
        self.assertEqual(paths, [])

        proc = subprocess.run(
            [
                sys.executable,
                AFFECTED_PATH,
                "--repo-root",
                repo_root,
                "--base",
                "nonexistent-ref-deadbeef",
                "--head",
                "HEAD",
                "--github-output",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("all=true\n", proc.stdout)

        proc_local = subprocess.run(
            [
                sys.executable,
                AFFECTED_PATH,
                "--repo-root",
                repo_root,
                "--base",
                "nonexistent-ref-deadbeef",
                "--head",
                "HEAD",
                "--shell",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_local.returncode, 0)

    def test_daemon_daemon_only_scopes_to_pockd_daemon_plus_live_clients(self):
        res = affected.classify_paths(["daemon/crates/pockd-daemon/src/server.rs"])
        self.assertTrue(res["daemon"])
        self.assertEqual(res["daemon_crates"], ["pockd-daemon"])
        self.assertTrue(res["app"])
        self.assertTrue(res["rootfs"])

    def test_embedded_rootfs_helper_triggers_daemon_and_rootfs(self):
        res = affected.classify_paths(["rootfs/bin/pockd-kit"])
        self.assertTrue(res["daemon"])
        self.assertEqual(res["daemon_crates"], list(affected.ALL_CRATES))
        self.assertTrue(res["rootfs"])
        self.assertTrue(res["python_syntax"])
        self.assertFalse(res["app"])

    def test_handoff_helper_triggers_daemon_rootfs_and_app(self):
        res = affected.classify_paths(["rootfs/bin/pockd_handoff.py"])
        self.assertTrue(res["daemon"])
        self.assertTrue(res["rootfs"])
        self.assertTrue(res["app"])
        self.assertTrue(res["python_syntax"])

    def test_global_trigger_forces_all(self):
        res = affected.classify_paths(["check.sh"])
        self.assertTrue(res["all"])
        self.assertTrue(res["daemon"])
        self.assertTrue(res["rootfs"])
        self.assertTrue(res["tools"])
        self.assertTrue(res["app"])
        self.assertTrue(res["web"])
        self.assertTrue(res["shell"])
        self.assertTrue(res["python_syntax"])

    def test_shell_and_github_output_format(self):
        res = affected.classify_paths(["web-installer/src/app.mjs"])
        sh = affected.format_shell(res)
        self.assertIn("AFFECTED_WEB=1\n", sh)
        self.assertIn("AFFECTED_DAEMON=0\n", sh)
        gh = affected.format_github_output(res)
        self.assertIn("web=true\n", gh)
        self.assertIn("rootfs_and_web=true\n", gh)
        self.assertIn("daemon=false\n", gh)


class ParallelRunnerShardingTests(unittest.TestCase):
    def test_build_shards_preserves_every_test_id(self):
        ids = [f"test_handoff.Suite.test_{i}" for i in range(40)] + [
            f"test_rootfs_and_bridge.Bridge.test_{i}" for i in range(40)
        ]
        shards = run_pytests.build_shards([("/tmp/fake", ids)], workers=8)
        flattened = [tid for _, bucket in shards for tid in bucket]
        self.assertEqual(sorted(flattened), sorted(ids))
        bridge_shards = [
            b for _, b in shards if b[0].startswith("test_rootfs_and_bridge.")
        ]
        self.assertLessEqual(len(bridge_shards), 4)

    def test_runner_fails_on_syntax_error_and_unexpected_success(self):
        with tempfile.TemporaryDirectory(prefix="pockd-runner-") as tmp:
            bad_syntax = os.path.join(tmp, "test_broken.py")
            with open(bad_syntax, "w", encoding="utf-8") as fh:
                fh.write("def broken(:\n    pass\n")
            proc = subprocess.run(
                [sys.executable, RUN_PYTESTS_PATH, "--workers", "1", tmp],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("DISCOVERY ERROR", proc.stderr)
            self.assertIn("SyntaxError", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="pockd-runner-ux-") as tmp:
            ux_test = os.path.join(tmp, "test_ux.py")
            with open(ux_test, "w", encoding="utf-8") as fh:
                fh.write(
                    "import unittest\n"
                    "class T(unittest.TestCase):\n"
                    "    @unittest.expectedFailure\n"
                    "    def test_pass(self):\n"
                    "        self.assertEqual(1, 1)\n"
                )
            proc = subprocess.run(
                [sys.executable, RUN_PYTESTS_PATH, "--workers", "1", tmp],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("UNEXPECTED SUCCESS", proc.stderr)

    def test_runner_handles_subtest_and_setup_module_errors(self):
        with tempfile.TemporaryDirectory(prefix="pockd-runner-sub-") as tmp:
            sub_test = os.path.join(tmp, "test_sub.py")
            with open(sub_test, "w", encoding="utf-8") as fh:
                fh.write(
                    "import unittest\n"
                    "def setUpModule():\n"
                    "    raise RuntimeError('boom-module')\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_sub(self):\n"
                    "        with self.subTest(i=1):\n"
                    "            self.assertTrue(False)\n"
                )
            proc = subprocess.run(
                [sys.executable, RUN_PYTESTS_PATH, "--workers", "1", tmp],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("boom-module", proc.stderr)

    def test_runner_compile_check_passes_on_repo(self):
        repo_root = os.path.dirname(TOOLS_DIR)
        buf = io.StringIO()
        old_out = sys.stdout
        sys.stdout = buf
        try:
            rc = run_pytests.run_compile_check(repo_root)
        finally:
            sys.stdout = old_out
        self.assertEqual(rc, 0)
        self.assertGreater(int(buf.getvalue().strip()), 10)


if __name__ == "__main__":
    unittest.main()
