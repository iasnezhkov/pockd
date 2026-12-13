#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
import hashlib
import io
import os
import py_compile
import sys
import tempfile
import time
import traceback
import unittest

COMPILE_SKIP_DIRS = {
    "build",
    "target",
    ".gradle",
    ".kotlin",
    "__pycache__",
    ".git",
    "node_modules",
    "dist",
}


def discover_python_sources(repo_root: str) -> list[str]:
    found: list[str] = []
    for directory, folders, files in os.walk(repo_root):
        folders[:] = [name for name in folders if name not in COMPILE_SKIP_DIRS]
        for name in sorted(files):
            path = os.path.join(directory, name)
            if name.endswith(".py"):
                found.append(path)
                continue
            if "." in name:
                continue
            try:
                with open(path, "rb") as handle:
                    head = handle.readline(120).decode("utf-8", "replace")
            except OSError:
                continue
            if head.startswith("#!") and "python" in head:
                found.append(path)
    return found


def run_compile_check(repo_root: str) -> int:
    sources = discover_python_sources(repo_root)
    with tempfile.TemporaryDirectory(prefix="pockd-pycompile-") as cache:
        for source in sources:
            target = os.path.join(
                cache, hashlib.sha256(source.encode("utf-8")).hexdigest() + ".pyc"
            )
            try:
                py_compile.compile(source, cfile=target, doraise=True)
            except py_compile.PyCompileError as problem:
                sys.stderr.write(f"{problem}\n")
                return 1
    sys.stdout.write(f"{len(sources)}\n")
    return 0


def collect_test_ids(suite: unittest.TestSuite) -> list[str]:
    ids: list[str] = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            ids.extend(collect_test_ids(item))
        else:
            ids.append(item.id())
    return ids


def discover_dir(test_dir: str) -> tuple[list[str], list[str]]:
    before_modules = set(sys.modules.keys())
    before_path = list(sys.path)
    try:
        loader = unittest.TestLoader()
        suite = loader.discover(start_dir=test_dir, pattern="test*.py")
        errors = list(loader.errors)
        ids = collect_test_ids(suite)
        return ids, errors
    finally:
        for mod_name in set(sys.modules.keys()) - before_modules:
            sys.modules.pop(mod_name, None)
        sys.path[:] = before_path


def build_shards(dir_tests: list[tuple[str, list[str]]], workers: int) -> list[tuple[str, list[str]]]:
    shards: list[tuple[str, list[str]]] = []
    for test_dir, ids in dir_tests:
        if not ids:
            continue
        by_module: dict[str, list[str]] = {}
        for test_id in ids:
            mod = test_id.split(".", 1)[0]
            by_module.setdefault(mod, []).append(test_id)
        for mod, mod_ids in sorted(by_module.items()):
            shard_count = min(workers, max(1, (len(mod_ids) + 7) // 8))
            if mod == "test_rootfs_and_bridge":
                shard_count = min(shard_count, 4)
            buckets: list[list[str]] = [[] for _ in range(shard_count)]
            for idx, test_id in enumerate(mod_ids):
                buckets[idx % shard_count].append(test_id)
            for bucket in buckets:
                if bucket:
                    shards.append((test_dir, bucket))
    return shards


class TimedTestResult(unittest.TestResult):
    def __init__(self) -> None:
        super().__init__()
        self._starts: dict[str, float] = {}
        self.timings: list[tuple[str, float]] = []

    def startTest(self, test: unittest.TestCase) -> None:
        super().startTest(test)
        self._starts[test.id()] = time.monotonic()

    def stopTest(self, test: unittest.TestCase) -> None:
        super().stopTest(test)
        start = self._starts.pop(test.id(), None)
        if start is not None:
            self.timings.append((test.id(), time.monotonic() - start))


def run_shard(test_dir: str, test_ids: list[str], failfast: bool) -> dict[str, object]:
    abs_dir = os.path.abspath(test_dir)
    if abs_dir not in sys.path:
        sys.path.insert(0, abs_dir)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    old_stdout, old_stderr = sys.stdout, sys.stderr
    t0 = time.monotonic()
    result = TimedTestResult()
    result.failfast = failfast
    load_errors: list[tuple[str, str]] = []
    try:
        sys.stdout = out_buf
        sys.stderr = err_buf
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromNames(test_ids)
        if loader.errors:
            for idx, err in enumerate(loader.errors):
                load_errors.append((f"{abs_dir}:load[{idx}]", err))
        suite.run(result)
    except Exception:
        load_errors.append((f"{abs_dir}:shard", traceback.format_exc()))
    finally:
        sys.stdout = old_stdout
        sys.stderr = old_stderr
    elapsed = time.monotonic() - t0
    errors = [(t.id(), tb) for t, tb in result.errors] + load_errors
    return {
        "test_dir": abs_dir,
        "tests_run": result.testsRun,
        "failures": [(t.id(), tb) for t, tb in result.failures],
        "errors": errors,
        "unexpected_successes": [t.id() for t in result.unexpectedSuccesses],
        "skipped": [(t.id(), reason) for t, reason in result.skipped],
        "timings": result.timings,
        "elapsed": elapsed,
        "stdout": out_buf.getvalue(),
        "stderr": err_buf.getvalue(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run-pytests.py",
        description="Parallel stdlib unittest runner and syntax checker for pockd Python suites.",
    )
    parser.add_argument("dirs", nargs="*", help="Test directories to discover and run.")
    parser.add_argument(
        "--workers",
        type=int,
        default=min(os.cpu_count() or 4, 8),
        help="Maximum worker processes (default: min(cpu_count, 8)).",
    )
    parser.add_argument("--failfast", action="store_true")
    parser.add_argument("--slowest", type=int, default=5)
    parser.add_argument(
        "--compile-check",
        action="store_true",
        help="Compile-check every Python source and shebang script under --repo-root.",
    )
    parser.add_argument(
        "--repo-root",
        default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )
    args = parser.parse_args(argv)

    if args.compile_check:
        return run_compile_check(os.path.abspath(args.repo_root))

    if not args.dirs:
        parser.error("at least one test directory is required unless --compile-check is set")

    workers = max(1, args.workers)
    t_start = time.monotonic()
    dir_tests: list[tuple[str, list[str]]] = []
    discovery_errors: list[tuple[str, str]] = []
    for d in args.dirs:
        abs_d = os.path.abspath(d)
        if not os.path.isdir(abs_d):
            sys.stderr.write(f"run-pytests: missing directory {d}\n")
            return 2
        ids, errs = discover_dir(abs_d)
        for err in errs:
            discovery_errors.append((abs_d, err))
        dir_tests.append((abs_d, ids))

    if discovery_errors:
        for abs_d, err in discovery_errors:
            sys.stderr.write(f"\nDISCOVERY ERROR ({abs_d}):\n{err}\n")
        sys.stderr.write(f"FAILED (discovery_errors={len(discovery_errors)})\n")
        return 1

    shards = build_shards(dir_tests, workers)
    total_expected = sum(len(ids) for _, ids in shards)
    if total_expected == 0:
        sys.stderr.write("run-pytests: discovered 0 tests\n")
        return 1

    total_run = 0
    all_failures: list[tuple[str, str]] = []
    all_errors: list[tuple[str, str]] = []
    all_unexpected: list[str] = []
    all_skipped: list[tuple[str, str]] = []
    all_timings: list[tuple[str, float]] = []
    failed_shard_logs: list[tuple[str, str, str]] = []

    reports: list[dict[str, object]] = []
    if workers == 1 or len(shards) == 1:
        for d, ids in shards:
            rep = run_shard(d, ids, args.failfast)
            reports.append(rep)
            if args.failfast and (rep["failures"] or rep["errors"] or rep["unexpected_successes"]):
                break
    else:
        try:
            with ProcessPoolExecutor(max_workers=min(workers, len(shards))) as pool:
                futures = [pool.submit(run_shard, d, ids, args.failfast) for d, ids in shards]
                for fut in as_completed(futures):
                    rep = fut.result()
                    reports.append(rep)
                    if args.failfast and (
                        rep["failures"] or rep["errors"] or rep["unexpected_successes"]
                    ):
                        for pending in futures:
                            pending.cancel()
                        break
        except BrokenProcessPool as exc:
            sys.stderr.write(f"run-pytests: worker process pool crashed: {exc}\n")
            return 1

    for rep in reports:
        total_run += int(rep["tests_run"])
        failures = rep["failures"]
        errors = rep["errors"]
        unexpected = rep["unexpected_successes"]
        all_failures.extend(failures)
        all_errors.extend(errors)
        all_unexpected.extend(unexpected)
        all_skipped.extend(rep["skipped"])
        all_timings.extend(rep["timings"])
        if failures or errors or unexpected:
            out_text = str(rep.get("stdout", "")).strip()
            err_text = str(rep.get("stderr", "")).strip()
            if out_text or err_text:
                failed_shard_logs.append((str(rep.get("test_dir", "")), out_text, err_text))

    for test_id, tb in all_failures:
        sys.stderr.write(f"\nFAIL: {test_id}\n{tb}\n")
    for test_id, tb in all_errors:
        sys.stderr.write(f"\nERROR: {test_id}\n{tb}\n")
    for test_id in all_unexpected:
        sys.stderr.write(f"\nUNEXPECTED SUCCESS: {test_id}\n")
    for shard_dir, out_text, err_text in failed_shard_logs:
        sys.stderr.write(f"\n--- captured output ({shard_dir}) ---\n")
        if out_text:
            sys.stderr.write(f"[stdout]\n{out_text}\n")
        if err_text:
            sys.stderr.write(f"[stderr]\n{err_text}\n")

    elapsed = time.monotonic() - t_start
    sys.stdout.write(
        f"Ran {total_run} tests across {len(shards)} shards (workers={min(workers, len(shards))}) in {elapsed:.2f}s\n"
    )
    if args.slowest > 0 and all_timings:
        slowest = sorted(all_timings, key=lambda item: item[1], reverse=True)[: args.slowest]
        summary = ", ".join(f"{name.split('.')[-1]}={dur:.2f}s" for name, dur in slowest)
        sys.stdout.write(f"Slowest: {summary}\n")

    if all_failures or all_errors or all_unexpected:
        sys.stderr.write(
            f"FAILED (failures={len(all_failures)}, errors={len(all_errors)}, unexpected_successes={len(all_unexpected)}, skipped={len(all_skipped)})\n"
        )
        return 1
    if all_skipped:
        sys.stdout.write(f"OK (skipped={len(all_skipped)})\n")
    else:
        sys.stdout.write("OK\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
