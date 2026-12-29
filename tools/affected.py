#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import json
import os
import subprocess
import sys

ALL_CRATES = (
    "pockd-protocol",
    "pockd-crypto",
    "pockd-runtime",
    "pockd-daemon",
)

CRATE_DEPENDENTS = {
    "pockd-protocol": ALL_CRATES,
    "pockd-crypto": ("pockd-crypto", "pockd-runtime", "pockd-daemon"),
    "pockd-runtime": ("pockd-runtime", "pockd-daemon"),
    "pockd-daemon": ("pockd-daemon",),
}

GLOBAL_TRIGGER_FILES = {
    "check.sh",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
    "tools/affected.py",
    "tools/run-pytests.py",
    "tools/hygiene-check.py",
}

DAEMON_EMBEDDED_FILES = {
    "rootfs/bin/pockd-kit",
    "rootfs/bin/pockd_bridge.py",
    "rootfs/bin/pockd_phone.py",
    "rootfs/bin/pockd_phone_mcp.py",
    "rootfs/bin/pockd_phone_helpers.py",
    "rootfs/bin/pockd_handoff.py",
    "rootfs/bin/pockd_qr.py",
    "rootfs/bin/pockd_secrets.py",
    "rootfs/bin/pockd_aesgcm.py",
    "rootfs/bin/pockd-handoff",
    "rootfs/bin/pockd-phone",
    "rootfs/bin/open-url",
    "rootfs/bin/notify-android",
    "rootfs/bin/ask-android",
    "rootfs/bin/keep-awake",
    "rootfs/bin/xdg-open",
    "skills/pockd-handoff/SKILL.md",
    "skills/pockd-phone/SKILL.md",
    "tools/build-handoff-pyz.py",
}

APP_BRIDGE_HANDOFF_FILES = {
    "rootfs/bin/pockd_handoff.py",
    "rootfs/bin/pockd_qr.py",
    "rootfs/bin/pockd_aesgcm.py",
    "rootfs/bin/pockd_secrets.py",
    "rootfs/bin/pockd-handoff",
    "rootfs/bin/pockd_bridge.py",
    "rootfs/bin/pockd_phone.py",
    "rootfs/bin/pockd_phone_mcp.py",
    "rootfs/bin/pockd_phone_helpers.py",
    "rootfs/bin/pockd-phone",
    "rootfs/bin/open-url",
    "rootfs/bin/notify-android",
    "rootfs/bin/ask-android",
    "rootfs/bin/keep-awake",
    "tools/gen-handoff-vectors.py",
}

ROOTFS_TOOL_FILES = {
    "tools/build-handoff-pyz.py",
    "tools/pockd-handoff.py",
    "tools/gen-handoff-vectors.py",
    "install.sh",
    "install-handoff.sh",
    "daemon/crates/pockd-runtime/build.rs",
}

APP_ROOT_FILES = {
    "build.gradle.kts",
    "settings.gradle.kts",
    "gradle.properties",
    "gradlew",
}

SHELL_EXACT_FILES = {
    "install.sh",
    "install-handoff.sh",
    "check.sh",
    "daemon/build-daemon.sh",
    "rootfs/bin/xdg-open",
}


def normalize_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def run_git(repo_root: str, args: list[str]) -> tuple[int, list[str]]:
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return proc.returncode, []
    return 0, [normalize_path(line) for line in proc.stdout.splitlines() if line.strip()]


def git_ref_exists(repo_root: str, ref: str) -> bool:
    proc = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", ref],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def detect_changed_files(repo_root: str, base: str | None, head: str | None) -> tuple[list[str], bool]:
    files: set[str] = set()
    if base and head:
        rc, diff_files = run_git(repo_root, ["diff", "--no-renames", "--name-only", f"{base}...{head}"])
        if rc != 0:
            rc, diff_files = run_git(repo_root, ["diff", "--no-renames", "--name-only", base, head])
        if rc != 0:
            return [], True
        files.update(diff_files)
        return sorted(files), False

    if base:
        rc1, tracked = run_git(repo_root, ["diff", "--no-renames", "--name-only", base])
        rc2, untracked = run_git(repo_root, ["ls-files", "--others", "--exclude-standard"])
        if rc1 != 0 or rc2 != 0:
            return [], True
        files.update(tracked)
        files.update(untracked)
        return sorted(files), False

    rc1, wt_tracked = run_git(repo_root, ["diff", "--no-renames", "--name-only", "HEAD"])
    rc2, wt_untracked = run_git(repo_root, ["ls-files", "--others", "--exclude-standard"])
    if rc1 != 0 or rc2 != 0:
        return [], True
    files.update(wt_tracked)
    files.update(wt_untracked)

    for candidate in ("origin/main", "main"):
        if git_ref_exists(repo_root, candidate):
            rc_mb, merge_base_out = run_git(repo_root, ["merge-base", "HEAD", candidate])
            if rc_mb == 0 and merge_base_out:
                mb = merge_base_out[0]
                rc_br, branch_diff = run_git(
                    repo_root, ["diff", "--no-renames", "--name-only", f"{mb}..HEAD"]
                )
                if rc_br == 0 and branch_diff:
                    files.update(branch_diff)
                break

    if files:
        return sorted(files), False

    if git_ref_exists(repo_root, "HEAD~1"):
        rc_prev, prev_diff = run_git(repo_root, ["diff", "--no-renames", "--name-only", "HEAD~1", "HEAD"])
        if rc_prev != 0:
            return [], True
        return sorted(set(prev_diff)), False
    return [], False


def classify_paths(paths: list[str], force_all: bool = False) -> dict[str, object]:
    if force_all:
        return {
            "all": True,
            "daemon": True,
            "daemon_crates": list(ALL_CRATES),
            "rootfs": True,
            "tools": True,
            "app": True,
            "web": True,
            "shell": True,
            "python_syntax": True,
            "hygiene": True,
            "changed_count": len(paths),
            "changed_files": sorted(set(normalize_path(p) for p in paths if p.strip())),
        }

    norm = sorted(set(normalize_path(p) for p in paths if p.strip()))
    run_all = False
    daemon = False
    daemon_all_crates = False
    crates: set[str] = set()
    rootfs = False
    tools = False
    app = False
    web = False
    shell = False
    python_syntax = False

    for path in norm:
        if path in GLOBAL_TRIGGER_FILES:
            run_all = True
            break

        if path.startswith("daemon/"):
            daemon = True
            if path.startswith("daemon/crates/"):
                parts = path.split("/")
                crate = parts[2] if len(parts) > 2 else ""
                if crate in CRATE_DEPENDENTS:
                    crates.update(CRATE_DEPENDENTS[crate])
                else:
                    daemon_all_crates = True
            else:
                daemon_all_crates = True

            if path.startswith(
                (
                    "daemon/crates/",
                    "daemon/Cargo.toml",
                    "daemon/Cargo.lock",
                    "daemon/build-daemon.sh",
                )
            ):
                app = True
                rootfs = True

        if path in DAEMON_EMBEDDED_FILES or path == "tools/sign-daemon.py":
            daemon = True
            daemon_all_crates = True

        if path.startswith("rootfs/") or path.startswith("skills/") or path in ROOTFS_TOOL_FILES:
            rootfs = True

        if path.startswith("tools/"):
            tools = True

        if (
            path.startswith("app/")
            or path.startswith("gradle/")
            or path in APP_ROOT_FILES
            or path in APP_BRIDGE_HANDOFF_FILES
        ):
            app = True

        if path.startswith("web-installer/") or path == "install.sh":
            web = True

        if path.endswith(".sh") or path in SHELL_EXACT_FILES:
            shell = True

        if path.endswith(".py") or path.startswith("rootfs/bin/"):
            python_syntax = True

    if run_all:
        return classify_paths(norm, force_all=True)

    ordered_crates = (
        list(ALL_CRATES)
        if (daemon and daemon_all_crates)
        else [c for c in ALL_CRATES if c in crates]
    )

    return {
        "all": False,
        "daemon": daemon,
        "daemon_crates": ordered_crates,
        "rootfs": rootfs,
        "tools": tools,
        "app": app,
        "web": web,
        "shell": shell,
        "python_syntax": python_syntax,
        "hygiene": True,
        "changed_count": len(norm),
        "changed_files": norm,
    }


def format_shell(result: dict[str, object]) -> str:
    def flag(key: str) -> int:
        return 1 if result[key] else 0

    crates_csv = ",".join(result["daemon_crates"])
    lines = [
        f"AFFECTED_ALL={flag('all')}",
        f"AFFECTED_DAEMON={flag('daemon')}",
        f"AFFECTED_DAEMON_CRATES={crates_csv}",
        f"AFFECTED_ROOTFS={flag('rootfs')}",
        f"AFFECTED_TOOLS={flag('tools')}",
        f"AFFECTED_APP={flag('app')}",
        f"AFFECTED_WEB={flag('web')}",
        f"AFFECTED_SHELL={flag('shell')}",
        f"AFFECTED_PYTHON_SYNTAX={flag('python_syntax')}",
        f"AFFECTED_HYGIENE={flag('hygiene')}",
        f"AFFECTED_COUNT={result['changed_count']}",
    ]
    return "\n".join(lines) + "\n"


def format_github_output(result: dict[str, object]) -> str:
    def b(key: str) -> str:
        return "true" if result[key] else "false"

    rootfs_or_web = (
        result["rootfs"]
        or result["tools"]
        or result["web"]
        or result["shell"]
        or result["python_syntax"]
    )
    lines = [
        f"all={b('all')}",
        f"daemon={b('daemon')}",
        f"daemon_crates={','.join(result['daemon_crates'])}",
        f"rootfs={b('rootfs')}",
        f"tools={b('tools')}",
        f"app={b('app')}",
        f"web={b('web')}",
        f"shell={b('shell')}",
        f"python_syntax={b('python_syntax')}",
        f"rootfs_and_web={'true' if rootfs_or_web else 'false'}",
        f"hygiene={b('hygiene')}",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="affected.py",
        description="Classify changed pockd files into affected verification domains.",
    )
    parser.add_argument("--repo-root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--base", default=None)
    parser.add_argument("--head", default=None)
    parser.add_argument("--files", nargs="*", default=None)
    parser.add_argument("--force-all", action="store_true")
    fmt = parser.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--shell", action="store_true")
    fmt.add_argument("--github-output", action="store_true")
    args = parser.parse_args()

    force_all = args.force_all
    if force_all:
        paths = args.files if args.files is not None else []
    elif args.files is not None:
        paths = args.files
    else:
        paths, git_failed = detect_changed_files(args.repo_root, args.base, args.head)
        if git_failed:
            if args.github_output:
                sys.stderr.write("affected.py: git diff failed; failing closed with force_all=True\n")
                force_all = True
            elif args.base or args.head:
                sys.stderr.write("affected.py: git diff failed for the requested ref range\n")
                return 2
            else:
                sys.stderr.write("affected.py: git diff failed; failing closed with force_all=True\n")
                force_all = True

    result = classify_paths(paths, force_all=force_all)

    if args.shell:
        sys.stdout.write(format_shell(result))
    elif args.github_output:
        text = format_github_output(result)
        gh_out = os.environ.get("GITHUB_OUTPUT")
        if gh_out:
            with open(gh_out, "a", encoding="utf-8") as handle:
                handle.write(text)
        sys.stdout.write(text)
    else:
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
