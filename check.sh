#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_BINARY="$SCRIPT_DIR/daemon/build/pockd-host"
ARM64_BINARY="$SCRIPT_DIR/daemon/build/pockd-arm64"
APK="$SCRIPT_DIR/app/build/outputs/apk/debug/app-debug.apk"
LIVE_MARKER="$SCRIPT_DIR/app/build/pockd-live-e2e.ok"
HYGIENE="$SCRIPT_DIR/tools/hygiene-check.py"
AFFECTED_TOOL="$SCRIPT_DIR/tools/affected.py"
PYTEST_RUNNER="$SCRIPT_DIR/tools/run-pytests.py"

START_SECONDS="$SECONDS"
CHANGED_ONLY=0
CHANGED_BASE=""
FAST_MODE=0
SKIP_DAEMON=0
SKIP_NDK=0
SKIP_ROOTFS=0
SKIP_TOOLS=0
SKIP_APP=0
SKIP_WEB=0
SKIP_SHELL=0
SKIP_PY_SYNTAX=0
DAEMON_CRATES=""
ONLINE=0

usage() {
  cat <<'USAGE'
Usage: check.sh [options]

Device-free verification suite for pockd.

Modes:
  (default) / --full  Run every stage with full release NDK build, lintDebug, and assembleDebug.
  --changed [ref]     Detect changed files via tools/affected.py and run only affected stages in
                      fast iterative mode (dev-fast daemon build without NDK, parallel Python tests,
                      Kotlin unit tests without lintDebug/assembleDebug, plus hygiene).
  --fast              Fast iterative mode (dev-fast daemon build without NDK, skip lintDebug and
                      assembleDebug); can be combined with --changed or full stage selection.

Stages:
  1. daemon/build-daemon.sh                 Rust fmt, clippy, workspace tests, and arm64 16 KB check
  2. rootfs/tests, tools/tests              parallel Python bridge, handoff, rootfs, and tools tests
  3. gradlew :app:testDebugUnitTest ...     Kotlin unit tests, live E2E, debug APK, and lint
  4. syntax & web-installer                 bash -n, installer pipe/dry-run, py_compile, Node tests
  5. hygiene                                license, path, and secret leak checks

Options:
  --full          Force full verification across every stage (default)
  --changed       Run only stages affected by git changes (fast iterative mode)
  --base <ref>    Git base ref for --changed (default: auto-detected working tree or merge-base)
  --fast          Skip release LTO, NDK cross-compile, lintDebug, and assembleDebug
  --skip-daemon   Skip stage 1 (the host binary must already exist for stages 2 and 3)
  --skip-ndk      Pass --skip-ndk to daemon/build-daemon.sh
  --skip-rootfs   Skip stage 2
  --skip-app      Skip stage 3
  --online        Let Gradle reach the network instead of building with --offline
  -h, --help      Print this message

Environment:
  JAVA_HOME       JDK 17+ home (auto-detected on macOS and Linux when unset)
  POCKD_NDK_ROOT  Android NDK root (also checks ANDROID_NDK_HOME / ANDROID_HOME)
  POCKD_HOST_BIN  Host daemon binary for Kotlin live tests, default daemon/build/pockd-host
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --full)
      CHANGED_ONLY=0
      FAST_MODE=0
      shift
      ;;
    --changed)
      CHANGED_ONLY=1
      FAST_MODE=1
      shift
      if [ "$#" -gt 0 ] && [[ "$1" != -* ]]; then
        CHANGED_BASE="$1"
        shift
      fi
      ;;
    --base)
      shift
      [ "$#" -gt 0 ] || { printf '--base requires a git ref\n' >&2; exit 2; }
      CHANGED_BASE="$1"
      shift
      ;;
    --base=*)
      CHANGED_BASE="${1#--base=}"
      shift
      ;;
    --fast)
      FAST_MODE=1
      shift
      ;;
    --skip-daemon)
      SKIP_DAEMON=1
      shift
      ;;
    --skip-ndk)
      SKIP_NDK=1
      shift
      ;;
    --skip-rootfs)
      SKIP_ROOTFS=1
      SKIP_TOOLS=1
      shift
      ;;
    --skip-app)
      SKIP_APP=1
      shift
      ;;
    --online)
      ONLINE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'unknown option %s\n' "$1" >&2
      usage
      exit 2
      ;;
  esac
done

STAGE=0

stage() {
  STAGE=$((STAGE + 1))
  printf '\n[check %d] %s\n' "$STAGE" "$1"
}

log() {
  printf '[check] %s\n' "$1"
}

fail() {
  printf '[check] FAILED %s\n' "$1" >&2
  exit 1
}

if [ "$CHANGED_ONLY" -eq 1 ]; then
  AFFECTED_ARGS=(--repo-root "$SCRIPT_DIR" --shell)
  if [ -n "$CHANGED_BASE" ]; then
    AFFECTED_ARGS+=(--base "$CHANGED_BASE")
  fi
  AFFECTED_ENV="$(python3 "$AFFECTED_TOOL" "${AFFECTED_ARGS[@]}")" || fail "tools/affected.py"
  eval "$AFFECTED_ENV"
  log "changed mode: $AFFECTED_COUNT files (daemon=$AFFECTED_DAEMON rootfs=$AFFECTED_ROOTFS tools=$AFFECTED_TOOLS app=$AFFECTED_APP web=$AFFECTED_WEB shell=$AFFECTED_SHELL py=$AFFECTED_PYTHON_SYNTAX)"
  if [ "$AFFECTED_ALL" -eq 0 ]; then
    [ "$AFFECTED_DAEMON" -eq 1 ] || SKIP_DAEMON=1
    [ "$AFFECTED_ROOTFS" -eq 1 ] || SKIP_ROOTFS=1
    [ "$AFFECTED_TOOLS" -eq 1 ] || SKIP_TOOLS=1
    [ "$AFFECTED_APP" -eq 1 ] || SKIP_APP=1
    [ "$AFFECTED_WEB" -eq 1 ] || SKIP_WEB=1
    [ "$AFFECTED_SHELL" -eq 1 ] || SKIP_SHELL=1
    [ "$AFFECTED_PYTHON_SYNTAX" -eq 1 ] || SKIP_PY_SYNTAX=1
    DAEMON_CRATES="$AFFECTED_DAEMON_CRATES"
  fi
fi

detect_java_home() {
  if [ -n "${JAVA_HOME:-}" ] && [ -d "$JAVA_HOME" ]; then
    printf '%s' "$JAVA_HOME"
    return
  fi
  local candidate
  for candidate in \
    "/Applications/Android Studio.app/Contents/jbr/Contents/Home" \
    "/usr/lib/jvm/temurin-17-jdk-amd64" \
    "/usr/lib/jvm/java-17-openjdk-amd64" \
    "/usr/lib/jvm/java-21-openjdk-amd64"; do
    if [ -d "$candidate" ]; then
      printf '%s' "$candidate"
      return
    fi
  done
  if [ -x "/usr/libexec/java_home" ]; then
    candidate="$(/usr/libexec/java_home 2>/dev/null || true)"
    if [ -n "$candidate" ] && [ -d "$candidate" ]; then
      printf '%s' "$candidate"
      return
    fi
  fi
  if command -v javac >/dev/null 2>&1; then
    candidate="$(cd "$(dirname "$(readlink -f "$(command -v javac)")")/.." && pwd)"
    if [ -d "$candidate" ]; then
      printf '%s' "$candidate"
      return
    fi
  fi
  printf ''
}

if [ "$SKIP_DAEMON" -eq 0 ]; then
  if [ "$FAST_MODE" -eq 1 ]; then
    stage "daemon: Rust fast host build, fmt, clippy, and tests"
  else
    stage "daemon: Rust workspace tests, fmt, clippy, and arm64 16 KB alignment"
  fi
  DAEMON_ARGS=()
  if [ "$FAST_MODE" -eq 1 ]; then
    DAEMON_ARGS+=(--fast)
  elif [ "$SKIP_NDK" -eq 1 ]; then
    DAEMON_ARGS+=(--skip-ndk)
  fi
  if [ -n "$DAEMON_CRATES" ] && [ "$FAST_MODE" -eq 1 ]; then
    DAEMON_ARGS+=(--crates "$DAEMON_CRATES")
  fi
  bash "$SCRIPT_DIR/daemon/build-daemon.sh" ${DAEMON_ARGS[@]+"${DAEMON_ARGS[@]}"} || fail "daemon/build-daemon.sh"
else
  stage "daemon: skipped"
fi

if [ "$SKIP_ROOTFS" -eq 0 ] || [ "$SKIP_APP" -eq 0 ]; then
  EFFECTIVE_HOST_BIN="${POCKD_HOST_BIN:-$HOST_BINARY}"
  NEED_HOST_REBUILD=0
  if [ ! -x "$EFFECTIVE_HOST_BIN" ]; then
    NEED_HOST_REBUILD=1
  elif [ "$EFFECTIVE_HOST_BIN" = "$HOST_BINARY" ] && [ "$SKIP_DAEMON" -eq 1 ]; then
    if [ -n "$(find "$SCRIPT_DIR/daemon/crates" "$SCRIPT_DIR/daemon/Cargo.toml" "$SCRIPT_DIR/daemon/Cargo.lock" -type f -newer "$HOST_BINARY" 2>/dev/null | head -n 1)" ]; then
      NEED_HOST_REBUILD=1
    fi
  fi
  if [ "$NEED_HOST_REBUILD" -eq 1 ]; then
    if [ "$CHANGED_ONLY" -eq 1 ] && [ "$EFFECTIVE_HOST_BIN" = "$HOST_BINARY" ]; then
      log "building pockd-host for live rootfs/app tests"
      bash "$SCRIPT_DIR/daemon/build-daemon.sh" --fast --host-only || fail "daemon/build-daemon.sh --fast --host-only"
    elif [ ! -x "$EFFECTIVE_HOST_BIN" ]; then
      fail "missing host daemon $EFFECTIVE_HOST_BIN, run without --skip-daemon"
    fi
  fi
fi

if [ "$SKIP_ROOTFS" -eq 0 ] || [ "$SKIP_TOOLS" -eq 0 ]; then
  stage "rootfs and tools: parallel Python test suite"
  PY_TEST_DIRS=()
  [ "$SKIP_ROOTFS" -eq 0 ] && PY_TEST_DIRS+=("rootfs/tests")
  [ "$SKIP_TOOLS" -eq 0 ] && PY_TEST_DIRS+=("tools/tests")
  (cd "$SCRIPT_DIR" && python3 "$PYTEST_RUNNER" "${PY_TEST_DIRS[@]}") || fail "Python tests (${PY_TEST_DIRS[*]})"
else
  stage "rootfs and tools: skipped"
fi

if [ "$SKIP_APP" -eq 0 ]; then
  if [ "$FAST_MODE" -eq 1 ]; then
    stage "app: Kotlin unit tests and live daemon end-to-end (fast)"
  else
    stage "app: Kotlin unit tests, live daemon end-to-end, debug APK and lint"
  fi
  DETECTED_JAVA="$(detect_java_home)"
  [ -n "$DETECTED_JAVA" ] && [ -d "$DETECTED_JAVA" ] || fail "JAVA_HOME could not be detected; set JAVA_HOME to a JDK 17+ installation"
  export JAVA_HOME="$DETECTED_JAVA"
  if [ -z "${ANDROID_HOME:-}" ]; then
    for sdk_candidate in "${ANDROID_SDK_ROOT:-}" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
      if [ -n "$sdk_candidate" ] && [ -d "$sdk_candidate" ]; then
        export ANDROID_HOME="$sdk_candidate"
        break
      fi
    done
  fi
  export POCKD_HOST_BIN="${POCKD_HOST_BIN:-$HOST_BINARY}"
  export POCKD_ROOTFS_BIN="${POCKD_ROOTFS_BIN:-$SCRIPT_DIR/rootfs/bin}"
  rm -f "$LIVE_MARKER"
  GRADLE_ARGS=(--console=plain)
  if [ "$ONLINE" -eq 0 ]; then
    GRADLE_ARGS+=(--offline)
  fi
  GRADLE_TASKS=(:app:testDebugUnitTest)
  if [ "$FAST_MODE" -eq 0 ]; then
    GRADLE_TASKS+=(:app:assembleDebug :app:lintDebug)
  fi
  GRADLE_STATUS=0
  (cd "$SCRIPT_DIR" && ./gradlew "${GRADLE_ARGS[@]}" "${GRADLE_TASKS[@]}") ||
    GRADLE_STATUS=$?
  log "stopping the Gradle daemon"
  (cd "$SCRIPT_DIR" && ./gradlew --stop) || true
  [ "$GRADLE_STATUS" -eq 0 ] || fail "gradlew ${GRADLE_TASKS[*]}"

  [ -f "$LIVE_MARKER" ] || fail "the live Kotlin to Rust daemon end-to-end test did not run"
  log "live end-to-end evidence: $(cat "$LIVE_MARKER")"

  TOTALS="$(python3 - "$SCRIPT_DIR/app/build/test-results/testDebugUnitTest" <<'PYTHON'
import glob
import os
import sys
import xml.etree.ElementTree as ET

directory = sys.argv[1]
files = sorted(glob.glob(os.path.join(directory, "TEST-*.xml")))
if not files:
    sys.stderr.write("no JUnit result files in %s\n" % directory)
    sys.exit(1)
tests = failures = errors = skipped = 0
classes = []
for path in files:
    root = ET.parse(path).getroot()
    tests += int(root.get("tests", "0"))
    failures += int(root.get("failures", "0"))
    errors += int(root.get("errors", "0"))
    skipped += int(root.get("skipped", "0"))
    classes.append("%s=%s" % (root.get("name", "?").split(".")[-1], root.get("tests", "0")))
if failures or errors or skipped:
    sys.stderr.write("tests=%d failures=%d errors=%d skipped=%d\n" % (tests, failures, errors, skipped))
    sys.exit(1)
sys.stdout.write("%d tests across %d classes (%s)\n" % (tests, len(files), " ".join(sorted(classes))))
PYTHON
  )" || fail "Kotlin unit test results report failures, errors or skips"
  log "kotlin: $TOTALS"
  if [ "$FAST_MODE" -eq 0 ]; then
    [ -f "$APK" ] || fail "missing debug APK $APK"
    log "apk: $APK ($(du -h "$APK" | cut -f1))"
    [ -f "$ARM64_BINARY" ] || log "note: arm64 daemon missing; build with daemon/build-daemon.sh"
  fi
else
  stage "app: skipped"
fi

if [ "$SKIP_SHELL" -eq 0 ] || [ "$SKIP_PY_SYNTAX" -eq 0 ] || [ "$SKIP_WEB" -eq 0 ]; then
  stage "syntax and web-installer: bash -n, installer smoke, py_compile, and Node tests"
  if [ "$SKIP_SHELL" -eq 0 ]; then
    SHELL_FILES="$(python3 - "$SCRIPT_DIR" <<'PYTHON'
import os, sys
root = sys.argv[1]
skip = {"build", "target", ".gradle", ".kotlin", "__pycache__", ".git", "node_modules", "dist"}
found = []
for directory, folders, files in os.walk(root):
    folders[:] = [name for name in folders if name not in skip]
    for name in sorted(files):
        path = os.path.join(directory, name)
        if name.endswith(".sh"):
            found.append(path)
            continue
        if "." in name or name in ("gradlew", "gradlew.bat"):
            continue
        try:
            with open(path, "rb") as handle:
                head = handle.readline(120).decode("utf-8", "replace")
        except OSError:
            continue
        if head.startswith("#!") and ("sh" in head.split("/")[-1] or "bash" in head):
            found.append(path)
sys.stdout.write("\n".join(found) + ("\n" if found else ""))
PYTHON
    )" || fail "shell file discovery"
    SHELL_COUNT=0
    while IFS= read -r candidate; do
      [ -n "$candidate" ] || continue
      bash -n "$candidate" || fail "bash -n $candidate"
      SHELL_COUNT=$((SHELL_COUNT + 1))
    done <<< "$SHELL_FILES"
    [ "$SHELL_COUNT" -gt 0 ] || fail "bash -n checked 0 shell files"
    log "bash -n passed on $SHELL_COUNT shell files"

    cat "$SCRIPT_DIR/install.sh" | bash -s -- --help >/dev/null || fail "install.sh pipe --help"
    bash "$SCRIPT_DIR/install.sh" --dry-run --from-release --distro debian >/dev/null || fail "install.sh --dry-run"
    cat "$SCRIPT_DIR/install-handoff.sh" | bash -s -- --help >/dev/null || fail "install-handoff.sh pipe --help"
    bash "$SCRIPT_DIR/install-handoff.sh" --dry-run >/dev/null || fail "install-handoff.sh --dry-run"
    log "install.sh and install-handoff.sh pipe and dry-run smoke tests passed"
  fi

  if [ "$SKIP_PY_SYNTAX" -eq 0 ]; then
    PY_COUNT="$(python3 "$PYTEST_RUNNER" --compile-check --repo-root "$SCRIPT_DIR")" || fail "py_compile"
    log "py_compile passed on $PY_COUNT python files"
  fi

  if [ "$SKIP_WEB" -eq 0 ] && [ -d "$SCRIPT_DIR/web-installer/tests" ]; then
    command -v node >/dev/null 2>&1 || fail "node is required to run web-installer/tests"
    node --test "$SCRIPT_DIR"/web-installer/tests/*.test.mjs || fail "web-installer/tests"
    log "web-installer Node unit tests passed"
  fi
else
  stage "syntax and web-installer: skipped"
fi

stage "hygiene: license, path, and secret leak checks"
[ -f "$HYGIENE" ] || fail "missing $HYGIENE"
python3 "$HYGIENE" || fail "tools/hygiene-check.py"

ELAPSED="$((SECONDS - START_SECONDS))"
printf '\n[check] every stage passed in %ds\n' "$ELAPSED"
