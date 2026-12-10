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

SKIP_DAEMON=0
SKIP_NDK=0
SKIP_ROOTFS=0
SKIP_APP=0
ONLINE=0

usage() {
  cat <<'USAGE'
Usage: check.sh [options]

Device-free verification suite for pockd.

Stages:
  1. daemon/build-daemon.sh                 sanitized C++20 suite and NDK arm64 16 KB check
  2. rootfs/tests, tools/tests              live bridge, rootfs plan, and battery
                                            benchmark harness tests
  3. gradlew testDebugUnitTest assembleDebug lintDebug
                                            Kotlin unit tests, live Kotlin-to-C++ PTY/bridge
                                            integration test, debug APK, and lint
  4. syntax & web-installer                 bash -n (including xdg-open), install.sh pipe test,
                                            py_compile, and web-installer Node unit tests
  5. hygiene                                license, path, and secret leak checks

Options:
  --skip-daemon   Skip stage 1 (the host binary must already exist for stage 3)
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
  stage "daemon: sanitized C++20 suite and arm64 16 KB alignment"
  DAEMON_ARGS=()
  if [ "$SKIP_NDK" -eq 1 ]; then
    DAEMON_ARGS+=(--skip-ndk)
  fi
  bash "$SCRIPT_DIR/daemon/build-daemon.sh" "${DAEMON_ARGS[@]}" || fail "daemon/build-daemon.sh"
else
  stage "daemon: skipped"
fi

[ -x "$HOST_BINARY" ] || fail "missing host daemon $HOST_BINARY, run without --skip-daemon"

if [ "$SKIP_ROOTFS" -eq 0 ]; then
  stage "rootfs and tools: live bridge, rootfs plan, and battery bench harness tests"
  (cd "$SCRIPT_DIR" && python3 -m unittest discover -s "rootfs/tests" -v) ||
    fail "rootfs/tests"
  (cd "$SCRIPT_DIR" && python3 -m unittest discover -s "tools/tests" -v) ||
    fail "tools/tests"
else
  stage "rootfs and tools: skipped"
fi

if [ "$SKIP_APP" -eq 0 ]; then
  stage "app: Kotlin unit tests, live daemon end-to-end, debug APK and lint"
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
  GRADLE_STATUS=0
  (cd "$SCRIPT_DIR" && ./gradlew "${GRADLE_ARGS[@]}" :app:testDebugUnitTest :app:assembleDebug :app:lintDebug) ||
    GRADLE_STATUS=$?
  log "stopping the Gradle daemon"
  (cd "$SCRIPT_DIR" && ./gradlew --stop) || true
  [ "$GRADLE_STATUS" -eq 0 ] || fail "gradlew testDebugUnitTest assembleDebug lintDebug"

  [ -f "$APK" ] || fail "missing debug APK $APK"
  [ -f "$LIVE_MARKER" ] || fail "the live Kotlin to C++ end-to-end test did not run"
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
  log "apk: $APK ($(du -h "$APK" | cut -f1))"
  [ -f "$ARM64_BINARY" ] || log "note: arm64 daemon missing; build with daemon/build-daemon.sh"
else
  stage "app: skipped"
fi

stage "syntax and web-installer: bash -n, install.sh pipe smoke, py_compile, and Node tests"
SHELL_COUNT=0
while IFS= read -r candidate; do
  bash -n "$candidate" || fail "bash -n $candidate"
  SHELL_COUNT=$((SHELL_COUNT + 1))
done < <(python3 - "$SCRIPT_DIR" <<'PYTHON'
import os, sys
root = sys.argv[1]
skip = {"build", ".gradle", ".kotlin", "__pycache__", ".git", "node_modules", "dist"}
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
)
log "bash -n passed on $SHELL_COUNT shell files"

cat "$SCRIPT_DIR/install.sh" | bash -s -- --help >/dev/null || fail "install.sh pipe --help"
bash "$SCRIPT_DIR/install.sh" --dry-run --from-release --distro debian >/dev/null || fail "install.sh --dry-run"
cat "$SCRIPT_DIR/install-handoff.sh" | bash -s -- --help >/dev/null || fail "install-handoff.sh pipe --help"
bash "$SCRIPT_DIR/install-handoff.sh" --dry-run >/dev/null || fail "install-handoff.sh --dry-run"
log "install.sh and install-handoff.sh pipe and dry-run smoke tests passed"

PY_CACHE="$(mktemp -d "${TMPDIR:-/tmp}/pockd-pycompile.XXXXXX")"
PY_COUNT=0
while IFS= read -r candidate; do
  python3 - "$candidate" "$PY_CACHE" <<'PYTHON' || fail "py_compile $candidate"
import hashlib
import os
import py_compile
import sys

source = sys.argv[1]
cache = sys.argv[2]
target = os.path.join(cache, hashlib.sha256(source.encode("utf-8")).hexdigest() + ".pyc")
try:
    py_compile.compile(source, cfile=target, doraise=True)
except py_compile.PyCompileError as problem:
    sys.stderr.write("%s\n" % problem)
    sys.exit(1)
PYTHON
  PY_COUNT=$((PY_COUNT + 1))
done < <(python3 - "$SCRIPT_DIR" <<'PYTHON'
import os
import sys

root = sys.argv[1]
skip = {"build", ".gradle", ".kotlin", "__pycache__", ".git", "node_modules", "dist"}
found = []
for directory, folders, files in os.walk(root):
    folders[:] = [name for name in folders if name not in skip]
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
sys.stdout.write("\n".join(found) + ("\n" if found else ""))
PYTHON
)
rm -rf "$PY_CACHE"
log "py_compile passed on $PY_COUNT python files"

if [ -d "$SCRIPT_DIR/web-installer/tests" ]; then
  command -v node >/dev/null 2>&1 || fail "node is required to run web-installer/tests"
  node --test "$SCRIPT_DIR"/web-installer/tests/*.test.mjs || fail "web-installer/tests"
  log "web-installer Node unit tests passed"
fi

stage "hygiene: license, path, and secret leak checks"
[ -f "$HYGIENE" ] || fail "missing $HYGIENE"
python3 "$HYGIENE" || fail "tools/hygiene-check.py"

printf '\n[check] every stage passed\n'
