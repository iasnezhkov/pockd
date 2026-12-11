#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
SOURCE="$SCRIPT_DIR/pockd.cpp"
TEST_SOURCE="$SCRIPT_DIR/tests/daemon_test.cpp"
MODULE_SOURCES=(
  "$SCRIPT_DIR/ContainerRuntime.cpp"
  "$SCRIPT_DIR/ContainerRuntimeFs.cpp"
  "$SCRIPT_DIR/ContainerRuntimeUsb.cpp"
  "$SCRIPT_DIR/Server.cpp"
  "$SCRIPT_DIR/ServerBridge.cpp"
  "$SCRIPT_DIR/ServerUsb.cpp"
)
HOST_BINARY="$BUILD_DIR/pockd-host"
TEST_BINARY="$BUILD_DIR/daemon_test"
ARM64_BINARY="$BUILD_DIR/pockd-arm64"
CANDIDATE_BINARY="$BUILD_DIR/pockd-update-candidate"
SIGN_TOOL="$(cd "$SCRIPT_DIR/.." && pwd)/tools/sign-daemon.py"
CANDIDATE_VERSION="9.9.9"
EXPECTED_ALIGN="0x4000"

detect_ndk_root() {
  if [ -n "${POCKD_NDK_ROOT:-}" ] && [ -d "$POCKD_NDK_ROOT" ]; then
    printf '%s' "$POCKD_NDK_ROOT"
    return
  fi
  if [ -n "${ANDROID_NDK_HOME:-}" ] && [ -d "$ANDROID_NDK_HOME" ]; then
    printf '%s' "$ANDROID_NDK_HOME"
    return
  fi
  if [ -n "${ANDROID_NDK_ROOT:-}" ] && [ -d "$ANDROID_NDK_ROOT" ]; then
    printf '%s' "$ANDROID_NDK_ROOT"
    return
  fi
  local base candidate
  for base in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
    [ -n "$base" ] && [ -d "$base/ndk" ] || continue
    candidate="$(ls -1d "$base"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
    if [ -n "$candidate" ] && [ -d "$candidate" ]; then
      printf '%s' "$candidate"
      return
    fi
  done
  printf '%s' "$HOME/Library/Android/sdk/ndk/28.2.13676358"
}

NDK_ROOT="$(detect_ndk_root)"
HOST_CXX="${CXX:-clang++}"

COMMON_FLAGS=(-std=c++20 -O2 -Wall -Wextra -Werror -Wunused-result -pthread "-I$SCRIPT_DIR")
SANITIZER_FLAGS=(-fsanitize=address,undefined -fno-omit-frame-pointer)
ARM64_FLAGS=(-std=c++20 -O2 -Wall -Wextra -Werror -Wunused-result -pthread -static-libstdc++
  -Wl,-z,max-page-size=16384)

usage() {
  cat <<'USAGE'
Usage: build-daemon.sh [options]

Builds and verifies the pockd Linux container daemon.

Stages:
  1. Compile tests/daemon_test.cpp with AddressSanitizer and UndefinedBehaviorSanitizer.
  2. Compile build/pockd-host for this machine.
  3. Compile build/pockd-update-candidate at version 9.9.9 and run the sanitized unit and
     live loopback integration suite, including the signed SELF_UPDATE restart test.
  4. Cross-compile build/pockd-arm64 with the Android NDK (API 31+) and verify that every
     PT_LOAD segment uses 16 KB (0x4000) alignment, that libc++_shared.so is absent, that
     the pinned release update key cannot be replaced at run time, and that the USB sysfs
     and dev roots cannot be redirected.

Options:
  --host-only     Only compile build/pockd-host, skip tests and the NDK stage.
  --skip-tests    Compile every target but do not run the test suite.
  --skip-ndk      Skip the Android NDK cross-compile and alignment check.
  -h, --help      Print this message.

Environment:
  POCKD_NDK_ROOT            Android NDK root (also checks ANDROID_NDK_HOME / ANDROID_HOME/ndk)
  CXX                       Host compiler, default clang++
  POCKD_DAEMON_VERSION      Override the compiled daemon version, validated semver
  POCKD_UPDATE_PUBKEY_HEX   Override the pinned SELF_UPDATE key, 64 lower case hex characters
USAGE
}

log() {
  printf '[build-daemon] %s\n' "$1"
}

fail() {
  printf '[build-daemon] ERROR %s\n' "$1" >&2
  exit 1
}

HOST_ONLY=0
SKIP_TESTS=0
SKIP_NDK=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --host-only)
      HOST_ONLY=1
      SKIP_TESTS=1
      SKIP_NDK=1
      ;;
    --skip-tests)
      SKIP_TESTS=1
      ;;
    --skip-ndk)
      SKIP_NDK=1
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
  shift
done

if [ -n "${POCKD_DAEMON_VERSION:-}" ]; then
  [[ "$POCKD_DAEMON_VERSION" =~ ^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+){0,7})?$ ]] \
    || fail "POCKD_DAEMON_VERSION must be a semantic version like 0.2.0 or 0.2.0-rc.1"
  COMMON_FLAGS+=("-DPOCKD_DAEMON_VERSION=\"$POCKD_DAEMON_VERSION\"")
  ARM64_FLAGS+=("-DPOCKD_DAEMON_VERSION=\"$POCKD_DAEMON_VERSION\"")
  log "compiled daemon version $POCKD_DAEMON_VERSION"
fi

if [ -n "${POCKD_UPDATE_PUBKEY_HEX:-}" ]; then
  [[ "$POCKD_UPDATE_PUBKEY_HEX" =~ ^[0-9a-f]{64}$ ]] \
    || fail "POCKD_UPDATE_PUBKEY_HEX must be exactly 64 lower case hex characters"
  COMMON_FLAGS+=("-DPOCKD_UPDATE_PUBKEY_HEX=\"$POCKD_UPDATE_PUBKEY_HEX\"")
  ARM64_FLAGS+=("-DPOCKD_UPDATE_PUBKEY_HEX=\"$POCKD_UPDATE_PUBKEY_HEX\"")
  log "pinned SELF_UPDATE key ${POCKD_UPDATE_PUBKEY_HEX:0:12}..."
fi

detect_toolchain() {
  local prebuilt_root="$NDK_ROOT/toolchains/llvm/prebuilt"
  local tag candidate
  case "$(uname -s):$(uname -m)" in
    Darwin:arm64|Darwin:aarch64)
      for tag in darwin-arm64 darwin-x86_64; do
        candidate="$prebuilt_root/$tag/bin"
        if [ -d "$candidate" ]; then
          printf '%s' "$candidate"
          return
        fi
      done
      ;;
    Darwin:*)
      candidate="$prebuilt_root/darwin-x86_64/bin"
      [ -d "$candidate" ] && { printf '%s' "$candidate"; return; }
      ;;
    Linux:aarch64|Linux:arm64)
      for tag in linux-aarch64 linux-x86_64; do
        candidate="$prebuilt_root/$tag/bin"
        if [ -d "$candidate" ]; then
          printf '%s' "$candidate"
          return
        fi
      done
      ;;
    Linux:*)
      candidate="$prebuilt_root/linux-x86_64/bin"
      [ -d "$candidate" ] && { printf '%s' "$candidate"; return; }
      ;;
    *) fail "unsupported build host $(uname -s):$(uname -m)" ;;
  esac
  fail "missing NDK prebuilt toolchain under $prebuilt_root"
}

mkdir -p "$BUILD_DIR"

log "regenerating KitHelperScript.h from rootfs/bin/pockd-kit"
python3 "$SCRIPT_DIR/tools/embed-kit-helper.py" || fail "daemon/tools/embed-kit-helper.py"

log "regenerating HandoffHelperBundle.h from pockd-handoff sources"
python3 "$SCRIPT_DIR/tools/embed-handoff-helper.py" || fail "daemon/tools/embed-handoff-helper.py"

log "regenerating BridgeHelperBundle.h from rootfs/bin bridge helpers"
python3 "$SCRIPT_DIR/tools/embed-bridge-helpers.py" || fail "daemon/tools/embed-bridge-helpers.py"

if [ "$HOST_ONLY" -eq 0 ]; then
  log "compiling sanitized test binary"
  "$HOST_CXX" "${COMMON_FLAGS[@]}" "${SANITIZER_FLAGS[@]}" -DPOCKD_ALLOW_TEST_PUBKEY \
    -DPOCKD_ALLOW_TEST_USB_ROOT -o "$TEST_BINARY" "$TEST_SOURCE" "${MODULE_SOURCES[@]}"
  log "compiled $TEST_BINARY"
fi

log "compiling host daemon binary"
"$HOST_CXX" "${COMMON_FLAGS[@]}" -DPOCKD_ALLOW_TEST_PUBKEY -DPOCKD_ALLOW_TEST_USB_ROOT \
  -o "$HOST_BINARY" "$SOURCE" "${MODULE_SOURCES[@]}"
log "compiled $HOST_BINARY"

if [ "$SKIP_TESTS" -eq 0 ]; then
  log "compiling the self-update candidate binary at version $CANDIDATE_VERSION"
  "$HOST_CXX" "${COMMON_FLAGS[@]}" -DPOCKD_ALLOW_TEST_PUBKEY -DPOCKD_ALLOW_TEST_USB_ROOT \
    -UPOCKD_DAEMON_VERSION "-DPOCKD_DAEMON_VERSION=\"$CANDIDATE_VERSION\"" \
    -o "$CANDIDATE_BINARY" "$SOURCE" "${MODULE_SOURCES[@]}"
  log "compiled $CANDIDATE_BINARY"

  log "running sanitized unit and live integration suite"
  ASAN_OPTIONS="detect_leaks=0:abort_on_error=0" \
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
    POCKD_TEST_DAEMON_BINARY="$HOST_BINARY" \
    POCKD_TEST_UPDATE_BINARY="$CANDIDATE_BINARY" \
    POCKD_TEST_SIGN_TOOL="$SIGN_TOOL" \
    POCKD_TEST_KIT_HELPER="$(cd "$SCRIPT_DIR/.." && pwd)/rootfs/bin/pockd-kit" \
    POCKD_TEST_ROOTFS_BIN="$(cd "$SCRIPT_DIR/.." && pwd)/rootfs/bin" \
    "$TEST_BINARY"
  log "tests passed"
fi

if [ "$SKIP_NDK" -eq 0 ]; then
  TOOLCHAIN_BIN="$(detect_toolchain)"
  ARM64_CXX="$TOOLCHAIN_BIN/aarch64-linux-android31-clang++"
  READELF="$TOOLCHAIN_BIN/llvm-readelf"
  [ -x "$ARM64_CXX" ] || fail "missing NDK compiler $ARM64_CXX"
  [ -x "$READELF" ] || fail "missing NDK llvm-readelf $READELF"

  log "cross-compiling arm64 daemon binary"
  "$ARM64_CXX" "${ARM64_FLAGS[@]}" -o "$ARM64_BINARY" "$SOURCE" "${MODULE_SOURCES[@]}"
  log "compiled $ARM64_BINARY"

  machine="$("$READELF" -hW "$ARM64_BINARY" | awk -F: '/Machine/ { print $2 }' | tr -d ' ')"
  [ "$machine" = "AArch64" ] || fail "unexpected ELF machine $machine"

  load_lines="$("$READELF" -lW "$ARM64_BINARY" | awk '$1 == "LOAD" { print }')"
  [ -n "$load_lines" ] || fail "no PT_LOAD segments found in $ARM64_BINARY"
  printf '%s\n' "$load_lines"

  bad_align=0
  while read -r align_value; do
    [ -n "$align_value" ] || continue
    if [ "$align_value" != "$EXPECTED_ALIGN" ]; then
      printf '[build-daemon] ERROR PT_LOAD align %s, expected %s\n' \
        "$align_value" "$EXPECTED_ALIGN" >&2
      bad_align=1
    fi
  done <<<"$(printf '%s\n' "$load_lines" | awk '{ print $NF }')"
  [ "$bad_align" -eq 0 ] || fail "16 KB page alignment check failed"
  log "verified 16 KB PT_LOAD alignment ($EXPECTED_ALIGN)"

  needed="$("$READELF" -dW "$ARM64_BINARY" | awk '/NEEDED/ { print $NF }' | tr -d '[]')"
  printf '[build-daemon] arm64 shared library dependencies: %s\n' "$(echo "$needed" | tr '\n' ' ')"
  if printf '%s\n' "$needed" | grep -q 'libc++_shared.so'; then
    fail "arm64 binary depends on libc++_shared.so, which is absent on the device"
  fi

  if grep -a -q -- '--update-pubkey-file' "$ARM64_BINARY"; then
    fail "arm64 binary accepts --update-pubkey-file, the pinned release key must not be replaceable"
  fi

  for usb_test_flag in '--usb-sysfs-root' '--usb-dev-root'; do
    if grep -a -q -- "$usb_test_flag" "$ARM64_BINARY"; then
      fail "arm64 binary accepts $usb_test_flag, USB roots must not be redirectable in a release"
    fi
  done
  log "verified that the arm64 binary rejects the USB test root options"

  active_pubkey="${POCKD_UPDATE_PUBKEY_HEX:-}"
  if [ -z "$active_pubkey" ]; then
    active_pubkey="$(grep -o '"[0-9a-f]\{64\}"' "$SCRIPT_DIR/SelfUpdate.h" | head -n 1 | tr -d '"')"
  fi
  [[ "$active_pubkey" =~ ^[0-9a-f]{64}$ ]] \
    || fail "cannot determine the pinned SELF_UPDATE public key for $ARM64_BINARY"
  grep -a -q -- "$active_pubkey" "$ARM64_BINARY" \
    || fail "arm64 binary does not embed the pinned SELF_UPDATE public key ${active_pubkey:0:12}..."
  log "verified that the arm64 binary pins the release update key ${active_pubkey:0:12}..."
fi

log "done"
