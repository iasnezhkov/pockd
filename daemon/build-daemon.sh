#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
SOURCE="$SCRIPT_DIR/pockd.cpp"
TEST_SOURCE="$SCRIPT_DIR/tests/daemon_test.cpp"
HOST_BINARY="$BUILD_DIR/pockd-host"
TEST_BINARY="$BUILD_DIR/daemon_test"
ARM64_BINARY="$BUILD_DIR/pockd-arm64"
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

COMMON_FLAGS=(-std=c++20 -O2 -Wall -Wextra -Werror -pthread "-I$SCRIPT_DIR")
SANITIZER_FLAGS=(-fsanitize=address,undefined -fno-omit-frame-pointer)
ARM64_FLAGS=(-std=c++20 -O2 -Wall -Wextra -Werror -pthread -static-libstdc++
  -Wl,-z,max-page-size=16384)

usage() {
  cat <<'USAGE'
Usage: build-daemon.sh [options]

Builds and verifies the pockd Linux container daemon.

Stages:
  1. Compile tests/daemon_test.cpp with AddressSanitizer and UndefinedBehaviorSanitizer.
  2. Compile build/pockd-host for this machine.
  3. Run the sanitized unit and live loopback integration suite.
  4. Cross-compile build/pockd-arm64 with the Android NDK (API 31+) and verify that
     every PT_LOAD segment uses 16 KB (0x4000) alignment.

Options:
  --host-only     Only compile build/pockd-host, skip tests and the NDK stage.
  --skip-tests    Compile every target but do not run the test suite.
  --skip-ndk      Skip the Android NDK cross-compile and alignment check.
  -h, --help      Print this message.

Environment:
  POCKD_NDK_ROOT  Android NDK root (also checks ANDROID_NDK_HOME / ANDROID_HOME/ndk)
  CXX             Host compiler, default clang++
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

if [ "$HOST_ONLY" -eq 0 ]; then
  log "compiling sanitized test binary"
  "$HOST_CXX" "${COMMON_FLAGS[@]}" "${SANITIZER_FLAGS[@]}" -o "$TEST_BINARY" "$TEST_SOURCE"
  log "compiled $TEST_BINARY"
fi

log "compiling host daemon binary"
"$HOST_CXX" "${COMMON_FLAGS[@]}" -o "$HOST_BINARY" "$SOURCE"
log "compiled $HOST_BINARY"

if [ "$SKIP_TESTS" -eq 0 ]; then
  log "running sanitized unit and live integration suite"
  ASAN_OPTIONS="detect_leaks=0:abort_on_error=0" \
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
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
  "$ARM64_CXX" "${ARM64_FLAGS[@]}" -o "$ARM64_BINARY" "$SOURCE"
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
fi

log "done"
