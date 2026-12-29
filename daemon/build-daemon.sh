#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
HOST_BINARY="$BUILD_DIR/pockd-host"
ARM64_BINARY="$BUILD_DIR/pockd-arm64"
CANDIDATE_BINARY="$BUILD_DIR/pockd-update-candidate"
SIGN_TOOL="$REPO_ROOT/tools/sign-daemon.py"
PUBKEY_SOURCE="$SCRIPT_DIR/crates/pockd-crypto/src/self_update.rs"
CANDIDATE_VERSION="9.9.9"
EXPECTED_ALIGN="0x4000"
ANDROID_TARGET="aarch64-linux-android"

if command -v rustup >/dev/null 2>&1; then
  RUSTUP_RUSTC="$(rustup which rustc 2>/dev/null || true)"
  if [ -n "$RUSTUP_RUSTC" ] && [ -x "$RUSTUP_RUSTC" ]; then
    export PATH="$(dirname "$RUSTUP_RUSTC"):$PATH"
  fi
fi

detect_ndk_root() {
  if [ -n "${POCKD_NDK_ROOT:-}" ] && [ -d "$POCKD_NDK_ROOT" ]; then
    printf '%s' "$POCKD_NDK_ROOT"
    return
  fi
  if [ -n "${ANDROID_NDK_LATEST_HOME:-}" ] && [ -d "$ANDROID_NDK_LATEST_HOME" ]; then
    printf '%s' "$ANDROID_NDK_LATEST_HOME"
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

usage() {
  cat <<'USAGE'
Usage: build-daemon.sh [options]

Builds and verifies the Rust pockd Linux container daemon workspace.

Stages:
  1. Build build/pockd-host for this machine (with test-hooks enabled).
  2. Run cargo fmt --check and cargo clippy (-D warnings), build build/pockd-update-candidate
     at version 9.9.9, and run the Rust unit and live loopback integration test suite (via
     cargo nextest when installed, else cargo test), including signed Ed25519 SELF_UPDATE.
  3. Cross-compile build/pockd-arm64 for aarch64-linux-android (NDK API 31+, without
     test-hooks) and verify that every PT_LOAD segment uses 16 KB (0x4000) alignment,
     that libc++_shared.so is absent, that the pinned release update key cannot be
     replaced at run time, and that the USB sysfs and dev roots cannot be redirected.

Options:
  --fast          Iterative host build using dev-fast profile (no LTO, skips NDK arm64).
  --crates <csv>  Comma-separated crate list for clippy and tests (default: full workspace).
  --host-only     Only compile build/pockd-host, skip tests and the NDK stage.
  --skip-tests    Compile every target but do not run the test suite.
  --skip-ndk      Skip the Android NDK cross-compile and alignment check.
  -h, --help      Print this message.

Environment:
  POCKD_NDK_ROOT            Android NDK root (also checks ANDROID_NDK_HOME / ANDROID_HOME/ndk)
  POCKD_DAEMON_VERSION      Override the compiled daemon version, validated semver
  POCKD_UPDATE_PUBKEY_HEX   Override the pinned SELF_UPDATE key, 64 lower case hex characters
  POCKD_NEXTEST_PROFILE     Cargo nextest profile name (default: default, CI uses ci)
USAGE
}

log() {
  printf '[build-daemon] %s\n' "$1"
}

fail() {
  printf '[build-daemon] ERROR %s\n' "$1" >&2
  exit 1
}

FAST_MODE=0
CRATES_CSV=""
HOST_ONLY=0
SKIP_TESTS=0
SKIP_NDK=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --fast)
      FAST_MODE=1
      SKIP_NDK=1
      ;;
    --crates)
      shift
      [ "$#" -gt 0 ] || fail "--crates requires a comma-separated list"
      CRATES_CSV="$1"
      ;;
    --crates=*)
      CRATES_CSV="${1#--crates=}"
      ;;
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

command -v cargo >/dev/null 2>&1 || fail "cargo is required to build the Rust daemon"
command -v rustc >/dev/null 2>&1 || fail "rustc is required to build the Rust daemon"

if [ "$FAST_MODE" -eq 0 ] && [ -z "${RUSTC_WRAPPER:-}" ] && command -v sccache >/dev/null 2>&1; then
  export RUSTC_WRAPPER="sccache"
  export CARGO_INCREMENTAL=0
fi

if [ -n "${POCKD_DAEMON_VERSION:-}" ]; then
  [[ "$POCKD_DAEMON_VERSION" =~ ^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+){0,7})?$ ]] \
    || fail "POCKD_DAEMON_VERSION must be a semantic version like 0.4.0 or 0.4.0-rc.1"
  export POCKD_DAEMON_VERSION
  log "compiled daemon version $POCKD_DAEMON_VERSION"
fi

if [ -n "${POCKD_UPDATE_PUBKEY_HEX:-}" ]; then
  [[ "$POCKD_UPDATE_PUBKEY_HEX" =~ ^[0-9a-f]{64}$ ]] \
    || fail "POCKD_UPDATE_PUBKEY_HEX must be exactly 64 lower case hex characters"
  export POCKD_UPDATE_PUBKEY_HEX
  log "pinned SELF_UPDATE key ${POCKD_UPDATE_PUBKEY_HEX:0:12}..."
fi

SCOPE_ARGS=(--workspace)
FEATURE_ARGS=(--features test-hooks)
NEED_CANDIDATE=1
if [ -n "$CRATES_CSV" ]; then
  SCOPE_ARGS=()
  FEATURE_ARGS=()
  NEED_CANDIDATE=0
  HAS_RUNTIME=0
  IFS=',' read -r -a crate_list <<<"$CRATES_CSV"
  for crate in "${crate_list[@]}"; do
    [ -n "$crate" ] || continue
    SCOPE_ARGS+=(-p "$crate")
    if [ "$crate" = "pockd-daemon" ]; then
      NEED_CANDIDATE=1
    elif [ "$crate" = "pockd-runtime" ]; then
      HAS_RUNTIME=1
    fi
  done
  if [ "${#SCOPE_ARGS[@]}" -eq 0 ]; then
    SCOPE_ARGS=(--workspace)
    FEATURE_ARGS=(--features test-hooks)
    NEED_CANDIDATE=1
  elif [ "$NEED_CANDIDATE" -eq 1 ]; then
    FEATURE_ARGS=(--features pockd-daemon/test-hooks)
  elif [ "$HAS_RUNTIME" -eq 1 ]; then
    FEATURE_ARGS=(--features pockd-runtime/test-hooks)
  fi
fi

HOST_PROFILE_ARGS=(--release)
HOST_ARTIFACT_DIR="$SCRIPT_DIR/target/release"
CANDIDATE_ARTIFACT_DIR="$SCRIPT_DIR/target/candidate/release"
if [ "$FAST_MODE" -eq 1 ]; then
  HOST_PROFILE_ARGS=(--profile dev-fast)
  HOST_ARTIFACT_DIR="$SCRIPT_DIR/target/dev-fast"
  CANDIDATE_ARTIFACT_DIR="$SCRIPT_DIR/target/candidate/dev-fast"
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

log "compiling host daemon binary ($(rustc --version), profile=$([ "$FAST_MODE" -eq 1 ] && printf 'dev-fast' || printf 'release'))"
(cd "$SCRIPT_DIR" && cargo build --locked "${HOST_PROFILE_ARGS[@]}" --features test-hooks --bin pockd) \
  || fail "cargo build host daemon"
HOST_TMP="$HOST_BINARY.tmp.$$"
cp "$HOST_ARTIFACT_DIR/pockd" "$HOST_TMP"
chmod 0755 "$HOST_TMP"
mv -f "$HOST_TMP" "$HOST_BINARY"
log "compiled $HOST_BINARY"

if [ "$SKIP_TESTS" -eq 0 ] && [ "$HOST_ONLY" -eq 0 ]; then
  if cargo fmt --version >/dev/null 2>&1; then
    log "checking rustfmt"
    (cd "$SCRIPT_DIR" && cargo fmt --check) || fail "cargo fmt --check"
  fi

  log "running clippy on host (${SCOPE_ARGS[*]})"
  (cd "$SCRIPT_DIR" && cargo clippy --locked "${SCOPE_ARGS[@]}" --all-targets ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"} -- -D warnings) \
    || fail "cargo clippy host workspace"

  if [ "$NEED_CANDIDATE" -eq 1 ]; then
    log "compiling the self-update candidate binary at version $CANDIDATE_VERSION"
    (cd "$SCRIPT_DIR" && POCKD_DAEMON_VERSION="$CANDIDATE_VERSION" \
      cargo build --locked "${HOST_PROFILE_ARGS[@]}" --features test-hooks --bin pockd --target-dir "$SCRIPT_DIR/target/candidate") \
      || fail "cargo build self-update candidate"
    CAND_TMP="$CANDIDATE_BINARY.tmp.$$"
    cp "$CANDIDATE_ARTIFACT_DIR/pockd" "$CAND_TMP"
    chmod 0755 "$CAND_TMP"
    mv -f "$CAND_TMP" "$CANDIDATE_BINARY"
    log "compiled $CANDIDATE_BINARY"
  fi

  if cargo nextest --version >/dev/null 2>&1; then
    NEXTEST_PROFILE="${POCKD_NEXTEST_PROFILE:-default}"
    log "running Rust unit and live integration suite with cargo nextest (profile=$NEXTEST_PROFILE)"
    (cd "$SCRIPT_DIR" && \
      POCKD_TEST_DAEMON_BINARY="$HOST_BINARY" \
      POCKD_TEST_UPDATE_BINARY="$CANDIDATE_BINARY" \
      POCKD_TEST_SIGN_TOOL="$SIGN_TOOL" \
      POCKD_TEST_KIT_HELPER="$REPO_ROOT/rootfs/bin/pockd-kit" \
      POCKD_TEST_ROOTFS_BIN="$REPO_ROOT/rootfs/bin" \
      cargo nextest run --locked --profile "$NEXTEST_PROFILE" "${SCOPE_ARGS[@]}" ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"}) \
      || fail "cargo nextest workspace"
  else
    log "running Rust unit and live integration suite with cargo test"
    (cd "$SCRIPT_DIR" && \
      POCKD_TEST_DAEMON_BINARY="$HOST_BINARY" \
      POCKD_TEST_UPDATE_BINARY="$CANDIDATE_BINARY" \
      POCKD_TEST_SIGN_TOOL="$SIGN_TOOL" \
      POCKD_TEST_KIT_HELPER="$REPO_ROOT/rootfs/bin/pockd-kit" \
      POCKD_TEST_ROOTFS_BIN="$REPO_ROOT/rootfs/bin" \
      cargo test --locked "${SCOPE_ARGS[@]}" ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"}) || fail "cargo test workspace"
  fi
  log "tests passed"
fi

if [ "$SKIP_NDK" -eq 1 ] && [ "$FAST_MODE" -eq 0 ] && [ "$HOST_ONLY" -eq 0 ]; then
  log "checking non-test-hooks workspace compilation"
  (cd "$SCRIPT_DIR" && cargo check --locked --workspace) || fail "cargo check --workspace"
fi

if [ "$SKIP_NDK" -eq 0 ]; then
  TOOLCHAIN_BIN="$(detect_toolchain)"
  ARM64_CC="$TOOLCHAIN_BIN/aarch64-linux-android31-clang"
  READELF="$TOOLCHAIN_BIN/llvm-readelf"
  [ -x "$ARM64_CC" ] || fail "missing NDK compiler $ARM64_CC"
  [ -x "$READELF" ] || fail "missing NDK llvm-readelf $READELF"

  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ARM64_CC"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

  log "running clippy for $ANDROID_TARGET"
  (cd "$SCRIPT_DIR" && cargo clippy --locked --workspace --target "$ANDROID_TARGET" -- -D warnings) \
    || fail "cargo clippy $ANDROID_TARGET"

  log "cross-compiling arm64 daemon binary"
  (cd "$SCRIPT_DIR" && cargo build --locked --release --target "$ANDROID_TARGET" --bin pockd) \
    || fail "cargo build $ANDROID_TARGET"
  cp "$SCRIPT_DIR/target/$ANDROID_TARGET/release/pockd" "$ARM64_BINARY"
  chmod 0755 "$ARM64_BINARY"
  log "compiled $ARM64_BINARY ($(du -h "$ARM64_BINARY" | cut -f1))"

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
    active_pubkey="$(grep -o '"[0-9a-f]\{64\}"' "$PUBKEY_SOURCE" | head -n 1 | tr -d '"')"
  fi
  [[ "$active_pubkey" =~ ^[0-9a-f]{64}$ ]] \
    || fail "cannot determine the pinned SELF_UPDATE public key for $ARM64_BINARY"
  grep -a -q -- "$active_pubkey" "$ARM64_BINARY" \
    || fail "arm64 binary does not embed the pinned SELF_UPDATE public key ${active_pubkey:0:12}..."
  log "verified that the arm64 binary pins the release update key ${active_pubkey:0:12}..."
fi

log "done"
