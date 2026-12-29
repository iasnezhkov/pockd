#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
else
  SCRIPT_DIR="$(pwd)"
fi
APK_DEBUG_DEFAULT="$SCRIPT_DIR/app/build/outputs/apk/debug/app-debug.apk"
APK_RELEASE_DEFAULT="$SCRIPT_DIR/app/build/outputs/apk/release/app-release.apk"
DAEMON_DEFAULT="$SCRIPT_DIR/daemon/build/pockd-arm64"

DEVICE_DAEMON="/data/local/tmp/pockd"
DEVICE_TOKEN="/data/local/tmp/pockd.token"
DEVICE_LOG="/data/local/tmp/pockd.log"
DEVICE_LOG_MAX_BYTES="1048576"
START_REDIRECT=""
DEVICE_STATE="/data/local/tmp/pockd-state"
DEVICE_ROOTFS_DIR="/data/misc/pockd"
DEVICE_ROOTFS_IMAGE="$DEVICE_ROOTFS_DIR/rootfs.img"
DEVICE_SHARED="/data/media/0/Linux"
GUEST_SHARED="/home/pockd/shared"
PACKAGE="dev.nonbiri.pockd"
RECEIVER="$PACKAGE/.service.PairTokenReceiver"
PAIR_ACTION="dev.nonbiri.pockd.action.PAIR_TOKEN"
PAIR_EXTRA="dev.nonbiri.pockd.extra.TOKEN"

REPO="iasnezhkov/pockd"
PINNED_RELEASE_PUBKEY_HEX="32231490284849ac39addd75148f6728df1c7ec53c553310a63245cafd49fee8"
VERSION="latest"
DISTRO="debian"
PORT=47351
ROOT_METHOD="auto"
FROM_RELEASE=0
DRY_RUN=0
SKIP_APP=0
SKIP_DAEMON=0
NO_ROOTFS=0
REPLACE_ROOTFS=0
RESTART=1
ALLOW_UNVERIFIED=0
NO_SUDO=0
MAX_DECOMPRESSED_BYTES=$((16 * 1024 * 1024 * 1024))
DATA_FREE_SAFETY_BYTES=$((512 * 1024 * 1024))
SERIAL=""
APK=""
DAEMON_BINARY=""
ROOTFS_IMG=""
ROOTFS_DIR=""

WORK_DIR=""
READY_IMG=""
FORWARD_PORT=""
STOP_FORWARD_PORT=""
ACTIVE_ROOT=""
EXISTING_ROOTFS_IMAGE=0
EXISTING_ROOTFS_DIR=0
REMOTE_STAGED_FILES=()

usage() {
  cat <<'USAGE'
Usage: install.sh [options]

Universal one-command installer for pockd (native arm64 Linux container on Android).
Supports both adb root (userdebug ROMs) and su -c (Magisk / KernelSU / APatch).
Installs the Android terminal app, pushes the arm64 daemon, optionally installs a
Debian or Alpine rootfs image while preserving existing /data/misc/pockd/rootfs.img
fallback compatibility, pairs a fresh 256-bit bearer token, and verifies PING over
loopback. Never calls am start, so the OLED screen stays asleep.

Options:
  --from-release           Download APK, daemon, and rootfs from GitHub Releases
  --version <tag>          Release tag to install (default latest; implies --from-release)
  --repo <owner/name>      GitHub repository for releases (default iasnezhkov/pockd)
  --distro <debian|alpine> Container distro to install or report (default debian)
  --apk <path>             Use a local APK file
  --daemon <path>          Use a local arm64 daemon binary
  --rootfs-img <path>      Push a local ext4 rootfs image (.img, .img.zst, .img.gz, .img.xz)
  --rootfs-dir <path>      Push a local extracted rootfs directory
  --replace-rootfs         Overwrite an existing /data/misc/pockd/rootfs.img during --from-release
  --no-rootfs              Skip downloading or pushing a rootfs image
  --serial <id>            adb device serial when multiple devices are attached
  --port <port>            Loopback control port (default 47351)
  --root-method <mode>     Root method: auto, adb-root, or su (default auto)
  --skip-app               Do not install the APK
  --skip-daemon            Do not push or restart the daemon; only verify and pair
  --no-restart             Leave an already running daemon and its token untouched
  --no-sudo                Start daemon in lockdown mode (nosuid + 0 caps + no_new_privs)
  --allow-unverified       Allow release install without SHA256SUMS verification (unsafe)
  --dry-run                Validate options and print the installation plan without changes
  -h, --help               Print this message

Examples:
  bash install.sh --from-release --distro debian
  bash install.sh --from-release --version v0.1.0 --repo iasnezhkov/pockd --distro alpine
  bash install.sh --rootfs-img rootfs/build/rootfs.img
  bash install.sh --dry-run --from-release --distro debian
USAGE
}

log() {
  printf '[pockd-install] %s\n' "$1"
}

fail() {
  printf '[pockd-install] ERROR %s\n' "$1" >&2
  exit 1
}

usage_fail() {
  printf '[pockd-install] ERROR %s\n' "$1" >&2
  usage >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --from-release)
      FROM_RELEASE=1
      shift
      ;;
    --version)
      [ "$#" -ge 2 ] || usage_fail "--version requires a tag or latest"
      VERSION="$2"
      FROM_RELEASE=1
      shift 2
      ;;
    --repo)
      [ "$#" -ge 2 ] || usage_fail "--repo requires owner/name"
      REPO="$2"
      shift 2
      ;;
    --distro)
      [ "$#" -ge 2 ] || usage_fail "--distro requires debian or alpine"
      DISTRO="$2"
      shift 2
      ;;
    --apk)
      [ "$#" -ge 2 ] || usage_fail "--apk requires a path"
      APK="$2"
      shift 2
      ;;
    --daemon)
      [ "$#" -ge 2 ] || usage_fail "--daemon requires a path"
      DAEMON_BINARY="$2"
      shift 2
      ;;
    --rootfs-img)
      [ "$#" -ge 2 ] || usage_fail "--rootfs-img requires a path"
      ROOTFS_IMG="$2"
      shift 2
      ;;
    --rootfs-dir)
      [ "$#" -ge 2 ] || usage_fail "--rootfs-dir requires a path"
      ROOTFS_DIR="$2"
      shift 2
      ;;
    --replace-rootfs)
      REPLACE_ROOTFS=1
      shift
      ;;
    --no-rootfs)
      NO_ROOTFS=1
      shift
      ;;
    --serial)
      [ "$#" -ge 2 ] || usage_fail "--serial requires a device serial"
      SERIAL="$2"
      shift 2
      ;;
    --port)
      [ "$#" -ge 2 ] || usage_fail "--port requires a TCP port"
      PORT="$2"
      shift 2
      ;;
    --root-method)
      [ "$#" -ge 2 ] || usage_fail "--root-method requires auto, adb-root, or su"
      ROOT_METHOD="$2"
      shift 2
      ;;
    --skip-app)
      SKIP_APP=1
      shift
      ;;
    --skip-daemon)
      SKIP_DAEMON=1
      shift
      ;;
    --no-restart)
      RESTART=0
      shift
      ;;
    --no-sudo)
      NO_SUDO=1
      shift
      ;;
    --allow-unverified)
      ALLOW_UNVERIFIED=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage_fail "unknown option $1"
      ;;
  esac
done

case "$DISTRO" in
  debian|alpine)
    ;;
  *)
    usage_fail "--distro must be debian or alpine (got '$DISTRO')"
    ;;
esac

case "$ROOT_METHOD" in
  auto|adb-root|su)
    ;;
  *)
    usage_fail "--root-method must be auto, adb-root, or su (got '$ROOT_METHOD')"
    ;;
esac

case "$PORT" in
  ''|*[!0-9]*)
    usage_fail "--port must be an integer between 1 and 65535"
    ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  usage_fail "--port must be an integer between 1 and 65535"
fi

if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' ||
   printf '%s' "$REPO" | grep -Eq '(^|/)\.\.?($|/)'; then
  usage_fail "--repo must look like owner/name (got '$REPO')"
fi

if [ -z "$VERSION" ] || [ "$VERSION" = "." ] || [ "$VERSION" = ".." ] ||
   ! printf '%s' "$VERSION" | grep -Eq '^[A-Za-z0-9._+-]+$'; then
  usage_fail "--version contains invalid characters (got '$VERSION')"
fi

if [ -n "$ROOTFS_IMG" ] && [ -n "$ROOTFS_DIR" ]; then
  usage_fail "use either --rootfs-img or --rootfs-dir, not both"
fi

if [ "$NO_ROOTFS" -eq 1 ] && { [ -n "$ROOTFS_IMG" ] || [ -n "$ROOTFS_DIR" ] || [ "$REPLACE_ROOTFS" -eq 1 ]; }; then
  usage_fail "--no-rootfs cannot be combined with --rootfs-img, --rootfs-dir, or --replace-rootfs"
fi

if [ "$FROM_RELEASE" -eq 0 ]; then
  if [ -z "$APK" ]; then
    if [ -f "$APK_DEBUG_DEFAULT" ]; then
      APK="$APK_DEBUG_DEFAULT"
    elif [ -f "$APK_RELEASE_DEFAULT" ]; then
      APK="$APK_RELEASE_DEFAULT"
    else
      APK="$APK_DEBUG_DEFAULT"
    fi
  fi
  if [ -z "$DAEMON_BINARY" ]; then
    DAEMON_BINARY="$DAEMON_DEFAULT"
  fi
fi

if [ "$VERSION" = "latest" ]; then
  RELEASE_API_URL="https://api.github.com/repos/$REPO/releases/latest"
else
  RELEASE_API_URL="https://api.github.com/repos/$REPO/releases/tags/$VERSION"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  log "dry-run mode enabled; no downloads or device changes will occur"
  if [ "$FROM_RELEASE" -eq 1 ]; then
    log "source       github-release ($REPO @ $VERSION)"
    log "release api  $RELEASE_API_URL"
  else
    log "source       local build outputs"
  fi
  log "distro       $DISTRO"
  log "serial       ${SERIAL:-auto}"
  log "root method  $ROOT_METHOD (supports adb root and su -c)"
  log "port         127.0.0.1:$PORT"
  if [ "$SKIP_APP" -eq 1 ]; then
    log "apk          skipped (--skip-app)"
  elif [ -n "$APK" ]; then
    log "apk          $APK"
  else
    log "apk          from release asset (*.apk)"
  fi
  if [ "$SKIP_DAEMON" -eq 1 ]; then
    log "daemon       skipped (--skip-daemon)"
  elif [ -n "$DAEMON_BINARY" ]; then
    log "daemon       $DAEMON_BINARY -> $DEVICE_DAEMON"
  else
    log "daemon       from release asset (*arm64*) -> $DEVICE_DAEMON"
  fi
  if [ "$NO_ROOTFS" -eq 1 ]; then
    log "rootfs       skipped (--no-rootfs; preserves existing $DEVICE_ROOTFS_IMAGE)"
  elif [ -n "$ROOTFS_IMG" ]; then
    log "rootfs       image $ROOTFS_IMG -> $DEVICE_ROOTFS_IMAGE"
  elif [ -n "$ROOTFS_DIR" ]; then
    log "rootfs       dir $ROOTFS_DIR -> $DEVICE_ROOTFS_DIR/root"
  elif [ "$FROM_RELEASE" -eq 1 ]; then
    log "rootfs       release asset for $DISTRO -> $DEVICE_ROOTFS_IMAGE (or preserve existing)"
  else
    log "rootfs       preserve existing $DEVICE_ROOTFS_IMAGE if present, else host-pty fallback"
  fi
  log "verify       adb forward AUTH + PING + STATUS on 127.0.0.1:$PORT"
  log "pair         am broadcast $PAIR_ACTION -> $RECEIVER"
  log "screen       never calls am start (OLED stays off)"
  exit 0
fi

command -v adb >/dev/null 2>&1 || fail "adb is not on PATH"
command -v python3 >/dev/null 2>&1 || fail "python3 is not on PATH"
if [ "$FROM_RELEASE" -eq 1 ]; then
  command -v curl >/dev/null 2>&1 || fail "curl is not on PATH (required for --from-release)"
fi

ADB=(adb)
if [ -n "$SERIAL" ]; then
  ADB=(adb -s "$SERIAL")
fi

device() {
  "${ADB[@]}" "$@"
}

cleanup() {
  if [ -n "$STOP_FORWARD_PORT" ]; then
    device forward --remove "tcp:$STOP_FORWARD_PORT" >/dev/null 2>&1 || true
  fi
  if [ -n "$FORWARD_PORT" ]; then
    device forward --remove "tcp:$FORWARD_PORT" >/dev/null 2>&1 || true
  fi
  if [ -n "$ACTIVE_ROOT" ] && [ "${#REMOTE_STAGED_FILES[@]}" -gt 0 ]; then
    local staged=""
    for staged in "${REMOTE_STAGED_FILES[@]}"; do
      if [ -n "$staged" ]; then
        run_root "rm -rf '$staged'" >/dev/null 2>&1 || true
      fi
    done
  fi
  if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

track_remote_stage() {
  REMOTE_STAGED_FILES+=("$1")
}

untrack_remote_stage() {
  local target="$1"
  local kept=()
  local item=""
  if [ "${#REMOTE_STAGED_FILES[@]}" -gt 0 ]; then
    for item in "${REMOTE_STAGED_FILES[@]}"; do
      if [ "$item" != "$target" ]; then
        kept+=("$item")
      fi
    done
  fi
  REMOTE_STAGED_FILES=()
  if [ "${#kept[@]}" -gt 0 ]; then
    REMOTE_STAGED_FILES=("${kept[@]}")
  fi
}

ensure_work_dir() {
  if [ -z "$WORK_DIR" ]; then
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pockd-install.XXXXXX")"
  fi
}

run_with_timeout() {
  local seconds="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$seconds" "$@"
  elif command -v perl >/dev/null 2>&1; then
    perl -e 'alarm shift; exec @ARGV' "$seconds" "$@"
  else
    "$@"
  fi
}

generate_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    python3 -c 'import secrets; print(secrets.token_hex(32))'
  fi
}

run_root() {
  local cmd="$1"
  local sq="'"
  local rep="'\\''"
  local escaped=""
  case "$ACTIVE_ROOT" in
    adb-root)
      device shell "$cmd"
      ;;
    su-dash-c)
      escaped="${cmd//$sq/$rep}"
      device shell "su -c '$escaped'"
      ;;
    su-zero)
      escaped="${cmd//$sq/$rep}"
      device shell "su 0 sh -c '$escaped'"
      ;;
    *)
      fail "root access is not initialized"
      ;;
  esac
}

detect_root() {
  local uid=""
  local su_path=""
  if [ "$ROOT_METHOD" = "auto" ] || [ "$ROOT_METHOD" = "adb-root" ]; then
    uid="$(run_with_timeout 5 "${ADB[@]}" shell id -u 2>/dev/null | tr -d '\r\n ' || true)"
    if [ "$uid" = "0" ]; then
      ACTIVE_ROOT="adb-root"
      return 0
    fi
    log "trying adb root"
    run_with_timeout 10 "${ADB[@]}" root >/dev/null 2>&1 || true
    run_with_timeout 15 "${ADB[@]}" wait-for-device >/dev/null 2>&1 || true
    sleep 1
    uid="$(run_with_timeout 5 "${ADB[@]}" shell id -u 2>/dev/null | tr -d '\r\n ' || true)"
    if [ "$uid" = "0" ]; then
      ACTIVE_ROOT="adb-root"
      return 0
    fi
  fi

  if [ "$ROOT_METHOD" = "auto" ] || [ "$ROOT_METHOD" = "su" ]; then
    log "trying su -c root (Magisk / KernelSU)"
    su_path="$(run_with_timeout 5 "${ADB[@]}" shell 'command -v su 2>/dev/null || true' 2>/dev/null | tr -d '\r\n ' || true)"
    if [ "$su_path" = "/debug_ramdisk/su" ]; then
      log "skipping /debug_ramdisk/su stub (known to block on userdebug builds)"
    else
      uid="$(run_with_timeout 6 "${ADB[@]}" shell "su -c 'id -u'" 2>/dev/null | tr -d '\r\n ' || true)"
      if [ "$uid" = "0" ]; then
        ACTIVE_ROOT="su-dash-c"
        return 0
      fi
      uid="$(run_with_timeout 6 "${ADB[@]}" shell "su 0 id -u" 2>/dev/null | tr -d '\r\n ' || true)"
      if [ "$uid" = "0" ]; then
        ACTIVE_ROOT="su-zero"
        return 0
      fi
    fi
  fi

  fail "could not acquire root via adb root or su -c; enable Rooted debugging on userdebug ROMs or grant shell root in Magisk/KernelSU"
}

local_sha256() {
  python3 - "$1" <<'PYTHON'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as fh:
    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
        h.update(chunk)
print(h.hexdigest().lower())
PYTHON
}

local_file_size() {
  python3 - "$1" <<'PYTHON'
import os, sys
print(os.path.getsize(sys.argv[1]))
PYTHON
}

check_host_work_space() {
  local min_bytes="$1"
  ensure_work_dir
  python3 - "$WORK_DIR" "$min_bytes" <<'PYTHON' || fail "insufficient free disk space in host work directory $WORK_DIR"
import os, sys
path, needed = sys.argv[1], int(sys.argv[2])
st = os.statvfs(path)
avail = st.f_bavail * st.f_frsize
if avail < needed:
    sys.stderr.write(
        "host free space too low in %s: %.2f GiB available, need at least %.2f GiB\n"
        % (path, avail / (1024 ** 3), needed / (1024 ** 3))
    )
    sys.exit(1)
PYTHON
}

check_device_data_space() {
  local needed_bytes="$1"
  local df_out=""
  df_out="$(device shell df -k /data 2>/dev/null || true)"
  python3 - "$df_out" "$needed_bytes" "$DATA_FREE_SAFETY_BYTES" <<'PYTHON' || fail "insufficient free space on device /data"
import sys

raw, needed, margin = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
lines = [line.strip() for line in raw.splitlines() if line.strip()]
if len(lines) < 2:
    sys.stderr.write("unexpected df -k /data output\n")
    sys.exit(1)
body = lines[1:]
tokens = body[0].split()
if len(tokens) == 1 and len(body) >= 2:
    tokens = [tokens[0]] + body[1].split()
if len(tokens) < 6 or not tokens[3].isdigit():
    sys.stderr.write("unable to parse df -k /data output\n")
    sys.exit(1)
avail_bytes = int(tokens[3]) * 1024
required_bytes = needed + margin
if avail_bytes < required_bytes:
    sys.stderr.write(
        "device /data free space %.2f GiB is below required %.2f GiB (image + 512 MiB margin)\n"
        % (avail_bytes / (1024 ** 3), required_bytes / (1024 ** 3))
    )
    sys.exit(1)
PYTHON
}

push_root_file() {
  local local_path="$1"
  local remote_path="$2"
  local mode="$3"
  local owner="$4"
  local expected_sha=""
  local device_sha=""
  local rand_tag=""
  local tmp_stage=""
  local root_stage=""
  expected_sha="$(local_sha256 "$local_path")"
  rand_tag="$(generate_token | cut -c1-12)"
  tmp_stage="/data/local/tmp/pockd-stage-$(basename "$remote_path").$rand_tag"
  root_stage="$DEVICE_STATE/stage-$(basename "$remote_path").$rand_tag"
  track_remote_stage "$tmp_stage"
  device push "$local_path" "$tmp_stage" >/dev/null
  track_remote_stage "$root_stage"
  run_root "mv -f '$tmp_stage' '$root_stage' && chown $owner '$root_stage' && chmod $mode '$root_stage'" >/dev/null
  untrack_remote_stage "$tmp_stage"
  device_sha="$(run_root "sha256sum '$root_stage' 2>/dev/null | awk '{print \$1}'" | tr -d '\r\n ' | tr 'A-F' 'a-f' || true)"
  if [ -z "$device_sha" ] || [ "$device_sha" != "$expected_sha" ]; then
    run_root "rm -f '$root_stage'" >/dev/null 2>&1 || true
    untrack_remote_stage "$root_stage"
    fail "staged sha256 verification failed on device for $remote_path (expected $expected_sha, got '${device_sha:-empty}')"
  fi
  run_root "mv -f '$root_stage' '$remote_path' && { restorecon '$remote_path' >/dev/null 2>&1 || true; }" >/dev/null
  untrack_remote_stage "$root_stage"
}

push_root_dir() {
  local local_dir="$1"
  local remote_dir="$2"
  local parent_dir=""
  local rand_tag=""
  local local_tar=""
  local tmp_stage_tar=""
  local root_stage_tar=""
  local stage_new=""
  local stage_old=""
  local expected_sha=""
  local device_sha=""
  ensure_work_dir
  parent_dir="$(dirname "$remote_dir")"
  rand_tag="$(generate_token | cut -c1-12)"
  local_tar="$WORK_DIR/rootfs-dir.$rand_tag.tar"
  tmp_stage_tar="/data/local/tmp/pockd-stage-rootfs.$rand_tag.tar"
  root_stage_tar="$DEVICE_STATE/stage-rootfs.$rand_tag.tar"
  stage_new="$remote_dir.new.$rand_tag"
  stage_old="$remote_dir.old.$rand_tag"
  tar -C "$local_dir" -cpf "$local_tar" .
  expected_sha="$(local_sha256 "$local_tar")"
  check_device_data_space "$(local_file_size "$local_tar")"
  track_remote_stage "$tmp_stage_tar"
  track_remote_stage "$stage_new"
  device push "$local_tar" "$tmp_stage_tar" >/dev/null
  track_remote_stage "$root_stage_tar"
  run_root "mv -f '$tmp_stage_tar' '$root_stage_tar' && chown root:root '$root_stage_tar' && chmod 0600 '$root_stage_tar'" >/dev/null
  untrack_remote_stage "$tmp_stage_tar"
  device_sha="$(run_root "sha256sum '$root_stage_tar' 2>/dev/null | awk '{print \$1}'" | tr -d '\r\n ' | tr 'A-F' 'a-f' || true)"
  if [ -z "$device_sha" ] || [ "$device_sha" != "$expected_sha" ]; then
    fail "staged rootfs tar sha256 mismatch on device"
  fi
  run_root "mkdir -p '$parent_dir' && rm -rf '$stage_new' '$stage_old' && mkdir -p '$stage_new' && tar -C '$stage_new' -pxf '$root_stage_tar' && rm -f '$root_stage_tar'" >/dev/null
  untrack_remote_stage "$root_stage_tar"
  run_root "if [ -d '$remote_dir' ]; then mv '$remote_dir' '$stage_old'; fi && mv '$stage_new' '$remote_dir' && rm -rf '$stage_old'" >/dev/null
  untrack_remote_stage "$stage_new"
}

stream_limited_to_file() {
  local out_path="$1"
  local limit="$2"
  python3 -c '
import sys
out_path, limit = sys.argv[1], int(sys.argv[2])
total = 0
with open(out_path, "wb") as out:
    while True:
        chunk = sys.stdin.buffer.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            sys.stderr.write("decompressed rootfs exceeds safety limit (%d bytes)\n" % limit)
            sys.exit(1)
        out.write(chunk)
if total == 0:
    sys.stderr.write("decompressed rootfs is empty\n")
    sys.exit(1)
' "$out_path" "$limit"
}

decompress_rootfs_if_needed() {
  local source_path="$1"
  local target_path=""
  local src_size=""
  case "$source_path" in
    *.zst|*.gz|*.xz)
      ensure_work_dir
      src_size="$(local_file_size "$source_path")"
      check_host_work_space "$((src_size * 2 + 268435456))"
      target_path="$WORK_DIR/rootfs.img"
      ;;
  esac
  case "$source_path" in
    *.zst)
      command -v zstd >/dev/null 2>&1 || fail "zstd is required to decompress $(basename "$source_path")"
      log "decompressing $(basename "$source_path") with zstd"
      zstd -d -c -- "$source_path" | stream_limited_to_file "$target_path" "$MAX_DECOMPRESSED_BYTES"
      READY_IMG="$target_path"
      ;;
    *.gz)
      command -v gzip >/dev/null 2>&1 || fail "gzip is required to decompress $(basename "$source_path")"
      log "decompressing $(basename "$source_path") with gzip"
      gzip -dc -- "$source_path" | stream_limited_to_file "$target_path" "$MAX_DECOMPRESSED_BYTES"
      READY_IMG="$target_path"
      ;;
    *.xz)
      command -v xz >/dev/null 2>&1 || fail "xz is required to decompress $(basename "$source_path")"
      log "decompressing $(basename "$source_path") with xz"
      xz -dc -- "$source_path" | stream_limited_to_file "$target_path" "$MAX_DECOMPRESSED_BYTES"
      READY_IMG="$target_path"
      ;;
    *)
      [ "$(local_file_size "$source_path")" -gt 0 ] || fail "rootfs image $source_path is empty"
      READY_IMG="$source_path"
      ;;
  esac
}

stop_running_daemon() {
  local init_svc=""
  local old_token=""
  init_svc="$(run_root "getprop init.svc.pockd 2>/dev/null || true" | tr -d '\r\n ' || true)"
  if [ "$init_svc" = "running" ] || [ "$init_svc" = "restarting" ]; then
    log "stopping init-managed pockd service"
    run_root "stop pockd >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
  fi

  old_token="$(run_root "cat $DEVICE_TOKEN 2>/dev/null || true" | tr -d '\r\n ' | tr 'A-F' 'a-f' || true)"
  if printf '%s' "$old_token" | grep -Eq '^[0-9a-f]{64}$'; then
    STOP_FORWARD_PORT="$(device forward tcp:0 "tcp:$PORT" 2>/dev/null | tr -d '\r\n ' || true)"
    if [ -n "$STOP_FORWARD_PORT" ]; then
      log "requesting graceful container STOP before restarting daemon"
      POCKD_PORT="$STOP_FORWARD_PORT" POCKD_TOKEN="$old_token" python3 - <<'PYTHON' >/dev/null 2>&1 || true
import hashlib
import hmac
import os
import secrets
import socket

def recv_line(sock, buf):
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    if b"\n" in buf:
        line, buf = buf.split(b"\n", 1)
        return line.decode("utf-8", "replace").strip(), buf
    return buf.decode("utf-8", "replace").strip(), b""

port = int(os.environ["POCKD_PORT"])
token = os.environ["POCKD_TOKEN"]
client_nonce = secrets.token_hex(32)
with socket.create_connection(("127.0.0.1", port), timeout=3) as link:
    link.settimeout(12)
    link.sendall(("AUTH_CHALLENGE %s\n" % client_nonce).encode("utf-8"))
    buf = b""
    chal, buf = recv_line(link, buf)
    parts = chal.split()
    if len(parts) == 3 and parts[0] == "CHALLENGE":
        server_nonce, server_proof = parts[1].lower(), parts[2].lower()
        expected_server = hmac.new(
            token.encode("ascii"),
            ("pockd-server-v1:%s:%s" % (client_nonce, server_nonce)).encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if hmac.compare_digest(server_proof, expected_server):
            client_proof = hmac.new(
                token.encode("ascii"),
                ("pockd-client-v1:%s:%s" % (client_nonce, server_nonce)).encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            link.sendall(("AUTH_PROOF %s\nSTOP\n" % client_proof).encode("utf-8"))
            for _ in range(2):
                line, buf = recv_line(link, buf)
                if not line:
                    break
PYTHON
      device forward --remove "tcp:$STOP_FORWARD_PORT" >/dev/null 2>&1 || true
      STOP_FORWARD_PORT=""
    fi
  fi

  if [ -n "$(run_root "pidof pockd 2>/dev/null || true" | tr -d '\r\n ')" ]; then
    log "sending SIGTERM to running pockd"
    run_root "pkill -TERM -x pockd >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
    for _wait in $(seq 1 30); do
      if [ -z "$(run_root "pidof pockd 2>/dev/null || true" | tr -d '\r\n ')" ]; then
        break
      fi
      sleep 0.5
    done
    if [ -n "$(run_root "pidof pockd 2>/dev/null || true" | tr -d '\r\n ')" ]; then
      log "pockd did not exit after 15s; sending SIGKILL"
      run_root "pkill -9 -x pockd >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
      sleep 1
    fi
  fi
}

verify_rootfs_unmounted() {
  local busy=""
  busy="$(run_root "
    for target in '$DEVICE_ROOTFS_IMAGE' '$DEVICE_ROOTFS_DIR/root' '$DEVICE_STATE/root' '/data/misc/pockd/state/root'; do
      hit=\$(grep -F \"\$target\" /proc/mounts /proc/self/mountinfo 2>/dev/null | head -n 1 || true)
      if [ -n \"\$hit\" ]; then
        printf '%s\n' \"\$hit\"
        exit 0
      fi
    done
    for bf in /sys/block/loop*/loop/backing_file; do
      [ -r \"\$bf\" ] || continue
      val=\$(cat \"\$bf\" 2>/dev/null || true)
      case \"\$val\" in
        *'$DEVICE_ROOTFS_IMAGE'*)
          printf '%s=%s\n' \"\$bf\" \"\$val\"
          exit 0
          ;;
      esac
    done
  " | tr -d '\r' || true)"
  if [ -n "$busy" ]; then
    fail "$DEVICE_ROOTFS_IMAGE is still mounted or attached to a loop device ($busy); refusing to overwrite or double-mount"
  fi
}

curl_https() {
  local send_auth="$1"
  local url="$2"
  local output_path="$3"
  local extra_flags=()
  if [ "$send_auth" = "api" ]; then
    extra_flags=(-fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3)
  else
    extra_flags=(-fL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3)
  fi
  if [ "$send_auth" = "api" ] && [ -n "${GITHUB_TOKEN:-}" ]; then
    if ! printf '%s' "$GITHUB_TOKEN" | grep -Eq '^[A-Za-z0-9_.-]+$'; then
      fail "GITHUB_TOKEN contains invalid characters"
    fi
    printf 'header = "Accept: application/vnd.github+json"\nheader = "User-Agent: pockd-installer"\nheader = "Authorization: Bearer %s"\n' "$GITHUB_TOKEN" |
      curl "${extra_flags[@]}" --config - "$url" -o "$output_path"
  elif [ "$send_auth" = "api" ]; then
    curl "${extra_flags[@]}" -H "Accept: application/vnd.github+json" -H "User-Agent: pockd-installer" "$url" -o "$output_path"
  else
    curl "${extra_flags[@]}" -H "User-Agent: pockd-installer" "$url" -o "$output_path"
  fi
}

verify_sha256_required() {
  local file_path="$1"
  local asset_name="$2"
  local sums_file="$3"
  if [ "$ALLOW_UNVERIFIED" -eq 1 ]; then
    log "WARNING: skipping SHA-256 verification for $asset_name (--allow-unverified)"
    return 0
  fi
  [ -f "$sums_file" ] || fail "missing SHA256SUMS manifest for $asset_name (pass --allow-unverified to override)"
  local digest=""
  digest="$(python3 - "$file_path" "$asset_name" "$sums_file" <<'PYTHON'
import hashlib
import os
import sys

file_path, asset_name, sums_file = sys.argv[1], sys.argv[2], sys.argv[3]
expected = None
with open(sums_file, "r", encoding="utf-8", errors="replace") as handle:
    for raw in handle:
        parts = raw.strip().split()
        if len(parts) >= 2:
            digest = parts[0].lower()
            name = os.path.basename(parts[1].lstrip("*"))
            if name == asset_name and len(digest) == 64:
                expected = digest
                break
if expected is None:
    sys.stderr.write("no SHA-256 entry found in SHA256SUMS for %s\n" % asset_name)
    sys.exit(1)
hasher = hashlib.sha256()
with open(file_path, "rb") as handle:
    while True:
        chunk = handle.read(1024 * 1024)
        if not chunk:
            break
        hasher.update(chunk)
actual = hasher.hexdigest().lower()
if actual != expected:
    sys.stderr.write("sha256 mismatch for %s: expected %s got %s\n" % (asset_name, expected, actual))
    sys.exit(1)
sys.stdout.write(actual + "\n")
PYTHON
  )" || return 1
  log "verified $asset_name sha256=${digest:0:16}..."
}

verify_ed25519_detached() {
  local file_path="$1"
  local sig_path="$2"
  local label="$3"
  if [ "$ALLOW_UNVERIFIED" -eq 1 ]; then
    log "WARNING: skipping Ed25519 signature verification for $label (--allow-unverified)"
    return 0
  fi
  local rc=0
  python3 - "$file_path" "$sig_path" "$PINNED_RELEASE_PUBKEY_HEX" <<'PYTHON' || rc=$?
import base64
import os
import shutil
import subprocess
import sys
import tempfile

file_path, sig_path, pub_hex = sys.argv[1], sys.argv[2], sys.argv[3].strip().lower()
with open(sig_path, "rb") as fh:
    sig_bytes = fh.read()
if len(sig_bytes) != 64:
    sys.stderr.write("invalid detached Ed25519 signature length: %d\n" % len(sig_bytes))
    sys.exit(1)

spki_prefix = bytes.fromhex("302a300506032b6570032100")
raw_pub = bytes.fromhex(pub_hex)
b64 = base64.encodebytes(spki_prefix + raw_pub).decode("ascii")
pub_pem = ("-----BEGIN PUBLIC KEY-----\n%s-----END PUBLIC KEY-----\n" % b64).encode("ascii")

openssl_bin = shutil.which("openssl")
if openssl_bin:
    with tempfile.TemporaryDirectory() as td:
        pub_path = os.path.join(td, "pub.pem")
        with open(pub_path, "wb") as fh:
            fh.write(pub_pem)
        proc = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                pub_path,
                "-rawin",
                "-in",
                file_path,
                "-sigfile",
                sig_path,
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            sys.exit(0)
        err_text = (proc.stderr or proc.stdout or "").lower()
        if "unknown option" not in err_text and "unsupported" not in err_text:
            sys.stderr.write("Ed25519 verification failed: %s\n" % (proc.stderr or proc.stdout).strip())
            sys.exit(1)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ImportError:
    sys.exit(2)

with open(file_path, "rb") as fh:
    data = fh.read()
try:
    Ed25519PublicKey.from_public_bytes(raw_pub).verify(sig_bytes, data)
except InvalidSignature:
    sys.stderr.write("Ed25519 signature verification failed\n")
    sys.exit(1)
PYTHON
  if [ "$rc" -eq 0 ]; then
    log "verified Ed25519 signature for $label"
    return 0
  elif [ "$rc" -eq 2 ]; then
    log "WARNING: host lacks openssl/cryptography Ed25519 verifier; skipping Ed25519 check for $label (SHA-256 still enforced)"
    return 0
  else
    fail "Ed25519 signature verification failed for $label"
  fi
}

verify_daemon_sig_manifest() {
  local binary_path="$1"
  local sig_manifest_path="$2"
  local label="$3"
  if [ "$ALLOW_UNVERIFIED" -eq 1 ]; then
    log "WARNING: skipping daemon Ed25519 manifest check for $label (--allow-unverified)"
    return 0
  fi
  local rc=0
  python3 - "$binary_path" "$sig_manifest_path" "$PINNED_RELEASE_PUBKEY_HEX" <<'PYTHON' || rc=$?
import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

bin_path, sig_path, pub_hex = sys.argv[1], sys.argv[2], sys.argv[3].strip().lower()
with open(sig_path, "rb") as fh:
    raw = fh.read()
text = raw.decode("ascii")
if not text.endswith("\n"):
    sys.stderr.write("daemon signature manifest missing trailing newline\n")
    sys.exit(1)
lines = text.split("\n")[:-1]
if len(lines) != 6 or lines[0] != "pockd-daemon-update-v1":
    sys.stderr.write("daemon signature manifest format invalid\n")
    sys.exit(1)
fields = {}
for line, key in zip(lines[1:], ("version", "arch", "size", "sha256", "sig")):
    prefix = key + "="
    if not line.startswith(prefix):
        sys.stderr.write("daemon signature manifest missing %s=\n" % key)
        sys.exit(1)
    fields[key] = line[len(prefix):]
if fields["arch"] != "arm64" or not re.fullmatch(r"[0-9a-f]{64}", fields["sha256"]) or not re.fullmatch(r"[0-9a-f]{128}", fields["sig"]):
    sys.stderr.write("daemon signature manifest fields invalid\n")
    sys.exit(1)
hasher = hashlib.sha256()
size = 0
with open(bin_path, "rb") as fh:
    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
        hasher.update(chunk)
        size += len(chunk)
if str(size) != fields["size"] or hasher.hexdigest().lower() != fields["sha256"]:
    sys.stderr.write("daemon binary does not match signed manifest size/sha256\n")
    sys.exit(1)
payload = ("\n".join(lines[:5]) + "\n").encode("ascii")
sig_bytes = bytes.fromhex(fields["sig"])
raw_pub = bytes.fromhex(pub_hex)
spki_prefix = bytes.fromhex("302a300506032b6570032100")
b64 = base64.encodebytes(spki_prefix + raw_pub).decode("ascii")
pub_pem = ("-----BEGIN PUBLIC KEY-----\n%s-----END PUBLIC KEY-----\n" % b64).encode("ascii")

openssl_bin = shutil.which("openssl")
if openssl_bin:
    with tempfile.TemporaryDirectory() as td:
        pub_p = os.path.join(td, "pub.pem")
        msg_p = os.path.join(td, "payload")
        sig_p = os.path.join(td, "sig.bin")
        with open(pub_p, "wb") as fh:
            fh.write(pub_pem)
        with open(msg_p, "wb") as fh:
            fh.write(payload)
        with open(sig_p, "wb") as fh:
            fh.write(sig_bytes)
        proc = subprocess.run(
            [openssl_bin, "pkeyutl", "-verify", "-pubin", "-inkey", pub_p, "-rawin", "-in", msg_p, "-sigfile", sig_p],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            sys.exit(0)
        err_text = (proc.stderr or proc.stdout or "").lower()
        if "unknown option" not in err_text and "unsupported" not in err_text:
            sys.stderr.write("daemon Ed25519 verification failed: %s\n" % (proc.stderr or proc.stdout).strip())
            sys.exit(1)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ImportError:
    sys.exit(2)

try:
    Ed25519PublicKey.from_public_bytes(raw_pub).verify(sig_bytes, payload)
except InvalidSignature:
    sys.stderr.write("daemon Ed25519 signature verification failed\n")
    sys.exit(1)
PYTHON
  if [ "$rc" -eq 0 ]; then
    log "verified Ed25519 daemon signature for $label"
    return 0
  elif [ "$rc" -eq 2 ]; then
    log "WARNING: host lacks openssl/cryptography Ed25519 verifier; skipping Ed25519 check for $label (SHA-256 still enforced)"
    return 0
  else
    fail "daemon Ed25519 signature verification failed for $label"
  fi
}

download_release_assets() {
  ensure_work_dir
  local meta_file="$WORK_DIR/release.json"
  local sums_file="$WORK_DIR/SHA256SUMS"
  local sums_sig_file="$WORK_DIR/SHA256SUMS.sig"
  local daemon_sig_file="$WORK_DIR/pockd-arm64.sig"

  log "fetching release metadata from $RELEASE_API_URL"
  curl_https "api" "$RELEASE_API_URL" "$meta_file" ||
    fail "failed to fetch release metadata from $RELEASE_API_URL"

  local resolved=""
  resolved="$(python3 - "$meta_file" "$DISTRO" <<'PYTHON'
import json
import re
import sys
from urllib.parse import urlparse

meta_path, distro = sys.argv[1], sys.argv[2].lower()
with open(meta_path, "r", encoding="utf-8") as handle:
    release = json.load(handle)

assets = release.get("assets") or []
tag = release.get("tag_name") or "unknown"
name_re = re.compile(r"^[A-Za-z0-9._+-]+$")
allowed_hosts = {
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "dl.nonbiri.dev",
}

def safe_asset(item):
    name = (item.get("name") or "").strip()
    url = (item.get("browser_download_url") or "").strip()
    if not name or name in (".", "..") or not name_re.match(name):
        return "", ""
    parsed = urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in allowed_hosts:
        return "", ""
    return name, url

def pick(predicate):
    for item in assets:
        name, url = safe_asset(item)
        if name and url and predicate(name.lower()):
            return name, url
    return "", ""

apk_name, apk_url = pick(lambda n: n.endswith(".apk") and ("pockd" in n or "release" in n))
if not apk_url:
    apk_name, apk_url = pick(lambda n: n.endswith(".apk"))

daemon_name, daemon_url = pick(
    lambda n: "arm64" in n
    and ("linuxd" in n or "pockd" in n)
    and not n.endswith((".apk", ".img", ".zst", ".gz", ".xz", ".sha256", ".txt", ".json", ".sig"))
)

rootfs_exts = (".img.zst", ".img.gz", ".img.xz", ".img")
rootfs_name, rootfs_url = pick(lambda n: distro in n and n.endswith(rootfs_exts))
if not rootfs_url:
    rootfs_name, rootfs_url = pick(lambda n: "rootfs" in n and n.endswith(rootfs_exts))

sums_name, sums_url = pick(lambda n: n in ("sha256sums", "sha256sums.txt"))
if not sums_url:
    sums_name, sums_url = pick(lambda n: "sha256" in n and not n.endswith((".apk", ".img", ".zst", ".gz", ".xz", ".sig")))

sums_sig_name, sums_sig_url = pick(lambda n: n == "sha256sums.sig")
daemon_sig_name, daemon_sig_url = pick(
    lambda n: n.endswith(".sig") and "arm64" in n and ("pockd" in n or "linuxd" in n)
)

for label, val in [
    ("TAG", tag),
    ("APK_NAME", apk_name),
    ("APK_URL", apk_url),
    ("DAEMON_NAME", daemon_name),
    ("DAEMON_URL", daemon_url),
    ("DAEMON_SIG_NAME", daemon_sig_name),
    ("DAEMON_SIG_URL", daemon_sig_url),
    ("ROOTFS_NAME", rootfs_name),
    ("ROOTFS_URL", rootfs_url),
    ("SUMS_NAME", sums_name),
    ("SUMS_URL", sums_url),
    ("SUMS_SIG_NAME", sums_sig_name),
    ("SUMS_SIG_URL", sums_sig_url),
]:
    sys.stdout.write("%s\t%s\n" % (label, val))
PYTHON
  )"

  local tag="" apk_name="" apk_url="" daemon_name="" daemon_url="" daemon_sig_name="" daemon_sig_url=""
  local rootfs_name="" rootfs_url="" sums_name="" sums_url="" sums_sig_name="" sums_sig_url=""
  while IFS=$'\t' read -r key val; do
    case "$key" in
      TAG) tag="$val" ;;
      APK_NAME) apk_name="$val" ;;
      APK_URL) apk_url="$val" ;;
      DAEMON_NAME) daemon_name="$val" ;;
      DAEMON_URL) daemon_url="$val" ;;
      DAEMON_SIG_NAME) daemon_sig_name="$val" ;;
      DAEMON_SIG_URL) daemon_sig_url="$val" ;;
      ROOTFS_NAME) rootfs_name="$val" ;;
      ROOTFS_URL) rootfs_url="$val" ;;
      SUMS_NAME) sums_name="$val" ;;
      SUMS_URL) sums_url="$val" ;;
      SUMS_SIG_NAME) sums_sig_name="$val" ;;
      SUMS_SIG_URL) sums_sig_url="$val" ;;
    esac
  done <<< "$resolved"

  log "resolved release tag $tag"

  if [ -n "$sums_url" ]; then
    log "downloading checksum manifest $sums_name"
    if ! curl_https "asset" "$sums_url" "$sums_file"; then
      rm -f "$sums_file"
      if [ "$ALLOW_UNVERIFIED" -eq 0 ]; then
        fail "failed to download $sums_name (pass --allow-unverified to override)"
      fi
    fi
  elif [ "$ALLOW_UNVERIFIED" -eq 0 ]; then
    fail "release $tag in $REPO has no SHA256SUMS asset (pass --allow-unverified to override)"
  fi

  if [ -f "$sums_file" ] && [ -n "$sums_sig_url" ]; then
    log "downloading checksum signature $sums_sig_name"
    if curl_https "asset" "$sums_sig_url" "$sums_sig_file"; then
      verify_ed25519_detached "$sums_file" "$sums_sig_file" "$sums_name"
    elif [ "$ALLOW_UNVERIFIED" -eq 0 ]; then
      fail "failed to download $sums_sig_name (pass --allow-unverified to override)"
    fi
  fi

  if [ "$SKIP_APP" -eq 0 ] && [ -z "$APK" ]; then
    [ -n "$apk_url" ] || fail "release $tag in $REPO has no APK asset"
    APK="$WORK_DIR/$apk_name"
    log "downloading $apk_name"
    curl_https "asset" "$apk_url" "$APK"
    verify_sha256_required "$APK" "$apk_name" "$sums_file" || fail "checksum verification failed for $apk_name"
  fi

  if [ "$SKIP_DAEMON" -eq 0 ] && [ -z "$DAEMON_BINARY" ]; then
    [ -n "$daemon_url" ] || fail "release $tag in $REPO has no arm64 daemon asset"
    DAEMON_BINARY="$WORK_DIR/$daemon_name"
    log "downloading $daemon_name"
    curl_https "asset" "$daemon_url" "$DAEMON_BINARY"
    verify_sha256_required "$DAEMON_BINARY" "$daemon_name" "$sums_file" || fail "checksum verification failed for $daemon_name"
    if [ -n "$daemon_sig_url" ]; then
      log "downloading daemon signature $daemon_sig_name"
      if curl_https "asset" "$daemon_sig_url" "$daemon_sig_file"; then
        verify_sha256_required "$daemon_sig_file" "$daemon_sig_name" "$sums_file" || fail "checksum verification failed for $daemon_sig_name"
        verify_daemon_sig_manifest "$DAEMON_BINARY" "$daemon_sig_file" "$daemon_name"
      elif [ "$ALLOW_UNVERIFIED" -eq 0 ]; then
        fail "failed to download $daemon_sig_name (pass --allow-unverified to override)"
      fi
    fi
    chmod 0755 "$DAEMON_BINARY"
  fi

  if [ "$NO_ROOTFS" -eq 0 ] && [ -z "$ROOTFS_IMG" ] && [ -z "$ROOTFS_DIR" ]; then
    if [ "$EXISTING_ROOTFS_IMAGE" -eq 1 ] && [ "$REPLACE_ROOTFS" -eq 0 ]; then
      log "preserving existing $DEVICE_ROOTFS_IMAGE (pass --replace-rootfs to overwrite)"
    elif [ -n "$rootfs_url" ]; then
      ROOTFS_IMG="$WORK_DIR/$rootfs_name"
      log "downloading $rootfs_name"
      curl_https "asset" "$rootfs_url" "$ROOTFS_IMG"
      verify_sha256_required "$ROOTFS_IMG" "$rootfs_name" "$sums_file" || fail "checksum verification failed for $rootfs_name"
    else
      log "release $tag has no rootfs asset for $DISTRO; will keep existing device rootfs or use host-pty"
    fi
  fi
}

state="$(device get-state 2>/dev/null || true)"
[ "$state" = "device" ] || fail "no connected adb device (adb get-state returned '${state:-none}')"

abi="$(device shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r\n ' || true)"
abilist="$(device shell getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r\n ' || true)"
case "$abi,$abilist" in
  *arm64-v8a*)
    log "detected arm64 device (abi=$abi)"
    ;;
  *)
    fail "unsupported device ABI '${abi:-unknown}'; arm64-v8a is required"
    ;;
esac

detect_root
log "root access ready ($ACTIVE_ROOT)"

if run_root "[ -f $DEVICE_ROOTFS_IMAGE ]" >/dev/null 2>&1; then
  EXISTING_ROOTFS_IMAGE=1
fi
if run_root "[ -d $DEVICE_ROOTFS_DIR/root ]" >/dev/null 2>&1; then
  EXISTING_ROOTFS_DIR=1
fi

DAEMON_RUNNING=0
if [ -n "$(run_root "pidof pockd 2>/dev/null || true" | tr -d '\r\n ')" ]; then
  DAEMON_RUNNING=1
fi

NEED_START=1
if [ "$SKIP_DAEMON" -eq 1 ]; then
  NEED_START=0
elif [ "$DAEMON_RUNNING" -eq 1 ] && [ "$RESTART" -eq 0 ]; then
  NEED_START=0
fi

WILL_WRITE_ROOTFS=0
if [ -n "$ROOTFS_IMG" ] || [ -n "$ROOTFS_DIR" ]; then
  WILL_WRITE_ROOTFS=1
elif [ "$FROM_RELEASE" -eq 1 ] && [ "$NO_ROOTFS" -eq 0 ] && { [ "$EXISTING_ROOTFS_IMAGE" -eq 0 ] || [ "$REPLACE_ROOTFS" -eq 1 ]; }; then
  WILL_WRITE_ROOTFS=1
fi

if [ "$WILL_WRITE_ROOTFS" -eq 1 ] && [ "$DAEMON_RUNNING" -eq 1 ] && [ "$NEED_START" -eq 0 ]; then
  fail "cannot replace rootfs while pockd is running with --no-restart or --skip-daemon"
fi

if [ "$FROM_RELEASE" -eq 1 ]; then
  download_release_assets
fi

if [ "$SKIP_APP" -eq 0 ]; then
  [ -f "$APK" ] || fail "missing APK $APK (build with check.sh or pass --from-release)"
fi

if [ "$SKIP_DAEMON" -eq 0 ] && [ "$NEED_START" -eq 1 ]; then
  [ -f "$DAEMON_BINARY" ] || fail "missing daemon binary $DAEMON_BINARY (run daemon/build-daemon.sh or pass --from-release)"
fi

if [ -n "$ROOTFS_IMG" ]; then
  [ -f "$ROOTFS_IMG" ] || fail "missing rootfs image $ROOTFS_IMG"
  decompress_rootfs_if_needed "$ROOTFS_IMG"
  check_device_data_space "$(local_file_size "$READY_IMG")"
fi

if [ -n "$ROOTFS_DIR" ]; then
  [ -d "$ROOTFS_DIR" ] || fail "missing rootfs directory $ROOTFS_DIR"
fi

if [ "$SKIP_APP" -eq 0 ]; then
  log "installing $(basename "$APK")"
  INSTALL_OUT=""
  if ! INSTALL_OUT="$(device install -r "$APK" 2>&1)"; then
    fail "apk install failed: $INSTALL_OUT"
  fi
  log "installed $PACKAGE"
fi
run_root "dumpsys deviceidle whitelist +$PACKAGE >/dev/null 2>&1 || true" >/dev/null 2>&1 || true

log "preparing device directories"
run_root "mkdir -p $DEVICE_STATE $DEVICE_ROOTFS_DIR $DEVICE_SHARED && chown root:root $DEVICE_STATE && chmod 0700 $DEVICE_STATE && rm -rf /data/local/tmp/pockd-stage-* $DEVICE_STATE/stage-* $DEVICE_STATE/pockd.update.*.tmp" >/dev/null
run_root "chmod 0771 $DEVICE_ROOTFS_DIR >/dev/null 2>&1 || true" >/dev/null
run_root "chmod 0775 $DEVICE_SHARED >/dev/null 2>&1 || true" >/dev/null
run_root "chown media_rw:media_rw $DEVICE_SHARED >/dev/null 2>&1 || true" >/dev/null

if [ "$DAEMON_RUNNING" -eq 1 ] && { [ "$NEED_START" -eq 1 ] || [ -n "$READY_IMG" ] || [ -n "$ROOTFS_DIR" ]; }; then
  stop_running_daemon
fi

if [ -n "$READY_IMG" ] || [ -n "$ROOTFS_DIR" ] || { [ "$NEED_START" -eq 1 ] && { [ "$EXISTING_ROOTFS_IMAGE" -eq 1 ] || [ "$EXISTING_ROOTFS_DIR" -eq 1 ]; }; }; then
  verify_rootfs_unmounted
fi

if [ -n "$READY_IMG" ]; then
  log "pushing rootfs image ($(du -h "$READY_IMG" | cut -f1)) to $DEVICE_ROOTFS_IMAGE"
  push_root_file "$READY_IMG" "$DEVICE_ROOTFS_IMAGE" "0600" "root:root"
fi

if [ -n "$ROOTFS_DIR" ]; then
  log "pushing rootfs directory to $DEVICE_ROOTFS_DIR/root"
  push_root_dir "$ROOTFS_DIR" "$DEVICE_ROOTFS_DIR/root"
fi

if [ "$SKIP_DAEMON" -eq 0 ]; then
  if [ "$NEED_START" -eq 1 ]; then
    log "pushing $(basename "$DAEMON_BINARY") to $DEVICE_DAEMON"
    push_root_file "$DAEMON_BINARY" "$DEVICE_DAEMON" "0700" "root:root"
  else
    log "leaving the running daemon and its binary untouched"
  fi
fi

if [ "$NEED_START" -eq 1 ]; then
  TOKEN="$(generate_token | tr 'A-F' 'a-f' | tr -d '\r\n ')"
  [ "${#TOKEN}" -eq 64 ] || fail "failed to generate a 64-hex bearer token"
  log "installing a fresh 256-bit bearer token"
  TOKEN_STAGE="$DEVICE_TOKEN.tmp.$(generate_token | cut -c1-12)"
  track_remote_stage "$TOKEN_STAGE"
  if [ "$ACTIVE_ROOT" = "adb-root" ]; then
    printf '%s\n' "$TOKEN" |
      device shell "umask 077; cat > '$TOKEN_STAGE' && chown root:root '$TOKEN_STAGE' && chmod 0600 '$TOKEN_STAGE' && mv -f '$TOKEN_STAGE' '$DEVICE_TOKEN' && { restorecon '$DEVICE_TOKEN' >/dev/null 2>&1 || true; }" >/dev/null
  elif [ "$ACTIVE_ROOT" = "su-dash-c" ]; then
    printf '%s\n' "$TOKEN" |
      device shell "su -c \"umask 077; cat > '$TOKEN_STAGE' && chown root:root '$TOKEN_STAGE' && chmod 0600 '$TOKEN_STAGE' && mv -f '$TOKEN_STAGE' '$DEVICE_TOKEN' && { restorecon '$DEVICE_TOKEN' >/dev/null 2>&1 || true; }\"" >/dev/null
  else
    printf '%s\n' "$TOKEN" |
      device shell "su 0 sh -c \"umask 077; cat > '$TOKEN_STAGE' && chown root:root '$TOKEN_STAGE' && chmod 0600 '$TOKEN_STAGE' && mv -f '$TOKEN_STAGE' '$DEVICE_TOKEN' && { restorecon '$DEVICE_TOKEN' >/dev/null 2>&1 || true; }\"" >/dev/null
  fi
  untrack_remote_stage "$TOKEN_STAGE"
  TOKEN_MODE="$(run_root "stat -c %a $DEVICE_TOKEN 2>/dev/null || true" | tr -d '\r\n ')"
  [ "$TOKEN_MODE" = "600" ] || fail "$DEVICE_TOKEN is mode ${TOKEN_MODE:-unknown}, expected 600"
  TOKEN_BACK="$(run_root "cat $DEVICE_TOKEN 2>/dev/null || true" | tr -d '\r\n ')"
  [ "$TOKEN_BACK" = "$TOKEN" ] || fail "$DEVICE_TOKEN read-back mismatch"
else
  log "reusing the token already loaded by the running daemon"
  TOKEN="$(run_root "cat $DEVICE_TOKEN 2>/dev/null || true" | tr -d '\r\n ' | tr 'A-F' 'a-f')"
  if ! printf '%s' "$TOKEN" | grep -Eq '^[0-9a-f]{64}$'; then
    fail "cannot read a valid 64-hex token from $DEVICE_TOKEN; rerun without --skip-daemon"
  fi
fi

ROOTFS_ARGS=""
if [ -n "$ROOTFS_DIR" ]; then
  ROOTFS_ARGS="--rootfs-dir $DEVICE_ROOTFS_DIR/root --auto-start"
elif [ -n "$READY_IMG" ]; then
  ROOTFS_ARGS="--rootfs-image $DEVICE_ROOTFS_IMAGE --auto-start"
elif run_root "[ -f $DEVICE_ROOTFS_IMAGE ]" >/dev/null 2>&1; then
  log "using existing rootfs image $DEVICE_ROOTFS_IMAGE"
  ROOTFS_ARGS="--rootfs-image $DEVICE_ROOTFS_IMAGE --auto-start"
elif run_root "[ -d $DEVICE_ROOTFS_DIR/root ]" >/dev/null 2>&1; then
  log "using existing rootfs directory $DEVICE_ROOTFS_DIR/root"
  ROOTFS_ARGS="--rootfs-dir $DEVICE_ROOTFS_DIR/root --auto-start"
else
  log "no rootfs found on device; starting in host-pty mode"
  ROOTFS_ARGS="--host-pty --host-shell /system/bin/sh"
fi

if [ "$NEED_START" -eq 1 ]; then
  START_CMD="$DEVICE_DAEMON --tcp $PORT --token-file $DEVICE_TOKEN --state-dir $DEVICE_STATE"
  START_CMD="$START_CMD --shared-host $DEVICE_SHARED --shared-guest $GUEST_SHARED"
  if [ "$NO_SUDO" -eq 1 ]; then
    START_CMD="$START_CMD --no-sudo"
  fi
  START_CMD="$START_CMD --distro $DISTRO $ROOTFS_ARGS"
  if run_root "$DEVICE_DAEMON --help 2>&1 | grep -q -- --log-file" >/dev/null 2>&1; then
    START_CMD="$START_CMD --log-file $DEVICE_LOG --log-max-bytes $DEVICE_LOG_MAX_BYTES"
    START_REDIRECT=">/dev/null 2>&1"
    log "the daemon owns $DEVICE_LOG with bounded rotation at $DEVICE_LOG_MAX_BYTES bytes"
  else
    START_REDIRECT=">/dev/null 2>&1"
    log "legacy daemon without --log-file; stdout/stderr redirected to /dev/null"
  fi
  log "starting pockd on 127.0.0.1:$PORT"
  if run_root "command -v setsid >/dev/null 2>&1" >/dev/null 2>&1; then
    run_root "nohup setsid $START_CMD $START_REDIRECT </dev/null &" >/dev/null 2>&1 || true
  else
    run_root "nohup $START_CMD $START_REDIRECT </dev/null &" >/dev/null 2>&1 || true
  fi
  sleep 2
fi

log "verifying control socket via adb forward"
FORWARD_PORT="$(device forward tcp:0 "tcp:$PORT" | tr -d '\r\n ')"
[ -n "$FORWARD_PORT" ] || fail "adb forward failed"

PING_OUTPUT=""
PING_OK=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  PING_RC=0
  PING_OUTPUT="$(POCKD_PORT="$FORWARD_PORT" POCKD_TOKEN="$TOKEN" python3 - <<'PYTHON'
import hashlib
import hmac
import os
import secrets
import socket
import sys

def recv_line(sock, buf):
    while b"\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            break
        buf += chunk
    if b"\n" in buf:
        line, buf = buf.split(b"\n", 1)
        return line.decode("utf-8", "replace").strip(), buf
    return buf.decode("utf-8", "replace").strip(), b""

port = int(os.environ["POCKD_PORT"])
token = os.environ["POCKD_TOKEN"]
client_nonce = secrets.token_hex(32)
try:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as link:
        link.settimeout(3)
        link.sendall(("AUTH_CHALLENGE %s\n" % client_nonce).encode("utf-8"))
        buf = b""
        chal_line, buf = recv_line(link, buf)
        parts = chal_line.split()
        if len(parts) != 3 or parts[0] != "CHALLENGE":
            sys.stderr.write("unexpected challenge %r\n" % (chal_line,))
            sys.exit(4)
        server_nonce, server_proof = parts[1].lower(), parts[2].lower()
        expected_server = hmac.new(
            token.encode("ascii"),
            ("pockd-server-v1:%s:%s" % (client_nonce, server_nonce)).encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(server_proof, expected_server):
            sys.stderr.write("server proof verification failed\n")
            sys.exit(5)
        client_proof = hmac.new(
            token.encode("ascii"),
            ("pockd-client-v1:%s:%s" % (client_nonce, server_nonce)).encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        link.sendall(("AUTH_PROOF %s\nPING\nSTATUS\n" % client_proof).encode("utf-8"))
        lines = []
        while len(lines) < 3:
            line, buf = recv_line(link, buf)
            if not line:
                break
            lines.append(line)
except OSError as problem:
    sys.stderr.write("%s\n" % problem)
    sys.exit(3)
if len(lines) < 2 or lines[0] != "OK" or lines[1] != "PONG":
    sys.stderr.write("unexpected handshake %s\n" % lines[:2])
    sys.exit(4)
sys.stdout.write("%s\n" % (lines[2] if len(lines) > 2 else ""))
PYTHON
  )" || PING_RC=$?
  if [ "$PING_RC" -eq 0 ]; then
    PING_OK=1
    break
  fi
  if [ "$PING_RC" -eq 5 ]; then
    fail "daemon server proof verification failed on 127.0.0.1:$PORT (possible port squatter or token mismatch)"
  fi
  sleep 1
done

if [ "$PING_OK" -ne 1 ]; then
  log "daemon log tail:"
  run_root "tail -n 20 $DEVICE_LOG 2>/dev/null || true" || true
  fail "pockd did not answer mutual AUTH plus PING on 127.0.0.1:$PORT"
fi

log "daemon answered PONG"
log "status ${PING_OUTPUT#OK }"

log "pairing $PACKAGE via DUMP-protected receiver"
PAIR_OUTPUT="$(run_root "am broadcast --include-stopped-packages -a $PAIR_ACTION -n $RECEIVER --es $PAIR_EXTRA \"\$(cat $DEVICE_TOKEN)\"" 2>&1 || true)"
case "$PAIR_OUTPUT" in
  *SecurityException*|*"Permission Denial"*)
    log "pairing broadcast was refused; paste the token from $DEVICE_TOKEN in Controls"
    ;;
  *"Broadcast completed"*)
    log "pairing broadcast completed"
    ;;
  *)
    log "pairing broadcast printed no completion line; paste the token in Controls if unpaired"
    ;;
esac

log "installation finished (OLED screen untouched)"
log "root method $ACTIVE_ROOT"
log "token file  $DEVICE_TOKEN (0600 root:root)"
log "daemon log  $DEVICE_LOG"
log "shared dir  $DEVICE_SHARED (mounted at $GUEST_SHARED)"
