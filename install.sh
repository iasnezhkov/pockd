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
VERSION="latest"
DISTRO="debian"
PORT=47351
ROOT_METHOD="auto"
FROM_RELEASE=0
DRY_RUN=0
SKIP_APP=0
SKIP_DAEMON=0
NO_ROOTFS=0
RESTART=1
ALLOW_UNVERIFIED=0
NO_SUDO=0
MAX_DECOMPRESSED_BYTES=$((16 * 1024 * 1024 * 1024))
SERIAL=""
APK=""
DAEMON_BINARY=""
ROOTFS_IMG=""
ROOTFS_DIR=""

WORK_DIR=""
FORWARD_PORT=""
ACTIVE_ROOT=""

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

if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
  usage_fail "--repo must look like owner/name (got '$REPO')"
fi

if [ -z "$VERSION" ] || ! printf '%s' "$VERSION" | grep -Eq '^[A-Za-z0-9._+-]+$'; then
  usage_fail "--version contains invalid characters (got '$VERSION')"
fi

if [ -n "$ROOTFS_IMG" ] && [ -n "$ROOTFS_DIR" ]; then
  usage_fail "use either --rootfs-img or --rootfs-dir, not both"
fi

if [ "$NO_ROOTFS" -eq 1 ] && { [ -n "$ROOTFS_IMG" ] || [ -n "$ROOTFS_DIR" ]; }; then
  usage_fail "--no-rootfs cannot be combined with --rootfs-img or --rootfs-dir"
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
  if [ -n "$FORWARD_PORT" ]; then
    device forward --remove "tcp:$FORWARD_PORT" >/dev/null 2>&1 || true
  fi
  if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

ensure_work_dir() {
  if [ -z "$WORK_DIR" ]; then
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pockd-install.XXXXXX")"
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
  local escaped=""
  case "$ACTIVE_ROOT" in
    adb-root)
      device shell "$cmd"
      ;;
    su-dash-c)
      escaped="${cmd//\'/\'\\\'\'}"
      device shell "su -c '$escaped'"
      ;;
    su-zero)
      escaped="${cmd//\'/\'\\\'\'}"
      device shell "su 0 sh -c '$escaped'"
      ;;
    *)
      fail "root access is not initialized"
      ;;
  esac
}

detect_root() {
  local uid=""
  if [ "$ROOT_METHOD" = "auto" ] || [ "$ROOT_METHOD" = "adb-root" ]; then
    uid="$(device shell id -u 2>/dev/null | tr -d '\r\n ' || true)"
    if [ "$uid" = "0" ]; then
      ACTIVE_ROOT="adb-root"
      return 0
    fi
    log "trying adb root"
    device root >/dev/null 2>&1 || true
    device wait-for-device >/dev/null 2>&1 || true
    sleep 1
    uid="$(device shell id -u 2>/dev/null | tr -d '\r\n ' || true)"
    if [ "$uid" = "0" ]; then
      ACTIVE_ROOT="adb-root"
      return 0
    fi
  fi

  if [ "$ROOT_METHOD" = "auto" ] || [ "$ROOT_METHOD" = "su" ]; then
    log "trying su -c root (Magisk / KernelSU)"
    uid="$(device shell "su -c 'id -u'" 2>/dev/null | tr -d '\r\n ' || true)"
    if [ "$uid" = "0" ]; then
      ACTIVE_ROOT="su-dash-c"
      return 0
    fi
    uid="$(device shell "su 0 id -u" 2>/dev/null | tr -d '\r\n ' || true)"
    if [ "$uid" = "0" ]; then
      ACTIVE_ROOT="su-zero"
      return 0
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

push_root_file() {
  local local_path="$1"
  local remote_path="$2"
  local mode="$3"
  local owner="$4"
  local expected_sha=""
  local device_sha=""
  local rand_tag=""
  local stage=""
  expected_sha="$(local_sha256 "$local_path")"
  rand_tag="$(generate_token | cut -c1-12)"
  stage="/data/local/tmp/pockd-stage-$(basename "$remote_path").$rand_tag"
  device push "$local_path" "$stage" >/dev/null
  run_root "mv -f $stage $remote_path && chown $owner $remote_path && chmod $mode $remote_path" >/dev/null
  device_sha="$(run_root "sha256sum $remote_path 2>/dev/null | awk '{print \$1}'" | tr -d '\r\n ' | tr 'A-F' 'a-f' || true)"
  if [ -n "$device_sha" ] && [ "$device_sha" != "$expected_sha" ]; then
    run_root "rm -f $remote_path" >/dev/null 2>&1 || true
    fail "post-install sha256 mismatch on device for $remote_path"
  fi
}

push_root_dir() {
  local local_dir="$1"
  local remote_dir="$2"
  local parent_dir=""
  local rand_tag=""
  local local_tar=""
  local stage_tar=""
  ensure_work_dir
  parent_dir="$(dirname "$remote_dir")"
  rand_tag="$(generate_token | cut -c1-12)"
  local_tar="$WORK_DIR/rootfs-dir.$rand_tag.tar"
  stage_tar="/data/local/tmp/pockd-stage-rootfs.$rand_tag.tar"
  tar -C "$local_dir" -cpf "$local_tar" .
  device push "$local_tar" "$stage_tar" >/dev/null
  run_root "rm -rf $remote_dir && mkdir -p $parent_dir $remote_dir && tar -C $remote_dir -pxf $stage_tar && rm -f $stage_tar" >/dev/null
}

decompress_rootfs_if_needed() {
  local source_path="$1"
  local target_path=""
  case "$source_path" in
    *.zst)
      command -v zstd >/dev/null 2>&1 || fail "zstd is required to decompress $(basename "$source_path")"
      ensure_work_dir
      target_path="$WORK_DIR/rootfs.img"
      log "decompressing $(basename "$source_path") with zstd"
      zstd -d -c "$source_path" | python3 - "$target_path" "$MAX_DECOMPRESSED_BYTES" <<'PYTHON'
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
PYTHON
      printf '%s\n' "$target_path"
      ;;
    *.gz)
      command -v gzip >/dev/null 2>&1 || fail "gzip is required to decompress $(basename "$source_path")"
      ensure_work_dir
      target_path="$WORK_DIR/rootfs.img"
      log "decompressing $(basename "$source_path") with gzip"
      gzip -dc "$source_path" | python3 - "$target_path" "$MAX_DECOMPRESSED_BYTES" <<'PYTHON'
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
PYTHON
      printf '%s\n' "$target_path"
      ;;
    *.xz)
      command -v xz >/dev/null 2>&1 || fail "xz is required to decompress $(basename "$source_path")"
      ensure_work_dir
      target_path="$WORK_DIR/rootfs.img"
      log "decompressing $(basename "$source_path") with xz"
      xz -dc "$source_path" | python3 - "$target_path" "$MAX_DECOMPRESSED_BYTES" <<'PYTHON'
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
PYTHON
      printf '%s\n' "$target_path"
      ;;
    *)
      printf '%s\n' "$source_path"
      ;;
  esac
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

download_release_assets() {
  ensure_work_dir
  local meta_file="$WORK_DIR/release.json"
  local sums_file="$WORK_DIR/SHA256SUMS"
  local curl_headers=(-H "Accept: application/vnd.github+json" -H "User-Agent: pockd-installer")
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    curl_headers+=(-H "Authorization: Bearer $GITHUB_TOKEN")
  fi

  log "fetching release metadata from $RELEASE_API_URL"
  curl -fsSL "${curl_headers[@]}" "$RELEASE_API_URL" -o "$meta_file" ||
    fail "failed to fetch release metadata from $RELEASE_API_URL"

  local resolved=""
  resolved="$(python3 - "$meta_file" "$DISTRO" <<'PYTHON'
import json
import sys

meta_path, distro = sys.argv[1], sys.argv[2].lower()
with open(meta_path, "r", encoding="utf-8") as handle:
    release = json.load(handle)

assets = release.get("assets") or []
tag = release.get("tag_name") or "unknown"

def pick(predicate):
    for item in assets:
        name = item.get("name") or ""
        url = item.get("browser_download_url") or ""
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

sums_name, sums_url = pick(lambda n: "sha256" in n and not n.endswith((".apk", ".img")))

for label, val in [
    ("TAG", tag),
    ("APK_NAME", apk_name),
    ("APK_URL", apk_url),
    ("DAEMON_NAME", daemon_name),
    ("DAEMON_URL", daemon_url),
    ("ROOTFS_NAME", rootfs_name),
    ("ROOTFS_URL", rootfs_url),
    ("SUMS_NAME", sums_name),
    ("SUMS_URL", sums_url),
]:
    sys.stdout.write("%s\t%s\n" % (label, val))
PYTHON
  )"

  local tag="" apk_name="" apk_url="" daemon_name="" daemon_url=""
  local rootfs_name="" rootfs_url="" sums_name="" sums_url=""
  while IFS=$'\t' read -r key val; do
    case "$key" in
      TAG) tag="$val" ;;
      APK_NAME) apk_name="$val" ;;
      APK_URL) apk_url="$val" ;;
      DAEMON_NAME) daemon_name="$val" ;;
      DAEMON_URL) daemon_url="$val" ;;
      ROOTFS_NAME) rootfs_name="$val" ;;
      ROOTFS_URL) rootfs_url="$val" ;;
      SUMS_NAME) sums_name="$val" ;;
      SUMS_URL) sums_url="$val" ;;
    esac
  done <<< "$resolved"

  log "resolved release tag $tag"

  local asset_headers=(-H "User-Agent: pockd-installer")
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    asset_headers+=(-H "Authorization: Bearer $GITHUB_TOKEN")
  fi

  if [ -n "$sums_url" ]; then
    log "downloading checksum manifest $sums_name"
    if ! curl -fsSL --retry 3 "${asset_headers[@]}" "$sums_url" -o "$sums_file"; then
      rm -f "$sums_file"
      if [ "$ALLOW_UNVERIFIED" -eq 0 ]; then
        fail "failed to download $sums_name (pass --allow-unverified to override)"
      fi
    fi
  elif [ "$ALLOW_UNVERIFIED" -eq 0 ]; then
    fail "release $tag in $REPO has no SHA256SUMS asset (pass --allow-unverified to override)"
  fi

  if [ "$SKIP_APP" -eq 0 ] && [ -z "$APK" ]; then
    [ -n "$apk_url" ] || fail "release $tag in $REPO has no APK asset"
    APK="$WORK_DIR/$apk_name"
    log "downloading $apk_name"
    curl -fL --retry 3 "${asset_headers[@]}" "$apk_url" -o "$APK"
    verify_sha256_required "$APK" "$apk_name" "$sums_file" || fail "checksum verification failed for $apk_name"
  fi

  if [ "$SKIP_DAEMON" -eq 0 ] && [ -z "$DAEMON_BINARY" ]; then
    [ -n "$daemon_url" ] || fail "release $tag in $REPO has no arm64 daemon asset"
    DAEMON_BINARY="$WORK_DIR/$daemon_name"
    log "downloading $daemon_name"
    curl -fL --retry 3 "${asset_headers[@]}" "$daemon_url" -o "$DAEMON_BINARY"
    chmod 0755 "$DAEMON_BINARY"
    verify_sha256_required "$DAEMON_BINARY" "$daemon_name" "$sums_file" || fail "checksum verification failed for $daemon_name"
  fi

  if [ "$NO_ROOTFS" -eq 0 ] && [ -z "$ROOTFS_IMG" ] && [ -z "$ROOTFS_DIR" ]; then
    if [ -n "$rootfs_url" ]; then
      ROOTFS_IMG="$WORK_DIR/$rootfs_name"
      log "downloading $rootfs_name"
      curl -fL --retry 3 "${asset_headers[@]}" "$rootfs_url" -o "$ROOTFS_IMG"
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

if [ "$FROM_RELEASE" -eq 1 ]; then
  download_release_assets
fi

if [ "$SKIP_APP" -eq 0 ]; then
  [ -f "$APK" ] || fail "missing APK $APK (build with check.sh or pass --from-release)"
  log "installing $(basename "$APK")"
  INSTALL_OUT=""
  if ! INSTALL_OUT="$(device install -r "$APK" 2>&1)"; then
    fail "apk install failed: $INSTALL_OUT"
  fi
  log "installed $PACKAGE"
fi
run_root "dumpsys deviceidle whitelist +$PACKAGE >/dev/null 2>&1 || true" >/dev/null 2>&1 || true

log "preparing device directories"
run_root "mkdir -p $DEVICE_STATE $DEVICE_ROOTFS_DIR $DEVICE_SHARED" >/dev/null
run_root "chmod 0771 $DEVICE_ROOTFS_DIR >/dev/null 2>&1 || true" >/dev/null
run_root "chmod 0775 $DEVICE_SHARED >/dev/null 2>&1 || true" >/dev/null
run_root "chown media_rw:media_rw $DEVICE_SHARED >/dev/null 2>&1 || true" >/dev/null

if [ -n "$ROOTFS_IMG" ]; then
  [ -f "$ROOTFS_IMG" ] || fail "missing rootfs image $ROOTFS_IMG"
  READY_IMG="$(decompress_rootfs_if_needed "$ROOTFS_IMG")"
  log "pushing rootfs image ($(du -h "$READY_IMG" | cut -f1)) to $DEVICE_ROOTFS_IMAGE"
  push_root_file "$READY_IMG" "$DEVICE_ROOTFS_IMAGE" "0600" "root:root"
fi

if [ -n "$ROOTFS_DIR" ]; then
  [ -d "$ROOTFS_DIR" ] || fail "missing rootfs directory $ROOTFS_DIR"
  log "pushing rootfs directory to $DEVICE_ROOTFS_DIR/root"
  push_root_dir "$ROOTFS_DIR" "$DEVICE_ROOTFS_DIR/root"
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

if [ "$SKIP_DAEMON" -eq 0 ]; then
  [ -f "$DAEMON_BINARY" ] || fail "missing daemon binary $DAEMON_BINARY (run daemon/build-daemon.sh or pass --from-release)"
  if [ "$NEED_START" -eq 1 ] && [ "$DAEMON_RUNNING" -eq 1 ]; then
    log "stopping the running daemon"
    run_root "pkill -x pockd >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
    for _wait in 1 2 3 4 5 6 7 8 9 10; do
      if [ -z "$(run_root "pidof pockd 2>/dev/null || true" | tr -d '\r\n ')" ]; then
        break
      fi
      sleep 0.5
    done
    if [ -n "$(run_root "pidof pockd 2>/dev/null || true" | tr -d '\r\n ')" ]; then
      run_root "pkill -9 -x pockd >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
      sleep 1
    fi
  fi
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
  run_root "rm -f $DEVICE_TOKEN" >/dev/null 2>&1 || true
  if [ "$ACTIVE_ROOT" = "adb-root" ]; then
    printf '%s\n' "$TOKEN" |
      device shell "umask 077; cat > $DEVICE_TOKEN && chown root:root $DEVICE_TOKEN && chmod 0600 $DEVICE_TOKEN" >/dev/null
  elif [ "$ACTIVE_ROOT" = "su-dash-c" ]; then
    printf '%s\n' "$TOKEN" |
      device shell "su -c 'umask 077; cat > $DEVICE_TOKEN && chown root:root $DEVICE_TOKEN && chmod 0600 $DEVICE_TOKEN'" >/dev/null
  else
    printf '%s\n' "$TOKEN" |
      device shell "su 0 sh -c 'umask 077; cat > $DEVICE_TOKEN && chown root:root $DEVICE_TOKEN && chmod 0600 $DEVICE_TOKEN'" >/dev/null
  fi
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
elif [ -n "$ROOTFS_IMG" ]; then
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
  log "starting pockd on 127.0.0.1:$PORT"
  if run_root "command -v setsid >/dev/null 2>&1" >/dev/null 2>&1; then
    run_root "nohup setsid $START_CMD >$DEVICE_LOG 2>&1 </dev/null &" >/dev/null 2>&1 || true
  else
    run_root "nohup $START_CMD >$DEVICE_LOG 2>&1 </dev/null &" >/dev/null 2>&1 || true
  fi
  sleep 2
fi

log "verifying control socket via adb forward"
FORWARD_PORT="$(device forward tcp:0 "tcp:$PORT" | tr -d '\r\n ')"
[ -n "$FORWARD_PORT" ] || fail "adb forward failed"

PING_OUTPUT=""
PING_OK=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if PING_OUTPUT="$(POCKD_PORT="$FORWARD_PORT" POCKD_TOKEN="$TOKEN" python3 - <<'PYTHON'
import os
import socket
import sys

port = int(os.environ["POCKD_PORT"])
token = os.environ["POCKD_TOKEN"]
try:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as link:
        link.settimeout(3)
        link.sendall(("AUTH %s\nPING\nSTATUS\n" % token).encode("utf-8"))
        chunks = []
        while len(b"".join(chunks).splitlines()) < 3:
            data = link.recv(65536)
            if not data:
                break
            chunks.append(data)
        lines = b"".join(chunks).decode("utf-8", "replace").splitlines()
except OSError as problem:
    sys.stderr.write("%s\n" % problem)
    sys.exit(3)
if len(lines) < 2 or lines[0].strip() != "OK" or lines[1].strip() != "PONG":
    sys.stderr.write("unexpected handshake %s\n" % lines[:2])
    sys.exit(4)
sys.stdout.write("%s\n" % (lines[2] if len(lines) > 2 else ""))
PYTHON
  )"; then
    PING_OK=1
    break
  fi
  sleep 1
done

if [ "$PING_OK" -ne 1 ]; then
  log "daemon log tail:"
  run_root "tail -n 20 $DEVICE_LOG 2>/dev/null || true" || true
  fail "pockd did not answer AUTH plus PING on 127.0.0.1:$PORT"
fi

log "daemon answered PONG"
log "status ${PING_OUTPUT#OK }"

log "pairing $PACKAGE via DUMP-protected receiver"
PAIR_OUTPUT="$(run_root "am broadcast -a $PAIR_ACTION -n $RECEIVER --es $PAIR_EXTRA $TOKEN" 2>&1 || true)"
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
