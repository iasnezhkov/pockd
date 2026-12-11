#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

WORK_DIR=""

cleanup_work_dir() {
  if [ -n "${WORK_DIR:-}" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}

usage() {
  cat <<'USAGE'
Usage: install-handoff.sh [options]

Install the standalone pockd-handoff CLI on macOS or Linux, verify its SHA-256
against GitHub Releases SHA256SUMS, install the bundled desktop agent skill,
and ensure ~/.local/bin is on PATH.

Options:
  --tag <tag>          Release tag to install (default latest; or POCKD_TAG)
  --repo <owner/name>  GitHub repository (default iasnezhkov/pockd; or POCKD_REPO)
  --dir <dir>          Install directory (default ~/.local/bin; or POCKD_HANDOFF_DIR)
  --no-skill           Skip running 'pockd-handoff install-skill --all'
  --dry-run            Validate options and print the install plan without changes
  -h, --help           Print this message

One-line install:
  curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install-handoff.sh | bash
USAGE
}

log() {
  printf '[pockd-handoff-install] %s\n' "$1"
}

fail() {
  printf '[pockd-handoff-install] ERROR: %s\n' "$1" >&2
  exit 1
}

compute_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print tolower($1)}'
  else
    fail "sha256sum or shasum is required to verify pockd-handoff.pyz"
  fi
}

extract_expected_sha256() {
  local sums_file="$1"
  local asset_name="$2"
  awk -v target="$asset_name" '
    {
      digest = tolower($1)
      name = $2
      sub(/^\*/, "", name)
      sub(/^\.\//, "", name)
      if (name == target && digest ~ /^[0-9a-f]{64}$/) {
        print digest
        found = 1
        exit 0
      }
    }
    END { if (!found) exit 1 }
  ' "$sums_file"
}

detect_shell_rc() {
  local shell_name
  shell_name="$(basename "${SHELL:-}")"
  case "$shell_name" in
    zsh)
      printf '%s\n' "$HOME/.zshrc"
      ;;
    bash)
      if [ -f "$HOME/.bash_profile" ]; then
        printf '%s\n' "$HOME/.bash_profile"
      else
        printf '%s\n' "$HOME/.bashrc"
      fi
      ;;
    *)
      printf '%s\n' "$HOME/.profile"
      ;;
  esac
}

path_contains_dir() {
  local dir="$1"
  case ":${PATH:-}:" in
    *":${dir}:"*) return 0 ;;
    *) return 1 ;;
  esac
}

ensure_path_in_rc() {
  local install_dir="$1"
  local rc_file="$2"
  local begin_marker='# >>> pockd-handoff path >>>'
  local end_marker='# <<< pockd-handoff path <<<'
  local block
  if [ "$install_dir" = "$HOME/.local/bin" ]; then
    block="$(printf '%s\ncase ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac\n%s' \
      "$begin_marker" "$end_marker")"
  else
    local dq_dir="$install_dir"
    dq_dir="${dq_dir//\\/\\\\}"
    dq_dir="${dq_dir//\"/\\\"}"
    dq_dir="${dq_dir//\$/\\\$}"
    dq_dir="${dq_dir//\`/\\\`}"
    block="$(printf '%s\ncase ":$PATH:" in *":%s:"*) ;; *) export PATH="%s:$PATH" ;; esac\n%s' \
      "$begin_marker" "$dq_dir" "$dq_dir" "$end_marker")"
  fi

  if [ -L "$rc_file" ] || { [ -e "$rc_file" ] && [ ! -f "$rc_file" ]; }; then
    log "skipping PATH update: $rc_file is not a regular file"
    return 0
  fi

  local rc_dir
  rc_dir="$(dirname "$rc_file")"
  mkdir -p "$rc_dir"

  if [ -f "$rc_file" ] && grep -Fq "$begin_marker" "$rc_file"; then
    log "PATH block already present in $rc_file"
    return 0
  fi

  local tmp_rc="${rc_file}.pockd-tmp.$$"
  if [ -L "$tmp_rc" ] || [ -e "$tmp_rc" ]; then
    fail "refusing to overwrite existing temp file $tmp_rc"
  fi
  if [ -f "$rc_file" ]; then
    cat "$rc_file" > "$tmp_rc"
    if [ -s "$tmp_rc" ] && [ "$(tail -c 1 "$tmp_rc" | wc -l)" -eq 0 ]; then
      printf '\n' >> "$tmp_rc"
    fi
  else
    : > "$tmp_rc"
  fi
  printf '%s\n' "$block" >> "$tmp_rc"
  chmod 0644 "$tmp_rc"
  mv -f "$tmp_rc" "$rc_file"
  log "added $install_dir to PATH in $rc_file"
}

main() {
  local repo="${POCKD_REPO:-iasnezhkov/pockd}"
  local tag="${POCKD_TAG:-latest}"
  local install_dir="${POCKD_HANDOFF_DIR:-${HOME}/.local/bin}"
  local install_skill=1
  local dry_run=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --tag)
        [ "$#" -ge 2 ] || { printf 'missing value for --tag\n' >&2; usage >&2; exit 2; }
        tag="$2"
        shift 2
        ;;
      --repo)
        [ "$#" -ge 2 ] || { printf 'missing value for --repo\n' >&2; usage >&2; exit 2; }
        repo="$2"
        shift 2
        ;;
      --dir)
        [ "$#" -ge 2 ] || { printf 'missing value for --dir\n' >&2; usage >&2; exit 2; }
        install_dir="$2"
        shift 2
        ;;
      --no-skill)
        install_skill=0
        shift
        ;;
      --dry-run)
        dry_run=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        printf 'unknown option: %s\n' "$1" >&2
        usage >&2
        exit 2
        ;;
    esac
  done

  if ! printf '%s' "$repo" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
    printf 'invalid --repo %s\n' "$repo" >&2
    exit 2
  fi
  if [ "$tag" != "latest" ] && ! printf '%s' "$tag" | grep -Eq '^v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z._-]+)?$'; then
    printf 'invalid --tag %s\n' "$tag" >&2
    exit 2
  fi
  case "$install_dir" in
    ""|*$'\n'*|*$'\r'*)
      printf 'invalid --dir\n' >&2
      exit 2
      ;;
  esac

  local base_url
  if [ "$tag" = "latest" ]; then
    base_url="https://github.com/${repo}/releases/latest/download"
  else
    base_url="https://github.com/${repo}/releases/download/${tag}"
  fi
  local pyz_url="${base_url}/pockd-handoff.pyz"
  local sums_url="${base_url}/SHA256SUMS"
  local target_path="${install_dir%/}/pockd-handoff"
  local rc_file
  rc_file="$(detect_shell_rc)"

  if [ "$dry_run" -eq 1 ]; then
    printf 'pockd-handoff install plan (dry-run)\n'
    printf '  repo         %s\n' "$repo"
    printf '  tag          %s\n' "$tag"
    printf '  archive url  %s\n' "$pyz_url"
    printf '  sums url     %s\n' "$sums_url"
    printf '  target       %s\n' "$target_path"
    if path_contains_dir "$install_dir"; then
      printf '  path rc      already on PATH\n'
    else
      printf '  path rc      %s\n' "$rc_file"
    fi
    if [ "$install_skill" -eq 1 ]; then
      printf '  skill        %s install-skill --all\n' "$target_path"
    else
      printf '  skill        skipped (--no-skill)\n'
    fi
    printf '  pair cmd     pockd-handoff pair --label "$(hostname -s)" --open\n'
    exit 0
  fi

  command -v curl >/dev/null 2>&1 || fail "curl is required"
  command -v python3 >/dev/null 2>&1 || fail "python3 (3.9+) is required to run pockd-handoff"
  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    fail "sha256sum or shasum is required to verify SHA256SUMS"
  fi
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || fail "python3 3.9 or newer is required"

  WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pockd-handoff-install.XXXXXX")"
  trap cleanup_work_dir EXIT

  local pyz_tmp="${WORK_DIR}/pockd-handoff.pyz"
  local sums_tmp="${WORK_DIR}/SHA256SUMS"

  log "downloading SHA256SUMS from ${sums_url}"
  curl --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 60 \
    --output "$sums_tmp" "$sums_url" || fail "could not download SHA256SUMS"

  local expected_sha
  expected_sha="$(extract_expected_sha256 "$sums_tmp" "pockd-handoff.pyz")" \
    || fail "SHA256SUMS does not contain a valid sha256 for pockd-handoff.pyz"

  log "downloading pockd-handoff.pyz from ${pyz_url}"
  curl --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 120 \
    --output "$pyz_tmp" "$pyz_url" || fail "could not download pockd-handoff.pyz"

  local actual_sha
  actual_sha="$(compute_sha256 "$pyz_tmp")"
  if [ "$actual_sha" != "$expected_sha" ]; then
    fail "SHA-256 mismatch for pockd-handoff.pyz (expected ${expected_sha}, got ${actual_sha})"
  fi
  log "verified sha256 ${actual_sha}"

  chmod 0755 "$pyz_tmp"
  "$pyz_tmp" --help >/dev/null || fail "downloaded pockd-handoff.pyz failed --help smoke test"

  mkdir -p "$install_dir"
  local staged="${install_dir%/}/.pockd-handoff.tmp.$$"
  if [ -L "$staged" ] || [ -e "$staged" ]; then
    fail "refusing to overwrite existing staging path ${staged}"
  fi
  cp "$pyz_tmp" "$staged"
  chmod 0755 "$staged"
  mv -f "$staged" "$target_path"
  log "installed ${target_path}"

  local updated_rc=0
  if ! path_contains_dir "$install_dir"; then
    ensure_path_in_rc "$install_dir" "$rc_file"
    export PATH="${install_dir}:${PATH:-}"
    updated_rc=1
  fi

  if [ "$install_skill" -eq 1 ]; then
    log "installing desktop agent skill"
    "$target_path" install-skill --all
  fi

  printf '\npockd-handoff is ready at %s\n' "$target_path"
  if [ "$updated_rc" -eq 1 ]; then
    printf 'Reload your shell (or run: export PATH="%s:$PATH"), then pair your laptop once:\n' "$install_dir"
  else
    printf 'Pair your laptop once:\n'
  fi
  printf '  pockd-handoff pair --label "$(hostname -s)" --open\n'
}

main "$@"
