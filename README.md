<!-- SPDX-FileCopyrightText: 2026 pockd Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div align="center">

# pockd

**Native Rust Linux container daemon and agent terminal for rooted Android.**

<p>
  <a href="https://github.com/iasnezhkov/pockd/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/iasnezhkov/pockd/ci.yml?style=flat-square&label=CI&labelColor=18181b"></a>
  <a href="https://github.com/iasnezhkov/pockd/releases"><img alt="Release" src="https://img.shields.io/github/v/release/iasnezhkov/pockd?style=flat-square&label=release&color=2d4a6b&labelColor=18181b"></a>
  <img alt="Android" src="https://img.shields.io/badge/Android-12%2B%20arm64%20root-27272a?style=flat-square&labelColor=18181b">
  <img alt="Distros" src="https://img.shields.io/badge/rootfs-Debian%2013%20%7C%20Alpine%203.22-27272a?style=flat-square&labelColor=18181b">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-27272a?style=flat-square&labelColor=18181b"></a>
</p>

<p>
  <a href="https://nonbiri.dev/pockd">WebUSB Installer</a>
  &nbsp;&middot;&nbsp;
  <a href="#quick-start">Quick Start</a>
  &nbsp;&middot;&nbsp;
  <a href="docs/PROTOCOL.md">Protocol</a>
  &nbsp;&middot;&nbsp;
  <a href="docs/HANDOFF.md">QR Handoff</a>
  &nbsp;&middot;&nbsp;
  <a href="SECURITY.md">Security</a>
  &nbsp;&middot;&nbsp;
  <a href="docs/ROM-INTEGRATION.md">ROM Integration</a>
  &nbsp;&middot;&nbsp;
  <a href="https://github.com/iasnezhkov/pockd/releases">Releases</a>
</p>

<br>

<img src="docs/images/terminal-fastfetch.png" width="380" alt="Debian 13 running natively inside pockd on rooted Android">

<sub><em>Debian 13 running natively on Android via pockd: pure-Kotlin xterm-256color terminal, tmux tabs, and quick keys.</em></sub>

</div>

`pockd` runs a full native Linux environment (Debian 13 or Alpine 3.22) directly on a rooted Android
phone's kernel, backed by a standalone Rust supervisor daemon, a compact Compose terminal app, a
two-way notification and browser bridge, and a browser-based WebUSB installer.

No VM, no `proot`, no SSH tunnel, and no home computer left switched on. Android stays intact
underneath for maps, camera, banking apps, browser OAuth, and notifications, while your repos,
shell, `tmux`, `git`, `gh`, Node, Python, and local MCP tools live on the phone itself.

> [!NOTE]
> The Android app never requests root. Only the standalone Rust `pockd` daemon runs as root (via
> Magisk, KernelSU, APatch, or `adb root` on userdebug ROMs) and communicates over a mutually
> authenticated loopback socket (`127.0.0.1:47351`).

## Quick start

### Option 1: Browser WebUSB installer (no local tools required)

1. Open [nonbiri.dev/pockd](https://nonbiri.dev/pockd) in desktop Chrome, Edge, or Brave.
2. Enable **USB debugging** on your rooted `arm64` Android 12+ phone and stop any running desktop
   `adb` server (`adb kill-server`).
3. Click **Connect USB Device**, pick **Debian 13** or **Alpine 3.22**, and click **Install pockd**.

The installer supports `su -c` / `su 0` (Magisk, KernelSU, APatch) and `adb root` (userdebug ROMs
such as LineageOS), streams verified rootfs images with incremental SHA-256 checks, never flashes
partitions, and pairs the app without waking the screen.

### Option 2: CLI installer (`install.sh`)

```bash
curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install.sh \
  -o /tmp/pockd-install.sh
bash /tmp/pockd-install.sh --from-release --distro debian
```

Use `--distro alpine` for a smaller rootfs, `--no-sudo` for Lockdown mode (`MS_NOSUID`, zero
capabilities, `PR_SET_NO_NEW_PRIVS`), or `--root-method su|adb-root` to skip auto-probing. Run
`bash /tmp/pockd-install.sh --help` for all options.

<details>
<summary><strong>Option 3: Build everything from source</strong></summary>

```bash
git clone https://github.com/iasnezhkov/pockd.git
cd pockd
bash check.sh
python3 rootfs/build-rootfs.py --distro debian --size-mb 6144
bash install.sh --apk app/build/outputs/apk/debug/app-debug.apk \
  --daemon daemon/build/pockd-arm64 \
  --rootfs-img rootfs/build/rootfs.img
```

`check.sh` runs all 5 verification stages locally: Rust clippy and unit/integration tests + NDK `arm64` build
(16 KB ELF alignment), Python rootfs &amp; bridge tests, Android Gradle unit tests + lint + live E2E
daemon test, shell/pipe/Node WebUSB tests, and repository hygiene checks.

</details>

### Desktop agent integration (QR session handoff)

Install the standalone `pockd-handoff` CLI and bundled agent skill on macOS or Linux in one command (verifies `SHA256SUMS` from GitHub Releases, installs `~/.local/bin/pockd-handoff`, updates `PATH`, and installs `SKILL.md` for your desktop agents):

```bash
curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install-handoff.sh | bash
```

Pair your laptop once so briefs show a green **Verified sender** banner and unlock 1-tap **Apply** on the phone:

```bash
pockd-handoff pair --label "$(hostname -s)"
```

The bundled skill is installed for **Claude Code** (`~/.claude/skills/`), **Antigravity / Gemini CLI** (`~/.gemini/config/skills/` and `~/.gemini/skills/`), **Codex CLI** (`~/.codex/skills/`), **Cursor** (`~/.cursor/skills/`), and the cross-agent standard directory (`~/.agents/skills/` for OpenCode, Amp, Windsurf, Copilot, Goose, and other Agent Skills clients). For any custom agent, run `pockd-handoff install-skill --print`.

Once installed, ask your laptop agent *"Hand off this session to my phone"* (or run `pockd-handoff auto`, `pockd-handoff brief`, or `pockd-handoff send --diff --session latest`). The QR card renders right inside your terminal (inline PNG in iTerm2, WezTerm, Ghostty, and Kitty; centered half-blocks everywhere else; `--open` for an external PNG window) and scans from the pockd top bar. Keep the desktop CLI and skills current with `pockd-handoff self-update`. See [docs/HANDOFF.md](docs/HANDOFF.md) for the full wire format and CLI reference.

## How it works

```text
+-----------------------------------+        +------------------------+        +------------------------------+
| Android Compose Terminal App      |  TCP   | pockd (Rust Daemon)    |  UNIX  | Debian / Alpine Container    |
| xterm-256color, themes, tabs,     |<------>| auth, namespaces, PTY  |<------>| tmux, git, gh, node, python, |
| telemetry, notifications, browser | or UNIX| multiplexer, bridge    | socket | CLI agents, bridge CLIs      |
+-----------------------------------+        +------------------------+        +------------------------------+
```

| Capability | Details |
|---|---|
| **Native Rust kernel container** | Real ext4 Linux rootfs mounted straight on the phone's kernel by a memory-safe Rust daemon using unshared namespaces (mount and UTS on standard Android GKI, plus PID and IPC when compiled in) and mandatory `pivot_root`. Standard `apt`, Node, Python, `git`, `gh`, and prebuilt Linux binaries run at native speed even on SoCs without pKVM/AVF. |
| **Workspace &amp; session restore** | Live `tmux` sessions survive screen lock and app switches, and workspace snapshots recreate your saved tabs, colors, working directories, continuous scrollback, and one-tap agent resume banners (Claude Code, Codex, OpenCode, Antigravity, Gemini) across container restarts or optional boot restore. A bounded wake lock keeps the CPU awake with a 15-minute lease, low-battery cutoff (default `15%`), and auto-timeout; **Stop** unmounts cleanly for normal standby. |
| **Phone &amp; keyboard terminal** | Pure-Kotlin `xterm-256color` Compose terminal with 6 unified app and terminal themes (OLED, One Dark, Gruvbox, Catppuccin, Nord, Solarized Light), 3 cursor shapes, Nerd Font or system monospace, tap-to-keyboard focus, customizable tab names and 7 colors, hardware keyboard tab shortcuts, background tab completion alerts, quick keys, voice input, clickable URLs, and opt-in foreground-only clipboard sync. |
| **Live telemetry &amp; local ports** | Controls shows live container CPU, RAM, top processes, battery draw (W) and temperature, one-tap container **Restart**, and a live list of listening local TCP ports (`LIST_PORTS`) with one-tap browser open. |
| **Two-way Android bridge** | Inside the container, `ask-android` posts up to 3 choice buttons or an inline reply box in the Android notification shade and prints your answer on `stdout`. `notify-android` sends status alerts; `open-url` (`xdg-open`) opens `http://` and `https://` links in Android Chrome for OAuth callbacks and `127.0.0.1` previews without port forwarding. |
| **Tools &amp; kits** | Guided one-tap installer (`pockd-kit`) for official native binaries of Claude Code, Codex CLI, Antigravity CLI, and OpenCode CLI (preserving native self-updates, verified against vendor SHA-256/SHA-512 manifests), plus Z.ai GLM Helper (`chelper`) and the container build toolchain (`gcc`, `make`, `pkg-config`), alongside versioned agent context syncing (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`). |
| **USB OTG passthrough** | Per-device USB serial, JTAG, SDR, and libusb access (`/dev/ttyACM*`, `/dev/ttyUSB*`, `/dev/bus/usb/*`) granted explicitly from Controls, with live uevent detection and automatic revocation when unplugged. |
| **Offline QR handoff** | Move an agent task brief (zero-network `PKD1:` QR / `PKD1B:` clipboard) or an encrypted LAN `git diff` + Claude Code transcript bundle between laptop and phone. One-line laptop setup (`curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install-handoff.sh \| bash`) installs the verified `pockd-handoff` CLI and bundled desktop agent skill (`install-skill --all`). |
| **Crash-resilient ext4 &amp; resizing** | Exclusive `flock`, stale loop cleanup, pre-mount `e2fsck -p` (surfacing repair notices or refusing to mount on unrecoverable errors), `LO_FLAGS_DIRECT_IO` + `LO_FLAGS_AUTOCLEAR`, and `syncfs` on stop. Controls shows container disk usage and supports safe offline `rootfs.img` expansion (`e2fsck -f -p`, `fallocate`, `resize2fs`) with a 512 MiB `/data` safety reserve. |
| **Verified in-app updates** | App updates verify `SHA256SUMS` and APK signing certificates. On Mode A installs, the non-root app can also deliver `pockd-arm64` + `pockd-arm64.sig` over the mutually authenticated socket so `pockd` checks the Ed25519 signature against its compiled-in release key, runs a `--version` smoke probe, atomically swaps itself, and restarts via `execv` without a cable. |

## Requirements

| Target | Minimum requirement |
|---|---|
| Android device | `arm64-v8a` (64-bit ARM), **Android 12+ (API 31+)** |
| Root access | Magisk, KernelSU, APatch (`su -c` / `su 0`), or `userdebug` ROM with Rooted debugging (`adb root`) |
| Device kernel | `CONFIG_BLK_DEV_LOOP`, `ext4`, mount/UTS namespaces and `pivot_root` (`PID`/`IPC` used automatically when enabled) |
| Free `/data` space | Uncompressed rootfs image size + 512 MiB safety margin (plus existing image size when replacing) |
| WebUSB host | Desktop Chrome, Edge, or Brave over HTTPS or `localhost` |
| CLI installer host | `adb`, `python3`, `curl`, and `zstd` / `gzip` / `xz` matching the chosen image archive |
| Building from source | Rust (stable + `aarch64-linux-android` target), Android NDK r28+, JDK 17+, Python 3.10+, Node 20+, and Docker (`linux/arm64`) for rootfs images |

## Security summary

Full threat model and vulnerability reporting live in [SECURITY.md](SECURITY.md).

- **Dedicated container UID (`6500`):** Runs as `pockd` (`6500:6500`), isolated from Android `system` (`1000`), `shell` (`2000`), and app UIDs (`10000+`).
- **Fail-closed isolation:** Mandatory `pivot_root`, private `tmpfs` `/dev`, `/proc` `hidepid=2` with masked sensitive entries, and `MS_NOEXEC` on `/sdcard/Linux`. Host `/dev/block/*`, `/dev/binder`, and `/data/data/*` are never mounted inside the container.
- **Allow-listed capabilities + Lockdown mode:** Default `sudo` restricts `apt` to 7 capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`). Toggling **Allow sudo** off (or `--no-sudo`) enforces `MS_NOSUID`, zero capabilities, and `PR_SET_NO_NEW_PRIVS`.
- **Mutually authenticated control plane:** Loopback control (`127.0.0.1:47351`) uses a 256-bit secret (`0600 root:root`) outside the container with HMAC-SHA256 `AUTH_CHALLENGE` / `AUTH_PROOF` so clients verify the daemon before authenticating.
- **Verified delivery:** `install.sh`, the WebUSB installer, and the in-app updater verify `SHA256SUMS` (plus Ed25519 signatures for daemon self-updates); browser URL hand-offs accept only `http://` and `https://`.

<details>
<summary><strong>Why not AVF, Termux, or SSH?</strong></summary>

- **Android AVF Linux Terminal:** Requires EL2 pKVM support that many Android SoCs do not expose, uses more RAM for a full VM, and lacks a two-way notification and browser bridge for CLI agents.
- **Termux / `proot-distro`:** Still the best option on unrooted phones. On a rooted device, a real kernel container avoids non-standard Bionic paths and `ptrace` overhead during `apt`, `npm`, and `git`.
- **SSH / Tailscale / Remote Control:** Works well when a home machine or VPS stays online. A local container keeps repos, shell, and local MCP tools self-contained on the phone.

</details>

<details>
<summary><strong>Troubleshooting</strong></summary>

- **WebUSB says `Unable to claim interface`:** Desktop `adb`, Android Studio, or `scrcpy` holds the USB interface. Run `adb kill-server` and click **Retry Connect**.
- **WebUSB says `Access denied` on Linux or Windows:** On Linux, install `android-udev-rules` (or add `/etc/udev/rules.d/51-android.rules` with `MODE="0666", TAG+="uaccess"`) and replug USB. On Windows, bind the WinUSB driver (Google USB Driver or Zadig) to the ADB interface.
- **Root detection fails (`NO_ROOT`):** On Magisk/KernelSU/APatch, grant Superuser to `Shell` (`com.android.shell`). On LineageOS / userdebug ROMs, enable **Rooted debugging** in Developer options.
- **Daemon does not start or container fails `START`:** Inspect `/data/local/tmp/pockd.log` (Mode A) or `/data/misc/pockd/pockd.log` (Mode B ROM install) via `adb shell cat <path>`. The daemon owns the file and rotates it at 1 MiB keeping one generation, so it is capped at 2 MiB. Common causes are a kernel missing `/dev/loop-control`, `ext4`, or namespace/`pivot_root` support (see [docs/PROTOCOL.md](docs/PROTOCOL.md)).
- **App shows `Daemon update required`:** Upgrading from legacy `v0.1.0` requires one cable or Wireless ADB daemon update via WebUSB (**Keep existing rootfs**) or `bash install.sh --from-release`; your container files stay untouched, and later Mode A releases update in-app.
- **App did not auto-pair after install:** Copy the 64-hex token printed by the installer (or read `/data/local/tmp/pockd.token` as root) and paste it in **Controls -> System -> Token &amp; pairing**.

</details>

## Repository layout

| Path | Description |
|---|---|
| `daemon/` | Rust root supervisor daemon (`pockd`), Ed25519 self-updater, container runtime, Cargo workspace test suite, NDK build script |
| `app/` | Android Jetpack Compose terminal app (`dev.nonbiri.pockd`), `xterm-256color` emulator, unified themes, foreground service, GitHub Releases updater |
| `rootfs/` | Reproducible Debian 13 (with pinned Node 22 LTS) &amp; Alpine 3.22 arm64 ext4 rootfs builder (`build-rootfs.py`), `pockd-kit`, and container bridge CLIs |
| `skills/` | Desktop agent skill (`skills/pockd-handoff/SKILL.md`), embedded into `pockd-handoff.pyz` for Claude Code, Antigravity, Codex, OpenCode, and Gemini CLI |
| `web-installer/` | Zero-build static ES-module WebUSB ADB installer and Node test suite |
| `rom-integration/` | Optional Mode B AOSP/LineageOS `init.rc`, SELinux policy, and `file_contexts` |
| `tools/` | Ed25519 daemon manifest signer (`sign-daemon.py`), repository hygiene gate (`hygiene-check.py`), read-only battery/thermal benchmark harness (`battery-bench.py`), and offline QR handoff sender (`pockd-handoff.py`, `build-handoff-pyz.py`) |
| `docs/` | Normative wire protocol ([PROTOCOL.md](docs/PROTOCOL.md)), offline QR handoff ([HANDOFF.md](docs/HANDOFF.md)), and ROM integration guide ([ROM-INTEGRATION.md](docs/ROM-INTEGRATION.md)) |
| `install.sh` / `install-handoff.sh` / `check.sh` | Standalone phone CLI installer, one-line desktop handoff installer, and 5-stage local verification harness |

## License

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Licensed under
**Apache-2.0** (see [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
