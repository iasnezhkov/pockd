# pockd

**Native Linux container daemon and agent terminal for rooted Android.**

`pockd` runs a full native Linux environment (Debian 13 or Alpine 3.22) directly on a rooted Android phone's kernel, paired with a compact Android terminal app, a two-way notification and browser bridge, and a browser-based WebUSB installer.

No VM, no `proot`, no SSH tunnel, and no home computer left switched on. Android stays intact underneath for maps, camera, banking apps, browser OAuth, and notifications, while your repos, shell, `tmux`, `git`, `gh`, Node, Python, and local MCP tools live on the phone itself.

<p align="center">
  <img src="docs/images/terminal-fastfetch.png" width="420" alt="Debian 13 running inside pockd on rooted Android" />
</p>

## Why this exists

Booting bare-metal Linux on a phone usually means losing maps, camera, banking, and notifications. Mobile AI chat apps have the opposite gap: cloud sessions cannot reach local repos or local tools on the device unless a home computer stays awake, and some CLI agents (like Google Antigravity) do not ship a mobile app at all.

This project bridges the two. It is built as a practical tool rather than a one-off terminal demo: for example, heavy builds such as full Android ROM compiles stay in GitHub Actions or cloud VMs, while the container on the phone holds the repo and CLI tools to read failed logs, patch configs or code locally, commit, push, and restart the build.

## Quick start

### Option 1: Browser WebUSB installer (no local tools required)

1. Open [nonbiri.dev/pockd](https://nonbiri.dev/pockd) (or the GitHub Pages mirror) in desktop Chrome, Edge, or Brave.
2. Enable **USB debugging** on your rooted `arm64` Android 12+ phone and stop any running desktop `adb` server (`adb kill-server`).
3. Click **Connect USB Device**, choose **Debian 13** or **Alpine 3.22**, and click **Install pockd**.

The installer supports `su -c` / `su 0` (Magisk, KernelSU, APatch) and `adb root` (userdebug ROMs such as LineageOS), streams verified rootfs images with incremental SHA-256 checks, never flashes partitions, and pairs the app without waking the screen.

### Option 2: CLI installer (`install.sh`)

```bash
curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install.sh -o /tmp/pockd-install.sh
bash /tmp/pockd-install.sh --from-release --distro debian
```

Use `--distro alpine` for a smaller rootfs, `--no-sudo` for Lockdown mode (`MS_NOSUID`, zero capabilities, `PR_SET_NO_NEW_PRIVS`), or `--root-method su|adb-root` to skip auto-probing. Run `bash /tmp/pockd-install.sh --help` for all options.

### Option 3: Build everything from source

```bash
git clone https://github.com/iasnezhkov/pockd.git
cd pockd
bash check.sh
python3 rootfs/build-rootfs.py --distro debian --size-mb 4096
bash install.sh --apk app/build/outputs/apk/debug/app-debug.apk \
  --daemon daemon/build/pockd-arm64 \
  --rootfs-image rootfs/build/rootfs.img
```

`check.sh` runs all 5 verification stages locally: C++ daemon ASan/UBSan tests + NDK `arm64` build (16 KB ELF alignment), Python rootfs & bridge tests, Android Gradle unit tests + lint + live E2E daemon test, shell/pipe/Node WebUSB tests, and repository hygiene checks.

## How it works

```text
+-----------------------------------+        +------------------------+        +------------------------------+
| Android Compose Terminal App      |  TCP   | pockd (Root Daemon)    |  UNIX  | Debian / Alpine Container    |
| xterm-256color, tabs, wake lock,  |<------>| auth, namespaces, PTY  |<------>| tmux, git, gh, node, python, |
| notification replies, browser     | or UNIX| multiplexer, bridge    | socket | CLI agents, bridge CLIs      |
+-----------------------------------+        +------------------------+        +------------------------------+
```

- **Native kernel container (no VM, no `proot`):** Runs a real ext4 Linux rootfs directly on the phone's kernel using unshared namespaces (mount and UTS on standard Android GKI, plus PID and IPC when compiled into the kernel) and mandatory `pivot_root`. Standard `apt`, Node, Python, `git`, `gh`, and prebuilt Linux binaries run at native speed even on SoCs without pKVM/AVF.
- **Persistent background `tmux` with clean standby:** Sessions live in the supervisor daemon and `tmux`, surviving screen lock and app switches. An optional wake lock keeps the CPU awake while an agent finishes a task, and one tap on **Stop** shuts down the container, unmounts the image, and stops the background service so the phone returns to normal standby.
- **Two-way Android notifications:** Inside the container, `ask-android` posts up to 3 choice buttons or an inline text reply box into the Android notification shade and prints your reply on `stdout`. `notify-android` sends status alerts with an optional **Open in browser** action.
- **Browser OAuth and localhost previews:** `open-url` (and `xdg-open`) opens `http://` and `https://` links in the Android browser. Because the container shares loopback networking with Android, OAuth callbacks and `127.0.0.1` web previews work without port forwarding.
- **Terminal built for phones and hardware keyboards:** Pure-Kotlin `xterm-256color` Compose terminal with pure black OLED styling, top-bar tabs, fullscreen mode with display-cutout insets, touch scrollback, tap-to-place cursor and long-press copy/paste menu, clickable URLs, hardware keyboard chords (`Ctrl`, `Alt`, arrows, `Fn` layers), quick-key bar (`ESC`, `TAB`, sticky `CTRL`, arrows, mic, `PASTE`), voice input for dictating prompts, opt-in foreground-only `OSC 52` clipboard sync, and hardware assistant-button launch.
- **Synced agent instructions:** Automatically syncs the app's environment prompt plus your editable custom notes into `.config/pockd/agent-context.md`, `.claude/CLAUDE.md`, `.gemini/GEMINI.md`, `.gemini/config/GEMINI.md`, and `AGENTS.md` using managed marker blocks.
- **Built-in updates:** The Android app includes a GitHub Releases updater (verifying `SHA256SUMS` and APK signing certificates before install) and flags daemon version mismatches. The WebUSB installer detects installed app and daemon versions and updates them while leaving `/data/misc/pockd/rootfs.img` untouched.

## Requirements

| Target | Minimum requirement |
|---|---|
| Android device | `arm64-v8a` (64-bit ARM), **Android 12+ (API 31+)** |
| Root access | Magisk, KernelSU, APatch (`su -c` / `su 0`), or `userdebug` ROM with Rooted debugging (`adb root`) |
| Device kernel | `CONFIG_BLK_DEV_LOOP`, `ext4`, mount/UTS namespaces and `pivot_root` (`PID`/`IPC` namespaces used automatically when compiled in) |
| Free `/data` space | Uncompressed rootfs image size + 512 MiB safety margin (plus existing image size when replacing) |
| WebUSB host | Desktop Chrome, Edge, or Brave over HTTPS or `localhost` |
| CLI installer host | `adb`, `python3`, `curl`, and `zstd` / `gzip` / `xz` matching the chosen image archive |
| Building from source | Android NDK r28+, JDK 17+, Python 3.10+, Node 20+, and Docker (`linux/arm64`) for rootfs images |

## Security summary

Full threat model and vulnerability reporting instructions live in [SECURITY.md](SECURITY.md). Key points:

- **Dedicated container UID (`6500`):** Runs as `pockd` (`uid 6500`, `gid 6500`), outside Android's `system` (`1000`), `shell` (`2000`), and app UIDs (`10000+`).
- **Fail-closed isolation:** Unshares all namespaces compiled into the kernel (mount and UTS on standard Android GKI, plus PID and IPC when enabled) and performs mandatory `pivot_root` with a private `tmpfs` `/dev` (`null`, `zero`, `full`, `random`, `urandom`, `tty`, `newinstance` `devpts`, `/dev/shm`), `/proc` `hidepid=2` + masked sensitive entries, and `MS_NOEXEC` on `/sdcard/Linux`. Host `/dev/block/*`, `/dev/binder`, and `/data/data/*` are never mounted inside the container.
- **Allow-listed capabilities + Lockdown mode:** By default, `sudo` is enabled so `apt install` works out of the box, restricted to a 7-capability allow-list (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_SETUID`, `CAP_SETGID`, `CAP_KILL`). Toggling **Allow sudo** off in Controls (or starting with `--no-sudo`) switches to Lockdown mode: `MS_NOSUID` on rootfs, zero capabilities, and `PR_SET_NO_NEW_PRIVS`.
- **Authenticated control plane:** Loopback control (`127.0.0.1:47351`) requires a random 256-bit bearer token stored `0600 root:root` outside the container and compared in constant time.
- **Verified delivery:** Both `install.sh` and the in-app updater verify `SHA256SUMS` before installing; browser URL hand-offs accept only `http://` and `https://`.

## Why not AVF, Termux, or SSH?

- **Android AVF Linux Terminal:** Requires EL2 pKVM support that many Android SoCs do not expose, uses more RAM for a full VM, and lacks a two-way notification and browser bridge for CLI agents.
- **Termux / `proot-distro`:** Still the best choice on unrooted phones. On a rooted device, a real kernel container avoids non-standard Bionic paths and `ptrace` syscall overhead during `apt`, `npm`, and `git`.
- **SSH / Tailscale / Remote Control:** Works well when a home machine or VPS stays online. A local container keeps the repo, shell, and local MCP tools self-contained on the phone.

## Troubleshooting

- **WebUSB says `Unable to claim interface`:** Desktop `adb`, Android Studio, or `scrcpy` holds the USB interface exclusively. Run `adb kill-server` and click **Retry Connect**.
- **WebUSB says `Access denied` on Linux or Windows:** On Linux, install `android-udev-rules` (or add a `/etc/udev/rules.d/51-android.rules` entry with `MODE="0666", TAG+="uaccess"`) and replug USB. On Windows, bind the WinUSB driver (Google USB Driver or Zadig) to the ADB interface.
- **Root detection fails (`NO_ROOT`):** On Magisk/KernelSU/APatch, open the root manager and grant Superuser to `Shell` (`com.android.shell`). On LineageOS / userdebug ROMs, enable **Rooted debugging** in Developer options.
- **Daemon does not start or container fails `START`:** Inspect `/data/local/tmp/pockd.log` via `adb shell cat /data/local/tmp/pockd.log`. Common causes are a kernel missing `/dev/loop-control` (`CONFIG_BLK_DEV_LOOP`), missing `ext4`, or an older kernel lacking `pivot_root`/namespace support (see `docs/PROTOCOL.md` for diagnostic flags).
- **App did not auto-pair after install:** Copy the 64-hex token shown by the installer (or read `/data/local/tmp/pockd.token` as root) and paste it in the app's **Controls** sheet.

## Repository layout

| Path | Description |
|---|---|
| `daemon/` | C++20 root supervisor daemon (`pockd`), protocol engine, container runtime, ASan/UBSan test suite, NDK build script |
| `app/` | Android Jetpack Compose terminal app (`dev.nonbiri.pockd`), `xterm-256color` emulator, foreground service, GitHub Releases updater |
| `rootfs/` | Reproducible Debian 13 & Alpine 3.22 arm64 ext4 rootfs builder (`build-rootfs.py`) and container bridge CLIs (`open-url`, `notify-android`, `ask-android`, `keep-awake`) |
| `web-installer/` | Zero-build static ES-module WebUSB ADB installer and Node test suite |
| `rom-integration/` | Optional Mode B AOSP/LineageOS `init.rc`, SELinux policy, and `file_contexts` |
| `docs/` | Normative wire protocol (`PROTOCOL.md`) and optional ROM integration guide (`ROM-INTEGRATION.md`) |
| `install.sh` | Standalone CLI installer for rooted arm64 Android devices |
| `check.sh` | Full 5-stage local build and verification harness |

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Licensed under **Apache-2.0** (see [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
