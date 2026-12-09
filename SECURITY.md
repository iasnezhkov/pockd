# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `pockd` (especially in the root daemon, container isolation, pairing flow, or installers), please report it privately through [GitHub Security Advisories](https://github.com/iasnezhkov/pockd/security/advisories/new) instead of opening a public issue.

Include the affected component, reproduction steps, Android version / kernel version / root method, and any proposed fix. We aim to acknowledge reports within 72 hours.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` / `main` | Yes |

## Threat Model and Security Boundaries

`pockd` runs a privileged root daemon (`pockd`) on a rooted Android device to mount an ext4 image, enter Linux namespaces, and attach interactive PTY sessions. Understanding what is isolated and what is not is essential before installing.

### What `pockd` enforces

1. **Filesystem and device isolation:**
   - The container unshares every namespace compiled into the device kernel (`CLONE_NEWNS` and `CLONE_NEWUTS` on standard Android GKI kernels, plus `CLONE_NEWPID` and `CLONE_NEWIPC` when enabled in the kernel) and switches root with mandatory `pivot_root`. Both namespace unshare and `pivot_root` are fail-closed by default unless explicitly relaxed via CLI flags.
   - Inside the container, `/dev` is a private `tmpfs` (`16 MiB`, `mode=0755`) containing only `null`, `zero`, `full`, `random`, `urandom`, `tty`, a `newinstance` `devpts` mount, and `/dev/shm`. Host `/dev/block/*`, `/dev/binder`, and Android `/data/data/*` are never mounted inside the container.
   - `/proc` is mounted with `hidepid=2` when supported by the kernel, `/proc/sys` is remounted read-only, and sensitive entries (`sysrq-trigger`, `kcore`, `kmsg`, `sched_debug`, `timer_list`, `latency_stats`) are bind-masked to `/dev/null`.
   - The only shared Android storage path mounted inside the container is `/sdcard/Linux` (`/data/media/0/Linux` -> `/home/pockd/shared`), mounted with `MS_NOEXEC`.

2. **Dedicated container UID (`6500`):**
   - Container sessions drop to `uid 6500`, `gid 6500` (`pockd`), placing container processes in Android's reserved free range (`6000..8999`), separate from Android `system` (`1000`), `shell` (`2000`), and installed Android applications (`10000+`).

3. **Capability allow-list and Lockdown mode:**
   - In the default mode (`Allow sudo = ON`, so `apt install` works out of the box), the container's bounding capability set is restricted to an explicit 7-capability allow-list: `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_SETUID`, `CAP_SETGID`, and `CAP_KILL`. All high-impact host capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_PTRACE`, `CAP_SYS_CHROOT`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_MKNOD`, `CAP_BPF`, `CAP_SYS_TTY_CONFIG`, `CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE`, etc.) are dropped before spawning user sessions.
   - In **Lockdown mode** (`Allow sudo = OFF` in the app's Controls sheet or `--no-sudo` on the CLI), the rootfs is mounted with `MS_NOSUID`, all bounding capabilities are dropped (zero capabilities), and `PR_SET_NO_NEW_PRIVS` is enabled.

4. **Control-plane authentication:**
   - In Mode A (loopback TCP `127.0.0.1:47351`), the daemon binds strictly to `127.0.0.1` (never `0.0.0.0`) and requires a 256-bit hex bearer token stored `0600 root:root` outside the container. Comparison is constant-time, unauthenticated clients are capped separately (`8` max) with a 10-second handshake timeout, and the token is never echoed in responses or logs.
   - In Mode B (Unix domain socket `/dev/socket/pockd`), SELinux policy and optional `SO_PEERCRED` (`--allowed-uid`) gate connections in addition to the 256-bit token.
   - Pairing via `PairTokenReceiver` is guarded by `android.permission.DUMP` so untrusted Android apps cannot inject a token.

5. **Safe host writes and browser bridge:**
   - `SYNC_CONTEXT` writes agent instruction files inside `/home/pockd` using `openat(..., O_NOFOLLOW | O_EXCL | O_CLOEXEC)` temporary files, `fchmod`, `fchown`, and `renameat`, pre-validating every path component against symlink traversal before modifying any file.
   - `open_url` and `notify` URLs accept only ASCII `http://` and `https://` URLs with strict character filtering, blocking `intent://`, `file://`, `javascript:`, `data:`, and `tel:`.
   - `OSC 52` clipboard writes from terminal output are disabled by default and, when enabled by the user, execute only while the terminal app is in the foreground.

6. **Artifact verification:**
   - `install.sh` verifies release artifacts against `SHA256SUMS` by default (fail-closed unless `--allow-unverified` is passed explicitly).
   - The WebUSB installer verifies compressed SHA-256 while streaming, enforces decompression byte caps, and promotes staged files atomically only after verification passes.
   - The in-app GitHub Releases updater fetches only from `api.github.com`, `github.com`, and `objects.githubusercontent.com` over HTTPS, requires a matching `SHA256SUMS` entry, and verifies the downloaded APK's signing certificate matches the installed app before launching Android's package installer.

### Explicit non-goals and accepted trade-offs

- **Not a hostile-root sandbox:** When `Allow sudo` is enabled, `root` inside the container is an administrative convenience for `apt install` and package management. Although capabilities, namespaces, `/dev`, and `/proc` are tightly restricted, `pockd` is designed to protect the host against accidental mistakes and unprivileged container code, not against kernel zero-days or malicious root payloads. Enable **Lockdown mode** (`Allow sudo = OFF`) when running untrusted code or agents that do not need package installs.
- **Shared network namespace:** The container shares Android's network namespace by design so `127.0.0.1` OAuth callbacks and local web previews open directly in the Android browser without port forwarding. Any service bound to `127.0.0.1` inside the container is reachable by Android apps with `INTERNET`, and vice versa. Never bind unauthenticated sensitive services to `0.0.0.0`, and do not store the `pockd` bearer token inside the container.
- **Rooted device trust:** Because `pockd` requires root on Android, any process that already holds unrestricted root on Android (such as another root module) can read `/data/local/tmp/pockd.token` or inspect daemon memory.
- **Browser WebUSB ADB key:** The WebUSB installer generates a browser-local 2048-bit RSA key pair and stores it in IndexedDB (`pockd-installer`) so you do not have to re-approve the Android "Allow USB debugging?" dialog on every visit. Clearing site data removes this key. The daemon bearer token is never written to `localStorage`, `sessionStorage`, or IndexedDB.
