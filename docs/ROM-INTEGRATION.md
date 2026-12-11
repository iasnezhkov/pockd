# Optional ROM Integration Guide (Mode B)

Companion to [PROTOCOL.md](PROTOCOL.md). Most users should use **Mode A** (WebUSB installer or `install.sh` on any rooted Android 12+ arm64 device, no ROM rebuild required). This guide documents **Mode B**, for custom ROM maintainers (AOSP / LineageOS) who want to ship `pockd` as an `init`-managed `system_ext` service with SELinux policy and a Unix control socket.

The reference policy in `rom-integration/` was developed for LineageOS 24 (Android 17, Linux 6.18 GKI, SELinux Enforcing, 16 KB page kernel). Adapt paths and device-specific sepolicy namespaces to your tree.

## 1. Why a privileged daemon is required

A native namespace container requires kernel privileges no normal Android app domain holds:

1. `mount` for `ext4`, `proc`, `sysfs`, `tmpfs`, and bind mounts (`CAP_SYS_ADMIN`).
2. `/dev/loop-control` and `LOOP_SET_FD` to back the rootfs with a sparse `ext4` image.
3. `unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC)` and `pivot_root`.
4. `setns` into the container's namespaces for each `ATTACH` session.

## 2. Mode A vs Mode B

| Aspect | Mode A (standalone, default) | Mode B (ROM integration) |
|---|---|---|
| Installation | WebUSB installer or `install.sh` | Built into `/system_ext/bin/pockd` |
| Control socket | `127.0.0.1:47351` + 256-bit token | `/dev/socket/pockd` + SELinux + 256-bit token |
| Root requirement | Magisk / KernelSU / APatch / `adb root` | Managed by Android `init` (`persist.pockd.enabled`) |
| ROM rebuild needed | No | Yes |

### Kernel preconditions to verify on target hardware

| Precondition | Command | Expected output |
|---|---|---|
| Loop device node | `adb shell ls -l /dev/block/loop-control /dev/loop-control` | At least one path exists |
| Loop kernel config | `adb shell "zcat /proc/config.gz \| grep CONFIG_BLK_DEV_LOOP"` | `=y` or `=m` with `loop.ko` loaded |
| `ext4` support | `adb shell cat /proc/filesystems` | Line containing `ext4` |
| Namespaces | `adb shell ls /proc/1/ns` | `ipc`, `mnt`, `pid`, `uts` entries |
| Storage budget | `adb shell df -h /data` | At least rootfs size + 512 MiB free |

## 3. Soong build (`Android.bp`)

Build the standalone `arm64` Rust daemon first (`bash daemon/build-daemon.sh`, which outputs `daemon/build/pockd-arm64`), vendor `daemon/build/pockd-arm64` and `daemon/Android.bp` into your device tree, and copy `rom-integration/pockd.rc` next to `Android.bp`, adding `init_rc: ["pockd.rc"]` to the `cc_prebuilt_binary` module:

```bp
cc_prebuilt_binary {
    name: "pockd",
    system_ext_specific: true,
    compile_multilib: "64",
    check_elf_files: true,
    shared_libs: [
        "libc",
        "libdl",
    ],
    strip: {
        none: true,
    },
    enabled: false,
    arch: {
        arm64: {
            enabled: true,
            srcs: ["build/pockd-arm64"],
        },
    },
    init_rc: ["pockd.rc"],
}
```

The standalone Rust NDK build (`daemon/build-daemon.sh`) links only against `libc.so` and `libdl.so` (never `libc++_shared.so`, which is absent from standard system partitions) and enforces 16 KB ELF `PT_LOAD` alignment (`-Wl,-z,max-page-size=16384`) for compatibility with both 4 KB and 16 KB page kernels.

## 4. `init` service (`rom-integration/pockd.rc`)

`pockd.rc` defines a `disabled` service gated on `persist.pockd.enabled`, so the ROM can carry the binary without starting it until enabled. It passes `--no-tcp` so Mode B exposes only the Unix socket `/dev/socket/pockd`.

The `socket pockd stream 0660 root system` directive lets `init` create and label the socket and hand the file descriptor to the daemon via `ANDROID_SOCKET_pockd`. The daemon adopts that descriptor first before falling back to `unlink()` + `bind()`.

Because installed apps receive per-install Android UIDs (`10xxx` and higher for secondary users), `pockd.rc` omits `--allowed-uid` by default and relies on two gates:

1. The 256-bit bearer token in `/data/misc/pockd/pockd.token` (mode `0600 root:root`).
2. SELinux policy allowing only the dedicated `pockd_app` domain to `connectto` the socket.

If you pin a fixed UID, pass `--allowed-uid <uid>` (accepts full unsigned 32-bit Android multi-user UIDs).

## 5. SELinux policy

Copy `rom-integration/pockd.te` and `rom-integration/file_contexts` into your device `sepolicy` directory.

Container processes run in the `pockd` SELinux domain, so `pockd.te` grants `tcp_socket`, `udp_socket`, and `netlink_route_socket` access for DNS and localhost listeners while keeping `neverallow` rules on raw sockets and dropped capabilities.

To grant your platform-signed terminal app access to `/dev/socket/pockd`, add an app domain to your device `sepolicy`:

```te
type pockd_app, domain;
app_domain(pockd_app)
net_domain(pockd_app)
allow pockd_app app_data_file:dir create_dir_perms;
allow pockd_app app_data_file:file create_file_perms;
allow pockd_app pockd_socket:sock_file write;
allow pockd_app pockd:unix_stream_socket connectto;
```

And map `dev.nonbiri.pockd` in `seapp_contexts`:

```text
user=_app isPrivApp=true name=dev.nonbiri.pockd domain=pockd_app type=app_data_file levels=user
```

## 6. Container UID (`6500`)

`pockd` uses `uid 6500`, `gid 6500` by default (matching `rootfs/build-rootfs.py`). This sits in Android's reserved free range (`6000..8999`), avoiding overlap with Android `system` (`1000`), `shell` (`2000`), and app UIDs (`10000+`). The container bridge socket `/run/pockd/bridge.sock` is created `0660 root:6500`, so neither `system` nor `shell` processes on the host can reach it by group membership.

## 7. Device verification checklist

Before shipping Mode B in a ROM build, verify end-to-end behavior on hardware (not just compilation):

1. `STATUS` reports `"state":"running"`, `"pivot_root":true`, `"uid":6500`, and a non-zero `pid` after `START`.
2. `readlink /proc/<pid>/ns/pid` differs from `/proc/1/ns/pid`.
3. Inside an `ATTACH` session: `id` prints `uid=6500(pockd)` with `inet` and `media_rw` supplementary groups, `ls /` shows the container rootfs, `cat /proc/1/comm` shows container init, and `df /` shows the `ext4` image.
4. `ls /dev` lists only `null zero full random urandom tty pts shm` plus `fd`, `stdin`, `stdout`, `stderr`, and `ptmx` links (no `/dev/block`, no `/dev/binder`). `grep devpts /proc/mounts` shows `newinstance`, and `ls /.pivot_old` fails.
5. `grep CapBnd /proc/self/status` inside a session excludes `cap_sys_admin`, `cap_sys_module`, `cap_sys_rawio`, `cap_sys_boot`, `cap_sys_time`, `cap_mknod`, `cap_net_admin`, `cap_net_raw`, `cap_sys_ptrace`, and `cap_sys_chroot`. In Lockdown mode (`SET_SUDO off` + restart), `CapBnd` is `0` and `NoNewPrivs` is `1`.
6. `/home/pockd/shared` matches `/data/media/0/Linux` (`/sdcard/Linux`) and is mounted `noexec`.
7. Start `python3 -m http.server 8321 --bind 127.0.0.1` inside the container, then run `open-url http://127.0.0.1:8321/` and `notify-android "Page ready" --url http://127.0.0.1:8321/` and confirm the browser opens the page.
8. `getprop net.dns1` matches the first `nameserver` in `/etc/resolv.conf` after `SYNC_DNS`, and DNS resolves inside the container.
9. After `STOP`, no container mount remains in `/proc/mounts` and `losetup -a` shows no leftover loop device.
10. With the screen off for 10 minutes and `keep-awake on`, an active `tmux` session continues running without interruption.

## 8. Shipped files

| File | Purpose |
|---|---|
| `rom-integration/pockd.rc` | `init` service gated on `persist.pockd.enabled` |
| `rom-integration/pockd.te` | SELinux domain for `pockd` |
| `rom-integration/file_contexts` | Labels for `/system_ext/bin/pockd`, `/dev/socket/pockd`, and `/data/misc/pockd` |
| `daemon/Android.bp` | Soong prebuilt binary definition for `pockd` |
