# pockd Wire Protocol Specification

Normative specification for the `pockd` control protocol, event stream, container bridge, interactive PTY framing, and daemon CLI options. Every reply shape and validation rule below is asserted by `daemon/crates/*/tests/`, `rootfs/tests/test_rootfs_and_bridge.py`, `app/src/test/`, and `web-installer/tests/protocol.test.mjs`.

## 1. Participants

```text
+--------------------------+        +----------------------+        +---------------------------+
| Android app (Compose)    |  TCP   | pockd                |  UNIX  | Debian / Alpine container |
| terminal, notifications, |<------>| control server       |<------>| tmux, git, node, python,  |
| browser hand-off         | or UNIX| container supervisor | socket | open-url, notify-android  |
+--------------------------+        +----------------------+        +---------------------------+
```

The daemon can serve three sockets simultaneously:

| Socket | Default | Who connects | Authentication |
|---|---|---|---|
| Loopback control (Mode A) | `127.0.0.1:47351` | Android app | `AUTH_CHALLENGE` / `AUTH_PROOF` mutual HMAC-SHA256, or `AUTH <64-hex>` bearer token |
| Unix control (Mode B) | `/dev/socket/pockd` | Android app in a ROM build | Optional `SO_PEERCRED` uid check **and** one of the two handshakes |
| Container bridge | `/run/pockd/bridge.sock` | `open-url`, `notify-android`, `ask-android`, `keep-awake` | Unix file mode `0660`, owner `root`, group `6500` (`containerGid`) |

Mode A works on any rooted Android 12+ device without rebuilding the ROM: under SELinux Enforcing, `untrusted_app` cannot `connectto` a `su` or `adbd` Unix socket, while `INTERNET` permits TCP to `127.0.0.1`. The daemon binds strictly to `127.0.0.1`, never `0.0.0.0`, and refuses to start without `--token-file`.

## 2. Control protocol

Line oriented, UTF-8, `\n` terminated. A trailing `\r` is accepted and stripped. Verbs are case insensitive and normalised to upper case; leading and trailing whitespace is trimmed; an empty line is ignored.

Every line segment is bounded at `65536` bytes (`kJsonMaxLength` on the bridge socket) and the connection is closed when any one of them is exceeded — including a long line that is already terminated and followed by a short tail in the same read, which an earlier revision measured only to the end of the buffer.

### 2.1 Handshake

The first line **must** be either `AUTH` or `AUTH_CHALLENGE`.

#### Bearer token (`AUTH`)

```text
C: AUTH 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
S: OK
```

```text
C: STATUS
S: ERR unauthorized
```

- The token is exactly 64 hexadecimal characters (256 bits). Case is normalised to lower case and surrounding whitespace is stripped before comparison.
- Comparison is constant time over the longer of the two lengths, with the full `size_t` length difference folded byte by byte into a `volatile` accumulator.
- This form is kept for `install.sh`, the WebUSB installer, and the CLI, which already hold the token in their own process.

#### Mutual HMAC-SHA256 (`AUTH_CHALLENGE` / `AUTH_PROOF`)

```text
C: AUTH_CHALLENGE <64-hex client nonce>
S: CHALLENGE <64-hex server nonce> <64-hex server proof>
C: AUTH_PROOF <64-hex client proof>
S: OK
```

- The client generates 32 random bytes and sends them as 64 lower-case hex characters. A nonce that is not exactly 64 hex characters yields `ERR unauthorized`.
- The daemon generates its own 32 random bytes from `/dev/urandom` (fail-closed: if the read is short, the handshake is refused) and answers with:

  ```text
  serverProof = HMAC-SHA256(token, "pockd-server-v1:" + clientNonce + ":" + serverNonce)
  ```

- The client **must** verify `serverProof` before sending its own proof. This is what proves the listener on `127.0.0.1` holds the same token, so a local process that merely squatted the port cannot harvest a bearer token.
- The client then proves possession with a different label, so the two directions are domain separated and neither proof can be replayed as the other:

  ```text
  clientProof = HMAC-SHA256(token, "pockd-client-v1:" + clientNonce + ":" + serverNonce)
  ```

- The daemon compares `clientProof` in constant time and replies `OK`. The Android app uses this form exclusively, so the plaintext token never traverses the loopback socket.
- Each handshake draws a fresh server nonce, so a proof captured from an earlier handshake is rejected.
- `AUTH_PROOF` must arrive within the same `5`-second auth timeout (`--auth-timeout` is not configurable; `kAuthTimeoutMilliseconds` is `5000`). Anything other than `AUTH_PROOF` as the second line, including a valid `AUTH <token>` line, yields `ERR unauthorized`.
- SHA-256 and HMAC-SHA256 are implemented in `daemon/crates/pockd-crypto/src/token_auth.rs` using `sha2`, `hmac`, `subtle`, and `getrandom`, and are covered by the RFC 6234 and RFC 4231 test vectors.

#### Common rules

- A failed handshake, a first line that is neither `AUTH` nor `AUTH_CHALLENGE`, or no first line within the `5`-second auth timeout yields `ERR unauthorized` and closes the connection.
- Unauthenticated connections are tracked against a separate limit (`8` concurrent unauthenticated clients) so unauthenticated peers cannot exhaust authenticated connection slots.
- `--unix` additionally checks `SO_PEERCRED` (`getpeereid` on non-Linux hosts) against `--allowed-uid` when configured; uid `0` is always accepted.
- The token file must be mode `0600` (and owned by `uid 0` when the daemon runs as root) and hold exactly 64 hex characters. It is opened `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`, so a symlinked or non-regular token file is refused. `--host-pty` and `--allow-loose-token-mode` relax the mode check to a warning on stderr.

### 2.2 Commands

After `OK`, the connection accepts any number of commands.

| Request | Success | Failure |
|---|---|---|
| `AUTH <64-hex>` | `OK` | `ERR unauthorized` |
| `AUTH_CHALLENGE <64-hex>` | `CHALLENGE <nonce> <proof>` | `ERR unauthorized` |
| `AUTH_PROOF <64-hex>` | `OK` | `ERR unauthorized` |
| `PING` | `PONG` | n/a |
| `STATUS` | `OK <status-json>` | n/a |
| `START` | `OK <status-json>` | `ERR <message>` |
| `STOP` | `OK` | n/a |
| `SYNC_DNS` | `OK` | `ERR <message>` |
| `SYNC_CONTEXT <json>` | `OK` | `ERR <message>` |
| `PROBE_KITS` | `OK <kits-json>` | `ERR <message>` |
| `KEEP_AWAKE on\|off\|status` | `OK {"keep_awake":<bool>}` | `ERR expected on, off or status` |
| `SET_SUDO on\|off\|status` | `OK {"allow_sudo":<bool>,"active_allow_sudo":<bool>,"restart_required":<bool>}` | `ERR expected on, off or status` |
| `LIST_SESSIONS` | `OK {"sessions":[...]}` | n/a |
| `KILL_SESSION <session>` | `OK` | `ERR <message>` |
| `RESIZE_ROOTFS <target_mb>` | `OK {"rootfs_total_bytes":...,"rootfs_used_bytes":-1,"rootfs_free_bytes":-1,"rootfs_image_bytes":...,"data_free_bytes":...}` | `ERR <message>` |
| `USB_LIST` | `OK <inventory-json>` | `ERR <message>` |
| `USB_GRANT <json>` | `OK <grant-json>` | `ERR <message>` |
| `USB_REVOKE <json>` | `OK {"revision":<n>,"revoked":<count>,"holders":[...]}` | `ERR <message>` |
| `HANDOFF_WRITE <id> <brief\|bundle> <bytes>` | `OK {"path":"<path>","bytes":<n>}` | `ERR <message>`, connection closed |
| `WORKSPACE_SNAPSHOT [get\|save [json]\|clear]` | `OK <snapshot-json>` / `OK {"cleared":true}` | `ERR <message>` |
| `WORKSPACE_RESTORE [json]` | `OK {"active_tab":"<name>","restored":[...]}` | `ERR <message>` |
| `CONTAINER_STATS` | `OK {"process_count":...,"cpu_tenths":...,"total_rss_bytes":...,"top":[...]}` | `ERR <message>` |
| `LIST_PORTS` | `OK {"ports":[{"port":...,"proto":...,"bind":...,"loopback":...,"pid":...,"comm":...}]}` | `ERR <message>` |
| `SELF_UPDATE <binary_size> <sig_size>` | `OK {"version":"<ver>","restarting":true}` | `ERR <message>`, connection closed |
| `SUBSCRIBE` | `OK`, then an event stream | n/a |
| `BRIDGE_EMIT <json>` | `OK` | `ERR <message>` |
| `BRIDGE_REPLY <json>` | `OK` | `ERR <message>` |
| `BRIDGE_RPC_REPLY <json>` | `OK` | `ERR <message>` |
| `PENDING_REQUESTS` | `OK {"requests":[...]}` | `ERR <message>` |
| `PHONE_STAGE_WRITE <id> <png\|webp\|jpg\|json> <bytes>` | `OK {"path":"<path>","bytes":<n>}` | `ERR <message>`, connection closed |
| `PHONE_CONTROL <subcommand> [json]` | `OK <json>` | `ERR <message>` |
| `ATTACH <session> <cols> <rows>` | `OK`, then a frame stream | `ERR <message>` |
| anything else | n/a | `ERR unknown command` |

`ERR` messages are sanitised: control characters become spaces and the text is capped at 480 characters, so every error is a single safe line.

### 2.3 `STATUS`

```text
C: STATUS
S: OK {"state":"running","version":"0.4.0","distro":"debian","rootfs":"/data/misc/pockd/rootfs.img","keep_awake":false,"allow_sudo":true,"active_allow_sudo":true,"pivot_root":true,"pid_ns":true,"ipc_ns":true,"uts_ns":true,"hidepid":true,"direct_io":true,"fsck_status":"clean","fsck_message":"","rootfs_total_bytes":8589934592,"rootfs_used_bytes":3221225472,"rootfs_free_bytes":4931086336,"rootfs_image_bytes":8589934592,"data_free_bytes":41943040000,"self_update_supported":true,"usb_supported":true,"usb_policy":"full","usb_grants":1,"usb_revision":7,"usb_uevents":true,"workspace_tabs":2,"uid":6500,"sessions":["work"],"pid":9183,"uptime_sec":412}
```

| Field | Type | Meaning |
|---|---|---|
| `state` | string | `stopped`, `starting`, `running`, `stopping`, or `host-pty` |
| `version` | string | Daemon semantic version (`DAEMON_VERSION`, e.g. `"0.4.0"`) |
| `distro` | string | `--distro`, reported verbatim |
| `rootfs` | string | `--rootfs-image` or `--rootfs-dir` |
| `keep_awake` | bool | Current wake-lock request |
| `allow_sudo` | bool | Configured sudo policy for next container start |
| `active_allow_sudo` | bool | Effective sudo policy of the currently running container |
| `pivot_root` | bool | `true` when the container entered via `pivot_root` |
| `pid_ns` | bool | `true` when container init runs in its own PID namespace |
| `ipc_ns` | bool | `true` when the container has its own IPC namespace |
| `uts_ns` | bool | `true` when the container has its own UTS namespace |
| `hidepid` | bool | `true` when `/proc` was mounted with `hidepid` |
| `direct_io` | bool | `true` when the rootfs loop device has `LO_FLAGS_DIRECT_IO` active |
| `fsck_status` | string | `none`, `clean`, `repaired`, `skipped`, or `failed` (see [2.4](#24-start-and-stop)) |
| `fsck_message` | string | Last `e2fsck` diagnostic or captured output, control characters collapsed to single spaces and capped at 200 characters, `""` when no check has run |
| `rootfs_total_bytes` | number | Rootfs capacity. `statvfs(mount point)` `f_blocks * f_frsize` while mounted (and cached after unmount), falling back to `stat(rootfs.img).st_size` when the image has never been mounted, `0` in `--rootfs-dir` mode |
| `rootfs_used_bytes` | number | `(f_blocks - f_bfree) * f_frsize` from the last live measurement, `-1` before the first mount and after `RESIZE_ROOTFS` until the next mount |
| `rootfs_free_bytes` | number | `f_bavail * f_frsize` from the last live measurement, `-1` under the same rules as `rootfs_used_bytes` |
| `rootfs_image_bytes` | number | `stat(rootfs.img).st_size`, the size of the backing image file itself, measured on every `STATUS`, `0` in `--rootfs-dir` mode or when the image is missing. It differs from `rootfs_total_bytes` whenever `resize2fs` failed after the file had already grown |
| `data_free_bytes` | number | `f_bavail * f_frsize` of the filesystem holding the rootfs image or directory, measured on every `STATUS`, `-1` when `statvfs` fails |
| `self_update_supported` | bool | `true` only when `SELF_UPDATE` can replace this binary atomically (see [2.13](#213-self_update)) |
| `usb_supported` | bool | As in `USB_LIST` (see [2.14](#214-usb_list-usb_grant-and-usb_revoke)) |
| `usb_policy` | string | `off`, `serial`, or `full` |
| `usb_grants` | number | Active per-device USB grants, always `0` while the container is stopped |
| `usb_revision` | number | Lets the app skip `USB_LIST` while nothing changed |
| `usb_uevents` | bool | `true` when the `NETLINK_KOBJECT_UEVENT` reader is live. When `false` the only unplug detector is the sweep, which then runs every 500 ms instead of every 2 s, and the app says so |
| `workspace_tabs` | number | Count of tabs saved in `<state-dir>/session-snapshot.json` (`0` when no snapshot exists) |
| `phone_control_enabled` | bool | `true` when the Phone Control master switch is enabled in the Rust PEP |
| `phone_leases` | number | Count of currently active Phone Control session leases |
| `phone_pending_rpcs` | number | Count of currently pending `phone_rpc` requests awaiting app response or owner approval |
| `uid` | number | Container user UID (default `6500`) |
| `sessions` | array of string | Known live tmux sessions (attached and detached) |
| `pid` | number | Host pid of container init, `0` when stopped |
| `uptime_sec` | number | Whole seconds since container start measured on `CLOCK_MONOTONIC`, `0` when stopped |

`pid_ns`, `ipc_ns`, and `uts_ns` are measured at `START` by comparing `/proc/<init>/ns/*` against the daemon's own namespaces, so they report what the kernel actually granted rather than what was requested. All four isolation flags and `direct_io` are `false`, and `fsck_status` is `none`, while the container is stopped or in `host-pty` mode.

Rootfs usage is only measured while the image is mounted, because the used and free block counts live inside the `ext4` superblock. The daemon caches the last live measurement so a stopped container still reports the sizes from its previous run, reports `-1` for used and free when it has never measured them, and invalidates the whole cache whenever `RESIZE_ROOTFS` grew the image file, including the runs where `resize2fs` then failed. A stale cached total can therefore never outlive a file that has changed size, and `rootfs_total_bytes` falls back to `rootfs_image_bytes` until the next mount. `data_free_bytes` is independent of the container state.

If the container supervisor dies unexpectedly, the next `STATUS` or `LIST_SESSIONS` reconciles the daemon's phase to `stopped`, unmounts the host scope, clears the session list, and publishes a `state` event with `"state":"stopped"`.

`host-pty` is the host test mode: there is no container, `pid` is the daemon's own pid, `START` and `STOP` are accepted as no-ops, and `ATTACH` serves `--host-shell` instead of `tmux`.

### 2.4 `START` and `STOP`

`START` is idempotent and serialised by a mutex. It performs, in order:

1. Validate the mount plan (`daemon/crates/pockd-protocol/src/mount_plan.rs`), rejecting any relative path, `..`, control character, or `/` as the mount point.
2. Rootfs image preflight (`--rootfs-image` only), every step fail-closed:
   - **Free space.** `statvfs` on the image's parent directory warns on stderr below `256 MiB` and refuses to start below `32 MiB`.
   - **Exclusive image lock.** `flock(LOCK_EX | LOCK_NB)` on `rootfs.img`, held for the entire mounted lifetime and released only after `unmountHostScope()` confirms a clean unmount and loop detach. A second daemon pointed at the same image is refused instead of double-mounting it.
   - **Stale state recovery.** `/proc/self/mountinfo` is scanned for the mount point and `/dev/block/loop*` plus `/dev/loop*` are probed with `LOOP_GET_STATUS64`, matching the exact `(lo_device, lo_inode)` pair against `fstat` of the image. A mount or loop device left behind by a crash is cleaned up with `syncfs`, `umount2(target, 0)`, and `LOOP_CLR_FD`. If the mount point is **still** mounted, or **any** loop device still backs that `(st_dev, st_ino)` pair afterwards, `START` refuses — `pockd` never double-mounts an `ext4` image.
   - **`e2fsck -p`.** The first of `/system/bin/e2fsck`, `/vendor/bin/e2fsck`, `/sbin/e2fsck`, `/usr/sbin/e2fsck`, `/usr/bin/e2fsck`, `/bin/e2fsck` runs in a helper child (`prctl(PR_SET_NAME, "pockd-fsck")`, signals reset, all descriptors above `stderr` closed, up to 4 KiB of combined output captured through a pipe) under a `60`-second timeout.

     | `e2fsck(8)` exit | `fsck_status` | Result |
     |---|---|---|
     | `0` | `clean` | proceed |
     | `1`, `2` (and `3`) | `repaired` | proceed, logged on stderr |
     | `4`, `8`, `16`, `32`, `128`, killed by a signal, or timed out | `failed` | **`START` refuses** with the captured diagnostic |
     | binary absent (`ENOENT`) | `skipped` | proceed, warning on stderr |

     `e2fsckPath` and `e2fsckTimeoutMs` in `RuntimeConfig` override the search and the timeout.
3. Host scope: attach the `ext4` image through a loop device and mount it on the mount point, or bind mount `--rootfs-dir` there.
   - `LOOP_CONFIGURE` is tried first with `LO_FLAGS_AUTOCLEAR | LO_FLAGS_DIRECT_IO` and `block_size = 4096`; on `EINVAL`, `ENOTTY`, or `EOPNOTSUPP` it retries without `LO_FLAGS_DIRECT_IO`, then falls back to `LOOP_SET_FD` plus `LOOP_SET_STATUS64` (retrying `EAGAIN`), best-effort `LOOP_SET_BLOCK_SIZE(4096)`, and best-effort `LOOP_SET_DIRECT_IO(1)`. Whether direct I/O ended up active is reported as `direct_io`.
   - The `ext4` mount uses `errors=remount-ro` with `MS_NOATIME | MS_NODEV`, plus `MS_NOSUID` when `allow_sudo` is `false`, so a mid-write corruption flips the filesystem read-only instead of compounding the damage.
   - The loop device is detached by exact `(lo_device, lo_inode)` match, never by the 63-byte truncated `lo_file_name`.
4. `fork` a supervisor (`prctl(PR_SET_NAME, "pockd-sup")`, signals reset to `SIG_DFL`, inherited descriptors closed), probe `/proc/self/ns/{uts,pid,ipc}` and `unshare` every namespace compiled into the kernel (`CLONE_NEWNS | CLONE_NEWUTS` on standard Android GKI kernels; `CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS` on kernels with `CONFIG_PID_NS` and `CONFIG_IPC_NS`; fail-closed unless `--allow-degraded-ns` is passed), then `fork` the container init (`prctl(PR_SET_NAME, "pockd-init")`, `oom_score_adj = 0`), which becomes pid 1 when a PID namespace is active.
5. Container init: `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`, then mount container-scope filesystems in plan order. Every target is resolved relative to an `O_NOFOLLOW | O_DIRECTORY` handle on the mount point, component by component, verifying that `st_dev` stays on the rootfs and creating missing directories with `mkdirat`; a target that leaves the rootfs device or traverses a symlink is refused before `mount()` is called.
   - `/proc` (`proc`, `hidepid=2` with fallback to standard `proc` if unsupported)
   - `/sys` (`sysfs`, read-only)
   - `/dev` (private `tmpfs`, `mode=0755,size=16m`), populated only with `null`, `zero`, `full`, `random`, `urandom`, `tty` device nodes and `fd`/`stdin`/`stdout`/`stderr`/`ptmx` symlinks
   - `/dev/pts` (`devpts`, `newinstance,ptmxmode=0666,mode=0620,gid=5`)
   - `/dev/shm` (`tmpfs`, `mode=1777,size=256m`)
   - `/sdcard/Linux` -> `/home/pockd/shared` (`MS_BIND | MS_NOEXEC`, optional)
   - Host runtime directory -> `/run/pockd` (`MS_BIND | MS_NOSUID | MS_NODEV | MS_NOEXEC`)

   Bind mounts read the existing flags with `statvfs` before `MS_BIND | MS_REMOUNT` so the remount cannot silently clear flags the kernel already applied, and a failed security remount detaches the mount and fails `START` instead of leaving it writable, `suid`-able, or executable.
6. Mask sensitive `/proc` and `/sys` entries: `sysrq-trigger`, `kcore`, `kmsg`, `sched_debug`, `timer_list`, `latency_stats`, `kallsyms`, and `keys` are bind-mounted to `/dev/null` when they are regular files, while `/proc/bus`, `/proc/fs`, `/proc/irq`, `/proc/scsi`, and `/sys/firmware` are covered with an empty read-only `tmpfs` (`mode=0000,size=4k`, `MS_NOSUID | MS_NODEV | MS_NOEXEC`). `/proc/sys` is remounted read-only while preserving `MS_NOSUID | MS_NODEV | MS_NOEXEC`.
7. `sethostname`, switch root via mandatory `pivot_root` (`/.pivot_old` unmounted with `MNT_DETACH` and removed; fails closed unless `--allow-chroot-fallback` is set), `chdir("/")`, drop capabilities (see [SECURITY.md](../SECURITY.md)), install a `SIGTERM` handler, report `ready pivot_root` on a pipe (parent enforces a 30-second startup deadline), then block in `waitpid(-1, &status, 0)` (falling back to `pause()` on `ECHILD`) reaping children until stopped.
8. Write `/etc/resolv.conf` inside the rootfs (see `SYNC_DNS`).

Container-scope mounts exist only inside the container's mount namespace, so they disappear when pid 1 exits.

`STOP` tears down in a fixed order so container init is never killed out from under its own children:

1. `SIGTERM` every process in the container's cached mount namespace **except** container init, then wait up to `2500 ms` (`1200 ms` for the urgent teardown on daemon shutdown).
2. `SIGKILL` any non-init survivors and wait up to `800 ms`.
3. Only then stop container init: `SIGTERM`, up to `500 ms`, then `SIGKILL`.
4. Reap the supervisor with a bounded `waitpid(..., WNOHANG)` loop up to `1500 ms`, then `SIGKILL` it.
5. Unmount the host scope in reverse plan order. Each target is `syncfs`-ed through an open handle, then `umount2(target, 0)` is retried up to 20 times at 50 ms intervals while it returns `EBUSY`. `MNT_DETACH` is a last resort and latches an internal "unmount was dirty" flag that is logged on stderr. After detaching, the image is `fsync`-ed, its parent directory is `fsync`-ed, and only then is the `flock` released.

The same teardown runs when the daemon receives `SIGTERM`, `SIGINT`, or `SIGPWR`.

`START` and `STOP` publish `state` events to every subscriber.

### 2.5 `SYNC_DNS`

`SYNC_DNS [server ...]` reads Android `net.dns1` .. `net.dns4` through `__system_property_get` (or `--dns`, repeatable, which takes precedence), validates every value as IPv4 or IPv6, removes duplicates, and keeps at most four. Servers passed as arguments are validated the same way and take priority over the system list; an invalid argument fails the whole command with `ERR invalid dns server`.

`8.8.8.8` and `1.1.1.1` are appended **only** when the candidate list ends up with zero valid servers. Explicitly supplied servers are never silently padded with public resolvers, so a private or split-horizon resolver cannot be bypassed by a fallback lookup.

IPv6 scope identifiers are validated strictly: a `%zone` suffix must be `1..15` characters drawn from `A-Za-z0-9._-`, so a crafted `SYNC_DNS` argument cannot inject whitespace, a newline, or extra `resolv.conf` directives.

Writes atomically as mode `0644`:

```text
nameserver 9.9.9.9
nameserver 1.0.0.1
options timeout:1 attempts:2
```

When the container is mounted and no `--resolv-path` override is in effect, `/etc/resolv.conf` is reached by opening the mount point `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, recording its `st_dev`, and walking every path component with `O_NOFOLLOW` while asserting that `st_dev` never changes. The replacement is installed with `renameat`, which atomically replaces either a regular file or a symlink at `resolv.conf` without ever following it, while a directory or FIFO at that path is refused.

### 2.6 `SYNC_CONTEXT`

`SYNC_CONTEXT {"content":"..."}` updates the app-managed agent context block (bounded at `20000` UTF-8 bytes, delimited by `<!-- pockd-context:start -->` and `<!-- pockd-context:end -->`) across global CLI agent instruction files under the container user's home directory (`.config/pockd/agent-context.md`, `.claude/CLAUDE.md`, `.gemini/GEMINI.md`, `.gemini/config/GEMINI.md`, `.codex/AGENTS.md`, and `AGENTS.md`). Existing manual lines outside the markers are preserved.

A target whose existing bytes contain `<!-- pockd-context:off -->` anywhere is **skipped entirely**: it is never written and never unlinked, not even by an empty `content` that clears every other target. The opt-out marker lives in the file it governs, so a user can pin one agent's instruction file without a separate allowlist. Every directory component and target is opened with `O_NOFOLLOW` and pre-validated before any file is modified; updates use `openat(..., O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)`, `fchmod`, `fchown`, and `renameat`.

When the container is mounted and no `--context-home` override is in effect, the home directory is reached from an `O_NOFOLLOW` handle on the mount point and every component of the container home path plus every context subdirectory is verified to stay on the rootfs `st_dev`. `ensureDirectory()` is never called on a raw concatenated path inside the mount point, so an intermediate symlink planted inside the rootfs cannot redirect a write onto Android storage.

`content` must be well-formed UTF-8. It is rejected if it contains a C0 control other than tab, carriage return, or newline, `DEL`, a C1 control (`U+0080`..`U+009F`), a BiDi override or isolate (`U+202A`..`U+202E`, `U+2066`..`U+2069`), or any of `<!-- pockd-context:start -->`, `<!-- pockd-context:end -->`, `<!-- pockd-context:off -->` — a payload cannot forge the managed-block markers to smuggle text outside the region the app controls, and cannot opt every file out of future syncs.

### 2.7 `KEEP_AWAKE`

`on` and `off` update the wake-lock flag; `status` leaves it unchanged. All three reply with the current value and publish a `keep_awake` event. The daemon tracks the requested state while the Android app holds the actual `PARTIAL_WAKE_LOCK`.

The daemon's flag is a **request, not a guarantee**. The app holds the lock under a 15-minute hard lease that only its own guard loop renews, and it releases the lock when the configured low-battery cutoff or auto-timeout trips. That release is latched inside the app, so a later `KEEP_AWAKE on` from the container reports `true` here while the lock stays released until the user re-arms it (or, after a low-battery trip, until the device charges back above the cutoff plus a 3-point margin). The app answers at most one counter-`KEEP_AWAKE off` and one notification per 60 seconds and stops after three refusals. Use `STATUS.keep_awake` to read what was asked for, never to conclude that the CPU is being held awake.

Toggling this verb cannot extend the auto-timeout. The app's arm clock is set once, persisted across its own process restarts, and only reset by an explicit user tap (or by a low-battery latch clearing on charge), so `KEEP_AWAKE off` followed by `KEEP_AWAKE on` resumes the original window instead of starting a new one.

### 2.8 `SET_SUDO`

`SET_SUDO on|off|status` switches whether `sudo` is permitted inside the container (`on` = capability allow-list; `off` = Lockdown mode with `MS_NOSUID` rootfs, zero capabilities, and `PR_SET_NO_NEW_PRIVS`). Returns:

```text
C: SET_SUDO off
S: OK {"allow_sudo":false,"active_allow_sudo":true,"restart_required":true}
```

| Field | Meaning |
|---|---|
| `allow_sudo` | The configured policy that the next container start will use |
| `active_allow_sudo` | The policy the currently running container was actually started with |
| `restart_required` | `true` when a container is running and the two disagree |

`status` reports both without changing anything. `restart_required` stays `true` until the next `STOP` + `START` cycle, so a client can tell the difference between "the switch is flipped" and "the running container is already isolated".

The configured policy survives a `SELF_UPDATE` restart: the daemon reconciles `--no-sudo` into the `argv` it re-executes with (see [2.13](#213-self_update)), so `SET_SUDO off` is not silently undone by the new binary's defaults. It does not survive a process that is stopped and started by `init`, which re-reads the service's own `argv`.

### 2.9 `PROBE_KITS`

```text
C: PROBE_KITS
S: OK {"schema":1,"helper_version":8,"catalog_version":4,"distro":"debian","libc":"glibc","node_major":22,"npm_prefix":"/home/pockd/.local","free_bytes":4123456789,"free_inodes":120344,"sudo_usable":true,"kits":[{"id":"agy","installed":false},{"id":"claude-code","installed":true,"version":"2.1.341","method":"vendor-release","path":"/home/pockd/.local/bin/claude","source":"symlink"},{"id":"codex","installed":true,"version":"0.175.0","method":"vendor-release","path":"/home/pockd/.local/bin/codex","source":"receipt"},{"id":"core-dev-stack","installed":true,"version":"1","method":"distro-packages","path":"/usr/bin/cc","source":"receipt"},{"id":"opencode","installed":false},{"id":"zai-glm","installed":false}]}
```

`PROBE_KITS` takes **no argument**; anything after the verb is `ERR PROBE_KITS takes no argument`. It is the only read path for kit status, and it never installs anything: installs run as a typed command in a visible PTY session named `kit-<id>`, so the terminal is the progress and audit surface.

The daemon runs `/usr/local/bin/pockd-kit probe --json` by absolute path inside the container namespaces, as the container uid, under the same `applyCapabilityLockdown()` + `dropPrivileges()` lockdown as the tmux control helper, with `stdin` on `/dev/null`, a 3-second timeout, and a 16 KB output cap. Refusals:

| Condition | Reply |
|---|---|
| `--host-pty` mode | `ERR kits are not available in host-pty mode` |
| container stopped | `ERR container is not running` |
| helper absent from the rootfs | `ERR kit helper is missing, update the daemon` |
| helper exited non-zero, timed out, or was killed | `ERR kit probe did not complete` |

The captured output is validated before it is forwarded: it is trimmed, refused above 16384 bytes, refused if it contains any byte below `0x20` or `0x7F` (so a helper cannot smuggle a second `OK ...` line into the control stream), parsed with the daemon's own JSON parser, required to be an object, and required to carry a numeric `schema`. Only then is the exact trimmed line passed through after `OK `. Successful replies are cached for 1500 ms, so the Android app can open its Tools & kits screen without adding per-poll cost.

The probe itself performs **no network I/O and spawns no child processes**: binaries are resolved by `access(X_OK)` over a fixed candidate list (`~/.local/bin`, `~/.npm-global/bin`, `/usr/local/bin`) rather than `PATH`, npm versions are read from `<prefix>/lib/node_modules/<pkg>/package.json`, native versions from the install receipt `~/.local/share/pockd-kit/<id>.json`, free space and inodes from one `statvfs("/")`, the distro and libc from `/etc/pockd-rootfs.json`, and `sudo` usability from `/proc/self/mountinfo` plus the setuid bit of `sudo`.

`rootfs/bin/pockd-kit` is the single source of truth for install recipes, pinned versions, and pinned `sha256` digests. Because `install.sh` preserves an existing `/data/misc/pockd/rootfs.img`, the helper is also **embedded in the daemon** at compile time by `daemon/crates/pockd-runtime/build.rs` and materialised into `usr/local/bin/pockd-kit` at mode `0755` on every container start when the on-disk `HELPER_VERSION` is older than the embedded one. Any directory the daemon has to create on that path stays `0:0`: directory ownership, not file ownership, governs `unlinkat`/`renameat`, so a container-owned `/usr/local/bin` would let the container replace the root-owned helper that sits ahead of `/usr/bin` on both `PATH` and sudo's `secure_path`. The `fchownat` that does apply to container-owned trees now runs only when the `mkdirat` actually created the directory, never on an `EEXIST`. A non-regular file at that path is refused without touching it, and a failure there degrades only the kits feature — container start never fails because of it.

Official vendor-release kits (`claude-code`, `codex`, `agy`, `opencode`) fetch and validate the upstream vendor manifest (`downloads.claude.ai`, `api.github.com/repos/openai/codex`, Google's Antigravity CLI manifest, and `api.github.com/repos/anomalyco/opencode`), verify SHA-256 or SHA-512 fail-closed before staging, and preserve native CLI self-updates. Pinned npm kits (`zai-glm` / `@z_ai/coding-helper`) are verified before tagging a release.

### 2.10 `LIST_SESSIONS`

```text
C: LIST_SESSIONS
S: OK {"sessions":[{"name":"work","clients":1,"cols":100,"rows":40,"activity":1796947217}]}
```

Reports live sessions discovered from `tmux list-sessions` (cached for 2 seconds) merged with active attached clients. An empty list is `OK {"sessions":[]}`.

`activity` is `tmux`'s `#{session_activity}` for that session, in epoch seconds, and is **optional**: it is omitted when the daemon never saw a timestamp for the session (an attached-only session, `--host-pty` mode, or an older `tmux` whose format string yielded nothing). A client must treat a missing or non-positive `activity` as unknown rather than as "idle since the epoch". It exists so the app can show per-tab activity for sessions it is not currently streaming, since only one PTY is attached at a time.

### 2.11 `BRIDGE_EMIT` and `BRIDGE_REPLY`

`BRIDGE_EMIT <json>` injects a non-blocking bridge request (`open_url`, `notify`, `keep_awake`) through the same `pockd_protocol::bridge` validation path as the container socket. `ask` is rejected on `BRIDGE_EMIT` because it blocks for a reply on the Unix bridge socket.

`BRIDGE_REPLY {"id":"ask-<nonce>-1","reply":"OLED Dark"}` answers a pending `ask` from the Android app (either a 1-tap notification choice button or an inline `RemoteInput` reply). Prompt IDs embed a 64-bit random per-boot nonce so stale notifications from prior daemon runs can never collide with new prompts. The daemon wakes the waiting bridge client with `{"ok":true,"id":"ask-<nonce>-1","reply":"OLED Dark"}`, emits `ask_closed` with `"reason":"answered"`, and replies `OK` (or `ERR unknown or expired ask id`).

### 2.12 `RESIZE_ROOTFS`

```text
C: RESIZE_ROOTFS 8192
S: OK {"rootfs_total_bytes":8589934592,"rootfs_used_bytes":-1,"rootfs_free_bytes":-1,"rootfs_image_bytes":8589934592,"data_free_bytes":33285996544}
```

Grows the `ext4` rootfs image offline. `<target_mb>` is a decimal number of mebibytes from `1` to `131072` (128 GiB); anything else is `ERR expected RESIZE_ROOTFS <target_mb> from 1 to 131072`. Every step is fail-closed and the image is never shrunk:

1. The command takes the daemon-wide mutation lock shared with `START` and `SELF_UPDATE`, so only one of them runs at a time (`ERR another operation is in progress`).
2. The container must be stopped (`ERR stop container before resizing rootfs`), and the daemon must be in `--rootfs-image` mode (`ERR resizing requires a rootfs image, a rootfs directory grows with /data`).
3. The image is opened `O_RDWR | O_CLOEXEC | O_NOFOLLOW` and locked with `flock(LOCK_EX | LOCK_NB)` (`ERR rootfs image <path> is busy: ...`). Only **after** the lock is held is the descriptor `fstat`-ed, so the size and block count the rest of the resize reasons about cannot be read from a racing writer. The file must still be a regular file (`ERR rootfs image <path> is not a regular file`). On Linux `/dev/block` and `/dev` are enumerated with `opendir()` and every `loop<digits>` entry is probed with `LOOP_GET_STATUS64` for the exact `(lo_device, lo_inode)` pair, so an image that is still attached to a loop device is refused (`ERR rootfs image <path> is still attached to /dev/block/loopN`) no matter how high the loop index is.
4. `targetBytes` must be strictly greater than the current file size (`ERR shrinking rootfs is not supported, <path> is already <n> MiB`).
5. `statvfs` on the image's parent directory must report at least `(targetBytes - allocatedBytes) + 512 MiB` available, so a resize can never fill `/data` (`ERR insufficient free space on <dir>: <n> MiB available, <m> MiB required`). `allocatedBytes` is `min(st_size, st_blocks * 512)`, which is what a **sparse** image actually occupies, so the check accounts for the blocks the grow still has to allocate rather than assuming the file is already fully written out.
6. `e2fsck -f -p <image>` runs in the same bounded helper as `START` with a 180-second timeout. The exit-code mapping of [2.4](#24-start-and-stop) applies and the result updates `fsck_status` and `fsck_message`. Only `clean` and `repaired` continue; `failed` **and** `skipped` abort the resize before the file is touched (`ERR e2fsck -f -p did not confirm the rootfs image <path>: <diagnostic>`). A missing `e2fsck` is `skipped`, so growing an image that was never checked is refused rather than attempted blind.
7. `resize2fs` is located and must be a regular file with `X_OK` before anything is written (`ERR no resize2fs binary found, cannot grow <path>`, `ERR resize2fs binary <path> is not an executable regular file`), so the image is never grown into a state no tool on the device can finish.
8. The file grows to `targetBytes`. On Linux this is `fallocate(fd, 0, currentBytes, targetBytes - currentBytes)`, which reserves real blocks and fails up front with `ERR cannot reserve <n> MiB for <path>: ...` instead of producing a sparse image that only runs out of space later while the filesystem is mounted. `EINTR` retries; `EOPNOTSUPP` and `ENOSYS` fall back to `ftruncate`, which is also the path taken on non-Linux host builds. Then `fsync`.
9. `resize2fs -f <image>` runs with a 180-second timeout. A failure returns `ERR resize2fs failed: <exit code|timed out|killed by a signal>: <captured output>`. The daemon never truncates the file back, because `resize2fs` may already have grown part of the filesystem and shrinking the file under it would destroy data. The image file therefore keeps the larger size while the filesystem inside it may still be smaller; the next `RESIZE_ROOTFS` must ask for a **larger** target than the file already has (the refusal names the current size in MiB), and that run grows the filesystem to fill the whole file. Because the file did change size, the cached `rootfs_total_bytes`, `rootfs_used_bytes`, and `rootfs_free_bytes` are invalidated even on this failure path, and `STATUS` reports the real file size through `rootfs_image_bytes`.
10. The image and its parent directory are `fsync`-ed, the `flock` is released, `rootfs_total_bytes` becomes `targetBytes`, and `rootfs_used_bytes` and `rootfs_free_bytes` are invalidated to `-1` until the next mount.

`e2fsck` and `resize2fs` are looked up in `/system/bin`, `/vendor/bin`, `/sbin`, `/usr/sbin`, `/usr/bin`, and `/bin`, in that order. `e2fsckPath`, `resize2fsPath`, `resizeFsckTimeoutMs`, and `resize2fsTimeoutMs` in `RuntimeConfig` override the search and the timeouts. Captured tool output reaching `fsck_message` is reduced to printable ASCII (`0x20`..`0x7E`); every other byte becomes a space, so a crafted filesystem label can neither smuggle a BiDi override into the Android UI nor leave a half-finished UTF-8 code point behind when the message is capped.

### 2.13 `SELF_UPDATE`

```text
C: SELF_UPDATE 1048576 231
C: <231 bytes of signature manifest>
C: <1048576 bytes of daemon binary>
S: OK {"version":"0.2.0","restarting":true}
```

Replaces the running `pockd` binary with a newer, Ed25519-signed build and restarts it in place, keeping the same pid, port, token, and bridge socket. The Android app never needs root for this: it only forwards bytes the release key already signed.

- **Mutual authentication is mandatory.** A session that authenticated with the legacy `AUTH <token>` form is refused with `ERR mutual authentication required for self-update`, so a bearer token leaked to another local process cannot be used to install a binary.
- **Framing.** `<binary_size>` is `4096`..`16777216` bytes on host builds and `65536`..`16777216` on `arm64` device builds; `<sig_size>` is `1`..`2048` bytes. The manifest is read first with a 10-second timeout, the binary with a 60-second timeout. Any `SELF_UPDATE` error replies `ERR <message>` and then closes the connection, so unread binary bytes can never be interpreted as commands.
- **Early rejections are drained, not reset.** When the daemon refuses before it has consumed the whole binary, it writes the `ERR` line, calls `shutdown(fd, SHUT_WR)`, and then reads and discards whatever the client is still sending, up to 256 KiB or 250 ms, before closing. Closing a socket with unread data queued makes the kernel emit a TCP `RST`, which discards the already-delivered `ERR` line from the client's receive buffer; the client would see a connection reset instead of the reason. Rejections that happen because the stream already timed out or the peer already closed skip the drain.
- **Signature manifest.** Exactly six `\n`-terminated lines in this order, produced by `tools/sign-daemon.py`:

  ```text
  pockd-daemon-update-v1
  version=<semver>
  arch=<arm64|host>
  size=<decimal bytes>
  sha256=<64 lower-case hex>
  sig=<128 lower-case hex>
  ```

  The signed payload is the first five lines including the trailing newline. `sig` is a raw 64-byte Ed25519 signature over that payload, verified against the public key pinned at compile time in `daemon/crates/pockd-crypto/src/self_update.rs` (`DEFAULT_RELEASE_UPDATE_PUBKEY_HEX`, overridable at build time with `POCKD_UPDATE_PUBKEY_HEX`).
- **Checks, in order, before anything is written:** `arch` matches the running build, `size` matches `<binary_size>`, `version` is strictly newer than `DAEMON_VERSION` by semantic version comparison (`ERR the update version <v> is not newer than <current>`, which blocks downgrades and replays of the same version), and the manifest signature verifies (`ERR the update manifest signature does not match the pinned release key`). Pre-release identifiers follow semver precedence, so `0.2.0-rc.1` is older than `0.2.0`.
- **Staging.** The binary is streamed into `<state-dir>/pockd.update.<random hex>.tmp`, created `O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW` with mode `0600`, and hashed with SHA-256 while it is written. The staged file is deliberately **not** executable yet, so an attacker who can only win a race on the state directory never finds an executable file there mid-transfer. After the last byte the daemon checks the digest against the manifest (`ERR the update binary does not match the sha256 in the manifest`) and the first 64 bytes against the expected native format: ELF64 little-endian `ET_EXEC`/`ET_DYN` with `e_machine = 183` on `arm64`, ELF64 on a Linux host, Mach-O or ELF64 on a macOS host test build. Only once both pass does `fchmod(fd, 0700)` make it executable, followed by `fsync`.
- **Stale stage files.** `pockd` deletes every regular `<state-dir>/pockd.update.*.tmp` at startup, right after it takes the singleton lock, so a transfer killed mid-flight cannot accumulate partial images in the state directory. Directories and anything without both the prefix and the suffix are left alone.
- **Live smoke probe.** The staged file is executed as `<staged> --version` with a minimal environment, a pipe on stdout, and a 3-second deadline (`SIGKILL` on timeout). It must exit `0` and print exactly `pockd <manifest version>`, in at most 256 bytes; a binary that floods stdout is rejected rather than matched against a truncated prefix. Any failure unlinks the staged file and leaves the running binary and the container untouched.
- **Atomic swap.** Only then does the daemon stop the container and install the staged file. It first re-checks the target with `lstat()` (never following a symlink) and, on Linux, that the target's `(st_dev, st_ino)` still matches `stat("/proc/self/exe")`, so a path that has been swapped under the daemon since startup is refused instead of overwritten. It hardlinks the current binary to `<state-dir>/pockd.prev` for rollback, applies `(st_mode & 0777) | 0700` to the staged file so the **original** permissions are preserved and a private `0700` install is never widened to `0755`, opens the staged file `O_RDONLY | O_CLOEXEC | O_NOFOLLOW` and confirms by `fstat` that this descriptor is the same regular file `lstat` just saw, and only then `rename()`s it over the live path and `fsync`s the parent directory. `rename()` within the state directory's filesystem is why `self_update_supported` requires `<state-dir>` and the binary's directory to share one `st_dev`.
- **Restart.** The daemon writes `OK {"version":"...","restarting":true}`, closes the listening sockets, unlinks its Unix socket and port file, joins every client, bridge, and event thread, waits for any in-flight `am start` focus helper **while it still holds the singleton lock**, releases the lock, and restarts. On Linux it restarts through `execveat(verifiedExeFd, "", argv, environ, AT_EMPTY_PATH)` on the descriptor it pinned before the `rename()`, so the image that is executed is byte for byte the one whose SHA-256, signature, header, and `--version` probe were verified; no pathname is resolved a second time and there is no window in which another writer could substitute a different file. Non-Linux host builds use `execv(<live path>)`. If the restart fails, the pinned descriptor is closed, `pockd.prev` is renamed back over the live path, and `execv` is retried once before exiting non-zero.
- **Runtime state carried across the restart.** `argv` is the original `argv` with one reconciliation: `--no-sudo` is appended when the current runtime policy is Lockdown and no `--no-sudo` is present, and every `--no-sudo` is removed when sudo is allowed. A `SET_SUDO off` issued at run time therefore survives `SELF_UPDATE` instead of silently reverting to the compiled-in default on the next boot of the new binary.
- **`self_update_supported`** is `false`, and `SELF_UPDATE` is refused with `ERR self-update not supported on this installation`, unless all of the following hold: `/proc/self/exe` resolves to an absolute, existing, non-deleted regular file whose `readlink` was not truncated; `lstat` of that path is a regular file and, on Linux, has the same `(st_dev, st_ino)` as `stat("/proc/self/exe")`; the binary's parent directory is writable and not on a `ST_RDONLY` filesystem; and `<state-dir>` exists, is a directory, is writable, is not `ST_RDONLY` or `ST_NOEXEC`, and is on the same filesystem as the binary's directory. A Mode B ROM install at `/system_ext/bin/pockd` therefore reports `false` by design and is updated by flashing the ROM.

### 2.14 `USB_LIST`, `USB_GRANT` and `USB_REVOKE`

Per-device USB OTG passthrough: programmers, UART bridges, CCID/NFC readers and `libusb` probes. The three verbs are deliberately **not** `USB_ATTACH`/`USB_DETACH`, because `ATTACH` already means "attach a PTY session" ([5](#5-interactive-pty-frames)).

| Request | Success | Failure | Auth |
|---|---|---|---|
| `USB_LIST` | `OK <inventory-json>` | `ERR <message>` | either handshake |
| `USB_GRANT <json>` | `OK <grant-json>` | `ERR <message>` | **mutual only** |
| `USB_REVOKE <json>` | `OK {"revision":<n>,"revoked":<count>,"holders":[...]}` | `ERR <message>` | **mutual only** |

```text
C: USB_LIST
S: OK {"supported":true,"policy":"full","revision":7,"hidden":2,"devices":[
     {"id":"1-1.2","vid":"1a86","pid":"7523","vendor":"","product":"USB Serial","serial":"",
      "class":"ff","bus":1,"dev":9,"speed":"12","driver":"ch341",
      "kinds":["usbfs","tty"],
      "tty":[{"name":"ttyUSB0","major":188,"minor":0,"driver":"ch341"}],
      "fingerprint":"9f3a1c2d4e5f6a7b8c9d0e1f2a3b4c5d","granted":false}],
   "grants":[{"id":"1-3","kind":"usbfs","node":"bus/usb/001/011","vid":"0483","pid":"374b",
              "since_sec":212,"label":"usb_device"}]}
```

| Field | Type | Meaning |
|---|---|---|
| `supported` | bool | `<sysfs-root>/bus/usb/devices` exists, is `sysfs` (`f_type == 0x62656572`), and `--no-usb` was not passed |
| `policy` | string | `off`, `serial`, or `full` (see below) |
| `revision` | number | Monotonic counter, bumped on every grant, revoke, unplug, or topology `add` |
| `hidden` | number | Devices suppressed by policy. No details are leaked, so the app can say "3 devices hidden" without naming them |
| `devices[].id` | string | sysfs name, `^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,5}$`, at most 32 bytes |
| `devices[].vid` / `pid` | string | Exactly 4 lower-case hex |
| `devices[].vendor` / `product` / `serial` / `speed` / `driver` | string | USB descriptor text reduced to printable ASCII `0x20..0x7E`, runs of spaces collapsed, trimmed, capped at 64 bytes |
| `devices[].class` | string | `bDeviceClass` as 2 lower-case hex |
| `devices[].kinds` | array | `usbfs`, and `tty` when the kernel bound a serial driver. An empty `tty` array means this kernel has no serial driver for the device |
| `devices[].fingerprint` | string | 32 lower-case hex, see below |
| `devices[].granted` | bool | `true` while a grant for this device is live |
| `grants[].node` | string | Path relative to the container `/dev` |
| `grants[].label` | string | SELinux type the node actually got: `usb_device`, `default`, or `host-pty` |

Enumeration is `openat` / `fdopendir` / `read` on `sysfs` with a `fstatfs` magic check. There are no shell-outs, no `lsusb`, and no `libudev`. Device symlinks are resolved and refused when they leave the sysfs root. Every attribute read is bounded (64 bytes for text, 16 for numbers), `busnum`/`devnum` are parsed by a bounded decimal reader that refuses leading zeros, whitespace and values above `255` / `999`, and `/dev` node paths are formatted from the parsed integers, never from sysfs text. Enumeration is capped at 128 devices and 8 serial children per device.

**Fingerprint.** Per device, `SHA-256("pockd-usb-v1:" + sysname + ":" + idVendor + ":" + idProduct + ":" + busnum + ":" + devnum + ":" + serial + ":" + bDeviceClass + ":" + ttyNames)`, first 16 bytes as lower-case hex. `USB_GRANT` must echo it. A replug, a `devnum` reuse, or a serial port appearing or disappearing changes it, so the grant fails with `ERR usb device changed since it was listed`. It is an integrity echo, not a secret.

```text
C: USB_GRANT {"id":"1-1.2","fingerprint":"9f3a1c2d4e5f6a7b8c9d0e1f2a3b4c5d","kind":"tty","node":"ttyUSB0"}
S: OK {"revision":8,"granted":{"id":"1-1.2","kind":"tty","node":"ttyUSB0","major":188,"minor":0,
       "path":"/dev/ttyUSB0","uid":6500,"gid":6500,"mode":"0660","label":"usb_device"}}
```

`USB_GRANT` is parsed by the strict JSON parser from `daemon/crates/pockd-protocol/src/json.rs` (duplicate keys, trailing data, raw control characters, more than 64 members and depth above 32 are all refused) with an explicit allow-list of field names:

| Field | Rule |
|---|---|
| `id` | required, the sysfs-name regex above |
| `fingerprint` | required, exactly 32 lower-case hex |
| `kind` | required, `usbfs` or `tty` |
| `node` | required iff `kind == "tty"`, `^tty(ACM\|USB)[0-9]{1,3}$`, and must be a child of `id` |
| anything else | `ERR unknown field <name> in usb request` |

For `kind == "usbfs"` the container path is always `/dev/bus/usb/<bbb>/<ddd>` derived from the *sysfs* `busnum`/`devnum`, never from client input.

`USB_REVOKE` takes `{"id":"1-1.2"}` or `{"all":true}`, never both and never neither. It is idempotent: revoking an unknown id replies `OK` with `"revoked":0`. The unlink is **authoritative**: the device node is removed from the container's `/dev` *before* the grant leaves the table, and `"revoked"` counts only grants whose node actually went away. If the unlink fails the grant is kept so the next sweep retries, and the reply is `ERR cannot remove the device node for <id>; the grant is kept and the next sweep retries` — a successful-looking revoke can therefore never leave an untracked node behind. `holders` lists container pids that still hold an open descriptor on the node, found by walking `/proc/<pid>/fd` for processes in the container's mount namespace, so the UI can tell the truth instead of claiming an access that is still live (see [SECURITY.md](../SECURITY.md) section 11).

**Grant sequence, every step fail-closed:** take the daemon mutation lock shared with `START`, `RESIZE_ROOTFS` and `SELF_UPDATE`; re-read the device from a pinned `sysfs` directory descriptor; recompute and compare the fingerprint; apply the deny-list, then the allow-list, then the Lockdown rule, then the grant cap; `fstatat(AT_SYMLINK_NOFOLLOW)` the host node — **`stat`, never `open`**, because opening a USB serial node raises DTR and resets Arduino- and ESP32-class boards — and assert `S_ISCHR`, `st_rdev == makedev(sysfs MAJOR, sysfs MINOR)` and a major in `{189, 166, 188}`; create the node in a helper child that `setns`es into the container mount namespace, walks `/dev` with `O_NOFOLLOW` while asserting `st_dev` stays on the `/dev` `tmpfs`, writes `u:object_r:usb_device:s0` to `/proc/thread-self/attr/fscreate`, `mknodat`s `S_IFCHR|0660` and `fchownat`s it to the container uid/gid; re-read the identity and unlink again on any mismatch; then record the grant, bump `revision`, and publish a `usb` event.

**Policy.** `usb_policy` is `off` (`--no-usb`, or no USB host bus), `serial` (the running container is in Lockdown), or `full`. In Lockdown serial port grants are allowed and raw `usbfs` grants are refused with `ERR raw usb access is refused in lockdown mode, grant the serial port instead`: a tty is a byte pipe plus `termios` and keeps serial consoles, `esptool` and `avrdude -c arduino` working, while raw `usbfs` allows arbitrary URB submission, `USBDEVFS_DISCONNECT_CLAIM` driver theft, device reset and DFU writes. The policy is keyed on `active_allow_sudo`, the policy the *running* container actually got, so a `SET_SUDO off` does not retroactively revoke; the next `START` begins with zero grants and `usb_policy:"serial"`.

**Never listed, never grantable:** root hubs and host controllers (`^usb[0-9]+$`), any hub (`bDeviceClass 0x09`), block storage (interface class `0x08`, or driver `usb-storage` / `uas`), HID keyboards and mice by boot protocol regardless of subclass (`0x03` with `bInterfaceProtocol` `0x01` or `0x02`) plus any `0x03` interface that exposes an `input/input*` child in sysfs, Bluetooth and RNDIS (`0xE0`, drivers `btusb` / `rndis_host`), USB network adapters (`0x02` with subclass `0x06`/`0x0C`/`0x0D`/`0x0E`, or drivers `cdc_ether`, `cdc_ncm`, `cdc_mbim`, `r8152`, `asix`, `ax88179_178a`, `smsc95xx`), audio and video (`0x01`, `0x0E`, `0x10`), and another phone's adb/fastboot interface (`0xFF/0x42`). Grantable classes are `0x02` outside the network subclasses, `0x0A`, `0x03` with protocol `0x00` and no bound input device, `0x0B`, `0xFE`, and `0xFF` except subclass `0x42`; `0x00` and `0xEF` devices are judged by their interfaces and are grantable only when **every** interface is itself grantable, so an ST-Link V2-1 that exposes a mass-storage interface is correctly refused.

**Hot unplug** has two independent detectors, both required. A `NETLINK_KOBJECT_UEVENT` reader bound to kernel group 1 (which needs no capability) revokes on `ACTION=remove` matching a granted devpath, tty name or `(major, minor)`; `ACTION=add` invalidates the cached list **and** forces an immediate re-validation sweep at the end of the current drain — one sweep per drain, however many interface and tty `add` events a single plug produced — so a `devnum` reused by a different device within the sweep window cannot keep speaking through a node created under the old grant. Because netlink *unicast* to a socket's port id needs no capability and the container shares the host network namespace, the reader is not trusted by group membership alone: the socket sets `SO_PASSCRED`, reads with `recvmsg`, and accepts a datagram only when `nl_pid == 0`, `nl_groups == 1`, neither the payload nor the control data was truncated, and the attached `SCM_CREDENTIALS` report `pid == 0 && uid == 0 && gid == 0` — i.e. the kernel. Everything else is counted and dropped, so container code cannot forge a `remove` to yank a node mid-flash. A 2-second sweep re-validates every grant exactly as the grant path does and is the authoritative check, because a netlink socket can drop broadcasts — an `ENOBUFS` additionally forces an immediate sweep, and when the netlink socket could not be established at all (`usb_uevents:false`) the sweep interval drops to 500 ms. A replug is **never** auto-granted: the fingerprint changed, so the user must grant again.

**Teardown.** The grant table lives in memory only and is never persisted. It is dropped on `STOP`, when the supervisor is reaped unexpectedly, when the sweep finds the container gone, and on daemon shutdown, so a `START`, a `SELF_UPDATE` restart, or a daemon restart always begins with zero grants. The container bridge ([4](#4-container-bridge-socket)) has no USB verb at all, so container code can never request or escalate a grant. At most 8 grants are live at once (`--usb-max-grants`), one node per device.

In `--host-pty` mode there is no container mount namespace, so the grant path records the grant and reports `"label":"host-pty"` without creating a node. This is how the device-free test suites exercise the verbs, the policy engine, the events and `STATUS` end to end.

Stable error strings, all passed through the same `ERR` sanitiser:

```text
usb passthrough is disabled
usb passthrough is not supported on this kernel
mutual authentication required for usb grants
container is not running
another operation is in progress
expected USB_GRANT <json>
expected USB_REVOKE <json>
invalid usb device id
unknown field <name> in usb request
unknown usb device
usb device changed since it was listed
usb device class is not eligible for passthrough
raw usb access is refused in lockdown mode, grant the serial port instead
usb node is not a character device
usb node does not belong to this device
usb node major <n> is not a usb device node
usb device is already granted
too many usb grants, revoke one first
cannot create the usb node inside the container
usb device disappeared while granting
```

### 2.15 `HANDOFF_WRITE`

```text
C: HANDOFF_WRITE 7f3a9c1e04b25d68 brief 1842
C: <1842 bytes>
S: OK {"path":"/home/pockd/.cache/pockd/handoff/7f3a9c1e04b25d68.json","bytes":1842}
```

Lands one offline-handoff payload inside the container so `pockd-handoff` can read it as a file. It is the **only** write path the Offline QR Handoff feature ([Track 2](HANDOFF.md)) has into the container, and it is deliberately write-only: there is no `HANDOFF_READ`, `HANDOFF_LIST`, or `HANDOFF_DELETE` verb. Garbage collection is the container's own `pockd-handoff gc`.

Framed exactly like [`SELF_UPDATE`](#213-self_update): a length-prefixed body follows the command line, and any `ERR` writes the line, calls `shutdown(fd, SHUT_WR)`, drains up to 256 KiB or 250 ms, and closes, so unread body bytes can never be re-interpreted as commands. Bytes that arrive after the declared body on the same connection **are** parsed as the next command, so a client may pipeline.

| Rule | Value |
|---|---|
| Auth | **mutual only** (`AUTH_CHALLENGE`/`AUTH_PROOF`); a legacy `AUTH <token>` session is refused with `ERR mutual authentication required for handoff write` |
| `id` | exactly `[0-9a-f]{16}`, lower case only |
| `kind` | `brief` → `<id>.json`, `1`..`65536` bytes · `bundle` → `<id>.pkdz`, `1`..`8388608` bytes. **The file extension is derived from `kind`, never from the client** |
| Target | `<container-home>/.cache/pockd/handoff/`, created `0700` and owned `6500:6500`; each file is written `0600` `6500:6500` |
| Write path | `openRootfsRoot()` → `openSubtreeNoFollow(<container home>, …)` → `openSubtreeNoFollow(".cache/pockd/handoff", createMissing = true)` → `writeFileAtomicInDir(fd, "<id>.<ext>", body, 0600, setOwnership = true, 6500, 6500, allowReplaceSymlink = false)`. Every component is opened `O_NOFOLLOW | O_DIRECTORY` and its `st_dev` is compared against the rootfs mount, so a symlink planted anywhere on the path, or a bind mount pointing off the image, fails with `ELOOP` or a device mismatch instead of writing outside the container |
| Preconditions | the container must be running, or `--context-home` must be set for host tests; otherwise `ERR container is not running` |
| Rate limit | daemon-wide token bucket, burst `4`, refill 1 per 2 s → `ERR handoff rate limit exceeded` |

The daemon never parses the body. A `brief` body is the app's own re-serialised JSON (only allow-listed fields survive the Kotlin schema), and a `bundle` body is an opaque raw-deflate stream that the container-side unpacker running as uid 6500 validates before it writes anything. The error strings are:

```text
mutual authentication required for handoff write
expected HANDOFF_WRITE <id> <brief|bundle> <bytes>
handoff id must be exactly 16 lower-case hex characters
handoff kind must be brief or bundle
handoff size must be between 1 and <cap> bytes
handoff rate limit exceeded
container is not running
handoff writes need a running container or --context-home
refusing to traverse .cache/pockd/handoff inside the home
cannot read the handoff body from the client
```

### 2.16 `WORKSPACE_SNAPSHOT` and `WORKSPACE_RESTORE`

Persists and restores open `tmux` tabs, their working directories, SGR-sanitized seamless scrollback history, and detected AI agent session handles across container `STOP`, `SELF_UPDATE`, and device reboots.

```text
C: WORKSPACE_SNAPSHOT save {"active_tab":"work","tab_order":["main","work"]}
S: OK {"schema":1,"saved_at":1796950000,"active_tab":"work","tabs":[{"session":"main","cwd":"/home/pockd","agent":"","agent_session_id":"","scrollback":["$ ls"]},{"session":"work","cwd":"/home/pockd/work/pockd","agent":"claude","agent_session_id":"550e8400-e29b-41d4-a716-446655440000","scrollback":["ready"]}]}
```

```text
C: WORKSPACE_RESTORE {"scrollback":true}
S: OK {"active_tab":"work","restored":[{"session":"main","cwd":"/home/pockd","agent":"","agent_session_id":"","scrollback":["$ ls"]},{"session":"work","cwd":"/home/pockd/work/pockd","agent":"claude","agent_session_id":"550e8400-e29b-41d4-a716-446655440000","scrollback":["ready"]}]}
```

- **Authentication.** Both `WORKSPACE_SNAPSHOT` and `WORKSPACE_RESTORE` require an `AUTH_CHALLENGE` / `AUTH_PROOF` mutually authenticated session; legacy `AUTH <token>` sessions are refused with `ERR mutual authentication required ...`.
- **Storage.** Saved atomically (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`) to `<state-dir>/session-snapshot.json` outside the container. Loaded automatically at daemon startup so `STATUS.workspace_tabs` is populated immediately after a reboot or `SELF_UPDATE`.
- **Automatic capture.** While the container is running, the daemon schedules a non-blocking single-flight capture every 45 seconds (skipping the disk write when tabs, directories, agents, and scrollback are unchanged) and guarantees a synchronous capture before `STOP`, `SELF_UPDATE`, and daemon shutdown.
- **Actions.** `WORKSPACE_SNAPSHOT` / `WORKSPACE_SNAPSHOT get` returns the saved snapshot (or an empty schema-1 snapshot when none exists). `WORKSPACE_SNAPSHOT save [json]` captures live panes immediately with optional `{"active_tab":"...","tab_order":["..."],"tab_colors":{"<session>":"blue|emerald|amber|rose|violet|cyan"}}`. `WORKSPACE_SNAPSHOT clear` unlinks `session-snapshot.json` and replies `OK {"cleared":true}`.
- **Safe restore.** `WORKSPACE_RESTORE` (with optional `{"scrollback":true|false}`, defaulting to `true`) takes the daemon mutation lock and recreates detached `tmux` sessions (`tmux -u -f /etc/tmux.conf new-session -d -s <session> -e POCKD_SESSION=<session> -c <cwd>`) in saved order, falling back to `container_home` if a saved `cwd` no longer exists. When `scrollback` is `true` and a tab has saved output, the daemon writes the sanitized seamless scrollback atomically (`0600`, `O_NOFOLLOW`) under `<container-home>/.cache/pockd/restore/<session>.txt` so the restored pane prints previous output in its original styling above a fresh login shell without a text divider and immediately removes the temporary preview file.
- **Allow-listed agent metadata only.** The snapshot schema cannot represent arbitrary commands: `agent` is restricted to `""`, `"claude"`, `"codex"`, `"agy"`, `"gemini"`, or `"opencode"`, `agent_session_id` must be a valid UUID for `claude` or `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` for other agents, `color` (omitted when default) is restricted to `"blue"`, `"emerald"`, `"amber"`, `"rose"`, `"violet"`, or `"cyan"`, `cwd` must be an absolute path without `..` or control/BiDi characters, and every scrollback line strips `ESC`/`CSI`/`OSC`/C0/C1/BiDi under a 36 KiB total scrollback budget so replies always fit inside one 64 KiB control line.

### 2.17 `CONTAINER_STATS`

Returns live CPU, memory, and top-3 process telemetry for processes running inside the container's mount namespace. Requires `AUTH_CHALLENGE` / `AUTH_PROOF` mutual authentication and takes no argument.

```text
C: CONTAINER_STATS
S: OK {"process_count":6,"cpu_cores":8,"cpu_tenths":185,"total_rss_bytes":251658240,"total_pss_bytes":199229440,"mem_total_bytes":8589934592,"mem_available_bytes":3221225472,"top":[{"pid":101,"comm":"claude","rss_bytes":150000000,"cpu_tenths":120}]}
```

- **Zero shell-outs.** Reads `/proc/<pid>/stat`, `/proc/<pid>/statm`, best-effort `/proc/<pid>/smaps_rollup` (`Pss:`, `-1` when unavailable or above 64 processes), and `/proc/meminfo` directly in Rust across the container's mount-namespace PID set (capped at 512 processes).
- **Caching and CPU delta.** `cpu_tenths` reports tenths of a percent (`185` = `18.5%`) derived from `utime + stime` deltas between samples (capped at `cpu_cores * 1000`). Replies are cached for 1000 ms and invalidated on `START`/`STOP`. Process names are reduced to printable ASCII (`<= 32` bytes).

### 2.18 `LIST_PORTS`

Returns listening TCP (`tcp` / `tcp6`) sockets owned by processes inside the container's mount namespace. Requires `AUTH_CHALLENGE` / `AUTH_PROOF` mutual authentication and takes no argument.

```text
C: LIST_PORTS
S: OK {"ports":[{"port":5173,"proto":"tcp","bind":"127.0.0.1","loopback":true,"pid":412,"comm":"node"}]}
```

- **Zero shell-outs.** Parses `/proc/<container_pid>/net/tcp` and `/proc/<container_pid>/net/tcp6` (`st == 0A`) and matches socket inodes found in `/proc/<pid>/fd` across container processes (excluding the daemon's own TCP port, capped at 32 entries, sorted by port).
- **Safe preview.** The Android app builds strictly validated `http://127.0.0.1:<port>` preview URLs opened via `BrowserLauncher` and highlights non-loopback bindings (`0.0.0.0` / `::`) with a `LAN` indicator.

### 2.19 `RENAME_SESSION`

Renames a live `tmux` session inside the container and updates the in-memory workspace snapshot and tab color map. Requires `AUTH_CHALLENGE` / `AUTH_PROOF` mutual authentication.

```text
C: RENAME_SESSION work api
S: OK {"old":"work","name":"api"}
```

- Both names must pass the PTY session name validator (`1..32` chars from `A-Za-z0-9._-`, never starting with `-` or `.`) and must differ.
- Refuses with `ERR session already exists` when the target session already exists in `tmux`.

### 2.20 `PHONE_CONTROL`, `BRIDGE_RPC_REPLY`, `PENDING_REQUESTS`, and `PHONE_STAGE_WRITE`

All four verbs require an `AUTH_CHALLENGE` / `AUTH_PROOF` mutually authenticated session; legacy `AUTH <token>` sessions are refused fail-closed.

- `PHONE_CONTROL status` returns the daemon Policy Enforcement Point (PEP) state (`enabled`, `categories`, active `leases`, `pending_count`, `kill_epoch`, `approval_ui_active`, `circuit_breaker_trips`, `recent_tier4_denials`, `audit_head_hash`).
- `PHONE_CONTROL enable {"enabled":<bool>,"categories":[...]}` toggles the master switch (default `false`) and allowed categories. Disabling triggers the Kill Switch immediately.
- `PHONE_CONTROL lease_grant <json>` creates a time-bounded, call-capped session lease with explicit categories, package allow-list (rejecting all Tier-4 hard-denied packages), TTL (`10..3600` s), call budget (`1..500`), `revoke_on_screen_lock` (default `true`), and optional `chat_scope: {"package":"...","conversation_id":"...","max_messages":1..20}` for scoped autonomous replies in a single chat thread. Only the mutually authenticated Android app can grant or revoke leases; the container bridge has no lease-creation verb.
- `PHONE_CONTROL lease_revoke {"id":"<id>"}` or `{"all":true}` revokes leases and cancels any pending RPCs bound to them.
- `PHONE_CONTROL kill` immediately revokes every lease, bumps `kill_epoch`, cancels every pending `phone_rpc`, disconnects active `phone_rpc` bridge sockets, and logs an audit entry without stopping the Linux container.
- `PHONE_CONTROL screen_lock` revokes all leases with `revoke_on_screen_lock: true` and cancels pending UI RPCs.
- `PHONE_CONTROL approval_state {"active":<bool>}` enforces the Anti-Self-Approval Lock (`E_APPROVAL_ACTIVE`) while any approval dialog or `ApprovalActivity` is visible.
- `PHONE_CONTROL audit_tail {"limit":50}` returns recent records from the SHA-256 hash-chained `0600` `<state-dir>/phone-audit.jsonl` log alongside `chain_valid`.
- `BRIDGE_RPC_REPLY <json>` delivers a structured reply (`id`, `status` in `approved|denied|unavailable|error`, optional `code`, `error`, `data` up to 48 KiB, optional `attestation`, max 60 KiB total) for a pending `phone_rpc` request. For any untrusted-read operation (`clipboard.read`, `notify.list`, `chat.list`, `chat.read`), the Rust PEP deterministically scrubs OTP/2FA codes, Luhn-valid card PANs, JWTs, API keys/tokens, and PEM private keys before forwarding to the container, marks `untrusted_source: true` with `redactions`, arms the session Taint Latch, and appends a hash-chained audit entry.
- `PENDING_REQUESTS` returns currently open `phone_rpc` requests so the Android app recovers pending approval prompts after a `SUBSCRIBE` reconnect.
- `PHONE_STAGE_WRITE <id> <png|webp|jpg|json> <bytes>` writes up to 8 MiB atomically at mode `0600` (`6500:6500`) into `<container-home>/.cache/pockd/phone/<id>.<ext>` via the same `O_NOFOLLOW` + `st_dev` walk as `HANDOFF_WRITE`.
- Safe UI automation operations (`ui.tree`, `ui.screenshot`, `app.open`, `ui.tap`, `ui.swipe`, `ui.type`, `ui.back`) require an active `ui` lease with an explicit package allow-list. Every `ui.tap`, `ui.swipe`, and `ui.type` call is TOCTOU-bound to `(expected_package, window_generation)` from a fresh `ui.tree` snapshot (max 30 s age; `E_TOCTOU_NO_SNAPSHOT`, `E_TOCTOU_STALE`, `E_TOCTOU_WINDOW_CHANGED`, `E_PROTECTED_WINDOW`). Whenever `approval_ui_active` is true or any `requires_approval` RPC is pending, UI operations are hard-blocked (`E_APPROVAL_ACTIVE`). Sensitive or payment UI actions escalate to `requires_biometric: true`, and `BRIDGE_RPC_REPLY` verifies the Keystore attestation (`validity_sec == 0`, matching `approval_nonce`).
- Location & AppFunctions operations (`location.get`, `appfunction.list`, `appfunction.execute`): `location.get` requires an active `location` lease whose `location_precision` (`coarse` default or `fine`) cannot be upgraded by the caller (`E_LOCATION_PRECISION_DENIED`); Android additionally rounds coarse fixes to ~1.1 km (`0.01°`). `appfunction.execute` requires an `appfunctions` lease with allow-listed package plus `requires_approval` and `requires_biometric`. Optional `pockd-phone mcp` provides a thin stdio JSON-RPC 2.0 adapter (7 coarse tools, `<1,500` schema tokens, 5 s `notifications/progress`, `PENDING_APPROVAL` claim tickets, and path-only screenshots by default).

## 3. Event stream

`SUBSCRIBE` replies `OK` and switches the connection to newline-delimited JSON, one object per line, until either side closes. Queue depth per subscriber is `512` events; on overflow the oldest event is dropped. A `ping` event is emitted every 15 idle seconds.

| Event | Keys |
|---|---|
| `open_url` | `event`, `url`, `ts` |
| `notify` | `event`, `title`, `body`, `ts`, plus `url` and `tag` only when present |
| `ask` | `event`, `id`, `title`, `body`, `choices`, `allow_text`, `timeout_sec`, `ts`, plus `tag` and `session` when present |
| `ask_closed` | `event`, `id`, `reason` (`answered`, `timeout`, or `cancelled`), `ts` |
| `keep_awake` | `event`, `keep_awake`, `ts` |
| `state` | `event`, `state`, `ts` |
| `ping` | `event`, `ts` |
| `usb` | `event`, `action` (`granted`, `revoked`, `unplugged`, or `added`), `id`, `kind`, `revision`, `ts` |
| `show_qr` | `event`, `mode` (`brief` or `bundle`), `payload`, `title`, `expires_sec`, `ts` |
| `phone_rpc` | `event`, `id`, `op`, `tier`, `category`, `params`, `caller` (`SO_PEERCRED`), `lease_id`, `package`, `allowed_packages`, `requires_approval`, `requires_biometric`, `auto_reply`, `approval_nonce`, `taint`, `timeout_sec`, `ts` |
| `phone_rpc_closed` | `event`, `id`, `status`, `ts` |
| `phone_kill` | `event`, `revoked_leases`, `cancelled_rpcs`, `ts` |
| `phone_circuit_breaker` | `event`, `package`, `caller`, `ts` |

```json
{"event":"open_url","url":"http://127.0.0.1:52341/","ts":1796947200}
{"event":"notify","title":"Preview ready","body":"Local server listening.","url":"http://127.0.0.1:52341/","tag":"agent:web","ts":1796947200}
{"event":"ask","id":"ask-9f3a1c2d4e5f6a7b-1","title":"Pick theme","body":"Choose one or reply","choices":["OLED Dark","Warm Amber"],"allow_text":true,"timeout_sec":300,"tag":"agent:theme","session":"work","ts":1796947200}
{"event":"ask_closed","id":"ask-9f3a1c2d4e5f6a7b-1","reason":"answered","ts":1796947204}
{"event":"keep_awake","keep_awake":true,"ts":1796947201}
{"event":"state","state":"running","ts":1796947202}
{"event":"ping","ts":1796947217}
{"event":"usb","action":"unplugged","id":"1-1.2","kind":"tty","revision":9,"ts":1796947290}
{"event":"show_qr","mode":"brief","payload":"PKD1:Z6AW50…","title":"pockd to mac","expires_sec":60,"ts":1796947300}
```

`ts` is Unix seconds. `body` is always present on `notify` (`""` when empty). Control characters are JSON-escaped (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\u00XX` for other C0 bytes and `DEL`).

## 4. Container bridge socket

`/run/pockd/bridge.sock` inside the container, bind mounted from `<state-dir>/run`. One newline-delimited JSON request, one single-line JSON response, repeatable on the same connection. Access is controlled by Unix mode `0660` (`root:6500`) and the container's mount namespace.

Bridge connections are accounted separately from control connections:

| Limit | Value | Effect |
|---|---|---|
| Bridge connections | `16` | Independent of the `32`-connection control cap, so container processes can never lock the Android app out of the control plane |
| Idle read timeout | `30 s` | A bridge connection that sends nothing is closed. A blocked `ask` is not idle and may wait up to its own `timeout_sec` |
| `open_url` | burst `3`, refill 1 per 2 s | `{"ok":false,"error":"rate limit exceeded"}` when exceeded |
| `notify` | burst `5`, refill 2 per s | same |
| `ask` | burst `3`, refill 1 per 2 s | same |
| `keep_awake` `on` / `off` | burst `3`, refill 1 per s | same; a read-only `keep_awake` `status` query is not charged |
| `show_qr` | burst `2`, refill 1 per 5 s | same; the budget is independent of `notify` and `keep_awake` |
| `focus_app` | once per 3 s | `{"ok":true,"delivered":0,"throttled":true}` |

The token buckets are daemon-wide per command, so opening more bridge connections does not buy more budget. `BRIDGE_EMIT` from an authenticated control client is **not** rate limited; the limits exist to bound an untrusted container, not the paired app. A 17th bridge connection is refused with `{"ok":false,"error":"too many clients"}`.

### 4.1 Requests

```json
{"cmd":"open_url","url":"http://127.0.0.1:52341/"}
{"cmd":"notify","title":"Build finished","body":"3 warnings","url":"https://nonbiri.dev/x","tag":"agent:build"}
{"cmd":"ask","title":"Pick theme","body":"Choose one or type a reply","choices":["OLED Dark","Warm Amber"],"allow_text":true,"timeout_sec":300,"tag":"agent:theme","session":"work"}
{"cmd":"keep_awake","action":"on"}
{"cmd":"focus_app"}
{"cmd":"show_qr","mode":"brief","payload":"PKD1:Z6AW50…","title":"pockd to mac","expires_sec":60}
```

Unknown fields are rejected. `body`, `url`, and `tag` may be `null` (treated as absent). The parser enforces strict JSON: duplicate keys, trailing data, raw control characters, unpaired surrogates, leading zeros in numbers, more than `64` members in a single object, and nesting deeper than 32 levels are rejected. Maximum document size is `65536` bytes. `focus_app` is rate-limited to once every 3 seconds.

### 4.2 Validation

Every text field must be well-formed UTF-8 (no overlong forms, no encoded surrogates, no truncated sequences) and must not contain a C1 control (`U+0080`..`U+009F`), a BiDi override (`U+202A`..`U+202E`), or a BiDi isolate (`U+2066`..`U+2069`). This keeps a container payload from rendering a spoofed notification or prompt in the Android UI by reordering the displayed text.

| Field | Rule |
|---|---|
| `url` | `http://` or `https://` only (case insensitive), 1..2048 bytes, printable ASCII only (`0x21..0x7E`), none of `" < > \ ^ ` { \| }`, no userinfo, host of 1..253 bytes from `A-Za-z0-9.-_%~` with no empty label and no leading `.`/`-`, optional single port of 1..65535; an IPv6 literal must be bracketed and hex-only |
| `title` | 1..120 bytes, no control characters, single line |
| `body` | 0..500 bytes, no control characters except `\n` |
| `tag` | 1..64 bytes from `A-Z a-z 0-9 . _ - :` |
| `choices` | array of 0..3 strings, each 1..40 bytes, single line, no control characters |
| `allow_text` | boolean (default `true`; must be `true` when `choices` is empty) |
| `timeout_sec` | integer 1..3600 (default `300`) |
| `session` | optional, the same charset and 32-byte cap as a PTY session name, never starting with `-` or `.`; an empty string is treated as unset. `ask-android` fills it from `POCKD_SESSION`, which the daemon exports into every PTY, so the app can raise the waiting indicator on exactly the tab that blocked |
| `reply` | 1..500 bytes, no control characters except `\n` |
| `action` | `on`, `off`, or `status` |
| `mode` | `brief` or `bundle` |
| `payload` | 16..2800 bytes. `PKD1:` → the rest must stay inside the RFC 9285 base45 alphabet (`0-9 A-Z space $%*+-./:`); `PKD1B:` → the rest must stay inside the base64url alphabet; `pockd-handoff://v1/` → at most 512 bytes of printable ASCII (`0x21..0x7E`) with the same unsafe-byte deny-list as `url`. Anything else, including the laptop-only `PKDK1:` pairing form, is refused — the container can never make the phone display a pairing key |
| `expires_sec` | integer 1..300 (default `60`) |

### 4.3 Responses

```json
{"ok":true,"delivered":1}
{"ok":true,"id":"ask-9f3a1c2d4e5f6a7b-1","reply":"OLED Dark"}
{"ok":true,"keep_awake":true}
{"ok":false,"error":"url scheme must be http or https"}
{"ok":false,"error":"timed out waiting for reply"}
```

### 4.4 Bridge CLI exit codes

`open-url`, `notify-android`, `ask-android`, `keep-awake`, and `pockd-handoff` share one exit code contract:

| Code | Meaning |
|---|---|
| `0` | Accepted by the daemon (or user replied to `ask-android`) |
| `2` | Invalid arguments, rejected locally before any I/O |
| `3` | Bridge socket missing, refused, timed out, or malformed response |
| `4` | Daemon rejected or cancelled the request (`{"ok":false}`) |
| `5` | `ask-android` timed out waiting for a user reply, or a handoff transfer deadline passed |
| `6` | `pockd-handoff` only: the secret scanner refused to export the payload |
| `7` | `pockd-handoff` only: a hash, AEAD tag, MAC, or base commit failed verification |
| `8` | `pockd-phone --async` only: request accepted and awaiting human approval (`pending_approval` claim ticket) |

## 5. Interactive PTY frames

`ATTACH <session> <cols> <rows>` replies `OK` and switches the connection to binary frames.

- `session` is 1..32 characters from `A-Za-z0-9._-` and cannot start with `-` or `.`.
- `cols` and `rows` are `1..1000`.
- Trailing bytes already read after the `ATTACH` line are processed immediately as frame bytes.

### 5.1 Framing

```text
+--------+--------------------------+-----------------+
| type   | length                   | payload         |
| 1 byte | 4 bytes, big endian      | length bytes    |
+--------+--------------------------+-----------------+
```

| Type | Name | Direction | Payload |
|---|---|---|---|
| `0x01` | `DATA` | both | Raw PTY bytes |
| `0x02` | `RESIZE` | client -> daemon | `[u16 cols][u16 rows]`, big endian, applied with `TIOCSWINSZ` |
| `0x03` | `HEARTBEAT` | both | Empty |
| `0x04` | `EXIT` | daemon -> client | `[i32 code]`, big endian |
| `0x05` | `ERROR` | daemon -> client | UTF-8 message |

Maximum payload is 1 MiB (`1048576` bytes). The daemon reads the PTY in chunks of at most 32 KiB per `DATA` frame. Heartbeats are answered immediately and emitted every 20 idle seconds, measured on `CLOCK_MONOTONIC` so a wall-clock jump cannot stall or storm them.

Inbound `DATA` payloads are appended to a bounded non-blocking write queue (2 MiB) that is drained through `POLLOUT` on the PTY master inside the same `poll()` loop. While the queue is full the daemon stops polling the client for readable data, which applies backpressure instead of blocking: a session whose program has stopped reading its terminal can no longer wedge the attach loop, which is the classic PTY echo deadlock (daemon blocked writing to a full PTY buffer while the PTY output buffer fills because nobody is draining it).

### 5.2 Session process

In container mode, the daemon resolves namespace paths and opens `/dev/ptmx` inside the container's `mnt` namespace, enters `ipc`, `uts`, `pid`, and `mnt` with `setns`, forks into the PID namespace without post-fork heap allocation, sets `prctl(PR_SET_NAME, "pockd-pty")` and `oom_score_adj = 300`, closes every inherited descriptor except the PTY slave, restricts bounding capabilities (see [SECURITY.md](../SECURITY.md)), drops to `uid/gid 6500` (`setgroups` with `inet`/`media_rw` supplementary groups), and executes:

```text
/usr/bin/tmux -u -f /etc/tmux.conf new-session -A -s <session>
```

If `tmux` is absent, the daemon falls back to `/bin/bash -l`. Default environment variables inside the session:

```text
TERM=xterm-256color
COLORTERM=truecolor
POCKD_BRIDGE_SOCK=/run/pockd/bridge.sock
BROWSER=/usr/local/bin/xdg-open
POCKD_SESSION=<session>
POCKD_DISTRO=<distro>
HOME=/home/pockd
USER=pockd
LOGNAME=pockd
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LANG=C.UTF-8
LC_ALL=C.UTF-8
```

On detach, the daemon sends `SIGHUP` to the attach process, waits up to 1 second, escalates to `SIGKILL`, drains remaining output as `DATA`, and emits `EXIT`. Because work lives in the `tmux` server rather than the attach client, detaching leaves agents running.

## 6. Daemon CLI options

| Option | Default | Description |
|---|---|---|
| `--tcp <port>` | `47351` | Bind `127.0.0.1:<port>` (`0` selects an ephemeral port) |
| `--no-tcp` | off | Disable loopback TCP listener (Mode B Unix socket only) |
| `--unix <path>` | unset | Bind a control Unix socket (adopts `ANDROID_SOCKET_pockd` if passed by `init`) |
| `--allowed-uid <uid>` | any | Restrict `--unix` peer credentials to `<uid>` or root (`0`) |
| `--token-file <path>` | required | Path to `0600` file containing 64 hex bearer token |
| `--port-file <path>` | unset | Write bound TCP port number to file |
| `--bridge-socket <path>` | `<state-dir>/run/bridge.sock` | Host path of container bridge socket. Outside `--host-pty`, its parent directory is refused if it is, or contains, the token file or the rootfs |
| `--state-dir <path>` | `/data/local/tmp/pockd-state` | Daemon state directory. Outside `--host-pty`, `<state-dir>/pockd.lock` is held with `flock(LOCK_EX \| LOCK_NB)` for the daemon's lifetime |
| `--mount-point <path>` | `<state-dir>/root` | Rootfs mount directory |
| `--rootfs-image <path>` | unset | Ext4 rootfs image file attached via loop device |
| `--rootfs-dir <path>` | unset | Extracted rootfs directory bind-mounted instead of image |
| `--distro <name>` | `debian` | Reported distro label |
| `--shared-host <path>` | `/data/media/0/Linux` | Android host path for shared directory |
| `--shared-guest <path>` | `/home/pockd/shared` | Container mount point for shared directory (`MS_NOEXEC`) |
| `--no-shared` | off | Disable mounting shared directory |
| `--user <name>` | `pockd` | Container username |
| `--home <path>` | `/home/<user>` | Container home directory |
| `--runtime-guest <path>` | `/run/pockd` | Container mount point for bridge runtime directory |
| `--hostname <name>` | `pockd` | Container UTS hostname |
| `--uid <uid>` | `6500` | Container user ID |
| `--gid <gid>` | `6500` | Container group ID |
| `--no-sudo` | off | Start in Lockdown mode (`MS_NOSUID`, 0 caps, `PR_SET_NO_NEW_PRIVS`). A `SELF_UPDATE` restart adds or removes this flag to match the live `SET_SUDO` policy |
| `--allow-chroot-fallback` | off | Permit `chroot` fallback if `pivot_root` fails |
| `--allow-degraded-ns` | off | Permit startup if full PID/IPC/UTS unshare fails |
| `--tmux <path>` | `/usr/bin/tmux` | `tmux` binary path inside rootfs |
| `--login-shell <path>` | `/bin/bash` | Fallback login shell inside rootfs |
| `--resolv-path <path>` | `<mount-point>/etc/resolv.conf` | Override target path for `SYNC_DNS` |
| `--context-home <path>` | `<mount-point><home>` | Override home directory for `SYNC_CONTEXT` (host tests) |
| `--dns <address>` | unset | Override Android `net.dns*` lookup (repeatable) |
| `--auto-start` | off | Start the container automatically during daemon startup |
| `--no-usb` | off | Hard disable: `usb_policy` reports `off` and all three USB verbs refuse with `ERR usb passthrough is disabled` |
| `--usb-max-grants <n>` | `8` | Concurrent per-device USB grants, `1`..`8` |
| `--usb-hard-revoke` | off | On `USB_REVOKE` of a serial port, also open the host tty `O_RDONLY \| O_NOCTTY \| O_NONBLOCK` and issue `TIOCVHANGUP`, so descriptors another process already holds return `EIO`. Off by default because `open()` on a USB serial node raises DTR and resets Arduino- and ESP32-class boards |
| `--log-file <path>` | unset | Append diagnostics to this file with bounded rotation. Opened `O_WRONLY \| O_CREAT \| O_APPEND \| O_CLOEXEC \| O_NOFOLLOW \| O_NONBLOCK` and refused unless `fstat` reports a regular file, so a symlinked or FIFO path never becomes a log. Refused outright when it is inside the bridge runtime directory, equal to the token file, or inside the rootfs. `stdout` and `stderr` are `dup2`-ed onto it and survive the `SELF_UPDATE` re-exec, which reopens the same path |
| `--log-max-bytes <n>` | `1048576` | Rotate once the log reaches this size. `0` disables rotation; any other value is clamped to `65536..16777216`. The size check runs at most once per 60 seconds from the poll loop plus once on shutdown |
| `--log-keep <n>` | `1` | Rotated generations to keep as `<path>.1`..`<path>.<n>`, maximum `3`. Total bytes on disk are bounded by `(n + 1) × log_max_bytes`; any live log or generation already past that bound is unlinked at open and at every rotation rather than promoted, so a legacy unbounded log cannot be retained |
| `--host-pty` | off | Serve a host PTY without container mounts or namespaces |
| `--host-shell <path>` | `/bin/sh` | Shell used with `--host-pty` |
| `--allow-loose-token-mode` | off | Warn instead of failing when token file is not mode `0600` |
| `--update-pubkey-file <path>` | unset | Replace the pinned `SELF_UPDATE` key with 64 hex characters read from this file. Compiled only into `pockd-host` and workspace tests (`--features test-hooks`); the release `arm64` binary rejects the option as unknown, which `daemon/build-daemon.sh` verifies |
| `--usb-sysfs-root <path>` | `/sys` | Enumerate USB devices under a fake `sysfs` root and skip the `f_type` magic check. Compiled only into `pockd-host` and workspace tests (`--features test-hooks`); `daemon/build-daemon.sh` verifies the string is absent from the release `arm64` binary |
| `--usb-dev-root <path>` | `/dev` | Resolve USB device nodes under a fake `/dev` root, same build guard and the same release assertion |
| `-V`, `--version` | n/a | Print `pockd <version>` and exit |
| `-h`, `--help` | n/a | Print usage summary and exit |

## 7. Process model and resource limits

| Process | `PR_SET_NAME` | `oom_score_adj` |
|---|---|---|
| Daemon parent | `pockd` | `-800` (only when `euid == 0`) |
| Container supervisor | `pockd-sup` | inherited |
| Container init | `pockd-init` | `0` |
| PTY session | `pockd-pty` | `300` |
| container program helper (`tmux`/`pockd-kit`) | `pockd-run` | `300` |
| `e2fsck` helper | `pockd-fsck` | inherited |
| USB node helper | `pockd-usb` | inherited |

Distinct process names mean `pkill -x pockd` can never hit container init, the supervisor, or a user session. Every forked child clears the inherited signal stop descriptor and resets `SIGTERM`, `SIGINT`, `SIGPWR`, `SIGHUP`, `SIGPIPE`, and `SIGCHLD` to `SIG_DFL` before `execve`, so container shell pipelines do not inherit the daemon's `SIGPIPE = SIG_IGN` (which would otherwise turn a normal `cmd | head` into a hung writer) and a child can never write into the daemon's stop pipe. Every child also closes all inherited descriptors above `stderr` using an allocation-free, async-signal-safe path: `SYS_close_range`, then a stack-buffered `SYS_getdents64` walk of `/proc/self/fd`, then a bounded `close()` loop.

`SIGTERM`, `SIGINT`, and `SIGPWR` are caught; the handler only saves `errno`, writes one byte to the stop pipe, and restores `errno`. `SIGHUP` and `SIGPIPE` are ignored in the daemon parent. The stop descriptor is cleared before the pipe is closed, so a signal arriving during shutdown cannot write to a reused descriptor — the bug that made `STOP` with an active `ATTACH` able to kill the daemon itself.

## 8. Implementation reference

The daemon is a Rust Cargo workspace under `daemon/` split into four crates:

- `daemon/crates/pockd-protocol`:
  - `src/protocol.rs`: binary PTY frame codec, control command parser, bounded line reader
  - `src/json.rs`: strict RFC 8259 JSON parser (max depth 32, max 64 members, duplicate key rejection) and string escaper
  - `src/bridge.rs`: bridge request validation and serialisation (`open_url`, `notify`, `ask`, `keep_awake`, `show_qr`)
  - `src/handoff.rs`: `HANDOFF_WRITE` argument parsing, handoff id/kind checks, and `show_qr` payload charset rules
  - `src/mount_plan.rs`: mount and unmount plan for host and container scopes
  - `src/dns.rs`: `resolv.conf` formatting, IPv4/IPv6 validation, fallbacks
  - `src/log_sink.rs`: bounded rotating `--log-file` sink with `O_NOFOLLOW` regular-file checks
  - `src/usb_policy.rs`: pure USB policy engine, sysfs/tty validation, deny-list/allow-list, Lockdown rules, descriptor sanitising, uevent parsing, and `USB_LIST`/`USB_GRANT`/`USB_REVOKE` serialisers
  - `src/workspace.rs`: workspace snapshot schema v1, agent allow-list and session-ID validation, `cwd` safety checks, scrollback sanitization and 36 KiB wire budget, `WORKSPACE_SNAPSHOT`/`WORKSPACE_RESTORE` parsers
- `daemon/crates/pockd-crypto`:
  - `src/token_auth.rs`: SHA-256 and HMAC-SHA256 (`sha2`, `hmac`, `subtle`, `getrandom`), `AUTH_CHALLENGE` proof construction, 64-hex validation, constant-time compare, `0600` / uid-0 token file reader
  - `src/ed25519.rs`: strict RFC 8032 Ed25519 verification via `ed25519-dalek` (`verify_strict`, canonical point decoding, small-order rejection, `S < L` scalar check)
  - `src/self_update.rs`: pinned release key, canonical six-line manifest parser, semantic version comparison, `/proc/self/exe` resolution, staging, `--version` smoke probe, atomic install and rollback
- `daemon/crates/pockd-runtime`:
  - `build.rs` + `src/helpers.rs`: compile-time embedding of `pockd-kit`, `pockd-handoff.pyz`, and the 6 container bridge helpers with SHA-256 digests and exact file modes
  - `src/fs_ops.rs`: `O_NOFOLLOW` rootfs walks, `st_dev` checks, atomic writes, `flock`, `fsync`
  - `src/usb.rs`: `sysfs` enumeration without shell-outs or `libudev`, host node `fstatat` identity checks, in-memory grant table, and `NETLINK_KOBJECT_UEVENT` monitor (`SCM_CREDENTIALS` verified)
  - `src/workspace_ops.rs`: `0600` atomic `session-snapshot.json` persistence, `tmux list-panes` parsing, Linux `/proc` container pane agent detection, and `O_NOFOLLOW` Claude Code `.jsonl` session discovery
  - `src/linux_ns.rs`: Linux loop device (`LOOP_CONFIGURE` / fallback), `e2fsck`, namespaces, `pivot_root`, private `/dev`, `/proc` masking, capability teardown, `setns` PTY + `SCM_RIGHTS`, USB node `mknodat`/`unlink`/`TIOCVHANGUP`/holders
  - `src/runtime.rs`: `ContainerRuntime` lifecycle, `--host-pty` mode, helper sync, 6-target `SYNC_CONTEXT`, `HANDOFF_WRITE`, `RESIZE_ROOTFS`, `PROBE_KITS`
- `daemon/crates/pockd-daemon`:
  - `src/cli.rs` + `src/main.rs`: CLI options (test hooks gated behind `#[cfg(feature = "test-hooks")]`), signals, entry point
  - `src/event_bus.rs` + `src/io_util.rs`: bounded subscriber queues, `poll()` helpers, descriptor cleanup
  - `src/server.rs`: TCP/Unix server, mutual HMAC auth, `ATTACH` PTY multiplexer with 2 MiB backpressure, `SELF_UPDATE` in-place restart
  - `src/bridge.rs`: container Unix bridge socket, rate-limit token buckets, `ask` correlation, `am start` focus throttling
  - `src/usb_server.rs`: `USB_LIST`/`USB_GRANT`/`USB_REVOKE` handlers, uevent reader, periodic sweep
