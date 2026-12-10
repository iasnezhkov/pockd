# pockd Wire Protocol Specification

Normative specification for the `pockd` control protocol, event stream, container bridge, interactive PTY framing, and daemon CLI options. Every reply shape and validation rule below is asserted by `daemon/tests/daemon_test.cpp`, `rootfs/tests/test_rootfs_and_bridge.py`, `app/src/test/`, and `web-installer/tests/protocol.test.mjs`.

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
- SHA-256 and HMAC-SHA256 are implemented in `daemon/TokenAuth.h` with no external dependency and are covered by the RFC 6234 and RFC 4231 test vectors.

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
| `KEEP_AWAKE on\|off\|status` | `OK {"keep_awake":<bool>}` | `ERR expected on, off or status` |
| `SET_SUDO on\|off\|status` | `OK {"allow_sudo":<bool>,"active_allow_sudo":<bool>,"restart_required":<bool>}` | `ERR expected on, off or status` |
| `LIST_SESSIONS` | `OK {"sessions":[...]}` | n/a |
| `KILL_SESSION <session>` | `OK` | `ERR <message>` |
| `RESIZE_ROOTFS <target_mb>` | `OK {"rootfs_total_bytes":...,"rootfs_used_bytes":-1,"rootfs_free_bytes":-1,"rootfs_image_bytes":...,"data_free_bytes":...}` | `ERR <message>` |
| `SELF_UPDATE <binary_size> <sig_size>` | `OK {"version":"<ver>","restarting":true}` | `ERR <message>`, connection closed |
| `SUBSCRIBE` | `OK`, then an event stream | n/a |
| `BRIDGE_EMIT <json>` | `OK` | `ERR <message>` |
| `BRIDGE_REPLY <json>` | `OK` | `ERR <message>` |
| `ATTACH <session> <cols> <rows>` | `OK`, then a frame stream | `ERR <message>` |
| anything else | n/a | `ERR unknown command` |

`ERR` messages are sanitised: control characters become spaces and the text is capped at 480 characters, so every error is a single safe line.

### 2.3 `STATUS`

```text
C: STATUS
S: OK {"state":"running","version":"0.1.0","distro":"debian","rootfs":"/data/misc/pockd/rootfs.img","keep_awake":false,"allow_sudo":true,"active_allow_sudo":true,"pivot_root":true,"pid_ns":true,"ipc_ns":true,"uts_ns":true,"hidepid":true,"direct_io":true,"fsck_status":"clean","fsck_message":"","rootfs_total_bytes":8589934592,"rootfs_used_bytes":3221225472,"rootfs_free_bytes":4931086336,"rootfs_image_bytes":8589934592,"data_free_bytes":41943040000,"self_update_supported":true,"uid":6500,"sessions":["work"],"pid":9183,"uptime_sec":412}
```

| Field | Type | Meaning |
|---|---|---|
| `state` | string | `stopped`, `starting`, `running`, `stopping`, or `host-pty` |
| `version` | string | Daemon semantic version (`kDaemonVersion`, e.g. `"0.1.0"`) |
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
| `self_update_supported` | bool | `true` only when `SELF_UPDATE` can replace this binary atomically (see [2.12](#212-self_update)) |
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

1. Validate the mount plan (`daemon/MountPlan.h`), rejecting any relative path, `..`, control character, or `/` as the mount point.
2. Rootfs image preflight (`--rootfs-image` only), every step fail-closed:
   - **Free space.** `statvfs` on the image's parent directory warns on stderr below `256 MiB` and refuses to start below `32 MiB`.
   - **Exclusive image lock.** `flock(LOCK_EX | LOCK_NB)` on `rootfs.img`, held for the entire mounted lifetime and released only after `unmountHostScope()` confirms a clean unmount and loop detach. A second daemon pointed at the same image is refused instead of double-mounting it.
   - **Stale state recovery.** `/proc/self/mountinfo` is scanned for the mount point and `/dev/block/loop*` plus `/dev/loop*` are probed with `LOOP_GET_STATUS64`, matching the exact `(lo_device, lo_inode)` pair against `fstat` of the image. A mount or loop device left behind by a crash is cleaned up with `syncfs`, `umount2(target, 0)`, and `LOOP_CLR_FD`. If the mount point is **still** mounted, or **any** loop device still backs that `(st_dev, st_ino)` pair afterwards, `START` refuses — `pockd` never double-mounts an `ext4` image.
   - **`e2fsck -p`.** The first of `/system/bin/e2fsck`, `/vendor/bin/e2fsck`, `/sbin/e2fsck`, `/usr/sbin/e2fsck` runs in a helper child (`prctl(PR_SET_NAME, "pockd-fsck")`, signals reset, all descriptors above `stderr` closed, up to 4 KiB of combined output captured through a pipe) under a `60`-second timeout.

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

`SYNC_CONTEXT {"content":"..."}` updates the app-managed agent context block (bounded at `20000` UTF-8 bytes, delimited by `<!-- pockd-context:start -->` and `<!-- pockd-context:end -->`) across global CLI agent instruction files under the container user's home directory (`.config/pockd/agent-context.md`, `.claude/CLAUDE.md`, `.gemini/GEMINI.md`, `.gemini/config/GEMINI.md`, and `AGENTS.md`). Existing manual lines outside the markers are preserved. Every directory component and target is opened with `O_NOFOLLOW` and pre-validated before any file is modified; updates use `openat(..., O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)`, `fchmod`, `fchown`, and `renameat`.

When the container is mounted and no `--context-home` override is in effect, the home directory is reached from an `O_NOFOLLOW` handle on the mount point and every component of the container home path plus every context subdirectory is verified to stay on the rootfs `st_dev`. `ensureDirectory()` is never called on a raw concatenated path inside the mount point, so an intermediate symlink planted inside the rootfs cannot redirect a write onto Android storage.

`content` must be well-formed UTF-8. It is rejected if it contains a C0 control other than tab, carriage return, or newline, `DEL`, a C1 control (`U+0080`..`U+009F`), a BiDi override or isolate (`U+202A`..`U+202E`, `U+2066`..`U+2069`), or either `<!-- pockd-context:start -->` or `<!-- pockd-context:end -->` — a payload cannot forge the managed-block markers to smuggle text outside the region the app controls.

### 2.7 `KEEP_AWAKE`

`on` and `off` update the wake-lock flag; `status` leaves it unchanged. All three reply with the current value and publish a `keep_awake` event. The daemon tracks the requested state while the Android app holds the actual `PARTIAL_WAKE_LOCK`.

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

The configured policy survives a `SELF_UPDATE` restart: the daemon reconciles `--no-sudo` into the `argv` it re-executes with (see [2.12](#212-self_update)), so `SET_SUDO off` is not silently undone by the new binary's defaults. It does not survive a process that is stopped and started by `init`, which re-reads the service's own `argv`.

### 2.9 `LIST_SESSIONS`

```text
C: LIST_SESSIONS
S: OK {"sessions":[{"name":"work","clients":1,"cols":100,"rows":40}]}
```

Reports live sessions discovered from `tmux list-sessions` (cached for 2 seconds) merged with active attached clients. An empty list is `OK {"sessions":[]}`.

### 2.10 `BRIDGE_EMIT` and `BRIDGE_REPLY`

`BRIDGE_EMIT <json>` injects a non-blocking bridge request (`open_url`, `notify`, `keep_awake`) through the same `BridgeValidator` path as the container socket. `ask` is rejected on `BRIDGE_EMIT` because it blocks for a reply on the Unix bridge socket.

`BRIDGE_REPLY {"id":"ask-<nonce>-1","reply":"OLED Dark"}` answers a pending `ask` from the Android app (either a 1-tap notification choice button or an inline `RemoteInput` reply). Prompt IDs embed a 64-bit random per-boot nonce so stale notifications from prior daemon runs can never collide with new prompts. The daemon wakes the waiting bridge client with `{"ok":true,"id":"ask-<nonce>-1","reply":"OLED Dark"}`, emits `ask_closed` with `"reason":"answered"`, and replies `OK` (or `ERR unknown or expired ask id`).

### 2.11 `RESIZE_ROOTFS`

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

### 2.12 `SELF_UPDATE`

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

  The signed payload is the first five lines including the trailing newline. `sig` is a raw 64-byte Ed25519 signature over that payload, verified against the public key pinned at compile time in `daemon/SelfUpdate.h` (`kReleaseUpdatePubKeyHex`, overridable at build time with `POCKD_UPDATE_PUBKEY_HEX`).
- **Checks, in order, before anything is written:** `arch` matches the running build, `size` matches `<binary_size>`, `version` is strictly newer than `kDaemonVersion` by semantic version comparison (`ERR the update version <v> is not newer than <current>`, which blocks downgrades and replays of the same version), and the manifest signature verifies (`ERR the update manifest signature does not match the pinned release key`). Pre-release identifiers follow semver precedence, so `0.2.0-rc.1` is older than `0.2.0`.
- **Staging.** The binary is streamed into `<state-dir>/pockd.update.<random hex>.tmp`, created `O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW` with mode `0600`, and hashed with SHA-256 while it is written. The staged file is deliberately **not** executable yet, so an attacker who can only win a race on the state directory never finds an executable file there mid-transfer. After the last byte the daemon checks the digest against the manifest (`ERR the update binary does not match the sha256 in the manifest`) and the first 64 bytes against the expected native format: ELF64 little-endian `ET_EXEC`/`ET_DYN` with `e_machine = 183` on `arm64`, ELF64 on a Linux host, Mach-O or ELF64 on a macOS host test build. Only once both pass does `fchmod(fd, 0700)` make it executable, followed by `fsync`.
- **Stale stage files.** `pockd` deletes every regular `<state-dir>/pockd.update.*.tmp` at startup, right after it takes the singleton lock, so a transfer killed mid-flight cannot accumulate partial images in the state directory. Directories and anything without both the prefix and the suffix are left alone.
- **Live smoke probe.** The staged file is executed as `<staged> --version` with a minimal environment, a pipe on stdout, and a 3-second deadline (`SIGKILL` on timeout). It must exit `0` and print exactly `pockd <manifest version>`, in at most 256 bytes; a binary that floods stdout is rejected rather than matched against a truncated prefix. Any failure unlinks the staged file and leaves the running binary and the container untouched.
- **Atomic swap.** Only then does the daemon stop the container and install the staged file. It first re-checks the target with `lstat()` (never following a symlink) and, on Linux, that the target's `(st_dev, st_ino)` still matches `stat("/proc/self/exe")`, so a path that has been swapped under the daemon since startup is refused instead of overwritten. It hardlinks the current binary to `<state-dir>/pockd.prev` for rollback, applies `(st_mode & 0777) | 0700` to the staged file so the **original** permissions are preserved and a private `0700` install is never widened to `0755`, opens the staged file `O_RDONLY | O_CLOEXEC | O_NOFOLLOW` and confirms by `fstat` that this descriptor is the same regular file `lstat` just saw, and only then `rename()`s it over the live path and `fsync`s the parent directory. `rename()` within the state directory's filesystem is why `self_update_supported` requires `<state-dir>` and the binary's directory to share one `st_dev`.
- **Restart.** The daemon writes `OK {"version":"...","restarting":true}`, closes the listening sockets, unlinks its Unix socket and port file, joins every client, bridge, and event thread, waits for any in-flight `am start` focus helper **while it still holds the singleton lock**, releases the lock, and restarts. On Linux it restarts through `execveat(verifiedExeFd, "", argv, environ, AT_EMPTY_PATH)` on the descriptor it pinned before the `rename()`, so the image that is executed is byte for byte the one whose SHA-256, signature, header, and `--version` probe were verified; no pathname is resolved a second time and there is no window in which another writer could substitute a different file. Non-Linux host builds use `execv(<live path>)`. If the restart fails, the pinned descriptor is closed, `pockd.prev` is renamed back over the live path, and `execv` is retried once before exiting non-zero.
- **Runtime state carried across the restart.** `argv` is the original `argv` with one reconciliation: `--no-sudo` is appended when the current runtime policy is Lockdown and no `--no-sudo` is present, and every `--no-sudo` is removed when sudo is allowed. A `SET_SUDO off` issued at run time therefore survives `SELF_UPDATE` instead of silently reverting to the compiled-in default on the next boot of the new binary.
- **`self_update_supported`** is `false`, and `SELF_UPDATE` is refused with `ERR self-update not supported on this installation`, unless all of the following hold: `/proc/self/exe` resolves to an absolute, existing, non-deleted regular file whose `readlink` was not truncated; `lstat` of that path is a regular file and, on Linux, has the same `(st_dev, st_ino)` as `stat("/proc/self/exe")`; the binary's parent directory is writable and not on a `ST_RDONLY` filesystem; and `<state-dir>` exists, is a directory, is writable, is not `ST_RDONLY` or `ST_NOEXEC`, and is on the same filesystem as the binary's directory. A Mode B ROM install at `/system_ext/bin/pockd` therefore reports `false` by design and is updated by flashing the ROM.

## 3. Event stream

`SUBSCRIBE` replies `OK` and switches the connection to newline-delimited JSON, one object per line, until either side closes. Queue depth per subscriber is `512` events; on overflow the oldest event is dropped. A `ping` event is emitted every 15 idle seconds.

| Event | Keys |
|---|---|
| `open_url` | `event`, `url`, `ts` |
| `notify` | `event`, `title`, `body`, `ts`, plus `url` and `tag` only when present |
| `ask` | `event`, `id`, `title`, `body`, `choices`, `allow_text`, `timeout_sec`, `ts`, plus `tag` when present |
| `ask_closed` | `event`, `id`, `reason` (`answered`, `timeout`, or `cancelled`), `ts` |
| `keep_awake` | `event`, `keep_awake`, `ts` |
| `state` | `event`, `state`, `ts` |
| `ping` | `event`, `ts` |

```json
{"event":"open_url","url":"http://127.0.0.1:52341/","ts":1796947200}
{"event":"notify","title":"Preview ready","body":"Local server listening.","url":"http://127.0.0.1:52341/","tag":"agent:web","ts":1796947200}
{"event":"ask","id":"ask-9f3a1c2d4e5f6a7b-1","title":"Pick theme","body":"Choose one or reply","choices":["OLED Dark","Warm Amber"],"allow_text":true,"timeout_sec":300,"tag":"agent:theme","ts":1796947200}
{"event":"ask_closed","id":"ask-9f3a1c2d4e5f6a7b-1","reason":"answered","ts":1796947204}
{"event":"keep_awake","keep_awake":true,"ts":1796947201}
{"event":"state","state":"running","ts":1796947202}
{"event":"ping","ts":1796947217}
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
| `focus_app` | once per 3 s | `{"ok":true,"delivered":0,"throttled":true}` |

The token buckets are daemon-wide per command, so opening more bridge connections does not buy more budget. `BRIDGE_EMIT` from an authenticated control client is **not** rate limited; the limits exist to bound an untrusted container, not the paired app. A 17th bridge connection is refused with `{"ok":false,"error":"too many clients"}`.

### 4.1 Requests

```json
{"cmd":"open_url","url":"http://127.0.0.1:52341/"}
{"cmd":"notify","title":"Build finished","body":"3 warnings","url":"https://nonbiri.dev/x","tag":"agent:build"}
{"cmd":"ask","title":"Pick theme","body":"Choose one or type a reply","choices":["OLED Dark","Warm Amber"],"allow_text":true,"timeout_sec":300,"tag":"agent:theme"}
{"cmd":"keep_awake","action":"on"}
{"cmd":"focus_app"}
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
| `reply` | 1..500 bytes, no control characters except `\n` |
| `action` | `on`, `off`, or `status` |

### 4.3 Responses

```json
{"ok":true,"delivered":1}
{"ok":true,"id":"ask-9f3a1c2d4e5f6a7b-1","reply":"OLED Dark"}
{"ok":true,"keep_awake":true}
{"ok":false,"error":"url scheme must be http or https"}
{"ok":false,"error":"timed out waiting for reply"}
```

### 4.4 Bridge CLI exit codes

`open-url`, `notify-android`, `ask-android`, and `keep-awake` share one exit code contract:

| Code | Meaning |
|---|---|
| `0` | Accepted by the daemon (or user replied to `ask-android`) |
| `2` | Invalid arguments, rejected locally before any I/O |
| `3` | Bridge socket missing, refused, timed out, or malformed response |
| `4` | Daemon rejected or cancelled the request (`{"ok":false}`) |
| `5` | `ask-android` timed out waiting for a user reply |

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
| `--host-pty` | off | Serve a host PTY without container mounts or namespaces |
| `--host-shell <path>` | `/bin/sh` | Shell used with `--host-pty` |
| `--allow-loose-token-mode` | off | Warn instead of failing when token file is not mode `0600` |
| `--update-pubkey-file <path>` | unset | Replace the pinned `SELF_UPDATE` key with 64 hex characters read from this file. Compiled only into `pockd-host` and `daemon_test` (`-DPOCKD_ALLOW_TEST_PUBKEY`); the release `arm64` binary rejects the option as unknown, which `daemon/build-daemon.sh` verifies |
| `-V`, `--version` | n/a | Print `pockd <version>` and exit |
| `-h`, `--help` | n/a | Print usage summary and exit |

## 7. Process model and resource limits

| Process | `PR_SET_NAME` | `oom_score_adj` |
|---|---|---|
| Daemon parent | `pockd` | `-800` (only when `euid == 0`) |
| Container supervisor | `pockd-sup` | inherited |
| Container init | `pockd-init` | `0` |
| PTY session | `pockd-pty` | `300` |
| `tmux` helper | `pockd-tmux` | `300` |
| `e2fsck` helper | `pockd-fsck` | inherited |

Distinct process names mean `pkill -x pockd` can never hit container init, the supervisor, or a user session. Every forked child clears the inherited signal stop descriptor and resets `SIGTERM`, `SIGINT`, `SIGPWR`, `SIGHUP`, `SIGPIPE`, and `SIGCHLD` to `SIG_DFL` before `execve`, so container shell pipelines do not inherit the daemon's `SIGPIPE = SIG_IGN` (which would otherwise turn a normal `cmd | head` into a hung writer) and a child can never write into the daemon's stop pipe. Every child also closes all inherited descriptors above `stderr` using an allocation-free, async-signal-safe path: `SYS_close_range`, then a stack-buffered `SYS_getdents64` walk of `/proc/self/fd`, then a bounded `close()` loop.

`SIGTERM`, `SIGINT`, and `SIGPWR` are caught; the handler only saves `errno`, writes one byte to the stop pipe, and restores `errno`. `SIGHUP` and `SIGPIPE` are ignored in the daemon parent. The stop descriptor is cleared before the pipe is closed, so a signal arriving during shutdown cannot write to a reused descriptor — the bug that made `STOP` with an active `ATTACH` able to kill the daemon itself.

## 8. Implementation reference

- `daemon/TokenAuth.h`: SHA-256 and HMAC-SHA256, the `AUTH_CHALLENGE` proof construction, 64-hex validation, constant-time compare, `0600` / uid-0 token file reader
- `daemon/Ed25519.h`: SHA-512 and strict RFC 8032 Ed25519 verification in pure C++20 with no external library, 5x51-bit field arithmetic mod `2^255 - 19`, canonical point decoding, small-order rejection, `S < L` scalar checks
- `daemon/SelfUpdate.h`: pinned release key, canonical six-line manifest parser, semantic version comparison, `/proc/self/exe` resolution, staging, `--version` smoke probe, atomic install and rollback
- `daemon/BridgeValidator.h`: strict JSON parser/serialiser and bridge field validation
- `daemon/Protocol.h`: binary PTY frame codec, control command parser, bounded line reader
- `daemon/DnsSync.h`: `resolv.conf` formatting, IPv4/IPv6 validation, fallbacks
- `daemon/MountPlan.h`: mount and unmount specification for host and container scopes
- `daemon/ContainerRuntime.h`: loop device, mounts, namespaces, `pivot_root`, capability allow-list, atomic context sync, PTY sessions
- `daemon/Server.h`: `poll()` + `std::thread` server, event bus, prompt correlation, session manager
- `daemon/pockd.cpp`: CLI options, signals, `main`
