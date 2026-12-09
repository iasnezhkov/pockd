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
| Loopback control (Mode A) | `127.0.0.1:47351` | Android app | `AUTH <64-hex>` bearer token, constant-time compare |
| Unix control (Mode B) | `/dev/socket/pockd` | Android app in a ROM build | Optional `SO_PEERCRED` uid check **and** `AUTH` |
| Container bridge | `/run/pockd/bridge.sock` | `open-url`, `notify-android`, `ask-android`, `keep-awake` | Unix file mode `0660`, owner `root`, group `6500` (`containerGid`) |

Mode A works on any rooted Android 12+ device without rebuilding the ROM: under SELinux Enforcing, `untrusted_app` cannot `connectto` a `su` or `adbd` Unix socket, while `INTERNET` permits TCP to `127.0.0.1`. The daemon binds strictly to `127.0.0.1`, never `0.0.0.0`, and refuses to start without `--token-file`.

## 2. Control protocol

Line oriented, UTF-8, `\n` terminated. A trailing `\r` is accepted and stripped. Lines longer than `65536` bytes close the connection. Verbs are case insensitive and normalised to upper case; leading and trailing whitespace is trimmed; an empty line is ignored.

### 2.1 Handshake

The first line **must** be `AUTH`:

```text
C: AUTH 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
S: OK
```

```text
C: STATUS
S: ERR unauthorized
```

- The token is exactly 64 hexadecimal characters (256 bits). Case is normalised to lower case and surrounding whitespace is stripped before comparison.
- Comparison is constant time over the longer of the two lengths, with length mismatch folded into the same accumulator.
- A failed `AUTH`, a first line that is not `AUTH`, or no first line within 10 seconds yields `ERR unauthorized` and closes the connection.
- Unauthenticated connections are tracked against a separate limit (`8` concurrent unauthenticated clients) so unauthenticated peers cannot exhaust authenticated connection slots.
- `--unix` additionally checks `SO_PEERCRED` (`getpeereid` on non-Linux hosts) against `--allowed-uid` when configured; uid `0` is always accepted.
- The token file must be mode `0600` (and owned by `uid 0` when the daemon runs as root) and hold exactly 64 hex characters. `--host-pty` and `--allow-loose-token-mode` relax the mode check to a warning on stderr.

### 2.2 Commands

After `OK`, the connection accepts any number of commands.

| Request | Success | Failure |
|---|---|---|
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
| `SUBSCRIBE` | `OK`, then an event stream | n/a |
| `BRIDGE_EMIT <json>` | `OK` | `ERR <message>` |
| `BRIDGE_REPLY <json>` | `OK` | `ERR <message>` |
| `ATTACH <session> <cols> <rows>` | `OK`, then a frame stream | `ERR <message>` |
| anything else | n/a | `ERR unknown command` |

`ERR` messages are sanitised: control characters become spaces and the text is capped at 480 characters, so every error is a single safe line.

### 2.3 `STATUS`

```text
C: STATUS
S: OK {"version":"0.1.0","state":"running","distro":"debian","rootfs":"/data/misc/pockd/rootfs.img","keep_awake":false,"allow_sudo":true,"active_allow_sudo":true,"pivot_root":true,"uid":6500,"sessions":["work"],"pid":9183,"uptime_sec":412}
```

| Field | Type | Meaning |
|---|---|---|
| `version` | string | Daemon semantic version (`kDaemonVersion`, e.g. `"0.1.0"`) |
| `state` | string | `stopped`, `starting`, `running`, `stopping`, or `host-pty` |
| `distro` | string | `--distro`, reported verbatim |
| `rootfs` | string | `--rootfs-image` or `--rootfs-dir` |
| `keep_awake` | bool | Current wake-lock request |
| `allow_sudo` | bool | Configured sudo policy for next container start |
| `active_allow_sudo` | bool | Effective sudo policy of the currently running container |
| `pivot_root` | bool | `true` when the container entered via `pivot_root` |
| `uid` | number | Container user UID (default `6500`) |
| `sessions` | array of string | Known live tmux sessions (attached and detached) |
| `pid` | number | Host pid of container init, `0` when stopped |
| `uptime_sec` | number | Seconds since container start, `0` when stopped |

`host-pty` is the host test mode: there is no container, `pid` is the daemon's own pid, `START` and `STOP` are accepted as no-ops, and `ATTACH` serves `--host-shell` instead of `tmux`.

### 2.4 `START` and `STOP`

`START` is idempotent and serialised by a mutex. It performs, in order:

1. Validate the mount plan (`daemon/MountPlan.h`), rejecting any relative path, `..`, control character, or `/` as the mount point.
2. Host scope: attach the `ext4` image through a loop device (`LOOP_CTL_GET_FREE`, `LOOP_SET_FD`, `LOOP_SET_STATUS64` with `LO_FLAGS_AUTOCLEAR`) and mount it on the mount point (`MS_NOSUID` added when `allow_sudo` is `false`), or bind mount `--rootfs-dir` there.
3. `fork` a supervisor, probe `/proc/self/ns/{uts,pid,ipc}` and `unshare` every namespace compiled into the kernel (`CLONE_NEWNS | CLONE_NEWUTS` on standard Android GKI kernels; `CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS` on kernels with `CONFIG_PID_NS` and `CONFIG_IPC_NS`; fail-closed unless `--allow-degraded-ns` is passed), then `fork` the container init (which becomes pid 1 when a PID namespace is active).
4. Container init: `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`, then mount container-scope filesystems in plan order:
   - `/proc` (`proc`, `hidepid=2` with fallback to standard `proc` if unsupported)
   - `/sys` (`sysfs`, read-only)
   - `/dev` (private `tmpfs`, `mode=0755,size=16m`), populated only with `null`, `zero`, `full`, `random`, `urandom`, `tty` device nodes and `fd`/`stdin`/`stdout`/`stderr`/`ptmx` symlinks
   - `/dev/pts` (`devpts`, `newinstance,ptmxmode=0666,mode=0620,gid=5`)
   - `/dev/shm` (`tmpfs`, `mode=1777,size=256m`)
   - `/sdcard/Linux` -> `/home/pockd/shared` (`MS_BIND | MS_NOEXEC`, optional)
   - Host runtime directory -> `/run/pockd` (`MS_BIND`)
5. Mask sensitive `/proc` entries (`sysrq-trigger`, `kcore`, `kmsg`, `sched_debug`, `timer_list`, `latency_stats` bind-mounted to `/dev/null`) and remount `/proc/sys` read-only.
6. `sethostname`, switch root via mandatory `pivot_root` (`/.pivot_old` unmounted with `MNT_DETACH` and removed; fails closed unless `--allow-chroot-fallback` is set), `chdir("/")`, install a `SIGTERM` handler, report `ready pivot_root` on a pipe (parent enforces a 30-second startup deadline), then reap children until stopped.
7. Write `/etc/resolv.conf` inside the rootfs (see `SYNC_DNS`).

Container-scope mounts exist only inside the container's mount namespace, so they disappear when pid 1 exits. `STOP` sends `SIGTERM`, waits up to 3 seconds, escalates to `SIGKILL`, reaps the supervisor, unmounts the host scope in reverse plan order (`umount2`, then `MNT_DETACH`), and detaches the loop device. The same teardown runs on `SIGINT` and `SIGTERM` to the daemon.

`START` and `STOP` publish `state` events to every subscriber.

### 2.5 `SYNC_DNS`

Reads Android `net.dns1` .. `net.dns4` through `__system_property_get` (or `--dns`, repeatable, which takes precedence), validates each value as IPv4 or IPv6, removes duplicates, keeps at most four, and falls back to `1.1.1.1` and `8.8.8.8` when nothing valid remains. Writes atomically as mode `0644`:

```text
nameserver 9.9.9.9
nameserver 1.0.0.1
options timeout:2 attempts:2
```

### 2.6 `SYNC_CONTEXT`

`SYNC_CONTEXT {"content":"..."}` updates the app-managed agent context block (bounded at `20000` UTF-8 bytes, delimited by `<!-- pockd-context:start -->` and `<!-- pockd-context:end -->`) across global CLI agent instruction files under the container user's home directory (`.config/pockd/agent-context.md`, `.claude/CLAUDE.md`, `.gemini/GEMINI.md`, `.gemini/config/GEMINI.md`, and `AGENTS.md`). Existing manual lines outside the markers are preserved. Every directory component and target is opened with `O_NOFOLLOW` and pre-validated before any file is modified; updates use `openat(..., O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)`, `fchmod`, `fchown`, and `renameat`.

### 2.7 `KEEP_AWAKE`

`on` and `off` update the wake-lock flag; `status` leaves it unchanged. All three reply with the current value and publish a `keep_awake` event. The daemon tracks the requested state while the Android app holds the actual `PARTIAL_WAKE_LOCK`.

### 2.8 `SET_SUDO`

`SET_SUDO on|off|status` switches whether `sudo` is permitted inside the container (`on` = 7-capability allow-list; `off` = Lockdown mode with `MS_NOSUID` rootfs, zero capabilities, and `PR_SET_NO_NEW_PRIVS`). Returns:

```text
C: SET_SUDO off
S: OK {"allow_sudo":false,"active_allow_sudo":true,"restart_required":true}
```

When the container is running and `allow_sudo != active_allow_sudo`, `restart_required` is `true` until the next `STOP` + `START` cycle.

### 2.9 `LIST_SESSIONS`

```text
C: LIST_SESSIONS
S: OK {"sessions":[{"name":"work","clients":1,"cols":100,"rows":40}]}
```

Reports live sessions discovered from `tmux list-sessions` (cached for 2 seconds) merged with active attached clients. An empty list is `OK {"sessions":[]}`.

### 2.10 `BRIDGE_EMIT` and `BRIDGE_REPLY`

`BRIDGE_EMIT <json>` injects a non-blocking bridge request (`open_url`, `notify`, `keep_awake`) through the same `BridgeValidator` path as the container socket. `ask` is rejected on `BRIDGE_EMIT` because it blocks for a reply on the Unix bridge socket.

`BRIDGE_REPLY {"id":"ask-<nonce>-1","reply":"OLED Dark"}` answers a pending `ask` from the Android app (either a 1-tap notification choice button or an inline `RemoteInput` reply). Prompt IDs embed a 64-bit random per-boot nonce so stale notifications from prior daemon runs can never collide with new prompts. The daemon wakes the waiting bridge client with `{"ok":true,"id":"ask-<nonce>-1","reply":"OLED Dark"}`, emits `ask_closed` with `"reason":"answered"`, and replies `OK` (or `ERR unknown or expired ask id`).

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

### 4.1 Requests

```json
{"cmd":"open_url","url":"http://127.0.0.1:52341/"}
{"cmd":"notify","title":"Build finished","body":"3 warnings","url":"https://nonbiri.dev/x","tag":"agent:build"}
{"cmd":"ask","title":"Pick theme","body":"Choose one or type a reply","choices":["OLED Dark","Warm Amber"],"allow_text":true,"timeout_sec":300,"tag":"agent:theme"}
{"cmd":"keep_awake","action":"on"}
{"cmd":"focus_app"}
```

Unknown fields are rejected. `body`, `url`, and `tag` may be `null` (treated as absent). The parser enforces strict JSON: duplicate keys, trailing data, raw control characters, unpaired surrogates, leading zeros in numbers, and nesting deeper than 32 levels are rejected. Maximum document size is `65536` bytes. `focus_app` is rate-limited to once every 3 seconds.

### 4.2 Validation

| Field | Rule |
|---|---|
| `url` | `http://` or `https://` only (case insensitive), 1..2048 bytes, printable ASCII only (`0x21..0x7E`), none of `" < > \ ^ ` { \| }`, non-empty host |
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

Maximum payload is 1 MiB (`1048576` bytes). The daemon reads the PTY in chunks of at most 32 KiB per `DATA` frame. Heartbeats are answered immediately and emitted every 20 idle seconds.

### 5.2 Session process

In container mode, the daemon resolves namespace paths and opens `/dev/ptmx` inside the container's `mnt` namespace, enters `ipc`, `uts`, `pid`, and `mnt` with `setns`, forks into the PID namespace without post-fork heap allocation, restricts bounding capabilities (`allow_sudo` 7-cap allow-list or Lockdown 0-cap + `PR_SET_NO_NEW_PRIVS`), drops to `uid/gid 6500` (`setgroups` with `inet`/`media_rw` supplementary groups), and executes:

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
| `--bridge-socket <path>` | `<state-dir>/run/bridge.sock` | Host path of container bridge socket |
| `--state-dir <path>` | `/data/local/tmp/pockd-state` | Daemon state directory |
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
| `--no-sudo` | off | Start in Lockdown mode (`MS_NOSUID`, 0 caps, `PR_SET_NO_NEW_PRIVS`) |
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
| `-V`, `--version` | n/a | Print `pockd <version>` and exit |
| `-h`, `--help` | n/a | Print usage summary and exit |

## 7. Implementation reference

- `daemon/TokenAuth.h`: 64-hex validation, constant-time compare, `0600` / uid-0 token file reader
- `daemon/BridgeValidator.h`: strict JSON parser/serialiser and bridge field validation
- `daemon/Protocol.h`: binary PTY frame codec, control command parser, bounded line reader
- `daemon/DnsSync.h`: `resolv.conf` formatting, IPv4/IPv6 validation, fallbacks
- `daemon/MountPlan.h`: mount and unmount specification for host and container scopes
- `daemon/ContainerRuntime.h`: loop device, mounts, namespaces, `pivot_root`, capability allow-list, atomic context sync, PTY sessions
- `daemon/Server.h`: `poll()` + `std::thread` server, event bus, prompt correlation, session manager
- `daemon/pockd.cpp`: CLI options, signals, `main`
