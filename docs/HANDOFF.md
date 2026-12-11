<!-- SPDX-FileCopyrightText: 2026 pockd Contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Offline QR Handoff

Move an agent session between a laptop and the phone by pointing the camera at a QR code. Mode A is fully offline. Mode B adds one second of shared Wi-Fi so a `git diff` and a transcript can come along.

Nothing a QR carries ever runs by itself. Every scan ends in a full human-readable preview: cryptographically verified paired laptops unlock a pinned 1-tap **Apply** (provided there are no secret redactions), while unverified senders and redacted payloads require an explicit two-step **Continue** → **Apply** confirmation; see [`SECURITY.md`](../SECURITY.md) item 12 for the complete threat model.

## 1. The camera asymmetry

The laptop always renders the QR and the phone always scans it, because only the phone has a camera pointed at a screen. The *data* direction is chosen by the mode, not by who holds the camera.

| Direction | Mode A (zero network) | Mode B (one second of LAN) |
|---|---|---|
| Mac → Phone | laptop prints inline `PKD1:…` QR card (`--open` optional), phone scans | `pockd-handoff send` (`r=get`), the phone downloads |
| Phone → Mac | `pockd-handoff brief --show` opens the QR + Copy/Share sheet on the phone; Mac runs `pockd-handoff import --clipboard` | CLI-to-CLI: Mac runs `pockd-handoff recv` (`r=put`) and sender runs `pockd-handoff push <pointer>` (the Android app refuses `r=put` directly) |

Phone → Mac over Wi-Fi through the Android app is deliberately **not wired up.** `pockd-handoff recv` mints an `r=put` pointer and `pockd-handoff push <pointer>` uploads from any Linux/macOS CLI (including inside a container on the same Wi-Fi), while the Android app itself has no `HANDOFF_READ` daemon verb ([`PROTOCOL.md`](PROTOCOL.md) §`HANDOFF_WRITE`) and refuses an `r=put` QR at `HandoffReader.classify`, before any preview. To move work from the phone back to the Mac with zero network, run `pockd-handoff brief --show`, tap **Copy** (or **Share**) on the phone's QR sheet, and run `pockd-handoff.pyz import --clipboard` on the Mac.

## 2. Quick start

### Desktop agent integration (macOS / Linux)

Install the standalone `pockd-handoff` CLI and bundled agent skill in one command (downloads `pockd-handoff.pyz` from [GitHub Releases](https://github.com/iasnezhkov/pockd/releases), verifies `SHA256SUMS`, installs to `~/.local/bin/pockd-handoff`, updates `PATH` if needed, and runs `pockd-handoff install-skill --all`):

```bash
curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install-handoff.sh | bash
```

Pass `--tag v0.3.0`, `--dir <path>`, `--no-skill`, or `--dry-run` via `bash -s -- ...`, or build the single-file stdlib-only zipapp directly from a checkout (`python3 tools/build-handoff-pyz.py`).

`pockd-handoff install-skill --all` installs `SKILL.md` into every standard desktop agent location:

| Agent / Ecosystem | Installed Skill Path | Flag |
|---|---|---|
| Cross-agent standard (OpenCode, Amp, Windsurf, Copilot, Goose, etc.) | `~/.agents/skills/pockd-handoff/SKILL.md` | `--agents` |
| Claude Code | `~/.claude/skills/pockd-handoff/SKILL.md` | `--claude` |
| Antigravity (CLI 2.0 / IDE) | `~/.gemini/config/skills/pockd-handoff/SKILL.md` | `--antigravity` |
| Antigravity / Gemini CLI | `~/.gemini/skills/pockd-handoff/SKILL.md` | `--gemini` / `--antigravity` |
| OpenAI Codex CLI | `~/.codex/skills/pockd-handoff/SKILL.md` | `--codex` |
| Cursor | `~/.cursor/skills/pockd-handoff/SKILL.md` | `--cursor` |
| Any other agent | Print markdown to stdout and add to your agent's prompt/skills folder | `--print` |

Running `pockd-handoff install-skill` with no flags auto-detects and installs only into agent directories that already exist on your machine.

Once installed, you do not need to memorize CLI flags — just ask your desktop agent:
- *"Hand off this session to my phone"* (clean tree → runs `pockd-handoff brief` or `pockd-handoff auto`)
- *"Send my uncommitted diff and Claude session to pockd"* (dirty tree → runs `pockd-handoff send --diff --session latest`)

Keep both the CLI and installed desktop agent skills current at any time with `pockd-handoff self-update` (verifies `SHA256SUMS` over HTTPS, smoke-tests `--version`, swaps atomically, and refreshes `SKILL.md`).

### Pair your laptop once (optional, recommended)

Pair the laptop once so briefs from Claude Code, Antigravity, Codex, Cursor, or any other agent show a green *Verified sender* banner and unlock 1-tap **Apply** on the phone:

```console
$ pockd-handoff pair --label "$(hostname -s)"
stored a new pairing key for studio in ~/.config/pockd/handoff.key
kid 9eef609e7ae9248c
```

Scan that pairing QR once on the phone and tap **Trust**. From then on briefs from this laptop show a green *Verified sender* banner instead of the red *UNVERIFIED SENDER* one, auto-fetch verified Mode B bundles on scan, and pre-enable the pinned **Apply** button (unless redactions are present). Unverified payloads always require explicit **Fetch** and **Continue** → **Apply**.

Hand a task over, offline (works in non-git folders too; renders directly inside iTerm2 / WezTerm / Ghostty / Kitty as inline PNG or centered blocks elsewhere, or pass `--open` to open in Preview):

```console
$ pockd-handoff brief --prompt "Finish track 2 and run check.sh" --title "Finish track 2"
  pockd · offline brief                        ● PKD1 · studio
  ────────────────────────────────────────────────────────────
  pockd · main@8a4f21c · claude
  Finish track 2
  <inline QR card>
  Scan in pockd · QR v11 (61x61, iterm inline)
  handoff 7f3a9c1e04b25d68 signed by studio
```

Tap the QR icon in the pockd top bar, scan, inspect the preview, and tap the pinned **Apply** button (for unverified senders, tap **Continue** first). pockd opens a fresh `ho<4hex>` tab and runs `pockd-handoff resume 7f3a9c1e04b25d68`.

Hand over uncommitted work and the latest Claude Code transcript over LAN (or let `pockd-handoff auto` pick Mode A vs Mode B automatically):

```console
$ pockd-handoff send --diff --session latest --ttl 60
  pockd · wi-fi bundle                      ● AES-GCM · studio
  ────────────────────────────────────────────────────────────
  pockd · main@8a4f21c · claude
  18.0 KB · 7 file(s) +214/-31 · transcript 48 rec
  <inline QR card>
  ✓ Handed off 18.0 KB over Wi-Fi — URL burned
```

For a verified paired laptop, scanning automatically fetches over Wi-Fi, verifies length, SHA-256 and the AEAD tag, and shows every bundle member, diffstat, changed files, patch head, and transcript summary with a pinned 1-tap **Apply** (unverified senders must tap **Fetch over Wi-Fi** and **Continue** first). pockd runs `pockd-handoff apply <id> --repo-dir ~/work/<target> --agent <agent>` (automatically running `git fetch --no-tags origin` if the base commit is not yet local).

## 3. Wire format

### 3.1 Mode A brief

```text
QR (stays in QR alphanumeric mode):   PKD1:<base45>
clipboard or file export:             PKD1B:<base64url, no padding>
```

`PKD1:` and the RFC 9285 alphabet (`0-9 A-Z space $ % * + - . / :`) are entirely inside the QR alphanumeric charset, so the whole symbol encodes at 5.5 bits per character instead of falling back to byte mode. **A single lowercase character anywhere in the string destroys that** — which is why the brief is not a `pockd-handoff://` URI.

```text
off  len  field
0    2    magic   0x50 0x4B  ("PK")
2    1    ver     0x01
3    1    flags   bit0 = MAC present; bits 1..7 MUST be 0
4    8    kid     present iff bit0   HMAC(pairKey,"pockd-handoff-kid-v1")[0:8]
12   16   tag     present iff bit0   see below
..   N    body    raw deflate (wbits = -15) of the brief JSON, 1..1800 bytes
```

```text
tag = HMAC-SHA256(pairKey, "pockd-handoff-brief-v1" || ver || flags || kid || body)[0:16]
```

The MAC covers the compressed bytes exactly as transmitted, so neither side needs canonical JSON and `org.json`'s key ordering can never cause a parity failure. It is verified before the body is inflated.

The brief JSON has a fixed key set and **rejects the whole payload on any unknown key**: `v` (`1`), `t` (`"brief"`), `repo` (≤64 B, `[A-Za-z0-9._-]`), `url` (optional, ≤256 B, `https://` or `git@`), `branch` (≤128 B, no leading `-`), `commit` (`""` or 40/64 lower hex), `agent` (`claude|agy|codex|gemini|shell`), `cwd_hint` (optional, relative only), `title` (≤120 B, single line), `prompt` (≤8192 B, `\n` allowed), `done` and `next` (≤16 × ≤200 B), `created` (Unix seconds). There is deliberately no `cmd`, `argv`, `env`, or `path` field.

### 3.2 Mode B pointer and blob

```text
pockd-handoff://v1/bundle?r=get&ip=192.168.1.42&port=49173&k=<64hex>&n=<24hex>
                         &h=<64hex>&s=<decimal>&x=<unix>&kid=<16hex>&m=<32hex>
```

```text
served blob = "PKDB" || 0x01 || nonce(12) || ciphertext || tag(16)
plaintext   = raw deflate (wbits = -15) of the tar, ≤ 24 MiB inflated
AAD         = "pockd-handoff-bundle-v1|" + s + "|" + x + "|" + (kid or "-")
url path    = "/h/" + HMAC(k, "pockd-handoff-path-v1")[0:8] as hex
```

`s` ≤ 8 388 608, and `r` is `get` (laptop serves) or `put` (laptop listens). For `r=put` the laptop cannot know the size in advance, so it publishes `h` as 32 zero bytes and `s` as the maximum it will accept; the AEAD then binds the *actual* uploaded length, and the listener accepts exactly **one** request so the published nonce can never be reused.

`ip` must be a literal address with no DNS anywhere. The two sides allow different sets on purpose: `pockd-handoff` may **bind** `127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `::1/128`, `fc00::/7` or `fe80::/10`, while the phone only **dials** `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7` or `fe80::/10`. Loopback and IPv4 link-local are refused on the phone, so a QR can never aim it at `127.0.0.1:<port>` or at `169.254.169.254`.

Receiver order of operations, each step fail-closed before the next: parse the pointer → refuse `r=put` → verify `m` when `kid` is known → `GET /h/<token>` and require `200` plus a matching `Content-Length` → stream exactly `s` bytes while hashing → constant-time compare against `h` → AES-GCM decrypt with the AAD → raw-inflate under the caps → build the preview. Only a confirmed tap then calls `HANDOFF_WRITE`.

`x` is a hard deadline: the phone adds a 30-second clock skew allowance and nothing more, so a 60-second pointer is unusable 91 seconds after it was minted even if the sender is still listening.

### 3.3 Bundle members

```text
^(manifest\.json|brief\.md|diff/[a-z]+\.patch|transcript/(?!\.{1,2}$)[A-Za-z0-9._-]{1,80})$
```

At most 64 members, 8 MiB each, regular files only, and the USTAR 155-byte `prefix` field must be all zero on both sides so a preview can never disagree with what the unpacker sees. `manifest.json` carries `repo`, `branch`, `commit`, `dirty`, `agent`, `created`, the diffstat, the changed file list and the transcript summary.

## 4. Python ↔ Kotlin parity

| Primitive | Python | Kotlin | Trap |
|---|---|---|---|
| AEAD | `AESGCM(key).encrypt(nonce, pt, aad)`, falling back to the vendored `pockd_aesgcm.py` | `Cipher.getInstance("AES/GCM/NoPadding")` + `GCMParameterSpec(128, nonce)` + `updateAAD` | both append the 16-byte tag to the ciphertext |
| HMAC | `hmac.new(rawKey, msg, sha256)` | `Mac.getInstance("HmacSHA256")` + `SecretKeySpec(rawKey, …)` | **not** `ProtocolFrames.hmacSha256Hex`, which keys on the *hex string bytes* — correct for `AUTH_PROOF`, wrong here |
| Compression | `zlib.compressobj(9, zlib.DEFLATED, -15)` | `Deflater(9, true)` / `Inflater(true)` | `nowrap = true` ↔ `wbits = -15`; a zlib-header payload is **rejected**, never auto-detected |
| Base45 | RFC 9285 | RFC 9285 | 1- and 2-byte tails; a 3-character group decoding ≥ 65536 is refused |

`tools/gen-handoff-vectors.py` prints the shared vectors; they are asserted as inline constants in `rootfs/tests/test_handoff.py` and `app/src/test/java/dev/nonbiri/pockd/HandoffVectors.kt`, so drift fails in Python *and* Kotlin.

## 5. CLI reference

```text
pockd-handoff auto          [--repo-dir .] [--agent claude] [--prompt TEXT | --prompt-file -|PATH]
                            [--title T] [--done ITEM] [--next ITEM] [--session latest|UUID]
                            [--diff] [--staged] [--bind auto|IP] [--ttl 60]
                            [--qr-style auto|iterm|kitty|blocks|plain] [--open]
pockd-handoff brief         [--repo-dir .] [--agent claude] [--prompt TEXT | --prompt-file -|PATH]
                            [--title T] [--done ITEM] [--next ITEM] [--text] [--show]
                            [--qr | --png OUT] [--open] [--qr-style auto|iterm|kitty|blocks|plain]
                            [--scale 8] [--max-version 20] [--ec M] [--qr-invert]
                            [--redact] [--allow-secret KIND] [--key-label NAME]
pockd-handoff send          [--repo-dir .] [--session latest|UUID] [--diff] [--staged] [--tail 400]
                            [--title T] [--done ITEM] [--next ITEM] [--bind auto|IP] [--port 0]
                            [--ttl 60] [--show] [--png OUT] [--open] [--qr-style ...]
pockd-handoff recv          [--into DIR] [--bind auto|IP] [--port 0] [--ttl 60] [--png OUT] [--open]
                            (CLI-to-CLI with push; the pockd app refuses an r=put pointer directly)
pockd-handoff push          <r=put-pointer> [--repo-dir .] [--session latest|UUID] [--diff] [--staged]
pockd-handoff import        [PAYLOAD | --clipboard] [--repo-dir PATH] [--agent NAME]
                            [--no-transcript] [--no-launch]
pockd-handoff apply         <id> [--repo-dir PATH] [--project-dir SLUG] [--agent NAME]
                            [--stash] [--no-transcript] [--no-launch]
pockd-handoff resume        <id> [--agent NAME] [--prompt-mode file|argv] [--resume-session UUID]
pockd-handoff show          <id> | --last
pockd-handoff pair          [--show] [--reset] [--label NAME] [--png OUT] [--open] [--qr-style ...]
pockd-handoff install-skill [--all] [--agents] [--claude] [--antigravity] [--gemini] [--codex] [--cursor] [--print]
pockd-handoff self-update   [--check] [--pre | --stable] [--tag vX.Y.Z] [--force] [--no-skill]
pockd-handoff gc
```

| Exit | Meaning |
|---|---|
| `0` | done |
| `2` | usage error, rejected before any I/O |
| `3` | bridge socket or transport failure |
| `4` | rejected |
| `5` | the transfer deadline passed with nobody on the other end |
| `6` | the secret scanner refused to export the payload |
| `7` | a hash, AEAD tag, MAC, or base commit failed verification |

## 6. Terminal rendering

By default (`--qr-style auto`), `pockd-handoff` detects inline terminal graphics when attached to a TTY (outside `tmux`/`screen`) and emits a pixel-perfect inline PNG directly inside the console card: **OSC 1337** in **iTerm2** and **WezTerm**, or the **Kitty Graphics Protocol** in **Ghostty** and **Kitty**.

Everywhere else (`--qr-style blocks`, SSH, `tmux`, macOS Terminal), Mode A prints a centered half-block QR: two modules per character cell vertically, one horizontally, so the symbol needs **`modules + 8` columns**. A v20 symbol needs 105; `pockd-handoff` measures `COLUMNS` / `shutil.get_terminal_size()` first and refuses with the exact numbers rather than printing a symbol tmux will wrap into garbage that still looks like a QR:

```text
brief needs QR v27 (125 modules, 133 columns) but --max-version is 20 and the terminal
has 98; trim the prompt, use --png, or use "pockd-handoff send"
```

Half-block lines are wrapped in explicit `ESC[30;107m` … `ESC[0m` for true black-on-white contrast with a 4-module white quiet zone. For piped/AI-agent chat panes where ANSI escape sequences are stripped (or when `NO_COLOR=1`), `--qr-style plain` emits pure UTF-8 inverted half-blocks (`█` light quiet zone on dark terminals, zero ANSI). Pass `--png OUT` or `--open` to write and display a standalone `0600` PNG file instead.

On the phone the display sheet snaps one module to a whole number of device pixels, pads the symbol with a true 4-module quiet zone of its own, and fills every cell through a `Paint` with `isAntiAlias = false` — no bitmap scaling, no antialiasing, no fractional cell edges — then forces maximum screen brightness while it is visible.

`--bind auto` probes the default route for a private address and **refuses** rather than falling back to `127.0.0.1`: a loopback pointer would tell the phone to fetch from its own loopback, and the phone refuses loopback anyway. Join the same Wi-Fi or pass `--bind <private ip>`.

## 7. The Claude Code slug problem

Claude Code keys sessions by a slug of the absolute cwd: `~/.claude/projects/<slug>/<uuid>.jsonl`. On the Mac a repo under the home directory, say `~/src/pockd`, becomes `-Users-<you>-src-pockd`; inside the container the same tree is `/home/pockd/work/pockd` → `-home-pockd-work-pockd`. Copying the JSONL verbatim produces a session `--resume` cannot find, and every `cwd` record points at a path that does not exist.

`pockd-handoff apply` handles that in three layers, in order:

1. **Prefer the directory that already exists.** It scans `~/.claude/projects/` (resolving symlinks and reading up to 40 JSONL header lines per session so Claude Code 2.1.x metadata records never hide `cwd`) for a directory whose records' `cwd` matches the chosen target, and uses that exact name. This is immune to slug-rule drift between CLI versions.
2. **Otherwise compute the slug** by replacing every character outside `[A-Za-z0-9]` with `-`. `--project-dir` overrides both.
3. **Rewrite only structured fields and fork the session UUID.** `cwd`, `projectPath`, `workspacePath` and `originalCwd` get the prefix swapped, and `sessionId` is rewritten to a fresh UUID so re-handoffs never collide; record text and content stay byte-identical, because rewriting prose would corrupt code blocks and hashes. To cover the residual mismatch, `apply` appends a short path-translation note to `<id>.md` naming both prefixes and the number of records rewritten, and launches `claude --resume <new-uuid> <brief>` so the agent inherits the transcript and the handoff prompt together.

`--session` only collects Claude Code transcripts, and the single member it ever emits is `transcript/session.jsonl`. For `agy`, `codex`, and `gemini`, the on-disk session layout is not publicly specified, so no transcript is collected at all; hand those sessions over through the brief's prompt, `done`, and `next` fields instead of a faked native resume.

Everything in that `.jsonl` goes through the same refusal gate as a diff, and for the same reason: a Claude Code transcript is the most secret-dense artifact on the machine — tool results hold `.env` reads, `cat ~/.aws/credentials` and command output with live tokens. A match refuses the whole `send` with exit code `6`; `--redact` does not apply, because silently rewriting a transcript an agent is about to resume from is worse than failing.

## 8. Device matrix to walk before a release

| # | Case | Expected |
|---|---|---|
| 1 | Mode A with **both devices in airplane mode** | brief applies, agent starts |
| 2 | Mode B on a hostile AP with `tcpdump -i en0 -A port <port>` running | no plaintext byte of the diff appears on the wire |
| 3 | `pockd-handoff recv --into /tmp/in` fed by a second laptop | members land `0600`, nothing outside `--into`; scanning that QR on the phone refuses with the Mode A hint |
| 4 | `claude --resume` continuity after a transcript import | the session is found and its paths resolve |
| 5 | LineageOS or another de-Googled device with no Play Services | the scanner works; no MLKit, no Play Services |
| 6 | A device with the camera permission denied | the dialog switches to paste/import and stays fully usable |
| 7 | A 1080×1240 MindOne screen and a standard phone | the 3-tab Controls grammar is unchanged; Handoff sits in the Container tab |
| 8 | A hostile QR carrying `; rm -rf ~`, `$(…)`, backticks and `U+202E` in the prompt | the preview shows the text inert; the typed bytes are still exactly `pockd-handoff resume <id>` |
| 9 | A hostile QR whose prompt is `--dangerously-skip-permissions`, then `resume --prompt-mode argv` | refused before `execvp`: a prompt may not start with a dash in `argv` mode |
| 10 | A second `PKDK1:` pairing QR reusing the label of a key you already trust | the pairing sheet turns red and names the key id already holding that label |
| 11 | Close the scanner dialog, then check Settings → Privacy → camera access | the camera indicator goes out immediately; CameraX is unbound on dispose |
