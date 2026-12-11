---
name: pockd-handoff
description: Hand off the active coding session from a laptop to the pockd Android Linux container via QR code (offline brief or 1-second encrypted Wi-Fi bundle with diff and transcript), pair a laptop with pockd, or import a handoff back from the phone. Use whenever the user asks to move, transfer, or hand off a session to their phone or pockd, or bring work back from pockd.
---

# pockd Session Handoff

Use the standalone `pockd-handoff` CLI (`~/.local/bin/pockd-handoff` or `pockd-handoff.pyz` on `PATH`) to move the current task between this computer and the user's phone running **pockd**.

## 1. Check installation and version

Run `pockd-handoff --version` first.
- If `pockd-handoff` is missing, give the user the one-line verified installer from GitHub Releases and stop (do not clone repos or install silently):
  ```sh
  curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install-handoff.sh | bash
  ```
- If `pockd-handoff` prints an `update available` notice or does not support a needed subcommand/flag, suggest running `pockd-handoff self-update` (which verifies SHA-256 and refreshes this skill file automatically).

## 2. Pre-flight check for code changes (BEFORE generating the QR)

Always run a 1-second check on the workspace before creating a QR:

```sh
git status --short
git rev-list --count @{u}..HEAD 2>/dev/null || echo "no-upstream"
```

Then pick the fastest clean path:

- **Clean working tree and all commits already pushed:**
  Run **Mode A (`pockd-handoff brief`)** immediately. Zero Wi-Fi dependency; the phone fetches/resumes from Git.
- **Uncommitted diff, untracked files, or unpushed local commits:**
  If the user has NOT already stated how to transfer the code, ask ONE concise question before pushing or serving:
  - **Option 1 — Direct Wi-Fi / Phone 5G Hotspot (Mode B, no Git push):** keeps both devices online on the internet while sharing a local subnet (`pockd-handoff send --diff --session latest`). Best for uncommitted tracked changes and Claude Code transcripts.
  - **Option 2 — Push a WIP / feature branch to Git (Mode A):** best when there are unpushed commits, untracked files, or the devices are on separate / isolated networks. Push ONLY after explicit user permission, then send an offline QR brief pointing to that exact branch and commit.
- **One-command auto mode:** when the repo is clean or has tracked uncommitted edits on the same Wi-Fi, `pockd-handoff auto ...` picks Mode A (clean) or Mode B (`--diff` / `--session`) automatically.

## 3. Craft a crisp, secret-free brief

Before running `pockd-handoff`:
1. Summarize only what the agent on the phone needs to continue immediately:
   - `--title`: 3–8 word task title
   - `--done`: 1–4 short bullets of completed work
   - `--next`: 1–4 concrete next steps (exact files, tests, commands)
   - `--prompt`: 2–6 sentences of instructions and key constraints
2. **Never include secrets, API keys, tokens, cookies, or private credentials.** `pockd-handoff` scans and refuses secrets automatically (exit 6); if it refuses, remove the secret or ask the user before passing `--redact`.
3. Match `--agent` to what the user wants on the phone (`claude`, `codex`, `agy`, `gemini`, or `shell`; default `claude`).

## 4. Render the QR cleanly inside the console

`pockd-handoff` renders a compact centered console card directly inside the terminal — automatically using pixel-perfect inline PNG graphics in **iTerm2 / WezTerm** (OSC 1337) and **Ghostty / Kitty** (Kitty Graphics Protocol), or centered half-blocks everywhere else.

- **In a direct terminal (preferred — stays right inside the console, no popup window):**
  - **Auto mode (clean -> Mode A, dirty/session -> Mode B):**
    ```sh
    pockd-handoff auto \
      --repo-dir . \
      --agent claude \
      --title "Short task title" \
      --done "Finished step A" \
      --next "Verify step B and run check.sh" \
      --prompt "Continue from current state..."
    ```
  - **Offline brief (Mode A):**
    ```sh
    pockd-handoff brief \
      --repo-dir . \
      --agent claude \
      --title "Short task title" \
      --done "Finished step A" \
      --next "Verify step B and run check.sh" \
      --prompt "Continue from commit abc123..."
    ```
  - **Wi-Fi bundle with diff + Claude transcript (Mode B):**
    ```sh
    pockd-handoff send \
      --repo-dir . \
      --agent claude \
      --diff \
      --session latest \
      --title "Short task title" \
      --prompt "Apply the diff and finish the remaining test." \
      --ttl 90
    ```
    Note: `send` prints the inline QR card plus a single-line live countdown underneath, waits up to `--ttl` seconds for the phone to fetch once, and exits automatically.

- **Inside an AI coding agent chat (piped tool output):**
  1. **Default (inline console QR in your reply):** run `pockd-handoff brief ... --qr-style plain` (zero ANSI escapes; emits pure UTF-8 half-blocks with a bright white quiet zone on dark terminals) and display the QR inside a fenced ` ```text ` block directly in your reply so the user can scan straight off the console without a Preview window popping up.
  2. **Fallback (`--open`):** use `--open` (opens a private `0600` PNG in Preview) only when running Mode B `send` (which blocks until scanned), when the terminal pane is too narrow for the QR columns, or when the user asks for an external image window.

- **First-time laptop pairing** (recommended — gives a green *Verified sender* banner and 1-tap apply on the phone):
  ```sh
  pockd-handoff pair --label "$(hostname -s)"
  ```

## 5. Bringing work back from the phone

- If the user committed and pushed from the phone, pull the branch normally with `git fetch` / `git checkout`.
- If the user copied a `PKD1:` / `PKD1B:` brief or `pockd-handoff://v1/bundle?...` pointer from pockd's **Copy** button, import it on the laptop with:
  ```sh
  pockd-handoff import --clipboard --repo-dir .
  ```
  Or pass the string directly as an argument to `pockd-handoff import "<payload>"`.
