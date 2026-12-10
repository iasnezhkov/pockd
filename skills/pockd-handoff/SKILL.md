---
name: pockd-handoff
description: Hand off the active coding session from a laptop to the pockd Android Linux container via QR code (offline brief or 1-second encrypted Wi-Fi bundle with diff and transcript), pair a laptop with pockd, or import a handoff back from the phone. Use whenever the user asks to move, transfer, or hand off a session to their phone or pockd, or bring work back from pockd.
---

# pockd Session Handoff

Use the standalone `pockd-handoff` CLI (`~/.local/bin/pockd-handoff` or `pockd-handoff.pyz` on `PATH`) to move the current task between this computer and the user's phone running **pockd**.

## 1. Check that `pockd-handoff` is installed

Run `command -v pockd-handoff` first. If it is missing, tell the user the exact one-line verified installer from GitHub Releases and stop — do not clone repos or install packages silently:

```sh
curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install-handoff.sh | bash
```

## 2. Choose the right handoff mode

Pick the mode that matches the current workspace state:

- **Mode A — Offline QR brief (`pockd-handoff brief`):**
  Use when the working tree is clean (or changes are already pushed), or when the user is leaving Wi-Fi immediately. The entire signed brief fits inside one offline QR code (`PKD1:...`), zero network required.
- **Mode B — One-shot Wi-Fi bundle (`pockd-handoff send`):**
  Use when the user has **uncommitted local changes** (`--diff` or `--staged`) or wants the recent **Claude Code transcript** (`--session latest`) moved along with the brief over local Wi-Fi. One-shot AES-256-GCM over ephemeral local HTTP; URL burns after a single fetch or TTL expiry.

## 3. Craft a crisp, secret-free brief

Before running `pockd-handoff`:
1. Summarize only what the agent on the phone needs to continue immediately:
   - `--title`: 3–8 word task title
   - `--done`: 1–4 short bullets of completed work
   - `--next`: 1–4 concrete next steps (exact files, tests, commands)
   - `--prompt`: 2–6 sentences of instructions and key constraints
2. **Never include secrets, API keys, tokens, cookies, or private credentials.** `pockd-handoff` scans and refuses secrets automatically (exit 6); if it refuses, remove the secret or ask the user before passing `--redact`.
3. Match `--agent` to what the user wants on the phone (`claude`, `codex`, `agy`, `gemini`, or `shell`; default `claude`).

## 4. Render the QR cleanly (`--open` on macOS/desktop)

Agent terminal panes often wrap or strip ANSI half-block QR codes. Prefer **`--open`**, which writes a private `0600` PNG and opens it directly in Preview / the system image viewer so the user can scan it immediately:

- **Offline brief:**
  ```sh
  pockd-handoff brief \
    --repo-dir . \
    --agent claude \
    --title "Short task title" \
    --done "Finished step A" \
    --next "Verify step B and run check.sh" \
    --prompt "Continue from commit abc123..." \
    --open
  ```
- **Wi-Fi bundle with diff + Claude transcript:**
  ```sh
  pockd-handoff send \
    --repo-dir . \
    --agent claude \
    --diff \
    --session latest \
    --title "Short task title" \
    --prompt "Apply the diff and finish the remaining test." \
    --ttl 90 \
    --open
  ```
  Note: `send` serves once and waits up to `--ttl` seconds for the phone to fetch the bundle, then exits automatically.

- **First-time laptop pairing** (optional — gives a green *Verified sender* banner on the phone):
  ```sh
  pockd-handoff pair --label "$(hostname -s)" --open
  ```

## 5. Bringing work back from the phone

- If the user committed and pushed from the phone, pull the branch normally with `git fetch` / `git checkout`.
- If the user copied a `PKD1:` / `PKD1B:` brief or `pockd-handoff://v1/bundle?...` pointer from pockd's **Copy** button, import it on the laptop with:
  ```sh
  pockd-handoff import --clipboard --repo-dir .
  ```
  Or pass the string directly as an argument to `pockd-handoff import "<payload>"`.
