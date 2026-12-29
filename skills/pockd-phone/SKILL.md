---
name: pockd-phone
description: Safely interact with the host Android device from inside the pockd Linux container using the policy-enforced pockd-phone CLI (device telemetry, rich notifications, draft-only intents, chats, UI automation, maps, and location under explicit owner leases).
---

# pockd Phone Control (`pockd-phone`)

Use `pockd-phone` on `PATH` (`/usr/local/bin/pockd-phone`) to read device telemetry or perform owner-approved Android actions. All calls are enforced by the host Rust PEP daemon (default-deny, explicit leases, `SO_PEERCRED` caller verification, tamper-evident audit log, and instant Kill Switch).

## 1. Check status & enabled capabilities

```sh
pockd-phone status
pockd-phone ops
```

- If `E_DISABLED` is returned, ask the user to enable **Phone Control** in `pockd` -> **Controls** -> **Container**.
- Never try to bypass leases, read Tier-4 apps (banks, wallets, password managers, 2FA, Settings, or `pockd` itself), or probe forbidden packages (3 Tier-4 denials trigger the circuit breaker and revoke all leases).

## 2. Tier 0 telemetry (read-only)

```sh
pockd-phone state
pockd-phone battery
pockd-phone network
pockd-phone volume
```

## 3. Tier 2 reversible & draft-only actions

```sh
pockd-phone notify "Build done" --body "All tests green" --priority high
pockd-phone media toggle
pockd-phone torch on
pockd-phone open-intent "geo:0,0?q=coffee+near+me" --action geo
pockd-phone open-intent "https://nonbiri.dev" --action view
pockd-phone open-intent "tel:+15550100" --action dial
pockd-phone open-intent "mailto:team@example.com" --action sendto --subject "Update" --body "Draft text"
```

## 4. Notifications & Chats (Tier 1 read, Tier 3 reply)

Requires an active `notify` / `chat` lease with allow-listed messenger packages and Android Notification Access enabled for `pockd`. All returned notification/chat strings are marked `untrusted_source: true` and deterministically scrubbed in the host Rust PEP (OTP/2FA codes, Luhn card numbers, JWTs, API keys, PEM keys) before reaching the container.

```sh
pockd-phone notify-list --limit 20
pockd-phone chat list --package org.telegram.messenger
pockd-phone chat read org.telegram.messenger "<conversation_id>" --limit 20
pockd-phone chat reply org.telegram.messenger "<conversation_id>" "On my way"
pockd-phone chat reply org.telegram.messenger "<conversation_id>" "Got it" --auto
```

- **Draft-first by default:** `chat reply` asks for explicit owner approval unless `--auto` is passed AND an active scoped auto-reply lease matches the exact `(package, conversation_id)` with remaining message budget.
- **Taint Latch:** Reading untrusted notifications/chats arms a session taint latch. Cross-app or cross-conversation `--auto` replies are hard-blocked (`E_CROSS_APP_TAINT`), and draft replies or outbound intents escalate to owner approval with a prompt-injection warning.

## 5. Safe UI Automation & Batch Python DSL (Tier 1–3)

Requires an active `ui` lease with explicit allow-listed target packages and Android Accessibility Service enabled for `pockd`. While a UI lease is active, a high-contrast perimeter border is displayed and pressing Volume/Power immediately triggers the Kill Switch.

- Every `ui.tap`, `ui.swipe`, and `ui.type` MUST bind the `(expected_package, window_generation)` returned by a fresh `ui.tree` snapshot (`E_TOCTOU_WINDOW_CHANGED` / `E_TOCTOU_STALE` on mismatch).
- `FLAG_SECURE` windows, lockscreen, Tier-4 apps, password/sensitive fields (`[MASKED]`), and `pockd`'s own approval UI (`E_APPROVAL_ACTIVE`) are blocked fail-closed.
- Payment/booking/irreversible controls escalate automatically to `BiometricPrompt` + Keystore ECDSA (`validity=0s`) owner approval.
- Prefer a single batch Python heredoc (`pockd-phone <<'PY'`) for multi-step UI navigation to save round-trips and filter large lists in Python before returning results to the LLM. Optional persistent helpers in `~/agent-workspace/agent_helpers.py` are auto-loaded as `helpers`.

```sh
pockd-phone <<'PY'
open_app("com.booking")
wait_for("Search", timeout_sec=10)
tap_text("Search")
shot = screenshot(fmt="png", max_width=720)
print(json.dumps({"screenshot": shot.get("data", {}).get("path")}))
PY
```

## 6. Location, Maps, Booking & AppFunctions (Phase 4)

- **Location Lease:** `pockd-phone location --precision coarse` (default ~1 km grid; `--precision fine` requires an explicit fine-precision Location Lease).
- **Google Maps recipe:** prefer draft `geo:` Intent (`pockd-phone open-intent "geo:0,0?q=ramen" --action geo`) or `workflows.maps_search("ramen", near_location=True)` + `workflows.maps_extract_places(screen()["data"], min_rating=4.3)` inside `pockd-phone <<'PY'` so results are filtered client-side before returning to the LLM.
- **Booking.com recipe:** use `workflows.booking_search_and_compare(...)` (or Playwright headless browser inside the Linux container for pure web price comparison when signed-in Genius rates are not needed). Both native helpers and the PEP enforce a **hard stop before payment or booking confirmation** (`E_PAYMENT_HARD_STOP` / biometric gate).
- **Android 16–17 AppFunctions:** `pockd-phone appfunction list` / `appfunction execute <pkg> <id>` queries the `PhoneActionProvider` layer when supported by the OS.

## 7. Optional thin stdio MCP adapter (`pockd-phone mcp`)

For clients that prefer MCP over CLI (e.g., Claude Code / Gemini CLI / OpenCode MCP config), point stdio MCP at `pockd-phone mcp`. It exposes 7 coarse domain tools (`<1,500` tokens total), emits `notifications/progress` every 5 s while awaiting approval, returns a `PENDING_APPROVAL` claim ticket before client timeouts, and returns compact JSON screenshot paths unless `include_image: true` is requested.

## 8. Async approval tickets (`--async` / `wait`)

For operations requiring human approval (such as `pockd-phone clipboard` or draft `chat reply`), use `--async` to get a `pending_approval` claim ticket immediately (exit code `8`), then block with `pockd-phone wait <id>`:

```sh
TICKET=$(pockd-phone --async clipboard | jq -r '.id')
pockd-phone wait "$TICKET" --timeout 120
```
