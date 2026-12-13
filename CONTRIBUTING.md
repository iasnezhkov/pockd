# Contributing to pockd

Thanks for taking the time to contribute to pockd.

## Before You Start

1. Read [SECURITY.md](SECURITY.md) and [docs/PROTOCOL.md](docs/PROTOCOL.md) so changes preserve the wire protocol, namespace isolation guarantees, and fail-closed verification rules.
2. During iterative work, run the fast diff-aware check:
   ```bash
   bash check.sh --changed
   ```
   Before opening a pull request, run the full 5-stage device-free verification suite:
   ```bash
   bash check.sh
   ```
   This runs:
   - Rust daemon `rustfmt`, `clippy`, unit tests, and live integration tests (via `cargo nextest` when installed)
   - Android arm64 NDK cross-build + 16 KB `PT_LOAD` alignment check (required in full mode unless `--skip-ndk` or `--fast` is passed; reads `POCKD_NDK_ROOT`, `ANDROID_NDK_LATEST_HOME`, `ANDROID_NDK_HOME`, or `ANDROID_HOME/ndk`)
   - Parallel Python rootfs builder, bridge helper, handoff, and `tools/` tests
   - Android Kotlin unit tests, lint, and debug APK assembly
   - Shell syntax checks (`bash -n`), `install.sh` pipe smoke test, and WebUSB installer Node tests
   - Repository hygiene and leak checks

## Code Guidelines

- Keep code clean, self-explanatory, and covered by automated tests for every bug fix or protocol change.
- Include SPDX headers (`SPDX-FileCopyrightText` and `SPDX-License-Identifier: Apache-2.0`) on new source files.
- Keep `daemon/`, `app/`, `rootfs/`, `install.sh`, and `web-installer/` device-agnostic. Device-specific ROM integration notes belong under `rom-integration/` and `docs/ROM-INTEGRATION.md`.
- Never commit signing keystores, pairing tokens, `local.properties`, rootfs images, benchmark output under `bench-out/`, or personal paths.

## Measuring Battery and Thermal Behaviour

`tools/battery-bench.py` runs a repeatable 3-phase (`baseline`, `idle`, `active`) benchmark over `adb` against a rooted device. Measurement is read-only: the harness issues no activity, key, display, or configuration commands, asserts `mWakefulness` is `Asleep` or `Dozing` before every sample, and hard-aborts if a charger appears, the device reboots, or the battery level rises. Start with `tools/battery-bench.py --dry-run` to print the plan and every command it would run, then drop `--dry-run` for a real run; reports land in `bench-out/` as Markdown and JSON with a verbatim caveats block. Compare `idle` and `active` against `baseline`, never in isolation.

## Branching and Release Flow

- `main` always stays at the last verified stable release. Never push release-candidate commits directly to `main`.
- Develop features and fixes on `feat/*`, `fix/*`, or a short-lived `release/X.Y.Z` branch.
- Before pushing `release/X.Y.Z` or cutting a `vX.Y.Z-rcN` pre-release tag, squash intermediate WIP/review/polish commits into clean, self-contained commits (without internal task tracker IDs or review-churn messages).
- Tag and verify `vX.Y.Z-rcN` pre-releases from `release/X.Y.Z` (RC tags publish directly as GitHub Pre-releases for opt-in testing; final `vX.Y.Z` tags create a Draft Release until verified).
- Once verified on hardware, open a pull request from `release/X.Y.Z` to `main` with green CI, squash-merge into `main`, cut the final `vX.Y.Z` tag on `main`, and delete the release branch.

## Reporting Security Issues

Please do **not** open a public GitHub issue for security vulnerabilities in the root daemon, pairing protocol, or installers. Follow the disclosure process in [SECURITY.md](SECURITY.md).
