# Contributing to pockd

Thanks for taking the time to contribute to pockd.

## Before You Start

1. Read [SECURITY.md](SECURITY.md) and [docs/PROTOCOL.md](docs/PROTOCOL.md) so changes preserve the wire protocol, namespace isolation guarantees, and fail-closed verification rules.
2. Run the full device-free verification suite locally before opening a pull request:
   ```bash
   bash check.sh
   ```
   This runs:
   - C++20 daemon unit and live integration tests under ASan + UBSan
   - Android arm64 NDK cross-build + 16 KB `PT_LOAD` alignment check (when `POCKD_NDK_ROOT` / `ANDROID_NDK_HOME` is available)
   - Python rootfs builder and bridge helper tests
   - Android Kotlin unit tests, lint, and debug APK assembly
   - Shell syntax checks (`bash -n`), `install.sh` pipe smoke test, and WebUSB installer Node tests
   - Repository hygiene and leak checks

## Code Guidelines

- Keep code clean, self-explanatory, and covered by automated tests for every bug fix or protocol change.
- Include SPDX headers (`SPDX-FileCopyrightText` and `SPDX-License-Identifier: Apache-2.0`) on new source files.
- Keep `daemon/`, `app/`, `rootfs/`, `install.sh`, and `web-installer/` device-agnostic. Device-specific ROM integration notes belong under `rom-integration/` and `docs/ROM-INTEGRATION.md`.
- Never commit signing keystores, pairing tokens, `local.properties`, rootfs images, or personal paths.

## Reporting Security Issues

Please do **not** open a public GitHub issue for security vulnerabilities in the root daemon, pairing protocol, or installers. Follow the disclosure process in [SECURITY.md](SECURITY.md).
