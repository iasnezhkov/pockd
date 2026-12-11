# Third-Party Notices

pockd is licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)).
The repository bundles or incorporates the following third-party components:

## MesloLGS Nerd Font Mono

- **Bundled file:** `app/src/main/assets/fonts/MesloLGSNerdFontMono-Regular.ttf`
- **Upstream project:** Nerd Fonts (`https://github.com/ryanoasis/nerd-fonts`) patching Meslo LG (`https://github.com/andreberg/Meslo-Font`)
- **Licenses:**
  - Base font Meslo LG: Apache License 2.0
  - Nerd Fonts patch scripts and Powerline / Octicons / Devicons / Codicons glyphs: MIT License
  - Font Awesome glyphs: SIL OFL 1.1 / CC-BY-4.0
  - Material Design Icons / Weather Icons / Seti-UI glyphs: SIL OFL 1.1 / MIT

## Gradle Wrapper

- **Bundled files:** `gradlew`, `gradlew.bat`, `gradle/wrapper/gradle-wrapper.jar`, `gradle/wrapper/gradle-wrapper.properties`
- **Upstream project:** Gradle (`https://gradle.org/`)
- **License:** Apache License 2.0

## AndroidX / Jetpack Compose / Kotlin / Material Components / CameraX

- **Source:** Resolved at build time via `gradle/libs.versions.toml` from Google Maven and Maven Central
- **License:** Apache License 2.0

## ZXing Core

- **Source:** `com.google.zxing:core`, resolved at build time via `gradle/libs.versions.toml` from Maven Central
- **Upstream project:** ZXing (`https://github.com/zxing/zxing`)
- **License:** Apache License 2.0
- **Note:** Pure Java, reflection-free, with no Google Play Services or ML Kit dependency. It is used for the offline QR handoff scanner and display sheet (see [docs/HANDOFF.md](docs/HANDOFF.md)); the Python side has its own dependency-free encoder in `rootfs/bin/pockd_qr.py`.

## Rust Daemon Crates

- **Source:** Resolved at build time via `daemon/Cargo.toml` and `daemon/Cargo.lock` from crates.io (`ed25519-dalek`, `sha2`, `hmac`, `subtle`, `getrandom`, `libc`, and their transitive crates)
- **Licenses:** Dual-licensed under Apache License 2.0 / MIT (and BSD-3-Clause for `ed25519-dalek`, `curve25519-dalek`, and `subtle`)

## Container Base Images (Built at Release Time)

Prebuilt rootfs images distributed in GitHub Releases and on `dl.nonbiri.dev` are assembled from upstream Debian (`debian:trixie-slim`) or Alpine Linux (`alpine:3.22`) packages. Each package retains its upstream license; the complete installed package manifest is recorded inside the image at `/etc/pockd-packages.txt`.
