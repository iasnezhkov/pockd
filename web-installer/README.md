# pockd WebUSB Browser Installer

Zero-backend, zero-build ES-module static browser installer for **pockd**, hosted at `https://nonbiri.dev/pockd` (Astro static public modules under strict CSP) and runnable on any static HTTPS host.

## Features

- **Pure static ES modules:** No runtime bundler, no CDN scripts, and no `node_modules` required to preview or publish. Runs under strict CSP (`script-src 'self'; style-src 'self'; connect-src 'self' https://dl.nonbiri.dev`, `Permissions-Policy: usb=(self)`).
- **1-to-1 parity with `install.sh`:** Uses the same device paths (`/data/local/tmp/pockd`, `/data/misc/pockd/rootfs.img`, `/data/local/tmp/pockd.token`, `/data/media/0/Linux`), loopback port `47351`, `AUTH`/`PING`/`STATUS` verification over native ADB `tcp:47351`, and `PairTokenReceiver` broadcast without ever invoking `am start`.
- **Both `su -c` / `su 0` and `adb root`:** Probes `su -c` and `su 0` (Magisk, KernelSU, APatch) before requesting `root:` so rooted user builds do not drop USB unnecessarily. On userdebug builds (such as LineageOS), handles `root:` restart and serial-matched USB reconnect cleanly.
- **Version picker & Update mode:** Automatically fetches `releases.json` from `https://dl.nonbiri.dev/pockd/` (falling back to `manifest.json`), detects installed app and daemon versions on the connected phone, and keeps existing `/data/misc/pockd/rootfs.img` untouched on updates.
- **Bounded-memory streaming rootfs:** Streams `.img`, `.img.gz` (native `DecompressionStream("gzip")`), and `.img.zst` (bounded-window RFC 8878 streaming decoder) with incremental SHA-256 verification and decompression-bomb byte caps into `/data/local/tmp/pockd-stage-rootfs.img.part`, checks `/data` free space (`staged + existing + 512 MiB`), and atomically promotes only after SHA-256 passes.
- **Offline fallback:** Always provides local file drop (APK, `pockd-arm64`, rootfs image, and optional `SHA256SUMS`) for air-gapped or pre-release installs.

## Local Preview

```bash
python3 web-installer/serve.py
```

Open `http://127.0.0.1:8788/` in a desktop Chromium browser (Chrome, Edge, or Brave). Run `adb kill-server` before connecting if host `adb` is active.

## Automated Tests

```bash
node --test web-installer/tests/*.test.mjs
```

## Hosting

- **Astro (`nonbiri.dev/pockd`):** Copy only `src/*.mjs` into `public/pockd-installer/`. Styling lives in the site's stylesheet (`src/styles/fresh.css`); do not copy `styles.css` into Astro.
- **Static HTTPS host:** Serve `index.html`, `styles.css`, and `src/` from any HTTPS static host.
- **Artifact mirror:** Mirror release assets along with `manifest.json` and `releases.json` on a CORS-enabled origin such as `https://dl.nonbiri.dev/pockd/` because GitHub Release download redirects omit `Access-Control-Allow-Origin`. See `manifest.example.json` and `releases.example.json` for schemas.
