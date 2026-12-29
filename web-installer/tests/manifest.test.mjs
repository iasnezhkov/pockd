// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  PINNED_RELEASE_PUBKEY_HEX,
  classifyLocalFiles,
  detectCompression,
  fetchManifest,
  parseDaemonUpdateSigManifest,
  parseSha256Sums,
  peekZstdContentSize,
  resolveArtifactPlan,
  validateManifest,
  validateReleaseCatalog,
  verifyDaemonSignatureManifest,
  verifyDetachedFileSignature,
} from '../src/manifest.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

function makeFile(name, content) {
  const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : new Uint8Array(content);
  return {
    name,
    size: bytes.byteLength,
    async text() {
      return new TextDecoder().decode(bytes);
    },
    slice(start = 0, end = bytes.byteLength) {
      const sub = bytes.subarray(start, end);
      return {
        size: sub.byteLength,
        async arrayBuffer() {
          return sub.buffer.slice(sub.byteOffset, sub.byteOffset + sub.byteLength);
        },
      };
    },
  };
}

test('manifest.example.json validates cleanly and rejects unsafe URLs, bad SHA-256, and .xz compression', async () => {
  const rawText = await fs.readFile(path.join(ROOT, 'manifest.example.json'), 'utf8');
  const raw = JSON.parse(rawText);
  const manifest = validateManifest(raw);
  assert.equal(manifest.version, 'v0.1.0');
  assert.equal(manifest.assets.apk.filename, 'pockd-v0.1.0.apk');
  assert.equal(manifest.assets.rootfs_debian.compression, 'zstd');
  assert.equal(manifest.assets.rootfs_alpine.compression, 'zstd');
  assert.equal(manifest.warnings.length, 0);

  const catalogRaw = JSON.parse(await fs.readFile(path.join(ROOT, 'releases.example.json'), 'utf8'));
  const catalog = validateReleaseCatalog(catalogRaw);
  assert.equal(catalog.latest, 'v0.1.0');
  assert.equal(catalog.releases.length, 1);
  assert.equal(catalog.releases[0].manifestUrl, 'https://dl.nonbiri.dev/pockd/v0.1.0/manifest.json');

  const ghManifest = structuredClone(raw);
  ghManifest.assets.apk.url = 'https://github.com/iasnezhkov/pockd/releases/download/v1.0.0/pockd-v1.0.0.apk';
  const withWarn = validateManifest(ghManifest);
  assert.equal(withWarn.warnings.length, 1);
  assert.match(withWarn.warnings[0], /CORS/i);

  const withSig = structuredClone(raw);
  withSig.assets.daemon_sig = {
    filename: 'pockd-arm64.sig',
    url: 'https://dl.nonbiri.dev/pockd/v0.1.0/pockd-arm64.sig',
    sha256: 'd'.repeat(64),
    raw_bytes: 231,
  };
  const parsedWithSig = validateManifest(withSig);
  assert.equal(parsedWithSig.assets.daemon_sig.filename, 'pockd-arm64.sig');

  const badUrl = structuredClone(raw);
  badUrl.assets.apk.url = 'http://evil.example/pockd.apk';
  assert.throws(() => validateManifest(badUrl), /Disallowed asset URL scheme/);

  const protoRelUrl = structuredClone(raw);
  protoRelUrl.assets.apk.url = '//evil.example/pockd.apk';
  assert.throws(() => validateManifest(protoRelUrl), /protocol-relative/i);

  const untrustedOrigin = structuredClone(raw);
  untrustedOrigin.assets.apk.url = 'https://evil.example/pockd-v0.1.0.apk';
  assert.throws(() => validateManifest(untrustedOrigin), (err) => err.code === 'UNTRUSTED_ORIGIN');
  assert.equal(validateManifest(untrustedOrigin, { allowCustomOrigin: true }).assets.apk.url, 'https://evil.example/pockd-v0.1.0.apk');

  const dotVer = structuredClone(raw);
  dotVer.version = '..';
  assert.throws(() => validateManifest(dotVer), /invalid version/i);

  const withRawSha = structuredClone(raw);
  withRawSha.assets.rootfs_debian.raw_sha256 = 'e'.repeat(64);
  const parsedRawSha = validateManifest(withRawSha);
  assert.equal(parsedRawSha.assets.rootfs_debian.rawSha256, 'e'.repeat(64));

  const badRawSha = structuredClone(raw);
  badRawSha.assets.rootfs_debian.raw_sha256 = 'not-hex';
  assert.throws(() => validateManifest(badRawSha), /invalid raw_sha256/i);

  const badSha = structuredClone(raw);
  badSha.assets.daemon.sha256 = 'not-a-sha';
  assert.throws(() => validateManifest(badSha), /invalid SHA-256/i);

  const badSize = structuredClone(raw);
  badSize.assets.daemon.raw_bytes = 0;
  assert.throws(() => validateManifest(badSize), /positive integer/);

  const badComp = structuredClone(raw);
  badComp.assets.rootfs_debian.filename = 'rootfs-debian-arm64.img.xz';
  badComp.assets.rootfs_debian.compression = 'xz';
  assert.throws(() => validateManifest(badComp), /unsupported compression/i);

  assert.equal(detectCompression('rootfs.img'), 'none');
  assert.equal(detectCompression('rootfs.img.gz'), 'gzip');
  assert.equal(detectCompression('rootfs.img.zst'), 'zstd');
  assert.equal(detectCompression('rootfs.img.xz'), 'xz');
});

test('fetchManifest reports CORS/network errors cleanly with local fallback guidance', async () => {
  await assert.rejects(
    fetchManifest('https://dl.nonbiri.dev/pockd/manifest.json', {
      async fetchImpl() {
        throw new TypeError('Failed to fetch');
      },
    }),
    (err) => err.code === 'CORS_OR_NETWORK' && /drop local files/i.test(err.message),
  );

  await assert.rejects(
    fetchManifest('https://dl.nonbiri.dev/pockd/manifest.json', {
      async fetchImpl() {
        return { ok: false, status: 404 };
      },
    }),
    (err) => err.code === 'HTTP_ERROR' && /HTTP 404/.test(err.message),
  );
});

test('local file classifier, SHA256SUMS parser, and artifact plan prioritize local files over manifest', async () => {
  const shaA = 'a'.repeat(64);
  const shaB = 'b'.repeat(64);
  const shaC = 'c'.repeat(64);
  const sums = parseSha256Sums([
    `${shaA}  dist/pockd-v1.0.0.apk`,
    `${shaB} *pockd-arm64`,
    `${shaC}  rootfs-alpine-arm64.img.gz`,
  ].join('\n'));
  assert.equal(sums.get('pockd-v1.0.0.apk'), shaA);
  assert.equal(sums.get('pockd-arm64'), shaB);
  assert.equal(sums.get('rootfs-alpine-arm64.img.gz'), shaC);
  assert.throws(() => parseSha256Sums('badline'), /Malformed SHA256SUMS/);

  const classified = classifyLocalFiles([
    makeFile('pockd-v1.0.0.apk', 'apk-bytes'),
    makeFile('pockd-arm64', 'elf-bytes'),
    makeFile('pockd-arm64.sig', 'sig-bytes'),
    makeFile('rootfs-alpine-arm64.img.gz', 'gz-bytes'),
    makeFile('rootfs-old.img.xz', 'xz-bytes'),
    makeFile('empty.apk', ''),
    makeFile('SHA256SUMS', ''),
  ]);
  assert.equal(classified.apk.name, 'pockd-v1.0.0.apk');
  assert.equal(classified.daemon.name, 'pockd-arm64');
  assert.ok(classified.ignored.includes('pockd-arm64.sig'));
  assert.equal(classified.rootfs.filename, 'rootfs-alpine-arm64.img.gz');
  assert.equal(classified.rootfs.compression, 'gzip');
  assert.equal(classified.rootfs.inferredDistro, 'alpine');
  assert.equal(classified.warnings.length, 2);
  assert.match(classified.warnings[0], /\.xz/);
  assert.match(classified.warnings[1], /empty 0-byte/i);

  const zstFcs4 = Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0x00, 0x00, 0x00, 0xc0]);
  assert.equal(await peekZstdContentSize(makeFile('debian.img.zst', zstFcs4)), 3 * 1024 * 1024 * 1024);
  const zstFcs2 = Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x00, 0xff]);
  assert.equal(await peekZstdContentSize(makeFile('small.img.zst', zstFcs2)), 65536);
  const zstStreamed = Buffer.from('KLUv/QRoTQAACAABAPx/HQgBpBVX8Q==', 'base64');
  assert.equal(await peekZstdContentSize(makeFile('streamed.img.zst', zstStreamed)), null);
  assert.equal(await peekZstdContentSize(makeFile('bad.img.zst', Buffer.from([1, 2, 3, 4, 5, 6]))), null);

  const plan = resolveArtifactPlan({
    localFiles: classified,
    localChecksums: sums,
    distro: 'alpine',
    rootfsMode: 'install',
  });
  assert.equal(plan.apk.kind, 'local');
  assert.equal(plan.apk.expectedSha256, shaA);
  assert.equal(plan.daemon.expectedSha256, shaB);
  assert.equal(plan.rootfs.expectedSha256, shaC);
  assert.equal(plan.rootfs.compression, 'gzip');
});

test('pinned Ed25519 key matches Rust daemon and WebCrypto verifies daemon_sig and detached file signatures', async () => {
  const selfUpdateRs = await fs.readFile(
    path.resolve(ROOT, '..', 'daemon', 'crates', 'pockd-crypto', 'src', 'self_update.rs'),
    'utf8',
  );
  assert.ok(selfUpdateRs.includes(PINNED_RELEASE_PUBKEY_HEX));

  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const pubHex = spkiDer.subarray(spkiDer.length - 32).toString('hex');

  const daemonBytes = Buffer.from('\x7fELF-signed-daemon');
  const shaHex = crypto.createHash('sha256').update(daemonBytes).digest('hex');
  const payloadText = [
    'pockd-daemon-update-v1',
    'version=0.5.0',
    'arch=arm64',
    `size=${daemonBytes.length}`,
    `sha256=${shaHex}`,
    '',
  ].join('\n');
  const sigBytes = crypto.sign(null, Buffer.from(payloadText, 'ascii'), privateKey);
  const sigManifest = `${payloadText}sig=${sigBytes.toString('hex')}\n`;

  const parsed = parseDaemonUpdateSigManifest(sigManifest);
  assert.equal(parsed.version, '0.5.0');
  assert.equal(parsed.sha256, shaHex);

  const verified = await verifyDaemonSignatureManifest(sigManifest, {
    expectedSha256: shaHex,
    expectedSize: daemonBytes.length,
    expectedArch: 'arm64',
    pubkeyHex: pubHex,
  });
  assert.equal(verified.version, '0.5.0');

  await assert.rejects(
    verifyDaemonSignatureManifest(sigManifest, {
      expectedSha256: shaHex,
      expectedSize: daemonBytes.length,
      expectedArch: 'arm64',
      pubkeyHex: PINNED_RELEASE_PUBKEY_HEX,
    }),
    (err) => err.code === 'DAEMON_SIGNATURE_INVALID',
  );

  await assert.rejects(
    verifyDaemonSignatureManifest(sigManifest, {
      expectedSha256: '0'.repeat(64),
      expectedSize: daemonBytes.length,
      expectedArch: 'arm64',
      pubkeyHex: pubHex,
    }),
    (err) => err.code === 'DAEMON_SIGNATURE_INVALID',
  );

  const sumsBytes = Buffer.from(`${shaHex}  pockd-arm64\n`, 'utf8');
  const detachedSig = crypto.sign(null, sumsBytes, privateKey);
  assert.equal(await verifyDetachedFileSignature(sumsBytes, detachedSig, { pubkeyHex: pubHex }), true);
  const badDetached = Buffer.from(detachedSig);
  badDetached[0] ^= 0xff;
  await assert.rejects(
    verifyDetachedFileSignature(sumsBytes, badDetached, { pubkeyHex: pubHex }),
    (err) => err.code === 'SIGNATURE_INVALID',
  );
});
