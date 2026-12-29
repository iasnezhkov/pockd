// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

const VERSION_RE = /^[A-Za-z0-9._+-]+$/;
const SEMVER_RE = /^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+){0,7})?$/;
const SHA256_RE = /^[0-9a-f]{64}$/i;
const SIG_HEX_RE = /^[0-9a-f]{128}$/;
const FILENAME_RE = /^[A-Za-z0-9._+-]+$/;
const ALLOWED_COMPRESSIONS = Object.freeze(new Set(['none', 'gzip', 'zstd']));
const DAEMON_SIG_HEADER = 'pockd-daemon-update-v1';

export const PINNED_RELEASE_PUBKEY_HEX =
  '32231490284849ac39addd75148f6728df1c7ec53c553310a63245cafd49fee8';

export const OFFICIAL_RELEASE_URL_PREFIXES = Object.freeze([
  'https://dl.nonbiri.dev/pockd/',
  'https://github.com/iasnezhkov/pockd/releases/download/',
]);

export class ManifestError extends Error {
  constructor(message, code = 'MANIFEST_ERROR') {
    super(message);
    this.name = 'ManifestError';
    this.code = code;
  }
}

export function detectCompression(filename) {
  const lower = String(filename ?? '').trim().toLowerCase();
  if (lower.endsWith('.zst')) {
    return 'zstd';
  }
  if (lower.endsWith('.gz')) {
    return 'gzip';
  }
  if (lower.endsWith('.xz')) {
    return 'xz';
  }
  return 'none';
}

export function isGithubReleaseDownloadUrl(urlStr) {
  try {
    const parsed = new URL(urlStr);
    return parsed.hostname === 'github.com' && parsed.pathname.includes('/releases/download/');
  } catch {
    return false;
  }
}

export function isOfficialReleaseUrl(urlStr) {
  return OFFICIAL_RELEASE_URL_PREFIXES.some((prefix) => String(urlStr).startsWith(prefix));
}

export function validateAssetUrl(rawUrl, baseUrl = '', { allowCustomOrigin = false } = {}) {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new ManifestError('Asset URL must be a non-empty string', 'INVALID_URL');
  }
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('//')) {
    throw new ManifestError(`Disallowed protocol-relative asset URL "${trimmed}"`, 'UNSAFE_URL');
  }
  let resolved;
  try {
    resolved = baseUrl ? new URL(trimmed, baseUrl) : new URL(trimmed);
  } catch {
    if (trimmed.startsWith('./') || (trimmed.startsWith('/') && !trimmed.startsWith('//'))) {
      return {
        url: trimmed,
        corsWarning: false,
      };
    }
    throw new ManifestError(`Invalid asset URL "${trimmed}"`, 'INVALID_URL');
  }
  const isLocalHttp =
    resolved.protocol === 'http:' &&
    (resolved.hostname === '127.0.0.1' || resolved.hostname === 'localhost');
  if (resolved.protocol !== 'https:' && !isLocalHttp) {
    throw new ManifestError(
      `Disallowed asset URL scheme "${resolved.protocol}" (only https: or localhost http: allowed)`,
      'UNSAFE_URL',
    );
  }
  const resolvedStr = resolved.toString();
  if (resolved.protocol === 'https:' && !allowCustomOrigin && !isOfficialReleaseUrl(resolvedStr)) {
    throw new ManifestError(
      `Disallowed untrusted release URL "${resolvedStr}" (expected official pockd release mirror)`,
      'UNTRUSTED_ORIGIN',
    );
  }
  return {
    url: resolvedStr,
    corsWarning: isGithubReleaseDownloadUrl(resolvedStr),
  };
}

function hexToBytes(hex, expectedBytes, label) {
  const clean = String(hex ?? '').trim().toLowerCase();
  if (clean.length !== expectedBytes * 2 || !/^[0-9a-f]+$/.test(clean)) {
    throw new ManifestError(`Invalid ${label} hex`, 'INVALID_SIGNATURE');
  }
  const out = new Uint8Array(expectedBytes);
  for (let i = 0; i < expectedBytes; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function parseDaemonUpdateSigManifest(rawText) {
  const text = String(rawText ?? '');
  if (!text.endsWith('\n')) {
    throw new ManifestError('Daemon signature manifest must end with newline', 'DAEMON_SIGNATURE_INVALID');
  }
  const lines = text.split('\n').slice(0, -1);
  if (lines.length !== 6 || lines[0] !== DAEMON_SIG_HEADER) {
    throw new ManifestError('Daemon signature manifest must have exact 6-line v1 format', 'DAEMON_SIGNATURE_INVALID');
  }
  const keys = ['version', 'arch', 'size', 'sha256', 'sig'];
  const fields = {};
  for (let i = 0; i < keys.length; i += 1) {
    const prefix = `${keys[i]}=`;
    if (!lines[i + 1].startsWith(prefix)) {
      throw new ManifestError(`Expected ${prefix} line in daemon signature manifest`, 'DAEMON_SIGNATURE_INVALID');
    }
    fields[keys[i]] = lines[i + 1].slice(prefix.length);
  }
  if (!SEMVER_RE.test(fields.version)) {
    throw new ManifestError('Invalid version in daemon signature manifest', 'DAEMON_SIGNATURE_INVALID');
  }
  if (fields.arch !== 'arm64' && fields.arch !== 'host') {
    throw new ManifestError('Invalid arch in daemon signature manifest', 'DAEMON_SIGNATURE_INVALID');
  }
  if (!/^[0-9]+$/.test(fields.size) || Number(fields.size) <= 0 || !Number.isSafeInteger(Number(fields.size))) {
    throw new ManifestError('Invalid size in daemon signature manifest', 'DAEMON_SIGNATURE_INVALID');
  }
  if (!/^[0-9a-f]{64}$/.test(fields.sha256)) {
    throw new ManifestError('Invalid sha256 in daemon signature manifest', 'DAEMON_SIGNATURE_INVALID');
  }
  if (!SIG_HEX_RE.test(fields.sig)) {
    throw new ManifestError('Invalid sig in daemon signature manifest', 'DAEMON_SIGNATURE_INVALID');
  }
  const payloadText = `${lines.slice(0, 5).join('\n')}\n`;
  return {
    version: fields.version,
    arch: fields.arch,
    size: Number(fields.size),
    sha256: fields.sha256,
    sigHex: fields.sig,
    sigBytes: hexToBytes(fields.sig, 64, 'Ed25519 signature'),
    payloadBytes: new TextEncoder().encode(payloadText),
  };
}

export async function verifyEd25519Signature(
  messageBytes,
  sigBytes,
  { pubkeyHex = PINNED_RELEASE_PUBKEY_HEX, cryptoObj = globalThis.crypto } = {},
) {
  if (!cryptoObj?.subtle) {
    throw new ManifestError('WebCrypto SubtleCrypto is unavailable for Ed25519 verification', 'NO_WEBCRYPTO');
  }
  const pubKeyBytes = hexToBytes(pubkeyHex, 32, 'Ed25519 public key');
  const sig = sigBytes instanceof Uint8Array ? sigBytes : new Uint8Array(sigBytes);
  if (sig.byteLength !== 64) {
    return false;
  }
  const msg = messageBytes instanceof Uint8Array ? messageBytes : new Uint8Array(messageBytes);
  let key;
  try {
    key = await cryptoObj.subtle.importKey('raw', pubKeyBytes, { name: 'Ed25519' }, false, ['verify']);
  } catch (err) {
    throw new ManifestError(
      `Browser/runtime WebCrypto does not support Ed25519 verification: ${err?.message || err}`,
      'ED25519_UNSUPPORTED',
    );
  }
  return Boolean(await cryptoObj.subtle.verify('Ed25519', key, sig, msg));
}

export async function verifyDaemonSignatureManifest(
  sigText,
  {
    expectedSha256,
    expectedSize = null,
    expectedArch = 'arm64',
    pubkeyHex = PINNED_RELEASE_PUBKEY_HEX,
    cryptoObj = globalThis.crypto,
  } = {},
) {
  const parsed = parseDaemonUpdateSigManifest(sigText);
  if (expectedArch && parsed.arch !== expectedArch) {
    throw new ManifestError(
      `Daemon signature arch mismatch: expected ${expectedArch}, got ${parsed.arch}`,
      'DAEMON_SIGNATURE_INVALID',
    );
  }
  if (expectedSha256 && parsed.sha256 !== String(expectedSha256).trim().toLowerCase()) {
    throw new ManifestError(
      'Daemon signature sha256 does not match the staged binary',
      'DAEMON_SIGNATURE_INVALID',
    );
  }
  if (expectedSize !== null && expectedSize !== undefined && parsed.size !== Number(expectedSize)) {
    throw new ManifestError(
      `Daemon signature size mismatch: expected ${expectedSize}, got ${parsed.size}`,
      'DAEMON_SIGNATURE_INVALID',
    );
  }
  const ok = await verifyEd25519Signature(parsed.payloadBytes, parsed.sigBytes, {
    pubkeyHex,
    cryptoObj,
  });
  if (!ok) {
    throw new ManifestError(
      'Daemon Ed25519 signature verification failed against the pinned release key',
      'DAEMON_SIGNATURE_INVALID',
    );
  }
  return parsed;
}

export async function verifyDetachedFileSignature(
  fileBytes,
  sigBytes,
  { pubkeyHex = PINNED_RELEASE_PUBKEY_HEX, cryptoObj = globalThis.crypto } = {},
) {
  const ok = await verifyEd25519Signature(fileBytes, sigBytes, { pubkeyHex, cryptoObj });
  if (!ok) {
    throw new ManifestError(
      'Detached Ed25519 signature verification failed against the pinned release key',
      'SIGNATURE_INVALID',
    );
  }
  return true;
}

function validatePositiveInt(value, fieldName) {
  if (!Number.isInteger(value) || value <= 0) {
    throw new ManifestError(`Manifest field "${fieldName}" must be a positive integer`, 'INVALID_SIZE');
  }
  return value;
}

function validateAssetEntry(
  key,
  entry,
  { baseUrl = '', allowCompression = false, allowCustomOrigin = false } = {},
) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    throw new ManifestError(`Manifest asset "${key}" must be an object`, 'INVALID_ASSET');
  }
  const filename = String(entry.filename ?? '').trim();
  if (!filename || filename === '.' || filename === '..' || !FILENAME_RE.test(filename)) {
    throw new ManifestError(`Manifest asset "${key}" has invalid filename "${filename}"`, 'INVALID_FILENAME');
  }
  const { url, corsWarning } = validateAssetUrl(entry.url, baseUrl, { allowCustomOrigin });
  const shaRaw = String(entry.sha256 ?? '').trim();
  if (!SHA256_RE.test(shaRaw)) {
    throw new ManifestError(`Manifest asset "${key}" has invalid SHA-256 "${shaRaw}"`, 'INVALID_SHA256');
  }
  let rawSha256 = null;
  if (entry.raw_sha256 !== undefined && entry.raw_sha256 !== null && String(entry.raw_sha256).trim() !== '') {
    const rawShaStr = String(entry.raw_sha256).trim();
    if (!SHA256_RE.test(rawShaStr)) {
      throw new ManifestError(`Manifest asset "${key}" has invalid raw_sha256 "${rawShaStr}"`, 'INVALID_SHA256');
    }
    rawSha256 = rawShaStr.toLowerCase();
  }
  const rawBytes = validatePositiveInt(entry.raw_bytes, `assets.${key}.raw_bytes`);
  const compressedBytes =
    entry.compressed_bytes === undefined
      ? rawBytes
      : validatePositiveInt(entry.compressed_bytes, `assets.${key}.compressed_bytes`);

  let compression = 'none';
  if (allowCompression) {
    const inferred = detectCompression(filename);
    const declared = entry.compression ? String(entry.compression).trim().toLowerCase() : inferred;
    if (!ALLOWED_COMPRESSIONS.has(declared)) {
      throw new ManifestError(
        `Manifest asset "${key}" uses unsupported compression "${declared}" (use none, gzip, or zstd)`,
        'UNSUPPORTED_COMPRESSION',
      );
    }
    compression = declared;
  }

  return {
    key,
    filename,
    url,
    sha256: shaRaw.toLowerCase(),
    rawSha256,
    rawBytes,
    compressedBytes,
    compression,
    corsWarning,
  };
}

export function validateManifest(raw, { baseUrl = '', allowCustomOrigin = false } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new ManifestError('Release manifest must be a JSON object', 'INVALID_MANIFEST');
  }
  const version = String(raw.version ?? '').trim();
  if (!version || version === '.' || version === '..' || !VERSION_RE.test(version)) {
    throw new ManifestError(`Manifest has invalid version "${version}"`, 'INVALID_VERSION');
  }
  const assetsRaw = raw.assets;
  if (!assetsRaw || typeof assetsRaw !== 'object' || Array.isArray(assetsRaw)) {
    throw new ManifestError('Manifest is missing an "assets" object', 'MISSING_ASSETS');
  }
  const apk = validateAssetEntry('apk', assetsRaw.apk, { baseUrl, allowCompression: false, allowCustomOrigin });
  if (!apk.filename.toLowerCase().endsWith('.apk')) {
    throw new ManifestError(`Manifest APK filename "${apk.filename}" must end with .apk`, 'INVALID_FILENAME');
  }
  const daemon = validateAssetEntry('daemon', assetsRaw.daemon, { baseUrl, allowCompression: false, allowCustomOrigin });
  const daemonSig = assetsRaw.daemon_sig
    ? validateAssetEntry('daemon_sig', assetsRaw.daemon_sig, { baseUrl, allowCompression: false, allowCustomOrigin })
    : null;

  const rootfsDebian = assetsRaw.rootfs_debian
    ? validateAssetEntry('rootfs_debian', assetsRaw.rootfs_debian, { baseUrl, allowCompression: true, allowCustomOrigin })
    : null;
  const rootfsAlpine = assetsRaw.rootfs_alpine
    ? validateAssetEntry('rootfs_alpine', assetsRaw.rootfs_alpine, { baseUrl, allowCompression: true, allowCustomOrigin })
    : null;

  const warnings = [];
  for (const item of [apk, daemon, daemonSig, rootfsDebian, rootfsAlpine]) {
    if (item && item.corsWarning) {
      warnings.push(
        `Asset "${item.filename}" points to github.com/releases/download which blocks browser CORS; mirror on R2 or use local file drop.`,
      );
    }
  }

  return {
    schema: String(raw.schema ?? 'pockd-release-v1'),
    version,
    publishedAt: typeof raw.published_at === 'string' ? raw.published_at : '',
    repo: typeof raw.repo === 'string' ? raw.repo : 'iasnezhkov/pockd',
    assets: {
      apk,
      daemon,
      daemon_sig: daemonSig,
      rootfs_debian: rootfsDebian,
      rootfs_alpine: rootfsAlpine,
    },
    warnings,
  };
}

export async function fetchManifest(
  manifestUrl,
  { fetchImpl = globalThis.fetch, signal = undefined, allowCustomOrigin = false } = {},
) {
  if (typeof fetchImpl !== 'function') {
    throw new ManifestError('Fetch API is unavailable in this environment', 'NO_FETCH');
  }
  const { url } = validateAssetUrl(manifestUrl, '', { allowCustomOrigin });
  let response;
  try {
    response = await fetchImpl(url, {
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
      signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw err;
    }
    throw new ManifestError(
      `Could not fetch manifest from ${url} (${err?.message || 'network or CORS error'}). GitHub Release redirects omit CORS headers; use a CORS-enabled mirror or drop local files below.`,
      'CORS_OR_NETWORK',
    );
  }
  if (!response.ok) {
    throw new ManifestError(
      `Manifest request failed with HTTP ${response.status} (${url}). Use local file drop if no mirror is hosted yet.`,
      'HTTP_ERROR',
    );
  }
  let parsed;
  try {
    parsed = await response.json();
  } catch (err) {
    throw new ManifestError(`Manifest at ${url} is not valid JSON: ${err.message}`, 'INVALID_JSON');
  }
  return validateManifest(parsed, { baseUrl: url, allowCustomOrigin });
}

export function validateReleaseCatalog(raw, { baseUrl = '', allowCustomOrigin = false } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new ManifestError('Release catalog must be a JSON object', 'INVALID_CATALOG');
  }
  const items = Array.isArray(raw.releases) ? raw.releases : [];
  const releases = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') {
      continue;
    }
    const version = String(item.version ?? '').trim();
    if (!version || !VERSION_RE.test(version)) {
      continue;
    }
    const rawUrl = String(item.manifest_url ?? '').trim();
    if (!rawUrl) {
      continue;
    }
    const { url } = validateAssetUrl(rawUrl, baseUrl, { allowCustomOrigin });
    releases.push({
      version,
      prerelease: Boolean(item.prerelease),
      publishedAt: typeof item.published_at === 'string' ? item.published_at : '',
      manifestUrl: url,
      notes: typeof item.notes === 'string' ? item.notes : '',
    });
  }
  return {
    schema: String(raw.schema ?? 'pockd-releases-v1'),
    latest: typeof raw.latest === 'string' ? raw.latest.trim() : (releases[0]?.version || ''),
    releases,
  };
}

export async function fetchReleaseCatalog(
  catalogUrl,
  { fetchImpl = globalThis.fetch, signal = undefined, allowCustomOrigin = false } = {},
) {
  if (typeof fetchImpl !== 'function') {
    throw new ManifestError('Fetch API is unavailable in this environment', 'NO_FETCH');
  }
  const { url } = validateAssetUrl(catalogUrl, '', { allowCustomOrigin });
  const response = await fetchImpl(url, {
    mode: 'cors',
    credentials: 'omit',
    cache: 'no-store',
    signal,
  });
  if (!response.ok) {
    throw new ManifestError(`Release catalog request failed with HTTP ${response.status} (${url}).`, 'HTTP_ERROR');
  }
  const parsed = await response.json();
  return validateReleaseCatalog(parsed, { baseUrl: url, allowCustomOrigin });
}

export function parseSha256Sums(text) {
  const map = new Map();
  const lines = String(text ?? '').split(/\r?\n/);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      continue;
    }
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(trimmed);
    if (!match) {
      throw new ManifestError(`Malformed SHA256SUMS line: "${trimmed}"`, 'BAD_SHA256SUMS');
    }
    const digest = match[1].toLowerCase();
    const rawName = match[2].trim();
    const basename = rawName.split('/').pop().split('\\').pop();
    map.set(basename, digest);
  }
  return map;
}

export function classifyLocalFiles(fileList) {
  const files = Array.from(fileList ?? []);
  let apk = null;
  let daemon = null;
  let rootfs = null;
  let sha256SumsFile = null;
  let manifestFile = null;
  const warnings = [];
  const ignored = [];

  for (const file of files) {
    const name = String(file?.name ?? '').trim();
    const lower = name.toLowerCase();
    if (!name) {
      continue;
    }
    if (lower === 'manifest.json' || lower === 'release-manifest.json') {
      manifestFile = file;
      continue;
    }
    if (lower === 'sha256sums' || lower.endsWith('.sha256') || lower.endsWith('.sha256sum')) {
      sha256SumsFile = file;
      continue;
    }
    if (typeof file?.size === 'number' && file.size === 0) {
      warnings.push(`Ignored empty 0-byte file "${name}".`);
      ignored.push(name);
      continue;
    }
    if (lower.endsWith('.apk')) {
      apk = file;
      continue;
    }
    if (
      lower.endsWith('.img') ||
      lower.endsWith('.img.gz') ||
      lower.endsWith('.img.zst') ||
      lower.endsWith('.img.xz')
    ) {
      const compression = detectCompression(name);
      if (compression === 'xz') {
        warnings.push(
          `File "${name}" uses .xz compression which is not supported in browser streaming; recompress as .img.gz / .img.zst, pass raw .img, or use install.sh.`,
        );
      } else {
        rootfs = {
          file,
          filename: name,
          compression,
          inferredDistro: lower.includes('alpine') ? 'alpine' : lower.includes('debian') ? 'debian' : null,
        };
      }
      continue;
    }
    if (
      (lower.includes('linuxd') || (lower.includes('pockd') && lower.includes('arm64'))) &&
      !lower.endsWith('.txt') &&
      !lower.endsWith('.md') &&
      !lower.endsWith('.json') &&
      !lower.endsWith('.sig') &&
      !lower.endsWith('.asc')
    ) {
      daemon = file;
      continue;
    }
    ignored.push(name);
  }

  return {
    apk,
    daemon,
    rootfs,
    sha256SumsFile,
    manifestFile,
    warnings,
    ignored,
  };
}

export function resolveArtifactPlan({
  manifest = null,
  localFiles = {},
  localChecksums = null,
  distro = 'debian',
  rootfsMode = 'keep',
  skipApp = false,
  skipDaemon = false,
}) {
  const checksumLookup = (name) => (localChecksums instanceof Map ? localChecksums.get(name) || null : null);

  let apkSource = null;
  if (!skipApp) {
    if (localFiles.apk) {
      apkSource = {
        kind: 'local',
        file: localFiles.apk,
        filename: localFiles.apk.name,
        compressedBytes: localFiles.apk.size,
        rawBytes: localFiles.apk.size,
        expectedSha256: checksumLookup(localFiles.apk.name),
        compression: 'none',
      };
    } else if (manifest?.assets?.apk) {
      const entry = manifest.assets.apk;
      apkSource = {
        kind: 'remote',
        url: entry.url,
        filename: entry.filename,
        compressedBytes: entry.compressedBytes,
        rawBytes: entry.rawBytes,
        expectedSha256: entry.sha256,
        compression: 'none',
      };
    }
  }

  let daemonSource = null;
  if (!skipDaemon) {
    if (localFiles.daemon) {
      daemonSource = {
        kind: 'local',
        file: localFiles.daemon,
        filename: localFiles.daemon.name,
        compressedBytes: localFiles.daemon.size,
        rawBytes: localFiles.daemon.size,
        expectedSha256: checksumLookup(localFiles.daemon.name),
        compression: 'none',
      };
    } else if (manifest?.assets?.daemon) {
      const entry = manifest.assets.daemon;
      daemonSource = {
        kind: 'remote',
        url: entry.url,
        filename: entry.filename,
        compressedBytes: entry.compressedBytes,
        rawBytes: entry.rawBytes,
        expectedSha256: entry.sha256,
        compression: 'none',
        daemonSig: manifest.assets.daemon_sig || null,
      };
    }
  }

  let rootfsSource = null;
  if (rootfsMode === 'install') {
    if (localFiles.rootfs?.file) {
      const file = localFiles.rootfs.file;
      const compression = localFiles.rootfs.compression || detectCompression(file.name);
      rootfsSource = {
        kind: 'local',
        file,
        filename: file.name,
        compressedBytes: file.size,
        rawBytes: compression === 'none' ? file.size : localFiles.rootfs.rawBytes || file.size,
        rawBytesEstimated:
          compression !== 'none' && (Boolean(localFiles.rootfs.rawBytesEstimated) || !localFiles.rootfs.rawBytes),
        expectedSha256: checksumLookup(file.name),
        compression,
      };
    } else {
      const assetKey = distro === 'alpine' ? 'rootfs_alpine' : 'rootfs_debian';
      const entry = manifest?.assets?.[assetKey] || null;
      if (entry) {
        rootfsSource = {
          kind: 'remote',
          url: entry.url,
          filename: entry.filename,
          compressedBytes: entry.compressedBytes,
          rawBytes: entry.rawBytes,
          rawBytesEstimated: false,
          expectedSha256: entry.sha256,
          expectedRawSha256: entry.rawSha256 || null,
          compression: entry.compression,
        };
      }
    }
  }

  return {
    apk: apkSource,
    daemon: daemonSource,
    rootfs: rootfsSource,
  };
}

export async function peekZstdContentSize(blob) {
  if (!blob || typeof blob.slice !== 'function' || (typeof blob.size === 'number' && blob.size < 6)) {
    return null;
  }
  try {
    const headBuf = await blob.slice(0, 18).arrayBuffer();
    const bytes = new Uint8Array(headBuf);
    if (bytes.byteLength < 6) {
      return null;
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (view.getUint32(0, true) !== 0xfd2fb528) {
      return null;
    }
    const fhd = bytes[4];
    const fcsFlag = (fhd >>> 6) & 0x03;
    const singleSegment = Boolean((fhd >>> 5) & 0x01);
    const dictIdFlag = fhd & 0x03;
    const dictIdBytes = dictIdFlag === 3 ? 4 : dictIdFlag;
    const windowDescBytes = singleSegment ? 0 : 1;
    const offset = 5 + windowDescBytes + dictIdBytes;
    if (fcsFlag === 0) {
      if (!singleSegment || offset + 1 > bytes.byteLength) {
        return null;
      }
      return bytes[offset];
    }
    if (fcsFlag === 1) {
      if (offset + 2 > bytes.byteLength) {
        return null;
      }
      return view.getUint16(offset, true) + 256;
    }
    if (fcsFlag === 2) {
      if (offset + 4 > bytes.byteLength) {
        return null;
      }
      return view.getUint32(offset, true);
    }
    if (fcsFlag === 3) {
      if (offset + 8 > bytes.byteLength) {
        return null;
      }
      const lo = view.getUint32(offset, true);
      const hi = view.getUint32(offset + 4, true);
      const combined = hi * 4294967296 + lo;
      return Number.isSafeInteger(combined) && combined > 0 ? combined : null;
    }
    return null;
  } catch {
    return null;
  }
}
