// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

export const ADB_USB_FILTERS = Object.freeze([
  { classCode: 0xff, subclassCode: 0x42, protocolCode: 0x01 },
]);

export const A_CNXN = 0x4e584e43;
export const A_AUTH = 0x48545541;
export const A_OPEN = 0x4e45504f;
export const A_OKAY = 0x59414b4f;
export const A_CLSE = 0x45534c43;
export const A_WRTE = 0x45545257;

export const ADB_AUTH_TOKEN = 1;
export const ADB_AUTH_SIGNATURE = 2;
export const ADB_AUTH_RSAPUBLICKEY = 3;

export const ADB_VERSION = 0x01000001;
export const ADB_MAX_PAYLOAD = 1024 * 1024;
export const SYNC_DATA_MAX = 65536;

const HEADER_BYTES = 24;
const RSA_MODULUS_BYTES = 256;
const RSA_MODULUS_WORDS = 64;
const ANDROID_PUBKEY_BYTES = 4 + 4 + RSA_MODULUS_BYTES + RSA_MODULUS_BYTES + 4;
const SHA1_DIGEST_INFO = Uint8Array.from([
  0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
  0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
]);
const TWO_32 = 1n << 32n;
const TWO_2048 = 1n << 2048n;

const SHELL_V2_ID_STDOUT = 1;
const SHELL_V2_ID_STDERR = 2;
const SHELL_V2_ID_EXIT = 3;
const DEFAULT_ADB_IO_TIMEOUT_MS = 15000;
const V1_EXIT_RE = /\r?\n?__POCKD_EXIT_(\d+)__\r?\n?$/;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: false });

export class AdbError extends Error {
  constructor(message, code = 'ADB_ERROR') {
    super(message);
    this.name = 'AdbError';
    this.code = code;
  }
}

export function detectHostEnvironment(nav = globalThis.navigator, win = globalThis) {
  const ua = String(nav?.userAgent ?? '');
  const plat = String(nav?.userAgentData?.platform ?? nav?.platform ?? '');
  const combined = `${plat} ${ua}`.toLowerCase();
  let os = 'unknown';
  if (combined.includes('android')) {
    os = 'android';
  } else if (combined.includes('iphone') || combined.includes('ipad') || combined.includes('ios')) {
    os = 'ios';
  } else if (combined.includes('mac')) {
    os = 'macos';
  } else if (combined.includes('win')) {
    os = 'windows';
  } else if (combined.includes('linux') || combined.includes('x11') || combined.includes('cros')) {
    os = 'linux';
  }
  const hasWebUsb = Boolean(nav?.usb && typeof nav.usb.requestDevice === 'function');
  const isSecureContext = win?.isSecureContext !== false;
  const hasWebCrypto = Boolean(globalThis.crypto?.subtle && typeof globalThis.crypto.getRandomValues === 'function');
  const isMobile = os === 'android' || os === 'ios';
  const isSupported = hasWebUsb && isSecureContext && hasWebCrypto && !isMobile;
  return {
    os,
    hasWebUsb,
    isSecureContext,
    hasWebCrypto,
    isMobile,
    isSupported,
  };
}

export function classifyUsbError(err, hostEnv = detectHostEnvironment()) {
  const name = String(err?.name ?? '');
  const msg = String(err?.message ?? err ?? '');
  if (err instanceof AdbError && err.code) {
    return { code: err.code, message: err.message };
  }
  if (name === 'NotFoundError') {
    return {
      code: 'USER_CANCELLED',
      message: 'No USB device selected. Plug in an Android device with USB debugging enabled and try again.',
    };
  }
  if (/claim|busy|in use|unable to claim/i.test(msg)) {
    return {
      code: 'USB_BUSY',
      message: 'USB ADB interface is busy. Another process (usually host adb, Android Studio, or scrcpy) holds the device. Run "adb kill-server" and click Retry Connect.',
    };
  }
  if (hostEnv.os === 'linux' && (name === 'SecurityError' || /access denied|permission/i.test(msg))) {
    return {
      code: 'LINUX_UDEV',
      message: 'Linux denied WebUSB access to the USB device. Install android-udev-rules or add a /etc/udev/rules.d/51-android.rules entry with MODE="0666", GROUP="plugdev", TAG+="uaccess", then replug USB.',
    };
  }
  if (hostEnv.os === 'windows' && (name === 'SecurityError' || name === 'NetworkError' || /open|driver|winusb/i.test(msg))) {
    return {
      code: 'WINDOWS_DRIVER',
      message: 'Windows could not open the ADB WebUSB interface. Ensure the WinUSB driver (Google USB Driver or Zadig WinUSB) is bound to the Android ADB interface and stop any local adb server ("adb kill-server").',
    };
  }
  if (name === 'NetworkError' || /disconnected|transfer|device was disconnected/i.test(msg)) {
    return {
      code: 'USB_DISCONNECTED',
      message: `USB connection dropped (${msg}). Check the USB cable and make sure host adb is stopped ("adb kill-server").`,
    };
  }
  return {
    code: 'USB_ERROR',
    message: msg || 'Unexpected WebUSB error',
  };
}

export function payloadChecksum(bytes) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    sum = (sum + bytes[i]) >>> 0;
  }
  return sum;
}

export function encodeAdbHeader(command, arg0, arg1, payload) {
  const data = payload ?? new Uint8Array(0);
  const header = new Uint8Array(HEADER_BYTES);
  const view = new DataView(header.buffer);
  view.setUint32(0, command >>> 0, true);
  view.setUint32(4, arg0 >>> 0, true);
  view.setUint32(8, arg1 >>> 0, true);
  view.setUint32(12, data.byteLength >>> 0, true);
  view.setUint32(16, payloadChecksum(data), true);
  view.setUint32(20, (command ^ 0xffffffff) >>> 0, true);
  return header;
}

export function decodeAdbHeader(bytes) {
  if (bytes.byteLength !== HEADER_BYTES) {
    throw new AdbError(`Expected 24-byte ADB header, got ${bytes.byteLength}`, 'BAD_HEADER_LEN');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, HEADER_BYTES);
  const command = view.getUint32(0, true);
  const arg0 = view.getUint32(4, true);
  const arg1 = view.getUint32(8, true);
  const dataLength = view.getUint32(12, true);
  const dataCheck = view.getUint32(16, true);
  const magic = view.getUint32(20, true);
  if (((command ^ 0xffffffff) >>> 0) !== magic) {
    throw new AdbError(`Corrupt ADB packet magic: cmd=0x${command.toString(16)} magic=0x${magic.toString(16)}`, 'BAD_MAGIC');
  }
  return { command, arg0, arg1, dataLength, dataCheck, magic };
}

function base64UrlToBytes(input) {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  const raw = atob(padded);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) {
    out[i] = raw.charCodeAt(i);
  }
  return out;
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function bytesToBigInt(bytes) {
  let value = 0n;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    value = (value << 8n) | BigInt(bytes[i]);
  }
  return value;
}

function bigIntToBytesBE(value, length) {
  const out = new Uint8Array(length);
  let cur = value;
  for (let i = length - 1; i >= 0; i -= 1) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

function bigIntToBytesLE(value, length) {
  const out = new Uint8Array(length);
  let cur = value;
  for (let i = 0; i < length; i += 1) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) {
      result = (result * b) % mod;
    }
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function modInverse(a, m) {
  let t = 0n;
  let nextT = 1n;
  let r = m;
  let nextR = ((a % m) + m) % m;
  while (nextR !== 0n) {
    const q = r / nextR;
    [t, nextT] = [nextT, t - q * nextT];
    [r, nextR] = [nextR, r - q * nextR];
  }
  if (r !== 1n) {
    throw new AdbError('RSA modulus is not invertible mod 2^32', 'BAD_RSA_KEY');
  }
  return t < 0n ? t + m : t;
}

export function encodeAndroidPublicKey(jwk, label = 'pockd-web-installer') {
  if (!jwk || !jwk.n || !jwk.e) {
    throw new AdbError('Missing RSA JWK modulus/exponent', 'BAD_RSA_KEY');
  }
  const nBytes = base64UrlToBytes(jwk.n);
  if (nBytes.byteLength !== RSA_MODULUS_BYTES) {
    throw new AdbError(`Expected 2048-bit RSA modulus (256 bytes), got ${nBytes.byteLength}`, 'BAD_RSA_KEY');
  }
  const n = bytesToBigInt(nBytes);
  const e = bytesToBigInt(base64UrlToBytes(jwk.e));
  const n0inv = (TWO_32 - modInverse(n % TWO_32, TWO_32)) % TWO_32;
  const rr = (TWO_2048 * TWO_2048) % n;

  const raw = new Uint8Array(ANDROID_PUBKEY_BYTES);
  const view = new DataView(raw.buffer);
  view.setUint32(0, RSA_MODULUS_WORDS, true);
  view.setUint32(4, Number(n0inv), true);
  raw.set(bigIntToBytesLE(n, RSA_MODULUS_BYTES), 8);
  raw.set(bigIntToBytesLE(rr, RSA_MODULUS_BYTES), 8 + RSA_MODULUS_BYTES);
  view.setUint32(8 + RSA_MODULUS_BYTES * 2, Number(e), true);

  return encoder.encode(`${bytesToBase64(raw)} ${label}\0`);
}

export function signAdbAuthToken(jwk, tokenBytes) {
  const token = tokenBytes instanceof Uint8Array ? tokenBytes : new Uint8Array(tokenBytes);
  if (token.byteLength !== 20) {
    throw new AdbError(`Expected 20-byte ADB auth token, got ${token.byteLength}`, 'BAD_AUTH_TOKEN');
  }
  if (!jwk || !jwk.n || !jwk.d) {
    throw new AdbError('Missing RSA JWK private key parameters', 'BAD_RSA_KEY');
  }
  const padLen = RSA_MODULUS_BYTES - 3 - SHA1_DIGEST_INFO.byteLength - token.byteLength;
  const em = new Uint8Array(RSA_MODULUS_BYTES);
  em[0] = 0x00;
  em[1] = 0x01;
  em.fill(0xff, 2, 2 + padLen);
  em[2 + padLen] = 0x00;
  em.set(SHA1_DIGEST_INFO, 3 + padLen);
  em.set(token, 3 + padLen + SHA1_DIGEST_INFO.byteLength);

  const m = bytesToBigInt(em);
  let sig;
  if (jwk.p && jwk.q && jwk.dp && jwk.dq && jwk.qi) {
    const p = bytesToBigInt(base64UrlToBytes(jwk.p));
    const q = bytesToBigInt(base64UrlToBytes(jwk.q));
    const dp = bytesToBigInt(base64UrlToBytes(jwk.dp));
    const dq = bytesToBigInt(base64UrlToBytes(jwk.dq));
    const qi = bytesToBigInt(base64UrlToBytes(jwk.qi));
    const m1 = modPow(m % p, dp, p);
    const m2 = modPow(m % q, dq, q);
    const diff = ((m1 - m2) % p + p) % p;
    const h = (qi * diff) % p;
    sig = m2 + h * q;
  } else {
    const n = bytesToBigInt(base64UrlToBytes(jwk.n));
    const d = bytesToBigInt(base64UrlToBytes(jwk.d));
    sig = modPow(m, d, n);
  }
  return bigIntToBytesBE(sig, RSA_MODULUS_BYTES);
}

export async function generateAdbKeyJwk(subtle = globalThis.crypto?.subtle) {
  if (!subtle || typeof subtle.generateKey !== 'function') {
    throw new AdbError('WebCrypto SubtleCrypto is unavailable in this browser context', 'NO_WEBCRYPTO');
  }
  const pair = await subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-1',
    },
    true,
    ['sign', 'verify'],
  );
  return subtle.exportKey('jwk', pair.privateKey);
}

export class IndexedDbCredentialStore {
  constructor(dbName = 'pockd-installer', { indexedDB = globalThis.indexedDB, subtle = globalThis.crypto?.subtle } = {}) {
    this.dbName = dbName;
    this.storeName = 'keys';
    this.keyId = 'adb-rsa-v1';
    this.indexedDB = indexedDB;
    this.subtle = subtle;
    this.memoryKey = null;
  }

  openDb() {
    if (!this.indexedDB || typeof this.indexedDB.open !== 'function') {
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      let settled = false;
      const finish = (db) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(db);
        }
      };
      const timer = setTimeout(() => finish(null), 2000);
      try {
        const req = this.indexedDB.open(this.dbName, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(this.storeName)) {
            db.createObjectStore(this.storeName);
          }
        };
        req.onsuccess = () => finish(req.result);
        req.onerror = () => finish(null);
        req.onblocked = () => finish(null);
      } catch {
        finish(null);
      }
    });
  }

  async readFromDb() {
    const db = await this.openDb();
    if (!db) {
      return null;
    }
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(this.storeName, 'readonly');
        const req = tx.objectStore(this.storeName).get(this.keyId);
        req.onsuccess = () => {
          db.close();
          resolve(req.result || null);
        };
        req.onerror = () => {
          db.close();
          resolve(null);
        };
      } catch {
        try {
          db.close();
        } catch {
        }
        resolve(null);
      }
    });
  }

  async writeToDb(jwk) {
    const db = await this.openDb();
    if (!db) {
      return;
    }
    await new Promise((resolve) => {
      try {
        const tx = db.transaction(this.storeName, 'readwrite');
        tx.objectStore(this.storeName).put(jwk, this.keyId);
        tx.oncomplete = () => {
          db.close();
          resolve();
        };
        tx.onerror = () => {
          db.close();
          resolve();
        };
      } catch {
        try {
          db.close();
        } catch {
        }
        resolve();
      }
    });
  }

  async getOrCreateKey() {
    if (this.memoryKey) {
      return this.memoryKey;
    }
    const saved = await this.readFromDb();
    if (saved && saved.kty === 'RSA' && saved.n && saved.d && saved.e) {
      this.memoryKey = saved;
      return saved;
    }
    const created = await generateAdbKeyJwk(this.subtle);
    this.memoryKey = created;
    await this.writeToDb(created);
    return created;
  }
}

export function findAdbInterface(device) {
  for (const cfg of device?.configurations ?? []) {
    for (const iface of cfg.interfaces ?? []) {
      for (const alt of iface.alternates ?? []) {
        const isAdb = alt.interfaceClass === 0xff && alt.interfaceSubclass === 0x42 && alt.interfaceProtocol === 0x01;
        const epIn = (alt.endpoints ?? []).find((ep) => ep.direction === 'in' && ep.type === 'bulk');
        const epOut = (alt.endpoints ?? []).find((ep) => ep.direction === 'out' && ep.type === 'bulk');
        if (isAdb && epIn && epOut) {
          return {
            configurationValue: cfg.configurationValue,
            interfaceNumber: iface.interfaceNumber,
            alternateSetting: alt.alternateSetting,
            epIn: epIn.endpointNumber,
            epOut: epOut.endpointNumber,
            packetSize: epOut.packetSize || 512,
          };
        }
      }
    }
  }
  throw new AdbError('No ADB bulk interface (0xFF/0x42/0x01) found on selected USB device', 'NO_INTERFACE');
}

export class WebUsbAdbTransport {
  constructor(device, endpointInfo) {
    this.device = device;
    this.info = endpointInfo;
    this.packetSize = endpointInfo.packetSize || 512;
    this.serial = String(device?.serialNumber ?? '');
    this.productName = String(device?.productName ?? '');
    this.manufacturerName = String(device?.manufacturerName ?? '');
  }

  static async open(device) {
    if (!device.opened) {
      await device.open();
    }
    const info = findAdbInterface(device);
    if (!device.configuration || device.configuration.configurationValue !== info.configurationValue) {
      await device.selectConfiguration(info.configurationValue);
    }
    await device.claimInterface(info.interfaceNumber);
    if (info.alternateSetting !== 0 && typeof device.selectAlternateInterface === 'function') {
      await device.selectAlternateInterface(info.interfaceNumber, info.alternateSetting);
    }
    if (typeof device.clearHalt === 'function') {
      await device.clearHalt('in', info.epIn).catch(() => {});
      await device.clearHalt('out', info.epOut).catch(() => {});
    }
    return new WebUsbAdbTransport(device, info);
  }

  async write(bytes) {
    const payload = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const res = await this.device.transferOut(this.info.epOut, payload);
    if (res.status !== 'ok') {
      throw new AdbError(`ADB USB write failed: status=${res.status}`, 'USB_WRITE_FAILED');
    }
    if (res.bytesWritten !== payload.byteLength) {
      throw new AdbError(`ADB short USB write: ${res.bytesWritten}/${payload.byteLength}`, 'USB_SHORT_WRITE');
    }
  }

  async read(length) {
    const res = await this.device.transferIn(this.info.epIn, length);
    if (res.status !== 'ok') {
      throw new AdbError(`ADB USB read failed: status=${res.status}`, 'USB_READ_FAILED');
    }
    if (!res.data) {
      return new Uint8Array(0);
    }
    return new Uint8Array(res.data.buffer, res.data.byteOffset, res.data.byteLength);
  }

  async close() {
    try {
      await this.device.releaseInterface(this.info.interfaceNumber);
    } catch {
    }
    try {
      await this.device.close();
    } catch {
    }
  }
}

export function parseAdbBanner(banner) {
  const cleaned = String(banner ?? '').replace(/\0+$/, '');
  const firstColon = cleaned.indexOf(':');
  const mode = firstColon >= 0 ? cleaned.slice(0, firstColon) : cleaned;
  const propsPart = cleaned.includes('::') ? cleaned.slice(cleaned.indexOf('::') + 2) : '';
  const features = new Set();
  const props = new Map();
  for (const seg of propsPart.split(';')) {
    const eq = seg.indexOf('=');
    if (eq <= 0) {
      continue;
    }
    const key = seg.slice(0, eq).trim();
    const val = seg.slice(eq + 1).trim();
    if (key === 'features') {
      for (const feat of val.split(',')) {
        const trimmed = feat.trim();
        if (trimmed) {
          features.add(trimmed);
        }
      }
    } else {
      props.set(key, val);
    }
  }
  return { banner: cleaned, mode: mode || 'device', features, props };
}

function concatBytes(chunks) {
  const total = chunks.reduce((acc, c) => acc + c.byteLength, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const chunk of chunks) {
    out.set(chunk, pos);
    pos += chunk.byteLength;
  }
  return out;
}

function makeSyncHeader(id4, arg) {
  const buf = new Uint8Array(8);
  buf[0] = id4.charCodeAt(0);
  buf[1] = id4.charCodeAt(1);
  buf[2] = id4.charCodeAt(2);
  buf[3] = id4.charCodeAt(3);
  new DataView(buf.buffer).setUint32(4, arg >>> 0, true);
  return buf;
}

function sleepAbortable(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const err = new Error('Operation cancelled');
      err.name = 'AbortError';
      reject(err);
      return;
    }
    const timer = setTimeout(() => {
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      resolve();
    }, ms);
    function onAbort() {
      clearTimeout(timer);
      const err = new Error('Operation cancelled');
      err.name = 'AbortError';
      reject(err);
    }
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

export class AdbClient {
  constructor(transport, { keyJwk = null, onLog = null, label = 'pockd-web-installer' } = {}) {
    this.transport = transport;
    this.keyJwk = keyJwk;
    this.onLog = onLog;
    this.label = label;
    this.serial = String(transport?.serial ?? '');
    this.maxPayload = 4096;
    this.banner = '';
    this.mode = '';
    this.features = new Set();
    this.shellV2Verified = false;
    this.pendingRead = null;
    this.nextLocalId = 1;
    this.rxOverflow = new Uint8Array(0);
    this.broken = false;
  }

  static async requestDevice({
    usb = globalThis.navigator?.usb,
    credentialStore = new IndexedDbCredentialStore(),
    onLog = null,
    label = 'pockd-web-installer',
  } = {}) {
    if (!usb || typeof usb.requestDevice !== 'function') {
      throw new AdbError('WebUSB is not available in this browser', 'NO_WEBUSB');
    }
    const device = await usb.requestDevice({ filters: [...ADB_USB_FILTERS] });
    const keyJwk = await credentialStore.getOrCreateKey();
    const transport = await WebUsbAdbTransport.open(device);
    return new AdbClient(transport, { keyJwk, onLog, label });
  }

  log(msg) {
    if (this.onLog) {
      this.onLog(msg);
    }
  }

  async sendPacket(command, arg0, arg1, payload = new Uint8Array(0)) {
    const data = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
    const header = encodeAdbHeader(command, arg0, arg1, data);
    await this.transport.write(header);
    if (data.byteLength > 0) {
      await this.transport.write(data);
      const packetSize = this.transport.packetSize || 512;
      if (data.byteLength % packetSize === 0) {
        await this.transport.write(new Uint8Array(0));
      }
    }
  }

  async readExact(length, timeoutMs = 0) {
    if (this.broken) {
      throw new AdbError('ADB USB transport was desynchronized; reconnect USB', 'TRANSPORT_BROKEN');
    }
    if (length === 0) {
      return new Uint8Array(0);
    }
    const out = new Uint8Array(length);
    let offset = 0;
    if (this.rxOverflow.byteLength > 0) {
      const take = Math.min(length, this.rxOverflow.byteLength);
      out.set(this.rxOverflow.subarray(0, take), 0);
      this.rxOverflow = this.rxOverflow.subarray(take);
      offset = take;
    }
    const packetSize = Math.max(64, this.transport.packetSize || 512);
    const deadline = timeoutMs > 0 ? Date.now() + timeoutMs : 0;
    while (offset < length) {
      const remaining = length - offset;
      const ask = Math.ceil(remaining / packetSize) * packetSize;
      let chunk;
      if (!this.pendingRead) {
        this.pendingRead = this.transport.read(ask);
      }
      if (deadline > 0) {
        const left = deadline - Date.now();
        if (left <= 0) {
          if (offset > 0) {
            this.broken = true;
            await this.close().catch(() => {});
          }
          throw new AdbError(`ADB USB read timed out after ${timeoutMs} ms`, 'ADB_TIMEOUT');
        }
        let timerId = null;
        const timeoutPromise = new Promise((_, reject) => {
          timerId = setTimeout(() => {
            reject(new AdbError(`ADB USB read timed out after ${timeoutMs} ms`, 'ADB_TIMEOUT'));
          }, left);
        });
        try {
          chunk = await Promise.race([this.pendingRead, timeoutPromise]);
          this.pendingRead = null;
        } catch (err) {
          if (err?.code !== 'ADB_TIMEOUT') {
            this.pendingRead = null;
          } else if (offset > 0) {
            this.broken = true;
            await this.close().catch(() => {});
          }
          throw err;
        } finally {
          if (timerId !== null) {
            clearTimeout(timerId);
          }
        }
      } else {
        try {
          chunk = await this.pendingRead;
        } finally {
          this.pendingRead = null;
        }
      }
      if (chunk.byteLength === 0) {
        continue;
      }
      const take = Math.min(remaining, chunk.byteLength);
      out.set(chunk.subarray(0, take), offset);
      offset += take;
      if (chunk.byteLength > take) {
        this.rxOverflow = chunk.subarray(take);
      }
    }
    return out;
  }

  async readPacket(timeoutMs = 0) {
    const headerBytes = await this.readExact(HEADER_BYTES, timeoutMs);
    const header = decodeAdbHeader(headerBytes);
    if (header.dataLength > ADB_MAX_PAYLOAD) {
      throw new AdbError(
        `ADB packet payload length ${header.dataLength} exceeds maximum ${ADB_MAX_PAYLOAD}`,
        'BAD_PACKET_LENGTH',
      );
    }
    let data = new Uint8Array(0);
    if (header.dataLength > 0) {
      try {
        data = await this.readExact(header.dataLength, timeoutMs);
      } catch (err) {
        if (err?.code === 'ADB_TIMEOUT') {
          this.broken = true;
          await this.close().catch(() => {});
        }
        throw err;
      }
    }
    return { ...header, data };
  }

  async connect({ onWaitingForApproval = null, timeoutMs = DEFAULT_ADB_IO_TIMEOUT_MS } = {}) {
    const hostBanner = encoder.encode('host::features=shell_v2,cmd,stat_v2\0');
    await this.sendPacket(A_CNXN, ADB_VERSION, ADB_MAX_PAYLOAD, hostBanner);

    let triedSignature = false;
    let sentPubKey = false;

    while (true) {
      const readTimeout = sentPubKey ? Math.max(timeoutMs, 90000) : timeoutMs;
      const pkt = await this.readPacket(readTimeout);
      if (pkt.command === A_CNXN) {
        this.maxPayload = Math.max(4096, Math.min(ADB_MAX_PAYLOAD, pkt.arg1 || 4096));
        const parsed = parseAdbBanner(decoder.decode(pkt.data));
        this.banner = parsed.banner;
        this.mode = parsed.mode;
        this.features = parsed.features;
        this.log(`[adb] connected (${this.mode}): ${this.banner}`);
        return {
          banner: this.banner,
          maxPayload: this.maxPayload,
          mode: this.mode,
          features: Array.from(this.features),
        };
      }
      if (pkt.command === A_AUTH && pkt.arg0 === ADB_AUTH_TOKEN) {
        if (!this.keyJwk) {
          throw new AdbError('Device requested ADB authentication but no RSA key is loaded', 'NO_KEY');
        }
        if (!triedSignature) {
          triedSignature = true;
          const signature = signAdbAuthToken(this.keyJwk, pkt.data);
          this.log('[adb] sending cached RSA key signature...');
          await this.sendPacket(A_AUTH, ADB_AUTH_SIGNATURE, 0, signature);
          continue;
        }
        if (!sentPubKey) {
          sentPubKey = true;
          const pubKey = encodeAndroidPublicKey(this.keyJwk, this.label);
          this.log('[adb] waiting for approval: tap Allow on the "Allow USB debugging?" prompt on your phone');
          if (onWaitingForApproval) {
            onWaitingForApproval();
          }
          await this.sendPacket(A_AUTH, ADB_AUTH_RSAPUBLICKEY, 0, pubKey);
          continue;
        }
        throw new AdbError('ADB authentication was rejected on the device', 'AUTH_REJECTED');
      }
      throw new AdbError(`Unexpected ADB handshake packet 0x${pkt.command.toString(16)}`, 'BAD_HANDSHAKE');
    }
  }

  async openStream(service, { timeoutMs = 0 } = {}) {
    const localId = this.nextLocalId;
    this.nextLocalId += 1;
    await this.sendPacket(A_OPEN, localId, 0, encoder.encode(`${service}\0`));

    let remoteId = 0;
    const rxQueue = [];
    let closed = false;

    while (remoteId === 0) {
      const pkt = await this.readPacket(timeoutMs);
      if (pkt.arg1 !== localId) {
        continue;
      }
      if (pkt.command === A_OKAY) {
        remoteId = pkt.arg0;
        break;
      }
      if (pkt.command === A_WRTE) {
        remoteId = pkt.arg0;
        rxQueue.push(pkt.data);
        await this.sendPacket(A_OKAY, localId, remoteId);
        break;
      }
      if (pkt.command === A_CLSE) {
        closed = true;
        throw new AdbError(`Device rejected ADB service "${service}"`, 'STREAM_REJECTED');
      }
    }

    const client = this;

    return {
      localId,
      remoteId,
      async write(bytes) {
        const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        let pos = 0;
        while (pos < data.byteLength) {
          const end = Math.min(pos + client.maxPayload, data.byteLength);
          await client.sendPacket(A_WRTE, localId, remoteId, data.subarray(pos, end));
          while (true) {
            const pkt = await client.readPacket(timeoutMs);
            if (pkt.arg1 !== localId) {
              continue;
            }
            if (pkt.command === A_OKAY && pkt.arg0 === remoteId) {
              break;
            }
            if (pkt.command === A_WRTE && pkt.arg0 === remoteId) {
              await client.sendPacket(A_OKAY, localId, remoteId);
              rxQueue.push(pkt.data);
              continue;
            }
            if (pkt.command === A_CLSE) {
              closed = true;
              throw new AdbError(`ADB stream "${service}" closed during write`, 'STREAM_CLOSED');
            }
          }
          pos = end;
        }
      },
      async readChunk(chunkTimeoutMs = timeoutMs) {
        if (rxQueue.length > 0) {
          return rxQueue.shift();
        }
        if (closed) {
          return null;
        }
        while (!closed) {
          const pkt = await client.readPacket(chunkTimeoutMs);
          if (closed) {
            return null;
          }
          if (pkt.arg1 !== localId) {
            continue;
          }
          if (pkt.command === A_WRTE) {
            const ackRemote = remoteId || pkt.arg0;
            await client.sendPacket(A_OKAY, localId, ackRemote);
            return pkt.data;
          }
          if (pkt.command === A_CLSE) {
            closed = true;
            try {
              await client.sendPacket(A_CLSE, localId, remoteId);
            } catch {
            }
            return null;
          }
        }
        return null;
      },
      async close() {
        if (closed) {
          return;
        }
        closed = true;
        try {
          await client.sendPacket(A_CLSE, localId, remoteId);
        } catch {
        }
      },
    };
  }

  async execShellV2(command, { timeoutMs = 0 } = {}) {
    const stream = await this.openStream(`shell,v2,raw:${command}`, { timeoutMs });
    const stdoutChunks = [];
    const stderrChunks = [];
    let exitCode = 0;
    let sawExit = false;
    let carry = new Uint8Array(0);

    try {
      while (!sawExit) {
        const chunk = await stream.readChunk(timeoutMs);
        if (chunk === null) {
          break;
        }
        if (chunk.byteLength === 0) {
          continue;
        }
        const combined = carry.byteLength > 0 ? concatBytes([carry, chunk]) : chunk;
        let pos = 0;
        while (pos + 5 <= combined.byteLength) {
          const id = combined[pos];
          const len = new DataView(combined.buffer, combined.byteOffset + pos + 1, 4).getUint32(0, true);
          if (len > 4 * 1024 * 1024) {
            throw new AdbError(`ADB shell_v2 frame length ${len} exceeds 4 MiB limit`, 'BAD_SHELL_V2_FRAME');
          }
          if (pos + 5 + len > combined.byteLength) {
            break;
          }
          const body = combined.subarray(pos + 5, pos + 5 + len);
          if (id === SHELL_V2_ID_STDOUT) {
            stdoutChunks.push(body);
          } else if (id === SHELL_V2_ID_STDERR) {
            stderrChunks.push(body);
          } else if (id === SHELL_V2_ID_EXIT && body.byteLength >= 1) {
            exitCode = body[0];
            sawExit = true;
          }
          pos += 5 + len;
        }
        carry = pos < combined.byteLength ? combined.subarray(pos) : new Uint8Array(0);
      }
    } finally {
      await stream.close();
    }

    this.shellV2Verified = true;
    const stdout = decoder.decode(concatBytes(stdoutChunks));
    const stderr = decoder.decode(concatBytes(stderrChunks));
    return {
      stdout,
      stderr,
      output: stdout + stderr,
      exitCode,
    };
  }

  async execShellV1(command, { timeoutMs = 0 } = {}) {
    const wrapped = `{\n${command}\n}; __pockd_rc=$?; printf '\\n__POCKD_EXIT_%d__\\n' "$__pockd_rc"`;
    const stream = await this.openStream(`shell:${wrapped}`, { timeoutMs });
    const chunks = [];
    try {
      while (true) {
        const chunk = await stream.readChunk(timeoutMs);
        if (chunk === null) {
          break;
        }
        chunks.push(chunk);
      }
    } finally {
      await stream.close();
    }
    const raw = decoder.decode(concatBytes(chunks));
    const match = V1_EXIT_RE.exec(raw);
    const sentinelSeen = Boolean(match);
    const exitCode = match ? Number.parseInt(match[1], 10) : -1;
    const stdout = match ? raw.slice(0, match.index) : raw;
    return {
      stdout,
      stderr: sentinelSeen ? '' : 'shell v1 stream ended without exit sentinel',
      output: stdout,
      exitCode,
      sentinelSeen,
    };
  }

  async execShell(command, { timeoutMs = 30000 } = {}) {
    if (this.features.has('shell_v2')) {
      try {
        const effectiveTimeout = this.shellV2Verified ? timeoutMs : Math.min(timeoutMs || 15000, 6000);
        return await this.execShellV2(command, { timeoutMs: effectiveTimeout });
      } catch (err) {
        if (!this.shellV2Verified && err?.code === 'ADB_TIMEOUT') {
          this.log('[adb] shell_v2 timed out; falling back to shell v1');
          this.features.delete('shell_v2');
          return this.execShellV1(command, { timeoutMs });
        }
        throw err;
      }
    }
    return this.execShellV1(command, { timeoutMs });
  }

  async syncPushStream(remotePath, readableStream, {
    mode = 0o600,
    mtime = Math.floor(Date.now() / 1000),
    signal = undefined,
    onProgress = null,
  } = {}) {
    const stream = await this.openStream('sync:');
    const reader = readableStream.getReader();
    let bytesWritten = 0;

    let rxCarry = new Uint8Array(0);
    const readSyncExact = async (n) => {
      while (rxCarry.byteLength < n) {
        const chunk = await stream.readChunk();
        if (chunk === null) {
          throw new AdbError('ADB sync stream closed before status reply', 'SYNC_EOF');
        }
        rxCarry = rxCarry.byteLength > 0 ? concatBytes([rxCarry, chunk]) : chunk;
      }
      const slice = rxCarry.subarray(0, n);
      rxCarry = rxCarry.subarray(n);
      return slice;
    };

    try {
      const modeDecimal = 0o100000 | (mode & 0o777);
      const spec = encoder.encode(`${remotePath},${modeDecimal}`);
      await stream.write(concatBytes([makeSyncHeader('SEND', spec.byteLength), spec]));

      while (true) {
        if (signal?.aborted) {
          const abortErr = new Error('Transfer cancelled');
          abortErr.name = 'AbortError';
          throw abortErr;
        }
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
        let pos = 0;
        while (pos < bytes.byteLength) {
          if (signal?.aborted) {
            const abortErr = new Error('Transfer cancelled');
            abortErr.name = 'AbortError';
            throw abortErr;
          }
          const end = Math.min(pos + SYNC_DATA_MAX, bytes.byteLength);
          const slice = bytes.subarray(pos, end);
          const packet = new Uint8Array(8 + slice.byteLength);
          packet.set(makeSyncHeader('DATA', slice.byteLength), 0);
          packet.set(slice, 8);
          await stream.write(packet);
          bytesWritten += slice.byteLength;
          if (onProgress) {
            onProgress(bytesWritten);
          }
          pos = end;
        }
      }

      await stream.write(makeSyncHeader('DONE', mtime >>> 0));
      const replyHeader = await readSyncExact(8);
      const replyId = decoder.decode(replyHeader.subarray(0, 4));
      const replyArg = new DataView(replyHeader.buffer, replyHeader.byteOffset + 4, 4).getUint32(0, true);
      if (replyId === 'FAIL') {
        const msgLen = Math.min(replyArg, 65536);
        const msgBytes = msgLen > 0 ? await readSyncExact(msgLen) : new Uint8Array(0);
        throw new AdbError(`ADB sync push failed for ${remotePath}: ${decoder.decode(msgBytes)}`, 'SYNC_FAIL');
      }
      if (replyId !== 'OKAY') {
        throw new AdbError(`Unexpected ADB sync reply "${replyId}" for ${remotePath}`, 'SYNC_BAD_REPLY');
      }
      try {
        await stream.write(makeSyncHeader('QUIT', 0));
      } catch {
      }
      return { bytesWritten };
    } catch (err) {
      try {
        await reader.cancel();
      } catch {
      }
      throw err;
    } finally {
      try {
        reader.releaseLock();
      } catch {
      }
      await stream.close();
    }
  }

  async openTcpSocket(port, { timeoutMs = DEFAULT_ADB_IO_TIMEOUT_MS } = {}) {
    const stream = await this.openStream(`tcp:${port}`, { timeoutMs });
    return {
      async writeText(text) {
        await stream.write(encoder.encode(text));
      },
      async write(bytes) {
        await stream.write(bytes);
      },
      async readUntilLines(minLines = 3, { timeoutMs: readTimeoutMs = 4000 } = {}) {
        const chunks = [];
        let collected = '';
        const deadline = Date.now() + readTimeoutMs;
        while (true) {
          const remaining = deadline - Date.now();
          if (remaining <= 0) {
            break;
          }
          let chunk;
          try {
            chunk = await stream.readChunk(remaining);
          } catch (err) {
            if (err?.code === 'ADB_TIMEOUT') {
              break;
            }
            throw err;
          }
          if (chunk === null) {
            break;
          }
          chunks.push(chunk);
          collected = decoder.decode(concatBytes(chunks));
          const lastNewline = collected.lastIndexOf('\n');
          if (lastNewline >= 0) {
            const completeLines = collected
              .slice(0, lastNewline)
              .split(/\r?\n/)
              .filter((l) => l.trim().length > 0);
            if (completeLines.length >= minLines) {
              break;
            }
          }
        }
        return collected;
      },
      async close() {
        await stream.close();
      },
    };
  }

  async requestRootService() {
    let stream;
    try {
      stream = await this.openStream('root:');
    } catch (err) {
      if (err?.code === 'USB_READ_FAILED' || err?.code === 'USB_WRITE_FAILED' || err?.name === 'NetworkError') {
        return { disconnected: true, message: '' };
      }
      throw err;
    }
    const chunks = [];
    let disconnected = false;
    try {
      while (true) {
        const chunk = await stream.readChunk();
        if (chunk === null) {
          break;
        }
        chunks.push(chunk);
      }
    } catch {
      disconnected = true;
    } finally {
      await stream.close();
    }
    const message = decoder.decode(concatBytes(chunks)).trim();
    if (/restarting adbd as root/i.test(message)) {
      disconnected = true;
    }
    return { disconnected, message };
  }

  async close() {
    if (this.pendingRead) {
      this.pendingRead.catch(() => {});
      this.pendingRead = null;
    }
    await this.transport.close();
  }
}

export async function reconnectAdbBySerial({
  usb = globalThis.navigator?.usb,
  serial = '',
  credentialStore = new IndexedDbCredentialStore(),
  initialDelayMs = 1500,
  pollIntervalMs = 500,
  timeoutMs = 10000,
  signal = undefined,
  onLog = null,
  onWaitingForApproval = null,
} = {}) {
  if (!usb || typeof usb.getDevices !== 'function') {
    throw new AdbError('WebUSB getDevices() is unavailable; click Reconnect USB manually.', 'RECONNECT_MANUAL');
  }
  const keyJwk = await credentialStore.getOrCreateKey();
  if (initialDelayMs > 0) {
    await sleepAbortable(initialDelayMs, signal);
  }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (signal?.aborted) {
      const err = new Error('Reconnect cancelled');
      err.name = 'AbortError';
      throw err;
    }
    const devices = await usb.getDevices();
    let match = null;
    if (serial) {
      match = devices.find((d) => String(d.serialNumber ?? '') === serial) || null;
    } else {
      match = devices.find((d) => {
        try {
          findAdbInterface(d);
          return true;
        } catch {
          return false;
        }
      }) || null;
    }
    if (match) {
      let transport = null;
      try {
        transport = await WebUsbAdbTransport.open(match);
        const client = new AdbClient(transport, { keyJwk, onLog });
        await client.connect({ onWaitingForApproval });
        return client;
      } catch {
        if (transport) {
          await transport.close().catch(() => {});
        }
      }
    }
    await sleepAbortable(pollIntervalMs, signal);
  }
  throw new AdbError(
    'Device did not reconnect automatically after adbd restarted as root. Click "Reconnect USB" to resume at root detection.',
    'RECONNECT_MANUAL',
  );
}
