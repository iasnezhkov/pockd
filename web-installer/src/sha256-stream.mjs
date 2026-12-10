// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export class Sha256Hasher {
  constructor() {
    this.h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    this.w = new Uint32Array(64);
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.totalBytes = 0;
    this.finished = false;
  }

  compress(block, offset) {
    const w = this.w;
    for (let i = 0; i < 16; i += 1) {
      const j = offset + i * 4;
      w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15];
      const w2 = w[i - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = this.h[0];
    let b = this.h[1];
    let c = this.h[2];
    let d = this.h[3];
    let e = this.h[4];
    let f = this.h[5];
    let g = this.h[6];
    let h = this.h[7];

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    this.h[0] = (this.h[0] + a) >>> 0;
    this.h[1] = (this.h[1] + b) >>> 0;
    this.h[2] = (this.h[2] + c) >>> 0;
    this.h[3] = (this.h[3] + d) >>> 0;
    this.h[4] = (this.h[4] + e) >>> 0;
    this.h[5] = (this.h[5] + f) >>> 0;
    this.h[6] = (this.h[6] + g) >>> 0;
    this.h[7] = (this.h[7] + h) >>> 0;
  }

  update(input) {
    if (this.finished) {
      throw new Error('Sha256Hasher already finalized');
    }
    const data = input instanceof Uint8Array ? input : new Uint8Array(input);
    const len = data.length;
    if (len === 0) {
      return this;
    }
    this.totalBytes += len;
    let offset = 0;

    if (this.bufLen > 0) {
      const needed = 64 - this.bufLen;
      if (len < needed) {
        this.buf.set(data, this.bufLen);
        this.bufLen += len;
        return this;
      }
      this.buf.set(data.subarray(0, needed), this.bufLen);
      this.compress(this.buf, 0);
      this.bufLen = 0;
      offset = needed;
    }

    while (offset + 64 <= len) {
      this.compress(data, offset);
      offset += 64;
    }

    if (offset < len) {
      const rem = len - offset;
      this.buf.set(data.subarray(offset), 0);
      this.bufLen = rem;
    }
    return this;
  }

  digestBytes() {
    if (this.finished) {
      throw new Error('Sha256Hasher already finalized');
    }
    this.finished = true;
    const bitLenHigh = Math.floor(this.totalBytes / 0x20000000);
    const bitLenLow = (this.totalBytes * 8) >>> 0;

    this.buf[this.bufLen] = 0x80;
    this.bufLen += 1;

    if (this.bufLen > 56) {
      this.buf.fill(0, this.bufLen, 64);
      this.compress(this.buf, 0);
      this.bufLen = 0;
    }

    this.buf.fill(0, this.bufLen, 56);
    const view = new DataView(this.buf.buffer, this.buf.byteOffset, 64);
    view.setUint32(56, bitLenHigh >>> 0, false);
    view.setUint32(60, bitLenLow >>> 0, false);
    this.compress(this.buf, 0);

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i += 1) {
      outView.setUint32(i * 4, this.h[i], false);
    }
    return out;
  }

  digestHex() {
    return bytesToHex(this.digestBytes());
  }
}

export function hmacSha256Hex(keyText, msgText) {
  const enc = new TextEncoder();
  const rawKey = enc.encode(String(keyText));
  const msgBytes = enc.encode(String(msgText));
  const blockKey = new Uint8Array(64);
  if (rawKey.byteLength > 64) {
    const hashed = new Sha256Hasher().update(rawKey).digestBytes();
    blockKey.set(hashed, 0);
  } else {
    blockKey.set(rawKey, 0);
  }
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  for (let i = 0; i < 64; i += 1) {
    ipad[i] = blockKey[i] ^ 0x36;
    opad[i] = blockKey[i] ^ 0x5c;
  }
  const inner = new Sha256Hasher().update(ipad).update(msgBytes).digestBytes();
  return new Sha256Hasher().update(opad).update(inner).digestHex();
}

export function constantTimeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0 || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function createSha256TapStream({ onChunk = null, signal = undefined } = {}) {
  const hasher = new Sha256Hasher();
  let digest = null;
  let bytesSeen = 0;

  const transform = new TransformStream({
    transform(chunk, controller) {
      if (signal?.aborted) {
        const err = new Error('Transfer aborted');
        err.name = 'AbortError';
        controller.error(err);
        return;
      }
      const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
      hasher.update(bytes);
      bytesSeen += bytes.byteLength;
      if (onChunk) {
        onChunk(bytesSeen, bytes.byteLength);
      }
      controller.enqueue(bytes);
    },
    flush() {
      digest = hasher.digestHex();
    },
  });

  return {
    readable: transform.readable,
    writable: transform.writable,
    getBytesSeen() {
      return bytesSeen;
    },
    getDigestHex() {
      if (digest === null) {
        digest = hasher.digestHex();
      }
      return digest;
    },
  };
}
