// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import test from 'node:test';
import zlib from 'node:zlib';

import { Sha256Hasher, constantTimeEqualHex, hmacSha256Hex } from '../src/sha256-stream.mjs';
import { streamVerifiedArtifactToSink } from '../src/streams.mjs';
import { ZstdDecompressStream } from '../src/zstd-stream.mjs';

const ZSTD_FIXTURES = {
  text: {
    zstBase64: 'KLUv/QRonQEA4kIKEMDrYC0gEm4M2bi6KgEhhwXgMNPdfTaRo9VztK2jaRAnuYSh8ntlJAoBAP43/qoMCo7PDw==',
    expected: Buffer.from('pockd native arm64 linux container on android\n'.repeat(40)),
  },
  rle: {
    zstBase64: 'KLUv/QRoTQAACAABAPx/HQgBpBVX8Q==',
    expected: Buffer.alloc(65536, 0x00),
  },
  mixed: {
    zstBase64: 'KLUv/QRoJQEAmABFWFQ0LVNVUEVSQkxPQ0stTVUEAPz/9pLizR9EAZb/e3AFecjUvw==',
    expected: Buffer.concat([
      Buffer.alloc(8192, 0x00),
      Buffer.from('EXT4-SUPERBLOCK-MOCK'.repeat(80)),
      Buffer.alloc(8192, 0x55),
    ]),
  },
};

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function makeBlob(name, buf) {
  const bytes = new Uint8Array(buf);
  return {
    name,
    size: bytes.byteLength,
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

async function decodeZstdChunked(zstBytes, chunkSize) {
  const rs = new ReadableStream({
    start(controller) {
      for (let i = 0; i < zstBytes.length; i += chunkSize) {
        controller.enqueue(zstBytes.subarray(i, Math.min(zstBytes.length, i + chunkSize)));
      }
      controller.close();
    },
  });
  const chunks = [];
  const reader = rs.pipeThrough(new ZstdDecompressStream()).getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

test('Sha256Hasher matches Node crypto across FIPS boundaries and random buffers', () => {
  const vectors = [
    Buffer.alloc(0),
    Buffer.from('abc'),
    Buffer.alloc(55, 0x61),
    Buffer.alloc(56, 0x62),
    Buffer.alloc(63, 0x63),
    Buffer.alloc(64, 0x64),
    Buffer.alloc(65, 0x65),
    crypto.randomBytes(73729),
  ];
  for (const vec of vectors) {
    const hasher = new Sha256Hasher();
    for (let i = 0; i < vec.length; i += 19) {
      hasher.update(vec.subarray(i, Math.min(vec.length, i + 19)));
    }
    assert.equal(hasher.digestHex(), sha256Hex(vec));
  }

  const hmacCases = [
    ['Jefe', 'what do ya want for nothing?'],
    ['a'.repeat(64), `pockd-server-v1:${'1'.repeat(64)}:${'2'.repeat(64)}`],
    ['k'.repeat(131), 'oversize key longer than sixty four byte sha256 block'],
    ['', 'empty key'],
  ];
  for (const [key, msg] of hmacCases) {
    const expected = crypto.createHmac('sha256', key).update(msg).digest('hex');
    assert.equal(hmacSha256Hex(key, msg), expected);
  }
  assert.equal(constantTimeEqualHex('abcd', 'abcd'), true);
  assert.equal(constantTimeEqualHex('abcd', 'abce'), false);
  assert.equal(constantTimeEqualHex('abcd', 'abc'), false);
  assert.equal(constantTimeEqualHex('', ''), false);
});

test('ZstdDecompressStream decodes embedded real zstd -19 fixtures and rejects corrupt frames', async () => {
  for (const [name, fixture] of Object.entries(ZSTD_FIXTURES)) {
    const zst = Buffer.from(fixture.zstBase64, 'base64');
    const decoded = await decodeZstdChunked(zst, 7);
    assert.equal(decoded.equals(fixture.expected), true, `fixture ${name} mismatch`);
  }

  const combinedZst = Buffer.concat([
    Buffer.from([0x50, 0x2a, 0x4d, 0x18, 0x04, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef]),
    Buffer.from(ZSTD_FIXTURES.text.zstBase64, 'base64'),
    Buffer.from(ZSTD_FIXTURES.mixed.zstBase64, 'base64'),
  ]);
  const combinedOut = await decodeZstdChunked(combinedZst, 5);
  assert.equal(
    combinedOut.equals(Buffer.concat([ZSTD_FIXTURES.text.expected, ZSTD_FIXTURES.mixed.expected])),
    true,
  );

  await assert.rejects(decodeZstdChunked(Buffer.from([0x00, 0x01, 0x02, 0x03]), 4), /Invalid Zstandard magic/);
  await assert.rejects(
    decodeZstdChunked(Buffer.from(ZSTD_FIXTURES.text.zstBase64, 'base64').subarray(0, 12), 4),
    /Truncated Zstandard/,
  );

  const badDictFrame = Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0x21, 0x07, 0x00]);
  await assert.rejects(decodeZstdChunked(badDictFrame, 7), /Unsupported Zstandard dictionary/);
});

test('ZstdDecompressStream matches live zstd CLI across levels and sliding-window wraparound when installed', async (t) => {
  try {
    execFileSync('zstd', ['--version'], { stdio: 'ignore' });
  } catch {
    t.skip('zstd CLI not present on host');
    return;
  }
  const chunk = Buffer.from('pockd pockd ext4 rootfs block\n'.repeat(400));
  const payload = Buffer.concat([
    Buffer.alloc(131072, 0),
    chunk,
    crypto.randomBytes(8192),
    chunk,
    Buffer.alloc(262144, 0),
    chunk,
    crypto.randomBytes(4096),
  ]);
  for (const args of [['-1'], ['-3'], ['--zstd=wlog=17,slog=17']]) {
    const zst = execFileSync('zstd', [...args, '-q', '-c'], { input: payload });
    const decoded = await decodeZstdChunked(zst, 2048);
    assert.equal(decoded.equals(payload), true, `zstd ${args.join(' ')} mismatch`);
  }
});

test('streamVerifiedArtifactToSink verifies compressed SHA-256 for gzip and zstd and rejects tampered streams', async () => {
  const rawImg = Buffer.concat([Buffer.alloc(32768, 0x00), Buffer.from('POCKD-ROOTFS-PAYLOAD'.repeat(200))]);
  const gzBytes = zlib.gzipSync(rawImg);
  const gzSha = sha256Hex(gzBytes);

  const collectedGz = [];
  const resGz = await streamVerifiedArtifactToSink({
    source: {
      kind: 'local',
      file: makeBlob('rootfs-debian-arm64.img.gz', gzBytes),
      filename: 'rootfs-debian-arm64.img.gz',
      rawBytes: rawImg.length,
      expectedSha256: gzSha,
      compression: 'gzip',
    },
    sink: async (readable, { onBytesWritten }) => {
      let written = 0;
      const reader = readable.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        collectedGz.push(Buffer.from(value));
        written += value.byteLength;
        onBytesWritten(written);
      }
    },
  });
  assert.equal(resGz.verified, true);
  assert.equal(resGz.sha256, gzSha);
  assert.equal(resGz.rawSha256, sha256Hex(rawImg));
  assert.equal(Buffer.concat(collectedGz).equals(rawImg), true);

  await assert.rejects(
    streamVerifiedArtifactToSink({
      source: {
        kind: 'local',
        file: makeBlob('rootfs-debian-arm64.img.gz', gzBytes),
        filename: 'rootfs-debian-arm64.img.gz',
        rawBytes: rawImg.length,
        expectedSha256: gzSha,
        expectedRawSha256: '0'.repeat(64),
        compression: 'gzip',
      },
      sink: async (readable) => {
        const reader = readable.getReader();
        while (!(await reader.read()).done) {
        }
      },
    }),
    (err) => err.code === 'RAW_SHA256_MISMATCH',
  );

  await assert.rejects(
    streamVerifiedArtifactToSink({
      source: {
        kind: 'local',
        file: makeBlob('rootfs-debian-arm64.img.gz', gzBytes),
        filename: 'rootfs-debian-arm64.img.gz',
        rawBytes: rawImg.length + 4096,
        rawBytesEstimated: false,
        expectedSha256: gzSha,
        compression: 'gzip',
      },
      sink: async (readable) => {
        const reader = readable.getReader();
        while (!(await reader.read()).done) {
        }
      },
    }),
    (err) => err.code === 'SIZE_MISMATCH',
  );

  const zstBytes = Buffer.from(ZSTD_FIXTURES.mixed.zstBase64, 'base64');
  const zstSha = sha256Hex(zstBytes);
  const collectedZst = [];
  const resZst = await streamVerifiedArtifactToSink({
    source: {
      kind: 'local',
      file: makeBlob('rootfs-alpine-arm64.img.zst', zstBytes),
      filename: 'rootfs-alpine-arm64.img.zst',
      rawBytes: ZSTD_FIXTURES.mixed.expected.length,
      expectedSha256: zstSha,
      compression: 'zstd',
    },
    sink: async (readable, { onBytesWritten }) => {
      let written = 0;
      const reader = readable.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        collectedZst.push(Buffer.from(value));
        written += value.byteLength;
        onBytesWritten(written);
      }
    },
  });
  assert.equal(resZst.verified, true);
  assert.equal(Buffer.concat(collectedZst).equals(ZSTD_FIXTURES.mixed.expected), true);

  await assert.rejects(
    streamVerifiedArtifactToSink({
      source: {
        kind: 'local',
        file: makeBlob('rootfs-debian-arm64.img.gz', gzBytes),
        filename: 'rootfs-debian-arm64.img.gz',
        rawBytes: rawImg.length,
        expectedSha256: 'f'.repeat(64),
        compression: 'gzip',
      },
      sink: async (readable) => {
        const reader = readable.getReader();
        while (!(await reader.read()).done) {
        }
      },
    }),
    (err) => err.code === 'SHA256_MISMATCH',
  );

  await assert.rejects(
    streamVerifiedArtifactToSink({
      source: {
        kind: 'local',
        file: makeBlob('bomb.img.gz', gzBytes),
        filename: 'bomb.img.gz',
        rawBytes: rawImg.length,
        expectedSha256: gzSha,
        compression: 'gzip',
      },
      maxDecompressedBytes: 1024,
      sink: async (readable) => {
        const reader = readable.getReader();
        while (!(await reader.read()).done) {
        }
      },
    }),
    (err) => err.code === 'DECOMPRESSION_LIMIT_EXCEEDED',
  );
});
