// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

import { createSha256TapStream } from './sha256-stream.mjs';
import { ZstdDecompressStream } from './zstd-stream.mjs';

const LOCAL_SLICE_BYTES = 256 * 1024;

export class StreamTransferError extends Error {
  constructor(message, code = 'STREAM_TRANSFER_ERROR') {
    super(message);
    this.name = 'StreamTransferError';
    this.code = code;
  }
}

function makeAbortError(message = 'Operation cancelled') {
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

export function createBlobReadableStream(blob, { chunkSize = LOCAL_SLICE_BYTES, signal = undefined } = {}) {
  if (!blob || typeof blob.size !== 'number') {
    throw new StreamTransferError('Invalid local file source', 'INVALID_SOURCE');
  }
  if (typeof blob.stream === 'function' && !signal) {
    return blob.stream();
  }
  let offset = 0;
  return new ReadableStream({
    async pull(controller) {
      if (signal?.aborted) {
        controller.error(makeAbortError());
        return;
      }
      if (offset >= blob.size) {
        controller.close();
        return;
      }
      const end = Math.min(offset + chunkSize, blob.size);
      const buf = await blob.slice(offset, end).arrayBuffer();
      offset = end;
      controller.enqueue(new Uint8Array(buf));
    },
  });
}

export async function openArtifactStream(source, { fetchImpl = globalThis.fetch, signal = undefined } = {}) {
  if (signal?.aborted) {
    throw makeAbortError();
  }
  if (!source || typeof source !== 'object') {
    throw new StreamTransferError('Missing artifact source', 'MISSING_SOURCE');
  }
  if (source.kind === 'local') {
    const stream = createBlobReadableStream(source.file, { signal });
    return {
      stream,
      compressedBytes: source.file.size,
      rawBytes: source.rawBytes || source.file.size,
      rawBytesEstimated: Boolean(source.rawBytesEstimated),
      expectedSha256: source.expectedSha256 || null,
      expectedRawSha256: source.expectedRawSha256 || null,
      compression: source.compression || 'none',
      filename: source.filename || source.file.name,
    };
  }
  if (source.kind === 'remote') {
    if (typeof fetchImpl !== 'function') {
      throw new StreamTransferError('Fetch API unavailable', 'NO_FETCH');
    }
    let response;
    try {
      response = await fetchImpl(source.url, {
        mode: 'cors',
        credentials: 'omit',
        cache: 'no-store',
        signal,
      });
    } catch (err) {
      if (err?.name === 'AbortError') {
        throw err;
      }
      throw new StreamTransferError(
        `Failed to fetch ${source.filename} from ${source.url}: ${err?.message || 'CORS or network error'}. Download the file manually and use Local File Drop.`,
        'CORS_OR_NETWORK',
      );
    }
    if (!response.ok || !response.body) {
      throw new StreamTransferError(
        `Download failed for ${source.filename}: HTTP ${response.status}`,
        'HTTP_ERROR',
      );
    }
    const contentLength = Number.parseInt(response.headers?.get?.('content-length') || '', 10);
    return {
      stream: response.body,
      compressedBytes: Number.isFinite(contentLength) && contentLength > 0 ? contentLength : source.compressedBytes || 0,
      rawBytes: source.rawBytes || 0,
      rawBytesEstimated: Boolean(source.rawBytesEstimated),
      expectedSha256: source.expectedSha256 || null,
      expectedRawSha256: source.expectedRawSha256 || null,
      compression: source.compression || 'none',
      filename: source.filename,
    };
  }
  throw new StreamTransferError(`Unsupported artifact source kind "${String(source.kind)}"`, 'INVALID_SOURCE');
}

export function createDecompressTransform(compression, { zstdFactory = null } = {}) {
  if (!compression || compression === 'none') {
    return null;
  }
  if (compression === 'gzip') {
    if (typeof globalThis.DecompressionStream !== 'function') {
      throw new StreamTransferError(
        'Browser does not support native DecompressionStream("gzip")',
        'NO_GZIP_STREAM',
      );
    }
    return new globalThis.DecompressionStream('gzip');
  }
  if (compression === 'zstd') {
    if (typeof zstdFactory === 'function') {
      return zstdFactory();
    }
    return new ZstdDecompressStream();
  }
  throw new StreamTransferError(
    `Unsupported compression format "${compression}" in browser streaming; use .img, .img.gz, or .img.zst`,
    'UNSUPPORTED_COMPRESSION',
  );
}

const MAX_DECOMPRESSED_HARD_BYTES = 16 * 1024 * 1024 * 1024;

function createByteLimitTransform(maxBytes, filename) {
  let seen = 0;
  const stream = new TransformStream({
    transform(chunk, controller) {
      const len = chunk?.byteLength ?? 0;
      seen += len;
      if (seen > maxBytes) {
        controller.error(
          new StreamTransferError(
            `Decompressed stream for ${filename} exceeded limit of ${maxBytes} bytes`,
            'DECOMPRESSION_LIMIT_EXCEEDED',
          ),
        );
        return;
      }
      controller.enqueue(chunk);
    },
  });
  stream.getSeen = () => seen;
  return stream;
}

export async function streamVerifiedArtifactToSink({
  source,
  sink,
  fetchImpl = globalThis.fetch,
  zstdFactory = null,
  maxDecompressedBytes = null,
  signal = undefined,
  onProgress = null,
}) {
  const opened = await openArtifactStream(source, { fetchImpl, signal });
  let compressedRead = 0;
  let decompressedWritten = 0;

  const declaredLimit = opened.rawBytes && !opened.rawBytesEstimated
    ? Math.ceil(opened.rawBytes * 1.05) + 16 * 1024 * 1024
    : MAX_DECOMPRESSED_HARD_BYTES;
  const effectiveMaxBytes = Math.min(
    MAX_DECOMPRESSED_HARD_BYTES,
    Number.isFinite(maxDecompressedBytes) && maxDecompressedBytes > 0
      ? maxDecompressedBytes
      : declaredLimit,
  );

  const emitProgress = () => {
    if (onProgress) {
      onProgress({
        filename: opened.filename,
        compressedRead,
        compressedTotal: opened.compressedBytes,
        decompressedWritten,
        rawTotal: opened.rawBytes,
      });
    }
  };

  const shaTap = createSha256TapStream({
    signal,
    onChunk(totalSeen) {
      compressedRead = totalSeen;
      emitProgress();
    },
  });

  const decompressor = createDecompressTransform(opened.compression, { zstdFactory });
  const limiter = createByteLimitTransform(effectiveMaxBytes, opened.filename);
  const rawShaTap = decompressor ? createSha256TapStream({ signal }) : null;

  let pipelineReadable;
  if (decompressor) {
    pipelineReadable = opened.stream
      .pipeThrough(shaTap)
      .pipeThrough(decompressor)
      .pipeThrough(limiter)
      .pipeThrough(rawShaTap);
  } else {
    pipelineReadable = opened.stream.pipeThrough(shaTap).pipeThrough(limiter);
  }

  await sink(pipelineReadable, {
    signal,
    onBytesWritten(bytesWritten) {
      decompressedWritten = bytesWritten;
      emitProgress();
    },
  });

  if (signal?.aborted) {
    throw makeAbortError();
  }

  const actualSha256 = shaTap.getDigestHex();
  const actualRawSha256 = rawShaTap ? rawShaTap.getDigestHex() : actualSha256;
  if (opened.expectedSha256 && actualSha256 !== opened.expectedSha256.toLowerCase()) {
    throw new StreamTransferError(
      `SHA-256 mismatch for ${opened.filename}: expected ${opened.expectedSha256.toLowerCase()}, got ${actualSha256}`,
      'SHA256_MISMATCH',
    );
  }
  if (opened.expectedRawSha256 && actualRawSha256 !== opened.expectedRawSha256.toLowerCase()) {
    throw new StreamTransferError(
      `Decompressed SHA-256 mismatch for ${opened.filename}: expected ${opened.expectedRawSha256.toLowerCase()}, got ${actualRawSha256}`,
      'RAW_SHA256_MISMATCH',
    );
  }
  const totalDecompressed = limiter.getSeen();
  if (opened.rawBytes > 0 && !opened.rawBytesEstimated && totalDecompressed !== opened.rawBytes) {
    throw new StreamTransferError(
      `Decompressed size mismatch for ${opened.filename}: expected ${opened.rawBytes} bytes, got ${totalDecompressed}`,
      'SIZE_MISMATCH',
    );
  }

  return {
    filename: opened.filename,
    sha256: actualSha256,
    rawSha256: actualRawSha256,
    verified: Boolean(opened.expectedSha256),
    compressedBytes: compressedRead,
    decompressedBytes: decompressedWritten || totalDecompressed,
  };
}
