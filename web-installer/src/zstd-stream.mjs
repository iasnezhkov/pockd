// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

const ZSTD_MAGIC = 0xfd2fb528;
const SKIPPABLE_MAGIC_MASK = 0xfffffff0;
const SKIPPABLE_MAGIC_BASE = 0x184d2a50;
const MAX_BLOCK_SIZE = 128 * 1024;
const MAX_WINDOW_SIZE = 128 * 1024 * 1024;
const MAX_HUFF_BITS = 11;

const LL_DEFAULT_DIST = new Int16Array([
  4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2,
  2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
]);
const ML_DEFAULT_DIST = new Int16Array([
  1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1,
  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
  1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
]);
const OF_DEFAULT_DIST = new Int16Array([
  1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1,
  1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
]);

const LL_BASE = new Uint32Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096,
  8192, 16384, 32768, 65536,
]);
const LL_BITS = new Uint8Array([
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12,
  13, 14, 15, 16,
]);

const ML_BASE = new Uint32Array([
  3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
  19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
  35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
  4099, 8195, 16387, 32771, 65539,
]);
const ML_BITS = new Uint8Array([
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11,
  12, 13, 14, 15, 16,
]);

export class ZstdError extends Error {
  constructor(message, code = 'ZSTD_ERROR') {
    super(message);
    this.name = 'ZstdError';
    this.code = code;
  }
}

function readU16LE(buf, pos) {
  return buf[pos] | (buf[pos + 1] << 8);
}

function readU32LE(buf, pos) {
  return (buf[pos] | (buf[pos + 1] << 8) | (buf[pos + 2] << 16) | (buf[pos + 3] << 24)) >>> 0;
}

function highBit(val) {
  return 31 - Math.clz32(val >>> 0);
}

function buildFseTable(normCounts, numSymbols, tableLog) {
  const tableSize = 1 << tableLog;
  const tableMask = tableSize - 1;
  const step = (tableSize >>> 1) + (tableSize >>> 3) + 3;
  const symbols = new Uint8Array(tableSize);
  const numBits = new Uint8Array(tableSize);
  const baseline = new Uint16Array(tableSize);
  const symbolNext = new Uint16Array(numSymbols);

  let highThreshold = tableSize - 1;
  for (let s = 0; s < numSymbols; s += 1) {
    if (normCounts[s] === -1) {
      symbols[highThreshold] = s;
      highThreshold -= 1;
      symbolNext[s] = 1;
    } else {
      symbolNext[s] = normCounts[s];
    }
  }

  let pos = 0;
  for (let s = 0; s < numSymbols; s += 1) {
    const count = normCounts[s];
    for (let i = 0; i < count; i += 1) {
      symbols[pos] = s;
      pos = (pos + step) & tableMask;
      while (pos > highThreshold) {
        pos = (pos + step) & tableMask;
      }
    }
  }
  if (pos !== 0) {
    throw new ZstdError('Corrupt FSE distribution table', 'BAD_FSE_TABLE');
  }

  for (let i = 0; i < tableSize; i += 1) {
    const s = symbols[i];
    const nextState = symbolNext[s];
    symbolNext[s] = nextState + 1;
    const nb = tableLog - highBit(nextState);
    numBits[i] = nb;
    baseline[i] = (nextState << nb) - tableSize;
  }

  return { tableLog, symbols, numBits, baseline };
}

function buildRleFseTable(symbol) {
  return {
    tableLog: 0,
    symbols: Uint8Array.of(symbol),
    numBits: Uint8Array.of(0),
    baseline: Uint16Array.of(0),
  };
}

const DEFAULT_LL_TABLE = buildFseTable(LL_DEFAULT_DIST, LL_DEFAULT_DIST.length, 6);
const DEFAULT_ML_TABLE = buildFseTable(ML_DEFAULT_DIST, ML_DEFAULT_DIST.length, 6);
const DEFAULT_OF_TABLE = buildFseTable(OF_DEFAULT_DIST, OF_DEFAULT_DIST.length, 5);

function readFseTable(src, start, end, maxSymbolValue, maxAccuracyLog) {
  if (start >= end) {
    throw new ZstdError('Truncated FSE table header', 'TRUNCATED_FSE');
  }
  let bitPos = start * 8;
  const maxBitPos = end * 8;

  const peekBits = (n) => {
    const byteIdx = bitPos >>> 3;
    const bitOff = bitPos & 7;
    let val = 0;
    const bytesNeeded = ((bitOff + n + 7) >>> 3);
    for (let i = 0; i < bytesNeeded; i += 1) {
      const b = byteIdx + i < end ? src[byteIdx + i] : 0;
      val |= b << (i * 8);
    }
    return (val >>> bitOff) & ((1 << n) - 1);
  };

  const accuracyLog = peekBits(4) + 5;
  if (accuracyLog > maxAccuracyLog) {
    throw new ZstdError(`FSE accuracy log ${accuracyLog} exceeds max ${maxAccuracyLog}`, 'BAD_FSE_LOG');
  }
  bitPos += 4;

  let remaining = (1 << accuracyLog) + 1;
  let threshold = 1 << accuracyLog;
  let nbBits = accuracyLog + 1;
  let symbol = 0;
  let prevZero = false;
  const normCounts = new Int16Array(maxSymbolValue + 1);

  while (remaining > 1 && symbol <= maxSymbolValue) {
    if (bitPos > maxBitPos) {
      throw new ZstdError('Truncated FSE table body', 'TRUNCATED_FSE');
    }
    if (prevZero) {
      let repeat = peekBits(2);
      bitPos += 2;
      while (repeat === 3) {
        symbol += 3;
        repeat = peekBits(2);
        bitPos += 2;
      }
      symbol += repeat;
      if (symbol > maxSymbolValue) {
        break;
      }
    }

    const maxVal = 2 * threshold - 1 - remaining;
    let count;
    const low = peekBits(nbBits - 1);
    if (low < maxVal) {
      count = low;
      bitPos += nbBits - 1;
    } else {
      count = peekBits(nbBits);
      if (count >= threshold) {
        count -= maxVal;
      }
      bitPos += nbBits;
    }
    count -= 1;

    if (count === -1) {
      remaining -= 1;
    } else {
      remaining -= count;
    }
    if (remaining < 1) {
      throw new ZstdError('Corrupt FSE probabilities overflow', 'BAD_FSE_PROB');
    }
    normCounts[symbol] = count;
    symbol += 1;
    prevZero = count === 0;

    while (remaining < threshold) {
      nbBits -= 1;
      threshold >>>= 1;
    }
  }

  if (remaining !== 1) {
    throw new ZstdError('Corrupt FSE table did not normalize to 1', 'BAD_FSE_NORM');
  }
  const bytesRead = ((bitPos + 7) >>> 3) - start;
  if (start + bytesRead > end) {
    throw new ZstdError('FSE table extends beyond block boundary', 'TRUNCATED_FSE');
  }
  return {
    table: buildFseTable(normCounts, symbol, accuracyLog),
    bytesRead,
  };
}

class ReverseBitReader {
  constructor(src, start, end) {
    if (end <= start) {
      throw new ZstdError('Empty reverse bitstream', 'EMPTY_BITSTREAM');
    }
    const lastByte = src[end - 1];
    if (lastByte === 0) {
      throw new ZstdError('Corrupt reverse bitstream sentinel byte is zero', 'BAD_BITSTREAM');
    }
    this.src = src;
    this.start = start;
    this.bitIndex = (end - start) * 8 - (8 - highBit(lastByte));
  }

  remainingBits() {
    return this.bitIndex;
  }

  readBits(n) {
    if (n === 0) {
      return 0;
    }
    if (n > this.bitIndex) {
      throw new ZstdError('Reverse bitstream underflow', 'BITSTREAM_UNDERFLOW');
    }
    this.bitIndex -= n;
    const absBit = this.start * 8 + this.bitIndex;
    let bytePos = absBit >>> 3;
    let bitOff = absBit & 7;
    let left = n;
    let out = 0;
    let shift = 0;
    while (left > 0) {
      const avail = 8 - bitOff;
      const take = left < avail ? left : avail;
      const mask = (1 << take) - 1;
      const chunk = (this.src[bytePos] >>> bitOff) & mask;
      out = out + chunk * (2 ** shift);
      shift += take;
      left -= take;
      bytePos += 1;
      bitOff = 0;
    }
    return out;
  }

  peekBitsPadded(n) {
    if (n === 0) {
      return 0;
    }
    if (this.bitIndex >= n) {
      const target = this.bitIndex - n;
      const absBit = this.start * 8 + target;
      let bytePos = absBit >>> 3;
      let bitOff = absBit & 7;
      let left = n;
      let out = 0;
      let shift = 0;
      while (left > 0) {
        const avail = 8 - bitOff;
        const take = left < avail ? left : avail;
        const chunk = (this.src[bytePos] >>> bitOff) & ((1 << take) - 1);
        out |= chunk << shift;
        shift += take;
        left -= take;
        bytePos += 1;
        bitOff = 0;
      }
      return out;
    }
    const availBits = this.bitIndex;
    if (availBits === 0) {
      return 0;
    }
    const saved = this.bitIndex;
    const low = this.readBits(availBits);
    this.bitIndex = saved;
    return low << (n - availBits);
  }

  consumeBits(n) {
    this.bitIndex -= n;
    if (this.bitIndex < 0) {
      throw new ZstdError('Reverse bitstream over-consumed', 'BITSTREAM_UNDERFLOW');
    }
  }
}

function buildHuffmanTable(weights, numWeights) {
  let weightSum = 0;
  for (let i = 0; i < numWeights; i += 1) {
    const w = weights[i];
    if (w > MAX_HUFF_BITS) {
      throw new ZstdError(`Huffman weight ${w} exceeds ${MAX_HUFF_BITS}`, 'BAD_HUFF_WEIGHT');
    }
    if (w > 0) {
      weightSum += 1 << (w - 1);
    }
  }
  if (weightSum === 0) {
    throw new ZstdError('Empty Huffman weight table', 'BAD_HUFF_WEIGHT');
  }
  const maxBits = highBit(weightSum) + 1;
  if (maxBits > MAX_HUFF_BITS) {
    throw new ZstdError(`Huffman maxBits ${maxBits} exceeds ${MAX_HUFF_BITS}`, 'BAD_HUFF_BITS');
  }
  const totalWeight = 1 << maxBits;
  const leftOver = totalWeight - weightSum;
  if (leftOver <= 0 || (leftOver & (leftOver - 1)) !== 0) {
    throw new ZstdError('Corrupt Huffman weight sum (remainder is not a power of two)', 'BAD_HUFF_SUM');
  }
  const lastWeight = highBit(leftOver) + 1;
  const allWeights = new Uint8Array(numWeights + 1);
  allWeights.set(weights.subarray(0, numWeights), 0);
  allWeights[numWeights] = lastWeight;
  const totalSymbols = numWeights + 1;

  const rankCounts = new Uint16Array(MAX_HUFF_BITS + 2);
  for (let s = 0; s < totalSymbols; s += 1) {
    rankCounts[allWeights[s]] += 1;
  }

  const rankStarts = new Uint16Array(MAX_HUFF_BITS + 2);
  let idx = 0;
  for (let w = 1; w <= maxBits; w += 1) {
    rankStarts[w] = idx;
    idx += rankCounts[w] * (1 << (w - 1));
  }
  if (idx !== totalWeight) {
    throw new ZstdError('Huffman table did not fill exact power-of-two space', 'BAD_HUFF_FILL');
  }

  const symbols = new Uint8Array(totalWeight);
  const numBits = new Uint8Array(totalWeight);
  for (let s = 0; s < totalSymbols; s += 1) {
    const w = allWeights[s];
    if (w === 0) {
      continue;
    }
    const nb = maxBits + 1 - w;
    const len = 1 << (w - 1);
    const start = rankStarts[w];
    for (let j = 0; j < len; j += 1) {
      symbols[start + j] = s;
      numBits[start + j] = nb;
    }
    rankStarts[w] = start + len;
  }

  return { maxBits, symbols, numBits };
}

function readHuffmanTree(src, start, end) {
  if (start >= end) {
    throw new ZstdError('Truncated Huffman tree description', 'TRUNCATED_HUFF');
  }
  const headerByte = src[start];
  const weights = new Uint8Array(256);
  let numWeights = 0;
  let bytesConsumed = 0;

  if (headerByte >= 128) {
    numWeights = headerByte - 127;
    const payloadBytes = (numWeights + 1) >>> 1;
    if (start + 1 + payloadBytes > end) {
      throw new ZstdError('Truncated direct Huffman weights', 'TRUNCATED_HUFF');
    }
    for (let i = 0; i < numWeights; i += 1) {
      const b = src[start + 1 + (i >>> 1)];
      weights[i] = (i & 1) === 0 ? (b >>> 4) : (b & 0x0f);
    }
    bytesConsumed = 1 + payloadBytes;
  } else {
    const compressedSize = headerByte;
    if (start + 1 + compressedSize > end) {
      throw new ZstdError('Truncated FSE-compressed Huffman weights', 'TRUNCATED_HUFF');
    }
    const fseStart = start + 1;
    const fseEnd = fseStart + compressedSize;
    const { table, bytesRead } = readFseTable(src, fseStart, fseEnd, 12, 6);
    const bitStart = fseStart + bytesRead;
    const reader = new ReverseBitReader(src, bitStart, fseEnd);
    let state1 = reader.readBits(table.tableLog);
    let state2 = reader.readBits(table.tableLog);

    while (numWeights < 255) {
      weights[numWeights] = table.symbols[state1];
      numWeights += 1;
      const nb1 = table.numBits[state1];
      if (reader.remainingBits() < nb1) {
        weights[numWeights] = table.symbols[state2];
        numWeights += 1;
        break;
      }
      state1 = table.baseline[state1] + reader.readBits(nb1);

      if (numWeights >= 255) {
        break;
      }
      weights[numWeights] = table.symbols[state2];
      numWeights += 1;
      const nb2 = table.numBits[state2];
      if (reader.remainingBits() < nb2) {
        weights[numWeights] = table.symbols[state1];
        numWeights += 1;
        break;
      }
      state2 = table.baseline[state2] + reader.readBits(nb2);
    }
    bytesConsumed = 1 + compressedSize;
  }

  return {
    table: buildHuffmanTable(weights, numWeights),
    bytesConsumed,
  };
}

function decodeHuffmanStream(table, src, start, end, out, outStart, expectedLen) {
  const reader = new ReverseBitReader(src, start, end);
  const { maxBits, symbols, numBits } = table;
  let outPos = outStart;
  const outEnd = outStart + expectedLen;
  while (reader.remainingBits() > 0 && outPos < outEnd) {
    const idx = reader.peekBitsPadded(maxBits);
    const nb = numBits[idx];
    if (nb === 0) {
      throw new ZstdError('Invalid zero-bit Huffman code', 'BAD_HUFF_CODE');
    }
    reader.consumeBits(nb);
    out[outPos] = symbols[idx];
    outPos += 1;
  }
  if (outPos !== outEnd || reader.remainingBits() !== 0) {
    throw new ZstdError(
      `Huffman literal stream length mismatch: decoded ${outPos - outStart}/${expectedLen}, remainingBits=${reader.remainingBits()}`,
      'HUFF_LENGTH_MISMATCH',
    );
  }
}

class SlidingWindow {
  constructor(capacity) {
    this.capacity = Math.max(1, capacity);
    this.buf = new Uint8Array(Math.min(this.capacity, 262144));
    this.pos = 0;
    this.filled = 0;
    this.totalBytes = 0;
  }

  ensureCapacity(needed) {
    if (needed <= this.buf.byteLength) {
      return;
    }
    let nextSize = this.buf.byteLength;
    while (nextSize < needed && nextSize < this.capacity) {
      nextSize = Math.min(this.capacity, nextSize * 2);
    }
    const next = new Uint8Array(nextSize);
    if (this.filled > 0) {
      next.set(this.buf.subarray(0, this.filled), 0);
    }
    this.buf = next;
  }

  append(chunk) {
    const len = chunk.byteLength;
    if (len === 0) {
      return;
    }
    this.totalBytes += len;
    if (len >= this.capacity) {
      if (this.buf.byteLength < this.capacity) {
        this.buf = new Uint8Array(this.capacity);
      }
      this.buf.set(chunk.subarray(len - this.capacity), 0);
      this.pos = 0;
      this.filled = this.capacity;
      return;
    }
    if (this.filled < this.capacity) {
      if (this.filled + len <= this.capacity) {
        this.ensureCapacity(this.filled + len);
        this.buf.set(chunk, this.filled);
        this.filled += len;
        this.pos = this.filled === this.capacity ? 0 : this.filled;
        return;
      }
      this.ensureCapacity(this.capacity);
    }
    const first = Math.min(len, this.capacity - this.pos);
    this.buf.set(chunk.subarray(0, first), this.pos);
    const second = len - first;
    if (second > 0) {
      this.buf.set(chunk.subarray(first), 0);
    }
    this.pos = (this.pos + len) % this.capacity;
    this.filled = this.capacity;
  }

  copyTailTo(distanceFromEnd, count, dst, dstPos) {
    if (distanceFromEnd <= 0 || distanceFromEnd > this.filled) {
      throw new ZstdError(
        `Match offset ${distanceFromEnd} exceeds available window ${this.filled}`,
        'OFFSET_OUT_OF_WINDOW',
      );
    }
    let startIdx;
    if (this.filled < this.capacity) {
      startIdx = this.filled - distanceFromEnd;
      dst.set(this.buf.subarray(startIdx, startIdx + count), dstPos);
      return;
    }
    startIdx = (this.pos - distanceFromEnd + this.capacity) % this.capacity;
    const first = Math.min(count, this.capacity - startIdx);
    dst.set(this.buf.subarray(startIdx, startIdx + first), dstPos);
    if (count > first) {
      dst.set(this.buf.subarray(0, count - first), dstPos + first);
    }
  }
}

class ZstdStreamDecoder {
  constructor() {
    this.buffer = new Uint8Array(0);
    this.state = 'FRAME_HEADER';
    this.skipRemaining = 0;
    this.frame = null;
    this.currentBlock = null;
  }

  appendInput(chunk) {
    if (chunk.byteLength === 0) {
      return;
    }
    if (this.buffer.byteLength === 0) {
      this.buffer = chunk;
      return;
    }
    const merged = new Uint8Array(this.buffer.byteLength + chunk.byteLength);
    merged.set(this.buffer, 0);
    merged.set(chunk, this.buffer.byteLength);
    this.buffer = merged;
  }

  consume(n) {
    this.buffer = this.buffer.subarray(n);
  }

  tryParseFrameHeader() {
    if (this.buffer.byteLength < 4) {
      return false;
    }
    const magic = readU32LE(this.buffer, 0);
    if ((magic & SKIPPABLE_MAGIC_MASK) === SKIPPABLE_MAGIC_BASE) {
      if (this.buffer.byteLength < 8) {
        return false;
      }
      this.skipRemaining = readU32LE(this.buffer, 4);
      this.consume(8);
      this.state = 'SKIPPABLE';
      return true;
    }
    if (magic !== ZSTD_MAGIC) {
      throw new ZstdError(`Invalid Zstandard magic 0x${magic.toString(16)}`, 'BAD_MAGIC');
    }
    if (this.buffer.byteLength < 5) {
      return false;
    }
    const fhd = this.buffer[4];
    const fcsFlag = (fhd >>> 6) & 3;
    const singleSegment = ((fhd >>> 5) & 1) === 1;
    const reserved = (fhd >>> 3) & 1;
    if (reserved !== 0) {
      throw new ZstdError('Reserved bit set in Zstandard frame header', 'BAD_FRAME_HEADER');
    }
    const hasChecksum = ((fhd >>> 2) & 1) === 1;
    const dictIdFlag = fhd & 3;

    const windowDescBytes = singleSegment ? 0 : 1;
    const dictIdBytes = dictIdFlag === 0 ? 0 : 1 << (dictIdFlag - 1);
    let fcsBytes = 0;
    if (fcsFlag === 0) {
      fcsBytes = singleSegment ? 1 : 0;
    } else if (fcsFlag === 1) {
      fcsBytes = 2;
    } else if (fcsFlag === 2) {
      fcsBytes = 4;
    } else {
      fcsBytes = 8;
    }

    const headerLen = 5 + windowDescBytes + dictIdBytes + fcsBytes;
    if (this.buffer.byteLength < headerLen) {
      return false;
    }

    let pos = 5;
    let windowSize = 0;
    if (!singleSegment) {
      const wd = this.buffer[pos];
      pos += 1;
      const exponent = wd >>> 3;
      const mantissa = wd & 7;
      const windowBase = 2 ** (10 + exponent);
      windowSize = windowBase + (windowBase / 8) * mantissa;
    }

    if (dictIdBytes > 0) {
      let dictId = 0;
      for (let i = 0; i < dictIdBytes; i += 1) {
        dictId += this.buffer[pos + i] * (2 ** (8 * i));
      }
      pos += dictIdBytes;
      if (dictId !== 0) {
        throw new ZstdError(`Unsupported Zstandard dictionary ID ${dictId}`, 'UNSUPPORTED_DICT');
      }
    }

    let contentSize = null;
    if (fcsBytes === 1) {
      contentSize = this.buffer[pos];
    } else if (fcsBytes === 2) {
      contentSize = readU16LE(this.buffer, pos) + 256;
    } else if (fcsBytes === 4) {
      contentSize = readU32LE(this.buffer, pos);
    } else if (fcsBytes === 8) {
      const lo = readU32LE(this.buffer, pos);
      const hi = readU32LE(this.buffer, pos + 4);
      contentSize = hi * 0x100000000 + lo;
    }

    if (singleSegment) {
      windowSize = contentSize ?? 0;
    }
    if (windowSize > MAX_WINDOW_SIZE) {
      throw new ZstdError(
        `Zstandard window size (${Math.round(windowSize / (1024 * 1024))} MiB) exceeds browser limit (${MAX_WINDOW_SIZE / (1024 * 1024)} MiB); recompress with zstd -3 or gzip`,
        'WINDOW_TOO_LARGE',
      );
    }
    const blockMaxSize = Math.min(MAX_BLOCK_SIZE, Math.max(windowSize, 1));
    const windowCap = contentSize !== null ? Math.min(Math.max(windowSize, 1), Math.max(contentSize, 1)) : Math.max(windowSize, 1);

    this.consume(headerLen);
    this.frame = {
      hasChecksum,
      contentSize,
      windowSize,
      blockMaxSize,
      window: new SlidingWindow(windowCap),
      huffTable: null,
      llTable: null,
      ofTable: null,
      mlTable: null,
      rep: [1, 4, 8],
    };
    this.state = 'BLOCK_HEADER';
    return true;
  }

  decodeCompressedBlock(blockData) {
    const end = blockData.byteLength;
    let pos = 0;
    if (pos >= end) {
      throw new ZstdError('Empty compressed block', 'BAD_BLOCK');
    }

    const litHeader0 = blockData[pos];
    const litType = litHeader0 & 3;
    const sizeFormat = (litHeader0 >>> 2) & 3;
    let literals;

    if (litType === 0 || litType === 1) {
      let regenSize = 0;
      if (sizeFormat === 0 || sizeFormat === 2) {
        regenSize = litHeader0 >>> 3;
        pos += 1;
      } else if (sizeFormat === 1) {
        if (pos + 2 > end) {
          throw new ZstdError('Truncated literals header', 'TRUNCATED_LITERALS');
        }
        regenSize = (litHeader0 >>> 4) | (blockData[pos + 1] << 4);
        pos += 2;
      } else {
        if (pos + 3 > end) {
          throw new ZstdError('Truncated literals header', 'TRUNCATED_LITERALS');
        }
        regenSize = (litHeader0 >>> 4) | (blockData[pos + 1] << 4) | (blockData[pos + 2] << 12);
        pos += 3;
      }
      if (litType === 0) {
        if (pos + regenSize > end) {
          throw new ZstdError('Truncated raw literals', 'TRUNCATED_LITERALS');
        }
        literals = blockData.subarray(pos, pos + regenSize);
        pos += regenSize;
      } else {
        if (pos + 1 > end) {
          throw new ZstdError('Truncated RLE literal', 'TRUNCATED_LITERALS');
        }
        literals = new Uint8Array(regenSize);
        literals.fill(blockData[pos]);
        pos += 1;
      }
    } else {
      let numStreams = 4;
      let regenSize = 0;
      let compSize = 0;
      if (sizeFormat === 0 || sizeFormat === 1) {
        if (pos + 3 > end) {
          throw new ZstdError('Truncated Huffman literals header', 'TRUNCATED_LITERALS');
        }
        numStreams = sizeFormat === 0 ? 1 : 4;
        const val = blockData[pos] | (blockData[pos + 1] << 8) | (blockData[pos + 2] << 16);
        regenSize = (val >>> 4) & 0x3ff;
        compSize = (val >>> 14) & 0x3ff;
        pos += 3;
      } else if (sizeFormat === 2) {
        if (pos + 4 > end) {
          throw new ZstdError('Truncated Huffman literals header', 'TRUNCATED_LITERALS');
        }
        const val = readU32LE(blockData, pos);
        regenSize = (val >>> 4) & 0x3fff;
        compSize = (val >>> 18) & 0x3fff;
        pos += 4;
      } else {
        if (pos + 5 > end) {
          throw new ZstdError('Truncated Huffman literals header', 'TRUNCATED_LITERALS');
        }
        regenSize = (blockData[pos] >>> 4) | (blockData[pos + 1] << 4) | ((blockData[pos + 2] & 0x3f) << 12);
        compSize = (blockData[pos + 2] >>> 6) | (blockData[pos + 3] << 2) | (blockData[pos + 4] << 10);
        pos += 5;
      }
      if (pos + compSize > end) {
        throw new ZstdError('Truncated Huffman compressed literals', 'TRUNCATED_LITERALS');
      }
      const streamRegionEnd = pos + compSize;
      if (litType === 2) {
        const { table, bytesConsumed } = readHuffmanTree(blockData, pos, streamRegionEnd);
        this.frame.huffTable = table;
        pos += bytesConsumed;
      } else if (!this.frame.huffTable) {
        throw new ZstdError('Treeless literals block without previous Huffman table', 'MISSING_HUFF_TABLE');
      }

      literals = new Uint8Array(regenSize);
      if (numStreams === 1) {
        decodeHuffmanStream(this.frame.huffTable, blockData, pos, streamRegionEnd, literals, 0, regenSize);
      } else {
        if (pos + 6 > streamRegionEnd) {
          throw new ZstdError('Truncated 4-stream Huffman jump table', 'TRUNCATED_HUFF');
        }
        const s1Len = readU16LE(blockData, pos);
        const s2Len = readU16LE(blockData, pos + 2);
        const s3Len = readU16LE(blockData, pos + 4);
        const s1Start = pos + 6;
        const s2Start = s1Start + s1Len;
        const s3Start = s2Start + s2Len;
        const s4Start = s3Start + s3Len;
        if (s4Start > streamRegionEnd) {
          throw new ZstdError('4-stream Huffman jump table exceeds block', 'BAD_HUFF_JUMP');
        }
        const partLen = (regenSize + 3) >>> 2;
        const lastLen = regenSize - partLen * 3;
        decodeHuffmanStream(this.frame.huffTable, blockData, s1Start, s2Start, literals, 0, partLen);
        decodeHuffmanStream(this.frame.huffTable, blockData, s2Start, s3Start, literals, partLen, partLen);
        decodeHuffmanStream(this.frame.huffTable, blockData, s3Start, s4Start, literals, partLen * 2, partLen);
        decodeHuffmanStream(this.frame.huffTable, blockData, s4Start, streamRegionEnd, literals, partLen * 3, lastLen);
      }
      pos = streamRegionEnd;
    }

    if (pos >= end) {
      throw new ZstdError('Missing sequences section in compressed block', 'TRUNCATED_SEQUENCES');
    }
    const seqByte0 = blockData[pos];
    pos += 1;
    let numSeq = 0;
    if (seqByte0 === 0) {
      numSeq = 0;
    } else if (seqByte0 < 128) {
      numSeq = seqByte0;
    } else if (seqByte0 < 255) {
      if (pos + 1 > end) {
        throw new ZstdError('Truncated sequence count', 'TRUNCATED_SEQUENCES');
      }
      numSeq = ((seqByte0 - 128) << 8) + blockData[pos];
      pos += 1;
    } else {
      if (pos + 2 > end) {
        throw new ZstdError('Truncated sequence count', 'TRUNCATED_SEQUENCES');
      }
      numSeq = readU16LE(blockData, pos) + 0x7f00;
      pos += 2;
    }

    if (numSeq === 0) {
      const out = new Uint8Array(literals.byteLength);
      out.set(literals, 0);
      return out;
    }

    if (pos >= end) {
      throw new ZstdError('Missing sequence compression modes byte', 'TRUNCATED_SEQUENCES');
    }
    const modes = blockData[pos];
    pos += 1;
    if ((modes & 3) !== 0) {
      throw new ZstdError('Reserved bits set in sequence compression modes', 'BAD_SEQ_MODES');
    }

    const resolveSeqTable = (mode, defaultTable, prevTable, maxSymbol, maxLog) => {
      if (mode === 0) {
        return defaultTable;
      }
      if (mode === 1) {
        if (pos >= end) {
          throw new ZstdError('Truncated RLE sequence symbol', 'TRUNCATED_SEQUENCES');
        }
        const sym = blockData[pos];
        pos += 1;
        return buildRleFseTable(sym);
      }
      if (mode === 2) {
        const res = readFseTable(blockData, pos, end, maxSymbol, maxLog);
        pos += res.bytesRead;
        return res.table;
      }
      if (!prevTable) {
        throw new ZstdError('Repeat sequence table requested with no prior table', 'MISSING_SEQ_TABLE');
      }
      return prevTable;
    };

    const llTable = resolveSeqTable((modes >>> 6) & 3, DEFAULT_LL_TABLE, this.frame.llTable, 35, 9);
    const ofTable = resolveSeqTable((modes >>> 4) & 3, DEFAULT_OF_TABLE, this.frame.ofTable, 31, 8);
    const mlTable = resolveSeqTable((modes >>> 2) & 3, DEFAULT_ML_TABLE, this.frame.mlTable, 52, 9);
    this.frame.llTable = llTable;
    this.frame.ofTable = ofTable;
    this.frame.mlTable = mlTable;

    const reader = new ReverseBitReader(blockData, pos, end);
    let llState = reader.readBits(llTable.tableLog);
    let ofState = reader.readBits(ofTable.tableLog);
    let mlState = reader.readBits(mlTable.tableLog);

    const blockOut = new Uint8Array(this.frame.blockMaxSize);
    let outPos = 0;
    let litPos = 0;
    const rep = this.frame.rep;
    const window = this.frame.window;

    for (let i = 0; i < numSeq; i += 1) {
      const ofCode = ofTable.symbols[ofState];
      const mlCode = mlTable.symbols[mlState];
      const llCode = llTable.symbols[llState];
      if (llCode >= LL_BASE.length || mlCode >= ML_BASE.length || ofCode > 31) {
        throw new ZstdError(`Sequence code out of range (ll=${llCode}, ml=${mlCode}, of=${ofCode})`, 'BAD_SEQ_CODE');
      }

      const ofExtra = reader.readBits(ofCode);
      const offsetValue = (2 ** ofCode) + ofExtra;
      const matchLen = ML_BASE[mlCode] + reader.readBits(ML_BITS[mlCode]);
      const litLen = LL_BASE[llCode] + reader.readBits(LL_BITS[llCode]);

      if (i < numSeq - 1) {
        llState = llTable.baseline[llState] + reader.readBits(llTable.numBits[llState]);
        mlState = mlTable.baseline[mlState] + reader.readBits(mlTable.numBits[mlState]);
        ofState = ofTable.baseline[ofState] + reader.readBits(ofTable.numBits[ofState]);
      }

      let offset;
      if (ofCode > 1) {
        offset = offsetValue - 3;
        rep[2] = rep[1];
        rep[1] = rep[0];
        rep[0] = offset;
      } else if (litLen > 0) {
        if (offsetValue === 1) {
          offset = rep[0];
        } else if (offsetValue === 2) {
          offset = rep[1];
          rep[1] = rep[0];
          rep[0] = offset;
        } else {
          offset = rep[2];
          rep[2] = rep[1];
          rep[1] = rep[0];
          rep[0] = offset;
        }
      } else if (offsetValue === 1) {
        offset = rep[1];
        rep[1] = rep[0];
        rep[0] = offset;
      } else if (offsetValue === 2) {
        offset = rep[2];
        rep[2] = rep[1];
        rep[1] = rep[0];
        rep[0] = offset;
      } else {
        offset = rep[0] - 1;
        if (offset < 1) {
          throw new ZstdError('Corrupt zero-literal repeat offset', 'BAD_OFFSET');
        }
        rep[2] = rep[1];
        rep[1] = rep[0];
        rep[0] = offset;
      }

      if (litPos + litLen > literals.byteLength) {
        throw new ZstdError('Sequence literal length exceeds literal buffer', 'LIT_OVERFLOW');
      }
      if (outPos + litLen + matchLen > blockOut.byteLength) {
        throw new ZstdError('Decoded block exceeds maximum block size', 'BLOCK_OVERFLOW');
      }
      if (litLen > 0) {
        blockOut.set(literals.subarray(litPos, litPos + litLen), outPos);
        litPos += litLen;
        outPos += litLen;
      }

      if (offset <= outPos) {
        let srcIdx = outPos - offset;
        if (offset >= matchLen) {
          blockOut.copyWithin(outPos, srcIdx, srcIdx + matchLen);
          outPos += matchLen;
        } else {
          for (let m = 0; m < matchLen; m += 1) {
            blockOut[outPos] = blockOut[srcIdx];
            outPos += 1;
            srcIdx += 1;
          }
        }
      } else {
        const fromWindow = offset - outPos;
        const winCopy = Math.min(matchLen, fromWindow);
        window.copyTailTo(fromWindow, winCopy, blockOut, outPos);
        outPos += winCopy;
        const rem = matchLen - winCopy;
        if (rem > 0) {
          let srcIdx = outPos - offset;
          for (let m = 0; m < rem; m += 1) {
            blockOut[outPos] = blockOut[srcIdx];
            outPos += 1;
            srcIdx += 1;
          }
        }
      }
    }

    const tailLit = literals.byteLength - litPos;
    if (tailLit > 0) {
      if (outPos + tailLit > blockOut.byteLength) {
        throw new ZstdError('Trailing literals exceed maximum block size', 'BLOCK_OVERFLOW');
      }
      blockOut.set(literals.subarray(litPos), outPos);
      outPos += tailLit;
    }

    return blockOut.subarray(0, outPos);
  }

  step(emit) {
    while (true) {
      if (this.state === 'FRAME_HEADER') {
        if (!this.tryParseFrameHeader()) {
          return;
        }
        continue;
      }
      if (this.state === 'SKIPPABLE') {
        if (this.buffer.byteLength === 0) {
          return;
        }
        const take = Math.min(this.skipRemaining, this.buffer.byteLength);
        this.consume(take);
        this.skipRemaining -= take;
        if (this.skipRemaining === 0) {
          this.state = 'FRAME_HEADER';
        }
        continue;
      }
      if (this.state === 'BLOCK_HEADER') {
        if (this.buffer.byteLength < 3) {
          return;
        }
        const header = this.buffer[0] | (this.buffer[1] << 8) | (this.buffer[2] << 16);
        const lastBlock = (header & 1) === 1;
        const blockType = (header >>> 1) & 3;
        const blockSize = header >>> 3;
        if (blockType === 3) {
          throw new ZstdError('Reserved Zstandard block type 3', 'BAD_BLOCK_TYPE');
        }
        if (blockSize > this.frame.blockMaxSize) {
          throw new ZstdError(`Zstandard block size ${blockSize} exceeds ${this.frame.blockMaxSize}`, 'BAD_BLOCK_SIZE');
        }
        this.consume(3);
        this.currentBlock = { lastBlock, blockType, blockSize };
        this.state = 'BLOCK_BODY';
        continue;
      }
      if (this.state === 'BLOCK_BODY') {
        const { lastBlock, blockType, blockSize } = this.currentBlock;
        const inputNeeded = blockType === 1 ? 1 : blockSize;
        if (this.buffer.byteLength < inputNeeded) {
          return;
        }
        let decoded;
        if (blockType === 0) {
          decoded = new Uint8Array(blockSize);
          decoded.set(this.buffer.subarray(0, blockSize), 0);
          this.consume(blockSize);
        } else if (blockType === 1) {
          const val = this.buffer[0];
          this.consume(1);
          decoded = new Uint8Array(blockSize);
          decoded.fill(val);
        } else {
          const blockSlice = this.buffer.subarray(0, blockSize);
          decoded = this.decodeCompressedBlock(blockSlice);
          this.consume(blockSize);
        }

        if (decoded.byteLength > 0) {
          this.frame.window.append(decoded);
          emit(decoded);
        }

        if (lastBlock) {
          if (this.frame.contentSize !== null && this.frame.window.totalBytes !== this.frame.contentSize) {
            throw new ZstdError(
              `Zstandard frame content size mismatch: decoded ${this.frame.window.totalBytes}, expected ${this.frame.contentSize}`,
              'SIZE_MISMATCH',
            );
          }
          this.state = this.frame.hasChecksum ? 'CHECKSUM' : 'FRAME_HEADER';
          if (!this.frame.hasChecksum) {
            this.frame = null;
          }
        } else {
          this.state = 'BLOCK_HEADER';
        }
        this.currentBlock = null;
        continue;
      }
      if (this.state === 'CHECKSUM') {
        if (this.buffer.byteLength < 4) {
          return;
        }
        this.consume(4);
        this.frame = null;
        this.state = 'FRAME_HEADER';
        continue;
      }
    }
  }

  finish() {
    if (this.state !== 'FRAME_HEADER' || this.buffer.byteLength > 0) {
      throw new ZstdError('Truncated Zstandard stream at EOF', 'TRUNCATED_STREAM');
    }
  }
}

export class ZstdDecompressStream {
  constructor() {
    const decoder = new ZstdStreamDecoder();
    const transform = new TransformStream({
      transform(chunk, controller) {
        const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        decoder.appendInput(bytes);
        decoder.step((outChunk) => {
          controller.enqueue(outChunk);
        });
      },
      flush() {
        decoder.finish();
      },
    });
    this.readable = transform.readable;
    this.writable = transform.writable;
  }
}
