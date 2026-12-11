# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import hmac
import struct

BLOCK_SIZE = 16
TAG_SIZE = 16
NONCE_SIZE = 12
PURE_PYTHON_MAX_BYTES = 1048576
GHASH_REDUCTION = 0xE1000000000000000000000000000000


class AeadError(Exception):
    pass


def _build_sbox():
    powers = [0] * 256
    logs = [0] * 256
    value = 1
    for index in range(255):
        powers[index] = value
        logs[value] = index
        value ^= (value << 1) ^ (0x1B if value & 0x80 else 0)
        value &= 0xFF
    sbox = [0] * 256
    inverse = [0] * 256
    for index in range(1, 256):
        inverse[index] = powers[(255 - logs[index]) % 255]
    for index in range(256):
        source = inverse[index]
        result = 0x63
        for shift in range(5):
            result ^= ((source << shift) | (source >> (8 - shift))) & 0xFF
        sbox[index] = result & 0xFF
    return sbox


SBOX = _build_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


def _xtime(value):
    shifted = value << 1
    if shifted & 0x100:
        shifted ^= 0x11B
    return shifted & 0xFF


def _expand_key(key):
    if len(key) not in (16, 24, 32):
        raise AeadError("aes key must be 16, 24 or 32 bytes")
    words = len(key) // 4
    rounds = words + 6
    schedule = [list(key[index * 4:index * 4 + 4]) for index in range(words)]
    for index in range(words, 4 * (rounds + 1)):
        previous = list(schedule[index - 1])
        if index % words == 0:
            previous = previous[1:] + previous[:1]
            previous = [SBOX[byte] for byte in previous]
            previous[0] ^= RCON[index // words - 1]
        elif words > 6 and index % words == 4:
            previous = [SBOX[byte] for byte in previous]
        base = schedule[index - words]
        schedule.append([base[position] ^ previous[position] for position in range(4)])
    flat = []
    for word in schedule:
        flat.extend(word)
    return flat, rounds


def _encrypt_block(state, schedule, rounds):
    block = [state[index] ^ schedule[index] for index in range(16)]
    for round_index in range(1, rounds + 1):
        block = [SBOX[byte] for byte in block]
        shifted = [0] * 16
        for column in range(4):
            for row in range(4):
                shifted[column * 4 + row] = block[((column + row) % 4) * 4 + row]
        block = shifted
        if round_index != rounds:
            mixed = [0] * 16
            for column in range(4):
                offset = column * 4
                a0, a1, a2, a3 = block[offset:offset + 4]
                mixed[offset] = _xtime(a0) ^ _xtime(a1) ^ a1 ^ a2 ^ a3
                mixed[offset + 1] = a0 ^ _xtime(a1) ^ _xtime(a2) ^ a2 ^ a3
                mixed[offset + 2] = a0 ^ a1 ^ _xtime(a2) ^ _xtime(a3) ^ a3
                mixed[offset + 3] = _xtime(a0) ^ a0 ^ a1 ^ a2 ^ _xtime(a3)
            block = mixed
        base = round_index * 16
        block = [block[index] ^ schedule[base + index] for index in range(16)]
    return bytes(block)


class _GHash:
    def __init__(self, subkey):
        key = int.from_bytes(subkey, "big")
        self._tables = []
        for nibble in range(32):
            entries = []
            for value in range(16):
                entries.append(self._multiply(value << (124 - 4 * nibble), key))
            self._tables.append(entries)
        self.value = 0

    @staticmethod
    def _multiply(left, right):
        product = 0
        accumulator = right
        for index in range(128):
            if (left >> (127 - index)) & 1:
                product ^= accumulator
            if accumulator & 1:
                accumulator = (accumulator >> 1) ^ GHASH_REDUCTION
            else:
                accumulator >>= 1
        return product

    def _mix(self, operand):
        result = 0
        for nibble in range(32):
            result ^= self._tables[nibble][(operand >> (124 - 4 * nibble)) & 0xF]
        return result

    def update(self, data):
        for offset in range(0, len(data), BLOCK_SIZE):
            chunk = data[offset:offset + BLOCK_SIZE]
            if len(chunk) < BLOCK_SIZE:
                chunk = chunk + b"\x00" * (BLOCK_SIZE - len(chunk))
            self.value = self._mix(self.value ^ int.from_bytes(chunk, "big"))

    def digest(self):
        return self.value.to_bytes(BLOCK_SIZE, "big")


def _counter_blocks(schedule, rounds, nonce, data, start):
    out = bytearray()
    counter = start
    for offset in range(0, len(data), BLOCK_SIZE):
        block = nonce + struct.pack(">I", counter & 0xFFFFFFFF)
        stream = _encrypt_block(block, schedule, rounds)
        chunk = data[offset:offset + BLOCK_SIZE]
        out.extend(bytes(a ^ b for a, b in zip(chunk, stream)))
        counter += 1
    return bytes(out)


def _tag(schedule, rounds, nonce, ciphertext, aad):
    subkey = _encrypt_block(b"\x00" * BLOCK_SIZE, schedule, rounds)
    ghash = _GHash(subkey)
    ghash.update(aad)
    ghash.update(ciphertext)
    ghash.update(struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8))
    mask = _encrypt_block(nonce + struct.pack(">I", 1), schedule, rounds)
    digest = ghash.digest()
    return bytes(a ^ b for a, b in zip(digest, mask))


def _validate(key, nonce, size):
    if len(nonce) != NONCE_SIZE:
        raise AeadError("aes-gcm nonce must be 12 bytes")
    if size > PURE_PYTHON_MAX_BYTES:
        raise AeadError(
            "the pure python aes-gcm backend refuses payloads above %d bytes; "
            "install the python cryptography package" % PURE_PYTHON_MAX_BYTES
        )
    return _expand_key(key)


def encrypt(key, nonce, plaintext, aad=b""):
    schedule, rounds = _validate(key, nonce, len(plaintext))
    ciphertext = _counter_blocks(schedule, rounds, nonce, plaintext, 2)
    return ciphertext + _tag(schedule, rounds, nonce, ciphertext, aad)


def decrypt(key, nonce, payload, aad=b""):
    if len(payload) < TAG_SIZE:
        raise AeadError("aes-gcm payload is shorter than the tag")
    schedule, rounds = _validate(key, nonce, len(payload) - TAG_SIZE)
    ciphertext = payload[:-TAG_SIZE]
    expected = _tag(schedule, rounds, nonce, ciphertext, aad)
    if not hmac.compare_digest(expected, payload[-TAG_SIZE:]):
        raise AeadError("aes-gcm authentication tag mismatch")
    return _counter_blocks(schedule, rounds, nonce, ciphertext, 2)
