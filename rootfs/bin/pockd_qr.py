# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import base64
import os
import struct
import zlib

ALNUM_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
ALNUM_INDEX = {character: index for index, character in enumerate(ALNUM_CHARSET)}

MODE_ALNUM = "alnum"
MODE_BYTE = "byte"

MIN_VERSION = 1
MAX_VERSION = 40
QUIET_ZONE = 4
PENALTY_N1 = 3
PENALTY_N2 = 3
PENALTY_N3 = 40
PENALTY_N4 = 10

ECC_FORMAT_BITS = {"L": 1, "M": 0}

ECC_CODEWORDS_PER_BLOCK = {
    "L": [7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
          28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    "M": [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
          26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
}

ECC_BLOCK_COUNT = {
    "L": [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
          8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    "M": [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
          17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
}


class QrError(Exception):
    pass


def raw_data_modules(version):
    if not MIN_VERSION <= version <= MAX_VERSION:
        raise QrError("version out of range")
    result = (16 * version + 128) * version + 64
    if version >= 2:
        alignment = version // 7 + 2
        result -= (25 * alignment - 10) * alignment - 55
        if version >= 7:
            result -= 36
    return result


def total_codewords(version):
    return raw_data_modules(version) // 8


def data_codewords(version, level):
    blocks = ECC_BLOCK_COUNT[level][version - 1]
    per_block = ECC_CODEWORDS_PER_BLOCK[level][version - 1]
    return total_codewords(version) - blocks * per_block


def alignment_positions(version):
    if version == 1:
        return []
    count = version // 7 + 2
    step = 26 if version == 32 else (version * 4 + count * 2 + 1) // (count * 2 - 2) * 2
    positions = [6]
    cursor = version * 4 + 10
    for _ in range(count - 1):
        positions.insert(1, cursor)
        cursor -= step
    return positions


def choose_mode(text):
    if all(character in ALNUM_INDEX for character in text):
        return MODE_ALNUM
    return MODE_BYTE


def character_count_bits(mode, version):
    if mode == MODE_ALNUM:
        if version <= 9:
            return 9
        if version <= 26:
            return 11
        return 13
    if version <= 9:
        return 8
    return 16


def segment_bit_length(mode, text, version):
    count_bits = character_count_bits(mode, version)
    if mode == MODE_ALNUM:
        pairs, remainder = divmod(len(text), 2)
        return 4 + count_bits + pairs * 11 + (6 if remainder else 0)
    return 4 + count_bits + len(text.encode("utf-8")) * 8


class _BitBuffer:
    def __init__(self):
        self.bits = []

    def append(self, value, width):
        for shift in range(width - 1, -1, -1):
            self.bits.append((value >> shift) & 1)

    def __len__(self):
        return len(self.bits)


def _encode_segment(mode, text, version, buffer):
    if mode == MODE_ALNUM:
        buffer.append(0b0010, 4)
        buffer.append(len(text), character_count_bits(mode, version))
        index = 0
        while index + 1 < len(text):
            pair = ALNUM_INDEX[text[index]] * 45 + ALNUM_INDEX[text[index + 1]]
            buffer.append(pair, 11)
            index += 2
        if index < len(text):
            buffer.append(ALNUM_INDEX[text[index]], 6)
        return
    payload = text.encode("utf-8")
    buffer.append(0b0100, 4)
    buffer.append(len(payload), character_count_bits(mode, version))
    for byte in payload:
        buffer.append(byte, 8)


def _reed_solomon_divisor(degree):
    divisor = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for index in range(degree):
            divisor[index] = _gf_multiply(divisor[index], root)
            if index + 1 < degree:
                divisor[index] ^= divisor[index + 1]
        root = _gf_multiply(root, 0x02)
    return divisor


def _gf_multiply(left, right):
    product = 0
    for shift in range(7, -1, -1):
        product = (product << 1) ^ ((product >> 7) * 0x11D)
        product ^= ((right >> shift) & 1) * left
    return product & 0xFF


def reed_solomon_remainder(data, divisor):
    result = [0] * len(divisor)
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for index in range(len(divisor)):
            result[index] ^= _gf_multiply(divisor[index], factor)
    return result


def add_ecc_and_interleave(version, level, data):
    blocks = ECC_BLOCK_COUNT[level][version - 1]
    ecc_length = ECC_CODEWORDS_PER_BLOCK[level][version - 1]
    capacity = data_codewords(version, level)
    if len(data) != capacity:
        raise QrError("data codeword count does not match the version capacity")
    short_length = capacity // blocks
    short_blocks = blocks - capacity % blocks
    divisor = _reed_solomon_divisor(ecc_length)
    chunks = []
    offset = 0
    for index in range(blocks):
        length = short_length + (0 if index < short_blocks else 1)
        chunk = list(data[offset:offset + length])
        offset += length
        chunks.append((chunk, reed_solomon_remainder(chunk, divisor)))
    interleaved = []
    for position in range(short_length + 1):
        for index, (chunk, _) in enumerate(chunks):
            if position < len(chunk):
                interleaved.append(chunk[position])
    for position in range(ecc_length):
        for _, ecc in chunks:
            interleaved.append(ecc[position])
    return interleaved


class QrCode:
    def __init__(self, version, level, mode, modules, mask):
        self.version = version
        self.level = level
        self.mode = mode
        self.modules = modules
        self.mask = mask
        self.size = len(modules)

    def module(self, x, y):
        if 0 <= x < self.size and 0 <= y < self.size:
            return self.modules[y][x]
        return False

    def terminal_columns(self, quiet=QUIET_ZONE):
        return self.size + quiet * 2


class _Canvas:
    def __init__(self, version):
        self.version = version
        self.size = version * 4 + 17
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.reserved = [[False] * self.size for _ in range(self.size)]

    def _set(self, x, y, dark, reserved=True):
        if 0 <= x < self.size and 0 <= y < self.size:
            self.modules[y][x] = dark
            if reserved:
                self.reserved[y][x] = True

    def _finder(self, centre_x, centre_y):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                distance = max(abs(dx), abs(dy))
                self._set(centre_x + dx, centre_y + dy, distance != 2 and distance != 4)

    def _alignment(self, centre_x, centre_y):
        for dy in range(-2, 3):
            for dx in range(-2, 3):
                self._set(centre_x + dx, centre_y + dy, max(abs(dx), abs(dy)) != 1)

    def draw_function_patterns(self, level):
        for index in range(self.size):
            self._set(6, index, index % 2 == 0)
            self._set(index, 6, index % 2 == 0)
        self._finder(3, 3)
        self._finder(self.size - 4, 3)
        self._finder(3, self.size - 4)
        positions = alignment_positions(self.version)
        last = len(positions) - 1
        for row_index, row in enumerate(positions):
            for column_index, column in enumerate(positions):
                skip = (row_index == 0 and column_index == 0) or \
                    (row_index == 0 and column_index == last) or \
                    (row_index == last and column_index == 0)
                if not skip:
                    self._alignment(column, row)
        self.draw_format_bits(level, 0)
        self.draw_version_bits()

    def draw_format_bits(self, level, mask):
        data = ECC_FORMAT_BITS[level] << 3 | mask
        remainder = data
        for _ in range(10):
            remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537)
        bits = (data << 10 | remainder) ^ 0x5412
        for index in range(6):
            self._set(8, index, (bits >> index) & 1 != 0)
        self._set(8, 7, (bits >> 6) & 1 != 0)
        self._set(8, 8, (bits >> 7) & 1 != 0)
        self._set(7, 8, (bits >> 8) & 1 != 0)
        for index in range(9, 15):
            self._set(14 - index, 8, (bits >> index) & 1 != 0)
        for index in range(8):
            self._set(self.size - 1 - index, 8, (bits >> index) & 1 != 0)
        for index in range(8, 15):
            self._set(8, self.size - 15 + index, (bits >> index) & 1 != 0)
        self._set(8, self.size - 8, True)

    def draw_version_bits(self):
        if self.version < 7:
            return
        remainder = self.version
        for _ in range(12):
            remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25)
        bits = self.version << 12 | remainder
        for index in range(18):
            dark = (bits >> index) & 1 != 0
            a = self.size - 11 + index % 3
            b = index // 3
            self._set(a, b, dark)
            self._set(b, a, dark)

    def draw_codewords(self, codewords):
        bit_index = 0
        total = len(codewords) * 8
        right = self.size - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vertical in range(self.size):
                for offset in range(2):
                    x = right - offset
                    upward = ((right + 1) & 2) == 0
                    y = self.size - 1 - vertical if upward else vertical
                    if not self.reserved[y][x] and bit_index < total:
                        byte = codewords[bit_index >> 3]
                        self.modules[y][x] = (byte >> (7 - (bit_index & 7))) & 1 != 0
                        bit_index += 1
            right -= 2

    def apply_mask(self, mask):
        for y in range(self.size):
            for x in range(self.size):
                if self.reserved[y][x]:
                    continue
                if mask == 0:
                    invert = (x + y) % 2 == 0
                elif mask == 1:
                    invert = y % 2 == 0
                elif mask == 2:
                    invert = x % 3 == 0
                elif mask == 3:
                    invert = (x + y) % 3 == 0
                elif mask == 4:
                    invert = (x // 3 + y // 2) % 2 == 0
                elif mask == 5:
                    invert = x * y % 2 + x * y % 3 == 0
                elif mask == 6:
                    invert = (x * y % 2 + x * y % 3) % 2 == 0
                else:
                    invert = ((x + y) % 2 + x * y % 3) % 2 == 0
                if invert:
                    self.modules[y][x] = not self.modules[y][x]

    def penalty_score(self):
        score = 0
        size = self.size
        for y in range(size):
            score += self._line_penalty([self.modules[y][x] for x in range(size)])
        for x in range(size):
            score += self._line_penalty([self.modules[y][x] for y in range(size)])
        for y in range(size - 1):
            for x in range(size - 1):
                colour = self.modules[y][x]
                if colour == self.modules[y][x + 1] and colour == self.modules[y + 1][x] and \
                        colour == self.modules[y + 1][x + 1]:
                    score += PENALTY_N2
        dark = sum(1 for row in self.modules for cell in row if cell)
        total = size * size
        deviation = abs(dark * 20 - total * 10) // total
        score += deviation * PENALTY_N4
        return score

    @staticmethod
    def _line_penalty(line):
        score = 0
        run_colour = False
        run_length = 0
        history = [0] * 7
        for cell in line:
            if cell == run_colour:
                run_length += 1
                if run_length == 5:
                    score += PENALTY_N1
                elif run_length > 5:
                    score += 1
            else:
                _Canvas._shift_history(history, run_length, run_colour)
                score += PENALTY_N3 * _Canvas._finder_count(history, run_colour)
                run_colour = cell
                run_length = 1
        _Canvas._shift_history(history, run_length, run_colour)
        score += PENALTY_N3 * _Canvas._finder_count(history, run_colour)
        _Canvas._shift_history(history, 0, not run_colour)
        score += PENALTY_N3 * _Canvas._finder_count(history, not run_colour)
        return score

    @staticmethod
    def _shift_history(history, length, colour):
        if history[0] == 0 and not colour:
            history.insert(0, 0)
            history.pop()
        history.insert(0, length)
        history.pop()

    @staticmethod
    def _finder_count(history, colour):
        if colour:
            return 0
        core = history[1]
        if core <= 0:
            return 0
        matches = history[2] == core and history[3] == core * 3 and \
            history[4] == core and history[5] == core
        if not matches:
            return 0
        return (1 if history[0] >= core * 4 else 0) + (1 if history[6] >= core * 4 else 0)


def _build_codewords(mode, text, version, level):
    buffer = _BitBuffer()
    _encode_segment(mode, text, version, buffer)
    capacity_bits = data_codewords(version, level) * 8
    if len(buffer) > capacity_bits:
        raise QrError("payload exceeds the version capacity")
    buffer.append(0, min(4, capacity_bits - len(buffer)))
    buffer.append(0, (8 - len(buffer) % 8) % 8)
    padding = 0xEC
    while len(buffer) < capacity_bits:
        buffer.append(padding, 8)
        padding ^= 0xEC ^ 0x11
    codewords = []
    for offset in range(0, len(buffer), 8):
        value = 0
        for bit in buffer.bits[offset:offset + 8]:
            value = value << 1 | bit
        codewords.append(value)
    return codewords


def encode(text, level="M", min_version=MIN_VERSION, max_version=MAX_VERSION):
    if level not in ECC_FORMAT_BITS:
        raise QrError("error correction level must be L or M")
    if not text:
        raise QrError("payload is empty")
    if not MIN_VERSION <= min_version <= max_version <= MAX_VERSION:
        raise QrError("version range out of bounds")
    mode = choose_mode(text)
    version = None
    for candidate in range(min_version, max_version + 1):
        if segment_bit_length(mode, text, candidate) <= data_codewords(candidate, level) * 8:
            version = candidate
            break
    if version is None:
        raise QrError(
            "payload needs more than QR version %d at error correction %s" % (max_version, level)
        )
    codewords = add_ecc_and_interleave(version, level, _build_codewords(mode, text, version, level))
    best = None
    for mask in range(8):
        canvas = _Canvas(version)
        canvas.draw_function_patterns(level)
        canvas.draw_codewords(codewords)
        canvas.apply_mask(mask)
        canvas.draw_format_bits(level, mask)
        score = canvas.penalty_score()
        if best is None or score < best[0]:
            best = (score, mask, canvas)
    _, mask, canvas = best
    return QrCode(version, level, mode, canvas.modules, mask)


def required_version(text, level="M", max_version=MAX_VERSION):
    mode = choose_mode(text)
    for candidate in range(MIN_VERSION, max_version + 1):
        if segment_bit_length(mode, text, candidate) <= data_codewords(candidate, level) * 8:
            return candidate
    return None


def render_half_blocks(code, quiet=QUIET_ZONE, invert=False):
    size = code.size
    width = size + quiet * 2
    glyphs = {(False, False): " ", (True, False): "▀", (False, True): "▄",
              (True, True): "█"}
    prefix = "\x1b[97;40m" if invert else "\x1b[30;107m"
    lines = []
    row = -quiet
    while row < size + quiet:
        cells = []
        for column in range(-quiet, size + quiet):
            top = code.module(column, row)
            bottom = code.module(column, row + 1)
            if invert:
                top = not top
                bottom = not bottom
            cells.append(glyphs[(top, bottom)])
        lines.append(prefix + "".join(cells) + "\x1b[0m")
        row += 2
    return "\n".join(lines), width


def render_png(code, scale=8, quiet=QUIET_ZONE):
    if scale < 1 or scale > 64:
        raise QrError("png scale must be between 1 and 64")
    size = code.size
    width = (size + quiet * 2) * scale
    raw = bytearray()
    for row in range(-quiet, size + quiet):
        line = bytearray()
        for column in range(-quiet, size + quiet):
            value = 0 if code.module(column, row) else 255
            line.extend(bytes([value]) * scale)
        for _ in range(scale):
            raw.append(0)
            raw.extend(line)
    header = struct.pack(">IIBBBBB", width, width, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", header) + \
        _png_chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + _png_chunk(b"IEND", b"")


def _png_chunk(kind, payload):
    return struct.pack(">I", len(payload)) + kind + payload + \
        struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)


QR_STYLES = ("auto", "iterm", "kitty", "blocks", "plain")


def detect_inline_graphics(env=None, is_tty=False):
    if not is_tty:
        return "blocks"
    mapping = os.environ if env is None else env
    if mapping.get("TMUX") or mapping.get("STY"):
        return "blocks"
    term_program = (mapping.get("TERM_PROGRAM") or "").lower()
    term = (mapping.get("TERM") or "").lower()
    if mapping.get("KITTY_WINDOW_ID") or term_program == "ghostty" or \
            term in ("xterm-kitty", "xterm-ghostty"):
        return "kitty"
    if term_program in ("iterm.app", "wezterm"):
        return "iterm"
    return "blocks"


def render_plain_blocks(code, quiet=QUIET_ZONE, invert=True):
    size = code.size
    width = size + quiet * 2
    glyphs = {(False, False): " ", (True, False): "▀", (False, True): "▄",
              (True, True): "█"}
    lines = []
    row = -quiet
    while row < size + quiet:
        cells = []
        for column in range(-quiet, size + quiet):
            top = code.module(column, row)
            bottom = code.module(column, row + 1)
            if invert:
                top = not top
                bottom = not bottom
            cells.append(glyphs[(top, bottom)])
        lines.append("".join(cells))
        row += 2
    return "\n".join(lines), width


def render_iterm_inline(code, scale=8, quiet=QUIET_ZONE, rows=16):
    png = render_png(code, scale=scale, quiet=quiet)
    encoded = base64.b64encode(png).decode("ascii")
    name_b64 = base64.b64encode(b"pockd-qr.png").decode("ascii")
    return "\x1b]1337;File=name=%s;size=%d;inline=1;height=%d;preserveAspectRatio=1:%s\x07" % (
        name_b64,
        len(png),
        max(8, int(rows)),
        encoded,
    )


def render_kitty_inline(code, scale=8, quiet=QUIET_ZONE, rows=16):
    png = render_png(code, scale=scale, quiet=quiet)
    encoded = base64.b64encode(png).decode("ascii")
    chunks = []
    step = 4096
    total = len(encoded)
    for offset in range(0, total, step):
        piece = encoded[offset:offset + step]
        more = 1 if offset + step < total else 0
        if offset == 0:
            chunks.append("\x1b_Ga=T,f=100,r=%d,q=2,m=%d;%s\x1b\\" % (
                max(8, int(rows)), more, piece
            ))
        else:
            chunks.append("\x1b_Gm=%d;%s\x1b\\" % (more, piece))
    return "".join(chunks)
