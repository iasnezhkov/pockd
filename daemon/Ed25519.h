// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_ED25519_H
#define POCKD_ED25519_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace pockd {

inline constexpr std::size_t kSha512DigestSize = 64;
inline constexpr std::size_t kSha512BlockSize = 128;
inline constexpr std::size_t kSha512LengthFieldSize = 16;
inline constexpr std::size_t kEd25519PublicKeySize = 32;
inline constexpr std::size_t kEd25519SignatureSize = 64;

class Sha512 {
 public:
  Sha512() { reset(); }

  void reset() {
    state_[0] = 0x6a09e667f3bcc908ull;
    state_[1] = 0xbb67ae8584caa73bull;
    state_[2] = 0x3c6ef372fe94f82bull;
    state_[3] = 0xa54ff53a5f1d36f1ull;
    state_[4] = 0x510e527fade682d1ull;
    state_[5] = 0x9b05688c2b3e6c1full;
    state_[6] = 0x1f83d9abfb41bd6bull;
    state_[7] = 0x5be0cd19137e2179ull;
    totalBytes_ = 0;
    pending_ = 0;
  }

  void update(const void* data, std::size_t length) {
    const auto* bytes = static_cast<const unsigned char*>(data);
    totalBytes_ += length;
    while (length > 0) {
      const std::size_t room = kSha512BlockSize - pending_;
      const std::size_t take = length < room ? length : room;
      std::memcpy(block_ + pending_, bytes, take);
      pending_ += take;
      bytes += take;
      length -= take;
      if (pending_ == kSha512BlockSize) {
        compress(block_);
        pending_ = 0;
      }
    }
  }

  void update(std::string_view data) { update(data.data(), data.size()); }

  void finish(unsigned char out[kSha512DigestSize]) {
    const std::uint64_t messageBytes = totalBytes_;
    const unsigned char padByte = 0x80u;
    update(&padByte, 1);
    static const unsigned char kZero = 0;
    while (pending_ != kSha512BlockSize - kSha512LengthFieldSize) {
      update(&kZero, 1);
    }
    unsigned char tail[kSha512LengthFieldSize] = {0};
    const std::uint64_t highBits = messageBytes >> 61;
    const std::uint64_t lowBits = messageBytes << 3;
    for (std::size_t index = 0; index < 8; ++index) {
      tail[index] = static_cast<unsigned char>((highBits >> (56 - index * 8)) & 0xFFu);
      tail[index + 8] = static_cast<unsigned char>((lowBits >> (56 - index * 8)) & 0xFFu);
    }
    std::memcpy(block_ + pending_, tail, sizeof(tail));
    compress(block_);
    pending_ = 0;
    for (std::size_t index = 0; index < 8; ++index) {
      for (std::size_t byte = 0; byte < 8; ++byte) {
        out[index * 8 + byte] =
            static_cast<unsigned char>((state_[index] >> (56 - byte * 8)) & 0xFFu);
      }
    }
  }

 private:
  [[nodiscard]] static std::uint64_t rotateRight(std::uint64_t value, unsigned int count) {
    return (value >> count) | (value << (64u - count));
  }

  void compress(const unsigned char block[kSha512BlockSize]) {
    static const std::uint64_t kRoundConstants[80] = {
        0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full,
        0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull, 0x59f111f1b605d019ull,
        0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull,
        0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
        0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
        0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull,
        0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull, 0x2de92c6f592b0275ull,
        0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
        0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full,
        0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
        0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffcull,
        0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
        0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull,
        0x92722c851482353bull, 0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull,
        0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
        0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
        0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull,
        0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull,
        0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull,
        0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
        0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull,
        0xc67178f2e372532bull, 0xca273eceea26619cull, 0xd186b8c721c0c207ull,
        0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull,
        0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
        0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
        0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull,
        0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
    };
    std::uint64_t schedule[80];
    for (std::size_t index = 0; index < 16; ++index) {
      std::uint64_t word = 0;
      for (std::size_t byte = 0; byte < 8; ++byte) {
        word = (word << 8) | static_cast<std::uint64_t>(block[index * 8 + byte]);
      }
      schedule[index] = word;
    }
    for (std::size_t index = 16; index < 80; ++index) {
      const std::uint64_t previous = schedule[index - 15];
      const std::uint64_t recent = schedule[index - 2];
      const std::uint64_t s0 =
          rotateRight(previous, 1) ^ rotateRight(previous, 8) ^ (previous >> 7);
      const std::uint64_t s1 =
          rotateRight(recent, 19) ^ rotateRight(recent, 61) ^ (recent >> 6);
      schedule[index] = schedule[index - 16] + s0 + schedule[index - 7] + s1;
    }
    std::uint64_t a = state_[0];
    std::uint64_t b = state_[1];
    std::uint64_t c = state_[2];
    std::uint64_t d = state_[3];
    std::uint64_t e = state_[4];
    std::uint64_t f = state_[5];
    std::uint64_t g = state_[6];
    std::uint64_t h = state_[7];
    for (std::size_t index = 0; index < 80; ++index) {
      const std::uint64_t sigma1 =
          rotateRight(e, 14) ^ rotateRight(e, 18) ^ rotateRight(e, 41);
      const std::uint64_t choose = (e & f) ^ (~e & g);
      const std::uint64_t temp1 = h + sigma1 + choose + kRoundConstants[index] + schedule[index];
      const std::uint64_t sigma0 =
          rotateRight(a, 28) ^ rotateRight(a, 34) ^ rotateRight(a, 39);
      const std::uint64_t majority = (a & b) ^ (a & c) ^ (b & c);
      const std::uint64_t temp2 = sigma0 + majority;
      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }
    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
  }

  std::uint64_t state_[8] = {0};
  unsigned char block_[kSha512BlockSize] = {0};
  std::size_t pending_ = 0;
  std::uint64_t totalBytes_ = 0;
};

inline void sha512Raw(std::string_view data, unsigned char out[kSha512DigestSize]) {
  Sha512 hash;
  hash.update(data);
  hash.finish(out);
}

[[nodiscard]] inline std::string sha512Hex(std::string_view data) {
  static const char kDigits[] = "0123456789abcdef";
  unsigned char digest[kSha512DigestSize] = {0};
  sha512Raw(data, digest);
  std::string out;
  out.reserve(sizeof(digest) * 2);
  for (const unsigned char byte : digest) {
    out.push_back(kDigits[(byte >> 4) & 0x0Fu]);
    out.push_back(kDigits[byte & 0x0Fu]);
  }
  return out;
}

namespace edwards {

inline constexpr std::uint64_t kLimbMask = (std::uint64_t{1} << 51) - 1;
inline constexpr std::uint64_t kEightTimesPrimeLimb0 = 0x3FFFFFFFFFFF68ull;
inline constexpr std::uint64_t kEightTimesPrimeLimbRest = 0x3FFFFFFFFFFFF8ull;

inline constexpr unsigned char kInverseExponent[32] = {
    0xEB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
};

inline constexpr unsigned char kSquareRootExponent[32] = {
    0xFD, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F,
};

inline constexpr unsigned char kSquareRootOfMinusOneExponent[32] = {
    0xFB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x1F,
};

inline constexpr unsigned char kGroupOrder[32] = {
    0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

inline constexpr unsigned char kBasePointEncoded[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
};

struct Fe {
  std::uint64_t limb[5];
};

struct Point {
  Fe x;
  Fe y;
  Fe z;
  Fe t;
};

[[nodiscard]] inline Fe feZero() { return Fe{{0, 0, 0, 0, 0}}; }

[[nodiscard]] inline Fe feOne() { return Fe{{1, 0, 0, 0, 0}}; }

[[nodiscard]] inline Fe feFromUint64(std::uint64_t value) {
  return Fe{{value & kLimbMask, value >> 51, 0, 0, 0}};
}

inline void feCarry(Fe& value) {
  std::uint64_t carry = 0;
  for (std::size_t index = 0; index < 5; ++index) {
    value.limb[index] += carry;
    carry = value.limb[index] >> 51;
    value.limb[index] &= kLimbMask;
  }
  value.limb[0] += carry * 19;
}

[[nodiscard]] inline Fe feAdd(const Fe& left, const Fe& right) {
  Fe out = feZero();
  for (std::size_t index = 0; index < 5; ++index) {
    out.limb[index] = left.limb[index] + right.limb[index];
  }
  feCarry(out);
  return out;
}

[[nodiscard]] inline Fe feSub(const Fe& left, const Fe& right) {
  Fe out = feZero();
  out.limb[0] = left.limb[0] + kEightTimesPrimeLimb0 - right.limb[0];
  for (std::size_t index = 1; index < 5; ++index) {
    out.limb[index] = left.limb[index] + kEightTimesPrimeLimbRest - right.limb[index];
  }
  feCarry(out);
  return out;
}

[[nodiscard]] inline Fe feMul(const Fe& left, const Fe& right) {
  using Wide = unsigned __int128;
  const std::uint64_t scaled1 = 19ull * right.limb[1];
  const std::uint64_t scaled2 = 19ull * right.limb[2];
  const std::uint64_t scaled3 = 19ull * right.limb[3];
  const std::uint64_t scaled4 = 19ull * right.limb[4];
  Wide product0 = static_cast<Wide>(left.limb[0]) * right.limb[0] +
                  static_cast<Wide>(left.limb[1]) * scaled4 +
                  static_cast<Wide>(left.limb[2]) * scaled3 +
                  static_cast<Wide>(left.limb[3]) * scaled2 +
                  static_cast<Wide>(left.limb[4]) * scaled1;
  Wide product1 = static_cast<Wide>(left.limb[0]) * right.limb[1] +
                  static_cast<Wide>(left.limb[1]) * right.limb[0] +
                  static_cast<Wide>(left.limb[2]) * scaled4 +
                  static_cast<Wide>(left.limb[3]) * scaled3 +
                  static_cast<Wide>(left.limb[4]) * scaled2;
  Wide product2 = static_cast<Wide>(left.limb[0]) * right.limb[2] +
                  static_cast<Wide>(left.limb[1]) * right.limb[1] +
                  static_cast<Wide>(left.limb[2]) * right.limb[0] +
                  static_cast<Wide>(left.limb[3]) * scaled4 +
                  static_cast<Wide>(left.limb[4]) * scaled3;
  Wide product3 = static_cast<Wide>(left.limb[0]) * right.limb[3] +
                  static_cast<Wide>(left.limb[1]) * right.limb[2] +
                  static_cast<Wide>(left.limb[2]) * right.limb[1] +
                  static_cast<Wide>(left.limb[3]) * right.limb[0] +
                  static_cast<Wide>(left.limb[4]) * scaled4;
  Wide product4 = static_cast<Wide>(left.limb[0]) * right.limb[4] +
                  static_cast<Wide>(left.limb[1]) * right.limb[3] +
                  static_cast<Wide>(left.limb[2]) * right.limb[2] +
                  static_cast<Wide>(left.limb[3]) * right.limb[1] +
                  static_cast<Wide>(left.limb[4]) * right.limb[0];
  Fe out = feZero();
  out.limb[0] = static_cast<std::uint64_t>(product0) & kLimbMask;
  product1 += product0 >> 51;
  out.limb[1] = static_cast<std::uint64_t>(product1) & kLimbMask;
  product2 += product1 >> 51;
  out.limb[2] = static_cast<std::uint64_t>(product2) & kLimbMask;
  product3 += product2 >> 51;
  out.limb[3] = static_cast<std::uint64_t>(product3) & kLimbMask;
  product4 += product3 >> 51;
  out.limb[4] = static_cast<std::uint64_t>(product4) & kLimbMask;
  out.limb[0] += static_cast<std::uint64_t>(product4 >> 51) * 19ull;
  out.limb[1] += out.limb[0] >> 51;
  out.limb[0] &= kLimbMask;
  out.limb[2] += out.limb[1] >> 51;
  out.limb[1] &= kLimbMask;
  return out;
}

[[nodiscard]] inline Fe feSquare(const Fe& value) { return feMul(value, value); }

[[nodiscard]] inline Fe feNegate(const Fe& value) { return feSub(feZero(), value); }

inline void feToBytes(unsigned char out[32], const Fe& value) {
  Fe reduced = value;
  feCarry(reduced);
  feCarry(reduced);
  std::uint64_t carry = (reduced.limb[0] + 19ull) >> 51;
  for (std::size_t index = 1; index < 5; ++index) {
    carry = (reduced.limb[index] + carry) >> 51;
  }
  reduced.limb[0] += 19ull * carry;
  for (std::size_t index = 0; index < 4; ++index) {
    reduced.limb[index + 1] += reduced.limb[index] >> 51;
    reduced.limb[index] &= kLimbMask;
  }
  reduced.limb[4] &= kLimbMask;
  const std::uint64_t words[4] = {
      reduced.limb[0] | (reduced.limb[1] << 51),
      (reduced.limb[1] >> 13) | (reduced.limb[2] << 38),
      (reduced.limb[2] >> 26) | (reduced.limb[3] << 25),
      (reduced.limb[3] >> 39) | (reduced.limb[4] << 12),
  };
  for (std::size_t word = 0; word < 4; ++word) {
    for (std::size_t byte = 0; byte < 8; ++byte) {
      out[word * 8 + byte] = static_cast<unsigned char>((words[word] >> (byte * 8)) & 0xFFu);
    }
  }
}

[[nodiscard]] inline Fe feFromBytes(const unsigned char encoded[32]) {
  std::uint64_t words[4] = {0, 0, 0, 0};
  for (std::size_t word = 0; word < 4; ++word) {
    for (std::size_t byte = 0; byte < 8; ++byte) {
      words[word] |= static_cast<std::uint64_t>(encoded[word * 8 + byte]) << (byte * 8);
    }
  }
  words[3] &= 0x7FFFFFFFFFFFFFFFull;
  Fe out = feZero();
  out.limb[0] = words[0] & kLimbMask;
  out.limb[1] = ((words[0] >> 51) | (words[1] << 13)) & kLimbMask;
  out.limb[2] = ((words[1] >> 38) | (words[2] << 26)) & kLimbMask;
  out.limb[3] = ((words[2] >> 25) | (words[3] << 39)) & kLimbMask;
  out.limb[4] = (words[3] >> 12) & kLimbMask;
  return out;
}

[[nodiscard]] inline bool feIsZero(const Fe& value) {
  unsigned char encoded[32] = {0};
  feToBytes(encoded, value);
  unsigned int folded = 0;
  for (const unsigned char byte : encoded) {
    folded |= byte;
  }
  return folded == 0;
}

[[nodiscard]] inline bool feEquals(const Fe& left,
                                   const Fe& right) { return feIsZero(feSub(left, right)); }

[[nodiscard]] inline bool feIsOdd(const Fe& value) {
  unsigned char encoded[32] = {0};
  feToBytes(encoded, value);
  return (encoded[0] & 1u) != 0u;
}

[[nodiscard]] inline Fe fePow(const Fe& base, const unsigned char exponent[32]) {
  Fe result = feOne();
  for (int bit = 255; bit >= 0; --bit) {
    result = feSquare(result);
    if (((exponent[bit >> 3] >> (bit & 7)) & 1u) != 0u) {
      result = feMul(result, base);
    }
  }
  return result;
}

[[nodiscard]] inline Fe feInvert(const Fe& value) { return fePow(value, kInverseExponent); }

[[nodiscard]] inline const Fe& curveD() {
  static const Fe value =
      feNegate(feMul(feFromUint64(121665), feInvert(feFromUint64(121666))));
  return value;
}

[[nodiscard]] inline const Fe& squareRootOfMinusOne() {
  static const Fe value = fePow(feFromUint64(2), kSquareRootOfMinusOneExponent);
  return value;
}

[[nodiscard]] inline Point pointIdentity() { return Point{feZero(), feOne(), feOne(), feZero()}; }

[[nodiscard]] inline Point pointAdd(const Point& left, const Point& right) {
  const Fe productX = feMul(left.x, right.x);
  const Fe productY = feMul(left.y, right.y);
  const Fe scaledT = feMul(curveD(), feMul(left.t, right.t));
  const Fe productZ = feMul(left.z, right.z);
  const Fe crossSum = feSub(feMul(feAdd(left.x, left.y), feAdd(right.x, right.y)),
                            feAdd(productX, productY));
  const Fe lower = feSub(productZ, scaledT);
  const Fe upper = feAdd(productZ, scaledT);
  const Fe diagonal = feAdd(productY, productX);
  return Point{feMul(crossSum, lower), feMul(upper, diagonal), feMul(lower, upper),
               feMul(crossSum, diagonal)};
}

[[nodiscard]] inline Point pointScalarMult(const unsigned char scalar[32], const Point& base) {
  Point result = pointIdentity();
  for (int bit = 255; bit >= 0; --bit) {
    result = pointAdd(result, result);
    if (((scalar[bit >> 3] >> (bit & 7)) & 1u) != 0u) {
      result = pointAdd(result, base);
    }
  }
  return result;
}

inline void pointEncode(unsigned char out[32], const Point& point) {
  const Fe inverseZ = feInvert(point.z);
  const Fe affineX = feMul(point.x, inverseZ);
  const Fe affineY = feMul(point.y, inverseZ);
  feToBytes(out, affineY);
  out[31] = static_cast<unsigned char>(out[31] | (feIsOdd(affineX) ? 0x80u : 0x00u));
}

[[nodiscard]] inline bool pointIsIdentity(const Point& point) {
  return feIsZero(point.x) && feEquals(point.y, point.z);
}

[[nodiscard]] inline bool pointIsSmallOrder(const Point& point) {
  Point multiple = pointAdd(point, point);
  multiple = pointAdd(multiple, multiple);
  multiple = pointAdd(multiple, multiple);
  return pointIsIdentity(multiple);
}

[[nodiscard]] inline bool pointDecode(Point& out, const unsigned char encoded[32]) {
  const Fe affineY = feFromBytes(encoded);
  unsigned char canonical[32] = {0};
  feToBytes(canonical, affineY);
  unsigned char masked[32] = {0};
  std::memcpy(masked, encoded, 32);
  masked[31] = static_cast<unsigned char>(masked[31] & 0x7Fu);
  unsigned int difference = 0;
  for (std::size_t index = 0; index < 32; ++index) {
    difference |= static_cast<unsigned int>(canonical[index] ^ masked[index]);
  }
  if (difference != 0u) {
    return false;
  }
  const Fe squaredY = feSquare(affineY);
  const Fe numerator = feSub(squaredY, feOne());
  const Fe denominator = feAdd(feMul(curveD(), squaredY), feOne());
  const Fe cubed = feMul(feSquare(denominator), denominator);
  const Fe seventh = feMul(feSquare(cubed), denominator);
  Fe affineX = feMul(feMul(numerator, cubed),
                     fePow(feMul(numerator, seventh), kSquareRootExponent));
  if (!feEquals(feMul(denominator, feSquare(affineX)), numerator)) {
    affineX = feMul(affineX, squareRootOfMinusOne());
    if (!feEquals(feMul(denominator, feSquare(affineX)), numerator)) {
      return false;
    }
  }
  const bool wantOdd = ((encoded[31] >> 7) & 1u) != 0u;
  if (feIsOdd(affineX) != wantOdd) {
    affineX = feNegate(affineX);
  }
  if (wantOdd && feIsZero(affineX)) {
    return false;
  }
  out = Point{affineX, affineY, feOne(), feMul(affineX, affineY)};
  return true;
}

[[nodiscard]] inline const Point& basePoint() {
  static const Point value = []() {
    Point decoded = pointIdentity();
    if (!pointDecode(decoded, kBasePointEncoded)) {
      return pointIdentity();
    }
    return decoded;
  }();
  return value;
}

[[nodiscard]] inline int compareLittleEndian(const unsigned char* left, const unsigned char* right,
                                             std::size_t length) {
  for (std::size_t index = length; index > 0; --index) {
    if (left[index - 1] != right[index - 1]) {
      return left[index - 1] < right[index - 1] ? -1 : 1;
    }
  }
  return 0;
}

[[nodiscard]] inline bool scalarIsCanonical(const unsigned char scalar[32]) {
  return compareLittleEndian(scalar, kGroupOrder, 32) < 0;
}

inline void scalarSubtractOrder(unsigned char scalar[32]) {
  unsigned int borrow = 0;
  for (std::size_t index = 0; index < 32; ++index) {
    const unsigned int difference =
        static_cast<unsigned int>(scalar[index]) - kGroupOrder[index] - borrow;
    scalar[index] = static_cast<unsigned char>(difference & 0xFFu);
    borrow = (difference >> 8) & 1u;
  }
}

inline void scalarDoubleAndAddBit(unsigned char scalar[32], unsigned int bit) {
  unsigned int carry = bit & 1u;
  for (std::size_t index = 0; index < 32; ++index) {
    const unsigned int value = (static_cast<unsigned int>(scalar[index]) << 1) | carry;
    scalar[index] = static_cast<unsigned char>(value & 0xFFu);
    carry = (value >> 8) & 1u;
  }
}

inline void reduceDigestModOrder(unsigned char out[32],
                                 const unsigned char digest[kSha512DigestSize]) {
  unsigned char accumulator[32] = {0};
  for (int bit = 511; bit >= 0; --bit) {
    scalarDoubleAndAddBit(accumulator,
                          (digest[static_cast<std::size_t>(bit) >> 3] >> (bit & 7)) & 1u);
    if (compareLittleEndian(accumulator, kGroupOrder, 32) >= 0) {
      scalarSubtractOrder(accumulator);
    }
  }
  std::memcpy(out, accumulator, 32);
}

}

[[nodiscard]] inline bool ed25519IsAcceptablePublicKey(
    const unsigned char publicKey[kEd25519PublicKeySize]) {
  edwards::Point point = edwards::pointIdentity();
  return edwards::pointDecode(point, publicKey) && !edwards::pointIsSmallOrder(point);
}

[[nodiscard]] inline bool ed25519Verify(const unsigned char publicKey[kEd25519PublicKeySize],
                                        const void* message, std::size_t messageLength,
                                        const unsigned char signature[kEd25519SignatureSize]) {
  if (!edwards::scalarIsCanonical(signature + 32)) {
    return false;
  }
  edwards::Point publicPoint = edwards::pointIdentity();
  if (!edwards::pointDecode(publicPoint, publicKey) ||
      edwards::pointIsSmallOrder(publicPoint)) {
    return false;
  }
  edwards::Point commitment = edwards::pointIdentity();
  if (!edwards::pointDecode(commitment, signature)) {
    return false;
  }
  unsigned char digest[kSha512DigestSize] = {0};
  Sha512 hash;
  hash.update(signature, 32);
  hash.update(publicKey, kEd25519PublicKeySize);
  hash.update(message, messageLength);
  hash.finish(digest);
  unsigned char challenge[32] = {0};
  edwards::reduceDigestModOrder(challenge, digest);
  const edwards::Point left = edwards::pointScalarMult(signature + 32, edwards::basePoint());
  const edwards::Point right =
      edwards::pointAdd(commitment, edwards::pointScalarMult(challenge, publicPoint));
  unsigned char leftEncoded[32] = {0};
  unsigned char rightEncoded[32] = {0};
  edwards::pointEncode(leftEncoded, left);
  edwards::pointEncode(rightEncoded, right);
  unsigned int difference = 0;
  for (std::size_t index = 0; index < 32; ++index) {
    difference |= static_cast<unsigned int>(leftEncoded[index] ^ rightEncoded[index]);
  }
  return difference == 0u;
}

[[nodiscard]] inline bool ed25519Verify(const unsigned char publicKey[kEd25519PublicKeySize],
                                        std::string_view message,
                                        const unsigned char signature[kEd25519SignatureSize]) {
  return ed25519Verify(publicKey, message.data(), message.size(), signature);
}

}

#endif
