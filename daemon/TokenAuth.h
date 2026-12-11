// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_TOKEN_AUTH_H
#define POCKD_TOKEN_AUTH_H

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace pockd {

inline constexpr std::size_t kTokenHexLength = 64;
inline constexpr std::size_t kTokenFileReadLimit = 4096;
inline constexpr std::size_t kSha256DigestSize = 32;
inline constexpr std::size_t kSha256BlockSize = 64;
inline constexpr const char* kServerProofLabel = "pockd-server-v1:";
inline constexpr const char* kClientProofLabel = "pockd-client-v1:";

class Sha256 {
 public:
  Sha256() { reset(); }

  void reset() {
    state_[0] = 0x6a09e667u;
    state_[1] = 0xbb67ae85u;
    state_[2] = 0x3c6ef372u;
    state_[3] = 0xa54ff53au;
    state_[4] = 0x510e527fu;
    state_[5] = 0x9b05688cu;
    state_[6] = 0x1f83d9abu;
    state_[7] = 0x5be0cd19u;
    totalBits_ = 0;
    pending_ = 0;
  }

  void update(const void* data, std::size_t length) {
    const auto* bytes = static_cast<const unsigned char*>(data);
    totalBits_ += static_cast<std::uint64_t>(length) * 8u;
    while (length > 0) {
      const std::size_t room = kSha256BlockSize - pending_;
      const std::size_t take = length < room ? length : room;
      std::memcpy(block_ + pending_, bytes, take);
      pending_ += take;
      bytes += take;
      length -= take;
      if (pending_ == kSha256BlockSize) {
        compress(block_);
        pending_ = 0;
      }
    }
  }

  void update(std::string_view data) { update(data.data(), data.size()); }

  void finish(unsigned char out[kSha256DigestSize]) {
    const std::uint64_t bits = totalBits_;
    const unsigned char padByte = 0x80u;
    update(&padByte, 1);
    static const unsigned char kZero[kSha256BlockSize] = {0};
    while (pending_ != kSha256BlockSize - 8) {
      update(kZero, 1);
    }
    unsigned char tail[8];
    for (std::size_t index = 0; index < 8; ++index) {
      tail[index] = static_cast<unsigned char>((bits >> (56 - index * 8)) & 0xFFu);
    }
    std::memcpy(block_ + pending_, tail, sizeof(tail));
    compress(block_);
    pending_ = 0;
    for (std::size_t index = 0; index < 8; ++index) {
      out[index * 4 + 0] = static_cast<unsigned char>((state_[index] >> 24) & 0xFFu);
      out[index * 4 + 1] = static_cast<unsigned char>((state_[index] >> 16) & 0xFFu);
      out[index * 4 + 2] = static_cast<unsigned char>((state_[index] >> 8) & 0xFFu);
      out[index * 4 + 3] = static_cast<unsigned char>(state_[index] & 0xFFu);
    }
  }

 private:
  [[nodiscard]] static std::uint32_t rotateRight(std::uint32_t value, unsigned int count) {
    return (value >> count) | (value << (32u - count));
  }

  void compress(const unsigned char block[kSha256BlockSize]) {
    static const std::uint32_t kRoundConstants[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
        0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
        0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
        0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
        0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    std::uint32_t schedule[64];
    for (std::size_t index = 0; index < 16; ++index) {
      schedule[index] = (static_cast<std::uint32_t>(block[index * 4 + 0]) << 24) |
                        (static_cast<std::uint32_t>(block[index * 4 + 1]) << 16) |
                        (static_cast<std::uint32_t>(block[index * 4 + 2]) << 8) |
                        static_cast<std::uint32_t>(block[index * 4 + 3]);
    }
    for (std::size_t index = 16; index < 64; ++index) {
      const std::uint32_t s0 = rotateRight(schedule[index - 15], 7) ^
                               rotateRight(schedule[index - 15], 18) ^
                               (schedule[index - 15] >> 3);
      const std::uint32_t s1 = rotateRight(schedule[index - 2], 17) ^
                               rotateRight(schedule[index - 2], 19) ^
                               (schedule[index - 2] >> 10);
      schedule[index] = schedule[index - 16] + s0 + schedule[index - 7] + s1;
    }
    std::uint32_t a = state_[0];
    std::uint32_t b = state_[1];
    std::uint32_t c = state_[2];
    std::uint32_t d = state_[3];
    std::uint32_t e = state_[4];
    std::uint32_t f = state_[5];
    std::uint32_t g = state_[6];
    std::uint32_t h = state_[7];
    for (std::size_t index = 0; index < 64; ++index) {
      const std::uint32_t sigma1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
      const std::uint32_t choose = (e & f) ^ (~e & g);
      const std::uint32_t temp1 = h + sigma1 + choose + kRoundConstants[index] + schedule[index];
      const std::uint32_t sigma0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
      const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
      const std::uint32_t temp2 = sigma0 + majority;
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

  std::uint32_t state_[8] = {0};
  unsigned char block_[kSha256BlockSize] = {0};
  std::size_t pending_ = 0;
  std::uint64_t totalBits_ = 0;
};

[[nodiscard]] inline std::string toHexLower(const unsigned char* data, std::size_t length) {
  static const char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(length * 2);
  for (std::size_t index = 0; index < length; ++index) {
    out.push_back(kDigits[(data[index] >> 4) & 0x0Fu]);
    out.push_back(kDigits[data[index] & 0x0Fu]);
  }
  return out;
}

inline void sha256Raw(std::string_view data, unsigned char out[kSha256DigestSize]) {
  Sha256 hash;
  hash.update(data);
  hash.finish(out);
}

[[nodiscard]] inline std::string sha256Hex(std::string_view data) {
  unsigned char digest[kSha256DigestSize] = {0};
  sha256Raw(data, digest);
  return toHexLower(digest, sizeof(digest));
}

inline void hmacSha256Raw(std::string_view key, std::string_view message,
                          unsigned char out[kSha256DigestSize]) {
  unsigned char paddedKey[kSha256BlockSize] = {0};
  if (key.size() > kSha256BlockSize) {
    unsigned char shortened[kSha256DigestSize] = {0};
    sha256Raw(key, shortened);
    std::memcpy(paddedKey, shortened, sizeof(shortened));
  } else if (!key.empty()) {
    std::memcpy(paddedKey, key.data(), key.size());
  }
  unsigned char innerPad[kSha256BlockSize] = {0};
  unsigned char outerPad[kSha256BlockSize] = {0};
  for (std::size_t index = 0; index < kSha256BlockSize; ++index) {
    innerPad[index] = static_cast<unsigned char>(paddedKey[index] ^ 0x36u);
    outerPad[index] = static_cast<unsigned char>(paddedKey[index] ^ 0x5cu);
  }
  unsigned char innerDigest[kSha256DigestSize] = {0};
  Sha256 inner;
  inner.update(innerPad, sizeof(innerPad));
  inner.update(message);
  inner.finish(innerDigest);
  Sha256 outer;
  outer.update(outerPad, sizeof(outerPad));
  outer.update(innerDigest, sizeof(innerDigest));
  outer.finish(out);
}

[[nodiscard]] inline std::string hmacSha256Hex(std::string_view key, std::string_view message) {
  unsigned char digest[kSha256DigestSize] = {0};
  hmacSha256Raw(key, message, digest);
  return toHexLower(digest, sizeof(digest));
}

class TokenAuth {
 public:
  struct LoadResult {
    bool ok = false;
    std::string token;
    std::string error;
    std::string warning;
  };

  [[nodiscard]] static bool isHexDigit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
  }

  [[nodiscard]] static char toLowerHex(char c) {
    if (c >= 'A' && c <= 'F') {
      return static_cast<char>(c - 'A' + 'a');
    }
    return c;
  }

  [[nodiscard]] static bool isValidHexToken(std::string_view token) {
    if (token.size() != kTokenHexLength) {
      return false;
    }
    for (const char c : token) {
      if (!isHexDigit(c)) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static std::string normalize(std::string_view raw) {
    std::size_t begin = 0;
    std::size_t end = raw.size();
    const auto isTrim = [](char c) {
      return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' || c == '\0';
    };
    while (begin < end && isTrim(raw[begin])) {
      ++begin;
    }
    while (end > begin && isTrim(raw[end - 1])) {
      --end;
    }
    std::string normalized;
    normalized.reserve(end - begin);
    for (std::size_t i = begin; i < end; ++i) {
      normalized.push_back(toLowerHex(raw[i]));
    }
    return normalized;
  }

  [[nodiscard]] static bool constantTimeEquals(std::string_view lhs, std::string_view rhs) {
    const std::size_t longest = lhs.size() > rhs.size() ? lhs.size() : rhs.size();
    const std::size_t lengthDelta = lhs.size() ^ rhs.size();
    unsigned int foldedLength = 0u;
    for (std::size_t shift = 0; shift < sizeof(std::size_t) * 8u; shift += 8u) {
      foldedLength |= static_cast<unsigned int>((lengthDelta >> shift) & 0xFFu);
    }
    volatile unsigned int difference = foldedLength;
    for (std::size_t i = 0; i < longest; ++i) {
      const unsigned char left = i < lhs.size() ? static_cast<unsigned char>(lhs[i]) : 0u;
      const unsigned char right = i < rhs.size() ? static_cast<unsigned char>(rhs[i]) : 0u;
      difference = difference | static_cast<unsigned int>(left ^ right);
    }
    const unsigned int collapsed = difference;
    return collapsed == 0u;
  }

  [[nodiscard]] static bool verifyHmacProof(std::string_view token, std::string_view label,
                                            std::string_view clientNonce,
                                            std::string_view serverNonce,
                                            std::string_view presentedProof) {
    const std::string normalized = normalize(presentedProof);
    const std::string expected = buildProof(token, label, clientNonce, serverNonce);
    const bool wellFormed = isValidHexToken(normalized);
    const bool equal = constantTimeEquals(expected, normalized);
    return wellFormed && equal;
  }

  [[nodiscard]] static std::string buildProof(std::string_view token, std::string_view label,
                                              std::string_view clientNonce,
                                              std::string_view serverNonce) {
    std::string message;
    message.reserve(label.size() + clientNonce.size() + serverNonce.size() + 1);
    message.append(label);
    message.append(clientNonce);
    message.push_back(':');
    message.append(serverNonce);
    return hmacSha256Hex(token, message);
  }

  [[nodiscard]] static bool verify(std::string_view expectedToken,
                                   std::string_view presentedToken) {
    if (expectedToken.size() != kTokenHexLength) {
      return false;
    }
    const std::string normalized = normalize(presentedToken);
    const bool wellFormed = isValidHexToken(normalized);
    const bool equal = constantTimeEquals(expectedToken, normalized);
    return wellFormed && equal;
  }

  [[nodiscard]] static LoadResult loadFromFile(const std::string& path, bool requireStrictMode) {
    LoadResult result;
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
      result.error = "cannot open token file " + path + ": " + std::strerror(errno);
      return result;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0) {
      result.error = "cannot stat token file " + path + ": " + std::strerror(errno);
      ::close(fd);
      return result;
    }
    if (!S_ISREG(info.st_mode)) {
      result.error = "token file " + path + " is not a regular file";
      ::close(fd);
      return result;
    }
    if (requireStrictMode && ::geteuid() == 0 && info.st_uid != 0) {
      result.error = "token file " + path + " must be owned by uid 0";
      ::close(fd);
      return result;
    }
    const auto permissions = static_cast<unsigned int>(info.st_mode & 0777u);
    const bool tooOpen = (permissions & 0077u) != 0u;
    if (tooOpen) {
      if (requireStrictMode) {
        result.error = "token file " + path + " must be mode 0600, found " + octalString(permissions);
        ::close(fd);
        return result;
      }
      result.warning = "token file " + path + " is mode " + octalString(permissions) +
                       ", expected 0600 outside host test mode";
    }

    std::string raw;
    raw.resize(kTokenFileReadLimit);
    std::size_t total = 0;
    while (total < raw.size()) {
      const ssize_t chunk = ::read(fd, &raw[0] + total, raw.size() - total);
      if (chunk < 0) {
        if (errno == EINTR) {
          continue;
        }
        result.error = "cannot read token file " + path + ": " + std::strerror(errno);
        ::close(fd);
        return result;
      }
      if (chunk == 0) {
        break;
      }
      total += static_cast<std::size_t>(chunk);
    }
    ::close(fd);
    raw.resize(total);

    const std::string normalized = normalize(raw);
    if (!isValidHexToken(normalized)) {
      result.error = "token file " + path + " must contain exactly 64 hex characters";
      result.warning.clear();
      return result;
    }
    result.ok = true;
    result.token = normalized;
    return result;
  }

 private:
  [[nodiscard]] static std::string octalString(unsigned int value) {
    char buffer[8] = {0};
    buffer[0] = '0';
    buffer[1] = static_cast<char>('0' + ((value >> 6) & 0x7u));
    buffer[2] = static_cast<char>('0' + ((value >> 3) & 0x7u));
    buffer[3] = static_cast<char>('0' + (value & 0x7u));
    return std::string(buffer, 4);
  }
};

}

#endif
