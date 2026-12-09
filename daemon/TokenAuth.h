// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_TOKEN_AUTH_H
#define POCKD_TOKEN_AUTH_H

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>

namespace pockd {

inline constexpr std::size_t kTokenHexLength = 64;
inline constexpr std::size_t kTokenFileReadLimit = 4096;

class TokenAuth {
 public:
  struct LoadResult {
    bool ok = false;
    std::string token;
    std::string error;
    std::string warning;
  };

  static bool isHexDigit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
  }

  static char toLowerHex(char c) {
    if (c >= 'A' && c <= 'F') {
      return static_cast<char>(c - 'A' + 'a');
    }
    return c;
  }

  static bool isValidHexToken(std::string_view token) {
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

  static std::string normalize(std::string_view raw) {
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

  static bool constantTimeEquals(std::string_view lhs, std::string_view rhs) {
    const std::size_t longest = lhs.size() > rhs.size() ? lhs.size() : rhs.size();
    unsigned int difference = static_cast<unsigned int>(lhs.size() ^ rhs.size());
    for (std::size_t i = 0; i < longest; ++i) {
      const unsigned char left = i < lhs.size() ? static_cast<unsigned char>(lhs[i]) : 0u;
      const unsigned char right = i < rhs.size() ? static_cast<unsigned char>(rhs[i]) : 0u;
      difference |= static_cast<unsigned int>(left ^ right);
    }
    return difference == 0u;
  }

  static bool verify(std::string_view expectedToken, std::string_view presentedToken) {
    if (expectedToken.size() != kTokenHexLength) {
      return false;
    }
    const std::string normalized = normalize(presentedToken);
    const bool wellFormed = isValidHexToken(normalized);
    const bool equal = constantTimeEquals(expectedToken, normalized);
    return wellFormed && equal;
  }

  static LoadResult loadFromFile(const std::string& path, bool requireStrictMode) {
    LoadResult result;
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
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
  static std::string octalString(unsigned int value) {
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
