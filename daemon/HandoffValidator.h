// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_HANDOFF_VALIDATOR_H
#define POCKD_HANDOFF_VALIDATOR_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "Protocol.h"

namespace pockd {

struct HandoffWriteRequest {
  std::string id;
  std::string kind;
  std::string fileName;
  std::uint32_t size = 0;
};

class HandoffValidator {
 public:
  static constexpr std::size_t kIdLength = 16;
  static constexpr std::uint32_t kMaxBriefBytes = 65536u;
  static constexpr std::uint32_t kMaxBundleBytes = 8388608u;
  static constexpr std::size_t kMinShowQrPayload = 16;
  static constexpr std::size_t kMaxShowQrPayload = 2800;
  static constexpr std::size_t kMaxPointerPayload = 512;
  static constexpr int kMinExpiresSeconds = 1;
  static constexpr int kMaxExpiresSeconds = 300;
  static constexpr const char* kQrPrefix = "PKD1:";
  static constexpr const char* kTextPrefix = "PKD1B:";
  static constexpr const char* kPointerPrefix = "pockd-handoff://v1/";
  static constexpr const char* kBriefMode = "brief";
  static constexpr const char* kBundleMode = "bundle";
  static constexpr const char* kBriefSuffix = ".json";
  static constexpr const char* kBundleSuffix = ".pkdz";
  static constexpr const char* kHandoffRelativeDir = ".cache/pockd/handoff";

  [[nodiscard]] static bool isValidId(std::string_view id) {
    if (id.size() != kIdLength) {
      return false;
    }
    for (const char symbol : id) {
      const bool digit = symbol >= '0' && symbol <= '9';
      const bool lower = symbol >= 'a' && symbol <= 'f';
      if (!digit && !lower) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool isBase45Character(char symbol) {
    if (symbol >= '0' && symbol <= '9') {
      return true;
    }
    if (symbol >= 'A' && symbol <= 'Z') {
      return true;
    }
    switch (symbol) {
      case ' ':
      case '$':
      case '%':
      case '*':
      case '+':
      case '-':
      case '.':
      case '/':
      case ':':
        return true;
      default:
        return false;
    }
  }

  [[nodiscard]] static bool isBase64UrlCharacter(char symbol) {
    const bool digit = symbol >= '0' && symbol <= '9';
    const bool lower = symbol >= 'a' && symbol <= 'z';
    const bool upper = symbol >= 'A' && symbol <= 'Z';
    return digit || lower || upper || symbol == '-' || symbol == '_';
  }

  [[nodiscard]] static bool isPointerCharacter(char symbol) {
    const auto byte = static_cast<unsigned char>(symbol);
    if (byte < 0x21u || byte > 0x7Eu) {
      return false;
    }
    switch (symbol) {
      case '"':
      case '<':
      case '>':
      case '\\':
      case '^':
      case '`':
      case '{':
      case '|':
      case '}':
        return false;
      default:
        return true;
    }
  }

  [[nodiscard]] static bool isValidMode(std::string_view mode) {
    return mode == kBriefMode || mode == kBundleMode;
  }

  [[nodiscard]] static std::uint32_t maxBytesForKind(std::string_view kind) {
    if (kind == kBriefMode) {
      return kMaxBriefBytes;
    }
    if (kind == kBundleMode) {
      return kMaxBundleBytes;
    }
    return 0;
  }

  [[nodiscard]] static std::string suffixForKind(std::string_view kind) {
    if (kind == kBriefMode) {
      return kBriefSuffix;
    }
    if (kind == kBundleMode) {
      return kBundleSuffix;
    }
    return std::string();
  }

  [[nodiscard]] static bool parseWrite(const std::string& argument, HandoffWriteRequest& out,
                                       std::string& error) {
    const std::vector<std::string> words = splitWhitespace(argument);
    if (words.size() != 3) {
      error = "expected HANDOFF_WRITE <id> <brief|bundle> <bytes>";
      return false;
    }
    if (!isValidId(words[0])) {
      error = "handoff id must be exactly 16 lower-case hex characters";
      return false;
    }
    const std::uint32_t cap = maxBytesForKind(words[1]);
    if (cap == 0) {
      error = "handoff kind must be brief or bundle";
      return false;
    }
    std::uint32_t size = 0;
    if (!parseBoundedUnsigned(words[2], cap, size) || size == 0) {
      error = "handoff size must be between 1 and " + std::to_string(cap) + " bytes";
      return false;
    }
    out.id = words[0];
    out.kind = words[1];
    out.size = size;
    out.fileName = words[0] + suffixForKind(words[1]);
    return true;
  }

  [[nodiscard]] static bool validateShowQrPayload(std::string_view payload, std::string& error) {
    if (payload.size() < kMinShowQrPayload) {
      error = "payload must be at least " + std::to_string(kMinShowQrPayload) + " bytes";
      return false;
    }
    if (payload.size() > kMaxShowQrPayload) {
      error = "payload exceeds " + std::to_string(kMaxShowQrPayload) + " bytes";
      return false;
    }
    if (hasPrefix(payload, kQrPrefix)) {
      const std::string_view body = payload.substr(std::string_view(kQrPrefix).size());
      for (const char symbol : body) {
        if (!isBase45Character(symbol)) {
          error = "payload leaves the rfc 9285 base45 alphabet";
          return false;
        }
      }
      return true;
    }
    if (hasPrefix(payload, kTextPrefix)) {
      const std::string_view body = payload.substr(std::string_view(kTextPrefix).size());
      for (const char symbol : body) {
        if (!isBase64UrlCharacter(symbol)) {
          error = "payload leaves the base64url alphabet";
          return false;
        }
      }
      return true;
    }
    if (hasPrefix(payload, kPointerPrefix)) {
      if (payload.size() > kMaxPointerPayload) {
        error = "pointer payload exceeds " + std::to_string(kMaxPointerPayload) + " bytes";
        return false;
      }
      for (const char symbol : payload) {
        if (!isPointerCharacter(symbol)) {
          error = "pointer payload contains an unsafe or non printable byte";
          return false;
        }
      }
      return true;
    }
    error = "payload must start with PKD1:, PKD1B: or pockd-handoff://v1/";
    return false;
  }

 private:
  [[nodiscard]] static bool hasPrefix(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
  }
};

}

#endif
