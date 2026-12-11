// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_DNS_SYNC_H
#define POCKD_DNS_SYNC_H

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace pockd {

class DnsSync {
 public:
  static constexpr const char* kFallbackPrimary = "8.8.8.8";
  static constexpr const char* kFallbackSecondary = "1.1.1.1";
  static constexpr std::size_t kMaxServers = 4;

  [[nodiscard]] static bool isValidIpv4(std::string_view text) {
    if (text.empty() || text.size() > 15) {
      return false;
    }
    std::size_t index = 0;
    for (int octet = 0; octet < 4; ++octet) {
      if (octet > 0) {
        if (index >= text.size() || text[index] != '.') {
          return false;
        }
        ++index;
      }
      const std::size_t begin = index;
      unsigned int value = 0;
      while (index < text.size() && text[index] >= '0' && text[index] <= '9') {
        value = value * 10 + static_cast<unsigned int>(text[index] - '0');
        ++index;
        if (index - begin > 3) {
          return false;
        }
      }
      if (index == begin || value > 255) {
        return false;
      }
      if (index - begin > 1 && text[begin] == '0') {
        return false;
      }
    }
    return index == text.size();
  }

  [[nodiscard]] static bool isValidIpv6(std::string_view text) {
    if (text.empty() || text.size() > 46) {
      return false;
    }
    std::string_view address = text;
    const std::size_t zone = address.find('%');
    if (zone != std::string_view::npos) {
      if (!isValidZoneId(address.substr(zone + 1))) {
        return false;
      }
      address = address.substr(0, zone);
    }
    const std::size_t lastColon = address.find_last_of(':');
    if (lastColon == std::string_view::npos) {
      return false;
    }
    const std::string_view suffix = address.substr(lastColon + 1);
    if (suffix.find('.') != std::string_view::npos) {
      if (!isValidIpv4(suffix)) {
        return false;
      }
      std::string normalized(address.substr(0, lastColon + 1));
      normalized.append("0:0");
      return isValidHexGroupAddress(normalized);
    }
    return isValidHexGroupAddress(address);
  }

  [[nodiscard]] static bool isValidZoneId(std::string_view zone) {
    if (zone.empty() || zone.size() > 15) {
      return false;
    }
    for (const char c : zone) {
      const bool allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
      if (!allowed) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool isValidAddress(std::string_view text) {
    return isValidIpv4(text) || isValidIpv6(text);
  }

  [[nodiscard]] static std::vector<std::string> selectServers(
      const std::vector<std::string>& candidates) {
    std::vector<std::string> selected;
    for (const std::string& candidate : candidates) {
      const std::string trimmed = trim(candidate);
      if (trimmed.empty() || !isValidAddress(trimmed)) {
        continue;
      }
      bool duplicate = false;
      for (const std::string& existing : selected) {
        if (existing == trimmed) {
          duplicate = true;
          break;
        }
      }
      if (duplicate) {
        continue;
      }
      selected.push_back(trimmed);
      if (selected.size() == kMaxServers) {
        break;
      }
    }
    if (selected.empty()) {
      selected.emplace_back(kFallbackPrimary);
      selected.emplace_back(kFallbackSecondary);
    }
    return selected;
  }

  [[nodiscard]] static std::string formatResolvConf(const std::vector<std::string>& candidates) {
    const std::vector<std::string> servers = selectServers(candidates);
    std::string out;
    for (const std::string& server : servers) {
      out.append("nameserver ");
      out.append(server);
      out.push_back('\n');
    }
    out.append("options timeout:1 attempts:2\n");
    return out;
  }

 private:
  [[nodiscard]] static std::string trim(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    const auto isSpace = [](char c) {
      return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\0';
    };
    while (begin < end && isSpace(text[begin])) {
      ++begin;
    }
    while (end > begin && isSpace(text[end - 1])) {
      --end;
    }
    return std::string(text.substr(begin, end - begin));
  }

  [[nodiscard]] static bool isHexDigit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
  }

  [[nodiscard]] static bool countHexGroups(std::string_view text, std::size_t& groups) {
    groups = 0;
    if (text.empty()) {
      return true;
    }
    std::size_t index = 0;
    while (true) {
      const std::size_t colon = text.find(':', index);
      const std::size_t end = colon == std::string_view::npos ? text.size() : colon;
      const std::string_view group = text.substr(index, end - index);
      if (group.empty() || group.size() > 4) {
        return false;
      }
      for (const char c : group) {
        if (!isHexDigit(c)) {
          return false;
        }
      }
      ++groups;
      if (groups > 8) {
        return false;
      }
      if (colon == std::string_view::npos) {
        return true;
      }
      index = colon + 1;
    }
  }

  [[nodiscard]] static bool isValidHexGroupAddress(std::string_view address) {
    const std::size_t compression = address.find("::");
    if (compression == std::string_view::npos) {
      if (address.front() == ':' || address.back() == ':') {
        return false;
      }
      std::size_t groups = 0;
      if (!countHexGroups(address, groups)) {
        return false;
      }
      return groups == 8;
    }
    if (address.find("::", compression + 1) != std::string_view::npos) {
      return false;
    }
    const std::string_view head = address.substr(0, compression);
    const std::string_view tail = address.substr(compression + 2);
    if (!head.empty() && head.back() == ':') {
      return false;
    }
    if (!tail.empty() && tail.front() == ':') {
      return false;
    }
    std::size_t headGroups = 0;
    std::size_t tailGroups = 0;
    if (!countHexGroups(head, headGroups) || !countHexGroups(tail, tailGroups)) {
      return false;
    }
    return headGroups + tailGroups <= 7;
  }
};

}

#endif
