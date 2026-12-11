// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_BRIDGE_VALIDATOR_H
#define POCKD_BRIDGE_VALIDATOR_H

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "HandoffValidator.h"

namespace pockd {

inline constexpr std::size_t kJsonMaxDepth = 32;
inline constexpr std::size_t kJsonMaxLength = 65536;
inline constexpr std::size_t kJsonMaxObjectMembers = 64;

[[nodiscard]] inline bool decodeUtf8Scalar(std::string_view text, std::size_t offset,
                                           std::uint32_t& codepoint, std::size_t& width) {
  if (offset >= text.size()) {
    return false;
  }
  const auto lead = static_cast<unsigned char>(text[offset]);
  std::uint32_t value = 0;
  std::size_t needed = 0;
  std::uint32_t lowest = 0;
  if (lead < 0x80u) {
    codepoint = lead;
    width = 1;
    return true;
  }
  if ((lead & 0xE0u) == 0xC0u) {
    value = lead & 0x1Fu;
    needed = 1;
    lowest = 0x80u;
  } else if ((lead & 0xF0u) == 0xE0u) {
    value = lead & 0x0Fu;
    needed = 2;
    lowest = 0x800u;
  } else if ((lead & 0xF8u) == 0xF0u) {
    value = lead & 0x07u;
    needed = 3;
    lowest = 0x10000u;
  } else {
    return false;
  }
  if (offset + needed >= text.size()) {
    return false;
  }
  for (std::size_t index = 1; index <= needed; ++index) {
    const auto continuation = static_cast<unsigned char>(text[offset + index]);
    if ((continuation & 0xC0u) != 0x80u) {
      return false;
    }
    value = (value << 6) | (continuation & 0x3Fu);
  }
  if (value < lowest || value > 0x10FFFFu || (value >= 0xD800u && value <= 0xDFFFu)) {
    return false;
  }
  codepoint = value;
  width = needed + 1;
  return true;
}

[[nodiscard]] inline bool isDisallowedTextCodepoint(std::uint32_t codepoint) {
  if (codepoint >= 0x80u && codepoint <= 0x9Fu) {
    return true;
  }
  if (codepoint >= 0x202Au && codepoint <= 0x202Eu) {
    return true;
  }
  if (codepoint >= 0x2066u && codepoint <= 0x2069u) {
    return true;
  }
  return false;
}

class JsonValue {
 public:
  enum class Type {
    kNull,
    kBool,
    kNumber,
    kString,
    kArray,
    kObject,
  };

  JsonValue() = default;

  [[nodiscard]] Type type() const { return type_; }
  [[nodiscard]] bool isNull() const { return type_ == Type::kNull; }
  [[nodiscard]] bool isBool() const { return type_ == Type::kBool; }
  [[nodiscard]] bool isNumber() const { return type_ == Type::kNumber; }
  [[nodiscard]] bool isString() const { return type_ == Type::kString; }
  [[nodiscard]] bool isArray() const { return type_ == Type::kArray; }
  [[nodiscard]] bool isObject() const { return type_ == Type::kObject; }

  [[nodiscard]] bool boolValue() const { return bool_; }
  [[nodiscard]] double numberValue() const { return number_; }
  [[nodiscard]] const std::string& stringValue() const { return string_; }
  [[nodiscard]] const std::vector<JsonValue>& arrayValue() const { return array_; }
  [[nodiscard]] const std::vector<std::pair<std::string, JsonValue>>& objectValue() const {
    return object_;
  }

  [[nodiscard]] const JsonValue* find(std::string_view key) const {
    if (type_ != Type::kObject) {
      return nullptr;
    }
    for (const auto& entry : object_) {
      if (entry.first == key) {
        return &entry.second;
      }
    }
    return nullptr;
  }

  [[nodiscard]] bool hasKey(std::string_view key) const { return find(key) != nullptr; }

  [[nodiscard]] static JsonValue makeNull() { return JsonValue(); }

  [[nodiscard]] static JsonValue makeBool(bool value) {
    JsonValue json;
    json.type_ = Type::kBool;
    json.bool_ = value;
    return json;
  }

  [[nodiscard]] static JsonValue makeNumber(double value) {
    JsonValue json;
    json.type_ = Type::kNumber;
    json.number_ = value;
    return json;
  }

  [[nodiscard]] static JsonValue makeString(std::string value) {
    JsonValue json;
    json.type_ = Type::kString;
    json.string_ = std::move(value);
    return json;
  }

  [[nodiscard]] static JsonValue makeArray(std::vector<JsonValue> value) {
    JsonValue json;
    json.type_ = Type::kArray;
    json.array_ = std::move(value);
    return json;
  }

  [[nodiscard]] static JsonValue makeObject(std::vector<std::pair<std::string, JsonValue>> value) {
    JsonValue json;
    json.type_ = Type::kObject;
    json.object_ = std::move(value);
    return json;
  }

 private:
  Type type_ = Type::kNull;
  bool bool_ = false;
  double number_ = 0.0;
  std::string string_;
  std::vector<JsonValue> array_;
  std::vector<std::pair<std::string, JsonValue>> object_;
};

[[nodiscard]] inline std::string jsonEscape(std::string_view text) {
  static const char kHexDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() + 8);
  for (const char raw : text) {
    const auto byte = static_cast<unsigned char>(raw);
    switch (byte) {
      case '"':
        out.append("\\\"");
        break;
      case '\\':
        out.append("\\\\");
        break;
      case '\b':
        out.append("\\b");
        break;
      case '\f':
        out.append("\\f");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      default:
        if (byte < 0x20u || byte == 0x7Fu) {
          out.append("\\u00");
          out.push_back(kHexDigits[(byte >> 4) & 0x0Fu]);
          out.push_back(kHexDigits[byte & 0x0Fu]);
        } else {
          out.push_back(raw);
        }
        break;
    }
  }
  return out;
}

[[nodiscard]] inline std::string jsonQuote(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 2);
  out.push_back('"');
  out.append(jsonEscape(text));
  out.push_back('"');
  return out;
}

[[nodiscard]] inline std::string jsonNumber(std::int64_t value) { return std::to_string(value); }

[[nodiscard]] inline std::string jsonBool(bool value) { return value ? "true" : "false"; }

class JsonParser {
 public:
  [[nodiscard]] static bool parse(std::string_view text, JsonValue& out, std::string& error) {
    if (text.size() > kJsonMaxLength) {
      error = "json document too large";
      return false;
    }
    JsonParser parser(text);
    parser.skipWhitespace();
    JsonValue value;
    if (!parser.parseValue(value, 0)) {
      error = parser.error_;
      return false;
    }
    parser.skipWhitespace();
    if (parser.index_ != parser.text_.size()) {
      error = "trailing content after json value";
      return false;
    }
    out = std::move(value);
    return true;
  }

 private:
  explicit JsonParser(std::string_view text) : text_(text) {}

  void skipWhitespace() {
    while (index_ < text_.size()) {
      const char c = text_[index_];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        ++index_;
        continue;
      }
      break;
    }
  }

  [[nodiscard]] bool fail(const char* message) {
    if (error_.empty()) {
      error_ = message;
    }
    return false;
  }

  [[nodiscard]] bool parseValue(JsonValue& out, std::size_t depth) {
    if (depth > kJsonMaxDepth) {
      return fail("json nesting too deep");
    }
    if (index_ >= text_.size()) {
      return fail("unexpected end of json");
    }
    const char c = text_[index_];
    if (c == '{') {
      return parseObject(out, depth);
    }
    if (c == '[') {
      return parseArray(out, depth);
    }
    if (c == '"') {
      std::string value;
      if (!parseString(value)) {
        return false;
      }
      out = JsonValue::makeString(std::move(value));
      return true;
    }
    if (c == 't') {
      if (!expectLiteral("true")) {
        return false;
      }
      out = JsonValue::makeBool(true);
      return true;
    }
    if (c == 'f') {
      if (!expectLiteral("false")) {
        return false;
      }
      out = JsonValue::makeBool(false);
      return true;
    }
    if (c == 'n') {
      if (!expectLiteral("null")) {
        return false;
      }
      out = JsonValue::makeNull();
      return true;
    }
    return parseNumber(out);
  }

  [[nodiscard]] bool expectLiteral(std::string_view literal) {
    if (text_.substr(index_, literal.size()) != literal) {
      return fail("invalid json literal");
    }
    index_ += literal.size();
    return true;
  }

  [[nodiscard]] bool parseObject(JsonValue& out, std::size_t depth) {
    ++index_;
    std::vector<std::pair<std::string, JsonValue>> entries;
    skipWhitespace();
    if (index_ < text_.size() && text_[index_] == '}') {
      ++index_;
      out = JsonValue::makeObject(std::move(entries));
      return true;
    }
    while (true) {
      skipWhitespace();
      if (index_ >= text_.size() || text_[index_] != '"') {
        return fail("expected json object key");
      }
      std::string key;
      if (!parseString(key)) {
        return false;
      }
      if (entries.size() >= kJsonMaxObjectMembers) {
        return fail("json object has too many members");
      }
      for (const auto& entry : entries) {
        if (entry.first == key) {
          return fail("duplicate json object key");
        }
      }
      skipWhitespace();
      if (index_ >= text_.size() || text_[index_] != ':') {
        return fail("expected colon in json object");
      }
      ++index_;
      skipWhitespace();
      JsonValue value;
      if (!parseValue(value, depth + 1)) {
        return false;
      }
      entries.emplace_back(std::move(key), std::move(value));
      skipWhitespace();
      if (index_ >= text_.size()) {
        return fail("unterminated json object");
      }
      if (text_[index_] == ',') {
        ++index_;
        continue;
      }
      if (text_[index_] == '}') {
        ++index_;
        break;
      }
      return fail("expected comma or closing brace in json object");
    }
    out = JsonValue::makeObject(std::move(entries));
    return true;
  }

  [[nodiscard]] bool parseArray(JsonValue& out, std::size_t depth) {
    ++index_;
    std::vector<JsonValue> items;
    skipWhitespace();
    if (index_ < text_.size() && text_[index_] == ']') {
      ++index_;
      out = JsonValue::makeArray(std::move(items));
      return true;
    }
    while (true) {
      skipWhitespace();
      JsonValue value;
      if (!parseValue(value, depth + 1)) {
        return false;
      }
      items.emplace_back(std::move(value));
      skipWhitespace();
      if (index_ >= text_.size()) {
        return fail("unterminated json array");
      }
      if (text_[index_] == ',') {
        ++index_;
        continue;
      }
      if (text_[index_] == ']') {
        ++index_;
        break;
      }
      return fail("expected comma or closing bracket in json array");
    }
    out = JsonValue::makeArray(std::move(items));
    return true;
  }

  [[nodiscard]] bool parseHex4(std::uint32_t& out) {
    if (index_ + 4 > text_.size()) {
      return fail("truncated json unicode escape");
    }
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      const char c = text_[index_ + i];
      std::uint32_t digit = 0;
      if (c >= '0' && c <= '9') {
        digit = static_cast<std::uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        digit = static_cast<std::uint32_t>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        digit = static_cast<std::uint32_t>(c - 'A' + 10);
      } else {
        return fail("invalid json unicode escape");
      }
      value = (value << 4) | digit;
    }
    index_ += 4;
    out = value;
    return true;
  }

  static void appendUtf8(std::string& out, std::uint32_t codepoint) {
    if (codepoint < 0x80u) {
      out.push_back(static_cast<char>(codepoint));
    } else if (codepoint < 0x800u) {
      out.push_back(static_cast<char>(0xC0u | (codepoint >> 6)));
      out.push_back(static_cast<char>(0x80u | (codepoint & 0x3Fu)));
    } else if (codepoint < 0x10000u) {
      out.push_back(static_cast<char>(0xE0u | (codepoint >> 12)));
      out.push_back(static_cast<char>(0x80u | ((codepoint >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (codepoint & 0x3Fu)));
    } else {
      out.push_back(static_cast<char>(0xF0u | (codepoint >> 18)));
      out.push_back(static_cast<char>(0x80u | ((codepoint >> 12) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | ((codepoint >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (codepoint & 0x3Fu)));
    }
  }

  [[nodiscard]] bool parseString(std::string& out) {
    ++index_;
    std::string value;
    while (true) {
      if (index_ >= text_.size()) {
        return fail("unterminated json string");
      }
      const auto byte = static_cast<unsigned char>(text_[index_]);
      if (byte == '"') {
        ++index_;
        break;
      }
      if (byte < 0x20u) {
        return fail("raw control character in json string");
      }
      if (byte != '\\') {
        value.push_back(text_[index_]);
        ++index_;
        continue;
      }
      ++index_;
      if (index_ >= text_.size()) {
        return fail("unterminated json escape");
      }
      const char escape = text_[index_++];
      switch (escape) {
        case '"':
          value.push_back('"');
          break;
        case '\\':
          value.push_back('\\');
          break;
        case '/':
          value.push_back('/');
          break;
        case 'b':
          value.push_back('\b');
          break;
        case 'f':
          value.push_back('\f');
          break;
        case 'n':
          value.push_back('\n');
          break;
        case 'r':
          value.push_back('\r');
          break;
        case 't':
          value.push_back('\t');
          break;
        case 'u': {
          std::uint32_t codepoint = 0;
          if (!parseHex4(codepoint)) {
            return false;
          }
          if (codepoint >= 0xD800u && codepoint <= 0xDBFFu) {
            if (index_ + 1 >= text_.size() || text_[index_] != '\\' || text_[index_ + 1] != 'u') {
              return fail("unpaired json high surrogate");
            }
            index_ += 2;
            std::uint32_t low = 0;
            if (!parseHex4(low)) {
              return false;
            }
            if (low < 0xDC00u || low > 0xDFFFu) {
              return fail("invalid json low surrogate");
            }
            codepoint = 0x10000u + ((codepoint - 0xD800u) << 10) + (low - 0xDC00u);
          } else if (codepoint >= 0xDC00u && codepoint <= 0xDFFFu) {
            return fail("unexpected json low surrogate");
          }
          appendUtf8(value, codepoint);
          break;
        }
        default:
          return fail("invalid json string escape");
      }
    }
    out = std::move(value);
    return true;
  }

  [[nodiscard]] bool parseNumber(JsonValue& out) {
    const std::size_t begin = index_;
    if (index_ < text_.size() && text_[index_] == '-') {
      ++index_;
    }
    if (index_ >= text_.size()) {
      return fail("invalid json number");
    }
    if (text_[index_] == '0') {
      ++index_;
    } else if (text_[index_] >= '1' && text_[index_] <= '9') {
      while (index_ < text_.size() && text_[index_] >= '0' && text_[index_] <= '9') {
        ++index_;
      }
    } else {
      return fail("invalid json number");
    }
    if (index_ < text_.size() && text_[index_] == '.') {
      ++index_;
      const std::size_t fractionBegin = index_;
      while (index_ < text_.size() && text_[index_] >= '0' && text_[index_] <= '9') {
        ++index_;
      }
      if (index_ == fractionBegin) {
        return fail("invalid json number fraction");
      }
    }
    if (index_ < text_.size() && (text_[index_] == 'e' || text_[index_] == 'E')) {
      ++index_;
      if (index_ < text_.size() && (text_[index_] == '+' || text_[index_] == '-')) {
        ++index_;
      }
      const std::size_t exponentBegin = index_;
      while (index_ < text_.size() && text_[index_] >= '0' && text_[index_] <= '9') {
        ++index_;
      }
      if (index_ == exponentBegin) {
        return fail("invalid json number exponent");
      }
    }
    const std::string literal(text_.substr(begin, index_ - begin));
    out = JsonValue::makeNumber(std::strtod(literal.c_str(), nullptr));
    return true;
  }

  std::string_view text_;
  std::size_t index_ = 0;
  std::string error_;
};

enum class BridgeCommand {
  kOpenUrl,
  kNotify,
  kKeepAwake,
  kAsk,
  kFocusApp,
  kShowQr,
};

inline constexpr int kDefaultShowQrExpiresSeconds = 60;

enum class KeepAwakeAction {
  kOn,
  kOff,
  kStatus,
};

struct BridgeRequest {
  BridgeCommand command = BridgeCommand::kOpenUrl;
  std::string url;
  std::string title;
  std::string body;
  std::string tag;
  std::vector<std::string> choices;
  bool allowText = true;
  int timeoutSeconds = 300;
  KeepAwakeAction keepAwakeAction = KeepAwakeAction::kStatus;
  std::string qrPayload;
  std::string qrMode;
  int qrExpiresSeconds = kDefaultShowQrExpiresSeconds;
  std::string session;
  bool hasUrl = false;
  bool hasTag = false;
  bool hasSession = false;
};

class BridgeValidator {
 public:
  static constexpr std::size_t kMaxUrlLength = 2048;
  static constexpr std::size_t kMaxTitleLength = 120;
  static constexpr std::size_t kMaxBodyLength = 500;
  static constexpr std::size_t kMaxTagLength = 64;
  static constexpr std::size_t kMaxChoices = 3;
  static constexpr std::size_t kMaxChoiceLength = 40;
  static constexpr std::size_t kMaxReplyLength = 500;
  static constexpr std::size_t kMaxContextLength = 20000;
  static constexpr const char* kContextStartMarker = "<!-- pockd-context:start -->";
  static constexpr const char* kContextEndMarker = "<!-- pockd-context:end -->";
  static constexpr const char* kContextOptOutMarker = "<!-- pockd-context:off -->";
  static constexpr std::size_t kMaxKitProbeLength = 16384;
  static constexpr int kMinAskTimeoutSeconds = 1;
  static constexpr int kMaxAskTimeoutSeconds = 3600;
  static constexpr int kDefaultAskTimeoutSeconds = 300;

  [[nodiscard]] static bool isForbiddenUrlByte(unsigned char byte) {
    if (byte <= 0x20u || byte >= 0x7Fu) {
      return true;
    }
    switch (byte) {
      case '"':
      case '<':
      case '>':
      case '\\':
      case '^':
      case '`':
      case '{':
      case '|':
      case '}':
        return true;
      default:
        return false;
    }
  }

  [[nodiscard]] static bool validateUrl(std::string_view url, std::string& error) {
    if (url.empty()) {
      error = "url is empty";
      return false;
    }
    if (url.size() > kMaxUrlLength) {
      error = "url exceeds 2048 characters";
      return false;
    }
    std::size_t schemeLength = 0;
    if (hasPrefixIgnoreCase(url, "http://")) {
      schemeLength = 7;
    } else if (hasPrefixIgnoreCase(url, "https://")) {
      schemeLength = 8;
    } else {
      error = "url scheme must be http or https";
      return false;
    }
    for (const char raw : url) {
      if (isForbiddenUrlByte(static_cast<unsigned char>(raw))) {
        error = "url contains a control, whitespace or unsafe character";
        return false;
      }
    }
    const std::string_view remainder = url.substr(schemeLength);
    std::size_t authorityEnd = remainder.size();
    for (std::size_t index = 0; index < remainder.size(); ++index) {
      const char symbol = remainder[index];
      if (symbol == '/' || symbol == '?' || symbol == '#') {
        authorityEnd = index;
        break;
      }
    }
    const std::string_view authority = remainder.substr(0, authorityEnd);
    if (authority.empty()) {
      error = "url has no host";
      return false;
    }
    if (authority.find('@') != std::string_view::npos) {
      error = "url must not carry userinfo before the host";
      return false;
    }
    if (!hasNonEmptyHost(authority)) {
      error = "url has no host";
      return false;
    }
    return true;
  }

  [[nodiscard]] static bool isValidUrlPort(std::string_view port) {
    if (port.empty() || port.size() > 5) {
      return false;
    }
    unsigned int value = 0;
    for (const char c : port) {
      if (c < '0' || c > '9') {
        return false;
      }
      value = value * 10u + static_cast<unsigned int>(c - '0');
    }
    return value >= 1u && value <= 65535u;
  }

  [[nodiscard]] static bool isValidRegisteredName(std::string_view host) {
    if (host.empty() || host.size() > 253) {
      return false;
    }
    if (host.front() == '.' || host.front() == '-' || host.back() == '-') {
      return false;
    }
    bool previousDot = false;
    for (const char c : host) {
      const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9') || c == '.' || c == '-';
      if (!allowed) {
        return false;
      }
      if (c == '.' && previousDot) {
        return false;
      }
      previousDot = (c == '.');
    }
    return true;
  }

  [[nodiscard]] static bool hasNonEmptyHost(std::string_view authority) {
    if (authority.front() == '[') {
      const std::size_t closing = authority.find(']');
      if (closing == std::string_view::npos || closing < 2) {
        return false;
      }
      for (std::size_t index = 1; index < closing; ++index) {
        const char c = authority[index];
        const bool allowed = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                             (c >= 'A' && c <= 'F') || c == ':' || c == '.' || c == '%';
        if (!allowed) {
          return false;
        }
      }
      const std::string_view rest = authority.substr(closing + 1);
      if (rest.empty()) {
        return true;
      }
      return rest.front() == ':' && isValidUrlPort(rest.substr(1));
    }
    const std::size_t colon = authority.find(':');
    if (colon == std::string_view::npos) {
      return isValidRegisteredName(authority);
    }
    if (authority.find(':', colon + 1) != std::string_view::npos) {
      return false;
    }
    return isValidRegisteredName(authority.substr(0, colon)) &&
           isValidUrlPort(authority.substr(colon + 1));
  }

  [[nodiscard]] static bool validateTag(std::string_view tag, std::string& error) {
    if (tag.empty()) {
      error = "tag is empty";
      return false;
    }
    if (tag.size() > kMaxTagLength) {
      error = "tag exceeds 64 characters";
      return false;
    }
    for (const char c : tag) {
      const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':';
      if (!allowed) {
        error = "tag allows only letters, digits, dot, underscore, hyphen and colon";
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool validateScalars(std::string_view text, const char* field,
                                            bool allowLineFeed, bool allowCarriageReturn,
                                            bool allowTab, std::string& error) {
    std::size_t offset = 0;
    while (offset < text.size()) {
      std::uint32_t codepoint = 0;
      std::size_t width = 0;
      if (!decodeUtf8Scalar(text, offset, codepoint, width)) {
        error = std::string(field) + " is not valid UTF-8";
        return false;
      }
      offset += width;
      if ((codepoint == 0x0Au && allowLineFeed) || (codepoint == 0x0Du && allowCarriageReturn) ||
          (codepoint == 0x09u && allowTab)) {
        continue;
      }
      if (codepoint < 0x20u || codepoint == 0x7Fu) {
        error = std::string(field) + " contains a control character";
        return false;
      }
      if (isDisallowedTextCodepoint(codepoint)) {
        error = std::string(field) + " contains a disallowed control or bidi codepoint";
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool validateText(std::string_view text, std::size_t maxLength,
                                         const char* field, bool allowNewlines,
                                         std::string& error) {
    if (text.size() > maxLength) {
      error = std::string(field) + " exceeds " + std::to_string(maxLength) + " characters";
      return false;
    }
    return validateScalars(text, field, allowNewlines, false, false, error);
  }

  [[nodiscard]] static bool parseRequest(std::string_view json, BridgeRequest& out,
                                         std::string& error) {
    JsonValue document;
    if (!JsonParser::parse(json, document, error)) {
      return false;
    }
    if (!document.isObject()) {
      error = "request must be a json object";
      return false;
    }
    const JsonValue* command = document.find("cmd");
    if (command == nullptr || !command->isString()) {
      error = "missing string field cmd";
      return false;
    }
    const std::string& verb = command->stringValue();
    if (verb == "open_url") {
      return parseOpenUrl(document, out, error);
    }
    if (verb == "notify") {
      return parseNotify(document, out, error);
    }
    if (verb == "keep_awake") {
      return parseKeepAwake(document, out, error);
    }
    if (verb == "ask") {
      return parseAsk(document, out, error);
    }
    if (verb == "focus_app") {
      return parseFocusApp(document, out, error);
    }
    if (verb == "show_qr") {
      return parseShowQr(document, out, error);
    }
    error = "unsupported cmd, expected open_url, notify, keep_awake, ask, focus_app or show_qr";
    return false;
  }

  [[nodiscard]] static bool parseBridgeReply(std::string_view json, std::string& id,
                                             std::string& reply, std::string& error) {
    JsonValue document;
    if (!JsonParser::parse(json, document, error)) {
      return false;
    }
    if (!document.isObject()) {
      error = "reply must be a json object";
      return false;
    }
    if (!rejectUnknownKeys(document, {"id", "reply"}, error)) {
      return false;
    }
    const JsonValue* idField = document.find("id");
    if (idField == nullptr || !idField->isString()) {
      error = "missing string field id";
      return false;
    }
    if (!validateTag(idField->stringValue(), error)) {
      return false;
    }
    const JsonValue* replyField = document.find("reply");
    if (replyField == nullptr || !replyField->isString()) {
      error = "missing string field reply";
      return false;
    }
    if (replyField->stringValue().empty()) {
      error = "reply must have at least 1 character";
      return false;
    }
    if (!validateText(replyField->stringValue(), kMaxReplyLength, "reply", true, error)) {
      return false;
    }
    id = idField->stringValue();
    reply = replyField->stringValue();
    return true;
  }

  [[nodiscard]] static bool validateContextText(std::string_view text, std::string& error) {
    if (text.size() > kMaxContextLength) {
      error = "context exceeds " + std::to_string(kMaxContextLength) + " bytes";
      return false;
    }
    return validateScalars(text, "context", true, true, true, error);
  }

  [[nodiscard]] static bool parseSyncContext(std::string_view json, std::string& content,
                                             std::string& error) {
    JsonValue document;
    if (!JsonParser::parse(json, document, error)) {
      return false;
    }
    if (!document.isObject()) {
      error = "context payload must be a json object";
      return false;
    }
    if (!rejectUnknownKeys(document, {"content"}, error)) {
      return false;
    }
    const JsonValue* field = document.find("content");
    if (field == nullptr || !field->isString()) {
      error = "missing string field content";
      return false;
    }
    if (!validateContextText(field->stringValue(), error)) {
      return false;
    }
    if (field->stringValue().find(kContextStartMarker) != std::string::npos ||
        field->stringValue().find(kContextEndMarker) != std::string::npos ||
        field->stringValue().find(kContextOptOutMarker) != std::string::npos) {
      error = "context must not contain a pockd-context marker";
      return false;
    }
    std::string normalized;
    normalized.reserve(field->stringValue().size());
    const std::string& raw = field->stringValue();
    for (std::size_t index = 0; index < raw.size(); ++index) {
      if (raw[index] == '\r') {
        if (index + 1 < raw.size() && raw[index + 1] == '\n') {
          ++index;
        }
        normalized.push_back('\n');
        continue;
      }
      normalized.push_back(raw[index]);
    }
    content = std::move(normalized);
    return true;
  }

  [[nodiscard]] static bool parseKitProbeReply(std::string_view raw, std::string& payload,
                                               std::string& error) {
    std::size_t begin = 0;
    std::size_t end = raw.size();
    while (begin < end && (raw[begin] == ' ' || raw[begin] == '\t' || raw[begin] == '\n' ||
                           raw[begin] == '\r')) {
      ++begin;
    }
    while (end > begin && (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == '\n' ||
                           raw[end - 1] == '\r')) {
      --end;
    }
    const std::string_view trimmed = raw.substr(begin, end - begin);
    if (trimmed.empty()) {
      error = "kit probe produced no output";
      return false;
    }
    if (trimmed.size() > kMaxKitProbeLength) {
      error = "kit probe output exceeds " + std::to_string(kMaxKitProbeLength) + " bytes";
      return false;
    }
    for (const char raw_byte : trimmed) {
      const auto byte = static_cast<unsigned char>(raw_byte);
      if (byte < 0x20u || byte == 0x7Fu) {
        error = "kit probe output must be a single json line";
        return false;
      }
    }
    JsonValue document;
    if (!JsonParser::parse(trimmed, document, error)) {
      return false;
    }
    if (!document.isObject()) {
      error = "kit probe output must be a json object";
      return false;
    }
    const JsonValue* schema = document.find("schema");
    if (schema == nullptr || !schema->isNumber()) {
      error = "kit probe output has no schema field";
      return false;
    }
    payload.assign(trimmed);
    return true;
  }

  [[nodiscard]] static std::string serializeFailure(std::string_view message) {
    std::string out = "{\"ok\":false,\"error\":";
    out.append(jsonQuote(message));
    out.push_back('}');
    return out;
  }

  [[nodiscard]] static std::string serializeSuccess(
      const std::vector<std::pair<std::string, std::string>>& rawFields) {
    std::string out = "{\"ok\":true";
    for (const auto& field : rawFields) {
      out.push_back(',');
      out.append(jsonQuote(field.first));
      out.push_back(':');
      out.append(field.second);
    }
    out.push_back('}');
    return out;
  }

  [[nodiscard]] static std::string commandName(BridgeCommand command) {
    switch (command) {
      case BridgeCommand::kOpenUrl:
        return "open_url";
      case BridgeCommand::kNotify:
        return "notify";
      case BridgeCommand::kKeepAwake:
        return "keep_awake";
      case BridgeCommand::kAsk:
        return "ask";
      case BridgeCommand::kFocusApp:
        return "focus_app";
      case BridgeCommand::kShowQr:
        return "show_qr";
    }
    return "unknown";
  }

  [[nodiscard]] static std::string keepAwakeActionName(KeepAwakeAction action) {
    switch (action) {
      case KeepAwakeAction::kOn:
        return "on";
      case KeepAwakeAction::kOff:
        return "off";
      case KeepAwakeAction::kStatus:
        return "status";
    }
    return "status";
  }

  [[nodiscard]] static bool parseKeepAwakeAction(std::string_view text, KeepAwakeAction& out) {
    if (text == "on") {
      out = KeepAwakeAction::kOn;
      return true;
    }
    if (text == "off") {
      out = KeepAwakeAction::kOff;
      return true;
    }
    if (text == "status") {
      out = KeepAwakeAction::kStatus;
      return true;
    }
    return false;
  }

 private:
  [[nodiscard]] static bool hasPrefixIgnoreCase(std::string_view text, std::string_view prefix) {
    if (text.size() < prefix.size()) {
      return false;
    }
    for (std::size_t i = 0; i < prefix.size(); ++i) {
      char left = text[i];
      if (left >= 'A' && left <= 'Z') {
        left = static_cast<char>(left - 'A' + 'a');
      }
      if (left != prefix[i]) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool rejectUnknownKeys(const JsonValue& document,
                                              const std::vector<std::string_view>& allowed,
                                              std::string& error) {
    for (const auto& entry : document.objectValue()) {
      bool found = false;
      for (const auto& key : allowed) {
        if (entry.first == key) {
          found = true;
          break;
        }
      }
      if (!found) {
        error = "unexpected field " + entry.first;
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool parseOpenUrl(const JsonValue& document, BridgeRequest& out,
                                         std::string& error) {
    if (!rejectUnknownKeys(document, {"cmd", "url"}, error)) {
      return false;
    }
    const JsonValue* url = document.find("url");
    if (url == nullptr || !url->isString()) {
      error = "missing string field url";
      return false;
    }
    if (!validateUrl(url->stringValue(), error)) {
      return false;
    }
    out = BridgeRequest();
    out.command = BridgeCommand::kOpenUrl;
    out.url = url->stringValue();
    out.hasUrl = true;
    return true;
  }

  [[nodiscard]] static bool parseNotify(const JsonValue& document, BridgeRequest& out,
                                        std::string& error) {
    if (!rejectUnknownKeys(document, {"cmd", "title", "body", "url", "tag"}, error)) {
      return false;
    }
    const JsonValue* title = document.find("title");
    if (title == nullptr || !title->isString()) {
      error = "missing string field title";
      return false;
    }
    if (title->stringValue().empty()) {
      error = "title must have at least 1 character";
      return false;
    }
    if (!validateText(title->stringValue(), kMaxTitleLength, "title", false, error)) {
      return false;
    }
    BridgeRequest request;
    request.command = BridgeCommand::kNotify;
    request.title = title->stringValue();

    const JsonValue* body = document.find("body");
    if (body != nullptr && !body->isNull()) {
      if (!body->isString()) {
        error = "field body must be a string";
        return false;
      }
      if (!validateText(body->stringValue(), kMaxBodyLength, "body", true, error)) {
        return false;
      }
      request.body = body->stringValue();
    }

    const JsonValue* url = document.find("url");
    if (url != nullptr && !url->isNull()) {
      if (!url->isString()) {
        error = "field url must be a string";
        return false;
      }
      if (!validateUrl(url->stringValue(), error)) {
        return false;
      }
      request.url = url->stringValue();
      request.hasUrl = true;
    }

    const JsonValue* tag = document.find("tag");
    if (tag != nullptr && !tag->isNull()) {
      if (!tag->isString()) {
        error = "field tag must be a string";
        return false;
      }
      if (!validateTag(tag->stringValue(), error)) {
        return false;
      }
      request.tag = tag->stringValue();
      request.hasTag = true;
    }

    out = std::move(request);
    return true;
  }

  [[nodiscard]] static bool parseKeepAwake(const JsonValue& document, BridgeRequest& out,
                                           std::string& error) {
    if (!rejectUnknownKeys(document, {"cmd", "action"}, error)) {
      return false;
    }
    const JsonValue* action = document.find("action");
    if (action == nullptr || !action->isString()) {
      error = "missing string field action";
      return false;
    }
    KeepAwakeAction parsed = KeepAwakeAction::kStatus;
    if (!parseKeepAwakeAction(action->stringValue(), parsed)) {
      error = "action must be on, off or status";
      return false;
    }
    out = BridgeRequest();
    out.command = BridgeCommand::kKeepAwake;
    out.keepAwakeAction = parsed;
    return true;
  }

  [[nodiscard]] static bool parseAsk(const JsonValue& document, BridgeRequest& out,
                                     std::string& error) {
    if (!rejectUnknownKeys(
            document,
            {"cmd", "title", "body", "choices", "allow_text", "timeout_sec", "tag", "session"},
            error)) {
      return false;
    }
    const JsonValue* title = document.find("title");
    if (title == nullptr || !title->isString()) {
      error = "missing string field title";
      return false;
    }
    if (title->stringValue().empty()) {
      error = "title must have at least 1 character";
      return false;
    }
    if (!validateText(title->stringValue(), kMaxTitleLength, "title", false, error)) {
      return false;
    }
    BridgeRequest request;
    request.command = BridgeCommand::kAsk;
    request.title = title->stringValue();
    request.allowText = true;
    request.timeoutSeconds = kDefaultAskTimeoutSeconds;

    const JsonValue* body = document.find("body");
    if (body != nullptr && !body->isNull()) {
      if (!body->isString()) {
        error = "field body must be a string";
        return false;
      }
      if (!validateText(body->stringValue(), kMaxBodyLength, "body", true, error)) {
        return false;
      }
      request.body = body->stringValue();
    }

    const JsonValue* choices = document.find("choices");
    if (choices != nullptr && !choices->isNull()) {
      if (!choices->isArray()) {
        error = "field choices must be an array";
        return false;
      }
      if (choices->arrayValue().size() > kMaxChoices) {
        error = "choices cannot exceed 3 items";
        return false;
      }
      for (const JsonValue& item : choices->arrayValue()) {
        if (!item.isString()) {
          error = "each choice must be a string";
          return false;
        }
        if (item.stringValue().empty()) {
          error = "choice must have at least 1 character";
          return false;
        }
        if (!validateText(item.stringValue(), kMaxChoiceLength, "choice", false, error)) {
          return false;
        }
        request.choices.push_back(item.stringValue());
      }
    }

    const JsonValue* allowText = document.find("allow_text");
    if (allowText != nullptr && !allowText->isNull()) {
      if (!allowText->isBool()) {
        error = "field allow_text must be a boolean";
        return false;
      }
      request.allowText = allowText->boolValue();
    }
    if (!request.allowText && request.choices.empty()) {
      error = "ask requires choices when allow_text is false";
      return false;
    }

    const JsonValue* timeoutSec = document.find("timeout_sec");
    if (timeoutSec != nullptr && !timeoutSec->isNull()) {
      if (!timeoutSec->isNumber()) {
        error = "field timeout_sec must be an integer";
        return false;
      }
      const double raw = timeoutSec->numberValue();
      if (!std::isfinite(raw) || std::floor(raw) != raw ||
          raw < static_cast<double>(kMinAskTimeoutSeconds) ||
          raw > static_cast<double>(kMaxAskTimeoutSeconds)) {
        error = "timeout_sec must be an integer between 1 and 3600";
        return false;
      }
      request.timeoutSeconds = static_cast<int>(raw);
    }

    const JsonValue* tag = document.find("tag");
    if (tag != nullptr && !tag->isNull()) {
      if (!tag->isString()) {
        error = "field tag must be a string";
        return false;
      }
      if (!validateTag(tag->stringValue(), error)) {
        return false;
      }
      request.tag = tag->stringValue();
      request.hasTag = true;
    }

    const JsonValue* session = document.find("session");
    if (session != nullptr && !session->isNull()) {
      if (!session->isString()) {
        error = "field session must be a string";
        return false;
      }
      if (!session->stringValue().empty()) {
        if (!isValidSessionName(session->stringValue())) {
          error = "field session must be a valid session name";
          return false;
        }
        request.session = session->stringValue();
        request.hasSession = true;
      }
    }

    out = std::move(request);
    return true;
  }

  [[nodiscard]] static bool parseFocusApp(const JsonValue& document, BridgeRequest& out,
                                          std::string& error) {
    if (!rejectUnknownKeys(document, {"cmd"}, error)) {
      return false;
    }
    out = BridgeRequest();
    out.command = BridgeCommand::kFocusApp;
    return true;
  }

  [[nodiscard]] static bool parseShowQr(const JsonValue& document, BridgeRequest& out,
                                        std::string& error) {
    if (!rejectUnknownKeys(document, {"cmd", "mode", "payload", "title", "expires_sec"}, error)) {
      return false;
    }
    const JsonValue* mode = document.find("mode");
    if (mode == nullptr || !mode->isString()) {
      error = "missing string field mode";
      return false;
    }
    if (!HandoffValidator::isValidMode(mode->stringValue())) {
      error = "field mode must be brief or bundle";
      return false;
    }
    const JsonValue* payload = document.find("payload");
    if (payload == nullptr || !payload->isString()) {
      error = "missing string field payload";
      return false;
    }
    if (!HandoffValidator::validateShowQrPayload(payload->stringValue(), error)) {
      return false;
    }
    BridgeRequest request;
    request.command = BridgeCommand::kShowQr;
    request.qrMode = mode->stringValue();
    request.qrPayload = payload->stringValue();
    const JsonValue* title = document.find("title");
    if (title != nullptr && !title->isNull()) {
      if (!title->isString()) {
        error = "field title must be a string";
        return false;
      }
      if (!validateText(title->stringValue(), kMaxTitleLength, "title", false, error)) {
        return false;
      }
      request.title = title->stringValue();
    }
    const JsonValue* expires = document.find("expires_sec");
    if (expires != nullptr && !expires->isNull()) {
      if (!expires->isNumber()) {
        error = "field expires_sec must be a number";
        return false;
      }
      const double raw = expires->numberValue();
      const int value = static_cast<int>(raw);
      if (static_cast<double>(value) != raw || value < HandoffValidator::kMinExpiresSeconds ||
          value > HandoffValidator::kMaxExpiresSeconds) {
        error = "field expires_sec must be an integer between " +
                std::to_string(HandoffValidator::kMinExpiresSeconds) + " and " +
                std::to_string(HandoffValidator::kMaxExpiresSeconds);
        return false;
      }
      request.qrExpiresSeconds = value;
    }
    out = std::move(request);
    return true;
  }
};

}

#endif
