// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_PROTOCOL_H
#define POCKD_PROTOCOL_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pockd {

enum class FrameType : std::uint8_t {
  kData = 0x01,
  kResize = 0x02,
  kHeartbeat = 0x03,
  kExit = 0x04,
  kError = 0x05,
};

inline constexpr std::size_t kFrameHeaderSize = 5;
inline constexpr std::uint32_t kMaxFramePayload = 1048576u;
inline constexpr std::size_t kMaxControlLine = 65536;
inline constexpr std::uint16_t kMaxTerminalCols = 1000;
inline constexpr std::uint16_t kMaxTerminalRows = 1000;
inline constexpr std::size_t kMaxSessionNameLength = 32;

enum class FrameDecodeStatus {
  kOk,
  kNeedMore,
  kInvalidType,
  kPayloadTooLarge,
};

struct Frame {
  FrameType type = FrameType::kData;
  std::string payload;
};

[[nodiscard]] inline bool isValidFrameType(std::uint8_t raw) {
  return raw >= static_cast<std::uint8_t>(FrameType::kData) &&
         raw <= static_cast<std::uint8_t>(FrameType::kError);
}

inline void appendBigEndian32(std::string& out, std::uint32_t value) {
  out.push_back(static_cast<char>((value >> 24) & 0xFFu));
  out.push_back(static_cast<char>((value >> 16) & 0xFFu));
  out.push_back(static_cast<char>((value >> 8) & 0xFFu));
  out.push_back(static_cast<char>(value & 0xFFu));
}

inline void appendBigEndian16(std::string& out, std::uint16_t value) {
  out.push_back(static_cast<char>((value >> 8) & 0xFFu));
  out.push_back(static_cast<char>(value & 0xFFu));
}

[[nodiscard]] inline std::uint32_t readBigEndian32(const char* data) {
  const auto* bytes = reinterpret_cast<const unsigned char*>(data);
  return (static_cast<std::uint32_t>(bytes[0]) << 24) |
         (static_cast<std::uint32_t>(bytes[1]) << 16) |
         (static_cast<std::uint32_t>(bytes[2]) << 8) |
         static_cast<std::uint32_t>(bytes[3]);
}

[[nodiscard]] inline std::uint16_t readBigEndian16(const char* data) {
  const auto* bytes = reinterpret_cast<const unsigned char*>(data);
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(bytes[0]) << 8) |
                                    static_cast<std::uint16_t>(bytes[1]));
}

[[nodiscard]] inline std::string encodeFrame(FrameType type, std::string_view payload) {
  std::string out;
  if (payload.size() > kMaxFramePayload) {
    return out;
  }
  out.reserve(kFrameHeaderSize + payload.size());
  out.push_back(static_cast<char>(static_cast<std::uint8_t>(type)));
  appendBigEndian32(out, static_cast<std::uint32_t>(payload.size()));
  out.append(payload.data(), payload.size());
  return out;
}

[[nodiscard]] inline std::string encodeDataFrame(std::string_view payload) {
  return encodeFrame(FrameType::kData, payload);
}

[[nodiscard]] inline std::string encodeHeartbeatFrame() {
  return encodeFrame(FrameType::kHeartbeat, std::string_view());
}

[[nodiscard]] inline std::string encodeResizeFrame(std::uint16_t cols, std::uint16_t rows) {
  std::string payload;
  payload.reserve(4);
  appendBigEndian16(payload, cols);
  appendBigEndian16(payload, rows);
  return encodeFrame(FrameType::kResize, payload);
}

[[nodiscard]] inline std::string encodeExitFrame(std::int32_t code) {
  std::string payload;
  payload.reserve(4);
  appendBigEndian32(payload, static_cast<std::uint32_t>(code));
  return encodeFrame(FrameType::kExit, payload);
}

[[nodiscard]] inline std::string encodeErrorFrame(std::string_view message) {
  std::string_view trimmed = message;
  if (trimmed.size() > kMaxFramePayload) {
    trimmed = trimmed.substr(0, kMaxFramePayload);
  }
  return encodeFrame(FrameType::kError, trimmed);
}

[[nodiscard]] inline FrameDecodeStatus decodeFrame(std::string& buffer, Frame& out) {
  if (buffer.size() < kFrameHeaderSize) {
    return FrameDecodeStatus::kNeedMore;
  }
  const auto rawType = static_cast<std::uint8_t>(buffer[0]);
  if (!isValidFrameType(rawType)) {
    return FrameDecodeStatus::kInvalidType;
  }
  const std::uint32_t length = readBigEndian32(buffer.data() + 1);
  if (length > kMaxFramePayload) {
    return FrameDecodeStatus::kPayloadTooLarge;
  }
  if (buffer.size() < kFrameHeaderSize + length) {
    return FrameDecodeStatus::kNeedMore;
  }
  out.type = static_cast<FrameType>(rawType);
  out.payload.assign(buffer, kFrameHeaderSize, length);
  buffer.erase(0, kFrameHeaderSize + length);
  return FrameDecodeStatus::kOk;
}

[[nodiscard]] inline bool parseResizePayload(std::string_view payload, std::uint16_t& cols,
                                             std::uint16_t& rows) {
  if (payload.size() != 4) {
    return false;
  }
  const std::uint16_t parsedCols = readBigEndian16(payload.data());
  const std::uint16_t parsedRows = readBigEndian16(payload.data() + 2);
  if (parsedCols == 0 || parsedRows == 0) {
    return false;
  }
  if (parsedCols > kMaxTerminalCols || parsedRows > kMaxTerminalRows) {
    return false;
  }
  cols = parsedCols;
  rows = parsedRows;
  return true;
}

[[nodiscard]] inline bool parseExitPayload(std::string_view payload, std::int32_t& code) {
  if (payload.size() != 4) {
    return false;
  }
  code = static_cast<std::int32_t>(readBigEndian32(payload.data()));
  return true;
}

struct ControlCommand {
  std::string verb;
  std::string argument;
};

[[nodiscard]] inline bool isAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

[[nodiscard]] inline char asciiUpper(char c) {
  if (c >= 'a' && c <= 'z') {
    return static_cast<char>(c - 'a' + 'A');
  }
  return c;
}

[[nodiscard]] inline std::string_view trimAscii(std::string_view text) {
  std::size_t begin = 0;
  std::size_t end = text.size();
  while (begin < end && isAsciiSpace(text[begin])) {
    ++begin;
  }
  while (end > begin && isAsciiSpace(text[end - 1])) {
    --end;
  }
  return text.substr(begin, end - begin);
}

[[nodiscard]] inline ControlCommand parseControlCommand(std::string_view line) {
  ControlCommand command;
  const std::string_view trimmed = trimAscii(line);
  std::size_t split = 0;
  while (split < trimmed.size() && !isAsciiSpace(trimmed[split])) {
    ++split;
  }
  command.verb.reserve(split);
  for (std::size_t i = 0; i < split; ++i) {
    command.verb.push_back(asciiUpper(trimmed[i]));
  }
  const std::string_view rest = trimAscii(trimmed.substr(split));
  command.argument.assign(rest.data(), rest.size());
  return command;
}

[[nodiscard]] inline std::vector<std::string> splitWhitespace(std::string_view text) {
  std::vector<std::string> words;
  std::size_t index = 0;
  while (index < text.size()) {
    while (index < text.size() && isAsciiSpace(text[index])) {
      ++index;
    }
    const std::size_t begin = index;
    while (index < text.size() && !isAsciiSpace(text[index])) {
      ++index;
    }
    if (index > begin) {
      words.emplace_back(text.substr(begin, index - begin));
    }
  }
  return words;
}

[[nodiscard]] inline bool parseBoundedUnsigned(std::string_view text, std::uint32_t maxValue,
                                               std::uint32_t& out) {
  if (text.empty() || text.size() > 10) {
    return false;
  }
  std::uint64_t value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10 + static_cast<std::uint64_t>(c - '0');
    if (value > static_cast<std::uint64_t>(maxValue)) {
      return false;
    }
  }
  out = static_cast<std::uint32_t>(value);
  return true;
}

[[nodiscard]] inline bool isValidSessionName(std::string_view name) {
  if (name.empty() || name.size() > kMaxSessionNameLength) {
    return false;
  }
  for (const char c : name) {
    const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                         (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    if (!allowed) {
      return false;
    }
  }
  return name.front() != '-' && name.front() != '.';
}

struct AttachRequest {
  std::string session;
  std::uint16_t cols = 80;
  std::uint16_t rows = 24;
};

[[nodiscard]] inline bool parseAttachArgument(std::string_view argument, AttachRequest& out,
                                              std::string& error) {
  const std::vector<std::string> words = splitWhitespace(argument);
  if (words.size() != 3) {
    error = "expected ATTACH <session> <cols> <rows>";
    return false;
  }
  if (!isValidSessionName(words[0])) {
    error = "invalid session name";
    return false;
  }
  std::uint32_t cols = 0;
  std::uint32_t rows = 0;
  if (!parseBoundedUnsigned(words[1], kMaxTerminalCols, cols) || cols == 0) {
    error = "invalid cols";
    return false;
  }
  if (!parseBoundedUnsigned(words[2], kMaxTerminalRows, rows) || rows == 0) {
    error = "invalid rows";
    return false;
  }
  out.session = words[0];
  out.cols = static_cast<std::uint16_t>(cols);
  out.rows = static_cast<std::uint16_t>(rows);
  return true;
}

class LineReader {
 public:
  explicit LineReader(std::size_t maxLineLength = kMaxControlLine) : maxLineLength_(maxLineLength) {}

  [[nodiscard]] bool append(const char* data, std::size_t length) {
    buffer_.append(data, length);
    std::size_t segmentStart = 0;
    while (true) {
      const std::size_t newline = buffer_.find('\n', segmentStart);
      if (newline == std::string::npos) {
        break;
      }
      if (newline - segmentStart > maxLineLength_) {
        return false;
      }
      segmentStart = newline + 1;
    }
    return buffer_.size() - segmentStart <= maxLineLength_;
  }

  [[nodiscard]] bool nextLine(std::string& out) {
    const std::size_t newline = buffer_.find('\n');
    if (newline == std::string::npos) {
      return false;
    }
    std::size_t end = newline;
    if (end > 0 && buffer_[end - 1] == '\r') {
      --end;
    }
    out.assign(buffer_, 0, end);
    buffer_.erase(0, newline + 1);
    return true;
  }

  [[nodiscard]] std::string takeRemainder() {
    std::string remainder = std::move(buffer_);
    buffer_.clear();
    return remainder;
  }

  [[nodiscard]] bool restoreRemainder(std::string_view remainder) {
    if (remainder.empty()) {
      return true;
    }
    std::string merged(remainder);
    merged.append(buffer_);
    buffer_.clear();
    return append(merged.data(), merged.size());
  }

  void clear() { buffer_.clear(); }

  [[nodiscard]] std::size_t pending() const { return buffer_.size(); }

 private:
  std::string buffer_;
  std::size_t maxLineLength_;
};

}

#endif
