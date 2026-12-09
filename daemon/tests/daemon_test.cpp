// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <memory>
#include <thread>
#include <vector>

#include "Server.h"

namespace {

int gChecks = 0;
int gFailures = 0;
const char* gCurrentTest = "startup";

void failure(const char* file, int line, const std::string& message) {
  gFailures += 1;
  std::fprintf(stderr, "FAIL [%s] %s:%d %s\n", gCurrentTest, file, line, message.c_str());
}

bool checkTrue(bool value, const char* expression, const char* file, int line) {
  gChecks += 1;
  if (!value) {
    failure(file, line, std::string("expected true: ") + expression);
  }
  return value;
}

bool checkFalse(bool value, const char* expression, const char* file, int line) {
  gChecks += 1;
  if (value) {
    failure(file, line, std::string("expected false: ") + expression);
  }
  return !value;
}

bool checkEqualString(const std::string& actual, const std::string& expected,
                      const char* expression, const char* file, int line) {
  gChecks += 1;
  if (actual != expected) {
    failure(file, line, std::string(expression) + " actual [" + actual + "] expected [" +
                            expected + "]");
    return false;
  }
  return true;
}

bool checkEqualInt(long long actual, long long expected, const char* expression, const char* file,
                   int line) {
  gChecks += 1;
  if (actual != expected) {
    failure(file, line, std::string(expression) + " actual " + std::to_string(actual) +
                            " expected " + std::to_string(expected));
    return false;
  }
  return true;
}

bool checkContains(const std::string& haystack, const std::string& needle, const char* file,
                   int line) {
  gChecks += 1;
  if (haystack.find(needle) == std::string::npos) {
    failure(file, line, std::string("missing [") + needle + "] in [" + haystack + "]");
    return false;
  }
  return true;
}

std::string repeatString(char c, std::size_t count) { return std::string(count, c); }

std::string makeTemporaryDirectory() {
  std::string pattern = "/tmp/pockd-test-XXXXXX";
  std::vector<char> buffer(pattern.begin(), pattern.end());
  buffer.push_back('\0');
  const char* created = ::mkdtemp(buffer.data());
  if (created == nullptr) {
    std::fprintf(stderr, "FATAL cannot create temporary directory\n");
    std::exit(70);
  }
  return std::string(created);
}

void removeTree(const std::string& path) {
  const std::string command = "rm -rf '" + path + "'";
  const int result = std::system(command.c_str());
  (void)result;
}

bool writeTextFile(const std::string& path, const std::string& content, mode_t mode) {
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
  if (fd < 0) {
    return false;
  }
  const bool ok = pockd::writeAllFd(fd, content);
  ::close(fd);
  return ok && ::chmod(path.c_str(), mode) == 0;
}

class StreamClient {
 public:
  StreamClient() = default;
  ~StreamClient() { close(); }

  StreamClient(const StreamClient&) = delete;
  StreamClient& operator=(const StreamClient&) = delete;

  bool connectTcp(int port) {
    close();
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      return false;
    }
    struct sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
      ::close(fd);
      return false;
    }
    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
      ::close(fd);
      return false;
    }
    fd_ = fd;
    return true;
  }

  bool connectUnix(const std::string& path) {
    close();
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
      return false;
    }
    struct sockaddr_un address {};
    address.sun_family = AF_UNIX;
    if (path.size() + 1 > sizeof(address.sun_path)) {
      ::close(fd);
      return false;
    }
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
      ::close(fd);
      return false;
    }
    fd_ = fd;
    return true;
  }

  bool send(const std::string& payload) {
    return fd_ >= 0 && pockd::writeAllFd(fd_, payload);
  }

  bool sendFrame(pockd::FrameType type, const std::string& payload) {
    return send(pockd::encodeFrame(type, payload));
  }

  bool readLine(std::string& out, int timeoutMilliseconds) {
    while (true) {
      const std::size_t newline = buffer_.find('\n');
      if (newline != std::string::npos) {
        out.assign(buffer_, 0, newline);
        buffer_.erase(0, newline + 1);
        if (!out.empty() && out.back() == '\r') {
          out.pop_back();
        }
        return true;
      }
      if (!pump(timeoutMilliseconds)) {
        return false;
      }
    }
  }

  bool readFrame(pockd::Frame& frame, int timeoutMilliseconds) {
    while (true) {
      const pockd::FrameDecodeStatus status = pockd::decodeFrame(buffer_, frame);
      if (status == pockd::FrameDecodeStatus::kOk) {
        return true;
      }
      if (status != pockd::FrameDecodeStatus::kNeedMore) {
        return false;
      }
      if (!pump(timeoutMilliseconds)) {
        return false;
      }
    }
  }

  bool collectPtyText(const std::string& marker, std::string& text, int timeoutMilliseconds) {
    const std::int64_t deadline = nowMilliseconds() + timeoutMilliseconds;
    while (nowMilliseconds() < deadline) {
      pockd::Frame frame;
      if (!readFrame(frame, 400)) {
        continue;
      }
      if (frame.type == pockd::FrameType::kData) {
        text.append(frame.payload);
        if (text.find(marker) != std::string::npos) {
          return true;
        }
      }
    }
    return false;
  }

  void close() {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
    buffer_.clear();
  }

  int fd() const { return fd_; }

 private:
  static std::int64_t nowMilliseconds() {
    struct timespec now {};
    ::clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<std::int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
  }

  bool pump(int timeoutMilliseconds) {
    if (fd_ < 0) {
      return false;
    }
    struct pollfd entry {};
    entry.fd = fd_;
    entry.events = POLLIN;
    const int ready = ::poll(&entry, 1, timeoutMilliseconds);
    if (ready <= 0) {
      return false;
    }
    char chunk[8192];
    const ssize_t received = ::read(fd_, chunk, sizeof(chunk));
    if (received <= 0) {
      return false;
    }
    buffer_.append(chunk, static_cast<std::size_t>(received));
    return true;
  }

  int fd_ = -1;
  std::string buffer_;
};

const char* const kTestToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

void testTokenAuth(const std::string& workDir) {
  gCurrentTest = "TokenAuth";
  using pockd::TokenAuth;

  checkTrue(TokenAuth::isValidHexToken(kTestToken), "valid 64 hex", __FILE__, __LINE__);
  checkTrue(TokenAuth::isValidHexToken(repeatString('A', 64)), "uppercase hex", __FILE__, __LINE__);
  checkFalse(TokenAuth::isValidHexToken(repeatString('a', 63)), "63 chars", __FILE__, __LINE__);
  checkFalse(TokenAuth::isValidHexToken(repeatString('a', 65)), "65 chars", __FILE__, __LINE__);
  checkFalse(TokenAuth::isValidHexToken(repeatString('g', 64)), "non hex", __FILE__, __LINE__);
  checkFalse(TokenAuth::isValidHexToken(""), "empty", __FILE__, __LINE__);

  checkEqualString(TokenAuth::normalize("  ABCDEF\n"), "abcdef", "normalize", __FILE__, __LINE__);

  checkTrue(TokenAuth::constantTimeEquals("abc", "abc"), "equal", __FILE__, __LINE__);
  checkFalse(TokenAuth::constantTimeEquals("abc", "abd"), "last byte differs", __FILE__, __LINE__);
  checkFalse(TokenAuth::constantTimeEquals("abc", "abcd"), "length differs", __FILE__, __LINE__);
  checkFalse(TokenAuth::constantTimeEquals("", "a"), "empty versus one", __FILE__, __LINE__);
  checkTrue(TokenAuth::constantTimeEquals("", ""), "both empty", __FILE__, __LINE__);

  checkTrue(TokenAuth::verify(kTestToken, kTestToken), "verify exact", __FILE__, __LINE__);
  std::string upper(kTestToken);
  for (char& c : upper) {
    if (c >= 'a' && c <= 'f') {
      c = static_cast<char>(c - 'a' + 'A');
    }
  }
  checkTrue(TokenAuth::verify(kTestToken, upper + "\r\n"), "verify normalized", __FILE__, __LINE__);
  checkFalse(TokenAuth::verify(kTestToken, repeatString('f', 64)), "verify wrong", __FILE__,
             __LINE__);
  checkFalse(TokenAuth::verify(kTestToken, ""), "verify empty", __FILE__, __LINE__);
  checkFalse(TokenAuth::verify(repeatString('a', 32), repeatString('a', 32)), "short expected",
             __FILE__, __LINE__);

  const std::string strictPath = workDir + "/token-strict";
  checkTrue(writeTextFile(strictPath, std::string(kTestToken) + "\n", 0600), "write 0600", __FILE__,
            __LINE__);
  pockd::TokenAuth::LoadResult strict = TokenAuth::loadFromFile(strictPath, true);
  checkTrue(strict.ok, "strict load ok", __FILE__, __LINE__);
  checkEqualString(strict.token, kTestToken, "strict token", __FILE__, __LINE__);
  checkTrue(strict.warning.empty(), "no warning", __FILE__, __LINE__);

  const std::string loosePath = workDir + "/token-loose";
  checkTrue(writeTextFile(loosePath, std::string(kTestToken) + "\n", 0644), "write 0644", __FILE__,
            __LINE__);
  pockd::TokenAuth::LoadResult rejected = TokenAuth::loadFromFile(loosePath, true);
  checkFalse(rejected.ok, "strict rejects 0644", __FILE__, __LINE__);
  checkContains(rejected.error, "0644", __FILE__, __LINE__);
  pockd::TokenAuth::LoadResult accepted = TokenAuth::loadFromFile(loosePath, false);
  checkTrue(accepted.ok, "loose accepts 0644", __FILE__, __LINE__);
  checkFalse(accepted.warning.empty(), "loose warns", __FILE__, __LINE__);

  const std::string badPath = workDir + "/token-bad";
  checkTrue(writeTextFile(badPath, "not-a-token\n", 0600), "write bad", __FILE__, __LINE__);
  checkFalse(TokenAuth::loadFromFile(badPath, true).ok, "bad content", __FILE__, __LINE__);
  checkFalse(TokenAuth::loadFromFile(workDir + "/missing", true).ok, "missing file", __FILE__,
             __LINE__);
}

void testJson() {
  gCurrentTest = "Json";
  using pockd::JsonParser;
  using pockd::JsonValue;

  checkEqualString(pockd::jsonEscape("a\"b\\c"), "a\\\"b\\\\c", "escape quotes", __FILE__,
                   __LINE__);
  checkEqualString(pockd::jsonEscape("line\ntab\t"), "line\\ntab\\t", "escape controls",
                   __FILE__, __LINE__);
  checkEqualString(pockd::jsonEscape(std::string("\x01\x7f", 2)), "\\u0001\\u007f",
                   "escape low and del", __FILE__, __LINE__);
  checkEqualString(pockd::jsonQuote("x"), "\"x\"", "quote", __FILE__, __LINE__);

  JsonValue value;
  std::string error;
  checkTrue(JsonParser::parse("{\"a\":1,\"b\":\"two\",\"c\":[true,null]}", value, error),
            "parse object", __FILE__, __LINE__);
  checkTrue(value.isObject(), "is object", __FILE__, __LINE__);
  checkTrue(value.find("a") != nullptr && value.find("a")->isNumber(), "number field", __FILE__,
            __LINE__);
  checkEqualInt(static_cast<long long>(value.find("a")->numberValue()), 1, "number value",
                __FILE__, __LINE__);
  checkEqualString(value.find("b")->stringValue(), "two", "string field", __FILE__, __LINE__);
  checkTrue(value.find("c") != nullptr && value.find("c")->isArray(), "array field", __FILE__,
            __LINE__);
  checkEqualInt(static_cast<long long>(value.find("c")->arrayValue().size()), 2, "array size",
                __FILE__, __LINE__);

  checkFalse(JsonParser::parse("{\"a\":1,\"a\":2}", value, error), "duplicate keys", __FILE__,
             __LINE__);
  checkFalse(JsonParser::parse("{\"a\":1} trailing", value, error), "trailing content", __FILE__,
             __LINE__);
  checkFalse(JsonParser::parse("{\"a\":01}", value, error), "leading zero", __FILE__, __LINE__);
  checkFalse(JsonParser::parse("{\"a\":}", value, error), "missing value", __FILE__, __LINE__);
  checkFalse(JsonParser::parse(std::string("{\"a\":\"b\x01\"}"), value, error),
             "raw control in string", __FILE__, __LINE__);
  checkFalse(JsonParser::parse("{\"a\":\"\\q\"}", value, error), "invalid escape", __FILE__,
             __LINE__);
  checkFalse(JsonParser::parse("{\"a\":\"\\ud834\"}", value, error), "unpaired surrogate",
             __FILE__, __LINE__);
  checkTrue(JsonParser::parse("{\"a\":\"\\ud834\\udd1e\"}", value, error), "surrogate pair",
            __FILE__, __LINE__);
  checkEqualString(value.find("a")->stringValue(), "\xF0\x9D\x84\x9E", "surrogate utf8", __FILE__,
                   __LINE__);
  checkFalse(JsonParser::parse("[1,2", value, error), "unterminated array", __FILE__, __LINE__);
  checkFalse(JsonParser::parse("", value, error), "empty document", __FILE__, __LINE__);

  std::string deep;
  for (std::size_t index = 0; index < 64; ++index) {
    deep.append("[");
  }
  deep.append("1");
  for (std::size_t index = 0; index < 64; ++index) {
    deep.append("]");
  }
  checkFalse(JsonParser::parse(deep, value, error), "too deep", __FILE__, __LINE__);
}

void testBridgeValidator() {
  gCurrentTest = "BridgeValidator";
  using pockd::BridgeCommand;
  using pockd::BridgeRequest;
  using pockd::BridgeValidator;
  using pockd::KeepAwakeAction;

  std::string error;
  checkTrue(BridgeValidator::validateUrl("http://127.0.0.1:8080/page", error), "http ok", __FILE__,
            __LINE__);
  checkTrue(BridgeValidator::validateUrl("https://nonbiri.dev/a?b=c&d=e", error), "https ok",
            __FILE__, __LINE__);
  checkTrue(BridgeValidator::validateUrl("HTTP://127.0.0.1/x", error), "scheme case", __FILE__,
            __LINE__);
  checkFalse(BridgeValidator::validateUrl("javascript:alert(1)", error), "javascript", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::validateUrl("file:///etc/passwd", error), "file", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("ftp://host/x", error), "ftp", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("intent://x", error), "intent", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://", error), "no host", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http:///path", error), "empty host", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://host/a b", error), "space", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl(std::string("http://host/a\nb"), error), "newline",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl(std::string("http://host/a\tb"), error), "tab", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://host/<script>", error), "angle brackets",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://host/\"quote", error), "quote", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://host/\xC3\xA9", error), "non ascii", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::validateUrl("", error), "empty url", __FILE__, __LINE__);
  checkTrue(BridgeValidator::validateUrl("https://[::1]:8080/page", error), "ipv6 literal",
            __FILE__, __LINE__);
  checkTrue(BridgeValidator::validateUrl("http://localhost", error), "bare host", __FILE__,
            __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://user@", error), "userinfo only", __FILE__,
             __LINE__);
  checkContains(error, "userinfo", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://user@/path", error), "userinfo empty host",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://user@:8080/", error), "userinfo empty host port",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://user:pass@host/x", error), "credentials",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://:8080/", error), "port without host", __FILE__,
             __LINE__);
  checkContains(error, "no host", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://#x", error), "fragment without host", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://?q=1", error), "query without host", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::validateUrl("https://[]/x", error), "empty ipv6 literal", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://user@host:8080/x", error),
             "userinfo with host and port", __FILE__, __LINE__);
  const std::string longestUrl = "http://h/" + repeatString('a', 2048 - 9);
  checkEqualInt(static_cast<long long>(longestUrl.size()), 2048, "longest url size", __FILE__,
                __LINE__);
  checkTrue(BridgeValidator::validateUrl(longestUrl, error), "2048 ok", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl(longestUrl + "a", error), "2049 rejected", __FILE__,
             __LINE__);

  BridgeRequest request;
  checkTrue(BridgeValidator::parseRequest("{\"cmd\":\"open_url\",\"url\":\"http://127.0.0.1/x\"}",
                                          request, error),
            "parse open_url", __FILE__, __LINE__);
  checkTrue(request.command == BridgeCommand::kOpenUrl, "open_url command", __FILE__, __LINE__);
  checkEqualString(request.url, "http://127.0.0.1/x", "open_url url", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"open_url\"}", request, error),
             "open_url missing url", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"open_url\",\"url\":\"http://h/x\",\"extra\":1}", request, error),
             "open_url unknown field", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"open_url\",\"url\":42}", request, error),
             "open_url wrong type", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("[]", request, error), "not an object", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"reboot\"}", request, error),
             "unsupported cmd", __FILE__, __LINE__);

  checkTrue(BridgeValidator::parseRequest("{\"cmd\":\"notify\",\"title\":\"Build done\"}", request,
                                          error),
            "notify minimal", __FILE__, __LINE__);
  checkTrue(request.command == BridgeCommand::kNotify, "notify command", __FILE__, __LINE__);
  checkTrue(request.body.empty(), "notify empty body", __FILE__, __LINE__);
  checkFalse(request.hasUrl, "notify no url", __FILE__, __LINE__);
  checkFalse(request.hasTag, "notify no tag", __FILE__, __LINE__);

  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"notify\",\"title\":\"\"}", request, error),
             "notify empty title", __FILE__, __LINE__);
  const std::string title120 = repeatString('t', 120);
  checkTrue(BridgeValidator::parseRequest("{\"cmd\":\"notify\",\"title\":\"" + title120 + "\"}",
                                          request, error),
            "notify 120 title", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"notify\",\"title\":\"" + title120 + "t\"}",
                                           request, error),
             "notify 121 title", __FILE__, __LINE__);
  const std::string body500 = repeatString('b', 500);
  checkTrue(BridgeValidator::parseRequest(
                "{\"cmd\":\"notify\",\"title\":\"t\",\"body\":\"" + body500 + "\"}", request,
                error),
            "notify 500 body", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"notify\",\"title\":\"t\",\"body\":\"" + body500 + "b\"}", request,
                 error),
             "notify 501 body", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"notify\",\"title\":\"t\",\"body\":\"a\\u0007b\"}", request, error),
             "notify control body", __FILE__, __LINE__);
  checkTrue(BridgeValidator::parseRequest(
                "{\"cmd\":\"notify\",\"title\":\"t\",\"body\":\"first\\nsecond\"}", request, error),
            "notify newline body", __FILE__, __LINE__);
  checkEqualString(request.body, "first\nsecond", "notify body newline kept", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"notify\",\"title\":\"a\\nb\"}", request,
                                           error),
             "notify newline title", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"notify\",\"title\":\"t\",\"body\":\"a\\tb\"}", request, error),
             "notify tab body", __FILE__, __LINE__);
  checkTrue(BridgeValidator::parseRequest(
                "{\"cmd\":\"notify\",\"title\":\"t\",\"url\":\"https://h/x\",\"tag\":\"build:1\"}",
                request, error),
            "notify full", __FILE__, __LINE__);
  checkTrue(request.hasUrl && request.hasTag, "notify flags", __FILE__, __LINE__);
  checkEqualString(request.tag, "build:1", "notify tag", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"notify\",\"title\":\"t\",\"tag\":\"bad tag\"}", request, error),
             "notify bad tag", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"notify\",\"title\":\"t\",\"url\":\"javascript:x\"}", request, error),
             "notify bad url", __FILE__, __LINE__);
  checkTrue(BridgeValidator::parseRequest(
                "{\"cmd\":\"notify\",\"title\":\"t\",\"body\":null,\"url\":null,\"tag\":null}",
                request, error),
            "notify explicit nulls", __FILE__, __LINE__);

  checkTrue(BridgeValidator::parseRequest("{\"cmd\":\"keep_awake\",\"action\":\"on\"}", request,
                                          error),
            "keep_awake on", __FILE__, __LINE__);
  checkTrue(request.keepAwakeAction == KeepAwakeAction::kOn, "keep_awake value", __FILE__,
            __LINE__);
  checkTrue(BridgeValidator::parseRequest("{\"cmd\":\"keep_awake\",\"action\":\"status\"}", request,
                                          error),
            "keep_awake status", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"keep_awake\",\"action\":\"maybe\"}", request,
                                           error),
             "keep_awake bogus", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"keep_awake\"}", request, error),
             "keep_awake missing action", __FILE__, __LINE__);

  checkEqualString(BridgeValidator::serializeFailure("bad \"input\""),
                   "{\"ok\":false,\"error\":\"bad \\\"input\\\"\"}", "serialize failure", __FILE__,
                   __LINE__);
  checkEqualString(BridgeValidator::serializeSuccess({{"keep_awake", "true"}}),
                   "{\"ok\":true,\"keep_awake\":true}", "serialize success", __FILE__, __LINE__);
  checkEqualString(BridgeValidator::serializeSuccess({}), "{\"ok\":true}", "serialize bare",
                   __FILE__, __LINE__);
  checkEqualString(BridgeValidator::commandName(BridgeCommand::kNotify), "notify", "command name",
                   __FILE__, __LINE__);
  checkEqualString(BridgeValidator::commandName(BridgeCommand::kAsk), "ask", "ask command name",
                   __FILE__, __LINE__);
  checkEqualString(BridgeValidator::keepAwakeActionName(KeepAwakeAction::kOff), "off",
                   "action name", __FILE__, __LINE__);

  checkTrue(BridgeValidator::parseRequest("{\"cmd\":\"focus_app\"}", request, error),
            "parse focus_app", __FILE__, __LINE__);
  checkTrue(request.command == BridgeCommand::kFocusApp, "focus_app command", __FILE__, __LINE__);
  checkEqualString(BridgeValidator::commandName(BridgeCommand::kFocusApp), "focus_app",
                   "focus_app command name", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"focus_app\",\"extra\":1}", request, error),
             "focus_app unknown field", __FILE__, __LINE__);

  checkTrue(BridgeValidator::parseRequest("{\"cmd\":\"ask\",\"title\":\"Pick theme\"}", request,
                                          error),
            "ask minimal", __FILE__, __LINE__);
  checkTrue(request.command == BridgeCommand::kAsk, "ask command", __FILE__, __LINE__);
  checkTrue(request.allowText, "ask allowText default", __FILE__, __LINE__);
  checkEqualInt(request.timeoutSeconds, 300, "ask timeout default", __FILE__, __LINE__);
  checkTrue(request.choices.empty(), "ask choices default empty", __FILE__, __LINE__);

  checkTrue(BridgeValidator::parseRequest(
                "{\"cmd\":\"ask\",\"title\":\"Pick theme\",\"body\":\"Choose one\","
                "\"choices\":[\"OLED Dark\",\"Warm Amber\"],\"allow_text\":false,"
                "\"timeout_sec\":120,\"tag\":\"agent:1\"}",
                request, error),
            "ask full", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(request.choices.size()), 2, "ask choices count", __FILE__,
                __LINE__);
  checkEqualString(request.choices[0], "OLED Dark", "ask choice 0", __FILE__, __LINE__);
  checkEqualString(request.choices[1], "Warm Amber", "ask choice 1", __FILE__, __LINE__);
  checkFalse(request.allowText, "ask allowText false", __FILE__, __LINE__);
  checkEqualInt(request.timeoutSeconds, 120, "ask timeout custom", __FILE__, __LINE__);
  checkTrue(request.hasTag, "ask has tag", __FILE__, __LINE__);

  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"ask\",\"title\":\"\"}", request, error),
             "ask empty title", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"allow_text\":false}", request, error),
             "ask no text without choices", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"choices\":[\"a\",\"b\",\"c\",\"d\"]}",
                 request, error),
             "ask four choices rejected", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"choices\":[\"\"]}", request, error),
             "ask empty choice rejected", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"choices\":[\"" + repeatString('c', 41) +
                     "\"]}",
                 request, error),
             "ask long choice rejected", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"timeout_sec\":0}", request, error),
             "ask timeout 0 rejected", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"timeout_sec\":3601}", request, error),
             "ask timeout 3601 rejected", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"timeout_sec\":1.5}", request, error),
             "ask fractional timeout rejected", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"extra\":1}", request, error),
             "ask unknown field rejected", __FILE__, __LINE__);

  std::string replyId;
  std::string replyText;
  checkTrue(BridgeValidator::parseBridgeReply("{\"id\":\"ask-1\",\"reply\":\"OLED Dark\"}", replyId,
                                              replyText, error),
            "parse bridge reply", __FILE__, __LINE__);
  checkEqualString(replyId, "ask-1", "reply id", __FILE__, __LINE__);
  checkEqualString(replyText, "OLED Dark", "reply text", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseBridgeReply("{\"id\":\"ask-1\",\"reply\":\"\"}", replyId,
                                               replyText, error),
             "empty reply rejected", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseBridgeReply("{\"id\":\"bad id\",\"reply\":\"ok\"}", replyId,
                                               replyText, error),
             "bad reply id rejected", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseBridgeReply(
                 "{\"id\":\"ask-1\",\"reply\":\"" + repeatString('r', 501) + "\"}", replyId,
                 replyText, error),
             "oversize reply rejected", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseBridgeReply("{\"id\":\"ask-1\",\"reply\":\"ok\",\"extra\":1}",
                                               replyId, replyText, error),
             "unknown reply field rejected", __FILE__, __LINE__);

  std::string contextText;
  checkTrue(BridgeValidator::parseSyncContext("{\"content\":\"# pockd\\r\\nline2\\tindent\"}",
                                              contextText, error),
            "parse sync context", __FILE__, __LINE__);
  checkEqualString(contextText, "# pockd\nline2\tindent", "sync context crlf normalized",
                   __FILE__, __LINE__);
  checkTrue(BridgeValidator::parseSyncContext("{\"content\":\"\"}", contextText, error),
            "empty sync context allowed", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseSyncContext("{\"content\":\"a\\u0007b\"}", contextText, error),
             "sync context rejects ctrl", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseSyncContext(
                 "{\"content\":\"" + repeatString('x', 20001) + "\"}", contextText, error),
             "sync context rejects oversize", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseSyncContext("{\"content\":\"ok\",\"extra\":1}", contextText,
                                               error),
             "sync context rejects unknown key", __FILE__, __LINE__);
}

void testProtocol() {
  gCurrentTest = "Protocol";
  using pockd::Frame;
  using pockd::FrameDecodeStatus;
  using pockd::FrameType;

  std::string stream = pockd::encodeDataFrame("hello");
  checkEqualInt(static_cast<long long>(stream.size()), 10, "data frame size", __FILE__, __LINE__);
  checkEqualInt(static_cast<unsigned char>(stream[0]), 0x01, "data type byte", __FILE__, __LINE__);
  Frame frame;
  checkTrue(pockd::decodeFrame(stream, frame) == FrameDecodeStatus::kOk, "decode data", __FILE__,
            __LINE__);
  checkTrue(frame.type == FrameType::kData, "decoded type", __FILE__, __LINE__);
  checkEqualString(frame.payload, "hello", "decoded payload", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(stream.size()), 0, "buffer consumed", __FILE__, __LINE__);

  stream = pockd::encodeResizeFrame(100, 40);
  checkTrue(pockd::decodeFrame(stream, frame) == FrameDecodeStatus::kOk, "decode resize",
            __FILE__, __LINE__);
  std::uint16_t cols = 0;
  std::uint16_t rows = 0;
  checkTrue(pockd::parseResizePayload(frame.payload, cols, rows), "parse resize", __FILE__,
            __LINE__);
  checkEqualInt(cols, 100, "resize cols", __FILE__, __LINE__);
  checkEqualInt(rows, 40, "resize rows", __FILE__, __LINE__);
  checkFalse(pockd::parseResizePayload("abc", cols, rows), "resize short", __FILE__, __LINE__);
  checkFalse(pockd::parseResizePayload(std::string("\x00\x00\x00\x18", 4), cols, rows),
             "resize zero cols", __FILE__, __LINE__);
  checkFalse(pockd::parseResizePayload(std::string("\x0f\xff\x00\x18", 4), cols, rows),
             "resize huge cols", __FILE__, __LINE__);

  stream = pockd::encodeExitFrame(-1);
  checkTrue(pockd::decodeFrame(stream, frame) == FrameDecodeStatus::kOk, "decode exit", __FILE__,
            __LINE__);
  std::int32_t code = 0;
  checkTrue(pockd::parseExitPayload(frame.payload, code), "parse exit", __FILE__, __LINE__);
  checkEqualInt(code, -1, "exit negative", __FILE__, __LINE__);
  stream = pockd::encodeExitFrame(130);
  checkTrue(pockd::decodeFrame(stream, frame) == FrameDecodeStatus::kOk, "decode exit 130",
            __FILE__, __LINE__);
  checkTrue(pockd::parseExitPayload(frame.payload, code), "parse exit 130", __FILE__, __LINE__);
  checkEqualInt(code, 130, "exit 130", __FILE__, __LINE__);

  stream = pockd::encodeHeartbeatFrame();
  checkEqualInt(static_cast<long long>(stream.size()), 5, "heartbeat size", __FILE__, __LINE__);
  stream = pockd::encodeErrorFrame("broken");
  checkTrue(pockd::decodeFrame(stream, frame) == FrameDecodeStatus::kOk, "decode error",
            __FILE__, __LINE__);
  checkTrue(frame.type == FrameType::kError, "error type", __FILE__, __LINE__);

  std::string partial = pockd::encodeDataFrame("abcdef");
  partial.resize(7);
  checkTrue(pockd::decodeFrame(partial, frame) == FrameDecodeStatus::kNeedMore, "need more",
            __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(partial.size()), 7, "partial kept", __FILE__, __LINE__);

  std::string badType = std::string("\x00\x00\x00\x00\x00", 5);
  checkTrue(pockd::decodeFrame(badType, frame) == FrameDecodeStatus::kInvalidType,
            "invalid type 0", __FILE__, __LINE__);
  badType = std::string("\x06\x00\x00\x00\x00", 5);
  checkTrue(pockd::decodeFrame(badType, frame) == FrameDecodeStatus::kInvalidType,
            "invalid type 6", __FILE__, __LINE__);
  std::string huge = std::string("\x01\x00\x20\x00\x01", 5);
  checkTrue(pockd::decodeFrame(huge, frame) == FrameDecodeStatus::kPayloadTooLarge,
            "payload too large", __FILE__, __LINE__);
  checkTrue(pockd::encodeFrame(FrameType::kData, std::string(pockd::kMaxFramePayload + 1, 'x'))
                .empty(),
            "encode refuses oversize", __FILE__, __LINE__);

  pockd::ControlCommand command = pockd::parseControlCommand("  ping  ");
  checkEqualString(command.verb, "PING", "verb uppercase", __FILE__, __LINE__);
  checkTrue(command.argument.empty(), "no argument", __FILE__, __LINE__);
  command = pockd::parseControlCommand("attach   main  80 24 \r");
  checkEqualString(command.verb, "ATTACH", "attach verb", __FILE__, __LINE__);
  checkEqualString(command.argument, "main  80 24", "attach argument", __FILE__, __LINE__);
  command = pockd::parseControlCommand("");
  checkTrue(command.verb.empty(), "empty line", __FILE__, __LINE__);
  command = pockd::parseControlCommand("BRIDGE_EMIT {\"cmd\":\"notify\",\"title\":\"a b\"}");
  checkEqualString(command.argument, "{\"cmd\":\"notify\",\"title\":\"a b\"}", "json argument",
                   __FILE__, __LINE__);

  pockd::AttachRequest attach;
  std::string error;
  checkTrue(pockd::parseAttachArgument("main 80 24", attach, error), "attach valid", __FILE__,
            __LINE__);
  checkEqualString(attach.session, "main", "attach session", __FILE__, __LINE__);
  checkEqualInt(attach.cols, 80, "attach cols", __FILE__, __LINE__);
  checkEqualInt(attach.rows, 24, "attach rows", __FILE__, __LINE__);
  checkFalse(pockd::parseAttachArgument("main 80", attach, error), "attach missing rows",
             __FILE__, __LINE__);
  checkFalse(pockd::parseAttachArgument("../etc 80 24", attach, error), "attach path traversal",
             __FILE__, __LINE__);
  checkFalse(pockd::parseAttachArgument("main 0 24", attach, error), "attach zero cols", __FILE__,
             __LINE__);
  checkFalse(pockd::parseAttachArgument("main 1001 24", attach, error), "attach huge cols",
             __FILE__, __LINE__);
  checkFalse(pockd::parseAttachArgument("main 80 24 extra", attach, error), "attach extra",
             __FILE__, __LINE__);
  checkFalse(pockd::isValidSessionName(repeatString('s', 33)), "session too long", __FILE__,
             __LINE__);
  checkFalse(pockd::isValidSessionName("-lead"), "session leading hyphen", __FILE__, __LINE__);
  checkTrue(pockd::isValidSessionName("agent_1.work"), "session charset", __FILE__, __LINE__);

  pockd::LineReader reader(16);
  std::string line;
  checkTrue(reader.append("one\ntwo\n", 8), "append two lines", __FILE__, __LINE__);
  checkTrue(reader.nextLine(line), "first line", __FILE__, __LINE__);
  checkEqualString(line, "one", "first line value", __FILE__, __LINE__);
  checkTrue(reader.nextLine(line), "second line", __FILE__, __LINE__);
  checkEqualString(line, "two", "second line value", __FILE__, __LINE__);
  checkFalse(reader.nextLine(line), "no third line", __FILE__, __LINE__);
  checkTrue(reader.append("crlf\r\n", 6), "append crlf", __FILE__, __LINE__);
  checkTrue(reader.nextLine(line), "crlf line", __FILE__, __LINE__);
  checkEqualString(line, "crlf", "crlf stripped", __FILE__, __LINE__);
  checkFalse(reader.append(repeatString('x', 20).c_str(), 20), "overflow detected", __FILE__,
             __LINE__);

  pockd::LineReader remainderReader(64);
  checkTrue(remainderReader.append("ATTACH main 80 24\n\x01\x00\x00\x00\x01Z", 24),
            "append attach and frame", __FILE__, __LINE__);
  checkTrue(remainderReader.nextLine(line), "attach line", __FILE__, __LINE__);
  checkEqualString(line, "ATTACH main 80 24", "attach line value", __FILE__, __LINE__);
  std::string remainder = remainderReader.takeRemainder();
  checkEqualInt(static_cast<long long>(remainder.size()), 6, "remainder size", __FILE__, __LINE__);
  checkTrue(pockd::decodeFrame(remainder, frame) == FrameDecodeStatus::kOk, "remainder frame",
            __FILE__, __LINE__);
  checkEqualString(frame.payload, "Z", "remainder payload", __FILE__, __LINE__);
}

void testDnsSync() {
  gCurrentTest = "DnsSync";
  using pockd::DnsSync;

  checkTrue(DnsSync::isValidIpv4("1.1.1.1"), "ipv4 simple", __FILE__, __LINE__);
  checkTrue(DnsSync::isValidIpv4("255.255.255.255"), "ipv4 max", __FILE__, __LINE__);
  checkTrue(DnsSync::isValidIpv4("0.0.0.0"), "ipv4 zero", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv4("256.1.1.1"), "ipv4 overflow", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv4("01.1.1.1"), "ipv4 leading zero", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv4("1.1.1"), "ipv4 short", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv4("1.1.1.1.1"), "ipv4 long", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv4("1.1.1."), "ipv4 trailing dot", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv4(""), "ipv4 empty", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv4("a.b.c.d"), "ipv4 letters", __FILE__, __LINE__);

  checkTrue(DnsSync::isValidIpv6("::1"), "ipv6 loopback", __FILE__, __LINE__);
  checkTrue(DnsSync::isValidIpv6("::"), "ipv6 any", __FILE__, __LINE__);
  checkTrue(DnsSync::isValidIpv6("fe80::1"), "ipv6 link local", __FILE__, __LINE__);
  checkTrue(DnsSync::isValidIpv6("2001:4860:4860::8888"), "ipv6 google", __FILE__, __LINE__);
  checkTrue(DnsSync::isValidIpv6("2001:0db8:0000:0000:0000:0000:0000:0001"), "ipv6 full", __FILE__,
            __LINE__);
  checkTrue(DnsSync::isValidIpv6("::ffff:192.168.1.1"), "ipv6 mapped", __FILE__, __LINE__);
  checkTrue(DnsSync::isValidIpv6("fe80::1%wlan0"), "ipv6 zone", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("1:2:3:4:5:6:7:8:9"), "ipv6 nine groups", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("1:2:3:4:5:6:7"), "ipv6 seven groups", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6(":::"), "ipv6 triple colon", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("1::2::3"), "ipv6 double compression", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("gggg::1"), "ipv6 non hex", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("12345::1"), "ipv6 group too long", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("1.1.1.1"), "ipv6 rejects ipv4", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("fe80::1%"), "ipv6 empty zone", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("a:b:1.2.3.4"), "ipv6 short with ipv4", __FILE__, __LINE__);

  std::vector<std::string> selected =
      DnsSync::selectServers({"8.8.8.8", "8.8.8.8", "bogus", "", "1.0.0.1", "::1", "9.9.9.9",
                              "149.112.112.112", "208.67.222.222"});
  checkEqualInt(static_cast<long long>(selected.size()), 4, "cap at four", __FILE__, __LINE__);
  checkEqualString(selected[0], "8.8.8.8", "first server", __FILE__, __LINE__);
  checkEqualString(selected[1], "1.0.0.1", "deduped second", __FILE__, __LINE__);
  checkEqualString(selected[2], "::1", "ipv6 kept", __FILE__, __LINE__);
  checkEqualString(selected[3], "9.9.9.9", "fourth server", __FILE__, __LINE__);

  selected = DnsSync::selectServers({});
  checkEqualInt(static_cast<long long>(selected.size()), 2, "fallback count", __FILE__, __LINE__);
  checkEqualString(selected[0], "8.8.8.8", "fallback primary", __FILE__, __LINE__);
  checkEqualString(selected[1], "1.1.1.1", "fallback secondary", __FILE__, __LINE__);
  selected = DnsSync::selectServers({"nonsense", "0.0.0.0.0"});
  checkEqualString(selected[0], "8.8.8.8", "fallback after invalid", __FILE__, __LINE__);

  checkEqualString(DnsSync::formatResolvConf({" 9.9.9.9 ", "9.9.9.9"}),
                   "nameserver 9.9.9.9\noptions timeout:1 attempts:2\n", "resolv conf trimmed",
                   __FILE__, __LINE__);
  checkEqualString(DnsSync::formatResolvConf({}),
                   "nameserver 8.8.8.8\nnameserver 1.1.1.1\noptions timeout:1 attempts:2\n",
                   "resolv conf fallback", __FILE__, __LINE__);
}

void testMountPlan() {
  gCurrentTest = "MountPlan";
  using pockd::MountPlan;
  using pockd::MountScope;
  using pockd::MountType;
  using pockd::RootfsKind;

  checkEqualString(MountPlan::joinPath("/a/b/", "/c/d"), "/a/b/c/d", "join trims", __FILE__,
                   __LINE__);
  checkEqualString(MountPlan::joinPath("/a", "b"), "/a/b", "join simple", __FILE__, __LINE__);
  checkEqualString(MountPlan::joinPath("/a", ""), "/a", "join empty", __FILE__, __LINE__);
  checkEqualString(MountPlan::joinPath("/", "proc"), "/proc", "join root", __FILE__, __LINE__);

  checkTrue(MountPlan::isSafeAbsolutePath("/data/local/tmp/x"), "safe path", __FILE__, __LINE__);
  checkFalse(MountPlan::isSafeAbsolutePath("relative/x"), "relative path", __FILE__, __LINE__);
  checkFalse(MountPlan::isSafeAbsolutePath("/a/../b"), "parent reference", __FILE__, __LINE__);
  checkFalse(MountPlan::isSafeAbsolutePath(std::string("/a\nb")), "newline path", __FILE__,
             __LINE__);
  checkFalse(MountPlan::isSafeAbsolutePath(""), "empty path", __FILE__, __LINE__);

  pockd::MountPlanConfig config;
  config.mountPoint = "/data/local/tmp/pockd-state/root";
  config.rootfsKind = RootfsKind::kExt4Image;
  config.rootfsPath = "/data/local/tmp/pockd-state/rootfs.img";
  config.runtimeHostPath = "/data/local/tmp/pockd-state/run";
  std::string error;
  checkTrue(MountPlan::validate(config, error), "config valid", __FILE__, __LINE__);

  pockd::MountPlanConfig invalid = config;
  invalid.mountPoint = "/";
  checkFalse(MountPlan::validate(invalid, error), "root mount point rejected", __FILE__, __LINE__);
  invalid = config;
  invalid.rootfsPath = "rootfs.img";
  checkFalse(MountPlan::validate(invalid, error), "relative rootfs rejected", __FILE__, __LINE__);
  invalid = config;
  invalid.sharedGuestPath = "../escape";
  checkFalse(MountPlan::validate(invalid, error), "shared escape rejected", __FILE__, __LINE__);

  std::vector<pockd::MountEntry> entries = MountPlan::build(config);
  checkEqualInt(static_cast<long long>(entries.size()), 8, "entry count", __FILE__, __LINE__);
  checkEqualString(entries[0].label, "rootfs", "first label", __FILE__, __LINE__);
  checkTrue(entries[0].type == MountType::kExt4Image, "rootfs is ext4", __FILE__, __LINE__);
  checkTrue(entries[0].scope == MountScope::kHost, "rootfs host scope", __FILE__, __LINE__);
  checkEqualString(entries[0].target, config.mountPoint, "rootfs target", __FILE__, __LINE__);
  checkEqualString(entries[1].label, "proc", "proc label", __FILE__, __LINE__);
  checkEqualString(entries[1].target, config.mountPoint + "/proc", "proc target", __FILE__,
                   __LINE__);
  checkTrue(entries[1].noSuid && entries[1].noDev && entries[1].noExec, "proc flags", __FILE__,
            __LINE__);
  checkEqualString(entries[2].label, "sys", "sys label", __FILE__, __LINE__);
  checkEqualString(entries[3].label, "dev", "dev label", __FILE__, __LINE__);
  checkTrue(entries[3].type == MountType::kTmpfs, "dev is a private tmpfs", __FILE__, __LINE__);
  checkEqualString(entries[3].source, "tmpfs", "dev source", __FILE__, __LINE__);
  checkEqualString(entries[3].data, "mode=0755,size=16m", "dev options", __FILE__, __LINE__);
  checkTrue(entries[3].noSuid, "dev nosuid", __FILE__, __LINE__);
  checkEqualString(entries[4].label, "dev-pts", "pts label", __FILE__, __LINE__);
  checkTrue(entries[4].type == MountType::kDevPts, "pts is a devpts instance", __FILE__, __LINE__);
  checkEqualString(entries[4].source, "devpts", "pts source", __FILE__, __LINE__);
  checkEqualString(entries[4].data, "newinstance,ptmxmode=0666,gid=5,mode=620", "pts options",
                   __FILE__, __LINE__);
  checkFalse(entries[4].optional, "pts is required", __FILE__, __LINE__);
  checkTrue(entries[4].noSuid && entries[4].noExec, "pts flags", __FILE__, __LINE__);
  checkEqualString(entries[4].target, config.mountPoint + "/dev/pts", "pts target", __FILE__,
                   __LINE__);
  checkEqualString(entries[5].label, "dev-shm", "shm label", __FILE__, __LINE__);
  checkTrue(entries[5].type == MountType::kTmpfs, "shm tmpfs", __FILE__, __LINE__);
  checkEqualString(entries[5].data, "mode=1777,size=256m", "shm options", __FILE__, __LINE__);
  checkEqualString(entries[5].target, config.mountPoint + "/dev/shm", "shm lives in private dev",
                   __FILE__, __LINE__);
  checkEqualString(entries[6].label, "shared", "shared label", __FILE__, __LINE__);
  checkEqualString(entries[6].source, "/data/media/0/Linux", "shared source", __FILE__, __LINE__);
  checkEqualString(entries[6].target, config.mountPoint + "/home/pockd/shared", "shared target",
                   __FILE__, __LINE__);
  checkTrue(entries[6].optional, "shared optional", __FILE__, __LINE__);
  checkEqualString(entries[7].label, "runtime", "runtime label", __FILE__, __LINE__);
  checkEqualString(entries[7].source, config.runtimeHostPath, "runtime source", __FILE__,
                   __LINE__);
  checkEqualString(entries[7].target, config.mountPoint + "/run/pockd", "runtime target",
                   __FILE__, __LINE__);

  for (std::size_t index = 1; index < entries.size(); ++index) {
    checkTrue(entries[index].scope == MountScope::kContainer, "container scope", __FILE__,
              __LINE__);
  }

  pockd::MountPlanConfig directoryConfig = config;
  directoryConfig.rootfsKind = RootfsKind::kDirectory;
  directoryConfig.rootfsPath = "/data/local/tmp/pockd-state/rootfs";
  directoryConfig.mountShared = false;
  directoryConfig.mountSysfs = false;
  std::vector<pockd::MountEntry> directoryEntries = MountPlan::build(directoryConfig);
  checkEqualInt(static_cast<long long>(directoryEntries.size()), 6, "directory entry count",
                __FILE__, __LINE__);
  checkTrue(directoryEntries[0].type == MountType::kBindDirectory, "directory rootfs bind",
            __FILE__, __LINE__);
  checkFalse(MountPlan::requiresLoopDevice(directoryEntries[0].type), "directory needs no loop",
             __FILE__, __LINE__);
  checkTrue(MountPlan::requiresLoopDevice(entries[0].type), "image needs loop", __FILE__, __LINE__);

  const std::vector<std::string> unmountTargets = MountPlan::unmountOrder(entries);
  checkEqualInt(static_cast<long long>(unmountTargets.size()), 8, "unmount count", __FILE__,
                __LINE__);
  checkEqualString(unmountTargets.front(), entries.back().target, "unmount reversed first",
                   __FILE__, __LINE__);
  checkEqualString(unmountTargets.back(), entries.front().target, "unmount reversed last",
                   __FILE__, __LINE__);

  const std::vector<std::string> containerTargets =
      MountPlan::unmountOrder(entries, MountScope::kContainer);
  checkEqualInt(static_cast<long long>(containerTargets.size()), 7, "container unmount count",
                __FILE__, __LINE__);
  checkEqualString(containerTargets.front(), config.mountPoint + "/run/pockd",
                   "container unmount first", __FILE__, __LINE__);
  checkEqualString(containerTargets.back(), config.mountPoint + "/proc", "container unmount last",
                   __FILE__, __LINE__);

  checkEqualString(MountPlan::fsTypeName(MountType::kExt4Image), "ext4", "ext4 name", __FILE__,
                   __LINE__);
  checkEqualString(MountPlan::fsTypeName(MountType::kProc), "proc", "proc name", __FILE__,
                   __LINE__);
  checkEqualString(MountPlan::fsTypeName(MountType::kTmpfs), "tmpfs", "tmpfs name", __FILE__,
                   __LINE__);
  checkEqualString(MountPlan::fsTypeName(MountType::kDevPts), "devpts", "devpts name", __FILE__,
                   __LINE__);
  checkTrue(MountPlan::isBindType(MountType::kRecursiveBind), "rbind is bind", __FILE__, __LINE__);
  checkFalse(MountPlan::isBindType(MountType::kTmpfs), "tmpfs is not bind", __FILE__, __LINE__);
  checkFalse(MountPlan::isBindType(MountType::kDevPts), "devpts is not bind", __FILE__, __LINE__);

  checkFalse(entries[0].noSuid, "default rootfs allows sudo", __FILE__, __LINE__);
  checkEqualString(entries[1].data, "hidepid=2", "proc uses hidepid=2", __FILE__, __LINE__);
  for (const auto& entry : entries) {
    if (entry.label == "shared") {
      checkTrue(entry.noExec, "shared folder is noexec", __FILE__, __LINE__);
      checkTrue(entry.noSuid, "shared folder is nosuid", __FILE__, __LINE__);
      checkTrue(entry.noDev, "shared folder is nodev", __FILE__, __LINE__);
    }
  }
  pockd::MountPlanConfig lockedConfig = config;
  lockedConfig.allowSudo = false;
  const std::vector<pockd::MountEntry> lockedEntries = MountPlan::build(lockedConfig);
  checkTrue(lockedEntries[0].noSuid, "lockdown rootfs mounts nosuid", __FILE__, __LINE__);

  for (const pockd::MountEntry& entry : entries) {
    checkFalse(entry.type == MountType::kRecursiveBind, "no recursive host bind survives", __FILE__,
               __LINE__);
    checkFalse(entry.source == "/dev" || entry.source == "/dev/pts", "host dev is never bound",
               __FILE__, __LINE__);
  }
  checkEqualString(pockd::kDefaultSharedHostPath, "/data/media/0/Linux", "shared default",
                   __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(pockd::kAndroidMediaRwGid), 1023, "media_rw gid", __FILE__,
                __LINE__);
  checkEqualInt(static_cast<long long>(pockd::kAndroidInetGid), 3003, "inet gid", __FILE__,
                __LINE__);
}

struct LiveFixture {
  std::string workDir;
  std::string tokenPath;
  std::string bridgePath;
  std::string resolvPath;
  std::string contextHome;
  std::unique_ptr<pockd::Daemon> daemon;
  std::thread worker;
  int port = 0;
};

bool startLiveDaemon(LiveFixture& fixture) {
  fixture.workDir = makeTemporaryDirectory();
  fixture.tokenPath = fixture.workDir + "/token";
  fixture.bridgePath = fixture.workDir + "/bridge.sock";
  fixture.resolvPath = fixture.workDir + "/resolv.conf";
  fixture.contextHome = fixture.workDir + "/home";
  if (!writeTextFile(fixture.tokenPath, std::string(kTestToken) + "\n", 0600)) {
    return false;
  }

  pockd::ServerConfig config;
  config.enableTcp = true;
  config.tcpPort = 0;
  config.tokenFilePath = fixture.tokenPath;
  config.strictTokenMode = true;
  config.bridgeSocketPath = fixture.bridgePath;
  config.portFilePath = fixture.workDir + "/port";
  config.runtime.hostPtyMode = true;
  config.runtime.hostShell = "/bin/sh";
  config.runtime.distro = "debian";
  config.runtime.bridgeSocketHostPath = fixture.bridgePath;
  config.runtime.resolvConfPath = fixture.resolvPath;
  config.runtime.contextHomePath = fixture.contextHome;
  config.runtime.dnsOverride = {"9.9.9.9", "9.9.9.9", "nonsense"};
  config.runtime.mount.mountPoint = fixture.workDir + "/root";
  config.runtime.mount.rootfsPath = fixture.workDir + "/rootfs.img";
  config.runtime.mount.runtimeHostPath = fixture.workDir;
  config.runtime.mount.mountShared = false;
  config.authTimeoutMilliseconds = 1500;

  fixture.daemon = std::make_unique<pockd::Daemon>(config);
  std::string error;
  if (!fixture.daemon->initialize(error)) {
    std::fprintf(stderr, "FATAL daemon initialize failed: %s\n", error.c_str());
    return false;
  }
  fixture.port = fixture.daemon->boundTcpPort();
  fixture.worker = std::thread([&fixture]() { fixture.daemon->run(); });
  return fixture.port > 0;
}

void stopLiveDaemon(LiveFixture& fixture) {
  if (fixture.daemon) {
    fixture.daemon->requestStop();
  }
  if (fixture.worker.joinable()) {
    fixture.worker.join();
  }
  fixture.daemon.reset();
  if (!fixture.workDir.empty()) {
    removeTree(fixture.workDir);
  }
}

bool authenticate(StreamClient& client, int port, const std::string& token, std::string& response) {
  if (!client.connectTcp(port)) {
    return false;
  }
  if (!client.send("AUTH " + token + "\n")) {
    return false;
  }
  return client.readLine(response, 3000);
}

void testLiveControl(LiveFixture& fixture) {
  gCurrentTest = "LiveControl";
  std::string response;

  StreamClient rejected;
  checkTrue(authenticate(rejected, fixture.port, repeatString('a', 64), response),
            "rejected handshake replies", __FILE__, __LINE__);
  checkEqualString(response, "ERR unauthorized", "wrong token rejected", __FILE__, __LINE__);
  rejected.close();

  StreamClient malformed;
  checkTrue(malformed.connectTcp(fixture.port), "connect malformed", __FILE__, __LINE__);
  checkTrue(malformed.send("STATUS\n"), "send without auth", __FILE__, __LINE__);
  checkTrue(malformed.readLine(response, 3000), "read without auth", __FILE__, __LINE__);
  checkEqualString(response, "ERR unauthorized", "auth required first", __FILE__, __LINE__);
  malformed.close();

  StreamClient client;
  checkTrue(authenticate(client, fixture.port, kTestToken, response), "accepted handshake",
            __FILE__, __LINE__);
  checkEqualString(response, "OK", "auth accepted", __FILE__, __LINE__);

  checkTrue(client.send("PING\n") && client.readLine(response, 3000), "ping", __FILE__, __LINE__);
  checkEqualString(response, "PONG", "pong", __FILE__, __LINE__);

  checkTrue(client.send("NONSENSE\n") && client.readLine(response, 3000), "unknown command",
            __FILE__, __LINE__);
  checkEqualString(response, "ERR unknown command", "unknown command reply", __FILE__, __LINE__);

  checkTrue(client.send("STATUS\n") && client.readLine(response, 3000), "status", __FILE__,
            __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "status prefix", __FILE__, __LINE__);
  pockd::JsonValue status;
  std::string jsonError;
  checkTrue(pockd::JsonParser::parse(response.substr(3), status, jsonError), "status json",
            __FILE__, __LINE__);
  checkTrue(status.isObject(), "status is object", __FILE__, __LINE__);
  for (const char* key : {"state", "distro", "rootfs", "keep_awake", "sessions", "pid",
                          "uptime_sec"}) {
    checkTrue(status.hasKey(key), (std::string("status has ") + key).c_str(), __FILE__, __LINE__);
  }
  checkEqualString(status.find("state")->stringValue(), "host-pty", "status state", __FILE__,
                   __LINE__);
  checkEqualString(status.find("distro")->stringValue(), "debian", "status distro", __FILE__,
                   __LINE__);
  checkFalse(status.find("keep_awake")->boolValue(), "keep awake default", __FILE__, __LINE__);

  checkTrue(client.send("START\n") && client.readLine(response, 3000), "start", __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "start ok", __FILE__, __LINE__);
  checkTrue(client.send("STOP\n") && client.readLine(response, 3000), "stop", __FILE__, __LINE__);
  checkEqualString(response, "OK", "stop ok", __FILE__, __LINE__);

  checkTrue(client.send("SYNC_DNS\n") && client.readLine(response, 3000), "sync dns", __FILE__,
            __LINE__);
  checkEqualString(response, "OK", "sync dns ok", __FILE__, __LINE__);
  std::string resolvContent;
  const int resolvFd = ::open(fixture.resolvPath.c_str(), O_RDONLY);
  checkTrue(resolvFd >= 0, "resolv file written", __FILE__, __LINE__);
  if (resolvFd >= 0) {
    char buffer[512];
    const ssize_t received = ::read(resolvFd, buffer, sizeof(buffer));
    ::close(resolvFd);
    if (received > 0) {
      resolvContent.assign(buffer, static_cast<std::size_t>(received));
    }
  }
  checkEqualString(resolvContent, "nameserver 9.9.9.9\noptions timeout:1 attempts:2\n",
                   "resolv content", __FILE__, __LINE__);

  checkTrue(client.send("SYNC_DNS 103.5.140.7 103.5.140.8\n") && client.readLine(response, 3000),
            "sync dns args", __FILE__, __LINE__);
  checkEqualString(response, "OK", "sync dns args ok", __FILE__, __LINE__);
  const int resolvArgsFd = ::open(fixture.resolvPath.c_str(), O_RDONLY);
  checkTrue(resolvArgsFd >= 0, "resolv file args written", __FILE__, __LINE__);
  if (resolvArgsFd >= 0) {
    char buffer[512];
    const ssize_t received = ::read(resolvArgsFd, buffer, sizeof(buffer));
    ::close(resolvArgsFd);
    if (received > 0) {
      resolvContent.assign(buffer, static_cast<std::size_t>(received));
    }
  }
  checkEqualString(resolvContent,
                   "nameserver 103.5.140.7\nnameserver 103.5.140.8\nnameserver 9.9.9.9\n"
                   "nameserver 8.8.8.8\noptions timeout:1 attempts:2\n",
                   "resolv args content", __FILE__, __LINE__);

  checkTrue(client.send("SYNC_DNS not-an-ip\n") && client.readLine(response, 3000),
            "sync dns invalid", __FILE__, __LINE__);
  checkTrue(response.rfind("ERR ", 0) == 0, "sync dns invalid err", __FILE__, __LINE__);

  checkTrue(client.send("STATUS\n") && client.readLine(response, 3000), "status version", __FILE__,
            __LINE__);
  checkContains(response, "\"version\":\"0.1.0\"", __FILE__, __LINE__);
  checkContains(response, "\"allow_sudo\":true", __FILE__, __LINE__);
  checkContains(response, "\"uid\":6500", __FILE__, __LINE__);

  checkTrue(client.send("SET_SUDO off\n") && client.readLine(response, 3000), "set sudo off",
            __FILE__, __LINE__);
  checkEqualString(response, "OK {\"allow_sudo\":false,\"restart_required\":false}",
                   "set sudo off reply", __FILE__, __LINE__);
  checkTrue(client.send("SET_SUDO on\n") && client.readLine(response, 3000), "set sudo on",
            __FILE__, __LINE__);
  checkEqualString(response, "OK {\"allow_sudo\":true,\"restart_required\":false}",
                   "set sudo on reply", __FILE__, __LINE__);

  checkTrue(client.send("SYNC_CONTEXT {\"content\":\"# pockd\\nUse ask-android\"}\n") &&
                client.readLine(response, 3000),
            "sync context", __FILE__, __LINE__);
  checkEqualString(response, "OK", "sync context ok", __FILE__, __LINE__);
  for (const char* rel : {"/.config/pockd/agent-context.md", "/.claude/CLAUDE.md",
                          "/.gemini/GEMINI.md", "/.gemini/config/GEMINI.md", "/AGENTS.md"}) {
    std::string fileText;
    const int ctxFd = ::open((fixture.contextHome + rel).c_str(), O_RDONLY);
    checkTrue(ctxFd >= 0, (std::string("context file exists ") + rel).c_str(), __FILE__, __LINE__);
    if (ctxFd >= 0) {
      char buf[1024];
      const ssize_t n = ::read(ctxFd, buf, sizeof(buf));
      ::close(ctxFd);
      if (n > 0) {
        fileText.assign(buf, static_cast<std::size_t>(n));
      }
    }
    checkContains(fileText, "<!-- pockd-context:start -->", __FILE__, __LINE__);
    checkContains(fileText, "Use ask-android", __FILE__, __LINE__);
  }

  checkTrue(client.send("SYNC_CONTEXT {\"content\":\"\"}\n") && client.readLine(response, 3000),
            "sync context clear", __FILE__, __LINE__);
  checkEqualString(response, "OK", "sync context clear ok", __FILE__, __LINE__);
  checkTrue(::access((fixture.contextHome + "/.claude/CLAUDE.md").c_str(), F_OK) != 0,
            "cleared empty context file unlinked", __FILE__, __LINE__);

  checkTrue(client.send("SYNC_CONTEXT {\"bad\":1}\n") && client.readLine(response, 3000),
            "sync context invalid", __FILE__, __LINE__);
  checkTrue(response.rfind("ERR ", 0) == 0, "sync context invalid reply", __FILE__, __LINE__);

  checkTrue(client.send("KEEP_AWAKE on\n") && client.readLine(response, 3000), "keep awake on",
            __FILE__, __LINE__);
  checkEqualString(response, "OK {\"keep_awake\":true}", "keep awake on reply", __FILE__, __LINE__);
  checkTrue(client.send("KEEP_AWAKE status\n") && client.readLine(response, 3000),
            "keep awake status", __FILE__, __LINE__);
  checkEqualString(response, "OK {\"keep_awake\":true}", "keep awake status reply", __FILE__,
                   __LINE__);
  checkTrue(client.send("KEEP_AWAKE off\n") && client.readLine(response, 3000), "keep awake off",
            __FILE__, __LINE__);
  checkEqualString(response, "OK {\"keep_awake\":false}", "keep awake off reply", __FILE__,
                   __LINE__);
  checkTrue(client.send("KEEP_AWAKE maybe\n") && client.readLine(response, 3000),
            "keep awake invalid", __FILE__, __LINE__);
  checkEqualString(response, "ERR expected on, off or status", "keep awake invalid reply", __FILE__,
                   __LINE__);

  checkTrue(client.send("LIST_SESSIONS\n") && client.readLine(response, 3000), "list sessions",
            __FILE__, __LINE__);
  checkEqualString(response, "OK {\"sessions\":[]}", "empty session list", __FILE__, __LINE__);
  checkTrue(client.send("KILL_SESSION work\n") && client.readLine(response, 3000),
            "kill session valid", __FILE__, __LINE__);
  checkEqualString(response, "OK", "kill session ok", __FILE__, __LINE__);
  checkTrue(client.send("KILL_SESSION ../bad\n") && client.readLine(response, 3000),
            "kill session invalid", __FILE__, __LINE__);
  checkEqualString(response, "ERR invalid session name", "kill session invalid reply", __FILE__,
                   __LINE__);
  client.close();
}

void testLiveBridge(LiveFixture& fixture) {
  gCurrentTest = "LiveBridge";
  std::string response;

  StreamClient subscriber;
  checkTrue(authenticate(subscriber, fixture.port, kTestToken, response), "subscriber auth",
            __FILE__, __LINE__);
  checkTrue(subscriber.send("SUBSCRIBE\n") && subscriber.readLine(response, 3000), "subscribe",
            __FILE__, __LINE__);
  checkEqualString(response, "OK", "subscribe ok", __FILE__, __LINE__);

  StreamClient bridge;
  checkTrue(bridge.connectUnix(fixture.bridgePath), "bridge connect", __FILE__, __LINE__);

  checkTrue(bridge.send("{\"cmd\":\"open_url\",\"url\":\"http://127.0.0.1:8777/board\"}\n") &&
                bridge.readLine(response, 3000),
            "bridge open_url", __FILE__, __LINE__);
  checkEqualString(response, "{\"ok\":true,\"delivered\":1}", "bridge open_url reply", __FILE__,
                   __LINE__);
  checkTrue(subscriber.readLine(response, 3000), "open_url event", __FILE__, __LINE__);
  pockd::JsonValue event;
  std::string jsonError;
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "open_url event json",
            __FILE__, __LINE__);
  checkEqualString(event.find("event")->stringValue(), "open_url", "event name", __FILE__,
                   __LINE__);
  checkEqualString(event.find("url")->stringValue(), "http://127.0.0.1:8777/board", "event url",
                   __FILE__, __LINE__);
  checkTrue(event.hasKey("ts"), "event timestamp", __FILE__, __LINE__);

  checkTrue(bridge.send("{\"cmd\":\"open_url\",\"url\":\"javascript:alert(1)\"}\n") &&
                bridge.readLine(response, 3000),
            "bridge rejects javascript", __FILE__, __LINE__);
  checkContains(response, "\"ok\":false", __FILE__, __LINE__);
  checkContains(response, "scheme", __FILE__, __LINE__);

  checkTrue(bridge.send("{not json}\n") && bridge.readLine(response, 3000),
            "bridge rejects malformed", __FILE__, __LINE__);
  checkContains(response, "\"ok\":false", __FILE__, __LINE__);

  checkTrue(bridge.send("{\"cmd\":\"notify\",\"title\":\"Build \\\"done\\\"\",\"body\":\"line1\\n"
                        "line2\",\"url\":\"http://127.0.0.1:8777/board\",\"tag\":\"agent:1\"}\n") &&
                bridge.readLine(response, 3000),
            "bridge notify", __FILE__, __LINE__);
  checkEqualString(response, "{\"ok\":true,\"delivered\":1}", "bridge notify reply", __FILE__,
                   __LINE__);
  checkTrue(subscriber.readLine(response, 3000), "notify event", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "notify event json", __FILE__,
            __LINE__);
  checkEqualString(event.find("event")->stringValue(), "notify", "notify event name", __FILE__,
                   __LINE__);
  checkEqualString(event.find("title")->stringValue(), "Build \"done\"", "notify title escaped",
                   __FILE__, __LINE__);
  checkEqualString(event.find("body")->stringValue(), "line1\nline2", "notify body newline",
                   __FILE__, __LINE__);
  checkEqualString(event.find("tag")->stringValue(), "agent:1", "notify tag", __FILE__, __LINE__);

  checkTrue(bridge.send("{\"cmd\":\"keep_awake\",\"action\":\"on\"}\n") &&
                bridge.readLine(response, 3000),
            "bridge keep_awake", __FILE__, __LINE__);
  checkEqualString(response, "{\"ok\":true,\"keep_awake\":true}", "bridge keep_awake reply",
                   __FILE__, __LINE__);
  checkTrue(subscriber.readLine(response, 3000), "keep_awake event", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "keep_awake event json",
            __FILE__, __LINE__);
  checkTrue(event.find("keep_awake")->boolValue(), "keep_awake event value", __FILE__, __LINE__);

  StreamClient emitter;
  checkTrue(authenticate(emitter, fixture.port, kTestToken, response), "emitter auth", __FILE__,
            __LINE__);
  checkTrue(emitter.send("BRIDGE_EMIT {\"cmd\":\"notify\",\"title\":\"Injected\"}\n") &&
                emitter.readLine(response, 3000),
            "bridge emit", __FILE__, __LINE__);
  checkEqualString(response, "OK", "bridge emit reply", __FILE__, __LINE__);
  checkTrue(subscriber.readLine(response, 3000), "injected event", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "injected event json",
            __FILE__, __LINE__);
  checkEqualString(event.find("title")->stringValue(), "Injected", "injected title", __FILE__,
                   __LINE__);

  checkTrue(emitter.send("BRIDGE_EMIT {\"cmd\":\"open_url\",\"url\":\"http://host/a b\"}\n") &&
                emitter.readLine(response, 3000),
            "bridge emit invalid", __FILE__, __LINE__);
  checkTrue(response.rfind("ERR ", 0) == 0, "bridge emit invalid reply", __FILE__, __LINE__);

  checkTrue(emitter.send("BRIDGE_EMIT {\"cmd\":\"ask\",\"title\":\"Nope\"}\n") &&
                emitter.readLine(response, 3000),
            "bridge emit rejects ask", __FILE__, __LINE__);
  checkContains(response, "ERR ask must be sent on the bridge socket", __FILE__, __LINE__);

  checkTrue(bridge.send("{\"cmd\":\"ask\",\"title\":\"Pick theme\",\"body\":\"Choose one\","
                        "\"choices\":[\"OLED Dark\",\"Warm Amber\"],\"allow_text\":true,"
                        "\"timeout_sec\":30,\"tag\":\"agent:ask\"}\n"),
            "bridge ask send", __FILE__, __LINE__);
  checkTrue(subscriber.readLine(response, 3000), "ask event received", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "ask event json", __FILE__,
            __LINE__);
  checkEqualString(event.find("event")->stringValue(), "ask", "ask event name", __FILE__, __LINE__);
  const std::string askId = event.find("id")->stringValue();
  checkFalse(askId.empty(), "ask id non-empty", __FILE__, __LINE__);
  checkTrue(askId.rfind("ask-", 0) == 0 && askId.size() >= 22, "ask id includes random boot nonce",
            __FILE__, __LINE__);
  checkEqualString(event.find("title")->stringValue(), "Pick theme", "ask title", __FILE__,
                   __LINE__);
  checkEqualInt(static_cast<long long>(event.find("choices")->arrayValue().size()), 2,
                "ask choices size", __FILE__, __LINE__);
  checkTrue(event.find("allow_text")->boolValue(), "ask allow_text true", __FILE__, __LINE__);
  checkEqualString(event.find("tag")->stringValue(), "agent:ask", "ask tag", __FILE__, __LINE__);

  checkTrue(emitter.send("BRIDGE_REPLY {\"id\":\"" + askId + "\",\"reply\":\"OLED Dark\"}\n") &&
                emitter.readLine(response, 3000),
            "bridge reply send", __FILE__, __LINE__);
  checkEqualString(response, "OK", "bridge reply ok", __FILE__, __LINE__);

  checkTrue(bridge.readLine(response, 3000), "bridge ask response", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "bridge ask response json",
            __FILE__, __LINE__);
  checkTrue(event.find("ok")->boolValue(), "bridge ask ok", __FILE__, __LINE__);
  checkEqualString(event.find("id")->stringValue(), askId, "bridge ask reply id", __FILE__,
                   __LINE__);
  checkEqualString(event.find("reply")->stringValue(), "OLED Dark", "bridge ask reply text",
                   __FILE__, __LINE__);

  checkTrue(subscriber.readLine(response, 3000), "ask_closed answered event", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "ask_closed answered json",
            __FILE__, __LINE__);
  checkEqualString(event.find("event")->stringValue(), "ask_closed", "ask_closed event name",
                   __FILE__, __LINE__);
  checkEqualString(event.find("id")->stringValue(), askId, "ask_closed id", __FILE__, __LINE__);
  checkEqualString(event.find("reason")->stringValue(), "answered", "ask_closed reason", __FILE__,
                   __LINE__);

  checkTrue(emitter.send("BRIDGE_REPLY {\"id\":\"" + askId + "\",\"reply\":\"Late\"}\n") &&
                emitter.readLine(response, 3000),
            "bridge reply expired", __FILE__, __LINE__);
  checkContains(response, "ERR unknown or expired ask id", __FILE__, __LINE__);

  checkTrue(bridge.send("{\"cmd\":\"ask\",\"title\":\"Timeout test\",\"timeout_sec\":1}\n"),
            "bridge ask timeout send", __FILE__, __LINE__);
  checkTrue(subscriber.readLine(response, 3000), "ask timeout event", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "ask timeout event json",
            __FILE__, __LINE__);
  const std::string timeoutAskId = event.find("id")->stringValue();
  checkTrue(bridge.readLine(response, 4000), "bridge ask timeout reply", __FILE__, __LINE__);
  checkContains(response, "\"ok\":false", __FILE__, __LINE__);
  checkContains(response, "timed out", __FILE__, __LINE__);
  checkTrue(subscriber.readLine(response, 3000), "ask_closed timeout event", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "ask_closed timeout json",
            __FILE__, __LINE__);
  checkEqualString(event.find("id")->stringValue(), timeoutAskId, "timeout ask_closed id", __FILE__,
                   __LINE__);
  checkEqualString(event.find("reason")->stringValue(), "timeout", "timeout ask_closed reason",
                   __FILE__, __LINE__);

  StreamClient cancelBridge;
  checkTrue(cancelBridge.connectUnix(fixture.bridgePath), "cancel bridge connect", __FILE__,
            __LINE__);
  checkTrue(cancelBridge.send("{\"cmd\":\"ask\",\"title\":\"Cancel test\",\"timeout_sec\":30}\n"),
            "cancel ask send", __FILE__, __LINE__);
  checkTrue(subscriber.readLine(response, 3000), "cancel ask event", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "cancel ask event json",
            __FILE__, __LINE__);
  const std::string cancelAskId = event.find("id")->stringValue();
  cancelBridge.close();
  checkTrue(subscriber.readLine(response, 3000), "ask_closed cancel event", __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response, event, jsonError), "ask_closed cancel json",
            __FILE__, __LINE__);
  checkEqualString(event.find("id")->stringValue(), cancelAskId, "cancel ask_closed id", __FILE__,
                   __LINE__);
  checkEqualString(event.find("reason")->stringValue(), "cancelled", "cancel ask_closed reason",
                   __FILE__, __LINE__);

  emitter.close();

  checkTrue(bridge.send("{\"cmd\":\"keep_awake\",\"action\":\"off\"}\n") &&
                bridge.readLine(response, 3000),
            "bridge keep_awake off", __FILE__, __LINE__);
  bridge.close();
  subscriber.close();
}

void testLiveAttach(LiveFixture& fixture) {
  gCurrentTest = "LiveAttach";
  std::string response;

  StreamClient client;
  checkTrue(authenticate(client, fixture.port, kTestToken, response), "attach auth", __FILE__,
            __LINE__);
  checkTrue(client.send("ATTACH ../bad 80 24\n") && client.readLine(response, 3000),
            "attach invalid session", __FILE__, __LINE__);
  checkEqualString(response, "ERR invalid session name", "attach invalid reply", __FILE__,
                   __LINE__);

  checkTrue(client.send("ATTACH work 80 24\n") && client.readLine(response, 3000), "attach",
            __FILE__, __LINE__);
  checkEqualString(response, "OK", "attach ok", __FILE__, __LINE__);

  checkTrue(client.sendFrame(pockd::FrameType::kData, "echo pockd-pty-ready\n"),
            "attach send echo", __FILE__, __LINE__);
  std::string text;
  checkTrue(client.collectPtyText("pockd-pty-ready", text, 8000), "attach echo observed",
            __FILE__, __LINE__);

  StreamClient lister;
  checkTrue(authenticate(lister, fixture.port, kTestToken, response), "lister auth", __FILE__,
            __LINE__);
  checkTrue(lister.send("LIST_SESSIONS\n") && lister.readLine(response, 3000),
            "list sessions while attached", __FILE__, __LINE__);
  checkContains(response, "\"name\":\"work\"", __FILE__, __LINE__);
  checkContains(response, "\"cols\":80", __FILE__, __LINE__);
  checkTrue(lister.send("STATUS\n") && lister.readLine(response, 3000), "status while attached",
            __FILE__, __LINE__);
  checkContains(response, "\"sessions\":[\"work\"]", __FILE__, __LINE__);
  lister.close();

  checkTrue(client.send(pockd::encodeResizeFrame(100, 40)), "attach resize", __FILE__, __LINE__);
  pockd::sleepMilliseconds(200);
  checkTrue(client.sendFrame(pockd::FrameType::kData, "stty size\n"), "attach query size",
            __FILE__, __LINE__);
  text.clear();
  checkTrue(client.collectPtyText("40 100", text, 8000), "attach resize applied", __FILE__,
            __LINE__);

  checkTrue(client.sendFrame(pockd::FrameType::kHeartbeat, ""), "attach heartbeat", __FILE__,
            __LINE__);
  bool sawHeartbeat = false;
  for (int attempt = 0; attempt < 40 && !sawHeartbeat; ++attempt) {
    pockd::Frame frame;
    if (client.readFrame(frame, 300) && frame.type == pockd::FrameType::kHeartbeat) {
      sawHeartbeat = true;
    }
  }
  checkTrue(sawHeartbeat, "attach heartbeat echoed", __FILE__, __LINE__);

  checkTrue(client.sendFrame(pockd::FrameType::kData, "exit 7\n"), "attach exit command",
            __FILE__, __LINE__);
  bool sawExit = false;
  std::int32_t exitCode = -1;
  for (int attempt = 0; attempt < 60 && !sawExit; ++attempt) {
    pockd::Frame frame;
    if (!client.readFrame(frame, 300)) {
      continue;
    }
    if (frame.type == pockd::FrameType::kExit) {
      sawExit = pockd::parseExitPayload(frame.payload, exitCode);
    }
  }
  checkTrue(sawExit, "attach exit frame", __FILE__, __LINE__);
  checkEqualInt(exitCode, 7, "attach exit code", __FILE__, __LINE__);
  client.close();

  StreamClient malformed;
  checkTrue(authenticate(malformed, fixture.port, kTestToken, response), "malformed attach auth",
            __FILE__, __LINE__);
  checkTrue(malformed.send("ATTACH junk 80 24\n") && malformed.readLine(response, 3000),
            "malformed attach", __FILE__, __LINE__);
  checkEqualString(response, "OK", "malformed attach ok", __FILE__, __LINE__);
  checkTrue(malformed.send(std::string("\x00\x00\x00\x00\x00", 5)), "send invalid frame type",
            __FILE__, __LINE__);
  bool sawError = false;
  for (int attempt = 0; attempt < 40 && !sawError; ++attempt) {
    pockd::Frame frame;
    if (!malformed.readFrame(frame, 300)) {
      continue;
    }
    if (frame.type == pockd::FrameType::kError) {
      sawError = true;
      checkEqualString(frame.payload, "malformed frame", "malformed frame message", __FILE__,
                       __LINE__);
    }
  }
  checkTrue(sawError, "malformed frame rejected", __FILE__, __LINE__);
  malformed.close();

  StreamClient waiter;
  checkTrue(authenticate(waiter, fixture.port, kTestToken, response), "settle auth", __FILE__,
            __LINE__);
  bool sessionsCleared = false;
  for (int attempt = 0; attempt < 40 && !sessionsCleared; ++attempt) {
    if (waiter.send("LIST_SESSIONS\n") && waiter.readLine(response, 1000) &&
        response == "OK {\"sessions\":[]}") {
      sessionsCleared = true;
      break;
    }
    pockd::sleepMilliseconds(100);
  }
  checkTrue(sessionsCleared, "sessions released", __FILE__, __LINE__);
  waiter.close();
}

void testSlowlorisDeadline(LiveFixture& fixture) {
  gCurrentTest = "Slowloris";
  StreamClient client;
  checkTrue(client.connectTcp(fixture.port), "slowloris connect", __FILE__, __LINE__);
  bool refused = false;
  std::string response;
  for (int attempt = 0; attempt < 20 && !refused; ++attempt) {
    if (!client.send("a")) {
      refused = true;
      break;
    }
    if (client.readLine(response, 120)) {
      refused = true;
      break;
    }
  }
  checkTrue(refused, "a dribbling client cannot hold the auth slot open", __FILE__, __LINE__);
  if (!response.empty()) {
    checkEqualString(response, "ERR unauthorized", "slowloris reply", __FILE__, __LINE__);
  }
  client.close();
}

void testClientCap(LiveFixture& fixture) {
  gCurrentTest = "ClientCap";
  std::vector<std::unique_ptr<StreamClient>> clients;
  for (std::size_t index = 0; index < pockd::kMaxClients + 4; ++index) {
    auto client = std::make_unique<StreamClient>();
    if (!client->connectTcp(fixture.port)) {
      break;
    }
    clients.push_back(std::move(client));
  }
  checkEqualInt(static_cast<long long>(clients.size()),
                static_cast<long long>(pockd::kMaxClients + 4), "opened the whole burst",
                __FILE__, __LINE__);

  bool refused = false;
  std::string response;
  for (std::size_t index = clients.size(); index > 0 && !refused; --index) {
    if (clients[index - 1]->readLine(response, 500) && response == "ERR too many clients") {
      refused = true;
    }
  }
  checkTrue(refused, "the daemon refuses more than kMaxClients connections", __FILE__, __LINE__);
  clients.clear();

  bool recovered = false;
  for (int attempt = 0; attempt < 80 && !recovered; ++attempt) {
    StreamClient probe;
    if (authenticate(probe, fixture.port, kTestToken, response) && response == "OK") {
      recovered = true;
      break;
    }
    pockd::sleepMilliseconds(100);
  }
  checkTrue(recovered, "the daemon accepts clients again after the burst", __FILE__, __LINE__);
}

void testTimezoneValidation() {
  gCurrentTest = "Timezone";
  checkTrue(pockd::ContainerRuntime::isSafeTimezone("Asia/Tokyo"), "Asia/Tokyo allowed", __FILE__,
            __LINE__);
  checkTrue(pockd::ContainerRuntime::isSafeTimezone("Etc/GMT+9"), "Etc/GMT+9 allowed", __FILE__,
            __LINE__);
  checkFalse(pockd::ContainerRuntime::isSafeTimezone(""), "empty rejected", __FILE__, __LINE__);
  checkFalse(pockd::ContainerRuntime::isSafeTimezone("/Asia/Tokyo"), "leading slash rejected",
             __FILE__, __LINE__);
  checkFalse(pockd::ContainerRuntime::isSafeTimezone("../etc/passwd"), "traversal rejected",
             __FILE__, __LINE__);
  checkFalse(pockd::ContainerRuntime::isSafeTimezone("Asia/Tokyo;id"), "semicolon rejected",
             __FILE__, __LINE__);
}

void testManagedContextMerge(const std::string& workDir) {
  gCurrentTest = "ManagedContext";
  using pockd::ContainerRuntime;

  const std::string fresh = ContainerRuntime::mergeManagedBlock("", "v1 prompt");
  checkEqualString(fresh,
                   "<!-- pockd-context:start -->\nv1 prompt\n<!-- pockd-context:end -->\n",
                   "fresh block", __FILE__, __LINE__);

  const std::string withManual =
      ContainerRuntime::mergeManagedBlock("# Local notes\nkeep me\n", "v1 prompt");
  checkEqualString(
      withManual,
      "<!-- pockd-context:start -->\nv1 prompt\n<!-- pockd-context:end -->\n\n# Local notes\nkeep me\n",
      "prepend keeps manual content", __FILE__, __LINE__);

  const std::string updated = ContainerRuntime::mergeManagedBlock(withManual, "v2 prompt");
  checkEqualString(
      updated,
      "<!-- pockd-context:start -->\nv2 prompt\n<!-- pockd-context:end -->\n\n# Local notes\nkeep me\n",
      "in-place update keeps manual content", __FILE__, __LINE__);

  const std::string cleared = ContainerRuntime::mergeManagedBlock(updated, "");
  checkEqualString(cleared, "# Local notes\nkeep me\n", "clearing strips only managed block",
                   __FILE__, __LINE__);

  pockd::RuntimeConfig runtimeConfig;
  runtimeConfig.hostPtyMode = true;
  runtimeConfig.contextHomePath = workDir + "/symlink-home";
  pockd::ensureDirectory(runtimeConfig.contextHomePath, 0755);
  const std::string victim = workDir + "/victim.txt";
  writeTextFile(victim, "secret\n", 0600);
  checkEqualInt(::symlink(victim.c_str(), (runtimeConfig.contextHomePath + "/AGENTS.md").c_str()),
                0, "create symlink target", __FILE__, __LINE__);
  ContainerRuntime runtime(runtimeConfig);
  std::string error;
  checkFalse(runtime.syncContext("injected", error), "refuses symlink target", __FILE__, __LINE__);
  checkContains(error, "non-regular", __FILE__, __LINE__);

  pockd::RuntimeConfig dirSymlinkConfig;
  dirSymlinkConfig.hostPtyMode = true;
  dirSymlinkConfig.contextHomePath = workDir + "/symlink-dir-home";
  pockd::ensureDirectory(dirSymlinkConfig.contextHomePath, 0755);
  const std::string outsideDir = workDir + "/outside-dir";
  pockd::ensureDirectory(outsideDir, 0755);
  checkEqualInt(::symlink(outsideDir.c_str(), (dirSymlinkConfig.contextHomePath + "/.claude").c_str()),
                0, "create symlink dir", __FILE__, __LINE__);
  ContainerRuntime dirSymlinkRuntime(dirSymlinkConfig);
  checkFalse(dirSymlinkRuntime.syncContext("injected", error), "refuses symlink parent dir",
             __FILE__, __LINE__);
  checkTrue(::access((outsideDir + "/CLAUDE.md").c_str(), F_OK) != 0,
            "outside dir untouched on symlink refusal", __FILE__, __LINE__);

  pockd::RuntimeConfig tmpSymlinkConfig;
  tmpSymlinkConfig.hostPtyMode = true;
  tmpSymlinkConfig.contextHomePath = workDir + "/symlink-tmp-home";
  pockd::ensureDirectory(tmpSymlinkConfig.contextHomePath, 0755);
  const std::string tmpVictim = workDir + "/tmp-victim.txt";
  writeTextFile(tmpVictim, "intact\n", 0600);
  checkEqualInt(
      ::symlink(tmpVictim.c_str(), (tmpSymlinkConfig.contextHomePath + "/AGENTS.md.pockd-tmp").c_str()),
      0, "create legacy tmp symlink", __FILE__, __LINE__);
  ContainerRuntime tmpSymlinkRuntime(tmpSymlinkConfig);
  checkTrue(tmpSymlinkRuntime.syncContext("safe-write", error),
            "syncContext ignores preplanted tmp symlink", __FILE__, __LINE__);
  std::string victimContent;
  const int vfd = ::open(tmpVictim.c_str(), O_RDONLY);
  if (vfd >= 0) {
    char vbuf[64] = {0};
    const ssize_t vn = ::read(vfd, vbuf, sizeof(vbuf) - 1);
    ::close(vfd);
    if (vn > 0) {
      victimContent.assign(vbuf, static_cast<std::size_t>(vn));
    }
  }
  checkEqualString(victimContent, "intact\n", "victim file untouched by tmp symlink", __FILE__,
                   __LINE__);
}

void testEventBusBackpressure() {
  gCurrentTest = "EventBus";
  pockd::EventBus bus;
  checkEqualInt(static_cast<long long>(bus.count()), 0, "no subscribers", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(bus.publish("{\"event\":\"ping\"}")), 0, "publish to none",
                __FILE__, __LINE__);
  auto subscriber = bus.subscribe();
  checkEqualInt(static_cast<long long>(bus.count()), 1, "one subscriber", __FILE__, __LINE__);
  for (std::size_t index = 0; index < pockd::kMaxEventQueue + 16; ++index) {
    bus.publish("{\"event\":\"ping\",\"n\":" + std::to_string(index) + "}");
  }
  const std::vector<std::string> drained = subscriber->drain();
  checkEqualInt(static_cast<long long>(drained.size()),
                static_cast<long long>(pockd::kMaxEventQueue), "queue bounded", __FILE__,
                __LINE__);
  checkEqualInt(static_cast<long long>(subscriber->dropped()), 16, "dropped oldest", __FILE__,
                __LINE__);
  checkContains(drained.back(), "\"n\":" + std::to_string(pockd::kMaxEventQueue + 15), __FILE__,
                __LINE__);
  bus.unsubscribe(subscriber);
  checkEqualInt(static_cast<long long>(bus.count()), 0, "unsubscribed", __FILE__, __LINE__);
}

}

int main() {
  std::signal(SIGPIPE, SIG_IGN);
  const std::string unitWorkDir = makeTemporaryDirectory();
  testTokenAuth(unitWorkDir);
  testJson();
  testBridgeValidator();
  testProtocol();
  testDnsSync();
  testMountPlan();
  testTimezoneValidation();
  testManagedContextMerge(unitWorkDir);
  testEventBusBackpressure();
  removeTree(unitWorkDir);

  LiveFixture fixture;
  if (!startLiveDaemon(fixture)) {
    std::fprintf(stderr, "FATAL cannot start the live daemon fixture\n");
    stopLiveDaemon(fixture);
    return 70;
  }
  testLiveControl(fixture);
  testLiveBridge(fixture);
  testLiveAttach(fixture);
  testSlowlorisDeadline(fixture);
  testClientCap(fixture);
  stopLiveDaemon(fixture);

  gCurrentTest = "summary";
  std::fprintf(stdout, "pockd tests: %d checks, %d failures\n", gChecks, gFailures);
  return gFailures == 0 ? 0 : 1;
}
