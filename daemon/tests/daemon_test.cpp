// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#include <arpa/inet.h>
#include <fcntl.h>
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
#include <memory>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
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

void testHashing() {
  gCurrentTest = "Hashing";

  checkEqualString(pockd::sha256Hex(""),
                   "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                   "sha256 empty vector", __FILE__, __LINE__);
  checkEqualString(pockd::sha256Hex("abc"),
                   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                   "sha256 abc vector", __FILE__, __LINE__);
  checkEqualString(
      pockd::sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
      "sha256 multi block vector", __FILE__, __LINE__);
  checkEqualString(pockd::sha256Hex(repeatString('a', 1000000)),
                   "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
                   "sha256 one million a vector", __FILE__, __LINE__);
  checkEqualString(pockd::sha256Hex(repeatString('a', 55)),
                   pockd::sha256Hex(repeatString('a', 55)), "sha256 is deterministic", __FILE__,
                   __LINE__);
  checkEqualInt(static_cast<long long>(pockd::sha256Hex("x").size()), 64, "sha256 hex length",
                __FILE__, __LINE__);

  checkEqualString(pockd::hmacSha256Hex(repeatString('\x0b', 20), "Hi There"),
                   "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                   "hmac rfc4231 case 1", __FILE__, __LINE__);
  checkEqualString(pockd::hmacSha256Hex("Jefe", "what do ya want for nothing?"),
                   "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                   "hmac rfc4231 case 2", __FILE__, __LINE__);
  checkEqualString(pockd::hmacSha256Hex(repeatString('\xaa', 20), repeatString('\xdd', 50)),
                   "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                   "hmac rfc4231 case 3", __FILE__, __LINE__);
  checkEqualString(
      pockd::hmacSha256Hex(repeatString('\xaa', 131),
                           "Test Using Larger Than Block-Size Key - Hash Key First"),
      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
      "hmac rfc4231 case 6 with oversize key", __FILE__, __LINE__);

  const std::string clientNonce = repeatString('1', 64);
  const std::string serverNonce = repeatString('2', 64);
  const std::string serverProof = pockd::TokenAuth::buildProof(
      kTestToken, pockd::kServerProofLabel, clientNonce, serverNonce);
  const std::string clientProof = pockd::TokenAuth::buildProof(
      kTestToken, pockd::kClientProofLabel, clientNonce, serverNonce);
  checkEqualInt(static_cast<long long>(serverProof.size()), 64, "server proof hex length",
                __FILE__, __LINE__);
  checkFalse(serverProof == clientProof, "server and client proofs are domain separated", __FILE__,
             __LINE__);
  checkTrue(pockd::TokenAuth::verifyHmacProof(kTestToken, pockd::kClientProofLabel, clientNonce,
                                              serverNonce, clientProof),
            "client proof verifies", __FILE__, __LINE__);
  checkFalse(pockd::TokenAuth::verifyHmacProof(kTestToken, pockd::kClientProofLabel, clientNonce,
                                               serverNonce, serverProof),
             "server proof is not accepted as a client proof", __FILE__, __LINE__);
  checkFalse(pockd::TokenAuth::verifyHmacProof(kTestToken, pockd::kClientProofLabel, clientNonce,
                                               repeatString('3', 64), clientProof),
             "proof is bound to the server nonce", __FILE__, __LINE__);
  checkFalse(pockd::TokenAuth::verifyHmacProof(kTestToken, pockd::kClientProofLabel,
                                               repeatString('4', 64), serverNonce, clientProof),
             "proof is bound to the client nonce", __FILE__, __LINE__);
  checkFalse(pockd::TokenAuth::verifyHmacProof(repeatString('f', 64), pockd::kClientProofLabel,
                                               clientNonce, serverNonce, clientProof),
             "proof is bound to the token", __FILE__, __LINE__);
  checkFalse(pockd::TokenAuth::verifyHmacProof(kTestToken, pockd::kClientProofLabel, clientNonce,
                                               serverNonce, "not-hex"),
             "malformed proof rejected", __FILE__, __LINE__);
}

void testFsckRunner(const std::string& workDir) {
  gCurrentTest = "Fsck";
  using pockd::ContainerRuntime;
  using pockd::FsckStatus;

  checkTrue(ContainerRuntime::classifyE2fsckExit(true, 0, false, false) == FsckStatus::kClean,
            "exit 0 is clean", __FILE__, __LINE__);
  checkTrue(ContainerRuntime::classifyE2fsckExit(true, 1, false, false) == FsckStatus::kRepaired,
            "exit 1 is repaired", __FILE__, __LINE__);
  checkTrue(ContainerRuntime::classifyE2fsckExit(true, 2, false, false) == FsckStatus::kRepaired,
            "exit 2 is repaired", __FILE__, __LINE__);
  checkTrue(ContainerRuntime::classifyE2fsckExit(true, 3, false, false) == FsckStatus::kRepaired,
            "exit 3 is repaired", __FILE__, __LINE__);
  for (const int code : {4, 8, 16, 32, 128}) {
    checkTrue(ContainerRuntime::classifyE2fsckExit(true, code, false, false) ==
                  FsckStatus::kFailed,
              "uncorrected exit code fails closed", __FILE__, __LINE__);
  }
  checkTrue(ContainerRuntime::classifyE2fsckExit(false, -1, true, false) == FsckStatus::kFailed,
            "signal death fails closed", __FILE__, __LINE__);
  checkTrue(ContainerRuntime::classifyE2fsckExit(false, -1, false, true) == FsckStatus::kFailed,
            "timeout fails closed", __FILE__, __LINE__);

  checkEqualString(pockd::fsckStatusName(FsckStatus::kNone), "none", "status name none", __FILE__,
                   __LINE__);
  checkEqualString(pockd::fsckStatusName(FsckStatus::kClean), "clean", "status name clean",
                   __FILE__, __LINE__);
  checkEqualString(pockd::fsckStatusName(FsckStatus::kRepaired), "repaired",
                   "status name repaired", __FILE__, __LINE__);
  checkEqualString(pockd::fsckStatusName(FsckStatus::kSkipped), "skipped", "status name skipped",
                   __FILE__, __LINE__);
  checkEqualString(pockd::fsckStatusName(FsckStatus::kFailed), "failed", "status name failed",
                   __FILE__, __LINE__);

  const std::string imagePath = workDir + "/fake-rootfs.img";
  checkTrue(writeTextFile(imagePath, "not a real image\n", 0600), "write fake image", __FILE__,
            __LINE__);

  struct ExitCase {
    int code;
    FsckStatus expected;
  };
  static const ExitCase kCases[] = {
      {0, FsckStatus::kClean},
      {1, FsckStatus::kRepaired},
      {2, FsckStatus::kRepaired},
      {4, FsckStatus::kFailed},
      {8, FsckStatus::kFailed},
  };
  for (const ExitCase& entry : kCases) {
    const std::string scriptPath = workDir + "/fake-e2fsck-" + std::to_string(entry.code);
    const std::string script = "#!/bin/sh\nprintf 'fake e2fsck %s\\n' \"$2\"\nexit " +
                               std::to_string(entry.code) + "\n";
    checkTrue(writeTextFile(scriptPath, script, 0755), "write fake e2fsck", __FILE__, __LINE__);
    const ContainerRuntime::FsckOutcome outcome =
        ContainerRuntime::runE2fsck(scriptPath, imagePath, 5000);
    checkTrue(outcome.status == entry.expected,
              (std::string("fake e2fsck exit ") + std::to_string(entry.code) + " classified")
                  .c_str(),
              __FILE__, __LINE__);
    checkEqualInt(outcome.exitCode, entry.code, "fake e2fsck exit code captured", __FILE__,
                  __LINE__);
    checkFalse(outcome.timedOut, "fake e2fsck did not time out", __FILE__, __LINE__);
    if (entry.expected == FsckStatus::kFailed) {
      checkContains(outcome.diagnostic, "exit code", __FILE__, __LINE__);
      checkContains(outcome.diagnostic, "fake e2fsck", __FILE__, __LINE__);
    }
  }

  const std::string slowPath = workDir + "/fake-e2fsck-slow";
  checkTrue(writeTextFile(slowPath, "#!/bin/sh\nsleep 5\nexit 0\n", 0755), "write slow e2fsck",
            __FILE__, __LINE__);
  const ContainerRuntime::FsckOutcome slow =
      ContainerRuntime::runE2fsck(slowPath, imagePath, 300);
  checkTrue(slow.timedOut, "slow e2fsck reports a timeout", __FILE__, __LINE__);
  checkTrue(slow.status == FsckStatus::kFailed, "slow e2fsck fails closed", __FILE__, __LINE__);
  checkContains(slow.diagnostic, "timed out", __FILE__, __LINE__);

  const ContainerRuntime::FsckOutcome missing =
      ContainerRuntime::runE2fsck(workDir + "/does-not-exist", imagePath, 1000);
  checkTrue(missing.status == FsckStatus::kSkipped, "missing e2fsck is skipped", __FILE__,
            __LINE__);
  checkContains(missing.diagnostic, "absent", __FILE__, __LINE__);

  const ContainerRuntime::FsckOutcome unconfigured =
      ContainerRuntime::runE2fsck("", imagePath, 1000);
  checkTrue(unconfigured.status == FsckStatus::kSkipped, "no e2fsck binary is skipped", __FILE__,
            __LINE__);

  checkEqualString(ContainerRuntime::locateE2fsck("/custom/e2fsck"), "/custom/e2fsck",
                   "configured e2fsck path wins", __FILE__, __LINE__);

  std::string spaceError;
  std::string spaceWarning;
  checkTrue(pockd::ContainerRuntime::checkHostFreeSpace(imagePath, spaceError, spaceWarning),
            "free space preflight passes on the test filesystem", __FILE__, __LINE__);
  checkTrue(spaceError.empty(), "no free space error", __FILE__, __LINE__);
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

  const auto buildObjectWithKeys = [](std::size_t count) {
    std::string out = "{";
    for (std::size_t index = 0; index < count; ++index) {
      if (index > 0) {
        out.push_back(',');
      }
      out.append("\"k");
      out.append(std::to_string(index));
      out.append("\":1");
    }
    out.push_back('}');
    return out;
  };
  checkTrue(JsonParser::parse(buildObjectWithKeys(64), value, error), "64 object members accepted",
            __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(value.objectValue().size()), 64, "64 members parsed",
                __FILE__, __LINE__);
  checkFalse(JsonParser::parse(buildObjectWithKeys(65), value, error), "65 object members rejected",
             __FILE__, __LINE__);
  checkContains(error, "too many members", __FILE__, __LINE__);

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
  checkFalse(BridgeValidator::validateUrl("https://bad_host.example/x", error),
             "underscore in host", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("https://bad%20host.example/x", error),
             "percent in host", __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("https://bad~host.example/x", error),
             "tilde in host", __FILE__, __LINE__);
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

  checkTrue(BridgeValidator::parseRequest(
                "{\"cmd\":\"ask\",\"title\":\"t\",\"session\":\"work\"}", request, error),
            "ask carries the calling session", __FILE__, __LINE__);
  checkTrue(request.hasSession, "ask has session", __FILE__, __LINE__);
  checkEqualString(request.session, "work", "ask session value", __FILE__, __LINE__);
  checkTrue(BridgeValidator::parseRequest("{\"cmd\":\"ask\",\"title\":\"t\"}", request, error),
            "ask without a session is still accepted", __FILE__, __LINE__);
  checkFalse(request.hasSession, "ask without a session reports none", __FILE__, __LINE__);
  checkTrue(BridgeValidator::parseRequest(
                "{\"cmd\":\"ask\",\"title\":\"t\",\"session\":\"\"}", request, error),
            "ask with an empty session is accepted as unset", __FILE__, __LINE__);
  checkFalse(request.hasSession, "an empty session is treated as unset", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"session\":\"bad name\"}", request,
                 error),
             "ask rejects an invalid session name", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"session\":\"-lead\"}", request,
                 error),
             "ask rejects a session name starting with a dash", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"session\":\"" +
                     repeatString('s', 33) + "\"}",
                 request, error),
             "ask rejects an over-long session name", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 "{\"cmd\":\"ask\",\"title\":\"t\",\"session\":7}", request, error),
             "ask rejects a non-string session", __FILE__, __LINE__);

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

  checkTrue(BridgeValidator::parseRequest(
                "{\"cmd\":\"notify\",\"title\":\"caf\\u00e9 \\u65e5\\u672c\"}", request, error),
            "notify accepts valid utf-8", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"notify\",\"title\":\"a\\u0085b\"}", request,
                                           error),
             "notify rejects a C1 control", __FILE__, __LINE__);
  checkContains(error, "bidi", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest("{\"cmd\":\"notify\",\"title\":\"a\\u009fb\"}", request,
                                           error),
             "notify rejects the last C1 control", __FILE__, __LINE__);
  for (const char* escape : {"\\u202a", "\\u202e", "\\u2066", "\\u2069"}) {
    const std::string payload =
        std::string("{\"cmd\":\"notify\",\"title\":\"a") + escape + "b\"}";
    checkFalse(BridgeValidator::parseRequest(payload, request, error),
               "notify rejects a bidi override or isolate", __FILE__, __LINE__);
  }
  checkTrue(BridgeValidator::parseRequest("{\"cmd\":\"notify\",\"title\":\"a\\u200eb\"}", request,
                                          error),
            "notify still accepts a plain left-to-right mark", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(std::string("{\"cmd\":\"notify\",\"title\":\"a\xC3\"}"),
                                           request, error),
             "notify rejects a truncated utf-8 sequence", __FILE__, __LINE__);
  checkContains(error, "UTF-8", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 std::string("{\"cmd\":\"notify\",\"title\":\"a\xC0\xAF" "b\"}"), request, error),
             "notify rejects an overlong utf-8 sequence", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 std::string("{\"cmd\":\"notify\",\"title\":\"a\xED\xA0\x80\"}"), request, error),
             "notify rejects a utf-8 encoded surrogate", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseRequest(
                 std::string("{\"cmd\":\"notify\",\"title\":\"a\x80\x80\"}"), request, error),
             "notify rejects a stray continuation byte", __FILE__, __LINE__);

  checkFalse(BridgeValidator::parseSyncContext(
                 "{\"content\":\"before <!-- pockd-context:start --> after\"}", contextText, error),
             "sync context rejects the start marker", __FILE__, __LINE__);
  checkContains(error, "marker", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseSyncContext(
                 "{\"content\":\"before <!-- pockd-context:end --> after\"}", contextText, error),
             "sync context rejects the end marker", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseSyncContext(
                 "{\"content\":\"before <!-- pockd-context:off --> after\"}", contextText, error),
             "sync context rejects the opt-out marker", __FILE__, __LINE__);
  checkContains(error, "marker", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseSyncContext("{\"content\":\"a\\u202eb\"}", contextText, error),
             "sync context rejects a bidi override", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseSyncContext(std::string("{\"content\":\"a\xC3\"}"), contextText,
                                               error),
             "sync context rejects invalid utf-8", __FILE__, __LINE__);
  checkTrue(BridgeValidator::parseSyncContext("{\"content\":\"caf\\u00e9\\nnext\"}", contextText,
                                              error),
            "sync context accepts valid utf-8", __FILE__, __LINE__);

  checkFalse(BridgeValidator::validateUrl("http://host:0/x", error), "port zero rejected", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://host:65536/x", error), "port overflow rejected",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://host:80x/x", error), "non numeric port rejected",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://host:/x", error), "empty port rejected", __FILE__,
             __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://host:80:90/x", error), "double port rejected",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://-host/x", error), "leading hyphen host rejected",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://ho..st/x", error), "empty label rejected",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::validateUrl("http://[zzzz]/x", error), "bad ipv6 literal rejected",
             __FILE__, __LINE__);
  checkTrue(BridgeValidator::validateUrl("http://host:65535/x", error), "max port accepted",
            __FILE__, __LINE__);
  checkTrue(BridgeValidator::validateUrl("https://sub.example.co.uk/x", error),
            "multi label host accepted", __FILE__, __LINE__);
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

  pockd::ContainerRuntime::LiveSession live;
  checkTrue(pockd::ContainerRuntime::parseLiveSessionLine("work 1796947217", live),
            "a session line with an activity stamp parses", __FILE__, __LINE__);
  checkEqualString(live.name, "work", "the session name is taken from the first field", __FILE__,
                   __LINE__);
  checkEqualInt(static_cast<long long>(live.activityEpochSeconds), 1796947217,
                "the activity stamp is parsed", __FILE__, __LINE__);
  checkTrue(pockd::ContainerRuntime::parseLiveSessionLine("main", live),
            "a legacy session line without a stamp still parses", __FILE__, __LINE__);
  checkEqualString(live.name, "main", "the legacy session name parses", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(live.activityEpochSeconds), 0,
                "a missing stamp reports zero", __FILE__, __LINE__);
  checkTrue(pockd::ContainerRuntime::parseLiveSessionLine("main 1796947217\r", live),
            "a crlf session line parses", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(live.activityEpochSeconds), 1796947217,
                "the stamp survives a trailing carriage return", __FILE__, __LINE__);
  checkTrue(pockd::ContainerRuntime::parseLiveSessionLine("main notanumber", live),
            "a non-numeric stamp does not drop the session", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(live.activityEpochSeconds), 0,
                "a non-numeric stamp reports zero", __FILE__, __LINE__);
  checkTrue(pockd::ContainerRuntime::parseLiveSessionLine(
                "main 99999999999999999999999", live),
            "an absurd stamp does not drop the session", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(live.activityEpochSeconds), 0,
                "an absurd stamp reports zero", __FILE__, __LINE__);
  checkTrue(pockd::ContainerRuntime::parseLiveSessionLine("main 9999999999999", live),
            "a stamp past the digit cap does not drop the session", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(live.activityEpochSeconds), 0,
                "a stamp past the digit cap reports zero", __FILE__, __LINE__);
  checkTrue(pockd::ContainerRuntime::parseLiveSessionLine("main 999999999999", live),
            "a stamp at the digit cap parses", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(live.activityEpochSeconds), 999999999999LL,
                "a stamp at the digit cap keeps its value", __FILE__, __LINE__);
  checkFalse(pockd::ContainerRuntime::parseLiveSessionLine("bad;name 1", live),
             "an invalid session name is refused", __FILE__, __LINE__);
  checkFalse(pockd::ContainerRuntime::parseLiveSessionLine("", live),
             "an empty session line is refused", __FILE__, __LINE__);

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

  pockd::LineReader strictFirst(8);
  checkFalse(strictFirst.append("0123456789\n", 11), "an oversize completed line is rejected",
             __FILE__, __LINE__);
  pockd::LineReader strictLater(8);
  checkTrue(strictLater.append("short\n", 6), "a short line is accepted", __FILE__, __LINE__);
  checkFalse(strictLater.append("0123456789abc\n", 14), "an oversize later line is rejected",
             __FILE__, __LINE__);
  pockd::LineReader strictHidden(8);
  checkFalse(strictHidden.append("0123456789\nok", 13),
             "an oversize line hidden before a short tail is rejected", __FILE__, __LINE__);
  pockd::LineReader strictExact(8);
  checkTrue(strictExact.append("01234567\n", 9), "a line of exactly the limit is accepted",
            __FILE__, __LINE__);
  pockd::LineReader strictSplit(8);
  checkTrue(strictSplit.append("0123", 4), "a partial line below the limit is accepted", __FILE__,
            __LINE__);
  checkFalse(strictSplit.append("456789\n", 7), "a split line over the limit is rejected", __FILE__,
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

  checkTrue(DnsSync::isValidZoneId("wlan0"), "zone id wlan0", __FILE__, __LINE__);
  checkTrue(DnsSync::isValidZoneId("eth_0.1-2"), "zone id charset", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidZoneId(""), "empty zone id", __FILE__, __LINE__);
  checkTrue(DnsSync::isValidZoneId(repeatString('a', 15)), "15 byte zone id", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidZoneId(repeatString('a', 16)), "16 byte zone id", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidZoneId("wlan 0"), "zone id with space", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidZoneId("../etc"), "zone id with traversal", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("fe80::1%wlan0;id"), "ipv6 zone command injection", __FILE__,
             __LINE__);
  checkFalse(DnsSync::isValidIpv6("fe80::1%wlan0 extra"), "ipv6 zone with space", __FILE__,
             __LINE__);
  checkFalse(DnsSync::isValidIpv6("fe80::1%/etc/passwd"), "ipv6 zone with slash", __FILE__,
             __LINE__);
  checkFalse(DnsSync::isValidIpv6("fe80::1%\nnameserver 1.2.3.4"), "ipv6 zone with newline",
             __FILE__, __LINE__);
  checkFalse(DnsSync::isValidIpv6("fe80::1%" + repeatString('z', 16)), "ipv6 zone too long",
             __FILE__, __LINE__);
  checkTrue(DnsSync::isValidIpv6("fe80::1%eth0"), "ipv6 zone still accepted", __FILE__, __LINE__);
  checkFalse(DnsSync::isValidAddress("fe80::1%wlan0;id"), "injected zone is not a valid address",
             __FILE__, __LINE__);

  using pockd::ContainerRuntime;
  std::vector<std::string> candidates =
      ContainerRuntime::buildDnsCandidateList({"103.5.140.7"}, {"9.9.9.9"});
  checkEqualInt(static_cast<long long>(candidates.size()), 2, "explicit plus system servers",
                __FILE__, __LINE__);
  checkEqualString(candidates[0], "103.5.140.7", "explicit server first", __FILE__, __LINE__);
  bool paddedWithPublicResolver = false;
  for (const std::string& candidate : candidates) {
    if (candidate == DnsSync::kFallbackPrimary || candidate == DnsSync::kFallbackSecondary) {
      paddedWithPublicResolver = true;
    }
  }
  checkFalse(paddedWithPublicResolver, "explicit servers are not padded with public resolvers",
             __FILE__, __LINE__);
  checkEqualString(DnsSync::formatResolvConf(candidates),
                   "nameserver 103.5.140.7\nnameserver 9.9.9.9\noptions timeout:1 attempts:2\n",
                   "explicit resolv conf has no forced fallback", __FILE__, __LINE__);

  candidates = ContainerRuntime::buildDnsCandidateList({}, {});
  checkEqualInt(static_cast<long long>(candidates.size()), 2, "fallback pair when nothing is known",
                __FILE__, __LINE__);
  checkEqualString(candidates[0], DnsSync::kFallbackPrimary, "fallback primary", __FILE__,
                   __LINE__);
  candidates = ContainerRuntime::buildDnsCandidateList({"bogus"}, {"also-bogus"});
  checkEqualString(candidates[0], DnsSync::kFallbackPrimary, "fallback when nothing is valid",
                   __FILE__, __LINE__);
  candidates = ContainerRuntime::buildDnsCandidateList({"fe80::1%wlan0;id"}, {});
  checkEqualString(candidates[0], DnsSync::kFallbackPrimary,
                   "an injected zone id never reaches resolv.conf", __FILE__, __LINE__);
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
  checkEqualString(entries[0].data, "errors=remount-ro",
                   "ext4 rootfs remounts read-only on error", __FILE__, __LINE__);
  checkTrue(entries[0].noDev, "ext4 rootfs is nodev", __FILE__, __LINE__);
  checkTrue(entries[0].noAtime, "ext4 rootfs is noatime", __FILE__, __LINE__);
  checkTrue(entries[7].noExec, "the bridge runtime directory is noexec", __FILE__, __LINE__);
  checkTrue(entries[7].noSuid && entries[7].noDev, "the bridge runtime directory is nosuid nodev",
            __FILE__, __LINE__);
  checkTrue(directoryEntries[0].data.empty(), "a directory rootfs carries no ext4 options",
            __FILE__, __LINE__);
  checkEqualString(pockd::kExt4RootfsOptions, "errors=remount-ro", "ext4 option constant",
                   __FILE__, __LINE__);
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

std::string nulJoin(const std::vector<std::string>& parts) {
  std::string out;
  for (const std::string& part : parts) {
    out.append(part);
    out.push_back('\0');
  }
  return out;
}

struct FakeUsbDevice {
  std::string sysname;
  std::string vid = "1a86";
  std::string pid = "7523";
  unsigned int busnum = 1;
  unsigned int devnum = 2;
  std::string deviceClass = "ff";
  std::string deviceSubClass = "00";
  std::string manufacturer;
  std::string product;
  std::string serial;
  std::string driver;
  bool hasInterface = true;
  std::string interfaceClass = "ff";
  std::string interfaceSubClass = "00";
  std::string interfaceProtocol = "00";
  std::string interfaceDriver;
  std::vector<std::string> ttyNames;
  bool ttyUnderTtyDirectory = false;
};

bool writeFakeAttribute(const std::string& directory, const char* name,
                        const std::string& value) {
  return writeTextFile(directory + "/" + name, value + "\n", 0644);
}

std::string fakeUeventBlob(unsigned int majorNumber, unsigned int minorNumber,
                           const std::string& devname, const std::string& devpath) {
  return "MAJOR=" + std::to_string(majorNumber) + "\nMINOR=" + std::to_string(minorNumber) +
         "\nDEVNAME=" + devname + "\nDEVPATH=" + devpath;
}

bool createFakeTty(const std::string& parentDirectory, const std::string& name,
                   unsigned int majorNumber, unsigned int minorNumber) {
  const std::string ttyDirectory = parentDirectory + "/" + name;
  if (!pockd::ensureDirectory(ttyDirectory, 0755)) {
    return false;
  }
  return writeFakeAttribute(ttyDirectory, "dev",
                            std::to_string(majorNumber) + ":" + std::to_string(minorNumber)) &&
         writeFakeAttribute(ttyDirectory, "uevent",
                            fakeUeventBlob(majorNumber, minorNumber, name, "/class/tty/" + name));
}

bool createFakeUsbDevice(const std::string& sysRoot, const FakeUsbDevice& spec,
                         unsigned int nodeMajor, unsigned int nodeMinor, unsigned int ttyMajor,
                         unsigned int ttyMinor) {
  const std::string devicesDirectory = sysRoot + "/bus/usb/devices";
  const std::string deviceDirectory = sysRoot + "/devices/fake/" + spec.sysname;
  if (!pockd::ensureDirectory(deviceDirectory, 0755)) {
    return false;
  }
  const std::string devpath = "/devices/fake/" + spec.sysname;
  bool ok = writeFakeAttribute(deviceDirectory, "idVendor", spec.vid) &&
            writeFakeAttribute(deviceDirectory, "idProduct", spec.pid) &&
            writeFakeAttribute(deviceDirectory, "busnum", std::to_string(spec.busnum)) &&
            writeFakeAttribute(deviceDirectory, "devnum", std::to_string(spec.devnum)) &&
            writeFakeAttribute(deviceDirectory, "bDeviceClass", spec.deviceClass) &&
            writeFakeAttribute(deviceDirectory, "bDeviceSubClass", spec.deviceSubClass) &&
            writeFakeAttribute(deviceDirectory, "bDeviceProtocol", "00") &&
            writeFakeAttribute(deviceDirectory, "speed", "12") &&
            writeFakeAttribute(
                deviceDirectory, "uevent",
                fakeUeventBlob(nodeMajor, nodeMinor,
                               "bus/usb/" + pockd::UsbPolicy::paddedTriple(spec.busnum) + "/" +
                                   pockd::UsbPolicy::paddedTriple(spec.devnum),
                               devpath));
  if (ok && !spec.manufacturer.empty()) {
    ok = writeFakeAttribute(deviceDirectory, "manufacturer", spec.manufacturer);
  }
  if (ok && !spec.product.empty()) {
    ok = writeFakeAttribute(deviceDirectory, "product", spec.product);
  }
  if (ok && !spec.serial.empty()) {
    ok = writeFakeAttribute(deviceDirectory, "serial", spec.serial);
  }
  if (ok && !spec.driver.empty()) {
    ok = ::symlink(("../../../bus/usb/drivers/" + spec.driver).c_str(),
                   (deviceDirectory + "/driver").c_str()) == 0;
  }
  if (ok && spec.hasInterface) {
    const std::string interfaceDirectory = deviceDirectory + "/" + spec.sysname + ":1.0";
    ok = pockd::ensureDirectory(interfaceDirectory, 0755) &&
         writeFakeAttribute(interfaceDirectory, "bInterfaceClass", spec.interfaceClass) &&
         writeFakeAttribute(interfaceDirectory, "bInterfaceSubClass", spec.interfaceSubClass) &&
         writeFakeAttribute(interfaceDirectory, "bInterfaceProtocol", spec.interfaceProtocol);
    if (ok && !spec.interfaceDriver.empty()) {
      ok = ::symlink(("../../../../bus/usb/drivers/" + spec.interfaceDriver).c_str(),
                     (interfaceDirectory + "/driver").c_str()) == 0;
    }
    if (ok && !spec.ttyNames.empty()) {
      std::string ttyParent = interfaceDirectory;
      if (spec.ttyUnderTtyDirectory) {
        ttyParent = interfaceDirectory + "/tty";
        ok = pockd::ensureDirectory(ttyParent, 0755);
      }
      unsigned int offset = 0;
      for (const std::string& name : spec.ttyNames) {
        if (!ok) {
          break;
        }
        ok = createFakeTty(ttyParent, name, ttyMajor, ttyMinor + offset);
        offset += 1;
      }
    }
  }
  if (!ok) {
    return false;
  }
  return ::symlink(("../../../devices/fake/" + spec.sysname).c_str(),
                   (devicesDirectory + "/" + spec.sysname).c_str()) == 0;
}

bool buildFakeUsbTree(const std::string& sysRoot, unsigned int nodeMajor, unsigned int nodeMinor,
                      unsigned int ttyMajor, unsigned int ttyMinor,
                      std::size_t extraSerialDevices) {
  if (!pockd::ensureDirectory(sysRoot + "/bus/usb/devices", 0755) ||
      !pockd::ensureDirectory(sysRoot + "/devices/fake", 0755)) {
    return false;
  }
  FakeUsbDevice rootHub;
  rootHub.sysname = "usb1";
  rootHub.vid = "1d6b";
  rootHub.pid = "0002";
  rootHub.busnum = 1;
  rootHub.devnum = 1;
  rootHub.deviceClass = "09";
  rootHub.hasInterface = false;

  FakeUsbDevice serial;
  serial.sysname = "1-1";
  serial.vid = "1a86";
  serial.pid = "7523";
  serial.devnum = 9;
  serial.deviceClass = "ff";
  serial.product = "USB Serial";
  serial.driver = "usb";
  serial.interfaceClass = "ff";
  serial.interfaceDriver = "ch341";
  serial.ttyNames = {"ttyUSB0"};

  FakeUsbDevice storage;
  storage.sysname = "1-2";
  storage.vid = "0781";
  storage.pid = "5583";
  storage.devnum = 10;
  storage.deviceClass = "00";
  storage.interfaceClass = "08";
  storage.interfaceSubClass = "06";
  storage.interfaceProtocol = "50";
  storage.interfaceDriver = "usb-storage";

  FakeUsbDevice probe;
  probe.sysname = "1-3";
  probe.vid = "0483";
  probe.pid = "374b";
  probe.devnum = 11;
  probe.deviceClass = "ff";
  probe.product = std::string(4096, 'p');
  probe.interfaceClass = "ff";

  FakeUsbDevice keyboard;
  keyboard.sysname = "1-4";
  keyboard.vid = "046d";
  keyboard.pid = "c31c";
  keyboard.devnum = 12;
  keyboard.deviceClass = "00";
  keyboard.interfaceClass = "03";
  keyboard.interfaceSubClass = "01";
  keyboard.interfaceProtocol = "01";
  keyboard.interfaceDriver = "usbhid";

  if (!createFakeUsbDevice(sysRoot, rootHub, nodeMajor, nodeMinor, ttyMajor, ttyMinor) ||
      !createFakeUsbDevice(sysRoot, serial, nodeMajor, nodeMinor, ttyMajor, ttyMinor) ||
      !createFakeUsbDevice(sysRoot, storage, nodeMajor, nodeMinor, ttyMajor, ttyMinor) ||
      !createFakeUsbDevice(sysRoot, probe, nodeMajor, nodeMinor, ttyMajor, ttyMinor) ||
      !createFakeUsbDevice(sysRoot, keyboard, nodeMajor, nodeMinor, ttyMajor, ttyMinor)) {
    return false;
  }
  for (std::size_t index = 0; index < extraSerialDevices; ++index) {
    FakeUsbDevice extra = serial;
    extra.sysname = "1-" + std::to_string(10 + index);
    extra.devnum = static_cast<unsigned int>(20 + index);
    extra.ttyNames = {"ttyUSB" + std::to_string(10 + index)};
    if (!createFakeUsbDevice(sysRoot, extra, nodeMajor, nodeMinor, ttyMajor, ttyMinor)) {
      return false;
    }
  }
  return true;
}

struct LiveFixture {
  std::string workDir;
  std::string tokenPath;
  std::string bridgePath;
  std::string resolvPath;
  std::string contextHome;
  std::string imagePath;
  std::string usbSysRoot;
  std::unique_ptr<pockd::Daemon> daemon;
  std::thread worker;
  int port = 0;
};

bool configureFakeUsbRoots(pockd::RuntimeConfig& runtime, const std::string& sysRoot,
                           std::size_t extraSerialDevices) {
  struct stat devNull {};
  if (::stat("/dev/null", &devNull) != 0 || !S_ISCHR(devNull.st_mode)) {
    return false;
  }
  const auto nodeMajor = static_cast<unsigned int>(major(devNull.st_rdev));
  const auto nodeMinor = static_cast<unsigned int>(minor(devNull.st_rdev));
  if (!buildFakeUsbTree(sysRoot, nodeMajor, nodeMinor, nodeMajor, nodeMinor,
                        extraSerialDevices)) {
    return false;
  }
  runtime.usbSysfsRoot = sysRoot;
  runtime.usbDevRoot = "/dev";
  runtime.usbEnforceSysfsMagic = false;
  runtime.usbTestNodePath = "/dev/null";
  runtime.usbTestNodeMajor = nodeMajor;
  return true;
}

bool createSparseFile(const std::string& path, std::uint64_t bytes) {
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    return false;
  }
  const bool ok = ::ftruncate(fd, static_cast<off_t>(bytes)) == 0;
  ::close(fd);
  return ok;
}

bool startLiveDaemon(LiveFixture& fixture) {
  fixture.workDir = makeTemporaryDirectory();
  fixture.tokenPath = fixture.workDir + "/token";
  fixture.bridgePath = fixture.workDir + "/bridge.sock";
  fixture.resolvPath = fixture.workDir + "/resolv.conf";
  fixture.contextHome = fixture.workDir + "/home";
  fixture.imagePath = fixture.workDir + "/rootfs.img";
  fixture.usbSysRoot = fixture.workDir + "/fake-sys";
  if (!writeTextFile(fixture.tokenPath, std::string(kTestToken) + "\n", 0600)) {
    return false;
  }
  if (!createSparseFile(fixture.imagePath, 4ull * 1024ull * 1024ull)) {
    return false;
  }
  const std::string mockE2fsck = fixture.workDir + "/mock-e2fsck";
  const std::string mockResize2fs = fixture.workDir + "/mock-resize2fs";
  if (!writeTextFile(mockE2fsck, "#!/bin/sh\nprintf 'pockd mock fsck clean\\n'\nexit 0\n", 0755) ||
      !writeTextFile(mockResize2fs, "#!/bin/sh\nexit 0\n", 0755)) {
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
  config.runtime.mount.rootfsPath = fixture.imagePath;
  config.runtime.mount.runtimeHostPath = fixture.workDir;
  config.runtime.mount.mountShared = false;
  config.runtime.e2fsckPath = mockE2fsck;
  config.runtime.resize2fsPath = mockResize2fs;
  config.authTimeoutMilliseconds = 1500;
  if (!configureFakeUsbRoots(config.runtime, fixture.usbSysRoot, 12)) {
    std::fprintf(stderr, "FATAL cannot build the fake usb tree\n");
    return false;
  }

  fixture.daemon = std::make_unique<pockd::Daemon>(config);
  std::string error;
  if (!fixture.daemon->initialize(error)) {
    std::fprintf(stderr, "FATAL daemon initialize failed: %s\n", error.c_str());
    return false;
  }
  fixture.port = fixture.daemon->boundTcpPort();
  fixture.worker = std::thread([&fixture]() { std::ignore = fixture.daemon->run(); });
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
                   "options timeout:1 attempts:2\n",
                   "resolv args content", __FILE__, __LINE__);

  checkTrue(client.send("SYNC_DNS not-an-ip\n") && client.readLine(response, 3000),
            "sync dns invalid", __FILE__, __LINE__);
  checkTrue(response.rfind("ERR ", 0) == 0, "sync dns invalid err", __FILE__, __LINE__);

  checkTrue(client.send("STATUS\n") && client.readLine(response, 3000), "status version", __FILE__,
            __LINE__);
  checkContains(response, std::string("\"version\":\"") + pockd::kDaemonVersion + "\"", __FILE__,
                __LINE__);
  checkContains(response, "\"allow_sudo\":true", __FILE__, __LINE__);
  checkContains(response, "\"uid\":6500", __FILE__, __LINE__);

  checkContains(response, "\"fsck_status\":\"none\"", __FILE__, __LINE__);
  checkContains(response, "\"direct_io\":false", __FILE__, __LINE__);
  checkContains(response, "\"pid_ns\":false", __FILE__, __LINE__);
  pockd::JsonValue statusFields;
  checkTrue(pockd::JsonParser::parse(response.substr(3), statusFields, jsonError),
            "status json with isolation fields", __FILE__, __LINE__);
  for (const char* key : {"pid_ns", "ipc_ns", "uts_ns", "hidepid", "direct_io", "fsck_status"}) {
    checkTrue(statusFields.hasKey(key), (std::string("status has ") + key).c_str(), __FILE__,
              __LINE__);
  }

  checkTrue(client.send("SET_SUDO off\n") && client.readLine(response, 3000), "set sudo off",
            __FILE__, __LINE__);
  checkEqualString(response,
                   "OK {\"allow_sudo\":false,\"active_allow_sudo\":true,"
                   "\"restart_required\":false}",
                   "set sudo off reply", __FILE__, __LINE__);
  checkTrue(client.send("SET_SUDO on\n") && client.readLine(response, 3000), "set sudo on",
            __FILE__, __LINE__);
  checkEqualString(response,
                   "OK {\"allow_sudo\":true,\"active_allow_sudo\":true,"
                   "\"restart_required\":false}",
                   "set sudo on reply", __FILE__, __LINE__);

  checkTrue(client.send("SYNC_CONTEXT {\"content\":\"# pockd\\nUse ask-android\"}\n") &&
                client.readLine(response, 3000),
            "sync context", __FILE__, __LINE__);
  checkEqualString(response, "OK", "sync context ok", __FILE__, __LINE__);
  for (const char* rel : {"/.config/pockd/agent-context.md", "/.claude/CLAUDE.md",
                          "/.gemini/GEMINI.md", "/.gemini/config/GEMINI.md",
                          "/.codex/AGENTS.md", "/AGENTS.md"}) {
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

  checkTrue(client.send("PROBE_KITS extra\n") && client.readLine(response, 3000),
            "probe kits with an argument", __FILE__, __LINE__);
  checkEqualString(response, "ERR PROBE_KITS takes no argument", "probe kits argument reply",
                   __FILE__, __LINE__);
  checkTrue(client.send("PROBE_KITS\n") && client.readLine(response, 3000), "probe kits host-pty",
            __FILE__, __LINE__);
  checkEqualString(response, "ERR kits are not available in host-pty mode",
                   "probe kits host-pty reply", __FILE__, __LINE__);
  checkTrue(client.send("STATUS\n") && client.readLine(response, 3000),
            "the control connection survives PROBE_KITS", __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "status still answers after PROBE_KITS", __FILE__,
            __LINE__);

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

void testHandoffValidator() {
  gCurrentTest = "HandoffValidator";
  using pockd::HandoffValidator;
  using pockd::HandoffWriteRequest;

  const std::string goodId = "7f3a9c1e04b25d68";
  checkTrue(HandoffValidator::isValidId(goodId), "16 lower hex id", __FILE__, __LINE__);
  checkFalse(HandoffValidator::isValidId(goodId.substr(0, 15)), "15 char id", __FILE__, __LINE__);
  checkFalse(HandoffValidator::isValidId(goodId + "0"), "17 char id", __FILE__, __LINE__);
  checkFalse(HandoffValidator::isValidId("7F3A9C1E04B25D68"), "uppercase hex id", __FILE__,
             __LINE__);
  checkFalse(HandoffValidator::isValidId("../7f3a9c1e04b2"), "traversal id", __FILE__, __LINE__);
  checkFalse(HandoffValidator::isValidId("7f3a9c1e04b25d6g"), "non hex id", __FILE__, __LINE__);
  checkFalse(HandoffValidator::isValidId(""), "empty id", __FILE__, __LINE__);

  HandoffWriteRequest request;
  std::string error;
  checkTrue(HandoffValidator::parseWrite(goodId + " brief 1842", request, error),
            "parse brief write", __FILE__, __LINE__);
  checkEqualString(request.fileName, goodId + ".json", "brief file name", __FILE__, __LINE__);
  checkEqualInt(request.size, 1842, "brief size", __FILE__, __LINE__);
  checkTrue(HandoffValidator::parseWrite(goodId + " bundle 8388608", request, error),
            "parse bundle write at the cap", __FILE__, __LINE__);
  checkEqualString(request.fileName, goodId + ".pkdz", "bundle file name", __FILE__, __LINE__);

  checkFalse(HandoffValidator::parseWrite(goodId + " brief", request, error), "missing size",
             __FILE__, __LINE__);
  checkContains(error, "expected HANDOFF_WRITE", __FILE__, __LINE__);
  checkFalse(HandoffValidator::parseWrite(goodId + " brief 1 extra", request, error),
             "trailing word", __FILE__, __LINE__);
  checkFalse(HandoffValidator::parseWrite(goodId + " transcript 10", request, error),
             "unknown kind", __FILE__, __LINE__);
  checkContains(error, "brief or bundle", __FILE__, __LINE__);
  checkFalse(HandoffValidator::parseWrite(goodId + " brief 0", request, error), "zero size",
             __FILE__, __LINE__);
  checkFalse(HandoffValidator::parseWrite(goodId + " brief 65537", request, error),
             "brief over the cap", __FILE__, __LINE__);
  checkFalse(HandoffValidator::parseWrite(goodId + " bundle 8388609", request, error),
             "bundle over the cap", __FILE__, __LINE__);
  checkFalse(HandoffValidator::parseWrite(goodId + " brief twelve", request, error),
             "non numeric size", __FILE__, __LINE__);
  checkFalse(HandoffValidator::parseWrite("7F3A9C1E04B25D68 brief 10", request, error),
             "uppercase id refused", __FILE__, __LINE__);
  checkContains(error, "lower-case hex", __FILE__, __LINE__);

  checkTrue(HandoffValidator::validateShowQrPayload("PKD1:ABC123 $%*+-./:XYZ", error),
            "base45 payload", __FILE__, __LINE__);
  checkFalse(HandoffValidator::validateShowQrPayload("PKD1:abc123abc123abc", error),
            "lowercase leaves base45", __FILE__, __LINE__);
  checkContains(error, "base45", __FILE__, __LINE__);
  checkTrue(HandoffValidator::validateShowQrPayload("PKD1B:aZ09-_aZ09-_aZ09", error),
            "base64url payload", __FILE__, __LINE__);
  checkFalse(HandoffValidator::validateShowQrPayload("PKD1B:aZ09-_aZ09+/aZ0", error),
            "standard base64 leaves base64url", __FILE__, __LINE__);
  checkTrue(HandoffValidator::validateShowQrPayload(
                "pockd-handoff://v1/bundle?r=get&ip=10.0.0.2&port=5&k=ff", error),
            "pointer payload", __FILE__, __LINE__);
  checkFalse(HandoffValidator::validateShowQrPayload(
                 "pockd-handoff://v1/bundle?r=get&ip=10.0.0.2&port=5&k=f f", error),
             "pointer with a space", __FILE__, __LINE__);
  checkFalse(HandoffValidator::validateShowQrPayload(
                 "pockd-handoff://v1/bundle?r=get&ip=10.0.0.2&x=`id`&k=ff", error),
             "pointer with a backtick", __FILE__, __LINE__);
  checkFalse(HandoffValidator::validateShowQrPayload("PKDK1:ABCDEFGHIJKLMNOP", error),
            "a pairing payload is never beamed from the container", __FILE__, __LINE__);
  checkFalse(HandoffValidator::validateShowQrPayload("PKD1:ABCDEFGHIJ", error),
             "15 byte payload", __FILE__, __LINE__);
  checkContains(error, "at least 16", __FILE__, __LINE__);
  checkFalse(HandoffValidator::validateShowQrPayload("PKD1:" + repeatString('A', 2796), error),
             "2801 byte payload", __FILE__, __LINE__);
  checkContains(error, "exceeds 2800", __FILE__, __LINE__);
  checkTrue(HandoffValidator::validateShowQrPayload("PKD1:" + repeatString('A', 2795), error),
            "2800 byte payload", __FILE__, __LINE__);
  checkFalse(HandoffValidator::validateShowQrPayload(
                 std::string("pockd-handoff://v1/bundle?k=") + repeatString('a', 500), error),
             "pointer above 512 bytes", __FILE__, __LINE__);

  pockd::BridgeRequest bridge;
  checkTrue(pockd::BridgeValidator::parseRequest(
                "{\"cmd\":\"show_qr\",\"mode\":\"brief\",\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\","
                "\"title\":\"pockd to mac\",\"expires_sec\":60}",
                bridge, error),
            "show_qr request", __FILE__, __LINE__);
  checkTrue(bridge.command == pockd::BridgeCommand::kShowQr, "show_qr command", __FILE__,
            __LINE__);
  checkEqualString(bridge.qrMode, "brief", "show_qr mode", __FILE__, __LINE__);
  checkEqualInt(bridge.qrExpiresSeconds, 60, "show_qr expiry", __FILE__, __LINE__);
  checkEqualString(pockd::BridgeValidator::commandName(pockd::BridgeCommand::kShowQr), "show_qr",
                   "show_qr command name", __FILE__, __LINE__);

  checkTrue(pockd::BridgeValidator::parseRequest(
                "{\"cmd\":\"show_qr\",\"mode\":\"bundle\","
                "\"payload\":\"PKD1B:aaaaaaaaaaaaaaaa\"}",
                bridge, error),
            "show_qr without optional fields", __FILE__, __LINE__);
  checkEqualInt(bridge.qrExpiresSeconds, pockd::kDefaultShowQrExpiresSeconds,
                "show_qr default expiry", __FILE__, __LINE__);

  checkFalse(pockd::BridgeValidator::parseRequest(
                 "{\"cmd\":\"show_qr\",\"mode\":\"pair\",\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\"}",
                 bridge, error),
             "show_qr bad mode", __FILE__, __LINE__);
  checkContains(error, "brief or bundle", __FILE__, __LINE__);
  checkFalse(pockd::BridgeValidator::parseRequest(
                 "{\"cmd\":\"show_qr\",\"mode\":\"brief\"}", bridge, error),
             "show_qr without payload", __FILE__, __LINE__);
  checkFalse(pockd::BridgeValidator::parseRequest(
                 "{\"cmd\":\"show_qr\",\"mode\":\"brief\",\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\","
                 "\"cmdline\":\"sh\"}",
                 bridge, error),
             "show_qr unknown field", __FILE__, __LINE__);
  checkContains(error, "unexpected field cmdline", __FILE__, __LINE__);
  checkFalse(pockd::BridgeValidator::parseRequest(
                 "{\"cmd\":\"show_qr\",\"mode\":\"brief\",\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\","
                 "\"expires_sec\":0}",
                 bridge, error),
             "show_qr expiry below the floor", __FILE__, __LINE__);
  checkFalse(pockd::BridgeValidator::parseRequest(
                 "{\"cmd\":\"show_qr\",\"mode\":\"brief\",\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\","
                 "\"expires_sec\":301}",
                 bridge, error),
             "show_qr expiry above the ceiling", __FILE__, __LINE__);
  checkFalse(pockd::BridgeValidator::parseRequest(
                 "{\"cmd\":\"show_qr\",\"mode\":\"brief\",\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\","
                 "\"expires_sec\":1.5}",
                 bridge, error),
             "show_qr fractional expiry", __FILE__, __LINE__);
  checkFalse(pockd::BridgeValidator::parseRequest(
                 "{\"cmd\":\"show_qr\",\"mode\":\"brief\",\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\","
                 "\"title\":\"spoof\\u202eyfeps\"}",
                 bridge, error),
             "show_qr bidi title", __FILE__, __LINE__);
}

void testHandoffWriteFile(const std::string& workDir) {
  gCurrentTest = "HandoffWriteFile";
  using pockd::ContainerRuntime;

  pockd::RuntimeConfig config;
  config.hostPtyMode = true;
  config.contextHomePath = workDir + "/handoff-home";
  checkTrue(pockd::ensureDirectory(config.contextHomePath, 0755), "create handoff home", __FILE__,
            __LINE__);
  ContainerRuntime runtime(config);
  std::string error;
  checkTrue(runtime.writeHandoffFile("7f3a9c1e04b25d68.json", "{\"v\":1}", error),
            "write a handoff brief", __FILE__, __LINE__);
  const std::string written =
      config.contextHomePath + "/.cache/pockd/handoff/7f3a9c1e04b25d68.json";
  struct stat info {};
  checkEqualInt(::lstat(written.c_str(), &info), 0, "handoff file exists", __FILE__, __LINE__);
  checkEqualInt(info.st_mode & 0777, 0600, "handoff file mode is 0600", __FILE__, __LINE__);
  struct stat dirInfo {};
  checkEqualInt(::stat((config.contextHomePath + "/.cache/pockd/handoff").c_str(), &dirInfo), 0,
                "handoff directory exists", __FILE__, __LINE__);
  checkEqualInt(dirInfo.st_mode & 0777, 0700, "handoff directory mode is 0700", __FILE__,
                __LINE__);
  std::string content;
  const int fd = ::open(written.c_str(), O_RDONLY);
  if (fd >= 0) {
    char buffer[64] = {0};
    const ssize_t received = ::read(fd, buffer, sizeof(buffer) - 1);
    ::close(fd);
    if (received > 0) {
      content.assign(buffer, static_cast<std::size_t>(received));
    }
  }
  checkEqualString(content, "{\"v\":1}", "handoff file content", __FILE__, __LINE__);

  checkFalse(runtime.writeHandoffFile("../escape.json", "x", error), "refuses a traversal name",
             __FILE__, __LINE__);
  checkFalse(runtime.writeHandoffFile("sub/escape.json", "x", error), "refuses a nested name",
             __FILE__, __LINE__);
  checkFalse(runtime.writeHandoffFile("", "x", error), "refuses an empty name", __FILE__,
             __LINE__);

  const std::string victim = workDir + "/handoff-victim.txt";
  checkTrue(writeTextFile(victim, "intact\n", 0600), "write the symlink victim", __FILE__,
            __LINE__);
  checkEqualInt(::symlink(victim.c_str(), (config.contextHomePath +
                                           "/.cache/pockd/handoff/aaaaaaaaaaaaaaaa.json").c_str()),
                0, "plant a symlink at the target file", __FILE__, __LINE__);
  checkFalse(runtime.writeHandoffFile("aaaaaaaaaaaaaaaa.json", "injected", error),
             "refuses to write through a symlinked target", __FILE__, __LINE__);
  std::string victimContent;
  const int victimFd = ::open(victim.c_str(), O_RDONLY);
  if (victimFd >= 0) {
    char buffer[64] = {0};
    const ssize_t received = ::read(victimFd, buffer, sizeof(buffer) - 1);
    ::close(victimFd);
    if (received > 0) {
      victimContent.assign(buffer, static_cast<std::size_t>(received));
    }
  }
  checkEqualString(victimContent, "intact\n", "the symlink victim is untouched", __FILE__,
                   __LINE__);

  pockd::RuntimeConfig dirConfig;
  dirConfig.hostPtyMode = true;
  dirConfig.contextHomePath = workDir + "/handoff-symlink-home";
  checkTrue(pockd::ensureDirectory(dirConfig.contextHomePath, 0755), "create symlink home",
            __FILE__, __LINE__);
  const std::string outside = workDir + "/handoff-outside";
  checkTrue(pockd::ensureDirectory(outside, 0755), "create the outside directory", __FILE__,
            __LINE__);
  checkEqualInt(::symlink(outside.c_str(), (dirConfig.contextHomePath + "/.cache").c_str()), 0,
                "plant a symlink at .cache", __FILE__, __LINE__);
  ContainerRuntime dirRuntime(dirConfig);
  checkFalse(dirRuntime.writeHandoffFile("7f3a9c1e04b25d68.json", "x", error),
             "refuses a symlinked .cache directory", __FILE__, __LINE__);
  checkContains(error, "refusing to traverse", __FILE__, __LINE__);
  checkTrue(::access((outside + "/pockd").c_str(), F_OK) != 0,
            "nothing was created outside the home", __FILE__, __LINE__);

  pockd::RuntimeConfig emptyConfig;
  emptyConfig.hostPtyMode = true;
  ContainerRuntime emptyRuntime(emptyConfig);
  checkFalse(emptyRuntime.writeHandoffFile("7f3a9c1e04b25d68.json", "x", error),
             "refuses host-pty mode without a context home", __FILE__, __LINE__);
  checkContains(error, "--context-home", __FILE__, __LINE__);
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

bool requestChallenge(StreamClient& client, int port, const std::string& clientNonce,
                      std::string& serverNonce, std::string& serverProof) {
  serverNonce.clear();
  serverProof.clear();
  if (!client.connectTcp(port)) {
    return false;
  }
  if (!client.send("AUTH_CHALLENGE " + clientNonce + "\n")) {
    return false;
  }
  std::string response;
  if (!client.readLine(response, 3000)) {
    return false;
  }
  const std::vector<std::string> words = pockd::splitWhitespace(response);
  if (words.size() != 3 || words[0] != "CHALLENGE") {
    return false;
  }
  serverNonce = words[1];
  serverProof = words[2];
  return true;
}

bool authenticateMutual(StreamClient& client, int port, std::string& response) {
  const std::string clientNonce = repeatString('c', 64);
  std::string serverNonce;
  std::string serverProof;
  if (!requestChallenge(client, port, clientNonce, serverNonce, serverProof)) {
    return false;
  }
  const std::string clientProof = pockd::TokenAuth::buildProof(
      kTestToken, pockd::kClientProofLabel, clientNonce, serverNonce);
  if (!client.send("AUTH_PROOF " + clientProof + "\n")) {
    return false;
  }
  return client.readLine(response, 3000);
}

std::size_t currentUsbRevision(StreamClient& client) {
  std::string response;
  if (!client.send("STATUS\n") || !client.readLine(response, 3000)) {
    return 0;
  }
  const std::size_t at = response.find("\"usb_revision\":");
  if (at == std::string::npos) {
    return 0;
  }
  return static_cast<std::size_t>(std::strtoull(response.c_str() + at + 15, nullptr, 10));
}

void testLiveMutualAuth(LiveFixture& fixture) {
  gCurrentTest = "MutualAuth";
  const std::string clientNonce = repeatString('a', 64);
  std::string response;

  StreamClient client;
  std::string serverNonce;
  std::string serverProof;
  checkTrue(requestChallenge(client, fixture.port, clientNonce, serverNonce, serverProof),
            "daemon answers AUTH_CHALLENGE", __FILE__, __LINE__);
  checkTrue(pockd::TokenAuth::isValidHexToken(serverNonce), "server nonce is 64 hex", __FILE__,
            __LINE__);
  checkTrue(pockd::TokenAuth::isValidHexToken(serverProof), "server proof is 64 hex", __FILE__,
            __LINE__);
  checkEqualString(serverProof,
                   pockd::TokenAuth::buildProof(kTestToken, pockd::kServerProofLabel, clientNonce,
                                                serverNonce),
                   "server proves it holds the token", __FILE__, __LINE__);
  checkFalse(serverProof == pockd::TokenAuth::buildProof(repeatString('b', 64),
                                                         pockd::kServerProofLabel, clientNonce,
                                                         serverNonce),
             "a spoofed server proof does not verify", __FILE__, __LINE__);
  const std::string clientProof = pockd::TokenAuth::buildProof(
      kTestToken, pockd::kClientProofLabel, clientNonce, serverNonce);
  checkTrue(client.send("AUTH_PROOF " + clientProof + "\n") && client.readLine(response, 3000),
            "send client proof", __FILE__, __LINE__);
  checkEqualString(response, "OK", "mutual auth accepted", __FILE__, __LINE__);
  checkTrue(client.send("PING\n") && client.readLine(response, 3000), "ping after mutual auth",
            __FILE__, __LINE__);
  checkEqualString(response, "PONG", "mutual auth session works", __FILE__, __LINE__);
  checkTrue(client.send("STATUS\n") && client.readLine(response, 3000), "status after mutual auth",
            __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "status after mutual auth ok", __FILE__, __LINE__);
  client.close();

  StreamClient second;
  std::string secondNonce;
  std::string secondProof;
  checkTrue(requestChallenge(second, fixture.port, clientNonce, secondNonce, secondProof),
            "second challenge answered", __FILE__, __LINE__);
  checkFalse(secondNonce == serverNonce, "the daemon issues a fresh server nonce per handshake",
             __FILE__, __LINE__);
  second.close();

  StreamClient wrongProof;
  std::string wrongNonce;
  std::string wrongServerProof;
  checkTrue(requestChallenge(wrongProof, fixture.port, clientNonce, wrongNonce, wrongServerProof),
            "challenge for the wrong proof case", __FILE__, __LINE__);
  checkTrue(wrongProof.send("AUTH_PROOF " + repeatString('f', 64) + "\n") &&
                wrongProof.readLine(response, 3000),
            "send a wrong client proof", __FILE__, __LINE__);
  checkEqualString(response, "ERR unauthorized", "a wrong client proof is rejected", __FILE__,
                   __LINE__);
  wrongProof.close();

  StreamClient replay;
  std::string replayNonce;
  std::string replayServerProof;
  checkTrue(requestChallenge(replay, fixture.port, clientNonce, replayNonce, replayServerProof),
            "challenge for the replay case", __FILE__, __LINE__);
  checkTrue(replay.send("AUTH_PROOF " + clientProof + "\n") && replay.readLine(response, 3000),
            "replay an old client proof", __FILE__, __LINE__);
  checkEqualString(response, "ERR unauthorized", "a proof from a previous nonce is rejected",
                   __FILE__, __LINE__);
  replay.close();

  StreamClient shortNonce;
  checkTrue(shortNonce.connectTcp(fixture.port), "connect with a short nonce", __FILE__, __LINE__);
  checkTrue(shortNonce.send("AUTH_CHALLENGE abc\n") && shortNonce.readLine(response, 3000),
            "short nonce answered", __FILE__, __LINE__);
  checkEqualString(response, "ERR unauthorized", "a malformed client nonce is rejected", __FILE__,
                   __LINE__);
  shortNonce.close();

  StreamClient wrongVerb;
  std::string verbNonce;
  std::string verbProof;
  checkTrue(requestChallenge(wrongVerb, fixture.port, clientNonce, verbNonce, verbProof),
            "challenge for the wrong verb case", __FILE__, __LINE__);
  checkTrue(wrongVerb.send("AUTH " + std::string(kTestToken) + "\n") &&
                wrongVerb.readLine(response, 3000),
            "plain AUTH inside a challenge", __FILE__, __LINE__);
  checkEqualString(response, "ERR unauthorized",
                   "the bearer token is not accepted in place of a proof", __FILE__, __LINE__);
  wrongVerb.close();

  StreamClient legacy;
  checkTrue(authenticate(legacy, fixture.port, kTestToken, response),
            "plain AUTH still works for the CLI", __FILE__, __LINE__);
  checkEqualString(response, "OK", "legacy AUTH accepted", __FILE__, __LINE__);
  legacy.close();
}

void testBridgeSaturation(LiveFixture& fixture) {
  gCurrentTest = "BridgeSaturation";
  std::vector<std::unique_ptr<StreamClient>> idle;
  for (std::size_t index = 0; index < pockd::kMaxBridgeClients; ++index) {
    auto bridge = std::make_unique<StreamClient>();
    if (!bridge->connectUnix(fixture.bridgePath)) {
      break;
    }
    idle.push_back(std::move(bridge));
  }
  checkEqualInt(static_cast<long long>(idle.size()),
                static_cast<long long>(pockd::kMaxBridgeClients),
                "every bridge slot can be taken by an idle container process", __FILE__, __LINE__);

  std::string response;
  StreamClient control;
  checkTrue(authenticate(control, fixture.port, kTestToken, response),
            "a control client still connects while the bridge is saturated", __FILE__, __LINE__);
  checkEqualString(response, "OK", "control auth survives bridge saturation", __FILE__, __LINE__);
  checkTrue(control.send("PING\n") && control.readLine(response, 3000),
            "control ping while the bridge is saturated", __FILE__, __LINE__);
  checkEqualString(response, "PONG", "control plane is never starved by bridge clients", __FILE__,
                   __LINE__);
  checkTrue(control.send("STATUS\n") && control.readLine(response, 3000),
            "control status while the bridge is saturated", __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "status served under bridge saturation", __FILE__,
            __LINE__);
  control.close();

  StreamClient overflow;
  bool refused = false;
  if (overflow.connectUnix(fixture.bridgePath)) {
    if (overflow.readLine(response, 1500)) {
      refused = response.find("too many clients") != std::string::npos;
    }
  }
  checkTrue(refused, "the bridge refuses more than its own cap", __FILE__, __LINE__);
  overflow.close();
  idle.clear();
}

void testLiveHandoffWrite(LiveFixture& fixture) {
  gCurrentTest = "LiveHandoffWrite";
  std::string response;

  StreamClient legacy;
  checkTrue(authenticate(legacy, fixture.port, kTestToken, response), "legacy handoff auth",
            __FILE__, __LINE__);
  checkTrue(legacy.send("HANDOFF_WRITE 7f3a9c1e04b25d68 brief 7\n{\"v\":1}") &&
                legacy.readLine(response, 3000),
            "legacy handoff write", __FILE__, __LINE__);
  checkEqualString(response, "ERR mutual authentication required for handoff write",
                   "legacy sessions cannot write handoff files", __FILE__, __LINE__);
  legacy.close();

  StreamClient client;
  checkTrue(authenticateMutual(client, fixture.port, response), "mutual handoff auth", __FILE__,
            __LINE__);
  checkEqualString(response, "OK", "mutual handoff auth ok", __FILE__, __LINE__);

  const std::string body = "{\"v\":1,\"t\":\"brief\"}";
  checkTrue(client.send("HANDOFF_WRITE 7f3a9c1e04b25d68 brief " +
                        std::to_string(body.size()) + "\n" + body) &&
                client.readLine(response, 3000),
            "handoff write", __FILE__, __LINE__);
  checkContains(response, "\"bytes\":" + std::to_string(body.size()), __FILE__, __LINE__);
  checkContains(response, ".cache/pockd/handoff/7f3a9c1e04b25d68.json", __FILE__, __LINE__);

  const std::string written =
      fixture.contextHome + "/.cache/pockd/handoff/7f3a9c1e04b25d68.json";
  std::string content;
  const int fd = ::open(written.c_str(), O_RDONLY);
  checkTrue(fd >= 0, "the handoff brief landed on disk", __FILE__, __LINE__);
  if (fd >= 0) {
    char buffer[128] = {0};
    const ssize_t received = ::read(fd, buffer, sizeof(buffer) - 1);
    ::close(fd);
    if (received > 0) {
      content.assign(buffer, static_cast<std::size_t>(received));
    }
  }
  checkEqualString(content, body, "the handoff brief content matches", __FILE__, __LINE__);
  struct stat info {};
  checkEqualInt(::lstat(written.c_str(), &info), 0, "handoff stat", __FILE__, __LINE__);
  checkEqualInt(info.st_mode & 0777, 0600, "live handoff file mode", __FILE__, __LINE__);

  checkTrue(client.send("STATUS\n") && client.readLine(response, 3000),
            "the control connection survives HANDOFF_WRITE", __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "status still answers after HANDOFF_WRITE", __FILE__,
            __LINE__);

  const std::string pipelined = "{\"v\":1}";
  checkTrue(client.send("HANDOFF_WRITE 00112233445566ff brief " +
                        std::to_string(pipelined.size()) + "\n" + pipelined + "PING\n") &&
                client.readLine(response, 3000),
            "pipelined handoff write", __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "pipelined handoff write ok", __FILE__, __LINE__);
  checkTrue(client.readLine(response, 3000), "the pipelined command after the body is parsed",
            __FILE__, __LINE__);
  checkEqualString(response, "PONG", "pipelined PING answered", __FILE__, __LINE__);
  client.close();

  StreamClient oversize;
  checkTrue(authenticateMutual(oversize, fixture.port, response), "oversize handoff auth",
            __FILE__, __LINE__);
  checkTrue(oversize.send("HANDOFF_WRITE 7f3a9c1e04b25d68 brief 65537\n" +
                          repeatString('x', 4096)) &&
                oversize.readLine(response, 3000),
            "oversize handoff write", __FILE__, __LINE__);
  checkContains(response, "ERR handoff size must be between 1 and 65536", __FILE__, __LINE__);
  checkFalse(oversize.readLine(response, 500),
             "the daemon closes the connection instead of parsing the body as commands", __FILE__,
             __LINE__);
  oversize.close();

  StreamClient limited;
  checkTrue(authenticateMutual(limited, fixture.port, response), "rate limited handoff auth",
            __FILE__, __LINE__);
  int accepted = 0;
  std::string rejection;
  for (int attempt = 0; attempt < 10; ++attempt) {
    if (!limited.send("HANDOFF_WRITE 0011223344556600 brief 2\n{}")) {
      break;
    }
    if (!limited.readLine(response, 3000)) {
      break;
    }
    if (response.rfind("OK ", 0) == 0) {
      accepted += 1;
      continue;
    }
    rejection = response;
    break;
  }
  checkTrue(accepted >= 1, "the first handoff write is accepted", __FILE__, __LINE__);
  checkTrue(accepted <= 6, "the handoff burst is capped", __FILE__, __LINE__);
  checkEqualString(rejection, "ERR handoff rate limit exceeded",
                   "handoff spam is throttled with a clean message", __FILE__, __LINE__);
  limited.close();
}

void testLiveShowQr(LiveFixture& fixture) {
  gCurrentTest = "LiveShowQr";
  std::string response;

  StreamClient subscriber;
  checkTrue(authenticate(subscriber, fixture.port, kTestToken, response), "show_qr subscriber",
            __FILE__, __LINE__);
  checkTrue(subscriber.send("SUBSCRIBE\n") && subscriber.readLine(response, 3000),
            "show_qr subscribe", __FILE__, __LINE__);
  checkEqualString(response, "OK", "show_qr subscribe ok", __FILE__, __LINE__);

  StreamClient bridge;
  checkTrue(bridge.connectUnix(fixture.bridgePath), "show_qr bridge connect", __FILE__, __LINE__);
  checkTrue(bridge.send("{\"cmd\":\"show_qr\",\"mode\":\"brief\","
                        "\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\",\"title\":\"pockd to mac\","
                        "\"expires_sec\":45}\n") &&
                bridge.readLine(response, 3000),
            "show_qr emit", __FILE__, __LINE__);
  checkContains(response, "\"ok\":true", __FILE__, __LINE__);
  checkTrue(subscriber.readLine(response, 3000), "show_qr event delivered", __FILE__, __LINE__);
  checkContains(response, "\"event\":\"show_qr\"", __FILE__, __LINE__);
  checkContains(response, "\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\"", __FILE__, __LINE__);
  checkContains(response, "\"mode\":\"brief\"", __FILE__, __LINE__);
  checkContains(response, "\"title\":\"pockd to mac\"", __FILE__, __LINE__);
  checkContains(response, "\"expires_sec\":45", __FILE__, __LINE__);

  int accepted = 1;
  std::string rejection;
  for (int attempt = 0; attempt < 6; ++attempt) {
    if (!bridge.send("{\"cmd\":\"show_qr\",\"mode\":\"brief\","
                     "\"payload\":\"PKD1:ABCDEFGHIJKLMNOP\"}\n")) {
      break;
    }
    if (!bridge.readLine(response, 3000)) {
      break;
    }
    if (response.find("\"ok\":true") != std::string::npos) {
      accepted += 1;
      continue;
    }
    rejection = response;
    break;
  }
  checkTrue(accepted <= 3, "the show_qr burst is capped at two", __FILE__, __LINE__);
  checkEqualString(rejection, "{\"ok\":false,\"error\":\"rate limit exceeded\"}",
                   "show_qr spam is throttled", __FILE__, __LINE__);

  checkTrue(bridge.send("{\"cmd\":\"notify\",\"title\":\"still funded\"}\n") &&
                bridge.readLine(response, 3000),
            "notify after a show_qr flood", __FILE__, __LINE__);
  checkContains(response, "\"ok\":true", __FILE__, __LINE__);
  checkTrue(bridge.send("{\"cmd\":\"keep_awake\",\"action\":\"status\"}\n") &&
                bridge.readLine(response, 3000),
            "keep_awake after a show_qr flood", __FILE__, __LINE__);
  checkContains(response, "\"ok\":true", __FILE__, __LINE__);
  bridge.close();
  subscriber.close();
}

void testBridgeRateLimit(LiveFixture& fixture) {
  gCurrentTest = "BridgeRateLimit";
  StreamClient bridge;
  checkTrue(bridge.connectUnix(fixture.bridgePath), "rate limit bridge connect", __FILE__,
            __LINE__);

  int accepted = 0;
  int rejected = 0;
  std::string rejection;
  std::string response;
  for (int attempt = 0; attempt < 12; ++attempt) {
    if (!bridge.send("{\"cmd\":\"open_url\",\"url\":\"http://127.0.0.1:8777/burst\"}\n")) {
      break;
    }
    if (!bridge.readLine(response, 3000)) {
      break;
    }
    if (response.find("\"ok\":true") != std::string::npos) {
      accepted += 1;
      continue;
    }
    rejected += 1;
    if (rejection.empty()) {
      rejection = response;
    }
  }
  checkTrue(accepted >= 1, "the first burst request is accepted", __FILE__, __LINE__);
  checkTrue(accepted <= 6, "the burst is capped well below the request count", __FILE__, __LINE__);
  checkTrue(rejected >= 4, "sustained open_url spam is throttled", __FILE__, __LINE__);
  checkEqualString(rejection, "{\"ok\":false,\"error\":\"rate limit exceeded\"}",
                   "rate limit rejection is clean json", __FILE__, __LINE__);

  int progressRejected = 0;
  for (int attempt = 0; attempt < 16; ++attempt) {
    if (!bridge.send(
            "{\"cmd\":\"notify\",\"title\":\"Claude Code\",\"body\":\"{\\\"v\\\":1}\","
            "\"tag\":\"pockd-kit:progress:claude-code\"}\n")) {
      break;
    }
    if (!bridge.readLine(response, 3000)) {
      break;
    }
    if (response.find("\"ok\":false") != std::string::npos) {
      progressRejected += 1;
    }
  }
  checkTrue(progressRejected >= 4, "kit progress spam eventually hits its own bucket", __FILE__,
            __LINE__);
  checkTrue(bridge.send(
                "{\"cmd\":\"notify\",\"title\":\"Claude Code ready\",\"body\":\"ok\","
                "\"tag\":\"pockd-kit:done:claude-code\"}\n"),
            "send kit done notify right after progress burst", __FILE__, __LINE__);
  checkTrue(bridge.readLine(response, 3000), "read kit done notify response", __FILE__, __LINE__);
  checkTrue(response.find("\"ok\":true") != std::string::npos,
            "kit progress burst does not starve kit done notify bucket", __FILE__, __LINE__);
  bridge.close();
}

void testDuplicateDaemonLock() {
  gCurrentTest = "DuplicateDaemon";
  const std::string workDir = makeTemporaryDirectory();
  const std::string tokenPath = workDir + "/token";
  const std::string unixPath = workDir + "/control.sock";
  const std::string bridgePath = workDir + "/bridge.sock";
  const std::string portPath = workDir + "/port";
  const std::string lockPath = workDir + "/pockd.lock";
  checkTrue(writeTextFile(tokenPath, std::string(kTestToken) + "\n", 0600),
            "write duplicate test token", __FILE__, __LINE__);

  pockd::ServerConfig config;
  config.enableTcp = true;
  config.tcpPort = 0;
  config.enableUnix = true;
  config.unixPath = unixPath;
  config.tokenFilePath = tokenPath;
  config.portFilePath = portPath;
  config.bridgeSocketPath = bridgePath;
  config.lockFilePath = lockPath;
  config.runtime.hostPtyMode = true;
  config.runtime.hostShell = "/bin/sh";
  config.runtime.bridgeSocketHostPath = bridgePath;
  config.runtime.resolvConfPath = workDir + "/resolv.conf";
  config.runtime.contextHomePath = workDir + "/home";
  config.runtime.mount.mountPoint = workDir + "/root";
  config.runtime.mount.rootfsPath = workDir + "/rootfs.img";
  config.runtime.mount.runtimeHostPath = workDir;
  config.runtime.mount.mountShared = false;
  config.authTimeoutMilliseconds = 1500;

  auto live = std::make_unique<pockd::Daemon>(config);
  std::string error;
  checkTrue(live->initialize(error), "the first daemon initializes", __FILE__, __LINE__);
  const int livePort = live->boundTcpPort();
  std::thread worker([&live]() { std::ignore = live->run(); });

  checkTrue(::access(unixPath.c_str(), F_OK) == 0, "live unix socket exists", __FILE__, __LINE__);
  checkTrue(::access(bridgePath.c_str(), F_OK) == 0, "live bridge socket exists", __FILE__,
            __LINE__);
  checkTrue(::access(portPath.c_str(), F_OK) == 0, "live port file exists", __FILE__, __LINE__);

  {
    pockd::Daemon duplicate(config);
    std::string duplicateError;
    checkFalse(duplicate.initialize(duplicateError), "a duplicate daemon refuses to start",
               __FILE__, __LINE__);
    checkContains(duplicateError, lockPath, __FILE__, __LINE__);
    checkContains(duplicateError, "already holds", __FILE__, __LINE__);
  }

  checkTrue(::access(unixPath.c_str(), F_OK) == 0,
            "the failed duplicate did not unlink the live unix socket", __FILE__, __LINE__);
  checkTrue(::access(bridgePath.c_str(), F_OK) == 0,
            "the failed duplicate did not unlink the live bridge socket", __FILE__, __LINE__);
  checkTrue(::access(portPath.c_str(), F_OK) == 0,
            "the failed duplicate did not unlink the live port file", __FILE__, __LINE__);

  std::string response;
  StreamClient probe;
  checkTrue(authenticate(probe, livePort, kTestToken, response),
            "the live daemon still serves tcp after the duplicate failed", __FILE__, __LINE__);
  checkEqualString(response, "OK", "live tcp auth still works", __FILE__, __LINE__);
  checkTrue(probe.send("PING\n") && probe.readLine(response, 3000), "live tcp ping", __FILE__,
            __LINE__);
  checkEqualString(response, "PONG", "live tcp pong", __FILE__, __LINE__);
  probe.close();

  StreamClient unixProbe;
  checkTrue(unixProbe.connectUnix(unixPath), "the live unix socket still accepts clients",
            __FILE__, __LINE__);
  checkTrue(unixProbe.send("AUTH " + std::string(kTestToken) + "\n") &&
                unixProbe.readLine(response, 3000),
            "live unix auth", __FILE__, __LINE__);
  checkEqualString(response, "OK", "live unix auth accepted", __FILE__, __LINE__);
  unixProbe.close();

  StreamClient bridgeProbe;
  checkTrue(bridgeProbe.connectUnix(bridgePath), "the live bridge socket still accepts clients",
            __FILE__, __LINE__);
  bridgeProbe.close();

  live->requestStop();
  if (worker.joinable()) {
    worker.join();
  }
  live.reset();

  checkTrue(::access(unixPath.c_str(), F_OK) != 0,
            "the owning daemon unlinks its unix socket on shutdown", __FILE__, __LINE__);
  checkTrue(::access(portPath.c_str(), F_OK) != 0,
            "the owning daemon unlinks its port file on shutdown", __FILE__, __LINE__);

  auto restarted = std::make_unique<pockd::Daemon>(config);
  std::string restartError;
  checkTrue(restarted->initialize(restartError),
            "a new daemon can take the lock after a clean shutdown", __FILE__, __LINE__);
  restarted->shutdown();
  restarted.reset();

  removeTree(workDir);
}

void testResizeSerialization() {
  gCurrentTest = "ResizeSerialization";
  const std::string workDir = makeTemporaryDirectory();
  const std::string tokenPath = workDir + "/token";
  const std::string imagePath = workDir + "/rootfs.img";
  const std::string slowFsck = workDir + "/slow-e2fsck";
  const std::string mockResize = workDir + "/mock-resize2fs";
  checkTrue(writeTextFile(tokenPath, std::string(kTestToken) + "\n", 0600),
            "write the serialization token", __FILE__, __LINE__);
  checkTrue(createSparseFile(imagePath, 4ull * 1024ull * 1024ull),
            "create the serialization image", __FILE__, __LINE__);
  checkTrue(writeTextFile(slowFsck, "#!/bin/sh\nsleep 3\nexit 0\n", 0755), "write a slow e2fsck",
            __FILE__, __LINE__);
  checkTrue(writeTextFile(mockResize, "#!/bin/sh\nexit 0\n", 0755),
            "write the serialization resize2fs", __FILE__, __LINE__);

  pockd::ServerConfig config;
  config.enableTcp = true;
  config.tcpPort = 0;
  config.tokenFilePath = tokenPath;
  config.strictTokenMode = true;
  config.runtime.hostPtyMode = true;
  config.runtime.hostShell = "/bin/sh";
  config.runtime.mount.mountPoint = workDir + "/root";
  config.runtime.mount.rootfsPath = imagePath;
  config.runtime.mount.runtimeHostPath = workDir;
  config.runtime.mount.mountShared = false;
  config.runtime.e2fsckPath = slowFsck;
  config.runtime.resize2fsPath = mockResize;
  config.authTimeoutMilliseconds = 1500;
  checkTrue(configureFakeUsbRoots(config.runtime, workDir + "/fake-sys", 0),
            "build the serialization usb tree", __FILE__, __LINE__);

  auto daemon = std::make_unique<pockd::Daemon>(config);
  std::string error;
  checkTrue(daemon->initialize(error), "the serialization daemon initializes", __FILE__, __LINE__);
  const int port = daemon->boundTcpPort();
  std::thread worker([&daemon]() { std::ignore = daemon->run(); });

  std::string response;
  StreamClient first;
  checkTrue(authenticate(first, port, kTestToken, response), "first client auth", __FILE__,
            __LINE__);
  checkTrue(first.send("RESIZE_ROOTFS 8\n"), "start a slow resize", __FILE__, __LINE__);
  pockd::sleepMilliseconds(500);

  StreamClient second;
  checkTrue(authenticate(second, port, kTestToken, response), "second client auth", __FILE__,
            __LINE__);
  checkTrue(second.send("RESIZE_ROOTFS 12\n") && second.readLine(response, 3000),
            "second resize answered", __FILE__, __LINE__);
  checkEqualString(response, "ERR another operation is in progress",
                   "a concurrent resize is refused", __FILE__, __LINE__);
  checkTrue(second.send("START\n") && second.readLine(response, 3000), "start during a resize",
            __FILE__, __LINE__);
  checkEqualString(response, "ERR another operation is in progress",
                   "START is refused during a resize", __FILE__, __LINE__);

  StreamClient usbDuringResize;
  checkTrue(authenticateMutual(usbDuringResize, port, response), "usb client auth during a resize",
            __FILE__, __LINE__);
  checkTrue(usbDuringResize.send("USB_GRANT {\"id\":\"1-1\",\"fingerprint\":\"" +
                                 repeatString('0', 32) +
                                 "\",\"kind\":\"tty\",\"node\":\"ttyUSB0\"}\n") &&
                usbDuringResize.readLine(response, 3000),
            "usb grant during a resize answered", __FILE__, __LINE__);
  checkEqualString(response, "ERR another operation is in progress",
                   "a usb grant cannot interleave with a resize", __FILE__, __LINE__);
  checkTrue(usbDuringResize.send("USB_LIST\n") && usbDuringResize.readLine(response, 3000),
            "usb list during a resize answered", __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "USB_LIST is read only and never serialized", __FILE__,
            __LINE__);
  usbDuringResize.close();
  checkTrue(second.send("STATUS\n") && second.readLine(response, 3000), "status during a resize",
            __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "STATUS stays responsive during a resize", __FILE__,
            __LINE__);

  checkTrue(first.readLine(response, 20000), "the slow resize answers", __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "the serialized resize succeeds", __FILE__, __LINE__);
  checkContains(response, "\"rootfs_total_bytes\":8388608", __FILE__, __LINE__);
  checkTrue(second.send("RESIZE_ROOTFS 12\n") && second.readLine(response, 20000),
            "a later resize answers", __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "the lock is released after a resize", __FILE__,
            __LINE__);
  checkContains(response, "\"rootfs_total_bytes\":12582912", __FILE__, __LINE__);
  first.close();
  second.close();

  daemon->requestStop();
  if (worker.joinable()) {
    worker.join();
  }
  daemon.reset();
  removeTree(workDir);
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

void testLiveRootfsStatus(LiveFixture& fixture) {
  gCurrentTest = "LiveRootfsStatus";
  std::string response;
  std::string jsonError;
  pockd::JsonValue status;

  StreamClient client;
  checkTrue(authenticate(client, fixture.port, kTestToken, response), "rootfs status auth",
            __FILE__, __LINE__);

  checkTrue(client.send("STATUS\n") && client.readLine(response, 3000), "status before resize",
            __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response.substr(3), status, jsonError), "status parses",
            __FILE__, __LINE__);
  for (const char* key : {"rootfs_total_bytes", "rootfs_used_bytes", "rootfs_free_bytes",
                          "rootfs_image_bytes", "data_free_bytes", "fsck_status", "fsck_message",
                          "self_update_supported"}) {
    checkTrue(status.hasKey(key), (std::string("status has ") + key).c_str(), __FILE__, __LINE__);
  }
  checkEqualInt(static_cast<long long>(status.find("rootfs_total_bytes")->numberValue()),
                4ll * 1024 * 1024, "the stopped image reports its file size", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(status.find("rootfs_image_bytes")->numberValue()),
                4ll * 1024 * 1024, "status reports the image file size", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(status.find("rootfs_used_bytes")->numberValue()), -1,
                "used bytes are unknown until the rootfs is mounted", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(status.find("rootfs_free_bytes")->numberValue()), -1,
                "free bytes are unknown until the rootfs is mounted", __FILE__, __LINE__);
  checkTrue(status.find("data_free_bytes")->numberValue() > 0, "data free bytes are measured",
            __FILE__, __LINE__);
  checkEqualString(status.find("fsck_message")->stringValue(), "",
                   "no fsck message before any check", __FILE__, __LINE__);
  checkFalse(status.find("self_update_supported")->boolValue(),
             "self-update is unsupported without a state directory", __FILE__, __LINE__);

  checkTrue(client.send("RESIZE_ROOTFS\n") && client.readLine(response, 3000),
            "resize without an argument", __FILE__, __LINE__);
  checkContains(response, "ERR expected RESIZE_ROOTFS <target_mb>", __FILE__, __LINE__);
  checkTrue(client.send("RESIZE_ROOTFS 0\n") && client.readLine(response, 3000), "resize to zero",
            __FILE__, __LINE__);
  checkContains(response, "ERR expected RESIZE_ROOTFS <target_mb>", __FILE__, __LINE__);
  checkTrue(client.send("RESIZE_ROOTFS 131073\n") && client.readLine(response, 3000),
            "resize above the cap", __FILE__, __LINE__);
  checkContains(response, "ERR expected RESIZE_ROOTFS <target_mb>", __FILE__, __LINE__);
  checkTrue(client.send("RESIZE_ROOTFS 8 9\n") && client.readLine(response, 3000),
            "resize with two arguments", __FILE__, __LINE__);
  checkContains(response, "ERR expected RESIZE_ROOTFS <target_mb>", __FILE__, __LINE__);
  checkTrue(client.send("RESIZE_ROOTFS twelve\n") && client.readLine(response, 3000),
            "resize with a word", __FILE__, __LINE__);
  checkContains(response, "ERR expected RESIZE_ROOTFS <target_mb>", __FILE__, __LINE__);
  checkTrue(client.send("RESIZE_ROOTFS 2\n") && client.readLine(response, 3000), "resize smaller",
            __FILE__, __LINE__);
  checkContains(response, "ERR shrinking rootfs is not supported", __FILE__, __LINE__);
  checkTrue(client.send("RESIZE_ROOTFS 4\n") && client.readLine(response, 3000),
            "resize to the current size", __FILE__, __LINE__);
  checkContains(response, "ERR shrinking rootfs is not supported", __FILE__, __LINE__);

  checkTrue(client.send("RESIZE_ROOTFS 8\n") && client.readLine(response, 10000), "resize to 8 MiB",
            __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "resize succeeded", __FILE__, __LINE__);
  pockd::JsonValue resized;
  checkTrue(pockd::JsonParser::parse(response.substr(3), resized, jsonError),
            "resize reply is json", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(resized.find("rootfs_total_bytes")->numberValue()),
                8ll * 1024 * 1024, "resize reply reports the new total", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(resized.find("rootfs_used_bytes")->numberValue()), -1,
                "resize reply invalidates used bytes", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(resized.find("rootfs_free_bytes")->numberValue()), -1,
                "resize reply invalidates free bytes", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(resized.find("rootfs_image_bytes")->numberValue()),
                8ll * 1024 * 1024, "resize reply reports the grown image size", __FILE__, __LINE__);
  checkTrue(resized.find("data_free_bytes")->numberValue() > 0,
            "resize reply refreshes the data free bytes", __FILE__, __LINE__);

  struct stat imageInfo {};
  checkTrue(::stat(fixture.imagePath.c_str(), &imageInfo) == 0, "the resized image exists",
            __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(imageInfo.st_size), 8ll * 1024 * 1024,
                "the image file grew on disk", __FILE__, __LINE__);

  checkTrue(client.send("STATUS\n") && client.readLine(response, 3000), "status after resize",
            __FILE__, __LINE__);
  checkTrue(pockd::JsonParser::parse(response.substr(3), status, jsonError),
            "status after resize parses", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(status.find("rootfs_total_bytes")->numberValue()),
                8ll * 1024 * 1024, "status reports the resized total", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(status.find("rootfs_image_bytes")->numberValue()),
                8ll * 1024 * 1024, "status reports the resized image size", __FILE__, __LINE__);
  checkEqualString(status.find("fsck_status")->stringValue(), "clean",
                   "the resize recorded a clean check", __FILE__, __LINE__);
  checkEqualString(status.find("fsck_message")->stringValue(), "pockd mock fsck clean",
                   "the resize recorded the check output", __FILE__, __LINE__);

  checkTrue(client.send("SELF_UPDATE 65536 200\n") && client.readLine(response, 3000),
            "self-update over a legacy session", __FILE__, __LINE__);
  checkEqualString(response, "ERR mutual authentication required for self-update",
                   "legacy auth cannot self-update", __FILE__, __LINE__);
  client.close();

  StreamClient mutual;
  std::string serverNonce;
  std::string serverProof;
  const std::string clientNonce = repeatString('c', 64);
  checkTrue(requestChallenge(mutual, fixture.port, clientNonce, serverNonce, serverProof),
            "mutual challenge for self-update", __FILE__, __LINE__);
  checkTrue(mutual.send("AUTH_PROOF " +
                        pockd::TokenAuth::buildProof(kTestToken, pockd::kClientProofLabel,
                                                     clientNonce, serverNonce) + "\n") &&
                mutual.readLine(response, 3000),
            "mutual auth for self-update", __FILE__, __LINE__);
  checkEqualString(response, "OK", "mutual auth accepted for self-update", __FILE__, __LINE__);
  checkTrue(mutual.send("SELF_UPDATE 65536 200\n") && mutual.readLine(response, 3000),
            "self-update without a state directory", __FILE__, __LINE__);
  checkEqualString(response, "ERR self-update not supported on this installation",
                   "an unsupported installation refuses before reading any bytes", __FILE__,
                   __LINE__);
  mutual.close();
}

std::string findExecutable(const char* name) {
  static const char* const kDirectories[] = {"/usr/bin", "/bin", "/usr/local/bin",
                                             "/opt/homebrew/bin", "/usr/sbin", "/sbin"};
  for (const char* directory : kDirectories) {
    const std::string candidate = std::string(directory) + "/" + name;
    if (::access(candidate.c_str(), X_OK) == 0) {
      return candidate;
    }
  }
  return std::string();
}

int runCapturedCommand(const std::vector<std::string>& arguments, std::string& output,
                       const std::string& preferredToolDirectory = std::string()) {
  output.clear();
  if (arguments.empty()) {
    return -1;
  }
  int outputPipe[2] = {-1, -1};
  if (!pockd::createCloseOnExecPipe(outputPipe)) {
    return -1;
  }
  std::string searchPath = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin";
  if (!preferredToolDirectory.empty()) {
    searchPath = preferredToolDirectory + ":" + searchPath;
  }
  pockd::ExecSpec spec;
  spec.setProgram(arguments[0]);
  spec.setArguments(arguments);
  spec.setEnvironment({"PATH=" + searchPath, "LANG=C", "LC_ALL=C", "HOME=/tmp"});
  spec.finalize();
  const pid_t child = ::fork();
  if (child < 0) {
    ::close(outputPipe[0]);
    ::close(outputPipe[1]);
    return -1;
  }
  if (child == 0) {
    ::close(outputPipe[0]);
    const int devNull = ::open("/dev/null", O_RDONLY);
    if (devNull >= 0) {
      ::dup2(devNull, STDIN_FILENO);
      if (devNull > STDERR_FILENO) {
        ::close(devNull);
      }
    }
    ::dup2(outputPipe[1], STDOUT_FILENO);
    ::dup2(outputPipe[1], STDERR_FILENO);
    if (outputPipe[1] > STDERR_FILENO) {
      ::close(outputPipe[1]);
    }
    ::execve(spec.program(), spec.argv(), spec.envp());
    ::_exit(127);
  }
  ::close(outputPipe[1]);
  char buffer[4096];
  while (true) {
    const ssize_t received = ::read(outputPipe[0], buffer, sizeof(buffer));
    if (received > 0) {
      output.append(buffer, static_cast<std::size_t>(received));
      continue;
    }
    if (received < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
  ::close(outputPipe[0]);
  int status = 0;
  while (::waitpid(child, &status, 0) < 0) {
    if (errno != EINTR) {
      return -1;
    }
  }
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

std::string findEd25519Openssl(const std::string& workDir) {
  static const char* const kDirectories[] = {"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin",
                                             "/bin", "/opt/homebrew/opt/openssl@3/bin"};
  const std::string probePath = workDir + "/openssl-probe.pem";
  for (const char* directory : kDirectories) {
    const std::string candidate = std::string(directory) + "/openssl";
    if (::access(candidate.c_str(), X_OK) != 0) {
      continue;
    }
    ::unlink(probePath.c_str());
    std::string output;
    const int code = runCapturedCommand(
        {candidate, "genpkey", "-algorithm", "ed25519", "-out", probePath}, output);
    const bool usable = code == 0 && ::access(probePath.c_str(), R_OK) == 0;
    ::unlink(probePath.c_str());
    if (usable) {
      return candidate;
    }
  }
  return std::string();
}

std::size_t fileSize(const std::string& path) {
  struct stat info {};
  if (::stat(path.c_str(), &info) != 0 || info.st_size < 0) {
    return 0;
  }
  return static_cast<std::size_t>(info.st_size);
}

bool readWholeFile(const std::string& path, std::string& out) {
  out.clear();
  const int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0) {
    return false;
  }
  char buffer[65536];
  while (true) {
    const ssize_t received = ::read(fd, buffer, sizeof(buffer));
    if (received > 0) {
      out.append(buffer, static_cast<std::size_t>(received));
      continue;
    }
    if (received < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
  ::close(fd);
  return true;
}

bool copyBinaryFile(const std::string& source, const std::string& destination, mode_t mode) {
  std::string content;
  if (!readWholeFile(source, content) || content.empty()) {
    return false;
  }
  const int fd = ::open(destination.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
  if (fd < 0) {
    return false;
  }
  const bool ok = pockd::writeAllFd(fd, content) && ::fsync(fd) == 0;
  ::close(fd);
  return ok && ::chmod(destination.c_str(), mode) == 0;
}

int findFreeLoopbackPort() {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return 0;
  }
  struct sockaddr_in address {};
  address.sin_family = AF_INET;
  address.sin_port = 0;
  if (::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1 ||
      ::bind(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
    ::close(fd);
    return 0;
  }
  struct sockaddr_in actual {};
  socklen_t length = sizeof(actual);
  int port = 0;
  if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&actual), &length) == 0) {
    port = static_cast<int>(ntohs(actual.sin_port));
  }
  ::close(fd);
  return port;
}

bool waitForAuthenticatedSession(StreamClient& client, int port, int timeoutMilliseconds) {
  const std::int64_t deadline = pockd::monotonicMillisecondsNow() + timeoutMilliseconds;
  while (pockd::monotonicMillisecondsNow() < deadline) {
    std::string response;
    if (authenticate(client, port, kTestToken, response) && response == "OK") {
      return true;
    }
    client.close();
    pockd::sleepMilliseconds(100);
  }
  return false;
}

bool openMutualSession(StreamClient& client, int port) {
  const std::string clientNonce = repeatString('d', 64);
  std::string serverNonce;
  std::string serverProof;
  if (!requestChallenge(client, port, clientNonce, serverNonce, serverProof)) {
    return false;
  }
  const std::string clientProof = pockd::TokenAuth::buildProof(
      kTestToken, pockd::kClientProofLabel, clientNonce, serverNonce);
  std::string response;
  return client.send("AUTH_PROOF " + clientProof + "\n") && client.readLine(response, 3000) &&
         response == "OK";
}

bool awaitStreamEnd(int fd, int timeoutMilliseconds, bool& cleanEof) {
  cleanEof = false;
  const std::int64_t deadline = pockd::monotonicMillisecondsNow() + timeoutMilliseconds;
  while (pockd::monotonicMillisecondsNow() < deadline) {
    struct pollfd entry {};
    entry.fd = fd;
    entry.events = POLLIN;
    const int ready = ::poll(&entry, 1, 200);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (ready == 0) {
      continue;
    }
    char scratch[4096];
    const ssize_t received = ::read(fd, scratch, sizeof(scratch));
    if (received > 0) {
      continue;
    }
    if (received == 0) {
      cleanEof = true;
      return true;
    }
    if (errno == EINTR) {
      continue;
    }
    return true;
  }
  return false;
}

bool sendSelfUpdate(StreamClient& client, const std::string& manifest, const std::string& binary,
                    bool includeBinary, std::string& response) {
  const std::string header = "SELF_UPDATE " + std::to_string(binary.size()) + " " +
                             std::to_string(manifest.size()) + "\n";
  if (!client.send(header) || !client.send(manifest)) {
    return client.readLine(response, 15000);
  }
  if (includeBinary && !client.send(binary)) {
    return client.readLine(response, 15000);
  }
  return client.readLine(response, 20000);
}

void testLiveSelfUpdate() {
  gCurrentTest = "LiveSelfUpdate";

  const char* daemonBinaryEnv = ::getenv("POCKD_TEST_DAEMON_BINARY");
  const char* updateBinaryEnv = ::getenv("POCKD_TEST_UPDATE_BINARY");
  const char* signToolEnv = ::getenv("POCKD_TEST_SIGN_TOOL");
  const std::string python = findExecutable("python3");
  if (daemonBinaryEnv == nullptr || updateBinaryEnv == nullptr || signToolEnv == nullptr ||
      python.empty() || ::access(signToolEnv, R_OK) != 0 ||
      ::access(daemonBinaryEnv, X_OK) != 0 || ::access(updateBinaryEnv, X_OK) != 0) {
    std::fprintf(stdout,
                 "SKIP [LiveSelfUpdate] needs POCKD_TEST_DAEMON_BINARY, "
                 "POCKD_TEST_UPDATE_BINARY, POCKD_TEST_SIGN_TOOL and python3\n");
    return;
  }
  if (pockd::SelfUpdate::compareSemver("9.9.9", pockd::kDaemonVersion) <= 0) {
    std::fprintf(stdout, "SKIP [LiveSelfUpdate] the compiled version already exceeds 9.9.9\n");
    return;
  }

  const std::string workDir = makeTemporaryDirectory();
  const std::string openssl = findEd25519Openssl(workDir);
  if (openssl.empty()) {
    std::fprintf(stdout, "SKIP [LiveSelfUpdate] no openssl build with Ed25519 support found\n");
    removeTree(workDir);
    return;
  }
  const std::string opensslDirectory = pockd::parentDirectory(openssl);
  const std::string binDir = workDir + "/bin";
  const std::string stateDir = workDir + "/state";
  const std::string livePath = binDir + "/pockd";
  const std::string tokenPath = workDir + "/token";
  const std::string portPath = workDir + "/port";
  const std::string logPath = workDir + "/daemon.log";
  const std::string keyPath = workDir + "/update-key.pem";
  const std::string pubKeyPath = workDir + "/update-key.hex";
  const std::string candidatePath = workDir + "/candidate";
  const std::string signaturePath = workDir + "/candidate.sig";
  checkTrue(pockd::ensureDirectory(binDir, 0700), "create the binary directory", __FILE__,
            __LINE__);
  checkTrue(pockd::ensureDirectory(stateDir, 0700), "create the state directory", __FILE__,
            __LINE__);
  checkTrue(writeTextFile(tokenPath, std::string(kTestToken) + "\n", 0600),
            "write the self-update token", __FILE__, __LINE__);
  checkTrue(copyBinaryFile(daemonBinaryEnv, livePath, 0700), "copy the live daemon binary",
            __FILE__, __LINE__);
  checkTrue(copyBinaryFile(updateBinaryEnv, candidatePath, 0755), "copy the candidate binary",
            __FILE__, __LINE__);

  std::string commandOutput;
  checkEqualInt(runCapturedCommand({openssl, "genpkey", "-algorithm", "ed25519", "-out", keyPath},
                                   commandOutput, opensslDirectory),
                0, "generate a temporary Ed25519 key", __FILE__, __LINE__);
  checkEqualInt(
      runCapturedCommand({python, "-I", signToolEnv, "pubkey-hex", "--key", keyPath},
                         commandOutput, opensslDirectory),
      0, "export the temporary public key", __FILE__, __LINE__);
  const std::string publicKeyHex(pockd::trimAscii(commandOutput));
  checkEqualInt(static_cast<long long>(publicKeyHex.size()), 64, "the public key is 64 hex",
                __FILE__, __LINE__);
  checkTrue(writeTextFile(pubKeyPath, publicKeyHex + "\n", 0600), "write the public key file",
            __FILE__, __LINE__);

  unsigned char testKey[pockd::kEd25519PublicKeySize] = {0};
  checkTrue(pockd::SelfUpdate::decodeHexLower(publicKeyHex, testKey, sizeof(testKey)),
            "the exported key decodes", __FILE__, __LINE__);
  checkTrue(pockd::ed25519IsAcceptablePublicKey(testKey),
            "the exported key is a valid curve point", __FILE__, __LINE__);

  const auto signCandidate = [&](const std::string& version, const std::string& output) {
    std::string signOutput;
    const int code = runCapturedCommand({python, "-I", signToolEnv, "sign", "--key", keyPath,
                                         "--binary", candidatePath, "--version", version, "--arch",
                                         "host", "--output", output},
                                        signOutput, opensslDirectory);
    if (code != 0) {
      std::fprintf(stderr, "sign-daemon.py failed: %s\n", signOutput.c_str());
    }
    return code == 0;
  };
  checkTrue(signCandidate("9.9.9", signaturePath), "sign the candidate as 9.9.9", __FILE__,
            __LINE__);
  const std::string downgradePath = workDir + "/candidate-old.sig";
  const std::string samePath = workDir + "/candidate-same.sig";
  checkTrue(signCandidate("0.0.1", downgradePath), "sign the candidate as 0.0.1", __FILE__,
            __LINE__);
  checkTrue(signCandidate(pockd::kDaemonVersion, samePath), "sign the candidate as the current",
            __FILE__, __LINE__);

  std::string validManifest;
  std::string downgradeManifest;
  std::string sameManifest;
  std::string candidateBinary;
  checkTrue(readWholeFile(signaturePath, validManifest), "read the valid manifest", __FILE__,
            __LINE__);
  checkTrue(readWholeFile(downgradePath, downgradeManifest), "read the downgrade manifest",
            __FILE__, __LINE__);
  checkTrue(readWholeFile(samePath, sameManifest), "read the same version manifest", __FILE__,
            __LINE__);
  checkTrue(readWholeFile(candidatePath, candidateBinary), "read the candidate binary", __FILE__,
            __LINE__);
  checkTrue(candidateBinary.size() >= 4096, "the candidate binary is large enough", __FILE__,
            __LINE__);

  pockd::UpdateManifest parsed;
  std::string parseError;
  checkTrue(pockd::SelfUpdate::parseManifest(validManifest, parsed, parseError),
            "the signed manifest matches the daemon parser", __FILE__, __LINE__);
  checkEqualString(parsed.version, "9.9.9", "the signed manifest version", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(parsed.size),
                static_cast<long long>(candidateBinary.size()),
                "the signed manifest size matches the binary", __FILE__, __LINE__);
  checkEqualString(parsed.sha256Hex, pockd::sha256Hex(candidateBinary),
                   "the signed manifest sha256 matches the binary", __FILE__, __LINE__);
  checkTrue(pockd::ed25519Verify(testKey, parsed.signedPayload, parsed.signature),
            "the daemon verifier accepts an openssl signature", __FILE__, __LINE__);
  unsigned char tamperedSignature[pockd::kEd25519SignatureSize] = {0};
  std::memcpy(tamperedSignature, parsed.signature, sizeof(tamperedSignature));
  tamperedSignature[13] ^= 0x40u;
  checkFalse(pockd::ed25519Verify(testKey, parsed.signedPayload, tamperedSignature),
             "the daemon verifier rejects a tampered openssl signature", __FILE__, __LINE__);
  checkEqualInt(runCapturedCommand({python, "-I", signToolEnv, "verify", "--binary", candidatePath,
                                    "--sig", signaturePath, "--pubkey-hex", publicKeyHex,
                                    "--expected-version", "9.9.9", "--expected-arch", "host"},
                                   commandOutput, opensslDirectory),
                0, "openssl verifies the manifest the daemon accepted", __FILE__, __LINE__);

  const int port = findFreeLoopbackPort();
  checkTrue(port > 0, "reserve a loopback port", __FILE__, __LINE__);

  std::vector<std::string> arguments = {livePath,
                                        "--tcp",
                                        std::to_string(port),
                                        "--token-file",
                                        tokenPath,
                                        "--port-file",
                                        portPath,
                                        "--state-dir",
                                        stateDir,
                                        "--host-pty",
                                        "--host-shell",
                                        "/bin/sh",
                                        "--log-file",
                                        logPath,
                                        "--log-max-bytes",
                                        "65536",
                                        "--update-pubkey-file",
                                        pubKeyPath};
  pockd::ExecSpec spec;
  spec.setProgram(livePath);
  spec.setArguments(arguments);
  spec.setEnvironment({"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"});
  spec.finalize();
  const pid_t daemonPid = ::fork();
  if (daemonPid == 0) {
    const int logFd = ::open(logPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (logFd >= 0) {
      ::dup2(logFd, STDOUT_FILENO);
      ::dup2(logFd, STDERR_FILENO);
      if (logFd > STDERR_FILENO) {
        ::close(logFd);
      }
    }
    ::execve(spec.program(), spec.argv(), spec.envp());
    ::_exit(127);
  }
  checkTrue(daemonPid > 0, "fork the live daemon", __FILE__, __LINE__);
  if (daemonPid <= 0) {
    removeTree(workDir);
    return;
  }

  StreamClient probe;
  const bool daemonReady = waitForAuthenticatedSession(probe, port, 8000);
  if (!daemonReady) {
    std::string log;
    readWholeFile(logPath, log);
    std::fprintf(stderr, "daemon log: %s\n", log.c_str());
  }
  checkTrue(daemonReady, "the child daemon serves the loopback port", __FILE__, __LINE__);
  std::string response;
  if (daemonReady) {
    checkTrue(probe.send("STATUS\n") && probe.readLine(response, 3000), "child status", __FILE__,
              __LINE__);
    pockd::JsonValue status;
    std::string jsonError;
    checkTrue(pockd::JsonParser::parse(response.substr(3), status, jsonError),
              "child status parses", __FILE__, __LINE__);
    checkEqualString(status.find("version")->stringValue(), pockd::kDaemonVersion,
                     "the child reports the compiled version", __FILE__, __LINE__);
    checkTrue(status.find("self_update_supported")->boolValue(),
              "the child supports self-update from a writable directory", __FILE__, __LINE__);
    checkTrue(status.find("allow_sudo")->boolValue(), "the child starts with sudo allowed",
              __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(status.find("pid")->numberValue()),
                  static_cast<long long>(daemonPid), "the child reports its own pid", __FILE__,
                  __LINE__);
  }
  probe.close();

  if (daemonReady) {
    StreamClient legacy;
    checkTrue(authenticate(legacy, port, kTestToken, response), "legacy auth on the child",
              __FILE__, __LINE__);
    checkTrue(sendSelfUpdate(legacy, validManifest, candidateBinary, false, response),
              "legacy self-update answered", __FILE__, __LINE__);
    checkEqualString(response, "ERR mutual authentication required for self-update",
                     "legacy auth cannot self-update", __FILE__, __LINE__);
    legacy.close();

    StreamClient refused;
    checkTrue(openMutualSession(refused, port), "mutual session for the drained rejection",
              __FILE__, __LINE__);
    std::string trailingTamper = candidateBinary;
    trailingTamper[trailingTamper.size() / 3] ^= 0x40;
    checkTrue(refused.send("SELF_UPDATE " + std::to_string(candidateBinary.size()) + " " +
                           std::to_string(validManifest.size()) + "\n") &&
                  refused.send(validManifest) && refused.send(trailingTamper),
              "stream a binary the daemon will refuse", __FILE__, __LINE__);
    checkTrue(refused.send(std::string(65536, 'Z')),
              "queue trailing bytes the daemon never consumes", __FILE__, __LINE__);
    checkTrue(refused.readLine(response, 20000),
              "the ERR line survives the unread trailing payload", __FILE__, __LINE__);
    checkEqualString(response, "ERR the update binary does not match the sha256 in the manifest",
                     "a rejection with bytes still in flight delivers its reason", __FILE__,
                     __LINE__);
    bool cleanEof = false;
    checkTrue(awaitStreamEnd(refused.fd(), 8000, cleanEof),
              "the refused connection reaches an end state", __FILE__, __LINE__);
    checkTrue(cleanEof, "the daemon drains and closes cleanly instead of sending a TCP reset",
              __FILE__, __LINE__);
    refused.close();

    StreamClient downgrade;
    checkTrue(openMutualSession(downgrade, port), "mutual session for the downgrade", __FILE__,
              __LINE__);
    checkTrue(sendSelfUpdate(downgrade, downgradeManifest, candidateBinary, false, response),
              "downgrade answered", __FILE__, __LINE__);
    checkContains(response, "ERR the update version 0.0.1 is not newer", __FILE__, __LINE__);
    downgrade.close();

    StreamClient sameVersion;
    checkTrue(openMutualSession(sameVersion, port), "mutual session for the same version",
              __FILE__, __LINE__);
    checkTrue(sendSelfUpdate(sameVersion, sameManifest, candidateBinary, false, response),
              "same version answered", __FILE__, __LINE__);
    checkContains(response, "is not newer than", __FILE__, __LINE__);
    sameVersion.close();

    std::string brokenManifest = validManifest;
    const std::size_t sigOffset = brokenManifest.rfind("sig=");
    checkTrue(sigOffset != std::string::npos, "the manifest has a sig line", __FILE__, __LINE__);
    if (sigOffset != std::string::npos) {
      brokenManifest[sigOffset + 4] = brokenManifest[sigOffset + 4] == 'a' ? 'b' : 'a';
    }
    StreamClient badSignature;
    checkTrue(openMutualSession(badSignature, port), "mutual session for the bad signature",
              __FILE__, __LINE__);
    checkTrue(sendSelfUpdate(badSignature, brokenManifest, candidateBinary, false, response),
              "bad signature answered", __FILE__, __LINE__);
    checkEqualString(response,
                     "ERR the update manifest signature does not match the pinned release key",
                     "a tampered signature is refused before any bytes are staged", __FILE__,
                     __LINE__);
    badSignature.close();

    std::string tamperedBinary = candidateBinary;
    tamperedBinary[tamperedBinary.size() / 2] ^= 0x20;
    StreamClient tampered;
    checkTrue(openMutualSession(tampered, port), "mutual session for the tampered binary",
              __FILE__, __LINE__);
    checkTrue(sendSelfUpdate(tampered, validManifest, tamperedBinary, true, response),
              "tampered binary answered", __FILE__, __LINE__);
    checkEqualString(response, "ERR the update binary does not match the sha256 in the manifest",
                     "a tampered binary is refused", __FILE__, __LINE__);
    tampered.close();

    StreamClient alive;
    checkTrue(authenticate(alive, port, kTestToken, response),
              "the daemon still serves after refused updates", __FILE__, __LINE__);
    checkTrue(alive.send("PING\n") && alive.readLine(response, 3000), "ping after refusals",
              __FILE__, __LINE__);
    checkEqualString(response, "PONG", "the daemon is healthy after refusals", __FILE__, __LINE__);
    alive.close();
    checkEqualInt(::kill(daemonPid, 0), 0, "the daemon pid is unchanged after refusals", __FILE__,
                  __LINE__);

    StreamClient sudoSetter;
    checkTrue(authenticate(sudoSetter, port, kTestToken, response),
              "auth to switch sudo off before the update", __FILE__, __LINE__);
    checkTrue(sudoSetter.send("SET_SUDO off\n") && sudoSetter.readLine(response, 3000),
              "SET_SUDO off answered", __FILE__, __LINE__);
    checkContains(response, "\"allow_sudo\":false", __FILE__, __LINE__);
    sudoSetter.close();

    StreamClient updater;
    checkTrue(openMutualSession(updater, port), "mutual session for the valid update", __FILE__,
              __LINE__);
    checkTrue(sendSelfUpdate(updater, validManifest, candidateBinary, true, response),
              "valid update answered", __FILE__, __LINE__);
    checkEqualString(response, "OK {\"version\":\"9.9.9\",\"restarting\":true}",
                     "the daemon accepts the signed update", __FILE__, __LINE__);
    updater.close();

    StreamClient restarted;
    const bool restartedReady = waitForAuthenticatedSession(restarted, port, 10000);
    if (!restartedReady) {
      std::string log;
      readWholeFile(logPath, log);
      std::fprintf(stderr, "daemon log after update: %s\n", log.c_str());
    }
    checkTrue(restartedReady, "the daemon serves the same port after the restart", __FILE__,
              __LINE__);
    if (restartedReady) {
      checkTrue(restarted.send("STATUS\n") && restarted.readLine(response, 3000),
                "status after the restart", __FILE__, __LINE__);
      pockd::JsonValue status;
      std::string jsonError;
      checkTrue(pockd::JsonParser::parse(response.substr(3), status, jsonError),
                "status after the restart parses", __FILE__, __LINE__);
      checkEqualString(status.find("version")->stringValue(), "9.9.9",
                       "the restarted daemon reports the updated version", __FILE__, __LINE__);
      checkEqualInt(static_cast<long long>(status.find("pid")->numberValue()),
                    static_cast<long long>(daemonPid),
                    "the daemon restarted in place with the same pid", __FILE__, __LINE__);
      checkFalse(status.find("allow_sudo")->boolValue(),
                 "the restart preserves the runtime SET_SUDO off state", __FILE__, __LINE__);
    }
    restarted.close();

    checkEqualInt(::kill(daemonPid, 0), 0, "the daemon process survived the update", __FILE__,
                  __LINE__);
    struct stat logInfo {};
    checkTrue(::lstat(logPath.c_str(), &logInfo) == 0 && S_ISREG(logInfo.st_mode),
              "the daemon owned log file is still a regular file after the restart", __FILE__,
              __LINE__);
    std::string restartedLog;
    readWholeFile(logPath, restartedLog);
    std::size_t listenLines = 0;
    std::size_t cursor = restartedLog.find("pockd: listening tcp");
    while (cursor != std::string::npos) {
      listenLines += 1;
      cursor = restartedLog.find("pockd: listening tcp", cursor + 1);
    }
    checkTrue(listenLines >= 2,
              "the re-executed daemon reopens and appends to the same --log-file", __FILE__,
              __LINE__);
    checkEqualInt(runCapturedCommand({livePath, "--version"}, commandOutput), 0,
                  "the installed binary answers --version", __FILE__, __LINE__);
    checkEqualString(std::string(pockd::trimAscii(commandOutput)), "pockd 9.9.9",
                     "the installed binary is the candidate", __FILE__, __LINE__);
    struct stat installedInfo {};
    checkTrue(::lstat(livePath.c_str(), &installedInfo) == 0 && S_ISREG(installedInfo.st_mode),
              "the installed binary is a regular file", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(installedInfo.st_mode & 0777), 0700,
                  "the swap preserves the 0700 mode of the replaced binary and never widens it",
                  __FILE__, __LINE__);
    checkTrue(::access((stateDir + "/pockd.prev").c_str(), F_OK) == 0,
              "the previous binary is kept for rollback", __FILE__, __LINE__);
    std::string leftovers;
    checkTrue(runCapturedCommand({findExecutable("sh"), "-c",
                                  "ls " + stateDir + " | grep -c 'pockd.update' || true"},
                                 leftovers) >= 0,
              "list the state directory", __FILE__, __LINE__);
    checkEqualString(std::string(pockd::trimAscii(leftovers)), "0",
                     "no staged update files are left behind", __FILE__, __LINE__);
  }

  ::kill(daemonPid, SIGTERM);
  int status = 0;
  if (!pockd::ContainerRuntime::reapChildBounded(daemonPid, status, 5000)) {
    ::kill(daemonPid, SIGKILL);
    std::ignore = pockd::ContainerRuntime::reapChildBounded(daemonPid, status, 2000);
  }
  removeTree(workDir);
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

std::string readWholeFile(const std::string& path) {
  std::string out;
  const int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0) {
    return out;
  }
  char buffer[4096];
  while (true) {
    const ssize_t received = ::read(fd, buffer, sizeof(buffer));
    if (received <= 0) {
      break;
    }
    out.append(buffer, static_cast<std::size_t>(received));
  }
  ::close(fd);
  return out;
}

void testContextOptOut(const std::string& workDir) {
  gCurrentTest = "ContextOptOut";
  using pockd::ContainerRuntime;

  checkEqualInt(static_cast<long long>(ContainerRuntime::kRelativeContextTargetCount), 6,
                "six managed context targets", __FILE__, __LINE__);
  bool sawCodex = false;
  for (const char* relative : ContainerRuntime::kRelativeContextTargets) {
    if (std::string(relative) == ".codex/AGENTS.md") {
      sawCodex = true;
    }
  }
  checkTrue(sawCodex, ".codex/AGENTS.md is a managed target", __FILE__, __LINE__);

  pockd::RuntimeConfig config;
  config.hostPtyMode = true;
  config.contextHomePath = workDir + "/optout-home";
  checkTrue(pockd::ensureDirectory(config.contextHomePath + "/.codex", 0755),
            "create the opt-out fixture", __FILE__, __LINE__);
  const std::string optedOut = config.contextHomePath + "/.codex/AGENTS.md";
  const std::string optedOutText = "<!-- pockd-context:off -->\nmine only\n";
  checkTrue(writeTextFile(optedOut, optedOutText, 0644), "write the opted-out file", __FILE__,
            __LINE__);

  ContainerRuntime runtime(config);
  std::string error;
  checkTrue(runtime.syncContext("managed v4", error), "syncContext skips the opted-out target",
            __FILE__, __LINE__);
  checkEqualString(readWholeFile(optedOut), optedOutText,
                   "the opted-out file is byte identical", __FILE__, __LINE__);
  checkContains(readWholeFile(config.contextHomePath + "/.claude/CLAUDE.md"), "managed v4",
                __FILE__, __LINE__);
  checkContains(readWholeFile(config.contextHomePath + "/AGENTS.md"), "managed v4", __FILE__,
                __LINE__);

  checkTrue(runtime.syncContext("", error), "clearing skips the opted-out target", __FILE__,
            __LINE__);
  checkEqualString(readWholeFile(optedOut), optedOutText,
                   "an opted-out file is never unlinked", __FILE__, __LINE__);
  checkTrue(::access((config.contextHomePath + "/.claude/CLAUDE.md").c_str(), F_OK) != 0,
            "the other targets were still cleared", __FILE__, __LINE__);

  pockd::RuntimeConfig codexDirConfig;
  codexDirConfig.hostPtyMode = true;
  codexDirConfig.contextHomePath = workDir + "/codex-symlink-home";
  checkTrue(pockd::ensureDirectory(codexDirConfig.contextHomePath, 0755),
            "create the codex symlink home", __FILE__, __LINE__);
  const std::string outsideCodex = workDir + "/outside-codex";
  checkTrue(pockd::ensureDirectory(outsideCodex, 0755), "create the outside codex dir", __FILE__,
            __LINE__);
  checkEqualInt(::symlink(outsideCodex.c_str(),
                          (codexDirConfig.contextHomePath + "/.codex").c_str()),
                0, "symlink .codex outside the home", __FILE__, __LINE__);
  ContainerRuntime codexDirRuntime(codexDirConfig);
  checkFalse(codexDirRuntime.syncContext("injected", error),
             "a symlinked .codex directory is refused", __FILE__, __LINE__);
  checkTrue(::access((outsideCodex + "/AGENTS.md").c_str(), F_OK) != 0,
            "the outside directory stays empty", __FILE__, __LINE__);

  pockd::RuntimeConfig codexFileConfig;
  codexFileConfig.hostPtyMode = true;
  codexFileConfig.contextHomePath = workDir + "/codex-file-home";
  checkTrue(pockd::ensureDirectory(codexFileConfig.contextHomePath + "/.codex", 0755),
            "create the codex file home", __FILE__, __LINE__);
  const std::string codexVictim = workDir + "/codex-victim.txt";
  checkTrue(writeTextFile(codexVictim, "secret\n", 0600), "write the codex victim", __FILE__,
            __LINE__);
  checkEqualInt(::symlink(codexVictim.c_str(),
                          (codexFileConfig.contextHomePath + "/.codex/AGENTS.md").c_str()),
                0, "symlink the codex target file", __FILE__, __LINE__);
  ContainerRuntime codexFileRuntime(codexFileConfig);
  checkFalse(codexFileRuntime.syncContext("injected", error),
             "a symlinked .codex/AGENTS.md is refused", __FILE__, __LINE__);
  checkContains(error, "non-regular", __FILE__, __LINE__);
  checkEqualString(readWholeFile(codexVictim), "secret\n", "the codex victim is untouched",
                   __FILE__, __LINE__);
  checkTrue(::access((codexFileConfig.contextHomePath + "/.claude/CLAUDE.md").c_str(), F_OK) != 0,
            "no other target was written after the refusal", __FILE__, __LINE__);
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

  const std::string surrounded =
      "# head\nkeep\n<!-- pockd-context:start -->\nold v3\n<!-- pockd-context:end -->\n"
      "# tail\nkeep2\n";
  checkEqualString(ContainerRuntime::mergeManagedBlock(surrounded, "new v4"),
                   "# head\nkeep\n<!-- pockd-context:start -->\nnew v4\n"
                   "<!-- pockd-context:end -->\n# tail\nkeep2\n",
                   "text before and after the block is preserved byte for byte", __FILE__,
                   __LINE__);

  const std::string crlf =
      "# notes\r\nkeep\r\n<!-- pockd-context:start -->\nv3\n<!-- pockd-context:end -->\n";
  checkEqualString(ContainerRuntime::mergeManagedBlock(crlf, "v4"),
                   "# notes\r\nkeep\r\n<!-- pockd-context:start -->\nv4\n"
                   "<!-- pockd-context:end -->\n",
                   "crlf user bytes are not normalised", __FILE__, __LINE__);

  const std::string noTrailingNewline =
      "# notes\n<!-- pockd-context:start -->\nv3\n<!-- pockd-context:end -->";
  checkEqualString(ContainerRuntime::mergeManagedBlock(noTrailingNewline, "v4"),
                   "# notes\n<!-- pockd-context:start -->\nv4\n<!-- pockd-context:end -->\n",
                   "a block at end of file loses no bytes and is not duplicated", __FILE__,
                   __LINE__);

  const std::string orphanStart = "<!-- pockd-context:start -->\nhalf written\n";
  const std::string orphanMerged = ContainerRuntime::mergeManagedBlock(orphanStart, "v4");
  checkContains(orphanMerged, "half written", __FILE__, __LINE__);
  checkEqualString(orphanMerged,
                   "<!-- pockd-context:start -->\nv4\n<!-- pockd-context:end -->\n\n"
                   "<!-- pockd-context:start -->\nhalf written\n",
                   "a start marker with no end marker falls through to prepend", __FILE__,
                   __LINE__);

  pockd::RuntimeConfig runtimeConfig;
  runtimeConfig.hostPtyMode = true;
  runtimeConfig.contextHomePath = workDir + "/symlink-home";
  checkTrue(pockd::ensureDirectory(runtimeConfig.contextHomePath, 0755),
            "create the symlink context home", __FILE__, __LINE__);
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
  checkTrue(pockd::ensureDirectory(dirSymlinkConfig.contextHomePath, 0755),
            "create the symlink dir context home", __FILE__, __LINE__);
  const std::string outsideDir = workDir + "/outside-dir";
  checkTrue(pockd::ensureDirectory(outsideDir, 0755), "create the outside dir", __FILE__,
            __LINE__);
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
  checkTrue(pockd::ensureDirectory(tmpSymlinkConfig.contextHomePath, 0755),
            "create the symlink tmp context home", __FILE__, __LINE__);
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

std::string manifestPayload(const std::string& version, const std::string& arch,
                            const std::string& size, const std::string& sha256Hex) {
  return "pockd-daemon-update-v1\nversion=" + version + "\narch=" + arch + "\nsize=" + size +
         "\nsha256=" + sha256Hex + "\n";
}

std::string manifestText(const std::string& version, const std::string& arch,
                         const std::string& size, const std::string& sha256Hex,
                         const std::string& signatureHex) {
  return manifestPayload(version, arch, size, sha256Hex) + "sig=" + signatureHex + "\n";
}

void testUpdateManifest() {
  gCurrentTest = "UpdateManifest";
  using pockd::SelfUpdate;
  using pockd::UpdateManifest;

  const std::string sha = repeatString('a', 64);
  const std::string sig = repeatString('b', 128);
  const std::string payload = manifestPayload("0.2.0", "host", "4096", sha);
  UpdateManifest manifest;
  std::string error;
  checkTrue(SelfUpdate::parseManifest(manifestText("0.2.0", "host", "4096", sha, sig), manifest,
                                      error),
            "canonical manifest parses", __FILE__, __LINE__);
  checkEqualString(manifest.version, "0.2.0", "manifest version", __FILE__, __LINE__);
  checkEqualString(manifest.arch, "host", "manifest arch", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(manifest.size), 4096, "manifest size", __FILE__, __LINE__);
  checkEqualString(manifest.sha256Hex, sha, "manifest sha256", __FILE__, __LINE__);
  checkEqualString(manifest.signedPayload, payload, "signed payload is the first five lines",
                   __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(manifest.signature[0]), 0xbb, "signature decoded", __FILE__,
                __LINE__);

  struct BadCase {
    std::string raw;
    const char* label;
  };
  const std::vector<BadCase> kBadCases = {
      {manifestText("0.2.0", "host", "4096", sha, sig).substr(
           0, manifestText("0.2.0", "host", "4096", sha, sig).size() - 1),
       "a manifest without a trailing newline is rejected"},
      {manifestPayload("0.2.0", "host", "4096", sha), "a five line manifest is rejected"},
      {manifestText("0.2.0", "host", "4096", sha, sig) + "extra=1\n",
       "a seven line manifest is rejected"},
      {"pockd-daemon-update-v2\nversion=0.2.0\narch=host\nsize=4096\nsha256=" + sha + "\nsig=" +
           sig + "\n",
       "a wrong header is rejected"},
      {"pockd-daemon-update-v1\narch=host\nversion=0.2.0\nsize=4096\nsha256=" + sha + "\nsig=" +
           sig + "\n",
       "a swapped key order is rejected"},
      {manifestText("0.2", "host", "4096", sha, sig), "a two field version is rejected"},
      {manifestText("0.2.0-", "host", "4096", sha, sig),
       "an empty prerelease suffix is rejected"},
      {manifestText("0.2.0", "riscv", "4096", sha, sig), "an unknown arch is rejected"},
      {manifestText("0.2.0", "host", "0", sha, sig), "a zero size is rejected"},
      {manifestText("0.2.0", "host", "40x6", sha, sig), "a non decimal size is rejected"},
      {manifestText("0.2.0", "host", "99999999999999", sha, sig),
       "an oversized size field is rejected"},
      {manifestText("0.2.0", "host", "4096", repeatString('A', 64), sig),
       "upper case sha256 hex is rejected"},
      {manifestText("0.2.0", "host", "4096", repeatString('a', 63), sig),
       "a short sha256 is rejected"},
      {manifestText("0.2.0", "host", "4096", sha, repeatString('b', 127)),
       "a short signature is rejected"},
      {manifestText("0.2.0", "host", "4096", sha, repeatString('z', 128)),
       "a non hex signature is rejected"},
      {std::string(), "an empty manifest is rejected"},
  };
  for (const BadCase& entry : kBadCases) {
    UpdateManifest rejected;
    std::string rejectedError;
    checkFalse(SelfUpdate::parseManifest(entry.raw, rejected, rejectedError), entry.label, __FILE__,
               __LINE__);
    checkFalse(rejectedError.empty(), "a rejected manifest explains why", __FILE__, __LINE__);
  }

  checkEqualInt(SelfUpdate::compareSemver("0.2.0", "0.1.0"), 1, "0.2.0 is newer than 0.1.0",
                __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.1.0", "0.1.0"), 0, "the same version compares equal",
                __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.1.0", "0.2.0"), -1, "0.1.0 is older than 0.2.0",
                __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.10.0", "0.9.0"), 1,
                "minor versions compare numerically", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("1.0.0", "0.99.99"), 1, "major versions dominate",
                __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.2.1", "0.2.0"), 1,
                "patch versions compare numerically", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.2.0-rc.1", "0.2.0"), -1,
                "a prerelease is older than its release", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.2.0", "0.2.0-rc.1"), 1,
                "a release is newer than its prerelease", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.2.0-rc.2", "0.2.0-rc.1"), 1,
                "numeric prerelease identifiers compare numerically", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.2.0-rc.10", "0.2.0-rc.9"), 1,
                "numeric prerelease identifiers are not compared as text", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.2.0-rc.1", "0.2.0-rc.1.1"), -1,
                "fewer prerelease identifiers rank lower", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.2.0-alpha", "0.2.0-1"), 1,
                "alphanumeric identifiers outrank numeric ones", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.2.0-beta", "0.2.0-alpha"), 1,
                "alphanumeric identifiers compare as text", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("not-a-version", "0.1.0"), 0,
                "an unparsable version never counts as newer", __FILE__, __LINE__);
  checkEqualInt(SelfUpdate::compareSemver("0.2.0", "garbage"), 0,
                "an unparsable current version never accepts an update", __FILE__, __LINE__);

  checkTrue(SelfUpdate::isValidSemver("0.1.0"), "plain semver", __FILE__, __LINE__);
  checkTrue(SelfUpdate::isValidSemver("10.20.30-rc.1"), "semver with a prerelease", __FILE__,
            __LINE__);
  checkFalse(SelfUpdate::isValidSemver("0.1"), "two field version", __FILE__, __LINE__);
  checkFalse(SelfUpdate::isValidSemver("0.1.0.1"), "four field version", __FILE__, __LINE__);
  checkFalse(SelfUpdate::isValidSemver("0.1.0+build"), "build metadata is not accepted", __FILE__,
             __LINE__);
  checkFalse(SelfUpdate::isValidSemver("0.1.0-rc..1"), "an empty identifier is rejected", __FILE__,
             __LINE__);
  checkFalse(SelfUpdate::isValidSemver(" 0.1.0"), "leading space is rejected", __FILE__, __LINE__);
  checkFalse(SelfUpdate::isValidSemver("0.1.x"), "a non numeric field is rejected", __FILE__,
             __LINE__);
  checkFalse(SelfUpdate::isValidSemver("0.1.1234567890"), "an overlong number is rejected",
             __FILE__, __LINE__);
  checkTrue(SelfUpdate::compareSemver("9.9.9", pockd::kDaemonVersion) > 0,
            "the test candidate version outranks the compiled version", __FILE__, __LINE__);

  checkEqualString(SelfUpdate::expectedArch(),
#if defined(__ANDROID__) && defined(__aarch64__)
                   "arm64",
#else
                   "host",
#endif
                   "expected arch matches the build target", __FILE__, __LINE__);

  unsigned char header[64] = {0};
  checkFalse(SelfUpdate::hasExpectedExecutableHeader(header, sizeof(header)),
             "a zero filled header is rejected", __FILE__, __LINE__);
  header[0] = 0x7Fu;
  header[1] = 'E';
  header[2] = 'L';
  header[3] = 'F';
  header[4] = 2u;
  header[5] = 1u;
  header[16] = 2u;
  header[18] = 183u;
  checkTrue(SelfUpdate::hasExpectedExecutableHeader(header, sizeof(header)),
            "an aarch64 ELF64 executable header is accepted", __FILE__, __LINE__);
  checkFalse(SelfUpdate::hasExpectedExecutableHeader(header, 32),
             "a truncated header is rejected", __FILE__, __LINE__);
  header[16] = 1u;
  checkFalse(SelfUpdate::hasExpectedExecutableHeader(header, sizeof(header)),
             "a relocatable ELF object is rejected", __FILE__, __LINE__);
  header[16] = 3u;
  checkTrue(SelfUpdate::hasExpectedExecutableHeader(header, sizeof(header)),
            "a position independent ELF executable is accepted", __FILE__, __LINE__);
  header[4] = 1u;
  checkFalse(SelfUpdate::hasExpectedExecutableHeader(header, sizeof(header)),
             "a 32 bit ELF is rejected", __FILE__, __LINE__);
  header[4] = 2u;
  header[5] = 2u;
  checkFalse(SelfUpdate::hasExpectedExecutableHeader(header, sizeof(header)),
             "a big endian ELF is rejected", __FILE__, __LINE__);
}

void testSelfUpdateSupport(const std::string& workDir) {
  gCurrentTest = "SelfUpdateSupport";
  using pockd::SelfUpdate;

  const std::string selfPath = SelfUpdate::resolveSelfExePath();
  checkFalse(selfPath.empty(), "the test binary resolves its own path", __FILE__, __LINE__);
  checkTrue(!selfPath.empty() && selfPath.front() == '/', "the resolved path is absolute", __FILE__,
            __LINE__);
  checkTrue(::access(selfPath.c_str(), X_OK) == 0, "the resolved path is executable", __FILE__,
            __LINE__);

  const std::string stageDir = workDir + "/update-state";
  checkTrue(pockd::ensureDirectory(stageDir, 0700), "create a state directory", __FILE__, __LINE__);
  const std::string binaryCopy = workDir + "/pockd-copy";
  checkTrue(writeTextFile(binaryCopy, "not really a binary\n", 0755), "create a binary stand in",
            __FILE__, __LINE__);

#ifdef __linux__
  const std::string exeParent = pockd::parentDirectory(selfPath);
  const std::string sameDeviceState = exeParent + "/pockd-update-state";
  checkTrue(pockd::ensureDirectory(sameDeviceState, 0700),
            "create a state directory beside the running binary", __FILE__, __LINE__);
  checkTrue(SelfUpdate::supported(sameDeviceState, selfPath),
            "a writable directory on the state filesystem supports self-update", __FILE__,
            __LINE__);
  checkFalse(SelfUpdate::supported(sameDeviceState, binaryCopy),
             "a path that is not the running binary is unsupported", __FILE__, __LINE__);
  removeTree(sameDeviceState);
#else
  checkTrue(SelfUpdate::supported(stageDir, binaryCopy),
            "a writable directory on the state filesystem supports self-update", __FILE__,
            __LINE__);
#endif
  checkFalse(SelfUpdate::supported("", binaryCopy), "an empty state directory is unsupported",
             __FILE__, __LINE__);
  checkFalse(SelfUpdate::supported(stageDir, ""), "an empty binary path is unsupported", __FILE__,
             __LINE__);
  checkFalse(SelfUpdate::supported(stageDir, "pockd-copy"), "a relative path is unsupported",
             __FILE__, __LINE__);
  checkFalse(SelfUpdate::supported(stageDir, workDir + "/missing-binary"),
             "a missing binary is unsupported", __FILE__, __LINE__);
  checkFalse(SelfUpdate::supported(stageDir, workDir), "a directory is not a binary", __FILE__,
             __LINE__);
  checkFalse(SelfUpdate::supported(workDir + "/missing-state", binaryCopy),
             "a missing state directory is unsupported", __FILE__, __LINE__);
  checkFalse(SelfUpdate::supported(binaryCopy, binaryCopy),
             "a regular file is not a state directory", __FILE__, __LINE__);

  std::string stagedPath;
  pockd::UniqueFd stagedFd;
  std::string error;
  checkTrue(SelfUpdate::createStagedFile(stageDir, stagedPath, stagedFd, error),
            "stage a file inside the state directory", __FILE__, __LINE__);
  checkTrue(stagedFd.valid(), "the staged file descriptor is open", __FILE__, __LINE__);
  stagedFd.reset();
  checkContains(stagedPath, stageDir + "/pockd.update.", __FILE__, __LINE__);
  struct stat stagedInfo {};
  checkTrue(::stat(stagedPath.c_str(), &stagedInfo) == 0, "the staged file exists", __FILE__,
            __LINE__);
  checkEqualInt(static_cast<long long>(stagedInfo.st_mode & 0777), 0600,
                "the staged file is private and not executable before verification", __FILE__,
                __LINE__);
  checkFalse(SelfUpdate::createStagedFile(workDir + "/missing-state", stagedPath, stagedFd, error),
             "staging into a missing directory fails", __FILE__, __LINE__);
  ::unlink((stageDir + "/pockd.update.probe.tmp").c_str());

  const std::string staleOne = stageDir + "/pockd.update.aa11bb22.tmp";
  const std::string staleTwo = stageDir + "/pockd.update.deadbeef.tmp";
  const std::string keptPrev = stageDir + "/pockd.prev";
  const std::string keptToken = stageDir + "/pockd.token";
  const std::string keptPartial = stageDir + "/pockd.update.nosuffix";
  const std::string keptStaleDir = stageDir + "/pockd.update.adirectory.tmp";
  checkTrue(writeTextFile(staleOne, "stale\n", 0600), "write the first stale stage file", __FILE__,
            __LINE__);
  checkTrue(writeTextFile(staleTwo, "stale\n", 0600), "write the second stale stage file",
            __FILE__, __LINE__);
  checkTrue(writeTextFile(keptPrev, "rollback\n", 0700), "write a rollback binary", __FILE__,
            __LINE__);
  checkTrue(writeTextFile(keptToken, "token\n", 0600), "write an unrelated state file", __FILE__,
            __LINE__);
  checkTrue(writeTextFile(keptPartial, "no suffix\n", 0600), "write a prefix only file", __FILE__,
            __LINE__);
  checkTrue(pockd::ensureDirectory(keptStaleDir, 0700), "create a directory that looks staged",
            __FILE__, __LINE__);
  SelfUpdate::pruneStaleStageFiles(stageDir);
  checkTrue(::access(staleOne.c_str(), F_OK) != 0, "the first stale stage file is pruned", __FILE__,
            __LINE__);
  checkTrue(::access(staleTwo.c_str(), F_OK) != 0, "the second stale stage file is pruned",
            __FILE__, __LINE__);
  checkTrue(::access(keptPrev.c_str(), F_OK) == 0, "pruning keeps the rollback binary", __FILE__,
            __LINE__);
  checkTrue(::access(keptToken.c_str(), F_OK) == 0, "pruning keeps unrelated state files",
            __FILE__, __LINE__);
  checkTrue(::access(keptPartial.c_str(), F_OK) == 0, "pruning keeps files without the suffix",
            __FILE__, __LINE__);
  checkTrue(::access(keptStaleDir.c_str(), F_OK) == 0, "pruning never removes directories",
            __FILE__, __LINE__);
  SelfUpdate::pruneStaleStageFiles(workDir + "/missing-state");
  removeTree(keptStaleDir);
  ::unlink(keptPrev.c_str());
  ::unlink(keptToken.c_str());
  ::unlink(keptPartial.c_str());

  std::string probeError;
  checkFalse(SelfUpdate::probeStagedBinary(workDir + "/missing-binary", "9.9.9", probeError),
             "probing a missing binary fails", __FILE__, __LINE__);
  const std::string wrongVersionProbe = workDir + "/fake-pockd";
  checkTrue(writeTextFile(wrongVersionProbe, "#!/bin/sh\nprintf 'pockd 0.0.1\\n'\n", 0755),
            "write a probe stand in", __FILE__, __LINE__);
  checkFalse(SelfUpdate::probeStagedBinary(wrongVersionProbe, "9.9.9", probeError),
             "a probe that reports another version fails", __FILE__, __LINE__);
  checkContains(probeError, "pockd 0.0.1", __FILE__, __LINE__);
  const std::string matchingProbe = workDir + "/fake-pockd-999";
  checkTrue(writeTextFile(matchingProbe, "#!/bin/sh\nprintf 'pockd 9.9.9\\n'\n", 0755),
            "write a matching probe stand in", __FILE__, __LINE__);
  checkTrue(SelfUpdate::probeStagedBinary(matchingProbe, "9.9.9", probeError),
            "a probe that reports the manifest version passes", __FILE__, __LINE__);
  const std::string failingProbe = workDir + "/fake-pockd-fail";
  checkTrue(writeTextFile(failingProbe, "#!/bin/sh\nprintf 'pockd 9.9.9\\n'\nexit 3\n", 0755),
            "write a failing probe stand in", __FILE__, __LINE__);
  checkFalse(SelfUpdate::probeStagedBinary(failingProbe, "9.9.9", probeError),
             "a probe that exits non zero fails", __FILE__, __LINE__);
  checkContains(probeError, "exit code 3", __FILE__, __LINE__);
  const std::string hangingProbe = workDir + "/fake-pockd-hang";
  checkTrue(writeTextFile(hangingProbe, "#!/bin/sh\nsleep 30\n", 0755),
            "write a hanging probe stand in", __FILE__, __LINE__);
  checkFalse(SelfUpdate::probeStagedBinary(hangingProbe, "9.9.9", probeError),
             "a probe that never answers is killed", __FILE__, __LINE__);
  checkContains(probeError, "within", __FILE__, __LINE__);
}

void testResizeRootfs(const std::string& workDir) {
  gCurrentTest = "ResizeRootfs";
  using pockd::ContainerRuntime;
  using pockd::FsckStatus;

  const std::uint64_t reserve = pockd::kResizeSafetyReserveBytes;
  checkTrue(ContainerRuntime::hasRoomForResize(1000, 2000, 1000 + reserve),
            "growth plus the reserve fits", __FILE__, __LINE__);
  checkFalse(ContainerRuntime::hasRoomForResize(1000, 2000, 999 + reserve),
            "one byte below the reserve is refused", __FILE__, __LINE__);
  checkFalse(ContainerRuntime::hasRoomForResize(2000, 1000, reserve * 4),
            "shrinking never has room", __FILE__, __LINE__);
  checkFalse(ContainerRuntime::hasRoomForResize(2000, 2000, reserve * 4),
            "an equal target never has room", __FILE__, __LINE__);
  checkFalse(ContainerRuntime::hasRoomForResize(0, UINT64_MAX, UINT64_MAX),
            "an overflowing target is refused", __FILE__, __LINE__);

  const std::string mockFsckClean = workDir + "/resize-fsck-clean";
  const std::string mockFsckRepaired = workDir + "/resize-fsck-repaired";
  const std::string mockFsckBroken = workDir + "/resize-fsck-broken";
  const std::string mockResizeOk = workDir + "/resize-tool-ok";
  const std::string mockResizeFail = workDir + "/resize-tool-fail";
  checkTrue(writeTextFile(mockFsckClean, "#!/bin/sh\nexit 0\n", 0755), "write clean fsck mock",
            __FILE__, __LINE__);
  checkTrue(writeTextFile(mockFsckRepaired,
                          "#!/bin/sh\nprintf 'fixed   two   blocks\\n'\nexit 1\n", 0755),
            "write repairing fsck mock", __FILE__, __LINE__);
  checkTrue(writeTextFile(mockFsckBroken, "#!/bin/sh\nprintf 'bad superblock\\n'\nexit 8\n", 0755),
            "write failing fsck mock", __FILE__, __LINE__);
  checkTrue(writeTextFile(mockResizeOk, "#!/bin/sh\nexit 0\n", 0755), "write resize2fs mock",
            __FILE__, __LINE__);
  checkTrue(writeTextFile(mockResizeFail,
                          "#!/bin/sh\nprintf 'cannot resize\\n' >&2\nexit 1\n", 0755),
            "write failing resize2fs mock", __FILE__, __LINE__);
  const std::string resizeMarker = workDir + "/resize-once.marker";
  const std::string mockResizeOnce = workDir + "/resize-tool-once";
  checkTrue(writeTextFile(mockResizeOnce,
                          "#!/bin/sh\nif [ -e '" + resizeMarker +
                              "' ]; then printf 'cannot resize\\n' >&2; exit 1; fi\n: > '" +
                              resizeMarker + "'\nexit 0\n",
                          0755),
            "write a resize2fs mock that only succeeds once", __FILE__, __LINE__);

  const auto makeConfig = [&](const std::string& imagePath, const std::string& fsck,
                              const std::string& resize) {
    pockd::RuntimeConfig config;
    config.hostPtyMode = true;
    config.mount.rootfsKind = pockd::RootfsKind::kExt4Image;
    config.mount.rootfsPath = imagePath;
    config.mount.mountPoint = workDir + "/resize-root";
    config.e2fsckPath = fsck;
    config.resize2fsPath = resize;
    config.resizeFsckTimeoutMs = 5000;
    config.resize2fsTimeoutMs = 5000;
    return config;
  };

  const std::uint64_t fourMegabytes = 4ull * 1024ull * 1024ull;
  const std::uint64_t eightMegabytes = 8ull * 1024ull * 1024ull;

  {
    pockd::RuntimeConfig config = makeConfig(workDir + "/dir-mode", mockFsckClean, mockResizeOk);
    config.mount.rootfsKind = pockd::RootfsKind::kDirectory;
    ContainerRuntime runtime(config);
    const ContainerRuntime::ResizeOutcome outcome = runtime.resizeRootfsImage(eightMegabytes);
    checkFalse(outcome.ok, "directory mode refuses to resize", __FILE__, __LINE__);
    checkContains(outcome.error, "requires a rootfs image", __FILE__, __LINE__);
    checkFalse(outcome.fsckRan, "directory mode never runs e2fsck", __FILE__, __LINE__);
  }

  {
    ContainerRuntime runtime(makeConfig(workDir + "/missing.img", mockFsckClean, mockResizeOk));
    const ContainerRuntime::ResizeOutcome outcome = runtime.resizeRootfsImage(eightMegabytes);
    checkFalse(outcome.ok, "a missing image refuses to resize", __FILE__, __LINE__);
    checkContains(outcome.error, "cannot open rootfs image", __FILE__, __LINE__);
  }

  {
    const std::string imagePath = workDir + "/shrink.img";
    checkTrue(createSparseFile(imagePath, fourMegabytes), "create the shrink test image", __FILE__,
              __LINE__);
    ContainerRuntime runtime(makeConfig(imagePath, mockFsckClean, mockResizeOk));
    const ContainerRuntime::ResizeOutcome outcome =
        runtime.resizeRootfsImage(2ull * 1024ull * 1024ull);
    checkFalse(outcome.ok, "shrinking is refused", __FILE__, __LINE__);
    checkContains(outcome.error, "shrinking rootfs is not supported", __FILE__, __LINE__);
    checkFalse(outcome.fsckRan, "a refused shrink never runs e2fsck", __FILE__, __LINE__);
  }

  {
    const std::string imagePath = workDir + "/space.img";
    checkTrue(createSparseFile(imagePath, fourMegabytes), "create the free space test image",
              __FILE__, __LINE__);
    ContainerRuntime runtime(makeConfig(imagePath, mockFsckClean, mockResizeOk));
    const std::int64_t available = ContainerRuntime::availableBytesAt(workDir);
    checkTrue(available > 0, "the test filesystem reports available bytes", __FILE__, __LINE__);
    const ContainerRuntime::ResizeOutcome outcome =
        runtime.resizeRootfsImage(fourMegabytes + static_cast<std::uint64_t>(available) + 1);
    checkFalse(outcome.ok, "a target larger than the free space is refused", __FILE__, __LINE__);
    checkContains(outcome.error, "insufficient free space on", __FILE__, __LINE__);
    checkFalse(outcome.fsckRan, "a refused target never runs e2fsck", __FILE__, __LINE__);
  }

  {
    const std::string imagePath = workDir + "/locked.img";
    checkTrue(createSparseFile(imagePath, fourMegabytes), "create the lock test image", __FILE__,
              __LINE__);
    const int holder = ::open(imagePath.c_str(), O_RDWR);
    checkTrue(holder >= 0, "open the image to hold a lock", __FILE__, __LINE__);
    checkTrue(holder < 0 || ::flock(holder, LOCK_EX | LOCK_NB) == 0, "hold an exclusive lock",
              __FILE__, __LINE__);
    ContainerRuntime runtime(makeConfig(imagePath, mockFsckClean, mockResizeOk));
    const ContainerRuntime::ResizeOutcome outcome = runtime.resizeRootfsImage(eightMegabytes);
    checkFalse(outcome.ok, "a locked image refuses to resize", __FILE__, __LINE__);
    checkContains(outcome.error, "is busy", __FILE__, __LINE__);
    if (holder >= 0) {
      ::flock(holder, LOCK_UN);
      ::close(holder);
    }
  }

  {
    const std::string imagePath = workDir + "/broken.img";
    checkTrue(createSparseFile(imagePath, fourMegabytes), "create the broken fsck test image",
              __FILE__, __LINE__);
    ContainerRuntime runtime(makeConfig(imagePath, mockFsckBroken, mockResizeOk));
    const ContainerRuntime::ResizeOutcome outcome = runtime.resizeRootfsImage(eightMegabytes);
    checkFalse(outcome.ok, "a failing e2fsck stops the resize", __FILE__, __LINE__);
    checkTrue(outcome.fsckRan, "the failing e2fsck ran", __FILE__, __LINE__);
    checkTrue(outcome.fsckStatus == FsckStatus::kFailed, "the fsck status is failed", __FILE__,
              __LINE__);
    checkContains(outcome.error, "exit code 8", __FILE__, __LINE__);
    checkContains(outcome.fsckMessage, "bad superblock", __FILE__, __LINE__);
    struct stat info {};
    checkTrue(::stat(imagePath.c_str(), &info) == 0, "the broken image still exists", __FILE__,
              __LINE__);
    checkEqualInt(static_cast<long long>(info.st_size), static_cast<long long>(fourMegabytes),
                  "a refused resize never grows the image", __FILE__, __LINE__);
    runtime.applyResizeOutcome(outcome);
    checkEqualString(pockd::fsckStatusName(runtime.fsckStatus()), "failed",
                     "the runtime records the failed check", __FILE__, __LINE__);
    checkContains(runtime.fsckMessage(), "bad superblock", __FILE__, __LINE__);
  }

  {
    const std::string imagePath = workDir + "/resize-fail.img";
    checkTrue(createSparseFile(imagePath, fourMegabytes), "create the resize2fs failure image",
              __FILE__, __LINE__);
    ContainerRuntime runtime(makeConfig(imagePath, mockFsckClean, mockResizeFail));
    const ContainerRuntime::ResizeOutcome outcome = runtime.resizeRootfsImage(eightMegabytes);
    checkFalse(outcome.ok, "a failing resize2fs reports an error", __FILE__, __LINE__);
    checkContains(outcome.error, "resize2fs failed: exit code 1", __FILE__, __LINE__);
    checkContains(outcome.error, "cannot resize", __FILE__, __LINE__);
    runtime.applyResizeOutcome(outcome);
    const ContainerRuntime::RootfsUsage usage = runtime.rootfsUsage();
    checkEqualInt(static_cast<long long>(usage.totalBytes),
                  static_cast<long long>(eightMegabytes),
                  "the image file keeps the grown size after a resize2fs failure", __FILE__,
                  __LINE__);
  }

  {
    const std::string imagePath = workDir + "/resize-ok.img";
    checkTrue(createSparseFile(imagePath, fourMegabytes), "create the success image", __FILE__,
              __LINE__);
    ContainerRuntime runtime(makeConfig(imagePath, mockFsckRepaired, mockResizeOk));
    const ContainerRuntime::RootfsUsage before = runtime.rootfsUsage();
    checkEqualInt(static_cast<long long>(before.totalBytes),
                  static_cast<long long>(fourMegabytes), "a stopped image reports its file size",
                  __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(before.usedBytes), -1,
                  "used bytes are unknown before the first mount", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(before.freeBytes), -1,
                  "free bytes are unknown before the first mount", __FILE__, __LINE__);
    checkTrue(before.dataFreeBytes > 0, "the data filesystem reports free bytes", __FILE__,
              __LINE__);

    const ContainerRuntime::ResizeOutcome outcome = runtime.resizeRootfsImage(eightMegabytes);
    checkTrue(outcome.ok, "the mocked resize succeeds", __FILE__, __LINE__);
    checkEqualString(outcome.error, "", "a successful resize reports no error", __FILE__, __LINE__);
    checkTrue(outcome.fsckStatus == FsckStatus::kRepaired, "exit 1 is reported as repaired",
              __FILE__, __LINE__);
    checkEqualString(outcome.fsckMessage, "fixed two blocks",
                     "the fsck message collapses whitespace", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(outcome.totalBytes),
                  static_cast<long long>(eightMegabytes), "the outcome reports the new size",
                  __FILE__, __LINE__);
    struct stat info {};
    checkTrue(::stat(imagePath.c_str(), &info) == 0, "the resized image exists", __FILE__,
              __LINE__);
    checkEqualInt(static_cast<long long>(info.st_size), static_cast<long long>(eightMegabytes),
                  "the image file grew to the target", __FILE__, __LINE__);

    runtime.applyResizeOutcome(outcome);
    const ContainerRuntime::RootfsUsage after = runtime.rootfsUsage();
    checkEqualInt(static_cast<long long>(after.totalBytes),
                  static_cast<long long>(eightMegabytes), "status reports the new total", __FILE__,
                  __LINE__);
    checkEqualInt(static_cast<long long>(after.usedBytes), -1,
                  "used bytes are invalidated by a resize", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(after.freeBytes), -1,
                  "free bytes are invalidated by a resize", __FILE__, __LINE__);
    checkEqualString(pockd::fsckStatusName(runtime.fsckStatus()), "repaired",
                     "the runtime records the repaired check", __FILE__, __LINE__);
  }

  {
    const std::string imagePath = workDir + "/skipped-fsck.img";
    checkTrue(createSparseFile(imagePath, fourMegabytes), "create the skipped fsck test image",
              __FILE__, __LINE__);
    ContainerRuntime runtime(
        makeConfig(imagePath, workDir + "/absent-e2fsck", mockResizeOk));
    const ContainerRuntime::ResizeOutcome outcome = runtime.resizeRootfsImage(eightMegabytes);
    checkFalse(outcome.ok, "a skipped e2fsck stops the resize", __FILE__, __LINE__);
    checkTrue(outcome.fsckRan, "the skipped check is recorded as having run", __FILE__, __LINE__);
    checkTrue(outcome.fsckStatus == FsckStatus::kSkipped, "the fsck status is skipped", __FILE__,
              __LINE__);
    checkContains(outcome.error, "did not confirm the rootfs image", __FILE__, __LINE__);
    checkFalse(outcome.imageGrown, "a skipped check never grows the image", __FILE__, __LINE__);
    struct stat info {};
    checkTrue(::stat(imagePath.c_str(), &info) == 0, "the unchecked image still exists", __FILE__,
              __LINE__);
    checkEqualInt(static_cast<long long>(info.st_size), static_cast<long long>(fourMegabytes),
                  "a skipped check leaves the image at its original size", __FILE__, __LINE__);
    runtime.applyResizeOutcome(outcome);
    checkEqualString(pockd::fsckStatusName(runtime.fsckStatus()), "skipped",
                     "the runtime records the skipped check", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(runtime.rootfsUsage().imageBytes),
                  static_cast<long long>(fourMegabytes),
                  "usage still reports the original image size", __FILE__, __LINE__);
  }

  {
    const std::string imagePath = workDir + "/cache-invalidate.img";
    const std::uint64_t sixMegabytes = 6ull * 1024ull * 1024ull;
    checkTrue(createSparseFile(imagePath, fourMegabytes),
              "create the cache invalidation test image", __FILE__, __LINE__);
    ContainerRuntime runtime(makeConfig(imagePath, mockFsckClean, mockResizeOnce));
    const ContainerRuntime::ResizeOutcome first = runtime.resizeRootfsImage(sixMegabytes);
    checkTrue(first.ok, "the first resize succeeds and caches the total", __FILE__, __LINE__);
    checkTrue(first.imageGrown, "the first resize grew the image", __FILE__, __LINE__);
    runtime.applyResizeOutcome(first);
    checkEqualInt(static_cast<long long>(runtime.rootfsUsage().totalBytes),
                  static_cast<long long>(sixMegabytes), "the cached total follows the resize",
                  __FILE__, __LINE__);

    const ContainerRuntime::ResizeOutcome second = runtime.resizeRootfsImage(eightMegabytes);
    checkFalse(second.ok, "the second resize fails inside resize2fs", __FILE__, __LINE__);
    checkContains(second.error, "resize2fs failed: exit code 1", __FILE__, __LINE__);
    checkTrue(second.imageGrown, "the image already grew before resize2fs failed", __FILE__,
              __LINE__);
    checkEqualInt(static_cast<long long>(second.imageBytes),
                  static_cast<long long>(eightMegabytes),
                  "the failed outcome reports the grown image size", __FILE__, __LINE__);
    runtime.applyResizeOutcome(second);
    const ContainerRuntime::RootfsUsage usage = runtime.rootfsUsage();
    checkEqualInt(static_cast<long long>(usage.totalBytes),
                  static_cast<long long>(eightMegabytes),
                  "a grown image invalidates the stale cached total", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(usage.imageBytes),
                  static_cast<long long>(eightMegabytes), "usage reports the grown image size",
                  __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(usage.usedBytes), -1,
                  "a grown image invalidates the cached used bytes", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(usage.freeBytes), -1,
                  "a grown image invalidates the cached free bytes", __FILE__, __LINE__);
  }

  {
    pockd::RuntimeConfig config = makeConfig(workDir + "/directory-usage", mockFsckClean,
                                             mockResizeOk);
    config.mount.rootfsKind = pockd::RootfsKind::kDirectory;
    config.mount.rootfsPath = workDir;
    ContainerRuntime runtime(config);
    const ContainerRuntime::RootfsUsage usage = runtime.rootfsUsage();
    checkEqualInt(static_cast<long long>(usage.totalBytes), 0,
                  "directory mode reports no rootfs total", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(usage.usedBytes), -1,
                  "directory mode reports no rootfs usage", __FILE__, __LINE__);
    checkTrue(usage.dataFreeBytes > 0, "directory mode still reports data free bytes", __FILE__,
              __LINE__);
  }
}

void testLogRotation(const std::string& workDir) {
  gCurrentTest = "LogRotation";

  const std::string base = workDir + "/logs";
  checkTrue(pockd::ensureDirectory(base, 0700), "create the log work directory", __FILE__,
            __LINE__);

  checkEqualInt(static_cast<long long>(pockd::LogSink::clampMaxBytes(1)),
                static_cast<long long>(pockd::LogSink::kMinMaxBytes),
                "clampMaxBytes raises a tiny cap", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(pockd::LogSink::clampMaxBytes(99999999999ULL)),
                static_cast<long long>(pockd::LogSink::kMaxMaxBytes),
                "clampMaxBytes lowers an oversize cap", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(pockd::LogSink::clampMaxBytes(0)), 0,
                "a zero cap stays zero", __FILE__, __LINE__);
  checkEqualInt(pockd::LogSink::clampKeep(0), 1, "clampKeep raises zero", __FILE__, __LINE__);
  checkEqualInt(pockd::LogSink::clampKeep(9), pockd::LogSink::kMaxKeep, "clampKeep lowers nine",
                __FILE__, __LINE__);

  std::string collision;
  checkTrue(pockd::LogSink::pathCollides(base + "/run/pockd.log", base + "/run", base + "/token",
                                         base + "/rootfs.img", collision),
            "a log path inside the bridge runtime directory is refused", __FILE__, __LINE__);
  checkContains(collision, "bridge runtime directory", __FILE__, __LINE__);
  collision.clear();
  checkTrue(pockd::LogSink::pathCollides(base + "/token", base + "/run", base + "/token",
                                         base + "/rootfs.img", collision),
            "a log path equal to the token file is refused", __FILE__, __LINE__);
  collision.clear();
  checkTrue(pockd::LogSink::pathCollides(base + "/rootfs.img", base + "/run", base + "/token",
                                         base + "/rootfs.img", collision),
            "a log path equal to the rootfs is refused", __FILE__, __LINE__);
  collision.clear();
  checkFalse(pockd::LogSink::pathCollides(base + "/pockd.log", base + "/run", base + "/token",
                                          base + "/rootfs.img", collision),
             "a sibling log path is accepted", __FILE__, __LINE__);

  const std::size_t cap = pockd::LogSink::kMinMaxBytes;
  const std::string chunk(cap + 16384u, 'x');
  const std::string symlinkPath = base + "/symlinked.log";
  const std::string fifoPath = base + "/fifo.log";
  const std::string plainPath = base + "/plain.log";
  const std::string cappedPath = base + "/capped.log";
  const std::string keep3Path = base + "/keep3.log";
  const std::string uncappedPath = base + "/uncapped.log";
  const std::string throttlePath = base + "/throttle.log";
  const std::string legacyPath = base + "/legacy.log";
  const std::string oversizedGenerationPath = base + "/oversized.log";
  checkTrue(::symlink("/tmp/pockd-log-sink-target", symlinkPath.c_str()) == 0,
            "stage a symlinked log path", __FILE__, __LINE__);
  checkTrue(::mkfifo(fifoPath.c_str(), 0600) == 0, "stage a fifo log path", __FILE__, __LINE__);

  const int savedOut = ::dup(STDOUT_FILENO);
  const int savedErr = ::dup(STDERR_FILENO);

  std::string symlinkError;
  std::string fifoError;
  std::string plainError;
  bool symlinkOpened = false;
  bool fifoOpened = false;
  bool plainOpened = false;
  bool plainIsCloexec = false;
  bool stdoutIsCloexec = true;
  bool stderrIsCloexec = true;
  std::size_t smallSize = 0;
  bool smallRotated = false;
  bool smallHasGeneration = false;
  bool cappedRotated = false;
  std::string cappedGenerationBody;
  std::size_t cappedFreshSize = 0;
  int boundedGenerations = 0;
  bool boundedOverflow = false;
  std::size_t boundedLive = 0;
  std::size_t boundedFirst = 0;
  bool keep3First = false;
  bool keep3Second = false;
  bool keep3Third = false;
  bool keep3Fourth = false;
  bool uncappedRotated = false;
  std::size_t uncappedSize = 0;
  int throttledRotations = 0;
  bool legacyOpened = false;
  std::size_t legacyLiveSize = 0;
  bool legacyPromoted = false;
  bool oversizedOpened = false;
  bool oversizedGenerationKept = false;
  bool oversizedFreshGenerationKept = false;
  bool sinkFdAboveStderr = false;

  {
    pockd::LogSink sink;
    symlinkOpened = sink.open(symlinkPath, cap, 1, symlinkError);
    fifoOpened = sink.open(fifoPath, cap, 1, fifoError);

    plainOpened = sink.open(plainPath, cap, 1, plainError);
    if (plainOpened) {
      std::fprintf(stderr, "pockd: log sink smoke line\n");
      std::fflush(stderr);
      const int sinkFlags = ::fcntl(sink.descriptor(), F_GETFD, 0);
      plainIsCloexec = sinkFlags >= 0 && (sinkFlags & FD_CLOEXEC) != 0;
      const int outFlags = ::fcntl(STDOUT_FILENO, F_GETFD, 0);
      const int errFlags = ::fcntl(STDERR_FILENO, F_GETFD, 0);
      stdoutIsCloexec = outFlags < 0 || (outFlags & FD_CLOEXEC) != 0;
      stderrIsCloexec = errFlags < 0 || (errFlags & FD_CLOEXEC) != 0;
      std::fprintf(stderr, "%s", std::string(1024, 'a').c_str());
      std::fflush(stderr);
      smallRotated = sink.maybeRotate(true);
      smallSize = fileSize(plainPath);
      smallHasGeneration = ::access((plainPath + ".1").c_str(), F_OK) == 0;
    }
    sink.close();
  }

  {
    pockd::LogSink sink;
    std::string error;
    if (sink.open(cappedPath, cap, 1, error)) {
      std::fprintf(stderr, "%s", chunk.c_str());
      std::fflush(stderr);
      cappedRotated = sink.maybeRotate(true);
      readWholeFile(cappedPath + ".1", cappedGenerationBody);
      cappedFreshSize = fileSize(cappedPath);
      for (int round = 0; round < 20; ++round) {
        std::fprintf(stderr, "%s", chunk.c_str());
        std::fflush(stderr);
        std::ignore = sink.maybeRotate(true);
      }
      boundedLive = fileSize(cappedPath);
      boundedFirst = fileSize(cappedPath + ".1");
      boundedGenerations = ::access((cappedPath + ".1").c_str(), F_OK) == 0 ? 1 : 0;
      boundedOverflow = ::access((cappedPath + ".2").c_str(), F_OK) == 0;
    }
    sink.close();
  }

  {
    pockd::LogSink sink;
    std::string error;
    if (sink.open(throttlePath, cap, 1, error)) {
      std::fprintf(stderr, "%s", chunk.c_str());
      std::fflush(stderr);
      if (sink.maybeRotate(false)) {
        throttledRotations += 1;
      }
      std::fprintf(stderr, "%s", chunk.c_str());
      std::fflush(stderr);
      if (sink.maybeRotate(false)) {
        throttledRotations += 1;
      }
    }
    sink.close();
  }

  {
    pockd::LogSink sink;
    std::string error;
    if (sink.open(keep3Path, cap, 3, error)) {
      for (int round = 0; round < 3; ++round) {
        std::fprintf(stderr, "%s", chunk.c_str());
        std::fflush(stderr);
        std::ignore = sink.maybeRotate(true);
      }
      keep3First = ::access((keep3Path + ".1").c_str(), F_OK) == 0;
      keep3Second = ::access((keep3Path + ".2").c_str(), F_OK) == 0;
      keep3Third = ::access((keep3Path + ".3").c_str(), F_OK) == 0;
      keep3Fourth = ::access((keep3Path + ".4").c_str(), F_OK) == 0;
    }
    sink.close();
  }

  {
    pockd::LogSink sink;
    std::string error;
    if (sink.open(uncappedPath, 0, 1, error)) {
      std::fprintf(stderr, "%s", chunk.c_str());
      std::fflush(stderr);
      uncappedRotated = sink.maybeRotate(true);
      uncappedSize = fileSize(uncappedPath);
    }
    sink.close();
  }

  {
    writeTextFile(legacyPath, std::string(cap * 4u, 'L'), 0600);
    writeTextFile(legacyPath + ".1", std::string(cap * 4u, 'G'), 0600);
    pockd::LogSink sink;
    std::string error;
    legacyOpened = sink.open(legacyPath, cap, 1, error);
    if (legacyOpened) {
      sinkFdAboveStderr = sink.descriptor() > STDERR_FILENO;
      legacyLiveSize = fileSize(legacyPath);
      std::ignore = sink.maybeRotate(true);
      legacyPromoted = ::access((legacyPath + ".1").c_str(), F_OK) == 0;
    }
    sink.close();
  }

  {
    writeTextFile(oversizedGenerationPath + ".1", std::string(cap * 4u, 'O'), 0600);
    pockd::LogSink sink;
    std::string error;
    oversizedOpened = sink.open(oversizedGenerationPath, cap, 1, error);
    if (oversizedOpened) {
      oversizedGenerationKept = ::access((oversizedGenerationPath + ".1").c_str(), F_OK) == 0;
      std::fprintf(stderr, "%s", chunk.c_str());
      std::fflush(stderr);
      std::ignore = sink.maybeRotate(true);
      oversizedFreshGenerationKept =
          ::access((oversizedGenerationPath + ".1").c_str(), F_OK) == 0;
    }
    sink.close();
  }

  ::dup2(savedOut, STDOUT_FILENO);
  ::dup2(savedErr, STDERR_FILENO);
  ::close(savedOut);
  ::close(savedErr);

  checkFalse(symlinkOpened, "a symlinked log path is refused", __FILE__, __LINE__);
  checkContains(symlinkError, symlinkPath, __FILE__, __LINE__);
  checkFalse(fifoOpened, "a fifo log path is refused without blocking", __FILE__, __LINE__);
  checkContains(fifoError, fifoPath, __FILE__, __LINE__);

  checkTrue(plainOpened, "a regular log path opens", __FILE__, __LINE__);
  std::string plainBody;
  readWholeFile(plainPath, plainBody);
  checkContains(plainBody, "pockd: log sink smoke line", __FILE__, __LINE__);
  checkTrue(plainIsCloexec, "the sink keeps its own descriptor close-on-exec", __FILE__, __LINE__);
  checkFalse(stdoutIsCloexec, "stdout survives exec", __FILE__, __LINE__);
  checkFalse(stderrIsCloexec, "stderr survives exec", __FILE__, __LINE__);
  checkFalse(smallRotated, "a log below the cap does not rotate", __FILE__, __LINE__);
  checkFalse(smallHasGeneration, "no generation file appears below the cap", __FILE__, __LINE__);
  checkTrue(smallSize > 1024, "the log keeps growing below the cap", __FILE__, __LINE__);

  checkTrue(cappedRotated, "a log above the cap rotates once", __FILE__, __LINE__);
  checkTrue(cappedGenerationBody.size() >= chunk.size(),
            "the rotated generation keeps the bytes that overflowed", __FILE__, __LINE__);
  checkTrue(cappedFreshSize > 0 && cappedFreshSize < cap,
            "the live log is small and fresh after a rotation", __FILE__, __LINE__);
  checkEqualInt(boundedGenerations, 1, "keep = 1 retains exactly one generation", __FILE__,
                __LINE__);
  checkFalse(boundedOverflow, "keep = 1 never creates a second generation", __FILE__, __LINE__);
  checkTrue(boundedLive < 2 * cap, "the live log stays under twice the cap", __FILE__, __LINE__);
  checkTrue(boundedFirst < 2 * cap, "the generation stays under twice the cap", __FILE__,
            __LINE__);
  checkEqualInt(throttledRotations, 1, "the rotate check is throttled to one pass per interval",
                __FILE__, __LINE__);

  checkTrue(keep3First, "keep = 3 retains the first generation", __FILE__, __LINE__);
  checkTrue(keep3Second, "keep = 3 retains the second generation", __FILE__, __LINE__);
  checkTrue(keep3Third, "keep = 3 retains the third generation", __FILE__, __LINE__);
  checkFalse(keep3Fourth, "keep = 3 never creates a fourth generation", __FILE__, __LINE__);

  checkFalse(uncappedRotated, "a zero cap disables rotation", __FILE__, __LINE__);
  checkTrue(uncappedSize >= chunk.size(), "a zero cap lets the log grow past any threshold",
            __FILE__, __LINE__);
  checkTrue(::access((uncappedPath + ".1").c_str(), F_OK) != 0,
            "a zero cap never creates a generation", __FILE__, __LINE__);

  checkTrue(legacyOpened, "a legacy oversized log opens", __FILE__, __LINE__);
  checkTrue(sinkFdAboveStderr, "the sink descriptor never aliases a standard descriptor",
            __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(legacyLiveSize), 0,
                "a legacy log past the disk bound is recycled at open instead of promoted",
                __FILE__, __LINE__);
  checkFalse(legacyPromoted,
             "a legacy oversized generation is never kept as the retained generation", __FILE__,
             __LINE__);

  checkTrue(oversizedOpened, "a log with an oversized generation opens", __FILE__, __LINE__);
  checkFalse(oversizedGenerationKept, "an oversized generation is unlinked at open", __FILE__,
             __LINE__);
  checkTrue(oversizedFreshGenerationKept,
            "an ordinary overflow generation is still retained after a rotation", __FILE__,
            __LINE__);

  std::string nestedCollision;
  checkTrue(pockd::ensureDirectory(base + "/nested", 0700), "create a nested log directory",
            __FILE__, __LINE__);
  checkTrue(pockd::LogSink::pathCollides(base + "/nested/../nested/pockd.log", base + "/nested",
                                         base + "/token", base + "/rootfs.img", nestedCollision),
            "a non-canonical path inside the bridge runtime directory is refused", __FILE__,
            __LINE__);
  nestedCollision.clear();
  checkTrue(pockd::LogSink::pathCollides(base + "/nested//pockd.log", base + "/nested",
                                         base + "/token", base + "/rootfs.img", nestedCollision),
            "a doubled slash cannot defeat the bridge runtime directory check", __FILE__,
            __LINE__);
  nestedCollision.clear();
  checkTrue(pockd::LogSink::pathCollides(base + "/nested/pockd.log", base + "/nested/../nested",
                                         base + "/token", base + "/rootfs.img", nestedCollision),
            "a non-canonical runtime directory still contains the log file", __FILE__, __LINE__);
  nestedCollision.clear();
  checkFalse(pockd::LogSink::pathCollides(base + "/nested/pockd.log", base + "/run",
                                          base + "/token", base + "/rootfs.img", nestedCollision),
             "an unrelated nested log path is accepted", __FILE__, __LINE__);

  checkEqualInt(static_cast<long long>(pockd::LogSink::diskBoundFor(cap, 1)),
                static_cast<long long>(cap) * 2, "the disk bound is (keep + 1) times the cap",
                __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(pockd::LogSink::diskBoundFor(0, 1)), 0,
                "a zero cap has no disk bound", __FILE__, __LINE__);
}

void testContainerInitStdioFailsClosed(const std::string& workDir) {
  gCurrentTest = "ContainerInitStdioFailsClosed";
  using pockd::ContainerRuntime;

  const std::string probePath = workDir + "/stdio-probe";
  checkTrue(pockd::ensureDirectory(probePath, 0700), "create the stdio probe directory", __FILE__,
            __LINE__);
  const std::string closedReport = probePath + "/closed.txt";
  const std::string nullReport = probePath + "/null.txt";

  struct stat nullInfo {};
  checkTrue(::stat("/dev/null", &nullInfo) == 0, "the host exposes /dev/null", __FILE__, __LINE__);

  const pid_t closedChild = ::fork();
  checkTrue(closedChild >= 0, "fork the fail-closed probe", __FILE__, __LINE__);
  if (closedChild == 0) {
    const int report = ::open(closedReport.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (report < 0) {
      ::_exit(90);
    }
    ContainerRuntime::replaceStandardDescriptors(-1);
    int open = 0;
    for (int fd = 0; fd <= STDERR_FILENO; ++fd) {
      if (::fcntl(fd, F_GETFD, 0) >= 0) {
        open += 1;
      }
    }
    const std::string line = "open=" + std::to_string(open) + "\n";
    (void)::write(report, line.c_str(), line.size());
    ::close(report);
    ::_exit(0);
  }
  int closedStatus = 0;
  ::waitpid(closedChild, &closedStatus, 0);
  checkTrue(WIFEXITED(closedStatus) && WEXITSTATUS(closedStatus) == 0,
            "the fail-closed probe exits cleanly", __FILE__, __LINE__);
  std::string closedBody;
  readWholeFile(closedReport, closedBody);
  checkEqualString(closedBody, "open=0\n",
                   "a missing /dev/null leaves no standard descriptor mapped to the host log",
                   __FILE__, __LINE__);

  const pid_t nullChild = ::fork();
  checkTrue(nullChild >= 0, "fork the /dev/null probe", __FILE__, __LINE__);
  if (nullChild == 0) {
    const int report = ::open(nullReport.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (report < 0) {
      ::_exit(90);
    }
    ContainerRuntime::replaceStandardDescriptors(::open("/dev/null", O_RDWR | O_CLOEXEC));
    int matched = 0;
    for (int fd = 0; fd <= STDERR_FILENO; ++fd) {
      struct stat info {};
      if (::fstat(fd, &info) == 0 && S_ISCHR(info.st_mode) && info.st_rdev == nullInfo.st_rdev) {
        matched += 1;
      }
    }
    const std::string line = "matched=" + std::to_string(matched) + "\n";
    (void)::write(report, line.c_str(), line.size());
    ::close(report);
    ::_exit(0);
  }
  int nullStatus = 0;
  ::waitpid(nullChild, &nullStatus, 0);
  checkTrue(WIFEXITED(nullStatus) && WEXITSTATUS(nullStatus) == 0,
            "the /dev/null probe exits cleanly", __FILE__, __LINE__);
  std::string nullBody;
  readWholeFile(nullReport, nullBody);
  checkEqualString(nullBody, "matched=3\n",
                   "every standard descriptor is redirected to /dev/null when it opens", __FILE__,
                   __LINE__);
}

void testUniqueFd() {
  gCurrentTest = "UniqueFd";
  using pockd::UniqueFd;

  const UniqueFd empty;
  checkFalse(empty.valid(), "a default UniqueFd is invalid", __FILE__, __LINE__);
  checkEqualInt(empty.get(), -1, "a default UniqueFd holds -1", __FILE__, __LINE__);
  checkFalse(static_cast<bool>(empty), "a default UniqueFd is falsy", __FILE__, __LINE__);

  int pipeFds[2] = {-1, -1};
  checkEqualInt(::pipe(pipeFds), 0, "create the probe pipe", __FILE__, __LINE__);
  const int readEnd = pipeFds[0];
  const int writeEnd = pipeFds[1];

  {
    UniqueFd owner(writeEnd);
    checkTrue(owner.valid(), "an adopted descriptor is valid", __FILE__, __LINE__);
    checkTrue(static_cast<bool>(owner), "an adopted descriptor is truthy", __FILE__, __LINE__);
    checkEqualInt(owner.get(), writeEnd, "get returns the adopted descriptor", __FILE__,
                  __LINE__);

    UniqueFd moved(std::move(owner));
    checkEqualInt(moved.get(), writeEnd, "the move constructor transfers the descriptor",
                  __FILE__, __LINE__);
    checkFalse(owner.valid(), "the moved from descriptor is released", __FILE__, __LINE__);

    UniqueFd target;
    target = std::move(moved);
    checkEqualInt(target.get(), writeEnd, "move assignment transfers the descriptor", __FILE__,
                  __LINE__);
    checkFalse(moved.valid(), "move assignment releases the source", __FILE__, __LINE__);

    UniqueFd& alias = target;
    alias = std::move(target);
    checkEqualInt(target.get(), writeEnd, "self move keeps the descriptor", __FILE__, __LINE__);
    checkEqualInt(::fcntl(target.get(), F_GETFD), 0, "self move does not close the descriptor",
                  __FILE__, __LINE__);

    const int released = target.release();
    checkEqualInt(released, writeEnd, "release hands back the descriptor", __FILE__, __LINE__);
    checkFalse(target.valid(), "release clears the wrapper", __FILE__, __LINE__);
    checkEqualInt(::fcntl(released, F_GETFD), 0, "a released descriptor stays open", __FILE__,
                  __LINE__);
    target.reset(released);
    checkEqualInt(target.get(), writeEnd, "reset adopts the descriptor again", __FILE__,
                  __LINE__);
    target.reset(released);
    checkEqualInt(::fcntl(released, F_GETFD), 0, "resetting to the same descriptor keeps it open",
                  __FILE__, __LINE__);
  }

  checkEqualInt(::fcntl(writeEnd, F_GETFD), -1,
                "leaving the scope closes the owned descriptor", __FILE__, __LINE__);
  char scratch[4] = {0};
  checkEqualInt(static_cast<long long>(::read(readEnd, scratch, sizeof(scratch))), 0,
                "the pipe read end sees end of file after the writer closes", __FILE__, __LINE__);

  UniqueFd keeper(readEnd);
  keeper.reset();
  checkFalse(keeper.valid(), "reset without an argument clears the wrapper", __FILE__, __LINE__);
  checkEqualInt(::fcntl(readEnd, F_GETFD), -1, "reset closes the previous descriptor", __FILE__,
                __LINE__);
}

void testSanitizeDiagnostic() {
  gCurrentTest = "SanitizeDiagnostic";
  using pockd::ContainerRuntime;

  checkEqualString(ContainerRuntime::sanitizeDiagnostic("plain ascii"), "plain ascii",
                   "printable ascii survives", __FILE__, __LINE__);
  checkEqualString(ContainerRuntime::sanitizeDiagnostic(std::string("a\tb\nc\x01" "d")), "a b c d",
                   "control characters become spaces", __FILE__, __LINE__);
  checkEqualString(ContainerRuntime::sanitizeDiagnostic(std::string("a\x7F" "b")), "a b",
                   "delete becomes a space", __FILE__, __LINE__);
  checkEqualString(ContainerRuntime::sanitizeDiagnostic(std::string("bad \xD0\xBF\xD0\xBE")),
                   "bad", "multi byte utf-8 is replaced and trailing spaces trimmed", __FILE__,
                   __LINE__);
  checkEqualString(
      ContainerRuntime::sanitizeDiagnostic(std::string("left\xE2\x80\xAEright")),
      "left   right", "a bidi override is replaced byte by byte", __FILE__, __LINE__);
  checkEqualString(ContainerRuntime::sanitizeDiagnostic(std::string("\xFF\xFE")), "",
                   "a diagnostic of only high bytes collapses to nothing", __FILE__, __LINE__);
  const std::string sanitizedMixed =
      ContainerRuntime::sanitizeDiagnostic(std::string("x\xC3\xA9y"));
  checkEqualString(sanitizedMixed, "x  y", "a truncated code point cannot survive", __FILE__,
                   __LINE__);
  for (const char character : sanitizedMixed) {
    const auto byte = static_cast<unsigned char>(character);
    checkTrue(byte >= 0x20u && byte < 0x7Fu, "every sanitized byte is printable ascii", __FILE__,
              __LINE__);
  }
  checkEqualString(pockd::ContainerRuntime::shortFsckMessage(
                       std::string("fixed\xD0\xBF\xD0\xBE   two   blocks")),
                   "fixed two blocks", "the fsck message collapses replaced bytes", __FILE__,
                   __LINE__);
}

void testSha512() {
  gCurrentTest = "Sha512";

  checkEqualString(pockd::sha512Hex(""),
                   "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                   "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
                   "sha512 empty vector", __FILE__, __LINE__);
  checkEqualString(pockd::sha512Hex("abc"),
                   "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                   "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                   "sha512 abc vector", __FILE__, __LINE__);
  checkEqualString(pockd::sha512Hex("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                                    "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
                   "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
                   "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
                   "sha512 112 byte multi block vector", __FILE__, __LINE__);
  checkEqualString(pockd::sha512Hex(repeatString('a', 111)),
                   "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760"
                   "b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
                   "sha512 111 byte padding edge", __FILE__, __LINE__);
  checkEqualString(pockd::sha512Hex(repeatString('a', 128)),
                   "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a24"
                   "3667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321",
                   "sha512 exact block boundary", __FILE__, __LINE__);
  checkEqualString(pockd::sha512Hex(repeatString('a', 1000000)),
                   "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
                   "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
                   "sha512 one million a vector", __FILE__, __LINE__);

  std::string joined;
  pockd::Sha512 incremental;
  for (std::size_t index = 0; index < 1000; ++index) {
    incremental.update("abc", 3);
    joined.append("abc");
  }
  unsigned char streamed[pockd::kSha512DigestSize] = {0};
  incremental.finish(streamed);
  checkEqualString(pockd::toHexLower(streamed, sizeof(streamed)), pockd::sha512Hex(joined),
                   "sha512 incremental updates match a single pass", __FILE__, __LINE__);
}

struct Ed25519Vector {
  const char* publicKeyHex;
  const char* messageHex;
  const char* signatureHex;
  const char* label;
};

std::string decodeHexOrEmpty(const std::string& hex) {
  if ((hex.size() % 2) != 0) {
    return std::string();
  }
  std::vector<unsigned char> raw(hex.size() / 2, 0);
  if (!raw.empty() && !pockd::SelfUpdate::decodeHexLower(hex, raw.data(), raw.size())) {
    return std::string();
  }
  return std::string(reinterpret_cast<const char*>(raw.data()), raw.size());
}

void testEd25519() {
  gCurrentTest = "Ed25519";

  static const Ed25519Vector kVectors[] = {
      {"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
       "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970"
       "1cf9b46bd25bf5f0595bbe24655141438e7a100b",
       "rfc 8032 test 1"},
      {"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
       "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613"
       "d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
       "rfc 8032 test 2"},
      {"fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
       "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760"
       "984dc6594a7c15e9716ed28dc027beceea1ec40a",
       "rfc 8032 test 3"},
      {"ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
       "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23"
       "a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
       "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c6"
       "6431e0303dca179c138ac17ad9bef1177331a704",
       "rfc 8032 test sha(abc)"},
  };

  for (const Ed25519Vector& entry : kVectors) {
    unsigned char publicKey[pockd::kEd25519PublicKeySize] = {0};
    unsigned char signature[pockd::kEd25519SignatureSize] = {0};
    checkTrue(pockd::SelfUpdate::decodeHexLower(entry.publicKeyHex, publicKey, sizeof(publicKey)),
              "vector public key decodes", __FILE__, __LINE__);
    checkTrue(pockd::SelfUpdate::decodeHexLower(entry.signatureHex, signature, sizeof(signature)),
              "vector signature decodes", __FILE__, __LINE__);
    std::string message = decodeHexOrEmpty(entry.messageHex);
    checkTrue(pockd::ed25519Verify(publicKey, message, signature), entry.label, __FILE__, __LINE__);
    checkTrue(pockd::ed25519IsAcceptablePublicKey(publicKey), "vector key is acceptable", __FILE__,
              __LINE__);

    signature[0] ^= 0x01u;
    checkFalse(pockd::ed25519Verify(publicKey, message, signature), "flipped commitment rejected",
               __FILE__, __LINE__);
    signature[0] ^= 0x01u;
    signature[40] ^= 0x08u;
    checkFalse(pockd::ed25519Verify(publicKey, message, signature), "flipped scalar rejected",
               __FILE__, __LINE__);
    signature[40] ^= 0x08u;
    publicKey[5] ^= 0x10u;
    checkFalse(pockd::ed25519Verify(publicKey, message, signature), "flipped public key rejected",
               __FILE__, __LINE__);
    publicKey[5] ^= 0x10u;
    message.push_back('x');
    checkFalse(pockd::ed25519Verify(publicKey, message, signature), "appended message rejected",
               __FILE__, __LINE__);
  }

  unsigned char malleableKey[pockd::kEd25519PublicKeySize] = {0};
  unsigned char malleable[pockd::kEd25519SignatureSize] = {0};
  checkTrue(pockd::SelfUpdate::decodeHexLower(
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", malleableKey,
                sizeof(malleableKey)),
            "decode the malleable public key", __FILE__, __LINE__);
  checkTrue(pockd::SelfUpdate::decodeHexLower(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69daf52db7415978abc6"
                "1b2c2eb6aeebfca0387b2eaeb4302aeeb00d291612bb0c10",
                malleable, sizeof(malleable)),
            "malleable signature decodes", __FILE__, __LINE__);
  const std::string oneByteMessage("\x72", 1);
  checkFalse(pockd::ed25519Verify(malleableKey, oneByteMessage, malleable),
             "a signature with S plus L is rejected", __FILE__, __LINE__);

  struct KeyCase {
    const char* hex;
    const char* label;
  };
  static const KeyCase kRejectedKeys[] = {
      {"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
       "y equal to p is not canonical"},
      {"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
       "y greater than p is not canonical"},
      {"0100000000000000000000000000000000000000000000000000000000000000",
       "the identity point is small order"},
      {"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
       "the order two point is rejected"},
      {"0000000000000000000000000000000000000000000000000000000000000000",
       "the order four point is rejected"},
      {"0100000000000000000000000000000000000000000000000000000000000080",
       "x zero with the sign bit set is rejected"},
      {"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
       "the order eight point is rejected"},
  };
  for (const KeyCase& entry : kRejectedKeys) {
    unsigned char key[pockd::kEd25519PublicKeySize] = {0};
    checkTrue(pockd::SelfUpdate::decodeHexLower(entry.hex, key, sizeof(key)),
              "rejected key decodes from hex", __FILE__, __LINE__);
    checkFalse(pockd::ed25519IsAcceptablePublicKey(key), entry.label, __FILE__, __LINE__);
    unsigned char signature[pockd::kEd25519SignatureSize] = {0};
    checkFalse(pockd::ed25519Verify(key, "payload", signature), "verification refuses the key",
               __FILE__, __LINE__);
  }

  unsigned char releaseKey[pockd::kEd25519PublicKeySize] = {0};
  checkTrue(pockd::SelfUpdate::decodeHexLower(pockd::kReleaseUpdatePubKeyHex, releaseKey,
                                              sizeof(releaseKey)),
            "pinned release key is 64 hex characters", __FILE__, __LINE__);
  checkTrue(pockd::ed25519IsAcceptablePublicKey(releaseKey),
            "pinned release key is a valid curve point", __FILE__, __LINE__);
}

void testKitProbeReply() {
  gCurrentTest = "KitProbeReply";
  using pockd::BridgeValidator;
  std::string payload;
  std::string error;

  const std::string sample =
      "{\"schema\":1,\"helper_version\":1,\"catalog_version\":1,\"distro\":\"debian\","
      "\"libc\":\"glibc\",\"node_major\":20,\"npm_prefix\":\"/home/pockd/.local\","
      "\"free_bytes\":4123456789,\"free_inodes\":120344,\"sudo_usable\":true,"
      "\"kits\":[{\"id\":\"codex\",\"installed\":false}]}";
  checkTrue(BridgeValidator::parseKitProbeReply(sample + "\n", payload, error),
            "a single json line is accepted", __FILE__, __LINE__);
  checkEqualString(payload, sample, "the trimmed payload is passed through", __FILE__, __LINE__);

  checkFalse(BridgeValidator::parseKitProbeReply("", payload, error), "empty output is refused",
             __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseKitProbeReply("   \n\t ", payload, error),
             "whitespace only output is refused", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseKitProbeReply(sample + "\nOK {\"schema\":1}", payload, error),
            "a smuggled second reply line is refused", __FILE__, __LINE__);
  checkContains(error, "single json line", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseKitProbeReply("[1,2,3]", payload, error),
             "a json array is refused", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseKitProbeReply("{\"kits\":[]}", payload, error),
             "a reply without schema is refused", __FILE__, __LINE__);
  checkFalse(BridgeValidator::parseKitProbeReply("not json at all", payload, error),
             "non json output is refused", __FILE__, __LINE__);
  const std::string oversized =
      "{\"schema\":1,\"pad\":\"" + repeatString('a', 20000) + "\"}";
  checkFalse(BridgeValidator::parseKitProbeReply(oversized, payload, error),
             "an oversized reply is refused", __FILE__, __LINE__);
  checkContains(error, "exceeds", __FILE__, __LINE__);
}

void testKitHelperEmbedded() {
  gCurrentTest = "KitHelperEmbedded";
  checkTrue(pockd::kKitHelperVersion >= 1, "the embedded helper declares a version", __FILE__,
            __LINE__);
  checkEqualInt(pockd::ContainerRuntime::parseKitHelperVersion(pockd::kKitHelperScript),
                pockd::kKitHelperVersion, "the embedded script header matches the constant",
                __FILE__, __LINE__);
  checkEqualString(pockd::sha256Hex(pockd::kKitHelperScript), pockd::kKitHelperSha256,
                   "the generated sha256 matches the embedded script", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(std::string(pockd::kKitHelperScript).size()),
                static_cast<long long>(pockd::kKitHelperScriptBytes), "embedded byte count",
                __FILE__, __LINE__);
  checkEqualInt(pockd::ContainerRuntime::parseKitHelperVersion("nothing here"), -1,
                "a script without the version marker reports -1", __FILE__, __LINE__);
  checkEqualInt(pockd::ContainerRuntime::parseKitHelperVersion("X = HELPER_VERSION = 9\n"), -1,
                "an indented or embedded marker is ignored", __FILE__, __LINE__);
  checkEqualInt(pockd::ContainerRuntime::parseKitHelperVersion("a=1\nHELPER_VERSION = 42\nb=2\n"),
                42, "the marker is parsed at line start", __FILE__, __LINE__);

  const char* repoPath = std::getenv("POCKD_TEST_KIT_HELPER");
  checkTrue(repoPath != nullptr && repoPath[0] != '\0',
            "POCKD_TEST_KIT_HELPER points at rootfs/bin/pockd-kit", __FILE__, __LINE__);
  if (repoPath == nullptr || repoPath[0] == '\0') {
    return;
  }
  std::string onDisk;
  const int fd = ::open(repoPath, O_RDONLY);
  checkTrue(fd >= 0, "the repository helper script is readable", __FILE__, __LINE__);
  if (fd < 0) {
    return;
  }
  char buffer[4096];
  while (true) {
    const ssize_t received = ::read(fd, buffer, sizeof(buffer));
    if (received <= 0) {
      break;
    }
    onDisk.append(buffer, static_cast<std::size_t>(received));
  }
  ::close(fd);
  checkEqualString(pockd::sha256Hex(onDisk), pockd::kKitHelperSha256,
                   "the committed header is not stale against rootfs/bin/pockd-kit", __FILE__,
                   __LINE__);
}

void testKitHelperInstall(const std::string& workDir) {
  gCurrentTest = "KitHelperInstall";
  using pockd::ContainerRuntime;

  pockd::RuntimeConfig config;
  config.hostPtyMode = false;
  config.mount.mountPoint = workDir + "/kit-rootfs";
  checkTrue(pockd::ensureDirectory(config.mount.mountPoint, 0755), "create the fixture rootfs",
            __FILE__, __LINE__);
  ContainerRuntime runtime(config);
  std::string error;

  checkEqualInt(runtime.installedKitHelperVersion(), -1, "a fresh rootfs has no helper", __FILE__,
                __LINE__);
  checkTrue(runtime.installKitHelper(error), "installKitHelper writes the helper", __FILE__,
            __LINE__);
  const std::string helperPath = config.mount.mountPoint + "/usr/local/bin/pockd-kit";
  struct stat info {};
  checkTrue(::lstat(helperPath.c_str(), &info) == 0 && S_ISREG(info.st_mode),
            "the helper is a regular file", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(info.st_mode & 0777), 0755, "the helper mode is 0755",
                __FILE__, __LINE__);
  checkEqualInt(runtime.installedKitHelperVersion(), pockd::kKitHelperVersion,
                "the installed helper reports the embedded version", __FILE__, __LINE__);
  checkTrue(runtime.installKitHelper(error), "an equal version is left alone", __FILE__, __LINE__);

  checkTrue(writeTextFile(helperPath, "HELPER_VERSION = 0\n", 0755), "downgrade the helper",
            __FILE__, __LINE__);
  checkEqualInt(runtime.installedKitHelperVersion(), 0, "the downgraded helper is detected",
                __FILE__, __LINE__);
  checkTrue(runtime.installKitHelper(error), "a lower version is upgraded", __FILE__, __LINE__);
  checkEqualInt(runtime.installedKitHelperVersion(), pockd::kKitHelperVersion,
                "the upgrade restored the embedded version", __FILE__, __LINE__);

  pockd::RuntimeConfig symlinkConfig;
  symlinkConfig.hostPtyMode = false;
  symlinkConfig.mount.mountPoint = workDir + "/kit-symlink-rootfs";
  checkTrue(pockd::ensureDirectory(symlinkConfig.mount.mountPoint + "/usr/local/bin", 0755),
            "create the symlink fixture tree", __FILE__, __LINE__);
  const std::string victim = workDir + "/kit-victim.txt";
  checkTrue(writeTextFile(victim, "intact\n", 0600), "write the victim file", __FILE__, __LINE__);
  checkEqualInt(::symlink(victim.c_str(),
                          (symlinkConfig.mount.mountPoint + "/usr/local/bin/pockd-kit").c_str()),
                0, "plant a symlink at the helper path", __FILE__, __LINE__);
  ContainerRuntime symlinkRuntime(symlinkConfig);
  checkFalse(symlinkRuntime.installKitHelper(error), "a planted symlink is refused", __FILE__,
             __LINE__);
  std::string victimContent;
  const int vfd = ::open(victim.c_str(), O_RDONLY);
  if (vfd >= 0) {
    char vbuf[64] = {0};
    const ssize_t vn = ::read(vfd, vbuf, sizeof(vbuf) - 1);
    ::close(vfd);
    if (vn > 0) {
      victimContent.assign(vbuf, static_cast<std::size_t>(vn));
    }
  }
  checkEqualString(victimContent, "intact\n", "the symlink target is untouched", __FILE__,
                   __LINE__);

  pockd::RuntimeConfig hostConfig;
  hostConfig.hostPtyMode = true;
  ContainerRuntime hostRuntime(hostConfig);
  checkTrue(hostRuntime.installKitHelper(error), "host-pty mode installs nothing and succeeds",
            __FILE__, __LINE__);
  std::string probeOutput;
  checkFalse(hostRuntime.runKitProbe(false, probeOutput, error),
             "runKitProbe refuses host-pty mode", __FILE__, __LINE__);
  checkContains(error, "host-pty", __FILE__, __LINE__);
}

void testHandoffHelperInstall(const std::string& workDir) {
  gCurrentTest = "HandoffHelperInstall";
  using pockd::ContainerRuntime;

  const std::string_view embedded(reinterpret_cast<const char*>(pockd::kHandoffHelperData),
                                  pockd::kHandoffHelperBytes);
  checkTrue(pockd::kHandoffHelperBytes > 4096, "embedded handoff bundle is non-trivial", __FILE__,
            __LINE__);
  checkEqualString(pockd::sha256Hex(embedded), pockd::kHandoffHelperSha256,
                   "embedded handoff sha256 matches bytes", __FILE__, __LINE__);

  pockd::RuntimeConfig config;
  config.hostPtyMode = false;
  config.mount.mountPoint = workDir + "/handoff-rootfs";
  checkTrue(pockd::ensureDirectory(config.mount.mountPoint, 0755),
            "create the handoff fixture rootfs", __FILE__, __LINE__);
  ContainerRuntime runtime(config);
  std::string error;

  checkFalse(runtime.handoffHelperMatches(), "fresh rootfs lacks handoff helper", __FILE__,
             __LINE__);
  checkTrue(runtime.installHandoffHelper(error), "installHandoffHelper writes the zipapp",
            __FILE__, __LINE__);
  const std::string helperPath = config.mount.mountPoint + "/usr/local/bin/pockd-handoff";
  struct stat info {};
  checkTrue(::lstat(helperPath.c_str(), &info) == 0 && S_ISREG(info.st_mode),
            "handoff helper is a regular file", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(info.st_mode & 0777), 0755,
                "handoff helper mode is 0755", __FILE__, __LINE__);
  checkTrue(runtime.handoffHelperMatches(), "installed handoff helper matches sha256", __FILE__,
            __LINE__);
  checkTrue(runtime.installHandoffHelper(error), "matching handoff helper is left alone", __FILE__,
            __LINE__);

  checkTrue(writeTextFile(helperPath, "#!/usr/bin/env python3\nprint('stale')\n", 0755),
            "plant stale handoff script", __FILE__, __LINE__);
  checkFalse(runtime.handoffHelperMatches(), "stale handoff script is detected", __FILE__,
             __LINE__);
  checkTrue(runtime.installHandoffHelper(error), "stale handoff script is upgraded", __FILE__,
            __LINE__);
  checkTrue(runtime.handoffHelperMatches(), "upgraded handoff helper matches sha256", __FILE__,
            __LINE__);

  pockd::RuntimeConfig symlinkConfig;
  symlinkConfig.hostPtyMode = false;
  symlinkConfig.mount.mountPoint = workDir + "/handoff-symlink-rootfs";
  checkTrue(pockd::ensureDirectory(symlinkConfig.mount.mountPoint + "/usr/local/bin", 0755),
            "create handoff symlink fixture tree", __FILE__, __LINE__);
  const std::string victim = workDir + "/handoff-victim.txt";
  checkTrue(writeTextFile(victim, "untouched\n", 0600), "write handoff victim file", __FILE__,
            __LINE__);
  checkEqualInt(::symlink(victim.c_str(),
                          (symlinkConfig.mount.mountPoint + "/usr/local/bin/pockd-handoff").c_str()),
                0, "plant symlink at handoff helper path", __FILE__, __LINE__);
  ContainerRuntime symlinkRuntime(symlinkConfig);
  checkFalse(symlinkRuntime.installHandoffHelper(error), "planted handoff symlink is refused",
             __FILE__, __LINE__);

  pockd::RuntimeConfig hostConfig;
  hostConfig.hostPtyMode = true;
  ContainerRuntime hostRuntime(hostConfig);
  checkTrue(hostRuntime.installHandoffHelper(error), "host-pty mode skips handoff helper",
            __FILE__, __LINE__);
}

void testBridgeHelpersInstall(const std::string& workDir) {
  gCurrentTest = "BridgeHelpersInstall";
  using pockd::ContainerRuntime;

  checkEqualInt(static_cast<long long>(pockd::kBridgeHelperCount), 6,
                "six embedded bridge helpers", __FILE__, __LINE__);

  const char* repoBinDir = std::getenv("POCKD_TEST_ROOTFS_BIN");
  checkTrue(repoBinDir != nullptr && repoBinDir[0] != '\0',
            "POCKD_TEST_ROOTFS_BIN points at rootfs/bin", __FILE__, __LINE__);

  bool sawBridgePy = false;
  bool sawOpenUrl = false;
  bool sawNotify = false;
  bool sawAsk = false;
  bool sawKeepAwake = false;
  bool sawXdgOpen = false;
  for (std::size_t index = 0; index < pockd::kBridgeHelperCount; ++index) {
    const pockd::BridgeHelperSpec& spec = pockd::kBridgeHelpers[index];
    const std::string name(spec.fileName);
    const std::string_view embedded(spec.data, spec.size);
    checkTrue(spec.size > 0 && spec.size <= pockd::kBridgeHelperMaxBytes,
              "embedded bridge helper size within max", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(std::strlen(spec.data)),
                  static_cast<long long>(spec.size),
                  "embedded bridge helper byte count matches string length", __FILE__, __LINE__);
    checkEqualString(pockd::sha256Hex(embedded), spec.sha256,
                     "embedded bridge helper sha256 matches bytes", __FILE__, __LINE__);
    if (name == "pockd_bridge.py") {
      sawBridgePy = true;
      checkEqualInt(static_cast<long long>(spec.mode), 0644,
                    "pockd_bridge.py mode is 0644", __FILE__, __LINE__);
      checkContains(std::string(embedded), "/run/pockd/bridge.sock", __FILE__, __LINE__);
      checkTrue(embedded.find("/run/mindone/bridge.sock") == std::string_view::npos,
                "pockd_bridge.py does not reference pre-rename socket", __FILE__, __LINE__);
    } else {
      checkEqualInt(static_cast<long long>(spec.mode), 0755,
                    "bridge helper executable mode is 0755", __FILE__, __LINE__);
      if (name == "open-url") {
        sawOpenUrl = true;
      } else if (name == "notify-android") {
        sawNotify = true;
      } else if (name == "ask-android") {
        sawAsk = true;
      } else if (name == "keep-awake") {
        sawKeepAwake = true;
      } else if (name == "xdg-open") {
        sawXdgOpen = true;
      }
    }
    if (repoBinDir != nullptr && repoBinDir[0] != '\0') {
      const std::string onDisk = readWholeFile(std::string(repoBinDir) + "/" + name);
      checkEqualString(pockd::sha256Hex(onDisk), spec.sha256,
                       "committed bridge header is not stale against rootfs/bin", __FILE__,
                       __LINE__);
    }
  }
  checkTrue(sawBridgePy && sawOpenUrl && sawNotify && sawAsk && sawKeepAwake && sawXdgOpen,
            "all six bridge helper filenames are embedded", __FILE__, __LINE__);

  pockd::RuntimeConfig config;
  config.hostPtyMode = false;
  config.mount.mountPoint = workDir + "/bridge-rootfs";
  checkTrue(pockd::ensureDirectory(config.mount.mountPoint, 0755),
            "create the bridge fixture rootfs", __FILE__, __LINE__);
  ContainerRuntime runtime(config);
  std::string error;

  checkFalse(runtime.bridgeHelpersMatch(), "fresh rootfs lacks bridge helpers", __FILE__,
             __LINE__);
  checkTrue(runtime.installBridgeHelpers(error), "installBridgeHelpers writes all helpers",
            __FILE__, __LINE__);
  ino_t initialInodes[pockd::kBridgeHelperCount] = {};
  for (std::size_t index = 0; index < pockd::kBridgeHelperCount; ++index) {
    const pockd::BridgeHelperSpec& spec = pockd::kBridgeHelpers[index];
    const std::string helperPath =
        config.mount.mountPoint + "/usr/local/bin/" + std::string(spec.fileName);
    struct stat info {};
    checkTrue(::lstat(helperPath.c_str(), &info) == 0 && S_ISREG(info.st_mode),
              "installed bridge helper is a regular file", __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(info.st_mode & 0777), static_cast<long long>(spec.mode),
                  "installed bridge helper mode matches spec", __FILE__, __LINE__);
    initialInodes[index] = info.st_ino;
  }
  checkTrue(runtime.bridgeHelpersMatch(), "installed bridge helpers match sha256 and modes",
            __FILE__, __LINE__);

  checkTrue(runtime.installBridgeHelpers(error), "matching bridge helpers are left alone",
            __FILE__, __LINE__);
  for (std::size_t index = 0; index < pockd::kBridgeHelperCount; ++index) {
    const pockd::BridgeHelperSpec& spec = pockd::kBridgeHelpers[index];
    const std::string helperPath =
        config.mount.mountPoint + "/usr/local/bin/" + std::string(spec.fileName);
    struct stat info {};
    checkEqualInt(::lstat(helperPath.c_str(), &info), 0, "matching helper remains readable",
                  __FILE__, __LINE__);
    checkEqualInt(static_cast<long long>(info.st_ino), static_cast<long long>(initialInodes[index]),
                  "matching bridge helper inode is unchanged", __FILE__, __LINE__);
  }

  const std::string bridgeLibPath = config.mount.mountPoint + "/usr/local/bin/pockd_bridge.py";
  const std::string openUrlPath = config.mount.mountPoint + "/usr/local/bin/open-url";
  const std::string xdgOpenPath = config.mount.mountPoint + "/usr/local/bin/xdg-open";
  struct stat xdgBefore {};
  checkEqualInt(::lstat(xdgOpenPath.c_str(), &xdgBefore), 0, "stat xdg-open before upgrade",
                __FILE__, __LINE__);
  checkTrue(writeTextFile(bridgeLibPath, "DEFAULT_SOCKET = \"/run/mindone/bridge.sock\"\n", 0644),
            "plant stale pre-rename pockd_bridge.py", __FILE__, __LINE__);
  checkTrue(writeTextFile(openUrlPath,
                          "#!/usr/bin/env python3\nDEFAULT_SOCKET = '/run/mindone/bridge.sock'\n",
                          0755),
            "plant stale pre-rename open-url", __FILE__, __LINE__);
  checkFalse(runtime.bridgeHelpersMatch(), "stale pre-rename bridge helpers are detected",
             __FILE__, __LINE__);
  checkTrue(runtime.installBridgeHelpers(error), "stale pre-rename bridge helpers are upgraded",
            __FILE__, __LINE__);
  checkTrue(runtime.bridgeHelpersMatch(), "upgraded bridge helpers match sha256", __FILE__,
            __LINE__);
  const std::string upgradedBridgeLib = readWholeFile(bridgeLibPath);
  checkContains(upgradedBridgeLib, "/run/pockd/bridge.sock", __FILE__, __LINE__);
  checkTrue(upgradedBridgeLib.find("/run/mindone/bridge.sock") == std::string::npos,
            "upgraded pockd_bridge.py no longer points to /run/mindone/bridge.sock", __FILE__,
            __LINE__);
  const std::string upgradedOpenUrl = readWholeFile(openUrlPath);
  checkContains(upgradedOpenUrl, "pockd_bridge", __FILE__, __LINE__);
  checkTrue(upgradedOpenUrl.find("/run/mindone/bridge.sock") == std::string::npos,
            "upgraded open-url no longer points to /run/mindone/bridge.sock", __FILE__, __LINE__);
  struct stat xdgAfter {};
  checkEqualInt(::lstat(xdgOpenPath.c_str(), &xdgAfter), 0, "stat xdg-open after upgrade",
                __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(xdgAfter.st_ino), static_cast<long long>(xdgBefore.st_ino),
                "already-matching sibling xdg-open is untouched during partial upgrade", __FILE__,
                __LINE__);

  checkEqualInt(::chmod(openUrlPath.c_str(), 0644), 0, "strip execute bit from open-url", __FILE__,
                __LINE__);
  checkFalse(runtime.bridgeHelpersMatch(), "mode drift on bridge helper is detected", __FILE__,
             __LINE__);
  checkTrue(runtime.installBridgeHelpers(error), "mode drift on bridge helper is repaired",
            __FILE__, __LINE__);
  struct stat repairedInfo {};
  checkEqualInt(::lstat(openUrlPath.c_str(), &repairedInfo), 0, "stat repaired open-url", __FILE__,
                __LINE__);
  checkEqualInt(static_cast<long long>(repairedInfo.st_mode & 0777), 0755,
                "repaired open-url mode is 0755", __FILE__, __LINE__);
  checkTrue(runtime.bridgeHelpersMatch(), "repaired bridge helpers match", __FILE__, __LINE__);

  for (std::size_t index = 0; index < pockd::kBridgeHelperCount; ++index) {
    const pockd::BridgeHelperSpec& spec = pockd::kBridgeHelpers[index];
    pockd::RuntimeConfig symlinkConfig;
    symlinkConfig.hostPtyMode = false;
    symlinkConfig.mount.mountPoint = workDir + "/bridge-symlink-rootfs-" + std::to_string(index);
    const std::string binDir = symlinkConfig.mount.mountPoint + "/usr/local/bin";
    checkTrue(pockd::ensureDirectory(binDir, 0755), "create bridge symlink fixture tree", __FILE__,
              __LINE__);
    const std::string victim = workDir + "/bridge-victim-" + std::to_string(index) + ".txt";
    checkTrue(writeTextFile(victim, "untouched\n", 0600), "write bridge symlink victim file",
              __FILE__, __LINE__);
    checkEqualInt(::symlink(victim.c_str(), (binDir + "/" + std::string(spec.fileName)).c_str()),
                  0, "plant symlink at bridge helper path", __FILE__, __LINE__);
    ContainerRuntime symlinkRuntime(symlinkConfig);
    checkFalse(symlinkRuntime.bridgeHelpersMatch(), "planted bridge symlink does not match",
               __FILE__, __LINE__);
    checkFalse(symlinkRuntime.installBridgeHelpers(error), "planted bridge symlink is refused",
               __FILE__, __LINE__);
    checkEqualString(readWholeFile(victim), "untouched\n", "bridge symlink victim is untouched",
                     __FILE__, __LINE__);
    const std::size_t siblingIndex = (index + 1) % pockd::kBridgeHelperCount;
    const std::string siblingPath =
        binDir + "/" + std::string(pockd::kBridgeHelpers[siblingIndex].fileName);
    checkTrue(::access(siblingPath.c_str(), F_OK) != 0,
              "no sibling bridge helper is written after symlink refusal", __FILE__, __LINE__);
  }

  pockd::RuntimeConfig dirSymlinkConfig;
  dirSymlinkConfig.hostPtyMode = false;
  dirSymlinkConfig.mount.mountPoint = workDir + "/bridge-dir-symlink-rootfs";
  const std::string outsideBin = workDir + "/bridge-outside-bin";
  checkTrue(pockd::ensureDirectory(dirSymlinkConfig.mount.mountPoint + "/usr/local", 0755),
            "create dir-symlink fixture parent", __FILE__, __LINE__);
  checkTrue(pockd::ensureDirectory(outsideBin, 0755), "create outside bin dir", __FILE__,
            __LINE__);
  checkEqualInt(::symlink(outsideBin.c_str(),
                          (dirSymlinkConfig.mount.mountPoint + "/usr/local/bin").c_str()),
                0, "plant symlink at usr/local/bin", __FILE__, __LINE__);
  ContainerRuntime dirSymlinkRuntime(dirSymlinkConfig);
  checkFalse(dirSymlinkRuntime.installBridgeHelpers(error),
             "symlinked usr/local/bin directory is refused", __FILE__, __LINE__);
  checkTrue(::access((outsideBin + "/pockd_bridge.py").c_str(), F_OK) != 0,
            "outside bin directory stays untouched", __FILE__, __LINE__);

  pockd::RuntimeConfig hostConfig;
  hostConfig.hostPtyMode = true;
  hostConfig.mount.mountPoint = workDir + "/bridge-host-pty";
  checkTrue(pockd::ensureDirectory(hostConfig.mount.mountPoint, 0755),
            "create host-pty mount point fixture", __FILE__, __LINE__);
  ContainerRuntime hostRuntime(hostConfig);
  checkTrue(hostRuntime.installBridgeHelpers(error), "host-pty mode skips bridge helpers",
            __FILE__, __LINE__);
  checkTrue(::access((hostConfig.mount.mountPoint + "/usr/local/bin/pockd_bridge.py").c_str(),
                     F_OK) != 0,
            "host-pty mode creates no bridge helper files", __FILE__, __LINE__);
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

void testUsbPolicy() {
  gCurrentTest = "UsbPolicy";
  using pockd::UsbDeviceInfo;
  using pockd::UsbEligibility;
  using pockd::UsbGrantRequest;
  using pockd::UsbInterfaceInfo;
  using pockd::UsbKind;
  using pockd::UsbPolicy;
  using pockd::UsbPolicyMode;
  using pockd::UsbRevokeRequest;
  using pockd::UsbTtyInfo;

  checkTrue(UsbPolicy::isValidSysname("1-1"), "1-1 is a sysname", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isValidSysname("1-1.2"), "1-1.2 is a sysname", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isValidSysname("2-1.4.3.2"), "2-1.4.3.2 is a sysname", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isValidSysname("usb1"), "usb1 is not a sysname", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isValidSysname("1-1:1.0"), "an interface is not a sysname", __FILE__,
             __LINE__);
  checkFalse(UsbPolicy::isValidSysname("../1-1"), "a parent reference is not a sysname", __FILE__,
             __LINE__);
  checkFalse(UsbPolicy::isValidSysname("1-1/x"), "a slash is not a sysname", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isValidSysname(repeatString('1', 40)), "a 40 byte name is refused",
             __FILE__, __LINE__);
  checkFalse(UsbPolicy::isValidSysname(""), "an empty name is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isValidSysname("1-1.2.3.4.5.6.7"), "depth above five is refused", __FILE__,
             __LINE__);
  checkFalse(UsbPolicy::isValidSysname("1234-1"), "a four digit bus is refused", __FILE__,
             __LINE__);

  checkTrue(UsbPolicy::isValidTtyName("ttyUSB0"), "ttyUSB0 is a tty name", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isValidTtyName("ttyACM11"), "ttyACM11 is a tty name", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isValidTtyName("ttyS0"), "ttyS0 is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isValidTtyName("tty"), "tty is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isValidTtyName("ttyUSB"), "a tty without an index is refused", __FILE__,
             __LINE__);
  checkFalse(UsbPolicy::isValidTtyName("ttyUSB9999"), "a four digit tty index is refused", __FILE__,
             __LINE__);
  checkFalse(UsbPolicy::isValidTtyName("ttyUSB0/../x"), "a traversing tty name is refused",
             __FILE__, __LINE__);

  checkTrue(UsbPolicy::isValidFingerprint(repeatString('a', 32)), "32 lower hex is a fingerprint",
            __FILE__, __LINE__);
  checkFalse(UsbPolicy::isValidFingerprint(repeatString('a', 31)), "31 hex is refused", __FILE__,
             __LINE__);
  checkFalse(UsbPolicy::isValidFingerprint(repeatString('A', 32)), "upper hex is refused", __FILE__,
             __LINE__);
  checkTrue(UsbPolicy::isHexQuad("1a86"), "1a86 is a hex quad", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isHexQuad("1A86"), "upper hex quad is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isHexQuad("1a8"), "a short hex quad is refused", __FILE__, __LINE__);

  unsigned int parsed = 0;
  checkTrue(UsbPolicy::parseBoundedDecimal("9", 999u, parsed) && parsed == 9u,
            "a bare decimal parses", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseBoundedDecimal("01", 999u, parsed), "a leading zero is refused",
             __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseBoundedDecimal("1 ", 999u, parsed), "trailing space is refused",
             __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseBoundedDecimal("1000", 999u, parsed), "four digits are refused",
             __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseBoundedDecimal("256", 255u, parsed), "above the bus cap is refused",
             __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseBoundedDecimal("", 999u, parsed), "an empty decimal is refused",
             __FILE__, __LINE__);

  const auto makeDevice = [](const char* sysname, unsigned int deviceClass,
                             std::vector<UsbInterfaceInfo> interfaces) {
    UsbDeviceInfo device;
    device.sysname = sysname;
    device.idVendor = "1a86";
    device.idProduct = "7523";
    device.busnum = 1;
    device.devnum = 9;
    device.deviceClass = deviceClass;
    device.interfaces = std::move(interfaces);
    return device;
  };
  const auto iface = [](unsigned int classCode, unsigned int subClass, unsigned int protocol,
                        const char* driver = "") {
    UsbInterfaceInfo info;
    info.classCode = classCode;
    info.subClass = subClass;
    info.protocol = protocol;
    info.driver = driver;
    return info;
  };

  checkEqualString(
      UsbPolicy::eligibilityName(UsbPolicy::classify(makeDevice("usb1", 0x09u, {}))), "root-hub",
      "a root hub is refused", __FILE__, __LINE__);
  checkEqualString(
      UsbPolicy::eligibilityName(UsbPolicy::classify(makeDevice("1-1", 0x09u, {}))), "hub",
      "device class 09 is a hub", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x08u, 0x06u, 0x50u)}))),
                   "storage", "interface class 08 is storage", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x03u, 0x01u, 0x01u)}))),
                   "input-boot", "a boot keyboard is refused", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x03u, 0x01u, 0x02u)}))),
                   "input-boot", "a boot mouse is refused", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x03u, 0x00u, 0x00u)}))),
                   "allowed", "a non boot HID probe is allowed", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x03u, 0x00u, 0x01u)}))),
                   "input-boot", "a keyboard protocol with subclass zero is refused", __FILE__,
                   __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x03u, 0x00u, 0x02u)}))),
                   "input-boot", "a mouse protocol with subclass zero is refused", __FILE__,
                   __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x03u, 0x07u, 0x02u)}))),
                   "input-boot", "a mouse protocol with any subclass is refused", __FILE__,
                   __LINE__);
  {
    UsbInterfaceInfo hidWithInput = iface(0x03u, 0x00u, 0x00u, "usbhid");
    hidWithInput.hasInputChild = true;
    checkEqualString(
        UsbPolicy::eligibilityName(UsbPolicy::classify(makeDevice("1-1", 0x00u, {hidWithInput}))),
        "input-boot", "a HID interface with an input child is refused", __FILE__, __LINE__);
    UsbInterfaceInfo vendorWithInput = iface(0xFFu, 0x00u, 0x00u);
    vendorWithInput.hasInputChild = true;
    checkEqualString(
        UsbPolicy::eligibilityName(
            UsbPolicy::classify(makeDevice("1-1", 0x00u, {vendorWithInput}))),
        "allowed", "an input child outside class 03 does not block a vendor probe", __FILE__,
        __LINE__);
  }
  checkTrue(UsbPolicy::isInputChildName("input"), "input is an input child", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isInputChildName("input0"), "input0 is an input child", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isInputChildName("input42"), "input42 is an input child", __FILE__,
            __LINE__);
  checkFalse(UsbPolicy::isInputChildName("inputx"), "inputx is not an input child", __FILE__,
             __LINE__);
  checkFalse(UsbPolicy::isInputChildName("in"), "in is not an input child", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isInputChildName("ttyUSB0"), "a tty is not an input child", __FILE__,
             __LINE__);

  checkTrue(pockd::ContainerRuntime::isPinnedUsbMajor(189u), "usbfs major is pinned", __FILE__,
            __LINE__);
  checkTrue(pockd::ContainerRuntime::isPinnedUsbMajor(166u), "cdc-acm major is pinned", __FILE__,
            __LINE__);
  checkTrue(pockd::ContainerRuntime::isPinnedUsbMajor(188u), "usb-serial major is pinned",
            __FILE__, __LINE__);
  for (const unsigned int rejected : {0u, 1u, 3u, 10u, 187u, 190u, 254u, 999u}) {
    checkFalse(pockd::ContainerRuntime::isPinnedUsbMajor(rejected),
               "a non usb major is not pinned", __FILE__, __LINE__);
  }
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x02u, 0x06u, 0x00u)}))),
                   "network", "CDC ethernet is refused", __FILE__, __LINE__);
  checkEqualString(
      UsbPolicy::eligibilityName(UsbPolicy::classify(
          makeDevice("1-1", 0x00u, {iface(0x02u, 0x02u, 0x01u), iface(0x0Au, 0x00u, 0x00u)}))),
      "allowed", "a CDC ACM pair is allowed", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0xE0u, 0x01u, 0x01u)}))),
                   "wireless", "bluetooth is refused", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x01u, 0x01u, 0x00u)}))),
                   "audio-video", "audio is refused", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x0Eu, 0x01u, 0x00u)}))),
                   "audio-video", "video is refused", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0xFFu, 0x42u, 0x01u)}))),
                   "debug-bridge", "an adb interface is refused", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0xFFu, 0x00u, 0x00u)}))),
                   "allowed", "a vendor interface is allowed", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(
                       UsbPolicy::classify(makeDevice("1-1", 0x00u, {iface(0x0Bu, 0x00u, 0x00u)}))),
                   "allowed", "a smartcard interface is allowed", __FILE__, __LINE__);
  checkEqualString(
      UsbPolicy::eligibilityName(UsbPolicy::classify(
          makeDevice("1-1", 0xEFu, {iface(0xFFu, 0x00u, 0x00u), iface(0x08u, 0x06u, 0x50u)}))),
      "storage", "a misc device with a storage interface is refused", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::eligibilityName(UsbPolicy::classify(makeDevice("1-1", 0x00u, {}))),
                   "class-not-allowed", "a device without interfaces is not allowed", __FILE__,
                   __LINE__);
  {
    UsbDeviceInfo uasDevice = makeDevice("1-1", 0x00u, {iface(0xFFu, 0x00u, 0x00u, "uas")});
    checkEqualString(UsbPolicy::eligibilityName(UsbPolicy::classify(uasDevice)), "storage",
                     "the uas driver is refused", __FILE__, __LINE__);
    UsbDeviceInfo nicDevice = makeDevice("1-1", 0xFFu, {});
    nicDevice.driver = "r8152";
    checkEqualString(UsbPolicy::eligibilityName(UsbPolicy::classify(nicDevice)), "network",
                     "the r8152 driver is refused", __FILE__, __LINE__);
  }
  checkTrue(UsbPolicy::isDenyListed(UsbEligibility::kStorage), "storage is deny listed", __FILE__,
            __LINE__);
  checkFalse(UsbPolicy::isDenyListed(UsbEligibility::kClassNotAllowed),
             "class-not-allowed is not deny listed", __FILE__, __LINE__);

  checkFalse(UsbPolicy::allowsKind(UsbPolicyMode::kOff, UsbKind::kTty),
             "off refuses a tty grant", __FILE__, __LINE__);
  checkFalse(UsbPolicy::allowsKind(UsbPolicyMode::kOff, UsbKind::kUsbfs),
             "off refuses a raw grant", __FILE__, __LINE__);
  checkTrue(UsbPolicy::allowsKind(UsbPolicyMode::kSerialOnly, UsbKind::kTty),
            "lockdown allows a tty grant", __FILE__, __LINE__);
  checkFalse(UsbPolicy::allowsKind(UsbPolicyMode::kSerialOnly, UsbKind::kUsbfs),
             "lockdown refuses a raw grant", __FILE__, __LINE__);
  checkTrue(UsbPolicy::allowsKind(UsbPolicyMode::kFull, UsbKind::kTty),
            "full allows a tty grant", __FILE__, __LINE__);
  checkTrue(UsbPolicy::allowsKind(UsbPolicyMode::kFull, UsbKind::kUsbfs),
            "full allows a raw grant", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::policyName(UsbPolicyMode::kSerialOnly), "serial",
                   "the lockdown policy is named serial", __FILE__, __LINE__);

  const auto nodeStat = [](mode_t mode, unsigned int majorNumber, unsigned int minorNumber) {
    struct stat info {};
    info.st_mode = mode;
    info.st_rdev = makedev(majorNumber, minorNumber);
    return info;
  };
  std::string nodeError;
  checkTrue(UsbPolicy::isAcceptableNode(nodeStat(S_IFCHR | 0660, 189u, 4u), 189u, 4u,
                                        UsbKind::kUsbfs, 0u, nodeError),
            "a usbfs node is accepted", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isAcceptableNode(nodeStat(S_IFCHR | 0660, 188u, 0u), 188u, 0u,
                                         UsbKind::kUsbfs, 0u, nodeError),
             "a tty major is refused for a raw grant", __FILE__, __LINE__);
  checkEqualString(nodeError, "usb node major 188 is not a usb device node",
                   "the refusal names the major", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isAcceptableNode(nodeStat(S_IFCHR | 0660, 188u, 0u), 188u, 0u,
                                        UsbKind::kTty, 0u, nodeError),
            "a ttyUSB node is accepted", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isAcceptableNode(nodeStat(S_IFCHR | 0660, 166u, 1u), 166u, 1u,
                                        UsbKind::kTty, 0u, nodeError),
            "a ttyACM node is accepted", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isAcceptableNode(nodeStat(S_IFCHR | 0660, 4u, 64u), 4u, 64u, UsbKind::kTty,
                                         0u, nodeError),
             "a platform uart major is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isAcceptableNode(nodeStat(S_IFREG | 0660, 189u, 4u), 189u, 4u,
                                         UsbKind::kUsbfs, 0u, nodeError),
             "a regular file is refused", __FILE__, __LINE__);
  checkEqualString(nodeError, "usb node is not a character device",
                   "the refusal names the file type", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isAcceptableNode(nodeStat(S_IFIFO | 0660, 189u, 4u), 189u, 4u,
                                         UsbKind::kUsbfs, 0u, nodeError),
             "a fifo is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isAcceptableNode(nodeStat(S_IFCHR | 0660, 189u, 5u), 189u, 4u,
                                         UsbKind::kUsbfs, 0u, nodeError),
             "a minor mismatch against sysfs is refused", __FILE__, __LINE__);
  checkEqualString(nodeError, "usb node does not belong to this device",
                   "the refusal names the identity mismatch", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isAcceptableNode(nodeStat(S_IFCHR | 0660, 190u, 4u), 189u, 4u,
                                         UsbKind::kUsbfs, 0u, nodeError),
             "a major mismatch against sysfs is refused", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isAcceptableNode(nodeStat(S_IFCHR | 0660, 1u, 3u), 1u, 3u, UsbKind::kUsbfs,
                                        1u, nodeError),
            "the fixture major override accepts exactly one extra major", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isAcceptableNode(nodeStat(S_IFCHR | 0660, 2u, 3u), 2u, 3u, UsbKind::kUsbfs,
                                         1u, nodeError),
             "the fixture major override does not widen to other majors", __FILE__, __LINE__);

  UsbDeviceInfo fingerprinted = makeDevice("1-1", 0xFFu, {iface(0xFFu, 0x00u, 0x00u)});
  UsbTtyInfo tty;
  tty.name = "ttyUSB0";
  tty.majorNumber = 188;
  tty.minorNumber = 0;
  fingerprinted.ttys.push_back(tty);
  const std::string baseline = UsbPolicy::fingerprint(fingerprinted);
  checkEqualInt(static_cast<long long>(baseline.size()), 32, "a fingerprint is 32 hex", __FILE__,
                __LINE__);
  checkTrue(UsbPolicy::isValidFingerprint(baseline), "a fingerprint is lower hex", __FILE__,
            __LINE__);
  checkEqualString(UsbPolicy::fingerprint(fingerprinted), baseline, "a fingerprint is stable",
                   __FILE__, __LINE__);
  {
    UsbDeviceInfo mutated = fingerprinted;
    mutated.sysname = "1-2";
    checkFalse(UsbPolicy::fingerprint(mutated) == baseline, "sysname changes the fingerprint",
               __FILE__, __LINE__);
    mutated = fingerprinted;
    mutated.idVendor = "1a87";
    checkFalse(UsbPolicy::fingerprint(mutated) == baseline, "vid changes the fingerprint", __FILE__,
               __LINE__);
    mutated = fingerprinted;
    mutated.idProduct = "7524";
    checkFalse(UsbPolicy::fingerprint(mutated) == baseline, "pid changes the fingerprint", __FILE__,
               __LINE__);
    mutated = fingerprinted;
    mutated.busnum = 2;
    checkFalse(UsbPolicy::fingerprint(mutated) == baseline, "busnum changes the fingerprint",
               __FILE__, __LINE__);
    mutated = fingerprinted;
    mutated.devnum = 10;
    checkFalse(UsbPolicy::fingerprint(mutated) == baseline, "devnum changes the fingerprint",
               __FILE__, __LINE__);
    mutated = fingerprinted;
    mutated.serial = "A1";
    checkFalse(UsbPolicy::fingerprint(mutated) == baseline, "serial changes the fingerprint",
               __FILE__, __LINE__);
    mutated = fingerprinted;
    mutated.deviceClass = 0xFEu;
    checkFalse(UsbPolicy::fingerprint(mutated) == baseline, "device class changes the fingerprint",
               __FILE__, __LINE__);
    mutated = fingerprinted;
    mutated.ttys.front().name = "ttyUSB1";
    checkFalse(UsbPolicy::fingerprint(mutated) == baseline, "a tty name changes the fingerprint",
               __FILE__, __LINE__);
  }

  checkEqualString(UsbPolicy::sanitizeText("ST-Link"), "ST-Link", "printable text survives",
                   __FILE__, __LINE__);
  checkEqualString(UsbPolicy::sanitizeText("  spaced   out  "), "spaced out",
                   "spaces are collapsed and trimmed", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::sanitizeText("a\x1b[31mb"), "a [31mb", "an escape becomes a space",
                   __FILE__, __LINE__);
  checkEqualString(UsbPolicy::sanitizeText("a\nb"), "a b", "a newline becomes a space", __FILE__,
                   __LINE__);
  checkEqualString(UsbPolicy::sanitizeText("a\xe2\x80\xae" "b"), "a b",
                   "a bidi override becomes a space", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(UsbPolicy::sanitizeText(repeatString('x', 4096)).size()), 64,
                "descriptor text is capped at 64 bytes", __FILE__, __LINE__);
  {
    const std::string clamped = UsbPolicy::sanitizeText(std::string(4096, '\xC3'));
    checkEqualInt(static_cast<long long>(clamped.size()), 0,
                  "a non ascii run cannot leave a partial sequence", __FILE__, __LINE__);
  }

  std::vector<std::pair<std::string, std::string>> pairs;
  checkTrue(UsbPolicy::parseUeventBlob(
                nulJoin({"MAJOR=189", "MINOR=9", "DEVNAME=bus/usb/001/009", "DEVPATH=/devices/x"}),
                pairs),
            "a nul separated blob parses", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(pairs.size()), 4, "four uevent pairs parse", __FILE__,
                __LINE__);
  std::string ueventValue;
  checkTrue(UsbPolicy::ueventValue(pairs, "MAJOR", ueventValue) && ueventValue == "189",
            "MAJOR is extracted", __FILE__, __LINE__);
  checkTrue(UsbPolicy::ueventValue(pairs, "MINOR", ueventValue) && ueventValue == "9",
            "MINOR is extracted", __FILE__, __LINE__);
  checkTrue(UsbPolicy::ueventValue(pairs, "DEVNAME", ueventValue) &&
                ueventValue == "bus/usb/001/009",
            "DEVNAME is extracted", __FILE__, __LINE__);
  checkTrue(UsbPolicy::ueventValue(pairs, "DEVPATH", ueventValue) && ueventValue == "/devices/x",
            "DEVPATH is extracted", __FILE__, __LINE__);
  checkFalse(UsbPolicy::ueventValue(pairs, "DRIVER", ueventValue), "a missing key is reported",
             __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseUeventBlob("MAJOR189\n", pairs), "a pair without = is refused",
             __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseUeventBlob("=189\n", pairs), "an empty key is refused", __FILE__,
             __LINE__);
  checkFalse(UsbPolicy::parseUeventBlob("MAJOR=189", pairs), "an unterminated tail is refused",
             __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseUeventBlob(std::string(70000, 'a'), pairs),
             "a blob above 64 KiB is refused", __FILE__, __LINE__);
  checkTrue(UsbPolicy::parseUeventBlob("", pairs) && pairs.empty(), "an empty blob parses",
            __FILE__, __LINE__);

  UsbGrantRequest grantRequest;
  std::string grantError;
  const std::string goodFingerprint = repeatString('9', 32);
  checkTrue(UsbPolicy::parseGrantRequest(
                "{\"id\":\"1-1.2\",\"fingerprint\":\"" + goodFingerprint +
                    "\",\"kind\":\"tty\",\"node\":\"ttyUSB0\"}",
                grantRequest, grantError),
            "a tty grant request parses", __FILE__, __LINE__);
  checkEqualString(grantRequest.sysname, "1-1.2", "the grant id parses", __FILE__, __LINE__);
  checkEqualString(grantRequest.node, "ttyUSB0", "the grant node parses", __FILE__, __LINE__);
  checkTrue(grantRequest.kind == UsbKind::kTty, "the grant kind parses", __FILE__, __LINE__);
  checkTrue(UsbPolicy::parseGrantRequest(
                "{\"id\":\"1-3\",\"fingerprint\":\"" + goodFingerprint + "\",\"kind\":\"usbfs\"}",
                grantRequest, grantError),
            "a raw grant request parses", __FILE__, __LINE__);
  checkTrue(grantRequest.kind == UsbKind::kUsbfs, "the raw grant kind parses", __FILE__, __LINE__);
  checkTrue(grantRequest.node.empty(), "a raw grant carries no node", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"kind\":\"usbfs\"}", grantRequest,
                                          grantError),
             "a missing fingerprint is refused", __FILE__, __LINE__);
  checkEqualString(grantError, "usb device changed since it was listed",
                   "a missing fingerprint names the contract error", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"fingerprint\":\"" +
                                              repeatString('9', 31) + "\",\"kind\":\"usbfs\"}",
                                          grantRequest, grantError),
             "a short fingerprint is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"fingerprint\":\"" +
                                              repeatString('A', 32) + "\",\"kind\":\"usbfs\"}",
                                          grantRequest, grantError),
             "an upper case fingerprint is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"fingerprint\":\"" + goodFingerprint +
                                              "\",\"kind\":\"usbfs\",\"extra\":1}",
                                          grantRequest, grantError),
             "an unknown key is refused", __FILE__, __LINE__);
  checkEqualString(grantError, "unknown field extra in usb request",
                   "the unknown key is named", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"fingerprint\":\"" + goodFingerprint +
                                              "\",\"kind\":\"block\"}",
                                          grantRequest, grantError),
             "an unknown kind is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"fingerprint\":\"" + goodFingerprint +
                                              "\",\"kind\":\"tty\"}",
                                          grantRequest, grantError),
             "a tty grant without a node is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"fingerprint\":\"" + goodFingerprint +
                                              "\",\"kind\":\"usbfs\",\"node\":\"ttyUSB0\"}",
                                          grantRequest, grantError),
             "a raw grant with a node is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"id\":\"1-2\",\"fingerprint\":\"" +
                                              goodFingerprint + "\",\"kind\":\"usbfs\"}",
                                          grantRequest, grantError),
             "a duplicate key is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"fingerprint\":\"" + goodFingerprint +
                                              "\",\"kind\":\"usbfs\"} trailing",
                                          grantRequest, grantError),
             "trailing data is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("{\"id\":\"1-1\",\"fingerprint\":\"" + goodFingerprint +
                                              "\",\"kind\":\"tty\",\"node\":\"ttyS0\"}",
                                          grantRequest, grantError),
             "a node outside the tty regex is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseGrantRequest("[]", grantRequest, grantError),
             "a json array is refused", __FILE__, __LINE__);

  UsbRevokeRequest revokeRequest;
  std::string revokeError;
  checkTrue(UsbPolicy::parseRevokeRequest("{\"id\":\"1-1.2\"}", revokeRequest, revokeError),
            "a revoke by id parses", __FILE__, __LINE__);
  checkEqualString(revokeRequest.sysname, "1-1.2", "the revoke id parses", __FILE__, __LINE__);
  checkFalse(revokeRequest.all, "a revoke by id is not a revoke all", __FILE__, __LINE__);
  checkTrue(UsbPolicy::parseRevokeRequest("{\"all\":true}", revokeRequest, revokeError),
            "a revoke all parses", __FILE__, __LINE__);
  checkTrue(revokeRequest.all, "the revoke all flag parses", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseRevokeRequest("{\"id\":\"1-1\",\"all\":true}", revokeRequest,
                                           revokeError),
             "id and all together are refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseRevokeRequest("{}", revokeRequest, revokeError),
             "an empty revoke is refused", __FILE__, __LINE__);
  checkFalse(UsbPolicy::parseRevokeRequest("{\"all\":false}", revokeRequest, revokeError),
             "all false is refused", __FILE__, __LINE__);

  pockd::UsbInventory inventory;
  inventory.supported = true;
  inventory.policy = UsbPolicyMode::kFull;
  inventory.revision = 7;
  inventory.hidden = 2;
  UsbDeviceInfo hostile = makeDevice("1-1.2", 0xFFu, {iface(0xFFu, 0x00u, 0x00u)});
  hostile.product = std::string("USB\x1b[31m\xe2\x80\xae Serial\n");
  hostile.manufacturer = "QinHeng";
  hostile.speed = "12";
  hostile.driver = "ch341";
  hostile.ttys.push_back(tty);
  inventory.devices.push_back(hostile);
  pockd::UsbGrant grant;
  grant.sysname = "1-3";
  grant.kind = UsbKind::kUsbfs;
  grant.containerNode = "bus/usb/001/011";
  grant.idVendor = "0483";
  grant.idProduct = "374b";
  grant.label = "usb_device";
  grant.sinceMonotonicMs = 212000;
  inventory.grants.push_back(grant);
  const std::string serialized = UsbPolicy::serializeInventory(inventory);
  checkContains(serialized, "{\"supported\":true,\"policy\":\"full\",\"revision\":7,\"hidden\":2,",
                __FILE__, __LINE__);
  checkContains(serialized, "\"kinds\":[\"usbfs\",\"tty\"]", __FILE__, __LINE__);
  checkContains(serialized, "\"tty\":[{\"name\":\"ttyUSB0\",\"major\":188,\"minor\":0,", __FILE__,
                __LINE__);
  checkContains(serialized, "\"product\":\"USB [31m Serial\"", __FILE__, __LINE__);
  checkContains(serialized, "\"granted\":false", __FILE__, __LINE__);
  checkContains(serialized,
                "\"grants\":[{\"id\":\"1-3\",\"kind\":\"usbfs\",\"node\":\"bus/usb/001/011\"",
                __FILE__, __LINE__);
  checkContains(serialized, "\"since_sec\":212,\"label\":\"usb_device\"", __FILE__, __LINE__);
  for (const char raw : serialized) {
    const auto byte = static_cast<unsigned char>(raw);
    if (byte < 0x20u || byte > 0x7Eu) {
      checkTrue(false, "the inventory is printable ascii only", __FILE__, __LINE__);
      break;
    }
  }
  checkEqualInt(static_cast<long long>(serialized.find("\x1b")), -1,
                "no escape byte survives serialization", __FILE__, __LINE__);

  pockd::UsbGrant ttyGrant;
  ttyGrant.sysname = "1-1.2";
  ttyGrant.kind = UsbKind::kTty;
  ttyGrant.containerNode = "ttyUSB0";
  ttyGrant.majorNumber = 188;
  ttyGrant.minorNumber = 0;
  ttyGrant.label = "usb_device";
  checkEqualString(
      UsbPolicy::serializeGrant(ttyGrant, 8, 6500, 6500),
      "{\"revision\":8,\"granted\":{\"id\":\"1-1.2\",\"kind\":\"tty\",\"node\":\"ttyUSB0\","
      "\"major\":188,\"minor\":0,\"path\":\"/dev/ttyUSB0\",\"uid\":6500,\"gid\":6500,"
      "\"mode\":\"0660\",\"label\":\"usb_device\"}}",
      "a grant reply serializes exactly", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::serializeRevoke(9, 2, {1234, 1235}),
                   "{\"revision\":9,\"revoked\":2,\"holders\":[1234,1235]}",
                   "a revoke reply serializes exactly", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::containerNodePath(UsbKind::kUsbfs, 1, 9, ""), "bus/usb/001/009",
                   "a usbfs container node is zero padded", __FILE__, __LINE__);
  checkEqualString(UsbPolicy::containerNodePath(UsbKind::kTty, 1, 9, "ttyACM0"), "ttyACM0",
                   "a tty container node is the device name", __FILE__, __LINE__);

  pockd::UsbUevent event;
  checkTrue(pockd::UsbUeventMonitor::parseMessage(
                nulJoin({"remove@/devices/fake/usb1/1-1", "ACTION=remove", "SUBSYSTEM=usb",
                         "DEVPATH=/devices/fake/usb1/1-1", "MAJOR=189", "MINOR=9"}),
                event),
            "a netlink remove message parses", __FILE__, __LINE__);
  checkEqualString(event.action, "remove", "the netlink action parses", __FILE__, __LINE__);
  checkEqualString(event.devpath, "/devices/fake/usb1/1-1", "the netlink devpath parses", __FILE__,
                   __LINE__);
  checkTrue(event.hasNode && event.majorNumber == 189u && event.minorNumber == 9u,
            "the netlink node numbers parse", __FILE__, __LINE__);
  checkFalse(pockd::UsbUeventMonitor::parseMessage("no-header", event),
             "a message without a nul header is refused", __FILE__, __LINE__);
  checkFalse(pockd::UsbUeventMonitor::parseMessage(nulJoin({"x", "SUBSYSTEM=usb"}), event),
             "a message without ACTION is refused", __FILE__, __LINE__);
}

void testUsbEnumerationFakeSysfs(const std::string& workDir) {
  gCurrentTest = "UsbEnumeration";
  using pockd::UsbDeviceInfo;
  using pockd::UsbKind;
  using pockd::UsbPolicy;
  using pockd::UsbSysfs;

  const std::string sysRoot = workDir + "/usb-sys";
  const std::string devRoot = workDir + "/usb-dev";
  checkTrue(buildFakeUsbTree(sysRoot, 189u, 9u, 188u, 0u, 0), "build the fake sysfs tree",
            __FILE__, __LINE__);
  checkTrue(pockd::ensureDirectory(devRoot + "/bus/usb/001", 0755), "create the fake dev tree",
            __FILE__, __LINE__);
  checkTrue(writeTextFile(devRoot + "/bus/usb/001/009", "", 0660), "create the fake usbfs node",
            __FILE__, __LINE__);
  checkTrue(writeTextFile(devRoot + "/ttyUSB0", "", 0660), "create the fake tty node", __FILE__,
            __LINE__);

#ifdef __linux__
  {
    const auto buildMessage = [](struct sockaddr_nl& source, socklen_t& sourceLength,
                                 struct msghdr& message, char* control, std::size_t controlSize,
                                 const struct ucred* credentials) {
      sourceLength = sizeof(source);
      std::memset(&message, 0, sizeof(message));
      message.msg_name = &source;
      message.msg_namelen = sourceLength;
      if (credentials == nullptr) {
        message.msg_control = nullptr;
        message.msg_controllen = 0;
        return;
      }
      std::memset(control, 0, controlSize);
      message.msg_control = control;
      message.msg_controllen = CMSG_SPACE(sizeof(struct ucred));
      struct cmsghdr* header = CMSG_FIRSTHDR(&message);
      header->cmsg_level = SOL_SOCKET;
      header->cmsg_type = SCM_CREDENTIALS;
      header->cmsg_len = CMSG_LEN(sizeof(struct ucred));
      std::memcpy(CMSG_DATA(header), credentials, sizeof(struct ucred));
    };

    char control[CMSG_SPACE(sizeof(struct ucred))];
    struct sockaddr_nl source {};
    socklen_t sourceLength = 0;
    struct msghdr message {};
    struct ucred kernel {};
    kernel.pid = 0;
    kernel.uid = 0;
    kernel.gid = 0;

    source.nl_family = AF_NETLINK;
    source.nl_pid = 0;
    source.nl_groups = pockd::kUsbNetlinkKernelGroup;
    buildMessage(source, sourceLength, message, control, sizeof(control), &kernel);
    checkTrue(pockd::UsbUeventMonitor::isKernelSender(source, sourceLength, message),
              "a kernel broadcast with root credentials is accepted", __FILE__, __LINE__);

    struct ucred container {};
    container.pid = 4812;
    container.uid = 6500;
    container.gid = 6500;
    buildMessage(source, sourceLength, message, control, sizeof(control), &container);
    checkFalse(pockd::UsbUeventMonitor::isKernelSender(source, sourceLength, message),
               "a container uid unicast is refused", __FILE__, __LINE__);

    struct ucred rootUser {};
    rootUser.pid = 991;
    rootUser.uid = 0;
    rootUser.gid = 0;
    buildMessage(source, sourceLength, message, control, sizeof(control), &rootUser);
    checkFalse(pockd::UsbUeventMonitor::isKernelSender(source, sourceLength, message),
               "a root userspace sender is refused", __FILE__, __LINE__);

    buildMessage(source, sourceLength, message, control, sizeof(control), nullptr);
    checkFalse(pockd::UsbUeventMonitor::isKernelSender(source, sourceLength, message),
               "a datagram without credentials is refused", __FILE__, __LINE__);

    source.nl_pid = 4812;
    buildMessage(source, sourceLength, message, control, sizeof(control), &kernel);
    checkFalse(pockd::UsbUeventMonitor::isKernelSender(source, sourceLength, message),
               "a non zero source port is refused", __FILE__, __LINE__);

    source.nl_pid = 0;
    source.nl_groups = 0;
    buildMessage(source, sourceLength, message, control, sizeof(control), &kernel);
    checkFalse(pockd::UsbUeventMonitor::isKernelSender(source, sourceLength, message),
               "a unicast outside the kernel group is refused", __FILE__, __LINE__);

    source.nl_groups = pockd::kUsbNetlinkKernelGroup;
    buildMessage(source, sourceLength, message, control, sizeof(control), &kernel);
    message.msg_flags |= MSG_CTRUNC;
    checkFalse(pockd::UsbUeventMonitor::isKernelSender(source, sourceLength, message),
               "a truncated control message is refused", __FILE__, __LINE__);

    buildMessage(source, sourceLength, message, control, sizeof(control), &kernel);
    checkFalse(pockd::UsbUeventMonitor::isKernelSender(source, sourceLength - 1, message),
               "a short source address is refused", __FILE__, __LINE__);
  }
#endif

  const UsbSysfs sysfs(sysRoot, devRoot, false, "");
  checkTrue(sysfs.supported(), "the fake bus is supported", __FILE__, __LINE__);
  const UsbSysfs missing(workDir + "/usb-absent", devRoot, false, "");
  checkFalse(missing.supported(), "a missing bus is not supported", __FILE__, __LINE__);

  std::vector<UsbDeviceInfo> devices;
  std::size_t hidden = 0;
  std::string error;
  checkTrue(sysfs.enumerate(devices, hidden, error), "the fake tree enumerates", __FILE__,
            __LINE__);
  checkEqualInt(static_cast<long long>(devices.size()), 2, "two devices are grantable", __FILE__,
                __LINE__);
  checkEqualInt(static_cast<long long>(hidden), 3, "three devices are hidden by policy", __FILE__,
                __LINE__);
  if (devices.size() == 2) {
    checkEqualString(devices[0].sysname, "1-1", "devices are sorted by sysname", __FILE__,
                     __LINE__);
    checkEqualString(devices[1].sysname, "1-3", "the second device is the probe", __FILE__,
                     __LINE__);
    checkEqualString(devices[0].idVendor, "1a86", "the vid is read", __FILE__, __LINE__);
    checkEqualString(devices[0].idProduct, "7523", "the pid is read", __FILE__, __LINE__);
    checkEqualInt(devices[0].busnum, 1, "the busnum is read", __FILE__, __LINE__);
    checkEqualInt(devices[0].devnum, 9, "the devnum is read", __FILE__, __LINE__);
    checkEqualInt(devices[0].deviceClass, 0xFF, "the device class is read as hex", __FILE__,
                  __LINE__);
    checkEqualInt(devices[0].majorNumber, 189, "the node major is read from uevent", __FILE__,
                  __LINE__);
    checkEqualInt(devices[0].minorNumber, 9, "the node minor is read from uevent", __FILE__,
                  __LINE__);
    checkEqualString(devices[0].devpath, "/devices/fake/1-1", "the devpath is read from uevent",
                     __FILE__, __LINE__);
    checkEqualString(devices[0].driver, "usb", "the driver symlink basename is read", __FILE__,
                     __LINE__);
    checkEqualInt(static_cast<long long>(devices[0].ttys.size()), 1,
                  "the usb serial child is discovered", __FILE__, __LINE__);
    if (!devices[0].ttys.empty()) {
      checkEqualString(devices[0].ttys[0].name, "ttyUSB0", "the tty name is read", __FILE__,
                       __LINE__);
      checkEqualInt(devices[0].ttys[0].majorNumber, 188, "the tty major is read", __FILE__,
                    __LINE__);
      checkEqualInt(devices[0].ttys[0].minorNumber, 0, "the tty minor is read", __FILE__, __LINE__);
      checkEqualString(devices[0].ttys[0].driver, "ch341", "the tty driver is the interface driver",
                       __FILE__, __LINE__);
    }
    checkTrue(devices[1].ttys.empty(), "a device without a serial driver reports no tty", __FILE__,
              __LINE__);
    checkEqualInt(static_cast<long long>(devices[1].product.size()), 64,
                  "a 4 KiB product attribute is clamped to 64 bytes", __FILE__, __LINE__);
    const std::string listed = UsbPolicy::serializeInventory([&devices]() {
      pockd::UsbInventory snapshot;
      snapshot.supported = true;
      snapshot.devices = devices;
      return snapshot;
    }());
    checkContains(listed, "\"kinds\":[\"usbfs\",\"tty\"]", __FILE__, __LINE__);
    checkContains(listed, "\"id\":\"1-3\",\"vid\":\"0483\",\"pid\":\"374b\"", __FILE__, __LINE__);
  }

  UsbDeviceInfo single;
  checkTrue(sysfs.readDevice("1-1", single, error), "a single device reads back", __FILE__,
            __LINE__);
  checkEqualString(UsbPolicy::fingerprint(single), UsbPolicy::fingerprint(devices.front()),
                   "a direct read matches the enumerated fingerprint", __FILE__, __LINE__);
  checkFalse(sysfs.readDevice("1-9", single, error), "an absent device is refused", __FILE__,
             __LINE__);
  checkEqualString(error, "unknown usb device", "an absent device names the contract error",
                   __FILE__, __LINE__);
  checkFalse(sysfs.readDevice("usb1", single, error), "a root hub name is refused", __FILE__,
             __LINE__);
  checkFalse(sysfs.readDevice("../1-1", single, error), "a traversing id is refused", __FILE__,
             __LINE__);

  struct stat nodeInfo {};
  std::string resolvedPath;
  std::string nodeError;
  checkTrue(sysfs.statHostNode(devices.front(), UsbKind::kUsbfs, "", nodeInfo, resolvedPath,
                               nodeError),
            "the fake usbfs node stats", __FILE__, __LINE__);
  checkEqualString(resolvedPath, devRoot + "/bus/usb/001/009",
                   "the usbfs host path is built from sysfs integers", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isAcceptableNode(nodeInfo, devices.front().majorNumber,
                                         devices.front().minorNumber, UsbKind::kUsbfs, 0u,
                                         nodeError),
             "a regular file posing as a usb node is refused", __FILE__, __LINE__);
  checkEqualString(nodeError, "usb node is not a character device",
                   "the fake node refusal names the file type", __FILE__, __LINE__);
  checkTrue(sysfs.statHostNode(devices.front(), UsbKind::kTty, "ttyUSB0", nodeInfo, resolvedPath,
                               nodeError),
            "the fake tty node stats", __FILE__, __LINE__);
  checkEqualString(resolvedPath, devRoot + "/ttyUSB0", "the tty host path is the device name",
                   __FILE__, __LINE__);
  checkFalse(sysfs.statHostNode(devices.front(), UsbKind::kTty, "ttyUSB7", nodeInfo, resolvedPath,
                                nodeError),
             "a missing tty node is refused", __FILE__, __LINE__);

  const std::string acmRoot = workDir + "/usb-acm";
  checkTrue(pockd::ensureDirectory(acmRoot + "/bus/usb/devices", 0755) &&
                pockd::ensureDirectory(acmRoot + "/devices/fake", 0755),
            "create the acm tree", __FILE__, __LINE__);
  FakeUsbDevice acm;
  acm.sysname = "2-1";
  acm.vid = "2341";
  acm.pid = "0043";
  acm.busnum = 2;
  acm.devnum = 3;
  acm.deviceClass = "02";
  acm.deviceSubClass = "02";
  acm.interfaceClass = "02";
  acm.interfaceSubClass = "02";
  acm.interfaceProtocol = "01";
  acm.interfaceDriver = "cdc_acm";
  acm.ttyNames = {"ttyACM0"};
  acm.ttyUnderTtyDirectory = true;
  checkTrue(createFakeUsbDevice(acmRoot, acm, 189u, 3u, 166u, 0u), "create the acm device",
            __FILE__, __LINE__);
  const UsbSysfs acmSysfs(acmRoot, devRoot, false, "");
  std::vector<UsbDeviceInfo> acmDevices;
  std::size_t acmHidden = 0;
  checkTrue(acmSysfs.enumerate(acmDevices, acmHidden, error), "the acm tree enumerates", __FILE__,
            __LINE__);
  checkEqualInt(static_cast<long long>(acmDevices.size()), 1, "the acm device is grantable",
                __FILE__, __LINE__);
  if (!acmDevices.empty()) {
    checkEqualInt(static_cast<long long>(acmDevices[0].ttys.size()), 1,
                  "the cdc_acm tty subdirectory is discovered", __FILE__, __LINE__);
    if (!acmDevices[0].ttys.empty()) {
      checkEqualString(acmDevices[0].ttys[0].name, "ttyACM0", "the acm tty name is read", __FILE__,
                       __LINE__);
      checkEqualInt(acmDevices[0].ttys[0].majorNumber, 166, "the acm tty major is read", __FILE__,
                    __LINE__);
    }
  }

  const std::string escapeRoot = workDir + "/usb-escape";
  checkTrue(pockd::ensureDirectory(escapeRoot + "/bus/usb/devices", 0755) &&
                pockd::ensureDirectory(escapeRoot + "/devices/fake", 0755) &&
                pockd::ensureDirectory(workDir + "/usb-outside", 0755),
            "create the escape tree", __FILE__, __LINE__);
  checkTrue(writeFakeAttribute(workDir + "/usb-outside", "idVendor", "dead"),
            "seed the outside device", __FILE__, __LINE__);
  checkEqualInt(::symlink("../../../../usb-outside",
                          (escapeRoot + "/bus/usb/devices/3-1").c_str()),
                0, "link a device outside the sysfs root", __FILE__, __LINE__);
  const UsbSysfs escapeSysfs(escapeRoot, devRoot, false, "");
  std::vector<UsbDeviceInfo> escapeDevices;
  std::size_t escapeHidden = 0;
  checkTrue(escapeSysfs.enumerate(escapeDevices, escapeHidden, error), "the escape tree enumerates",
            __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(escapeDevices.size()), 0,
                "a symlink outside the sysfs root is not listed", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(escapeHidden), 1,
                "a symlink outside the sysfs root counts as hidden", __FILE__, __LINE__);
  UsbDeviceInfo escaped;
  checkFalse(escapeSysfs.readDevice("3-1", escaped, error),
             "a symlink outside the sysfs root cannot be read directly", __FILE__, __LINE__);

  const std::string capRoot = workDir + "/usb-cap";
  checkTrue(pockd::ensureDirectory(capRoot + "/bus/usb/devices", 0755) &&
                pockd::ensureDirectory(capRoot + "/devices/fake", 0755),
            "create the cap tree", __FILE__, __LINE__);
  bool capBuilt = true;
  for (unsigned int index = 0; index < 200u && capBuilt; ++index) {
    FakeUsbDevice crowd;
    crowd.sysname = "1-" + std::to_string(index % 200u + 1u) + "." +
                    std::to_string(index / 200u + 1u);
    crowd.devnum = index % 200u + 1u;
    crowd.deviceClass = "ff";
    crowd.interfaceClass = "ff";
    capBuilt = createFakeUsbDevice(capRoot, crowd, 189u, crowd.devnum, 188u, 0u);
  }
  checkTrue(capBuilt, "create 200 fake devices", __FILE__, __LINE__);
  const UsbSysfs capSysfs(capRoot, devRoot, false, "");
  std::vector<UsbDeviceInfo> capDevices;
  std::size_t capHidden = 0;
  checkTrue(capSysfs.enumerate(capDevices, capHidden, error), "the cap tree enumerates", __FILE__,
            __LINE__);
  checkEqualInt(static_cast<long long>(capDevices.size()),
                static_cast<long long>(pockd::kUsbMaxDevices),
                "the device list is truncated at the cap", __FILE__, __LINE__);

  const std::string ttyCapRoot = workDir + "/usb-ttycap";
  checkTrue(pockd::ensureDirectory(ttyCapRoot + "/bus/usb/devices", 0755) &&
                pockd::ensureDirectory(ttyCapRoot + "/devices/fake", 0755),
            "create the tty cap tree", __FILE__, __LINE__);
  FakeUsbDevice crowded;
  crowded.sysname = "4-1";
  crowded.busnum = 4;
  crowded.devnum = 2;
  crowded.deviceClass = "ff";
  crowded.interfaceClass = "ff";
  crowded.interfaceDriver = "ch341";
  for (unsigned int index = 0; index < 20u; ++index) {
    crowded.ttyNames.push_back("ttyUSB" + std::to_string(100u + index));
  }
  checkTrue(createFakeUsbDevice(ttyCapRoot, crowded, 189u, 2u, 188u, 0u),
            "create a device with 20 tty children", __FILE__, __LINE__);
  const UsbSysfs ttyCapSysfs(ttyCapRoot, devRoot, false, "");
  std::vector<UsbDeviceInfo> ttyCapDevices;
  std::size_t ttyCapHidden = 0;
  checkTrue(ttyCapSysfs.enumerate(ttyCapDevices, ttyCapHidden, error),
            "the tty cap tree enumerates", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(ttyCapDevices.size()), 1, "the crowded device is grantable",
                __FILE__, __LINE__);
  if (!ttyCapDevices.empty()) {
    checkEqualInt(static_cast<long long>(ttyCapDevices[0].ttys.size()),
                  static_cast<long long>(pockd::kUsbMaxTtyPerDevice),
                  "the tty list is truncated at eight", __FILE__, __LINE__);
  }
}

void testUsbNodeCreation(const std::string& workDir) {
  gCurrentTest = "UsbNodeCreation";
  if (::geteuid() != 0) {
    std::fprintf(stdout, "SKIP testUsbNodeCreation requires root\n");
    std::fflush(stdout);
    return;
  }
  using pockd::UsbKind;
  using pockd::UsbPolicy;
  using pockd::UsbSysfs;

  const std::string sysRoot = workDir + "/usb-root-sys";
  const std::string devRoot = workDir + "/usb-root-dev";
  checkTrue(buildFakeUsbTree(sysRoot, 189u, 4u, 188u, 0u, 0), "build the privileged sysfs tree",
            __FILE__, __LINE__);
  checkTrue(pockd::ensureDirectory(devRoot + "/bus/usb/001", 0755),
            "create the privileged dev tree", __FILE__, __LINE__);
  const std::string usbfsNode = devRoot + "/bus/usb/001/009";
  const std::string ttyNode = devRoot + "/ttyUSB0";
  checkEqualInt(::mknod(usbfsNode.c_str(), S_IFCHR | 0660, makedev(189, 4)), 0,
                "create a real usbfs char node", __FILE__, __LINE__);
  checkEqualInt(::mknod(ttyNode.c_str(), S_IFCHR | 0660, makedev(188, 0)), 0,
                "create a real tty char node", __FILE__, __LINE__);

  const UsbSysfs sysfs(sysRoot, devRoot, false, "");
  std::vector<pockd::UsbDeviceInfo> devices;
  std::size_t hidden = 0;
  std::string error;
  checkTrue(sysfs.enumerate(devices, hidden, error), "the privileged tree enumerates", __FILE__,
            __LINE__);
  checkTrue(!devices.empty(), "the privileged tree lists the serial device", __FILE__, __LINE__);
  if (devices.empty()) {
    return;
  }
  struct stat nodeInfo {};
  std::string resolvedPath;
  std::string nodeError;
  checkTrue(sysfs.statHostNode(devices.front(), UsbKind::kUsbfs, "", nodeInfo, resolvedPath,
                               nodeError),
            "the real usbfs node stats", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isAcceptableNode(nodeInfo, 189u, 4u, UsbKind::kUsbfs, 0u, nodeError),
            "a real 189:4 node passes the production node rules", __FILE__, __LINE__);
  checkTrue(sysfs.statHostNode(devices.front(), UsbKind::kTty, "ttyUSB0", nodeInfo, resolvedPath,
                               nodeError),
            "the real tty node stats", __FILE__, __LINE__);
  checkTrue(UsbPolicy::isAcceptableNode(nodeInfo, 188u, 0u, UsbKind::kTty, 0u, nodeError),
            "a real 188:0 node passes the production node rules", __FILE__, __LINE__);
  checkFalse(UsbPolicy::isAcceptableNode(nodeInfo, 188u, 0u, UsbKind::kUsbfs, 0u, nodeError),
             "a real tty node is still refused for a raw grant", __FILE__, __LINE__);

  pockd::RuntimeConfig hostConfig;
  hostConfig.hostPtyMode = true;
  pockd::ContainerRuntime hostRuntime(hostConfig);
  pockd::UsbNodeSpec spec;
  spec.kind = UsbKind::kTty;
  spec.ttyName = "ttyUSB0";
  spec.majorNumber = 188;
  spec.minorNumber = 0;
  std::string label;
  checkTrue(hostRuntime.createUsbNode(spec, label, error),
            "host-pty mode records a grant without a node", __FILE__, __LINE__);
  checkEqualString(label, "host-pty", "host-pty mode reports its own label", __FILE__, __LINE__);
  spec.ttyName = "ttyS0";
  checkFalse(hostRuntime.createUsbNode(spec, label, error),
             "a node outside the tty regex is refused before any syscall", __FILE__, __LINE__);
  ::unlink(usbfsNode.c_str());
  ::unlink(ttyNode.c_str());
}

void testLiveUsb(LiveFixture& fixture) {
  gCurrentTest = "LiveUsb";
  std::string response;

  StreamClient legacy;
  checkTrue(authenticate(legacy, fixture.port, kTestToken, response), "legacy usb client auth",
            __FILE__, __LINE__);
  checkTrue(legacy.send("USB_LIST\n") && legacy.readLine(response, 3000),
            "USB_LIST on a legacy session", __FILE__, __LINE__);
  checkTrue(response.rfind("OK {\"supported\":true,", 0) == 0,
            "USB_LIST answers on either handshake", __FILE__, __LINE__);
  checkContains(response, "\"policy\":\"full\"", __FILE__, __LINE__);
  checkContains(response, "\"hidden\":3", __FILE__, __LINE__);
  checkContains(response, "\"revision\":", __FILE__, __LINE__);
  checkContains(response, "\"id\":\"1-1\"", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(response.find("\"id\":\"1-2\"")), -1,
                "a storage device is never listed", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(response.find("\"id\":\"1-4\"")), -1,
                "a boot keyboard is never listed", __FILE__, __LINE__);

  const std::size_t fingerprintAt = response.find("\"fingerprint\":\"");
  std::string serialFingerprint;
  if (checkTrue(fingerprintAt != std::string::npos, "the inventory carries a fingerprint", __FILE__,
                __LINE__)) {
    serialFingerprint = response.substr(fingerprintAt + 15, 32);
  }
  checkTrue(pockd::UsbPolicy::isValidFingerprint(serialFingerprint),
            "the listed fingerprint is 32 lower hex", __FILE__, __LINE__);

  const std::string grantLine = "USB_GRANT {\"id\":\"1-1\",\"fingerprint\":\"" + serialFingerprint +
                                "\",\"kind\":\"tty\",\"node\":\"ttyUSB0\"}";
  checkTrue(legacy.send(grantLine + "\n") && legacy.readLine(response, 3000),
            "USB_GRANT on a legacy session", __FILE__, __LINE__);
  checkEqualString(response, "ERR mutual authentication required for usb grants",
                   "a bearer token session cannot grant", __FILE__, __LINE__);
  checkTrue(legacy.send("USB_REVOKE {\"all\":true}\n") && legacy.readLine(response, 3000),
            "USB_REVOKE on a legacy session", __FILE__, __LINE__);
  checkEqualString(response, "ERR mutual authentication required for usb grants",
                   "a bearer token session cannot revoke", __FILE__, __LINE__);
  legacy.close();

  StreamClient client;
  checkTrue(authenticateMutual(client, fixture.port, response), "mutual usb client auth", __FILE__,
            __LINE__);
  checkEqualString(response, "OK", "the usb client completed mutual auth", __FILE__, __LINE__);

  checkTrue(client.send("USB_LIST extra\n") && client.readLine(response, 3000),
            "USB_LIST with an argument", __FILE__, __LINE__);
  checkEqualString(response, "ERR USB_LIST takes no argument", "USB_LIST takes no argument",
                   __FILE__, __LINE__);
  checkTrue(client.send("USB_GRANT\n") && client.readLine(response, 3000),
            "USB_GRANT without an argument", __FILE__, __LINE__);
  checkEqualString(response, "ERR expected USB_GRANT <json>", "USB_GRANT needs json", __FILE__,
                   __LINE__);
  checkTrue(client.send("USB_REVOKE\n") && client.readLine(response, 3000),
            "USB_REVOKE without an argument", __FILE__, __LINE__);
  checkEqualString(response, "ERR expected USB_REVOKE <json>", "USB_REVOKE needs json", __FILE__,
                   __LINE__);

  checkTrue(client.send("USB_GRANT {\"id\":\"1-1\",\"fingerprint\":\"" + repeatString('0', 32) +
                        "\",\"kind\":\"tty\",\"node\":\"ttyUSB0\"}\n") &&
                client.readLine(response, 3000),
            "USB_GRANT with a stale fingerprint", __FILE__, __LINE__);
  checkEqualString(response, "ERR usb device changed since it was listed",
                   "a stale fingerprint is refused", __FILE__, __LINE__);
  checkTrue(client.send("USB_GRANT {\"id\":\"1-2\",\"fingerprint\":\"" + serialFingerprint +
                        "\",\"kind\":\"usbfs\"}\n") &&
                client.readLine(response, 3000),
            "USB_GRANT on a storage device", __FILE__, __LINE__);
  checkEqualString(response, "ERR unknown usb device",
                   "a device hidden by policy is unknown to the client", __FILE__, __LINE__);
  checkTrue(client.send("USB_GRANT {\"id\":\"1-7\",\"fingerprint\":\"" + serialFingerprint +
                        "\",\"kind\":\"usbfs\"}\n") &&
                client.readLine(response, 3000),
            "USB_GRANT on an absent device", __FILE__, __LINE__);
  checkEqualString(response, "ERR unknown usb device", "an absent device is unknown", __FILE__,
                   __LINE__);
  checkTrue(client.send("USB_GRANT {\"id\":\"1-1\",\"fingerprint\":\"" + serialFingerprint +
                        "\",\"kind\":\"tty\",\"node\":\"ttyUSB3\"}\n") &&
                client.readLine(response, 3000),
            "USB_GRANT with a foreign tty node", __FILE__, __LINE__);
  checkEqualString(response, "ERR usb node does not belong to this device",
                   "a tty node from another device is refused", __FILE__, __LINE__);

  StreamClient subscriber;
  checkTrue(authenticate(subscriber, fixture.port, kTestToken, response), "usb subscriber auth",
            __FILE__, __LINE__);
  checkTrue(subscriber.send("SUBSCRIBE\n") && subscriber.readLine(response, 3000),
            "usb subscriber subscribes", __FILE__, __LINE__);
  checkEqualString(response, "OK", "usb subscriber accepted", __FILE__, __LINE__);

  checkTrue(client.send(grantLine + "\n") && client.readLine(response, 5000),
            "USB_GRANT on the serial port", __FILE__, __LINE__);
  checkTrue(response.rfind("OK {\"revision\":", 0) == 0, "the serial grant succeeds", __FILE__,
            __LINE__);
  checkContains(response, "\"granted\":{\"id\":\"1-1\",\"kind\":\"tty\",\"node\":\"ttyUSB0\"",
                __FILE__, __LINE__);
  checkContains(response, "\"uid\":6500,\"gid\":6500,\"mode\":\"0660\"", __FILE__, __LINE__);
  checkContains(response, "\"label\":\"host-pty\"", __FILE__, __LINE__);

  std::string grantedEvent;
  bool sawGranted = false;
  for (int attempt = 0; attempt < 8 && !sawGranted; ++attempt) {
    if (!subscriber.readLine(grantedEvent, 3000)) {
      break;
    }
    sawGranted = grantedEvent.find("\"event\":\"usb\"") != std::string::npos &&
                 grantedEvent.find("\"action\":\"granted\"") != std::string::npos;
  }
  checkTrue(sawGranted, "a usb granted event reaches the subscriber", __FILE__, __LINE__);
  checkContains(grantedEvent, "\"id\":\"1-1\",\"kind\":\"tty\"", __FILE__, __LINE__);
  checkContains(grantedEvent, "\"revision\":", __FILE__, __LINE__);

  checkTrue(client.send(grantLine + "\n") && client.readLine(response, 3000),
            "USB_GRANT twice on one device", __FILE__, __LINE__);
  checkEqualString(response, "ERR usb device is already granted",
                   "a second grant on one device is refused", __FILE__, __LINE__);

  StreamClient statusClient;
  checkTrue(authenticate(statusClient, fixture.port, kTestToken, response), "usb status auth",
            __FILE__, __LINE__);
  checkTrue(statusClient.send("STATUS\n") && statusClient.readLine(response, 3000),
            "STATUS with a live grant", __FILE__, __LINE__);
  checkContains(response, "\"usb_supported\":true", __FILE__, __LINE__);
  checkContains(response, "\"usb_policy\":\"full\"", __FILE__, __LINE__);
  checkContains(response, "\"usb_grants\":1", __FILE__, __LINE__);
  checkContains(response, "\"usb_revision\":", __FILE__, __LINE__);

  checkTrue(client.send("USB_LIST\n") && client.readLine(response, 3000),
            "USB_LIST with a live grant", __FILE__, __LINE__);
  checkContains(response, "\"granted\":true", __FILE__, __LINE__);
  checkContains(response, "\"grants\":[{\"id\":\"1-1\",\"kind\":\"tty\",\"node\":\"ttyUSB0\"",
                __FILE__, __LINE__);

  checkTrue(client.send("USB_REVOKE {\"id\":\"1-6\"}\n") && client.readLine(response, 3000),
            "USB_REVOKE on an unknown id", __FILE__, __LINE__);
  checkContains(response, "\"revoked\":0", __FILE__, __LINE__);
  checkContains(response, "\"holders\":[]", __FILE__, __LINE__);

  checkTrue(client.send("USB_REVOKE {\"id\":\"1-1\"}\n") && client.readLine(response, 3000),
            "USB_REVOKE on the serial port", __FILE__, __LINE__);
  checkContains(response, "\"revoked\":1", __FILE__, __LINE__);

  std::string revokedEvent;
  bool sawRevoked = false;
  for (int attempt = 0; attempt < 8 && !sawRevoked; ++attempt) {
    if (!subscriber.readLine(revokedEvent, 3000)) {
      break;
    }
    sawRevoked = revokedEvent.find("\"event\":\"usb\"") != std::string::npos &&
                 revokedEvent.find("\"action\":\"revoked\"") != std::string::npos;
  }
  checkTrue(sawRevoked, "a usb revoked event reaches the subscriber", __FILE__, __LINE__);
  subscriber.close();

  checkTrue(statusClient.send("STATUS\n") && statusClient.readLine(response, 3000),
            "STATUS after the revoke", __FILE__, __LINE__);
  checkContains(response, "\"usb_grants\":0", __FILE__, __LINE__);
  checkContains(response, "\"usb_uevents\":", __FILE__, __LINE__);

  checkTrue(client.send("USB_LIST\n") && client.readLine(response, 3000), "USB_LIST for the cap",
            __FILE__, __LINE__);
  std::vector<std::string> ids;
  std::vector<std::string> fingerprints;
  std::size_t cursor = 0;
  while (true) {
    const std::size_t idAt = response.find("{\"id\":\"", cursor);
    if (idAt == std::string::npos) {
      break;
    }
    const std::size_t idEnd = response.find('"', idAt + 7);
    const std::size_t fingerprintAtNext = response.find("\"fingerprint\":\"", idAt);
    if (idEnd == std::string::npos || fingerprintAtNext == std::string::npos) {
      break;
    }
    ids.push_back(response.substr(idAt + 7, idEnd - idAt - 7));
    fingerprints.push_back(response.substr(fingerprintAtNext + 15, 32));
    cursor = fingerprintAtNext + 15 + 32;
  }
  checkTrue(ids.size() >= pockd::kUsbMaxGrants + 1,
            "the fixture lists more devices than the grant cap", __FILE__, __LINE__);
  checkEqualInt(static_cast<long long>(ids.size()), static_cast<long long>(fingerprints.size()),
                "every listed device carries a fingerprint", __FILE__, __LINE__);

  std::size_t accepted = 0;
  std::string capResponse;
  for (std::size_t index = 0; index < ids.size(); ++index) {
    const std::string line = "USB_GRANT {\"id\":\"" + ids[index] + "\",\"fingerprint\":\"" +
                             fingerprints[index] + "\",\"kind\":\"usbfs\"}";
    if (!client.send(line + "\n") || !client.readLine(capResponse, 3000)) {
      break;
    }
    if (capResponse.rfind("OK ", 0) == 0) {
      accepted += 1;
      continue;
    }
    break;
  }
  checkEqualInt(static_cast<long long>(accepted), static_cast<long long>(pockd::kUsbMaxGrants),
                "exactly the grant cap is accepted", __FILE__, __LINE__);
  checkEqualString(capResponse, "ERR too many usb grants, revoke one first",
                   "the grant above the cap is refused", __FILE__, __LINE__);

  checkTrue(statusClient.send("STATUS\n") && statusClient.readLine(response, 3000),
            "STATUS at the grant cap", __FILE__, __LINE__);
  checkContains(response, "\"usb_grants\":8", __FILE__, __LINE__);

  const std::size_t revisionBefore = currentUsbRevision(statusClient);
  checkTrue(client.send("USB_REVOKE {\"all\":true}\n") && client.readLine(response, 5000),
            "USB_REVOKE all", __FILE__, __LINE__);
  checkContains(response, "\"revoked\":8", __FILE__, __LINE__);
  const std::size_t revisionAfter = currentUsbRevision(statusClient);
  checkTrue(revisionAfter > revisionBefore, "the revision strictly increases across a revoke all",
            __FILE__, __LINE__);
  checkTrue(statusClient.send("STATUS\n") && statusClient.readLine(response, 3000),
            "STATUS after revoke all", __FILE__, __LINE__);
  checkContains(response, "\"usb_grants\":0", __FILE__, __LINE__);

  StreamClient sudoClient;
  checkTrue(authenticate(sudoClient, fixture.port, kTestToken, response), "lockdown client auth",
            __FILE__, __LINE__);
  checkTrue(sudoClient.send("SET_SUDO off\n") && sudoClient.readLine(response, 3000),
            "turn lockdown on", __FILE__, __LINE__);
  checkContains(response, "\"allow_sudo\":false", __FILE__, __LINE__);
  checkTrue(client.send("USB_LIST\n") && client.readLine(response, 3000), "USB_LIST in lockdown",
            __FILE__, __LINE__);
  checkContains(response, "\"policy\":\"serial\"", __FILE__, __LINE__);
  checkTrue(client.send("USB_GRANT {\"id\":\"1-1\",\"fingerprint\":\"" + serialFingerprint +
                        "\",\"kind\":\"usbfs\"}\n") &&
                client.readLine(response, 3000),
            "USB_GRANT raw in lockdown", __FILE__, __LINE__);
  checkEqualString(response,
                   "ERR raw usb access is refused in lockdown mode, grant the serial port instead",
                   "raw usb is refused in lockdown", __FILE__, __LINE__);
  checkTrue(client.send(grantLine + "\n") && client.readLine(response, 5000),
            "USB_GRANT serial in lockdown", __FILE__, __LINE__);
  checkTrue(response.rfind("OK ", 0) == 0, "a serial grant still works in lockdown", __FILE__,
            __LINE__);
  checkTrue(client.send("USB_REVOKE {\"all\":true}\n") && client.readLine(response, 5000),
            "USB_REVOKE after the lockdown grant", __FILE__, __LINE__);
  checkContains(response, "\"revoked\":1", __FILE__, __LINE__);
  checkTrue(sudoClient.send("SET_SUDO on\n") && sudoClient.readLine(response, 3000),
            "turn lockdown off", __FILE__, __LINE__);
  checkContains(response, "\"allow_sudo\":true", __FILE__, __LINE__);
  sudoClient.close();

  StreamClient oversized;
  checkTrue(authenticateMutual(oversized, fixture.port, response), "oversized usb client auth",
            __FILE__, __LINE__);
  checkTrue(oversized.send("USB_GRANT " + repeatString('x', 70000) + "\n"),
            "send a 70 KiB usb argument", __FILE__, __LINE__);
  checkFalse(oversized.readLine(response, 1500), "an oversized usb line closes the connection",
             __FILE__, __LINE__);
  oversized.close();

  client.close();
  statusClient.close();
}

int main() {
  std::signal(SIGPIPE, SIG_IGN);
  const std::string unitWorkDir = makeTemporaryDirectory();
  testTokenAuth(unitWorkDir);
  testHashing();
  testSha512();
  testEd25519();
  testFsckRunner(unitWorkDir);
  testJson();
  testBridgeValidator();
  testHandoffValidator();
  testHandoffWriteFile(unitWorkDir);
  testProtocol();
  testDnsSync();
  testMountPlan();
  testTimezoneValidation();
  testManagedContextMerge(unitWorkDir);
  testContextOptOut(unitWorkDir);
  testKitProbeReply();
  testUsbPolicy();
  testUsbEnumerationFakeSysfs(unitWorkDir);
  testUsbNodeCreation(unitWorkDir);
  testKitHelperEmbedded();
  testKitHelperInstall(unitWorkDir);
  testHandoffHelperInstall(unitWorkDir);
  testBridgeHelpersInstall(unitWorkDir);
  testEventBusBackpressure();
  testUpdateManifest();
  testContainerInitStdioFailsClosed(unitWorkDir);
  testUniqueFd();
  testSanitizeDiagnostic();
  testLogRotation(unitWorkDir);
  testSelfUpdateSupport(unitWorkDir);
  testResizeRootfs(unitWorkDir);
  removeTree(unitWorkDir);

  LiveFixture fixture;
  if (!startLiveDaemon(fixture)) {
    std::fprintf(stderr, "FATAL cannot start the live daemon fixture\n");
    stopLiveDaemon(fixture);
    return 70;
  }
  testLiveControl(fixture);
  testLiveMutualAuth(fixture);
  testLiveBridge(fixture);
  testLiveHandoffWrite(fixture);
  testLiveShowQr(fixture);
  testBridgeRateLimit(fixture);
  testBridgeSaturation(fixture);
  testLiveAttach(fixture);
  testSlowlorisDeadline(fixture);
  testClientCap(fixture);
  testLiveRootfsStatus(fixture);
  testLiveUsb(fixture);
  stopLiveDaemon(fixture);
  testDuplicateDaemonLock();
  testResizeSerialization();
  testLiveSelfUpdate();

  gCurrentTest = "summary";
  std::fprintf(stdout, "pockd tests: %d checks, %d failures\n", gChecks, gFailures);
  return gFailures == 0 ? 0 : 1;
}
