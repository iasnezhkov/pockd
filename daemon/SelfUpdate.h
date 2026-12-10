// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_SELF_UPDATE_H
#define POCKD_SELF_UPDATE_H

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#include "ContainerRuntime.h"
#include "Ed25519.h"
#include "TokenAuth.h"
#include "UniqueFd.h"

namespace pockd {

#ifdef POCKD_UPDATE_PUBKEY_HEX
inline constexpr const char* kReleaseUpdatePubKeyHex = POCKD_UPDATE_PUBKEY_HEX;
#else
inline constexpr const char* kReleaseUpdatePubKeyHex =
    "32231490284849ac39addd75148f6728df1c7ec53c553310a63245cafd49fee8";
#endif

inline constexpr const char* kUpdateManifestHeader = "pockd-daemon-update-v1";
inline constexpr const char* kUpdateStagePrefix = "pockd.update.";
inline constexpr const char* kUpdateStageSuffix = ".tmp";
inline constexpr const char* kPreviousBinaryName = "pockd.prev";
inline constexpr std::size_t kMinUpdateSignatureBytes = 1;
inline constexpr std::size_t kMaxUpdateSignatureBytes = 2048;
inline constexpr std::uint64_t kMaxUpdateBinaryBytes = 16ull * 1024ull * 1024ull;
inline constexpr std::uint64_t kMinUpdateBinaryBytesDevice = 65536ull;
inline constexpr std::uint64_t kMinUpdateBinaryBytesHost = 4096ull;
inline constexpr std::size_t kUpdateHeaderProbeBytes = 64;
inline constexpr std::size_t kUpdateProbeOutputLimit = 256;
inline constexpr std::size_t kMaxSemverIdentifiers = 8;
inline constexpr std::size_t kMaxSemverNumberDigits = 9;
inline constexpr int kUpdateManifestReadTimeoutMilliseconds = 10000;
inline constexpr int kUpdateStreamTimeoutMilliseconds = 60000;
inline constexpr int kUpdateProbeTimeoutMilliseconds = 3000;
inline constexpr unsigned int kElfMachineAarch64 = 183;

struct UpdateManifest {
  std::string version;
  std::string arch;
  std::uint64_t size = 0;
  std::string sha256Hex;
  std::string signedPayload;
  unsigned char signature[kEd25519SignatureSize] = {0};
};

struct SemanticVersion {
  std::uint64_t core[3] = {0, 0, 0};
  std::vector<std::string> prerelease;
};

class SelfUpdate {
 public:
  [[nodiscard]] static bool decodeHexLower(std::string_view hex, unsigned char* out,
                                           std::size_t outLength) {
    if (hex.size() != outLength * 2) {
      return false;
    }
    for (std::size_t index = 0; index < outLength; ++index) {
      int value = 0;
      for (std::size_t half = 0; half < 2; ++half) {
        const char digit = hex[index * 2 + half];
        int nibble = 0;
        if (digit >= '0' && digit <= '9') {
          nibble = digit - '0';
        } else if (digit >= 'a' && digit <= 'f') {
          nibble = digit - 'a' + 10;
        } else {
          return false;
        }
        value = (value << 4) | nibble;
      }
      out[index] = static_cast<unsigned char>(value);
    }
    return true;
  }

  [[nodiscard]] static const char* expectedArch() {
#if defined(__ANDROID__) && defined(__aarch64__)
    return "arm64";
#else
    return "host";
#endif
  }

  [[nodiscard]] static std::uint64_t minimumBinaryBytes() {
#if defined(__ANDROID__) && defined(__aarch64__)
    return kMinUpdateBinaryBytesDevice;
#else
    return kMinUpdateBinaryBytesHost;
#endif
  }

  [[nodiscard]] static bool isValidSemver(std::string_view text) {
    SemanticVersion parsed;
    return parseSemver(text, parsed);
  }

  [[nodiscard]] static bool parseSemver(std::string_view text, SemanticVersion& out) {
    out = SemanticVersion{};
    std::string_view core = text;
    std::string_view prerelease;
    const std::size_t dash = text.find('-');
    if (dash != std::string_view::npos) {
      core = text.substr(0, dash);
      prerelease = text.substr(dash + 1);
      if (prerelease.empty()) {
        return false;
      }
    }
    std::size_t position = 0;
    for (std::size_t field = 0; field < 3; ++field) {
      const std::size_t dot = core.find('.', position);
      const std::size_t end = field == 2 ? core.size() : dot;
      if (field == 2) {
        if (dot != std::string_view::npos) {
          return false;
        }
      } else if (dot == std::string_view::npos) {
        return false;
      }
      const std::string_view digits = core.substr(position, end - position);
      if (digits.empty() || digits.size() > kMaxSemverNumberDigits) {
        return false;
      }
      std::uint64_t value = 0;
      for (const char digit : digits) {
        if (digit < '0' || digit > '9') {
          return false;
        }
        value = value * 10 + static_cast<std::uint64_t>(digit - '0');
      }
      out.core[field] = value;
      position = end + 1;
    }
    if (prerelease.empty()) {
      return true;
    }
    std::size_t start = 0;
    while (start <= prerelease.size()) {
      const std::size_t dot = prerelease.find('.', start);
      const std::size_t end = dot == std::string_view::npos ? prerelease.size() : dot;
      const std::string_view identifier = prerelease.substr(start, end - start);
      if (identifier.empty() || out.prerelease.size() >= kMaxSemverIdentifiers) {
        return false;
      }
      for (const char character : identifier) {
        const bool allowed = (character >= '0' && character <= '9') ||
                             (character >= 'a' && character <= 'z') ||
                             (character >= 'A' && character <= 'Z') || character == '-';
        if (!allowed) {
          return false;
        }
      }
      out.prerelease.emplace_back(identifier);
      if (dot == std::string_view::npos) {
        break;
      }
      start = dot + 1;
    }
    return true;
  }

  [[nodiscard]] static int compareSemver(std::string_view left, std::string_view right) {
    SemanticVersion parsedLeft;
    SemanticVersion parsedRight;
    if (!parseSemver(left, parsedLeft) || !parseSemver(right, parsedRight)) {
      return 0;
    }
    for (std::size_t field = 0; field < 3; ++field) {
      if (parsedLeft.core[field] != parsedRight.core[field]) {
        return parsedLeft.core[field] < parsedRight.core[field] ? -1 : 1;
      }
    }
    if (parsedLeft.prerelease.empty() && parsedRight.prerelease.empty()) {
      return 0;
    }
    if (parsedLeft.prerelease.empty()) {
      return 1;
    }
    if (parsedRight.prerelease.empty()) {
      return -1;
    }
    const std::size_t shared = parsedLeft.prerelease.size() < parsedRight.prerelease.size()
                                   ? parsedLeft.prerelease.size()
                                   : parsedRight.prerelease.size();
    for (std::size_t index = 0; index < shared; ++index) {
      const int ordering =
          compareIdentifiers(parsedLeft.prerelease[index], parsedRight.prerelease[index]);
      if (ordering != 0) {
        return ordering;
      }
    }
    if (parsedLeft.prerelease.size() == parsedRight.prerelease.size()) {
      return 0;
    }
    return parsedLeft.prerelease.size() < parsedRight.prerelease.size() ? -1 : 1;
  }

  [[nodiscard]] static bool parseManifest(std::string_view raw, UpdateManifest& out,
                                          std::string& error) {
    out = UpdateManifest{};
    if (raw.empty() || raw.back() != '\n') {
      error = "update manifest must end with a newline";
      return false;
    }
    std::vector<std::string_view> lines;
    std::size_t start = 0;
    while (start < raw.size()) {
      const std::size_t newline = raw.find('\n', start);
      if (newline == std::string_view::npos) {
        break;
      }
      if (lines.size() >= 6) {
        error = "update manifest must have exactly six lines";
        return false;
      }
      lines.push_back(raw.substr(start, newline - start));
      start = newline + 1;
    }
    if (lines.size() != 6) {
      error = "update manifest must have exactly six lines";
      return false;
    }
    if (lines[0] != kUpdateManifestHeader) {
      error = "update manifest header is not " + std::string(kUpdateManifestHeader);
      return false;
    }
    static const char* const kKeys[5] = {"version", "arch", "size", "sha256", "sig"};
    std::string values[5];
    for (std::size_t index = 0; index < 5; ++index) {
      const std::string prefix = std::string(kKeys[index]) + "=";
      const std::string_view line = lines[index + 1];
      if (line.size() <= prefix.size() || line.compare(0, prefix.size(), prefix) != 0) {
        error = "update manifest line " + std::to_string(index + 2) + " must start with " + prefix;
        return false;
      }
      values[index] = std::string(line.substr(prefix.size()));
    }
    if (!isValidSemver(values[0])) {
      error = "update manifest version is not a semantic version";
      return false;
    }
    if (values[1] != "arm64" && values[1] != "host") {
      error = "update manifest arch must be arm64 or host";
      return false;
    }
    if (values[2].empty() || values[2].size() > 11) {
      error = "update manifest size is out of range";
      return false;
    }
    std::uint64_t size = 0;
    for (const char digit : values[2]) {
      if (digit < '0' || digit > '9') {
        error = "update manifest size is not a decimal number";
        return false;
      }
      size = size * 10 + static_cast<std::uint64_t>(digit - '0');
    }
    if (size == 0) {
      error = "update manifest size must be positive";
      return false;
    }
    unsigned char digest[kSha256DigestSize] = {0};
    if (!decodeHexLower(values[3], digest, sizeof(digest))) {
      error = "update manifest sha256 must be 64 lower case hex characters";
      return false;
    }
    if (!decodeHexLower(values[4], out.signature, sizeof(out.signature))) {
      error = "update manifest sig must be 128 lower case hex characters";
      return false;
    }
    out.version = values[0];
    out.arch = values[1];
    out.size = size;
    out.sha256Hex = values[3];
    out.signedPayload.assign(raw.data(), raw.size() - (lines[5].size() + 1));
    return true;
  }

  [[nodiscard]] static std::string resolveSelfExePath() {
    std::string path;
#ifdef __APPLE__
    char raw[PATH_MAX] = {0};
    std::uint32_t capacity = sizeof(raw);
    if (_NSGetExecutablePath(raw, &capacity) != 0) {
      return std::string();
    }
    char resolved[PATH_MAX] = {0};
    if (::realpath(raw, resolved) == nullptr) {
      return std::string();
    }
    path.assign(resolved);
#else
    char raw[PATH_MAX] = {0};
    const ssize_t length = ::readlink("/proc/self/exe", raw, sizeof(raw) - 1);
    if (length <= 0 || static_cast<std::size_t>(length) >= sizeof(raw) - 1) {
      return std::string();
    }
    path.assign(raw, static_cast<std::size_t>(length));
#endif
    static const std::string kDeletedMarker = " (deleted)";
    if (path.empty() || path.front() != '/') {
      return std::string();
    }
    if (path.size() > kDeletedMarker.size() &&
        path.compare(path.size() - kDeletedMarker.size(), kDeletedMarker.size(),
                     kDeletedMarker) == 0) {
      return std::string();
    }
    struct stat info {};
    if (::stat(path.c_str(), &info) != 0 || !S_ISREG(info.st_mode)) {
      return std::string();
    }
    return path;
  }

  [[nodiscard]] static bool supported(const std::string& stateDir, const std::string& selfExePath) {
    if (stateDir.empty() || selfExePath.empty() || selfExePath.front() != '/') {
      return false;
    }
    struct stat exeInfo {};
    if (::lstat(selfExePath.c_str(), &exeInfo) != 0 || !S_ISREG(exeInfo.st_mode)) {
      return false;
    }
#ifdef __linux__
    struct stat selfInfo {};
    if (::stat("/proc/self/exe", &selfInfo) != 0) {
      return false;
    }
    if (exeInfo.st_dev != selfInfo.st_dev || exeInfo.st_ino != selfInfo.st_ino) {
      return false;
    }
#endif
    const std::string parent = parentDirectory(selfExePath);
    if (::access(parent.c_str(), W_OK) != 0) {
      return false;
    }
    struct statvfs parentStats {};
    if (::statvfs(parent.c_str(), &parentStats) != 0) {
      return false;
    }
#ifdef ST_RDONLY
    if ((parentStats.f_flag & ST_RDONLY) != 0) {
      return false;
    }
#endif
    struct stat stateInfo {};
    if (::stat(stateDir.c_str(), &stateInfo) != 0 || !S_ISDIR(stateInfo.st_mode)) {
      return false;
    }
    if (::access(stateDir.c_str(), W_OK) != 0) {
      return false;
    }
    struct statvfs stateVfs {};
    if (::statvfs(stateDir.c_str(), &stateVfs) != 0) {
      return false;
    }
#ifdef ST_RDONLY
    if ((stateVfs.f_flag & ST_RDONLY) != 0) {
      return false;
    }
#endif
#ifdef ST_NOEXEC
    if ((stateVfs.f_flag & ST_NOEXEC) != 0) {
      return false;
    }
#endif
    struct stat parentInfo {};
    if (::stat(parent.c_str(), &parentInfo) != 0) {
      return false;
    }
    return stateInfo.st_dev == parentInfo.st_dev;
  }

  [[nodiscard]] static bool hasExpectedExecutableHeader(const unsigned char* head,
                                                        std::size_t length) {
    if (head == nullptr || length < kUpdateHeaderProbeBytes) {
      return false;
    }
#if defined(__APPLE__)
    return isMachObject(head) || isElf64LittleEndian(head, 0);
#elif defined(__ANDROID__) && defined(__aarch64__)
    return isElf64LittleEndian(head, kElfMachineAarch64);
#else
    return isElf64LittleEndian(head, 0);
#endif
  }

  [[nodiscard]] static bool createStagedFile(const std::string& stateDir, std::string& stagedPath,
                                             UniqueFd& fd, std::string& error) {
    stagedPath.clear();
    fd.reset();
    for (int attempt = 0; attempt < 8; ++attempt) {
      const std::string candidate = MountPlan::joinPath(
          stateDir, std::string(kUpdateStagePrefix) + randomHexToken(8) + kUpdateStageSuffix);
      const int opened = ::open(candidate.c_str(),
                                O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
      if (opened >= 0) {
        stagedPath = candidate;
        fd.reset(opened);
        return true;
      }
      if (errno != EEXIST) {
        error = "cannot create a staged update file in " + stateDir + ": " + std::strerror(errno);
        return false;
      }
    }
    error = "cannot create a unique staged update file in " + stateDir;
    return false;
  }

  [[nodiscard]] static std::string previousBinaryPath(const std::string& stateDir) {
    return MountPlan::joinPath(stateDir, kPreviousBinaryName);
  }

  static void pruneStaleStageFiles(const std::string& stateDir) {
    if (stateDir.empty()) {
      return;
    }
    DIR* directory = ::opendir(stateDir.c_str());
    if (directory == nullptr) {
      return;
    }
    const std::string prefix(kUpdateStagePrefix);
    const std::string suffix(kUpdateStageSuffix);
    while (true) {
      const struct dirent* entry = ::readdir(directory);
      if (entry == nullptr) {
        break;
      }
      const std::string name(entry->d_name);
      if (name.size() <= prefix.size() + suffix.size()) {
        continue;
      }
      if (name.compare(0, prefix.size(), prefix) != 0 ||
          name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
        continue;
      }
      const std::string candidate = MountPlan::joinPath(stateDir, name);
      struct stat info {};
      if (::lstat(candidate.c_str(), &info) != 0 || !S_ISREG(info.st_mode)) {
        continue;
      }
      ::unlink(candidate.c_str());
    }
    ::closedir(directory);
  }

  [[nodiscard]] static bool probeStagedBinary(const std::string& stagedPath,
                                              const std::string& expectedVersion,
                                              std::string& error) {
    int outputPipe[2] = {-1, -1};
    if (!createCloseOnExecPipe(outputPipe)) {
      error = std::string("pipe for the update probe failed: ") + std::strerror(errno);
      return false;
    }
    ExecSpec spec;
    spec.setProgram(stagedPath);
    spec.setArguments({stagedPath, "--version"});
    spec.setEnvironment({"PATH=/system/bin:/sbin:/usr/sbin:/usr/bin:/bin", "LANG=C", "LC_ALL=C"});
    spec.finalize();
    const pid_t child = ::fork();
    if (child < 0) {
      error = std::string("fork for the update probe failed: ") + std::strerror(errno);
      ::close(outputPipe[0]);
      ::close(outputPipe[1]);
      return false;
    }
    if (child == 0) {
      setProcessName("pockd-probe");
      resetChildSignalDispositions();
      ::close(outputPipe[0]);
      int childOutput = outputPipe[1];
      if (childOutput <= STDERR_FILENO) {
        const int moved = ::fcntl(childOutput, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (moved < 0) {
          ::_exit(127);
        }
        ::close(childOutput);
        childOutput = moved;
      }
      const int devNull = ::open("/dev/null", O_RDWR);
      if (devNull >= 0) {
        ::dup2(devNull, STDIN_FILENO);
        ::dup2(devNull, STDERR_FILENO);
        if (devNull > STDERR_FILENO) {
          ::close(devNull);
        }
      }
      if (::dup2(childOutput, STDOUT_FILENO) < 0) {
        ::_exit(127);
      }
      if (childOutput > STDERR_FILENO) {
        ::close(childOutput);
      }
      closeDescriptorsAbove(STDERR_FILENO);
      ::execve(spec.program(), spec.argv(), spec.envp());
      ::_exit(127);
    }

    ::close(outputPipe[1]);
    setNonBlocking(outputPipe[0]);
    const std::int64_t deadline = monotonicMillisecondsNow() + kUpdateProbeTimeoutMilliseconds;
    std::string output;
    bool timedOut = false;
    bool truncated = false;
    bool eof = false;
    while (!eof) {
      const std::int64_t remaining = deadline - monotonicMillisecondsNow();
      if (remaining <= 0) {
        timedOut = true;
        break;
      }
      struct pollfd entry {};
      entry.fd = outputPipe[0];
      entry.events = POLLIN;
      const int ready = ::poll(&entry, 1, static_cast<int>(remaining));
      if (ready < 0) {
        if (errno == EINTR) {
          continue;
        }
        break;
      }
      if (ready == 0) {
        timedOut = true;
        break;
      }
      char buffer[128];
      const ssize_t received = ::read(outputPipe[0], buffer, sizeof(buffer));
      if (received > 0) {
        const std::size_t room = output.size() < kUpdateProbeOutputLimit
                                     ? kUpdateProbeOutputLimit - output.size()
                                     : 0;
        const std::size_t take =
            static_cast<std::size_t>(received) < room ? static_cast<std::size_t>(received) : room;
        output.append(buffer, take);
        if (take < static_cast<std::size_t>(received)) {
          truncated = true;
        }
        continue;
      }
      if (received == 0) {
        eof = true;
        continue;
      }
      if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        eof = true;
      }
    }
    ::close(outputPipe[0]);

    int status = 0;
    if (timedOut) {
      ::kill(child, SIGKILL);
    }
    bool reaped = ContainerRuntime::reapChildBounded(child, status, 1000);
    if (!reaped) {
      ::kill(child, SIGKILL);
      reaped = ContainerRuntime::reapChildBounded(child, status, 1000);
    }
    if (timedOut) {
      error = "the staged binary did not answer --version within " +
              std::to_string(kUpdateProbeTimeoutMilliseconds) + " ms";
      return false;
    }
    if (!reaped || !WIFEXITED(status)) {
      error = "the staged binary did not exit normally during the --version probe";
      return false;
    }
    if (WEXITSTATUS(status) != 0) {
      error = "the staged binary answered --version with exit code " +
              std::to_string(WEXITSTATUS(status));
      return false;
    }
    if (truncated) {
      error = "the staged binary printed more than " +
              std::to_string(kUpdateProbeOutputLimit) + " bytes during the --version probe";
      return false;
    }
    const std::string_view trimmed = trimAscii(output);
    const std::string expected = "pockd " + expectedVersion;
    if (trimmed != expected) {
      error = "the staged binary reported [" +
              ContainerRuntime::sanitizeDiagnostic(std::string(trimmed)) + "] instead of [" +
              expected + "]";
      return false;
    }
    return true;
  }

  [[nodiscard]] static bool installStagedBinary(const std::string& stagedPath,
                                                const std::string& selfExePath,
                                                const std::string& stateDir,
                                                UniqueFd& verifiedExeFdOut, std::string& error) {
    verifiedExeFdOut.reset();
    struct stat exeInfo {};
    if (::lstat(selfExePath.c_str(), &exeInfo) != 0 || !S_ISREG(exeInfo.st_mode)) {
      error = "the running binary " + selfExePath + " is not a regular file";
      return false;
    }
#ifdef __linux__
    struct stat selfInfo {};
    if (::stat("/proc/self/exe", &selfInfo) != 0 || exeInfo.st_dev != selfInfo.st_dev ||
        exeInfo.st_ino != selfInfo.st_ino) {
      error = selfExePath + " no longer refers to the running binary";
      return false;
    }
#endif
    const mode_t targetMode = static_cast<mode_t>(exeInfo.st_mode & 0777u) | 0700u;
    const std::string previous = previousBinaryPath(stateDir);
    ::unlink(previous.c_str());
    if (::link(selfExePath.c_str(), previous.c_str()) != 0) {
      const int linkErrno = errno;
      if (!copyRegularFile(selfExePath, previous)) {
        std::fprintf(stderr,
                     "pockd: cannot keep a rollback copy of %s at %s: %s\n",
                     selfExePath.c_str(), previous.c_str(), std::strerror(linkErrno));
      }
    }
    if (::chmod(stagedPath.c_str(), targetMode) != 0) {
      error = "cannot set the installed mode on " + stagedPath + ": " + std::strerror(errno);
      return false;
    }
    struct stat stagedInfo {};
    if (::lstat(stagedPath.c_str(), &stagedInfo) != 0 || !S_ISREG(stagedInfo.st_mode)) {
      error = "the staged binary " + stagedPath + " is not a regular file";
      return false;
    }
    UniqueFd verifiedFd(::open(stagedPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!verifiedFd.valid()) {
      error = "cannot pin the staged binary " + stagedPath + ": " + std::strerror(errno);
      return false;
    }
    struct stat pinnedInfo {};
    if (::fstat(verifiedFd.get(), &pinnedInfo) != 0 || !S_ISREG(pinnedInfo.st_mode) ||
        pinnedInfo.st_dev != stagedInfo.st_dev || pinnedInfo.st_ino != stagedInfo.st_ino) {
      error = "the staged binary " + stagedPath + " changed before it could be installed";
      return false;
    }
    if (::rename(stagedPath.c_str(), selfExePath.c_str()) != 0) {
      error = "cannot install " + stagedPath + " over " + selfExePath + ": " +
              std::strerror(errno);
      return false;
    }
    syncDirectoryOf(selfExePath);
    verifiedExeFdOut = std::move(verifiedFd);
    return true;
  }

  [[nodiscard]] static bool restorePreviousBinary(const std::string& stateDir,
                                                  const std::string& selfExePath) {
    const std::string previous = previousBinaryPath(stateDir);
    struct stat info {};
    if (::lstat(previous.c_str(), &info) != 0 || !S_ISREG(info.st_mode)) {
      return false;
    }
    if (::rename(previous.c_str(), selfExePath.c_str()) != 0) {
      return false;
    }
    syncDirectoryOf(selfExePath);
    return true;
  }

  static void syncDirectoryOf(const std::string& path) {
    const std::string parent = parentDirectory(path);
    const UniqueFd parentFd(::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (parentFd.valid()) {
      ::fsync(parentFd.get());
    }
  }

  [[nodiscard]] static std::string randomHexToken(std::size_t byteCount) {
    std::vector<unsigned char> raw(byteCount, 0);
    std::size_t total = 0;
    const UniqueFd fd(::open("/dev/urandom", O_RDONLY | O_CLOEXEC));
    if (fd.valid()) {
      while (total < raw.size()) {
        const ssize_t received = ::read(fd.get(), raw.data() + total, raw.size() - total);
        if (received <= 0) {
          if (received < 0 && errno == EINTR) {
            continue;
          }
          break;
        }
        total += static_cast<std::size_t>(received);
      }
    }
    if (total != raw.size()) {
      const std::uint64_t fallback = static_cast<std::uint64_t>(monotonicMillisecondsNow()) ^
                                     (static_cast<std::uint64_t>(::getpid()) << 32);
      for (std::size_t index = 0; index < raw.size(); ++index) {
        raw[index] = static_cast<unsigned char>((fallback >> ((index % 8) * 8)) & 0xFFu);
      }
    }
    return toHexLower(raw.data(), raw.size());
  }

 private:
  [[nodiscard]] static int compareIdentifiers(const std::string& left, const std::string& right) {
    const bool leftNumeric = isAllDigits(left);
    const bool rightNumeric = isAllDigits(right);
    if (leftNumeric && rightNumeric) {
      const std::string_view leftDigits = stripLeadingZeros(left);
      const std::string_view rightDigits = stripLeadingZeros(right);
      if (leftDigits.size() != rightDigits.size()) {
        return leftDigits.size() < rightDigits.size() ? -1 : 1;
      }
      if (leftDigits == rightDigits) {
        return 0;
      }
      return leftDigits < rightDigits ? -1 : 1;
    }
    if (leftNumeric != rightNumeric) {
      return leftNumeric ? -1 : 1;
    }
    if (left == right) {
      return 0;
    }
    return left < right ? -1 : 1;
  }

  [[nodiscard]] static bool isAllDigits(const std::string& text) {
    if (text.empty()) {
      return false;
    }
    for (const char character : text) {
      if (character < '0' || character > '9') {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static std::string_view stripLeadingZeros(const std::string& text) {
    std::string_view view(text);
    while (view.size() > 1 && view.front() == '0') {
      view.remove_prefix(1);
    }
    return view;
  }

  [[nodiscard]] static bool isElf64LittleEndian(const unsigned char* head,
                                                unsigned int requiredMachine) {
    if (head[0] != 0x7Fu || head[1] != 'E' || head[2] != 'L' || head[3] != 'F') {
      return false;
    }
    if (head[4] != 2u || head[5] != 1u) {
      return false;
    }
    const unsigned int type =
        static_cast<unsigned int>(head[16]) | (static_cast<unsigned int>(head[17]) << 8);
    if (type != 2u && type != 3u) {
      return false;
    }
    if (requiredMachine == 0u) {
      return true;
    }
    const unsigned int machine =
        static_cast<unsigned int>(head[18]) | (static_cast<unsigned int>(head[19]) << 8);
    return machine == requiredMachine;
  }

  [[nodiscard]] static bool isMachObject(const unsigned char* head) {
    const std::uint32_t magic = static_cast<std::uint32_t>(head[0]) |
                                (static_cast<std::uint32_t>(head[1]) << 8) |
                                (static_cast<std::uint32_t>(head[2]) << 16) |
                                (static_cast<std::uint32_t>(head[3]) << 24);
    return magic == 0xfeedfacfu || magic == 0xcffaedfeu || magic == 0xcafebabeu ||
           magic == 0xbebafecau;
  }

  [[nodiscard]] static bool copyRegularFile(const std::string& source,
                                            const std::string& destination) {
    const UniqueFd readFd(::open(source.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!readFd.valid()) {
      return false;
    }
    struct stat sourceInfo {};
    if (::fstat(readFd.get(), &sourceInfo) != 0 || !S_ISREG(sourceInfo.st_mode)) {
      return false;
    }
    const UniqueFd writeFd(
        ::open(destination.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0700));
    if (!writeFd.valid()) {
      return false;
    }
    struct stat destinationInfo {};
    if (::fstat(writeFd.get(), &destinationInfo) != 0 || !S_ISREG(destinationInfo.st_mode)) {
      return false;
    }
    bool ok = true;
    char buffer[65536];
    while (true) {
      const ssize_t received = ::read(readFd.get(), buffer, sizeof(buffer));
      if (received == 0) {
        break;
      }
      if (received < 0) {
        if (errno == EINTR) {
          continue;
        }
        ok = false;
        break;
      }
      if (!writeAllFd(writeFd.get(), buffer, static_cast<std::size_t>(received))) {
        ok = false;
        break;
      }
    }
    ok = ok && ::fsync(writeFd.get()) == 0;
    if (!ok) {
      ::unlink(destination.c_str());
    }
    return ok;
  }
};

}

#endif
