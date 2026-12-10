// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_CONTAINER_RUNTIME_H
#define POCKD_CONTAINER_RUNTIME_H

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef __APPLE__
#include <util.h>
#else
#include <pty.h>
#endif

#ifdef __linux__
#include <dirent.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/loop.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#endif

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#include "DnsSync.h"
#include "MountPlan.h"
#include "Protocol.h"

namespace pockd {

inline constexpr int kLoopAttachAttempts = 8;
inline constexpr int kLoopNodeWaitMilliseconds = 500;
inline constexpr int kLoopNodePollMilliseconds = 20;
inline constexpr int kLoopRetryBackoffMilliseconds = 20;
inline constexpr int kContainerInitTimeoutMilliseconds = 30000;
inline constexpr const char* kPivotOldDirectory = ".pivot_old";
inline constexpr unsigned int kDefaultContainerUid = 6500;
inline constexpr unsigned int kDefaultContainerGid = 6500;
inline constexpr int kDefaultE2fsckTimeoutMilliseconds = 60000;
inline constexpr int kDefaultResizeToolTimeoutMilliseconds = 180000;
inline constexpr std::size_t kFsckOutputLimit = 4096;
inline constexpr std::size_t kFsckMessageLimit = 200;
inline constexpr std::uint64_t kMaxRootfsTargetMegabytes = 131072ull;
inline constexpr std::uint64_t kResizeSafetyReserveBytes = 512ull * 1024ull * 1024ull;
inline constexpr long long kRefuseFreeBytes = 32ll * 1024 * 1024;
inline constexpr long long kWarnFreeBytes = 256ll * 1024 * 1024;
inline constexpr int kUnmountRetryAttempts = 20;
inline constexpr int kUnmountRetryDelayMilliseconds = 50;
inline constexpr int kStopGraceMilliseconds = 2500;
inline constexpr int kUrgentStopGraceMilliseconds = 1200;
inline constexpr int kStopKillGraceMilliseconds = 800;
inline constexpr int kInitStopGraceMilliseconds = 500;
inline constexpr int kSupervisorReapBudgetMilliseconds = 1500;
inline constexpr int kDescriptorPassTimeoutMilliseconds = 5000;
inline constexpr int kDaemonOomScoreAdjust = -800;
inline constexpr int kContainerInitOomScoreAdjust = 0;
inline constexpr int kSessionOomScoreAdjust = 300;

inline volatile sig_atomic_t gContainerInitStop = 0;
inline volatile sig_atomic_t gSignalStopFd = -1;

inline void containerInitSignalHandler(int signalNumber) {
  (void)signalNumber;
  gContainerInitStop = 1;
}

inline void containerInitChldHandler(int signalNumber) {
  (void)signalNumber;
}

inline void setSignalStopFd(int fd) { gSignalStopFd = static_cast<sig_atomic_t>(fd); }

inline void clearSignalStopFd() { gSignalStopFd = -1; }

inline int signalStopFd() { return static_cast<int>(gSignalStopFd); }

inline void resetChildSignalDispositions() {
  clearSignalStopFd();
  static const int kResetSignals[] = {SIGTERM, SIGINT, SIGHUP, SIGPIPE,
#ifdef SIGPWR
                                      SIGPWR,
#endif
                                      SIGCHLD};
  for (const int signalNumber : kResetSignals) {
    ::signal(signalNumber, SIG_DFL);
  }
  sigset_t empty;
  sigemptyset(&empty);
  ::sigprocmask(SIG_SETMASK, &empty, nullptr);
}

inline void applyOomScoreAdjust(int value) {
#ifdef __linux__
  const int fd = ::open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
  if (fd < 0) {
    return;
  }
  char buffer[16] = {0};
  const int length = std::snprintf(buffer, sizeof(buffer), "%d", value);
  if (length > 0) {
    const ssize_t ignored = ::write(fd, buffer, static_cast<std::size_t>(length));
    (void)ignored;
  }
  ::close(fd);
#else
  (void)value;
#endif
}

inline void setProcessName(const char* name) {
#if defined(__linux__) && defined(PR_SET_NAME)
  ::prctl(PR_SET_NAME, reinterpret_cast<unsigned long>(name), 0, 0, 0);
#else
  (void)name;
#endif
}

enum class FsckStatus {
  kNone,
  kClean,
  kRepaired,
  kSkipped,
  kFailed,
};

inline const char* fsckStatusName(FsckStatus status) {
  switch (status) {
    case FsckStatus::kNone:
      return "none";
    case FsckStatus::kClean:
      return "clean";
    case FsckStatus::kRepaired:
      return "repaired";
    case FsckStatus::kSkipped:
      return "skipped";
    case FsckStatus::kFailed:
      return "failed";
  }
  return "none";
}

inline bool writeAllFd(int fd, const char* data, std::size_t length) {
  std::size_t written = 0;
  while (written < length) {
    const ssize_t chunk = ::write(fd, data + written, length - written);
    if (chunk < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (chunk == 0) {
      return false;
    }
    written += static_cast<std::size_t>(chunk);
  }
  return true;
}

inline bool writeAllFd(int fd, std::string_view data) {
  return writeAllFd(fd, data.data(), data.size());
}

inline void setCloseOnExec(int fd) {
  if (fd < 0) {
    return;
  }
  const int flags = ::fcntl(fd, F_GETFD, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
  }
}

inline bool createCloseOnExecPipe(int fds[2]) {
#ifdef __linux__
  if (::pipe2(fds, O_CLOEXEC) == 0) {
    return true;
  }
#endif
  if (::pipe(fds) != 0) {
    return false;
  }
  setCloseOnExec(fds[0]);
  setCloseOnExec(fds[1]);
  return true;
}

inline void setNonBlocking(int fd) {
  if (fd < 0) {
    return;
  }
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

inline std::int64_t monotonicMillisecondsNow() {
  struct timespec now {};
#ifdef CLOCK_MONOTONIC
  ::clock_gettime(CLOCK_MONOTONIC, &now);
#else
  ::clock_gettime(CLOCK_REALTIME, &now);
#endif
  return static_cast<std::int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}

inline void sleepMilliseconds(long milliseconds) {
  struct timespec request {};
  request.tv_sec = milliseconds / 1000;
  request.tv_nsec = (milliseconds % 1000) * 1000000L;
  while (::nanosleep(&request, &request) != 0 && errno == EINTR) {
  }
}

inline bool ensureDirectory(const std::string& path, mode_t mode) {
  if (path.empty() || path.front() != '/') {
    return false;
  }
  std::size_t index = 1;
  while (index <= path.size()) {
    const std::size_t slash = path.find('/', index);
    const std::size_t end = slash == std::string::npos ? path.size() : slash;
    const std::string current = path.substr(0, end);
    if (!current.empty() && ::mkdir(current.c_str(), mode) != 0 && errno != EEXIST) {
      return false;
    }
    if (slash == std::string::npos) {
      break;
    }
    index = slash + 1;
  }
  struct stat info {};
  return ::stat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode);
}

inline std::string parentDirectory(const std::string& path) {
  const std::size_t slash = path.find_last_of('/');
  if (slash == std::string::npos || slash == 0) {
    return "/";
  }
  return path.substr(0, slash);
}

inline std::string baseName(const std::string& path) {
  const std::size_t slash = path.find_last_of('/');
  if (slash == std::string::npos) {
    return path;
  }
  return path.substr(slash + 1);
}

inline bool isAtomicallyReplaceable(const struct stat& info, bool allowReplaceSymlink) {
  if (S_ISREG(info.st_mode)) {
    return true;
  }
  return allowReplaceSymlink && S_ISLNK(info.st_mode);
}

inline bool writeFileAtomicInDir(int dirFd, const std::string& name, std::string_view content,
                                 mode_t mode, bool setOwnership = false, uid_t uid = 0,
                                 gid_t gid = 0, bool allowReplaceSymlink = false) {
  if (dirFd < 0 || name.empty() || name.find('/') != std::string::npos || name == "." ||
      name == "..") {
    errno = EINVAL;
    return false;
  }
  struct stat existing {};
  if (::fstatat(dirFd, name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0) {
    if (!isAtomicallyReplaceable(existing, allowReplaceSymlink)) {
      errno = ELOOP;
      return false;
    }
  }
  static std::atomic<std::uint64_t> tempCounter{1};
  int fd = -1;
  std::string tempName;
  for (int attempt = 0; attempt < 4; ++attempt) {
    const std::uint64_t seq = tempCounter.fetch_add(1, std::memory_order_relaxed);
    tempName = ".pockd-tmp-" + std::to_string(static_cast<long>(::getpid())) + "-" +
               std::to_string(seq);
    fd = ::openat(dirFd, tempName.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                  mode);
    if (fd >= 0) {
      break;
    }
    if (errno == EEXIST) {
      ::unlinkat(dirFd, tempName.c_str(), 0);
      continue;
    }
    return false;
  }
  if (fd < 0) {
    return false;
  }
  const bool written = writeAllFd(fd, content) && ::fsync(fd) == 0 && ::fchmod(fd, mode) == 0;
  if (written && setOwnership) {
    const int ignored = ::fchown(fd, uid, gid);
    (void)ignored;
  }
  const int savedErrno = errno;
  ::close(fd);
  if (!written) {
    ::unlinkat(dirFd, tempName.c_str(), 0);
    errno = savedErrno;
    return false;
  }
  if (::fstatat(dirFd, name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0 &&
      !isAtomicallyReplaceable(existing, allowReplaceSymlink)) {
    ::unlinkat(dirFd, tempName.c_str(), 0);
    errno = ELOOP;
    return false;
  }
  if (::renameat(dirFd, tempName.c_str(), dirFd, name.c_str()) != 0) {
    const int renameErrno = errno;
    ::unlinkat(dirFd, tempName.c_str(), 0);
    errno = renameErrno;
    return false;
  }
  ::fsync(dirFd);
  return true;
}

inline bool writeFileAtomic(const std::string& path, std::string_view content, mode_t mode) {
  const std::string parent = parentDirectory(path);
  const std::string name = baseName(path);
  const int dirFd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dirFd < 0) {
    return false;
  }
  const bool ok = writeFileAtomicInDir(dirFd, name, content, mode);
  const int savedErrno = errno;
  ::close(dirFd);
  if (!ok) {
    errno = savedErrno;
  }
  return ok;
}

inline void closeDescriptorsAbove(int highestKept, int firstKept = -1, int secondKept = -1) {
  if (highestKept < 0) {
    highestKept = -1;
  }
  int kept[2] = {-1, -1};
  std::size_t keptCount = 0;
  if (firstKept > highestKept) {
    kept[keptCount++] = firstKept;
  }
  if (secondKept > highestKept && secondKept != firstKept) {
    kept[keptCount++] = secondKept;
  }
  if (keptCount == 2 && kept[0] > kept[1]) {
    const int swapped = kept[0];
    kept[0] = kept[1];
    kept[1] = swapped;
  }
#if defined(__linux__) && defined(SYS_close_range)
  {
    bool ranged = true;
    unsigned int low = static_cast<unsigned int>(highestKept + 1);
    for (std::size_t index = 0; index < keptCount && ranged; ++index) {
      const unsigned int barrier = static_cast<unsigned int>(kept[index]);
      if (barrier > low) {
        ranged = ::syscall(SYS_close_range, low, barrier - 1u, 0) == 0;
      }
      low = barrier + 1u;
    }
    if (ranged && ::syscall(SYS_close_range, low, ~0U, 0) == 0) {
      return;
    }
  }
#endif
#if defined(__linux__) && defined(SYS_getdents64)
  const int directoryFd = ::open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directoryFd >= 0) {
    constexpr std::size_t kRecordLengthOffset = 16;
    constexpr std::size_t kNameOffset = 19;
    alignas(8) char buffer[4096];
    while (true) {
      const long bytes = ::syscall(SYS_getdents64, directoryFd, buffer, sizeof(buffer));
      if (bytes <= 0) {
        break;
      }
      long offset = 0;
      while (offset + static_cast<long>(kNameOffset) < bytes) {
        unsigned short recordLength = 0;
        std::memcpy(&recordLength, buffer + offset + kRecordLengthOffset, sizeof(recordLength));
        if (recordLength < kNameOffset) {
          break;
        }
        const char* name = buffer + offset + kNameOffset;
        int candidate = 0;
        bool numeric = name[0] >= '0' && name[0] <= '9';
        for (const char* cursor = name; numeric && *cursor != '\0'; ++cursor) {
          if (*cursor < '0' || *cursor > '9' || candidate > 1000000) {
            numeric = false;
            break;
          }
          candidate = candidate * 10 + (*cursor - '0');
        }
        if (numeric && candidate > highestKept && candidate != directoryFd &&
            candidate != kept[0] && candidate != kept[1]) {
          ::close(candidate);
        }
        offset += recordLength;
      }
    }
    ::close(directoryFd);
    return;
  }
#endif
  long limit = ::sysconf(_SC_OPEN_MAX);
  if (limit < 0 || limit > 4096) {
    limit = 4096;
  }
  for (long candidate = highestKept + 1; candidate < limit; ++candidate) {
    const int victim = static_cast<int>(candidate);
    if (victim == kept[0] || victim == kept[1]) {
      continue;
    }
    ::close(victim);
  }
}

class ExecSpec {
 public:
  void setProgram(std::string program) { program_ = std::move(program); }
  void setArguments(std::vector<std::string> arguments) { arguments_ = std::move(arguments); }
  void setEnvironment(std::vector<std::string> environment) {
    environment_ = std::move(environment);
  }

  void finalize() {
    argumentPointers_.clear();
    environmentPointers_.clear();
    argumentPointers_.reserve(arguments_.size() + 1);
    for (std::string& argument : arguments_) {
      argumentPointers_.push_back(&argument[0]);
    }
    argumentPointers_.push_back(nullptr);
    environmentPointers_.reserve(environment_.size() + 1);
    for (std::string& entry : environment_) {
      environmentPointers_.push_back(&entry[0]);
    }
    environmentPointers_.push_back(nullptr);
  }

  const char* program() const { return program_.c_str(); }
  char* const* argv() const { return argumentPointers_.data(); }
  char* const* envp() const { return environmentPointers_.data(); }
  const std::vector<std::string>& arguments() const { return arguments_; }
  const std::vector<std::string>& environment() const { return environment_; }

 private:
  std::string program_;
  std::vector<std::string> arguments_;
  std::vector<std::string> environment_;
  std::vector<char*> argumentPointers_;
  std::vector<char*> environmentPointers_;
};

struct RuntimeConfig {
  bool hostPtyMode = false;
  std::string hostShell = "/bin/sh";
  std::string distro = "debian";
  MountPlanConfig mount;
  std::string bridgeSocketHostPath;
  std::string bridgeSocketGuestPath = "/run/pockd/bridge.sock";
  std::string resolvConfPath;
  std::string contextHomePath;
  std::string tmuxPath = "/usr/bin/tmux";
  std::string tmuxConfigPath = "/etc/tmux.conf";
  std::string loginShell = "/bin/bash";
  std::string containerUser = "pockd";
  std::string containerHome = "/home/pockd";
  std::string containerPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  std::string hostname = "pockd";
  std::string e2fsckPath;
  std::string resize2fsPath;
  int e2fsckTimeoutMs = kDefaultE2fsckTimeoutMilliseconds;
  int resizeFsckTimeoutMs = kDefaultResizeToolTimeoutMilliseconds;
  int resize2fsTimeoutMs = kDefaultResizeToolTimeoutMilliseconds;
  unsigned int containerUid = kDefaultContainerUid;
  unsigned int containerGid = kDefaultContainerGid;
  bool allowSudo = true;
  bool allowChrootFallback = false;
  bool allowDegradedNamespaces = false;
  std::vector<std::string> dnsOverride;
};

struct PtySession {
  int masterFd = -1;
  pid_t pid = -1;
};

class ContainerRuntime {
 public:
  explicit ContainerRuntime(RuntimeConfig config) : config_(std::move(config)) {}

  const RuntimeConfig& config() const { return config_; }

  bool allowSudo() const { return config_.allowSudo; }

  void setAllowSudo(bool allow) {
    config_.allowSudo = allow;
    config_.mount.allowSudo = allow;
  }

  bool activeAllowSudo() const { return activeAllowSudo_; }

  bool running() {
    if (config_.hostPtyMode) {
      return true;
    }
    reapSupervisor();
    return containerPid_ > 0;
  }

  pid_t containerPid() const { return config_.hostPtyMode ? ::getpid() : containerPid_; }

  std::time_t startedAt() const { return startedAt_; }

  std::vector<std::string> dnsCandidates() const {
    if (!config_.dnsOverride.empty()) {
      return config_.dnsOverride;
    }
    return readSystemDnsServers();
  }

  std::string dnsContent() const { return DnsSync::formatResolvConf(dnsCandidates()); }

  std::string resolvConfPath() const {
    if (!config_.resolvConfPath.empty()) {
      return config_.resolvConfPath;
    }
    if (config_.hostPtyMode) {
      return std::string();
    }
    return MountPlan::joinPath(config_.mount.mountPoint, "etc/resolv.conf");
  }

  static bool isSafeTimezone(std::string_view value) {
    if (value.empty() || value.size() > 64 || value.front() == '/' ||
        value.find("..") != std::string_view::npos) {
      return false;
    }
    for (const char ch : value) {
      const bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                      (ch >= '0' && ch <= '9') || ch == '/' || ch == '_' || ch == '-' ||
                      ch == '+' || ch == '.';
      if (!ok) {
        return false;
      }
    }
    return true;
  }

  static std::string readSystemTimezone() {
#ifdef __ANDROID__
    char value[PROP_VALUE_MAX] = {0};
    if (__system_property_get("persist.sys.timezone", value) > 0 && isSafeTimezone(value)) {
      return std::string(value);
    }
#endif
    return std::string();
  }

  static std::vector<std::string> readSystemDnsServers() {
    std::vector<std::string> servers;
#ifdef __ANDROID__
    for (int index = 1; index <= 4; ++index) {
      char name[32] = {0};
      std::snprintf(name, sizeof(name), "net.dns%d", index);
      char value[PROP_VALUE_MAX] = {0};
      if (__system_property_get(name, value) > 0 && value[0] != '\0') {
        servers.emplace_back(value);
      }
    }
#endif
    return servers;
  }

  static std::vector<std::string> buildDnsCandidateList(
      const std::vector<std::string>& extraServers, const std::vector<std::string>& systemServers) {
    std::vector<std::string> candidates;
    for (const std::string& server : extraServers) {
      if (DnsSync::isValidAddress(server)) {
        candidates.push_back(server);
      }
    }
    for (const std::string& server : systemServers) {
      if (DnsSync::isValidAddress(server)) {
        candidates.push_back(server);
      }
    }
    if (candidates.empty()) {
      candidates.emplace_back(DnsSync::kFallbackPrimary);
      candidates.emplace_back(DnsSync::kFallbackSecondary);
    }
    return candidates;
  }

  bool syncDns(std::string& error, const std::vector<std::string>& extraServers = {}) {
    const std::string content =
        DnsSync::formatResolvConf(buildDnsCandidateList(extraServers, dnsCandidates()));
    if (!config_.resolvConfPath.empty()) {
      const std::string& path = config_.resolvConfPath;
      if (!ensureDirectory(parentDirectory(path), 0755)) {
        error = "cannot create directory for " + path;
        return false;
      }
      if (!writeFileAtomic(path, content, 0644)) {
        error = "cannot write " + path + ": " + std::strerror(errno);
        return false;
      }
      return true;
    }
    if (config_.hostPtyMode) {
      return true;
    }
    return writeInsideRootfs("etc", "resolv.conf", content, 0644, true, error);
  }

  static constexpr const char* kManagedContextBegin = "<!-- pockd-context:start -->";
  static constexpr const char* kManagedContextEnd = "<!-- pockd-context:end -->";
  static constexpr std::size_t kMaxExistingContextBytes = 262144;

  static bool isAllWhitespace(std::string_view text) {
    for (const char ch : text) {
      if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r') {
        return false;
      }
    }
    return true;
  }

  static std::string mergeManagedBlock(std::string_view existing, std::string_view content) {
    const std::string_view beginMarker(kManagedContextBegin);
    const std::string_view endMarker(kManagedContextEnd);
    const bool emptyContent = isAllWhitespace(content);
    std::string block;
    if (!emptyContent) {
      block.reserve(beginMarker.size() + endMarker.size() + content.size() + 4);
      block.append(beginMarker);
      block.push_back('\n');
      block.append(content);
      if (content.back() != '\n') {
        block.push_back('\n');
      }
      block.append(endMarker);
      block.push_back('\n');
    }

    const std::size_t beginPos = existing.find(beginMarker);
    if (beginPos != std::string_view::npos) {
      const std::size_t searchEndFrom = beginPos + beginMarker.size();
      const std::size_t endPos = existing.find(endMarker, searchEndFrom);
      if (endPos != std::string_view::npos) {
        std::size_t afterEnd = endPos + endMarker.size();
        if (afterEnd < existing.size() && existing[afterEnd] == '\n') {
          ++afterEnd;
        }
        std::string_view prefix = existing.substr(0, beginPos);
        std::string_view suffix = existing.substr(afterEnd);
        if (emptyContent) {
          while (!prefix.empty() && prefix.back() == '\n' && !suffix.empty() &&
                 suffix.front() == '\n') {
            suffix.remove_prefix(1);
          }
          while (prefix.empty() && !suffix.empty() && suffix.front() == '\n') {
            suffix.remove_prefix(1);
          }
          std::string out;
          out.reserve(prefix.size() + suffix.size());
          out.append(prefix);
          out.append(suffix);
          return out;
        }
        std::string out;
        out.reserve(prefix.size() + block.size() + suffix.size());
        out.append(prefix);
        out.append(block);
        out.append(suffix);
        return out;
      }
    }

    if (emptyContent) {
      return std::string(existing);
    }
    if (existing.empty()) {
      return block;
    }
    std::string out;
    out.reserve(block.size() + 1 + existing.size());
    out.append(block);
    if (existing.front() != '\n') {
      out.push_back('\n');
    }
    out.append(existing);
    return out;
  }

  std::string contextHomeRoot() const {
    if (!config_.contextHomePath.empty()) {
      return config_.contextHomePath;
    }
    if (config_.hostPtyMode) {
      return std::string();
    }
    return MountPlan::joinPath(config_.mount.mountPoint, config_.containerHome);
  }

  bool openRootfsRoot(int& outFd, dev_t& outDevice, std::string& error) const {
    const std::string& mountPoint = config_.mount.mountPoint;
    if (mountPoint.empty()) {
      error = "no rootfs mount point is configured";
      return false;
    }
    const int fd = ::open(mountPoint.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
      error = "cannot open rootfs mount point " + mountPoint + ": " + std::strerror(errno);
      return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISDIR(info.st_mode)) {
      ::close(fd);
      error = "rootfs mount point " + mountPoint + " is not a directory";
      return false;
    }
    outFd = fd;
    outDevice = info.st_dev;
    return true;
  }

  bool writeInsideRootfs(const std::string& relativeDir, const std::string& fileName,
                         std::string_view content, mode_t mode, bool allowReplaceSymlink,
                         std::string& error) {
    int mountFd = -1;
    dev_t rootfsDevice = 0;
    if (!openRootfsRoot(mountFd, rootfsDevice, error)) {
      return false;
    }
    const bool setOwnership = (::geteuid() == 0);
    int parentFd = -1;
    bool missingDir = false;
    if (!openSubtreeNoFollow(mountFd, relativeDir, true, setOwnership,
                             static_cast<uid_t>(config_.containerUid),
                             static_cast<gid_t>(config_.containerGid), parentFd, missingDir, true,
                             rootfsDevice) ||
        parentFd < 0) {
      ::close(mountFd);
      error = "refusing to traverse " + relativeDir + " inside the rootfs";
      return false;
    }
    const bool ok = writeFileAtomicInDir(parentFd, fileName, content, mode, false, 0, 0,
                                         allowReplaceSymlink);
    const int savedErrno = errno;
    if (parentFd != mountFd) {
      ::close(parentFd);
    }
    ::close(mountFd);
    if (!ok) {
      error = "cannot write " + MountPlan::joinPath(relativeDir, fileName) + " inside the rootfs: " +
              std::strerror(savedErrno);
      return false;
    }
    return true;
  }

  bool syncContext(const std::string& content, std::string& error) {
    if (contextHomeRoot().empty()) {
      return true;
    }
    int mountFd = -1;
    int homeFd = -1;
    dev_t rootfsDevice = 0;
    bool enforceDevice = false;
    if (!config_.contextHomePath.empty()) {
      if (!ensureDirectory(config_.contextHomePath, 0755)) {
        error = "cannot access home directory " + config_.contextHomePath;
        return false;
      }
      homeFd = ::open(config_.contextHomePath.c_str(),
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (homeFd < 0) {
        error = "refusing to follow symlink home directory " + config_.contextHomePath;
        return false;
      }
    } else {
      if (!openRootfsRoot(mountFd, rootfsDevice, error)) {
        return false;
      }
      enforceDevice = true;
      bool missingHome = false;
      if (!openSubtreeNoFollow(mountFd, config_.containerHome, true, ::geteuid() == 0,
                               static_cast<uid_t>(config_.containerUid),
                               static_cast<gid_t>(config_.containerGid), homeFd, missingHome, true,
                               rootfsDevice) ||
          homeFd < 0) {
        ::close(mountFd);
        error = "refusing to traverse container home directory " + config_.containerHome;
        return false;
      }
    }
    const bool ok = syncContextTargets(homeFd, enforceDevice, rootfsDevice, content, error);
    if (homeFd >= 0 && homeFd != mountFd) {
      ::close(homeFd);
    }
    if (mountFd >= 0) {
      ::close(mountFd);
    }
    return ok;
  }

  bool syncContextTargets(int homeFd, bool enforceDevice, dev_t rootfsDevice,
                          const std::string& content, std::string& error) {
    static const char* const kRelativeTargets[] = {
        ".config/pockd/agent-context.md",
        ".claude/CLAUDE.md",
        ".gemini/GEMINI.md",
        ".gemini/config/GEMINI.md",
        "AGENTS.md",
    };
    const bool setOwnership = (::geteuid() == 0);
    const uid_t ownerUid = static_cast<uid_t>(config_.containerUid);
    const gid_t ownerGid = static_cast<gid_t>(config_.containerGid);

    struct TargetPlan {
      std::string relative;
      std::string dirRelative;
      std::string fileName;
      bool existed = false;
      std::string merged;
    };
    std::vector<TargetPlan> plans;
    plans.reserve(5);

    for (const char* relative : kRelativeTargets) {
      TargetPlan plan;
      plan.relative = relative;
      const std::size_t slash = plan.relative.find_last_of('/');
      if (slash != std::string::npos) {
        plan.dirRelative = plan.relative.substr(0, slash);
        plan.fileName = plan.relative.substr(slash + 1);
      } else {
        plan.fileName = plan.relative;
      }

      int parentFd = -1;
      bool missingDir = false;
      if (!openSubtreeNoFollow(homeFd, plan.dirRelative, false, setOwnership, ownerUid, ownerGid,
                               parentFd, missingDir, enforceDevice, rootfsDevice)) {
        error = "refusing to traverse non-directory context path " + plan.relative;
        return false;
      }
      std::string existing;
      if (!missingDir && parentFd >= 0) {
        struct stat info {};
        if (::fstatat(parentFd, plan.fileName.c_str(), &info, AT_SYMLINK_NOFOLLOW) == 0) {
          if (S_ISLNK(info.st_mode) || !S_ISREG(info.st_mode)) {
            if (parentFd != homeFd) {
              ::close(parentFd);
            }
            error = "refusing to overwrite non-regular context target " + plan.relative;
            return false;
          }
          plan.existed = true;
          if (!readBoundedFileAt(parentFd, plan.fileName.c_str(), plan.relative,
                                 kMaxExistingContextBytes, existing, error)) {
            if (parentFd != homeFd) {
              ::close(parentFd);
            }
            return false;
          }
        }
        if (parentFd != homeFd) {
          ::close(parentFd);
        }
      }
      plan.merged = mergeManagedBlock(existing, content);
      plans.push_back(std::move(plan));
    }

    for (const TargetPlan& plan : plans) {
      if (!plan.existed && plan.merged.empty()) {
        continue;
      }
      int parentFd = -1;
      bool missingDir = false;
      if (!openSubtreeNoFollow(homeFd, plan.dirRelative, !plan.merged.empty(), setOwnership,
                               ownerUid, ownerGid, parentFd, missingDir, enforceDevice,
                               rootfsDevice) ||
          parentFd < 0) {
        error = "cannot prepare directory for " + plan.relative;
        return false;
      }
      if (plan.existed && plan.merged.empty()) {
        ::unlinkat(parentFd, plan.fileName.c_str(), 0);
        if (parentFd != homeFd) {
          ::close(parentFd);
        }
        continue;
      }
      const bool ok = writeFileAtomicInDir(parentFd, plan.fileName, plan.merged, 0644, setOwnership,
                                           ownerUid, ownerGid);
      const int savedErrno = errno;
      if (parentFd != homeFd) {
        ::close(parentFd);
      }
      if (!ok) {
        error = "cannot write " + plan.relative + ": " + std::strerror(savedErrno);
        return false;
      }
    }
    return true;
  }

  bool start(std::string& error) {
    if (config_.hostPtyMode) {
      startedAt_ = std::time(nullptr);
      startedMonotonicMs_ = monotonicMillisecondsNow();
      return true;
    }
#ifndef __linux__
    error = "container start requires Linux, use --host-pty for host testing";
    return false;
#else
    if (containerPid_ > 0) {
      return true;
    }
    if (::geteuid() != 0) {
      error = "container start requires uid 0";
      return false;
    }
    config_.mount.allowSudo = config_.allowSudo;
    if (!MountPlan::validate(config_.mount, error)) {
      return false;
    }
    entries_ = MountPlan::build(config_.mount);
    activeAllowSudo_ = config_.allowSudo;
    if (!ensureDirectory(config_.mount.mountPoint, 0755)) {
      error = "cannot create mount point " + config_.mount.mountPoint;
      return false;
    }
    if (config_.mount.mountShared && !config_.mount.sharedHostPath.empty()) {
      const bool sharedReady = ensureDirectory(config_.mount.sharedHostPath, 0775);
      if (!sharedReady) {
        std::fprintf(stderr, "pockd: shared folder %s is unavailable\n",
                     config_.mount.sharedHostPath.c_str());
      }
    }
    unmountDirty_ = false;
    fsckStatus_ = FsckStatus::kNone;
    fsckMessage_.clear();
    if (config_.mount.rootfsKind == RootfsKind::kExt4Image && !prepareRootfsImage(error)) {
      return false;
    }
    if (!mountHostScope(error)) {
      unmountHostScope();
      return false;
    }
    if (!spawnContainerInit(error)) {
      unmountHostScope();
      return false;
    }
    cacheContainerIdentity();
    std::string dnsError;
    if (!syncDns(dnsError)) {
      std::fprintf(stderr, "pockd: dns sync warning %s\n", dnsError.c_str());
    }
    startedAt_ = std::time(nullptr);
    startedMonotonicMs_ = monotonicMillisecondsNow();
    return true;
#endif
  }

  void stop(int graceMilliseconds = kStopGraceMilliseconds) {
#ifdef __linux__
    if (!config_.hostPtyMode) {
      reapSupervisor();
      if (containerPid_ > 0 || supervisorPid_ > 0) {
        terminateContainerWorkload(graceMilliseconds);
      }
      pivoted_ = false;
      unmountHostScope();
      clearContainerIdentity();
    }
#else
    (void)graceMilliseconds;
#endif
    if (!config_.hostPtyMode) {
      startedAt_ = 0;
      startedMonotonicMs_ = 0;
    }
  }

  bool spawnSession(const std::string& session, std::uint16_t cols, std::uint16_t rows,
                    PtySession& out, std::string& error) {
    ExecSpec primary;
    ExecSpec fallback;
    buildSessionExec(session, primary, fallback);
    primary.finalize();
    fallback.finalize();

    if (config_.hostPtyMode) {
      return spawnHostSession(cols, rows, primary, fallback, out, error);
    }
#ifndef __linux__
    error = "container sessions require Linux, use --host-pty for host testing";
    return false;
#else
    return spawnContainerSession(cols, rows, primary, fallback, out, error);
#endif
  }

  bool killSession(const std::string& session, std::string& error) {
    if (config_.hostPtyMode) {
      return true;
    }
#ifndef __linux__
    (void)session;
    (void)error;
    return true;
#else
    const pid_t targetPid = containerPid_;
    if (targetPid <= 0) {
      return true;
    }
    std::string ignoredOutput;
    runContainerTmuxCommand(targetPid, {"kill-session", "-t", "=" + session}, 2000, ignoredOutput);
    (void)error;
    return true;
#endif
  }

  bool listLiveSessions(std::vector<std::string>& out) const {
    out.clear();
    if (config_.hostPtyMode) {
      return false;
    }
#ifndef __linux__
    return false;
#else
    const pid_t targetPid = containerPid_;
    if (targetPid <= 0) {
      return false;
    }
    std::string output;
    if (!runContainerTmuxCommand(targetPid, {"list-sessions", "-F", "#{session_name}"}, 800,
                                 output)) {
      return true;
    }
    std::size_t start = 0;
    while (start < output.size() && out.size() < 64) {
      std::size_t end = output.find('\n', start);
      if (end == std::string::npos) {
        end = output.size();
      }
      std::string_view line(output.data() + start, end - start);
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }
      if (isValidSessionName(line)) {
        out.emplace_back(line);
      }
      start = end + 1;
    }
    return true;
#endif
  }

  struct FsckOutcome {
    FsckStatus status = FsckStatus::kNone;
    int exitCode = -1;
    bool timedOut = false;
    bool signaled = false;
    std::string output;
    std::string diagnostic;
  };

  static FsckStatus classifyE2fsckExit(bool exited, int exitCode, bool signaled, bool timedOut) {
    if (timedOut || signaled || !exited) {
      return FsckStatus::kFailed;
    }
    if (exitCode == 0) {
      return FsckStatus::kClean;
    }
    if ((exitCode & ~0x3) == 0) {
      return FsckStatus::kRepaired;
    }
    return FsckStatus::kFailed;
  }

  struct ToolOutcome {
    bool started = false;
    bool missing = false;
    bool exited = false;
    bool signaled = false;
    bool timedOut = false;
    int exitCode = -1;
    std::string output;
    std::string failure;

    bool succeeded() const { return started && exited && !timedOut && exitCode == 0; }
  };

  static std::string locateTrustedBinary(const char* name, const std::string& configured) {
    if (!configured.empty()) {
      return configured;
    }
    static const char* const kTrustedDirectories[] = {
        "/system/bin", "/vendor/bin", "/sbin", "/usr/sbin", "/usr/bin", "/bin",
    };
    for (const char* directory : kTrustedDirectories) {
      const std::string candidate = std::string(directory) + "/" + name;
      struct stat info {};
      if (::stat(candidate.c_str(), &info) == 0 && S_ISREG(info.st_mode)) {
        return candidate;
      }
    }
    return std::string();
  }

  static std::string locateE2fsck(const std::string& configured) {
    return locateTrustedBinary("e2fsck", configured);
  }

  static std::string locateResize2fs(const std::string& configured) {
    return locateTrustedBinary("resize2fs", configured);
  }

  static std::string shortFsckMessage(const std::string& raw) {
    const std::string sanitized = sanitizeDiagnostic(raw);
    std::string out;
    out.reserve(sanitized.size());
    bool previousSpace = true;
    for (const char character : sanitized) {
      const bool isSpace = character == ' ';
      if (isSpace && previousSpace) {
        continue;
      }
      out.push_back(character);
      previousSpace = isSpace;
    }
    while (!out.empty() && out.back() == ' ') {
      out.pop_back();
    }
    if (out.size() > kFsckMessageLimit) {
      out.resize(kFsckMessageLimit);
    }
    return out;
  }

  static ToolOutcome runCapturedTool(const std::string& binaryPath,
                                     const std::vector<std::string>& arguments, int timeoutMs,
                                     const char* processName) {
    ToolOutcome outcome;
    struct stat binaryInfo {};
    if (::stat(binaryPath.c_str(), &binaryInfo) != 0) {
      if (errno == ENOENT || errno == ENOTDIR) {
        outcome.missing = true;
        return outcome;
      }
      outcome.failure = "cannot stat " + binaryPath + ": " + std::strerror(errno);
      return outcome;
    }

    int outputPipe[2] = {-1, -1};
    if (!createCloseOnExecPipe(outputPipe)) {
      outcome.failure = "pipe for " + binaryPath + " failed: " + std::strerror(errno);
      return outcome;
    }

    ExecSpec spec;
    spec.setProgram(binaryPath);
    spec.setArguments(arguments);
    spec.setEnvironment({"PATH=/system/bin:/sbin:/usr/sbin:/bin", "LANG=C", "LC_ALL=C"});
    spec.finalize();

    const pid_t child = ::fork();
    if (child < 0) {
      outcome.failure = "fork for " + binaryPath + " failed: " + std::strerror(errno);
      ::close(outputPipe[0]);
      ::close(outputPipe[1]);
      return outcome;
    }
    if (child == 0) {
      setProcessName(processName);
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
      const int devNull = ::open("/dev/null", O_RDONLY);
      if (devNull >= 0) {
        ::dup2(devNull, STDIN_FILENO);
        if (devNull > STDERR_FILENO) {
          ::close(devNull);
        }
      }
      if (::dup2(childOutput, STDOUT_FILENO) < 0 || ::dup2(childOutput, STDERR_FILENO) < 0) {
        ::_exit(8);
      }
      if (childOutput > STDERR_FILENO) {
        ::close(childOutput);
      }
      closeDescriptorsAbove(STDERR_FILENO);
      ::execve(spec.program(), spec.argv(), spec.envp());
      ::_exit(8);
    }

    ::close(outputPipe[1]);
    setNonBlocking(outputPipe[0]);
    const std::int64_t deadline = monotonicMillisecondsNow() + timeoutMs;
    bool eof = false;
    while (!eof) {
      const std::int64_t remaining = deadline - monotonicMillisecondsNow();
      if (remaining <= 0) {
        outcome.timedOut = true;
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
        outcome.timedOut = true;
        break;
      }
      char buffer[1024];
      const ssize_t received = ::read(outputPipe[0], buffer, sizeof(buffer));
      if (received > 0) {
        if (outcome.output.size() < kFsckOutputLimit) {
          const std::size_t room = kFsckOutputLimit - outcome.output.size();
          const std::size_t take =
              static_cast<std::size_t>(received) < room ? static_cast<std::size_t>(received) : room;
          outcome.output.append(buffer, take);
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
    if (outcome.timedOut) {
      ::kill(child, SIGKILL);
    }
    bool reaped = reapChildBounded(child, status, timeoutMs > 2000 ? 2000 : timeoutMs);
    if (!reaped) {
      ::kill(child, SIGKILL);
      reaped = reapChildBounded(child, status, 1000);
    }
    outcome.started = true;
    outcome.exited = reaped && WIFEXITED(status);
    outcome.signaled = reaped && WIFSIGNALED(status);
    outcome.exitCode = outcome.exited ? WEXITSTATUS(status) : -1;
    return outcome;
  }

  static FsckOutcome runE2fsck(const std::string& binaryPath, const std::string& imagePath,
                               int timeoutMs, bool forceCheck = false) {
    FsckOutcome outcome;
    if (binaryPath.empty()) {
      outcome.status = FsckStatus::kSkipped;
      outcome.diagnostic = "no e2fsck binary found, skipping the rootfs check";
      return outcome;
    }
    std::vector<std::string> arguments{binaryPath};
    std::string label = "e2fsck";
    if (forceCheck) {
      arguments.emplace_back("-f");
      label += " -f";
    }
    arguments.emplace_back("-p");
    label += " -p";
    arguments.push_back(imagePath);

    const ToolOutcome tool = runCapturedTool(binaryPath, arguments, timeoutMs, "pockd-fsck");
    if (tool.missing) {
      outcome.status = FsckStatus::kSkipped;
      outcome.diagnostic = "e2fsck binary " + binaryPath + " is absent, skipping the check";
      return outcome;
    }
    if (!tool.started) {
      outcome.status = FsckStatus::kFailed;
      outcome.diagnostic = tool.failure;
      return outcome;
    }
    outcome.output = tool.output;
    outcome.timedOut = tool.timedOut;
    outcome.signaled = tool.signaled;
    outcome.exitCode = tool.exitCode;
    outcome.status = classifyE2fsckExit(tool.exited, outcome.exitCode, outcome.signaled,
                                        outcome.timedOut);
    if (outcome.status == FsckStatus::kFailed) {
      if (outcome.timedOut) {
        outcome.diagnostic = label + " on " + imagePath + " timed out after " +
                             std::to_string(timeoutMs) + " ms";
      } else if (outcome.signaled) {
        outcome.diagnostic = label + " on " + imagePath + " was killed by a signal";
      } else {
        outcome.diagnostic = label + " on " + imagePath + " reported exit code " +
                             std::to_string(outcome.exitCode);
      }
      if (!outcome.output.empty()) {
        outcome.diagnostic += ": " + sanitizeDiagnostic(outcome.output);
      }
    }
    return outcome;
  }

  static ToolOutcome runResize2fs(const std::string& binaryPath, const std::string& imagePath,
                                  int timeoutMs) {
    return runCapturedTool(binaryPath, {binaryPath, "-f", imagePath}, timeoutMs, "pockd-resize");
  }

  static bool checkHostFreeSpace(const std::string& rootfsPath, std::string& error,
                                 std::string& warning) {
    const std::string parent = parentDirectory(rootfsPath);
    struct statvfs stats {};
    if (::statvfs(parent.c_str(), &stats) != 0) {
      warning = "cannot measure free space on " + parent + ": " + std::strerror(errno);
      return true;
    }
    const auto unit = static_cast<long long>(stats.f_frsize != 0 ? stats.f_frsize : stats.f_bsize);
    const long long freeBytes = static_cast<long long>(stats.f_bavail) * unit;
    if (freeBytes < kRefuseFreeBytes) {
      error = "refusing to start: only " + std::to_string(freeBytes / (1024 * 1024)) +
              " MiB free on " + parent + ", at least 32 MiB is required";
      return false;
    }
    if (freeBytes < kWarnFreeBytes) {
      warning = "low free space on " + parent + ": " +
                std::to_string(freeBytes / (1024 * 1024)) + " MiB remaining";
    }
    return true;
  }

  struct RootfsUsage {
    std::int64_t totalBytes = 0;
    std::int64_t usedBytes = -1;
    std::int64_t freeBytes = -1;
    std::int64_t dataFreeBytes = -1;
    std::int64_t imageBytes = 0;
  };

  struct ResizeOutcome {
    bool ok = false;
    bool fsckRan = false;
    bool imageGrown = false;
    std::string error;
    FsckStatus fsckStatus = FsckStatus::kNone;
    std::string fsckMessage;
    std::int64_t totalBytes = 0;
    std::int64_t imageBytes = 0;
    std::int64_t dataFreeBytes = -1;
  };

  static std::int64_t availableBytesAt(const std::string& path) {
    struct statvfs stats {};
    if (path.empty() || ::statvfs(path.c_str(), &stats) != 0) {
      return -1;
    }
    const std::int64_t unit =
        static_cast<std::int64_t>(stats.f_frsize != 0 ? stats.f_frsize : stats.f_bsize);
    if (unit <= 0) {
      return -1;
    }
    return static_cast<std::int64_t>(stats.f_bavail) * unit;
  }

  static bool hasRoomForResize(std::uint64_t currentBytes, std::uint64_t targetBytes,
                               std::uint64_t availableBytes) {
    if (targetBytes <= currentBytes) {
      return false;
    }
    const std::uint64_t growth = targetBytes - currentBytes;
    if (growth > UINT64_MAX - kResizeSafetyReserveBytes) {
      return false;
    }
    return availableBytes >= growth + kResizeSafetyReserveBytes;
  }

  static bool isImageAttachedToLoop(int imageFd, std::string& devicePath) {
    devicePath.clear();
#ifdef __linux__
    struct stat info {};
    if (::fstat(imageFd, &info) != 0) {
      return false;
    }
    return findLoopDeviceForImage(info.st_dev, info.st_ino, devicePath);
#else
    (void)imageFd;
    return false;
#endif
  }

  const std::string& fsckMessage() const { return fsckMessage_; }

  RootfsUsage rootfsUsage() {
    RootfsUsage usage;
    const std::string& imagePath = config_.mount.rootfsPath;
    usage.dataFreeBytes = availableBytesAt(parentDirectory(imagePath));
    if (config_.mount.rootfsKind != RootfsKind::kExt4Image) {
      return usage;
    }
    struct stat imageInfo {};
    const bool haveImage =
        ::stat(imagePath.c_str(), &imageInfo) == 0 && S_ISREG(imageInfo.st_mode);
    if (haveImage) {
      usage.imageBytes = static_cast<std::int64_t>(imageInfo.st_size);
    }
    if (!config_.hostPtyMode && !hostMounted_.empty() && running()) {
      refreshMountedRootfsUsage();
    }
    if (cachedRootfsTotal_ >= 0) {
      usage.totalBytes = cachedRootfsTotal_;
    } else if (haveImage) {
      usage.totalBytes = usage.imageBytes;
    }
    usage.usedBytes = cachedRootfsUsed_;
    usage.freeBytes = cachedRootfsFree_;
    return usage;
  }

  ResizeOutcome resizeRootfsImage(std::uint64_t targetBytes) const {
    ResizeOutcome outcome;
    if (config_.mount.rootfsKind != RootfsKind::kExt4Image) {
      outcome.error = "resizing requires a rootfs image, a rootfs directory grows with /data";
      return outcome;
    }
    const std::string& imagePath = config_.mount.rootfsPath;
    const int imageFd = ::open(imagePath.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (imageFd < 0) {
      outcome.error = "cannot open rootfs image " + imagePath + ": " + std::strerror(errno);
      return outcome;
    }
    if (::flock(imageFd, LOCK_EX | LOCK_NB) != 0) {
      const int lockErrno = errno;
      ::close(imageFd);
      outcome.error = "rootfs image " + imagePath + " is busy: " + std::strerror(lockErrno);
      return outcome;
    }
    struct stat info {};
    if (::fstat(imageFd, &info) != 0 || !S_ISREG(info.st_mode)) {
      ::flock(imageFd, LOCK_UN);
      ::close(imageFd);
      outcome.error = "rootfs image " + imagePath + " is not a regular file";
      return outcome;
    }
    std::string loopDevice;
    if (isImageAttachedToLoop(imageFd, loopDevice)) {
      ::flock(imageFd, LOCK_UN);
      ::close(imageFd);
      outcome.error = "rootfs image " + imagePath + " is still attached to " + loopDevice;
      return outcome;
    }
    outcome = growLockedRootfsImage(imageFd, info, targetBytes);
    ::flock(imageFd, LOCK_UN);
    ::close(imageFd);
    return outcome;
  }

  void applyResizeOutcome(const ResizeOutcome& outcome) {
    if (outcome.fsckRan) {
      fsckStatus_ = outcome.fsckStatus;
      fsckMessage_ = outcome.fsckMessage;
    }
    if (outcome.imageGrown) {
      cachedRootfsTotal_ = -1;
      cachedRootfsUsed_ = -1;
      cachedRootfsFree_ = -1;
    }
    if (!outcome.ok) {
      return;
    }
    cachedRootfsTotal_ = outcome.totalBytes;
    cachedRootfsUsed_ = -1;
    cachedRootfsFree_ = -1;
  }

  void refreshMountedRootfsUsage() {
    struct statvfs stats {};
    if (::statvfs(config_.mount.mountPoint.c_str(), &stats) != 0) {
      return;
    }
    const std::int64_t unit =
        static_cast<std::int64_t>(stats.f_frsize != 0 ? stats.f_frsize : stats.f_bsize);
    if (unit <= 0 || stats.f_blocks == 0) {
      return;
    }
    cachedRootfsTotal_ = static_cast<std::int64_t>(stats.f_blocks) * unit;
    cachedRootfsFree_ = static_cast<std::int64_t>(stats.f_bavail) * unit;
    cachedRootfsUsed_ = static_cast<std::int64_t>(stats.f_blocks - stats.f_bfree) * unit;
  }

  ResizeOutcome growLockedRootfsImage(int imageFd, const struct stat& info,
                                      std::uint64_t targetBytes) const {
    ResizeOutcome outcome;
    const std::uint64_t currentBytes = static_cast<std::uint64_t>(info.st_size);
    const std::string& imagePath = config_.mount.rootfsPath;
    const std::string parent = parentDirectory(imagePath);
    outcome.imageBytes = static_cast<std::int64_t>(currentBytes);
    if (targetBytes <= currentBytes) {
      outcome.error = "shrinking rootfs is not supported, " + imagePath + " is already " +
                      std::to_string(currentBytes / (1024 * 1024)) + " MiB";
      return outcome;
    }
    const std::int64_t available = availableBytesAt(parent);
    if (available < 0) {
      outcome.error = "cannot measure free space on " + parent + ": " + std::strerror(errno);
      return outcome;
    }
    const std::uint64_t blockBytes = static_cast<std::uint64_t>(info.st_blocks) * 512ull;
    const std::uint64_t allocatedBytes = currentBytes < blockBytes ? currentBytes : blockBytes;
    if (!hasRoomForResize(allocatedBytes, targetBytes, static_cast<std::uint64_t>(available))) {
      outcome.error = "insufficient free space on " + parent + ": " +
                      std::to_string(available / (1024 * 1024)) + " MiB available, " +
                      std::to_string((targetBytes - allocatedBytes + kResizeSafetyReserveBytes) /
                                     (1024 * 1024)) +
                      " MiB required";
      return outcome;
    }

    const std::string fsckBinary = locateE2fsck(config_.e2fsckPath);
    const FsckOutcome fsck = runE2fsck(fsckBinary, imagePath, config_.resizeFsckTimeoutMs, true);
    outcome.fsckRan = true;
    outcome.fsckStatus = fsck.status;
    outcome.fsckMessage =
        shortFsckMessage(fsck.diagnostic.empty() ? fsck.output : fsck.diagnostic);
    if (fsck.status != FsckStatus::kClean && fsck.status != FsckStatus::kRepaired) {
      outcome.error = "e2fsck -f -p did not confirm the rootfs image " + imagePath;
      if (!fsck.diagnostic.empty()) {
        outcome.error += ": " + fsck.diagnostic;
      }
      return outcome;
    }

    const std::string resizeBinary = locateResize2fs(config_.resize2fsPath);
    if (resizeBinary.empty()) {
      outcome.error = "no resize2fs binary found, cannot grow " + imagePath;
      return outcome;
    }
    struct stat resizeInfo {};
    if (::stat(resizeBinary.c_str(), &resizeInfo) != 0 || !S_ISREG(resizeInfo.st_mode) ||
        ::access(resizeBinary.c_str(), X_OK) != 0) {
      outcome.error = "resize2fs binary " + resizeBinary + " is not an executable regular file";
      return outcome;
    }
    bool allocated = false;
#ifdef __linux__
    while (true) {
      if (::fallocate(imageFd, 0, static_cast<off_t>(currentBytes),
                      static_cast<off_t>(targetBytes - currentBytes)) == 0) {
        allocated = true;
        break;
      }
      if (errno == EINTR) {
        continue;
      }
      if (errno != EOPNOTSUPP && errno != ENOSYS) {
        outcome.error = "cannot reserve " +
                        std::to_string((targetBytes - currentBytes) / (1024 * 1024)) +
                        " MiB for " + imagePath + ": " + std::strerror(errno);
        return outcome;
      }
      break;
    }
#endif
    if (!allocated && ::ftruncate(imageFd, static_cast<off_t>(targetBytes)) != 0) {
      outcome.error = "cannot grow " + imagePath + " to " +
                      std::to_string(targetBytes / (1024 * 1024)) + " MiB: " +
                      std::strerror(errno);
      return outcome;
    }
    outcome.imageGrown = true;
    outcome.imageBytes = static_cast<std::int64_t>(targetBytes);
    if (::fsync(imageFd) != 0) {
      outcome.error = "cannot flush " + imagePath + ": " + std::strerror(errno);
      return outcome;
    }

    const ToolOutcome resize = runResize2fs(resizeBinary, imagePath, config_.resize2fsTimeoutMs);
    if (!resize.succeeded()) {
      outcome.error = "resize2fs failed: ";
      if (resize.missing) {
        outcome.error += resizeBinary + " is absent";
      } else if (!resize.started) {
        outcome.error += resize.failure;
      } else if (resize.timedOut) {
        outcome.error += "timed out after " + std::to_string(config_.resize2fsTimeoutMs) + " ms";
      } else if (resize.signaled) {
        outcome.error += "killed by a signal";
      } else {
        outcome.error += "exit code " + std::to_string(resize.exitCode);
      }
      if (!resize.output.empty()) {
        outcome.error += ": " + sanitizeDiagnostic(resize.output);
      }
      return outcome;
    }
    if (::fsync(imageFd) != 0) {
      outcome.error = "cannot flush " + imagePath + " after resize2fs: " + std::strerror(errno);
      return outcome;
    }
    const int parentFd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (parentFd >= 0) {
      ::fsync(parentFd);
      ::close(parentFd);
    }
    outcome.ok = true;
    outcome.totalBytes = static_cast<std::int64_t>(targetBytes);
    outcome.dataFreeBytes = availableBytesAt(parent);
    struct stat grownInfo {};
    if (::fstat(imageFd, &grownInfo) == 0 && S_ISREG(grownInfo.st_mode)) {
      outcome.imageBytes = static_cast<std::int64_t>(grownInfo.st_size);
    }
    return outcome;
  }

  static bool setWindowSize(int masterFd, std::uint16_t cols, std::uint16_t rows) {
    struct winsize window {};
    window.ws_col = cols;
    window.ws_row = rows;
    return ::ioctl(masterFd, TIOCSWINSZ, &window) == 0;
  }

  pid_t supervisorPid() const { return supervisorPid_; }

  std::size_t plannedMountCount() const { return entries_.size(); }

  std::size_t activeHostMountCount() const { return hostMounted_.size(); }

  const std::string& loopDevice() const { return loopDevice_; }

  bool usedPivotRoot() const { return pivoted_; }

  FsckStatus fsckStatus() const { return fsckStatus_; }

  bool directIoActive() const { return directIoActive_; }

  bool unmountDirty() const { return unmountDirty_; }

  bool pidNamespaceActive() const { return pidNsActive_; }

  bool ipcNamespaceActive() const { return ipcNsActive_; }

  bool utsNamespaceActive() const { return utsNsActive_; }

  bool hidepidActive() const { return hidepidActive_; }

  std::int64_t startedAtMonotonic() const { return startedMonotonicMs_; }

  static bool reapChildBounded(pid_t child, int& status, int budgetMilliseconds) {
    if (child <= 0) {
      return false;
    }
    const std::int64_t deadline = monotonicMillisecondsNow() + budgetMilliseconds;
    while (true) {
      const pid_t result = ::waitpid(child, &status, WNOHANG);
      if (result == child) {
        return true;
      }
      if (result < 0) {
        if (errno == EINTR) {
          continue;
        }
        return errno == ECHILD;
      }
      if (monotonicMillisecondsNow() >= deadline) {
        return false;
      }
      sleepMilliseconds(10);
    }
  }

  static std::string sanitizeDiagnostic(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (const char character : raw) {
      const auto byte = static_cast<unsigned char>(character);
      out.push_back(byte < 0x20u || byte >= 0x7Fu ? ' ' : character);
    }
    while (!out.empty() && out.back() == ' ') {
      out.pop_back();
    }
    if (out.size() > 512) {
      out.resize(512);
    }
    return out;
  }

  static bool readBoundedFileAt(int dirFd, const char* name, const std::string& label,
                                std::size_t limit, std::string& out, std::string& error) {
    const int fd = ::openat(dirFd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
      error = "cannot read " + label + ": " + std::strerror(errno);
      return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
      ::close(fd);
      error = "refusing to read non-regular file " + label;
      return false;
    }
    std::string content;
    char buffer[4096];
    while (true) {
      const ssize_t received = ::read(fd, buffer, sizeof(buffer));
      if (received > 0) {
        if (content.size() + static_cast<std::size_t>(received) > limit) {
          ::close(fd);
          error = "existing context file exceeds limit: " + label;
          return false;
        }
        content.append(buffer, static_cast<std::size_t>(received));
        continue;
      }
      if (received == 0) {
        break;
      }
      if (errno == EINTR) {
        continue;
      }
      const int saved = errno;
      ::close(fd);
      error = "read failed on " + label + ": " + std::strerror(saved);
      return false;
    }
    ::close(fd);
    out = std::move(content);
    return true;
  }

  static bool openSubtreeNoFollow(int rootFd, const std::string& relativeDir, bool createMissing,
                                  bool setOwnership, uid_t uid, gid_t gid, int& outFd,
                                  bool& missingDir, bool enforceDevice = false,
                                  dev_t expectedDevice = 0) {
    outFd = rootFd;
    missingDir = false;
    if (relativeDir.empty()) {
      return true;
    }
    int currentFd = rootFd;
    std::size_t pos = 0;
    while (pos <= relativeDir.size()) {
      const std::size_t slash = relativeDir.find('/', pos);
      const std::string part = slash == std::string::npos
                                   ? relativeDir.substr(pos)
                                   : relativeDir.substr(pos, slash - pos);
      if (!part.empty()) {
        int nextFd = ::openat(currentFd, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nextFd < 0) {
          if (errno == ENOENT) {
            if (!createMissing) {
              if (currentFd != rootFd) {
                ::close(currentFd);
              }
              outFd = -1;
              missingDir = true;
              return true;
            }
            if (::mkdirat(currentFd, part.c_str(), 0755) != 0 && errno != EEXIST) {
              if (currentFd != rootFd) {
                ::close(currentFd);
              }
              outFd = -1;
              return false;
            }
            if (setOwnership) {
              const int ignored = ::fchownat(currentFd, part.c_str(), uid, gid, AT_SYMLINK_NOFOLLOW);
              (void)ignored;
            }
            nextFd = ::openat(currentFd, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
          }
          if (nextFd < 0) {
            if (currentFd != rootFd) {
              ::close(currentFd);
            }
            outFd = -1;
            return false;
          }
        }
        if (enforceDevice) {
          struct stat partInfo {};
          if (::fstat(nextFd, &partInfo) != 0 || partInfo.st_dev != expectedDevice) {
            ::close(nextFd);
            if (currentFd != rootFd) {
              ::close(currentFd);
            }
            outFd = -1;
            return false;
          }
        }
        if (currentFd != rootFd) {
          ::close(currentFd);
        }
        currentFd = nextFd;
      }
      if (slash == std::string::npos) {
        break;
      }
      pos = slash + 1;
    }
    outFd = currentFd;
    return true;
  }

  void cacheContainerIdentity() {
#ifdef __linux__
    hasMntNs_ = false;
    mntNsDev_ = 0;
    mntNsIno_ = 0;
    struct stat containerMnt {};
    struct stat selfMnt {};
    if (containerPid_ > 0 && readNamespaceIdentity(containerPid_, "mnt", containerMnt) &&
        readNamespaceIdentity(0, "mnt", selfMnt) && !sameNamespace(containerMnt, selfMnt)) {
      mntNsDev_ = containerMnt.st_dev;
      mntNsIno_ = containerMnt.st_ino;
      hasMntNs_ = true;
    }
    pidNsActive_ = namespaceDiffersFromHost("pid");
    ipcNsActive_ = namespaceDiffersFromHost("ipc");
    utsNsActive_ = namespaceDiffersFromHost("uts");
#endif
  }

  void clearContainerIdentity() {
#ifdef __linux__
    hasMntNs_ = false;
    mntNsDev_ = 0;
    mntNsIno_ = 0;
#endif
    pidNsActive_ = false;
    ipcNsActive_ = false;
    utsNsActive_ = false;
    hidepidActive_ = false;
  }

  void reapSupervisor() {
    if (supervisorPid_ <= 0) {
      return;
    }
    int status = 0;
    const pid_t result = ::waitpid(supervisorPid_, &status, WNOHANG);
    if (result != supervisorPid_ && !(result < 0 && errno == ECHILD)) {
      return;
    }
    supervisorPid_ = -1;
    containerPid_ = -1;
    pivoted_ = false;
#ifdef __linux__
    unmountHostScope();
#endif
    clearContainerIdentity();
    startedAt_ = 0;
    startedMonotonicMs_ = 0;
  }

  void buildSessionExec(const std::string& session, ExecSpec& primary, ExecSpec& fallback) const {
    std::vector<std::string> environment;
    environment.emplace_back("TERM=xterm-256color");
    environment.emplace_back("COLORTERM=truecolor");
    environment.emplace_back("POCKD_SESSION=" + session);
    environment.emplace_back("POCKD_DISTRO=" + config_.distro);
    environment.emplace_back("LANG=C.UTF-8");
    environment.emplace_back("LC_ALL=C.UTF-8");
    const std::string timezone = readSystemTimezone();
    if (!timezone.empty()) {
      environment.emplace_back("TZ=" + timezone);
    }
    if (config_.hostPtyMode) {
      environment.emplace_back("POCKD_BRIDGE_SOCK=" + config_.bridgeSocketHostPath);
      environment.emplace_back("POCKD_HOST_PTY=1");
      const char* home = ::getenv("HOME");
      const char* path = ::getenv("PATH");
      environment.emplace_back(std::string("HOME=") + (home != nullptr ? home : "/tmp"));
      environment.emplace_back(std::string("PATH=") +
                               (path != nullptr ? path : "/usr/bin:/bin:/usr/sbin:/sbin"));
      primary.setProgram(config_.hostShell);
      primary.setArguments({config_.hostShell});
      primary.setEnvironment(environment);
      fallback.setProgram("/bin/sh");
      fallback.setArguments({"/bin/sh"});
      fallback.setEnvironment(std::move(environment));
      return;
    }
    environment.emplace_back("POCKD_BRIDGE_SOCK=" + config_.bridgeSocketGuestPath);
    environment.emplace_back("BROWSER=/usr/local/bin/xdg-open");
    environment.emplace_back("DISPLAY=:0");
    environment.emplace_back("NODE_OPTIONS=--dns-result-order=ipv4first");
    environment.emplace_back("HOME=" + config_.containerHome);
    environment.emplace_back("USER=" + config_.containerUser);
    environment.emplace_back("LOGNAME=" + config_.containerUser);
    environment.emplace_back("SHELL=" + config_.loginShell);
    environment.emplace_back("PATH=" + config_.containerHome + "/.local/bin:" +
                             config_.containerPath);
    primary.setProgram(config_.tmuxPath);
    primary.setArguments({config_.tmuxPath, "-u", "-f", config_.tmuxConfigPath, "new-session", "-A",
                          "-s", session});
    primary.setEnvironment(environment);
    fallback.setProgram(config_.loginShell);
    fallback.setArguments({config_.loginShell, "-l"});
    fallback.setEnvironment(std::move(environment));
  }

  static bool spawnHostSession(std::uint16_t cols, std::uint16_t rows, const ExecSpec& primary,
                               const ExecSpec& fallback, PtySession& out, std::string& error) {
    int masterFd = -1;
    int slaveFd = -1;
    struct winsize window {};
    window.ws_col = cols;
    window.ws_row = rows;
    if (::openpty(&masterFd, &slaveFd, nullptr, nullptr, &window) != 0) {
      error = std::string("openpty failed: ") + std::strerror(errno);
      return false;
    }
    setCloseOnExec(masterFd);
    setCloseOnExec(slaveFd);
    const pid_t child = ::fork();
    if (child < 0) {
      error = std::string("fork failed: ") + std::strerror(errno);
      ::close(masterFd);
      ::close(slaveFd);
      return false;
    }
    if (child == 0) {
      ::close(masterFd);
      execSession(slaveFd, primary, fallback, true);
      ::_exit(127);
    }
    ::close(slaveFd);
    out.masterFd = masterFd;
    out.pid = child;
    return true;
  }

  static void execSession(int slaveFd, const ExecSpec& primary, const ExecSpec& fallback,
                          bool hostMode) {
    if (::setsid() < 0 && !hostMode) {
      ::_exit(125);
    }
#ifdef TIOCSCTTY
    ::ioctl(slaveFd, TIOCSCTTY, 0);
#endif
    if (::dup2(slaveFd, STDIN_FILENO) < 0 || ::dup2(slaveFd, STDOUT_FILENO) < 0 ||
        ::dup2(slaveFd, STDERR_FILENO) < 0) {
      ::_exit(125);
    }
    if (slaveFd > STDERR_FILENO) {
      ::close(slaveFd);
    }
    closeDescriptorsAbove(STDERR_FILENO);
    if (::access(primary.program(), X_OK) == 0) {
      ::execve(primary.program(), primary.argv(), primary.envp());
    }
    if (::access(fallback.program(), X_OK) == 0) {
      ::execve(fallback.program(), fallback.argv(), fallback.envp());
    }
    ::_exit(127);
  }

#ifdef __linux__
  static bool dropPrivileges(unsigned int gid, unsigned int uid) {
    const gid_t groups[] = {static_cast<gid_t>(gid), static_cast<gid_t>(kAndroidMediaRwGid),
                            static_cast<gid_t>(kAndroidInetGid)};
    if (::setgroups(sizeof(groups) / sizeof(groups[0]), groups) != 0 &&
        ::setgroups(1, groups) != 0 && ::setgroups(0, nullptr) != 0) {
      return false;
    }
    if (::setgid(static_cast<gid_t>(gid)) != 0) {
      return false;
    }
    return ::setuid(static_cast<uid_t>(uid)) == 0;
  }

  static bool isAllowedSudoCapability(int capability, bool pidNamespaceActive) {
    switch (capability) {
      case CAP_CHOWN:
      case CAP_DAC_OVERRIDE:
      case CAP_FOWNER:
      case CAP_FSETID:
      case CAP_SETUID:
      case CAP_SETGID:
        return true;
      case CAP_KILL:
        return pidNamespaceActive;
      default:
        return false;
    }
  }

  static int readLastCapability() {
    int lastCap = 63;
#ifdef CAP_LAST_CAP
    if (CAP_LAST_CAP > lastCap) {
      lastCap = CAP_LAST_CAP;
    }
#endif
    const int fd = ::open("/proc/sys/kernel/cap_last_cap", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      char buf[16] = {0};
      const ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
      ::close(fd);
      if (n > 0) {
        char* end = nullptr;
        const long parsed = std::strtol(buf, &end, 10);
        if (parsed >= 30 && parsed <= 127) {
          lastCap = static_cast<int>(parsed);
        }
      }
    }
    return lastCap;
  }

  static bool clearCapabilitySets(bool clearPermitted, std::string& error) {
    struct __user_cap_header_struct header {};
    struct __user_cap_data_struct data[2] {};
    header.version = _LINUX_CAPABILITY_VERSION_3;
    header.pid = 0;
    if (::syscall(SYS_capget, &header, data) != 0) {
      error = std::string("capget failed: ") + std::strerror(errno);
      return false;
    }
    for (std::size_t index = 0; index < 2; ++index) {
      data[index].inheritable = 0;
      if (clearPermitted) {
        data[index].effective = 0;
        data[index].permitted = 0;
      }
    }
    if (::syscall(SYS_capset, &header, data) != 0) {
      error = std::string("capset failed: ") + std::strerror(errno);
      return false;
    }
    return true;
  }

  static bool applyCapabilityLockdown(bool allowSudo, int lastCap, bool pidNamespaceActive,
                                      bool clearPermitted, std::string& error) {
    for (int capability = 0; capability <= lastCap; ++capability) {
      if (allowSudo && isAllowedSudoCapability(capability, pidNamespaceActive)) {
        continue;
      }
      if (::prctl(PR_CAPBSET_DROP, capability, 0, 0, 0) != 0 && errno != EINVAL) {
        error = "cannot drop bounding capability " + std::to_string(capability) + ": " +
                std::strerror(errno);
        return false;
      }
    }
    if (::prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0 && errno != EINVAL) {
      error = std::string("cannot clear PR_SET_KEEPCAPS: ") + std::strerror(errno);
      return false;
    }
#if defined(PR_CAP_AMBIENT) && defined(PR_CAP_AMBIENT_CLEAR_ALL)
    if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 && errno != EINVAL) {
      error = std::string("cannot clear the ambient capability set: ") + std::strerror(errno);
      return false;
    }
#endif
    if (!allowSudo) {
#ifndef PR_SET_NO_NEW_PRIVS
      constexpr int kPrSetNoNewPrivs = 38;
      if (::prctl(kPrSetNoNewPrivs, 1, 0, 0, 0) != 0) {
#else
      if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
#endif
        error = std::string("cannot set no_new_privs: ") + std::strerror(errno);
        return false;
      }
    }
    return clearCapabilitySets(clearPermitted, error);
  }

  static void maskSensitiveProcPaths(const std::string& mountPoint) {
    const std::string devNull = MountPlan::joinPath(mountPoint, "dev/null");
    static const char* const kMaskedPaths[] = {
        "proc/sysrq-trigger", "proc/kcore",    "proc/kmsg",  "proc/sched_debug",
        "proc/timer_list",    "proc/latency_stats", "proc/kallsyms", "proc/keys",
        "proc/bus",           "proc/fs",       "proc/irq",   "proc/scsi",
        "sys/firmware",
    };
    for (const char* relative : kMaskedPaths) {
      const std::string target = MountPlan::joinPath(mountPoint, relative);
      struct stat info {};
      if (::stat(target.c_str(), &info) != 0) {
        continue;
      }
      if (S_ISREG(info.st_mode)) {
        ::mount(devNull.c_str(), target.c_str(), nullptr, MS_BIND, nullptr);
        continue;
      }
      if (S_ISDIR(info.st_mode)) {
        if (::mount("tmpfs", target.c_str(), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                    "mode=0000,size=4k") == 0) {
          ::mount(nullptr, target.c_str(), nullptr,
                  MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr);
        }
      }
    }
    const std::string procSys = MountPlan::joinPath(mountPoint, "proc/sys");
    struct stat sysInfo {};
    if (::stat(procSys.c_str(), &sysInfo) == 0 && S_ISDIR(sysInfo.st_mode)) {
      if (::mount(procSys.c_str(), procSys.c_str(), nullptr, MS_BIND | MS_REC, nullptr) == 0) {
        ::mount(nullptr, procSys.c_str(), nullptr,
                MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr);
      }
    }
  }

  static bool sendFileDescriptor(int socketFd, int payloadFd) {
    char placeholder = 'f';
    struct iovec vector {};
    vector.iov_base = &placeholder;
    vector.iov_len = 1;
    union {
      struct cmsghdr header;
      char space[CMSG_SPACE(sizeof(int))];
    } control {};
    struct msghdr message {};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.space;
    message.msg_controllen = sizeof(control.space);
    struct cmsghdr* header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(header), &payloadFd, sizeof(int));
    while (::sendmsg(socketFd, &message, 0) < 0) {
      if (errno != EINTR) {
        return false;
      }
    }
    return true;
  }

  static bool receiveFileDescriptor(int socketFd, int& payloadFd) {
    char placeholder = 0;
    struct iovec vector {};
    vector.iov_base = &placeholder;
    vector.iov_len = 1;
    union {
      struct cmsghdr header;
      char space[CMSG_SPACE(sizeof(int))];
    } control {};
    struct msghdr message {};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.space;
    message.msg_controllen = sizeof(control.space);
    const std::int64_t deadline = monotonicMillisecondsNow() + kDescriptorPassTimeoutMilliseconds;
    ssize_t received = -1;
    while (true) {
      const std::int64_t remaining = deadline - monotonicMillisecondsNow();
      if (remaining <= 0) {
        return false;
      }
      struct pollfd entry {};
      entry.fd = socketFd;
      entry.events = POLLIN;
      const int ready = ::poll(&entry, 1, static_cast<int>(remaining));
      if (ready < 0) {
        if (errno == EINTR) {
          continue;
        }
        return false;
      }
      if (ready == 0) {
        return false;
      }
      received = ::recvmsg(socketFd, &message, MSG_CMSG_CLOEXEC);
      if (received >= 0) {
        break;
      }
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      return false;
    }
    if (received <= 0) {
      return false;
    }
    const struct cmsghdr* header = CMSG_FIRSTHDR(&message);
    if (header == nullptr || header->cmsg_level != SOL_SOCKET ||
        header->cmsg_type != SCM_RIGHTS || header->cmsg_len != CMSG_LEN(sizeof(int))) {
      return false;
    }
    int candidate = -1;
    std::memcpy(&candidate, CMSG_DATA(header), sizeof(int));
    if (candidate < 0) {
      return false;
    }
    payloadFd = candidate;
    return true;
  }

  static bool createDeviceNode(const std::string& devRoot, const char* name, mode_t mode,
                               unsigned int majorNumber, unsigned int minorNumber) {
    const std::string target = MountPlan::joinPath(devRoot, name);
    if (::mknod(target.c_str(), S_IFCHR | mode, makedev(majorNumber, minorNumber)) == 0) {
      return ::chmod(target.c_str(), mode) == 0;
    }
    if (errno == EEXIST) {
      return true;
    }
    const int fd = ::open(target.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) {
      ::close(fd);
    }
    const std::string source = std::string("/dev/") + name;
    if (::mount(source.c_str(), target.c_str(), nullptr, MS_BIND, nullptr) != 0) {
      return false;
    }
    return true;
  }

  static bool populatePrivateDev(const std::string& mountPoint, std::string& error) {
    const std::string devRoot = MountPlan::joinPath(mountPoint, "dev");
    struct NodeSpec {
      const char* name;
      mode_t mode;
      unsigned int majorNumber;
      unsigned int minorNumber;
    };
    static const NodeSpec kNodes[] = {
        {"null", 0666, 1, 3},    {"zero", 0666, 1, 5},    {"full", 0666, 1, 7},
        {"random", 0666, 1, 8},  {"urandom", 0666, 1, 9}, {"tty", 0666, 5, 0},
    };
    for (const NodeSpec& node : kNodes) {
      if (!createDeviceNode(devRoot, node.name, node.mode, node.majorNumber, node.minorNumber)) {
        error = std::string("cannot provide /dev/") + node.name + ": " + std::strerror(errno);
        return false;
      }
    }
    struct LinkSpec {
      const char* name;
      const char* target;
    };
    static const LinkSpec kLinks[] = {
        {"fd", "/proc/self/fd"},        {"stdin", "/proc/self/fd/0"},
        {"stdout", "/proc/self/fd/1"},  {"stderr", "/proc/self/fd/2"},
        {"ptmx", "pts/ptmx"},
    };
    for (const LinkSpec& link : kLinks) {
      const std::string target = MountPlan::joinPath(devRoot, link.name);
      if (::symlink(link.target, target.c_str()) != 0 && errno != EEXIST) {
        error = std::string("cannot link /dev/") + link.name + ": " + std::strerror(errno);
        return false;
      }
    }
    return true;
  }

  static bool pivotIntoRoot(const std::string& mountPoint, bool allowChrootFallback, bool& pivoted,
                            std::string& error) {
    pivoted = false;
    const std::string oldRoot = MountPlan::joinPath(mountPoint, kPivotOldDirectory);
    if (!ensureDirectory(oldRoot, 0700)) {
      error = "cannot create " + oldRoot;
      return false;
    }
    if (::syscall(SYS_pivot_root, mountPoint.c_str(), oldRoot.c_str()) == 0) {
      if (::chdir("/") != 0) {
        error = std::string("chdir after pivot_root failed: ") + std::strerror(errno);
        return false;
      }
      const std::string pivoted_old = std::string("/") + kPivotOldDirectory;
      if (::umount2(pivoted_old.c_str(), MNT_DETACH) != 0) {
        error = std::string("cannot detach ") + pivoted_old + ": " + std::strerror(errno);
        return false;
      }
      ::rmdir(pivoted_old.c_str());
      pivoted = true;
      return true;
    }
    const int pivotErrno = errno;
    ::rmdir(oldRoot.c_str());
    if (!allowChrootFallback) {
      error = std::string("pivot_root failed: ") + std::strerror(pivotErrno);
      return false;
    }
    if (::chroot(mountPoint.c_str()) != 0) {
      error = std::string("chroot failed: ") + std::strerror(errno);
      return false;
    }
    if (::chdir("/") != 0) {
      error = std::string("chdir failed: ") + std::strerror(errno);
      return false;
    }
    return true;
  }

  struct PreForkNamespacePaths {
    char paths[4][64] = {{0}};
    int count = 0;
  };

  static PreForkNamespacePaths prepareNamespacePaths(pid_t target) {
    PreForkNamespacePaths prepared;
    if (target <= 0) {
      return prepared;
    }
    static const char* const kOptionalNamespaces[] = {"ipc", "uts", "pid"};
    for (const char* name : kOptionalNamespaces) {
      struct stat targetStat {};
      struct stat selfStat {};
      if (!readNamespaceIdentity(target, name, targetStat)) {
        continue;
      }
      if (readNamespaceIdentity(0, name, selfStat) && sameNamespace(targetStat, selfStat)) {
        continue;
      }
      std::snprintf(prepared.paths[prepared.count], sizeof(prepared.paths[0]), "/proc/%d/ns/%s",
                    static_cast<int>(target), name);
      prepared.count += 1;
    }
    std::snprintf(prepared.paths[prepared.count], sizeof(prepared.paths[0]), "/proc/%d/ns/mnt",
                  static_cast<int>(target));
    prepared.count += 1;
    return prepared;
  }

  static bool enterPreparedNamespaces(const PreForkNamespacePaths& prepared) {
    if (prepared.count <= 0) {
      return false;
    }
    for (int i = 0; i < prepared.count; ++i) {
      const int fd = ::open(prepared.paths[i], O_RDONLY | O_CLOEXEC);
      if (fd < 0) {
        return false;
      }
      const int result = ::setns(fd, 0);
      ::close(fd);
      if (result != 0) {
        return false;
      }
    }
    return true;
  }

  static bool openContainerPtyNoAlloc(const char* ptmxPrimary, const char* ptmxSecondary,
                                      const char* ptsPrefix, std::uint16_t cols, std::uint16_t rows,
                                      unsigned int uid, unsigned int gid, int& masterFd,
                                      int& slaveFd) {
    int master = ::open(ptmxPrimary, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0) {
      master = ::open(ptmxSecondary, O_RDWR | O_NOCTTY | O_CLOEXEC);
    }
    if (master < 0) {
      return false;
    }
#ifdef TIOCSPTLCK
    int unlock = 0;
    const bool unlocked = ::ioctl(master, TIOCSPTLCK, &unlock) == 0;
#else
    const bool unlocked = ::unlockpt(master) == 0;
#endif
    if (!unlocked) {
      ::close(master);
      return false;
    }
    int slave = -1;
#ifdef TIOCGPTPEER
    slave = static_cast<int>(::ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC));
#endif
    if (slave < 0) {
      unsigned int index = 0;
#ifdef TIOCGPTN
      if (::ioctl(master, TIOCGPTN, &index) != 0) {
        ::close(master);
        return false;
      }
#else
      ::close(master);
      return false;
#endif
      char slavePath[256] = {0};
      std::snprintf(slavePath, sizeof(slavePath), "%s/%u", ptsPrefix, index);
      slave = ::open(slavePath, O_RDWR | O_NOCTTY | O_CLOEXEC);
    }
    if (slave < 0) {
      ::close(master);
      return false;
    }
    setCloseOnExec(slave);
    if (::fchown(slave, static_cast<uid_t>(uid), static_cast<gid_t>(gid)) != 0 ||
        ::fchmod(slave, 0620) != 0) {
      ::close(slave);
      ::close(master);
      return false;
    }
    struct winsize window {};
    window.ws_col = cols;
    window.ws_row = rows;
    ::ioctl(master, TIOCSWINSZ, &window);
    masterFd = master;
    slaveFd = slave;
    return true;
  }

  bool spawnContainerSession(std::uint16_t cols, std::uint16_t rows, const ExecSpec& primary,
                             const ExecSpec& fallback, PtySession& out, std::string& error) {
    const pid_t targetPid = containerPid_;
    if (targetPid <= 0) {
      error = "container is not running";
      return false;
    }
    int transfer[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, transfer) != 0) {
      error = std::string("socketpair failed: ") + std::strerror(errno);
      return false;
    }
    const std::string mountPoint = config_.mount.mountPoint;
    const std::string home = config_.containerHome;
    const bool pivoted = pivoted_;
    const bool allowSudo = activeAllowSudo_;
    const bool pidNamespaceActive = pidNsActive_;
    const int lastCap = readLastCapability();
    const unsigned int uid = config_.containerUid;
    const unsigned int gid = config_.containerGid;
    const PreForkNamespacePaths nsPaths = prepareNamespacePaths(targetPid);
    const std::string base = pivoted ? std::string("/") : mountPoint;
    const std::string ptmxPrimary = MountPlan::joinPath(base, "dev/ptmx");
    const std::string ptmxSecondary = MountPlan::joinPath(base, "dev/pts/ptmx");
    const std::string ptsPrefix = MountPlan::joinPath(base, "dev/pts");

    const pid_t child = ::fork();
    if (child < 0) {
      error = std::string("fork failed: ") + std::strerror(errno);
      ::close(transfer[0]);
      ::close(transfer[1]);
      return false;
    }
    if (child == 0) {
      setProcessName("pockd-pty");
      resetChildSignalDispositions();
      ::close(transfer[0]);
      if (!enterPreparedNamespaces(nsPaths)) {
        ::_exit(125);
      }
      int masterFd = -1;
      int slaveFd = -1;
      if (!openContainerPtyNoAlloc(ptmxPrimary.c_str(), ptmxSecondary.c_str(), ptsPrefix.c_str(),
                                   cols, rows, uid, gid, masterFd, slaveFd)) {
        ::_exit(125);
      }
      if (!sendFileDescriptor(transfer[1], masterFd)) {
        ::_exit(125);
      }
      ::close(masterFd);
      ::close(transfer[1]);
      closeDescriptorsAbove(STDERR_FILENO, slaveFd);
      const pid_t inner = ::fork();
      if (inner < 0) {
        ::_exit(126);
      }
      if (inner > 0) {
        ::close(slaveFd);
        int status = 0;
        while (::waitpid(inner, &status, 0) < 0) {
          if (errno != EINTR) {
            ::_exit(126);
          }
        }
        if (WIFEXITED(status)) {
          ::_exit(WEXITSTATUS(status));
        }
        if (WIFSIGNALED(status)) {
          ::_exit(128 + WTERMSIG(status));
        }
        ::_exit(126);
      }
      if (!pivoted && (::chroot(mountPoint.c_str()) != 0 || ::chdir("/") != 0)) {
        ::_exit(125);
      }
      applyOomScoreAdjust(kSessionOomScoreAdjust);
      std::string capabilityError;
      if (!applyCapabilityLockdown(allowSudo, lastCap, pidNamespaceActive,
                                   !allowSudo && uid == 0, capabilityError)) {
        ::_exit(125);
      }
      if (!dropPrivileges(gid, uid)) {
        ::_exit(125);
      }
      if (::chdir(home.c_str()) != 0 && ::chdir("/") != 0) {
        ::_exit(125);
      }
      execSession(slaveFd, primary, fallback, false);
      ::_exit(127);
    }

    ::close(transfer[1]);
    int masterFd = -1;
    const bool received = receiveFileDescriptor(transfer[0], masterFd);
    ::close(transfer[0]);
    if (!received) {
      error = "the container session did not hand back a pty";
      ::kill(child, SIGKILL);
      int status = 0;
      while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
      }
      return false;
    }
    setCloseOnExec(masterFd);
    out.masterFd = masterFd;
    out.pid = child;
    return true;
  }

  bool runContainerTmuxCommand(pid_t targetPid, const std::vector<std::string>& tmuxArgs,
                               int timeoutMs, std::string& output) const {
    output.clear();
    int pipeFds[2] = {-1, -1};
    if (!createCloseOnExecPipe(pipeFds)) {
      return false;
    }
    const std::string mountPoint = config_.mount.mountPoint;
    const std::string home = config_.containerHome;
    const bool pivoted = pivoted_;
    const bool allowSudo = activeAllowSudo_;
    const bool pidNamespaceActive = pidNsActive_;
    const int lastCap = readLastCapability();
    const unsigned int uid = config_.containerUid;
    const unsigned int gid = config_.containerGid;
    const PreForkNamespacePaths nsPaths = prepareNamespacePaths(targetPid);

    ExecSpec spec;
    spec.setProgram(config_.tmuxPath);
    std::vector<std::string> args;
    args.reserve(tmuxArgs.size() + 1);
    args.push_back(config_.tmuxPath);
    for (const auto& item : tmuxArgs) {
      args.push_back(item);
    }
    spec.setArguments(std::move(args));
    spec.setEnvironment({
        "HOME=" + config_.containerHome,
        "USER=" + config_.containerUser,
        "LOGNAME=" + config_.containerUser,
        "PATH=" + config_.containerPath,
        "LANG=C.UTF-8",
        "LC_ALL=C.UTF-8",
    });
    spec.finalize();

    const pid_t child = ::fork();
    if (child < 0) {
      ::close(pipeFds[0]);
      ::close(pipeFds[1]);
      return false;
    }
    if (child == 0) {
      setProcessName("pockd-tmux");
      resetChildSignalDispositions();
      ::close(pipeFds[0]);
      if (!enterPreparedNamespaces(nsPaths)) {
        ::_exit(125);
      }
      const pid_t inner = ::fork();
      if (inner < 0) {
        ::_exit(126);
      }
      if (inner > 0) {
        int innerStatus = 0;
        if (!reapChildBounded(inner, innerStatus, timeoutMs + 500)) {
          ::kill(inner, SIGKILL);
          reapChildBounded(inner, innerStatus, 500);
          ::_exit(126);
        }
        if (WIFEXITED(innerStatus)) {
          ::_exit(WEXITSTATUS(innerStatus));
        }
        ::_exit(126);
      }
      if (!pivoted && (::chroot(mountPoint.c_str()) != 0 || ::chdir("/") != 0)) {
        ::_exit(125);
      }
      applyOomScoreAdjust(kSessionOomScoreAdjust);
      std::string capabilityError;
      if (!applyCapabilityLockdown(allowSudo, lastCap, pidNamespaceActive,
                                   !allowSudo && uid == 0, capabilityError)) {
        ::_exit(125);
      }
      if (!dropPrivileges(gid, uid)) {
        ::_exit(125);
      }
      if (::chdir(home.c_str()) != 0 && ::chdir("/") != 0) {
        ::_exit(125);
      }
      const int devNull = ::open("/dev/null", O_RDWR);
      if (devNull >= 0) {
        ::dup2(devNull, STDIN_FILENO);
        ::dup2(devNull, STDERR_FILENO);
        if (devNull > STDERR_FILENO) {
          ::close(devNull);
        }
      }
      ::dup2(pipeFds[1], STDOUT_FILENO);
      if (pipeFds[1] > STDERR_FILENO) {
        ::close(pipeFds[1]);
      }
      closeDescriptorsAbove(STDERR_FILENO);
      ::execve(spec.program(), spec.argv(), spec.envp());
      ::_exit(127);
    }

    ::close(pipeFds[1]);
    setNonBlocking(pipeFds[0]);
    const std::int64_t deadlineMs = monotonicMillisecondsNow() + timeoutMs;
    bool eof = false;
    while (!eof) {
      const int remaining = static_cast<int>(deadlineMs - monotonicMillisecondsNow());
      if (remaining <= 0) {
        ::kill(child, SIGKILL);
        break;
      }
      struct pollfd entry {};
      entry.fd = pipeFds[0];
      entry.events = POLLIN;
      const int ready = ::poll(&entry, 1, remaining);
      if (ready <= 0) {
        if (ready < 0 && errno == EINTR) {
          continue;
        }
        ::kill(child, SIGKILL);
        break;
      }
      char buffer[1024];
      const ssize_t received = ::read(pipeFds[0], buffer, sizeof(buffer));
      if (received > 0) {
        if (output.size() < 8192) {
          output.append(buffer, static_cast<std::size_t>(received));
        }
      } else if (received == 0 || (errno != EAGAIN && errno != EINTR)) {
        eof = true;
      }
    }
    ::close(pipeFds[0]);
    int status = 0;
    if (!reapChildBounded(child, status, 1000)) {
      ::kill(child, SIGKILL);
      if (!reapChildBounded(child, status, 500)) {
        return false;
      }
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
  }

  static bool readNamespaceIdentity(pid_t pid, const char* name, struct stat& out) {
    char path[64] = {0};
    if (pid <= 0) {
      std::snprintf(path, sizeof(path), "/proc/self/ns/%s", name);
    } else {
      std::snprintf(path, sizeof(path), "/proc/%d/ns/%s", static_cast<int>(pid), name);
    }
    return ::stat(path, &out) == 0;
  }

  static bool sameNamespace(const struct stat& first, const struct stat& second) {
    return first.st_dev == second.st_dev && first.st_ino == second.st_ino;
  }

  bool namespaceDiffersFromHost(const char* name) const {
    if (containerPid_ <= 0) {
      return false;
    }
    struct stat containerNs {};
    struct stat selfNs {};
    if (!readNamespaceIdentity(containerPid_, name, containerNs) ||
        !readNamespaceIdentity(0, name, selfNs)) {
      return false;
    }
    return !sameNamespace(containerNs, selfNs);
  }

  std::vector<pid_t> scanContainerProcesses(bool excludeInit) const {
    std::vector<pid_t> victims;
    if (!hasMntNs_) {
      return victims;
    }
    DIR* directory = ::opendir("/proc");
    if (directory == nullptr) {
      return victims;
    }
    const pid_t selfPid = ::getpid();
    const struct dirent* entry = nullptr;
    while ((entry = ::readdir(directory)) != nullptr) {
      char* end = nullptr;
      const long parsed = std::strtol(entry->d_name, &end, 10);
      if (end == nullptr || *end != '\0' || parsed <= 1) {
        continue;
      }
      const pid_t candidate = static_cast<pid_t>(parsed);
      if (candidate == selfPid || candidate == supervisorPid_) {
        continue;
      }
      if (excludeInit && candidate == containerPid_) {
        continue;
      }
      struct stat candidateMnt {};
      if (readNamespaceIdentity(candidate, "mnt", candidateMnt) &&
          candidateMnt.st_dev == mntNsDev_ && candidateMnt.st_ino == mntNsIno_) {
        victims.push_back(candidate);
      }
    }
    ::closedir(directory);
    return victims;
  }

  void signalWorkload(int signalNumber) const {
    for (const pid_t victim : scanContainerProcesses(true)) {
      ::kill(victim, signalNumber);
    }
  }

  bool awaitWorkloadExit(int budgetMilliseconds) const {
    const std::int64_t deadline = monotonicMillisecondsNow() + budgetMilliseconds;
    while (monotonicMillisecondsNow() < deadline) {
      if (scanContainerProcesses(true).empty()) {
        return true;
      }
      sleepMilliseconds(kUnmountRetryDelayMilliseconds);
    }
    return scanContainerProcesses(true).empty();
  }

  void terminateContainerWorkload(int graceMilliseconds) {
    signalWorkload(SIGTERM);
    if (!awaitWorkloadExit(graceMilliseconds)) {
      signalWorkload(SIGKILL);
      awaitWorkloadExit(kStopKillGraceMilliseconds);
    }
    if (containerPid_ > 0) {
      ::kill(containerPid_, SIGTERM);
      const std::int64_t deadline = monotonicMillisecondsNow() + kInitStopGraceMilliseconds;
      while (monotonicMillisecondsNow() < deadline && ::kill(containerPid_, 0) == 0) {
        sleepMilliseconds(25);
      }
      if (::kill(containerPid_, 0) == 0) {
        ::kill(containerPid_, SIGKILL);
      }
      containerPid_ = -1;
    }
    if (supervisorPid_ > 0) {
      int status = 0;
      if (!reapChildBounded(supervisorPid_, status, kSupervisorReapBudgetMilliseconds)) {
        ::kill(supervisorPid_, SIGKILL);
        reapChildBounded(supervisorPid_, status, 500);
      }
      supervisorPid_ = -1;
    }
  }

  static int probeNamespaceFlags() {
    int flags = CLONE_NEWNS;
    if (::access("/proc/self/ns/uts", F_OK) == 0) {
      flags |= CLONE_NEWUTS;
    }
    if (::access("/proc/self/ns/pid", F_OK) == 0) {
      flags |= CLONE_NEWPID;
    }
    if (::access("/proc/self/ns/ipc", F_OK) == 0) {
      flags |= CLONE_NEWIPC;
    }
    return flags;
  }

  static bool unshareSupportedNamespaces(bool allowDegraded, int& activeFlags, std::string& error) {
    const int supported = probeNamespaceFlags();
    if (::unshare(supported) == 0) {
      activeFlags = supported;
      return true;
    }
    int lastErrno = errno;
    if (!allowDegraded) {
      activeFlags = 0;
      error = std::string("unshare of kernel-supported namespaces failed: ") +
              std::strerror(lastErrno);
      return false;
    }
    const int candidates[] = {supported & (CLONE_NEWNS | CLONE_NEWUTS), CLONE_NEWNS};
    for (const int candidate : candidates) {
      if (candidate == supported) {
        continue;
      }
      if (::unshare(candidate) == 0) {
        activeFlags = candidate;
        return true;
      }
      lastErrno = errno;
      if (lastErrno != EINVAL && lastErrno != EPERM && lastErrno != ENOSYS) {
        break;
      }
    }
    activeFlags = 0;
    error = std::string("unshare failed: ") + std::strerror(lastErrno);
    return false;
  }

  static unsigned long mountFlagsFor(const MountEntry& entry) {
    unsigned long flags = 0;
    if (entry.readOnly) {
      flags |= MS_RDONLY;
    }
    if (entry.noSuid) {
      flags |= MS_NOSUID;
    }
    if (entry.noDev) {
      flags |= MS_NODEV;
    }
    if (entry.noExec) {
      flags |= MS_NOEXEC;
    }
    if (entry.noAtime) {
      flags |= MS_NOATIME;
    }
    return flags;
  }

  static bool openLoopControl(int& fd) {
    static const char* kControlPaths[] = {"/dev/loop-control", "/dev/block/loop-control"};
    for (const char* path : kControlPaths) {
      fd = ::open(path, O_RDWR | O_CLOEXEC);
      if (fd >= 0) {
        return true;
      }
    }
    return false;
  }

  static bool awaitLoopNode(int index, std::string& devicePath) {
    char blockCandidate[64] = {0};
    char devCandidate[64] = {0};
    std::snprintf(blockCandidate, sizeof(blockCandidate), "/dev/block/loop%d", index);
    std::snprintf(devCandidate, sizeof(devCandidate), "/dev/loop%d", index);
    for (int attempt = 0; attempt <= kLoopNodeWaitMilliseconds / kLoopNodePollMilliseconds;
         ++attempt) {
      struct stat info {};
      if (::stat(blockCandidate, &info) == 0 && S_ISBLK(info.st_mode)) {
        devicePath = blockCandidate;
        return true;
      }
      if (::stat(devCandidate, &info) == 0 && S_ISBLK(info.st_mode)) {
        devicePath = devCandidate;
        return true;
      }
      sleepMilliseconds(kLoopNodePollMilliseconds);
    }
    return false;
  }

  static bool configureLoopDevice(int loopFd, int imageFd, const std::string& imagePath,
                                  const std::string& devicePath, bool& directIo, bool& retryable,
                                  std::string& error) {
    directIo = false;
    retryable = false;
#ifdef LOOP_CONFIGURE
    for (int pass = 0; pass < 2; ++pass) {
      struct loop_config configuration {};
      configuration.fd = static_cast<std::uint32_t>(imageFd);
      configuration.block_size = 4096;
      configuration.info.lo_flags = LO_FLAGS_AUTOCLEAR;
      if (pass == 0) {
        configuration.info.lo_flags |= LO_FLAGS_DIRECT_IO;
      }
      std::snprintf(reinterpret_cast<char*>(configuration.info.lo_file_name), LO_NAME_SIZE, "%s",
                    imagePath.c_str());
      if (::ioctl(loopFd, LOOP_CONFIGURE, &configuration) == 0) {
        directIo = (pass == 0);
        return true;
      }
      if (errno != EINVAL && errno != ENOTTY && errno != EOPNOTSUPP) {
        retryable = errno == EBUSY || errno == EAGAIN;
        error = "LOOP_CONFIGURE failed on " + devicePath + ": " + std::strerror(errno);
        return false;
      }
    }
#endif
    if (::ioctl(loopFd, LOOP_SET_FD, imageFd) != 0) {
      retryable = errno == EBUSY;
      error = "LOOP_SET_FD failed on " + devicePath + ": " + std::strerror(errno);
      return false;
    }
    struct loop_info64 status {};
    status.lo_flags = LO_FLAGS_AUTOCLEAR;
    std::snprintf(reinterpret_cast<char*>(status.lo_file_name), LO_NAME_SIZE, "%s",
                  imagePath.c_str());
    bool configured = false;
    for (int attempt = 0; attempt < 8 && !configured; ++attempt) {
      if (::ioctl(loopFd, LOOP_SET_STATUS64, &status) == 0) {
        configured = true;
        break;
      }
      if (errno != EAGAIN) {
        break;
      }
      sleepMilliseconds(kLoopRetryBackoffMilliseconds);
    }
    if (!configured) {
      error = "LOOP_SET_STATUS64 failed on " + devicePath + ": " + std::strerror(errno);
      ::ioctl(loopFd, LOOP_CLR_FD, 0);
      return false;
    }
#ifdef LOOP_SET_BLOCK_SIZE
    ::ioctl(loopFd, LOOP_SET_BLOCK_SIZE, 4096);
#endif
#ifdef LOOP_SET_DIRECT_IO
    if (::ioctl(loopFd, LOOP_SET_DIRECT_IO, 1) == 0) {
      directIo = true;
    }
#endif
    return true;
  }

  static bool loopDeviceBacksImage(const char* devicePath, dev_t imageDevice, ino_t imageInode) {
    const int fd = ::open(devicePath, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
      return false;
    }
    struct loop_info64 status {};
    const bool matches = ::ioctl(fd, LOOP_GET_STATUS64, &status) == 0 &&
                         static_cast<dev_t>(status.lo_device) == imageDevice &&
                         static_cast<ino_t>(status.lo_inode) == imageInode;
    ::close(fd);
    return matches;
  }

  static bool isLoopDeviceName(const char* name) {
    if (std::strncmp(name, "loop", 4) != 0 || name[4] == '\0') {
      return false;
    }
    for (const char* cursor = name + 4; *cursor != '\0'; ++cursor) {
      if (*cursor < '0' || *cursor > '9') {
        return false;
      }
    }
    return true;
  }

  static bool findLoopDeviceForImage(dev_t imageDevice, ino_t imageInode, std::string& devicePath) {
    static const char* const kDirectories[] = {"/dev/block", "/dev"};
    for (const char* directory : kDirectories) {
      DIR* handle = ::opendir(directory);
      if (handle == nullptr) {
        continue;
      }
      bool found = false;
      while (!found) {
        const struct dirent* entry = ::readdir(handle);
        if (entry == nullptr) {
          break;
        }
        if (!isLoopDeviceName(entry->d_name)) {
          continue;
        }
        const std::string candidate = std::string(directory) + "/" + entry->d_name;
        struct stat info {};
        if (::stat(candidate.c_str(), &info) != 0 || !S_ISBLK(info.st_mode)) {
          continue;
        }
        if (loopDeviceBacksImage(candidate.c_str(), imageDevice, imageInode)) {
          devicePath = candidate;
          found = true;
        }
      }
      ::closedir(handle);
      if (found) {
        return true;
      }
    }
    return false;
  }

  static bool detachLoopDeviceAt(const std::string& devicePath, dev_t imageDevice,
                                 ino_t imageInode) {
    if (devicePath.empty()) {
      return true;
    }
    const int loopFd = ::open(devicePath.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (loopFd < 0) {
      return false;
    }
    struct loop_info64 status {};
    const bool ours = ::ioctl(loopFd, LOOP_GET_STATUS64, &status) == 0 &&
                      static_cast<dev_t>(status.lo_device) == imageDevice &&
                      static_cast<ino_t>(status.lo_inode) == imageInode;
    bool cleared = true;
    if (ours) {
      cleared = ::ioctl(loopFd, LOOP_CLR_FD, 0) == 0;
    }
    ::close(loopFd);
    return cleared;
  }

  static bool isMountPointActive(const std::string& target) {
    const int fd = ::open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      return false;
    }
    std::string content;
    char buffer[4096];
    while (true) {
      const ssize_t received = ::read(fd, buffer, sizeof(buffer));
      if (received > 0) {
        content.append(buffer, static_cast<std::size_t>(received));
        if (content.size() > 4u * 1024u * 1024u) {
          break;
        }
        continue;
      }
      if (received < 0 && errno == EINTR) {
        continue;
      }
      break;
    }
    ::close(fd);
    bool found = false;
    std::size_t lineStart = 0;
    while (lineStart < content.size() && !found) {
      std::size_t lineEnd = content.find('\n', lineStart);
      if (lineEnd == std::string::npos) {
        lineEnd = content.size();
      }
      const std::string_view line(content.data() + lineStart, lineEnd - lineStart);
      std::size_t field = 0;
      std::size_t cursor = 0;
      while (cursor < line.size() && field < 5) {
        while (cursor < line.size() && line[cursor] == ' ') {
          ++cursor;
        }
        const std::size_t begin = cursor;
        while (cursor < line.size() && line[cursor] != ' ') {
          ++cursor;
        }
        if (field == 4 && decodeMountinfoPath(line.substr(begin, cursor - begin)) == target) {
          found = true;
        }
        ++field;
      }
      lineStart = lineEnd + 1;
    }
    return found;
  }

  static std::string decodeMountinfoPath(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (std::size_t index = 0; index < raw.size(); ++index) {
      if (raw[index] == '\\' && index + 3 < raw.size() && raw[index + 1] >= '0' &&
          raw[index + 1] <= '7' && raw[index + 2] >= '0' && raw[index + 2] <= '7' &&
          raw[index + 3] >= '0' && raw[index + 3] <= '7') {
        const int value = (raw[index + 1] - '0') * 64 + (raw[index + 2] - '0') * 8 +
                          (raw[index + 3] - '0');
        out.push_back(static_cast<char>(value));
        index += 3;
        continue;
      }
      out.push_back(raw[index]);
    }
    return out;
  }

  static bool attachLoopDeviceOnce(const std::string& imagePath, int imageFd,
                                   std::string& devicePath, int& loopFd, bool& directIo,
                                   bool& retryable, std::string& error) {
    retryable = false;
    loopFd = -1;
    directIo = false;
    devicePath.clear();
    int controlFd = -1;
    if (!openLoopControl(controlFd)) {
      error = "cannot open loop-control: " + std::string(std::strerror(errno));
      return false;
    }
    const int index = ::ioctl(controlFd, LOOP_CTL_GET_FREE);
    const int controlErrno = errno;
    ::close(controlFd);
    if (index < 0) {
      retryable = controlErrno == EBUSY || controlErrno == EAGAIN || controlErrno == EINTR;
      error = "LOOP_CTL_GET_FREE failed: " + std::string(std::strerror(controlErrno));
      return false;
    }
    std::string device;
    if (!awaitLoopNode(index, device)) {
      retryable = true;
      error = "loop node for index " + std::to_string(index) + " did not appear";
      return false;
    }
    const int candidateFd = ::open(device.c_str(), O_RDWR | O_CLOEXEC);
    if (candidateFd < 0) {
      retryable = errno == ENOENT || errno == EACCES || errno == EBUSY;
      error = "cannot open " + device + ": " + std::strerror(errno);
      return false;
    }
    if (!configureLoopDevice(candidateFd, imageFd, imagePath, device, directIo, retryable, error)) {
      ::close(candidateFd);
      return false;
    }
    devicePath = device;
    loopFd = candidateFd;
    return true;
  }

  static bool attachLoopDevice(const std::string& imagePath, int imageFd, std::string& devicePath,
                               int& loopFd, bool& directIo, std::string& error) {
    if (imageFd < 0) {
      error = "rootfs image " + imagePath + " is not open";
      return false;
    }
    bool attached = false;
    for (int attempt = 0; attempt < kLoopAttachAttempts; ++attempt) {
      bool retryable = false;
      if (attachLoopDeviceOnce(imagePath, imageFd, devicePath, loopFd, directIo, retryable,
                               error)) {
        attached = true;
        break;
      }
      if (!retryable) {
        break;
      }
      sleepMilliseconds(kLoopRetryBackoffMilliseconds * (attempt + 1));
    }
    return attached;
  }

  static unsigned long existingMountFlags(const std::string& target) {
    struct statvfs stats {};
    if (::statvfs(target.c_str(), &stats) != 0) {
      return 0;
    }
    unsigned long flags = 0;
    if ((stats.f_flag & ST_RDONLY) != 0) {
      flags |= MS_RDONLY;
    }
    if ((stats.f_flag & ST_NOSUID) != 0) {
      flags |= MS_NOSUID;
    }
#ifdef ST_NODEV
    if ((stats.f_flag & ST_NODEV) != 0) {
      flags |= MS_NODEV;
    }
#endif
#ifdef ST_NOEXEC
    if ((stats.f_flag & ST_NOEXEC) != 0) {
      flags |= MS_NOEXEC;
    }
#endif
#ifdef ST_NOATIME
    if ((stats.f_flag & ST_NOATIME) != 0) {
      flags |= MS_NOATIME;
    }
#endif
#ifdef ST_NODIRATIME
    if ((stats.f_flag & ST_NODIRATIME) != 0) {
      flags |= MS_NODIRATIME;
    }
#endif
#ifdef ST_RELATIME
    if ((stats.f_flag & ST_RELATIME) != 0) {
      flags |= MS_RELATIME;
    }
#endif
    return flags;
  }

  static bool applyMount(const MountEntry& entry, const std::string& source, std::string& error,
                         bool* procDataFallback = nullptr) {
    if (procDataFallback != nullptr) {
      *procDataFallback = false;
    }
    const unsigned long flags = mountFlagsFor(entry);
    if (MountPlan::isBindType(entry.type)) {
      unsigned long bindFlags = MS_BIND;
      if (entry.type == MountType::kRecursiveBind) {
        bindFlags |= MS_REC;
      }
      if (::mount(source.c_str(), entry.target.c_str(), nullptr, bindFlags, nullptr) != 0) {
        error = "bind mount " + source + " to " + entry.target + " failed: " + std::strerror(errno);
        return false;
      }
      if (flags != 0) {
        unsigned long preserved = existingMountFlags(entry.target);
        if ((flags & MS_NOSUID) == 0) {
          preserved &= ~static_cast<unsigned long>(MS_NOSUID);
        }
        if ((flags & MS_NOEXEC) == 0) {
          preserved &= ~static_cast<unsigned long>(MS_NOEXEC);
        }
        if (::mount(nullptr, entry.target.c_str(), nullptr,
                    MS_REMOUNT | bindFlags | preserved | flags, nullptr) != 0) {
          error = "cannot apply security flags to " + entry.target + ": " + std::strerror(errno);
          ::umount2(entry.target.c_str(), MNT_DETACH);
          return false;
        }
      }
      return true;
    }
    const char* data = entry.data.empty() ? nullptr : entry.data.c_str();
    if (::mount(source.c_str(), entry.target.c_str(), MountPlan::fsTypeName(entry.type), flags,
                data) != 0) {
      if (entry.type == MountType::kProc && data != nullptr &&
          ::mount(source.c_str(), entry.target.c_str(), MountPlan::fsTypeName(entry.type), flags,
                  nullptr) == 0) {
        if (procDataFallback != nullptr) {
          *procDataFallback = true;
        }
        return true;
      }
      error = std::string("mount ") + MountPlan::fsTypeName(entry.type) + " on " + entry.target +
              " failed: " + std::strerror(errno);
      return false;
    }
    return true;
  }

  bool lockRootfsImage(const std::string& imagePath, std::string& error) {
    releaseRootfsImageLock();
    const int fd = ::open(imagePath.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
      error = "cannot open rootfs image " + imagePath + ": " + std::strerror(errno);
      return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
      ::close(fd);
      error = "rootfs image " + imagePath + " is not a regular file";
      return false;
    }
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
      const int lockErrno = errno;
      ::close(fd);
      error = "rootfs image " + imagePath + " is locked by another pockd instance: " +
              std::strerror(lockErrno);
      return false;
    }
    imageLockFd_ = fd;
    loopImageDev_ = info.st_dev;
    loopImageIno_ = info.st_ino;
    return true;
  }

  void releaseRootfsImageLock() {
    if (imageLockFd_ >= 0) {
      ::flock(imageLockFd_, LOCK_UN);
      ::close(imageLockFd_);
      imageLockFd_ = -1;
    }
    loopImageDev_ = 0;
    loopImageIno_ = 0;
  }

  bool recoverStaleRootfsState(std::string& error) {
    const std::string& mountPoint = config_.mount.mountPoint;
    if (isMountPointActive(mountPoint)) {
      std::fprintf(stderr, "pockd: recovering stale mount at %s from a previous run\n",
                   mountPoint.c_str());
      const int mountFd = ::open(mountPoint.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (mountFd >= 0) {
        ::syncfs(mountFd);
        ::close(mountFd);
      }
      for (int attempt = 0; attempt < kUnmountRetryAttempts; ++attempt) {
        if (::umount2(mountPoint.c_str(), 0) == 0 || errno == EINVAL || errno == ENOENT) {
          break;
        }
        if (errno != EBUSY) {
          break;
        }
        sleepMilliseconds(kUnmountRetryDelayMilliseconds);
      }
    }
    std::string staleDevice;
    for (int attempt = 0; attempt < kLoopAttachAttempts; ++attempt) {
      staleDevice.clear();
      if (!findLoopDeviceForImage(loopImageDev_, loopImageIno_, staleDevice)) {
        break;
      }
      std::fprintf(stderr, "pockd: detaching stale loop device %s for the rootfs image\n",
                   staleDevice.c_str());
      if (!detachLoopDeviceAt(staleDevice, loopImageDev_, loopImageIno_)) {
        break;
      }
      sleepMilliseconds(kLoopRetryBackoffMilliseconds);
    }
    if (isMountPointActive(mountPoint)) {
      error = "refusing to mount: " + mountPoint +
              " is still mounted, unmount it before starting the container";
      return false;
    }
    staleDevice.clear();
    if (findLoopDeviceForImage(loopImageDev_, loopImageIno_, staleDevice)) {
      error = "refusing to mount: loop device " + staleDevice +
              " still backs the rootfs image, detach it before starting the container";
      return false;
    }
    return true;
  }

  bool runRootfsCheck(const std::string& imagePath, std::string& error) {
    const std::string binary = locateE2fsck(config_.e2fsckPath);
    const FsckOutcome outcome = runE2fsck(binary, imagePath, config_.e2fsckTimeoutMs);
    fsckStatus_ = outcome.status;
    fsckMessage_ = shortFsckMessage(outcome.diagnostic.empty() ? outcome.output
                                                              : outcome.diagnostic);
    if (outcome.status == FsckStatus::kSkipped || outcome.status == FsckStatus::kRepaired) {
      std::fprintf(stderr, "pockd: rootfs check %s (%s)\n", fsckStatusName(outcome.status),
                   outcome.diagnostic.empty() ? "no diagnostic" : outcome.diagnostic.c_str());
    }
    if (outcome.status == FsckStatus::kFailed) {
      error = outcome.diagnostic.empty()
                  ? ("e2fsck -p refused the rootfs image " + imagePath)
                  : outcome.diagnostic;
      return false;
    }
    return true;
  }

  bool prepareRootfsImage(std::string& error) {
    const std::string& imagePath = config_.mount.rootfsPath;
    std::string warning;
    if (!checkHostFreeSpace(imagePath, error, warning)) {
      return false;
    }
    if (!warning.empty()) {
      std::fprintf(stderr, "pockd: warning %s\n", warning.c_str());
    }
    if (!lockRootfsImage(imagePath, error)) {
      return false;
    }
    if (!recoverStaleRootfsState(error)) {
      releaseRootfsImageLock();
      return false;
    }
    if (!runRootfsCheck(imagePath, error)) {
      releaseRootfsImageLock();
      return false;
    }
    return true;
  }

  bool mountHostScope(std::string& error) {
    for (const MountEntry& entry : entries_) {
      if (entry.scope != MountScope::kHost) {
        continue;
      }
      if (entry.createTarget && !ensureDirectory(entry.target, 0755)) {
        error = "cannot create " + entry.target;
        return false;
      }
      std::string source = entry.source;
      int loopFd = -1;
      if (MountPlan::requiresLoopDevice(entry.type)) {
        std::string device;
        bool directIo = false;
        if (!attachLoopDevice(entry.source, imageLockFd_, device, loopFd, directIo, error)) {
          return false;
        }
        loopDevice_ = device;
        directIoActive_ = directIo;
        source = device;
      }
      const bool mounted = applyMount(entry, source, error);
      if (loopFd >= 0) {
        if (!mounted) {
          ::ioctl(loopFd, LOOP_CLR_FD, 0);
        }
        ::close(loopFd);
      }
      if (!mounted) {
        loopDevice_.clear();
        loopImage_.clear();
        directIoActive_ = false;
        return false;
      }
      if (loopFd >= 0) {
        loopImage_ = entry.source;
      }
      hostMounted_.push_back(entry.target);
    }
    return true;
  }

  bool unmountOneTarget(const std::string& target) {
    const int mountFd = ::open(target.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (mountFd >= 0) {
      ::syncfs(mountFd);
      ::close(mountFd);
    }
    for (int attempt = 0; attempt < kUnmountRetryAttempts; ++attempt) {
      if (::umount2(target.c_str(), 0) == 0) {
        return true;
      }
      if (errno == EINVAL || errno == ENOENT) {
        return true;
      }
      if (errno != EBUSY) {
        break;
      }
      sleepMilliseconds(kUnmountRetryDelayMilliseconds);
    }
    const int lastErrno = errno;
    if (::umount2(target.c_str(), MNT_DETACH) == 0) {
      unmountDirty_ = true;
      std::fprintf(stderr, "pockd: %s needed a lazy unmount (%s)\n", target.c_str(),
                   std::strerror(lastErrno));
      return true;
    }
    unmountDirty_ = true;
    std::fprintf(stderr, "pockd: cannot unmount %s: %s\n", target.c_str(),
                 std::strerror(errno));
    return false;
  }

  void unmountHostScope() {
    for (std::size_t index = hostMounted_.size(); index > 0; --index) {
      unmountOneTarget(hostMounted_[index - 1]);
    }
    hostMounted_.clear();
    if (!loopDevice_.empty()) {
      detachLoopDeviceAt(loopDevice_, loopImageDev_, loopImageIno_);
      loopDevice_.clear();
      loopImage_.clear();
    }
    directIoActive_ = false;
    if (imageLockFd_ >= 0) {
      ::fsync(imageLockFd_);
      const std::string parent = parentDirectory(config_.mount.rootfsPath);
      const int parentFd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (parentFd >= 0) {
        ::fsync(parentFd);
        ::close(parentFd);
      }
    }
    releaseRootfsImageLock();
  }

  static bool readPipeLineTimed(int fd, std::size_t limit, int timeoutMilliseconds,
                                std::string& line, bool& timedOut) {
    line.clear();
    timedOut = false;
    struct timespec startTs {};
    ::clock_gettime(CLOCK_MONOTONIC, &startTs);
    const std::int64_t deadlineMs =
        static_cast<std::int64_t>(startTs.tv_sec) * 1000 + startTs.tv_nsec / 1000000 +
        timeoutMilliseconds;
    while (line.size() < limit) {
      struct timespec nowTs {};
      ::clock_gettime(CLOCK_MONOTONIC, &nowTs);
      const std::int64_t nowMs =
          static_cast<std::int64_t>(nowTs.tv_sec) * 1000 + nowTs.tv_nsec / 1000000;
      const std::int64_t remaining = deadlineMs - nowMs;
      if (remaining <= 0) {
        timedOut = true;
        return false;
      }
      struct pollfd entry {};
      entry.fd = fd;
      entry.events = POLLIN;
      const int ready = ::poll(&entry, 1, static_cast<int>(remaining));
      if (ready < 0) {
        if (errno == EINTR) {
          continue;
        }
        return false;
      }
      if (ready == 0) {
        timedOut = true;
        return false;
      }
      char byte = 0;
      const ssize_t chunk = ::read(fd, &byte, 1);
      if (chunk < 0) {
        if (errno == EINTR) {
          continue;
        }
        break;
      }
      if (chunk == 0 || byte == '\n') {
        break;
      }
      line.push_back(byte);
    }
    return true;
  }

  static void reportLine(int fd, const std::string& message) {
    const std::string line = message + "\n";
    writeAllFd(fd, line);
  }

  bool spawnContainerInit(std::string& error) {
    int pidPipe[2] = {-1, -1};
    int readyPipe[2] = {-1, -1};
    if (!createCloseOnExecPipe(pidPipe)) {
      error = std::string("pipe failed: ") + std::strerror(errno);
      return false;
    }
    if (!createCloseOnExecPipe(readyPipe)) {
      error = std::string("pipe failed: ") + std::strerror(errno);
      ::close(pidPipe[0]);
      ::close(pidPipe[1]);
      return false;
    }

    const pid_t supervisor = ::fork();
    if (supervisor < 0) {
      error = std::string("fork failed: ") + std::strerror(errno);
      ::close(pidPipe[0]);
      ::close(pidPipe[1]);
      ::close(readyPipe[0]);
      ::close(readyPipe[1]);
      return false;
    }
    if (supervisor == 0) {
      ::close(pidPipe[0]);
      ::close(readyPipe[0]);
      runSupervisor(pidPipe[1], readyPipe[1]);
      ::_exit(127);
    }

    ::close(pidPipe[1]);
    ::close(readyPipe[1]);
    supervisorPid_ = supervisor;

    std::string pidLine;
    bool pidTimedOut = false;
    readPipeLineTimed(pidPipe[0], 64, kContainerInitTimeoutMilliseconds, pidLine, pidTimedOut);
    ::close(pidPipe[0]);
    std::string readyLine;
    bool readyTimedOut = false;
    if (!pidTimedOut) {
      readPipeLineTimed(readyPipe[0], 512, kContainerInitTimeoutMilliseconds, readyLine,
                        readyTimedOut);
    }
    ::close(readyPipe[0]);

    const pid_t reported = pidLine.empty()
                               ? -1
                               : static_cast<pid_t>(std::strtol(pidLine.c_str(), nullptr, 10));
    if (pidTimedOut || readyTimedOut) {
      error = "container init timed out";
      abandonContainer(reported, supervisor);
      return false;
    }
    const bool ready = readyLine.rfind("ready", 0) == 0;
    if (!ready || reported <= 0) {
      error = ready ? "container init reported an invalid pid"
                    : (readyLine.empty() ? "container init did not report readiness" : readyLine);
      abandonContainer(reported, supervisor);
      return false;
    }
    containerPid_ = reported;
    pivoted_ = readyLine.find("pivot_root") != std::string::npos;
    hidepidActive_ = readyLine.find("hidepid") != std::string::npos;
    return true;
  }

  void abandonContainer(pid_t containerPid, pid_t supervisor) {
    if (containerPid > 0) {
      ::kill(containerPid, SIGKILL);
    }
    if (supervisor > 0) {
      ::kill(supervisor, SIGKILL);
      int status = 0;
      while (::waitpid(supervisor, &status, 0) < 0 && errno == EINTR) {
      }
    }
    supervisorPid_ = -1;
    containerPid_ = -1;
    pivoted_ = false;
  }

  void runSupervisor(int pidWriteFd, int readyWriteFd) {
    setProcessName("pockd-sup");
    resetChildSignalDispositions();
    closeDescriptorsAbove(STDERR_FILENO, pidWriteFd, readyWriteFd);
    int activeFlags = 0;
    std::string unshareError;
    if (!unshareSupportedNamespaces(config_.allowDegradedNamespaces, activeFlags, unshareError)) {
      reportLine(readyWriteFd, unshareError);
      ::_exit(1);
    }
    const bool hasUtsNamespace = (activeFlags & CLONE_NEWUTS) != 0;
    const bool hasPidNamespace = (activeFlags & CLONE_NEWPID) != 0;
    const pid_t init = ::fork();
    if (init < 0) {
      reportLine(readyWriteFd,
                 std::string("fork of container init failed: ") + std::strerror(errno));
      ::_exit(1);
    }
    if (init == 0) {
      ::close(pidWriteFd);
      runContainerInit(readyWriteFd, hasUtsNamespace, hasPidNamespace);
      ::_exit(1);
    }
    char line[32] = {0};
    const int length = std::snprintf(line, sizeof(line), "%d\n", static_cast<int>(init));
    if (length > 0) {
      writeAllFd(pidWriteFd, line, static_cast<std::size_t>(length));
    }
    ::close(pidWriteFd);
    ::close(readyWriteFd);
    int status = 0;
    while (::waitpid(init, &status, 0) < 0) {
      if (errno != EINTR) {
        ::_exit(1);
      }
    }
    if (WIFEXITED(status)) {
      ::_exit(WEXITSTATUS(status));
    }
    ::_exit(0);
  }

  bool validateContainerMountTarget(const MountEntry& entry, int mountFd, dev_t rootfsDevice,
                                    int devFd, dev_t devDevice, std::string& error) {
    const std::string& mountPoint = config_.mount.mountPoint;
    if (entry.target == mountPoint) {
      return true;
    }
    if (entry.target.size() <= mountPoint.size() ||
        entry.target.compare(0, mountPoint.size(), mountPoint) != 0 ||
        entry.target[mountPoint.size()] != '/') {
      error = "mount target " + entry.target + " escapes the rootfs";
      return false;
    }
    const std::string relative = entry.target.substr(mountPoint.size() + 1);
    int baseFd = mountFd;
    dev_t expectedDevice = rootfsDevice;
    std::string subPath = relative;
    if (devFd >= 0 && relative.size() > 4 && relative.compare(0, 4, "dev/") == 0) {
      baseFd = devFd;
      expectedDevice = devDevice;
      subPath = relative.substr(4);
    }
    int targetFd = -1;
    bool missingDir = false;
    if (!openSubtreeNoFollow(baseFd, subPath, entry.createTarget, false, 0, 0, targetFd,
                             missingDir, true, expectedDevice)) {
      error = "refusing to traverse mount target " + entry.target;
      return false;
    }
    if (targetFd < 0 || missingDir) {
      error = "mount target " + entry.target + " does not exist";
      return false;
    }
    if (targetFd != baseFd) {
      ::close(targetFd);
    }
    return true;
  }

  void runContainerInit(int readyWriteFd, bool hasUtsNamespace, bool hasPidNamespace) {
    setProcessName("pockd-init");
    resetChildSignalDispositions();
    closeDescriptorsAbove(STDERR_FILENO, readyWriteFd);
    applyOomScoreAdjust(kContainerInitOomScoreAdjust);
    if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
      reportLine(readyWriteFd, std::string("make root private failed: ") + std::strerror(errno));
      ::_exit(1);
    }
    int mountFd = -1;
    dev_t rootfsDevice = 0;
    std::string rootfsError;
    if (!openRootfsRoot(mountFd, rootfsDevice, rootfsError)) {
      reportLine(readyWriteFd, rootfsError);
      ::_exit(1);
    }
    int devFd = -1;
    dev_t devDevice = 0;
    bool hidepidApplied = false;
    for (const MountEntry& entry : entries_) {
      if (entry.scope != MountScope::kContainer) {
        continue;
      }
      std::string targetError;
      if (!validateContainerMountTarget(entry, mountFd, rootfsDevice, devFd, devDevice,
                                        targetError)) {
        if (entry.optional) {
          continue;
        }
        if (devFd >= 0) {
          ::close(devFd);
        }
        ::close(mountFd);
        reportLine(readyWriteFd, targetError);
        ::_exit(1);
      }
      struct stat sourceInfo {};
      if (MountPlan::isBindType(entry.type) && ::stat(entry.source.c_str(), &sourceInfo) != 0) {
        if (entry.optional) {
          continue;
        }
        if (devFd >= 0) {
          ::close(devFd);
        }
        ::close(mountFd);
        reportLine(readyWriteFd, "missing bind source " + entry.source);
        ::_exit(1);
      }
      std::string mountError;
      bool procFallback = false;
      if (!applyMount(entry, entry.source, mountError, &procFallback)) {
        if (entry.optional) {
          continue;
        }
        if (devFd >= 0) {
          ::close(devFd);
        }
        ::close(mountFd);
        reportLine(readyWriteFd, mountError);
        ::_exit(1);
      }
      if (entry.type == MountType::kProc && entry.data.find("hidepid") != std::string::npos &&
          !procFallback) {
        hidepidApplied = true;
      }
      if (entry.label == "dev") {
        const int openedDev =
            ::openat(mountFd, "dev", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        struct stat devInfo {};
        if (openedDev < 0 || ::fstat(openedDev, &devInfo) != 0 || !S_ISDIR(devInfo.st_mode)) {
          if (openedDev >= 0) {
            ::close(openedDev);
          }
          if (devFd >= 0) {
            ::close(devFd);
          }
          ::close(mountFd);
          reportLine(readyWriteFd, "cannot inspect mounted /dev tmpfs");
          ::_exit(1);
        }
        if (devFd >= 0) {
          ::close(devFd);
        }
        devFd = openedDev;
        devDevice = devInfo.st_dev;
      }
    }
    if (devFd >= 0) {
      ::close(devFd);
    }
    ::close(mountFd);
    std::string devError;
    if (!populatePrivateDev(config_.mount.mountPoint, devError)) {
      reportLine(readyWriteFd, devError);
      ::_exit(1);
    }
    maskSensitiveProcPaths(config_.mount.mountPoint);
    if (hasUtsNamespace && !config_.hostname.empty()) {
      if (::sethostname(config_.hostname.c_str(), config_.hostname.size()) != 0) {
        std::fprintf(stderr, "pockd: sethostname(%s) failed: %s\n",
                     config_.hostname.c_str(), std::strerror(errno));
      }
    }
    bool pivoted = false;
    std::string rootError;
    if (!pivotIntoRoot(config_.mount.mountPoint, config_.allowChrootFallback, pivoted, rootError)) {
      reportLine(readyWriteFd, rootError);
      ::_exit(1);
    }
    std::string capabilityError;
    if (!applyCapabilityLockdown(activeAllowSudo_, readLastCapability(), hasPidNamespace, true,
                                 capabilityError)) {
      reportLine(readyWriteFd, capabilityError);
      ::_exit(1);
    }
    struct sigaction action {};
    action.sa_handler = containerInitSignalHandler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    ::sigaction(SIGTERM, &action, nullptr);
    ::sigaction(SIGINT, &action, nullptr);
    struct sigaction chldAction {};
    chldAction.sa_handler = containerInitChldHandler;
    sigemptyset(&chldAction.sa_mask);
    chldAction.sa_flags = 0;
    ::sigaction(SIGCHLD, &chldAction, nullptr);
    std::string readyPayload = pivoted ? "ready pivot_root" : "ready chroot";
    if (hidepidApplied) {
      readyPayload.append(" hidepid");
    }
    reportLine(readyWriteFd, readyPayload);
    ::close(readyWriteFd);
    while (gContainerInitStop == 0) {
      int status = 0;
      const pid_t reaped = ::waitpid(-1, &status, 0);
      if (reaped > 0) {
        continue;
      }
      if (errno == EINTR) {
        continue;
      }
      if (errno == ECHILD) {
        ::pause();
      }
    }
    ::_exit(0);
  }
#endif

  RuntimeConfig config_;
  std::vector<MountEntry> entries_;
  std::vector<std::string> hostMounted_;
  std::string loopDevice_;
  std::string loopImage_;
#ifdef __linux__
  int imageLockFd_ = -1;
  dev_t loopImageDev_ = 0;
  ino_t loopImageIno_ = 0;
  dev_t mntNsDev_ = 0;
  ino_t mntNsIno_ = 0;
  bool hasMntNs_ = false;
#endif
  bool directIoActive_ = false;
  bool unmountDirty_ = false;
  FsckStatus fsckStatus_ = FsckStatus::kNone;
  std::string fsckMessage_;
  std::int64_t cachedRootfsTotal_ = -1;
  std::int64_t cachedRootfsUsed_ = -1;
  std::int64_t cachedRootfsFree_ = -1;
  bool pidNsActive_ = false;
  bool ipcNsActive_ = false;
  bool utsNsActive_ = false;
  bool hidepidActive_ = false;
  pid_t containerPid_ = -1;
  pid_t supervisorPid_ = -1;
  bool pivoted_ = false;
  bool activeAllowSudo_ = true;
  std::time_t startedAt_ = 0;
  std::int64_t startedMonotonicMs_ = 0;
};

}

#endif
