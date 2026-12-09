// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_CONTAINER_RUNTIME_H
#define POCKD_CONTAINER_RUNTIME_H

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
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

inline volatile sig_atomic_t gContainerInitStop = 0;

inline void containerInitSignalHandler(int signalNumber) {
  (void)signalNumber;
  gContainerInitStop = 1;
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

inline bool writeFileAtomicInDir(int dirFd, const std::string& name, std::string_view content,
                                 mode_t mode, bool setOwnership = false, uid_t uid = 0,
                                 gid_t gid = 0) {
  if (dirFd < 0 || name.empty() || name.find('/') != std::string::npos || name == "." ||
      name == "..") {
    errno = EINVAL;
    return false;
  }
  struct stat existing {};
  if (::fstatat(dirFd, name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0) {
    if (S_ISLNK(existing.st_mode) || !S_ISREG(existing.st_mode)) {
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
      (S_ISLNK(existing.st_mode) || !S_ISREG(existing.st_mode))) {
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

inline void closeDescriptorsAbove(int highestKept) {
  if (highestKept < 0) {
    highestKept = -1;
  }
#if defined(__linux__) && defined(SYS_close_range)
  if (::syscall(SYS_close_range, static_cast<unsigned int>(highestKept + 1), ~0U, 0) == 0) {
    return;
  }
#endif
#ifdef __linux__
  DIR* directory = ::opendir("/proc/self/fd");
  if (directory != nullptr) {
    const int directoryFd = ::dirfd(directory);
    std::vector<int> victims;
    const struct dirent* entry = nullptr;
    while ((entry = ::readdir(directory)) != nullptr) {
      char* end = nullptr;
      const long value = std::strtol(entry->d_name, &end, 10);
      if (end == nullptr || *end != '\0') {
        continue;
      }
      const int candidate = static_cast<int>(value);
      if (candidate > highestKept && candidate != directoryFd) {
        victims.push_back(candidate);
      }
    }
    ::closedir(directory);
    for (const int victim : victims) {
      ::close(victim);
    }
    return;
  }
#endif
  long limit = ::sysconf(_SC_OPEN_MAX);
  if (limit < 0 || limit > 4096) {
    limit = 4096;
  }
  for (long candidate = highestKept + 1; candidate < limit; ++candidate) {
    ::close(static_cast<int>(candidate));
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

  bool syncDns(std::string& error, const std::vector<std::string>& extraServers = {}) {
    const std::string path = resolvConfPath();
    if (path.empty()) {
      return true;
    }
    if (!ensureDirectory(parentDirectory(path), 0755)) {
      error = "cannot create directory for " + path;
      return false;
    }
    std::vector<std::string> candidates;
    for (const std::string& server : extraServers) {
      if (DnsSync::isValidAddress(server)) {
        candidates.push_back(server);
      }
    }
    for (const std::string& server : dnsCandidates()) {
      candidates.push_back(server);
    }
    if (!extraServers.empty()) {
      candidates.emplace_back(DnsSync::kFallbackPrimary);
      candidates.emplace_back(DnsSync::kFallbackSecondary);
    }
    if (!writeFileAtomic(path, DnsSync::formatResolvConf(candidates), 0644)) {
      error = "cannot write " + path + ": " + std::strerror(errno);
      return false;
    }
    return true;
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

  bool syncContext(const std::string& content, std::string& error) {
    const std::string homeRoot = contextHomeRoot();
    if (homeRoot.empty()) {
      return true;
    }
    if (!ensureDirectory(homeRoot, 0755)) {
      error = "cannot access home directory " + homeRoot;
      return false;
    }
    const int homeFd = ::open(homeRoot.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (homeFd < 0) {
      error = "refusing to follow symlink home directory " + homeRoot;
      return false;
    }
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
                               parentFd, missingDir)) {
        ::close(homeFd);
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
            ::close(homeFd);
            error = "refusing to overwrite non-regular context target " + plan.relative;
            return false;
          }
          plan.existed = true;
          if (!readBoundedFileAt(parentFd, plan.fileName.c_str(), plan.relative,
                                 kMaxExistingContextBytes, existing, error)) {
            if (parentFd != homeFd) {
              ::close(parentFd);
            }
            ::close(homeFd);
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
                               ownerUid, ownerGid, parentFd, missingDir) ||
          parentFd < 0) {
        ::close(homeFd);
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
        ::close(homeFd);
        error = "cannot write " + plan.relative + ": " + std::strerror(savedErrno);
        return false;
      }
    }
    ::close(homeFd);
    return true;
  }

  bool start(std::string& error) {
    if (config_.hostPtyMode) {
      startedAt_ = std::time(nullptr);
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
    if (!mountHostScope(error)) {
      unmountHostScope();
      return false;
    }
    if (!spawnContainerInit(error)) {
      unmountHostScope();
      return false;
    }
    std::string dnsError;
    if (!syncDns(dnsError)) {
      std::fprintf(stderr, "pockd: dns sync warning %s\n", dnsError.c_str());
    }
    startedAt_ = std::time(nullptr);
    return true;
#endif
  }

  void stop() {
#ifdef __linux__
    if (!config_.hostPtyMode) {
      reapSupervisor();
      if (containerPid_ > 0) {
        signalContainerProcesses(containerPid_, supervisorPid_, SIGTERM);
        for (int attempt = 0; attempt < 30; ++attempt) {
          if (::kill(containerPid_, 0) != 0 &&
              findContainerProcesses(containerPid_, supervisorPid_).empty()) {
            break;
          }
          sleepMilliseconds(100);
        }
        signalContainerProcesses(containerPid_, supervisorPid_, SIGKILL);
        containerPid_ = -1;
      }
      if (supervisorPid_ > 0) {
        int status = 0;
        while (::waitpid(supervisorPid_, &status, 0) < 0 && errno == EINTR) {
        }
        supervisorPid_ = -1;
      }
      pivoted_ = false;
      unmountHostScope();
    }
#endif
    if (!config_.hostPtyMode) {
      startedAt_ = 0;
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

 private:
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
                                  bool& missingDir) {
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

  void reapSupervisor() {
    if (supervisorPid_ <= 0) {
      return;
    }
    int status = 0;
    const pid_t result = ::waitpid(supervisorPid_, &status, WNOHANG);
    if (result == supervisorPid_ || (result < 0 && errno == ECHILD)) {
      supervisorPid_ = -1;
      containerPid_ = -1;
      pivoted_ = false;
    }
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

  static bool isAllowedSudoCapability(int capability) {
    switch (capability) {
      case CAP_CHOWN:
      case CAP_DAC_OVERRIDE:
      case CAP_FOWNER:
      case CAP_FSETID:
      case CAP_SETUID:
      case CAP_SETGID:
      case CAP_KILL:
        return true;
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

  static void dropBoundingCapabilities(bool allowSudo, int lastCap) {
    for (int capability = 0; capability <= lastCap; ++capability) {
      if (allowSudo && isAllowedSudoCapability(capability)) {
        continue;
      }
      ::prctl(PR_CAPBSET_DROP, capability, 0, 0, 0);
    }
    if (!allowSudo) {
#ifndef PR_SET_NO_NEW_PRIVS
      constexpr int kPrSetNoNewPrivs = 38;
      ::prctl(kPrSetNoNewPrivs, 1, 0, 0, 0);
#else
      ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
#endif
    }
  }

  static void maskSensitiveProcPaths(const std::string& mountPoint) {
    const std::string devNull = MountPlan::joinPath(mountPoint, "dev/null");
    static const char* const kMaskedFiles[] = {
        "proc/sysrq-trigger", "proc/kcore",      "proc/kmsg",
        "proc/sched_debug",   "proc/timer_list", "proc/latency_stats",
    };
    for (const char* relative : kMaskedFiles) {
      const std::string target = MountPlan::joinPath(mountPoint, relative);
      struct stat info {};
      if (::stat(target.c_str(), &info) == 0 && S_ISREG(info.st_mode)) {
        ::mount(devNull.c_str(), target.c_str(), nullptr, MS_BIND, nullptr);
      }
    }
    const std::string procSys = MountPlan::joinPath(mountPoint, "proc/sys");
    struct stat sysInfo {};
    if (::stat(procSys.c_str(), &sysInfo) == 0 && S_ISDIR(sysInfo.st_mode)) {
      if (::mount(procSys.c_str(), procSys.c_str(), nullptr, MS_BIND | MS_REC, nullptr) == 0) {
        ::mount(nullptr, procSys.c_str(), nullptr, MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr);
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
    ssize_t received = 0;
    while ((received = ::recvmsg(socketFd, &message, 0)) < 0) {
      if (errno != EINTR) {
        return false;
      }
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
    slave = static_cast<int>(::ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY));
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
      dropBoundingCapabilities(allowSudo, lastCap);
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
      ::close(pipeFds[0]);
      if (!enterPreparedNamespaces(nsPaths)) {
        ::_exit(125);
      }
      if (!pivoted && (::chroot(mountPoint.c_str()) != 0 || ::chdir("/") != 0)) {
        ::_exit(125);
      }
      dropBoundingCapabilities(allowSudo, lastCap);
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
    const std::int64_t startMs = []() -> std::int64_t {
      struct timespec now {};
      ::clock_gettime(CLOCK_MONOTONIC, &now);
      return static_cast<std::int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
    }();
    bool eof = false;
    while (!eof) {
      struct timespec now {};
      ::clock_gettime(CLOCK_MONOTONIC, &now);
      const std::int64_t elapsed =
          static_cast<std::int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000 - startMs;
      const int remaining = static_cast<int>(timeoutMs - elapsed);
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
    while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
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

  static std::vector<pid_t> findContainerProcesses(pid_t targetPid, pid_t supervisorPid) {
    std::vector<pid_t> victims;
    struct stat targetMnt {};
    struct stat selfMnt {};
    if (!readNamespaceIdentity(targetPid, "mnt", targetMnt) ||
        !readNamespaceIdentity(0, "mnt", selfMnt) || sameNamespace(targetMnt, selfMnt)) {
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
      if (candidate == selfPid || candidate == supervisorPid) {
        continue;
      }
      struct stat candidateMnt {};
      if (readNamespaceIdentity(candidate, "mnt", candidateMnt) &&
          sameNamespace(candidateMnt, targetMnt)) {
        victims.push_back(candidate);
      }
    }
    ::closedir(directory);
    return victims;
  }

  static void signalContainerProcesses(pid_t targetPid, pid_t supervisorPid, int signalNumber) {
    const std::vector<pid_t> victims = findContainerProcesses(targetPid, supervisorPid);
    bool signaledTarget = false;
    for (const pid_t victim : victims) {
      if (victim == targetPid) {
        signaledTarget = true;
      }
      ::kill(victim, signalNumber);
    }
    if (!signaledTarget && targetPid > 0) {
      ::kill(targetPid, signalNumber);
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

  static bool attachLoopDeviceOnce(const std::string& imagePath, int imageFd,
                                   std::string& devicePath, int& loopFd, bool& retryable,
                                   std::string& error) {
    retryable = false;
    loopFd = -1;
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
    if (::ioctl(candidateFd, LOOP_SET_FD, imageFd) != 0) {
      retryable = errno == EBUSY;
      error = "LOOP_SET_FD failed on " + device + ": " + std::strerror(errno);
      ::close(candidateFd);
      return false;
    }
    struct loop_info64 status {};
    status.lo_flags = LO_FLAGS_AUTOCLEAR;
    std::snprintf(reinterpret_cast<char*>(status.lo_file_name), LO_NAME_SIZE, "%s",
                  imagePath.c_str());
    if (::ioctl(candidateFd, LOOP_SET_STATUS64, &status) != 0) {
      error = "LOOP_SET_STATUS64 failed on " + device + ": " + std::strerror(errno);
      ::ioctl(candidateFd, LOOP_CLR_FD, 0);
      ::close(candidateFd);
      return false;
    }
    devicePath = device;
    loopFd = candidateFd;
    return true;
  }

  static bool attachLoopDevice(const std::string& imagePath, std::string& devicePath, int& loopFd,
                               std::string& error) {
    const int imageFd = ::open(imagePath.c_str(), O_RDWR | O_CLOEXEC);
    if (imageFd < 0) {
      error = "cannot open rootfs image " + imagePath + ": " + std::strerror(errno);
      return false;
    }
    bool attached = false;
    for (int attempt = 0; attempt < kLoopAttachAttempts; ++attempt) {
      bool retryable = false;
      if (attachLoopDeviceOnce(imagePath, imageFd, devicePath, loopFd, retryable, error)) {
        attached = true;
        break;
      }
      if (!retryable) {
        break;
      }
      sleepMilliseconds(kLoopRetryBackoffMilliseconds * (attempt + 1));
    }
    ::close(imageFd);
    return attached;
  }

  static void detachLoopDevice(const std::string& devicePath, const std::string& imagePath) {
    if (devicePath.empty()) {
      return;
    }
    const int loopFd = ::open(devicePath.c_str(), O_RDWR | O_CLOEXEC);
    if (loopFd < 0) {
      return;
    }
    struct loop_info64 status {};
    const std::size_t compareLen =
        imagePath.size() < static_cast<std::size_t>(LO_NAME_SIZE - 1)
            ? imagePath.size()
            : static_cast<std::size_t>(LO_NAME_SIZE - 1);
    const char* loName = reinterpret_cast<const char*>(status.lo_file_name);
    const bool ours = ::ioctl(loopFd, LOOP_GET_STATUS64, &status) == 0 &&
                      std::strncmp(loName, imagePath.c_str(), compareLen) == 0 &&
                      loName[compareLen] == '\0';
    if (ours) {
      ::ioctl(loopFd, LOOP_CLR_FD, 0);
    }
    ::close(loopFd);
  }

  static bool applyMount(const MountEntry& entry, const std::string& source, std::string& error) {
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
        ::mount(nullptr, entry.target.c_str(), nullptr, MS_REMOUNT | bindFlags | flags, nullptr);
      }
      return true;
    }
    const char* data = entry.data.empty() ? nullptr : entry.data.c_str();
    if (::mount(source.c_str(), entry.target.c_str(), MountPlan::fsTypeName(entry.type), flags,
                data) != 0) {
      if (entry.type == MountType::kProc && data != nullptr &&
          ::mount(source.c_str(), entry.target.c_str(), MountPlan::fsTypeName(entry.type), flags,
                  nullptr) == 0) {
        return true;
      }
      error = std::string("mount ") + MountPlan::fsTypeName(entry.type) + " on " + entry.target +
              " failed: " + std::strerror(errno);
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
        if (!attachLoopDevice(entry.source, device, loopFd, error)) {
          return false;
        }
        loopDevice_ = device;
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
        return false;
      }
      if (loopFd >= 0) {
        loopImage_ = entry.source;
      }
      hostMounted_.push_back(entry.target);
    }
    return true;
  }

  void unmountHostScope() {
    for (std::size_t index = hostMounted_.size(); index > 0; --index) {
      const std::string& target = hostMounted_[index - 1];
      if (::umount2(target.c_str(), 0) != 0) {
        ::umount2(target.c_str(), MNT_DETACH);
      }
    }
    hostMounted_.clear();
    if (!loopDevice_.empty()) {
      detachLoopDevice(loopDevice_, loopImage_);
      loopDevice_.clear();
      loopImage_.clear();
    }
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
    int activeFlags = 0;
    std::string unshareError;
    if (!unshareSupportedNamespaces(config_.allowDegradedNamespaces, activeFlags, unshareError)) {
      reportLine(readyWriteFd, unshareError);
      ::_exit(1);
    }
    const bool hasUtsNamespace = (activeFlags & CLONE_NEWUTS) != 0;
    const pid_t init = ::fork();
    if (init < 0) {
      reportLine(readyWriteFd,
                 std::string("fork of container init failed: ") + std::strerror(errno));
      ::_exit(1);
    }
    if (init == 0) {
      ::close(pidWriteFd);
      runContainerInit(readyWriteFd, hasUtsNamespace);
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

  void runContainerInit(int readyWriteFd, bool hasUtsNamespace) {
    if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
      reportLine(readyWriteFd, std::string("make root private failed: ") + std::strerror(errno));
      ::_exit(1);
    }
    for (const MountEntry& entry : entries_) {
      if (entry.scope != MountScope::kContainer) {
        continue;
      }
      if (entry.createTarget && !ensureDirectory(entry.target, 0755)) {
        if (entry.optional) {
          continue;
        }
        reportLine(readyWriteFd, "cannot create " + entry.target);
        ::_exit(1);
      }
      struct stat sourceInfo {};
      if (MountPlan::isBindType(entry.type) && ::stat(entry.source.c_str(), &sourceInfo) != 0) {
        if (entry.optional) {
          continue;
        }
        reportLine(readyWriteFd, "missing bind source " + entry.source);
        ::_exit(1);
      }
      std::string mountError;
      if (!applyMount(entry, entry.source, mountError)) {
        if (entry.optional) {
          continue;
        }
        reportLine(readyWriteFd, mountError);
        ::_exit(1);
      }
    }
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
    dropBoundingCapabilities(activeAllowSudo_, readLastCapability());
    struct sigaction action {};
    action.sa_handler = containerInitSignalHandler;
    sigemptyset(&action.sa_mask);
    ::sigaction(SIGTERM, &action, nullptr);
    ::sigaction(SIGINT, &action, nullptr);
    ::signal(SIGPIPE, SIG_IGN);
    reportLine(readyWriteFd, pivoted ? "ready pivot_root" : "ready chroot");
    ::close(readyWriteFd);
    while (gContainerInitStop == 0) {
      int status = 0;
      if (::waitpid(-1, &status, WNOHANG) > 0) {
        continue;
      }
      sleepMilliseconds(200);
    }
    ::_exit(0);
  }
#endif

  RuntimeConfig config_;
  std::vector<MountEntry> entries_;
  std::vector<std::string> hostMounted_;
  std::string loopDevice_;
  std::string loopImage_;
  pid_t containerPid_ = -1;
  pid_t supervisorPid_ = -1;
  bool pivoted_ = false;
  bool activeAllowSudo_ = true;
  std::time_t startedAt_ = 0;
};

}

#endif
