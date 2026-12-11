// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_LOG_SINK_H
#define POCKD_LOG_SINK_H

#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>

#include "ContainerRuntime.h"
#include "UniqueFd.h"

namespace pockd {

[[nodiscard]] inline bool isSameOrAncestorPath(const std::string& directory,
                                               const std::string& path) {
  if (directory.empty() || path.empty()) {
    return false;
  }
  std::string base = directory;
  while (base.size() > 1 && base.back() == '/') {
    base.pop_back();
  }
  if (path == base) {
    return true;
  }
  if (base == "/") {
    return path.size() > 1 && path.front() == '/';
  }
  return path.size() > base.size() && path.compare(0, base.size(), base) == 0 &&
         path[base.size()] == '/';
}

[[nodiscard]] inline std::string canonicalLogPath(const std::string& path) {
  if (path.empty() || path.front() != '/') {
    return path;
  }
  char resolved[PATH_MAX];
  std::string head = path;
  std::string tail;
  while (true) {
    if (::realpath(head.c_str(), resolved) != nullptr) {
      std::string base(resolved);
      while (base.size() > 1 && base.back() == '/') {
        base.pop_back();
      }
      if (tail.empty()) {
        return base;
      }
      return base == "/" ? base + tail : base + "/" + tail;
    }
    const std::size_t slash = head.find_last_of('/');
    if (slash == std::string::npos || head == "/") {
      return path;
    }
    const std::string leaf = head.substr(slash + 1);
    head = slash == 0 ? std::string("/") : head.substr(0, slash);
    if (leaf.empty() || leaf == ".") {
      continue;
    }
    tail = tail.empty() ? leaf : leaf + "/" + tail;
  }
}

class LogSink {
 public:
  static constexpr std::size_t kMinMaxBytes = 65536u;
  static constexpr std::size_t kMaxMaxBytes = 16777216u;
  static constexpr std::size_t kDefaultMaxBytes = 1048576u;
  static constexpr int kDefaultKeep = 1;
  static constexpr int kMaxKeep = 3;
  static constexpr std::int64_t kRotateIntervalMs = 60000;

  LogSink() = default;
  ~LogSink() = default;

  LogSink(const LogSink&) = delete;
  LogSink& operator=(const LogSink&) = delete;

  [[nodiscard]] static std::size_t clampMaxBytes(std::size_t requested) {
    if (requested == 0) {
      return 0;
    }
    if (requested < kMinMaxBytes) {
      return kMinMaxBytes;
    }
    if (requested > kMaxMaxBytes) {
      return kMaxMaxBytes;
    }
    return requested;
  }

  [[nodiscard]] static int clampKeep(int requested) {
    if (requested < 1) {
      return 1;
    }
    if (requested > kMaxKeep) {
      return kMaxKeep;
    }
    return requested;
  }

  [[nodiscard]] static bool pathCollides(const std::string& logPath,
                                         const std::string& runtimeHostPath,
                                         const std::string& tokenFilePath,
                                         const std::string& rootfsPath, std::string& reason) {
    const std::string log = canonicalLogPath(logPath);
    const std::string runtime = canonicalLogPath(runtimeHostPath);
    const std::string token = canonicalLogPath(tokenFilePath);
    const std::string rootfs = canonicalLogPath(rootfsPath);
    if (isSameOrAncestorPath(runtime, log)) {
      reason = "the bridge runtime directory " + runtimeHostPath +
               " must not contain the log file " + logPath;
      return true;
    }
    if (!token.empty() && log == token) {
      reason = "the log file " + logPath + " must not be the token file";
      return true;
    }
    if (!rootfs.empty() && (log == rootfs || isSameOrAncestorPath(rootfs, log))) {
      reason = "the log file " + logPath + " must not be inside the rootfs " + rootfsPath;
      return true;
    }
    return false;
  }

  [[nodiscard]] bool open(const std::string& path, std::size_t maxBytes, int keep,
                          std::string& error) {
    if (path.empty() || path.front() != '/') {
      error = "the log file path must be absolute";
      return false;
    }
    const std::size_t cap = clampMaxBytes(maxBytes);
    const int bounded = clampKeep(keep);
    UniqueFd fd(openAppendOnly(path));
    if (!fd.valid()) {
      error = "cannot open the log file " + path + ": " + std::strerror(errno);
      return false;
    }
    if (!inspectAndSecure(fd.get(), path, error)) {
      return false;
    }
    if (exceedsDiskBound(fd.get(), cap, bounded)) {
      fd.reset();
      ::unlink(path.c_str());
      fd.reset(openAppendOnly(path));
      if (!fd.valid()) {
        error = "cannot reopen the log file " + path + ": " + std::strerror(errno);
        return false;
      }
      if (!inspectAndSecure(fd.get(), path, error)) {
        return false;
      }
    }
    UniqueFd savedOut(::fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, STDERR_FILENO + 1));
    if (::dup2(fd.get(), STDOUT_FILENO) < 0) {
      error = "cannot redirect diagnostics to " + path + ": " + std::strerror(errno);
      return false;
    }
    if (::dup2(fd.get(), STDERR_FILENO) < 0) {
      error = "cannot redirect diagnostics to " + path + ": " + std::strerror(errno);
      if (savedOut.valid()) {
        ::dup2(savedOut.get(), STDOUT_FILENO);
      }
      return false;
    }
    savedOut.reset();
    fd_ = std::move(fd);
    path_ = path;
    maxBytes_ = cap;
    keep_ = bounded;
    lastCheckMs_ = 0;
    useLineBuffering();
    pruneOversizedGenerations();
    return true;
  }

  [[nodiscard]] bool maybeRotate(bool force = false) {
    if (!fd_.valid() || maxBytes_ == 0) {
      return false;
    }
    const std::int64_t now = monotonicMillisecondsNow();
    if (!force && lastCheckMs_ != 0 && now - lastCheckMs_ < kRotateIntervalMs) {
      return false;
    }
    lastCheckMs_ = now == 0 ? 1 : now;
    struct stat info {};
    if (::fstat(fd_.get(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
      return false;
    }
    if (static_cast<std::uintmax_t>(info.st_size) < static_cast<std::uintmax_t>(maxBytes_)) {
      return false;
    }
    return rotate();
  }

  void close() { fd_.reset(); }

  [[nodiscard]] bool isOpen() const { return fd_.valid(); }
  [[nodiscard]] int descriptor() const { return fd_.get(); }
  [[nodiscard]] const std::string& path() const { return path_; }
  [[nodiscard]] std::size_t maxBytes() const { return maxBytes_; }
  [[nodiscard]] int keep() const { return keep_; }

  [[nodiscard]] std::uintmax_t diskBound() const { return diskBoundFor(maxBytes_, keep_); }

  [[nodiscard]] static std::uintmax_t diskBoundFor(std::size_t maxBytes, int keep) {
    if (maxBytes == 0) {
      return 0;
    }
    return static_cast<std::uintmax_t>(maxBytes) *
           static_cast<std::uintmax_t>(clampKeep(keep) + 1);
  }

 private:
  [[nodiscard]] static int openAppendOnly(const std::string& path) {
    int fd = ::open(path.c_str(),
                    O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0) {
      return -1;
    }
    if (fd <= STDERR_FILENO) {
      const int raised = ::fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
      ::close(fd);
      if (raised < 0) {
        return -1;
      }
      fd = raised;
    }
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
      ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }
    return fd;
  }

  [[nodiscard]] static bool inspectAndSecure(int fd, const std::string& path, std::string& error) {
    struct stat info {};
    if (::fstat(fd, &info) != 0) {
      error = "cannot inspect the log file " + path + ": " + std::strerror(errno);
      return false;
    }
    if (!S_ISREG(info.st_mode)) {
      error = "the log file " + path + " is not a regular file";
      return false;
    }
    if (::geteuid() != 0) {
      return true;
    }
    if ((info.st_uid != 0 || info.st_gid != 0) && ::fchown(fd, 0, 0) != 0) {
      error = "cannot take ownership of the log file " + path + ": " + std::strerror(errno);
      return false;
    }
    if ((info.st_mode & 07777u) != 0600u && ::fchmod(fd, 0600) != 0) {
      error = "cannot restrict the log file " + path + ": " + std::strerror(errno);
      return false;
    }
    return true;
  }

  [[nodiscard]] static bool exceedsDiskBound(int fd, std::size_t maxBytes, int keep) {
    const std::uintmax_t bound = diskBoundFor(maxBytes, keep);
    if (bound == 0) {
      return false;
    }
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
      return false;
    }
    return static_cast<std::uintmax_t>(info.st_size) > bound;
  }

  static void useLineBuffering() {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    std::setvbuf(stderr, nullptr, _IOLBF, 0);
  }

  [[nodiscard]] std::string generation(
      int index) const { return path_ + "." + std::to_string(index); }

  [[nodiscard]] bool unlinkIfOversized(const std::string& candidate) const {
    const std::uintmax_t bound = diskBound();
    if (bound == 0) {
      return false;
    }
    struct stat info {};
    if (::stat(candidate.c_str(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
      return false;
    }
    if (static_cast<std::uintmax_t>(info.st_size) <= bound) {
      return false;
    }
    return ::unlink(candidate.c_str()) == 0;
  }

  void pruneOversizedGenerations() const {
    for (int index = 1; index <= kMaxKeep; ++index) {
      std::ignore = unlinkIfOversized(generation(index));
    }
  }

  [[nodiscard]] bool rotate() {
    pruneOversizedGenerations();
    const std::string first = generation(1);
    ::unlink(generation(keep_).c_str());
    for (int index = keep_ - 1; index >= 1; --index) {
      ::rename(generation(index).c_str(), generation(index + 1).c_str());
    }
    std::fflush(stdout);
    std::fflush(stderr);
    if (::rename(path_.c_str(), first.c_str()) != 0) {
      return false;
    }
    UniqueFd fresh(openAppendOnly(path_));
    if (!fresh.valid()) {
      ::rename(first.c_str(), path_.c_str());
      return false;
    }
    ::dup2(fresh.get(), STDOUT_FILENO);
    ::dup2(fresh.get(), STDERR_FILENO);
    fd_ = std::move(fresh);
    std::ignore = unlinkIfOversized(first);
    std::fprintf(stderr, "pockd: rotated %s above %zu bytes, keeping %d generations\n",
                 path_.c_str(), maxBytes_, keep_);
    std::fflush(stderr);
    return true;
  }

  UniqueFd fd_;
  std::string path_;
  std::size_t maxBytes_ = kDefaultMaxBytes;
  int keep_ = kDefaultKeep;
  std::int64_t lastCheckMs_ = 0;
};

[[nodiscard]] inline LogSink& activeLogSink() {
  static LogSink sink;
  return sink;
}

}

#endif
