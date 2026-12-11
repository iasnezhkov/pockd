// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#include "ContainerRuntime.h"
#include "TokenAuth.h"

namespace pockd {

namespace {

bool bridgeHelperMatchesInDir(int dirFd, const BridgeHelperSpec& spec) {
  struct stat info {};
  if (::fstatat(dirFd, spec.fileName, &info, AT_SYMLINK_NOFOLLOW) != 0 ||
      !S_ISREG(info.st_mode)) {
    return false;
  }
  if (static_cast<mode_t>(info.st_mode & 0777) != spec.mode || info.st_size < 0 ||
      static_cast<std::uint64_t>(info.st_size) != spec.size) {
    return false;
  }
  std::string current;
  std::string ignored;
  if (!ContainerRuntime::readBoundedFileAt(
          dirFd, spec.fileName,
          MountPlan::joinPath(ContainerRuntime::kBridgeHelperDirectory, spec.fileName),
          spec.size + 1, current, ignored)) {
    return false;
  }
  if (current.size() != spec.size) {
    return false;
  }
  return sha256Hex(current) == spec.sha256;
}

}

std::vector<std::string> ContainerRuntime::dnsCandidates() const {
  if (!config_.dnsOverride.empty()) {
    return config_.dnsOverride;
  }
  return readSystemDnsServers();
}

std::string ContainerRuntime::resolvConfPath() const {
  if (!config_.resolvConfPath.empty()) {
    return config_.resolvConfPath;
  }
  if (config_.hostPtyMode) {
    return std::string();
  }
  return MountPlan::joinPath(config_.mount.mountPoint, "etc/resolv.conf");
}

bool ContainerRuntime::isSafeTimezone(std::string_view value) {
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

std::string ContainerRuntime::readSystemTimezone() {
#ifdef __ANDROID__
  char value[PROP_VALUE_MAX] = {0};
  if (__system_property_get("persist.sys.timezone", value) > 0 && isSafeTimezone(value)) {
    return std::string(value);
  }
#endif
  return std::string();
}

std::vector<std::string> ContainerRuntime::readSystemDnsServers() {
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

std::vector<std::string> ContainerRuntime::buildDnsCandidateList(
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

bool ContainerRuntime::syncDns(std::string& error, const std::vector<std::string>& extraServers) {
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

bool ContainerRuntime::isAllWhitespace(std::string_view text) {
  for (const char ch : text) {
    if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r') {
      return false;
    }
  }
  return true;
}

std::string ContainerRuntime::mergeManagedBlock(std::string_view existing,
                                                std::string_view content) {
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

std::string ContainerRuntime::contextHomeRoot() const {
  if (!config_.contextHomePath.empty()) {
    return config_.contextHomePath;
  }
  if (config_.hostPtyMode) {
    return std::string();
  }
  return MountPlan::joinPath(config_.mount.mountPoint, config_.containerHome);
}

bool ContainerRuntime::openRootfsRoot(int& outFd, dev_t& outDevice, std::string& error) const {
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

bool ContainerRuntime::writeInsideRootfs(const std::string& relativeDir,
                                         const std::string& fileName, std::string_view content,
                                         mode_t mode, bool allowReplaceSymlink, std::string& error,
                                         bool ownedByContainer) {
  int mountFd = -1;
  dev_t rootfsDevice = 0;
  if (!openRootfsRoot(mountFd, rootfsDevice, error)) {
    return false;
  }
  const bool setOwnership = ownedByContainer && (::geteuid() == 0);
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

int ContainerRuntime::parseKitHelperVersion(std::string_view script) {
  const std::string_view marker("HELPER_VERSION");
  std::size_t pos = script.find(marker);
  while (pos != std::string_view::npos) {
    const bool atLineStart = pos == 0 || script[pos - 1] == '\n';
    std::size_t cursor = pos + marker.size();
    while (cursor < script.size() && (script[cursor] == ' ' || script[cursor] == '\t')) {
      ++cursor;
    }
    if (atLineStart && cursor < script.size() && script[cursor] == '=') {
      ++cursor;
      while (cursor < script.size() && (script[cursor] == ' ' || script[cursor] == '\t')) {
        ++cursor;
      }
      int value = 0;
      std::size_t digits = 0;
      while (cursor < script.size() && script[cursor] >= '0' && script[cursor] <= '9' &&
             digits < 6) {
        value = value * 10 + (script[cursor] - '0');
        ++cursor;
        ++digits;
      }
      if (digits > 0) {
        return value;
      }
    }
    pos = script.find(marker, pos + 1);
  }
  return -1;
}

bool ContainerRuntime::readInsideRootfs(const std::string& relativeDir,
                                        const std::string& fileName, std::size_t limit,
                                        std::string& out, std::string& error) {
  int mountFd = -1;
  dev_t rootfsDevice = 0;
  if (!openRootfsRoot(mountFd, rootfsDevice, error)) {
    return false;
  }
  int parentFd = -1;
  bool missingDir = false;
  if (!openSubtreeNoFollow(mountFd, relativeDir, false, false, 0, 0, parentFd, missingDir, true,
                           rootfsDevice)) {
    ::close(mountFd);
    error = "refusing to traverse " + relativeDir + " inside the rootfs";
    return false;
  }
  bool ok = false;
  if (!missingDir && parentFd >= 0) {
    struct stat info {};
    if (::fstatat(parentFd, fileName.c_str(), &info, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISREG(info.st_mode)) {
      ok = readBoundedFileAt(parentFd, fileName.c_str(),
                             MountPlan::joinPath(relativeDir, fileName), limit, out, error);
    } else {
      error = "no regular file at " + MountPlan::joinPath(relativeDir, fileName);
    }
  } else {
    error = "missing directory " + relativeDir + " inside the rootfs";
  }
  if (parentFd >= 0 && parentFd != mountFd) {
    ::close(parentFd);
  }
  ::close(mountFd);
  return ok;
}

int ContainerRuntime::installedKitHelperVersion() {
  std::string script;
  std::string ignored;
  if (!readInsideRootfs(kKitHelperDirectory, kKitHelperFileName, kMaxExistingContextBytes,
                        script, ignored)) {
    return -1;
  }
  return parseKitHelperVersion(script);
}

bool ContainerRuntime::installKitHelper(std::string& error) {
  if (config_.hostPtyMode || config_.mount.mountPoint.empty()) {
    return true;
  }
  if (installedKitHelperVersion() >= kKitHelperVersion) {
    return true;
  }
  return writeInsideRootfs(kKitHelperDirectory, kKitHelperFileName, kKitHelperScript, 0755,
                           false, error, false);
}

bool ContainerRuntime::handoffHelperMatches() {
  static_assert(kHandoffHelperBytes <= kMaxExistingContextBytes);
  std::string current;
  std::string ignored;
  if (!readInsideRootfs(kHandoffHelperDirectory, kHandoffHelperFileName,
                        kHandoffHelperBytes + 1, current, ignored)) {
    return false;
  }
  if (current.size() != kHandoffHelperBytes) {
    return false;
  }
  return sha256Hex(current) == kHandoffHelperSha256;
}

bool ContainerRuntime::installHandoffHelper(std::string& error) {
  if (config_.hostPtyMode || config_.mount.mountPoint.empty()) {
    return true;
  }
  if (handoffHelperMatches()) {
    return true;
  }
  const std::string_view payload(reinterpret_cast<const char*>(kHandoffHelperData),
                                 kHandoffHelperBytes);
  return writeInsideRootfs(kHandoffHelperDirectory, kHandoffHelperFileName, payload, 0755,
                           false, error, false);
}

bool ContainerRuntime::bridgeHelpersMatch() {
  static_assert(kBridgeHelperMaxBytes <= kMaxExistingContextBytes);
  int mountFd = -1;
  dev_t rootfsDevice = 0;
  std::string ignored;
  if (!openRootfsRoot(mountFd, rootfsDevice, ignored)) {
    return false;
  }
  int parentFd = -1;
  bool missingDir = false;
  const bool traversed = openSubtreeNoFollow(mountFd, kBridgeHelperDirectory, false, false, 0, 0,
                                             parentFd, missingDir, true, rootfsDevice);
  bool allMatch = traversed && !missingDir && parentFd >= 0;
  if (allMatch) {
    for (std::size_t index = 0; index < kBridgeHelperCount; ++index) {
      if (!bridgeHelperMatchesInDir(parentFd, kBridgeHelpers[index])) {
        allMatch = false;
        break;
      }
    }
  }
  if (parentFd >= 0 && parentFd != mountFd) {
    ::close(parentFd);
  }
  ::close(mountFd);
  return allMatch;
}

bool ContainerRuntime::installBridgeHelpers(std::string& error) {
  static_assert(kBridgeHelperMaxBytes <= kMaxExistingContextBytes);
  if (config_.hostPtyMode || config_.mount.mountPoint.empty()) {
    return true;
  }
  int mountFd = -1;
  dev_t rootfsDevice = 0;
  if (!openRootfsRoot(mountFd, rootfsDevice, error)) {
    return false;
  }
  int parentFd = -1;
  bool missingDir = false;
  if (!openSubtreeNoFollow(mountFd, kBridgeHelperDirectory, true, false, 0, 0, parentFd,
                           missingDir, true, rootfsDevice) ||
      parentFd < 0) {
    ::close(mountFd);
    error = "refusing to traverse " + std::string(kBridgeHelperDirectory) + " inside the rootfs";
    return false;
  }

  bool needsWrite[kBridgeHelperCount] = {};
  bool ok = true;
  for (std::size_t index = 0; index < kBridgeHelperCount; ++index) {
    const BridgeHelperSpec& spec = kBridgeHelpers[index];
    struct stat info {};
    if (::fstatat(parentFd, spec.fileName, &info, AT_SYMLINK_NOFOLLOW) == 0) {
      if (!S_ISREG(info.st_mode)) {
        error = "refusing to overwrite non-regular bridge helper " +
                MountPlan::joinPath(kBridgeHelperDirectory, spec.fileName);
        ok = false;
        break;
      }
      needsWrite[index] = !bridgeHelperMatchesInDir(parentFd, spec);
    } else if (errno == ENOENT) {
      needsWrite[index] = true;
    } else {
      error = "cannot inspect " + MountPlan::joinPath(kBridgeHelperDirectory, spec.fileName) +
              " inside the rootfs: " + std::strerror(errno);
      ok = false;
      break;
    }
  }

  if (ok) {
    for (std::size_t index = 0; index < kBridgeHelperCount; ++index) {
      if (!needsWrite[index]) {
        continue;
      }
      const BridgeHelperSpec& spec = kBridgeHelpers[index];
      const std::string_view payload(spec.data, spec.size);
      if (!writeFileAtomicInDir(parentFd, spec.fileName, payload, spec.mode, false, 0, 0, false)) {
        const int savedErrno = errno;
        error = "cannot write " + MountPlan::joinPath(kBridgeHelperDirectory, spec.fileName) +
                " inside the rootfs: " + std::strerror(savedErrno);
        ok = false;
        break;
      }
    }
  }

  if (parentFd != mountFd) {
    ::close(parentFd);
  }
  ::close(mountFd);
  return ok;
}

bool ContainerRuntime::runKitProbe(bool deep, std::string& output, std::string& error) {
  output.clear();
  if (config_.hostPtyMode) {
    error = "kits are not available in host-pty mode";
    return false;
  }
  if (!running()) {
    error = "container is not running";
    return false;
  }
  std::string syncError;
  if (!installKitHelper(syncError)) {
    std::fprintf(stderr, "pockd: kit helper sync warning %s\n", syncError.c_str());
  }
  syncError.clear();
  if (!installHandoffHelper(syncError)) {
    std::fprintf(stderr, "pockd: handoff helper sync warning %s\n", syncError.c_str());
  }
  syncError.clear();
  if (!installBridgeHelpers(syncError)) {
    std::fprintf(stderr, "pockd: bridge helper sync warning %s\n", syncError.c_str());
  }
  if (installedKitHelperVersion() < 0) {
    error = "kit helper is missing, update the daemon";
    return false;
  }
#ifndef __linux__
  (void)deep;
  error = "kits require Linux";
  return false;
#else
  std::vector<std::string> args{"probe", "--json"};
  if (deep) {
    args.emplace_back("--deep");
  }
  const int timeoutMs = deep ? kKitProbeTimeoutMs * 6 : kKitProbeTimeoutMs;
  if (!runContainerProgramCaptured(containerPid(), kKitHelperProgram, args, timeoutMs,
                                   kMaxKitProbeBytes, output)) {
    error = "kit probe did not complete";
    output.clear();
    return false;
  }
  return true;
#endif
}

bool ContainerRuntime::writeHandoffFile(const std::string& fileName, std::string_view content,
                                        std::string& error) {
  if (fileName.empty() || fileName.find('/') != std::string::npos || fileName == "." ||
      fileName == "..") {
    error = "invalid handoff file name";
    return false;
  }
  if (contextHomeRoot().empty()) {
    error = "handoff writes need a running container or --context-home";
    return false;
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
    std::string handoffSyncError;
    if (!installHandoffHelper(handoffSyncError)) {
      std::fprintf(stderr, "pockd: handoff helper sync warning %s\n", handoffSyncError.c_str());
    }
    std::string bridgeSyncError;
    if (!installBridgeHelpers(bridgeSyncError)) {
      std::fprintf(stderr, "pockd: bridge helper sync warning %s\n", bridgeSyncError.c_str());
    }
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
  const bool setOwnership = (::geteuid() == 0);
  const uid_t ownerUid = static_cast<uid_t>(config_.containerUid);
  const gid_t ownerGid = static_cast<gid_t>(config_.containerGid);
  int parentFd = -1;
  bool missingDir = false;
  bool ok = false;
  if (!openSubtreeNoFollow(homeFd, kHandoffRelativeDir, true, setOwnership, ownerUid, ownerGid,
                           parentFd, missingDir, enforceDevice, rootfsDevice) ||
      parentFd < 0) {
    error = "refusing to traverse " + std::string(kHandoffRelativeDir) + " inside the home";
  } else {
    if (::fchmod(parentFd, 0700) != 0) {
      error = "cannot tighten the handoff directory mode";
    } else {
      ok = writeFileAtomicInDir(parentFd, fileName, content, 0600, setOwnership, ownerUid,
                                ownerGid, false);
      if (!ok) {
        error = "cannot write " + std::string(kHandoffRelativeDir) + "/" + fileName + ": " +
                std::strerror(errno);
      }
    }
    if (parentFd != homeFd) {
      ::close(parentFd);
    }
  }
  if (homeFd >= 0 && homeFd != mountFd) {
    ::close(homeFd);
  }
  if (mountFd >= 0) {
    ::close(mountFd);
  }
  return ok;
}

std::string ContainerRuntime::handoffFilePath(const std::string& fileName) const {
  return MountPlan::joinPath(MountPlan::joinPath(config_.containerHome, kHandoffRelativeDir),
                             fileName);
}

bool ContainerRuntime::syncContext(const std::string& content, std::string& error) {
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
    std::string handoffSyncError;
    if (!installHandoffHelper(handoffSyncError)) {
      std::fprintf(stderr, "pockd: handoff helper sync warning %s\n", handoffSyncError.c_str());
    }
    std::string bridgeSyncError;
    if (!installBridgeHelpers(bridgeSyncError)) {
      std::fprintf(stderr, "pockd: bridge helper sync warning %s\n", bridgeSyncError.c_str());
    }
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

bool ContainerRuntime::syncContextTargets(int homeFd, bool enforceDevice, dev_t rootfsDevice,
                                          const std::string& content, std::string& error) {
  const bool setOwnership = (::geteuid() == 0);
  const uid_t ownerUid = static_cast<uid_t>(config_.containerUid);
  const gid_t ownerGid = static_cast<gid_t>(config_.containerGid);

  struct TargetPlan {
    std::string relative;
    std::string dirRelative;
    std::string fileName;
    bool existed = false;
    bool optedOut = false;
    std::string merged;
  };
  std::vector<TargetPlan> plans;
  plans.reserve(kRelativeContextTargetCount);

  for (const char* relative : kRelativeContextTargets) {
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
        plan.optedOut = existing.find(kManagedContextOptOut) != std::string::npos;
      }
      if (parentFd != homeFd) {
        ::close(parentFd);
      }
    }
    if (plan.optedOut) {
      continue;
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

FsckStatus ContainerRuntime::classifyE2fsckExit(bool exited, int exitCode, bool signaled,
                                                bool timedOut) {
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

std::string ContainerRuntime::locateTrustedBinary(const char* name, const std::string& configured) {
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

std::string ContainerRuntime::locateE2fsck(const std::string& configured) {
  return locateTrustedBinary("e2fsck", configured);
}

std::string ContainerRuntime::locateResize2fs(const std::string& configured) {
  return locateTrustedBinary("resize2fs", configured);
}

std::string ContainerRuntime::shortFsckMessage(const std::string& raw) {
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

ContainerRuntime::ToolOutcome ContainerRuntime::runCapturedTool(
    const std::string& binaryPath, const std::vector<std::string>& arguments, int timeoutMs,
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

ContainerRuntime::FsckOutcome ContainerRuntime::runE2fsck(const std::string& binaryPath,
                                                          const std::string& imagePath,
                                                          int timeoutMs, bool forceCheck) {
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

ContainerRuntime::ToolOutcome ContainerRuntime::runResize2fs(const std::string& binaryPath,
                                                             const std::string& imagePath,
                                                             int timeoutMs) {
  return runCapturedTool(binaryPath, {binaryPath, "-f", imagePath}, timeoutMs, "pockd-resize");
}

bool ContainerRuntime::checkHostFreeSpace(const std::string& rootfsPath, std::string& error,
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

std::int64_t ContainerRuntime::availableBytesAt(const std::string& path) {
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

bool ContainerRuntime::hasRoomForResize(std::uint64_t currentBytes, std::uint64_t targetBytes,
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

bool ContainerRuntime::isImageAttachedToLoop(int imageFd, std::string& devicePath) {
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

ContainerRuntime::RootfsUsage ContainerRuntime::rootfsUsage() {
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

ContainerRuntime::ResizeOutcome ContainerRuntime::resizeRootfsImage(
    std::uint64_t targetBytes) const {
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

void ContainerRuntime::applyResizeOutcome(const ResizeOutcome& outcome) {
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

void ContainerRuntime::refreshMountedRootfsUsage() {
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

ContainerRuntime::ResizeOutcome ContainerRuntime::growLockedRootfsImage(
    int imageFd, const struct stat& info, std::uint64_t targetBytes) const {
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

bool ContainerRuntime::readBoundedFileAt(int dirFd, const char* name, const std::string& label,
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

bool ContainerRuntime::openSubtreeNoFollow(int rootFd, const std::string& relativeDir,
                                           bool createMissing, bool setOwnership, uid_t uid,
                                           gid_t gid, int& outFd, bool& missingDir,
                                           bool enforceDevice, dev_t expectedDevice) {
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
          const bool created = ::mkdirat(currentFd, part.c_str(), 0755) == 0;
          if (!created && errno != EEXIST) {
            if (currentFd != rootFd) {
              ::close(currentFd);
            }
            outFd = -1;
            return false;
          }
          if (created && setOwnership) {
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
#ifdef __linux__

bool ContainerRuntime::openLoopControl(int& fd) {
  static const char* kControlPaths[] = {"/dev/loop-control", "/dev/block/loop-control"};
  for (const char* path : kControlPaths) {
    fd = ::open(path, O_RDWR | O_CLOEXEC);
    if (fd >= 0) {
      return true;
    }
  }
  return false;
}

bool ContainerRuntime::awaitLoopNode(int index, std::string& devicePath) {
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

bool ContainerRuntime::configureLoopDevice(int loopFd, int imageFd, const std::string& imagePath,
                                           const std::string& devicePath, bool& directIo,
                                           bool& retryable, std::string& error) {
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

bool ContainerRuntime::loopDeviceBacksImage(const char* devicePath, dev_t imageDevice,
                                            ino_t imageInode) {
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

bool ContainerRuntime::isLoopDeviceName(const char* name) {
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

bool ContainerRuntime::findLoopDeviceForImage(dev_t imageDevice, ino_t imageInode,
                                              std::string& devicePath) {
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

bool ContainerRuntime::detachLoopDeviceAt(const std::string& devicePath, dev_t imageDevice,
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

bool ContainerRuntime::attachLoopDeviceOnce(const std::string& imagePath, int imageFd,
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

bool ContainerRuntime::attachLoopDevice(const std::string& imagePath, int imageFd,
                                        std::string& devicePath, int& loopFd, bool& directIo,
                                        std::string& error) {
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

bool ContainerRuntime::lockRootfsImage(const std::string& imagePath, std::string& error) {
  releaseRootfsImageLock();
  UniqueFd fd(::open(imagePath.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW));
  if (!fd.valid()) {
    error = "cannot open rootfs image " + imagePath + ": " + std::strerror(errno);
    return false;
  }
  struct stat info {};
  if (::fstat(fd.get(), &info) != 0 || !S_ISREG(info.st_mode)) {
    error = "rootfs image " + imagePath + " is not a regular file";
    return false;
  }
  if (::flock(fd.get(), LOCK_EX | LOCK_NB) != 0) {
    const int lockErrno = errno;
    error = "rootfs image " + imagePath + " is locked by another pockd instance: " +
            std::strerror(lockErrno);
    return false;
  }
  imageLockFd_ = std::move(fd);
  loopImageDev_ = info.st_dev;
  loopImageIno_ = info.st_ino;
  return true;
}

void ContainerRuntime::releaseRootfsImageLock() {
  if (imageLockFd_.valid()) {
    ::flock(imageLockFd_.get(), LOCK_UN);
    imageLockFd_.reset();
  }
  loopImageDev_ = 0;
  loopImageIno_ = 0;
}

bool ContainerRuntime::recoverStaleRootfsState(std::string& error) {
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

bool ContainerRuntime::runRootfsCheck(const std::string& imagePath, std::string& error) {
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

bool ContainerRuntime::prepareRootfsImage(std::string& error) {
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
#endif

bool ContainerRuntime::chmodWithoutFollowing(int directoryFd, const char* name, mode_t mode) {
#ifndef __linux__
  (void)directoryFd;
  (void)name;
  (void)mode;
  return false;
#else
  const int pathFd = ::openat(directoryFd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
  if (pathFd < 0) {
    return false;
  }
  char proxy[64] = {0};
  std::snprintf(proxy, sizeof(proxy), "/proc/self/fd/%d", pathFd);
  const bool ok = ::chmod(proxy, mode) == 0;
  ::close(pathFd);
  return ok;
#endif
}

bool writeAllFd(int fd, const char* data, std::size_t length) {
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

bool writeAllFd(int fd, std::string_view data) {
  return writeAllFd(fd, data.data(), data.size());
}

void setCloseOnExec(int fd) {
  if (fd < 0) {
    return;
  }
  const int flags = ::fcntl(fd, F_GETFD, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
  }
}

bool createCloseOnExecPipe(int fds[2]) {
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

void setNonBlocking(int fd) {
  if (fd < 0) {
    return;
  }
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

bool ensureDirectory(const std::string& path, mode_t mode) {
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

std::string parentDirectory(const std::string& path) {
  const std::size_t slash = path.find_last_of('/');
  if (slash == std::string::npos || slash == 0) {
    return "/";
  }
  return path.substr(0, slash);
}

std::string baseName(const std::string& path) {
  const std::size_t slash = path.find_last_of('/');
  if (slash == std::string::npos) {
    return path;
  }
  return path.substr(slash + 1);
}

bool isAtomicallyReplaceable(const struct stat& info, bool allowReplaceSymlink) {
  if (S_ISREG(info.st_mode)) {
    return true;
  }
  return allowReplaceSymlink && S_ISLNK(info.st_mode);
}

bool writeFileAtomicInDir(int dirFd, const std::string& name, std::string_view content,
                          mode_t mode, bool setOwnership, uid_t uid, gid_t gid,
                          bool allowReplaceSymlink) {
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

bool writeFileAtomic(const std::string& path, std::string_view content, mode_t mode) {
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

}
