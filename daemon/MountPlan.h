// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_MOUNT_PLAN_H
#define POCKD_MOUNT_PLAN_H

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace pockd {

enum class RootfsKind {
  kExt4Image,
  kDirectory,
};

enum class MountScope {
  kHost,
  kContainer,
};

enum class MountType {
  kExt4Image,
  kBindDirectory,
  kRecursiveBind,
  kProc,
  kSysfs,
  kDevPts,
  kTmpfs,
};

inline constexpr const char* kDefaultSharedHostPath = "/data/media/0/Linux";
inline constexpr const char* kDevTmpfsOptions = "mode=0755,size=16m";
inline constexpr const char* kDevPtsOptions = "newinstance,ptmxmode=0666,gid=5,mode=620";
inline constexpr const char* kDevShmOptions = "mode=1777,size=256m";
inline constexpr const char* kExt4RootfsOptions = "errors=remount-ro";
inline constexpr unsigned int kAndroidMediaRwGid = 1023;
inline constexpr unsigned int kAndroidInetGid = 3003;

struct MountEntry {
  std::string label;
  MountType type = MountType::kBindDirectory;
  MountScope scope = MountScope::kContainer;
  std::string source;
  std::string target;
  std::string data;
  bool readOnly = false;
  bool noSuid = false;
  bool noDev = false;
  bool noExec = false;
  bool noAtime = false;
  bool createTarget = true;
  bool optional = false;
};

struct MountPlanConfig {
  std::string mountPoint;
  RootfsKind rootfsKind = RootfsKind::kExt4Image;
  std::string rootfsPath;
  std::string sharedHostPath = kDefaultSharedHostPath;
  std::string sharedGuestPath = "/home/pockd/shared";
  std::string runtimeHostPath;
  std::string runtimeGuestPath = "/run/pockd";
  bool mountShared = true;
  bool mountSysfs = true;
  bool allowSudo = true;
};

class MountPlan {
 public:
  [[nodiscard]] static std::string joinPath(std::string_view base, std::string_view relative) {
    std::string out(base);
    while (out.size() > 1 && out.back() == '/') {
      out.pop_back();
    }
    std::string_view suffix = relative;
    while (!suffix.empty() && suffix.front() == '/') {
      suffix.remove_prefix(1);
    }
    if (suffix.empty()) {
      return out;
    }
    if (out.empty() || out.back() != '/') {
      out.push_back('/');
    }
    out.append(suffix);
    return out;
  }

  [[nodiscard]] static bool isSafeAbsolutePath(std::string_view path) {
    if (path.empty() || path.front() != '/') {
      return false;
    }
    if (path.size() > 4096) {
      return false;
    }
    if (path.find("..") != std::string_view::npos) {
      return false;
    }
    for (const char raw : path) {
      const auto byte = static_cast<unsigned char>(raw);
      if (byte < 0x20u || byte == 0x7Fu) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool validate(const MountPlanConfig& config, std::string& error) {
    if (!isSafeAbsolutePath(config.mountPoint)) {
      error = "mount point must be an absolute path without parent references";
      return false;
    }
    if (config.mountPoint == "/") {
      error = "mount point must not be the host root";
      return false;
    }
    if (!isSafeAbsolutePath(config.rootfsPath)) {
      error = "rootfs path must be an absolute path without parent references";
      return false;
    }
    if (!isSafeAbsolutePath(config.runtimeGuestPath)) {
      error = "runtime guest path must be an absolute path without parent references";
      return false;
    }
    if (!config.runtimeHostPath.empty() && !isSafeAbsolutePath(config.runtimeHostPath)) {
      error = "runtime host path must be an absolute path without parent references";
      return false;
    }
    if (config.mountShared) {
      if (!isSafeAbsolutePath(config.sharedHostPath)) {
        error = "shared host path must be an absolute path without parent references";
        return false;
      }
      if (!isSafeAbsolutePath(config.sharedGuestPath)) {
        error = "shared guest path must be an absolute path without parent references";
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static std::vector<MountEntry> build(const MountPlanConfig& config) {
    std::vector<MountEntry> entries;

    MountEntry rootfs;
    rootfs.label = "rootfs";
    rootfs.scope = MountScope::kHost;
    rootfs.source = config.rootfsPath;
    rootfs.target = config.mountPoint;
    rootfs.noAtime = true;
    rootfs.noSuid = !config.allowSudo;
    if (config.rootfsKind == RootfsKind::kExt4Image) {
      rootfs.type = MountType::kExt4Image;
      rootfs.data = kExt4RootfsOptions;
      rootfs.noDev = true;
    } else {
      rootfs.type = MountType::kBindDirectory;
    }
    entries.push_back(rootfs);

    MountEntry proc;
    proc.label = "proc";
    proc.type = MountType::kProc;
    proc.source = "proc";
    proc.target = joinPath(config.mountPoint, "proc");
    proc.data = "hidepid=2";
    proc.noSuid = true;
    proc.noDev = true;
    proc.noExec = true;
    entries.push_back(proc);

    if (config.mountSysfs) {
      MountEntry sysfs;
      sysfs.label = "sys";
      sysfs.type = MountType::kSysfs;
      sysfs.source = "sysfs";
      sysfs.target = joinPath(config.mountPoint, "sys");
      sysfs.noSuid = true;
      sysfs.noDev = true;
      sysfs.noExec = true;
      sysfs.readOnly = true;
      entries.push_back(sysfs);
    }

    MountEntry dev;
    dev.label = "dev";
    dev.type = MountType::kTmpfs;
    dev.source = "tmpfs";
    dev.target = joinPath(config.mountPoint, "dev");
    dev.data = kDevTmpfsOptions;
    dev.noSuid = true;
    entries.push_back(dev);

    MountEntry devPts;
    devPts.label = "dev-pts";
    devPts.type = MountType::kDevPts;
    devPts.source = "devpts";
    devPts.target = joinPath(config.mountPoint, "dev/pts");
    devPts.data = kDevPtsOptions;
    devPts.noSuid = true;
    devPts.noExec = true;
    entries.push_back(devPts);

    MountEntry devShm;
    devShm.label = "dev-shm";
    devShm.type = MountType::kTmpfs;
    devShm.source = "tmpfs";
    devShm.target = joinPath(config.mountPoint, "dev/shm");
    devShm.data = kDevShmOptions;
    devShm.noSuid = true;
    devShm.noDev = true;
    entries.push_back(devShm);

    if (config.mountShared) {
      MountEntry shared;
      shared.label = "shared";
      shared.type = MountType::kBindDirectory;
      shared.source = config.sharedHostPath;
      shared.target = joinPath(config.mountPoint, config.sharedGuestPath);
      shared.noSuid = true;
      shared.noDev = true;
      shared.noExec = true;
      shared.optional = true;
      entries.push_back(shared);
    }

    MountEntry runtime;
    runtime.label = "runtime";
    runtime.type = MountType::kBindDirectory;
    runtime.source =
        config.runtimeHostPath.empty() ? config.runtimeGuestPath : config.runtimeHostPath;
    runtime.target = joinPath(config.mountPoint, config.runtimeGuestPath);
    runtime.noSuid = true;
    runtime.noDev = true;
    runtime.noExec = true;
    entries.push_back(runtime);

    return entries;
  }

  [[nodiscard]] static std::vector<MountEntry> filterByScope(const std::vector<MountEntry>& entries,
                                                             MountScope scope) {
    std::vector<MountEntry> filtered;
    for (const MountEntry& entry : entries) {
      if (entry.scope == scope) {
        filtered.push_back(entry);
      }
    }
    return filtered;
  }

  [[nodiscard]] static std::vector<std::string> unmountOrder(
      const std::vector<MountEntry>& entries) {
    std::vector<std::string> targets;
    targets.reserve(entries.size());
    for (std::size_t index = entries.size(); index > 0; --index) {
      targets.push_back(entries[index - 1].target);
    }
    return targets;
  }

  [[nodiscard]] static std::vector<std::string> unmountOrder(const std::vector<MountEntry>& entries,
                                                             MountScope scope) {
    return unmountOrder(filterByScope(entries, scope));
  }

  [[nodiscard]] static const char* fsTypeName(MountType type) {
    switch (type) {
      case MountType::kExt4Image:
        return "ext4";
      case MountType::kBindDirectory:
        return "bind";
      case MountType::kRecursiveBind:
        return "rbind";
      case MountType::kProc:
        return "proc";
      case MountType::kSysfs:
        return "sysfs";
      case MountType::kDevPts:
        return "devpts";
      case MountType::kTmpfs:
        return "tmpfs";
    }
    return "none";
  }

  [[nodiscard]] static bool isBindType(MountType type) {
    return type == MountType::kBindDirectory || type == MountType::kRecursiveBind;
  }

  [[nodiscard]] static bool requiresLoopDevice(
      MountType type) { return type == MountType::kExt4Image; }
};

}

#endif
