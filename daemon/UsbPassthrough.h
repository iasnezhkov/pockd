// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_USB_PASSTHROUGH_H
#define POCKD_USB_PASSTHROUGH_H

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef __linux__
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/vfs.h>
#endif

#include "MountPlan.h"
#include "UniqueFd.h"
#include "UsbPolicy.h"

namespace pockd {

inline constexpr unsigned long kUsbSysfsMagic = 0x62656572ul;
inline constexpr std::size_t kUsbUeventMessageLimit = 8192;
inline constexpr int kUsbNetlinkKobjectUevent = 15;
inline constexpr int kUsbNetlinkKernelGroup = 1;

[[nodiscard]] inline std::string usbBaseName(std::string_view path) {
  const std::size_t slash = path.find_last_of('/');
  if (slash == std::string_view::npos) {
    return std::string(path);
  }
  return std::string(path.substr(slash + 1));
}

[[nodiscard]] inline std::string usbTrimTrailing(std::string_view raw) {
  std::size_t end = raw.size();
  while (end > 0) {
    const auto byte = static_cast<unsigned char>(raw[end - 1]);
    if (byte != '\n' && byte != '\r' && byte != ' ' && byte != '\t' && byte != '\0') {
      break;
    }
    --end;
  }
  return std::string(raw.substr(0, end));
}

[[nodiscard]] inline bool usbResolveWithinRoot(std::string_view base, std::string_view target,
                                               const std::string& root, std::string& out) {
  std::string combined;
  if (!target.empty() && target.front() == '/') {
    combined.assign(target);
  } else {
    combined.assign(base);
    combined.push_back('/');
    combined.append(target);
  }
  std::vector<std::string> parts;
  std::size_t index = 0;
  while (index < combined.size()) {
    const std::size_t slash = combined.find('/', index);
    const std::string part = slash == std::string::npos
                                 ? combined.substr(index)
                                 : combined.substr(index, slash - index);
    if (!part.empty() && part != ".") {
      if (part == "..") {
        if (parts.empty()) {
          return false;
        }
        parts.pop_back();
      } else {
        parts.push_back(part);
      }
    }
    if (slash == std::string::npos) {
      break;
    }
    index = slash + 1;
  }
  std::string resolved;
  for (const std::string& part : parts) {
    resolved.push_back('/');
    resolved.append(part);
  }
  if (resolved.empty()) {
    resolved.push_back('/');
  }
  std::string normalizedRoot = root;
  while (normalizedRoot.size() > 1 && normalizedRoot.back() == '/') {
    normalizedRoot.pop_back();
  }
  if (normalizedRoot != "/" &&
      !(resolved == normalizedRoot || resolved.compare(0, normalizedRoot.size() + 1,
                                                       normalizedRoot + "/") == 0)) {
    return false;
  }
  out = resolved;
  return true;
}

class UsbSysfs {
 public:
  UsbSysfs() = default;

  UsbSysfs(std::string sysfsRoot, std::string devRoot, bool enforceMagic, std::string testNodePath)
      : sysfsRoot_(std::move(sysfsRoot)),
        devRoot_(std::move(devRoot)),
        testNodePath_(std::move(testNodePath)),
        enforceMagic_(enforceMagic) {}

  [[nodiscard]] std::string devicesPath() const {
    return MountPlan::joinPath(sysfsRoot_, "bus/usb/devices");
  }

  [[nodiscard]] bool supported() const {
    int fd = -1;
    std::string error;
    if (!openDevicesDir(fd, error)) {
      return false;
    }
    ::close(fd);
    return true;
  }

  [[nodiscard]] std::string hostNodePath(const UsbDeviceInfo& device, UsbKind kind,
                                         const std::string& ttyName) const {
    if (!testNodePath_.empty()) {
      return testNodePath_;
    }
    if (kind == UsbKind::kTty) {
      return MountPlan::joinPath(devRoot_, ttyName);
    }
    return MountPlan::joinPath(
        devRoot_, std::string(kUsbBusRelativeRoot) + "/" +
                      UsbPolicy::paddedTriple(device.busnum) + "/" +
                      UsbPolicy::paddedTriple(device.devnum));
  }

  [[nodiscard]] bool statHostNode(const UsbDeviceInfo& device, UsbKind kind,
                                  const std::string& ttyName, struct stat& out,
                                  std::string& resolvedPath, std::string& error) const {
    resolvedPath = hostNodePath(device, kind, ttyName);
    struct stat info {};
    if (::fstatat(AT_FDCWD, resolvedPath.c_str(), &info, AT_SYMLINK_NOFOLLOW) != 0) {
      error = "usb node does not belong to this device";
      return false;
    }
    out = info;
    return true;
  }

  [[nodiscard]] bool enumerate(std::vector<UsbDeviceInfo>& out, std::size_t& hidden,
                               std::string& error) const {
    out.clear();
    hidden = 0;
    int devicesFd = -1;
    if (!openDevicesDir(devicesFd, error)) {
      return false;
    }
    std::vector<std::string> names;
    if (!collectDeviceNames(devicesFd, names)) {
      ::close(devicesFd);
      error = "usb passthrough is not supported on this kernel";
      return false;
    }
    std::sort(names.begin(), names.end());
    for (const std::string& name : names) {
      if (out.size() >= kUsbMaxDevices) {
        break;
      }
      if (UsbPolicy::isRootHubName(name) || !UsbPolicy::isValidSysname(name)) {
        hidden += 1;
        continue;
      }
      UsbDeviceInfo device;
      std::string readError;
      if (!readDeviceAt(devicesFd, name, device, readError)) {
        hidden += 1;
        continue;
      }
      if (UsbPolicy::classify(device) != UsbEligibility::kAllowed) {
        hidden += 1;
        continue;
      }
      out.push_back(std::move(device));
    }
    ::close(devicesFd);
    return true;
  }

  [[nodiscard]] bool readDevice(const std::string& sysname, UsbDeviceInfo& out,
                                std::string& error) const {
    if (!UsbPolicy::isValidSysname(sysname)) {
      error = "invalid usb device id";
      return false;
    }
    int devicesFd = -1;
    if (!openDevicesDir(devicesFd, error)) {
      return false;
    }
    const bool ok = readDeviceAt(devicesFd, sysname, out, error);
    ::close(devicesFd);
    if (!ok && error.empty()) {
      error = "unknown usb device";
    }
    return ok;
  }

 private:
  [[nodiscard]] bool openDevicesDir(int& fd, std::string& error) const {
    const std::string path = devicesPath();
    const int opened = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (opened < 0) {
      error = "usb passthrough is not supported on this kernel";
      return false;
    }
#ifdef __linux__
    if (enforceMagic_) {
      struct statfs filesystem {};
      if (::fstatfs(opened, &filesystem) != 0 ||
          static_cast<unsigned long>(filesystem.f_type) != kUsbSysfsMagic) {
        ::close(opened);
        error = "usb passthrough is not supported on this kernel";
        return false;
      }
    }
#else
    (void)enforceMagic_;
#endif
    fd = opened;
    return true;
  }

  [[nodiscard]] bool collectDeviceNames(int devicesFd, std::vector<std::string>& names) const {
    const int duplicated = ::dup(devicesFd);
    if (duplicated < 0) {
      return false;
    }
    DIR* directory = ::fdopendir(duplicated);
    if (directory == nullptr) {
      ::close(duplicated);
      return false;
    }
    const struct dirent* entry = nullptr;
    while ((entry = ::readdir(directory)) != nullptr) {
      const std::string name(entry->d_name);
      if (name == "." || name == "..") {
        continue;
      }
      if (name.find(':') != std::string::npos) {
        continue;
      }
      if (names.size() >= kUsbMaxEnumeratedNames) {
        break;
      }
      names.push_back(name);
    }
    ::closedir(directory);
    return true;
  }

  [[nodiscard]] bool entryStaysInsideRoot(int devicesFd, const std::string& name) const {
    char buffer[1024] = {0};
    const ssize_t length = ::readlinkat(devicesFd, name.c_str(), buffer, sizeof(buffer) - 1);
    if (length <= 0) {
      return errno == EINVAL;
    }
    std::string resolved;
    return usbResolveWithinRoot(devicesPath(), std::string(buffer, static_cast<std::size_t>(length)),
                                sysfsRoot_, resolved);
  }

  [[nodiscard]] bool readDeviceAt(int devicesFd, const std::string& sysname, UsbDeviceInfo& out,
                                  std::string& error) const {
    if (!entryStaysInsideRoot(devicesFd, sysname)) {
      error = "unknown usb device";
      return false;
    }
    const int deviceFd =
        ::openat(devicesFd, sysname.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (deviceFd < 0) {
      error = "unknown usb device";
      return false;
    }
    UsbDeviceInfo device;
    device.sysname = sysname;
    bool ok = readHexQuad(deviceFd, "idVendor", device.idVendor) &&
              readHexQuad(deviceFd, "idProduct", device.idProduct) &&
              readDecimal(deviceFd, "busnum", kUsbMaxBusNumber, device.busnum) &&
              readDecimal(deviceFd, "devnum", kUsbMaxDeviceNumber, device.devnum) &&
              readHexByte(deviceFd, "bDeviceClass", device.deviceClass);
    if (ok) {
      std::ignore = readHexByte(deviceFd, "bDeviceSubClass", device.deviceSubClass);
      std::ignore = readHexByte(deviceFd, "bDeviceProtocol", device.deviceProtocol);
      std::ignore = readSanitized(deviceFd, "serial", device.serial);
      std::ignore = readSanitized(deviceFd, "manufacturer", device.manufacturer);
      std::ignore = readSanitized(deviceFd, "product", device.product);
      std::ignore = readSanitized(deviceFd, "speed", device.speed);
      std::ignore = readDriverLinkAt(deviceFd, device.driver);
      std::string blob;
      if (readAttrAt(deviceFd, "uevent", kUsbAttrReadLimit, blob)) {
        std::vector<std::pair<std::string, std::string>> pairs;
        if (UsbPolicy::parseUeventBlob(blob, pairs)) {
          std::string value;
          if (UsbPolicy::ueventValue(pairs, "MAJOR", value)) {
            std::ignore = UsbPolicy::parseBoundedDecimal(value, 999u, device.majorNumber);
          }
          if (UsbPolicy::ueventValue(pairs, "MINOR", value)) {
            std::ignore = UsbPolicy::parseBoundedDecimal(value, 999u, device.minorNumber);
          }
          if (UsbPolicy::ueventValue(pairs, "DEVNAME", value)) {
            device.devname = UsbPolicy::sanitizeText(value);
          }
          if (UsbPolicy::ueventValue(pairs, "DEVPATH", value)) {
            device.devpath = UsbPolicy::sanitizeText(value);
          }
        }
      }
      readInterfaces(deviceFd, sysname, device);
    }
    ::close(deviceFd);
    if (!ok) {
      error = "unknown usb device";
      return false;
    }
    out = std::move(device);
    return true;
  }

  void readInterfaces(int deviceFd, const std::string& sysname, UsbDeviceInfo& device) const {
    const int duplicated = ::dup(deviceFd);
    if (duplicated < 0) {
      return;
    }
    DIR* directory = ::fdopendir(duplicated);
    if (directory == nullptr) {
      ::close(duplicated);
      return;
    }
    std::vector<std::string> interfaceNames;
    const struct dirent* entry = nullptr;
    while ((entry = ::readdir(directory)) != nullptr) {
      const std::string name(entry->d_name);
      if (!UsbPolicy::isInterfaceName(name, sysname)) {
        continue;
      }
      if (interfaceNames.size() >= kUsbMaxInterfacesPerDevice) {
        break;
      }
      interfaceNames.push_back(name);
    }
    ::closedir(directory);
    std::sort(interfaceNames.begin(), interfaceNames.end());
    for (const std::string& name : interfaceNames) {
      const int interfaceFd =
          ::openat(deviceFd, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (interfaceFd < 0) {
        continue;
      }
      UsbInterfaceInfo info;
      if (readHexByte(interfaceFd, "bInterfaceClass", info.classCode)) {
        std::ignore = readHexByte(interfaceFd, "bInterfaceSubClass", info.subClass);
        std::ignore = readHexByte(interfaceFd, "bInterfaceProtocol", info.protocol);
        std::ignore = readDriverLinkAt(interfaceFd, info.driver);
        info.hasInputChild = hasInputChild(interfaceFd);
        device.interfaces.push_back(info);
        readTtys(interfaceFd, info.driver, device);
      }
      ::close(interfaceFd);
    }
  }

  [[nodiscard]] static bool hasInputChild(int interfaceFd) {
    for (const char* parent : {"input", "."}) {
      const int parentFd = ::openat(interfaceFd, parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (parentFd < 0) {
        continue;
      }
      DIR* directory = ::fdopendir(parentFd);
      if (directory == nullptr) {
        ::close(parentFd);
        continue;
      }
      bool found = false;
      const struct dirent* entry = nullptr;
      while (!found && (entry = ::readdir(directory)) != nullptr) {
        if (UsbPolicy::isInputChildName(entry->d_name)) {
          found = true;
        }
      }
      ::closedir(directory);
      if (found) {
        return true;
      }
    }
    return false;
  }

  void readTtys(int interfaceFd, const std::string& driver, UsbDeviceInfo& device) const {
    const UniqueFd ttyParentFd(::openat(interfaceFd, "tty", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (ttyParentFd.valid()) {
      scanTtyDirectory(ttyParentFd.get(), driver, device);
    }
    scanTtyDirectory(interfaceFd, driver, device);
  }

  void scanTtyDirectory(int parentFd, const std::string& driver, UsbDeviceInfo& device) const {
    UniqueFd duplicated(::dup(parentFd));
    if (!duplicated.valid()) {
      return;
    }
    DIR* directory = ::fdopendir(duplicated.get());
    if (directory == nullptr) {
      return;
    }
    const int adoptedByDirectory = duplicated.release();
    (void)adoptedByDirectory;
    std::vector<std::string> ttyNames;
    const struct dirent* entry = nullptr;
    while ((entry = ::readdir(directory)) != nullptr) {
      const std::string name(entry->d_name);
      if (!UsbPolicy::isValidTtyName(name)) {
        continue;
      }
      if (ttyNames.size() >= kUsbMaxTtyPerDevice * 4) {
        break;
      }
      ttyNames.push_back(name);
    }
    ::closedir(directory);
    std::sort(ttyNames.begin(), ttyNames.end());
    for (const std::string& name : ttyNames) {
      if (device.ttys.size() >= kUsbMaxTtyPerDevice) {
        return;
      }
      UsbTtyInfo existing;
      if (UsbPolicy::hasTty(device, name, existing)) {
        continue;
      }
      const UniqueFd ttyFd(::openat(parentFd, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
      if (!ttyFd.valid()) {
        continue;
      }
      UsbTtyInfo info;
      info.name = name;
      info.driver = driver;
      std::string raw;
      if (readAttrAt(ttyFd.get(), "dev", kUsbNumberReadLimit, raw)) {
        const std::string trimmed = usbTrimTrailing(raw);
        const std::size_t colon = trimmed.find(':');
        if (colon != std::string::npos &&
            UsbPolicy::parseBoundedDecimal(trimmed.substr(0, colon), 999u, info.majorNumber) &&
            UsbPolicy::parseBoundedDecimal(trimmed.substr(colon + 1), 999u, info.minorNumber)) {
          device.ttys.push_back(info);
        }
      }
    }
  }

  [[nodiscard]] static bool readAttrAt(int dirFd, const char* name, std::size_t limit,
                                       std::string& out) {
    const UniqueFd fd(::openat(dirFd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!fd.valid()) {
      return false;
    }
    struct stat info {};
    if (::fstat(fd.get(), &info) != 0 || !S_ISREG(info.st_mode)) {
      return false;
    }
    std::string content;
    char buffer[512];
    while (content.size() < limit) {
      const ssize_t received = ::read(fd.get(), buffer, sizeof(buffer));
      if (received < 0) {
        if (errno == EINTR) {
          continue;
        }
        return false;
      }
      if (received == 0) {
        break;
      }
      content.append(buffer, static_cast<std::size_t>(received));
    }
    if (content.size() > limit) {
      content.resize(limit);
    }
    out = std::move(content);
    return true;
  }

  [[nodiscard]] static bool readHexQuad(int dirFd, const char* name, std::string& out) {
    std::string raw;
    if (!readAttrAt(dirFd, name, kUsbNumberReadLimit, raw)) {
      return false;
    }
    std::string trimmed = usbTrimTrailing(raw);
    for (char& character : trimmed) {
      character = TokenAuth::toLowerHex(character);
    }
    if (!UsbPolicy::isHexQuad(trimmed)) {
      return false;
    }
    out = trimmed;
    return true;
  }

  [[nodiscard]] static bool readDecimal(int dirFd, const char* name, unsigned int maxValue,
                                        unsigned int& out) {
    std::string raw;
    if (!readAttrAt(dirFd, name, kUsbNumberReadLimit, raw)) {
      return false;
    }
    return UsbPolicy::parseBoundedDecimal(usbTrimTrailing(raw), maxValue, out);
  }

  [[nodiscard]] static bool readHexByte(int dirFd, const char* name, unsigned int& out) {
    std::string raw;
    if (!readAttrAt(dirFd, name, kUsbNumberReadLimit, raw)) {
      return false;
    }
    return UsbPolicy::parseBoundedHexByte(usbTrimTrailing(raw), out);
  }

  [[nodiscard]] static bool readSanitized(int dirFd, const char* name, std::string& out) {
    std::string raw;
    if (!readAttrAt(dirFd, name, kUsbAttrReadLimit, raw)) {
      return false;
    }
    out = UsbPolicy::sanitizeText(usbTrimTrailing(raw));
    return true;
  }

  [[nodiscard]] static bool readDriverLinkAt(int dirFd, std::string& out) {
    char buffer[1024] = {0};
    const ssize_t length = ::readlinkat(dirFd, "driver", buffer, sizeof(buffer) - 1);
    if (length <= 0) {
      return false;
    }
    const std::string name = usbBaseName(std::string(buffer, static_cast<std::size_t>(length)));
    out = UsbPolicy::sanitizeText(name);
    return !out.empty();
  }

  std::string sysfsRoot_ = "/sys";
  std::string devRoot_ = "/dev";
  std::string testNodePath_;
  bool enforceMagic_ = true;
};

class UsbGrantTable {
 public:
  [[nodiscard]] bool insert(const UsbGrant& grant, std::size_t maxGrants, std::string& error) {
    std::lock_guard<std::mutex> guard(mutex_);
    if (grants_.find(grant.sysname) != grants_.end()) {
      error = "usb device is already granted";
      return false;
    }
    if (grants_.size() >= maxGrants) {
      error = "too many usb grants, revoke one first";
      return false;
    }
    grants_.emplace(grant.sysname, grant);
    return true;
  }

  [[nodiscard]] bool erase(const std::string& sysname, UsbGrant& removed) {
    std::lock_guard<std::mutex> guard(mutex_);
    const auto found = grants_.find(sysname);
    if (found == grants_.end()) {
      return false;
    }
    removed = found->second;
    grants_.erase(found);
    return true;
  }

  [[nodiscard]] std::vector<UsbGrant> clearAll() {
    std::lock_guard<std::mutex> guard(mutex_);
    std::vector<UsbGrant> removed;
    removed.reserve(grants_.size());
    for (const auto& entry : grants_) {
      removed.push_back(entry.second);
    }
    grants_.clear();
    return removed;
  }

  [[nodiscard]] std::vector<UsbGrant> snapshot() const {
    std::lock_guard<std::mutex> guard(mutex_);
    std::vector<UsbGrant> copy;
    copy.reserve(grants_.size());
    for (const auto& entry : grants_) {
      copy.push_back(entry.second);
    }
    return copy;
  }

  [[nodiscard]] bool contains(const std::string& sysname) const {
    std::lock_guard<std::mutex> guard(mutex_);
    return grants_.find(sysname) != grants_.end();
  }

  [[nodiscard]] bool find(const std::string& sysname, UsbGrant& out) const {
    std::lock_guard<std::mutex> guard(mutex_);
    const auto found = grants_.find(sysname);
    if (found == grants_.end()) {
      return false;
    }
    out = found->second;
    return true;
  }

  [[nodiscard]] std::size_t size() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return grants_.size();
  }

  [[nodiscard]] std::uint64_t revision() const { return revision_.load(); }

  std::uint64_t bumpRevision() { return revision_.fetch_add(1) + 1; }

 private:
  mutable std::mutex mutex_;
  std::map<std::string, UsbGrant> grants_;
  std::atomic<std::uint64_t> revision_{0};
};

class UsbUeventMonitor {
 public:
  UsbUeventMonitor() = default;

  ~UsbUeventMonitor() { stop(); }

  UsbUeventMonitor(const UsbUeventMonitor&) = delete;
  UsbUeventMonitor& operator=(const UsbUeventMonitor&) = delete;

  [[nodiscard]] static bool parseMessage(std::string_view message, UsbUevent& out) {
    if (message.empty() || message.size() > kUsbUeventMessageLimit) {
      return false;
    }
    const std::size_t header = message.find('\0');
    if (header == std::string_view::npos) {
      return false;
    }
    std::vector<std::pair<std::string, std::string>> pairs;
    if (!UsbPolicy::parseUeventBlob(message.substr(header + 1), pairs)) {
      return false;
    }
    UsbUevent event;
    std::string value;
    if (!UsbPolicy::ueventValue(pairs, "ACTION", event.action)) {
      return false;
    }
    std::ignore = UsbPolicy::ueventValue(pairs, "SUBSYSTEM", event.subsystem);
    std::ignore = UsbPolicy::ueventValue(pairs, "DEVPATH", event.devpath);
    std::ignore = UsbPolicy::ueventValue(pairs, "DEVNAME", event.devname);
    unsigned int majorNumber = 0;
    unsigned int minorNumber = 0;
    if (UsbPolicy::ueventValue(pairs, "MAJOR", value) &&
        UsbPolicy::parseBoundedDecimal(value, 999u, majorNumber) &&
        UsbPolicy::ueventValue(pairs, "MINOR", value) &&
        UsbPolicy::parseBoundedDecimal(value, 999u, minorNumber)) {
      event.majorNumber = majorNumber;
      event.minorNumber = minorNumber;
      event.hasNode = true;
    }
    out = std::move(event);
    return true;
  }

  [[nodiscard]] bool start(std::function<void(const UsbUevent&)> onEvent,
                           std::function<void()> onSweep, std::string& error) {
    if (worker_.joinable()) {
      error = "usb monitor is already running";
      return false;
    }
    onEvent_ = std::move(onEvent);
    onSweep_ = std::move(onSweep);
    stop_.store(false);
#ifdef __linux__
    socketFd_.reset(::socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, kUsbNetlinkKobjectUevent));
    if (socketFd_.valid()) {
      const int passCred = 1;
      if (::setsockopt(socketFd_.get(), SOL_SOCKET, SO_PASSCRED, &passCred, sizeof(passCred)) !=
          0) {
        socketFd_.reset();
      }
    }
    if (socketFd_.valid()) {
      struct sockaddr_nl address {};
      address.nl_family = AF_NETLINK;
      address.nl_groups = kUsbNetlinkKernelGroup;
      if (::bind(socketFd_.get(), reinterpret_cast<struct sockaddr*>(&address),
                 sizeof(address)) != 0) {
        socketFd_.reset();
      }
    }
#endif
    worker_ = std::thread([this]() { run(); });
    error.clear();
    return true;
  }

  void stop() {
    stop_.store(true);
    if (worker_.joinable()) {
      worker_.join();
    }
    socketFd_.reset();
  }

  [[nodiscard]] bool netlinkActive() const { return socketFd_.valid(); }

  [[nodiscard]] std::uint64_t spoofedMessages() const { return spoofedMessages_.load(); }

#ifdef __linux__
  [[nodiscard]] static bool isKernelSender(const struct sockaddr_nl& source, socklen_t sourceLength,
                                           const struct msghdr& message) {
    if (sourceLength != sizeof(source) || source.nl_family != AF_NETLINK) {
      return false;
    }
    if (source.nl_pid != 0 || source.nl_groups != kUsbNetlinkKernelGroup) {
      return false;
    }
    if ((message.msg_flags & MSG_TRUNC) != 0 || (message.msg_flags & MSG_CTRUNC) != 0) {
      return false;
    }
    struct msghdr* mutableMessage = const_cast<struct msghdr*>(&message);
    for (struct cmsghdr* control = CMSG_FIRSTHDR(mutableMessage); control != nullptr;
         control = CMSG_NXTHDR(mutableMessage, control)) {
      if (control->cmsg_level != SOL_SOCKET || control->cmsg_type != SCM_CREDENTIALS ||
          control->cmsg_len != CMSG_LEN(sizeof(struct ucred))) {
        continue;
      }
      struct ucred credentials {};
      std::memcpy(&credentials, CMSG_DATA(control), sizeof(credentials));
      return credentials.uid == 0 && credentials.gid == 0 && credentials.pid == 0;
    }
    return false;
  }
#endif


 private:
  void run() {
    int ticks = 0;
    while (!stop_.load()) {
      bool forceSweep = false;
      if (socketFd_.valid()) {
        struct pollfd entry {};
        entry.fd = socketFd_.get();
        entry.events = POLLIN;
        entry.revents = 0;
        const int ready = ::poll(&entry, 1, kUsbMonitorPollMilliseconds);
        if (ready > 0 && (entry.revents & POLLIN) != 0) {
          forceSweep = drainSocket();
        }
      } else {
        struct timespec request {};
        request.tv_sec = 0;
        request.tv_nsec = static_cast<long>(kUsbMonitorPollMilliseconds) * 1000000L;
        while (::nanosleep(&request, &request) != 0 && errno == EINTR) {
        }
      }
      ticks += 1;
      const int sweepTicks =
          socketFd_.valid() ? kUsbSweepIntervalMilliseconds / kUsbMonitorPollMilliseconds : 1;
      if (forceSweep || ticks >= sweepTicks) {
        ticks = 0;
        if (onSweep_) {
          onSweep_();
        }
      }
    }
  }

  [[nodiscard]] bool drainSocket() {
    bool forceSweep = false;
#ifdef __linux__
    for (int attempt = 0; attempt < 32; ++attempt) {
      char buffer[kUsbUeventMessageLimit];
      char control[CMSG_SPACE(sizeof(struct ucred))];
      struct sockaddr_nl source {};
      struct iovec payload {};
      payload.iov_base = buffer;
      payload.iov_len = sizeof(buffer);
      struct msghdr message {};
      message.msg_name = &source;
      message.msg_namelen = sizeof(source);
      message.msg_iov = &payload;
      message.msg_iovlen = 1;
      message.msg_control = control;
      message.msg_controllen = sizeof(control);
      const ssize_t received = ::recvmsg(socketFd_.get(), &message, MSG_DONTWAIT);
      if (received <= 0) {
        if (received < 0 && errno == ENOBUFS) {
          forceSweep = true;
          continue;
        }
        break;
      }
      if (!isKernelSender(source, message.msg_namelen, message)) {
        spoofedMessages_.fetch_add(1);
        continue;
      }
      UsbUevent event;
      if (!parseMessage(std::string_view(buffer, static_cast<std::size_t>(received)), event)) {
        continue;
      }
      if (onEvent_) {
        onEvent_(event);
      }
      if (event.action == "add") {
        forceSweep = true;
      }
    }
#endif
    return forceSweep;
  }

  UniqueFd socketFd_;
  std::thread worker_;
  std::atomic<bool> stop_{false};
  std::atomic<std::uint64_t> spoofedMessages_{0};
  std::function<void(const UsbUevent&)> onEvent_;
  std::function<void()> onSweep_;
};

}

#endif
