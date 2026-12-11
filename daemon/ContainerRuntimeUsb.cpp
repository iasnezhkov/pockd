// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#include "ContainerRuntime.h"

namespace pockd {

bool ContainerRuntime::isPinnedUsbMajor(unsigned int majorNumber) {
  return majorNumber == kUsbfsMajor || majorNumber == kTtyAcmMajor ||
         majorNumber == kTtyUsbMajor;
}

unsigned int ContainerRuntime::usbExtraMajor() const {
#ifdef POCKD_ALLOW_TEST_USB_ROOT
  return config_.usbTestNodeMajor;
#else
  return 0;
#endif
}

bool ContainerRuntime::isSafeUsbRelativeNode(const UsbNodeSpec& spec) const {
  if (spec.majorNumber == 0 || spec.majorNumber > 999 || spec.minorNumber > 999) {
    return false;
  }
  const unsigned int extraMajor = usbExtraMajor();
  if (!isPinnedUsbMajor(spec.majorNumber) &&
      !(extraMajor != 0u && spec.majorNumber == extraMajor)) {
    return false;
  }
  if (spec.kind == UsbKind::kTty) {
    return UsbPolicy::isValidTtyName(spec.ttyName);
  }
  return spec.ttyName.empty() && spec.busnum >= 1 && spec.busnum <= kUsbMaxBusNumber &&
         spec.devnum >= 1 && spec.devnum <= kUsbMaxDeviceNumber;
}

bool ContainerRuntime::writeFsCreateContext(const char* context) {
#ifdef __linux__
  const UniqueFd fd(::open("/proc/thread-self/attr/fscreate", O_WRONLY | O_CLOEXEC));
  if (!fd.valid()) {
    return false;
  }
  bool ok = false;
  if (context == nullptr) {
    ok = ::write(fd.get(), "", 0) >= 0;
  } else {
    const std::size_t length = std::strlen(context);
    ok = ::write(fd.get(), context, length) == static_cast<ssize_t>(length);
  }
  return ok;
#else
  (void)context;
  return false;
#endif
}

bool ContainerRuntime::createUsbNode(const UsbNodeSpec& spec, std::string& label,
                                     std::string& error) {
  label = "default";
  if (!isSafeUsbRelativeNode(spec)) {
    error = "usb node does not belong to this device";
    return false;
  }
  if (config_.hostPtyMode) {
    label = "host-pty";
    return true;
  }
#ifndef __linux__
  error = "usb passthrough requires Linux";
  return false;
#else
  if (containerPid_ <= 0) {
    error = "container is not running";
    return false;
  }
  const int nsFd = openVerifiedMountNamespace(error);
  if (nsFd < 0) {
    return false;
  }
  const std::string mountPoint = config_.mount.mountPoint;
  const bool pivoted = pivoted_;
  const unsigned int uid = config_.containerUid;
  const unsigned int gid = config_.containerGid;
  const dev_t rdev = makedev(spec.majorNumber, spec.minorNumber);
  const UsbKind kind = spec.kind;
  const std::string ttyName = spec.ttyName;
  const std::string busDirectory = UsbPolicy::paddedTriple(spec.busnum);
  const std::string devName = UsbPolicy::paddedTriple(spec.devnum);
  const pid_t child = ::fork();
  if (child < 0) {
    ::close(nsFd);
    error = "cannot create the usb node inside the container";
    return false;
  }
  if (child == 0) {
    setProcessName("pockd-usb");
    resetChildSignalDispositions();
    closeDescriptorsAbove(STDERR_FILENO, nsFd);
    if (::setns(nsFd, CLONE_NEWNS) != 0) {
      ::_exit(125);
    }
    ::close(nsFd);
    if (!pivoted && (::chroot(mountPoint.c_str()) != 0 || ::chdir("/") != 0)) {
      ::_exit(125);
    }
    const int devFd = ::open("/dev", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (devFd < 0) {
      ::_exit(125);
    }
    struct stat devInfo {};
    if (::fstat(devFd, &devInfo) != 0) {
      ::_exit(125);
    }
    int leafFd = devFd;
    std::string name = ttyName;
    if (kind == UsbKind::kUsbfs) {
      int busFd = -1;
      bool missing = false;
      if (!openSubtreeNoFollow(devFd, kUsbBusRelativeRoot, true, false, uid, gid, busFd, missing,
                               true, devInfo.st_dev) ||
          busFd < 0) {
        ::_exit(20);
      }
      if (::mkdirat(busFd, busDirectory.c_str(), 0755) != 0 && errno != EEXIST) {
        ::_exit(20);
      }
      leafFd = ::openat(busFd, busDirectory.c_str(),
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (leafFd < 0) {
        ::_exit(20);
      }
      struct stat leafInfo {};
      if (::fstat(leafFd, &leafInfo) != 0 || leafInfo.st_dev != devInfo.st_dev) {
        ::_exit(20);
      }
      name = devName;
    }
    const bool labelled = writeFsCreateContext(kUsbDeviceContext);
    const int created = ::mknodat(leafFd, name.c_str(), S_IFCHR | 0660, rdev);
    const int createdErrno = errno;
    std::ignore = writeFsCreateContext(nullptr);
    if (created != 0) {
      ::_exit(createdErrno == EEXIST ? 17 : 21);
    }
    if (::fchownat(leafFd, name.c_str(), uid, gid, AT_SYMLINK_NOFOLLOW) != 0 ||
        !chmodWithoutFollowing(leafFd, name.c_str(), 0660)) {
      ::unlinkat(leafFd, name.c_str(), 0);
      ::_exit(22);
    }
    ::_exit(labelled ? 0 : 1);
  }
  ::close(nsFd);
  int status = 0;
  if (!reapChildBounded(child, status, kUsbNodeHelperBudgetMilliseconds)) {
    ::kill(child, SIGKILL);
    std::ignore = reapChildBounded(child, status, 500);
    error = "cannot create the usb node inside the container";
    return false;
  }
  if (!WIFEXITED(status)) {
    error = "cannot create the usb node inside the container";
    return false;
  }
  switch (WEXITSTATUS(status)) {
    case 0:
      label = "usb_device";
      return true;
    case 1:
      label = "default";
      return true;
    case 17:
      error = "usb device is already granted";
      return false;
    default:
      error = "cannot create the usb node inside the container";
      return false;
  }
#endif
}

bool ContainerRuntime::removeUsbNode(const UsbNodeSpec& spec, std::string& error) {
  if (!isSafeUsbRelativeNode(spec)) {
    error = "usb node does not belong to this device";
    return false;
  }
  if (config_.hostPtyMode) {
    return true;
  }
#ifndef __linux__
  error = "usb passthrough requires Linux";
  return false;
#else
  if (containerPid_ <= 0) {
    return true;
  }
  const int nsFd = openVerifiedMountNamespace(error);
  if (nsFd < 0) {
    return false;
  }
  const std::string mountPoint = config_.mount.mountPoint;
  const bool pivoted = pivoted_;
  const unsigned int uid = config_.containerUid;
  const unsigned int gid = config_.containerGid;
  const UsbKind kind = spec.kind;
  const std::string ttyName = spec.ttyName;
  const std::string busDirectory = UsbPolicy::paddedTriple(spec.busnum);
  const std::string devName = UsbPolicy::paddedTriple(spec.devnum);
  const pid_t child = ::fork();
  if (child < 0) {
    ::close(nsFd);
    error = "cannot create the usb node inside the container";
    return false;
  }
  if (child == 0) {
    setProcessName("pockd-usb");
    resetChildSignalDispositions();
    closeDescriptorsAbove(STDERR_FILENO, nsFd);
    if (::setns(nsFd, CLONE_NEWNS) != 0) {
      ::_exit(125);
    }
    ::close(nsFd);
    if (!pivoted && (::chroot(mountPoint.c_str()) != 0 || ::chdir("/") != 0)) {
      ::_exit(125);
    }
    const int devFd = ::open("/dev", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (devFd < 0) {
      ::_exit(125);
    }
    struct stat devInfo {};
    if (::fstat(devFd, &devInfo) != 0) {
      ::_exit(125);
    }
    if (kind == UsbKind::kTty) {
      ::_exit(::unlinkat(devFd, ttyName.c_str(), 0) == 0 || errno == ENOENT ? 0 : 23);
    }
    int busFd = -1;
    bool missing = false;
    if (!openSubtreeNoFollow(devFd, kUsbBusRelativeRoot, false, false, uid, gid, busFd, missing,
                             true, devInfo.st_dev) ||
        missing || busFd < 0) {
      ::_exit(0);
    }
    const int leafFd = ::openat(busFd, busDirectory.c_str(),
                                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (leafFd < 0) {
      ::_exit(0);
    }
    const bool unlinked = ::unlinkat(leafFd, devName.c_str(), 0) == 0 || errno == ENOENT;
    ::close(leafFd);
    ::unlinkat(busFd, busDirectory.c_str(), AT_REMOVEDIR);
    ::_exit(unlinked ? 0 : 23);
  }
  ::close(nsFd);
  int status = 0;
  if (!reapChildBounded(child, status, kUsbNodeHelperBudgetMilliseconds)) {
    ::kill(child, SIGKILL);
    std::ignore = reapChildBounded(child, status, 500);
    error = "cannot remove the usb node inside the container";
    return false;
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    error = "cannot remove the usb node inside the container";
    return false;
  }
  return true;
#endif
}

bool ContainerRuntime::hangupUsbTty(const std::string& hostPath, unsigned int majorNumber,
                                    unsigned int minorNumber, std::string& error) const {
#ifndef __linux__
  (void)hostPath;
  (void)majorNumber;
  (void)minorNumber;
  error = "usb passthrough requires Linux";
  return false;
#else
  struct stat before {};
  if (::stat(hostPath.c_str(), &before) != 0) {
    error = std::string("cannot inspect the usb tty: ") + std::strerror(errno);
    return false;
  }
  if (!S_ISCHR(before.st_mode) || before.st_rdev != makedev(majorNumber, minorNumber)) {
    error = "the usb tty no longer addresses the granted device";
    return false;
  }
  const int fd = ::open(hostPath.c_str(), O_RDONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    error = std::string("cannot open the usb tty: ") + std::strerror(errno);
    return false;
  }
  struct stat opened {};
  if (::fstat(fd, &opened) != 0 || !S_ISCHR(opened.st_mode) ||
      opened.st_rdev != makedev(majorNumber, minorNumber)) {
    ::close(fd);
    error = "the usb tty changed identity before the hangup";
    return false;
  }
  const int result = ::ioctl(fd, TIOCVHANGUP);
  const int savedErrno = errno;
  ::close(fd);
  if (result != 0) {
    error = std::string("cannot hang up the usb tty: ") + std::strerror(savedErrno);
    return false;
  }
  return true;
#endif
}

std::vector<int> ContainerRuntime::usbNodeHolders(unsigned int majorNumber,
                                                  unsigned int minorNumber) const {
  std::vector<int> holders;
#ifdef __linux__
  if (config_.hostPtyMode) {
    return holders;
  }
  const dev_t target = makedev(majorNumber, minorNumber);
  for (const pid_t candidate : scanContainerProcesses(false)) {
    char directoryPath[64] = {0};
    std::snprintf(directoryPath, sizeof(directoryPath), "/proc/%d/fd",
                  static_cast<int>(candidate));
    DIR* directory = ::opendir(directoryPath);
    if (directory == nullptr) {
      continue;
    }
    const int dirFd = ::dirfd(directory);
    if (dirFd < 0) {
      ::closedir(directory);
      continue;
    }
    const struct dirent* entry = nullptr;
    bool found = false;
    std::size_t inspected = 0;
    while (!found && inspected < kUsbMaxInspectedFdsPerProcess &&
           (entry = ::readdir(directory)) != nullptr) {
      if (entry->d_name[0] == '.') {
        continue;
      }
      inspected += 1;
      struct stat info {};
      if (::fstatat(dirFd, entry->d_name, &info, 0) == 0 && S_ISCHR(info.st_mode) &&
          info.st_rdev == target) {
        found = true;
      }
    }
    ::closedir(directory);
    if (found) {
      holders.push_back(static_cast<int>(candidate));
      if (holders.size() >= kUsbMaxGrants * 2) {
        break;
      }
    }
  }
#else
  (void)majorNumber;
  (void)minorNumber;
#endif
  return holders;
}

}
