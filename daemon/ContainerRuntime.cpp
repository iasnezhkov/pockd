// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#include "ContainerRuntime.h"

namespace pockd {

void ContainerRuntime::setAllowSudo(bool allow) {
  config_.allowSudo = allow;
  config_.mount.allowSudo = allow;
}

bool ContainerRuntime::running() {
  if (config_.hostPtyMode) {
    return true;
  }
  reapSupervisor();
  return containerPid_ > 0;
}

bool ContainerRuntime::start(std::string& error) {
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
  std::string kitError;
  if (!installKitHelper(kitError)) {
    std::fprintf(stderr, "pockd: kit helper warning %s\n", kitError.c_str());
  }
  std::string handoffError;
  if (!installHandoffHelper(handoffError)) {
    std::fprintf(stderr, "pockd: handoff helper warning %s\n", handoffError.c_str());
  }
  std::string bridgeError;
  if (!installBridgeHelpers(bridgeError)) {
    std::fprintf(stderr, "pockd: bridge helper warning %s\n", bridgeError.c_str());
  }
  startedAt_ = std::time(nullptr);
  startedMonotonicMs_ = monotonicMillisecondsNow();
  return true;
#endif
}

void ContainerRuntime::stop(int graceMilliseconds) {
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

bool ContainerRuntime::spawnSession(const std::string& session, std::uint16_t cols,
                                    std::uint16_t rows, PtySession& out, std::string& error) {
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

bool ContainerRuntime::killSession(const std::string& session, std::string& error) {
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
  std::ignore = runContainerTmuxCommand(targetPid, {"kill-session", "-t", "=" + session}, 2000,
                                        ignoredOutput);
  (void)error;
  return true;
#endif
}

bool ContainerRuntime::parseLiveSessionLine(std::string_view line, LiveSession& out) {
  if (!line.empty() && line.back() == '\r') {
    line.remove_suffix(1);
  }
  if (line.empty()) {
    return false;
  }
  const std::size_t space = line.find(' ');
  const std::string_view name = space == std::string_view::npos ? line : line.substr(0, space);
  if (!isValidSessionName(name)) {
    return false;
  }
  out.name.assign(name);
  out.activityEpochSeconds = 0;
  if (space == std::string_view::npos) {
    return true;
  }
  std::string_view stamp = line.substr(space + 1);
  while (!stamp.empty() && stamp.front() == ' ') {
    stamp.remove_prefix(1);
  }
  if (stamp.empty() || stamp.size() > kMaxSessionActivityDigits) {
    return true;
  }
  std::int64_t parsed = 0;
  for (const char digit : stamp) {
    if (digit < '0' || digit > '9') {
      return true;
    }
    parsed = parsed * 10 + (digit - '0');
  }
  out.activityEpochSeconds = parsed;
  return true;
}

bool ContainerRuntime::listLiveSessionsDetailed(std::vector<LiveSession>& out) const {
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
  if (!runContainerTmuxCommand(
          targetPid, {"list-sessions", "-F", "#{session_name} #{session_activity}"}, 800,
          output)) {
    return true;
  }
  std::size_t start = 0;
  while (start < output.size() && out.size() < 64) {
    std::size_t end = output.find('\n', start);
    if (end == std::string::npos) {
      end = output.size();
    }
    LiveSession entry;
    if (parseLiveSessionLine(std::string_view(output.data() + start, end - start), entry)) {
      out.push_back(std::move(entry));
    }
    start = end + 1;
  }
  return true;
#endif
}

bool ContainerRuntime::listLiveSessions(std::vector<std::string>& out) const {
  out.clear();
  std::vector<LiveSession> detailed;
  if (!listLiveSessionsDetailed(detailed)) {
    return false;
  }
  out.reserve(detailed.size());
  for (const LiveSession& entry : detailed) {
    out.push_back(entry.name);
  }
  return true;
}

bool ContainerRuntime::setWindowSize(int masterFd, std::uint16_t cols, std::uint16_t rows) {
  struct winsize window {};
  window.ws_col = cols;
  window.ws_row = rows;
  return ::ioctl(masterFd, TIOCSWINSZ, &window) == 0;
}

bool ContainerRuntime::reapChildBounded(pid_t child, int& status, int budgetMilliseconds) {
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

std::string ContainerRuntime::sanitizeDiagnostic(const std::string& raw) {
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

void ContainerRuntime::cacheContainerIdentity() {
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

void ContainerRuntime::clearContainerIdentity() {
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

void ContainerRuntime::reapSupervisor() {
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

void ContainerRuntime::buildSessionExec(const std::string& session, ExecSpec& primary,
                                        ExecSpec& fallback) const {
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
  environment.emplace_back("npm_config_prefix=" + config_.containerHome + "/.local");
  environment.emplace_back("npm_config_cache=" + config_.containerHome + "/.cache/npm");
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

bool ContainerRuntime::spawnHostSession(std::uint16_t cols, std::uint16_t rows,
                                        const ExecSpec& primary, const ExecSpec& fallback,
                                        PtySession& out, std::string& error) {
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

void ContainerRuntime::execSession(int slaveFd, const ExecSpec& primary, const ExecSpec& fallback,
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

bool ContainerRuntime::dropPrivileges(unsigned int gid, unsigned int uid) {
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

bool ContainerRuntime::isAllowedSudoCapability(int capability, bool pidNamespaceActive) {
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

int ContainerRuntime::readLastCapability() {
  int lastCap = 63;
#ifdef CAP_LAST_CAP
  if (CAP_LAST_CAP > lastCap) {
    lastCap = CAP_LAST_CAP;
  }
#endif
  const UniqueFd fd(::open("/proc/sys/kernel/cap_last_cap", O_RDONLY | O_CLOEXEC));
  if (fd.valid()) {
    char buf[16] = {0};
    const ssize_t n = ::read(fd.get(), buf, sizeof(buf) - 1);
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

bool ContainerRuntime::clearCapabilitySets(bool clearPermitted, std::string& error) {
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

bool ContainerRuntime::applyCapabilityLockdown(bool allowSudo, int lastCap,
                                               bool pidNamespaceActive, bool clearPermitted,
                                               std::string& error) {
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

void ContainerRuntime::maskSensitiveProcPaths(const std::string& mountPoint) {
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

bool ContainerRuntime::sendFileDescriptor(int socketFd, int payloadFd) {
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

bool ContainerRuntime::receiveFileDescriptor(int socketFd, int& payloadFd) {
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

bool ContainerRuntime::createDeviceNode(const std::string& devRoot, const char* name, mode_t mode,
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

bool ContainerRuntime::populatePrivateDev(const std::string& mountPoint, std::string& error) {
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

bool ContainerRuntime::pivotIntoRoot(const std::string& mountPoint, bool allowChrootFallback,
                                     bool& pivoted, std::string& error) {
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

ContainerRuntime::PreForkNamespacePaths ContainerRuntime::prepareNamespacePaths(pid_t target) {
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

bool ContainerRuntime::enterPreparedNamespaces(const PreForkNamespacePaths& prepared) {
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

int ContainerRuntime::openVerifiedMountNamespace(std::string& error) const {
#ifndef __linux__
  error = "usb passthrough requires Linux";
  return -1;
#else
  if (containerPid_ <= 0) {
    error = "container is not running";
    return -1;
  }
  if (!hasMntNs_ || mntNsIno_ == 0) {
    error = "the container has no private mount namespace";
    return -1;
  }
  char path[64] = {0};
  std::snprintf(path, sizeof(path), "/proc/%d/ns/mnt", static_cast<int>(containerPid_));
  const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    error = std::string("cannot open the container mount namespace: ") + std::strerror(errno);
    return -1;
  }
  struct stat info {};
  if (::fstat(fd, &info) != 0 || info.st_dev != mntNsDev_ || info.st_ino != mntNsIno_) {
    ::close(fd);
    error = "the container mount namespace changed identity";
    return -1;
  }
  return fd;
#endif
}

bool ContainerRuntime::openContainerPtyNoAlloc(const char* ptmxPrimary, const char* ptmxSecondary,
                                               const char* ptsPrefix, std::uint16_t cols,
                                               std::uint16_t rows, unsigned int uid,
                                               unsigned int gid, int& masterFd, int& slaveFd) {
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

bool ContainerRuntime::spawnContainerSession(std::uint16_t cols, std::uint16_t rows,
                                             const ExecSpec& primary, const ExecSpec& fallback,
                                             PtySession& out, std::string& error) {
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

bool ContainerRuntime::runContainerTmuxCommand(pid_t targetPid,
                                               const std::vector<std::string>& tmuxArgs,
                                               int timeoutMs, std::string& output) const {
  return runContainerProgramCaptured(targetPid, config_.tmuxPath, tmuxArgs, timeoutMs,
                                     kDefaultCapturedOutputBytes, output);
}

bool ContainerRuntime::runContainerProgramCaptured(pid_t targetPid, const std::string& program,
                                                   const std::vector<std::string>& extraArgs,
                                                   int timeoutMs, std::size_t maxBytes,
                                                   std::string& output) const {
  output.clear();
  if (program.empty() || program.front() != '/') {
    return false;
  }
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
  spec.setProgram(program);
  std::vector<std::string> args;
  args.reserve(extraArgs.size() + 1);
  args.push_back(program);
  for (const auto& item : extraArgs) {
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
    setProcessName("pockd-run");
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
        std::ignore = reapChildBounded(inner, innerStatus, 500);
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
      if (output.size() < maxBytes) {
        const std::size_t room = maxBytes - output.size();
        output.append(buffer, std::min(room, static_cast<std::size_t>(received)));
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

bool ContainerRuntime::readNamespaceIdentity(pid_t pid, const char* name, struct stat& out) {
  char path[64] = {0};
  if (pid <= 0) {
    std::snprintf(path, sizeof(path), "/proc/self/ns/%s", name);
  } else {
    std::snprintf(path, sizeof(path), "/proc/%d/ns/%s", static_cast<int>(pid), name);
  }
  return ::stat(path, &out) == 0;
}

bool ContainerRuntime::sameNamespace(const struct stat& first, const struct stat& second) {
  return first.st_dev == second.st_dev && first.st_ino == second.st_ino;
}

bool ContainerRuntime::namespaceDiffersFromHost(const char* name) const {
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

std::vector<pid_t> ContainerRuntime::scanContainerProcesses(bool excludeInit) const {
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

void ContainerRuntime::signalWorkload(int signalNumber) const {
  for (const pid_t victim : scanContainerProcesses(true)) {
    ::kill(victim, signalNumber);
  }
}

bool ContainerRuntime::awaitWorkloadExit(int budgetMilliseconds) const {
  const std::int64_t deadline = monotonicMillisecondsNow() + budgetMilliseconds;
  while (monotonicMillisecondsNow() < deadline) {
    if (scanContainerProcesses(true).empty()) {
      return true;
    }
    sleepMilliseconds(kUnmountRetryDelayMilliseconds);
  }
  return scanContainerProcesses(true).empty();
}

void ContainerRuntime::terminateContainerWorkload(int graceMilliseconds) {
  signalWorkload(SIGTERM);
  if (!awaitWorkloadExit(graceMilliseconds)) {
    signalWorkload(SIGKILL);
    std::ignore = awaitWorkloadExit(kStopKillGraceMilliseconds);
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
      std::ignore = reapChildBounded(supervisorPid_, status, 500);
    }
    supervisorPid_ = -1;
  }
}

int ContainerRuntime::probeNamespaceFlags() {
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

bool ContainerRuntime::unshareSupportedNamespaces(bool allowDegraded, int& activeFlags,
                                                  std::string& error) {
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

unsigned long ContainerRuntime::mountFlagsFor(const MountEntry& entry) {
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

bool ContainerRuntime::isMountPointActive(const std::string& target) {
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

std::string ContainerRuntime::decodeMountinfoPath(std::string_view raw) {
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

unsigned long ContainerRuntime::existingMountFlags(const std::string& target) {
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

bool ContainerRuntime::applyMount(const MountEntry& entry, const std::string& source,
                                  std::string& error, bool* procDataFallback) {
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

bool ContainerRuntime::mountHostScope(std::string& error) {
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
      if (!attachLoopDevice(entry.source, imageLockFd_.get(), device, loopFd, directIo,
                            error)) {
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

bool ContainerRuntime::unmountOneTarget(const std::string& target) {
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

void ContainerRuntime::unmountHostScope() {
  for (std::size_t index = hostMounted_.size(); index > 0; --index) {
    std::ignore = unmountOneTarget(hostMounted_[index - 1]);
  }
  hostMounted_.clear();
  if (!loopDevice_.empty()) {
    std::ignore = detachLoopDeviceAt(loopDevice_, loopImageDev_, loopImageIno_);
    loopDevice_.clear();
    loopImage_.clear();
  }
  directIoActive_ = false;
  if (imageLockFd_.valid()) {
    ::fsync(imageLockFd_.get());
    const std::string parent = parentDirectory(config_.mount.rootfsPath);
    const UniqueFd parentFd(::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (parentFd.valid()) {
      ::fsync(parentFd.get());
    }
  }
  releaseRootfsImageLock();
}

bool ContainerRuntime::readPipeLineTimed(int fd, std::size_t limit, int timeoutMilliseconds,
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

void ContainerRuntime::reportLine(int fd, const std::string& message) {
  const std::string line = message + "\n";
  std::ignore = writeAllFd(fd, line);
}

bool ContainerRuntime::spawnContainerInit(std::string& error) {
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
  std::ignore =
      readPipeLineTimed(pidPipe[0], 64, kContainerInitTimeoutMilliseconds, pidLine, pidTimedOut);
  ::close(pidPipe[0]);
  std::string readyLine;
  bool readyTimedOut = false;
  if (!pidTimedOut) {
    std::ignore = readPipeLineTimed(readyPipe[0], 512, kContainerInitTimeoutMilliseconds,
                                    readyLine, readyTimedOut);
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

void ContainerRuntime::abandonContainer(pid_t containerPid, pid_t supervisor) {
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

void ContainerRuntime::runSupervisor(int pidWriteFd, int readyWriteFd) {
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
    std::ignore = writeAllFd(pidWriteFd, line, static_cast<std::size_t>(length));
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

bool ContainerRuntime::validateContainerMountTarget(const MountEntry& entry, int mountFd,
                                                    dev_t rootfsDevice, int devFd, dev_t devDevice,
                                                    std::string& error) {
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

void ContainerRuntime::runContainerInit(int readyWriteFd, bool hasUtsNamespace,
                                        bool hasPidNamespace) {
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
  replaceStandardDescriptors(::open("/dev/null", O_RDWR | O_CLOEXEC));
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

bool ContainerRuntime::hasContainerMountNamespace() const {
#ifdef __linux__
  return hasMntNs_;
#else
  return false;
#endif
}

void ContainerRuntime::replaceStandardDescriptors(int replacement) {
  if (replacement < 0) {
    ::close(STDIN_FILENO);
    ::close(STDOUT_FILENO);
    ::close(STDERR_FILENO);
    return;
  }
  ::dup2(replacement, STDIN_FILENO);
  ::dup2(replacement, STDOUT_FILENO);
  ::dup2(replacement, STDERR_FILENO);
  if (replacement > STDERR_FILENO) {
    ::close(replacement);
  }
}

void containerInitSignalHandler(int signalNumber) {
  (void)signalNumber;
  gContainerInitStop = 1;
}

void containerInitChldHandler(int signalNumber) {
  (void)signalNumber;
}

void resetChildSignalDispositions() {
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

void applyOomScoreAdjust(int value) {
#ifdef __linux__
  const UniqueFd fd(::open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC));
  if (!fd.valid()) {
    return;
  }
  char buffer[16] = {0};
  const int length = std::snprintf(buffer, sizeof(buffer), "%d", value);
  if (length > 0) {
    const ssize_t ignored = ::write(fd.get(), buffer, static_cast<std::size_t>(length));
    (void)ignored;
  }
#else
  (void)value;
#endif
}

void setProcessName(const char* name) {
#if defined(__linux__) && defined(PR_SET_NAME)
  ::prctl(PR_SET_NAME, reinterpret_cast<unsigned long>(name), 0, 0, 0);
#else
  (void)name;
#endif
}

const char* fsckStatusName(FsckStatus status) {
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

std::int64_t monotonicMillisecondsNow() {
  struct timespec now {};
#ifdef CLOCK_MONOTONIC
  ::clock_gettime(CLOCK_MONOTONIC, &now);
#else
  ::clock_gettime(CLOCK_REALTIME, &now);
#endif
  return static_cast<std::int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}

void sleepMilliseconds(long milliseconds) {
  struct timespec request {};
  request.tv_sec = milliseconds / 1000;
  request.tv_nsec = (milliseconds % 1000) * 1000000L;
  while (::nanosleep(&request, &request) != 0 && errno == EINTR) {
  }
}

void closeDescriptorsAbove(int highestKept, int firstKept, int secondKept) {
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

}
