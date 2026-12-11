// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#include "Server.h"

namespace pockd {

Daemon::Daemon(ServerConfig config)
    : config_(std::move(config)), runtime_(config_.runtime), bootNonce_(generateBootNonce()) {
  phase_.store(config_.runtime.hostPtyMode ? DaemonPhase::kHostPty : DaemonPhase::kStopped);
  usbSysfs_ = UsbSysfs(config_.runtime.usbSysfsRoot, config_.runtime.usbDevRoot,
                       config_.runtime.usbEnforceSysfsMagic, usbTestNodePath());
  usbSupported_ = config_.runtime.usbEnabled && usbSysfs_.supported();
}

Daemon::~Daemon() {
  shutdown();
  closeVerifiedExeFd();
}

bool Daemon::initialize(std::string& error) {
  if (config_.tokenFilePath.empty()) {
    error = "a token file is required";
    return false;
  }
  if (!SelfUpdate::decodeHexLower(config_.updatePublicKeyHex, updatePublicKey_,
                                  sizeof(updatePublicKey_)) ||
      !ed25519IsAcceptablePublicKey(updatePublicKey_)) {
    error = "the daemon update public key is not a valid Ed25519 key";
    return false;
  }
  selfExePath_ = SelfUpdate::resolveSelfExePath();
  if (!config_.lockFilePath.empty() && !acquireSingletonLock(error)) {
    return false;
  }
  SelfUpdate::pruneStaleStageFiles(config_.stateDir);
  const TokenAuth::LoadResult loaded =
      TokenAuth::loadFromFile(config_.tokenFilePath, config_.strictTokenMode);
  if (!loaded.ok) {
    error = loaded.error;
    return false;
  }
  if (!loaded.warning.empty()) {
    std::fprintf(stderr, "pockd: warning %s\n", loaded.warning.c_str());
  }
  token_ = loaded.token;

  if (!createCloseOnExecPipe(stopPipe_)) {
    error = std::string("pipe failed: ") + std::strerror(errno);
    return false;
  }
  setNonBlocking(stopPipe_[0]);
  setNonBlocking(stopPipe_[1]);
  stopWriteFd_.store(stopPipe_[1]);
  setSignalStopFd(stopPipe_[1]);

  if (!config_.bridgeSocketPath.empty() && !bindBridge(error)) {
    return false;
  }
  if (config_.autoStart) {
    std::string startError;
    if (!startContainer(startError)) {
      error = startError;
      return false;
    }
  }
  if (config_.enableTcp && !bindTcp(error)) {
    return false;
  }
  if (config_.enableUnix && !bindUnix(config_.unixPath, unixFd_, error)) {
    return false;
  }
  if (!config_.portFilePath.empty() && tcpFd_.valid()) {
    const std::string line = std::to_string(boundTcpPort()) + "\n";
    if (!writeFileAtomic(config_.portFilePath, line, 0600)) {
      error = "cannot write port file " + config_.portFilePath;
      return false;
    }
    portFileWritten_ = true;
  }
  startUsbMonitor();
  return true;
}

void Daemon::requestStop() {
  stopRequested_.store(true);
  const int fd = stopWriteFd_.load();
  if (fd >= 0) {
    const char token = 's';
    const ssize_t ignored = ::write(fd, &token, 1);
    (void)ignored;
  }
}

int Daemon::run() {
  while (!stopRequested_.load()) {
    std::ignore = activeLogSink().maybeRotate();
    struct pollfd fds[4];
    int count = 0;
    const int stopIndex = count;
    fds[count].fd = stopPipe_[0];
    fds[count].events = POLLIN;
    fds[count].revents = 0;
    ++count;
    int tcpIndex = -1;
    if (tcpFd_.valid()) {
      tcpIndex = count;
      fds[count].fd = tcpFd_.get();
      fds[count].events = POLLIN;
      fds[count].revents = 0;
      ++count;
    }
    int unixIndex = -1;
    if (unixFd_.valid()) {
      unixIndex = count;
      fds[count].fd = unixFd_.get();
      fds[count].events = POLLIN;
      fds[count].revents = 0;
      ++count;
    }
    int bridgeIndex = -1;
    if (bridgeFd_.valid()) {
      bridgeIndex = count;
      fds[count].fd = bridgeFd_.get();
      fds[count].events = POLLIN;
      fds[count].revents = 0;
      ++count;
    }

    const int ready = ::poll(fds, static_cast<nfds_t>(count), 1000);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (ready == 0) {
      reapThreads();
      continue;
    }
    if ((fds[stopIndex].revents & POLLIN) != 0) {
      char scratch[64];
      while (::read(stopPipe_[0], scratch, sizeof(scratch)) > 0) {
      }
      break;
    }
    if (tcpIndex >= 0 && (fds[tcpIndex].revents & POLLIN) != 0) {
      acceptControl(tcpFd_.get(), false);
    }
    if (unixIndex >= 0 && (fds[unixIndex].revents & POLLIN) != 0) {
      acceptControl(unixFd_.get(), true);
    }
    if (bridgeIndex >= 0 && (fds[bridgeIndex].revents & POLLIN) != 0) {
      acceptBridge();
    }
    reapThreads();
  }
  shutdown();
  if (!pendingReexecPath_.empty()) {
    return performReexec();
  }
  return 0;
}

void Daemon::shutdown() {
  stopRequested_.store(true);
  if (shutdownDone_.exchange(true)) {
    return;
  }
  std::ignore = activeLogSink().maybeRotate();
  closeListener(tcpFd_);
  closeListener(unixFd_);
  closeListener(bridgeFd_);
  if (unixBound_ && !config_.unixPath.empty() && !unixInherited_) {
    ::unlink(config_.unixPath.c_str());
  }
  if (bridgeBound_ && !config_.bridgeSocketPath.empty() && !bridgeInherited_) {
    ::unlink(config_.bridgeSocketPath.c_str());
  }
  if (portFileWritten_ && !config_.portFilePath.empty()) {
    ::unlink(config_.portFilePath.c_str());
  }
  unixBound_ = false;
  bridgeBound_ = false;
  portFileWritten_ = false;
  cancelAllPendingAsks("cancelled");
  stopUsbMonitor();
  shutdownClients();
  joinThreads();
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    dropUsbGrantsUnlocked("revoked");
    runtime_.stop(kUrgentStopGraceMilliseconds);
  }
  if (stopPipe_[0] >= 0) {
    ::close(stopPipe_[0]);
    stopPipe_[0] = -1;
  }
  if (stopPipe_[1] >= 0) {
    stopWriteFd_.store(-1);
    clearSignalStopFd();
    ::close(stopPipe_[1]);
    stopPipe_[1] = -1;
  }
  awaitFocusHelper();
  releaseSingletonLock();
}

std::string Daemon::statusJson() {
  std::int64_t uptime = 0;
  pid_t pid = 0;
  std::string rootfs;
  bool allowSudoConfigured = true;
  bool activeAllowSudo = true;
  bool usedPivotRoot = false;
  unsigned int containerUid = kDefaultContainerUid;
  std::vector<ContainerRuntime::LiveSession> liveSessions;
  bool hasLiveSessions = false;
  std::string fsckStatus = "none";
  std::string fsckMessage;
  ContainerRuntime::RootfsUsage usage;
  bool directIo = false;
  bool pidNamespace = false;
  bool ipcNamespace = false;
  bool utsNamespace = false;
  bool hidepid = false;
  const std::int64_t nowMs = monotonicMilliseconds();
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    const bool isRunning = refreshRuntimeState();
    const std::int64_t startedMs = runtime_.startedAtMonotonic();
    if (startedMs > 0) {
      uptime = nowMs > startedMs ? (nowMs - startedMs) / 1000 : 0;
    }
    pid = isRunning ? runtime_.containerPid() : 0;
    rootfs = runtime_.config().mount.rootfsPath;
    allowSudoConfigured = runtime_.allowSudo();
    activeAllowSudo = runtime_.activeAllowSudo();
    usedPivotRoot = runtime_.usedPivotRoot();
    containerUid = runtime_.config().containerUid;
    fsckStatus = fsckStatusName(runtime_.fsckStatus());
    fsckMessage = runtime_.fsckMessage();
    usage = runtime_.rootfsUsage();
    directIo = runtime_.directIoActive();
    pidNamespace = runtime_.pidNamespaceActive();
    ipcNamespace = runtime_.ipcNamespaceActive();
    utsNamespace = runtime_.utsNamespaceActive();
    hidepid = runtime_.hidepidActive();
    if (!config_.runtime.hostPtyMode && isRunning &&
        (nowMs - lastSessionsPollMs_ >= kSessionsCacheMs || lastSessionsPollMs_ == 0)) {
      hasLiveSessions = runtime_.listLiveSessionsDetailed(liveSessions);
      lastSessionsPollMs_ = nowMs;
    }
  }
  if (hasLiveSessions) {
    reconcileLiveSessions(liveSessions);
  }

  std::string sessionsArray = "[";
  {
    std::lock_guard<std::mutex> guard(sessionsMutex_);
    bool first = true;
    for (const auto& entry : sessions_) {
      if (!first) {
        sessionsArray.push_back(',');
      }
      first = false;
      sessionsArray.append(jsonQuote(entry.first));
    }
  }
  sessionsArray.push_back(']');

  std::string out = "{\"state\":";
  out.append(jsonQuote(phaseName()));
  out.append(",\"version\":");
  out.append(jsonQuote(kDaemonVersion));
  out.append(",\"distro\":");
  out.append(jsonQuote(config_.runtime.distro));
  out.append(",\"rootfs\":");
  out.append(jsonQuote(rootfs));
  out.append(",\"keep_awake\":");
  out.append(jsonBool(keepAwake_.load()));
  out.append(",\"allow_sudo\":");
  out.append(jsonBool(allowSudoConfigured));
  out.append(",\"active_allow_sudo\":");
  out.append(jsonBool(activeAllowSudo));
  out.append(",\"pivot_root\":");
  out.append(jsonBool(usedPivotRoot));
  out.append(",\"pid_ns\":");
  out.append(jsonBool(pidNamespace));
  out.append(",\"ipc_ns\":");
  out.append(jsonBool(ipcNamespace));
  out.append(",\"uts_ns\":");
  out.append(jsonBool(utsNamespace));
  out.append(",\"hidepid\":");
  out.append(jsonBool(hidepid));
  out.append(",\"direct_io\":");
  out.append(jsonBool(directIo));
  out.append(",\"fsck_status\":");
  out.append(jsonQuote(fsckStatus));
  out.append(",\"fsck_message\":");
  out.append(jsonQuote(fsckMessage));
  out.append(",\"rootfs_total_bytes\":");
  out.append(jsonNumber(usage.totalBytes));
  out.append(",\"rootfs_used_bytes\":");
  out.append(jsonNumber(usage.usedBytes));
  out.append(",\"rootfs_free_bytes\":");
  out.append(jsonNumber(usage.freeBytes));
  out.append(",\"rootfs_image_bytes\":");
  out.append(jsonNumber(usage.imageBytes));
  out.append(",\"data_free_bytes\":");
  out.append(jsonNumber(usage.dataFreeBytes));
  out.append(",\"self_update_supported\":");
  out.append(jsonBool(SelfUpdate::supported(config_.stateDir, selfExePath_)));
  const bool usbAllowSudo = config_.runtime.hostPtyMode ? allowSudoConfigured : activeAllowSudo;
  out.append(",\"usb_supported\":");
  out.append(jsonBool(usbSupported_));
  out.append(",\"usb_policy\":");
  out.append(jsonQuote(UsbPolicy::policyName(usbPolicyFor(usbAllowSudo))));
  out.append(",\"usb_grants\":");
  out.append(jsonNumber(static_cast<std::int64_t>(usbGrants_.size())));
  out.append(",\"usb_revision\":");
  out.append(jsonNumber(static_cast<std::int64_t>(usbGrants_.revision())));
  out.append(",\"usb_uevents\":");
  out.append(jsonBool(usbSupported_ && usbMonitorStarted_ && usbMonitor_.netlinkActive()));
  out.append(",\"uid\":");
  out.append(jsonNumber(static_cast<std::int64_t>(containerUid)));
  out.append(",\"sessions\":");
  out.append(sessionsArray);
  out.append(",\"pid\":");
  out.append(jsonNumber(static_cast<std::int64_t>(pid)));
  out.append(",\"uptime_sec\":");
  out.append(jsonNumber(uptime));
  out.push_back('}');
  return out;
}

std::string Daemon::sessionsJson() {
  std::vector<ContainerRuntime::LiveSession> liveSessions;
  bool hasLiveSessions = false;
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    if (refreshRuntimeState() && !config_.runtime.hostPtyMode) {
      hasLiveSessions = runtime_.listLiveSessionsDetailed(liveSessions);
    }
  }
  if (hasLiveSessions) {
    reconcileLiveSessions(liveSessions);
  }

  std::string out = "{\"sessions\":[";
  std::lock_guard<std::mutex> guard(sessionsMutex_);
  bool first = true;
  for (const auto& entry : sessions_) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    out.append("{\"name\":");
    out.append(jsonQuote(entry.first));
    out.append(",\"clients\":");
    out.append(jsonNumber(entry.second.clients));
    out.append(",\"cols\":");
    out.append(jsonNumber(entry.second.cols));
    out.append(",\"rows\":");
    out.append(jsonNumber(entry.second.rows));
    if (entry.second.activityEpochSeconds > 0) {
      out.append(",\"activity\":");
      out.append(jsonNumber(entry.second.activityEpochSeconds));
    }
    out.push_back('}');
  }
  out.append("]}");
  return out;
}

bool Daemon::refreshRuntimeState() {
  const bool isRunning = runtime_.running();
  if (config_.runtime.hostPtyMode || isRunning) {
    return isRunning;
  }
  const DaemonPhase current = phase_.load();
  if (current == DaemonPhase::kRunning || current == DaemonPhase::kStarting) {
    phase_.store(DaemonPhase::kStopped);
    {
      std::lock_guard<std::mutex> guard(sessionsMutex_);
      sessions_.clear();
    }
    dropUsbGrantsUnlocked("unplugged");
    eventBus_.publish(buildStateEvent("stopped"));
  }
  return false;
}

std::string Daemon::phaseName() const {
  switch (phase_.load()) {
    case DaemonPhase::kStopped:
      return "stopped";
    case DaemonPhase::kStarting:
      return "starting";
    case DaemonPhase::kRunning:
      return "running";
    case DaemonPhase::kStopping:
      return "stopping";
    case DaemonPhase::kHostPty:
      return "host-pty";
  }
  return "stopped";
}

std::string Daemon::generateBootNonce() {
  unsigned char raw[8] = {0};
  bool ok = false;
  const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    std::size_t total = 0;
    while (total < sizeof(raw)) {
      const ssize_t n = ::read(fd, raw + total, sizeof(raw) - total);
      if (n <= 0) {
        break;
      }
      total += static_cast<std::size_t>(n);
    }
    ::close(fd);
    ok = (total == sizeof(raw));
  }
  if (!ok) {
    const std::uint64_t fallback = static_cast<std::uint64_t>(monotonicMilliseconds()) ^
                                   (static_cast<std::uint64_t>(::getpid()) << 32);
    std::memcpy(raw, &fallback, sizeof(raw));
  }
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(sizeof(raw) * 2);
  for (const unsigned char byte : raw) {
    out.push_back(kHex[(byte >> 4) & 0x0Fu]);
    out.push_back(kHex[byte & 0x0Fu]);
  }
  return out;
}

bool Daemon::acquireSingletonLock(std::string& error) {
  if (!ensureDirectory(parentDirectory(config_.lockFilePath), 0700)) {
    error = "cannot create directory for " + config_.lockFilePath;
    return false;
  }
  UniqueFd fd(::open(config_.lockFilePath.c_str(),
                     O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
  if (!fd.valid()) {
    error = "cannot open lock file " + config_.lockFilePath + ": " + std::strerror(errno);
    return false;
  }
  if (::flock(fd.get(), LOCK_EX | LOCK_NB) != 0) {
    const int lockErrno = errno;
    error = "another pockd instance already holds " + config_.lockFilePath + ": " +
            std::strerror(lockErrno);
    return false;
  }
  lockFd_ = std::move(fd);
  const std::string line = std::to_string(static_cast<long>(::getpid())) + "\n";
  if (::ftruncate(lockFd_.get(), 0) == 0) {
    const bool written = writeAllFd(lockFd_.get(), line);
    (void)written;
  }
  return true;
}

void Daemon::releaseSingletonLock() {
  if (lockFd_.valid()) {
    ::flock(lockFd_.get(), LOCK_UN);
    lockFd_.reset();
  }
}

int Daemon::acceptSocket(int listenerFd) {
#if defined(__linux__) && defined(SOCK_CLOEXEC)
  const int accepted = ::accept4(listenerFd, nullptr, nullptr, SOCK_CLOEXEC);
  if (accepted >= 0) {
    return accepted;
  }
  if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP) {
    return -1;
  }
#endif
  const int fallback = ::accept(listenerFd, nullptr, nullptr);
  if (fallback >= 0) {
    setCloseOnExec(fallback);
  }
  return fallback;
}

void Daemon::refuseAndClose(int fd, const char* refusal) {
  const std::size_t length = std::strlen(refusal);
#ifdef MSG_DONTWAIT
  const ssize_t ignored = ::send(fd, refusal, length, MSG_DONTWAIT);
#else
  const ssize_t ignored = ::send(fd, refusal, length, 0);
#endif
  (void)ignored;
  ::shutdown(fd, SHUT_RDWR);
  ::close(fd);
}

void Daemon::closeListener(UniqueFd& fd) {
  if (fd.valid()) {
    ::shutdown(fd.get(), SHUT_RDWR);
    fd.reset();
  }
}

int Daemon::createStreamSocket(int family) {
#if defined(__linux__) && defined(SOCK_CLOEXEC)
  const int fd = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd >= 0) {
    return fd;
  }
  if (errno != EINVAL && errno != EPROTONOSUPPORT) {
    return -1;
  }
#endif
  const int fallback = ::socket(family, SOCK_STREAM, 0);
  if (fallback >= 0) {
    setCloseOnExec(fallback);
  }
  return fallback;
}

bool Daemon::bindTcp(std::string& error) {
  if (config_.tcpPort < 0 || config_.tcpPort > 65535) {
    error = "invalid tcp port";
    return false;
  }
  UniqueFd fd(createStreamSocket(AF_INET));
  if (!fd.valid()) {
    error = std::string("socket failed: ") + std::strerror(errno);
    return false;
  }
  const int yes = 1;
  ::setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
  struct sockaddr_in address {};
  address.sin_family = AF_INET;
  address.sin_port = htons(static_cast<std::uint16_t>(config_.tcpPort));
  if (::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
    error = "cannot resolve 127.0.0.1";
    return false;
  }
  if (::bind(fd.get(), reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
    error = std::string("bind 127.0.0.1 failed: ") + std::strerror(errno);
    return false;
  }
  if (::listen(fd.get(), 16) != 0) {
    error = std::string("listen failed: ") + std::strerror(errno);
    return false;
  }
  struct sockaddr_in actual {};
  socklen_t actualLength = sizeof(actual);
  if (::getsockname(fd.get(), reinterpret_cast<struct sockaddr*>(&actual), &actualLength) == 0) {
    boundTcpPort_ = static_cast<int>(ntohs(actual.sin_port));
  } else {
    boundTcpPort_ = config_.tcpPort;
  }
  setCloseOnExec(fd.get());
  tcpFd_ = std::move(fd);
  return true;
}

int Daemon::inheritedAndroidSocket(const std::string& path) {
  const std::string variable = "ANDROID_SOCKET_" + baseName(path);
  const char* value = ::getenv(variable.c_str());
  if (value == nullptr || value[0] == '\0') {
    return -1;
  }
  char* end = nullptr;
  const long parsed = std::strtol(value, &end, 10);
  if (end == nullptr || *end != '\0' || parsed < 0 || parsed > 65535) {
    return -1;
  }
  const int fd = static_cast<int>(parsed);
  struct stat info {};
  if (::fstat(fd, &info) != 0 || !S_ISSOCK(info.st_mode)) {
    return -1;
  }
  return fd;
}

bool Daemon::bindUnixPath(const std::string& path, UniqueFd& outFd, mode_t mode,
                          std::string& error, bool* inherited) {
  if (path.empty()) {
    error = "empty unix socket path";
    return false;
  }
  const int donated = inheritedAndroidSocket(path);
  if (donated >= 0) {
    setCloseOnExec(donated);
    ::listen(donated, 16);
    outFd.reset(donated);
    if (inherited != nullptr) {
      *inherited = true;
    }
    return true;
  }
  struct sockaddr_un address {};
  if (path.size() + 1 > sizeof(address.sun_path)) {
    error = "unix socket path is too long";
    return false;
  }
  if (!ensureDirectory(parentDirectory(path), 0755)) {
    error = "cannot create directory for " + path;
    return false;
  }
  UniqueFd fd(createStreamSocket(AF_UNIX));
  if (!fd.valid()) {
    error = std::string("socket AF_UNIX failed: ") + std::strerror(errno);
    return false;
  }
  ::unlink(path.c_str());
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
  const mode_t previousMask = ::umask(0077);
  const int bindResult =
      ::bind(fd.get(), reinterpret_cast<struct sockaddr*>(&address), sizeof(address));
  const int bindErrno = errno;
  ::umask(previousMask);
  if (bindResult != 0) {
    error = "bind " + path + " failed: " + std::strerror(bindErrno);
    return false;
  }
  if (::chmod(path.c_str(), mode) != 0) {
    error = "chmod " + path + " failed: " + std::strerror(errno);
    fd.reset();
    ::unlink(path.c_str());
    return false;
  }
  if (::listen(fd.get(), 16) != 0) {
    error = std::string("listen failed: ") + std::strerror(errno);
    fd.reset();
    ::unlink(path.c_str());
    return false;
  }
  setCloseOnExec(fd.get());
  outFd = std::move(fd);
  return true;
}

bool Daemon::bindUnix(const std::string& path, UniqueFd& outFd, std::string& error) {
  if (!bindUnixPath(path, outFd, 0660, error, &unixInherited_)) {
    return false;
  }
  unixBound_ = true;
  return true;
}

bool Daemon::bindBridge(std::string& error) {
  if (!bindUnixPath(config_.bridgeSocketPath, bridgeFd_, 0660, error, &bridgeInherited_)) {
    return false;
  }
  bridgeBound_ = true;
  if (bridgeInherited_) {
    return true;
  }
  if (::geteuid() == 0) {
    const int result = ::chown(config_.bridgeSocketPath.c_str(), 0,
                               static_cast<gid_t>(config_.runtime.containerGid));
    (void)result;
  }
  return true;
}

void Daemon::configureClientSocketTimeout(int fd) {
  struct timeval tv {};
  tv.tv_sec = kClientWriteTimeoutMilliseconds / 1000;
  tv.tv_usec = (kClientWriteTimeoutMilliseconds % 1000) * 1000;
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

bool Daemon::tryRegisterBridgeClient(int fd, std::uint64_t& clientId) {
  std::lock_guard<std::mutex> guard(clientsMutex_);
  if (bridgeClients_.size() >= config_.maxBridgeClients) {
    return false;
  }
  clientId = nextClientId_++;
  bridgeClients_[clientId] = fd;
  return true;
}

void Daemon::unregisterBridgeClient(std::uint64_t id) {
  std::lock_guard<std::mutex> guard(clientsMutex_);
  bridgeClients_.erase(id);
}

bool Daemon::tryRegisterUnauthClient(int fd, std::uint64_t& clientId) {
  std::lock_guard<std::mutex> guard(clientsMutex_);
  const std::size_t unauthCap = std::min(config_.maxClients, kMaxUnauthClients);
  if (unauthClients_.size() >= unauthCap || clients_.size() >= config_.maxClients) {
    return false;
  }
  clientId = nextClientId_++;
  unauthClients_[clientId] = fd;
  return true;
}

bool Daemon::promoteClient(std::uint64_t id, int fd) {
  std::lock_guard<std::mutex> guard(clientsMutex_);
  unauthClients_.erase(id);
  if (clients_.size() >= config_.maxClients) {
    return false;
  }
  clients_[id] = fd;
  return true;
}

void Daemon::acceptControl(int listenerFd, bool unixPeer) {
  const int fd = acceptSocket(listenerFd);
  if (fd < 0) {
    return;
  }
  if (!unixPeer) {
    const int yes = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));
  }
  configureClientSocketTimeout(fd);
  std::uint64_t clientId = 0;
  if (!tryRegisterUnauthClient(fd, clientId)) {
    refuseAndClose(fd, "ERR too many clients\n");
    return;
  }
  spawnThread([this, fd, unixPeer, clientId]() {
    handleControlClient(fd, unixPeer, clientId);
    unregisterClient(clientId);
    ::close(fd);
  });
}

void Daemon::acceptBridge() {
  const int fd = acceptSocket(bridgeFd_.get());
  if (fd < 0) {
    return;
  }
  configureClientSocketTimeout(fd);
  std::uint64_t clientId = 0;
  if (!tryRegisterBridgeClient(fd, clientId)) {
    refuseAndClose(fd, "{\"ok\":false,\"error\":\"too many clients\"}\n");
    return;
  }
  spawnThread([this, fd, clientId]() {
    handleBridgeClient(fd);
    unregisterBridgeClient(clientId);
    ::close(fd);
  });
}

void Daemon::unregisterClient(std::uint64_t id) {
  std::lock_guard<std::mutex> guard(clientsMutex_);
  unauthClients_.erase(id);
  clients_.erase(id);
}

std::size_t Daemon::clientCount() {
  std::lock_guard<std::mutex> guard(clientsMutex_);
  return clients_.size();
}

void Daemon::shutdownClients() {
  std::lock_guard<std::mutex> guard(clientsMutex_);
  for (const auto& entry : unauthClients_) {
    ::shutdown(entry.second, SHUT_RDWR);
  }
  for (const auto& entry : clients_) {
    ::shutdown(entry.second, SHUT_RDWR);
  }
  for (const auto& entry : bridgeClients_) {
    ::shutdown(entry.second, SHUT_RDWR);
  }
}

void Daemon::spawnThread(std::function<void()> body) {
  auto finished = std::make_shared<std::atomic<bool>>(false);
  std::lock_guard<std::mutex> guard(threadsMutex_);
  reapThreadsLocked();
  ThreadSlot slot;
  slot.finished = finished;
  slot.worker = std::thread([body, finished]() {
    body();
    finished->store(true);
  });
  threads_.push_back(std::move(slot));
}

void Daemon::reapThreads() {
  std::lock_guard<std::mutex> guard(threadsMutex_);
  reapThreadsLocked();
}

void Daemon::reapThreadsLocked() {
  for (std::size_t index = 0; index < threads_.size();) {
    if (threads_[index].finished->load()) {
      if (threads_[index].worker.joinable()) {
        threads_[index].worker.join();
      }
      threads_.erase(threads_.begin() + static_cast<std::ptrdiff_t>(index));
      continue;
    }
    ++index;
  }
}

void Daemon::joinThreads() {
  std::vector<ThreadSlot> pending;
  {
    std::lock_guard<std::mutex> guard(threadsMutex_);
    pending = std::move(threads_);
    threads_.clear();
  }
  for (ThreadSlot& slot : pending) {
    if (slot.worker.joinable()) {
      slot.worker.join();
    }
  }
}

bool Daemon::checkPeerUid(int fd, std::int64_t allowedUid) {
  if (allowedUid < 0) {
    return true;
  }
#ifdef __linux__
  struct ucred credentials {};
  socklen_t length = sizeof(credentials);
  if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0) {
    return false;
  }
  return credentials.uid == 0 || static_cast<std::int64_t>(credentials.uid) == allowedUid;
#else
  uid_t peerUid = 0;
  gid_t peerGid = 0;
  if (::getpeereid(fd, &peerUid, &peerGid) != 0) {
    return false;
  }
  return peerUid == 0 || static_cast<std::int64_t>(peerUid) == allowedUid;
#endif
}

bool Daemon::waitReadable(int fd, int timeoutMilliseconds) {
  struct pollfd entry {};
  entry.fd = fd;
  entry.events = POLLIN;
  while (true) {
    const int ready = ::poll(&entry, 1, timeoutMilliseconds);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    return ready > 0 && (entry.revents & POLLIN) != 0;
  }
}

bool Daemon::readLineWithTimeout(int fd, LineReader& reader, std::string& line,
                                 int timeoutMilliseconds) {
  if (reader.nextLine(line)) {
    return true;
  }
  const std::int64_t deadline =
      timeoutMilliseconds >= 0 ? monotonicMilliseconds() + timeoutMilliseconds : -1;
  while (true) {
    int budget = timeoutMilliseconds;
    if (deadline >= 0) {
      const std::int64_t remaining = deadline - monotonicMilliseconds();
      if (remaining <= 0) {
        return false;
      }
      budget = static_cast<int>(remaining);
    }
    if (!waitReadable(fd, budget)) {
      return false;
    }
    char buffer[4096];
    const ssize_t received = ::read(fd, buffer, sizeof(buffer));
    if (received <= 0) {
      if (received < 0 && errno == EINTR) {
        continue;
      }
      return false;
    }
    if (!reader.append(buffer, static_cast<std::size_t>(received))) {
      return false;
    }
    if (reader.nextLine(line)) {
      return true;
    }
  }
}

std::string Daemon::generateHexNonce(std::size_t byteCount) {
  std::vector<unsigned char> raw(byteCount, 0);
  const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return std::string();
  }
  std::size_t total = 0;
  while (total < raw.size()) {
    const ssize_t received = ::read(fd, raw.data() + total, raw.size() - total);
    if (received <= 0) {
      if (received < 0 && errno == EINTR) {
        continue;
      }
      break;
    }
    total += static_cast<std::size_t>(received);
  }
  ::close(fd);
  if (total != raw.size()) {
    return std::string();
  }
  return toHexLower(raw.data(), raw.size());
}

bool Daemon::runMutualAuth(int fd, LineReader& reader, const std::string& clientNonceArgument) {
  const std::string clientNonce = TokenAuth::normalize(clientNonceArgument);
  if (!TokenAuth::isValidHexToken(clientNonce)) {
    return false;
  }
  const std::string serverNonce = generateHexNonce(kSha256DigestSize);
  if (serverNonce.size() != kTokenHexLength) {
    return false;
  }
  const std::string serverProof =
      TokenAuth::buildProof(token_, kServerProofLabel, clientNonce, serverNonce);
  if (!writeAllFd(fd, "CHALLENGE " + serverNonce + " " + serverProof + "\n")) {
    return false;
  }
  std::string proofLine;
  if (!readLineWithTimeout(fd, reader, proofLine, config_.authTimeoutMilliseconds)) {
    return false;
  }
  const ControlCommand proofCommand = parseControlCommand(proofLine);
  if (proofCommand.verb != "AUTH_PROOF") {
    return false;
  }
  return TokenAuth::verifyHmacProof(token_, kClientProofLabel, clientNonce, serverNonce,
                                    proofCommand.argument);
}

void Daemon::handleControlClient(int fd, bool unixPeer, std::uint64_t clientId) {
  if (unixPeer && !checkPeerUid(fd, config_.allowedUid)) {
    std::ignore = writeAllFd(fd, "ERR unauthorized\n");
    return;
  }
  LineReader reader(kMaxControlLine);
  std::string line;
  if (!readLineWithTimeout(fd, reader, line, config_.authTimeoutMilliseconds)) {
    std::ignore = writeAllFd(fd, "ERR unauthorized\n");
    return;
  }
  const ControlCommand authCommand = parseControlCommand(line);
  bool authenticated = false;
  bool mutuallyAuthenticated = false;
  if (authCommand.verb == "AUTH") {
    authenticated = TokenAuth::verify(token_, authCommand.argument);
  } else if (authCommand.verb == "AUTH_CHALLENGE") {
    authenticated = runMutualAuth(fd, reader, authCommand.argument);
    mutuallyAuthenticated = authenticated;
  }
  if (!authenticated) {
    std::ignore = writeAllFd(fd, "ERR unauthorized\n");
    return;
  }
  if (!promoteClient(clientId, fd)) {
    std::ignore = writeAllFd(fd, "ERR too many clients\n");
    return;
  }
  if (!writeAllFd(fd, "OK\n")) {
    return;
  }

  while (!stopRequested_.load()) {
    if (!readLineWithTimeout(fd, reader, line, -1)) {
      return;
    }
    const ControlCommand command = parseControlCommand(line);
    if (command.verb.empty()) {
      continue;
    }
    if (command.verb == "PING") {
      if (!writeAllFd(fd, "PONG\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "STATUS") {
      if (!writeAllFd(fd, "OK " + statusJson() + "\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "RESIZE_ROOTFS") {
      std::string reply;
      if (!handleResizeRootfs(command.argument, reply)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(reply) + "\n")) {
          return;
        }
        continue;
      }
      if (!writeAllFd(fd, "OK " + reply + "\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "USB_LIST") {
      if (!command.argument.empty()) {
        if (!writeAllFd(fd, "ERR USB_LIST takes no argument\n")) {
          return;
        }
        continue;
      }
      std::string payload;
      std::string error;
      if (!usbInventoryJson(payload, error)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      if (!writeAllFd(fd, "OK " + payload + "\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "USB_GRANT") {
      std::string reply;
      if (!handleUsbGrant(command.argument, mutuallyAuthenticated, reply)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(reply) + "\n")) {
          return;
        }
        continue;
      }
      if (!writeAllFd(fd, "OK " + reply + "\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "USB_REVOKE") {
      std::string reply;
      if (!handleUsbRevoke(command.argument, mutuallyAuthenticated, reply)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(reply) + "\n")) {
          return;
        }
        continue;
      }
      if (!writeAllFd(fd, "OK " + reply + "\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "HANDOFF_WRITE") {
      if (!handleHandoffWrite(fd, reader, command.argument, mutuallyAuthenticated)) {
        return;
      }
      continue;
    }
    if (command.verb == "SELF_UPDATE") {
      handleSelfUpdate(fd, reader, command.argument, mutuallyAuthenticated);
      return;
    }
    if (command.verb == "START") {
      std::string error;
      if (!startContainer(error)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      invalidateKitProbeCache();
      if (!writeAllFd(fd, "OK " + statusJson() + "\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "STOP") {
      if (!stopContainer()) {
        if (!writeAllFd(fd, "ERR another operation is in progress\n")) {
          return;
        }
        continue;
      }
      invalidateKitProbeCache();
      if (!writeAllFd(fd, "OK\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "SYNC_DNS") {
      std::vector<std::string> extraServers;
      std::string error;
      bool invalidArg = false;
      if (!command.argument.empty()) {
        std::size_t pos = 0;
        while (pos < command.argument.size()) {
          while (pos < command.argument.size() &&
                 (command.argument[pos] == ' ' || command.argument[pos] == ',' ||
                  command.argument[pos] == '\t')) {
            ++pos;
          }
          if (pos >= command.argument.size()) {
            break;
          }
          const std::size_t end = command.argument.find_first_of(" ,\t", pos);
          const std::string token = command.argument.substr(
              pos, end == std::string::npos ? std::string::npos : end - pos);
          if (!DnsSync::isValidAddress(token)) {
            invalidArg = true;
            error = "invalid dns server";
            break;
          }
          extraServers.push_back(token);
          pos = end == std::string::npos ? command.argument.size() : end + 1;
        }
      }
      bool ok = false;
      if (!invalidArg) {
        std::lock_guard<std::mutex> guard(runtimeMutex_);
        if (!config_.runtime.hostPtyMode && !runtime_.running()) {
          error = "container is not running";
        } else {
          ok = runtime_.syncDns(error, extraServers);
        }
      }
      if (!ok) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      if (!writeAllFd(fd, "OK\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "SYNC_CONTEXT") {
      std::string content;
      std::string error;
      if (!BridgeValidator::parseSyncContext(command.argument, content, error)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      bool ok = false;
      {
        std::lock_guard<std::mutex> guard(runtimeMutex_);
        if (!config_.runtime.hostPtyMode && !runtime_.running()) {
          error = "container is not running";
        } else {
          ok = runtime_.syncContext(content, error);
        }
      }
      if (!ok) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      if (!writeAllFd(fd, "OK\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "PROBE_KITS") {
      if (!command.argument.empty()) {
        if (!writeAllFd(fd, "ERR PROBE_KITS takes no argument\n")) {
          return;
        }
        continue;
      }
      std::string payload;
      std::string error;
      if (!probeKits(payload, error)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      if (!writeAllFd(fd, "OK " + payload + "\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "KEEP_AWAKE") {
      KeepAwakeAction action = KeepAwakeAction::kStatus;
      if (!BridgeValidator::parseKeepAwakeAction(command.argument, action)) {
        if (!writeAllFd(fd, "ERR expected on, off or status\n")) {
          return;
        }
        continue;
      }
      BridgeRequest request;
      request.command = BridgeCommand::kKeepAwake;
      request.keepAwakeAction = action;
      std::string response;
      std::ignore = applyBridgeRequest(request, response);
      if (!writeAllFd(fd, "OK {\"keep_awake\":" + jsonBool(keepAwake_.load()) + "}\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "SET_SUDO") {
      KeepAwakeAction action = KeepAwakeAction::kStatus;
      if (!BridgeValidator::parseKeepAwakeAction(command.argument, action)) {
        if (!writeAllFd(fd, "ERR expected on, off or status\n")) {
          return;
        }
        continue;
      }
      bool configured = true;
      bool activeAllowSudo = true;
      bool restartRequired = false;
      {
        std::lock_guard<std::mutex> guard(runtimeMutex_);
        if (action == KeepAwakeAction::kOn) {
          runtime_.setAllowSudo(true);
        } else if (action == KeepAwakeAction::kOff) {
          runtime_.setAllowSudo(false);
        }
        configured = runtime_.allowSudo();
        activeAllowSudo = runtime_.activeAllowSudo();
        restartRequired = !config_.runtime.hostPtyMode && runtime_.running() &&
                          (activeAllowSudo != configured);
      }
      invalidateKitProbeCache();
      if (!writeAllFd(fd, "OK {\"allow_sudo\":" + jsonBool(configured) +
                              ",\"active_allow_sudo\":" + jsonBool(activeAllowSudo) +
                              ",\"restart_required\":" + jsonBool(restartRequired) + "}\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "LIST_SESSIONS") {
      if (!writeAllFd(fd, "OK " + sessionsJson() + "\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "KILL_SESSION") {
      if (!isValidSessionName(command.argument)) {
        if (!writeAllFd(fd, "ERR invalid session name\n")) {
          return;
        }
        continue;
      }
      std::string error;
      bool ok = false;
      {
        std::lock_guard<std::mutex> guard(runtimeMutex_);
        ok = runtime_.killSession(command.argument, error);
      }
      if (!ok) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      removeSession(command.argument);
      if (!writeAllFd(fd, "OK\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "BRIDGE_EMIT") {
      BridgeRequest request;
      std::string error;
      if (!BridgeValidator::parseRequest(command.argument, request, error)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      if (request.command == BridgeCommand::kAsk) {
        if (!writeAllFd(fd, "ERR ask must be sent on the bridge socket\n")) {
          return;
        }
        continue;
      }
      std::string response;
      std::ignore = applyBridgeRequest(request, response);
      if (!writeAllFd(fd, "OK\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "BRIDGE_REPLY") {
      std::string askId;
      std::string reply;
      std::string error;
      if (!BridgeValidator::parseBridgeReply(command.argument, askId, reply, error)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      if (!resolvePendingAsk(askId, reply, error)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      if (!writeAllFd(fd, "OK\n")) {
        return;
      }
      continue;
    }
    if (command.verb == "SUBSCRIBE") {
      if (!writeAllFd(fd, "OK\n")) {
        return;
      }
      runSubscriberLoop(fd);
      return;
    }
    if (command.verb == "ATTACH") {
      AttachRequest request;
      std::string error;
      if (!parseAttachArgument(command.argument, request, error)) {
        if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
          return;
        }
        continue;
      }
      if (!writeAllFd(fd, "OK\n")) {
        return;
      }
      runAttachLoop(fd, request, reader.takeRemainder());
      return;
    }
    if (!writeAllFd(fd, "ERR unknown command\n")) {
      return;
    }
  }
}

void Daemon::invalidateKitProbeCache() {
  std::lock_guard<std::mutex> guard(kitProbeMutex_);
  kitProbeCache_.clear();
  kitProbeCachedAtMs_ = 0;
}

bool Daemon::probeKits(std::string& payload, std::string& error) {
  {
    std::unique_lock<std::mutex> guard(kitProbeMutex_);
    while (true) {
      if (!kitProbeCache_.empty() &&
          monotonicMillisecondsNow() - kitProbeCachedAtMs_ < kKitProbeCacheMilliseconds) {
        payload = kitProbeCache_;
        return true;
      }
      if (!kitProbeInFlight_) {
        break;
      }
      kitProbeDone_.wait(guard);
    }
    kitProbeInFlight_ = true;
  }
  std::string raw;
  bool ok = false;
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    ok = runtime_.runKitProbe(false, raw, error);
  }
  if (ok) {
    ok = BridgeValidator::parseKitProbeReply(raw, payload, error);
  }
  {
    std::lock_guard<std::mutex> guard(kitProbeMutex_);
    if (ok) {
      kitProbeCache_ = payload;
      kitProbeCachedAtMs_ = monotonicMillisecondsNow();
    }
    kitProbeInFlight_ = false;
  }
  kitProbeDone_.notify_all();
  return ok;
}

std::string Daemon::sanitizeMessage(const std::string& message) {
  std::string out;
  out.reserve(message.size());
  for (const char raw : message) {
    const auto byte = static_cast<unsigned char>(raw);
    if (byte < 0x20u || byte == 0x7Fu) {
      out.push_back(' ');
      continue;
    }
    out.push_back(raw);
  }
  if (out.empty()) {
    out = "unspecified error";
  }
  if (out.size() > 480) {
    out.resize(480);
  }
  return out;
}

bool Daemon::handleResizeRootfs(const std::string& argument, std::string& reply) {
  const std::vector<std::string> words = splitWhitespace(argument);
  std::uint32_t targetMegabytes = 0;
  if (words.size() != 1 ||
      !parseBoundedUnsigned(words[0], static_cast<std::uint32_t>(kMaxRootfsTargetMegabytes),
                            targetMegabytes) ||
      targetMegabytes == 0) {
    reply = "expected RESIZE_ROOTFS <target_mb> from 1 to " +
            std::to_string(kMaxRootfsTargetMegabytes);
    return false;
  }
  if (!beginMutation()) {
    reply = "another operation is in progress";
    return false;
  }
  bool containerRunning = false;
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    containerRunning = !config_.runtime.hostPtyMode && runtime_.running();
  }
  if (containerRunning) {
    endMutation();
    reply = "stop container before resizing rootfs";
    return false;
  }
  const std::uint64_t targetBytes =
      static_cast<std::uint64_t>(targetMegabytes) * 1024ull * 1024ull;
  const ContainerRuntime::ResizeOutcome outcome = runtime_.resizeRootfsImage(targetBytes);
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    runtime_.applyResizeOutcome(outcome);
  }
  endMutation();
  if (!outcome.ok) {
    reply = outcome.error;
    return false;
  }
  reply = "{\"rootfs_total_bytes\":" + jsonNumber(outcome.totalBytes) +
          ",\"rootfs_used_bytes\":-1,\"rootfs_free_bytes\":-1,\"rootfs_image_bytes\":" +
          jsonNumber(outcome.imageBytes) + ",\"data_free_bytes\":" +
          jsonNumber(outcome.dataFreeBytes) + "}";
  return true;
}

void Daemon::rejectUpdateAndDrain(int fd, const std::string& message) {
  std::ignore = writeAllFd(fd, "ERR " + message + "\n");
  ::shutdown(fd, SHUT_WR);
  const std::int64_t deadline = monotonicMilliseconds() + kUpdateRejectDrainMilliseconds;
  std::size_t drained = 0;
  while (drained < kUpdateRejectDrainBytes) {
    const std::int64_t budget = deadline - monotonicMilliseconds();
    if (budget <= 0 || !waitReadable(fd, static_cast<int>(budget))) {
      return;
    }
    char scratch[16384];
    const ssize_t received = ::read(fd, scratch, sizeof(scratch));
    if (received > 0) {
      drained += static_cast<std::size_t>(received);
      continue;
    }
    if (received < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
      continue;
    }
    return;
  }
}

bool Daemon::handleHandoffWrite(int fd, LineReader& reader, const std::string& argument,
                                bool mutuallyAuthenticated) {
  std::string pending = reader.takeRemainder();
  if (!mutuallyAuthenticated) {
    rejectUpdateAndDrain(fd, "mutual authentication required for handoff write");
    return false;
  }
  HandoffWriteRequest request;
  std::string error;
  if (!HandoffValidator::parseWrite(argument, request, error)) {
    rejectUpdateAndDrain(fd, sanitizeMessage(error));
    return false;
  }
  {
    const std::int64_t nowMs = monotonicMilliseconds();
    std::lock_guard<std::mutex> guard(rateLimitMutex_);
    if (!handoffWriteBucket_.tryConsume(nowMs)) {
      rejectUpdateAndDrain(fd, "handoff rate limit exceeded");
      return false;
    }
  }
  bool ready = false;
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    ready = !config_.runtime.contextHomePath.empty() ||
            (!config_.runtime.hostPtyMode && runtime_.running());
  }
  if (!ready) {
    rejectUpdateAndDrain(fd, "container is not running");
    return false;
  }
  std::string body;
  if (!readExactFromClient(fd, pending, request.size, body,
                           kHandoffBodyReadTimeoutMilliseconds)) {
    std::ignore = writeAllFd(fd, "ERR cannot read the handoff body from the client\n");
    return false;
  }
  if (!reader.restoreRemainder(pending)) {
    std::ignore = writeAllFd(fd, "ERR pipelined command exceeds the control line limit\n");
    return false;
  }
  bool written = false;
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    const bool stillReady = !config_.runtime.contextHomePath.empty() ||
                            (!config_.runtime.hostPtyMode && runtime_.running());
    if (!stillReady) {
      error = "container is not running";
    } else {
      written = runtime_.writeHandoffFile(request.fileName, body, error);
    }
  }
  if (!written) {
    if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
      return false;
    }
    return true;
  }
  std::string path;
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    path = runtime_.handoffFilePath(request.fileName);
  }
  return writeAllFd(fd, "OK {\"path\":" + jsonQuote(path) + ",\"bytes\":" +
                            jsonNumber(static_cast<std::int64_t>(body.size())) + "}\n");
}

void Daemon::handleSelfUpdate(int fd, LineReader& reader, const std::string& argument,
                              bool mutuallyAuthenticated) {
  std::string pending = reader.takeRemainder();
  if (!mutuallyAuthenticated) {
    rejectUpdateAndDrain(fd, "mutual authentication required for self-update");
    return;
  }
  const std::vector<std::string> words = splitWhitespace(argument);
  std::uint32_t binarySize = 0;
  std::uint32_t signatureSize = 0;
  if (words.size() != 2 ||
      !parseBoundedUnsigned(words[0], static_cast<std::uint32_t>(kMaxUpdateBinaryBytes),
                            binarySize) ||
      !parseBoundedUnsigned(words[1], static_cast<std::uint32_t>(kMaxUpdateSignatureBytes),
                            signatureSize)) {
    rejectUpdateAndDrain(fd,
                         "expected SELF_UPDATE <binary_size> <sig_size> within the size limits");
    return;
  }
  if (signatureSize < kMinUpdateSignatureBytes) {
    rejectUpdateAndDrain(fd, "the update manifest size is out of range");
    return;
  }
  if (static_cast<std::uint64_t>(binarySize) < SelfUpdate::minimumBinaryBytes()) {
    rejectUpdateAndDrain(fd, "the update binary size is out of range");
    return;
  }
  if (!SelfUpdate::supported(config_.stateDir, selfExePath_)) {
    rejectUpdateAndDrain(fd, "self-update not supported on this installation");
    return;
  }
  if (!beginMutation()) {
    rejectUpdateAndDrain(fd, "another operation is in progress");
    return;
  }
  std::string version;
  std::string error;
  bool streamAlive = true;
  if (!runSelfUpdate(fd, pending, binarySize, signatureSize, version, error, streamAlive)) {
    endMutation();
    const std::string message = sanitizeMessage(error);
    if (streamAlive) {
      rejectUpdateAndDrain(fd, message);
    } else {
      std::ignore = writeAllFd(fd, "ERR " + message + "\n");
    }
    return;
  }
  std::ignore = writeAllFd(fd, "OK {\"version\":" + jsonQuote(version) + ",\"restarting\":true}\n");
  pendingReexecPath_ = selfExePath_;
  requestStop();
}

bool Daemon::runSelfUpdate(int fd, std::string& pending, std::uint64_t binarySize,
                           std::size_t signatureSize, std::string& version, std::string& error,
                           bool& streamAlive) {
  std::string manifestRaw;
  if (!readExactFromClient(fd, pending, signatureSize, manifestRaw,
                           kUpdateManifestReadTimeoutMilliseconds)) {
    error = "cannot read the update manifest from the client";
    streamAlive = false;
    return false;
  }
  UpdateManifest manifest;
  if (!SelfUpdate::parseManifest(manifestRaw, manifest, error)) {
    return false;
  }
  if (manifest.arch != SelfUpdate::expectedArch()) {
    error = "the update manifest targets arch " + manifest.arch + " instead of " +
            SelfUpdate::expectedArch();
    return false;
  }
  if (manifest.size != binarySize) {
    error = "the update manifest declares " + std::to_string(manifest.size) +
            " bytes instead of " + std::to_string(binarySize);
    return false;
  }
  if (SelfUpdate::compareSemver(manifest.version, kDaemonVersion) <= 0) {
    error = "the update version " + manifest.version + " is not newer than " + kDaemonVersion;
    return false;
  }
  if (!ed25519Verify(updatePublicKey_, manifest.signedPayload, manifest.signature)) {
    error = "the update manifest signature does not match the pinned release key";
    return false;
  }
  std::string stagedPath;
  UniqueFd stagedFd;
  if (!SelfUpdate::createStagedFile(config_.stateDir, stagedPath, stagedFd, error)) {
    return false;
  }
  const bool streamed = streamUpdateBinary(fd, pending, binarySize, stagedFd.get(), manifest,
                                           error, streamAlive);
  stagedFd.reset();
  if (!streamed || !SelfUpdate::probeStagedBinary(stagedPath, manifest.version, error)) {
    ::unlink(stagedPath.c_str());
    return false;
  }
  stopContainerUnderMutation();
  closeVerifiedExeFd();
  if (!SelfUpdate::installStagedBinary(stagedPath, selfExePath_, config_.stateDir,
                                       verifiedExeFd_, error)) {
    ::unlink(stagedPath.c_str());
    return false;
  }
  version = manifest.version;
  return true;
}

bool Daemon::streamUpdateBinary(int fd, std::string& pending, std::uint64_t binarySize,
                                int stagedFd, const UpdateManifest& manifest, std::string& error,
                                bool& streamAlive) {
  Sha256 digest;
  unsigned char head[kUpdateHeaderProbeBytes] = {0};
  std::size_t headFilled = 0;
  std::uint64_t remaining = binarySize;
  const std::int64_t deadline = monotonicMilliseconds() + kUpdateStreamTimeoutMilliseconds;
  while (remaining > 0) {
    if (pending.empty()) {
      const std::int64_t budget = deadline - monotonicMilliseconds();
      if (budget <= 0 || !waitReadable(fd, static_cast<int>(budget))) {
        error = "timed out while receiving the update binary";
        streamAlive = false;
        return false;
      }
      char buffer[65536];
      const std::size_t want = remaining < sizeof(buffer) ? static_cast<std::size_t>(remaining)
                                                          : sizeof(buffer);
      const ssize_t received = ::read(fd, buffer, want);
      if (received <= 0) {
        if (received < 0 && errno == EINTR) {
          continue;
        }
        error = "the client closed the connection while sending the update binary";
        streamAlive = false;
        return false;
      }
      pending.assign(buffer, static_cast<std::size_t>(received));
    }
    const std::size_t take = pending.size() < remaining ? pending.size()
                                                        : static_cast<std::size_t>(remaining);
    digest.update(pending.data(), take);
    if (!writeAllFd(stagedFd, pending.data(), take)) {
      error = std::string("cannot write the staged update binary: ") + std::strerror(errno);
      return false;
    }
    if (headFilled < sizeof(head)) {
      const std::size_t room = sizeof(head) - headFilled;
      const std::size_t copy = take < room ? take : room;
      std::memcpy(head + headFilled, pending.data(), copy);
      headFilled += copy;
    }
    pending.erase(0, take);
    remaining -= take;
  }
  unsigned char computed[kSha256DigestSize] = {0};
  digest.finish(computed);
  if (toHexLower(computed, sizeof(computed)) != manifest.sha256Hex) {
    error = "the update binary does not match the sha256 in the manifest";
    return false;
  }
  if (!SelfUpdate::hasExpectedExecutableHeader(head, headFilled)) {
    error = "the update binary is not a native executable for this platform";
    return false;
  }
  if (::fchmod(stagedFd, 0700) != 0) {
    error = std::string("cannot make the staged update binary executable: ") +
            std::strerror(errno);
    return false;
  }
  if (::fsync(stagedFd) != 0) {
    error = std::string("cannot flush the staged update binary: ") + std::strerror(errno);
    return false;
  }
  return true;
}

bool Daemon::readExactFromClient(int fd, std::string& pending, std::size_t count, std::string& out,
                                 int timeoutMilliseconds) {
  out.clear();
  out.reserve(count);
  const std::int64_t deadline = monotonicMilliseconds() + timeoutMilliseconds;
  while (out.size() < count) {
    if (!pending.empty()) {
      const std::size_t take = std::min(pending.size(), count - out.size());
      out.append(pending, 0, take);
      pending.erase(0, take);
      continue;
    }
    const std::int64_t budget = deadline - monotonicMilliseconds();
    if (budget <= 0 || !waitReadable(fd, static_cast<int>(budget))) {
      return false;
    }
    char buffer[4096];
    const std::size_t want = std::min(sizeof(buffer), count - out.size());
    const ssize_t received = ::read(fd, buffer, want);
    if (received <= 0) {
      if (received < 0 && errno == EINTR) {
        continue;
      }
      return false;
    }
    out.append(buffer, static_cast<std::size_t>(received));
  }
  return true;
}

void Daemon::closeVerifiedExeFd() { verifiedExeFd_.reset(); }

void Daemon::reconcileSudoArgument(std::vector<std::string>& storage) {
  bool allowSudo = true;
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    allowSudo = runtime_.allowSudo();
  }
  static const std::string kNoSudo = "--no-sudo";
  if (allowSudo) {
    storage.erase(std::remove(storage.begin(), storage.end(), kNoSudo), storage.end());
    return;
  }
  for (const std::string& entry : storage) {
    if (entry == kNoSudo) {
      return;
    }
  }
  storage.push_back(kNoSudo);
}

int Daemon::performReexec() {
  std::vector<std::string> storage = config_.originalArgs;
  if (storage.empty()) {
    storage.push_back(pendingReexecPath_);
  }
  reconcileSudoArgument(storage);
  std::vector<char*> arguments;
  arguments.reserve(storage.size() + 1);
  for (std::string& entry : storage) {
    arguments.push_back(&entry[0]);
  }
  arguments.push_back(nullptr);
  std::fflush(stdout);
  std::fflush(stderr);
#ifdef __linux__
  if (verifiedExeFd_.valid()) {
    ::syscall(SYS_execveat, verifiedExeFd_.get(), "", arguments.data(), environ, AT_EMPTY_PATH);
  } else {
    errno = EBADF;
  }
#else
  ::execv(pendingReexecPath_.c_str(), arguments.data());
#endif
  std::fprintf(stderr, "pockd: cannot restart %s after the update: %s\n",
               pendingReexecPath_.c_str(), std::strerror(errno));
  closeVerifiedExeFd();
  if (SelfUpdate::restorePreviousBinary(config_.stateDir, pendingReexecPath_)) {
    std::fprintf(stderr, "pockd: rolled back to the previous binary at %s\n",
                 pendingReexecPath_.c_str());
    ::execv(pendingReexecPath_.c_str(), arguments.data());
    std::fprintf(stderr, "pockd: cannot restart the rolled back binary: %s\n",
                 std::strerror(errno));
  }
  return 1;
}

bool Daemon::startContainer(std::string& error) {
  if (!beginMutation()) {
    error = "another operation is in progress";
    return false;
  }
  const bool started = startContainerUnderMutation(error);
  endMutation();
  return started;
}

bool Daemon::startContainerUnderMutation(std::string& error) {
  std::lock_guard<std::mutex> guard(runtimeMutex_);
  if (config_.runtime.hostPtyMode) {
    phase_.store(DaemonPhase::kHostPty);
    std::string ignored;
    return runtime_.start(ignored);
  }
  if (runtime_.running()) {
    phase_.store(DaemonPhase::kRunning);
    return true;
  }
  phase_.store(DaemonPhase::kStarting);
  eventBus_.publish(buildStateEvent("starting"));
  if (!runtime_.start(error)) {
    phase_.store(DaemonPhase::kStopped);
    eventBus_.publish(buildStateEvent("stopped"));
    return false;
  }
  phase_.store(DaemonPhase::kRunning);
  eventBus_.publish(buildStateEvent("running"));
  return true;
}

bool Daemon::stopContainer() {
  if (!beginMutation()) {
    return false;
  }
  stopContainerUnderMutation();
  endMutation();
  return true;
}

void Daemon::stopContainerUnderMutation() {
  cancelAllPendingAsks("cancelled");
  std::lock_guard<std::mutex> guard(runtimeMutex_);
  if (config_.runtime.hostPtyMode) {
    return;
  }
  phase_.store(DaemonPhase::kStopping);
  eventBus_.publish(buildStateEvent("stopping"));
  dropUsbGrantsUnlocked("revoked");
  runtime_.stop();
  {
    std::lock_guard<std::mutex> sessionsGuard(sessionsMutex_);
    sessions_.clear();
  }
  phase_.store(DaemonPhase::kStopped);
  eventBus_.publish(buildStateEvent("stopped"));
}

void Daemon::runSubscriberLoop(int fd) {
  auto subscriber = eventBus_.subscribe();
  std::int64_t lastHeartbeatMs = monotonicMilliseconds();
  bool alive = true;
  while (alive && !stopRequested_.load()) {
    struct pollfd fds[2];
    fds[0].fd = fd;
    fds[0].events = POLLIN;
    fds[0].revents = 0;
    fds[1].fd = subscriber->wakeFd();
    fds[1].events = POLLIN;
    fds[1].revents = 0;
    const int ready = ::poll(fds, fds[1].fd >= 0 ? 2 : 1, 1000);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if ((fds[0].revents & (POLLHUP | POLLERR)) != 0) {
      break;
    }
    if ((fds[0].revents & POLLIN) != 0) {
      char scratch[1024];
      const ssize_t received = ::read(fd, scratch, sizeof(scratch));
      if (received <= 0) {
        break;
      }
    }
    for (const std::string& event : subscriber->drain()) {
      if (!writeAllFd(fd, event + "\n")) {
        alive = false;
        break;
      }
    }
    const std::int64_t nowMs = monotonicMilliseconds();
    if (alive && nowMs - lastHeartbeatMs >= kSubscriberHeartbeatSeconds * 1000) {
      lastHeartbeatMs = nowMs;
      if (!writeAllFd(fd, buildPingEvent() + "\n")) {
        break;
      }
    }
  }
  eventBus_.unsubscribe(subscriber);
}

void Daemon::registerSession(const std::string& name, std::uint16_t cols, std::uint16_t rows) {
  std::lock_guard<std::mutex> guard(sessionsMutex_);
  SessionInfo& info = sessions_[name];
  info.clients += 1;
  info.cols = cols;
  info.rows = rows;
}

void Daemon::updateSession(const std::string& name, std::uint16_t cols, std::uint16_t rows) {
  std::lock_guard<std::mutex> guard(sessionsMutex_);
  const auto found = sessions_.find(name);
  if (found == sessions_.end()) {
    return;
  }
  found->second.cols = cols;
  found->second.rows = rows;
}

void Daemon::reconcileLiveSessions(const std::vector<ContainerRuntime::LiveSession>& liveSessions) {
  std::lock_guard<std::mutex> guard(sessionsMutex_);
  for (auto it = sessions_.begin(); it != sessions_.end();) {
    const bool present =
        std::find_if(liveSessions.begin(), liveSessions.end(),
                     [&it](const ContainerRuntime::LiveSession& candidate) {
                       return candidate.name == it->first;
                     }) != liveSessions.end();
    if (it->second.clients <= 0 && !present) {
      it = sessions_.erase(it);
    } else {
      ++it;
    }
  }
  for (const ContainerRuntime::LiveSession& entry : liveSessions) {
    SessionInfo& info = sessions_[entry.name];
    if (entry.activityEpochSeconds > info.activityEpochSeconds) {
      info.activityEpochSeconds = entry.activityEpochSeconds;
    }
  }
}

void Daemon::removeSession(const std::string& name) {
  std::lock_guard<std::mutex> guard(sessionsMutex_);
  sessions_.erase(name);
}

void Daemon::unregisterSession(const std::string& name, bool keepDetached) {
  std::lock_guard<std::mutex> guard(sessionsMutex_);
  const auto found = sessions_.find(name);
  if (found == sessions_.end()) {
    return;
  }
  if (found->second.clients > 0) {
    found->second.clients -= 1;
  }
  if (found->second.clients <= 0 && !keepDetached) {
    sessions_.erase(found);
  }
}

void Daemon::drainPtyTail(int clientFd, int masterFd, bool& clientAlive) {
  if (masterFd < 0) {
    return;
  }
  std::string tail;
  tail.resize(kPtyChunkSize);
  while (true) {
    if (!waitReadable(masterFd, 0)) {
      break;
    }
    const ssize_t received = ::read(masterFd, &tail[0], tail.size());
    if (received <= 0) {
      break;
    }
    if (!clientAlive) {
      continue;
    }
    if (!writeAllFd(clientFd, encodeDataFrame(
                                  std::string_view(tail.data(),
                                                   static_cast<std::size_t>(received))))) {
      clientAlive = false;
    }
  }
}

void Daemon::runAttachLoop(int fd, const AttachRequest& request, std::string initialBuffer) {
  PtySession session;
  std::string error;
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    if (!runtime_.running()) {
      error = "container is not running";
    } else if (!runtime_.spawnSession(request.session, request.cols, request.rows, session,
                                      error)) {
      session.masterFd = -1;
    }
  }
  if (session.masterFd < 0) {
    const std::string reason = error.empty() ? std::string("cannot start session") : error;
    std::ignore = writeAllFd(fd, encodeErrorFrame(sanitizeMessage(reason)));
    return;
  }

  setNonBlocking(session.masterFd);
  registerSession(request.session, request.cols, request.rows);
  std::string frameBuffer = std::move(initialBuffer);
  std::string ptyWriteQueue;
  std::int64_t lastHeartbeatMs = monotonicMilliseconds();
  bool clientAlive = true;
  bool childAlive = true;
  std::int32_t exitCode = 0;

  while (clientAlive && !stopRequested_.load()) {
    bool decodeFailed = false;
    while (ptyWriteQueue.size() < kPtyWriteQueueLimit) {
      Frame frame;
      const FrameDecodeStatus status = decodeFrame(frameBuffer, frame);
      if (status == FrameDecodeStatus::kNeedMore) {
        break;
      }
      if (status != FrameDecodeStatus::kOk) {
        decodeFailed = true;
        break;
      }
      if (frame.type == FrameType::kData) {
        ptyWriteQueue.append(frame.payload);
        continue;
      }
      if (frame.type == FrameType::kResize) {
        std::uint16_t cols = 0;
        std::uint16_t rows = 0;
        if (parseResizePayload(frame.payload, cols, rows)) {
          std::ignore = ContainerRuntime::setWindowSize(session.masterFd, cols, rows);
          updateSession(request.session, cols, rows);
        }
        continue;
      }
      if (frame.type == FrameType::kHeartbeat) {
        if (!writeAllFd(fd, encodeHeartbeatFrame())) {
          clientAlive = false;
          break;
        }
        continue;
      }
      if (frame.type == FrameType::kExit || frame.type == FrameType::kError) {
        clientAlive = false;
        break;
      }
    }
    if (decodeFailed) {
      std::ignore = writeAllFd(fd, encodeErrorFrame("malformed frame"));
      break;
    }
    if (!clientAlive) {
      break;
    }
    if (frameBuffer.size() > kFrameHeaderSize + kMaxFramePayload) {
      std::ignore = writeAllFd(fd, encodeErrorFrame("frame buffer overflow"));
      break;
    }

    struct pollfd fds[2];
    fds[0].fd = fd;
    fds[0].events = ptyWriteQueue.size() >= kPtyWriteQueueLimit ? 0 : POLLIN;
    fds[0].revents = 0;
    fds[1].fd = session.masterFd;
    fds[1].events = static_cast<short>(POLLIN | (ptyWriteQueue.empty() ? 0 : POLLOUT));
    fds[1].revents = 0;
    const int ready = ::poll(fds, 2, 1000);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if ((fds[1].revents & POLLOUT) != 0 && !ptyWriteQueue.empty()) {
      const ssize_t written =
          ::write(session.masterFd, ptyWriteQueue.data(), ptyWriteQueue.size());
      if (written > 0) {
        ptyWriteQueue.erase(0, static_cast<std::size_t>(written));
      } else if (written == 0 ||
                 (written < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
        childAlive = false;
        break;
      }
    }
    if ((fds[1].revents & POLLIN) != 0) {
      std::string chunk;
      chunk.resize(kPtyChunkSize);
      const ssize_t received = ::read(session.masterFd, &chunk[0], chunk.size());
      if (received > 0) {
        chunk.resize(static_cast<std::size_t>(received));
        if (!writeAllFd(fd, encodeDataFrame(chunk))) {
          clientAlive = false;
          break;
        }
      } else if (received == 0 || (received < 0 && errno != EINTR && errno != EAGAIN)) {
        childAlive = false;
        break;
      }
    } else if ((fds[1].revents & (POLLHUP | POLLERR)) != 0) {
      childAlive = false;
      break;
    }
    if ((fds[0].revents & POLLIN) != 0) {
      char buffer[8192];
      const ssize_t received = ::read(fd, buffer, sizeof(buffer));
      if (received > 0) {
        frameBuffer.append(buffer, static_cast<std::size_t>(received));
      } else if (received == 0 || (received < 0 && errno != EINTR && errno != EAGAIN)) {
        clientAlive = false;
        break;
      }
    } else if ((fds[0].revents & (POLLHUP | POLLERR)) != 0) {
      clientAlive = false;
      break;
    }
    const std::int64_t nowMs = monotonicMilliseconds();
    if (nowMs - lastHeartbeatMs >= kAttachHeartbeatSeconds * 1000) {
      lastHeartbeatMs = nowMs;
      if (!writeAllFd(fd, encodeHeartbeatFrame())) {
        clientAlive = false;
        break;
      }
    }
  }

  if (childAlive) {
    drainPtyTail(fd, session.masterFd, clientAlive);
    ::close(session.masterFd);
    session.masterFd = -1;
  }

  if (session.pid > 0) {
    int status = 0;
    if (!childAlive) {
      if (!ContainerRuntime::reapChildBounded(session.pid, status,
                                              kPtyWriteTimeoutMilliseconds)) {
        ::kill(session.pid, SIGKILL);
        std::ignore = ContainerRuntime::reapChildBounded(session.pid, status, 1000);
      }
    } else {
      ::kill(session.pid, SIGHUP);
      if (!ContainerRuntime::reapChildBounded(session.pid, status, 1000)) {
        ::kill(session.pid, SIGKILL);
        std::ignore = ContainerRuntime::reapChildBounded(session.pid, status, 1000);
      }
    }
    if (WIFEXITED(status)) {
      exitCode = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
      exitCode = 128 + WTERMSIG(status);
    }
  }

  if (session.masterFd >= 0) {
    drainPtyTail(fd, session.masterFd, clientAlive);
    ::close(session.masterFd);
    session.masterFd = -1;
  }
  if (clientAlive) {
    std::ignore = writeAllFd(fd, encodeExitFrame(exitCode));
  }
  unregisterSession(request.session, !config_.runtime.hostPtyMode && childAlive);
}

}
