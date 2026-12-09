// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_SERVER_H
#define POCKD_SERVER_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "BridgeValidator.h"
#include "ContainerRuntime.h"
#include "DnsSync.h"
#include "MountPlan.h"
#include "Protocol.h"
#include "TokenAuth.h"

namespace pockd {

inline constexpr const char* kDaemonVersion = "0.1.0";
inline constexpr int kDefaultTcpPort = 47351;
inline constexpr std::size_t kMaxEventQueue = 512;
inline constexpr int kSubscriberHeartbeatSeconds = 15;
inline constexpr int kAttachHeartbeatSeconds = 20;
inline constexpr int kAuthTimeoutMilliseconds = 5000;
inline constexpr std::size_t kPtyChunkSize = 32768;
inline constexpr std::size_t kMaxClients = 32;
inline constexpr std::size_t kMaxUnauthClients = 8;
inline constexpr std::size_t kMaxPendingAsks = 16;
inline constexpr int kPtyWriteTimeoutMilliseconds = 5000;
inline constexpr int kClientWriteTimeoutMilliseconds = 5000;
inline constexpr std::int64_t kFocusAppMinIntervalMs = 3000;
inline constexpr std::int64_t kSessionsCacheMs = 2000;

inline std::int64_t monotonicMilliseconds() {
  struct timespec now {};
#ifdef CLOCK_MONOTONIC
  ::clock_gettime(CLOCK_MONOTONIC, &now);
#else
  ::clock_gettime(CLOCK_REALTIME, &now);
#endif
  return static_cast<std::int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}

inline bool writeAllFdTimed(int fd, std::string_view data, int timeoutMilliseconds) {
  std::size_t written = 0;
  const std::int64_t deadline = monotonicMilliseconds() + timeoutMilliseconds;
  while (written < data.size()) {
    const ssize_t chunk = ::write(fd, data.data() + written, data.size() - written);
    if (chunk > 0) {
      written += static_cast<std::size_t>(chunk);
      continue;
    }
    if (chunk == 0) {
      return false;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      return false;
    }
    const std::int64_t remaining = deadline - monotonicMilliseconds();
    if (remaining <= 0) {
      return false;
    }
    struct pollfd entry {};
    entry.fd = fd;
    entry.events = POLLOUT;
    const int ready = ::poll(&entry, 1, static_cast<int>(remaining));
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (ready == 0 || (entry.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
      return false;
    }
  }
  return true;
}

class EventBus {
 public:
  class Subscriber {
   public:
    Subscriber() {
      int fds[2] = {-1, -1};
      if (createCloseOnExecPipe(fds)) {
        wakeRead_ = fds[0];
        wakeWrite_ = fds[1];
        setNonBlocking(wakeRead_);
        setNonBlocking(wakeWrite_);
      }
    }

    ~Subscriber() {
      if (wakeRead_ >= 0) {
        ::close(wakeRead_);
      }
      if (wakeWrite_ >= 0) {
        ::close(wakeWrite_);
      }
    }

    Subscriber(const Subscriber&) = delete;
    Subscriber& operator=(const Subscriber&) = delete;

    int wakeFd() const { return wakeRead_; }

    void push(const std::string& line) {
      {
        std::lock_guard<std::mutex> guard(mutex_);
        if (queue_.size() >= kMaxEventQueue) {
          queue_.pop_front();
          dropped_ += 1;
        }
        queue_.push_back(line);
      }
      const char token = 'e';
      if (wakeWrite_ >= 0) {
        const ssize_t ignored = ::write(wakeWrite_, &token, 1);
        (void)ignored;
      }
    }

    std::vector<std::string> drain() {
      std::vector<std::string> lines;
      {
        std::lock_guard<std::mutex> guard(mutex_);
        while (!queue_.empty()) {
          lines.push_back(std::move(queue_.front()));
          queue_.pop_front();
        }
      }
      if (wakeRead_ >= 0) {
        char scratch[64];
        while (::read(wakeRead_, scratch, sizeof(scratch)) > 0) {
        }
      }
      return lines;
    }

    std::size_t dropped() const {
      std::lock_guard<std::mutex> guard(mutex_);
      return dropped_;
    }

   private:
    mutable std::mutex mutex_;
    std::deque<std::string> queue_;
    std::size_t dropped_ = 0;
    int wakeRead_ = -1;
    int wakeWrite_ = -1;
  };

  std::shared_ptr<Subscriber> subscribe() {
    auto subscriber = std::make_shared<Subscriber>();
    std::lock_guard<std::mutex> guard(mutex_);
    subscribers_.push_back(subscriber);
    return subscriber;
  }

  void unsubscribe(const std::shared_ptr<Subscriber>& subscriber) {
    std::lock_guard<std::mutex> guard(mutex_);
    subscribers_.erase(std::remove(subscribers_.begin(), subscribers_.end(), subscriber),
                       subscribers_.end());
  }

  std::size_t publish(const std::string& line) {
    std::vector<std::shared_ptr<Subscriber>> targets;
    {
      std::lock_guard<std::mutex> guard(mutex_);
      targets = subscribers_;
    }
    for (const auto& subscriber : targets) {
      subscriber->push(line);
    }
    return targets.size();
  }

  std::size_t count() const {
    std::lock_guard<std::mutex> guard(mutex_);
    return subscribers_.size();
  }

 private:
  mutable std::mutex mutex_;
  std::vector<std::shared_ptr<Subscriber>> subscribers_;
};

struct ServerConfig {
  bool enableTcp = true;
  int tcpPort = kDefaultTcpPort;
  std::string portFilePath;
  bool enableUnix = false;
  std::string unixPath;
  std::int64_t allowedUid = -1;
  std::string tokenFilePath;
  bool strictTokenMode = true;
  std::string bridgeSocketPath;
  bool autoStart = false;
  int authTimeoutMilliseconds = kAuthTimeoutMilliseconds;
  std::size_t maxClients = kMaxClients;
  RuntimeConfig runtime;
};

enum class DaemonPhase {
  kStopped,
  kStarting,
  kRunning,
  kStopping,
  kHostPty,
};

class Daemon {
 public:
  explicit Daemon(ServerConfig config)
      : config_(std::move(config)), runtime_(config_.runtime), bootNonce_(generateBootNonce()) {
    phase_.store(config_.runtime.hostPtyMode ? DaemonPhase::kHostPty : DaemonPhase::kStopped);
  }

  ~Daemon() { shutdown(); }

  Daemon(const Daemon&) = delete;
  Daemon& operator=(const Daemon&) = delete;

  bool initialize(std::string& error) {
    if (config_.tokenFilePath.empty()) {
      error = "a token file is required";
      return false;
    }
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

    if (config_.enableTcp && !bindTcp(error)) {
      return false;
    }
    if (config_.enableUnix && !bindUnix(config_.unixPath, unixFd_, error)) {
      return false;
    }
    if (!config_.bridgeSocketPath.empty() && !bindBridge(error)) {
      return false;
    }
    if (!config_.portFilePath.empty() && tcpFd_ >= 0) {
      const std::string line = std::to_string(boundTcpPort()) + "\n";
      if (!writeFileAtomic(config_.portFilePath, line, 0600)) {
        error = "cannot write port file " + config_.portFilePath;
        return false;
      }
    }
    if (config_.autoStart) {
      std::string startError;
      if (!startContainer(startError)) {
        error = startError;
        return false;
      }
    }
    return true;
  }

  int boundTcpPort() const { return boundTcpPort_; }

  const std::string& token() const { return token_; }

  std::string bridgeSocketPath() const { return config_.bridgeSocketPath; }

  void requestStop() {
    stopRequested_.store(true);
    const int fd = stopWriteFd_.load();
    if (fd >= 0) {
      const char token = 's';
      const ssize_t ignored = ::write(fd, &token, 1);
      (void)ignored;
    }
  }

  int run() {
    while (!stopRequested_.load()) {
      struct pollfd fds[4];
      int count = 0;
      const int stopIndex = count;
      fds[count].fd = stopPipe_[0];
      fds[count].events = POLLIN;
      fds[count].revents = 0;
      ++count;
      int tcpIndex = -1;
      if (tcpFd_ >= 0) {
        tcpIndex = count;
        fds[count].fd = tcpFd_;
        fds[count].events = POLLIN;
        fds[count].revents = 0;
        ++count;
      }
      int unixIndex = -1;
      if (unixFd_ >= 0) {
        unixIndex = count;
        fds[count].fd = unixFd_;
        fds[count].events = POLLIN;
        fds[count].revents = 0;
        ++count;
      }
      int bridgeIndex = -1;
      if (bridgeFd_ >= 0) {
        bridgeIndex = count;
        fds[count].fd = bridgeFd_;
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
        acceptControl(tcpFd_, false);
      }
      if (unixIndex >= 0 && (fds[unixIndex].revents & POLLIN) != 0) {
        acceptControl(unixFd_, true);
      }
      if (bridgeIndex >= 0 && (fds[bridgeIndex].revents & POLLIN) != 0) {
        acceptBridge();
      }
      reapThreads();
    }
    shutdown();
    return 0;
  }

  void shutdown() {
    stopRequested_.store(true);
    if (shutdownDone_.exchange(true)) {
      return;
    }
    closeListener(tcpFd_);
    closeListener(unixFd_);
    closeListener(bridgeFd_);
    if (!config_.unixPath.empty() && !unixInherited_) {
      ::unlink(config_.unixPath.c_str());
    }
    if (!config_.bridgeSocketPath.empty() && !bridgeInherited_) {
      ::unlink(config_.bridgeSocketPath.c_str());
    }
    if (!config_.portFilePath.empty()) {
      ::unlink(config_.portFilePath.c_str());
    }
    cancelAllPendingAsks("cancelled");
    shutdownClients();
    joinThreads();
    {
      std::lock_guard<std::mutex> guard(runtimeMutex_);
      runtime_.stop();
    }
    if (stopPipe_[0] >= 0) {
      ::close(stopPipe_[0]);
      stopPipe_[0] = -1;
    }
    if (stopPipe_[1] >= 0) {
      stopWriteFd_.store(-1);
      ::close(stopPipe_[1]);
      stopPipe_[1] = -1;
    }
  }

  std::string statusJson() {
    std::int64_t uptime = 0;
    pid_t pid = 0;
    std::string rootfs;
    bool allowSudoConfigured = true;
    bool activeAllowSudo = true;
    bool usedPivotRoot = false;
    unsigned int containerUid = kDefaultContainerUid;
    std::vector<std::string> liveSessions;
    bool hasLiveSessions = false;
    const std::int64_t nowMs = monotonicMilliseconds();
    {
      std::lock_guard<std::mutex> guard(runtimeMutex_);
      const std::time_t started = runtime_.startedAt();
      if (started > 0) {
        const std::time_t now = std::time(nullptr);
        uptime = now > started ? static_cast<std::int64_t>(now - started) : 0;
      }
      const bool isRunning = runtime_.running();
      pid = isRunning ? runtime_.containerPid() : 0;
      rootfs = runtime_.config().mount.rootfsPath;
      allowSudoConfigured = runtime_.allowSudo();
      activeAllowSudo = runtime_.activeAllowSudo();
      usedPivotRoot = runtime_.usedPivotRoot();
      containerUid = runtime_.config().containerUid;
      if (!config_.runtime.hostPtyMode && isRunning &&
          (nowMs - lastSessionsPollMs_ >= kSessionsCacheMs || lastSessionsPollMs_ == 0)) {
        hasLiveSessions = runtime_.listLiveSessions(liveSessions);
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

  std::string sessionsJson() {
    std::vector<std::string> liveSessions;
    bool hasLiveSessions = false;
    {
      std::lock_guard<std::mutex> guard(runtimeMutex_);
      if (!config_.runtime.hostPtyMode && runtime_.running()) {
        hasLiveSessions = runtime_.listLiveSessions(liveSessions);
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
      out.push_back('}');
    }
    out.append("]}");
    return out;
  }

  bool applyBridgeRequest(const BridgeRequest& request, std::string& responseJson) {
    switch (request.command) {
      case BridgeCommand::kOpenUrl: {
        const std::size_t delivered = eventBus_.publish(buildOpenUrlEvent(request.url));
        responseJson = BridgeValidator::serializeSuccess(
            {{"delivered", jsonNumber(static_cast<std::int64_t>(delivered))}});
        return true;
      }
      case BridgeCommand::kNotify: {
        const std::size_t delivered = eventBus_.publish(buildNotifyEvent(request));
        responseJson = BridgeValidator::serializeSuccess(
            {{"delivered", jsonNumber(static_cast<std::int64_t>(delivered))}});
        return true;
      }
      case BridgeCommand::kKeepAwake: {
        if (request.keepAwakeAction == KeepAwakeAction::kOn) {
          keepAwake_.store(true);
        } else if (request.keepAwakeAction == KeepAwakeAction::kOff) {
          keepAwake_.store(false);
        }
        const bool value = keepAwake_.load();
        eventBus_.publish(buildKeepAwakeEvent(value));
        responseJson = BridgeValidator::serializeSuccess({{"keep_awake", jsonBool(value)}});
        return true;
      }
      case BridgeCommand::kAsk: {
        responseJson = BridgeValidator::serializeFailure("ask must be sent on the bridge socket");
        return false;
      }
      case BridgeCommand::kFocusApp: {
        const std::int64_t nowMs = monotonicMilliseconds();
        bool allowed = false;
        {
          std::lock_guard<std::mutex> guard(focusMutex_);
          if (lastFocusAppMs_ == 0 || nowMs - lastFocusAppMs_ >= kFocusAppMinIntervalMs) {
            lastFocusAppMs_ = nowMs;
            allowed = true;
          }
        }
        if (!allowed) {
          responseJson = BridgeValidator::serializeSuccess({{"delivered", "0"}, {"throttled", "true"}});
          return true;
        }
        const std::size_t delivered = eventBus_.publish(buildFocusAppEvent());
        launchLinuxActivityOnAndroid();
        responseJson = BridgeValidator::serializeSuccess(
            {{"delivered", jsonNumber(static_cast<std::int64_t>(delivered))}});
        return true;
      }
    }
    responseJson = BridgeValidator::serializeFailure("unsupported command");
    return false;
  }

  EventBus& eventBus() { return eventBus_; }

 private:
  struct SessionInfo {
    int clients = 0;
    std::uint16_t cols = 80;
    std::uint16_t rows = 24;
  };

  struct ThreadSlot {
    std::thread worker;
    std::shared_ptr<std::atomic<bool>> finished;
  };

  struct PendingAsk {
    std::string id;
    std::mutex mutex;
    std::condition_variable cv;
    bool answered = false;
    bool cancelled = false;
    std::string reply;
  };

  static std::int64_t nowSeconds() { return static_cast<std::int64_t>(std::time(nullptr)); }

  std::string phaseName() const {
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

  std::string buildOpenUrlEvent(const std::string& url) const {
    std::string out = "{\"event\":\"open_url\",\"url\":";
    out.append(jsonQuote(url));
    out.append(",\"ts\":");
    out.append(jsonNumber(nowSeconds()));
    out.push_back('}');
    return out;
  }

  std::string buildNotifyEvent(const BridgeRequest& request) const {
    std::string out = "{\"event\":\"notify\",\"title\":";
    out.append(jsonQuote(request.title));
    out.append(",\"body\":");
    out.append(jsonQuote(request.body));
    if (request.hasUrl) {
      out.append(",\"url\":");
      out.append(jsonQuote(request.url));
    }
    if (request.hasTag) {
      out.append(",\"tag\":");
      out.append(jsonQuote(request.tag));
    }
    out.append(",\"ts\":");
    out.append(jsonNumber(nowSeconds()));
    out.push_back('}');
    return out;
  }

  std::string buildKeepAwakeEvent(bool value) const {
    std::string out = "{\"event\":\"keep_awake\",\"keep_awake\":";
    out.append(jsonBool(value));
    out.append(",\"ts\":");
    out.append(jsonNumber(nowSeconds()));
    out.push_back('}');
    return out;
  }

  std::string buildStateEvent(const std::string& state) const {
    std::string out = "{\"event\":\"state\",\"state\":";
    out.append(jsonQuote(state));
    out.append(",\"ts\":");
    out.append(jsonNumber(nowSeconds()));
    out.push_back('}');
    return out;
  }

  std::string buildPingEvent() const {
    std::string out = "{\"event\":\"ping\",\"ts\":";
    out.append(jsonNumber(nowSeconds()));
    out.push_back('}');
    return out;
  }

  std::string buildFocusAppEvent() const {
    std::string out = "{\"event\":\"focus_app\",\"ts\":";
    out.append(jsonNumber(nowSeconds()));
    out.push_back('}');
    return out;
  }

  static std::string generateBootNonce() {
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

  static void launchLinuxActivityOnAndroid() {
#ifdef __ANDROID__
    std::thread([]() {
      const char* argv[] = {
          "/system/bin/am",
          "start",
          "-a",
          "android.intent.action.MAIN",
          "-c",
          "android.intent.category.LAUNCHER",
          "--activity-reorder-to-front",
          "-n",
          "dev.nonbiri.pockd/.ui.MainActivity",
          nullptr,
      };
      const pid_t child = ::fork();
      if (child == 0) {
        const int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
          ::dup2(devnull, STDIN_FILENO);
          ::dup2(devnull, STDOUT_FILENO);
          ::dup2(devnull, STDERR_FILENO);
          if (devnull > STDERR_FILENO) {
            ::close(devnull);
          }
        }
        closeDescriptorsAbove(STDERR_FILENO);
        ::execv("/system/bin/am", const_cast<char* const*>(argv));
        ::_exit(127);
      }
      if (child > 0) {
        int status = 0;
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }
      }
    }).detach();
#endif
  }

  std::string buildAskEvent(const std::string& id, const BridgeRequest& request) const {
    std::string out = "{\"event\":\"ask\",\"id\":";
    out.append(jsonQuote(id));
    out.append(",\"title\":");
    out.append(jsonQuote(request.title));
    out.append(",\"body\":");
    out.append(jsonQuote(request.body));
    out.append(",\"choices\":[");
    for (std::size_t index = 0; index < request.choices.size(); ++index) {
      if (index > 0) {
        out.push_back(',');
      }
      out.append(jsonQuote(request.choices[index]));
    }
    out.append("],\"allow_text\":");
    out.append(jsonBool(request.allowText));
    out.append(",\"timeout_sec\":");
    out.append(jsonNumber(request.timeoutSeconds));
    if (request.hasTag) {
      out.append(",\"tag\":");
      out.append(jsonQuote(request.tag));
    }
    out.append(",\"ts\":");
    out.append(jsonNumber(nowSeconds()));
    out.push_back('}');
    return out;
  }

  std::string buildAskClosedEvent(const std::string& id, std::string_view reason) const {
    std::string out = "{\"event\":\"ask_closed\",\"id\":";
    out.append(jsonQuote(id));
    out.append(",\"reason\":");
    out.append(jsonQuote(reason));
    out.append(",\"ts\":");
    out.append(jsonNumber(nowSeconds()));
    out.push_back('}');
    return out;
  }

  void cancelAllPendingAsks(std::string_view reason) {
    std::vector<std::shared_ptr<PendingAsk>> active;
    {
      std::lock_guard<std::mutex> guard(pendingAsksMutex_);
      active.reserve(pendingAsks_.size());
      for (auto& entry : pendingAsks_) {
        active.push_back(std::move(entry.second));
      }
      pendingAsks_.clear();
    }
    for (const auto& ask : active) {
      {
        std::lock_guard<std::mutex> lock(ask->mutex);
        ask->cancelled = true;
      }
      ask->cv.notify_all();
      eventBus_.publish(buildAskClosedEvent(ask->id, reason));
    }
  }

  bool resolvePendingAsk(const std::string& id, const std::string& reply, std::string& error) {
    std::shared_ptr<PendingAsk> ask;
    {
      std::lock_guard<std::mutex> guard(pendingAsksMutex_);
      auto found = pendingAsks_.find(id);
      if (found == pendingAsks_.end()) {
        error = "unknown or expired ask id";
        return false;
      }
      ask = found->second;
      std::lock_guard<std::mutex> lock(ask->mutex);
      if (ask->cancelled || ask->answered) {
        error = "unknown or expired ask id";
        return false;
      }
      ask->reply = reply;
      ask->answered = true;
      pendingAsks_.erase(found);
    }
    ask->cv.notify_all();
    eventBus_.publish(buildAskClosedEvent(id, "answered"));
    return true;
  }

  bool handleAskRequest(int bridgeFd, const BridgeRequest& request, std::string& responseJson,
                        bool& peerClosed) {
    peerClosed = false;
    std::string id;
    std::shared_ptr<PendingAsk> ask;
    {
      std::lock_guard<std::mutex> guard(pendingAsksMutex_);
      if (stopRequested_.load()) {
        responseJson = BridgeValidator::serializeFailure("daemon stopping");
        return false;
      }
      if (pendingAsks_.size() >= kMaxPendingAsks) {
        responseJson = BridgeValidator::serializeFailure("too many pending asks");
        return false;
      }
      id = "ask-" + bootNonce_ + "-" + std::to_string(nextAskId_++);
      ask = std::make_shared<PendingAsk>();
      ask->id = id;
      pendingAsks_[id] = ask;
    }

    eventBus_.publish(buildAskEvent(id, request));

    const std::int64_t deadline =
        monotonicMilliseconds() + static_cast<std::int64_t>(request.timeoutSeconds) * 1000;
    bool timedOut = false;
    bool answered = false;
    std::string reply;
    while (true) {
      {
        std::unique_lock<std::mutex> lock(ask->mutex);
        if (ask->answered) {
          answered = true;
          reply = ask->reply;
          break;
        }
        if (ask->cancelled || stopRequested_.load()) {
          break;
        }
        const std::int64_t remaining = deadline - monotonicMilliseconds();
        if (remaining <= 0) {
          timedOut = true;
          break;
        }
        const std::int64_t slice = std::min<std::int64_t>(remaining, 250);
        ask->cv.wait_for(lock, std::chrono::milliseconds(slice), [&]() {
          return ask->answered || ask->cancelled || stopRequested_.load();
        });
        if (ask->answered) {
          answered = true;
          reply = ask->reply;
          break;
        }
        if (ask->cancelled || stopRequested_.load()) {
          break;
        }
      }
      struct pollfd peer {};
      peer.fd = bridgeFd;
      peer.events = POLLIN;
      const int ready = ::poll(&peer, 1, 0);
      if (ready > 0) {
        if ((peer.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
          peerClosed = true;
          break;
        }
        if ((peer.revents & POLLIN) != 0) {
          char peekByte = 0;
          const ssize_t peeked = ::recv(bridgeFd, &peekByte, 1, MSG_PEEK | MSG_DONTWAIT);
          if (peeked == 0) {
            peerClosed = true;
            break;
          }
        }
      }
    }

    if (!answered) {
      bool removed = false;
      {
        std::lock_guard<std::mutex> guard(pendingAsksMutex_);
        std::lock_guard<std::mutex> lock(ask->mutex);
        if (ask->answered) {
          answered = true;
          reply = ask->reply;
        } else {
          ask->cancelled = true;
          auto found = pendingAsks_.find(id);
          if (found != pendingAsks_.end()) {
            pendingAsks_.erase(found);
            removed = true;
          }
        }
      }
      if (!answered) {
        if (removed) {
          eventBus_.publish(buildAskClosedEvent(id, timedOut ? "timeout" : "cancelled"));
        }
        if (timedOut) {
          responseJson = BridgeValidator::serializeFailure("timed out waiting for reply");
        } else if (peerClosed) {
          responseJson = BridgeValidator::serializeFailure("client disconnected");
        } else {
          responseJson = BridgeValidator::serializeFailure("ask cancelled");
        }
        return false;
      }
    }

    responseJson = BridgeValidator::serializeSuccess(
        {{"id", jsonQuote(id)}, {"reply", jsonQuote(reply)}});
    return true;
  }

  static void closeListener(int& fd) {
    if (fd >= 0) {
      ::shutdown(fd, SHUT_RDWR);
      ::close(fd);
      fd = -1;
    }
  }

  bool bindTcp(std::string& error) {
    if (config_.tcpPort < 0 || config_.tcpPort > 65535) {
      error = "invalid tcp port";
      return false;
    }
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      error = std::string("socket failed: ") + std::strerror(errno);
      return false;
    }
    const int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(config_.tcpPort));
    if (::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
      error = "cannot resolve 127.0.0.1";
      ::close(fd);
      return false;
    }
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
      error = std::string("bind 127.0.0.1 failed: ") + std::strerror(errno);
      ::close(fd);
      return false;
    }
    if (::listen(fd, 16) != 0) {
      error = std::string("listen failed: ") + std::strerror(errno);
      ::close(fd);
      return false;
    }
    struct sockaddr_in actual {};
    socklen_t actualLength = sizeof(actual);
    if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&actual), &actualLength) == 0) {
      boundTcpPort_ = static_cast<int>(ntohs(actual.sin_port));
    } else {
      boundTcpPort_ = config_.tcpPort;
    }
    setCloseOnExec(fd);
    tcpFd_ = fd;
    return true;
  }

  static int inheritedAndroidSocket(const std::string& path) {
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

  static bool bindUnixPath(const std::string& path, int& outFd, mode_t mode, std::string& error,
                           bool* inherited = nullptr) {
    if (path.empty()) {
      error = "empty unix socket path";
      return false;
    }
    const int donated = inheritedAndroidSocket(path);
    if (donated >= 0) {
      setCloseOnExec(donated);
      ::listen(donated, 16);
      outFd = donated;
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
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
      error = std::string("socket AF_UNIX failed: ") + std::strerror(errno);
      return false;
    }
    ::unlink(path.c_str());
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0) {
      error = "bind " + path + " failed: " + std::strerror(errno);
      ::close(fd);
      return false;
    }
    if (::chmod(path.c_str(), mode) != 0) {
      error = "chmod " + path + " failed: " + std::strerror(errno);
      ::close(fd);
      ::unlink(path.c_str());
      return false;
    }
    if (::listen(fd, 16) != 0) {
      error = std::string("listen failed: ") + std::strerror(errno);
      ::close(fd);
      ::unlink(path.c_str());
      return false;
    }
    setCloseOnExec(fd);
    outFd = fd;
    return true;
  }

  bool bindUnix(const std::string& path, int& outFd, std::string& error) {
    return bindUnixPath(path, outFd, 0660, error, &unixInherited_);
  }

  bool bindBridge(std::string& error) {
    if (!bindUnixPath(config_.bridgeSocketPath, bridgeFd_, 0660, error, &bridgeInherited_)) {
      return false;
    }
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

  static void configureClientSocketTimeout(int fd) {
    struct timeval tv {};
    tv.tv_sec = kClientWriteTimeoutMilliseconds / 1000;
    tv.tv_usec = (kClientWriteTimeoutMilliseconds % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  }

  bool refuseWhenSaturated(int fd, const char* refusal) {
    if (clientCount() < config_.maxClients) {
      return false;
    }
    writeAllFd(fd, refusal);
    ::shutdown(fd, SHUT_RDWR);
    ::close(fd);
    return true;
  }

  bool tryRegisterUnauthClient(int fd, std::uint64_t& clientId) {
    std::lock_guard<std::mutex> guard(clientsMutex_);
    const std::size_t unauthCap = std::min(config_.maxClients, kMaxUnauthClients);
    if (unauthClients_.size() >= unauthCap || clients_.size() >= config_.maxClients) {
      return false;
    }
    clientId = nextClientId_++;
    unauthClients_[clientId] = fd;
    return true;
  }

  bool promoteClient(std::uint64_t id, int fd) {
    std::lock_guard<std::mutex> guard(clientsMutex_);
    unauthClients_.erase(id);
    if (clients_.size() >= config_.maxClients) {
      return false;
    }
    clients_[id] = fd;
    return true;
  }

  void acceptControl(int listenerFd, bool unixPeer) {
    const int fd = ::accept(listenerFd, nullptr, nullptr);
    if (fd < 0) {
      return;
    }
    if (!unixPeer) {
      const int yes = 1;
      ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));
    }
    configureClientSocketTimeout(fd);
    setCloseOnExec(fd);
    std::uint64_t clientId = 0;
    if (!tryRegisterUnauthClient(fd, clientId)) {
      writeAllFd(fd, "ERR too many clients\n");
      ::shutdown(fd, SHUT_RDWR);
      ::close(fd);
      return;
    }
    spawnThread([this, fd, unixPeer, clientId]() {
      handleControlClient(fd, unixPeer, clientId);
      unregisterClient(clientId);
      ::close(fd);
    });
  }

  void acceptBridge() {
    const int fd = ::accept(bridgeFd_, nullptr, nullptr);
    if (fd < 0) {
      return;
    }
    configureClientSocketTimeout(fd);
    setCloseOnExec(fd);
    if (refuseWhenSaturated(fd, "{\"ok\":false,\"error\":\"too many clients\"}\n")) {
      return;
    }
    const std::uint64_t clientId = registerClient(fd);
    spawnThread([this, fd, clientId]() {
      handleBridgeClient(fd);
      unregisterClient(clientId);
      ::close(fd);
    });
  }

  std::uint64_t registerClient(int fd) {
    std::lock_guard<std::mutex> guard(clientsMutex_);
    const std::uint64_t id = nextClientId_++;
    clients_[id] = fd;
    return id;
  }

  void unregisterClient(std::uint64_t id) {
    std::lock_guard<std::mutex> guard(clientsMutex_);
    unauthClients_.erase(id);
    clients_.erase(id);
  }

  std::size_t clientCount() {
    std::lock_guard<std::mutex> guard(clientsMutex_);
    return clients_.size();
  }

  void shutdownClients() {
    std::lock_guard<std::mutex> guard(clientsMutex_);
    for (const auto& entry : unauthClients_) {
      ::shutdown(entry.second, SHUT_RDWR);
    }
    for (const auto& entry : clients_) {
      ::shutdown(entry.second, SHUT_RDWR);
    }
  }

  void spawnThread(std::function<void()> body) {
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

  void reapThreads() {
    std::lock_guard<std::mutex> guard(threadsMutex_);
    reapThreadsLocked();
  }

  void reapThreadsLocked() {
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

  void joinThreads() {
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

  static bool checkPeerUid(int fd, std::int64_t allowedUid) {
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

  static bool waitReadable(int fd, int timeoutMilliseconds) {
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

  bool readLineWithTimeout(int fd, LineReader& reader, std::string& line, int timeoutMilliseconds) {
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

  void handleControlClient(int fd, bool unixPeer, std::uint64_t clientId) {
    if (unixPeer && !checkPeerUid(fd, config_.allowedUid)) {
      writeAllFd(fd, "ERR unauthorized\n");
      return;
    }
    LineReader reader(kMaxControlLine);
    std::string line;
    if (!readLineWithTimeout(fd, reader, line, config_.authTimeoutMilliseconds)) {
      writeAllFd(fd, "ERR unauthorized\n");
      return;
    }
    const ControlCommand authCommand = parseControlCommand(line);
    if (authCommand.verb != "AUTH" || !TokenAuth::verify(token_, authCommand.argument)) {
      writeAllFd(fd, "ERR unauthorized\n");
      return;
    }
    if (!promoteClient(clientId, fd)) {
      writeAllFd(fd, "ERR too many clients\n");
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
      if (command.verb == "START") {
        std::string error;
        if (!startContainer(error)) {
          if (!writeAllFd(fd, "ERR " + sanitizeMessage(error) + "\n")) {
            return;
          }
          continue;
        }
        if (!writeAllFd(fd, "OK " + statusJson() + "\n")) {
          return;
        }
        continue;
      }
      if (command.verb == "STOP") {
        stopContainer();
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
        applyBridgeRequest(request, response);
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
        bool restartRequired = false;
        {
          std::lock_guard<std::mutex> guard(runtimeMutex_);
          if (action == KeepAwakeAction::kOn) {
            runtime_.setAllowSudo(true);
          } else if (action == KeepAwakeAction::kOff) {
            runtime_.setAllowSudo(false);
          }
          configured = runtime_.allowSudo();
          restartRequired = !config_.runtime.hostPtyMode && runtime_.running() &&
                            (runtime_.activeAllowSudo() != configured);
        }
        if (!writeAllFd(fd, "OK {\"allow_sudo\":" + jsonBool(configured) +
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
        applyBridgeRequest(request, response);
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

  static std::string sanitizeMessage(const std::string& message) {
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

  bool startContainer(std::string& error) {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    if (config_.runtime.hostPtyMode) {
      phase_.store(DaemonPhase::kHostPty);
      std::string ignored;
      runtime_.start(ignored);
      return true;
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

  void stopContainer() {
    cancelAllPendingAsks("cancelled");
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    if (config_.runtime.hostPtyMode) {
      return;
    }
    phase_.store(DaemonPhase::kStopping);
    eventBus_.publish(buildStateEvent("stopping"));
    runtime_.stop();
    {
      std::lock_guard<std::mutex> sessionsGuard(sessionsMutex_);
      sessions_.clear();
    }
    phase_.store(DaemonPhase::kStopped);
    eventBus_.publish(buildStateEvent("stopped"));
  }

  void runSubscriberLoop(int fd) {
    auto subscriber = eventBus_.subscribe();
    std::int64_t lastHeartbeat = nowSeconds();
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
      const std::int64_t now = nowSeconds();
      if (alive && now - lastHeartbeat >= kSubscriberHeartbeatSeconds) {
        lastHeartbeat = now;
        if (!writeAllFd(fd, buildPingEvent() + "\n")) {
          break;
        }
      }
    }
    eventBus_.unsubscribe(subscriber);
  }

  void registerSession(const std::string& name, std::uint16_t cols, std::uint16_t rows) {
    std::lock_guard<std::mutex> guard(sessionsMutex_);
    SessionInfo& info = sessions_[name];
    info.clients += 1;
    info.cols = cols;
    info.rows = rows;
  }

  void updateSession(const std::string& name, std::uint16_t cols, std::uint16_t rows) {
    std::lock_guard<std::mutex> guard(sessionsMutex_);
    const auto found = sessions_.find(name);
    if (found == sessions_.end()) {
      return;
    }
    found->second.cols = cols;
    found->second.rows = rows;
  }

  void reconcileLiveSessions(const std::vector<std::string>& liveSessions) {
    std::lock_guard<std::mutex> guard(sessionsMutex_);
    for (auto it = sessions_.begin(); it != sessions_.end();) {
      const bool present = std::find(liveSessions.begin(), liveSessions.end(), it->first) !=
                           liveSessions.end();
      if (it->second.clients <= 0 && !present) {
        it = sessions_.erase(it);
      } else {
        ++it;
      }
    }
    for (const std::string& name : liveSessions) {
      if (sessions_.find(name) == sessions_.end()) {
        sessions_[name] = SessionInfo{};
      }
    }
  }

  void removeSession(const std::string& name) {
    std::lock_guard<std::mutex> guard(sessionsMutex_);
    sessions_.erase(name);
  }

  void unregisterSession(const std::string& name, bool keepDetached) {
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

  static void drainPtyTail(int clientFd, int masterFd, bool& clientAlive) {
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

  void runAttachLoop(int fd, const AttachRequest& request, std::string initialBuffer) {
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
      writeAllFd(fd, encodeErrorFrame(sanitizeMessage(error.empty() ? "cannot start session"
                                                                    : error)));
      return;
    }

    setNonBlocking(session.masterFd);
    registerSession(request.session, request.cols, request.rows);
    std::string frameBuffer = std::move(initialBuffer);
    std::int64_t lastHeartbeat = nowSeconds();
    bool clientAlive = true;
    bool childAlive = true;
    std::int32_t exitCode = 0;

    while (clientAlive && !stopRequested_.load()) {
      bool decodeFailed = false;
      while (true) {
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
          if (!writeAllFdTimed(session.masterFd, frame.payload, kPtyWriteTimeoutMilliseconds)) {
            clientAlive = false;
            break;
          }
          continue;
        }
        if (frame.type == FrameType::kResize) {
          std::uint16_t cols = 0;
          std::uint16_t rows = 0;
          if (parseResizePayload(frame.payload, cols, rows)) {
            ContainerRuntime::setWindowSize(session.masterFd, cols, rows);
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
        writeAllFd(fd, encodeErrorFrame("malformed frame"));
        break;
      }
      if (!clientAlive) {
        break;
      }
      if (frameBuffer.size() > kFrameHeaderSize + kMaxFramePayload) {
        writeAllFd(fd, encodeErrorFrame("frame buffer overflow"));
        break;
      }

      struct pollfd fds[2];
      fds[0].fd = fd;
      fds[0].events = POLLIN;
      fds[0].revents = 0;
      fds[1].fd = session.masterFd;
      fds[1].events = POLLIN;
      fds[1].revents = 0;
      const int ready = ::poll(fds, 2, 1000);
      if (ready < 0) {
        if (errno == EINTR) {
          continue;
        }
        break;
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
      const std::int64_t now = nowSeconds();
      if (now - lastHeartbeat >= kAttachHeartbeatSeconds) {
        lastHeartbeat = now;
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
        while (::waitpid(session.pid, &status, 0) < 0 && errno == EINTR) {
        }
      } else {
        ::kill(session.pid, SIGHUP);
        bool reaped = false;
        for (int attempt = 0; attempt < 20; ++attempt) {
          const pid_t result = ::waitpid(session.pid, &status, WNOHANG);
          if (result == session.pid || (result < 0 && errno == ECHILD)) {
            reaped = true;
            break;
          }
          sleepMilliseconds(50);
        }
        if (!reaped) {
          ::kill(session.pid, SIGKILL);
          while (::waitpid(session.pid, &status, 0) < 0 && errno == EINTR) {
          }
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
      writeAllFd(fd, encodeExitFrame(exitCode));
    }
    unregisterSession(request.session, !config_.runtime.hostPtyMode && childAlive);
  }

  void handleBridgeClient(int fd) {
    LineReader reader(kJsonMaxLength);
    std::string line;
    while (!stopRequested_.load()) {
      if (!readLineWithTimeout(fd, reader, line, -1)) {
        return;
      }
      const std::string_view trimmed = trimAscii(line);
      if (trimmed.empty()) {
        continue;
      }
      BridgeRequest request;
      std::string error;
      std::string response;
      if (!BridgeValidator::parseRequest(trimmed, request, error)) {
        response = BridgeValidator::serializeFailure(sanitizeMessage(error));
      } else if (request.command == BridgeCommand::kAsk) {
        bool peerClosed = false;
        handleAskRequest(fd, request, response, peerClosed);
        if (peerClosed) {
          return;
        }
      } else {
        applyBridgeRequest(request, response);
      }
      if (!writeAllFd(fd, response + "\n")) {
        return;
      }
    }
  }

  ServerConfig config_;
  ContainerRuntime runtime_;
  std::string bootNonce_;
  std::string token_;
  EventBus eventBus_;
  std::atomic<DaemonPhase> phase_{DaemonPhase::kStopped};
  std::atomic<bool> keepAwake_{false};
  std::atomic<bool> stopRequested_{false};
  std::atomic<bool> shutdownDone_{false};
  std::atomic<int> stopWriteFd_{-1};
  int tcpFd_ = -1;
  int unixFd_ = -1;
  int bridgeFd_ = -1;
  int boundTcpPort_ = 0;
  bool unixInherited_ = false;
  bool bridgeInherited_ = false;
  int stopPipe_[2] = {-1, -1};
  std::mutex runtimeMutex_;
  std::int64_t lastSessionsPollMs_ = 0;
  std::mutex focusMutex_;
  std::int64_t lastFocusAppMs_ = 0;
  std::mutex sessionsMutex_;
  std::map<std::string, SessionInfo> sessions_;
  std::mutex clientsMutex_;
  std::map<std::uint64_t, int> unauthClients_;
  std::map<std::uint64_t, int> clients_;
  std::uint64_t nextClientId_ = 1;
  std::mutex pendingAsksMutex_;
  std::map<std::string, std::shared_ptr<PendingAsk>> pendingAsks_;
  std::uint64_t nextAskId_ = 1;
  std::mutex threadsMutex_;
  std::vector<ThreadSlot> threads_;
};

}

#endif
