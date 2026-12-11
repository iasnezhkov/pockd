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
#include "Ed25519.h"
#include "HandoffValidator.h"
#include "LogSink.h"
#include "MountPlan.h"
#include "Protocol.h"
#include "SelfUpdate.h"
#include "TokenAuth.h"
#include "UsbPassthrough.h"
#include "UsbPolicy.h"

#ifdef __linux__
#include <sys/syscall.h>

extern char** environ;

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#endif

namespace pockd {

#ifndef POCKD_DAEMON_VERSION
#define POCKD_DAEMON_VERSION "0.3.0-rc3"
#endif

inline constexpr const char* kDaemonVersion = POCKD_DAEMON_VERSION;
inline constexpr int kDefaultTcpPort = 47351;
inline constexpr std::size_t kMaxEventQueue = 512;
inline constexpr int kSubscriberHeartbeatSeconds = 15;
inline constexpr int kAttachHeartbeatSeconds = 20;
inline constexpr int kAuthTimeoutMilliseconds = 5000;
inline constexpr int kKitProbeCacheMilliseconds = 1500;
inline constexpr std::size_t kPtyChunkSize = 32768;
inline constexpr std::size_t kMaxClients = 32;
inline constexpr std::size_t kMaxUnauthClients = 8;
inline constexpr std::size_t kMaxBridgeClients = 16;
inline constexpr std::size_t kMaxPendingAsks = 16;
inline constexpr int kPtyWriteTimeoutMilliseconds = 5000;
inline constexpr int kClientWriteTimeoutMilliseconds = 5000;
inline constexpr int kBridgeIdleTimeoutMilliseconds = 30000;
inline constexpr std::size_t kPtyWriteQueueLimit = 2u * 1024u * 1024u;
inline constexpr std::int64_t kFocusAppMinIntervalMs = 3000;
inline constexpr std::int64_t kSessionsCacheMs = 2000;
inline constexpr int kFocusLaunchBudgetMilliseconds = 5000;
inline constexpr int kFocusShutdownGraceMilliseconds = 1000;
inline constexpr int kUpdateRejectDrainMilliseconds = 250;
inline constexpr std::size_t kUpdateRejectDrainBytes = 256u * 1024u;
inline constexpr int kHandoffBodyReadTimeoutMilliseconds = 20000;

[[nodiscard]] inline std::int64_t monotonicMilliseconds() { return monotonicMillisecondsNow(); }

class TokenBucket {
 public:
  TokenBucket(double burst, double refillPerSecond)
      : capacity_(burst), available_(burst), refillPerSecond_(refillPerSecond) {}

  [[nodiscard]] bool tryConsume(std::int64_t nowMilliseconds) {
    if (lastRefillMs_ == 0) {
      lastRefillMs_ = nowMilliseconds;
    }
    const std::int64_t elapsed = nowMilliseconds - lastRefillMs_;
    if (elapsed > 0) {
      available_ += (static_cast<double>(elapsed) / 1000.0) * refillPerSecond_;
      if (available_ > capacity_) {
        available_ = capacity_;
      }
      lastRefillMs_ = nowMilliseconds;
    }
    if (available_ < 1.0) {
      return false;
    }
    available_ -= 1.0;
    return true;
  }

 private:
  double capacity_;
  double available_;
  double refillPerSecond_;
  std::int64_t lastRefillMs_ = 0;
};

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

    [[nodiscard]] int wakeFd() const { return wakeRead_; }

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

    [[nodiscard]] std::vector<std::string> drain() {
      if (wakeRead_ >= 0) {
        char scratch[64];
        while (::read(wakeRead_, scratch, sizeof(scratch)) > 0) {
        }
      }
      std::vector<std::string> lines;
      {
        std::lock_guard<std::mutex> guard(mutex_);
        while (!queue_.empty()) {
          lines.push_back(std::move(queue_.front()));
          queue_.pop_front();
        }
      }
      return lines;
    }

    [[nodiscard]] std::size_t dropped() const {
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

  [[nodiscard]] std::shared_ptr<Subscriber> subscribe() {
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

  [[nodiscard]] std::size_t count() const {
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
  std::string lockFilePath;
  std::string stateDir;
  std::string updatePublicKeyHex = kReleaseUpdatePubKeyHex;
  std::vector<std::string> originalArgs;
  bool autoStart = false;
  int authTimeoutMilliseconds = kAuthTimeoutMilliseconds;
  std::size_t maxClients = kMaxClients;
  std::size_t maxBridgeClients = kMaxBridgeClients;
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
  explicit Daemon(ServerConfig config);

  ~Daemon();

  Daemon(const Daemon&) = delete;
  Daemon& operator=(const Daemon&) = delete;

  [[nodiscard]] bool initialize(std::string& error);

  [[nodiscard]] int boundTcpPort() const { return boundTcpPort_; }

  [[nodiscard]] const std::string& token() const { return token_; }

  [[nodiscard]] std::string bridgeSocketPath() const { return config_.bridgeSocketPath; }

  void requestStop();

  [[nodiscard]] int run();

  void shutdown();

  [[nodiscard]] std::string statusJson();

  [[nodiscard]] std::string sessionsJson();

  [[nodiscard]] bool applyBridgeRequest(const BridgeRequest& request, std::string& responseJson);

  [[nodiscard]] EventBus& eventBus() { return eventBus_; }

 private:
  struct SessionInfo {
    int clients = 0;
    std::uint16_t cols = 80;
    std::uint16_t rows = 24;
    std::int64_t activityEpochSeconds = 0;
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

  [[nodiscard]] static std::int64_t nowSeconds() {
    return static_cast<std::int64_t>(std::time(nullptr));
  }

  [[nodiscard]] bool refreshRuntimeState();

  [[nodiscard]] std::string phaseName() const;

  [[nodiscard]] std::string buildOpenUrlEvent(const std::string& url) const;

  [[nodiscard]] std::string buildNotifyEvent(const BridgeRequest& request) const;

  [[nodiscard]] std::string buildKeepAwakeEvent(bool value) const;

  [[nodiscard]] std::string buildStateEvent(const std::string& state) const;

  [[nodiscard]] std::string buildPingEvent() const;

  [[nodiscard]] std::string buildShowQrEvent(const BridgeRequest& request) const;

  [[nodiscard]] std::string buildFocusAppEvent() const;

  [[nodiscard]] static std::string generateBootNonce();

  void launchLinuxActivityOnAndroid();

  [[nodiscard]] std::string buildAskEvent(const std::string& id,
                                          const BridgeRequest& request) const;

  [[nodiscard]] std::string buildAskClosedEvent(const std::string& id,
                                                std::string_view reason) const;

  void cancelAllPendingAsks(std::string_view reason);

  [[nodiscard]] bool resolvePendingAsk(const std::string& id, const std::string& reply,
                                       std::string& error);

  [[nodiscard]] bool handleAskRequest(int bridgeFd, const BridgeRequest& request,
                                      std::string& responseJson, bool& peerClosed);

  [[nodiscard]] bool acquireSingletonLock(std::string& error);

  void releaseSingletonLock();

  [[nodiscard]] static int acceptSocket(int listenerFd);

  static void refuseAndClose(int fd, const char* refusal);

  static void closeListener(UniqueFd& fd);

  [[nodiscard]] static int createStreamSocket(int family);

  [[nodiscard]] bool bindTcp(std::string& error);

  [[nodiscard]] static int inheritedAndroidSocket(const std::string& path);

  [[nodiscard]] static bool bindUnixPath(const std::string& path, UniqueFd& outFd, mode_t mode,
                                         std::string& error, bool* inherited = nullptr);

  [[nodiscard]] bool bindUnix(const std::string& path, UniqueFd& outFd, std::string& error);

  [[nodiscard]] bool bindBridge(std::string& error);

  static void configureClientSocketTimeout(int fd);

  [[nodiscard]] bool tryRegisterBridgeClient(int fd, std::uint64_t& clientId);

  void unregisterBridgeClient(std::uint64_t id);

  [[nodiscard]] bool tryRegisterUnauthClient(int fd, std::uint64_t& clientId);

  [[nodiscard]] bool promoteClient(std::uint64_t id, int fd);

  void acceptControl(int listenerFd, bool unixPeer);

  void acceptBridge();

  void unregisterClient(std::uint64_t id);

  [[nodiscard]] std::size_t clientCount();

  void shutdownClients();

  void spawnThread(std::function<void()> body);

  void reapThreads();

  void reapThreadsLocked();

  void joinThreads();

  [[nodiscard]] static bool checkPeerUid(int fd, std::int64_t allowedUid);

  [[nodiscard]] static bool waitReadable(int fd, int timeoutMilliseconds);

  [[nodiscard]] bool readLineWithTimeout(int fd, LineReader& reader, std::string& line,
                                         int timeoutMilliseconds);

  [[nodiscard]] static std::string generateHexNonce(std::size_t byteCount);

  [[nodiscard]] bool runMutualAuth(int fd, LineReader& reader,
                                   const std::string& clientNonceArgument);

  void handleControlClient(int fd, bool unixPeer, std::uint64_t clientId);

  [[nodiscard]] bool probeKits(std::string& payload, std::string& error);
  void invalidateKitProbeCache();

  [[nodiscard]] static std::string sanitizeMessage(const std::string& message);

  [[nodiscard]] UsbPolicyMode usbPolicyFor(bool allowSudoEffective) const;

  [[nodiscard]] UsbPolicyMode currentUsbPolicy();

  [[nodiscard]] bool usbContainerRunning();

  [[nodiscard]] std::string buildUsbEvent(const char* action, const std::string& sysname,
                                          UsbKind kind, std::uint64_t revision) const;

  void publishUsbEvent(const char* action, const std::string& sysname, UsbKind kind,
                       std::uint64_t revision);

  [[nodiscard]] std::string usbTestNodePath() const;

  [[nodiscard]] unsigned int usbTestNodeMajor() const;

  [[nodiscard]] static UsbNodeSpec usbNodeSpecFor(const UsbGrant& grant);

  void reportUsbNodeLeak(const UsbGrant& grant, const std::string& error);

  [[nodiscard]] bool removeUsbNodeUnlocked(const UsbGrant& grant);

  [[nodiscard]] bool removeUsbNodeLocked(const UsbGrant& grant);

  [[nodiscard]] bool retireUsbGrantLocked(const std::string& sysname, const char* action);

  std::size_t dropAllUsbGrants(const char* action);

  std::size_t dropUsbGrantsUnlocked(const char* action);

  [[nodiscard]] bool usbInventoryJson(std::string& payload, std::string& error);

  [[nodiscard]] bool handleUsbGrant(const std::string& argument, bool mutuallyAuthenticated,
                                    std::string& reply);

  [[nodiscard]] bool grantUsbUnderMutation(const UsbGrantRequest& request, std::string& reply);

  [[nodiscard]] bool handleUsbRevoke(const std::string& argument, bool mutuallyAuthenticated,
                                     std::string& reply);

  void sweepUsbGrants();

  void onUsbUevent(const UsbUevent& event);

  void startUsbMonitor();

  void stopUsbMonitor();

  [[nodiscard]] bool beginMutation() { return !mutationBusy_.exchange(true); }

  void endMutation() { mutationBusy_.store(false); }

  [[nodiscard]] bool handleResizeRootfs(const std::string& argument, std::string& reply);

  static void rejectUpdateAndDrain(int fd, const std::string& message);

  [[nodiscard]] bool handleHandoffWrite(int fd, LineReader& reader, const std::string& argument,
                                        bool mutuallyAuthenticated);

  void handleSelfUpdate(int fd, LineReader& reader, const std::string& argument,
                        bool mutuallyAuthenticated);

  [[nodiscard]] bool runSelfUpdate(int fd, std::string& pending, std::uint64_t binarySize,
                                   std::size_t signatureSize, std::string& version,
                                   std::string& error, bool& streamAlive);

  [[nodiscard]] bool streamUpdateBinary(int fd, std::string& pending, std::uint64_t binarySize,
                                        int stagedFd, const UpdateManifest& manifest,
                                        std::string& error, bool& streamAlive);

  [[nodiscard]] bool readExactFromClient(int fd, std::string& pending, std::size_t count,
                                         std::string& out, int timeoutMilliseconds);

  void awaitFocusHelper();

  void closeVerifiedExeFd();

  void reconcileSudoArgument(std::vector<std::string>& storage);

  [[nodiscard]] int performReexec();

  [[nodiscard]] bool startContainer(std::string& error);

  [[nodiscard]] bool startContainerUnderMutation(std::string& error);

  [[nodiscard]] bool stopContainer();

  void stopContainerUnderMutation();

  void runSubscriberLoop(int fd);

  void registerSession(const std::string& name, std::uint16_t cols, std::uint16_t rows);

  void updateSession(const std::string& name, std::uint16_t cols, std::uint16_t rows);

  void reconcileLiveSessions(const std::vector<ContainerRuntime::LiveSession>& liveSessions);

  void removeSession(const std::string& name);

  void unregisterSession(const std::string& name, bool keepDetached);

  static void drainPtyTail(int clientFd, int masterFd, bool& clientAlive);

  void runAttachLoop(int fd, const AttachRequest& request, std::string initialBuffer);

  [[nodiscard]] bool allowBridgeRequest(const BridgeRequest& request);

  void handleBridgeClient(int fd);

  ServerConfig config_;
  ContainerRuntime runtime_;
  std::string bootNonce_;
  std::string token_;
  std::string selfExePath_;
  std::string pendingReexecPath_;
  UniqueFd verifiedExeFd_;
  unsigned char updatePublicKey_[kEd25519PublicKeySize] = {0};
  std::atomic<bool> mutationBusy_{false};
  EventBus eventBus_;
  std::atomic<DaemonPhase> phase_{DaemonPhase::kStopped};
  std::atomic<bool> keepAwake_{false};
  std::atomic<bool> stopRequested_{false};
  std::atomic<bool> shutdownDone_{false};
  std::atomic<int> stopWriteFd_{-1};
  std::shared_ptr<std::atomic<bool>> focusInFlight_{std::make_shared<std::atomic<bool>>(false)};
  UniqueFd tcpFd_;
  UniqueFd unixFd_;
  UniqueFd bridgeFd_;
  UniqueFd lockFd_;
  int boundTcpPort_ = 0;
  bool unixInherited_ = false;
  bool bridgeInherited_ = false;
  bool unixBound_ = false;
  bool bridgeBound_ = false;
  bool portFileWritten_ = false;
  int stopPipe_[2] = {-1, -1};
  std::mutex runtimeMutex_;
  std::int64_t lastSessionsPollMs_ = 0;
  std::mutex focusMutex_;
  std::int64_t lastFocusAppMs_ = 0;
  std::mutex rateLimitMutex_;
  TokenBucket openUrlBucket_{3.0, 0.5};
  TokenBucket notifyBucket_{5.0, 2.0};
  TokenBucket kitProgressBucket_{8.0, 4.0};
  TokenBucket askBucket_{3.0, 0.5};
  TokenBucket keepAwakeBucket_{3.0, 1.0};
  TokenBucket showQrBucket_{2.0, 0.2};
  TokenBucket handoffWriteBucket_{4.0, 0.5};
  std::mutex sessionsMutex_;
  std::map<std::string, SessionInfo> sessions_;
  std::mutex clientsMutex_;
  std::map<std::uint64_t, int> unauthClients_;
  std::map<std::uint64_t, int> clients_;
  std::map<std::uint64_t, int> bridgeClients_;
  std::uint64_t nextClientId_ = 1;
  std::mutex pendingAsksMutex_;
  std::map<std::string, std::shared_ptr<PendingAsk>> pendingAsks_;
  std::uint64_t nextAskId_ = 1;
  std::mutex threadsMutex_;
  std::vector<ThreadSlot> threads_;
  std::mutex kitProbeMutex_;
  std::condition_variable kitProbeDone_;
  bool kitProbeInFlight_ = false;
  std::string kitProbeCache_;
  std::int64_t kitProbeCachedAtMs_ = 0;
  UsbSysfs usbSysfs_;
  UsbGrantTable usbGrants_;
  UsbUeventMonitor usbMonitor_;
  std::mutex usbMutex_;
  bool usbSupported_ = false;
  bool usbMonitorStarted_ = false;
};

}

#endif
