// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#include "Server.h"

namespace pockd {

bool Daemon::applyBridgeRequest(const BridgeRequest& request, std::string& responseJson) {
  switch (request.command) {
    case BridgeCommand::kOpenUrl: {
      const std::size_t delivered = eventBus_.publish(buildOpenUrlEvent(request.url));
      responseJson = BridgeValidator::serializeSuccess(
          {{"delivered", jsonNumber(static_cast<std::int64_t>(delivered))}});
      return true;
    }
    case BridgeCommand::kNotify: {
      if (request.hasTag && request.tag.rfind("pockd-kit:done:", 0) == 0) {
        invalidateKitProbeCache();
      }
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
    case BridgeCommand::kShowQr: {
      const std::size_t delivered = eventBus_.publish(buildShowQrEvent(request));
      responseJson = BridgeValidator::serializeSuccess(
          {{"delivered", jsonNumber(static_cast<std::int64_t>(delivered))}});
      return true;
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

std::string Daemon::buildOpenUrlEvent(const std::string& url) const {
  std::string out = "{\"event\":\"open_url\",\"url\":";
  out.append(jsonQuote(url));
  out.append(",\"ts\":");
  out.append(jsonNumber(nowSeconds()));
  out.push_back('}');
  return out;
}

std::string Daemon::buildNotifyEvent(const BridgeRequest& request) const {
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

std::string Daemon::buildKeepAwakeEvent(bool value) const {
  std::string out = "{\"event\":\"keep_awake\",\"keep_awake\":";
  out.append(jsonBool(value));
  out.append(",\"ts\":");
  out.append(jsonNumber(nowSeconds()));
  out.push_back('}');
  return out;
}

std::string Daemon::buildStateEvent(const std::string& state) const {
  std::string out = "{\"event\":\"state\",\"state\":";
  out.append(jsonQuote(state));
  out.append(",\"ts\":");
  out.append(jsonNumber(nowSeconds()));
  out.push_back('}');
  return out;
}

std::string Daemon::buildPingEvent() const {
  std::string out = "{\"event\":\"ping\",\"ts\":";
  out.append(jsonNumber(nowSeconds()));
  out.push_back('}');
  return out;
}

std::string Daemon::buildShowQrEvent(const BridgeRequest& request) const {
  std::string out = "{\"event\":\"show_qr\",\"mode\":";
  out.append(jsonQuote(request.qrMode));
  out.append(",\"payload\":");
  out.append(jsonQuote(request.qrPayload));
  out.append(",\"title\":");
  out.append(jsonQuote(request.title));
  out.append(",\"expires_sec\":");
  out.append(jsonNumber(request.qrExpiresSeconds));
  out.append(",\"ts\":");
  out.append(jsonNumber(nowSeconds()));
  out.push_back('}');
  return out;
}

std::string Daemon::buildFocusAppEvent() const {
  std::string out = "{\"event\":\"focus_app\",\"ts\":";
  out.append(jsonNumber(nowSeconds()));
  out.push_back('}');
  return out;
}

void Daemon::launchLinuxActivityOnAndroid() {
  if (focusInFlight_->exchange(true)) {
    return;
  }
#ifndef __ANDROID__
  focusInFlight_->store(false);
#else
  auto inFlight = focusInFlight_;
  std::thread([inFlight]() {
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
      setProcessName("pockd-focus");
      resetChildSignalDispositions();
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
      if (!ContainerRuntime::reapChildBounded(child, status, kFocusLaunchBudgetMilliseconds)) {
        ::kill(child, SIGKILL);
        std::ignore = ContainerRuntime::reapChildBounded(child, status, 500);
      }
    }
    inFlight->store(false);
  }).detach();
#endif
}

std::string Daemon::buildAskEvent(const std::string& id, const BridgeRequest& request) const {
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
  if (request.hasSession) {
    out.append(",\"session\":");
    out.append(jsonQuote(request.session));
  }
  out.append(",\"ts\":");
  out.append(jsonNumber(nowSeconds()));
  out.push_back('}');
  return out;
}

std::string Daemon::buildAskClosedEvent(const std::string& id, std::string_view reason) const {
  std::string out = "{\"event\":\"ask_closed\",\"id\":";
  out.append(jsonQuote(id));
  out.append(",\"reason\":");
  out.append(jsonQuote(reason));
  out.append(",\"ts\":");
  out.append(jsonNumber(nowSeconds()));
  out.push_back('}');
  return out;
}

void Daemon::cancelAllPendingAsks(std::string_view reason) {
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

bool Daemon::resolvePendingAsk(const std::string& id, const std::string& reply,
                               std::string& error) {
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

bool Daemon::handleAskRequest(int bridgeFd, const BridgeRequest& request,
                              std::string& responseJson, bool& peerClosed) {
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

void Daemon::awaitFocusHelper() {
  const int attempts = (kFocusLaunchBudgetMilliseconds + kFocusShutdownGraceMilliseconds) / 20;
  for (int attempt = 0; attempt < attempts && focusInFlight_->load(); ++attempt) {
    sleepMilliseconds(20);
  }
}

bool Daemon::allowBridgeRequest(const BridgeRequest& request) {
  if (request.command == BridgeCommand::kKeepAwake &&
      request.keepAwakeAction == KeepAwakeAction::kStatus) {
    return true;
  }
  const std::int64_t nowMs = monotonicMilliseconds();
  std::lock_guard<std::mutex> guard(rateLimitMutex_);
  switch (request.command) {
    case BridgeCommand::kOpenUrl:
      return openUrlBucket_.tryConsume(nowMs);
    case BridgeCommand::kNotify:
      if (request.hasTag && request.tag.rfind("pockd-kit:progress:", 0) == 0) {
        return kitProgressBucket_.tryConsume(nowMs);
      }
      return notifyBucket_.tryConsume(nowMs);
    case BridgeCommand::kAsk:
      return askBucket_.tryConsume(nowMs);
    case BridgeCommand::kKeepAwake:
      return keepAwakeBucket_.tryConsume(nowMs);
    case BridgeCommand::kShowQr:
      return showQrBucket_.tryConsume(nowMs);
    case BridgeCommand::kFocusApp:
      return true;
  }
  return true;
}

void Daemon::handleBridgeClient(int fd) {
  LineReader reader(kJsonMaxLength);
  std::string line;
  while (!stopRequested_.load()) {
    if (!readLineWithTimeout(fd, reader, line, kBridgeIdleTimeoutMilliseconds)) {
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
    } else if (!allowBridgeRequest(request)) {
      response = BridgeValidator::serializeFailure("rate limit exceeded");
    } else if (request.command == BridgeCommand::kAsk) {
      bool peerClosed = false;
      std::ignore = handleAskRequest(fd, request, response, peerClosed);
      if (peerClosed) {
        return;
      }
    } else {
      std::ignore = applyBridgeRequest(request, response);
    }
    if (!writeAllFd(fd, response + "\n")) {
      return;
    }
  }
}

}
