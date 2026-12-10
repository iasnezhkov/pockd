// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#include "Server.h"

namespace pockd {

UsbPolicyMode Daemon::usbPolicyFor(bool allowSudoEffective) const {
  if (!usbSupported_) {
    return UsbPolicyMode::kOff;
  }
  return allowSudoEffective ? UsbPolicyMode::kFull : UsbPolicyMode::kSerialOnly;
}

UsbPolicyMode Daemon::currentUsbPolicy() {
  std::lock_guard<std::mutex> guard(runtimeMutex_);
  return usbPolicyFor(config_.runtime.hostPtyMode ? runtime_.allowSudo()
                                                  : runtime_.activeAllowSudo());
}

bool Daemon::usbContainerRunning() {
  std::lock_guard<std::mutex> guard(runtimeMutex_);
  if (config_.runtime.hostPtyMode) {
    return true;
  }
  return refreshRuntimeState() && phase_.load() == DaemonPhase::kRunning &&
         runtime_.hasContainerMountNamespace();
}

std::string Daemon::buildUsbEvent(const char* action, const std::string& sysname, UsbKind kind,
                                  std::uint64_t revision) const {
  std::string out = "{\"event\":\"usb\",\"action\":";
  out.append(jsonQuote(action));
  out.append(",\"id\":");
  out.append(jsonQuote(sysname));
  out.append(",\"kind\":");
  out.append(jsonQuote(UsbPolicy::kindName(kind)));
  out.append(",\"revision\":");
  out.append(jsonNumber(static_cast<std::int64_t>(revision)));
  out.append(",\"ts\":");
  out.append(jsonNumber(nowSeconds()));
  out.push_back('}');
  return out;
}

void Daemon::publishUsbEvent(const char* action, const std::string& sysname, UsbKind kind,
                             std::uint64_t revision) {
  eventBus_.publish(buildUsbEvent(action, sysname, kind, revision));
}

std::string Daemon::usbTestNodePath() const {
#ifdef POCKD_ALLOW_TEST_USB_ROOT
  return config_.runtime.usbTestNodePath;
#else
  return std::string();
#endif
}

unsigned int Daemon::usbTestNodeMajor() const {
#ifdef POCKD_ALLOW_TEST_USB_ROOT
  return config_.runtime.usbTestNodeMajor;
#else
  return 0;
#endif
}

UsbNodeSpec Daemon::usbNodeSpecFor(const UsbGrant& grant) {
  UsbNodeSpec spec;
  spec.kind = grant.kind;
  spec.busnum = grant.busnum;
  spec.devnum = grant.devnum;
  spec.majorNumber = grant.majorNumber;
  spec.minorNumber = grant.minorNumber;
  spec.ttyName = grant.ttyName;
  return spec;
}

void Daemon::reportUsbNodeLeak(const UsbGrant& grant, const std::string& error) {
  std::fprintf(stderr, "pockd: usb node for %s could not be removed: %s\n",
               ContainerRuntime::sanitizeDiagnostic(grant.sysname).c_str(),
               ContainerRuntime::sanitizeDiagnostic(error).c_str());
  std::fflush(stderr);
}

bool Daemon::removeUsbNodeUnlocked(const UsbGrant& grant) {
  std::string error;
  if (runtime_.removeUsbNode(usbNodeSpecFor(grant), error)) {
    return true;
  }
  reportUsbNodeLeak(grant, error);
  return false;
}

bool Daemon::removeUsbNodeLocked(const UsbGrant& grant) {
  std::lock_guard<std::mutex> guard(runtimeMutex_);
  return removeUsbNodeUnlocked(grant);
}

bool Daemon::retireUsbGrantLocked(const std::string& sysname, const char* action) {
  UsbGrant pending;
  {
    std::lock_guard<std::mutex> guard(runtimeMutex_);
    if (!usbGrants_.find(sysname, pending)) {
      return true;
    }
    if (!removeUsbNodeUnlocked(pending)) {
      return false;
    }
  }
  UsbGrant removed;
  if (!usbGrants_.erase(sysname, removed)) {
    return true;
  }
  publishUsbEvent(action, removed.sysname, removed.kind, usbGrants_.bumpRevision());
  return true;
}

std::size_t Daemon::dropAllUsbGrants(const char* action) {
  const std::vector<UsbGrant> removed = usbGrants_.clearAll();
  for (const UsbGrant& grant : removed) {
    std::ignore = removeUsbNodeLocked(grant);
    publishUsbEvent(action, grant.sysname, grant.kind, usbGrants_.bumpRevision());
  }
  return removed.size();
}

std::size_t Daemon::dropUsbGrantsUnlocked(const char* action) {
  const std::vector<UsbGrant> removed = usbGrants_.clearAll();
  for (const UsbGrant& grant : removed) {
    std::ignore = removeUsbNodeUnlocked(grant);
    publishUsbEvent(action, grant.sysname, grant.kind, usbGrants_.bumpRevision());
  }
  return removed.size();
}

bool Daemon::usbInventoryJson(std::string& payload, std::string& error) {
  if (!config_.runtime.usbEnabled) {
    error = "usb passthrough is disabled";
    return false;
  }
  if (!usbSupported_) {
    error = "usb passthrough is not supported on this kernel";
    return false;
  }
  UsbInventory inventory;
  inventory.supported = true;
  inventory.policy = currentUsbPolicy();
  std::lock_guard<std::mutex> guard(usbMutex_);
  if (!usbSysfs_.enumerate(inventory.devices, inventory.hidden, error)) {
    return false;
  }
  inventory.grants = usbGrants_.snapshot();
  inventory.revision = usbGrants_.revision();
  const std::int64_t nowMs = monotonicMilliseconds();
  for (UsbGrant& grant : inventory.grants) {
    grant.sinceMonotonicMs =
        nowMs > grant.sinceMonotonicMs ? nowMs - grant.sinceMonotonicMs : 0;
  }
  for (UsbDeviceInfo& device : inventory.devices) {
    device.granted = usbGrants_.contains(device.sysname);
  }
  payload = UsbPolicy::serializeInventory(inventory);
  return true;
}

bool Daemon::handleUsbGrant(const std::string& argument, bool mutuallyAuthenticated,
                            std::string& reply) {
  if (!config_.runtime.usbEnabled) {
    reply = "usb passthrough is disabled";
    return false;
  }
  if (!usbSupported_) {
    reply = "usb passthrough is not supported on this kernel";
    return false;
  }
  if (!mutuallyAuthenticated) {
    reply = "mutual authentication required for usb grants";
    return false;
  }
  if (argument.empty()) {
    reply = "expected USB_GRANT <json>";
    return false;
  }
  UsbGrantRequest request;
  if (!UsbPolicy::parseGrantRequest(argument, request, reply)) {
    return false;
  }
  if (!beginMutation()) {
    reply = "another operation is in progress";
    return false;
  }
  const bool granted = grantUsbUnderMutation(request, reply);
  endMutation();
  return granted;
}

bool Daemon::grantUsbUnderMutation(const UsbGrantRequest& request, std::string& reply) {
  std::lock_guard<std::mutex> guard(usbMutex_);
  if (!usbContainerRunning()) {
    reply = "container is not running";
    return false;
  }
  const UsbPolicyMode policy = currentUsbPolicy();
  if (!UsbPolicy::allowsKind(policy, request.kind)) {
    reply = policy == UsbPolicyMode::kSerialOnly
                ? "raw usb access is refused in lockdown mode, grant the serial port instead"
                : "usb passthrough is disabled";
    return false;
  }
  UsbDeviceInfo device;
  std::string error;
  if (!usbSysfs_.readDevice(request.sysname, device, error)) {
    reply = "unknown usb device";
    return false;
  }
  const UsbEligibility eligibility = UsbPolicy::classify(device);
  if (UsbPolicy::isDenyListed(eligibility)) {
    reply = "unknown usb device";
    return false;
  }
  if (eligibility != UsbEligibility::kAllowed) {
    reply = "usb device class is not eligible for passthrough";
    return false;
  }
  if (UsbPolicy::fingerprint(device) != request.fingerprint) {
    reply = "usb device changed since it was listed";
    return false;
  }
  UsbNodeSpec spec;
  spec.kind = request.kind;
  spec.busnum = device.busnum;
  spec.devnum = device.devnum;
  if (request.kind == UsbKind::kTty) {
    UsbTtyInfo tty;
    if (!UsbPolicy::hasTty(device, request.node, tty)) {
      reply = "usb node does not belong to this device";
      return false;
    }
    spec.ttyName = tty.name;
    spec.majorNumber = tty.majorNumber;
    spec.minorNumber = tty.minorNumber;
  } else {
    spec.majorNumber = device.majorNumber;
    spec.minorNumber = device.minorNumber;
  }
  if (usbGrants_.contains(request.sysname)) {
    reply = "usb device is already granted";
    return false;
  }
  if (usbGrants_.size() >= config_.runtime.usbMaxGrants) {
    reply = "too many usb grants, revoke one first";
    return false;
  }
  struct stat nodeInfo {};
  std::string hostPath;
  if (!usbSysfs_.statHostNode(device, request.kind, spec.ttyName, nodeInfo, hostPath, reply)) {
    return false;
  }
  if (!UsbPolicy::isAcceptableNode(nodeInfo, spec.majorNumber, spec.minorNumber, request.kind,
                                   usbTestNodeMajor(), reply)) {
    return false;
  }
  UsbGrant grant;
  grant.sysname = device.sysname;
  grant.fingerprint = request.fingerprint;
  grant.containerNode =
      UsbPolicy::containerNodePath(spec.kind, spec.busnum, spec.devnum, spec.ttyName);
  grant.hostNode = hostPath;
  grant.idVendor = device.idVendor;
  grant.idProduct = device.idProduct;
  grant.ttyName = spec.ttyName;
  grant.devpath = device.devpath;
  grant.kind = spec.kind;
  grant.busnum = spec.busnum;
  grant.devnum = spec.devnum;
  grant.majorNumber = spec.majorNumber;
  grant.minorNumber = spec.minorNumber;
  grant.sinceMonotonicMs = monotonicMilliseconds();
  {
    std::lock_guard<std::mutex> runtimeGuard(runtimeMutex_);
    if (!runtime_.createUsbNode(spec, grant.label, reply)) {
      return false;
    }
  }
  UsbDeviceInfo recheck;
  std::string recheckError;
  if (!usbSysfs_.readDevice(request.sysname, recheck, recheckError) ||
      UsbPolicy::fingerprint(recheck) != request.fingerprint) {
    std::string ignored;
    std::lock_guard<std::mutex> runtimeGuard(runtimeMutex_);
    std::ignore = runtime_.removeUsbNode(spec, ignored);
    reply = "usb device disappeared while granting";
    return false;
  }
  if (!usbGrants_.insert(grant, config_.runtime.usbMaxGrants, reply)) {
    std::string ignored;
    std::lock_guard<std::mutex> runtimeGuard(runtimeMutex_);
    std::ignore = runtime_.removeUsbNode(spec, ignored);
    return false;
  }
  const std::uint64_t revision = usbGrants_.bumpRevision();
  publishUsbEvent("granted", grant.sysname, grant.kind, revision);
  reply = UsbPolicy::serializeGrant(grant, revision, config_.runtime.containerUid,
                                    config_.runtime.containerGid);
  return true;
}

bool Daemon::handleUsbRevoke(const std::string& argument, bool mutuallyAuthenticated,
                             std::string& reply) {
  if (!config_.runtime.usbEnabled) {
    reply = "usb passthrough is disabled";
    return false;
  }
  if (!usbSupported_) {
    reply = "usb passthrough is not supported on this kernel";
    return false;
  }
  if (!mutuallyAuthenticated) {
    reply = "mutual authentication required for usb grants";
    return false;
  }
  if (argument.empty()) {
    reply = "expected USB_REVOKE <json>";
    return false;
  }
  UsbRevokeRequest request;
  if (!UsbPolicy::parseRevokeRequest(argument, request, reply)) {
    return false;
  }
  if (!beginMutation()) {
    reply = "another operation is in progress";
    return false;
  }
  std::vector<UsbGrant> targets;
  {
    std::lock_guard<std::mutex> guard(usbMutex_);
    if (request.all) {
      targets = usbGrants_.snapshot();
    } else {
      UsbGrant found;
      if (usbGrants_.find(request.sysname, found)) {
        targets.push_back(found);
      }
    }
  }
  std::vector<int> holders;
  std::vector<std::string> stale;
  std::size_t revoked = 0;
  std::uint64_t revision = usbGrants_.revision();
  for (const UsbGrant& grant : targets) {
    const UsbNodeSpec spec = usbNodeSpecFor(grant);
    bool unlinked = false;
    std::string nodeError;
    {
      std::lock_guard<std::mutex> runtimeGuard(runtimeMutex_);
      for (const int holder : runtime_.usbNodeHolders(grant.majorNumber, grant.minorNumber)) {
        holders.push_back(holder);
      }
      unlinked = runtime_.removeUsbNode(spec, nodeError);
      if (unlinked && config_.runtime.usbHardRevoke && grant.kind == UsbKind::kTty) {
        std::string hangupError;
        if (!runtime_.hangupUsbTty(grant.hostNode, grant.majorNumber, grant.minorNumber,
                                   hangupError)) {
          std::fprintf(stderr, "pockd: usb hard revoke for %s failed: %s\n",
                       ContainerRuntime::sanitizeDiagnostic(grant.sysname).c_str(),
                       ContainerRuntime::sanitizeDiagnostic(hangupError).c_str());
          std::fflush(stderr);
        }
      }
    }
    if (!unlinked) {
      reportUsbNodeLeak(grant, nodeError);
      stale.push_back(grant.sysname);
      continue;
    }
    UsbGrant removed;
    if (!usbGrants_.erase(grant.sysname, removed)) {
      continue;
    }
    revoked += 1;
    revision = usbGrants_.bumpRevision();
    publishUsbEvent("revoked", removed.sysname, removed.kind, revision);
  }
  endMutation();
  if (!stale.empty()) {
    reply = "cannot remove the device node for " + sanitizeMessage(stale.front()) +
            "; the grant is kept and the next sweep retries";
    return false;
  }
  reply = UsbPolicy::serializeRevoke(revision, revoked, holders);
  return true;
}

void Daemon::sweepUsbGrants() {
  if (!config_.runtime.usbEnabled || !usbSupported_) {
    return;
  }
  if (usbGrants_.size() == 0) {
    return;
  }
  if (!usbContainerRunning()) {
    std::lock_guard<std::mutex> guard(usbMutex_);
    dropAllUsbGrants("unplugged");
    return;
  }
  std::lock_guard<std::mutex> guard(usbMutex_);
  for (const UsbGrant& grant : usbGrants_.snapshot()) {
    UsbDeviceInfo device;
    std::string error;
    bool alive = usbSysfs_.readDevice(grant.sysname, device, error) &&
                 UsbPolicy::fingerprint(device) == grant.fingerprint;
    if (alive) {
      struct stat nodeInfo {};
      std::string hostPath;
      std::string nodeError;
      alive = usbSysfs_.statHostNode(device, grant.kind, grant.ttyName, nodeInfo, hostPath,
                                     nodeError) &&
              UsbPolicy::isAcceptableNode(nodeInfo, grant.majorNumber, grant.minorNumber,
                                          grant.kind, usbTestNodeMajor(), nodeError);
    }
    if (alive) {
      continue;
    }
    std::ignore = retireUsbGrantLocked(grant.sysname, "unplugged");
  }
}

static std::string extractUsbSysnameFromDevpath(std::string_view devpath) {
  std::size_t end = devpath.size();
  while (end > 0) {
    while (end > 0 && devpath[end - 1] == '/') {
      --end;
    }
    if (end == 0) {
      break;
    }
    const std::size_t slash = devpath.rfind('/', end - 1);
    const std::size_t start = (slash == std::string_view::npos) ? 0 : slash + 1;
    const std::string_view segment = devpath.substr(start, end - start);
    if (UsbPolicy::isValidSysname(segment)) {
      return std::string(segment);
    }
    if (slash == std::string_view::npos) {
      break;
    }
    end = slash;
  }
  return std::string();
}

void Daemon::onUsbUevent(const UsbUevent& event) {
  if (event.subsystem != "usb" && event.subsystem != "tty") {
    return;
  }
  const std::string sysname = extractUsbSysnameFromDevpath(event.devpath);
  const UsbKind eventKind = (event.subsystem == "tty") ? UsbKind::kTty : UsbKind::kUsbfs;
  if (event.action == "add") {
    const std::uint64_t revision = usbGrants_.bumpRevision();
    if (!sysname.empty()) {
      publishUsbEvent("added", sysname, eventKind, revision);
    }
    return;
  }
  if (event.action != "remove") {
    return;
  }
  std::lock_guard<std::mutex> guard(usbMutex_);
  bool retiredAny = false;
  for (const UsbGrant& grant : usbGrants_.snapshot()) {
    const bool matchesPath = !event.devpath.empty() && !grant.devpath.empty() &&
                             (event.devpath == grant.devpath ||
                              event.devpath.compare(0, grant.devpath.size() + 1,
                                                    grant.devpath + "/") == 0);
    const bool matchesTty = event.subsystem == "tty" && !event.devname.empty() &&
                            event.devname == grant.ttyName;
    const bool matchesNode = event.hasNode && event.majorNumber == grant.majorNumber &&
                             event.minorNumber == grant.minorNumber;
    if (!matchesPath && !matchesTty && !matchesNode) {
      continue;
    }
    retiredAny = true;
    std::ignore = retireUsbGrantLocked(grant.sysname, "unplugged");
  }
  if (!retiredAny && !sysname.empty()) {
    publishUsbEvent("unplugged", sysname, eventKind, usbGrants_.bumpRevision());
  }
}

void Daemon::startUsbMonitor() {
  if (usbMonitorStarted_ || !config_.runtime.usbEnabled || !usbSupported_) {
    return;
  }
  std::string error;
  if (!usbMonitor_.start([this](const UsbUevent& event) { onUsbUevent(event); },
                         [this]() { sweepUsbGrants(); }, error)) {
    std::fprintf(stderr, "pockd: usb monitor warning %s\n", error.c_str());
    return;
  }
  usbMonitorStarted_ = true;
}

void Daemon::stopUsbMonitor() {
  if (!usbMonitorStarted_) {
    return;
  }
  usbMonitor_.stop();
  usbMonitorStarted_ = false;
}

}
