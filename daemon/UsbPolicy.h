// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_USB_POLICY_H
#define POCKD_USB_POLICY_H

#include <sys/stat.h>
#include <sys/types.h>

#ifdef __linux__
#include <sys/sysmacros.h>
#endif

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "BridgeValidator.h"
#include "TokenAuth.h"

namespace pockd {

inline constexpr unsigned int kUsbfsMajor = 189;
inline constexpr unsigned int kTtyAcmMajor = 166;
inline constexpr unsigned int kTtyUsbMajor = 188;
inline constexpr std::size_t kUsbMaxGrants = 8;
inline constexpr std::size_t kUsbMaxDevices = 128;
inline constexpr std::size_t kUsbMaxEnumeratedNames = 1024;
inline constexpr std::size_t kUsbMaxInterfacesPerDevice = 32;
inline constexpr std::size_t kUsbMaxTtyPerDevice = 8;
inline constexpr std::size_t kUsbTextLimit = 64;
inline constexpr std::size_t kUsbAttrReadLimit = 4096;
inline constexpr std::size_t kUsbNumberReadLimit = 16;
inline constexpr std::size_t kUsbMaxSysnameLength = 32;
inline constexpr std::size_t kUsbMaxTtyNameLength = 16;
inline constexpr std::size_t kUsbFingerprintLength = 32;
inline constexpr std::size_t kUsbUeventBlobLimit = 65536;
inline constexpr std::size_t kUsbUeventMaxPairs = 64;
inline constexpr unsigned int kUsbMaxBusNumber = 255;
inline constexpr unsigned int kUsbMaxDeviceNumber = 999;
inline constexpr int kUsbSweepIntervalMilliseconds = 2000;
inline constexpr int kUsbMonitorPollMilliseconds = 500;
inline constexpr int kUsbNodeHelperBudgetMilliseconds = 3000;
inline constexpr std::size_t kUsbMaxInspectedFdsPerProcess = 256;
inline constexpr const char* kUsbFingerprintLabel = "pockd-usb-v1:";
inline constexpr const char* kUsbDeviceContext = "u:object_r:usb_device:s0";
inline constexpr const char* kUsbBusRelativeRoot = "bus/usb";

enum class UsbKind {
  kUsbfs,
  kTty,
};

enum class UsbPolicyMode {
  kOff,
  kSerialOnly,
  kFull,
};

enum class UsbEligibility {
  kAllowed,
  kRootHub,
  kHub,
  kStorage,
  kInputBoot,
  kNetwork,
  kWireless,
  kAudioVideo,
  kDebugBridge,
  kClassNotAllowed,
};

struct UsbInterfaceInfo {
  unsigned int classCode = 0;
  unsigned int subClass = 0;
  unsigned int protocol = 0;
  bool hasInputChild = false;
  std::string driver;
};

struct UsbTtyInfo {
  std::string name;
  std::string driver;
  unsigned int majorNumber = 0;
  unsigned int minorNumber = 0;
};

struct UsbDeviceInfo {
  std::string sysname;
  std::string idVendor;
  std::string idProduct;
  std::string serial;
  std::string manufacturer;
  std::string product;
  std::string speed;
  std::string devpath;
  std::string devname;
  std::string driver;
  unsigned int deviceClass = 0;
  unsigned int deviceSubClass = 0;
  unsigned int deviceProtocol = 0;
  unsigned int busnum = 0;
  unsigned int devnum = 0;
  unsigned int majorNumber = 0;
  unsigned int minorNumber = 0;
  bool granted = false;
  std::vector<UsbInterfaceInfo> interfaces;
  std::vector<UsbTtyInfo> ttys;
};

struct UsbGrantRequest {
  std::string sysname;
  std::string fingerprint;
  std::string node;
  UsbKind kind = UsbKind::kUsbfs;
};

struct UsbRevokeRequest {
  std::string sysname;
  bool all = false;
};

struct UsbGrant {
  std::string sysname;
  std::string fingerprint;
  std::string containerNode;
  std::string hostNode;
  std::string label;
  std::string idVendor;
  std::string idProduct;
  std::string ttyName;
  std::string devpath;
  UsbKind kind = UsbKind::kUsbfs;
  unsigned int busnum = 0;
  unsigned int devnum = 0;
  unsigned int majorNumber = 0;
  unsigned int minorNumber = 0;
  std::int64_t sinceMonotonicMs = 0;
};

struct UsbNodeSpec {
  UsbKind kind = UsbKind::kUsbfs;
  unsigned int busnum = 0;
  unsigned int devnum = 0;
  unsigned int majorNumber = 0;
  unsigned int minorNumber = 0;
  std::string ttyName;
};

struct UsbInventory {
  bool supported = false;
  UsbPolicyMode policy = UsbPolicyMode::kOff;
  std::uint64_t revision = 0;
  std::size_t hidden = 0;
  std::vector<UsbDeviceInfo> devices;
  std::vector<UsbGrant> grants;
};

struct UsbUevent {
  std::string action;
  std::string subsystem;
  std::string devpath;
  std::string devname;
  unsigned int majorNumber = 0;
  unsigned int minorNumber = 0;
  bool hasNode = false;
};

class UsbPolicy {
 public:
  [[nodiscard]] static bool isLowerHexDigit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
  }

  [[nodiscard]] static bool isHexQuad(std::string_view text) {
    if (text.size() != 4) {
      return false;
    }
    for (const char c : text) {
      if (!isLowerHexDigit(c)) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool isValidFingerprint(std::string_view text) {
    if (text.size() != kUsbFingerprintLength) {
      return false;
    }
    for (const char c : text) {
      if (!isLowerHexDigit(c)) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool isValidSysname(std::string_view text) {
    if (text.empty() || text.size() > kUsbMaxSysnameLength) {
      return false;
    }
    std::size_t index = 0;
    if (!consumeNumberGroup(text, index)) {
      return false;
    }
    if (index >= text.size() || text[index] != '-') {
      return false;
    }
    ++index;
    if (!consumeNumberGroup(text, index)) {
      return false;
    }
    std::size_t depth = 0;
    while (index < text.size()) {
      if (text[index] != '.') {
        return false;
      }
      ++index;
      if (!consumeNumberGroup(text, index)) {
        return false;
      }
      ++depth;
      if (depth > 5) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool isRootHubName(std::string_view text) {
    if (text.size() < 4 || text.substr(0, 3) != "usb") {
      return false;
    }
    for (std::size_t index = 3; index < text.size(); ++index) {
      if (text[index] < '0' || text[index] > '9') {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool isValidTtyName(std::string_view text) {
    if (text.size() > kUsbMaxTtyNameLength) {
      return false;
    }
    std::string_view digits;
    if (text.size() > 6 && text.substr(0, 6) == "ttyACM") {
      digits = text.substr(6);
    } else if (text.size() > 6 && text.substr(0, 6) == "ttyUSB") {
      digits = text.substr(6);
    } else {
      return false;
    }
    if (digits.empty() || digits.size() > 3) {
      return false;
    }
    for (const char c : digits) {
      if (c < '0' || c > '9') {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool isInputChildName(std::string_view name) {
    if (name.rfind("input", 0) != 0) {
      return false;
    }
    if (name.size() == 5) {
      return true;
    }
    for (std::size_t index = 5; index < name.size(); ++index) {
      if (name[index] < '0' || name[index] > '9') {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool isInterfaceName(std::string_view text, std::string_view sysname) {
    if (text.size() <= sysname.size() + 1 || text.substr(0, sysname.size()) != sysname) {
      return false;
    }
    if (text[sysname.size()] != ':') {
      return false;
    }
    std::size_t index = sysname.size() + 1;
    if (!consumeDigits(text, index, 3)) {
      return false;
    }
    if (index >= text.size() || text[index] != '.') {
      return false;
    }
    ++index;
    if (!consumeDigits(text, index, 3)) {
      return false;
    }
    return index == text.size();
  }

  [[nodiscard]] static bool parseBoundedDecimal(std::string_view text, unsigned int maxValue,
                                                unsigned int& out) {
    if (text.empty() || text.size() > 3) {
      return false;
    }
    if (text.size() > 1 && text.front() == '0') {
      return false;
    }
    unsigned int value = 0;
    for (const char c : text) {
      if (c < '0' || c > '9') {
        return false;
      }
      value = value * 10u + static_cast<unsigned int>(c - '0');
    }
    if (value > maxValue) {
      return false;
    }
    out = value;
    return true;
  }

  [[nodiscard]] static bool parseBoundedHexByte(std::string_view text, unsigned int& out) {
    if (text.empty() || text.size() > 2) {
      return false;
    }
    unsigned int value = 0;
    for (const char raw : text) {
      const char c = TokenAuth::toLowerHex(raw);
      if (!isLowerHexDigit(c)) {
        return false;
      }
      const unsigned int digit = c <= '9' ? static_cast<unsigned int>(c - '0')
                                          : static_cast<unsigned int>(c - 'a' + 10);
      value = (value << 4) | digit;
    }
    out = value;
    return true;
  }

  [[nodiscard]] static bool isUsbSerialMajor(unsigned int majorNumber) {
    return majorNumber == kTtyAcmMajor || majorNumber == kTtyUsbMajor;
  }

  [[nodiscard]] static std::string sanitizeText(std::string_view raw) {
    std::string out;
    out.reserve(raw.size() < kUsbTextLimit ? raw.size() : kUsbTextLimit);
    bool pendingSpace = false;
    for (const char character : raw) {
      const auto byte = static_cast<unsigned char>(character);
      const bool printable = byte >= 0x20u && byte <= 0x7Eu;
      if (!printable || byte == 0x20u) {
        pendingSpace = !out.empty();
        continue;
      }
      if (pendingSpace) {
        if (out.size() + 1 >= kUsbTextLimit) {
          break;
        }
        out.push_back(' ');
        pendingSpace = false;
      }
      if (out.size() >= kUsbTextLimit) {
        break;
      }
      out.push_back(character);
    }
    return out;
  }

  [[nodiscard]] static UsbEligibility classify(const UsbDeviceInfo& device) {
    if (isRootHubName(device.sysname) || !isValidSysname(device.sysname)) {
      return UsbEligibility::kRootHub;
    }
    if (device.deviceClass == 0x09u) {
      return UsbEligibility::kHub;
    }
    if (isStorageDriver(device.driver)) {
      return UsbEligibility::kStorage;
    }
    if (isNetworkDriver(device.driver)) {
      return UsbEligibility::kNetwork;
    }
    if (isWirelessDriver(device.driver)) {
      return UsbEligibility::kWireless;
    }
    for (const UsbInterfaceInfo& entry : device.interfaces) {
      const UsbEligibility denied = classifyInterfaceDenial(entry);
      if (denied != UsbEligibility::kAllowed) {
        return denied;
      }
    }
    const UsbEligibility deviceDenied =
        classifyClassDenial(device.deviceClass, device.deviceSubClass, device.deviceProtocol);
    if (deviceDenied != UsbEligibility::kAllowed) {
      return deviceDenied;
    }
    if (device.deviceClass == 0x00u || device.deviceClass == 0xEFu) {
      if (device.interfaces.empty()) {
        return UsbEligibility::kClassNotAllowed;
      }
      for (const UsbInterfaceInfo& entry : device.interfaces) {
        if (!isAllowedClass(entry.classCode, entry.subClass)) {
          return UsbEligibility::kClassNotAllowed;
        }
      }
      return UsbEligibility::kAllowed;
    }
    if (isAllowedClass(device.deviceClass, device.deviceSubClass)) {
      return UsbEligibility::kAllowed;
    }
    return UsbEligibility::kClassNotAllowed;
  }

  [[nodiscard]] static bool isDenyListed(UsbEligibility eligibility) {
    return eligibility != UsbEligibility::kAllowed &&
           eligibility != UsbEligibility::kClassNotAllowed;
  }

  [[nodiscard]] static bool allowsKind(UsbPolicyMode mode, UsbKind kind) {
    switch (mode) {
      case UsbPolicyMode::kOff:
        return false;
      case UsbPolicyMode::kSerialOnly:
        return kind == UsbKind::kTty;
      case UsbPolicyMode::kFull:
        return true;
    }
    return false;
  }

  [[nodiscard]] static bool isAcceptableNode(const struct stat& info, unsigned int sysfsMajor,
                                             unsigned int sysfsMinor, UsbKind kind,
                                             unsigned int extraMajor, std::string& error) {
    if (!S_ISCHR(info.st_mode)) {
      error = "usb node is not a character device";
      return false;
    }
    const auto actualMajor = static_cast<unsigned int>(major(info.st_rdev));
    const auto actualMinor = static_cast<unsigned int>(minor(info.st_rdev));
    if (actualMajor != sysfsMajor || actualMinor != sysfsMinor) {
      error = "usb node does not belong to this device";
      return false;
    }
    const bool expected = kind == UsbKind::kUsbfs ? actualMajor == kUsbfsMajor
                                                  : isUsbSerialMajor(actualMajor);
    if (!expected && !(extraMajor != 0u && actualMajor == extraMajor)) {
      error = "usb node major " + std::to_string(actualMajor) + " is not a usb device node";
      return false;
    }
    return true;
  }

  [[nodiscard]] static std::string hexByte(unsigned int value) {
    char buffer[3] = {0};
    std::snprintf(buffer, sizeof(buffer), "%02x", value & 0xFFu);
    return std::string(buffer, 2);
  }

  [[nodiscard]] static std::string paddedTriple(unsigned int value) {
    char buffer[8] = {0};
    std::snprintf(buffer, sizeof(buffer), "%03u", value);
    return std::string(buffer);
  }

  [[nodiscard]] static std::string fingerprint(const UsbDeviceInfo& device) {
    std::string ttyNames;
    for (const UsbTtyInfo& entry : device.ttys) {
      if (!ttyNames.empty()) {
        ttyNames.push_back(',');
      }
      ttyNames.append(entry.name);
    }
    std::string message;
    message.append(kUsbFingerprintLabel);
    message.append(device.sysname);
    message.push_back(':');
    message.append(device.idVendor);
    message.push_back(':');
    message.append(device.idProduct);
    message.push_back(':');
    message.append(std::to_string(device.busnum));
    message.push_back(':');
    message.append(std::to_string(device.devnum));
    message.push_back(':');
    message.append(device.serial);
    message.push_back(':');
    message.append(hexByte(device.deviceClass));
    message.push_back(':');
    message.append(ttyNames);
    unsigned char digest[kSha256DigestSize] = {0};
    sha256Raw(message, digest);
    return toHexLower(digest, kUsbFingerprintLength / 2);
  }

  [[nodiscard]] static bool hasTty(const UsbDeviceInfo& device, const std::string& name,
                                   UsbTtyInfo& out) {
    for (const UsbTtyInfo& entry : device.ttys) {
      if (entry.name == name) {
        out = entry;
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool parseUeventBlob(std::string_view blob,
                                            std::vector<std::pair<std::string, std::string>>& out) {
    out.clear();
    if (blob.size() > kUsbUeventBlobLimit) {
      return false;
    }
    std::size_t index = 0;
    while (index < blob.size()) {
      std::size_t end = index;
      while (end < blob.size() && blob[end] != '\0' && blob[end] != '\n') {
        ++end;
      }
      if (end == blob.size()) {
        return false;
      }
      const std::string_view segment = blob.substr(index, end - index);
      index = end + 1;
      if (segment.empty()) {
        continue;
      }
      const std::size_t equals = segment.find('=');
      if (equals == std::string_view::npos || equals == 0) {
        return false;
      }
      if (out.size() >= kUsbUeventMaxPairs) {
        return false;
      }
      out.emplace_back(std::string(segment.substr(0, equals)),
                       std::string(segment.substr(equals + 1)));
    }
    return true;
  }

  [[nodiscard]] static bool ueventValue(
      const std::vector<std::pair<std::string, std::string>>& pairs, std::string_view key,
      std::string& out) {
    for (const auto& entry : pairs) {
      if (entry.first == key) {
        out = entry.second;
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool parseGrantRequest(std::string_view json, UsbGrantRequest& out,
                                              std::string& error) {
    JsonValue document;
    if (!JsonParser::parse(json, document, error) || !document.isObject()) {
      if (error.empty()) {
        error = "usb request must be a json object";
      }
      return false;
    }
    static const char* const kAllowed[] = {"id", "fingerprint", "kind", "node"};
    if (!rejectUnknownUsbKeys(document, kAllowed, 4, error)) {
      return false;
    }
    const JsonValue* id = document.find("id");
    if (id == nullptr || !id->isString() || !isValidSysname(id->stringValue())) {
      error = "invalid usb device id";
      return false;
    }
    const JsonValue* fingerprintValue = document.find("fingerprint");
    if (fingerprintValue == nullptr || !fingerprintValue->isString() ||
        !isValidFingerprint(fingerprintValue->stringValue())) {
      error = "usb device changed since it was listed";
      return false;
    }
    const JsonValue* kindValue = document.find("kind");
    if (kindValue == nullptr || !kindValue->isString()) {
      error = "usb device class is not eligible for passthrough";
      return false;
    }
    UsbKind kind = UsbKind::kUsbfs;
    if (kindValue->stringValue() == "usbfs") {
      kind = UsbKind::kUsbfs;
    } else if (kindValue->stringValue() == "tty") {
      kind = UsbKind::kTty;
    } else {
      error = "usb device class is not eligible for passthrough";
      return false;
    }
    const JsonValue* nodeValue = document.find("node");
    std::string node;
    if (kind == UsbKind::kTty) {
      if (nodeValue == nullptr || !nodeValue->isString() ||
          !isValidTtyName(nodeValue->stringValue())) {
        error = "usb node does not belong to this device";
        return false;
      }
      node = nodeValue->stringValue();
    } else if (nodeValue != nullptr) {
      error = "unknown field node in usb request";
      return false;
    }
    out.sysname = id->stringValue();
    out.fingerprint = fingerprintValue->stringValue();
    out.kind = kind;
    out.node = node;
    return true;
  }

  [[nodiscard]] static bool parseRevokeRequest(std::string_view json, UsbRevokeRequest& out,
                                               std::string& error) {
    JsonValue document;
    if (!JsonParser::parse(json, document, error) || !document.isObject()) {
      if (error.empty()) {
        error = "usb request must be a json object";
      }
      return false;
    }
    static const char* const kAllowed[] = {"id", "all"};
    if (!rejectUnknownUsbKeys(document, kAllowed, 2, error)) {
      return false;
    }
    const JsonValue* id = document.find("id");
    const JsonValue* all = document.find("all");
    if (id != nullptr && all != nullptr) {
      error = "invalid usb device id";
      return false;
    }
    if (all != nullptr) {
      if (!all->isBool() || !all->boolValue()) {
        error = "invalid usb device id";
        return false;
      }
      out.sysname.clear();
      out.all = true;
      return true;
    }
    if (id == nullptr || !id->isString() || !isValidSysname(id->stringValue())) {
      error = "invalid usb device id";
      return false;
    }
    out.sysname = id->stringValue();
    out.all = false;
    return true;
  }

  [[nodiscard]] static std::string containerNodePath(UsbKind kind, unsigned int busnum,
                                                     unsigned int devnum,
                                                     const std::string& ttyName) {
    if (kind == UsbKind::kTty) {
      return ttyName;
    }
    return std::string(kUsbBusRelativeRoot) + "/" + paddedTriple(busnum) + "/" +
           paddedTriple(devnum);
  }

  [[nodiscard]] static std::string serializeInventory(const UsbInventory& inventory) {
    std::string out = "{\"supported\":";
    out.append(jsonBool(inventory.supported));
    out.append(",\"policy\":");
    out.append(jsonQuote(policyName(inventory.policy)));
    out.append(",\"revision\":");
    out.append(jsonNumber(static_cast<std::int64_t>(inventory.revision)));
    out.append(",\"hidden\":");
    out.append(jsonNumber(static_cast<std::int64_t>(inventory.hidden)));
    out.append(",\"devices\":[");
    bool firstDevice = true;
    for (const UsbDeviceInfo& device : inventory.devices) {
      if (!firstDevice) {
        out.push_back(',');
      }
      firstDevice = false;
      out.append(serializeDevice(device));
    }
    out.append("],\"grants\":[");
    bool firstGrant = true;
    for (const UsbGrant& grant : inventory.grants) {
      if (!firstGrant) {
        out.push_back(',');
      }
      firstGrant = false;
      out.append("{\"id\":");
      out.append(jsonQuote(grant.sysname));
      out.append(",\"kind\":");
      out.append(jsonQuote(kindName(grant.kind)));
      out.append(",\"node\":");
      out.append(jsonQuote(grant.containerNode));
      out.append(",\"vid\":");
      out.append(jsonQuote(grant.idVendor));
      out.append(",\"pid\":");
      out.append(jsonQuote(grant.idProduct));
      out.append(",\"since_sec\":");
      out.append(jsonNumber(grant.sinceMonotonicMs / 1000));
      out.append(",\"label\":");
      out.append(jsonQuote(grant.label));
      out.push_back('}');
    }
    out.append("]}");
    return out;
  }

  [[nodiscard]] static std::string serializeGrant(const UsbGrant& grant, std::uint64_t revision,
                                                  unsigned int uid, unsigned int gid) {
    std::string out = "{\"revision\":";
    out.append(jsonNumber(static_cast<std::int64_t>(revision)));
    out.append(",\"granted\":{\"id\":");
    out.append(jsonQuote(grant.sysname));
    out.append(",\"kind\":");
    out.append(jsonQuote(kindName(grant.kind)));
    out.append(",\"node\":");
    out.append(jsonQuote(grant.containerNode));
    out.append(",\"major\":");
    out.append(jsonNumber(static_cast<std::int64_t>(grant.majorNumber)));
    out.append(",\"minor\":");
    out.append(jsonNumber(static_cast<std::int64_t>(grant.minorNumber)));
    out.append(",\"path\":");
    out.append(jsonQuote("/dev/" + grant.containerNode));
    out.append(",\"uid\":");
    out.append(jsonNumber(static_cast<std::int64_t>(uid)));
    out.append(",\"gid\":");
    out.append(jsonNumber(static_cast<std::int64_t>(gid)));
    out.append(",\"mode\":\"0660\",\"label\":");
    out.append(jsonQuote(grant.label));
    out.append("}}");
    return out;
  }

  [[nodiscard]] static std::string serializeRevoke(std::uint64_t revision, std::size_t revoked,
                                                   const std::vector<int>& holders) {
    std::string out = "{\"revision\":";
    out.append(jsonNumber(static_cast<std::int64_t>(revision)));
    out.append(",\"revoked\":");
    out.append(jsonNumber(static_cast<std::int64_t>(revoked)));
    out.append(",\"holders\":[");
    bool first = true;
    for (const int holder : holders) {
      if (!first) {
        out.push_back(',');
      }
      first = false;
      out.append(jsonNumber(static_cast<std::int64_t>(holder)));
    }
    out.append("]}");
    return out;
  }

  [[nodiscard]] static const char* policyName(UsbPolicyMode mode) {
    switch (mode) {
      case UsbPolicyMode::kOff:
        return "off";
      case UsbPolicyMode::kSerialOnly:
        return "serial";
      case UsbPolicyMode::kFull:
        return "full";
    }
    return "off";
  }

  [[nodiscard]] static const char* kindName(UsbKind kind) {
    return kind == UsbKind::kTty ? "tty" : "usbfs";
  }

  [[nodiscard]] static const char* eligibilityName(UsbEligibility eligibility) {
    switch (eligibility) {
      case UsbEligibility::kAllowed:
        return "allowed";
      case UsbEligibility::kRootHub:
        return "root-hub";
      case UsbEligibility::kHub:
        return "hub";
      case UsbEligibility::kStorage:
        return "storage";
      case UsbEligibility::kInputBoot:
        return "input-boot";
      case UsbEligibility::kNetwork:
        return "network";
      case UsbEligibility::kWireless:
        return "wireless";
      case UsbEligibility::kAudioVideo:
        return "audio-video";
      case UsbEligibility::kDebugBridge:
        return "debug-bridge";
      case UsbEligibility::kClassNotAllowed:
        return "class-not-allowed";
    }
    return "class-not-allowed";
  }

 private:
  [[nodiscard]] static bool consumeDigits(std::string_view text, std::size_t& index,
                                          std::size_t maxDigits) {
    const std::size_t begin = index;
    while (index < text.size() && text[index] >= '0' && text[index] <= '9' &&
           index - begin < maxDigits) {
      ++index;
    }
    return index > begin;
  }

  [[nodiscard]] static bool consumeNumberGroup(std::string_view text, std::size_t& index) {
    const std::size_t begin = index;
    if (!consumeDigits(text, index, 3)) {
      return false;
    }
    if (index < text.size() && text[index] >= '0' && text[index] <= '9') {
      return false;
    }
    return index > begin;
  }

  [[nodiscard]] static bool matchesAny(const std::string& value, const char* const* names,
                                       std::size_t count) {
    if (value.empty()) {
      return false;
    }
    for (std::size_t index = 0; index < count; ++index) {
      if (value == names[index]) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool isStorageDriver(const std::string& driver) {
    static const char* const kDrivers[] = {"usb-storage", "uas"};
    return matchesAny(driver, kDrivers, 2);
  }

  [[nodiscard]] static bool isNetworkDriver(const std::string& driver) {
    static const char* const kDrivers[] = {"cdc_ether", "cdc_ncm",     "cdc_mbim",
                                           "r8152",     "asix",        "ax88179_178a",
                                           "smsc95xx",  "rndis_host"};
    return matchesAny(driver, kDrivers, 8);
  }

  [[nodiscard]] static bool isWirelessDriver(const std::string& driver) {
    static const char* const kDrivers[] = {"btusb"};
    return matchesAny(driver, kDrivers, 1);
  }

  [[nodiscard]] static UsbEligibility classifyClassDenial(unsigned int classCode,
                                                          unsigned int subClass,
                                                          unsigned int protocol) {
    if (classCode == 0x08u) {
      return UsbEligibility::kStorage;
    }
    if (classCode == 0x03u && (protocol == 0x01u || protocol == 0x02u)) {
      return UsbEligibility::kInputBoot;
    }
    if (classCode == 0xE0u) {
      return UsbEligibility::kWireless;
    }
    if (classCode == 0x02u &&
        (subClass == 0x06u || subClass == 0x0Cu || subClass == 0x0Du || subClass == 0x0Eu)) {
      return UsbEligibility::kNetwork;
    }
    if (classCode == 0x01u || classCode == 0x0Eu || classCode == 0x10u) {
      return UsbEligibility::kAudioVideo;
    }
    if (classCode == 0xFFu && subClass == 0x42u) {
      return UsbEligibility::kDebugBridge;
    }
    return UsbEligibility::kAllowed;
  }

  [[nodiscard]] static UsbEligibility classifyInterfaceDenial(const UsbInterfaceInfo& entry) {
    if (isStorageDriver(entry.driver)) {
      return UsbEligibility::kStorage;
    }
    if (isNetworkDriver(entry.driver)) {
      return UsbEligibility::kNetwork;
    }
    if (isWirelessDriver(entry.driver)) {
      return UsbEligibility::kWireless;
    }
    if (entry.classCode == 0x03u && entry.hasInputChild) {
      return UsbEligibility::kInputBoot;
    }
    return classifyClassDenial(entry.classCode, entry.subClass, entry.protocol);
  }


  [[nodiscard]] static bool isAllowedClass(unsigned int classCode, unsigned int subClass) {
    switch (classCode) {
      case 0x02u:
        return subClass != 0x06u && subClass != 0x0Cu && subClass != 0x0Du && subClass != 0x0Eu;
      case 0x03u:
      case 0x0Au:
      case 0x0Bu:
      case 0xFEu:
        return true;
      case 0xFFu:
        return subClass != 0x42u;
      default:
        return false;
    }
  }

  [[nodiscard]] static bool rejectUnknownUsbKeys(const JsonValue& document,
                                                 const char* const* allowed, std::size_t count,
                                                 std::string& error) {
    for (const auto& entry : document.objectValue()) {
      bool found = false;
      for (std::size_t index = 0; index < count; ++index) {
        if (entry.first == allowed[index]) {
          found = true;
          break;
        }
      }
      if (!found) {
        error = "unknown field " + entry.first + " in usb request";
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static std::string serializeDevice(const UsbDeviceInfo& device) {
    std::string out = "{\"id\":";
    out.append(jsonQuote(device.sysname));
    out.append(",\"vid\":");
    out.append(jsonQuote(device.idVendor));
    out.append(",\"pid\":");
    out.append(jsonQuote(device.idProduct));
    out.append(",\"vendor\":");
    out.append(jsonQuote(sanitizeText(device.manufacturer)));
    out.append(",\"product\":");
    out.append(jsonQuote(sanitizeText(device.product)));
    out.append(",\"serial\":");
    out.append(jsonQuote(sanitizeText(device.serial)));
    out.append(",\"class\":");
    out.append(jsonQuote(hexByte(device.deviceClass)));
    out.append(",\"bus\":");
    out.append(jsonNumber(static_cast<std::int64_t>(device.busnum)));
    out.append(",\"dev\":");
    out.append(jsonNumber(static_cast<std::int64_t>(device.devnum)));
    out.append(",\"speed\":");
    out.append(jsonQuote(sanitizeText(device.speed)));
    out.append(",\"driver\":");
    out.append(jsonQuote(sanitizeText(device.driver)));
    out.append(",\"kinds\":[\"usbfs\"");
    if (!device.ttys.empty()) {
      out.append(",\"tty\"");
    }
    out.append("],\"tty\":[");
    bool firstTty = true;
    for (const UsbTtyInfo& entry : device.ttys) {
      if (!firstTty) {
        out.push_back(',');
      }
      firstTty = false;
      out.append("{\"name\":");
      out.append(jsonQuote(entry.name));
      out.append(",\"major\":");
      out.append(jsonNumber(static_cast<std::int64_t>(entry.majorNumber)));
      out.append(",\"minor\":");
      out.append(jsonNumber(static_cast<std::int64_t>(entry.minorNumber)));
      out.append(",\"driver\":");
      out.append(jsonQuote(sanitizeText(entry.driver)));
      out.push_back('}');
    }
    out.append("],\"fingerprint\":");
    out.append(jsonQuote(fingerprint(device)));
    out.append(",\"granted\":");
    out.append(jsonBool(device.granted));
    out.push_back('}');
    return out;
  }
};

}

#endif
