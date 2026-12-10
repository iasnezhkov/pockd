// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#include <signal.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "Server.h"

namespace {

void onTerminationSignal(int signalNumber) {
  (void)signalNumber;
  const int savedErrno = errno;
  const int fd = pockd::signalStopFd();
  if (fd >= 0) {
    const char token = 's';
    const ssize_t ignored = ::write(fd, &token, 1);
    (void)ignored;
  }
  errno = savedErrno;
}

void installSignalHandlers() {
  struct sigaction action {};
  action.sa_handler = onTerminationSignal;
  sigemptyset(&action.sa_mask);
  action.sa_flags = 0;
  ::sigaction(SIGTERM, &action, nullptr);
  ::sigaction(SIGINT, &action, nullptr);
#ifdef SIGPWR
  ::sigaction(SIGPWR, &action, nullptr);
#endif
  ::signal(SIGHUP, SIG_IGN);
  ::signal(SIGPIPE, SIG_IGN);
}

void printUsage() {
  std::fprintf(
      stderr,
      "Usage: pockd [options]\n"
      "\n"
      "Transport options:\n"
      "  --tcp <port>              Bind 127.0.0.1:<port>, 0 picks a free port (default 47351)\n"
      "  --no-tcp                  Do not bind the loopback control socket\n"
      "  --unix <path>             Also bind a control Unix socket, SO_PEERCRED checked\n"
      "  --allowed-uid <uid>       Accept only this uid, or root, on --unix (default any peer,\n"
      "                            Android multi-user uids above 65535 are accepted)\n"
      "  --token-file <path>       File holding exactly 64 hex characters, mode 0600\n"
      "  --port-file <path>        Write the bound loopback port to this file\n"
      "  --bridge-socket <path>    Container bridge socket (default <state-dir>/run/bridge.sock)\n"
      "\n"
      "Container options:\n"
      "  --state-dir <path>        Daemon state directory (default /data/local/tmp/pockd-state)\n"
      "  --mount-point <path>      Where the rootfs is mounted (default <state-dir>/root)\n"
      "  --rootfs-image <path>     ext4 image attached through a loop device\n"
      "  --rootfs-dir <path>       Directory rootfs bind mounted instead of an image\n"
      "  --distro <name>           Reported distro name (default debian)\n"
      "  --shared-host <path>      Android side of the shared folder (default /data/media/0/Linux)\n"
      "  --shared-guest <path>     Container side (default /home/pockd/shared)\n"
      "  --no-shared               Do not bind the shared folder\n"
      "  --user <name>             Container user name (default pockd)\n"
      "  --home <path>             Container home directory (default /home/<user>)\n"
      "  --runtime-guest <path>    Container runtime dir for bridge socket (default /run/pockd)\n"
      "  --hostname <name>         UTS hostname inside the container (default pockd)\n"
      "  --uid <uid>               Container user id (default 6500)\n"
      "  --gid <gid>               Container group id (default 6500)\n"
      "  --no-sudo                 Lockdown mode: mount rootfs nosuid, drop all caps, no_new_privs\n"
      "  --allow-chroot-fallback   Allow fallback to chroot if pivot_root fails\n"
      "  --allow-degraded-ns       Allow starting without full PID/IPC/UTS namespaces\n"
      "  --tmux <path>             tmux binary inside the rootfs (default /usr/bin/tmux)\n"
      "  --login-shell <path>      Fallback shell inside the rootfs (default /bin/bash)\n"
      "  --resolv-path <path>      resolv.conf written by SYNC_DNS\n"
      "  --context-home <path>     Home directory written by SYNC_CONTEXT (host test override)\n"
      "  --dns <address>           Override Android net.dns lookup, repeatable\n"
      "  --auto-start              Start the container during daemon start-up\n"
      "\n"
      "USB passthrough options:\n"
      "  --no-usb                  Refuse USB_LIST, USB_GRANT and USB_REVOKE outright\n"
      "  --usb-max-grants <n>      Concurrent per-device grants, 1 to 8 (default 8)\n"
      "  --usb-hard-revoke         Hang up a granted serial port on USB_REVOKE (TIOCVHANGUP)\n"
      "\n"
      "Diagnostics options:\n"
      "  --log-file <path>         Append diagnostics here with bounded rotation\n"
      "  --log-max-bytes <n>       Rotate above this size (default 1048576, 0 disables,\n"
      "                            clamped to 65536..16777216)\n"
      "  --log-keep <n>            Generations to keep (default 1, max 3)\n"
      "\n"
      "Host test options:\n"
      "  --host-pty                Serve a real pty from the host without mounts or namespaces\n"
      "  --host-shell <path>       Shell used by --host-pty (default /bin/sh)\n"
      "  --allow-loose-token-mode  Accept a token file that is not mode 0600\n"
#ifdef POCKD_ALLOW_TEST_PUBKEY
      "  --update-pubkey-file <p>  Replace the pinned SELF_UPDATE key with 64 hex from this file\n"
#endif
#ifdef POCKD_ALLOW_TEST_USB_ROOT
      "  --usb-sysfs-root <path>   Enumerate USB devices under this fake sysfs root\n"
      "  --usb-dev-root <path>     Resolve USB device nodes under this fake dev root\n"
#endif
      "\n"
      "  -V, --version             Print daemon version\n"
      "  -h, --help                Print this message\n");
}

[[nodiscard]] bool parseInt(const char* text, int& out) {
  if (text == nullptr || text[0] == '\0') {
    return false;
  }
  char* end = nullptr;
  const long value = std::strtol(text, &end, 10);
  if (end == nullptr || *end != '\0' || value < 0 || value > 65535) {
    return false;
  }
  out = static_cast<int>(value);
  return true;
}

[[nodiscard]] bool parseUnsigned(const char* text, unsigned int& out) {
  if (text == nullptr || text[0] == '\0') {
    return false;
  }
  char* end = nullptr;
  const unsigned long value = std::strtoul(text, &end, 10);
  if (end == nullptr || *end != '\0' || value > 1000000UL) {
    return false;
  }
  out = static_cast<unsigned int>(value);
  return true;
}

#ifdef POCKD_ALLOW_TEST_PUBKEY
[[nodiscard]] bool readPublicKeyHexFile(const char* path, std::string& out) {
  if (path == nullptr || path[0] == '\0') {
    return false;
  }
  const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    return false;
  }
  char raw[256] = {0};
  const ssize_t received = ::read(fd, raw, sizeof(raw) - 1);
  ::close(fd);
  if (received <= 0) {
    return false;
  }
  std::string candidate(raw, static_cast<std::size_t>(received));
  while (!candidate.empty() && pockd::isAsciiSpace(candidate.back())) {
    candidate.pop_back();
  }
  unsigned char decoded[pockd::kEd25519PublicKeySize] = {0};
  if (!pockd::SelfUpdate::decodeHexLower(candidate, decoded, sizeof(decoded))) {
    return false;
  }
  out = candidate;
  return true;
}
#endif

[[nodiscard]] bool parseSize(const char* text, std::size_t& out) {
  if (text == nullptr || text[0] == '\0') {
    return false;
  }
  for (const char* cursor = text; *cursor != '\0'; ++cursor) {
    if (*cursor < '0' || *cursor > '9') {
      return false;
    }
  }
  errno = 0;
  char* end = nullptr;
  const unsigned long long value = std::strtoull(text, &end, 10);
  if (end == nullptr || *end != '\0') {
    return false;
  }
  if (errno == ERANGE || value > static_cast<unsigned long long>(pockd::LogSink::kMaxMaxBytes)) {
    out = pockd::LogSink::kMaxMaxBytes;
    return true;
  }
  out = static_cast<std::size_t>(value);
  return true;
}

[[nodiscard]] bool parseUid(const char* text, std::int64_t& out) {
  if (text == nullptr || text[0] == '\0') {
    return false;
  }
  char* end = nullptr;
  errno = 0;
  const unsigned long long value = std::strtoull(text, &end, 10);
  if (end == nullptr || *end != '\0' || errno != 0 || value > 4294967294ULL) {
    return false;
  }
  out = static_cast<std::int64_t>(value);
  return true;
}

}

int main(int argc, char** argv) {
  pockd::ServerConfig config;
  for (int index = 0; index < argc; ++index) {
    config.originalArgs.emplace_back(argv[index]);
  }
  std::string stateDir = "/data/local/tmp/pockd-state";
  std::string mountPoint;
  std::string bridgeSocket;
  std::string logFilePath;
  std::size_t logMaxBytes = pockd::LogSink::kDefaultMaxBytes;
  int logKeep = pockd::LogSink::kDefaultKeep;
  bool rootfsImageGiven = false;
  bool rootfsDirGiven = false;
  bool homeExplicit = false;

  const auto requireValue = [&](const char* opt, int& idx) -> const char* {
    if (idx + 1 >= argc) {
      std::fprintf(stderr, "pockd: missing value for option %s\n", opt);
      return nullptr;
    }
    return argv[++idx];
  };

  for (int index = 1; index < argc; ++index) {
    const char* option = argv[index];

    if (std::strcmp(option, "-h") == 0 || std::strcmp(option, "--help") == 0) {
      printUsage();
      return 0;
    }
    if (std::strcmp(option, "-V") == 0 || std::strcmp(option, "--version") == 0) {
      std::fprintf(stdout, "pockd %s\n", pockd::kDaemonVersion);
      return 0;
    }
    if (std::strcmp(option, "--tcp") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr || !parseInt(value, config.tcpPort)) {
        std::fprintf(stderr, "pockd: invalid --tcp value\n");
        return 2;
      }
      config.enableTcp = true;
      continue;
    }
    if (std::strcmp(option, "--no-tcp") == 0) {
      config.enableTcp = false;
      continue;
    }
    if (std::strcmp(option, "--unix") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.enableUnix = true;
      config.unixPath = value;
      continue;
    }
    if (std::strcmp(option, "--allowed-uid") == 0) {
      const char* value = requireValue(option, index);
      std::int64_t uid = 0;
      if (value == nullptr || !parseUid(value, uid)) {
        std::fprintf(stderr, "pockd: invalid --allowed-uid value\n");
        return 2;
      }
      config.allowedUid = uid;
      continue;
    }
    if (std::strcmp(option, "--token-file") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.tokenFilePath = value;
      continue;
    }
    if (std::strcmp(option, "--port-file") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.portFilePath = value;
      continue;
    }
    if (std::strcmp(option, "--bridge-socket") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      bridgeSocket = value;
      continue;
    }
    if (std::strcmp(option, "--state-dir") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      stateDir = value;
      continue;
    }
    if (std::strcmp(option, "--mount-point") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      mountPoint = value;
      continue;
    }
    if (std::strcmp(option, "--rootfs-image") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.mount.rootfsKind = pockd::RootfsKind::kExt4Image;
      config.runtime.mount.rootfsPath = value;
      rootfsImageGiven = true;
      continue;
    }
    if (std::strcmp(option, "--rootfs-dir") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.mount.rootfsKind = pockd::RootfsKind::kDirectory;
      config.runtime.mount.rootfsPath = value;
      rootfsDirGiven = true;
      continue;
    }
    if (std::strcmp(option, "--distro") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.distro = value;
      continue;
    }
    if (std::strcmp(option, "--shared-host") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.mount.sharedHostPath = value;
      continue;
    }
    if (std::strcmp(option, "--shared-guest") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.mount.sharedGuestPath = value;
      continue;
    }
    if (std::strcmp(option, "--no-shared") == 0) {
      config.runtime.mount.mountShared = false;
      continue;
    }
    if (std::strcmp(option, "--user") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.containerUser = value;
      if (!homeExplicit) {
        config.runtime.containerHome = std::string("/home/") + value;
      }
      continue;
    }
    if (std::strcmp(option, "--home") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.containerHome = value;
      homeExplicit = true;
      continue;
    }
    if (std::strcmp(option, "--runtime-guest") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.mount.runtimeGuestPath = value;
      continue;
    }
    if (std::strcmp(option, "--hostname") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.hostname = value;
      continue;
    }
    if (std::strcmp(option, "--uid") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr || !parseUnsigned(value, config.runtime.containerUid)) {
        std::fprintf(stderr, "pockd: invalid --uid value\n");
        return 2;
      }
      continue;
    }
    if (std::strcmp(option, "--gid") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr || !parseUnsigned(value, config.runtime.containerGid)) {
        std::fprintf(stderr, "pockd: invalid --gid value\n");
        return 2;
      }
      continue;
    }
    if (std::strcmp(option, "--no-sudo") == 0) {
      config.runtime.allowSudo = false;
      config.runtime.mount.allowSudo = false;
      continue;
    }
    if (std::strcmp(option, "--allow-chroot-fallback") == 0) {
      config.runtime.allowChrootFallback = true;
      continue;
    }
    if (std::strcmp(option, "--allow-degraded-ns") == 0) {
      config.runtime.allowDegradedNamespaces = true;
      continue;
    }
    if (std::strcmp(option, "--tmux") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.tmuxPath = value;
      continue;
    }
    if (std::strcmp(option, "--login-shell") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.loginShell = value;
      continue;
    }
    if (std::strcmp(option, "--resolv-path") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.resolvConfPath = value;
      continue;
    }
    if (std::strcmp(option, "--context-home") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.contextHomePath = value;
      continue;
    }
    if (std::strcmp(option, "--dns") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.dnsOverride.emplace_back(value);
      continue;
    }
    if (std::strcmp(option, "--auto-start") == 0) {
      config.autoStart = true;
      continue;
    }
    if (std::strcmp(option, "--no-usb") == 0) {
      config.runtime.usbEnabled = false;
      continue;
    }
    if (std::strcmp(option, "--usb-hard-revoke") == 0) {
      config.runtime.usbHardRevoke = true;
      continue;
    }
    if (std::strcmp(option, "--usb-max-grants") == 0) {
      const char* value = requireValue(option, index);
      unsigned int grants = 0;
      if (value == nullptr || !parseUnsigned(value, grants) || grants < 1 ||
          grants > pockd::kUsbMaxGrants) {
        std::fprintf(stderr, "pockd: --usb-max-grants must be between 1 and %zu\n",
                     pockd::kUsbMaxGrants);
        return 2;
      }
      config.runtime.usbMaxGrants = grants;
      continue;
    }
#ifdef POCKD_ALLOW_TEST_USB_ROOT
    if (std::strcmp(option, "--usb-sysfs-root") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.usbSysfsRoot = value;
      config.runtime.usbEnforceSysfsMagic = false;
      continue;
    }
    if (std::strcmp(option, "--usb-dev-root") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.usbDevRoot = value;
      config.runtime.usbEnforceSysfsMagic = false;
      continue;
    }
#endif
    if (std::strcmp(option, "--log-file") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      logFilePath = value;
      continue;
    }
    if (std::strcmp(option, "--log-max-bytes") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr || !parseSize(value, logMaxBytes)) {
        std::fprintf(stderr, "pockd: invalid --log-max-bytes value\n");
        return 2;
      }
      continue;
    }
    if (std::strcmp(option, "--log-keep") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr || !parseInt(value, logKeep)) {
        std::fprintf(stderr, "pockd: invalid --log-keep value\n");
        return 2;
      }
      continue;
    }
    if (std::strcmp(option, "--host-pty") == 0) {
      config.runtime.hostPtyMode = true;
      config.strictTokenMode = false;
      continue;
    }
    if (std::strcmp(option, "--host-shell") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr) {
        return 2;
      }
      config.runtime.hostShell = value;
      continue;
    }
    if (std::strcmp(option, "--allow-loose-token-mode") == 0) {
      config.strictTokenMode = false;
      continue;
    }
#ifdef POCKD_ALLOW_TEST_PUBKEY
    if (std::strcmp(option, "--update-pubkey-file") == 0) {
      const char* value = requireValue(option, index);
      if (value == nullptr || !readPublicKeyHexFile(value, config.updatePublicKeyHex)) {
        std::fprintf(stderr, "pockd: --update-pubkey-file must hold 64 lower case hex chars\n");
        return 2;
      }
      continue;
    }
#endif
    std::fprintf(stderr, "pockd: unknown option %s\n", option);
    printUsage();
    return 2;
  }

  if (config.tokenFilePath.empty()) {
    std::fprintf(stderr, "pockd: --token-file is required\n");
    return 2;
  }
  if (!config.enableTcp && !config.enableUnix) {
    std::fprintf(stderr, "pockd: enable at least one of --tcp or --unix\n");
    return 2;
  }
  if (rootfsImageGiven && rootfsDirGiven) {
    std::fprintf(stderr, "pockd: use either --rootfs-image or --rootfs-dir\n");
    return 2;
  }
  if (!config.runtime.hostPtyMode && config.runtime.mount.rootfsPath.empty()) {
    std::fprintf(stderr, "pockd: --rootfs-image or --rootfs-dir is required\n");
    return 2;
  }

  config.stateDir = stateDir;
  if (mountPoint.empty()) {
    mountPoint = pockd::MountPlan::joinPath(stateDir, "root");
  }
  config.runtime.mount.mountPoint = mountPoint;
  config.runtime.mount.runtimeHostPath = pockd::MountPlan::joinPath(stateDir, "run");
  if (bridgeSocket.empty()) {
    bridgeSocket = pockd::MountPlan::joinPath(config.runtime.mount.runtimeHostPath,
                                                "bridge.sock");
  } else {
    config.runtime.mount.runtimeHostPath = pockd::parentDirectory(bridgeSocket);
  }
  config.bridgeSocketPath = bridgeSocket;
  config.runtime.bridgeSocketHostPath = bridgeSocket;
  config.runtime.bridgeSocketGuestPath = pockd::MountPlan::joinPath(
      config.runtime.mount.runtimeGuestPath, pockd::baseName(bridgeSocket));

  if (config.runtime.hostPtyMode) {
    config.runtime.mount.mountShared = false;
  } else {
    const std::string& runtimeHost = config.runtime.mount.runtimeHostPath;
    if (pockd::isSameOrAncestorPath(runtimeHost, config.tokenFilePath)) {
      std::fprintf(stderr,
                   "pockd: the bridge runtime directory %s must not contain the token file %s\n",
                   runtimeHost.c_str(), config.tokenFilePath.c_str());
      return 2;
    }
    if (pockd::isSameOrAncestorPath(runtimeHost, config.runtime.mount.rootfsPath)) {
      std::fprintf(stderr,
                   "pockd: the bridge runtime directory %s must not contain the rootfs %s\n",
                   runtimeHost.c_str(), config.runtime.mount.rootfsPath.c_str());
      return 2;
    }
    config.lockFilePath = pockd::MountPlan::joinPath(stateDir, "pockd.lock");
    if (::geteuid() == 0) {
      pockd::applyOomScoreAdjust(pockd::kDaemonOomScoreAdjust);
    }
  }

  if (!logFilePath.empty()) {
    std::string collision;
    if (pockd::LogSink::pathCollides(logFilePath, config.runtime.mount.runtimeHostPath,
                                     config.tokenFilePath, config.runtime.mount.rootfsPath,
                                     collision)) {
      std::fprintf(stderr, "pockd: %s\n", collision.c_str());
      return 2;
    }
    std::string logError;
    if (!pockd::activeLogSink().open(logFilePath, logMaxBytes, logKeep, logError)) {
      std::fprintf(stderr, "pockd: %s\n", logError.c_str());
      return 2;
    }
    std::ignore = pockd::activeLogSink().maybeRotate(true);
  }

  installSignalHandlers();

  pockd::Daemon daemon(config);

  std::string error;
  if (!daemon.initialize(error)) {
    std::fprintf(stderr, "pockd: %s\n", error.c_str());
    return 1;
  }

  if (config.enableTcp) {
    std::fprintf(stdout, "pockd: listening tcp 127.0.0.1:%d\n", daemon.boundTcpPort());
  }
  if (config.enableUnix) {
    std::fprintf(stdout, "pockd: listening unix %s\n", config.unixPath.c_str());
  }
  if (!config.bridgeSocketPath.empty()) {
    std::fprintf(stdout, "pockd: bridge %s\n", config.bridgeSocketPath.c_str());
  }
  std::fflush(stdout);

  return daemon.run();
}
