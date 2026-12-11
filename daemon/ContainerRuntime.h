// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKD_CONTAINER_RUNTIME_H
#define POCKD_CONTAINER_RUNTIME_H

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#ifdef __APPLE__
#include <util.h>
#else
#include <pty.h>
#endif

#ifdef __linux__
#include <dirent.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/loop.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#endif

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#include "BridgeHelperBundle.h"
#include "DnsSync.h"
#include "HandoffHelperBundle.h"
#include "KitHelperScript.h"
#include "MountPlan.h"
#include "Protocol.h"
#include "UniqueFd.h"
#include "UsbPolicy.h"

namespace pockd {

inline constexpr int kLoopAttachAttempts = 8;
inline constexpr int kLoopNodeWaitMilliseconds = 500;
inline constexpr int kLoopNodePollMilliseconds = 20;
inline constexpr int kLoopRetryBackoffMilliseconds = 20;
inline constexpr int kContainerInitTimeoutMilliseconds = 30000;
inline constexpr const char* kPivotOldDirectory = ".pivot_old";
inline constexpr unsigned int kDefaultContainerUid = 6500;
inline constexpr unsigned int kDefaultContainerGid = 6500;
inline constexpr int kDefaultE2fsckTimeoutMilliseconds = 60000;
inline constexpr int kDefaultResizeToolTimeoutMilliseconds = 180000;
inline constexpr std::size_t kFsckOutputLimit = 4096;
inline constexpr std::size_t kFsckMessageLimit = 200;
inline constexpr std::uint64_t kMaxRootfsTargetMegabytes = 131072ull;
inline constexpr std::uint64_t kResizeSafetyReserveBytes = 512ull * 1024ull * 1024ull;
inline constexpr long long kRefuseFreeBytes = 32ll * 1024 * 1024;
inline constexpr long long kWarnFreeBytes = 256ll * 1024 * 1024;
inline constexpr int kUnmountRetryAttempts = 20;
inline constexpr int kUnmountRetryDelayMilliseconds = 50;
inline constexpr int kStopGraceMilliseconds = 2500;
inline constexpr int kUrgentStopGraceMilliseconds = 1200;
inline constexpr int kStopKillGraceMilliseconds = 800;
inline constexpr int kInitStopGraceMilliseconds = 500;
inline constexpr int kSupervisorReapBudgetMilliseconds = 1500;
inline constexpr int kDescriptorPassTimeoutMilliseconds = 5000;
inline constexpr int kDaemonOomScoreAdjust = -800;
inline constexpr int kContainerInitOomScoreAdjust = 0;
inline constexpr int kSessionOomScoreAdjust = 300;

inline volatile sig_atomic_t gContainerInitStop = 0;
inline volatile sig_atomic_t gSignalStopFd = -1;

void containerInitSignalHandler(int signalNumber);

void containerInitChldHandler(int signalNumber);

inline void setSignalStopFd(int fd) { gSignalStopFd = static_cast<sig_atomic_t>(fd); }

inline void clearSignalStopFd() { gSignalStopFd = -1; }

[[nodiscard]] inline int signalStopFd() { return static_cast<int>(gSignalStopFd); }

void resetChildSignalDispositions();

void applyOomScoreAdjust(int value);

void setProcessName(const char* name);

enum class FsckStatus {
  kNone,
  kClean,
  kRepaired,
  kSkipped,
  kFailed,
};

[[nodiscard]] const char* fsckStatusName(FsckStatus status);

[[nodiscard]] bool writeAllFd(int fd, const char* data, std::size_t length);

[[nodiscard]] bool writeAllFd(int fd, std::string_view data);

void setCloseOnExec(int fd);

[[nodiscard]] bool createCloseOnExecPipe(int fds[2]);

void setNonBlocking(int fd);

[[nodiscard]] std::int64_t monotonicMillisecondsNow();

void sleepMilliseconds(long milliseconds);

[[nodiscard]] bool ensureDirectory(const std::string& path, mode_t mode);

[[nodiscard]] std::string parentDirectory(const std::string& path);

[[nodiscard]] std::string baseName(const std::string& path);

[[nodiscard]] bool isAtomicallyReplaceable(const struct stat& info, bool allowReplaceSymlink);

[[nodiscard]] bool writeFileAtomicInDir(int dirFd, const std::string& name,
                                        std::string_view content, mode_t mode,
                                        bool setOwnership = false, uid_t uid = 0, gid_t gid = 0,
                                        bool allowReplaceSymlink = false);

[[nodiscard]] bool writeFileAtomic(const std::string& path, std::string_view content, mode_t mode);

void closeDescriptorsAbove(int highestKept, int firstKept = -1, int secondKept = -1);

class ExecSpec {
 public:
  void setProgram(std::string program) { program_ = std::move(program); }
  void setArguments(std::vector<std::string> arguments) { arguments_ = std::move(arguments); }
  void setEnvironment(std::vector<std::string> environment) {
    environment_ = std::move(environment);
  }

  void finalize() {
    argumentPointers_.clear();
    environmentPointers_.clear();
    argumentPointers_.reserve(arguments_.size() + 1);
    for (std::string& argument : arguments_) {
      argumentPointers_.push_back(&argument[0]);
    }
    argumentPointers_.push_back(nullptr);
    environmentPointers_.reserve(environment_.size() + 1);
    for (std::string& entry : environment_) {
      environmentPointers_.push_back(&entry[0]);
    }
    environmentPointers_.push_back(nullptr);
  }

  [[nodiscard]] const char* program() const { return program_.c_str(); }
  [[nodiscard]] char* const* argv() const { return argumentPointers_.data(); }
  [[nodiscard]] char* const* envp() const { return environmentPointers_.data(); }
  [[nodiscard]] const std::vector<std::string>& arguments() const { return arguments_; }
  [[nodiscard]] const std::vector<std::string>& environment() const { return environment_; }

 private:
  std::string program_;
  std::vector<std::string> arguments_;
  std::vector<std::string> environment_;
  std::vector<char*> argumentPointers_;
  std::vector<char*> environmentPointers_;
};

struct RuntimeConfig {
  bool hostPtyMode = false;
  std::string hostShell = "/bin/sh";
  std::string distro = "debian";
  MountPlanConfig mount;
  std::string bridgeSocketHostPath;
  std::string bridgeSocketGuestPath = "/run/pockd/bridge.sock";
  std::string resolvConfPath;
  std::string contextHomePath;
  std::string tmuxPath = "/usr/bin/tmux";
  std::string tmuxConfigPath = "/etc/tmux.conf";
  std::string loginShell = "/bin/bash";
  std::string containerUser = "pockd";
  std::string containerHome = "/home/pockd";
  std::string containerPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  std::string hostname = "pockd";
  std::string e2fsckPath;
  std::string resize2fsPath;
  int e2fsckTimeoutMs = kDefaultE2fsckTimeoutMilliseconds;
  int resizeFsckTimeoutMs = kDefaultResizeToolTimeoutMilliseconds;
  int resize2fsTimeoutMs = kDefaultResizeToolTimeoutMilliseconds;
  unsigned int containerUid = kDefaultContainerUid;
  unsigned int containerGid = kDefaultContainerGid;
  bool allowSudo = true;
  bool allowChrootFallback = false;
  bool allowDegradedNamespaces = false;
  bool usbEnabled = true;
  bool usbHardRevoke = false;
  bool usbEnforceSysfsMagic = true;
  std::string usbSysfsRoot = "/sys";
  std::string usbDevRoot = "/dev";
  std::size_t usbMaxGrants = kUsbMaxGrants;
#ifdef POCKD_ALLOW_TEST_USB_ROOT
  std::string usbTestNodePath;
  unsigned int usbTestNodeMajor = 0;
#endif
  std::vector<std::string> dnsOverride;
};

struct PtySession {
  int masterFd = -1;
  pid_t pid = -1;
};

class ContainerRuntime {
 public:
  explicit ContainerRuntime(RuntimeConfig config) : config_(std::move(config)) {}

  [[nodiscard]] const RuntimeConfig& config() const { return config_; }

  [[nodiscard]] bool allowSudo() const { return config_.allowSudo; }

  void setAllowSudo(bool allow);

  [[nodiscard]] bool activeAllowSudo() const { return activeAllowSudo_; }

  [[nodiscard]] bool running();

  [[nodiscard]] pid_t containerPid() const {
    return config_.hostPtyMode ? ::getpid() : containerPid_;
  }

  [[nodiscard]] std::time_t startedAt() const { return startedAt_; }

  [[nodiscard]] std::vector<std::string> dnsCandidates() const;

  [[nodiscard]] std::string dnsContent() const {
    return DnsSync::formatResolvConf(dnsCandidates());
  }

  [[nodiscard]] std::string resolvConfPath() const;

  [[nodiscard]] static bool isSafeTimezone(std::string_view value);

  [[nodiscard]] static std::string readSystemTimezone();

  [[nodiscard]] static std::vector<std::string> readSystemDnsServers();

  [[nodiscard]] static std::vector<std::string> buildDnsCandidateList(
      const std::vector<std::string>& extraServers, const std::vector<std::string>& systemServers);

  [[nodiscard]] bool syncDns(std::string& error, const std::vector<std::string>& extraServers = {});

  static constexpr const char* kManagedContextBegin = "<!-- pockd-context:start -->";
  static constexpr const char* kManagedContextEnd = "<!-- pockd-context:end -->";
  static constexpr const char* kManagedContextOptOut = "<!-- pockd-context:off -->";
  static constexpr std::size_t kMaxExistingContextBytes = 262144;

  static constexpr const char* kRelativeContextTargets[] = {
      ".config/pockd/agent-context.md",
      ".claude/CLAUDE.md",
      ".gemini/GEMINI.md",
      ".gemini/config/GEMINI.md",
      ".codex/AGENTS.md",
      "AGENTS.md",
  };
  static constexpr std::size_t kRelativeContextTargetCount =
      sizeof(kRelativeContextTargets) / sizeof(kRelativeContextTargets[0]);

  [[nodiscard]] static bool isAllWhitespace(std::string_view text);

  [[nodiscard]] static std::string mergeManagedBlock(std::string_view existing,
                                                     std::string_view content);

  [[nodiscard]] std::string contextHomeRoot() const;

  [[nodiscard]] bool openRootfsRoot(int& outFd, dev_t& outDevice, std::string& error) const;

  [[nodiscard]] bool writeInsideRootfs(const std::string& relativeDir, const std::string& fileName,
                                       std::string_view content, mode_t mode,
                                       bool allowReplaceSymlink, std::string& error,
                                       bool ownedByContainer = true);

  static constexpr std::size_t kDefaultCapturedOutputBytes = 8192;
  static constexpr std::size_t kMaxKitProbeBytes = 16384;
  static constexpr int kKitProbeTimeoutMs = 3000;
  static constexpr const char* kHandoffRelativeDir = ".cache/pockd/handoff";
  static constexpr const char* kKitHelperProgram = "/usr/local/bin/pockd-kit";
  static constexpr const char* kKitHelperDirectory = "usr/local/bin";
  static constexpr const char* kKitHelperFileName = "pockd-kit";
  static constexpr const char* kHandoffHelperDirectory = "usr/local/bin";
  static constexpr const char* kHandoffHelperFileName = "pockd-handoff";
  static constexpr const char* kBridgeHelperDirectory = "usr/local/bin";

  [[nodiscard]] static int parseKitHelperVersion(std::string_view script);

  [[nodiscard]] bool readInsideRootfs(const std::string& relativeDir, const std::string& fileName,
                                      std::size_t limit, std::string& out, std::string& error);

  [[nodiscard]] int installedKitHelperVersion();

  [[nodiscard]] bool installKitHelper(std::string& error);

  [[nodiscard]] bool handoffHelperMatches();

  [[nodiscard]] bool installHandoffHelper(std::string& error);

  [[nodiscard]] bool bridgeHelpersMatch();

  [[nodiscard]] bool installBridgeHelpers(std::string& error);

  [[nodiscard]] bool runKitProbe(bool deep, std::string& output, std::string& error);

  [[nodiscard]] bool writeHandoffFile(const std::string& fileName, std::string_view content,
                                      std::string& error);

  [[nodiscard]] std::string handoffFilePath(const std::string& fileName) const;

  [[nodiscard]] bool syncContext(const std::string& content, std::string& error);

  [[nodiscard]] bool syncContextTargets(int homeFd, bool enforceDevice, dev_t rootfsDevice,
                                        const std::string& content, std::string& error);

  [[nodiscard]] bool start(std::string& error);

  void stop(int graceMilliseconds = kStopGraceMilliseconds);

  [[nodiscard]] bool spawnSession(const std::string& session, std::uint16_t cols,
                                  std::uint16_t rows, PtySession& out, std::string& error);

  [[nodiscard]] bool killSession(const std::string& session, std::string& error);

  static constexpr std::size_t kMaxSessionActivityDigits = 12;

  struct LiveSession {
    std::string name;
    std::int64_t activityEpochSeconds = 0;
  };

  [[nodiscard]] static bool parseLiveSessionLine(std::string_view line, LiveSession& out);

  [[nodiscard]] bool listLiveSessionsDetailed(std::vector<LiveSession>& out) const;

  [[nodiscard]] bool listLiveSessions(std::vector<std::string>& out) const;

  struct FsckOutcome {
    FsckStatus status = FsckStatus::kNone;
    int exitCode = -1;
    bool timedOut = false;
    bool signaled = false;
    std::string output;
    std::string diagnostic;
  };

  [[nodiscard]] static FsckStatus classifyE2fsckExit(bool exited, int exitCode, bool signaled,
                                                     bool timedOut);

  struct ToolOutcome {
    bool started = false;
    bool missing = false;
    bool exited = false;
    bool signaled = false;
    bool timedOut = false;
    int exitCode = -1;
    std::string output;
    std::string failure;

    [[nodiscard]] bool succeeded() const { return started && exited && !timedOut && exitCode == 0; }
  };

  [[nodiscard]] static std::string locateTrustedBinary(const char* name,
                                                       const std::string& configured);

  [[nodiscard]] static std::string locateE2fsck(const std::string& configured);

  [[nodiscard]] static std::string locateResize2fs(const std::string& configured);

  [[nodiscard]] static std::string shortFsckMessage(const std::string& raw);

  [[nodiscard]] static ToolOutcome runCapturedTool(const std::string& binaryPath,
                                                   const std::vector<std::string>& arguments,
                                                   int timeoutMs, const char* processName);

  [[nodiscard]] static FsckOutcome runE2fsck(const std::string& binaryPath,
                                             const std::string& imagePath, int timeoutMs,
                                             bool forceCheck = false);

  [[nodiscard]] static ToolOutcome runResize2fs(const std::string& binaryPath,
                                                const std::string& imagePath, int timeoutMs);

  [[nodiscard]] static bool checkHostFreeSpace(const std::string& rootfsPath, std::string& error,
                                               std::string& warning);

  struct RootfsUsage {
    std::int64_t totalBytes = 0;
    std::int64_t usedBytes = -1;
    std::int64_t freeBytes = -1;
    std::int64_t dataFreeBytes = -1;
    std::int64_t imageBytes = 0;
  };

  struct ResizeOutcome {
    bool ok = false;
    bool fsckRan = false;
    bool imageGrown = false;
    std::string error;
    FsckStatus fsckStatus = FsckStatus::kNone;
    std::string fsckMessage;
    std::int64_t totalBytes = 0;
    std::int64_t imageBytes = 0;
    std::int64_t dataFreeBytes = -1;
  };

  [[nodiscard]] static std::int64_t availableBytesAt(const std::string& path);

  [[nodiscard]] static bool hasRoomForResize(std::uint64_t currentBytes, std::uint64_t targetBytes,
                                             std::uint64_t availableBytes);

  [[nodiscard]] static bool isImageAttachedToLoop(int imageFd, std::string& devicePath);

  [[nodiscard]] const std::string& fsckMessage() const { return fsckMessage_; }

  [[nodiscard]] RootfsUsage rootfsUsage();

  [[nodiscard]] ResizeOutcome resizeRootfsImage(std::uint64_t targetBytes) const;

  void applyResizeOutcome(const ResizeOutcome& outcome);

  void refreshMountedRootfsUsage();

  [[nodiscard]] ResizeOutcome growLockedRootfsImage(int imageFd, const struct stat& info,
                                                    std::uint64_t targetBytes) const;

  [[nodiscard]] static bool setWindowSize(int masterFd, std::uint16_t cols, std::uint16_t rows);

  [[nodiscard]] pid_t supervisorPid() const { return supervisorPid_; }

  [[nodiscard]] std::size_t plannedMountCount() const { return entries_.size(); }

  [[nodiscard]] std::size_t activeHostMountCount() const { return hostMounted_.size(); }

  [[nodiscard]] const std::string& loopDevice() const { return loopDevice_; }

  [[nodiscard]] bool usedPivotRoot() const { return pivoted_; }

  [[nodiscard]] FsckStatus fsckStatus() const { return fsckStatus_; }

  [[nodiscard]] bool directIoActive() const { return directIoActive_; }

  [[nodiscard]] bool unmountDirty() const { return unmountDirty_; }

  [[nodiscard]] bool pidNamespaceActive() const { return pidNsActive_; }

  [[nodiscard]] bool ipcNamespaceActive() const { return ipcNsActive_; }

  [[nodiscard]] bool utsNamespaceActive() const { return utsNsActive_; }

  [[nodiscard]] bool hidepidActive() const { return hidepidActive_; }

  [[nodiscard]] std::int64_t startedAtMonotonic() const { return startedMonotonicMs_; }

  [[nodiscard]] static bool reapChildBounded(pid_t child, int& status, int budgetMilliseconds);

  [[nodiscard]] static std::string sanitizeDiagnostic(const std::string& raw);

  [[nodiscard]] static bool readBoundedFileAt(int dirFd, const char* name, const std::string& label,
                                              std::size_t limit, std::string& out,
                                              std::string& error);

  [[nodiscard]] static bool openSubtreeNoFollow(int rootFd, const std::string& relativeDir,
                                                bool createMissing, bool setOwnership, uid_t uid,
                                                gid_t gid, int& outFd, bool& missingDir,
                                                bool enforceDevice = false,
                                                dev_t expectedDevice = 0);

  void cacheContainerIdentity();

  void clearContainerIdentity();

  void reapSupervisor();

  void buildSessionExec(const std::string& session, ExecSpec& primary, ExecSpec& fallback) const;

  [[nodiscard]] static bool spawnHostSession(std::uint16_t cols, std::uint16_t rows,
                                             const ExecSpec& primary, const ExecSpec& fallback,
                                             PtySession& out, std::string& error);

  static void execSession(int slaveFd, const ExecSpec& primary, const ExecSpec& fallback,
                          bool hostMode);

#ifdef __linux__
  [[nodiscard]] static bool dropPrivileges(unsigned int gid, unsigned int uid);

  [[nodiscard]] static bool isAllowedSudoCapability(int capability, bool pidNamespaceActive);

  [[nodiscard]] static int readLastCapability();

  [[nodiscard]] static bool clearCapabilitySets(bool clearPermitted, std::string& error);

  [[nodiscard]] static bool applyCapabilityLockdown(bool allowSudo, int lastCap,
                                                    bool pidNamespaceActive, bool clearPermitted,
                                                    std::string& error);

  static void maskSensitiveProcPaths(const std::string& mountPoint);

  [[nodiscard]] static bool sendFileDescriptor(int socketFd, int payloadFd);

  [[nodiscard]] static bool receiveFileDescriptor(int socketFd, int& payloadFd);

  [[nodiscard]] static bool createDeviceNode(const std::string& devRoot, const char* name,
                                             mode_t mode, unsigned int majorNumber,
                                             unsigned int minorNumber);

  [[nodiscard]] static bool populatePrivateDev(const std::string& mountPoint, std::string& error);

  [[nodiscard]] static bool pivotIntoRoot(const std::string& mountPoint, bool allowChrootFallback,
                                          bool& pivoted, std::string& error);

  struct PreForkNamespacePaths {
    char paths[4][64] = {{0}};
    int count = 0;
  };

  [[nodiscard]] static PreForkNamespacePaths prepareNamespacePaths(pid_t target);

  [[nodiscard]] static bool enterPreparedNamespaces(const PreForkNamespacePaths& prepared);

  [[nodiscard]] int openVerifiedMountNamespace(std::string& error) const;

  [[nodiscard]] static bool openContainerPtyNoAlloc(const char* ptmxPrimary,
                                                    const char* ptmxSecondary,
                                                    const char* ptsPrefix, std::uint16_t cols,
                                                    std::uint16_t rows, unsigned int uid,
                                                    unsigned int gid, int& masterFd, int& slaveFd);

  [[nodiscard]] bool spawnContainerSession(std::uint16_t cols, std::uint16_t rows,
                                           const ExecSpec& primary, const ExecSpec& fallback,
                                           PtySession& out, std::string& error);

  [[nodiscard]] bool runContainerTmuxCommand(pid_t targetPid,
                                             const std::vector<std::string>& tmuxArgs,
                                             int timeoutMs, std::string& output) const;

  [[nodiscard]] bool runContainerProgramCaptured(pid_t targetPid, const std::string& program,
                                                 const std::vector<std::string>& extraArgs,
                                                 int timeoutMs, std::size_t maxBytes,
                                                 std::string& output) const;

  [[nodiscard]] static bool readNamespaceIdentity(pid_t pid, const char* name, struct stat& out);

  [[nodiscard]] static bool sameNamespace(const struct stat& first, const struct stat& second);

  [[nodiscard]] bool namespaceDiffersFromHost(const char* name) const;

  [[nodiscard]] std::vector<pid_t> scanContainerProcesses(bool excludeInit) const;

  void signalWorkload(int signalNumber) const;

  [[nodiscard]] bool awaitWorkloadExit(int budgetMilliseconds) const;

  void terminateContainerWorkload(int graceMilliseconds);

  [[nodiscard]] static int probeNamespaceFlags();

  [[nodiscard]] static bool unshareSupportedNamespaces(bool allowDegraded, int& activeFlags,
                                                       std::string& error);

  [[nodiscard]] static unsigned long mountFlagsFor(const MountEntry& entry);

  [[nodiscard]] static bool openLoopControl(int& fd);

  [[nodiscard]] static bool awaitLoopNode(int index, std::string& devicePath);

  [[nodiscard]] static bool configureLoopDevice(int loopFd, int imageFd,
                                                const std::string& imagePath,
                                                const std::string& devicePath, bool& directIo,
                                                bool& retryable, std::string& error);

  [[nodiscard]] static bool loopDeviceBacksImage(const char* devicePath, dev_t imageDevice,
                                                 ino_t imageInode);

  [[nodiscard]] static bool isLoopDeviceName(const char* name);

  [[nodiscard]] static bool findLoopDeviceForImage(dev_t imageDevice, ino_t imageInode,
                                                   std::string& devicePath);

  [[nodiscard]] static bool detachLoopDeviceAt(const std::string& devicePath, dev_t imageDevice,
                                               ino_t imageInode);

  [[nodiscard]] static bool isMountPointActive(const std::string& target);

  [[nodiscard]] static std::string decodeMountinfoPath(std::string_view raw);

  [[nodiscard]] static bool attachLoopDeviceOnce(const std::string& imagePath, int imageFd,
                                                 std::string& devicePath, int& loopFd,
                                                 bool& directIo, bool& retryable,
                                                 std::string& error);

  [[nodiscard]] static bool attachLoopDevice(const std::string& imagePath, int imageFd,
                                             std::string& devicePath, int& loopFd, bool& directIo,
                                             std::string& error);

  [[nodiscard]] static unsigned long existingMountFlags(const std::string& target);

  [[nodiscard]] static bool applyMount(const MountEntry& entry, const std::string& source,
                                       std::string& error, bool* procDataFallback = nullptr);

  [[nodiscard]] bool lockRootfsImage(const std::string& imagePath, std::string& error);

  void releaseRootfsImageLock();

  [[nodiscard]] bool recoverStaleRootfsState(std::string& error);

  [[nodiscard]] bool runRootfsCheck(const std::string& imagePath, std::string& error);

  [[nodiscard]] bool prepareRootfsImage(std::string& error);

  [[nodiscard]] bool mountHostScope(std::string& error);

  [[nodiscard]] bool unmountOneTarget(const std::string& target);

  void unmountHostScope();

  [[nodiscard]] static bool readPipeLineTimed(int fd, std::size_t limit, int timeoutMilliseconds,
                                              std::string& line, bool& timedOut);

  static void reportLine(int fd, const std::string& message);

  [[nodiscard]] bool spawnContainerInit(std::string& error);

  void abandonContainer(pid_t containerPid, pid_t supervisor);

  void runSupervisor(int pidWriteFd, int readyWriteFd);

  [[nodiscard]] bool validateContainerMountTarget(const MountEntry& entry, int mountFd,
                                                  dev_t rootfsDevice, int devFd, dev_t devDevice,
                                                  std::string& error);

  void runContainerInit(int readyWriteFd, bool hasUtsNamespace, bool hasPidNamespace);
#endif

  [[nodiscard]] bool hasContainerMountNamespace() const;

  static void replaceStandardDescriptors(int replacement);

  [[nodiscard]] static bool chmodWithoutFollowing(int directoryFd, const char* name, mode_t mode);

  [[nodiscard]] static bool isPinnedUsbMajor(unsigned int majorNumber);

  [[nodiscard]] unsigned int usbExtraMajor() const;

  [[nodiscard]] bool isSafeUsbRelativeNode(const UsbNodeSpec& spec) const;

  [[nodiscard]] static bool writeFsCreateContext(const char* context);

  [[nodiscard]] bool createUsbNode(const UsbNodeSpec& spec, std::string& label, std::string& error);

  [[nodiscard]] bool removeUsbNode(const UsbNodeSpec& spec, std::string& error);

  [[nodiscard]] bool hangupUsbTty(const std::string& hostPath, unsigned int majorNumber,
                                  unsigned int minorNumber, std::string& error) const;

  [[nodiscard]] std::vector<int> usbNodeHolders(unsigned int majorNumber,
                                                unsigned int minorNumber) const;

  RuntimeConfig config_;
  std::vector<MountEntry> entries_;
  std::vector<std::string> hostMounted_;
  std::string loopDevice_;
  std::string loopImage_;
#ifdef __linux__
  UniqueFd imageLockFd_;
  dev_t loopImageDev_ = 0;
  ino_t loopImageIno_ = 0;
  dev_t mntNsDev_ = 0;
  ino_t mntNsIno_ = 0;
  bool hasMntNs_ = false;
#endif
  bool directIoActive_ = false;
  bool unmountDirty_ = false;
  FsckStatus fsckStatus_ = FsckStatus::kNone;
  std::string fsckMessage_;
  std::int64_t cachedRootfsTotal_ = -1;
  std::int64_t cachedRootfsUsed_ = -1;
  std::int64_t cachedRootfsFree_ = -1;
  bool pidNsActive_ = false;
  bool ipcNsActive_ = false;
  bool utsNsActive_ = false;
  bool hidepidActive_ = false;
  pid_t containerPid_ = -1;
  pid_t supervisorPid_ = -1;
  bool pivoted_ = false;
  bool activeAllowSudo_ = true;
  std::time_t startedAt_ = 0;
  std::int64_t startedMonotonicMs_ = 0;
};

}

#endif
