// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

import {
  DEFAULT_PORT,
  DEVICE_PATHS,
  assertDistro,
  assertPort,
  buildCheckSetsidCommand,
  buildCleanupStagedPathCommand,
  buildControlHandshakePayload,
  buildDaemonLogTailCommand,
  buildDaemonStartCommand,
  buildDataSpaceCommand,
  buildInstallApkCommand,
  buildPairBroadcastCommand,
  buildPreflightCommand,
  buildPrepareDirsCommand,
  buildProbeDeviceStateCommand,
  buildPromoteDaemonCommand,
  buildPromoteRootfsCommand,
  buildReadTokenCommand,
  buildVerifyTokenCommand,
  buildWhitelistAppCommand,
  buildWriteTokenCommand,
  checkDataFreeSpace,
  generateBearerTokenHex,
  normalizeToken,
  parseControlHandshakeResponse,
  parseDeviceStateProbe,
  parseDfKilobytes,
  parsePairBroadcastOutput,
  parsePreflightProps,
  parseVerifyTokenOutput,
  redactTokenInText,
  resolveRootfsLaunchArgs,
  wrapRootCommand,
} from './protocol.mjs';
import { streamVerifiedArtifactToSink } from './streams.mjs';

export const INSTALL_STEPS = Object.freeze([
  { id: 'browser', num: 1, title: 'Browser & WebUSB check' },
  { id: 'connect', num: 2, title: 'Connect USB & ADB auth' },
  { id: 'preflight', num: 3, title: 'Device preflight & /data space' },
  { id: 'root', num: 4, title: 'Acquire root (su or adb root)' },
  { id: 'plan', num: 5, title: 'Verify artifacts & storage' },
  { id: 'apk', num: 6, title: 'Install pockd Android app' },
  { id: 'push', num: 7, title: 'Push daemon & optional rootfs' },
  { id: 'launch', num: 8, title: 'Install token & launch daemon' },
  { id: 'verify', num: 9, title: 'Verify AUTH / PING / STATUS' },
  { id: 'pair', num: 10, title: 'Pair app (zero screen wake)' },
]);

export class InstallerError extends Error {
  constructor(message, code = 'INSTALLER_ERROR') {
    super(message);
    this.name = 'InstallerError';
    this.code = code;
  }
}

function makeAbortError(message = 'Installation cancelled by user') {
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function sleepAbortable(ms, signal) {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(makeAbortError());
      return;
    }
    const timer = setTimeout(() => {
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      resolve();
    }, ms);
    function onAbort() {
      clearTimeout(timer);
      reject(makeAbortError());
    }
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

function trimmedUid(res) {
  return String(res?.stdout ?? res?.output ?? '').replace(/[\r\n\s]+/g, '');
}

export async function runPreflight(adb, { onLog = null } = {}) {
  if (onLog) {
    onLog('[preflight] querying device ABI and Android build props...');
  }
  const propRes = await adb.execShell(buildPreflightCommand(), { timeoutMs: 15000 });
  const props = parsePreflightProps(propRes.stdout ?? propRes.output);
  if (!props.isArm64) {
    throw new InstallerError(
      `Unsupported CPU ABI "${props.abi || 'unknown'}": arm64-v8a is required for pockd.`,
      'UNSUPPORTED_ABI',
    );
  }
  if (onLog) {
    onLog('[preflight] checking /data free space...');
  }
  const dfRes = await adb.execShell(buildDataSpaceCommand(), { timeoutMs: 15000 });
  const dataSpace = parseDfKilobytes(dfRes.stdout ?? dfRes.output);
  if (onLog) {
    onLog(
      `[preflight] ${props.manufacturer} ${props.model} (${props.device}) · Android ${props.release || '?'} (SDK ${props.sdkInt ?? '?'}) · ABI ${props.abi} · /data free ${(dataSpace.availableBytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`,
    );
  }
  return {
    props,
    dataSpace,
  };
}

export async function detectRootStrategy(adb, {
  preferredMethod = 'auto',
  reconnect = null,
  signal = undefined,
  onLog = null,
} = {}) {
  if (!['auto', 'su', 'adb-root'].includes(preferredMethod)) {
    throw new InstallerError(`Invalid root method "${preferredMethod}"`, 'INVALID_ROOT_METHOD');
  }
  const log = (msg) => {
    if (onLog) {
      onLog(msg);
    }
  };

  if (signal?.aborted) {
    throw makeAbortError();
  }

  const uidRes = await adb.execShell('id -u');
  if (trimmedUid(uidRes) === '0') {
    log('[root] adbd shell is already uid 0 (adb-root)');
    return { mode: 'adb-root', reconnected: false, adb };
  }

  if (preferredMethod === 'auto' || preferredMethod === 'su') {
    log('[root] probing su -c (Magisk / KernelSU / APatch) before adb root to avoid USB reset...');
    const suPathRes = await adb.execShell('command -v su 2>/dev/null || true', { timeoutMs: 5000 }).catch(() => null);
    const suPath = String(suPathRes?.stdout ?? suPathRes?.output ?? '').trim();
    if (suPath === '/debug_ramdisk/su') {
      log('[root] skipping /debug_ramdisk/su stub (known to block on userdebug builds)');
    } else {
      const suDashC = await adb.execShell("su -c 'id -u'", { timeoutMs: 5000 }).catch(() => null);
      if (suDashC && trimmedUid(suDashC) === '0') {
        log('[root] root ready via su -c (no USB disconnect)');
        return { mode: 'su-dash-c', reconnected: false, adb };
      }
      const suZero = await adb.execShell('su 0 id -u', { timeoutMs: 5000 }).catch(() => null);
      if (suZero && trimmedUid(suZero) === '0') {
        log('[root] root ready via su 0 (no USB disconnect)');
        return { mode: 'su-zero', reconnected: false, adb };
      }
    }
  }

  if (preferredMethod === 'auto' || preferredMethod === 'adb-root') {
    log('[root] requesting adbd root: service (userdebug ROMs)...');
    const rootResp = await adb.requestRootService();
    if (/cannot run as root in production/i.test(rootResp.message)) {
      log(`[root] adbd refused root: ${rootResp.message}`);
    } else if (rootResp.disconnected || /restarting adbd as root/i.test(rootResp.message)) {
      const serial = adb.serial || '';
      log(`[root] adbd restarting as uid 0; waiting for USB reconnect (serial=${serial || 'any'})...`);
      try {
        await adb.close();
      } catch {
      }
      if (typeof reconnect !== 'function') {
        throw new InstallerError(
          'adbd restarted as root and dropped USB, but no reconnect handler was provided. Click Reconnect USB.',
          'RECONNECT_MANUAL',
        );
      }
      const nextAdb = await reconnect({ serial, signal });
      const checkRes = await nextAdb.execShell('id -u');
      if (trimmedUid(checkRes) === '0') {
        log('[root] reconnected as uid 0 (adb-root)');
        return { mode: 'adb-root', reconnected: true, adb: nextAdb };
      }
      return Promise.reject(
        new InstallerError(
          `Reconnected after root:, but shell uid is still "${trimmedUid(checkRes) || 'unknown'}".`,
          'NO_ROOT',
        ),
      );
    } else {
      const checkRes = await adb.execShell('id -u');
      if (trimmedUid(checkRes) === '0') {
        log('[root] shell switched to uid 0 (adb-root)');
        return { mode: 'adb-root', reconnected: false, adb };
      }
    }
  }

  throw new InstallerError(
    'Could not acquire root via su -c, su 0, or adb root. Enable "Rooted debugging" in Developer options on userdebug ROMs (LineageOS), or grant Superuser permission to Shell (com.android.shell) in Magisk / KernelSU / APatch.',
    'NO_ROOT',
  );
}

export async function probeDeviceRootState(adb, rootMode) {
  const res = await adb.execShell(wrapRootCommand(rootMode, buildProbeDeviceStateCommand()));
  return parseDeviceStateProbe(res.stdout ?? res.output);
}

export async function runInstallation({
  adb: initialAdb,
  rootMode: initialRootMode = null,
  preflight: initialPreflight = null,
  deviceProbe: initialProbe = null,
  preferredRootMethod = 'auto',
  reconnect = null,
  distro = 'debian',
  port = DEFAULT_PORT,
  rootfsMode = 'keep',
  skipApp = false,
  skipDaemon = false,
  noRestart = false,
  artifacts = {},
  fetchImpl = globalThis.fetch,
  zstdFactory = null,
  cryptoObj = globalThis.crypto,
  signal = undefined,
  startupDelayMs = 1500,
  verifyAttempts = 10,
  verifyRetryDelayMs = 1000,
  onStep = null,
  onProgress = null,
  onLog = null,
}) {
  const validDistro = assertDistro(distro);
  const validPort = assertPort(port);

  let activeAdb = initialAdb;
  let activeRootMode = initialRootMode;
  let activeToken = '';

  const log = (msg) => {
    if (onLog) {
      onLog(redactTokenInText(msg, activeToken));
    }
  };

  const setStep = (id, status, detail = '') => {
    if (onStep) {
      onStep({ id, status, detail: redactTokenInText(detail, activeToken) });
    }
  };

  const ensureNotAborted = () => {
    if (signal?.aborted) {
      throw makeAbortError();
    }
  };

  const runRoot = async (cmd) => {
    ensureNotAborted();
    const wrapped = wrapRootCommand(activeRootMode, cmd);
    const res = await activeAdb.execShell(wrapped);
    return res;
  };

  const bestEffortCleanupStage = async (stagedPath) => {
    try {
      const cmd = buildCleanupStagedPathCommand(stagedPath);
      if (activeRootMode) {
        await activeAdb.execShell(wrapRootCommand(activeRootMode, cmd));
      } else {
        await activeAdb.execShell(cmd);
      }
      log(`[cleanup] removed staged file ${stagedPath}`);
    } catch {
    }
  };

  let preflight = initialPreflight;
  if (!preflight) {
    setStep('preflight', 'running', 'Inspecting device ABI and /data free space');
    try {
      preflight = await runPreflight(activeAdb, { onLog: log });
      setStep('preflight', 'done', `${preflight.props.model || preflight.props.device} (${preflight.props.abi})`);
    } catch (err) {
      setStep('preflight', 'error', err.message);
      throw err;
    }
  } else {
    setStep('preflight', 'done', `${preflight.props.model || preflight.props.device} (${preflight.props.abi})`);
  }

  if (!activeRootMode) {
    setStep('root', 'running', 'Probing su / adb root');
    try {
      const rootResult = await detectRootStrategy(activeAdb, {
        preferredMethod: preferredRootMethod,
        reconnect,
        signal,
        onLog: log,
      });
      activeRootMode = rootResult.mode;
      activeAdb = rootResult.adb;
      setStep('root', 'done', `Root ready (${activeRootMode})`);
    } catch (err) {
      setStep('root', 'error', err.message);
      throw err;
    }
  } else {
    setStep('root', 'done', `Root ready (${activeRootMode})`);
  }

  setStep('plan', 'running', 'Checking existing container state and storage budget');
  let deviceProbe = initialProbe;
  try {
    ensureNotAborted();
    if (!deviceProbe) {
      deviceProbe = await probeDeviceRootState(activeAdb, activeRootMode);
    }
    if (deviceProbe.hasRootfsImage) {
      log(
        `[plan] existing rootfs image detected at ${DEVICE_PATHS.ROOTFS_IMAGE} (${(deviceProbe.rootfsImageBytes / (1024 * 1024)).toFixed(1)} MiB)`,
      );
    }

    const needStart = !skipDaemon && !(deviceProbe.daemonRunning && noRestart);
    if (!skipApp && !artifacts.apk) {
      throw new InstallerError('Missing APK source (load a release manifest or drop a local .apk file, or check Skip APK).', 'MISSING_APK');
    }
    if (needStart && !artifacts.daemon) {
      throw new InstallerError('Missing arm64 daemon source (load a release manifest or drop pockd-arm64, or check Skip daemon).', 'MISSING_DAEMON');
    }
    if (rootfsMode === 'install') {
      if (!artifacts.rootfs) {
        throw new InstallerError(`No rootfs image selected for ${validDistro}. Select a manifest with a rootfs asset, drop a local .img/.img.gz/.img.zst file, or choose "Keep existing rootfs".`, 'MISSING_ROOTFS');
      }
      const estimatedRaw = artifacts.rootfs.rawBytes > 0
        ? artifacts.rootfs.rawBytes
        : (artifacts.rootfs.compressedBytes || 0) * (artifacts.rootfs.compression === 'none' ? 1 : 3);
      const existingPenalty = deviceProbe.hasRootfsImage ? (deviceProbe.rootfsImageBytes || 0) : 0;
      const spaceCheck = checkDataFreeSpace(preflight.dataSpace.availableBytes, estimatedRaw + existingPenalty);
      if (!spaceCheck.ok) {
        const needGiB = (spaceCheck.requiredBytes / (1024 * 1024 * 1024)).toFixed(2);
        const availGiB = (spaceCheck.availableBytes / (1024 * 1024 * 1024)).toFixed(2);
        throw new InstallerError(
          `Insufficient free space on /data: need at least ${needGiB} GiB (image + 512 MiB margin), but only ${availGiB} GiB is free.`,
          'NO_SPACE',
        );
      }
    }
    setStep('plan', 'done', `Distro ${validDistro} · rootfs=${rootfsMode}`);

    if (skipApp) {
      setStep('apk', 'skipped', 'Skipped by user option');
    } else {
      setStep('apk', 'running', `Pushing & installing ${artifacts.apk.filename}`);
      let apkStaged = false;
      try {
        await streamVerifiedArtifactToSink({
          source: artifacts.apk,
          fetchImpl,
          zstdFactory,
          signal,
          onProgress: onProgress ? (p) => onProgress({ stage: 'apk', ...p }) : null,
          sink: async (readable, { onBytesWritten }) => {
            apkStaged = true;
            await activeAdb.syncPushStream(DEVICE_PATHS.STAGE_APK, readable, {
              mode: 0o644,
              signal,
              onProgress: onBytesWritten,
            });
          },
        });
        ensureNotAborted();
        const pmRes = await activeAdb.execShell(buildInstallApkCommand(DEVICE_PATHS.STAGE_APK));
        const pmOut = String(pmRes.output ?? pmRes.stdout ?? '').trim();
        if (pmRes.exitCode !== 0 || !/Success/i.test(pmOut)) {
          throw new InstallerError(`APK installation failed: ${pmOut || `exit ${pmRes.exitCode}`}`, 'APK_INSTALL_FAILED');
        }
        apkStaged = false;
        log(`[apk] installed ${artifacts.apk.filename}`);
        setStep('apk', 'done', `Installed ${artifacts.apk.filename}`);
      } catch (err) {
        if (apkStaged) {
          await bestEffortCleanupStage(DEVICE_PATHS.STAGE_APK);
        }
        setStep('apk', 'error', err.message);
        throw err;
      }
    }

    await runRoot(buildWhitelistAppCommand());

    setStep('push', 'running', 'Preparing device directories');
    try {
      const prepRes = await runRoot(buildPrepareDirsCommand());
      if (prepRes.exitCode !== 0) {
        throw new InstallerError(`Failed to prepare device directories: ${prepRes.output || `exit ${prepRes.exitCode}`}`, 'PREPARE_DIRS_FAILED');
      }

      if (rootfsMode === 'install') {
        log(`[push] streaming ${artifacts.rootfs.filename} (${artifacts.rootfs.compression}) -> ${DEVICE_PATHS.STAGE_ROOTFS_PART}`);
        let partWritten = false;
        try {
          const rootfsVerify = await streamVerifiedArtifactToSink({
            source: artifacts.rootfs,
            fetchImpl,
            zstdFactory,
            signal,
            onProgress: onProgress ? (p) => onProgress({ stage: 'rootfs', ...p }) : null,
            sink: async (readable, { onBytesWritten }) => {
              partWritten = true;
              await activeAdb.syncPushStream(DEVICE_PATHS.STAGE_ROOTFS_PART, readable, {
                mode: 0o600,
                signal,
                onProgress: onBytesWritten,
              });
            },
          });
          ensureNotAborted();
          const promoRes = await runRoot(buildPromoteRootfsCommand(DEVICE_PATHS.STAGE_ROOTFS_PART));
          if (promoRes.exitCode !== 0) {
            throw new InstallerError(
              `Failed to promote rootfs image: ${promoRes.output || `exit ${promoRes.exitCode}`}`,
              'PROMOTE_ROOTFS_FAILED',
            );
          }
          partWritten = false;
          log(
            `[push] promoted rootfs to ${DEVICE_PATHS.ROOTFS_IMAGE} (sha256=${rootfsVerify.sha256.slice(0, 12)}..., ${rootfsVerify.decompressedBytes} bytes)`,
          );
        } catch (err) {
          if (partWritten) {
            await bestEffortCleanupStage(DEVICE_PATHS.STAGE_ROOTFS_PART);
          }
          throw err;
        }
      } else if (rootfsMode === 'keep' && deviceProbe.hasRootfsImage) {
        log(`[push] keeping existing ${DEVICE_PATHS.ROOTFS_IMAGE} untouched`);
      }

      if (needStart && !skipDaemon) {
        log(`[push] staging ${artifacts.daemon.filename} -> ${DEVICE_PATHS.STAGE_DAEMON}`);
        let daemonStaged = false;
        try {
          const daemonVerify = await streamVerifiedArtifactToSink({
            source: artifacts.daemon,
            fetchImpl,
            zstdFactory,
            signal,
            onProgress: onProgress ? (p) => onProgress({ stage: 'daemon', ...p }) : null,
            sink: async (readable, { onBytesWritten }) => {
              daemonStaged = true;
              await activeAdb.syncPushStream(DEVICE_PATHS.STAGE_DAEMON, readable, {
                mode: 0o700,
                signal,
                onProgress: onBytesWritten,
              });
            },
          });
          ensureNotAborted();
          const promoDaemon = await runRoot(buildPromoteDaemonCommand(DEVICE_PATHS.STAGE_DAEMON));
          if (promoDaemon.exitCode !== 0) {
            throw new InstallerError(
              `Failed to promote daemon binary: ${promoDaemon.output || `exit ${promoDaemon.exitCode}`}`,
              'PROMOTE_DAEMON_FAILED',
            );
          }
          daemonStaged = false;
          log(`[push] installed ${DEVICE_PATHS.DAEMON} (sha256=${daemonVerify.sha256.slice(0, 12)}...)`);
        } catch (err) {
          if (daemonStaged) {
            await bestEffortCleanupStage(DEVICE_PATHS.STAGE_DAEMON);
          }
          throw err;
        }
      } else {
        log('[push] leaving running daemon binary untouched');
      }

      setStep('push', 'done', rootfsMode === 'install' ? 'Daemon & rootfs staged and promoted' : 'Daemon & directories ready');
    } catch (err) {
      setStep('push', 'error', err.message);
      throw err;
    }

    const launchPlan = resolveRootfsLaunchArgs({
      rootfsMode,
      hasRootfsImage: rootfsMode === 'install' ? true : deviceProbe.hasRootfsImage,
      hasRootfsDir: deviceProbe.hasRootfsDir,
    });

    setStep('launch', 'running', needStart ? 'Installing 256-bit token & launching pockd' : 'Reusing existing daemon token');
    try {
      if (needStart) {
        activeToken = generateBearerTokenHex(cryptoObj);
        const writeTokRes = await runRoot(buildWriteTokenCommand(activeToken));
        if (writeTokRes.exitCode !== 0) {
          throw new InstallerError('Failed to write bearer token file', 'TOKEN_WRITE_FAILED');
        }
        const verifyTokRes = await runRoot(buildVerifyTokenCommand());
        const tokCheck = parseVerifyTokenOutput(verifyTokRes.stdout ?? verifyTokRes.output, activeToken);
        if (!tokCheck.ok) {
          throw new InstallerError(`Bearer token verification failed: ${tokCheck.reason}`, 'TOKEN_VERIFY_FAILED');
        }
        log(`[launch] wrote & verified ${DEVICE_PATHS.TOKEN} (mode 0600 root:root)`);

        const setsidRes = await runRoot(buildCheckSetsidCommand());
        const hasSetsid = String(setsidRes.stdout ?? setsidRes.output ?? '').trim() === 'YES';
        const startCmd = buildDaemonStartCommand({
          distro: validDistro,
          port: validPort,
          rootfsArgs: launchPlan.args,
          hasSetsid,
        });
        log(`[launch] starting pockd on 127.0.0.1:${validPort} (${launchPlan.launchMode})`);
        await runRoot(startCmd);
        await sleepAbortable(startupDelayMs, signal);
      } else {
        const readTokRes = await runRoot(buildReadTokenCommand());
        activeToken = normalizeToken(readTokRes.stdout ?? readTokRes.output ?? '');
        log(`[launch] reusing verified token from ${DEVICE_PATHS.TOKEN}`);
      }
      setStep('launch', 'done', `Daemon active (${launchPlan.launchMode})`);
    } catch (err) {
      setStep('launch', 'error', err.message);
      throw err;
    }

    setStep('verify', 'running', `Checking AUTH / PING / STATUS on tcp:${validPort}`);
    let daemonStatus = null;
    try {
      let lastError = 'no response';
      for (let attempt = 1; attempt <= verifyAttempts; attempt += 1) {
        ensureNotAborted();
        let sock = null;
        try {
          sock = await activeAdb.openTcpSocket(validPort);
          await sock.writeText(buildControlHandshakePayload(activeToken));
          const reply = await sock.readUntilLines(3, { timeoutMs: 3000 });
          const parsed = parseControlHandshakeResponse(reply);
          if (parsed.ok) {
            daemonStatus = parsed.status;
            break;
          }
          lastError = parsed.error;
        } catch (err) {
          if (err?.name === 'AbortError') {
            throw err;
          }
          lastError = err?.message || String(err);
        } finally {
          if (sock) {
            await sock.close();
          }
        }
        if (attempt < verifyAttempts) {
          await sleepAbortable(verifyRetryDelayMs, signal);
        }
      }
      if (!daemonStatus) {
        try {
          const tailRes = await runRoot(buildDaemonLogTailCommand(20));
          const tailOut = redactTokenInText(tailRes.stdout ?? tailRes.output ?? '', activeToken).trim();
          if (tailOut) {
            log(`[verify] daemon log tail:\n${tailOut}`);
          }
        } catch {
        }
        throw new InstallerError(
          `pockd did not answer AUTH + PING + STATUS on 127.0.0.1:${validPort} (${lastError})`,
          'VERIFY_FAILED',
        );
      }
      log(
        `[verify] PONG · state=${daemonStatus.state ?? '?'} distro=${daemonStatus.distro ?? '?'} pid=${daemonStatus.pid ?? 0}`,
      );
      setStep('verify', 'done', `PONG · state=${daemonStatus.state ?? 'ok'} (pid ${daemonStatus.pid ?? 0})`);
    } catch (err) {
      setStep('verify', 'error', err.message);
      throw err;
    }

    setStep('pair', 'running', 'Sending DUMP-protected PairTokenReceiver broadcast');
    let pairing;
    try {
      const pairRes = await runRoot(buildPairBroadcastCommand(activeToken));
      pairing = parsePairBroadcastOutput(pairRes.output ?? pairRes.stdout ?? '');
      log(`[pair] ${pairing.message}`);
      setStep('pair', 'done', pairing.status === 'completed' ? 'App paired (OLED untouched)' : 'Pairing sent (copy-token fallback available)');
    } catch (err) {
      setStep('pair', 'error', err.message);
      throw err;
    }

    return {
      adb: activeAdb,
      rootMode: activeRootMode,
      distro: validDistro,
      port: validPort,
      launchMode: launchPlan.launchMode,
      status: daemonStatus,
      pairing,
      token: activeToken,
      preflight,
      deviceProbe,
    };
  } catch (err) {
    if (err?.code === 'MISSING_APK' || err?.code === 'MISSING_DAEMON' || err?.code === 'MISSING_ROOTFS' || err?.code === 'NO_SPACE') {
      setStep('plan', 'error', err.message);
    }
    throw err;
  }
}
