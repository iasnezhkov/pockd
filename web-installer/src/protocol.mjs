// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

import { constantTimeEqualHex, hmacSha256Hex } from './sha256-stream.mjs';

export const DEVICE_PATHS = Object.freeze({
  DAEMON: '/data/local/tmp/pockd',
  TOKEN: '/data/local/tmp/pockd.token',
  LOG: '/data/local/tmp/pockd.log',
  STATE_DIR: '/data/local/tmp/pockd-state',
  ROOTFS_DIR: '/data/misc/pockd',
  ROOTFS_IMAGE: '/data/misc/pockd/rootfs.img',
  ROOTFS_EXTRACTED: '/data/misc/pockd/root',
  SHARED_HOST: '/data/media/0/Linux',
  SHARED_GUEST: '/home/pockd/shared',
  STAGE_APK: '/data/local/tmp/pockd-install.apk',
  STAGE_DAEMON: '/data/local/tmp/pockd-stage-daemon',
  STAGE_ROOTFS_PART: '/data/local/tmp/pockd-stage-rootfs.img.part',
  STAGE_TOKEN: '/data/local/tmp/pockd-stage-token',
  ROOT_STAGE_DAEMON: '/data/local/tmp/pockd-state/stage-daemon',
  ROOT_STAGE_ROOTFS_PART: '/data/local/tmp/pockd-state/stage-rootfs.img.part',
  ROOT_STAGE_TOKEN: '/data/local/tmp/pockd-state/stage-token',
});

export const APP_PACKAGE = 'dev.nonbiri.pockd';
export const PAIR_RECEIVER = 'dev.nonbiri.pockd/.service.PairTokenReceiver';
export const PAIR_ACTION = 'dev.nonbiri.pockd.action.PAIR_TOKEN';
export const PAIR_EXTRA = 'dev.nonbiri.pockd.extra.TOKEN';
export const DEFAULT_PORT = 47351;
export const DEFAULT_LOG_MAX_BYTES = 1048576;
export const LOG_MIN_BYTES = 65536;
export const LOG_MAX_BYTES = 16777216;
export const DEFAULT_REPO = 'iasnezhkov/pockd';
export const ALLOWED_DISTROS = Object.freeze(['debian', 'alpine']);
export const ALLOWED_ROOT_MODES = Object.freeze(['adb-root', 'su-dash-c', 'su-zero']);
export const DATA_FREE_SAFETY_BYTES = 512 * 1024 * 1024;

const ALLOWED_ROOTFS_ARGS = Object.freeze(new Set([
  `--rootfs-image ${DEVICE_PATHS.ROOTFS_IMAGE} --auto-start`,
  `--rootfs-dir ${DEVICE_PATHS.ROOTFS_EXTRACTED} --auto-start`,
  '--host-pty --host-shell /system/bin/sh',
]));

const SAFE_PATH_RE = new RegExp('^/[A-Za-z0-9._/-]+$');
const HEX_64_RE = /^[0-9a-f]{64}$/;
const PORT_STR_RE = /^[1-9]\d{0,4}$/;
const MODE_RE = /^0[0-7]{3}$/;
const OWNER_RE = /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/;
const STAGE_PREFIXES = Object.freeze([
  '/data/local/tmp/pockd-stage-',
  '/data/local/tmp/pockd-install.apk',
  `${DEVICE_PATHS.STATE_DIR}/stage-`,
]);
const SERVER_PROOF_LABEL = 'pockd-server-v1';
const CLIENT_PROOF_LABEL = 'pockd-client-v1';

export class ProtocolValidationError extends Error {
  constructor(message, code = 'PROTOCOL_VALIDATION_ERROR') {
    super(message);
    this.name = 'ProtocolValidationError';
    this.code = code;
  }
}

export function assertDistro(distro) {
  if (typeof distro !== 'string' || !ALLOWED_DISTROS.includes(distro)) {
    throw new ProtocolValidationError(
      `Invalid distro "${String(distro)}": must be one of ${ALLOWED_DISTROS.join(', ')}`,
      'INVALID_DISTRO',
    );
  }
  return distro;
}

export function assertPort(port) {
  let num = port;
  if (typeof port === 'string') {
    if (!PORT_STR_RE.test(port)) {
      throw new ProtocolValidationError(`Invalid TCP port "${port}": must be an integer 1..65535`, 'INVALID_PORT');
    }
    num = Number.parseInt(port, 10);
  }
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    throw new ProtocolValidationError(`Invalid TCP port "${String(port)}": must be an integer 1..65535`, 'INVALID_PORT');
  }
  return num;
}

export function assertToken(token) {
  if (typeof token !== 'string' || !HEX_64_RE.test(token)) {
    throw new ProtocolValidationError('Invalid bearer token: expected exactly 64 lowercase hex characters', 'INVALID_TOKEN');
  }
  return token;
}

export function normalizeToken(raw) {
  if (typeof raw !== 'string') {
    throw new ProtocolValidationError('Invalid bearer token: expected a string', 'INVALID_TOKEN');
  }
  return assertToken(raw.trim().toLowerCase());
}

export function assertRemotePath(remotePath) {
  if (
    typeof remotePath !== 'string' ||
    !SAFE_PATH_RE.test(remotePath) ||
    remotePath.includes('..') ||
    remotePath.includes('//')
  ) {
    throw new ProtocolValidationError(`Unsafe remote path "${String(remotePath)}"`, 'INVALID_PATH');
  }
  return remotePath;
}

export function escapeShellSingleQuoted(value) {
  if (typeof value !== 'string') {
    throw new ProtocolValidationError('Shell command argument must be a string', 'INVALID_SHELL_ARG');
  }
  if (value.includes('\0')) {
    throw new ProtocolValidationError('Shell command argument must not contain NUL bytes', 'NUL_BYTE');
  }
  return "'" + value.replace(new RegExp("'", 'g'), "'\\''") + "'";
}

export function wrapRootCommand(rootMode, cmd) {
  if (typeof cmd !== 'string' || cmd.trim().length === 0) {
    throw new ProtocolValidationError('Root command must be a non-empty string', 'EMPTY_COMMAND');
  }
  if (cmd.includes('\0')) {
    throw new ProtocolValidationError('Root command must not contain NUL bytes', 'NUL_BYTE');
  }
  if (rootMode === 'adb-root') {
    return cmd;
  }
  if (rootMode === 'su-dash-c') {
    return `su -c ${escapeShellSingleQuoted(cmd)}`;
  }
  if (rootMode === 'su-zero') {
    return `su 0 sh -c ${escapeShellSingleQuoted(cmd)}`;
  }
  throw new ProtocolValidationError(`Unsupported root mode "${String(rootMode)}"`, 'INVALID_ROOT_MODE');
}

export function buildPreflightCommand() {
  return [
    'printf "ABI=%s\\nABILIST=%s\\nMODEL=%s\\nDEVICE=%s\\nMANUFACTURER=%s\\nRELEASE=%s\\nSDK=%s\\nBUILD_TYPE=%s\\n"',
    '"$(getprop ro.product.cpu.abi)"',
    '"$(getprop ro.product.cpu.abilist)"',
    '"$(getprop ro.product.model)"',
    '"$(getprop ro.product.device)"',
    '"$(getprop ro.product.manufacturer)"',
    '"$(getprop ro.build.version.release)"',
    '"$(getprop ro.build.version.sdk)"',
    '"$(getprop ro.build.type)"',
  ].join(' ');
}

export function parsePreflightProps(text) {
  const map = new Map();
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    const idx = rawLine.indexOf('=');
    if (idx <= 0) {
      continue;
    }
    map.set(rawLine.slice(0, idx).trim(), rawLine.slice(idx + 1).trim());
  }
  const abi = map.get('ABI') || '';
  const abilist = map.get('ABILIST') || '';
  const abiTokens = `${abi},${abilist}`
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  const isArm64 = abiTokens.includes('arm64-v8a');
  const sdkRaw = map.get('SDK') || '';
  const sdkInt = /^\d+$/.test(sdkRaw) ? Number.parseInt(sdkRaw, 10) : null;
  return {
    abi,
    abilist,
    isArm64,
    model: map.get('MODEL') || '',
    device: map.get('DEVICE') || '',
    manufacturer: map.get('MANUFACTURER') || '',
    release: map.get('RELEASE') || '',
    sdkInt,
    buildType: map.get('BUILD_TYPE') || '',
  };
}

export function buildDataSpaceCommand() {
  return 'df -k /data';
}

export function parseDfKilobytes(text) {
  const lines = String(text ?? '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (lines.length < 2) {
    throw new ProtocolValidationError('Unexpected df -k /data output: fewer than 2 lines', 'DF_PARSE_ERROR');
  }
  const bodyLines = lines.slice(1);
  let tokens = bodyLines[0].split(/\s+/);
  if (tokens.length === 1 && bodyLines.length >= 2) {
    tokens = [tokens[0], ...bodyLines[1].split(/\s+/)];
  }
  if (tokens.length < 6) {
    throw new ProtocolValidationError(`Unexpected df -k /data row: "${bodyLines.join(' ')}"`, 'DF_PARSE_ERROR');
  }
  const [filesystem, totalStr, usedStr, availStr, usePctStr, ...mountParts] = tokens;
  if (!/^\d+$/.test(totalStr) || !/^\d+$/.test(usedStr) || !/^\d+$/.test(availStr)) {
    throw new ProtocolValidationError(`Non-numeric df -k /data columns: "${bodyLines.join(' ')}"`, 'DF_PARSE_ERROR');
  }
  const totalKb = Number.parseInt(totalStr, 10);
  const usedKb = Number.parseInt(usedStr, 10);
  const availableKb = Number.parseInt(availStr, 10);
  const usePercent = Number.parseInt(usePctStr.replace('%', ''), 10);
  return {
    filesystem,
    totalBytes: totalKb * 1024,
    usedBytes: usedKb * 1024,
    availableBytes: availableKb * 1024,
    usePercent: Number.isFinite(usePercent) ? usePercent : null,
    mountPoint: mountParts.join(' '),
  };
}

export function checkDataFreeSpace(availableBytes, rawImageBytes, safetyMarginBytes = DATA_FREE_SAFETY_BYTES) {
  if (!Number.isFinite(availableBytes) || availableBytes < 0) {
    throw new ProtocolValidationError('Invalid availableBytes value', 'INVALID_SPACE');
  }
  if (!Number.isFinite(rawImageBytes) || rawImageBytes < 0) {
    throw new ProtocolValidationError('Invalid rawImageBytes value', 'INVALID_SPACE');
  }
  const requiredBytes = rawImageBytes + safetyMarginBytes;
  const deficitBytes = Math.max(0, requiredBytes - availableBytes);
  return {
    ok: availableBytes >= requiredBytes,
    availableBytes,
    rawImageBytes,
    safetyMarginBytes,
    requiredBytes,
    deficitBytes,
  };
}

export function buildProbeDeviceStateCommand() {
  return [
    `if [ -f ${DEVICE_PATHS.ROOTFS_IMAGE} ]; then`,
    `  printf 'HAS_ROOTFS_IMG=1\\nROOTFS_IMG_BYTES=%s\\n' "$(stat -c %s ${DEVICE_PATHS.ROOTFS_IMAGE} 2>/dev/null || echo 0)";`,
    'else',
    '  printf \'HAS_ROOTFS_IMG=0\\nROOTFS_IMG_BYTES=0\\n\';',
    'fi;',
    `if [ -d ${DEVICE_PATHS.ROOTFS_EXTRACTED} ]; then`,
    '  printf \'HAS_ROOTFS_DIR=1\\n\';',
    'else',
    '  printf \'HAS_ROOTFS_DIR=0\\n\';',
    'fi;',
    'printf \'DAEMON_PIDS=%s\\n\' "$(pidof pockd 2>/dev/null || true)";',
    `printf 'APP_VERSION=%s\\n' "$(dumpsys package ${APP_PACKAGE} 2>/dev/null | sed -n 's/.*versionName=//p' | head -n 1)";`,
    `printf 'DAEMON_VERSION=%s\\n' "$(if [ -x ${DEVICE_PATHS.DAEMON} ]; then ${DEVICE_PATHS.DAEMON} --version 2>/dev/null | awk '{print $2}'; fi)"`,
  ].join(' ');
}

export function parseDeviceStateProbe(text) {
  const map = new Map();
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    const idx = rawLine.indexOf('=');
    if (idx <= 0) {
      continue;
    }
    map.set(rawLine.slice(0, idx).trim(), rawLine.slice(idx + 1).trim());
  }
  const hasRootfsImage = map.get('HAS_ROOTFS_IMG') === '1';
  const rawBytesStr = map.get('ROOTFS_IMG_BYTES') || '0';
  const rootfsImageBytes = /^\d+$/.test(rawBytesStr) ? Number.parseInt(rawBytesStr, 10) : 0;
  const hasRootfsDir = map.get('HAS_ROOTFS_DIR') === '1';
  const pidStr = (map.get('DAEMON_PIDS') || '').trim();
  const daemonPids = pidStr ? pidStr.split(/\s+/).filter((p) => /^\d+$/.test(p)).map((p) => Number.parseInt(p, 10)) : [];
  const installedAppVersion = (map.get('APP_VERSION') || '').trim();
  const installedDaemonVersion = (map.get('DAEMON_VERSION') || '').trim();
  return {
    hasRootfsImage,
    rootfsImageBytes,
    hasRootfsDir,
    daemonRunning: daemonPids.length > 0,
    daemonPids,
    installedAppVersion,
    installedDaemonVersion,
  };
}

export function buildPrepareDirsCommand() {
  return [
    `mkdir -p ${DEVICE_PATHS.STATE_DIR} ${DEVICE_PATHS.ROOTFS_DIR} ${DEVICE_PATHS.SHARED_HOST}`,
    `chown root:root ${DEVICE_PATHS.STATE_DIR}`,
    `chmod 0700 ${DEVICE_PATHS.STATE_DIR}`,
    `rm -rf /data/local/tmp/pockd-stage-* ${DEVICE_PATHS.STATE_DIR}/stage-*`,
    `{ chmod 0771 ${DEVICE_PATHS.ROOTFS_DIR} >/dev/null 2>&1 || true; }`,
    `{ chmod 0775 ${DEVICE_PATHS.SHARED_HOST} >/dev/null 2>&1 || true; }`,
    `{ chown media_rw:media_rw ${DEVICE_PATHS.SHARED_HOST} >/dev/null 2>&1 || true; }`,
  ].join(' && ');
}

export function buildMoveToRootStageCommand(tmpStagePath, rootStagePath, mode, owner = 'root:root') {
  const safeSrc = assertRemotePath(tmpStagePath);
  const safeDst = assertRemotePath(rootStagePath);
  if (typeof mode !== 'string' || !MODE_RE.test(mode)) {
    throw new ProtocolValidationError(`Invalid file mode "${String(mode)}"`, 'INVALID_MODE');
  }
  if (typeof owner !== 'string' || !OWNER_RE.test(owner)) {
    throw new ProtocolValidationError(`Invalid file owner "${String(owner)}"`, 'INVALID_OWNER');
  }
  const quotedSrc = escapeShellSingleQuoted(safeSrc);
  const quotedDst = escapeShellSingleQuoted(safeDst);
  return [
    `mv -f ${quotedSrc} ${quotedDst}`,
    `chown ${owner} ${quotedDst}`,
    `chmod ${mode} ${quotedDst}`,
  ].join(' && ');
}

export function buildInstallApkCommand(stagedApkPath = DEVICE_PATHS.STAGE_APK) {
  const safePath = assertRemotePath(stagedApkPath);
  const quoted = escapeShellSingleQuoted(safePath);
  return `pm install -r ${quoted} && rm -f ${quoted}`;
}

export function buildCleanupStagedPathCommand(remotePath) {
  const safePath = assertRemotePath(remotePath);
  if (!STAGE_PREFIXES.some((prefix) => safePath.startsWith(prefix))) {
    throw new ProtocolValidationError(
      `Refusing to remove non-staging path "${safePath}"`,
      'UNSAFE_CLEANUP_PATH',
    );
  }
  return `rm -f ${escapeShellSingleQuoted(safePath)}`;
}

export function buildWhitelistAppCommand() {
  return `dumpsys deviceidle whitelist +${APP_PACKAGE} >/dev/null 2>&1 || true`;
}

export function buildStopDaemonCommand() {
  return 'pkill -TERM -x pockd >/dev/null 2>&1 || true';
}

export function buildStopControlPayload(token) {
  const valid = assertToken(token);
  return `AUTH ${valid}\nSTOP\n`;
}

export function buildStopDaemonGracefulCommand() {
  return [
    'svc="$(getprop init.svc.pockd 2>/dev/null || true)"',
    'if [ "$svc" = "running" ] || [ "$svc" = "restarting" ]; then stop pockd >/dev/null 2>&1 || true; fi',
    'pkill -TERM -x pockd >/dev/null 2>&1 || true',
    'i=0; while [ "$i" -lt 30 ] && [ -n "$(pidof pockd 2>/dev/null || true)" ]; do sleep 0.5; i=$((i+1)); done',
    'if [ -n "$(pidof pockd 2>/dev/null || true)" ]; then pkill -9 -x pockd >/dev/null 2>&1 || true; sleep 0.5; fi',
  ].join('; ');
}

export function buildCheckRootfsUnmountedCommand() {
  return [
    `hit="$(grep -F '${DEVICE_PATHS.ROOTFS_IMAGE}' /proc/mounts /proc/self/mountinfo 2>/dev/null | head -n 1 || true)"`,
    'if [ -n "$hit" ]; then printf "BUSY=%s\\n" "$hit"; exit 0; fi',
    `hit="$(grep -F '${DEVICE_PATHS.ROOTFS_EXTRACTED}' /proc/mounts /proc/self/mountinfo 2>/dev/null | head -n 1 || true)"`,
    'if [ -n "$hit" ]; then printf "BUSY=%s\\n" "$hit"; exit 0; fi',
    `hit="$(grep -F '${DEVICE_PATHS.STATE_DIR}/root' /proc/mounts /proc/self/mountinfo 2>/dev/null | head -n 1 || true)"`,
    'if [ -n "$hit" ]; then printf "BUSY=%s\\n" "$hit"; exit 0; fi',
    `hit="$(grep -F '/data/misc/pockd/state/root' /proc/mounts /proc/self/mountinfo 2>/dev/null | head -n 1 || true)"`,
    'if [ -n "$hit" ]; then printf "BUSY=%s\\n" "$hit"; exit 0; fi',
    'for bf in /sys/block/loop*/loop/backing_file; do [ -r "$bf" ] || continue; val="$(cat "$bf" 2>/dev/null || true)"; case "$val" in ' +
      `*'${DEVICE_PATHS.ROOTFS_IMAGE}'*) printf "BUSY=%s=%s\\n" "$bf" "$val"; exit 0;; esac; done`,
    'printf "OK\\n"',
  ].join('; ');
}

export function parseCheckRootfsUnmountedOutput(text) {
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('BUSY=')) {
      return { ok: false, busy: line.slice(5).trim() || 'mounted' };
    }
    if (line === 'OK') {
      return { ok: true, busy: '' };
    }
  }
  return { ok: false, busy: 'unmount verification returned no status' };
}

export function buildVerifyFileSha256Command(remotePath) {
  const safePath = assertRemotePath(remotePath);
  return `sha256sum ${escapeShellSingleQuoted(safePath)} 2>/dev/null | awk '{print $1}'`;
}

export function parseFileSha256Output(text) {
  const candidate = String(text ?? '').trim().split(/\s+/)[0]?.toLowerCase() ?? '';
  return HEX_64_RE.test(candidate) ? candidate : '';
}

export function buildPromoteDaemonCommand(stagedPath = DEVICE_PATHS.STAGE_DAEMON) {
  const safeStaged = assertRemotePath(stagedPath);
  const quoted = escapeShellSingleQuoted(safeStaged);
  return [
    `chown root:root ${quoted}`,
    `chmod 0700 ${quoted}`,
    `mv -f ${quoted} ${DEVICE_PATHS.DAEMON}`,
    `{ restorecon ${DEVICE_PATHS.DAEMON} >/dev/null 2>&1 || true; }`,
  ].join(' && ');
}

export function buildPromoteRootfsCommand(stagedPath = DEVICE_PATHS.STAGE_ROOTFS_PART) {
  const safeStaged = assertRemotePath(stagedPath);
  const quoted = escapeShellSingleQuoted(safeStaged);
  return [
    `chown root:root ${quoted}`,
    `chmod 0600 ${quoted}`,
    `mv -f ${quoted} ${DEVICE_PATHS.ROOTFS_IMAGE}`,
    `{ restorecon ${DEVICE_PATHS.ROOTFS_IMAGE} >/dev/null 2>&1 || true; }`,
  ].join(' && ');
}

export function buildPromoteTokenCommand(stagedPath = DEVICE_PATHS.STAGE_TOKEN) {
  const safeStaged = assertRemotePath(stagedPath);
  const quoted = escapeShellSingleQuoted(safeStaged);
  return [
    `chown root:root ${quoted}`,
    `chmod 0600 ${quoted}`,
    `mv -f ${quoted} ${DEVICE_PATHS.TOKEN}`,
    `{ restorecon ${DEVICE_PATHS.TOKEN} >/dev/null 2>&1 || true; }`,
  ].join(' && ');
}

export function buildWriteTokenCommand(token) {
  const valid = assertToken(token);
  const tmp = `${DEVICE_PATHS.TOKEN}.tmp`;
  return [
    'umask 077',
    `printf '%s\\n' '${valid}' > ${tmp}`,
    `chown root:root ${tmp}`,
    `chmod 0600 ${tmp}`,
    `mv -f ${tmp} ${DEVICE_PATHS.TOKEN}`,
    `{ restorecon ${DEVICE_PATHS.TOKEN} >/dev/null 2>&1 || true; }`,
  ].join(' && ');
}

export function buildVerifyTokenCommand() {
  return `printf 'MODE=%s\\nTOKEN=%s\\n' "$(stat -c %a ${DEVICE_PATHS.TOKEN} 2>/dev/null || true)" "$(cat ${DEVICE_PATHS.TOKEN} 2>/dev/null || true)"`;
}

export function parseVerifyTokenOutput(text, expectedToken) {
  const validExpected = assertToken(expectedToken);
  const map = new Map();
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    const idx = rawLine.indexOf('=');
    if (idx <= 0) {
      continue;
    }
    map.set(rawLine.slice(0, idx).trim(), rawLine.slice(idx + 1).trim());
  }
  const mode = map.get('MODE') || '';
  const token = (map.get('TOKEN') || '').toLowerCase();
  if (mode !== '600') {
    return { ok: false, mode, tokenMatched: false, reason: `Expected mode 600, got ${mode || 'unknown'}` };
  }
  if (token !== validExpected) {
    return { ok: false, mode, tokenMatched: false, reason: 'Token read-back content mismatch' };
  }
  return { ok: true, mode, tokenMatched: true, reason: '' };
}

export function buildReadTokenCommand() {
  return `cat ${DEVICE_PATHS.TOKEN} 2>/dev/null || true`;
}

export function resolveRootfsLaunchArgs({ rootfsMode = 'keep', hasRootfsImage = false, hasRootfsDir = false } = {}) {
  if (rootfsMode === 'host-pty') {
    return {
      launchMode: 'host-pty',
      args: '--host-pty --host-shell /system/bin/sh',
    };
  }
  if (rootfsMode === 'install') {
    return {
      launchMode: 'rootfs-image',
      args: `--rootfs-image ${DEVICE_PATHS.ROOTFS_IMAGE} --auto-start`,
    };
  }
  if (rootfsMode === 'keep') {
    if (hasRootfsImage) {
      return {
        launchMode: 'rootfs-image',
        args: `--rootfs-image ${DEVICE_PATHS.ROOTFS_IMAGE} --auto-start`,
      };
    }
    if (hasRootfsDir) {
      return {
        launchMode: 'rootfs-dir',
        args: `--rootfs-dir ${DEVICE_PATHS.ROOTFS_EXTRACTED} --auto-start`,
      };
    }
    return {
      launchMode: 'host-pty',
      args: '--host-pty --host-shell /system/bin/sh',
    };
  }
  throw new ProtocolValidationError(`Unsupported rootfsMode "${String(rootfsMode)}"`, 'INVALID_ROOTFS_MODE');
}

export function assertLogMaxBytes(bytes) {
  let num = bytes;
  if (typeof bytes === 'string') {
    if (!/^[0-9]{1,12}$/.test(bytes)) {
      throw new ProtocolValidationError(`Invalid log size "${bytes}": must be an integer`, 'INVALID_LOG_MAX_BYTES');
    }
    num = Number.parseInt(bytes, 10);
  }
  if (!Number.isInteger(num) || num < LOG_MIN_BYTES || num > LOG_MAX_BYTES) {
    throw new ProtocolValidationError(
      `Invalid log size "${String(bytes)}": must be an integer ${LOG_MIN_BYTES}..${LOG_MAX_BYTES}`,
      'INVALID_LOG_MAX_BYTES',
    );
  }
  return num;
}

export function buildDaemonStartCommand({
  distro,
  port = DEFAULT_PORT,
  rootfsArgs,
  hasSetsid = true,
  hasLogFile = false,
  logMaxBytes = DEFAULT_LOG_MAX_BYTES,
}) {
  const validDistro = assertDistro(distro);
  const validPort = assertPort(port);
  if (typeof rootfsArgs !== 'string' || !ALLOWED_ROOTFS_ARGS.has(rootfsArgs)) {
    throw new ProtocolValidationError(`Disallowed rootfs launch arguments: "${String(rootfsArgs)}"`, 'INVALID_ROOTFS_ARGS');
  }
  const parts = [
    DEVICE_PATHS.DAEMON,
    `--tcp ${validPort}`,
    `--token-file ${DEVICE_PATHS.TOKEN}`,
    `--state-dir ${DEVICE_PATHS.STATE_DIR}`,
    `--shared-host ${DEVICE_PATHS.SHARED_HOST}`,
    `--shared-guest ${DEVICE_PATHS.SHARED_GUEST}`,
    `--distro ${validDistro}`,
    rootfsArgs,
  ];
  const redirect = `>>${DEVICE_PATHS.LOG} 2>&1`;
  if (hasLogFile) {
    const validBytes = assertLogMaxBytes(logMaxBytes);
    parts.push(`--log-file ${DEVICE_PATHS.LOG}`);
    parts.push(`--log-max-bytes ${validBytes}`);
  }
  const launcher = hasSetsid ? 'nohup setsid' : 'nohup';
  return `${launcher} ${parts.join(' ')} ${redirect} </dev/null &`;
}

export function buildCheckSetsidCommand() {
  return 'command -v setsid >/dev/null 2>&1 && echo YES || echo NO';
}

export function buildCheckLogFileCommand() {
  return `${DEVICE_PATHS.DAEMON} --help 2>&1 | grep -q -- --log-file && echo YES || echo NO`;
}

export function generateNonceHex(cryptoObj = globalThis.crypto) {
  return generateBearerTokenHex(cryptoObj);
}

export function buildAuthChallengeLine(clientNonce) {
  const valid = assertToken(clientNonce);
  return `AUTH_CHALLENGE ${valid}\n`;
}

export function parseAuthChallengeReply(text) {
  const rawLines = String(text ?? '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (rawLines.length < 1) {
    return {
      ok: false,
      serverNonce: '',
      serverProof: '',
      error: 'Empty CHALLENGE reply',
    };
  }
  const line = rawLines[0];
  const parts = line.split(/\s+/);
  if (parts.length !== 3 || parts[0] !== 'CHALLENGE') {
    return {
      ok: false,
      serverNonce: '',
      serverProof: '',
      error: `Expected CHALLENGE reply, got "${line}"`,
    };
  }
  const serverNonce = parts[1].toLowerCase();
  const serverProof = parts[2].toLowerCase();
  if (!HEX_64_RE.test(serverNonce) || !HEX_64_RE.test(serverProof)) {
    return {
      ok: false,
      serverNonce: '',
      serverProof: '',
      error: 'Malformed CHALLENGE nonce or proof',
    };
  }
  return {
    ok: true,
    serverNonce,
    serverProof,
    error: '',
  };
}

export function computeServerProofHex(token, clientNonce, serverNonce) {
  const validToken = assertToken(token);
  const validClient = assertToken(clientNonce);
  const validServer = assertToken(serverNonce);
  return hmacSha256Hex(validToken, `${SERVER_PROOF_LABEL}:${validClient}:${validServer}`);
}

export function computeClientProofHex(token, clientNonce, serverNonce) {
  const validToken = assertToken(token);
  const validClient = assertToken(clientNonce);
  const validServer = assertToken(serverNonce);
  return hmacSha256Hex(validToken, `${CLIENT_PROOF_LABEL}:${validClient}:${validServer}`);
}

export function verifyServerProof(token, clientNonce, serverNonce, serverProof) {
  if (typeof serverProof !== 'string') {
    return false;
  }
  const normalized = serverProof.trim().toLowerCase();
  if (!HEX_64_RE.test(normalized)) {
    return false;
  }
  const expected = computeServerProofHex(token, clientNonce, serverNonce);
  return constantTimeEqualHex(expected, normalized);
}

export function buildAuthProofLine(clientProof) {
  const valid = assertToken(clientProof);
  return `AUTH_PROOF ${valid}\n`;
}

export function buildControlHandshakePayload(token) {
  const valid = assertToken(token);
  return `AUTH ${valid}\nPING\nSTATUS\n`;
}

export function parseControlHandshakeResponse(text) {
  const rawLines = String(text ?? '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (rawLines.length < 2) {
    return {
      ok: false,
      status: null,
      rawLines,
      error: `Incomplete control handshake (${rawLines.length} line(s) received)`,
    };
  }
  if (rawLines[0] !== 'OK') {
    return {
      ok: false,
      status: null,
      rawLines,
      error: `AUTH failed: expected OK, got "${rawLines[0]}"`,
    };
  }
  if (rawLines[1] !== 'PONG') {
    return {
      ok: false,
      status: null,
      rawLines,
      error: `PING failed: expected PONG, got "${rawLines[1]}"`,
    };
  }
  if (rawLines.length < 3) {
    return {
      ok: false,
      status: null,
      rawLines,
      error: 'STATUS response missing after PONG',
    };
  }
  const statusLine = rawLines[2];
  if (!statusLine.startsWith('OK ')) {
    return {
      ok: false,
      status: null,
      rawLines,
      error: `STATUS failed: expected "OK <json>", got "${statusLine}"`,
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(statusLine.slice(3));
  } catch (err) {
    return {
      ok: false,
      status: null,
      rawLines,
      error: `Malformed STATUS JSON: ${err.message}`,
    };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      status: null,
      rawLines,
      error: 'STATUS payload must be a JSON object',
    };
  }
  return {
    ok: true,
    status: parsed,
    rawLines,
    error: '',
  };
}

export function buildPairBroadcastCommand(token = null) {
  if (token !== null && token !== undefined) {
    assertToken(token);
  }
  return `am broadcast --include-stopped-packages -a ${PAIR_ACTION} -n ${PAIR_RECEIVER} --es ${PAIR_EXTRA} "$(cat ${DEVICE_PATHS.TOKEN})"`;
}

export function parsePairBroadcastOutput(output) {
  const text = String(output ?? '');
  if (/SecurityException|Permission Denial/i.test(text)) {
    return {
      status: 'refused',
      message: 'Pairing broadcast was refused by Android; use the Copy Token fallback and paste it in the app Controls sheet.',
    };
  }
  if (/Broadcast completed/i.test(text)) {
    return {
      status: 'completed',
      message: 'Pairing broadcast completed cleanly without waking the display.',
    };
  }
  return {
    status: 'uncertain',
    message: 'Pairing broadcast returned no completion line; paste the token in Controls if the app stays unpaired.',
  };
}

export function buildDaemonLogTailCommand(lines = 20) {
  if (!Number.isInteger(lines) || lines < 1 || lines > 200) {
    throw new ProtocolValidationError('Log tail line count must be an integer 1..200', 'INVALID_LOG_LINES');
  }
  return `tail -n ${lines} ${DEVICE_PATHS.LOG} 2>/dev/null || true`;
}

export function generateBearerTokenHex(cryptoObj = globalThis.crypto) {
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new ProtocolValidationError('WebCrypto getRandomValues is unavailable', 'NO_CRYPTO');
  }
  const bytes = new Uint8Array(32);
  cryptoObj.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return assertToken(hex);
}

export function redactTokenInText(text, token = '') {
  let out = String(text ?? '');
  if (typeof token === 'string' && token.length >= 16) {
    out = out.split(token).join('<redacted-token>');
    out = out.split(token.toUpperCase()).join('<redacted-token>');
  }
  out = out.replace(/(AUTH\s+)[0-9a-fA-F]{64}/g, '$1<redacted-token>');
  out = out.replace(/(extra\.TOKEN\s+)[0-9a-fA-F]{64}/g, '$1<redacted-token>');
  out = out.replace(/(printf\s+'%s\\n'\s+')[0-9a-fA-F]{64}(')/g, '$1<redacted-token>$2');
  out = out.replace(/(TOKEN=)[0-9a-fA-F]{64}/g, '$1<redacted-token>');
  return out;
}
