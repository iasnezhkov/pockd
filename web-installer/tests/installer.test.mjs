// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

import {
  detectRootStrategy,
  runInstallation,
} from '../src/installer.mjs';
import {
  DEVICE_PATHS,
  computeClientProofHex,
  computeServerProofHex,
} from '../src/protocol.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

const ZSTD_MIXED_B64 = 'KLUv/QRoJQEAmABFWFQ0LVNVUEVSQkxPQ0stTVUEAPz/9pLizR9EAZb/e3AFecjUvw==';
const ZSTD_MIXED_RAW = Buffer.concat([
  Buffer.alloc(8192, 0x00),
  Buffer.from('EXT4-SUPERBLOCK-MOCK'.repeat(80)),
  Buffer.alloc(8192, 0x55),
]);

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function makeLocalBlob(name, buf) {
  const bytes = Buffer.isBuffer(buf) ? new Uint8Array(buf) : new Uint8Array(Buffer.from(buf));
  return {
    name,
    size: bytes.byteLength,
    slice(start = 0, end = bytes.byteLength) {
      const sub = bytes.subarray(start, end);
      return {
        size: sub.byteLength,
        async arrayBuffer() {
          return sub.buffer.slice(sub.byteOffset, sub.byteOffset + sub.byteLength);
        },
      };
    },
  };
}

function createMockAdbDevice({
  serial = 'POCKD-001',
  uid = '0',
  suDashC = false,
  suZero = false,
  rootServiceMode = 'restart',
  abi = 'arm64-v8a',
  dataFreeKb = 20 * 1024 * 1024,
  existingRootfsImg = false,
  existingRootfsBytes = 2 * 1024 * 1024 * 1024,
  existingRootfsDir = false,
  daemonRunning = false,
  existingToken = '',
  rootfsMounted = false,
  corruptDeviceShaFor = '',
  spoofServerProof = false,
  pingFailBeforeOk = 0,
  pairBroadcastReply = 'Broadcasting: Intent ...\nBroadcast completed: result=0\n',
  abortAfterSyncChunks = null,
} = {}) {
  const state = {
    uid,
    tokenContent: existingToken,
    tokenMode: existingToken ? '600' : '',
    files: new Map(),
    rootfsOriginalMarker: existingRootfsImg ? 'EXISTING-OWNER-CONTAINER' : null,
    daemonStarted: daemonRunning,
    daemonStartCmd: '',
    stopTcpSent: false,
    authProofSent: false,
    rawTokenSentOverTcp: false,
    shellLog: [],
    syncLog: [],
    rootServiceCalls: 0,
    tcpAttempts: 0,
    closed: false,
  };
  if (existingRootfsImg) {
    state.files.set(DEVICE_PATHS.ROOTFS_IMAGE, Buffer.from(state.rootfsOriginalMarker));
  }

  function unwrapRoot(cmd) {
    if (cmd.startsWith("su -c '") && cmd.endsWith("'")) {
      return cmd.slice(7, -1).replace(/'\\''/g, "'");
    }
    if (cmd.startsWith("su 0 sh -c '") && cmd.endsWith("'")) {
      return cmd.slice(12, -1).replace(/'\\''/g, "'");
    }
    return cmd;
  }

  function makeAdapter() {
    return {
      serial,
      state,
      async execShell(cmd) {
        state.shellLog.push(cmd);
        assert.equal(cmd.includes('am start'), false, `Unexpected am start in command: ${cmd}`);

        if (cmd === 'id -u') {
          return { stdout: `${state.uid}\n`, stderr: '', output: `${state.uid}\n`, exitCode: 0 };
        }
        if (cmd === "su -c 'id -u'") {
          return suDashC
            ? { stdout: '0\n', stderr: '', output: '0\n', exitCode: 0 }
            : { stdout: '', stderr: 'su not found\n', output: 'su not found\n', exitCode: 127 };
        }
        if (cmd === 'su 0 id -u') {
          return suZero
            ? { stdout: '0\n', stderr: '', output: '0\n', exitCode: 0 }
            : { stdout: '', stderr: 'su denied\n', output: 'su denied\n', exitCode: 1 };
        }

        const inner = unwrapRoot(cmd);

        if (inner.includes('getprop ro.product.cpu.abi')) {
          const out = [
            `ABI=${abi}`,
            `ABILIST=${abi}`,
            'MODEL=Pixel 8',
            'DEVICE=shiba',
            'MANUFACTURER=Google',
            'RELEASE=15',
            'SDK=35',
            'BUILD_TYPE=userdebug',
          ].join('\n');
          return { stdout: out, stderr: '', output: out, exitCode: 0 };
        }
        if (inner === 'df -k /data') {
          const out = `Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/block/dm-52 60000000 40000000 ${dataFreeKb} 66% /data\n`;
          return { stdout: out, stderr: '', output: out, exitCode: 0 };
        }
        if (inner.includes('HAS_ROOTFS_IMG')) {
          const hasImg = state.files.has(DEVICE_PATHS.ROOTFS_IMAGE) ? '1' : '0';
          const sz = state.files.has(DEVICE_PATHS.ROOTFS_IMAGE) ? String(existingRootfsBytes) : '0';
          const out = [
            `HAS_ROOTFS_IMG=${hasImg}`,
            `ROOTFS_IMG_BYTES=${sz}`,
            `HAS_ROOTFS_DIR=${existingRootfsDir ? '1' : '0'}`,
            `DAEMON_PIDS=${state.daemonStarted ? '7777' : ''}`,
          ].join('\n');
          return { stdout: out, stderr: '', output: out, exitCode: 0 };
        }
        if (inner.includes(`mv -f '${DEVICE_PATHS.STAGE_TOKEN}' ${DEVICE_PATHS.TOKEN}`)) {
          const staged = state.files.get(DEVICE_PATHS.STAGE_TOKEN);
          assert.ok(staged, 'Expected staged token file before promote');
          state.tokenContent = staged.toString('utf8').trim();
          state.tokenMode = '600';
          state.files.delete(DEVICE_PATHS.STAGE_TOKEN);
          return { stdout: '', stderr: '', output: '', exitCode: 0 };
        }
        if (inner.includes(`> ${DEVICE_PATHS.TOKEN}`)) {
          const match = /printf '%s\\n' '([0-9a-f]{64})'/.exec(inner);
          assert.ok(match, `Could not extract token write from ${inner}`);
          state.tokenContent = match[1];
          state.tokenMode = '600';
          return { stdout: '', stderr: '', output: '', exitCode: 0 };
        }
        if (inner.includes('/proc/mounts') && inner.includes('backing_file')) {
          const out = rootfsMounted ? `BUSY=/dev/block/loop0 ${DEVICE_PATHS.ROOTFS_IMAGE}\n` : 'OK\n';
          return { stdout: out, stderr: '', output: out, exitCode: 0 };
        }
        if (inner.includes('pkill -TERM -x pockd')) {
          state.daemonStarted = false;
          return { stdout: '', stderr: '', output: '', exitCode: 0 };
        }
        if (inner.startsWith('sha256sum ')) {
          const match = /sha256sum '([^']+)'/.exec(inner);
          assert.ok(match, `Could not parse sha256sum path from ${inner}`);
          const targetPath = match[1];
          const data = state.files.get(targetPath);
          if (!data) {
            return { stdout: '', stderr: 'No such file', output: 'No such file', exitCode: 1 };
          }
          const digest = corruptDeviceShaFor === targetPath ? '0'.repeat(64) : sha256Hex(data);
          return { stdout: `${digest}\n`, stderr: '', output: `${digest}\n`, exitCode: 0 };
        }
        if (inner.startsWith('pm install -r ')) {
          state.files.delete(DEVICE_PATHS.STAGE_APK);
          return { stdout: 'Success\n', stderr: '', output: 'Success\n', exitCode: 0 };
        }
        if (inner.startsWith('rm -f ')) {
          const match = /rm -f '([^']+)'/.exec(inner);
          if (match) {
            state.files.delete(match[1]);
          }
          return { stdout: '', stderr: '', output: '', exitCode: 0 };
        }
        if (inner.includes(`mv -f '${DEVICE_PATHS.STAGE_ROOTFS_PART}' '${DEVICE_PATHS.ROOT_STAGE_ROOTFS_PART}'`)) {
          const staged = state.files.get(DEVICE_PATHS.STAGE_ROOTFS_PART);
          assert.ok(staged, 'Expected tmp staged rootfs .part file before root stage move');
          state.files.set(DEVICE_PATHS.ROOT_STAGE_ROOTFS_PART, staged);
          state.files.delete(DEVICE_PATHS.STAGE_ROOTFS_PART);
          return { stdout: '', stderr: '', output: '', exitCode: 0 };
        }
        if (inner.includes(`mv -f '${DEVICE_PATHS.STAGE_DAEMON}' '${DEVICE_PATHS.ROOT_STAGE_DAEMON}'`)) {
          const staged = state.files.get(DEVICE_PATHS.STAGE_DAEMON);
          assert.ok(staged, 'Expected tmp staged daemon file before root stage move');
          state.files.set(DEVICE_PATHS.ROOT_STAGE_DAEMON, staged);
          state.files.delete(DEVICE_PATHS.STAGE_DAEMON);
          return { stdout: '', stderr: '', output: '', exitCode: 0 };
        }
        if (inner.includes(`mv -f '${DEVICE_PATHS.ROOT_STAGE_ROOTFS_PART}' ${DEVICE_PATHS.ROOTFS_IMAGE}`)) {
          const staged = state.files.get(DEVICE_PATHS.ROOT_STAGE_ROOTFS_PART);
          assert.ok(staged, 'Expected root-staged rootfs .part file before promote');
          state.files.set(DEVICE_PATHS.ROOTFS_IMAGE, staged);
          state.files.delete(DEVICE_PATHS.ROOT_STAGE_ROOTFS_PART);
          return { stdout: '', stderr: '', output: '', exitCode: 0 };
        }
        if (inner.includes(`mv -f '${DEVICE_PATHS.ROOT_STAGE_DAEMON}' ${DEVICE_PATHS.DAEMON}`)) {
          const staged = state.files.get(DEVICE_PATHS.ROOT_STAGE_DAEMON);
          assert.ok(staged, 'Expected root-staged daemon file before promote');
          state.files.set(DEVICE_PATHS.DAEMON, staged);
          state.files.delete(DEVICE_PATHS.ROOT_STAGE_DAEMON);
          return { stdout: '', stderr: '', output: '', exitCode: 0 };
        }
        if (inner.includes('MODE=%s')) {
          const out = `MODE=${state.tokenMode}\nTOKEN=${state.tokenContent}\n`;
          return { stdout: out, stderr: '', output: out, exitCode: 0 };
        }
        if (inner.startsWith(`cat ${DEVICE_PATHS.TOKEN}`)) {
          return { stdout: `${state.tokenContent}\n`, stderr: '', output: `${state.tokenContent}\n`, exitCode: 0 };
        }
        if (inner.includes('command -v setsid')) {
          return { stdout: 'YES\n', stderr: '', output: 'YES\n', exitCode: 0 };
        }
        if (inner.includes(DEVICE_PATHS.DAEMON) && inner.includes('--tcp ')) {
          state.daemonStarted = true;
          state.daemonStartCmd = inner;
          return { stdout: '', stderr: '', output: '', exitCode: 0 };
        }
        if (inner.startsWith('am broadcast ')) {
          return { stdout: pairBroadcastReply, stderr: '', output: pairBroadcastReply, exitCode: 0 };
        }
        return { stdout: '', stderr: '', output: '', exitCode: 0 };
      },
      async syncPushStream(remotePath, readableStream, { signal, onProgress } = {}) {
        state.syncLog.push(remotePath);
        const chunks = [];
        let written = 0;
        let chunkIdx = 0;
        const reader = readableStream.getReader();
        try {
          while (true) {
            if (signal?.aborted) {
              const err = new Error('Transfer cancelled');
              err.name = 'AbortError';
              throw err;
            }
            const { done, value } = await reader.read();
            if (done) {
              break;
            }
            chunks.push(Buffer.from(value));
            written += value.byteLength;
            state.files.set(remotePath, Buffer.concat(chunks));
            if (onProgress) {
              onProgress(written);
            }
            chunkIdx += 1;
            if (abortAfterSyncChunks && remotePath === DEVICE_PATHS.STAGE_ROOTFS_PART && chunkIdx >= abortAfterSyncChunks.chunks) {
              abortAfterSyncChunks.controller.abort();
            }
          }
        } finally {
          reader.releaseLock();
        }
        return { bytesWritten: written };
      },
      async openTcpSocket() {
        state.tcpAttempts += 1;
        if (state.tcpAttempts <= pingFailBeforeOk) {
          throw new Error('connection refused');
        }
        const serverNonce = crypto.randomBytes(32).toString('hex');
        let clientNonce = '';
        let lastWrite = '';
        return {
          async writeText(text) {
            if (state.tokenContent && text.includes(state.tokenContent)) {
              state.rawTokenSentOverTcp = true;
            }
            lastWrite = text;
          },
          async readUntilLines() {
            const chalMatch = /^AUTH_CHALLENGE ([0-9a-f]{64})\n$/.exec(lastWrite);
            if (chalMatch) {
              clientNonce = chalMatch[1];
              const serverProof = spoofServerProof
                ? '0'.repeat(64)
                : computeServerProofHex(state.tokenContent, clientNonce, serverNonce);
              return `CHALLENGE ${serverNonce} ${serverProof}\n`;
            }
            if (!clientNonce) {
              return 'ERR unauthorized\n';
            }
            const expectedClientProof = computeClientProofHex(state.tokenContent, clientNonce, serverNonce);
            if (lastWrite.startsWith('AUTH_PROOF ')) {
              state.authProofSent = true;
            }
            if (lastWrite === `AUTH_PROOF ${expectedClientProof}\nSTOP\n`) {
              state.stopTcpSent = true;
              return 'OK\nOK stopping\n';
            }
            if (lastWrite === `AUTH_PROOF ${expectedClientProof}\nPING\nSTATUS\n`) {
              const isHostPty = state.daemonStartCmd.includes('--host-pty');
              const distroMatch = /--distro\s+(debian|alpine)/.exec(state.daemonStartCmd);
              const distro = distroMatch ? distroMatch[1] : 'debian';
              const statusObj = {
                state: isHostPty ? 'host-pty' : 'running',
                distro,
                rootfs: isHostPty ? '' : DEVICE_PATHS.ROOTFS_IMAGE,
                keep_awake: false,
                sessions: [],
                pid: 8192,
                uptime_sec: 1,
              };
              return `OK\nPONG\nOK ${JSON.stringify(statusObj)}\n`;
            }
            return 'ERR unauthorized\n';
          },
          async close() {},
        };
      },
      async requestRootService() {
        state.rootServiceCalls += 1;
        if (rootServiceMode === 'restart') {
          state.uid = '0';
          return { disconnected: true, message: 'restarting adbd as root' };
        }
        if (rootServiceMode === 'production') {
          return { disconnected: false, message: 'adbd cannot run as root in production builds' };
        }
        return { disconnected: false, message: '' };
      },
      async close() {
        state.closed = true;
      },
    };
  }

  return makeAdapter();
}

test('root strategy state machine probes uid 0 -> su -c -> su 0 -> root: reconnect -> clear NO_ROOT error', async () => {
  const alreadyRoot = createMockAdbDevice({ uid: '0' });
  const r0 = await detectRootStrategy(alreadyRoot);
  assert.equal(r0.mode, 'adb-root');
  assert.equal(r0.reconnected, false);
  assert.equal(alreadyRoot.state.rootServiceCalls, 0);

  const magisk = createMockAdbDevice({ uid: '2000', suDashC: true });
  const r1 = await detectRootStrategy(magisk);
  assert.equal(r1.mode, 'su-dash-c');
  assert.equal(r1.reconnected, false);
  assert.equal(magisk.state.rootServiceCalls, 0);

  const suZeroDev = createMockAdbDevice({ uid: '2000', suDashC: false, suZero: true });
  const r2 = await detectRootStrategy(suZeroDev);
  assert.equal(r2.mode, 'su-zero');
  assert.equal(suZeroDev.state.rootServiceCalls, 0);

  const userdebug = createMockAdbDevice({ serial: 'POCKD-XYZ', uid: '2000', suDashC: false, suZero: false, rootServiceMode: 'restart' });
  let reconnectedSerial = '';
  const r3 = await detectRootStrategy(userdebug, {
    async reconnect({ serial }) {
      reconnectedSerial = serial;
      return userdebug;
    },
  });
  assert.equal(r3.mode, 'adb-root');
  assert.equal(r3.reconnected, true);
  assert.equal(reconnectedSerial, 'POCKD-XYZ');
  assert.equal(userdebug.state.rootServiceCalls, 1);

  const nonRoot = createMockAdbDevice({ uid: '2000', suDashC: false, suZero: false, rootServiceMode: 'production' });
  await assert.rejects(
    detectRootStrategy(nonRoot),
    (err) => err.code === 'NO_ROOT' && /Rooted debugging/.test(err.message) && /Magisk/.test(err.message),
  );
});

test('E2E Flow A: adb-root install with root: reconnect, gzip rootfs, retry PING, and PairTokenReceiver', async () => {
  const apkBytes = Buffer.from('PK-pockd-apk-bytes');
  const daemonBytes = Buffer.from('\x7fELF-pockd-arm64');
  const rawRootfs = Buffer.concat([Buffer.alloc(16384, 0x00), Buffer.from('DEBIAN-13-ROOTFS')]);
  const gzRootfs = zlib.gzipSync(rawRootfs);

  const adb = createMockAdbDevice({
    serial: 'POCKD-42',
    uid: '2000',
    suDashC: false,
    rootServiceMode: 'restart',
    pingFailBeforeOk: 2,
  });

  const logs = [];
  const steps = new Map();
  const res = await runInstallation({
    adb,
    reconnect: async ({ serial }) => {
      assert.equal(serial, 'POCKD-42');
      return adb;
    },
    distro: 'debian',
    port: 47351,
    rootfsMode: 'install',
    startupDelayMs: 0,
    verifyRetryDelayMs: 0,
    artifacts: {
      apk: {
        kind: 'local',
        file: makeLocalBlob('pockd.apk', apkBytes),
        filename: 'pockd.apk',
        rawBytes: apkBytes.length,
        expectedSha256: sha256Hex(apkBytes),
        compression: 'none',
      },
      daemon: {
        kind: 'local',
        file: makeLocalBlob('pockd-arm64', daemonBytes),
        filename: 'pockd-arm64',
        rawBytes: daemonBytes.length,
        expectedSha256: sha256Hex(daemonBytes),
        compression: 'none',
      },
      rootfs: {
        kind: 'local',
        file: makeLocalBlob('rootfs-debian-arm64.img.gz', gzRootfs),
        filename: 'rootfs-debian-arm64.img.gz',
        rawBytes: rawRootfs.length,
        expectedSha256: sha256Hex(gzRootfs),
        compression: 'gzip',
      },
    },
    onStep({ id, status }) {
      steps.set(id, status);
    },
    onLog(line) {
      logs.push(line);
    },
  });

  assert.equal(res.rootMode, 'adb-root');
  assert.equal(res.launchMode, 'rootfs-image');
  assert.equal(res.status.state, 'running');
  assert.equal(res.status.distro, 'debian');
  assert.equal(res.pairing.status, 'completed');
  assert.equal(adb.state.tcpAttempts, 3);
  assert.equal(adb.state.files.get(DEVICE_PATHS.ROOTFS_IMAGE).equals(rawRootfs), true);
  assert.equal(adb.state.files.get(DEVICE_PATHS.DAEMON).equals(daemonBytes), true);
  assert.equal(adb.state.files.has(DEVICE_PATHS.STAGE_ROOTFS_PART), false);
  assert.equal(adb.state.files.has(DEVICE_PATHS.ROOT_STAGE_ROOTFS_PART), false);
  assert.equal(adb.state.rawTokenSentOverTcp, false);
  assert.equal(steps.get('pair'), 'done');
  for (const line of logs) {
    assert.equal(line.includes(res.token), false, 'Bearer token must never appear in diagnostic logs');
  }
});

test('E2E Flow B: su -c install (Magisk/KernelSU, zero USB reset) with zstd rootfs', async () => {
  const apkBytes = Buffer.from('PK-apk');
  const daemonBytes = Buffer.from('\x7fELF-daemon');
  const zstRootfs = Buffer.from(ZSTD_MIXED_B64, 'base64');

  const adb = createMockAdbDevice({
    uid: '2000',
    suDashC: true,
  });

  const res = await runInstallation({
    adb,
    distro: 'alpine',
    rootfsMode: 'install',
    startupDelayMs: 0,
    verifyRetryDelayMs: 0,
    artifacts: {
      apk: {
        kind: 'local',
        file: makeLocalBlob('pockd.apk', apkBytes),
        filename: 'pockd.apk',
        rawBytes: apkBytes.length,
        expectedSha256: sha256Hex(apkBytes),
        compression: 'none',
      },
      daemon: {
        kind: 'local',
        file: makeLocalBlob('pockd-arm64', daemonBytes),
        filename: 'pockd-arm64',
        rawBytes: daemonBytes.length,
        expectedSha256: sha256Hex(daemonBytes),
        compression: 'none',
      },
      rootfs: {
        kind: 'local',
        file: makeLocalBlob('rootfs-alpine-arm64.img.zst', zstRootfs),
        filename: 'rootfs-alpine-arm64.img.zst',
        rawBytes: ZSTD_MIXED_RAW.length,
        expectedSha256: sha256Hex(zstRootfs),
        compression: 'zstd',
      },
    },
  });

  assert.equal(res.rootMode, 'su-dash-c');
  assert.equal(adb.state.rootServiceCalls, 0);
  assert.equal(adb.state.files.get(DEVICE_PATHS.ROOTFS_IMAGE).equals(ZSTD_MIXED_RAW), true);
  assert.ok(adb.state.shellLog.some((c) => c.startsWith("su -c '") && c.includes('am broadcast')));
  assert.equal(res.status.distro, 'alpine');
});

test('E2E Flow C: keep-existing-rootfs preserves /data/misc/pockd/rootfs.img untouched', async () => {
  const daemonBytes = Buffer.from('\x7fELF-daemon');
  const adb = createMockAdbDevice({
    uid: '0',
    existingRootfsImg: true,
    existingRootfsBytes: 3 * 1024 * 1024 * 1024,
  });

  const res = await runInstallation({
    adb,
    distro: 'debian',
    rootfsMode: 'keep',
    skipApp: true,
    startupDelayMs: 0,
    verifyRetryDelayMs: 0,
    artifacts: {
      daemon: {
        kind: 'local',
        file: makeLocalBlob('pockd-arm64', daemonBytes),
        filename: 'pockd-arm64',
        rawBytes: daemonBytes.length,
        expectedSha256: sha256Hex(daemonBytes),
        compression: 'none',
      },
    },
  });

  assert.equal(res.launchMode, 'rootfs-image');
  assert.equal(adb.state.syncLog.includes(DEVICE_PATHS.STAGE_ROOTFS_PART), false);
  assert.equal(adb.state.files.get(DEVICE_PATHS.ROOTFS_IMAGE).toString('utf8'), 'EXISTING-OWNER-CONTAINER');
  assert.ok(adb.state.daemonStartCmd.includes('--rootfs-image /data/misc/pockd/rootfs.img --auto-start'));
});

test('E2E Flow D: host-pty mode launches --host-pty while preserving any existing rootfs.img', async () => {
  const daemonBytes = Buffer.from('\x7fELF-daemon');
  const adb = createMockAdbDevice({
    uid: '0',
    existingRootfsImg: true,
  });

  const res = await runInstallation({
    adb,
    distro: 'debian',
    rootfsMode: 'host-pty',
    skipApp: true,
    startupDelayMs: 0,
    verifyRetryDelayMs: 0,
    artifacts: {
      daemon: {
        kind: 'local',
        file: makeLocalBlob('pockd-arm64', daemonBytes),
        filename: 'pockd-arm64',
        rawBytes: daemonBytes.length,
        expectedSha256: sha256Hex(daemonBytes),
        compression: 'none',
      },
    },
  });

  assert.equal(res.launchMode, 'host-pty');
  assert.equal(res.status.state, 'host-pty');
  assert.ok(adb.state.daemonStartCmd.includes('--host-pty --host-shell /system/bin/sh'));
  assert.equal(adb.state.files.get(DEVICE_PATHS.ROOTFS_IMAGE).toString('utf8'), 'EXISTING-OWNER-CONTAINER');
});

test('E2E Flow E: cancel mid-upload aborts stream, removes .part file, and leaves existing rootfs.img intact', async () => {
  const controller = new AbortController();
  const bigRaw = Buffer.alloc(600 * 1024, 0x42);
  const daemonBytes = Buffer.from('\x7fELF-daemon');
  const adb = createMockAdbDevice({
    uid: '0',
    existingRootfsImg: true,
    abortAfterSyncChunks: { chunks: 1, controller },
  });

  await assert.rejects(
    runInstallation({
      adb,
      distro: 'debian',
      rootfsMode: 'install',
      skipApp: true,
      signal: controller.signal,
      startupDelayMs: 0,
      verifyRetryDelayMs: 0,
      artifacts: {
        daemon: {
          kind: 'local',
          file: makeLocalBlob('pockd-arm64', daemonBytes),
          filename: 'pockd-arm64',
          rawBytes: daemonBytes.length,
          expectedSha256: sha256Hex(daemonBytes),
          compression: 'none',
        },
        rootfs: {
          kind: 'local',
          file: makeLocalBlob('rootfs-debian-arm64.img', bigRaw),
          filename: 'rootfs-debian-arm64.img',
          rawBytes: bigRaw.length,
          expectedSha256: sha256Hex(bigRaw),
          compression: 'none',
        },
      },
    }),
    (err) => err.name === 'AbortError',
  );

  assert.equal(adb.state.files.has(DEVICE_PATHS.STAGE_ROOTFS_PART), false);
  assert.equal(adb.state.files.get(DEVICE_PATHS.ROOTFS_IMAGE).toString('utf8'), 'EXISTING-OWNER-CONTAINER');
  assert.ok(adb.state.shellLog.some((c) => c.includes("rm -f '/data/local/tmp/pockd-stage-rootfs.img.part'")));
});

test('E2E Flow F: SHA-256 mismatch aborts before promote, cleans .part, and preserves existing rootfs.img', async () => {
  const rawRootfs = Buffer.from('tampered-rootfs-bytes');
  const daemonBytes = Buffer.from('\x7fELF-daemon');
  const adb = createMockAdbDevice({
    uid: '0',
    existingRootfsImg: true,
  });

  await assert.rejects(
    runInstallation({
      adb,
      distro: 'debian',
      rootfsMode: 'install',
      skipApp: true,
      startupDelayMs: 0,
      verifyRetryDelayMs: 0,
      artifacts: {
        daemon: {
          kind: 'local',
          file: makeLocalBlob('pockd-arm64', daemonBytes),
          filename: 'pockd-arm64',
          rawBytes: daemonBytes.length,
          expectedSha256: sha256Hex(daemonBytes),
          compression: 'none',
        },
        rootfs: {
          kind: 'local',
          file: makeLocalBlob('rootfs-debian-arm64.img', rawRootfs),
          filename: 'rootfs-debian-arm64.img',
          rawBytes: rawRootfs.length,
          expectedSha256: '0'.repeat(64),
          compression: 'none',
        },
      },
    }),
    (err) => err.code === 'SHA256_MISMATCH',
  );

  assert.equal(adb.state.files.has(DEVICE_PATHS.STAGE_ROOTFS_PART), false);
  assert.equal(adb.state.files.get(DEVICE_PATHS.ROOTFS_IMAGE).toString('utf8'), 'EXISTING-OWNER-CONTAINER');
});

test('E2E Flow G & H: insufficient /data space blocks before upload; skip-app + skip-daemon reuses existing token', async () => {
  const smallDataAdb = createMockAdbDevice({
    uid: '0',
    dataFreeKb: 1024 * 1024,
  });
  await assert.rejects(
    runInstallation({
      adb: smallDataAdb,
      distro: 'debian',
      rootfsMode: 'install',
      skipApp: true,
      skipDaemon: true,
      artifacts: {
        rootfs: {
          kind: 'local',
          file: makeLocalBlob('rootfs-debian-arm64.img', Buffer.alloc(1024)),
          filename: 'rootfs-debian-arm64.img',
          rawBytes: 2 * 1024 * 1024 * 1024,
          compression: 'none',
        },
      },
    }),
    (err) => err.code === 'NO_SPACE',
  );
  assert.equal(smallDataAdb.state.syncLog.length, 0);

  const existingTightAdb = createMockAdbDevice({
    uid: '0',
    dataFreeKb: 2200 * 1024,
    existingRootfsImg: true,
    existingRootfsBytes: 2 * 1024 * 1024 * 1024,
  });
  await assert.rejects(
    runInstallation({
      adb: existingTightAdb,
      distro: 'debian',
      rootfsMode: 'install',
      skipApp: true,
      skipDaemon: true,
      artifacts: {
        rootfs: {
          kind: 'local',
          file: makeLocalBlob('rootfs-debian-arm64.img', Buffer.alloc(1024)),
          filename: 'rootfs-debian-arm64.img',
          rawBytes: 2 * 1024 * 1024 * 1024,
          compression: 'none',
        },
      },
    }),
    (err) => err.code === 'NO_SPACE',
  );
  assert.equal(existingTightAdb.state.syncLog.length, 0);

  const runningMountedAdb = createMockAdbDevice({
    uid: '0',
    existingRootfsImg: true,
    daemonRunning: true,
    existingToken: 'b2c3d4e5'.repeat(8),
    rootfsMounted: true,
  });
  await assert.rejects(
    runInstallation({
      adb: runningMountedAdb,
      distro: 'debian',
      rootfsMode: 'install',
      skipApp: true,
      startupDelayMs: 0,
      verifyRetryDelayMs: 0,
      artifacts: {
        daemon: {
          kind: 'local',
          file: makeLocalBlob('pockd-arm64', Buffer.from('\x7fELF-daemon')),
          filename: 'pockd-arm64',
          rawBytes: 11,
          compression: 'none',
        },
        rootfs: {
          kind: 'local',
          file: makeLocalBlob('rootfs-debian-arm64.img', Buffer.from('NEW-ROOTFS')),
          filename: 'rootfs-debian-arm64.img',
          rawBytes: 10,
          compression: 'none',
        },
      },
    }),
    (err) => err.code === 'ROOTFS_STILL_MOUNTED',
  );
  assert.equal(runningMountedAdb.state.stopTcpSent, true);
  assert.equal(runningMountedAdb.state.files.get(DEVICE_PATHS.ROOTFS_IMAGE).toString('utf8'), 'EXISTING-OWNER-CONTAINER');

  const corruptShaAdb = createMockAdbDevice({
    uid: '0',
    existingRootfsImg: true,
    corruptDeviceShaFor: DEVICE_PATHS.ROOT_STAGE_ROOTFS_PART,
  });
  await assert.rejects(
    runInstallation({
      adb: corruptShaAdb,
      distro: 'debian',
      rootfsMode: 'install',
      skipApp: true,
      startupDelayMs: 0,
      verifyRetryDelayMs: 0,
      artifacts: {
        daemon: {
          kind: 'local',
          file: makeLocalBlob('pockd-arm64', Buffer.from('\x7fELF-daemon')),
          filename: 'pockd-arm64',
          rawBytes: 11,
          compression: 'none',
        },
        rootfs: {
          kind: 'local',
          file: makeLocalBlob('rootfs-debian-arm64.img', Buffer.from('NEW-ROOTFS')),
          filename: 'rootfs-debian-arm64.img',
          rawBytes: 10,
          compression: 'none',
        },
      },
    }),
    (err) => err.code === 'DEVICE_SHA256_MISMATCH',
  );
  assert.equal(corruptShaAdb.state.files.has(DEVICE_PATHS.STAGE_ROOTFS_PART), false);
  assert.equal(corruptShaAdb.state.files.has(DEVICE_PATHS.ROOT_STAGE_ROOTFS_PART), false);
  assert.equal(corruptShaAdb.state.files.get(DEVICE_PATHS.ROOTFS_IMAGE).toString('utf8'), 'EXISTING-OWNER-CONTAINER');

  const spoofedAdb = createMockAdbDevice({
    uid: '0',
    existingRootfsImg: true,
    daemonRunning: true,
    existingToken: 'd4e5f607'.repeat(8),
    spoofServerProof: true,
  });
  await assert.rejects(
    runInstallation({
      adb: spoofedAdb,
      distro: 'debian',
      rootfsMode: 'keep',
      skipApp: true,
      skipDaemon: true,
      startupDelayMs: 0,
      verifyRetryDelayMs: 0,
    }),
    (err) => err.code === 'SERVER_PROOF_MISMATCH',
  );
  assert.equal(spoofedAdb.state.authProofSent, false);
  assert.equal(spoofedAdb.state.rawTokenSentOverTcp, false);

  const conflictAdb = createMockAdbDevice({
    uid: '0',
    existingRootfsImg: true,
    daemonRunning: true,
    existingToken: 'c3d4e5f6'.repeat(8),
  });
  await assert.rejects(
    runInstallation({
      adb: conflictAdb,
      distro: 'debian',
      rootfsMode: 'install',
      skipApp: true,
      noRestart: true,
      artifacts: {
        rootfs: {
          kind: 'local',
          file: makeLocalBlob('rootfs-debian-arm64.img', Buffer.from('NEW-ROOTFS')),
          filename: 'rootfs-debian-arm64.img',
          rawBytes: 10,
          compression: 'none',
        },
      },
    }),
    (err) => err.code === 'CONFLICTING_OPTIONS',
  );

  const existingToken = 'a1b2c3d4'.repeat(8);
  const runningAdb = createMockAdbDevice({
    uid: '0',
    existingRootfsImg: true,
    daemonRunning: true,
    existingToken,
  });
  const reused = await runInstallation({
    adb: runningAdb,
    distro: 'debian',
    rootfsMode: 'keep',
    skipApp: true,
    skipDaemon: true,
    startupDelayMs: 0,
    verifyRetryDelayMs: 0,
  });
  assert.equal(reused.token, existingToken);
  assert.equal(runningAdb.state.syncLog.length, 0);
  assert.equal(reused.pairing.status, 'completed');
});

test('static hygiene: strict CSP HTML, zero innerHTML, zero am start across all web-installer sources', async () => {
  const html = await fs.readFile(path.join(ROOT, 'index.html'), 'utf8');
  assert.equal(/<script(?![^>]*src=)/i.test(html), false, 'index.html must not contain inline scripts');
  assert.equal(/<style\b/i.test(html), false, 'index.html must not contain inline <style> blocks');
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, 'index.html must not contain inline event handlers');
  assert.equal(/<!--/.test(html), false, 'index.html must not contain HTML comments');
  assert.equal(/https?:\/\/(?!(?:raw\.githubusercontent\.com\/iasnezhkov\/pockd|github\.com\/iasnezhkov\/pockd|dl\.nonbiri\.dev\/pockd))/i.test(html), false);

  const srcDir = path.join(ROOT, 'src');
  for (const name of await fs.readdir(srcDir)) {
    if (!name.endsWith('.mjs')) {
      continue;
    }
    const content = await fs.readFile(path.join(srcDir, name), 'utf8');
    assert.equal(content.includes('innerHTML'), false, `${name} must not use innerHTML`);
    assert.equal(/\bam start\b/.test(content), false, `${name} must never invoke am start`);
  }
});

test('remote daemon install enforces WebCrypto Ed25519 daemon_sig verification before promotion', async () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const pubHex = spkiDer.subarray(spkiDer.length - 32).toString('hex');

  const daemonBytes = Buffer.from('\x7fELF-remote-arm64-daemon');
  const daemonSha = sha256Hex(daemonBytes);
  const payload = [
    'pockd-daemon-update-v1',
    'version=0.5.0',
    'arch=arm64',
    `size=${daemonBytes.length}`,
    `sha256=${daemonSha}`,
    '',
  ].join('\n');
  const sigHex = crypto.sign(null, Buffer.from(payload, 'ascii'), privateKey).toString('hex');
  const validSigBytes = Buffer.from(`${payload}sig=${sigHex}\n`, 'ascii');
  const badSigBytes = Buffer.from(`${payload}sig=${'0'.repeat(128)}\n`, 'ascii');

  const daemonUrl = 'https://dl.nonbiri.dev/pockd/v0.5.0/pockd-arm64';
  const sigUrl = 'https://dl.nonbiri.dev/pockd/v0.5.0/pockd-arm64.sig';

  function makeResponse(buf) {
    return {
      ok: true,
      status: 200,
      body: new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array(buf));
          controller.close();
        },
      }),
      async arrayBuffer() {
        return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
      },
    };
  }

  const missingSigAdb = createMockAdbDevice({ uid: '0' });
  await assert.rejects(
    runInstallation({
      adb: missingSigAdb,
      distro: 'debian',
      rootfsMode: 'host-pty',
      skipApp: true,
      startupDelayMs: 0,
      verifyRetryDelayMs: 0,
      artifacts: {
        daemon: {
          kind: 'remote',
          url: daemonUrl,
          filename: 'pockd-arm64',
          rawBytes: daemonBytes.length,
          expectedSha256: daemonSha,
          compression: 'none',
        },
      },
    }),
    (err) => err.code === 'MISSING_DAEMON_SIG',
  );
  assert.equal(missingSigAdb.state.syncLog.length, 0);

  const badSigAdb = createMockAdbDevice({ uid: '0' });
  await assert.rejects(
    runInstallation({
      adb: badSigAdb,
      distro: 'debian',
      rootfsMode: 'host-pty',
      skipApp: true,
      startupDelayMs: 0,
      verifyRetryDelayMs: 0,
      releasePubkeyHex: pubHex,
      fetchImpl: async (url) => {
        if (url === daemonUrl) return makeResponse(daemonBytes);
        if (url === sigUrl) return makeResponse(badSigBytes);
        return { ok: false, status: 404 };
      },
      artifacts: {
        daemon: {
          kind: 'remote',
          url: daemonUrl,
          filename: 'pockd-arm64',
          rawBytes: daemonBytes.length,
          expectedSha256: daemonSha,
          compression: 'none',
          daemonSig: {
            url: sigUrl,
            filename: 'pockd-arm64.sig',
            sha256: sha256Hex(badSigBytes),
            rawBytes: badSigBytes.length,
          },
        },
      },
    }),
    (err) => err.code === 'DAEMON_SIGNATURE_INVALID',
  );
  assert.equal(badSigAdb.state.files.has(DEVICE_PATHS.DAEMON), false);
  assert.equal(badSigAdb.state.files.has(DEVICE_PATHS.ROOT_STAGE_DAEMON), false);

  const okAdb = createMockAdbDevice({ uid: '0' });
  const res = await runInstallation({
    adb: okAdb,
    distro: 'debian',
    rootfsMode: 'host-pty',
    skipApp: true,
    startupDelayMs: 0,
    verifyRetryDelayMs: 0,
    releasePubkeyHex: pubHex,
    fetchImpl: async (url) => {
      if (url === daemonUrl) return makeResponse(daemonBytes);
      if (url === sigUrl) return makeResponse(validSigBytes);
      return { ok: false, status: 404 };
    },
    artifacts: {
      daemon: {
        kind: 'remote',
        url: daemonUrl,
        filename: 'pockd-arm64',
        rawBytes: daemonBytes.length,
        expectedSha256: daemonSha,
        compression: 'none',
        daemonSig: {
          url: sigUrl,
          filename: 'pockd-arm64.sig',
          sha256: sha256Hex(validSigBytes),
          rawBytes: validSigBytes.length,
        },
      },
    },
  });
  assert.equal(res.status.state, 'host-pty');
  assert.equal(okAdb.state.files.get(DEVICE_PATHS.DAEMON).equals(daemonBytes), true);
});
