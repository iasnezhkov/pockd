// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import test from 'node:test';

import {
  APP_PACKAGE,
  DATA_FREE_SAFETY_BYTES,
  DEFAULT_PORT,
  DEVICE_PATHS,
  PAIR_ACTION,
  PAIR_EXTRA,
  PAIR_RECEIVER,
  assertDistro,
  assertPort,
  assertRemotePath,
  assertToken,
  buildAuthChallengeLine,
  buildAuthProofLine,
  buildCheckRootfsUnmountedCommand,
  buildCleanupStagedPathCommand,
  buildControlHandshakePayload,
  assertLogMaxBytes,
  buildCheckLogFileCommand,
  buildDaemonStartCommand,
  buildInstallApkCommand,
  buildMoveToRootStageCommand,
  buildPairBroadcastCommand,
  buildPrepareDirsCommand,
  buildPromoteDaemonCommand,
  buildPromoteRootfsCommand,
  buildPromoteTokenCommand,
  buildStopControlPayload,
  buildStopDaemonGracefulCommand,
  buildVerifyFileSha256Command,
  buildWriteTokenCommand,
  checkDataFreeSpace,
  computeClientProofHex,
  computeServerProofHex,
  escapeShellSingleQuoted,
  generateBearerTokenHex,
  generateNonceHex,
  normalizeToken,
  parseAuthChallengeReply,
  parseCheckRootfsUnmountedOutput,
  parseControlHandshakeResponse,
  parseDeviceStateProbe,
  parseDfKilobytes,
  parseFileSha256Output,
  parsePairBroadcastOutput,
  parsePreflightProps,
  parseVerifyTokenOutput,
  redactTokenInText,
  resolveRootfsLaunchArgs,
  verifyServerProof,
  wrapRootCommand,
} from '../src/protocol.mjs';

const SAMPLE_TOKEN = '0123456789abcdef'.repeat(4);

test('allowlist validation rejects distro, port, token, and path injection before command building', () => {
  assert.equal(assertDistro('debian'), 'debian');
  assert.equal(assertDistro('alpine'), 'alpine');
  for (const bad of ['', 'DEBIAN', 'ubuntu', 'debian; id', 'alpine$(reboot)', 'debian\nid', null, 123]) {
    assert.throws(() => assertDistro(bad), /Invalid distro/);
  }

  assert.equal(assertPort(47351), 47351);
  assert.equal(assertPort('47351'), 47351);
  assert.equal(assertPort(1), 1);
  assert.equal(assertPort(65535), 65535);
  for (const bad of [0, -1, 65536, 47351.5, Number.NaN, '', '0', '47351; id', '47351 ', 'abc']) {
    assert.throws(() => assertPort(bad), /Invalid TCP port/);
  }

  assert.equal(assertToken(SAMPLE_TOKEN), SAMPLE_TOKEN);
  assert.equal(normalizeToken(`  ${SAMPLE_TOKEN.toUpperCase()}\n`), SAMPLE_TOKEN);
  for (const bad of ['', 'abcd', 'g'.repeat(64), SAMPLE_TOKEN.toUpperCase(), `${SAMPLE_TOKEN};id`, `${SAMPLE_TOKEN}\n`]) {
    assert.throws(() => assertToken(bad), /Invalid bearer token/);
  }

  assert.equal(assertRemotePath('/data/local/tmp/pockd-stage-daemon'), '/data/local/tmp/pockd-stage-daemon');
  for (const bad of ['relative/path', '/data/../etc/passwd', '/data/local/tmp/a; id', '/data/local/tmp/a b', '/data//tmp']) {
    assert.throws(() => assertRemotePath(bad), /Unsafe remote path/);
  }

  assert.throws(() => buildCleanupStagedPathCommand(DEVICE_PATHS.ROOTFS_IMAGE), /Refusing to remove non-staging path/);
  assert.throws(() => buildCleanupStagedPathCommand(DEVICE_PATHS.STATE_DIR), /Refusing to remove non-staging path/);
  assert.equal(
    buildCleanupStagedPathCommand(DEVICE_PATHS.STAGE_ROOTFS_PART),
    "rm -f '/data/local/tmp/pockd-stage-rootfs.img.part'",
  );
  assert.equal(
    buildCleanupStagedPathCommand(DEVICE_PATHS.ROOT_STAGE_ROOTFS_PART),
    "rm -f '/data/local/tmp/pockd-state/stage-rootfs.img.part'",
  );
  assert.equal(
    buildMoveToRootStageCommand(DEVICE_PATHS.STAGE_DAEMON, DEVICE_PATHS.ROOT_STAGE_DAEMON, '0700', 'root:root'),
    "mv -f '/data/local/tmp/pockd-stage-daemon' '/data/local/tmp/pockd-state/stage-daemon' && chown root:root '/data/local/tmp/pockd-state/stage-daemon' && chmod 0700 '/data/local/tmp/pockd-state/stage-daemon'",
  );
  assert.throws(
    () => buildMoveToRootStageCommand(DEVICE_PATHS.STAGE_DAEMON, DEVICE_PATHS.ROOT_STAGE_DAEMON, '777', 'root:root'),
    /Invalid file mode/,
  );

  assert.throws(
    () => buildDaemonStartCommand({ distro: 'debian; id', port: 47351, rootfsArgs: '--host-pty --host-shell /system/bin/sh' }),
    /Invalid distro/,
  );
  assert.throws(
    () => buildDaemonStartCommand({ distro: 'debian', port: '47351; id', rootfsArgs: '--host-pty --host-shell /system/bin/sh' }),
    /Invalid TCP port/,
  );
  assert.throws(
    () => buildDaemonStartCommand({ distro: 'debian', port: 47351, rootfsArgs: '--host-pty; rm -rf /' }),
    /Disallowed rootfs launch arguments/,
  );
  assert.throws(() => buildPairBroadcastCommand('not-a-token'), /Invalid bearer token/);
  assert.throws(() => buildWriteTokenCommand('deadbeef'), /Invalid bearer token/);
});

test('shell single-quote escaping and su -c / su 0 / adb-root wrappers preserve literals safely', () => {
  assert.equal(escapeShellSingleQuoted("echo 'hi'"), "'echo '\\''hi'\\'''");
  assert.equal(escapeShellSingleQuoted('a$b`c"d'), '\'a$b`c"d\'');
  assert.throws(() => escapeShellSingleQuoted('bad\0cmd'), /NUL bytes/);

  const cmd = "printf '%s\\n' 'hello' > /data/local/tmp/test";
  assert.equal(wrapRootCommand('adb-root', cmd), cmd);
  assert.equal(
    wrapRootCommand('su-dash-c', cmd),
    "su -c 'printf '\\''%s\\n'\\'' '\\''hello'\\'' > /data/local/tmp/test'",
  );
  assert.equal(
    wrapRootCommand('su-zero', cmd),
    "su 0 sh -c 'printf '\\''%s\\n'\\'' '\\''hello'\\'' > /data/local/tmp/test'",
  );
  assert.throws(() => wrapRootCommand('sudo', cmd), /Unsupported root mode/);
  assert.throws(() => wrapRootCommand('su-dash-c', ''), /non-empty/);
});

test('command builders match install.sh paths, flags, receiver, and never invoke am start', () => {
  const launchImg = resolveRootfsLaunchArgs({ rootfsMode: 'keep', hasRootfsImage: true, hasRootfsDir: true });
  assert.deepEqual(launchImg, {
    launchMode: 'rootfs-image',
    args: '--rootfs-image /data/misc/pockd/rootfs.img --auto-start',
  });

  const launchDir = resolveRootfsLaunchArgs({ rootfsMode: 'keep', hasRootfsImage: false, hasRootfsDir: true });
  assert.deepEqual(launchDir, {
    launchMode: 'rootfs-dir',
    args: '--rootfs-dir /data/misc/pockd/root --auto-start',
  });

  const launchFallback = resolveRootfsLaunchArgs({ rootfsMode: 'keep', hasRootfsImage: false, hasRootfsDir: false });
  assert.deepEqual(launchFallback, {
    launchMode: 'host-pty',
    args: '--host-pty --host-shell /system/bin/sh',
  });

  const launchHostPty = resolveRootfsLaunchArgs({ rootfsMode: 'host-pty', hasRootfsImage: true, hasRootfsDir: true });
  assert.deepEqual(launchHostPty, {
    launchMode: 'host-pty',
    args: '--host-pty --host-shell /system/bin/sh',
  });

  const startCmd = buildDaemonStartCommand({
    distro: 'debian',
    port: DEFAULT_PORT,
    rootfsArgs: launchImg.args,
    hasSetsid: true,
  });
  assert.equal(
    startCmd,
    'nohup setsid /data/local/tmp/pockd --tcp 47351 --token-file /data/local/tmp/pockd.token --state-dir /data/local/tmp/pockd-state --shared-host /data/media/0/Linux --shared-guest /home/pockd/shared --distro debian --rootfs-image /data/misc/pockd/rootfs.img --auto-start >>/data/local/tmp/pockd.log 2>&1 </dev/null &',
  );

  const noSetsidCmd = buildDaemonStartCommand({
    distro: 'alpine',
    port: 47400,
    rootfsArgs: launchFallback.args,
    hasSetsid: false,
  });
  assert.ok(noSetsidCmd.startsWith('nohup /data/local/tmp/pockd --tcp 47400 '));
  assert.ok(noSetsidCmd.includes('--distro alpine --host-pty --host-shell /system/bin/sh'));

  const logFileCmd = buildDaemonStartCommand({
    distro: 'debian',
    port: DEFAULT_PORT,
    rootfsArgs: launchImg.args,
    hasSetsid: true,
    hasLogFile: true,
  });
  assert.ok(logFileCmd.includes('--log-file /data/local/tmp/pockd.log --log-max-bytes 1048576 >>/data/local/tmp/pockd.log 2>&1'));
  assert.equal(logFileCmd.includes('>/dev/null 2>&1'), false);
  assert.ok(logFileCmd.endsWith('>>/data/local/tmp/pockd.log 2>&1 </dev/null &'));
  assert.ok(startCmd.includes('>>/data/local/tmp/pockd.log 2>&1'));
  assert.equal(startCmd.includes('--log-file'), false);
  assert.equal(assertLogMaxBytes('65536'), 65536);
  assert.equal(assertLogMaxBytes(16777216), 16777216);
  assert.throws(
    () => buildDaemonStartCommand({
      distro: 'debian',
      port: DEFAULT_PORT,
      rootfsArgs: launchImg.args,
      hasLogFile: true,
      logMaxBytes: 1024,
    }),
    /INVALID_LOG_MAX_BYTES|must be an integer/,
  );
  assert.throws(() => assertLogMaxBytes('99999999999'), /must be an integer/);
  assert.equal(buildCheckLogFileCommand().includes('--log-file'), true);

  const pairCmd = buildPairBroadcastCommand(SAMPLE_TOKEN);
  assert.equal(
    pairCmd,
    `am broadcast --include-stopped-packages -a ${PAIR_ACTION} -n ${PAIR_RECEIVER} --es ${PAIR_EXTRA} "$(cat ${DEVICE_PATHS.TOKEN})"`,
  );
  assert.equal(pairCmd.includes(SAMPLE_TOKEN), false);
  assert.equal(pairCmd.includes('am start'), false);

  const prepCmd = buildPrepareDirsCommand();
  assert.ok(prepCmd.includes('chown root:root /data/local/tmp/pockd-state'));
  assert.ok(prepCmd.includes('chmod 0700 /data/local/tmp/pockd-state'));
  assert.ok(prepCmd.includes('rm -rf /data/local/tmp/pockd-stage-* /data/local/tmp/pockd-state/stage-*'));
  assert.ok(prepCmd.includes('{ chmod 0771 /data/misc/pockd >/dev/null 2>&1 || true; }'));
  assert.ok(buildInstallApkCommand().includes("pm install -r '/data/local/tmp/pockd-install.apk'"));
  assert.equal(buildInstallApkCommand().includes(' -g '), false);

  const stopCmd = buildStopDaemonGracefulCommand();
  assert.ok(stopCmd.includes('init.svc.pockd'));
  assert.ok(stopCmd.includes('pkill -TERM -x pockd'));
  assert.ok(stopCmd.includes('pidof pockd'));
  assert.equal(buildStopControlPayload(SAMPLE_TOKEN), `AUTH ${SAMPLE_TOKEN}\nSTOP\n`);

  const unmountCmd = buildCheckRootfsUnmountedCommand();
  assert.ok(unmountCmd.includes('/proc/mounts'));
  assert.ok(unmountCmd.includes(`${DEVICE_PATHS.STATE_DIR}/root`));
  assert.ok(unmountCmd.includes('/data/misc/pockd/state/root'));
  assert.ok(unmountCmd.includes('/sys/block/loop*/loop/backing_file'));
  assert.deepEqual(parseCheckRootfsUnmountedOutput('OK\n'), { ok: true, busy: '' });
  assert.equal(parseCheckRootfsUnmountedOutput('BUSY=/dev/block/loop0 /data/misc/pockd/rootfs.img\n').ok, false);
  assert.equal(parseCheckRootfsUnmountedOutput('').ok, false);

  assert.ok(buildVerifyFileSha256Command(DEVICE_PATHS.STAGE_DAEMON).includes('sha256sum'));
  assert.equal(parseFileSha256Output(`${SAMPLE_TOKEN}  /data/local/tmp/pockd-stage-daemon\n`), SAMPLE_TOKEN);
  assert.equal(parseFileSha256Output('not-a-hash'), '');

  const promoDaemon = buildPromoteDaemonCommand();
  assert.ok(promoDaemon.indexOf('chmod 0700') < promoDaemon.indexOf('mv -f'));
  assert.ok(promoDaemon.includes('restorecon /data/local/tmp/pockd'));

  const promoRootfs = buildPromoteRootfsCommand();
  assert.ok(promoRootfs.indexOf('chmod 0600') < promoRootfs.indexOf('mv -f'));
  assert.ok(promoRootfs.includes("mv -f '/data/local/tmp/pockd-stage-rootfs.img.part' /data/misc/pockd/rootfs.img"));
  assert.ok(promoRootfs.includes('restorecon /data/misc/pockd/rootfs.img'));

  const promoToken = buildPromoteTokenCommand();
  assert.ok(promoToken.indexOf('chmod 0600') < promoToken.indexOf('mv -f'));
  assert.ok(promoToken.includes(`mv -f '${DEVICE_PATHS.STAGE_TOKEN}' ${DEVICE_PATHS.TOKEN}`));
  assert.equal(APP_PACKAGE, 'dev.nonbiri.pockd');
});

test('df -k /data parser handles 1-line and wrapped 2-line formats and enforces 512 MiB free-space guard', () => {
  const singleLine = [
    'Filesystem       1K-blocks     Used Available Use% Mounted on',
    '/dev/block/dm-52 115200000 10200000 105000000   9% /data',
  ].join('\n');
  const parsedSingle = parseDfKilobytes(singleLine);
  assert.equal(parsedSingle.filesystem, '/dev/block/dm-52');
  assert.equal(parsedSingle.availableBytes, 105000000 * 1024);
  assert.equal(parsedSingle.mountPoint, '/data');

  const wrappedLine = [
    'Filesystem               1K-blocks     Used Available Use% Mounted on',
    '/dev/block/by-name/userdata',
    '                         2097152 1048576   1048576  50% /data',
  ].join('\n');
  const parsedWrapped = parseDfKilobytes(wrappedLine);
  assert.equal(parsedWrapped.availableBytes, 1048576 * 1024);
  assert.equal(parsedWrapped.usePercent, 50);

  const exactOk = checkDataFreeSpace(2 * 1024 ** 3 + DATA_FREE_SAFETY_BYTES, 2 * 1024 ** 3);
  assert.equal(exactOk.ok, true);
  assert.equal(exactOk.deficitBytes, 0);

  const shortFail = checkDataFreeSpace(2 * 1024 ** 3 + DATA_FREE_SAFETY_BYTES - 1, 2 * 1024 ** 3);
  assert.equal(shortFail.ok, false);
  assert.equal(shortFail.deficitBytes, 1);

  assert.throws(() => parseDfKilobytes('only header'), /fewer than 2 lines/);
});

test('AUTH / PING / STATUS parser, preflight parser, token verifier, pairing parser, and redactor', () => {
  assert.equal(buildControlHandshakePayload(SAMPLE_TOKEN), `AUTH ${SAMPLE_TOKEN}\nPING\nSTATUS\n`);

  const goodReply = 'OK\r\nPONG\r\nOK {"state":"running","distro":"debian","rootfs":"/data/misc/pockd/rootfs.img","keep_awake":false,"sessions":["main"],"pid":9183,"uptime_sec":4}\r\n';
  const okParsed = parseControlHandshakeResponse(goodReply);
  assert.equal(okParsed.ok, true);
  assert.equal(okParsed.status.state, 'running');
  assert.equal(okParsed.status.distro, 'debian');
  assert.equal(okParsed.status.pid, 9183);

  assert.equal(parseControlHandshakeResponse('ERR unauthorized\n').ok, false);
  assert.equal(parseControlHandshakeResponse('OK\nERR boom\n').ok, false);
  assert.equal(parseControlHandshakeResponse('OK\nPONG\n').ok, false);
  assert.equal(parseControlHandshakeResponse('OK\nPONG\nOK {not-json}\n').ok, false);

  const props = parsePreflightProps([
    'ABI=arm64-v8a',
    'ABILIST=arm64-v8a,armeabi-v7a,armeabi',
    'MODEL=Pixel 8',
    'DEVICE=shiba',
    'MANUFACTURER=Google',
    'RELEASE=15',
    'SDK=35',
    'BUILD_TYPE=userdebug',
  ].join('\n'));
  assert.equal(props.isArm64, true);
  assert.equal(props.sdkInt, 35);
  assert.equal(props.model, 'Pixel 8');

  const arm32 = parsePreflightProps('ABI=armeabi-v7a\nABILIST=armeabi-v7a,armeabi\n');
  assert.equal(arm32.isArm64, false);

  const probe = parseDeviceStateProbe('HAS_ROOTFS_IMG=1\nROOTFS_IMG_BYTES=2147483648\nHAS_ROOTFS_DIR=0\nDAEMON_PIDS=4120 4121\nAPP_VERSION=0.1.0\nDAEMON_VERSION=0.1.0\n');
  assert.equal(probe.hasRootfsImage, true);
  assert.equal(probe.rootfsImageBytes, 2147483648);
  assert.equal(probe.daemonRunning, true);
  assert.deepEqual(probe.daemonPids, [4120, 4121]);
  assert.equal(probe.installedAppVersion, '0.1.0');
  assert.equal(probe.installedDaemonVersion, '0.1.0');

  assert.equal(parseVerifyTokenOutput(`MODE=600\nTOKEN=${SAMPLE_TOKEN}\n`, SAMPLE_TOKEN).ok, true);
  assert.equal(parseVerifyTokenOutput(`MODE=644\nTOKEN=${SAMPLE_TOKEN}\n`, SAMPLE_TOKEN).ok, false);
  assert.equal(parseVerifyTokenOutput(`MODE=600\nTOKEN=${'f'.repeat(64)}\n`, SAMPLE_TOKEN).ok, false);

  assert.equal(parsePairBroadcastOutput('Broadcasting: Intent ...\nBroadcast completed: result=0').status, 'completed');
  assert.equal(parsePairBroadcastOutput('java.lang.SecurityException: Permission Denial').status, 'refused');
  assert.equal(parsePairBroadcastOutput('something unexpected').status, 'uncertain');

  const generated = generateBearerTokenHex();
  assert.equal(generated.length, 64);
  assert.equal(assertToken(generated), generated);

  const cNonce = generateNonceHex();
  const sNonce = generateNonceHex();
  assert.equal(buildAuthChallengeLine(cNonce), `AUTH_CHALLENGE ${cNonce}\n`);
  const sProof = computeServerProofHex(SAMPLE_TOKEN, cNonce, sNonce);
  const cProof = computeClientProofHex(SAMPLE_TOKEN, cNonce, sNonce);
  assert.notEqual(sProof, cProof);
  assert.equal(buildAuthProofLine(cProof), `AUTH_PROOF ${cProof}\n`);
  const parsedChal = parseAuthChallengeReply(`CHALLENGE ${sNonce} ${sProof}\n`);
  assert.equal(parsedChal.ok, true);
  assert.equal(verifyServerProof(SAMPLE_TOKEN, cNonce, parsedChal.serverNonce, parsedChal.serverProof), true);
  assert.equal(verifyServerProof(SAMPLE_TOKEN, cNonce, parsedChal.serverNonce, cProof), false);
  assert.equal(parseAuthChallengeReply('ERR unauthorized\n').ok, false);

  const redacted = redactTokenInText(
    `AUTH ${SAMPLE_TOKEN} --es dev.nonbiri.pockd.extra.TOKEN ${SAMPLE_TOKEN} printf '%s\\n' '${SAMPLE_TOKEN}' TOKEN=${SAMPLE_TOKEN}`,
    SAMPLE_TOKEN,
  );
  assert.equal(redacted.includes(SAMPLE_TOKEN), false);
  assert.ok(redacted.includes('<redacted-token>'));
  const patternOnly = redactTokenInText(`printf '%s\\n' '${SAMPLE_TOKEN}' TOKEN=${SAMPLE_TOKEN}`);
  assert.equal(patternOnly.includes(SAMPLE_TOKEN), false);
});
