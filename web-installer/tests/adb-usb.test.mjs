// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';

import {
  ADB_AUTH_RSAPUBLICKEY,
  ADB_AUTH_SIGNATURE,
  ADB_AUTH_TOKEN,
  ADB_VERSION,
  A_AUTH,
  A_CLSE,
  A_CNXN,
  A_OKAY,
  A_OPEN,
  A_WRTE,
  AdbClient,
  classifyUsbError,
  decodeAdbHeader,
  detectHostEnvironment,
  encodeAdbHeader,
  encodeAndroidPublicKey,
  generateAdbKeyJwk,
  parseAdbBanner,
  reconnectAdbBySerial,
  signAdbAuthToken,
} from '../src/adb-usb.mjs';

const enc = new TextEncoder();
const dec = new TextDecoder();

function packPacket(cmd, arg0, arg1, payload = new Uint8Array(0)) {
  const data = payload instanceof Uint8Array ? payload : enc.encode(payload);
  const hdr = encodeAdbHeader(cmd, arg0, arg1, data);
  const out = new Uint8Array(hdr.byteLength + data.byteLength);
  out.set(hdr, 0);
  out.set(data, hdr.byteLength);
  return out;
}

function makeShellV2Frame(id, payload) {
  const data = payload instanceof Uint8Array ? payload : enc.encode(payload);
  const frame = new Uint8Array(5 + data.byteLength);
  frame[0] = id;
  new DataView(frame.buffer).setUint32(1, data.byteLength, true);
  frame.set(data, 5);
  return frame;
}

function createWireMockTransport(handler, { serial = 'POCKD123', packetSize = 512, waitForRx = false } = {}) {
  const rxQueue = [];
  const rxWaiters = [];
  let pendingHeader = null;
  const send = (cmd, arg0, arg1, payload) => {
    const pkt = packPacket(cmd, arg0, arg1, payload);
    if (rxWaiters.length > 0) {
      rxWaiters.shift()(pkt);
    } else {
      rxQueue.push(pkt);
    }
  };
  return {
    serial,
    packetSize,
    closed: false,
    async write(bytes) {
      const data = new Uint8Array(bytes);
      if (data.byteLength === 0) {
        return;
      }
      if (!pendingHeader) {
        const hdr = decodeAdbHeader(data);
        if (hdr.dataLength === 0) {
          handler(hdr, new Uint8Array(0), send);
        } else {
          pendingHeader = hdr;
        }
      } else {
        const hdr = pendingHeader;
        pendingHeader = null;
        handler(hdr, data, send);
      }
    },
    async read() {
      const next = rxQueue.shift();
      if (next) {
        return next;
      }
      if (waitForRx) {
        return new Promise((resolve) => rxWaiters.push(resolve));
      }
      assert.ok(next, 'Wire mock ADB rxQueue underflow');
      return next;
    },
    async close() {
      this.closed = true;
    },
  };
}

test('AdbClient RSA auth handshake, shell_v2, sync push, and tcp:47351 wire framing', async () => {
  const keyJwk = await generateAdbKeyJwk();
  const token = crypto.randomBytes(20);
  const sig = signAdbAuthToken(keyJwk, token);
  assert.equal(sig.byteLength, 256);

  const pubKeyPayload = encodeAndroidPublicKey(keyJwk, 'pockd-test');
  assert.ok(dec.decode(pubKeyPayload).includes('pockd-test'));

  let sawSignature = false;
  let sawPubKey = false;
  let approvalPrompted = false;
  let syncBuf = Buffer.alloc(0);
  const syncedFiles = new Map();
  let syncPath = '';
  let syncDataChunks = [];
  let tcpReceived = '';

  const transport = createWireMockTransport((hdr, payload, send) => {
    if (hdr.command === A_CNXN) {
      send(A_AUTH, ADB_AUTH_TOKEN, 0, token);
      return;
    }
    if (hdr.command === A_AUTH && hdr.arg0 === ADB_AUTH_SIGNATURE) {
      sawSignature = true;
      assert.equal(payload.byteLength, 256);
      send(A_AUTH, ADB_AUTH_TOKEN, 0, token);
      return;
    }
    if (hdr.command === A_AUTH && hdr.arg0 === ADB_AUTH_RSAPUBLICKEY) {
      sawPubKey = true;
      send(A_CNXN, ADB_VERSION, 65536, 'device::ro.product.model=Pixel8;features=shell_v2,stat_v2,cmd\0');
      return;
    }
    if (hdr.command === A_OPEN) {
      const svc = dec.decode(payload).replace(/\0+$/, '');
      const localId = hdr.arg0;
      const remoteId = 100 + localId;
      send(A_OKAY, remoteId, localId);
      if (svc === 'shell,v2,raw:id -u') {
        const body = Buffer.concat([
          makeShellV2Frame(1, '0\n'),
          makeShellV2Frame(2, 'warn\n'),
          makeShellV2Frame(3, Uint8Array.of(0)),
        ]);
        send(A_WRTE, remoteId, localId, body);
        send(A_CLSE, remoteId, localId);
      } else if (svc === 'sync:') {
        syncBuf = Buffer.alloc(0);
        syncPath = '';
        syncDataChunks = [];
      } else if (svc === 'tcp:47351') {
        tcpReceived = '';
      }
      return;
    }
    if (hdr.command === A_WRTE) {
      const localId = hdr.arg0;
      const remoteId = hdr.arg1;
      send(A_OKAY, remoteId, localId);
      if (remoteId === 102) {
        syncBuf = Buffer.concat([syncBuf, Buffer.from(payload)]);
        while (syncBuf.length >= 8) {
          const id = syncBuf.subarray(0, 4).toString('ascii');
          const arg = syncBuf.readUInt32LE(4);
          if (id === 'SEND') {
            if (syncBuf.length < 8 + arg) {
              break;
            }
            const spec = syncBuf.subarray(8, 8 + arg).toString('utf8');
            syncPath = spec.split(',')[0];
            syncBuf = syncBuf.subarray(8 + arg);
          } else if (id === 'DATA') {
            if (syncBuf.length < 8 + arg) {
              break;
            }
            syncDataChunks.push(syncBuf.subarray(8, 8 + arg));
            syncBuf = syncBuf.subarray(8 + arg);
          } else if (id === 'DONE') {
            syncBuf = syncBuf.subarray(8);
            syncedFiles.set(syncPath, Buffer.concat(syncDataChunks));
            const ok = Buffer.alloc(8);
            ok.write('OKAY', 0, 'ascii');
            ok.writeUInt32LE(0, 4);
            send(A_WRTE, remoteId, localId, ok);
          } else if (id === 'QUIT') {
            syncBuf = syncBuf.subarray(8);
            send(A_CLSE, remoteId, localId);
          } else {
            break;
          }
        }
      } else if (remoteId === 103) {
        tcpReceived += dec.decode(payload);
        if (tcpReceived.includes('STATUS\n')) {
          send(A_WRTE, remoteId, localId, 'OK\nPONG\nOK {"state":"running","distro":"debian","pid":42}\n');
          send(A_CLSE, remoteId, localId);
        }
      }
    }
  });

  const client = new AdbClient(transport, { keyJwk });
  const conn = await client.connect({
    onWaitingForApproval() {
      approvalPrompted = true;
    },
  });
  assert.equal(sawSignature, true);
  assert.equal(sawPubKey, true);
  assert.equal(approvalPrompted, true);
  assert.equal(conn.mode, 'device');
  assert.equal(client.features.has('shell_v2'), true);

  const shellRes = await client.execShell('id -u');
  assert.equal(shellRes.stdout, '0\n');
  assert.equal(shellRes.stderr, 'warn\n');
  assert.equal(shellRes.exitCode, 0);

  const fileBytes = crypto.randomBytes(140000);
  const stream = new ReadableStream({
    start(c) {
      c.enqueue(fileBytes.subarray(0, 50000));
      c.enqueue(fileBytes.subarray(50000));
      c.close();
    },
  });
  let lastProgress = 0;
  const pushed = await client.syncPushStream('/data/local/tmp/pockd-stage-daemon', stream, {
    mode: 0o700,
    onProgress(n) {
      lastProgress = n;
    },
  });
  assert.equal(pushed.bytesWritten, fileBytes.length);
  assert.equal(lastProgress, fileBytes.length);
  assert.equal(syncedFiles.get('/data/local/tmp/pockd-stage-daemon').equals(fileBytes), true);

  const sock = await client.openTcpSocket(47351);
  await sock.writeText('AUTH ' + 'a'.repeat(64) + '\nPING\nSTATUS\n');
  const reply = await sock.readUntilLines(3, { timeoutMs: 1000 });
  await sock.close();
  assert.ok(reply.includes('PONG'));
  assert.ok(reply.includes('"pid":42'));
});

test('AdbClient falls back cleanly to shell v1 sentinel when shell_v2 feature is absent', async () => {
  const transport = createWireMockTransport((hdr, payload, send) => {
    if (hdr.command === A_CNXN) {
      send(A_CNXN, ADB_VERSION, 65536, 'device::ro.product.model=OldBuild\0');
      return;
    }
    if (hdr.command === A_OPEN) {
      const localId = hdr.arg0;
      const remoteId = 200;
      send(A_OKAY, remoteId, localId);
      send(A_WRTE, remoteId, localId, '2000\n__POCKD_EXIT_7__\n');
      send(A_CLSE, remoteId, localId);
    }
  });
  const client = new AdbClient(transport);
  await client.connect();
  assert.equal(client.features.has('shell_v2'), false);
  const res = await client.execShell('id -u');
  assert.equal(res.stdout, '2000');
  assert.equal(res.exitCode, 7);
  assert.equal(res.sentinelSeen, true);
});

test('AdbClient shell v1 returns exitCode -1 and sentinelSeen false when stream truncates before sentinel', async () => {
  const transport = createWireMockTransport((hdr, payload, send) => {
    if (hdr.command === A_CNXN) {
      send(A_CNXN, ADB_VERSION, 65536, 'device::ro.product.model=OldBuild\0');
      return;
    }
    if (hdr.command === A_OPEN) {
      const localId = hdr.arg0;
      const remoteId = 201;
      send(A_OKAY, remoteId, localId);
      send(A_WRTE, remoteId, localId, 'partial output without exit marker');
      send(A_CLSE, remoteId, localId);
    }
  });
  const client = new AdbClient(transport);
  await client.connect();
  const res = await client.execShell('echo partial');
  assert.equal(res.exitCode, -1);
  assert.equal(res.sentinelSeen, false);
});

test('parseAdbBanner, detectHostEnvironment, classifyUsbError, and reconnectAdbBySerial match exact serial', async () => {
  const banner = parseAdbBanner('device::ro.product.name=shiba;features=shell_v2,stat_v2,cmd\0');
  assert.equal(banner.mode, 'device');
  assert.equal(banner.features.has('shell_v2'), true);
  assert.equal(banner.props.get('ro.product.name'), 'shiba');

  const safariEnv = detectHostEnvironment(
    { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15', platform: 'MacIntel' },
    { isSecureContext: true },
  );
  assert.equal(safariEnv.hasWebUsb, false);
  assert.equal(safariEnv.isSupported, false);

  const linuxEnv = detectHostEnvironment(
    { userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0', platform: 'Linux x86_64', usb: { requestDevice() {} } },
    { isSecureContext: true },
  );
  assert.equal(linuxEnv.os, 'linux');
  assert.equal(linuxEnv.isSupported, true);

  assert.equal(classifyUsbError(new Error('Unable to claim interface.'), linuxEnv).code, 'USB_BUSY');
  const secErr = new Error('Access denied.');
  secErr.name = 'SecurityError';
  assert.equal(classifyUsbError(secErr, linuxEnv).code, 'LINUX_UDEV');

  const winEnv = detectHostEnvironment(
    { userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0', platform: 'Win32', usb: { requestDevice() {} } },
    { isSecureContext: true },
  );
  assert.equal(classifyUsbError(secErr, winEnv).code, 'WINDOWS_DRIVER');

  let polls = 0;
  await assert.rejects(
    reconnectAdbBySerial({
      usb: {
        async getDevices() {
          polls += 1;
          return [{ serialNumber: 'WRONG_SERIAL' }];
        },
      },
      serial: 'POCKD_SERIAL',
      credentialStore: { async getOrCreateKey() { return {}; } },
      initialDelayMs: 0,
      pollIntervalMs: 10,
      timeoutMs: 35,
    }),
    (err) => err.code === 'RECONNECT_MANUAL',
  );
  assert.ok(polls >= 1);
});

test('AdbClient shell_v2 finishes on SHELL_V2_ID_EXIT without waiting for A_CLSE', async () => {
  const dec = new TextDecoder();
  const transport = createWireMockTransport((hdr, payload, send) => {
    if (hdr.command === A_CNXN) {
      send(A_CNXN, ADB_VERSION, 65536, 'device::ro.product.model=PhoneA;features=shell_v2\0');
      return;
    }
    if (hdr.command === A_OPEN) {
      const svc = dec.decode(payload).replace(/\0+$/, '');
      const localId = hdr.arg0;
      const remoteId = 300 + localId;
      send(A_OKAY, remoteId, localId);
      if (svc === 'shell,v2,raw:id -u') {
        const body = Buffer.concat([
          makeShellV2Frame(1, '0\n'),
          makeShellV2Frame(3, Uint8Array.of(0)),
        ]);
        send(A_WRTE, remoteId, localId, body);
      }
    }
  });
  const client = new AdbClient(transport);
  await client.connect();
  const res = await client.execShell('id -u', { timeoutMs: 500 });
  assert.equal(res.stdout, '0\n');
  assert.equal(res.exitCode, 0);
});

test('AdbClient falls back to shell v1 when first shell_v2 command times out', async () => {
  const dec = new TextDecoder();
  const opened = [];
  const transport = createWireMockTransport((hdr, payload, send) => {
    if (hdr.command === A_CNXN) {
      send(A_CNXN, ADB_VERSION, 65536, 'device::ro.product.model=PhoneA;features=shell_v2\0');
      return;
    }
    if (hdr.command === A_OPEN) {
      const svc = dec.decode(payload).replace(/\0+$/, '');
      opened.push(svc);
      const localId = hdr.arg0;
      const remoteId = 400 + localId;
      send(A_OKAY, remoteId, localId);
      if (svc.startsWith('shell:')) {
        send(A_WRTE, remoteId, localId, '0\n__POCKD_EXIT_0__\n');
        send(A_CLSE, remoteId, localId);
      }
    }
  }, { waitForRx: true });
  const client = new AdbClient(transport);
  await client.connect();
  const res = await client.execShell('id -u', { timeoutMs: 60 });
  assert.equal(res.stdout, '0');
  assert.equal(res.exitCode, 0);
  assert.equal(client.features.has('shell_v2'), false);
  assert.equal(opened.length, 2);
  assert.ok(opened[0].startsWith('shell,v2,raw:'));
  assert.ok(opened[1].startsWith('shell:'));
});

test('AdbClient shell v1 wraps background & commands with newlines and mid-packet timeout marks transport broken', async () => {
  const opened = [];
  const transport = createWireMockTransport((hdr, payload, send) => {
    if (hdr.command === A_CNXN) {
      send(A_CNXN, ADB_VERSION, 65536, 'device::ro.product.model=OldBuild\0');
      return;
    }
    if (hdr.command === A_OPEN) {
      const svc = dec.decode(payload).replace(/\0+$/, '');
      opened.push(svc);
      const localId = hdr.arg0;
      const remoteId = 500 + localId;
      send(A_OKAY, remoteId, localId);
      send(A_WRTE, remoteId, localId, '\n__POCKD_EXIT_0__\n');
      send(A_CLSE, remoteId, localId);
    }
  });
  const client = new AdbClient(transport);
  await client.connect();
  const res = await client.execShell('nohup pockd >/dev/null 2>&1 &');
  assert.equal(res.exitCode, 0);
  assert.equal(opened[0].includes('&;'), false);
  assert.ok(opened[0].includes('{\nnohup pockd >/dev/null 2>&1 &\n};'));

  let reads = 0;
  const partialTransport = {
    serial: 'BROKEN1',
    packetSize: 512,
    closed: false,
    async write() {},
    async read() {
      reads += 1;
      if (reads === 1) {
        return new Uint8Array(10);
      }
      return new Promise(() => {});
    },
    async close() {
      this.closed = true;
    },
  };
  const brokenClient = new AdbClient(partialTransport);
  await assert.rejects(brokenClient.readExact(24, 30), (err) => err.code === 'ADB_TIMEOUT');
  assert.equal(brokenClient.broken, true);
  assert.equal(partialTransport.closed, true);
  await assert.rejects(brokenClient.readExact(24, 30), (err) => err.code === 'TRANSPORT_BROKEN');
});

test('AdbClient openTcpSocket readUntilLines timeout does not deadlock subsequent socket attempts', async () => {
  let openCount = 0;
  const transport = createWireMockTransport((hdr, payload, send) => {
    if (hdr.command === A_CNXN) {
      send(A_CNXN, ADB_VERSION, 65536, 'device::ro.product.model=PhoneA;features=shell_v2\0');
      return;
    }
    if (hdr.command === A_OPEN) {
      openCount += 1;
      const localId = hdr.arg0;
      const remoteId = 600 + localId;
      send(A_OKAY, remoteId, localId);
      return;
    }
    if (hdr.command === A_WRTE) {
      const localId = hdr.arg0;
      const remoteId = hdr.arg1;
      send(A_OKAY, remoteId, localId);
      if (openCount >= 2) {
        send(A_WRTE, remoteId, localId, 'OK\nPONG\nOK {"state":"running"}\n');
        send(A_CLSE, remoteId, localId);
      }
    }
  }, { waitForRx: true });

  const client = new AdbClient(transport);
  await client.connect();

  const first = await client.openTcpSocket(47351, { timeoutMs: 500 });
  await first.writeText('AUTH_CHALLENGE ' + 'a'.repeat(64) + '\n');
  const emptyReply = await first.readUntilLines(1, { timeoutMs: 60 });
  await first.close();
  assert.equal(emptyReply, '');

  const second = await client.openTcpSocket(47351, { timeoutMs: 500 });
  await second.writeText('PING\n');
  const reply = await second.readUntilLines(3, { timeoutMs: 500 });
  await second.close();
  assert.ok(reply.includes('PONG'));
  assert.equal(openCount, 2);
});
