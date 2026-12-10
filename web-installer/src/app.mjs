// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

import {
  AdbClient,
  IndexedDbCredentialStore,
  classifyUsbError,
  detectHostEnvironment,
  reconnectAdbBySerial,
} from './adb-usb.mjs';
import {
  INSTALL_STEPS,
  detectRootStrategy,
  probeDeviceRootState,
  runInstallation,
  runPreflight,
} from './installer.mjs';
import {
  classifyLocalFiles,
  fetchManifest,
  fetchReleaseCatalog,
  parseSha256Sums,
  peekZstdContentSize,
  resolveArtifactPlan,
  validateManifest,
} from './manifest.mjs';
import {
  DEVICE_PATHS,
  checkDataFreeSpace,
  redactTokenInText,
} from './protocol.mjs';

const credentialStore = new IndexedDbCredentialStore('pockd-installer');

const state = {
  hostEnv: detectHostEnvironment(),
  adb: null,
  preflight: null,
  rootMode: null,
  deviceProbe: null,
  catalog: null,
  manifest: null,
  localFiles: {
    apk: null,
    daemon: null,
    rootfs: null,
  },
  localChecksums: new Map(),
  busy: false,
  needsManualReconnect: false,
  abortController: null,
  ephemeralToken: '',
  stepState: new Map(INSTALL_STEPS.map((s) => [s.id, { status: 'pending', detail: '' }])),
};

const el = (id) => document.getElementById(id);

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 B';
  }
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${bytes} B`;
}

function appendLog(line) {
  const box = el('log-output');
  const stamp = new Date().toISOString().slice(11, 23);
  const safe = redactTokenInText(line, state.ephemeralToken);
  box.textContent += `[${stamp}] ${safe}\n`;
  box.scrollTop = box.scrollHeight;
}

function setStatus(id, text, kind = '') {
  const node = el(id);
  node.textContent = text;
  node.className = 'status-line';
  if (kind === 'ok') {
    node.classList.add('status-ok');
  } else if (kind === 'err') {
    node.classList.add('status-err');
  } else {
    node.classList.add('muted');
  }
}

function setPill(id, text, kind) {
  const node = el(id);
  node.textContent = text;
  node.className = `pill pill-${kind}`;
}

function renderMetaGrid(id, pairs) {
  const grid = el(id);
  grid.replaceChildren();
  for (const [label, value] of pairs) {
    const item = document.createElement('div');
    item.className = 'meta-item';
    const labelNode = document.createElement('span');
    labelNode.className = 'meta-label';
    labelNode.textContent = label;
    const valNode = document.createElement('span');
    valNode.className = 'meta-val';
    valNode.textContent = String(value);
    item.append(labelNode, valNode);
    grid.append(item);
  }
  grid.classList.remove('hidden');
}

function updateStep(id, status, detail = '') {
  state.stepState.set(id, { status, detail });
  renderStepList();
}

function resetInstallSteps() {
  for (const step of INSTALL_STEPS) {
    if (step.id === 'browser') {
      continue;
    }
    if ((step.id === 'connect' || step.id === 'preflight' || step.id === 'root') && state.adb && state.rootMode) {
      continue;
    }
    state.stepState.set(step.id, { status: 'pending', detail: '' });
  }
  renderStepList();
}

function renderStepList() {
  const list = el('step-list');
  list.replaceChildren();
  let completed = 0;
  for (const step of INSTALL_STEPS) {
    const cur = state.stepState.get(step.id) || { status: 'pending', detail: '' };
    if (cur.status === 'done' || cur.status === 'skipped') {
      completed += 1;
    }
    const li = document.createElement('li');
    li.className = `step-item step-item-${cur.status}`;

    const idx = document.createElement('span');
    idx.className = 'step-idx';
    idx.textContent = String(step.num).padStart(2, '0');

    const body = document.createElement('div');
    body.className = 'step-body';
    const title = document.createElement('span');
    title.className = 'step-title';
    title.textContent = step.title;
    body.append(title);
    if (cur.detail) {
      const detail = document.createElement('span');
      detail.className = 'step-detail';
      detail.textContent = cur.detail;
      body.append(detail);
    }

    const badge = document.createElement('span');
    badge.className = `pill pill-${cur.status}`;
    badge.textContent = cur.status;

    li.append(idx, body, badge);
    list.append(li);
  }
  el('step-count-badge').textContent = `${completed} / ${INSTALL_STEPS.length} steps`;
  el('rail-root-tag').textContent = `root: ${state.rootMode || '—'}`;
}

function makeCallout(kind, lead, parts) {
  const box = document.createElement('div');
  box.className = `callout callout-${kind}`;
  const strong = document.createElement('strong');
  strong.textContent = lead;
  box.append(strong);
  for (const part of parts) {
    if (typeof part === 'string') {
      box.append(document.createTextNode(part));
    } else if (part.code) {
      const code = document.createElement('code');
      code.textContent = part.code;
      box.append(code);
    } else if (part.strong) {
      const b = document.createElement('strong');
      b.textContent = part.strong;
      box.append(b);
    }
  }
  return box;
}

function renderEnvBanners() {
  const host = state.hostEnv;
  const container = el('env-banners');
  container.replaceChildren();

  const osLabel = host.os === 'unknown' ? 'Desktop' : host.os;
  if (host.isSupported) {
    el('env-badge').textContent = `WebUSB ready · ${osLabel}`;
    updateStep('browser', 'done', `Chromium WebUSB ready (${osLabel})`);
  } else {
    el('env-badge').textContent = `WebUSB unavailable · ${osLabel}`;
    updateStep('browser', 'error', 'Use Chrome, Edge, or Brave on desktop, or run install.sh');
    container.append(
      makeCallout('danger', 'WebUSB is unavailable in this browser. ', [
        'Use a desktop Chromium browser (Chrome, Edge, or Brave) over HTTPS or localhost, or run the CLI installer: ',
        { code: 'curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install.sh -o /tmp/pockd-install.sh && bash /tmp/pockd-install.sh --from-release' },
      ]),
    );
  }

  if (host.os === 'windows') {
    container.append(
      makeCallout('info', 'Windows USB driver note: ', [
        'Ensure the ',
        { strong: 'WinUSB' },
        ' driver (Google USB Driver or Zadig) is bound to the Android ADB interface, and run ',
        { code: 'adb kill-server' },
        ' if platform-tools are active.',
      ]),
    );
  } else if (host.os === 'linux') {
    container.append(
      makeCallout('info', 'Linux udev note: ', [
        'If Chrome reports ',
        { code: 'Access denied' },
        ', install ',
        { code: 'android-udev-rules' },
        ' or add a ',
        { code: '/etc/udev/rules.d/51-android.rules' },
        ' rule with ',
        { code: 'MODE="0666", TAG+="uaccess"' },
        ', then replug USB.',
      ]),
    );
  }
}

function getCurrentArtifactPlan() {
  return resolveArtifactPlan({
    manifest: state.manifest,
    localFiles: state.localFiles,
    localChecksums: state.localChecksums,
    distro: el('select-distro').value,
    rootfsMode: el('select-rootfs-mode').value,
    skipApp: el('chk-skip-app').checked,
    skipDaemon: el('chk-skip-daemon').checked,
  });
}

function renderLocalFileTable() {
  const box = el('local-files-table');
  box.replaceChildren();
  const entries = [];
  if (state.localFiles.apk) {
    entries.push(['APK', state.localFiles.apk.name, state.localFiles.apk.size, state.localChecksums.get(state.localFiles.apk.name)]);
  }
  if (state.localFiles.daemon) {
    entries.push(['Daemon', state.localFiles.daemon.name, state.localFiles.daemon.size, state.localChecksums.get(state.localFiles.daemon.name)]);
  }
  if (state.localFiles.rootfs?.file) {
    entries.push([
      `Rootfs (${state.localFiles.rootfs.compression})`,
      state.localFiles.rootfs.filename,
      state.localFiles.rootfs.file.size,
      state.localChecksums.get(state.localFiles.rootfs.filename),
    ]);
  }
  if (entries.length === 0) {
    box.classList.add('hidden');
    el('btn-clear-files').classList.add('hidden');
    return;
  }
  for (const [role, name, size, sha] of entries) {
    const row = document.createElement('div');
    row.className = 'file-row';
    const main = document.createElement('div');
    main.className = 'file-row-main';
    const badge = document.createElement('span');
    badge.className = 'file-role';
    badge.textContent = role;
    const fname = document.createElement('span');
    fname.className = 'file-name';
    fname.textContent = name;
    main.append(badge, fname);

    const meta = document.createElement('span');
    meta.className = 'file-meta';
    meta.textContent = sha ? `${formatBytes(size)} · sha256 listed` : formatBytes(size);

    row.append(main, meta);
    box.append(row);
  }
  box.classList.remove('hidden');
  el('btn-clear-files').classList.remove('hidden');
}

function refreshConfigurationUi() {
  const plan = getCurrentArtifactPlan();
  const rootfsMode = el('select-rootfs-mode').value;
  const skipApp = el('chk-skip-app').checked;
  const skipDaemon = el('chk-skip-daemon').checked;
  const noRestart = el('chk-no-restart').checked;
  const needStart = !skipDaemon && !(state.deviceProbe?.daemonRunning && noRestart);

  const missing = [];
  if (!skipApp && !plan.apk) {
    missing.push('APK');
  }
  if (needStart && !plan.daemon) {
    missing.push('arm64 daemon');
  }
  if (rootfsMode === 'install' && !plan.rootfs) {
    missing.push(`${el('select-distro').value} rootfs`);
  }

  const spaceBox = el('space-callout');
  let spaceOk = true;
  if (rootfsMode === 'install' && plan.rootfs && state.preflight?.dataSpace) {
    const estimatedRaw = plan.rootfs.rawBytes && !plan.rootfs.rawBytesEstimated
      ? plan.rootfs.rawBytes
      : Math.max(
        plan.rootfs.rawBytes || 0,
        (plan.rootfs.compressedBytes || 0) * (plan.rootfs.compression === 'none' ? 1 : 3),
      );
    const check = checkDataFreeSpace(state.preflight.dataSpace.availableBytes, estimatedRaw);
    spaceOk = check.ok;
    spaceBox.className = check.ok ? 'callout callout-ok' : 'callout callout-danger';
    spaceBox.textContent = check.ok
      ? `/data free space OK: ${formatBytes(check.availableBytes)} free (need at least ${formatBytes(check.requiredBytes)} including 512 MiB margin).`
      : `Insufficient /data free space: ${formatBytes(check.availableBytes)} free, need at least ${formatBytes(check.requiredBytes)} (staged image + 512 MiB margin).`;
  } else {
    spaceBox.className = 'callout hidden';
  }

  const existingBox = el('existing-rootfs-callout');
  if (state.deviceProbe?.hasRootfsImage) {
    existingBox.classList.remove('hidden');
    existingBox.textContent =
      rootfsMode === 'install'
        ? `Existing rootfs detected at ${DEVICE_PATHS.ROOTFS_IMAGE} (${formatBytes(state.deviceProbe.rootfsImageBytes)}). Replacing will write to a .part staging file and only overwrite after SHA-256 passes.`
        : `Existing rootfs preserved at ${DEVICE_PATHS.ROOTFS_IMAGE} (${formatBytes(state.deviceProbe.rootfsImageBytes)}). It will not be modified.`;
  } else {
    existingBox.classList.add('hidden');
  }

  if (missing.length === 0) {
    setPill('artifacts-pill', 'Ready', 'done');
  } else {
    setPill('artifacts-pill', `Need ${missing.join(', ')}`, 'pending');
  }

  const canInstall =
    !state.busy &&
    state.hostEnv.isSupported &&
    Boolean(state.adb) &&
    Boolean(state.rootMode) &&
    missing.length === 0 &&
    spaceOk;
  const isUpdate = Boolean(state.deviceProbe?.installedAppVersion || state.deviceProbe?.installedDaemonVersion);
  const willReplaceRootfs = rootfsMode === 'install' && Boolean(state.deviceProbe?.hasRootfsImage);
  const targetVer = state.manifest?.version ? ` (${state.manifest.version})` : '';
  el('btn-install').textContent = willReplaceRootfs
    ? `Replace rootfs & ${isUpdate ? 'Update' : 'Install'} pockd${targetVer}`
    : isUpdate
      ? `Update pockd${targetVer}`
      : `Install pockd${targetVer}`;
  el('btn-install').disabled = !canInstall;
  el('btn-connect').disabled = state.busy || !state.hostEnv.isSupported;
  el('btn-disconnect').classList.toggle('hidden', !state.adb || state.busy);
  el('btn-reconnect').classList.toggle('hidden', !state.needsManualReconnect || state.busy);

  const distro = el('select-distro').value;
  el('cli-fallback-cmd').textContent =
    `curl -fsSL https://raw.githubusercontent.com/iasnezhkov/pockd/main/install.sh -o /tmp/pockd-install.sh && bash /tmp/pockd-install.sh --from-release --distro ${distro}`;
}

function showUsbHelp(classified) {
  const box = el('usb-help-callout');
  box.replaceChildren();
  const strong = document.createElement('strong');
  strong.textContent = `${classified.code}: `;
  const msg = document.createElement('span');
  msg.textContent = classified.message;
  box.append(strong, msg);
  if (classified.code === 'USB_BUSY') {
    const actions = document.createElement('div');
    actions.className = 'callout-actions';
    const cmd = document.createElement('code');
    cmd.textContent = 'adb kill-server';
    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'btn btn-sm';
    copyBtn.textContent = 'Copy adb kill-server';
    copyBtn.addEventListener('click', () => {
      navigator.clipboard?.writeText('adb kill-server').catch(() => {});
    });
    const retryBtn = document.createElement('button');
    retryBtn.type = 'button';
    retryBtn.className = 'btn btn-sm btn-primary';
    retryBtn.textContent = 'Retry Connect';
    retryBtn.addEventListener('click', () => {
      handleConnect();
    });
    actions.append(cmd, copyBtn, retryBtn);
    box.append(actions);
  }
  box.className = 'callout callout-warn';
}

function hideUsbHelp() {
  el('usb-help-callout').className = 'callout callout-warn hidden';
}

async function disconnectCurrentAdb() {
  if (state.adb) {
    try {
      await state.adb.close();
    } catch {
    }
  }
  state.adb = null;
  state.preflight = null;
  state.rootMode = null;
  state.deviceProbe = null;
  state.needsManualReconnect = false;
  el('device-meta').classList.add('hidden');
  setPill('connect-pill', 'Disconnected', 'pending');
  setStatus('connect-status', 'Disconnected.');
  updateStep('connect', 'pending', '');
  updateStep('preflight', 'pending', '');
  updateStep('root', 'pending', '');
  refreshConfigurationUi();
}

async function inspectConnectedDevice(client) {
  setStatus('connect-status', 'Reading device ABI and /data free space…');
  updateStep('preflight', 'running', 'Reading device ABI and /data free space');
  const preflight = await runPreflight(client, { onLog: appendLog });
  state.preflight = preflight;
  updateStep('preflight', 'done', `${preflight.props.model || preflight.props.device} (${preflight.props.abi})`);

  setStatus('connect-status', 'Probing root access (su / adb root)…');
  updateStep('root', 'running', 'Probing su -c / su 0 / adb root');
  const preferredMethod = el('select-root-method').value;
  const rootRes = await detectRootStrategy(client, {
    preferredMethod,
    onLog: appendLog,
    reconnect: ({ serial, signal }) =>
      reconnectAdbBySerial({
        serial,
        credentialStore,
        signal,
        onLog: appendLog,
        onWaitingForApproval: () => el('auth-callout').classList.remove('hidden'),
      }),
  });
  state.adb = rootRes.adb;
  state.rootMode = rootRes.mode;
  state.needsManualReconnect = false;
  updateStep('root', 'done', `Ready (${rootRes.mode})`);

  setStatus('connect-status', 'Checking installed pockd app, daemon, and rootfs…');
  state.deviceProbe = await probeDeviceRootState(state.adb, state.rootMode);
  if (state.deviceProbe.hasRootfsImage) {
    el('select-rootfs-mode').value = 'keep';
  }

  renderMetaGrid('device-meta', [
    ['Device', `${preflight.props.manufacturer} ${preflight.props.model}`.trim() || preflight.props.device],
    ['ABI', preflight.props.abi],
    ['Android', `${preflight.props.release || '?'} (SDK ${preflight.props.sdkInt ?? '?'})`],
    ['/data free', formatBytes(preflight.dataSpace.availableBytes)],
    ['Root mode', state.rootMode],
    ['Installed app', state.deviceProbe.installedAppVersion || 'not installed'],
    ['Installed daemon', state.deviceProbe.installedDaemonVersion || 'not installed'],
    [
      'Existing rootfs',
      state.deviceProbe.hasRootfsImage
        ? `rootfs.img (${formatBytes(state.deviceProbe.rootfsImageBytes)})`
        : state.deviceProbe.hasRootfsDir
          ? 'extracted root/'
          : 'none',
    ],
  ]);

  setPill('connect-pill', `Connected · ${state.rootMode}`, 'done');
  setStatus('connect-status', 'Device verified and root access ready.', 'ok');
  refreshConfigurationUi();
}

async function handleConnect() {
  if (state.busy) {
    return;
  }
  hideUsbHelp();
  state.busy = true;
  setPill('connect-pill', 'Connecting…', 'running');
  setStatus('connect-status', 'Select your Android device in the browser USB picker…');
  updateStep('connect', 'running', 'Waiting for USB picker & ADB handshake');
  refreshConfigurationUi();

  try {
    if (state.adb) {
      await state.adb.close().catch(() => {});
      state.adb = null;
    }
    const client = await AdbClient.requestDevice({
      credentialStore,
      onLog: appendLog,
    });
    setStatus('connect-status', 'Running ADB handshake with device…');
    await client.connect({
      onWaitingForApproval() {
        el('auth-callout').classList.remove('hidden');
        setStatus('connect-status', 'Tap Allow on "Allow USB debugging?" on your Android device…');
      },
    });
    el('auth-callout').classList.add('hidden');
    state.adb = client;
    updateStep('connect', 'done', client.serial || 'USB ADB authorized');
    await inspectConnectedDevice(client);
  } catch (err) {
    el('auth-callout').classList.add('hidden');
    const classified = classifyUsbError(err, state.hostEnv);
    appendLog(`[connect] ${classified.code}: ${classified.message}`);
    if (classified.code === 'RECONNECT_MANUAL') {
      state.needsManualReconnect = true;
      setPill('connect-pill', 'Reconnect needed', 'running');
      updateStep('root', 'running', 'Click Reconnect USB after adbd restart');
    } else {
      setPill('connect-pill', 'Error', 'error');
      updateStep(state.adb ? 'root' : 'connect', 'error', classified.message);
    }
    showUsbHelp(classified);
    setStatus('connect-status', classified.message, 'err');
  } finally {
    state.busy = false;
    refreshConfigurationUi();
  }
}

function renderReleaseCatalogSelect() {
  const select = el('select-release-version');
  if (!select) {
    return;
  }
  select.replaceChildren();
  const releases = state.catalog?.releases || [];
  if (releases.length === 0) {
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = state.manifest
      ? `${state.manifest.version} (manifest loaded)`
      : 'No published release yet — drop local files below';
    select.append(opt);
    select.disabled = true;
    return;
  }
  for (const rel of releases) {
    const opt = document.createElement('option');
    opt.value = rel.manifestUrl;
    const tag = rel.prerelease ? `${rel.version} (pre-release)` : rel.version;
    const latestMark = state.catalog?.latest === rel.version ? ' · latest' : '';
    opt.textContent = `${tag}${latestMark}`;
    if (state.manifest && state.manifest.version === rel.version) {
      opt.selected = true;
    }
    select.append(opt);
  }
  select.disabled = false;
}

async function loadManifestFromUrl(url, { quiet = false } = {}) {
  const trimmed = String(url ?? '').trim();
  if (!trimmed) {
    if (!quiet) {
      setStatus('manifest-status', 'Enter a manifest URL or drop local files below.', 'err');
    }
    return false;
  }
  if (!quiet) {
    setStatus('manifest-status', `Loading ${trimmed}…`);
  }
  try {
    const manifest = await fetchManifest(trimmed);
    state.manifest = manifest;
    el('manifest-version-tag').textContent = manifest.version;
    for (const warning of manifest.warnings) {
      appendLog(`[manifest] warning: ${warning}`);
    }
    appendLog(`[manifest] loaded ${manifest.version} from ${trimmed}`);
    setStatus(
      'manifest-status',
      manifest.warnings.length > 0
        ? `Loaded ${manifest.version} with CORS warning — see diagnostic log or use local files.`
        : `Release ${manifest.version} ready (SHA-256 verified manifest).`,
      manifest.warnings.length > 0 ? '' : 'ok',
    );
    renderReleaseCatalogSelect();
    refreshConfigurationUi();
    return true;
  } catch (err) {
    state.manifest = null;
    el('manifest-version-tag').textContent = 'local / manual';
    appendLog(`[manifest] ${err.message}`);
    if (quiet) {
      setStatus(
        'manifest-status',
        'No published release on mirror yet — drop local release files below or build from source.',
      );
    } else {
      setStatus('manifest-status', err.message, 'err');
    }
    renderReleaseCatalogSelect();
    refreshConfigurationUi();
    return false;
  }
}

async function handleLoadManifest() {
  const url = el('input-manifest-url').value.trim();
  await loadManifestFromUrl(url, { quiet: false });
}

async function autoLoadOfficialReleases() {
  const rootEl = el('pockd-installer-root') || document.body;
  const catalogUrl = rootEl?.dataset?.catalogUrl || '';
  const manifestUrl = rootEl?.dataset?.manifestUrl || el('input-manifest-url')?.value || '';
  if (catalogUrl) {
    try {
      const catalog = await fetchReleaseCatalog(catalogUrl);
      if (catalog.releases.length > 0) {
        state.catalog = catalog;
        const chosen =
          catalog.releases.find((item) => item.version === catalog.latest) ||
          catalog.releases[0];
        if (el('input-manifest-url')) {
          el('input-manifest-url').value = chosen.manifestUrl;
        }
        renderReleaseCatalogSelect();
        const ok = await loadManifestFromUrl(chosen.manifestUrl, { quiet: true });
        if (ok) {
          return;
        }
      }
    } catch (err) {
      appendLog(`[catalog] ${err.message}`);
    }
  }
  if (manifestUrl) {
    await loadManifestFromUrl(manifestUrl, { quiet: true });
  } else {
    renderReleaseCatalogSelect();
  }
}

async function handleLocalFiles(fileList) {
  const classified = classifyLocalFiles(fileList);
  for (const w of classified.warnings) {
    appendLog(`[files] warning: ${w}`);
  }
  if (classified.sha256SumsFile) {
    try {
      const text = await classified.sha256SumsFile.text();
      state.localChecksums = parseSha256Sums(text);
      appendLog(`[files] loaded ${state.localChecksums.size} SHA-256 checksum(s) from ${classified.sha256SumsFile.name}`);
    } catch (err) {
      appendLog(`[files] failed to parse SHA256SUMS: ${err.message}`);
    }
  }
  if (classified.manifestFile) {
    try {
      const parsed = JSON.parse(await classified.manifestFile.text());
      state.manifest = validateManifest(parsed);
      el('manifest-version-tag').textContent = `${state.manifest.version} (local)`;
      appendLog(`[files] parsed local manifest ${state.manifest.version}`);
    } catch (err) {
      appendLog(`[files] failed to parse local manifest: ${err.message}`);
    }
  }
  if (classified.apk) {
    state.localFiles.apk = classified.apk;
    appendLog(`[files] selected APK ${classified.apk.name} (${formatBytes(classified.apk.size)})`);
  }
  if (classified.daemon) {
    state.localFiles.daemon = classified.daemon;
    appendLog(`[files] selected daemon ${classified.daemon.name} (${formatBytes(classified.daemon.size)})`);
  }
  if (classified.rootfs) {
    if (classified.rootfs.compression === 'zstd') {
      const zstRawSize = await peekZstdContentSize(classified.rootfs.file);
      if (zstRawSize) {
        classified.rootfs.rawBytes = zstRawSize;
        classified.rootfs.rawBytesEstimated = true;
      }
    }
    state.localFiles.rootfs = classified.rootfs;
    if (classified.rootfs.inferredDistro) {
      el('select-distro').value = classified.rootfs.inferredDistro;
    }
    if (!state.deviceProbe?.hasRootfsImage) {
      el('select-rootfs-mode').value = 'install';
    } else {
      appendLog('[files] existing rootfs detected on device; keeping "Keep existing" selected until you explicitly choose Install / replace');
    }
    appendLog(`[files] selected rootfs ${classified.rootfs.filename} (${classified.rootfs.compression})`);
  }
  renderLocalFileTable();
  refreshConfigurationUi();
}

async function handleInstall() {
  if (state.busy || !state.adb || !state.rootMode) {
    return;
  }
  const chosenRootfsMode = el('select-rootfs-mode').value;
  if (chosenRootfsMode === 'install' && state.deviceProbe?.hasRootfsImage) {
    const confirmed = typeof window !== 'undefined' && typeof window.confirm === 'function'
      ? window.confirm(
        `This will stop pockd and permanently overwrite ${DEVICE_PATHS.ROOTFS_IMAGE} (${formatBytes(state.deviceProbe.rootfsImageBytes)}). Continue?`,
      )
      : true;
    if (!confirmed) {
      return;
    }
  }
  const abortController = new AbortController();
  state.abortController = abortController;
  state.busy = true;
  state.ephemeralToken = '';
  el('result-card').classList.add('hidden');
  el('btn-cancel').classList.remove('hidden');
  el('transfer-progress-wrap').classList.add('hidden');
  setPill('install-pill', 'Installing…', 'running');
  setStatus('install-status', 'Running installation pipeline…');
  resetInstallSteps();
  refreshConfigurationUi();

  let wakeLock = null;
  try {
    if (navigator.wakeLock && typeof navigator.wakeLock.request === 'function') {
      wakeLock = await navigator.wakeLock.request('screen').catch(() => null);
    }
    const plan = getCurrentArtifactPlan();
    const port = Number.parseInt(el('input-port').value, 10) || 47351;
    const result = await runInstallation({
      adb: state.adb,
      rootMode: state.rootMode,
      preflight: null,
      deviceProbe: null,
      distro: el('select-distro').value,
      port,
      rootfsMode: chosenRootfsMode,
      skipApp: el('chk-skip-app').checked,
      skipDaemon: el('chk-skip-daemon').checked,
      noRestart: el('chk-no-restart').checked,
      artifacts: plan,
      signal: abortController.signal,
      onStep({ id, status, detail }) {
        updateStep(id, status, detail);
      },
      onProgress({ stage, filename, compressedRead, compressedTotal, decompressedWritten }) {
        const wrap = el('transfer-progress-wrap');
        wrap.classList.remove('hidden');
        const pct = compressedTotal > 0 ? Math.min(100, Math.round((compressedRead * 100) / compressedTotal)) : 0;
        el('transfer-progress').value = pct;
        el('transfer-progress-pct').textContent = `${pct}%`;
        el('transfer-progress-label').textContent =
          `${stage}: ${filename} · read ${formatBytes(compressedRead)} / written ${formatBytes(decompressedWritten)}`;
      },
      onLog: appendLog,
    });

    state.adb = result.adb;
    state.preflight = result.preflight;
    state.deviceProbe = result.deviceProbe;
    state.ephemeralToken = result.token;
    el('btn-copy-token').disabled = false;
    setPill('install-pill', 'Complete', 'done');
    setStatus('install-status', 'pockd installed, verified, and paired without waking the phone screen.', 'ok');

    renderMetaGrid('result-meta', [
      ['State', result.status?.state ?? 'ok'],
      ['Distro', result.status?.distro ?? result.distro],
      ['Launch mode', result.launchMode],
      ['PID', result.status?.pid ?? 0],
      ['Root mode', result.rootMode],
      ['Control port', `127.0.0.1:${result.port}`],
    ]);
    el('result-state-pill').textContent = String(result.status?.state ?? 'PONG').toUpperCase();
    const pairBox = el('result-pairing');
    pairBox.className = result.pairing.status === 'completed' ? 'callout callout-ok' : 'callout callout-warn';
    pairBox.textContent = result.pairing.message;
    el('result-card').classList.remove('hidden');
  } catch (err) {
    if (err?.name === 'AbortError') {
      setPill('install-pill', 'Cancelled', 'skipped');
      setStatus('install-status', 'Installation cancelled and partial staging files cleaned up.');
      appendLog('[install] cancelled by user');
    } else {
      setPill('install-pill', 'Failed', 'error');
      setStatus('install-status', err?.message || String(err), 'err');
      appendLog(`[install] ERROR: ${err?.message || err}`);
    }
  } finally {
    if (wakeLock) {
      await wakeLock.release().catch(() => {});
    }
    state.abortController = null;
    state.busy = false;
    el('btn-cancel').classList.add('hidden');
    refreshConfigurationUi();
  }
}

function bindEvents() {
  el('btn-connect').addEventListener('click', handleConnect);
  el('btn-reconnect').addEventListener('click', handleConnect);
  el('btn-disconnect').addEventListener('click', disconnectCurrentAdb);
  el('btn-load-manifest').addEventListener('click', handleLoadManifest);
  const releaseSelect = el('select-release-version');
  if (releaseSelect) {
    releaseSelect.addEventListener('change', async () => {
      const selectedUrl = releaseSelect.value;
      if (!selectedUrl) {
        return;
      }
      if (el('input-manifest-url')) {
        el('input-manifest-url').value = selectedUrl;
      }
      await loadManifestFromUrl(selectedUrl, { quiet: false });
    });
  }
  el('btn-install').addEventListener('click', handleInstall);
  el('btn-cancel').addEventListener('click', () => {
    if (state.abortController) {
      state.abortController.abort();
    }
  });

  el('input-local-files').addEventListener('change', (ev) => {
    handleLocalFiles(ev.target.files);
    ev.target.value = '';
  });

  el('btn-clear-files').addEventListener('click', () => {
    state.localFiles = { apk: null, daemon: null, rootfs: null };
    state.localChecksums = new Map();
    renderLocalFileTable();
    refreshConfigurationUi();
  });

  const dropZone = el('drop-zone');
  dropZone.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    dropZone.classList.add('drag-over');
  });
  dropZone.addEventListener('dragleave', () => {
    dropZone.classList.remove('drag-over');
  });
  dropZone.addEventListener('drop', (ev) => {
    ev.preventDefault();
    dropZone.classList.remove('drag-over');
    if (ev.dataTransfer?.files?.length) {
      handleLocalFiles(ev.dataTransfer.files);
    }
  });

  for (const id of ['select-rootfs-mode', 'select-distro', 'chk-skip-app', 'chk-skip-daemon', 'chk-no-restart', 'input-port']) {
    el(id).addEventListener('change', refreshConfigurationUi);
  }

  el('btn-copy-token').addEventListener('click', async () => {
    if (!state.ephemeralToken) {
      return;
    }
    try {
      await navigator.clipboard.writeText(state.ephemeralToken);
      setStatus('install-status', 'Token copied to clipboard (never stored in browser storage).', 'ok');
    } catch {
      setStatus('install-status', 'Clipboard write denied by browser.', 'err');
    }
  });

  el('btn-wipe-token').addEventListener('click', () => {
    state.ephemeralToken = '';
    el('btn-copy-token').disabled = true;
    setStatus('install-status', 'Token cleared from tab memory.');
  });

  el('btn-copy-cli').addEventListener('click', () => {
    navigator.clipboard?.writeText(el('cli-fallback-cmd').textContent).catch(() => {});
  });

  el('btn-copy-log').addEventListener('click', () => {
    navigator.clipboard?.writeText(el('log-output').textContent).catch(() => {});
  });

  el('btn-clear-log').addEventListener('click', () => {
    el('log-output').textContent = '';
  });
}

export function initPockdInstaller() {
  const manifestInput = el('input-manifest-url');
  const rootEl = el('pockd-installer-root') || document.body;
  const presetUrl = rootEl?.dataset?.manifestUrl;
  if (manifestInput && presetUrl) {
    manifestInput.value = presetUrl;
  }
  renderEnvBanners();
  renderStepList();
  bindEvents();
  refreshConfigurationUi();
  appendLog('[init] pockd WebUSB installer ready');
  autoLoadOfficialReleases().catch(() => {});
}

if (typeof document !== 'undefined' && el('step-list')) {
  initPockdInstaller();
}
