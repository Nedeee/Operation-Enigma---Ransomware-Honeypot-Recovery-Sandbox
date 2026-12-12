(function () {
  'use strict';

  const SSE_EVENT_TYPES = [
    'SANDBOX_RESET',
    'ATTACK_STARTED',
    'FILE_ENCRYPTED',
    'SIMULATION_STOPPED',
    'SIMULATION_COMPLETED',
    'HONEYPOT_ALERT',
    'HONEYPOT_WARNING',
    'FILE_RECOVERED',
    'RECOVERY_COMPLETED'
  ];

  const MAX_CONSOLE_ENTRIES = 200;

  const appState = {
    sandbox: null,
    selectedFileName: null,
    activeTab: 'entropy',
    eventSource: null,
    consoleCount: 0,
    initialAlertsLoaded: false,
    loadedKeyId: null,
    refreshTimer: null,
    busyAction: false
  };

  // DOM References
  const el = {
    sseBadge: document.getElementById('sse-badge'),
    sseStatusText: document.getElementById('sse-status-text'),
    monitorBadge: document.getElementById('monitor-badge'),
    monitorStatusText: document.getElementById('monitor-status-text'),
    sandboxPathValue: document.getElementById('sandbox-path-value'),
    btnChangeFolder: document.getElementById('btn-change-folder'),

    honeypotCard: document.getElementById('honeypot-switch-card'),
    honeypotToggle: document.getElementById('honeypot-toggle'),
    honeypotStateLabel: document.getElementById('honeypot-state-label'),
    honeypotModeDesc: document.getElementById('honeypot-mode-desc'),

    btnLaunchAttack: document.getElementById('btn-launch-attack'),
    btnNormalEdit: document.getElementById('btn-normal-edit'),
    btnRansomNote: document.getElementById('btn-ransom-note'),
    ransomNoteDot: document.getElementById('ransom-note-dot'),
    btnOpenRecovery: document.getElementById('btn-open-recovery'),
    btnResetSandbox: document.getElementById('btn-reset-sandbox'),
    btnAuditHistory: document.getElementById('btn-audit-history'),

    statusBanner: document.getElementById('status-banner'),
    statusBannerBadge: document.getElementById('status-banner-badge'),
    statusBannerMessage: document.getElementById('status-banner-message'),
    statusBannerClose: document.getElementById('status-banner-close'),

    kpiCleanValue: document.getElementById('kpi-clean-value'),
    kpiCleanSub: document.getElementById('kpi-clean-sub'),
    kpiCanaryValue: document.getElementById('kpi-canary-value'),
    kpiCanarySub: document.getElementById('kpi-canary-sub'),
    kpiEncryptedValue: document.getElementById('kpi-encrypted-value'),
    kpiEncryptedSub: document.getElementById('kpi-encrypted-sub'),
    kpiReactionValue: document.getElementById('kpi-reaction-value'),
    kpiReactionSub: document.getElementById('kpi-reaction-sub'),

    fileCountPill: document.getElementById('file-count-pill'),
    fileMatrixBody: document.getElementById('file-matrix-body'),

    tabBtnEntropy: document.getElementById('tab-btn-entropy'),
    tabBtnHistogram: document.getElementById('tab-btn-histogram'),
    panelEntropy: document.getElementById('panel-entropy'),
    panelHistogram: document.getElementById('panel-histogram'),
    entropyHoverReadout: document.getElementById('entropy-hover-readout'),
    histogramFileSelect: document.getElementById('histogram-file-select'),
    histogramStatsReadout: document.getElementById('histogram-stats-readout'),
    histogramInsightBox: document.getElementById('histogram-insight-box'),
    histogramInsightBadge: document.getElementById('histogram-insight-badge'),
    histogramHoverReadout: document.getElementById('histogram-hover-readout'),
    histogramInsightText: document.getElementById('histogram-insight-text'),

    eventCountPill: document.getElementById('event-count-pill'),
    btnClearConsole: document.getElementById('btn-clear-console'),
    socConsole: document.getElementById('soc-console'),

    // Dialogs
    folderDialog: document.getElementById('folder-dialog'),
    folderForm: document.getElementById('folder-form'),
    folderPathInput: document.getElementById('folder-path-input'),
    folderSeedCheckbox: document.getElementById('folder-seed-checkbox'),
    folderDialogFeedback: document.getElementById('folder-dialog-feedback'),
    btnTestSystemBlock: document.getElementById('btn-test-system-block'),
    btnApplyFolder: document.getElementById('btn-apply-folder'),

    ransomDialog: document.getElementById('ransom-dialog'),
    ransomNoteContent: document.getElementById('ransom-note-content'),
    btnRansomToRecovery: document.getElementById('btn-ransom-to-recovery'),

    recoveryDialog: document.getElementById('recovery-dialog'),
    recoveryKeyId: document.getElementById('recovery-key-id'),
    recoveryEncryptedCount: document.getElementById('recovery-encrypted-count'),
    btnLoadEscrowKey: document.getElementById('btn-load-escrow-key'),
    btnDownloadPem: document.getElementById('btn-download-pem'),
    pemFileUpload: document.getElementById('pem-file-upload'),
    recoveryPemInput: document.getElementById('recovery-pem-input'),
    recoveryDialogFeedback: document.getElementById('recovery-dialog-feedback'),
    btnExecuteRecovery: document.getElementById('btn-execute-recovery'),
    recoveryResultsSection: document.getElementById('recovery-results-section'),
    recoverySummaryBar: document.getElementById('recovery-summary-bar'),
    recoveryResultsBody: document.getElementById('recovery-results-body'),

    historyDialog: document.getElementById('history-dialog'),
    btnRefreshHistory: document.getElementById('btn-refresh-history'),
    historyRunsBody: document.getElementById('history-runs-body'),
    historyAlertsBody: document.getElementById('history-alerts-body')
  };

  let entropyChart = null;
  let histogramChart = null;

  // =========================================================================
  // Utilities & Safe DOM Helpers
  // =========================================================================

  function createEl(tag, className, textContent) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (textContent !== undefined && textContent !== null) {
      node.textContent = String(textContent);
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function formatShortHash(hash) {
    if (!hash || typeof hash !== 'string') return '—';
    return hash.length > 14 ? hash.slice(0, 12) + '…' : hash;
  }

  function formatTimestamp(isoString) {
    if (!isoString) return '--:--:--';
    const d = new Date(isoString);
    if (Number.isNaN(d.getTime())) {
      return String(isoString).slice(0, 19);
    }
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    const ss = String(d.getSeconds()).padStart(2, '0');
    const ms = String(d.getMilliseconds()).padStart(3, '0');
    return `${hh}:${mm}:${ss}.${ms}`;
  }

  function formatUtcDateTime(isoString) {
    if (!isoString) return '—';
    return String(isoString).replace('T', ' ').replace('Z', '').slice(0, 19);
  }

  async function apiJson(url, options) {
    const response = await fetch(url, options);
    const rawText = await response.text();
    let parsed = null;
    if (rawText) {
      try {
        parsed = JSON.parse(rawText);
      } catch (_) {
        parsed = null;
      }
    }
    if (!response.ok) {
      const msg = (parsed && parsed.error)
        ? parsed.error
        : (rawText || `HTTP ${response.status} ${response.statusText}`);
      const error = new Error(msg);
      error.status = response.status;
      error.payload = parsed;
      throw error;
    }
    return parsed;
  }

  function showStatusBanner(tone, badge, message) {
    el.statusBanner.dataset.tone = tone;
    el.statusBannerBadge.textContent = badge;
    el.statusBannerMessage.textContent = message;
    el.statusBanner.hidden = false;
  }

  function hideStatusBanner() {
    el.statusBanner.hidden = true;
  }

  function setDialogFeedback(node, tone, message) {
    if (!message) {
      node.hidden = true;
      node.textContent = '';
      return;
    }
    node.dataset.tone = tone;
    node.textContent = message;
    node.hidden = false;
  }

  function statusDescriptor(status) {
    switch (status) {
      case 'CLEAN':
        return { label: 'CLEAN', cls: 'chip-clean' };
      case 'CANARY':
        return { label: 'CANARY TRAP', cls: 'chip-canary' };
      case 'ENCRYPTED':
        return { label: 'ENCRYPTED', cls: 'chip-encrypted' };
      case 'CANARY_TRIGGERED':
        return { label: 'CANARY TRIGGERED', cls: 'chip-triggered' };
      case 'SAVED':
        return { label: 'SAVED BY HONEYPOT', cls: 'chip-saved' };
      case 'RECOVERED':
        return { label: 'RECOVERED ✓', cls: 'chip-recovered' };
      case 'INTEGRITY_FAILED':
        return { label: 'INTEGRITY FAILED', cls: 'chip-failed' };
      default:
        return { label: status || 'UNKNOWN', cls: 'chip-info' };
    }
  }

  // =========================================================================
  // Native <dialog> Enhancements (modern-web-guidance: dialog & light-dismiss)
  // =========================================================================

  function initDialogs() {
    const dialogs = document.querySelectorAll('dialog.soc-dialog');

    dialogs.forEach((dialog) => {
      // Reset returnValue on close so stale values never leak on subsequent Esc/dismissals
      dialog.addEventListener('close', () => {
        dialog.returnValue = '';
      });
    });

    // Wire explicit cancel/close buttons inside dialogs
    document.querySelectorAll('[data-close-dialog]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetId = btn.getAttribute('data-close-dialog');
        const targetDialog = targetId ? document.getElementById(targetId) : null;
        if (targetDialog && targetDialog.open) {
          targetDialog.close('cancel');
        }
      });
    });

    // Fallback for browsers without native <dialog closedby="any"> support (e.g., Safari)
    if (!('closedBy' in HTMLDialogElement.prototype)) {
      const isOutside = (event, dialog) => {
        const r = dialog.getBoundingClientRect();
        return (
          event.clientX < r.left ||
          event.clientX > r.right ||
          event.clientY < r.top ||
          event.clientY > r.bottom
        );
      };

      document.querySelectorAll('dialog[closedby="any"]').forEach((dialog) => {
        let pressedOutside = false;
        dialog.addEventListener('pointerdown', (event) => {
          pressedOutside = isOutside(event, dialog);
        });
        dialog.addEventListener('pointerup', (event) => {
          if (pressedOutside && isOutside(event, dialog) && dialog.open) {
            dialog.close();
          }
          pressedOutside = false;
        });
      });
    }
  }

  // =========================================================================
  // Rendering: State, KPIs, File Matrix, Charts
  // =========================================================================

  function renderState(state) {
    appState.sandbox = state;

    // Sandbox path & WatchService telemetry
    el.sandboxPathValue.textContent = state.sandboxPath || '—';
    el.sandboxPathValue.title = state.sandboxPath || '';

    if (state.monitorActive) {
      el.monitorBadge.dataset.state = 'monitoring';
      el.monitorStatusText.textContent = 'MONITORING';
    } else {
      el.monitorBadge.dataset.state = 'standby';
      el.monitorStatusText.textContent = 'STANDBY';
    }

    // Honeypot toggle card
    el.honeypotToggle.checked = Boolean(state.honeypotEnabled);
    el.honeypotStateLabel.textContent = state.honeypotEnabled ? 'ON' : 'OFF';
    el.honeypotCard.classList.toggle('is-disabled-mode', !state.honeypotEnabled);
    el.honeypotModeDesc.textContent = state.honeypotEnabled
      ? 'Canary traps armed · Kill-switch ≥ 7.50 bits/byte'
      : 'Unprotected mode · Canary traps removed';

    // Button enabled/disabled states
    const isBusy = Boolean(state.simulationRunning) || appState.busyAction;
    const hasEncrypted = (state.encryptedFiles || 0) > 0;

    el.honeypotToggle.disabled = isBusy || hasEncrypted;
    el.honeypotCard.title = hasEncrypted
      ? 'Recover or reset the sandbox before toggling honeypot defense'
      : '';

    el.btnChangeFolder.disabled = isBusy || hasEncrypted;
    el.btnLaunchAttack.disabled = isBusy || hasEncrypted;
    el.btnNormalEdit.disabled = isBusy || hasEncrypted || !state.honeypotEnabled;
    el.btnResetSandbox.disabled = isBusy;

    // Highlight RSA Recovery button & ransom dot when encrypted files or ransom note exist
    const hasNote = Boolean(state.ransomNote && state.ransomNote.trim().length > 0);
    el.ransomNoteDot.hidden = !hasNote;
    el.btnOpenRecovery.classList.toggle('is-highlighted', hasEncrypted);

    // KPI Cards
    const protectedTotal = (state.cleanFiles || 0) + (state.savedFiles || 0) + (state.recoveredFiles || 0);
    el.kpiCleanValue.textContent = String(protectedTotal);
    el.kpiCleanSub.textContent = `${state.cleanFiles || 0} clean · ${state.savedFiles || 0} saved · ${state.recoveredFiles || 0} recovered`;

    el.kpiCanaryValue.textContent = String(state.canaryFiles || 0);
    const triggeredCanaries = (state.files || []).filter((f) => f.status === 'CANARY_TRIGGERED').length;
    if (!state.honeypotEnabled && (state.canaryFiles || 0) === 0) {
      el.kpiCanarySub.textContent = 'Defense disabled (0 traps)';
    } else if (triggeredCanaries > 0) {
      el.kpiCanarySub.textContent = `${triggeredCanaries} trap(s) triggered kill-switch`;
    } else {
      el.kpiCanarySub.textContent = state.monitorActive ? 'Armed · WatchService active' : 'Planted in sandbox vault';
    }

    el.kpiEncryptedValue.textContent = String(state.encryptedFiles || 0);
    el.kpiEncryptedSub.textContent = `${state.encryptedFiles || 0} of ${state.totalFiles || 0} targets encrypted`;

    // Honeypot Reaction KPI
    const latestRun = state.latestRun;
    const hasPostRunState = (state.encryptedFiles || 0) > 0 || (state.savedFiles || 0) > 0 || (state.recoveredFiles || 0) > 0;
    if (hasPostRunState && latestRun && latestRun.reactionTimeMs !== null && latestRun.reactionTimeMs !== undefined) {
      el.kpiReactionValue.textContent = `${latestRun.reactionTimeMs} ms`;
      el.kpiReactionSub.textContent = `${latestRun.savedFiles || 0} file(s) saved by kill-switch`;
    } else if (hasPostRunState && latestRun && latestRun.status === 'ENCRYPTED_COMPLETE') {
      el.kpiReactionValue.textContent = 'Unprotected';
      el.kpiReactionSub.textContent = `0 saved · ${latestRun.encryptedFiles || 0}/${latestRun.totalFiles || 0} encrypted`;
    } else if (state.simulationRunning) {
      el.kpiReactionValue.textContent = 'Active...';
      el.kpiReactionSub.textContent = 'Monitoring entropy in real time';
    } else if (state.honeypotEnabled) {
      el.kpiReactionValue.textContent = 'Armed';
      el.kpiReactionSub.textContent = 'Threshold ≥ 7.50 bits/byte';
    } else {
      el.kpiReactionValue.textContent = 'Disabled';
      el.kpiReactionSub.textContent = 'Honeypot kill-switch off';
    }

    // Update Recovery Modal metadata strip if open or next opened
    el.recoveryKeyId.textContent = (latestRun && latestRun.keyId) ? latestRun.keyId : '—';
    el.recoveryEncryptedCount.textContent = String(state.encryptedFiles || 0);

    // Sync selected file
    const files = Array.isArray(state.files) ? state.files : [];
    const stillExists = files.some((f) => f.fileName === appState.selectedFileName);
    if (!stillExists) {
      appState.selectedFileName = files.length > 0 ? files[0].fileName : null;
    }

    // Render File Matrix, Histogram Select, and Entropy Chart
    renderFileMatrix(files);
    syncHistogramFileSelect(files);
    if (entropyChart) {
      entropyChart.setData(files, appState.selectedFileName);
    }

    // Pre-populate SOC console with persisted recent alerts on first load
    if (!appState.initialAlertsLoaded && Array.isArray(state.recentAlerts)) {
      appState.initialAlertsLoaded = true;
      if (state.recentAlerts.length > 0) {
        const ordered = state.recentAlerts.slice().reverse();
        ordered.forEach((alert) => {
          appendConsoleEntry({
            timestamp: alert.triggeredAt,
            severity: alert.severity === 'CRITICAL' ? 'CRITICAL' : (alert.severity === 'WARNING' ? 'WARNING' : 'INFO'),
            badge: alert.eventType || alert.severity || 'ALERT',
            fileName: alert.fileName,
            entropy: alert.measuredEntropy,
            message: alert.message
          });
        });
      }
    }
  }

  function renderFileMatrix(files) {
    el.fileCountPill.textContent = `${files.length} file${files.length === 1 ? '' : 's'}`;
    clearNode(el.fileMatrixBody);

    if (!files.length) {
      const tr = createEl('tr');
      const td = createEl('td', 'empty-cell', 'Sandbox vault contains no target files. Reset demo sandbox to seed files.');
      td.colSpan = 5;
      tr.appendChild(td);
      el.fileMatrixBody.appendChild(tr);
      return;
    }

    const fragment = document.createDocumentFragment();

    files.forEach((entry, index) => {
      const tr = document.createElement('tr');
      const isSelected = entry.fileName === appState.selectedFileName;
      if (isSelected) {
        tr.classList.add('is-selected');
      }
      tr.setAttribute('aria-selected', isSelected ? 'true' : 'false');
      tr.tabIndex = 0;

      const selectRow = () => selectFileForInspection(entry.fileName, true);
      tr.addEventListener('click', selectRow);
      tr.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          selectRow();
        }
      });

      // Column 1: #
      const tdIdx = createEl('td', 'col-idx mono', `#${index + 1}`);
      tr.appendChild(tdIdx);

      // Column 2: File (<th scope="row"> for responsive-table sticky row header semantics)
      const thFile = document.createElement('th');
      thFile.scope = 'row';
      const fileCell = createEl('div', 'file-cell-main');
      const nameLine = createEl('div', 'file-name-line');
      nameLine.appendChild(createEl('span', 'file-name-text', entry.fileName));
      if (entry.canary) {
        nameLine.appendChild(createEl('span', 'canary-micro-tag', 'CANARY'));
      }
      fileCell.appendChild(nameLine);
      fileCell.appendChild(createEl('span', 'file-size-sub', formatBytes(entry.sizeBytes)));
      thFile.appendChild(fileCell);
      tr.appendChild(thFile);

      // Column 3: Status
      const tdStatus = createEl('td');
      const desc = statusDescriptor(entry.status);
      tdStatus.appendChild(createEl('span', `status-chip ${desc.cls}`, desc.label));
      tr.appendChild(tdStatus);

      // Column 4: Shannon Entropy progress bar
      const tdEntropy = createEl('td', 'entropy-cell');
      const initH = Number(entry.initialEntropy || 0);
      const currH = Number(entry.currentEntropy || 0);
      const isHigh = Boolean(entry.encrypted) || currH >= 7.5;

      const numRow = createEl('div', 'entropy-numbers mono');
      const curSpan = createEl('span', isHigh ? 'entropy-current is-high' : 'entropy-current', currH.toFixed(2));
      const baseSpan = createEl('span', 'entropy-baseline', `base ${initH.toFixed(2)}`);
      numRow.appendChild(curSpan);
      numRow.appendChild(baseSpan);

      const meter = createEl('div', 'entropy-meter');
      const pct = Math.max(0, Math.min(100, (currH / 8.0) * 100));
      const fill = createEl('div', isHigh ? 'entropy-fill is-high' : 'entropy-fill is-safe');
      fill.style.width = `${pct.toFixed(1)}%`;
      const tick = createEl('span', 'entropy-threshold-tick');
      tick.title = 'Honeypot threshold: 7.50 bits/byte';
      meter.appendChild(fill);
      meter.appendChild(tick);

      tdEntropy.appendChild(numRow);
      tdEntropy.appendChild(meter);
      tr.appendChild(tdEntropy);

      // Column 5: SHA-256
      const tdHash = createEl('td');
      const hashWrap = createEl('div', 'hash-cell');
      const shortHash = createEl('span', 'hash-short mono', formatShortHash(entry.currentSha256));
      shortHash.title = `Current SHA-256: ${entry.currentSha256 || '—'}\nBaseline SHA-256: ${entry.initialSha256 || '—'}`;
      const matchBadge = createEl(
        'span',
        entry.sha256Match ? 'hash-badge is-match' : 'hash-badge is-mismatch',
        entry.sha256Match ? 'MATCH ✓' : 'MODIFIED'
      );
      hashWrap.appendChild(shortHash);
      hashWrap.appendChild(matchBadge);
      tdHash.appendChild(hashWrap);
      tr.appendChild(tdHash);

      fragment.appendChild(tr);
    });

    el.fileMatrixBody.appendChild(fragment);
  }

  function syncHistogramFileSelect(files) {
    const prevValue = appState.selectedFileName;
    clearNode(el.histogramFileSelect);
    files.forEach((f) => {
      const opt = document.createElement('option');
      opt.value = f.fileName;
      opt.textContent = f.canary ? `${f.fileName} [CANARY]` : f.fileName;
      if (f.fileName === prevValue) {
        opt.selected = true;
      }
      el.histogramFileSelect.appendChild(opt);
    });
  }

  // =========================================================================
  // Tabs & Byte Histogram Inspection
  // =========================================================================

  function switchLabTab(tabName) {
    appState.activeTab = tabName;
    const isEntropy = tabName === 'entropy';

    el.tabBtnEntropy.classList.toggle('is-active', isEntropy);
    el.tabBtnEntropy.setAttribute('aria-selected', isEntropy ? 'true' : 'false');
    el.panelEntropy.hidden = !isEntropy;

    el.tabBtnHistogram.classList.toggle('is-active', !isEntropy);
    el.tabBtnHistogram.setAttribute('aria-selected', !isEntropy ? 'true' : 'false');
    el.panelHistogram.hidden = isEntropy;

    requestAnimationFrame(() => {
      if (isEntropy && entropyChart) {
        entropyChart.render();
      } else if (!isEntropy) {
        if (appState.selectedFileName) {
          loadFileHistogram(appState.selectedFileName);
        } else if (histogramChart) {
          histogramChart.render();
        }
      }
    });
  }

  function selectFileForInspection(fileName, openHistogramTab) {
    if (!fileName) return;
    appState.selectedFileName = fileName;

    if (appState.sandbox && Array.isArray(appState.sandbox.files)) {
      renderFileMatrix(appState.sandbox.files);
      el.histogramFileSelect.value = fileName;
      if (entropyChart) {
        entropyChart.setSelectedFile(fileName);
      }
    }

    if (openHistogramTab) {
      switchLabTab('histogram');
    } else {
      loadFileHistogram(fileName);
    }
  }

  async function loadFileHistogram(fileName) {
    if (!fileName) return;
    el.histogramStatsReadout.textContent = `Loading ${fileName}...`;
    try {
      const data = await apiJson(`/api/sandbox/files/${encodeURIComponent(fileName)}/histogram`);
      if (appState.selectedFileName !== fileName) {
        return; // stale response
      }
      const initH = Number(data.initialEntropy || 0);
      const currH = Number(data.currentEntropy || 0);
      const stateTag = data.encrypted ? 'AES-256-GCM CIPHERTEXT' : 'PLAINTEXT';
      el.histogramStatsReadout.textContent = `${data.fileName} · ${stateTag} · H₀=${initH.toFixed(2)} → H=${currH.toFixed(2)} bits/B`;

      updateHistogramInsight(data);
      if (histogramChart) {
        histogramChart.setData(data);
      }
    } catch (error) {
      el.histogramStatsReadout.textContent = `Histogram unavailable: ${error.message}`;
    }
  }

  function updateHistogramInsight(data) {
    const counts = Array.isArray(data.histogram) ? data.histogram : [];
    const total = counts.reduce((acc, v) => acc + (v || 0), 0);
    let asciiCount = 0;
    let nonZeroBuckets = 0;
    for (let i = 0; i < counts.length; i++) {
      if (counts[i] > 0) {
        nonZeroBuckets++;
        if (i >= 0x20 && i <= 0x7e) {
          asciiCount += counts[i];
        }
      }
    }
    const asciiPct = total > 0 ? (asciiCount / total) * 100 : 0;
    const currH = Number(data.currentEntropy || 0);

    el.histogramInsightBox.classList.toggle('is-encrypted', Boolean(data.encrypted));
    el.histogramHoverReadout.textContent = `${nonZeroBuckets}/256 active byte values · ${asciiPct.toFixed(1)}% in Printable ASCII`;

    if (data.encrypted) {
      el.histogramInsightBadge.textContent = 'AES-256-GCM PSEUDORANDOM UNIFORMITY DETECTED';
      el.histogramInsightText.textContent =
        `After AES-256-GCM encryption, "${data.fileName}" populates ${nonZeroBuckets}/256 byte values almost uniformly across 0x00–0xFF (only ${asciiPct.toFixed(1)}% in printable ASCII). Shannon entropy jumps from ${Number(data.initialEntropy || 0).toFixed(2)} to ${currH.toFixed(2)} bits/byte, exceeding the 7.50 Honeypot trigger threshold.`;
    } else if (data.fileName && data.fileName.toLowerCase().endsWith('.bmp')) {
      el.histogramInsightBadge.textContent = 'STRUCTURED UNCOMPRESSED BITMAP PLAINTEXT';
      el.histogramInsightText.textContent =
        `"${data.fileName}" is a structured 24-bit uncompressed BMP with a compact geometric color palette (${nonZeroBuckets}/256 distinct byte values, H = ${currH.toFixed(2)} bits/byte). Its sparse histogram contrasts sharply with the flat 256-bucket distribution produced by AES-256-GCM.`;
    } else {
      el.histogramInsightBadge.textContent = 'STRUCTURED PLAINTEXT (ASCII CONCENTRATION)';
      el.histogramInsightText.textContent =
        `Unencrypted "${data.fileName}" concentrates ${asciiPct.toFixed(1)}% of its bytes inside the Printable ASCII band (0x20–0x7E) using only ${nonZeroBuckets}/256 distinct byte values (H = ${currH.toFixed(2)} bits/byte). Because human-readable formats repeat symbols heavily, Shannon entropy remains well below 7.50.`;
    }
  }

  // =========================================================================
  // Live SOC Alert & Event Console + SSE Stream
  // =========================================================================

  function appendConsoleEntry({ timestamp, severity, badge, fileName, entropy, message }) {
    const emptyMsg = el.socConsole.querySelector('.console-empty');
    if (emptyMsg) {
      emptyMsg.remove();
    }

    const sev = severity || 'INFO';
    const row = createEl('div', 'console-entry');
    row.dataset.severity = sev;

    row.appendChild(createEl('span', 'console-time', formatTimestamp(timestamp)));

    const chipClass = sev === 'CRITICAL'
      ? 'chip-critical'
      : (sev === 'WARNING' ? 'chip-warning' : (sev === 'RECOVERY' ? 'chip-emerald' : 'chip-cyan'));
    row.appendChild(createEl('span', `severity-chip ${chipClass}`, badge || sev));

    const body = createEl('div', 'console-body');
    if (fileName) {
      body.appendChild(createEl('span', 'console-file-tag', fileName));
    }
    if (entropy !== null && entropy !== undefined && !Number.isNaN(Number(entropy))) {
      body.appendChild(createEl('span', 'console-entropy-tag', `H=${Number(entropy).toFixed(2)}`));
    }
    body.appendChild(createEl('span', '', message || ''));
    row.appendChild(body);

    el.socConsole.appendChild(row);
    while (el.socConsole.children.length > MAX_CONSOLE_ENTRIES) {
      el.socConsole.removeChild(el.socConsole.firstChild);
    }

    appState.consoleCount++;
    el.eventCountPill.textContent = `${appState.consoleCount} event${appState.consoleCount === 1 ? '' : 's'}`;
    el.socConsole.scrollTop = el.socConsole.scrollHeight;
  }

  function mapEventSeverity(type) {
    switch (type) {
      case 'HONEYPOT_ALERT':
      case 'SIMULATION_STOPPED':
        return { severity: 'CRITICAL', badge: type };
      case 'HONEYPOT_WARNING':
        return { severity: 'WARNING', badge: type };
      case 'FILE_ENCRYPTED':
      case 'ATTACK_STARTED':
      case 'SIMULATION_COMPLETED':
        return { severity: 'WARNING', badge: type };
      case 'FILE_RECOVERED':
      case 'RECOVERY_COMPLETED':
        return { severity: 'RECOVERY', badge: type };
      default:
        return { severity: 'INFO', badge: type || 'EVENT' };
    }
  }

  function scheduleStateRefresh(immediate) {
    if (immediate) {
      if (appState.refreshTimer) {
        clearTimeout(appState.refreshTimer);
        appState.refreshTimer = null;
      }
      refreshStateAndHistogram();
      return;
    }
    if (appState.refreshTimer) {
      return;
    }
    appState.refreshTimer = setTimeout(() => {
      appState.refreshTimer = null;
      refreshStateAndHistogram();
    }, 120);
  }

  function clearRecoveryKeyState() {
    if (el.recoveryPemInput) {
      el.recoveryPemInput.value = '';
    }
    if (el.pemFileUpload) {
      el.pemFileUpload.value = '';
    }
    appState.loadedKeyId = null;
  }

  function handleSseEvent(rawEvent) {
    let eventObj = null;
    try {
      eventObj = JSON.parse(rawEvent.data);
    } catch (_) {
      return;
    }
    const type = eventObj.type || rawEvent.type || 'EVENT';
    const mapped = mapEventSeverity(type);

    appendConsoleEntry({
      timestamp: eventObj.timestamp || new Date().toISOString(),
      severity: mapped.severity,
      badge: mapped.badge,
      fileName: eventObj.fileName,
      entropy: eventObj.entropy,
      message: eventObj.message
    });

    const isTerminal = (
      type === 'SIMULATION_STOPPED' ||
      type === 'SIMULATION_COMPLETED' ||
      type === 'RECOVERY_COMPLETED' ||
      type === 'HONEYPOT_ALERT' ||
      type === 'HONEYPOT_WARNING' ||
      type === 'SANDBOX_RESET'
    );

    if (type === 'ATTACK_STARTED') {
      clearRecoveryKeyState();
      el.recoveryResultsSection.hidden = true;
      clearNode(el.recoveryResultsBody);
    } else if (type === 'SIMULATION_STOPPED') {
      showStatusBanner('success', 'KILL-SWITCH', eventObj.message || 'Attack stopped by honeypot defense.');
    } else if (type === 'SIMULATION_COMPLETED') {
      showStatusBanner('error', 'ENCRYPTED', eventObj.message || 'Unprotected attack simulation completed.');
    } else if (type === 'HONEYPOT_WARNING') {
      showStatusBanner('warning', 'CANARY WARNING', eventObj.message || 'Normal plaintext edit detected on canary.');
    } else if (type === 'RECOVERY_COMPLETED') {
      showStatusBanner('success', 'RECOVERED', eventObj.message || 'Recovery completed.');
    }

    scheduleStateRefresh(isTerminal);
  }

  function connectSse() {
    if (appState.eventSource) {
      appState.eventSource.close();
    }
    el.sseBadge.dataset.state = 'connecting';
    el.sseStatusText.textContent = 'CONNECTING';

    const source = new EventSource('/api/sandbox/events');
    appState.eventSource = source;

    source.onopen = () => {
      el.sseBadge.dataset.state = 'live';
      el.sseStatusText.textContent = 'LIVE';
    };

    source.onerror = () => {
      if (source.readyState === EventSource.CLOSED) {
        el.sseBadge.dataset.state = 'offline';
        el.sseStatusText.textContent = 'OFFLINE';
      } else {
        el.sseBadge.dataset.state = 'connecting';
        el.sseStatusText.textContent = 'RECONNECTING';
      }
    };

    source.onmessage = handleSseEvent;
    SSE_EVENT_TYPES.forEach((eventName) => {
      source.addEventListener(eventName, handleSseEvent);
    });
  }

  // =========================================================================
  // Backend Actions
  // =========================================================================

  async function refreshStateAndHistogram() {
    try {
      const state = await apiJson('/api/sandbox/state');
      renderState(state);
      if (state.simulationRunning) {
        setTimeout(() => {
          if (appState.sandbox && appState.sandbox.simulationRunning) {
            scheduleStateRefresh(false);
          }
        }, 400);
      }
      if (appState.activeTab === 'histogram' && appState.selectedFileName) {
        loadFileHistogram(appState.selectedFileName);
      }
    } catch (error) {
      showStatusBanner('error', 'SYNC ERROR', `Failed to load sandbox state: ${error.message}`);
    }
  }

  async function handleToggleHoneypot() {
    const desired = el.honeypotToggle.checked;
    const prevSelected = appState.selectedFileName;
    appState.busyAction = true;
    try {
      const state = await apiJson('/api/sandbox/honeypot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: desired })
      });
      renderState(state);
      if (appState.selectedFileName && appState.selectedFileName !== prevSelected) {
        loadFileHistogram(appState.selectedFileName);
      }
      showStatusBanner(
        desired ? 'success' : 'warning',
        desired ? 'HONEYPOT ON' : 'HONEYPOT OFF',
        desired
          ? 'Active Honeypot Defense armed: 3 canary traps planted and Java NIO WatchService monitoring.'
          : 'Active Honeypot Defense disabled: canary traps removed (unprotected baseline mode).'
      );
    } catch (error) {
      el.honeypotToggle.checked = !desired;
      showStatusBanner('error', 'TOGGLE BLOCKED', error.message);
    } finally {
      appState.busyAction = false;
      if (appState.sandbox) renderState(appState.sandbox);
    }
  }

  async function handleLaunchAttack() {
    if (!appState.sandbox) return;
    appState.busyAction = true;
    renderState(appState.sandbox);
    try {
      const honeypotEnabled = Boolean(appState.sandbox.honeypotEnabled);
      await apiJson('/api/sandbox/simulate-attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ honeypotEnabled, async: true })
      });
      showStatusBanner(
        'info',
        'SIMULATION',
        honeypotEnabled
          ? 'Ransomware simulation launched against honeypot-protected sandbox...'
          : 'Ransomware simulation launched in unprotected mode...'
      );
      scheduleStateRefresh(true);
    } catch (error) {
      showStatusBanner('error', 'ATTACK ERROR', error.message);
    } finally {
      appState.busyAction = false;
      if (appState.sandbox) renderState(appState.sandbox);
    }
  }

  async function handleNormalCanaryEdit() {
    appState.busyAction = true;
    if (appState.sandbox) renderState(appState.sandbox);
    try {
      const result = await apiJson('/api/sandbox/simulate-normal-edit', { method: 'POST' });
      const entropyVal = Number(result.currentEntropy || 0).toFixed(2);
      showStatusBanner(
        'warning',
        'CANARY EDIT',
        `Appended normal plaintext audit lines to ${result.editedFile} (entropy ${entropyVal} bits/byte < 7.50 — WARNING only, kill-switch not tripped).`
      );
      setTimeout(() => refreshStateAndHistogram(), 250);
    } catch (error) {
      showStatusBanner('error', 'CANARY EDIT FAILED', error.message);
    } finally {
      appState.busyAction = false;
      if (appState.sandbox) renderState(appState.sandbox);
    }
  }

  async function handleResetSandbox() {
    const honeypotEnabled = appState.sandbox ? Boolean(appState.sandbox.honeypotEnabled) : true;
    appState.busyAction = true;
    if (appState.sandbox) renderState(appState.sandbox);
    try {
      const state = await apiJson('/api/sandbox/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ honeypotEnabled })
      });
      clearRecoveryKeyState();
      el.recoveryResultsSection.hidden = true;
      clearNode(el.recoveryResultsBody);
      setDialogFeedback(el.recoveryDialogFeedback, 'info', '');
      renderState(state);
      if (appState.activeTab === 'histogram' && appState.selectedFileName) {
        loadFileHistogram(appState.selectedFileName);
      }
      showStatusBanner('success', 'RESET COMPLETE', `Sandbox vault restored to clean baseline (${state.totalFiles} files).`);
    } catch (error) {
      showStatusBanner('error', 'RESET FAILED', error.message);
    } finally {
      appState.busyAction = false;
      if (appState.sandbox) renderState(appState.sandbox);
    }
  }

  // =========================================================================
  // Modal 1: Change Sandbox Folder
  // =========================================================================

  function openFolderDialog() {
    el.folderPathInput.value = (appState.sandbox && appState.sandbox.sandboxPath)
      ? appState.sandbox.sandboxPath
      : './sandbox_vault';
    el.folderSeedCheckbox.checked = true;
    setDialogFeedback(el.folderDialogFeedback, 'info', '');
    el.folderDialog.showModal();
  }

  async function submitSandboxFolder(pathValue, seedDemoFiles, isSecurityBlockDemo) {
    setDialogFeedback(el.folderDialogFeedback, 'info', `Validating "${pathValue}" with SandboxGuard...`);
    try {
      const state = await apiJson('/api/sandbox/select-folder', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: pathValue, seedDemoFiles })
      });
      clearRecoveryKeyState();
      el.recoveryResultsSection.hidden = true;
      clearNode(el.recoveryResultsBody);
      setDialogFeedback(el.recoveryDialogFeedback, 'info', '');
      renderState(state);
      if (appState.activeTab === 'histogram' && appState.selectedFileName) {
        loadFileHistogram(appState.selectedFileName);
      }
      el.folderDialog.close('applied');
      showStatusBanner('success', 'SANDBOX CHANGED', `Active sandbox folder switched to ${state.sandboxPath}`);
    } catch (error) {
      const prefix = isSecurityBlockDemo
        ? 'SandboxGuard BLOCKED (HTTP 400): '
        : 'Rejected by SandboxGuard: ';
      setDialogFeedback(el.folderDialogFeedback, 'error', prefix + error.message);
      if (isSecurityBlockDemo) {
        appendConsoleEntry({
          timestamp: new Date().toISOString(),
          severity: 'WARNING',
          badge: 'SANDBOX_GUARD',
          fileName: pathValue,
          entropy: null,
          message: `Security guardrail blocked protected OS path: ${error.message}`
        });
      }
    }
  }

  // =========================================================================
  // Modal 2: Simulated Ransom Note
  // =========================================================================

  function openRansomDialog() {
    const note = appState.sandbox ? appState.sandbox.ransomNote : null;
    if (note && note.trim().length > 0) {
      el.ransomNoteContent.textContent = note;
    } else {
      el.ransomNoteContent.textContent =
        'No README_RANSOM_NOTE.txt artifact is currently present in the sandbox vault.\n\n' +
        'Launch an attack simulation to observe the generated educational ransom note containing\n' +
        'RUN_ID, KEY_ID, and the RSA-2048 OAEP wrapped AES-256 session key metadata.';
    }
    el.ransomDialog.showModal();
  }

  // =========================================================================
  // Modal 3: RSA-2048 OAEP Recovery Tool
  // =========================================================================

  function openRecoveryDialog() {
    setDialogFeedback(el.recoveryDialogFeedback, 'info', '');
    if (appState.sandbox) {
      const latestRun = appState.sandbox.latestRun;
      el.recoveryKeyId.textContent = (latestRun && latestRun.keyId) ? latestRun.keyId : '—';
      el.recoveryEncryptedCount.textContent = String(appState.sandbox.encryptedFiles || 0);
    }
    el.recoveryDialog.showModal();
  }

  async function handleLoadEscrowKey() {
    setDialogFeedback(el.recoveryDialogFeedback, 'info', 'Fetching latest RSA-2048 private key from SQLite demo escrow...');
    try {
      const keyPair = await apiJson('/api/sandbox/keys/latest');
      appState.loadedKeyId = keyPair.keyId || 'latest';
      el.recoveryKeyId.textContent = keyPair.keyId || '—';
      el.recoveryPemInput.value = keyPair.privateKeyPem || '';
      setDialogFeedback(
        el.recoveryDialogFeedback,
        'success',
        `Loaded RSA-2048 PKCS#8 private key (KEY_ID: ${keyPair.keyId}) from demo escrow.`
      );
    } catch (error) {
      setDialogFeedback(el.recoveryDialogFeedback, 'error', `Escrow key lookup failed: ${error.message}`);
    }
  }

  function handleDownloadPem() {
    const pem = el.recoveryPemInput.value.trim();
    if (!pem) {
      setDialogFeedback(el.recoveryDialogFeedback, 'error', 'No PEM key in the editor to download. Load from escrow first.');
      return;
    }
    const keyTag = appState.loadedKeyId || (appState.sandbox && appState.sandbox.latestRun && appState.sandbox.latestRun.keyId) || 'escrow';
    const blob = new Blob([pem + '\n'], { type: 'application/x-pem-file;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `operation-enigma-${keyTag}.pem`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setDialogFeedback(el.recoveryDialogFeedback, 'info', `Downloaded PEM private key as operation-enigma-${keyTag}.pem`);
  }

  function handleUploadPemFile(event) {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      el.recoveryPemInput.value = String(reader.result || '');
      setDialogFeedback(el.recoveryDialogFeedback, 'success', `Loaded PEM private key from local file "${file.name}".`);
    };
    reader.onerror = () => {
      setDialogFeedback(el.recoveryDialogFeedback, 'error', `Failed to read uploaded file "${file.name}".`);
    };
    reader.readAsText(file);
    event.target.value = '';
  }

  async function handleExecuteRecovery() {
    const pem = el.recoveryPemInput.value.trim();
    if (!pem) {
      setDialogFeedback(el.recoveryDialogFeedback, 'error', 'Paste an RSA private key PEM, upload a .pem file, or load from Demo Escrow first.');
      return;
    }

    el.btnExecuteRecovery.disabled = true;
    setDialogFeedback(el.recoveryDialogFeedback, 'info', 'Unwrapping AES-256 session key with RSA-2048 OAEP and decrypting CSIM files...');

    try {
      const report = await apiJson('/api/sandbox/recover', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ privateKeyPem: pem })
      });
      renderRecoveryReport(report);
      setDialogFeedback(
        el.recoveryDialogFeedback,
        report.allIntact ? 'success' : 'error',
        report.allIntact
          ? `Decrypted ${report.decryptedFiles} file(s). All ${report.verifiedIntactFiles}/${report.files.length} sandbox files match their pre-incident SHA-256 digests.`
          : `Decrypted ${report.decryptedFiles} file(s), but only ${report.verifiedIntactFiles}/${report.files.length} matched baseline SHA-256.`
      );
      await refreshStateAndHistogram();
    } catch (error) {
      setDialogFeedback(el.recoveryDialogFeedback, 'error', `Recovery failed: ${error.message}`);
    } finally {
      el.btnExecuteRecovery.disabled = false;
    }
  }

  function renderRecoveryReport(report) {
    el.recoveryResultsSection.hidden = false;
    el.recoverySummaryBar.classList.toggle('is-failed', !report.allIntact);
    clearNode(el.recoverySummaryBar);

    const summaryText = createEl(
      'span',
      '',
      `Decrypted: ${report.decryptedFiles} · SHA-256 Verified: ${report.verifiedIntactFiles}/${(report.files || []).length}`
    );
    const badge = createEl(
      'span',
      report.allIntact ? 'status-chip chip-recovered' : 'status-chip chip-failed',
      report.allIntact ? 'ALL INTACT ✓' : 'INTEGRITY MISMATCH'
    );
    el.recoverySummaryBar.appendChild(summaryText);
    el.recoverySummaryBar.appendChild(badge);

    clearNode(el.recoveryResultsBody);
    const fragment = document.createDocumentFragment();

    (report.files || []).forEach((item) => {
      const tr = document.createElement('tr');

      const thName = createEl('th', 'mono', item.fileName);
      thName.scope = 'row';
      tr.appendChild(thName);

      const tdExpected = createEl('td', 'mono', formatShortHash(item.expectedSha256));
      tdExpected.title = item.expectedSha256 || '';
      tr.appendChild(tdExpected);

      const tdActual = createEl('td', 'mono', formatShortHash(item.actualSha256));
      tdActual.title = item.actualSha256 || '';
      tr.appendChild(tdActual);

      const tdVerify = createEl('td');
      tdVerify.appendChild(
        createEl(
          'span',
          item.sha256Match ? 'status-chip chip-recovered' : 'status-chip chip-failed',
          item.sha256Match ? 'SHA-256 MATCH ✓' : 'MISMATCH'
        )
      );
      tr.appendChild(tdVerify);

      fragment.appendChild(tr);
    });

    el.recoveryResultsBody.appendChild(fragment);
  }

  // =========================================================================
  // Modal 4: SQLite Audit History
  // =========================================================================

  async function openHistoryDialog() {
    el.historyDialog.showModal();
    await loadAuditHistory();
  }

  async function loadAuditHistory() {
    clearNode(el.historyRunsBody);
    const loadingRunRow = createEl('tr');
    const loadingRunCell = createEl('td', 'empty-cell', 'Loading simulation runs...');
    loadingRunCell.colSpan = 7;
    loadingRunRow.appendChild(loadingRunCell);
    el.historyRunsBody.appendChild(loadingRunRow);

    clearNode(el.historyAlertsBody);
    const loadingAlertRow = createEl('tr');
    const loadingAlertCell = createEl('td', 'empty-cell', 'Loading honeypot alerts...');
    loadingAlertCell.colSpan = 6;
    loadingAlertRow.appendChild(loadingAlertCell);
    el.historyAlertsBody.appendChild(loadingAlertRow);

    try {
      const history = await apiJson('/api/sandbox/history');
      renderHistoryRuns(history.runs || []);
      renderHistoryAlerts(history.alerts || []);
    } catch (error) {
      clearNode(el.historyRunsBody);
      const errRow = createEl('tr');
      const errCell = createEl('td', 'empty-cell', `Failed to load history: ${error.message}`);
      errCell.colSpan = 7;
      errRow.appendChild(errCell);
      el.historyRunsBody.appendChild(errRow);
    }
  }

  function renderHistoryRuns(runs) {
    clearNode(el.historyRunsBody);
    if (!runs.length) {
      const tr = createEl('tr');
      const td = createEl('td', 'empty-cell', 'No simulation runs recorded yet.');
      td.colSpan = 7;
      tr.appendChild(td);
      el.historyRunsBody.appendChild(tr);
      return;
    }

    const fragment = document.createDocumentFragment();
    runs.forEach((run) => {
      const tr = document.createElement('tr');

      const thId = createEl('th', 'mono', `#${run.id}`);
      thId.scope = 'row';
      tr.appendChild(thId);

      tr.appendChild(createEl('td', 'mono', formatUtcDateTime(run.startedAt)));

      const tdDef = createEl('td');
      tdDef.appendChild(
        createEl(
          'span',
          run.honeypotEnabled ? 'status-chip chip-cyan' : 'status-chip chip-warning',
          run.honeypotEnabled ? 'HONEYPOT ON' : 'UNPROTECTED'
        )
      );
      tr.appendChild(tdDef);

      const tdStatus = createEl('td');
      const statusCls = run.status === 'RECOVERED'
        ? 'chip-recovered'
        : (run.status === 'BLOCKED_BY_HONEYPOT' ? 'chip-cyan' : 'chip-encrypted');
      tdStatus.appendChild(createEl('span', `status-chip ${statusCls}`, run.status || 'UNKNOWN'));
      tr.appendChild(tdStatus);

      tr.appendChild(createEl('td', 'mono', `${run.encryptedFiles} enc / ${run.savedFiles} saved (${run.totalFiles} total)`));
      tr.appendChild(createEl('td', 'mono', run.reactionTimeMs !== null && run.reactionTimeMs !== undefined ? `${run.reactionTimeMs} ms` : '—'));
      tr.appendChild(createEl('td', 'mono', run.keyId || '—'));

      fragment.appendChild(tr);
    });
    el.historyRunsBody.appendChild(fragment);
  }

  function renderHistoryAlerts(alerts) {
    clearNode(el.historyAlertsBody);
    if (!alerts.length) {
      const tr = createEl('tr');
      const td = createEl('td', 'empty-cell', 'No honeypot alerts recorded yet.');
      td.colSpan = 6;
      tr.appendChild(td);
      el.historyAlertsBody.appendChild(tr);
      return;
    }

    const fragment = document.createDocumentFragment();
    alerts.forEach((alert) => {
      const tr = document.createElement('tr');

      const thTime = createEl('th', 'mono', formatUtcDateTime(alert.triggeredAt));
      thTime.scope = 'row';
      tr.appendChild(thTime);

      const tdSev = createEl('td');
      const sevCls = alert.severity === 'CRITICAL' ? 'chip-critical' : 'chip-warning';
      tdSev.appendChild(createEl('span', `severity-chip ${sevCls}`, alert.severity || 'INFO'));
      tr.appendChild(tdSev);

      tr.appendChild(createEl('td', 'mono', alert.eventType || '—'));
      tr.appendChild(createEl('td', 'mono', alert.fileName || '—'));
      const entropyText = (alert.measuredEntropy !== null && alert.measuredEntropy !== undefined && !Number.isNaN(Number(alert.measuredEntropy)))
        ? Number(alert.measuredEntropy).toFixed(2)
        : '—';
      tr.appendChild(createEl('td', 'mono', entropyText));
      tr.appendChild(createEl('td', '', alert.message || ''));

      fragment.appendChild(tr);
    });
    el.historyAlertsBody.appendChild(fragment);
  }

  // =========================================================================
  // Initialization & Event Listeners
  // =========================================================================

  function initCharts() {
    if (!window.SocCharts) return;

    entropyChart = new window.SocCharts.EntropyComparisonChart(
      document.getElementById('entropy-chart'),
      {
        onHover: (file) => {
          if (!file) {
            el.entropyHoverReadout.textContent = 'Hover any bar for exact bits/byte';
            return;
          }
          const base = Number(file.initialEntropy || 0);
          const curr = Number(file.currentEntropy || 0);
          const delta = curr - base;
          const sign = delta >= 0 ? '+' : '';
          el.entropyHoverReadout.textContent =
            `${file.fileName} · H₀=${base.toFixed(2)} → H=${curr.toFixed(2)} (${sign}${delta.toFixed(2)})`;
        },
        onSelect: (fileName) => {
          selectFileForInspection(fileName, true);
        }
      }
    );

    histogramChart = new window.SocCharts.ByteHistogramChart(
      document.getElementById('histogram-chart'),
      {
        onHover: (bucket) => {
          if (!bucket) {
            el.histogramHoverReadout.textContent = 'Hover any byte bucket (0x00–0xFF)';
            return;
          }
          el.histogramHoverReadout.textContent =
            `Byte ${bucket.hex} (${bucket.charLabel}): ${bucket.count} occurrences (${bucket.percent.toFixed(2)}%)`;
        }
      }
    );
  }

  function bindEvents() {
    el.statusBannerClose.addEventListener('click', hideStatusBanner);
    el.honeypotToggle.addEventListener('change', handleToggleHoneypot);
    el.btnLaunchAttack.addEventListener('click', handleLaunchAttack);
    el.btnNormalEdit.addEventListener('click', handleNormalCanaryEdit);
    el.btnRansomNote.addEventListener('click', openRansomDialog);
    el.btnOpenRecovery.addEventListener('click', openRecoveryDialog);
    el.btnResetSandbox.addEventListener('click', handleResetSandbox);
    el.btnAuditHistory.addEventListener('click', openHistoryDialog);
    el.btnChangeFolder.addEventListener('click', openFolderDialog);

    // Lab tabs
    el.tabBtnEntropy.addEventListener('click', () => switchLabTab('entropy'));
    el.tabBtnHistogram.addEventListener('click', () => switchLabTab('histogram'));
    el.histogramFileSelect.addEventListener('change', () => {
      selectFileForInspection(el.histogramFileSelect.value, false);
    });

    // Console controls
    el.btnClearConsole.addEventListener('click', () => {
      clearNode(el.socConsole);
      appState.consoleCount = 0;
      el.eventCountPill.textContent = '0 events';
      el.socConsole.appendChild(createEl('div', 'console-empty', 'Console cleared. Waiting for new live SSE events...'));
    });

    // Folder dialog
    el.folderForm.addEventListener('submit', (event) => {
      event.preventDefault();
      submitSandboxFolder(el.folderPathInput.value.trim(), el.folderSeedCheckbox.checked, false);
    });
    el.btnTestSystemBlock.addEventListener('click', () => {
      el.folderPathInput.value = 'C:\\Windows\\System32';
      submitSandboxFolder('C:\\Windows\\System32', true, true);
    });

    // Ransom dialog shortcut
    el.btnRansomToRecovery.addEventListener('click', () => {
      el.ransomDialog.close('recovery');
      openRecoveryDialog();
    });

    // Recovery dialog actions
    el.btnLoadEscrowKey.addEventListener('click', handleLoadEscrowKey);
    el.btnDownloadPem.addEventListener('click', handleDownloadPem);
    el.pemFileUpload.addEventListener('change', handleUploadPemFile);
    el.btnExecuteRecovery.addEventListener('click', handleExecuteRecovery);

    // History dialog
    el.btnRefreshHistory.addEventListener('click', loadAuditHistory);
  }

  document.addEventListener('DOMContentLoaded', () => {
    initDialogs();
    initCharts();
    bindEvents();
    connectSse();
    refreshStateAndHistogram();
  });
})();
