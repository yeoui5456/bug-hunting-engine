/* ============================================================================
   AURA // BUG-HUNTER CONSOLE CLIENT (:7400)
   Strict XSS-sanitized DOM rendering + interactive File Tree + MD Viewer
   ============================================================================ */

const state = {
  activeTab: 'monitor',
  targetRoot: '',
  treeData: null,
  statusData: null,
  ledgerData: null,
  selectedBugId: null,
  reportsList: [],
  lastReportsSig: '',
  activeReportName: null,
  activeReportContent: '',
  activeReportMeta: {},
  reportMode: 'rendered', // 'rendered' | 'raw'
  configData: null,
  modalCurrentPath: 'D:\\coding',
  modalParentPath: 'D:\\coding',
  pollTimer: null,
};

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function showToast(msg, isErr = false) {
  const wrap = document.getElementById('toastContainer');
  if (!wrap) return;
  const el = document.createElement('div');
  el.className = `toast ${isErr ? 'err' : ''}`;
  el.textContent = msg;
  wrap.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 3800);
}

async function apiGet(url) {
  const res = await fetch(url);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function apiPost(url, body = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDurationSec(sec) {
  if (sec === null || sec === undefined || Number.isNaN(Number(sec))) return '--:--';
  const total = Math.max(0, Math.floor(Number(sec)));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

// ----------------------------------------------------------------------------
// Tab Switching
// ----------------------------------------------------------------------------
function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  document.querySelectorAll('.tab-panel').forEach(panel => {
    panel.classList.toggle('active', panel.id === `tab-${tabName}`);
  });
  if (tabName === 'reports') loadReportsList();
  if (tabName === 'ledger') loadLedger();
  if (tabName === 'config') loadConfig();
}

// ----------------------------------------------------------------------------
// File Tree Logic (Tri-state directory & individual file checkboxes)
// ----------------------------------------------------------------------------
function setSubtreeChecked(node, checked) {
  if (!node) return;
  node.checked = checked;
  node.indeterminate = false;
  if (Array.isArray(node.children)) {
    for (const ch of node.children) setSubtreeChecked(ch, checked);
  }
}

function recomputeTreeCheckStates(node) {
  if (!node || node.type === 'file') {
    return { checked: Boolean(node && node.checked), indeterminate: false };
  }
  const children = node.children || [];
  if (!children.length) {
    return { checked: Boolean(node.checked), indeterminate: false };
  }
  let allTrue = true;
  let anyTrue = false;
  for (const ch of children) {
    const st = recomputeTreeCheckStates(ch);
    if (st.checked || st.indeterminate) anyTrue = true;
    if (!st.checked || st.indeterminate) allTrue = false;
  }
  node.checked = allTrue;
  node.indeterminate = !allTrue && anyTrue;
  return { checked: node.checked, indeterminate: node.indeterminate };
}

function collectSelectedSummary(node) {
  let fileCount = 0;
  let totalBytes = 0;
  function walk(n) {
    if (!n) return;
    if (n.type === 'file') {
      if (n.checked) {
        fileCount += 1;
        totalBytes += Number(n.size_bytes || 0);
      }
      return;
    }
    for (const ch of (n.children || [])) walk(ch);
  }
  walk(node);
  return { fileCount, totalBytes };
}

function extractMinimalSelectedPaths(rootNode) {
  if (!rootNode) return [];
  const paths = [];
  function walk(n) {
    if (!n) return;
    if (n.type === 'dir' && n.checked && !n.indeterminate && n.rel_path !== '.') {
      paths.push(n.rel_path);
      return;
    }
    if (n.type === 'file') {
      if (n.checked && n.rel_path !== '.') paths.push(n.rel_path);
      return;
    }
    for (const ch of (n.children || [])) walk(ch);
  }
  walk(rootNode);
  return paths;
}

function findNodeByRelPath(node, relPath) {
  if (!node) return null;
  if (node.rel_path === relPath) return node;
  for (const ch of (node.children || [])) {
    const hit = findNodeByRelPath(ch, relPath);
    if (hit) return hit;
  }
  return null;
}

function renderFileTree() {
  const container = document.getElementById('fileTreeContainer');
  const statsEl = document.getElementById('treeSelectedStats');
  if (!container) return;

  if (!state.treeData || !state.treeData.tree) {
    container.innerHTML = '<div class="empty-state">타겟 경로에서 일치하는 코드 파일이 없습니다.</div>';
    if (statsEl) statsEl.textContent = '0 files';
    return;
  }

  recomputeTreeCheckStates(state.treeData.tree);
  const { fileCount, totalBytes } = collectSelectedSummary(state.treeData.tree);
  if (statsEl) statsEl.textContent = `${fileCount} files (${formatBytes(totalBytes)})`;

  function buildNodeHtml(node, depth) {
    const isDir = node.type === 'dir';
    const toggleChar = isDir ? (depth < 2 ? '▾' : '▸') : '·';
    const collapsedCls = depth >= 2 ? 'collapsed' : '';
    const exclCls = node.excluded ? 'is-excluded' : '';
    const sizeHtml = isDir ? '' : `<span class="tree-size">${escapeHtml(formatBytes(node.size_bytes))}</span>`;
    let childrenHtml = '';
    if (isDir && node.children && node.children.length) {
      childrenHtml = `<div class="tree-children ${collapsedCls}">${node.children.map(ch => buildNodeHtml(ch, depth + 1)).join('')}</div>`;
    }
    return `
      <div class="tree-node">
        <div class="tree-row">
          <span class="tree-toggle" data-action="toggle">${toggleChar}</span>
          <input type="checkbox" class="tree-chk" data-rel="${escapeHtml(node.rel_path)}" ${node.checked ? 'checked' : ''} />
          <span class="tree-label ${isDir ? 'is-dir' : ''} ${exclCls}" data-action="toggle" title="${escapeHtml(node.rel_path)}">${escapeHtml(node.name)}</span>
          ${sizeHtml}
        </div>
        ${childrenHtml}
      </div>
    `;
  }

  container.innerHTML = buildNodeHtml(state.treeData.tree, 0);

  container.querySelectorAll('.tree-chk').forEach(chk => {
    const rel = chk.dataset.rel;
    const node = findNodeByRelPath(state.treeData.tree, rel);
    if (node && node.indeterminate) chk.indeterminate = true;
    chk.addEventListener('change', () => {
      if (!node) return;
      setSubtreeChecked(node, chk.checked);
      renderFileTree();
    });
  });

  container.querySelectorAll('[data-action="toggle"]').forEach(el => {
    el.addEventListener('click', () => {
      const nodeWrap = el.closest('.tree-node');
      if (!nodeWrap) return;
      const childrenBox = nodeWrap.querySelector(':scope > .tree-children');
      const toggleEl = nodeWrap.querySelector(':scope > .tree-row > .tree-toggle');
      if (childrenBox) {
        const isCollapsed = childrenBox.classList.toggle('collapsed');
        if (toggleEl) toggleEl.textContent = isCollapsed ? '▸' : '▾';
      }
    });
  });
}

async function loadFileTree(rootPath) {
  const showExcl = document.getElementById('chkShowExcluded')?.checked ? '1' : '0';
  const box = document.getElementById('fileTreeContainer');
  if (box) box.innerHTML = '<div class="empty-state">트리 스캔 중...</div>';
  try {
    const data = await apiGet(`/api/fs/tree?root=${encodeURIComponent(rootPath)}&show_excluded=${showExcl}&max_depth=5`);
    state.targetRoot = data.root;
    state.treeData = data;
    const inp = document.getElementById('targetPathInput');
    if (inp) inp.value = data.root;
    renderFileTree();
  } catch (err) {
    showToast(`트리 로드 실패: ${err.message}`, true);
    if (box) box.innerHTML = `<div class="empty-state">${escapeHtml(err.message)}</div>`;
  }
}

async function loadPresets() {
  try {
    const data = await apiGet('/api/fs/presets');
    const sel = document.getElementById('presetSelect');
    if (sel) {
      sel.innerHTML = (data.presets || []).map(p => (
        `<option value="${escapeHtml(p.path)}" ${p.exists ? '' : 'disabled'}>${escapeHtml(p.label)}${p.exists ? '' : ' (없음)'}</option>`
      )).join('') + '<option value="__CUSTOM__">직접 경로 입력...</option>';
    }
    state.workspaceRoot = data.workspace_root || '';
    const selProv = document.getElementById('selProvider');
    if (selProv && data.active_selection && data.active_selection.provider) {
      selProv.value = data.active_selection.provider;
    }
    const inpModel = document.getElementById('inpApiModel');
    if (inpModel && data.active_selection && data.active_selection.api_model) {
      inpModel.value = data.active_selection.api_model;
    }
    const initTarget = (data.active_selection && data.active_selection.target_root) || data.default_target;
    if (initTarget) {
      if (sel) {
        const match = (data.presets || []).find(p => p.path.toLowerCase() === initTarget.toLowerCase());
        sel.value = match ? match.path : '__CUSTOM__';
      }
      await loadFileTree(initTarget);
    }
  } catch (err) {
    showToast(`프리셋 로드 실패: ${err.message}`, true);
  }
}

// ----------------------------------------------------------------------------
// Directory Browser Modal
// ----------------------------------------------------------------------------
async function openDirBrowser(startPath) {
  const modal = document.getElementById('dirBrowserModal');
  if (!modal) return;
  modal.classList.add('open');
  await navigateModalDir(startPath || state.targetRoot || state.workspaceRoot || '');
}

async function navigateModalDir(dirPath) {
  try {
    const data = await apiGet(`/api/fs/roots?path=${encodeURIComponent(dirPath)}`);
    state.modalCurrentPath = data.current;
    state.modalParentPath = data.parent;
    const curEl = document.getElementById('modalCurrentPath');
    if (curEl) curEl.textContent = data.current;
    const listEl = document.getElementById('modalDirList');
    if (listEl) {
      listEl.innerHTML = (data.directories || []).map(d => (
        `<div class="modal-dir-item" data-path="${escapeHtml(d.path)}">[DIR] ${escapeHtml(d.name)}</div>`
      )).join('') || '<div class="empty-state">하위 폴더 없음</div>';
      listEl.querySelectorAll('.modal-dir-item').forEach(row => {
        row.addEventListener('click', () => navigateModalDir(row.dataset.path));
      });
    }
  } catch (err) {
    showToast(`폴더 탐색 오류: ${err.message}`, true);
  }
}

// ----------------------------------------------------------------------------
// Status & Audit Monitor
// ----------------------------------------------------------------------------
function renderStatus(data) {
  state.statusData = data;
  const prog = data.progress || {};
  const manifest = data.manifest || {};
  const llmLive = data.llm_live || {};
  const running = Boolean(data.runner_alive);
  const pct = Math.max(0, Math.min(100, Number(prog.overall_pct || 0)));
  const roundPct = Math.max(0, Math.min(100, Number(prog.round_pct || 0)));

  const dot = document.getElementById('brandStatusDot');
  if (dot) dot.classList.toggle('running', running);

  const pill = document.getElementById('runnerStatusPill');
  if (pill) {
    const roundLbl = prog.current_round === 11 ? 'FINAL' : `R${String(prog.current_round || 0).padStart(2, '0')}/${prog.total_rounds || 10}`;
    pill.textContent = running ? `${roundLbl} · ${pct.toFixed(0)}%` : `${prog.status || 'IDLE'} · ${pct.toFixed(0)}%`;
    pill.classList.toggle('live', running);
  }

  const gFill = document.getElementById('globalProgressFill');
  if (gFill) gFill.style.width = `${pct}%`;

  const oFill = document.getElementById('overallProgressFill');
  if (oFill) {
    oFill.style.width = `${pct}%`;
    oFill.classList.toggle('done', prog.status === 'COMPLETED');
    oFill.classList.toggle('stopped', prog.status === 'STOPPED');
  }
  const oTxt = document.getElementById('overallPctText');
  if (oTxt) oTxt.textContent = `${pct.toFixed(1)}%`;

  const rFill = document.getElementById('roundProgressFill');
  if (rFill) {
    rFill.style.width = `${roundPct}%`;
    rFill.classList.toggle('done', roundPct >= 100);
  }
  const sTxt = document.getElementById('shardPctText');
  if (sTxt) sTxt.textContent = `${prog.shard_done || 0} / ${prog.shard_total || 0} (${roundPct.toFixed(0)}%)`;

  const rLbl = document.getElementById('roundBarLabel');
  if (rLbl) {
    rLbl.textContent = prog.current_round === 11
      ? 'FINAL SYNTHESIS PROGRESS'
      : `ROUND ${String(prog.current_round || 0).padStart(2, '0')} SHARDS`;
  }

  const actEl = document.getElementById('liveActionText');
  if (actEl) {
    actEl.textContent = prog.current_action || (running ? '실행 중...' : '대기 중 — 좌측 파일 트리에서 대상을 선택하고 [탐구 시작]을 누르세요.');
  }

  const elEl = document.getElementById('liveElapsedText');
  if (elEl) elEl.textContent = `ELAPSED ${formatDurationSec(prog.elapsed_sec || 0)}`;
  const etaEl = document.getElementById('liveEtaText');
  if (etaEl) {
    etaEl.textContent = (running && prog.eta_sec != null) ? `ETA ~${formatDurationSec(prog.eta_sec)}` : (prog.status === 'COMPLETED' ? 'ETA 00:00' : 'ETA --:--');
  }

  const chipsEl = document.getElementById('activeFilesChips');
  if (chipsEl) {
    const files = prog.current_files || [];
    chipsEl.innerHTML = files.length
      ? files.map(f => `<span class="file-chip" title="${escapeHtml(f)}">${escapeHtml(f)}</span>`).join('')
      : '<span class="muted">--</span>';
  }

  const llmEl = document.getElementById('llmLiveTelemetry');
  if (llmEl) {
    if (data.llm_port_up) {
      const genInfo = llmLive.n_gen != null ? `n_gen=${llmLive.n_gen}` : '';
      const spdInfo = llmLive.tg_tps != null ? `${llmLive.tg_tps} t/s` : '';
      const stateInfo = llmLive.is_processing ? 'GENERATING' : 'READY';
      llmEl.textContent = `LLM :${data.llm_port || 11436} ${stateInfo} ${[genInfo, spdInfo].filter(Boolean).join(' · ')}`.trim();
      llmEl.style.color = llmLive.is_processing ? 'var(--warn)' : 'var(--pos)';
    } else if (running && (prog.stage === 'SHARD_SCAN' || prog.stage === 'ROUND_SYNTHESIS')) {
      llmEl.textContent = 'RUNNER EXECUTING (MOCK OR DIRECT)';
      llmEl.style.color = 'var(--pos)';
    } else {
      llmEl.textContent = 'LLM IDLE';
      llmEl.style.color = 'var(--text-tertiary)';
    }
  }

  // Stage breadcrumbs highlight (supports dynamic tier counts for precision_first & classic_2b_3)
  const roundsList = (data.rounds || []).filter(r => r.round <= 10);
  const fast2bRounds = roundsList.filter(r => r.tier === 'fast_2b');
  const prec9bRounds = roundsList.filter(r => r.tier === 'precision_9b');
  const finalCompleted = (data.rounds || []).some(r => r.round === 11 && r.state === 'COMPLETED');
  document.querySelectorAll('#stagePillsRow .stage-pill').forEach(sp => {
    const grp = sp.dataset.stageGroup;
    let isDone = false;
    let isAct = false;
    if (grp === 'prep') {
      isAct = running && (prog.stage === 'SNAPSHOT' || prog.stage === 'STATIC_PROBE');
      isDone = Boolean(manifest.manifest_sha256) && !isAct && (prog.current_round >= 1 || roundsList.some(r => r.state === 'COMPLETED'));
    } else if (grp === 'fast_2b') {
      isDone = fast2bRounds.length > 0 && fast2bRounds.every(r => r.state === 'COMPLETED');
      isAct = running && prog.tier === 'fast_2b';
    } else if (grp === 'precision_9b') {
      isDone = prec9bRounds.length > 0 && prec9bRounds.every(r => r.state === 'COMPLETED');
      isAct = running && prog.tier === 'precision_9b';
    } else if (grp === 'synthesis_36b') {
      isDone = finalCompleted;
      isAct = running && (prog.stage === 'FINAL_SYNTHESIS' || prog.current_round === 11);
    }
    sp.classList.toggle('done', isDone);
    sp.classList.toggle('active', isAct && !isDone);
  });

  const portPill = document.getElementById('llmPortPill');
  if (portPill) {
    portPill.textContent = `:${data.llm_port || 11436} ${data.llm_port_up ? 'ACTIVE' : 'OFF'}`;
    portPill.classList.toggle('live', Boolean(data.llm_port_up));
  }

  // GPU Offload & VRAM Telemetry
  const gpu = data.gpu_offload || {};
  const gpuPill = document.getElementById('gpuOffloadPill');
  if (gpuPill) {
    const vramGbTxt = gpu.gpu_available
      ? `${(gpu.vram_used_mb / 1024).toFixed(1)}/${(gpu.vram_total_mb / 1024).toFixed(1)}GB`
      : 'NO GPU';
    if (gpu.offload_active) {
      const bkd = gpu.backend ? `${gpu.backend} ` : '';
      const nglTxt = gpu.ngl != null ? `-ngl ${gpu.ngl}` : 'ON';
      gpuPill.textContent = `GPU OFFLOAD (${bkd}${nglTxt}) · ${vramGbTxt}`;
      gpuPill.classList.add('live');
    } else if (data.llm_port_up && gpu.ngl === 0) {
      gpuPill.textContent = `CPU ONLY (-ngl 0) · ${vramGbTxt}`;
      gpuPill.classList.remove('live');
    } else {
      gpuPill.textContent = `GPU STANDBY · ${vramGbTxt}`;
      gpuPill.classList.remove('live');
    }
  }

  const modeBadge = document.getElementById('gpuOffloadModeBadge');
  if (modeBadge) {
    modeBadge.textContent = gpu.offload_mode || 'STANDBY';
    modeBadge.className = 'badge ' + (gpu.offload_active ? 'ok' : (data.llm_port_up && gpu.ngl === 0 ? 'bad' : ''));
  }
  const devLbl = document.getElementById('gpuDeviceLabel');
  if (devLbl) {
    const parts = [gpu.gpu_name || 'GPU'];
    if (gpu.backend) parts.push(gpu.backend);
    if (gpu.active_model) parts.push(gpu.active_model);
    if (gpu.llama_ram_mb) parts.push(`Host RAM ${gpu.llama_ram_mb} MB`);
    devLbl.textContent = parts.join(' · ');
  }
  const vFill = document.getElementById('gpuVramFill');
  if (vFill) {
    const vp = Math.max(0, Math.min(100, Number(gpu.vram_pct || 0)));
    vFill.style.width = `${vp}%`;
    vFill.classList.toggle('high', vp >= 88);
  }
  const vTxt = document.getElementById('gpuVramText');
  if (vTxt) {
    vTxt.textContent = gpu.gpu_available
      ? `${gpu.vram_used_mb} / ${gpu.vram_total_mb} MB (${Number(gpu.vram_pct || 0).toFixed(0)}%)`
      : 'VRAM N/A';
  }
  const hwMet = document.getElementById('gpuHwMetrics');
  if (hwMet) {
    hwMet.textContent = gpu.gpu_available
      ? `UTIL ${gpu.gpu_util_pct}% · TEMP ${gpu.temp_c != null ? gpu.temp_c : '--'}°C`
      : 'GPU N/A';
  }

  const btnStart = document.getElementById('btnStartRun');
  const btnStop = document.getElementById('btnStopRun');
  if (btnStart) btnStart.disabled = running;
  if (btnStop) btnStop.disabled = !running && !data.llm_port_up;

  const sev = prog.bugs_by_severity || {};
  document.getElementById('kpiStatus').textContent = prog.status || (running ? 'RUNNING' : 'IDLE');
  document.getElementById('kpiProgressSub').textContent =
    `Round ${String(prog.current_round || 0).padStart(2, '0')} / ${prog.total_rounds || 10} · Shard ${prog.shard_done || 0}/${prog.shard_total || 0}`;
  document.getElementById('kpiBugsTotal').textContent = String(prog.bugs_total || 0);
  document.getElementById('kpiBugsSev').textContent =
    `C:${sev.CRITICAL || 0} H:${sev.HIGH || 0} M:${sev.MEDIUM || 0} L:${sev.LOW || 0}`;
  document.getElementById('kpiDedupTotal').textContent = String(prog.duplicates_merged || 0);
  document.getElementById('kpiFalsePosSub').textContent = `FP: ${prog.false_positives || 0}`;
  document.getElementById('kpiFileCount').textContent = `${manifest.file_count || 0} files`;
  document.getElementById('kpiSha256').textContent = `SHA-256: ${manifest.manifest_sha256 || '--'}`;

  // 11-slot rail
  const rail = document.getElementById('roundRailGrid');
  if (rail) {
    rail.innerHTML = (data.rounds || []).map(r => {
      const cls = r.state === 'COMPLETED' ? 'completed' : (r.state === 'SCANNING' ? 'scanning' : '');
      const lbl = r.round <= 10 ? `R${String(r.round).padStart(2, '0')}` : 'FINAL';
      const reportFile = r.round <= 10 ? `${String(r.round).padStart(2, '0')}.md` : 'final_report.md';
      const miniPct = r.state === 'COMPLETED' ? 100 : (r.state === 'SCANNING' ? Math.max(8, roundPct) : 0);
      return `
        <div class="rail-node ${cls}" data-report="${escapeHtml(reportFile)}" data-exists="${r.md_exists ? '1' : '0'}">
          <div class="rail-top">
            <span>${lbl}</span>
            <span class="badge ${r.state === 'COMPLETED' ? 'ok' : (r.state === 'SCANNING' ? 'warn' : '')}">${escapeHtml(r.state)}</span>
          </div>
          <div class="rail-tier">${escapeHtml(r.tier)}</div>
          <div class="rail-persp" title="${escapeHtml(r.perspective)}">${escapeHtml(r.perspective)}</div>
          <div class="rail-mini-track"><div class="rail-mini-fill" style="width:${miniPct.toFixed(0)}%;"></div></div>
        </div>
      `;
    }).join('');

    rail.querySelectorAll('.rail-node').forEach(card => {
      card.addEventListener('click', () => {
        if (card.dataset.exists === '1') {
          switchTab('reports');
          openReport(card.dataset.report);
        }
      });
    });
  }

  // Isolation audit table
  const tbody = document.getElementById('auditTableBody');
  if (tbody) {
    tbody.innerHTML = (data.rounds || []).map(r => {
      const lbl = r.round <= 10 ? `R${String(r.round).padStart(2, '0')}` : 'FINAL (11)';
      const histBadge = r.history_zero === null ? '<span class="muted">--</span>' : (r.history_zero ? '<span class="badge ok">0</span>' : '<span class="badge bad">LEAK</span>');
      const cacheBadge = r.cache_false === null ? '<span class="muted">--</span>' : (r.cache_false ? '<span class="badge ok">FALSE</span>' : '<span class="badge bad">TRUE</span>');
      const cotBadge = r.cot_stripped === null ? '<span class="muted">--</span>' : (r.cot_stripped ? '<span class="badge ok">STRIP</span>' : '<span class="badge bad">RAW</span>');
      return `
        <tr>
          <td class="mono"><strong>${lbl}</strong></td>
          <td class="mono">${escapeHtml(r.tier)}</td>
          <td>${escapeHtml(r.perspective)}</td>
          <td class="mono">${escapeHtml(r.session_uuid || '--')}</td>
          <td>${histBadge}</td>
          <td>${cacheBadge}</td>
          <td>${cotBadge}</td>
          <td class="mono">+${r.new_bugs || 0} / ~${r.extended_bugs || 0} / !${r.refuted_bugs || 0}</td>
          <td class="mono">${Number(r.duration_sec || 0).toFixed(1)}</td>
          <td><span class="badge ${r.state === 'COMPLETED' ? 'ok' : (r.state === 'SCANNING' ? 'warn' : '')}">${escapeHtml(r.state)}</span></td>
        </tr>
      `;
    }).join('');
  }
}

async function refreshStatusAndLogs() {
  try {
    const [st, logs] = await Promise.all([
      apiGet('/api/status'),
      apiGet(`/api/logs/tail?source=${encodeURIComponent(document.getElementById('logSourceSelect')?.value || 'console')}&lines=140`),
    ]);
    renderStatus(st);
    const logPre = document.getElementById('logTailOutput');
    if (logPre) {
      logPre.textContent = (logs.lines && logs.lines.length) ? logs.lines.join('\n') : '로그가 아직 없습니다.';
      logPre.scrollTop = logPre.scrollHeight;
    }
    schedulePoll(Boolean(st.runner_alive));
  } catch (err) {
    showToast(`상태 갱신 오류: ${err.message}`, true);
    schedulePoll(false);
  }
}

function schedulePoll(isRunning) {
  if (state.pollTimer) clearTimeout(state.pollTimer);
  state.pollTimer = setTimeout(() => {
    refreshStatusAndLogs();
    if (state.activeTab === 'reports') loadReportsList(false);
    if (state.activeTab === 'ledger') loadLedger();
  }, isRunning ? 1500 : 5000);
}

// ----------------------------------------------------------------------------
// Run Control Handlers
// ----------------------------------------------------------------------------
async function handleStartRun() {
  if (!state.treeData || !state.treeData.tree) {
    showToast('먼저 타겟 파일 트리를 로드하세요.', true);
    return;
  }
  const selectedPaths = extractMinimalSelectedPaths(state.treeData.tree);
  if (!selectedPaths.length) {
    showToast('최소 1개 이상의 폴더 또는 파일을 선택하세요.', true);
    return;
  }
  const rounds = parseInt(document.getElementById('inpRounds')?.value || '10', 10);
  const shardsVal = document.getElementById('inpShards')?.value;
  const profile = document.getElementById('selProfile')?.value || 'precision_first';
  const provider = document.getElementById('selProvider')?.value || 'auto';
  const apiModel = (document.getElementById('inpApiModel')?.value || '').trim();
  const fresh = Boolean(document.getElementById('chkFreshRun')?.checked);
  const mock = Boolean(document.getElementById('chkMockMode')?.checked);

  try {
    const res = await apiPost('/api/run/start', {
      target_root: state.targetRoot,
      selected_paths: selectedPaths,
      rounds,
      shards: shardsVal ? parseInt(shardsVal, 10) : null,
      profile,
      provider,
      api_model: apiModel || null,
      fresh,
      mock,
    });
    showToast(`탐구 시작 (PID ${res.pid}, backend=${res.provider || provider}, ${selectedPaths.length}개 경로 선택)`);
    await refreshStatusAndLogs();
  } catch (err) {
    showToast(`실행 실패: ${err.message}`, true);
  }
}

async function handleStopRun() {
  try {
    const res = await apiPost('/api/run/stop', {});
    showToast(`중단 완료 (PIDs: ${(res.killed_pids || []).join(', ') || 'none'})`);
    await refreshStatusAndLogs();
  } catch (err) {
    showToast(`중단 실패: ${err.message}`, true);
  }
}

async function handleReportOnly() {
  try {
    const res = await apiPost('/api/run/report-only', {});
    showToast(`최종 보고서 합성 시작 (PID ${res.pid})`);
    await refreshStatusAndLogs();
  } catch (err) {
    showToast(`보고서 생성 실패: ${err.message}`, true);
  }
}

// ----------------------------------------------------------------------------
// Sanitized Markdown Renderer & Report Viewer
// ----------------------------------------------------------------------------
function renderInlineMd(raw) {
  let s = escapeHtml(raw);
  s = s.replace(/`([^`]+)`/g, '<code>$1</code>');
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  return s;
}

function renderSafeMarkdown(mdText) {
  const cleanBody = mdText.replace(/<!--\s*AUDIT_METADATA[\s\S]*?-->/g, '').trim();
  const lines = cleanBody.split(/\r?\n/);
  const html = [];
  let inCode = false;
  let codeBuf = [];
  let inList = false;
  let inTable = false;

  const closeList = () => { if (inList) { html.push('</ul>'); inList = false; } };
  const closeTable = () => { if (inTable) { html.push('</tbody></table>'); inTable = false; } };

  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (ln.trim().startsWith('```')) {
      closeList();
      closeTable();
      if (!inCode) {
        inCode = true;
        codeBuf = [];
      } else {
        inCode = false;
        html.push(`<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`);
      }
      continue;
    }
    if (inCode) {
      codeBuf.push(ln);
      continue;
    }
    if (!ln.trim()) {
      closeList();
      closeTable();
      continue;
    }

    // Tables
    if (ln.trim().startsWith('|') && ln.trim().endsWith('|')) {
      closeList();
      const cells = ln.trim().slice(1, -1).split('|').map(c => c.trim());
      if (!inTable) {
        const nextLn = (lines[i + 1] || '').trim();
        const isSep = /^\|?[\s:|-]+\|/.test(nextLn);
        html.push('<table><thead><tr>' + cells.map(c => `<th>${renderInlineMd(c)}</th>`).join('') + '</tr></thead><tbody>');
        inTable = true;
        if (isSep) i += 1;
      } else if (!/^[\s:|-]+$/.test(cells.join(''))) {
        html.push('<tr>' + cells.map(c => `<td>${renderInlineMd(c)}</td>`).join('') + '</tr>');
      }
      continue;
    }
    closeTable();

    if (ln.startsWith('### ')) {
      closeList();
      html.push(`<h3>${renderInlineMd(ln.slice(4))}</h3>`);
    } else if (ln.startsWith('## ')) {
      closeList();
      html.push(`<h2>${renderInlineMd(ln.slice(3))}</h2>`);
    } else if (ln.startsWith('# ')) {
      closeList();
      html.push(`<h1>${renderInlineMd(ln.slice(2))}</h1>`);
    } else if (ln.trim().startsWith('- ') || ln.trim().startsWith('* ')) {
      if (!inList) { html.push('<ul>'); inList = true; }
      html.push(`<li>${renderInlineMd(ln.trim().slice(2))}</li>`);
    } else if (ln.trim() === '---') {
      closeList();
      html.push('<hr/>');
    } else {
      closeList();
      html.push(`<p>${renderInlineMd(ln)}</p>`);
    }
  }
  closeList();
  closeTable();
  if (inCode) html.push(`<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`);
  return html.join('\n');
}

function renderActiveReport() {
  const area = document.getElementById('markdownRenderArea');
  const titleEl = document.getElementById('readerTitle');
  const metaEl = document.getElementById('readerMetaBadges');
  if (!area) return;

  if (!state.activeReportName) {
    area.innerHTML = '<div class="empty-state">좌측 목록에서 보고서를 선택하세요.</div>';
    return;
  }
  if (titleEl) titleEl.textContent = state.activeReportName;
  if (metaEl) {
    const m = state.activeReportMeta || {};
    const badges = [];
    if (m.project_slug) badges.push(`<span class="badge ok">${escapeHtml(m.project_slug)}</span>`);
    if (m.report_version) badges.push(`<span class="badge">v${escapeHtml(String(m.report_version))}</span>`);
    if (m.tier) badges.push(`<span class="badge">${escapeHtml(m.tier)}</span>`);
    if (m.session_uuid) badges.push(`<span class="badge ok">${escapeHtml(m.session_uuid)}</span>`);
    if (m.model_id) badges.push(`<span class="badge">${escapeHtml(m.model_id)}</span>`);
    metaEl.innerHTML = badges.join('');
  }

  if (state.reportMode === 'raw') {
    area.innerHTML = `<pre class="log-terminal mono">${escapeHtml(state.activeReportContent)}</pre>`;
  } else {
    area.innerHTML = renderSafeMarkdown(state.activeReportContent);
  }
}

async function openReport(name) {
  try {
    const data = await apiGet(`/api/reports/read?name=${encodeURIComponent(name)}`);
    state.activeReportName = data.name;
    state.activeReportContent = data.content || '';
    state.activeReportMeta = data.metadata || {};
    renderActiveReport();
    document.querySelectorAll('.report-item').forEach(item => {
      item.classList.toggle('active', item.dataset.name === name);
    });
  } catch (err) {
    showToast(`보고서 열기 실패: ${err.message}`, true);
  }
}

async function loadReportsList(autoOpen = true) {
  try {
    const data = await apiGet('/api/reports/list');
    state.reportsList = data.reports || [];
    const box = document.getElementById('reportListContainer');
    if (!box) return;
    if (!state.reportsList.length) {
      box.innerHTML = '<div class="empty-state">생성된 보고서가 아직 없습니다.</div>';
      return;
    }
    const finals = state.reportsList.filter(r => r.kind === 'final_report');
    const rounds = state.reportsList.filter(r => r.kind !== 'final_report').sort((a, b) => a.round - b.round);
    const sig = [...finals, ...rounds].map(r => `${r.name}:${r.size_bytes}:${r.mtime}`).join('|');

    if (sig !== state.lastReportsSig) {
      state.lastReportsSig = sig;
      const byProject = new Map();
      finals
        .sort((a, b) => String(a.project_slug || '').localeCompare(String(b.project_slug || '')) || Number(b.version || 0) - Number(a.version || 0))
        .forEach(r => {
          const slug = r.project_slug || 'default';
          if (!byProject.has(slug)) byProject.set(slug, { label: r.project_label || slug, target: r.target_root || '', items: [] });
          byProject.get(slug).items.push(r);
        });

      const renderReportCard = (r) => `
        <div class="report-item ${state.activeReportName === r.name ? 'active' : ''}" data-name="${escapeHtml(r.name)}">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <strong class="mono">${escapeHtml(r.display_name || r.name)}</strong>
            <span class="badge ${r.latest_for_project ? 'ok' : ''}">${escapeHtml(r.kind === 'final_report' ? `v${r.version || 1}` : (r.tier || ''))}</span>
          </div>
          <div class="muted truncate">${escapeHtml(r.perspective || '')}</div>
          <div class="muted mono">${escapeHtml(formatBytes(r.size_bytes))} ${r.kind === 'investigation' ? `· +${r.new_count || 0} / ~${r.extended_count || 0}` : (r.tier ? `· ${escapeHtml(r.tier)}` : '')}</div>
        </div>
      `;

      const sections = [];
      for (const [slug, grp] of byProject.entries()) {
        sections.push(`<div class="muted mono" style="padding:8px 6px 4px;font-size:11px;font-weight:700;letter-spacing:.04em;border-bottom:1px solid var(--border-subtle);margin-bottom:4px;" title="${escapeHtml(grp.target)}">📁 ${escapeHtml(grp.label)} (${escapeHtml(slug)})</div>`);
        sections.push(...grp.items.map(renderReportCard));
      }
      if (rounds.length) {
        sections.push('<div class="muted mono" style="padding:10px 6px 4px;font-size:11px;font-weight:700;letter-spacing:.04em;border-bottom:1px solid var(--border-subtle);margin-bottom:4px;">🔍 라운드별 조사 (01.md ~ 10.md)</div>');
        sections.push(...rounds.map(renderReportCard));
      }
      box.innerHTML = sections.join('');

      box.querySelectorAll('.report-item').forEach(el => {
        el.addEventListener('click', () => openReport(el.dataset.name));
      });
    } else {
      box.querySelectorAll('.report-item').forEach(el => {
        el.classList.toggle('active', el.dataset.name === state.activeReportName);
      });
    }
    const orderedFirst = finals[0] || rounds[0];
    if (autoOpen && !state.activeReportName && orderedFirst) {
      await openReport(orderedFirst.name);
    }
  } catch (err) {
    showToast(`보고서 목록 로드 실패: ${err.message}`, true);
  }
}

// ----------------------------------------------------------------------------
// Bug Ledger Explorer
// ----------------------------------------------------------------------------
function renderBugDetail(bug) {
  const pane = document.getElementById('bugDetailPane');
  if (!pane) return;
  if (!bug) {
    pane.innerHTML = '<div class="empty-state">버그 행을 선택하면 14개 상세 필드와 실코드 발췌가 표시됩니다.</div>';
    return;
  }
  const extsHtml = (bug.extensions || []).map(e => (
    `<div style="margin-top:6px;padding:6px 8px;border:1px solid var(--border-subtle);border-radius:4px;">
      <span class="mono">R${String(e.round_num).padStart(2, '0')} (${escapeHtml(e.tier)} · ${escapeHtml(e.relation)})</span>: ${escapeHtml(e.note)}
    </div>`
  )).join('') || '<span class="muted">확장/반증 이력 없음</span>';

  pane.innerHTML = `
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <span class="mono" style="font-size:15px;font-weight:700;">${escapeHtml(bug.bug_id)}</span>
      <span class="badge sev-${escapeHtml(bug.severity)}">${escapeHtml(bug.severity)}</span>
      <span class="badge">${escapeHtml(bug.verification_status)}</span>
    </div>
    <h3 style="margin:8px 0 4px;">${escapeHtml(bug.title)}</h3>
    <div class="detail-kv">
      <div class="detail-k">파일 경로</div><div class="detail-v mono">${escapeHtml(bug.file_path)}</div>
      <div class="detail-k">심볼</div><div class="detail-v mono">${escapeHtml(bug.symbol)} (L${bug.line_start}~L${bug.line_end})</div>
      <div class="detail-k">근본 원인</div><div class="detail-v">${escapeHtml(bug.root_cause)}</div>
      <div class="detail-k">발생 조건</div><div class="detail-v">${escapeHtml(bug.trigger_condition)}</div>
      <div class="detail-k">재현 시나리오</div><div class="detail-v">${escapeHtml(bug.reproduction_scenario)}</div>
      <div class="detail-k">예상 결과</div><div class="detail-v">${escapeHtml(bug.expected_outcome)}</div>
      <div class="detail-k">영향 범위</div><div class="detail-v">${escapeHtml(bug.impact_scope)}</div>
      <div class="detail-k">수정 권장</div><div class="detail-v">${escapeHtml(bug.recommended_fix)}</div>
      <div class="detail-k">검증 방법</div><div class="detail-v">${escapeHtml(bug.verification_method)}</div>
      <div class="detail-k">관찰 회차</div><div class="detail-v mono">${escapeHtml((bug.seen_in_rounds || []).join(', '))}</div>
    </div>
    ${bug.verified_code_excerpt ? `<div style="margin-top:12px;"><div class="section-label">VERIFIED CODE EXCERPT</div><pre class="log-terminal mono" style="margin-top:4px;">${escapeHtml(bug.verified_code_excerpt)}</pre></div>` : ''}
    <div style="margin-top:12px;"><div class="section-label">EXTENSIONS / REFUTATIONS</div>${extsHtml}</div>
  `;
}

function renderLedgerTable() {
  const tbody = document.getElementById('ledgerTableBody');
  if (!tbody || !state.ledgerData) return;
  const q = (document.getElementById('ledgerSearchInput')?.value || '').toLowerCase().trim();
  const sevF = document.getElementById('ledgerSevFilter')?.value || 'ALL';
  const stF = document.getElementById('ledgerStatusFilter')?.value || 'ALL';

  const filtered = (state.ledgerData.bugs || []).filter(b => {
    if (sevF !== 'ALL' && b.severity !== sevF) return false;
    if (stF !== 'ALL' && b.verification_status !== stF) return false;
    if (q) {
      const hay = `${b.bug_id} ${b.title} ${b.file_path} ${b.symbol} ${b.root_cause}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-state">조건에 일치하는 버그가 없습니다.</td></tr>';
    renderBugDetail(null);
    return;
  }

  tbody.innerHTML = filtered.map(b => `
    <tr class="${state.selectedBugId === b.bug_id ? 'selected-row' : ''}" data-bug-id="${escapeHtml(b.bug_id)}" style="cursor:pointer;">
      <td class="mono"><strong>${escapeHtml(b.bug_id)}</strong></td>
      <td><span class="badge sev-${escapeHtml(b.severity)}">${escapeHtml(b.severity)}</span></td>
      <td><span class="badge">${escapeHtml(b.verification_status)}</span></td>
      <td>${escapeHtml(b.title)}</td>
      <td class="mono">${escapeHtml(b.file_path)}:${b.line_start}</td>
      <td class="mono">${escapeHtml((b.seen_in_rounds || []).map(r => `R${String(r).padStart(2, '0')}`).join(','))}</td>
    </tr>
  `).join('');

  tbody.querySelectorAll('tr[data-bug-id]').forEach(row => {
    row.addEventListener('click', () => {
      state.selectedBugId = row.dataset.bugId;
      const found = (state.ledgerData.bugs || []).find(x => x.bug_id === state.selectedBugId);
      renderLedgerTable();
      renderBugDetail(found || null);
    });
  });

  const active = filtered.find(x => x.bug_id === state.selectedBugId) || filtered[0];
  state.selectedBugId = active.bug_id;
  renderBugDetail(active);
}

async function loadLedger() {
  try {
    state.ledgerData = await apiGet('/api/ledger');
    renderLedgerTable();
  } catch (err) {
    showToast(`원장 로드 실패: ${err.message}`, true);
  }
}

// ----------------------------------------------------------------------------
// Config & Tiers View
// ----------------------------------------------------------------------------
async function loadConfig() {
  try {
    const data = await apiGet('/api/config');
    state.configData = data;
    const grid = document.getElementById('tierCardsGrid');
    if (grid) {
      grid.innerHTML = Object.entries(data.tier_checks || {}).map(([name, info]) => `
        <div class="tier-card">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong class="mono">${escapeHtml(name)}</strong>
            <span class="badge ${info.model_exists || info.fallbacks_ready ? 'ok' : 'bad'}">${info.model_exists ? 'PRIMARY READY' : (info.fallbacks_ready ? 'FALLBACK READY' : 'MISSING')}</span>
          </div>
          <div class="muted">${escapeHtml(info.label || '')}</div>
          <div class="mono" style="font-size:11px;word-break:break-all;">${escapeHtml(info.model_path || '')}</div>
          <div class="muted mono">CTX=${escapeHtml(info.ctx_size)} · NGL=${escapeHtml(info.ngl)} · Fallbacks=${escapeHtml(info.fallbacks_ready)}</div>
        </div>
      `).join('');
    }
    const rawPre = document.getElementById('rawConfigPre');
    if (rawPre) rawPre.textContent = JSON.stringify(data.engine_config || {}, null, 2);
  } catch (err) {
    showToast(`설정 로드 실패: ${err.message}`, true);
  }
}

// ----------------------------------------------------------------------------
// Event Bindings & Init
// ----------------------------------------------------------------------------
function bindEvents() {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  document.getElementById('presetSelect')?.addEventListener('change', e => {
    if (e.target.value && e.target.value !== '__CUSTOM__') {
      loadFileTree(e.target.value);
    }
  });
  document.getElementById('btnLoadTree')?.addEventListener('click', () => {
    const val = document.getElementById('targetPathInput')?.value?.trim();
    if (val) loadFileTree(val);
  });
  document.getElementById('chkShowExcluded')?.addEventListener('change', () => {
    if (state.targetRoot) loadFileTree(state.targetRoot);
  });

  document.getElementById('btnSelectAll')?.addEventListener('click', () => {
    if (state.treeData?.tree) {
      setSubtreeChecked(state.treeData.tree, true);
      renderFileTree();
    }
  });
  document.getElementById('btnUnselectAll')?.addEventListener('click', () => {
    if (state.treeData?.tree) {
      setSubtreeChecked(state.treeData.tree, false);
      renderFileTree();
    }
  });

  document.getElementById('btnBrowseDirs')?.addEventListener('click', () => openDirBrowser(state.targetRoot));
  document.getElementById('btnCloseDirModal')?.addEventListener('click', () => {
    document.getElementById('dirBrowserModal')?.classList.remove('open');
  });
  document.getElementById('btnDirParent')?.addEventListener('click', () => navigateModalDir(state.modalParentPath));
  document.getElementById('btnChooseThisDir')?.addEventListener('click', () => {
    document.getElementById('dirBrowserModal')?.classList.remove('open');
    const sel = document.getElementById('presetSelect');
    if (sel) sel.value = '__CUSTOM__';
    loadFileTree(state.modalCurrentPath);
  });

  document.getElementById('btnStartRun')?.addEventListener('click', handleStartRun);
  document.getElementById('btnStopRun')?.addEventListener('click', handleStopRun);
  document.getElementById('btnReportOnly')?.addEventListener('click', handleReportOnly);
  document.getElementById('btnRefreshAll')?.addEventListener('click', () => refreshStatusAndLogs());
  document.getElementById('logSourceSelect')?.addEventListener('change', () => refreshStatusAndLogs());

  document.getElementById('btnModeRendered')?.addEventListener('click', () => {
    state.reportMode = 'rendered';
    document.getElementById('btnModeRendered')?.classList.add('active');
    document.getElementById('btnModeRaw')?.classList.remove('active');
    renderActiveReport();
  });
  document.getElementById('btnModeRaw')?.addEventListener('click', () => {
    state.reportMode = 'raw';
    document.getElementById('btnModeRaw')?.classList.add('active');
    document.getElementById('btnModeRendered')?.classList.remove('active');
    renderActiveReport();
  });
  document.getElementById('btnCopyMd')?.addEventListener('click', async () => {
    if (!state.activeReportContent) return;
    await navigator.clipboard.writeText(state.activeReportContent);
    showToast(`${state.activeReportName} 복사 완료`);
  });
  document.getElementById('btnDownloadMd')?.addEventListener('click', () => {
    if (!state.activeReportContent || !state.activeReportName) return;
    const blob = new Blob([state.activeReportContent], { type: 'text/markdown;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = state.activeReportName;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  document.getElementById('ledgerSearchInput')?.addEventListener('input', () => renderLedgerTable());
  document.getElementById('ledgerSevFilter')?.addEventListener('change', () => renderLedgerTable());
  document.getElementById('ledgerStatusFilter')?.addEventListener('change', () => renderLedgerTable());
}

document.addEventListener('DOMContentLoaded', async () => {
  bindEvents();
  await Promise.all([loadPresets(), refreshStatusAndLogs()]);
});
