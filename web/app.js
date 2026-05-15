// =============================================================================
// ClamAV GUI 前端
// 关键设计：
// 1) 任意时刻只能有一个扫描在跑；刷新页面后能恢复显示进度。
// 2) 终端输出通过 requestAnimationFrame 批量插入 DOM，避免逐行 reflow 引发卡顿。
// 3) 服务器 SSE 用 `batch` 事件按 ~80ms 聚合行；`stats` 事件每秒一次。
// =============================================================================

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

// =============================================================================
// 国际化（i18n）
// 启动时从 /api/i18n 拉取当前语言的全量 UI 字符串；任何 t(key) 调用都从这里查表，
// 找不到则回落 key 本身（便于发现缺失翻译）。{placeholder} 会被 params 替换。
// =============================================================================
const I18n = {
  lang: 'zh-CN',
  strings: {},
  langs: [],
  async load(lang) {
    const url = '/api/i18n' + (lang ? '?lang=' + encodeURIComponent(lang) : '');
    const r = await fetch(url);
    const data = await r.json();
    this.lang = data.lang;
    this.strings = data.strings || {};
    this.langs = data.languages || [];
    applyStaticTranslations();
  },
};
function t(key, params) {
  let s = I18n.strings[key] != null ? I18n.strings[key] : key;
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      s = s.replace(new RegExp('\\{' + k + '\\}', 'g'), String(v));
    }
  }
  return s;
}

// 把页面里标了 data-i18n / data-i18n-html / data-i18n-ph 的元素一次性翻译。
// 这些标记在 index.html 中静态写好；动态生成的内容直接调用 t() 即可。
function applyStaticTranslations() {
  $$('[data-i18n]').forEach(el => el.textContent = t(el.dataset.i18n));
  $$('[data-i18n-html]').forEach(el => el.innerHTML = t(el.dataset.i18nHtml));
  $$('[data-i18n-ph]').forEach(el => el.placeholder = t(el.dataset.i18nPh));
  $$('[data-i18n-title]').forEach(el => el.title = t(el.dataset.i18nTitle));
  document.title = t('app.title');
}

const api = {
  async get(p) {
    const r = await fetch(p);
    if (!r.ok) throw new Error((await safeJson(r)).error || r.statusText);
    return r.json();
  },
  async post(p, body) {
    const r = await fetch(p, {
      method: 'POST',
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : null,
    });
    const data = await safeJson(r);
    if (!r.ok) {
      const err = new Error(data.error || r.statusText);
      err.status = r.status;
      err.data = data;
      throw err;
    }
    return data;
  },
};
async function safeJson(r) { try { return await r.json(); } catch { return {}; } }

// ---------- 通知中心 ----------
// 用户希望像系统通知栏一样：每条消息一直留在右上角列表里，
// 需要用户手动点掉。下面提供：
//   - toast(msg, kind)：右下角短暂浮现 3 秒（适合即时反馈）
//   - notify(msg, kind)：除了 toast，还塞进通知中心（持久 + 手动清理）
// 通知记录持久化到 localStorage，刷新页面也不丢。
const Notifications = {
  LS_KEY: 'clamav-gui.notifications',
  items: [],
  load() {
    try { this.items = JSON.parse(localStorage.getItem(this.LS_KEY) || '[]'); } catch { this.items = []; }
  },
  save() {
    try { localStorage.setItem(this.LS_KEY, JSON.stringify(this.items.slice(0, 200))); } catch {}
  },
  push(msg, kind) {
    this.items.unshift({ id: Date.now() + '-' + Math.random().toString(36).slice(2, 8), kind, msg, time: Date.now(), read: false });
    if (this.items.length > 200) this.items = this.items.slice(0, 200);
    this.save();
    this.render();
  },
  dismiss(id) {
    this.items = this.items.filter(x => x.id !== id);
    this.save();
    this.render();
  },
  clearAll() {
    this.items = [];
    this.save();
    this.render();
  },
  markAllRead() {
    let changed = false;
    for (const x of this.items) if (!x.read) { x.read = true; changed = true; }
    if (changed) { this.save(); this.render(); }
  },
  unreadCount() {
    return this.items.filter(x => !x.read).length;
  },
  render() {
    const bell = $('#notif-badge');
    if (bell) {
      const n = this.unreadCount();
      bell.textContent = n > 99 ? '99+' : String(n);
      bell.classList.toggle('hidden', n === 0);
    }
    const list = $('#notif-list');
    if (!list) return;
    list.innerHTML = '';
    if (this.items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'notif-empty';
      empty.textContent = t('notif.empty');
      list.appendChild(empty);
      return;
    }
    const frag = document.createDocumentFragment();
    for (const n of this.items) {
      const row = document.createElement('div');
      row.className = 'notif-item ' + (n.kind || 'info') + (n.read ? '' : ' unread');
      const when = new Date(n.time).toLocaleString(I18n.lang);
      row.innerHTML = `
        <div class="notif-body">
          <div class="notif-msg"></div>
          <div class="notif-time">${escapeHtml(when)}</div>
        </div>
        <button class="notif-dismiss" title="${escapeHtml(t('action.delete'))}">×</button>
      `;
      row.querySelector('.notif-msg').textContent = n.msg;
      row.querySelector('.notif-dismiss').addEventListener('click', e => {
        e.stopPropagation();
        Notifications.dismiss(n.id);
      });
      frag.appendChild(row);
    }
    list.appendChild(frag);
  },
};

// 一次性短暂浮现的反馈条
function toast(msg, kind = 'info') {
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = msg;
  $('#toasts').appendChild(el);
  setTimeout(() => {
    el.style.transition = 'opacity .25s';
    el.style.opacity = 0;
    setTimeout(() => el.remove(), 280);
  }, 3500);
}

// 同时 toast + 进通知中心（用于需要留痕的提示）
function notify(msg, kind = 'info') {
  toast(msg, kind);
  Notifications.push(msg, kind);
}
function fmtBytes(n) {
  if (n == null) return '-';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return v.toFixed(v < 10 && i > 0 ? 1 : 0) + ' ' + u[i];
}
// 注意：参数名故意改为 ts，避免与 t() 翻译函数冲突。
function fmtTime(ts) { if (!ts) return '-'; const d = new Date(ts); return isNaN(d) ? '-' : d.toLocaleString(I18n.lang); }
function rel(ts) {
  if (!ts) return '';
  const d = (Date.now() - new Date(ts).getTime()) / 1000;
  if (I18n.lang === 'en-US') {
    if (d < 60) return Math.floor(d) + 's ago';
    if (d < 3600) return Math.floor(d / 60) + 'm ago';
    if (d < 86400) return Math.floor(d / 3600) + 'h ago';
    return Math.floor(d / 86400) + 'd ago';
  }
  if (d < 60) return Math.floor(d) + ' 秒前';
  if (d < 3600) return Math.floor(d / 60) + ' 分钟前';
  if (d < 86400) return Math.floor(d / 3600) + ' 小时前';
  return Math.floor(d / 86400) + ' 天前';
}
function fmtDuration(sec) {
  if (!sec || !isFinite(sec)) return '-';
  sec = Math.round(sec);
  if (I18n.lang === 'en-US') {
    if (sec < 60) return sec + 's';
    if (sec < 3600) return Math.floor(sec / 60) + 'm ' + (sec % 60) + 's';
    return Math.floor(sec / 3600) + 'h ' + Math.floor((sec % 3600) / 60) + 'm';
  }
  if (sec < 60) return sec + ' 秒';
  if (sec < 3600) return Math.floor(sec / 60) + ' 分 ' + (sec % 60) + ' 秒';
  return Math.floor(sec / 3600) + ' 时 ' + Math.floor((sec % 3600) / 60) + ' 分';
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// =============================================================================
// 视图切换
// =============================================================================
function showView(name) {
  $$('.view').forEach(v => v.classList.add('hidden'));
  $('#view-' + name)?.classList.remove('hidden');
  $$('.nav-item').forEach(n => n.classList.toggle('active', n.dataset.view === name));
  if (name === 'dashboard') loadStatus();
  if (name === 'quarantine') loadQuarantine();
  if (name === 'history') loadHistory();
  if (name === 'daemon') {
    loadStatus();
    // 进入守护进程视图时清空旧内容并打开日志 tail
    $('#term-daemon').innerHTML = '';
    attachDaemonLogStream();
  } else {
    detachDaemonLogStream();
  }
  if (name === 'quick') renderQuick();
  if (name === 'config') loadConfig();
}
$$('.nav-item').forEach(n => n.addEventListener('click', () => showView(n.dataset.view)));
$$('[data-go]').forEach(b => b.addEventListener('click', () => showView(b.dataset.go)));

// =============================================================================
// 任务流：批量行渲染 + 进度
// =============================================================================
const TermBuffer = {
  pending: [],
  rafScheduled: false,
  termEl: null,
  maxRender: 4000,
  rendered: 0,
  attach(el) {
    this.termEl = el;
    this.pending = [];
    this.rendered = 0;
    el.innerHTML = '';
  },
  push(lines) {
    if (!this.termEl) return;
    this.pending.push(...lines);
    if (!this.rafScheduled) {
      this.rafScheduled = true;
      requestAnimationFrame(() => this.flush());
    }
  },
  flush() {
    this.rafScheduled = false;
    if (!this.termEl || this.pending.length === 0) return;
    const frag = document.createDocumentFragment();
    for (const line of this.pending) {
      const el = document.createElement('div');
      if (line.endsWith(' FOUND')) el.className = 'ln-found';
      else if (line.endsWith(' OK')) el.className = 'ln-ok';
      else if (line.startsWith('$ ')) el.className = 'ln-cmd';
      else if (/^(----|Scanned|Known|Engine|Infected|Data |Time:|Start Date|End Date|Total errors)/.test(line)) el.className = 'ln-summary';
      el.textContent = line;
      frag.appendChild(el);
    }
    this.pending = [];
    this.termEl.appendChild(frag);
    this.rendered += frag.childNodes.length;
    // 控制 DOM 大小：保留尾部 maxRender 行
    while (this.termEl.childNodes.length > this.maxRender) {
      this.termEl.removeChild(this.termEl.firstChild);
    }
    this.termEl.scrollTop = this.termEl.scrollHeight;
  },
};

// 当前正在跟踪的扫描任务
const ScanState = {
  taskID: null,
  es: null,
  startedAt: null,
  reset() {
    if (this.es) { try { this.es.close(); } catch {} this.es = null; }
    this.taskID = null;
    this.startedAt = null;
    setScanActive(false);
    $('#progress-wrap').classList.add('hidden');
    $('#progress-stats').textContent = '';
    $('#progress-fill').style.width = '0%';
  },
};

function setScanActive(active) {
  $('#btn-start-scan').disabled = active;
  $('#btn-abort').disabled = !active;
  $('#scan-banner').classList.toggle('hidden', !active);
  $('#scan-pill').style.display = active ? '' : 'none';
}

function renderProgress(s) {
  $('#progress-wrap').classList.toggle('hidden', s.total_files <= 0);
  if (s.total_files > 0 && s.scanned >= 0) {
    const pct = Math.min(100, (s.scanned / s.total_files) * 100);
    $('#progress-fill').style.width = pct.toFixed(1) + '%';
  }
  const parts = [];
  parts.push(`<span>${t('scan.progress.scanned')} <b>${s.scanned || 0}</b>${s.total_files ? ' / ' + s.total_files : ''}</span>`);
  parts.push(`<span class="stat-infected">${t('scan.progress.infected')} <b>${s.infected || 0}</b></span>`);
  parts.push(`<span>${t('scan.progress.errors')} <b>${s.errors || 0}</b></span>`);
  if (s.files_per_sec) parts.push(`<span><b>${s.files_per_sec.toFixed(1)}</b> ${t('scan.progress.rate')}</span>`);
  if (s.elapsed_sec) parts.push(`<span>${t('scan.progress.elapsed')} <b>${fmtDuration(s.elapsed_sec)}</b></span>`);
  if (s.eta_sec > 0) parts.push(`<span>${t('scan.progress.eta')} <b>${fmtDuration(s.eta_sec)}</b></span>`);
  $('#progress-stats').innerHTML = parts.join('');
}

function renderThreats(threats) {
  if (!threats || !threats.length) { $('#threat-list').classList.add('hidden'); return; }
  const ul = $('#threat-list ul'); ul.innerHTML = '';
  for (const t of threats) {
    const li = document.createElement('li');
    li.innerHTML = `<code>${escapeHtml(t.signature || '')}</code> · ${escapeHtml(t.path || '')}${t.action ? ' · <em>' + escapeHtml(t.action) + '</em>' : ''}`;
    ul.appendChild(li);
  }
  $('#threat-list').classList.remove('hidden');
}

// 订阅一个任务的 SSE 流，把 batch 行喂给 TermBuffer，stats/done 更新 UI。
function streamTask(taskID, termEl, onDone, onProgress) {
  TermBuffer.attach(termEl);
  if (ScanState.es) { try { ScanState.es.close(); } catch {} }
  const es = new EventSource('/api/task/' + encodeURIComponent(taskID) + '/stream');
  ScanState.es = es;
  es.addEventListener('batch', e => {
    TermBuffer.push(e.data.split('\n'));
  });
  es.addEventListener('stats', e => {
    const s = JSON.parse(e.data);
    onProgress && onProgress(s);
  });
  es.addEventListener('done', e => {
    const s = JSON.parse(e.data);
    es.close();
    if (ScanState.es === es) ScanState.es = null;
    onProgress && onProgress(s);
    onDone && onDone(s);
  });
  es.onerror = () => {
    es.close();
    if (ScanState.es === es) ScanState.es = null;
    onDone && onDone({});
  };
  return es;
}

// =============================================================================
// 概览 / 状态
// =============================================================================
async function loadStatus() {
  try {
    const s = await api.get('/api/status');
    const ver = (s.version || '').split('\n')[0] || t('common.unknown');
    $('#card-version').textContent = ver;
    $('#version-pill').textContent = ver;

    const dbCount = s.database?.files?.length || 0;
    const dbNew = s.database?.newest_mod;
    $('#card-db').textContent = dbCount ? t('dashboard.db.signatures', { n: dbCount }) : t('dashboard.db.notinstalled');
    $('#card-db-dir').textContent = (s.database?.dir || t('common.missing'))
      + (dbNew ? ` · ${t('dashboard.db.updated', { time: rel(dbNew) })}` : '');

    const running = !!s.daemon_running;
    $('#card-daemon').textContent = running ? t('dashboard.daemon.running') : t('dashboard.daemon.stopped');
    $('#card-daemon-ep').textContent = s.daemon_endpoint || '';
    $('#daemon-pill').classList.toggle('on', running);
    $('#daemon-pill-text').textContent = running ? t('pill.daemon.on') : t('pill.daemon.off');
    // 守护进程页面 —— 优先展示「真实运行进程」的权威信息（来自 daemon_info），
    // 没有运行时回退到「按当前 profile 启动会用什么」的预览。
    $('#d-status').textContent = running ? t('dashboard.daemon.running') : t('dashboard.daemon.stopped');
    $('#d-endpoint').textContent = s.daemon_endpoint || '-';
    const di = s.daemon_info || {};
    const curProfile = s.settings?.profile || 'user';
    const profCfg = (curProfile === 'system' ? s.profiles?.system : s.profiles?.user) || {};
    if (running) {
      $('#d-datadir').textContent = di.db_dir || s.effective_db || '-';
      $('#d-conf').textContent    = di.conf_path || '-';
      $('#d-pid').textContent     = di.pid ? `${di.pid} (${di.owner || 'uid=' + di.uid})` : '-';
      // 档案错位提示：所选档案的 clamd.conf 与实际运行的 clamd 配置文件不一致 ——
      // 典型情况：用户在系统级启动了 clamd，又切回用户级；此时停止/扫描可能与你的预期不符。
      const banner = $('#daemon-mismatch');
      if (banner) {
        const expectedConf = profCfg.clamd_conf || '';
        const actualConf = di.conf_path || '';
        const mismatch = expectedConf && actualConf && expectedConf !== actualConf;
        banner.classList.toggle('hidden', !mismatch);
        if (mismatch) {
          banner.textContent = t('daemon.mismatch', { actual: actualConf, expected: expectedConf });
        }
      }
    } else {
      // 未运行 —— 预览启动后将使用的配置
      $('#d-datadir').textContent = profCfg.db_dir || s.effective_db || '-';
      $('#d-conf').textContent    = profCfg.clamd_conf || '-';
      $('#d-pid').textContent     = '-';
      $('#daemon-mismatch')?.classList.add('hidden');
    }

    // 按守护进程状态启用/禁用三个按钮，让 UI 始终反映可执行的操作。
    // 注意：daemon-stop 在自身的点击处理里临时 disabled（停止序列进行中），
    // 此处仅在序列结束后重新启用。stop 序列由独立 task 跟踪，结束后回到状态依赖。
    $('#btn-daemon-start').disabled  = running;
    $('#btn-daemon-stop').disabled   = !running;
    $('#btn-daemon-reload').disabled = !running;

    $('#card-quar-dir').textContent = s.quarantine_dir || '';

    const tb = $('#db-tbl tbody'); tb.innerHTML = '';
    (s.database?.files || []).forEach(f => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td class="mono">${f.name}</td><td>${fmtBytes(f.size)}</td><td>${fmtTime(f.mod_time)}</td>`;
      tb.appendChild(tr);
    });

    const hist = await api.get('/api/history');
    const rb = $('#recent-tbl tbody'); rb.innerHTML = '';
    hist.slice(0, 5).forEach(h => {
      const tr = document.createElement('tr');
      const infCls = h.infected > 0 ? 'infected' : 'clean';
      tr.innerHTML = `<td>${h.kind}</td><td class="mono">${escapeHtml(h.target || '-')}</td>
        <td>${fmtTime(h.started_at)}</td><td>${h.scanned}</td>
        <td class="${infCls}">${h.infected}</td><td>${h.exit_code}</td>`;
      rb.appendChild(tr);
    });

    const q = await api.get('/api/quarantine');
    $('#card-quar').textContent = String(q.length);

    renderProfilePanel(s);

    // 单扫描互斥:若有活动扫描且本页没在跟踪,自动恢复
    if (s.active_scan && ScanState.taskID !== s.active_scan) {
      attachToScan(s.active_scan);
    } else if (!s.active_scan && ScanState.taskID) {
      // 服务器认为没在跑,但本地还在跟踪:让 ESJF 自然结束即可
    }
  } catch (e) {
    console.error(e);
    toast(t('config.load.failed', { msg: e.message }), 'error');
  }
}
$('#btn-refresh-status').addEventListener('click', loadStatus);

function renderProfilePanel(s) {
  const u = s.profiles?.user || {};
  const sy = s.profiles?.system || {};
  const set = (id, val) => {
    const el = $(id); if (!el) return;
    if (val) { el.textContent = val; el.classList.remove('miss'); }
    else { el.textContent = t('common.missing'); el.classList.add('miss'); }
  };
  set('#up-fc', u.freshclam_conf); set('#up-cd', u.clamd_conf); set('#up-db', u.db_dir);
  set('#sp-fc', sy.freshclam_conf); set('#sp-cd', sy.clamd_conf); set('#sp-db', sy.db_dir);

  const cur = s.settings?.profile || 'user';
  $$('.profile-card').forEach(c => {
    c.classList.toggle('active', c.dataset.profile === cur);
    const input = c.querySelector('input[type="radio"]');
    if (input) input.checked = c.dataset.profile === cur;
  });
  // 根据档案 + 当前用户 + pkexec 可用性，动态显示一行说明文字。
  // 用户看到一句明确的话："会自动提权" / "已是 root，无需提权" / "pkexec 缺失，可能失败"。
  const elevHint = $('#profile-elev-hint');
  if (elevHint) {
    if (cur !== 'system') {
      elevHint.innerHTML = t('profile.elev.user');
    } else if (s.is_root) {
      elevHint.innerHTML = t('profile.elev.root');
    } else if (s.pkexec_available) {
      elevHint.innerHTML = t('profile.elev.auto');
    } else {
      elevHint.innerHTML = t('profile.elev.nopkexec');
    }
  }
  const hint = [];
  if (cur === 'system' && !sy.available) hint.push(t('profile.warn.system'));
  if (cur === 'system' && !sy.db_dir) hint.push(t('profile.warn.dbdir'));
  $('#profile-hint').textContent = hint.join(' · ');

  $('#profile-pill-text').textContent = cur === 'system' ? t('pill.profile.system') : t('pill.profile.user');
  $('#profile-pill').classList.toggle('system', cur === 'system');
}

async function saveProfile() {
  const checked = $$('.profile-card input[type="radio"]').find(r => r.checked);
  const profile = checked ? checked.value : 'user';
  try {
    await api.post('/api/settings', { profile, lang: I18n.lang });
    toast(t('profile.switched', { name: profile === 'system' ? t('profile.system.title') : t('profile.user.title') }), 'success');
    loadStatus();
  } catch (e) { toast(t('config.save.failed', { msg: e.message }), 'error'); }
}
document.addEventListener('click', e => {
  if (e.target.id === 'btn-save-profile') saveProfile();
  const card = e.target.closest && e.target.closest('.profile-card');
  if (card) {
    $$('.profile-card').forEach(c => c.classList.toggle('active', c === card));
    const input = card.querySelector('input[type="radio"]');
    if (input) input.checked = true;
  }
});

// =============================================================================
// 扫描
// =============================================================================
async function attachToScan(taskID) {
  // 恢复对一个已经在跑的扫描的实时跟踪
  ScanState.taskID = taskID;
  setScanActive(true);
  showView('scan');
  streamTask(taskID, $('#term'),
    s => onScanDone(s),
    s => renderProgress(s),
  );
}

function onScanDone(s) {
  setScanActive(false);
  ScanState.taskID = null;
  renderProgress(s);
  if (s.threats && s.threats.length) {
    renderThreats(s.threats);
    notify(t('scan.done.threats', { n: s.threats.length }), 'error');
    return;
  }
  // 区分「自然完成」与「用户中止」：exec.Command 被取消时退出码通常为 -1 或被信号杀死。
  // 信号死亡也可以观察到 ExitCode==-1（Go runtime）或 137/143（实际信号编号）。
  const aborted = s.exit_code === -1 || s.exit_code === 137 || s.exit_code === 143;
  if (aborted) {
    notify(t('scan.aborted.notif'), 'success');
  } else if (s.exit_code === 0) {
    notify(t('scan.done.clean'), 'success');
  } else if (s.exit_code != null) {
    notify(t('scan.done.code', { code: s.exit_code }), 'info');
  }
}

async function startScan() {
  // 客户端预检
  if (ScanState.taskID) {
    toast(t('scan.busy.toast'), 'error');
    return;
  }
  const body = {
    target: $('#scan-target').value.trim(),
    use_daemon: $('#o-daemon').checked,
    recursive: $('#o-recursive').checked,
    scan_archives: $('#o-archive').checked,
    scan_pdf: $('#o-pdf').checked,
    scan_mail: $('#o-mail').checked,
    scan_ole2: $('#o-ole2').checked,
    scan_html: $('#o-html').checked,
    scan_elf: $('#o-elf').checked,
    scan_pe: $('#o-pe').checked,
    scan_swf: $('#o-swf').checked,
    detect_pua: $('#o-pua').checked,
    heuristic_alerts: $('#o-heur').checked,
    block_encrypted: $('#o-block-enc').checked,
    bell: $('#o-bell').checked,
    infected_only: $('#o-infected-only').checked,
    all_match: $('#o-allmatch').checked,
    cross_fs: $('#o-crossfs').checked,
    follow_dir_symlink: $('#o-followdir').checked,
    follow_file_symlink: $('#o-followfile').checked,
    max_filesize: $('#o-max-fs').value.trim(),
    max_scansize: $('#o-max-ss').value.trim(),
    max_recursion: parseInt($('#o-max-rec').value) || 0,
    max_files: parseInt($('#o-max-files').value) || 0,
    exclude: $('#o-exclude').value.trim(),
    include: $('#o-include').value.trim(),
    database: $('#o-database').value.trim(),
    on_found: $('#o-onfound').value,
  };
  if (!body.target) { notify(t('scan.target.empty'), 'error'); $('#scan-target').focus(); return; }
  $('#threat-list').classList.add('hidden');
  $('#threat-list ul').innerHTML = '';
  setScanActive(true);
  try {
    const r = await api.post('/api/scan', body);
    ScanState.taskID = r.task_id;
    ScanState.startedAt = Date.now();
    streamTask(r.task_id, $('#term'),
      s => onScanDone(s),
      s => renderProgress(s),
    );
  } catch (e) {
    setScanActive(false);
    if (e.status === 409 && e.data?.task_id) {
      notify(t('scan.takeover.toast'), 'info');
      attachToScan(e.data.task_id);
    } else {
      // 优先用结构化错误码渲染本地化文案
      const code = e.data && e.data.error_code;
      const p = e.data && e.data.path;
      let msg;
      if (code === 'target_empty') msg = t('scan.target.empty');
      else if (code === 'target_not_found') msg = t('scan.target.notfound', { path: p });
      else if (code === 'target_permission_denied') msg = t('scan.target.denied', { path: p });
      else if (code === 'target_inaccessible') msg = t('scan.target.inaccessible', { path: p });
      else msg = t('scan.start.failed', { msg: e.message });
      notify(msg, 'error');
    }
  }
}
$('#btn-start-scan').addEventListener('click', startScan);
$('#btn-abort').addEventListener('click', async () => {
  if (!ScanState.taskID) return;
  const tid = ScanState.taskID;
  $('#btn-abort').disabled = true;
  try {
    await api.post('/api/task/' + tid + '/abort');
    // 仅显示「正在中止」提示。真正的「已中止」通知由 SSE done 事件触发
    // （见 onScanDone），它在内核确认进程真正退出后才会到达。
    // 提权扫描的 polkit 鉴权可能要等用户输入密码 10 几秒，这里绝不能限时验证。
    toast(t('scan.aborting.toast'), 'info');
  } catch (e) {
    $('#btn-abort').disabled = false;
    notify(t('scan.abort.failed', { msg: e.message }), 'error');
  }
});
$('#btn-clear-term').addEventListener('click', () => $('#term').innerHTML = '');

// =============================================================================
// 文件浏览器
// =============================================================================
let browseCur = '';
let browseTargetInput = null;
async function openBrowser(start, into) {
  browseTargetInput = into;
  $('#browser-modal').classList.remove('hidden');
  await browseTo(start || '');
}
async function browseTo(path) {
  try {
    const r = await api.get('/api/browse' + (path ? '?path=' + encodeURIComponent(path) : ''));
    if (r.is_file) {
      browseTargetInput && (browseTargetInput.value = r.path);
      $('#browser-modal').classList.add('hidden');
      return;
    }
    browseCur = r.path;
    $('#browse-path').value = r.path;
    const list = $('#browse-list'); list.innerHTML = '';
    r.entries.forEach(e => {
      const row = document.createElement('div');
      row.className = 'browser-row';
      row.innerHTML = `<div class="icon">${e.is_dir ? '📁' : '📄'}</div>
        <div class="name">${escapeHtml(e.name)}</div>
        <div class="size">${e.is_dir ? '' : fmtBytes(e.size)}</div>
        <button class="pick">选</button>`;
      row.addEventListener('click', ev => {
        const p = (r.path.endsWith('/') ? r.path : r.path + '/') + e.name;
        if (ev.target.classList.contains('pick')) {
          browseTargetInput && (browseTargetInput.value = p);
          $('#browser-modal').classList.add('hidden');
          return;
        }
        if (e.is_dir) browseTo(p);
        else {
          browseTargetInput && (browseTargetInput.value = p);
          $('#browser-modal').classList.add('hidden');
        }
      });
      list.appendChild(row);
    });
  } catch (e) { toast(t('config.load.failed', { msg: e.message }), 'error'); }
}
$('#btn-browse').addEventListener('click', () => openBrowser($('#scan-target').value || '', $('#scan-target')));
$('#browser-close').addEventListener('click', () => $('#browser-modal').classList.add('hidden'));
$('#browse-cancel').addEventListener('click', () => $('#browser-modal').classList.add('hidden'));
$('#browse-up').addEventListener('click', () => browseTo(browseCur.replace(/\/[^/]+\/?$/, '') || '/'));
$('#browse-go').addEventListener('click', () => browseTo($('#browse-path').value));
$('#browse-path').addEventListener('keydown', e => { if (e.key === 'Enter') browseTo(e.target.value); });
$('#browse-pick-current').addEventListener('click', () => {
  browseTargetInput && (browseTargetInput.value = browseCur);
  $('#browser-modal').classList.add('hidden');
});

// =============================================================================
// 快速扫描
// =============================================================================
async function renderQuick() {
  const grid = $('#quick-grid'); grid.innerHTML = '';
  let cards = [];
  try {
    cards = await api.get('/api/quick-targets');
  } catch (e) {
    notify(t('scan.start.failed', { msg: e.message }), 'error');
    return;
  }
  if (!cards.length) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = t('quick.empty');
    grid.appendChild(empty);
    return;
  }
  cards.forEach(c => {
    const el = document.createElement('div');
    el.className = 'quick-card';
    el.innerHTML = `<div class="qc-icon">${escapeHtml(c.icon)}</div>
      <div class="qc-title">${escapeHtml(t(c.title_key))}</div>
      <div class="qc-path">${escapeHtml(c.path)}</div>`;
    el.addEventListener('click', () => {
      if (ScanState.taskID) { notify(t('scan.busy.toast'), 'error'); return; }
      $('#scan-target').value = c.path;
      $('#o-recursive').checked = true;
      $('#o-infected-only').checked = true;
      showView('scan');
      setTimeout(startScan, 100);
    });
    grid.appendChild(el);
  });
}

// =============================================================================
// Freshclam / Daemon
// =============================================================================
$('#btn-freshclam').addEventListener('click', async () => {
  $('#term-fresh').innerHTML = '';
  try {
    const r = await api.post('/api/freshclam');
    streamTask(r.task_id, $('#term-fresh'), s => {
      if (s.exit_code === 0) notify(t('update.done.notif'), 'success');
      else if (s.exit_code != null) notify(t('update.done.code.notif', { code: s.exit_code }), 'info');
      loadStatus();
    });
  } catch (e) { notify(t('update.failed', { msg: e.message }), 'error'); }
});

$('#btn-daemon-start').addEventListener('click', async () => {
  $('#term-daemon').innerHTML = '';
  $('#btn-daemon-start').disabled = true;
  try {
    const r = await api.post('/api/daemon/start');
    if (r.note === 'already running') {
      notify(t('daemon.already.notif'), 'info');
    } else if (r.started) {
      notify(t('daemon.started.notif'), 'success');
    } else if (r.note) {
      notify(r.note, 'info');
    }
    if (r.task_id) {
      // 启动期 clamd 自身的 stdout/stderr 通常只在出错时才有输出 ——
      // 真正的运行日志由下面 attachDaemonLogStream() 实时 tail 出来。
      streamTask(r.task_id, $('#term-daemon'), () => loadStatus());
    }
    attachDaemonLogStream();
    loadStatus();
  } catch (e) {
    notify(t('daemon.start.failed', { msg: e.message }), 'error');
  } finally {
    $('#btn-daemon-start').disabled = false;
  }
});
$('#btn-daemon-stop').addEventListener('click', async () => {
  $('#btn-daemon-stop').disabled = true;
  toast(t('daemon.stopping.toast'), 'info');
  try {
    // 新协议：POST 立即返回 task_id；真正的停止序列在后端 goroutine 串行执行，
    // 每一步（SHUTDOWN / pkexec SIGTERM / SIGKILL）都通过 SSE 推送日志。
    // 这样前端：① 完整看到后端做了什么；② 不会在 pkexec 弹密码框期间误报"已停止"。
    const r = await api.post('/api/daemon/stop');
    streamTask(r.task_id, $('#term-daemon'), async () => {
      // 序列结束。复核一次 daemon 是否真的不在了。
      try {
        const s = await api.get('/api/status');
        if (!s.daemon_running) notify(t('daemon.stopped.notif'), 'success');
        else notify(t('daemon.stop.failed.notif'), 'error');
      } catch {
        notify(t('daemon.stopped.notif'), 'info');
      }
      loadStatus();
    });
  } catch (e) {
    if (e.status === 409) {
      // 已有停止序列在跑：保持按钮 disabled，让现有 SSE 继续。
      toast(t('daemon.stop.in_progress'), 'info');
    } else {
      notify(t('daemon.stop.failed', { msg: e.message }), 'error');
      $('#btn-daemon-stop').disabled = false;
    }
  }
});
$('#btn-daemon-reload').addEventListener('click', async () => {
  try {
    const r = await api.post('/api/daemon/reload');
    notify(r.reloaded ? t('daemon.reloaded.notif') : t('daemon.notrunning.notif'), r.reloaded ? 'success' : 'error');
  } catch (e) { notify(t('daemon.reload.failed', { msg: e.message }), 'error'); }
});

// =============================================================================
// 守护进程日志 tail
// 切到「守护进程」视图后自动打开 SSE 流，把 clamd 的 LogFile 实时显示在终端。
// 离开视图时关闭，避免无谓的轮询。
// =============================================================================
let daemonLogES = null;
function attachDaemonLogStream() {
  if (daemonLogES) return;
  const term = $('#term-daemon');
  if (!term) return;
  const es = new EventSource('/api/daemon/log/stream');
  daemonLogES = es;
  es.addEventListener('batch', e => {
    const frag = document.createDocumentFragment();
    for (const line of e.data.split('\n')) {
      const el = document.createElement('div');
      if (/error|ERROR/.test(line)) el.className = 'ln-found';
      else if (/warning|WARNING/i.test(line)) el.className = 'ln-summary';
      el.textContent = line;
      frag.appendChild(el);
    }
    term.appendChild(frag);
    while (term.childNodes.length > 4000) term.removeChild(term.firstChild);
    term.scrollTop = term.scrollHeight;
  });
  es.addEventListener('info', e => {
    const el = document.createElement('div');
    el.className = 'ln-ok';
    el.textContent = '[' + e.data + ']';
    term.appendChild(el);
  });
  es.onerror = () => {
    try { es.close(); } catch {}
    if (daemonLogES === es) daemonLogES = null;
  };
}
function detachDaemonLogStream() {
  if (daemonLogES) {
    try { daemonLogES.close(); } catch {}
    daemonLogES = null;
  }
}

// =============================================================================
// 隔离区 / 历史
// =============================================================================
async function loadQuarantine() {
  try {
    const items = await api.get('/api/quarantine');
    const tb = $('#quar-tbl tbody'); tb.innerHTML = '';
    $('#quar-empty').classList.toggle('hidden', items.length > 0);
    items.forEach(it => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td class="mono">${escapeHtml(it.name)}</td>
        <td class="mono">${escapeHtml(it.original_path || '-')}</td>
        <td>${fmtBytes(it.size)}</td>
        <td>${fmtTime(it.quarantined_at)}</td>
        <td>
          <button class="ghost" data-act="restore">${escapeHtml(t('action.restore'))}</button>
          <button class="danger" data-act="delete">${escapeHtml(t('action.delete'))}</button>
        </td>`;
      tr.querySelector('[data-act="restore"]').addEventListener('click', async () => {
        const path = prompt(t('quarantine.restore.prompt'), it.original_path || '');
        if (!path) return;
        try { await api.post('/api/quarantine/restore', { name: it.name, path }); toast(t('quarantine.restored'), 'success'); loadQuarantine(); }
        catch (e) { toast(t('quarantine.restore.failed', { msg: e.message }), 'error'); }
      });
      tr.querySelector('[data-act="delete"]').addEventListener('click', async () => {
        if (!confirm(t('quarantine.delete.confirm'))) return;
        try { await api.post('/api/quarantine/delete', { name: it.name }); toast(t('quarantine.deleted'), 'success'); loadQuarantine(); }
        catch (e) { toast(t('quarantine.delete.failed', { msg: e.message }), 'error'); }
      });
      tb.appendChild(tr);
    });
  } catch (e) { toast(t('quarantine.load.failed', { msg: e.message }), 'error'); }
}
$('#btn-quar-refresh').addEventListener('click', loadQuarantine);

async function loadHistory() {
  try {
    const hist = await api.get('/api/history');
    const tb = $('#hist-tbl tbody'); tb.innerHTML = '';
    $('#hist-empty').classList.toggle('hidden', hist.length > 0);
    hist.forEach(h => {
      const tr = document.createElement('tr');
      tr.className = 'history-row';
      const infCls = h.infected > 0 ? 'infected' : 'clean';
      const abortedBadge = h.aborted ? ` <span class="badge-aborted">${t('history.aborted')}</span>` : '';
      tr.innerHTML = `<td>${fmtTime(h.started_at)}</td><td>${h.kind}${abortedBadge}</td>
        <td class="mono">${escapeHtml(h.target || '-')}</td>
        <td>${h.scanned}</td><td class="${infCls}">${h.infected}</td>
        <td>${h.errors}</td><td>${h.exit_code}</td>`;
      tr.addEventListener('click', () => openHistoryDetail(h.id));
      tb.appendChild(tr);
    });
  } catch (e) { toast(t('history.load.failed', { msg: e.message }), 'error'); }
}

// =============================================================================
// 历史详情模态：完整命令、统计、威胁明细、原始输出日志
// =============================================================================
async function openHistoryDetail(id) {
  try {
    const r = await api.get('/api/history/' + encodeURIComponent(id));
    renderHistoryDetail(r.entry, r.lines || []);
    $('#history-modal').classList.remove('hidden');
  } catch (e) { toast(t('history.load.failed', { msg: e.message }), 'error'); }
}

function renderHistoryDetail(h, lines) {
  const duration = h.ended_at && h.started_at
    ? fmtDuration((new Date(h.ended_at) - new Date(h.started_at)) / 1000)
    : '-';
  $('#hd-title').textContent = h.target || h.kind;
  $('#hd-meta').innerHTML = `
    <div class="kv"><span>${escapeHtml(t('history.detail.started'))}</span><b>${fmtTime(h.started_at)}</b></div>
    <div class="kv"><span>${escapeHtml(t('history.detail.ended'))}</span><b>${fmtTime(h.ended_at)}</b></div>
    <div class="kv"><span>${escapeHtml(t('history.detail.duration'))}</span><b>${duration}</b></div>
    <div class="kv"><span>${escapeHtml(t('history.detail.exit'))}</span><b>${h.exit_code}${h.aborted ? ' · ' + escapeHtml(t('history.aborted')) : ''}</b></div>
    <div class="kv"><span>${escapeHtml(t('history.detail.cmd'))}</span><b class="mono">${escapeHtml((h.cmd || '') + ' ' + (h.args || []).join(' '))}</b></div>
    <div class="kv"><span>${escapeHtml(t('history.detail.scanned'))}</span><b>${h.scanned}</b></div>
    <div class="kv"><span>${escapeHtml(t('history.detail.infected'))}</span><b class="${h.infected > 0 ? 'infected' : 'clean'}">${h.infected}</b></div>
    <div class="kv"><span>${escapeHtml(t('history.detail.errors'))}</span><b>${h.errors}</b></div>
  `;

  // 威胁明细：传统杀软风格的逐条信息
  const threats = h.threats || [];
  if (threats.length) {
    const ul = $('#hd-threats ul'); ul.innerHTML = '';
    threats.forEach(th => {
      const li = document.createElement('li');
      li.innerHTML = `
        <div class="th-sig"><code>${escapeHtml(th.signature || '')}</code></div>
        <div class="th-path mono">${escapeHtml(th.path || '')}</div>
        <div class="th-meta">
          ${th.size != null && th.size > 0 ? `<span>${escapeHtml(t('quarantine.size'))}: <b>${fmtBytes(th.size)}</b></span>` : ''}
          ${th.mod_time && th.mod_time !== '0001-01-01T00:00:00Z' ? `<span>${escapeHtml(t('history.detail.mtime'))}: <b>${fmtTime(th.mod_time)}</b></span>` : ''}
          ${th.action ? `<span>${escapeHtml(t('history.detail.action'))}: <b>${escapeHtml(th.action)}</b></span>` : ''}
        </div>`;
      ul.appendChild(li);
    });
    $('#hd-threats').classList.remove('hidden');
  } else {
    $('#hd-threats').classList.add('hidden');
  }

  // 原始日志
  const pre = $('#hd-log'); pre.innerHTML = '';
  if (lines.length === 0) {
    pre.textContent = t('history.detail.nolog');
  } else {
    const frag = document.createDocumentFragment();
    for (const line of lines) {
      const div = document.createElement('div');
      if (line.endsWith(' FOUND')) div.className = 'ln-found';
      else if (line.endsWith(' OK')) div.className = 'ln-ok';
      else if (line.startsWith('$ ')) div.className = 'ln-cmd';
      else if (/^(----|Scanned|Known|Engine|Infected|Data |Time:|Start Date|End Date|Total errors)/.test(line)) div.className = 'ln-summary';
      div.textContent = line;
      frag.appendChild(div);
    }
    pre.appendChild(frag);
    pre.scrollTop = 0;
  }
}

document.addEventListener('click', e => {
  if (e.target.id === 'btn-hd-close' || e.target.id === 'history-modal') {
    $('#history-modal').classList.add('hidden');
  }
});
$('#btn-hist-clear').addEventListener('click', async () => {
  if (!confirm(t('history.clear.confirm'))) return;
  try { await api.post('/api/history/clear'); loadHistory(); toast(t('history.cleared'), 'success'); }
  catch (e) { toast(t('config.save.failed', { msg: e.message }), 'error'); }
});

// =============================================================================
// 配置编辑器（表单 + 原文）
// =============================================================================
let cfgMode = 'form';   // 'form' | 'raw'
let cfgData = null;
let cfgRawCache = '';

$('#cfg-id').addEventListener('change', loadConfig);
$('#btn-cfg-mode').addEventListener('click', toggleCfgMode);
$('#btn-cfg-save').addEventListener('click', saveConfig);
$('#cfg-search').addEventListener('input', renderDirectives);
$('#cfg-only-set').addEventListener('change', renderDirectives);

function toggleCfgMode() {
  cfgMode = cfgMode === 'form' ? 'raw' : 'form';
  $('#cfg-form-panel').classList.toggle('hidden', cfgMode !== 'form');
  $('#cfg-raw-panel').classList.toggle('hidden', cfgMode !== 'raw');
  $('#btn-cfg-mode').textContent = cfgMode === 'form' ? t('config.mode.raw') : t('config.mode.form');
  loadConfig();
}

async function loadConfig() {
  const id = $('#cfg-id').value;
  if (cfgMode === 'form') {
    try {
      const r = await api.get('/api/config/directives?id=' + encodeURIComponent(id) + '&lang=' + encodeURIComponent(I18n.lang));
      cfgData = r;
      $('#cfg-path').textContent = r.path;
      $('#cfg-writable').textContent = r.writable ? t('common.yes') : t('config.writable.no');
      renderDirectives();
    } catch (e) {
      $('#cfg-path').textContent = e.message;
      $('#cfg-writable').textContent = '-';
      cfgData = { directives: [], custom: [] };
      renderDirectives();
    }
  } else {
    try {
      const r = await api.get('/api/config/raw?id=' + encodeURIComponent(id));
      $('#cfg-path').textContent = r.path;
      $('#cfg-writable').textContent = r.missing ? t('common.missing') : '-';
      $('#cfg-raw').value = r.content || '';
      cfgRawCache = r.content || '';
    } catch (e) {
      toast(t('config.load.failed', { msg: e.message }), 'error');
    }
  }
}

function renderDirectives() {
  const list = $('#cfg-list'); list.innerHTML = '';
  if (!cfgData) return;
  const q = $('#cfg-search').value.trim().toLowerCase();
  const onlySet = $('#cfg-only-set').checked;
  const all = [...(cfgData.directives || []), ...(cfgData.custom || [])];
  const filtered = all.filter(d => {
    if (q && !d.name.toLowerCase().includes(q)) return false;
    if (onlySet && !d.current_value) return false;
    return true;
  });
  $('#cfg-empty').classList.toggle('hidden', filtered.length > 0);
  const frag = document.createDocumentFragment();
  for (const d of filtered) {
    frag.appendChild(directiveRow(d));
  }
  list.appendChild(frag);
}

function directiveRow(d) {
  const row = document.createElement('div');
  row.className = 'directive' + (d.current_value ? ' set' : '');
  row.dataset.name = d.name;

  // 左：指令名 + 标签
  const name = document.createElement('div');
  name.className = 'directive-name';
  let badges = `<span class="badge-type">${d.type || 'string'}</span>`;
  if (d.current_value) badges += `<span class="badge-set">${escapeHtml(t('config.directive.set'))}</span>`;
  else if (!d.optional) badges += `<span class="badge-required">${escapeHtml(t('config.directive.required'))}</span>`;
  name.innerHTML = `${d.name}${badges}`;

  // 中：说明（chinese = 当前语言的翻译；english = .sample 原文）
  const desc = document.createElement('div');
  desc.className = 'directive-desc';
  let html = '';
  // 当前语言不是英语且有翻译时，显示翻译 + 英文原文（对照核验）
  // 当前语言是英语时，只显示英文原文（chinese 字段此时为空）
  if (d.chinese) html += `<span class="desc-zh">${escapeHtml(d.chinese)}</span>`;
  if (d.english) html += `<span class="desc-en">${escapeHtml(d.english)}</span>`;
  if (!d.chinese && !d.english) html += `<span class="desc-en">${escapeHtml(t('config.directive.nodesc'))}</span>`;
  if (d.default) html += `<span class="desc-default">${escapeHtml(t('config.directive.default'))}<code>${escapeHtml(d.default)}</code></span>`;
  desc.innerHTML = html;

  // 右：输入
  const input = document.createElement('div');
  input.className = 'directive-input';
  const ph = d.sample_value ? t('config.directive.example', { val: d.sample_value }) : (d.optional ? t('config.directive.unset') : '');
  if (d.type === 'bool') {
    const sel = document.createElement('select');
    for (const opt of [['', t('config.directive.bool.none')], ['yes', 'yes'], ['no', 'no']]) {
      const o = document.createElement('option');
      o.value = opt[0]; o.textContent = opt[1];
      if (d.current_value === opt[0]) o.selected = true;
      sel.appendChild(o);
    }
    sel.dataset.name = d.name;
    sel.classList.add('cfg-input');
    input.appendChild(sel);
  } else {
    const ie = document.createElement('input');
    ie.type = d.type === 'int' ? 'number' : 'text';
    ie.value = d.current_value || '';
    ie.placeholder = ph;
    ie.dataset.name = d.name;
    ie.classList.add('cfg-input');
    input.appendChild(ie);
  }

  row.append(name, desc, input);
  return row;
}

async function saveConfig() {
  const id = $('#cfg-id').value;
  if (cfgMode === 'raw') {
    try {
      const r = await api.post('/api/config/raw?id=' + encodeURIComponent(id), { content: $('#cfg-raw').value });
      toast(r.elevated ? t('config.save.elevated') : t('config.saved'), 'success');
    } catch (e) { toast(t('config.save.failed', { msg: e.message }), 'error'); }
    return;
  }
  const values = {};
  $$('#cfg-list .cfg-input').forEach(inp => {
    const v = inp.value.trim();
    values[inp.dataset.name] = v;
  });
  try {
    const r = await api.post('/api/config/save', { id, values });
    toast(r.elevated ? t('config.save.elevated') : t('config.saved'), 'success');
    loadConfig();
  } catch (e) {
    toast(t('config.save.failed', { msg: e.message }), 'error');
  }
}

// =============================================================================
// 语言选择器
// =============================================================================
function buildLangPicker() {
  const sel = $('#lang-select');
  if (!sel || sel.dataset.built) return;
  sel.dataset.built = '1';
  for (const l of I18n.langs) {
    const o = document.createElement('option');
    o.value = l.code; o.textContent = l.label;
    if (l.code === I18n.lang) o.selected = true;
    sel.appendChild(o);
  }
  sel.addEventListener('change', async () => {
    try {
      // 读取当前 profile / pkexec 状态，不要把这些清掉
      const cur = await api.get('/api/settings');
      await api.post('/api/settings', { profile: cur.profile, lang: sel.value });
      await I18n.load(sel.value);
      // 重新渲染所有可见视图
      loadStatus();
      if (!$('#view-config').classList.contains('hidden')) loadConfig();
      if (!$('#view-quick').classList.contains('hidden')) renderQuick();
    } catch (e) {
      toast(e.message, 'error');
    }
  });
}

// =============================================================================
// 通知中心交互
// =============================================================================
function bindNotificationCenter() {
  const bell = $('#notif-bell');
  const panel = $('#notif-panel');
  if (!bell || !panel) return;
  bell.addEventListener('click', () => {
    panel.classList.toggle('open');
    if (panel.classList.contains('open')) Notifications.markAllRead();
  });
  $('#btn-notif-close').addEventListener('click', () => panel.classList.remove('open'));
  $('#btn-notif-clear').addEventListener('click', () => Notifications.clearAll());
  document.addEventListener('click', e => {
    if (panel.classList.contains('open')
        && !panel.contains(e.target)
        && e.target !== bell && !bell.contains(e.target)) {
      panel.classList.remove('open');
    }
  });
}

// =============================================================================
// 初始化
// =============================================================================
(async () => {
  // 先拉初始 settings，决定使用哪种语言
  try {
    const settings = await api.get('/api/settings');
    await I18n.load(settings.lang || 'zh-CN');
  } catch {
    await I18n.load('zh-CN');
  }
  buildLangPicker();
  Notifications.load();
  bindNotificationCenter();
  Notifications.render();

  try {
    const s = await api.get('/api/status');
    window.__home = s.home || '/root';
    if (s.active_scan) {
      attachToScan(s.active_scan);
    }
  } catch {}
  loadStatus();

  // 全局轻量轮询：每 5 秒刷新一次状态。
  // 直接调用 loadStatus() 即可顺带更新守护进程页的 #d-status/#d-endpoint/#d-datadir，
  // 避免用户在守护进程页要手动刷新才能看到状态。
  setInterval(async () => {
    try {
      await loadStatus();
    } catch {}
  }, 5000);
})();
