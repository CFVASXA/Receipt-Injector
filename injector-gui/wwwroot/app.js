// ============ Receipt · XEI-Studio · 前端交互 ============

const wv = (window.chrome && window.chrome.webview) ? window.chrome.webview : null;
const post = (msg) => { if (wv) wv.postMessage(JSON.stringify(msg)); };

let procs = [];
let selectedPid = null;
let selectedDll = "";
let selectedMethod = 0;
let logCount = 0;

// ---------- 接收 C# 消息 ----------
if (wv) {
  wv.addEventListener('message', (e) => {
    let msg;
    try { msg = JSON.parse(e.data); } catch { return; }
    switch (msg.type) {
      case 'processes': onProcesses(msg.data); break;
      case 'injectResult': onInjectResult(msg.data); break;
      case 'dllPicked': onDllPicked(msg.data); break;
      case 'watchdogState': onWatchdogState(msg.data); break;
      case 'error': log(msg.data, 'err'); break;
    }
  });
}

// ---------- 日志 ----------
function log(text, level) {
  const body = document.getElementById('log-body');
  const line = document.createElement('div');
  line.className = 'log-line';
  const time = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  const cls = level === 'ok' ? 'log-ok' : level === 'err' ? 'log-err' : 'log-info';
  line.innerHTML = `<span class="log-time">${time}</span><span class="${cls}">${esc(text)}</span>`;
  body.appendChild(line);
  body.scrollTop = body.scrollHeight;
  logCount++;
  document.getElementById('log-count').textContent = logCount;
}

// ---------- 进程列表 ----------
function onProcesses(list) {
  procs = list || [];
  render();
  log(`已加载 ${procs.length} 个进程`, 'info');
}

function render() {
  const kw = document.getElementById('search').value.trim().toLowerCase();
  const body = document.getElementById('proc-body');

  const filtered = kw
    ? procs.filter(p => p.name.toLowerCase().includes(kw) || String(p.pid).includes(kw) || (p.title || '').toLowerCase().includes(kw))
    : procs;

  if (filtered.length === 0) {
    body.innerHTML = '<div class="empty">没有匹配的进程</div>';
    return;
  }

  // 限制单次渲染数量，避免卡顿（超出部分提示）
  const MAX = 500;
  const shown = filtered.slice(0, MAX);

  const frag = document.createDocumentFragment();
  for (const p of shown) {
    const item = document.createElement('div');
    item.className = 'proc-item' + (p.pid === selectedPid ? ' selected' : '');
    item.dataset.pid = p.pid;

    const archCls = p.arch === 'x64' ? 'arch-x64' : 'arch-x86';
    const letter = esc((p.name || '?').charAt(0).toUpperCase());
    item.innerHTML = `
      <span class="proc-name"><span class="proc-letter">${letter}</span><span class="name">${esc(p.name)}</span></span>
      <span class="pid">${p.pid}</span>
      <span><span class="arch-badge ${archCls}">${p.arch}</span></span>`;

    item.addEventListener('click', () => {
      selectedPid = p.pid;
      document.querySelectorAll('.proc-item').forEach(el => el.classList.remove('selected'));
      item.classList.add('selected');
      log(`已选择 ${p.name} (PID ${p.pid}, ${p.arch})`, 'info');
    });
    frag.appendChild(item);
  }
  body.innerHTML = '';
  body.appendChild(frag);

  if (filtered.length > MAX) {
    const tip = document.createElement('div');
    tip.className = 'empty';
    tip.textContent = `（已显示 ${MAX} 个，还有 ${filtered.length - MAX} 个，请搜索过滤）`;
    body.appendChild(tip);
  }
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ---------- 注入 ----------
function onInjectResult(r) {
  log(r.message, r.ok ? 'ok' : 'err');
}

function onDllPicked(path) {
  if (!path) return;
  selectedDll = path;
  document.getElementById('drop-text').textContent = path;
  log(`已选择 DLL：${path}`, 'info');
}

function doInject() {
  if (!selectedDll) { log('请先选择 DLL（点击上方拖放区）', 'err'); return; }
  if (selectedPid == null) { log('请先在列表中选择目标进程', 'err'); return; }

  const randomize = document.getElementById('opt-randomize').checked;
  const unlink = document.getElementById('opt-unlink').checked;
  const erase = document.getElementById('opt-erase').checked;

  log(`开始注入：PID ${selectedPid}，方式 ${methodName(selectedMethod)}${randomize ? '，随机化' : ''}${unlink ? '，摘链' : ''}${erase ? '，抹头' : ''}`, 'info');
  post({ type: 'inject', pid: selectedPid, dll: selectedDll, method: selectedMethod, randomize, unlink, erase });
}

function doUnload() {
  if (!selectedDll) { log('请先选择 DLL（用于匹配卸载）', 'err'); return; }
  if (selectedPid == null) { log('请先选择目标进程', 'err'); return; }
  const name = selectedDll.split(/[\\/]/).pop();
  log(`请求卸载：${name}（PID ${selectedPid}）`, 'info');
  post({ type: 'unload', pid: selectedPid, dll: name });
}

function methodName(m) {
  return ['LoadLibrary', '线程劫持', 'NtCreateThreadEx', '手动映射', 'APC 注入'][m] || 'LoadLibrary';
}

// ---------- Watchdog ----------
function onWatchdogState(s) {
  document.getElementById('opt-watchdog').checked = !!s.enabled;
  log(s.enabled ? `Watchdog 已启用，监控进程 ${s.proc}` : 'Watchdog 已停止', 'info');
}

function updateWatchdog() {
  const enable = document.getElementById('opt-watchdog').checked;
  const proc = document.getElementById('watchdog-proc').value.trim();
  if (enable && (!proc || !selectedDll)) {
    log('启用 Watchdog 需要填写进程名并选择 DLL', 'err');
    document.getElementById('opt-watchdog').checked = false;
    return;
  }
  post({
    type: 'setWatchdog', enable, proc, dll: selectedDll, method: selectedMethod,
    randomize: document.getElementById('opt-randomize').checked,
    unlink: document.getElementById('opt-unlink').checked,
    erase: document.getElementById('opt-erase').checked
  });
}

// ---------- 事件绑定 ----------
document.getElementById('search').addEventListener('input', render);
document.getElementById('btn-refresh').addEventListener('click', () => { log('正在刷新进程列表...', 'info'); post({ type: 'listProcesses' }); });
document.getElementById('btn-inject').addEventListener('click', doInject);
document.getElementById('btn-unload').addEventListener('click', doUnload);
document.getElementById('btn-min').addEventListener('click', () => post({ type: 'minimize' }));
document.getElementById('btn-close').addEventListener('click', () => post({ type: 'close' }));

// Watchdog 开关
document.getElementById('opt-watchdog').addEventListener('change', updateWatchdog);

// 注入方式选择
document.querySelectorAll('.method-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.method-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    selectedMethod = parseInt(btn.dataset.method, 10);
  });
});

// 拖放区：点击打开文件对话框（主要方式），拖放尝试
const dropZone = document.getElementById('drop-zone');
dropZone.addEventListener('click', () => post({ type: 'pickDll' }));

dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('dragover'); });
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
dropZone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropZone.classList.remove('dragover');
  const files = e.dataTransfer.files;
  if (files && files.length > 0) {
    const f = files[0];
    if (f.path) { onDllPicked(f.path); }
    else { log('无法获取拖放文件路径，请点击拖放区选择', 'err'); }
  }
});

// 标题栏拖动
document.getElementById('titlebar').addEventListener('mousedown', (e) => {
  if (e.target.closest('.win-btns')) return;
  post({ type: 'drag' });
});

// ---------- 启动 ----------
if (wv) {
  post({ type: 'listProcesses' });
  log('Receipt 已启动 · XEI-Studio', 'info');
} else {
  procs = [
    { pid: 12345, name: 'minigameapp.exe', title: '迷你世界', arch: 'x64' },
    { pid: 6789, name: 'iworldpc.exe', title: '', arch: 'x64' },
    { pid: 23456, name: 'notepad.exe', title: '无标题 - 记事本', arch: 'x64' },
    { pid: 1111, name: 'explorer.exe', title: 'Program Manager', arch: 'x64' }
  ];
  render();
  log('浏览器预览模式 · 完整功能请运行 Receipt.exe', 'info');
}
