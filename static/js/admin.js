let eventSource = null;
let records = [];
let currentFilter = 'all';
let checkedCount = 0;
let deadCount = 0;
let autoScroll = true;

const inputEl = document.getElementById('kw');

function esc(str) {
  const d = document.createElement('div');
  d.textContent = str ?? '';
  return d.innerHTML;
}

function appendLog(level, time, tag, message) {
  const box = document.getElementById('telemetryLog');
  const line = document.createElement('div');
  line.className = `log-line log-${level || 'info'}`;
  line.textContent = `[${time}] [${tag}] ${message}`;
  box.appendChild(line);
  if (autoScroll) {
    box.scrollTop = box.scrollHeight;
  }
}

function badgeClass(status) {
  if (status === '200 LIVE') return 'b-live';
  if (status.startsWith('200')) return 'b-parked';
  if (status.includes('WAF') || status.startsWith('HTTP')) return 'b-waf';
  return 'b-dead';
}

function matchesFilter(r) {
  if (currentFilter === 'all') return true;
  if (currentFilter === 'live') return r.status === '200 LIVE';
  if (currentFilter === 'waf') return (r.status.startsWith('200') && r.status !== '200 LIVE') || r.status.includes('WAF') || r.status.startsWith('HTTP');
  if (currentFilter === 'blocked') return r.status === 'TIMEOUT/BLOCKED';
  return true;
}

function updateCounters() {
  document.getElementById('cChecked').textContent = checkedCount;
  document.getElementById('cDead').textContent = deadCount;
  document.getElementById('cLive').textContent = records.filter(r => r.status === '200 LIVE').length;
  document.getElementById('cOther').textContent = records.filter(r => (r.status.startsWith('200') && r.status !== '200 LIVE') || r.status.includes('WAF') || r.status.startsWith('HTTP')).length;
  document.getElementById('cBlocked').textContent = records.filter(r => r.status === 'TIMEOUT/BLOCKED').length;
}

function renderTable() {
  const tbody = document.getElementById('tbody');
  const filtered = records.filter(matchesFilter);
  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:36px;color:var(--muted)">No matching targets in this filter view yet...</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.map((r, i) => {
    const redirHtml = r.redirect !== '-'
      ? `<div style="font-family:var(--font-mono);font-size:11px;color:var(--orange-light);margin-top:3px">${esc(r.redirect)}</div>`
      : '';
    const latText = r.latency_ms ? `${r.latency_ms} ms` : '-';
    return `
      <tr>
        <td style="font-family:var(--font-mono);color:var(--orange);font-weight:600">${String(i + 1).padStart(2, '0')}</td>
        <td>
          <a class="admin-dom-link" href="${esc(r.final_url)}" target="_blank" rel="noopener noreferrer">${esc(r.domain)}</a>
          ${redirHtml}
        </td>
        <td><span class="badge ${badgeClass(r.status)}">${esc(r.status)}</span></td>
        <td style="font-family:var(--font-mono);font-size:12px">
          <div style="color:#ffffff">${esc(r.ip)}</div>
          <div style="color:var(--muted);font-size:11px">${esc(latText)}</div>
        </td>
        <td style="font-family:var(--font-mono);font-size:11.5px">
          <div style="color:#ffffff">${esc(r.seen)}</div>
          <div style="color:var(--muted)">${esc(r.source)}</div>
        </td>
        <td>
          <div style="font-weight:600;color:#ffffff">${esc(r.title)}</div>
          <div style="font-size:12px;color:var(--muted);margin-top:2px">${esc(r.desc)}</div>
          <div class="diag-line">Diag: ${esc(r.error_detail)}</div>
        </td>
      </tr>
    `;
  }).join('');
}

function sortAndRender() {
  records.sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    const da = parseInt(a.seen.replace(/-/g, '')) || 0;
    const db = parseInt(b.seen.replace(/-/g, '')) || 0;
    if (da !== db) return db - da;
    return a.domain.localeCompare(b.domain);
  });
  renderTable();
}

function stopScan(shouldSort = true) {
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
  document.getElementById('startBtn').disabled = false;
  document.getElementById('stopBtn').style.display = 'none';
  if (shouldSort && records.length > 0) {
    sortAndRender();
  }
}

function startScan() {
  const kw = inputEl.value.trim().toLowerCase();
  const verify = document.getElementById('verify').value.trim().toLowerCase();
  if (!kw) return;

  stopScan(false);
  records = [];
  checkedCount = 0;
  deadCount = 0;
  updateCounters();

  const fpPill = document.getElementById('fpPill');
  fpPill.style.display = 'none';
  document.getElementById('telemetryLog').innerHTML = '';
  document.getElementById('tbody').innerHTML = '<tr><td colspan="6" style="text-align:center;padding:36px;color:var(--muted)">Running OSINT &amp; live probe stream...</td></tr>';

  document.getElementById('startBtn').disabled = true;
  document.getElementById('stopBtn').style.display = 'inline-block';
  document.getElementById('statusText').textContent = `Initializing Red Pill stream for "${kw}"...`;

  const url = `/stream?keyword=${encodeURIComponent(kw)}&verify=${encodeURIComponent(verify)}&mode=admin`;
  eventSource = new EventSource(url);

  eventSource.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    if (msg.type === 'log') {
      appendLog(msg.level, msg.time, msg.tag, msg.message);
    } else if (msg.type === 'status') {
      document.getElementById('statusText').textContent = msg.message;
    } else if (msg.type === 'fingerprint') {
      fpPill.textContent = msg.message;
      fpPill.style.display = 'inline-block';
    } else if (msg.type === 'progress') {
      checkedCount = msg.checked;
      deadCount = msg.dead || deadCount;
      updateCounters();
    } else if (msg.type === 'result') {
      checkedCount = msg.checked;
      deadCount = msg.dead || deadCount;
      records.push(msg.record);
      updateCounters();
      renderTable();
    } else if (msg.type === 'done') {
      checkedCount = msg.checked;
      deadCount = msg.dead || deadCount;
      updateCounters();
      document.getElementById('statusText').textContent = msg.message;
      stopScan(true);
    } else if (msg.type === 'error') {
      appendLog('error', '--:--:--', 'ERROR', msg.message);
      document.getElementById('statusText').textContent = msg.message;
      stopScan(false);
    }
  };

  eventSource.onerror = () => {
    document.getElementById('statusText').textContent = 'Stream closed.';
    stopScan(true);
  };
}

document.getElementById('searchForm').addEventListener('submit', (e) => {
  e.preventDefault();
  startScan();
});

document.getElementById('stopBtn').addEventListener('click', () => stopScan(true));
document.getElementById('clearLogBtn').addEventListener('click', () => {
  document.getElementById('telemetryLog').innerHTML = '';
});
document.getElementById('autoScrollBtn').addEventListener('click', (e) => {
  autoScroll = !autoScroll;
  e.target.textContent = `AUTO-SCROLL: ${autoScroll ? 'ON' : 'OFF'}`;
  e.target.classList.toggle('active', autoScroll);
});

document.querySelectorAll('.filter-chip[data-filter]').forEach((btn) => {
  btn.addEventListener('click', () => {
    currentFilter = btn.dataset.filter;
    document.querySelectorAll('.filter-chip[data-filter]').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    renderTable();
  });
});

document.addEventListener('keydown', (e) => {
  if (e.key === '/' && document.activeElement !== inputEl) {
    e.preventDefault();
    inputEl.focus();
  }
});