let eventSource = null;
let liveRecords = [];
let wafFallbackRecords = [];

const inputEl = document.getElementById('kw');
const resultsEl = document.getElementById('resultsList');
const statusEl = document.getElementById('statusText');
const countEl = document.getElementById('liveCount');
const startBtn = document.getElementById('startBtn');
const stopBtn = document.getElementById('stopBtn');
const presetChips = document.querySelectorAll('.preset-chip');

function esc(str) {
  const d = document.createElement('div');
  d.textContent = str ?? '';
  return d.innerHTML;
}

function normalizeDomain(domain) {
  return (domain || '').trim().toLowerCase().replace(/^www\./, '');
}

function deduplicateByDomain(list) {
  const map = new Map();

  for (const r of list) {
    const domKey = normalizeDomain(r.domain);
    if (!domKey) continue;
    if (!map.has(domKey)) {
      map.set(domKey, { ...r, displayDomain: domKey });
    }
  }

  return [...map.values()].sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    const aDirect = a.redirect === '-' ? 0 : 1;
    const bDirect = b.redirect === '-' ? 0 : 1;
    if (aDirect !== bDirect) return aDirect - bDirect;
    const da = parseInt((a.seen || '').replace(/-/g, '')) || 0;
    const db = parseInt((b.seen || '').replace(/-/g, '')) || 0;
    if (da !== db) return db - da;
    return a.displayDomain.localeCompare(b.displayDomain);
  });
}

function renderCards(showFallback = false) {
  const uniqueLive = deduplicateByDomain(liveRecords);
  const uniqueWaf = deduplicateByDomain(wafFallbackRecords);

  let list = uniqueLive;
  if (showFallback && list.length === 0 && uniqueWaf.length > 0) {
    list = uniqueWaf;
  }

  countEl.textContent = uniqueLive.length;

  if (list.length === 0) {
    resultsEl.innerHTML = '<div class="empty-state">Scanning active endpoints... verified domains will appear immediately.</div>';
    return;
  }

  resultsEl.innerHTML = list.map((r, idx) => {
    const num = String(idx + 1).padStart(2, '0');
    const isDirectLive = r.status === '200 LIVE';
    const statusBadge = isDirectLive
      ? '<span class="live-pill">200 LIVE</span>'
      : `<span class="waf-pill">${esc(r.status)}</span>`;

    const redirTarget = r.redirect && r.redirect !== '-' ? r.redirect.replace(/^->\s*/, '') : '';
    const redirBadge = redirTarget
      ? `<span class="redirect-pill">&rarr; ${esc(redirTarget)}</span>`
      : '';

    const summary = r.desc && r.desc !== '-'
      ? esc(r.desc)
      : (r.title && r.title !== 'No title' ? esc(r.title) : 'Active destination verified by Hawkeye.');

    const latency = r.latency_ms ? `${r.latency_ms}ms` : '-';

    return `
      <article class="domain-card">
        <span class="reticle r-tl"></span><span class="reticle r-tr"></span>
        <span class="reticle r-bl"></span><span class="reticle r-br"></span>
        <div class="card-main">
          <div class="card-left">
            <span class="card-index">${num}</span>
            <div class="card-info">
              <div class="card-header-row">
                <a class="domain-link" href="${esc(r.final_url)}" target="_blank" rel="noopener noreferrer">${esc(r.displayDomain)}</a>
                ${statusBadge}
                ${redirBadge}
              </div>
              <p class="card-desc">${summary}</p>
            </div>
          </div>
          <a class="visit-arrow" href="${esc(r.final_url)}" target="_blank" rel="noopener noreferrer">OPEN &nearr;</a>
        </div>
        <div class="telemetry-drawer">
          <div class="telemetry-inner">
            <div class="telemetry-strip">
              <span>IP: <strong>${esc(r.ip || '-')}</strong></span>
              <span>LATENCY: <strong>${esc(latency)}</strong></span>
              <span class="san-ok">SRC: ${esc(r.source || 'osint')}</span>
              <span>SEEN: <strong>${esc(r.seen || '-')}</strong></span>
            </div>
          </div>
        </div>
      </article>
    `;
  }).join('');
}

function stopScan(isFinal = false) {
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
  startBtn.disabled = false;
  stopBtn.style.display = 'none';

  if (isFinal) {
    renderCards(true);
    const uniqueLive = deduplicateByDomain(liveRecords);
    const uniqueWaf = deduplicateByDomain(wafFallbackRecords);
    const totalUnique = uniqueLive.length || uniqueWaf.length;

    statusEl.textContent = `Target lock complete — ${totalUnique} unique working URL(s).`;
    if (totalUnique === 0) {
      resultsEl.innerHTML = '<div class="empty-state">No active working URLs found for that target right now.</div>';
    }
  }
}

function startScan(rawKeyword) {
  const kw = (rawKeyword ?? inputEl.value).trim().toLowerCase();
  if (!kw) return;

  inputEl.value = kw;
  presetChips.forEach(c => c.classList.toggle('active', c.dataset.preset === kw));

  stopScan(false);
  liveRecords = [];
  wafFallbackRecords = [];
  countEl.textContent = '0';
  resultsEl.innerHTML = '<div class="empty-state">Probing live domains, SSL SANs & gateway redirects...</div>';

  startBtn.disabled = true;
  stopBtn.style.display = 'inline-block';
  statusEl.textContent = `Locking target "${kw}"...`;

  const url = `/stream?keyword=${encodeURIComponent(kw)}&mode=user`;
  eventSource = new EventSource(url);

  eventSource.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    if (msg.type === 'status') {
      statusEl.textContent = msg.message;
    } else if (msg.type === 'result') {
      const rec = msg.record;
      if (rec.status === '200 LIVE') {
        liveRecords.push(rec);
        renderCards(false);
      } else if (rec.status.includes('WAF')) {
        wafFallbackRecords.push(rec);
      }
    } else if (msg.type === 'done') {
      stopScan(true);
    } else if (msg.type === 'error') {
      statusEl.textContent = msg.message;
      stopScan(false);
    }
  };

  eventSource.onerror = () => {
    stopScan(true);
  };
}

document.getElementById('searchForm').addEventListener('submit', (e) => {
  e.preventDefault();
  startScan();
});

stopBtn.addEventListener('click', () => stopScan(true));

presetChips.forEach((chip) => {
  chip.addEventListener('click', () => startScan(chip.dataset.preset));
});

document.querySelectorAll('.mode-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.mode-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    document.body.classList.toggle('telemetry-open', btn.dataset.mode === 'telemetry');
  });
});

document.addEventListener('keydown', (e) => {
  if (e.key === '/' && document.activeElement !== inputEl) {
    e.preventDefault();
    inputEl.focus();
  }
});