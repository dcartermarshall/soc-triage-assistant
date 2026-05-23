// SOC Alert Triage Assistant — Core Application Logic
// Author: D'Anthony Carter-Marshall
// Frameworks: MITRE ATT&CK v15 | NIST SP 800-61 | CompTIA Security+ SY0-701

let alerts = [];
let activeAlertIdx = null;
let activeTab = 'analysis';
let triageCount = 0;

// ── Utilities ────────────────────────────────────────────────────────────────

function getSevClass(sev) {
  const map = { critical: 'sev-critical', high: 'sev-high', medium: 'sev-medium', low: 'sev-low' };
  return map[(sev || '').toLowerCase()] || 'sev-pending';
}

function getSevDotClass(sev) {
  return `status-dot-${(sev || 'pending').toLowerCase()}`;
}

function getBannerClass(sev) {
  return `banner-${(sev || 'medium').toLowerCase()}`;
}

function getSevColor(sev) {
  const map = { critical: '#ff3b3b', high: '#ff8c00', medium: '#f5c518', low: '#00c87a' };
  return map[(sev || '').toLowerCase()] || '#7a8899';
}

// ── UI Controls ───────────────────────────────────────────────────────────────

function loadSample() {
  document.getElementById('alert-input').value = getRandomSample();
}

function clearAll() {
  document.getElementById('alert-input').value = '';
}

function updateCounts() {
  const counts = { critical: 0, high: 0, medium: 0 };
  alerts.forEach(a => {
    const s = (a.result?.severity || '').toLowerCase();
    if (counts[s] !== undefined) counts[s]++;
  });
  document.getElementById('cnt-critical').textContent = counts.critical;
  document.getElementById('cnt-high').textContent = counts.high;
  document.getElementById('cnt-medium').textContent = counts.medium;
  document.getElementById('cnt-triaged').textContent = triageCount;
  document.getElementById('alert-count-badge').textContent =
    alerts.length + ' alert' + (alerts.length !== 1 ? 's' : '');
}

function renderAlertList() {
  const container = document.getElementById('alerts-list');
  if (alerts.length === 0) {
    container.innerHTML = `<div class="empty-queue">No alerts in queue. Paste a SIEM alert above or click Sample to load a demo.</div>`;
    return;
  }
  container.innerHTML = alerts.map((a, i) => {
    const title = a.result?.title || a.preview || 'Alert #' + (i + 1);
    const sev = a.result?.severity || 'Pending';
    return `<div class="alert-card ${i === activeAlertIdx ? 'active' : ''}" onclick="selectAlert(${i})">
      <div class="alert-card-top">
        <span class="alert-title">${title.substring(0, 32)}${title.length > 32 ? '…' : ''}</span>
        <span class="severity-badge ${getSevClass(sev)}">${sev}</span>
      </div>
      <div class="alert-meta">
        <span>${a.time || ''}</span>
        ${a.result ? '<span class="triaged-label">✓ Triaged</span>' : '<span class="pending-label">Pending</span>'}
      </div>
    </div>`;
  }).join('');
}

function selectAlert(idx) {
  activeAlertIdx = idx;
  renderAlertList();
  if (alerts[idx]?.result) {
    renderResult(alerts[idx]);
    document.getElementById('alert-input').value = alerts[idx].raw;
  }
  document.getElementById('active-alert-badge').textContent =
    `Alert ${idx + 1} of ${alerts.length}`;
}

function switchTab(tab, btn) {
  activeTab = tab;
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  if (activeAlertIdx !== null && alerts[activeAlertIdx]?.result) {
    renderResult(alerts[activeAlertIdx]);
  } else if (tab === 'queue') {
    renderQueueView();
  }
}

// ── Core Triage Function ──────────────────────────────────────────────────────

async function triageAlert() {
  const raw = document.getElementById('alert-input').value.trim();
  if (!raw) {
    const input = document.getElementById('alert-input');
    input.style.borderColor = 'var(--critical)';
    setTimeout(() => (input.style.borderColor = ''), 1500);
    return;
  }

  const btn = document.getElementById('triage-btn');
  btn.disabled = true;
  btn.textContent = '⏳ Analyzing...';

  const preview = raw.split('\n')[0].substring(0, 60);
  const timeStr = new Date().toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });

  const alertObj = { raw, preview, time: timeStr, result: null };
  const insertIdx = alerts.length;
  alerts.push(alertObj);
  activeAlertIdx = insertIdx;
  renderAlertList();
  showLoadingState();

  try {
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
  'Content-Type': 'application/json',
  'x-api-key': CONFIG.ANTHROPIC_API_KEY,
  'anthropic-version': '2023-06-01',
  'anthropic-dangerous-direct-browser-access': 'true'
},
      body: JSON.stringify({
        model: CONFIG.MODEL,
        max_tokens: CONFIG.MAX_TOKENS,
        system: CONFIG.SYSTEM_PROMPT,
        messages: [{ role: 'user', content: `Analyze this SIEM alert and return a JSON triage report:\n\n${raw}` }]
      })
    });

    const data = await response.json();
    const textBlock = data.content?.find(b => b.type === 'text');
    if (!textBlock) throw new Error('No response from API');

    const result = JSON.parse(textBlock.text.replace(/```json|```/g, '').trim());
    alerts[insertIdx].result = result;
    triageCount++;

  } catch (err) {
    console.error('Triage error:', err);
    alerts[insertIdx].result = {
      title: 'Analysis Error',
      severity: 'Medium',
      severityScore: 5,
      summary: `Automated analysis encountered an error: ${err.message}. Review raw alert manually.`,
      mitreTactics: ['Unknown'],
      mitreTechniques: [],
      iocs: [],
      falsePositiveLikelihood: 'Unknown',
      falsePositiveReason: 'Could not assess — manual review required.',
      correlations: [],
      investigationSteps: ['Review raw alert manually', 'Escalate to senior analyst'],
      immediateActions: ['Preserve raw alert data', 'Manual review required'],
      escalate: true,
      escalateReason: 'Automated analysis failed — manual review required'
    };
  } finally {
    updateCounts();
    renderAlertList();
    renderResult(alerts[insertIdx]);
    document.getElementById('active-alert-badge').textContent =
      `Alert ${insertIdx + 1} of ${alerts.length}`;
    btn.disabled = false;
    btn.textContent = '⚡ Triage Alert';
    document.getElementById('alert-input').value = '';
  }
}

// ── Loading State ─────────────────────────────────────────────────────────────

function showLoadingState() {
  document.getElementById('triage-content').innerHTML = `
    <div class="loading-state">
      <div class="pulse-ring"></div>
      <div class="loading-text">ANALYZING ALERT...</div>
      <div class="loading-sub">Extracting IOCs · Mapping MITRE ATT&CK · Assessing False Positives</div>
    </div>`;
}

// ── Result Rendering ──────────────────────────────────────────────────────────

function renderResult(alertObj) {
  const r = alertObj.result;
  if (!r) return;
  const content = document.getElementById('triage-content');
  switch (activeTab) {
    case 'analysis': renderAnalysisTab(content, r); break;
    case 'steps':    renderStepsTab(content, r); break;
    case 'raw':      renderRawTab(content, alertObj, r); break;
    case 'queue':    renderQueueView(); break;
  }
}

function renderAnalysisTab(content, r) {
  content.innerHTML = `
    <div class="triage-result">
      <div class="result-banner ${getBannerClass(r.severity)}">
        <div class="sev-score-circle" style="border-color:${getSevColor(r.severity)};color:${getSevColor(r.severity)}">
          <div class="score-num">${r.severityScore || '?'}</div>
          <div class="score-label">/ 10</div>
        </div>
        <div style="flex:1">
          <div class="banner-sev-label" style="color:${getSevColor(r.severity)}">${r.severity || 'Unknown'} Severity</div>
          <div class="banner-title">${r.title || 'Untitled Alert'}</div>
          <div class="banner-summary">${r.summary || ''}</div>
          ${r.escalate ? `<div class="escalate-notice">⚠ ESCALATE: ${r.escalateReason || ''}</div>` : ''}
        </div>
      </div>

      <div class="result-grid">
        <div class="result-card">
          <div class="result-card-title">
            <span class="dot" style="background:var(--accent2)"></span>MITRE ATT&CK Mapping
          </div>
          <div class="mitre-tactics">${(r.mitreTactics || []).join(' · ')}</div>
          <div class="mitre-tags">
            ${(r.mitreTechniques || []).map(t => `<span class="mitre-tag">${t}</span>`).join('')}
            ${!r.mitreTechniques?.length ? '<span class="empty-label">None mapped</span>' : ''}
          </div>
        </div>

        <div class="result-card">
          <div class="result-card-title">
            <span class="dot" style="background:var(--high)"></span>Indicators of Compromise
          </div>
          <div class="ioc-list">
            ${(r.iocs || []).slice(0, 5).map(ioc => `
              <div class="ioc-item">
                <span class="ioc-type">${ioc.type}</span>${(ioc.value || '').substring(0, 30)}
              </div>`).join('')}
            ${!r.iocs?.length ? '<span class="empty-label">No IOCs extracted</span>' : ''}
          </div>
        </div>
      </div>

      <div class="result-grid">
        <div class="result-card">
          <div class="result-card-title">
            <span class="dot" style="background:var(--medium)"></span>False Positive Analysis
          </div>
          <div class="fp-bar">
            <span class="fp-label" style="color:${r.falsePositiveLikelihood === 'Low' ? 'var(--low)' : r.falsePositiveLikelihood === 'High' ? 'var(--critical)' : 'var(--medium)'}">
              ${r.falsePositiveLikelihood || '?'} FP Risk
            </span>
          </div>
          <div class="fp-track">
            <div class="fp-fill" style="width:${r.falsePositiveLikelihood === 'Low' ? '20%' : r.falsePositiveLikelihood === 'High' ? '85%' : '55%'};background:${r.falsePositiveLikelihood === 'Low' ? 'var(--low)' : r.falsePositiveLikelihood === 'High' ? 'var(--critical)' : 'var(--medium)'}"></div>
          </div>
          <div class="fp-reason">${r.falsePositiveReason || ''}</div>
        </div>

        <div class="result-card">
          <div class="result-card-title">
            <span class="dot" style="background:var(--info)"></span>Correlations
          </div>
          ${(r.correlations || []).slice(0, 3).map(c => `
            <div class="correlation-row">
              <div class="correlation-dot" style="background:${c.confidence === 'High' ? 'var(--critical)' : c.confidence === 'Medium' ? 'var(--medium)' : 'var(--low)'}"></div>
              <div class="correlation-text">${c.observation || ''}</div>
              <div class="correlation-conf">${c.confidence || ''}</div>
            </div>`).join('')}
          ${!r.correlations?.length ? '<span class="empty-label">No correlations found</span>' : ''}
        </div>
      </div>
    </div>`;
}

function renderStepsTab(content, r) {
  content.innerHTML = `
    <div class="triage-result">
      ${r.immediateActions?.length ? `
      <div class="full-card urgent-card">
        <div class="full-card-title" style="color:var(--critical)">⚡ IMMEDIATE ACTIONS REQUIRED</div>
        <div class="steps-list">
          ${r.immediateActions.map((s, i) => `
            <div class="step-item">
              <div class="step-num urgent-num">${i + 1}</div>
              <div class="step-text">${s}</div>
            </div>`).join('')}
        </div>
      </div>` : ''}

      <div class="full-card">
        <div class="full-card-title">🔍 Investigation Playbook — NIST SP 800-61 Aligned</div>
        <div class="steps-list">
          ${(r.investigationSteps || []).map((s, i) => `
            <div class="step-item">
              <div class="step-num">${i + 1}</div>
              <div class="step-text">${s}</div>
            </div>`).join('')}
        </div>
      </div>

      <div class="context-note">
        ℹ Steps generated by Claude based on alert context and MITRE ATT&CK mapping.
        Escalation: <strong>${r.escalate ? 'Yes — ' + (r.escalateReason || '') : 'Not required'}</strong>
      </div>
    </div>`;
}

function renderRawTab(content, alertObj, r) {
  content.innerHTML = `
    <div class="triage-result">
      <div class="raw-alert-box">
        <div class="raw-label">Raw SIEM Alert</div>
        <pre class="raw-text">${alertObj.raw}</pre>
      </div>
      <div class="full-card">
        <div class="full-card-title">📊 Full AI Analysis — JSON Output</div>
        <pre class="raw-text json-output">${JSON.stringify(r, null, 2)}</pre>
      </div>
    </div>`;
}

function renderQueueView() {
  const content = document.getElementById('triage-content');
  if (alerts.length === 0) {
    content.innerHTML = `<div class="empty-state"><div class="empty-icon">📋</div><p>No alerts triaged yet.</p></div>`;
    return;
  }
  const sorted = [...alerts].sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    return (order[(a.result?.severity || '').toLowerCase()] ?? 4) -
           (order[(b.result?.severity || '').toLowerCase()] ?? 4);
  });
  content.innerHTML = `
    <div class="queue-view">
      <div class="queue-row queue-header">
        <span></span>
        <span class="queue-col-label">Alert</span>
        <span class="queue-col-label">Severity</span>
        <span class="queue-col-label">MITRE Tactic</span>
        <span class="queue-col-label">FP Risk</span>
        <span class="queue-col-label">Action</span>
      </div>
      ${sorted.map(a => {
        const sev = a.result?.severity || 'Pending';
        const fp = a.result?.falsePositiveLikelihood || '—';
        const tactic = a.result?.mitreTactics?.[0] || '—';
        const origIdx = alerts.indexOf(a);
        return `<div class="queue-row" onclick="selectAlert(${origIdx})">
          <div class="dot-indicator ${getSevDotClass(sev)}"></div>
          <div class="queue-cell ellipsis">${(a.result?.title || 'Alert').substring(0, 28)}</div>
          <div><span class="severity-badge ${getSevClass(sev)}">${sev}</span></div>
          <div class="queue-cell queue-cell-muted mono">${tactic}</div>
          <div class="queue-cell mono" style="color:${fp === 'Low' ? 'var(--low)' : fp === 'Medium' ? 'var(--medium)' : 'var(--high)'}">${fp}</div>
          <div><button class="action-btn" onclick="event.stopPropagation();selectAlert(${origIdx});switchTab('analysis',document.querySelectorAll('.tab-btn')[0])">View →</button></div>
        </div>`;
      }).join('')}
    </div>`;
}
