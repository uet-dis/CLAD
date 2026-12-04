// CLAD demo controller: polls the ONAP-Tools backend (nginx proxies /api).

const API = '';
const POLL_MS = 1500;
const SCENARIO_DURATION = 60_000;

let scenarioStart = null;
let scenarioActive = false;

// Pipeline stage reached at each point of the scenario (index into #pipeline li)
const SCENARIO_STEPS = [
  { at:      0, stage: 0, text: 'Attack pod starts sending traffic' },
  { at:  5_000, stage: 1, text: 'DCAE VES Collector receives telemetry' },
  { at: 10_000, stage: 2, text: 'DCAE Analytics classifies flow features' },
  { at: 15_000, stage: 3, text: 'Policy maps class to mitigation tier' },
  { at: 20_000, stage: 4, text: 'MultiCloud K8s instantiates the CNF' },
  { at: 30_000, stage: 5, text: 'CNF active, attack is being mitigated' },
  { at: 60_000, stage: 5, text: 'Scenario complete' },
];

const CLASS_MAP = [
  { name: 'BENIGN',  tier: 0, action: 'Monitor' },
  { name: 'Syn',     tier: 3, action: 'cnf-scrubber' },
  { name: 'UDP',     tier: 3, action: 'cnf-scrubber' },
  { name: 'LDAP',    tier: 3, action: 'cnf-scrubber' },
  { name: 'MSSQL',   tier: 3, action: 'cnf-scrubber' },
  { name: 'NetBIOS', tier: 3, action: 'cnf-scrubber' },
  { name: 'Portmap', tier: 3, action: 'cnf-scrubber' },
  { name: 'UDPLag',  tier: 4, action: 'cnf-blackhole' },
];

const EVENT_KINDS = {
  ai_event:           { cls: 'ai',       label: 'Detection' },
  dispatch_skip:      { cls: 'policy',   label: 'Policy skip' },
  helm_install:       { cls: 'dispatch', label: 'Helm install' },
  helm_error:         { cls: 'error',    label: 'Deploy error' },
  multicloud_install: { cls: 'mc',       label: 'MultiCloud' },
  pod_ready:          { cls: 'cnf',      label: 'CNF ready' },
};

// ── DOM helpers ─────────────────────────────────────────────────────────────
const $ = s => document.querySelector(s);
const $$ = s => document.querySelectorAll(s);
const setBind = (k, v) => $$(`[data-bind="${k}"]`).forEach(el => el.textContent = v);
const setBindHTML = (k, h) => $$(`[data-bind="${k}"]`).forEach(el => el.innerHTML = h);
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const tierBadge = t => `<span class="tier tier-${t}">Tier ${t}</span>`;

// ── Scenario ────────────────────────────────────────────────────────────────
$('#btn-launch').addEventListener('click', launchScenario);
$('#btn-reset').addEventListener('click', resetUI);

function setScenarioState(text, kind) {
  const el = $('#scenario-state');
  el.className = `pill pill-${kind}`;
  el.querySelector('.pill-text').textContent = text;
}

function setStage(idx) {
  $$('#pipeline li').forEach((li, i) => li.classList.toggle('on', idx >= 0 && i <= idx));
}

// Attack class chosen in the UI -> hping3 profile run from the attacker Job on edge k3s.
// Detection is NOT injected: the label shown comes from the XGBoost model in DCAE Analytics.
const ATTACK_TYPE = { Syn: 'syn_flood', UDP: 'udp_flood', LDAP: 'ldap_reflection' };

async function launchScenario() {
  const cls = $('#attack-class').value;
  const type = ATTACK_TYPE[cls];
  scenarioStart = Date.now();
  scenarioActive = true;
  setScenarioState(`Running · ${cls}`, 'running');
  $('#btn-launch').disabled = true;

  try {
    const r = await fetch(`${API}/api/attack/launch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type, duration_s: 30 }),
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.detail || `HTTP ${r.status}`);
    addEvent('attack', 'Attack', `hping3 <span class="mono">${esc(type)}</span> for 30 s, job <span class="mono">${esc(d.job_id)}</span>`);
  } catch (e) {
    addEvent('error', 'Error', `Launch failed: ${esc(e.message)}`);
    finishScenario();
    return;
  }
  setTimeout(() => { if (scenarioActive) finishScenario(); }, SCENARIO_DURATION);
}

function finishScenario() {
  scenarioActive = false;
  setScenarioState('Completed', 'done');
  $('#btn-launch').disabled = false;
}

function resetUI() {
  scenarioActive = false;
  scenarioStart = null;
  setScenarioState('Idle', 'idle');
  setStage(-1);
  $('#timeline-bar').style.width = '0%';
  $('#timeline-current').textContent = 'Waiting for launch';
  $('#btn-launch').disabled = false;
  $('#event-stream').innerHTML = '<div class="empty">Log cleared. Launch a scenario to start.</div>';
}

function updateScenarioTimeline() {
  if (!scenarioStart) return;
  const elapsed = Math.min(Date.now() - scenarioStart, SCENARIO_DURATION);
  $('#timeline-bar').style.width = `${(elapsed / SCENARIO_DURATION) * 100}%`;
  const cur = SCENARIO_STEPS.filter(s => s.at <= elapsed).slice(-1)[0];
  if (cur) {
    $('#timeline-current').textContent = `t = ${Math.floor(elapsed / 1000)} s · ${cur.text}`;
    setStage(cur.stage);
  }
}

// ── Detection table ─────────────────────────────────────────────────────────
function buildClassTable() {
  $('#class-grid').innerHTML = CLASS_MAP.map(c => `
    <tr data-class="${c.name}">
      <td class="c-name">${c.name}</td>
      <td><div class="prob"><div class="pt"><div class="pf"></div></div><span class="pv">—</span></div></td>
      <td>${tierBadge(c.tier)}</td>
      <td class="act mono">${c.action}</td>
    </tr>`).join('');
}
buildClassTable();

function updateDetection(pred) {
  const probs = pred?.class_probs || {};
  $$('#class-grid tr').forEach(tr => {
    const name = tr.dataset.class;
    const p = probs[name];
    tr.classList.toggle('active', pred?.predicted_class === name);
    tr.querySelector('.pf').style.width = p != null ? `${(p * 100).toFixed(1)}%` : '0%';
    tr.querySelector('.pv').textContent = p != null ? p.toFixed(3) : '—';
  });
}

// ── Backend polling ─────────────────────────────────────────────────────────
const getJSON = url => fetch(`${API}${url}`).then(r => r.json());

async function pollOnce() {
  try {
    const [aiInfo, polInfo, disp, aiRec, cnf, tl] = await Promise.all([
      getJSON('/api/ml/subscriber/info'),
      getJSON('/api/closed-loop/policy/info'),
      getJSON('/api/closed-loop/dispatcher/info'),
      getJSON('/api/ml/predictions/recent?n=1'),
      getJSON('/api/closed-loop/cnf/instances'),
      getJSON('/api/closed-loop/timeline?n=10'),
    ]);

    const fmt = n => (n ?? 0).toLocaleString('en-US');
    setBind('stat-ai', fmt(aiInfo.n_received));
    setBind('stat-policy', fmt(polInfo.n_received));
    setBind('stat-disp', fmt(disp.n_dispatched));
    setBind('install-mode', disp.install_mode ? `${disp.install_mode} → ${disp.cloud_region}` : '—');

    const pred = aiRec?.predictions?.[0];
    if (pred) {
      setBindHTML('latest-class', `<span class="cls-${esc(pred.predicted_class)}">${esc(pred.predicted_class)}</span>`);
      setBind('latest-conf', `${(pred.confidence * 100).toFixed(1)}%`);
      setBind('latest-ms', pred.inference_ms != null ? `${pred.inference_ms.toFixed(0)} ms` : '—');
    }
    updateDetection(pred);

    const pods = cnf?.pods || [];
    setBind('cnf-count', pods.length);
    setBindHTML('cnf-list', pods.length === 0
      ? '<div class="cnf-empty">No mitigation CNF running. Launch a scenario to trigger one.</div>'
      : pods.map(p => {
          const pc = p.labels?.['pad-onap/predicted-class'];
          const tier = p.labels?.['pad-onap/tier'];
          const rel = p.labels?.['pad-onap/cnf'] === 'scrubber' ? 'cnf-scrubber' : 'cnf-blackhole';
          return `
            <div class="cnf-pod ${p.ready ? 'ready' : ''}">
              <span class="state">${p.ready ? 'Ready' : 'Pending'}</span>
              <span class="pod-name" title="${esc(p.name)}">${esc(p.name)}</span>
              <span class="meta">node ${esc(p.node)}</span>
              ${pc ? `<span><b class="cls-${esc(pc)} mono">${esc(pc)}</b> ${tier ? tierBadge(esc(tier)) : ''}</span>` : '<span></span>'}
              <button class="uninst" onclick="uninstallCNF('${rel}')">Remove</button>
            </div>`;
        }).join(''));

    syncEventStream(tl?.events || []);
  } catch (e) {
    console.warn('poll error', e);
  }
}

const seenEvents = new Set();
function syncEventStream(events) {
  [...events].reverse().forEach(e => {
    const key = `${e.ts}|${e.kind}|${e.detail || ''}`.slice(0, 200);
    if (seenEvents.has(key)) return;
    seenEvents.add(key);
    if (seenEvents.size > 300) [...seenEvents].slice(0, 150).forEach(k => seenEvents.delete(k));

    const m = EVENT_KINDS[e.kind] || { cls: 'ai', label: e.kind };
    const parts = [];
    if (e.predicted_class) parts.push(`<b class="cls-${esc(e.predicted_class)} mono">${esc(e.predicted_class)}</b>`);
    if (e.tier > 0) parts.push(tierBadge(e.tier));
    if (e.cnf_profile) parts.push(`<span class="mono">→ ${esc(e.cnf_profile)}</span>`);
    const detail = e.detail ? `<div class="evt-detail">${esc(e.detail).slice(0, 140)}</div>` : '';
    addEventNode(m.cls, (e.ts || '').slice(11, 19), m.label, parts.join(' ') + detail);
  });
}

function addEvent(cls, label, html) {
  addEventNode(cls, new Date().toISOString().slice(11, 19), label, html);
}
function addEventNode(cls, ts, label, html) {
  const el = document.createElement('div');
  el.className = `evt evt-${cls}`;
  el.innerHTML = `<span class="evt-ts">${ts}</span><span class="evt-kind">${esc(label)}</span><span class="evt-body">${html}</span>`;
  const stream = $('#event-stream');
  stream.querySelector('.empty')?.remove();
  stream.insertBefore(el, stream.firstChild);
  while (stream.children.length > 60) stream.removeChild(stream.lastChild);
}

async function uninstallCNF(rel) {
  if (!confirm(`Remove ${rel}?`)) return;
  try {
    await fetch(`${API}/api/closed-loop/cnf/${rel}`, { method: 'DELETE' });
    addEvent('cnf', 'CNF removed', `<span class="mono">${rel}</span>, auto re-install paused 300 s`);
  } catch (e) {
    addEvent('error', 'Error', `Remove failed: ${esc(e.message)}`);
  }
}
window.uninstallCNF = uninstallCNF;

setInterval(updateScenarioTimeline, 200);
setInterval(pollOnce, POLL_MS);
pollOnce();
