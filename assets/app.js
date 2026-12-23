// CloudWatchman static UI. All rendering uses textContent / DOM node
// creation — pasted log data is untrusted and is never injected as HTML.
import { analyzeEvents, DETECTION_CATALOG, allSyntheticEvents, DEMO_EXPECTED_REGIONS } from '../src/index.js';

const inputEl = document.getElementById('input');
const regionsEl = document.getElementById('expected-regions');
const statusEl = document.getElementById('status');
const resultsEl = document.getElementById('results');
const summaryEl = document.getElementById('summary');
const findingsEl = document.getElementById('findings');
const filterEl = document.getElementById('severity-filter');
const catalogBody = document.getElementById('catalog-body');

let lastFindings = [];

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function renderCatalog() {
  for (const d of DETECTION_CATALOG) {
    const row = document.createElement('tr');
    row.append(
      el('td', null, d.id),
      el('td', null, d.title),
      el('td', null, d.severity),
      el('td', null, `${d.mitre.id} — ${d.mitre.name}`),
    );
    catalogBody.append(row);
  }
}

function renderSummary(result) {
  summaryEl.replaceChildren();
  const cards = [
    ['Events analysed', String(result.eventsAnalyzed)],
    ['Findings', String(result.summary.totalFindings)],
    ['Critical', String(result.summary.bySeverity.critical)],
    ['High', String(result.summary.bySeverity.high)],
    ['Medium', String(result.summary.bySeverity.medium)],
    ['Providers', Object.entries(result.providers).map(([p, n]) => `${p}: ${n}`).join(' · ') || 'none'],
  ];
  for (const [label, value] of cards) {
    const card = el('div', 'summary-card');
    card.append(el('span', 'summary-value', value), el('span', 'summary-label', label));
    summaryEl.append(card);
  }
}

function metaLine(f) {
  const parts = [
    `Provider: ${f.provider}`,
    f.time ? `Time: ${f.time}` : null,
    f.actor ? `Actor: ${f.actor}` : null,
    f.region ? `Region: ${f.region}` : null,
    f.sourceIp ? `Source IP: ${f.sourceIp}` : null,
    f.resource ? `Resource: ${f.resource}` : null,
  ].filter(Boolean);
  return parts.join(' · ');
}

function renderFindings() {
  findingsEl.replaceChildren();
  const filter = filterEl.value;
  const visible = lastFindings.filter((f) => filter === 'all' || f.severity === filter);
  if (!visible.length) {
    findingsEl.append(el('p', 'hint', lastFindings.length
      ? 'No findings at this severity.'
      : 'No findings. That means none of the seven detections matched — not that the account is guaranteed clean.'));
    return;
  }
  for (const f of visible) {
    const card = el('article', `finding severity-${f.severity}`);
    const head = el('div', 'finding-head');
    head.append(
      el('span', `badge badge-${f.severity}`, f.severity.toUpperCase()),
      el('h3', null, `${f.detectionId} — ${f.title}`),
    );
    card.append(head);
    card.append(el('p', 'finding-meta', metaLine(f)));
    card.append(el('p', null, f.summary));
    card.append(el('p', 'finding-meta', `MITRE ATT&CK: ${f.mitre.id} ${f.mitre.name} (${f.mitre.tactic})`));

    const evidenceTitle = el('h4', null, 'Evidence');
    const evidence = el('pre', 'evidence', JSON.stringify(f.evidence, null, 2));
    card.append(evidenceTitle, evidence);

    card.append(el('h4', null, 'Response playbook'));
    const list = document.createElement('ol');
    for (const step of f.playbook) list.append(el('li', null, step));
    card.append(list);
    findingsEl.append(card);
  }
}

function analyse() {
  const text = inputEl.value.trim();
  if (!text) {
    statusEl.textContent = 'Paste audit-log JSON first, or load the synthetic sample.';
    return;
  }
  const expectedRegions = regionsEl.value.split(',').map((r) => r.trim()).filter(Boolean);
  try {
    const result = analyzeEvents(text, expectedRegions.length ? { expectedRegions } : {});
    lastFindings = result.findings;
    renderSummary(result);
    renderFindings();
    resultsEl.hidden = false;
    statusEl.textContent =
      `Analysed ${result.eventsAnalyzed} event(s): ${result.summary.totalFindings} finding(s)` +
      (result.invalidEvents ? `, ${result.invalidEvents} invalid entr${result.invalidEvents === 1 ? 'y' : 'ies'} skipped.` : '.');
  } catch (err) {
    resultsEl.hidden = true;
    statusEl.textContent = `Could not analyse input: ${err.message}`;
  }
}

document.getElementById('analyse').addEventListener('click', analyse);
document.getElementById('load-sample').addEventListener('click', () => {
  inputEl.value = JSON.stringify(allSyntheticEvents, null, 2);
  regionsEl.value = DEMO_EXPECTED_REGIONS.join(', ');
  statusEl.textContent = 'Synthetic sample loaded (invented data, mixed AWS/Azure/GCP shapes). Press Analyse.';
});
document.getElementById('clear').addEventListener('click', () => {
  inputEl.value = '';
  regionsEl.value = '';
  lastFindings = [];
  resultsEl.hidden = true;
  statusEl.textContent = '';
});
filterEl.addEventListener('change', renderFindings);

renderCatalog();
