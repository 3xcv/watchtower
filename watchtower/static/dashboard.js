// All server data goes into the page through textContent, never innerHTML: log lines are attacker-controlled.
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
// set sizes through the CSSOM: the CSP forbids inline style attributes
const sized = (e, prop, pct) => { e.style[prop] = `${pct}%`; return e; };
const fmt = ts => new Date(ts * 1000).toISOString().replace('T', ' ').slice(0, 19);
const SEV = ['critical', 'high', 'medium', 'low'];
let current = null;

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error((await r.json()).error || r.statusText);
  return r.json();
}

function bars(target, rows) {
  const max = Math.max(1, ...rows.map(r => r[1]));
  $(target).replaceChildren(...rows.map(([k, n]) =>
    el('div', {}, el('span', { textContent: k }), el('b', { textContent: n }), sized(el('i'), 'width', n / max * 100))));
}

async function loadSummary() {
  const s = await api('/api/summary');
  $('range').textContent = s.range[0] ? `${fmt(s.range[0])} to ${fmt(s.range[1])} UTC` : 'no data ingested';
  $('tiles').replaceChildren(
    el('div', { className: 'tile' }, el('b', { textContent: s.events.toLocaleString() }), el('small', { textContent: 'events analysed' })),
    el('div', { className: 'tile' }, el('b', { textContent: s.by_status.new || 0 }), el('small', { textContent: 'open (new) alerts' })),
    ...SEV.map(k => el('div', { className: 'tile ' + k }, el('b', { textContent: s.by_severity[k] || 0 }), el('small', { textContent: k }))));
  const max = Math.max(1, ...s.timeline.map(t => t[1]));
  $('timeline').replaceChildren(...s.timeline.map(([h, n]) =>
    sized(el('i', { title: `${fmt(h).slice(11, 16)}: ${n} alerts` }), 'height', n / max * 100)));
  const tl = s.timeline;
  $('timeline-labels').replaceChildren(el('span', { textContent: tl.length ? fmt(tl[0][0]).slice(11, 16) : '' }),
                                       el('span', { textContent: tl.length ? fmt(tl[tl.length - 1][0]).slice(11, 16) : '' }));
  bars('tactics', s.by_tactic);
  bars('entities', s.top_entities);
}

async function loadAlerts() {
  const q = new URLSearchParams({ severity: $('f-sev').value, status: $('f-status').value });
  const rows = await api('/api/alerts?' + q);
  $('alerts').replaceChildren(...rows.map(a => {
    const tr = el('tr', { tabIndex: 0 },
      el('td', { textContent: a.id }), el('td', { className: 'mono', textContent: fmt(a.ts) }),
      el('td', {}, el('span', { className: 'sev ' + a.severity, textContent: a.severity })),
      el('td', { textContent: a.title }), el('td', { className: 'mono', textContent: a.mitre }),
      el('td', { className: 'mono', textContent: a.entity || '' }), el('td', { textContent: a.host || '' }),
      el('td', { textContent: a.status.replace('_', ' ') }));
    tr.onclick = () => openAlert(a.id);
    tr.onkeydown = e => { if (e.key === 'Enter') openAlert(a.id); };
    return tr;
  }));
  if (!rows.length) $('alerts').replaceChildren(el('tr', {}, el('td', { colSpan: 8, className: 'muted', textContent: 'No alerts match.' })));
}

async function loadIncidents() {
  const rows = await api('/api/incidents');
  $('incidents').replaceChildren(...rows.map(inc => el('div', { className: 'incident' },
    el('div', { className: 'inc-head' },
      el('span', { className: 'sev ' + inc.severity, textContent: inc.severity }),
      el('b', { textContent: `#${inc.id} ${inc.title}` }),
      el('span', { className: 'muted mono', textContent: `${fmt(inc.first)} to ${fmt(inc.last).slice(11)} UTC · score ${inc.score} · ${inc.open} open` })),
    el('div', { className: 'chain' }, ...inc.tactics.map(t => el('span', { className: 'tactic', textContent: t }))),
    el('div', { className: 'muted', textContent:
      `attacker IPs: ${inc.src_ips.join(', ') || '-'} · accounts: ${inc.users.join(', ') || '-'} · hosts: ${inc.hosts.join(', ') || '-'}` }),
    el('div', { className: 'inc-alerts' }, ...inc.alerts.map(a => {
      const b = el('button', { className: 'chip', textContent: `#${a.id} ${a.title}`, title: `${a.severity} · ${a.tactic} · ${fmt(a.ts)}` });
      b.onclick = () => openAlert(a.id);
      return b;
    })))));
  if (!rows.length) $('incidents').replaceChildren(el('p', { className: 'muted', textContent: 'No incidents.' }));
}

async function openAlert(id) {
  const a = current = await api('/api/alerts/' + id);
  $('d-title').textContent = `#${a.id} ${a.title}`;
  $('d-meta').replaceChildren(`${a.severity.toUpperCase()} · ${fmt(a.ts)} UTC · ${a.tactic} · `,
    el('a', { href: `https://attack.mitre.org/techniques/${a.mitre.replace('.', '/')}/`, target: '_blank', rel: 'noopener', textContent: a.mitre }),
    ` · entity ${a.entity || '-'} · ${a.count} matching events`);
  $('d-desc').textContent = a.description;
  $('d-evidence').textContent = a.evidence.join('\n');
  $('d-note').value = a.note;
  $('d-status').value = a.status;
  $('detail').showModal();
}

$('d-save').onclick = async () => {
  await api('/api/alerts/' + current.id, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status: $('d-status').value, note: $('d-note').value }) });
  $('detail').close();
  refresh();
};
$('d-close').onclick = () => $('detail').close();
$('f-sev').onchange = $('f-status').onchange = loadAlerts;
const refresh = () => Promise.all([loadSummary(), loadIncidents(), loadAlerts()]).catch(e => console.error(e));
refresh();
setInterval(refresh, 10000);  // follow and syslog modes add alerts while the page is open
