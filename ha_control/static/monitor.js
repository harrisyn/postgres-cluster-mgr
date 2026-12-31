/* ==========================================================================
   HA Control — the Monitoring page

   What is wrong now, how each server is doing, one large graph over time
   with a small one per measurement to choose from, what is being watched,
   and the last alerts. The graphs come from /api/monitor/trends, which only
   reads what was recorded.
   ========================================================================== */
'use strict';

const MON_RANGES = [['1h', 'Last hour'], ['6h', '6 hours'], ['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days']];
/* Checked for colour blindness, in this order. A server keeps its colour. */
const MON_COLORS = ['#5f5cff', '#0095a3', '#e8590c', '#c2367f', '#8a6d00'];

const monNum = (v) => (v >= 10000 ? `${Number((v / 1000).toFixed(1))}k` : v >= 100 ? String(Math.round(v)) : String(Number(v.toFixed(v >= 10 ? 1 : 2))));
const monPct = (v) => `${v >= 99.95 || v < 0.05 ? Math.round(v) : v.toFixed(1)}%`;
const monBytes = (v) => bytes(Math.round(v));
const monCount = (v) => String(Math.round(v));
function monSecs(v) {
  if (v < 1) return v < 0.001 ? '0 s' : `${Math.round(v * 1000)} ms`;
  if (v < 120) return `${Number(v.toFixed(1))} s`;
  return v < 7200 ? `${Math.round(v / 60)} min` : `${Number((v / 3600).toFixed(1))} h`;
}

/* pick: the average of a stretch of time, or its highest value where a short
   spike is what matters. moving: a server where it never moves is left out. */
const MON_METRICS = {
  tps: { label: 'Transactions per second', pick: 'avg', format: monNum, says: 'How much work each server is asked to do. A sudden drop often means that applications cannot reach the database.' },
  connections: { label: 'Connections', pick: 'max', format: monCount, says: 'Sessions open on each server. When the limit is reached, new ones are refused.' },
  cpu: { label: 'Processor use', pick: 'avg', format: monPct, top: 100, says: 'How busy the processors are. Above 80% for long, queries start to wait for each other.' },
  memory: { label: 'Memory use', pick: 'avg', format: monPct, top: 100, says: 'Memory in use by everything on the server. What the system can hand back at once is not counted.' },
  disk: { label: 'Disk use', pick: 'max', format: monPct, top: 100, says: 'How full the server\'s main disk is. PostgreSQL stops when a disk is full.' },
  lag: { label: 'Replication lag', pick: 'max', format: monBytes, bytes: true, says: 'Changes that a replica has not applied yet. This is what a failover could lose.' },
  longest: { label: 'Longest running query', pick: 'max', format: monSecs, says: 'The query that had been running longest at that moment.', more: ['#/performance/running', 'See what runs now'] },
  waiting: { label: 'Waiting for a lock', pick: 'max', format: monCount, says: 'Sessions held up because another one is changing the same rows.', more: ['#/performance/running', 'See who blocks whom'] },
  hit: { label: 'Read from memory', pick: 'avg', format: monPct, top: 100, says: 'How often data was already in memory. Well below 95% for long, more memory or an index may help.', more: ['#/performance/improve', 'See what to improve'] },
  changed: { label: 'Rows changed per second', pick: 'avg', format: monNum, moving: true, says: 'Rows added, updated and deleted. Only the primary takes changes.' },
  size: { label: 'Size of the databases', pick: 'max', format: monBytes, bytes: true, primary: true, says: 'All databases together, on the primary.', more: ['#/performance/tables', 'See the largest tables'] },
};

function monRead(key, or) { try { return localStorage.getItem(`ha.mon.${key}`) || or; } catch (e) { return or; } }
function monKeep(key, v) { try { localStorage.setItem(`ha.mon.${key}`, v); } catch (e) { /* private window */ } }

const mon = { trends: null, error: null, range: monRead('range', '1h'), span: null, metric: monRead('metric', 'tps'), seq: 0, busy: false, past: null };
if (!MON_RANGES.some(([k]) => k === mon.range)) mon.range = '1h';
if (!MON_METRICS[mon.metric]) mon.metric = 'tps';

/* -- loading --------------------------------------------------------------- */

async function loadMonitor() {
  try {
    const first = !state.monitor.data;
    state.monitor.data = await api('/api/monitor');
    renderMonitor();
    if (first && mon.trends) renderTrends();    // which server is the primary, and the limits
    setBadge('monitoring', (state.monitor.data.firing || []).length);
    if (state.status) renderStats(state.status);
  } catch (err) {
    if (err.status !== 401) { state.monitor.data = null; renderMonitor(); }
  }
}

async function loadTrends() {
  if (currentPage() !== 'monitoring' || !state.user) return;
  const seq = ++mon.seq;
  const q = mon.span ? `from=${mon.span[0]}&to=${mon.span[1]}` : `range=${mon.range}`;
  let got = null, error = null;
  try { got = await api(`/api/monitor/trends?${q}`); } catch (err) { error = err.message; }
  if (seq !== mon.seq) return;            // another period was chosen since
  mon.busy = false;
  if (got || !mon.trends) mon.trends = got;
  mon.error = error;
  renderMonServers();
  renderTrends();
}

async function loadPastAlerts() {
  if (currentPage() !== 'monitoring' || !state.user) return;
  try { mon.past = (await api('/api/activity?kind=alerts&size=10&page=1')).entries; } catch (err) { return; }
  renderPastAlerts();
}

/* Redrawing under a pointer that is reading or dragging loses the place. */
function monQuiet() {
  const box = $('#monitor-main');
  return !!box && (box.matches(':hover') || box.contains(document.activeElement));
}

function monPut(id, html) {
  const box = $(id);
  if (!box || box.dataset.drawn === html) return;
  box.dataset.drawn = html;
  box.innerHTML = html;
}

/* -- now ------------------------------------------------------------------- */

const MON_FIX = [
  [/^(disk):/, '#/performance/tables', 'See the largest tables'],
  [/^connections:/, '#/performance/running', 'See what runs now'],
  [/^(split-brain|primary-down)/, '#/replication/switch', 'Open Replication'],
  [/^(lag|not-streaming|slot-|sync-off)/, '#/replication', 'Open Replication'],
  [/^node-down:/, '#/servers', 'Look at the server'],
  [/^copy:/, '#/replication/copies', 'Open Read copies'],
  [/^cert:/, '#/credentials', 'Open Credentials'],
  [/^backup-/, '#/backups', 'Open Backups'],
  [/^eol/, '#/upgrades', 'Open Upgrades'],
];

function renderMonitor() {
  const d = state.monitor.data;
  if (!$('#monitor-body')) return;
  const on = !!(d && d.enabled);
  $('#panel-trends').hidden = !!d && !on;
  if (!d) { monPut('#monitor-body', '<div class="skeleton" style="height:28px"></div>'); return; }
  if (!on) {
    monPut('#monitor-body', '<p class="hint" style="margin:0">Monitoring is turned off. Set how often to sample under <a href="#/settings/monitoring">Settings</a>.</p>');
    monPut('#monitor-checks', '<p class="hint" style="margin:0">Nothing, while monitoring is off.</p>');
    renderMonServers();
    return;
  }
  const last = d.last_sample;
  $('#monitor-note').textContent = last ? `Checked every ${d.interval} seconds, last ${ago(last.at)}` : 'Waiting for the first check';
  $('#btn-monitor-test').hidden = !(d.webhook || d.email) || !!state.readOnly;
  const firing = (d.firing || []).map((e) => {
    const bad = e.alert.severity === 'critical';
    const fix = MON_FIX.find(([re]) => re.test(e.alert.id));
    return `
    <div class="notice notice--${bad ? 'blocked' : 'warning'}">
      <div class="notice__icon">${bad ? '✕' : '!'}</div>
      <div class="notice__body"><div class="notice__row"><div>
        <h3 class="notice__title">${esc(e.alert.title)}</h3>
        <p class="notice__detail">${esc(e.alert.detail)}</p>
        <div class="notice__meta">
          <span class="chip ${bad ? 'chip--bad' : 'chip--warn'}"><i class="chip__dot"></i>${esc(e.alert.severity)}</span>
          <span class="chip">since ${esc(ago(e.since))}</span>
        </div></div>
        ${fix ? `<div class="notice__go"><a class="btn btn--secondary btn--sm" href="${fix[1]}">${esc(fix[2])}</a></div>` : ''}
      </div></div>
    </div>`;
  }).join('');
  const sent = d.webhook || d.email
    ? `New alerts are sent to ${[d.email && 'your email', d.webhook && 'the webhook'].filter(Boolean).join(' and ')}.`
    : 'Alerts only show here so far. <a href="#/settings/monitoring">Add an email address</a> to be told.';
  monPut('#monitor-body', `
    ${d.error ? `<p class="hint mon__error">${esc(d.error)}</p>` : ''}
    ${firing ? `<div class="notices">${firing}</div><p class="hint">${sent}</p>`
    : last ? `<p class="allclear"><span class="chip chip--ok"><i class="chip__dot"></i>all clear</span> <span>Nothing is wrong right now. ${sent}</span></p>` : '<p class="hint" style="margin:0">The first check is on its way.</p>'}`);
  renderMonServers();
  renderMonChecks(d);
}

function monMeter(label, pct, words, warn, crit) {
  const tone = pct === null ? '' : pct >= crit ? ' is-bad' : pct >= warn ? ' is-warn' : '';
  return `<div class="mon__meter${tone}"><span>${esc(label)}</span><b>${esc(words)}</b><span class="meter"><i style="width:${pct === null ? 0 : Math.min(100, Math.max(pct > 0 ? 1.5 : 0, pct))}%"></i></span></div>`;
}

function renderMonServers() {
  const d = state.monitor.data, last = d && d.enabled ? d.last_sample : null, t = mon.trends;
  if (!last) { monPut('#monitor-servers', ''); return; }
  const th = d.thresholds;
  monPut('#monitor-servers', Object.entries(last.nodes).map(([name, n]) => {
    const now = (t && t.now[name]) || {}, f = (t && t.facts[name]) || {}, rep = last.replication[name];
    const has = (k) => now[k] !== undefined;
    const role = !n.reachable ? ['bad', 'does not answer'] : n.writable ? ['primary', 'primary'] : ['ok', 'replica'];
    const disk = has('disk') ? now.disk : typeof last.disk[name] === 'number' ? last.disk[name] : null;
    const major = n.version_num ? Math.floor(n.version_num / 10000) : null;
    const line = !n.reachable ? 'PostgreSQL does not answer'
      : [major && `PostgreSQL ${major}`, f.cores && `${f.cores} core${f.cores === 1 ? '' : 's'}`, f.memory_total && `${bytes(f.memory_total)} memory`].filter(Boolean).join(' · ');
    const foot = !n.reachable ? '' : n.writable
      ? (has('tps') ? `${monNum(now.tps)} transactions a second` : '')
      : rep ? (rep.state !== 'streaming' ? `Replication: ${rep.state}` : rep.lag_bytes > 0 ? `${bytes(rep.lag_bytes)} behind the primary` : 'Up to date with the primary') : 'Not following the primary';
    return `<section class="panel mon__server">
      <div class="mon__serverhead"><h3><i class="chart__swatch" style="background:${monColor(name)}"></i>${esc(name)}</h3><span class="chip chip--${role[0]}"><i class="chip__dot"></i>${role[1]}</span></div>
      <p class="hint">${esc(line)}</p>
      <div class="mon__meters">
        ${monMeter('Processor', has('cpu') ? now.cpu : null, has('cpu') ? monPct(now.cpu) : '—', 80, 95)}
        ${monMeter('Memory', has('memory') ? now.memory : null, has('memory') ? monPct(now.memory) : '—', 90, 97)}
        ${monMeter('Disk', disk, disk === null ? '—' : f.disk_free ? `${monPct(disk)}, ${bytes(f.disk_free)} free` : monPct(disk), th.disk_warn, th.disk_crit)}
        ${monMeter('Connections', n.max_connections ? (n.connections / n.max_connections) * 100 : null, n.max_connections ? `${n.connections} of ${n.max_connections}` : '—', th.conn_ratio * 100, 97)}
      </div>
      ${f.host === false ? '<p class="hint mon__foot">Processor and memory are read over SSH, which did not work. <a href="#/architecture">Fix the server\'s access</a></p>' : foot ? `<p class="mon__foot">${esc(foot)}</p>` : ''}
    </section>`;
  }).join(''));
}

/* -- over time ------------------------------------------------------------- */

function monColor(name) {
  const last = state.monitor.data && state.monitor.data.last_sample;
  const names = mon.trends ? Object.keys(mon.trends.nodes) : last ? Object.keys(last.nodes) : [];
  const i = names.indexOf(name);
  return MON_COLORS[i] || '#73738a';
}

/* The lines of one measurement: [{ name, color, values, avg, max }]. */
function monLines(key) {
  const m = MON_METRICS[key], t = mon.trends;
  if (!t) return [];
  const last = state.monitor.data && state.monitor.data.last_sample;
  const primary = last && (Object.entries(last.nodes).find(([, n]) => n.writable) || [last && Object.keys(last.nodes)[0]])[0];
  return Object.entries(t.nodes).filter(([name, s]) => s[key] && (!m.primary || name === primary)
      && (!m.moving || s[key].max.some((v) => v > 0)))
    .map(([name, s]) => ({ name, color: monColor(name), values: s[key][m.pick], avg: s[key].avg, max: s[key].max, now: (t.now[name] || {})[key] }));
}

function monLimit(key) {
  const th = (state.monitor.data && state.monitor.data.thresholds) || {};
  if (key === 'lag') return { value: th.lag_bytes, label: `alert above ${bytes(th.lag_bytes)}` };
  if (key === 'disk') return { value: th.disk_warn, label: `alert above ${th.disk_warn}%` };
  if (key === 'connections' && mon.trends) {
    const max = monLines(key).map((l) => (mon.trends.facts[l.name] || {}).max_connections).filter(Boolean);
    if (max.length) return { value: Math.min(...max), label: `limit of ${Math.min(...max)}` };
  }
  return null;
}

function monPeriod() {
  if (!mon.span) return MON_RANGES.find(([k]) => k === mon.range)[1];
  const [a, b] = mon.span;
  return `${chartDay(a)}, ${chartClock(a)} to ${chartDay(a) === chartDay(b) ? '' : `${chartDay(b)}, `}${chartClock(b)}`;
}

function monChart(key, lines) {
  const m = MON_METRICS[key], t = mon.trends;
  const high = Math.max(0, ...lines.flatMap((l) => l.values.map((v) => v || 0)));
  // Bytes in a unit of their own, or the scale reads 976.6 KiB, 1.9 MiB …
  let limit = monLimit(key);
  // A limit far above everything would flatten the line; the text names it.
  if (limit && !(m.top || high >= limit.value / 4)) limit = null;
  const unit = m.bytes ? 1024 ** Math.max(0, Math.min(4, Math.floor(Math.log(Math.max(high, limit ? limit.value : 0, 1)) / Math.log(1024)))) : 1;
  const name = ['B', 'KiB', 'MiB', 'GiB', 'TiB'][Math.round(Math.log(unit) / Math.log(1024))];
  const scale = (v) => (v === null || v === undefined ? null : v / unit);
  return lineChart('mon-main', {
    points: t.at.map((at, i) => ({ at, i })), from: t.from, to: t.to, step: t.step,
    series: lines.map((l) => ({ color: l.color, value: (p) => scale(l.values[p.i]) })),
    top: m.top, limit: limit && { value: limit.value / unit, label: limit.label },
    format: m.bytes ? (v) => `${Number(v.toFixed(2))} ${name}` : m.format,
    tip: (p) => lines.filter((l) => chartHas(l.values[p.i])).map((l) => [m.format(l.values[p.i]), l.name, l.color]),
    label: `${m.label}, ${monPeriod()}`, height: window.innerWidth < 640 ? 260 : 380,
    onZoom: (a, b) => {
      const mid = (a + b) / 2, half = Math.max(b - a, 600) / 2;
      const end = Math.min(Math.ceil(mid + half), Math.floor(Date.now() / 1000));
      monShow(mon.range, [Math.floor(end - 2 * half), end]);
    },
  });
}

/* One row per line: the legend, and the numbers for who can't see the graph. */
function monLegend(key, lines) {
  const m = MON_METRICS[key];
  return `<div class="pf__scroll"><table class="pf__table mon__legend"><thead><tr><th>Server</th><th class="is-num">Now</th><th class="is-num">Average</th><th class="is-num">Highest</th><th class="is-num">${key === 'size' ? 'Change' : 'Lowest'}</th></tr></thead><tbody>${lines.map((l) => {
    const vals = l.values.filter(chartHas), avg = l.avg.filter(chartHas), max = l.max.filter(chartHas);
    const f = (v) => (chartHas(v) && Number.isFinite(v) ? m.format(v) : '—');
    const grew = vals.length ? vals[vals.length - 1] - vals[0] : 0;
    return `<tr><td><i class="chart__swatch" style="background:${l.color}"></i>${esc(l.name)}</td><td class="is-num"><b>${f(l.now)}</b></td>
      <td class="is-num">${f(avg.reduce((a, b) => a + b, 0) / avg.length)}</td><td class="is-num">${f(Math.max(...max))}</td>
      <td class="is-num">${key === 'size' ? `${grew < 0 ? '−' : '+'}${monBytes(Math.abs(grew))}` : f(Math.min(...avg))}</td></tr>`;
  }).join('')}</tbody></table></div>`;
}

function monSpark(lines, top) {
  const W = 200, H = 44, t = mon.trends;
  const high = top || Math.max(...lines.flatMap((l) => l.values.map((v) => v || 0)), 0) || 1;
  const x = (at) => ((at + t.step / 2 - t.from) / (t.to - t.from)) * W;
  return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">${lines.map((l) => {
    let d = '', before = null;
    l.values.forEach((v, i) => {
      if (!chartHas(v)) return;
      d += `${before === null || t.at[i] - before > t.step * 2.5 ? 'M' : 'L'}${x(t.at[i]).toFixed(1)},${(H - 2 - (v / high) * (H - 5)).toFixed(1)}`;
      before = t.at[i];
    });
    return `<path d="${d}" style="stroke:${l.color}"/>`;
  }).join('')}</svg>`;
}

function renderTrends() {
  const box = $('#monitor-main'), t = mon.trends;
  if (!box) return;
  monPut('#monitor-ranges', filterChips('mon-range', MON_RANGES, mon.span ? '' : mon.range));
  if (!t) {
    box.innerHTML = mon.error ? `<p class="hint" style="margin:0">${esc(mon.error)}</p>` : '<div class="skeleton" style="height:380px"></div>';
    monPut('#monitor-tiles', '');
    return;
  }
  const known = Object.keys(MON_METRICS).filter((k) => monLines(k).length);
  const key = known.includes(mon.metric) ? mon.metric : known[0];
  const span = mon.span ? `<div class="pf__span mon__span"><b>${esc(monPeriod())}</b>
      <button type="button" class="btn btn--secondary btn--xs" data-mon-move="-1">Earlier</button>
      <button type="button" class="btn btn--secondary btn--xs" data-mon-move="1"${mon.span[1] >= Date.now() / 1000 - 60 ? ' disabled' : ''}>Later</button>
      <button type="button" class="btn btn--ghost btn--xs" data-mon-range="${mon.range}">Back to ${esc(MON_RANGES.find(([k]) => k === mon.range)[1].toLowerCase())}</button></div>` : '';
  if (!key) {
    box.innerHTML = `${span}<p class="allclear">${mon.span ? 'Nothing was recorded in this period.' : 'Recording has just started. The first lines show in a minute or two.'}</p>`;
    monPut('#monitor-tiles', '');
    return;
  }
  const m = MON_METRICS[key], lines = monLines(key), limit = monLimit(key);
  const young = t.since && t.since > t.from + t.step * 2 ? ` Recording started ${chartDay(t.since)} at ${chartClock(t.since)}.` : '';
  box.innerHTML = `${span}<div class="mon__title${mon.busy ? ' is-loading' : ''}"><h3>${esc(m.label)}</h3>
      <p class="hint">${esc(m.says)}${limit && !m.top ? ` ${esc(limit.label.charAt(0).toUpperCase() + limit.label.slice(1))}.` : ''}${m.more ? ` <a href="${m.more[0]}">${esc(m.more[1])}</a>` : ''}</p></div>
    ${monChart(key, lines)}
    <p class="hint pf__chartnote"><span>${esc(young)}${mon.error ? ` ${esc(mon.error)}` : ''}</span><span class="pf__mouse">Drag over the graph to look closer.</span></p>
    ${monLegend(key, lines)}`;
  drawCharts();
  monPut('#monitor-tiles', known.map((k) => {
    const ls = monLines(k), mm = MON_METRICS[k];
    const now = ls.filter((l) => chartHas(l.now)).sort((a, b) => (k === 'hit' ? a.now - b.now : b.now - a.now))[0];
    return `<button type="button" class="mon__tile${k === key ? ' is-on' : ''}" data-mon-metric="${k}" aria-pressed="${k === key}">
      <span class="stat__k">${esc(mm.label)}</span><b>${now ? esc(mm.format(now.now)) : '—'}</b><span class="mon__who">${now && ls.length > 1 ? esc(now.name) : '&nbsp;'}</span>${monSpark(ls, mm.top)}</button>`;
  }).join(''));
}

function monShow(range, span) {
  mon.range = range; mon.span = span || null; mon.busy = true;
  monKeep('range', range);
  renderTrends();
  loadTrends();
}

/* -- what is watched, and what happened ------------------------------------ */

function renderMonChecks(d) {
  const s = d.last_sample, th = d.thresholds;
  if (!s) { monPut('#monitor-checks', '<div class="skeleton" style="height:120px"></div>'); return; }
  const nodes = Object.entries(s.nodes), up = nodes.filter(([, n]) => n.reachable);
  const writers = nodes.filter(([, n]) => n.writable).map(([k]) => k);
  const firing = (d.firing || []).map((e) => e.alert.id);
  const most = (list) => list.filter(([, v]) => typeof v === 'number').sort((a, b) => b[1] - a[1])[0];
  const reps = Object.entries(s.replication), slots = Object.entries(s.slots);
  const lag = most(reps.map(([k, r]) => [k, r.lag_bytes]));
  const disk = most(Object.entries(s.disk));
  const conn = most(up.map(([k, n]) => [k, n.max_connections ? (100 * n.connections) / n.max_connections : null]));
  const cert = Object.entries(s.certs).filter(([, v]) => typeof v === 'number').sort((a, b) => a[1] - b[1])[0];
  const held = most(slots.filter(([, v]) => !v.active).map(([k, v]) => [k, v.retained_bytes]));
  const following = reps.filter(([k, r]) => s.nodes[k] && r.state === 'streaming').length;
  // The last value of a row: never a green tick for what isn't known, or
  // is wrong but has not lasted long enough for an alert.
  const rows = [
    ['node-down', 'Every server answers', `${up.length} of ${nodes.length} do`, up.length < nodes.length],
    ['primary-down split-brain', 'Exactly one server takes changes', writers.length ? writers.join(', ') : 'none does', writers.length !== 1],
    nodes.length > 1 && ['not-streaming', 'Every replica is following', `${following} of ${nodes.length - 1} ${nodes.length === 2 ? 'is' : 'are'}`, following < nodes.length - 1],
    nodes.length > 1 && ['lag:', `Replicas are less than ${bytes(th.lag_bytes)} and ${th.lag_seconds} seconds behind`, lag ? `${bytes(lag[1])} at most` : 'not known', !lag || following < nodes.length - 1],
    ['disk', `Disks are less than ${th.disk_warn}% full`, disk ? `${disk[0]} is at ${disk[1]}%` : 'not known: SSH did not work', !disk],
    ['connections', `Less than ${Math.round(th.conn_ratio * 100)}% of the connections are in use`, conn ? `${Math.round(conn[1])}% at most` : 'not known', !conn],
    slots.length > 0 && ['slot-', `No stopped replica makes the primary keep over ${bytes(th.slot_bytes)}`, held ? `${bytes(held[1])} kept` : 'none is stopped'],
    cert && ['cert', `Certificates are valid for more than ${th.cert_warn_days} days`, `${cert[1]} days left at least`],
    s.eol && s.eol.eol && ['eol', `PostgreSQL ${s.eol.major} still gets security fixes`, `until ${new Date(`${s.eol.eol}T12:00:00`).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' })}`],
  ].filter(Boolean);
  monPut('#monitor-checks', `<ul class="mon__checks">${rows.map(([ids, what, now, unknown]) => {
    const bad = ids.split(' ').some((x) => firing.some((f) => f.startsWith(x)));
    const [cls, mark, word] = bad ? ['bad', '!', 'Problem'] : unknown ? ['unknown', '?', 'Not known'] : ['ok', '✓', 'Fine'];
    return `<li class="is-${cls}"><i role="img" aria-label="${word}">${mark}</i><span>${esc(what)}<small>${esc(now)}</small></span></li>`;
  }).join('')}</ul>`);
}

function renderPastAlerts() {
  if (!mon.past) return;
  monPut('#monitor-events', mon.past.length ? `<div class="log">${mon.past.map((e) => {
    const solved = /^alert resolved/.test(e.action), test = /^alert test/.test(e.action);
    const at = Date.parse(e.at) / 1000;
    return `<div class="log__row"><span class="log__time">${esc(chartDay(at))}, ${esc(chartClock(at))}</span><span><span class="chip chip--sm chip--${solved ? 'ok' : test ? 'info' : e.outcome === 'critical' ? 'bad' : 'warn'}">${solved ? 'solved' : test ? 'test' : esc(e.outcome)}</span></span><span class="log__text">${esc(e.detail || (test ? 'Test notification' : e.action))}</span></div>`;
  }).join('')}</div>` : '<p class="hint" style="margin:0">No alert so far.</p>');
}

/* -- events ---------------------------------------------------------------- */

document.addEventListener('click', (e) => {
  const at = (sel) => (e.target.closest ? e.target.closest(sel) : null);
  let b;
  if ((b = at('[data-mon-range]'))) { monShow(b.getAttribute('data-mon-range')); return; }
  if ((b = at('[data-mon-metric]'))) {
    mon.metric = b.getAttribute('data-mon-metric');
    monKeep('metric', mon.metric);
    renderTrends();
    const on = $(`[data-mon-metric="${mon.metric}"]`);
    if (on) on.focus({ preventScroll: true });
    if ($('#panel-trends').getBoundingClientRect().top < 0) $('#panel-trends').scrollIntoView({ block: 'start', behavior: 'smooth' });
    return;
  }
  if ((b = at('[data-mon-move]'))) {
    const long = mon.span[1] - mon.span[0], now = Math.floor(Date.now() / 1000);
    const end = Math.min(now, mon.span[1] + Number(b.getAttribute('data-mon-move')) * long);
    monShow(mon.range, [end - long, end]);
  }
});

document.addEventListener('ha:page', (e) => {
  if (e.detail !== 'monitoring') return;
  renderTrends();
  loadTrends();
  loadPastAlerts();
});

setInterval(() => {
  if (document.hidden) return;
  if (!mon.span && !monQuiet()) loadTrends();
  loadPastAlerts();
}, 30000);
