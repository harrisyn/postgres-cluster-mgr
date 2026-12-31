/* ==========================================================================
   HA Control — the Performance page

   What is slow, why, and one button to fix it, in plain words.
   Same rules as app.js: every value comes from the server and is escaped
   before it reaches the DOM. The browser names a recommendation by its id
   and never sends SQL.
   ========================================================================== */
'use strict';

const pf = {
  data: null, error: null, loading: false,
  db: null,
  // The period on screen: one of PF_WINDOWS, or a span of it [from, to].
  range: '24h', span: null, chosen: false, custom: false,
  line: null, lineError: null, lineBusy: false, lineSeq: 0,
  metric: 'mean', pick: null, issue: {}, openIssues: new Set(),
  live: null, liveTimer: null,
  open: null,        // { id | 'enable', plan, error }
  job: null, jobFor: null, poll: null,
  stopping: null,    // key of the query waiting for a second click
  on: false,         // is this page on screen?
  level: 'needs', kind: '', find: '', page: 1,          // what to improve
  shown: new Set(), picked: new Set(),
  sort: 'total', findQuery: '', queryPage: 1,           // where the time goes
  findTable: '', tablePage: 1,
};

const PF_WINDOWS = [['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['all', 'All recorded']];
const PF_LEVEL = {
  now: ['chip--bad', 'fix now'], soon: ['chip--warn', 'fix soon'], idea: ['chip--info', 'worth knowing'],
};

const PF_NO_DATA = '<p class="hint">Shown once the check above works.</p>';

const pfPost = (path, body) => api(path, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}),
});

function pfMs(ms) {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1) return 'under 1 ms';
  if (ms < 1000) return `${ms < 10 ? Number(ms).toFixed(1) : Math.round(ms)} ms`;
  if (ms < 120000) return `${(ms / 1000).toFixed(1)} s`;
  if (ms < 7200000) return `${Math.round(ms / 60000)} min`;
  return `${(ms / 3600000).toFixed(1)} hours`;
}
function pfNum(n) {
  if (n === null || n === undefined) return '—';
  return Math.round(Number(n)).toLocaleString();
}
function pfPct(x) {
  if (x === null || x === undefined) return '—';
  const p = x * 100;
  return p > 0 && p < 1 ? 'under 1%' : `${p > 99 && p < 100 ? p.toFixed(1) : Math.round(p)}%`;
}

/* ------------------------------------------------------------- loading -- */

async function loadPerf(quiet) {
  if (pf.loading) return;
  pf.loading = true;
  if (!quiet) renderPerf();
  const q = new URLSearchParams();
  if (pf.db) q.set('db', pf.db);
  try {
    pf.data = await api(`/api/perf?${q}`);
    pf.db = pf.data.db;
    pf.error = null;
    setBadge('performance', pf.data.summary.now);
  } catch (err) {
    pf.error = err.message;
    // A database that is gone must not leave the page stuck on it.
    if (pf.db && /there is no database named/.test(err.message)) pf.db = null;
  }
  pf.loading = false;
  renderPerf();
  if (!pf.error) loadPerfLine();
}

async function loadPerfLive() {
  try { pf.live = await api('/api/perf/live'); } catch (_) { pf.live = null; }
  renderPerfTabs();
  renderPerfLive();
}

/* ----------------------------------------------------------- rendering -- */

function renderPerf() {
  renderPerfTop();
  renderPerfTabs();
  renderPerfFindings();
  renderPerfQueries();
  renderPerfTables();
}

function pfTile(k, v, cls, hint, tab) {
  if (tab) return pfTile(k, v, cls, hint).replace('<div class="stat">', `<a class="stat stat--link" href="#/performance/${tab}">`).replace(/<\/div>$/, '</a>');
  return `<div class="stat"><span class="stat__k">${esc(k)}</span><span class="stat__v ${cls || ''}">${esc(v)}</span><span class="hint pf__tilehint">${esc(hint || '')}</span></div>`;
}

function renderPerfTop() {
  const box = $('#perf-top');
  if (!box) return;
  if (pf.error && !pf.data) {
    const empty = /no servers yet/.test(pf.error);
    box.innerHTML = `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">!</span><h3 class="blocked__title">${empty ? 'Nothing to show yet' : 'This check did not finish'}</h3></div><p class="blocked__msg">${esc(pf.error)}</p></div>
      ${empty ? '' : `<div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm${pf.loading ? ' is-busy' : ''}" id="perf-refresh">Try again</button></div>`}`;
    return;
  }
  const d = pf.data;
  if (!d) { box.innerHTML = '<div class="skeleton" style="height:120px"></div>'; return; }
  const s = d.summary;
  const todo = s.now + s.soon;
  const tracked = d.tracking.state === 'on' || d.tracking.state === 'partial';
  const ran = pfQueries();
  const slow = ran.length ? ran.reduce((a, b) => (b.mean_ms > a.mean_ms ? b : a)) : null;
  const cache = s.cache_hit;
  box.innerHTML = `
    <div class="pf__bar">
      <label class="field pf__db"><span class="field__label">Database</span>
        <select class="field__input" id="perf-db">${d.databases.map((x) => `<option value="${esc(x.name)}"${x.name === d.db ? ' selected' : ''}>${esc(x.name)}</option>`).join('')}</select></label>
      <button type="button" class="btn btn--secondary btn--sm${pf.loading ? ' is-busy' : ''}" id="perf-refresh">Check again</button>
    </div>
    <div class="stats">
      ${pfTile('To improve', todo ? String(todo) : 'Nothing', s.now ? 'is-bad' : (todo ? 'is-warn' : 'is-ok'), s.now ? `${s.now} worth fixing now` : (todo ? 'none urgent' : (tracked ? 'this database looks healthy' : 'turn on query tracking to see more')), 'improve')}
      ${pfTile('Slowest query', slow ? pfMs(slow.mean_ms) : '—', slow && slow.mean_ms >= 500 ? 'is-warn' : '', slow ? `on average, ${pf.span || pfAll() ? (pfAll() ? 'since counting began' : 'in the chosen period') : `in the ${pfPeriod().toLowerCase()}`}` : (tracked ? 'no queries recorded yet' : 'needs query tracking'), 'queries')}
      ${pfTile('Served from memory', pfPct(cache), cache !== null && cache !== undefined && cache < 0.95 ? 'is-warn' : '', 'reading from disk is far slower; 99% is good')}
      ${pfTile('Size', bytes(s.bytes), '', `${s.connections} open connection${s.connections === 1 ? '' : 's'}`, 'tables')}
    </div>
    ${pf.error ? `<div class="notice notice--warning pf__gap"><div class="notice__icon">!</div><div><h3 class="notice__title">These numbers are from the last check that worked</h3><p class="notice__detail">${esc(pf.error)}</p></div></div>` : ''}
    ${d.nodes_missing.length ? `<div class="notice notice--warning pf__gap"><div class="notice__icon">!</div><div><h3 class="notice__title">${esc(d.nodes_missing.join(', '))} did not answer</h3><p class="notice__detail">Reads that ran there are missing below, so nothing is called unused until every server answers.</p></div></div>` : ''}
    ${renderPerfTracking(d)}`;
}

function renderPerfTracking(d) {
  const tr = d.tracking;
  const running = pf.jobFor === 'enable' && pf.job;
  if (running) return `<div class="pf__gap">${renderPerfJob()}</div>`;
  const left = tr.unfinished || [];
  if (tr.state === 'on' && !left.length) return '';
  const words = {
    off: ['See which queries are slow', 'PostgreSQL can keep count of every query: how often it runs and how long it takes. That is how this page finds slow queries and the indexes that fix them. It comes with PostgreSQL and is safe to leave on. Values inside queries, such as names, are never shown here.'],
    finish: ['Almost there', 'Query tracking is running on the primary. One more step makes it readable for every database. No restart is needed.'],
    partial: ['One server is not tracked yet', `${tr.nodes.filter((n) => n.reachable && !n.loaded).map((n) => n.name).join(', ')} does not record its queries, so reads that run there are missing here.`],
    on: ['One setting is left', `Every server records its queries, but ${left.join(' and ')} would also record a password change made there. Finishing this takes a moment and needs no restart.`],
  }[tr.state] || ['Query tracking', (tr.problems || []).join('; ')];
  const open = pf.open && pf.open.id === 'enable';
  return `<div class="pf__turnon">
    <h3 class="pf__h3">${esc(words[0])}</h3><p class="pf__p">${esc(words[1])}</p>
    ${open ? renderPerfPlan('enable', tr.state === 'on' ? 'Finish it' : 'Turn on query tracking')
      : (state.readOnly ? '<p class="hint">This console is read-only.</p>'
        : '<div class="actions actions--start"><button type="button" class="btn btn--primary btn--sm" data-perf-plan="enable">Show me what will happen</button></div>')}
  </div>`;
}

function renderPerfPlan(id, label) {
  const o = pf.open;
  if (o.error) {
    return `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">This can not run yet</h3></div><p class="blocked__msg">${esc(o.error)}</p></div>
      <div class="actions actions--start"><button type="button" class="btn btn--ghost btn--sm" data-perf-cancel="1">Close</button></div>`;
  }
  if (!o.plan) return '<div class="skeleton" style="height:60px;margin-top:12px"></div>';
  const p = o.plan;
  return `<div class="plan">
      <div class="plan__head"><span class="plan__title">What will happen</span></div>
      <ol class="pf__steps">${p.steps.map((s) => `<li><b>${esc(s.name)}</b><span>${esc(s.description)}</span></li>`).join('')}</ol>
    </div>
    ${p.warnings.map((w) => `<div class="notice notice--warning pf__gap"><div class="notice__icon">!</div><p class="notice__detail">${esc(w)}</p></div>`).join('')}
    <div class="confirm">
      ${p.confirm ? `<label class="confirm__label" for="perf-confirm">Type <b>${esc(p.confirm)}</b> to go ahead</label>` : ''}
      <div class="confirm__row">
        ${p.confirm ? '<input class="field__input" id="perf-confirm" autocomplete="off" spellcheck="false">' : ''}
        <button type="button" class="btn btn--primary btn--sm" data-perf-go="${esc(id)}">${esc(label)}</button>
        <button type="button" class="btn btn--ghost btn--sm" data-perf-cancel="1">Not now</button>
      </div>
    </div>`;
}

function renderPerfJob() { return jobCard(pf.job, 'data-perf-dismiss="1"'); }

/* What kind of work it is, in the order it usually pays off. */
const PF_KINDS = [
  ['add', 'Add an index', ['missing-index', 'fk-index']],
  ['drop', 'Remove an index', ['invalid-index', 'duplicate-index', 'unused-index']],
  ['upkeep', 'Table upkeep', ['bloat', 'analyze', 'wraparound', 'sequence']],
  ['server', 'Server settings', ['memory']],
  ['large', 'Very large tables', ['partition']],
];
const PF_BATCH = ['missing-index', 'fk-index', 'duplicate-index', 'invalid-index', 'bloat', 'analyze', 'wraparound'];
const PF_SIZE = 10;
const PF_BATCH_MAX = 25;
const pfKind = (f) => (PF_KINDS.find((k) => k[2].includes(f.kind)) || PF_KINDS[3])[0];
const pfNeeds = (f) => f.level !== 'idea';
const pfBatchable = (f) => !state.readOnly && !!f.action && pfNeeds(f) && PF_BATCH.includes(f.kind);

const PF_LEVELS = [
  ['needs', 'Needs attention', pfNeeds], ['now', 'Fix now', (f) => f.level === 'now'],
  ['soon', 'Fix soon', (f) => f.level === 'soon'], ['idea', 'Worth knowing', (f) => f.level === 'idea'], ['', 'Everything', () => true],
];

function pfFindings() {
  const lv = PF_LEVELS.find((l) => l[0] === pf.level) || PF_LEVELS[0];
  const q = pf.find.toLowerCase();
  const byLevel = pf.data.findings.filter((f) => lv[2](f)
    && (!q || `${f.title} ${f.why} ${f.evidence.join(' ')}`.toLowerCase().includes(q)));
  return { byLevel, list: byLevel.filter((f) => !pf.kind || pfKind(f) === pf.kind) };
}

/* Index ideas that were weighed and left out, so that nobody has to
   wonder where one went or whether an old query is behind it. */
const PF_HELD = {
  old: 'the queries behind it have not run in the last days',
  statistics: 'the statistics of the table are out of date; refresh them first',
  light: 'its queries read very little of the table already',
};
function renderPerfHeld(held) {
  if (!held || !held.length) return '';
  return `<details class="pf__more"><summary>${held.length} index idea${held.length === 1 ? '' : 's'} left out</summary>
    <ul class="pf__evidence">${held.map((h) => `<li><code>${esc(h.table)} (${esc(h.columns.join(', '))})</code>: ${esc(PF_HELD[h.why] || '')}</li>`).join('')}</ul></details>`;
}

function renderPerfFindings() {
  const box = $('#perf-findings');
  if (!box) return;
  const d = pf.data;
  if (!d) { box.innerHTML = pf.error ? PF_NO_DATA : '<div class="skeleton" style="height:80px"></div>'; return; }
  const job = pf.job && pf.jobFor && pf.jobFor !== 'enable' ? `<div class="pf__job">${renderPerfJob()}</div>` : '';
  const tracked = d.tracking.state === 'on' || d.tracking.state === 'partial';
  if (!d.findings.length) {
    box.innerHTML = `${job}<p class="allclear"><span class="chip chip--ok"><i class="chip__dot"></i>all clear</span> ${tracked ? 'Nothing needs your attention.' : 'Nothing found so far. Turn on query tracking to check for missing indexes too.'}</p>${renderPerfHeld(d.held)}`;
    return;
  }
  // What was picked and is gone by now is not picked any more.
  const ids = new Set(d.findings.map((f) => f.id));
  pf.picked.forEach((id) => { if (!ids.has(id)) pf.picked.delete(id); });
  const { byLevel, list } = pfFindings();
  const pg = pageOf(list, pf.page, PF_SIZE);
  pf.page = pg.page;
  const batchOpen = pf.open && pf.open.id === 'batch';
  const pickable = pg.rows.filter(pfBatchable);
  const allOn = pickable.length > 0 && pickable.every((f) => pf.picked.has(f.id));
  const n = pf.picked.size;
  const keep = document.activeElement && document.activeElement.id === 'perf-find' ? document.activeElement.selectionStart : null;
  box.innerHTML = `${job}
    <div class="pf__filters">
      ${filterChips('perf-kind', [['', 'All', byLevel.length]].concat(PF_KINDS.map(([k, t]) => [k, t, byLevel.filter((f) => pfKind(f) === k).length]).filter(([k, , c]) => c || k === pf.kind)), pf.kind)}
      <div class="pf__pick">
        <select class="field__input" id="perf-level" aria-label="How urgent">${PF_LEVELS.map(([v, t, fn]) => `<option value="${v}"${v === pf.level ? ' selected' : ''}>${t} (${d.findings.filter(fn).length})</option>`).join('')}</select>
        <input class="field__input" id="perf-find" type="search" placeholder="Find a table" aria-label="Find a table" value="${esc(pf.find)}">
      </div>
    </div>
    ${batchOpen ? `<div class="pf__batch">${renderPerfPlan('batch', `Do ${n === 1 ? 'it' : `all ${n}`}`)}</div>`
    : (pickable.length || n ? `<div class="pf__bulk">
        <label class="check"><input type="checkbox" id="perf-all"${allOn ? ' checked' : ''}${pickable.length ? '' : ' disabled'}> <span>${n ? `${n} selected` : 'Select this page'}</span></label>
        ${n ? `<button type="button" class="btn btn--primary btn--sm" data-perf-plan="batch"${pfBusy() || n > PF_BATCH_MAX ? ' disabled' : ''}>Review ${n === 1 ? 'it' : `these ${n}`}</button><button type="button" class="btn btn--ghost btn--sm" id="perf-none">Clear</button>
          ${n > PF_BATCH_MAX ? `<span class="hint">Up to ${PF_BATCH_MAX} at a time.</span>` : ''}`
    : '<span class="hint">Pick several to do them one after the other.</span>'}</div>` : '')}
    <div class="pf__list">${pg.rows.map(renderPerfFinding).join('')
      || `<p class="allclear">${pf.find || pf.kind ? 'Nothing matches.' : (pf.level === 'idea' ? 'Nothing here.' : '<span class="chip chip--ok"><i class="chip__dot"></i>all clear</span> Nothing needs your attention.')}</p>`}</div>
    ${pager('perf-findings', pg)}
    ${renderPerfHeld(d.held)}`;
  if (keep !== null) { const i = $('#perf-find'); i.focus(); i.setSelectionRange(keep, keep); }
}

const pfBusy = () => !!(pf.job && pf.job.state === 'running');

function renderPerfFinding(f) {
  const lv = PF_LEVEL[f.level] || PF_LEVEL.idea;
  const planning = pf.open && pf.open.id === f.id;
  const open = planning || pf.shown.has(f.id);
  return `<article class="pf__card pf__card--${esc(f.level)}${open ? ' is-open' : ''}">
    <div class="pf__cardhead">
      ${pfBatchable(f) ? `<input type="checkbox" class="pf__tick" data-perf-tick="${esc(f.id)}" aria-label="Select: ${esc(f.title)}"${pf.picked.has(f.id) ? ' checked' : ''}>` : '<span class="pf__tick"></span>'}
      <button type="button" class="pf__toggle" data-perf-show="${esc(f.id)}" aria-expanded="${!!open}">
        <span class="pf__h3">${esc(f.title)}</span>
        ${!open && f.evidence && f.evidence.length ? `<span class="pf__one">${esc(f.evidence[0])}</span>` : ''}
      </button>
      <span class="chip chip--sm ${lv[0]}">${lv[1]}</span></div>
    ${open ? `<div class="pf__body"><p class="pf__p">${esc(f.why)}</p>
    ${f.evidence && f.evidence.length ? `<ul class="pf__evidence">${f.evidence.map((e) => `<li>${esc(e)}</li>`).join('')}</ul>` : ''}
    ${f.note ? `<p class="hint">${esc(f.note)}</p>` : ''}
    ${f.sql.length ? `<details class="pf__more"><summary>${f.action ? 'The exact command' : 'The commands to use'}</summary><pre class="pf__sql">${esc(f.sql.join('\n'))}</pre>${f.undo.length ? `<p class="hint">To undo it:</p><pre class="pf__sql">${esc(f.undo.join('\n'))}</pre>` : ''}</details>` : ''}
    ${planning ? renderPerfPlan(f.id, f.action.label)
      : (f.action && !state.readOnly ? `<div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-perf-plan="${esc(f.id)}"${pfBusy() ? ' disabled' : ''}>${esc(f.action.label)}</button></div>` : '')}</div>` : ''}
  </article>`;
}

/* ---------------------------------------------------------------- tabs -- */

const PF_SLOW = 500;    // ms on average: worth a look

function perfTab() {
  const t = subPage('improve');
  return ['improve', 'queries', 'running', 'tables'].includes(t) ? t : 'improve';
}

function renderPerfTabs() {
  const box = $('#perf-tabs');
  if (!box) return;
  const d = pf.data;
  const now = perfTab();
  const s = d ? d.summary : { now: 0, soon: 0 };
  const slow = pfQueries().filter((x) => x.mean_ms >= PF_SLOW).length;
  const running = pf.live ? pf.live.running : [];
  const stuck = running.filter((r) => r.blocks).length;
  putTabs(box, tabBar('performance', [
    { id: 'improve', label: 'What to improve', count: s.now + s.soon, tone: s.now ? 'bad' : 'warn', title: `${s.now} to fix now, ${s.soon} to fix soon` },
    { id: 'queries', label: 'Where the time goes', count: slow ? `${slow} slow` : 0, tone: 'warn', title: `${slow} of the queries that take the most time average half a second or more` },
    { id: 'running', label: 'Running now', count: stuck ? `${stuck} blocking` : running.length, tone: stuck ? 'bad' : '', title: stuck ? 'Others are waiting for these' : 'Queries running right now' },
    { id: 'tables', label: 'Largest tables' },
  ], now));
  $$('[data-perf-tab]').forEach((p) => { p.hidden = p.dataset.perfTab !== now; });
}

/* What ran in the period on screen. "All recorded" is PostgreSQL's own
   count; every other period comes from the history. */
const pfAll = () => pf.range === 'all';
function pfQueries() {
  if (pfAll() || !pf.data || !pf.data.history) return pf.data ? pf.data.queries : [];
  return pf.line ? pf.line.queries : [];
}

function pfPeriod() {
  if (!pf.span) return (PF_WINDOWS.find(([v]) => v === pf.range) || ['', ''])[1];
  const [a, b] = pf.span;
  return chartDay(a) === chartDay(b - 1) ? `${chartDay(a)}, ${chartClock(a)} to ${chartClock(b)}` : `${chartDay(a)}, ${chartClock(a)} to ${chartDay(b)}, ${chartClock(b)}`;
}

function pfSpanQuery() {
  const q = new URLSearchParams({ db: pf.db });
  if (pf.span) { q.set('from', pf.span[0]); q.set('to', pf.span[1]); }
  else q.set('range', pfAll() ? '30d' : pf.range);
  return q;
}

async function loadPerfLine() {
  if (!pf.data || !pf.data.history || !pf.db) { renderPerfQueries(); return; }
  const seq = ++pf.lineSeq;
  pf.lineBusy = true;
  renderPerfChart();
  let line = null, error = null;
  try { line = await api(`/api/perf/timeline?${pfSpanQuery()}`); } catch (err) { error = err.message; }
  if (seq !== pf.lineSeq) return;         // another period was chosen since
  pf.lineBusy = false;
  pf.line = line;
  pf.lineError = error;
  // A history that is still empty must not hide what PostgreSQL counted.
  if (line && !line.queries.length && !pf.chosen && !pfAll()) { pf.range = 'all'; loadPerfLine(); return; }
  pf.issue = {};
  renderPerfTop();
  renderPerfTabs();
  renderPerfQueries();
  pf.openIssues.forEach(loadPerfIssue);
}

const pfShort = () => !!pf.line && pf.line.to - pf.line.from < 6 * 3600;

async function loadPerfIssue(id) {
  if (!pf.data || !pf.data.history || pf.issue[id] || !pfQueries().some((x) => x.id === id)) return;
  const seq = pf.lineSeq;
  const q = pfSpanQuery();
  // One query is known per hour: an hour or two is no graph, the day up to
  // then is.
  if (pfShort()) { q.delete('range'); q.set('from', pf.line.to - 86400); q.set('to', pf.line.to); }
  q.set('issue', id);
  let got;
  try { got = await api(`/api/perf/timeline?${q}`); } catch (err) { got = { error: err.message }; }
  if (seq !== pf.lineSeq) return;
  pf.issue[id] = got;
  const box = document.querySelector(`[data-issue-line="${CSS.escape(id)}"]`);
  if (box) { box.innerHTML = renderPerfIssueLine(id); drawCharts(); }
}

function perfRange(range, span) {
  Object.assign(pf, { range: range || pf.range, span: span || null, chosen: true, pick: null, custom: false, queryPage: 1 });
  loadPerfLine();
}

/* The list is kept per hour, so a period is whole hours. */
function perfZoom(from, to) {
  const now = Date.now() / 1000;
  const a = Math.floor(from / 3600) * 3600;
  let b = Math.ceil(to / 3600) * 3600;
  if (b <= a) b = a + 3600;
  if (now - a < 600) return;
  perfRange(null, [a, b]);
}

const PF_METRICS = {
  mean: {
    label: 'Average time', value: (p) => p.mean_ms, peak: (p) => p.peak_ms, format: pfAxis,
    tip: (p, step) => [[pfMs(p.mean_ms), 'on average'], ...(p.peak_ms > p.mean_ms * 1.05 ? [[pfMs(p.peak_ms), 'at worst']] : []), [pfNum(p.calls), p.calls === 1 ? 'query' : 'queries']],
  },
  rate: {
    label: 'Queries a minute', value: null, format: (v) => (v >= 10000 ? `${Number((v / 1000).toFixed(1))}k` : String(Number(v.toFixed(1)))),
    tip: (p, step) => [[pfNum(p.calls / (step / 60)), 'a minute'], [pfNum(p.calls), 'in all'], [pfMs(p.mean_ms), 'on average']],
  },
};

function pfAxis(ms) {
  if (ms >= 1000) return `${Number((ms / 1000).toFixed(2))} s`;
  return `${Number(ms.toFixed(2))} ms`;
}

function pfChart(id, line, metric, extra) {
  const m = PF_METRICS[metric];
  return lineChart(id, {
    points: line.points, from: line.from, to: line.to, step: line.step,
    value: m.value || ((p) => p.calls / (line.step / 60)),
    peak: m.peak && line.points.some((p) => p.peak_ms > p.mean_ms * 1.05) ? m.peak : null,
    format: m.format, tip: (p) => m.tip(p, line.step), label: `${m.label}, ${pfPeriod()}`, ...extra,
  });
}

function renderPerfChart() {
  const box = $('#perf-chart');
  if (!box || !pf.data) return;
  const d = pf.data;
  const tracked = d.tracking.state === 'on' || d.tracking.state === 'partial';
  if (!tracked) { box.innerHTML = ''; return; }
  if (!d.history) { box.innerHTML = '<p class="hint">The graph over time needs the query history, which is turned off in Settings.</p>'; return; }
  const l = pf.line;
  const local = (t) => { const x = new Date(t * 1000); return new Date(x - x.getTimezoneOffset() * 60000).toISOString().slice(0, 16); };
  const bar = `<div class="pf__period">
    ${filterChips('perf-range', [...PF_WINDOWS, ['custom', 'Choose…']], pf.custom || pf.span ? 'custom' : pf.range)}
    ${pf.span ? `<div class="pf__span"><b>${esc(pfPeriod())}</b>
      <button type="button" class="btn btn--secondary btn--xs" data-perf-move="-1">Earlier</button>
      <button type="button" class="btn btn--secondary btn--xs" data-perf-move="1"${pf.span[1] >= Date.now() / 1000 ? ' disabled' : ''}>Later</button>
      <button type="button" class="btn btn--ghost btn--xs" data-perf-back="1">Back to ${esc((PF_WINDOWS.find(([v]) => v === pf.range) || ['', ''])[1].toLowerCase())}</button></div>` : ''}
    ${pf.custom ? `<form class="pf__custom" id="perf-custom">
      <label class="field"><span class="field__label">From</span><input class="field__input" type="datetime-local" name="from" step="3600" required value="${local(l ? l.from : Date.now() / 1000 - 86400)}"></label>
      <label class="field"><span class="field__label">To</span><input class="field__input" type="datetime-local" name="to" step="3600" required value="${local(l ? l.to : Date.now() / 1000)}"></label>
      <button type="submit" class="btn btn--primary btn--sm">Show</button></form>` : ''}</div>`;
  if (!l) {
    box.innerHTML = `${bar}${pf.lineError ? `<p class="hint">${esc(pf.lineError)}</p>` : '<div class="skeleton" style="height:240px"></div>'}`;
    return;
  }
  const calls = l.points.reduce((a, p) => a + p.calls, 0);
  const ms = l.points.reduce((a, p) => a + p.total_ms, 0);
  const worst = l.points.reduce((a, p) => (!a || p.peak_ms > a.peak_ms ? p : a), null);
  const pick = pf.pick || null;
  const hourOf = (p) => Math.floor(p.at / 3600) * 3600;
  const close = pf.span && pf.span[1] - pf.span[0] <= 3600;
  const look = (p, words) => (close ? '' : `<button type="button" class="btn btn--secondary btn--xs" data-perf-hour="${hourOf(p)}">${words}</button>`);
  box.innerHTML = `${bar}
    <div class="pf__facts${pf.lineBusy ? ' is-loading' : ''}">
      <div><span class="stat__k">Average query</span><b>${calls ? pfMs(ms / calls) : '—'}</b></div>
      <div><span class="stat__k">Slowest moment</span><b>${worst ? pfMs(worst.peak_ms) : '—'}</b>${worst ? `<span class="hint">${esc(chartWhen(worst.at, l.step))}</span>${look(worst, 'See what ran')}` : ''}</div>
      <div><span class="stat__k">Queries run</span><b>${pfNum(calls)}</b></div>
      ${filterChips('perf-metric', Object.entries(PF_METRICS).map(([k, m]) => [k, m.label]), pf.metric)}
    </div>
    ${l.points.length > 1 ? `${pfChart('perf-main', l, pf.metric, { height: 240, onZoom: perfZoom, onPick: (p) => { pf.pick = p; renderPerfPick(); } })}
      <p class="hint pf__chartnote"><span id="perf-pick"></span><span class="pf__chartkey">${pf.metric === 'mean' && l.points.some((p) => p.peak_ms > p.mean_ms * 1.05) ? '<i class="chart__key"></i>The shaded part reaches up to the worst few minutes. ' : ''}${close ? '' : '<span class="pf__mouse">Drag over the graph to look closer.</span>'}</span></p>
      <details class="pf__more" id="perf-astable"><summary>The same as a table</summary><div class="pf__scroll chart__table"></div></details>`
    : `<p class="allclear">${l.oldest ? 'Nothing was recorded in this period.' : 'The graph fills up from now on: the history has only just started.'}</p>`}`;
  drawCharts();
  if (pick) renderPerfPick();
}

function renderPerfPick() {
  const box = $('#perf-pick');
  const p = pf.pick;
  if (!box || !p || (pf.span && pf.span[1] - pf.span[0] <= 3600)) return;
  box.innerHTML = `${esc(chartWhen(p.at, pf.line.step))}: ${pfMs(p.mean_ms)} on average. <button type="button" class="btn btn--secondary btn--xs" data-perf-hour="${Math.floor(p.at / 3600) * 3600}">See what ran then</button>`;
}

function renderPerfIssueLine(id) {
  const l = pf.issue[id];
  if (!l) return '<div class="skeleton" style="height:130px"></div>';
  if (l.error) return `<p class="hint">${esc(l.error)}</p>`;
  if (l.points.length < 2) return '<p class="hint">Not enough recorded in this period for a graph yet.</p>';
  return `<p class="pf__sub">Average time of this query, per hour${pfShort() ? ', over the day up to then' : ''}</p>${pfChart(`perf-issue-${id}`, l, 'mean', { height: 130, peak: null })}`;
}

/* Only a change that somebody would notice. */
function pfChange(x) {
  if (x.is_new) return '<span class="chip chip--sm chip--info">new in this period</span>';
  const was = x.before_ms;
  if (!was || Math.abs(x.mean_ms - was) < 1 || x.calls < 3) return '';
  const r = x.mean_ms / was;
  if (r >= 1.5) return `<span class="chip chip--sm chip--warn">${r >= 10 ? Math.round(r) : r.toFixed(1)}× slower than before</span>`;
  return r <= 0.67 ? `<span class="chip chip--sm chip--ok">faster than before</span>` : '';
}

function renderPerfIssue(x) {
  const open = pf.openIssues.has(x.id);
  const n = x.version_count;
  const total = x.versions.reduce((a, v) => a + v.total_ms, 0);
  const chips = `${n > 1 ? `<span class="chip chip--sm">${n} versions</span>` : ''}${pfChange(x)}`;
  return `<tr class="pf__issue${open ? ' is-open' : ''}"><td><button type="button" class="pf__toggle" data-perf-issue="${esc(x.id)}" aria-expanded="${open}"><code>${esc(x.title)}</code></button>${chips ? `<span class="pf__chips">${chips}</span>` : ''}</td>
    <td class="is-num${x.mean_ms >= PF_SLOW ? ' is-bad' : ''}">${pfMs(x.mean_ms)}${x.slowest_ms >= 1 && x.slowest_ms > x.mean_ms * 1.5 ? `<span class="pf__up">up to ${pfMs(x.slowest_ms)}</span>` : ''}</td><td class="is-num">${pfNum(x.calls)}</td>
    <td><span class="pf__share">${pfPct(x.share)}</span><span class="meter"><i style="width:${Math.max(1, Math.round(x.share * 100))}%"></i></span></td></tr>
    ${open ? `<tr class="pf__issuebody"><td colspan="4">
      ${pf.data.history ? `<div data-issue-line="${esc(x.id)}">${renderPerfIssueLine(x.id)}</div>` : ''}
      ${n > 1 ? `<p class="pf__sub">${n} versions of the same work</p><p class="hint">They read the same tables in the same way, so one fix often helps them all. Shown from where they differ.</p>
        <ul class="pf__versions">${x.versions.map((v) => `<li><code>${esc(v.part)}</code><span>${pfMs(v.mean_ms)}, ${pfNum(v.calls)} time${v.calls === 1 ? '' : 's'}, ${pfPct(v.total_ms / (total || 1))} of this</span></li>`).join('')}</ul>${n > x.versions.length ? `<p class="hint">And ${n - x.versions.length} more that take less time.</p>` : ''}` : ''}
      <details class="pf__more"${n > 1 ? '' : ' open'}><summary>${n > 1 ? 'The whole statement that takes the most time' : 'The whole statement'}</summary><pre class="pf__sql">${esc(x.query)}</pre></details>
      <p class="hint">Returns or changes ${pfNum(x.rows)} row${Math.round(x.rows) === 1 ? '' : 's'} each time.${x.cached !== null ? ` ${pfPct(x.cached)} read from memory.` : ''}${x.before_ms ? ` Averaged ${pfMs(x.before_ms)} in the same length of time before.` : ''}${x.logins.length ? ` Run by ${esc(x.logins.join(', '))}.` : ''}${x.nodes.length ? ` On ${esc(x.nodes.join(', '))}.` : ''} In total ${pfMs(x.total_ms)}.</p></td></tr>` : ''}`;
}

function renderPerfQueries() {
  const box = $('#perf-queries');
  if (!box) return;
  const d = pf.data;
  if (!d) { box.innerHTML = pf.error ? PF_NO_DATA : ''; $('#perf-chart').innerHTML = ''; return; }
  const tracked = d.tracking.state === 'on' || d.tracking.state === 'partial';
  renderPerfChart();
  if (!tracked) { box.innerHTML = '<p class="hint">Turn on query tracking above to see them.</p>'; return; }
  renderPerfList();
}

function renderPerfList() {
  const box = $('#perf-queries');
  const all = pfQueries();
  if (!all.length) {
    box.innerHTML = pf.lineBusy ? '' : `<p class="hint">${pfAll() ? 'No queries recorded yet.' : (pf.lineError ? '' : 'No queries were recorded in this period.')}</p>`;
    return;
  }
  const q = pf.findQuery.toLowerCase();
  const by = { total: (x) => x.total_ms, mean: (x) => x.mean_ms, calls: (x) => x.calls }[pf.sort];
  const list = all.filter((x) => !q || `${x.query} ${x.versions.map((v) => v.query).join(' ')}`.toLowerCase().includes(q)).sort((a, b) => by(b) - by(a));
  const pg = pageOf(list, pf.queryPage, PF_SIZE);
  pf.queryPage = pg.page;
  const keep = document.activeElement && document.activeElement.id === 'perf-find-query' ? document.activeElement.selectionStart : null;
  const since = pfAll() ? 'This list is everything PostgreSQL has counted; the graph shows the last 30 days. ' : (pf.line && pf.line.since && pf.line.since > pf.line.from + 3600 ? `The history starts ${esc(new Date(pf.line.since * 1000).toLocaleString())}. ` : '');
  box.innerHTML = `
    <div class="pf__filters">${filterChips('perf-sort', [['total', 'Most time in all'], ['mean', 'Slowest each time'], ['calls', 'Run most often']], pf.sort)}
      <div class="pf__pick"><input class="field__input" id="perf-find-query" type="search" placeholder="Find in the queries" aria-label="Find in the queries" value="${esc(pf.findQuery)}"></div></div>
    <div class="pf__scroll"><table class="pf__table pf__issues"><thead><tr><th>Query</th><th class="is-num">Each time</th><th class="is-num">Times run</th><th>Share of all query time</th></tr></thead><tbody>
    ${pg.rows.map(renderPerfIssue).join('')}</tbody></table></div>
    ${list.length ? '' : '<p class="allclear">Nothing matches.</p>'}${pager('perf-queries', pg)}
    <p class="hint">${since}Queries that do the same work share one row, however they are written. The ones that take the most time in all are where a fix pays off most. A “?” or “$1” stands for a value we hide.</p>`;
  drawCharts();
  if (keep !== null) { const i = $('#perf-find-query'); i.focus(); i.setSelectionRange(keep, keep); }
}

function renderPerfLive() {
  const box = $('#perf-live');
  if (!box) return;
  const l = pf.live;
  if (!l) { box.innerHTML = '<p class="hint">Not available.</p>'; return; }
  const total = l.connections.reduce((a, c) => a + c.count, 0);
  // A server with nothing busy has no row below; say that it was asked.
  const servers = (l.servers || []).map((s) => `<b>${esc(s.node)}</b> (${s.primary ? 'primary' : 'replica'}): ${pfNum(s.busy)} busy of ${pfNum(s.open)} open`).join(' · ');
  box.innerHTML = `
    ${servers ? `<p class="hint">${servers}</p>` : ''}
    ${l.running.length ? l.running.map((r) => {
      const key = `${r.node}/${r.pid}/${r.started}`;
      const asked = pf.stopping === key;
      const idle = r.state === 'open, doing nothing';
      return `<div class="pf__run">
        <div class="pf__runtext"><code>${esc(r.query.replace(/\s+/g, ' ').slice(0, 220))}</code>
          <span class="hint">${esc(r.login || '')} in ${esc(r.db || '')} on ${esc(r.node)}, ${esc(r.state)} for ${pfMs(r.seconds * 1000)}</span>
          ${r.blocks ? '<span class="chip chip--sm chip--bad">others are waiting for it</span>' : ''}</div>
        ${state.readOnly ? '' : (asked
          ? `<span class="confirm__row confirm__row--inline"><button type="button" class="btn btn--danger btn--xs" data-perf-stop="${esc(key)}">${idle ? 'Yes, close it' : 'Yes, stop it'}</button><button type="button" class="btn btn--ghost btn--xs" data-perf-keep="1">Keep</button></span>`
          : `<button type="button" class="btn btn--secondary btn--xs" data-perf-ask="${esc(key)}">${idle ? 'Close connection' : 'Stop'}</button>`)}
      </div>`;
    }).join('') : '<p class="allclear">Nothing is running right this moment.</p>'}
    ${l.failed.length ? `<p class="hint">${esc(l.failed.join(', '))} did not answer.</p>` : ''}
    <details class="pf__more"><summary>${total} open connection${total === 1 ? '' : 's'}</summary>
      <div class="dl">${l.connections.map((c) => `<div class="dl__row"><span class="dl__k">${esc(c.login || 'unknown')}</span><span class="dl__v">${pfNum(c.count)} to ${esc(c.db || 'no database')} on ${esc(c.node)}${c.app ? ` from ${esc(c.app)}` : ''}</span></div>`).join('')}</div></details>`;
}

function renderPerfTables() {
  const box = $('#perf-tables');
  if (!box) return;
  const d = pf.data;
  if (!d) { box.innerHTML = pf.error ? PF_NO_DATA : ''; return; }
  if (!d.tables.length) { box.innerHTML = '<p class="hint">This database has no tables yet.</p>'; return; }
  const max = Math.max(...d.tables.map((x) => x.bytes), 1);
  const q = pf.findTable.toLowerCase();
  const pg = pageOf(d.tables.filter((x) => !q || x.name.toLowerCase().includes(q)), pf.tablePage, PF_SIZE);
  pf.tablePage = pg.page;
  const keep = document.activeElement && document.activeElement.id === 'perf-find-table' ? document.activeElement.selectionStart : null;
  const row = (x) => `<tr><td><code>${esc(x.name)}</code></td><td class="is-num">${x.rows === null ? 'not counted' : pfNum(x.rows)}</td>
    <td><span class="pf__share">${bytes(x.bytes)}</span><span class="meter"><i style="width:${Math.max(1, Math.round((x.bytes / max) * 100))}%"></i></span></td>
    <td class="is-num">${esc(x.indexes)} (${bytes(x.index_bytes)})</td><td>${esc(x.last_vacuum || 'not yet')}</td></tr>`;
  const table = (rows) => `<div class="pf__scroll"><table class="pf__table"><thead><tr><th>Table</th><th class="is-num">Rows, about</th><th>Size</th><th class="is-num">Indexes</th><th>Last cleaned up</th></tr></thead><tbody>${rows.map(row).join('')}</tbody></table></div>`;
  box.innerHTML = `<div class="pf__filters pf__filters--end"><div class="pf__pick"><input class="field__input" id="perf-find-table" type="search" placeholder="Find a table" aria-label="Find a table by name" value="${esc(pf.findTable)}"></div></div>
    ${pg.rows.length ? table(pg.rows) : '<p class="allclear">Nothing matches.</p>'}${pager('perf-tables', pg)}`;
  if (keep !== null) { const i = $('#perf-find-table'); i.focus(); i.setSelectionRange(keep, keep); }
}

/* ------------------------------------------------------------- actions -- */

function renderPerfFor(id) { if (id === 'enable') renderPerfTop(); else renderPerfFindings(); }

/* What the server is asked for: one recommendation, or the ones picked. */
const pfAsk = (id) => (id === 'enable' ? {} : (id === 'batch' ? { db: pf.db, ids: [...pf.picked] } : { db: pf.db, id }));

async function perfPlan(id) {
  pf.open = { id, plan: null, error: null };
  renderPerfTop(); renderPerfFindings();
  try {
    const plan = await pfPost(id === 'enable' ? '/api/perf/enable/plan' : '/api/perf/plan', pfAsk(id));
    if (pf.open && pf.open.id === id) pf.open.plan = plan;
  } catch (err) {
    if (pf.open && pf.open.id === id) pf.open.error = err.message;
  }
  renderPerfFor(id);
}

async function perfGo(id, button) {
  const confirm = (($('#perf-confirm') || {}).value || '').trim();
  busy(button, true);
  try {
    const job = await pfPost(id === 'enable' ? '/api/perf/enable' : '/api/perf/apply', Object.assign(pfAsk(id), { confirm }));
    if (id === 'batch') pf.picked.clear();
    pf.open = null; pf.job = job; pf.jobFor = id;
    renderPerfTop(); renderPerfFindings();
    perfPoll(job.id);
  } catch (err) { busy(button, false); toast(err.message, 'bad'); }
}

function perfPoll(jobId) {
  clearInterval(pf.poll);
  pf.poll = setInterval(async () => {
    try { pf.job = await api(`/api/jobs/${jobId}`); } catch (_) { return; }
    renderPerfFor(pf.jobFor);
    if (pf.job.state === 'running') return;
    clearInterval(pf.poll); pf.poll = null;
    const v = jobVerdict(pf.job);
    toast(v.toast, v.kind);
    changed(pf.job);
    loadPerf(true);
  }, 1200);
}

async function perfStop(key, button) {
  const [node, pid, started] = key.split('/');
  const r = ((pf.live || {}).running || []).find((x) => `${x.node}/${x.pid}/${x.started}` === key);
  busy(button, true);
  try {
    await pfPost('/api/perf/stop', { node, pid: Number(pid), started, close: !!(r && r.state === 'open, doing nothing') });
    toast('stopped', 'ok');
  } catch (err) { toast(err.message, 'bad'); }
  pf.stopping = null;
  loadPerfLive();
}

document.addEventListener('click', (e) => {
  const at = (sel) => (e.target.closest ? e.target.closest(sel) : null);
  let b;
  if (at('#perf-refresh')) { loadPerf(); loadPerfLive(); return; }
  if ((b = at('[data-perf-show]'))) {
    const id = b.getAttribute('data-perf-show');
    if (pf.open && pf.open.id === id) return;       // a plan is open in it
    if (pf.shown.has(id)) pf.shown.delete(id); else pf.shown.add(id);
    renderPerfFindings();
    const again = document.querySelector(`[data-perf-show="${CSS.escape(id)}"]`);
    if (again) again.focus();
    return;
  }
  if ((b = at('[data-perf-kind]'))) { pf.kind = b.getAttribute('data-perf-kind'); pf.page = 1; renderPerfFindings(); return; }
  if ((b = at('[data-perf-sort]'))) { pf.sort = b.getAttribute('data-perf-sort'); pf.queryPage = 1; renderPerfList(); return; }
  if ((b = at('[data-perf-metric]'))) { pf.metric = b.getAttribute('data-perf-metric'); renderPerfChart(); return; }
  if ((b = at('[data-perf-range]'))) {
    const r = b.getAttribute('data-perf-range');
    if (r === 'custom') { pf.custom = !pf.custom; renderPerfChart(); } else perfRange(r);
    return;
  }
  if ((b = at('[data-perf-hour]'))) { const h = Number(b.getAttribute('data-perf-hour')); perfZoom(h, h + Math.max(3600, pf.line ? pf.line.step : 0)); return; }
  if ((b = at('[data-perf-move]')) && pf.span) {
    const by = (pf.span[1] - pf.span[0]) * Number(b.getAttribute('data-perf-move'));
    perfZoom(pf.span[0] + by, pf.span[1] + by);
    return;
  }
  if (at('[data-perf-back]')) { perfRange(pf.range); return; }
  if ((b = at('[data-perf-issue]'))) {
    const id = b.getAttribute('data-perf-issue');
    if (pf.openIssues.has(id)) pf.openIssues.delete(id); else pf.openIssues.add(id);
    renderPerfList();
    const again = document.querySelector(`[data-perf-issue="${CSS.escape(id)}"]`);
    if (again) again.focus();
    if (pf.openIssues.has(id)) loadPerfIssue(id);
    return;
  }
  if (at('#perf-none')) { pf.picked.clear(); renderPerfFindings(); return; }
  if ((b = at('[data-pager]'))) {
    const to = Number(b.getAttribute('data-to'));
    const which = b.getAttribute('data-pager');
    if (which === 'perf-findings') { pf.page = to; renderPerfFindings(); }
    else if (which === 'perf-queries') { pf.queryPage = to; renderPerfList(); $('#perf-queries').scrollIntoView({ block: 'start' }); return; }
    else if (which === 'perf-tables') { pf.tablePage = to; renderPerfTables(); }
    else return;
    $('#perf-tabs').scrollIntoView({ block: 'start' });
    return;
  }
  if ((b = at('[data-perf-plan]'))) { perfPlan(b.getAttribute('data-perf-plan')); return; }
  if ((b = at('[data-perf-go]'))) { perfGo(b.getAttribute('data-perf-go'), b); return; }
  if (at('[data-perf-cancel]')) { pf.open = null; renderPerfTop(); renderPerfFindings(); return; }
  if (at('[data-perf-dismiss]')) { pf.job = null; pf.jobFor = null; renderPerfTop(); renderPerfFindings(); return; }
  if ((b = at('[data-perf-ask]'))) { pf.stopping = b.getAttribute('data-perf-ask'); renderPerfLive(); return; }
  if (at('[data-perf-keep]')) { pf.stopping = null; renderPerfLive(); return; }
  if ((b = at('[data-perf-stop]'))) perfStop(b.getAttribute('data-perf-stop'), b);
});

document.addEventListener('change', (e) => {
  if (e.target.id === 'perf-db') {
    Object.assign(pf, { db: e.target.value, open: null, page: 1, queryPage: 1, tablePage: 1, kind: '', line: null, pick: null });
    pf.openIssues.clear(); pf.picked.clear(); pf.shown.clear();
    loadPerf();
  }
  if (e.target.id === 'perf-level') { pf.level = e.target.value; pf.page = 1; renderPerfFindings(); }
  if (e.target.id === 'perf-all') {
    pageOf(pfFindings().list, pf.page, PF_SIZE).rows.filter(pfBatchable)
      .forEach((f) => { if (e.target.checked) pf.picked.add(f.id); else pf.picked.delete(f.id); });
    renderPerfFindings();
  }
  const tick = e.target.getAttribute && e.target.getAttribute('data-perf-tick');
  if (tick) {
    if (e.target.checked) pf.picked.add(tick); else pf.picked.delete(tick);
    if (pf.open && pf.open.id === 'batch') pf.open = null;      // a new choice needs a new plan
    renderPerfFindings();
  }
});

document.addEventListener('input', (e) => {
  if (e.target.id === 'perf-find') { pf.find = e.target.value; pf.page = 1; renderPerfFindings(); }
  if (e.target.id === 'perf-find-query') { pf.findQuery = e.target.value; pf.queryPage = 1; renderPerfList(); }
  if (e.target.id === 'perf-find-table') { pf.findTable = e.target.value; pf.tablePage = 1; renderPerfTables(); }
});

document.addEventListener('submit', (e) => {
  if (e.target.id !== 'perf-custom') return;
  e.preventDefault();
  const f = new FormData(e.target);
  const [a, b] = ['from', 'to'].map((k) => new Date(String(f.get(k))).getTime() / 1000);
  if (!(b > a)) { toast('"To" has to be after "From"', 'warn'); return; }
  if (a > Date.now() / 1000 - 600) { toast('choose a time that has passed', 'warn'); return; }
  perfZoom(a, b);
});

// The table behind the graph is only made when somebody opens it.
document.addEventListener('toggle', (e) => {
  if (e.target.id !== 'perf-astable' || !e.target.open || !pf.line) return;
  const l = pf.line;
  e.target.querySelector('.chart__table').innerHTML = `<table class="pf__table"><thead><tr><th>When</th><th class="is-num">Average</th><th class="is-num">At worst</th><th class="is-num">Queries</th></tr></thead><tbody>
    ${l.points.slice().reverse().map((p) => `<tr><td>${esc(chartWhen(p.at, l.step))}</td><td class="is-num">${pfMs(p.mean_ms)}</td><td class="is-num">${pfMs(p.peak_ms)}</td><td class="is-num">${pfNum(p.calls)}</td></tr>`).join('')}</tbody></table>`;
}, true);

document.addEventListener('ha:page', (e) => {
  const was = pf.on;
  pf.on = e.detail === 'performance';
  if (!pf.on) { clearInterval(pf.liveTimer); return; }
  renderPerfTabs();
  // From one tab to another: nothing to ask the database again.
  if (was) { if (perfTab() === 'running') loadPerfLive(); if (perfTab() === 'queries') drawCharts(); return; }
  clearInterval(pf.liveTimer);
  loadPerf(!!pf.data);
  loadPerfLive();
  // An open list or a question on screen is left alone.
  pf.liveTimer = setInterval(() => {
    if (!document.hidden && perfTab() === 'running' && !pf.stopping && !$('#perf-live details[open]')) loadPerfLive();
  }, 4000);
});
