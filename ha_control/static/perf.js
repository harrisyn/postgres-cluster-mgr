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
  db: null, window: 'all',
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
  const q = new URLSearchParams({ window: pf.window });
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
  const slow = d.queries.length ? d.queries.reduce((a, b) => (b.mean_ms > a.mean_ms ? b : a)) : null;
  const cache = s.cache_hit;
  box.innerHTML = `
    <div class="pf__bar">
      <label class="field pf__db"><span class="field__label">Database</span>
        <select class="field__input" id="perf-db">${d.databases.map((x) => `<option value="${esc(x.name)}"${x.name === d.db ? ' selected' : ''}>${esc(x.name)}</option>`).join('')}</select></label>
      <button type="button" class="btn btn--secondary btn--sm${pf.loading ? ' is-busy' : ''}" id="perf-refresh">Check again</button>
    </div>
    <div class="stats">
      ${pfTile('To improve', todo ? String(todo) : 'Nothing', s.now ? 'is-bad' : (todo ? 'is-warn' : 'is-ok'), s.now ? `${s.now} worth fixing now` : (todo ? 'none urgent' : (tracked ? 'this database looks healthy' : 'turn on query tracking to see more')), 'improve')}
      ${pfTile('Slowest query', slow ? pfMs(slow.mean_ms) : '—', slow && slow.mean_ms >= 500 ? 'is-warn' : '', slow ? 'on average, each time it runs' : (tracked ? 'no queries recorded yet' : 'needs query tracking'), 'queries')}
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

function renderPerfFindings() {
  const box = $('#perf-findings');
  if (!box) return;
  const d = pf.data;
  if (!d) { box.innerHTML = pf.error ? PF_NO_DATA : '<div class="skeleton" style="height:80px"></div>'; return; }
  const job = pf.job && pf.jobFor && pf.jobFor !== 'enable' ? `<div class="pf__job">${renderPerfJob()}</div>` : '';
  const tracked = d.tracking.state === 'on' || d.tracking.state === 'partial';
  if (!d.findings.length) {
    box.innerHTML = `${job}<p class="allclear"><span class="chip chip--ok"><i class="chip__dot"></i>all clear</span> ${tracked ? 'Nothing needs your attention.' : 'Nothing found so far. Turn on query tracking to check for missing indexes too.'}</p>`;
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
    ${pager('perf-findings', pg)}`;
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
  const slow = d ? d.queries.filter((x) => x.mean_ms >= PF_SLOW).length : 0;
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

function renderPerfQueries() {
  const box = $('#perf-queries');
  if (!box) return;
  const d = pf.data;
  if (!d) { box.innerHTML = pf.error ? PF_NO_DATA : ''; return; }
  $('#perf-window').innerHTML = PF_WINDOWS.map(([v, t]) => `<option value="${v}"${v === pf.window ? ' selected' : ''}>${t}</option>`).join('');
  const tracked = d.tracking.state === 'on' || d.tracking.state === 'partial';
  if (!tracked) { box.innerHTML = '<p class="hint">Turn on query tracking above to see them.</p>'; return; }
  const trend = (d.trend || []).filter((p) => p.mean_ms !== null).map((p) => [p.at, p.mean_ms]);
  const max = Math.max(...trend.map((p) => p[1]), 0);
  const chart = trend.length > 1 ? `<div class="lagrow"><span class="lagrow__name">Average query</span>${sparkline(trend, 0).replace('replication lag trend', 'average query time over the last day')}<span class="lagrow__now">${pfMs(trend[trend.length - 1][1])} now, ${pfMs(max)} at worst in the last 24 hours</span></div>` : '';
  if (!d.queries.length) {
    box.innerHTML = `${chart}<p class="hint">${pf.window === 'all' ? 'No queries recorded yet.' : (d.history ? 'Nothing recorded for this period yet. The history fills up from the moment tracking is on; “All recorded” shows what there is.' : 'The query history is turned off in Settings.')}</p>`;
    return;
  }
  const q = pf.findQuery.toLowerCase();
  const by = { total: (x) => x.total_ms, mean: (x) => x.mean_ms, calls: (x) => x.calls }[pf.sort];
  const list = d.queries.filter((x) => !q || x.query.toLowerCase().includes(q)).sort((a, b) => by(b) - by(a));
  const pg = pageOf(list, pf.queryPage, PF_SIZE);
  pf.queryPage = pg.page;
  const keep = document.activeElement && document.activeElement.id === 'perf-find-query' ? document.activeElement.selectionStart : null;
  box.innerHTML = `${chart}
    <div class="pf__filters">${filterChips('perf-sort', [['total', 'Most time in all'], ['mean', 'Slowest each time'], ['calls', 'Run most often']], pf.sort)}
      <div class="pf__pick"><input class="field__input" id="perf-find-query" type="search" placeholder="Find in the queries" aria-label="Find in the queries" value="${esc(pf.findQuery)}"></div></div>
    <div class="pf__scroll"><table class="pf__table"><thead><tr><th>Query</th><th class="is-num">Each time</th><th class="is-num">Times run</th><th>Share of all query time</th></tr></thead><tbody>
    ${pg.rows.map((x) => `<tr><td><details class="pf__q"><summary><code>${esc(x.query.replace(/\s+/g, ' ').slice(0, 160))}</code></summary><pre class="pf__sql">${esc(x.query)}</pre>
      <p class="hint">Returns or changes ${pfNum(x.rows)} row${Math.round(x.rows) === 1 ? '' : 's'} each time.${x.cached !== null ? ` ${pfPct(x.cached)} read from memory.` : ''}${x.logins.length ? ` Run by ${esc(x.logins.join(', '))}.` : ''}${x.nodes.length ? ` On ${esc(x.nodes.join(', '))}.` : ''} In total ${pfMs(x.total_ms)}.</p></details></td>
      <td class="is-num${x.mean_ms >= 500 ? ' is-bad' : ''}">${pfMs(x.mean_ms)}</td><td class="is-num">${pfNum(x.calls)}</td>
      <td><span class="pf__share">${pfPct(x.share)}</span><span class="meter"><i style="width:${Math.max(1, Math.round(x.share * 100))}%"></i></span></td></tr>`).join('')}
    </tbody></table></div>
    ${list.length ? '' : '<p class="allclear">Nothing matches.</p>'}${pager('perf-queries', pg)}
    <p class="hint">${d.since ? `Counted since ${esc(new Date(d.since * 1000).toLocaleString())}. ` : ''}The queries that take the most time in all are where a fix pays off most. A “?” or “$1” stands for a value we hide.</p>`;
  if (keep !== null) { const i = $('#perf-find-query'); i.focus(); i.setSelectionRange(keep, keep); }
}

function renderPerfLive() {
  const box = $('#perf-live');
  if (!box) return;
  const l = pf.live;
  if (!l) { box.innerHTML = '<p class="hint">Not available.</p>'; return; }
  const total = l.connections.reduce((a, c) => a + c.count, 0);
  box.innerHTML = `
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
    loadActivity();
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
  if ((b = at('[data-perf-sort]'))) { pf.sort = b.getAttribute('data-perf-sort'); pf.queryPage = 1; renderPerfQueries(); return; }
  if (at('#perf-none')) { pf.picked.clear(); renderPerfFindings(); return; }
  if ((b = at('[data-pager]'))) {
    const to = Number(b.getAttribute('data-to'));
    const which = b.getAttribute('data-pager');
    if (which === 'perf-findings') { pf.page = to; renderPerfFindings(); }
    else if (which === 'perf-queries') { pf.queryPage = to; renderPerfQueries(); }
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
    Object.assign(pf, { db: e.target.value, open: null, page: 1, queryPage: 1, tablePage: 1, kind: '' });
    pf.picked.clear(); pf.shown.clear();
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
  if (e.target.id === 'perf-window') { pf.window = e.target.value; loadPerf(); }
});

document.addEventListener('input', (e) => {
  if (e.target.id === 'perf-find') { pf.find = e.target.value; pf.page = 1; renderPerfFindings(); }
  if (e.target.id === 'perf-find-query') { pf.findQuery = e.target.value; pf.queryPage = 1; renderPerfQueries(); }
  if (e.target.id === 'perf-find-table') { pf.findTable = e.target.value; pf.tablePage = 1; renderPerfTables(); }
});

document.addEventListener('ha:page', (e) => {
  const was = pf.on;
  pf.on = e.detail === 'performance';
  if (!pf.on) { clearInterval(pf.liveTimer); return; }
  renderPerfTabs();
  // From one tab to another: nothing to ask the database again.
  if (was) { if (perfTab() === 'running') loadPerfLive(); return; }
  clearInterval(pf.liveTimer);
  loadPerf(!!pf.data);
  loadPerfLive();
  // An open list or a question on screen is left alone.
  pf.liveTimer = setInterval(() => {
    if (!document.hidden && perfTab() === 'running' && !pf.stopping && !$('#perf-live details[open]')) loadPerfLive();
  }, 4000);
});
