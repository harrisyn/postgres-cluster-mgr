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
  showIdeas: false,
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
  renderPerfLive();
}

/* ----------------------------------------------------------- rendering -- */

function renderPerf() {
  renderPerfTop();
  renderPerfFindings();
  renderPerfQueries();
  renderPerfTables();
}

function pfTile(k, v, cls, hint) {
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
      ${pfTile('To improve', todo ? String(todo) : 'Nothing', s.now ? 'is-bad' : (todo ? 'is-warn' : 'is-ok'), s.now ? `${s.now} worth fixing now` : (todo ? 'none urgent' : (tracked ? 'this database looks healthy' : 'turn on query tracking to see more')))}
      ${pfTile('Slowest query', slow ? pfMs(slow.mean_ms) : '—', slow && slow.mean_ms >= 500 ? 'is-warn' : '', slow ? 'on average, each time it runs' : (tracked ? 'no queries recorded yet' : 'needs query tracking'))}
      ${pfTile('Served from memory', pfPct(cache), cache !== null && cache !== undefined && cache < 0.95 ? 'is-warn' : '', 'reading from disk is far slower; 99% is good')}
      ${pfTile('Size', bytes(s.bytes), '', `${s.connections} open connection${s.connections === 1 ? '' : 's'}`)}
    </div>
    ${pf.error ? `<div class="notice notice--warning pf__gap"><div class="notice__icon">!</div><div><h3 class="notice__title">These numbers are from the last check that worked</h3><p class="notice__detail">${esc(pf.error)}</p></div></div>` : ''}
    ${d.nodes_missing.length ? `<div class="notice notice--warning pf__gap"><div class="notice__icon">!</div><div><h3 class="notice__title">${esc(d.nodes_missing.join(', '))} did not answer</h3><p class="notice__detail">Reads that ran there are missing below, so nothing is called unused until every server answers.</p></div></div>` : ''}
    ${renderPerfTracking(d)}`;
}

function renderPerfTracking(d) {
  const tr = d.tracking;
  const running = pf.jobFor === 'enable' && pf.job;
  if (running) return `<div class="pf__gap">${renderPerfJob()}</div>`;
  if (tr.state === 'on') return '';
  const words = {
    off: ['See which queries are slow', 'PostgreSQL can keep count of every query: how often it runs and how long it takes. That is how this page finds slow queries and the indexes that fix them. It comes with PostgreSQL and is safe to leave on. Values inside queries, such as names, are never shown here.'],
    finish: ['Almost there', 'Query tracking is running on the primary. One more step makes it readable for every database. No restart is needed.'],
    partial: ['One server is not tracked yet', `${tr.nodes.filter((n) => n.reachable && !n.loaded).map((n) => n.name).join(', ')} does not record its queries, so reads that run there are missing here.`],
  }[tr.state] || ['Query tracking', (tr.problems || []).join('; ')];
  const open = pf.open && pf.open.id === 'enable';
  return `<div class="pf__turnon">
    <h3 class="pf__h3">${esc(words[0])}</h3><p class="pf__p">${esc(words[1])}</p>
    ${open ? renderPerfPlan('enable', 'Turn on query tracking')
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

function renderPerfJob() {
  const j = pf.job;
  const chip = { ok: ['chip--ok', 'done'], failed: ['chip--bad', 'stopped'] }[j.state] || ['chip--warn', 'running'];
  const undo = (j.result && j.result.undo) || [];
  return `<div class="plan"><div class="plan__head"><span class="plan__title">${j.state === 'ok' ? 'Done' : (j.state === 'failed' ? 'It stopped' : 'Working on it')}</span>
      <span class="chip ${chip[0]}"><i class="chip__dot"></i>${chip[1]}</span></div>${stepTracker(j)}</div>
    ${j.error ? `<div class="blocked"><p class="blocked__msg">${esc(j.error)}</p></div>` : ''}
    ${j.state === 'ok' && undo.length ? `<p class="hint">To undo it later, run <code>${esc(undo.join(' '))}</code>. It is also in the Activity log.</p>` : ''}
    ${j.state === 'running' ? '<p class="hint">You can leave this page; it carries on.</p>' : '<div class="actions actions--start"><button type="button" class="btn btn--ghost btn--sm" data-perf-dismiss="1">Close</button></div>'}`;
}

function renderPerfFindings() {
  const box = $('#perf-findings');
  if (!box) return;
  const d = pf.data;
  if (!d) { box.innerHTML = pf.error ? PF_NO_DATA : '<div class="skeleton" style="height:80px"></div>'; return; }
  const job = pf.job && pf.jobFor && pf.jobFor !== 'enable' ? renderPerfJob() : '';
  const main = d.findings.filter((f) => f.level !== 'idea');
  const ideas = d.findings.filter((f) => f.level === 'idea');
  const tracked = d.tracking.state === 'on' || d.tracking.state === 'partial';
  box.innerHTML = `${job}
    ${main.map(renderPerfFinding).join('') || `<p class="allclear"><span class="chip chip--ok"><i class="chip__dot"></i>all clear</span> ${tracked ? 'Nothing needs your attention.' : 'Nothing found so far. Turn on query tracking to check for missing indexes too.'}</p>`}
    ${ideas.length ? `<div class="actions actions--start"><button type="button" class="btn btn--ghost btn--sm" id="perf-ideas">${pf.showIdeas ? 'Hide' : 'Show'} ${ideas.length} more idea${ideas.length === 1 ? '' : 's'}</button></div>${pf.showIdeas ? ideas.map(renderPerfFinding).join('') : ''}` : ''}`;
}

function renderPerfFinding(f) {
  const lv = PF_LEVEL[f.level] || PF_LEVEL.idea;
  const open = pf.open && pf.open.id === f.id;
  const busyJob = pf.job && pf.job.state === 'running';
  return `<article class="pf__card pf__card--${esc(f.level)}">
    <div class="pf__cardhead"><h3 class="pf__h3">${esc(f.title)}</h3><span class="chip chip--sm ${lv[0]}">${lv[1]}</span></div>
    <p class="pf__p">${esc(f.why)}</p>
    ${f.evidence && f.evidence.length ? `<ul class="pf__evidence">${f.evidence.map((e) => `<li>${esc(e)}</li>`).join('')}</ul>` : ''}
    ${f.note ? `<p class="hint">${esc(f.note)}</p>` : ''}
    ${f.sql.length ? `<details class="pf__more"><summary>${f.action ? 'The exact command' : 'The commands to use'}</summary><pre class="pf__sql">${esc(f.sql.join('\n'))}</pre>${f.undo.length ? `<p class="hint">To undo it:</p><pre class="pf__sql">${esc(f.undo.join('\n'))}</pre>` : ''}</details>` : ''}
    ${open ? renderPerfPlan(f.id, f.action.label)
      : (f.action && !state.readOnly ? `<div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-perf-plan="${esc(f.id)}"${busyJob ? ' disabled' : ''}>${esc(f.action.label)}</button></div>` : '')}
  </article>`;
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
  box.innerHTML = `${chart}
    <div class="pf__scroll"><table class="pf__table"><thead><tr><th>Query</th><th class="is-num">Each time</th><th class="is-num">Times run</th><th>Share of all query time</th></tr></thead><tbody>
    ${d.queries.map((x) => `<tr><td><details class="pf__q"><summary><code>${esc(x.query.replace(/\s+/g, ' ').slice(0, 160))}</code></summary><pre class="pf__sql">${esc(x.query)}</pre>
      <p class="hint">Returns or changes ${pfNum(x.rows)} row${Math.round(x.rows) === 1 ? '' : 's'} each time.${x.cached !== null ? ` ${pfPct(x.cached)} read from memory.` : ''}${x.logins.length ? ` Run by ${esc(x.logins.join(', '))}.` : ''}${x.nodes.length ? ` On ${esc(x.nodes.join(', '))}.` : ''} In total ${pfMs(x.total_ms)}.</p></details></td>
      <td class="is-num${x.mean_ms >= 500 ? ' is-bad' : ''}">${pfMs(x.mean_ms)}</td><td class="is-num">${pfNum(x.calls)}</td>
      <td><span class="pf__share">${pfPct(x.share)}</span><span class="meter"><i style="width:${Math.max(1, Math.round(x.share * 100))}%"></i></span></td></tr>`).join('')}
    </tbody></table></div>
    <p class="hint">${d.since ? `Counted since ${esc(new Date(d.since * 1000).toLocaleString())}. ` : ''}The top of the list is where the database spends its time, so that is where a fix pays off most. A “?” or “$1” stands for a value we hide.</p>`;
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
  const small = d.tables.slice(0, 10);
  const row = (x) => `<tr><td><code>${esc(x.name)}</code></td><td class="is-num">${x.rows === null ? 'not counted' : pfNum(x.rows)}</td>
    <td><span class="pf__share">${bytes(x.bytes)}</span><span class="meter"><i style="width:${Math.max(1, Math.round((x.bytes / max) * 100))}%"></i></span></td>
    <td class="is-num">${esc(x.indexes)} (${bytes(x.index_bytes)})</td><td>${esc(x.last_vacuum || 'not yet')}</td></tr>`;
  const table = (rows) => `<div class="pf__scroll"><table class="pf__table"><thead><tr><th>Table</th><th class="is-num">Rows, about</th><th>Size</th><th class="is-num">Indexes</th><th>Last cleaned up</th></tr></thead><tbody>${rows.map(row).join('')}</tbody></table></div>`;
  box.innerHTML = table(small) + (d.tables.length > 10 ? `<details class="pf__more"><summary>${d.tables.length - 10} more</summary>${table(d.tables.slice(10))}</details>` : '');
}

/* ------------------------------------------------------------- actions -- */

function renderPerfFor(id) { if (id === 'enable') renderPerfTop(); else renderPerfFindings(); }

async function perfPlan(id) {
  pf.open = { id, plan: null, error: null };
  renderPerfTop(); renderPerfFindings();
  try {
    const plan = await pfPost(id === 'enable' ? '/api/perf/enable/plan' : '/api/perf/plan', id === 'enable' ? {} : { db: pf.db, id });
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
    const job = await pfPost(id === 'enable' ? '/api/perf/enable' : '/api/perf/apply', id === 'enable' ? { confirm } : { db: pf.db, id, confirm });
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
    toast(pf.job.state === 'ok' ? 'done' : (pf.job.error || 'it stopped'), pf.job.state === 'ok' ? 'ok' : 'bad');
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
  if (at('#perf-ideas')) { pf.showIdeas = !pf.showIdeas; renderPerfFindings(); return; }
  if ((b = at('[data-perf-plan]'))) { perfPlan(b.getAttribute('data-perf-plan')); return; }
  if ((b = at('[data-perf-go]'))) { perfGo(b.getAttribute('data-perf-go'), b); return; }
  if (at('[data-perf-cancel]')) { pf.open = null; renderPerfTop(); renderPerfFindings(); return; }
  if (at('[data-perf-dismiss]')) { pf.job = null; pf.jobFor = null; renderPerfTop(); renderPerfFindings(); return; }
  if ((b = at('[data-perf-ask]'))) { pf.stopping = b.getAttribute('data-perf-ask'); renderPerfLive(); return; }
  if (at('[data-perf-keep]')) { pf.stopping = null; renderPerfLive(); return; }
  if ((b = at('[data-perf-stop]'))) perfStop(b.getAttribute('data-perf-stop'), b);
});

document.addEventListener('change', (e) => {
  if (e.target.id === 'perf-db') { pf.db = e.target.value; pf.open = null; loadPerf(); }
  if (e.target.id === 'perf-window') { pf.window = e.target.value; loadPerf(); }
});

document.addEventListener('ha:page', (e) => {
  clearInterval(pf.liveTimer);
  if (e.detail !== 'performance') return;
  loadPerf(!!pf.data);
  loadPerfLive();
  // An open list or a question on screen is left alone.
  pf.liveTimer = setInterval(() => {
    if (!document.hidden && !pf.stopping && !$('#perf-live details[open]')) loadPerfLive();
  }, 4000);
});
