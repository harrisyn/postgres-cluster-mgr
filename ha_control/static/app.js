/* ==========================================================================
   HA Control — console client

   One rule runs through this file: nothing that matters lives in the
   browser. The session is an httpOnly cookie, the CSRF token is a
   per-session nonce, and every value rendered here comes from the
   server. All interpolated text is escaped before it reaches the DOM.
   ========================================================================== */
'use strict';

const state = {
  csrf: null,
  user: null,
  readOnly: false,
  configured: true,
  status: null,
  plan: null,
  planTarget: null,
  replicaPlan: null,
  job: null,
  poll: null,
  creds: { data: null, rotate: null, remove: null, shown: null, rekey: null },
  mesh: { data: null, plan: null, payload: null },
  autofail: { data: null, editing: false },
};

/* ----------------------------------------------------------- utilities -- */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function bytes(n) {
  if (n === null || n === undefined) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let v = Number(n);
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return i === 0 ? `${v} B` : `${v.toFixed(1)} ${units[i]}`;
}

function clock(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function toast(message, kind) {
  // A fresh install has no servers: the views say so themselves, so the
  // "no servers yet" answers of the background loaders are not news.
  if (/^there are no servers yet/.test(String(message || ''))) return;
  const box = document.createElement('div');
  box.className = `toast${kind ? ` toast--${kind}` : ''}`;
  box.textContent = message;
  $('#toasts').appendChild(box);
  setTimeout(() => {
    box.style.opacity = '0';
    box.style.transform = 'translateY(6px)';
    box.style.transition = 'opacity .3s, transform .3s';
    setTimeout(() => box.remove(), 320);
  }, 5200);
}

function busy(button, on) {
  if (!button) return;
  button.classList.toggle('is-busy', !!on);
  button.disabled = !!on;
}

/* ----------------------------------------------------------------- api -- */

async function api(path, options) {
  const opts = Object.assign({ headers: {} }, options || {});
  opts.headers = Object.assign({}, opts.headers);
  if (state.csrf && opts.method && opts.method !== 'GET') {
    opts.headers['X-CSRF-Token'] = state.csrf;
  }
  opts.credentials = 'same-origin';
  opts.cache = 'no-store';

  const res = await fetch(path, opts);
  let body = null;
  try { body = await res.json(); } catch (_) { body = null; }

  if (res.status === 401) {
    showLogin();
    throw new Error((body && body.error) || 'the session has expired');
  }
  if (!res.ok) {
    const err = new Error((body && body.error) || `request failed (${res.status})`);
    err.status = res.status;
    err.body = body;
    throw err;
  }
  return body;
}

/* ---------------------------------------------------------------- boot -- */

async function boot() {
  let session;
  try {
    session = await api('/api/session');
  } catch (err) {
    showLogin();
    return;
  }
  state.csrf = session.csrf;
  state.configured = session.status.configured;
  state.readOnly = !!session.read_only;

  if (session.authenticated) {
    state.user = session.username;
    showConsole();
    await Promise.all([loadStatus(), loadActivity(), loadCredentials(),
                       loadServers(), loadNodes(), loadSetup(), loadMonitor(), loadSync(), loadCopies(), loadAutofail()]);
    startActivityPoll();
    startAutofailPoll();
    startMonitorPoll();
  } else {
    showLogin();
    renderLoginStatus(session.status);
  }
}

/* ---------------------------------------------------------------- views -- */

function showLogin() {
  $('#console').hidden = true;
  $('#login').hidden = false;
  $('#login-username').focus();
}

function showConsole() {
  $('#login').hidden = true;
  $('#console').hidden = false;
  $('#tb-user').textContent = state.user || 'operator';
  showPage(currentPage() || 'overview');
}

/*
   Pages. Each sidebar entry shows one .page section; the hash keeps the
   choice across reloads (#/servers). Every panel stays in the document,
   so the loaders render into hidden pages too and switching is instant.
*/

const PAGES = {
  overview: ['Cluster', 'Overview'],
  architecture: ['Cluster', 'Architecture'],
  servers: ['Cluster', 'Servers'],
  cloud: ['Cluster', 'Cloud servers'],
  replication: ['Cluster', 'Replication'],
  copies: ['Cluster', 'Read copies'],
  monitoring: ['Cluster', 'Monitoring'],
  performance: ['Cluster', 'Performance'],
  backups: ['Cluster', 'Backups'],
  upgrades: ['Cluster', 'Upgrades'],
  setup: ['Manage', 'Setup'],
  network: ['Manage', 'Network'],
  credentials: ['Manage', 'Credentials'],
  terminal: ['Manage', 'Terminal'],
  logs: ['Manage', 'Logs'],
  activity: ['Manage', 'Activity'],
  settings: ['Manage', 'Settings'],
};

function currentPage() {
  const m = /^#\/([a-z]+)/.exec(location.hash || '');
  return m && PAGES[m[1]] ? m[1] : null;
}

function showPage(name) {
  if (!PAGES[name]) name = 'overview';
  // A password shown once does not survive leaving the page.
  if (name !== 'credentials' && state.creds.shown) { state.creds.shown = null; renderAppLogins(); }
  $$('.page[data-page]').forEach((p) => { p.hidden = p.dataset.page !== name; });
  // Once the cluster is set up, Setup is reached from the Overview page.
  const shown = name === 'setup' && $('#nav-setup').hidden ? 'overview' : name;
  $$('.nav__item[data-nav]').forEach((a) => {
    const on = a.dataset.nav === shown;
    a.classList.toggle('is-active', on);
    if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
  $('#page-crumbs').textContent = PAGES[name][0];
  $('#page-title').textContent = PAGES[name][1];
  document.title = `${PAGES[name][1]} · HA Control`;
  document.dispatchEvent(new CustomEvent('ha:page', { detail: name }));
}

function setBadge(page, count, info) {
  const b = $(`#badge-${page}`);
  if (!b) return;
  b.hidden = !count;
  b.textContent = count ? String(count) : '';
  b.classList.toggle('nav__badge--info', !!info);
  // On a phone the badges are inside the closed menu: flag its button.
  const urgent = $$('.nav__badge').some((x) => !x.hidden && !x.classList.contains('nav__badge--info'));
  $('#menu-dot').hidden = !urgent;
  $('#btn-menu').setAttribute('aria-label', urgent ? 'Open menu, something needs attention' : 'Open menu');
}

/* The menu on narrow screens. On wide ones the sidebar is always there. */

const narrow = window.matchMedia('(max-width: 860px)');

function setMenu(open, refocus = true) {
  const shell = $('#console');
  if (open === shell.classList.contains('is-nav-open')) return;
  shell.classList.toggle('is-nav-open', open);
  $('#nav-scrim').hidden = !open;
  $('#btn-menu').setAttribute('aria-expanded', String(open));
  // Keep the keyboard and screen readers inside the open menu.
  $('.main').inert = open;
  $('#mobilebar').inert = open;
  if (open) $('#btn-menu-close').focus();
  else if (refocus) $('#btn-menu').focus();
}

function initMenu() {
  $('#btn-menu').addEventListener('click', () => setMenu(true));
  $('#btn-menu-close').addEventListener('click', () => setMenu(false));
  $('#nav-scrim').addEventListener('click', () => setMenu(false));
  $('#btn-logout').addEventListener('click', () => setMenu(false, false));
  // Also closes when the page already on screen is picked again.
  $('.nav').addEventListener('click', (ev) => {
    if (!ev.target.closest('.nav__item') || !narrow.matches) return;
    setMenu(false);
    window.scrollTo(0, 0);
  });
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape') setMenu(false); });
  narrow.addEventListener('change', () => setMenu(false, false));
}

function renderLoginStatus(status) {
  const box = $('#login-status');
  const list = $('#login-status-list');
  if (!status) { box.hidden = true; return; }
  box.hidden = false;
  const rows = [];
  if (!status.configured) {
    rows.push(['is-bad', 'no UI credential is configured — the management API is closed']);
  } else {
    rows.push(['', 'a credential is configured — sign in to continue']);
  }
  (status.warnings || []).forEach((w) => {
    const bad = /closed|not set|shorter/i.test(w);
    rows.push([bad ? 'is-bad' : '', w]);
  });
  list.innerHTML = rows
    .map(([cls, text]) => `<li class="${cls}">${esc(text)}</li>`)
    .join('');
}

/* -------------------------------------------------------------- status -- */

async function loadStatus(force) {
  const stamp = $('#tb-updated');
  if (stamp) stamp.textContent = 'reading…';
  try {
    const data = await api(`/api/status${force ? '?refresh=1' : ''}`);
    state.status = data;
    state.readOnly = !!data.read_only;
    renderTop(data);
    renderRail(data);
    renderPooler(data);
    renderNotices(data);
    renderSwitchPanel(data);
    renderReplicaPanel(data);
    renderRejoinPanel(data);
    loadAutofail();
    const t = new Date(data.generated_at);
    stamp.textContent = `updated ${isNaN(t.getTime()) ? '' : clock(data.generated_at)}`;
  } catch (err) {
    stamp.textContent = 'unavailable';
    toast(err.message, 'bad');
  }
}

function renderTop(d) {
  const chips = [];
  const primary = d.nodes.find((n) => n.name === d.actual_primary)
    || d.nodes.find((n) => n.role === 'primary');
  if (primary) {
    chips.push(`<span class="chip chip--primary"><i class="chip__dot"></i>${esc(primary.name)} primary</span>`);
  } else {
    chips.push('<span class="chip chip--bad"><i class="chip__dot"></i>no primary</span>');
  }
  const up = d.nodes.filter((n) => n.reachable).length;
  const total = d.nodes.length;
  const cls = up === total ? 'chip--ok' : (up === 0 ? 'chip--bad' : 'chip--warn');
  chips.push(`<span class="chip ${cls}"><i class="chip__dot"></i>${up}/${total} reachable</span>`);

  if (d.pooler) {
    chips.push(`<span class="chip ${d.pooler.reachable ? 'chip--info' : 'chip--warn'}"><i class="chip__dot"></i>pooler ${esc(d.pooler.reachable ? 'up' : 'unreachable')}</span>`);
  }
  const fence = d.fencing || {};
  chips.push(`<span class="chip ${fence.reachable ? 'chip--ok' : 'chip--bad'}" title="the app must be able to fence the primary over SSH before it may promote a new one"><i class="chip__dot"></i>fencing ${esc(fence.reachable ? 'available' : 'unavailable')}</span>`);

  if (d.read_only) {
    chips.push('<span class="chip chip--warn"><i class="chip__dot"></i>read-only mode</span>');
  }
  if (d.primary !== d.actual_primary && d.actual_primary) {
    chips.push(`<span class="chip chip--warn"><i class="chip__dot"></i>config drift</span>`);
  }

  $('#tb-state').innerHTML = chips.join('');
  $('#tb-cluster').textContent = `${d.primary} · ${d.nodes.length} nodes`;
  renderStats(d);
  const blocked = (d.assessments || []).filter((a) => a.severity === 'blocked').length;
  setBadge('overview', blocked);
}

function renderStats(d) {
  const box = $('#overview-stats');
  if (!box) return;
  const replicas = d.nodes.filter((n) => n.reachable && !n.writable);
  // The primary carries the lag of the replica that is furthest behind.
  const lags = d.nodes.map((n) => n.lag_bytes).filter((v) => typeof v === 'number');
  const worst = lags.length ? Math.max(...lags) : null;
  const up = d.nodes.filter((n) => n.reachable).length;
  const firing = state.monitor && state.monitor.data ? (state.monitor.data.firing || []).length : null;
  const tile = (k, v, cls) => `<div class="stat"><span class="stat__k">${esc(k)}</span><span class="stat__v ${cls || ''}">${esc(v)}</span></div>`;
  box.innerHTML = [
    tile('Primary', d.actual_primary || 'none', d.actual_primary ? '' : 'is-bad'),
    tile('Nodes reachable', `${up} of ${d.nodes.length}`, up === d.nodes.length ? 'is-ok' : 'is-warn'),
    tile('Replicas', String(replicas.length), replicas.length ? '' : 'is-warn'),
    tile('Worst lag', worst === null ? '—' : bytes(worst), worst === null ? '' : (worst > 16 * 1024 * 1024 ? 'is-warn' : 'is-ok')),
    tile('Alerts firing', firing === null ? '—' : String(firing), firing ? 'is-bad' : (firing === 0 ? 'is-ok' : '')),
  ].join('');
}

function renderRail(d) {
  const rail = $('#rail');
  if (!rail || rail.dataset.retired) return;
  if (!d.nodes.length) {
    rail.innerHTML = '<p class="hint">No nodes are configured.</p>';
    return;
  }
  const html = d.nodes.map((n, i) => {
    const isDown = !n.reachable;
    const isPrimary = n.writable;
    const isReadOnly = !isDown && !isPrimary && n.in_recovery === false;
    const cls = isDown ? 'node node--down'
      : (isPrimary ? 'node node--primary'
        : (isReadOnly ? 'node node--readonly' : 'node node--replica'));
    const lag = n.lag_bytes === null || n.lag_bytes === undefined
      ? '<span class="kv__v is-dim">—</span>'
      : `<span class="kv__v">${esc(bytes(n.lag_bytes))}</span>`;
    const lagSub = n.lag_seconds === null || n.lag_seconds === undefined
      ? ''
      : `<span class="kv__k">${esc(n.lag_seconds.toFixed(1))}s behind</span>`;
    const hints = n.wal_log_hints === 'on'
      ? '<span class="kv__v is-ok">on</span>'
      : '<span class="kv__v is-warn">off</span>';
    const checks = n.data_checksums
      ? '<span class="kv__v is-ok">on</span>'
      : '<span class="kv__v is-dim">off</span>';
    const rewind = n.can_rewind
      ? '<span class="kv__v is-ok">possible</span>'
      : '<span class="kv__v is-warn">base backup</span>';

    const role = isDown ? 'unreachable' : (isPrimary ? 'primary'
      : (isReadOnly ? 'read-only' : 'replica'));

    return `
      <article class="${cls}" style="animation-delay:${(i * 70) + 40}ms">
        ${i > 0 ? '<span class="node__link" title="replicates from the node on the left">→</span>' : ''}
        <div class="node__head">
          <span class="node__name">${esc(n.name)}</span>
          <span class="node__role">${esc(role)}</span>
        </div>
        <div class="node__addr">${esc(n.host)}<span>:${esc(n.port)}</span></div>
        <div class="node__grid">
          <div class="kv"><span class="kv__k">version</span><span class="kv__v">${esc(n.version || '—')}</span></div>
          <div class="kv"><span class="kv__k">lag</span>${lag}${lagSub}</div>
          <div class="kv"><span class="kv__k">wal_log_hints</span>${hints}</div>
          <div class="kv"><span class="kv__k">checksums</span>${checks}</div>
          <div class="kv"><span class="kv__k">rewind</span>${rewind}</div>
          <div class="kv"><span class="kv__k">databases</span><span class="kv__v">${esc((n.databases || []).join(', ') || '—')}</span></div>
        </div>
      </article>`;
  }).join('');
  rail.innerHTML = html;

  $('#cluster-note').textContent = d.actual_primary
    ? `${d.actual_primary} is accepting writes`
    : 'no node is accepting writes';
}

function renderPooler(d) {
  const box = $('#pooler');
  // The architecture tree draws PgDog now; this strip is kept for
  // pages that still carry it.
  if (!box || box.dataset.retired) return;
  const p = d.pooler;
  if (!p) { box.hidden = true; return; }
  box.hidden = false;
  const pools = (p.pools || []).map((pool) => {
    const cls = pool.role === 'primary' ? 'pooler__pool is-primary' : 'pooler__pool';
    return `<span class="${cls}">${esc(pool.database)} → ${esc(pool.host)}:${esc(pool.port)} <em>${esc(pool.role || '?')}</em></span>`;
  }).join('');
  box.innerHTML = `
    <span class="pooler__title">Pooler</span>
    <span class="pooler__pool">${esc(p.host)}:${esc(p.port)}</span>
    <span class="chip ${p.reachable ? 'chip--info' : 'chip--bad'}"><i class="chip__dot"></i>${esc(p.reachable ? 'reachable' : 'unreachable')}</span>
    <span class="pooler__pools">${pools}</span>
    ${p.primary ? `<span class="pooler__pool">sees primary ${esc(p.primary)}</span>` : ''}`;
}

function renderNotices(d) {
  const list = (d.assessments || []).slice();
  const panel = $('#panel-attention');
  // A fix that is open on screen is not redrawn under someone's hands.
  if (state.fixing && document.querySelector('.notice__flow:not(:empty)')) return;
  state.fixing = null;
  if (!list.length) { panel.hidden = true; return; }
  panel.hidden = false;
  const order = { blocked: 0, warning: 1 };
  list.sort((a, b) => (order[a.severity] ?? 2) - (order[b.severity] ?? 2));
  // Several findings about one thing are one warning with a list in it.
  const seen = {};
  const rows = [];
  list.forEach((n) => {
    if (!n.group) { rows.push({ n, more: [] }); return; }
    if (seen[n.group]) seen[n.group].more.push(n);
    else { seen[n.group] = { n, more: [n] }; rows.push(seen[n.group]); }
  });
  const can = rows.filter(({ n }) => n.fix).length;
  $('#attention-note').textContent = can && !state.readOnly
    ? `${rows.length} to look at, ${can} can be fixed from here. You see every step before anything runs`
    : `${rows.length} to look at`;
  $('#notices').innerHTML = rows.map(({ n, more }) => {
    const blocked = n.severity === 'blocked';
    const icon = blocked ? '✕' : '!';
    const label = blocked ? 'Blocked' : (n.severity === 'info' ? 'Next step' : 'Warning');
    const many = more.length > 1;
    const go = n.fix && !state.readOnly ? `<button type="button" class="btn btn--primary btn--sm" data-fix="${esc(n.id)}" data-fix-label="${esc(n.fix.label)}">${esc(n.fix.label)}</button>`
      : (n.link ? `<a class="btn btn--secondary btn--sm" href="${esc(n.link.href)}">${esc(n.link.label)}</a>` : '');
    return `
      <div class="notice notice--${blocked ? 'blocked' : 'warning'}">
        <div class="notice__icon">${icon}</div>
        <div class="notice__body">
          <div class="notice__row"><div>
            <h3 class="notice__title">${esc(many ? n.group_title : n.title)}</h3>
            ${many ? `<details class="pf__more notice__list"><summary>${more.length} rules</summary><ul class="pf__evidence">${more.map((m) => `<li><b>${esc(m.title)}</b>. ${esc(m.detail)}</li>`).join('')}</ul></details>` : `<p class="notice__detail">${esc(n.detail)}</p>`}
            <div class="notice__meta">
              <span class="chip ${blocked ? 'chip--bad' : 'chip--warn'}"><i class="chip__dot"></i>${esc(label)}</span>
              ${n.node ? `<span class="chip">${esc(n.node)}</span>` : ''}
            </div></div>
            <div class="notice__go">${go}</div></div>
          <div class="notice__flow"></div>
        </div>
      </div>`;
  }).join('');
}

function startFix(button) {
  const id = button.getAttribute('data-fix');
  const box = button.closest('.notice, .adopt').querySelector('.notice__flow');
  if (state.fixing) { toast('finish or close the open one first', 'warn'); return; }
  state.fixing = id;
  button.hidden = true;
  const redraw = () => { state.fixing = null; loadStatus(true); if (id.startsWith('adopt-') || id.startsWith('runtime-')) loadCopies(); };
  planFlow(box, {
    plan: '/api/fix/plan', run: '/api/fix/run', body: () => ({ id }),
    label: button.getAttribute('data-fix-label'),
    onCancel: (ran) => { button.hidden = false; state.fixing = null; if (ran) redraw(); },
  });
}

document.addEventListener('click', (e) => {
  const b = e.target.closest ? e.target.closest('[data-fix]') : null;
  if (b) startFix(b);
});

/* -------------------------------------------------------------- switch -- */

function switchCandidates(d) {
  return d.nodes.filter((n) => n.reachable && n.in_recovery === true
    && (n.allowed_roles || []).includes('primary'));
}
function renderSwitchPanel(d) {
  const body = $('#switch-body');
  const candidates = switchCandidates(d);
  const fence = d.fencing || {};

  if (state.job && (state.job.action === 'switch' || state.job.action === 'failover')) {
    body.innerHTML = renderJob(state.job.action, state.job);
    return;
  }
  if (state.failover) {
    body.innerHTML = renderFailoverPlan(state.failover);
    return;
  }
  if (state.plan) {
    body.innerHTML = renderPlan(state.plan, 'switch');
    return;
  }

  const blockers = (d.assessments || []).filter((a) => a.severity === 'blocked');
  const pre = blockers.length ? `
    <div class="blocked">
      <div class="blocked__head">
        <span class="blocked__icon">✕</span>
        <h3 class="blocked__title">Blocked</h3>
      </div>
      <p class="blocked__msg">${esc(blockers[0].detail)}</p>
      <div class="blocked__actions">${esc(blockers[0].title)}</div>
    </div>` : '';

  const list = candidates.length ? candidates.map((n) => `
    <button class="btn btn--ghost btn--sm" data-target="${esc(n.name)}">${esc(n.name)}</button>`).join('')
    : '<p class="hint">No reachable replica is allowed to be a primary. Edit cluster.yaml to add <code>primary</code> to a node\'s allowed_roles.</p>';

  const primary = (d.nodes || []).find((n) => n.name === d.primary);
  const down = primary && !primary.reachable;
  const emergency = down ? `
    <div class="blocked">
      <div class="blocked__head"><span class="blocked__icon">!</span><h3 class="blocked__title">${esc(d.primary)}, the primary, is not answering</h3></div>
      <p class="blocked__msg">If its server is down, promote the most up-to-date replica. The preview checks that no replica is still streaming from it before anything changes.</p>
      ${state.readOnly ? '' : '<div class="actions"><button class="btn btn--danger btn--sm" id="btn-failover-preview">Preview emergency failover</button></div>'}
    </div>` : '';

  body.innerHTML = `
    ${emergency}
    ${pre}
    <div class="formgrid">
      <div class="formrow formrow--2">
        <div>
          <p class="micro">Target node</p>
          <div class="actions" style="margin-top:8px">${list}</div>
        </div>
        <div>
          <p class="micro">Fencing</p>
          <p class="hint" style="margin-top:8px">
            ${fence.reachable
              ? `The app can reach ${esc(fence.node)} over SSH at ${esc(fence.host)} and can fence it before promoting.`
              : `The app cannot reach ${esc(fence.node)} over SSH at ${esc(fence.host)}.`}
          </p>
        </div>
      </div>
    </div>
    <p class="hint">
      A switch is refused unless the old primary can be fenced — an
      unreachable primary may still be accepting writes. The preview shows
      every step before anything is changed.
    </p>`;

  body.querySelectorAll('[data-target]').forEach((btn) => {
    btn.addEventListener('click', () => previewSwitch(btn.dataset.target));
  });
}

function renderFailoverPlan(p) {
  const cands = p.candidates.map((c) => `
    <div class="noderow">
      <span class="noderow__name">${esc(c.name)}${c.name === p.target ? ' <span class="chip chip--info"><i class="chip__dot"></i>chosen</span>' : ''}</span>
      <span class="noderow__addr">${c.reachable ? `received ${esc(c.received_lsn || '?')}` : 'unreachable'}</span>
      <span class="noderow__meta">${c.reachable ? `replayed ${esc(c.replayed_lsn || '?')} · receiver ${esc(c.receiver || 'stopped')}` : esc(c.error || '')}</span><span></span>
    </div>`).join('');
  return `
    <div class="plan">
      <div class="plan__head">
        <span class="plan__title">Emergency failover — ${esc(p.old_primary)} → ${esc(p.target)}</span>
        <span class="chip chip--info"><i class="chip__dot"></i>dry run</span>
        ${p.ssh_fence ? '<span class="chip chip--ok"><i class="chip__dot"></i>can fence over SSH</span>' : '<span class="chip chip--bad"><i class="chip__dot"></i>server unreachable</span>'}
      </div>
      <div class="noderows noderows--creds" style="margin:12px 15px">${cands}</div>
      <ol class="plan__steps">${stepList(p.steps)}</ol>
      ${(p.warnings || []).length ? `<div class="plan__warn">${p.warnings.map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('')}</div>` : ''}
    </div>
    <div class="confirm">
      <label class="confirm__label" for="failover-confirm">Type <b>${esc(p.confirm)}</b> to confirm</label>
      <div class="confirm__row">
        <input class="field__input" id="failover-confirm" type="text" autocomplete="off" spellcheck="false" placeholder="${esc(p.confirm)}">
        <button class="btn btn--danger" id="btn-failover-execute" disabled>Fail over</button>
        <button class="btn btn--ghost btn--sm" data-failover-cancel="1">Cancel</button>
      </div>
    </div>`;
}

async function previewSwitch(target) {
  const body = $('#switch-body');
  body.innerHTML = '<div class="skeleton" style="height:120px"></div>';
  try {
    const plan = await api('/api/switch/plan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target }),
    });
    state.plan = plan;
    state.planTarget = target;
    renderSwitchPanel(state.status);
  } catch (err) {
    state.plan = null;
    state.planTarget = target;
    renderSwitchBlocked(target, err.message);
  }
}

function renderSwitchBlocked(target, message) {
  const body = $('#switch-body');
  body.innerHTML = `
    <div class="blocked">
      <div class="blocked__head">
        <span class="blocked__icon">✕</span>
        <h3 class="blocked__title">Switch blocked</h3>
      </div>
      <p class="blocked__msg">${esc(message)}</p>
      <div class="blocked__actions">
        Target: ${esc(target)} — nothing was changed.
      </div>
    </div>
    <div class="actions">
      <button class="btn btn--ghost btn--sm" data-back="1">Back</button>
    </div>`;
  const back = body.querySelector('[data-back]');
  if (back) back.addEventListener('click', () => {
    state.plan = null;
    state.planTarget = null;
    renderSwitchPanel(state.status);
  });
}

function renderPlan(plan, kind) {
  const steps = (plan.steps || []).map((s) => `
    <li class="plan__step${s.destructive ? ' is-destructive' : ''}">
      <div>
        <div class="plan__name">${esc(s.name)}</div>
        <p class="plan__desc">${esc(s.description)}</p>
        ${(s.commands || []).map((c) => `<pre class="plan__cmd">${esc(c)}</pre>`).join('')}
      </div>
    </li>`).join('');

  const warns = (plan.warnings || []).map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('');

  const confirmField = `
    <div class="confirm">
      <label class="confirm__label" for="confirm-input">
        Type <b>${esc(plan.target)}</b> to confirm
      </label>
      <div class="confirm__row">
        <input class="field__input" id="confirm-input" type="text"
               autocomplete="off" spellcheck="false" placeholder="${esc(plan.target)}">
        <button class="btn btn--danger" id="btn-execute" disabled>Execute</button>
      </div>
      <p class="confirm__note">The name has to match exactly. This action is destructive.</p>
    </div>`;

  return `
    <div class="plan">
      <div class="plan__head">
        <span class="plan__title">Preview — ${esc(plan.target)}</span>
        <span class="chip chip--info"><i class="chip__dot"></i>dry run</span>
        <span class="chip">${esc(plan.current_primary)} → ${esc(plan.target)}</span>
      </div>
      <ol class="plan__steps">${steps}</ol>
      ${warns ? `<div class="plan__warn">${warns}</div>` : ''}
    </div>
    ${state.readOnly ? '<p class="hint">The control plane is in read-only mode, so the switch cannot be executed.</p>' : confirmField}
    <div class="actions">
      <button class="btn btn--ghost btn--sm" data-cancel="1">Cancel</button>
    </div>`;
}

/* ------------------------------------------------------------- replica -- */

function renderReplicaPanel(d) {
  const body = $('#replica-body');
  if (state.job && state.job.action === 'add-replica') {
    body.innerHTML = renderJob('add-replica', state.job);
    return;
  }
  if (state.replicaPlan) {
    body.innerHTML = renderReplicaPlan(state.replicaPlan);
    return;
  }
  const primary = d && d.nodes ? (d.nodes.find((n) => n.name === d.actual_primary) || {}) : {};
  body.innerHTML = `
    <form class="formgrid" id="replica-form">
      <div class="formgrid formgrid--two">
        <label class="field">
          <span class="field__label">Node name</span>
          <input class="field__input" id="replica-name" type="text"
                 placeholder="replica-2" autocomplete="off" spellcheck="false">
        </label>
        <label class="field">
          <span class="field__label">Server</span>
          <input class="field__input" id="replica-host" type="text"
                 placeholder="${esc(primary.host || '10.1.0.5')}" autocomplete="off" spellcheck="false">
        </label>
        <label class="field">
          <span class="field__label">Port</span>
          <input class="field__input" id="replica-port" type="text"
                 value="5432" inputmode="numeric" autocomplete="off">
        </label>
        <label class="field">
          <span class="field__label">Cluster name <span class="hint">(optional)</span></span>
          <input class="field__input" id="replica-cluster" type="text"
                 placeholder="automatic" autocomplete="off" spellcheck="false">
        </label>
      </div>
      <div class="actions">
        <button class="btn btn--primary" type="submit" id="btn-replica-preview">Preview</button>
      </div>
    </form>
    <p class="hint">
      PostgreSQL ${esc((state.setup.info && state.setup.info.pg_version) || '')} is installed from the
      official packages and cloned from the primary over verify-full TLS as the
      replicator, on its own slot. To keep a copy on the primary's own server, give
      its address and a free port: it becomes a separate cluster with its own
      certificate. PgDog starts sending it reads once it streams.
    </p>`;

  const form = $('#replica-form');
  if (form) {
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      previewReplica();
    });
  }
}

function stepList(steps) {
  return (steps || []).map((s) => `
    <li class="plan__step${s.changes === false ? '' : ''}">
      <div>
        <div class="plan__name">${esc(s.name || s)}</div>
        ${s.description ? `<p class="plan__desc">${esc(s.description)}</p>` : ''}
      </div>
    </li>`).join('');
}

function renderReplicaPlan(plan) {
  const steps = stepList(plan.steps);
  const warns = (plan.warnings || []).map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('');

  return `
    <div class="plan">
      <div class="plan__head">
        <span class="plan__title">Preview — ${esc(plan.name)}</span>
        <span class="chip chip--info"><i class="chip__dot"></i>dry run</span>
        <span class="chip">${esc(plan.host)}:${esc(plan.port)}</span>
        <span class="chip">${esc(plan.version)}/${esc(plan.pg_cluster)}</span>
        ${plan.same_server ? '<span class="chip chip--warn"><i class="chip__dot"></i>shares a server</span>' : ''}
      </div>
      <ol class="plan__steps">${steps}</ol>
      ${warns ? `<div class="plan__warn">${warns}</div>` : ''}
    </div>
    ${state.readOnly ? '' : `
    <div class="confirm">
      <label class="confirm__label" for="replica-confirm">Type <b>${esc(plan.name)}</b> to confirm</label>
      <div class="confirm__row">
        <input class="field__input" id="replica-confirm" type="text"
               autocomplete="off" spellcheck="false" placeholder="${esc(plan.name)}">
        <button class="btn btn--danger" id="btn-replica-execute" disabled>Add replica</button>
      </div>
    </div>`}
    <div class="actions"><button class="btn btn--ghost btn--sm" data-cancel-replica="1">Cancel</button></div>`;
}

async function previewReplica() {
  const name = ($('#replica-name') || {}).value || '';
  const host = ($('#replica-host') || {}).value || '';
  const port = ($('#replica-port') || {}).value || '5432';
  const pgCluster = (($('#replica-cluster') || {}).value || '').trim();
  if (!name.trim() || !host.trim()) {
    toast('a node name and a host are required', 'warn');
    return;
  }
  const body = $('#replica-body');
  body.innerHTML = '<div class="skeleton" style="height:120px"></div>';
  try {
    const plan = await api('/api/replicas/plan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: name.trim(), host: host.trim(), port: Number(port) || 5432,
        ...(pgCluster ? { pg_cluster: pgCluster } : {}) }),
    });
    state.replicaPlan = plan;
    renderReplicaPanel(state.status);
  } catch (err) {
    state.replicaPlan = null;
    const box = $('#replica-body');
    box.innerHTML = `
      <div class="blocked">
        <div class="blocked__head">
          <span class="blocked__icon">✕</span>
          <h3 class="blocked__title">Blocked</h3>
        </div>
        <p class="blocked__msg">${esc(err.message)}</p>
      </div>
      <div class="actions"><button class="btn btn--ghost btn--sm" data-cancel-replica="1">Back</button></div>`;
  }
}

/* ---------------------------------------------------------------- jobs -- */

const STEP_LABEL = {
  backup: 'Backup', quiesce: 'Stop writes', fence: 'Fence the old primary', 'catch-up': 'Catch up',
  promote: 'Promote', writable: 'Accepting writes', repoint: 'Repoint replicas',
  'keep read-only': 'Keep the old primary read-only', check: 'Check the old primary is gone', record: 'Save the topology',
};

function stepTracker(job) {
  const icon = { ok: '✓', running: '', failed: '✕', warn: '!', skipped: '–', pending: '' };
  return `<ol class="tracker">${job.steps.map((s, i) => `
    <li class="tracker__step is-${esc(s.state)}">
      <span class="tracker__icon">${s.state === 'running' ? '<i class="spinner"></i>' : (icon[s.state] || (i + 1))}</span>
      <div class="tracker__text">
        <div class="tracker__name">${esc(STEP_LABEL[s.name] || s.name)}</div>
        ${s.detail ? `<div class="tracker__detail">${esc(s.detail)}</div>` : ''}
      </div>
      <span class="tracker__time">${s.seconds != null ? `${esc(s.seconds)}s` : (s.state === 'running' ? 'running' : '')}</span>
    </li>`).join('')}</ol>`;
}

function jobOutcome(job) {
  const r = job.result || {};
  if (job.state !== 'ok' || !(job.action === 'switch' || job.action === 'failover')) return '';
  const pause = r.write_pause_seconds != null ? r.write_pause_seconds : r.seconds;
  const old = r.old_primary;
  return `
    <div class="outcome">
      <div class="outcome__stat"><span class="kv__k">${job.action === 'switch' ? 'Writes paused' : 'Failover took'}</span>
        <span class="outcome__num">${pause != null ? esc(pause) + 's' : '—'}</span></div>
      <div class="outcome__stat"><span class="kv__k">New primary</span><span class="outcome__num">${esc(r.new_primary || job.target)}</span></div>
      <div class="outcome__text">
        <p>${job.action === 'switch'
          ? 'Measured from the moment the old primary refused writes to the moment the new one accepted them. Apps on PgDog see a few seconds more while it notices the change.'
          : 'Nothing was lost that had reached a replica. Apps on PgDog reconnect to the new primary on their own.'}</p>
        ${(r.warnings || []).map((w) => `<p class="outcome__warn">! ${esc(w)}</p>`).join('')}
        ${old ? `<p>${esc(old)} is ${job.action === 'switch' || (job.steps || []).some((s) => s.name === 'fence' && s.state === 'ok') ? 'stopped and ' : ''}marked fenced: PgDog does not route to it, and if it starts up writable it is stopped again.</p>
        ${state.readOnly ? '' : `<button class="btn btn--primary btn--sm" data-rejoin-now="${esc(old)}">Rejoin ${esc(old)} as a replica</button>`}` : ''}
      </div>
    </div>`;
}

function renderJob(kind, job) {
  if (job.steps && job.steps.length) {
    const stateChip = job.state === 'ok'
      ? '<span class="chip chip--ok"><i class="chip__dot"></i>completed</span>'
      : (job.state === 'failed' ? '<span class="chip chip--bad"><i class="chip__dot"></i>stopped</span>'
        : '<span class="chip chip--warn"><i class="chip__dot"></i>running</span>');
    return `
      <div class="plan">
        <div class="plan__head">
          <span class="plan__title">${esc({ switch: 'Switching to', failover: 'Failing over to', rotate: 'Rotating' }[kind] || 'Running')} ${esc(job.target)}</span>
          ${stateChip}
        </div>
        ${stepTracker(job)}
      </div>
      ${jobOutcome(job)}
      ${job.error ? `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">Stopped</h3></div><p class="blocked__msg">${esc(job.error)}</p></div>` : ''}
      ${job.state === 'running' ? '' : '<div class="actions"><button class="btn btn--ghost btn--sm" data-dismiss-job="1">Close</button></div>'}`;
  }
  const rows = (job.log || []).map((line) => `<div class="log__row"><span class="log__time">${esc(clock(job.started))}</span><span class="log__actor">${esc(job.target)}</span><span class="log__text">${esc(line)}</span></div>`).join('');
  const stateChip = job.state === 'ok'
    ? '<span class="chip chip--ok"><i class="chip__dot"></i>completed</span>'
    : (job.state === 'failed'
      ? '<span class="chip chip--bad"><i class="chip__dot"></i>failed</span>'
      : '<span class="chip chip--warn"><i class="chip__dot"></i>running</span>');

  return `
    <div class="plan">
      <div class="plan__head">
        <span class="plan__title">${esc({ switch: 'Switching', rejoin: 'Rejoining', rotate: 'Rotating', mesh: 'Building the private network', 'read copy': 'Creating the read copy', resync: 'Resyncing', remove: 'Removing' }[kind] || 'Adding replica')} — ${esc(job.target)}</span>
        ${stateChip}
      </div>
      <div class="log" style="max-height:none">${rows || '<div class="log__empty">starting…</div>'}</div>
    </div>
    ${job.error ? `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">Stopped</h3></div><p class="blocked__msg">${esc(job.error)}</p></div>` : ''}
    ${job.state === 'running' ? '<p class="hint">The operation is running in the background. The cluster state may be partial while it finishes.</p>' : ''}
    <div class="actions"><button class="btn btn--ghost btn--sm" data-dismiss-job="1">Close</button></div>`;
}

async function runJob(path, payload, kind, target) {
  try {
    const job = await api(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    state.job = job;
    state.plan = null;
    state.replicaPlan = null;
    renderPanelFor(kind);
    pollJob(job.id, kind);  } catch (err) {
    toast(err.message, 'bad');
  }
}

function renderPanelFor(kind) {
  if (kind === 'switch' || kind === 'failover') renderSwitchPanel(state.status);
  else if (kind === 'add-replica') renderReplicaPanel(state.status);
  else if (kind === 'rejoin') renderRejoinPanel(state.status);
  else if (kind === 'bootstrap') loadCredentials();
  else if (kind === 'rotate') renderDbRoles();
  else if (kind === 'mesh') loadMesh();
  else if (String(kind).startsWith('read-copy')) { renderCopies(); renderCopyAdd(); }
}

function pollJob(jobId, kind) {
  if (state.poll) clearInterval(state.poll);
  state.poll = setInterval(async () => {
    let job;
    try {
      job = await api(`/api/jobs/${jobId}`);
    } catch (_) {
      clearInterval(state.poll);
      state.poll = null;
      return;
    }
    state.job = job;
    renderPanelFor(kind);
    if (job.state !== 'running') {
      clearInterval(state.poll);
      state.poll = null;
      if (job.state === 'ok') {
        toast(job.action === 'switch' || job.action === 'failover'
          ? `the primary is now ${job.target}`
          : (job.action === 'bootstrap'
            ? `${job.target} is now on the shared key`
            : `${job.target} is streaming`), 'ok');
        if (job.action === 'add-replica' || job.action === 'rejoin') loadSync();
      } else {
        toast(job.error || 'the operation failed', 'bad');
      }
      await Promise.all([loadStatus(true), loadActivity(), loadCredentials()]);
    }
  }, 1200);
}

/* ---------------------------------------------------------------- nodes -- */

function renderNodes(data) {
  const body = $('#nodes-body');
  const nodes = (data && data.nodes) || [];
  const editable = !!(data && data.editable);
  $('#nodes-note').textContent = editable
    ? 'The encrypted node store — the console owns these'
    : 'cluster.yaml is mounted read-only — the console cannot change these';

  if (!nodes.length) {
    body.innerHTML = '<p class="hint">No nodes are configured.</p>';
    return;
  }

  const rows = nodes.map((n) => `
    <div class="noderow">
      <div class="noderow__name">${esc(n.name)}</div>
      <div class="noderow__addr">${esc(n.host)}:${esc(n.port)}</div>
      <div class="noderow__meta">${esc(n.ssh_user)} · ${esc(n.ssh_key || 'no key set')}</div>
      <div class="noderow__roles">${(n.allowed_roles || []).map((r) =>
        `<span class="chip chip--info"><i class="chip__dot"></i>${esc(r)}</span>`).join('')}</div>
      <div class="noderow__actions">
        <button class="btn btn--ghost btn--sm" data-node-edit="${esc(n.name)}" ${editable ? '' : 'disabled'}>Edit</button>
        <button class="btn btn--ghost btn--sm" data-node-remove="${esc(n.name)}" ${editable ? '' : 'disabled'}>Remove</button>
      </div>
    </div>`).join('');

  body.innerHTML = `<div class="noderows">${rows}</div>
    ${editable ? '' : '<p class="hint">The topology still lives in cluster.yaml, which is mounted read-only. Configure HA_CONTROL_STORE to edit it from here.</p>'}`;

  body.querySelectorAll('[data-node-edit]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const node = nodes.find((n) => n.name === btn.dataset.nodeEdit);
      renderNodeForm(node);
    });
  });
  body.querySelectorAll('[data-node-remove]').forEach((btn) => {
    btn.addEventListener('click', () => renderNodeRemove(btn.dataset.nodeRemove));
  });
}

function renderNodeForm(node) {
  const box = $('#node-form');
  const adding = !node;
  const n = node || {
    name: '', host: '', port: 5432, public_host: '', ssh_user: 'root',
    ssh_key: '', superuser: 'postgres', admin_user: '', service: '',
    process_name: 'postgres', databases: [], allowed_roles: ['replica'],
    pg_cluster: 'main',
  };
  const roles = n.allowed_roles || [];

  box.innerHTML = `
    <div class="subpanel">
      <p class="micro">${adding ? 'Add a node' : `Edit ${esc(n.name)}`}</p>
      <p class="hint">
        The address and the credentials the app uses for this node. A node
        that has been onboarded onto the shared key is reached with that key,
        whatever the key field below says.
      </p>
      <div class="formgrid formgrid--two">
        ${adding ? `
        <label class="field">
          <span class="field__label">Name</span>
          <input class="field__input" type="text" id="node-name" spellcheck="false"
                 placeholder="standby-2">
        </label>` : ''}
        <label class="field">
          <span class="field__label">Host</span>
          <input class="field__input" type="text" id="node-host" spellcheck="false"
                 value="${esc(n.host)}" placeholder="10.1.0.5">
        </label>
        <label class="field">
          <span class="field__label">Port</span>
          <input class="field__input" type="number" id="node-port" value="${esc(n.port)}">
        </label>
        <label class="field">
          <span class="field__label">Cluster name</span>
          <input class="field__input" type="text" id="node-pg-cluster" spellcheck="false"
                 value="${esc(n.pg_cluster || 'main')}" placeholder="main">
        </label>
        <label class="field">
          <span class="field__label">Public host</span>
          <input class="field__input" type="text" id="node-public-host" spellcheck="false"
                 value="${esc(n.public_host || '')}" placeholder="203.0.113.12">
        </label>
        <label class="field">
          <span class="field__label">SSH user</span>
          <input class="field__input" type="text" id="node-ssh-user" spellcheck="false"
                 value="${esc(n.ssh_user)}">
        </label>
        <label class="field">
          <span class="field__label">SSH key</span>
          <input class="field__input" type="text" id="node-ssh-key" spellcheck="false"
                 value="${esc(n.ssh_key || '')}" placeholder="/root/.ssh/id_rsa">
        </label>
        <label class="field">
          <span class="field__label">Superuser</span>
          <input class="field__input" type="text" id="node-superuser" spellcheck="false"
                 value="${esc(n.superuser)}">
        </label>
        <label class="field">
          <span class="field__label">Admin user</span>
          <input class="field__input" type="text" id="node-admin-user" spellcheck="false"
                 value="${esc(n.admin_user || '')}">
        </label>
        <label class="field">
          <span class="field__label">Swarm service</span>
          <input class="field__input" type="text" id="node-service" spellcheck="false"
                 value="${esc(n.service || '')}" placeholder="my-postgres-replica">
        </label>
        <label class="field">
          <span class="field__label">Databases</span>
          <input class="field__input" type="text" id="node-databases" spellcheck="false"
                 value="${esc((n.databases || []).join(', '))}" placeholder="appdb, postgres">
        </label>
        <div class="field">
          <span class="field__label">Allowed roles</span>
          <div class="checkrow">
            <label class="check">
              <input type="checkbox" id="node-role-primary" ${roles.includes('primary') ? 'checked' : ''}> primary
            </label>
            <label class="check">
              <input type="checkbox" id="node-role-replica" ${roles.includes('replica') ? 'checked' : ''}> replica
            </label>
          </div>
        </div>
      </div>
      <div class="actions">
        <button class="btn btn--primary btn--sm" id="btn-node-save">${adding ? 'Add the node' : 'Save the changes'}</button>
        <button class="btn btn--ghost btn--sm" id="btn-node-cancel">Cancel</button>
      </div>
    </div>`;

  $('#btn-node-cancel').addEventListener('click', () => { box.innerHTML = ''; });

  $('#btn-node-save').addEventListener('click', async () => {
    const roles = [];
    if ($('#node-role-primary').checked) roles.push('primary');
    if ($('#node-role-replica').checked) roles.push('replica');
    const payload = {
      host: $('#node-host').value.trim(),
      port: parseInt($('#node-port').value, 10),
      pg_cluster: $('#node-pg-cluster').value.trim() || 'main',
      public_host: $('#node-public-host').value.trim(),
      ssh_user: $('#node-ssh-user').value.trim(),
      ssh_key: $('#node-ssh-key').value.trim(),
      superuser: $('#node-superuser').value.trim(),
      admin_user: $('#node-admin-user').value.trim(),
      service: $('#node-service').value.trim(),
      databases: $('#node-databases').value.split(',').map((d) => d.trim()).filter(Boolean),
      allowed_roles: roles,
    };
    if (adding) payload.name = $('#node-name').value.trim();
    try {
      if (adding) {
        await api('/api/nodes', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        toast(`${payload.name} was added`, 'ok');
      } else {
        await api(`/api/nodes/${encodeURIComponent(node.name)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        toast(`${node.name} was updated`, 'ok');
      }
      box.innerHTML = '';
      await Promise.all([loadNodes(), loadStatus(true), loadServers(true)]);
    } catch (err) {
      toast(err.message, 'bad');
    }
  });
}

function renderNodeRemove(name) {
  const box = $('#node-form');
  box.innerHTML = `
    <div class="subpanel subpanel--danger">
      <p class="micro">Remove ${esc(name)}</p>
      <p class="hint">It leaves the cluster and PgDog, and PostgreSQL on it is stopped. Its data stays on the server.</p>
      <div id="node-remove-flow"></div>
    </div>`;
  planFlow($('#node-remove-flow'), {
    plan: '/api/removal/plan', run: '/api/removal', body: () => ({ name }),
    label: `Remove ${name}`, danger: true,
    onCancel: () => { box.innerHTML = ''; },
    onDone: () => { loadNodes(); loadStatus(true); loadServers(true); },
  });
  box.scrollIntoView({ block: 'nearest' });
}

async function loadNodes() {
  try {
    const data = await api('/api/nodes');
    renderNodes(data);
  } catch (err) {
    $('#nodes-body').innerHTML = `<p class="hint">${esc(err.message)}</p>`;
  }
}

/* ------------------------------------------------------------ credentials -- */
function renderCredentials(state) {
  const body = $('#credentials-body');
  if (!state) { body.innerHTML = '<div class="skeleton" style="height:160px"></div>'; return; }
  const shared = state.shared || {};
  const sharedBlock = shared.set ? `
    <div class="kvrow">
      <div><span class="kv__k">Shared key</span><span class="kv__v is-ok">set</span></div>
      <div><span class="kv__k">Fingerprint</span><span class="kv__v">${esc(shared.fingerprint || '—')}</span></div>
    </div>
    <div class="pubkey">
      <span class="kv__k">Public key</span>
      <pre class="pubkey__text">${esc(shared.public_key || '')}</pre>
    </div>`
    : `
    <div class="kvrow">
      <div><span class="kv__k">Shared key</span><span class="kv__v is-warn">not set</span></div>
      <div><span class="kv__k">Fingerprint</span><span class="kv__v is-dim">—</span></div>
    </div>`;

  const nodes = (state.nodes || []).map((n) => {
    const onboarded = n.onboarded;
    const label = onboarded ? 'on the shared key'
      : (n.initial_credential === 'set' ? `on an initial ${n.initial_kind}` : 'not onboarded');
    const cls = onboarded ? 'is-ok' : (n.initial_credential === 'set' ? 'is-warn' : 'is-bad');
    // A node that is already onboarded can still be re-bootstrapped: the
    // machine may have been rebuilt, or the shared key rotated, and the
    // key has to be installed again.
    const action = onboarded ? 'Re-install the key' : 'Bootstrap';
    return `
      <div class="nodecred">
        <div class="nodecred__name">${esc(n.name)}</div>
        <div class="nodecred__state kv__v ${cls}">${esc(label)}</div>
        <div class="nodecred__actions">
          <button class="btn btn--ghost btn--sm" data-bootstrap="${esc(n.name)}"
                  title="${onboarded ? 'install the shared key on this node again' : 'install the shared key on this node'}">${esc(action)}</button>
        </div>
      </div>`;
  }).join('');

  body.innerHTML = `
    ${sharedBlock}
    <div class="actions">
      <button class="btn btn--primary btn--sm" id="btn-key-generate">Generate a new key pair</button>
      <button class="btn btn--ghost btn--sm" id="btn-key-import">Paste an existing pair</button>
    </div>
    <p class="hint">
      The private key is written to the credential store on the app host
      (${esc('root-owned, outside the repository')}) and is never sent back to
      the browser. After a node is bootstrapped it is reached with the
      shared key only.
    </p>
    <div class="credtable">
      <p class="micro">Nodes</p>
      ${nodes || '<p class="hint">No nodes are configured.</p>'}
    </div>
    <div id="cred-form"></div>`;

  const gen = $('#btn-key-generate');
  if (gen) gen.addEventListener('click', () => {
    if (shared.set) renderReplaceForm();
    else sharedKeyAction('generate');
  });
  const imp = $('#btn-key-import');
  // A pair pasted over an existing one replaces it, so the form asks
  // for the confirmation - the same one a new pair asks for.
  if (imp) imp.addEventListener('click', () => renderImportForm(!!shared.set));
  body.querySelectorAll('[data-bootstrap]').forEach((btn) => {
    btn.addEventListener('click', () => renderBootstrapForm(btn.dataset.bootstrap));
  });
}

function renderReplaceForm() {
  const box = $('#cred-form');
  box.innerHTML = `
    <div class="subpanel subpanel--danger">
      <p class="micro">Replace the shared key</p>
      <p class="hint">
        A new pair replaces the old one. Every node that was onboarded
        still holds the old public key, so it has to be bootstrapped
        again before the app can reach it.
      </p>
      <div class="formgrid">
        <label class="field">
          <span class="field__label">Type <b>replace</b> to confirm</span>
          <input class="field__input" type="text" id="key-replace-confirm" placeholder="replace">
        </label>
        <div class="actions">
          <button class="btn btn--danger btn--sm" id="btn-key-replace-go" disabled>Replace the key pair</button>
          <button class="btn btn--ghost btn--sm" id="btn-key-replace-cancel">Cancel</button>
        </div>
      </div>
    </div>`;

  const confirm = $('#key-replace-confirm');
  const go = $('#btn-key-replace-go');
  confirm.addEventListener('input', () => {
    go.disabled = confirm.value.trim() !== 'replace';
  });
  $('#btn-key-replace-cancel').addEventListener('click', () => { box.innerHTML = ''; });
  go.addEventListener('click', async () => {
    try {
      await api('/api/credentials/shared-key', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'generate', confirm: 'replace' }),
      });
      box.innerHTML = '';
      toast('the shared key pair was replaced', 'warn');
      await loadCredentials();
    } catch (err) {
      toast(err.message, 'bad');
    }
  });
}

function renderImportForm(hasKey) {
  const box = $('#cred-form');
  box.innerHTML = `
    <div class="subpanel${hasKey ? ' subpanel--danger' : ''}">
      <p class="micro">Paste an existing key pair</p>
      ${hasKey ? `
      <p class="hint">
        A shared key is already set. Pasting a pair replaces it, and every
        node that was onboarded still holds the old public key - so it has
        to be confirmed the same way a new pair is.
      </p>` : ''}
      <div class="formgrid">
        <label class="field">
          <span class="field__label">Private key</span>
          <textarea class="field__input field__input--area" id="key-private" spellcheck="false"
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
        </label>
        <label class="field">
          <span class="field__label">Public key (optional)</span>
          <textarea class="field__input field__input--area" id="key-public" spellcheck="false"
                    placeholder="ssh-ed25519 AAAA... — derived from the private key if left empty"></textarea>
        </label>
        ${hasKey ? `
        <label class="field">
          <span class="field__label">Type <b>replace</b> to confirm</span>
          <input class="field__input" type="text" id="key-import-confirm" placeholder="replace">
        </label>` : ''}
      </div>
      <div class="actions">
        <button class="btn btn--primary btn--sm" id="btn-key-import-go">Store the key pair</button>
        <button class="btn btn--ghost btn--sm" id="btn-key-import-cancel">Cancel</button>
      </div>
    </div>
    <p class="hint">The private key is written to the app host and is not shown again.</p>`;
  const go = $('#btn-key-import-go');
  const confirmField = $('#key-import-confirm');
  if (confirmField) {
    // The button stays disabled until the word is typed: a pair is not
    // replaced by a stray click.
    const sync = () => { go.disabled = confirmField.value.trim() !== 'replace'; };
    confirmField.addEventListener('input', sync);
    sync();
  }
  go.addEventListener('click', async () => {
    const privateKey = $('#key-private').value;
    const publicKey = $('#key-public').value;
    const confirm = confirmField ? confirmField.value.trim() : '';
    if (!privateKey.trim()) { toast('a private key is needed', 'warn'); return; }
    if (hasKey && confirm !== 'replace') {
      toast('type replace to confirm', 'warn');
      return;
    }
    try {
      await api('/api/credentials/shared-key', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'import',
          private_key: privateKey,
          public_key: publicKey,
          confirm: confirm || undefined,
        }),
      });
      $('#cred-form').innerHTML = '';
      toast('the shared key pair was stored', 'ok');
      await loadCredentials();
    } catch (err) {
      toast(err.message, 'bad');
    }
  });
  $('#btn-key-import-cancel').addEventListener('click', () => { $('#cred-form').innerHTML = ''; });
}

function renderBootstrapForm(node) {
  const box = $('#cred-form');
  box.innerHTML = `
    <div class="subpanel">
      <p class="micro">Bootstrap ${esc(node)}</p>
      <p class="hint">
        The initial credential is used for one connection only: the app
        installs the shared public key into the node's authorized_keys,
        reconnects with the shared key to prove it works, and forgets the
        initial credential. It is never written to disk or logged.
      </p>
      <div class="formgrid">
        <label class="field">
          <span class="field__label">Password (for the first connection)</span>
          <input class="field__input" type="password" id="boot-password" autocomplete="off">
        </label>
        <label class="field">
          <span class="field__label">…or a one-time bootstrap private key</span>
          <textarea class="field__input field__input--area" id="boot-key" spellcheck="false"
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
        </label>
        <label class="field">
          <span class="field__label">Type the node name to confirm</span>
          <input class="field__input" type="text" id="boot-confirm" placeholder="${esc(node)}">
        </label>
        <div class="actions">
          <button class="btn btn--danger btn--sm" id="btn-boot-go">Bootstrap</button>
          <button class="btn btn--ghost btn--sm" id="btn-boot-cancel">Cancel</button>
        </div>
      </div>
    </div>`;
  $('#btn-boot-go').addEventListener('click', async () => {
    const password = $('#boot-password').value;
    const bootstrapKey = $('#boot-key').value;
    const confirm = $('#boot-confirm').value.trim();
    if (confirm !== node) { toast('the node name does not match', 'bad'); return; }
    if (!password && !bootstrapKey.trim()) { toast('an initial credential is needed', 'warn'); return; }
    try {
      const job = await api('/api/nodes/bootstrap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          node,
          confirm,
          password: password || null,
          bootstrap_key: bootstrapKey.trim() || null,
        }),
      });
      state.job = job;
      $('#cred-form').innerHTML = '';
      pollJob(job.id, 'bootstrap');
      toast(`bootstrapping ${node}`, 'warn');
    } catch (err) {
      toast(err.message, 'bad');
    }
  });
  $('#btn-boot-cancel').addEventListener('click', () => { $('#cred-form').innerHTML = ''; });
}

async function sharedKeyAction(action) {
  try {
    await api('/api/credentials/shared-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action }),
    });
    toast('a new shared key pair was generated', 'ok');
    await loadCredentials();
  } catch (err) {
    toast(err.message, 'bad');
  }
}

/* -------------------------------------------------- automatic failover -- */

async function loadAutofail(polled) {
  const before = state.autofail.data;
  try { state.autofail.data = await api('/api/failover/auto'); } catch (err) {
    const b = $('#autofail-body'); if (b) b.innerHTML = `<p class="hint">${esc(err.message)}</p>`; return;
  }
  renderAutofail();
  // An automatic failover changed the topology: redraw everything else.
  const d = state.autofail.data;
  if (polled && before && d.last_decision !== before.last_decision
      && /the primary is now/.test(d.last_decision || '')) loadStatus(true);
}

function renderAutofail() {
  const body = $('#autofail-body');
  const d = state.autofail.data;
  if (!body || !d) return;
  if (state.autofail.editing && document.activeElement && body.contains(document.activeElement)) return;
  const status = !d.enabled
    ? '<span class="chip"><i class="chip__dot"></i>off</span>'
    : (d.running ? '<span class="chip chip--bad"><i class="chip__dot"></i>failing over</span>'
      : (d.down_for != null ? `<span class="chip chip--warn"><i class="chip__dot"></i>primary down ${esc(Math.round(d.down_for))}s of ${esc(d.grace)}s</span>`
        : '<span class="chip chip--ok"><i class="chip__dot"></i>watching</span>'));
  body.innerHTML = `
    <div class="kvrow">
      <div><span class="kv__k">State</span>${status}</div>
      <div><span class="kv__k">Grace period</span><span class="kv__v">${esc(d.grace)}s</span></div>
      <div><span class="kv__k">Old server unreachable</span><span class="kv__v">${d.unfenced_ok ? 'fail over anyway' : 'wait for a person'}</span></div>
    </div>
    ${d.last_decision ? `<p class="hint"><b>Last decision:</b> ${esc(d.last_decision)}</p>` : ''}
    ${d.cooldown_left ? `<p class="hint">An automatic failover happened recently; the next one can run in ${esc(d.cooldown_left)}s.</p>` : ''}
    ${!d.monitoring ? '<p class="hint">Monitoring is off on this control plane, so nothing watches the primary.</p>' : ''}
    ${state.readOnly ? '' : `
    <div class="formgrid formgrid--inline" style="margin-top:12px">
      <label class="field"><span class="field__label">Grace period (seconds)</span>
        <input class="field__input" id="af-grace" type="number" min="15" max="3600" value="${esc(d.grace)}"></label>
      <label class="check" style="align-self:end;padding-bottom:9px"><input type="checkbox" id="af-unfenced" ${d.unfenced_ok ? 'checked' : ''}> Fail over even if the old server can't be reached to stop it</label>
      <div class="actions" style="align-self:end;margin:0">
        ${d.enabled ? '<button class="btn btn--secondary btn--sm" id="btn-af-save">Save</button><button class="btn btn--ghost btn--sm" id="btn-af-off">Turn off</button>' : ''}
      </div>
    </div>
    ${d.enabled ? '' : `
    <div class="confirm">
      <label class="confirm__label" for="af-confirm">When it is on, a replica is promoted without asking once the primary has been unreachable for the grace period, every replica server agrees, and no replica still streams from it. Type <b>automatic</b> to turn it on</label>
      <div class="confirm__row">
        <input class="field__input" id="af-confirm" type="text" autocomplete="off" spellcheck="false" placeholder="automatic">
        <button class="btn btn--danger" id="btn-af-on" disabled>Turn on</button>
      </div>
    </div>`}
    <p class="hint">Without the box ticked, a server that is completely gone still needs one click (Switch primary, emergency failover).
      With it ticked, the replicas' agreement is the safeguard: in a network split where the old primary is alive but cut off,
      writes it takes in that time are lost when it is rejoined.</p>`}`;
}

async function saveAutofail(enabled, confirm) {
  const payload = { enabled, grace: Number(($('#af-grace') || {}).value || 30),
                    unfenced_ok: !!(($('#af-unfenced') || {}).checked), confirm };
  try {
    await api('/api/failover/auto', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    toast(enabled ? 'automatic failover is on' : 'automatic failover is off', enabled ? 'warn' : 'ok');
    state.autofail.editing = false;
    await loadAutofail(); loadActivity();
  } catch (err) { toast(err.message, 'bad'); }
}

/* ------------------------------------------------------ private network -- */

async function loadMesh() {
  try { state.mesh.data = await api('/api/mesh'); } catch (err) {
    const b = $('#mesh-body'); if (b) b.innerHTML = `<p class="hint">${esc(err.message)}</p>`; return;
  }
  renderMesh();
}

function renderMesh() {
  const body = $('#mesh-body');
  const d = state.mesh.data;
  if (!body) return;
  if (state.job && state.job.action === 'mesh') { body.innerHTML = renderJob('mesh', state.job); return; }
  if (!d) { body.innerHTML = '<div class="skeleton" style="height:120px"></div>'; return; }
  const chip = (s) => s === 'on the mesh' ? 'chip--ok' : (s === 'not joined' ? '' : 'chip--warn');
  const rows = d.members.map((m) => `
    <div class="noderow">
      <span class="noderow__name">${esc(m.name)}</span>
      <span class="noderow__addr">${esc(m.host)}${m.mesh_ip ? ` · <b>${esc(m.mesh_ip)}</b>` : ''}</span>
      <span class="noderow__meta">${m.kind === 'copy' ? 'read copy' : 'node'}</span>
      <span class="chip ${chip(m.state)}"><i class="chip__dot"></i>${esc(m.state)}</span>
    </div>`).join('');
  const plan = state.mesh.plan;
  const planBox = plan ? `
    <div class="plan" style="margin-top:15px">
      <div class="plan__head"><span class="plan__title">Preview</span><span class="chip chip--info"><i class="chip__dot"></i>dry run</span></div>
      <ol class="plan__steps">${stepList(plan.steps)}</ol>
      ${(plan.warnings || []).length ? `<div class="plan__warn">${plan.warnings.map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('')}</div>` : ''}
    </div>
    <div class="confirm">
      <label class="confirm__label" for="mesh-confirm">Type <b>mesh</b> to confirm</label>
      <div class="confirm__row">
        <input class="field__input" id="mesh-confirm" type="text" autocomplete="off" spellcheck="false" placeholder="mesh">
        <button class="btn btn--danger" id="btn-mesh-run" disabled>Build the network</button>
        <button class="btn btn--ghost btn--sm" data-mesh-cancel="1">Cancel</button>
      </div>
    </div>` : '';
  body.innerHTML = `
    <p class="hint" style="margin:0 0 15px">Each server joins your tailnet with a tagged auth key and gets a private 100.x address.
      Replication, read copies and PgDog then use it. The control plane keeps reaching the servers on their own
      addresses, so it does not need to be on the tailnet. Skip this if the servers already share a private network.</p>
    <div class="kvrow">
      <div><span class="kv__k">Auth key</span>${d.key.stored
        ? `<span class="kv__v is-ok">stored</span> <code class="fp">${esc(d.key.fingerprint)}</code>`
        : '<span class="kv__v is-warn">not set</span>'}</div>
      <div><span class="kv__k">Tags</span><span class="kv__v">${esc(d.tags.join(', '))}</span></div>
    </div>
    ${state.readOnly ? '' : `
    <div class="formgrid formgrid--inline">
      <label class="field"><span class="field__label">${d.key.stored ? 'Replace the auth key' : 'Auth key'}</span>
        <input class="field__input" id="mesh-key" type="password" autocomplete="off" spellcheck="false" placeholder="tskey-auth-…"></label>
      <div class="actions" style="align-self:end;margin:0">
        <button class="btn btn--secondary btn--sm" id="btn-mesh-key">Store key</button>
        ${d.key.stored ? '<button class="btn btn--ghost btn--sm" id="btn-mesh-key-remove">Forget key</button>' : ''}
      </div>
    </div>
    <p class="hint">Make a reusable, pre-approved auth key for a tag only these servers carry (Tailscale admin console,
      Settings, Keys). It is stored on the app host and only its fingerprint is shown.</p>`}
    <div class="noderows noderows--creds" style="margin-top:15px">${rows || '<p class="hint" style="margin:0">No servers yet.</p>'}</div>
    ${state.readOnly || plan ? '' : `
    <div class="formgrid formgrid--inline" style="margin-top:15px">
      <label class="field"><span class="field__label">Tags</span>
        <input class="field__input" id="mesh-tags" type="text" value="${esc(d.tags.join(','))}" spellcheck="false"></label>
      <label class="check" style="align-self:end;padding-bottom:9px"><input type="checkbox" id="mesh-restart"> Restarting PostgreSQL once per server is OK</label>
      <div class="actions" style="align-self:end;margin:0"><button class="btn btn--primary btn--sm" id="btn-mesh-preview">${d.complete ? 'Re-apply' : 'Preview'}</button></div>
    </div>`}
    ${planBox}`;
}

/* ------------------------------------------------- database credentials -- */

/* A database login's password: typed once, tested against the server,
   then saved on the control plane. It is never sent back to the browser,
   so every place that asks for one uses this same small form.

   key       a name for this form, so a re-render keeps its state
   login     the database login (fixed unless `editable`)
   server    the server to test it on (default: the primary)
   onSaved   what to reload afterwards: 'creds' | 'topology' | 'setup' */
const dbpw = { typed: {}, result: {} };

function dbPasswordForm(o) {
  const r = dbpw.result[o.key];
  let msg = '';
  if (r && r.saved) {
    msg = `<p class="saybox saybox--ok">${r.tested ? `Saved. It works on ${esc(r.tested_on)}.` : `Saved without a test: ${esc(r.tested_on)} could not be reached.`}${r.signs_in_as ? ` The control plane now signs in as <code>${esc(r.signs_in_as)}</code>.` : ''}</p>`;
  } else if (r && r.error) {
    msg = `<p class="saybox saybox--bad">${esc(r.error)}</p>`;
  } else if (r) {
    msg = `<div class="saybox saybox--bad"><b>Not saved.</b> ${esc(r.message)}
      ${r.problem === 'wrong_password' ? ' Check it and type it again.' : ''}
      ${r.problem === 'no_such_login' ? ' Check the spelling of the login, or create it on the database first.' : ''}
      ${r.problem === 'not_allowed' ? ' Allow the control plane\'s address for this login in the server\'s pg_hba.conf, reload PostgreSQL and try again.' : ''}
      ${r.detail ? `<details class="dbpw__detail"><summary>What the server said</summary><code>${esc(r.detail)}</code></details>` : ''}</div>
      ${r.problem === 'unreachable' ? '<div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-dbpw-anyway="1">Save it anyway, test later</button></div>' : ''}`;
  }
  return `
    <form class="dbpw" data-dbpw="${esc(o.key)}" data-server="${esc(o.server || '')}" data-after="${esc(o.onSaved || '')}" data-endpoint="${esc(o.endpoint || '/api/credentials/login')}" autocomplete="off">
      <div class="dbpw__row">
        ${o.editable || o.signin ? `<label class="field"><span class="field__label">${esc(o.userLabel || (o.signin ? 'Username (database login)' : 'Login'))}</span>
          <input class="field__input" name="login" type="text" value="${esc(o.login || '')}" spellcheck="false" autocomplete="off" placeholder="postgres" required></label>`
          : `<input type="hidden" name="login" value="${esc(o.login)}">`}
        ${o.signin ? `<input type="hidden" name="replaces" value="${esc(o.login)}">` : ''}
        <label class="field"><span class="field__label">${o.editable || o.signin ? 'Password' : `Password for <code>${esc(o.login)}</code>`}</span>
          <input class="field__input" name="password" type="password" autocomplete="new-password" spellcheck="false" required></label>
        <div class="dbpw__go"><button type="submit" class="btn btn--primary btn--sm">${esc(o.button || 'Test and save')}</button></div>
      </div>
      ${msg}
    </form>`;
}

/* A periodic re-render must not empty a password the person is typing:
   what they type is kept in memory only, and put back into the new form. */
function dbpwRestore() {
  document.querySelectorAll('form[data-dbpw]').forEach((f) => {
    const key = f.getAttribute('data-dbpw');
    const inp = f.querySelector('[name="password"]');
    if (inp && !inp.value && dbpw.typed[key]) inp.value = dbpw.typed[key];
  });
}

function dbpwForget(key) {
  if (key) { delete dbpw.typed[key]; return; }
  dbpw.typed = {};
}

async function dbpwSubmit(form, anyway) {
  const key = form.getAttribute('data-dbpw');
  const f = new FormData(form);
  const payload = {
    login: String(f.get('login') || '').trim(),
    password: String(f.get('password') || ''),
    server: form.getAttribute('data-server') || undefined,
    save_untested: !!anyway,
  };
  const replaces = String(f.get('replaces') || '').trim();
  if (replaces && replaces !== payload.login) payload.replaces = replaces;
  const btn = form.querySelector(anyway ? '[data-dbpw-anyway]' : '[type="submit"]');
  if (!payload.password) { toast('type the password', 'warn'); return; }
  busy(btn, true);
  let r;
  try {
    r = await api(form.getAttribute('data-endpoint') || '/api/credentials/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
  } catch (err) {
    r = { error: err.message };
  }
  payload.password = '';
  dbpw.result[key] = r;
  if (r && r.saved) {
    dbpwForget(key);
    form.querySelector('[name="password"]').value = '';
    toast(r.signs_in_as ? `the control plane now signs in as ${r.signs_in_as}` : `password for ${payload.login} saved`, 'ok');
  }
  busy(btn, false);
  const after = form.getAttribute('data-after');
  if (after === 'setup') {
    if (r && r.saved) {
      const nodes = (state.setup.info && state.setup.info.nodes) || [];
      nodes.forEach((n) => {
        if (n.login === payload.login || (payload.replaces && n.login === payload.replaces)) { n.login = payload.login; n.password_saved = true; }
      });
      state.setup.detectError = null;
      await setupDetect(null);
    } else renderSetup();
  } else if (after === 'topology') {
    if (typeof loadTopology === 'function') await loadTopology(!!(r && r.saved));
    if (r && r.saved && typeof loadStatus === 'function') loadStatus();
  } else {
    if (r && r.saved && typeof loadStatus === 'function') loadStatus();
    await loadDbCreds();
  }
  dbpwRestore();
}

document.addEventListener('submit', (ev) => {
  const form = ev.target.closest && ev.target.closest('form[data-dbpw]');
  if (!form) return;
  ev.preventDefault();
  ev.stopPropagation();
  dbpwSubmit(form, false);
}, true);
document.addEventListener('click', (ev) => {
  const b = ev.target.closest && ev.target.closest('[data-dbpw-anyway]');
  if (!b) return;
  ev.preventDefault();
  ev.stopPropagation();
  dbpwSubmit(b.closest('form[data-dbpw]'), true);
}, true);
document.addEventListener('input', (ev) => {
  const form = ev.target.closest && ev.target.closest('form[data-dbpw]');
  if (form && ev.target.name === 'password') dbpw.typed[form.getAttribute('data-dbpw')] = ev.target.value;
});
new MutationObserver(() => { if (Object.keys(dbpw.typed).length) dbpwRestore(); })
  .observe(document.documentElement, { childList: true, subtree: true });


async function loadDbCreds() {
  try {
    state.creds.data = await api('/api/credentials/inventory');
  } catch (err) {
    const b = $('#dbroles-body');
    if (b) b.innerHTML = `<p class="hint">${esc(err.message)}</p>`;
    return;
  }
  renderDbRoles(); renderAppLogins();
}

function setAt(value) {
  if (!value) return 'unknown';
  const secs = Date.parse(value) / 1000;
  return Number.isFinite(secs) ? `${ago(secs)}` : esc(value);
}

function renderDbRoles() {
  const body = $('#dbroles-body');
  const d = state.creds.data;
  if (!body) return;
  if (state.job && state.job.action === 'rotate') { body.innerHTML = renderJob('rotate', state.job); return; }
  if (!d) { body.innerHTML = '<div class="skeleton" style="height:120px"></div>'; return; }
  const plan = state.creds.rotate;
  const ro = state.readOnly;
  const logins = d.logins || [];
  const open = state.creds.pwOpen;
  const connectMissing = logins.filter((l) => l.kind === 'connect' && !l.stored);
  const status = (l) => {
    if (l.stored) return '<span class="chip chip--ok"><i class="chip__dot"></i>saved</span>';
    if (l.kind === 'connect') return '<span class="chip chip--warn"><i class="chip__dot"></i>needs a password</span>';
    return '<span class="chip"><i class="chip__dot"></i>not created yet</span>';
  };
  const rows = logins.map((l) => {
    const isOpen = open === l.login || (open === undefined && l.kind === 'connect' && !l.stored);
    const meta = [esc(l.used_for)];
    if (l.stored) meta.push(`set ${setAt(l.set_at)}`);
    if (l.stored && l.missing_on && l.missing_on.length) meta.push(`not saved for ${esc(l.missing_on.join(', '))} yet`);
    const buttons = ro ? '<span></span>' : `<span class="actions" style="margin:0">
        <button class="btn ${isOpen ? 'btn--ghost' : 'btn--secondary'} btn--sm" data-dbpw-open="${esc(l.login)}" aria-expanded="${isOpen}">${isOpen ? 'Close' : (l.stored ? 'Change password' : 'Set password')}</button>
        ${l.rotatable ? `<button class="btn btn--ghost btn--sm" data-rotate="${esc(l.login)}" title="Make a new random password and put it everywhere it is used">Rotate</button>` : ''}</span>`;
    return `
    <div class="noderow">
      <span class="noderow__name"><code>${esc(l.login)}</code></span>
      <span class="noderow__addr">${status(l)}${l.fingerprint ? ` <code class="fp" title="A short fingerprint of the password, so you can tell two apart. It cannot be turned back into the password.">${esc(l.fingerprint)}</code>` : ''}</span>
      <span class="noderow__meta">${meta.join(' · ')}</span>
      ${buttons}
    </div>
    ${isOpen && !ro ? `<div class="dbpw__inline">
      ${l.kind === 'managed' && !l.stored ? '<p class="hint">Setup creates this login with a strong random password, so usually there is nothing to type. Fill this in only if the login already exists on your database.</p>' : ''}
      ${l.stored ? '<p class="hint">This only changes the password the control plane uses. To change it on the database too, change it there first (or use Rotate), then save the new one here.</p>' : ''}
      ${l.kind === 'connect' ? '<p class="hint">You can keep this username or type another login for the control plane to sign in with. Every server that used it switches to the new one.</p>' : ''}
      ${dbPasswordForm({ key: `cred:${l.login}`, login: l.login, signin: l.kind === 'connect', onSaved: 'creds' })}
    </div>` : ''}`;
  }).join('');
  const other = !ro ? (open === '+' ? `<div class="dbpw__inline">
      <p class="hint">Any other login on your database. It is tested on the primary before it is saved.</p>
      ${dbPasswordForm({ key: 'cred:+', login: '', editable: true, onSaved: 'creds' })}
      <div class="actions actions--start" style="margin:0"><button class="btn btn--ghost btn--sm" data-dbpw-open="+" aria-expanded="true">Cancel</button></div>
    </div>` : '<div class="actions actions--start"><button class="btn btn--ghost btn--sm" data-dbpw-open="+">Save a password for another login</button></div>') : '';
  const pa = d.pooler_admin || {};
  const paOpen = open === '@pgdog' || (open === undefined && d.pooler && !pa.stored && !connectMissing.length);
  const pooler = d.pooler ? `
    <div class="noderow">
      <span class="noderow__name">PgDog admin${pa.login ? ` <code>${esc(pa.login)}</code>` : ''}</span>
      <span class="noderow__addr">${pa.stored
        ? `<span class="chip chip--ok"><i class="chip__dot"></i>saved</span> <code class="fp">${esc(pa.fingerprint)}</code>`
        : '<span class="chip chip--warn"><i class="chip__dot"></i>needs a password</span>'}</span>
      <span class="noderow__meta">The control plane signs in to PgDog's admin console with this login to see and reload its pools${pa.set_at ? ` · set ${setAt(pa.set_at)}` : ''}</span>
      ${ro ? '<span></span>' : `<span class="actions" style="margin:0"><button class="btn ${paOpen ? 'btn--ghost' : 'btn--secondary'} btn--sm" data-dbpw-open="@pgdog" aria-expanded="${paOpen}">${paOpen ? 'Close' : (pa.stored ? 'Change' : 'Set password')}</button></span>`}
    </div>
    ${paOpen && !ro ? `<div class="dbpw__inline">
      <p class="hint">The admin username and password from PgDog's <code>pgdog.toml</code> (<code>[admin]</code> section). We test them on PgDog's admin console before saving.${d.pooler_managed ? ' The next PgDog deploy keeps this password.' : ' Nothing on PgDog changes: this only tells the control plane how to sign in.'}</p>
      ${dbPasswordForm({ key: 'cred:@pgdog', login: pa.login || 'pgdog_admin', signin: true, userLabel: 'Admin username', endpoint: '/api/credentials/pooler-admin', onSaved: 'creds' })}
    </div>` : ''}` : '';
  let planBox = '';
  if (plan) {
    const warns = (plan.warnings || []).map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('');
    planBox = `
      <div class="plan" style="margin-top:15px">
        <div class="plan__head">
          <span class="plan__title">Rotate ${esc(plan.role)}</span>
          <span class="chip chip--info"><i class="chip__dot"></i>dry run</span>
        </div>
        <ol class="plan__steps">${stepList(plan.steps)}</ol>
        ${warns ? `<div class="plan__warn">${warns}</div>` : ''}
      </div>
      <div class="confirm">
        <label class="confirm__label" for="rotate-confirm">A new random password replaces the old one everywhere it is used. Type <b>${esc(plan.role)}</b> to confirm</label>
        <div class="confirm__row">
          <input class="field__input" id="rotate-confirm" type="text" autocomplete="off" spellcheck="false" placeholder="${esc(plan.role)}">
          <button class="btn btn--danger" id="btn-rotate-execute" disabled>Rotate</button>
          <button class="btn btn--ghost btn--sm" data-rotate-cancel="1">Cancel</button>
        </div>
      </div>`;
  }
  const first = connectMissing.length && !ro ? `
    <p class="saybox" style="margin-bottom:15px"><b>The control plane cannot sign in to your database yet.</b>
      Type the username and password it should use below (we found <code>${esc(connectMissing[0].login)}</code>). We test it on the database first, and a wrong password is never saved.</p>` : '';
  body.innerHTML = `
    ${first}
    <div class="noderows noderows--creds">${rows}${pooler}</div>
    ${other}
    ${planBox}
    <p class="hint">Passwords are kept on the control plane only: in its password file
      <code>${esc(d.passfile)}</code>, which only the app can read${d.encrypted_store ? ', and encrypted in its store' : ''}.
      This page never shows a password again; it can only be replaced. Passwords that
      setup or Rotate makes are 256-bit random values, and no password ever appears in a
      command line, a connection string or a log.</p>`;
}

function renderAppLogins() {
  const body = $('#applogins-body');
  const d = state.creds.data;
  if (!body || !d) return;
  const shown = state.creds.shown;
  const shownBox = shown && !shown.password ? `
    <p class="saybox saybox--ok"><b>${esc(shown.name)}</b> ${shown.adopted ? 'is saved. Nothing on the database changed' : (shown.rekeyed ? 'now has your new password on the database' : 'is created on the database with your password')}.
      ${d.pooler && !d.pooler_managed ? 'Your PgDog was connected as it was, so its files are left alone: add this login to its <code>users.toml</code> and reload PgDog.' : (d.pooler ? `PgDog is updated: connect through it as <code>${esc(shown.name)}</code> to <code>${esc(shown.database)}</code>.` : '')}</p>` : shown ? `
    <div class="subpanel subpanel--secret">
      <p class="micro">${shown.rekeyed ? 'New password for' : 'Password for'} ${esc(shown.name)} — shown once</p>
      <div class="secretrow">
        <code class="secret" id="app-secret">${esc(shown.password)}</code>
        <button class="btn btn--secondary btn--sm" id="btn-secret-copy">Copy</button>
        <button class="btn btn--ghost btn--sm" id="btn-secret-hide">I have saved it</button>
      </div>
      <p class="hint">Connect through PgDog as <code>${esc(shown.name)}</code> to <code>${esc(shown.database)}</code>.
        This page will not show the password again; it can only be replaced.</p>
    </div>` : '';
  const act = state.creds.remove;
  const rows = d.apps.map((a) => `
    <div class="noderow">
      <span class="noderow__name">${esc(a.name)}</span>
      <span class="noderow__addr"><span class="chip">${esc(a.database)}</span> <code class="fp">${esc(a.fingerprint || '—')}</code></span>
      <span class="noderow__meta">set ${setAt(a.set_at)}</span>
      ${state.readOnly ? '<span></span>' : `<span class="actions" style="margin:0">
        <button class="btn btn--secondary btn--sm" data-app-rekey="${esc(a.name)}" data-app-db="${esc(a.database)}">New password</button>
        <button class="btn btn--ghost btn--sm" data-app-remove="${esc(a.name)}">Remove</button></span>`}
    </div>
    ${act && act.name === a.name ? `
    <div class="confirm">
      <label class="confirm__label" for="app-confirm">${act.kind === 'rekey'
        ? 'A new password stops every app that still uses the old one. Type'
        : 'Remove drops the login from the database and from PgDog. Type'} <b>${esc(a.name)}</b> to confirm</label>
      ${act.kind === 'rekey' ? `<label class="field" style="margin-bottom:10px"><span class="field__label">Your own password <span class="hint">(optional: leave it empty and we make a strong one)</span></span>
        <input class="field__input" id="app-own-pw" type="password" autocomplete="new-password" spellcheck="false"></label>` : ''}
      <div class="confirm__row">
        <input class="field__input" id="app-confirm" type="text" autocomplete="off" spellcheck="false" placeholder="${esc(a.name)}">
        <button class="btn btn--danger" id="btn-app-execute" disabled>${act.kind === 'rekey' ? 'Replace the password' : 'Remove'}</button>
        <button class="btn btn--ghost btn--sm" data-app-cancel="1">Cancel</button>
      </div>
    </div>` : ''}`).join('');
  const dbs = (d.databases || []).map((x) => `<option value="${esc(x)}">${esc(x)}</option>`).join('');
  body.innerHTML = `
    ${shownBox}
    <div class="noderows noderows--creds">${rows || '<p class="hint" style="margin:0">No app logins yet.</p>'}</div>
    ${state.readOnly ? '' : `
    <div class="formgrid formgrid--inline" style="margin-top:15px">
      <label class="field"><span class="field__label">Login name</span>
        <input class="field__input" id="app-name" type="text" autocomplete="off" spellcheck="false" placeholder="shop_api"></label>
      <label class="field"><span class="field__label">Database</span>
        ${dbs ? `<select class="field__input" id="app-db">${dbs}</select>`
              : '<input class="field__input" id="app-db" type="text" autocomplete="off" spellcheck="false" placeholder="your database name">'}</label>
      <label class="field"><span class="field__label">Password</span>
        <input class="field__input" id="app-pw" type="password" autocomplete="new-password" spellcheck="false" placeholder="${state.creds.adopt ? 'its current password' : 'empty: we make a strong one'}"></label>
      <div class="actions" style="align-self:end"><button class="btn btn--primary btn--sm" id="btn-app-create">${state.creds.adopt ? 'Test and save' : 'Create login'}</button></div>
    </div>
    <label class="check" style="margin-top:10px"><input type="checkbox" id="app-adopt" ${state.creds.adopt ? 'checked' : ''}> This login already exists on the database: just test its password and hand it to PgDog (nothing on the database changes)</label>
    ${dbs ? '' : '<p class="hint">Your databases are listed here once the control plane can sign in to the primary. Until then, type the name.</p>'}
    <p class="hint">${state.creds.adopt ? 'We sign in to the database as this login to check the password before saving it.' : 'A new login gets CONNECT on one database and nothing else; grant table privileges to it as you would for any role.'}
      ${!d.pooler ? 'PgDog is not set up yet, so connect straight to the primary.' : (d.pooler_managed ? 'PgDog is updated in the same step.' : 'Your PgDog was connected as it was, so the control plane never rewrites its files: add the login to its <code>users.toml</code> yourself.')}</p>`}`;
}

async function appLogin(payload, btn) {
  if (btn) busy(btn, true);
  try {
    const r = await api('/api/credentials/app', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    state.creds.shown = r;
    state.creds.remove = null;
    if (payload.password) payload.password = '';
    toast(`${r.name}: ${r.rekeyed ? 'new password set' : 'login created'}`, 'ok');
    await loadDbCreds();
  } catch (err) {
    toast(err.message, 'bad');
  } finally {
    if (btn) busy(btn, false);
  }
}

async function adoptLogin(payload, btn) {
  if (btn) busy(btn, true);
  try {
    const r = await api('/api/credentials/app/adopt', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    payload.password = '';
    if (!r.saved) {
      toast(`not saved: ${r.message}`, 'bad');
      return;
    }
    state.creds.shown = { name: payload.name, database: payload.database, adopted: true };
    state.creds.adopt = false;
    toast(`${payload.name} saved`, 'ok');
    await loadDbCreds();
  } catch (err) {
    toast(err.message, 'bad');
  } finally {
    if (btn) busy(btn, false);
  }
}

async function loadCredentials() {
  loadDbCreds();
  loadMesh();
  try {
    const state = await api('/api/credentials');
    state.credentials = state;
    renderCredentials(state);
  } catch (err) {
    $('#credentials-body').innerHTML = `<p class="hint">${esc(err.message)}</p>`;
  }
}

/* -------------------------------------------------------------- servers -- */

function renderServers(data) {
  const body = $('#servers-body');
  const servers = (data && data.servers) || [];
  if (!servers.length) {
    body.innerHTML = '<p class="hint">No nodes are configured.</p>';
    return;
  }
  body.innerHTML = servers.map((s) => {
    if (!s.reachable) {
      return `
        <article class="server server--down">
          <div class="server__head">
            <span class="server__name">${esc(s.name)}</span>
            <span class="server__addr">${esc(s.host)}</span>
            <span class="chip chip--bad"><i class="chip__dot"></i>unreachable</span>
          </div>
          <p class="server__reason">${esc(s.reason || 'the node could not be reached')}</p>
        </article>`;
    }
    const disk = s.disk || {};
    const mem = s.memory || {};
    const pg = s.postgres || {};
    const log = s.log || {};
    const place = pg.place || {};
    const docker = place.kind === 'swarm' || place.kind === 'container';
    const kind = place.kind === 'swarm' ? 'Swarm service' : (docker ? 'Docker container' : 'on the server');
    const up = pg.running === true ? ['chip--ok', 'postgres running'] : (pg.running === false ? ['chip--bad', 'postgres not running'] : ['chip--warn', 'postgres state unknown']);
    const at = encodeURIComponent(s.name);
    const bar = (pct) => `<span class="meter"><i style="width:${Math.min(100, pct || 0)}%"></i></span>`;
    return `
      <article class="server">
        <div class="server__head">
          <span class="server__name">${esc(s.name)}</span>
          <span class="server__addr">${esc(s.host)}</span>
          <span class="chip ${up[0]}"><i class="chip__dot"></i>${up[1]}</span>
          ${docker ? `<span class="chip chip--info">${kind}</span>` : ''}
          ${pg.in_recovery === true ? '<span class="chip chip--info"><i class="chip__dot"></i>in recovery</span>' : ''}
          ${pg.read_only ? '<span class="chip chip--warn"><i class="chip__dot"></i>read-only</span>' : ''}
        </div>
        <div class="server__grid">
          <div class="kv">
            <span class="kv__k">Disk</span>
            ${disk.available
              ? `<span class="kv__v">${esc(bytes(disk.used_kb * 1024))} of ${esc(bytes(disk.total_kb * 1024))} · ${esc(disk.percent)}%</span>${bar(disk.percent)}`
              : `<span class="kv__v is-dim">${esc(disk.reason || 'unknown')}</span>`}
          </div>
          <div class="kv">
            <span class="kv__k">Memory</span>
            ${mem.available
              ? `<span class="kv__v">${esc(bytes(mem.used_kb * 1024))} of ${esc(bytes(mem.total_kb * 1024))} · ${esc(mem.percent)}%</span>${bar(mem.percent)}`
              : `<span class="kv__v is-dim">${esc(mem.reason || 'unknown')}</span>`}
          </div>
          <div class="kv">
            <span class="kv__k">PostgreSQL</span>
            <span class="kv__v">${esc(pg.version || '—')}${pg.lag_bytes !== null && pg.lag_bytes !== undefined ? ` · lag ${esc(bytes(pg.lag_bytes))}` : ''}</span>
          </div>
          <div class="kv kv--wrap">
            <span class="kv__k">Runs</span>
            <span class="kv__v">${docker ? `${kind} <code>${esc(place.service || '')}</code>` : 'on the server itself'}</span>
            ${docker && place.status ? `<span class="kv__v is-dim">${esc(place.status)}${place.image ? ` · ${esc(place.image.split('@')[0])}` : ''}</span>` : ''}
          </div>
          <div class="kv kv--wrap">
            <span class="kv__k">Log</span>
            <span class="kv__v">${esc(log.source || 'not located')}</span>
          </div>
        </div>
        ${log.available && log.lines.length
          ? `<pre class="loglines">${log.lines.map((l) => esc(l)).join('\n')}</pre>`
          : `<p class="server__reason">${esc(log.reason || 'no log lines')}</p>`}
        ${place.problem && place.problem !== log.reason ? `<p class="server__reason">${esc(place.problem[0].toUpperCase() + place.problem.slice(1))}</p>` : ''}
        ${docker && place.recorded === false ? `<p class="server__reason">This is not how the server is recorded yet. <a href="#/overview">The Overview</a> offers to correct it, so that a switch stops the right thing.</p>` : ''}
        <div class="server__go">
          <a class="btn btn--secondary btn--sm" href="#/logs?node=${at}&source=postgres">Follow the log</a>
          ${state.readOnly ? '' : `${place.container ? `<a class="btn btn--secondary btn--sm" href="#/terminal?node=${at}&in=container">Terminal in the container</a>` : ''}
          <a class="btn btn--ghost btn--sm" href="#/terminal?node=${at}">Terminal on the server</a>`}
        </div>
      </article>`;
  }).join('');
  showLogEnds();
}

// The newest lines are the ones to see. A page that is hidden cannot be
// scrolled, so this runs again when Servers is opened.
function showLogEnds() {
  $('#servers-body').querySelectorAll('.loglines').forEach((el) => { el.scrollTop = el.scrollHeight; });
}
document.addEventListener('ha:page', (ev) => { if (ev.detail === 'servers') showLogEnds(); });

async function loadServers(force) {
  try {
    const data = await api(`/api/servers${force ? '?refresh=1' : ''}`);
    renderServers(data);
  } catch (err) {
    $('#servers-body').innerHTML = `<p class="hint">${esc(err.message)}</p>`;
  }
}

/* ---------------------------------------------------- automatic failover -- */

function startAutofailPoll() {
  // While automatic failover is on, keep its state live: a countdown is
  // only useful if it moves.
  setInterval(() => {
    const d = state.autofail.data;
    if (d && d.enabled && !document.hidden) loadAutofail(true);
  }, 5000);
}


/* ---------------------------------------------------------------- setup -- */
/*
   The first-run setup. The answers live in state.setup.form; the server
   re-checks every one of them and builds the plan itself, so nothing
   here is trusted - the browser only collects and displays.
*/

state.setup = {
  info: null, form: null, detected: null, plan: null, job: null,
  poll: null, busy: false, error: null,
  scan: null, scanKey: null, scanning: false, scanError: null,
  pick: null, where: null,
  manual: { node: '', port: '5432', runtime: 'host', service: '' },
};

function setupDefaults(info) {
  const others = (info.nodes || []).filter((n) => !n.primary).map((n) => n.name);
  const rec = info.versions && info.versions.recommended;
  return {
    mode: '',
    version: rec ? String(rec) : '',
    action: 'maintain',
    upgrade_to: '',
    upgrade_method: 'upgrade',
    replicas: others,
    control_cidrs: '',
    app_cidrs: '',
    pooler_on: false,
    pooler_choice: '',
    cidrTouched: false,
    pooler: { host: '', port: '6432', image: 'ghcr.io/pgdogdev/pgdog:', app_user: '', app_database: '' },
  };
}

async function loadSetup() {
  try {
    const info = await api('/api/setup');
    state.setup.info = info;
    if (!state.setup.form) state.setup.form = setupDefaults(info);
    if (!state.setup.manual.node && (info.nodes || []).length) state.setup.manual.node = info.nodes[0].name;
    if (!info.configured && !currentPage()) location.hash = '#/setup';
    $('#nav-setup').hidden = !!info.configured;
    setBadge('setup', info.configured ? 0 : 1, true);
    renderSetup();
    // First visit with servers already added: look at them straight away.
    if (!info.configured && (info.nodes || []).length && !state.setup.scan && !state.setup.scanning
        && !state.setup.scanError) setupScan(null, true);
  } catch (err) {
    if (err.status !== 401) toast(err.message, 'bad');
  }
}

function choice(name, value, current, title, desc) {
  const on = String(current) === String(value);
  return `
    <label class="choice${on ? ' is-on' : ''}">
      <input type="radio" name="${esc(name)}" value="${esc(value)}" ${on ? 'checked' : ''} data-setup="${esc(name)}">
      <span class="choice__title">${esc(title)}</span>
      <p class="choice__desc">${esc(desc)}</p>
    </label>`;
}

function setupStep(num, question, body) {
  return `
    <div class="setup__step">
      <span class="setup__num">Step ${esc(num)}</span>
      <p class="setup__q">${esc(question)}</p>
      ${body}
    </div>`;
}

function renderSetupReadiness(info) {
  const rows = (info.checks || []).map((c) => `
    <li class="${c.ok ? '' : (c.blocking ? 'is-bad' : 'is-warn')}">
      <span><b>${esc(c.label)}</b> — ${esc(c.detail)}</span>
    </li>`).join('');
  return `<ul class="ticks">${rows}</ul>`;
}

function renderDetected(d) {
  if (!d) return '';
  const a = d.assessment || {};
  const tone = !a.supported ? 'bad' : ((a.majors_behind || a.minors_behind) ? 'warn' : 'ok');
  return `
    <div class="plan">
      <div class="plan__head">
        <span class="plan__title">${esc(d.node)} runs ${esc(d.version)}</span>
        <span class="chip chip--${tone}"><i class="chip__dot"></i>${esc(a.supported ? (a.majors_behind ? `${a.majors_behind} major behind` : 'current major') : 'end of life')}</span>
      </div>
      <div class="plan__body">
      <p class="plan__desc" style="margin:0 0 12px">${esc(a.summary)}</p>
      <div class="kvrow">
        <div class="kv"><span class="kv__k">Databases</span><span class="kv__v">${esc((d.databases || []).join(', ') || '—')}</span></div>
        <div class="kv"><span class="kv__k">Size</span><span class="kv__v">${esc(d.size)}</span></div>
        <div class="kv"><span class="kv__k">Extensions</span><span class="kv__v">${esc((d.extensions || []).join(', ') || '—')}</span></div>
        <div class="kv"><span class="kv__k">TLS · checksums</span><span class="kv__v">${esc(d.ssl)} · ${esc(d.checksums)}</span></div>
      </div>
      <p class="hint" style="margin:0">Release data: ${esc(a.source)}</p>
      </div>
      ${(d.notes || []).length ? `<div class="plan__warn">${d.notes.map((n) => `<p><span>!</span><span>${esc(n)}</span></p>`).join('')}</div>` : ''}
    </div>`;
}

/* The guided path. Each step says what it is for in plain words, shows
   what is already done, and opens only when the one before it is done:

     1  the basics          readiness (the store, the passfile, our key)
     2  your servers        added through the same drawer as the tree:
                            address, how to get in, test the connection
     3  what is on them     a read-only look at every server
     4  your database       keep or upgrade what was found, or install
     5  standby copies      which servers become replicas
     6  PgDog               connect the one we found, install one, or skip
     7  who may connect     prefilled with the address we came from
     8  review and run                                                   */

const STEP_TITLES = [
  ['basics', 'Check the basics'],
  ['servers', 'Add your servers'],
  ['found', 'See what is on them'],
  ['database', 'Your database'],
  ['replicas', 'Standby copies'],
  ['pooler', 'Connection pooler'],
  ['access', 'Who may connect'],
  ['review', 'Review and build'],
];

function nodesKey(info) {
  return (info.nodes || []).map((n) => `${n.name}@${n.host}:${n.port}${n.primary ? '*' : ''}`).join(',');
}

function setupProgress(info, st) {
  const f = st.form;
  const scan = st.scan && st.scanKey === nodesKey(info) ? st.scan : null;
  const basics = (info.checks || []).filter((c) => c.key !== 'topology');
  const basicsOk = basics.every((c) => c.ok || !c.blocking) && sharedKeyOk(info);
  const dbOk = info.configured || (f.mode === 'new' && !!f.version)
    || (f.mode === 'existing' && !!st.detected && !st.detected.in_recovery);
  const done = {
    basics: basicsOk,
    servers: (info.nodes || []).length > 0,
    found: info.configured || (!!scan && scan.state !== 'unreachable'),
    database: dbOk,
    replicas: dbOk,
    pooler: dbOk,
    access: info.configured || adopting(st) || !!String(f.control_cidrs || '').trim(),
    review: info.configured,
  };
  let current = STEP_TITLES.findIndex(([k]) => !done[k]);
  if (current < 0) current = STEP_TITLES.length - 1;
  return { done, current, scan, basics };
}

// Keeping an existing cluster exactly as it is: no server is changed.
function adopting(st) {
  return st.form.mode === 'existing' && st.form.action === 'adopt';
}

function sharedKeyOk(info) {
  const c = (info.checks || []).find((x) => x.key === 'shared_key');
  return !c || c.ok;
}

function renderStepper(prog) {
  const el = $('#setup-stepper');
  if (!el) return;
  el.innerHTML = `<ol class="stepper__list">${STEP_TITLES.map(([k, title], i) => {
    const fin = prog.done[k] && i < prog.current;
    const cls = fin ? 'is-done' : (i === prog.current ? 'is-current' : '');
    return `<li class="stepper__item ${cls}"><a href="#/setup" data-setup-goto="${esc(k)}"${i === prog.current ? ' aria-current="step"' : ''}><span class="stepper__dot">${fin ? '✓' : i + 1}</span><span class="stepper__label">${esc(title)}</span></a></li>`;
  }).join('')}</ol>`;
}

function jstep(i, key, prog, lede, body) {
  const [, title] = STEP_TITLES[i];
  const state = i > prog.current ? 'is-next' : (i === prog.current ? 'is-current' : (prog.done[key] ? 'is-done' : ''));
  const open = i <= prog.current;
  return `
    <section class="jstep ${state}" id="setup-step-${esc(key)}">
      <header class="jstep__head">
        <span class="jstep__num">${state === 'is-done' ? '✓' : i + 1}</span>
        <div>
          <h3 class="jstep__title">${esc(title)}</h3>
          ${open ? `<p class="jstep__lede">${lede}</p>` : '<p class="jstep__lede">Opens when the step before it is done.</p>'}
        </div>
      </header>
      ${open ? `<div class="jstep__body">${body}</div>` : ''}
    </section>`;
}

function errBox(title, msg) {
  return msg ? `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">${esc(title)}</h3></div><p class="blocked__msg">${esc(msg)}</p></div>` : '';
}

/* --- step 1 --- */
function basicsBody(prog, info) {
  if (prog.done.basics && prog.current > 0) {
    const notes = prog.basics.filter((c) => !c.ok);
    return `<p class="saybox saybox--ok">Everything the control plane needs is in place.</p>
      ${notes.length ? `<ul class="ticks">${notes.map((c) => `<li class="is-warn"><span><b>${esc(c.label)}</b> — ${esc(c.detail)}</span></li>`).join('')}</ul>` : ''}`;
  }
  const rows = prog.basics.map((c) => `
    <li class="${c.ok ? '' : (c.blocking ? 'is-bad' : 'is-warn')}">
      <span><b>${esc(c.label)}</b> — ${esc(c.detail)}</span>
    </li>`).join('');
  const needKey = !sharedKeyOk(info);
  return `<ul class="ticks">${rows}</ul>
    ${needKey && !state.readOnly ? `<div class="actions actions--start"><button class="btn btn--primary btn--sm" type="button" id="btn-setup-sharedkey">Create the control plane's key</button>
      <span class="hint">A new key pair, made here. The private half never leaves the encrypted store.</span></div>` : ''}`;
}

/* --- step 2 --- */
function serverRows(info, scan) {
  const byName = {};
  ((scan && scan.servers) || []).forEach((s) => { byName[s.name] = s; });
  return (info.nodes || []).map((n) => {
    const s = byName[n.name];
    return `
      <div class="srv">
        <div class="srv__id"><b>${esc(n.name)}</b> <code>${esc(n.host)}</code>${n.primary && (scan || info.configured) ? ' <span class="chip chip--sm chip--primary">primary</span>' : ''}</div>
        <div class="srv__what">${s ? serverFinding(s) : '<span class="hint">not looked at yet</span>'}</div>
        <button class="btn btn--ghost btn--sm" type="button" data-setup-edit="${esc(n.name)}">Edit</button>
      </div>`;
  }).join('');
}

function serversBody(info, scan) {
  const n = (info.nodes || []).length;
  return `
    ${n ? `<div class="srvlist">${serverRows(info, scan)}</div>` : `
    <div class="emptybox">
      <p><b>Start with the server that holds your database today.</b> Starting from scratch? Any server will do: a brand-new one with nothing installed is fine, PostgreSQL is installed for you.</p>
      <p class="hint">You need its address and a way in the first time: a password (used once), a private key, or our key if it is already there. We test the connection before anything else.</p>
    </div>`}
    ${state.readOnly ? '' : `<div class="actions actions--start">
      <button class="btn ${n ? 'btn--secondary' : 'btn--primary'} btn--sm" type="button" id="btn-setup-add">${n ? 'Add another server' : 'Add your first server'}</button>
      <a class="btn btn--ghost btn--sm" href="#/cloud">Launch one in the cloud</a>
      ${n === 1 ? '<span class="hint">One server works. A second one gives you a standby copy that can take over.</span>' : ''}
    </div>`}`;
}

/* --- step 3 --- */
function instText(i) {
  const where = {
    host: `PostgreSQL ${esc(i.version)} (${esc(i.cluster)}) on port ${esc(i.port)}`,
    container: `a PostgreSQL container <code>${esc(i.name)}</code>${i.port ? ` on port ${esc(i.port)}` : ''}`,
    swarm: `a PostgreSQL Swarm service <code>${esc(i.name)}</code>${i.port ? ` on port ${esc(i.port)}` : ''}`,
    process: `PostgreSQL started by hand from <code>${esc(i.data_dir)}</code>`,
    port: `something answering on port ${esc(i.port)}`,
  }[i.where] || 'PostgreSQL';
  const role = {
    primary: '<span class="chip chip--sm chip--ok">accepts writes</span>',
    replica: '<span class="chip chip--sm">standby copy</span>',
    stopped: '<span class="chip chip--sm chip--warn">stopped</span>',
    unknown: '<span class="chip chip--sm chip--warn">not sure what it is</span>',
  }[i.role] || '';
  return `${where} ${role}`;
}

function serverFinding(s) {
  if (!s.reachable) return `<span class="srv__bad">Could not sign in: ${esc(s.error || 'no answer')}</span>`;
  const bits = (s.instances || []).map(instText);
  if (!bits.length && (s.installed || []).length) bits.push(`PostgreSQL ${esc(s.installed.join(', '))} installed, nothing running`);
  if (s.pgdog && s.pgdog.running) bits.push(`PgDog running${s.pgdog.port ? ` on port ${esc(s.pgdog.port)}` : ''}`);
  if (s.blank) bits.push('Nothing installed yet <span class="chip chip--sm chip--info">ready for a fresh install</span>');
  return `${bits.join('<br>') || 'Nothing we recognise'}<span class="hint srv__os">${esc(s.os || '')}</span>`;
}

function foundBody(info, st, scan) {
  if (info.configured && !scan) return `<p class="hint">Your cluster is built. Look again whenever you add a server.</p>
    <div class="actions actions--start"><button class="btn btn--secondary btn--sm" type="button" id="btn-setup-scan">Look at my servers</button></div>`;
  return `
    ${scan ? `<p class="saybox saybox--${scan.state === 'unreachable' ? 'bad' : 'ok'}">${esc(scan.summary)}</p>` : '<p>We sign in to each server and only look: nothing is installed, started or changed.</p>'}
    ${scan && scan.unreachable.length && scan.state !== 'unreachable' ? `<p class="hint">We could not sign in to ${esc(scan.unreachable.join(', '))}. Fix it with <b>Edit</b> above, then look again.</p>` : ''}
    ${errBox('Could not look', st.scanError)}
    <div class="actions actions--start"><button class="btn ${scan ? 'btn--secondary' : 'btn--primary'} btn--sm" type="button" id="btn-setup-scan">${st.scanning ? 'Looking…' : (scan ? 'Look again' : 'Look at my servers')}</button></div>`;
}

/* --- step 4 --- */
function candidateLabel(c) {
  return `<b>${esc(c.node)}</b> · ${instText(c)}`;
}

function databaseBody(info, st, scan) {
  const f = st.form;
  if (info.configured) return `<p>PostgreSQL ${esc(info.pg_version)} runs on <b>${esc(info.primary)}</b>, ${info.adopted ? 'kept as you set it up' : 'with verify-full TLS'}.</p>`;
  if (!scan) return '';
  const primary = (info.nodes || []).find((n) => n.primary) || {};
  let lead = '';
  const asking = scan.state === 'ask_which' || (st.repick && scan.candidates.length > 1);
  if (scan.state === 'found_primary' && !asking) {
    const p = scan.primary;
    if (scan.primary_needs_update) {
      return `<p>The database that accepts writes is on <b>${esc(p.node)}</b>${p.port ? ` (port ${esc(p.port)})` : ''}. We will treat that server as the primary.</p>
        <div class="actions actions--start"><button class="btn btn--primary btn--sm" type="button" data-setup-primary="${esc(p.node)}" data-port="${esc(p.port || '')}">Use ${esc(p.node)} as the primary</button></div>`;
    }
    lead = `<p>Your database is on <b>${esc(p.node)}</b>. We connect to it to read its version, size and settings, then you choose to keep it as it is or upgrade it.</p>`;
    const other = p.chosen && scan.candidates.length > 1
      ? '<div class="actions actions--start"><button class="btn btn--ghost btn--sm" type="button" id="btn-setup-repick">Choose a different database</button></div>' : '';
    return lead + existingBody(st, primary, scan) + other;
  }
  if (asking && st.where !== 'install') {
    const opts = scan.candidates.map((c, i) => `
      <label class="choice${String(st.pick) === String(i) ? ' is-on' : ''}"><input type="radio" name="setup-pick" value="${i}" ${String(st.pick) === String(i) ? 'checked' : ''} data-setup-pick="${i}">
        <span class="choice__title">${candidateLabel(c)}</span>
        <p class="choice__desc">${c.where === 'port' ? 'We can see the port but not what is behind it.' : 'This is where my applications write.'}</p></label>`).join('');
    return `<p>Which one is the main database, the one your applications write to?</p>
      <div class="choices choices--one">${opts}
        <label class="choice${st.where === 'install' ? ' is-on' : ''}"><input type="radio" name="setup-pick" value="install" data-setup-pick="install">
          <span class="choice__title">None of these. Install a fresh PostgreSQL</span>
          <p class="choice__desc">What is running there is left alone; the new one gets its own port.</p></label>
      </div>
      ${st.pick !== null && st.pick !== undefined && st.pick !== 'install' ? `<div class="actions actions--start"><button class="btn btn--primary btn--sm" type="button" id="btn-setup-usepick">That is my main database</button></div>` : ''}`;
  }
  if (scan.state === 'only_replicas') {
    return `<p>We only found standby copies (${esc(scan.standbys.map((s) => s.node).join(', '))}). They follow a primary on a server you have not added yet.</p>
      <div class="actions actions--start"><button class="btn btn--primary btn--sm" type="button" id="btn-setup-add">Add the primary's server</button></div>`;
  }
  // Nothing found (or the operator chose to install).
  const where = st.where || 'install';
  const card = (k, title, desc) => `
    <label class="choice${where === k ? ' is-on' : ''}"><input type="radio" name="setup-where" value="${k}" ${where === k ? 'checked' : ''} data-setup-where="${k}">
      <span class="choice__title">${esc(title)}</span><p class="choice__desc">${esc(desc)}</p></label>`;
  let more = '';
  if (where === 'install') {
    if (f.mode !== 'new') { f.mode = 'new'; }
    more = `
      <label class="field">
        <span class="field__label">PostgreSQL version</span>
        <select class="field__input" data-setup="version">${verOptions(info, f.version)}</select>
      </label>
      <p class="hint">Installed from the official PostgreSQL packages on <b>${esc(primary.name || 'the first server')}</b>${(info.nodes || []).length > 1 ? ' and on every server you make a standby copy' : ''}. The newest supported version is picked for you.</p>`;
  } else if (where === 'elsewhere') {
    more = `<div class="actions actions--start"><button class="btn btn--primary btn--sm" type="button" id="btn-setup-add">Add that server</button></div>`;
  } else if (where === 'different') {
    const opts = (info.nodes || []).map((n) => `<option value="${esc(n.name)}" ${st.manual.node === n.name ? 'selected' : ''}>${esc(n.name)} (${esc(n.host)})</option>`).join('');
    more = `
      <div class="formgrid formgrid--two">
        <label class="field"><span class="field__label">Which server</span><select class="field__input" data-setup-manual="node">${opts}</select></label>
        <label class="field"><span class="field__label">Port</span><input class="field__input" data-setup-manual="port" value="${esc(st.manual.port)}" inputmode="numeric" placeholder="5432"></label>
        <label class="field"><span class="field__label">How it runs</span><select class="field__input" data-setup-manual="runtime">
          <option value="host" ${st.manual.runtime === 'host' ? 'selected' : ''}>Installed on the server</option>
          <option value="container" ${st.manual.runtime === 'container' ? 'selected' : ''}>In a Docker container</option>
          <option value="swarm" ${st.manual.runtime === 'swarm' ? 'selected' : ''}>As a Docker Swarm service</option></select></label>
        ${st.manual.runtime !== 'host' ? `<label class="field"><span class="field__label">Container or service name</span><input class="field__input" data-setup-manual="service" value="${esc(st.manual.service)}" spellcheck="false" placeholder="postgres"></label>` : ''}
      </div>
      <div class="actions actions--start"><button class="btn btn--primary btn--sm" type="button" id="btn-setup-manual">Save and look again</button></div>`;
  }
  return `
    ${asking ? '' : '<p>We did not find a running PostgreSQL. Where is your database?</p>'}
    <div class="choices choices--one">
      ${card('install', 'There is none yet. Install it for me', 'The usual choice for new servers. You pick the version; the rest is done for you.')}
      ${card('elsewhere', 'It is on a server I have not added', 'Add that server, and we look at it too.')}
      ${card('different', 'It is on one of these servers, but set up differently', 'A different port, or inside a Docker container. Tell us where.')}
    </div>
    ${more}`;
}

function verOptions(info, sel, min) {
  const versions = (info.versions && info.versions.versions) || [];
  return versions.filter((v) => !min || v.major > min).map((v) =>
    `<option value="${esc(v.major)}" ${String(sel) === String(v.major) ? 'selected' : ''}>PostgreSQL ${esc(v.major)} (latest ${esc(v.latest)}, supported until ${esc(v.eol || '?')})${v.major === info.versions.recommended ? ' — recommended' : ''}</option>`).join('');
}

function existingBody(st, primary, scan) {
  const f = st.form;
  if (f.mode !== 'existing') f.mode = 'existing';
  const d = st.detected;
  const major = d ? d.major : null;
  // A replica we did not build would be cut off by securing the primary.
  const rep = (d && d.replication) || null;
  const keepOnly = !!rep && rep.state !== 'none';
  const pwError = /password|authentication failed/i.test(st.detectError || '');
  const needPw = !d && primary.login && (primary.password_saved === false || pwError);
  if (needPw) {
    return `
    <p>To read it, the control plane signs in to PostgreSQL. We found <code>${esc(primary.login)}</code>; keep it or type the username you want it to use, with its password.
      ${pwError && primary.password_saved ? 'The saved password was refused.' : ''}
      We test it first, and keep it only on the control plane. It is never shown again.</p>
    ${dbPasswordForm({ key: 'setup', login: primary.login, signin: true, server: primary.name, onSaved: 'setup', button: 'Save and connect' })}
    <p class="hint">Not sure? It is the username and password you (or your hosting provider) set when PostgreSQL was installed. The login needs to be a superuser for setup to work.</p>`;
  }
  return `
    <div class="actions actions--start" style="margin-top:0">
      <button class="btn ${d ? 'btn--ghost' : 'btn--primary'} btn--sm" type="button" id="btn-setup-detect">${d ? 'Read it again' : `Connect to ${esc(primary.name || 'the primary')}`}</button>
    </div>
    ${errBox('Could not connect', st.detectError)}
    ${renderDetected(d)}
    ${d && d.in_recovery ? '<p class="saybox saybox--bad">This one is a standby copy, not the primary. Pick the server that accepts writes.</p>' : ''}
    ${d && !d.in_recovery ? `
    <div class="choices">
      ${choice('action', 'adopt', f.action, 'Keep everything as it is', 'Nothing on your servers changes: no restart, no new logins or access rules. You get monitoring, logs and the terminal.')}
      ${keepOnly ? '' : `${choice('action', 'maintain', f.action, `Keep PostgreSQL ${major} and secure it`, 'Same version. Restarts it once, then only TLS connections from the addresses you name are let in. Needed to add new standby copies.')}
      ${choice('action', 'upgrade', f.action, 'Upgrade it safely', 'A newer version is installed next to it on a spare port and everything is copied across. Then the ports are swapped. The old one stays, stopped, so you can go back. Writes stop while it is copied. If you can not have that, keep it as it is now, and use the Upgrades page afterwards: it copies while everything keeps running.')}`}
    </div>
    ${keepOnly ? `<p class="hint">${rep.state === 'found' ? 'Replication is already set up on this database (see the next step). Securing or upgrading it from here would cut that off, so those choices are not offered.' : 'We could not tell whether replication is already set up, so choices that would change it are not offered.'}</p>` : ''}
    ${f.action === 'upgrade' ? `
    <div class="formrow formrow--2">
      <label class="field">
        <span class="field__label">Upgrade to</span>
        <select class="field__input" data-setup="upgrade_to">${verOptions(st.info, f.upgrade_to || '', major)}</select>
      </label>
      <label class="field">
        <span class="field__label">How</span>
        <select class="field__input" data-setup="upgrade_method">
          <option value="upgrade" ${f.upgrade_method === 'upgrade' ? 'selected' : ''}>Copy (safest; needs room for a second copy)</option>
          <option value="clone" ${f.upgrade_method === 'clone' ? 'selected' : ''}>Clone (near-instant on XFS/Btrfs reflinks)</option>
          <option value="dump" ${f.upgrade_method === 'dump' ? 'selected' : ''}>Dump and restore (slowest; pause writes)</option>
        </select>
      </label>
    </div>` : ''}` : ''}`;
}

/* --- step 5 --- */
function sizeText(bytes) {
  if (bytes < 1024) return 'under 1 kB';
  if (bytes < 1024 ** 2) return `${Math.round(bytes / 1024)} kB`;
  return bytes < 1024 ** 3 ? `${Math.round(bytes / 1024 ** 2)} MB` : `${(bytes / 1024 ** 3).toFixed(1)} GB`;
}

function lagText(bytes) {
  if (bytes === null || bytes === undefined) return '';
  return bytes < 1024 ? 'up to date' : `${sizeText(bytes)} behind`;
}

// The replication the primary says it already has, in plain words.
function replicationFound(rep) {
  if (!rep || rep.state !== 'found') return '';
  const row = (name, what, chip, tone) => `
    <div class="srv"><div class="srv__id"><b>${esc(name)}</b></div>
      <div class="srv__what">${esc(what)}</div><span class="chip chip--sm chip--${tone}">${esc(chip)}</span></div>`;
  const list = (x) => x.filter(Boolean).join(' · ');
  const copies = rep.copies.map((c) => {
    const off = c.state === 'disconnected';
    const sync = { sync: 'synchronous', quorum: 'synchronous', async: 'asynchronous', potential: 'standby for synchronous' }[c.sync];
    return row(c.node || c.app || 'A standby', list([
      'Copy of the whole server (streaming)', off ? 'not connected to the primary now' : sync,
      lagText(c.lag_bytes), c.slot && `slot ${c.slot}`,
      !c.node && `from ${c.addr || 'this server'}, not one of the servers you added`]),
    off ? 'not connected' : (c.state || 'connected'), !off && c.state === 'streaming' ? 'ok' : 'warn');
  });
  const readers = rep.readers.map((r) => row(r.app || r.slot, list([
    `Reads changes from the database ${r.db || '?'} (logical)`, lagText(r.lag_bytes),
    r.slot && `slot ${r.slot}`, `from ${r.addr || 'this server'}`]), r.state || 'connected', r.state === 'streaming' ? 'ok' : 'warn'));
  const idle = rep.idle_slots.map((s) => row(s.slot, list([
    `A ${s.type} replication slot nobody is connected to`, s.db && `database ${s.db}`,
    s.kept_bytes > 0 && `the primary keeps ${sizeText(s.kept_bytes)} of changes for it`]),
  'not connected', 'warn'));
  return `<p>Replication is already set up:</p><div class="srvlist">${copies.concat(readers, idle).join('')}</div>`;
}

function replicasBody(info, st, scan) {
  const f = st.form;
  const rep = st.detected && st.detected.replication;
  if (rep && rep.state === 'unknown') {
    return `<p class="saybox saybox--bad">We could not read whether replication is already set up: ${esc(rep.error || 'no answer')}</p>
      <p class="hint">Nothing is set up until we know. Sign in with a superuser, then read the database again.</p>`;
  }
  const found = replicationFound(rep);
  if (info.adopted || adopting(st)) {
    const live = (scan && scan.standing) || [];
    if (found) return `${found}<p class="hint">It is already in place, so nothing is set up here. We leave it as it is and watch it.</p>`;
    return `${!rep && live.length ? `<p>${esc(live.join(', '))} already ${live.length > 1 ? 'copy' : 'copies'} this database.</p>` : `<p>${rep ? 'We asked the database: no replication is set up.' : 'No standby copy was found.'}</p>`}
      ${info.adopted ? '' : '<p class="hint">To set up a standby copy, choose <b>Keep PostgreSQL and secure it</b> in the step above. A copy needs the encrypted connection that sets up.</p>'}`;
  }
  const has = new Set(((rep && rep.copies) || []).filter((c) => c.node && c.state !== 'disconnected').map((c) => c.node));
  const others = (info.nodes || []).filter((n) => !n.primary && !has.has(n.name));
  const primary = (info.nodes || []).find((n) => n.primary) || {};
  st.replicaSeen = st.replicaSeen || {};
  others.forEach((n) => {
    if (!st.replicaSeen[n.name]) { st.replicaSeen[n.name] = true; if (!f.replicas.includes(n.name)) f.replicas.push(n.name); }
  });
  f.replicas = f.replicas.filter((r) => others.some((n) => n.name === r));
  if (!others.length && found) return `${found}<p class="hint">Every server you added already has a copy. Nothing to set up.</p>`;
  if (!others.length) {
    return `<p>With one server there is no standby. If it fails, the database is down until it is back.</p>
      ${state.readOnly ? '' : '<div class="actions actions--start"><button class="btn btn--secondary btn--sm" type="button" id="btn-setup-add">Add a server for a standby copy</button><span class="hint">Or carry on; you can add one later.</span></div>'}`;
  }
  return `${found || (rep ? '<p>We asked the database: no replication is set up yet.</p>' : '')}<p>Each server ticked here gets a live copy of ${esc(primary.name)} that can take over if it fails.</p>
    <div class="checkrow" style="flex-wrap:wrap">${others.map((n) => `
      <label class="check"><input type="checkbox" data-setup-replica="${esc(n.name)}" ${f.replicas.includes(n.name) ? 'checked' : ''}> ${esc(n.name)} <span class="hint" style="margin:0">${esc(n.host)}</span></label>`).join('')}</div>
    <p class="hint">Same PostgreSQL version, copied over an encrypted (verify-full TLS) connection.</p>`;
}

/* --- step 6 --- */
function poolerBody(info, st, scan) {
  const f = st.form;
  if (info.pooler) return `<p>PgDog at <code>${esc(info.pooler.host)}:${esc(info.pooler.port)}</code> is connected.</p>`;
  const found = (scan && scan.pgdog) || [];
  const p = f.pooler;
  const hosts = [...new Set((info.nodes || []).map((n) => n.host))];
  const choiceP = (k, title, desc) => `
    <label class="choice${f.pooler_choice === k ? ' is-on' : ''}"><input type="radio" name="pooler_choice" value="${k}" ${f.pooler_choice === k ? 'checked' : ''} data-setup="pooler_choice">
      <span class="choice__title">${esc(title)}</span><p class="choice__desc">${esc(desc)}</p></label>`;
  return `
    <p>PgDog sits in front of the database. Your applications connect to it, and it sends writes to the primary and spreads reads over the standbys. After a switch it follows the new primary, so the applications keep the same address.</p>
    ${found.length ? `<p class="saybox saybox--ok">We found PgDog running on <b>${esc(found[0].node)}</b>${found[0].port ? `, port ${esc(found[0].port)}` : ''}.</p>` : ''}
    <div class="choices">
      ${found.length ? choiceP('connect', 'Use the PgDog we found', 'We connect to its admin console and keep its list of databases up to date.')
        : choiceP('connect', 'Connect the PgDog you already run', 'Next to this control plane in Docker, or on another server. We look for it, then sign in to its admin console.')}
      ${adopting(st) ? '' : choiceP('install', 'Install PgDog for me', 'On one of your servers, locked down, with TLS on both sides.')}
      ${choiceP('skip', 'Not now', 'Applications connect straight to the primary. You can add PgDog later.')}
    </div>
    ${f.pooler_choice === 'connect' ? `<div class="actions actions--start"><button class="btn btn--primary btn--sm" type="button" id="btn-setup-pgdog-connect"${found.length ? ` data-host="${esc(found[0].host)}" data-port="${esc(found[0].port || 6432)}"` : ''}>${found.length ? 'Connect PgDog' : 'Find and connect PgDog'}</button>
      <span class="hint">Your own pgdog.toml is never changed; we only read its pools and send its admin commands.</span></div>` : ''}
    ${f.pooler_choice === 'install' && !adopting(st) ? `
    <div class="formgrid formgrid--two">
      <label class="field"><span class="field__label">Which server</span>
        <select class="field__input" data-setup-pooler="host"><option value="">Choose…</option>${hosts.map((h) => `<option value="${esc(h)}" ${p.host === h ? 'selected' : ''}>${esc(h)}</option>`).join('')}</select></label>
      <label class="field"><span class="field__label">Port</span>
        <input class="field__input" data-setup-pooler="port" value="${esc(p.port)}" inputmode="numeric"></label>
      <label class="field"><span class="field__label">Application login</span>
        <input class="field__input" data-setup-pooler="app_user" value="${esc(p.app_user)}" placeholder="app" spellcheck="false"></label>
      <label class="field"><span class="field__label">Application database</span>
        <input class="field__input" data-setup-pooler="app_database" value="${esc(p.app_database)}" placeholder="app" spellcheck="false"></label>
      <label class="field field--wide"><span class="field__label">PgDog image (a pinned release)</span>
        <input class="field__input" data-setup-pooler="image" value="${esc(p.image)}" spellcheck="false"></label>
    </div>
    <p class="hint">The login gets a generated password, kept in the credential store. If the database does not exist it is created for that login.</p>` : ''}`;
}

/* --- step 7 --- */
function accessBody(st, scan) {
  const f = st.form;
  const sug = scan && scan.suggested_control_cidr;
  if (sug && !f.control_cidrs && !f.cidrTouched) f.control_cidrs = sug;
  return `
    <p>Only these addresses may reach the database, and only over TLS with a password. Everything else is refused.</p>
    <div class="formrow formrow--2">
      <label class="field"><span class="field__label">This control plane</span>
        <input class="field__input" data-setup="control_cidrs" value="${esc(f.control_cidrs)}" placeholder="10.0.0.10/32" spellcheck="false"></label>
      <label class="field"><span class="field__label">Your applications <span class="hint">(optional)</span></span>
        <input class="field__input" data-setup="app_cidrs" value="${esc(f.app_cidrs)}" placeholder="10.0.2.0/24" spellcheck="false"></label>
    </div>
    ${sug ? `<p class="hint">Filled in with the address your servers see us coming from (${esc(sug)}). The servers always reach each other.</p>` : '<p class="hint">Write an address with /32 for one machine, or a network like 10.0.2.0/24.</p>'}`;
}

/* --- step 8 --- */
function reviewBody(info, st) {
  if (info.adopted) {
    return `<p>Your cluster is set up as it was, and nothing on the servers was changed. You can secure or upgrade it later.</p>
      <div class="actions actions--start">
        <a class="btn btn--primary btn--sm" href="#/monitoring">Go to monitoring</a>
        ${state.readOnly ? '' : '<button class="btn btn--ghost btn--sm" type="button" id="btn-setup-reopen">Open the setup again</button>'}</div>`;
  }
  if (info.configured) {
    return `<p>Your cluster is built. Run the setup again to add standby copies or the pooler; every step checks before it changes, so it is safe to repeat.</p>
      <div class="actions actions--start">
        <button class="btn btn--secondary btn--sm" type="button" id="btn-setup-review">Review the plan again</button>
        <a class="btn btn--ghost btn--sm" href="#/monitoring">Go to monitoring</a></div>`;
  }
  return `<p>Nothing has run yet. Next you see every step that will run, in order, and confirm it.</p>
    <div class="actions actions--start"><button class="btn btn--primary" type="button" id="btn-setup-review">Review the plan</button></div>`;
}

// Redraws replace the inputs; put the caret back where the person was.
function keepFocus(draw) {
  const a = document.activeElement;
  const key = a && a.getAttribute ? (a.getAttribute('data-setup') || a.id) : null;
  const isSetup = a && a.getAttribute && a.getAttribute('data-setup');
  const start = a && 'selectionStart' in a ? a.selectionStart : null;
  const end = a && 'selectionEnd' in a ? a.selectionEnd : null;
  draw();
  if (!key) return;
  const b = isSetup ? document.querySelector(`[data-setup="${CSS.escape(key)}"]`) : document.getElementById(key);
  if (!b || b === document.activeElement) return;
  b.focus();
  try { if (start !== null) b.setSelectionRange(start, end); } catch (e) { /* not a text field */ }
}

function renderSetup() { keepFocus(drawSetup); }

function drawSetup() {
  const panel = $('#panel-setup');
  const body = $('#setup-body');
  const st = state.setup;
  const info = st.info;
  if (!info || !body) return;
  panel.hidden = false;
  $('#nav-setup').hidden = !!info.configured;
  renderSetupStrip(info);
  PAGES.setup[1] = info.configured ? 'Setup' : 'Get started';
  PAGES.setup[0] = info.configured ? 'Overview' : 'Cluster';
  if (currentPage() === 'setup') showPage('setup');
  $('#setup-note').textContent = info.configured
    ? `Built: PostgreSQL ${info.pg_version} on ${info.primary}, ${info.adopted ? 'kept as it was' : 'verify-full TLS'}. Come back here to grow it.`
    : 'Add your servers; we look at what is on them and take it from there';
  const prog = setupProgress(info, st);
  renderStepper(prog);
  renderArchBanner(info, prog);

  if (st.job) { body.innerHTML = renderSetupJob(st.job); return; }
  if (st.plan) { body.innerHTML = renderSetupPlan(st.plan); return; }

  const scan = prog.scan;
  const f = st.form;
  if (f.pooler_choice === 'install' && !adopting(st)) f.pooler_on = true; else f.pooler_on = false;
  body.innerHTML = `
    <div class="journey__steps">
      ${jstep(0, 'basics', prog, 'A few things the control plane needs before it can work on your servers.', basicsBody(prog, info))}
      ${jstep(1, 'servers', prog, 'Every server that will be part of your database setup. We connect to each one as you add it.', serversBody(info, scan))}
      ${jstep(2, 'found', prog, 'We check each server for PostgreSQL and PgDog, and which database your applications write to.', foundBody(info, st, scan))}
      ${jstep(3, 'database', prog, 'Keep the database you have, upgrade it, or install a new one.', databaseBody(info, st, scan))}
      ${jstep(4, 'replicas', prog, 'Copies on your other servers, ready to take over. Optional.', replicasBody(info, st, scan))}
      ${jstep(5, 'pooler', prog, 'One address for your applications that always finds the primary. Optional.', poolerBody(info, st, scan))}
      ${jstep(6, 'access', prog, 'Which machines may connect to the database.', info.adopted || adopting(st)
    ? '<p>Your own access rules (<code>pg_hba.conf</code>) stay as they are.</p>' : accessBody(st, scan))}
      ${jstep(7, 'review', prog, 'See exactly what will happen, then confirm.', reviewBody(info, st))}
      ${errBox('Blocked', st.error)}
    </div>`;
}

/* The way back to Setup, on the Overview page. */
function renderSetupStrip(info) {
  const box = $('#overview-setup');
  if (!box) return;
  box.hidden = false;
  if (!info.configured) {
    box.innerHTML = `<div><h2 class="panel__title">Setup is not finished</h2><p class="hint">It picks up where you left off.</p></div>
      <a class="btn btn--primary btn--sm" href="#/setup">Continue the setup</a>`;
    return;
  }
  box.innerHTML = `<div><h2 class="panel__title">Setup is complete</h2>
      <p class="hint">PostgreSQL ${esc(info.pg_version)} on ${esc(info.primary)}${info.adopted ? ', kept as it was' : ''}. Go back to it to add servers or PgDog, or to go through the steps again.</p></div>
    <a class="btn btn--secondary btn--sm" href="#/setup">Open the setup</a>`;
}

function renderArchBanner(info, prog) {
  const b = $('#arch-setup-banner');
  if (!b) return;
  if (info.configured) { b.hidden = true; return; }
  const [, title] = STEP_TITLES[prog.current];
  b.hidden = false;
  b.innerHTML = `<span><b>Setup is not finished.</b> Next: step ${prog.current + 1}, ${esc(title.toLowerCase())}.</span>
    <a class="btn btn--primary btn--sm" href="#/setup">Continue the setup</a>`;
}

async function setupScan(button, quiet) {
  const st = state.setup;
  if (st.scanning) return;
  st.scanning = true;
  st.scanError = null;
  if (button) { busy(button, true); st.detected = null; }
  if (!quiet) renderSetup();
  try {
    st.scan = await api('/api/setup/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    st.scanKey = nodesKey(st.info);
    st.pick = null;
    st.repick = false;
    // A fresh look settles the obvious answers; the operator can still change them.
    if (st.scan.state === 'found_primary' && !st.scan.primary_needs_update) { st.form.mode = 'existing'; st.where = null; }
    else if (st.scan.state === 'none') { st.form.mode = 'new'; st.where = st.where || 'install'; }
    else { st.form.mode = ''; st.detected = null; st.where = null; }
    if ((st.scan.pgdog || []).length && !st.form.pooler_choice) st.form.pooler_choice = 'connect';
  } catch (err) {
    st.scanError = err.message;
  }
  st.scanning = false;
  renderSetup();
  // The primary is known and so is its login: read it without asking.
  const main = ((st.info && st.info.nodes) || []).find((n) => n.primary);
  if (st.scan && !st.scanError && st.scan.state === 'found_primary' && !st.scan.primary_needs_update
      && !st.info.configured && main && main.password_saved && !st.detected) await setupDetect(null);
}

async function setupReloadAndScan(force) {
  const info = await api('/api/setup').catch(() => null);
  if (!info) return;
  const st = state.setup;
  st.info = info;
  if (!st.manual.node && (info.nodes || []).length) st.manual.node = info.nodes[0].name;
  const changed = st.scanKey !== nodesKey(info);
  if (!info.configured && (info.nodes || []).length && (force || changed)) await setupScan(null, true);
  else renderSetup();
}

async function setupUsePrimary(node, port, extra, name) {
  try {
    if (extra) await jpost(`/api/nodes/${encodeURIComponent(node)}`, extra);
    await jpost('/api/setup/primary', Object.assign({ node, name: name || null }, port ? { port: Number(port) } : {}));
    toast(`${node} holds the primary`, 'ok');
    state.setup.detected = null;
    state.setup.where = null;
    await setupReloadAndScan(true);
    if (typeof refreshAll === 'function') refreshAll();
  } catch (err) {
    toast(err.message, 'bad');
  }
}

async function setupSharedKey(button) {
  busy(button, true);
  try {
    await jpost('/api/credentials/shared-key', { action: 'generate' });
    toast('the control plane has its own key now', 'ok');
    if (typeof loadAccess === 'function') await loadAccess();
    if (typeof loadCredentials === 'function') loadCredentials();
    await setupReloadAndScan();
  } catch (err) {
    toast(err.message, 'bad');
    busy(button, false);
  }
}

function setupClick(ev) {
  const t = (sel) => ev.target.closest(sel);
  let b;
  if ((b = t('[data-setup-goto]'))) {
    ev.preventDefault();
    const el = document.getElementById(`setup-step-${b.dataset.setupGoto}`);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    return true;
  }
  if (t('#btn-setup-add')) { openDrawer('add'); return true; }
  if ((b = t('[data-setup-edit]'))) { openDrawer('node', b.dataset.setupEdit, 'edit'); return true; }
  if ((b = t('#btn-setup-scan'))) { setupScan(b); return true; }
  if ((b = t('#btn-setup-sharedkey'))) { setupSharedKey(b); return true; }
  if ((b = t('[data-setup-primary]'))) { busy(b, true); setupUsePrimary(b.dataset.setupPrimary, b.dataset.port); return true; }
  if (t('#btn-setup-repick')) { state.setup.repick = true; state.setup.detected = null; state.setup.form.mode = ''; renderSetup(); return true; }
  if ((b = t('#btn-setup-reopen'))) {
    busy(b, true);
    jpost('/api/setup/reopen', {}).then(() => setupReloadAndScan(true))
      .catch((err) => { toast(err.message, 'bad'); busy(b, false); });
    return true;
  }
  if ((b = t('#btn-setup-usepick'))) {
    const c = state.setup.scan.candidates[Number(state.setup.pick)];
    if (!c) return true;
    busy(b, true);
    const extra = (c.where === 'container' || c.where === 'swarm') ? { runtime: c.where, service: c.name } : null;
    setupUsePrimary(c.node, c.port, extra, c.name);
    return true;
  }
  if ((b = t('#btn-setup-manual'))) {
    const m = state.setup.manual;
    busy(b, true);
    const extra = { runtime: m.runtime };
    if (m.runtime !== 'host') extra.service = m.service;
    setupUsePrimary(m.node, m.port || 5432, extra, extra.service);
    return true;
  }
  if ((b = t('#btn-setup-pgdog-connect'))) {
    arch.pool = b.dataset.host ? { mode: 'connect', host: b.dataset.host, port: b.dataset.port } : { mode: 'connect' };
    openDrawer('pool-setup');
    return true;
  }
  return false;
}

function onJourneyInput(ev) {
  const t = ev.target;
  const st = state.setup;
  if (!st.form) return false;
  const pick = t.getAttribute('data-setup-pick');
  const where = t.getAttribute('data-setup-where');
  const man = t.getAttribute('data-setup-manual');
  if (pick !== null) {
    if (pick === 'install') { st.where = 'install'; st.pick = null; st.form.mode = 'new'; } else { st.pick = pick; st.where = null; st.form.mode = ''; }
    renderSetup();
    return true;
  }
  if (where !== null) {
    st.where = where;
    st.form.mode = where === 'install' ? 'new' : '';
    renderSetup();
    return true;
  }
  if (man !== null) {
    st.manual[man] = t.value;
    if (t.tagName === 'SELECT') renderSetup();
    return true;
  }
  if (t.getAttribute('data-setup') === 'control_cidrs') st.form.cidrTouched = true;
  return false;
}

function setupPayload() {
  const f = state.setup.form;
  const out = {
    mode: f.mode,
    control_cidrs: f.control_cidrs,
    app_cidrs: f.app_cidrs,
    replicas: adopting(state.setup) ? [] : f.replicas,
  };
  if (f.mode === 'new') out.version = Number(f.version);
  else {
    out.action = f.action;
    if (f.action === 'upgrade') {
      if (f.upgrade_to) out.upgrade_to = Number(f.upgrade_to);
      out.upgrade_method = f.upgrade_method;
    }
  }
  if (f.pooler_on) out.pooler = Object.assign({}, f.pooler, { port: Number(f.pooler.port) || 6432 });
  return out;
}

function renderSetupPlan(plan) {
  const ops = (plan.ops || []).map((o) => `
    <li class="plan__step">
      <div>
        <div class="plan__name">${esc(o.title)}</div>
        <p class="plan__desc">${esc(o.detail)}</p>
        ${(o.steps || []).length ? `<ul class="ticks" style="margin-top:6px">${o.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ul>` : ''}
      </div>
    </li>`).join('');
  const warns = (plan.warnings || []).map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('');
  const canRun = !state.readOnly && state.setup.info && state.setup.info.ready;
  return `
    <div class="plan">
      <div class="plan__head">
        <span class="plan__title">The plan — PostgreSQL ${esc(plan.version)}</span>
        <span class="chip chip--info"><i class="chip__dot"></i>nothing has run yet</span>
      </div>
      <ol class="plan__steps">${ops}</ol>
      ${warns ? `<div class="plan__warn">${warns}</div>` : ''}
    </div>
    ${canRun ? `
    <div class="confirm">
      <label class="confirm__label" for="setup-confirm">Type <b>${esc(plan.confirm)}</b> to run it</label>
      <div class="confirm__row">
        <input class="field__input" id="setup-confirm" type="text" autocomplete="off" spellcheck="false" placeholder="${esc(plan.confirm)}">
        <button class="btn btn--danger" id="btn-setup-run" disabled>Run the setup</button>
      </div>
      <p class="confirm__note">It stops at the first problem and says what completed. Every step checks before it changes, so it is safe to run again.</p>
    </div>` : `<p class="hint">${state.readOnly ? 'The control plane is in read-only mode.' : 'Fix the readiness items first; the plan can then be run.'}</p>`}
    <div class="actions"><button class="btn btn--ghost btn--sm" id="btn-setup-back">Change the answers</button></div>`;
}

function renderSetupJob(job) {
  const rows = (job.log || []).map((line) => `<div class="log__row"><span class="log__text">${esc(line)}</span></div>`).join('');
  const chip = job.state === 'ok'
    ? '<span class="chip chip--ok"><i class="chip__dot"></i>completed</span>'
    : (job.state === 'failed'
      ? '<span class="chip chip--bad"><i class="chip__dot"></i>stopped</span>'
      : '<span class="chip chip--warn"><i class="chip__dot"></i>running</span>');
  return `
    <div class="plan">
      <div class="plan__head"><span class="plan__title">Setting up the cluster</span>${chip}</div>
      <div class="log" style="max-height:480px">${rows || '<div class="log__empty">starting…</div>'}</div>
    </div>
    ${job.error ? `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">Stopped</h3></div><p class="blocked__msg">${esc(job.error)}</p></div>` : ''}
    ${job.state === 'running' ? '' : '<div class="actions"><button class="btn btn--ghost btn--sm" id="btn-setup-close">Close</button></div>'}`;
}

async function setupDetect(button) {
  if (button) busy(button, true);
  state.setup.detectError = null;
  try {
    state.setup.detected = await api('/api/setup/detect', { method: 'POST' });
    const a = state.setup.detected.assessment || {};
    const rep = state.setup.detected.replication;
    state.setup.form.action = rep && rep.state !== 'none' ? 'adopt' : (a.supported ? 'maintain' : 'upgrade');
  } catch (err) {
    state.setup.detected = null;
    state.setup.detectError = err.message;
  }
  renderSetup();
}

async function setupReview(button) {
  busy(button, true);
  state.setup.error = null;
  try {
    state.setup.plan = await api('/api/setup/plan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(setupPayload()),
    });
  } catch (err) {
    state.setup.plan = null;
    state.setup.error = err.message;
  }
  renderSetup();
}

async function setupRun(button) {
  const typed = (($('#setup-confirm') || {}).value || '').trim();
  busy(button, true);
  try {
    const job = await api('/api/setup/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(Object.assign(setupPayload(), { confirm: typed })),
    });
    state.setup.job = job;
    state.setup.plan = null;
    renderSetup();
    pollSetup(job.id);
  } catch (err) {
    busy(button, false);
    toast(err.message, 'bad');
  }
}

function pollSetup(jobId) {
  const st = state.setup;
  if (st.poll) clearInterval(st.poll);
  st.poll = setInterval(async () => {
    let job;
    try { job = await api(`/api/jobs/${jobId}`); } catch (_) {
      clearInterval(st.poll); st.poll = null; return;
    }
    st.job = job;
    renderSetup();
    if (job.state !== 'running') {
      clearInterval(st.poll); st.poll = null;
      toast(job.state === 'ok' ? 'the cluster is set up' : (job.error || 'the setup stopped'),
        job.state === 'ok' ? 'ok' : 'bad');
      await Promise.all([loadStatus(true), loadActivity(), loadNodes(), loadServers(true)]);
      const info = await api('/api/setup').catch(() => null);
      if (info) st.info = info;
    }
  }, 1500);
}

function onSetupInput(ev) {
  const t = ev.target;
  const f = state.setup.form;
  if (!f) return false;
  const key = t.getAttribute('data-setup');
  const rep = t.getAttribute('data-setup-replica');
  const pool = t.getAttribute('data-setup-pooler');
  if (!key && !rep && !pool) return false;
  if (rep) {
    f.replicas = t.checked ? Array.from(new Set(f.replicas.concat([rep])))
      : f.replicas.filter((r) => r !== rep);
    return true;
  }
  if (pool) { f.pooler[pool] = t.value; return true; }
  if (key === 'pooler_on') f.pooler_on = t.checked;
  else f[key] = t.value;
  // Choices that change which questions follow re-render; typing does not.
  if (t.type === 'radio' || t.type === 'checkbox' || t.tagName === 'SELECT') renderSetup();
  return true;
}


/* ------------------------------------------------------------- monitor -- */

state.monitor = { data: null, window: 3600 };

function ago(ts) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 90) return `${s}s ago`;
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 172800) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

function sparkline(points, limit) {
  // points: [[ts, bytes, seconds], ...]. Drawn in bytes against the limit.
  if (!points || points.length < 2) return '<span class="hint" style="margin:0">collecting…</span>';
  const w = 260, h = 44;
  const vals = points.map((p) => p[1]);
  const max = Math.max(limit || 0, ...vals, 1);
  const t0 = points[0][0], t1 = points[points.length - 1][0] || t0 + 1;
  const x = (t) => ((t - t0) / Math.max(1, t1 - t0)) * w;
  const y = (v) => h - 2 - (v / max) * (h - 4);
  const d = points.map((p, i) => `${i ? 'L' : 'M'}${x(p[0]).toFixed(1)},${y(p[1]).toFixed(1)}`).join('');
  const lim = limit ? `<line x1="0" x2="${w}" y1="${y(limit).toFixed(1)}" y2="${y(limit).toFixed(1)}" class="spark__limit"/>` : '';
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="replication lag trend">${lim}<path d="${d}" class="spark__line"/></svg>`;
}

function renderMonitor() {
  const body = $('#monitor-body');
  const d = state.monitor.data;
  if (!body) return;
  $('#btn-monitor-window').textContent = state.monitor.window === 3600 ? 'Show 24 hours' : 'Show 1 hour';
  if (!d) { body.innerHTML = '<div class="skeleton" style="height:80px"></div>'; return; }
  if (!d.enabled) {
    body.innerHTML = '<p class="hint">Background monitoring is off (HA_CONTROL_MONITOR_INTERVAL is 0).</p>';
    return;
  }
  const last = d.last_sample;
  $('#monitor-note').textContent = last
    ? `Sampled every ${d.interval}s, last ${ago(last.at)}${d.webhook || d.email ? ` · alerts go to ${[d.email && 'email', d.webhook && 'the webhook'].filter(Boolean).join(' and ')}` : ' · alerts are not sent anywhere yet; add an email server in Settings'}`
    : 'Waiting for the first sample';

  const firing = (d.firing || []).map((e) => `
    <div class="notice notice--${e.alert.severity === 'critical' ? 'blocked' : 'warning'}">
      <div class="notice__icon">${e.alert.severity === 'critical' ? '✕' : '!'}</div>
      <div>
        <h3 class="notice__title">${esc(e.alert.title)}</h3>
        <p class="notice__detail">${esc(e.alert.detail)}</p>
        <div class="notice__meta">
          <span class="chip ${e.alert.severity === 'critical' ? 'chip--bad' : 'chip--warn'}"><i class="chip__dot"></i>${esc(e.alert.severity)}</span>
          <span class="chip">since ${esc(ago(e.since))}</span>
        </div>
      </div>
    </div>`).join('');

  const th = d.thresholds || {};
  const series = d.lag_series || {};
  const names = Object.keys(series).sort();
  const lag = names.length ? names.map((n) => {
    const pts = series[n];
    const cur = pts[pts.length - 1] || [0, 0, 0];
    return `
      <div class="lagrow">
        <span class="lagrow__name">${esc(n)}</span>
        ${sparkline(pts, th.lag_bytes)}
        <span class="lagrow__now">${esc(bytes(cur[1]))} · ${esc(cur[2])}s</span>
      </div>`;
  }).join('') : '<p class="hint" style="margin:0">No replica is streaming yet.</p>';

  const events = (d.events || []).slice(0, 8).map((e) => `
    <div class="log__row"><span class="log__time">${esc(clock(new Date(e.at * 1000).toISOString()))}</span><span class="log__actor">${esc(e.event)}</span><span class="log__text">${esc(e.alert.title)}</span></div>`).join('');

  body.innerHTML = `
    ${d.error ? `<p class="hint" style="color:var(--amber)">${esc(d.error)}</p>` : ''}
    ${firing ? `<div class="notices">${firing}</div>` : '<p class="allclear"><span class="chip chip--ok"><i class="chip__dot"></i>all clear</span> No alert is firing.</p>'}
    <p class="micro" style="margin-top:16px">Replication lag (line: the ${esc(bytes(th.lag_bytes))} limit)</p>
    <div class="lagrows">${lag}</div>
    ${events ? `<p class="micro" style="margin-top:16px">Recent alert changes</p><div class="log">${events}</div>` : ''}
    ${(d.webhook || d.email) && !state.readOnly ? '<div class="actions"><button class="btn btn--ghost btn--sm" id="btn-monitor-test" type="button">Send a test notification</button></div>' : ''}`;
}

async function loadMonitor() {
  try {
    state.monitor.data = await api(`/api/monitor?window=${state.monitor.window}`);
    renderMonitor();
    setBadge('monitoring', (state.monitor.data.firing || []).length);
    if (state.status) renderStats(state.status);
  } catch (err) {
    if (err.status !== 401) { state.monitor.data = null; renderMonitor(); }
  }
}

function startMonitorPoll() {
  if (state.monitor.poll) return;
  state.monitor.poll = setInterval(loadMonitor, 15000);
}

/* ------------------------------------------------------- in sync, rejoin -- */

state.sync = { data: null, busy: false, error: null };
state.rejoin = { plan: null, method: 'rewind' };

async function loadSync() {
  const btn = $('#btn-sync-check');
  state.sync.busy = true;
  if (btn) busy(btn, true);
  renderSync();
  try {
    state.sync.data = await api('/api/replication/sync');
    state.sync.error = null;
  } catch (err) {
    if (err.status === 401) return;
    state.sync.error = err.message;
  } finally {
    state.sync.busy = false;
    if (btn) busy(btn, false);
  }
  renderSync();
  renderRejoinPanel(state.status);
  const d = state.sync.data;
  setBadge('replication', d && !state.sync.error
    ? d.replicas.filter((r) => !r.in_sync).length : 0);
}

function renderSync() {
  const body = $('#sync-body');
  if (!body) return;
  const d = state.sync.data;
  if (state.sync.error) {
    body.innerHTML = `<p class="hint" style="color:var(--red-600)">${esc(state.sync.error)}</p>`;
    return;
  }
  if (!d) {
    body.innerHTML = state.sync.busy ? '<div class="skeleton" style="height:60px"></div>'
      : '<p class="hint" style="margin:0">Not checked yet.</p>';
    return;
  }
  $('#sync-note').textContent = `Checked ${ago(Date.parse(d.checked_at) / 1000)} against ${d.primary} at ${d.lsn}, timeline ${d.timeline}`;
  if (!d.replicas.length) { body.innerHTML = '<p class="hint" style="margin:0">There are no replicas.</p>'; return; }
  body.innerHTML = `<div class="noderows">${d.replicas.map((r) => `
    <div class="noderow">
      <span class="noderow__name">${esc(r.name)}</span>
      <span class="noderow__addr">${r.in_sync
        ? '<span class="chip chip--ok"><i class="chip__dot"></i>in sync</span>'
        : '<span class="chip chip--bad"><i class="chip__dot"></i>not in sync</span>'}
        <span class="chip">${esc(r.sync_state || 'async')}</span></span>
      <span class="noderow__meta">${r.in_sync
        ? `replayed everything the primary had written${r.behind_bytes === 0 ? '' : ''}`
        : esc((r.problems || []).join('; '))}</span>
    </div>`).join('')}</div>`;
}

function renderRejoinPanel(d) {
  const body = $('#rejoin-body');
  if (!body) return;
  if (state.job && state.job.action === 'rejoin') { body.innerHTML = renderJob('rejoin', state.job); return; }
  const plan = state.rejoin.plan;
  if (plan) {
    body.innerHTML = `
      <div class="plan">
        <div class="plan__head">
          <span class="plan__title">Preview — ${esc(plan.node)}</span>
          <span class="chip chip--info"><i class="chip__dot"></i>dry run</span>
          <span class="chip">${esc(plan.method === 'rewind' ? 'pg_rewind' : 'fresh clone')}</span>
          <span class="chip">from ${esc(plan.primary)}</span>
        </div>
        <ol class="plan__steps">${stepList(plan.steps)}</ol>
        ${(plan.warnings || []).length ? `<div class="plan__warn">${plan.warnings.map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('')}</div>` : ''}
      </div>
      ${state.readOnly ? '' : `
      <div class="confirm">
        <label class="confirm__label" for="rejoin-confirm">Type <b>${esc(plan.node)}</b> to confirm</label>
        <div class="confirm__row">
          <input class="field__input" id="rejoin-confirm" type="text" autocomplete="off" spellcheck="false" placeholder="${esc(plan.node)}">
          <button class="btn btn--danger" id="btn-rejoin-execute" disabled>Rejoin</button>
        </div>
      </div>`}
      <div class="actions"><button class="btn btn--ghost btn--sm" data-cancel-rejoin="1">Cancel</button></div>`;
    return;
  }
  const nodes = (d && d.nodes) || [];
  const primary = d && d.actual_primary;
  // Streaming comes from the in-sync check, which asks the primary.
  const sync = state.sync.data && state.sync.data.primary === primary ? state.sync.data : null;
  const streams = (name) => {
    if (!sync) return true;  // unknown yet: only list what is clearly down
    const r = sync.replicas.find((x) => x.name === name);
    return !!r && r.state === 'streaming';
  };
  const candidates = nodes.filter((n) => n.name !== primary
    && (!n.reachable || n.in_recovery === false || !streams(n.name)));
  if (!candidates.length) {
    body.innerHTML = '<p class="hint" style="margin:0">Every replica is running as one. After a switch, the old primary shows up here.</p>';
    return;
  }
  body.innerHTML = `
    <div class="noderows">${candidates.map((n) => `
      <div class="noderow">
        <span class="noderow__name">${esc(n.name)}</span>
        <span class="noderow__addr">${esc(n.host)}:${esc(n.port)}</span>
        <span class="noderow__meta">${esc(!n.reachable ? 'stopped or unreachable' : (n.in_recovery === false ? 'accepting writes' : 'not streaming'))}</span>
        <span class="noderow__actions">
          <select class="field__input" data-rejoin-method="${esc(n.name)}" style="width:auto;height:30px;padding:0 8px">
            <option value="rewind">pg_rewind</option>
            <option value="reclone">fresh clone</option>
          </select>
          <button class="btn btn--secondary btn--sm" data-rejoin="${esc(n.name)}">Preview</button>
        </span>
      </div>`).join('')}</div>
    <p class="hint">pg_rewind copies only what changed since the switch. A fresh clone sets the old data aside (it is kept, not deleted) and copies everything.</p>`;
}

async function previewRejoin(name, method) {
  const body = $('#rejoin-body');
  body.innerHTML = '<div class="skeleton" style="height:120px"></div>';
  try {
    state.rejoin.plan = await api('/api/rejoin/plan', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, method }),
    });
    renderRejoinPanel(state.status);
  } catch (err) {
    state.rejoin.plan = null;
    body.innerHTML = `
      <div class="blocked">
        <div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">Blocked</h3></div>
        <p class="blocked__msg">${esc(err.message)}</p>
      </div>
      <div class="actions"><button class="btn btn--ghost btn--sm" data-cancel-rejoin="1">Back</button></div>`;
  }
}

/* ---------------------------------------------------------- read copies -- */

state.copies = { data: null, plan: null, form: { databases: [] }, counts: {}, action: null };

async function loadCopies() {
  try {
    state.copies.data = await api('/api/logical');
  } catch (err) {
    if (err.status !== 401) toast(err.message, 'bad');
    return;
  }
  renderCopies();
  renderCopyAdd();
  loadAdoption();
  const bad = state.copies.data.copies.filter((c) => !c.in_sync).length;
  setBadge('copies', bad);
}

// What already follows the primary but is not a read copy: whole-server
// replicas, and logical readers that something else set up.
function copyFollowers(d) {
  const row = (name, addr, what, chip, tone) => `
    <div class="srv"><div class="srv__id"><b>${esc(name)}</b>${addr ? `<code>${esc(addr)}</code>` : ''}</div>
      <div class="srv__what">${esc(what.filter(Boolean).join(' · '))}</div>
      <span class="chip chip--${tone}" style="justify-self:start"><i class="chip__dot"></i>${esc(chip)}</span></div>`;
  const dbs = d.databases || [];
  const replicas = (d.replicas || []).map((r) => {
    const off = r.state === 'disconnected';
    return row(r.node || r.app || 'A replica', r.address || r.addr, [
      dbs.length ? `Every database: ${dbs.join(', ')}` : 'Every database',
      off && 'not connected to the primary now', lagText(r.lag_bytes),
      !r.node && 'not one of the servers you added'],
    off ? 'not connected' : (r.state || 'state not known'), off ? 'bad' : (r.state === 'streaming' ? 'ok' : 'warn'));
  });
  const readers = (d.readers || []).map((r) => row(r.app || r.slot || 'A reader', r.addr, [
    `Reads changes from ${r.db || 'one database'}`, lagText(r.lag_bytes), 'not made by HA Control'],
  r.state || 'connected', r.state === 'streaming' ? 'ok' : 'warn'));
  const group = (title, hint, rows) => (rows.length ? `<p class="micro">${title}</p>
    <p class="hint" style="margin:4px 0 10px">${hint}</p><div class="srvlist" style="margin-bottom:20px">${rows.join('')}</div>` : '');
  return (d.replication_error ? `<p class="saybox saybox--bad" style="margin-bottom:15px">We could not read what follows the primary: ${esc(d.replication_error)}</p>` : '')
    + group('Whole-server replicas', 'A live copy of the entire server, for reading and for taking over. Look after these on <a href="#/replication">Replication</a>.', replicas)
    + group('Other logical readers', 'Something else reads changes from the primary. HA Control leaves these alone.', readers);
}

// A cluster that was taken on as it is: what is in place, what is missing,
// and a button for each. Asked for on its own, because it signs in to
// every server.
async function loadAdoption() {
  const panel = $('#panel-adopt');
  panel.hidden = !state.copies.data.adopting;
  if (panel.hidden || (state.fixing && panel.querySelector('.notice__flow:not(:empty)'))) return;
  const body = $('#adopt-body');
  if (!body.innerHTML) body.innerHTML = '<div class="skeleton" style="height:120px"></div>';
  let d;
  try { d = await api('/api/adoption'); } catch (err) {
    body.innerHTML = `<p class="saybox saybox--bad">We could not check the servers: ${esc(err.message)}</p>`;
    return;
  }
  if (panel.querySelector('.notice__flow:not(:empty)') && state.fixing) return;
  const left = d.checks.filter((c) => c.state !== 'ok').length;
  $('#adopt-note').textContent = d.done ? 'Everything is in place' : `${d.checks.length - left} of ${d.checks.length} in place`;
  const chip = { ok: ['ok', 'in place'], todo: ['warn', 'missing'], blocked: ['bad', 'needs you'] };
  const fix = (id, label, tone) => `<button type="button" class="btn btn--${tone} btn--sm" data-fix="${esc(id)}" data-fix-label="${esc(label)}">${esc(label)}</button>`;
  body.innerHTML = `
    ${d.all && !state.readOnly ? `<div class="adopt adopt--all"><div class="adopt__row"><p class="hint" style="margin:0">Your replica keeps streaming and your own access rules stay. ${d.checks.some((c) => c.restart && c.state !== 'ok') ? `Each server restarts once, ${esc(d.primary)} last: a few seconds without the database.` : 'Nothing restarts.'}</p>${fix(d.all, 'Do all of it', 'primary')}</div><div class="notice__flow"></div></div>` : ''}
    <div class="srvlist">${d.checks.map((c) => `
      <div class="adopt srv srv--check"><div class="srv__id"><b>${esc(c.title)}</b></div>
        <div class="srv__what">${esc(c.detail)}${c.restart && c.state === 'todo' ? ' <b>Needs a restart.</b>' : ''}</div>
        <div class="adopt__go"><span class="chip chip--${chip[c.state][0]}"><i class="chip__dot"></i>${chip[c.state][1]}</span>
          ${c.fix && !state.readOnly ? fix(c.fix.id, c.fix.label, 'secondary') : ''}
          ${c.link ? `<a class="btn btn--secondary btn--sm" href="${esc(c.link.href)}">${esc(c.link.label)}</a>` : ''}</div>
        <div class="notice__flow"></div></div>`).join('')}</div>`;
}

function renderCopies() {
  const body = $('#copies-body');
  const d = state.copies.data;
  if (!body) return;
  if (state.job && String(state.job.action).startsWith('read-copy-')) {
    body.innerHTML = renderJob(state.job.action === 'read-copy-resync' ? 'resync' : 'remove', state.job);
    return;
  }
  if (!d) { body.innerHTML = '<div class="skeleton" style="height:60px"></div>'; return; }
  const others = copyFollowers(d);
  const title = others ? '<p class="micro">Read copies of chosen databases</p>' : '';
  if (!d.copies.length) {
    body.innerHTML = `${others}${title}<p class="hint" style="margin:${title ? '4px' : '0'} 0 0">None yet. A read copy holds only the databases you choose and never takes over.</p>`;
    return;
  }
  const act = state.copies.action;
  body.innerHTML = others + title + d.copies.map((c) => {
    const counts = state.copies.counts[c.name];
    const dbs = c.databases.map((x) => `
      <div class="noderow">
        <span class="noderow__name">${esc(x.database)}</span>
        <span class="noderow__addr"><span class="chip ${x.state === 'streaming' ? 'chip--ok' : (x.state === 'copying' ? 'chip--info' : 'chip--bad')}"><i class="chip__dot"></i>${esc(x.state)}</span></span>
        <span class="noderow__meta">${x.tables != null ? `${esc(x.tables)} tables` : ''}${x.copying ? `, ${esc(x.copying)} still copying` : ''}${x.lag_bytes != null ? ` · ${esc(bytes(x.lag_bytes))} behind` : ''}</span>
      </div>`).join('');
    const countRows = counts ? `<div class="log" style="margin-top:10px">${counts.databases.flatMap((db) => db.tables.map((tb) =>
      `<div class="log__row ${tb.match ? 'is-ok' : 'is-failed'}"><span class="log__time">${esc(db.database)}</span><span class="log__actor">${esc(tb.table)}</span><span class="log__text">${esc(tb.primary)} on the primary, ${esc(tb.copy == null ? 'missing' : tb.copy)} on the copy</span></div>`)).join('')}</div>` : '';
    const confirm = act && act.name === c.name ? `
      <div class="confirm">
        <label class="confirm__label" for="copy-confirm">${act.kind === 'resync'
          ? 'Resync empties the copied tables and fills them again from the current primary. Type'
          : 'Remove stops feeding the copy and drops its slot on the primary; its data stays on its server. Type'} <b>${esc(c.name)}</b> to confirm</label>
        <div class="confirm__row">
          <input class="field__input" id="copy-confirm" type="text" autocomplete="off" spellcheck="false" placeholder="${esc(c.name)}">
          <button class="btn btn--danger" id="btn-copy-execute" disabled>${act.kind === 'resync' ? 'Resync' : 'Remove'}</button>
          <button class="btn btn--ghost btn--sm" data-copy-cancel="1">Cancel</button>
        </div>
      </div>` : '';
    return `
      <div class="subpanel" style="margin-bottom:15px">
        <div class="server__head">
          <span class="server__name">${esc(c.name)}</span>
          <span class="server__addr">${esc(c.host)}:${esc(c.port)} · ${esc(c.version || '')}/${esc(c.pg_cluster)} · fed by ${esc(c.source || '?')}</span>
          ${c.in_sync ? '<span class="chip chip--ok"><i class="chip__dot"></i>current</span>' : '<span class="chip chip--bad"><i class="chip__dot"></i>needs attention</span>'}
        </div>
        ${(c.problems || []).length ? `<p class="hint" style="color:var(--red-600)">${esc(c.problems.join('; '))}</p>` : ''}
        <div class="noderows">${dbs}</div>
        ${countRows}
        ${state.readOnly ? '' : `<div class="actions">
          <button class="btn btn--secondary btn--sm" data-copy-counts="${esc(c.name)}">Compare row counts</button>
          <button class="btn btn--secondary btn--sm" data-copy-resync="${esc(c.name)}">Resync</button>
          <button class="btn btn--ghost btn--sm" data-copy-remove="${esc(c.name)}">Remove</button>
        </div>`}
        ${confirm}
      </div>`;
  }).join('');
}

function renderCopyAdd() {
  const body = $('#copy-add-body');
  const d = state.copies.data;
  if (!body || !d) return;
  if (state.job && state.job.action === 'read-copy') { body.innerHTML = renderJob('read copy', state.job); return; }
  const plan = state.copies.plan;
  if (plan) {
    body.innerHTML = `
      <div class="plan">
        <div class="plan__head">
          <span class="plan__title">Preview — ${esc(plan.name)}</span>
          <span class="chip chip--info"><i class="chip__dot"></i>dry run</span>
          <span class="chip">${esc(plan.host)}:${esc(plan.port)} · ${esc(plan.version)}/${esc(plan.pg_cluster)}</span>
          <span class="chip">${esc(plan.databases.join(', '))}</span>
          ${plan.restart ? '<span class="chip chip--warn"><i class="chip__dot"></i>restarts every node once</span>' : ''}
        </div>
        <ol class="plan__steps">${stepList(plan.steps)}</ol>
        ${(plan.warnings || []).length ? `<div class="plan__warn">${plan.warnings.map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('')}</div>` : ''}
      </div>
      ${state.readOnly ? '' : `
      <div class="confirm">
        <label class="confirm__label" for="copy-create-confirm">Type <b>${esc(plan.name)}</b> to confirm</label>
        <div class="confirm__row">
          <input class="field__input" id="copy-create-confirm" type="text" autocomplete="off" spellcheck="false" placeholder="${esc(plan.name)}">
          <button class="btn btn--primary" id="btn-copy-create" disabled>Create the read copy</button>
        </div>
      </div>`}
      <div class="actions"><button class="btn btn--ghost btn--sm" data-copy-plan-cancel="1">Cancel</button></div>`;
    return;
  }
  const f = state.copies.form;
  body.innerHTML = `
    ${d.blocked ? `<p class="saybox" style="margin-bottom:15px">A read copy can't be made yet: ${esc(d.blocked)}.</p>` : ''}
    <div class="formgrid formgrid--two">
      <label class="field"><span class="field__label">Name</span>
        <input class="field__input" id="copy-name" type="text" placeholder="reports" spellcheck="false" value="${esc(f.name || '')}"></label>
      <label class="field"><span class="field__label">Server</span>
        <input class="field__input" id="copy-host" type="text" placeholder="10.1.0.9" spellcheck="false" value="${esc(f.host || '')}"></label>
      <label class="field"><span class="field__label">Port</span>
        <input class="field__input" id="copy-port" type="text" inputmode="numeric" value="${esc(f.port || 5432)}"></label>
      <label class="field"><span class="field__label">Cluster name <span class="hint">(optional)</span></span>
        <input class="field__input" id="copy-cluster" type="text" placeholder="automatic" spellcheck="false" value="${esc(f.pg_cluster || '')}"></label>
    </div>
    ${d.asks_readers ? `<label class="field" style="margin-top:15px"><span class="field__label">Who may read it</span>
      <input class="field__input" id="copy-readers" type="text" placeholder="10.0.0.8, 10.0.1.0/24" spellcheck="false" value="${esc(f.app_cidrs == null ? (d.clients || []).join(', ') : f.app_cidrs)}">
      <span class="hint">Addresses or networks.${(d.clients || []).length ? ` Filled in with who is connected to ${esc(d.primary)} now.` : ''}</span></label>` : ''}
    <p class="micro" style="margin-top:15px">Databases to copy</p>
    <div class="checkrow" style="flex-wrap:wrap;margin:8px 0 4px">${(d.databases || []).map((db) => `
      <label class="check"><input type="checkbox" data-copy-db="${esc(db)}" ${f.databases.includes(db) ? 'checked' : ''}> ${esc(db)}</label>`).join('') || `<span class="hint">${d.databases_read ? `${esc(d.primary)} holds no databases besides postgres.` : `${esc(d.primary)} did not answer, so its databases can't be listed. Check its login on <a href="#/credentials">Credentials</a>.`}</span>`}</div>
    ${d.adopting ? '' : `<label class="check" style="margin-top:10px"><input type="checkbox" id="copy-restart" ${f.restart_ok ? 'checked' : ''}>
      If logical decoding is off, restart every node once to turn it on (replicas first, the primary last)</label>`}
    <div class="actions"><button class="btn btn--primary" id="btn-copy-preview" ${d.blocked ? 'disabled' : ''}>Preview</button></div>
    <p class="hint">The copy is installed and hardened like a primary, then subscribes to the primary over verify-full TLS as a read-only replication role. Schema changes and sequence values are not replicated: after a schema change, resync it.</p>`;
}

function copyForm() {
  const f = state.copies.form;
  f.name = (($('#copy-name') || {}).value || '').trim();
  f.host = (($('#copy-host') || {}).value || '').trim();
  f.port = Number((($('#copy-port') || {}).value || '5432').trim()) || 5432;
  f.pg_cluster = (($('#copy-cluster') || {}).value || '').trim();
  f.restart_ok = !!($('#copy-restart') || {}).checked;
  f.databases = Array.from(document.querySelectorAll('[data-copy-db]')).filter((x) => x.checked).map((x) => x.getAttribute('data-copy-db'));
  const out = { name: f.name, host: f.host, port: f.port, databases: f.databases, restart_ok: f.restart_ok };
  if (f.pg_cluster) out.pg_cluster = f.pg_cluster;
  if ($('#copy-readers')) f.app_cidrs = out.app_cidrs = $('#copy-readers').value.trim();
  return out;
}

async function previewCopy(btn) {
  const payload = copyForm();
  busy(btn, true);
  try {
    state.copies.plan = await api('/api/logical/plan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    state.copies.plan.payload = payload;
  } catch (err) {
    toast(err.message, 'bad');
  } finally {
    busy(btn, false);
  }
  renderCopyAdd();
}

async function copyJob(path, payload, action) {
  try {
    const job = await api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    state.job = job;
    state.copies.plan = null;
    state.copies.action = null;
    renderCopies(); renderCopyAdd();
    if (state.poll) clearInterval(state.poll);
    state.poll = setInterval(async () => {
      try { state.job = await api(`/api/jobs/${job.id}`); } catch (_) { clearInterval(state.poll); return; }
      renderCopies(); renderCopyAdd();
      if (state.job.state !== 'running') {
        clearInterval(state.poll); state.poll = null;
        toast(state.job.state === 'ok' ? `${job.target}: done` : (state.job.error || 'the operation failed'), state.job.state === 'ok' ? 'ok' : 'bad');
        loadActivity();
      }
    }, 1500);
  } catch (err) {
    toast(err.message, 'bad');
  }
}

/* -------------------------------------------------------------- events -- */

document.addEventListener('DOMContentLoaded', () => {
  $('#login-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const button = $('#login-submit');
    const error = $('#login-error');
    error.hidden = true;
    busy(button, true);
    try {
      const body = await api('/api/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: $('#login-username').value,
          password: $('#login-password').value,
        }),
      });
      state.csrf = body.csrf;
      state.user = body.username;
      $('#login-password').value = '';
      showConsole();
      await Promise.all([loadStatus(), loadActivity(), loadCredentials(),
                         loadServers(), loadNodes(), loadSetup(), loadMonitor(), loadSync(), loadCopies(), loadAutofail()]);
      startActivityPoll();
    startAutofailPoll();
      startMonitorPoll();
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    } finally {
      busy(button, false);
    }
  });

  $('#btn-refresh').addEventListener('click', () => {
    loadStatus(true);
    loadServers(true);
    loadNodes();
  });

  $('#btn-servers-refresh').addEventListener('click', () => loadServers(true));

  $('#btn-node-add').addEventListener('click', () => renderNodeForm(null));

  $('#btn-logout').addEventListener('click', async () => {
    try {
      await api('/api/session', { method: 'DELETE' });
    } catch (_) { /* fall through to the login screen anyway */ }
    state.user = null;
    state.csrf = null;
    showLogin();
  });

  // Confirm inputs unlock their button when the name matches exactly.
  document.addEventListener('change', (ev) => {
    if (onJourneyInput(ev)) return;
    onSetupInput(ev);
    // Leaving the address field settles that step.
    // Deferred so focus has already moved; the field it moved to is
    // found again after the redraw, so typing carries on there.
    if (ev.target.getAttribute && ev.target.getAttribute('data-setup') === 'control_cidrs') {
      setTimeout(renderSetup, 0);
    }
  });

  document.addEventListener('input', (ev) => {
    if (ev.target.type !== 'radio' && ev.target.type !== 'checkbox'
        && ev.target.tagName !== 'SELECT') onSetupInput(ev);
    const id = ev.target.id;
    if (id === 'setup-confirm') {
      const want = state.setup.plan ? state.setup.plan.confirm : '';
      const btn = $('#btn-setup-run');
      if (btn) btn.disabled = ev.target.value.trim() !== want;
    }
    if (id === 'confirm-input') {
      const target = state.plan ? state.plan.target : '';
      const btn = $('#btn-execute');
      if (btn) btn.disabled = ev.target.value.trim() !== target;
    }
    if (id === 'copy-create-confirm') {
      const btn = $('#btn-copy-create');
      if (btn) btn.disabled = ev.target.value.trim() !== (state.copies.plan ? state.copies.plan.name : '');
    }
    if (id === 'af-confirm') {
      const btn = $('#btn-af-on');
      if (btn) btn.disabled = ev.target.value.trim() !== 'automatic';
    }
    if (id === 'af-grace' || id === 'af-unfenced' || id === 'af-confirm') state.autofail.editing = true;
    if (id === 'failover-confirm') {
      const btn = $('#btn-failover-execute');
      if (btn) btn.disabled = ev.target.value.trim() !== (state.failover ? state.failover.confirm : '');
    }
    if (id === 'mesh-confirm') {
      const btn = $('#btn-mesh-run');
      if (btn) btn.disabled = ev.target.value.trim() !== 'mesh';
    }
    if (id === 'rotate-confirm') {
      const btn = $('#btn-rotate-execute');
      if (btn) btn.disabled = ev.target.value.trim() !== (state.creds.rotate ? state.creds.rotate.role : '');
    }
    if (id === 'app-confirm') {
      const btn = $('#btn-app-execute');
      if (btn) btn.disabled = ev.target.value.trim() !== (state.creds.remove ? state.creds.remove.name : '');
    }
    if (id === 'copy-confirm') {
      const btn = $('#btn-copy-execute');
      if (btn) btn.disabled = ev.target.value.trim() !== (state.copies.action ? state.copies.action.name : '');
    }
    if (id === 'rejoin-confirm') {
      const want = state.rejoin.plan ? state.rejoin.plan.node : '';
      const btn = $('#btn-rejoin-execute');
      if (btn) btn.disabled = ev.target.value.trim() !== want;
    }
    if (id === 'replica-confirm') {
      const target = state.replicaPlan ? state.replicaPlan.name : '';
      const btn = $('#btn-replica-execute');
      if (btn) btn.disabled = ev.target.value.trim() !== target;
    }
  });

  // Clicks that need the current plan.
  document.addEventListener('click', (ev) => {
    const sb = (sel) => ev.target.closest(sel);
    if (sb('#btn-sync-check')) { loadSync(); return; }
    if (sb('#btn-af-on')) { saveAutofail(true, (($('#af-confirm') || {}).value || '').trim()); return; }
    if (sb('#btn-af-save')) { saveAutofail(true, 'automatic'); return; }
    if (sb('#btn-af-off')) { saveAutofail(false, ''); return; }
    if (sb('#btn-failover-preview')) {
      const b = sb('#btn-failover-preview'); busy(b, true);
      api('/api/failover/plan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
        .then((p) => { state.failover = p; renderSwitchPanel(state.status); })
        .catch((err) => { toast(err.message, 'bad'); busy(b, false); });
      return;
    }
    if (sb('[data-failover-cancel]')) { state.failover = null; renderSwitchPanel(state.status); return; }
    if (sb('#btn-failover-execute') && state.failover) {
      const p = state.failover;
      const confirm = (($('#failover-confirm') || {}).value || '').trim();
      state.failover = null;
      runJob('/api/failover', { target: p.target, confirm }, 'failover', p.target);
      return;
    }
    if (sb('[data-rejoin-now]')) {
      const name = sb('[data-rejoin-now]').getAttribute('data-rejoin-now');
      state.job = null;
      renderSwitchPanel(state.status);
      previewRejoin(name, 'rewind');
      const panel = $('#panel-rejoin'); if (panel) panel.scrollIntoView({ behavior: 'smooth' });
      return;
    }
    if (sb('#btn-mesh-key')) {
      const key = (($('#mesh-key') || {}).value || '').trim();
      if (!key) { toast('paste the auth key', 'warn'); return; }
      api('/api/mesh/key', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key }) })
        .then(() => { toast('the auth key is stored', 'ok'); loadMesh(); loadActivity(); })
        .catch((err) => toast(err.message, 'bad'));
      return;
    }
    if (sb('#btn-mesh-key-remove')) {
      api('/api/mesh/key/remove', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
        .then(() => { toast('the auth key is forgotten', 'ok'); loadMesh(); })
        .catch((err) => toast(err.message, 'bad'));
      return;
    }
    if (sb('#btn-mesh-preview')) {
      const payload = { tags: (($('#mesh-tags') || {}).value || ''), restart_ok: !!(($('#mesh-restart') || {}).checked) };
      const b = sb('#btn-mesh-preview'); busy(b, true);
      api('/api/mesh/plan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
        .then((p) => { state.mesh.plan = p; state.mesh.payload = payload; renderMesh(); })
        .catch((err) => { toast(err.message, 'bad'); busy(b, false); });
      return;
    }
    if (sb('[data-mesh-cancel]')) { state.mesh.plan = null; renderMesh(); return; }
    if (sb('#btn-mesh-run') && state.mesh.plan) {
      const payload = { ...state.mesh.payload, confirm: (($('#mesh-confirm') || {}).value || '').trim() };
      state.mesh.plan = null;
      api('/api/mesh/run', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
        .then((job) => {
          state.job = job; renderMesh();
          if (state.poll) clearInterval(state.poll);
          state.poll = setInterval(async () => {
            try { state.job = await api(`/api/jobs/${job.id}`); } catch (_) { clearInterval(state.poll); return; }
            renderMesh();
            if (state.job.state !== 'running') {
              clearInterval(state.poll); state.poll = null;
              toast(state.job.state === 'ok' ? 'the servers talk over the private network' : (state.job.error || 'it stopped'), state.job.state === 'ok' ? 'ok' : 'bad');
              loadActivity();
            }
          }, 1500);
        })
        .catch((err) => { toast(err.message, 'bad'); renderMesh(); });
      return;
    }
    if (sb('[data-rotate]')) {
      const b = sb('[data-rotate]'); const role = b.getAttribute('data-rotate');
      busy(b, true);
      api('/api/credentials/rotate/plan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ role }) })
        .then((p) => { state.creds.rotate = p; renderDbRoles(); })
        .catch((err) => { toast(err.message, 'bad'); busy(b, false); });
      return;
    }
    if (sb('[data-rotate-cancel]')) { state.creds.rotate = null; renderDbRoles(); return; }
    if (sb('[data-dbpw-open]')) {
      const btn = sb('[data-dbpw-open]');
      const who = btn.getAttribute('data-dbpw-open');
      // A second click closes it again, and forgets anything typed.
      const wasOpen = btn.getAttribute('aria-expanded') === 'true';
      if (state.creds.pwOpen) dbpwForget(`cred:${state.creds.pwOpen}`);
      if (wasOpen) dbpwForget(`cred:${who}`);
      state.creds.pwOpen = wasOpen ? null : who;
      delete dbpw.result[`cred:${who}`];
      renderDbRoles();
      const inp = document.querySelector(`form[data-dbpw="cred:${CSS.escape(who)}"] [name="${who === '+' ? 'login' : 'password'}"]`);
      if (inp) inp.focus();
      return;
    }
    if (sb('#btn-rotate-execute') && state.creds.rotate) {
      const role = state.creds.rotate.role;
      const confirm = (($('#rotate-confirm') || {}).value || '').trim();
      state.creds.rotate = null;
      api('/api/credentials/rotate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ role, confirm }) })
        .then((job) => {
          state.job = job; renderDbRoles();
          if (state.poll) clearInterval(state.poll);
          state.poll = setInterval(async () => {
            try { state.job = await api(`/api/jobs/${job.id}`); } catch (_) { clearInterval(state.poll); return; }
            renderDbRoles();
            if (state.job.state !== 'running') {
              clearInterval(state.poll); state.poll = null;
              toast(state.job.state === 'ok' ? `${role}: new password in use` : (state.job.error || 'the rotation failed'), state.job.state === 'ok' ? 'ok' : 'bad');
              loadActivity(); loadDbCreds();
            }
          }, 1500);
        })
        .catch((err) => { toast(err.message, 'bad'); renderDbRoles(); });
      return;
    }
    if (sb('#app-adopt')) {
      state.creds.adopt = sb('#app-adopt').checked;
      const keep = { name: ($('#app-name') || {}).value, db: ($('#app-db') || {}).value };
      renderAppLogins();
      if ($('#app-name')) $('#app-name').value = keep.name || '';
      if ($('#app-db') && keep.db) $('#app-db').value = keep.db;
      return;
    }
    if (sb('#btn-app-create')) {
      const name = (($('#app-name') || {}).value || '').trim();
      const database = (($('#app-db') || {}).value || '').trim();
      const pwEl = $('#app-pw');
      const password = pwEl ? pwEl.value : '';
      if (!name) { toast('a login name is needed', 'warn'); return; }
      if (!database) { toast('a database is needed', 'warn'); return; }
      if (state.creds.adopt && !password) { toast('type the login\'s current password', 'warn'); return; }
      if (pwEl) pwEl.value = '';
      if (state.creds.adopt) adoptLogin({ name, database, password }, sb('#btn-app-create'));
      else appLogin(password ? { name, database, password } : { name, database }, sb('#btn-app-create'));
      return;
    }
    if (sb('[data-app-rekey]')) {
      const b = sb('[data-app-rekey]');
      state.creds.remove = { kind: 'rekey', name: b.getAttribute('data-app-rekey'), database: b.getAttribute('data-app-db') };
      renderAppLogins(); return;
    }
    if (sb('[data-app-remove]')) { state.creds.remove = { kind: 'remove', name: sb('[data-app-remove]').getAttribute('data-app-remove') }; renderAppLogins(); return; }
    if (sb('[data-app-cancel]')) { state.creds.remove = null; renderAppLogins(); return; }
    if (sb('#btn-app-execute') && state.creds.remove) {
      const a = state.creds.remove;
      const confirm = (($('#app-confirm') || {}).value || '').trim();
      if (a.kind === 'rekey') {
        const own = (($('#app-own-pw') || {}).value || '');
        if ($('#app-own-pw')) $('#app-own-pw').value = '';
        appLogin(own ? { name: a.name, database: a.database, confirm, password: own } : { name: a.name, database: a.database, confirm }, sb('#btn-app-execute'));
        return;
      }
      busy(sb('#btn-app-execute'), true);
      api('/api/credentials/app/remove', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: a.name, confirm }) })
        .then(() => { state.creds.remove = null; toast(`${a.name} removed`, 'ok'); loadDbCreds(); loadActivity(); })
        .catch((err) => toast(err.message, 'bad'));
      return;
    }
    if (sb('#btn-secret-copy')) {
      const text = ($('#app-secret') || {}).textContent || '';
      navigator.clipboard.writeText(text).then(() => toast('copied', 'ok'), () => toast('select the text and copy it', 'warn'));
      return;
    }
    if (sb('#btn-secret-hide')) { state.creds.shown = null; renderAppLogins(); return; }
    if (sb('#btn-copies-refresh')) { loadCopies(); return; }
    if (sb('#btn-copy-preview')) { previewCopy(sb('#btn-copy-preview')); return; }
    if (sb('[data-copy-plan-cancel]')) { state.copies.plan = null; renderCopyAdd(); return; }
    if (sb('#btn-copy-create') && state.copies.plan) {
      const plan = state.copies.plan;
      copyJob('/api/logical', { ...plan.payload, confirm: (($('#copy-create-confirm') || {}).value || '').trim() }, 'read-copy');
      return;
    }
    if (sb('[data-copy-counts]')) {
      const b = sb('[data-copy-counts]'); const name = b.getAttribute('data-copy-counts');
      busy(b, true);
      api('/api/logical/counts', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }) })
        .then((r) => { state.copies.counts[name] = r; toast(r.match ? 'every table matches' : 'some tables differ', r.match ? 'ok' : 'warn'); renderCopies(); })
        .catch((err) => toast(err.message, 'bad'))
        .finally(() => busy(b, false));
      return;
    }
    if (sb('[data-copy-resync]')) { state.copies.action = { kind: 'resync', name: sb('[data-copy-resync]').getAttribute('data-copy-resync') }; renderCopies(); return; }
    if (sb('[data-copy-remove]')) { state.copies.action = { kind: 'remove', name: sb('[data-copy-remove]').getAttribute('data-copy-remove') }; renderCopies(); return; }
    if (sb('[data-copy-cancel]')) { state.copies.action = null; renderCopies(); return; }
    if (sb('#btn-copy-execute') && state.copies.action) {
      const a = state.copies.action;
      copyJob(`/api/logical/${a.kind}`, { name: a.name, confirm: (($('#copy-confirm') || {}).value || '').trim() }, `read-copy-${a.kind}`);
      return;
    }
    if (sb('[data-rejoin]')) {
      const name = sb('[data-rejoin]').getAttribute('data-rejoin');
      const sel = document.querySelector(`[data-rejoin-method="${CSS.escape(name)}"]`);
      previewRejoin(name, sel ? sel.value : 'rewind');
      return;
    }
    if (sb('[data-cancel-rejoin]')) { state.rejoin.plan = null; renderRejoinPanel(state.status); return; }
    if (sb('#btn-rejoin-execute') && state.rejoin.plan) {
      const plan = state.rejoin.plan;
      const typed = (($('#rejoin-confirm') || {}).value || '').trim();
      if (typed !== plan.node) { toast('the name does not match', 'bad'); return; }
      busy(sb('#btn-rejoin-execute'), true);
      state.rejoin.plan = null;
      runJob('/api/rejoin', { name: plan.node, method: plan.method, confirm: typed }, 'rejoin', plan.node);
      return;
    }
    if (sb('#btn-monitor-window')) {
      state.monitor.window = state.monitor.window === 3600 ? 86400 : 3600;
      loadMonitor();
      return;
    }
    if (sb('#btn-monitor-test')) {
      const b = sb('#btn-monitor-test');
      busy(b, true);
      api('/api/monitor/test', { method: 'POST' })
        .then(() => toast('the test notification was accepted', 'ok'))
        .catch((err) => toast(err.message, 'bad'))
        .finally(() => busy(b, false));
      return;
    }
    if (setupClick(ev)) return;
    if (sb('#btn-setup-detect')) { setupDetect(sb('#btn-setup-detect')); return; }
    if (sb('#btn-setup-review')) { setupReview(sb('#btn-setup-review')); return; }
    if (sb('#btn-setup-run')) { setupRun(sb('#btn-setup-run')); return; }
    if (sb('#btn-setup-back')) { state.setup.plan = null; renderSetup(); return; }
    if (sb('#btn-setup-close')) { state.setup.job = null; renderSetup(); return; }

    const exec = ev.target.closest('#btn-execute');
    if (exec && state.plan) {
      const target = state.plan.target;
      const typed = ($('#confirm-input') || {}).value || '';
      if (typed.trim() !== target) { toast('the name does not match', 'bad'); return; }
      busy(exec, true);
      runJob('/api/switch', { target, confirm: typed.trim() }, 'switch', target);
      return;
    }

    const rexec = ev.target.closest('#btn-replica-execute');
    if (rexec && state.replicaPlan) {
      const name = state.replicaPlan.name;
      const typed = ($('#replica-confirm') || {}).value || '';
      if (typed.trim() !== name) { toast('the name does not match', 'bad'); return; }
      busy(rexec, true);
      runJob('/api/replicas', {
        name,
        host: state.replicaPlan.host,
        port: state.replicaPlan.port,
        pg_cluster: state.replicaPlan.pg_cluster,
        confirm: typed.trim(),
      }, 'add-replica', name);
      return;
    }

    if (ev.target.closest('[data-cancel]')) {
      state.plan = null;
      state.planTarget = null;
      renderSwitchPanel(state.status);
      return;
    }

    if (ev.target.closest('[data-cancel-replica]')) {
      state.replicaPlan = null;
      renderReplicaPanel(state.status);
      return;
    }

    if (ev.target.closest('[data-dismiss-job]')) {
      const kind = state.job ? state.job.action : 'switch';
      state.job = null;
      renderPanelFor(kind);
      loadStatus(true);
    }
  });

  window.addEventListener('hashchange', () => showPage(currentPage() || 'overview'));
  initMenu();

  boot();
});
