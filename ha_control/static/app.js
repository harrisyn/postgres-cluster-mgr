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
  activity: [],
  plan: null,
  planTarget: null,
  replicaPlan: null,
  job: null,
  poll: null,
};

/* ----------------------------------------------------------- utilities -- */

const $ = (sel) => document.querySelector(sel);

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
    await Promise.all([loadStatus(), loadActivity()]);
    startActivityPoll();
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
}

function renderRail(d) {
  const rail = $('#rail');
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
  const list = d.assessments || [];
  const panel = $('#panel-attention');
  if (!list.length) { panel.hidden = true; return; }
  panel.hidden = false;
  const order = { blocked: 0, warning: 1 };
  list.sort((a, b) => (order[a.severity] ?? 2) - (order[b.severity] ?? 2));
  $('#notices').innerHTML = list.map((n) => {
    const blocked = n.severity === 'blocked';
    const icon = blocked ? '✕' : '!';
    const label = blocked ? 'Blocked' : 'Warning';
    return `
      <div class="notice notice--${blocked ? 'blocked' : 'warning'}">
        <div class="notice__icon">${icon}</div>
        <div>
          <h3 class="notice__title">${esc(n.title)}</h3>
          <p class="notice__detail">${esc(n.detail)}</p>
          <div class="notice__meta">
            <span class="chip ${blocked ? 'chip--bad' : 'chip--warn'}"><i class="chip__dot"></i>${esc(label)}</span>
            ${n.node ? `<span class="chip">${esc(n.node)}</span>` : ''}
          </div>
        </div>
      </div>`;
  }).join('');
}

/* -------------------------------------------------------------- switch -- */

function switchCandidates(d) {
  return d.nodes.filter((n) => n.reachable && n.in_recovery === true
    && (n.allowed_roles || []).includes('primary'));
}
function renderSwitchPanel(d) {
  const body = $('#switch-body');
  const candidates = switchCandidates(d);
  const fence = d.fencing || {};

  if (state.job && state.job.action === 'switch') {
    body.innerHTML = renderJob('switch', state.job);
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

  body.innerHTML = `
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
  body.innerHTML = `
    <form class="formgrid" id="replica-form">
      <div class="formrow formrow--2">
        <label class="field">
          <span class="field__label">Node name</span>
          <input class="field__input" id="replica-name" type="text"
                 placeholder="replica-2" autocomplete="off" spellcheck="false">
        </label>
        <label class="field">
          <span class="field__label">Host</span>
          <input class="field__input" id="replica-host" type="text"
                 placeholder="10.1.0.5" autocomplete="off" spellcheck="false">
        </label>
      </div>
      <div class="formrow formrow--port">
        <label class="field">
          <span class="field__label">Port</span>
          <input class="field__input" id="replica-port" type="text"
                 value="5432" inputmode="numeric" autocomplete="off">
        </label>
        <div style="align-self:end">
          <button class="btn btn--primary" type="submit" id="btn-replica-preview">Preview</button>
        </div>
      </div>
    </form>
    <p class="hint">
      The replica is cloned from the current primary with a base backup and
      pointed at it. The app needs SSH to the new host and a replication
      slot on the primary.
    </p>`;

  const form = $('#replica-form');
  if (form) {
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      previewReplica();
    });
  }
}

function renderReplicaPlan(plan) {
  const steps = (plan.steps || []).map((s) => `
    <li class="plan__step">
      <div>
        <div class="plan__name">${esc(s)}</div>
      </div>
    </li>`).join('');
  const warns = (plan.warnings || []).map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('');

  return `
    <div class="plan">
      <div class="plan__head">
        <span class="plan__title">Preview — ${esc(plan.name)}</span>
        <span class="chip chip--info"><i class="chip__dot"></i>dry run</span>
        <span class="chip">${esc(plan.host)}:${esc(plan.port)}</span>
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
      body: JSON.stringify({ name: name.trim(), host: host.trim(), port: Number(port) || 5432 }),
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

function renderJob(kind, job) {
  const rows = (job.log || []).map((line) => `<div class="log__row"><span class="log__time">${esc(clock(job.started))}</span><span class="log__actor">${esc(job.target)}</span><span class="log__text">${esc(line)}</span></div>`).join('');
  const stateChip = job.state === 'ok'
    ? '<span class="chip chip--ok"><i class="chip__dot"></i>completed</span>'
    : (job.state === 'failed'
      ? '<span class="chip chip--bad"><i class="chip__dot"></i>failed</span>'
      : '<span class="chip chip--warn"><i class="chip__dot"></i>running</span>');

  return `
    <div class="plan">
      <div class="plan__head">
        <span class="plan__title">${esc(kind === 'switch' ? 'Switching' : 'Adding replica')} — ${esc(job.target)}</span>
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
    pollJob(job.id, kind);
  } catch (err) {
    toast(err.message, 'bad');
  }
}

function renderPanelFor(kind) {
  if (kind === 'switch') renderSwitchPanel(state.status);
  else renderReplicaPanel(state.status);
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
        toast(job.action === 'switch'
          ? `the primary is now ${job.target}`
          : `${job.target} is streaming`, 'ok');
      } else {
        toast(job.error || 'the operation failed', 'bad');
      }
      await Promise.all([loadStatus(true), loadActivity()]);
    }
  }, 1200);
}

/* ------------------------------------------------------------ activity -- */

async function loadActivity() {
  try {
    const data = await api('/api/activity');
    state.activity = data.entries || [];
    renderActivity();
  } catch (_) { /* the console stays usable */ }
}

function renderActivity() {
  const box = $('#log');
  if (!state.activity.length) {
    box.innerHTML = '<div class="log__empty">No operations recorded in this session.</div>';
    return;
  }
  const cls = (o) => (o === 'ok' ? 'is-ok' : (o === 'failed' ? 'is-failed' : 'is-blocked'));
  box.innerHTML = state.activity.map((e) => `
    <div class="log__row ${cls(e.outcome)}">
      <span class="log__time">${esc(clock(e.at))}</span>
      <span class="log__actor">${esc(e.actor)}</span>
      <span class="log__text">${esc(e.action)}${e.detail ? ' — ' + esc(e.detail) : ''}</span>
    </div>`).join('');
}

function startActivityPoll() {
  setInterval(loadActivity, 5000);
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
      await Promise.all([loadStatus(), loadActivity()]);
      startActivityPoll();
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    } finally {
      busy(button, false);
    }
  });

  $('#btn-refresh').addEventListener('click', () => loadStatus(true));

  $('#btn-logout').addEventListener('click', async () => {
    try {
      await api('/api/session', { method: 'DELETE' });
    } catch (_) { /* fall through to the login screen anyway */ }
    state.user = null;
    state.csrf = null;
    showLogin();
  });

  // Confirm inputs unlock their button when the name matches exactly.
  document.addEventListener('input', (ev) => {
    const id = ev.target.id;
    if (id === 'confirm-input') {
      const target = state.plan ? state.plan.target : '';
      const btn = $('#btn-execute');
      if (btn) btn.disabled = ev.target.value.trim() !== target;
    }
    if (id === 'replica-confirm') {
      const target = state.replicaPlan ? state.replicaPlan.name : '';
      const btn = $('#btn-replica-execute');
      if (btn) btn.disabled = ev.target.value.trim() !== target;
    }
  });

  // Clicks that need the current plan.
  document.addEventListener('click', (ev) => {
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

  boot();
});
