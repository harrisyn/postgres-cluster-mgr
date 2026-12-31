/* ==========================================================================
   HA Control — the Upgrades page

   First a check that changes nothing, then four steps: copy, switch over,
   rebuild the standbys, remove the old one. The server remembers how far
   it is, so this page only ever draws what it is told.
   ========================================================================== */
'use strict';

const up = { data: null, error: null, to: '', image: '', check: null, checking: false, method: '', open: false, timer: null };

const UP_WHERE = { host: 'on the server itself', container: 'in a container', swarm: 'in a Swarm service' };

async function loadUpgrade(live) {
  try {
    const was = up.data;
    up.data = await api(`/api/upgrade${live ? '?live=1' : ''}`);
    // The answer without the live numbers does not wipe them.
    if (!live && was && was.copy && up.data.upgrade && up.data.upgrade.phase === 'ready') up.data.copy = was.copy;
    up.error = null;
  } catch (err) { up.error = err.message; }
  const u = up.data && up.data.upgrade;
  const waits = u && (u.interrupted || u.phase !== 'preparing');
  setBadge('upgrades', waits ? 1 : 0, !(u && (u.interrupted || u.phase === 'failed')));
  if (!up.open) renderUpgrade();
}

/* ------------------------------------------------------- before it starts -- */

function upVersions(d) {
  return d.versions.filter((v) => v > (d.version || 0)).sort((a, b) => b - a);
}

function upItem(i) {
  const icon = { block: '✕', warn: '!', ok: '✓' }[i.level];
  return `<li class="up__item up__item--${esc(i.level)}"><span class="up__icon">${icon}</span><div><b>${esc(i.title)}</b>${i.detail ? `<p>${esc(i.detail)}</p>` : ''}</div></li>`;
}

function upChecked(d) {
  const c = up.check;
  if (!c) return '';
  const group = (level) => c.items.filter((i) => i.level === level);
  const stop = group('block'); const know = group('warn'); const fine = group('ok');
  const way = (id, title, text) => {
    const w = c.ways[id];
    return `<label class="choice${up.method === id ? ' is-on' : ''}${w.ok ? '' : ' is-off'}"><input type="radio" name="up-way" value="${id}"${up.method === id ? ' checked' : ''}${w.ok ? '' : ' disabled'}>
      <span class="choice__title">${title}</span><p class="choice__desc">${w.ok || !w.why.length ? text : `Not possible here: ${esc(w.why.join('; '))}.`}</p></label>`;
  };
  return `
    ${stop.length ? `<div class="blocked pf__gap"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">${stop.length === 1 ? 'One thing is' : `${stop.length} things are`} in the way</h3></div><ul class="up__list">${stop.map(upItem).join('')}</ul></div>` : ''}
    ${know.length ? `<h3 class="up__h">Good to know before you start</h3><ul class="up__list">${know.map(upItem).join('')}</ul>` : ''}
    <details class="pf__more"${stop.length || know.length ? '' : ' open'}><summary>${fine.length} check${fine.length === 1 ? '' : 's'} passed</summary><ul class="up__list">${fine.map(upItem).join('')}</ul></details>
    ${c.best && !state.readOnly ? `
      <h3 class="up__h">How should the data move?</h3>
      <div class="choices">
        ${way('live', 'While everything keeps running', `Recommended. ${esc(d.primary)} stays in use while it is copied. Applications only wait a few seconds at the switch, which you start yourself.`)}
        ${way('pause', 'With a pause', 'Nothing is copied until the switch. Then writes stop for as long as the copying takes, which can be long for a large database.')}
      </div>
      <div class="actions actions--start"><button type="button" class="btn btn--primary btn--sm" data-up="prepare">Show me what will happen</button></div>` : ''}`;
}

function upStart(d) {
  const list = upVersions(d);
  if (!d.primary) return '<p class="hint">Add your first server in <a class="link" href="#/setup">Setup</a>.</p>';
  if (!list.length) return `<p class="saybox saybox--ok">${esc(d.primary)} runs PostgreSQL ${esc(d.version)}, the newest version there is. Nothing to do.</p>`;
  if (!up.to) up.to = String(list[0]);
  return `
    <p class="pf__p" style="margin-top:0">${d.version ? `${esc(d.primary)} runs PostgreSQL ${esc(d.version)}. ` : ''}The new version is started next to the old one and gets a copy of everything. When you are ready, it takes over the same address and port, so your applications do not have to change. If anything is not right, the old one simply carries on.</p>
    <div class="formgrid formgrid--two pf__gap up__form">
      <label class="field"><span class="field__label">New version</span><select class="field__input" id="up-to">${list.map((v) => `<option value="${v}"${String(v) === up.to ? ' selected' : ''}>PostgreSQL ${v}${v === d.latest ? ' (newest)' : ''}</option>`).join('')}</select></label>
      ${d.container ? `<label class="field"><span class="field__label">Image</span><input class="field__input" id="up-image" value="${esc(up.image)}" placeholder="the same one, for the new version" autocomplete="off" autocapitalize="off" spellcheck="false"><span class="hint pf__tilehint">Leave it empty unless you use an image of your own.</span></label>` : ''}
    </div>
    <div class="actions actions--start"><button type="button" class="btn ${up.check ? 'btn--secondary' : 'btn--primary'} btn--sm" data-up="check"${up.checking ? ' disabled' : ''}>${up.checking ? '<i class="spinner"></i> Looking at the server…' : (up.check ? 'Check again' : 'Check if it can be done')}</button><span class="hint">This changes nothing.</span></div>
    ${upChecked(d)}
    <div id="up-flow"></div>`;
}

/* --------------------------------------------------------- while it is on -- */

function upCopy(d) {
  const c = d.copy;
  if (!c) return '<p class="hint"><i class="spinner"></i> Asking how the copy is doing…</p>';
  if (c.error) return `<p class="hint">Could not ask how the copy is doing: ${esc(c.error)}</p>`;
  if (c.active < c.slots || c.ready < c.tables) return `<p class="saybox saybox--bad">The copy is not following right now${c.why ? `: ${esc(c.why)}` : ''}. Wait a moment. If it stays like this, clean up and start again.</p>`;
  return `<p class="saybox saybox--ok">All ${esc(c.tables)} tables are copied, and every change follows as it happens${c.lag > 1048576 ? ` (${bytes(c.lag)} behind)` : ''}.</p>`;
}

function upSwitched(u) {
  const r = u.result;
  if (!r) return '';
  return `<p class="saybox saybox--ok">Writes waited ${esc(r.seconds)} seconds.${r.of ? ` ${Number(r.rows).toLocaleString()} rows in ${r.counted === r.of ? `all ${esc(r.of)}` : `${esc(r.counted)} of ${esc(r.of)}`} tables were counted on both sides, and match.` : ''}</p>`;
}

function upSnippets(u) {
  return (u.snippets || []).map((s) => `
    <div class="notice notice--warning"><div class="notice__icon">!</div><div class="notice__body"><h3 class="notice__title">Change ${s.by === 'swarm' ? 'the stack file, or the settings in Dokploy,' : 'the Compose file'} of ${esc(s.service)}</h3>
      <p class="notice__detail">It still describes the old version. These lines have to be in it before it is deployed again, or the old copy comes back.${s.node === u.node ? ' That one refuses writes, so nothing gets mixed up, but your applications would stop working.' : ''}</p>
      <pre class="pf__sql">${esc(s.text)}</pre></div></div>`).join('');
}

function upSteps(d) {
  const u = d.upgrade;
  const names = Object.keys(u.standbys || {});
  const waiting = names.filter((n) => u.standbys[n] !== 'new');
  const at = { preparing: 0, failed: 0, ready: 1, switching: 1, switched: waiting.length ? 2 : 3 }[u.phase];
  const b = (act, label, kind, extra) => (state.readOnly ? '' : `<button type="button" class="btn btn--${kind} btn--sm" data-up="${act}" ${extra || ''}>${label}</button>`);
  const actions = (html) => `<div class="actions actions--start">${html}</div>`;
  const live = u.method === 'live';
  const steps = [
    ['Copy', `PostgreSQL ${u.new} next to ${u.old}, ${UP_WHERE[u.runtime]}`, () => (u.phase === 'failed'
      ? `<p class="saybox saybox--bad">This stopped before it was done. Your database was not touched: PostgreSQL ${esc(u.old)} is in use as before.</p>${actions((u.copying ? b('resume', 'Try to carry on', 'primary') : '') + b('cancel', 'Clean up', 'secondary'))}`
      : (u.interrupted ? `<p class="saybox saybox--bad">This console was restarted while the copy was being made.${u.copying ? ' The servers went on without it.' : ''} Your database is in use as before.</p>${actions((u.copying ? b('resume', 'Carry on', 'primary') : '') + b('cancel', 'Clean up', u.copying ? 'ghost' : 'primary'))}` : ''))],
    ['Switch over', live ? 'Applications wait a few seconds and connect again' : 'Writes stop until everything is copied', () => (u.interrupted
      ? `<p class="saybox saybox--bad">This console was restarted during the switch. The server finishes it by itself, or goes back by itself.</p>${actions(b('resume', 'See how it ended', 'primary'))}`
      : `${live ? upCopy(d) : `<p>Everything is prepared. The copying starts when you press the button, and writes wait until it is done.</p>`}
        <p>There is no hurry; pick a quiet moment. Do not change tables or functions until then: the copy would not have it, and the switch would refuse.</p>
        ${actions(b('switch', 'Switch over', 'primary') + b('cancel', 'Call it off', 'ghost'))}`)],
  ];
  if (names.length) {
    steps.push(['Rebuild the standbys', 'Each one gets a fresh copy of the new version', () => `
      <p>A standby can not follow a newer version. Until one is rebuilt, there is nothing to take over if ${esc(u.node)} fails.</p>
      <div class="dl">${names.map((n) => `<div class="dl__row"><span class="dl__k">${esc(n)}</span><span class="dl__v">${u.standbys[n] === 'new' ? `<span class="chip chip--ok"><i class="chip__dot"></i>on ${esc(u.new)}</span>` : b('standby', 'Rebuild', 'secondary', `data-up-name="${esc(n)}"`)}</span></div>`).join('')}</div>`]);
  }
  steps.push(['Remove the old copy', `When your applications have worked well on ${u.new} for a few days`, () => `
    <p>PostgreSQL ${esc(u.old)} is stopped, with everything as it was at the switch. Once it is removed you can not go back.</p>
    ${actions(b('finish', `Remove PostgreSQL ${esc(u.old)}`, 'secondary'))}`]);
  const now = names.length ? at : (at > 2 ? 2 : at);
  const html = steps.map(([title, lede, body], i) => {
    const cls = i < now ? 'is-done' : (i === now ? 'is-current' : 'is-next');
    return `<section class="jstep ${cls}"><div class="jstep__head"><span class="jstep__num">${i < now ? '✓' : i + 1}</span><div><h3 class="jstep__title">${esc(title)}</h3><p class="jstep__lede">${esc(lede)}</p></div></div>
      ${i === now ? `<div class="jstep__body">${body()}<div id="up-flow"></div></div>` : ''}</section>`;
  }).join('');
  const over = u.phase === 'switched' ? `${upSwitched(u)}${upSnippets(u)}` : '';
  const back = u.phase === 'switched' && !state.readOnly ? `
    <details class="pf__more up__back"><summary>Something is wrong with the new version?</summary>
      <p class="pf__p">You can go back to PostgreSQL ${esc(u.old)} at once. It has everything up to the switch${u.result ? `, ${esc(new Date(u.result.at * 1000).toLocaleString())}` : ''}. What was written after that stays behind in the new copy, so the sooner you decide, the better.</p>
      ${actions(b('back', `Go back to PostgreSQL ${esc(u.old)}`, 'danger'))}<div id="up-flow-back"></div></details>` : '';
  return `${over}<div class="up__steps">${html}</div>${back}`;
}

function renderUpgrade() {
  const box = $('#upgrade-body');
  const d = up.data;
  if (!d) { if (up.error) box.innerHTML = `<p class="hint">${esc(up.error)}</p>`; return; }
  const u = d.upgrade;
  $('#upgrade-title').textContent = u ? `PostgreSQL ${u.old} to ${u.new} on ${u.node}` : 'Move to a newer PostgreSQL';
  const typing = document.activeElement && ['up-to', 'up-image'].includes(document.activeElement.id);
  if (typing && !up.checking) return;
  if (!u) box.innerHTML = upStart(d);
  else if (u.phase === 'returned') {
    box.innerHTML = `<p class="saybox saybox--ok">You went back: PostgreSQL ${esc(u.old)} is in use again.</p>
      <p class="pf__p">The copy on PostgreSQL ${esc(u.new)} is still there, stopped, with what was written to it between the switch and going back. Take out what you need, then clean up. After that you can start again.</p>
      ${state.readOnly ? '' : '<div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-up="cancel">Clean up</button></div>'}<div id="up-flow"></div>`;
  } else box.innerHTML = upSteps(d);
  if (d.job && $('#up-flow')) upFollow(d.job);
}

/* A step that was started elsewhere, or before this page was reloaded. */
function upFollow(job) {
  up.open = true;
  const flow = $('#up-flow');
  const draw = (j) => {
    flow.parentElement.querySelectorAll(':scope > .actions').forEach((x) => { x.hidden = true; });
    flow.innerHTML = jobCard(j, 'data-up="close"');
  };
  draw(job);
  const timer = setInterval(async () => {
    let j;
    try { j = await api(`/api/jobs/${job.id}`); } catch (_) { return; }
    draw(j);
    if (j.state !== 'running') { clearInterval(timer); upDone(j); changed(j); }
  }, 1200);
}

function upDone(j) {
  up.check = null;
  // Worked: the page itself shows it. Otherwise leave the reason in sight.
  if (jobVerdict(j).tone === 'ok') { up.open = false; loadUpgrade(true); }
  document.dispatchEvent(new CustomEvent('ha:upgraded'));
}

const UP_LABEL = { prepare: 'Start the copy', switch: 'Switch over now', back: 'Go back', cancel: 'Clean up', standby: 'Rebuild it', finish: 'Remove it for good', resume: 'Carry on' };

document.addEventListener('change', (e) => {
  if (e.target.id === 'up-to') { up.to = e.target.value; up.check = null; e.target.blur(); renderUpgrade(); }
  if (e.target.id === 'up-image') { up.image = e.target.value.trim(); up.check = null; }
  if (e.target.name === 'up-way') { up.method = e.target.value; renderUpgrade(); }
});

document.addEventListener('click', async (e) => {
  const b = e.target.closest ? e.target.closest('[data-up]') : null;
  if (!b) return;
  const act = b.dataset.up;
  if (act === 'close') { up.open = false; loadUpgrade(true); return; }
  if (act === 'check') {
    up.checking = true; up.check = null; renderUpgrade();
    try {
      up.check = await pfPost('/api/upgrade/check', { to: Number(up.to), image: up.image });
      up.method = up.check.best || '';
    } catch (err) { toast(err.message, 'bad'); }
    up.checking = false;
    if (!up.open) renderUpgrade();
    return;
  }
  const body = { act };
  if (act === 'prepare') Object.assign(body, { to: Number(up.to), image: up.image, method: up.method });
  if (act === 'standby') body.name = b.dataset.upName;
  up.open = true;         // the regular refresh leaves the page alone
  const box = $(act === 'back' ? '#up-flow-back' : '#up-flow');
  // One thing at a time: what was answered or pressed makes room.
  Array.from(box.parentElement.children).forEach((x) => { if (x !== box && (act === 'prepare' || x.matches('.actions'))) x.hidden = true; });
  planFlow(box, {
    plan: '/api/upgrade/plan', run: '/api/upgrade', body: () => body, label: UP_LABEL[act],
    danger: act === 'back' || act === 'finish',
    onDone: upDone, onCancel: () => { up.open = false; loadUpgrade(true); },
  });
  box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
});

document.addEventListener('ha:page', (e) => {
  clearInterval(up.timer);
  if (e.detail !== 'upgrades') return;
  loadUpgrade(true);
  up.timer = setInterval(() => { if (!document.hidden && !up.open) loadUpgrade(true); }, 15000);
});
