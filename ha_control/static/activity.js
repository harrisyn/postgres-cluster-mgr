/* ==========================================================================
   HA Control — the Activity page

   Who did what, when: in plain words, with filters, a page at a time.
   The server does the filtering, over everything that is kept.
   ========================================================================== */
'use strict';

const act = {
  data: null, error: null, page: 1, open: new Set(),
  q: '', kind: '', result: '', actor: '', days: '', seq: 0,
};

const ACT_KINDS = {
  alerts: 'Alerts', changes: 'Cluster changes', performance: 'Performance',
  access: 'Sign-ins and access', setup: 'Setup and servers', backups: 'Backups', settings: 'Settings',
};
const ACT_ICON = {
  alerts: '<path d="M8 2 1.8 13h12.4zM8 6.5v3M8 11.3h.01"/>',
  changes: '<path d="M2 5.5h10M9.5 3 12 5.5 9.5 8M14 10.5H4M6.5 8 4 10.5 6.5 13"/>',
  performance: '<path d="M2.2 12a6.25 6.25 0 1 1 11.6 0"/><path d="M8 9.5 11 6"/>',
  access: '<circle cx="5.5" cy="10.5" r="3"/><path d="M7.6 8.4 13.5 2.5M11 5l2 2"/>',
  setup: '<rect x="2" y="2.5" width="12" height="4.5" rx="1"/><rect x="2" y="9" width="12" height="4.5" rx="1"/>',
  backups: '<path d="M2.5 8a5.5 5.5 0 1 0 1.7-4"/><path d="M4.2 1.5V4h2.5M8 5.2V8l2 1.4"/>',
  settings: '<path d="M2.5 4h6M11.5 4h2M2.5 8h2M7.5 8h6M2.5 12h7M12.5 12h1"/><circle cx="10" cy="4" r="1.5"/><circle cx="6" cy="8" r="1.5"/><circle cx="11" cy="12" r="1.5"/>',
};
const ACT_CHIP = {
  failed: ['chip--bad', 'did not work'], critical: ['chip--bad', 'critical'], warning: ['chip--warn', 'warning'],
  blocked: ['chip--warn', 'not possible yet'], partial: ['chip--warn', 'something left'], started: ['chip--info', 'started'],
};

/* What the log calls it -> what a person would. The words fit whether it
   worked or not; the chip says how it went. */
const ACT_WORDS = {
  'sign-in': () => 'Sign-in', 'sign-out': () => 'Sign-out',
  'setup': () => 'Setup', 'setup preview': () => 'Preview of the setup',
  'setup scan': () => 'Look at what is on the servers', 'setup reopened': () => 'Setup opened again',
  'primary chosen': (t) => `${t} chosen as the main database`,
  'discover': (t) => `Read the addresses of ${t}`, 'connect': (t) => `Connect to ${t}`,
  'node added': (t) => `Server ${t} added`, 'node updated': (t) => `Server ${t} changed`, 'node removed': (t) => `Server ${t} removed`,
  'pooler': (t) => `Connect PgDog at ${t}`, 'pooler install': (t) => (t ? `Install PgDog on ${t}` : 'Install PgDog'), 'pooler removed': (t) => `PgDog ${t} removed`,
  'switch': (t) => `Switch the primary to ${t}`, 'switch preview': (t) => `Preview of a switch to ${t}`,
  'failover': (t) => `Emergency failover to ${t}`, 'rejoin': (t) => `Bring ${t} back as a standby`, 'rejoin preview': (t) => `Preview of bringing ${t} back`,
  'add replica': (t) => `Add the standby ${t}`, 'add replica preview': (t) => `Preview of the standby ${t}`,
  'read copy': (t) => `Create the read copy ${t}`, 'read copy preview': (t) => `Preview of the read copy ${t}`, 'fence': (t) => `Keep ${t} stopped`,
  'query tracking': () => 'Turn on query tracking', 'query cancelled': (t) => `Query stopped on ${t}`, 'query closed': (t) => `Connection closed on ${t}`,
  'terminal': (t) => `Terminal on ${t}`, 'command': (t) => `Command on ${t}`, 'logs': (t) => `Log followed on ${t}`,
  'password saved': (t) => `Password saved for ${t}`, 'password check': (t) => `Password tested for ${t}`, 'rotate': (t) => `New password for ${t}`,
  'install shared key': (t) => `Put the shared key on ${t}`, 'bootstrap': (t) => `Move ${t} to the shared key`,
  'fix': (t) => `Overview fix: ${t}`, 'settings': () => 'Settings changed', 'alert test': () => 'Test alert sent',
};

function actWords(e) {
  const i = e.action.indexOf(' -> ');
  const verb = i < 0 ? e.action : e.action.slice(0, i);
  const target = i < 0 ? '' : e.action.slice(i + 4);
  if (verb === 'alert firing') return [e.detail || target, ''];
  if (verb === 'alert resolved') return [`Over: ${e.detail || target}`, ''];
  const f = Object.prototype.hasOwnProperty.call(ACT_WORDS, verb) ? ACT_WORDS[verb] : null;
  const several = /^(\d+) recommendations$/.exec(verb);
  if (several) return [`${several[1]} improvements in ${target}, one after the other`, e.detail || ''];
  const title = f ? f(target) : (target ? `${verb}: ${target}` : verb);
  return [title.charAt(0).toUpperCase() + title.slice(1), e.detail || ''];
}

function actQuery(page, size) {
  const p = new URLSearchParams({ page: String(page), size: String(size) });
  [['q', act.q], ['kind', act.kind], ['result', act.result], ['actor', act.actor], ['days', act.days]]
    .forEach(([k, v]) => { if (v) p.set(k, v); });
  return `/api/activity?${p}`;
}

/* Called after every action anywhere in the console, so it only asks the
   server when the page is on screen. */
async function loadActivity(quiet) {
  if (currentPage() !== 'activity') return;
  act.seq += 1;
  const mine = act.seq;
  try {
    const data = await api(actQuery(act.page, 25));
    if (mine !== act.seq) return;       // a newer filter is on its way
    act.data = data; act.page = data.page; act.error = null;
  } catch (err) {
    if (mine !== act.seq) return;
    act.error = err.message;
    if (quiet && act.data) return;
  }
  renderActivity();
}

const actFiltered = () => !!(act.q || act.kind || act.result || act.actor || act.days);

function renderActivity() {
  const box = $('#act-list');
  const d = act.data;
  if (!box) return;
  if (!d) {
    box.innerHTML = act.error ? `<p class="act__none">${esc(act.error)}</p>` : '<div class="skeleton" style="height:180px;margin:20px"></div>';
    return;
  }
  $('#activity-note').textContent = d.durable
    ? 'Who did what, when. Kept encrypted, also after a restart' : 'Since the console started; not kept after a restart';
  $('#act-kinds').innerHTML = filterChips('act-kind', [['', 'Everything', d.all]].concat(
    Object.entries(ACT_KINDS).filter(([k]) => d.counts[k] || k === act.kind).map(([k, t]) => [k, t, d.counts[k] || 0])), act.kind);
  const who = $('#act-actor');
  if (document.activeElement !== who) {
    who.innerHTML = `<option value="">Anyone</option>${d.actors.map((a) => `<option value="${esc(a)}"${a === act.actor ? ' selected' : ''}>${esc(a)}</option>`).join('')}`;
  }
  $('#act-clear').hidden = !actFiltered();
  if (!d.entries.length) {
    box.innerHTML = `<p class="act__none">${actFiltered() ? 'Nothing matches these filters.' : 'Nothing has been done here yet.'}</p>`;
    $('#act-pager').innerHTML = '';
    return;
  }
  let day = '';
  box.innerHTML = actGroups(d.entries).map((g) => {
    const e = g.first;
    const label = actDay(e.at);
    const head = label === day ? '' : `<h3 class="act__day">${esc(label)}</h3>`;
    day = label;
    return head + actRow(g);
  }).join('');
  $('#act-pager').innerHTML = pager('activity', { page: d.page, pages: d.pages, total: d.total, size: 25 });
}

/* The same thing several times in a row is one line with a count. */
function actGroups(entries) {
  const out = [];
  entries.forEach((e) => {
    const g = out[out.length - 1];
    const same = g && ['actor', 'action', 'outcome', 'detail'].every((k) => g.first[k] === e[k]) && actDay(g.first.at) === actDay(e.at);
    if (same) { g.n += 1; g.last = e; } else out.push({ first: e, last: e, n: 1 });
  });
  return out;
}

function actDay(iso) {
  const d = new Date(iso);
  const today = new Date();
  const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
  if (d.toDateString() === today.toDateString()) return 'Today';
  if (d.toDateString() === yesterday.toDateString()) return 'Yesterday';
  return d.toLocaleDateString([], { weekday: 'long', day: 'numeric', month: 'long', year: d.getFullYear() === today.getFullYear() ? undefined : 'numeric' });
}

function actRow(g) {
  const e = g.first;
  // The last of a run keeps its place when a new one joins on top.
  const key = `${g.last.id || g.last.at}|${e.action}`;
  const open = act.open.has(key);
  const [title, detail] = actWords(e);
  const chip = ACT_CHIP[e.outcome];
  const short = (iso) => new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const full = (iso) => new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium' });
  return `<div class="act__row is-${esc(e.result)}${open ? ' is-open' : ''}">
    <button type="button" class="act__head" data-act-open="${esc(key)}" aria-expanded="${open}">
      <span class="act__icon"><svg viewBox="0 0 16 16" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">${ACT_ICON[e.kind] || ACT_ICON.changes}</svg></span>
      <span class="act__main"><span class="act__title">${esc(title)}${g.n > 1 ? `<span class="act__times">${g.n} times</span>` : ''}${chip ? `<span class="chip chip--sm ${chip[0]}">${chip[1]}</span>` : ''}</span>
        ${detail && !open ? `<span class="act__detail">${esc(detail)}</span>` : ''}</span>
      <span class="act__who">${esc(e.actor)}</span>
      <span class="act__time">${g.n > 1 && short(g.last.at) !== short(e.at) ? `${esc(short(g.last.at))} to ${esc(short(e.at))}` : esc(short(e.at))}</span>
    </button>
    ${open ? `<div class="act__more">${detail ? `<p>${esc(detail)}</p>` : ''}
      <p class="hint">${g.n > 1 ? `${g.n} times, from ${esc(full(g.last.at))} to ${esc(full(e.at))}` : esc(full(e.at))}, by ${esc(e.actor)}. Recorded as <code>${esc(e.action)}</code>, ${esc(e.outcome)}.</p></div>` : ''}
  </div>`;
}

/* A spreadsheet runs a cell that starts like a formula; these are text. */
function actCsvCell(v) {
  const s = String(v === null || v === undefined ? '' : v);
  return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`;
}

async function downloadActivity(button) {
  busy(button, true);
  try {
    const rows = [];
    for (let page = 1; ; page += 1) {
      const d = await api(actQuery(page, 1000));
      rows.push(...d.entries);
      if (page >= d.pages) break;
    }
    const cols = ['at', 'actor', 'action', 'outcome', 'detail'];
    const csv = [cols.join(',')].concat(rows.map((r) => cols.map((c) => actCsvCell(r[c])).join(','))).join('\r\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    a.download = `ha-control-activity-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  } catch (err) { toast(err.message, 'bad'); }
  busy(button, false);
}

function actFilter(change) { Object.assign(act, change, { page: 1 }); loadActivity(); }

function startActivityPoll() {
  if (act.timer) return;
  // Older pages stay put while someone reads them.
  act.timer = setInterval(() => { if (!document.hidden && act.page === 1) loadActivity(true); }, 5000);
}

document.addEventListener('click', (e) => {
  const at = (sel) => (e.target.closest ? e.target.closest(sel) : null);
  let b;
  if ((b = at('[data-act-open]'))) {
    const k = b.getAttribute('data-act-open');
    if (act.open.has(k)) act.open.delete(k); else act.open.add(k);
    renderActivity();
    const again = document.querySelector(`[data-act-open="${CSS.escape(k)}"]`);
    if (again) again.focus();
    return;
  }
  if ((b = at('[data-act-kind]'))) { actFilter({ kind: b.getAttribute('data-act-kind') }); return; }
  if ((b = at('[data-pager="activity"]'))) {
    act.page = Number(b.getAttribute('data-to'));
    loadActivity();
    $('#panel-activity').scrollIntoView({ block: 'start' });
    return;
  }
  if ((b = at('#act-download'))) { downloadActivity(b); return; }
  if (at('#act-clear')) {
    $('#activity-search').value = ''; $('#act-result').value = ''; $('#act-days').value = ''; $('#act-actor').value = '';
    actFilter({ q: '', kind: '', result: '', actor: '', days: '' });
  }
});

document.addEventListener('change', (e) => {
  if (e.target.id === 'act-result') actFilter({ result: e.target.value });
  if (e.target.id === 'act-days') actFilter({ days: e.target.value });
  if (e.target.id === 'act-actor') actFilter({ actor: e.target.value });
});

document.addEventListener('input', (e) => {
  if (e.target.id !== 'activity-search') return;
  clearTimeout(act.wait);
  act.wait = setTimeout(() => actFilter({ q: e.target.value.trim() }), 300);
});

document.addEventListener('ha:page', (e) => { if (e.detail === 'activity') { renderActivity(); loadActivity(); } });
