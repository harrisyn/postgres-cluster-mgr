/* ==========================================================================
   HA Control — server access, console commands and settings

   Same rules as app.js: every value comes from the server and is escaped
   before it reaches the DOM. A password, a passphrase or a private key
   typed here is sent once and the field is cleared; nothing secret is
   ever sent back, so nothing secret is ever shown.
   ========================================================================== */
'use strict';

const acc = {
  settings: null,
  dirty: {},          // setting name -> new value
  clear: [],          // secret settings to remove
  cmd: null,          // { node, text, review, result, running }
  removing: null,     // uploaded key id being removed
};

/* global arch, loadAccess, renderDrawer, jpost */

function commandsAllowed() {
  const a = (typeof arch !== 'undefined' && arch.access) || null;
  return !!(a && a.commands && a.commands.enabled);
}

/* --------------------------------------------------- server access -- */

async function loadServerAccess() {
  if (typeof loadAccess === 'function') await loadAccess();
  renderServerAccess();
}

function renderServerAccess() {
  const body = $('#serverkeys-body');
  if (!body) return;
  const a = (typeof arch !== 'undefined' && arch.access) || null;
  if (!a) { body.innerHTML = '<p class="hint">Not available.</p>'; return; }
  const keys = (a.keys || []).map((k) => `
    <div class="dl__row"><span class="dl__k">${esc(k.label || k.type)}</span>
      <span class="dl__v"><span class="chip chip--sm chip--ok"><i class="chip__dot"></i>encrypted</span><code>${esc(k.type)}${k.bits ? ` ${esc(k.bits)}` : ''} ${esc(k.fingerprint)}</code>
        <span class="hint">added ${esc(clock(k.created) || k.created || '')}${k.last_used ? `, last used ${esc(clock(k.last_used))}` : ''}</span>
        ${state.readOnly ? '' : (acc.removing === k.id ? `
          <span class="confirm__row confirm__row--inline"><input class="field__input" id="key-remove-confirm" placeholder="type remove" autocomplete="off" spellcheck="false">
          <button type="button" class="btn btn--danger btn--xs" data-key-remove-go="${esc(k.id)}">Remove</button>
          <button type="button" class="btn btn--ghost btn--xs" data-key-remove-cancel="1">Keep</button></span>`
          : `<button type="button" class="btn btn--ghost btn--xs" data-key-remove="${esc(k.id)}">Remove</button>`)}</span></div>`).join('');
  const accounts = (a.accounts || []).map((x) => `
    <div class="dl__row"><span class="dl__k"><code>${esc(x.host)}</code></span>
      <span class="dl__v"><code>${esc(x.account)}</code>
        <span class="chip chip--sm ${x.mode === 'service' ? 'chip--primary' : 'chip--info'}">${x.mode === 'service' ? 'service account' : 'login account'}</span>
        ${x.sudo ? '<span class="chip chip--sm chip--warn">passwordless sudo</span>' : ''}
        <span class="hint">since ${esc(clock(x.at) || x.at || '')}</span></span></div>`).join('');
  body.innerHTML = `
    ${a.vault ? '' : '<div class="blocked"><div class="blocked__head"><span class="blocked__icon">!</span><h3 class="blocked__title">No encrypted store</h3></div><p class="blocked__msg">Uploaded keys are only ever kept in the encrypted store. Set HA_CONTROL_STORE and HA_CONTROL_STORE_KEY.</p></div>'}
    <p class="micro">Uploaded login keys</p>
    <div class="dl">${keys || '<p class="hint" style="padding:8px 12px">None. Upload one while adding a server, on the <a href="#/architecture">Architecture</a> page.</p>'}</div>
    <p class="hint">Each key is parsed and checked when it is uploaded (OpenSSH or PEM; DSA and RSA under 2048 bits are refused), its passphrase is used once to open it and then dropped, and the key is encrypted in the store under its own nonce. It is decrypted into a private in-memory file only while a connection is open.</p>
    <p class="micro" style="margin-top:20px">Accounts holding the shared key</p>
    <div class="dl">${accounts || '<p class="hint" style="padding:8px 12px">None recorded yet. Servers onboarded before this version are listed on the SSH key panel above.</p>'}</div>
    <p class="hint">A service account (<code>${esc(a.service_account)}</code> by default) has a locked password, a key that works only for commands${a.control_cidrs && a.control_cidrs.length ? ` and only from ${esc(a.control_cidrs.join(', '))}` : ''}, and passwordless sudo from <code>/etc/sudoers.d/</code>, so root never has to accept SSH logins.</p>`;
}

async function removeKey(id) {
  const confirm = (($('#key-remove-confirm') || {}).value || '').trim();
  try {
    await jpost('/api/servers/keys/remove', { id, confirm });
    toast('the key is removed from the store', 'ok');
    acc.removing = null;
    await loadServerAccess();
  } catch (err) { toast(err.message, 'bad'); }
}

/* --------------------------------------------------------- commands -- */

function commandView(n) {
  const a = (typeof arch !== 'undefined' && arch.access) || {};
  if (!acc.cmd || acc.cmd.node !== n.name) acc.cmd = { node: n.name, text: '', review: false, result: null, running: false };
  const c = acc.cmd;
  const timeout = (a.commands && a.commands.timeout) || 30;
  const conn = n.connection || {};
  const sshUser = (conn.ssh && conn.ssh.user) || n.ssh_user || 'its SSH account';
  const r = c.result;
  const res = r ? `
    <div class="cmdres">
      <div class="cmdres__head">
        ${r.timed_out ? '<span class="chip chip--warn"><i class="chip__dot"></i>stopped: time limit</span>'
          : (r.exit === 0 ? '<span class="chip chip--ok"><i class="chip__dot"></i>exit 0</span>' : `<span class="chip chip--bad"><i class="chip__dot"></i>exit ${esc(r.exit)}</span>`)}
        <span class="hint">${esc(r.seconds)}s${r.as ? ` · as ${esc(r.as)}` : ''}${r.truncated ? ' · output cut at 64 KiB' : ''}</span>
      </div>
      ${r.stdout ? `<pre class="cmdres__out">${esc(r.stdout)}</pre>` : ''}
      ${r.stderr ? `<pre class="cmdres__out cmdres__out--err">${esc(r.stderr)}</pre>` : ''}
      ${!r.stdout && !r.stderr ? '<p class="hint">No output.</p>' : ''}
    </div>` : '';
  if (c.review) {
    return `
      <div class="grants">
        <p class="grants__head">Run this on ${esc(n.name)}?</p>
        <pre class="cmdres__out">${esc(c.text)}</pre>
        <ul class="grants__list">
          <li>on <code>${esc(n.host || '')}</code>, as <code>${esc(sshUser)}</code> - with root through sudo when that is a service account</li>
          <li>stopped after ${esc(timeout)}s, on the server as well as here</li>
          <li>output capped at 64 KiB; passwords, tokens and private keys are scrubbed from it</li>
          <li>recorded in Activity and in the container log (the command, never its output)</li>
        </ul>
      </div>
      <form class="formgrid" id="cmd-run" autocomplete="off">
        <label class="field"><span class="field__label">Your console password</span>
          <input class="field__input" type="password" name="password" autocomplete="current-password" required></label>
        <div class="actions">
          <button type="submit" class="btn btn--danger btn--sm" id="btn-cmd-run">Run it</button>
          <button type="button" class="btn btn--ghost btn--sm" data-cmd-edit="1">Edit</button>
        </div>
      </form>
      ${res}`;
  }
  const open = `
    <div class="termlinks">
      <a class="btn btn--primary btn--sm" href="#/terminal?node=${encodeURIComponent(n.name)}" data-arch-close>Open a terminal on ${esc(n.name)}</a>
      <a class="btn btn--secondary btn--sm" href="#/logs?node=${encodeURIComponent(n.name)}&source=postgres" data-arch-close>Follow its PostgreSQL log</a>
    </div>
    <p class="hint">The terminal is a real shell in the browser: type straight into it. Below is the older way, one command at a time.</p>`;
  if (!commandsAllowed()) return open;
  return `${open}
    <form class="formgrid" id="cmd-form" autocomplete="off">
      <p class="micro">One command</p>
      <p class="hint">Runs once and shows what it printed. The console asks for your password again for every command.</p>
      <label class="field"><span class="field__label">Command</span>
        <textarea class="field__input field__input--area cmd__input" name="command" rows="3" spellcheck="false" placeholder="systemctl status postgresql --no-pager">${esc(c.text)}</textarea></label>
      <div class="actions actions--start">
        <button type="submit" class="btn btn--primary btn--sm">Review</button>
        <span class="hint">Time limit ${esc(timeout)}s · <a href="#/settings" data-arch-close>change</a></span>
      </div>
    </form>
    ${res}`;
}

async function runCommand(form) {
  const c = acc.cmd;
  const pwEl = form.querySelector('[name="password"]');
  const password = pwEl.value;
  pwEl.value = '';
  const btn = form.querySelector('[type="submit"]');
  busy(btn, true);
  try {
    c.result = await jpost('/api/servers/exec', { node: c.node, command: c.text, confirm: c.node, password });
    c.review = false;
  } catch (err) {
    toast(err.message, 'bad');
    busy(btn, false);
    return;
  }
  renderDrawer();
}

/* --------------------------------------------------------- settings -- */

async function loadSettings() {
  try {
    acc.settings = await api('/api/settings');
  } catch (err) {
    acc.settings = null;
  }
  renderSettings();
}

function settingInput(s) {
  const id = `set-${s.name}`;
  const locked = s.locked || state.readOnly || !(acc.settings && acc.settings.editable);
  const pending = Object.prototype.hasOwnProperty.call(acc.dirty, s.name);
  const val = pending ? acc.dirty[s.name] : (s.stored == null ? '' : s.stored);
  const src = s.source === 'env' ? '<span class="chip chip--sm chip--warn">environment</span>'
    : (s.source === 'store' ? '<span class="chip chip--sm chip--primary">saved</span>' : '<span class="chip chip--sm">default</span>');
  let input;
  if (s.kind === 'bool') {
    const on = pending ? acc.dirty[s.name] === '1' : ['1', 'true', 'yes', 'on'].includes(String(s.value).toLowerCase());
    input = `<label class="toggle"><input type="checkbox" id="${id}" data-setting="${esc(s.name)}" ${on ? 'checked' : ''} ${locked ? 'disabled' : ''}><span>${on ? 'On' : 'Off'}</span></label>`;
  } else if (s.kind === 'secret') {
    const cleared = acc.clear.includes(s.name);
    input = `<div class="secretrow"><input class="field__input" type="password" id="${id}" data-setting="${esc(s.name)}" autocomplete="new-password" placeholder="${cleared ? 'will be removed' : (s.set ? 'set - type to replace' : 'not set')}" ${locked ? 'disabled' : ''}>
      ${s.set && !locked ? `<button type="button" class="btn btn--ghost btn--xs" data-setting-clear="${esc(s.name)}">${cleared ? 'Keep' : 'Remove'}</button>` : ''}</div>`;
  } else {
    input = `<input class="field__input" id="${id}" data-setting="${esc(s.name)}" value="${esc(s.locked ? s.value : val)}" placeholder="${esc(s.default || '')}" spellcheck="false" ${s.kind === 'int' || s.kind === 'float' ? 'inputmode="decimal"' : ''} ${locked ? 'disabled' : ''}>`;
  }
  return `
    <div class="setrow${pending ? ' is-dirty' : ''}">
      <div class="setrow__label"><label for="${id}">${esc(s.label)}</label>
        <div class="setrow__chips">${src}${s.applies === 'restart' ? '<span class="chip chip--sm chip--info">after restart</span>' : ''}${s.sensitive ? '<span class="chip chip--sm chip--bad">security</span>' : ''}</div>
        <p class="setrow__help">${esc(s.help || '')}${s.locked ? ` Set by <code>${esc(s.name)}</code> in the environment.` : ''}</p></div>
      <div class="setrow__input">${input}<code class="setrow__env">${esc(s.name)}</code></div>
    </div>`;
}

function renderSettings() {
  const body = $('#settings-body');
  const keep = $('#envkeep-body');
  if (!body) return;
  const d = acc.settings;
  if (!d) { body.innerHTML = '<div class="skeleton" style="height:160px"></div>'; return; }
  const groups = {};
  d.settings.forEach((s) => { (groups[s.group] = groups[s.group] || []).push(s); });
  const dirty = Object.keys(acc.dirty).length + acc.clear.length;
  body.innerHTML = `
    ${d.editable ? '' : '<div class="blocked"><div class="blocked__head"><span class="blocked__icon">!</span><h3 class="blocked__title">Read only</h3></div><p class="blocked__msg">Settings are kept in the encrypted store, and no store is configured. Every value comes from the environment or its default.</p></div>'}
    ${Object.entries(groups).map(([g, list]) => `
      <div class="setgroup"><p class="micro">${esc(g)}</p>${list.map(settingInput).join('')}</div>`).join('')}
    ${d.editable && !state.readOnly ? `
    <form class="savebar${dirty ? ' is-on' : ''}" id="settings-save" autocomplete="off">
      <span class="savebar__count">${dirty ? `${dirty} change${dirty > 1 ? 's' : ''}` : 'No changes'}</span>
      <input class="field__input" type="password" name="password" placeholder="your console password" autocomplete="current-password" ${dirty ? '' : 'disabled'}>
      <button type="submit" class="btn btn--primary btn--sm" ${dirty ? '' : 'disabled'}>Save</button>
      <button type="button" class="btn btn--ghost btn--sm" data-settings-reset="1" ${dirty ? '' : 'disabled'}>Discard</button>
    </form>` : ''}`;
  if (keep) {
    keep.innerHTML = `<div class="dl">${(d.bootstrap || []).map((b) => `
      <div class="dl__row dl__row--wide"><span class="dl__k"><code>${esc(b.name)}</code></span><span class="dl__v">${esc(b.why)}</span></div>`).join('')}</div>
      <p class="hint">Everything else moved into the store. An old deployment that still sets one of the moved variables keeps working: the environment wins, and the setting shows as locked here.</p>`;
  }
}

async function saveSettings(form) {
  const pwEl = form.querySelector('[name="password"]');
  const password = pwEl.value;
  pwEl.value = '';
  const btn = form.querySelector('[type="submit"]');
  busy(btn, true);
  try {
    const out = await jpost('/api/settings', { changes: acc.dirty, clear: acc.clear, password });
    acc.dirty = {};
    acc.clear = [];
    acc.settings = out;
    toast(out.restart && out.restart.length ? `saved - ${out.restart.length} take effect after a restart` : 'saved', 'ok');
    if (typeof loadAccess === 'function') loadAccess();
  } catch (err) {
    toast(err.message, 'bad');
  }
  renderSettings();
}

/* ----------------------------------------------------------- events -- */

document.addEventListener('DOMContentLoaded', () => {
  document.addEventListener('click', (ev) => {
    const hit = (sel) => ev.target.closest(sel);
    let b;
    if ((b = hit('[data-key-remove]'))) { acc.removing = b.getAttribute('data-key-remove'); renderServerAccess(); return; }
    if (hit('[data-key-remove-cancel]')) { acc.removing = null; renderServerAccess(); return; }
    if ((b = hit('[data-key-remove-go]'))) { removeKey(b.getAttribute('data-key-remove-go')); return; }
    if ((b = hit('[data-setting-clear]'))) {
      const n = b.getAttribute('data-setting-clear');
      acc.clear = acc.clear.includes(n) ? acc.clear.filter((x) => x !== n) : acc.clear.concat([n]);
      renderSettings();
      return;
    }
    if (hit('[data-settings-reset]')) { acc.dirty = {}; acc.clear = []; renderSettings(); return; }
    if (hit('[data-cmd-edit]') && acc.cmd) { acc.cmd.review = false; renderDrawer(); }
  });
  document.addEventListener('change', (ev) => {
    const t = ev.target;
    const name = t.getAttribute && t.getAttribute('data-setting');
    if (!name) return;
    if (t.type === 'checkbox') acc.dirty[name] = t.checked ? '1' : '0';
    renderSettings();
  });
  document.addEventListener('input', (ev) => {
    const t = ev.target;
    const name = t.getAttribute && t.getAttribute('data-setting');
    if (!name || t.type === 'checkbox') return;
    acc.dirty[name] = t.value;
    const bar = $('#settings-save');
    if (bar) {
      const n = Object.keys(acc.dirty).length + acc.clear.length;
      bar.classList.add('is-on');
      bar.querySelector('.savebar__count').textContent = `${n} change${n > 1 ? 's' : ''}`;
      bar.querySelectorAll('input, button').forEach((x) => { x.disabled = false; });
    }
    const row = t.closest('.setrow');
    if (row) row.classList.add('is-dirty');
  });
  document.addEventListener('submit', (ev) => {
    const f = ev.target;
    if (f.id === 'settings-save') { ev.preventDefault(); saveSettings(f); return; }
    if (f.id === 'cmd-form') {
      ev.preventDefault();
      const text = String(new FormData(f).get('command') || '');
      if (!text.trim()) { toast('type a command', 'warn'); return; }
      acc.cmd.text = text;
      acc.cmd.review = true;
      renderDrawer();
      return;
    }
    if (f.id === 'cmd-run') { ev.preventDefault(); runCommand(f); }
  });
});

/* Load with the rest of the console. */
/* global loadCredentials:writable */
if (typeof loadCredentials === 'function') {
  const readCreds = loadCredentials;
  // eslint-disable-next-line no-global-assign
  loadCredentials = async function loadCredentialsAndAccess() {
    await readCreds();
    await Promise.all([loadServerAccess(), acc.settings ? null : loadSettings()]);
  };
}

/* Pages that hold credentials or settings are re-read when they are
   opened, so they never show what was true at sign-in. The drawer does
   not follow the operator to another page. */
window.addEventListener('hashchange', () => {
  const page = (/^#\/([a-z]+)/.exec(location.hash || '') || [])[1];
  if (typeof arch !== 'undefined' && arch.drawer && typeof closeDrawer === 'function') closeDrawer();
  if (page === 'credentials' && typeof loadCredentials === 'function') loadCredentials();
  if (page === 'settings') { acc.dirty = {}; acc.clear = []; loadSettings(); }
});
