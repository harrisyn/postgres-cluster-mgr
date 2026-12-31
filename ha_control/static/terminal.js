/* ==========================================================================
   HA Control — the terminal and the logs

   A terminal is xterm.js wired to a WebSocket. Keystrokes go up as they
   are typed (binary frames), the server's output comes down as bytes,
   and a resize is a small JSON message. Nothing is typed into a box and
   sent: the shell on the server reads the keys directly.

   Opening one asks for the console password again. It is sent once, in
   the first message, and the field is cleared straight away. The CSRF
   token travels in that same first message, because a browser cannot
   put headers on a WebSocket.

   The logs use the same pipe, read-only: the server picks the command
   from the node and the source; the browser only names them.
   ========================================================================== */
'use strict';

/* global Terminal, FitAddon, state, api, esc, $, toast, arch */

const tm = {
  sources: null,      // { sources: [...], terminal: bool }
  tabs: [],           // { id, node, xterm, fit, ws, status, reason, el }
  active: null,
  opening: null,      // { node, inside } waiting for the password
  log: null,          // { node, source, label, xterm, fit, ws, paused, held, status }
  started: false,
};

const TERM_THEME = {
  background: '#14142b', foreground: '#e6e6f0', cursor: '#8a88ff',
  selectionBackground: 'rgba(138,136,255,.35)',
  black: '#1f1f3a', brightBlack: '#5c5c7a',
};

function wsURL(path) {
  return `${location.protocol === 'https:' ? 'wss://' : 'ws://'}${location.host}${path}`;
}

function hashParams() {
  const q = (location.hash.split('?')[1] || '');
  const out = {};
  q.split('&').filter(Boolean).forEach((kv) => {
    const [k, v] = kv.split('=');
    out[decodeURIComponent(k)] = decodeURIComponent(v || '');
  });
  return out;
}

async function loadSources() {
  try { tm.sources = await api('/api/logs/sources'); } catch (err) { tm.sources = { sources: [], terminal: false, error: err.message }; }
}

function nodeList() {
  const seen = new Map();
  ((arch && arch.data && arch.data.nodes) || []).forEach((n) => seen.set(n.name, { name: n.name, host: n.host, role: n.is_primary ? 'primary' : (n.role || '') }));
  ((tm.sources && tm.sources.sources) || []).forEach((s) => {
    if (s.node !== 'control-plane' && !seen.has(s.node)) seen.set(s.node, { name: s.node, host: '', role: '' });
  });
  return [...seen.values()];
}

function newXterm(readOnly) {
  const x = new Terminal({
    cursorBlink: !readOnly, disableStdin: !!readOnly, convertEol: !!readOnly,
    fontFamily: '"Roboto Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
    fontSize: 13, lineHeight: 1.15, scrollback: readOnly ? 20000 : 5000,
    theme: TERM_THEME, allowProposedApi: false,
  });
  const fit = new FitAddon.FitAddon();
  x.loadAddon(fit);
  return { x, fit };
}

/* ------------------------------------------------------------- terminal -- */

function renderTerminalPage() {
  const root = $('#term-root');
  if (!root) return;
  if (!tm.sources) { root.innerHTML = '<div class="skeleton" style="height:240px"></div>'; return; }
  if (!tm.sources.terminal) {
    root.innerHTML = `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">!</span><h3 class="blocked__title">The terminal is off</h3></div>
      <p class="blocked__msg">${state.readOnly ? 'This console is in read-only mode.' : 'Turn on “Terminal in the console” in <a href="#/settings">Settings</a>.'}</p></div>`;
    return;
  }
  const nodes = nodeList();
  if (!nodes.length) {
    root.innerHTML = '<p class="hint">Add a server first (Get started or Architecture); then open a shell on it here.</p>';
    return;
  }
  // The screens are kept: only the bar and the prompt are redrawn.
  let screens = $('#term-screens');
  if (!screens) {
    root.innerHTML = '<div class="term__bar" id="term-bar"></div><div id="term-open"></div><div class="term__screens" id="term-screens"></div>';
    screens = $('#term-screens');
  }
  const tabs = tm.tabs.map((t) => `
    <button type="button" class="term__tab${t.id === tm.active ? ' is-on' : ''}" data-term-tab="${t.id}">
      <i class="term__dot is-${esc(t.status)}"></i><span>${esc(t.node)}${t.inside ? ' · container' : ''}</span>
      <span class="term__x" data-term-close="${t.id}" title="Close">✕</span></button>`).join('');
  const places = tm.sources.places || {};
  const inDocker = (n) => ['swarm', 'container'].includes((places[n] || {}).kind);
  const opts = nodes.map((n) => `<button type="button" class="btn btn--secondary btn--sm" data-term-new="${esc(n.name)}">${esc(n.name)}${n.role === 'primary' ? ' <span class="chip chip--sm chip--primary">primary</span>' : ''}</button>${inDocker(n.name) ? `<button type="button" class="btn btn--secondary btn--sm" data-term-new="${esc(n.name)}" data-term-inside title="${esc(places[n.name].service)}">${esc(n.name)} <span class="chip chip--sm chip--info">in its container</span></button>` : ''}`).join('');
  $('#term-bar').innerHTML = `
    <div class="term__tabs">${tabs || '<span class="hint">No terminal open.</span>'}</div>
    <div class="term__new"><span class="hint">Open a shell on</span>${opts}</div>`;
  const open = $('#term-open');
  if (tm.opening) {
    const n = nodes.find((x) => x.name === tm.opening.node) || { name: tm.opening.node };
    const inside = tm.opening.inside;
    open.innerHTML = `
      <form class="term__auth" id="term-auth" autocomplete="off">
        <div class="grants">
          <p class="grants__head">Open a shell ${inside ? 'in the PostgreSQL container on' : 'on'} ${esc(n.name)}${n.host ? ` <code>${esc(n.host)}</code>` : ''}</p>
          <ul class="grants__list">
            <li>${inside ? 'a shell inside the container that runs PostgreSQL now; type <code>psql</code> to work with the database' : 'a login shell as the control plane\'s SSH account on that server; it can use <code>sudo</code>'}</li>
            <li>closes after ${esc(Math.round(((tm.sources.idle || 900)) / 60))} minutes without a keystroke, and when you sign out</li>
            <li>who opened it, where and for how long goes in Activity and the server log; what you type is not recorded</li>
          </ul>
        </div>
        <div class="term__authrow">
          <label class="field"><span class="field__label">Your console password</span>
            <input class="field__input" type="password" name="password" autocomplete="current-password" required autofocus></label>
          <button type="submit" class="btn btn--primary btn--sm">Connect</button>
          <button type="button" class="btn btn--ghost btn--sm" data-term-cancel>Cancel</button>
        </div>
      </form>`;
    const pw = open.querySelector('[name="password"]');
    if (pw) setTimeout(() => pw.focus(), 0);
  } else {
    open.innerHTML = '';
  }
  tm.tabs.forEach((t) => { t.el.hidden = t.id !== tm.active; });
  if (!tm.tabs.length && !tm.opening) {
    screens.innerHTML = '';
    screens.appendChild(Object.assign(document.createElement('div'), { className: 'term__empty', innerHTML: '<p>Pick a server above. You get a real shell: type straight into it, use the arrow keys, tab completion, Ctrl+C, <code>sudo -i</code>, <code>psql</code>, <code>vim</code> or <code>htop</code>.</p>' }));
  } else {
    const empty = screens.querySelector('.term__empty');
    if (empty) empty.remove();
  }
  const act = tm.tabs.find((t) => t.id === tm.active);
  if (act) setTimeout(() => { try { act.fit.fit(); act.xterm.focus(); } catch (_) { /* hidden */ } }, 0);
}

function openTerminal(node, password, inside) {
  const id = `t${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
  const el = document.createElement('div');
  el.className = 'term__screen';
  $('#term-screens').appendChild(el);
  const { x, fit } = newXterm(false);
  x.open(el);
  try { fit.fit(); } catch (_) { /* first paint */ }
  const tab = { id, node, inside, xterm: x, fit, ws: null, status: 'connecting', reason: '', el };
  tm.tabs.push(tab);
  tm.active = id;
  tm.opening = null;
  renderTerminalPage();
  x.write(`\x1b[2mConnecting to ${node}…\x1b[0m\r\n`);

  const ws = new WebSocket(wsURL('/api/ws/terminal'));
  ws.binaryType = 'arraybuffer';
  tab.ws = ws;
  const enc = new TextEncoder();
  ws.onopen = () => {
    ws.send(JSON.stringify({ type: 'open', csrf: state.csrf, node, inside: !!inside, password, cols: x.cols, rows: x.rows }));
    password = '';
  };
  ws.onmessage = (ev) => {
    if (typeof ev.data !== 'string') { x.write(new Uint8Array(ev.data)); return; }
    let m = {};
    try { m = JSON.parse(ev.data); } catch (_) { return; }
    if (m.type === 'ready') {
      tab.status = 'open';
      x.write(`\x1b[2mConnected as ${m.user}@${m.host}${m.where || ''}.\x1b[0m\r\n`);
      renderTerminalPage();
    } else if (m.type === 'error') {
      tab.status = 'closed';
      tab.reason = m.text;
      x.write(`\r\n\x1b[31m${m.text}\x1b[0m\r\n`);
      if (m.code === 'bad_password') { toast(m.text, 'bad'); }
      renderTerminalPage();
    } else if (m.type === 'closing' || m.type === 'note') {
      x.write(`\r\n\x1b[33m${m.reason || m.text}\x1b[0m\r\n`);
    }
  };
  ws.onclose = () => {
    if (tab.status !== 'closed') {
      tab.status = 'closed';
      x.write('\r\n\x1b[2m[the session has ended. Close this tab, or pick the server again for a new one]\x1b[0m\r\n');
      renderTerminalPage();
    }
  };
  x.onData((d) => { if (ws.readyState === 1) ws.send(enc.encode(d)); });
  x.onBinary((d) => {
    if (ws.readyState !== 1) return;
    const b = new Uint8Array(d.length);
    for (let i = 0; i < d.length; i += 1) b[i] = d.charCodeAt(i) & 255;
    ws.send(b);
  });
  x.onResize(({ cols, rows }) => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'resize', cols, rows })); });
}

function closeTab(id) {
  const i = tm.tabs.findIndex((t) => t.id === id);
  if (i < 0) return;
  const t = tm.tabs[i];
  try { if (t.ws && t.ws.readyState <= 1) t.ws.close(); } catch (_) { /* gone */ }
  try { t.xterm.dispose(); } catch (_) { /* gone */ }
  t.el.remove();
  tm.tabs.splice(i, 1);
  if (tm.active === id) tm.active = tm.tabs.length ? tm.tabs[tm.tabs.length - 1].id : null;
  renderTerminalPage();
}

/* ----------------------------------------------------------------- logs -- */

function renderLogsPage() {
  const root = $('#logs-root');
  if (!root) return;
  if (!tm.sources) { root.innerHTML = '<div class="skeleton" style="height:240px"></div>'; return; }
  let screen = $('#logs-screen');
  if (!screen) {
    root.innerHTML = '<div class="logs__pick" id="logs-pick"></div><div class="logs__bar" id="logs-bar"></div><div class="term__screens"><div class="term__screen term__screen--logs" id="logs-screen"></div></div>';
    screen = $('#logs-screen');
  }
  const groups = new Map();
  (tm.sources.sources || []).forEach((s) => {
    if (!groups.has(s.node)) groups.set(s.node, []);
    groups.get(s.node).push(s);
  });
  const cur = tm.log;
  $('#logs-pick').innerHTML = [...groups.entries()].map(([node, list]) => `
    <div class="logs__group"><span class="logs__node">${node === 'control-plane' ? 'Control plane' : esc(node)}</span>
      ${list.map((s) => `<button type="button" class="logs__src${cur && cur.node === node && cur.source === s.id ? ' is-on' : ''}" data-log-node="${esc(node)}" data-log-src="${esc(s.id)}">${esc(s.label)}</button>`).join('')}</div>`).join('');
  $('#logs-bar').innerHTML = cur ? `
    <span class="logs__title"><i class="term__dot is-${esc(cur.status)}"></i>${esc(cur.node === 'control-plane' ? 'Control plane' : cur.node)} · ${esc(cur.label)}${cur.paused ? ` <span class="chip chip--sm chip--warn">paused${cur.held ? `, ${cur.held} new` : ''}</span>` : ''}</span>
    <span class="logs__actions">
      <button type="button" class="btn btn--ghost btn--sm" data-log-pause>${cur.paused ? 'Resume' : 'Pause'}</button>
      <button type="button" class="btn btn--ghost btn--sm" data-log-clear>Clear</button>
      ${cur.status === 'closed' ? '<button type="button" class="btn btn--secondary btn--sm" data-log-again>Follow again</button>' : '<button type="button" class="btn btn--ghost btn--sm" data-log-stop>Stop</button>'}
    </span>` : '<span class="hint">Pick a log above. It shows the last 300 lines, then follows as they are written.</span>';
  if (cur) setTimeout(() => { try { cur.fit.fit(); } catch (_) { /* hidden */ } }, 0);
}

/* Follow one log on a screen: the Logs page and the architecture's side
   panel use the same. `changed` is told when there is something to redraw. */
function startLog(screen, s, changed) {
  screen.innerHTML = '';
  screen.hidden = false;
  const { x, fit } = newXterm(true);
  x.open(screen);
  try { fit.fit(); } catch (_) { /* first paint */ }
  const log = { node: s.node, source: s.id, label: s.label, xterm: x, fit, ws: null, paused: false, held: 0, buf: [], status: 'connecting', ended: false };
  const ws = new WebSocket(wsURL('/api/ws/logs'));
  ws.binaryType = 'arraybuffer';
  log.ws = ws;
  ws.onopen = () => {
    ws.send(JSON.stringify({ type: 'open', csrf: state.csrf, node: log.node, source: log.source }));
    log.status = 'open';
    if (!log.ended) changed();
  };
  ws.onmessage = (ev) => {
    if (log.ended) return;
    if (typeof ev.data !== 'string') {
      const chunk = new Uint8Array(ev.data);
      if (log.paused) { log.buf.push(chunk); log.held += 1; if (log.held % 20 === 1) changed(); return; }
      x.write(chunk);
      return;
    }
    let m = {};
    try { m = JSON.parse(ev.data); } catch (_) { return; }
    if (m.type === 'error') x.write(`\x1b[31m${m.text}\x1b[0m\r\n`);
  };
  ws.onclose = () => {
    if (log.ended) return;
    log.status = 'closed';
    x.write('\r\n\x1b[2m[stopped following]\x1b[0m\r\n');
    changed();
  };
  return log;
}

/* Close it for good: nothing it still sends is shown. */
function endLog(l) {
  l.ended = true;
  try { if (l.ws && l.ws.readyState <= 1) l.ws.close(); } catch (_) { /* gone */ }
  l.status = 'closed';
}

function pauseLog(l) {
  l.paused = !l.paused;
  if (!l.paused) { l.buf.forEach((c) => l.xterm.write(c)); l.buf = []; l.held = 0; }
}

function followLog(node, source) {
  const s = ((tm.sources && tm.sources.sources) || []).find((x) => x.node === node && x.id === source);
  if (!s) return;
  if (tm.log) endLog(tm.log);
  tm.log = startLog($('#logs-screen'), s, renderLogsPage);
  renderLogsPage();
}

function stopLog() {
  const l = tm.log;
  if (!l) return;
  try { if (l.ws && l.ws.readyState <= 1) l.ws.close(); } catch (_) { /* gone */ }
  l.status = 'closed';
}

/* --------------------------------------------------------------- wiring -- */

async function enterPage(name) {
  if (name !== 'terminal' && name !== 'logs') return;
  if (!tm.sources || !tm.started) { tm.started = true; await loadSources(); }
  const p = hashParams();
  if (name === 'terminal') {
    const inside = p.in === 'container';
    if (p.node && !tm.tabs.some((t) => t.node === p.node && !!t.inside === inside && t.status !== 'closed')) tm.opening = { node: p.node, inside };
    renderTerminalPage();
  } else {
    renderLogsPage();
    if (p.node && p.source && !((tm.sources.sources || []).some((x) => x.node === p.node && x.id === p.source))) await loadSources();
    if (p.node && p.source && !(tm.log && tm.log.node === p.node && tm.log.source === p.source && tm.log.status !== 'closed')) followLog(p.node, p.source);
  }
}

document.addEventListener('ha:page', (ev) => { enterPage(ev.detail); });

document.addEventListener('click', (ev) => {
  const hit = (sel) => ev.target.closest(sel);
  let b;
  if ((b = hit('[data-term-close]'))) { ev.stopPropagation(); closeTab(b.getAttribute('data-term-close')); return; }
  if ((b = hit('[data-term-tab]'))) { tm.active = b.getAttribute('data-term-tab'); renderTerminalPage(); return; }
  if ((b = hit('[data-term-new]'))) { tm.opening = { node: b.getAttribute('data-term-new'), inside: b.hasAttribute('data-term-inside') }; renderTerminalPage(); return; }
  if (hit('[data-term-cancel]')) { tm.opening = null; renderTerminalPage(); return; }
  if ((b = hit('[data-log-src]'))) { followLog(b.getAttribute('data-log-node'), b.getAttribute('data-log-src')); return; }
  if (hit('[data-log-stop]')) { stopLog(); renderLogsPage(); return; }
  if (hit('[data-log-again]') && tm.log) { followLog(tm.log.node, tm.log.source); return; }
  if (hit('[data-log-clear]') && tm.log) { tm.log.xterm.clear(); return; }
  if (hit('[data-log-pause]') && tm.log) {
    pauseLog(tm.log);
    renderLogsPage();
  }
});

document.addEventListener('submit', (ev) => {
  if (ev.target.id !== 'term-auth') return;
  ev.preventDefault();
  const f = ev.target;
  const input = f.querySelector('[name="password"]');
  const pw = input.value;
  input.value = '';
  if (!pw || !tm.opening) return;
  openTerminal(tm.opening.node, pw, tm.opening.inside);
});

window.addEventListener('resize', () => {
  const act = tm.tabs.find((t) => t.id === tm.active);
  if (act && !act.el.hidden) { try { act.fit.fit(); } catch (_) { /* hidden */ } }
  [tm.log, typeof dlog !== 'undefined' && dlog.log].filter(Boolean).forEach((l) => {
    try { l.fit.fit(); } catch (_) { /* hidden */ }
  });
});
