/* ==========================================================================
   HA Control — the architecture tree

   The control plane wraps everything; PgDog sits on top of the
   databases; each database is a node you can open, edit or add to.
   The wires are drawn over the cards in SVG, from the cards' real
   positions, so the tree reflows with the window and stays a tree.

   Same rule as app.js: every value comes from the server and is escaped
   before it reaches the DOM. Connection details hold addresses and
   login names - never a password. A password typed into a form here is
   sent once and the field is cleared.
   ========================================================================== */
'use strict';

const arch = {
  data: null,
  nodes: null,          // /api/nodes, for the editor
  compact: false,
  paused: false,
  drawer: null,         // { kind, name, tab }
  add: null,            // the add-a-node flow
  pool: null,           // the PgDog flow
  job: null,
  jobTimer: null,
  discovered: {},       // node name -> discovery result
  seq: 0,
};

const REDUCED_MOTION = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const NET_LABEL = { lan: 'LAN', tailnet: 'Tailnet', public: 'Public', auto: 'Automatic' };
const RUNTIME_LABEL = { host: 'Bare metal', container: 'Docker container', swarm: 'Swarm service' };
const RUNTIME_DESC = {
  host: 'PostgreSQL installed on the server itself (or a VM), Debian layout.',
  container: 'A plain Docker container (docker run or Compose), named below.',
  swarm: 'A Docker Swarm service, named below.',
};

function runtimeChip(n) {
  if (n.runtime === 'host' || !n.runtime) return '<span class="chip chip--sm" title="runs on the host">Bare metal</span>';
  const label = n.runtime === 'swarm' ? 'Swarm' : 'Docker';
  return `<span class="chip chip--sm chip--docker" title="${esc(RUNTIME_LABEL[n.runtime])}">${label}${n.container ? ` · ${esc(n.container)}` : ''}</span>`;
}

function runtimeCards(name, current, disabled) {
  return `<div class="netcards" role="radiogroup" aria-label="How PostgreSQL runs">
    ${['host', 'container', 'swarm'].map((k) => `
      <label class="netcard${current === k ? ' is-on' : ''}${disabled ? ' is-off' : ''}">
        <input type="radio" name="${esc(name)}" value="${k}" ${current === k ? 'checked' : ''} ${disabled ? 'disabled' : ''}>
        <span class="netcard__title">${esc(RUNTIME_LABEL[k])}</span>
        <span class="netcard__desc">${esc(RUNTIME_DESC[k])}</span>
      </label>`).join('')}
  </div>`;
}

const NET_DESC = {
  lan: 'A private network the servers share. Fastest, and nothing leaves it.',
  tailnet: 'The Tailscale network. Encrypted between the servers, wherever they are.',
  public: 'The servers meet over their public addresses. TLS and pg_hba still guard every connection.',
};

function jpost(path, payload) {
  return api(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload || {}),
  });
}

function shortVersion(v) {
  if (!v) return null;
  return String(v).split(/\s/)[0];
}

/* ------------------------------------------------------------- loading -- */

/* quiet: a refresh nobody asked for, which leaves a form in the drawer alone. */
async function loadTopology(force, quiet) {
  try {
    arch.data = await api(`/api/topology${force ? '?refresh=1' : ''}`);
  } catch (err) {
    $$('[data-arch-mount]').forEach((m) => {
      m.innerHTML = `<p class="hint">${esc(err.message)}</p>`;
    });
    return;
  }
  renderArch();
  if (arch.drawer && !(quiet && $('#arch-drawer form, #arch-drawer input'))) redrawKept();
  if (!quiet) pollTraffic();
}

/* ---------------------------------------------------------------- tree -- */

function renderArch() {
  const d = arch.data;
  if (!d) return;
  $$('[data-arch-mount]').forEach((mount) => {
    const compact = mount.dataset.archMount === 'compact' || arch.compact;
    mount.innerHTML = archHTML(d, { compact, prefix: `a${(arch.seq += 1)}` });
    const root = mount.querySelector('.arch');
    root.dataset.prefix = `a${arch.seq}`;
    drawWires(root);
    if (!mount._observer && window.ResizeObserver) {
      let frame = 0;
      mount._observer = new ResizeObserver(() => {
        cancelAnimationFrame(frame);
        frame = requestAnimationFrame(() => {
          const r = mount.querySelector('.arch');
          if (r) drawWires(r);
        });
      });
      mount._observer.observe(mount);
    }
  });
  const pause = $('#arch-pause');
  if (pause) pause.textContent = arch.paused ? 'Play flow' : 'Pause flow';
  const mode = $('#arch-mode');
  if (mode) mode.textContent = arch.compact ? 'Detailed' : 'Compact';
}

function cpChips(cp, mesh) {
  const chip = (cls, text, title) => `<span class="chip ${cls}"${title ? ` title="${esc(title)}"` : ''}><i class="chip__dot"></i>${esc(text)}</span>`;
  return [
    chip(cp.fencing ? 'chip--ok' : 'chip--bad', cp.fencing ? 'fencing ready' : 'fencing unavailable',
      'the control plane must be able to stop the primary over SSH before it promotes another'),
    chip(cp.auto_failover ? 'chip--info' : '', cp.auto_failover ? 'auto failover on' : 'auto failover off'),
    chip(cp.sslmode === 'verify-full' ? 'chip--ok' : 'chip--warn', `TLS ${cp.sslmode}`),
    mesh.configured ? chip('chip--info', mesh.complete ? 'tailnet' : 'tailnet (partial)') : '',
    cp.read_only ? chip('chip--warn', 'read-only') : '',
  ].join('');
}

function netChip(net) {
  const cls = net === 'tailnet' ? 'chip--info' : (net === 'public' ? 'chip--warn' : '');
  return `<span class="chip chip--sm ${cls}">${esc(NET_LABEL[net] || net)}</span>`;
}

function nodeCard(n, compact) {
  const down = n.reachable === false;
  const cls = n.role === 'fenced' ? 'fenced' : (down ? 'down' : (n.is_primary ? 'primary' : (n.role === 'read-only' ? 'readonly' : 'replica')));
  const role = n.role === 'fenced' ? 'fenced' : (down ? 'unreachable' : (n.is_primary ? 'primary' : n.role));
  const ver = shortVersion(n.version);
  const lag = !n.is_primary && typeof n.lag_bytes === 'number'
    ? `<span class="anode__lag">lag ${esc(bytes(n.lag_bytes))}${typeof n.lag_seconds === 'number' ? ` · ${esc(n.lag_seconds.toFixed(1))}s` : ''}</span>` : '';
  const dbs = (n.app_databases || []).slice(0, 4).map((x) => `<span class="anode__db">${esc(x)}</span>`).join('');
  const more = (n.app_databases || []).length > 4 ? `<span class="anode__db">+${(n.app_databases.length - 4)}</span>` : '';
  return `
    <button type="button" class="anode anode--${cls}" data-arch-id="node:${esc(n.name)}" data-arch-open="node" data-name="${esc(n.name)}"
            aria-label="${esc(n.name)}, ${esc(role)}${ver ? `, PostgreSQL ${esc(ver)}` : ''}">
      <span class="anode__head">
        <span class="anode__name">${esc(n.name)}</span>
        <span class="anode__role">${esc(role)}</span>
      </span>
      <span class="anode__ver">
        <svg viewBox="0 0 16 16" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.4"><ellipse cx="8" cy="3.5" rx="5.5" ry="2"/><path d="M2.5 3.5v9c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2v-9"/><path d="M2.5 8c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2"/></svg>
        PostgreSQL <b>${esc(ver || '—')}</b>
      </span>
      <span class="anode__addr">${esc(n.host)}<span>:${esc(n.port)}</span></span>
      ${compact ? '' : `
      <span class="anode__tags">${runtimeChip(n)}${netChip(n.network)}${n.tailnet && n.tailnet.ip ? `<span class="chip chip--sm chip--info" title="tailnet address">${esc(n.tailnet.ip)}</span>` : ''}</span>
      ${dbs ? `<span class="anode__dbs">${dbs}${more}</span>` : ''}
      ${(n.features || []).length ? `<span class="anode__feat">${(n.features || []).map(esc).join(' · ')}</span>` : ''}`}
      ${lag}
      ${arch.data && arch.data.pooler ? `<span class="anode__flow" data-flow="node:${esc(n.name)}">${esc(nodeFlowText(n.name))}</span>` : ''}
    </button>`;
}

function poolerCard(p, routing, compact) {
  const f = poolerFlow(routing);
  return `
    <button type="button" class="apool${p.reachable ? '' : ' apool--down'}" data-arch-id="pooler" data-arch-open="pooler"
            aria-label="PgDog at ${esc(p.host)}:${esc(p.port)}, ${p.reachable ? 'answering' : 'not answering'}">
      <span class="apool__icon" aria-hidden="true">
        <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 6h14M3 10h14M3 14h14"/><circle cx="6" cy="6" r="1.2" fill="currentColor"/><circle cx="11" cy="10" r="1.2" fill="currentColor"/><circle cx="8" cy="14" r="1.2" fill="currentColor"/></svg>
      </span>
      <span class="apool__main">
        <span class="apool__name">PgDog <span class="apool__state">${p.reachable ? 'routing' : 'not answering'}</span></span>
        <span class="apool__addr">${esc(p.host)}<span>:${esc(p.port)}</span></span>
      </span>
      ${compact ? '' : `
      <span class="apool__route">
        <span><i class="key key--write"></i><span data-flow="writes">${esc(f.writes)}</span></span>
        <span><i class="key key--read"></i><span data-flow="reads">${esc(f.reads)}</span></span>
      </span>`}
      <span class="apool__warn" data-flow="warn"${f.warn ? '' : ' hidden'}>${esc(f.warn)}</span>
    </button>`;
}

function poolerPlaceholder(readOnly) {
  return `
    <div class="apool apool--empty" data-arch-id="pooler">
      <span class="apool__main">
        <span class="apool__name">No pooler yet</span>
        <span class="apool__hint">Applications connect straight to the primary. PgDog pools connections and sends reads to the replicas.</span>
      </span>
      ${readOnly ? '' : `
      <span class="apool__actions">
        <button type="button" class="btn btn--secondary btn--sm" data-arch-pool="connect">Connect an existing PgDog</button>
        <button type="button" class="btn btn--primary btn--sm" data-arch-pool="install">Install PgDog</button>
      </span>`}
    </div>`;
}

function copyCard(c) {
  return `
    <button type="button" class="anode anode--copy" data-arch-id="copy:${esc(c.name)}" data-arch-open="copy" data-name="${esc(c.name)}">
      <span class="anode__head"><span class="anode__name">${esc(c.name)}</span><span class="anode__role">read copy</span></span>
      <span class="anode__addr">${esc(c.host)}<span>:${esc(c.port)}</span></span>
      <span class="anode__dbs">${(c.databases || []).map((x) => `<span class="anode__db">${esc(x)}</span>`).join('')}</span>
    </button>`;
}

function archHTML(d, opts) {
  const cp = d.control_plane || {};
  const ro = cp.read_only || !d.editable;
  const nodes = (d.nodes || []).map((n) => nodeCard(n, opts.compact)).join('');
  const add = ro ? '' : `
    <button type="button" class="anode anode--add" data-arch-add="1" aria-label="Add a node">
      <span class="anode__plus" aria-hidden="true">+</span>
      <span>Add a node</span>
      <span class="anode__hint">Read its addresses over SSH</span>
    </button>`;
  const copies = (d.copies || []).map(copyCard).join('');
  return `
    <div class="arch${opts.compact ? ' arch--compact' : ''}${arch.paused || REDUCED_MOTION ? ' arch--still' : ''}">
      <div class="arch__frame">
        <button type="button" class="arch__cp" data-arch-open="cp">
          <span class="arch__cplabel">Control plane</span>
          <span class="arch__cpname">${esc(cp.name || 'HA Control')}${cp.revision ? ` <span class="arch__rev">${esc(String(cp.revision).slice(0, 7))}</span>` : ''}</span>
          <span class="arch__cpchips">${cpChips(cp, d.mesh || {})}</span>
        </button>
        <div class="arch__body">
          <div class="arch__tier"><div class="aapps" data-arch-id="apps">
            <svg viewBox="0 0 16 16" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="2" y="3" width="12" height="9" rx="1.5"/><path d="M5.5 14h5"/></svg>
            Applications</div></div>
          <div class="arch__tier arch__tier--pool">${d.pooler ? poolerCard(d.pooler, d.routing || {}, opts.compact) : poolerPlaceholder(ro)}</div>
          <div class="arch__tier arch__tier--db">${nodes}${add}</div>
          ${copies ? `<div class="arch__tier arch__tier--copies"><span class="arch__tierlabel">Read copies</span>${copies}</div>` : ''}
        </div>
        <svg class="arch__wires" aria-hidden="true"></svg>
      </div>
      ${opts.compact ? '' : legend()}
    </div>`;
}

function legend() {
  return `
    <div class="arch__legend">
      <span><i class="key key--write"></i>Writes</span>
      <span><i class="key key--read"></i>Reads</span>
      <span><i class="key key--repl"></i>Streaming replication</span>
      <span><i class="key key--logical"></i>Logical (read copy)</span>
      <span><i class="key key--down"></i>Not reachable</span>
      <span class="arch__legendnote">Dots are real transactions: more and faster means busier, none means nothing is moving</span>
    </div>`;
}

/* --------------------------------------------------------------- wires -- */

const SVGNS = 'http://www.w3.org/2000/svg';

function drawWires(root) {
  const svg = root.querySelector('.arch__wires');
  const frame = root.querySelector('.arch__frame');
  const d = arch.data;
  if (!svg || !frame || !d) return;
  const box = frame.getBoundingClientRect();
  svg.setAttribute('width', box.width);
  svg.setAttribute('height', box.height);
  svg.setAttribute('viewBox', `0 0 ${box.width} ${box.height}`);
  const prefix = root.dataset.prefix || 'a';
  const el = (id) => root.querySelector(`[data-arch-id="${CSS.escape(id)}"]`);
  const rect = (e) => {
    const r = e.getBoundingClientRect();
    return { x: r.left - box.left, y: r.top - box.top, w: r.width, h: r.height,
      cx: r.left - box.left + r.width / 2 };
  };
  const nodeById = {};
  (d.nodes || []).forEach((n) => { nodeById[n.name] = n; });
  const still = arch.paused || REDUCED_MOTION;
  const poolUp = d.pooler ? d.pooler.reachable : false;
  let html = `<defs>
    <marker id="${prefix}-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 8 4 0 8z" fill="currentColor"/></marker></defs>`;
  let i = 0;
  const links = flowLinks(d);
  const live = trafficOn() ? flow.data : null;
  // Replication moves when the primary writes; by the 8 KiB page.
  const wal = live && live.wal_bps > 0 ? live.wal_bps / 8192 : 0;

  const wire = (path, kind, opts) => {
    i += 1;
    const id = `${prefix}-w${i}`;
    const down = opts && opts.down;
    const quiet = opts && opts.quiet;
    const rel = (opts && opts.rel) || '';
    let dots = '';
    if (!still && !down && !quiet) {
      // moving: [what, per second] pairs, all measured (see traffic.js).
      ((opts && opts.moving) || []).forEach(([what, perSecond], n) => {
        const spec = flowSpec(perSecond);
        if (!spec) return;
        for (let k = 0; k < spec.count; k += 1) {
          const at = -((k + n * 0.5) * spec.dur) / spec.count;
          dots += `<circle class="dot dot--${what}" r="${what === 'repl' || what === 'logical' ? 2.6 : 3.4}"><animateMotion dur="${spec.dur}s" begin="${at.toFixed(2)}s" repeatCount="indefinite" rotate="auto"><mpath href="#${id}"/></animateMotion></circle>`;
        }
      });
    }
    html += `<path id="${id}" class="wire wire--${kind}${down ? ' wire--down' : ''}${quiet ? ' wire--quiet' : ''}" data-rel="${esc(rel)}" d="${path}" marker-end="url(#${prefix}-arrow)"/>${dots}`;
  };
  const vcurve = (a, b, fromX) => {
    const x1 = fromX === undefined ? a.cx : fromX; const y1 = a.y + a.h; const x2 = b.cx; const y2 = b.y - 2;
    const my = (y1 + y2) / 2;
    return `M${x1.toFixed(1)} ${y1.toFixed(1)} C${x1.toFixed(1)} ${my.toFixed(1)} ${x2.toFixed(1)} ${my.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`;
  };

  const apps = el('apps');
  const pool = el('pooler');
  if (apps && pool && d.pooler) {
    wire(vcurve(rect(apps), rect(pool)), 'mixed', { quiet: !poolUp, rel: 'pooler', moving: live ? [['read', live.totals.reads], ['write', live.totals.writes]] : [] });
  } else if (apps) {
    const primary = (d.nodes || []).find((n) => n.is_primary);
    const pe = primary && el(`node:${primary.name}`);
    if (pe) {
      // No pooler: draw the apps' straight line past the placeholder.
      const a = rect(apps); const b = rect(pe);
      const p = pool ? rect(pool) : null;
      const x1 = a.cx; const y1 = a.y + a.h; const y2 = b.y - 2;
      const side = p ? Math.min(p.x - 14, b.cx) : b.cx;
      const path = p
        ? `M${x1} ${y1} C${x1} ${y1 + 20} ${side} ${y1 + 10} ${side} ${p.y + p.h / 2} S${b.cx} ${y2 - 30} ${b.cx} ${y2}`
        : vcurve(a, b);
      wire(path, 'direct', { rel: `node:${primary.name}` });
    }
  }
  // Fan the wires out along the bottom of their source, in the order
  // of their targets, so they do not all leave from one point.
  const fan = (srcId, kind, targetOf) => {
    const src = el(srcId);
    const list = links.filter((lk) => kind(lk)).map((lk) => {
      const t = el(targetOf(lk));
      return t ? { lk, x: rect(t).cx } : null;
    }).filter(Boolean).sort((p, q) => p.x - q.x);
    const out = new Map();
    if (!src) return out;
    const r = rect(src);
    const span = Math.min(r.w * 0.6, 40 * Math.max(0, list.length - 1));
    list.forEach((it, idx) => {
      out.set(it.lk, list.length < 2 ? r.cx : r.cx - span / 2 + (span * idx) / (list.length - 1));
    });
    return out;
  };
  const poolFan = fan('pooler', (lk) => lk.from === 'pooler', (lk) => `node:${lk.to}`);
  links.forEach((lk) => {
    if (lk.from === 'pooler') {
      const t = el(`node:${lk.to}`);
      if (!pool || !t) return;
      const n = nodeById[lk.to] || {};
      wire(vcurve(rect(pool), rect(t), poolFan.get(lk)), lk.kind, { down: n.reachable === false, quiet: !poolUp, rel: `node:${lk.to} pooler`,
        moving: [['read', (flowServer(lk.to) || {}).reads], ['write', (flowServer(lk.to) || {}).writes]] });
    } else if (lk.kind === 'replication') {
      const a = el(`node:${lk.from}`); const b = el(`node:${lk.to}`);
      if (!a || !b) return;
      const ra = rect(a); const rb = rect(b);
      const n = nodeById[lk.to] || {};
      if (Math.abs(ra.y - rb.y) < 8) {
        // Same row: an arc under the cards.
        const y = Math.max(ra.y + ra.h, rb.y + rb.h);
        const dip = Math.min(46, 18 + Math.abs(rb.cx - ra.cx) * 0.06);
        const sibs = links.filter((x) => x.kind === 'replication' && x.from === lk.from);
        const idx = sibs.indexOf(lk);
        const x1 = ra.cx + (rb.cx > ra.cx ? 1 : -1) * (12 + idx * 14); const x2 = rb.cx + (rb.cx > ra.cx ? -12 : 12);
        wire(`M${x1.toFixed(1)} ${(ra.y + ra.h).toFixed(1)} C${x1.toFixed(1)} ${(y + dip).toFixed(1)} ${x2.toFixed(1)} ${(y + dip).toFixed(1)} ${x2.toFixed(1)} ${(rb.y + rb.h + 2).toFixed(1)}`,
          'repl', { down: n.reachable === false, moving: [['repl', wal]], rel: `node:${lk.from} node:${lk.to}` });
      } else {
        wire(vcurve(ra, rb), 'repl', { down: n.reachable === false, moving: [['repl', wal]], rel: `node:${lk.from} node:${lk.to}` });
      }
    } else if (lk.kind === 'logical') {
      const a = el(`node:${lk.from}`); const b = el(`copy:${lk.to}`);
      if (!a || !b) return;
      wire(vcurve(rect(a), rect(b)), 'logical', { moving: [['logical', wal]], rel: `node:${lk.from} copy:${lk.to}` });
    }
  });
  // Unchanged wires keep their dots where they are.
  if (root._wires === html) return;
  root._wires = html;
  svg.innerHTML = html;
}

function focusWires(root, id) {
  if (!root) return;
  root.classList.toggle('arch--focus', !!id);
  root.querySelectorAll('.wire').forEach((w) => {
    const rel = (w.getAttribute('data-rel') || '').split(' ');
    w.classList.toggle('is-focus', !!id && rel.includes(id));
  });
}

/* -------------------------------------------------------------- drawer -- */

function openDrawer(kind, name, tab) {
  arch.drawer = { kind, name: name || null, tab: tab || null };
  renderDrawer();
  const dr = $('#arch-drawer');
  dr.hidden = false;
  $('#arch-scrim').hidden = false;
  requestAnimationFrame(() => dr.classList.add('is-open'));
  const close = dr.querySelector('.drawer__close');
  if (close) close.focus();
}

function closeDrawer() {
  const dr = $('#arch-drawer');
  if (!dr) return;
  dr.classList.remove('is-open');
  stopDrawerLog();
  $('#arch-scrim').hidden = true;
  arch.drawer = null;
  arch.pwOpen = undefined;
  arch.naming = undefined;
  arch.drawn = null;
  if (typeof dbpwForget === 'function') dbpwForget();
  if (arch.add) arch.add.password = null;
  arch.add = null;
  arch.pool = null;
  // A typed password never outlives the drawer.
  dr.querySelectorAll('input[type="password"]').forEach((x) => { x.value = ''; });
  setTimeout(() => { if (!arch.drawer) { dr.hidden = true; dr.querySelector('.drawer__body').innerHTML = ''; } }, 200);
}

function tabs(list, current) {
  return `<div class="drawer__tabs" role="tablist">${list.map(([k, label]) => `
    <button type="button" role="tab" class="drawer__tab${k === current ? ' is-active' : ''}" aria-selected="${k === current}" data-arch-tab="${esc(k)}">${esc(label)}</button>`).join('')}</div>`;
}

function renderDrawer() {
  const dr = $('#arch-drawer');
  const st = arch.drawer;
  if (!dr || !st) return;
  const d = arch.data || {};
  const ro = !!((d.control_plane || {}).read_only) || !d.editable;
  let crumbs = '';
  let title = '';
  let tabbar = '';
  let body = '';

  if (st.kind === 'node') {
    const n = (d.nodes || []).find((x) => x.name === st.name);
    if (!n) { closeDrawer(); return; }
    const list = [['connection', 'Connection'], ['logs', 'Logs']];
    if (n.tailnet) list.push(['tailnet', 'Tailnet']);
    if (!ro) list.push(['edit', 'Edit']);
    if (!ro && typeof commandView === 'function') list.push(['command', 'Terminal']);
    const tab = list.some(([k]) => k === st.tab) ? st.tab : 'connection';
    st.tab = tab;
    crumbs = n.is_primary ? 'Primary database' : (n.role === 'fenced' ? 'Fenced database' : 'Replica database');
    title = n.name;
    tabbar = tabs(list, tab);
    body = tab === 'tailnet' ? tailnetView(n.tailnet, st.name) : (tab === 'edit' ? nodeEditor(n) : (tab === 'command' ? commandView(n) : (tab === 'logs' ? LOG_BODY : nodeConnection(n))));
  } else if (st.kind === 'copy') {
    const c = (d.copies || []).find((x) => x.name === st.name);
    if (!c) { closeDrawer(); return; }
    crumbs = 'Read copy';
    title = c.name;
    body = `${connectionView(c.connection)}
      <p class="hint">Copies ${esc((c.databases || []).join(', '))} from ${esc(c.source)} by logical replication. Look after it on <a href="#/replication/copies" data-arch-close>Read copies</a>.</p>`;
  } else if (st.kind === 'pooler') {
    const p = d.pooler;
    if (!p) { st.kind = 'pool-setup'; renderDrawer(); return; }
    const list = [['traffic', 'Traffic'], ['logs', 'Logs'], ['connection', 'Connection']];
    if (p.tailnet) list.push(['tailnet', 'Tailnet']);
    if (!ro) list.push(['settings', 'Settings']);
    const tab = list.some(([k]) => k === st.tab) ? st.tab : 'traffic';
    st.tab = tab;
    crumbs = 'Connection pooler';
    title = `PgDog · ${p.name}`;
    tabbar = tabs(list, tab);
    body = tab === 'traffic' ? trafficView() : tab === 'logs' ? LOG_BODY : (tab === 'tailnet' ? tailnetView(p.tailnet) : (tab === 'settings' ? poolerSettings(p) : poolerConnection(p)));
  } else if (st.kind === 'pool-setup') {
    crumbs = 'Connection pooler';
    title = 'Add PgDog';
    body = poolSetupView();
  } else if (st.kind === 'cp') {
    crumbs = 'Control plane';
    title = (d.control_plane || {}).name || 'HA Control';
    body = cpView(d);
  } else if (st.kind === 'add') {
    crumbs = theCluster().name || 'New cluster';
    title = 'Add a node';
    body = addView();
  }

  dr.querySelector('.drawer__crumbs').textContent = crumbs;
  dr.querySelector('.drawer__title').textContent = title;
  dr.querySelector('.drawer__tabbar').innerHTML = tabbar;
  const logs = body === LOG_BODY;
  dr.classList.toggle('drawer--wide', logs);
  // An open log stays as it is while the rest is read again.
  const same = logs && dlog.key === drawerLogKey(st) && $('#arch-log-screen');
  if (!logs) stopDrawerLog();
  if (!same) dr.querySelector('.drawer__body').innerHTML = body;
  // The next step starts at its top, not where the last one was scrolled to.
  const step = `${st.kind}:${st.name || ''}:${(arch.add || {}).step || ''}`;
  if (arch.drawn !== step) { arch.drawn = step; dr.scrollTop = 0; dr.querySelector('.drawer__body').scrollTop = 0; }
  if (logs) mountDrawerLog(st);
}

const LOG_BODY = '<div id="arch-log-bar"></div><div class="term__screen term__screen--drawer" id="arch-log-screen" hidden></div>';

function copyBtn(text, label) {
  return `<button type="button" class="btn btn--ghost btn--xs" data-arch-copy="${esc(text)}" aria-label="Copy ${esc(label || text)}">Copy</button>`;
}

function kindChip(kind) {
  if (!kind) return '';
  const cls = kind === 'tailnet' ? 'chip--info' : (kind === 'public' ? 'chip--warn' : '');
  return `<span class="chip chip--sm ${cls}">${esc(NET_LABEL[kind] || kind)}</span>`;
}

function connectionView(c) {
  if (!c) return '<p class="hint">No connection details.</p>';
  const eps = (c.endpoints || []).map((e) => `
    <div class="dl__row">
      <span class="dl__k">${esc(e.label)}</span>
      <span class="dl__v"><code>${esc(e.host)}</code>${kindChip(e.kind)}${copyBtn(e.host, e.label)}</span>
    </div>`).join('');
  return `
    <div class="dl">
      ${eps}
      <div class="dl__row"><span class="dl__k">Port</span><span class="dl__v"><code>${esc(c.port)}</code></span></div>
      <div class="dl__row"><span class="dl__k">TLS</span><span class="dl__v"><code>sslmode=${esc(c.sslmode)}</code>${c.tls_required ? '<span class="chip chip--sm chip--ok">required</span>' : ''}</span></div>
      ${c.ca_file ? `<div class="dl__row"><span class="dl__k">CA certificate</span><span class="dl__v"><a class="link" href="/api/tls/ca.crt" download="${esc(c.ca_file)}">${esc(c.ca_file)}</a></span></div>` : ''}
      ${c.login ? `<div class="dl__row"><span class="dl__k">Login</span><span class="dl__v"><code>${esc(c.login)}</code></span></div>` : ''}
    </div>
    <p class="micro">Connection string</p>
    <div class="uri"><code>${esc(c.uri)}</code>${copyBtn(c.uri, 'connection string')}</div>
    <p class="hint">Passwords are never shown here${c.ca_file ? '. Keep the CA file next to your app for verify-full' : ''}.</p>
    ${c.note ? `<p class="hint">${esc(c.note)}</p>` : ''}`;
}

/* The password the control plane signs in with. Open by default when
   none is saved, or when the last error says the password is the problem. */
function nodePassword(n) {
  const c = n.connection || {};
  if (!c.login || typeof dbPasswordForm !== 'function') return '';
  const d = arch.data || {};
  const ro = !!((d.control_plane || {}).read_only) || !d.editable;
  const pwProblem = /password|authentication failed/i.test(n.error || '');
  const key = `node:${n.name}`;
  const open = arch.pwOpen === n.name || ((!c.login_saved || pwProblem) && arch.pwOpen !== false);
  const state = c.login_saved
    ? (pwProblem ? '<span class="chip chip--bad chip--sm">saved, but refused</span>' : '<span class="chip chip--ok chip--sm">saved</span>')
    : '<span class="chip chip--warn chip--sm">not saved</span>';
  return `
    <div class="subpanel dbpw__panel">
      <div class="dbpw__head">
        <span class="micro" style="margin:0">Database sign-in</span>${state}
        ${!ro && !open ? `<button type="button" class="btn btn--ghost btn--xs" data-arch-pw="${esc(n.name)}">${c.login_saved ? 'Change' : 'Set'}</button>` : ''}
      </div>
      ${open && !ro ? `
        <p class="hint">${c.login_saved
          ? (pwProblem ? `The saved password for <code>${esc(c.login)}</code> was refused. Type the current one, or another username.` : `Change the username or password the control plane signs in with.`)
          : `The username and password the control plane signs in with. We test them on ${esc(n.name)}, then keep them for every server in this cluster.`}</p>
        ${dbPasswordForm({ key, login: c.login, signin: true, server: n.name, onSaved: 'topology' })}
        <p class="hint">Keep the username or type another; every server that used it switches. The password is never shown again.</p>` : ''}
    </div>`;
}

function nodeConnection(n) {
  const extra = `
    <div class="dl">
      <div class="dl__row"><span class="dl__k">Other servers reach it at</span><span class="dl__v"><code>${esc(n.peer)}</code>${kindChip(n.network)}</span></div>
      <div class="dl__row"><span class="dl__k">Runs as</span><span class="dl__v">${esc(RUNTIME_LABEL[n.runtime] || 'Bare metal')}${n.container ? ` <code>${esc(n.container)}</code>` : ''}</span></div>
      <div class="dl__row"><span class="dl__k">Network</span><span class="dl__v">${esc(NET_LABEL[n.network_choice] || n.network_choice)}${n.network_choice === 'auto' ? ` <span class="hint">(now ${esc(NET_LABEL[n.network])})</span>` : ''}</span></div>
      ${n.databases && n.databases.length ? `<div class="dl__row"><span class="dl__k">Databases</span><span class="dl__v">${n.databases.map((x) => `<span class="anode__db">${esc(x)}</span>`).join('')}</span></div>` : ''}
      ${n.error ? `<div class="dl__row"><span class="dl__k">Last error</span><span class="dl__v is-bad">${esc(n.error)}</span></div>` : ''}
    </div>`;
  const actions = [];
  if (!n.is_primary && (n.allowed_roles || []).includes('primary') && n.reachable !== false && n.role === 'replica') {
    actions.push(`<button type="button" class="btn btn--secondary btn--sm" data-arch-switch="${esc(n.name)}">Make it the primary…</button>`);
  }
  if (n.reachable === false || n.role === 'fenced' || n.role === 'read-only') {
    actions.push('<a class="btn btn--secondary btn--sm" href="#/replication" data-arch-close>Rejoin…</a>');
  }
  actions.push('<a class="btn btn--ghost btn--sm" href="#/servers" data-arch-close>Server health</a>');
  return `${connectionView(n.connection)}${nodePassword(n)}${extra}<div class="actions">${actions.join('')}</div>`;
}

function tailnetView(t, nodeName) {
  if (!t) return '<p class="hint">Not on the tailnet.</p>';
  const disc = nodeName && arch.discovered[nodeName] && arch.discovered[nodeName].facts.tailscale;
  return `
    <div class="dl">
      <div class="dl__row"><span class="dl__k">Tailnet address</span><span class="dl__v">${t.ip ? `<code>${esc(t.ip)}</code>${copyBtn(t.ip, 'tailnet address')}` : '<span class="hint">not joined</span>'}</span></div>
      <div class="dl__row"><span class="dl__k">Machine name</span><span class="dl__v"><code>${esc((disc && disc.hostname) || t.hostname)}</code></span></div>
      ${disc && disc.dns_name ? `<div class="dl__row"><span class="dl__k">MagicDNS</span><span class="dl__v"><code>${esc(disc.dns_name)}</code>${copyBtn(disc.dns_name, 'MagicDNS name')}</span></div>` : ''}
      ${disc && disc.tailnet ? `<div class="dl__row"><span class="dl__k">Tailnet</span><span class="dl__v">${esc(disc.tailnet)}</span></div>` : ''}
      <div class="dl__row"><span class="dl__k">State</span><span class="dl__v">${esc((disc && disc.state) || t.state)}</span></div>
      <div class="dl__row"><span class="dl__k">Tags</span><span class="dl__v">${(t.tags || []).map((x) => `<code>${esc(x)}</code>`).join(' ')}</span></div>
    </div>
    ${nodeName && !disc ? `<div class="actions"><button type="button" class="btn btn--secondary btn--sm" data-arch-discover-node="${esc(nodeName)}">Read live details from the server</button></div>` : ''}
    <p class="hint">The tailnet is set up on the <a href="#/network" data-arch-close>Network</a> page. The auth key is kept on the control plane and never shown.</p>`;
}

/* PgDog's admin login, as the control plane signs in with it. */
function poolerAdminBox(p) {
  const c = p.connection || {};
  if (typeof dbPasswordForm !== 'function') return '';
  const d = arch.data || {};
  const ro = !!((d.control_plane || {}).read_only) || !d.editable;
  const refused = /password|authentication failed/i.test(p.error || '');
  const open = arch.pwOpen === '@pgdog' || ((!c.admin_saved || refused) && arch.pwOpen !== false);
  const chip = c.admin_saved
    ? (refused ? '<span class="chip chip--bad chip--sm">saved, but refused</span>' : '<span class="chip chip--ok chip--sm">saved</span>')
    : '<span class="chip chip--warn chip--sm">not saved</span>';
  return `
    <div class="subpanel dbpw__panel">
      <div class="dbpw__head">
        <span class="micro" style="margin:0">Admin sign-in</span>${chip}
        ${!ro && !open ? '<button type="button" class="btn btn--ghost btn--xs" data-arch-pw="@pgdog">Change</button>' : ''}
      </div>
      ${open && !ro ? `
        <p class="hint">The admin username and password from PgDog's <code>pgdog.toml</code> (<code>[admin]</code>). We test them on PgDog before saving, and they are never shown again.</p>
        ${dbPasswordForm({ key: 'pool:admin', login: c.admin_user || 'pgdog_admin', signin: true, userLabel: 'Admin username', endpoint: '/api/credentials/pooler-admin', onSaved: 'topology' })}` : ''}
    </div>`;
}

function poolerConnection(p) {
  const c = p.connection || {};
  const logins = (c.logins || []).length
    ? c.logins.map((x) => `<code>${esc(x)}</code>`).join(' ')
    : '<span class="hint">none yet</span> <a class="link" href="#/credentials" data-arch-close>make one</a>';
  return `${connectionView(c)}
    <div class="dl">
      <div class="dl__row"><span class="dl__k">App logins</span><span class="dl__v">${logins}</span></div>
      <div class="dl__row"><span class="dl__k">Databases</span><span class="dl__v">${(c.databases || []).map((x) => `<span class="anode__db">${esc(x)}</span>`).join('') || '—'}</span></div>
      <div class="dl__row"><span class="dl__k">Mode</span><span class="dl__v">${esc(p.mode)}</span></div>
      <div class="dl__row"><span class="dl__k">Admin console</span><span class="dl__v"><code>${esc(c.admin_user)}@${esc(c.admin_db)}</code></span></div>
      ${p.shares_server_with ? `<div class="dl__row"><span class="dl__k">Runs beside</span><span class="dl__v">${esc(p.shares_server_with)}</span></div>` : ''}
      ${p.error ? `<div class="dl__row"><span class="dl__k">Last error</span><span class="dl__v is-bad">${esc(p.error)}</span></div>` : ''}
    </div>${poolerAdminBox(p)}`;
}

function routingView(d) {
  const r = d.routing || {};
  const row = (name) => {
    const n = (d.nodes || []).find((x) => x.name === name) || {};
    const w = (r.writes || []).includes(name);
    return `<div class="route"><span class="route__name">${esc(name)}</span>
      ${w ? '<span class="chip chip--sm chip--primary"><i class="key key--write"></i>writes</span>' : ''}
      <span class="chip chip--sm chip--ok"><i class="key key--read"></i>reads</span>
      ${n.reachable === false ? '<span class="chip chip--sm chip--bad">unreachable</span>' : ''}</div>`;
  };
  return `
    <p class="hint">${r.source === 'pgdog' ? 'As PgDog reports it right now (SHOW POOLS).' : 'What the configuration implies; PgDog did not answer.'}
      Writes go to the primary only. Reads are balanced across every healthy server, the primary included, by least active connections.</p>
    <div class="routes">${(r.reads || []).map(row).join('') || '<p class="hint">No server takes traffic.</p>'}</div>
    <p class="hint">After a switch PgDog finds the new primary on its own: every server is configured with <code>role = "auto"</code>.</p>`;
}

function poolerSettings(p) {
  return `
    <div class="subpanel">
      <p class="micro">Reconnect</p>
      <p class="hint">Sign in to PgDog's admin database again: after its address, its admin login or its TLS changed, or when it shows as not answering. Nothing changes on PgDog.</p>
      <div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-pool-reconnect>Reconnect PgDog</button></div>
    </div>
    <div class="subpanel subpanel--danger">
      <p class="micro">Disconnect</p>
      <p class="hint">Takes PgDog out of the topology. Nothing changes on its server, and apps that use it keep working; the control plane just stops watching it.</p>
      <label class="field"><span class="field__label">Type <b>${esc(p.name)}</b> to confirm</span>
        <input class="field__input" id="arch-pool-remove" autocomplete="off" spellcheck="false" placeholder="${esc(p.name)}"></label>
      <div class="actions"><button type="button" class="btn btn--danger btn--sm" id="btn-arch-pool-remove" disabled>Disconnect PgDog</button></div>
    </div>`;
}

function cpView(d) {
  const cp = d.control_plane || {};
  const m = d.mesh || {};
  return `${clusterBox()}
    <div class="dl">
      <div class="dl__row"><span class="dl__k">Revision</span><span class="dl__v"><code>${esc(cp.revision || 'unknown')}</code></span></div>
      <div class="dl__row"><span class="dl__k">TLS to the databases</span><span class="dl__v"><code>${esc(cp.sslmode)}</code></span></div>
      <div class="dl__row"><span class="dl__k">Connects from</span><span class="dl__v">${(cp.control_cidrs || []).map((x) => `<code>${esc(x)}</code>`).join(' ') || '<span class="hint">not set yet (Setup)</span>'}</span></div>
      <div class="dl__row"><span class="dl__k">Fencing</span><span class="dl__v">${cp.fencing ? 'ready' : '<span class="is-bad">unavailable</span>'}</span></div>
      <div class="dl__row"><span class="dl__k">Automatic failover</span><span class="dl__v">${cp.auto_failover ? 'on' : 'off'}</span></div>
      <div class="dl__row"><span class="dl__k">PostgreSQL major</span><span class="dl__v">${esc(cp.pg_version || 'not pinned')}</span></div>
      <div class="dl__row"><span class="dl__k">Tailnet</span><span class="dl__v">${m.configured ? (m.complete ? 'every server is on it' : 'set up, not every server has moved') : 'not used'}</span></div>
    </div>
    <p class="hint">The control plane watches every server, fences an old primary before promoting a new one, keeps PgDog's configuration in step, and holds the credentials. It never sits in the data path: applications talk to PgDog, and PgDog to the databases.</p>
    <div class="actions">
      <a class="btn btn--ghost btn--sm" href="#/replication/switch" data-arch-close>Failover settings</a>
      <a class="btn btn--ghost btn--sm" href="#/network" data-arch-close>Network</a>
      <a class="btn btn--ghost btn--sm" href="#/credentials" data-arch-close>Credentials</a>
    </div>`;
}

/* ---------------------------------------------------- the node editor -- */

function netCards(name, current, avail, addrs, recommended, reason) {
  return `<div class="netcards" role="radiogroup" aria-label="How it talks to the other servers">
    ${['lan', 'tailnet', 'public'].map((k) => {
      const ok = !avail || avail[k];
      const addr = addrs && addrs[k];
      return `
      <label class="netcard${current === k ? ' is-on' : ''}${ok ? '' : ' is-off'}">
        <input type="radio" name="${esc(name)}" value="${k}" ${current === k ? 'checked' : ''} ${ok ? '' : 'disabled'}>
        <span class="netcard__title">${esc(NET_LABEL[k])}${recommended === k ? ' <span class="chip chip--sm chip--info">suggested</span>' : ''}</span>
        <span class="netcard__addr">${addr ? `<code>${esc(addr)}</code>` : (ok ? '' : `<span class="hint">${k === 'tailnet' ? 'not on the tailnet' : 'no address found'}</span>`)}</span>
        <span class="netcard__desc">${esc(NET_DESC[k])}</span>
      </label>`;
    }).join('')}
    ${current !== undefined ? `<label class="netcard netcard--auto${current === 'auto' ? ' is-on' : ''}">
        <input type="radio" name="${esc(name)}" value="auto" ${current === 'auto' ? 'checked' : ''}>
        <span class="netcard__title">Automatic</span>
        <span class="netcard__desc">The tailnet once both ends are on it, otherwise the address above.</span>
      </label>` : ''}
  </div>${reason ? `<p class="hint">Suggested because ${esc(reason)}.</p>` : ''}`;
}

function nodeEditor(n) {
  const disc = arch.discovered[n.name];
  const sug = disc ? disc.suggested : null;
  const full = (arch.nodes && (arch.nodes.nodes || []).find((x) => x.name === n.name)) || {};
  const roles = full.allowed_roles || n.allowed_roles || [];
  const addrs = { lan: (sug && sug.addresses.lan) || (n.network === 'lan' ? n.host : null),
    tailnet: (sug && sug.addresses.tailnet) || n.mesh_ip,
    public: (sug && sug.addresses.public) || n.public_host };
  const avail = { lan: true, tailnet: !!addrs.tailnet, public: !!addrs.public };
  return `
    <form class="formgrid" id="arch-edit" data-name="${esc(n.name)}" autocomplete="off">
      <div class="actions actions--start">
        <button type="button" class="btn btn--secondary btn--sm" data-arch-discover-node="${esc(n.name)}">${disc ? 'Read the server again' : 'Read addresses from the server'}</button>
        <span class="hint">${disc ? `Read ${esc(disc.facts.hostname || n.host)}: ${esc(String(disc.facts.addresses.filter((a) => a.kind !== 'local').length))} addresses.` : 'Over SSH, read-only.'}</span>
      </div>
      <div class="field"><span class="field__label">How it talks to the other servers</span>
        ${netCards('arch-edit-net', n.network_choice, avail, addrs, sug && sug.network, sug && sug.reason)}</div>
      <div class="field"><span class="field__label">How PostgreSQL runs</span>
        ${runtimeCards('arch-edit-runtime', n.runtime || 'host')}</div>
      <div class="formgrid formgrid--two">
        <label class="field" data-runtime-only="1" ${(n.runtime || 'host') === 'host' ? 'hidden' : ''}><span class="field__label">Container or service name</span>
          <input class="field__input" name="service" value="${esc(n.container || '')}" list="arch-containers" spellcheck="false" placeholder="postgres"></label>
        ${containerList(disc && disc.facts)}
        <label class="field"><span class="field__label">Address the control plane uses</span>
          <input class="field__input" name="host" value="${esc(n.host)}" spellcheck="false"></label>
        <label class="field"><span class="field__label">Port</span>
          <input class="field__input" name="port" value="${esc(n.port)}" inputmode="numeric"></label>
        <label class="field"><span class="field__label">Public address</span>
          <input class="field__input" name="public_host" value="${esc((sug && sug.addresses.public && !n.public_host) ? sug.addresses.public : (n.public_host || ''))}" spellcheck="false" placeholder="none"></label>
        <label class="field"><span class="field__label">Tailnet address</span>
          <input class="field__input" name="mesh_ip" value="${esc(n.mesh_ip || (sug && sug.addresses.tailnet) || '')}" spellcheck="false" placeholder="100.x.y.z"></label>
        <label class="field"><span class="field__label">PostgreSQL instance name</span>
          <input class="field__input" name="pg_cluster" value="${esc(n.pg_cluster || 'main')}" spellcheck="false"></label>
        <label class="field"><span class="field__label">SSH user</span>
          <input class="field__input" name="ssh_user" value="${esc(full.ssh_user || 'root')}" spellcheck="false"></label>
        <label class="field field--wide"><span class="field__label">Databases PgDog routes to it</span>
          <input class="field__input" name="databases" value="${esc((full.databases || n.app_databases || []).join(', '))}" spellcheck="false"></label>
      </div>
      <div class="field"><span class="field__label">It may be</span>
        <div class="checkrow">
          <label class="check"><input type="checkbox" name="role_primary" ${roles.includes('primary') ? 'checked' : ''}> the primary</label>
          <label class="check"><input type="checkbox" name="role_replica" ${roles.includes('replica') ? 'checked' : ''}> a replica</label>
        </div></div>
      <div class="actions"><button type="submit" class="btn btn--primary btn--sm">Save</button></div>
    </form>
    ${n.is_primary ? '' : `
    <div class="subpanel subpanel--danger">
      <p class="micro">Remove this server</p>
      <p class="hint">It leaves the cluster and PgDog, and PostgreSQL on it is stopped. Its data stays on the server. You see every step first.</p>
      <div class="actions actions--start"><button type="button" class="btn btn--danger btn--sm" id="btn-arch-remove-plan">Remove ${esc(n.name)}…</button></div>
      <details class="pf__more"><summary>Only forget it here</summary>
      <p class="hint">For a server that was added by mistake. Nothing else changes: PostgreSQL keeps running, and its place on the primary is not freed.</p>
      <label class="field"><span class="field__label">Type <b>${esc(n.name)}</b> to confirm</span>
        <input class="field__input" id="arch-remove-confirm" data-want="${esc(n.name)}" autocomplete="off" spellcheck="false"></label>
      <div class="actions"><button type="button" class="btn btn--ghost btn--sm" id="btn-arch-remove" disabled>Forget ${esc(n.name)}</button></div></details>
    </div>`}`;
}

async function saveNode(form) {
  const f = new FormData(form);
  const name = form.dataset.name;
  const roles = [];
  if (f.get('role_primary')) roles.push('primary');
  if (f.get('role_replica')) roles.push('replica');
  const payload = {
    host: String(f.get('host') || '').trim(),
    port: Number(f.get('port')) || 5432,
    public_host: String(f.get('public_host') || '').trim(),
    mesh_ip: String(f.get('mesh_ip') || '').trim(),
    pg_cluster: String(f.get('pg_cluster') || '').trim() || 'main',
    ssh_user: String(f.get('ssh_user') || '').trim(),
    databases: String(f.get('databases') || '').split(',').map((x) => x.trim()).filter(Boolean),
    allowed_roles: roles,
    network: String(f.get('arch-edit-net') || 'auto'),
    runtime: String(f.get('arch-edit-runtime') || 'host'),
  };
  if (payload.runtime !== 'host') payload.service = String(f.get('service') || '').trim();
  const btn = form.querySelector('[type="submit"]');
  busy(btn, true);
  try {
    const r = await jpost(`/api/nodes/${encodeURIComponent(name)}`, payload);
    toast(r.changed && r.changed.length ? `${name}: ${r.changed.join(', ')} changed` : `${name}: nothing changed`, 'ok');
    await refreshAll();
  } catch (err) {
    toast(err.message, 'bad');
  } finally {
    busy(btn, false);
  }
}

async function refreshAll() {
  await Promise.all([loadTopology(true), loadArchNodes(),
    typeof loadNodes === 'function' ? loadNodes() : null,
    typeof loadStatus === 'function' ? loadStatus(true) : null]);
  if (typeof loadActivity === 'function') loadActivity();
  // The guided setup follows every change to the servers.
  if (typeof setupReloadAndScan === 'function') setupReloadAndScan();
}

async function loadArchNodes() {
  try { arch.nodes = await api('/api/nodes'); } catch (_) { arch.nodes = null; }
}

async function discoverNode(name, btn) {
  busy(btn, true);
  try {
    arch.discovered[name] = await jpost('/api/discover', { node: name });
    toast(`read ${name}`, 'ok');
    renderDrawer();
  } catch (err) {
    toast(err.message, 'bad');
    busy(btn, false);
  }
}

/* ----------------------------------------------------- adding a node -- */

/* One way in for every kind of node: a replica, a read copy, or a server
   that already runs PostgreSQL. The pages that offer one of them open this
   drawer with that answer already picked (`want`). */
const NODE_KINDS = ['replica', 'copy', 'register'];

function openAdd(want) {
  arch.add = { step: 'address', host: '', ssh_user: 'root', conn: 'shared', mode: 'service',
    want: NODE_KINDS.includes(want) ? want : null, touched: {} };
  openDrawer('add');
  const draw = () => { if (arch.drawer && arch.drawer.kind === 'add') redrawKept(); };
  if (!arch.data) loadTopology(false);
  Promise.all([loadAccess(), arch.nodes ? null : loadArchNodes()]).then(draw);
}

// What was typed survives a redraw nobody asked for. A password or a key is
// never kept in memory, so with one in the form there is no redraw at all.
function keepAddress(fn) { if ($('#arch-add-addr')) addrFields(); fn(); }

function redrawKept() {
  if (arch.drawer.kind === 'add') {
    if ($$('#arch-drawer input[type="password"], #arch-drawer input[type="file"], #arch-drawer textarea').some((x) => x.value)
      || $('#arch-cluster-name') || $('#arch-build-confirm')) return;
    keepAddress(keepForm);
  }
  renderDrawer();
}

function addView() {
  const a = arch.add;
  if (a.step === 'job' || a.step === 'access-job') return jobView();
  if (a.step === 'plan') return addPlanView();
  if (a.step === 'address') return clusterBox() + knownServers() + connectView(a);
  return clusterBox() + serverLine(a) + foundView() + addDetails();
}

const theCluster = () => (arch.data || {}).cluster || {};
const isBuilding = () => !!(state.setup && state.setup.info && !state.setup.info.configured);

/* Which cluster this is about, and its name, which can be changed here. */
function clusterBox() {
  const c = theCluster();
  const ro = !!(((arch.data || {}).control_plane || {}).read_only) || !(arch.data || {}).editable;
  const joining = arch.drawer && arch.drawer.kind === 'add';
  if (arch.naming !== undefined) {
    return `<div class="clusterbox"><label class="field clusterbox__edit"><span class="field__label">Cluster name</span>
      <input class="field__input" id="arch-cluster-name" maxlength="60" value="${esc(arch.naming)}" placeholder="${esc(c.name || 'Production')}" spellcheck="false" autocomplete="off"></label>
      <div class="actions"><button type="button" class="btn btn--primary btn--sm" data-cluster-save>Save the name</button>
        <button type="button" class="btn btn--ghost btn--sm" data-cluster-cancel>Cancel</button></div>
      <p class="hint">Only what it is called here. Leave it empty to have it worked out from the server names.</p></div>`;
  }
  const facts = [c.primary && `primary ${c.primary}`, c.servers && `${c.servers} server${c.servers === 1 ? '' : 's'}`, c.pg_version && `PostgreSQL ${c.pg_version}`].filter(Boolean).join(' · ');
  return `<div class="clusterbox"><div class="clusterbox__what">
      <span class="field__label">${!joining ? 'Cluster' : c.servers ? 'Adding to' : 'Starting a new cluster'}</span>
      <b>${esc(c.name || 'No name yet')}</b>${facts ? `<span class="hint">${esc(facts)}</span>` : ''}</div>
    ${ro ? '' : `<button type="button" class="btn btn--ghost btn--sm" data-cluster-name>${c.name ? 'Rename' : 'Name it'}</button>`}</div>`;
}

async function saveClusterName(btn) {
  busy(btn, true);
  try {
    const c = await jpost('/api/cluster/name', { name: $('#arch-cluster-name').value });
    if (arch.data) arch.data.cluster = c;
    arch.naming = undefined;
    if (state.status) { state.status.cluster = c; renderTop(state.status); }
    toast(c.name ? `The cluster is called ${c.name}` : 'The name was cleared', 'ok');
    keepForm();
    renderDrawer();
  } catch (err) { toast(err.message, 'bad'); busy(btn, false); }
}

/* Servers that are already here need no address and no key: a second
   PostgreSQL can go next to the first one. */
function knownServers() {
  const seen = new Set();
  const list = (((arch.nodes || {}).nodes) || []).filter((n) => !seen.has(n.host) && seen.add(n.host));
  if (!list.length || isBuilding()) return '';
  return `<div class="field"><span class="field__label">Use a server that is already here</span>
    <div class="fchips fchips--servers">${list.map((n) => `<button type="button" class="fchip" data-arch-known="${esc(n.host)}" data-user="${esc(n.ssh_user || 'root')}">${esc(n.name)}<code>${esc(n.host)}</code></button>`).join('')}</div></div>
    <p class="micro" style="margin:16px 0 8px">Or another server</p>`;
}

function serverLine(a) {
  return `<div class="actions actions--start"><span class="hint">Server <code>${esc(a.ssh_user)}@${esc(a.host)}</code></span>
    <button type="button" class="btn btn--ghost btn--sm" data-arch-back="address">Use another server</button></div>`;
}

/* ----------------------------------------- getting onto a new server -- */

const CONNECT_KINDS = [
  ['shared', 'The shared key is already there', 'This server already trusts the control plane\'s shared key.'],
  ['password', 'A password, once', 'Used for this one connection to install the shared key. Never kept.'],
  ['key', 'Upload a private key', 'Parsed, checked and kept encrypted. Decrypted only while connecting.'],
];

function keyOptions(a) {
  const keys = ((arch.access || {}).keys) || [];
  if (!keys.length) return '';
  return `<label class="field"><span class="field__label">Uploaded keys</span>
    <select class="field__input" name="key_id"><option value="">Upload a new key…</option>${keys.map((k) => `
      <option value="${esc(k.id)}"${a.key_id === k.id ? ' selected' : ''}>${esc(k.label || k.type)} · ${esc(k.type)} · ${esc((k.fingerprint || '').slice(0, 20))}…</option>`).join('')}</select></label>`;
}

function connectView(a) {
  const acc = arch.access || {};
  const kind = a.conn || 'shared';
  const card = ([k, title, desc]) => `
    <label class="netcard${kind === k ? ' is-on' : ''}"><input type="radio" name="arch-conn" value="${k}" ${kind === k ? 'checked' : ''}>
      <span class="netcard__title">${esc(title)}</span><span class="netcard__desc">${esc(desc)}</span></label>`;
  const chosenKey = a.key_id && (acc.keys || []).find((k) => k.id === a.key_id);
  let how = '';
  if (kind === 'password') {
    how = `<label class="field"><span class="field__label">Password for ${esc(a.ssh_user || 'root')}</span>
      <input class="field__input" type="password" name="conn_password" autocomplete="off" placeholder="used once, never stored"></label>`;
  } else if (kind === 'key') {
    how = `${keyOptions(a)}
      ${chosenKey ? `<div class="keychip"><span class="chip chip--ok"><i class="chip__dot"></i>encrypted</span><code>${esc(chosenKey.type)} ${esc(chosenKey.fingerprint)}</code></div>` : `
      <div class="formgrid formgrid--two">
        <label class="field"><span class="field__label">Private key file</span>
          <input class="field__input" type="file" name="key_file" accept=".pem,.key,.ppk,text/plain,application/x-pem-file,*/*"></label>
        <label class="field"><span class="field__label">Passphrase <span class="hint">(if it has one)</span></span>
          <input class="field__input" type="password" name="key_passphrase" autocomplete="off" placeholder="used once to unlock it"></label>
      </div>
      <label class="field"><span class="field__label">…or paste it</span>
        <textarea class="field__input field__input--area" name="key_text" rows="4" spellcheck="false" autocomplete="off" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></label>
      <label class="field"><span class="field__label">Label <span class="hint">(optional)</span></span>
        <input class="field__input" name="key_label" placeholder="aws-ubuntu" spellcheck="false"></label>
      <div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" id="btn-arch-key-upload">Check and encrypt the key</button>
        <span class="hint">The passphrase opens the key once; the key is then encrypted in the store. Neither is ever shown again.</span></div>`}`;
  }
  const checked = a.checked;
  const checkedView = checked ? `
    <div class="found"><p class="micro">Connected</p>
      <div class="dl">
        <div class="dl__row"><span class="dl__k">Signed in as</span><span class="dl__v"><code>${esc(checked.user)}@${esc(checked.host)}</code>${checked.uid === '0' ? '<span class="chip chip--sm chip--warn">root</span>' : ''}</span></div>
        <div class="dl__row"><span class="dl__k">System</span><span class="dl__v">${esc(checked.os || 'unknown')}</span></div>
        <div class="dl__row"><span class="dl__k">Root access</span><span class="dl__v">${esc({ root: 'it is root', nopasswd: 'sudo without a password', password: 'sudo with the password', none: 'none - no sudo' }[checked.sudo] || checked.sudo)}</span></div>
        ${checked.onboarded_as ? `<div class="dl__row"><span class="dl__k">Already onboarded</span><span class="dl__v">as <code>${esc(checked.onboarded_as)}</code></span></div>` : ''}
      </div></div>` : '';
  const install = (kind !== 'shared' && checked) || (kind === 'shared' && checked && checked.user === 'root' && a.offerService) ? installView(a) : '';
  const errBox = a.error ? `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">Could not connect</h3></div><p class="blocked__msg">${esc(a.error)}</p></div>` : '';
  return `
    <form class="formgrid" id="arch-add-addr" autocomplete="off">
      <p class="hint">Which server, and how the control plane gets in the first time. After that it always signs in with the shared key (<a href="#/credentials" data-arch-close>Credentials</a>)${acc.shared && acc.shared.fingerprint ? ` <code>${esc(acc.shared.fingerprint.slice(0, 18))}…</code>` : ''}.</p>
      ${acc.shared && !acc.shared.set ? '<div class="blocked"><div class="blocked__head"><span class="blocked__icon">!</span><h3 class="blocked__title">No shared key yet</h3></div><p class="blocked__msg">Generate the shared key on the <a href="#/credentials" data-arch-close>Credentials</a> page first; it is what every server ends up trusting.</p></div>' : ''}
      <div class="formgrid formgrid--two">
        <label class="field"><span class="field__label">Server address</span>
          <input class="field__input" name="host" value="${esc(a.host)}" placeholder="10.1.0.9 or db-3.example.com" spellcheck="false" required></label>
        <label class="field"><span class="field__label">Sign in as</span>
          <input class="field__input" name="ssh_user" value="${esc(a.ssh_user)}" spellcheck="false" placeholder="root, ubuntu, admin…"></label>
      </div>
      <div class="field"><span class="field__label">How does it get in the first time?</span>
        <div class="netcards">${CONNECT_KINDS.map(card).join('')}</div></div>
      ${how}
      <div class="actions">
        ${kind === 'shared' ? '<button type="submit" class="btn btn--primary btn--sm" id="btn-arch-discover">Test the connection</button>' : '<button type="button" class="btn btn--primary btn--sm" id="btn-arch-check">Test the connection</button>'}
        <button type="button" class="btn btn--ghost btn--sm" data-arch-manual="1">Enter it by hand</button>
      </div>
      ${errBox}
    </form>
    ${checkedView}
    ${install}`;
}

function installView(a) {
  const mode = a.mode || 'service';
  const p = a.plan;
  const card = (k, title, desc, tag) => `
    <label class="netcard${mode === k ? ' is-on' : ''}"><input type="radio" name="arch-access-mode" value="${k}" ${mode === k ? 'checked' : ''}>
      <span class="netcard__title">${esc(title)}${tag ? ` <span class="chip chip--sm chip--primary">${esc(tag)}</span>` : ''}</span><span class="netcard__desc">${esc(desc)}</span></label>`;
  const svc = (arch.access || {}).service_account || 'ha-control';
  return `
    <div class="subpanel" id="arch-install">
      <p class="micro">Install the shared key</p>
      <div class="netcards netcards--two">
        ${card('service', `A dedicated account: ${svc}`, 'Created with a locked password and passwordless sudo. Root keeps refusing SSH logins.', 'recommended')}
        ${card('login', `This account: ${a.ssh_user || 'root'}`, 'Adds the key for the account you signed in with. Nothing else changes.')}
      </div>
      ${p ? `
      <div class="grants">
        <p class="grants__head">What it will be granted</p>
        <ul class="grants__list">${p.grants.map((g) => `<li>${esc(g)}</li>`).join('')}</ul>
        <p class="hint"><b>Why this much:</b> ${esc(p.why)}</p>
        <p class="hint"><b>Needs:</b> ${esc(p.needs)}. <b>To revoke:</b> <code>${esc(p.revoke)}</code></p>
      </div>` : '<div class="skeleton" style="height:90px"></div>'}
      <div class="confirm__row">
        <input class="field__input" id="arch-access-confirm" data-want="${esc(a.host)}" placeholder="type ${esc(a.host)} to confirm" spellcheck="false" autocomplete="off">
        <button type="button" class="btn btn--primary btn--sm" id="btn-arch-access-go" disabled>Install the shared key</button>
      </div>
      ${a.conn === 'shared' ? '<div class="actions actions--start"><button type="button" class="btn btn--ghost btn--sm" id="btn-arch-read-anyway">Keep signing in as root</button><span class="hint">Works, but a dedicated account is safer.</span></div>' : ''}
    </div>`;
}

async function loadAccess() {
  try { arch.access = await api('/api/servers/access'); } catch (_) { arch.access = arch.access || null; }
}

function readFileText(input) {
  const f = input && input.files && input.files[0];
  if (!f) return Promise.resolve('');
  if (f.size > 32 * 1024) return Promise.reject(new Error('that file is too large to be a private key'));
  return f.text();
}

function addrFields() {
  const form = $('#arch-add-addr');
  if (!form) return;
  const f = new FormData(form);
  arch.add.host = String(f.get('host') || '').trim();
  arch.add.ssh_user = String(f.get('ssh_user') || 'root').trim() || 'root';
}

function connAuth() {
  const a = arch.add;
  if ((a.conn || 'shared') === 'password') {
    const el = $('#arch-add-addr [name="conn_password"]');
    const pw = el ? el.value : '';
    if (!pw) throw new Error('type the password for this connection');
    a.password = pw;               // kept in memory for the install step only
    return { kind: 'password', password: pw };
  }
  if (a.conn === 'key') {
    if (!a.key_id) throw new Error('choose an uploaded key, or upload one first');
    return { kind: 'key', key_id: a.key_id };
  }
  return { kind: 'shared' };
}

async function uploadKey(btn) {
  const form = $('#arch-add-addr');
  const a = arch.add;
  addrFields();
  busy(btn, true);
  try {
    const fileText = await readFileText(form.querySelector('[name="key_file"]'));
    const text = fileText || form.querySelector('[name="key_text"]').value;
    const pass = form.querySelector('[name="key_passphrase"]').value;
    const label = form.querySelector('[name="key_label"]').value;
    form.querySelector('[name="key_text"]').value = '';
    form.querySelector('[name="key_passphrase"]').value = '';
    const fileInput = form.querySelector('[name="key_file"]');
    if (fileInput) fileInput.value = '';
    const r = await jpost('/api/servers/keys', { private_key: text, passphrase: pass || null, label });
    a.key_id = r.key.id;
    await loadAccess();
    toast(`key ${r.key.fingerprint.slice(0, 20)}… is encrypted in the store`, 'ok');
  } catch (err) {
    toast(err.message, 'bad');
  }
  renderDrawer();
}

async function checkConnection(btn) {
  const a = arch.add;
  addrFields();
  a.error = null;
  a.checked = null;
  a.plan = null;
  busy(btn, true);
  try {
    if (!a.host) throw new Error('the server address is needed');
    a.checked = await jpost('/api/servers/check', { host: a.host, user: a.ssh_user, auth: connAuth() });
    a.offerService = a.conn === 'shared' && a.checked.user === 'root';
    if (a.conn !== 'shared' || a.offerService) await loadPlan();
  } catch (err) {
    a.error = err.message;
  }
  renderDrawer();
}

/* With the shared key already on the server: test the connection, then
   read the server straight away. Signed in as root, we first offer a
   dedicated account instead (or carry on as root). */
async function connectAndRead(btn) {
  const a = arch.add;
  addrFields();
  a.error = null; a.checked = null; a.plan = null;
  if (btn) busy(btn, true);
  try {
    if (!a.host) throw new Error('the server address is needed');
    a.checked = await jpost('/api/servers/check', { host: a.host, user: a.ssh_user, auth: { kind: 'shared' } });
    a.offerService = a.checked.user === 'root' || a.checked.uid === '0';
    if (a.offerService) { await loadPlan(); renderDrawer(); return; }
    await readServer();
  } catch (err) {
    a.error = err.message;
  }
  renderDrawer();
}

async function readServer() {
  const a = arch.add;
  const r = await jpost('/api/discover', { host: a.host, ssh_user: a.ssh_user });
  Object.assign(a, { facts: r.facts, suggested: r.suggested, step: 'details', manual: false,
    network: r.suggested.network, ...FRESH, touched: {} });
}

// Everything that depends on which server was read.
const FRESH = { kind: null, name: null, port: null, pg_cluster: null, public_host: undefined, mesh_ip: undefined,
  runtime: null, service: undefined, picked: undefined, byHand: false, planError: null };

async function loadPlan() {
  const a = arch.add;
  try { a.plan = await jpost('/api/servers/access/plan', { mode: a.mode || 'service', user: a.ssh_user }); } catch (err) { a.plan = null; toast(err.message, 'bad'); }
}

async function installKey(btn) {
  const a = arch.add;
  busy(btn, true);
  let auth;
  try { auth = a.conn === 'password' ? { kind: 'password', password: a.password || '' } : connAuth(); } catch (err) { toast(err.message, 'bad'); busy(btn, false); return; }
  const confirm = (($('#arch-access-confirm') || {}).value || '').trim();
  try {
    const job = await jpost('/api/servers/access', { host: a.host, user: a.ssh_user, mode: a.mode || 'service', auth, confirm });
    a.password = null;
    a.step = 'access-job';
    renderDrawer();
    watchJob(job, async (j) => {
      if (j.state !== 'ok' || !j.result) { a.step = 'address'; renderDrawer(); return; }
      a.ssh_user = j.result.account;
      a.conn = 'shared';
      a.checked = null; a.plan = null;
      await loadAccess();
      try {
        await readServer();
      } catch (err) {
        a.step = 'address'; a.error = `the key is installed, but the server could not be read: ${err.message}`;
      }
      renderDrawer();
    });
  } catch (err) {
    toast(err.message, 'bad');
    busy(btn, false);
  }
}

function foundView() {
  const a = arch.add;
  if (!a.facts) return '';
  const f = a.facts;
  const rows = f.addresses.filter((x) => x.kind !== 'local').map((x) => `
    <div class="dl__row"><span class="dl__k">${esc(x.iface)}</span><span class="dl__v"><code>${esc(x.ip)}</code>${kindChip(x.kind)}<span class="hint">${esc(x.network)}</span></span></div>`).join('');
  const ts = f.tailscale;
  const pg = (f.postgres || []).map((p) => `<code>${esc(p.version)}/${esc(p.cluster)} :${esc(p.port)} ${esc(p.status)}</code>`).join(' ');
  return `
    <div class="found">
      <p class="micro">Found</p>
      <p class="found__head"><b>${esc(f.hostname || a.host)}</b>${f.os ? ` · ${esc(f.os)}` : ''}</p>
      <div class="dl">
        ${rows || '<p class="hint">No addresses were reported.</p>'}
        <div class="dl__row"><span class="dl__k">Tailscale</span><span class="dl__v">${ts ? `${esc(ts.state || 'installed')}${ts.dns_name ? ` · <code>${esc(ts.dns_name)}</code>` : ''}${ts.tailnet ? ` · ${esc(ts.tailnet)}` : ''}` : '<span class="hint">not installed</span>'}</span></div>
        ${dockerRow(f)}
        <div class="dl__row"><span class="dl__k">PostgreSQL</span><span class="dl__v">${pg || ((f.pg_installed || []).length ? `installed: ${f.pg_installed.map(esc).join(', ')}` : '<span class="hint">not installed</span>')}</span></div>
      </div>
    </div>`;
}

function dockerRow(f) {
  if (!f.docker) return '';
  if (f.docker === 'denied') {
    return `<div class="dl__row"><span class="dl__k">Docker</span><span class="dl__v">installed, but this account may not use it. <span class="hint">Sign in with the dedicated account (it has sudo), or add the account to the docker group, then test the connection again.</span></span></div>`;
  }
  const all = f.docker_containers || [];
  const up = all.filter((c) => c.running).length;
  const pg = all.filter((c) => c.kind === 'postgres').length;
  const svcs = f.swarm_services || [];
  return `<div class="dl__row"><span class="dl__k">Docker</span><span class="dl__v">${all.length} container${all.length === 1 ? '' : 's'} (${up} running${pg ? `, ${pg} PostgreSQL` : ''})${f.swarm === 'manager' ? ` · Swarm manager, ${svcs.length} service${svcs.length === 1 ? '' : 's'}` : (f.swarm === 'worker' ? ' · Swarm worker' : '')}</span></div>`;
}

/* The containers or Swarm services found on the server, to pick from
   instead of typing a name. PostgreSQL first; the rest behind a toggle. */
function dockerPicks(a) {
  const f = a.facts || {};
  if (f.docker === 'denied') return '<p class="hint field--wide">Docker is installed there, but this account may not use it, so nothing could be listed. Type the name, or sign in with the dedicated account.</p>';
  let list;
  if (a.runtime === 'swarm') {
    list = (f.swarm_services || []).map((x) => ({ ...x, pickName: x.name }));
    if (!list.length) {
      // A worker only sees its own tasks: offer their services.
      const seen = new Set();
      list = (f.docker_containers || []).filter((c) => c.swarm_service && !seen.has(c.swarm_service) && seen.add(c.swarm_service))
        .map((c) => ({ ...c, pickName: c.swarm_service, replicas: c.state }));
    }
  } else {
    list = (f.docker_containers || []).filter((c) => !c.swarm_service).map((c) => ({ ...c, pickName: c.name }));
  }
  const pg = list.filter((x) => x.kind === 'postgres');
  const rest = list.filter((x) => x.kind !== 'postgres');
  const shown = a.showAll ? pg.concat(rest) : pg;
  const what = a.runtime === 'swarm' ? 'Swarm service' : 'container';
  if (!list.length) {
    return `<p class="hint field--wide">${f.docker ? `No ${what}s were found on this server.` : 'Docker was not found on this server.'}${a.runtime === 'swarm' && f.swarm === 'worker' ? ' It is a Swarm worker: services are listed on a manager.' : ''} Type the name below.</p>`;
  }
  const cards = shown.map((x) => {
    const on = a.service === x.pickName;
    const state = x.replicas ? `${x.replicas}` : (x.running ? 'running' : (x.state || 'stopped'));
    return `<button type="button" class="pick${on ? ' is-on' : ''}${x.running ? '' : ' is-stopped'}" data-docker-pick="${esc(x.pickName)}" data-docker-port="${esc(x.port || '')}">
      <span class="pick__title">${esc(x.pickName)}</span>
      <span class="pick__desc">${esc(x.image)}</span>
      <span class="pick__desc"><span class="chip chip--sm ${x.running ? 'chip--ok' : ''}"><i class="chip__dot"></i>${esc(state)}</span>${x.port ? ` published on <code>:${esc(x.port)}</code>` : ''}${x.compose_project ? ` · ${esc(x.compose_project)}` : ''}</span></button>`;
  }).join('');
  return `<div class="field field--wide"><span class="field__label">Pick the ${what} that runs PostgreSQL</span>
    ${shown.length ? `<div class="pickgrid">${cards}</div>` : `<p class="hint">No ${what} looks like PostgreSQL by its image.</p>`}
    ${rest.length ? `<button type="button" class="btn btn--ghost btn--sm" data-docker-all>${a.showAll ? 'Show only PostgreSQL' : `Show all ${list.length} ${what}s`}</button>` : ''}</div>`;
}

/* Every PostgreSQL found on the server, on the host or in Docker, and
   whether it is a copy of our primary (its system identifier says so). */
function foundInstances(a) {
  const f = a.facts;
  if (!f) return [];
  const out = (f.postgres || []).map((p) => ({ title: `${p.version}/${p.cluster}`, desc: 'On the server itself', runtime: 'host',
    service: '', pg_cluster: p.cluster, port: p.port, up: /^online/.test(p.status), belongs: p.belongs, node: p.node }));
  const seen = new Set();
  (f.docker_containers || []).filter((c) => c.kind === 'postgres').forEach((c) => {
    const name = c.swarm_service || c.name;
    if (seen.has(name)) return;
    seen.add(name);
    out.push({ title: name, desc: c.image, runtime: c.swarm_service ? 'swarm' : 'container', service: name, port: c.port, up: c.running, belongs: c.belongs, node: c.node });
  });
  (f.swarm_services || []).filter((x) => x.kind === 'postgres' && !seen.has(x.name)).forEach((x) => {
    out.push({ title: x.name, desc: x.image, runtime: 'swarm', service: x.name, port: x.port, up: x.running });
  });
  return out;
}

const canPick = (x) => !x.node && x.belongs !== false;

function pickInstance(a, i) {
  const x = foundInstances(a)[i];
  if (!x || !canPick(x)) return;
  Object.assign(a, { picked: i, byHand: false, runtime: x.runtime, service: x.service, pg_cluster: x.pg_cluster || null });
  if (x.port) a.port = x.port;
  a.touched.port = !!x.port;
  a.touched.pg_cluster = !!x.pg_cluster;
}

function instancePicks(a, list) {
  const main = theCluster().primary;
  return `<div class="field"><span class="field__label">Which PostgreSQL on this server?</span>
    <div class="pickgrid">${list.map((x, i) => {
    const say = x.node ? ['', `already here as ${x.node}`] : x.belongs === true ? ['chip--ok', `a copy of ${main}`]
      : x.belongs === false ? ['chip--warn', `separate, not a copy of ${main}`] : ['', x.up ? 'running' : 'stopped'];
    return `<button type="button" class="pick${a.picked === i ? ' is-on' : ''}${x.up ? '' : ' is-stopped'}" data-pg-pick="${i}"${canPick(x) ? '' : ' disabled'}>
      <span class="pick__title">${esc(x.title)}</span>
      <span class="pick__desc">${esc(x.desc)}${x.port ? ` · port ${esc(x.port)}` : ''}</span>
      <span class="pick__desc"><span class="chip chip--sm ${say[0]}">${esc(say[1])}</span></span></button>`;
  }).join('')}</div>
    <div class="actions actions--start"><button type="button" class="btn btn--ghost btn--sm" data-pg-byhand>It is not in this list</button></div></div>`;
}

const topoOn = (host) => (((arch.nodes || {}).nodes) || []).filter((n) => n.host === host)
  .concat(((arch.data || {}).copies || []).filter((c) => c.host === host));

/* A new PostgreSQL gets a port and a name nothing on the server uses. */
function freePort(a) {
  const f = a.facts || {};
  const used = new Set([...(f.listening || []), ...(f.postgres || []).map((p) => p.port), ...topoOn(a.host).map((n) => n.port)]);
  let p = 5432;
  while (used.has(p)) p += 1;
  return p;
}

function freeInstance(a, name) {
  const taken = new Set([...((a.facts || {}).postgres || []).map((p) => p.cluster), ...topoOn(a.host).map((n) => n.pg_cluster).filter(Boolean)]);
  if (!taken.has('main')) return 'main';
  const base = `${a.kind === 'copy' ? 'c' : 'r'}_${String(name || 'new').toLowerCase().replace(/[^a-z0-9]/g, '_')}`.slice(0, 28);
  let out = base;
  for (let i = 2; taken.has(out); i += 1) out = `${base}_${i}`;
  return out;
}

/* Values typed so far, kept over a redraw. What nobody touched is worked
   out again, so a changed answer brings its own port and name. */
function keepForm() {
  const form = $('#arch-add-form');
  if (!form || !arch.add) return;
  const p = addPayload(form);
  ['name', 'port', 'pg_cluster'].forEach((k) => { if (arch.add.touched[k]) arch.add[k] = p[k]; });
  ['public_host', 'mesh_ip', 'service', 'databases'].forEach((k) => {
    if (form.elements[k]) arch.add[k] = k === 'databases' ? p.databases.join(', ') : p[k] || '';
  });
  if (form.elements['arch-add-net']) arch.add.network = p.network;
  if ($('[data-add-db]')) arch.add.copyDbs = $$('[data-add-db]').filter((x) => x.checked).map((x) => x.dataset.addDb);
  if (form.elements.readers) arch.add.readers = form.elements.readers.value.trim();
  if (form.elements.restart_ok) arch.add.restart_ok = form.elements.restart_ok.checked;
}

function kindCards(a, main) {
  const c = theCluster();
  const own = c.adopting && !c.networks_saved;
  const card = (k, title, desc, off) => (off ? `<div class="netcard is-off"><span class="netcard__title">${esc(title)}</span><span class="netcard__desc">${esc(off)}</span></div>` : `
    <label class="netcard${a.kind === k ? ' is-on' : ''}"><input type="radio" name="arch-add-kind" value="${k}" ${a.kind === k ? 'checked' : ''}>
      <span class="netcard__title">${esc(title)}</span><span class="netcard__desc">${esc(desc)}</span></label>`);
  return `<div class="field"><span class="field__label">What should it be in ${esc(c.name || 'the cluster')}?</span>
    <div class="netcards">
      ${card('replica', 'A new replica', `A live copy of everything on ${main}. It can take over if ${main} fails.`,
    own && `Not possible here yet. Building one rewrites the access file on ${main}, and this cluster was taken on with its own. A replica you already run can be added.`)}
      ${card('copy', 'A new read copy', 'Only the databases you choose, for reports and reading. It never takes over.')}
      ${card('register', 'It already runs PostgreSQL', `Add a server that already copies ${main}. Nothing on it changes.`)}
    </div></div>`;
}

function addDetails() {
  const a = arch.add;
  const s = a.suggested || { available: { lan: true, tailnet: false, public: true }, addresses: {} };
  const c = theCluster();
  const firstServer = !((arch.data || {}).nodes || []).length;
  // While the cluster is being built, servers are only added here; the
  // guided setup installs and copies PostgreSQL once they are all in.
  const plain = firstServer || isBuilding();
  const found = foundInstances(a);
  const ours = found.findIndex((x) => x.belongs === true && !x.node);
  if (plain) a.kind = 'register';
  if (!a.kind) {
    a.kind = a.want || (ours >= 0 || found.some(canPick) ? 'register' : 'replica');
  }
  const noReplica = c.adopting && !c.networks_saved;
  if (a.kind === 'replica' && noReplica && !plain) a.kind = found.some(canPick) ? 'register' : 'copy';
  if (!a.network) a.network = s.network || 'lan';
  const reg = a.kind === 'register';
  if (reg && a.picked === undefined && !a.byHand && found.length) {
    const open = found.map((x, i) => i).filter((i) => canPick(found[i]));
    const same = open.find((i) => found[i].runtime === s.runtime && found[i].service === (s.service || '') && found[i].port === s.port);
    const i = ours >= 0 ? ours : open.length === 1 ? open[0] : same;
    if (i !== undefined) pickInstance(a, i);
  }
  const byHand = reg && (a.byHand || !found.length);
  if (byHand && !a.runtime) a.runtime = s.runtime || 'host';
  if (byHand && a.service === undefined) a.service = s.service || '';
  const stuck = reg && !byHand && !found.some(canPick);
  const name = a.touched.name ? a.name : (s.name || '');
  const port = a.touched.port ? a.port : (reg ? (s.port || 5432) : freePort(a));
  const inst = a.touched.pg_cluster ? a.pg_cluster : (reg ? (s.pg_cluster || '') : freeInstance(a, name));
  const input = (label, key, value, more, hint) => `<label class="field"><span class="field__label">${label}${hint ? ` <span class="hint">${hint}</span>` : ''}</span>
          <input class="field__input" name="${key}" value="${esc(value)}" spellcheck="false" ${more || ''}></label>`;
  return `
    <form class="formgrid" id="arch-add-form" autocomplete="off">
      ${plain ? `<p class="saybox">${firstServer ? 'This is the first server of the cluster. It is added as it is; next we look at what is on it, and the setup installs PostgreSQL if it is not there yet.' : 'It is added as it is. The setup then makes it a standby copy, or uses the database already on it.'}</p>` : kindCards(a, c.primary)}
      ${!reg && ours >= 0 ? `<p class="saybox">This server already runs a copy of ${esc(c.primary)} (${esc(found[ours].title)}). <button type="button" class="btn btn--secondary btn--sm" data-add-ours>Add that one instead</button></p>` : ''}
      ${reg && found.length && !a.byHand ? instancePicks(a, found) : ''}
      ${byHand && !plain && a.facts && !found.length ? '<p class="hint">We found no PostgreSQL on this server. If it is there, say how it runs.</p>' : ''}
      ${byHand ? `
      <div class="field"><span class="field__label">How does PostgreSQL run there?</span>
        ${runtimeCards('arch-add-runtime', a.runtime)}</div>
      ${found.length ? '<div class="actions actions--start"><button type="button" class="btn btn--ghost btn--sm" data-pg-list>Back to what was found</button></div>' : ''}
      ${a.runtime !== 'host' ? `<div class="formgrid formgrid--two">${dockerPicks(a)}
        <label class="field field--wide"><span class="field__label">Container or service name</span>
          <input class="field__input" name="service" value="${esc(a.service || '')}" list="arch-containers" spellcheck="false" placeholder="postgres" required></label>
        ${containerList(a.facts)}</div>` : ''}` : ''}
      ${stuck ? `<p class="saybox">Nothing on this server can be added as it is. To put a copy of ${esc(c.primary)} here, choose ${noReplica ? '' : 'a new replica or '}a new read copy above.</p>` : `
      ${a.kind === 'copy' ? copyFields(a) : `<div class="field"><span class="field__label">How does it talk to the other servers?</span>
        ${netCards('arch-add-net', a.network, s.available, s.addresses, s.network, s.reason)}</div>`}
      <div class="formgrid formgrid--two">
        ${input('Node name', 'name', name, 'placeholder="db-3" required')}
        ${input('Port', 'port', port, 'inputmode="numeric"')}
        ${a.kind === 'copy' ? '' : `
        ${input('Public address', 'public_host', a.public_host !== undefined ? a.public_host : (s.addresses.public || ''), '', '(optional)')}
        ${input('Tailnet address', 'mesh_ip', a.mesh_ip !== undefined ? a.mesh_ip : (s.addresses.tailnet || ''), '', '(optional)')}`}
        ${!reg || (byHand && a.runtime === 'host') ? input('PostgreSQL instance name', 'pg_cluster', inst, 'placeholder="main"', reg ? '(main unless you changed it)' : '(its folder on the server)') : ''}
        ${reg ? input('Databases PgDog routes to it', 'databases', a.databases !== undefined ? a.databases : primaryDbs().join(', ')) : ''}
      </div>
      ${a.planError ? `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">It can't be built yet</h3></div><p class="blocked__msg">${esc(a.planError)}</p></div>` : ''}
      <div class="actions">
        <button type="submit" class="btn btn--primary btn--sm"${a.kind === 'copy' && (state.copies.data || {}).blocked ? ' disabled' : ''}>${reg ? `Add to ${esc(c.name || 'the cluster')}` : 'Preview every step'}</button>
      </div>`}
    </form>`;
}

/* What only a read copy asks: which databases, and who reads them. */
function copyFields(a) {
  const d = state.copies.data;
  if (!d) {
    loadCopies().then(() => { if (state.copies.data && $('#arch-add-form')) { keepForm(); renderDrawer(); } });
    return '<div class="skeleton" style="height:90px"></div>';
  }
  if (!a.copyDbs) a.copyDbs = [];
  const none = d.databases_read ? `${esc(d.primary)} holds no databases besides postgres.`
    : `${esc(d.primary)} did not answer, so its databases can't be listed. Check its login on <a href="#/credentials" data-arch-close>Credentials</a>.`;
  return `
    ${d.blocked ? `<p class="saybox">A read copy can't be made yet: ${esc(d.blocked)}. ${d.adopting ? '<a href="#/replication/copies" data-arch-close>See what is missing</a>' : ''}</p>` : ''}
    <div class="field"><span class="field__label">Databases to copy</span>
      <div class="checkrow" style="flex-wrap:wrap">${(d.databases || []).map((db) => `
        <label class="check"><input type="checkbox" data-add-db="${esc(db)}" ${a.copyDbs.includes(db) ? 'checked' : ''}> ${esc(db)}</label>`).join('') || `<span class="hint">${none}</span>`}</div></div>
    ${d.asks_readers ? `<label class="field"><span class="field__label">Who may read it</span>
      <input class="field__input" name="readers" placeholder="10.0.0.8, 10.0.1.0/24" spellcheck="false" value="${esc(a.readers === undefined ? (d.clients || []).join(', ') : a.readers)}">
      <span class="hint">Addresses or networks.${(d.clients || []).length ? ` Filled in with who is connected to ${esc(d.primary)} now.` : ''}</span></label>` : ''}
    ${d.adopting ? '' : `<label class="check"><input type="checkbox" name="restart_ok" ${a.restart_ok ? 'checked' : ''}>
      If logical decoding is off, restart every node once to turn it on (replicas first, the primary last)</label>`}
    <p class="hint">After a change to the tables themselves, resync the copy: only the rows are kept current.</p>`;
}

function containerList(facts) {
  const list = (facts && facts.containers) || [];
  if (!list.length) return '';
  return `<datalist id="arch-containers">${list.map((c) => `<option value="${esc(c.swarm_service || c.name)}">${esc(c.image)}</option>`).join('')}</datalist>`;
}

function primaryDbs() {
  const n = (arch.data && (arch.data.nodes || []).find((x) => x.is_primary)) || {};
  return n.app_databases || [];
}

function addPayload(form) {
  const f = new FormData(form);
  const a = arch.add;
  const reg = a.kind === 'register';
  const out = {
    name: String(f.get('name') || '').trim(),
    host: a.host,
    ssh_user: a.ssh_user || 'root',
    port: Number(f.get('port')) || 5432,
  };
  const pgc = String(f.has('pg_cluster') ? f.get('pg_cluster') : (reg && a.pg_cluster) || '').trim();
  if (pgc) out.pg_cluster = pgc;
  if (a.kind === 'copy') {
    out.databases = $$('[data-add-db]').filter((x) => x.checked).map((x) => x.dataset.addDb);
    out.restart_ok = !!f.get('restart_ok');
    if (f.has('readers')) out.app_cidrs = String(f.get('readers')).trim();
    return out;
  }
  out.public_host = String(f.get('public_host') || '').trim();
  out.mesh_ip = String(f.get('mesh_ip') || '').trim();
  out.network = String(f.get('arch-add-net') || a.network || 'lan');
  if (reg) {
    out.runtime = String(f.get('arch-add-runtime') || a.runtime || 'host');
    if (out.runtime !== 'host') out.service = String(f.has('service') ? f.get('service') : a.service || '').trim();
    out.databases = String(f.get('databases') || '').split(',').map((x) => x.trim()).filter(Boolean);
  }
  // The control plane keeps the address it reached the server on;
  // the chosen network decides what the other servers use.
  if (out.network === 'lan' && a.suggested && a.suggested.addresses.lan && !a.manual) {
    const t = a.suggested.addresses;
    if (a.host !== t.lan && a.host === t.public) out.public_host = out.public_host || a.host;
  }
  return out;
}

const PLAN_PATH = { replica: '/api/replicas', copy: '/api/logical' };

async function addSubmit(form) {
  const a = arch.add;
  if (a.kind === 'register' && a.picked === undefined && !a.byHand && foundInstances(a).length) {
    toast('pick which PostgreSQL on this server it is', 'warn');
    return;
  }
  const p = addPayload(form);
  if (a.kind === 'copy' && !p.databases.length) { toast('choose at least one database to copy', 'warn'); return; }
  if (a.kind !== 'register' && ((a.facts || {}).listening || []).includes(p.port)) {
    toast(`something on ${a.host} already uses port ${p.port}; ${freePort(a)} is free`, 'warn');
    return;
  }
  // The preview comes back to exactly this form.
  a.touched = { name: true, port: true, pg_cluster: !!p.pg_cluster };
  keepForm();
  a.planError = null;
  const btn = form.querySelector('[type="submit"]');
  busy(btn, true);
  try {
    if (a.kind === 'register') {
      const primary = (arch.nodes && (arch.nodes.nodes || []).find((x) => x.name === arch.nodes.primary)) || {};
      const body = { ...p, allowed_roles: ['replica', 'primary'] };
      if (primary.superuser) body.superuser = primary.superuser;
      if (primary.admin_user) body.admin_user = primary.admin_user;
      if (!body.pg_cluster || body.runtime !== 'host') delete body.pg_cluster;
      await jpost('/api/nodes', body);
      const wasFirst = !((arch.data || {}).nodes || []).length;
      const building = isBuilding();
      toast(building ? `${p.name} is added - now we look at what is on it` : `${p.name} is in ${theCluster().name || 'the cluster'}`, 'ok');
      closeDrawer();
      if (wasFirst || building) location.hash = '#/setup';
      await refreshAll();
      if (!building) loadSync();
    } else {
      a.plan = await jpost(`${PLAN_PATH[a.kind]}/plan`, p);
      a.payload = p;
      a.step = 'plan';
      renderDrawer();
    }
  } catch (err) {
    if (a.kind === 'register') { toast(err.message, 'bad'); busy(btn, false); return; }
    a.planError = err.message;
    renderDrawer();
  }
}

function addPlanView() {
  const a = arch.add;
  const plan = a.plan;
  const copy = a.kind === 'copy';
  const warns = (plan.warnings || []).map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('');
  return `${clusterBox()}
    <div class="plan">
      <div class="plan__head">
        <span class="plan__title">${esc(plan.name)}</span>
        <span class="chip chip--info"><i class="chip__dot"></i>${copy ? 'new read copy' : 'new replica'}, nothing done yet</span>
        <span class="chip">${esc(plan.host)}:${esc(plan.port)}</span>
        <span class="chip">${esc(plan.version)}/${esc(plan.pg_cluster)}</span>
        ${copy ? `<span class="chip">${esc(plan.databases.join(', '))}</span>` : `<span class="chip">${esc(NET_LABEL[plan.network] || plan.network)}</span>`}
        ${plan.restart ? '<span class="chip chip--warn"><i class="chip__dot"></i>restarts every node once</span>' : ''}
        ${plan.same_server ? '<span class="chip chip--warn"><i class="chip__dot"></i>shares a server</span>' : ''}
      </div>
      <ol class="plan__steps">${stepList(plan.steps)}</ol>
      ${warns ? `<div class="plan__warn">${warns}</div>` : ''}
    </div>
    <div class="confirm">
      <label class="confirm__label" for="arch-build-confirm">Type <b>${esc(plan.name)}</b> to confirm</label>
      <div class="confirm__row">
        <input class="field__input" id="arch-build-confirm" data-want="${esc(plan.name)}" autocomplete="off" spellcheck="false" placeholder="${esc(plan.name)}">
        <button type="button" class="btn btn--primary" id="btn-arch-build" disabled>${copy ? 'Create the read copy' : 'Build the replica'}</button>
      </div>
    </div>
    <div class="actions"><button type="button" class="btn btn--ghost btn--sm" data-arch-back="details">Back</button></div>`;
}

/* -------------------------------------------------------------- PgDog -- */

function poolSetupView() {
  const p = arch.pool || { mode: 'connect' };
  arch.pool = p;
  if (p.step === 'job') return jobView();
  const nodes = (arch.data && arch.data.nodes) || [];
  const hosts = [...new Set(nodes.map((n) => n.host))].map((h) => `<option value="${esc(h)}"></option>`).join('');
  const modeCard = (k, title, desc) => `
    <label class="netcard${p.mode === k ? ' is-on' : ''}"><input type="radio" name="arch-pool-mode" value="${k}" ${p.mode === k ? 'checked' : ''}>
      <span class="netcard__title">${esc(title)}</span><span class="netcard__desc">${esc(desc)}</span></label>`;
  let form;
  if (p.mode === 'connect') {
    if (p.find === undefined) { p.find = null; setTimeout(findPgdog, 0); }
    const hits = (p.find && p.find.found) || [];
    const found = p.find === null ? '<p class="hint">Looking for PgDog from where the control plane runs…</p>'
      : (hits.length ? `<div class="pickgrid">${hits.map((h, i) => `
          <button type="button" class="pick${p.host === h.host && Number(p.port) === Number(h.port) ? ' is-on' : ''}" data-pool-pick="${i}">
            <span class="pick__title mono">${esc(h.host)}:${esc(h.port)}</span>
            <span class="pick__desc">${esc(h.why)}${h.tls ? ' · offers TLS' : ' · no TLS'}</span></button>`).join('')}</div>`
        : '<p class="hint">Nothing answered on the usual addresses. Type the name of PgDog\'s container or service (on the same Docker network as this control plane), or the address of the server it runs on.</p>');
    const res = p.result;
    form = `
      <div class="findbar"><span class="field__label">Found from here</span>
        <button type="button" class="btn btn--ghost btn--sm" data-pool-find>Look again</button></div>
      ${found}
      <form class="formgrid" id="arch-pool-connect" autocomplete="off">
        <div class="formgrid formgrid--two">
          <label class="field"><span class="field__label">Address</span><input class="field__input" name="host" list="arch-hosts" value="${esc(p.host || '')}" placeholder="pgdog, 10.0.0.5 or pgdog.internal" spellcheck="false" required></label>
          <label class="field"><span class="field__label">Port</span><input class="field__input" name="port" value="${esc(p.port || 6432)}" inputmode="numeric"></label>
          <label class="field"><span class="field__label">Admin database</span><input class="field__input" name="admin_db" value="${esc(p.admin_db || 'admin')}" spellcheck="false"></label>
          <label class="field"><span class="field__label">Admin user</span><input class="field__input" name="admin_user" value="${esc(p.admin_user || 'admin')}" spellcheck="false"></label>
          <label class="field field--wide"><span class="field__label">Admin password</span>
            <input class="field__input" name="admin_password" type="password" autocomplete="new-password" placeholder="the password in pgdog.toml, [admin] section"></label>
        </div>
        <p class="hint">These are in the <code>[admin]</code> section of your <code>pgdog.toml</code>; a stock PgDog calls both the database and the user <code>admin</code>. We sign in before saving anything, with the strongest TLS your PgDog accepts. The password is kept only in the control plane's 0600 pgpass file and is never shown again.</p>
        ${res && !res.connected ? `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">Not connected</h3></div>
          <p class="blocked__msg">${esc(res.message || 'PgDog did not answer')}</p>
          ${res.detail ? `<p class="hint mono">${esc(res.detail)}</p>` : ''}
          <div class="actions actions--start"><button type="button" class="btn btn--ghost btn--sm" data-pool-anyway>Save it anyway (it is down for now)</button></div></div>` : ''}
        <div class="actions"><button type="submit" class="btn btn--primary btn--sm">Sign in and connect</button></div>
      </form>`;
  } else if (p.plan) {
    const steps = (p.plan.steps || []).map((s) => `<li class="plan__step"><div><div class="plan__name">${esc(s.name)}</div><p class="plan__desc">${esc(s.description)}</p></div></li>`).join('');
    const warns = (p.plan.warnings || []).map((w) => `<p><span>!</span><span>${esc(w)}</span></p>`).join('');
    form = `
      <div class="plan"><div class="plan__head"><span class="plan__title">PgDog on ${esc(p.plan.host)}:${esc(p.plan.port)}</span>
        <span class="chip chip--info"><i class="chip__dot"></i>dry run</span><span class="chip">${esc(p.plan.image)}</span></div>
        <ol class="plan__steps">${steps}</ol>${warns ? `<div class="plan__warn">${warns}</div>` : ''}</div>
      <div class="confirm"><label class="confirm__label" for="arch-pool-confirm">Type <b>pgdog</b> to confirm</label>
        <div class="confirm__row"><input class="field__input" id="arch-pool-confirm" data-want="pgdog" autocomplete="off" spellcheck="false" placeholder="pgdog">
        <button type="button" class="btn btn--danger" id="btn-arch-pool-go" disabled>Install PgDog</button></div></div>
      <div class="actions"><button type="button" class="btn btn--ghost btn--sm" data-arch-pool-back="1">Back</button></div>`;
  } else {
    form = `
      <form class="formgrid" id="arch-pool-install" autocomplete="off">
        <div class="formgrid formgrid--two">
          <label class="field"><span class="field__label">Server</span><input class="field__input" name="host" list="arch-hosts" value="${esc(p.host || '')}" spellcheck="false" required></label>
          <label class="field"><span class="field__label">Port</span><input class="field__input" name="port" value="${esc(p.port || 6432)}" inputmode="numeric"></label>
          <label class="field field--wide"><span class="field__label">Image, pinned to a release or a digest</span>
            <input class="field__input" name="image" value="${esc(p.image || 'ghcr.io/pgdogdev/pgdog:')}" placeholder="ghcr.io/pgdogdev/pgdog:v0.1.65" spellcheck="false"></label>
        </div>
        <p class="hint">PgDog runs as a locked-down systemd service (read-only, no capabilities), with TLS to the clients and verify-full to every database. The server needs Docker and the shared SSH key. It needs at least one app login to route anything: <a href="#/credentials" data-arch-close>make one</a> first.</p>
        ${p.error ? `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">Blocked</h3></div><p class="blocked__msg">${esc(p.error)}</p></div>` : ''}
        <div class="actions"><button type="submit" class="btn btn--primary btn--sm">Preview</button></div>
      </form>`;
  }
  return `
    <datalist id="arch-hosts">${hosts}</datalist>
    <div class="netcards netcards--two">
      ${modeCard('connect', 'Connect an existing PgDog', 'It already runs somewhere. The control plane starts watching it.')}
      ${modeCard('install', 'Install a new one', 'On one of your servers, configured from the topology.')}
    </div>
    ${form}`;
}

/* ---------------------------------------------------------------- jobs -- */

function jobView() {
  const j = arch.job;
  if (!j) return '<div class="skeleton" style="height:120px"></div>';
  const rows = (j.log || []).slice(-80).map((line) => `<div class="log__row"><span class="log__text">${esc(line)}</span></div>`).join('');
  const st = j.state === 'running' ? '<span class="chip chip--info"><i class="chip__dot"></i>running</span>'
    : (j.state === 'ok' ? '<span class="chip chip--ok"><i class="chip__dot"></i>done</span>' : '<span class="chip chip--bad"><i class="chip__dot"></i>stopped</span>');
  return `
    <div class="plan__head"><span class="plan__title">${esc(j.action)} · ${esc(j.target)}</span>${st}</div>
    ${j.error ? `<p class="blocked__msg">${esc(j.error)}</p>` : ''}
    <div class="log log--job">${rows}</div>
    ${j.state === 'running' ? '<p class="hint">You can close this panel; the work goes on, and the tree updates when it is done.</p>' : '<div class="actions"><button type="button" class="btn btn--secondary btn--sm" data-arch-close>Close</button></div>'}`;
}

/* One job at a time from the tree, polled on its own timer, so it never
   takes over another page's progress view. */
function watchJob(job, done) {
  arch.job = job;
  clearInterval(arch.jobTimer);
  arch.jobTimer = setInterval(async () => {
    try { arch.job = await api(`/api/jobs/${job.id}`); } catch (_) { clearInterval(arch.jobTimer); return; }
    if (arch.drawer) renderDrawer();
    if (arch.job.state !== 'running') {
      clearInterval(arch.jobTimer);
      arch.jobTimer = null;
      toast(arch.job.state === 'ok' ? `${job.target}: done` : (arch.job.error || 'it stopped'), arch.job.state === 'ok' ? 'ok' : 'bad');
      if (done) done(arch.job);
      changed(arch.job);
      loadArchNodes();
      // The guided setup follows every change to the servers.
      if (typeof setupReloadAndScan === 'function') setupReloadAndScan();
    }
  }, 1500);
}

/* -------------------------------------------------------------- events -- */

function archClick(ev) {
  const hit = (sel) => ev.target.closest(sel);
  let b;
  if ((b = hit('[data-arch-open]'))) {
    const kind = b.getAttribute('data-arch-open');
    openDrawer(kind, b.getAttribute('data-name'));
    return true;
  }
  if ((b = hit('[data-arch-add], #arch-add, #btn-node-add'))) { openAdd(b.getAttribute('data-arch-add')); return true; }
  if (hit('[data-cluster-name]')) {
    keepAddress(keepForm);
    arch.naming = theCluster().chosen ? theCluster().name : '';
    renderDrawer();
    $('#arch-cluster-name').focus();
    return true;
  }
  if (hit('[data-cluster-cancel]')) { keepAddress(keepForm); arch.naming = undefined; renderDrawer(); return true; }
  if ((b = hit('[data-cluster-save]'))) { keepAddress(() => {}); saveClusterName(b); return true; }
  if ((b = hit('[data-arch-known]'))) {
    Object.assign(arch.add, { host: b.dataset.archKnown, ssh_user: b.dataset.user, conn: 'shared', error: null, checked: null });
    busy(b, true);
    readServer().catch((err) => { arch.add.error = err.message; }).finally(() => { if (arch.add) renderDrawer(); });
    return true;
  }
  if ((b = hit('[data-pg-pick]'))) { keepForm(); pickInstance(arch.add, Number(b.dataset.pgPick)); renderDrawer(); return true; }
  if (hit('[data-pg-byhand]')) { keepForm(); Object.assign(arch.add, { byHand: true, picked: undefined, runtime: null, service: undefined }); renderDrawer(); return true; }
  if (hit('[data-pg-list]')) { keepForm(); Object.assign(arch.add, { byHand: false, picked: undefined }); renderDrawer(); return true; }
  if (hit('[data-add-ours]')) { keepForm(); Object.assign(arch.add, { kind: 'register', picked: undefined, byHand: false }); renderDrawer(); return true; }
  if ((b = hit('[data-node-edit]'))) {
    // The Servers page edits through the same editor as the tree.
    openDrawer('node', b.getAttribute('data-node-edit'), 'edit');
    return true;
  }
  if ((b = hit('[data-arch-pool]'))) {
    arch.pool = { mode: b.getAttribute('data-arch-pool') };
    openDrawer('pool-setup');
    return true;
  }
  if (hit('#arch-scrim') || hit('.drawer__close')) { closeDrawer(); return true; }
  if (hit('[data-arch-close]')) { closeDrawer(); return false; }
  if (drawerLogClick(hit)) return true;
  if ((b = hit('[data-arch-tab]'))) { arch.drawer.tab = b.getAttribute('data-arch-tab'); renderDrawer(); return true; }
  if ((b = hit('[data-arch-copy]'))) {
    const text = b.getAttribute('data-arch-copy');
    navigator.clipboard.writeText(text).then(() => toast('copied', 'ok'), () => toast('select the text and copy it', 'warn'));
    return true;
  }
  if ((b = hit('[data-arch-pw]'))) { arch.pwOpen = b.getAttribute('data-arch-pw'); renderDrawer(); const i = $('#arch-drawer form[data-dbpw] [name="password"]'); if (i) i.focus(); return true; }
  if ((b = hit('[data-arch-discover-node]'))) { discoverNode(b.getAttribute('data-arch-discover-node'), b); return true; }
  if ((b = hit('[data-arch-switch]'))) {
    const name = b.getAttribute('data-arch-switch');
    closeDrawer();
    location.hash = '#/replication/switch';
    if (typeof previewSwitch === 'function') previewSwitch(name);
    return true;
  }
  if (hit('[data-arch-manual]')) {
    const form = $('#arch-add-addr');
    const host = form ? String(new FormData(form).get('host') || '').trim() : '';
    if (!host) { toast('the server address is needed', 'warn'); return true; }
    Object.assign(arch.add, { host, ssh_user: String(new FormData(form).get('ssh_user') || 'root').trim(), step: 'details', manual: true, facts: null, suggested: null, error: null, ...FRESH, touched: {} });
    renderDrawer();
    return true;
  }
  if ((b = hit('[data-arch-back]'))) { arch.add.step = b.getAttribute('data-arch-back'); renderDrawer(); return true; }
  if ((b = hit('#btn-arch-key-upload'))) { uploadKey(b); return true; }
  if ((b = hit('#btn-arch-check'))) { checkConnection(b); return true; }
  if ((b = hit('#btn-arch-read-anyway'))) {
    busy(b, true);
    readServer().catch((err) => { arch.add.error = err.message; }).finally(() => renderDrawer());
    return true;
  }
  if ((b = hit('#btn-arch-access-go'))) { installKey(b); return true; }
  if ((b = hit('#btn-arch-build'))) {
    const a = arch.add;
    const confirm = (($('#arch-build-confirm') || {}).value || '').trim();
    busy(b, true);
    jpost(PLAN_PATH[a.kind], { ...a.payload, confirm })
      .then((job) => { a.step = 'job'; renderDrawer(); watchJob(job); })
      .catch((err) => { toast(err.message, 'bad'); renderDrawer(); });
    return true;
  }
  if (hit('#btn-arch-remove-plan')) {
    const name = arch.drawer.name;
    closeDrawer();
    location.hash = '#/servers';
    renderNodeRemove(name);
    return true;
  }
  if (hit('#btn-arch-remove')) {
    const name = arch.drawer.name;
    const confirm = (($('#arch-remove-confirm') || {}).value || '').trim();
    api(`/api/nodes/${encodeURIComponent(name)}`, { method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ confirm }) })
      .then(() => { toast(`${name} is out of the topology`, 'ok'); closeDrawer(); refreshAll(); })
      .catch((err) => toast(err.message, 'bad'));
    return true;
  }
  if (hit('#btn-arch-pool-remove')) {
    const confirm = (($('#arch-pool-remove') || {}).value || '').trim();
    jpost('/api/pooler/remove', { confirm })
      .then(() => { toast('PgDog is out of the topology', 'ok'); closeDrawer(); refreshAll(); })
      .catch((err) => toast(err.message, 'bad'));
    return true;
  }
  if (hit('[data-arch-pool-back]')) { arch.pool.plan = null; renderDrawer(); return true; }
  if ((b = hit('[data-pool-pick]'))) {
    const h = ((arch.pool.find || {}).found || [])[Number(b.getAttribute('data-pool-pick'))];
    if (h) { arch.pool.host = h.host; arch.pool.port = h.port; arch.pool.result = null; renderDrawer(); }
    return true;
  }
  if (hit('[data-pool-find]')) { findPgdog(); return true; }
  if (hit('[data-pool-reconnect]')) {
    const cur = (arch.data && arch.data.pooler) || {};
    arch.pool = { mode: 'connect', host: cur.host, port: cur.port, admin_db: cur.admin_db, admin_user: cur.admin_user };
    arch.drawer.kind = 'pool-setup';
    renderDrawer();
    return true;
  }
  if ((b = hit('[data-docker-pick]')) && arch.add) {
    keepForm();
    arch.add.service = b.getAttribute('data-docker-pick');
    const port = Number(b.getAttribute('data-docker-port'));
    if (port) { arch.add.port = port; arch.add.touched.port = true; }
    renderDrawer();
    return true;
  }
  if (hit('[data-docker-all]') && arch.add) {
    keepForm();
    arch.add.showAll = !arch.add.showAll;
    renderDrawer();
    return true;
  }
  if (hit('[data-pool-anyway]')) {
    const form = $('#arch-pool-connect');
    if (form) connectPgdog(form, true);
    return true;
  }
  if (hit('#btn-arch-pool-go')) {
    const p = arch.pool;
    busy(hit('#btn-arch-pool-go'), true);
    jpost('/api/pooler/deploy', { host: p.host, port: p.port, image: p.image, confirm: (($('#arch-pool-confirm') || {}).value || '').trim() })
      .then((job) => { p.step = 'job'; renderDrawer(); watchJob(job); })
      .catch((err) => { toast(err.message, 'bad'); renderDrawer(); });
    return true;
  }
  if (hit('#arch-pause')) { arch.paused = !arch.paused; renderArch(); return true; }
  if (hit('#arch-mode')) { arch.compact = !arch.compact; renderArch(); return true; }
  if (hit('#arch-refresh')) { loadTopology(true); return true; }
  return false;
}

async function findPgdog() {
  const p = arch.pool;
  if (!p) return;
  p.find = null;
  if (arch.drawer) renderDrawer();
  try { p.find = await jpost('/api/pooler/find', p.host ? { host: p.host } : {}); }
  catch (err) { p.find = { found: [], error: err.message }; }
  const hits = p.find.found || [];
  if (!p.host && hits.length) { p.host = hits[0].host; p.port = hits[0].port; }
  if (arch.drawer) renderDrawer();
}

/* Sign in to PgDog's admin database before it is saved. The password
   leaves the form as soon as it is read and is never kept in memory. */
async function connectPgdog(form, anyway) {
  const f = new FormData(form);
  const p = arch.pool;
  Object.assign(p, { host: String(f.get('host') || '').trim(), port: Number(f.get('port')) || 6432,
    admin_db: String(f.get('admin_db') || '').trim(), admin_user: String(f.get('admin_user') || '').trim() });
  const payload = { host: p.host, port: p.port, admin_db: p.admin_db, admin_user: p.admin_user,
    admin_password: String(f.get('admin_password') || ''), save_anyway: !!anyway };
  form.querySelector('[name="admin_password"]').value = '';
  const btn = form.querySelector('[type="submit"]');
  busy(btn, true);
  try {
    const r = await jpost('/api/pooler', payload);
    payload.admin_password = '';
    if (r.connected) {
      toast(r.message || 'PgDog is connected', r.verified ? 'ok' : 'warn');
      p.result = null;
      closeDrawer();
      await refreshAll();
      return;
    }
    if (anyway && r.pooler) {
      toast('PgDog is in the topology; it does not answer yet', 'warn');
      closeDrawer();
      await refreshAll();
      return;
    }
    p.result = r;
    renderDrawer();
  } catch (err) {
    payload.admin_password = '';
    toast(err.message, 'bad');
    busy(btn, false);
  }
}

async function archSubmit(ev) {
  const form = ev.target;
  if (form.id === 'arch-edit') { ev.preventDefault(); saveNode(form); return; }
  if (form.id === 'arch-add-addr') {
    ev.preventDefault();
    connectAndRead(form.querySelector('[type="submit"]'));
    return;
  }
  if (form.id === 'arch-add-form') { ev.preventDefault(); addSubmit(form); return; }
  if (form.id === 'arch-pool-connect') {
    ev.preventDefault();
    connectPgdog(form, false);
    return;
  }
  if (form.id === 'arch-pool-install') {
    ev.preventDefault();
    const f = new FormData(form);
    const p = arch.pool;
    Object.assign(p, { host: String(f.get('host') || '').trim(), port: Number(f.get('port')) || 6432, image: String(f.get('image') || '').trim(), error: null });
    const btn = form.querySelector('[type="submit"]');
    busy(btn, true);
    try {
      p.plan = await jpost('/api/pooler/plan', { host: p.host, port: p.port, image: p.image });
    } catch (err) {
      p.error = err.message;
    }
    renderDrawer();
  }
}

function archChange(ev) {
  const t = ev.target;
  if (t.name === 'arch-conn' && arch.add) {
    addrFields();
    Object.assign(arch.add, { conn: t.value, checked: null, plan: null, error: null, password: null });
    renderDrawer();
    return;
  }
  if (t.name === 'key_id' && arch.add) { addrFields(); arch.add.key_id = t.value || null; arch.add.checked = null; renderDrawer(); return; }
  if (t.name === 'arch-access-mode' && arch.add) {
    arch.add.mode = t.value; arch.add.plan = null; renderDrawer();
    loadPlan().then(renderDrawer);
    return;
  }
  if (t.name === 'arch-add-kind' && arch.add) {
    // Its port and name fit what it was; the new answer brings its own.
    keepForm();
    Object.assign(arch.add, { kind: t.value, picked: undefined, planError: null });
    arch.add.touched = { name: arch.add.touched.name };
    renderDrawer();
    return;
  }
  if (t.name === 'arch-add-runtime' && arch.add) {
    keepForm();
    arch.add.runtime = t.value;
    renderDrawer();
    return;
  }
  if (t.name === 'arch-edit-runtime') {
    const f = $('[data-runtime-only]');
    if (f) f.hidden = t.value === 'host';
  }
  if (t.name === 'arch-pool-mode' && arch.pool) { arch.pool = { mode: t.value }; renderDrawer(); }
  if (t.type === 'radio' && t.closest('.netcards')) {
    t.closest('.netcards').querySelectorAll('.netcard').forEach((c) => c.classList.toggle('is-on', c.contains(t)));
    if (t.name === 'arch-add-net' && arch.add) arch.add.network = t.value;
  }
}

function archInput(ev) {
  const t = ev.target;
  if (arch.add && t.form && t.form.id === 'arch-add-form' && ['name', 'port', 'pg_cluster'].includes(t.name)) {
    arch.add.touched[t.name] = true;
    const inst = t.form.elements.pg_cluster;
    if (t.name === 'name' && inst && arch.add.kind !== 'register' && !arch.add.touched.pg_cluster) inst.value = freeInstance(arch.add, t.value.trim());
  }
  const want = t.getAttribute && t.getAttribute('data-want');
  if (!want) return;
  const go = { 'arch-access-confirm': '#btn-arch-access-go', 'arch-remove-confirm': '#btn-arch-remove', 'arch-build-confirm': '#btn-arch-build', 'arch-pool-confirm': '#btn-arch-pool-go' }[t.id];
  if (go && $(go)) $(go).disabled = t.value.trim() !== want;
}

document.addEventListener('DOMContentLoaded', () => {
  document.addEventListener('click', (ev) => {
    if (ev.target.closest('#arch-drawer, [data-arch-mount], #arch-scrim, .arch-toolbar, #btn-node-add, [data-arch-add], [data-node-edit]')) {
      if (archClick(ev)) { ev.preventDefault(); ev.stopPropagation(); }
    }
  }, true);
  document.addEventListener('submit', (ev) => {
    if (ev.target.closest('#arch-drawer')) archSubmit(ev);
  });
  document.addEventListener('change', (ev) => { if (ev.target.closest('#arch-drawer')) archChange(ev); });
  document.addEventListener('input', (ev) => {
    if (ev.target.closest('#arch-drawer')) archInput(ev);
    const pr = $('#arch-pool-remove');
    if (ev.target === pr) { const b = $('#btn-arch-pool-remove'); if (b) b.disabled = pr.value.trim() !== (arch.data && arch.data.pooler ? arch.data.pooler.name : ''); }
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && arch.drawer) closeDrawer();
    if (ev.key === 'Enter' && ev.target.id === 'arch-cluster-name') { ev.preventDefault(); $('[data-cluster-save]').click(); }
  });
  document.addEventListener('mouseover', (ev) => {
    const card = ev.target.closest('[data-arch-id]');
    const root = ev.target.closest('.arch');
    if (!root) return;
    focusWires(root, card ? card.getAttribute('data-arch-id') : null);
  });
  document.addEventListener('mouseleave', (ev) => {
    if (ev.target && ev.target.classList && ev.target.classList.contains('arch')) focusWires(ev.target, null);
  }, true);
});

/* The tree follows the status: whenever the console re-reads the
   cluster, the tree is redrawn from the same (cached) snapshot. */
/* global loadStatus:writable */
if (typeof loadStatus === 'function') {
  const readStatus = loadStatus;
  // eslint-disable-next-line no-global-assign
  loadStatus = async function loadStatusAndTree(force, quiet) {
    await readStatus(force, quiet);
    await Promise.all([loadTopology(false, quiet), arch.nodes ? null : loadArchNodes()]);
  };
}
