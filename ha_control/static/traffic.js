/* ==========================================================================
   HA Control — what flows through PgDog

   While the architecture is on screen, the console asks for the traffic
   every few seconds. The moving dots on the wires, the figures on the
   cards and the Traffic tab all come from that answer: a wire with no dots
   carries nothing. When PgDog starts sending writes to another server, the
   tree is read again, so a new primary shows without a refresh.

   Counts only: PgDog is never asked for the text of a query.
   ========================================================================== */
'use strict';

/* global arch, api, esc, $, $$, drawWires, loadTopology, loadStatus, renderDrawer, routingView,
   startLog, endLog, pauseLog, loadSources, tm */

const TRAFFIC_EVERY = 3000;
const flow = { data: null, timer: null, busy: false, redrawn: '', at: 0 };

const trafficOn = () => !!(flow.data && flow.data.pooler && flow.data.reachable);

function rate(n) {
  if (!(n > 0)) return '0';
  if (n < 0.1) return '<0.1';
  if (n < 10) return String(Math.round(n * 10) / 10);
  if (n < 10000) return Math.round(n).toLocaleString();
  return `${Math.round(n / 1000).toLocaleString()}k`;
}

const flowServer = (name) => (trafficOn() ? (flow.data.servers || []).find((s) => s.node === name) : null);

/* The busier a wire, the more dots on it and the faster they go. */
function flowSpec(perSecond) {
  if (!(perSecond > 0)) return null;
  if (perSecond < 1) return { count: 1, dur: 3.2 };
  if (perSecond < 10) return { count: 2, dur: 2.6 };
  if (perSecond < 100) return { count: 3, dur: 2 };
  return { count: 5, dur: 1.4 };
}

/* The wires that leave PgDog: the servers it really sends to, once it
   says so, and what the topology implies until then. */
function flowLinks(d) {
  const rest = (d.links || []).filter((lk) => lk.from !== 'pooler');
  const drawn = (d.links || []).filter((lk) => lk.from === 'pooler');
  if (!trafficOn()) return drawn.concat(rest);
  const known = flow.data.servers.filter((s) => s.node);
  if (!known.length) return drawn.concat(rest);
  const live = known.map((s) => ({ from: 'pooler', to: s.node, kind: s.role === 'primary' ? 'write' : 'read' }));
  const all = known.length === flow.data.servers.length;
  return live.concat(all ? [] : drawn.filter((lk) => !live.some((x) => x.to === lk.to)), rest);
}

function nodeFlowText(name) {
  if (!trafficOn()) return '';
  const s = flowServer(name);
  if (!s) return 'not behind PgDog';
  if (s.banned) return 'PgDog has set it aside';
  if (!flow.data.measured) return 'measuring…';
  if (!s.reads && !s.writes) return 'no traffic now';
  if (!flow.data.split) return `${rate(s.reads + s.writes)} transactions/s`;
  return [s.reads ? `${rate(s.reads)} reads/s` : '', s.writes ? `${rate(s.writes)} writes/s` : ''].filter(Boolean).join(' · ');
}

function poolerFlow(routing) {
  if (!trafficOn()) {
    const w = (routing.writes || []).join(', ');
    const n = (routing.reads || []).length;
    return { writes: `writes → ${w || 'none'}`, reads: `reads → ${n} server${n === 1 ? '' : 's'}`, warn: '' };
  }
  const f = flow.data;
  const busyReads = f.servers.filter((s) => s.reads > 0).map((s) => s.node || s.host);
  const n = f.servers.length;
  const per = (x) => (f.measured ? ` · ${rate(x)}/s` : '');
  return {
    writes: `writes → ${f.writes_to || 'none'}${per(f.totals.writes)}`,
    reads: `reads → ${busyReads.length ? busyReads.join(', ') : `${n} server${n === 1 ? '' : 's'}`}${per(f.totals.reads)}`,
    warn: f.no_primary ? 'PgDog sees no primary, so writes through it fail' : f.astray ? `Writes still go to ${f.writes_to}, but the primary is ${f.primary}` : '',
  };
}

/* Only the texts and the wires change, so nothing flickers under the
   pointer and no form that is being filled in is redrawn. */
function paintTraffic() {
  const p = poolerFlow((arch.data && arch.data.routing) || {});
  $$('[data-flow]').forEach((el) => {
    const what = el.getAttribute('data-flow');
    const text = what === 'writes' ? p.writes : (what === 'reads' ? p.reads : (what === 'warn' ? p.warn : nodeFlowText(what.slice(5))));
    if (el.textContent !== text) el.textContent = text;
    if (what === 'warn') el.hidden = !text;
  });
  $$('[data-arch-mount] .arch').forEach((root) => drawWires(root));
  const box = $('#pool-traffic');
  if (box) box.innerHTML = trafficBody();
}

async function pollTraffic() {
  const shown = $$('[data-arch-mount]').some((m) => m.offsetParent) || $('#pool-traffic');
  if (flow.busy || document.hidden || !shown || !arch.data || !arch.data.pooler) return;
  flow.busy = true;
  try {
    flow.data = await api('/api/pooler/traffic');
  } catch (_) {
    flow.data = null;
  } finally {
    flow.busy = false;
  }
  if (!arch.data) return;
  paintTraffic();
  followPrimary();
}

/* PgDog or the servers disagree with the tree that is drawn: read it
   again, once for each change. */
function followPrimary() {
  if (!trafficOn()) return;
  const drawn = (arch.data.nodes || []).find((n) => n.is_primary);
  const now = flow.data.primary;
  if (!now || !drawn || drawn.name === now) { flow.redrawn = ''; return; }
  if (flow.redrawn === now && Date.now() - flow.at < 15000) return;
  flow.redrawn = now;
  flow.at = Date.now();
  // The rest of the page too, unless a form is open beside the tree.
  if ($('#arch-drawer form, #arch-drawer input')) loadTopology(false, true);
  else loadStatus(false);
}

/* -------------------------------------------------------- the Traffic tab -- */

function trafficView() {
  setTimeout(pollTraffic, 0);
  return `<div id="pool-traffic">${trafficBody()}</div>`;
}

function trafficChart(series) {
  const w = 440; const h = 76;
  if (series.length < 2) return '<p class="hint">The chart fills in while this page is open.</p>';
  const end = series[series.length - 1][0];
  const from = Math.min(series[0][0], end - 60);
  const top = Math.max(...series.map((p) => Math.max(p[1], p[2])), 0.1);
  const line = (i) => series.map((p) => `${(((p[0] - from) / (end - from)) * w).toFixed(1)},${(h - 2 - (p[i] / top) * (h - 6)).toFixed(1)}`).join(' ');
  const mins = Math.round((end - from) / 60);
  return `<figure class="tflow__chart">
    <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="Reads and writes per second, highest ${esc(rate(top))}">
      <line x1="0" y1="${h - 1}" x2="${w}" y2="${h - 1}" class="tflow__base"/>
      <polyline class="tflow__line tflow__line--read" points="${line(1)}"/>
      <polyline class="tflow__line tflow__line--write" points="${line(2)}"/></svg>
    <figcaption><span>${mins} min ago</span><span>highest ${esc(rate(top))}/s</span><span>now</span></figcaption></figure>`;
}

const FOLLOW_HINT = 'PgDog finds the primary by itself, also after a switch, only when its <code>pgdog.toml</code> has <code>role = "auto"</code> on each server and <code>lsn_check_delay = 0</code> under <code>[general]</code>. Change that on its server, then restart PgDog.';

function trafficBody() {
  const f = flow.data;
  if (!f) return '<div class="skeleton" style="height:180px"></div>';
  if (!f.reachable) return `<p class="saybox saybox--warn">${esc(f.error || 'PgDog does not answer, so there is no traffic to show.')}</p>${routingView(arch.data || {})}`;
  const t = f.totals;
  const clock = (at) => new Date(at * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const key = (k) => `<i class="key key--${k}"></i>`;
  const most = Math.max(...f.servers.map((s) => s.reads + s.writes), 0.001);
  const tile = (label, value, k) => `<div class="tflow__tile"><span>${k ? key(k) : ''}${label}</span><b>${esc(value)}</b></div>`;
  const per = (n) => (f.measured ? `${rate(n)}/s` : '…');
  const num = (n) => (f.measured ? rate(n) : '…');
  const server = (s) => `
    <div class="tflow__srv">
      <div class="tflow__srvhead"><b>${esc(s.node || `${s.host}:${s.port}`)}</b>
        <span class="chip chip--sm ${s.role === 'primary' ? 'chip--primary' : 'chip--ok'}">${s.role === 'primary' ? 'takes writes' : 'reads only'}</span>
        ${s.banned ? '<span class="chip chip--sm chip--bad">set aside by PgDog</span>' : ''}
        <span class="tflow__num">${f.split ? `${esc(num(s.reads))} reads/s · ${esc(num(s.writes))} writes/s` : `${esc(num(s.reads + s.writes))} transactions/s`}</span></div>
      <div class="tflow__bar"><i class="is-read" style="width:${((s.reads / most) * 100).toFixed(1)}%"></i><i class="is-write" style="width:${((s.writes / most) * 100).toFixed(1)}%"></i></div>
      <p class="hint">${esc(s.active)} busy and ${esc(s.idle)} idle connection${s.active + s.idle === 1 ? '' : 's'}${s.avg_ms !== null && s.reads + s.writes >= 10 ? ` · ${esc(s.avg_ms)} ms per transaction` : ''}${s.waiting ? ` · <b class="is-bad">${esc(s.waiting)} client${s.waiting === 1 ? '' : 's'} queueing</b>` : ''}${s.errors ? ` · <b class="is-bad">${esc(s.errors)} error${s.errors === 1 ? '' : 's'} just now</b>` : ''}
        ${s.node ? '' : '<br>PgDog uses this address; it matches none of your servers.'}</p>
    </div>`;
  const move = (m) => (m.kind === 'primary'
    ? `<li class="is-move"><time>${esc(clock(m.at))}</time><span>Writes moved from <b>${esc(m.from)}</b> to <b>${esc(m.to)}</b></span></li>`
    : `<li><time>${esc(clock(m.at))}</time><span>${esc(m.user)} on ${esc(m.database)}</span><span class="tflow__to">→ <b>${esc(m.to)}</b></span>
        <span class="tflow__what">${f.split ? [m.reads ? `${key('read')}${m.reads} read${m.reads === 1 ? '' : 's'}` : '', m.writes ? `${key('write')}${m.writes} write${m.writes === 1 ? '' : 's'}` : ''].filter(Boolean).join(' ') : `${m.reads + m.writes} transactions`}</span></li>`);
  const app = (a) => `<tr><td>${esc(a.app || 'unnamed')}<br><span class="hint">${esc(a.from.join(', '))}</span></td><td>${esc(a.user)} on ${esc(a.database)}</td><td>${esc(a.clients)}</td><td>${esc(per(a.rate))}</td></tr>`;
  return `
    ${f.astray ? `<p class="saybox saybox--warn">PgDog still sends writes to <b>${esc(f.writes_to)}</b>, but the primary is <b>${esc(f.primary)}</b>. ${FOLLOW_HINT}</p>` : ''}
    ${f.no_primary ? `<p class="saybox saybox--warn">PgDog treats every server as a replica, so <b>writes through it fail</b>. ${FOLLOW_HINT}</p>` : ''}
    <div class="tflow__tiles">${tile('Reads', per(t.reads), 'read')}${tile('Writes', per(t.writes), 'write')}${tile('Clients', t.clients)}${tile('Queueing', t.waiting)}</div>
    ${trafficChart(f.series)}
    ${f.split ? '' : '<p class="hint">This PgDog counts whole transactions only, so what the primary gets is shown as writes and what the replicas get as reads.</p>'}
    <p class="micro">Where it goes</p>${f.servers.map(server).join('') || '<p class="hint">PgDog has no servers configured.</p>'}
    <p class="micro">As it happens</p>
    ${f.feed.length ? `<ul class="tflow__feed">${f.feed.slice(0, 14).map(move).join('')}</ul>` : '<p class="hint">Nothing has gone through PgDog since you opened this. New transactions appear here within seconds.</p>'}
    <p class="micro">Who is connected</p>
    ${f.apps.length ? `<div class="tflow__scroll"><table class="tflow__apps"><thead><tr><th>Application</th><th>Login</th><th>Clients</th><th>Transactions</th></tr></thead><tbody>${f.apps.map(app).join('')}</tbody></table></div>` : '<p class="hint">No application is connected to PgDog right now.</p>'}
    <p class="hint">Counts of transactions as PgDog reports them. The queries themselves are not read.</p>`;
}

/* ----------------------------------------------------------- the Logs tab -- */

const dlog = { key: null, node: null, source: null, log: null };

function drawerLogKey(st) { return `${st.kind}:${st.name || ''}`; }

function drawerLogSources(st) {
  const all = ((tm.sources && tm.sources.sources) || []);
  if (st.kind === 'pooler') return all.filter((s) => s.id === 'pgdog');
  const mine = all.filter((s) => s.node === st.name);
  // PostgreSQL's log is always there: no need to wait for the full list.
  return mine.length ? mine : [{ node: st.name, id: 'postgres', label: 'PostgreSQL' }];
}

/* Called after each drawing of the drawer. The screen is kept while the
   same log is open. */
async function mountDrawerLog(st) {
  const key = drawerLogKey(st);
  if (dlog.key === key && dlog.log) { paintDrawerLog(st); return; }
  stopDrawerLog();
  dlog.key = key;
  const known = tm.sources && drawerLogSources(st).length;
  const looking = known && st.kind !== 'pooler' ? null : loadSources();
  paintDrawerLog(st, true);
  if (st.kind === 'pooler' && looking) await looking;
  if (dlog.key !== key || dlog.log) return;
  const list = drawerLogSources(st);
  const beside = arch.data && arch.data.pooler && arch.data.pooler.shares_server_with;
  const first = list.find((s) => s.id === (st.source || '')) || list.find((s) => s.node === beside && s.id === 'pgdog') || list[0];
  if (first) openDrawerLog(st, first);
  else paintDrawerLog(st);
  if (st.kind !== 'pooler' && looking) { await looking; if (dlog.key === key) paintDrawerLog(st); }
}

function openDrawerLog(st, s) {
  if (dlog.log) endLog(dlog.log);
  Object.assign(dlog, { key: drawerLogKey(st), node: s.node, source: s.id });
  dlog.log = startLog($('#arch-log-screen'), s, () => { if (dlog.log) paintDrawerLog(st); });
  paintDrawerLog(st);
}

function stopDrawerLog() {
  if (dlog.log) { endLog(dlog.log); try { dlog.log.xterm.dispose(); } catch (_) { /* gone */ } }
  Object.assign(dlog, { key: null, node: null, source: null, log: null });
}

function paintDrawerLog(st, looking) {
  const bar = $('#arch-log-bar');
  if (!bar) return;
  const l = dlog.log;
  const list = tm.sources || st.kind !== 'pooler' ? drawerLogSources(st) : [];
  $('#arch-log-screen').hidden = !l;
  const many = list.length > 1 ? `<div class="logs__group">${list.map((s) => `<button type="button" class="logs__src${s.node === dlog.node && s.id === dlog.source ? ' is-on' : ''}" data-dlog-node="${esc(s.node)}" data-dlog-src="${esc(s.id)}">${esc(s.label)}${st.kind === 'pooler' ? ` on ${esc(s.node)}` : ''}</button>`).join('')}</div>` : '';
  if (!l) {
    const names = ((arch.data && arch.data.nodes) || []).map((n) => n.name).join(', ');
    bar.innerHTML = looking ? '<p class="hint">Looking for the log on your servers…</p>'
      : `<p class="saybox saybox--warn">PgDog's log was not found. It is not running as a service or a Docker container on ${esc(names || 'any server')}, or a server could not be read over SSH. If PgDog runs on another server, add that server first.</p>
         <div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-dlog-look>Look again</button></div>`;
    return;
  }
  bar.innerHTML = `${many}
    <div class="logs__bar"><span class="logs__title"><i class="term__dot is-${esc(l.status)}"></i>${esc(l.label)}${st.kind === 'pooler' ? ` on ${esc(l.node)}` : ''}${l.paused ? ` <span class="chip chip--sm chip--warn">paused${l.held ? `, ${l.held} new` : ''}</span>` : ''}</span>
      <span class="logs__actions">${l.status === 'closed' ? '<button type="button" class="btn btn--secondary btn--sm" data-dlog-again>Follow again</button>' : `<button type="button" class="btn btn--ghost btn--sm" data-dlog-pause>${l.paused ? 'Resume' : 'Pause'}</button>`}
      <a class="btn btn--ghost btn--sm" href="#/logs?node=${encodeURIComponent(l.node)}&amp;source=${encodeURIComponent(l.source)}" data-arch-close>Full page</a></span></div>`;
}

function drawerLogClick(hit) {
  const st = arch.drawer;
  let b;
  if ((b = hit('[data-dlog-src]'))) {
    const s = drawerLogSources(st).find((x) => x.node === b.getAttribute('data-dlog-node') && x.id === b.getAttribute('data-dlog-src'));
    if (s) openDrawerLog(st, s);
    return true;
  }
  if (hit('[data-dlog-pause]')) { pauseLog(dlog.log); paintDrawerLog(st); return true; }
  if (hit('[data-dlog-again]')) { openDrawerLog(st, { node: dlog.node, id: dlog.source, label: dlog.log.label }); return true; }
  if (hit('[data-dlog-look]')) { tm.sources = null; dlog.key = null; mountDrawerLog(st); return true; }
  return false;
}

document.addEventListener('DOMContentLoaded', () => {
  flow.timer = setInterval(pollTraffic, TRAFFIC_EVERY);
});
document.addEventListener('ha:page', () => { setTimeout(pollTraffic, 50); });
