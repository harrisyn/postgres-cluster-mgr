/* ==========================================================================
   HA Control — a line over time that can be read and zoomed

   lineChart() returns the markup; drawCharts() fills every chart on screen
   to the width it has. Move over it to read a moment, drag to look closer,
   or use the arrow keys and Enter. On a phone, tap a moment.
   ========================================================================== */
'use strict';

const charts = new Map();       // id -> { options, box }

/* o: { points: [{at, mean_ms, …}], from, to, step (s), value(p), peak(p),
        format(v), label, tip(p), height, onZoom(from, to), onPick(p) } */
function lineChart(id, o) {
  charts.set(id, { o, at: null });
  return `<div class="chart" data-chart="${esc(id)}" style="height:${Number(o.height) || 220}px"></div>`;
}

function chartTop(max) {
  if (!(max > 0)) return { top: 1, step: 0.5 };
  const raw = max / 4;
  const p = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((x) => x * p).find((x) => x >= raw * 0.999);
  return { top: Math.ceil(max / step - 1e-9) * step, step };
}

const chartOffset = (t) => new Date(t * 1000).getTimezoneOffset() * 60;
const chartClock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const chartDay = (t) => new Date(t * 1000).toLocaleDateString([], { day: 'numeric', month: 'short' });

/* Round moments of the reader's own clock. */
function chartTicks(from, to, most) {
  const s = [300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 432000, 864000]
    .find((x) => (to - from) / x <= most) || 864000;
  const out = [];
  const off = chartOffset(from);
  for (let t = Math.ceil((from - off) / s) * s + off; t <= to; t += s) {
    const midnight = (t - chartOffset(t)) % 86400 === 0;
    out.push([t, midnight || s >= 86400 ? chartDay(t) : chartClock(t)]);
  }
  return out;
}

/* A moment, or the stretch of time a point stands for. */
function chartWhen(at, step) {
  if (step >= 86400) return chartDay(at);
  return step >= 3600 ? `${chartDay(at)}, ${chartClock(at)} to ${chartClock(at + step)}` : `${chartDay(at)}, ${chartClock(at)}`;
}

function drawCharts() {
  charts.forEach((c, id) => {
    const box = document.querySelector(`[data-chart="${CSS.escape(id)}"]`);
    if (!box) { charts.delete(id); return; }
    if (box.clientWidth) drawChart(c, box);
  });
}

function drawChart(c, box) {
  const { o } = c;
  const W = box.clientWidth, H = box.clientHeight;
  const pts = o.points.filter((p) => o.value(p) !== null && o.value(p) !== undefined);
  const { top, step: grid } = chartTop(Math.max(0, ...pts.map((p) => Math.max(o.value(p), o.peak ? o.peak(p) : 0))));
  const marks = [];
  for (let v = 0; v <= top + grid / 2; v += grid) marks.push(v);
  const names = marks.map((v) => (v ? o.format(v) : '0'));
  const L = Math.max(...names.map((n) => n.length)) * 6.6 + 12, R = 8, T = 10, B = 24;
  const x = (t) => L + ((t - o.from) / Math.max(1, o.to - o.from)) * (W - L - R);
  const y = (v) => H - B - (v / top) * (H - T - B);
  // A point stands for a stretch of time and is drawn in the middle of it.
  const mid = (p) => Math.min(Math.max(p.at + o.step / 2, o.from), o.to);
  const runs = [];
  pts.forEach((p, i) => {
    if (!i || p.at - pts[i - 1].at > o.step * 2.5) runs.push([]);
    runs[runs.length - 1].push(p);
  });
  const f = (n) => n.toFixed(1);
  const line = (run, of) => run.map((p, i) => `${i ? 'L' : 'M'}${f(x(mid(p)))},${f(y(of(p)))}`).join('');
  const back = (run, of) => run.slice().reverse().map((p) => `L${f(x(mid(p)))},${f(y(of(p)))}`).join('');
  c.geo = { pts, x, y, mid, L, R, T, B, W, H };
  box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" tabindex="0" role="application" aria-label="${esc(`${o.label}. Arrow keys read it${o.onZoom ? ', Enter looks closer' : ''}.`)}">
    ${marks.map((v, i) => `<line class="chart__grid" x1="${f(L)}" x2="${W - R}" y1="${f(y(v))}" y2="${f(y(v))}"/><text class="chart__text" x="${f(L - 8)}" y="${f(y(v) + 4)}" text-anchor="end">${esc(names[i])}</text>`).join('')}
    ${chartTicks(o.from, o.to, Math.max(2, Math.floor((W - L) / 84))).filter(([t]) => x(t) > L + 14 && x(t) < W - 20).map(([t, n]) => `<text class="chart__text" x="${f(x(t))}" y="${H - 6}" text-anchor="middle">${esc(n)}</text>`).join('')}
    ${o.peak ? runs.map((r) => (r.length > 1 ? `<path class="chart__peak" d="${line(r, o.peak)}${back(r, o.value)}Z"/>` : '')).join('') : ''}
    ${runs.map((r) => (r.length > 1 ? `<path class="chart__line" d="${line(r, o.value)}"/>` : `<circle class="chart__dot" cx="${f(x(mid(r[0])))}" cy="${f(y(o.value(r[0])))}" r="2.5"/>`)).join('')}
    <rect class="chart__pick" y="${T}" height="${H - T - B}" hidden/><line class="chart__hair" y1="${T}" y2="${H - B}" hidden/><circle class="chart__at" r="4.5" hidden/>
  </svg><div class="chart__tip" role="status" hidden></div>`;
  if (c.at !== null) chartRead(c, box, c.at);
}

function chartShow(el, on) { if (on) el.removeAttribute('hidden'); else el.setAttribute('hidden', ''); }

function chartRead(c, box, i) {
  const g = c.geo;
  const hair = box.querySelector('.chart__hair'), dot = box.querySelector('.chart__at'), tip = box.querySelector('.chart__tip');
  const p = i === null ? null : g.pts[i];
  c.at = p ? i : null;
  [hair, dot, tip].forEach((e) => chartShow(e, !!p));
  if (!p) return;
  const px = g.x(g.mid(p));
  hair.setAttribute('x1', px); hair.setAttribute('x2', px);
  dot.setAttribute('cx', px); dot.setAttribute('cy', g.y(c.o.value(p)));
  tip.innerHTML = `<b>${esc(chartWhen(p.at, c.o.step))}</b>${c.o.tip(p).map(([v, k]) => `<span><strong>${esc(v)}</strong> ${esc(k)}</span>`).join('')}`;
  const w = tip.offsetWidth;
  tip.style.left = `${Math.max(0, Math.min(g.W - w, px + 14 + w > g.W ? px - w - 14 : px + 14))}px`;
}

function chartNearest(c, px) {
  let best = null, d = Infinity;
  c.geo.pts.forEach((p, i) => { const n = Math.abs(c.geo.x(c.geo.mid(p)) - px); if (n < d) { d = n; best = i; } });
  return best;
}

function chartOf(target) {
  const box = target && target.closest ? target.closest('[data-chart]') : null;
  const c = box && charts.get(box.dataset.chart);
  return c && c.geo ? { c, box } : null;
}

(() => {
  let drag = null, over = null;
  const at = (box, e) => e.clientX - box.getBoundingClientRect().left;
  const time = (g, px) => Math.min(1, Math.max(0, (px - g.L) / (g.W - g.L - g.R)));
  document.addEventListener('pointermove', (e) => {
    if (drag) {
      const { c, box, from } = drag, g = c.geo;
      const px = Math.min(g.W - g.R, Math.max(g.L, at(box, e)));
      const pick = box.querySelector('.chart__pick');
      if (!pick) { drag = null; return; }
      drag.to = px;
      chartShow(pick, Math.abs(px - from) > 6);
      pick.setAttribute('x', Math.min(px, from)); pick.setAttribute('width', Math.abs(px - from));
      chartRead(c, box, chartNearest(c, px));
      return;
    }
    const hit = chartOf(e.target);
    if (over && (!hit || hit.box !== over.box)) { if (e.pointerType === 'mouse') chartRead(over.c, over.box, null); over = null; }
    if (!hit || e.pointerType !== 'mouse') return;
    over = hit;
    chartRead(hit.c, hit.box, chartNearest(hit.c, at(hit.box, e)));
  });
  document.addEventListener('pointerdown', (e) => {
    const hit = chartOf(e.target);
    if (!hit || e.button) return;
    // A finger scrolls the page; only a mouse draws a stretch of time.
    if (e.pointerType === 'mouse' && hit.c.o.onZoom) {
      e.preventDefault();
      hit.box.querySelector('svg').focus({ preventScroll: true });
      const from = Math.max(hit.c.geo.L, at(hit.box, e));
      drag = { ...hit, from, to: from };
    }
  });
  document.addEventListener('pointerup', () => {
    if (!drag) return;
    const { c, box, from, to } = drag, g = c.geo;
    drag = null;
    const pick = box.querySelector('.chart__pick');
    if (pick) chartShow(pick, false);
    if (Math.abs(to - from) <= 6) return;       // a click, handled below
    const [a, b] = [time(g, Math.min(from, to)), time(g, Math.max(from, to))];
    c.zoomed = Date.now();
    c.o.onZoom(c.o.from + a * (c.o.to - c.o.from), c.o.from + b * (c.o.to - c.o.from));
  });
  document.addEventListener('pointercancel', () => { drag = null; });
  document.addEventListener('click', (e) => {
    const hit = chartOf(e.target);
    if (!hit || (hit.c.zoomed && Date.now() - hit.c.zoomed < 400)) return;
    const i = chartNearest(hit.c, at(hit.box, e));
    chartRead(hit.c, hit.box, i);
    if (i !== null && hit.c.o.onPick) hit.c.o.onPick(hit.c.geo.pts[i]);
  });
  document.addEventListener('keydown', (e) => {
    const hit = chartOf(e.target);
    if (!hit || !hit.c.geo.pts.length) return;
    const { c, box } = hit, n = c.geo.pts.length;
    const to = { ArrowLeft: c.at === null ? n - 1 : c.at - 1, ArrowRight: c.at === null ? 0 : c.at + 1, Home: 0, End: n - 1 }[e.key];
    if (to !== undefined) { e.preventDefault(); chartRead(c, box, Math.min(n - 1, Math.max(0, to))); }
    else if (e.key === 'Escape') chartRead(c, box, null);
    else if (e.key === 'Enter' && c.at !== null && c.o.onZoom) {
      const p = c.geo.pts[c.at];
      c.o.onZoom(p.at, p.at + c.o.step);
    }
  });
  let wait = null;
  window.addEventListener('resize', () => { clearTimeout(wait); wait = setTimeout(drawCharts, 120); });
})();
