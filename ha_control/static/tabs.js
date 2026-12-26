/* ==========================================================================
   HA Control — tabs, pages of a list, and the card of a running job

   A tab is part of the address (#/performance/queries), so a reload, the
   back button and a link all land on the same one.
   ========================================================================== */
'use strict';

function subPage(fallback) {
  const m = /^#\/[a-z]+\/([a-z-]+)/.exec(location.hash || '');
  return m ? m[1] : fallback;
}

/* tabs: [{ id, label, count, tone, title }]; no count: nothing to show. */
function tabBar(page, tabs, current) {
  return `<nav class="tabs" aria-label="Sections of this page">${tabs.map((t) => `
    <a class="tabs__tab${t.id === current ? ' is-active' : ''}" href="#/${esc(page)}/${esc(t.id)}"${t.id === current ? ' aria-current="page"' : ''}>${esc(t.label)}${
  t.count ? `<span class="tabs__n${t.tone ? ` tabs__n--${esc(t.tone)}` : ''}"${t.title ? ` title="${esc(t.title)}"` : ''}>${esc(t.count)}</span>` : ''}</a>`).join('')}</nav>`;
}

/* Draw the tabs only when they changed: a redraw between pressing and
   letting go would lose the click. On a phone the open tab may be out of
   sight, so it is brought into view. */
function putTabs(box, html) {
  if (box.dataset.drawn === html) return;
  box.dataset.drawn = html;
  box.innerHTML = html;
  const on = box.querySelector('.is-active');
  const bar = box.querySelector('.tabs');
  if (on && bar) bar.scrollLeft = on.offsetLeft - bar.offsetLeft - (bar.clientWidth - on.offsetWidth) / 2;
}

/* The part of a list to show, and the pager under it. */
function pageOf(list, page, size) {
  const pages = Math.max(1, Math.ceil(list.length / size));
  const at = Math.min(Math.max(page, 1), pages);
  return { rows: list.slice((at - 1) * size, at * size), page: at, pages, total: list.length, size };
}

function pager(key, p) {
  if (p.pages <= 1) return '';
  const from = (p.page - 1) * p.size + 1;
  const near = [...new Set([1, p.page - 1, p.page, p.page + 1, p.pages])].filter((n) => n >= 1 && n <= p.pages).sort((a, b) => a - b);
  let last = 0;
  const nums = near.map((n) => {
    const gap = n - last > 1 ? '<span class="pager__gap">…</span>' : '';
    last = n;
    return `${gap}<button type="button" class="pager__n${n === p.page ? ' is-on' : ''}" data-pager="${esc(key)}" data-to="${n}"${n === p.page ? ' aria-current="page"' : ''} aria-label="Page ${n}">${n}</button>`;
  }).join('');
  const step = (to, label, off) => `<button type="button" class="btn btn--secondary btn--xs" data-pager="${esc(key)}" data-to="${to}"${off ? ' disabled' : ''}>${label}</button>`;
  return `<div class="pager"><span class="pager__of">${from}–${Math.min(p.page * p.size, p.total)} of ${p.total.toLocaleString()}</span>
    <span class="pager__nav">${step(p.page - 1, 'Previous', p.page === 1)}${nums}${step(p.page + 1, 'Next', p.page === p.pages)}</span></div>`;
}

/* Chips that filter a list: items is [[value, label, count]]. */
function filterChips(name, items, current) {
  return `<div class="fchips" role="group">${items.map(([v, label, n]) => `
    <button type="button" class="fchip${v === current ? ' is-on' : ''}" data-${esc(name)}="${esc(v)}" aria-pressed="${v === current}">${esc(label)}${n === undefined ? '' : `<span class="fchip__n">${esc(n)}</span>`}</button>`).join('')}</div>`;
}

/* One look for every job. "Done" is only said when all of it is done: a
   step that could not finish turns the card amber and says what is left. */
function jobVerdict(j) {
  const left = (j.result && j.result.unfinished) || [];
  if (j.state === 'ok' && left.length) {
    return { tone: 'warn', title: 'Done, with something left to look at', chip: `${left.length} step${left.length > 1 ? 's' : ''} did not finish`, toast: 'finished, with something left to look at', kind: 'warn' };
  }
  if (j.state === 'ok') return { tone: 'ok', title: 'Done', chip: 'everything worked', toast: 'done', kind: 'ok' };
  if (j.state === 'failed') return { tone: 'bad', title: 'It did not work', chip: 'stopped', toast: 'it did not work', kind: 'bad' };
  return { tone: 'warn', title: 'Working on it', chip: 'running' };
}

function jobCard(j, closeAttr) {
  const v = jobVerdict(j);
  const undo = (j.result && j.result.undo) || [];
  const close = `<button type="button" class="btn btn--ghost btn--sm" ${closeAttr}>Close</button>`;
  const undone = undo.length ? `<p class="hint">To undo it later, run <code>${esc(undo.join(' '))}</code>. It is also in the Activity log.</p>` : '';
  if (v.tone === 'ok') {
    const secs = (j.steps || []).reduce((a, s) => a + (s.seconds || 0), 0);
    return `<div class="jobdone"><span class="jobdone__icon">✓</span><details class="jobdone__text"><summary><b>Done.</b> ${j.steps.length} step${j.steps.length === 1 ? '' : 's'} finished in ${secs.toFixed(1)}s. <span class="link">Details</span></summary>${stepTracker(j)}</details>${close}</div>${undone}`;
  }
  // The step that failed says why; once is enough.
  const told = (j.steps || []).some((s) => s.detail && (s.state === 'failed' || s.state === 'warn') && (j.error || '').includes(s.detail));
  return `<div class="plan"><div class="plan__head"><span class="plan__title">${esc(v.title)}</span>
      <span class="chip chip--${v.tone}"><i class="chip__dot"></i>${esc(v.chip)}</span></div>${stepTracker(j)}</div>
    ${j.error && !told ? `<div class="blocked"><p class="blocked__msg">${esc(j.error)}</p></div>` : ''}${undone}
    ${j.state === 'running' ? '<p class="hint">You can leave this page; it carries on.</p>' : `<div class="actions actions--start">${close}</div>`}`;
}
