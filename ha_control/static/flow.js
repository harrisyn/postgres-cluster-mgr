/* ==========================================================================
   HA Control — preview, confirm, watch

   Every change works the same way: ask the server what it would do, show
   the steps, have the name typed where something restarts or goes away,
   then follow the job. `planFlow` does that inside one box.
   ========================================================================== */
'use strict';

/* opts: { plan, run, body(), label, danger, onRun(job), onDone(job), onCancel() } */
function planFlow(box, opts) {
  const send = (path, extra) => api(path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(Object.assign({}, opts.body(), extra)),
  });
  let ran = false;
  const cancel = () => { box.innerHTML = ''; if (opts.onCancel) opts.onCancel(ran); };

  function show(html) { box.innerHTML = html; }

  function failed(message) {
    show(`<div class="blocked"><div class="blocked__head"><span class="blocked__icon">✕</span><h3 class="blocked__title">This can not run yet</h3></div><p class="blocked__msg">${esc(message)}</p></div>
      <div class="actions actions--start"><button type="button" class="btn btn--ghost btn--sm" data-flow="cancel">Close</button></div>`);
  }

  function preview(p) {
    show(`<div class="plan">
        <div class="plan__head"><span class="plan__title">What will happen</span></div>
        <ol class="pf__steps">${p.steps.map((s) => `<li><b>${esc(s.name)}</b><span>${esc(s.description)}</span></li>`).join('')}</ol>
      </div>
      ${p.warnings.map((w) => `<div class="notice notice--warning pf__gap"><div class="notice__icon">!</div><p class="notice__detail">${esc(w)}</p></div>`).join('')}
      <div class="confirm">
        ${p.confirm ? `<label class="confirm__label">Type <b>${esc(p.confirm)}</b> to go ahead</label>` : ''}
        <div class="confirm__row">
          ${p.confirm ? '<input class="field__input" data-flow-confirm autocomplete="off" spellcheck="false" aria-label="Confirmation">' : ''}
          <button type="button" class="btn ${opts.danger ? 'btn--danger' : 'btn--primary'} btn--sm" data-flow="go">${esc(opts.label)}</button>
          <button type="button" class="btn btn--ghost btn--sm" data-flow="cancel">Not now</button>
        </div>
      </div>`);
  }

  function progress(j) { show(jobCard(j, 'data-flow="cancel"')); }

  function watch(job) {
    ran = true;
    progress(job);
    if (opts.onRun) opts.onRun(job);
    const timer = setInterval(async () => {
      let j;
      try { j = await api(`/api/jobs/${job.id}`); } catch (_) { return; }
      progress(j);
      if (j.state === 'running') return;
      clearInterval(timer);
      const v = jobVerdict(j);
      toast(v.toast, v.kind);
      if (opts.onDone) opts.onDone(j);
      changed(j);
    }, 1200);
  }

  box.onclick = async (e) => {
    const b = e.target.closest('[data-flow]');
    if (!b) return;
    if (b.dataset.flow === 'cancel') { cancel(); return; }
    const typed = box.querySelector('[data-flow-confirm]');
    busy(b, true);
    try { watch(await send(opts.run, { confirm: typed ? typed.value.trim() : '' })); }
    catch (err) { busy(b, false); toast(err.message, 'bad'); }
  };
  show('<div class="skeleton" style="height:60px;margin-top:12px"></div>');
  send(opts.plan, {}).then(preview).catch((err) => failed(err.message));
}
