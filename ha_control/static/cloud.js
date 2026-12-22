/* ==========================================================================
   HA Control — the Cloud servers page

   Same rules as app.js. A provider's key is sent once and never comes
   back; the server checks every choice made here again.
   ========================================================================== */
'use strict';

const cl = { data: null, error: null, form: null, cats: {}, connect: null, all: false, timer: null };

const CL_HOW = {
  digitalocean: ['https://cloud.digitalocean.com/account/api/tokens', 'Choose "Generate New Token", then "Custom Scopes", and tick the rights below.'],
  hetzner: ['https://console.hetzner.com/projects', 'Make a project only for this cluster. In it, open Security, then API tokens, and create one with "Read & Write".'],
};

function clMoney(n, cur) {
  try { return new Intl.NumberFormat(undefined, { style: 'currency', currency: cur }).format(n); } catch (_) { return `${Number(n).toFixed(2)} ${cur}`; }
}

async function loadCloud() {
  try { cl.data = await api('/api/cloud'); cl.error = null; } catch (err) { cl.error = err.message; }
  renderCloudServers();
  // A form that is being filled in, or a running plan, is left alone.
  if (!$('#cloud-launch').childElementCount || !cl.form) renderCloudLaunch();
  if (!cl.connect) renderCloudAccounts();
}

/* ----------------------------------------------------------- the servers -- */

function renderCloudServers() {
  const box = $('#cloud-servers');
  const d = cl.data;
  if (!d) { box.innerHTML = cl.error ? `<p class="hint">${esc(cl.error)}</p>` : '<div class="skeleton" style="height:60px"></div>'; return; }
  $('#panel-cloud-servers').hidden = !d.servers.length && !d.problems.length;
  const chip = (s) => {
    if (s.gone) return '<span class="chip chip--bad"><i class="chip__dot"></i>gone at the provider</span>';
    if (!s.in_cluster) return '<span class="chip chip--warn"><i class="chip__dot"></i>not in the cluster</span>';
    if (s.ready === null) return '<span class="chip chip--warn"><i class="chip__dot"></i>unknown</span>';
    return s.ready ? '<span class="chip chip--ok"><i class="chip__dot"></i>running</span>' : '<span class="chip chip--bad"><i class="chip__dot"></i>switched off</span>';
  };
  const total = {};
  d.servers.forEach((s) => { if (s.price && !s.gone) total[s.currency] = (total[s.currency] || 0) + s.price; });
  const stray = d.servers.filter((s) => !s.in_cluster && !s.gone);
  box.innerHTML = `
    ${d.problems.map((p) => `<div class="notice notice--warning"><div class="notice__icon">!</div><p class="notice__detail">${esc(p)}</p></div>`).join('')}
    ${stray.length ? `<div class="notice notice--warning"><div class="notice__icon">!</div><div><h3 class="notice__title">${esc(stray.map((s) => s.name).join(', '))} is paid for, but not used</h3><p class="notice__detail">Its launch is still going on or did not finish. If nothing is running, delete it and launch it again.</p></div></div>` : ''}
    <div class="pf__scroll"><table class="pf__table"><thead><tr><th>Server</th><th>Where</th><th>Address</th><th>State</th><th class="is-num">A month</th><th></th></tr></thead><tbody>
    ${d.servers.map((s, i) => `<tr><td><b>${esc(s.name)}</b>${s.primary ? '<br><span class="hint">primary</span>' : ''}</td><td>${esc(s.label)}<br><span class="hint">${esc(s.region)}, ${esc(s.size)}</span></td><td class="mono">${esc(s.public_ip || '—')}</td><td>${chip(s)}</td><td class="is-num">${s.price ? esc(clMoney(s.price, s.currency)) : '—'}</td>
      <td class="is-num">${state.readOnly ? '' : `<button type="button" class="btn btn--ghost btn--sm" data-cl-del="${i}">Delete</button>`}</td></tr>`).join('')}
    </tbody></table></div>
    <div class="actions actions--start"><span class="hint">${Object.keys(total).length ? `About ${Object.entries(total).map(([c, n]) => esc(clMoney(n, c))).join(' and ')} a month together, before tax. ` : ''}${d.console ? `Signing in is only possible from this console, at ${esc(d.console.split('/')[0])}.` : ''}</span>
      ${!state.readOnly && d.servers.some((s) => s.in_cluster) ? '<button type="button" class="btn btn--ghost btn--sm" data-cl="moved">The console has moved</button>' : ''}</div>`;
}

/* ---------------------------------------------------------- the accounts -- */

function renderCloudAccounts() {
  const box = $('#cloud-accounts');
  const d = cl.data;
  if (!d) return;
  box.innerHTML = d.accounts.map((a) => {
    const on = a.connected;
    const head = `<div class="dl__row"><span class="dl__k">${esc(a.label)}</span><span class="dl__v">${on ? `<span class="chip chip--ok"><i class="chip__dot"></i>connected</span> <span class="hint">key ${esc(a.fingerprint)}</span>` : 'Not connected'}
      ${state.readOnly ? '' : (on ? `<button type="button" class="btn btn--ghost btn--sm" data-cl-connect="${esc(a.id)}">New key</button><button type="button" class="btn btn--ghost btn--sm" data-cl-off="${esc(a.id)}">Disconnect</button>` : `<button type="button" class="btn btn--secondary btn--sm" data-cl-connect="${esc(a.id)}">Connect</button>`)}</span></div>`;
    if (cl.connect !== a.id) return head;
    const how = CL_HOW[a.id];
    return `${head}<div class="cl__connect">
      <p class="pf__p"><a class="link" href="${how[0]}" target="_blank" rel="noopener noreferrer">Open ${esc(a.label)}</a> and create a key. ${esc(how[1])}</p>
      ${a.needs.length > 1 ? `<details class="pf__more"><summary>The ${a.needs.length} rights it needs</summary><p class="mono hint">${a.needs.map(esc).join(', ')}</p></details>` : ''}
      <label class="field pf__gap"><span class="field__label">Key</span><input class="field__input" id="cl-key" type="password" autocomplete="off" spellcheck="false"><span class="hint pf__tilehint">It is tried once, stored encrypted, and never shown again.</span></label>
      <div class="actions actions--start"><button type="button" class="btn btn--primary btn--sm" data-cl="save">Connect</button><button type="button" class="btn btn--ghost btn--sm" data-cl="noconnect">Cancel</button></div></div>`;
  }).join('');
}

/* ------------------------------------------------------------- launching -- */

function clBest(cat, region) {
  const fits = cat.sizes.filter((s) => s.fits && s.prices[region]);
  return fits.sort((a, b) => a.prices[region] - b.prices[region])[0] || null;
}

async function clCatalog(id) {
  if (cl.cats[id]) return;
  try { cl.cats[id] = await pfPost('/api/cloud/catalog', { provider: id }); } catch (err) { cl.cats[id] = { error: err.message }; }
}

function renderCloudLaunch() {
  const box = $('#cloud-launch');
  const d = cl.data;
  if (!d) return;
  const on = d.accounts.filter((a) => a.connected);
  if (state.readOnly) { box.innerHTML = '<p class="hint">This console is read-only.</p>'; return; }
  if (!on.length) { box.innerHTML = '<p class="pf__p">Connect an account below first. You see the price before anything is created.</p>'; return; }
  if (!cl.form) {
    box.innerHTML = `<p class="pf__p">${d.standby ? 'The new server gets PostgreSQL and a copy of your data, and then follows your primary. It can take over if the primary dies.' : 'You get a blank server that is locked down and ready. The guided setup then turns it into your database server.'}</p>
      <div class="actions actions--start"><button type="button" class="btn btn--primary btn--sm" data-cl="new">Launch a server</button></div>`;
    return;
  }
  const f = cl.form;
  const cat = cl.cats[f.provider];
  const pick = on.length > 1 ? `<label class="field"><span class="field__label">Provider</span><select class="field__input" id="cl-provider">${on.map((a) => `<option value="${esc(a.id)}"${a.id === f.provider ? ' selected' : ''}>${esc(a.label)}</option>`).join('')}</select></label>` : '';
  const quit = '<button type="button" class="btn btn--ghost btn--sm" data-cl="quit">Cancel</button>';
  if (!cat) { box.innerHTML = `${pick}<div class="skeleton" style="height:120px"></div>`; return; }
  if (cat.error) { box.innerHTML = `${pick}<div class="blocked"><p class="blocked__msg">${esc(cat.error)}</p></div><div class="actions actions--start">${quit}</div>`; return; }
  if (!cat.regions.some((r) => r.id === f.region)) f.region = (cat.regions.find((r) => clBest(cat, r.id)) || cat.regions[0] || {}).id;
  const here = cat.sizes.filter((s) => s.prices[f.region]).sort((a, b) => a.prices[f.region] - b.prices[f.region]);
  const best = clBest(cat, f.region);
  if (!here.some((s) => s.id === f.size)) f.size = (best || here[0] || {}).id;
  const fit = here.filter((s) => s.fits);
  const shown = cl.all ? here : (fit.length ? fit : here).slice(0, 5);
  const row = (s) => `<label class="choice${s.id === f.size ? ' is-on' : ''}"><input type="radio" name="cl-size" value="${esc(s.id)}"${s.id === f.size ? ' checked' : ''}>
    <span class="choice__title">${esc(clMoney(s.prices[f.region], s.currency))} a month${best && s.id === best.id ? ' <span class="chip chip--ok">recommended</span>' : ''}</span>
    <p class="choice__desc">${esc(s.cpus)} ${s.dedicated ? 'dedicated ' : ''}CPUs, ${esc(+s.memory_gb.toFixed(1))} GB memory, ${esc(s.disk_gb)} GB disk${s.fits ? '' : '. Small for your data'}</p></label>`;
  box.innerHTML = `
    <div class="formgrid formgrid--two">${pick}
      <label class="field"><span class="field__label">Name</span><input class="field__input" id="cl-name" value="${esc(f.name)}" autocomplete="off" spellcheck="false" maxlength="42"><span class="hint pf__tilehint">Small letters, digits and dashes.</span></label>
      <label class="field"><span class="field__label">Where</span><select class="field__input" id="cl-region">${cat.regions.map((r) => `<option value="${esc(r.id)}"${r.id === f.region ? ' selected' : ''}>${esc(r.name)}</option>`).join('')}</select><span class="hint pf__tilehint">Close to your applications is fastest.</span></label>
    </div>
    <p class="micro" style="margin-top:20px">Size</p>
    <p class="hint">${cat.needs.data_bytes ? `Your data is ${esc(bytes(cat.needs.data_bytes))} today. ` : ''}We look for at least ${esc(cat.needs.memory_gb)} GB memory and ${esc(cat.needs.disk_gb)} GB disk, so there is room to grow, and recommend the cheapest that has it.</p>
    <div class="choices pf__gap">${shown.map(row).join('')}</div>
    ${here.length > shown.length || cl.all ? `<button type="button" class="btn btn--ghost btn--sm" data-cl="all">${cl.all ? 'Show fewer' : `Show all ${here.length} sizes`}</button>` : ''}
    <div class="actions actions--start"><button type="button" class="btn btn--primary btn--sm" data-cl="plan">Show me what will happen</button>${quit}</div>
    <div id="cloud-launch-flow"></div>`;
}

async function clOpen(provider) {
  const taken = cl.data.servers.map((s) => s.name).concat(cl.data.names);
  let n = 1;
  while (taken.includes(`db-${n}`)) n += 1;
  cl.form = { provider, name: (cl.form && cl.form.name) || `db-${n}`, region: '', size: '' };
  renderCloudLaunch();
  await clCatalog(provider);
  renderCloudLaunch();
}

/* --------------------------------------------------------------- events -- */

document.addEventListener('input', (e) => { if (e.target.id === 'cl-name') cl.form.name = e.target.value.trim(); });

document.addEventListener('change', (e) => {
  if (e.target.id === 'cl-provider') { cl.all = false; clOpen(e.target.value); }
  if (e.target.id === 'cl-region') { cl.form.region = e.target.value; renderCloudLaunch(); }
  if (e.target.name === 'cl-size') { cl.form.size = e.target.value; renderCloudLaunch(); }
});

document.addEventListener('click', async (e) => {
  const at = (sel) => (e.target.closest ? e.target.closest(sel) : null);
  let b;
  if ((b = at('[data-cl-connect]'))) { cl.connect = b.dataset.clConnect; renderCloudAccounts(); $('#cl-key').focus(); return; }
  if ((b = at('[data-cl-off]'))) {
    busy(b, true);
    try { await pfPost('/api/cloud/account', { provider: b.dataset.clOff, remove: true }); toast('disconnected', 'ok'); } catch (err) { toast(err.message, 'bad'); }
    cl.form = null;
    await loadCloud();
    return;
  }
  if ((b = at('[data-cl-del]'))) {
    const s = cl.data.servers[Number(b.dataset.clDel)];
    planFlow($('#cloud-flow'), { plan: '/api/cloud/delete/plan', run: '/api/cloud/delete', body: () => ({ provider: s.provider, id: s.id }), label: `Delete ${s.name}`, danger: true, onDone: loadCloud });
    return;
  }
  if (!(b = at('[data-cl]'))) return;
  const what = b.dataset.cl;
  if (what === 'noconnect') { cl.connect = null; renderCloudAccounts(); }
  if (what === 'save') {
    busy(b, true);
    const provider = cl.connect;
    try {
      await pfPost('/api/cloud/account', { provider, key: $('#cl-key').value.trim() });
      toast('connected', 'ok');
      cl.connect = null;
      delete cl.cats[provider];
      await loadCloud();
    } catch (err) { busy(b, false); toast(err.message, 'bad'); }
  }
  if (what === 'new') clOpen(cl.data.accounts.find((a) => a.connected).id);
  if (what === 'quit') { cl.form = null; cl.cats = {}; renderCloudLaunch(); }
  if (what === 'all') { cl.all = !cl.all; renderCloudLaunch(); }
  if (what === 'moved') planFlow($('#cloud-flow'), { plan: '/api/cloud/access/plan', run: '/api/cloud/access', body: () => ({}), label: 'Look and close', onDone: loadCloud });
  if (what === 'plan') {
    const f = Object.assign({}, cl.form);
    planFlow($('#cloud-launch-flow'), { plan: '/api/cloud/launch/plan', run: '/api/cloud/launch', body: () => f, label: 'Launch it', onDone: loadCloud });
  }
});

document.addEventListener('ha:page', (e) => {
  clearInterval(cl.timer);
  if (e.detail !== 'cloud') return;
  loadCloud();
  cl.timer = setInterval(() => { if (!document.hidden) loadCloud(); }, 15000);
});
