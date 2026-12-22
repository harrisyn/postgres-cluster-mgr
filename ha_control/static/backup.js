/* ==========================================================================
   HA Control — the Backups page and zero-loss replication

   Same rules as app.js. The passphrase is made here, in the browser, and
   sent once; the server never sends it back.
   ========================================================================== */
'use strict';

const bk = { data: null, error: null, edit: false, form: null, phrase: '', sync: null, busy: false, timer: null };

const BK_PRESETS = {
  aws: ['Amazon S3', 's3.eu-central-1.amazonaws.com', 'eu-central-1'],
  spaces: ['DigitalOcean Spaces', 'fra1.digitaloceanspaces.com', 'fra1'],
  r2: ['Cloudflare R2', 'ACCOUNT.r2.cloudflarestorage.com', 'auto'],
  b2: ['Backblaze B2', 's3.eu-central-003.backblazeb2.com', 'eu-central-003'],
  other: ['Another one', '', ''],
};

function bkPhrase() {
  const abc = 'abcdefghjkmnpqrstuvwxyz23456789';
  const out = [];
  while (out.length < 30) {
    for (const x of crypto.getRandomValues(new Uint8Array(40))) {
      // Reject the tail, so that every letter is equally likely.
      if (x < 256 - (256 % abc.length) && out.length < 30) out.push(abc[x % abc.length]);
    }
  }
  return out.join('').match(/.{5}/g).join('-');
}

function bkAge(at) {
  const h = (Date.now() / 1000 - at) / 3600;
  if (h < 1) return 'less than an hour ago';
  if (h < 48) return `${Math.round(h)} hour${Math.round(h) === 1 ? '' : 's'} ago`;
  return `${Math.round(h / 24)} days ago`;
}
function bkTook(s) { return s < 90 ? `${Math.round(s)} s` : (s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} hours`); }

async function loadBackup() {
  try { bk.data = await api('/api/backup'); bk.error = null; } catch (err) { bk.error = err.message; }
  renderBackupTop(); renderBackupList();
  if (!$('#backup-form').childElementCount || !bk.edit) renderBackupForm();
}

function renderBackupTop() {
  const box = $('#backup-top');
  const d = bk.data;
  if (!d) { box.innerHTML = bk.error ? `<p class="hint">${esc(bk.error)}</p>` : '<div class="skeleton" style="height:100px"></div>'; return; }
  setBadge('backups', d.enabled && (d.error || (d.test && !d.test.ok)) ? 1 : 0);
  if (!d.enabled) {
    box.innerHTML = `<div class="notice notice--warning"><div class="notice__icon">!</div><div><h3 class="notice__title">Nothing is being backed up</h3>
      <p class="notice__detail">A standby protects you when a server dies, but a mistake, such as a deleted table, reaches the standby within a second. Only a backup can undo that.</p></div></div>`;
    return;
  }
  const last = d.backups[0];
  const t = d.test;
  const tile = (k, v, cls, hint) => `<div class="stat"><span class="stat__k">${esc(k)}</span><span class="stat__v ${cls}">${esc(v)}</span><span class="hint pf__tilehint">${esc(hint)}</span></div>`;
  const old = last && Date.now() / 1000 - last.at > 36 * 3600;
  const oldest = d.backups.length ? d.backups[d.backups.length - 1].at : null;
  box.innerHTML = `
    <div class="stats">
      ${tile('Last backup', last ? bkAge(last.at) : 'None yet', last ? (old ? 'is-bad' : 'is-ok') : 'is-warn', last ? `${bytes(last.bytes)}, took ${bkTook(last.seconds)}` : 'the first one is on its way')}
      ${tile('Last restore test', t ? (t.ok ? 'Passed' : 'Failed') : 'Not yet', t ? (t.ok ? 'is-ok' : 'is-bad') : '', t ? `${bkAge(t.at)}${t.ok ? `, every table in ${t.databases.length} database${t.databases.length === 1 ? '' : 's'} was read` : ''}` : 'it follows the first backup')}
      ${tile('You can go back to', oldest ? new Date(oldest * 1000).toLocaleDateString() : '—', '', oldest ? 'any moment since then' : 'nothing yet')}
    </div>
    ${d.running ? `<div class="notice pf__gap"><div><i class="spinner"></i></div><div><h3 class="notice__title">A ${esc(d.running.what)} is running</h3><p class="notice__detail">Started ${esc(bkAge(d.running.since))}. Your applications keep working.</p></div></div>` : ''}
    ${d.error ? `<div class="blocked"><div class="blocked__head"><span class="blocked__icon">!</span><h3 class="blocked__title">The last try did not work</h3></div><p class="blocked__msg">${esc(d.error)}</p><p class="hint">It is tried again every hour.</p></div>` : ''}
    ${d.not_ready.length ? `<div class="notice notice--warning pf__gap"><div class="notice__icon">!</div><div><h3 class="notice__title">${esc(d.not_ready.join(', '))} can not take over the backups yet</h3><p class="notice__detail">It joined later. Open the settings below and save them again to include it.</p></div></div>` : ''}
    ${state.readOnly || d.running ? '' : `<div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-bk-run="backup">Back up now</button>${last ? '<button type="button" class="btn btn--secondary btn--sm" data-bk-run="test">Test a restore now</button>' : ''}</div>`}`;
}

function renderBackupList() {
  const box = $('#backup-list');
  const d = bk.data;
  $('#panel-backup-list').hidden = !(d && d.enabled);
  if (!d || !d.enabled) return;
  if (!d.backups.length) { box.innerHTML = '<p class="hint">None yet.</p>'; return; }
  box.innerHTML = `<div class="pf__scroll"><table class="pf__table"><thead><tr><th>Finished</th><th>Kind</th><th class="is-num">Database size</th><th class="is-num">Took</th></tr></thead><tbody>
    ${d.backups.slice(0, 20).map((b) => `<tr><td>${esc(new Date(b.at * 1000).toLocaleString())}</td><td>${b.type === 'full' ? 'Everything' : 'What changed since the last full one'}</td><td class="is-num">${bytes(b.bytes)}</td><td class="is-num">${bkTook(b.seconds)}</td></tr>`).join('')}
    </tbody></table></div>`;
}

function renderBackupForm() {
  const box = $('#backup-form');
  const d = bk.data;
  if (!d) return;
  if (state.readOnly) { box.innerHTML = '<p class="hint">This console is read-only.</p>'; return; }
  if (!d.possible) {
    box.innerHTML = `<p class="hint">${d.primary ? `The primary, ${esc(d.primary)}, runs PostgreSQL in a container. pgBackRest has to be inside the image for that, so backups can not be set up from here.` : 'Add your first server in <a class="link" href="#/setup">Setup</a>.'}</p>`;
    return;
  }
  const s = d.settings || {};
  if (d.enabled && !bk.edit) {
    const where = s.type === 's3' ? `${s.bucket} at ${s.endpoint}, folder ${s.path}` : `the shared folder ${s.path}`;
    box.innerHTML = `<div class="dl">
        <div class="dl__row"><span class="dl__k">Kept in</span><span class="dl__v">${esc(where)}</span></div>
        <div class="dl__row"><span class="dl__k">How often</span><span class="dl__v">Every day at ${esc(String(s.hour).padStart(2, '0'))}:00 UTC, a full one every ${esc(s.full_every)} days</span></div>
        <div class="dl__row"><span class="dl__k">Kept for</span><span class="dl__v">${esc(s.keep_days)} days</span></div>
        <div class="dl__row"><span class="dl__k">Restore test</span><span class="dl__v">${s.test_every ? `Every ${esc(s.test_every)} days` : 'Only when you ask'}</span></div>
      </div>
      <div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-bk="edit">Change</button><button type="button" class="btn btn--ghost btn--sm" data-bk="off">Turn off</button></div>
      <div id="backup-flow"></div>`;
    return;
  }
  if (!bk.form) bk.form = Object.assign({ type: 's3', preset: 'aws', path: '/ha-control', endpoint: BK_PRESETS.aws[1], region: BK_PRESETS.aws[2], bucket: '', hour: 2, keep_days: 14, full_every: 7, test_every: 7 }, s, s.type ? { preset: 'other' } : {});
  const f = bk.form;
  if (d.new_passphrase && !bk.phrase) bk.phrase = bkPhrase();
  const field = (k, label, hint, extra) => `<label class="field"><span class="field__label">${label}</span><input class="field__input" data-bk-f="${k}" value="${esc(f[k] === undefined ? '' : f[k])}" autocomplete="off" spellcheck="false" ${extra || ''}>${hint ? `<span class="hint pf__tilehint">${hint}</span>` : ''}</label>`;
  const choice = (v, title, desc) => `<label class="choice${f.type === v ? ' is-on' : ''}"><input type="radio" name="bk-type" value="${v}"${f.type === v ? ' checked' : ''}><span class="choice__title">${title}</span><p class="choice__desc">${desc}</p></label>`;
  box.innerHTML = `
    <p class="micro">1. Where to keep them</p>
    <div class="choices pf__gap">
      ${choice('s3', 'Cloud storage', 'Recommended. Amazon S3 or any service that works the same way. Safe even if all your servers are lost.')}
      ${choice('folder', 'A shared folder', 'A network disk that every database server has mounted at the same place.')}
    </div>
    <div class="formgrid formgrid--two pf__gap">
      ${f.type === 's3' ? `
        <label class="field"><span class="field__label">Service</span><select class="field__input" id="bk-preset">${Object.entries(BK_PRESETS).map(([k, v]) => `<option value="${k}"${k === f.preset ? ' selected' : ''}>${v[0]}</option>`).join('')}</select></label>
        ${field('bucket', 'Bucket', 'Create an empty one with your provider first.')}
        ${field('endpoint', 'Address', 'Change it to match your region.')}
        ${field('region', 'Region', '')}
        <label class="field"><span class="field__label">Access key</span><input class="field__input" id="bk-access" autocomplete="off" spellcheck="false" placeholder="${s.type === 's3' ? 'saved; leave empty to keep it' : ''}"><span class="hint pf__tilehint">Give it access to this one bucket only.</span></label>
        <label class="field"><span class="field__label">Secret key</span><input class="field__input" id="bk-secret" type="password" autocomplete="new-password" placeholder="${s.type === 's3' ? 'saved; leave empty to keep it' : ''}"></label>
        ${field('path', 'Folder in the bucket', '')}` : field('path', 'Folder', 'Such as /mnt/backups/postgres. Not a folder on the database server\'s own disk.')}
    </div>
    ${d.new_passphrase ? `
      <p class="micro" style="margin-top:20px">2. Save this passphrase</p>
      <p class="pf__p">The backups are encrypted with it before they leave your server. Without it nobody can read them, and we can not recover it for you. Keep it somewhere other than these servers, such as a password manager.</p>
      <div class="secretrow pf__gap"><code class="secret" id="bk-phrase">${esc(bk.phrase)}</code></div>
      <label class="check pf__gap"><input type="checkbox" id="bk-saved"> I have saved the passphrase</label>` : ''}
    <details class="pf__more" style="margin-top:20px"><summary>How often, and for how long</summary>
      <div class="formgrid formgrid--two pf__gap">
        ${field('hour', 'Hour of the day (UTC)', 'Pick a quiet one.', 'inputmode="numeric"')}
        ${field('keep_days', 'Keep for (days)', '', 'inputmode="numeric"')}
        ${field('full_every', 'A full backup every (days)', 'The other days save what changed.', 'inputmode="numeric"')}
        ${field('test_every', 'Test a restore every (days)', '0: only when you ask.', 'inputmode="numeric"')}
      </div></details>
    <div class="actions actions--start"><button type="button" class="btn btn--primary btn--sm" data-bk="plan">Show me what will happen</button>
      ${d.enabled ? '<button type="button" class="btn btn--ghost btn--sm" data-bk="back">Cancel</button>' : ''}</div>
    <div id="backup-flow"></div>`;
}

function bkBody() {
  const f = bk.form;
  const val = (id) => (($(id) || {}).value || '').trim();
  const out = { type: f.type, path: f.path, hour: f.hour, keep_days: f.keep_days, full_every: f.full_every, test_every: f.test_every };
  if (f.type === 's3') Object.assign(out, { bucket: f.bucket, region: f.region, endpoint: f.endpoint, access_key: val('#bk-access'), secret_key: val('#bk-secret') });
  if (bk.data.new_passphrase) out.passphrase = bk.phrase;
  return out;
}

/* ----------------------------------------------- zero-loss replication -- */

async function loadSyncMode() {
  try { bk.sync = await api('/api/replication/sync-mode'); } catch (_) { bk.sync = null; }
  renderSyncMode();
}

function renderSyncMode() {
  const box = $('#syncmode-body');
  const d = bk.sync;
  if (!box) return;
  if (!d) { box.innerHTML = '<p class="hint">Not available.</p>'; return; }
  const chip = !d.enabled ? '' : (d.active ? '<span class="chip chip--ok"><i class="chip__dot"></i>on</span>'
    : '<span class="chip chip--warn"><i class="chip__dot"></i>on, waiting for a standby</span>');
  box.innerHTML = `${chip}
    <p class="pf__p">Normally a write is confirmed at once and reaches the standby a moment later, so a primary that dies can take its last fraction of a second with it. With this on, every write waits until one standby has stored it too.</p>
    <ul class="pf__evidence"><li>Every write takes a little longer: the time to reach the standby and back.</li>
      <li>If no standby answers, writes pause until the next check, up to about half a minute. Then the database goes on without this protection, and you get an alert.</li></ul>
    ${state.readOnly ? '' : (d.enabled ? '<div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-syncmode="off">Turn off</button></div>'
      : (d.standbys ? '<div class="actions actions--start"><button type="button" class="btn btn--secondary btn--sm" data-syncmode="on">Turn on</button></div>' : '<p class="hint">Add a standby first.</p>'))}`;
}

/* -------------------------------------------------------------- events -- */

document.addEventListener('input', (e) => {
  const k = e.target.dataset && e.target.dataset.bkF;
  if (k) bk.form[k] = e.target.value.trim();
});

document.addEventListener('change', (e) => {
  if (e.target.name === 'bk-type') {
    bk.form.type = e.target.value;
    bk.form.path = e.target.value === 's3' ? '/ha-control' : '/mnt/backups/postgres';
    renderBackupForm();
  }
  if (e.target.id === 'bk-preset') {
    bk.form.preset = e.target.value;
    [, bk.form.endpoint, bk.form.region] = BK_PRESETS[e.target.value];
    renderBackupForm();
  }
});

document.addEventListener('click', async (e) => {
  const at = (sel) => (e.target.closest ? e.target.closest(sel) : null);
  let b;
  if ((b = at('[data-bk-run]'))) {
    busy(b, true);
    try { await pfPost('/api/backup/run', { what: b.dataset.bkRun }); toast('started', 'ok'); } catch (err) { toast(err.message, 'bad'); }
    setTimeout(loadBackup, 1200);
    return;
  }
  if ((b = at('[data-syncmode]'))) {
    busy(b, true);
    try { await pfPost('/api/replication/sync-mode', { enabled: b.dataset.syncmode === 'on' }); toast('saved', 'ok'); } catch (err) { toast(err.message, 'bad'); }
    setTimeout(loadSyncMode, 1500);
    return;
  }
  if (!(b = at('[data-bk]'))) return;
  const what = b.dataset.bk;
  if (what === 'edit') { bk.edit = true; bk.form = null; renderBackupForm(); }
  if (what === 'back') { bk.edit = false; renderBackupForm(); }
  const done = (j) => { if (j.state === 'ok') { bk.edit = false; bk.form = null; bk.phrase = ''; } setTimeout(loadBackup, 1500); };
  if (what === 'off') planFlow($('#backup-flow'), { plan: '/api/backup/plan', run: '/api/backup', body: () => ({ off: true }), label: 'Turn off backups', danger: true, onDone: done });
  if (what === 'plan') {
    if (bk.data.new_passphrase && !$('#bk-saved').checked) { toast('save the passphrase first, then tick the box', 'bad'); return; }
    bk.edit = true;     // the background refresh leaves the form alone
    planFlow($('#backup-flow'), { plan: '/api/backup/plan', run: '/api/backup', body: bkBody, label: 'Turn on backups', onDone: done });
  }
});

document.addEventListener('ha:page', (e) => {
  clearInterval(bk.timer);
  if (e.detail === 'replication') loadSyncMode();
  if (e.detail !== 'backups') return;
  loadBackup();
  bk.timer = setInterval(() => { if (!document.hidden) loadBackup(); }, 5000);
});
