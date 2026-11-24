'use strict';
const $ = (s) => document.querySelector(s);
const api = async (path, opts = {}) => { const r = await fetch(path, { method: opts.body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json', ...(opts.token ? { 'X-Admin-Token': opts.token } : {}) }, body: opts.body ? JSON.stringify(opts.body) : undefined }); const j = await r.json(); if (!r.ok) { const e = new Error(j.error || r.statusText); e.reason = j.reason; throw e; } return j; };
const store = { get(k) { try { return JSON.parse(localStorage.getItem(k)); } catch (e) { return null; } }, set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* private mode */ } } };
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let S = null;

document.querySelectorAll('#tabs button').forEach((b) => b.onclick = () => { document.querySelectorAll('#tabs button').forEach((x) => x.classList.toggle('on', x === b)); document.querySelectorAll('.tab').forEach((t) => t.hidden = t.id !== 'tab-' + b.dataset.tab); refresh(); });

async function refresh() {
  S = await api('/api/status'); $('#elname').textContent = S.name;
  $('#status').innerHTML = [['Phase', S.phase], ['Epoch', S.epoch], ['Enrolled', S.enrolled], ['Active', S.active], ['Ballots', S.ballots], ['Trustees', `${S.trustees.t}-of-${S.trustees.n}`], ['Board', `${S.replicas.n} replicas, f=${S.replicas.f}`], ['Scanner', S.scanner]].map(([k, v]) => `<span class="chip">${k}: <b>${esc(v)}</b></span>`).join('');
  renderCred(); if (!$('#tab-results').hidden) renderResults();
}
function cred() { return store.get('mvzk-cred-' + (S ? S.name : '')); }
function renderCred() {
  const c = cred(); const box = $('#credbox');
  if (!c) { box.innerHTML = '<p>No credential in this browser. Enrol at the <b>Registrar desk</b> first, or import a saved credential file.</p><input type="file" id="importCred" accept="application/json">'; $('#importCred').onchange = async (e) => { try { store.set('mvzk-cred-' + S.name, JSON.parse(await e.target.files[0].text())); renderCred(); } catch (x) { alert('Invalid file'); } }; $('#ballotbox').hidden = true; return; }
  box.innerHTML = `<p>Credential found (leaf index <b>${c.index}</b>). <button id="dlCred">Download backup</button></p><p id="eligLine" class="progress">Checking eligibility…</p>`;
  $('#dlCred').onclick = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(c)], { type: 'application/json' })); a.download = 'mvzk-credential.json'; a.click(); };
  checkElig(c);
}
async function checkElig(c) {
  try {
    if (S.phase !== 'voting') { $('#eligLine').textContent = S.phase === 'registration' ? 'Voting has not opened yet.' : 'Voting is over.'; $('#ballotbox').hidden = true; return; }
    const view = await api('/api/public'); const w = await window.MVZK.witness(c, c.index, view);
    $('#eligLine').innerHTML = w.eligible ? `<span class="good">Eligible in epoch ${w.epoch}.</span>` : '<span class="err">Not eligible in the current epoch (not yet registered in a published epoch, or revoked).</span>';
    $('#ballotbox').hidden = !w.eligible; if (w.eligible && !document.querySelector('input[name=cand]')) { $('#choices').innerHTML = S.candidates.map((n, i) => `<label class="choice"><input type="radio" name="cand" value="${i}"> ${esc(n)}</label>`).join(''); }
  } catch (e) { $('#eligLine').innerHTML = `<span class="err">${esc(e.message)}</span>`; }
}
$('#castBtn').onclick = async () => {
  const pick = document.querySelector('input[name=cand]:checked'); if (!pick) return $('#progress').textContent = 'Select a candidate first.';
  const btn = $('#castBtn'); btn.disabled = true; const t0 = performance.now();
  try {
    const view = await api('/api/public');
    const msg = await window.MVZK.buildVote(cred(), cred().index, view, Number(pick.value), (m) => $('#progress').textContent = m);
    const t1 = performance.now(); $('#progress').textContent = 'Submitting to the bulletin board…';
    const r = await api('/api/vote', { body: { msg } });
    $('#ballotbox').hidden = true; const rc = $('#receipt'); rc.hidden = false;
    rc.innerHTML = `<h3>Ballot recorded ✓</h3><p>Proof generated in ${((t1 - t0) / 1000).toFixed(1)} s in your browser.</p><p class="mono">log index: ${r.index}<br>entry hash: ${r.leafHash}<br>nullifier: ${msg.N}</p><p class="hint">Keep this receipt: anyone can verify that your entry is in the final certified log (see Results &amp; audit).</p>`;
    store.set('mvzk-receipt-' + S.name, { index: r.index, leafHash: r.leafHash, N: msg.N }); refresh();
  } catch (e) { $('#progress').innerHTML = `<span class="err">${esc(e.reason || e.message)}</span>`; btn.disabled = false; }
};
$('#enrollBtn').onclick = async () => {
  const m = $('#enrollMsg'); m.textContent = 'Generating credential locally and contacting the registrar…';
  try {
    const regNo = $('#regno').value.trim(); if (!regNo) throw new Error('Enter a registration number');
    const c = await window.MVZK.newCredential();
    const r = await api('/api/admin/enroll', { token: $('#tok').value, body: { regNo, commitment: c.commitment, finger: $('#finger').value.trim() } });
    store.set('mvzk-cred-' + S.name, { s: c.s, r: c.r, commitment: c.commitment, index: r.index, regNo });
    m.innerHTML = `<span class="good">Enrolled at leaf ${r.index}. ${esc(r.note)}</span>`; refresh();
  } catch (e) { m.innerHTML = `<span class="err">${esc(e.message)}</span>`; }
};
async function admin(path, body, el) { try { const r = await api(path, { token: $('#tok2').value, body: body || {} }); $('#adminMsg').innerHTML = `<span class="good">${esc(JSON.stringify(r))}</span>`; refresh(); } catch (e) { $('#adminMsg').innerHTML = `<span class="err">${esc(e.message)}</span>`; } }
$('#openBtn').onclick = () => admin('/api/admin/open'); $('#closeBtn').onclick = () => admin('/api/admin/close'); $('#finBtn').onclick = () => admin('/api/admin/finalize');
$('#revBtn').onclick = () => admin('/api/admin/revoke', { regNo: $('#revno').value.trim() });
async function renderResults() {
  const t = await api('/api/tally');
  if (t.ready) { const max = Math.max(1, ...t.counts); $('#tally').innerHTML = t.candidates.map((n, i) => `<div class="bar"><span>${esc(n)}</span><i style="width:${(t.counts[i] / max) * 100}%"></i><b>${t.counts[i]}</b></div>`).join('') + `<p class="hint">${t.accepted} ballots counted, ${t.rejected} rejected; decrypted by trustees ${t.usedTrustees.join(', ')}.</p>`; }
  else $('#tally').innerHTML = '<p class="hint">Tally not available yet. Trustees decrypt only after the log is closed and certified by a replica quorum.</p>';
  const b = await api('/api/board'); $('#board').innerHTML = `size ${b.size} · root ${b.root}<br>` + b.entries.map((e, i) => `#${i} ${e.type}${e.N ? ' N=' + e.N.slice(0, 14) + '…' : ''}`).join('<br>');
}
$('#auditBtn').onclick = async () => { $('#auditMsg').textContent = 'Re-verifying every proof…'; try { const r = await api('/api/audit'); $('#auditMsg').innerHTML = r.ok ? `<span class="good">Audit passed: certificate, log root, ${r.accepted} ballot/eligibility proofs, partial-decryption proofs and counts all verify.</span>` : `<span class="err">Audit failed: ${esc(r.reason)}</span>`; } catch (e) { $('#auditMsg').innerHTML = `<span class="err">${esc(e.message)}</span>`; } };
refresh(); setInterval(() => { if (!$('#tab-vote').hidden && !$('#castBtn').disabled && $('#receipt').hidden) refresh().catch(() => {}); }, 15000);
