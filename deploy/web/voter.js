'use strict';
// Voter page. Secrets live only in this browser (localStorage) and in the backup file the voter downloads.
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const api = async (path, body) => { const r = await fetch(path, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {}); const j = await r.json().catch(() => ({})); if (!r.ok) throw Object.assign(new Error(j.error || r.statusText), j); return j; };
const store = { get(k) { try { return JSON.parse(localStorage.getItem(k)); } catch (e) { return null; } }, set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* storage unavailable */ } } };
let S = null, TRUST = null; const KEY = () => 'mvrf-cred-' + (S ? S.manifest : '');
const cred = () => store.get(KEY());
const download = (obj, name) => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 1)], { type: 'application/json' })); a.download = name; a.click(); };

document.querySelectorAll('#tabs button').forEach((b) => (b.onclick = () => { document.querySelectorAll('#tabs button').forEach((x) => x.classList.toggle('on', x === b)); document.querySelectorAll('.tab').forEach((t) => (t.hidden = t.id !== 'tab-' + b.dataset.tab)); render(); }));

async function refresh() {
  S = await api('/api/status'); if (!TRUST) { TRUST = await api('/api/trust'); }
  const fp = window.MVRF.fingerprint(TRUST); $('#fp').textContent = fp + (fp === TRUST.fingerprint ? '' : ' (MISMATCH with server!)');
  $('#elname').textContent = S.name; $('#notice').textContent = S.pilotNotice;
  const ph = { registration: 'Enrolment is open. Voting has not started.', voting: 'Voting is open.', closed: 'Voting has closed. Waiting for the tally.', tallied: 'The tally is published.' }[S.phase] || S.phase;
  $('#phase').textContent = `${ph}  ·  ${S.registered} registered · ${S.ballots} ballots · checkpoint ${S.epoch}`;
  render();
}
function render() { if (!S) return; renderEnrol(); renderVote(); if (!$('#tab-results').hidden) renderResults(); }

// ---------------------------------------------------------------- enrolment
function renderEnrol() {
  const c = cred(); const box = $('#enrolbox');
  if (!c) {
    box.innerHTML = `<p>Your phone or laptop creates a secret voting credential. It never leaves this device. The registrar only sees a short code and checks your ID.</p>
      <button id="mk">Create my voting credential</button> <label class="muted">or restore a backup: <input type="file" id="imp" accept="application/json"></label><p id="mkMsg"></p>`;
    $('#mk').onclick = createCred; $('#imp').onchange = importCred; return;
  }
  const st = c.index !== undefined ? `<p class="good">Approved. You are registered (credential ${c.index}).</p>` : c.rejected ? `<p class="err">The registrar rejected this request: ${esc(c.rejected)}</p>` : `<p>Show this code and your ID to the registrar:</p><p class="code">${esc(c.code)}</p><p class="muted" id="pollMsg">Waiting for approval…</p>`;
  box.innerHTML = st + '<p><button id="bk">Download backup of my credential</button> <span class="muted">Keep it private: anyone with this file can vote as you.</span></p>';
  $('#bk').onclick = () => download(c, 'merklevote-credential.json');
}
async function createCred() {
  const m = $('#mkMsg'); $('#mk').disabled = true;
  try {
    const pub = await api('/api/public'); const reg = await window.MVRF.prepareRegistration(pub.config, (t) => (m.textContent = t));
    const c = { manifest: S.manifest, secret: reg.secret, commitment: reg.commitment }; store.set(KEY(), c);   // saved before anything is sent
    m.textContent = 'Sending your registration request…';
    const r = await api('/api/enroll/request', { commitment: reg.commitment, escrow: reg.escrow, proof: reg.proof });
    c.requestId = r.id; c.code = r.code; store.set(KEY(), c); poll(); render();
  } catch (e) { m.innerHTML = `<span class="err">${esc(e.message)}</span>`; $('#mk').disabled = false; }
}
async function importCred(ev) { try { const c = JSON.parse(await ev.target.files[0].text()); if (c.manifest !== S.manifest) throw new Error('this backup is for a different election'); store.set(KEY(), c); render(); poll(); } catch (e) { $('#mkMsg').innerHTML = `<span class="err">${esc(e.message)}</span>`; } }
async function poll() {
  const c = cred(); if (!c || !c.requestId || c.index !== undefined || c.rejected) return;
  try { const r = await api('/api/enroll/status/' + c.requestId); if (r.state === 'approved') { c.index = r.index; store.set(KEY(), c); render(); return; } if (r.state === 'rejected') { c.rejected = r.reason || 'rejected'; store.set(KEY(), c); render(); return; } } catch (e) { /* retry */ }
  setTimeout(poll, 3000);
}
// ---------------------------------------------------------------- voting
function renderVote() {
  const c = cred(); const box = $('#votebox'); const rc = store.get(KEY() + '-receipt');
  if (rc) { showReceipt(rc); box.innerHTML = '<p>You have already voted from this device.</p>'; return; }
  if (!c || c.index === undefined) { box.innerHTML = '<p>Enrol first (tab 1).</p>'; return; }
  if (S.phase !== 'voting') { box.innerHTML = `<p>${S.phase === 'registration' ? 'Voting has not opened yet.' : 'Voting is closed.'}</p>`; return; }
  if (box.dataset.ready === '1') return; box.dataset.ready = '1';
  box.innerHTML = S.candidates.map((n, i) => `<label class="choice"><input type="radio" name="cand" value="${i}"> ${esc(n)}</label>`).join('') + '<button id="cast">Cast my vote</button><p id="prog" class="muted"></p>';
  $('#cast').onclick = cast;
}
async function cast() {
  const pick = document.querySelector('input[name=cand]:checked'); if (!pick) { $('#prog').textContent = 'Choose a candidate first.'; return; }
  const btn = $('#cast'); btn.disabled = true; const p = $('#prog');
  try {
    const view = await api('/api/public'); const t0 = performance.now();
    const msg = await window.MVRF.buildBallot(cred(), view, Number(pick.value), (t) => (p.textContent = t));
    const proveS = ((performance.now() - t0) / 1000).toFixed(1); p.textContent = 'Submitting to the validators…';
    const r = await api('/api/vote', { msg });
    if (!r.ok && r.stage === 'check') { p.innerHTML = `<span class="err">The validators refused this ballot before ordering it: ${esc(r.reason)}.</span>`; if (r.reason !== 'duplicate_nullifier') btn.disabled = false; return; }
    p.textContent = 'Verifying your receipt against the validators\' signatures…';
    const v = await window.MVRF.verifyReceipt(TRUST, msg, r.txB64, r.height);
    const rc = { at: new Date().toISOString(), N: msg.N, height: r.height, txB64: r.txB64, verified: v, serverSaid: { ok: r.ok, reason: r.reason }, proveS };
    if (v.ok && v.accepted) store.set(KEY() + '-receipt', rc);
    showReceipt(rc); $('#votebox').innerHTML = ''; refresh();
  } catch (e) { p.innerHTML = `<span class="err">${esc(e.reason || e.message)}</span>`; btn.disabled = false; }
}
function showReceipt(rc) {
  const v = rc.verified; const box = $('#receipt'); box.hidden = false;
  const head = v.ok ? (v.accepted ? '<h3 class="good">Your ballot is recorded ✓</h3>' : `<h3 class="err">Your ballot was rejected: ${esc(v.log)}</h3>`) : `<h3 class="err">Could not verify a receipt (${esc(v.reason)})</h3>`;
  box.innerHTML = head + (v.ok ? `<p>Checked in your browser: block ${v.height} is signed by ${Math.min(...v.signers)} of ${TRUST.validators.length} validators, contains your ballot, and its result is "${v.accepted ? 'accepted' : 'rejected'}".</p>` : '<p>Do not assume your vote counted. Try again later or tell the organisers.</p>')
    + `<p class="mono small">nullifier ${esc(rc.N.slice(0, 20))}…<br>block ${esc(rc.height)} · proof generated in ${esc(rc.proveS)} s</p><button id="dlr">Download receipt</button>`;
  $('#dlr').onclick = () => download(rc, 'merklevote-receipt.json');
}
// ---------------------------------------------------------------- results
async function renderResults() {
  const t = await api('/api/tally').catch(() => ({ ready: false }));
  if (!t.ready) { $('#tally').innerHTML = '<p class="muted">Not available yet. Trustees decrypt only after voting closes and the audit passes.</p>'; return; }
  const max = Math.max(1, ...t.counts);
  $('#tally').innerHTML = t.candidates.map((n, i) => `<div class="bar"><span>${esc(n)}</span><i data-w="${(t.counts[i] / max) * 100}"></i><b>${t.counts[i]}</b></div>`).join('') + `<p class="muted">${t.accepted} ballots counted · log root ${esc(t.rootHex.slice(0, 16))}…</p>`;
  document.querySelectorAll('.bar i').forEach((i) => (i.style.width = i.dataset.w + '%'));
}
$('#auditBtn').onclick = async () => {
  const m = $('#auditMsg'); m.textContent = 'Auditing… (this re-verifies every proof; it can take a minute)';
  try { const r = await api('/api/audit'); m.innerHTML = r.ok ? `<span class="good">Audit passed.</span> ${r.entries} log entries anchored in a header signed by ${r.signers} validators${r.counts ? '; the published tally matches' : ''}.` : `<span class="err">Audit FAILED: ${esc(r.reason)}</span>`; } catch (e) { m.innerHTML = `<span class="err">${esc(e.message)}</span>`; }
};
refresh().then(poll).catch((e) => ($('#phase').textContent = 'Cannot reach the server: ' + e.message));
setInterval(() => refresh().catch(() => {}), 15000);
