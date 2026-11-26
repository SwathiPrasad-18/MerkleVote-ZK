'use strict';
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let TOKEN = sessionStorage.getItem('mvrf-admin') || '';
const api = async (path, body) => {
  const r = await fetch(path, { method: body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json', ...(TOKEN ? { Authorization: 'Bearer ' + TOKEN } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
  const j = await r.json().catch(() => ({})); if (r.status === 401 && !path.endsWith('/login')) { TOKEN = ''; sessionStorage.removeItem('mvrf-admin'); show(); }
  if (!r.ok) throw new Error(j.error || r.statusText); return j;
};
const msg = (html, ok = true) => ($('#adminMsg').innerHTML = `<span class="${ok ? 'good' : 'err'}">${html}</span>`);
async function status() { const s = await api('/api/status'); $('#status').textContent = `${s.name} · phase: ${s.phase} · checkpoint ${s.epoch} · registered ${s.registered} (+${s.pendingActivation} awaiting checkpoint) · pending requests ${s.pendingRequests} · revocations ${s.revocations} · ballots ${s.ballots}`; }
function show() { $('#login').hidden = !!TOKEN; $('#panels').hidden = !TOKEN; if (TOKEN) loadRequests(); }
$('#loginBtn').onclick = async () => { try { const r = await api('/api/admin/login', { password: $('#pw').value }); TOKEN = r.token; sessionStorage.setItem('mvrf-admin', TOKEN); $('#pw').value = ''; show(); } catch (e) { $('#loginMsg').innerHTML = `<span class="err">${esc(e.message)}</span>`; } };
async function loadRequests() {
  try {
    const rs = await api('/api/admin/requests'); const box = $('#requests');
    if (!rs.length) { box.innerHTML = '<p class="muted">No pending requests.</p>'; return; }
    box.innerHTML = rs.map((r) => `<div class="req" data-id="${esc(r.id)}"><span class="muted">${new Date(r.at).toLocaleTimeString()}</span>
      <input class="code-in" placeholder="Code on voter's screen" maxlength="6"> <input class="reg-in" placeholder="Registration no."> <button class="ap">Approve</button> <button class="rj danger">Reject</button></div>`).join('');
    box.querySelectorAll('.req').forEach((d) => {
      d.querySelector('.ap').onclick = async () => { try { const r = await api('/api/admin/approve', { id: d.dataset.id, code: d.querySelector('.code-in').value.trim(), regNo: d.querySelector('.reg-in').value.trim() }); msg(`Approved (credential ${r.index}). ${esc(r.note)}`); loadRequests(); status(); } catch (e) { msg(esc(e.message), false); } };
      d.querySelector('.rj').onclick = async () => { try { await api('/api/admin/reject', { id: d.dataset.id }); msg('Rejected.'); loadRequests(); status(); } catch (e) { msg(esc(e.message), false); } };
    });
  } catch (e) { msg(esc(e.message), false); }
}
const act = (btn, path, body, confirmText, done) => ($(btn).onclick = async () => {
  if (confirmText && !window.confirm(confirmText)) return;
  $(btn).disabled = true; msg('Working… (waiting for the validators to commit)');
  try { const r = await api(path, typeof body === 'function' ? body() : body || {}); msg(done(r)); status(); } catch (e) { msg(esc(e.message), false); } finally { $(btn).disabled = false; }
});
$('#reloadReq').onclick = loadRequests;
act('#ckptBtn', '/api/admin/checkpoint', null, null, (r) => `Checkpoint ${r.epoch} committed in block ${r.height}; ${r.registered} voters can vote.`);
act('#revBtn', '/api/admin/revoke', () => ({ regNo: $('#revNo').value.trim(), reason: $('#revReason').value.trim() }), 'Revoke this voter? This cannot be undone.', (r) => `Revoked in block ${r.height}. ${esc(r.note)}`);
act('#closeBtn', '/api/admin/close', null, 'Close voting now? No more ballots will be accepted.', (r) => `Voting closed in block ${r.height}.`);
act('#finBtn', '/api/admin/finalize', null, null, (r) => `Tally: ${esc(JSON.stringify(r.counts))} (${r.accepted} ballots). Published on the Results tab.`);
act('#resyncBtn', '/api/admin/resync', null, null, (r) => esc(JSON.stringify(r)));
status().catch((e) => ($('#status').textContent = 'Cannot reach the server: ' + e.message)); show(); setInterval(() => status().catch(() => {}), 10000);
