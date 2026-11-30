#!/usr/bin/env node
'use strict';
// Load test of a running MerkleVote-RF deployment (SIMULATED voters; no humans involved).
// Client work (REG and ELIG proofs) runs first with the REAL browser bundle, timed separately, because in a real
// election it runs on each voter's own device. Then the server side is loaded: enrolment requests + desk approvals,
// and ballots submitted with C in flight. Each accepted ballot's receipt is verified against the validators.
// Usage: node deploy/test/load.js --url https://localhost:8443 --password <admin> --keys <keys dir> --voters 200
//        --concurrency 16 [--revoke 10] [--out results/deploy/load.json] [--during-votes "<shell command>"]
const fs = require('fs'); const path = require('path'); const vm = require('vm'); const https = require('https'); const http = require('http');
const { execSync } = require('child_process');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const BASE = arg('url', 'https://localhost:8443'), PW = arg('password'), KEYS = arg('keys');
const NV = Number(arg('voters', 200)), C = Number(arg('concurrency', 16)), NREV = Number(arg('revoke', Math.round(NV * 0.05)));
const OUT = arg('out', 'results/deploy/load.json'), DURING = arg('during-votes', ''), LABEL = arg('label', 'baseline');
const log = (...a) => console.log('[load]', ...a); const now = () => performance.now();
const agent = new https.Agent({ keepAlive: true, maxSockets: 64, rejectUnauthorized: false });
function request(method, url, body, headers = {}) {
  return new Promise((resolve, reject) => { const u = new URL(url, BASE); const mod = u.protocol === 'https:' ? https : http;
    const r = mod.request(u, { method, agent: u.protocol === 'https:' ? agent : undefined, headers: { 'content-type': 'application/json', ...headers }, rejectUnauthorized: false, timeout: 300000 }, (res) => { const ch = []; res.on('data', (c) => ch.push(c)); res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(ch) })); });
    r.on('error', reject); r.on('timeout', () => r.destroy(new Error('timeout'))); r.end(body ? JSON.stringify(body) : undefined); });
}
const api = async (p, body, tok) => { const r = await request(body ? 'POST' : 'GET', p, body, tok ? { authorization: 'Bearer ' + tok } : {}); const j = JSON.parse(r.body.toString() || '{}'); if (r.status >= 400) throw Object.assign(new Error(`${p} -> ${r.status} ${j.error}`), { status: r.status }); return j; };
function loadBundle() {
  const snarkjs = require('snarkjs'); const local = (u) => path.join(KEYS, u.replace(/^\/keys\//, ''));
  const fetchShim = async (u, opts = {}) => { const r = await request(opts.method || 'GET', u, opts.body ? JSON.parse(opts.body) : undefined); return { ok: r.status < 400, status: r.status, json: async () => JSON.parse(r.body.toString()) }; };
  const win = { snarkjs: { groth16: { fullProve: (inp, w, z) => snarkjs.groth16.fullProve(inp, local(w), local(z)) } } };
  const ctx = { window: win, globalThis: null, Worker: class { constructor() { throw new Error('no workers'); } }, navigator: { hardwareConcurrency: 1, userAgent: 'load' }, Blob, location: { href: BASE + '/', origin: BASE },
    crypto: require('crypto').webcrypto, TextEncoder, TextDecoder, atob, btoa, performance, fetch: fetchShim, console, setTimeout, clearTimeout, Uint8Array, BigInt, WebAssembly, URL };
  ctx.globalThis = ctx; ctx.self = ctx; vm.createContext(ctx); vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'web', 'mvrf.bundle.js'), 'utf8'), ctx);
  return win.MVRF;
}
async function pool(items, n, fn) { const out = new Array(items.length); let k = 0; await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (k < items.length) { const i = k++; out[i] = await fn(items[i], i); } })); return out; }
const q = (xs, p) => { const s = [...xs].sort((a, b) => a - b); return s.length ? s[Math.min(s.length - 1, Math.floor(p * (s.length - 1) + 0.5))] : null; };
const sum = (xs) => ({ n: xs.length, p50: q(xs, 0.5), p90: q(xs, 0.9), p99: q(xs, 0.99), max: xs.length ? Math.max(...xs) : null });
const r1 = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, typeof v === 'number' ? +v.toFixed(1) : v]));

(async () => {
  const MV = loadBundle(); const R = { label: LABEL, voters: NV, concurrency: C, revokedBeforeVoting: NREV, startedAt: new Date().toISOString(), host: { cpus: require('os').cpus().length, cpu: require('os').cpus()[0].model, memGB: +(require('os').totalmem() / 2 ** 30).toFixed(1) } };
  const tok = (await api('/api/admin/login', { password: PW })).token; const cfg = (await api('/api/public')).config; const trust = await api('/api/trust');
  // ---- client side: registrations (timed per voter; would run on each voter's device)
  log(`generating ${NV} registration proofs (client side)…`); const regs = []; const regMs = [];
  for (let i = 0; i < NV; i++) { const a = now(); regs.push(await MV.prepareRegistration(cfg)); regMs.push(now() - a); }
  // ---- server side: enrolment requests + desk approvals under concurrency
  log(`enrolling ${NV} voters, ${C} in flight…`); const tE = now(); const enrolMs = [], approveMs = [];
  const voters = await pool(regs, C, async (reg, i) => {
    let a = now(); const req = await api('/api/enroll/request', { commitment: reg.commitment, escrow: reg.escrow, proof: reg.proof }); enrolMs.push(now() - a);
    a = now(); const ap = await api('/api/admin/approve', { id: req.id, code: req.code, regNo: 'L' + i }, tok); approveMs.push(now() - a);
    return { regNo: 'L' + i, cred: { secret: reg.secret, index: ap.index }, choice: i % cfg.candidates.length };
  });
  const enrolWallS = (now() - tE) / 1000;
  let a = now(); const ck = await api('/api/admin/checkpoint', {}, tok); const ckptMs = now() - a; log(`checkpoint ${ck.epoch} at height ${ck.height} (${ckptMs.toFixed(0)} ms)`);
  // ---- revoke a few voters before they vote (expected refusals)
  const revokeMs = []; for (let i = 0; i < NREV; i++) { a = now(); await api('/api/admin/revoke', { regNo: voters[i].regNo, reason: 'load test' }, tok); revokeMs.push(now() - a); }
  // ---- client side: ballots (proof per voter)
  log(`building ${NV} ballots (client side)…`); const view = await api('/api/public'); const ballotMs = [];
  for (const v of voters) { const t0 = now(); v.msg = await MV.buildBallot(v.cred, view, v.choice); ballotMs.push(now() - t0); }
  // ---- server side: submit ballots, C in flight; verify each accepted receipt
  log(`submitting ${NV} ballots, ${C} in flight${DURING ? ' (fault injection during voting)' : ''}…`);
  const submitMs = [], receiptMs = [], outcome = { accepted: 0, refused: {}, errors: 0, receiptsVerified: 0, receiptFailures: {} };
  const SIGNAL = arg('signal-file', ''); if (SIGNAL) fs.writeFileSync(SIGNAL, new Date().toISOString());   // lets an outside runner inject faults now
  let fault = null; if (DURING) fault = setTimeout(() => { log('fault injection:', DURING); try { execSync(DURING, { stdio: 'inherit' }); } catch (e) { log('fault command failed', e.message); } }, 4000);
  const tV = now();
  await pool(voters, C, async (v) => {
    let r; const t0 = now();
    // retry only when the server said it was busy (nothing submitted); any other error is recorded, never resubmitted
    for (let k = 0; k < 5; k++) { try { r = await api('/api/vote', { msg: v.msg }); break; } catch (e) { if (e.status === 503 && k < 4) { await new Promise((s) => setTimeout(s, 2000)); continue; } outcome.errors++; outcome.errorKinds = outcome.errorKinds || {}; outcome.errorKinds[String(e.message).slice(0, 60)] = (outcome.errorKinds[String(e.message).slice(0, 60)] || 0) + 1; return; } }
    submitMs.push(now() - t0);
    if (!r.ok) { outcome.refused[r.reason] = (outcome.refused[r.reason] || 0) + 1; return; }
    outcome.accepted++; const t1 = now(); let rc; try { rc = await MV.verifyReceipt(trust, v.msg, r.txB64, r.height); } catch (e) { rc = { ok: false, reason: 'transport: ' + String(e.message).slice(0, 40) }; } receiptMs.push(now() - t1);
    if (rc.ok && rc.accepted) outcome.receiptsVerified++; else outcome.receiptFailures[rc.reason || rc.log] = (outcome.receiptFailures[rc.reason || rc.log] || 0) + 1;
  });
  const voteWallS = (now() - tV) / 1000; if (fault) clearTimeout(fault);
  // ---- close, tally, audit
  a = now(); await api('/api/admin/close', {}, tok); const closeMs = now() - a;
  a = now(); const fin = await api('/api/admin/finalize', {}, tok); const finalizeMs = now() - a;
  a = now(); const au = await api('/api/audit'); const auditMs = now() - a;
  const expect = Array(cfg.candidates.length).fill(0); voters.slice(NREV).forEach((v) => expect[v.choice]++);
  Object.assign(R, {
    client: { registrationProofMs: r1(sum(regMs)), ballotProofMs: r1(sum(ballotMs)), note: 'single-threaded browser bundle in Node; a phone is slower (see README)' },
    server: { enrolRequestMs: r1(sum(enrolMs)), approveMs: r1(sum(approveMs)), enrolWallS: +enrolWallS.toFixed(1), checkpointMs: +ckptMs.toFixed(0), revokeMs: r1(sum(revokeMs)),
      voteSubmitToCommitMs: r1(sum(submitMs)), receiptVerifyMs: r1(sum(receiptMs)), voteWallS: +voteWallS.toFixed(1), ballotsPerSecond: +(outcome.accepted / voteWallS).toFixed(2),
      closeMs: +closeMs.toFixed(0), finalizeMs: +finalizeMs.toFixed(0), auditMs: +auditMs.toFixed(0) },
    outcome, tally: fin.counts, expectedTally: expect, tallyCorrect: JSON.stringify(fin.counts) === JSON.stringify(expect), auditOk: au.ok, auditEntries: au.entries, finishedAt: new Date().toISOString() });
  fs.mkdirSync(path.dirname(OUT), { recursive: true }); fs.writeFileSync(OUT, JSON.stringify(R, null, 1));
  log(JSON.stringify({ accepted: outcome.accepted, refused: outcome.refused, errors: outcome.errors, receiptsVerified: outcome.receiptsVerified, tallyCorrect: R.tallyCorrect, auditOk: au.ok, ballotsPerSecond: R.server.ballotsPerSecond, voteSubmitP50: R.server.voteSubmitToCommitMs.p50, voteSubmitP99: R.server.voteSubmitToCommitMs.p99 }));
  const pass = R.tallyCorrect && au.ok && outcome.errors === 0 && outcome.accepted === NV - NREV && (outcome.refused.revoked_nullifier || 0) === NREV && outcome.receiptsVerified === outcome.accepted;
  log(pass ? 'LOAD TEST PASSED' : 'LOAD TEST FAILED'); process.exit(pass ? 0 : 1);
})().catch((e) => { console.error('[load] FAILED:', String(e.message).slice(0, 400)); process.exit(1); });
