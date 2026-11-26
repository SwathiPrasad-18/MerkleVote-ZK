#!/usr/bin/env node
'use strict';
// End-to-end test of a running MerkleVote-RF deployment. It loads the REAL browser bundle (deploy/web/mvrf.bundle.js)
// in a sandbox with browser-like globals, so enrolment proofs, ballots and receipt checks run exactly the voter code.
// Usage: node deploy/test/e2e.js --url https://localhost:8443 --password <admin> --keys <dir with the deployment's keys> [--shared <dir>]
const fs = require('fs'); const path = require('path'); const vm = require('vm'); const https = require('https'); const http = require('http'); const assert = require('assert/strict');
const { execFileSync } = require('child_process');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const BASE = arg('url', 'https://localhost:8443'), PW = arg('password'), KEYS = arg('keys'), SHARED = arg('shared');
const log = (...a) => console.log('[e2e]', ...a);

function request(method, url, body, headers = {}) {
  return new Promise((resolve, reject) => { const u = new URL(url, BASE); const mod = u.protocol === 'https:' ? https : http;
    const r = mod.request(u, { method, headers: { 'content-type': 'application/json', ...headers }, rejectUnauthorized: false, timeout: 120000 }, (res) => { const ch = []; res.on('data', (c) => ch.push(c)); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(ch) })); });
    r.on('error', reject); r.end(body ? JSON.stringify(body) : undefined); });
}
const api = async (p, body, tok) => { const r = await request(body ? 'POST' : 'GET', p, body, tok ? { authorization: 'Bearer ' + tok } : {}); const j = JSON.parse(r.body.toString() || '{}'); if (r.status >= 400) throw Object.assign(new Error(`${p} -> ${r.status} ${j.error}`), { status: r.status, j }); return j; };

function loadBundle() {
  const snarkjs = require('snarkjs'); const local = (u) => path.join(KEYS, u.replace(/^\/keys\//, ''));
  const fetchShim = async (u, opts = {}) => { const r = await request(opts.method || 'GET', u, opts.body ? JSON.parse(opts.body) : undefined); return { ok: r.status < 400, status: r.status, json: async () => JSON.parse(r.body.toString()) }; };
  const win = { snarkjs: { groth16: { fullProve: (inp, w, z) => snarkjs.groth16.fullProve(inp, local(w), local(z)) } } };
  const ctx = { window: win, globalThis: null, Worker: class { constructor() { throw new Error('no web workers in the test sandbox'); } }, navigator: { hardwareConcurrency: 1, userAgent: 'e2e' }, Blob, location: { href: BASE + '/', origin: BASE }, document: undefined, crypto: require('crypto').webcrypto, TextEncoder, TextDecoder, atob, btoa, performance, fetch: fetchShim, console, setTimeout, clearTimeout, Uint8Array, BigInt, WebAssembly, URL };
  ctx.globalThis = ctx; ctx.self = ctx; vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'web', 'mvrf.bundle.js'), 'utf8'), ctx);
  return win.MVRF;
}

(async () => {
  const MV = loadBundle(); const t0 = Date.now();
  // ---- surface checks
  const root = await request('GET', '/'); assert.equal(root.status, 200); assert.match(root.headers['content-security-policy'] || '', /default-src 'self'/);
  await assert.rejects(api('/api/admin/requests'), (e) => e.status === 401);
  await assert.rejects(api('/api/admin/login', { password: 'wrong' }), (e) => e.status === 401);
  await assert.rejects(api('/api/chain/broadcast_tx_commit', { tx: 'AA==' }), (e) => e.status === 404);
  const tok = (await api('/api/admin/login', { password: PW })).token; log('surface checks ok (CSP, auth, RPC write blocked)');
  const st0 = await api('/api/status'); const trust = await api('/api/trust'); assert.equal(MV.fingerprint(trust), trust.fingerprint);
  const pub0 = await api('/api/public'); const cfg = pub0.config;
  // ---- enrolment at the desk
  const voters = [];
  async function enrol(i) {
    const ts = Date.now(); const reg = await MV.prepareRegistration(cfg); const req = await api('/api/enroll/request', { commitment: reg.commitment, escrow: reg.escrow, proof: reg.proof });
    await assert.rejects(api('/api/admin/approve', { id: req.id, code: 'ZZZZZZ', regNo: 'S' + i }, tok), (e) => e.status === 400);         // wrong code
    const ap = await api('/api/admin/approve', { id: req.id, code: req.code, regNo: 'S' + i }, tok);
    const s = await api('/api/enroll/status/' + req.id); assert.equal(s.state, 'approved'); assert.equal(s.index, ap.index);
    return { regNo: 'S' + i, cred: { secret: reg.secret, commitment: reg.commitment, index: ap.index }, enrolMs: Date.now() - ts };
  }
  for (let i = 0; i < 6; i++) voters.push(await enrol(i));
  log(`enrolled 6 voters (REG proof + desk approval, median ${voters.map((v) => v.enrolMs).sort((a, b) => a - b)[3]} ms)`);
  // a second enrolment with the same registration number is refused
  { const reg = await MV.prepareRegistration(cfg); const req = await api('/api/enroll/request', { commitment: reg.commitment, escrow: reg.escrow, proof: reg.proof }); await assert.rejects(api('/api/admin/approve', { id: req.id, code: req.code, regNo: 'S0' }, tok), (e) => e.status === 409); await api('/api/admin/reject', { id: req.id }, tok); }
  await assert.rejects(api('/api/vote', { msg: {} }), (e) => e.status === 409);                                     // voting not open
  const ck = await api('/api/admin/checkpoint', {}, tok); log(`checkpoint ${ck.epoch} committed at height ${ck.height}`);
  // ---- voting with light-client receipts
  async function vote(v, choice) { const view = await api('/api/public'); const msg = await MV.buildBallot(v.cred, view, choice); const r = await api('/api/vote', { msg }); const rc = r.ok || r.stage === 'deliver' ? await MV.verifyReceipt(trust, msg, r.txB64, r.height) : null; return { r, rc, msg }; }
  const expect = [0, 0, 0];
  for (const [i, c] of [[0, 0], [1, 1], [2, 1]]) { const { r, rc } = await vote(voters[i], c); assert.ok(r.ok, r.reason); assert.ok(rc.ok && rc.accepted, JSON.stringify(rc)); expect[c]++; }
  log('3 ballots accepted; receipts verified against the validators in the browser code');
  { const { r } = await vote(voters[0], 2); assert.equal(r.ok, false); assert.equal(r.reason, 'duplicate_nullifier'); assert.equal(r.stage, 'check'); log('double vote refused by the validators (duplicate_nullifier)'); }
  // ---- revocation: exact cutover; history kept
  const rv = await api('/api/admin/revoke', { regNo: 'S3', reason: 'left the organisation' }, tok); log(`S3 revoked at height ${rv.height}`);
  { const { r } = await vote(voters[3], 0); assert.equal(r.ok, false); assert.equal(r.reason, 'revoked_nullifier'); log('revoked voter S3 refused after the revoke entry (revoked_nullifier)'); }
  await api('/api/admin/revoke', { regNo: 'S1', reason: 'test: revoke after voting' }, tok); log('S1 revoked after voting: its earlier ballot stays counted (historical semantics)');
  // ---- late enrolment while voting is open; earlier voters' witnesses stay valid (no refresh)
  voters.push(await enrol(6)); const ck2 = await api('/api/admin/checkpoint', {}, tok); log(`late voter enrolled; checkpoint ${ck2.epoch}`);
  for (const [i, c] of [[4, 2], [6, 0]]) { const { r, rc } = await vote(voters[i], c); assert.ok(r.ok && rc.accepted, JSON.stringify(rc)); expect[c]++; }
  log('2 more ballots accepted (one from a voter enrolled before checkpoint 2, one after)');
  // ---- close, tally, audit
  await api('/api/admin/close', {}, tok); await assert.rejects(vote(voters[5], 1).then(({ r }) => { if (!r.ok) throw Object.assign(new Error(r.reason), { status: 409 }); }), () => true);
  const fin = await api('/api/admin/finalize', {}, tok); log('tally', JSON.stringify(fin.counts), 'expected', JSON.stringify(expect)); assert.deepEqual(fin.counts, expect);
  const au = await api('/api/audit'); assert.ok(au.ok, au.reason); assert.deepEqual(au.counts, expect); log(`server-side audit passed (${au.entries} entries, ${au.signers} signers)`);
  if (SHARED) { const out = execFileSync(process.execPath, [path.join(__dirname, '..', 'audit-cli.js'), '--url', BASE, '--trust', path.join(SHARED, 'trust.json'), '--insecure'], { encoding: 'utf8' }); process.stdout.write(out.split('\n').map((l) => '[auditor] ' + l).join('\n')); assert.match(out, /AUDIT PASSED/); }
  log(`E2E PASSED in ${((Date.now() - t0) / 1000).toFixed(0)} s`); process.exit(0);
})().catch((e) => { console.error('[e2e] FAILED:', String(e.message).slice(0, 500), (e.stack || '').split('\n').filter((l) => /^\s+at /.test(l)).slice(0, 8).join('\n'), e.j || ''); process.exit(1); });
