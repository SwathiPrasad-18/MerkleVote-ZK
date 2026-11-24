'use strict';
// Reproducible metric suite. node bench/run_all.js [--quick]   -> bench/results.json + bench/REPORT.md
const fs = require('fs'); const os = require('os'); const path = require('path'); const crypto = require('crypto'); const snarkjs = require('snarkjs');
const g = require('../src/crypto/group'); const el = require('../src/crypto/elgamal'); const dkg = require('../src/crypto/dkg'); const M = require('../src/merkle'); const ZK = require('../src/zk');
const LOG = require('../src/log'); const { Election } = require('../src/election'); const { Voter } = require('../src/client'); const { Registry, newCommittee } = require('../src/registry');
const QUICK = process.argv.includes('--quick');
const now = () => Number(process.hrtime.bigint()) / 1e6;
const med = (a) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]; };
const stat = (a) => ({ median: +med(a).toFixed(2), min: +Math.min(...a).toFixed(2), max: +Math.max(...a).toFixed(2), n: a.length });
const time = async (f, n) => { const t = []; for (let i = 0; i < n; i++) { const a = now(); await f(); t.push(now() - a); } return stat(t); };
const R = { env: { cpu: os.cpus()[0].model, cores: os.cpus().length, node: process.version, platform: os.platform() + ' ' + os.arch(), date: new Date().toISOString(), quick: QUICK } };
const log = (...a) => console.log(...a);
const hexOf = (b) => Buffer.from(b).toString('hex');

async function benchZk() {
  log('[A] Groth16 eligibility proof'); R.zk = [];
  for (const d of [10, 14, 17, 20]) {
    await M.ready(); const E = 12345n, Pm = 777n; const t = M.SparseTree.fromLeaves(d, []); const s = 111n, r = 222n; const c = M.commit(s, r); t.setLeaf(5, c);
    const R_ = t.root(), L = 99n, ep = 1n, K = M.checkpointDigest(R_, L, ep, E, Pm), N = M.nullifier(s, E), B = 424242n, w = t.path(5);
    const input = { K, E, N, B, s, r, R: R_, L, ep, P: Pm, sib: w.sib, bit: w.bit };
    const f = ZK.files(d), vk = ZK.loadVk(d); let proof; await ZK.proveEligibility(d, input);
    const prove = await time(async () => { proof = await ZK.proveEligibility(d, input); }, QUICK ? 3 : 7);
    const verify = await time(() => ZK.verifyEligibility(vk, { K, E, N, B }, proof), QUICK ? 5 : 15);
    const ok = await ZK.verifyEligibility(vk, { K, E, N, B }, proof); const bad = await ZK.verifyEligibility(vk, { K, E, N, B: B + 1n }, proof);
    let cons = null; try { const info = await snarkjs.r1cs.info(path.join(ZK.BUILD, `mvzk_${d}.r1cs`), { info() {}, error() {}, warn() {}, debug() {} }); cons = info.nConstraints; } catch (e) { /* ignore */ }
    R.zk.push({ depth: d, capacity: 2 ** d, constraints: cons, proveMs: prove, verifyMs: verify, proofBytes: JSON.stringify(proof).length, zkeyMB: +(fs.statSync(f.zkey).size / 1e6).toFixed(2), wasmMB: +(fs.statSync(f.wasm).size / 1e6).toFixed(2), validAccepted: ok, tamperedBRejected: !bad });
    log('  depth', d, 'prove', prove.median, 'ms verify', verify.median, 'ms', 'constraints', cons);
  }
}
async function benchBallot() {
  log('[B] Ballot cost vs candidates'); R.ballot = []; const Y = g.G.multiply(g.randScalar());
  for (const C of QUICK ? [2, 5, 10] : [2, 3, 5, 10, 20, 50]) {
    let b; const make = await time(() => { b = el.makeBallot(Y, C, C - 1, 'ctx'); }, 5); const ver = await time(() => { if (!el.verifyBallot(Y, C, b, 'ctx')) throw new Error('verify'); }, 5);
    R.ballot.push({ candidates: C, makeMs: make, verifyMs: ver, bytes: JSON.stringify(b).length }); log('  C', C, make.median, ver.median, JSON.stringify(b).length);
  }
}
async function benchDkg() {
  log('[C] Dealer-free DKG and threshold decryption'); R.dkg = [];
  for (const [n, t] of QUICK ? [[5, 3], [7, 4]] : [[3, 2], [5, 3], [7, 4], [10, 6], [15, 8], [21, 11]]) {
    let d; const tm = await time(() => { d = dkg.runDkg(n, t, 'bench'); }, 3);
    const ct = el.encrypt(g.dec(d.Y), 3, g.randScalar()); const c1 = [g.enc(ct.c1)]; const pd = await time(() => dkg.partialDecrypt(1, d.shares[1], d.publicShares[1], c1, 'c'), 5);
    const parts = dkg.partialDecrypt(1, d.shares[1], d.publicShares[1], c1, 'c'); const pv = await time(() => dkg.verifyPartial(1, d.publicShares[1], c1, parts, 'c'), 5);
    R.dkg.push({ n, t, dkgMs: tm, partialDecryptMs: pd, partialVerifyMs: pv }); log('  n,t', n, t, tm.median, 'ms');
  }
}
async function benchTally() {
  log('[D] Tally vs number of ballots (C=3, t=3 of 5)'); R.tally = []; const d = dkg.runDkg(5, 3, 'bench'); const Y = g.dec(d.Y);
  for (const V of QUICK ? [100, 1000] : [100, 1000, 5000, 20000]) {
    const truth = [0, 0, 0]; const all = [];
    for (let i = 0; i < V; i++) { const c = i % 3; truth[c]++; all.push([0, 1, 2].map((k) => el.encrypt(Y, k === c ? 1 : 0, g.randScalar()))); }
    const a0 = now(); let agg = null; for (const cts of all) agg = agg ? agg.map((a, k) => ({ c1: g.add(a.c1, cts[k].c1), c2: g.add(a.c2, cts[k].c2) })) : cts;
    const aggMs = now() - a0; const aggH = agg.map(el.ctToHex); const c1 = aggH.map((c) => c.c1), c2 = aggH.map((c) => c.c2);
    const p0 = now(); const parts = {}; for (const j of [1, 2, 3]) parts[j] = dkg.partialDecrypt(j, d.shares[j], d.publicShares[j], c1, 'x'); const pMs = now() - p0;
    const v0 = now(); for (const j of [1, 2, 3]) if (!dkg.verifyPartial(j, d.publicShares[j], c1, parts[j], 'x')) throw new Error('bad'); const vMs = now() - v0;
    const c0 = now(); const Ms = dkg.combine(c2, parts); const counts = Ms.map((m) => dkg.dlogSmall(m, V)); const cMs = now() - c0;
    const correct = JSON.stringify(counts) === JSON.stringify(truth);
    R.tally.push({ ballots: V, aggregateMs: +aggMs.toFixed(1), perBallotAggUs: +((aggMs / V) * 1000).toFixed(1), partialDecryptMs: +pMs.toFixed(1), verifyPartialsMs: +vMs.toFixed(1), combineAndDlogMs: +cMs.toFixed(1), correct }); log('  V', V, 'correct', correct, 'dlog+combine', cMs.toFixed(0), 'ms');
  }
}
function benchDelta() {
  log('[E] Epoch delta vs revocation rate (index-level simulation, exact node counts)'); R.delta = [];
  for (const [d, rates] of [[14, [0.001, 0.01, 0.05, 0.1]], [20, [0.001, 0.01, 0.05, 0.1]]]) {
    const N = 2 ** d; for (const rate of rates) {
      const k = Math.max(1, Math.round(N * rate)); const idx = new Set(); while (idx.size < k) idx.add(Math.floor(Math.random() * N));
      const changed = []; for (let l = 0; l <= d; l++) changed.push(new Set()); for (const i of idx) for (let l = 0; l <= d; l++) changed[l].add(i >> l);
      let nodes = 0; for (let l = 0; l <= d; l++) nodes += changed[l].size;
      let affected = 0; for (let i = 0; i < N; i++) { for (let l = 0; l < d; l++) if (changed[l].has((i >> l) ^ 1)) { affected++; break; } }
      const deltaBytes = nodes * (32 + 5), treeBytes = (2 * N - 1) * 32;
      R.delta.push({ depth: d, credentials: N, revokedPct: rate * 100, revoked: k, deltaNodes: nodes, deltaMB: +(deltaBytes / 1e6).toFixed(3), fullTreeMB: +(treeBytes / 1e6).toFixed(2), deltaToTreePct: +((deltaBytes / treeBytes) * 100).toFixed(2), votersWithChangedPathPct: +((affected / N) * 100).toFixed(1) });
    }
  }
  R.delta.forEach((x) => log('  ', JSON.stringify(x)));
}
function benchLog() {
  log('[F] RFC 6962 log'); R.log = [];
  for (const n of QUICK ? [1000, 10000] : [1000, 10000, 100000]) {
    const h = Array.from({ length: n }, () => LOG.leafH(crypto.randomBytes(40))); let a = now(); const root = LOG.MTH(h, 0, n); const rootMs = now() - a;
    const i = Math.floor(n / 3); const ip = LOG.inclusion(h, i); a = now(); const iok = LOG.verifyInclusion(h[i], i, n, ip, root); const ivMs = now() - a;
    const m = Math.floor(n / 2); const old = LOG.MTH(h, 0, m); const cp = LOG.consistency(h, m); a = now(); const cok = LOG.verifyConsistency(m, n, old, root, cp); const cvMs = now() - a;
    const tam = LOG.verifyInclusion(h[i], i + 1, n, ip, root);
    R.log.push({ entries: n, rootMs: +rootMs.toFixed(1), inclusionProofHashes: ip.length, inclusionBytes: ip.length * 32, inclusionVerifyMs: +ivMs.toFixed(3), consistencyProofHashes: cp.length, consistencyBytes: cp.length * 32, consistencyVerifyMs: +cvMs.toFixed(3), validAccepted: iok && cok, wrongIndexRejected: !tam }); log('  n', n, 'proof hashes', ip.length, cp.length);
  }
}
async function benchRegistry() {
  log('[G] Registry: enrol + epoch publication'); R.registry = []; await M.ready();
  for (const n of QUICK ? [200, 1000] : [200, 1000, 4000]) {
    const reg = new Registry({ depth: 14, E: 1n, P: 2n, committee: newCommittee(3), quorum: 2 }); const t0 = now();
    for (let i = 0; i < n; i++) reg.register({ regNo: 'r' + i, bioTag: 't' + i, commitment: String(M.commit(BigInt(i + 1), 5n)) }); const tReg = now() - t0;
    const t1 = now(); reg.advanceEpoch(); const tAdv = now() - t1; const k = Math.ceil(n * 0.01); for (let i = 0; i < k; i++) reg.revoke('r' + i); const t2 = now(); const { delta } = reg.advanceEpoch(); const tRev = now() - t2;
    R.registry.push({ enrolled: n, issueMs: +tReg.toFixed(0), firstEpochMs: +tAdv.toFixed(0), revoke1pctEpochMs: +tRev.toFixed(0), revoke1pctDeltaNodes: delta.length }); log('  n', n, tAdv.toFixed(0), 'ms');
  }
}
async function benchE2E() {
  const V = QUICK ? 8 : 30; log(`[H] End-to-end with real proofs: ${V} voters, 10% revoked, depth 10, 4 replicas, 3-of-5 trustees`);
  const e = await Election.create({ candidates: ['A', 'B', 'C'], depth: 10 }); await M.ready(); const vs = [];
  for (let i = 0; i < V; i++) { const v = await Voter.create(); v.setIndex(e.registry.register({ regNo: 'x' + i, bioTag: 'y' + i, commitment: v.commitment }).index); vs.push(v); }
  e.openOrAdvance(); const nRev = Math.max(1, Math.round(V * 0.1)); for (let i = 0; i < nRev; i++) e.registry.revoke('x' + i); const t1 = now(); const { delta } = e.openOrAdvance(); const epochMs = now() - t1;
  const view = e.publicView(); const prove = [], submit = [], syncT = []; const truth = [0, 0, 0]; let accepted = 0, blocked = 0, bytes = 0;
  for (let i = 0; i < V; i++) { const a = now(); const ok = vs[i].sync(view); syncT.push(now() - a); if (!ok) { blocked++; continue; } const c = i % 3; const b = now(); const m = await vs[i].vote(c); prove.push(now() - b); bytes += JSON.stringify(m).length; const s = now(); const r = await e.cluster.submit(m); submit.push(now() - s); if (r.ok) { accepted++; truth[c]++; } }
  const c0 = now(); const cert = await e.close(); const closeMs = now() - c0; const f0 = now(); const t = await e.finalize(); const finMs = now() - f0;
  const a0 = now(); const v = await Election.verifyPublic({ cfg: e.cfg, vk: e.vk, replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q, checkpoints: e.registry.checkpoints, cert, entries: e.cluster.entries(), tally: e.tally }); const auditMs = now() - a0;
  // attack battery on the same election (before close would be needed; use fresh small election)
  const att = await attacks();
  R.e2e = { voters: V, revoked: nRev, accepted, revokedBlocked: blocked, tallyCorrect: JSON.stringify(t.counts) === JSON.stringify(truth), publicAuditPassed: v.ok, epochPublishMs: +epochMs.toFixed(0), deltaNodes: delta.length, clientSyncMs: stat(syncT), clientProveMs: stat(prove), boardSubmitMs: stat(submit), ballotMsgBytesAvg: Math.round(bytes / Math.max(1, accepted)), closeAndCertifyMs: +closeMs.toFixed(0), trusteeTallyMs: +finMs.toFixed(0), publicAuditMs: +auditMs.toFixed(0), auditMsPerBallot: +(auditMs / V).toFixed(1), attacks: att };
  log('  ', JSON.stringify({ accepted, blocked, tallyCorrect: R.e2e.tallyCorrect, audit: v.ok, auditMs: auditMs.toFixed(0) }));
}
async function attacks() {
  const e = await Election.create({ candidates: ['A', 'B', 'C'], depth: 10 }); const vs = [];
  for (let i = 0; i < 4; i++) { const v = await Voter.create(); v.setIndex(e.registry.register({ regNo: 'a' + i, bioTag: 'b' + i, commitment: v.commitment }).index); vs.push(v); }
  e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView())); const out = {}; const m0 = await vs[0].vote(0); await e.cluster.submit(m0);
  out.doubleVote = (await e.cluster.submit(await vs[0].vote(1))).reason; const m1 = await vs[1].vote(1);
  out.ballotSwap = (await e.cluster.submit({ ...m1, ballot: (await vs[2].vote(2)).ballot })).reason; out.wrongElection = (await e.cluster.submit({ ...m1, E: '1' })).reason;
  const bad = JSON.parse(JSON.stringify(m1)); bad.proof.pi_a[0] = '1'; out.forgedProof = (await e.cluster.submit(bad)).reason;
  try { e.registry.register({ regNo: 'zz', bioTag: 'b0', commitment: '5' }); out.duplicatePerson = 'ACCEPTED'; } catch (x) { out.duplicatePerson = 'rejected'; }
  e.registry.revoke('a3'); e.openOrAdvance(); out.staleCheckpointAfterRevocation = (await e.cluster.submit(await (async () => { return m1; })())).reason; out.revokedVoterCanProve = vs[3].sync(e.publicView());
  out.totalAttackClasses = 7; out.allRejected = out.doubleVote === 'duplicate_nullifier' && out.ballotSwap === 'ballot_digest_mismatch' && out.wrongElection === 'wrong_election' && out.forgedProof === 'invalid_eligibility_proof' && out.duplicatePerson === 'rejected' && out.staleCheckpointAfterRevocation === 'stale_or_unknown_checkpoint' && out.revokedVoterCanProve === false; return out;
}
async function benchPrivacy() {
  log('[I] Anonymity set and nullifier unlinkability'); await M.ready(); const nul = new Set(); let coll = 0; const secrets = Array.from({ length: 2000 }, () => g.toFr(g.bytesToHex(g.randomBytes(40))));
  for (const E of [1n, 2n, 3n]) for (const s of secrets) { const k = M.nullifier(s, E).toString(); if (nul.has(k)) coll++; nul.add(k); }
  R.privacy = { sampleCredentials: 2000, elections: 3, nullifierCollisions: coll, anonymitySetBits: [[100, 100], [1000, 1000], [10000, 10000], [1000000, 1000000]].map(([a]) => ({ active: a, bits: +Math.log2(a).toFixed(2) })), afterRevocation: [{ active: 1000000, revokedPct: 1, bits: +Math.log2(990000).toFixed(3) }, { active: 1000000, revokedPct: 10, bits: +Math.log2(900000).toFixed(3) }], note: 'Anonymity set = number of active credentials; revocation of 10% costs 0.15 bits.' };
  log('  collisions', coll);
}
function benchQuorum() {
  const C = (n, k) => { let r = 1; for (let i = 1; i <= k; i++) r = (r * (n - k + i)) / i; return r; };
  R.quorum = []; for (const f of [1, 2, 3, 4]) for (const p of [0.01, 0.05, 0.1]) { const n = 3 * f + 1; let safe = 0; for (let b = 0; b <= f; b++) safe += C(n, b) * p ** b * (1 - p) ** (n - b); R.quorum.push({ f, replicas: n, quorum: 2 * f + 1, perReplicaCompromiseProb: p, probSafeAndLive: +safe.toFixed(6) }); }
  const T = []; for (const [n, t] of [[5, 3], [7, 4], [10, 6]]) for (const p of [0.05, 0.1]) { let prIntegrity = 0, prLive = 0; for (let b = 0; b <= n; b++) { const pr = C(n, b) * p ** b * (1 - p) ** (n - b); if (b < t) prIntegrity += pr; if (n - b >= t) prLive += pr; } T.push({ n, t, perTrusteeCompromiseProb: p, probPrivacyHolds: +prIntegrity.toFixed(6), probTallyLive: +prLive.toFixed(6) }); } R.trustees = T;
}
(async () => {
  if (process.argv.includes('--only=tally')) { const prev = JSON.parse(fs.readFileSync(path.join(__dirname, 'results.json'), 'utf8')); await benchTally(); prev.tally = R.tally; fs.writeFileSync(path.join(__dirname, 'results.json'), JSON.stringify(prev, null, 2)); fs.writeFileSync(path.join(__dirname, 'REPORT.md'), require('./report')(prev)); await ZK.shutdown(); process.exit(0); }
  await benchZk(); await benchBallot(); await benchDkg(); await benchTally(); benchDelta(); benchLog(); await benchRegistry(); await benchE2E(); await benchPrivacy(); benchQuorum();
  fs.writeFileSync(path.join(__dirname, 'results.json'), JSON.stringify(R, null, 2)); fs.writeFileSync(path.join(__dirname, 'REPORT.md'), require('./report')(R)); log('wrote bench/results.json and bench/REPORT.md'); await ZK.shutdown(); process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
