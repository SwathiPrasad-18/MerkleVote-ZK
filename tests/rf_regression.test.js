'use strict';
// MerkleVote-RF regression tests: each test is a Phase-0 probe attack (research/audit/probes) that must now FAIL.
const test = require('node:test'); const assert = require('node:assert/strict');
const { Election } = require('../src/election'); const { Voter } = require('../src/client'); const ZK = require('../src/zk');
const M = require('../src/merkle'); const el = require('../src/crypto/elgamal'); const g = require('../src/crypto/group');
const SM = require('../src/statemachine'); const { ed25519 } = require('@noble/curves/ed25519'); const { ckptMessage } = require('../src/checkpoint');
test.after(() => ZK.shutdown());
async function setup(n) { const e = await Election.create({ candidates: ['A', 'B', 'C'], depth: 10 }); const vs = [];
  for (let i = 0; i < n; i++) { const v = await Voter.create(); v.setIndex(e.registry.register({ regNo: 'R' + i, bioTag: 'T' + i, commitment: v.commitment }).index); vs.push(v); } return { e, vs }; }
const pub = (e, cert, tally) => ({ cfg: e.cfg, vk: e.vk, replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q, cert, entries: e.cluster.entries(), tally });
const allAppend = (e, entry) => e.cluster.replicas.forEach((r) => r.board._append(entry));   // colluding replicas bypass validation

test('RF-01 (was P1): revoked ballot under the retired checkpoint, inserted by a corrupt quorum, fails audit and trustees refuse', async () => {
  const { e, vs } = await setup(3); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  const stale = await vs[0].vote(0); e.registry.revoke('R0'); e.openOrAdvance();
  vs[1].sync(e.publicView()); assert.ok((await e.cluster.submit(await vs[1].vote(1))).ok);
  allAppend(e, SM.ballotEntry(stale));
  const cert = await e.close();
  const a = await Election.verifyPublic(pub(e, cert, { aggregate: [], partials: [], counts: [] }));
  assert.equal(a.ok, false); assert.match(a.reason, /^invalid_entry_\d+_stale_or_unknown_checkpoint$/);
  const t = await e.finalize(); assert.equal(t.ok, false);
});

test('RF-02 (control, was P2): reattaching an eligibility proof to a fresh valid ballot is rejected', async () => {
  const { e, vs } = await setup(1); e.openOrAdvance(); vs[0].sync(e.publicView());
  const m = await vs[0].vote(0); const ctx = `${m.E}|${m.N}`; const b2 = el.makeBallot(g.dec(e.cfg.Y), 3, 2, ctx);
  assert.equal((await e.cluster.submit({ ...m, ballot: b2, B: el.ballotDigestFr(b2, ctx).toString() })).reason, 'invalid_eligibility_proof');
});

test('RF-03 (was P3): recovery replays the log and copies no peer state; a corrupted peer log is refused', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  e.cluster.replicas[0].mode = 'down';
  e.registry.revoke('R1'); e.openOrAdvance(); vs[0].sync(e.publicView()); assert.ok((await e.cluster.submit(await vs[0].vote(0))).ok);
  const rec = await e.cluster.recover('R1'); assert.ok(rec.ok); assert.equal(rec.replayed, 2);
  assert.equal(e.cluster.replicas[0].board.ckpt.epoch, 2); assert.equal(e.cluster.replicas[0].board.root(), e.cluster.replicas[1].board.root());
  e.cluster.replicas[0].mode = 'down';
  for (const r of e.cluster.replicas.slice(1)) r.board._append({ type: 'ballot', E: e.cfg.electionId, K: '1', N: '2', B: '3', proof: {}, ballot: {} });
  assert.match((await e.cluster.recover('R1')).reason, /^replay_rejected:/);
});

test('RF-04 (was P4): a forked checkpoint for an already-active epoch is rejected by replicas and by the auditor', async () => {
  const { e, vs } = await setup(1); e.openOrAdvance(); vs[0].sync(e.publicView());
  const c1 = e.registry.checkpoints[0]; const R = 12345n; const K = M.checkpointDigest(R, BigInt(c1.L), 1n, BigInt(e.cfg.electionId), BigInt(e.cfg.P));
  const fork = { ...c1, R: R.toString(), K: K.toString(), sigs: [] }; const msg = new TextEncoder().encode(ckptMessage(fork));
  for (const m of e.committee) fork.sigs.push({ signer: m.id, sig: g.bytesToHex(ed25519.sign(msg, g.hexToBytes(m.sk))) });
  assert.equal(e.cluster.submitCheckpoint(fork, []).reason, 'stale_epoch');
  allAppend(e, SM.checkpointEntry(e.cfg.electionId, fork, []));
  const cert = await e.close(); const a = await Election.verifyPublic(pub(e, cert, {}));
  assert.equal(a.ok, false); assert.match(a.reason, /stale_epoch$/);
});

test('RF-05 (was P5): an entry accepted by only 2 of 4 replicas is NOT committed and no replica diverges', async () => {
  const { e, vs } = await setup(1); e.openOrAdvance(); vs[0].sync(e.publicView()); const m = await vs[0].vote(0);
  e.cluster.replicas[2].board.nullifiers.add(m.N); e.cluster.replicas[3].board.nullifiers.add(m.N);
  const r = await e.cluster.submit(m); assert.equal(r.ok, false); assert.equal(r.reason, 'replicas_disagree');
  assert.deepEqual(e.cluster.replicas.map((x) => x.board.entries.length), [1, 1, 1, 1]);
});

test('RF-06 (was P6): a ballot with randomness 0 is rejected', async () => {
  const Y = g.mul(g.G, g.randScalar()); const cts = [el.encrypt(Y, 0, 0n), el.encrypt(Y, 1, 0n)];
  const bp = cts.map((c, i) => el.proveBit(Y, c, i, 0n, 'x|bit|' + i)); const S = el.sumCt(cts);
  const sp = el.proveDleq('sum', g.G, Y, S.c1, g.sub(S.c2, g.G), 0n, 'x|sum');
  assert.equal(el.verifyBallot(Y, 2, { cts: cts.map(el.ctToHex), bitProofs: bp, sumProof: sp }, 'x'), false);
});

test('RF-07: entries after the close marker are rejected by replicas and fail audit', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  assert.ok((await e.cluster.submit(await vs[0].vote(0))).ok); assert.ok(e.cluster.close().ok);
  const late = await vs[1].vote(1); assert.equal((await e.cluster.submit(late)).reason, 'election_closed');
  allAppend(e, SM.ballotEntry(late)); allAppend(e, SM.closeEntry(e.cfg.electionId));
  const fin = e.cluster.finalize(); assert.ok(fin.ok);
  const a = await Election.verifyPublic(pub(e, fin.cert, {})); assert.equal(a.ok, false); assert.match(a.reason, /election_closed$/);
});

test('RF-08: historical semantics — a ballot ordered BEFORE the revoking checkpoint stays counted', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  assert.ok((await e.cluster.submit(await vs[0].vote(2))).ok);        // R0 votes at epoch 1
  e.registry.revoke('R0'); e.openOrAdvance();                          // then R0 is revoked
  vs[1].sync(e.publicView()); assert.ok((await e.cluster.submit(await vs[1].vote(0))).ok);
  const cert = await e.close(); const t = await e.finalize(); assert.deepEqual(t.counts, [1, 0, 1]);
  const v = await Election.verifyPublic(pub(e, cert, e.tally)); assert.ok(v.ok); assert.equal(v.accepted, 2);
  assert.deepEqual(e.cluster.entries().map((x) => x.type), ['checkpoint', 'ballot', 'checkpoint', 'ballot', 'close']);
});
