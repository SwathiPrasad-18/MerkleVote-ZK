'use strict';
const ROOT = require('path').resolve(process.env.MV_ROOT || require('path').join(__dirname, '../../../../MerkleVote-ZK-system/mv'));
// Phase-0 probe tests (read-only w.r.t. source): each test asserts the CURRENT behaviour, so a pass = finding confirmed.
const test = require('node:test'); const assert = require('node:assert/strict');
const { Election } = require(ROOT + '/src/election'); const { Voter } = require(ROOT + '/src/client'); const ZK = require(ROOT + '/src/zk');
const M = require(ROOT + '/src/merkle'); const el = require(ROOT + '/src/crypto/elgamal'); const g = require(ROOT + '/src/crypto/group');
const { ed25519 } = require(ROOT + '/node_modules/@noble/curves/ed25519'); const { ckptMessage, logRootFr } = require(ROOT + '/src/checkpoint');
const { auditBallotLog } = require(ROOT + '/src/trustee');
test.after(() => ZK.shutdown());
async function setup(n) { const e = await Election.create({ candidates: ['A', 'B', 'C'], depth: 10 }); const vs = [];
  for (let i = 0; i < n; i++) { const v = await Voter.create(); v.setIndex(e.registry.register({ regNo: 'R' + i, bioTag: 'T' + i, commitment: v.commitment }).index); vs.push(v); } return { e, vs }; }
const pub = (e, cert, tally) => ({ cfg: e.cfg, vk: e.vk, replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q, checkpoints: e.registry.checkpoints, cert, entries: e.cluster.entries(), tally });

test('P1 RLA gap: ballot from a REVOKED credential under the retired checkpoint, appended after activation, passes public audit', async () => {
  const { e, vs } = await setup(3); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  const stale = await vs[0].vote(0);                        // proof valid at epoch 1
  e.registry.revoke('R0'); e.openOrAdvance();               // epoch 2: R0 revoked, honest board now rejects K1
  assert.equal((await e.cluster.submit(stale)).reason, 'stale_or_unknown_checkpoint');
  vs[1].sync(e.publicView()); assert.ok((await e.cluster.submit(await vs[1].vote(1))).ok);
  for (const r of e.cluster.replicas) r.board._append({ type: 'ballot', K: stale.K, E: stale.E, N: stale.N, B: stale.B, proof: stale.proof, ballot: stale.ballot }); // colluding quorum
  const cert = await e.close(); await e.finalize();
  const v = await Election.verifyPublic(pub(e, cert, e.tally));
  assert.equal(v.ok, true); assert.equal(v.accepted, 2); assert.deepEqual(v.counts, [1, 1, 0]); // revoked ballot counted, audit PASSES
});

test('P2 reattachment: fresh VALID ballot + recomputed B + old eligibility proof is rejected', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  const m = await vs[0].vote(0); const ctx = `${m.E}|${m.N}`; const b2 = el.makeBallot(g.dec(e.cfg.Y), 3, 2, ctx);
  assert.ok(el.verifyBallot(g.dec(e.cfg.Y), 3, b2, ctx));
  const r = await e.cluster.submit({ ...m, ballot: b2, B: el.ballotDigestFr(b2, ctx).toString() });
  assert.equal(r.reason, 'invalid_eligibility_proof');
});

test('P3 recovery adopts a peer checkpoint WITHOUT verifying it', async () => {
  const { e } = await setup(1); e.openOrAdvance();
  e.cluster.replicas[0].mode = 'down'; e.cluster.replicas[1].board.ckpt = { epoch: 99, K: '1' };
  const rec = await e.cluster.recover('R1'); assert.ok(rec.ok); assert.equal(e.cluster.replicas[0].board.ckpt.K, '1');
});

test('P4 auditor accepts two different certified checkpoints for the SAME epoch (no fork detection)', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  await e.cluster.submit(await vs[0].vote(0)); const cert = await e.close();
  const c1 = e.registry.checkpoints[0]; const R = 12345n; const K = M.checkpointDigest(R, BigInt(c1.L), 1n, BigInt(e.cfg.electionId), BigInt(e.cfg.P));
  const fork = { ...c1, R: R.toString(), K: K.toString(), sigs: [] }; const msg = new TextEncoder().encode(ckptMessage(fork));
  for (const m of e.committee) fork.sigs.push({ signer: m.id, sig: g.bytesToHex(ed25519.sign(msg, g.hexToBytes(m.sk))) });
  const a = await auditBallotLog({ cfg: e.cfg, vk: e.vk, cert, entries: e.cluster.entries(), replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q, checkpoints: [c1, fork] });
  assert.equal(a.ok, true);
});

test('P5 cluster reports acceptance with only f+1 (=2 of 4) replicas accepting; replica state diverges', async () => {
  const { e, vs } = await setup(1); e.openOrAdvance(); vs[0].sync(e.publicView()); const m = await vs[0].vote(0);
  e.cluster.replicas[2].board.nullifiers.add(m.N); e.cluster.replicas[3].board.nullifiers.add(m.N);
  const r = await e.cluster.submit(m); assert.equal(r.ok, true);
  assert.deepEqual(e.cluster.replicas.map((x) => x.board.entries.length), [1, 1, 0, 0]);
});

test('P6 ballot with identity c1 (r = 0, plaintext vote visible) passes ballot validity', async () => {
  const Y = g.dec((await Election.create({ candidates: ['A', 'B'], depth: 10 })).cfg.Y);
  const cts = [el.encrypt(Y, 0, 0n), el.encrypt(Y, 1, 0n)]; const bp = cts.map((c, i) => el.proveBit(Y, c, i, 0n, 'x|bit|' + i));
  const S = el.sumCt(cts); const sp = el.proveDleq('sum', g.G, Y, S.c1, g.sub(S.c2, g.G), 0n, 'x|sum');
  assert.equal(el.verifyBallot(Y, 2, { cts: cts.map(el.ctToHex), bitProofs: bp, sumProof: sp }, 'x'), true);
  assert.equal(el.ctToHex(cts[1]).c2, g.enc(g.G));        // c2 == G reveals the choice publicly
});
