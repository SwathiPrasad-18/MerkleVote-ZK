'use strict';
const test = require('node:test'); const assert = require('node:assert/strict');
const { Election } = require('../src/election'); const { Voter } = require('../src/client'); const ZK = require('../src/zk');
const M = require('../src/merkle'); const el = require('../src/crypto/elgamal'); const g = require('../src/crypto/group');
const { Trustee } = require('../src/trustee'); const { verifyCert } = require('../src/board');
test.after(() => ZK.shutdown());

async function setup(n, opts = {}) {
  const e = await Election.create({ candidates: ['Alice', 'Bob', 'Carol'], depth: 10, ...opts });
  const vs = [];
  for (let i = 0; i < n; i++) { const v = await Voter.create(); v.setIndex(e.registry.register({ regNo: 'REG' + i, bioTag: 'TAG' + i, commitment: v.commitment }).index); vs.push(v); }
  return { e, vs };
}
const pub = (e, cert, tally) => ({ cfg: e.cfg, vk: e.vk, replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q, checkpoints: e.registry.checkpoints, cert, entries: e.cluster.entries(), tally });

test('end-to-end: correct tally, public verification, no plaintext on board', async () => {
  const { e, vs } = await setup(5); e.openOrAdvance(); const view = e.publicView(); const choices = [0, 1, 1, 2, 1];
  for (let i = 0; i < 5; i++) { vs[i].sync(view); assert.ok((await e.cluster.submit(await vs[i].vote(choices[i]))).ok); }
  const cert = await e.close(); assert.ok(verifyCert(cert, e.cluster.replicaPubs(), e.cluster.q));
  const t = await e.finalize(); assert.deepEqual(t.counts, [1, 3, 1]);
  const v = await Election.verifyPublic(pub(e, cert, e.tally)); assert.ok(v.ok); assert.deepEqual(v.counts, [1, 3, 1]);
  assert.ok(!JSON.stringify(e.cluster.entries()).includes('Bob'));
  // tampered tally is detected by any verifier
  const bad = JSON.parse(JSON.stringify(e.tally)); bad.counts = [5, 0, 0];
  assert.equal((await Election.verifyPublic(pub(e, cert, bad))).ok, false);
});

test('attacks: double vote, forged ballot swap, wrong election, malformed ballot, unregistered voter', async () => {
  const { e, vs } = await setup(3); e.openOrAdvance(); const view = e.publicView(); vs.forEach((v) => v.sync(view));
  const m0 = await vs[0].vote(0); assert.ok((await e.cluster.submit(m0)).ok);
  assert.equal((await e.cluster.submit(await vs[0].vote(1))).reason, 'duplicate_nullifier');           // double vote (new ballot, same nullifier)
  const m1 = await vs[1].vote(1);
  const swapped = { ...m1, ballot: (await vs[2].vote(2)).ballot };                                       // swap ballot after proving
  assert.equal((await e.cluster.submit(swapped)).reason, 'ballot_digest_mismatch');
  assert.equal((await e.cluster.submit({ ...m1, E: '12345' })).reason, 'wrong_election');
  const val2 = JSON.parse(JSON.stringify(m1)); val2.ballot.cts[0] = el.ctToHex(el.encrypt(g.dec(e.cfg.Y), 2, 5n));
  val2.B = el.ballotDigestFr(val2.ballot, `${m1.E}|${m1.N}`).toString();
  assert.equal((await e.cluster.submit(val2)).reason, 'invalid_ballot_proof');                           // vote "2" in a slot
  const outsider = await Voter.create(); outsider.setIndex(5); outsider.path = vs[0].path; outsider.cfg = e.cfg; outsider.cp = e.registry.latest(); outsider.eligible = true;
  await assert.rejects(() => outsider.vote(0));                                                          // witness does not satisfy the circuit
  assert.ok((await e.cluster.submit(m1)).ok);
});

test('revocation: revoked voter cannot vote, stale-checkpoint proofs rejected, honest voters refresh via delta', async () => {
  const { e, vs } = await setup(8); e.openOrAdvance(); const view1 = e.publicView(); vs.forEach((v) => v.sync(view1));
  const staleMsg = await vs[3].vote(0);                                                                   // proof made at epoch 1
  e.registry.revoke('REG2'); const { delta } = e.openOrAdvance(); const view2 = e.publicView();
  assert.equal((await e.cluster.submit(staleMsg)).reason, 'stale_or_unknown_checkpoint');                 // freeze policy
  assert.equal(vs[2].sync(view2), false); await assert.rejects(() => vs[2].vote(0));                      // revoked
  assert.equal(vs[3].sync(view2), true); assert.equal(vs[3].mode, 'delta');
  const rebuilt = M.SparseTree.fromLeaves(10, view2.leaves.map(BigInt)).path(3);
  assert.deepEqual(vs[3].path.sib.map(String), rebuilt.sib.map(String));                                  // delta refresh == full rebuild
  assert.ok((await e.cluster.submit(await vs[3].vote(1))).ok);
  assert.ok(delta.length > 0 && delta.length < 8 * 11);
});

test('registry: duplicate person / registration number rejected', async () => {
  const { e } = await setup(1); const v = await Voter.create();
  assert.throws(() => e.registry.register({ regNo: 'REG0', bioTag: 'NEW', commitment: v.commitment }), /already enrolled/);
  assert.throws(() => e.registry.register({ regNo: 'NEW', bioTag: 'TAG0', commitment: v.commitment }), /duplicate person/);
});

test('board replicas: tolerate f faults; equivocating replica cannot block or forge; no quorum with f+1 down', async () => {
  const { e, vs } = await setup(3); e.openOrAdvance(); const view = e.publicView(); vs.forEach((v) => v.sync(view));
  e.cluster.replicas[0].mode = 'down';                                                                    // one crash fault
  assert.ok((await e.cluster.submit(await vs[0].vote(0))).ok);
  const rec = await e.cluster.recover('R1'); assert.ok(rec.ok); assert.equal(rec.replayed, 1);              // crashed replica catches up by validated replay
  e.cluster.replicas[1].mode = 'equivocate';                                                              // now one Byzantine signer
  assert.ok((await e.cluster.submit(await vs[1].vote(1))).ok);
  const cert = await e.close(); assert.equal(cert.sigs.length, 3); assert.ok(!cert.sigs.some((s) => s.id === 'R2'));
  assert.ok(verifyCert(cert, e.cluster.replicaPubs(), e.cluster.q));
  const forged = { ...cert, sigs: cert.sigs.slice(0, 2) }; assert.equal(verifyCert(forged, e.cluster.replicaPubs(), e.cluster.q), false);
});

test('board: no quorum when more than f replicas are down', async () => {
  const { e, vs } = await setup(1); e.openOrAdvance(); vs[0].sync(e.publicView());
  e.cluster.replicas[0].mode = 'down'; e.cluster.replicas[1].mode = 'down';
  assert.equal((await e.cluster.submit(await vs[0].vote(0))).reason, 'no_quorum');
});

test('trustees: threshold liveness, bad partial detection, finalization binding', async () => {
  const { e, vs } = await setup(4); e.openOrAdvance(); const view = e.publicView(); vs.forEach((v) => v.sync(view));
  for (let i = 0; i < 4; i++) await e.cluster.submit(await vs[i].vote(i % 3));
  // trustees refuse before the log is closed/certified
  const early = await e.trustees[0].decryptShare({ cert: { ...e.cluster.replicas[0].signCheckpoint(), E: e.cfg.electionId, closed: false, sigs: [] }, entries: e.cluster.entries(), checkpoints: e.registry.checkpoints });
  assert.equal(early.ok, false);
  const cert = await e.close();
  let t = await e.finalize({ offline: [1, 4] }); assert.deepEqual(t.counts, [2, 1, 1]);                    // 3 of 5 online (t = 3)
  e.trustees.forEach((x) => (x.releasedRoot = null));
  t = await e.finalize({ offline: [1, 2, 3] }); assert.equal(t.ok, false);                                // only 2 < t
  t = await e.finalize({ badTrustees: [2] }); assert.deepEqual(t.counts, [2, 1, 1]);                      // bad partial filtered out
  assert.ok(!t.usedTrustees.includes(2));
  // tampered log entries -> trustees refuse (root mismatch)
  const tr = e.trustees[0]; tr.releasedRoot = null; const entries = JSON.parse(JSON.stringify(e.cluster.entries())); entries[0].N = '1';
  assert.equal((await tr.decryptShare({ cert, entries, checkpoints: e.registry.checkpoints })).reason, 'root_mismatch');
  // a trustee that released for one log refuses a different one
  tr.releasedRoot = 'deadbeef'; assert.equal((await tr.decryptShare({ cert, entries: e.cluster.entries(), checkpoints: e.registry.checkpoints })).reason, 'already_released_for_different_log');
});
