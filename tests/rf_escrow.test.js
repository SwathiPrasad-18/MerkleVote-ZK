'use strict';
// MerkleVote-RF escrow mode: witness-free, revocation-linearizable acceptance (H1). Attack and property tests.
const test = require('node:test'); const assert = require('node:assert/strict');
const { Election } = require('../src/election'); const { RFVoter } = require('../src/rf/voter'); const ZK = require('../src/zk');
const SM = require('../src/statemachine'); const X = require('../src/rf/escrow'); const M = require('../src/merkle');
const g = require('../src/crypto/group'); const { ed25519 } = require('@noble/curves/ed25519');
test.after(() => ZK.shutdown());

async function setup(n) {
  const e = await Election.create({ candidates: ['A', 'B', 'C'], depth: 10, mode: 'escrow' }); const vs = [];
  for (let i = 0; i < n; i++) vs.push(await enrol(e, i));
  return { e, vs };
}
async function enrol(e, i) {
  const v = await RFVoter.create(); const reg = await v.registration(e.cfg);
  v.setIndex((await e.registerEscrow({ regNo: 'R' + i, bioTag: 'T' + i, commitment: reg.commitment, escrow: reg.escrow, proof: reg.proof })).index);
  return v;
}
const pub = (e, cert, tally) => ({ cfg: e.cfg, vk: e.vk, replicaPubs: e.cluster.replicaPubs(), quorum: e.cluster.q, cert, entries: e.cluster.entries(), tally, issuance: e.registry.publicIssuance() });
const allAppend = (e, entry) => e.cluster.replicas.forEach((r) => r.board._append(entry));
const polSign = (e, req) => ({ ...req, sig: g.bytesToHex(ed25519.sign(new TextEncoder().encode(SM.reqMessage(e.cfg.electionId, req)), g.hexToBytes(e.polKey))) });

test('ESC-01 happy path: exact revocation point, honest voters never refresh, correct tally and audit', async () => {
  const { e, vs } = await setup(4); e.openOrAdvance(); const view1 = e.publicView(); vs.forEach((v) => assert.ok(v.sync(view1)));
  assert.ok((await e.cluster.submit(await vs[0].vote(0))).ok);                 // before any revocation
  const b1 = await vs[1].vote(1);                                              // R1 prepares a ballot ...
  const rv = (await e.revoke('R1', 'test')); assert.ok(rv.ok, rv.reason);              // ... but is revoked first
  assert.equal(rv.N, M.nullifierV2(vs[1].s, BigInt(e.cfg.electionId)).toString());
  assert.equal((await e.cluster.submit(b1)).reason, 'revoked_nullifier');
  const v4 = await enrol(e, 4); e.openOrAdvance(); assert.ok(v4.sync(e.publicView()));       // epoch 2 adds a voter
  assert.ok((await e.cluster.submit(await vs[2].vote(2))).ok);                 // epoch-1 witness, no refresh
  assert.ok((await e.cluster.submit(await v4.vote(2))).ok);
  assert.equal(vs[2].syncs, 1);
  const cert = await e.close(); const t = await e.finalize(); assert.ok(t.ok, t.reason); assert.deepEqual(t.counts, [1, 0, 2]);
  const a = await Election.verifyPublic(pub(e, cert, e.tally)); assert.ok(a.ok, a.reason); assert.equal(a.accepted, 3);
  assert.deepEqual(e.cluster.entries().map((x) => x.type), ['checkpoint', 'ballot', 'revoke', 'checkpoint', 'ballot', 'ballot', 'close']);
});

test('ESC-02 historical semantics: a ballot ordered before the revoke entry stays counted', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  assert.ok((await e.cluster.submit(await vs[0].vote(1))).ok); assert.ok((await e.revoke('R0')).ok);
  assert.ok((await e.cluster.submit(await vs[1].vote(1))).ok);
  const cert = await e.close(); const t = await e.finalize(); assert.deepEqual(t.counts, [0, 2, 0]);
  assert.ok((await Election.verifyPublic(pub(e, cert, e.tally))).ok);
});

test('ESC-03 corrupt quorum inserts a revoked ballot after the revoke entry: audit fails closed, trustees refuse', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  const b0 = await vs[0].vote(0); assert.ok((await e.revoke('R0')).ok);
  allAppend(e, SM.ballotEntry(b0));
  const cert = await e.close(); const a = await Election.verifyPublic(pub(e, cert, {}));
  assert.equal(a.ok, false); assert.match(a.reason, /^invalid_entry_\d+_revoked_nullifier$/);
  assert.equal((await e.finalize()).ok, false);
});

test('ESC-04 forged or malformed revocations are rejected', async () => {
  const { e, vs } = await setup(3); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  const pending = (await e.revoke('R0', 'x', { submit: false })).entry;               // RA has signed it into the CRL
  const tryE = (patch) => e.cluster.submitRevoke({ ...pending, ...patch }).reason;
  assert.equal(tryE({ N: M.nullifierV2(vs[1].s, BigInt(e.cfg.electionId)).toString() }), 'nullifier_mismatch');   // frame another voter
  assert.equal(tryE({ shares: pending.shares.slice(0, 2) }), 'insufficient_valid_shares');
  assert.equal(tryE({ shares: pending.shares.map((s) => ({ ...s, z: '1' })) }), 'insufficient_valid_shares');
  assert.equal(tryE({ req: { ...pending.req, sig: '00'.repeat(64) } }), 'bad_revocation_request');
  const other = e.registry.revocationTarget('R1');
  assert.equal(tryE({ U: other.U }), 'escrow_not_registered');
  assert.equal(tryE({ req: polSign(e, { ...pending.req, serial: 2 }) }), 'revocation_out_of_order');
  assert.ok(e.cluster.submitRevoke(pending).ok);
  const dup = polSign(e, { serial: 2, index: pending.index, reasonDigest: 'dup' });
  assert.equal(e.cluster.submitRevoke({ ...pending, req: dup }).reason, 'already_revoked');
  // 3 of 5 authorities suffice even if two are offline
  const r2 = (await e.revoke('R2', 'y', { members: [2, 4, 5] })); assert.ok(r2.ok, r2.reason);
});

test('ESC-05 censorship: a revocation in the CRL but missing from the log blocks close and fails audit', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  (await e.revoke('R0', 'censored', { submit: false }));                              // RA committed it; the board never ordered it
  assert.ok((await e.cluster.submit(await vs[0].vote(0))).ok);                // revoked voter slips in
  await assert.rejects(() => e.close(), /crl_not_fully_activated/);
  allAppend(e, SM.closeEntry(e.cfg.electionId, e.ra.head()));                 // corrupt quorum closes anyway
  const fin = e.cluster.finalize(); assert.ok(fin.ok);
  const a = await Election.verifyPublic(pub(e, fin.cert, {})); assert.equal(a.ok, false); assert.match(a.reason, /crl_not_fully_activated$/);
});

test('ESC-06 registration attacks: wrong escrow plaintext, identity U, proof for another commitment', async () => {
  const e = await Election.create({ candidates: ['A', 'B'], depth: 10, mode: 'escrow' });
  const v = await RFVoter.create(); const reg = await v.registration(e.cfg);
  const w = await RFVoter.create(); const regW = await w.registration(e.cfg);
  await assert.rejects(() => e.registerEscrow({ regNo: 'a', bioTag: 'a', commitment: reg.commitment, escrow: regW.escrow, proof: reg.proof }), /invalid registration proof/);
  await assert.rejects(() => e.registerEscrow({ regNo: 'b', bioTag: 'b', commitment: reg.commitment, escrow: { U: X.ID, ct: reg.escrow.ct }, proof: reg.proof }), /invalid escrow/);
  await assert.rejects(() => e.registerEscrow({ regNo: 'c', bioTag: 'c', commitment: regW.commitment, escrow: reg.escrow, proof: reg.proof }), /invalid registration proof/);
  const tamper = { ...reg.escrow, ct: (BigInt(reg.escrow.ct) + 1n).toString() };
  await assert.rejects(() => e.registerEscrow({ regNo: 'd', bioTag: 'd', commitment: reg.commitment, escrow: tamper, proof: reg.proof }), /invalid registration proof/);
  assert.ok((await e.registerEscrow({ regNo: 'ok', bioTag: 'ok', commitment: reg.commitment, escrow: reg.escrow, proof: reg.proof })).index === 0);
  const again = await v.registration(e.cfg); assert.notEqual(again.escrow.ct, reg.escrow.ct);   // escrows are randomised
});

test('ESC-07 offline voter: witness from epoch 1 still valid after 3 epochs of additions and revocations', async () => {
  const { e, vs } = await setup(3); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  for (let k = 0; k < 3; k++) { await enrol(e, 10 + k); e.openOrAdvance(); }
  assert.ok((await e.revoke('R1')).ok); assert.ok((await e.revoke('R11')).ok);
  const r = await e.cluster.submit(await vs[0].vote(0)); assert.ok(r.ok, r.reason); assert.equal(vs[0].syncs, 1);
  assert.equal(e.registry.latest().epoch, 4);
});

// Gaps G1/G2 (found while writing the RLA proof): a CORRUPT REGISTRAR skips the REG check.
test('ESC-08 corrupt registrar gives a voter an escrow that does not encrypt its nullifier: the RA refuses to decrypt it, and audit and trustees fail closed', async () => {
  const e = await Election.create({ candidates: ['A', 'B', 'C'], depth: 10, mode: 'escrow' });
  const v = await RFVoter.create(); const w = await RFVoter.create(); const regW = await w.registration(e.cfg);
  // registrar bypasses registerEscrow (no REG check) and pairs v's commitment with w's escrow + proof
  v.setIndex(e.registry.register({ regNo: 'R0', bioTag: 'T0', commitment: v.commitment.toString(), escrow: regW.escrow, proof: regW.proof }).index);
  const h = await enrol(e, 1);
  e.openOrAdvance(); const view = e.publicView(); v.sync(view); h.sync(view);
  const rv = (await e.revoke('R0', 'ineligible')); assert.equal(rv.ok, false); assert.equal(rv.reason, 'ra_refused_invalid_registration_proof'); // honest RA refuses before decrypting
  assert.equal(e.ra.crl.length, 0, 'nothing entered the CRL');
  assert.ok((await e.cluster.submit(await v.vote(0))).ok, 'v cannot be revoked, so it votes');
  assert.ok((await e.cluster.submit(await h.vote(1))).ok);
  const cert = await e.close();
  const a = await Election.verifyPublic(pub(e, cert, {})); assert.equal(a.ok, false); assert.match(a.reason, /^issuance_invalid_registration_proof_0$/);
  const t = await e.finalize(); assert.equal(t.ok, false); assert.match(t.reason, /^issuance_invalid_registration_proof_0$/);
});

test('ESC-09 corrupt registrar activates a leaf that is not in the issuance log: audit fails (tree_root_mismatch)', async () => {
  const { e, vs } = await setup(2); e.registry.tree.setLeaf(7, 123456789n);        // phantom credential
  e.openOrAdvance(); const view = e.publicView(); view.leaves = view.leaves.slice(); while (view.leaves.length < 8) view.leaves.push('0'); view.leaves[7] = '123456789'; // registrar publishes leaves consistent with its root
  vs.forEach((v) => assert.ok(v.sync(view))); assert.ok((await e.cluster.submit(await vs[0].vote(0))).ok);
  const cert = await e.close(); const a = await Election.verifyPublic(pub(e, cert, {}));
  assert.equal(a.ok, false); assert.match(a.reason, /^issuance_tree_root_mismatch_epoch_1$/);
});

test('ESC-10 issuance data withheld or altered: audit fails closed', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); vs.forEach((v) => v.sync(e.publicView()));
  assert.ok((await e.cluster.submit(await vs[0].vote(0))).ok); const cert = await e.close();
  const p = pub(e, cert, {});
  assert.match((await Election.verifyPublic({ ...p, issuance: undefined })).reason, /^issuance_log_missing$/);
  const recs = p.issuance.records.slice(); recs[1] = recs[1].replace(/\|[0-9a-f]{64}$/, '|' + '0'.repeat(64));
  assert.match((await Election.verifyPublic({ ...p, issuance: { ...p.issuance, records: recs } })).reason, /^issuance_log_root_mismatch_epoch_1$/);
});

test('ESC-11 decryption-oracle attack: a corrupt registrar registers U\' = U_victim + x*B8 and asks for its revocation; the RA refuses', async () => {
  const { e, vs } = await setup(2); e.openOrAdvance(); const tg = e.registry.revocationTarget('R0');
  const x = X.randScalar(); const U2 = X.add(tg.U.map(BigInt), X.mul(X.B8(), x)).map(String);
  const w = await RFVoter.create(); const regW = await w.registration(e.cfg);             // a real proof, for a different escrow
  e.registry.register({ regNo: 'EVIL', bioTag: 'EVIL', commitment: w.commitment.toString(), escrow: { U: U2, ct: regW.escrow.ct }, proof: regW.proof });
  e.openOrAdvance();
  const r = await e.revoke('EVIL', 'oracle'); assert.equal(r.ok, false); assert.equal(r.reason, 'ra_refused_invalid_registration_proof');
  assert.equal(e.ra.decrypted.size, 0);
  assert.throws(() => e.ra.shares(tg.index, tg.U), /no CRL request/);               // and no share without a CRL entry
});
