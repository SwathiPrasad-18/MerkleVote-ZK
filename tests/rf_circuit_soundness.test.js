'use strict';
// Circuit binding checks (CIRCUIT_AUDIT §static-analysis follow-up). For each RF circuit, a valid proof must fail
// verification if ANY single public signal is changed. This empirically covers circomspect/--inspect finding
// CA01 "B does not appear in any constraint": B is bound through the extra public-input rows snarkjs adds at setup
// (node_modules/snarkjs/src/zkey_new.js, loop `for (let s = 0; s <= nPublic; s++)`).
const test = require('node:test'); const assert = require('node:assert/strict');
const { Election } = require('../src/election'); const { RFVoter } = require('../src/rf/voter'); const ZK = require('../src/zk');
const ZR = require('../src/rf/zkrf');
test.after(() => ZK.shutdown());
const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const bump = (x) => ((BigInt(x) + 1n) % P).toString();

async function fixture() {
  const e = await Election.create({ candidates: ['A', 'B', 'C'], depth: 10, mode: 'escrow' });
  const v = await RFVoter.create(); const reg = await v.registration(e.cfg);
  v.setIndex((await e.registerEscrow({ regNo: 'R0', bioTag: 'T0', commitment: reg.commitment, escrow: reg.escrow, proof: reg.proof })).index);
  e.openOrAdvance(); assert.ok(v.sync(e.publicView())); const m = await v.vote(1);
  return { reg, m };
}

test('CS-01 REG: valid proof verifies; changing any one of the 7 public signals fails', async () => {
  const { reg } = await fixture(); const vk = ZR.loadVk('mvrf_reg');
  assert.equal(reg.publicSignals.length, 7);
  assert.ok(await ZR.verify(vk, reg.publicSignals, reg.proof));
  for (let i = 0; i < 7; i++) { const ps = reg.publicSignals.slice(); ps[i] = bump(ps[i]);
    assert.equal(await ZR.verify(vk, ps, reg.proof), false, `REG public signal ${i} not bound`); }
});

test('CS-02 ELIG: valid proof verifies; changing any of K,E,N,B (incl. unconstrained B) fails', async () => {
  const { m } = await fixture(); const vk = ZR.loadVk('mvrf_elig_10'); const ps = [m.K, m.E, m.N, m.B].map(String);
  assert.ok(await ZR.verify(vk, ps, m.proof));
  for (let i = 0; i < 4; i++) { const q = ps.slice(); q[i] = bump(q[i]);
    assert.equal(await ZR.verify(vk, q, m.proof), false, `ELIG public signal ${['K','E','N','B'][i]} not bound`); }
});

test('CS-03 ELIG: B reduced mod p aliasing — B+p is rejected as non-canonical by the verifier path', async () => {
  const { m } = await fixture(); const vk = ZR.loadVk('mvrf_elig_10'); const q = [m.K, m.E, m.N, (BigInt(m.B) + P).toString()];
  assert.equal(await ZR.verify(vk, q, m.proof), false);
});
