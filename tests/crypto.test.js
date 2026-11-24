'use strict';
const test = require('node:test'); const assert = require('node:assert');
const g = require('../src/crypto/group'); const el = require('../src/crypto/elgamal'); const dkg = require('../src/crypto/dkg');

test('ballot proofs accept valid ballots and reject malformed ones', () => {
  const x = g.randScalar(), Y = g.mul(g.G, x);
  const b = el.makeBallot(Y, 4, 2, 'ctx');
  assert.ok(el.verifyBallot(Y, 4, b, 'ctx'));
  assert.ok(!el.verifyBallot(Y, 4, b, 'other-ctx'), 'proof is bound to its context');
  // double vote: encrypt two ones with valid-looking bit proofs -> sum proof must fail
  const rs = [g.randScalar(), g.randScalar(), g.randScalar()], cts = [], bp = [];
  [1, 1, 0].forEach((m, i) => { const ct = el.encrypt(Y, m, rs[i]); cts.push(ct); bp.push(el.proveBit(Y, ct, m, rs[i], 'c|bit|' + i)); });
  const S = el.sumCt(cts); const R = g.mod(rs[0] + rs[1] + rs[2]);
  const forged = { cts: cts.map(el.ctToHex), bitProofs: bp, sumProof: el.proveDleq('sum', g.G, Y, S.c1, g.sub(S.c2, g.G), R, 'c|sum') };
  assert.ok(!el.verifyBallot(Y, 3, forged, 'c'), 'two votes in one ballot rejected');
  // value 2 in a component: bit proof cannot be produced honestly
  const ct2 = el.encrypt(Y, 2, rs[0]); const p = el.proveBit(Y, ct2, 1, rs[0], 'c|bit|0');
  assert.ok(!el.verifyBit(Y, ct2, p, 'c|bit|0'));
  // tampered ciphertext
  const t = JSON.parse(JSON.stringify(b)); t.cts[0] = el.ctToHex(el.encrypt(Y, 1, g.randScalar()));
  assert.ok(!el.verifyBallot(Y, 4, t, 'ctx'));
});

test('dealer-free DKG + threshold decryption recovers the tally', () => {
  const n = 5, t = 3; const D = dkg.runDkg(n, t, 'election-1');
  assert.deepStrictEqual(D.disqualified, []);
  const Y = g.dec(D.Y); const votes = [0, 1, 1, 2, 1, 0, 1]; const C = 3;
  const agg = Array.from({ length: C }, () => ({ c1: g.O, c2: g.O }));
  votes.forEach(v => { const b = el.makeBallot(Y, C, v, 'x'); b.cts.map(el.ctFromHex).forEach((c, i) => { agg[i] = { c1: g.add(agg[i].c1, c.c1), c2: g.add(agg[i].c2, c.c2) }; }); });
  const c1 = agg.map(a => g.enc(a.c1)), c2 = agg.map(a => g.enc(a.c2));
  for (const subset of [[1, 2, 3], [2, 4, 5], [1, 3, 5, 4]]) {
    const partials = {}; for (const j of subset) { partials[j] = dkg.partialDecrypt(j, D.shares[j], D.publicShares[j], c1, 'tally'); assert.ok(dkg.verifyPartial(j, D.publicShares[j], c1, partials[j], 'tally')); }
    const M = dkg.combine(c2, partials); assert.deepStrictEqual(M.map(m => dkg.dlogSmall(m, votes.length)), [2, 4, 1]);
  }
  // fewer than t shares give a wrong (random-looking) result
  const two = {}; for (const j of [1, 2]) two[j] = dkg.partialDecrypt(j, D.shares[j], D.publicShares[j], c1, 'tally');
  assert.notDeepStrictEqual(dkg.combine(c2, two).map(m => dkg.dlogSmall(m, votes.length)), [2, 4, 1]);
  // a wrong partial decryption is detected
  const bad = dkg.partialDecrypt(1, g.randScalar(), D.publicShares[1], c1, 'tally'); assert.ok(!dkg.verifyPartial(1, D.publicShares[1], c1, bad, 'tally'));
});

test('DKG disqualifies dealers with bad shares or bad proofs of knowledge', () => {
  const D = dkg.runDkg(4, 2, 'e', { 2: 'badshare', 3: 'badpok' });
  assert.deepStrictEqual(D.disqualified.sort(), [2, 3]); assert.deepStrictEqual(D.qualified, [1, 4]);
  const Y = g.dec(D.Y); const b = el.makeBallot(Y, 2, 1, 'z'); const c = el.ctFromHex(b.cts[1]);
  const partials = {}; for (const j of [3, 4]) partials[j] = dkg.partialDecrypt(j, D.shares[j], D.publicShares[j], [g.enc(c.c1)], 'q');
  assert.strictEqual(dkg.dlogSmall(dkg.combine([g.enc(c.c2)], partials)[0], 3), 1);
});
