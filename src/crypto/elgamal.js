'use strict';
// Exponential ElGamal over ristretto255 with zero-knowledge ballot well-formedness proofs.
//  - each ballot is a vector of encryptions of 0/1, with a CDS OR-proof per component (bit proof)
//  - a Chaum-Pedersen proof shows the components sum to exactly one (one choice per ballot)
//  - all proofs are Fiat-Shamir bound to a context (election id, nullifier, component index)
const g = require('./group');
const { G, O, mul, add, sub, mod, randScalar, hashToScalar, enc, dec, sc2hex, hex2sc } = g;

function encrypt(Y, m, r) { // m in {0,1,...}; Y a Point
  return { c1: mul(G, r), c2: add(mul(G, BigInt(m)), mul(Y, r)) };
}
const ctToHex = (c) => ({ c1: enc(c.c1), c2: enc(c.c2) });
const ctFromHex = (c) => ({ c1: dec(c.c1), c2: dec(c.c2) });

// ---- 0/1 disjunctive proof (Cramer-Damgard-Schoenmakers)
function proveBit(Y, ct, m, r, ctx) {
  const u = ct.c1;
  const v = [ct.c2, sub(ct.c2, G)];              // branch b: log_G u == log_Y v_b
  const real = m, fake = 1 - m;
  const w = randScalar(), cf = randScalar(), zf = randScalar();
  const A = [null, null], B = [null, null];
  A[real] = mul(G, w); B[real] = mul(Y, w);
  A[fake] = sub(mul(G, zf), mul(u, cf)); B[fake] = sub(mul(Y, zf), mul(v[fake], cf));
  const ch = hashToScalar('bit', ctx, enc(Y), enc(u), enc(ct.c2), enc(A[0]), enc(B[0]), enc(A[1]), enc(B[1]));
  const cr = mod(ch - cf), zr = mod(w + cr * r);
  const c = [0n, 0n], z = [0n, 0n]; c[real] = cr; z[real] = zr; c[fake] = cf; z[fake] = zf;
  return { c0: sc2hex(c[0]), c1: sc2hex(c[1]), z0: sc2hex(z[0]), z1: sc2hex(z[1]) };
}
function verifyBit(Y, ct, p, ctx) {
  try {
    const c = [hex2sc(p.c0), hex2sc(p.c1)], z = [hex2sc(p.z0), hex2sc(p.z1)];
    const u = ct.c1, v = [ct.c2, sub(ct.c2, G)];
    const A = [0, 1].map(b => sub(mul(G, z[b]), mul(u, c[b])));
    const B = [0, 1].map(b => sub(mul(Y, z[b]), mul(v[b], c[b])));
    const ch = hashToScalar('bit', ctx, enc(Y), enc(u), enc(ct.c2), enc(A[0]), enc(B[0]), enc(A[1]), enc(B[1]));
    return mod(c[0] + c[1]) === ch;
  } catch (e) { return false; }
}
// ---- Chaum-Pedersen: log_G a == log_H b   (used for the "exactly one" sum proof and partial decryptions)
function proveDleq(domain, Gb, Hb, a, b, x, ctx) {
  const w = randScalar(); const t1 = mul(Gb, w), t2 = mul(Hb, w);
  const ch = hashToScalar(domain, ctx, enc(Gb), enc(Hb), enc(a), enc(b), enc(t1), enc(t2));
  return { c: sc2hex(ch), z: sc2hex(mod(w + ch * x)) };
}
function verifyDleq(domain, Gb, Hb, a, b, p, ctx) {
  try {
    const c = hex2sc(p.c), z = hex2sc(p.z);
    const t1 = sub(mul(Gb, z), mul(a, c)), t2 = sub(mul(Hb, z), mul(b, c));
    return hashToScalar(domain, ctx, enc(Gb), enc(Hb), enc(a), enc(b), enc(t1), enc(t2)) === c;
  } catch (e) { return false; }
}

// ---- ballots
function sumCt(cts) { return cts.reduce((s, c) => ({ c1: add(s.c1, c.c1), c2: add(s.c2, c.c2) }), { c1: O, c2: O }); }
// Build a ballot for `choice` in [0, numCandidates). ctxBase binds election id + nullifier.
function makeBallot(Y, numCandidates, choice, ctxBase) {
  if (!Number.isInteger(choice) || choice < 0 || choice >= numCandidates) throw new Error('choice out of range');
  const rs = [], cts = [], bitProofs = [];
  for (let i = 0; i < numCandidates; i++) {
    const m = i === choice ? 1 : 0, r = randScalar();
    const ct = encrypt(Y, m, r); rs.push(r); cts.push(ct);
    bitProofs.push(proveBit(Y, ct, m, r, ctxBase + '|bit|' + i));
  }
  const S = sumCt(cts), R = mod(rs.reduce((a, b) => a + b, 0n));
  const sumProof = proveDleq('sum', G, Y, S.c1, sub(S.c2, G), R, ctxBase + '|sum');
  return { cts: cts.map(ctToHex), bitProofs, sumProof };
}
function verifyBallot(Y, numCandidates, ballot, ctxBase) {
  try {
    if (!ballot || ballot.cts.length !== numCandidates || ballot.bitProofs.length !== numCandidates) return false;
    const cts = ballot.cts.map(ctFromHex);
    if (cts.some((c) => c.c1.equals(O))) return false; // randomness 0 publishes the plaintext (audit F-09)
    for (let i = 0; i < numCandidates; i++) if (!verifyBit(Y, cts[i], ballot.bitProofs[i], ctxBase + '|bit|' + i)) return false;
    const S = sumCt(cts);
    return verifyDleq('sum', G, Y, S.c1, sub(S.c2, G), ballot.sumProof, ctxBase + '|sum');
  } catch (e) { return false; }
}
function ballotDigestFr(ballot, ctxBase) { return g.toFr(g.sha256Hex(g.canon({ ctx: ctxBase, ballot }))); }

module.exports = { encrypt, ctToHex, ctFromHex, proveBit, verifyBit, proveDleq, verifyDleq, sumCt, makeBallot, verifyBallot, ballotDigestFr };
