'use strict';
// Dealer-free (Feldman-VSS based) distributed key generation with Schnorr proofs of knowledge, and
// threshold decryption with Chaum-Pedersen proofs. NOTE: plain Feldman DKG is not secure against the
// key-bias attack of Gennaro et al. (1999); see docs/SECURITY.md for the discussion and the upgrade path.
const g = require('./group');
const el = require('./elgamal');
const { G, O, mul, add, sub, mod, inv, randScalar, hashToScalar, enc, dec, sc2hex, hex2sc, L } = g;

function evalPoly(coeffs, x) { let r = 0n; for (let k = coeffs.length - 1; k >= 0; k--) r = mod(r * BigInt(x) + coeffs[k]); return r; }
function evalCommit(commits, x) { // sum_k x^k * A_k
  let r = O, xp = 1n; for (const A of commits) { r = add(r, mul(A, xp)); xp = mod(xp * BigInt(x)); } return r;
}
function schnorrProve(A0, a0, ctx) { const w = randScalar(), T = mul(G, w); const c = hashToScalar('pok', ctx, enc(A0), enc(T)); return { c: sc2hex(c), z: sc2hex(mod(w + c * a0)) }; }
function schnorrVerify(A0, p, ctx) { try { const c = hex2sc(p.c), z = hex2sc(p.z); const T = sub(mul(G, z), mul(A0, c)); return hashToScalar('pok', ctx, enc(A0), enc(T)) === c; } catch (e) { return false; } }

class Dealer {
  constructor(index, n, t, ctx) {
    this.index = index; this.n = n; this.t = t; this.ctx = ctx;
    this.coeffs = Array.from({ length: t }, () => randScalar());
  }
  publicPart() {
    const commits = this.coeffs.map(a => mul(G, a));
    return { dealer: this.index, commits: commits.map(enc), pok: schnorrProve(commits[0], this.coeffs[0], this.ctx + '|' + this.index) };
  }
  shareFor(j) { return sc2hex(evalPoly(this.coeffs, j)); }
}
function verifyDealerPublic(pub, ctx) { try { return schnorrVerify(dec(pub.commits[0]), pub.pok, ctx + '|' + pub.dealer); } catch (e) { return false; } }
function verifyShare(pub, j, shareHex) { try { return mul(G, hex2sc(shareHex)).equals(evalCommit(pub.commits.map(dec), j)); } catch (e) { return false; } }

// Run the whole protocol in-process. `corrupt` = {dealerIndex: 'badshare'|'badpok'} for tests.
function runDkg(n, t, ctx, corrupt = {}) {
  if (t < 1 || t > n) throw new Error('bad threshold');
  const dealers = Array.from({ length: n }, (_, i) => new Dealer(i + 1, n, t, ctx));
  const pubs = dealers.map(d => d.publicPart());
  const disq = new Set();
  pubs.forEach((p, i) => { if (corrupt[i + 1] === 'badpok') p.pok = { c: sc2hex(1n), z: sc2hex(2n) }; if (!verifyDealerPublic(p, ctx)) disq.add(p.dealer); });
  const received = {}; // received[j][i] = share hex from dealer i
  for (let j = 1; j <= n; j++) {
    received[j] = {};
    for (let i = 1; i <= n; i++) {
      let s = dealers[i - 1].shareFor(j);
      if (corrupt[i] === 'badshare' && j === 1) s = sc2hex(mod(hex2sc(s) + 1n));
      received[j][i] = s;
      if (!disq.has(i) && !verifyShare(pubs[i - 1], j, s)) disq.add(i); // complaint -> dealer disqualified
    }
  }
  const qual = pubs.filter(p => !disq.has(p.dealer));
  if (qual.length < t) throw new Error('DKG failed: fewer than t qualified dealers');
  const Y = qual.reduce((s, p) => add(s, dec(p.commits[0])), O);
  const shares = {}, publicShares = {};
  for (let j = 1; j <= n; j++) {
    shares[j] = mod(qual.reduce((s, p) => s + hex2sc(received[j][p.dealer]), 0n));
    publicShares[j] = qual.reduce((s, p) => add(s, evalCommit(p.commits.map(dec), j)), O);
    if (!mul(G, shares[j]).equals(publicShares[j])) throw new Error('inconsistent share ' + j);
  }
  return { Y: enc(Y), n, t, qualified: qual.map(p => p.dealer), disqualified: [...disq], publicShares: Object.fromEntries(Object.entries(publicShares).map(([j, P]) => [j, enc(P)])), shares, transcript: pubs };
}

// ---- threshold decryption
function lagrangeAt0(indices, j) { let num = 1n, den = 1n; for (const m of indices) if (m !== j) { num = mod(num * BigInt(m)); den = mod(den * mod(BigInt(m) - BigInt(j))); } return mod(num * inv(den)); }
function partialDecrypt(index, share, Yj, c1Hexes, ctx) {
  const Yjp = typeof Yj === 'string' ? dec(Yj) : Yj;
  return c1Hexes.map((h, k) => { const C1 = dec(h); const d = mul(C1, share);
    return { d: enc(d), proof: el.proveDleq('pd', G, C1, Yjp, d, share, ctx + '|' + index + '|' + k) }; });
}
function verifyPartial(index, Yj, c1Hexes, parts, ctx) {
  if (parts.length !== c1Hexes.length) return false;
  return parts.every((p, k) => el.verifyDleq('pd', G, dec(c1Hexes[k]), dec(Yj), dec(p.d), p.proof, ctx + '|' + index + '|' + k));
}
// Combine partials from >= t verified trustees; returns M_k = C2_k - sum_j lambda_j d_{j,k} for each component.
function combine(c2Hexes, partialsByIndex) {
  const idx = Object.keys(partialsByIndex).map(Number).sort((a, b) => a - b);
  return c2Hexes.map((c2, k) => { let acc = O; for (const j of idx) acc = add(acc, mul(dec(partialsByIndex[j][k].d), lagrangeAt0(idx, j))); return sub(dec(c2), acc); });
}
function dlogSmall(M, max) { let P = O; for (let m = 0; m <= max; m++) { if (P.equals(M)) return m; P = add(P, G); } return null; }

module.exports = { Dealer, runDkg, verifyDealerPublic, verifyShare, evalCommit, partialDecrypt, verifyPartial, combine, dlogSmall, lagrangeAt0 };
