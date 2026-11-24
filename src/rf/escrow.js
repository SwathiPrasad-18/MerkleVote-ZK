'use strict';
// MerkleVote-RF escrow revocation (DRAFT research code, not reviewed).
//  - Credential leaf     c = Poseidon(DOM_LEAF, s, r)
//  - Election nullifier  N = Poseidon(DOM_NUL, s, E)
//  - Escrow              U = rho*B8,  Z = rho*PK_RA,  ct = N + Poseidon(DOM_ESC, Z.x, Z.y, E, c)  (mod p)
//  - Revocation: t_R-of-m revocation authorities post D_j = sk_j*U with a DLEQ proof; anyone combines
//    Z = sum(lambda_j * D_j) and recovers N = ct - Poseidon(DOM_ESC, Z.x, Z.y, E, c).
// Points are exchanged as [x, y] decimal strings. Scalars for BabyJubJub live mod the prime subgroup order l.
const crypto = require('crypto');
const { buildBabyjub, buildPoseidon } = require('circomlibjs');
const { DOM, RHO_BITS, P } = require('./constants');

let BJ = null; let PO = null;
async function ready() { if (!BJ) { BJ = await buildBabyjub(); PO = await buildPoseidon(); } return { BJ, PO }; }
const ell = () => BJ.subOrder;
const modl = (a) => { const l = ell(); return ((a % l) + l) % l; };
const modp = (a) => ((a % P) + P) % P;
const H = (arr) => PO.F.toObject(PO(arr.map((x) => BigInt(x))));

// ---- points
const toPt = (p) => [BJ.F.e(BigInt(p[0])), BJ.F.e(BigInt(p[1]))];
const fromPt = (Q) => [BJ.F.toObject(Q[0]).toString(), BJ.F.toObject(Q[1]).toString()];
const B8 = () => fromPt(BJ.Base8);
const ID = ['0', '1'];
const mul = (p, k) => fromPt(BJ.mulPointEscalar(toPt(p), modl(BigInt(k))));
const add = (p, q) => fromPt(BJ.addPoint(toPt(p), toPt(q)));
const neg = (p) => [modp(-BigInt(p[0])).toString(), String(p[1])];
const sub = (p, q) => add(p, neg(q));
const eq = (p, q) => String(p[0]) === String(q[0]) && String(p[1]) === String(q[1]);
function isValidSubgroupPoint(p) {
  try { const Q = toPt(p); if (BigInt(p[0]) >= P || BigInt(p[1]) >= P) return false; return BJ.inCurve(Q) && BJ.inSubgroup(Q); } catch (e) { return false; }
}
const isIdentity = (p) => eq(p, ID);

// ---- randomness and hashing
const randBits = (bits) => { for (;;) { const k = BigInt('0x' + crypto.randomBytes(Math.ceil(bits / 8)).toString('hex')) & ((1n << BigInt(bits)) - 1n); if (k !== 0n) return k; } };
const randScalar = () => { for (;;) { const k = modl(BigInt('0x' + crypto.randomBytes(64).toString('hex'))); if (k !== 0n) return k; } };
function hashToScalar(domain, ...parts) {
  const h = crypto.createHash('sha512'); h.update('MVRF/v1/' + domain);
  for (const x of parts) { const b = Buffer.from(String(x)); const len = Buffer.alloc(4); len.writeUInt32BE(b.length); h.update(len); h.update(b); }
  return modl(BigInt('0x' + h.digest('hex')));
}

// ---- credential primitives (must match circuits/rf/*.circom)
const leaf = (s, r) => H([DOM.LEAF, s, r]);
const nullifier = (s, E) => H([DOM.NUL, s, E]);
const paramDigest = (E, Pm) => H([DOM.PARAM, E, Pm]);
const checkpointDigest = (R, L, h, E, Pm) => H([DOM.CKPT, R, L, h, paramDigest(E, Pm)]);
const mask = (Z, E, c) => H([DOM.ESC, Z[0], Z[1], E, c]);

function makeEscrow({ s, E, c, PK }) {
  const rho = randBits(RHO_BITS); const U = mul(B8(), rho); const Z = mul(PK, rho);
  const ct = modp(nullifier(s, E) + mask(Z, E, c));
  return { U, ct: ct.toString(), rho: rho.toString() };
}
// Public checks the registrar performs on the escrow besides the REG proof.
function checkEscrowPublic({ U, ct }) {
  return isValidSubgroupPoint(U) && !isIdentity(U) && BigInt(ct) >= 0n && BigInt(ct) < P;
}
const regPublicSignals = ({ E, c, U, ct, PK }) => [E, c, U[0], U[1], ct, PK[0], PK[1]].map(String);

// ---- revocation authorities: in-process Feldman DKG over the BabyJubJub subgroup (same caveats as src/crypto/dkg.js)
function evalPoly(coeffs, x) { let r = 0n; for (let k = coeffs.length - 1; k >= 0; k--) r = modl(r * BigInt(x) + coeffs[k]); return r; }
function evalCommit(commits, x) { let acc = ID; let xp = 1n; for (const A of commits) { acc = add(acc, mul(A, xp)); xp = modl(xp * BigInt(x)); } return acc; }
function runRaDkg(m, t, ctx) {
  if (t < 1 || t > m) throw new Error('bad threshold');
  const dealers = Array.from({ length: m }, () => Array.from({ length: t }, () => randScalar()));
  const commits = dealers.map((co) => co.map((a) => mul(B8(), a)));
  const qual = [];
  dealers.forEach((co, i) => {
    let ok = true; for (let j = 1; j <= m; j++) if (!eq(mul(B8(), evalPoly(co, j)), evalCommit(commits[i], j))) ok = false;
    if (ok) qual.push(i);
  });
  if (qual.length < t) throw new Error('RA DKG failed');
  const PK = qual.reduce((acc, i) => add(acc, commits[i][0]), ID);
  const shares = {}; const publicShares = {};
  for (let j = 1; j <= m; j++) {
    shares[j] = modl(qual.reduce((acc, i) => acc + evalPoly(dealers[i], j), 0n));
    publicShares[j] = mul(B8(), shares[j]);
    if (!eq(publicShares[j], qual.reduce((acc, i) => add(acc, evalCommit(commits[i], j)), ID))) throw new Error('inconsistent RA share');
  }
  return { PK, m, t, shares, publicShares, ctx };
}

// ---- decryption shares with Chaum-Pedersen DLEQ: log_B8(PK_j) = log_U(D_j)
function decShare(j, sk, PKj, U, ctx) {
  const D = mul(U, sk); const w = randScalar(); const T1 = mul(B8(), w); const T2 = mul(U, w);
  const c = hashToScalar('ra-dleq', ctx, j, PKj[0], PKj[1], U[0], U[1], D[0], D[1], T1[0], T1[1], T2[0], T2[1]);
  return { j, D, c: c.toString(), z: modl(w + c * BigInt(sk)).toString() };
}
function verifyDecShare(sh, PKj, U, ctx) {
  try {
    if (!isValidSubgroupPoint(sh.D)) return false;
    const c = BigInt(sh.c), z = BigInt(sh.z); if (c >= ell() || z >= ell()) return false;
    const T1 = sub(mul(B8(), z), mul(PKj, c)); const T2 = sub(mul(U, z), mul(sh.D, c));
    return hashToScalar('ra-dleq', ctx, sh.j, PKj[0], PKj[1], U[0], U[1], sh.D[0], sh.D[1], T1[0], T1[1], T2[0], T2[1]) === c;
  } catch (e) { return false; }
}
function lagrange0(idx, j) {
  let num = 1n, den = 1n;
  for (const m of idx) if (m !== j) { num = modl(num * BigInt(m)); den = modl(den * (BigInt(m) - BigInt(j))); }
  // modular inverse in Z_l (l prime)
  const inv = (a) => { let r = 1n, b = modl(a), e = ell() - 2n; while (e > 0n) { if (e & 1n) r = (r * b) % ell(); b = (b * b) % ell(); e >>= 1n; } return r; };
  return modl(num * inv(den));
}
// Combine t verified shares -> recovered nullifier (string). Returns null if fewer than t valid distinct shares.
function recoverNullifier({ shares, publicShares, t, U, ct, E, c, ctx }) {
  const good = new Map();
  for (const sh of shares || []) { const j = Number(sh.j); if (!good.has(j) && publicShares[j] && verifyDecShare(sh, publicShares[j], U, ctx)) good.set(j, sh); }
  if (good.size < t) return null;
  const idx = [...good.keys()].sort((a, b) => a - b).slice(0, t);
  const Z = idx.reduce((acc, j) => add(acc, mul(good.get(j).D, lagrange0(idx, j))), ID);
  return modp(BigInt(ct) - mask(Z, E, c)).toString();
}
const raCtx = (E, index) => `revoke|${E}|${index}`;

module.exports = { ready, H, leaf, nullifier, paramDigest, checkpointDigest, mask, makeEscrow, checkEscrowPublic, regPublicSignals, runRaDkg, decShare, verifyDecShare, recoverNullifier, raCtx, isValidSubgroupPoint, isIdentity, mul, add, eq, B8, ID, randScalar, hashToScalar };
