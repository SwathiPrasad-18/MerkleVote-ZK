'use strict';
// MerkleVote-RF browser client. The credential secret (s, r) and the escrow randomness never leave the browser.
// Bundled by deploy/build_web.js into deploy/web/mvrf.bundle.js; proving uses snarkjs (deploy/web/snarkjs.min.js).
const g = require('../../src/crypto/group'); const el = require('../../src/crypto/elgamal'); const M = require('../../src/merkle');
const X = require('../../src/rf/escrow'); const { verifyCheckpoint } = require('../../src/checkpoint'); const LC = require('../../bft/lightclient');
const rndFr = () => g.toFr(g.bytesToHex(g.randomBytes(40)));
const strs = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, Array.isArray(v) ? v.map(String) : String(v)]));
const prove = (input, name) => window.snarkjs.groth16.fullProve(strs(input), `/keys/${name}_js/${name}.wasm`, `/keys/${name}.zkey`);
async function ready() { await M.ready(); await X.ready(); }

// 1. Registration package: commitment, escrow of the election nullifier for the RA, and the REG proof.
async function prepareRegistration(cfg, status = () => {}) {
  await ready(); const s = rndFr(), r = rndFr(); const E = BigInt(cfg.electionId);
  const c = M.leafV2(s, r); const esc = X.makeEscrow({ s, E, c, PK: cfg.ra.PK });
  status('Proving that your escrow is well formed (about 5–20 s on a phone)…');
  const { proof, publicSignals } = await prove({ E, c, Ux: esc.U[0], Uy: esc.U[1], ct: esc.ct, PKx: cfg.ra.PK[0], PKy: cfg.ra.PK[1], s, r, rho: esc.rho }, 'mvrf_reg');
  const want = X.regPublicSignals({ E, c, U: esc.U, ct: esc.ct, PK: cfg.ra.PK }); if (publicSignals.map(String).join() !== want.join()) throw new Error('internal error: REG public signals mismatch');
  return { secret: { s: s.toString(), r: r.toString() }, commitment: c.toString(), escrow: { U: esc.U.map(String), ct: String(esc.ct) }, proof };
}
// 2. Ballot: witness from the public leaf list (never asks the server which leaf is ours), ElGamal ballot, ELIG proof.
async function buildBallot(cred, view, choice, status = () => {}) {
  await ready(); const cfg = view.config, cp = view.checkpoint; if (!cp) throw new Error('no certified checkpoint yet');
  status('Checking the registry checkpoint signatures…');
  if (!verifyCheckpoint(cp, cfg.committeePubs, cfg.committeeQuorum, cfg.electionId, cfg.P, cfg.mode)) throw new Error('checkpoint signatures invalid');
  const t = M.SparseTree.fromLeaves(cfg.depth, view.leaves.map(BigInt)); if (t.root().toString() !== cp.R) throw new Error('public leaves do not match the certified root');
  const s = BigInt(cred.secret.s), r = BigInt(cred.secret.r); const c = M.leafV2(s, r); const path = t.path(cred.index);
  if (M.pathRoot(c, path.sib, path.bit).toString() !== cp.R) throw new Error('your credential is not in the latest checkpoint yet (ask the registrar to publish a checkpoint)');
  const E = BigInt(cfg.electionId); const N = M.nullifierV2(s, E); const ctx = `${cfg.electionId}|${N}`;
  status('Encrypting your ballot…'); const ballot = el.makeBallot(g.dec(cfg.Y), cfg.candidates.length, choice, ctx); const B = el.ballotDigestFr(ballot, ctx);
  status('Generating the zero-knowledge eligibility proof in your browser…');
  const { proof } = await prove({ K: cp.K, E, N, B, s, r, R: cp.R, L: cp.L, h: cp.epoch, P: cfg.P, sib: path.sib, bit: path.bit }, `mvrf_elig_${cfg.depth}`);
  return { K: cp.K, E: cfg.electionId, N: N.toString(), B: B.toString(), proof, ballot };
}
// 3. Receipt: verify against > 2/3 of the pinned validators that the tx is in the chain and what its result was.
async function verifyReceipt(trust, msg, txB64, height) {
  let e; try { e = JSON.parse(new TextDecoder().decode(LC.b64(txB64))); } catch (x) { return { ok: false, reason: 'tx_not_json' }; }
  if (e.type !== 'ballot' || e.N !== msg.N || e.B !== msg.B || e.K !== msg.K) return { ok: false, reason: 'server_submitted_a_different_ballot' };
  const fetchRpc = async (m, p) => { const r = await fetch('/api/chain/' + m, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(p || {}) }); return r.ok ? r.json() : null; };
  for (let k = 0; k < 20; k++) {                                     // the results of block h are committed in header h+1
    const r = await LC.verifyReceipt(trust, fetchRpc, txB64, height); if (r.ok || !/^no_(commit|block|results)_available$/.test(r.reason)) return r;   // missing data = retry; wrong data = fail
    await new Promise((res) => setTimeout(res, 2000));
  }
  return { ok: false, reason: 'no_commit_available' };
}
const fingerprint = (trust) => g.sha256Hex(g.canon({ chainId: trust.chainId, validators: trust.validators })).slice(0, 16);
window.MVRF = { prepareRegistration, buildBallot, verifyReceipt, fingerprint };
