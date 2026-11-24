'use strict';
// Browser bundle entry: client-side credential creation, witness refresh and proving. The credential secret never leaves the browser.
const g = require('./crypto/group'); const el = require('./crypto/elgamal'); const M = require('./merkle'); const { verifyCheckpoint } = require('./checkpoint');
const rndFr = () => g.toFr(g.bytesToHex(g.randomBytes(40)));
async function newCredential() { await M.ready(); const s = rndFr(), r = rndFr(); return { s: s.toString(), r: r.toString(), commitment: M.commit(s, r).toString() }; }
// Returns {eligible, path, epoch}. Rebuilds from the public leaf list (never asks the server which leaf is ours).
async function witness(cred, index, view) {
  await M.ready(); const cp = view.checkpoint; const cfg = view.config;
  if (!cp) throw new Error('no certified checkpoint yet');
  if (!verifyCheckpoint(cp, cfg.committeePubs, cfg.committeeQuorum, cfg.electionId, cfg.P)) throw new Error('checkpoint signatures invalid');
  const t = M.SparseTree.fromLeaves(cfg.depth, view.leaves.map(BigInt));
  if (t.root().toString() !== cp.R) throw new Error('public leaves do not match the certified root');
  const path = t.path(index); const root = M.pathRoot(BigInt(cred.commitment), path.sib, path.bit);
  return { eligible: root.toString() === cp.R, path, epoch: cp.epoch };
}
async function buildVote(cred, index, view, choice, status = () => {}) {
  const cfg = view.config, cp = view.checkpoint; const E = BigInt(cfg.electionId);
  status('Checking your credential against the certified registry checkpoint…');
  const w = await witness(cred, index, view); if (!w.eligible) throw new Error('This credential is not in the active set (not registered yet, or revoked).');
  const s = BigInt(cred.s), r = BigInt(cred.r); const N = M.nullifier(s, E); const ctx = `${cfg.electionId}|${N}`;
  status('Encrypting your ballot and proving it is well-formed…');
  const ballot = el.makeBallot(g.dec(cfg.Y), cfg.candidates.length, choice, ctx); const B = el.ballotDigestFr(ballot, ctx);
  status('Generating the zero-knowledge eligibility proof (runs in your browser)…');
  const input = { K: cp.K, E: E.toString(), N: N.toString(), B: B.toString(), s: s.toString(), r: r.toString(), R: cp.R, L: cp.L, ep: String(cp.epoch), P: cfg.P, sib: w.path.sib.map(String), bit: w.path.bit.map(String) };
  const d = cfg.depth; const { proof } = await window.snarkjs.groth16.fullProve(input, `/build/mvzk_${d}_js/mvzk_${d}.wasm`, `/build/g16_${d}.zkey`);
  return { K: cp.K, E: cfg.electionId, N: N.toString(), B: B.toString(), proof, ballot };
}
window.MVZK = { newCredential, witness, buildVote };
