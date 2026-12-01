'use strict';
// Public issuance audit (escrow mode). Closes gaps G1/G2 found while writing the RLA proof (SECURITY_PROOFS.md §3):
//   G1  every activated checkpoint's tree root R must equal the tree of the commitments in its issuance-log prefix;
//   G2  every issue record must commit (by digest) to a published REG proof that verifies for its (c, U, ct).
// Without these, a corrupt registrar could activate a credential whose escrow does not encrypt its nullifier
// (unrevocable voter) or a leaf that is not in the log, and the ballot-log audit would still pass.
const g = require('../crypto/group'); const M = require('../merkle'); const LOG = require('../log');
const X = require('./escrow'); const ZR = require('./zkrf');
let regVk = null;
async function auditIssuance({ cfg, issuance, checkpoints, regVk: givenVk }) {
  if (!issuance || !Array.isArray(issuance.records) || !issuance.proofs) return { ok: false, reason: 'log_missing' };
  await M.ready(); const vkReg = givenVk || (regVk = regVk || ZR.loadVk('mvrf_reg'));
  const recs = issuance.records; const parsed = [];
  for (let k = 0; k < recs.length; k++) {
    const f = String(recs[k]).split('|'); if (f[0] !== 'issue' || f.length !== 7) return { ok: false, reason: `bad_record_${k}` };
    const [, index, c, Ux, Uy, ct, pd] = f; if (Number(index) !== k) return { ok: false, reason: `index_not_sequential_${k}` };
    parsed.push({ index: k, c, U: [Ux, Uy], ct, pd });
  }
  const verified = new Set(); const lh = recs.map((x) => LOG.leafH(Buffer.from(String(x))));
  for (const cp of checkpoints) {
    if (!cp || cp.logSize > recs.length) return { ok: false, reason: 'checkpoint_beyond_published_log' };
    if (Buffer.from(LOG.MTH(lh, 0, cp.logSize)).toString('hex') !== cp.Lhex) return { ok: false, reason: `log_root_mismatch_epoch_${cp.epoch}` };
    const t = M.SparseTree.fromLeaves(cfg.depth, parsed.slice(0, cp.logSize).map((p) => BigInt(p.c)));
    if (t.root().toString() !== String(cp.R)) return { ok: false, reason: `tree_root_mismatch_epoch_${cp.epoch}` };       // G1
    for (const p of parsed.slice(0, cp.logSize)) {
      if (verified.has(p.index)) continue; const proof = issuance.proofs[p.index];
      if (!proof || g.sha256Hex(g.canon(proof)) !== p.pd) return { ok: false, reason: `proof_digest_mismatch_${p.index}` };
      if (!X.checkEscrowPublic({ U: p.U, ct: p.ct })) return { ok: false, reason: `invalid_escrow_${p.index}` };
      const pubs = X.regPublicSignals({ E: cfg.electionId, c: p.c, U: p.U, ct: p.ct, PK: cfg.ra.PK });
      if (!(await ZR.verify(vkReg, pubs, proof))) return { ok: false, reason: `invalid_registration_proof_${p.index}` };  // G2
      verified.add(p.index);
    }
  }
  return { ok: true, verified: verified.size };
}
module.exports = { auditIssuance };
