'use strict';
// MerkleVote-RF voter client (escrow mode). Registration produces (c, escrow, REG proof). After the first activated
// checkpoint containing c, the voter keeps that witness: the tree is monotone, so it stays valid for the whole election
// whatever other voters are added or revoked (witness-freeness). No sync is needed after that.
const g = require('../crypto/group'); const el = require('../crypto/elgamal'); const M = require('../merkle');
const X = require('./escrow'); const ZR = require('./zkrf'); const { verifyCheckpoint } = require('../checkpoint');
const rndFr = () => g.toFr(g.bytesToHex(g.randomBytes(40)));
class RFVoter {
  static async create() { await M.ready(); await X.ready(); const v = new RFVoter(); v.s = rndFr(); v.r = rndFr(); v.commitment = M.leafV2(v.s, v.r); v.witness = null; v.syncs = 0; return v; }
  async registration(cfg) {
    const E = BigInt(cfg.electionId); const esc = X.makeEscrow({ s: this.s, E, c: this.commitment, PK: cfg.ra.PK });
    const { proof, publicSignals } = await ZR.prove('mvrf_reg', { E, c: this.commitment, Ux: esc.U[0], Uy: esc.U[1], ct: esc.ct, PKx: cfg.ra.PK[0], PKy: cfg.ra.PK[1], s: this.s, r: this.r, rho: esc.rho });
    return { commitment: this.commitment.toString(), escrow: { U: esc.U, ct: esc.ct }, proof, publicSignals };
  }
  setIndex(i) { this.index = i; }
  // Obtain a witness once, against the latest certified checkpoint that contains this credential.
  sync(view) {
    const cp = view.checkpoint; const cfg = view.config; this.syncs++;
    if (!cp || !verifyCheckpoint(cp, cfg.committeePubs, cfg.committeeQuorum, cfg.electionId, cfg.P, cfg.mode)) throw new Error('checkpoint not certified');
    const t = M.SparseTree.fromLeaves(cfg.depth, view.leaves.map(BigInt)); if (t.root().toString() !== cp.R) throw new Error('public leaves do not match certified root');
    const path = t.path(this.index); if (M.pathRoot(this.commitment, path.sib, path.bit).toString() !== cp.R) return false;
    this.witness = { cp, path }; this.cfg = cfg; return true;
  }
  async vote(choice) {
    if (!this.witness) throw new Error('no witness yet');
    const { cp, path } = this.witness; const cfg = this.cfg; const E = BigInt(cfg.electionId);
    const N = M.nullifierV2(this.s, E); const ctx = `${cfg.electionId}|${N}`;
    const ballot = el.makeBallot(g.dec(cfg.Y), cfg.candidates.length, choice, ctx); const B = el.ballotDigestFr(ballot, ctx);
    const { proof } = await ZR.prove(`mvrf_elig_${cfg.depth}`, { K: cp.K, E, N, B, s: this.s, r: this.r, R: cp.R, L: cp.L, h: cp.epoch, P: cfg.P, sib: path.sib, bit: path.bit });
    return { K: cp.K, E: cfg.electionId, N: N.toString(), B: B.toString(), proof, ballot };
  }
}
module.exports = { RFVoter };
