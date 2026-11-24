'use strict';
// Voter client: holds the credential secret, keeps its Merkle path fresh from public deltas, builds the
// encrypted ballot and the ZK eligibility proof. Used by the CLI/tests; the browser UI ships an equivalent bundle.
const g = require('./crypto/group'); const el = require('./crypto/elgamal'); const M = require('./merkle'); const ZK = require('./zk');
const { verifyCheckpoint } = require('./registry');
const rndFr = () => g.toFr(g.bytesToHex(g.randomBytes(40)));

class Voter {
  constructor() { this.s = rndFr(); this.r = rndFr(); this.commitment = M.commit(this.s, this.r); this.index = null; this.path = null; this.epoch = 0; }
  static async create() { await M.ready(); return new Voter(); }
  setIndex(i) { this.index = i; }
  // Sync witness with the public view. First time: rebuild from the public leaf list (no per-voter lookup => no leak
  // of which leaf is ours). Later: apply the epoch deltas only (no hashing).
  sync(view) {
    const cp = view.checkpoint; if (!cp) throw new Error('no checkpoint');
    if (!verifyCheckpoint(cp, view.config.committeePubs, view.config.committeeQuorum, view.config.electionId, view.config.P)) throw new Error('checkpoint not certified');
    if (this.path === null || this.epoch === 0) {
      const t = M.SparseTree.fromLeaves(view.config.depth, view.leaves.map(BigInt)); this.path = t.path(this.index); this.mode = 'rebuild';
      if (t.root().toString() !== cp.R) throw new Error('public leaves do not match certified root');
    } else {
      for (let e = this.epoch + 1; e <= cp.epoch; e++) this.path = M.refreshPath(this.path, this.index, (view.deltas[e] || []).map((x) => ({ l: x.l, i: x.i, v: BigInt(x.v) }))); this.mode = 'delta';
    }
    this.epoch = cp.epoch; this.cp = cp; this.cfg = view.config;
    const root = M.pathRoot(this.commitment, this.path.sib, this.path.bit);
    this.eligible = root.toString() === cp.R; return this.eligible;
  }
  async vote(choice) {
    if (!this.eligible) throw new Error('credential not in active set (revoked or not registered)');
    const cfg = this.cfg, cp = this.cp; const E = BigInt(cfg.electionId);
    const N = M.nullifier(this.s, E); const ctx = `${cfg.electionId}|${N}`;
    const ballot = el.makeBallot(g.dec(cfg.Y), cfg.candidates.length, choice, ctx);
    const B = el.ballotDigestFr(ballot, ctx);
    const proof = await ZK.proveEligibility(cfg.depth, { K: cp.K, E, N, B, s: this.s, r: this.r, R: cp.R, L: cp.L, ep: cp.epoch, P: cfg.P, sib: this.path.sib, bit: this.path.bit });
    return { K: cp.K, E: cfg.electionId, N: N.toString(), B: B.toString(), proof, ballot };
  }
}
module.exports = { Voter, rndFr };
