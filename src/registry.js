'use strict';
// Credential registry: issuance, revocation, epoch transitions, committee-signed checkpoints.
// Stores only public commitments and a salted biometric *tag* (never a raw template).
const { ed25519 } = require('@noble/curves/ed25519');
const g = require('./crypto/group'); const M = require('./merkle'); const LOG = require('./log');

const { ckptMessage, logRootFr, verifyCheckpoint } = require('./checkpoint');
const te = (s) => new TextEncoder().encode(s);
class Registry {
  constructor({ depth, E, P, committee, quorum }) {
    this.depth = depth; this.E = BigInt(E); this.P = BigInt(P); this.committee = committee; this.quorum = quorum;
    this.tree = new M.SparseTree(depth); this.leaves = []; this.pending = []; this.regLog = [];
    this.tags = new Map(); this.regNos = new Map(); this.revoked = new Set(); this.checkpoints = []; this.deltas = {};
    this.epoch = 0;
  }
  get capacity() { return 2 ** this.depth; }
  committeePubs() { return Object.fromEntries(this.committee.map((m) => [m.id, m.pk])); }
  // Called by the registrar after the biometric desk produced `bioTag` (unique per person) for `regNo`.
  register({ regNo, bioTag, commitment }) {
    if (!regNo || !bioTag) throw new Error('regNo and bioTag are required');
    const c = BigInt(commitment); if (c <= 0n || c >= M.FIELD) throw new Error('invalid commitment');
    if (this.regNos.has(regNo)) throw new Error('registration number already enrolled');
    if (this.tags.has(bioTag)) throw new Error('biometric already enrolled (duplicate person)');
    const index = this.leaves.length + this.pending.filter(p => p.type === 'issue').length;
    if (index >= this.capacity) throw new Error('registry full');
    this.regNos.set(regNo, index); this.tags.set(bioTag, index);
    this.pending.push({ type: 'issue', index, commitment: c, regNo });
    return { index };
  }
  revoke(regNo) {
    if (!this.regNos.has(regNo)) throw new Error('unknown registration number');
    const index = this.regNos.get(regNo); if (this.revoked.has(index)) throw new Error('already revoked');
    this.revoked.add(index); this.pending.push({ type: 'revoke', index, regNo }); return { index };
  }
  // Apply pending operations, update the active tree, certify the new checkpoint and publish the delta.
  advanceEpoch() {
    const changes = new Map();
    for (const op of this.pending) {
      if (op.type === 'issue') { this.leaves[op.index] = op.commitment; for (const ch of this.tree.setLeaf(op.index, op.commitment)) changes.set(ch.l + ':' + ch.i, ch); this.regLog.push(`issue|${op.index}|${op.commitment}`); }
      else { this.leaves[op.index] = 0n; for (const ch of this.tree.setLeaf(op.index, 0n)) changes.set(ch.l + ':' + ch.i, ch); this.regLog.push(`revoke|${op.index}`); }
    }
    this.pending = []; this.epoch += 1;
    const lh = this.regLog.map((x) => LOG.leafH(Buffer.from(x))); const Lhex = Buffer.from(LOG.MTH(lh, 0, lh.length)).toString('hex');
    const R = this.tree.root(), Lf = logRootFr(Lhex);
    const K = M.checkpointDigest(R, Lf, BigInt(this.epoch), this.E, this.P);
    const c = { E: this.E.toString(), epoch: this.epoch, K: K.toString(), R: R.toString(), L: Lf.toString(), Lhex, logSize: this.regLog.length, P: this.P.toString(), sigs: [] };
    const msg = te(ckptMessage(c));
    for (const m of this.committee) c.sigs.push({ signer: m.id, sig: g.bytesToHex(ed25519.sign(msg, g.hexToBytes(m.sk))) });
    this.checkpoints.push(c);
    const delta = [...changes.values()].map((x) => ({ l: x.l, i: x.i, v: x.v.toString() }));
    this.deltas[this.epoch] = delta;
    return { checkpoint: c, delta };
  }
  latest() { return this.checkpoints[this.checkpoints.length - 1] || null; }
  consistency(fromSize) { if (fromSize === 0) return []; const lh = this.regLog.map((x) => LOG.leafH(Buffer.from(x))); return LOG.consistency(lh, fromSize).map((h) => Buffer.from(h).toString('hex')); }
  publicLeaves() { return this.leaves.map((v) => (v === undefined ? '0' : v.toString())); }
  activeCount() { return this.leaves.filter((v) => v && v !== 0n).length; }
}
function newCommittee(n) { return Array.from({ length: n }, (_, i) => { const sk = ed25519.utils.randomPrivateKey(); return { id: 'C' + (i + 1), sk: g.bytesToHex(sk), pk: g.bytesToHex(ed25519.getPublicKey(sk)) }; }); }
module.exports = { Registry, verifyCheckpoint, newCommittee, ckptMessage, logRootFr };
