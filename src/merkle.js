'use strict';
// Poseidon sparse Merkle tree (BN254), identical to the circuit's hashing. Isomorphic.
const { buildPoseidon } = require('circomlibjs');
let P = null;
async function ready() { if (!P) P = await buildPoseidon(); return P; }
function H(arr) { return P.F.toObject(P(arr.map(x => BigInt(x)))); }
const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

class SparseTree {
  constructor(depth) {
    this.depth = depth; this.nodes = new Map(); this.zeros = [0n];
    for (let l = 1; l <= depth; l++) this.zeros.push(H([this.zeros[l - 1], this.zeros[l - 1]]));
  }
  get(l, i) { const v = this.nodes.get(l + ':' + i); return v === undefined ? this.zeros[l] : v; }
  root() { return this.get(this.depth, 0); }
  setLeaf(idx, val) { // returns the list of changed nodes (the epoch "delta" contribution)
    const ch = []; this.nodes.set('0:' + idx, val); ch.push({ l: 0, i: idx, v: val }); let i = idx;
    for (let l = 0; l < this.depth; l++) {
      const v = H([this.get(l, i & ~1), this.get(l, i | 1)]); i >>= 1;
      this.nodes.set((l + 1) + ':' + i, v); ch.push({ l: l + 1, i, v });
    }
    return ch;
  }
  path(idx) { const sib = [], bit = []; let i = idx; for (let l = 0; l < this.depth; l++) { sib.push(this.get(l, i ^ 1)); bit.push(i & 1); i >>= 1; } return { sib, bit }; }
  static fromLeaves(depth, leaves) { const t = new SparseTree(depth); leaves.forEach((v, i) => { if (v !== 0n) t.setLeaf(i, v); }); return t; }
}
const pathRoot = (leaf, sib, bit) => { let c = leaf; for (let l = 0; l < sib.length; l++) c = bit[l] ? H([sib[l], c]) : H([c, sib[l]]); return c; };
const commit = (s, r) => H([s, r]);
const nullifier = (s, E) => H([7731n, s, E]);
const paramDigest = (E, Pm) => H([E, Pm]);
const checkpointDigest = (R, L, ep, E, Pm) => H([R, L, ep, paramDigest(E, Pm)]);
// Apply a public epoch delta to a stored path (no hashing needed). delta: [{l,i,v}]
function refreshPath(path, idx, delta) { const sib = path.sib.slice(); for (const x of delta) if (x.l < sib.length && x.i === ((idx >> x.l) ^ 1)) sib[x.l] = x.v; return { sib, bit: path.bit }; }
// MerkleVote-RF (escrow mode) domain-separated variants; must match circuits/rf/*.circom
const { DOM } = require('./rf/constants');
const leafV2 = (s, r) => H([DOM.LEAF, s, r]);
const nullifierV2 = (s, E) => H([DOM.NUL, s, E]);
const checkpointDigestV2 = (R, L, h, E, Pm) => H([DOM.CKPT, R, L, h, H([DOM.PARAM, E, Pm])]);
const digestFor = (mode) => (mode === 'escrow' ? checkpointDigestV2 : checkpointDigest);
module.exports = { leafV2, nullifierV2, checkpointDigestV2, digestFor, ready, H, FIELD, SparseTree, pathRoot, commit, nullifier, paramDigest, checkpointDigest, refreshPath };
