'use strict';
// E2: revocation churn and offline voters — B0 (strict cutover) vs SEM(W) (root window) vs ESC (escrow, monotone tree).
// Exact, index-level simulation of a full binary Merkle tree of depth d (no hashing is needed to COUNT changed nodes):
// a node changes in an epoch iff some leaf below it is revoked in that epoch. Seeded; S seeds per configuration.
// What an honest voter who was offline for m epochs must download before it can vote again:
//   B0 / SEM(m > W): either every missed epoch delta (sum of delta sizes) or the full leaf list — whichever is smaller;
//   SEM(m <= W): nothing; ESC: nothing (the tree is monotone and revocation does not touch it).
// Sizes: a delta node = 4 B level + 4 B index + 32 B value = 40 B; leaf list = 2^d * 32 B.
const { rng, env, write } = require('./common');
const S = Number(process.env.SEEDS || 30); const W = Number(process.env.W || 1);
const DEPTHS = (process.env.DEPTHS || '14,17,20').split(',').map(Number); const RATES = [0.001, 0.01, 0.05, 0.1];
const PATTERNS = ['uniform', 'clustered', 'bursty', 'spread']; const MS = [1, 10, 100, 1000]; const EPOCHS = 1000;
const NODE_B = 40; const LEAF_B = 32;

function simulate(d, rate, pattern, seed) {
  const N = 2 ** d; const rand = rng(seed * 7919 + d * 131 + Math.round(rate * 1e5) + pattern.length);
  const active = new Uint32Array(N); for (let i = 0; i < N; i++) active[i] = i; let nAct = N;
  const pos = new Uint32Array(N); for (let i = 0; i < N; i++) pos[i] = i; // pos[leaf] = index in active[]
  const mark = []; for (let l = 0; l <= d; l++) mark.push(new Uint32Array(2 ** (d - l)));
  const remove = (leaf) => { const p = pos[leaf]; const last = active[nAct - 1]; active[p] = last; pos[last] = p; nAct--; };
  const isActive = (leaf) => pos[leaf] < nAct && active[pos[leaf]] === leaf;
  const k0 = Math.max(1, Math.round(N * rate));
  const perEpoch = []; let cumDeltaB = 0; const at = {}; let firstEpochPathChangedPct = null;
  for (let e = 1; e <= EPOCHS; e++) {
    let k = k0; if (pattern === 'bursty') k = rand() < 0.5 ? 2 * k0 : 0;
    k = Math.min(k, nAct); const revoked = [];
    if (pattern === 'uniform' || pattern === 'bursty') for (let j = 0; j < k; j++) { const p = Math.floor(rand() * nAct); const leaf = active[p]; revoked.push(leaf); remove(leaf); }
    else if (pattern === 'clustered') { while (revoked.length < k) { const base = active[Math.floor(rand() * nAct)] & ~63; for (let x = base; x < base + 64 && revoked.length < k; x++) if (isActive(x)) { revoked.push(x); remove(x); } } }
    else if (pattern === 'spread') { // adversarial for churn: revocations as far apart as possible among active leaves
      const stride = nAct / k; const picks = []; for (let j = 0; j < k; j++) picks.push(active[Math.floor(j * stride)]); for (const leaf of picks) { revoked.push(leaf); remove(leaf); } }
    let nodes = 0; for (const leaf of revoked) { let i = leaf; for (let l = 0; l <= d; l++) { if (mark[l][i] !== e) { mark[l][i] = e; nodes++; } i >>= 1; } }
    if (e === 1 && seed === 1) { // (seed 1 only) share of ALL voters whose Merkle path changes after epoch 1 (forces a refresh in B0)
      let aff = 0; for (let v = 0; v < N; v++) { let i = v; for (let l = 0; l < d; l++) { if (mark[l][i ^ 1] === 1) { aff++; break; } i >>= 1; } } firstEpochPathChangedPct = +(100 * aff / N).toFixed(3); }
    cumDeltaB += nodes * NODE_B; perEpoch.push(nodes);
    if (MS.includes(e)) at[e] = { cumDeltaBytes: cumDeltaB, activeLeft: nAct };
  }
  const leafListB = N * LEAF_B; const out = {};
  for (const m of MS) {
    const b0 = Math.min(at[m].cumDeltaBytes, leafListB);
    out[m] = { B0: { mustRefresh: 1, bytes: b0, viaLeafList: at[m].cumDeltaBytes > leafListB }, SEM: { mustRefresh: m > W ? 1 : 0, bytes: m > W ? b0 : 0 }, ESC: { mustRefresh: 0, bytes: 0 }, activeLeftPct: +(100 * at[m].activeLeft / N).toFixed(2) };
  }
  return { deltaNodesEpoch1: perEpoch[0], meanDeltaNodes: +(perEpoch.reduce((a, b) => a + b, 0) / perEpoch.length).toFixed(1), firstEpochPathChangedPct, offline: out, leafListBytes: leafListB };
}
const R = { env: env({ seeds: S, W, epochs: EPOCHS, model: 'full tree, 100% initially active, revocation rate = fraction of the ORIGINAL population per epoch (capped by remaining active)' }), runs: [] };
for (const d of DEPTHS) for (const rate of RATES) for (const pattern of PATTERNS) {
  const seeds = []; for (let s = 1; s <= S; s++) seeds.push(simulate(d, rate, pattern, s));
  R.runs.push({ depth: d, capacity: 2 ** d, rate, pattern, seeds }); console.log(d, rate, pattern, 'epoch-1 delta nodes', seeds[0].deltaNodesEpoch1, 'path changed %', seeds[0].firstEpochPathChangedPct);
}
write('E2_churn.json', R);
