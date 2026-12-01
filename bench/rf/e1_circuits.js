'use strict';
// E1: Groth16 circuit costs. Baseline MerkleVote-ZK eligibility (build/mvzk_d) vs MerkleVote-RF ELIG v2 (build/rf/mvrf_elig_d)
// at depths 10/14/17/20, and the MerkleVote-RF registration circuit. N timed runs after 2 warm-ups. Raw samples kept.
// NOTE: proving cost does not depend on how many leaves are populated; trees here hold 2 leaves. "capacity" is 2^depth.
const fs = require('fs'); const path = require('path'); const snarkjs = require('snarkjs');
const { now, env, write } = require('./common'); const M = require('../../src/merkle'); const X = require('../../src/rf/escrow');
const ZK = require('../../src/zk'); const ZR = require('../../src/rf/zkrf');
const N = Number(process.env.N || 30); const ROOT = path.join(__dirname, '..', '..');
const q = { info() {}, warn() {}, error() {}, debug() {} };
async function timeIt(fn, n) { for (let i = 0; i < 2; i++) await fn(); const t = []; for (let i = 0; i < n; i++) { const a = now(); await fn(); t.push(+(now() - a).toFixed(3)); } return t; }
const binProofBytes = 256; // Groth16/BN254 uncompressed: A in G1 (64) + B in G2 (128) + C in G1 (64)
(async () => {
  await M.ready(); await X.ready(); const R = { env: env({ N }), configs: [] };
  for (const d of [10, 14, 17, 20]) {
    const t = new M.SparseTree(d); const E = 12345n, Pm = 777n, L = 99n, ep = 1n, s = 111n, r = 222n;
    // baseline MerkleVote-ZK relation
    { const c = M.commit(s, r); t.setLeaf(5, c); t.setLeaf(9, M.commit(3n, 4n)); const Rt = t.root(); const K = M.checkpointDigest(Rt, L, ep, E, Pm), Nf = M.nullifier(s, E), B = 424242n, w = t.path(5);
      const input = { K, E, N: Nf, B, s, r, R: Rt, L, ep, P: Pm, sib: w.sib, bit: w.bit }; const vk = ZK.loadVk(d); let proof;
      const prove = await timeIt(async () => { proof = await ZK.proveEligibility(d, input); }, N);
      const verify = await timeIt(async () => { if (!(await ZK.verifyEligibility(vk, { K, E, N: Nf, B }, proof))) throw new Error('verify'); }, N);
      const info = await snarkjs.r1cs.info(path.join(ROOT, 'build', `mvzk_${d}.r1cs`), q);
      R.configs.push({ design: 'B0 (MerkleVote-ZK)', circuit: `mvzk_${d}`, depth: d, capacity: 2 ** d, populatedLeaves: 2, constraints: info.nConstraints, proveMs: prove, verifyMs: verify, proofJsonBytes: JSON.stringify(proof).length, proofBinaryBytes: binProofBytes, zkeyBytes: fs.statSync(ZK.files(d).zkey).size, vkBytes: fs.statSync(ZK.files(d).vk).size }); console.log('B0', d, 'done'); }
    // MerkleVote-RF ELIG v2
    { const t2 = new M.SparseTree(d); const c = M.leafV2(s, r); t2.setLeaf(5, c); t2.setLeaf(9, M.leafV2(3n, 4n)); const Rt = t2.root(); const K = M.checkpointDigestV2(Rt, L, ep, E, Pm), Nf = M.nullifierV2(s, E), B = 424242n, w = t2.path(5);
      const name = `mvrf_elig_${d}`; const vk = ZR.loadVk(name); let res; const input = { K, E, N: Nf, B, s, r, R: Rt, L, h: ep, P: Pm, sib: w.sib, bit: w.bit };
      const prove = await timeIt(async () => { res = await ZR.prove(name, input); }, N);
      const verify = await timeIt(async () => { if (!(await ZR.verify(vk, res.publicSignals, res.proof))) throw new Error('verify'); }, N);
      const info = JSON.parse(fs.readFileSync(path.join(ZR.BUILD, `${name}.info.json`)));
      R.configs.push({ design: 'ESC (MerkleVote-RF)', circuit: name, depth: d, capacity: 2 ** d, populatedLeaves: 2, constraints: info.constraints, proveMs: prove, verifyMs: verify, proofJsonBytes: JSON.stringify(res.proof).length, proofBinaryBytes: binProofBytes, zkeyBytes: fs.statSync(ZR.files(name).zkey).size, vkBytes: fs.statSync(ZR.files(name).vk).size }); console.log('ESC', d, 'done'); }
  }
  // registration circuit (depth-independent)
  { const ra = X.runRaDkg(5, 3, 'bench'); const s = 5n, r = 6n, E = 12345n; const c = M.leafV2(s, r); const vk = ZR.loadVk('mvrf_reg'); let esc, res;
    const prove = await timeIt(async () => { esc = X.makeEscrow({ s, E, c, PK: ra.PK }); res = await ZR.prove('mvrf_reg', { E, c, Ux: esc.U[0], Uy: esc.U[1], ct: esc.ct, PKx: ra.PK[0], PKy: ra.PK[1], s, r, rho: esc.rho }); }, N);
    const verify = await timeIt(async () => { if (!(await ZR.verify(vk, res.publicSignals, res.proof))) throw new Error('verify'); }, N);
    const info = JSON.parse(fs.readFileSync(path.join(ZR.BUILD, 'mvrf_reg.info.json')));
    R.configs.push({ design: 'ESC (MerkleVote-RF)', circuit: 'mvrf_reg', depth: null, constraints: info.constraints, proveMs: prove, verifyMs: verify, proofJsonBytes: JSON.stringify(res.proof).length, proofBinaryBytes: binProofBytes, escrowBytes: 3 * 32, zkeyBytes: fs.statSync(ZR.files('mvrf_reg').zkey).size, vkBytes: fs.statSync(ZR.files('mvrf_reg').vk).size, note: 'prove time includes escrow creation (2 BabyJubJub scalar multiplications)' }); }
  write('E1_circuits.json', R); await ZK.shutdown(); process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
