'use strict';
// Compile the eligibility circuit for the given depths and generate DEVELOPMENT proving/verification keys.
// WARNING: keys produced here come from a single-party, local powers-of-tau. They are NOT a trusted setup.
// For a real election run a multi-party ceremony (see docs/SECURITY.md).
const { execFileSync } = require('child_process'); const fs = require('fs'); const path = require('path');
const snarkjs = require('snarkjs'); const { getCurveFromName } = require('ffjavascript'); const crypto = require('crypto');
const ROOT = path.join(__dirname, '..'); const BUILD = path.join(ROOT, 'build'); fs.mkdirSync(BUILD, { recursive: true });
const depths = (process.argv[2] || '10').split(',').map(Number);
const ent = () => crypto.randomBytes(32).toString('hex');
(async () => {
  for (const d of depths) {
    const src = fs.readFileSync(path.join(ROOT, 'circuits', 'mvzk.circom'), 'utf8').replace('MVZK(DEPTH)', `MVZK(${d})`);
    const cf = path.join(BUILD, `mvzk_${d}.circom`); fs.writeFileSync(cf, src);
    if (!fs.existsSync(path.join(BUILD, `mvzk_${d}.r1cs`))) {
      console.log(`[setup] compiling depth ${d}`);
      execFileSync(path.join(ROOT, 'node_modules', '.bin', 'circom2'), [cf, '--r1cs', '--wasm', '-l', path.join(ROOT, 'node_modules'), '-o', BUILD], { stdio: 'inherit' });
    }
    const r1cs = path.join(BUILD, `mvzk_${d}.r1cs`);
    const info = await snarkjs.r1cs.info(r1cs, { info() {}, warn() {}, error: console.error, debug() {} });
    const power = Math.max(8, Math.ceil(Math.log2(info.nConstraints + info.nPubInputs + info.nOutputs + 1)));
    const zk = path.join(BUILD, `g16_${d}.zkey`);
    if (fs.existsSync(zk) && fs.existsSync(path.join(BUILD, `vk_${d}.json`))) { console.log(`[setup] depth ${d}: keys exist, skipping`); continue; }
    console.log(`[setup] depth ${d}: ${info.nConstraints} constraints -> powers of tau 2^${power}`);
    const curve = await getCurveFromName('bn128'); const q = { info() {}, warn() {}, error: console.error, debug() {} };
    const p0 = path.join(BUILD, `pot${power}_0.ptau`), p1 = path.join(BUILD, `pot${power}_1.ptau`), pf = path.join(BUILD, `pot${power}.ptau`);
    if (!fs.existsSync(pf)) {
      await snarkjs.powersOfTau.newAccumulator(curve, power, p0, q);
      await snarkjs.powersOfTau.contribute(p0, p1, 'dev', ent(), q);
      await snarkjs.powersOfTau.preparePhase2(p1, pf, q);
      fs.rmSync(p0); fs.rmSync(p1);
    }
    const z0 = path.join(BUILD, `g16_${d}.0.zkey`);
    await snarkjs.zKey.newZKey(r1cs, pf, z0, q);
    await snarkjs.zKey.contribute(z0, zk, 'dev', ent(), q); fs.rmSync(z0);
    const vk = await snarkjs.zKey.exportVerificationKey(zk, q);
    fs.writeFileSync(path.join(BUILD, `vk_${d}.json`), JSON.stringify(vk, null, 1));
    console.log(`[setup] depth ${d}: done`);
  }
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
