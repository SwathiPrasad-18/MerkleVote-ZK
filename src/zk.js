'use strict';
const snarkjs = require('snarkjs'); const fs = require('fs'); const path = require('path');
const BUILD = path.join(__dirname, '..', 'build');
const files = (depth) => ({ wasm: path.join(BUILD, `mvzk_${depth}_js`, `mvzk_${depth}.wasm`), zkey: path.join(BUILD, `g16_${depth}.zkey`), vk: path.join(BUILD, `vk_${depth}.json`) });
function loadVk(depth) { return JSON.parse(fs.readFileSync(files(depth).vk, 'utf8')); }
async function proveEligibility(depth, input) {
  const f = files(depth);
  const w = {}; for (const k of Object.keys(input)) w[k] = Array.isArray(input[k]) ? input[k].map(String) : String(input[k]);
  const { proof } = await snarkjs.groth16.fullProve(w, f.wasm, f.zkey); return proof;
}
async function verifyEligibility(vk, pub, proof) {
  try { return await snarkjs.groth16.verify(vk, [pub.K, pub.E, pub.N, pub.B].map(String), proof); } catch (e) { return false; }
}
async function shutdown() { try { const { getCurveFromName } = require('ffjavascript'); const c = await getCurveFromName('bn128'); await c.terminate(); } catch (e) { /* ignore */ } }
module.exports = { shutdown, files, loadVk, proveEligibility, verifyEligibility, BUILD };
