'use strict';
// Groth16 helpers for MerkleVote-RF circuits in build/rf/.
const snarkjs = require('snarkjs'); const fs = require('fs'); const path = require('path');
const BUILD = path.join(__dirname, '..', '..', 'build', 'rf');
const files = (name) => ({ wasm: path.join(BUILD, `${name}_js`, `${name}.wasm`), zkey: path.join(BUILD, `${name}.zkey`), vk: path.join(BUILD, `${name}.vk.json`) });
const loadVk = (name) => JSON.parse(fs.readFileSync(files(name).vk, 'utf8'));
const strs = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, Array.isArray(v) ? v.map(String) : String(v)]));
async function prove(name, input) { const f = files(name); return snarkjs.groth16.fullProve(strs(input), f.wasm, f.zkey); }
async function verify(vk, publicSignals, proof) { try { return await snarkjs.groth16.verify(vk, publicSignals.map(String), proof); } catch (e) { return false; } }
module.exports = { BUILD, files, loadVk, prove, verify };
