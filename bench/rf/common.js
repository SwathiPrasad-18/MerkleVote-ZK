'use strict';
// Shared helpers for MerkleVote-RF benchmarks: seeded PRNG, environment manifest, timing, raw-output writing.
const os = require('os'); const fs = require('fs'); const path = require('path'); const { execSync } = require('child_process');
function rng(seed) { let s = seed >>> 0 || 1; return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; }; } // xorshift32
const now = () => Number(process.hrtime.bigint()) / 1e6;
function env(extra = {}) {
  const v = (p) => { try { return JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'node_modules', p, 'package.json'), 'utf8')).version; } catch (e) { return null; } };
  let circom = null; try { circom = execSync(path.join(__dirname, '..', '..', 'node_modules', '.bin', 'circom2') + ' --version').toString().trim().split('\n').pop(); } catch (e) { /* ignore */ }
  return { date: new Date().toISOString(), host: os.hostname(), platform: `${os.platform()} ${os.release()} ${os.arch()}`, cpu: os.cpus()[0].model, cpus: os.cpus().length, memGB: +(os.totalmem() / 2 ** 30).toFixed(1), node: process.version,
    deps: { snarkjs: v('snarkjs'), circomlibjs: v('circomlibjs'), '@noble/curves': v('@noble/curves') }, circom, sourceCommit: process.env.MVRF_COMMIT || 'unknown', command: process.argv.join(' '), ...extra };
}
const OUT = path.join(__dirname, '..', '..', 'results', 'bench'); fs.mkdirSync(OUT, { recursive: true });
const write = (name, obj) => { fs.writeFileSync(path.join(OUT, name), JSON.stringify(obj, null, 1)); console.log('wrote results/bench/' + name); };
module.exports = { rng, now, env, write, OUT };
