'use strict';
// Bundles the MerkleVote-RF browser client and copies snarkjs' browser build into deploy/web/.
const esbuild = require('esbuild'); const fs = require('fs'); const path = require('path');
const root = path.join(__dirname, '..'); const src = path.join(__dirname, 'web-src'); const out = path.join(__dirname, 'web');
(async () => {
  await esbuild.build({ entryPoints: [path.join(src, 'client.js')], bundle: true, minify: true, platform: 'browser', format: 'iife', target: 'es2020',
    outfile: path.join(out, 'mvrf.bundle.js'), define: { global: 'globalThis' }, mainFields: ['browser', 'module', 'main'], logLevel: 'warning',
    alias: { crypto: path.join(src, 'crypto-shim.js'), circomlibjs: path.join(src, 'circomlib-shim.js') } });
  fs.copyFileSync(path.join(root, 'node_modules', 'snarkjs', 'build', 'snarkjs.min.js'), path.join(out, 'snarkjs.min.js'));
  console.log('web client built:', fs.statSync(path.join(out, 'mvrf.bundle.js')).size, 'bytes');
})().catch((e) => { console.error(e); process.exit(1); });
