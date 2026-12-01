'use strict';
// Bundles the browser client and copies snarkjs' browser build into public/.
const esbuild = require('esbuild'); const fs = require('fs'); const path = require('path');
const root = path.join(__dirname, '..');
(async () => {
  await esbuild.build({ entryPoints: [path.join(root, 'src', 'browser.js')], bundle: true, minify: true, platform: 'browser', format: 'iife', outfile: path.join(root, 'public', 'mvzk.bundle.js'), define: { global: 'globalThis' }, alias: { circomlibjs: path.join(root, 'node_modules', 'circomlibjs', 'src', 'poseidon_wasm.js') }, mainFields: ['browser', 'module', 'main'], logLevel: 'warning' });
  fs.copyFileSync(path.join(root, 'node_modules', 'snarkjs', 'build', 'snarkjs.min.js'), path.join(root, 'public', 'snarkjs.min.js'));
  console.log('client built:', fs.statSync(path.join(root, 'public', 'mvzk.bundle.js')).size, 'bytes');
})().catch((e) => { console.error(e); process.exit(1); });
