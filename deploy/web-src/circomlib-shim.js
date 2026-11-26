// Only the two circomlibjs builders the client needs (avoids bundling the contract generators).
// Paths are relative so the `circomlibjs` alias in build_web.js does not apply to them.
export { default as buildBabyjub } from '../../node_modules/circomlibjs/src/babyjub.js';
export { buildPoseidon } from '../../node_modules/circomlibjs/src/poseidon_wasm.js';
