# Dependency audit (Phase 0)

Direct (pinned exactly in `package.json`, lockfile v3 present): `@noble/curves 1.9.2`, `@noble/hashes 1.8.0`, `circom2 0.2.23` (circom 2.2.3), `circomlib 2.0.5`, `circomlibjs 0.1.7`, `snarkjs 0.7.6`; dev `esbuild 0.25.0`; optional `playwright 1.63.0`.

Security-relevant use:
- ristretto255, Ed25519, SHA-256/512, CSPRNG: `@noble/*` (audited, maintained).
- Poseidon (off-circuit): `circomlibjs` — must match circomlib's in-circuit Poseidon (it does in tests).
- Groth16: `snarkjs` 0.7.x, BN254.

`npm audit` (2026-11-24): 19 advisories — 13 low, 2 moderate, 4 high, all transitive:
| Package | Severity | Path |
|---|---|---|
| ws 8.x | high | snarkjs/circom runtime tooling |
| bfj, jsonpath, underscore | high | snarkjs → bfj → jsonpath → underscore (DoS) |
| ethers 5 / @ethersproject/* | low–moderate | circomlibjs → ethers (unused by this project) |
| elliptic | low | via ethers |

None sit in the ballot/proof verification path as used, but the auditor and board parse untrusted JSON with snarkjs; re-check after upgrading. `npm audit fix --force` would downgrade circomlibjs to 0.0.8 (breaking) — do not run it.
Missing: SBOM, licence inventory of transitive deps, reproducible-build check of `public/*.bundle.js` against source.
