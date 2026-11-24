# Circuit audit — MerkleVote-RF circuits (self-review by AI agent; NOT an independent audit)

Compiler: circom 2.2.3 via `circom2` 0.2.23; circomlib 2.0.5; snarkjs 0.7.6. Built by `scripts/setup_rf.js`; artefacts in `build/rf/` (`*.circom` = exact compiled source, `*.r1cs`, `*.sym`, `*_js/*.wasm`, `*.zkey`, `*.vk.json`, `*.info.json`, `*.compile.log`).
Keys: **development only** (single local contribution; powers of tau 2^14 / 2^15 generated locally, not committed).

| Circuit | Constraints | Public inputs (order) | Private inputs |
|---|---|---|---|
| `mvrf_elig_10` | 7,860 | K, E, N, B | s, r, R, L, h, P, sib[10], bit[10] |
| `mvrf_reg` | 8,395 | E, c, Ux, Uy, ct, PKx, PKy | s, r, rho |

## Statement checks
| Item | ELIG v2 | REG |
|---|---|---|
| Domain separation | DOM_LEAF / DOM_PARAM / DOM_CKPT / DOM_NUL tags (SHA-256-derived field constants, `src/rf/constants.js`) | DOM_LEAF / DOM_NUL / DOM_ESC |
| Boolean path bits | `bit*(bit-1)=0` | n/a |
| Public input meaning | every public input constrained except B, which is bound only through the Groth16 IC term (IC[4] ≠ 0 verified; proof fails with B+1 or E+1, tested) | all constrained |
| Range checks | — | `Num2Bits(250)` on rho ⇒ rho < 2^250 < subgroup order |
| Off-circuit checks required | checkpoint K must be one ordered in the log | PK in prime subgroup and equal to the manifest key (manifest digest P); U ≠ identity; ct < p |
| Nullifier | Poseidon(DOM_NUL, s, E) — identical in ELIG and REG (tested: recovered N == voting N) | |

## Known limitations / to do
1. Under-constraint analysis (circomspect, Picus) **not yet run**.
2. EscalarMulAny on an attacker-chosen point is avoided by fixing PK in the manifest; using a non-subgroup PK would void the escrow argument.
3. The Poseidon mask in hashed ElGamal needs a random-oracle-style argument (see SECURITY_PROPERTIES.md).
4. Leaf and internal nodes: internal nodes use Poseidon(2) (unchanged from baseline), leaves Poseidon(3) with DOM_LEAF, so a leaf cannot be confused with an internal node.
5. Only depth 10 is built; depths 14/17/20 needed for experiments.

## Tooling incident (recorded for reproducibility)
A powers-of-tau file whose preparation was interrupted (12.6 MB instead of 18.9 MB for 2^14) still returned `true` from `snarkjs powersOfTau verify`, and later made `zKey.newZKey` hang without output. Check file size / section completeness, not only `verify`.

## Indicative timings (NOT benchmarks)
Cloud workspace, 2 vCPU, n = 5: REG prove 1.14–1.44 s; build ballot + ELIG v2 proof 0.88–0.94 s.
