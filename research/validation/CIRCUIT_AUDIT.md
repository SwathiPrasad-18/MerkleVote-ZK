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

## Static analysis and binding checks (session 9, 2026-11-24)
Tools: circomspect 0.9.0 (Trail of Bits; `cargo install circomspect`), circom 2.2.3 `--inspect`. Raw outputs in `research/validation/static/`.

| Circuit | Tool | Finding | Assessment |
|---|---|---|---|
| mvrf_elig | circomspect (warning) | `B` unused by the template | Intentional. B is a public input bound by Groth16 through IC[4]: snarkjs setup adds one constraint row per public signal (`snarkjs/src/zkey_new.js`, loop `for (let s = 0; s <= nPublic; s++)`). Empirically confirmed by CS-02 and RF-02. |
| mvrf_elig | circom --inspect CA01 | same as above | same |
| mvrf_elig | circomspect (8 notes, 2 notes) | field arithmetic / comparisons | Loop counters and the standard Merkle swap `d = bit*(sib-cur)` with `bit*(bit-1)=0`; benign. |
| mvrf_reg | circomspect (5 notes) | loop counters; `ct === nf.out + mask.out` | Additive mask mod p is the intended design (hashed ElGamal in F_p); benign. |
| mvrf_reg | circom --inspect CA02 ×2 | `segments[1].dbl` unused in circomlib EscalarMulFix/EscalarMulAny | Upstream circomlib pattern: the last segment's doubled point is not needed. Not in our code; benign. |
| both | grep | no `<--` assignments in our templates | no hint-based witness signals to under-constrain |

New tests `tests/rf_circuit_soundness.test.js` (3/3 pass): CS-01 every one of the 7 REG public signals is bound; CS-02 every one of K, E, N, B is bound; CS-03 a non-canonical B+p is rejected.

**Limits (do not overclaim).** circomspect and `--inspect` are linters. They do not prove the absence of under-constraint. A formal check (e.g. Picus/QED² or an SMT-based witness-uniqueness check) was NOT run. In the paper, report this as "static analysis + binding tests; no formal under-constraint verification".

### Formal under-constraint check — attempted 2026-11-24, NOT run
Picus (Veridise) needs Racket 8+ plus `raco pkg install --auto`, which fetches and runs third-party Racket packages, and z3 ≥ 4.10.2 or cvc5 with finite fields. Racket 8.10 was installed. The automatic dependency install was blocked by the agent's sandbox policy, and the agent did not bypass the block. To run it on a machine you control:
```
git clone https://github.com/Veridise/Picus && cd Picus && raco pkg install --auto
./run-picus --solver cvc5 <repo>/build/rf/mvrf_reg.circom      # and build/rf/mvrf_elig_10.circom
```
(or use the project's Docker image `veridise/picus:base`). Record the outputs here.
