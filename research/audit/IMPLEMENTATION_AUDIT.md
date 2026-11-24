# MerkleVote-ZK — Phase 0 Implementation Audit (read-only)

Date: 2026-11-24 · Auditor: AI research agent (not an independent expert review) · Scope: `D:\Merkle` as supplied.
No source file in the baseline was modified. Baseline integrity: `BASELINE_MANIFEST.sha256` (78 files, excluding `node_modules/`; manifest digest `4f8b8243…53f4`).

## 1. What was actually supplied

| Path | Contents | Git? |
|---|---|---|
| `Merkle-Vote-main/` | 8 files: Flask + R307 fingerprint prototype (`app.py`, `serial_comm.py`, `merkle.py`, …). **Byte-identical** to `MerkleVote-ZK-system/mv/legacy/` (checked with `cmp`). | no `.git` |
| `MerkleVote-ZK-system/mv/` | The ZK system ("MerkleVote-ZK" v1.0.0): Node.js + Circom, ~1,680 lines of first-party code, prebuilt circuits/keys, `node_modules/` (173 MB total). | no `.git` |
| `MerkleVote-ZK-system.zip` | 96 entries, same tree **without** `node_modules/` and without `data/default/secrets.json`. Every entry is stored as `../mv/...` (parent-directory prefix — naive extraction writes outside the target directory). | — |

Not supplied / not found: `MerkleVote-ZK_JISA_revised_draft(1).docx`, `MerkleVote-ZK_JISA_action_plan_revised.xlsx`, earlier manuscripts, audit reports.
GitHub `SwathiPrasad-18/Merkle-Vote`: `git ls-remote` from both the local VM and the cloud workspace prompts for credentials → the repository is private, renamed or deleted. Its folder name suggests `Merkle-Vote-main/` is a GitHub "Download ZIP" of `main`; if so, **the public repository holds only the legacy fingerprint app, not the ZK system** (unverified until access is given).

## 2. Toolchain and environment (this run)
Node v22.23.5, npm 10.9.9, circom compiler 2.2.3 (via `circom2` 0.2.23), snarkjs 0.7.6, circomlib 2.0.5, circomlibjs 0.1.7, @noble/curves 1.9.2, @noble/hashes 1.8.0, esbuild 0.25.0, playwright 1.63.0 (optional). VM: Linux 6.8, 2 vCPU of an Intel i5-12400, 3.9 GB RAM. `pyfingerprint` not installed (R307 path not executable).

## 3. Feature-by-feature status

| Reported feature | Exists? | Location | Correctness notes | Tests that exercise it |
|---|---|---|---|---|
| Poseidon Merkle membership | Yes | `circuits/mvzk.circom:5-27,47-56`; `src/merkle.js` | Path bits boolean-constrained; leaf `Poseidon(s,r)`, nodes `Poseidon(l,r)` (no leaf/node domain tag — mitigated by fixed depth). Revoked leaf = 0. | system tests 1-3; probe P2 |
| Groth16 eligibility proof | Yes | `src/zk.js`, `build/g16_*.zkey`, `build/vk_*.json` | Public `[K,E,N,B]`. Dev single-contributor keys (`scripts/setup.js:27-34`). | system test 2 (outsider witness), bench forgedProof |
| Election-specific nullifier | Yes | `mvzk.circom:71-75` `N=Poseidon(7731,s,E)` | Sound if `s` secret; numeric domain tag only. | system test 2 |
| Checkpoint-bound eligibility | Yes | `mvzk.circom:59-68`; `src/checkpoint.js` | `K=Poseidon(R,L,ep,Poseidon(E,P))`; R,L,ep,P private. `L = SHA-256 mod p` (biased, non-injective reduction, `checkpoint.js:8`). | system test 3 |
| Revocation + witness update | Yes | `src/registry.js:30-53`; `merkle.js:33 refreshPath` | Epoch-batched; public delta of changed nodes; delta refresh = full rebuild (tested). Registrar sees which index is revoked and when. | system test 3 |
| RFC 6962 log | Yes | `src/log.js` | Inclusion/consistency per RFC 9162 algorithms; benchmarked, only indirectly unit-tested. | bench §6 only |
| Ristretto255 exp-ElGamal ballots | Yes | `src/crypto/group.js`, `elgamal.js` | noble `RistrettoPoint.fromHex` rejects non-canonical encodings; scalars checked `< L`. Identity `c1` (r=0) accepted → self-revealing ballot (probe P6). | crypto test 1 |
| Ballot well-formedness proofs | Yes | `elgamal.js:15-76` | CDS 0/1 OR-proofs + Chaum–Pedersen sum = 1, Fiat–Shamir over ctx, Y, statement and commitments. | crypto test 1, system test 2 |
| Feldman-VSS DKG | Yes (in-process) | `src/crypto/dkg.js` | Self-documented as not bias-resistant (lines 2-4). No complaint-resolution phase; all dealers run in one process. | crypto tests 2-3 |
| Threshold decryption | Yes | `dkg.js:59-75`, `src/trustee.js` | DLEQ-proved partials, context bound to election and log root; once-per-root release. | system test 7 |
| Quorum-certified bulletin board | **Partial / simulated** | `src/board.js` | n=3f+1 `Board` objects in **one process**; messages are delivered by a direct loop, no network, no ordering protocol, no view change (also stated in `docs/SECURITY.md` §3). | system tests 5-6 |
| Public audit tooling | Yes | `scripts/audit.js`, `Election.verifyPublic` | Re-verifies all ballots; **does not check checkpoint ordering or registry-chain consistency** (F-01, F-02). | system test 1 |
| Browser voting | Yes | `public/`, `src/browser.js`, `tests/ui_e2e.js` | Client rebuilds tree from public leaf list. UI test not run in this audit (needs Chromium). | ui_e2e (not run) |
| Benchmarks / adversarial scripts | Yes | `bench/run_all.js` | See §5. | — |

## 4. Findings

Severity is for the research claims (H = undermines a headline claim; M = must fix before evaluation; L = hygiene).

**F-01 (H) — Revocation activation is not ordered in the ballot log; the auditor cannot detect a post-revocation ballot.**
`Board.acceptCheckpoint` (`src/board.js:20-28`) changes replica state out of band; no log entry marks the activation position. Ballot entries carry `K`, but `auditBallotLog` (`src/trustee.js:17-18,24`) accepts any certified `K` from the supplied list. *Probe P1*: a revoked credential's epoch-1 ballot appended after epoch-2 activation passes `Election.verifyPublic` and is counted (`counts=[1,1,0]`, `accepted=2`). Requires a corrupt board quorum, but the claim "eligibility … revoked credentials cannot vote" is then unverifiable by the public. This is the precise gap the proposed RFB targets — but see the novelty status before treating its fix as a contribution.

**F-02 (H) — No fork detection for registry checkpoints at audit time.** The board checks RFC 6962 consistency between successive checkpoints (`board.js:22-26`), the auditor does not. *Probe P4*: two different committee-signed checkpoints for the same epoch are both accepted.

**F-03 (H) — "Replicated board" is a single-process simulation.** `BoardCluster.submit` (`board.js:80-87`) calls every replica with the same message and reports success when ≥ f+1 agree (not 2f+1). *Probe P5*: with 2 of 4 replicas accepting, the client is told `ok`, and replica logs diverge (`[1,1,0,0]`). No authenticated transport, ordering, view change or fault injection exists. The README's "replicated … equivocation resistance" must be scoped to this model.

**F-04 (M) — Crash recovery adopts the peer's checkpoint without verifying it** (`board.js:103`), contradicting the comment at line 99. *Probe P3.*

**F-05 (M) — Equivocation test is a local flag** (`board.js:63`): the "Byzantine" replica signs a forged root that simply lacks a quorum; there is no detection of the same key signing two conflicting roots (no equivocation evidence object).

**F-06 (M) — Registry "2-of-3 committee" is one process holding three keys** (`registry.js:48`, `election.js:12`); every member signs every checkpoint automatically. Quorum is hard-coded to 2.

**F-07 (M) — Freeze policy forces a hard cutover.** Only the newest `K` is accepted (`board.js:34`); an honest ballot proved just before an epoch change is rejected and must be re-proved. No defined semantics for in-flight ballots, pending activations at close, or concurrent revocations (all batched per epoch).

**F-08 (L) — `B` is bound only by `Bsq <== B*B`** (`mvzk.circom:78-79`). Verified that `IC[4]` in `vk_10.json` is non-zero, so `B` is bound by the Groth16 verification equation and *probe P2* (fresh valid ballot + recomputed `B` + old proof) is rejected. The squaring constraint carries no meaning; the prompt's rule against dummy constraints applies. Groth16 proofs are re-randomisable, so proof bytes must never serve as identifiers.

**F-09 (L) — Ballot with randomness 0** is accepted (*probe P6*): `c1 = identity`, `c2 = G` reveals the choice. Lets a voter prove their own vote; integrity is unaffected.

**F-10 (M) — Key material handling.** `data/default/secrets.json` (on disk in `D:\Merkle`, git-ignored, absent from the zip) stores all DKG shares, committee secret keys, replica keys and the biometric HMAC secret in one file (`server/app.js:18`). Do not upload it anywhere.

**F-11 (M) — DKG.** Feldman, in-process, no complaint/justification round; key-bias acknowledged. Not a basis for a distributed-trust claim.

**F-12 (L) — Trusted setup.** Single-contributor development keys; anyone with the toxic waste can forge eligibility. Acknowledged in README/SECURITY.

**F-13 (M) — Benchmark validity** (`bench/run_all.js`):
- ZK bench proves against a tree with **one populated leaf** (`:18`); the report lists "capacity 1,048,576" — correct as capacity, but must never be described as an active population.
- Delta experiment uses unseeded `Math.random()` (`:64`), one run per setting.
- 7 prove / 15 verify repetitions, medians only, no dispersion estimate or CI.
- "Proof bytes" = JSON string length (`:26`), not a binary encoding.
- "Board submit (4 replicas)" is four sequential verifications in one Node thread.
- Anonymity "bits" = log2(n) and the fault-tolerance tables are closed-form, not measurements.
- `bench/results.json` records "Intel Xeon @ 2.10GHz, 2 cores, 2026-11-20" — **not this computer**. Origin of those numbers is unknown; treat them as unreproduced.

**F-14 (L) — Zip archive uses `../mv/` entry names** (path-traversal pattern). Re-pack before sharing.

**F-15 (L) — Dependencies.** `npm audit`: 19 advisories (4 high, all transitive: `ws`, `bfj`→`jsonpath`→`underscore`; `elliptic` via `circomlibjs`→`ethers`). None are in the voting crypto path (`@noble/*` is used for ristretto/ed25519), but `circomlibjs` pulls `ethers` v5 only for code the project does not call. See `DEPENDENCY_AUDIT.md`.

## 5. Missing security controls (relative to the MerkleVote-RF brief)
1. Ordered, certified checkpoint-activation event in the ballot log (F-01).
2. Auditor check that each ballot's `K` equals the checkpoint active at its log position, and that checkpoints form a single consistent chain (F-01, F-02).
3. Real BFT ordering across processes with authenticated channels; 2f+1 acceptance; equivocation evidence (F-03, F-05).
4. Verified state transfer on recovery (F-04).
5. Independent committee members / registry signers (F-06).
6. Defined in-flight / close-time semantics for pending activations (F-07).
7. Blind or partially blind issuance: **absent** — the registrar learns `regNo ↔ index ↔ commitment` (`registry.js:19-28`); unlinkability rests only on the ZK proof hiding the leaf.
8. Non-revocation proof distinct from membership: absent (revocation = deleting the leaf from an allow-list tree). No accumulator backend.
9. Delegated/private witness update service: absent (clients download all leaves or public deltas).
10. Under-constraint analysis (circomspect / Picus etc.): not run; no constraint report saved besides counts.
11. Bias-resistant DKG (Pedersen/GJKR): absent.
12. Rejection of identity/low-entropy ciphertexts (F-09).
13. Multi-party trusted setup or a transparent proof system.

## 6. Manuscript-to-code
The manuscript was not supplied, so this check could not be done. `CLAIM_TO_CODE_MATRIX.md` maps the claims made in `README.md` and `docs/*.md` instead; the manuscript must be mapped when it is provided.
