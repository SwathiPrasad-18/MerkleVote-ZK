# Formal analysis report — TLA+ ordering model (step 6)

Model: `formal/tla/MVRF.tla`. Reproduce: `cd formal/tla && ./run.sh` (needs Java and `tla2tools.jar`; TLC reported version 2026.11.19.180144). Raw TLC output and counterexample traces: `formal/tla/results/*.out`; summary: `results/SUMMARY.txt`.

## What is modelled
One ballot log `L` with entries `ckpt`, `rev`, `ballot`, `close`, and one acceptance predicate `ValidAt` used by both the board and the auditor. The same predicate is run under three designs (`MODE`):

| MODE | Revocation | Which checkpoints a ballot may use |
|---|---|---|
| B0 | voter dropped from the next checkpoint | current only (MerkleVote-ZK freeze policy) |
| SEM | voter dropped from the next checkpoint | the last W+1 = 2 (Semaphore-style root window) |
| ESC | ordered `rev` entry for the next CRL request; checkpoints are monotone; `close` needs the whole CRL activated | any activated checkpoint containing the voter (MerkleVote-RF) |

Voters take a witness once and never refresh it (offline voters). With `CORRUPT = TRUE` a board quorum may append any ballot, revoke or close entry without validation.

## Properties (stated independently of `ValidAt`)
- **RLA**: no ballot of voter v appears after the position where v's revocation takes effect (`rev` entry for ESC; first checkpoint that drops v for B0/SEM).
- **Unique**: at most one ballot per voter.
- **CloseComplete** (ESC): every CRL request is activated before `close`.
- **HonestSafety**: with an honest board, the log passes audit and satisfies RLA, Unique and CloseComplete.
- **AuditSound**: with a corrupt board, any log that passes audit satisfies RLA, Unique and CloseComplete.
- **WitnessFree**: a registered, never-revoked, not-yet-voted voter holding its one-time witness can still cast an acceptable ballot.

## Results (Voters = {v1, v2}, MaxCkpt = 3, log ≤ 8 entries honest / ≤ 5 corrupt)
| Design | HonestSafety | WitnessFree | AuditSound (corrupt board) |
|---|---|---|---|
| B0 | holds (5,254 states) | **violated** | holds (3,983,399 states) |
| SEM | **violated** | **violated** | **violated** |
| ESC | holds (20,168 states) | holds (20,168 states) | holds (4,012,033 states) |

Counterexamples (shortest traces in `results/`):
- **B0 / WitnessFree**: v1 registers, checkpoint 1, v1 takes its witness, checkpoint 2 is published (no revocation involved), and v1's ballot on checkpoint 1 is now rejected. Honest voters must refresh after every epoch.
- **SEM / HonestSafety**: v1 is registered (checkpoint 1) and revocation is requested; v1 takes its witness; checkpoint 2 drops v1; v1 then votes on checkpoint 1, which is still inside the window. A revoked voter is accepted **by an honest board**.
- **SEM / WitnessFree**: once two newer checkpoints exist, an honest offline voter's witness falls out of the window.

Vacuity checks (each must be violated, showing that the scenario is reachable in ESC): a ballot after a `rev` entry; a ballot using an older checkpoint after a revocation; a closed election with a non-empty CRL. All three are violated as required.

## Interpretation
Within the bounds, the model reproduces the trade-off claimed in OPEN_RESEARCH_GAPS.md G1. A strict cutover (B0) keeps revocation exact but breaks witness-freeness. A window (SEM) trades exact revocation for liveness, and that alone is enough to break audit soundness. The ESC design satisfies all properties, including against a fully corrupt board.

## Limitations — what this does NOT show
1. **Bounded** model checking (2 voters, 3 checkpoints, short logs): no proof for unbounded parameters. A TLAPS proof, or an inductive-invariant argument, is future work.
2. **Cryptography is assumed**: unforgeable checkpoints, ballots and CRL requests; correct escrow decryption; nullifier uniqueness. The circuits, DLEQ proofs and Groth16 soundness are not covered.
3. **Ordering is abstracted** to one agreed log; BFT agreement and replica faults are not modelled (step 7 covers them empirically).
4. **Model ↔ code correspondence is manual**: `ValidAt` mirrors `validateSync` in `src/statemachine.js`, and the code's tests (ESC-01..07, RF-01..08) exercise the same cases, but the correspondence is not mechanically checked.
5. Privacy properties (escrow hiding, unlinkability) are out of scope for this model.
