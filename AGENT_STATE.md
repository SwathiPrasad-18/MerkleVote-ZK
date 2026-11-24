# AGENT_STATE — MerkleVote-RF

> Session 9 (2026-11-24): prior-art searches done (novelty narrowed); circomspect + binding tests; light-client receipts + S10; proofs v1 found and fixed G1 (tree vs log), G2 (unverifiable REG), G3 (RA decryption oracle). 33/33 tests. Nothing pushed.

## Current phase (session 8, 2026-11-24)
Manuscript draft written (Claude Docs artifact https://claude.ai/artifact/9R4oEbSMHSKvMvR84GGJoR) with diagram + 2 charts; research/publication/{CLAIM_TO_EVIDENCE_MATRIX, MANUSCRIPT_READINESS, JISA_SUBMISSION_CHECKLIST}.md. Verdict: NOT READY (proofs are sketches, dev keys, no circuit analysis, author items, literature gaps, JISA limits unverified, artifact not pushed).

## Previous phase (session 7)
Step 8 DONE (first full campaign): E1 circuits (n=30, depths 10-20, B0 vs ESC + REG), E2 offline-voter/churn simulation (30 seeds, 3 depths x 4 rates x 4 patterns x m=1..1000), E3 per-entry board/audit costs (n=30), E4 5 repeated CometBFT runs. Stats with bootstrap CIs (bench/rf/stats.js -> results/bench/TABLES.md, STATS.json), figures (bench/rf/figures.py -> results/figures/), reports in research/experiments/. Headline: ESC proving cost = B0 within CI; ESC offline voter downloads 0 B vs B0 3.3 MB/epoch at depth 20, 1%; revocation activation ~2.9 s on BFT; revocation validation 339 ms (JS BabyJubJub) is the main cost. ELIG v2 keys for depths 14/17/20 added in build/rf/.
Next: claim-to-evidence matrix + manuscript draft; security proofs; light-client receipt check; circomspect; faster BabyJubJub; private-witness-update baseline; independent review.

## Previous phase (session 6)
Step 7 DONE: real 4-validator CometBFT 0.38.17 network (separate processes, single host, loopback) with a Node ABCI app running src/statemachine.js; per-link fault proxies; scenarios S1-S9 (latency/burst, crash+restart, quorum loss, partition, delay, resets, revoke-vs-ballot race, faulty app, twin-signer equivocation). All pass agreement, chain-log=app-log, audit, root=AppHash, tally=truth. Report: research/validation/DISTRIBUTED_TEST_REPORT.md; data: results/bft/. Run in the cloud workspace (Go module proxy blocked by policy, so the ABCI server is in Node). Finding: a faulty node's RPC can report false success (S8) -> light-client receipt verification needed.
Next: step 8 experiments with repetitions/CIs and baselines; light-client receipt check; circomspect; escrow browser client; proofs.

## Previous phase (session 5)
Step 6 DONE: TLA+ ordering model formal/tla/MVRF.tla (B0 vs SEM vs ESC), bounded TLC runs, report research/validation/FORMAL_ANALYSIS_REPORT.md. ESC satisfies HonestSafety, WitnessFree, AuditSound (corrupt board); B0 violates WitnessFree; SEM violates all three. TLC run in the cloud workspace (Java not on the device VM).
Next: step 7 (CometBFT, user runs Docker on Windows), step 8 experiments, circomspect, escrow browser client, proofs.

## Previous phase (session 4)
Steps 3-5 DONE: escrow mode (H1) implemented and tested — circuits mvrf_elig_10 (7,860 c) and mvrf_reg (8,395 c), src/rf/{escrow,ra,voter,zkrf}.js, revoke/close-with-CRL entries in src/statemachine.js, monotone registry, tests/rf_escrow.test.js. npm test 26/26. Keys built in the cloud workspace (device VM too slow); ptau files not kept on device (>25 MB transfer limit) — regenerate with scripts/setup_rf.js.
Next: step 6 TLA+ model; step 7 CometBFT (user runs Docker on Windows); step 8 experiments (build elig depths 14/17/20); escrow-mode browser client; circomspect.

## Previous phase (session 3)
Implementation steps 1-2 DONE on branch `research/merkelevote-rf` in `D:\Merkle\MerkleVote-ZK-repo` (clone of github.com/SwathiPrasad-18/MerkleVote-ZK; GitHub holds only README.md, commits f640147, 0ffc779).
- `6cd7aaa` baseline import (tag `baseline-local-2026-11-20`, local only)
- `afd86d1` research documents
- `9c19451` steps 1-2 (shared state machine, ordered checkpoints, fail-closed audit, 2f+1 commit, verified recovery, r=0 rejection)
- npm test: 19/19 pass (research/validation/npm_test_after_step1-2.txt)
- NOTHING has been pushed. Pushing makes the branch public: needs explicit user approval.
- Docker: installed on the user's Windows host, NOT reachable from the device_bash VM. Step 7 needs the user to run docker commands, or a different arrangement.
- File deletion permission granted for D:\Merkle (session-scoped) for git.

## Next exact actions
1. Step 3: circuits REG (escrow of N under BabyJubJub hashed-ElGamal, rho 250-bit) and ELIG v2 (domain-separated leaf, issuance-root checkpoint), as a second mode next to the baseline B0.
2. Step 4: RA threshold key on BabyJubJub + DLEQ shares, CRL; `revoke` entry type in src/statemachine.js; monotone issuance tree for mode B2.
3. Step 5: auditor v2 + attack suite for revocation (duplicate, wrong N, censorship detected at close).
4. Then TLA+ (step 6), BFT (step 7), experiments (step 8).

## Commands
```
cd D:\Merkle\MerkleVote-ZK-repo && git checkout research/merkelevote-rf
npm test
MV_ROOT=. node --test research/audit/probes/probe.test.js   # historical probes; P1,P3,P5,P6 now fail by design
```

---
# History (sessions 1-2)

## Current phase
Session 2 (2026-11-24): Phase 1 novelty gate = **conditional pass** for H1+H2 (see research/novelty/NOVELTY_HYPOTHESES.md). Phase 2 protocol spec v0.1 drafted (research/protocol/). No code changed yet.

## Baseline
- `D:\Merkle\MerkleVote-ZK-system\mv` — no git. Integrity manifest: `research/audit/BASELINE_MANIFEST.sha256` (digest `4f8b8243…53f4`). **Not modified.**
- `D:\Merkle\Merkle-Vote-main` = byte-identical copy of `mv/legacy/` (Flask/R307 prototype).
- No research branch exists: the folders are not git repositories and the GitHub repo is not reachable without credentials.

## Files created this session (all under `D:\Merkle\MerkleVote-RF\`)
research/audit/{IMPLEMENTATION_AUDIT, CLAIM_TO_CODE_MATRIX, TEST_INVENTORY, DEPENDENCY_AUDIT, BASELINE_RESULTS}.md, BASELINE_MANIFEST.sha256, baseline_npm_test_2026-11-24.txt, probes/probe.test.js, probes/probe_output_2026-11-24.txt; research/novelty/PRIOR_ART_STATUS.md; this file.

## Tests executed
- `npm test` on an untouched copy: 10/10 pass.
- `node --test research/audit/probes/probe.test.js`: 6/6 pass (each pass confirms a weakness: F-01, F-02, F-03, F-04, F-09; P2 confirms correct behaviour).
- Not run: `npm run test:ui`, `npm run bench`.

## Tests failed
None.

## Benchmark status
Existing numbers (`bench/results.json`, 2026-11-20, Xeon) are from an unknown machine → unreproduced. No new benchmark run.

## Unresolved security questions
1. How to revoke a blind-issued ticket without linkage (no issuance protocol exists yet).
2. In-flight ballot semantics at checkpoint activation and at election close.
3. Which BFT implementation to adopt (CometBFT? a BFT-SMaRt-style library?) and how activation is expressed as a transaction.
4. DKG replacement (Pedersen/GJKR) for ristretto255.

## Research uncertainties
RFB novelty is doubtful (Semaphore root window; on-chain census in DAVINCI and Emami). Must read DAVINCI and Emami in full before the gate.

## Blockers needing the user
1. Access to `SwathiPrasad-18/Merkle-Vote` (make it readable, or say whether the ZK code was ever pushed).
2. The manuscript `MerkleVote-ZK_JISA_revised_draft(1).docx` and the action-plan `.xlsx`.
3. Permission to turn the ZK folder into a git repository (git needs file-deletion rights in the connected folder), or a decision to work on a separate clone.
4. Access to VTI Working Draft 0.2.0 and any paywalled papers (TIFS, IEEE Access, JISA full texts).

## Session 2 additions
- research/novelty/{PRIOR_ART_REPORT, COMPARISON_MATRIX, OPEN_RESEARCH_GAPS, NOVELTY_HYPOTHESES}.md, REFERENCES.bib
- research/protocol/{SYSTEM_MODEL, THREAT_MODEL, SECURITY_PROPERTIES, RFB_SPECIFICATION, PROTOCOL_FALSIFICATION_CRITERIA, IMPLEMENTATION_PLAN}.md
- Decision: original RFB alone = incremental (ledger ordering + Semaphore root window already exist). Chosen direction: witness-free revocation-linearizable acceptance via escrowed election-scoped nullifiers over a monotone issuance tree (H1) + formal RLA and audited ordering (H2).
- Remaining falsification searches before coding: World ID 4.0 OPRF nullifier recomputation, Erdmanis 2026, UQ-Vote, DAVINCI census section, Küsters/Culnane bulletin-board models, D-NTAT, BAAR, Spadafora, AnonCreds v2.

## Next exact actions (superseded list below kept for history)
1. Finish remaining falsification searches; if H1 survives, freeze spec v0.1 → v0.2.
2. Get user approval for git (deletion permission) and Docker availability.
3. Execute IMPLEMENTATION_PLAN steps 0–5.

## Next exact actions (session 1)
1. Read the DAVINCI ePrint 2026/2282 full text (census/state transitions), Emami et al. (JISA), and the Semaphore V4 root-history code; then decide on RFB.
2. Search items 2, 5, 6, 7, 9, 12, 14 and record the bibliographic data in `REFERENCES.bib`.
3. Build `COMPARISON_MATRIX.md` (20 dimensions) from full texts only.
4. Write `OPEN_RESEARCH_GAPS.md` and `NOVELTY_HYPOTHESES.md` with falsification criteria; pass or fail the gate.
5. After the user's go-ahead: `git init` the baseline, commit, create `research/merkelevote-rf`.

## Commands to continue
```
cd D:\Merkle\MerkleVote-ZK-system\mv
npm test
node --test ..\..\MerkleVote-RF\research\audit\probes\probe.test.js
sha256sum -c ..\..\MerkleVote-RF\research\audit\BASELINE_MANIFEST.sha256   # from inside mv/, in a POSIX shell
```
