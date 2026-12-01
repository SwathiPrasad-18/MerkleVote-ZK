# Test inventory (Phase 0)

Command run (on an untouched copy of the baseline): `npm test` → `node --test --test-concurrency=1 tests/*.test.js`
Result 2026-11-24: **10 / 10 pass**, 25.2 s wall (`baseline_npm_test_2026-11-24.txt`). `npm run test:ui` not run (needs Chromium). `npm run bench` **not run** — it overwrites `bench/results.json` and `bench/REPORT.md`.

## Existing tests
| ID | File | Property exercised | Effective? |
|---|---|---|---|
| T1 | crypto.test.js "ballot proofs…" | CDS bit proof, sum proof, context binding, tampered ct, value-2 slot | Yes |
| T2 | crypto.test.js "DKG + threshold" | t-of-n combination across subsets, <t gives wrong result, bad partial detected | Yes |
| T3 | crypto.test.js "DKG disqualifies" | bad share / bad PoK dealer disqualification | Yes (in-process only) |
| T4 | system "end-to-end" | tally correctness, public verify, tampered counts | Yes |
| T5 | system "attacks" | double vote, ballot swap, wrong E, malformed ballot, outsider witness | Yes; ballot-swap keeps old B, so P2 added |
| T6 | system "revocation" | revoked voter blocked; stale-K rejected; delta == rebuild | Honest board only |
| T7 | system "registry duplicates" | regNo / bioTag uniqueness | Yes |
| T8 | system "board replicas" | crash + replay, flag-based equivocation, cert forging | Model only (F-03, F-05) |
| T9 | system "no quorum" | liveness bound | Model only |
| T10 | system "trustees" | early decrypt, threshold liveness, bad partial, root mismatch, re-release | Yes |
| UI | ui_e2e.js | browser proving, restart replay | not run |

## Probe tests added by this audit (`probes/probe.test.js`)
They assert **current** behaviour, so "pass" means the weakness is confirmed. Output: `probes/probe_output_2026-11-24.txt` (6/6 pass, run against `D:\Merkle\MerkleVote-ZK-system\mv` read-only).

| ID | Confirms | Finding |
|---|---|---|
| P1 | Revoked ballot appended after activation passes public audit and is counted | F-01 |
| P2 | Fresh valid ballot + recomputed B + reused proof → `invalid_eligibility_proof` (control: the system is correct here) | F-08 |
| P3 | Recovery adopts an unverified peer checkpoint | F-04 |
| P4 | Auditor accepts two checkpoints for the same epoch | F-02 |
| P5 | `ok` returned with 2/4 replicas accepting; logs diverge | F-03 |
| P6 | r = 0 ballot (vote readable) passes validity | F-09 |

## Gaps against the Part 7 test list (none of these exist yet)
Credential: forged issuer signature, transferred credential, expiry (no issuer signatures/expiry exist). Revocation: conflicting/duplicate activation, missing revocation event, unauthorised revocation, revocation during submission. Ballot: malformed point encodings, cross-election ciphertext replay with same N. Consensus: every item (no real replicas). Tally: invalid trustee key, modified tally target. Audit: invalid inclusion/consistency proof via API, incorrect event order. Property-based and mutation testing: none. Per-test metadata (SHA, timestamp, environment): not recorded.
