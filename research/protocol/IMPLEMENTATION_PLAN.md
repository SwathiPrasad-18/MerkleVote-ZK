# Implementation plan (each step: spec → code → tests → probe re-run)

| Step | Work | Depends on |
|---|---|---|
| 0 | `git init` the baseline, commit, create branch `research/merkelevote-rf` (needs deletion permission in the connected folder for git lock files) | user approval |
| 1 | Hygiene fixes: 2f+1 acceptance (F-03), verified recovery (F-04), reject identity ciphertexts (F-09); convert probes P3–P6 into regression tests that must now fail the attack | 0 |
| 2 | Shared `Valid/Apply` state machine module used by board **and** auditor; checkpoint chain check (F-02); `revoke`/`close` entry types | 1 |
| 3 | Circuits REG and ELIG v2 (circom + circomlib BabyJubJub, Poseidon); constraint reports; circomspect run | 2 |
| 4 | RA threshold key on BabyJubJub (reuse DKG logic), DLEQ shares, CRL log | 3 |
| 5 | Auditor v2 (fails closed) + attack suite: P1 must now be detected | 4 |
| 6 | TLA+ model of EBL ordering (`Valid` determinism, no counted revoked ballot, close completeness) | 2 |
| 7 | Real BFT: CometBFT 4-node docker-compose with an ABCI app calling the JS `Valid`; fault injection (crash, partition, delay, equivocating proposer) | 2, Docker on the user's PC |
| 8 | Experiments vs baselines B0 (current strict cutover), B1 (Semaphore-style window W), B2 (this design): revoked-acceptance window, honest rejection rate under revocation churn, offline-voter update cost for 1/10/100/1000 missed epochs, registration/proof/board/audit costs; ≥30 seeds, bootstrap CIs | 5, 7 |
| 9 | Proofs of RLA/WF and privacy claims; external cryptographer review package | 3–6 |
| 10 | Manuscript, claim-to-evidence matrix, artifact release (human approval gates) | all |
