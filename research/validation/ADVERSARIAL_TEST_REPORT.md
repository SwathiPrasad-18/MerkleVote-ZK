# Adversarial test report — after implementation steps 1–2

Branch `research/merkelevote-rf`, parent commit `afd86d1338569037e05752e17b19826520b67b81`, run 2026-11-24 on the VM described in research/audit/BASELINE_RESULTS.md (Node v22.23.5).
Full output: `npm_test_after_step1-2.txt` (19/19 pass). Probe re-run: `../audit/probes/probe_output_after_step1-2.txt`.

## What changed
- `src/statemachine.js` (new): one deterministic `validate/apply` used by replicas, trustees and auditors. Checkpoint activation, ballots and close are ordered log entries.
- `src/board.js`: commit requires 2f+1 validating replicas; dissenting live replicas are marked `diverged`; recovery checks the prefix and replays with full validation, copying no peer state.
- `src/trustee.js`: auditor replays the certified log through the state machine and **fails closed** on the first invalid entry.
- `src/crypto/elgamal.js`: ballots with `c1 = identity` (randomness 0) are rejected.
- `src/election.js`: checkpoints are submitted through the ordering path.

## Results
| ID | Attack | Before (probe) | After |
|---|---|---|---|
| RF-01 | Corrupt quorum inserts revoked ballot under retired checkpoint | audit passed, ballot counted | audit fails `invalid_entry_N_stale_or_unknown_checkpoint`; trustees refuse |
| RF-02 | Proof reattached to fresh valid ballot | rejected | rejected (control) |
| RF-03 | Recovery from a peer with altered state/log | peer checkpoint adopted unverified | log replayed with validation; altered peer log refused |
| RF-04 | Forked checkpoint for an active epoch | accepted by auditor | rejected by replicas (`stale_epoch`) and by auditor |
| RF-05 | Entry accepted by 2 of 4 replicas | reported ok, logs diverged | `replicas_disagree`, no divergence |
| RF-06 | Ballot with randomness 0 | accepted | rejected |
| RF-07 | Entries after close | not tested | rejected by replicas; audit fails |
| RF-08 | Ballot before revocation checkpoint (historical semantics) | — | counted; audit passes |
| smoke | Full HTTP election + restart replay | — | passes |

Probe P4 still "passes" after the change. It feeds a forked checkpoint to the auditor **outside the log**, and the auditor now ignores out-of-log checkpoints by design. The real attack is RF-04.

## Not yet covered
Real BFT ordering, network faults and equivocation evidence (step 7); escrow revocation (steps 3–5); malformed point encodings via the API; property-based and mutation tests.

# Steps 3–5 — escrow mode (MerkleVote-RF H1)
`npm test` now has 26 tests; all pass (cloud workspace and the user's VM). New file `tests/rf_escrow.test.js`:

| ID | Property / attack | Result |
|---|---|---|
| ESC-01 | Revoked voter's ballot rejected from the exact `revoke` position (`revoked_nullifier`); honest voter votes with its epoch-1 witness after a new epoch (1 sync total); tally and audit correct | pass |
| ESC-02 | Ballot ordered before the revoke entry stays counted (RETAIN policy) | pass |
| ESC-03 | Corrupt quorum appends a revoked ballot after the revoke entry → audit fails closed, trustees refuse | pass |
| ESC-04 | Forged revocations: framing another voter (`nullifier_mismatch`), 2 of 3 shares, corrupted DLEQ shares, bad POL signature, escrow not in the registration log, out-of-order serial, duplicate index; 3-of-5 with two RA members offline succeeds | pass |
| ESC-05 | Censorship: request in the RA-signed CRL but never ordered → honest `close` refused (`crl_not_fully_activated`); a corrupt quorum's close fails audit | pass |
| ESC-06 | Registration: escrow encrypting a different nullifier, identity U, proof reused for another commitment, tampered ct → rejected; escrows are randomised | pass |
| ESC-07 | Offline voter: witness from epoch 1 accepted after 3 more epochs with new voters and 2 revocations | pass |

Not covered yet: RA collusion (≥ t_R) is a stated trust assumption, not tested; blind issuance; the browser client for escrow mode; real BFT; property-based tests.
