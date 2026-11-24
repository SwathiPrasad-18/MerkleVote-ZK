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
