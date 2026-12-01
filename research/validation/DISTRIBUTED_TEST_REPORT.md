# Distributed test report — step 7 (real BFT ordering, fault injection)

Raw data: `results/bft/S*.json` (all events with timestamps) and `S*.log`; summary table: `results/bft/SUMMARY.md` (generated). Code: `bft/` (see `bft/README.md`).

## Setup
- **Real consensus**: 4 unmodified CometBFT 0.38.17 validators (equal power, BFT tolerance f = 1), each a separate OS process, each with its own MerkleVote-RF ABCI application process. Elections run in escrow mode with real Groth16 proofs (ELIG v2 depth 10, REG) and real threshold keys.
- **Single host**: cloud workspace with 2 vCPU (Intel Xeon 2.10 GHz) and loopback TCP. Every peer link passes through its own proxy for fault injection. **This is not a multi-machine deployment.** Latency and throughput reflect four validators sharing two cores.
- Clients submit with `broadcast_tx_commit`; latency = submit → commit reply. Proofs are generated before the network starts.
- Checks after every scenario:
  1. all live nodes report the same log size and AppHash;
  2. the log rebuilt from CometBFT `block` + `block_results` equals the application's log;
  3. the auditor replay (`SM.validate`) accepts every entry;
  4. the RFC 6962 root equals the AppHash;
  5. threshold-decrypted tally equals ground truth.

## Results (one run per scenario)
All 9 scenarios pass all five checks. Key measurements:

| Scenario | Fault | Outcome |
|---|---|---|
| S1 | none, 58 ballots | sequential commit latency p50 1.32 s (n = 29); burst of 29 concurrent ballots committed in 12.3 s (2.35 tx/s, CPU-bound on 2 vCPU); revocation activation 2.6–3.7 s; revoked voter then rejected (`revoked_nullifier`); tally [19, 19, 20] = truth |
| S2 | crash 1 of 4, then restart | 3 of 4 keep committing ballots and a revocation; restarted node replays all blocks through validation and matches height + AppHash in 8.0 s |
| S3 | crash 2 of 4 | no progress for 15 s (height 3 → 3) — no commit without a 2/3 quorum; the pending ballot commits 7.9 s after quorum returns |
| S4 | isolate node 0 | majority continues to height 10 while node 0 stays at 2; after healing, node 0 catches up in 4.7 s, its pending ballot commits, and it rejects the revoked voter |
| S5 | link delay 0 / 100 / 300 ms | commit latency p50 1.33 / 1.66 / 4.96 s (n = 6 each) |
| S6 | each chunk resets its link with p = 0.02 | 8/8 committed despite 14 resets, p50 1.35 s |
| S7 | revocation and the same voter's ballot sent concurrently to different nodes (×10) | consensus orders them; ballot first 9, revoke first 1; all nodes agree on every outcome; audit accepts (RETAIN policy) |
| S8 | node 3 runs an application that accepts everything; a revoked voter's ballot is sent to it | honest nodes reject it (excluded from the log); node 3 reaches `CONSENSUS FAILURE` on an AppHash mismatch and stops; **node 3's RPC still told the client "committed, code 0"** |
| S9 | twin validator: a second process signs with node 3's key | conflicting votes → 1 `DuplicateVoteEvidence` committed at height 13; chain stays live; tally correct |

## Findings to carry into the paper
1. **Receipts must not be trusted from one node** (S8): a faulty validator can return a false success. Clients and auditors must check inclusion against block results certified by a 2/3 commit (light-client verification). Not implemented yet.
2. **Race resolution is deterministic but not "fair"** (S7): the order in which the proposer includes transactions decides it. The RLA property only requires that every node and the auditor agree on that order, which holds.
3. **Liveness depends on the quorum** (S3/S4), as expected for BFT; safety held in every scenario.

## Limitations
- One run per scenario; no confidence intervals (repetitions belong to step 8).
- Single host and loopback; "packet loss" approximated by connection resets at the proxy; no WAN latency model.
- The trustees' release condition uses the auditor replay plus AppHash agreement. Verification of CometBFT commit signatures by the auditor (light client) is not implemented.
- Only crash, partition, delay, reset, faulty-application and twin-signer faults; no adversarial proposer that reorders transactions, and no view-change stress.

## S10 — light-client receipts (session 9, 2026-11-24; closes the S8 gap)
S8 showed that a faulty node's RPC can tell a voter "accepted" for a ballot the honest validators rejected. S10 reruns S8 (node 3 runs `--byzantine accept-all`). The voter now verifies a receipt with `bft/lightclient.js`, trusting only chain_id and the genesis validator set. All data comes from ONE untrusted node.

| Check | Result (results/bft/S10.json) |
|---|---|
| node 3 RPC response for the revoked ballot | claimed success (code 0, height 6), as in S8 |
| receipt from node 3 | **no valid receipt** (`no_commit_available`: node 3 halted on AppHash mismatch and has no 2/3-signed h+1 header) |
| receipt from honest node 0 | verified; code 10 `revoked_nullifier`, accepted = false; 27 ms |
| honest ballots | 3/3 receipts verified and accepting; 12–13 ms each |
| forged result code | rejected: `results_hash_mismatch` |
| forged code + forged header field | rejected: `header_hash_mismatch` |
| fake signatures | rejected: `insufficient_commit_power` |
| tx injected into another block | rejected: `data_hash_mismatch` |
| wrong trust root (3 of 4 validators) | rejected: `unknown_validator_set` |

The verifier's header, vote and results encodings were checked against real CometBFT 0.38.17 commits: valid receipts verify with 3–4 signers.
**Limits.** The trusted validator set is fixed (no validator-set changes handled). One run. A faulty node can still withhold a receipt (liveness); the voter then asks another node. Receipt verification is sound only if fewer than 1/3 of voting power is Byzantine.
