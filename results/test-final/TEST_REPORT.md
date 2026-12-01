# MerkleVote-RF — automated test report

**Date:** 2026-11-30
**Host:** Linux cloud workspace — Intel Xeon @ 2.10 GHz, 2 vCPU, 7.8 GB RAM, Docker Engine
**Runner:** `scripts/test_all.sh`
**Branch:** `research/merkelevote-rf`

This is a run on a single host. All validators, the coordinator and the load generator shared the same two cores. It is **not** a multi-machine consensus experiment. The "BFT" scenarios run four real CometBFT 0.38.17 processes on one machine.

## Final result: 17 / 17 stages PASS

| Stage | What it checks | Result |
|---|---|---|
| unit-tests | 33 unit, attack and circuit-binding tests (incl. CS-01..03) | PASS (205 s) |
| bft-S1 … S10 | 4 real CometBFT validators, 10 fault scenarios. Checks: agreement, chain log = app log, audit OK, Merkle root = AppHash | all PASS |
| deploy-e2e | Full Docker stack: enrolment → registrar approval → vote via real browser bundle → close → finalize → audit | PASS (63 s) |
| deploy-e2e-one-validator-down | Same, with 1 of 4 validators stopped | PASS (83 s) |
| deploy-load-baseline | 200 voters (10 revoked before voting), 16 ballots in flight | PASS (802 s) |
| deploy-load-one-down | Same, with 1 validator stopped | PASS (864 s) |
| deploy-load-crash | 100 voters; a validator is killed mid-vote and restarted 15 s later | PASS (448 s) |
| deploy-restart-recovery | 20 voters, whole stack restarted, then independent `audit-cli` | PASS (130 s): "AUDIT PASSED", tally Alice 6 / Bob 7 / Carol 6 |

## Load results

Latency is measured from submission to commit.

| Run | Voters | Accepted / refused (revoked) / errors | Receipts verified | Ballots/s | Latency p50 / p90 / p99 (s) |
|---|---|---|---|---|---|
| all 4 validators | 200 | 190 / 10 / 0 | 190 | 3.44 | 1.94 / 3.08 / 5.61 |
| 1 of 4 stopped | 200 | 190 / 10 / 0 | 190 | 2.30 | 2.84 / 6.61 / 6.85 |
| 1 killed mid-vote, restarted | 100 | 95 / 5 / 0 | 95 | 1.81 | 3.10 / 20.25 / 20.30 |

Client-side proof times are for the browser bundle running single-threaded in Node; phones will be slower. Median times were 1.33–1.46 s for a registration proof and about 1.2 s for a ballot. The throughput figures are limited by the 2-vCPU host and are not a capacity claim.

## Failures along the way, and their fixes

1. **S10 failed in the first run.** S10 is the twin-validator equivocation scenario. Its test ports fell inside the OS ephemeral range and clashed with other connections. The ports were moved to 21000–30000 (`bft/net.js`, `bft/experiments.js`). The rerun passed in 61 s.
2. **deploy-load-baseline failed in the first run.** The coordinator used `broadcast_tx_commit`, which holds each HTTP request open until its block commits. With 16 concurrent ballots on 2 vCPUs those requests timed out. The fix: submit with `broadcast_tx_sync` and poll the tx index for the result. The load tester no longer resubmits after a timeout, and each validator now caches proof-check results per transaction. The rerun passed.

The first-run summary is kept in `results/test-run/SUMMARY-run1.tsv`, and the rerun in `results/test-run2/`. Both failures are disclosed in the manuscript.

## Not covered by these tests

- Multi-machine or WAN deployment. Real phones and browsers (only the same JS bundle under Node).
- Independent cryptographic review of the proofs and circuits. The Picus under-constraint check could not be installed in this sandbox. None of this is an independent expert audit.
- The Windows-PC run (`RUN_ALL_TESTS.bat`) had not been started when this report was written.

## Files

- `SUMMARY.tsv`
- per-stage `*.log`
- `load-*.json` (raw per-run measurements)
- `bft/` (scenario JSONs)
