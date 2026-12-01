# Experiment plan (step 8) — what was run and why

| ID | Question | Method | Script | Raw output |
|---|---|---|---|---|
| E1 | Does ELIG v2 cost more than the baseline circuit? What does registration cost? | Groth16 prove/verify, depths 10/14/17/20 for B0 and ESC + REG; 2 warm-ups, n = 30 timed runs each | `bench/rf/e1_circuits.js` | `results/bench/E1_circuits.json` |
| E2 | What must an honest offline voter download after missing m epochs, under B0, SEM(W = 1) and ESC? | Exact index-level tree simulation; depths 14/17/20; revocation 0.1/1/5/10 % per epoch; uniform/clustered/bursty/spread patterns; m = 1/10/100/1000; 30 seeds | `bench/rf/e2_churn.js` | `results/bench/E2_churn.json` |
| E3 | Per-entry cost for replicas and auditors; registration check; revocation preparation; B0 epoch publication | n = 30 per entry type, depth 10; B0 epochs at depth 14 with 16,384 credentials, n = 10 | `bench/rf/e3_board.js` | `results/bench/E3_board.json` |
| E4 | Commit latency of ballots and revocations on a real BFT network | 5 independent 4-validator CometBFT networks, 16 ballots + 8 revocations each | `bft/experiments.js L` (RUN=0..4) | `results/bft/L*.json` |

Statistics: `bench/rf/stats.js` → `results/bench/STATS.json`, `TABLES.md`. Figures: `bench/rf/figures.py` → `results/figures/`.
Fixed choices: W = 1 for SEM; full tree initially 100 % active; revocation rate = fraction of the original registry per epoch; delta node = 40 B; leaf list = 32 B per leaf.
Not run: other registry backends (accumulators), delegated/private witness-update services, multi-host networks.
