# Baseline results (Phase 0)

| Item | Value |
|---|---|
| Baseline | `D:\Merkle\MerkleVote-ZK-system\mv` (no git; identity = `BASELINE_MANIFEST.sha256`, digest of manifest `4f8b8243ee8d855c013386b03ee5088d24a884937bd5a29c0a7eef9fba4e53f4`) |
| Circuit source | `circuits/mvzk.circom` sha256 `2c4f680b…3238`; `build/mvzk_10.circom` equals source with DEPTH=10 |
| Tests | 10/10 pass, 25.2 s (this machine) |
| Probes | 6/6 confirm findings |
| Benchmarks | **not re-run.** `bench/results.json` (2026-11-20, "Intel Xeon @ 2.10GHz, 2 cores") is from an unknown machine and is treated as unreproduced. |

Machine for this run: VM on the user's PC, Linux 6.8, 2 vCPU of Intel i5-12400, 3.9 GB RAM, Node v22.23.5.
Next: re-run `bench/run_all.js` on a **copy** with an environment manifest, a fixed seed and ≥30 repetitions where stochastic, before any number goes into a manuscript.
