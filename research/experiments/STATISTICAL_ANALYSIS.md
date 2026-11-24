# Statistical analysis method

- Timings (E1, E3, E4): median and mean with **95 % percentile-bootstrap confidence intervals** (10,000 resamples, xorshift32 seed 20261124), plus SD, p90, min and max. Raw samples are kept in the JSON files.
- ESC/B0 proving-time ratio (E1): ratio of medians with a bootstrap CI that resamples both groups independently. Every CI contains 1, so **no difference is established** at depths 10–20. The constraint overhead is 2.1–3.6 %.
- E2: deterministic counts per seed. Seeds randomise revocation choices. Mean over 30 seeds with a bootstrap CI of the mean (in `STATS.json`). For `spread` the pattern is deterministic, so all seeds are identical.
- E4: latencies pooled over 5 independent networks (80 ballots, 40 revocations), with per-run medians reported to show between-run stability. Samples inside one run are not independent (shared blocks), so the pooled CI understates uncertainty; the per-run medians are the more conservative view.
- No hypothesis tests are reported: assumptions (independence, identical distribution) are not met for E4, and E1's CIs answer the question directly.
