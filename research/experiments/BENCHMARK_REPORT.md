# Benchmark report (step 8)

Tables: `results/bench/TABLES.md` (generated). Figures: `results/figures/`. Environment: `ENVIRONMENT_MANIFEST.md`. Every number below is copied from `TABLES.md`.

## E1 — circuit cost
- ELIG v2 (ESC) vs baseline eligibility circuit: constraints +2.1–3.6 %; median proving time ratio 1.006–1.038, **every 95 % CI includes 1**. Depth 20 (capacity 1,048,576): 1,354 ms [1,286, 1,385] vs 1,304 ms [1,277, 1,339]. Verification 13–18 ms in both. Proof 256 B binary.
- Registration proof (REG, 8,395 constraints, once per voter): 1,192 ms [1,151, 1,218], including escrow creation; registrar verification 39.9 ms [36.5, 43.7].

## E2 — offline voters and revocation churn (the main result)
- **ESC: 0 bytes and no refresh for every configuration** (monotone tree, revocation never touches the witness).
- **B0** (and SEM once m > W = 1): at depth 20 with 1 % revoked per epoch, one missed epoch costs 3.3 MB of deltas. After 10 epochs, downloading the full 33.6 MB leaf list becomes the cheaper option. At 0.1 % per epoch: 0.5 MB after 1 epoch, 4.6 MB after 10, and 33.6 MB (leaf list) after 100.
- After one epoch with any revocation, **100 % of voters' Merkle paths change** in the measured seeds. B0 therefore forces every voter to refresh, not only the affected ones.
- Clustered revocations reduce deltas by about 4×; spread (adversarial) revocations raise them by 5–40 % over uniform.

## E3 — replica / auditor cost per entry (depth 10)
- Ballot validation: ESC 55.7 ms vs B0 59.2 ms (no meaningful difference; both dominated by ballot proofs and Groth16 verification).
- **Revocation entry: 339 ms** (5 DLEQ share checks + recovery, in pure JavaScript BabyJubJub from circomlibjs). This is the main computational cost of the design and is implementation-bound; native or WASM curve code should reduce it substantially (not measured).
- Revocation preparation by POL + RA (in-process): 543 ms. Full audit replay: 151 ms per entry on the test log (whose mix is heavy in revocations).
- B0 epoch publication with 1 % revocations at depth 14 (16,384 credentials): 246 ms per epoch (the indices revoked were contiguous, i.e. clustered: 337 delta nodes).

## E4 — real CometBFT network (4 validators, single host, 2 vCPU)
- Ballot commit latency: median 1,323 ms [1,299, 1,360], p90 2,056 ms, n = 80 (per-run medians 1,313–1,344 ms).
- **Revocation activation latency: median 2,904 ms [2,841, 3,088]**, p90 3,352 ms, n = 40. This is the time from the RA's submission until the revocation is enforced at an exact log position. In B0 and SEM the corresponding delay is up to one epoch period T (B0) or (W+1)·T (SEM); T is a deployment parameter, not measured here.
- All 5 runs passed agreement, audit, root = AppHash and tally checks.

## Threats to validity
1. One 2-vCPU host; four validators share CPU; no WAN.
2. The B0/SEM "download" model assumes public deltas or a full leaf list. A private witness-update service (PIR or delegated updates, 2026 literature) could shrink B0's bytes, but adds infrastructure and trust. ESC needs none; this comparison is not yet run.
3. E2 counts are exact for the model (full tree, uniform encoding sizes); real encodings would change constants, not trends.
4. E3/E4 revocation costs depend on the JavaScript BabyJubJub implementation.
5. Development keys only.
