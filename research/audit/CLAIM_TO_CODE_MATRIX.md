# Claim-to-code matrix (Phase 0)

Source of claims: `README.md`, `docs/SECURITY.md`, `docs/ARCHITECTURE.md`, `bench/REPORT.md` of the supplied MerkleVote-ZK tree. **The JISA manuscript was not supplied**; repeat this mapping against it once available.

Status key: ✅ supported by code + test · 🟡 implemented, claim needs narrowing · 🔴 not supported as stated · ⚪ not checkable here.

| # | Claim (paraphrased) | Where claimed | Code evidence | Test / probe evidence | Status |
|---|---|---|---|---|---|
| C1 | Proof is bound to one certified checkpoint (epoch, registration-log root, election) | README §1, ARCH | `mvzk.circom:59-68`, `checkpoint.js:11-22` | system test 3 | ✅ |
| C2 | Revoked credentials stop working at the next epoch | README §2, SECURITY | `registry.js:40`, `board.js:34` | system test 3 | ✅ for an honest board |
| C3 | …and this is publicly verifiable | implied by "public audit" | `trustee.js:17-28` accepts any certified K | **probe P1** passes audit with a revoked ballot | 🔴 |
| C4 | Registrar cannot rewrite registry history | ARCH "Revocation" | board checks consistency `board.js:22-26`; auditor does not | **probe P4** | 🟡 (board only) |
| C5 | One person, one vote (nullifier) | SECURITY | `mvzk.circom:71-75`, `board.js:35` | system test 2 | ✅ per credential; one-person-one-credential rests on enrolment desk |
| C6 | Ballot digest cannot be swapped after proving | ARCH relation §4 | IC[4] ≠ 0 in `vk_10.json` | system test 2, **probe P2** | ✅ (but dummy `B*B` constraint) |
| C7 | Ballot secrecy below t colluding trustees | SECURITY | `elgamal.js`, `dkg.js` | crypto tests | 🟡 DKG in one process; voter can self-reveal (P6) |
| C8 | Dealer-free DKG | README §3 | `dkg.js:31-57` | crypto tests 2-3 | 🟡 dealer-free in logic, single process, Feldman (bias) |
| C9 | Replicated RFC 6962 board, equivocation resistance, crash recovery by validated replay | README §4 | `board.js` | system tests 5-6; **probes P3, P5** | 🔴 as distributed claim; 🟡 as single-process model |
| C10 | Sign-once checkpoints | README §4 | `board.js:57-66` | — | 🟡 no equivocation evidence |
| C11 | 2f+1 replica certificate before tally | SECURITY | `board.js:90-97`, `trustee.js:10` | system tests 1,7 | ✅ for certificates; ballot acceptance uses f+1 (P5) |
| C12 | Trustees decrypt only once, only a closed certified log | README §3 | `trustee.js:40-48` | system test 7 | ✅ (per-process state only) |
| C13 | Biometrics only at enrolment; anonymous voting | README §5 | `hardware/`, `registry.js` | duplicate-person test | 🟡 registrar knows regNo↔commitment; no blind issuance |
| C14 | "3 crypto + 7 system/attack tests" | README quick start | `tests/` | 3 + 7 = 10 pass (this run) | ✅ |
| C15 | Constraints 7,586 (d=10) … 12,796 (d=20) | ARCH, REPORT §1 | `build/*.r1cs` | not re-measured yet | ⚪ |
| C16 | Prove ≈0.77–1.31 s, verify ≈15–20 ms | REPORT §1 | bench script | produced on a different machine (Xeon) | ⚪ unreproduced |
| C17 | 1,048,576-voter capacity | REPORT §1 | depth-20 circuit | bench uses 1 populated leaf | 🟡 capacity ≠ population |
| C18 | "All attacks rejected" (7 classes) | REPORT §8 | bench `attacks()` | — | 🟡 honest-board attacks only; F-01/F-02 classes not covered |
| C19 | R307 hardware path | README | `hardware/r307_bridge.py` | not executable here | ⚪ (README itself says untested) |
