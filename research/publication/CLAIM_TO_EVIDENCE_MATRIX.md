# Claim-to-evidence matrix — manuscript draft of 2026-11-24

Manuscript: Claude Docs artifact "MerkleVote-RF manuscript draft (JISA)" (link in `papers/manuscript/README.md`). Status codes: ✅ supported · 🟡 supported with stated limits · 🔴 not yet supported (must be removed or qualified).

| # | Claim in manuscript | Code | Formal | Tests | Experiments | Status |
|---|---|---|---|---|---|---|
| 1 | Strict-cutover designs force every honest voter to refresh after any revocation | `src/registry.js` (B0) | TLA+ B0/WitnessFree violated | RF-08 shows refresh | E2: 100% of paths change (seed 1 per config) | ✅ |
| 2 | Root-window designs accept revoked voters inside the window | — (SEM not implemented) | TLA+ SEM HonestSafety violated | — | — | 🟡 model only; Semaphore behaviour from contract code |
| 3 | Predecessor's audit accepted a revoked ballot inserted by a corrupt quorum | baseline `src/trustee.js` | — | probe P1 (baseline) | — | ✅ |
| 4 | ESC satisfies RLA against a fully corrupt board | `src/statemachine.js`, `src/trustee.js` | TLA+ ESC AuditSound holds (bounded); §6.2 sketch | ESC-03, ESC-04, ESC-05, RF-01 | S8 (faulty app) | 🟡 bounded model + sketch; no full proof |
| 5 | Honest voters never refresh (witness-freeness) | monotone `Registry` escrow mode, `src/rf/voter.js` | TLA+ ESC WitnessFree holds (bounded) | ESC-01, ESC-07 | E2: 0 B in 48 configurations | ✅ (within the model's assumptions) |
| 6 | Revocation activates exactly the escrowed nullifier | `src/rf/escrow.js`, `statemachine.js` revoke rule | §6.2 sketch (DLEQ, REG soundness) | ESC-04 (framing, bad shares, wrong escrow) | — | 🟡 sketch |
| 7 | Escrow is correct by construction (REG proof) | `circuits/rf/mvrf_reg.circom` | — | ESC-06 | E1 REG cost | 🟡 no under-constraint analysis yet |
| 8 | Eligibility proving cost equals baseline within 95% CI | `circuits/rf/mvrf_elig.circom` | — | — | E1 ratio CIs include 1 | ✅ |
| 9 | Registration proof 1.19 s, verify 39.9 ms | — | — | — | E1, E3 | ✅ (2 vCPU, dev keys) |
| 10 | Revocation enforced ≈2.9 s after submission on BFT | `bft/` | — | — | E4 (5 runs, n=40) | 🟡 single host |
| 11 | Revocation validation 339 ms per replica | — | — | — | E3 | ✅ (JS implementation) |
| 12 | Safety under crash / quorum loss / partition / delay / resets / faulty app / twin signer | `bft/` | — | — | S2–S9 | 🟡 one run each, single host |
| 13 | Privacy of non-revoked voters under < t_R RA | escrow | §6.2 informal (DDH, ROM) | — | — | 🔴 informal only — keep labelled as informal |
| 14 | Cross-election unlinkability | nullifier design | heuristic PRF assumption | — | E2-style collision check not repeated for v2 | 🔴 assumption only |
| 15 | B is bound without a dummy constraint | ELIG v2 | — | B+1 / E+1 rejection checked | — | ✅ |
| 16 | Proof sizes 256 B, verify 13–18 ms | — | — | — | E1 | ✅ |
| 17 | Data/code availability | repo branch | — | — | — | 🔴 not pushed, no DOI |
