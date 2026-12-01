# Manuscript readiness — 2026-11-24

Verdict: **NOT READY FOR SUBMISSION.** The draft is complete in structure and evidence-linked, but the items below block submission.

## Blocking
1. Security: RLA/WF/privacy arguments are sketches → write full game-based proofs (or narrow the claims) and have a cryptographer check them.
2. Trusted setup: dev keys only → state clearly, or run a multi-party ceremony for the artifact.
3. Circuits: run circomspect/Picus; record results in CIRCUIT_AUDIT.md.
4. Authors: names, order, affiliations, corresponding author, CRediT, competing interests, funding, generative-AI declaration — authors only.
5. Literature: read the full texts of DAVINCI (remaining 20%), Emami et al., S-Cred, VLR papers; locate Erdmanis 2026, UQ-Vote 2026, D-NTAT 2026, BAAR 2026, Spadafora 2025, AnonCreds v2, World ID 4.0 spec; fix † references.
6. JISA guide: verify the abstract/keyword/highlight limits and the AI-declaration wording on the official guide (fetch failed from here).
7. Artifact: push the branch (authors' approval) and archive on Zenodo; then fill in the data-availability statement.

## Strongly recommended before submission
- Receipt verification against CometBFT light-client commits (S8 finding).
- Faster BabyJubJub (WASM/native) and re-measure E3/E4 revocation costs.
- A private/delegated witness-update baseline for E2.
- A multi-host run (≥ 2 machines) of S1/L.
- Escrow-mode browser client.

## Session 9 (2026-11-24) status changes
- Prior-art searches: DONE. Novelty narrowed: general witness-free AC revocation exists (UPPR 2025; Edalatnejad et al., USENIX Sec 2026). The claim is now voting-specific. Still TODO: read the Edalatnejad et al. full text; get exact references for UQ-Vote, D-NTAT and BAAR from the author.
- Circuit analysis: PARTIAL. Linters (circomspect, circom --inspect) plus binding tests CS-01..03 are done. Formal under-constraint verification (Picus) is NOT done.
- Light-client receipts: DONE (bft/lightclient.js, S10). The S8 false-acceptance gap is closed.
- Game-based proofs: DRAFTED (SECURITY_PROOFS.md; manuscript §6). Writing them exposed gaps G1–G3, all fixed with tests ESC-08..11. Proofs NOT independently reviewed. Tests: 33/33 pass.
