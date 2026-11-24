# Prior-art investigation — status after session 1 (2026-11-24)

This is **not** the Phase-1 `PRIOR_ART_REPORT.md`. Only abstracts, landing pages or code listings have been read so far; no full text has been read. No comparison claims may be made from this file.

| # | Source (as required by the brief) | Located? | What was actually read | Next step |
|---|---|---|---|---|
| 1 | Emami, Yajam, Akhaee, Asghari, JISA 79:103645 (2023) | Yes (dblp record; ORBilu entry) | Metadata + abstract snippet: Ethereum, ZoKrates off-chain zk-SNARK, constant on-chain storage | Full text via institutional access |
| 2 | Spadafora, Vote App thesis, Trento 2025 | Not searched yet | — | Search UNITN repository |
| 3 | Arcaunt (Golemanov) | Yes: SSRN author page + ai.viXra.org (an archive for AI-assisted e-prints) | Titles/abstract snippets only. **Not peer-reviewed**; 2026 version not located | Obtain full SSRN text; weigh as grey literature |
| 4 | World ID 4.0 | Partially: Rust crates `world-id-proof`/`world-id-primitives` on docs.rs (distributed OPRF nullifiers), trade-press on account recovery/key rotation | Code listings | Locate the official protocol specification |
| 5 | D-NTAT, IEEE TIFS 2026 | Not searched yet | — | |
| 6 | S-Cred, JISA 2024 | Not searched yet | — | |
| 7 | BAAR, PLOS ONE 2026 | Not searched yet | — | |
| 8 | DeVoS (Müller, Pejó, Pryvalov), PoPETs 2024(1); ePrint 2023/1616 | Yes | Abstract: deniable vote updating, participation privacy | Full text (open access) |
| 9 | Erdmanis, E-Vote-ID 2026 | Not found by one search | — | Search E-Vote-ID 2026 proceedings |
| 10 | FiltrumVote, ePrint 2026/1435 (Kimura, Leskow, Aranha, Araújo, Simplicio) | Yes | Abstract: deniable vote updating, quasi-linear cleansing, Σ-protocols | Full text |
| 11 | DAVINCI, ePrint 2026/2282 (Escrich, Bellés-Muñoz, Baig, Piñana; 2026-09-30) + vocdoni whitepaper + contracts | Yes | Abstract: ZK-rollup; every state transition circuit-constrained; threshold ElGamal; sequencer re-encryption. Abstract does not mention census update ordering | **Highest priority**: read the census/state-transition sections in full |
| 12 | UQ-Vote, IEEE Access 2026 | Not searched yet | — | |
| 13 | NIST 2026 delegated accumulator witness updates | Yes: WPEC 2026 talk by I. A. Seres (2026-10-28), slides cite Flamini et al., ePrint 2026/1824. Related: ePrint 2026/1283 (outsourced witness updates, append-only RSA) and 2026/832 | Talk abstract + slide snippets | Read ePrint 2026/1824 and the paper behind the talk |
| 14 | AnonCreds v2 revocation | Not searched yet | — | |
| 15 | VTI Working Draft 0.2.0 | Only the LFDT/OpenVTC project pages found; no voting spec located | — | Ask the user for the URL or document |
| 16-17 | Wider literature | Incidental hits: Truderung, arXiv 2511.10265; Semaphore V4 contracts | — | Systematic search |

## Early signal that matters for the novelty gate (needs full-text confirmation)
- **Semaphore V4**: the deployed group contract stores a per-group `merkleTreeDuration` (default 1 hour). Proofs against a superseded root stay valid for that window, and root updates and proofs are ordered by the same chain. So "registry-root changes and proofs ordered in one consensus log, with a defined stale-root window" already exists in deployed code.
- Any on-chain-census design (Emami et al., DAVINCI, Semaphore-based voting) gets total ordering of census updates and ballots from the ledger for free.
- **Implication:** RFB as "put checkpoint activation into the ballot log" is very likely **incremental engineering**, not a publishable mechanism on its own. What may still be open, and must be checked against DAVINCI's and Emami's full texts:
  1. A precise definition of revocation-linearizable acceptance (RLA) with an explicit adversary (corrupt board quorum, corrupt registrar), plus a public-audit check that is verified to detect P1-style attacks.
  2. Revocation of **blind-issued** voting tickets with offline voters and privacy-preserving delegated witness updates (connects to the NIST/Flamini/Seres 2026 line). The current system has neither blind issuance nor a non-revocation proof.
  3. The trade-off between freshness and liveness (strict cutover vs. a grace window) as a quantified security parameter.

These are hypotheses only. The decision gate (`NOVELTY_HYPOTHESES.md`) has not been passed.
