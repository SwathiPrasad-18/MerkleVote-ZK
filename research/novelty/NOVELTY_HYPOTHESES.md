# Novelty hypotheses and falsification criteria

## H1 (recommended core) — Witness-free revocation-linearizable acceptance (WF-RLA)
**Claim.** Split eligibility into (a) a *monotone* issuance tree, so a proof against any historical root stays sound, and (b) revocation by **escrowed election-scoped nullifiers**: at registration the voter submits `Esc = Enc_{pk_RA}(N_E)` with a SNARK proving `N_E = Poseidon(DOM, s, E)` for the same `s` committed in the leaf. Revoking a voter = t-of-n revocation authorities threshold-decrypt that one ciphertext and post `N_E` as an ordered *activation* entry in the ballot log. The board rejects any later ballot carrying `N_E`; the auditor recomputes this per log position.
**Resulting properties to prove:** exact cutover at a log position (no window), zero witness updates for honest voters for revocation, O(1) board check (already a nullifier lookup), backward unlinkability across elections (tokens are election-scoped), and public auditability against a corrupt board quorum.
**Known ingredients (must be credited):** VLR with backward unlinkability (per-period tokens), SNARK verifiable encryption (zk-creds/ZEBRA style), threshold decryption with DLEQ proofs, BFT ordered logs.
**Falsified if:** (i) a prior voting system or anonymous-credential scheme already uses escrowed scoped-nullifier (or per-period VLR token) revocation with ordered activation and audit; (ii) the construction leaks more than the revoked voter's own election nullifier; (iii) the escrow proof costs so much that registration becomes impractical (>10 s on a laptop at depth 20); or (iv) the RLA game cannot be won by the construction under stated assumptions.
**Honest cost:** if a revoked voter had already voted, their ballot (ciphertext, not choice) becomes linkable to them by the registrar; policy decides whether that ballot is kept or excluded.

## H2 — Formal RLA definition + audited activation for a permissioned BFT board
Original RFB reframed: definition, TLA+ model, auditor algorithm, fault-injected implementation. **Incremental** if presented alone; included as the ordering half of H1.
**Falsified if:** an existing formal definition of ballot acceptance relative to eligibility-state ordering is found (search: Culnane–Schneider peered bulletin board, Küsters et al. bulletin-board models).

## H3 — Private delegated witness updates for offline voters
Apply 2026 delegation techniques to the voting tree. **Likely application-only**, and unnecessary under H1 for revocation. Kept as a baseline for comparison.

## H4 — Revocable blind-issued tickets
Most ambitious; issue blind tickets from several issuers and combine with H1's escrow. Deferred to future work unless H1's escrow is incompatible with blind issuance (to be checked in Phase 3).

## Decision
Proceed with **H1 + H2** as one contribution, in the NARROWED voting-specific form (see PRIOR_ART_REPORT session 9 update: general witness-free AC revocation exists — UPPR 2025, Edalatnejad et al. 2026). Paper framing: *a construction and formal property*, explicitly a composition of known primitives, not a new primitive. Gate = conditional pass; the searches listed in PRIOR_ART_REPORT §Q6 can still falsify H1 and will be done before implementation starts.
