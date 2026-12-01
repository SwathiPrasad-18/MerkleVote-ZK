# Open research gaps (evidence-backed)

G1 — **Revocation vs stale-root acceptance.** In deployed/specified anonymous-membership systems a single tree root encodes both membership and revocation, so a verifier must either reject old roots (honest in-flight/offline voters fail: DAVINCI origin 2, MerkleVote-ZK) or accept them for a window (revoked members can still act: Semaphore). No inspected voting system removes this trade-off.

G2 — **Auditable revocation cutover.** No inspected system lets a public auditor verify that every counted ballot was eligible *at its finalised position*, with revocation in the middle of the election, against a corrupt board quorum. MerkleVote-ZK fails this (probe P1); DAVINCI does not support removal.

G3 — **Formal ordering property for revocation in voting.** DAVINCI declares its analysis informal; MerkleVote-ZK has none.

G4 — **Offline voters and revocation churn.** Witness churn grows with the revocation rate (MerkleVote-ZK: ~100% of voters' paths change at ≥0.1% revocation, bench §5 — to be re-measured). Delegated-update work (2026) reduces cost but still requires updates.

G5 (secondary) — **Blind issuance compatible with revocation.** Unaddressed in the baseline; decentralized blind issuance exists (Karantaidou et al. CCS 2024) but its combination with election-scoped revocation is not examined here.
