# Threat model (DRAFT)

| Party | Corruption considered | What it may do |
|---|---|---|
| Voters | any number, colluding | forge/replay proofs, transfer credentials (transfer is **not** prevented) |
| Registrar | malicious for integrity of *ordering/audit* claims; honest-but-curious for privacy | enrol fake voters (detectable via IL, not preventable — unchanged), refuse service |
| RA | up to `t_R − 1` corrupt: privacy of non-revoked voters holds; ≥ `t_R` corrupt **together with REG** can link every ballot to a leaf index (not the vote choice) | delay revocation (liveness) |
| POL | malicious: may revoke arbitrary voters (accountable — every revocation is signed and public) | |
| Board | **all replicas corrupt for RLA safety** (auditor recomputes acceptance from the log); ≤ f corrupt for liveness and censorship-resistance | reorder within BFT rules, censor, equivocate |
| Trustees | < t corrupt for ballot secrecy | |
| Network | asynchronous with eventual delivery for liveness; adversarial scheduling | delay, drop, reorder, duplicate |

Out of scope: coercion resistance, receipt-freeness, cast-as-intended, network-level anonymity, client device compromise, enrolment identity fraud.

**New trust cost of H1 versus the baseline:** RA collusion (≥ t_R) + REG breaks *ballot-to-index unlinkability* for everyone. The baseline has no such party. This trade-off (escrow trust vs. witness churn) must be presented in the paper, not hidden.
