# Baseline comparison (property and cost level)

| | B0 (MerkleVote-ZK baseline) | SEM (Semaphore-style window, W = 1) | ESC (MerkleVote-RF) | Evidence |
|---|---|---|---|---|
| Revoked voter accepted after revocation takes effect | never | yes, up to W epochs (honest board) | never | TLA+ HonestSafety; tests ESC-01/03 |
| Auditor detects corrupt-board violations | yes (after step 2 fixes) | no | yes | TLA+ AuditSound; RF-01, ESC-03 |
| Honest offline voter must refresh witness | after every epoch | after W epochs | never | TLA+ WitnessFree; E2 |
| Download after 10 missed epochs (depth 20, 1 %/epoch) | 32.7 MB | 32.7 MB | 0 B | E2 |
| Revocation becomes effective | at next epoch publication | after W more epochs | at its log position, about 2.9 s after submission (measured) | E4 |
| Eligibility proving (depth 20) | 1,304 ms | not implemented (would match B0) | 1,354 ms (CI-overlapping) | E1 |
| Extra one-time cost | – | – | registration proof 1.19 s; escrow 96 B | E1 |
| Extra per-revocation cost | tree update + delta publication | same | 339 ms validation per replica | E3 |
| Extra trust | – | – | RA threshold (≥ t_R RA + registrar can link ballots to leaf indices, not to choices) | THREAT_MODEL |

SEM is modelled in TLA+ and in E2, but not implemented in code. External systems (DAVINCI, Semaphore deployments) are compared only at the property level; no performance comparison with them is made, because their measurements would not be comparable.
