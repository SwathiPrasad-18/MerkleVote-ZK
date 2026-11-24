# System model — MerkleVote-RF v0.1 (DRAFT, not reviewed)

## Parties
- **Voters** V. Hold a credential secret `s`, blinding `r`.
- **Registrar** REG. Checks identity, appends credential commitments to the issuance log. Knows `regNo ↔ leaf index`.
- **Revocation authorities** RA_1..RA_m, threshold `t_R`. Jointly hold `sk_RA` on BabyJubJub (`pk_RA = sk_RA·B8`).
- **Revocation policy signer** POL. Authorises revocation requests (may be REG; separated to allow audit of who revoked).
- **Board replicas** B_1..B_n, `n = 3f+1`, running an established BFT protocol (target: CometBFT). They order entries in the **Election Ballot Log (EBL)**.
- **Trustees** T_1..T_k, threshold `t`, ristretto255 key for ballots (existing code).
- **Auditors** — anyone with public data.

## Logs
- **Issuance Log (IL)**: append-only RFC 6962 log of `(index, c, Esc, π_reg)`; its Poseidon tree root `R_h` after h insertions. **Leaves are never modified** (monotone).
- **Credential Revocation Log (CRL)**: append-only RFC 6962 log of POL-signed revocation requests, maintained by RA (independent of the board).
- **EBL**: BFT-ordered log of entries `checkpoint | revoke | ballot | close`.

## Entry types in EBL
| type | content | validity (checked by every replica and by the auditor with the same pure function `Valid(σ, e)`) |
|---|---|---|
| `checkpoint` | certified issuance checkpoint `(E, h, R_h, IL root, IL size, P)` + REG signature | consistent extension of the previous checkpoint (RFC 6962 consistency) |
| `revoke` | `(E, index, N, CRL entry + inclusion proof, t_R decryption shares with DLEQ proofs)` | request signed by POL and included in CRL; shares verify against `Esc_index`; `N` recomputed; index not already revoked |
| `ballot` | `(E, K, N, B, π_elig, ballot)` | `K` opens to a checkpoint already in σ; `N ∉ used(σ)`; `N ∉ revoked(σ)`; ballot + eligibility proofs valid |
| `close` | `(E, CRL head)` | election open; every CRL entry up to that head has a `revoke` entry in σ (completeness) |

`σ_p` = state after the first p entries: certified roots, used nullifiers, revoked nullifiers, open/closed.
