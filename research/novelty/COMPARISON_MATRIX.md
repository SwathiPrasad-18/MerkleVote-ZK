# Comparison matrix (only cells backed by a read source; "?" = not verified)

| Dimension | MerkleVote-ZK (baseline) [F] | DAVINCI [P] | Semaphore V4 [F, contracts] | Emami et al. 2023 [A] | MerkleVote-RF target (H1) |
|---|---|---|---|---|---|
| Eligibility | Groth16 Poseidon-Merkle membership vs certified checkpoint | Merkle census (4 origins) or CSP ECDSA signature; checked by sequencer, proven in batch program | Groth16 Merkle membership in a group | zk-SNARK (ZoKrates), Ethereum | Membership in **monotone** issuance tree (any historical root) |
| Credential issuance | Registrar inserts voter-chosen commitment; identity-linked index | Organizer census / CSP | Admin adds commitment | ? | Same + escrow ciphertext of election nullifier (verifiable in SNARK) |
| Holder binding / transfer | Secret s; transferable | Address keys / signatures | Secret; transferable | ? | Transferable (out of scope; stated) |
| Revocation after issuance | Yes, leaf zeroed at next epoch | No removal for Merkle censuses; CSP credentials not revocable | Yes, `removeMember` | ? | Yes, publish escrowed nullifier token |
| Revocation privacy | Registrar sees index revoked | n/a | Admin removes known commitment | ? | Only the revoked voter's election nullifier becomes public |
| Recovery | No | ? | `updateMember` | ? | Out of scope v1 |
| Voting uniqueness | Election nullifier | One slot per voter (derived from address) | Nullifier per scope | ? | Election nullifier |
| Ballot updating | No | Last vote wins, overwrites obfuscated | n/a | ? | No (v1) |
| Ballot secrecy | Exp-ElGamal, t-of-n | Threshold ElGamal, sequencer re-encryption | n/a | ? | Exp-ElGamal, t-of-n |
| Revocation cutover | Strict: only newest K accepted; not audited (P1) | n/a (no removal) | Old root valid ≤ `merkleTreeDuration` after supersession | ? | **Exact log position** of token activation; audited |
| Stale witness effect on honest voters | Must re-prove after every epoch | Batches against old root rejected (origin 2) | Rejected after window | ? | **None** (membership tree is monotone) |
| Consensus / finality | Simulated in one process | Ethereum / OP-stack settlement; first valid transition wins | Ethereum | Ethereum | Real BFT (CometBFT planned) |
| Tally authorisation | Closed log + 2f+1 cert | Results proof / key warden decryption proofs | n/a | ? | Closed log + cert + audited revocation set |
| Public audit | Re-verify ballots; no ordering check | Replay blobs, verify ZK transition proofs | On-chain checks | ? | Re-verify + RLA check per log position |
| Offline voters | Rebuild path from public leaves or deltas | ? | Need current/recent root | ? | No revocation-related updates |
| Formal security | None | Informal analysis (stated) | ? | ? | RLA definition + proof; TLA+ ordering model |
| Reproducibility | Code local, not public | Open source | Open source | PoC on testnet | Scripts + raw data |
