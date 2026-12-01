# Falsification criteria for MerkleVote-RF v0.1

The design is rejected or must be revised if any of the following is observed:
1. A ballot whose `N` was revoked at an earlier EBL position is counted while the auditor passes (any adversary, including a fully corrupt board).
2. An honest voter's ballot is rejected because of another voter's revocation.
3. A `revoke` entry yields an `N` different from the one escrowed at registration, and the auditor passes.
4. The REG circuit at depth-independent cost exceeds 10 s proving on the reference laptop, or ELIG v2 costs more than 1.5× the baseline circuit at the same depth.
5. Under < t_R corrupt RA, an adversary distinguishes escrows of two chosen nullifiers with non-negligible advantage (tested empirically only as a sanity check; the real argument is a proof).
6. A TLA+ model finds an execution where two honest replicas finalise different `Valid` outcomes for the same prefix.
7. A literature item from PRIOR_ART_REPORT §Q6 already implements escrowed scoped-nullifier revocation with ordered activation in voting.
