# RFB v0.1 — Revocation via escrowed election nullifiers with ordered activation (DRAFT)

Domain tags (field constants, to be fixed by hashing ASCII labels): `DOM_LEAF, DOM_NUL, DOM_ESC, DOM_CKPT, DOM_PARAM`.

## 1. Registration (voter ↔ registrar)
1. Voter samples `s, r ← F_p` and `ρ ← [1, ℓ)` (ℓ = BabyJubJub subgroup order).
2. `c = Poseidon(DOM_LEAF, s, r)`; `N = Poseidon(DOM_NUL, s, E)`.
3. `U = ρ·B8`; `Z = ρ·pk_RA`; `ct = N + Poseidon(DOM_ESC, Z.x, Z.y, E, c) mod p`; `Esc = (U, ct)`.
4. Voter proves with Groth16 circuit **REG** — public `(E, P, c, U, ct, pk_RA)`, private `(s, r, ρ)` — all of step 2–3, including `ρ < ℓ`.
5. Registrar checks identity, uniqueness of person (existing desk), `pk_RA` fixed in manifest `P`, verifies π_reg, appends `(index, c, Esc, π_reg)` to IL.
6. At checkpoint time REG publishes a signed checkpoint and the board orders it as a `checkpoint` entry.

## 2. Voting
Eligibility circuit **ELIG v2** — public `(K, E, N, B)`, private `(s, r, path, R_h, IL fields, P)`: leaf `c = Poseidon(DOM_LEAF, s, r)` under `R_h`; `K = Poseidon(DOM_CKPT, R_h, ILroot, h, Poseidon(DOM_PARAM, E, P))`; `N = Poseidon(DOM_NUL, s, E)`. `B` is bound as a public input (no dummy constraint; binding documented via non-zero IC).
The voter may use **any** certified checkpoint `K` already ordered in EBL. No witness refresh is required for revocation.

## 3. Revocation
1. POL signs `req = (E, index, reasonDigest, serial)`; RA appends it to CRL.
2. Each RA_i posts `D_i = sk_i·U_index` and a DLEQ proof that `log_{B8}(pk_i) = log_{U}(D_i)`.
3. Anyone combines t_R valid shares: `Z = Σ λ_i D_i`; `N = ct_index − Poseidon(DOM_ESC, Z.x, Z.y, E, c_index)`.
4. The `revoke` entry `(E, index, N, req, CRL inclusion proof, shares)` is submitted to the board; its EBL position is the **effective revocation point**.
Duplicate requests for the same index are rejected as `already_revoked`; conflicting values of `N` are impossible because `N` is a deterministic function of the verified escrow.

## 4. Ballot acceptance state machine (shared pure function)
```
Valid(σ, ballot):
  σ.open ∧ ballot.E = E
  ∧ ballot.K ∈ σ.certifiedK
  ∧ ballot.N ∉ σ.used ∧ ballot.N ∉ σ.revoked
  ∧ B = H(ballot ctx) ∧ VerifyBallot ∧ VerifyGroth16(ELIG, K, E, N, B)
Apply(σ, e): checkpoint → add K; revoke → add N to revoked; ballot → add N to used; close → open := false
```
Concurrency: a ballot and a revocation of the same `N` are resolved purely by EBL order. Under `RETAIN` a ballot ordered first is counted; under `EXCLUDE` it is dropped at tally time. No activation is "pending" at close: `close` is valid only if every CRL entry up to its stated head already has a `revoke` entry; otherwise replicas reject `close` until it does (bounded by a policy deadline after which the election closes with the missing requests listed as an audit failure).

## 5. Public audit
Replay `L` with `Valid/Apply`; check certificates, RFC 6962 consistency of checkpoints (fixes F-02), CRL completeness at `close`, all DLEQ shares, tally decryption proofs. Fail closed on any missing proof.

## 6. Open design questions
- Q1: Encrypting `N` as hashed ElGamal with a Poseidon mask needs a ROM-style argument; alternatives: in-circuit ElGamal on BabyJubJub of a 4-limb encoding of `N`.
- Q2: Should `index` be hidden in `revoke`? (It is revealed by which `Esc` is decrypted; hiding needs a shuffle of escrows.)
- Q3: Censorship of `revoke` by a corrupt board is detectable only at `close` (CRL completeness), not prevented.
- Q4: Compatibility with blind issuance (H4) — the escrow proof needs `c`, which the issuer then sees.
