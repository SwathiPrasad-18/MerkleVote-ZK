# Security properties (DRAFT definitions — proofs not yet written)

Notation: `L = (e_1..e_n)` finalised EBL, `σ_p` state after p entries, `Valid(σ, e)` the public acceptance predicate, `Counted(L, pol)` the set of ballots the tally includes under historical policy `pol ∈ {RETAIN, EXCLUDE}`.

## RLA — Revocation-Linearizable Acceptance
A transcript `(L, certs, tally)` is *RLA-consistent* iff
1. every counted ballot `e_p` satisfies `Valid(σ_{p−1}, e_p)`; in particular its nullifier is not in `revoked(σ_{p−1})`;
2. under `EXCLUDE`, additionally its nullifier is not in `revoked(σ_n)`;
3. the tally decrypts exactly the homomorphic sum of `Counted(L, pol)`.

**Game G_RLA.** Challenger sets up honestly the IL, RA key, trustees. Adversary A controls all board replicas, the registrar's ordering and any number of voters, and may ask honest RA to process revocation requests. A outputs a transcript. A **wins** if the public auditor accepts and either (a) some counted ballot carries a nullifier that `revoked(σ_{p−1})` contains, or that belongs to a credential not issued in a certified checkpoint ≤ p, or (b) a revocation entry activates a nullifier other than the one escrowed for that index, or (c) a CRL entry before the close head has no matching `revoke` entry.
**Target theorem.** `Pr[A wins] ≤ Adv_sound(Groth16 elig) + Adv_sound(Groth16 reg) + Adv_sound(DLEQ) + Adv_cr(SHA-256) + Adv_cr(Poseidon) + Adv_euf(Ed25519)`. Status: **statement only**.

## WF — Witness-freeness
An honest voter registered in checkpoint h can produce an accepted ballot at any position p after h with the witness obtained at registration, regardless of revocations of *other* voters. (Holds by monotonicity of IL; to be proven together with soundness.)

## Backward and cross-election unlinkability
Revoking voter v in election E reveals `N_E(v)` only; for E' ≠ E, `N_{E'}(v)` remains pseudorandom (Poseidon as PRF on `s`, assumption to be stated). Non-revoked voters' escrows are IND-CPA under DDH on BabyJubJub (hashed ElGamal with Poseidon mask, ROM).

## Retained from the baseline
Ballot secrecy (< t trustees), ballot well-formedness, election-scoped uniqueness, tally correctness, log append-only consistency.

Proof status for all items: **not proven**. Symbolic/state-machine checks planned in TLA+ (ordering invariants only; they do not prove the cryptography).
