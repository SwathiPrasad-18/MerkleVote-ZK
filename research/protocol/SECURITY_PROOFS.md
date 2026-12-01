# MerkleVote-RF — game-based security proofs (v1, 2026-11-24)

**Status.** These are hand-written, pen-and-paper reductions, drafted with AI assistance. They are NOT machine-checked and have NOT been independently reviewed. A cryptographer must check them before the paper claims "proven secure". They supersede the "statement only" items in `SECURITY_PROPERTIES.md`.

Writing them found **three protocol gaps**, all now fixed and tested (§8):
- G1: tree root not checked against the issuance log;
- G2: REG proofs not publicly verifiable;
- G3: the RA acted as a decryption oracle.

## 1. Setting, notation and assumptions
**Notation.**
- `L = (e_1..e_n)` is the closed ballot log and `σ_p` the state after `p` entries (`src/statemachine.js`).
- `I = (r_0..r_{k−1})` is the published issuance log. Each record is `r_i = issue|i|c_i|U_i|ct_i|pd_i`.
- `Π_i` is the published REG proof, with `pd_i = SHA-256(canon(Π_i))`.
- `sk` is the RA secret, with `PK = sk·B8` and Feldman shares `sk_j`, `PK_j = sk_j·B8`.
- `Poseidon_D(·)` is Poseidon with domain tag `D`.
- The **escrowed nullifier of credential i** is `N_i := ct_i − Poseidon_ESC(sk·U_i, E, c_i) mod p`. It is a deterministic function of public data and `sk`.
- **Auditor** means `Election.verifyPublic`, which is the same check every trustee runs before releasing a decryption share. It does the following:
  - (i) checks the board certificate and the RFC 6962 root;
  - (ii) replays `Valid/Apply` over `L`;
  - (iii) runs the issuance audit on `I` (checks G1 and G2, `src/rf/issuance_audit.js`);
  - (iv) checks the tally decryption proofs.

**Assumptions.**
| | Assumption | Where it is used |
|---|---|---|
| A1 | Groth16 (ELIG, REG) is knowledge-sound in the algebraic group model (AGM) [Fuchsbauer–Kiltz–Loss, CRYPTO 2018] and weakly simulation-extractable (statement non-malleable, white-box extraction) in the AGM [Baghery–Kohlweiss–Siim–Volkhov, FC 2021], **for an honestly generated CRS** | L1, T3 |
| A2 | Poseidon is collision-resistant; for privacy, Poseidon_NUL, Poseidon_LEAF and Poseidon_ESC are modelled as independent random oracles (domain-separated tags) | L1, T3, T4 |
| A3 | SHA-256 is collision-resistant (RFC 6962 logs, proof digests, CRL root) | L1, L2, L3 |
| A4 | Ed25519 is EUF-CMA (POL, RA CRL heads; board certificates are not needed for safety) | L3 |
| A5 | The Chaum–Pedersen DLEQ proof (Fiat–Shamir, ROM) is sound and zero-knowledge | L2, T3 |
| A6 | CDH is hard in the prime-order BabyJubJub subgroup | T3 |
| A7 | RA key generation yields public shares on one degree-(t−1) polynomial with constant term `sk` (Feldman verification, `runRaDkg`). For T3: it is simulatable given `PK` | L2, T3 |

**Trust.**
- RLA (T1) holds when *all* board replicas, the registrar, the checkpoint committee, POL and any number of voters are corrupt, and at most `t−1` RA members are corrupt. Only item (c) of T1 needs that RA bound.
- Privacy (T3) needs at most `t−1` corrupt RA members, an honest CRS, and honest voters' devices.

## 2. Definitions
**Game G_RLA(A).**
1. The challenger runs setup (CRS, RA DKG, trustees). A receives every corrupt party's secrets.
2. A may create honest voters, register them, and obtain their ballots on chosen positions. A may ask the honest RA members to process a revocation request; they apply the §5 check, `RevocationAuthorities.checkTarget`.
3. A outputs `(L, cert, I, {Π_i}, tally)`.
4. A **wins** if the auditor accepts and one of the following holds:
   - (a) some counted ballot `e_p` has nullifier `N_i` for an index `i` revoked at some position `q < p`;
   - (a′) some counted ballot's nullifier equals no `N_i` of any credential activated in a checkpoint ordered before it ("unattributable ballot");
   - (b) some accepted revoke entry for index `i` adds a value other than `N_i` to `revoked`;
   - (c) some request in the honest RA members' CRL, up to the signed close head, has no revoke entry in `L`.

  (a) and (a′) together say that revocation is linearizable: the acceptance of every ballot is decided by the log prefix before it.

**WF (witness-freeness).** For an honest voter activated in checkpoint `h`, unrevoked and unused before position `p`, the ballot built from the witness obtained once at `h` satisfies `Valid(σ_{p−1}, ·)`. This holds whatever additions or revocations of *other* credentials happened in between.

**Game G_IDX (index-unlinkability of unrevoked voters).**
1. A corrupts the registrar, the board, POL and up to `t−1` RA members.
2. A chooses two honest, registered voters `v_0, v_1`. The challenger casts a ballot for `v_b` at a position A chooses; the other voter may also vote.
3. A may request revocations of any index except those of `v_0` and `v_1`.
4. A outputs `b′`. Its advantage is `|Pr[b′=b] − 1/2|`.
5. Vote choice is protected separately by the threshold ElGamal tally (unchanged from the baseline).

## 3. Lemmas
**L1 (attribution).** Suppose the auditor accepts. Then, except with probability `≤ Adv^ks_ELIG + Adv^ks_REG + Adv^cr_Poseidon`, every counted ballot `e_p` has `N_p = N_i` for some record `i` that is included in the issuance-log prefix of a checkpoint whose `K` is in `Kset(σ_{p−1})`.

*Proof.*
1. `Valid` accepted `e_p`, so its ELIG proof verifies for `(K, E, N_p, B)` with `K ∈ Kset`.
2. By A1, extract `(s, r, path, R, L_I, h, P)` such that `K = Poseidon_CKPT(R, L_I, h, Poseidon_PARAM(E, P))`, `path` opens `c = Poseidon_LEAF(s, r)` under `R`, and `N_p = Poseidon_NUL(s, E)`.
3. `K ∈ Kset` means that some checkpoint `cp` passed `verifyCheckpoint`, which recomputes `K_cp` from `(R_cp, L_cp, h_cp, E, P)`. So `(R, L_I, h, P) = (R_cp, …)`, or we have a Poseidon collision.
4. By Poseidon CR on the path, `c` is a non-zero leaf of the tree with root `R_cp`.
5. The issuance audit (G1) checked `R_cp = root(tree(c_0..c_{logSize−1}))`. Hence `c = c_i` for some record `i < logSize_cp`, or there is a collision.
6. G2 checked that `Π_i` verifies for `(E, c_i, U_i, ct_i, PK)`. By A1, extract `(s*, r*, ρ)` such that:
   - `c_i = Poseidon_LEAF(s*, r*)`;
   - `U_i = ρ·B8` with `ρ < 2^250 < ℓ` (`Num2Bits(250)`), and `U_i` is in the subgroup and non-identity (`checkEscrowPublic`);
   - `ct_i = Poseidon_NUL(s*, E) + Poseidon_ESC(ρ·PK, E, c_i)`.
7. Poseidon CR on `c_i` gives `s = s*`.
8. Since `sk·U_i = sk·ρ·B8 = ρ·PK`, we get `N_i = ct_i − Poseidon_ESC(sk·U_i, E, c_i) = Poseidon_NUL(s, E) = N_p`. ∎

*Extraction count.* There are polynomially many proofs, and A sees honest voters' proofs. A1's straight-line AGM extractor and weak simulation-extractability (a proof for a *new* statement still yields a witness) cover both. A replayed honest proof has the same `N` and is rejected as `duplicate_nullifier`.

**L2 (correct recovery).** Every accepted revoke entry for index `i` adds exactly `N_i` to `revoked`, except with probability `≤ Adv^cr_SHA256 + t·Adv^sound_DLEQ`.

*Proof.*
1. `Valid` checks inclusion of `issueRecord(i, c, U, ct, pd)` in the issuance log `Lhex` of an activated checkpoint. By SHA-256 CR, `(c, U, ct)` is the published record `i`.
2. It then recombines `t` distinct shares that pass `verifyDecShare` against `PK_j`.
3. By A5, each such share has `D_j = sk_j·U` except with probability `Adv^sound_DLEQ`.
4. By A7 and Lagrange interpolation at 0, `Σ λ_j D_j = sk·U` for any `t` distinct indices.
5. `recoverNullifier` is deterministic, so the value checked against the entry's `N` and inserted is `ct − Poseidon_ESC(sk·U, E, c) = N_i`. ∎

**L3 (CRL completeness at close).** Let at most `t−1` RA members be corrupt. Then, except with probability `≤ Adv^euf_Ed25519 + Adv^cr_SHA256`, every request in the honest members' CRL up to the signed close head appears, in serial order, as a revoke entry in `L`.

*Proof.*
1. The `close` entry is valid only if:
   - the head `(size, rootHex)` carries `t` valid RA signatures;
   - `size = |revReqs(σ)|`;
   - `rootHex = crlRoot(revReqs(σ))`.
2. Any `t` signers include an honest member. Honest members sign only the head of their own CRL, which is append-only and serial-checked (`ra.append`). So a forged head needs an Ed25519 forgery.
3. By SHA-256 CR, `revReqs(σ)` therefore equals the honest CRL prefix.
4. `revReqs` grows only through accepted revoke entries, so every request in the prefix has one.

*Assumption made explicit.* Honest members hold the same CRL. In the prototype they share one object; in a deployment this needs the CRL itself on an ordered log. ∎

## 4. Theorem 1 (RLA)
For every PPT A in G_RLA, `Pr[A wins] ≤ Adv^ks_ELIG + Adv^ks_REG + 2·Adv^cr_Poseidon + 2·Adv^cr_SHA256 + t·Adv^sound_DLEQ + Adv^euf_Ed25519`.

*Proof.*
- **(a′)** is L1.
- **(b)** is L2.
- **(c)** is L3.
- **(a):** suppose the counted ballot `e_p` has `N_p = N_i` and a revoke entry for `i` is at `q < p`. By L2, `N_i ∈ revoked(σ_q) ⊆ revoked(σ_{p−1})`, because `revoked` only grows in `Apply`. The auditor replays `Valid(σ_{p−1}, e_p)`, which returns `revoked_nullifier` and rejects. Contradiction.

The auditor's verdict depends only on `L` and `I`. Hence the bound holds even if every board replica is corrupt: replicas can reorder, censor and equivocate only within what the auditor accepts. (Liveness and censorship resistance need ≤ f faulty replicas and are evaluated in S1–S10, not proven.) ∎

*Not covered.*
- **Credential transfer.** A revoked voter may cast an unrevoked voter's ballot if given that voter's `s`. This attributes the ballot to the other credential; it is a stated non-goal.
- **EXCLUDE policy.** The implementation uses RETAIN: ballots ordered before the revoke entry stay counted (ESC-02).

## 5. The decryption-oracle issue and the RA check (G3)
Before the fix, `RevocationAuthorities.shares(index, U)` returned `sk_j·U` for any `U`. A corrupt registrar could then do the following:
1. Publish `U′ = U_victim + x·B8` under a fresh index.
2. Have POL revoke that index.
3. Combine the shares into `Z′ = sk·U′`.
4. Compute `Z_victim = Z′ − x·PK`, recover the victim's nullifier, and link the victim's ballot to the victim's index.

This attack needs no RA collusion. Now an honest member releases a share only if all of the following hold (`checkTarget`):
- a CRL request for the index exists;
- the issue record is included in a committee-certified issuance log;
- its published REG proof verifies (knowledge of `ρ` with `U = ρ·B8`);
- the index has not been decrypted before.

Test ESC-11 runs this exact attack, and the RA refuses.

## 6. Theorem 2 (WF)
WF holds with probability `1 − negl`, assuming perfect Groth16 completeness.

*Proof.*
1. In escrow mode, leaves are only ever set at issuance. `Registry.advanceEpoch` changes nothing on revocation; there are no `revoke|i` records. So the voter's path stays an opening of `c` under `R_h`.
2. `K_h` was added to `Kset` when checkpoint `h` was accepted. `Apply` never removes from `Kset`, so `K_h ∈ Kset(σ_{p−1})`.
3. `revoked(σ_{p−1})` contains only values `N_j` of revoked `j`, by L2. `N_j = N_i` would need `Poseidon_NUL(s_j, E) = Poseidon_NUL(s_i, E)` with independent uniform `s`, which has negligible probability.
4. `used(σ_{p−1})` does not contain `N_i` unless some accepted ballot carried `N_i`. By L1 that means someone holds `s_i`, contradicting the voter's honesty (except with negligible probability).
5. The remaining checks (`ballot_digest`, the CDS proofs, the ELIG proof) are complete.

Therefore `Valid` accepts. ∎

*Measured counterpart.* E2: 0 bytes of witness update in all 48 configurations; ESC-07.

## 7. Theorem 3 (index-unlinkability) and Theorem 4 (cross-election)
**T3.** In the AGM+ROM, `Adv^IDX(A) ≤ 2·(Adv^zk_Groth16 + Adv^wse_REG + q_RO·Adv^cdh + Adv^zk_DLEQ + negl)`.

*Hybrids.*
- **H0:** the real game.
- **H1:** simulate every honest ELIG and REG proof (A1 zero-knowledge), and every honest-member DLEQ proof (A5).
- **H2:** answer A's revocation queries without `sk`. For a target record `i′` (never `v_0` or `v_1`), the honest RA has verified `Π_{i′}`, so weak simulation-extractability yields `ρ′`. Then `Z′ = ρ′·PK`. The honest members' shares are set to `D_j` consistent with `Z′` and the `t−1` corrupt shares, using the A7 simulation, and their DLEQ proofs are simulated.
- **H3:** replace `Poseidon_ESC(sk·U_{v_b}, E, c_{v_b})` in `v_b`'s escrow with a random field element. A distinguisher must query the RO at `CDH(PK, U_{v_b})`. Embedding a CDH instance in `(PK, U_{v_b})` bounds this by `q_RO·Adv^cdh`. Now `ct_{v_b}` is independent of `N_{v_b}`.
- **H4:** replace `c_{v_b} = Poseidon_LEAF(s, r)` and `N_{v_b} = Poseidon_NUL(s, E)` with independent random values. Domain-separated ROs on fresh `s` make this indistinguishable.

In H4, the ballot of `v_b` carries a uniformly random `N` and a simulated proof, and nothing else depends on `b`. The same hybrids for `v_{1−b}` give the factor 2. ∎

*Leakage, by design.*
- Revoking voter `v` reveals `N_v`, and therefore whether `v` voted and which ballot ciphertext is `v`'s. The vote choice stays hidden under the threshold tally.
- `t` colluding RA members, together with the registrar (who knows regNo↔index), can link every ballot to a person. This is the main new trust cost versus the baseline (THREAT_MODEL).

**T4.** The nullifiers of `v` in elections `E ≠ E′` are independent random values in the ROM (`Poseidon_NUL(s, E)` on distinct inputs). Revoking `v` in `E` reveals nothing about `N_{E′}(v)`. ∎

## 8. Gaps found while writing the proofs (fixed in this session)
| Gap | Attack | Fix | Test |
|---|---|---|---|
| G1 | Corrupt registrar activates a leaf that is not in the issuance log (a phantom credential with an arbitrary escrow) | Issuance audit recomputes `R` from the log prefix of every activated checkpoint; auditor and trustees fail closed | ESC-09, ESC-10 |
| G2 | Corrupt registrar pairs a commitment with an escrow that does not encrypt its nullifier (unrevocable voter); the audit passed | Issue records commit to the REG proof digest; proofs are published; the auditor re-verifies all of them | ESC-08 |
| G3 | Revocation as a decryption oracle (§5) | RA `checkTarget` before any share | ESC-08, ESC-11 |

Cost of the fix:
- each issue record grows by 65 bytes;
- the auditor verifies one REG proof per registered voter (measured 50.6 ms per record in E3, n = 30; extrapolated ≈ 14 CPU-minutes for 16,384 voters), and these checks parallelize;
- the RA verifies one REG proof per revocation.

## 9. What these proofs do NOT establish
1. **Setup.** The CRS is a single-party development setup. A1 requires an honest (MPC) setup; with the current keys, soundness rests on trusting whoever ran the setup.
2. **Idealized models.** The proofs use the AGM and ROM idealizations, and Poseidon as an RO.
3. **DKG.** Feldman DKG simulatability (A7) is known to be delicate (Gennaro–Jarecki–Krawczyk–Rabin); a deployment should use a DKG with a simulation proof.
4. **Code vs model.** The link between the code and this model is by inspection and tests (ESC-01..11, RF-01..08, CS-01..03, TLA+), not by verified compilation.
5. **Circuits.** No formal under-constraint verification of the circuits has been done (CIRCUIT_AUDIT).
6. **Liveness.** Liveness and censorship resistance are not proven.
7. **Concrete bounds.** No concrete security bounds or parameter derivation are given.
8. **Review.** There has been no independent review.
