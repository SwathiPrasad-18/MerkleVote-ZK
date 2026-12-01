# Prior-Art Report — MerkleVote-RF (session 2, 2026-11-24)

Evidence levels used below: **[F]** full specification/code read; **[P]** substantial part of full text read; **[A]** abstract/landing page only; **[M]** from memory — must be re-verified before citing.

## 1. What was read
| Source | Level | Relevance |
|---|---|---|
| DAVINCI specification (spec.davinci.vote, sections Census, Smart contracts, Circuits, Security analysis) and ePrint 2026/2282 | [P] (first 200k of 250k chars) | Closest full voting system with ZK eligibility, ordered settlement, threshold ElGamal |
| Semaphore V4 `Semaphore.sol` (`verifyProof`, `merkleRootSupersededDates`, `merkleTreeDuration`, `removeMember`) | [F] for root logic | Deployed anonymous-membership protocol with removal and a stale-root window |
| MerkleVote-ZK (this baseline) | [F] | Baseline |
| Emami et al., JISA 2023 | [A] | Ethereum + off-chain zk-SNARK voting |
| FiltrumVote ePrint 2026/1435; DeVoS PoPETs 2024 | [A] | Deniable vote updating (different problem: coercion) |
| Flamini et al., ePrint 2026/1824 (WPES 2026); Seres, NIST WPEC 2026 talk; He et al., ePrint 2026/1283 | [A] | Accumulator revocation, delegated/outsourced witness updates |
| Nakanishi–Funabiki (ASIACRYPT 2005); Libert–Vergnaud (CANS 2009); Bringer–Patey (SECRYPT 2012); Verheul (ePrint 2016/217); epoch-based revocation (Radboud, journal version) | [A] | Verifier-local revocation (VLR) with backward unlinkability: per-period revocation tokens |
| S-Cred (Cheng et al., JISA 2024); PAPR (ePrint 2023/137); ZEBRA (ePrint 2022/1286); zk-creds (ePrint 2022/878); zk-promises (USENIX Sec 2025); Karantaidou et al. (CCS 2024) | [A] | Accountable/auditable revocation, SNARK credentials, decentralized blind issuance |

Not yet located: Spadafora thesis (2025), D-NTAT (TIFS 2026), BAAR (PLOS ONE 2026), UQ-Vote (IEEE Access 2026), Erdmanis (E-Vote-ID 2026), AnonCreds v2 revocation, VTI 0.2.0, Arcaunt full text, World ID 4.0 specification.

## 2. Answers to the seven gate questions

**Q1. Which ideas already exist?**
- Merkle-membership SNARK + scoped nullifier (Semaphore; many voting prototypes).
- Ordered settlement of census-root changes with ballots on one ledger: DAVINCI (organizer root replacement; batches against an older root are rejected; on-chain census checks the root was current within the process block range) [P]; Semaphore (old roots valid for `merkleTreeDuration` after being superseded) [F].
- Per-period revocation tokens with O(1) verifier checks and backward unlinkability: VLR-BU group signatures, Bringer–Patey 2012 [A].
- Threshold-escrowed identity/credential handles opened by a committee: PAPR, ZEBRA (threshold encryption for auditing) [A].
- Privacy-preserving delegated witness updates for accumulators: 2026 NIST talk, ePrint 2026/1283 [A].

**Q2. Which combinations already exist?**
ZK eligibility + nullifiers + threshold ElGamal + ordered public settlement (DAVINCI, Emami et al.). Anonymous membership + removal + time-windowed stale roots (Semaphore).

**Q3. Security properties not established by the inspected prior art**
1. **Mid-election revocation of anonymous voters with an exact, publicly auditable cutover.** DAVINCI's Merkle censuses have no removal mechanism, its on-chain census never evicts roots, and CSP credentials cannot be revoked [P]. Semaphore supports removal, but a removed member's proof against the superseded root is accepted until `merkleTreeDuration` elapses (default 1 hour) [F] — revocation is *not* linearizable with acceptance. MerkleVote-ZK has a strict cutover but the public audit does not check it (probe P1).
2. **Revocation that never invalidates honest voters' witnesses** (offline voters need no updates) while staying exact. In all three systems the same Merkle root carries both membership and revocation, so freshness and liveness trade against each other.
3. No inspected voting system gives a formal definition of the ordering property; DAVINCI states its analysis is informal [P].

**Q4. Candidate contributions that are only incremental engineering**
- Adding a checkpoint-activation entry to the ballot log (the original RFB). Equivalent to what ledger-based systems get from total ordering.
- Replacing the simulated board with a real BFT library.
- Swapping Merkle for an accumulator backend without a new property.
- Pedersen/GJKR DKG, multi-party setup, UI.

**Q5. Candidate contributions that may be publishable** — see `NOVELTY_HYPOTHESES.md` (H1 is the recommended core).

**Q6 update (same session):** BLAC / PEREA / BLACR (Tsang, Au, Kapadia, Smith; TISSEC 2010/2011) [A] — TTP-free blacklisting of a *past session's* ticket by a service provider, linear or batch-amortised checks; different trigger (misbehaviour seen in a session, not identity-based authority revocation) but closely related and must be cited. MACI key change / deactivation (maci.pse.dev; aMACI) [A] — voter-initiated key replacement processed in reverse order against bribery; not authority revocation. Neither falsifies H1.

**Q6. Literature still to examine (blocking for H1):** VLR/blocklisting applied to e-voting; "blacklistable anonymous credentials" (BLAC/PEREA family) in voting; World ID 4.0 OPRF nullifiers (an OPRF-computed nullifier could in principle be recomputed for a revoked identity); Erdmanis 2026; UQ-Vote; DAVINCI's census section (outside the excerpt read); Semaphore-based voting deployments (e.g. MACI) and their removal semantics.

**Q7. Falsification evidence** — per hypothesis in `NOVELTY_HYPOTHESES.md`.

## 3. Decision
The original RFB, as stated in the brief, is **not** pursued as the main contribution: its core (ordering activation with ballots) is provided by any ledger. The recommended direction is **H1 — witness-free, revocation-linearizable acceptance via escrowed election-scoped nullifier revocation over a monotone eligibility tree**, with RFB retained as its ordering component. This is a *composition* of known techniques (VLR-BU tokens, SNARK verifiable encryption, threshold decryption, BFT logs); the claimed novelty is the property, the construction that achieves it for anonymous voting, its formal treatment, and the evaluation. Gate status: **conditional pass**, pending the Q6 searches.

## Session 9 update (2026-11-24) — remaining falsification searches
| Source | Found | What it does (level) | Effect on H1 |
|---|---|---|---|
| Erdmanis, E-Vote-ID 2026, LNCS pp. 18–34, doi 10.1007/978-3-032-39512-2_2 | yes (paper PDF on author site, not read) | deniable vote updating with eligibility verifiability (title/venue) | different problem (coercion) — not falsifying |
| Spadafora, PhD thesis, Trento 2025 (IRIS 11572/451451) | yes (abstract) | Vote App + Amun protocol (over-the-shoulder coercion) | not falsifying on abstract evidence |
| World ID 4.0 spec | yes (spec summary) | threshold OPRF nullifier over (blinded leafIndex, rpId, action); credential revocation listed as FUTURE work; colluding OPRF nodes "could compute any nullifier" | not falsifying; shows our RA trust exposure is already accepted in a deployed system → cite |
| UPPR, IEEE Blockchain 2025, ePrint 2025/1919 | yes (abstract) | per-credential VRF revocation tokens in Bloom-filter cascade on chain; holders stay offline; one ZK proof | **weakens novelty of "witness-free revocation" in general**; no ordering/voting semantics |
| Edalatnejad et al., USENIX Security 2026, ePrint 2026/1189 | yes (abstract) | real-time AC revocation, decentralized RAs, Private Record Certification (PIR+MPC), no per-revocation updates for all users | **weakens novelty in general**; no ordering/voting; full text MUST be read |
| ShadowPath, NDSS 2027, arXiv 2608.19937 | yes (partial) | holder-side status lookup in ZK over epoch roots; ordering of revocation vs presentation explicitly out of scope | not falsifying |
| UQ-Vote (IEEE Access 2026), D-NTAT (TIFS 2026), BAAR (PLOS ONE 2026) | **not found** under these names | — | cannot assess; ask the user for exact references |
| AnonCreds v1/v2 | yes (spec pages) | accumulator-based non-revocation proofs; holders fetch witnesses | supports the "witness churn" baseline |

**Revised novelty statement.** "Revocation without updates for all users" is NOT novel for anonymous credentials in general (UPPR, Edalatnejad et al.). The defensible contribution is voting-specific: (1) the revocation token is the election nullifier, enforced by the board's existing uniqueness check with no extra client proof, interaction or status download; (2) exact cutover at an ordered BFT log position with RLA defined and audited against a fully corrupt board; (3) historical semantics and censorship detection at close; (4) implementation and evaluation in a voting system. H1 stands in this narrowed form; it would be falsified if a voting system with nullifier-based revocation and ordered, audited activation is found, or if Edalatnejad et al.'s full text covers ordered uses.

### Edalatnejad et al., USENIX Security 2026 — full text read (2026-11-24, usenix.org PDF)
- **Parties and trust.** Issuer, clients, verifiers, and n RAs (evaluated with n = 2/4/8). Privacy holds unless all n RAs collude. Unforgeability is not guaranteed against actively malicious RAs.
- **Mechanism.** The client requests a new PRC token right before EACH presentation (6 rounds, < 400 ms). The token is a threshold signature on a commitment to (index, status bit) plus a timestamp. The verifier checks the timestamp against an application-specific window ("a few seconds").
- **What it lacks.** No exact cutover, no log ordering, and no treatment of uses made before revocation; a token stays valid until its window expires. No public log and no public auditability (the status DB is private). No voting, nullifiers, one-show or double-spend handling.
- **Effect on H1 (narrowed).** NOT falsified. It differs in three ways: interaction per use vs none; a time window vs an exact log position; private DB vs publicly audited acceptance.
- **Where it is stronger.** Its index privacy (all-n collusion) is stronger than ours (t_R RA + registrar). The paper must say so.
