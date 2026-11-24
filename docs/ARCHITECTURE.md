# Architecture

```
 registrar desk                      voter browser                         public
 ┌──────────────┐  tag, commitment  ┌───────────────────────┐            ┌───────────────┐
 │ R307 / sim   │──────────────────▶│ Registry (Poseidon    │            │ audit package │
 │ 1:N dedupe   │                   │ sparse tree + RFC6962 │ checkpoint │ scripts/audit │
 └──────────────┘                   │ registration log)     │───K,R,L───▶└───────────────┘
                                    │ 2-of-3 committee signs│     │
                                    └───────────────────────┘     ▼
   credential (s,r) ── never leaves browser ──▶ witness from public leaves + epoch deltas
   ballot = ElGamal vector + 0/1 proofs + sum=1 proof;  π = Groth16(K,E,N,B)
                                          │
                                          ▼
                    ┌─────── Board: n=3f+1 replicas (deterministic validation) ───────┐
                    │ checks K current, N unused, B=H(ballot), ballot proofs, π       │
                    │ RFC 6962 log, sign-once checkpoints, 2f+1 certificate on close  │
                    └───────────────────────────┬─────────────────────────────────────┘
                                                ▼  closed + certified log
                       trustees (t-of-n, dealer-free DKG): re-verify everything,
                       decrypt ONLY the homomorphic aggregate, once, with CP proofs
```

## The relation (circuits/mvzk.circom)
Public `(K, E, N, B)`; private `(s, r, R, L, ep, P, path)`.
1. `leaf = Poseidon(s, r)`; Merkle path of depth D to `R`.
2. `K = Poseidon(R, L, ep, Poseidon(E, P))` – the proof is tied to one **certified checkpoint** (active root `R`, registration-log root `L`, epoch `ep`, election parameter digest).
3. `N = Poseidon(7731, s, E)` – election-bound nullifier.
4. `B` is constrained (`B*B`) so the ballot digest is part of the statement and cannot be swapped after proving.

Constraints: 7,586 (depth 10) to 12,796 (depth 20), ≈ 521 per level.

## Revocation (epochs)
Revoking sets the leaf to 0. The registrar publishes a new checkpoint signed by the committee and a **delta** (the changed tree nodes). Voters hold their old path and apply the delta without hashing; at ≥1 % revocation almost every voter's path changes, so the delta (not the tree) is what scales (`bench/REPORT.md` §5). The board accepts only the newest `K` (freeze policy) and checks RFC 6962 consistency between registration-log roots, so the registrar cannot rewrite history.

## Verifiable tally
Ballots are 1-of-C encrypted with exponential ElGamal (ristretto255) under the DKG key. Each component carries a CDS OR-proof that it encrypts 0/1 and the sum carries a Chaum–Pedersen proof that it encrypts exactly 1. Trustees recompute the log root, verify the replica certificate, verify every ballot and eligibility proof, aggregate component-wise, and publish partial decryptions with DLEQ proofs. `Election.verifyPublic` repeats all of this from public data only.

## Modules
| Path | Role |
|---|---|
| `circuits/mvzk.circom`, `build/` | eligibility circuit; compiled wasm / zkeys / verification keys for depths 10, 14, 17, 20 |
| `src/crypto/{group,elgamal,dkg}.js` | ristretto255 helpers, ballots and proofs, DKG and threshold decryption |
| `src/merkle.js`, `src/checkpoint.js`, `src/registry.js` | Poseidon sparse tree, certified checkpoints, enrol / revoke / epoch |
| `src/log.js`, `src/board.js` | RFC 6962 log, replicated board, certificates, crash recovery by validated replay |
| `src/trustee.js`, `src/election.js` | finalization-bound decryption, orchestration, public verifier |
| `src/client.js`, `src/browser.js` | voter client (Node) and browser bundle (client-side proving) |
| `server/`, `public/` | HTTP API (event-sourced persistence), web UI |
| `hardware/` | R307 bridge (Python) and simulator, desk gateway |
| `bench/`, `tests/`, `scripts/` | metrics, tests, setup/audit/demo |

## HTTP API
Public: `GET /api/status|public|board|tally|audit|export`, `GET /api/board/inclusion/:i`, `POST /api/vote`.
Admin (header `X-Admin-Token`): `POST /api/admin/enroll|revoke|open|close|finalize`.
