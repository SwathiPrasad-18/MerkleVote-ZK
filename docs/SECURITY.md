# Threat model, guarantees and honest limitations

## Roles
Registrar (enrols people, publishes registry epochs, a 2-of-3 signing committee), voters, bulletin-board replicas (n = 3f+1), trustees (t-of-n key shares), public auditors.

## Guarantees and the assumption each rests on
| Property | Holds if |
|---|---|
| **Eligibility** (only enrolled, non-revoked people vote) | Groth16 soundness + collision resistance of Poseidon; the proof is bound to a committee-certified checkpoint `K`. Stale checkpoints are rejected (freeze policy), so a revoked credential cannot vote after the next epoch. |
| **One person one vote** | Election-bound nullifier `N = H(7731, s, E)` is unique per credential and election; board enforces uniqueness. Enrolment dedupe relies on the biometric desk (or an equivalent identity check). |
| **Ballot secrecy** | Fewer than t trustees collude; DDH in ristretto255; the browser that holds the credential is not compromised. Eligibility proof reveals nothing about *which* credential (zero knowledge). |
| **Ballot well-formedness** | CDS 0/1 proofs + Chaum–Pedersen sum proof (one choice exactly). Rejected at the board and re-checked by trustees and auditors. |
| **Integrity of the log** | At most f of 3f+1 replicas Byzantine; each replica signs only a root consistent with what it signed before (sign-once rule). |
| **Verifiable tally** | Anyone with the audit package re-computes the aggregate, checks every ballot and eligibility proof and every trustee's Chaum–Pedersen partial-decryption proof (`scripts/audit.js`). |
| **Finalization-bound decryption** | Trustees release shares only for a closed log carrying a valid 2f+1 certificate, after re-verifying all entries, and at most once per election. |

## Known limitations (read before a real election)
1. **Trusted setup.** Groth16 needs a ceremony. `scripts/setup.js` generates *development* keys from a single local contribution. For a real election run a multi-party ceremony (several independent contributors); anyone knowing the toxic waste can forge eligibility proofs.
2. **Feldman DKG is not bias-resistant** (Gennaro et al. 1999): an adversarial dealer can bias the distribution of the joint public key. Secrecy is unaffected for threshold-bounded adversaries; upgrade path is Pedersen-DKG/GJKR. Dealers are disqualified for bad shares or missing proofs of knowledge (tested).
3. **Single-process demonstration of distributed roles.** Trustees, replicas and the committee run in one Node process (their keys are stored in `data/*/secrets.json`, mode 0600, for restart). Their *logic and message formats* are independent and tested against Byzantine behaviour, but production needs separate hosts/HSMs and authenticated transport (TLS, mutually authenticated replica channels). Replica "consensus" is a deterministic replicated state machine with a quorum-certificate on checkpoints, not a full PBFT view-change protocol.
4. **Registrar can enrol fake voters** (detectable via the public registration log, not preventable). **Coercion/vote-selling:** receipts contain no choice, but a coercer who watches the voter's screen/browser defeats secrecy; no re-voting/deniability mechanism is implemented.
5. **Client-side trust.** The browser bundle is served by the election server; a malicious server could ship altered JavaScript. Mitigation: publish the bundle hash, subresource-pin it, or ship a signed native client.
6. **Biometric hardware path is untested here** (no R307 in the build environment). The simulator and the JSON bridge protocol are tested; the pyfingerprint calls mirror the original repository's working calls.
7. **Metadata/timing/IP privacy** are out of scope: the server sees the voter's IP and submission time. Use a mixnet/Tor or an anonymous-submission relay if this matters.
8. **Plain HTTP on localhost by default.** Put it behind TLS for any network use.
9. **Small-range discrete log:** tallies are recovered by exhaustive search up to `maxVoters` per candidate (default 100,000), which is fast but linear.
10. **Circuit and crypto code have not been independently audited.**
