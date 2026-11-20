# MerkleVote-ZK

**Anonymous, revocation-aware, verifiable electronic voting with a fingerprint-based one-person-one-credential enrolment desk.**

MerkleVote-ZK is a complete, working reference implementation of an e-voting system in which:

- only enrolled, non-revoked people can vote, and each person can vote once;
- nobody (not the server, not the administrators) can tell who voted for whom;
- the final count is decrypted by a threshold of trustees, only after the election is closed and certified;
- anyone can independently re-verify the whole election from public data.

It grew out of an earlier Flask + R307 fingerprint prototype ("BioVoteChain+"), which stored plaintext votes next to voter identities. That prototype is kept in [`legacy/`](legacy/) for reference, and its problems are documented in [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md).

> **Status: research prototype.** All cryptography and protocol logic is implemented and tested, but the system has **not** had an independent security audit, the proving keys are development keys, and the fingerprint-sensor path could not be tested without hardware. Read [Limitations](#limitations) before any real use.

---

## Table of contents

1. [How it works](#how-it-works)
2. [Features](#features)
3. [Quick start](#quick-start)
4. [Using the web app](#using-the-web-app)
5. [Fingerprint sensor (optional)](#fingerprint-sensor-optional)
6. [Public audit](#public-audit)
7. [HTTP API](#http-api)
8. [Project structure](#project-structure)
9. [Testing](#testing)
10. [Measured performance](#measured-performance)
11. [Security model and limitations](#security-model-and-limitations)
12. [What is and is not new](#what-is-and-is-not-new)
13. [Contributing, license, authors](#contributing-license-authors)

---

## How it works

```mermaid
flowchart LR
  subgraph Enrolment
    S[Fingerprint sensor<br/>one-person check] --> R[Registry<br/>Poseidon Merkle tree<br/>+ registration log]
    C[Signing committee<br/>2-of-3] -->|signs checkpoint K| R
  end
  V[Voter's browser<br/>credential never leaves] -->|encrypted ballot<br/>+ ZK eligibility proof| B
  R -->|certified checkpoint + public deltas| V
  subgraph Board[Bulletin board: 3f+1 replicas]
    B[Validate, deduplicate,<br/>append to RFC 6962 log]
  end
  B -->|closed log + 2f+1 certificate| T[Trustees t-of-n<br/>re-verify, then decrypt<br/>only the total]
  T --> A[Public audit<br/>anyone can re-check]
```

1. **Enrolment.** A person registers once at a desk. The fingerprint sensor is used *only here*, to refuse a second enrolment of the same finger. No fingerprint template leaves the sensor; the server keeps only a keyed hash of the sensor's slot number. The voter's browser creates a secret credential `(s, r)` and sends only its commitment `Poseidon(s, r)`, which becomes a leaf of a Merkle tree.
2. **Checkpoints.** Each epoch the registry publishes a *checkpoint* (active-credential root, registration-log root, epoch, election parameters). A 2-of-3 committee signs it. The board accepts proofs only for the newest checkpoint.
3. **Revocation.** Revoking sets a leaf to zero. The next epoch publishes a small public *delta* so honest voters can refresh their Merkle path without re-downloading the tree. Old proofs stop being accepted.
4. **Voting.** In the browser the voter builds an encrypted ballot (one ElGamal ciphertext per candidate, with zero-knowledge proofs that each is 0 or 1 and that exactly one is 1) and a Groth16 proof that "my credential is in the certified active set, and this is my election-specific nullifier". The proof reveals nothing about *which* credential.
5. **Board.** Every replica independently validates each ballot (current checkpoint, unused nullifier, ballot proofs, eligibility proof) and appends it to an RFC 6962 Merkle log. When the election closes, 2f+1 of the 3f+1 replicas sign the final log root.
6. **Tally.** Trustees (key generated without a trusted dealer) refuse to act until they hold a valid certificate for a closed log. They re-verify every entry, add the ciphertexts homomorphically, and only decrypt the *total*, once, with proofs of correct decryption.
7. **Audit.** Anyone can download the audit package and re-verify the certificate, every ballot and eligibility proof, and every trustee's decryption proof, with no secrets and no trust in the server.

---

## Features

| Area | What is implemented |
|---|---|
| Eligibility | Groth16 (BN254) zero-knowledge proof of Poseidon-Merkle membership, bound to a certified checkpoint; circuit in [`circuits/mvzk.circom`](circuits/mvzk.circom) (Circom 2.1.6), prebuilt keys for depths 10, 14, 17, 20 (up to 1,048,576 credentials) |
| One vote per person | Election-bound nullifier `N = Poseidon(7731, s, E)`, checked on every replica |
| Revocation | Epoch checkpoints, public deltas, freeze policy (stale checkpoints rejected), append-only registration log with consistency proofs |
| Ballots | Exponential ElGamal over ristretto255, 0/1 OR-proofs per candidate, "exactly one" sum proof, Fiat–Shamir bound to election and nullifier |
| Tally | Dealer-free (Feldman-VSS) key generation with proofs of knowledge, t-of-n threshold decryption with Chaum–Pedersen proofs, finalization-bound release |
| Bulletin board | n = 3f+1 replicas, RFC 6962 log, sign-once checkpoints, quorum certificates, crash recovery by validated replay |
| Client | Browser app that builds and proves **in the browser** (WASM); Node client for scripts and tests |
| Persistence | Event-sourced: every state change is appended to a log and replayed on restart |
| Biometrics | R307 sensor bridge (Python, `pyfingerprint`) and a deterministic simulator for development |
| Verification | Stand-alone public audit tool, 10 automated tests, browser end-to-end test, reproducible benchmark suite |

---

## Quick start

**Requirements:** Node.js 20 or newer. Python 3 with `pyfingerprint` is needed only for a real sensor.

```bash
git clone <your-repo-url> merklevote-zk
cd merklevote-zk
npm install
npm run build:client      # bundles the browser prover into public/
npm test                  # 10 tests (crypto, protocol, attacks, faults)
npm run demo              # headless end-to-end run with timings
ADMIN_TOKEN=change-me npm start
```

Open <http://127.0.0.1:8080>. If you do not set `ADMIN_TOKEN`, a random one is printed in the console.

Server options:

```bash
node server/index.js --port 8080 --data ./data/default \
  --name "Student Council Election" --candidates "Alice,Bob,Carol" \
  --depth 10 --trustees 5 --threshold 3 --faults 1 \
  --scanner sim            # or: --scanner r307 --scanner-port COM3
```

Prebuilt circuit artefacts for depths 10, 14, 17 and 20 are in [`build/`](build/). For another depth run `node scripts/setup.js <depth>`. **These proving keys are single-contributor development keys**; see [Limitations](#limitations).

---

## Using the web app

The page has four tabs. A complete election takes about five minutes:

1. **Registrar desk.** Enter the admin token, a registration number and a "finger id" (with the simulator any string works; with a sensor, the sensor is used). Your browser creates the credential and stores it locally. Enrolling the same finger twice is refused.
2. **Admin → Publish new epoch / open voting.** New enrolments and revocations take effect from the next epoch.
3. **Vote.** The page checks your credential against the certified checkpoint, you pick a candidate, and the proof is generated in your browser (about one second). You get a receipt with the log index and entry hash.
4. **Admin → Close election**, then **Threshold tally.**
5. **Results & audit.** See the counts, run the public audit, or download the audit package.

Note: the demo puts registrar and voter in one browser for convenience. In a real deployment they are different devices and people.

---

## Fingerprint sensor (optional)

```bash
pip install pyfingerprint
python hardware/r307_bridge.py --port COM3 info          # check wiring and sensor
node server/index.js --scanner r307 --scanner-port COM3
```

The sensor's on-chip 1:N search detects a duplicate finger at enrolment. Only the sensor slot number is passed on, and the server stores a keyed hash of it. Voting never touches biometrics.

**Not tested with real hardware in this repository's development environment.** The simulator and the JSON bridge protocol are tested; the `pyfingerprint` calls mirror those in the original prototype.

---

## Public audit

After the tally, download the audit package (**Results & audit → Download audit package**, or `GET /api/export`) and verify it with no server and no secrets:

```bash
node scripts/audit.js mvzk-audit-package.json
```

It re-checks the replica certificate, the log root, every ballot's well-formedness proof, every eligibility proof, every checkpoint signature, and every trustee's decryption proof, then recomputes the counts.

---

## HTTP API

Public:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/status` | phase, epoch, counts, configuration summary |
| GET | `/api/public` | config, latest checkpoint, public leaves, deltas |
| GET | `/api/board` | log size, root, certificates, entries |
| GET | `/api/board/inclusion/:i` | RFC 6962 inclusion proof for entry `i` |
| GET | `/api/tally` | counts, once decrypted |
| GET | `/api/audit` | run the public verifier on the server |
| GET | `/api/export` | full audit package |
| POST | `/api/vote` | submit a ballot message |

Admin (header `X-Admin-Token`): `POST /api/admin/enroll`, `/revoke`, `/open`, `/close`, `/finalize`.

---

## Project structure

```
circuits/mvzk.circom      eligibility circuit
build/                    compiled circuit, proving and verification keys (depths 10/14/17/20)
src/crypto/               ristretto255 helpers, ElGamal + proofs, DKG + threshold decryption
src/merkle.js             Poseidon sparse Merkle tree, checkpoint digest
src/checkpoint.js         certified-checkpoint verification (browser-safe)
src/registry.js           enrol / revoke / epochs / signed checkpoints
src/log.js                RFC 6962 log: inclusion and consistency proofs
src/board.js              replicated board, certificates, crash recovery
src/trustee.js            finalization-bound decryption, shared audit routine
src/election.js           orchestration and public verifier
src/client.js, browser.js voter client (Node) and browser bundle entry
server/                   HTTP server (node:http, no framework), event-sourced persistence
public/                   web UI
hardware/                 R307 bridge (Python), simulator, desk gateway
scripts/                  setup, build_client, demo, audit
tests/                    crypto + system/attack tests, browser end-to-end test
bench/                    benchmark suite and generated report
docs/                     ARCHITECTURE, SECURITY, SECURITY_REVIEW, METRICS
legacy/                   original Flask/R307 prototype (reference only)
```

---

## Testing

```bash
npm test          # 10 tests: ballot proofs, DKG, attacks, revocation, replica faults, trustees
npm run test:ui   # real Chromium: enrol, prove in browser, vote, tally, audit, restart recovery
npm run bench     # full metric suite -> bench/results.json and bench/REPORT.md
```

`npm run test:ui` needs Playwright: `npm i playwright && npx playwright install chromium`.

The tests cover, among others: double voting, a ballot swapped after proving, a forged proof, a ballot resubmitted under another election, a second enrolment of the same person, a proof made under a stale checkpoint after revocation, a revoked voter trying to prove, a crashed replica, a Byzantine replica signing a forged root, no quorum when more than f replicas are down, trustees refusing an open or altered log, threshold liveness, and detection of a corrupted partial decryption.

---

## Measured performance

Single 2-vCPU cloud machine, Node 22, single-threaded WASM prover, medians of repeated runs. Full tables are in [`docs/METRICS.md`](docs/METRICS.md) and are reproducible with `npm run bench`. Treat them as indicative: cloud timings varied by up to about 18% between sessions.

| Measurement | Result |
|---|---|
| Eligibility proof, depth 10 (1,024 credentials) | prove 771 ms, verify 16 ms |
| Eligibility proof, depth 20 (1,048,576 credentials) | prove 1,311 ms, verify 21 ms |
| Circuit size | 7,586 constraints (depth 10) to 12,796 (depth 20) |
| Proof size | about 720 bytes |
| Ballot, 3 candidates | create 29 ms, verify 42 ms, 1,486 bytes |
| Ballot, 50 candidates | create 434 ms, verify 511 ms, 21,978 bytes |
| Key generation, 5 parties, threshold 3 | 292 ms |
| Tally: aggregate 20,000 ballots | 303 ms (decryption with proofs about 4 ms per trustee) |
| Epoch delta, 2^20 credentials, 1% revoked | 3.0 MB, against a 67 MB tree |
| Board validation of one ballot (4 replicas) | about 243 ms |
| Public audit | about 54 ms per ballot |
| 30 voters, 3 revoked, full run | 27 accepted, 3 revoked blocked, tally correct, audit passed |

---

## Security model and limitations

Guarantees and the assumption behind each are in [`docs/SECURITY.md`](docs/SECURITY.md). In short:

- **Eligibility and one-vote** rely on Groth16 soundness and Poseidon collision resistance.
- **Ballot secrecy** needs fewer than *t* colluding trustees and an uncompromised voter device.
- **Log integrity** needs at most *f* of 3f+1 Byzantine replicas.

**Limitations you must read before any real use:**

1. **Trusted setup.** The proving keys come from a single local contribution. Anyone who knew its secret could forge eligibility proofs. A real election needs a multi-party ceremony.
2. **Key generation is Feldman-VSS**, which is not bias-resistant (Gennaro et al., 1999). It does not break ballot secrecy against a threshold-bounded adversary, but a dishonest participant can bias the key's distribution. A Pedersen/GJKR upgrade is future work.
3. **Roles run in one process.** Trustees, replicas and the committee share a Node process and keep keys in `data/*/secrets.json`. Their logic and messages are separate and tested against Byzantine behaviour, but production needs separate hosts or HSMs and authenticated transport (TLS). Board "consensus" is a deterministic replicated state machine with quorum certificates, not full PBFT with view changes.
4. **A malicious registrar can enrol fake voters.** This is detectable through the public registration log but not preventable. Coercion and vote-selling are out of scope.
5. **The browser bundle comes from the election server.** A malicious server could ship altered JavaScript. Publish and pin the bundle hash, or use a signed native client.
6. **Fingerprint hardware untested** in the development environment.
7. **Network metadata** (IP address, timing) is not hidden. Use an anonymity network if that matters.
8. **No independent audit** of the circuit or cryptographic code. Plain HTTP on localhost by default; use TLS for any network use.

**Please do not use this to run a binding election.**

---

## What is and is not new

Not new: Groth16, Poseidon Merkle membership proofs, nullifiers, ElGamal ballots, threshold decryption, Feldman key generation, RFC 6962 logs and Byzantine-quorum boards. There is a substantial literature on zk-SNARK and anonymous-credential voting (for example Semaphore- and MACI-style systems), and this project does not claim to be the first zero-knowledge voting system.

The contribution is a particular **composition**: eligibility proofs bound to committee-certified registry checkpoints, epoch revocation with public deltas and a freeze rule, and a tally that trustees release only for a closed, quorum-certified, re-verified log, all measured end to end. To our knowledge we are not aware of prior work combining exactly these, but this has not been established by an exhaustive survey.

---

## Contributing, license, authors

Issues and pull requests are welcome, especially: a bias-resistant key generation, a formal model of the protocol (ProVerif/Tamarin), a networked multi-host deployment, and an independent review of the circuit.

License: MIT (see `package.json`; add a `LICENSE` file at the repository root before publishing).

Authors: B. Swathi Prasad, S. Vijay Abraham and Shanthi Thangam M. (corresponding author).

A research manuscript describing the protocol and its evaluation is in preparation; a citation entry will be added when it is available.
