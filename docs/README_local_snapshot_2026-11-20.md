# MerkleVote-ZK — anonymous, revocation-aware, verifiable e-voting

A working end-to-end rebuild of the original "BioVoteChain+" (Flask + R307 fingerprint) prototype. Same goal — one verified person, one vote — but the design now gives **ballot secrecy, revocation, a tamper-evident public log and a verifiable threshold tally**. See `docs/SECURITY_REVIEW.md` for what was wrong with the original and `bench/REPORT.md` for measured numbers.

## What is new (research contributions)
1. **Checkpoint-bound eligibility proof** – Groth16 proof of Poseidon-Merkle membership whose public input is the digest `K` of a *committee-certified registry checkpoint*, so each proof is tied to one epoch, one registration-log root and one election.
2. **Epoch-based revocation with public deltas** – revoked credentials stop working at the next epoch; voters refresh witnesses from a public delta instead of re-downloading the tree, and the board's *freeze policy* rejects stale checkpoints.
3. **Finalization-bound threshold tally** – trustees (dealer-free DKG) decrypt only the homomorphic aggregate of a closed log that carries a 2f+1 replica certificate, after re-verifying every ballot; once per election.
4. **Replicated RFC 6962 board** with sign-once checkpoints, equivocation resistance, crash recovery by validated replay, and a one-command public audit.
5. **Biometrics only at enrolment** (one-person-one-credential); voting is anonymous.

## Quick start
```bash
npm install
npm run setup          # compiles/keys for depth 10 if missing (pre-built keys are included)
npm run build:client   # bundles the browser prover into public/
npm test               # 3 crypto + 7 system/attack tests
npm run test:ui        # real Chromium end-to-end (needs: npm i playwright && npx playwright install chromium)
npm run demo           # headless run with timing
npm run bench          # all metrics -> bench/results.json + bench/REPORT.md
ADMIN_TOKEN=secret npm start      # http://127.0.0.1:8080
```
Open the page: **Registrar desk** (enrol people; simulated scanner takes any "finger id"), **Admin** → *Publish epoch / open voting*, **Vote** (proof is generated in the browser), **Admin** → *Close* → *Threshold tally*, **Results & audit**. Download the audit package and verify it with no server: `node scripts/audit.js mvzk-audit-package.json`.

Real fingerprint sensor: `pip install pyfingerprint`, then `node server/index.js --scanner r307 --scanner-port COM3` (or `/dev/ttyUSB0`). Check the sensor first: `python hardware/r307_bridge.py --port COM3 info`.

## Layout
See `docs/ARCHITECTURE.md`. Original files are kept in `legacy/` for reference only.

## Honest status
Tested here: all crypto, protocol, attacks, persistence/restart, server API and the browser flow. **Not tested here:** the physical R307 sensor (no hardware). Groth16 keys are single-contributor *development* keys — run a multi-party ceremony before real use. More in `docs/SECURITY.md`.
