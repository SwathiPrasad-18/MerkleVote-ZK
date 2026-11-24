# MerkleVote-RF on a real CometBFT network

`bft/` runs the MerkleVote-RF ballot log on **unmodified CometBFT 0.38.17** validators. Each validator is a separate OS process with its own ABCI application process (`app.js`). The application runs the same state machine as the tests and the public auditor (`src/statemachine.js`).

- `abci.js`: minimal ABCI 2.0 socket server (protobuf definitions in `proto/`, from CometBFT v0.38.17 and cosmos/gogoproto v1.4.10).
- `app.js`: validator application. AppHash = RFC 6962 root of the accepted-entry log; invalid transactions stay in the block with code ≠ 0. In-memory state; after a restart CometBFT replays every block through full validation. `--byzantine accept-all` models a faulty application.
- `proxy.js`: per-link TCP proxy for faults (block / delay / reset). Lower-index nodes dial higher-index nodes through the link's proxy.
- `net.js`: creates n validators with a shared genesis, starts the proxies and processes, and provides an RPC client.
- `fixture.js`: escrow-mode election with pre-generated proofs.
- `lightclient.js`: voter-side receipt verification trusting only chain_id + genesis validators (header hash, Ed25519 CanonicalVote commit signatures, data_hash, last_results_hash). Used by S10.
- `experiments.js S1..S10`: scenarios (see `research/validation/DISTRIBUTED_TEST_REPORT.md`). `summarize.js` regenerates `results/bft/SUMMARY.md`.

Run (Linux, Node ≥ 20):
```
cd bft && npm ci && cd ..
curl -L -o cmt.tgz https://github.com/cometbft/cometbft/releases/download/v0.38.17/cometbft_0.38.17_linux_amd64.tar.gz && tar -xzf cmt.tgz cometbft
export CMT_BIN=$PWD/cometbft
node bft/experiments.js S1 results/bft      # one scenario; S1..S9
node bft/summarize.js
```
The networks are written to `/tmp/mvrf-S*` (validator keys live there; never commit them). Windows: run inside WSL2 or a Linux container.
