# Environment manifest (step 8)

All step-8 measurements ran in the Anthropic cloud workspace (not the user's PC):
- CPU: Intel Xeon @ 2.10 GHz, **2 vCPU**; Linux x86-64; Node v22.23.5; Python 3 + matplotlib 3.11.2 (figures only).
- snarkjs 0.7.6, circomlibjs 0.1.7, @noble/curves 1.9.2 (per `package-lock.json`). E1's raw `env.deps.snarkjs` field reads `null` because of how the version was looked up; the helper was fixed afterwards (`bench/rf/common.js`).
- circom 2.2.3 via circom2 0.2.23; CometBFT 0.38.17 (official release binary); protobuf definitions from CometBFT v0.38.17.
- Source: branch `research/merkelevote-rf`, parent commit `81d05a0` plus the step-8 scripts in the same commit as these results.
- Proving keys: development keys from local powers of tau (2^14, 2^15); not a trusted setup.
- Benchmarks ran sequentially (no concurrent CPU load during E1, E3 or E4). Each raw JSON file has its own `env` record (date, CPU, Node, command).
