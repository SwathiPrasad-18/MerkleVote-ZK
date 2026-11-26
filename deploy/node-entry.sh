#!/bin/bash
# One validator: the MerkleVote-RF ABCI application plus an unmodified CometBFT node. If either exits, the
# container exits and Docker restarts it; CometBFT then replays every stored block through full validation.
set -u
node /app/bft/app.js --abci 26658 --status 27000 --election /shared/public-election.json &
for i in $(seq 1 60); do node -e "require('net').connect(26658,'127.0.0.1').on('connect',()=>process.exit(0)).on('error',()=>process.exit(1))" && break; sleep 1; done
cometbft start --home /data/node &
wait -n
echo "[node] a process exited; stopping the container" >&2
kill $(jobs -p) 2>/dev/null; exit 1
