#!/usr/bin/env bash
# MerkleVote-RF: run every automated test and collect the results.
#   scripts/test_all.sh [--skip-bft] [--skip-deploy] [--voters 200]
# Needs: Node 20+, `npm ci` done (root and bft/), CometBFT binary (CMT_BIN) for the BFT scenarios, and for the
# deployment stages a built image + an initialised deployment directory (COMPOSE_DIR with docker-compose.yml and
# pilot-data/ from `docker compose up` once). The deployment stages RESET that election's chain and coordinator state
# (keys and validator identities are kept), so never point COMPOSE_DIR at a real election.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
OUT="${OUT:-$ROOT/results/test-run}"; COMPOSE_DIR="${COMPOSE_DIR:-$ROOT}"; PD="$COMPOSE_DIR/pilot-data"; VOTERS=200; SKIP_BFT=0; SKIP_DEPLOY=0
while [ $# -gt 0 ]; do case "$1" in --skip-bft) SKIP_BFT=1;; --skip-deploy) SKIP_DEPLOY=1;; --voters) VOTERS="$2"; shift;; esac; shift; done
mkdir -p "$OUT"; SUMMARY="$OUT/SUMMARY.tsv"; : > "$SUMMARY"
stage() { local name="$1"; shift; local t0=$(date +%s); echo "=== $name"; "$@" > "$OUT/$name.log" 2>&1; local rc=$?; local dt=$(( $(date +%s) - t0 ));
  printf '%s\t%s\t%ss\n' "$name" "$([ $rc -eq 0 ] && echo PASS || echo FAIL)" "$dt" | tee -a "$SUMMARY"; return 0; }

# ---------------------------------------------------------------- 1. unit, attack and circuit-binding tests
stage unit-tests npm test --silent

# ---------------------------------------------------------------- 2. CometBFT network scenarios S1-S10
if [ $SKIP_BFT -eq 0 ]; then
  for s in S1 S2 S3 S4 S5 S6 S7 S8 S9 S10; do
    pkill -x cometbft 2>/dev/null; stage "bft-$s" bash -c "node bft/experiments.js $s '$OUT/bft' && node scripts/check_bft.js '$OUT/bft/$s.json'"
  done
fi

# ---------------------------------------------------------------- 3. deployed docker-compose stack
# simulated voters all share one IP, so the per-IP API limit is raised for the deployment stages (default 120 / 10 s)
export RATE_LIMIT="${RATE_LIMIT:-1000000}"
dc() { (cd "$COMPOSE_DIR" && docker compose "$@"); }
reset_election() {
  dc down >/dev/null 2>&1
  for i in 0 1 2 3; do docker run --rm -v "$PD/nodes/node$i:/data/node" --entrypoint cometbft merklevote-rf:latest unsafe-reset-all --home /data/node >/dev/null 2>&1; done
  rm -rf "$PD/coordinator"; dc up -d --no-build >/dev/null 2>&1
  for k in $(seq 1 60); do dc logs coordinator 2>/dev/null | grep -q 'chain resync: {"ok":true' && return 0; sleep 2; done; echo "stack did not come up" >&2; return 1
}
PW() { cat "$PD/secrets/ADMIN_PASSWORD.txt"; }
E2E() { node deploy/test/e2e.js --url https://localhost:8443 --password "$(PW)" --keys "$PD/keys" --shared "$PD/shared"; }
LOAD() { node deploy/test/load.js --url https://localhost:8443 --password "$(PW)" --keys "$PD/keys" "$@"; }
if [ $SKIP_DEPLOY -eq 0 ]; then
  reset_election && stage deploy-e2e E2E
  reset_election && dc stop node3 >/dev/null 2>&1 && stage deploy-e2e-one-validator-down E2E
  reset_election && stage deploy-load-baseline LOAD --voters "$VOTERS" --concurrency 16 --label baseline --out "$OUT/load-baseline.json"
  reset_election && dc stop node3 >/dev/null 2>&1 && stage deploy-load-one-down LOAD --voters "$VOTERS" --concurrency 16 --label one-validator-down --out "$OUT/load-one-down.json"
  reset_election && stage deploy-load-crash LOAD --voters "$(( VOTERS / 2 ))" --concurrency 16 --label crash-restart --out "$OUT/load-crash.json" \
      --during-votes "cd '$COMPOSE_DIR' && docker compose kill node1 && sleep 15 && docker compose start node1"
  # restart of the whole stack mid-election, then audit: covered by a dedicated check
  reset_election && stage deploy-restart-recovery bash -c "
    node deploy/test/load.js --url https://localhost:8443 --password '$(PW)' --keys '$PD/keys' --voters 20 --concurrency 8 --label restart-pre --out '$OUT/load-restart.json' &&
    cd '$COMPOSE_DIR' && docker compose restart >/dev/null 2>&1 && sleep 25 && cd '$ROOT' &&
    node deploy/audit-cli.js --url https://localhost:8443 --trust '$PD/shared/trust.json' --insecure | tee /dev/stderr | grep -q 'AUDIT PASSED'"
  dc down >/dev/null 2>&1
fi
echo; echo "== summary ($SUMMARY)"; cat "$SUMMARY"; ! grep -q FAIL "$SUMMARY"
