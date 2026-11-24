#!/bin/bash
# job MODE CORRUPT INVARIANT MAXLOG  (Voters = {v1, v2}, MaxCkpt = 3, W = 1) -> results/<...>.out + summary line
mkdir -p results
job() { MODE=$1; COR=$2; INV=$3; ML=$4; n="${MODE}_${COR}_${INV}_L${ML}"
  printf 'CONSTANTS Voters = {v1, v2}\n MaxCkpt = 3\n MaxLog = %s\n W = 1\n MODE = "%s"\n CORRUPT = %s\nCONSTANT v1 = v1\nCONSTANT v2 = v2\nINIT Init\nNEXT Next\nCONSTRAINT StateBound\nINVARIANT %s\n' "$ML" "$MODE" "$COR" "$INV" > cfg_$n.cfg
  t0=$(date +%s); java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC -workers auto -deadlock -config cfg_$n.cfg MVRF.tla > results/$n.out 2>&1
  v=$(grep -qE "Invariant .* is violated" results/$n.out && echo VIOLATED || (grep -q "No error has been found" results/$n.out && echo HOLDS || echo ERROR))
  echo "$MODE corrupt=$COR $INV MaxLog=$ML: $v | $(grep -oE '[0-9]+ distinct states found' results/$n.out | tail -1) | $(( $(date +%s)-t0 ))s" | tee -a results/SUMMARY.txt; }
# Full reproduction: ./run.sh
for M in B0 SEM ESC; do for I in HonestSafety WitnessFree; do job $M FALSE $I 8; done; done
for M in B0 SEM ESC; do job $M TRUE AuditSound 5; done
for I in NotRevThenBallot NotOldWitnessVote NotClosedWithRev; do job ESC FALSE $I 8; done
