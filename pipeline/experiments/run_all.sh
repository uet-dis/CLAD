#!/bin/sh
# Matched runs: configurations interleaved (C1..C5) for 3 rounds.
cd "$(dirname "$0")"
for r in 1 2 3; do
  for c in C1 C2 C3 C4 C5; do
    echo "=== $c round $r $(date +%T)"
    python3 run_experiment.py "$c" "$r" || echo "FAILED $c $r"
    sleep 20
  done
done
echo "ALL DONE $(date +%T)"
