#!/bin/bash
# Step-29 A4: audit-record coverage of finished runs (tools/step29_audit_coverage.py).
# For every run directory under a durable directory it reads the run's
# responses.jsonl and the engine's events file and raw audit log, which the
# run scripts leave under out/ (gitignored; the audit log quotes requests).
#
# Usage: run_step29_coverage.sh <durable-dir>=<out-prefix> ...
#   e.g. docs/logs/runs/s29-own=out/s22-s29-
#   the events file of run <name> is <out-prefix><name>.events.jsonl, the
#   audit log <out-prefix><name>.audit.log
# Prints one line per run and a total; exit status 1 if any run fails a check.
set -u
cd "$(dirname "$0")/.."
PY=.venv/bin/python
runs=0; failed=0; missing=0
for pair in "$@"; do
  dur=${pair%%=*}; prefix=${pair#*=}
  echo "== $dur (events and audit logs: $prefix<run>.*)"
  for d in "$dur"/*/; do
    name=$(basename "$d")
    [ -f "$d/responses.jsonl" ] || [ -f "$d/responses.jsonl.gz" ] || continue
    ev=$prefix$name.events.jsonl
    if [ ! -f "$ev" ]; then echo "$name: NOT MEASURED (no events file $ev)"; missing=$((missing + 1)); continue; fi
    runs=$((runs + 1))
    $PY tools/step29_audit_coverage.py --responses "$d/responses.jsonl" --events "$ev" --audit-log "$prefix$name.audit.log" --name "$name" || failed=$((failed + 1))
  done
done
echo "== runs checked: $runs; runs with a failed check: $failed; runs not measured: $missing"
[ "$failed" -eq 0 ] && [ "$missing" -eq 0 ]
