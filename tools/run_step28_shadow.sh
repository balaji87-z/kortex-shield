#!/bin/bash
# Step-28 T2 (A5): shadow mode against blocking mode, and the mode switch.
#  datasets  each of our five datasets twice on the same engine binary, once
#            in blocking mode (On) and once in shadow mode (DetectionOnly),
#            in-process and worker, PL1 and PL2; per sample id the would_block
#            events of the shadow run against the block events of the
#            blocking run (tools/step28_shadow_compare.py)
#  flip      one events file; the engine started in On, then DetectionOnly,
#            then On; 20 attack and 20 benign requests each time
# One engine process per run (rule 13), effective config per run (rule 29).
# Durable files: docs/logs/runs/s28-shadow/<run>/ (responses.jsonl, run.json,
# verdicts.jsonl: ids, statuses and rule ids only, rule 51).
# Usage: [STUB_PORT=13004] [SHADOW_STEP=29] run_step28_shadow.sh datasets|flip
set -u
cd "$(dirname "$0")/.."
. tools/step22_lib.sh
WHAT=${1:-}
# SHADOW_STEP names the step the dataset runs belong to (log and run-file
# paths), so a later step's re-run does not overwrite the step-28 recording.
SS=${SHADOW_STEP:-28}
head_lines() {
  echo "== $(date -u +%FT%TZ), $(sw_vers -productName) $(sw_vers -productVersion) $(uname -srm), $(go version), $($PY --version), load at start: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
  echo "== git $(git rev-parse HEAD), tracked paths changed under engine/: $(git status --porcelain engine | wc -l | tr -d ' ')" | tee -a $LOG
}
one_run() { # <name> <engine-mode inprocess|worker> <pl> <rule-mode On|DetectionOnly> <manifest> <port>
  local NAME=$1 MODE=$2 PL=$3 RM=$4 M=$5 PORT=$6 run=out/s$SS-shadow-$1
  rm -rf $run
  ENGINE_RULE_MODE=$RM start_engine s$SS-$NAME $MODE $PORT $PL 2000 out/s$SS-$NAME.engine.log || { echo "engine did not start for $NAME" | tee -a $LOG; return 1; }
  config_proof "$NAME" $PORT $LOG
  $PY -m kortex_eval.runner --manifest $M --base-url $BASE:$PORT --out $run --timeout 15 --workers 1 \
    --block-status 403 --block-marker 'kortex-decision=block' --default-user-agent "$UA" \
    --label engine=kortex --label mode=$MODE --label paranoia=$PL --label rule_engine=$RM --label step28=shadow 2>&1 | sed "s|^|== $NAME runner: |" | tee -a $LOG
  echo "== $NAME stats after run: $(curl -s http://127.0.0.1:$PORT/__kortex/stats)" >> $LOG
  stop_engine
  mkdir -p $DUR/$NAME
  cp $run/responses.jsonl $run/run.json $DUR/$NAME/
  $PY tools/step28_shadow_compare.py verdicts "$ENGINE_EVENTS" $DUR/$NAME/verdicts.jsonl | sed "s|^|== $NAME |" | tee -a $LOG
  echo "== $NAME events by decision: $($PY -c "
import collections, json, sys
c = collections.Counter(json.loads(l)['decision'] for l in open(sys.argv[1]) if l.strip())
print(', '.join(f'{k} {v}' for k, v in sorted(c.items())))" "$ENGINE_EVENTS"); mode event: $(grep -m1 '"decision":"mode"' "$ENGINE_EVENTS" | sed 's/.*"reason"://')" | tee -a $LOG
}
case "$WHAT" in
datasets)
  LOG=docs/logs/step$SS-shadow.txt; DUR=docs/logs/runs/s$SS-shadow; mkdir -p out $DUR; : > $LOG
  echo "# Step-$SS A5: shadow mode (DetectionOnly) against blocking mode (On) on the same engine, five datasets, in-process and worker, PL1 and PL2" | tee -a $LOG
  head_lines
  if curl -s -o /dev/null --max-time 2 http://127.0.0.1:$STUB_PORT/; then echo "port $STUB_PORT already answers" | tee -a $LOG; exit 1; fi
  build_engine $LOG || exit 1
  start_stub || exit 1
  HOLD=0; TOTAL=0
  for DS in attacks-v0 attacks-ct-v0 encoding-diff-v0 benign-browse-v1 benign-hard-v0; do
    M=data/$DS/manifest.jsonl
    echo "== manifest $M sha256 $(sha256_of $M) (frozen: $(awk '{print $1}' data/$DS/MANIFEST.sha256)), $(wc -l < $M | tr -d ' ') requests" | tee -a $LOG
    for PL in 1 2; do
      for MODE in inprocess worker; do
        PORT=8097; [ "$MODE" = worker ] && PORT=8098
        one_run $DS-$MODE-pl$PL-blocking $MODE $PL On $M $PORT
        one_run $DS-$MODE-pl$PL-shadow $MODE $PL DetectionOnly $M $PORT
        echo "== compare $DS $MODE PL$PL (blocking run against shadow run):" | tee -a $LOG
        echo "# $PY tools/step28_shadow_compare.py compare $DUR/$DS-$MODE-pl$PL-blocking $DUR/$DS-$MODE-pl$PL-shadow" | tee -a $LOG
        $PY tools/step28_shadow_compare.py compare $DUR/$DS-$MODE-pl$PL-blocking $DUR/$DS-$MODE-pl$PL-shadow 2>&1 | tee -a $LOG
        [ "${PIPESTATUS[0]}" = 0 ] && HOLD=$((HOLD + 1)); TOTAL=$((TOTAL + 1))
      done
    done
  done
  stop_stub
  echo "== A5 holds on $HOLD of $TOTAL pairs of runs" | tee -a $LOG
  echo "== load at end: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
  echo S$SS-SHADOW-DONE | tee -a $LOG
  ;;
flip)
  LOG=docs/logs/step28-mode-flip.txt; DUR=docs/logs/runs/s28-flip; mkdir -p out $DUR; : > $LOG
  echo "# Step-28 A5: the mode switch. One events file; the engine started in On, then DetectionOnly, then On; the same 40 requests each time" | tee -a $LOG
  head_lines
  if curl -s -o /dev/null --max-time 2 http://127.0.0.1:$STUB_PORT/; then echo "port $STUB_PORT already answers" | tee -a $LOG; exit 1; fi
  build_engine $LOG || exit 1
  start_stub || exit 1
  M=out/s28-flip-manifest.jsonl
  { head -20 data/attacks-v0/manifest.jsonl; head -20 data/benign-hard-v0/manifest.jsonl; } > $M
  echo "== requests: the first 20 of data/attacks-v0/manifest.jsonl and the first 20 of data/benign-hard-v0/manifest.jsonl ($(wc -l < $M | tr -d ' ') lines, sha256 $(sha256_of $M))" | tee -a $LOG
  EV=$PWD/out/s28-flip.events.jsonl; rm -f $EV
  N=0
  for RM in On DetectionOnly On; do
    N=$((N + 1)); NAME=flip-$N-$RM; run=out/s28-$NAME; rm -rf $run
    env KORTEX_BACKEND_URL=http://127.0.0.1:$STUB_PORT KORTEX_RULES_DIR=$PWD/engine/crs KORTEX_RULE_ENGINE=$RM \
      KORTEX_BLOCKING_PARANOIA=1 KORTEX_DETECTION_PARANOIA=1 KORTEX_LISTEN_ADDR=127.0.0.1:8097 \
      KORTEX_EVENTS_FILE=$EV KORTEX_AUDIT_LOG=$PWD/out/s28-flip.audit.log $ENGINE_BIN > out/s28-$NAME.engine.log 2>&1 &
    ENGINE_PID=$!
    for i in $(seq 1 120); do curl -s -o /dev/null --max-time 1 http://127.0.0.1:8097/ && break; sleep 0.5; done
    config_proof "$NAME" 8097 $LOG
    $PY -m kortex_eval.runner --manifest $M --base-url $BASE:8097 --out $run --timeout 15 --workers 1 \
      --block-status 403 --block-marker 'kortex-decision=block' --default-user-agent "$UA" \
      --label engine=kortex --label rule_engine=$RM --label step28=flip 2>&1 | sed "s|^|== $NAME runner: |" | tee -a $LOG
    echo "== $NAME statuses: $($PY -c "
import collections, json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
c = collections.Counter((r['id'].startswith('atk') or 'attack' in r['id'], r['status']) for r in rows)
print(dict(collections.Counter(r['status'] for r in rows)))" $run/responses.jsonl)" | tee -a $LOG
    stop_engine
    mkdir -p $DUR/$NAME; cp $run/responses.jsonl $run/run.json $DUR/$NAME/
  done
  stop_stub
  echo "== the events file after the three starts, by decision: $($PY -c "
import collections, json, sys
c = collections.Counter(json.loads(l)['decision'] for l in open(sys.argv[1]) if l.strip())
print(', '.join(f'{k} {v}' for k, v in sorted(c.items())))" $EV)" | tee -a $LOG
  echo "== its mode events:" | tee -a $LOG
  grep '"decision":"mode"' $EV | tee -a $LOG
  echo "== its first would_block event:" | tee -a $LOG
  grep -m1 '"decision":"would_block"' $EV | cut -c1-400 | tee -a $LOG
  $PY tools/step28_shadow_compare.py verdicts $EV $DUR/verdicts-all-three-starts.jsonl | tee -a $LOG
  echo "== load at end: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
  echo S28-FLIP-DONE | tee -a $LOG
  ;;
*) echo "usage: run_step28_shadow.sh datasets|flip"; exit 2 ;;
esac
