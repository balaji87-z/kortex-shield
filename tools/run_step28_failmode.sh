#!/bin/bash
# Step-28 T3 (A7): kill the inspecting processes and see whether the engine
# does what KORTEX_FAIL_MODE says. Engine in worker mode, blocking, PL1.
# 40 body-bearing requests (20 attacks the engine blocks, 20 benign requests
# it passes, interleaved; tools/step28_failmode_table.py select). After the
# tenth request every worker process is killed with SIGKILL (no test hook).
# Once with fail mode closed, once with open. Then the engine process itself
# is killed and one request is sent.
# Durable files: docs/logs/runs/s28-failmode/<mode>/ (rule 42; ids only).
# Usage: [STUB_PORT=13004] run_step28_failmode.sh
set -u
cd "$(dirname "$0")/.."
. tools/step22_lib.sh
LOG=docs/logs/step28-failmode.txt; DUR=docs/logs/runs/s28-failmode; mkdir -p out $DUR; : > $LOG
echo "# Step-28 A7: worker processes killed with SIGKILL after the tenth of 40 requests; fail mode closed, then open; then the engine process killed" | tee -a $LOG
echo "== $(date -u +%FT%TZ), $(sw_vers -productName) $(sw_vers -productVersion) $(uname -srm), $(go version), $($PY --version), load at start: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
echo "== git $(git rev-parse HEAD), tracked paths changed under engine/: $(git status --porcelain engine | wc -l | tr -d ' ')" | tee -a $LOG
if curl -s -o /dev/null --max-time 2 http://127.0.0.1:$STUB_PORT/; then echo "port $STUB_PORT already answers" | tee -a $LOG; exit 1; fi
build_engine $LOG || exit 1
start_stub || exit 1
M1=out/s28-failmode-part1.jsonl; M2=out/s28-failmode-part2.jsonl
echo "== requests: $($PY tools/step28_failmode_table.py select $M1 $M2)" | tee -a $LOG
run_part() { # <name> <manifest> <out>
  rm -rf $3
  $PY -m kortex_eval.runner --manifest $2 --base-url $BASE:8098 --out $3 --timeout 15 --workers 1 \
    --block-status 403 --block-marker 'kortex-decision=block' --default-user-agent "$UA" \
    --label engine=kortex --label mode=worker --label paranoia=1 --label step28=failmode 2>&1 | sed "s|^|== $1 runner: |" | tee -a $LOG
}
for FM in closed open; do
  echo | tee -a $LOG
  echo "## fail mode $FM" | tee -a $LOG
  KORTEX_FAIL_MODE=$FM start_engine s28-failmode-$FM worker 8098 1 2000 out/s28-failmode-$FM.engine.log || { echo "engine did not start" | tee -a $LOG; continue; }
  config_proof "failmode-$FM" 8098 $LOG
  echo "== stats before: $(curl -s http://127.0.0.1:8098/__kortex/stats)" | tee -a $LOG
  run_part "$FM requests 1 to 10" $M1 out/s28-failmode-$FM-part1
  KIDS=$(pgrep -P $ENGINE_PID | tr '\n' ' ')
  kill -9 $KIDS
  echo "== $(date -u +%FT%TZ) kill -9 of the worker processes of engine $ENGINE_PID: $(echo $KIDS | wc -w | tr -d ' ') processes" | tee -a $LOG
  sleep 0.3
  echo "== stats after the kill, before the next request: $(curl -s http://127.0.0.1:8098/__kortex/stats)" | tee -a $LOG
  run_part "$FM requests 11 to 40" $M2 out/s28-failmode-$FM-part2
  sleep 1
  echo "== stats at the end: $(curl -s http://127.0.0.1:8098/__kortex/stats)" | tee -a $LOG
  echo "== per request (fail mode $FM):" | tee -a $LOG
  $PY tools/step28_failmode_table.py table $M1 out/s28-failmode-$FM-part1/responses.jsonl $M2 out/s28-failmode-$FM-part2/responses.jsonl "$ENGINE_EVENTS" | tee -a $LOG
  echo "== events of this engine by decision: $($PY -c "
import collections, json, sys
c = collections.Counter(json.loads(l)['decision'] for l in open(sys.argv[1]) if l.strip())
print(', '.join(f'{k} {v}' for k, v in sorted(c.items())))" "$ENGINE_EVENTS")" | tee -a $LOG
  echo "== failure events:" | tee -a $LOG
  grep -E '"decision":"(engine-failure|fail_open|worker-killed|timeout|overload)"' "$ENGINE_EVENTS" | cut -c1-300 | tee -a $LOG
  mkdir -p $DUR/$FM
  cp out/s28-failmode-$FM-part1/responses.jsonl $DUR/$FM/responses-1-10.jsonl; cp out/s28-failmode-$FM-part1/run.json $DUR/$FM/run-1-10.json
  cp out/s28-failmode-$FM-part2/responses.jsonl $DUR/$FM/responses-11-40.jsonl; cp out/s28-failmode-$FM-part2/run.json $DUR/$FM/run-11-40.json
  grep -v '"decision":"pass"' "$ENGINE_EVENTS" | $PY -c "
import json, sys
for l in sys.stdin:
    e = json.loads(l)
    e['reason'] = e['reason'][:120]
    print(json.dumps(e, sort_keys=True))" > $DUR/$FM/events-not-pass.jsonl
  if [ $FM = open ]; then
    echo | tee -a $LOG
    echo "## the engine process itself killed (kill -9 $ENGINE_PID and its workers)" | tee -a $LOG
    KIDS=$(pgrep -P $ENGINE_PID | tr '\n' ' ')
    kill -9 $ENGINE_PID $KIDS 2>/dev/null; wait $ENGINE_PID 2>/dev/null; ENGINE_PID=""
    sleep 0.5
    echo "== curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://localhost:8098/hello -> http_code $(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://localhost:8098/hello), curl exit status $?" | tee -a $LOG
    echo "== the backend directly, for comparison: http_code $(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:$STUB_PORT/hello)" | tee -a $LOG
  else
    stop_engine
  fi
done
stop_stub
echo "== load at end: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
echo S28-FAILMODE-DONE | tee -a $LOG
