#!/bin/bash
# Step-28 T4 (A6): request time through the engine against the no-WAF
# control. Client (kortex_eval.runner), engine and backend on this host.
# Backend: tools/latency-backend (Go net/http, reads the request and answers
# 200 at once; concurrent, so it is not the bottleneck at 8 requests at a
# time). The first attempt used tools/parsing-diff-gobackend, which waits
# 150 ms on every connection (docs/logs/step28-latency-attempt1.txt).
# Targets: control (the backend directly), inprocess and worker (engine,
# blocking, PL1), inprocess-pl2 (engine in-process, PL2). Datasets:
# benign-browse-v1 (774, natural benign) and attacks-v0 (1,054). Load: 1, 4
# and 8 requests at a time (LOADS; 4 is the engine's per-client limit for
# requests in inspection, 8 is above it). Five rounds; within a round the targets run one after
# another, in an order that rotates by one each round. The runner records
# every request's time and the load averages (rule 38).
# Durable files: docs/logs/runs/s28-latency/<run>/ (responses.jsonl, run.json).
# Usage: run_step28_latency.sh [ROUNDS]
set -u
cd "$(dirname "$0")/.."
. tools/step22_lib.sh
ROUNDS=${1:-5}
LOADS=${LOADS:-1 4 8}
BACKEND_PORT=13012
LOG=docs/logs/step28-latency.txt; DUR=docs/logs/runs/s28-latency; rm -rf $DUR out/s28-lat; mkdir -p out $DUR; : > $LOG
echo "# Step-28 A6: request time through the engine against the no-WAF control; $ROUNDS rounds; requests at a time: $LOADS" | tee -a $LOG
echo "== $(date -u +%FT%TZ), $(sw_vers -productName) $(sw_vers -productVersion) $(uname -srm), $(sysctl -n machdep.cpu.brand_string) $(sysctl -n hw.ncpu) cores, $(go version), $($PY --version), load at start: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
echo "== git $(git rev-parse HEAD), tracked paths changed under engine/: $(git status --porcelain engine | wc -l | tr -d ' ')" | tee -a $LOG
for P in $BACKEND_PORT 8097 8098 8099; do
  if curl -s -o /dev/null --max-time 1 http://127.0.0.1:$P/; then echo "port $P already answers" | tee -a $LOG; exit 1; fi
done
build_engine $LOG || exit 1
(cd tools/latency-backend && go build -buildvcs=false -o ../../out/latency-backend .) || { echo "GO BACKEND BUILD FAILED" | tee -a $LOG; exit 1; }
out/latency-backend $BACKEND_PORT > out/s28-latency-backend.log 2>&1 &
BACKEND_PID=$!
for i in $(seq 1 40); do curl -s -o /dev/null --max-time 1 http://127.0.0.1:$BACKEND_PORT/ && break; sleep 0.25; done
echo "== backend: out/latency-backend (tools/latency-backend) sha256 $(sha256_of out/latency-backend) on 127.0.0.1:$BACKEND_PORT" | tee -a $LOG
STUB_PORT=$BACKEND_PORT start_engine s28-lat-inprocess inprocess 8097 1 2000 out/s28-lat-inprocess.engine.log || exit 1
PID_IN=$ENGINE_PID; config_proof "inprocess" 8097 $LOG
STUB_PORT=$BACKEND_PORT start_engine s28-lat-worker worker 8098 1 2000 out/s28-lat-worker.engine.log || exit 1
PID_WK=$ENGINE_PID; config_proof "worker" 8098 $LOG
STUB_PORT=$BACKEND_PORT start_engine s28-lat-inprocess-pl2 inprocess 8099 2 2000 out/s28-lat-inprocess-pl2.engine.log || exit 1
PID_P2=$ENGINE_PID; config_proof "inprocess-pl2" 8099 $LOG
cleanup() { for p in $PID_IN $PID_WK $PID_P2; do kids=$(pgrep -P $p); kill $p 2>/dev/null; [ -n "$kids" ] && kill -9 $kids 2>/dev/null; done; kill $BACKEND_PID 2>/dev/null; }
trap cleanup EXIT
port_of() { case $1 in control) echo $BACKEND_PORT;; inprocess) echo 8097;; worker) echo 8098;; inprocess-pl2) echo 8099;; esac; }
TARGETS=(control inprocess worker inprocess-pl2)
# warm-up, not recorded: every target once
for T in "${TARGETS[@]}"; do
  $PY -m kortex_eval.runner --manifest data/benign-browse-v1/manifest.jsonl --base-url $BASE:$(port_of $T) --out out/s28-lat-warmup-$T \
    --timeout 15 --workers 1 --block-status 403 --block-marker 'kortex-decision=block' --default-user-agent "$UA" > /dev/null 2>&1
done
echo "== warm-up done (774 requests per target, not recorded); load: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
for R in $(seq 1 $ROUNDS); do
  for W in $LOADS; do
    for DS in benign-browse-v1 attacks-v0; do
      for I in 0 1 2 3; do
        T=${TARGETS[$(( (I + R - 1) % 4 ))]}
        NAME=$T-w$W-r$R-$DS; run=out/s28-lat/$NAME; rm -rf $run; mkdir -p out/s28-lat
        $PY -m kortex_eval.runner --manifest data/$DS/manifest.jsonl --base-url $BASE:$(port_of $T) --out $run \
          --timeout 15 --workers $W --block-status 403 --block-marker 'kortex-decision=block' --default-user-agent "$UA" \
          --label target=$T --label workers=$W --label round=$R --label step28=latency > out/s28-lat/$NAME.runner.txt 2>&1
        mkdir -p $DUR/$NAME; cp $run/responses.jsonl $run/run.json $DUR/$NAME/
        echo "== round $R, $W at a time, $DS, $T: $(tr -d '\n' < out/s28-lat/$NAME.runner.txt | cut -c1-160)" | tee -a $LOG
      done
    done
  done
done
for T in inprocess worker inprocess-pl2; do echo "== $T stats at end: $(curl -s http://127.0.0.1:$(port_of $T)/__kortex/stats)" | tee -a $LOG; done
cleanup; trap - EXIT
echo "== load at end: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
echo | tee -a $LOG
echo "# $PY tools/step28_latency_summary.py $DUR" | tee -a $LOG
$PY tools/step28_latency_summary.py $DUR | tee -a $LOG
echo S28-LATENCY-DONE | tee -a $LOG
