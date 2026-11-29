#!/bin/bash
# Step-29: runs of attacks-xmlattr-v0 and benign-hard-xml-v0
# (docs/plan-step29-a3-a4.md, docs/baseline-config.md step 29). One engine
# process and one audit log per run (rule 13), runner --workers 1, requests
# to "localhost", effective config per run in the log (rule 29). Raw audit
# logs stay under out/; durable files per run under docs/logs/runs/ (rule 42).
#
# Usage: [STUB_PORT=13004] run_step29_xml.sh reach|datasets|quarantined
#   reach     BEFORE the freeze: every candidate once, engine in-process,
#             DetectionOnly, PL1, XML attribute inspection on
#   datasets  frozen manifests, blocking, PL1 and PL2, in-process and worker,
#             once per value of S29_XML_SWITCHES
#   quarantined  DIAGNOSTIC: the candidates the reach check quarantined,
#             in blocking mode at PL1
# Env:
#   S29_XML_SWITCHES  values of KORTEX_XML_ATTR_INSPECT to run, default
#                     "off on"; "default" leaves the variable unset
#   S29_XML_TAG       names the durable directory and the log
#                     (docs/logs/runs/s29-xml$TAG, docs/logs/step29-xml$TAG.txt)
set -u
cd "$(dirname "$0")/.."
. tools/step22_lib.sh
WHAT=${1:-}
DATASETS="attacks-xmlattr-v0 benign-hard-xml-v0"
TAG=${S29_XML_TAG:-}
head_lines() {
  echo "== $(date -u +%FT%TZ), $(sw_vers -productName) $(sw_vers -productVersion) $(uname -srm), $(go version), $($PY --version), load at start: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
  echo "== git $(git rev-parse HEAD), tracked paths changed under engine/: $(git status --porcelain engine | wc -l | tr -d ' ')" | tee -a $LOG
  echo "== coraza module of engine/: $(cd engine && go list -m github.com/corazawaf/coraza/v3)" | tee -a $LOG
}
set_switch() { # <off|on|default>
  if [ "$1" = default ]; then unset KORTEX_XML_ATTR_INSPECT; else export KORTEX_XML_ATTR_INSPECT=$1; fi
}
# one_run <name> <mode> <pl> <manifest> <outcome mode blocking|detection>
one_run() {
  local NAME=$1 MODE=$2 PL=$3 M=$4 OM=$5 PORT=8097 run=out/s29-xml-$1
  [ "$MODE" = worker ] && PORT=8098
  rm -rf $run
  start_engine s29-$NAME $MODE $PORT $PL 2000 out/s29-$NAME.engine.log || { echo "engine did not start for $NAME" | tee -a $LOG; return 1; }
  config_proof "$NAME" $PORT $LOG
  $PY -m kortex_eval.runner --manifest $M --base-url $BASE:$PORT --out $run --timeout 15 --workers 1 \
    --block-status 403 --block-marker 'kortex-decision=block' \
    --default-user-agent "$UA" --label engine=kortex --label mode=$MODE --label paranoia=$PL --label step29=$WHAT \
    > out/s29-$NAME.runner.log 2>&1 || echo "runner nonzero for $NAME (sample errors); continuing" >> $LOG
  echo "== $NAME stats after run: $(curl -s http://127.0.0.1:$PORT/__kortex/stats)" >> $LOG
  stop_engine
  echo "== $NAME kortex_eval.crs_audit and kortex_eval.outcome ($OM) output:" >> $LOG
  if [ "$OM" = blocking ]; then
    finish_run $run $DUR/$NAME $LOG
  else
    cp $ENGINE_AUDIT $run/engine-audit-full.log 2>/dev/null || : > $run/engine-audit-full.log
    $PY -m kortex_eval.crs_audit --logs $run/engine-audit-full.log --out $run/audit.jsonl >> $LOG 2>&1 \
      || echo "crs_audit exit $? for $run (rule 13)" | tee -a $LOG
    $PY -m kortex_eval.outcome --responses $run/responses.jsonl --audit $run/audit.jsonl \
      --out $run/outcomes.jsonl --engine-mode detection >> $LOG 2>&1
    mkdir -p $DUR/$NAME
    $PY tools/step22_body_index.py $run/engine-audit-full.log $DUR/$NAME/audit.index.jsonl >> $LOG 2>&1
    cp $run/responses.jsonl $run/outcomes.jsonl $run/run.json $DUR/$NAME/
  fi
  $PY tools/step23_events_index.py "$ENGINE_EVENTS" $DUR/$NAME/events.index.jsonl | sed "s|^|== $NAME events: |" | tee -a $LOG
}
free_stub_port() {
  if curl -s -o /dev/null --max-time 2 http://127.0.0.1:$STUB_PORT/; then
    echo "port $STUB_PORT already answers; set STUB_PORT to a free port" | tee -a $LOG; exit 1
  fi
}

case $WHAT in
reach)
  LOG=docs/logs/step29-xml-reach.txt; DUR=docs/logs/runs/s29-xml-reach; mkdir -p out $DUR; : > $LOG
  echo "# Step-29: reach check of the candidates of attacks-xmlattr-v0 and benign-hard-xml-v0 (before the freeze): engine in-process, DetectionOnly, PL1, KORTEX_XML_ATTR_INSPECT=on" | tee -a $LOG
  head_lines
  for DS in $DATASETS; do
    [ -f data/$DS/MANIFEST.sha256 ] && { echo "data/$DS is frozen already; the reach check runs before the freeze" | tee -a $LOG; exit 1; }
    echo "== candidates data/$DS/candidates.jsonl sha256 $(sha256_of data/$DS/candidates.jsonl), $(wc -l < data/$DS/candidates.jsonl | tr -d ' ') requests" | tee -a $LOG
  done
  free_stub_port
  build_engine $LOG || exit 1
  start_stub || exit 1
  set_switch on
  for DS in $DATASETS; do
    ENGINE_RULE_MODE=DetectionOnly one_run $DS-reach-detection-pl1 inprocess 1 data/$DS/candidates.jsonl detection
    $PY - $DUR/$DS-reach-detection-pl1 <<'PYEOF' | tee -a $LOG
import collections, json, sys
d = sys.argv[1]
rows = [json.loads(l) for l in open(f"{d}/outcomes.jsonl")]
out = collections.Counter(r["outcome"] for r in rows)
parse = sum(1 for r in rows if {"200002", "200003", "200007"} & set(r.get("rule_ids") or []))
st = collections.Counter(json.loads(l).get("status") for l in open(f"{d}/responses.jsonl"))
print(f"== reach outcomes: {dict(sorted(out.items()))}; with a body-parse rule (200002, 200003, 200007): {parse}; statuses {dict(sorted(st.items(), key=lambda kv: str(kv[0])))}")
PYEOF
  done
  stop_stub
  echo "S29-XML-REACH-DONE" | tee -a $LOG
  ;;
datasets)
  LOG=docs/logs/step29-xml$TAG.txt; DUR=docs/logs/runs/s29-xml$TAG; mkdir -p out $DUR; : > $LOG
  SWITCHES=${S29_XML_SWITCHES:-off on}
  echo "# Step-29: attacks-xmlattr-v0 and benign-hard-xml-v0 on the engine, blocking, PL1 and PL2, in-process and worker, KORTEX_XML_ATTR_INSPECT = $SWITCHES" | tee -a $LOG
  head_lines
  for DS in $DATASETS; do
    WANT=$(awk '{print $1}' data/$DS/MANIFEST.sha256); GOT=$(sha256_of data/$DS/manifest.jsonl)
    echo "== manifest data/$DS/manifest.jsonl sha256 $GOT (frozen: $WANT), $(wc -l < data/$DS/manifest.jsonl | tr -d ' ') requests" | tee -a $LOG
    [ "$GOT" = "$WANT" ] || { echo "MANIFEST HASH MISMATCH, stopping" | tee -a $LOG; exit 1; }
  done
  free_stub_port
  build_engine $LOG || exit 1
  start_stub || exit 1
  for SW in $SWITCHES; do
    set_switch $SW
    for PL in 1 2; do
      for DS in $DATASETS; do
        for MODE in inprocess worker; do
          one_run $DS-$MODE-pl$PL-xmlattr-$SW $MODE $PL data/$DS/manifest.jsonl blocking
        done
        echo "== diff $DS PL$PL xmlattr-$SW (a=inprocess b=worker):" | tee -a $LOG
        $PY tools/step21_engine_diff.py $DUR/$DS-inprocess-pl$PL-xmlattr-$SW $DUR/$DS-worker-pl$PL-xmlattr-$SW 2>&1 | tee -a $LOG
      done
    done
  done
  stop_stub
  echo "== load at end: $(uptime | sed 's/.*load/load/')" | tee -a $LOG
  echo "S29-XML-DATASETS-DONE" | tee -a $LOG
  ;;
quarantined)
  # DIAGNOSTIC (rule 34): what blocking mode answers to the candidates the
  # reach check quarantined. The manifest of the run is written under out/.
  LOG=docs/logs/step29-xml-quarantined-DIAGNOSTIC.txt; DUR=docs/logs/runs/s29-xml-quarantined-DIAGNOSTIC; mkdir -p out $DUR; : > $LOG
  echo "# Step-29 DIAGNOSTIC: the quarantined candidates of benign-hard-xml-v0 in blocking mode, PL1, in-process and worker, KORTEX_XML_ATTR_INSPECT=off" | tee -a $LOG
  head_lines
  DS=benign-hard-xml-v0
  $PY - data/$DS out/s29-xml-quarantined.manifest.jsonl <<'PYEOF' | tee -a $LOG
import json, sys
d, out = sys.argv[1], sys.argv[2]
ids = [json.loads(l)["id"] for l in open(f"{d}/quarantine.jsonl") if l.strip()]
rows = [l for l in open(f"{d}/candidates.jsonl") if l.strip() and json.loads(l)["id"] in ids]
open(out, "w").write("".join(rows))
print(f"== {len(rows)} quarantined candidates: {', '.join(ids)}")
PYEOF
  free_stub_port
  build_engine $LOG || exit 1
  start_stub || exit 1
  set_switch off
  for MODE in inprocess worker; do
    one_run $DS-quarantined-$MODE-pl1 $MODE 1 out/s29-xml-quarantined.manifest.jsonl blocking
    $PY - $DUR/$DS-quarantined-$MODE-pl1 <<'PYEOF' | tee -a $LOG
import json, sys
d = sys.argv[1]
resp = {json.loads(l)["id"]: json.loads(l) for l in open(f"{d}/responses.jsonl")}
for l in open(f"{d}/outcomes.jsonl"):
    r = json.loads(l)
    print(f"   {r['id']}: status {r['status']}, engine decision {resp[r['id']].get('engine_decision')}, outcome {r['outcome']}, rule ids {[x for x in r['rule_ids'] if x.startswith('2')]}")
PYEOF
  done
  stop_stub
  echo "S29-XML-QUARANTINED-DONE" | tee -a $LOG
  ;;
*) echo "usage: run_step29_xml.sh reach|datasets|quarantined"; exit 2 ;;
esac
