#!/bin/bash
# Step-29 T8 DIAGNOSTIC (rule 34): what the engine does when it cannot write
# its events file. The events file is put in a directory without write
# permission; one forwarded, one blocked and one gate-refused request are
# sent (hand-written, local engine and stub only, rule 6). Reported: the
# answers, whether the events file exists, the engine's stderr lines about
# it, and the Coraza audit log, which is a different file.
# Usage: [STUB_PORT=13004] run_step29_unwritable_events.sh
set -u
cd "$(dirname "$0")/.."
. tools/step22_lib.sh
LOG=docs/logs/step29-unwritable-events-DIAGNOSTIC.txt
PORT=8097
mkdir -p out; : > $LOG
echo "# Step-29 DIAGNOSTIC: the engine with an events file it cannot write" | tee -a $LOG
echo "== $(date -u +%FT%TZ), $(sw_vers -productName) $(sw_vers -productVersion) $(uname -srm), $(go version)" | tee -a $LOG
echo "== git $(git rev-parse HEAD), tracked paths changed under engine/: $(git status --porcelain engine | wc -l | tr -d ' ')" | tee -a $LOG
if curl -s -o /dev/null --max-time 2 http://127.0.0.1:$STUB_PORT/; then echo "port $STUB_PORT already answers" | tee -a $LOG; exit 1; fi
build_engine $LOG || exit 1
start_stub || exit 1
RO=$PWD/out/s29-readonly-dir
chmod -R u+w $RO 2>/dev/null; rm -rf $RO; mkdir -p $RO; chmod 555 $RO
AUDIT=$PWD/out/s29-unwritable.audit.log; rm -f $AUDIT
env KORTEX_BACKEND_URL=http://127.0.0.1:$STUB_PORT KORTEX_RULES_DIR=$PWD/engine/crs KORTEX_RULE_ENGINE=On \
  KORTEX_BLOCKING_PARANOIA=1 KORTEX_DETECTION_PARANOIA=1 KORTEX_LISTEN_ADDR=127.0.0.1:$PORT \
  KORTEX_EVENTS_FILE=$RO/kortex-events.jsonl KORTEX_AUDIT_LOG=$AUDIT $ENGINE_BIN > out/s29-unwritable.engine.log 2>&1 &
ENGINE_PID=$!
for i in $(seq 1 120); do curl -s -o /dev/null --max-time 1 http://127.0.0.1:$PORT/ && break; sleep 0.5; done
echo "== events file: $RO/kortex-events.jsonl; directory mode: $(stat -f '%Sp' $RO)" | tee -a $LOG
req() { # <label> <curl args...>
  local label=$1; shift
  echo "== $label: status $(curl -s -o out/s29-unwritable.body -w '%{http_code}' --max-time 5 "$@"), body: $(head -c 60 out/s29-unwritable.body | tr -d '\n')" | tee -a $LOG
}
req "forwarded request" -H 'X-Kortex-Sample-Id: unw-pass' "http://localhost:$PORT/ok"
req "attack in the query" -H 'X-Kortex-Sample-Id: unw-block' "http://localhost:$PORT/s?q=%3Cscript%3Ealert(1)%3C/script%3E"
req "Transfer-Encoding with Content-Length" -H 'X-Kortex-Sample-Id: unw-framing' -H 'Transfer-Encoding: chunked' -H 'Content-Length: 5' --data-binary 'hello' "http://localhost:$PORT/form"
sleep 0.5
stop_engine
stop_stub
echo "== events file exists: $([ -e $RO/kortex-events.jsonl ] && echo yes || echo no)" | tee -a $LOG
echo "== engine stderr, lines about events: $(grep -c 'events open failed' out/s29-unwritable.engine.log); first: $(grep -m1 'events open failed' out/s29-unwritable.engine.log | sed "s|$PWD|<repo>|g")" | tee -a $LOG
echo "== Coraza audit log entries (another file, writable): $(grep -c '^{"transaction"' $AUDIT 2>/dev/null || echo 0)" | tee -a $LOG
chmod 755 $RO; rm -rf $RO
echo "S29-UNWRITABLE-DONE" | tee -a $LOG
