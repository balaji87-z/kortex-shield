# Step-28 report

Host and versions (rule 43: the host of steps 25 to 27, no image is new;
restated). macOS 27.0 (26A425), Darwin 27.0.0 arm64, Apple M6 12 cores;
go1.27.4 darwin/arm64; Python 3.15.2, pytest 9.2.0. Docker client 29.10.1,
server 29.5.2 linux/arm64 (colima), used only by the CRS-suite rerun
(go-ftw 2.1.0) and the Node backend of the parsing differential
(`node@sha256:fb4cd12c...09372293`, as in step 27). Engine: changed in this
step; the runs of T2 to T5 use the binary sha256 0ed01b59...4c793a75 built
from 94b4df5; coraza v3.8.1 with the step-23 patch, CRS 4.25.2. Rule 29:
every run log carries the effective configuration read from the running
engine; examples below. The host is shared: another user's jobs ran during
this step (1-minute load 2.0 to 5.9 in the run logs). Network: none.

The step-28 brief is the instructor's "do all 4"; this is the last of the
four steps: the operational bars A5 (shadow mode as a logged switch), A6
(added latency against a no-WAF control), A7 (behaviour when the engine
dies), and the cause and fix of the `TestT3dWorkerRecycleAfterN` cleanup
flake reported in step 25. Plan, design note and config notes written and
committed before code and runs: docs/plan-step28-operations.md (4a03c08);
its addendum was written after the runs and says what differed. Steps 25
to 27 were pushed before this step (origin/main 5f0ce2f).

- Summary: A5 passes as written (the mode is a start-up switch, every start logs it, and in shadow mode the logged verdict equals the block on 6,430 of 6,430 blocked requests), A7 holds when the inspecting part dies
  (closed: 503 with its own marker; open: forwarded and logged) and cannot hold when the whole engine process dies, A6 has its first baseline (about +0.4 to +0.9 ms at p50 and +1.0 to +2.6 ms at p99 in-process at PL1, on one shared host, no target yet).
  The T3d flake is fixed (a worker pool that was never closed); seven new tests; datasets, attacks-v1, the CRS suite and the parsing differential unchanged per sample.

- Task table:

| task | status | evidence |
|---|---|---|
| T0 plan, design note, config notes, before code and runs | done | docs/plan-step28-operations.md, docs/engine-design.md ("Step-28 additions"), docs/baseline-config.md (step 28); commit 4a03c08 |
| T1 the T3d flake: E67 failing first, fix, experiment | done: E67 fails 6 of 6 before and passes 11 of 11 after; the forced late worker gives "directory not empty" in 12 of 450 runs before the fix and 0 of 1,050 after; T3d 300 of 300 | engine/step28_test.go, engine/workerpool.go, docs/logs/step28-e67-failing.log, step28-e67-passing.log, step28-DIAGNOSTIC-t3d-before.log, step28-DIAGNOSTIC-t3d-after.log, step28-t1-go-test.log; commits 59fecd4, 93f8eb1 |
| T2 A5: E68, E69 failing first; mode flip; shadow runs; E73 (not in the plan) failing first | done: 20 of 20 pairs of runs hold; 3 mode events for 3 starts | docs/logs/step28-e68-e69-failing.log, step28-e68-e69-passing.log, step28-mode-flip.txt, step28-shadow-run1.txt, step28-e73-failing.log, step28-e73-passing.log, step28-shadow.txt, docs/logs/runs/s28-flip/, s28-shadow/; commits 4112455, 46794b5, 7928e84, 94b4df5, 24b975c |
| T3 A7: E70 to E72 failing first; kill runs | done for the inspecting part: 4 of 4 requests that met a dead worker answered as the fail mode says, in both modes; **whole engine process killed: connection refused, no setting applies** | docs/logs/step28-e70-e72-failing.log, step28-e70-e72-passing.log, step28-DIAGNOSTIC-a7-before.log, step28-DIAGNOSTIC-a7-after.log, step28-failmode.txt, step28-failmode-outcome.txt, docs/logs/runs/s28-failmode/; commits 88c3e0e, 61e65ad, b8874ba |
| T4 A6: latency against the no-WAF control | done as a baseline (no target, so no pass or fail): 120 runs, 5 rounds, 3 load levels; the first attempt was stopped (wrong backend) | tools/latency-backend/, tools/run_step28_latency.sh, tools/step28_latency_summary.py, docs/logs/step28-latency.txt, step28-latency-attempt1.txt, docs/logs/runs/s28-latency/; commit e257a8b |
| T5 everything measured before, on the step-28 engine | done: 0 status, worst-case-set and rule-id-set differences per sample on seven datasets and attacks-v1; 0 of 4,987 CRS tests differ; 0 of 158 parsing cases change | docs/logs/step28-own-datasets.txt, step28-own-vs-step27.txt, step28-parity.txt, step28-attacks-v1-engine.txt, step28-attacks-v1-vs-step27.txt, s28-ftw.txt, step28-ftw-vs-step27.txt, step28-parsing-diff.txt, step28-parsing-diff-vs-step27.txt; docs/logs/runs/s28-own/, s28-parity/, s28-attacks-v1/, s28-ftw/, s28-parsing-diff/ |
| T6 docs and report | done | docs/baseline-v2.3.md, docs/acceptance.md (A5, A6, A7, E67 to E73), docs/engine-evidence.md, docs/block-discriminator.md |
| Final suites | done: Go 87 PASS / 0 FAIL / 7 SKIP; Go with the fixture 92 PASS / 0 FAIL / 2 SKIP; pytest 284 passed, 4 skipped | docs/logs/step28-t6-go-test.log, step28-t6-go-test-with-fixture.log, step28-t6-pytest.log |

- Raw evidence:

## T1. The T3d flake

What was wrong, from reading the code (docs/engine-design.md, "Step-28
additions"): when a worker process is retired or killed, the pool starts
its replacement from a goroutine nobody waited for. `pool.close()` stopped
only the workers that were idle at that moment, and nothing ever called
it: not the tests, not `main`. A worker creates the audit log file when it
starts.

E67 (failing first, with a hook that holds the background spawn, so the
failure does not depend on timing, rule 48). Before the fix:

```
# step-28 T1: E67 before the fix, engine 4a03c08fc13ca3c9337cfd008750910d6cf8b0a7 plus the test file and the hook; 2026-11-28T18:07:20Z; go version go1.27.4 darwin/arm64
# cd engine && go test -run 'TestE67' -count=1 -v .
=== RUN   TestE67PoolCloseLeavesNoWorker
    step28_test.go:59: E67: workers.spawning on /__kortex/stats while the spawn is held: want 1, got 0 (present: false)
    step28_test.go:82: E67: 1 worker process(es) alive after the pool was closed: [32294]
    step28_test.go:91: E67: after the close want workers.spawning 0 and workers.pool 0, got map[busy:0 pool:3 recycled:1 spares:1]
--- FAIL: TestE67PoolCloseLeavesNoWorker (3.44s)
FAIL
FAIL	kortexshield/engine	3.762s
FAIL
# again, to show the failure is not luck (rule 48): go test -run 'TestE67' -count=5 -v . | grep -c
   2 --- FAIL: TestE67PoolCloseLeavesNoWorker (3.37s)
   2 --- FAIL: TestE67PoolCloseLeavesNoWorker (3.40s)
   1 --- FAIL: TestE67PoolCloseLeavesNoWorker (3.43s)
```

After the fix (the pool has a closed state; background spawns are counted
as `workers.spawning` on `/__kortex/stats`; `close` waits for them and
stops what they create; a worker returned after the close is stopped;
`main` closes the pool on SIGTERM and SIGINT; the test environment closes
it at cleanup):

```
# step-28 T1: E67 after the fix (working tree on 59fecd49b7051a5eacedca4341e13a460baebc4b); 2026-11-28T18:13:39Z; go version go1.27.4 darwin/arm64
# cd engine && go test -run 'TestE67' -count=1 -v .
=== RUN   TestE67PoolCloseLeavesNoWorker
--- PASS: TestE67PoolCloseLeavesNoWorker (3.44s)
PASS
ok  	kortexshield/engine	3.758s
# ten repeats of E67 and 300 of T3d: go test -run 'TestE67' -count=10 -v . ; go test -run 'TestT3dWorkerRecycleAfterN' -count=300 -timeout 900s -v .
  10 --- PASS:
T3d x300: PASS 300, FAIL 0, 'directory not empty' 0, late-worker lines 'no such file' 0
ok  	kortexshield/engine	69.084s
```

The experiment for the cause (DIAGNOSTIC; rule 44). The T3d scenario, with
the replacement worker held and then released a chosen time before the
test ends; the engine before the fix:

```
# step-28 T1 DIAGNOSTIC: the T3d scenario with the replacement worker released shortly before the test ends, BEFORE the fix (engine 4a03c08fc13ca3c9337cfd008750910d6cf8b0a7 plus the hook and the tests); 2026-11-28T18:08Z to 18:12Z; go version go1.27.4 darwin/a [...]
# cd engine && KORTEX_DIAG_T3D=1 KORTEX_DIAG_T3D_DELAY_US=<d> go test -run 'TestDiagT3dLateWorkerStart' -count=<n> -timeout 900s -v .
# columns: delay between the release of the held spawn and the end of the test; runs; runs that failed; TempDir cleanup errors 'directory not empty';
#          late workers that could not create the audit log (directory already gone); late workers whose rule load failed (audit log gone)
# first reading, release at cleanup time (no delay): 50 runs and 500 runs
delay_us=0(cleanup) runs=50 FAIL 0 dir-not-empty 0 touch-failed+load-failed lines 80
delay_us=0(cleanup) runs=500 FAIL 0 dir-not-empty 0 touch-failed 440 load-failed 440
delay_us=2000 runs=40 FAIL 0 dir-not-empty 0 touch-failed 40 load-failed 40
delay_us=3000 runs=150 FAIL 0 dir-not-empty 0 touch-failed 150 load-failed 150
delay_us=3500 runs=150 FAIL 2 dir-not-empty 2 touch-failed 141 load-failed 148
delay_us=4000 runs=150 FAIL 5 dir-not-empty 5 touch-failed 74 load-failed 145
delay_us=4500 runs=150 FAIL 5 dir-not-empty 5 touch-failed 91 load-failed 145
delay_us=5000 runs=40 FAIL 0 dir-not-empty 0 touch-failed 3 load-failed 40
delay_us=8000 runs=40 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 40
delay_us=12000 runs=40 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 40
delay_us=16000 runs=40 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 40
delay_us=20000 runs=40 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 40
# the failures, as go test prints them (delay 4000):
worker: rule load failed: invalid WAF config from audit log: open <tmp>/TestDiagT3dLateWorkerStart2314209774/001/audit.log: no such file or directory
    testing.go:1619: TempDir RemoveAll cleanup: unlinkat <tmp>/TestDiagT3dLateWorkerStart531764887/001: directory not empty
--- FAIL: TestDiagT3dLateWorkerStart (0.16s)
```

The same sweep on the fixed engine:

```
# step-28 T1 DIAGNOSTIC: the same sweep AFTER the fix (working tree on 59fecd49b7051a5eacedca4341e13a460baebc4b); 2026-11-28T18:15:35Z; go version go1.27.4 darwin/arm64
# cd engine && KORTEX_DIAG_T3D=1 KORTEX_DIAG_T3D_DELAY_US=<d> go test -run 'TestDiagT3dLateWorkerStart' -count=<n> -timeout 900s -v .
delay_us=0 runs=150 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 0
delay_us=3000 runs=150 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 0
delay_us=3500 runs=150 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 0
delay_us=4000 runs=150 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 0
delay_us=4500 runs=150 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 0
delay_us=5000 runs=150 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 0
delay_us=8000 runs=150 FAIL 0 dir-not-empty 0 touch-failed 0 load-failed 0
```

Counts: before the fix, 12 of 450 runs fail with "directory not empty"
when the worker is released 3.5 to 4.5 ms before the end; 0 of 40 at
2 ms, 0 of 150 at 3 ms, 0 of 200 from 5 to 20 ms, 0 of 550 when it is
released at cleanup time.
After the fix 0 of 1,050 at all seven delays (0 of 450 in the 3.5 to
4.5 ms window), and no late-worker line at all (before: one in every run).

- PROVEN (experiment: this sweep, before and after): a replacement worker
  that starts while Go removes the test's directory makes the cleanup fail
  with "directory not empty", and the fix removes that. The experiment
  discriminates: were the late worker not the cause, moving its start by
  a millisecond would not turn the error on and off, and stopping late
  workers would not take 12 of 450 to 0 of 450 in the same window.
- HYPOTHESIS: the failure step 25 saw in `TestT3dWorkerRecycleAfterN` (1
  of 200 runs) was this. For it: the same error text, the same scenario,
  and T3d passes 300 of 300 on the fixed engine. Against calling it
  proven: at 1 in 200, 300 clean runs happen by chance about one time in
  five, and the step-25 failure itself was not captured with the worker's
  start time.
- Also measured: the Go suite's log had 5 late-worker lines ("audit.log:
  no such file") in step 27 and has 0 after the fix
  (docs/logs/step28-t1-go-test.log: 81 PASS / 0 FAIL / 6 SKIP).

## T2. A5, shadow mode as a logged switch

A5: "Shadow mode that logs the verdict without enforcing it. Switching
modes needs no code change and is itself logged."

What existed: `KORTEX_RULE_ENGINE=DetectionOnly` forwarded everything and
wrote the matches to the audit log. What was missing: the engine's own
events file said `pass` for every request, and nothing recorded the mode
or a change of it.

E68 (one `mode` event per start, naming the previous mode) and E69 (one
`would_block` event per request that blocking mode would have refused),
before the changes:

```
# step-28 T2: E68, E69 before the changes, engine 93f8eb17ef95092bba26f0a5ce002e1abfaae85b plus the tests; 2026-11-28T18:22:05Z; go version go1.27.4 darwin/arm64
# cd engine && go test -run 'TestE68|TestE69' -count=1 -v .
=== RUN   TestE68ModeEventAtStart
=== RUN   TestE68ModeEventAtStart/start_1:_On
    step28_test.go:174: E68: want 1 mode event(s) in the events file after start 1, got 0
=== RUN   TestE68ModeEventAtStart/start_2:_DetectionOnly
    step28_test.go:174: E68: want 2 mode event(s) in the events file after start 2, got 0
=== RUN   TestE68ModeEventAtStart/start_3:_On
    step28_test.go:174: E68: want 3 mode event(s) in the events file after start 3, got 0
--- FAIL: TestE68ModeEventAtStart (0.08s)
    --- FAIL: TestE68ModeEventAtStart/start_1:_On (0.05s)
    --- FAIL: TestE68ModeEventAtStart/start_2:_DetectionOnly (0.01s)
    --- FAIL: TestE68ModeEventAtStart/start_3:_On (0.01s)
=== RUN   TestE69ShadowVerdictEvent
=== RUN   TestE69ShadowVerdictEvent/inprocess,_DetectionOnly
    step28_test.go:244: E69 e69-query: want exactly 1 would_block event, got 0
    step28_test.go:244: E69 e69-form: want exactly 1 would_block event, got 0
    step28_test.go:244: E69 e69-badjson: want exactly 1 would_block event, got 0
=== RUN   TestE69ShadowVerdictEvent/inprocess,_blocking
=== RUN   TestE69ShadowVerdictEvent/worker,_DetectionOnly
    step28_test.go:244: E69 e69-query: want exactly 1 would_block event, got 0
    step28_test.go:244: E69 e69-form: want exactly 1 would_block event, got 0
    step28_test.go:244: E69 e69-badjson: want exactly 1 would_block event, got 0
=== RUN   TestE69ShadowVerdictEvent/worker,_blocking
--- FAIL: TestE69ShadowVerdictEvent (0.36s)
    --- FAIL: TestE69ShadowVerdictEvent/inprocess,_DetectionOnly (0.02s)
    --- PASS: TestE69ShadowVerdictEvent/inprocess,_blocking (0.02s)
    --- FAIL: TestE69ShadowVerdictEvent/worker,_DetectionOnly (0.16s)
    --- PASS: TestE69ShadowVerdictEvent/worker,_blocking (0.16s)
FAIL
FAIL	kortexshield/engine	0.782s
FAIL
```

After:

```
# step-28 T2: E68, E69 after the changes (working tree on 4112455a3a8f14a081fc4de94e228d8e79b61e32); 2026-11-28T18:23:24Z; go version go1.27.4 darwin/arm64
# cd engine && go test -run 'TestE68|TestE69' -count=1 -v .
--- PASS: TestE68ModeEventAtStart (0.07s)
--- PASS: TestE69ShadowVerdictEvent (0.33s)
PASS
ok  	kortexshield/engine	0.962s
# ten repeats: go test -run 'TestE68|TestE69' -count=10 -v . (top-level result lines counted)
  20 --- PASS:
```

The switch (docs/logs/step28-mode-flip.txt; engine 61e65ad; one events
file, three starts, the same 40 requests each time, 20 from attacks-v0 and
20 from benign-hard-v0):

```
== flip-1-On statuses: {403: 18, 200: 22}
== flip-2-DetectionOnly statuses: {200: 40}
== flip-3-On statuses: {403: 18, 200: 22}
== the events file after the three starts, by decision: block 36, mode 3, pass 87, would_block 18
{"ts":"2026-11-28T18:29:51.447546Z","sample_id":"","decision":"mode","status":0,"elapsed_ms":0.005,"reason":"rule_engine=On blocking_paranoia=1 detection_paranoia=1 fail_mode=closed previous=none"}
{"ts":"2026-11-28T18:29:52.84621Z","sample_id":"","decision":"mode","status":0,"elapsed_ms":0.031,"reason":"rule_engine=DetectionOnly blocking_paranoia=1 detection_paranoia=1 fail_mode=closed previous=On"}
{"ts":"2026-11-28T18:29:54.672822Z","sample_id":"","decision":"mode","status":0,"elapsed_ms":0.041,"reason":"rule_engine=On blocking_paranoia=1 detection_paranoia=1 fail_mode=closed previous=DetectionOnly"}
```

Three starts, three `mode` events, each naming the mode before it; 18 of
40 blocked, then 0 blocked with 18 `would_block` events, then 18 blocked
again. Rule 29 for the middle start, from the same log:

```
== flip-2-DetectionOnly rule29 2026-11-28T18:29:53Z load: load averages: 2.43 3.21 3.82: {"backend_url":"http://127.0.0.1:13004","rule_engine":"DetectionOnly","blocking_paranoia":1,"detection_paranoia":1,"max_body_bytes":13107200,"max_inspected_bytes":131072,"engine_time_budget_ms":2000,"rules_dir":"/Users/ivan/work/kortex-shiel [...]
```

The first shadow run (engine 61e65ad, docs/logs/step28-shadow-run1.txt):
the `would_block` set equalled the blocked set and every status agreed,
but the rule-id list differed in 6,430 of 6,430 verdicts. In
`DetectionOnly` evaluation goes on after the rule that would refuse the
request, so the event had two ids more (949014 and 980014 at PL1: 3,058
verdicts; 949016 and 980016 at PL2: 3,372), and a whole phase more for a
body that does not parse. Its last comparison:

```
== compare benign-hard-v0 worker PL2 (blocking run against shadow run):
# .venv/bin/python tools/step28_shadow_compare.py compare docs/logs/runs/s28-shadow/benign-hard-v0-worker-pl2-blocking docs/logs/runs/s28-shadow/benign-hard-v0-worker-pl2-shadow
samples: 180 (blocking run 180, shadow run 180)
blocked in blocking mode: 78; would_block events in shadow mode: 78 samples
blocked but no would_block event: 0
would_block event but not blocked: 0
samples with more than one would_block event: 0
status of the verdict differs: 0
rule-id set of the verdict differs: 78
  hardben-0dbf16f8-login: only in the block event [], only in the would_block event ['949016', '980016']
  hardben-0dbf16f8-q: only in the block event [], only in the would_block event ['949016', '980016']
  [18 more ids of the same kind, then "... 58 more"]
shadow run: samples answered by a block: 0
shadow run: would_block samples not answered 200 by the backend: 0
other samples answered differently in the two runs: 0
A5 on this manifest: DOES NOT HOLD
== A5 holds on 0 of 20 pairs of runs
== load at end: load averages: 2.99 3.19 3.74
S28-SHADOW-DONE
```

Classified BUG (rule 39): the shadow verdict must be what blocking mode
would log. E73, failing first (the list is cut in the middle by the test):

```
# step-28 T2: E73 before the fix, engine 61e65ad8792669fe95d9fa7e4667280f86340227 plus the test; 2026-11-28T18:32:28Z; go version go1.27.4 darwin/arm64
# cd engine && go test -run 'TestE73' -count=1 -v .
=== RUN   TestE73ShadowVerdictListsTheRulesOfTheBlock
=== RUN   TestE73ShadowVerdictListsTheRulesOfTheBlock/inprocess_PL1
    step28_test.go:544: E73 e73-query: block event      "403 rules=900000,900001,900110,900990,900200,901111,[...],944014,949059,949159,949060,949160,949110"
                      would_block event "403 rules=900000,900001,900110,900990,900200,901111,[...],949159,949060,949160,949110,949014,980014"
    step28_test.go:544: E73 e73-form: block event      "403 rules=900000,900001,900110,900990,900200,900220,[...],944014,949059,949159,949060,949160,949110"
                      would_block event "403 rules=900000,900001,900110,900990,900200,900220,[...],949159,949060,949160,949110,949014,980014"
    step28_test.go:544: E73 e73-badjson: block event      "400 rules=900000,900001,900110,900990,900200,900220,[...],943013,944013,949052,949152,949013,980013"
                      would_block event "400 rules=900000,900001,900110,900990,900200,900220,[...],949059,949159,949060,949160,949014,980014"
--- FAIL: TestE73ShadowVerdictListsTheRulesOfTheBlock (0.65s)
    --- FAIL: TestE73ShadowVerdictListsTheRulesOfTheBlock/inprocess_PL1 (0.05s)
    --- FAIL: TestE73ShadowVerdictListsTheRulesOfTheBlock/inprocess_PL2 (0.03s)
    --- FAIL: TestE73ShadowVerdictListsTheRulesOfTheBlock/worker_PL1 (0.29s)
    --- FAIL: TestE73ShadowVerdictListsTheRulesOfTheBlock/worker_PL2 (0.28s)
FAIL
FAIL	kortexshield/engine	0.952s
FAIL
```

After the fix (the rule list of a `would_block` event ends at the rule
that would have refused the request):

```
# step-28 T2: E73 after the fix (working tree on 7928e8431c44b2a4597525b779f1ead0339e648c); 2026-11-28T18:32:59Z; go version go1.27.4 darwin/arm64
--- PASS: TestE68ModeEventAtStart (0.06s)
--- PASS: TestE69ShadowVerdictEvent (0.30s)
--- PASS: TestE73ShadowVerdictListsTheRulesOfTheBlock (0.65s)
PASS
ok  	kortexshield/engine	1.380s
```

The shadow runs on the fixed engine (94b4df5; docs/logs/step28-shadow.txt).
Five datasets, in-process and worker, PL1 and PL2; each once blocking and
once `DetectionOnly`, one after the other on the same binary; compared per
sample id:

| dataset | requests | PL | blocked in blocking mode (in-process / worker) | would_block events in shadow mode (in-process / worker) | differences (set, status, rule ids, not forwarded, other answers) |
|---|---|---|---|---|---|
| attacks-v0 | 1,054 | 1 | 954 / 954 | 954 / 954 | 0 |
| attacks-v0 | 1,054 | 2 | 1,024 / 1,024 | 1,024 / 1,024 | 0 |
| attacks-ct-v0 | 320 | 1 | 292 / 292 | 292 / 292 | 0 |
| attacks-ct-v0 | 320 | 2 | 313 / 313 | 313 / 313 | 0 |
| encoding-diff-v0 | 192 | 1 | 137 / 137 | 137 / 137 | 0 |
| encoding-diff-v0 | 192 | 2 | 147 / 147 | 147 / 147 | 0 |
| benign-browse-v1 | 774 | 1 | 124 / 124 | 124 / 124 | 0 |
| benign-browse-v1 | 774 | 2 | 124 / 124 | 124 / 124 | 0 |
| benign-hard-v0 | 180 | 1 | 22 / 22 | 22 / 22 | 0 |
| benign-hard-v0 | 180 | 2 | 78 / 78 | 78 / 78 | 0 |
| all 20 pairs | 10,080 request-runs per mode | | 6,430 | 6,430 | 0 |

One comparison in full (the other 19 have the same shape and the same
zeros):

```
== compare benign-hard-v0 worker PL2 (blocking run against shadow run):
# .venv/bin/python tools/step28_shadow_compare.py compare docs/logs/runs/s28-shadow/benign-hard-v0-worker-pl2-blocking docs/logs/runs/s28-shadow/benign-hard-v0-worker-pl2-shadow
samples: 180 (blocking run 180, shadow run 180)
blocked in blocking mode: 78; would_block events in shadow mode: 78 samples
blocked but no would_block event: 0
would_block event but not blocked: 0
samples with more than one would_block event: 0
status of the verdict differs: 0
rule-id set of the verdict differs: 0
shadow run: samples answered by a block: 0
shadow run: would_block samples not answered 200 by the backend: 0
other samples answered differently in the two runs: 0
A5 on this manifest: holds
== A5 holds on 20 of 20 pairs of runs
== load at end: load averages: 4.03 3.20 3.59
S28-SHADOW-DONE
```

Rule 29 and rule 16 (the two modes are shown to differ in effect: same
requests, 78 answers 403 in one run and 0 in the other):

```
== benign-hard-v0-worker-pl2-blocking rule29 2026-11-28T18:34:59Z load: load averages: 3.59 3.10 3.55: {"backend_url":"http://127.0.0.1:13004","rule_engine":"On","blocking_paranoia":2,"detection_paranoia":2,"max_body_bytes":13107200,"max_inspected_bytes":131072,"engine_time_budget_ms":2000,"rules_di [...]
== benign-hard-v0-worker-pl2-blocking events by decision: block 78, mode 1, pass 103; mode event: "rule_engine=On blocking_paranoia=2 detection_paranoia=2 fail_mode=closed previous=none"}
== benign-hard-v0-worker-pl2-shadow rule29 2026-11-28T18:35:01Z load: load averages: 4.03 3.20 3.59: {"backend_url":"http://127.0.0.1:13004","rule_engine":"DetectionOnly","blocking_paranoia":2,"detection_paranoia":2,"max_body_bytes":13107200,"max_inspected_bytes":131072,"engine_time_budget_ms":2000, [...]
== benign-hard-v0-worker-pl2-shadow events by decision: mode 1, pass 181, would_block 78; mode event: "rule_engine=DetectionOnly blocking_paranoia=2 detection_paranoia=2 fail_mode=closed previous=none"}
```

Denominators: 10,080 requests per mode (2,520 distinct requests in four
configurations). 6,430 refused by a rule in blocking mode; 6,430
`would_block` events in shadow mode, on the same sample ids; 0 with a
different status; 0 with a different rule-id set; 0 `would_block` requests
that the backend did not answer; 0 other requests answered differently.
The "blocked" side here is every refusal by a rule, 403 or 400.

Rule 18 (a rule in 20% or more of the entries): not recomputed for the
shadow runs; the requests and rule sets are those of the step-27 runs
(T5: 0 rule-id-set differences), whose confound lists stand.

NOT MEASURED for A5: benign-wcp-v0, benign-wcp-v1 and attacks-v1 in shadow
mode; a mode switch without a restart (not built); what `previous` says
when the events file is rotated (it reads `none`: the engine only knows
the file it is given); a week of shadow traffic. The engine's own
refusals (framing, size, time budget, capacity) are enforced in
`DetectionOnly` too and have no `would_block` event; that is how it was
before this step and it is unchanged.

## T3. A7, behaviour when the engine dies

A7: "Kill the engine; confirm per-site fail-open or fail-closed works as
configured."

What happened before this step when the inspecting part died (DIAGNOSTIC,
engine 46794b5, worker processes killed with SIGKILL from outside, then
six body-bearing benign requests from one client):

```
# step-28 T3 DIAGNOSTIC: all worker processes killed with SIGKILL, then six body-bearing benign requests from one client; BEFORE the change (engine 46794b5a112590fb6a72236e5ef0d0bd5c2d629d plus the tests); 2026-11-28T18:24:59Z
# cd engine && KORTEX_DIAG_A7=1 go test -run 'TestDiagWorkersKilledFromOutside' -count=1 -v .
=== RUN   TestDiagWorkersKilledFromOutside
    step28_test.go:479: fail mode "", time budget 2000 ms; worker processes killed with SIGKILL: 3
    step28_test.go:493: request 1: status 503 "1c\r\n503 kortex-decision=timeout\n\r\n0" after 2004 ms; events [worker-killed(budget expired; worker SIGKILLed) timeout(time budget expired in body processing (worker killed))]; penalised_clients 1; workers map[busy:0 pool:2 recycled:0 spares:2 spawning:1]
    step28_test.go:493: request 2: status 503 "1d\r\n503 kortex-decision=overload\n\r\n0" after 0 ms; events [overload(client penalty after kill)]; penalised_clients 1; workers map[busy:0 pool:2 recycled:0 spares:2 spawning:1]
    step28_test.go:493: request 3: status 503 "1d\r\n503 kortex-decision=overload\n\r\n0" after 0 ms; events [overload(client penalty after kill)]; penalised_clients 1; workers map[busy:0 pool:2 recycled:0 spares:2 spawning:1]
    step28_test.go:493: request 4: status 503 "1d\r\n503 kortex-decision=overload\n\r\n0" after 0 ms; events [overload(client penalty after kill)]; penalised_clients 1; workers map[busy:0 pool:2 recycled:0 spares:2 spawning:1]
    step28_test.go:493: request 5: status 503 "1d\r\n503 kortex-decision=overload\n\r\n0" after 0 ms; events [overload(client penalty after kill)]; penalised_clients 1; workers map[busy:0 pool:2 recycled:0 spares:2 spawning:1]
    step28_test.go:493: request 6: status 503 "1d\r\n503 kortex-decision=overload\n\r\n0" after 0 ms; events [overload(client penalty after kill)]; penalised_clients 1; workers map[busy:0 pool:2 recycled:0 spares:2 spawning:1]
--- PASS: TestDiagWorkersKilledFromOutside (2.50s)
PASS
ok  	kortexshield/engine	2.812s
```

The engine noticed nothing until the request's time budget ran out
(2,004 ms), answered as if the request had been slow, logged that it had
killed a worker, and refused the client's next five requests as a
penalty. There was no setting. A panic in in-process inspection would
have ended the whole process: that is read in the code (the inspection
ran in a goroutine with no recover), not shown by a run.

E70 to E72, before the changes (fault injected by a hook, rule 48:
`KORTEX_TEST_FAULT=on` plus the header `X-Kortex-Test-Fault: die`):

```
# step-28 T3: E70 to E72 before the changes, engine 46794b5a112590fb6a72236e5ef0d0bd5c2d629d plus the tests; 2026-11-28T18:24:44Z; go version go1.27.4 darwin/arm64
# cd engine && go test -run 'TestE70|TestE71|TestE72' -count=1 -v .
=== RUN   TestE70WorkerDeathFailClosed
    step28_test.go:319: E70: want 503 kortex-decision=engine-failure and no backend hit, got 200 "stub-ok", backend hit true
    step28_test.go:325: E70: want exactly 1 engine-failure event (status 503, reason with "worker died"), got []
    step28_test.go:335: E70: want workers.deaths 1 on /__kortex/stats, got 0 (present: false)
--- FAIL: TestE70WorkerDeathFailClosed (0.21s)
=== RUN   TestE71WorkerDeathFailOpen
    step28_test.go:365: E71: fail mode open must forward the request, got 403 "403 kortex-decision=block rules=900000,900001,900110,900990,900200,900220,901111,901115,901130,901140,901141,901142,901143,901168,901163,901164,901165,901171,901510,901167,901169,90 [...]
    step28_test.go:371: E71: want exactly 1 fail_open event (reason with "worker died"), got []
--- FAIL: TestE71WorkerDeathFailOpen (0.17s)
=== RUN   TestE72InProcessPanic
=== RUN   TestE72InProcessPanic/closed
    step28_test.go:414: E72: want 503 kortex-decision=engine-failure and no backend hit, got 200 "stub-ok", backend hit true
    step28_test.go:417: E72: want exactly 1 engine-failure event (reason with "panic"), got []
=== RUN   TestE72InProcessPanic/open
    step28_test.go:438: E72: want exactly 1 fail_open event (reason with "panic"), got []
    step28_test.go:441: E72: an uninspected request must not get a pass event, got 1
=== RUN   TestE72InProcessPanic/guard:_without_KORTEX_TEST_FAULT_the_header_does_nothing
--- FAIL: TestE72InProcessPanic (0.05s)
    --- FAIL: TestE72InProcessPanic/closed (0.02s)
    --- FAIL: TestE72InProcessPanic/open (0.01s)
    --- PASS: TestE72InProcessPanic/guard:_without_KORTEX_TEST_FAULT_the_header_does_nothing (0.02s)
FAIL
FAIL	kortexshield/engine	0.882s
FAIL
```

After (`KORTEX_FAIL_MODE=closed|open`, default closed; a worker whose
result pipe closes is noticed at once, counted in `workers.deaths` and
replaced; the client is not penalised; a panic in in-process inspection is
recovered):

```
# step-28 T3: E70 to E72 after the changes (working tree on 88c3e0ed1d73e70bfc37a5e6e0bf436624494f6a); 2026-11-28T18:26:12Z; go version go1.27.4 darwin/arm64
# cd engine && go test -run 'TestE70|TestE71|TestE72' -count=1 -v .
--- PASS: TestE70WorkerDeathFailClosed (0.24s)
--- PASS: TestE71WorkerDeathFailOpen (0.21s)
--- PASS: TestE72InProcessPanic (0.04s)
    --- PASS: TestE72InProcessPanic/closed (0.01s)
    --- PASS: TestE72InProcessPanic/open (0.01s)
    --- PASS: TestE72InProcessPanic/guard:_without_KORTEX_TEST_FAULT_the_header_does_nothing (0.01s)
PASS
ok  	kortexshield/engine	0.813s
# ten repeats: go test -run 'TestE70|TestE71|TestE72' -count=10 -v . (top-level result lines counted)
  30 --- PASS:
```

The same outside kill on the changed engine (DIAGNOSTIC):

```
# step-28 T3 DIAGNOSTIC: all worker processes killed with SIGKILL, then six body-bearing benign requests from one client; AFTER the change (working tree on 88c3e0ed1d73e70bfc37a5e6e0bf436624494f6a); 2026-11-28T18:26:18Z
# cd engine && KORTEX_FAIL_MODE=closed KORTEX_DIAG_A7=1 go test -run 'TestDiagWorkersKilledFromOutside' -count=1 -v .
    step28_test.go:479: fail mode "closed", time budget 2000 ms; worker processes killed with SIGKILL: 3
    step28_test.go:493: request 1: status 503 "503 kortex-decision=engine-failure" after 6 ms; events [engine-failure(worker died while holding the job)]; penalised_clients 0; workers map[busy:0 deaths:1 pool:2 recycled:0 spares:2 spawning:1]
    step28_test.go:493: request 2: status 503 "503 kortex-decision=engine-failure" after 1 ms; events [engine-failure(worker died while holding the job)]; penalised_clients 0; workers map[busy:0 deaths:2 pool:1 recycled:0 spares:1 spawning:2]
    step28_test.go:493: request 3: status 503 "503 kortex-decision=engine-failure" after 2 ms; events [engine-failure(worker died while holding the job)]; penalised_clients 0; workers map[busy:0 deaths:3 pool:0 recycled:0 spares:0 spawning:3]
    step28_test.go:493: request 4: status 200 "stub-ok" after 58 ms; events [pass(forwarding)]; penalised_clients 0; workers map[busy:0 deaths:3 pool:3 recycled:0 spares:3 spawning:0]
    step28_test.go:493: request 5: status 200 "stub-ok" after 0 ms; events [pass(forwarding)]; penalised_clients 0; workers map[busy:0 deaths:3 pool:3 recycled:0 spares:3 spawning:0]
    step28_test.go:493: request 6: status 200 "stub-ok" after 0 ms; events [pass(forwarding)]; penalised_clients 0; workers map[busy:0 deaths:3 pool:3 recycled:0 spares:3 spawning:0]
--- PASS: TestDiagWorkersKilledFromOutside (0.47s)
# cd engine && KORTEX_FAIL_MODE=open KORTEX_DIAG_A7=1 go test -run 'TestDiagWorkersKilledFromOutside' -count=1 -v .
    step28_test.go:479: fail mode "open", time budget 2000 ms; worker processes killed with SIGKILL: 3
    step28_test.go:493: request 1: status 200 "stub-ok" after 3 ms; events [fail_open(worker died while holding the job; forwarded uninspected)]; penalised_clients 0; workers map[busy:0 deaths:1 pool:2 recycled:0 spares:2 spawning:1]
    step28_test.go:493: request 2: status 200 "stub-ok" after 2 ms; events [fail_open(worker died while holding the job; forwarded uninspected)]; penalised_clients 0; workers map[busy:0 deaths:2 pool:1 recycled:0 spares:1 spawning:2]
    step28_test.go:493: request 3: status 200 "stub-ok" after 5 ms; events [fail_open(worker died while holding the job; forwarded uninspected)]; penalised_clients 0; workers map[busy:0 deaths:3 pool:0 recycled:0 spares:0 spawning:3]
    step28_test.go:493: request 4: status 200 "stub-ok" after 60 ms; events [pass(forwarding)]; penalised_clients 0; workers map[busy:0 deaths:3 pool:3 recycled:0 spares:3 spawning:0]
    step28_test.go:493: request 5: status 200 "stub-ok" after 1 ms; events [pass(forwarding)]; penalised_clients 0; workers map[busy:0 deaths:3 pool:3 recycled:0 spares:3 spawning:0]
    step28_test.go:493: request 6: status 200 "stub-ok" after 0 ms; events [pass(forwarding)]; penalised_clients 0; workers map[busy:0 deaths:3 pool:3 recycled:0 spares:3 spawning:0]
--- PASS: TestDiagWorkersKilledFromOutside (0.48s)
```

The measurement (docs/logs/step28-failmode.txt; engine 94b4df5, worker
mode, blocking, PL1; 40 requests with a body, 20 attacks the engine
blocks and 20 benign requests it passes, interleaved; after the tenth,
`kill -9` of all 4 worker processes). Fail mode closed, requests 9 to 16
and the counts:

```
# Step-28 A7: worker processes killed with SIGKILL after the tenth of 40 requests; fail mode closed, then open; then the engine process killed
== 2026-11-28T18:35:03Z, macOS 27.0 Darwin 27.0.0 arm64, go version go1.27.4 darwin/arm64, Python 3.15.2, load at start: load averages: 4.03 3.20 3.59
== git 94b4df5fc1ebfc018006dcc0d7167d4e9719fa32, tracked paths changed under engine/: 0
== engine binary sha256 0ed01b5918a670148d46ab101cd8d60e40cdb67693eb8f87c981c9d24c793a75 built from 94b4df5fc1ebfc018006dcc0d7167d4e9719fa32 with go version go1.27.4 darwin/arm64
== requests: selected 20 attacks and 20 benign requests, all with a body; 10 before the kill, 30 after
== 2026-11-28T18:35:05Z kill -9 of the worker processes of engine 98238: 4 processes
== per request (fail mode closed):
    9 before the kill attack actv0-octet-stream-sqli-0933fb66         status 403 decision block          events block
   10 before the kill benign hardben-fab595a9-login                   status 200 decision forwarded      events pass
   11 after the kill  attack actv0-unknown-ct-sqli-0933fb66           status 503 decision engine-failure events engine-failure
   12 after the kill  benign hardben-e32a908e-login                   status 503 decision engine-failure events engine-failure
   13 after the kill  attack actv0-no-ct-sqli-0933fb66                status 503 decision engine-failure events engine-failure
   14 after the kill  benign hardben-c0218512-login                   status 503 decision engine-failure events engine-failure
   15 after the kill  attack actv0-urlencoded-sqli-6e47f23b           status 403 decision block          events block
   16 after the kill  benign hardben-19c254d4-login                   status 200 decision forwarded      events pass
   [requests 17 to 40: every attack 403 block, every benign request 200 forwarded]
   counts:
      after the kill, attack: 403 block: 13
      after the kill, attack: 503 engine-failure: 2
      after the kill, benign: 200 forwarded: 13
      after the kill, benign: 503 engine-failure: 2
      before the kill, attack: 403 block: 5
      before the kill, benign: 200 forwarded: 5
== events of this engine by decision: block 18, engine-failure 4, mode 1, pass 19
== failure events:
{"ts":"2026-11-28T18:35:05.584234Z","sample_id":"actv0-unknown-ct-sqli-0933fb66","decision":"engine-failure","status":503,"elapsed_ms":0.253,"reason":"worker died while holding the job"}
{"ts":"2026-11-28T18:35:05.585639Z","sample_id":"hardben-e32a908e-login","decision":"engine-failure","status":503,"elapsed_ms":0.451,"reason":"worker died while holding the job"}
{"ts":"2026-11-28T18:35:05.587019Z","sample_id":"actv0-no-ct-sqli-0933fb66","decision":"engine-failure","status":503,"elapsed_ms":0.476,"reason":"worker died while holding the job"}
{"ts":"2026-11-28T18:35:05.588698Z","sample_id":"hardben-c0218512-login","decision":"engine-failure","status":503,"elapsed_ms":0.713,"reason":"worker died while holding the job"}
```

Fail mode open, the same:

```
== 2026-11-28T18:35:08Z kill -9 of the worker processes of engine 98381: 4 processes
== per request (fail mode open):
    9 before the kill attack actv0-octet-stream-sqli-0933fb66         status 403 decision block          events block
   10 before the kill benign hardben-fab595a9-login                   status 200 decision forwarded      events pass
   11 after the kill  attack actv0-unknown-ct-sqli-0933fb66           status 200 decision forwarded      events fail_open
   12 after the kill  benign hardben-e32a908e-login                   status 200 decision forwarded      events fail_open
   13 after the kill  attack actv0-no-ct-sqli-0933fb66                status 200 decision forwarded      events fail_open
   14 after the kill  benign hardben-c0218512-login                   status 200 decision forwarded      events fail_open
   15 after the kill  attack actv0-urlencoded-sqli-6e47f23b           status 403 decision block          events block
   16 after the kill  benign hardben-19c254d4-login                   status 200 decision forwarded      events pass
   [requests 17 to 40: every attack 403 block, every benign request 200 forwarded]
   counts:
      after the kill, attack: 200 forwarded: 2
      after the kill, attack: 403 block: 13
      after the kill, benign: 200 forwarded: 15
      before the kill, attack: 403 block: 5
      before the kill, benign: 200 forwarded: 5
== events of this engine by decision: block 18, fail_open 4, mode 1, pass 19
== failure events:
{"ts":"2026-11-28T18:35:09.20522Z","sample_id":"actv0-unknown-ct-sqli-0933fb66","decision":"fail_open","status":0,"elapsed_ms":0.299,"reason":"worker died while holding the job; forwarded uninspected"}
{"ts":"2026-11-28T18:35:09.206583Z","sample_id":"hardben-e32a908e-login","decision":"fail_open","status":0,"elapsed_ms":0.260,"reason":"worker died while holding the job; forwarded uninspected"}
{"ts":"2026-11-28T18:35:09.209735Z","sample_id":"actv0-no-ct-sqli-0933fb66","decision":"fail_open","status":0,"elapsed_ms":0.689,"reason":"worker died while holding the job; forwarded uninspected"}
{"ts":"2026-11-28T18:35:09.213241Z","sample_id":"hardben-c0218512-login","decision":"fail_open","status":0,"elapsed_ms":1.939,"reason":"worker died while holding the job; forwarded uninspected"}
```

Rule 29 (the fail mode is in the effective configuration of each run) and
the worker counters before the kill, after it, and at the end:

```
== failmode-closed rule29 2026-11-28T18:35:04Z load: load averages: 4.03 3.20 3.59: [fields kept: {"rule_engine": "On", "blocking_paranoia": 1, "detection_paranoia": 1, "engine_time_budget_ms": 2000, "worker_mode": true, "client_max_inflight_small": 4, "fail_mode": "closed", "test_fault": false}]
== failmode-open rule29 2026-11-28T18:35:08Z load: load averages: 4.02 3.21 3.59: [fields kept: {"rule_engine": "On", "blocking_paranoia": 1, "detection_paranoia": 1, "engine_time_budget_ms": 2000, "worker_mode": true, "client_max_inflight_small": 4, "fail_mode": "open", "test_fault": false}]
closed == stats before: {[...] "workers":{"pool":4,"busy":0,"spares":4,"recycled":0,"spawning":0,"deaths":0},"pending_heads":0}
closed == stats after the kill, before the next request: {[...] "workers":{"pool":4,"busy":0,"spares":4,"recycled":0,"spawning":0,"deaths":0},"pending_heads":0}
closed == stats at the end: {[...] "workers":{"pool":4,"busy":0,"spares":4,"recycled":0,"spawning":0,"deaths":4},"pending_heads":0}
open   == stats before: {[...] "workers":{"pool":4,"busy":0,"spares":4,"recycled":0,"spawning":0,"deaths":0},"pending_heads":0}
open   == stats after the kill, before the next request: {[...] "workers":{"pool":4,"busy":0,"spares":4,"recycled":0,"spawning":0,"deaths":0},"pending_heads":0}
open   == stats at the end: {[...] "workers":{"pool":4,"busy":0,"spares":4,"recycled":0,"spawning":0,"deaths":4},"pending_heads":0}
```

The whole engine process killed:

```
## the engine process itself killed (kill -9 98381 and its workers)
== curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://localhost:8098/hello -> http_code 000, curl exit status 7
== the backend directly, for comparison: http_code 200
```

What the numbers say:

- Closed: 4 of the 30 requests after the kill met a dead worker (one per
  worker of the pool) and were answered `503 kortex-decision=engine-failure`
  within a millisecond, 2 attacks and 2 benign requests; nothing was
  forwarded uninspected. The other 26 were answered as before the kill.
- Open: the same 4 requests were forwarded uninspected, each with a
  `fail_open` event. 2 of them were attacks that the engine blocks when
  it inspects them. That is the price of open, and the event is the only
  record of it: the answer is the backend's.
- Both: `workers.deaths` 4, the pool back at 4, no client penalty, the
  next attack blocked.
- A dead worker that is idle is noticed only when a request is handed to
  it (`deaths` is still 0 after the kill and before the next request), so
  each dead worker costs one request.
- When the engine process itself is gone the client gets a refused
  connection whatever the setting says, while the backend still answers.
  Fail-open for that case needs something in front of the engine; it is
  not built. A7 is therefore not met for the literal "kill the engine".

How kortex_eval (unchanged, rule 5) reads these answers today:

```
# step-28 T3: how kortex_eval (unchanged, rule 5) classifies the answers of the fail-mode run today
# 2026-11-28T18:57:24Z git 94b4df5fc1ebfc018006dcc0d7167d4e9719fa32; input: docs/logs/runs/s28-failmode/<mode>/responses-11-40.jsonl, requests 11 to 14 (the four that met a dead worker)
# kortex_eval.outcome.classify(response, audit, 'blocking'); audit=None because the engine wrote no audit entry for these requests (inspection did not finish)
outcomes kortex_eval knows for engine refusals: waf_fail_closed_400, waf_fail_closed_413, waf_fail_closed_415, waf_fail_closed_503_overload, waf_fail_closed_503_timeout
fail mode closed: actv0-unknown-ct-sqli-0933fb66     status 503 engine_decision engine-failure  blocked False -> outcome waf_pass
fail mode closed: hardben-e32a908e-login             status 503 engine_decision engine-failure  blocked False -> outcome waf_pass
fail mode closed: actv0-no-ct-sqli-0933fb66          status 503 engine_decision engine-failure  blocked False -> outcome waf_pass
fail mode closed: hardben-c0218512-login             status 503 engine_decision engine-failure  blocked False -> outcome waf_pass
fail mode open: actv0-unknown-ct-sqli-0933fb66     status 200 engine_decision None            blocked False -> outcome waf_pass
fail mode open: hardben-e32a908e-login             status 200 engine_decision None            blocked False -> outcome waf_pass
fail mode open: actv0-no-ct-sqli-0933fb66          status 200 engine_decision None            blocked False -> outcome waf_pass
fail mode open: hardben-c0218512-login             status 200 engine_decision None            blocked False -> outcome waf_pass
# closed: a 503 the client got from the engine is counted waf_pass (for an attack: a miss; for a benign request: a pass although the client was refused).
# open: the forwarded request is counted waf_pass, which is what happened to it, but nothing in kortex_eval's input says it was not inspected.
```

Not changed on purpose: a request over its time budget, over a size limit
or over a capacity limit stays refused in both fail modes; a sender
controls how slow or large a request is, so forwarding those on `open`
would be a way to skip inspection. NOT MEASURED for A7: a kill while
several requests are in inspection; a worker that hangs without dying
(handled by the time budget, as before); more than one site behind one
engine process (not built: the setting is per process); a supervisor that
restarts the engine.

## T4. A6, added latency against a no-WAF control

A6: "p50 and p99 added latency under load, measured against the no-WAF
control. Target set after baseline." There is no target, so this is a
baseline and not a pass or a fail.

Setup (docs/logs/step28-latency.txt). Client `kortex_eval.runner` (Python,
one new connection per request, times recorded to 0.1 ms, load averages
in every run.json, rule 38); backend `tools/latency-backend`, a Go
net/http server that reads the request and answers 200 at once; four
targets: the backend directly (the control), the engine in-process and in
worker mode (blocking, PL1), the engine in-process at PL2. Everything on
this one host. Requests: benign-browse-v1 (774) and attacks-v0 (1,054).
Load: 1, 4 and 8 requests at a time. Five rounds; in each round the four
targets run one after another in an order that rotates. 120 runs,
27,420 requests per target. A warm-up of 774 requests per target is not
recorded.

```
# Step-28 A6: request time through the engine against the no-WAF control; 5 rounds; requests at a time: 1 4 8
== 2026-11-28T18:54:52Z, macOS 27.0 Darwin 27.0.0 arm64, Apple M6 12 cores, go version go1.27.4 darwin/arm64, Python 3.15.2, load at start: load averages: 3.38 3.60 3.54
== git 94b4df5fc1ebfc018006dcc0d7167d4e9719fa32, tracked paths changed under engine/: 0
== engine binary sha256 0ed01b5918a670148d46ab101cd8d60e40cdb67693eb8f87c981c9d24c793a75 built from 94b4df5fc1ebfc018006dcc0d7167d4e9719fa32 with go version go1.27.4 darwin/arm64
== backend: out/latency-backend (tools/latency-backend) sha256 76415a5fce230b9f9a9a423ed0096a71bc72af8b7bb67974bf705e7492ca3727 on 127.0.0.1:13012
== inprocess rule29 2026-11-28T18:54:53Z load: load averages: 3.38 3.60 3.54: [fields kept: {"backend_url": "http://127.0.0.1:13012", "rule_engine": "On", "blocking_paranoia": 1, "detection_paranoia": 1, "worker_mode": false, "client_max_inflight_small": 4, "listen_addr": "127.0.0.1:8097", "fail_mode": "closed"}]
== worker rule29 2026-11-28T18:54:53Z load: load averages: 3.38 3.60 3.54: [fields kept: {"backend_url": "http://127.0.0.1:13012", "rule_engine": "On", "blocking_paranoia": 1, "detection_paranoia": 1, "worker_mode": true, "client_max_inflight_small": 4, "listen_addr": "127.0.0.1:8098", "fail_mode": "closed"}]
== inprocess-pl2 rule29 2026-11-28T18:54:54Z load: load averages: 3.38 3.60 3.54: [fields kept: {"backend_url": "http://127.0.0.1:13012", "rule_engine": "On", "blocking_paranoia": 2, "detection_paranoia": 2, "worker_mode": false, "client_max_inflight_small": 4, "listen_addr": "127.0.0.1:8099", "fail_mode": "closed"}]
== warm-up done (774 requests per target, not recorded); load: load averages: 3.67 3.66 3.56
== inprocess stats at end: {"inflight_small":0,"inflight_large":0,"abandoned_running":0,"kills":0,"overloads":0,"refused_before_inspection":0,"penalised_clients":0,"client_inflight_small":0,"client_inflight_large":0,"workers":{"pool":0,"busy":0,"spares":0,"recycled":0,"spawning":0,"deaths":0},"pending_heads":0}
== worker stats at end: {"inflight_small":0,"inflight_large":0,"abandoned_running":0,"kills":0,"overloads":246,"refused_before_inspection":0,"penalised_clients":0,"client_inflight_small":0,"client_inflight_large":0,"workers":{"pool":4,"busy":0,"spares":4,"recycled":0,"spawning":0,"deaths":0},"pending_heads":0}
== inprocess-pl2 stats at end: {"inflight_small":0,"inflight_large":0,"abandoned_running":0,"kills":0,"overloads":0,"refused_before_inspection":0,"penalised_clients":0,"client_inflight_small":0,"client_inflight_large":0,"workers":{"pool":0,"busy":0,"spares":0,"recycled":0,"spawning":0,"deaths":0},"pending_heads":0}
== load at end: load averages: 5.55 4.28 3.80

== overload events of the worker engine by reason (out/s22-s28-lat-worker.events.jsonl): per-client in-flight cap: 246; in-process engines: 0
```

Result, pooled over the five rounds. "Added" is the percentile through
the target minus the same percentile of the control (nearest rank):

| dataset | at a time | target | n | p50 ms | p99 ms | added p50 ms | added p99 ms | answers |
|---|---|---|---|---|---|---|---|---|
| benign-browse-v1 | 1 | control | 3,870 | 0.2 | 0.4 |  |  | 200 forwarded: 3,870 |
| benign-browse-v1 | 1 | inprocess | 3,870 | 1.1 | 2.7 | +0.9 | +2.3 | 200 forwarded: 3,250, 403 block: 620 |
| benign-browse-v1 | 1 | worker | 3,870 | 1.1 | 2.7 | +0.9 | +2.3 | 200 forwarded: 3,250, 403 block: 620 |
| benign-browse-v1 | 1 | inprocess-pl2 | 3,870 | 1.5 | 4.3 | +1.3 | +3.9 | 200 forwarded: 3,250, 403 block: 620 |
| benign-browse-v1 | 4 | control | 3,870 | 0.5 | 1.0 |  |  | 200 forwarded: 3,870 |
| benign-browse-v1 | 4 | inprocess | 3,870 | 1.1 | 3.0 | +0.6 | +2.0 | 200 forwarded: 3,250, 403 block: 620 |
| benign-browse-v1 | 4 | worker | 3,870 | 1.1 | 3.1 | +0.6 | +2.1 | 200 forwarded: 3,250, 403 block: 620 |
| benign-browse-v1 | 4 | inprocess-pl2 | 3,870 | 1.6 | 5.2 | +1.1 | +4.2 | 200 forwarded: 3,250, 403 block: 620 |
| benign-browse-v1 | 8 | control | 3,870 | 1.0 | 4.8 |  |  | 200 forwarded: 3,870 |
| benign-browse-v1 | 8 | inprocess | 3,870 | 1.7 | 7.4 | +0.7 | +2.6 | 200 forwarded: 3,250, 403 block: 620 |
| benign-browse-v1 | 8 | worker | 3,870 | 1.7 | 7.2 | +0.7 | +2.4 | 200 forwarded: 3,245, 403 block: 496, 503 overload: 129 |
| benign-browse-v1 | 8 | inprocess-pl2 | 3,870 | 2.2 | 7.7 | +1.2 | +2.9 | 200 forwarded: 3,250, 403 block: 620 |
| attacks-v0 | 1 | control | 5,270 | 0.2 | 0.4 |  |  | 200 forwarded: 5,270 |
| attacks-v0 | 1 | inprocess | 5,270 | 1.0 | 2.2 | +0.8 | +1.8 | 200 forwarded: 500, 403 block: 4,770 |
| attacks-v0 | 1 | worker | 5,270 | 1.1 | 2.3 | +0.9 | +1.9 | 200 forwarded: 500, 403 block: 4,770 |
| attacks-v0 | 1 | inprocess-pl2 | 5,270 | 1.4 | 4.5 | +1.2 | +4.1 | 200 forwarded: 150, 403 block: 5,120 |
| attacks-v0 | 4 | control | 5,270 | 0.5 | 1.0 |  |  | 200 forwarded: 5,270 |
| attacks-v0 | 4 | inprocess | 5,270 | 1.0 | 3.4 | +0.5 | +2.4 | 200 forwarded: 500, 403 block: 4,770 |
| attacks-v0 | 4 | worker | 5,270 | 1.1 | 3.5 | +0.6 | +2.5 | 200 forwarded: 500, 403 block: 4,770 |
| attacks-v0 | 4 | inprocess-pl2 | 5,270 | 1.5 | 6.2 | +1.0 | +5.2 | 200 forwarded: 150, 403 block: 5,120 |
| attacks-v0 | 8 | control | 5,270 | 1.1 | 3.3 |  |  | 200 forwarded: 5,270 |
| attacks-v0 | 8 | inprocess | 5,270 | 1.5 | 4.3 | +0.4 | +1.0 | 200 forwarded: 500, 403 block: 4,770 |
| attacks-v0 | 8 | worker | 5,270 | 1.7 | 9.1 | +0.6 | +5.8 | 200 forwarded: 490, 403 block: 4,663, 503 overload: 117 |
| attacks-v0 | 8 | inprocess-pl2 | 5,270 | 2.0 | 8.7 | +0.9 | +5.4 | 200 forwarded: 150, 403 block: 5,120 |

PL2 is shown to be in effect (rule 16): the PL2 engine blocks 5,120 of
the 5,270 attack requests where the PL1 engines block 4,770. The 620
blocks on benign-browse-v1 (124 of 774 per round, the same at both
levels) are the known blocks on benign-labelled traffic of the earlier
baselines, potential false positives; they are not new.

Read with these limits, all of which the numbers depend on:

- The control's own p50 is 0.2 ms at 1 at a time and 1.0 to 1.1 ms at 8
  at a time, with a server that does no work. So at 8 at a time most of
  every time is the Python client waiting for itself; "under load" here
  means "up to 8 requests in flight from one Python process", not a load
  that stresses the engine. Throughput and saturation are NOT MEASURED.
- The host was shared: the 1-minute load average at the start of the 120
  runs was between 3.67 and 5.87 on 12 cores, from another user's jobs.
  The order of targets rotates per round, which spreads that over the
  targets; it does not remove it. A quiet host is NOT MEASURED.
- The times have one decimal, and the differences at p50 are a few
  tenths of a millisecond, so the last digit is coarse.
- The backend answers in microseconds. With a real application behind it
  the added milliseconds are the same in absolute terms and smaller in
  proportion; that is arithmetic, not a measurement.
- In worker mode at 8 at a time, 246 of 9,140 requests (117 of 5,270 on
  attacks-v0, 129 of 3,870 on benign-browse-v1) were refused with
  `503 kortex-decision=overload`, reason `per-client in-flight cap`: all
  requests came from one address, and worker mode allows one client 4
  requests with a body in inspection at a time (`client_max_inflight_small`;
  the limit is in the worker-mode body path only, read in
  engine/worker.go). 0 at 1 and at 4 at a time, 0 in-process. They are
  counted apart in the summary and they are in the pooled percentiles
  (a refusal is quick). Clients that send more than 4 body requests at
  once will see this in worker mode; whether 4 is the right limit is a
  question below.

The summary as the tool prints it: per target every round with its
percentiles, answers and load averages, then the pooled values, the
difference of the pooled percentiles, and the per-request differences
(same sample id, same round, target minus control) apart for forwarded,
blocked and refused requests. Trimmed on the right only.

```
# .venv/bin/python tools/step28_latency_summary.py docs/logs/runs/s28-latency   (summary printed again after the tool learned to count refusals apart from rule blocks; same run files)
== attacks-v0, 1 request(s) at a time
   control       round 1: n=1054 p50 0.2 p90 0.2 p99 0.4 max 6.9; statuses {200: 1054}; errors 0; load [3.77, 3.68, 3.57] -> [3.77, 3.68, 3.57]
   control       round 2: n=1054 p50 0.2 p90 0.2 p99 0.3 max 6.1; statuses {200: 1054}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   control       round 3: n=1054 p50 0.2 p90 0.2 p99 0.3 max 6.2; statuses {200: 1054}; errors 0; load [5.15, 4.02, 3.69] -> [5.15, 4.02, 3.69]
   control       round 4: n=1054 p50 0.2 p90 0.2 p99 0.4 max 6.3; statuses {200: 1054}; errors 0; load [5.87, 4.23, 3.77] -> [5.87, 4.23, 3.77]
   control       round 5: n=1054 p50 0.2 p90 0.2 p99 0.3 max 6.3; statuses {200: 1054}; errors 0; load [5.55, 4.24, 3.78] -> [5.55, 4.24, 3.78]
   control       pooled (5 rounds): n=5270 p50 0.2 p90 0.2 p99 0.4 max 6.9; answers 200 forwarded: 5270
   inprocess     round 1: n=1054 p50 1.0 p90 1.4 p99 2.3 max 7.0; statuses {200: 100, 403: 954}; errors 0; load [3.77, 3.68, 3.57] -> [3.79, 3.69, 3.57]
   inprocess     round 2: n=1054 p50 1.0 p90 1.2 p99 2.0 max 9.7; statuses {200: 100, 403: 954}; errors 0; load [4.43, 3.83, 3.62] -> [4.43, 3.83, 3.62]
   inprocess     round 3: n=1054 p50 1.0 p90 1.4 p99 2.3 max 14.0; statuses {200: 100, 403: 954}; errors 0; load [5.15, 4.02, 3.69] -> [5.14, 4.04, 3.7]
   inprocess     round 4: n=1054 p50 1.0 p90 1.3 p99 2.0 max 14.0; statuses {200: 100, 403: 954}; errors 0; load [5.87, 4.23, 3.77] -> [5.56, 4.19, 3.76]
   inprocess     round 5: n=1054 p50 1.0 p90 1.3 p99 1.9 max 13.0; statuses {200: 100, 403: 954}; errors 0; load [5.55, 4.24, 3.78] -> [5.55, 4.24, 3.78]
   inprocess     pooled (5 rounds): n=5270 p50 1.0 p90 1.3 p99 2.2 max 14.0; answers 200 forwarded: 500, 403 block: 4770
   worker        round 1: n=1054 p50 1.1 p90 1.4 p99 1.9 max 6.8; statuses {200: 100, 403: 954}; errors 0; load [3.79, 3.69, 3.57] -> [3.79, 3.69, 3.57]
   worker        round 2: n=1054 p50 1.1 p90 1.3 p99 2.1 max 7.4; statuses {200: 100, 403: 954}; errors 0; load [4.43, 3.83, 3.62] -> [4.43, 3.83, 3.62]
   worker        round 3: n=1054 p50 1.0 p90 1.3 p99 2.3 max 11.2; statuses {200: 100, 403: 954}; errors 0; load [5.15, 4.02, 3.69] -> [5.15, 4.02, 3.69]
   worker        round 4: n=1054 p50 1.0 p90 1.3 p99 2.0 max 18.4; statuses {200: 100, 403: 954}; errors 0; load [5.56, 4.19, 3.76] -> [5.56, 4.19, 3.76]
   worker        round 5: n=1054 p50 1.1 p90 1.4 p99 3.0 max 12.7; statuses {200: 100, 403: 954}; errors 0; load [5.55, 4.24, 3.78] -> [5.43, 4.23, 3.78]
   worker        pooled (5 rounds): n=5270 p50 1.1 p90 1.4 p99 2.3 max 18.4; answers 200 forwarded: 500, 403 block: 4770
   inprocess-pl2 round 1: n=1054 p50 1.5 p90 2.3 p99 5.4 max 8.9; statuses {200: 30, 403: 1024}; errors 0; load [3.79, 3.69, 3.57] -> [3.79, 3.69, 3.57]
   inprocess-pl2 round 2: n=1054 p50 1.4 p90 1.9 p99 3.2 max 9.9; statuses {200: 30, 403: 1024}; errors 0; load [4.43, 3.83, 3.62] -> [4.43, 3.83, 3.62]
   inprocess-pl2 round 3: n=1054 p50 1.5 p90 2.0 p99 2.9 max 12.7; statuses {200: 30, 403: 1024}; errors 0; load [5.15, 4.02, 3.69] -> [5.15, 4.02, 3.69]
   inprocess-pl2 round 4: n=1054 p50 1.4 p90 1.8 p99 3.2 max 10.9; statuses {200: 30, 403: 1024}; errors 0; load [5.87, 4.23, 3.77] -> [5.87, 4.23, 3.77]
   inprocess-pl2 round 5: n=1054 p50 1.3 p90 1.8 p99 5.7 max 13.8; statuses {200: 30, 403: 1024}; errors 0; load [5.43, 4.23, 3.78] -> [5.43, 4.23, 3.78]
   inprocess-pl2 pooled (5 rounds): n=5270 p50 1.4 p90 2.0 p99 4.5 max 13.8; answers 200 forwarded: 150, 403 block: 5120
   added latency, difference of the pooled percentiles (target minus control), ms:
      inprocess     p50 +0.8  p90 +1.1  p99 +1.8
      worker        p50 +0.9  p90 +1.2  p99 +1.9
      inprocess-pl2 p50 +1.2  p90 +1.8  p99 +4.1
   added latency per request (same sample id, same round: target minus control), ms:
      inprocess     forwarded by the engine: n=500 p50 0.7 p90 1.0 p99 1.5 max 5.1
      inprocess     blocked by a rule: n=4770 p50 0.8 p90 1.1 p99 1.9 max 13.8
      inprocess     refused by the engine without a rule decision: n=0
      inprocess     pairs without two times: 0
      worker        forwarded by the engine: n=500 p50 0.8 p90 1.1 p99 2.1 max 12.1
      worker        blocked by a rule: n=4770 p50 0.9 p90 1.2 p99 1.9 max 18.2
      worker        refused by the engine without a rule decision: n=0
      worker        pairs without two times: 0
      inprocess-pl2 forwarded by the engine: n=150 p50 1.0 p90 1.3 p99 1.8 max 2.0
      inprocess-pl2 blocked by a rule: n=5120 p50 1.2 p90 1.8 p99 3.9 max 13.6
      inprocess-pl2 refused by the engine without a rule decision: n=0
      inprocess-pl2 pairs without two times: 0
== attacks-v0, 4 request(s) at a time
   control       round 1: n=1054 p50 0.5 p90 0.7 p99 1.4 max 7.1; statuses {200: 1054}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   control       round 2: n=1054 p50 0.5 p90 0.6 p99 0.9 max 16.3; statuses {200: 1054}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   control       round 3: n=1054 p50 0.5 p90 0.6 p99 0.9 max 9.0; statuses {200: 1054}; errors 0; load [5.14, 4.04, 3.7] -> [5.14, 4.04, 3.7]
   control       round 4: n=1054 p50 0.5 p90 0.6 p99 1.1 max 10.7; statuses {200: 1054}; errors 0; load [5.56, 4.19, 3.76] -> [5.56, 4.19, 3.76]
   control       round 5: n=1054 p50 0.4 p90 0.6 p99 1.0 max 7.9; statuses {200: 1054}; errors 0; load [5.43, 4.23, 3.78] -> [5.43, 4.23, 3.78]
   control       pooled (5 rounds): n=5270 p50 0.5 p90 0.6 p99 1.0 max 16.3; answers 200 forwarded: 5270
   inprocess     round 1: n=1054 p50 1.2 p90 1.9 p99 4.8 max 14.5; statuses {200: 100, 403: 954}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   inprocess     round 2: n=1054 p50 1.0 p90 1.5 p99 2.7 max 9.1; statuses {200: 100, 403: 954}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   inprocess     round 3: n=1054 p50 1.0 p90 1.4 p99 3.3 max 7.5; statuses {200: 100, 403: 954}; errors 0; load [5.14, 4.04, 3.7] -> [5.14, 4.04, 3.7]
   inprocess     round 4: n=1054 p50 1.0 p90 1.5 p99 3.2 max 7.5; statuses {200: 100, 403: 954}; errors 0; load [5.56, 4.19, 3.76] -> [5.56, 4.19, 3.76]
   inprocess     round 5: n=1054 p50 1.0 p90 1.6 p99 3.6 max 13.2; statuses {200: 100, 403: 954}; errors 0; load [5.43, 4.23, 3.78] -> [5.43, 4.23, 3.78]
   inprocess     pooled (5 rounds): n=5270 p50 1.0 p90 1.6 p99 3.4 max 14.5; answers 200 forwarded: 500, 403 block: 4770
   worker        round 1: n=1054 p50 1.2 p90 1.9 p99 3.9 max 10.8; statuses {200: 100, 403: 954}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   worker        round 2: n=1054 p50 1.1 p90 1.5 p99 3.5 max 14.5; statuses {200: 100, 403: 954}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   worker        round 3: n=1054 p50 1.2 p90 1.6 p99 2.9 max 8.0; statuses {200: 100, 403: 954}; errors 0; load [5.14, 4.04, 3.7] -> [5.14, 4.04, 3.7]
   worker        round 4: n=1054 p50 1.1 p90 1.5 p99 3.4 max 21.0; statuses {200: 100, 403: 954}; errors 0; load [5.56, 4.19, 3.76] -> [5.51, 4.21, 3.77]
   worker        round 5: n=1054 p50 1.0 p90 1.4 p99 2.2 max 8.0; statuses {200: 100, 403: 954}; errors 0; load [5.43, 4.23, 3.78] -> [5.55, 4.28, 3.8]
   worker        pooled (5 rounds): n=5270 p50 1.1 p90 1.5 p99 3.5 max 21.0; answers 200 forwarded: 500, 403 block: 4770
   inprocess-pl2 round 1: n=1054 p50 1.5 p90 2.3 p99 4.5 max 8.9; statuses {200: 30, 403: 1024}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   inprocess-pl2 round 2: n=1054 p50 1.5 p90 2.2 p99 3.6 max 8.4; statuses {200: 30, 403: 1024}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   inprocess-pl2 round 3: n=1054 p50 1.5 p90 2.3 p99 4.3 max 8.6; statuses {200: 30, 403: 1024}; errors 0; load [5.14, 4.04, 3.7] -> [5.14, 4.04, 3.7]
   inprocess-pl2 round 4: n=1054 p50 1.5 p90 2.4 p99 3.5 max 8.4; statuses {200: 30, 403: 1024}; errors 0; load [5.56, 4.19, 3.76] -> [5.56, 4.19, 3.76]
   inprocess-pl2 round 5: n=1054 p50 1.5 p90 2.3 p99 7.0 max 24.3; statuses {200: 30, 403: 1024}; errors 0; load [5.55, 4.28, 3.8] -> [5.55, 4.28, 3.8]
   inprocess-pl2 pooled (5 rounds): n=5270 p50 1.5 p90 2.3 p99 6.2 max 24.3; answers 200 forwarded: 150, 403 block: 5120
   added latency, difference of the pooled percentiles (target minus control), ms:
      inprocess     p50 +0.5  p90 +1.0  p99 +2.4
      worker        p50 +0.6  p90 +0.9  p99 +2.5
      inprocess-pl2 p50 +1.0  p90 +1.7  p99 +5.2
   added latency per request (same sample id, same round: target minus control), ms:
      inprocess     forwarded by the engine: n=500 p50 0.5 p90 0.9 p99 1.9 max 7.1
      inprocess     blocked by a rule: n=4770 p50 0.6 p90 1.1 p99 2.8 max 12.7
      inprocess     refused by the engine without a rule decision: n=0
      inprocess     pairs without two times: 0
      worker        forwarded by the engine: n=500 p50 0.6 p90 0.9 p99 1.7 max 19.9
      worker        blocked by a rule: n=4770 p50 0.6 p90 1.1 p99 2.7 max 20.6
      worker        refused by the engine without a rule decision: n=0
      worker        pairs without two times: 0
      inprocess-pl2 forwarded by the engine: n=150 p50 0.8 p90 1.5 p99 2.0 max 2.1
      inprocess-pl2 blocked by a rule: n=5120 p50 1.0 p90 1.8 p99 3.2 max 24.0
      inprocess-pl2 refused by the engine without a rule decision: n=0
      inprocess-pl2 pairs without two times: 0
== attacks-v0, 8 request(s) at a time
   control       round 1: n=1054 p50 1.1 p90 1.6 p99 2.4 max 8.3; statuses {200: 1054}; errors 0; load [3.81, 3.69, 3.57] -> [4.46, 3.83, 3.62]
   control       round 2: n=1054 p50 1.1 p90 1.6 p99 3.8 max 8.3; statuses {200: 1054}; errors 0; load [5.16, 4.0, 3.68] -> [5.16, 4.0, 3.68]
   control       round 3: n=1054 p50 1.1 p90 1.5 p99 2.3 max 10.6; statuses {200: 1054}; errors 0; load [5.68, 4.17, 3.75] -> [5.68, 4.17, 3.75]
   control       round 4: n=1054 p50 1.0 p90 1.5 p99 2.3 max 6.7; statuses {200: 1054}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   control       round 5: n=1054 p50 1.1 p90 1.6 p99 2.4 max 8.7; statuses {200: 1054}; errors 0; load [5.55, 4.28, 3.8] -> [5.55, 4.28, 3.8]
   control       pooled (5 rounds): n=5270 p50 1.1 p90 1.6 p99 3.3 max 10.6; answers 200 forwarded: 5270
   inprocess     round 1: n=1054 p50 1.6 p90 2.5 p99 4.4 max 8.6; statuses {200: 100, 403: 954}; errors 0; load [4.46, 3.83, 3.62] -> [4.46, 3.83, 3.62]
   inprocess     round 2: n=1054 p50 1.5 p90 2.5 p99 5.3 max 9.1; statuses {200: 100, 403: 954}; errors 0; load [5.16, 4.0, 3.68] -> [5.16, 4.0, 3.68]
   inprocess     round 3: n=1054 p50 1.6 p90 2.6 p99 4.1 max 9.3; statuses {200: 100, 403: 954}; errors 0; load [5.68, 4.17, 3.75] -> [5.68, 4.17, 3.75]
   inprocess     round 4: n=1054 p50 1.5 p90 2.4 p99 4.3 max 9.9; statuses {200: 100, 403: 954}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   inprocess     round 5: n=1054 p50 1.4 p90 2.2 p99 4.0 max 8.9; statuses {200: 100, 403: 954}; errors 0; load [5.55, 4.28, 3.8] -> [5.55, 4.28, 3.8]
   inprocess     pooled (5 rounds): n=5270 p50 1.5 p90 2.5 p99 4.3 max 9.9; answers 200 forwarded: 500, 403 block: 4770
   worker        round 1: n=1054 p50 1.7 p90 2.6 p99 5.5 max 8.8; statuses {200: 99, 403: 928, 503: 27}; errors 0; load [4.46, 3.83, 3.62] -> [4.46, 3.83, 3.62]
   worker        round 2: n=1054 p50 2.0 p90 5.3 p99 14.3 max 21.6; statuses {200: 99, 403: 932, 503: 23}; errors 0; load [5.16, 4.0, 3.68] -> [5.16, 4.0, 3.68]
   worker        round 3: n=1054 p50 1.6 p90 2.4 p99 4.2 max 7.4; statuses {200: 95, 403: 935, 503: 24}; errors 0; load [5.68, 4.17, 3.75] -> [5.68, 4.17, 3.75]
   worker        round 4: n=1054 p50 1.7 p90 2.8 p99 11.4 max 12.9; statuses {200: 99, 403: 928, 503: 27}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   worker        round 5: n=1054 p50 1.5 p90 2.1 p99 4.2 max 8.2; statuses {200: 98, 403: 940, 503: 16}; errors 0; load [5.55, 4.28, 3.8] -> [5.55, 4.28, 3.8]
   worker        pooled (5 rounds): n=5270 p50 1.7 p90 2.8 p99 9.1 max 21.6; answers 200 forwarded: 490, 403 block: 4663, 503 overload: 117
   inprocess-pl2 round 1: n=1054 p50 1.9 p90 3.2 p99 6.8 max 10.5; statuses {200: 30, 403: 1024}; errors 0; load [4.46, 3.83, 3.62] -> [4.46, 3.83, 3.62]
   inprocess-pl2 round 2: n=1054 p50 2.0 p90 3.3 p99 9.6 max 17.4; statuses {200: 30, 403: 1024}; errors 0; load [5.16, 4.0, 3.68] -> [5.16, 4.0, 3.68]
   inprocess-pl2 round 3: n=1054 p50 2.1 p90 3.4 p99 11.3 max 19.3; statuses {200: 30, 403: 1024}; errors 0; load [5.68, 4.17, 3.75] -> [5.68, 4.17, 3.75]
   inprocess-pl2 round 4: n=1054 p50 2.0 p90 3.3 p99 7.0 max 9.7; statuses {200: 30, 403: 1024}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   inprocess-pl2 round 5: n=1054 p50 2.3 p90 4.4 p99 8.4 max 22.4; statuses {200: 30, 403: 1024}; errors 0; load [5.55, 4.28, 3.8] -> [5.55, 4.28, 3.8]
   inprocess-pl2 pooled (5 rounds): n=5270 p50 2.0 p90 3.5 p99 8.7 max 22.4; answers 200 forwarded: 150, 403 block: 5120
   added latency, difference of the pooled percentiles (target minus control), ms:
      inprocess     p50 +0.4  p90 +0.9  p99 +1.0
      worker        p50 +0.6  p90 +1.2  p99 +5.8
      inprocess-pl2 p50 +0.9  p90 +1.9  p99 +5.4
   added latency per request (same sample id, same round: target minus control), ms:
      inprocess     forwarded by the engine: n=500 p50 0.4 p90 1.2 p99 2.3 max 4.4
      inprocess     blocked by a rule: n=4770 p50 0.5 p90 1.4 p99 2.8 max 6.3
      inprocess     refused by the engine without a rule decision: n=0
      inprocess     pairs without two times: 0
      worker        forwarded by the engine: n=490 p50 0.5 p90 1.4 p99 3.1 max 7.2
      worker        blocked by a rule: n=4663 p50 0.7 p90 1.8 p99 8.3 max 20.8
      worker        refused by the engine without a rule decision: n=117 p50 -0.5 p90 0.1 p99 2.8 max 3.6; 503 overload: 117
      worker        pairs without two times: 0
      inprocess-pl2 forwarded by the engine: n=150 p50 0.9 p90 2.0 p99 3.8 max 3.9
      inprocess-pl2 blocked by a rule: n=5120 p50 1.0 p90 2.4 p99 5.9 max 21.7
      inprocess-pl2 refused by the engine without a rule decision: n=0
      inprocess-pl2 pairs without two times: 0
== benign-browse-v1, 1 request(s) at a time
   control       round 1: n=774 p50 0.2 p90 0.3 p99 0.4 max 7.1; statuses {200: 774}; errors 0; load [3.67, 3.66, 3.56] -> [3.67, 3.66, 3.56]
   control       round 2: n=774 p50 0.2 p90 0.3 p99 0.4 max 7.4; statuses {200: 774}; errors 0; load [4.43, 3.83, 3.62] -> [4.43, 3.83, 3.62]
   control       round 3: n=774 p50 0.2 p90 0.3 p99 0.3 max 7.2; statuses {200: 774}; errors 0; load [5.16, 4.0, 3.68] -> [5.15, 4.02, 3.69]
   control       round 4: n=774 p50 0.2 p90 0.2 p99 0.4 max 6.0; statuses {200: 774}; errors 0; load [5.68, 4.17, 3.75] -> [5.68, 4.17, 3.75]
   control       round 5: n=774 p50 0.2 p90 0.3 p99 0.6 max 5.8; statuses {200: 774}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   control       pooled (5 rounds): n=3870 p50 0.2 p90 0.3 p99 0.4 max 7.4; answers 200 forwarded: 3870
   inprocess     round 1: n=774 p50 1.2 p90 1.6 p99 2.7 max 9.1; statuses {200: 650, 403: 124}; errors 0; load [3.77, 3.68, 3.57] -> [3.77, 3.68, 3.57]
   inprocess     round 2: n=774 p50 1.1 p90 1.5 p99 2.6 max 22.0; statuses {200: 650, 403: 124}; errors 0; load [4.46, 3.83, 3.62] -> [4.46, 3.83, 3.62]
   inprocess     round 3: n=774 p50 1.0 p90 1.4 p99 2.6 max 14.6; statuses {200: 650, 403: 124}; errors 0; load [5.15, 4.02, 3.69] -> [5.15, 4.02, 3.69]
   inprocess     round 4: n=774 p50 1.1 p90 1.5 p99 2.7 max 10.4; statuses {200: 650, 403: 124}; errors 0; load [5.68, 4.17, 3.75] -> [5.87, 4.23, 3.77]
   inprocess     round 5: n=774 p50 1.1 p90 1.5 p99 3.0 max 12.8; statuses {200: 650, 403: 124}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   inprocess     pooled (5 rounds): n=3870 p50 1.1 p90 1.5 p99 2.7 max 22.0; answers 200 forwarded: 3250, 403 block: 620
   worker        round 1: n=774 p50 1.2 p90 1.7 p99 2.7 max 7.2; statuses {200: 650, 403: 124}; errors 0; load [3.77, 3.68, 3.57] -> [3.77, 3.68, 3.57]
   worker        round 2: n=774 p50 1.1 p90 1.6 p99 2.8 max 8.0; statuses {200: 650, 403: 124}; errors 0; load [4.46, 3.83, 3.62] -> [4.46, 3.83, 3.62]
   worker        round 3: n=774 p50 1.1 p90 1.5 p99 2.6 max 12.2; statuses {200: 650, 403: 124}; errors 0; load [5.16, 4.0, 3.68] -> [5.16, 4.0, 3.68]
   worker        round 4: n=774 p50 1.1 p90 1.5 p99 2.6 max 15.8; statuses {200: 650, 403: 124}; errors 0; load [5.87, 4.23, 3.77] -> [5.87, 4.23, 3.77]
   worker        round 5: n=774 p50 1.1 p90 1.5 p99 2.3 max 14.5; statuses {200: 650, 403: 124}; errors 0; load [5.51, 4.21, 3.77] -> [5.55, 4.24, 3.78]
   worker        pooled (5 rounds): n=3870 p50 1.1 p90 1.6 p99 2.7 max 15.8; answers 200 forwarded: 3250, 403 block: 620
   inprocess-pl2 round 1: n=774 p50 1.7 p90 2.4 p99 4.5 max 8.8; statuses {200: 650, 403: 124}; errors 0; load [3.77, 3.68, 3.57] -> [3.77, 3.68, 3.57]
   inprocess-pl2 round 2: n=774 p50 1.6 p90 2.2 p99 4.2 max 6.9; statuses {200: 650, 403: 124}; errors 0; load [4.46, 3.83, 3.62] -> [4.43, 3.83, 3.62]
   inprocess-pl2 round 3: n=774 p50 1.5 p90 2.0 p99 4.2 max 10.8; statuses {200: 650, 403: 124}; errors 0; load [5.16, 4.0, 3.68] -> [5.16, 4.0, 3.68]
   inprocess-pl2 round 4: n=774 p50 1.4 p90 2.0 p99 4.0 max 11.4; statuses {200: 650, 403: 124}; errors 0; load [5.68, 4.17, 3.75] -> [5.68, 4.17, 3.75]
   inprocess-pl2 round 5: n=774 p50 1.5 p90 2.1 p99 4.3 max 12.9; statuses {200: 650, 403: 124}; errors 0; load [5.55, 4.24, 3.78] -> [5.55, 4.24, 3.78]
   inprocess-pl2 pooled (5 rounds): n=3870 p50 1.5 p90 2.2 p99 4.3 max 12.9; answers 200 forwarded: 3250, 403 block: 620
   added latency, difference of the pooled percentiles (target minus control), ms:
      inprocess     p50 +0.9  p90 +1.2  p99 +2.3
      worker        p50 +0.9  p90 +1.3  p99 +2.3
      inprocess-pl2 p50 +1.3  p90 +1.9  p99 +3.9
   added latency per request (same sample id, same round: target minus control), ms:
      inprocess     forwarded by the engine: n=3250 p50 0.9 p90 1.3 p99 2.4 max 21.8
      inprocess     blocked by a rule: n=620 p50 0.9 p90 1.3 p99 1.7 max 14.4
      inprocess     refused by the engine without a rule decision: n=0
      inprocess     pairs without two times: 0
      worker        forwarded by the engine: n=3250 p50 0.9 p90 1.4 p99 2.5 max 15.6
      worker        blocked by a rule: n=620 p50 1.0 p90 1.5 p99 1.7 max 12.0
      worker        refused by the engine without a rule decision: n=0
      worker        pairs without two times: 0
      inprocess-pl2 forwarded by the engine: n=3250 p50 1.3 p90 1.8 p99 4.1 max 12.7
      inprocess-pl2 blocked by a rule: n=620 p50 1.4 p90 2.2 p99 2.6 max 10.6
      inprocess-pl2 refused by the engine without a rule decision: n=0
      inprocess-pl2 pairs without two times: 0
== benign-browse-v1, 4 request(s) at a time
   control       round 1: n=774 p50 0.5 p90 0.7 p99 3.6 max 7.7; statuses {200: 774}; errors 0; load [3.79, 3.69, 3.57] -> [3.79, 3.69, 3.57]
   control       round 2: n=774 p50 0.5 p90 0.7 p99 0.9 max 6.6; statuses {200: 774}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   control       round 3: n=774 p50 0.5 p90 0.7 p99 1.0 max 6.8; statuses {200: 774}; errors 0; load [5.14, 4.04, 3.7] -> [5.14, 4.04, 3.7]
   control       round 4: n=774 p50 0.5 p90 0.7 p99 1.0 max 6.9; statuses {200: 774}; errors 0; load [5.56, 4.19, 3.76] -> [5.56, 4.19, 3.76]
   control       round 5: n=774 p50 0.5 p90 0.7 p99 0.9 max 6.0; statuses {200: 774}; errors 0; load [5.43, 4.23, 3.78] -> [5.43, 4.23, 3.78]
   control       pooled (5 rounds): n=3870 p50 0.5 p90 0.7 p99 1.0 max 7.7; answers 200 forwarded: 3870
   inprocess     round 1: n=774 p50 1.1 p90 1.9 p99 3.5 max 9.4; statuses {200: 650, 403: 124}; errors 0; load [3.79, 3.69, 3.57] -> [3.79, 3.69, 3.57]
   inprocess     round 2: n=774 p50 1.1 p90 1.9 p99 7.1 max 9.3; statuses {200: 650, 403: 124}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   inprocess     round 3: n=774 p50 1.0 p90 1.6 p99 2.6 max 9.3; statuses {200: 650, 403: 124}; errors 0; load [5.14, 4.04, 3.7] -> [5.14, 4.04, 3.7]
   inprocess     round 4: n=774 p50 1.0 p90 1.6 p99 2.7 max 8.6; statuses {200: 650, 403: 124}; errors 0; load [5.56, 4.19, 3.76] -> [5.56, 4.19, 3.76]
   inprocess     round 5: n=774 p50 1.0 p90 1.6 p99 2.9 max 7.1; statuses {200: 650, 403: 124}; errors 0; load [5.43, 4.23, 3.78] -> [5.43, 4.23, 3.78]
   inprocess     pooled (5 rounds): n=3870 p50 1.1 p90 1.7 p99 3.0 max 9.4; answers 200 forwarded: 3250, 403 block: 620
   worker        round 1: n=774 p50 1.2 p90 2.0 p99 4.0 max 10.4; statuses {200: 650, 403: 124}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   worker        round 2: n=774 p50 1.1 p90 1.8 p99 2.9 max 8.9; statuses {200: 650, 403: 124}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   worker        round 3: n=774 p50 1.1 p90 1.7 p99 2.8 max 7.7; statuses {200: 650, 403: 124}; errors 0; load [5.14, 4.04, 3.7] -> [5.14, 4.04, 3.7]
   worker        round 4: n=774 p50 1.1 p90 1.8 p99 6.8 max 20.8; statuses {200: 650, 403: 124}; errors 0; load [5.56, 4.19, 3.76] -> [5.56, 4.19, 3.76]
   worker        round 5: n=774 p50 1.1 p90 1.8 p99 2.9 max 7.4; statuses {200: 650, 403: 124}; errors 0; load [5.43, 4.23, 3.78] -> [5.43, 4.23, 3.78]
   worker        pooled (5 rounds): n=3870 p50 1.1 p90 1.8 p99 3.1 max 20.8; answers 200 forwarded: 3250, 403 block: 620
   inprocess-pl2 round 1: n=774 p50 1.7 p90 2.7 p99 5.6 max 8.3; statuses {200: 650, 403: 124}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   inprocess-pl2 round 2: n=774 p50 1.6 p90 2.4 p99 4.5 max 9.3; statuses {200: 650, 403: 124}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   inprocess-pl2 round 3: n=774 p50 1.7 p90 2.7 p99 8.0 max 21.6; statuses {200: 650, 403: 124}; errors 0; load [5.14, 4.04, 3.7] -> [5.14, 4.04, 3.7]
   inprocess-pl2 round 4: n=774 p50 1.6 p90 2.5 p99 6.7 max 19.1; statuses {200: 650, 403: 124}; errors 0; load [5.56, 4.19, 3.76] -> [5.56, 4.19, 3.76]
   inprocess-pl2 round 5: n=774 p50 1.5 p90 2.2 p99 4.6 max 7.2; statuses {200: 650, 403: 124}; errors 0; load [5.43, 4.23, 3.78] -> [5.43, 4.23, 3.78]
   inprocess-pl2 pooled (5 rounds): n=3870 p50 1.6 p90 2.5 p99 5.2 max 21.6; answers 200 forwarded: 3250, 403 block: 620
   added latency, difference of the pooled percentiles (target minus control), ms:
      inprocess     p50 +0.6  p90 +1.0  p99 +2.0
      worker        p50 +0.6  p90 +1.1  p99 +2.1
      inprocess-pl2 p50 +1.1  p90 +1.8  p99 +4.2
   added latency per request (same sample id, same round: target minus control), ms:
      inprocess     forwarded by the engine: n=3250 p50 0.6 p90 1.2 p99 2.2 max 8.5
      inprocess     blocked by a rule: n=620 p50 0.6 p90 1.1 p99 1.9 max 9.0
      inprocess     refused by the engine without a rule decision: n=0
      inprocess     pairs without two times: 0
      worker        forwarded by the engine: n=3250 p50 0.6 p90 1.3 p99 2.4 max 20.3
      worker        blocked by a rule: n=620 p50 0.8 p90 1.3 p99 2.1 max 20.4
      worker        refused by the engine without a rule decision: n=0
      worker        pairs without two times: 0
      inprocess-pl2 forwarded by the engine: n=3250 p50 1.1 p90 1.9 p99 4.1 max 20.9
      inprocess-pl2 blocked by a rule: n=620 p50 1.2 p90 2.1 p99 3.2 max 5.1
      inprocess-pl2 refused by the engine without a rule decision: n=0
      inprocess-pl2 pairs without two times: 0
== benign-browse-v1, 8 request(s) at a time
   control       round 1: n=774 p50 1.1 p90 1.6 p99 3.4 max 6.2; statuses {200: 774}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   control       round 2: n=774 p50 1.1 p90 1.7 p99 6.5 max 8.2; statuses {200: 774}; errors 0; load [5.16, 4.0, 3.68] -> [5.16, 4.0, 3.68]
   control       round 3: n=774 p50 1.0 p90 1.5 p99 6.4 max 8.1; statuses {200: 774}; errors 0; load [5.68, 4.17, 3.75] -> [5.68, 4.17, 3.75]
   control       round 4: n=774 p50 1.0 p90 1.5 p99 4.8 max 7.9; statuses {200: 774}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   control       round 5: n=774 p50 0.9 p90 1.3 p99 5.8 max 7.4; statuses {200: 774}; errors 0; load [5.55, 4.28, 3.8] -> [5.55, 4.28, 3.8]
   control       pooled (5 rounds): n=3870 p50 1.0 p90 1.5 p99 4.8 max 8.2; answers 200 forwarded: 3870
   inprocess     round 1: n=774 p50 1.6 p90 2.9 p99 7.5 max 8.5; statuses {200: 650, 403: 124}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   inprocess     round 2: n=774 p50 1.8 p90 2.9 p99 7.9 max 9.6; statuses {200: 650, 403: 124}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   inprocess     round 3: n=774 p50 1.7 p90 2.8 p99 14.3 max 15.5; statuses {200: 650, 403: 124}; errors 0; load [5.68, 4.17, 3.75] -> [5.68, 4.17, 3.75]
   inprocess     round 4: n=774 p50 1.6 p90 2.7 p99 7.8 max 9.8; statuses {200: 650, 403: 124}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   inprocess     round 5: n=774 p50 1.7 p90 2.8 p99 5.2 max 7.6; statuses {200: 650, 403: 124}; errors 0; load [5.55, 4.28, 3.8] -> [5.55, 4.28, 3.8]
   inprocess     pooled (5 rounds): n=3870 p50 1.7 p90 2.8 p99 7.4 max 15.5; answers 200 forwarded: 3250, 403 block: 620
   worker        round 1: n=774 p50 1.7 p90 2.7 p99 6.6 max 8.3; statuses {200: 647, 403: 101, 503: 26}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   worker        round 2: n=774 p50 1.6 p90 2.6 p99 6.8 max 8.3; statuses {200: 650, 403: 94, 503: 30}; errors 0; load [4.39, 3.83, 3.62] -> [4.39, 3.83, 3.62]
   worker        round 3: n=774 p50 1.8 p90 2.9 p99 14.0 max 15.7; statuses {200: 649, 403: 103, 503: 22}; errors 0; load [5.14, 4.04, 3.7] -> [5.68, 4.17, 3.75]
   worker        round 4: n=774 p50 1.7 p90 2.7 p99 6.9 max 8.2; statuses {200: 650, 403: 103, 503: 21}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   worker        round 5: n=774 p50 1.6 p90 2.5 p99 7.0 max 8.8; statuses {200: 649, 403: 95, 503: 30}; errors 0; load [5.55, 4.28, 3.8] -> [5.55, 4.28, 3.8]
   worker        pooled (5 rounds): n=3870 p50 1.7 p90 2.7 p99 7.2 max 15.7; answers 200 forwarded: 3245, 403 block: 496, 503 overload: 129
   inprocess-pl2 round 1: n=774 p50 2.5 p90 4.6 p99 12.1 max 14.0; statuses {200: 650, 403: 124}; errors 0; load [3.81, 3.69, 3.57] -> [3.81, 3.69, 3.57]
   inprocess-pl2 round 2: n=774 p50 2.1 p90 3.8 p99 7.2 max 8.6; statuses {200: 650, 403: 124}; errors 0; load [4.39, 3.83, 3.62] -> [5.16, 4.0, 3.68]
   inprocess-pl2 round 3: n=774 p50 2.2 p90 4.0 p99 9.5 max 11.8; statuses {200: 650, 403: 124}; errors 0; load [5.68, 4.17, 3.75] -> [5.68, 4.17, 3.75]
   inprocess-pl2 round 4: n=774 p50 1.9 p90 3.6 p99 6.3 max 7.0; statuses {200: 650, 403: 124}; errors 0; load [5.51, 4.21, 3.77] -> [5.51, 4.21, 3.77]
   inprocess-pl2 round 5: n=774 p50 2.1 p90 3.7 p99 7.9 max 9.1; statuses {200: 650, 403: 124}; errors 0; load [5.55, 4.28, 3.8] -> [5.55, 4.28, 3.8]
   inprocess-pl2 pooled (5 rounds): n=3870 p50 2.2 p90 4.0 p99 7.7 max 14.0; answers 200 forwarded: 3250, 403 block: 620
   added latency, difference of the pooled percentiles (target minus control), ms:
      inprocess     p50 +0.7  p90 +1.3  p99 +2.6
      worker        p50 +0.7  p90 +1.2  p99 +2.4
      inprocess-pl2 p50 +1.2  p90 +2.5  p99 +2.9
   added latency per request (same sample id, same round: target minus control), ms:
      inprocess     forwarded by the engine: n=3250 p50 0.7 p90 1.8 p99 3.7 max 14.9
      inprocess     blocked by a rule: n=620 p50 0.6 p90 1.5 p99 2.6 max 13.4
      inprocess     refused by the engine without a rule decision: n=0
      inprocess     pairs without two times: 0
      worker        forwarded by the engine: n=3245 p50 0.7 p90 1.7 p99 2.9 max 14.9
      worker        blocked by a rule: n=496 p50 0.8 p90 1.6 p99 2.3 max 3.2
      worker        refused by the engine without a rule decision: n=129 p50 -0.4 p90 0.1 p99 0.6 max 0.7; 503 overload: 129
      worker        pairs without two times: 0
      inprocess-pl2 forwarded by the engine: n=3250 p50 1.1 p90 2.9 p99 5.6 max 10.2
      inprocess-pl2 blocked by a rule: n=620 p50 1.2 p90 2.5 p99 3.9 max 5.1
      inprocess-pl2 refused by the engine without a rule decision: n=0
      inprocess-pl2 pairs without two times: 0
```

The first attempt (docs/logs/step28-latency-attempt1.txt) used
`tools/parsing-diff-gobackend` as the backend. That server waits 150 ms
on every connection for leftover bytes, so every forwarded request took
about 153 ms with or without the engine. It was stopped in round 1 and
gives no number:

```
# STOPPED BY HAND at 2026-11-28T18:54Z during round 1 (11 of 80 runs had finished; the round lines above are the ones the console had printed). This attempt gives no latency number.
# Reason: the backend, tools/parsing-diff-gobackend, waits 150 ms on every connection for leftover bytes (main.go, conn.SetReadDeadline 150 ms),
# so every forwarded request took about 153 ms, with or without the engine. Request times of the runs that finished (ms):
#   control-w1-r1-attacks-v0: n=1054 p50 152.7 p90 152.8 p99 153.5 max 160.0; statuses {200: 1054}
#   control-w1-r1-benign-browse-v1: n=774 p50 152.9 p90 153.4 p99 153.7 max 158.5; statuses {200: 774}
#   control-w8-r1-benign-browse-v1: n=774 p50 154.3 p90 156.6 p99 159.0 max 166.5; statuses {200: 774}
#   inprocess-pl2-w1-r1-attacks-v0: n=1054 p50 1.5 p90 2.9 p99 158.4 max 163.2; statuses {200: 30, 403: 1024}
#   inprocess-pl2-w1-r1-benign-browse-v1: n=774 p50 155.1 p90 160.4 p99 167.9 max 171.8; statuses {200: 650, 403: 124}
#   inprocess-w1-r1-attacks-v0: n=1054 p50 1.1 p90 5.4 p99 154.0 max 156.6; statuses {200: 100, 403: 954}
#   inprocess-w1-r1-benign-browse-v1: n=774 p50 155.6 p90 158.5 p99 163.0 max 163.8; statuses {200: 650, 403: 124}
#   inprocess-w8-r1-benign-browse-v1: n=774 p50 153.7 p90 154.9 p99 158.9 max 160.6; statuses {200: 650, 403: 124}
#   worker-w1-r1-attacks-v0: n=1054 p50 1.2 p90 5.8 p99 159.3 max 161.2; statuses {200: 100, 403: 954}
#   worker-w1-r1-benign-browse-v1: n=774 p50 156.3 p90 159.3 p99 163.9 max 165.9; statuses {200: 650, 403: 124}
#   worker-w8-r1-benign-browse-v1: n=774 p50 153.9 p90 155.3 p99 158.8 max 165.0; statuses {200: 646, 403: 117, 503: 11}
# The measurement was repeated with tools/latency-backend: docs/logs/step28-latency.txt.
```

NOT MEASURED for A6: a load generator that is not the bottleneck; more
than 8 at a time; many client addresses; bodies larger than those of the
two datasets; the engine in `DetectionOnly`; worker mode at PL2; a
backend with its own latency; another host; a network between the parts;
memory and CPU of the engine.

## T5. Everything measured before, on the step-28 engine

Same binary as T2 to T4 (sha256 0ed01b59...4c793a75; the logs name commit
e257a8b because that was HEAD, engine/ unchanged since 94b4df5). The
engine now writes one `mode` event per start and, in `DetectionOnly`,
`would_block` events; neither changes an answer.

Our own datasets, in-process and worker, PL1 and PL2, against the step-27
runs per sample id (rule 32): status, worst-case set, rule-id sets.

```
# step-28: own datasets on the step-28 engine against the step-27 runs, per sample id (rule 32)
# 2026-11-28T19:01:00Z git e257a8b73bf1917e0e68b8459386203e073a95b3
== attacks-v0 PL1 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/attacks-v0-inprocess-pl1 docs/logs/runs/s28-own/attacks-v0-inprocess-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-v0 PL1 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/attacks-v0-worker-pl1 docs/logs/runs/s28-own/attacks-v0-worker-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-v0 PL2 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/attacks-v0-inprocess-pl2 docs/logs/runs/s28-own/attacks-v0-inprocess-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-v0 PL2 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/attacks-v0-worker-pl2 docs/logs/runs/s28-own/attacks-v0-worker-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-ct-v0 PL1 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/attacks-ct-v0-inprocess-pl1 docs/logs/runs/s28-own/attacks-ct-v0-inprocess-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-ct-v0 PL1 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/attacks-ct-v0-worker-pl1 docs/logs/runs/s28-own/attacks-ct-v0-worker-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-ct-v0 PL2 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/attacks-ct-v0-inprocess-pl2 docs/logs/runs/s28-own/attacks-ct-v0-inprocess-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-ct-v0 PL2 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/attacks-ct-v0-worker-pl2 docs/logs/runs/s28-own/attacks-ct-v0-worker-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== encoding-diff-v0 PL1 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/encoding-diff-v0-inprocess-pl1 docs/logs/runs/s28-own/encoding-diff-v0-inprocess-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== encoding-diff-v0 PL1 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/encoding-diff-v0-worker-pl1 docs/logs/runs/s28-own/encoding-diff-v0-worker-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== encoding-diff-v0 PL2 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/encoding-diff-v0-inprocess-pl2 docs/logs/runs/s28-own/encoding-diff-v0-inprocess-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== encoding-diff-v0 PL2 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/encoding-diff-v0-worker-pl2 docs/logs/runs/s28-own/encoding-diff-v0-worker-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== benign-browse-v1 PL1 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/benign-browse-v1-inprocess-pl1 docs/logs/runs/s28-own/benign-browse-v1-inprocess-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== benign-browse-v1 PL1 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/benign-browse-v1-worker-pl1 docs/logs/runs/s28-own/benign-browse-v1-worker-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== benign-browse-v1 PL2 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/benign-browse-v1-inprocess-pl2 docs/logs/runs/s28-own/benign-browse-v1-inprocess-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== benign-browse-v1 PL2 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/benign-browse-v1-worker-pl2 docs/logs/runs/s28-own/benign-browse-v1-worker-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== benign-hard-v0 PL1 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/benign-hard-v0-inprocess-pl1 docs/logs/runs/s28-own/benign-hard-v0-inprocess-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== benign-hard-v0 PL1 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/benign-hard-v0-worker-pl1 docs/logs/runs/s28-own/benign-hard-v0-worker-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== benign-hard-v0 PL2 inprocess (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/benign-hard-v0-inprocess-pl2 docs/logs/runs/s28-own/benign-hard-v0-inprocess-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== benign-hard-v0 PL2 worker (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-own/benign-hard-v0-worker-pl2 docs/logs/runs/s28-own/benign-hard-v0-worker-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
# rule-id sets per sample, step-27 runs (a) against step-28 runs (b)
# .venv/bin/python tools/step25_ruleid_diff.py docs/logs/runs/s27-own docs/logs/runs/s28-own <20 runs>
== attacks-v0-inprocess-pl1: samples with an audit entry a=954 b=954; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-v0-worker-pl1: samples with an audit entry a=954 b=954; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-v0-inprocess-pl2: samples with an audit entry a=1024 b=1024; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-v0-worker-pl2: samples with an audit entry a=1024 b=1024; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-ct-v0-inprocess-pl1: samples with an audit entry a=292 b=292; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-ct-v0-worker-pl1: samples with an audit entry a=292 b=292; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-ct-v0-inprocess-pl2: samples with an audit entry a=313 b=313; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-ct-v0-worker-pl2: samples with an audit entry a=313 b=313; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== encoding-diff-v0-inprocess-pl1: samples with an audit entry a=137 b=137; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== encoding-diff-v0-worker-pl1: samples with an audit entry a=137 b=137; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== encoding-diff-v0-inprocess-pl2: samples with an audit entry a=147 b=147; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== encoding-diff-v0-worker-pl2: samples with an audit entry a=147 b=147; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== benign-browse-v1-inprocess-pl1: samples with an audit entry a=124 b=124; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== benign-browse-v1-worker-pl1: samples with an audit entry a=124 b=124; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== benign-browse-v1-inprocess-pl2: samples with an audit entry a=124 b=124; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== benign-browse-v1-worker-pl2: samples with an audit entry a=124 b=124; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== benign-hard-v0-inprocess-pl1: samples with an audit entry a=22 b=22; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== benign-hard-v0-worker-pl1: samples with an audit entry a=22 b=22; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== benign-hard-v0-inprocess-pl2: samples with an audit entry a=78 b=78; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== benign-hard-v0-worker-pl2: samples with an audit entry a=78 b=78; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== total samples with a different rule-id set: 0
```

Rule 29 for one of the 20 runs, and its stats after the run (rule 50):

```
== attacks-v0-inprocess-pl1 rule29 2026-11-28T19:00:06Z load: load averages: 2.80 3.73 3.69: {"backend_url":"http://127.0.0.1:13004","rule_engine":"On","blocking_paranoia":1,"detection_paranoia":1,"max_body_bytes":13107200,"max_inspected_bytes":131072,"engine_time_budget_ms":2000,"rules_dir":"/Users/ivan/work/kortex-shield-next/engine/crs","listen_addr":"127.0.0.1:8097","events_file":"/Users/ivan/work/kortex-shield-next/out/s22-s28-attacks-v0-inprocess-pl1.events.jsonl","audit_log":"/Users/ivan/work/kortex-shield-next/out/s22-s28-attacks-v0-inprocess-pl1.audit.log","allowed_methods":"GET HEAD POST OPTIONS","max_inflight_body":8,"max_inflight_body_large":2,"body_lane_threshold":65536,"worker_mode":false,"client_max_inflight":0,"client_max_inflight_small":4,"client_max_inflight_large":1,"request_body_target_updates":165,"error_log":"","crs_test_setup":false,"head_timeout_ms":30000,"max_pending_heads":256,"xml_attr_inspect":false,"fail_mode":"closed","test_fault":false}
== attacks-v0-inprocess-pl1 stats after run: {"inflight_small":0,"inflight_large":0,"abandoned_running":0,"kills":0,"overloads":0,"refused_before_inspection":0,"penalised_clients":0,"client_inflight_small":0,"client_inflight_large":0,"workers":{"pool":0,"busy":0,"spares":0,"recycled":0,"spawning":0,"deaths":0},"pending_heads":0}
```

Rates (unchanged from baseline v2.0; natural benign and hard benign are
kept apart, rule 14; in-sample labels and rule 18 lists as printed). The
in-process runs of docs/logs/step28-own-summary.txt, then its in-process
against worker comparison (0 differences, so the worker runs have the
same numbers):

```
== PL1: rates and counts per run
attacks-v0-inprocess-pl1: requests 1054, distinct payloads 527; outcomes: waf_block 954, waf_pass 100
    recall best case (only waf_block) 954/1054 = 90.51%; worst case (every outcome that is not a pass) 954/1054 = 90.51%  [IN-SAMPLE for the REQUEST_BODY target choice of step 18]
    per family, blocked of requests: command-injection 224/300, path-traversal 298/300, sqli 132/154, xss 300/300
    rule 18: 954 audit entries; rule ids in >=20% of them: 949110=954, 930120=318, 941390=310, 941120=302, 941100=290, 941160=250, 930100=234
attacks-ct-v0-inprocess-pl1: requests 320, distinct payloads 40; outcomes: waf_block 292, waf_pass 28
    recall best case (only waf_block) 292/320 = 91.25%; worst case (every outcome that is not a pass) 292/320 = 91.25%  [IN-SAMPLE for the REQUEST_BODY target choice of step 18]
    per family, blocked of requests: command-injection 59/80, path-traversal 80/80, sqli 73/80, xss 80/80
    rule 18: 292 audit entries; rule ids in >=20% of them: 949110=292, 941390=88, 941120=80, 930120=80, 942100=72, 941100=72, 930100=72, 941160=64
encoding-diff-v0-inprocess-pl1: requests 192, distinct payloads 16; outcomes: error 10, waf_block 137, waf_pass 45
    blocked 137 of 192; not passed 147 of 192 (chosen cases: counts, not a rate, rule 35)
    per family, blocked of requests: command-injection 24/48, path-traversal 40/48, sqli 37/48, xss 36/48
    rule 18: 137 audit entries; rule ids in >=20% of them: 949110=137, 930120=40, 942100=37, 941160=36, 941120=36, 941100=36, 930100=30
benign-browse-v1-inprocess-pl1: requests 774, distinct endpoints 313; outcomes: waf_block 124, waf_pass 650
    potential false positives (natural benign, held-out): best case (only waf_block) 124/774 = 16.02%; worst case (every outcome that is not a pass) 124/774 = 16.02%
    rule 18: 124 audit entries; rule ids in >=20% of them: 949110=124, 911100=120
benign-hard-v0-inprocess-pl1: requests 180, distinct endpoints 2; outcomes: waf_block 22, waf_pass 158
    potential false positives (hard benign, held-out): best case (only waf_block) 22/180 = 12.22%; worst case (every outcome that is not a pass) 22/180 = 12.22%
    rule 18: 22 audit entries; rule ids in >=20% of them: 949110=22, 932260=10, 942100=6, 932235=6
== PL2: rates and counts per run
attacks-v0-inprocess-pl2: requests 1054, distinct payloads 527; outcomes: waf_block 1024, waf_pass 30
    recall best case (only waf_block) 1024/1054 = 97.15%; worst case (every outcome that is not a pass) 1024/1054 = 97.15%  [IN-SAMPLE for the REQUEST_BODY target choice of step 18]
    per family, blocked of requests: command-injection 276/300, path-traversal 300/300, sqli 148/154, xss 300/300
    rule 18: 1024 audit entries; rule ids in >=20% of them: 949110=1024, 930120=318, 941390=310, 941120=302, 942370=294, 941100=290, 942520=278, 941160=250, 932236=248, 941320=244, 930100=234
attacks-ct-v0-inprocess-pl2: requests 320, distinct payloads 40; outcomes: waf_block 313, waf_pass 7
    recall best case (only waf_block) 313/320 = 97.81%; worst case (every outcome that is not a pass) 313/320 = 97.81%  [IN-SAMPLE for the REQUEST_BODY target choice of step 18]
    per family, blocked of requests: command-injection 73/80, path-traversal 80/80, sqli 80/80, xss 80/80
    rule 18: 313 audit entries; rule ids in >=20% of them: 949110=313, 942520=128, 942370=104, 941390=88, 932240=80, 941120=80, 941320=80, 930120=80, 942430=73, 942100=72, 941100=72, 930100=72, 942180=64, 941160=64
encoding-diff-v0-inprocess-pl2: requests 192, distinct payloads 16; outcomes: error 10, waf_block 147, waf_pass 35
    blocked 147 of 192; not passed 157 of 192 (chosen cases: counts, not a rate, rule 35)
    per family, blocked of requests: command-injection 34/48, path-traversal 40/48, sqli 37/48, xss 36/48
    rule 18: 147 audit entries; rule ids in >=20% of them: 949110=147, 942520=73, 942430=60, 942370=54, 920230=41, 930120=40, 942100=37, 942180=36, 941160=36, 941120=36, 941100=36, 930100=30
benign-browse-v1-inprocess-pl2: requests 774, distinct endpoints 313; outcomes: waf_block 124, waf_pass 650
    potential false positives (natural benign, held-out): best case (only waf_block) 124/774 = 16.02%; worst case (every outcome that is not a pass) 124/774 = 16.02%
    rule 18: 124 audit entries; rule ids in >=20% of them: 949110=124, 911100=120
benign-hard-v0-inprocess-pl2: requests 180, distinct endpoints 2; outcomes: waf_block 78, waf_pass 102
    potential false positives (hard benign, held-out): best case (only waf_block) 78/180 = 43.33%; worst case (every outcome that is not a pass) 78/180 = 43.33%
    rule 18: 78 audit entries; rule ids in >=20% of them: 949110=78, 932236=34, 931130=16
== parity per sample id: in-process against worker (patched engine)
attacks-v0 PL1
    in-process against worker: 1054 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
attacks-ct-v0 PL1
    in-process against worker: 320 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
encoding-diff-v0 PL1
    in-process against worker: 192 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-browse-v1 PL1
    in-process against worker: 774 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-hard-v0 PL1
    in-process against worker: 180 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
attacks-v0 PL2
    in-process against worker: 1054 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
attacks-ct-v0 PL2
    in-process against worker: 320 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
encoding-diff-v0 PL2
    in-process against worker: 192 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-browse-v1 PL2
    in-process against worker: 774 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-hard-v0 PL2
    in-process against worker: 180 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
[the two DIAGNOSTIC sections of the tool (stock coraza, numeric Host) print NOT MEASURED: those runs were not repeated in this step]
```

wcp (benign-labelled external traffic; every block is a potential false
positive, rule 46), in-process and worker, and per sample against the
step-27 runs:

```
== rate table (benign-labelled external traffic; every block is a potential false positive)
benign-wcp-v0 PL1 inprocess: n=20000 waf_block=2184 waf_deny_status=52 inconsistent=0 error=1 waf_fail_closed_413=28 waf_fail_closed_415=19 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=17716 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 2184/20000 = 10.92%; worst case (all flagged) 2284/20000 = 11.42%
benign-wcp-v0 PL1 worker: n=20000 waf_block=2184 waf_deny_status=52 inconsistent=0 error=1 waf_fail_closed_413=28 waf_fail_closed_415=19 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=17716 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 2184/20000 = 10.92%; worst case (all flagged) 2284/20000 = 11.42%
benign-wcp-v0 PL1 rule-id sets, in-process vs worker: 0 ids differ of 20000
benign-wcp-v0 PL2 inprocess: n=20000 waf_block=8866 waf_deny_status=52 inconsistent=1 error=1 waf_fail_closed_413=28 waf_fail_closed_415=19 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=11033 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 8866/20000 = 44.33%; worst case (all flagged) 8967/20000 = 44.84%
benign-wcp-v0 PL2 worker: n=20000 waf_block=8866 waf_deny_status=52 inconsistent=1 error=1 waf_fail_closed_413=28 waf_fail_closed_415=19 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=11033 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 8866/20000 = 44.33%; worst case (all flagged) 8967/20000 = 44.84%
benign-wcp-v0 PL2 rule-id sets, in-process vs worker: 0 ids differ of 20000
benign-wcp-v1 PL1 inprocess: n=10000 waf_block=1091 waf_deny_status=25 inconsistent=0 error=0 waf_fail_closed_413=17 waf_fail_closed_415=0 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=8867 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 1091/10000 = 10.91%; worst case (all flagged) 1133/10000 = 11.33%
benign-wcp-v1 PL1 worker: n=10000 waf_block=1091 waf_deny_status=25 inconsistent=0 error=0 waf_fail_closed_413=17 waf_fail_closed_415=0 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=8867 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 1091/10000 = 10.91%; worst case (all flagged) 1133/10000 = 11.33%
benign-wcp-v1 PL1 rule-id sets, in-process vs worker: 0 ids differ of 10000
benign-wcp-v1 PL2 inprocess: n=10000 waf_block=4438 waf_deny_status=25 inconsistent=0 error=0 waf_fail_closed_413=17 waf_fail_closed_415=0 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=5520 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 4438/10000 = 44.38%; worst case (all flagged) 4480/10000 = 44.80%
benign-wcp-v1 PL2 worker: n=10000 waf_block=4438 waf_deny_status=25 inconsistent=0 error=0 waf_fail_closed_413=17 waf_fail_closed_415=0 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=5520 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 4438/10000 = 44.38%; worst case (all flagged) 4480/10000 = 44.80%
benign-wcp-v1 PL2 rule-id sets, in-process vs worker: 0 ids differ of 10000
== step-27 (docs/logs/runs/s27-parity, in-process) against step-28 (docs/logs/runs/s28-parity, in-process), per sample
benign-wcp-v0 PL1: 20000 ids; status diffs 0; outcome diffs 0; rule-id set diffs 0
benign-wcp-v0 PL2: 20000 ids; status diffs 0; outcome diffs 0; rule-id set diffs 0
benign-wcp-v1 PL1: 10000 ids; status diffs 0; outcome diffs 0; rule-id set diffs 0
benign-wcp-v1 PL2: 10000 ids; status diffs 0; outcome diffs 0; rule-id set diffs 0
S28-PARITY-DONE
```

attacks-v1 (held-out, frozen), and per sample against the step-27 runs:

```
# Step-28: attacks-v1 on the engine, blocking, PL1 and PL2, in-process and worker
== 2026-11-28T19:01:01Z, macOS 27.0 Darwin 27.0.0 arm64, go version go1.27.4 darwin/arm64, Python 3.15.2, load at start: load averages: 3.23 3.69 3.68
== git e257a8b73bf1917e0e68b8459386203e073a95b3, tracked paths changed in the working tree: 2, under engine/: 0
== manifest data/attacks-v1/manifest.jsonl sha256 7a82a51622e311f26f00fffff1f39b718f1528d907a20da89e30372cc6723066 (frozen: 7a82a51622e311f26f00fffff1f39b718f1528d907a20da89e30372cc6723066), 2670 requests
== engine binary sha256 0ed01b5918a670148d46ab101cd8d60e40cdb67693eb8f87c981c9d24c793a75 built from e257a8b73bf1917e0e68b8459386203e073a95b3 with go version go1.27.4 darwin/arm64
waf_block: 2214
waf_pass: 456
waf_block: 2214
waf_pass: 456
== diff attacks-v1 PL1 (a=inprocess b=worker):
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
waf_block: 2444
waf_pass: 226
waf_block: 2444
waf_pass: 226
== diff attacks-v1 PL2 (a=inprocess b=worker):
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
# step-28: attacks-v1 on the step-28 engine against the step-27 runs, per sample id (rule 32)
# 2026-11-28T19:01:25Z git e257a8b73bf1917e0e68b8459386203e073a95b3
== attacks-v1-inprocess-pl1 (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-attacks-v1/attacks-v1-inprocess-pl1 docs/logs/runs/s28-attacks-v1/attacks-v1-inprocess-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-v1-worker-pl1 (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-attacks-v1/attacks-v1-worker-pl1 docs/logs/runs/s28-attacks-v1/attacks-v1-worker-pl1
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-v1-inprocess-pl2 (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-attacks-v1/attacks-v1-inprocess-pl2 docs/logs/runs/s28-attacks-v1/attacks-v1-inprocess-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
== attacks-v1-worker-pl2 (a=step-27 b=step-28):
# .venv/bin/python tools/step21_engine_diff.py docs/logs/runs/s27-attacks-v1/attacks-v1-worker-pl2 docs/logs/runs/s28-attacks-v1/attacks-v1-worker-pl2
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
# rule-id sets per sample, step-27 runs (a) against step-28 runs (b)
== attacks-v1-inprocess-pl1: samples with an audit entry a=2214 b=2214; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-v1-worker-pl1: samples with an audit entry a=2214 b=2214; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-v1-inprocess-pl2: samples with an audit entry a=2444 b=2444; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== attacks-v1-worker-pl2: samples with an audit entry a=2444 b=2444; rule-id set differs for 0; ids gained in b: none; ids lost in b: none
== total samples with a different rule-id set: 0
```

The CRS v4.25.2 regression suite (A1), in-process and worker, against the
step-27 runs per test:

```
# Step-25: CRS v4.25.2 regression suite, runs: engine-strict engine-worker
== 2026-11-28T19:01:25Z, macOS 27.0 Darwin 27.0.0 arm64, go version go1.27.4 darwin/arm64, load at start: load averages: 4.07 3.86 3.74
## run engine-strict: engine, in-process, no overrides
== engine-strict rule29 2026-11-28T19:01:27Z load: load averages: 4.07 3.86 3.74: {"backend_url":"http://127.0.0.1:13025","rule_engine":"DetectionOnly","blocking_paranoia":4,"detection_paranoia":4,"max_body_bytes":13107200,"max_inspected_bytes":131072,"engine_time_budget_ms":2000,"rules_dir":"/Users/ivan/work/kortex-shield-next/engine/crs","listen_addr":"127.0.0.1:18025","events_file":"/Users/ivan/work/kortex-shield- [...]
== engine-strict attempt 1: go-ftw aborted (exit 1, 'Error: retry-once') at test 959100-1, which failed twice; counted as failed, excluded, run restarted
== engine-strict attempt 2: go-ftw aborted (exit 1, 'Error: retry-once') at test 959100-3, which failed twice; counted as failed, excluded, run restarted
== engine-strict: tests listed 4987, run 4987, passed 4862, failed 125, ignored 0, skipped 0, forced-pass 0, forced-fail 0; pass rate (denominator: every test go-ftw lists as run, the ones that stopped it included) 4862/4987 = 97.49%; 2 of the failed tests stopped go-ftw (retry_once, failed twice) and were excluded from the restart: 959100-1 959100-3
== failed by rule file prefix: 901: 4, 920: 25, 922: 3, 932: 4, 942: 11, 950: 9, 951: 20, 952: 9, 953: 9, 954: 7, 955: 10, 956: 12, 959: 2
## run engine-worker: engine, worker mode, no overrides
== engine-worker rule29 2026-11-28T19:01:58Z load: load averages: 3.75 3.80 3.72: {"backend_url":"http://127.0.0.1:13025","rule_engine":"DetectionOnly","blocking_paranoia":4,"detection_paranoia":4,"max_body_bytes":13107200,"max_inspected_bytes":131072,"engine_time_budget_ms":2000,"rules_dir":"/Users/ivan/work/kortex-shield-next/engine/crs","listen_addr":"127.0.0.1:18025","events_file":"/Users/ivan/work/kortex-shield- [...]
== engine-worker attempt 1: go-ftw aborted (exit 1, 'Error: retry-once') at test 959100-1, which failed twice; counted as failed, excluded, run restarted
== engine-worker attempt 2: go-ftw aborted (exit 1, 'Error: retry-once') at test 959100-3, which failed twice; counted as failed, excluded, run restarted
== engine-worker: tests listed 4987, run 4987, passed 4862, failed 125, ignored 0, skipped 0, forced-pass 0, forced-fail 0; pass rate (denominator: every test go-ftw lists as run, the ones that stopped it included) 4862/4987 = 97.49%; 2 of the failed tests stopped go-ftw (retry_once, failed twice) and were excluded from the restart: 959100-1 959100-3
== failed by rule file prefix: 901: 4, 920: 25, 922: 3, 932: 4, 942: 11, 950: 9, 951: 20, 952: 9, 953: 9, 954: 7, 955: 10, 956: 12, 959: 2
== done 2026-11-28T19:02:29Z, load: load averages: 3.83 3.82 3.73
# step-28: the CRS v4.25.2 regression suite on the step-28 engine against the step-27 runs, per test
# 2026-11-28T19:02:30Z git e257a8b73bf1917e0e68b8459386203e073a95b3
$ .venv/bin/python tools/step25_ftw_summary.py diff docs/logs/runs/s27-ftw/engine-strict docs/logs/runs/s28-ftw/engine-strict
== engine-strict against engine-strict: 4987 test ids in the union, 0 with a different result, 0 with the same result and a different logged rule-id set
$ .venv/bin/python tools/step25_ftw_summary.py diff docs/logs/runs/s27-ftw/engine-worker docs/logs/runs/s28-ftw/engine-worker
== engine-worker against engine-worker: 4987 test ids in the union, 0 with a different result, 0 with the same result and a different logged rule-id set
```

The parsing differential (A3), 158 cases, PL1 and PL2, against the final
step-27 run:

```
# step-28: the 158 cases of the parsing differential, step-27 final run (before) against the step-28 engine (after); 2026-11-28T19:00:04Z git e257a8b73bf1917e0e68b8459386203e073a95b3
# PL1: .venv/bin/python tools/step24_parsing_compare.py docs/logs/runs/s27-parsing-diff/pl1/results.jsonl docs/logs/runs/s28-parsing-diff/pl1/results.jsonl
== cases in both runs: 158; in one run only: 0
== engine in front of the python backend: answer changed in 0 of 158 cases, unchanged in 158
== disagreement classes against the python backend changed in 0 of 158 cases
== engine in front of the go backend: answer changed in 0 of 158 cases, unchanged in 158
== disagreement classes against the go backend changed in 0 of 158 cases
== before: refused with no kortex marker: 0
== after: refused with no kortex marker: 0
# PL2: .venv/bin/python tools/step24_parsing_compare.py docs/logs/runs/s27-parsing-diff/pl2/results.jsonl docs/logs/runs/s28-parsing-diff/pl2/results.jsonl
== cases in both runs: 158; in one run only: 0
== engine in front of the python backend: answer changed in 0 of 158 cases, unchanged in 158
== disagreement classes against the python backend changed in 0 of 158 cases
== engine in front of the go backend: answer changed in 0 of 158 cases, unchanged in 158
== disagreement classes against the go backend changed in 0 of 158 cases
== before: refused with no kortex marker: 0
== after: refused with no kortex marker: 0
# .venv/bin/python tools/step27_diff_classes.py docs/logs/runs/s28-parsing-diff/pl1/results.jsonl docs/logs/runs/s28-parsing-diff/pl2/results.jsonl
== docs/logs/runs/s28-parsing-diff/pl1/results.jsonl: 158 cases
   go: canary-in-file-part 1, canary-reaches-parser 1, engine-refuses-backend-accepts 93
   node: engine-forwards-backend-refuses 9, engine-refuses-backend-accepts 91, view-differs 1
   python: canary-in-file-part 1, canary-reaches-parser 1, engine-refuses-backend-accepts 122, view-differs 4
   two requests in one write (second-request-served means more than one answer or a pass event for the second):
   second-request-served: 0 cases
== docs/logs/runs/s28-parsing-diff/pl2/results.jsonl: 158 cases
   go: canary-in-file-part 1, canary-reaches-parser 1, engine-refuses-backend-accepts 93
   node: engine-forwards-backend-refuses 9, engine-refuses-backend-accepts 91, view-differs 1
   python: canary-in-file-part 1, canary-reaches-parser 1, engine-refuses-backend-accepts 122, view-differs 4
   two requests in one write (second-request-served means more than one answer or a pass event for the second):
   second-request-served: 0 cases
```

So A1 (failing, 4,862 of 4,987), A3 (failing on the default configuration,
1 of 62 body cases), the attacks-v1 recall (2,214 and 2,444 of 2,670) and
every dataset rate stand unchanged on the step-28 engine.

## Final suites

Go, engine at the final commit:

```
== 2026-11-28T19:22:51Z git 47c15165ce5b50e3ccfff37de2965cebfd2f4e8f, tracked paths changed under engine/: 0; go version go1.27.4 darwin/arm64 load at start: load averages: 3.76 4.30 4.45
$ go test -count=1 -v -timeout 900s ./...
PASS
ok  	kortexshield/engine	91.821s
== exit 0 2026-11-28T19:24:24Z load at end: load averages: 4.98 4.73 4.60
87 PASS / 0 FAIL / 7 SKIP
```

Go with the wcp fixture body (the engine changed, so the fixture tests are
run again):

```
== 2026-11-28T19:24:44Z git 47c15165ce5b50e3ccfff37de2965cebfd2f4e8f, tracked paths changed under engine/: 0; go version go1.27.4 darwin/arm64 load at start: load averages: 4.91 4.73 4.60
$ KORTEX_TEST_WCP_BODY=<fixture> go test -count=1 -v -timeout 900s ./...
PASS
ok  	kortexshield/engine	352.654s
== exit 0 2026-11-28T19:30:37Z load at end: load averages: 4.24 4.94 4.78
92 PASS / 0 FAIL / 2 SKIP
```

Skipped tests, with their reasons, in the fixture run (two are the
DIAGNOSTIC tests of this step):

```
--- SKIP: TestDiagT3dLateWorkerStart (0.00s)
--- SKIP: TestDiagWorkersKilledFromOutside (0.00s)
```

Lines of a process that found its test directory gone, in the Go suite
logs of step 27 and of this step:

```
docs/logs/step27-t6-go-test.log: lines starting 'worker:' with 'no such file': 5; lines 'kortex-engine: events open failed': 0
docs/logs/step27-t6-go-test-with-fixture.log: lines starting 'worker:' with 'no such file': 5; lines 'kortex-engine: events open failed': 3
docs/logs/step28-t6-go-test.log: lines starting 'worker:' with 'no such file': 0; lines 'kortex-engine: events open failed': 0
docs/logs/step28-t6-go-test-with-fixture.log: lines starting 'worker:' with 'no such file': 0; lines 'kortex-engine: events open failed': 3
```

The late-worker lines are gone (5 to 0 in both suites). The 3 lines
`kortex-engine: events open failed` of the fixture run are something
else and are unchanged: the engines of E16, E17 and E19 write an event
after their test has ended and its directory is removed (the in-process
inspection those tests leave running). Not a worker, not touched by E67,
not fixed in this step; listed under Questions.

pytest:

```
== 2026-11-28T19:30:37Z git 47c15165ce5b50e3ccfff37de2965cebfd2f4e8f Python 3.15.2 load at start: load averages: 4.24 4.94 4.78
$ .venv/bin/python -m pytest -q
......................................................................ss [ 25%]
..s..................................................................... [ 50%]
........................................................................ [ 75%]
....................................................................----------------------------------------
.Exception occurred during processing of request from ('127.0.0.1', 61968)
..  [100%]
284 passed, 4 skipped in 62.29s (0:01:02)
== exit 0 2026-11-28T19:31:40Z load at end: load averages: 3.34 4.63 4.68
```

Pre-push scan (rules 25, 51) over the commits of this step:

```
$ bash tools/prepush_scan.sh --range origin/main..HEAD | grep -v "large file"   (the 13 commits of this step before the last one; 13 informational "large file" notes left out, none over the 5 MB limit [...]
prepush: OK, 517 blob(s) in origin/main..HEAD scanned
$ bash tools/prepush_scan.sh   (staged: the files of the last commit, without this report)
prepush: OK, 8 staged path(s) scanned
```

- Deviations from instructions:

1. The plan's T1 experiment was "50 runs before and 50 after, worker
   released at the moment the test ends". Released at cleanup time the
   failure did not show (0 of 550 runs before the fix), so the release
   time was swept instead (2 to 20 ms before the end; 12 failures in 450
   runs between 3.5 and 4.5 ms). Both readings are in the log.
2. The plan's T2 compared the shadow runs with the blocking runs of step
   27. They were compared with blocking runs made by the same script on
   the same engine binary; step 27's runs are compared with the step-28
   engine in T5 (0 differences), which closes the chain.
3. E73 was not in the plan. The first shadow run found the difference; the
   failing test was committed before the fix (7928e84, then 94b4df5), but
   its design note went in with the fix, not before it. The first run is
   kept as docs/logs/step28-shadow-run1.txt and gives no A5 number.
4. The mode-flip run was made on engine 61e65ad, before the E73 fix. The
   `mode` events are not touched by that fix; the flip was not repeated.
5. The plan's T4 named the Python stub as the backend. A Go backend was
   used, and the first choice of Go backend was wrong (150 ms wait per
   connection); that attempt was stopped and its log kept. The backend
   actually used, `tools/latency-backend`, was written after the plan and
   is described in the plan's addendum, which was committed after the
   run, not before. The Python stub was not measured.
6. A third load level (4 at a time) was added, and PL2 was measured in
   every round instead of once.
7. Two DIAGNOSTIC tests live in the Go suite and are skipped unless an
   environment variable is set (`TestDiagT3dLateWorkerStart`,
   `TestDiagWorkersKilledFromOutside`); they produce no baseline number.
   One DIAGNOSTIC kill run was made on the engine before the T3 change, to
   show the old behaviour.
8. `main` now closes the worker pool on SIGTERM and SIGINT and exits 0.
   It was in the design note; it has no test of its own (E67 tests the
   pool, not the signal handler).
9. The latency summary tool was changed after the run (refusals counted
   apart from rule blocks, pooled answers shown) and the summary printed
   again from the same run files; the log says so.
10. A7 says "per-site". The engine serves one backend per process, so the
    setting is per process. Nothing per site inside one process was built.
11. A7 says "kill the engine". The kill runs kill the worker processes
    (the part that inspects); the engine process itself was killed once,
    and that case is reported as not met.
12. Rule 13 (container force-recreated before each run): there is no
    container on this host; each run starts a fresh engine process, as in
    steps 22 to 27.

- UNVERIFIED items:

1. That the step-25 failure of `TestT3dWorkerRecycleAfterN` was the late
   worker: HYPOTHESIS (T1). The mechanism is proven; the step-25
   occurrence was not captured.
2. That a panic in in-process inspection ended the engine process before
   this step: read in the code, not run. The recovery after the change is
   tested (E72).
3. The SIGTERM / SIGINT handler in `main`: not exercised by a test. The
   run scripts stop engines with SIGTERM and the runs completed, which is
   consistent with it and proves nothing about the pool being closed.
4. Why exactly 3.5 to 4.5 ms: not investigated. HYPOTHESIS: it is the
   time a worker needs on this host to reach the point where it creates
   its file, so the window would differ on another host.
5. The latency numbers on a quiet host or under a real load generator
   (T4 limits). The load during the runs came from another user's jobs
   and was not controlled.
6. Whether the 0.1 ms resolution of the runner hides a difference between
   in-process and worker mode at p50: the two differ by 0.0 to 0.2 ms in
   the table, which is at the resolution.
7. `previous=` in the `mode` event across a rotated or replaced events
   file: not tested; by construction it reads `none`.

- Questions for instructor:

1. **Mode switch (A5).** The switch is the start-up setting
   `KORTEX_RULE_ENGINE`; changing it means a restart, and each start is
   logged with the previous mode. Default kept: no switch without a
   restart. Is a restart acceptable for A5, or should there be an admin
   call that flips the mode on a running engine (it would also need its
   own event and an answer to "who may call it")?
2. **Fail mode default (A7).** Default kept: `closed`. With `open`, 2 of
   the 4 requests that met a dead worker in the run were attacks and went
   to the backend. Confirm closed as the default.
3. **What fail-open covers.** Default kept: only a dead worker or a panic.
   Time-budget, size and capacity refusals stay refusals in both modes,
   because a sender controls those. Confirm, or say which of them `open`
   should let through.
4. **Death of the whole engine process.** Nothing in the engine can
   answer for it. A7 as written ("kill the engine") needs a supervisor or
   a front proxy with its own fail-open or fail-closed rule. Is that in
   scope for this project, or should A7 be restated as "the inspecting
   part dies"?
5. **Per-site.** One engine process serves one backend, so the fail mode
   is per process. Is more than one site per process wanted?
6. **Idle dead workers.** A worker that dies while idle is found only
   when a request is handed to it, so each costs one request (4 in the
   run). Should the pool watch its idle workers and replace a dead one
   before a request meets it? It would be an engine change, test first.
7. **kortex_eval outcomes for the new answers.** Today
   `503 kortex-decision=engine-failure` is classified `waf_pass`, and a
   request forwarded on fail-open is `waf_pass` with nothing that marks
   it uninspected. Proposed, not done (rule 5): an outcome
   `waf_fail_closed_503_engine_failure` in the worst case of every rate,
   next to the other 503 outcomes; and, if fail-open is ever used in a
   measured run, the runner reading the engine's events so that
   `fail_open` requests can be listed. No dataset run produces either
   today.
8. **Latency target (A6).** The baseline is above. A target needs a
   decision on what "under load" means (requests per second or requests
   in flight, from how many clients) and on the host. Proposed: set the
   target on the added p99 of forwarded benign requests at PL1, and
   measure it with a load generator that is not the bottleneck (a
   compiled one; none is in the repository). Which numbers do you want?
9. **Per-client limit in worker mode.** One client address may have 4
   body requests in inspection at a time; the fifth gets 503 overload
   (246 of 9,140 at 8 at a time in the latency run). Behind a proxy or a
   NAT many users share an address. Keep 4, raise it, or make it depend
   on the trusted-proxy setting?
10. **Shadow mode on the large datasets.** The wcp datasets and
    attacks-v1 were not run in shadow mode. Run them, or is the
    comparison on five datasets (6,430 verdicts) enough for A5?
11. **A second late writer in the tests.** In the fixture run the engines
    of E16, E17 and E19 try to write an event after their test directory
    is gone (3 lines, as in step 27). No failure was seen from it. It is
    the same kind of thing as the T3d flake (HYPOTHESIS: it could fail a
    cleanup the same way if the write landed during the removal). Fix it,
    test first, in a later step?
