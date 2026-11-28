# Step-28 plan: the operational bars A5, A6, A7 and the T3d flake (written BEFORE code and runs)

Brief (instructor, 2026-11-27): "do all 4"; this is the last of the four
steps. As offered: shadow mode as a logged switch (A5), added latency
against a no-WAF control (A6), behaviour when the engine dies (A7), and
the cause and fix of the `TestT3dWorkerRecycleAfterN` cleanup flake that
step 25 reported. A5, A6 and A7 have been `not started`.

No run of this plan exists when it is written. The code was read first;
what the reading found is in docs/engine-design.md ("Step-28 additions")
and is restated per task below. Nothing below was measured yet.

## T1. The T3d flake (engine, test first: rules 40, 48)

Step 25: `TestT3dWorkerRecycleAfterN` fails about 1 run in 100 at Go's
TempDir cleanup ("directory not empty"); worker processes were seen
starting after the test's directory was gone.

Reading: a worker that is retired or killed is replaced by a goroutine
that spawns a new worker in the background. Nothing waits for that
goroutine and nothing stops the worker it creates: `pool.close()` stops
only the idle workers of that moment, and the tests never close the pool.
A worker child creates the audit log file when it starts. HYPOTHESIS: the
replacement worker of T3d starts while the test's directory is being
removed and puts a file into it.

- E67 (failing first, deterministic): a hook holds the background spawn;
  the pool is closed; the spawn is released. After `close` returns, no
  worker process of that pool may be alive and none may start later.
  Today the late worker is created, put into the idle set and never
  stopped.
- Fix: the pool remembers that it is closed; background spawns are
  counted (`workers.spawning` on `/__kortex/stats`, rule 50); `close`
  waits for them and stops what they created; the engine closes its pool
  on shutdown and the test environment closes it at cleanup, before the
  directory is removed.
- Experiment for the cause (rule 44), DIAGNOSTIC: the same scenario as
  T3d with the replacement worker released at the moment the test ends,
  50 times on the engine before the fix and 50 times after. The
  hypothesis predicts "directory not empty" (or the "audit.log: no such
  file" line of a late worker) before the fix and neither after. Then
  T3d itself 300 times on the fixed engine (step 25: 1 of 200 failed).

## T2. A5, shadow mode as a logged switch (engine, tests first)

A5: "Shadow mode that logs the verdict without enforcing it. Switching
modes needs no code change and is itself logged."

Reading: the mode is the start-up setting `KORTEX_RULE_ENGINE` (`On` or
`DetectionOnly`); in `DetectionOnly` nothing is blocked and the matches go
to the audit log. Two things are missing: the engine's own event file does
not say what the verdict would have been, and nothing records which mode
the engine runs in or that it changed.

- E68: at start the engine writes one `mode` event: the rule engine mode,
  the two paranoia levels, and the mode of the previous start read from
  the same events file (`previous=none` when there is none). Starting
  again in the other mode on the same events file gives a second event
  that names the first as previous.
- E69: in `DetectionOnly` a request that the blocking mode would have
  refused is forwarded and gets one `would_block` event with the status it
  would have been answered with (403, or 400 for the body-parse rules) and
  the rule ids; in-process and worker. A request the rules pass gets no
  such event. In blocking mode the same request is blocked and gets no
  `would_block` event.
- Run (A5's measurement): our five datasets in `DetectionOnly`, PL1 and
  PL2, in-process and worker. Per sample id against the blocking runs of
  step 27: the set of requests with a `would_block` event must equal the
  set blocked in blocking mode, with the same status and rule ids; every
  request must be forwarded. Differences are listed per sample (rule 32).
- Flip run: one events file, the engine started in `On`, stopped, started
  in `DetectionOnly`, stopped, started in `On`; the same 20 attack
  requests and 20 benign requests each time; the three `mode` events and
  the outcomes are shown.
- Default chosen and flagged: the switch is a restart-level setting. A
  switch without a restart (an admin call) is not built in this step.

## T3. A7, behaviour when the engine dies (engine, tests first)

A7: "Kill the engine; confirm per-site fail-open or fail-closed works as
configured."

Reading:

- Worker mode: inspection runs in worker processes. When a worker dies
  while it holds a job, or was already dead when the job is handed to it,
  the parent notices nothing until the request's time budget (2 s) is
  over; then it answers `503 kortex-decision=timeout`, logs `worker-killed`
  as if it had killed the worker for a slow request, and puts the client
  into the penalty state for 10 s. There is no setting for what to do.
- In-process mode: body inspection runs in a goroutine of its own. A panic
  there is not recovered and ends the whole engine process.
- If the whole engine process dies, nothing answers. No setting inside the
  engine can change that; it needs something in front of the engine.

Changes:

- `KORTEX_FAIL_MODE` = `closed` (default) or `open`, printed on
  `/__kortex/config` (docs/baseline-config.md, before the run).
- A worker that dies with a job is noticed at once (the result pipe
  closes). The request is answered by the fail mode: `closed` gives
  `503 kortex-decision=engine-failure` and an `engine-failure` event;
  `open` forwards the request uninspected and writes a `fail_open` event.
  The client is not penalised, the death is counted
  (`workers.deaths` on `/__kortex/stats`) and the worker is replaced.
- In-process: a panic in inspection is recovered and answered the same
  way; the process stays up.
- NOT changed, on purpose: a request that runs over its time budget and a
  request refused for capacity stay refused in both fail modes. Letting
  them through would let a sender choose to be uninspected by sending a
  slow or large request. Flagged as a question.
- Tests, with a deterministic fault hook (rule 48: `KORTEX_TEST_FAULT=on`
  plus a request header makes the worker exit, or the in-process
  inspection panic, while holding that job):
  - E70: worker dies with the job, fail mode closed: 503 engine-failure
    well before the time budget, one `engine-failure` event, no penalty
    (the client's next request is served), the pool is whole again
    (`workers` on stats), a following attack is blocked.
  - E71: the same with fail mode open: the request reaches the backend,
    one `fail_open` event; a following attack is blocked (the engine
    inspects again).
  - E72: in-process panic: closed gives 503 engine-failure, open forwards
    with a `fail_open` event; the process answers the next request.
- Run (A7's measurement): engine in worker mode, blocking, PL1, with real
  kills: 40 requests (20 attacks, 20 benign), all worker processes killed
  with SIGKILL after the tenth request; once per fail mode. Reported per
  request: status, marker, events; how many requests got the fail-mode
  answer; when the pool was whole again; whether attacks sent after that
  are blocked. Then the whole engine process killed: what a client sees.
- "Per-site": one engine process serves one backend, so the setting is per
  engine process. More than one site behind one process is not built;
  stated as NOT MEASURED.
- kortex_eval is not changed (rule 5). `503 kortex-decision=engine-failure`
  is a new marker it does not know; how it classifies such an answer today
  is shown, and a new outcome class is put under "Questions for
  instructor". No dataset run produces the marker.

## T4. A6, added latency against a no-WAF control (measurement)

A6: "p50 and p99 added latency under load, measured against the no-WAF
control. Target set after baseline." No target exists; this step gives the
baseline.

- Requests: benign-browse-v1 (774 requests, natural benign, held-out, with
  and without bodies) and attacks-v0 (1,054, for the cost of a block).
  Sent with `kortex_eval.runner`, which records the time of every request
  and the load average at start and end (rule 38).
- Targets, all on this host, same stub backend: (a) the stub directly (the
  no-WAF control), (b) the engine in-process, (c) the engine in worker
  mode. Blocking, PL1; PL2 once for (b).
- Load: `--workers 1` (one request at a time) and `--workers 8` (eight at a
  time). Five rounds; in each round the targets are run one after another
  in an order that rotates, so drift of the host does not favour one
  target.
- Numbers: per target and load level the p50, p90, p99 and maximum of the
  request time, per round and pooled; the added latency as the difference
  of the percentiles (engine minus control), and per request (the same
  sample id through the engine minus through the control, same round) with
  its own p50 and p99. Requests the engine blocks do not reach the
  backend; they are reported apart from the requests it forwards.
- Stated with the numbers: the client, the engine and the backend share
  one machine and its 12 cores; the stub is a Python server; the runner
  opens a connection per request; the engine closes every connection
  after its answer. Raw per-request times are committed
  (docs/logs/runs/s28-latency/).
- No pass or fail: A6 stays "in progress, baseline measured" until a
  target is set.

## T5. After the engine changes

Our own datasets, the wcp datasets, attacks-v1 and the CRS suite against
the step-27 runs, per sample; the parsing differential (158 cases); Go
suites (with the fixture) and pytest.

## What is reported

Per engine change the failing test, the passing test and the Go suite; for
T1 the experiment and the repeat counts; for A5 the per-sample comparison
and the flip; for A7 the per-request table of both kill runs; for A6 the
raw percentiles per round with load averages. A5, A6 and A7 rows in
docs/acceptance.md with their denominators and what is NOT MEASURED.

## Not in this plan

A switch of the mode without a restart; more than one site per engine
process; fail-open for time-budget and capacity refusals; a supervisor in
front of the engine; latency targets; latency on another host or over a
network; response inspection.

## Addendum (2026-11-28, written after the runs; what differed from the plan above)

- T1: the experiment was a sweep of the release time, not 50 runs at one
  moment. Releasing the held worker at cleanup time gave 0 failures in 550
  runs before the fix; the failure was seen only with the worker released
  3.5 to 4.5 ms before the test ends.
- T2: the blocking runs the shadow runs are compared with were made on the
  same engine binary, in the same script, not taken from step 27. Step 27's
  runs are compared with separate blocking runs of the step-28 engine in T5. E73 was added
  after the first shadow run.
- T4: the backend is `tools/latency-backend` (Go net/http, answers at
  once), not the Python stub the plan names. Reason for the choice: a
  compiled server whose own time per request is small, so that the
  control is mostly client and connection cost. The Python stub
  (`ThreadingHTTPServer`) was not measured as a latency backend. The first attempt used
  `tools/parsing-diff-gobackend`, which waits 150 ms on every connection;
  it was stopped in round 1 and gives no number
  (docs/logs/step28-latency-attempt1.txt). A third load level, 4 at a
  time, was added (the engine's per-client limit is 4), and PL2 was
  measured in every round instead of once.
