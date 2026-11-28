# Baseline v2.3 (step-28, 2026-11-28)

Host and tools are those of baseline v2.2 (macOS 27.0 arm64, Apple M6 12
cores, go1.27.4, Python 3.15.2, pytest 9.2.0; Docker client 29.10.1,
server 29.5.2 linux/arm64 under colima, used by the CRS-suite rerun and
the Node backend only). The engine changed in this step: shutdown of the
worker pool (E67), the `mode` and `would_block` events (E68, E69, E73) and
the fail mode (E70 to E72). Engine binary of the runs: sha256
0ed01b59...4c793a75, built from 94b4df5; coraza v3.8.1 with the step-23
patch, CRS 4.25.2. kortex_eval is unchanged. Raw outputs and deviations:
reports/step-28.md.

## What changed in the engine

| change | tests | setting |
|---|---|---|
| The worker pool has a closed state; replacement workers started in the background are counted (`workers.spawning` on `/__kortex/stats`), and closing the pool waits for them and stops what they create. `main` closes the pool on SIGTERM and SIGINT | E67 | none |
| Every start writes one `mode` event: rule engine mode, both paranoia levels, fail mode, and the mode of the previous start read from the same events file | E68 | none (`KORTEX_RULE_ENGINE` is the switch, as before) |
| In `DetectionOnly`, a request a rule would have refused is forwarded and gets one `would_block` event with the status (403, or 400 for the body-parser rules) and the rule ids the `block` event would carry | E69, E73 | none |
| A worker that dies holding a job is noticed at once (before: at the 2 s time budget, answered `503 kortex-decision=timeout`, client penalised for 10 s). A panic in in-process inspection is recovered (before: it would have ended the process; read in the code). The request is answered by the fail mode: closed gives `503 kortex-decision=engine-failure` and an `engine-failure` event; open forwards it uninspected with a `fail_open` event. `workers.deaths` counts it | E70, E71, E72 | `KORTEX_FAIL_MODE`, `closed` (default) or `open`; shown as `fail_mode` on `/__kortex/config` |
| Test hook: with `KORTEX_TEST_FAULT=on` the header `X-Kortex-Test-Fault: die` makes the worker exit or the in-process inspection panic | E70 to E72 | `KORTEX_TEST_FAULT`, default off, TEST ONLY; shown as `test_fault` |

The default configuration of baseline v2.2 is unchanged: no baseline run
sets either new setting, and neither new event changes an answer.

## A5: shadow mode as a logged switch

Status: passing as written, with the switch being a restart (a question
for the instructor).

- The switch: `KORTEX_RULE_ENGINE=On` or `DetectionOnly`, a start-up
  setting; no code change, a restart.
- Logged: three starts on one events file (On, DetectionOnly, On) give
  three `mode` events with `previous=none`, `On`, `DetectionOnly`; the
  same 40 requests are blocked 18, 0 and 18 times, with 18 `would_block`
  events in the middle start.
- The verdict without enforcing it. Each dataset once in blocking mode and
  once in `DetectionOnly` on the same binary, compared per sample id:

| dataset | requests | PL | refused by a rule in blocking mode (in-process / worker) | `would_block` events in shadow mode (in-process / worker) |
|---|---|---|---|---|
| attacks-v0 | 1,054 | 1 | 954 / 954 | 954 / 954 |
| attacks-v0 | 1,054 | 2 | 1,024 / 1,024 | 1,024 / 1,024 |
| attacks-ct-v0 | 320 | 1 | 292 / 292 | 292 / 292 |
| attacks-ct-v0 | 320 | 2 | 313 / 313 | 313 / 313 |
| encoding-diff-v0 | 192 | 1 | 137 / 137 | 137 / 137 |
| encoding-diff-v0 | 192 | 2 | 147 / 147 | 147 / 147 |
| benign-browse-v1 | 774 | 1 | 124 / 124 | 124 / 124 |
| benign-browse-v1 | 774 | 2 | 124 / 124 | 124 / 124 |
| benign-hard-v0 | 180 | 1 | 22 / 22 | 22 / 22 |
| benign-hard-v0 | 180 | 2 | 78 / 78 | 78 / 78 |

  20 pairs of runs, 10,080 requests per mode: 6,430 refusals, 6,430
  `would_block` events, on the same sample ids; 0 with a different
  status, 0 with a different rule-id set, 0 `would_block` requests not
  answered by the backend, 0 other requests answered differently.
- The first run (engine 61e65ad) had the rule list two ids longer in
  shadow mode on 6,430 of 6,430 verdicts (the paranoia skip rules after
  the blocking rule); classified BUG, fixed test first (E73).
- NOT MEASURED: wcp and attacks-v1 in shadow mode; a switch without a
  restart; `previous` across a rotated events file; a week of traffic.
  The engine's own refusals (framing, size, time budget, capacity) are
  enforced in `DetectionOnly` and get no `would_block` event.

## A7: behaviour when the engine dies

Status: partly passing. The configured behaviour holds when the inspecting
part dies; when the whole engine process dies, no setting can act.

Worker mode, blocking, PL1; 40 requests with a body (20 attacks the engine
blocks, 20 benign requests it passes, interleaved); the 4 worker processes
killed with SIGKILL after the tenth request:

| fail mode | requests 11 to 14 (each met a dead worker) | requests 15 to 40 | events | `workers.deaths` / pool at the end |
|---|---|---|---|---|
| closed | 4 answered `503 kortex-decision=engine-failure` (2 attacks, 2 benign), none forwarded | 13 attacks blocked, 13 benign forwarded | 4 `engine-failure` | 4 / 4 |
| open | 4 forwarded uninspected (2 attacks, 2 benign) | 13 attacks blocked, 13 benign forwarded | 4 `fail_open` | 4 / 4 |

- With `open`, 2 requests the engine blocks when it inspects them reached
  the backend. The `fail_open` event is the only record.
- No client penalty in either mode. Before this step the same kill gave a
  2,004 ms wait, `503 kortex-decision=timeout`, a `worker-killed` event
  and five further refusals for the client (DIAGNOSTIC).
- A dead idle worker is noticed only when a request is handed to it: one
  request per dead worker.
- Whole engine process killed: the client gets a refused connection (curl
  exit 7); the backend alone still answers 200. Not handled; it needs
  something in front of the engine.
- Per-site: the setting is per engine process, and one process serves one
  backend. More than one site per process is not built.
- Not changed on purpose: time-budget, size and capacity refusals stay
  refusals in both fail modes.
- kortex_eval (unchanged) classifies `503 kortex-decision=engine-failure`
  as `waf_pass` today, and a fail-open request as `waf_pass` with nothing
  that marks it uninspected. No dataset run produces either.
- NOT MEASURED: a kill under concurrent load; a worker that hangs without
  dying; a supervisor.

## A6: added latency against the no-WAF control (first baseline, no target)

Client `kortex_eval.runner` (Python, a connection per request, 0.1 ms
resolution), engine and backend (`tools/latency-backend`, Go, answers at
once) on one host; control = the backend directly; 5 rounds, target order
rotated; pooled over the rounds. "Added" = percentile through the target
minus the same percentile of the control. Host shared: 1-minute load 3.67
to 5.87 at the start of the 120 runs.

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

- The control's p50 rises from 0.2 ms (1 at a time) to 1.0 to 1.1 ms (8
  at a time) with a server that does no work: at 8 at a time the Python
  client is the larger part of every time. This is not a throughput or
  saturation measurement.
- Worker mode at 8 at a time from one client address: 246 of 9,140
  requests refused with `503 kortex-decision=overload` (per-client limit
  of 4 body requests in inspection; worker mode only). 0 at 1 and at 4 at
  a time, 0 in-process. They are inside the pooled percentiles and
  counted apart in the log.
- The 620 blocks on benign-browse-v1 are the known 124 of 774 per run
  (16.02%, rule 911100 in 120 of them; CONFIG-MISMATCH, baseline v2.0),
  potential false positives, unchanged.
- A first attempt with the parsing-differential backend (150 ms wait per
  connection) was stopped and gives no number.
- NOT MEASURED: a load generator that is not the bottleneck; more than 8
  at a time; many client addresses; large bodies; `DetectionOnly`; worker
  mode at PL2; a backend with its own latency; a quiet host; another
  host; a network between the parts; memory and CPU.

## The T3d flake (reported in step 25)

`TestT3dWorkerRecycleAfterN` failed about 1 run in 200 with "directory not
empty" at cleanup. The worker pool was never closed and its replacement
workers were started by goroutines nobody waited for.

| experiment (DIAGNOSTIC) | before the fix | after the fix |
|---|---|---|
| replacement worker released 3.5 to 4.5 ms before the test ends | 12 of 450 runs fail with "directory not empty" | 0 of 450 |
| released at 2 or 3 ms, from 5 to 20 ms, or at cleanup time | 0 of 940 | 0 of 600 (0, 3, 5 and 8 ms) |
| late-worker lines ("audit.log: no such file") | in every run | 0 |
| T3d itself | 1 of 200 (step 25) | 0 of 300 |

PROVEN by the sweep: a worker that starts while the directory is being
removed causes the error, and the fix removes it. HYPOTHESIS: the step-25
failure was this (same error and scenario; 300 clean runs alone would
happen by chance about one time in five at that rate).

## Everything measured before, on the step-28 engine

Per sample id against the step-27 runs (in-process and worker, PL1 and
PL2):

| run | requests or tests | status diffs | worst-case-set diffs | rule-id-set diffs |
|---|---|---|---|---|
| attacks-v0 | 1,054 | 0 | 0 | 0 |
| attacks-ct-v0 | 320 | 0 | 0 | 0 |
| encoding-diff-v0 | 192 | 0 | 0 | 0 |
| benign-browse-v1 | 774 | 0 | 0 | 0 |
| benign-hard-v0 | 180 | 0 | 0 | 0 |
| benign-wcp-v0 | 20,000 | 0 | 0 (outcome diffs 0) | 0 |
| benign-wcp-v1 | 10,000 | 0 | 0 (outcome diffs 0) | 0 |
| attacks-v1 | 2,670 | 0 | 0 | 0 |
| CRS v4.25.2 suite (go-ftw 2.1.0, DetectionOnly, PL4) | 4,987 | 0 tests with a different result | | 0 with a different logged rule-id set |
| parsing differential | 158 cases | 0 answers changed (Python and Go backends), classes unchanged for all three | | |

So the numbers of baselines v2.0 to v2.2 stand: wcp worst case 2,284 /
8,967 of 20,000 (v0, PL1 / PL2) and 1,133 / 4,480 of 10,000 (v1),
benign-labelled traffic, every block a potential false positive;
attacks-v1 2,214 of 2,670 blocked at PL1 (82.92%) and 2,444 at PL2
(91.54%), best case equal to worst case; A1 failing at 4,862 of 4,987
(97.49%); A3 failing on the default configuration, 1 of 62 body cases.

## Acceptance bars after this step

| bar | status |
|---|---|
| A1 rule-engine compatibility | failing: 4,862 of 4,987 (step 25) |
| A2 efficacy at independent-test scale | in progress: the 1,600-attack bar is met in size (step 26); the benign side is met in count by wcp only, reported apart; no targets set |
| A3 parser fidelity | failing on the default configuration: 1 of 62 (step 27) |
| A4 PCI DSS 6.4.2 | not started |
| A5 safe rollout | passing as written; the switch is a restart (this step) |
| A6 latency | baseline measured, no target (this step) |
| A7 failure behaviour | partly passing: holds for the inspecting part, not for the whole process (this step) |
