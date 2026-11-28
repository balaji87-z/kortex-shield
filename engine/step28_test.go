package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ---- step-28 T1: the worker pool shuts down completely -----------------------

// childPIDs lists the child processes of this test process.
func childPIDs(t *testing.T) map[int]bool {
	t.Helper()
	out, _ := exec.Command("pgrep", "-P", strconv.Itoa(os.Getpid())).Output()
	pids := map[int]bool{}
	for _, f := range strings.Fields(string(out)) {
		if n, err := strconv.Atoi(f); err == nil {
			pids[n] = true
		}
	}
	return pids
}

// E67: after the pool is closed no worker of it is alive and none starts
// later. A retired or killed worker is replaced by a background spawn; the
// test holds that spawn (testSpawnGate), closes the pool, then lets the spawn
// go on. Before the fix `close` stopped only the workers idle at that moment
// and returned at once, so the late worker was created, put into the idle set
// and never stopped: a process that outlives its engine and writes into its
// directory (the T3d cleanup flake of step 25). The spawn in flight is a
// resource (rule 50): `workers.spawning` on /__kortex/stats, 1 while it is
// held and 0 after the close.
func TestE67PoolCloseLeavesNoWorker(t *testing.T) {
	before := childPIDs(t)
	gate := make(chan struct{})
	entered := make(chan struct{}, 8)
	testSpawnGate = func() {
		entered <- struct{}{}
		<-gate
	}
	defer func() { testSpawnGate = nil }()
	srv, _ := newEnv(t, workerEnv(map[string]string{"KORTEX_WORKER_RECYCLE_AFTER": "1"}))
	wp := poolHolder
	if code := bodyPost(t, srv.URL, "e67-1", 1024, nil); code != 200 {
		close(gate)
		t.Fatalf("E67: request want 200, got %d", code)
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		close(gate)
		t.Fatalf("E67: the worker was not retired after one job (no background spawn started)")
	}
	spawning, ok := stats(t, srv.URL)["workers"].(map[string]any)["spawning"].(float64)
	if !ok || spawning != 1 {
		t.Errorf("E67: workers.spawning on /__kortex/stats while the spawn is held: want 1, got %v (present: %v)", spawning, ok)
	}
	closed := make(chan struct{})
	go func() {
		wp.close()
		close(closed)
	}()
	time.Sleep(200 * time.Millisecond) // the close is under way (or, before the fix, long done)
	close(gate)
	select {
	case <-closed:
	case <-time.After(60 * time.Second):
		t.Fatalf("E67: close did not return within 60 s")
	}
	// a worker started by the released spawn has loaded its rules by now
	time.Sleep(3 * time.Second)
	var left []int
	for pid := range childPIDs(t) {
		if !before[pid] {
			left = append(left, pid)
		}
	}
	if len(left) != 0 {
		t.Errorf("E67: %d worker process(es) alive after the pool was closed: %v", len(left), left)
		for _, pid := range left {
			if p, err := os.FindProcess(pid); err == nil {
				p.Kill()
			}
		}
	}
	w := stats(t, srv.URL)["workers"].(map[string]any)
	if sp, ok := w["spawning"].(float64); !ok || sp != 0 || w["pool"].(float64) != 0 {
		t.Errorf("E67: after the close want workers.spawning 0 and workers.pool 0, got %v", w)
	}
}

// DIAGNOSTIC (rule 34), run only with KORTEX_DIAG_T3D=1: the experiment for
// the cause of the T3d cleanup flake. The scenario of T3d (a worker retired
// after its job, replaced in the background), with the replacement held and
// released KORTEX_DIAG_T3D_DELAY_US microseconds before the test ends, so
// that the late worker starts while the test's directory is being removed.
// The hypothesis predicts the TempDir cleanup error "directory not empty",
// or the late worker's own complaint that the audit log's directory is
// gone, on an engine whose pool is not shut down, and neither on one whose
// pool is.
func TestDiagT3dLateWorkerStart(t *testing.T) {
	if os.Getenv("KORTEX_DIAG_T3D") != "1" {
		t.Skip("DIAGNOSTIC: set KORTEX_DIAG_T3D=1")
	}
	gate := make(chan struct{})
	entered := make(chan struct{}, 8)
	testSpawnGate = func() {
		entered <- struct{}{}
		<-gate
	}
	srv, _ := newEnv(t, workerEnv(map[string]string{"KORTEX_WORKER_RECYCLE_AFTER": "1"}))
	released := false
	release := func() {
		if !released {
			released = true
			close(gate)
			testSpawnGate = nil
		}
	}
	// registered after newEnv, so it runs before the cleanups of newEnv and
	// before the directory is removed
	t.Cleanup(release)
	if code := bodyPost(t, srv.URL, "diag-t3d", 1024, nil); code != 200 {
		t.Fatalf("request want 200, got %d", code)
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatalf("no background spawn started")
	}
	delay, _ := strconv.Atoi(os.Getenv("KORTEX_DIAG_T3D_DELAY_US"))
	release()
	time.Sleep(time.Duration(delay) * time.Microsecond)
}

// ---- step-28 T2: shadow mode as a logged switch (A5) ----------------------------

func s28EventsOf(t *testing.T, eventsFile, decision string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range readEvents(t, eventsFile) {
		if ev["decision"] == decision {
			out = append(out, ev)
		}
	}
	return out
}

// E68: the engine writes one `mode` event at every start, naming the rule
// engine mode, the paranoia levels, the fail mode and the mode of the
// previous start read from the same events file. Switching the mode is a
// restart with another KORTEX_RULE_ENGINE; the switch is in the events file.
func TestE68ModeEventAtStart(t *testing.T) {
	events := filepath.Join(t.TempDir(), "shared-events.jsonl")
	starts := []struct{ mode, wantPrev string }{
		{"On", "none"},
		{"DetectionOnly", "On"},
		{"On", "DetectionOnly"},
	}
	for i, st := range starts {
		t.Run(fmt.Sprintf("start %d: %s", i+1, st.mode), func(t *testing.T) {
			srv, _ := newEnv(t, map[string]string{"KORTEX_RULE_ENGINE": st.mode, "KORTEX_EVENTS_FILE": events})
			if st, _ := rawExchange(t, strings.TrimPrefix(srv.URL, "http://"), "GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); st != 200 {
				t.Fatalf("E68: a plain request must be served, got %d", st)
			}
			modes := s28EventsOf(t, events, "mode")
			if len(modes) != i+1 {
				t.Fatalf("E68: want %d mode event(s) in the events file after start %d, got %d", i+1, i+1, len(modes))
			}
			reason, _ := modes[i]["reason"].(string)
			for _, want := range []string{"rule_engine=" + st.mode, "blocking_paranoia=1", "detection_paranoia=1", "fail_mode=closed", "previous=" + st.wantPrev} {
				if !strings.Contains(" "+reason+" ", " "+want+" ") {
					t.Errorf("E68: mode event reason %q lacks %q", reason, want)
				}
			}
		})
	}
}

// E69: in DetectionOnly a request the blocking mode would have refused is
// forwarded and gets one `would_block` event with the status blocking mode
// would have answered and the rule ids; a request the rules pass gets none.
// In blocking mode the same request is blocked and gets no `would_block`
// event. In-process (a query, then a body) and worker mode (a body).
func TestE69ShadowVerdictEvent(t *testing.T) {
	xssQuery := "/s?q=" + url.QueryEscape(s25XSS)
	form := "q=" + url.QueryEscape(s25XSS)
	get := func(id, target string) string {
		return "GET " + target + " HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: " + id + "\r\nConnection: close\r\n\r\n"
	}
	post := func(id, ct, body string) string {
		return fmt.Sprintf("POST /form HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", id, ct, len(body), body)
	}
	for _, mode := range []struct {
		name string
		env  map[string]string
	}{
		{"inprocess", map[string]string{}},
		{"worker", map[string]string{"KORTEX_WORKER_MODE": "on"}},
	} {
		t.Run(mode.name+", DetectionOnly", func(t *testing.T) {
			env := map[string]string{"KORTEX_RULE_ENGINE": "DetectionOnly"}
			for k, v := range mode.env {
				env[k] = v
			}
			srv, events := newEnv(t, env)
			addr := strings.TrimPrefix(srv.URL, "http://")
			cases := []struct {
				id, raw    string
				wantStatus int // the status blocking mode would have sent; 0: no would_block event
				wantRule   string
			}{
				{"e69-query", get("e69-query", xssQuery), 403, "941100"},
				{"e69-form", post("e69-form", "application/x-www-form-urlencoded", form), 403, "941100"},
				{"e69-badjson", post("e69-badjson", "application/json", `{"q": `), 400, ""},
				{"e69-benign-get", get("e69-benign-get", "/hello?x=1"), 0, ""},
				{"e69-benign-form", post("e69-benign-form", "application/x-www-form-urlencoded", "a=1&b=hello"), 0, ""},
			}
			for _, c := range cases {
				backendHit = false
				status, body := rawExchange(t, addr, c.raw)
				if status != 200 || !strings.Contains(body, "stub-ok") || !backendHit {
					t.Errorf("E69 %s: DetectionOnly must forward, got %d %q, backend hit %v", c.id, status, strings.TrimSpace(body), backendHit)
				}
				var got []map[string]any
				for _, ev := range s28EventsOf(t, events, "would_block") {
					if ev["sample_id"] == c.id {
						got = append(got, ev)
					}
				}
				if c.wantStatus == 0 {
					if len(got) != 0 {
						t.Errorf("E69 %s: want no would_block event, got %v", c.id, got)
					}
					continue
				}
				if len(got) != 1 {
					t.Errorf("E69 %s: want exactly 1 would_block event, got %d", c.id, len(got))
					continue
				}
				reason, _ := got[0]["reason"].(string)
				if got[0]["status"] != float64(c.wantStatus) || !strings.HasPrefix(reason, "rules=") || !strings.Contains(reason, c.wantRule) {
					t.Errorf("E69 %s: want status %d and rules with %q, got %v", c.id, c.wantStatus, c.wantRule, got[0])
				}
			}
		})
		t.Run(mode.name+", blocking", func(t *testing.T) {
			srv, events := newEnv(t, mode.env)
			addr := strings.TrimPrefix(srv.URL, "http://")
			for _, c := range []struct {
				id, raw string
				want    int
			}{
				{"e69-on-query", get("e69-on-query", xssQuery), 403},
				{"e69-on-form", post("e69-on-form", "application/x-www-form-urlencoded", form), 403},
				{"e69-on-badjson", post("e69-on-badjson", "application/json", `{"q": `), 400},
			} {
				if status, body := rawExchange(t, addr, c.raw); status != c.want || !strings.Contains(body, "kortex-decision=block") {
					t.Errorf("E69 %s: blocking mode: want %d kortex-decision=block, got %d %q", c.id, c.want, status, strings.TrimSpace(body))
				}
			}
			if evs := s28EventsOf(t, events, "would_block"); len(evs) != 0 {
				t.Errorf("E69: blocking mode must write no would_block event, got %d", len(evs))
			}
		})
	}
}

// ---- step-28 T3: behaviour when the inspecting code dies (A7) --------------------

func s28Post(id, body string, hdr ...string) string {
	extra := ""
	for _, h := range hdr {
		extra += h + "\r\n"
	}
	return fmt.Sprintf("POST /form HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: %s\r\nContent-Type: application/x-www-form-urlencoded\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s", id, extra, len(body), body)
}

func s28EventsFor(t *testing.T, eventsFile, decision, id string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range s28EventsOf(t, eventsFile, decision) {
		if ev["sample_id"] == id {
			out = append(out, ev)
		}
	}
	return out
}

const s28Fault = "X-Kortex-Test-Fault: die"

// E70: a worker that dies while it holds a job, fail mode closed (the
// default). The request is answered 503 kortex-decision=engine-failure as
// soon as the worker is gone, not when the time budget (5 s here) is over;
// one engine-failure event; the client is not penalised and no worker-killed
// event is written (the worker was not killed for a slow request); the death
// is counted; the pool is whole again; a following benign request is served
// and a following attack is blocked.
func TestE70WorkerDeathFailClosed(t *testing.T) {
	srv, events := newEnv(t, workerEnv(map[string]string{
		"KORTEX_TEST_FAULT":            "on",
		"KORTEX_ENGINE_TIME_BUDGET_MS": "5000",
	}))
	addr := strings.TrimPrefix(srv.URL, "http://")
	full := stats(t, srv.URL)["workers"].(map[string]any)["pool"].(float64)
	backendHit = false
	start := time.Now()
	status, body := rawExchange(t, addr, s28Post("e70-die", "a=1", s28Fault))
	took := time.Since(start)
	if status != 503 || strings.TrimSpace(body) != "503 kortex-decision=engine-failure" || backendHit {
		t.Errorf("E70: want 503 kortex-decision=engine-failure and no backend hit, got %d %q, backend hit %v", status, strings.TrimSpace(body), backendHit)
	}
	if took > 1500*time.Millisecond {
		t.Errorf("E70: the answer took %v; a dead worker must be noticed at once, not at the 5 s budget", took)
	}
	if evs := s28EventsFor(t, events, "engine-failure", "e70-die"); len(evs) != 1 || evs[0]["status"] != float64(503) || !strings.Contains(fmt.Sprint(evs[0]["reason"]), "worker died") {
		t.Errorf("E70: want exactly 1 engine-failure event (status 503, reason with \"worker died\"), got %v", evs)
	}
	if evs := s28EventsOf(t, events, "worker-killed"); len(evs) != 0 {
		t.Errorf("E70: want no worker-killed event, got %d", len(evs))
	}
	s := stats(t, srv.URL)
	if s["penalised_clients"].(float64) != 0 {
		t.Errorf("E70: the client must not be penalised, penalised_clients = %v", s["penalised_clients"])
	}
	if d, ok := s["workers"].(map[string]any)["deaths"].(float64); !ok || d != 1 {
		t.Errorf("E70: want workers.deaths 1 on /__kortex/stats, got %v (present: %v)", d, ok)
	}
	waitFor(t, func() bool {
		w := stats(t, srv.URL)["workers"].(map[string]any)
		sp, _ := w["spawning"].(float64)
		return w["pool"].(float64) == full && sp == 0 && w["busy"].(float64) == 0
	}, 20*time.Second, "the pool to be whole again")
	if status, body := rawExchange(t, addr, s28Post("e70-benign", "a=1&b=hello")); status != 200 || !strings.Contains(body, "stub-ok") {
		t.Errorf("E70: a following benign request must be served, got %d %q", status, strings.TrimSpace(body))
	}
	if status, body := rawExchange(t, addr, s28Post("e70-attack", "q="+url.QueryEscape(s25XSS))); status != 403 || !strings.Contains(body, "kortex-decision=block") {
		t.Errorf("E70: a following attack must be blocked, got %d %q", status, strings.TrimSpace(body))
	}
}

// E71: the same death with KORTEX_FAIL_MODE=open: the request is forwarded
// uninspected with one fail_open event and no pass event (no rule judged
// it); a following attack is blocked again.
func TestE71WorkerDeathFailOpen(t *testing.T) {
	srv, events := newEnv(t, workerEnv(map[string]string{
		"KORTEX_TEST_FAULT":            "on",
		"KORTEX_FAIL_MODE":             "open",
		"KORTEX_ENGINE_TIME_BUDGET_MS": "5000",
	}))
	addr := strings.TrimPrefix(srv.URL, "http://")
	backendHit = false
	start := time.Now()
	status, body := rawExchange(t, addr, s28Post("e71-die", "q="+url.QueryEscape(s25XSS), s28Fault))
	took := time.Since(start)
	if status != 200 || !strings.Contains(body, "stub-ok") || !backendHit {
		t.Errorf("E71: fail mode open must forward the request, got %d %q, backend hit %v", status, strings.TrimSpace(body), backendHit)
	}
	if took > 1500*time.Millisecond {
		t.Errorf("E71: the answer took %v", took)
	}
	if evs := s28EventsFor(t, events, "fail_open", "e71-die"); len(evs) != 1 || !strings.Contains(fmt.Sprint(evs[0]["reason"]), "worker died") {
		t.Errorf("E71: want exactly 1 fail_open event (reason with \"worker died\"), got %v", evs)
	}
	if evs := s28EventsFor(t, events, "pass", "e71-die"); len(evs) != 0 {
		t.Errorf("E71: an uninspected request must not get a pass event, got %d", len(evs))
	}
	resp, err := http.Get(srv.URL + "/__kortex/config")
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	cfgBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(cfgBody), `"fail_mode":"open"`) || !strings.Contains(string(cfgBody), `"test_fault":true`) {
		t.Errorf("E71: /__kortex/config must show fail_mode open and test_fault true, got %s", cfgBody)
	}
	waitFor(t, func() bool {
		w := stats(t, srv.URL)["workers"].(map[string]any)
		sp, _ := w["spawning"].(float64)
		return sp == 0 && w["busy"].(float64) == 0
	}, 20*time.Second, "the replacement worker")
	if status, body := rawExchange(t, addr, s28Post("e71-attack", "q="+url.QueryEscape(s25XSS))); status != 403 || !strings.Contains(body, "kortex-decision=block") {
		t.Errorf("E71: a following attack must be blocked, got %d %q", status, strings.TrimSpace(body))
	}
}

// E72: a panic in in-process inspection does not end the engine. Fail mode
// closed: 503 kortex-decision=engine-failure and one engine-failure event;
// open: forwarded with one fail_open event. The process answers the next
// requests either way. Without KORTEX_TEST_FAULT the header does nothing.
func TestE72InProcessPanic(t *testing.T) {
	get := func(id string, hdr ...string) string {
		extra := ""
		for _, h := range hdr {
			extra += h + "\r\n"
		}
		return "GET /x?a=1 HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: " + id + "\r\n" + extra + "Connection: close\r\n\r\n"
	}
	attack := "GET /s?q=" + url.QueryEscape(s25XSS) + " HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: e72-attack\r\nConnection: close\r\n\r\n"
	t.Run("closed", func(t *testing.T) {
		srv, events := newEnv(t, map[string]string{"KORTEX_TEST_FAULT": "on"})
		addr := strings.TrimPrefix(srv.URL, "http://")
		backendHit = false
		status, body := rawExchange(t, addr, get("e72-die", s28Fault))
		if status != 503 || strings.TrimSpace(body) != "503 kortex-decision=engine-failure" || backendHit {
			t.Errorf("E72: want 503 kortex-decision=engine-failure and no backend hit, got %d %q, backend hit %v", status, strings.TrimSpace(body), backendHit)
		}
		if evs := s28EventsFor(t, events, "engine-failure", "e72-die"); len(evs) != 1 || !strings.Contains(fmt.Sprint(evs[0]["reason"]), "panic") {
			t.Errorf("E72: want exactly 1 engine-failure event (reason with \"panic\"), got %v", evs)
		}
		if status, body := rawExchange(t, addr, get("e72-next")); status != 200 || !strings.Contains(body, "stub-ok") {
			t.Errorf("E72: the engine must answer the next request, got %d %q", status, strings.TrimSpace(body))
		}
		if status, _ := rawExchange(t, addr, attack); status != 403 {
			t.Errorf("E72: a following attack must be blocked, got %d", status)
		}
		if s := stats(t, srv.URL); s["inflight_small"].(float64) != 0 || s["inflight_large"].(float64) != 0 || s["abandoned_running"].(float64) != 0 {
			t.Errorf("E72: in-flight counters must be back at 0, got %v", s)
		}
	})
	t.Run("open", func(t *testing.T) {
		srv, events := newEnv(t, map[string]string{"KORTEX_TEST_FAULT": "on", "KORTEX_FAIL_MODE": "open"})
		addr := strings.TrimPrefix(srv.URL, "http://")
		backendHit = false
		status, body := rawExchange(t, addr, get("e72-die", s28Fault))
		if status != 200 || !strings.Contains(body, "stub-ok") || !backendHit {
			t.Errorf("E72: fail mode open must forward, got %d %q, backend hit %v", status, strings.TrimSpace(body), backendHit)
		}
		if evs := s28EventsFor(t, events, "fail_open", "e72-die"); len(evs) != 1 || !strings.Contains(fmt.Sprint(evs[0]["reason"]), "panic") {
			t.Errorf("E72: want exactly 1 fail_open event (reason with \"panic\"), got %v", evs)
		}
		if evs := s28EventsFor(t, events, "pass", "e72-die"); len(evs) != 0 {
			t.Errorf("E72: an uninspected request must not get a pass event, got %d", len(evs))
		}
		if status, _ := rawExchange(t, addr, attack); status != 403 {
			t.Errorf("E72: a following attack must be blocked, got %d", status)
		}
	})
	t.Run("guard: without KORTEX_TEST_FAULT the header does nothing", func(t *testing.T) {
		srv, events := newEnv(t, nil)
		addr := strings.TrimPrefix(srv.URL, "http://")
		if status, body := rawExchange(t, addr, get("e72-guard", s28Fault)); status != 200 || !strings.Contains(body, "stub-ok") {
			t.Errorf("E72 guard: want 200 from the stub, got %d %q", status, strings.TrimSpace(body))
		}
		if n := len(s28EventsOf(t, events, "engine-failure")) + len(s28EventsOf(t, events, "fail_open")); n != 0 {
			t.Errorf("E72 guard: want no failure event, got %d", n)
		}
	})
}

// DIAGNOSTIC (rule 34), run only with KORTEX_DIAG_A7=1: what a client sees
// when the worker processes are killed from outside (SIGKILL, no test hook)
// and a body-bearing request arrives. Prints, per request: status, body,
// time, the events of the request and the penalty count. Run before and
// after the step-28 change; asserts nothing.
func TestDiagWorkersKilledFromOutside(t *testing.T) {
	if os.Getenv("KORTEX_DIAG_A7") != "1" {
		t.Skip("DIAGNOSTIC: set KORTEX_DIAG_A7=1")
	}
	before := childPIDs(t)
	srv, events := newEnv(t, workerEnv(nil))
	addr := strings.TrimPrefix(srv.URL, "http://")
	killed := 0
	for pid := range childPIDs(t) {
		if !before[pid] {
			if p, err := os.FindProcess(pid); err == nil && p.Kill() == nil {
				killed++
			}
		}
	}
	t.Logf("fail mode %q, time budget 2000 ms; worker processes killed with SIGKILL: %d", os.Getenv("KORTEX_FAIL_MODE"), killed)
	time.Sleep(200 * time.Millisecond)
	for i := 1; i <= 6; i++ {
		id := fmt.Sprintf("diag-a7-%d", i)
		start := time.Now()
		status, body := rawExchange(t, addr, s28Post(id, "a=1&b=hello"))
		took := time.Since(start)
		var evs []string
		for _, ev := range readEvents(t, events) {
			if ev["sample_id"] == id {
				evs = append(evs, fmt.Sprintf("%v(%v)", ev["decision"], ev["reason"]))
			}
		}
		s := stats(t, srv.URL)
		t.Logf("request %d: status %d %q after %d ms; events %v; penalised_clients %v; workers %v",
			i, status, strings.TrimSpace(body), took.Milliseconds(), evs, s["penalised_clients"], s["workers"])
	}
}

// E73: the would_block event names the rules a block event would have
// named. Found by the first shadow run of step 28: over 6,430 verdicts the
// would_block event listed two rule ids more than the block event of the
// same request in blocking mode (949014 and 980014 at PL1, 949016 and 980016
// at PL2): rules that sit after the blocking rule and are evaluated only
// when the request is not cut off there. The shadow verdict must be what
// blocking mode would have logged, so the list ends at the rule that would
// have refused the request.
func TestE73ShadowVerdictListsTheRulesOfTheBlock(t *testing.T) {
	requests := []struct{ id, raw string }{
		{"e73-query", "GET /s?q=" + url.QueryEscape(s25XSS) + " HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: e73-query\r\nConnection: close\r\n\r\n"},
		{"e73-form", s28Post("e73-form", "q="+url.QueryEscape(s25XSS))},
		{"e73-badjson", fmt.Sprintf("POST /form HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: e73-badjson\r\nContent-Type: application/json\r\nContent-Length: 6\r\nConnection: close\r\n\r\n%s", `{"q": `)},
	}
	for _, mode := range []struct {
		name string
		env  map[string]string
	}{
		{"inprocess", map[string]string{}},
		{"worker", map[string]string{"KORTEX_WORKER_MODE": "on"}},
	} {
		for _, pl := range []string{"1", "2"} {
			t.Run(mode.name+" PL"+pl, func(t *testing.T) {
				rulesOf := func(ruleEngine, decision string) map[string]string {
					env := map[string]string{"KORTEX_RULE_ENGINE": ruleEngine, "KORTEX_BLOCKING_PARANOIA": pl, "KORTEX_DETECTION_PARANOIA": pl}
					for k, v := range mode.env {
						env[k] = v
					}
					srv, events := newEnv(t, env)
					addr := strings.TrimPrefix(srv.URL, "http://")
					for _, r := range requests {
						rawExchange(t, addr, r.raw)
					}
					out := map[string]string{}
					for _, ev := range s28EventsOf(t, events, decision) {
						out[fmt.Sprint(ev["sample_id"])] = fmt.Sprintf("%v %v", ev["status"], ev["reason"])
					}
					return out
				}
				blocked := rulesOf("On", "block")
				would := rulesOf("DetectionOnly", "would_block")
				for _, r := range requests {
					if blocked[r.id] == "" {
						t.Fatalf("E73 %s: no block event in blocking mode", r.id)
					}
					if would[r.id] != blocked[r.id] {
						t.Errorf("E73 %s: block event      %q\n              would_block event %q", r.id, blocked[r.id], would[r.id])
					}
				}
			})
		}
	}
}
