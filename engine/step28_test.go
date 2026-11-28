package main

import (
	"os"
	"os/exec"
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
