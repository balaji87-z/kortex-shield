package main

// Worker mode (step-21 T3): body inspection runs in killable worker
// subprocesses so the engine's CPU is bounded by the time budget even on
// pathological bodies (coraza has no per-call cancellation; killing the
// worker is the only way to stop a running inspection).

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// workerJob is one inspection job, framed as a single JSON line on the
// worker's stdin.
type workerJob struct {
	SampleID string `json:"sample_id"`
	// TxID is the id of the request's audit record, used as the Coraza
	// transaction id; Client is the peer address and port of the request's
	// connection, so the audit entry names the real client (E75)
	TxID   string `json:"tx_id,omitempty"`
	Client string `json:"client,omitempty"`
	requestView
	BodyB64 string `json:"body_b64,omitempty"`
	HoldMS  int64  `json:"hold_ms,omitempty"`
	// Fault "die" (TEST ONLY, KORTEX_TEST_FAULT=on): the worker exits while
	// it holds this job (rule 48)
	Fault string `json:"fault,omitempty"`
}

// workerResult is the worker's answer, one JSON line on stdout.
type workerResult struct {
	Interrupted bool `json:"interrupted"`
	Status      int  `json:"status"`
	// WouldStatus: not interrupted, but a rule with a deny action matched
	// (DetectionOnly): the status blocking mode would have sent (E69)
	WouldStatus int      `json:"would_status,omitempty"`
	RuleIDs     []string `json:"rule_ids,omitempty"`
	Error       string   `json:"error,omitempty"`
	ElapsedMS   int64    `json:"elapsed_ms"`
}

// workerMain runs the child loop: load the WAF once, then answer jobs
// until stdin closes. Test hook: KORTEX_TEST_HOLD_BODY_MS plus the job's
// HoldMS (from the X-Kortex-Test-Hold request header) sleeps while
// holding the job, so budget kills are deterministic (rule 48).
func workerMain() {
	cfg := loadConfig()
	// coraza's audit middleware requires the log file to exist at config
	// time; the parent creates it lazily on first write
	if f, aerr := os.OpenFile(cfg.AuditLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); aerr != nil {
		fmt.Fprintf(os.Stderr, "worker: audit touch failed: %v\n", aerr)
	} else {
		f.Close()
	}
	waf, err := buildWAF(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "worker: rule load failed: %v\n", err)
		os.Exit(1)
	}
	// the parent passes the job pipe as ExtraFiles: fd 3 = jobs in,
	// fd 4 = results out (os.StartProcess ExtraFiles start at 3)
	in := bufio.NewReaderSize(os.NewFile(3, "worker-jobs"), 1<<20)
	out := bufio.NewWriter(os.NewFile(4, "worker-results"))
	defer out.Flush()
	enc := json.NewEncoder(out)
	// readiness handshake: the parent must not hand a job to a child that
	// is still loading rules
	if werr := enc.Encode(map[string]bool{"ready": true}); werr != nil {
		return
	}
	out.Flush()
	for {
		line, err := in.ReadString('\n')
		if line == "" && err != nil {
			return // parent closed the pipe: clean exit
		}
		var job workerJob
		if jerr := json.Unmarshal([]byte(line), &job); jerr != nil {
			fmt.Fprintf(os.Stderr, "worker: bad job: %v\n", jerr)
			return
		}
		if job.Fault == "die" && cfg.TestFault {
			os.Exit(3)
		}
		res := runJob(waf, &job)
		if werr := enc.Encode(res); werr != nil {
			return
		}
		out.Flush()
		if err != nil {
			return
		}
	}
}

// runJob executes one full request inspection in the worker and returns
// the result. It mirrors the in-process phases: URI, headers, connection,
// phase 1, body write, phase 2.
func runJob(waf coraza.WAF, job *workerJob) workerResult {
	start := time.Now()
	var tx types.Transaction
	if job.TxID != "" {
		tx = waf.NewTransactionWithID(job.TxID)
	} else {
		tx = waf.NewTransaction()
	}
	defer tx.Close()
	res := workerResult{}
	defer func() {
		res.ElapsedMS = time.Since(start).Milliseconds()
	}()
	job.requestView.feed(tx)
	clientIP, clientPort := "127.0.0.1", 0
	if host, portStr, err := net.SplitHostPort(job.Client); err == nil {
		clientIP = host
		clientPort, _ = strconv.Atoi(portStr)
	}
	tx.ProcessConnection(clientIP, clientPort, "127.0.0.1", 80)
	if job.HoldMS > 0 {
		time.Sleep(time.Duration(job.HoldMS) * time.Millisecond)
	}
	it := tx.ProcessRequestHeaders()
	if it != nil && it.Status != 0 {
		res.Interrupted = true
		res.Status = it.Status
		res.RuleIDs = matchedIDs(tx)
		return res
	}
	if job.BodyB64 != "" {
		body, err := base64.StdEncoding.DecodeString(job.BodyB64)
		if err != nil {
			res.Error = "body-decode: " + err.Error()
			return res
		}
		const chunk = 8192
		for off := 0; off < len(body); off += chunk {
			end := off + chunk
			if end > len(body) {
				end = len(body)
			}
			if _, _, werr := tx.WriteRequestBody(body[off:end]); werr != nil {
				res.Error = "write-body: " + werr.Error()
				return res
			}
		}
	}
	it2, err := tx.ProcessRequestBody()
	if err != nil {
		res.Error = "process-body: " + err.Error()
		return res
	}
	if it2 != nil {
		res.Interrupted = true
		res.Status = it2.Status
		res.RuleIDs = matchedIDs(tx)
	} else if would, ids := shadowVerdict(tx); would != 0 {
		res.WouldStatus = would
		res.RuleIDs = ids
	}
	tx.ProcessLogging()
	return res
}

// workerInspect runs the body inspection through the worker pool. It owns
// the lane slot for the duration and releases it on EVERY return path —
// including the kill path — which is what bounds the engine's CPU.
func (p *pool) inspect(pw *Proxy, rq reqRef, r *http.Request, start time.Time, body []byte) (blocked bool, status int, ruleIDs []string, err error) {
	remaining := time.Duration(pw.cfg.EngineTimeBudgetMS)*time.Millisecond - time.Since(start)
	if remaining <= 0 {
		return false, 0, nil, errOverBudget
	}
	wk := p.checkout(remaining)
	if wk == nil {
		return false, 0, nil, errNoWorker
	}
	// the worker returns to the idle set ONLY if it survived the job; the
	// kill and recycle paths dispose of it themselves (returning a killed
	// worker to idle would hand dead workers to later requests)
	handled := false
	defer func() {
		if !handled {
			p.release(wk)
		}
	}()
	job := workerJob{SampleID: rq.sampleID, TxID: rq.txID, Client: rq.client, requestView: viewOf(r)}
	if pw.cfg.TestHoldBodyMS > 0 && r.Header.Get("X-Kortex-Test-Hold") == "1" {
		job.HoldMS = pw.cfg.TestHoldBodyMS
	}
	if pw.cfg.TestFault && r.Header.Get("X-Kortex-Test-Fault") == "die" {
		job.Fault = "die"
	}
	if len(body) > 0 {
		job.BodyB64 = base64.StdEncoding.EncodeToString(body)
	}
	jb, jerr := json.Marshal(job)
	if jerr != nil {
		return false, 0, nil, jerr
	}
	jb = append(jb, '\n')
	deadline := time.After(remaining)
	done := make(chan workerResult, 1)
	died := make(chan struct{}, 1)
	go func() {
		wk.stdin.Write(jb)
		line, rerr := wk.reader.ReadString('\n')
		if rerr != nil && line == "" {
			// the result pipe closed without an answer: the worker is gone
			// (it exited, or was killed from outside, with or before this job)
			died <- struct{}{}
			return
		}
		var res workerResult
		if uerr := json.Unmarshal([]byte(line), &res); uerr != nil {
			died <- struct{}{}
			return
		}
		done <- res
	}()
	select {
	case <-died:
		// noticed at once, not at the time budget; not a budget kill: the
		// client is not penalised (E70)
		handled = true
		p.died(wk)
		return false, 0, nil, errWorkerDied
	case res := <-done:
		wk.jobs++
		if pw.cfg.WorkerRecycleAfter > 0 && wk.jobs >= pw.cfg.WorkerRecycleAfter {
			handled = true
			p.retire(wk)
		}
		if res.Error != "" {
			return false, 0, nil, fmt.Errorf("%s", res.Error)
		}
		if !res.Interrupted {
			// status carries the shadow verdict (0: none)
			return false, res.WouldStatus, res.RuleIDs, nil
		}
		return res.Interrupted, res.Status, res.RuleIDs, nil
	case <-deadline:
		// budget expired: SIGKILL the worker, count the kill, replace it.
		// The killed worker is NOT returned to idle (handled=true).
		handled = true
		p.kill(wk)
		return false, 0, nil, errKilled
	}
}

// workerServe is the worker-mode body path: fairness gates, one worker
// job bounded by the remaining budget, then block/forward. The lane slot
// is released on every return path (bounded CPU property).
func (p *Proxy) workerServe(w http.ResponseWriter, r *http.Request, rq reqRef, start time.Time, body []byte, inflight *atomic.Int64) {
	defer inflight.Add(-1)
	key := clientKey(r, p.trustedNets)
	if p.fair.penalised(key) {
		p.overload(w, r, rq, start, "client penalty after kill")
		return
	}
	lane := "small"
	if inflight == &p.inflightLarge {
		lane = "large"
	}
	if !p.fair.acquire(key, lane) {
		p.overload(w, r, rq, start, "per-client in-flight cap")
		return
	}
	defer p.fair.release(key, lane)
	blocked, status, ruleIDs, err := p.wpool.inspect(p, rq, r, start, body)
	switch {
	case err == errKilled:
		p.fair.penalise(key)
		p.events.log(rq, "worker-killed", 503, start, "budget expired; worker SIGKILLed")
		p.timeout(w, r, rq, start, "time budget expired in body processing (worker killed)")
	case err == errOverBudget:
		p.timeout(w, r, rq, start, "time budget expired before body processing")
	case err == errNoWorker:
		p.overload(w, r, rq, start, "no worker available")
	case err == errWorkerDied:
		p.engineFailure(w, r, body, rq, start, "worker died while holding the job")
	case err != nil:
		p.timeout(w, r, rq, start, "body-processor-error: "+err.Error())
	case blocked && p.cfg.RuleEngine != "DetectionOnly":
		p.blockWorker(w, rq, start, status, ruleIDs)
	default:
		p.logEncodingIssues(rq, r, body)
		if !blocked {
			p.logShadowVerdict(rq, start, status, ruleIDs)
		} else {
			// interrupted although the mode is DetectionOnly: cannot happen
			// with coraza in DetectionOnly; recorded as a verdict all the same
			if status == 0 {
				status = http.StatusForbidden
			}
			p.logShadowVerdict(rq, start, status, ruleIDs)
		}
		p.forward(w, r, body, rq, start)
	}
}

// blockWorker answers a block decided by a worker result.
func (p *Proxy) blockWorker(w http.ResponseWriter, rq reqRef, start time.Time, status int, ruleIDs []string) {
	w.Header().Set("Connection", "close")
	if status == 0 {
		status = http.StatusForbidden
	}
	w.WriteHeader(status)
	ids := strings.Join(ruleIDs, ",")
	p.events.log(rq, "block", status, start, "rules="+ids)
	fmt.Fprintf(w, "%d kortex-decision=block rules=%s\n", status, ids)
}

var (
	errOverBudget = fmt.Errorf("over budget")
	errNoWorker   = fmt.Errorf("no worker available")
	errKilled     = fmt.Errorf("worker killed at budget")
	errWorkerDied = fmt.Errorf("worker died")
)

// workerHandle is one live worker subprocess.
type workerHandle struct {
	cmd    *os.Process
	stdin  io.WriteCloser
	reader *bufio.Reader
	jobs   int
}

// spawnWorker starts a worker child. Rule load happens inside the child
// before it answers jobs; a pre-spawned spare hides this cost from the
// hot path.
func spawnWorker() (*workerHandle, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	rp, wp, err := os.Pipe() // parent->child jobs
	if err != nil {
		return nil, err
	}
	crp, cwp, err := os.Pipe() // child->parent results
	if err != nil {
		rp.Close()
		wp.Close()
		return nil, err
	}
	// child fds: 3 = read end of the jobs pipe, 4 = write end of results
	attr := &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr, rp, cwp}}
	proc, err := os.StartProcess(exe, []string{exe, "--kortex-worker-child"}, attr)
	if err != nil {
		for _, f := range []*os.File{rp, wp, crp, cwp} {
			f.Close()
		}
		return nil, err
	}
	rp.Close()  // child owns the read end of jobs
	cwp.Close() // child owns the write end of results
	h := &workerHandle{
		cmd:    proc,
		stdin:  wp,                              // parent writes jobs
		reader: bufio.NewReaderSize(crp, 1<<20), // parent reads results
	}
	// wait for the readiness handshake so a loading child never receives
	// a job (rule-load cost is paid here, hidden by pre-spawned spares)
	line, err := h.reader.ReadString('\n')
	if err != nil || line == "" {
		h.stop()
		return nil, fmt.Errorf("worker ready handshake: %w", err)
	}
	var ready map[string]bool
	if jerr := json.Unmarshal([]byte(line), &ready); jerr != nil || !ready["ready"] {
		h.stop()
		return nil, fmt.Errorf("worker ready handshake: bad line %q", line)
	}
	return h, nil
}

func (h *workerHandle) stop() {
	h.stdin.Close()
	h.cmd.Kill()
	h.cmd.Wait()
}

// strconv-free small helpers used by the pool stats.
func itoa(i int) string { return strconv.Itoa(i) }

var _ = strings.TrimSpace
