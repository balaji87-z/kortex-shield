package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Event is one line of kortex-events.jsonl: the audit record of what the
// engine did with a request (docs/engine-design.md, step 29). The first six
// fields are those of step 15; the last five name the request.
type Event struct {
	TS        string  `json:"ts"`
	SampleID  string  `json:"sample_id"`
	Decision  string  `json:"decision"`
	Status    int     `json:"status"`
	ElapsedMS float64 `json:"elapsed_ms"`
	Reason    string  `json:"reason"`
	TxID      string  `json:"tx_id"`
	Client    string  `json:"client"`
	Method    string  `json:"method"`
	Host      string  `json:"host"`
	Path      string  `json:"path"`
}

// reqRef names the request an event is about. Nothing in it comes from the
// query string, from a header other than Host and the harness's
// X-Kortex-Sample-Id, or from the body (E77).
type reqRef struct {
	sampleID string // X-Kortex-Sample-Id, a header of the test harness
	txID     string // made by the engine; also the Coraza transaction id
	client   string // peer address and port of the connection
	method   string
	host     string
	path     string // request target up to the first "?"
}

const (
	maxRefMethod = 16
	maxRefHost   = 255
	maxRefPath   = 256
)

// newTxID returns 24 hex digits from 12 random bytes.
func newTxID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		// no randomness: the time still tells two requests apart
		return fmt.Sprintf("%024x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// targetPath is a request target up to its first "?", capped.
func targetPath(target string) string {
	path, _, _ := strings.Cut(target, "?")
	return cut(path, maxRefPath)
}

// refOfHead names a request from the raw bytes of its head, for the gate,
// which decides before any parser has run: the first line is split on
// spaces, as far as it goes.
func refOfHead(conn net.Conn, head []byte) reqRef {
	rq := reqRef{sampleID: headSampleID(head), txID: newTxID()}
	if conn != nil && conn.RemoteAddr() != nil {
		rq.client = conn.RemoteAddr().String()
	}
	line := string(head)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	f := strings.Fields(strings.TrimSuffix(line, "\r"))
	if len(f) >= 1 {
		rq.method = cut(f[0], maxRefMethod)
	}
	if len(f) >= 2 {
		rq.path = targetPath(f[1])
	}
	if hosts := headHostLines(head); len(hosts) > 0 {
		rq.host = cut(hosts[0], maxRefHost)
	}
	return rq
}

// refOfRequest names a request for the handler. A connection that came
// through the gate brings the gate's id, client, method, Host line and path;
// a handler called without the gate (tests) builds them from the request.
func refOfRequest(r *http.Request) reqRef {
	rq, ok := r.Context().Value(reqRefKey).(reqRef)
	if !ok {
		target := r.RequestURI
		if target == "" {
			target = r.URL.RequestURI()
		}
		rq = reqRef{txID: newTxID(), client: r.RemoteAddr, method: cut(r.Method, maxRefMethod),
			host: cut(r.Host, maxRefHost), path: targetPath(target)}
	}
	rq.sampleID = r.Header.Get("X-Kortex-Sample-Id")
	return rq
}

type eventLogger struct {
	mu   sync.Mutex
	path string
}

func newEventLogger(path string) *eventLogger { return &eventLogger{path: path} }

func (l *eventLogger) log(rq reqRef, decision string, status int, start time.Time, reason string) {
	if l == nil {
		return
	}
	ev := Event{
		TS:        time.Now().UTC().Format(time.RFC3339Nano),
		SampleID:  rq.sampleID,
		Decision:  decision,
		Status:    status,
		ElapsedMS: float64(time.Since(start).Microseconds()) / 1000.0,
		Reason:    reason,
		TxID:      rq.txID,
		Client:    rq.client,
		Method:    rq.method,
		Host:      rq.host,
		Path:      rq.path,
	}
	// a JSON encoder, not %q: every line must parse whatever bytes a client
	// sent (E76); bytes that are not valid UTF-8 become U+FFFD
	var line bytes.Buffer
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		fmt.Fprintf(os.Stderr, "kortex-engine: event encode failed: %v\n", err)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kortex-engine: events open failed: %v\n", err)
		return
	}
	defer f.Close()
	f.Write(line.Bytes())
}
