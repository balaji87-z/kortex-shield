package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ---- step-29 A4: an audit record for every decision -------------------------

// s29Decisions are the events that record what the engine did with a
// request. Other events annotate a request without deciding it
// (would_block, would_reject, worker-killed, backend-error,
// abandoned-body-processing-finished) or belong to no request (mode).
var s29Decisions = map[string]bool{
	"pass": true, "block": true, "framing": true, "limit": true, "content-encoding": true,
	"timeout": true, "overload": true, "engine-failure": true, "fail_open": true, "admin": true,
}

// s29Lines returns the events file line by line, each decoded, and the
// number of lines that are not valid JSON.
func s29Lines(t *testing.T, eventsFile string) ([]map[string]any, int) {
	t.Helper()
	data, err := os.ReadFile(eventsFile)
	if os.IsNotExist(err) {
		return nil, 0
	}
	if err != nil {
		t.Fatalf("read events: %v", err)
	}
	var out []map[string]any
	bad := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			bad++
			continue
		}
		out = append(out, ev)
	}
	return out, bad
}

// s29Exchange is rawExchange that also returns the client's own address, as
// the engine sees it.
func s29Exchange(t *testing.T, addr, raw string) (int, string, string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	local := conn.LocalAddr().String()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprint(conn, raw)
	data, _ := io.ReadAll(conn)
	s := string(data)
	for {
		status := 0
		if m := statusLineRe.FindStringSubmatch(s); m != nil {
			fmt.Sscanf(m[1], "%d", &status)
		}
		body := ""
		if i := strings.Index(s, "\r\n\r\n"); i >= 0 {
			body = s[i+4:]
		}
		if status >= 100 && status < 200 && statusLineRe.MatchString(body) {
			s = body
			continue
		}
		return status, body, local
	}
}

func s29Get(id, target string, hdr ...string) string {
	extra := ""
	for _, h := range hdr {
		extra += h + "\r\n"
	}
	return fmt.Sprintf("GET %s HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: %s\r\n%s\r\n", target, id, extra)
}

func s29PostCT(id, target, ctype, body string, hdr ...string) string {
	extra := ""
	for _, h := range hdr {
		extra += h + "\r\n"
	}
	return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: %s\r\nContent-Type: %s\r\n%sContent-Length: %d\r\n\r\n%s",
		target, id, ctype, extra, len(body), body)
}

// s29ClosedPort returns the address of a port nothing listens on.
func s29ClosedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

const s29XSS = "q=%3Cscript%3Ealert(1)%3C/script%3E"

// E74: every answer the engine gives has exactly one decision record in
// kortex-events.jsonl, with the decision and the status of the answer, and
// every answer the engine writes itself that is not a 2xx carries a kortex
// marker (docs/block-discriminator.md says so). One request per kind of
// answer, in-process and, where the worker path differs, in worker mode.
// Read from the code before this test was written (docs/plan-step29-a3-a4.md):
// the engine's own 502 has no marker and no event of its own, and the admin
// paths answer without any event.
func TestE74EveryAnswerHasOneDecisionRecord(t *testing.T) {
	form := "application/x-www-form-urlencoded"
	cases := []struct {
		name       string
		env        map[string]string
		raw        func(id string) string
		status     int
		marker     string // must be in the body when not empty
		decision   string
		evStatus   int
		annotation string // an event that must also be there, exactly once
	}{
		{"pass", nil, func(id string) string { return s29Get(id, "/ok?x=1") }, 200, "stub-ok", "pass", 0, ""},
		{"block-403", nil, func(id string) string { return s29Get(id, "/s?"+s29XSS) }, 403, "403 kortex-decision=block", "block", 403, ""},
		{"block-400-body-parse", nil, func(id string) string { return s29PostCT(id, "/api", "application/json", `{"a": `) }, 400, "400 kortex-decision=block", "block", 400, ""},
		{"framing", nil, func(id string) string {
			return "POST /form HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: " + id + "\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n" + s24Chunked
		}, 400, "400 kortex-decision=framing", "framing", 400, ""},
		{"limit", map[string]string{"KORTEX_MAX_INSPECTED_BYTES": "16"}, func(id string) string { return s29PostCT(id, "/form", form, "a="+strings.Repeat("b", 64)) }, 413, "413 kortex-decision=limit", "limit", 413, ""},
		{"content-encoding", nil, func(id string) string { return s29PostCT(id, "/form", form, "a=1", "Content-Encoding: gzip") }, 415, "415 kortex-decision=content-encoding", "content-encoding", 415, ""},
		{"timeout", map[string]string{"KORTEX_ENGINE_TIME_BUDGET_MS": "0"}, func(id string) string { return s29PostCT(id, "/form", form, "a=1") }, 503, "503 kortex-decision=timeout", "timeout", 503, ""},
		{"overload", map[string]string{"KORTEX_MAX_INFLIGHT_BODY": "0"}, func(id string) string { return s29PostCT(id, "/form", form, "a=1") }, 503, "503 kortex-decision=overload", "overload", 503, ""},
		{"engine-failure", map[string]string{"KORTEX_TEST_FAULT": "on"}, func(id string) string { return s29PostCT(id, "/form", form, "a=1", s28Fault) }, 503, "503 kortex-decision=engine-failure", "engine-failure", 503, ""},
		{"fail-open", map[string]string{"KORTEX_TEST_FAULT": "on", "KORTEX_FAIL_MODE": "open"}, func(id string) string { return s29PostCT(id, "/form", form, "a=1", s28Fault) }, 200, "stub-ok", "fail_open", 0, ""},
		{"backend-unreachable", map[string]string{"KORTEX_BACKEND_URL": "CLOSED"}, func(id string) string { return s29Get(id, "/ok") }, 502, "502 kortex-decision=backend-error", "pass", 0, "backend-error"},
		{"admin-config", nil, func(id string) string { return s29Get(id, "/__kortex/config") }, 200, "", "admin", 200, ""},
		{"admin-stats", nil, func(id string) string { return s29Get(id, "/__kortex/stats") }, 200, "", "admin", 200, ""},
		{"worker: pass", workerEnv(nil), func(id string) string { return s29PostCT(id, "/form", form, "a=1") }, 200, "stub-ok", "pass", 0, ""},
		{"worker: block-403", workerEnv(nil), func(id string) string { return s29PostCT(id, "/form", form, s29XSS) }, 403, "403 kortex-decision=block", "block", 403, ""},
		{"worker: block-400-body-parse", workerEnv(nil), func(id string) string { return s29PostCT(id, "/api", "application/json", `{"a": `) }, 400, "400 kortex-decision=block", "block", 400, ""},
		{"worker: timeout", workerEnv(map[string]string{"KORTEX_ENGINE_TIME_BUDGET_MS": "0"}), func(id string) string { return s29PostCT(id, "/form", form, "a=1") }, 503, "503 kortex-decision=timeout", "timeout", 503, ""},
		{"worker: engine-failure", workerEnv(map[string]string{"KORTEX_TEST_FAULT": "on"}), func(id string) string { return s29PostCT(id, "/form", form, "a=1", s28Fault) }, 503, "503 kortex-decision=engine-failure", "engine-failure", 503, ""},
		{"worker: fail-open", workerEnv(map[string]string{"KORTEX_TEST_FAULT": "on", "KORTEX_FAIL_MODE": "open"}), func(id string) string { return s29PostCT(id, "/form", form, "a=1", s28Fault) }, 200, "stub-ok", "fail_open", 0, ""},
		{"worker: backend-unreachable", workerEnv(map[string]string{"KORTEX_BACKEND_URL": "CLOSED"}), func(id string) string { return s29PostCT(id, "/form", form, "a=1") }, 502, "502 kortex-decision=backend-error", "pass", 0, "backend-error"},
	}
	check := func(t *testing.T, events, id, decision string, evStatus int, annotation string) {
		t.Helper()
		lines, bad := s29Lines(t, events)
		if bad != 0 {
			t.Errorf("E74: %d event line(s) are not valid JSON", bad)
		}
		var decisions, annotations []map[string]any
		for _, ev := range lines {
			if ev["sample_id"] != id {
				continue
			}
			d, _ := ev["decision"].(string)
			if s29Decisions[d] {
				decisions = append(decisions, ev)
			}
			if annotation != "" && d == annotation {
				annotations = append(annotations, ev)
			}
		}
		if len(decisions) != 1 {
			t.Fatalf("E74: want exactly 1 decision record, got %d: %v", len(decisions), decisions)
		}
		if decisions[0]["decision"] != decision || decisions[0]["status"] != float64(evStatus) {
			t.Errorf("E74: record: want decision %s status %d, got %v status %v", decision, evStatus, decisions[0]["decision"], decisions[0]["status"])
		}
		if annotation != "" && len(annotations) != 1 {
			t.Errorf("E74: want exactly 1 %s event, got %d", annotation, len(annotations))
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := map[string]string{}
			for k, v := range c.env {
				if v == "CLOSED" {
					v = "http://" + s29ClosedPort(t)
				}
				env[k] = v
			}
			srv, events := newEnv(t, env)
			id := "e74-" + strings.NewReplacer(" ", "", ":", "-").Replace(c.name)
			status, body := rawExchange(t, strings.TrimPrefix(srv.URL, "http://"), c.raw(id))
			if status != c.status {
				t.Errorf("E74: status: want %d, got %d %q", c.status, status, strings.TrimSpace(body))
			}
			if c.marker != "" && !strings.Contains(body, c.marker) {
				t.Errorf("E74: body: want %q in it, got %q", c.marker, strings.TrimSpace(body))
			}
			check(t, events, id, c.decision, c.evStatus, c.annotation)
		})
	}
	// the admin paths refuse a client that is not on loopback; no socket of
	// this test can come from elsewhere, so the handler is called directly
	t.Run("admin-refused", func(t *testing.T) {
		_, events := newEnv(t, nil)
		handler := buildHandler(loadConfig())
		for _, path := range []string{"config", "stats"} {
			id := "e74-admin-refused-" + path
			req := httptest.NewRequest("GET", "http://engine/__kortex/"+path, nil)
			req.RemoteAddr = "10.1.2.3:4444"
			req.Header.Set("X-Kortex-Sample-Id", id)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != 403 || strings.TrimSpace(rec.Body.String()) != "403 kortex-decision=admin" {
				t.Errorf("E74: %s: want 403 with body \"403 kortex-decision=admin\", got %d %q", path, rec.Code, strings.TrimSpace(rec.Body.String()))
			}
			check(t, events, id, "admin", 403, "")
		}
	})
}

// s29Audit returns id, client_ip and client_port of every entry of a Coraza
// audit log.
func s29Audit(t *testing.T, auditFile string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(auditFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var out []map[string]any
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, `{"transaction"`) {
			continue
		}
		var doc struct {
			Transaction map[string]any `json:"transaction"`
		}
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			t.Fatalf("audit line does not parse: %v", err)
		}
		out = append(out, doc.Transaction)
	}
	return out
}

// E75: a record names the request it is about without the test harness's
// X-Kortex-Sample-Id header: an id made by the engine (tx_id), the client's
// address and port, the method, the Host and the path. The path is the
// request target up to the first "?": the query is not recorded. For a
// block, the Coraza audit entry of the same request has the same id as its
// transaction id and the same client address and port, in-process and in
// worker mode.
func TestE75RecordIdentifiesTheRequest(t *testing.T) {
	txIDRe := regexp.MustCompile(`^[0-9a-f]{24}$`)
	type want struct{ decision, method, host, path string }
	identify := func(t *testing.T, events, local string, w want) map[string]any {
		t.Helper()
		lines, _ := s29Lines(t, events)
		var found []map[string]any
		for _, ev := range lines {
			if ev["decision"] == w.decision {
				found = append(found, ev)
			}
		}
		if len(found) != 1 {
			t.Fatalf("E75: want exactly 1 %s event, got %d", w.decision, len(found))
		}
		ev := found[0]
		id, _ := ev["tx_id"].(string)
		if !txIDRe.MatchString(id) {
			t.Errorf("E75: tx_id: want 24 hex digits, got %v", ev["tx_id"])
		}
		for k, v := range map[string]string{"client": local, "method": w.method, "host": w.host, "path": w.path} {
			if ev[k] != v {
				t.Errorf("E75: %s: want %q, got %v", k, v, ev[k])
			}
		}
		return ev
	}
	for _, mode := range []struct {
		name string
		env  map[string]string
	}{{"in-process", nil}, {"worker", workerEnv(nil)}} {
		t.Run(mode.name+"/block", func(t *testing.T) {
			srv, events := newEnv(t, mode.env)
			raw := fmt.Sprintf("POST /shop/cart?coupon=SPRING HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(s29XSS), s29XSS)
			status, body, local := s29Exchange(t, strings.TrimPrefix(srv.URL, "http://"), raw)
			if status != 403 || !strings.Contains(body, "kortex-decision=block") {
				t.Fatalf("E75 premise: want 403 block, got %d %q", status, body)
			}
			ev := identify(t, events, local, want{"block", "POST", "localhost", "/shop/cart"})
			entries := s29Audit(t, filepath.Join(filepath.Dir(events), "audit.log"))
			if len(entries) != 1 {
				t.Fatalf("E75: want 1 audit entry for the block, got %d", len(entries))
			}
			if entries[0]["id"] != ev["tx_id"] {
				t.Errorf("E75: the audit entry's transaction id %v is not the record's tx_id %v", entries[0]["id"], ev["tx_id"])
			}
			if got := fmt.Sprintf("%v:%v", entries[0]["client_ip"], entries[0]["client_port"]); got != local {
				t.Errorf("E75: the audit entry's client: want %s, got %s", local, got)
			}
		})
		t.Run(mode.name+"/pass", func(t *testing.T) {
			srv, events := newEnv(t, mode.env)
			raw := "POST /api/v2/orders?page=2&sort=asc HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=1"
			status, body, local := s29Exchange(t, strings.TrimPrefix(srv.URL, "http://"), raw)
			if status != 200 || !strings.Contains(body, "stub-ok") {
				t.Fatalf("E75 premise: want the request forwarded, got %d %q", status, body)
			}
			identify(t, events, local, want{"pass", "POST", "shop.example", "/api/v2/orders"})
		})
	}
	t.Run("gate/framing", func(t *testing.T) {
		srv, events := newEnv(t, nil)
		raw := "POST /upload/file?name=a HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n" + s24Chunked
		status, body, local := s29Exchange(t, strings.TrimPrefix(srv.URL, "http://"), raw)
		if status != 400 || !strings.Contains(body, "kortex-decision=framing") {
			t.Fatalf("E75 premise: want 400 framing, got %d %q", status, body)
		}
		identify(t, events, local, want{"framing", "POST", "localhost", "/upload/file"})
	})
	t.Run("gate/long-path-is-cut", func(t *testing.T) {
		srv, events := newEnv(t, nil)
		long := "/" + strings.Repeat("a", 400)
		raw := "POST " + long + " HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n" + s24Chunked
		_, _, local := s29Exchange(t, strings.TrimPrefix(srv.URL, "http://"), raw)
		identify(t, events, local, want{"framing", "POST", "localhost", long[:256]})
	})
}

// E76: every line of kortex-events.jsonl is valid JSON whatever bytes a
// request carries. The harness header's value, the method and the path come
// from the client; a line that does not parse is a record lost to whoever
// reads the file.
func TestE76EveryRecordIsValidJSON(t *testing.T) {
	cases := []struct{ name, raw string }{
		{"sample id with bytes above 0x7f, forwarded",
			"GET /ok HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: e76-\x80\xff-a\r\n\r\n"},
		{"sample id with bytes above 0x7f, blocked",
			"GET /s?" + s29XSS + " HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: e76-\xe9\xff-b\r\n\r\n"},
		{"sample id with a control byte, refused by the gate",
			"GET /ok HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: e76-\x01\x1f-c\r\n\r\n"},
		{"path with bytes above 0x7f and a quote",
			"GET /p\x80\xfe\"q HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: e76-d\r\n\r\n"},
		{"method with a quote and a backslash, refused by the gate",
			"G\"E\\T /ok HTTP/1.1\r\nHost: localhost\r\nX-Kortex-Sample-Id: e76-e\r\n\r\n"},
	}
	for _, mode := range []struct {
		name string
		env  map[string]string
	}{{"in-process", nil}, {"worker", workerEnv(nil)}} {
		for _, c := range cases {
			t.Run(mode.name+"/"+c.name, func(t *testing.T) {
				srv, events := newEnv(t, mode.env)
				status, _ := rawExchange(t, strings.TrimPrefix(srv.URL, "http://"), c.raw)
				if status == 0 {
					t.Fatalf("E76 premise: the engine must answer")
				}
				lines, bad := s29Lines(t, events)
				decisions := 0
				for _, ev := range lines {
					if d, _ := ev["decision"].(string); s29Decisions[d] {
						decisions++
					}
				}
				if bad != 0 {
					t.Fatalf("E76: %d line(s) of the events file are not valid JSON (status %d)", bad, status)
				}
				if decisions != 1 {
					t.Fatalf("E76: want exactly 1 readable decision record, got %d", decisions)
				}
			})
		}
	}
}

// E77: the guard for E75. A record holds no query string, no header value
// and no body: a token in the query, an Authorization header, a cookie and a
// body field do not appear anywhere in the events file, for a forwarded, a
// blocked and a gate-refused request, in-process and in worker mode.
func TestE77RecordsHoldNoQueryHeaderOrBodyData(t *testing.T) {
	canaries := []string{"QUERYCANARY29", "HEADERCANARY29", "COOKIECANARY29", "BODYCANARY29"}
	head := func(target string, extra ...string) string {
		s := "POST " + target + " HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer HEADERCANARY29\r\nCookie: session=COOKIECANARY29\r\nContent-Type: application/x-www-form-urlencoded\r\n"
		for _, h := range extra {
			s += h + "\r\n"
		}
		return s
	}
	pass := "card=BODYCANARY29"
	block := "card=BODYCANARY29&" + s29XSS
	cases := []struct {
		name, raw string
		status    int
	}{
		{"forwarded", head("/pay?token=QUERYCANARY29") + fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(pass), pass), 200},
		{"blocked", head("/pay?token=QUERYCANARY29") + fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(block), block), 403},
		{"refused by the gate", head("/pay?token=QUERYCANARY29", "Transfer-Encoding: chunked") + fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(pass), pass), 400},
	}
	for _, mode := range []struct {
		name string
		env  map[string]string
	}{{"in-process", nil}, {"worker", workerEnv(nil)}} {
		for _, c := range cases {
			t.Run(mode.name+"/"+c.name, func(t *testing.T) {
				srv, events := newEnv(t, mode.env)
				status, body := rawExchange(t, strings.TrimPrefix(srv.URL, "http://"), c.raw)
				if status != c.status {
					t.Fatalf("E77 premise: want %d, got %d %q", c.status, status, strings.TrimSpace(body))
				}
				data, err := os.ReadFile(events)
				if err != nil {
					t.Fatalf("read events: %v", err)
				}
				for _, canary := range canaries {
					if strings.Contains(string(data), canary) {
						t.Errorf("E77: the events file holds %s", canary)
					}
				}
				if !strings.Contains(string(data), `"decision"`) {
					t.Fatalf("E77: no record at all")
				}
			})
		}
	}
}
