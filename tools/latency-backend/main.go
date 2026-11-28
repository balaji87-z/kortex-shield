// latency-backend is the no-WAF control of the step-28 latency measurement
// (A6): a Go net/http server that reads the whole request and answers 200
// with a few bytes, at once. It does nothing else, so the time of a request
// sent to it directly is the cost of the client, the loopback connection
// and Go's HTTP server, and the difference to the same request sent through
// the engine is what the engine adds.
//
// tools/parsing-diff-gobackend is not usable for this: it waits 150 ms on
// every connection for leftover bytes (docs/logs/step28-latency-attempt1.txt).
//
// Usage: latency-backend PORT   (listens on 127.0.0.1 only)
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func handle(w http.ResponseWriter, r *http.Request) {
	n, _ := io.Copy(io.Discard, r.Body)
	body := fmt.Sprintf("{\"backend\":\"latency-backend\",\"body_len\":%d}\n", n)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	io.WriteString(w, body)
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: latency-backend PORT")
		os.Exit(2)
	}
	srv := &http.Server{Addr: "127.0.0.1:" + os.Args[1], Handler: http.HandlerFunc(handle), ReadTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
