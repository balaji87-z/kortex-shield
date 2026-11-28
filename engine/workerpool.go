package main

// Worker pool (step-21 T3): fixed set of worker subprocesses plus
// pre-spawned spares. A kill removes one worker; the spare takes its
// place immediately and a replacement spare is spawned in the background.

import (
	"fmt"
	"sync"
	"time"
)

// testSpawnGate, when set by a test, is called by a background replacement
// spawn before it starts the worker, so a test can hold the spawn at a known
// point (rule 48). Nil outside tests.
var testSpawnGate func()

type pool struct {
	mu       sync.Mutex
	idle     []*workerHandle
	busy     int
	total    int // live workers (busy + idle)
	size     int // configured pool size (service slots)
	spares   int // configured spare count
	kills    int
	recycled int
	deaths   int  // workers that died on their own or were killed from outside
	spawning int  // background replacement spawns in flight (rule 50)
	closed   bool // set by close: no worker may join the pool any more
	spawnWG  sync.WaitGroup
}

func newPool(size, spares int) (*pool, error) {
	p := &pool{size: size, spares: spares}
	for i := 0; i < size+spares; i++ {
		wk, err := spawnWorker()
		if err != nil {
			return nil, fmt.Errorf("worker spawn: %w", err)
		}
		p.idle = append(p.idle, wk)
		p.total++
	}
	return p, nil
}

// checkout takes an idle worker, waiting up to d for one to free up.
func (p *pool) checkout(d time.Duration) *workerHandle {
	deadline := time.After(d)
	for {
		p.mu.Lock()
		if len(p.idle) > 0 {
			wk := p.idle[len(p.idle)-1]
			p.idle = p.idle[:len(p.idle)-1]
			p.busy++
			p.mu.Unlock()
			return wk
		}
		p.mu.Unlock()
		select {
		case <-deadline:
			return nil
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// release returns a worker to the idle set.
func (p *pool) release(wk *workerHandle) {
	p.mu.Lock()
	p.busy--
	if p.closed {
		p.total--
		p.mu.Unlock()
		wk.stop()
		return
	}
	p.idle = append(p.idle, wk)
	p.mu.Unlock()
}

// kill SIGKILLs a worker at the budget, counts the kill and spawns a
// replacement in the background (the spare already covers the hot path).
func (p *pool) kill(wk *workerHandle) {
	p.mu.Lock()
	p.busy--
	p.total--
	p.kills++
	p.mu.Unlock()
	p.replace(wk)
}

// died removes a worker that was found dead (its result pipe closed), counts
// the death and spawns a replacement in the background.
func (p *pool) died(wk *workerHandle) {
	p.mu.Lock()
	p.busy--
	p.total--
	p.deaths++
	p.mu.Unlock()
	p.replace(wk)
}

// deathCount is the number of workers found dead since the start.
func (p *pool) deathCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.deaths
}

// retire closes a worker that reached its recycle-after-N job count and
// spawns a replacement in the background.
func (p *pool) retire(wk *workerHandle) {
	p.mu.Lock()
	p.busy--
	p.total--
	p.recycled++
	p.mu.Unlock()
	p.replace(wk)
}

// replace stops a worker that left the pool and spawns its replacement in
// the background. The spawn is counted while it runs, and close waits for
// it: a worker that is ready only after the pool was closed is stopped at
// once instead of joining a pool nobody will ever close again (E67).
func (p *pool) replace(wk *workerHandle) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		go wk.stop()
		return
	}
	p.spawning++
	p.spawnWG.Add(1)
	p.mu.Unlock()
	go func() {
		defer p.spawnWG.Done()
		wk.stop()
		if testSpawnGate != nil {
			testSpawnGate()
		}
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		var nw *workerHandle
		var err error
		if !closed {
			nw, err = spawnWorker()
		}
		p.mu.Lock()
		p.spawning--
		if nw != nil && err == nil && !p.closed {
			p.idle = append(p.idle, nw)
			p.total++
			nw = nil
		}
		p.mu.Unlock()
		if nw != nil && err == nil {
			nw.stop()
		}
	}()
}

func (p *pool) stats() (total, busy, idle, kills, recycled int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.total, p.busy, len(p.idle), p.kills, p.recycled
}

// spawnsInFlight is the number of background replacement spawns running.
func (p *pool) spawnsInFlight() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.spawning
}

// close stops the idle workers and waits for the background spawns; no
// worker of the pool is alive when it returns, unless one is still busy
// with a job (its release or retirement stops it).
func (p *pool) close() {
	p.mu.Lock()
	p.closed = true
	idle := p.idle
	p.idle = nil
	p.total -= len(idle)
	p.mu.Unlock()
	for _, wk := range idle {
		wk.stop()
	}
	p.spawnWG.Wait()
}
