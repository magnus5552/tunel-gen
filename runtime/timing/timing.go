// Package timing implements inter-packet delay shaping for tunnel-gen.
package timing

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"net"
	"sync"
	"time"

	"tunnel-gen/dsl"
)

// Engine shapes the timing of outbound writes.
type Engine interface {
	// Write sends data through the underlying connection according to
	// the configured timing policy.
	Write(conn net.Conn, data []byte) (int, error)
	// Flush sends any buffered data immediately (used by batch mode).
	Flush(conn net.Conn) error
}

// ── None ─────────────────────────────────────────────────────────────────────

type noneEngine struct{}

func (e *noneEngine) Write(conn net.Conn, data []byte) (int, error) {
	return conn.Write(data)
}
func (e *noneEngine) Flush(_ net.Conn) error { return nil }

// ── Delay ─────────────────────────────────────────────────────────────────────
// Adds a random delay drawn from [min, max] before each write.

type delayEngine struct {
	min, max time.Duration
}

func (e *delayEngine) Write(conn net.Conn, data []byte) (int, error) {
	d := randomDuration(e.min, e.max)
	time.Sleep(d)
	return conn.Write(data)
}
func (e *delayEngine) Flush(_ net.Conn) error { return nil }

// ── Batch ─────────────────────────────────────────────────────────────────────
// Buffers writes and flushes the buffer periodically.

type batchEngine struct {
	interval time.Duration
	mu       sync.Mutex
	buf      bytes.Buffer
	stopCh   chan struct{}
}

func newBatch(interval time.Duration) *batchEngine {
	return &batchEngine{
		interval: interval,
		stopCh:   make(chan struct{}),
	}
}

func (e *batchEngine) Write(conn net.Conn, data []byte) (int, error) {
	e.mu.Lock()
	n, err := e.buf.Write(data)
	e.mu.Unlock()
	return n, err
}

func (e *batchEngine) Flush(conn net.Conn) error {
	e.mu.Lock()
	if e.buf.Len() == 0 {
		e.mu.Unlock()
		return nil
	}
	data := make([]byte, e.buf.Len())
	copy(data, e.buf.Bytes())
	e.buf.Reset()
	e.mu.Unlock()

	_, err := conn.Write(data)
	return err
}

// StartBatchFlusher starts a background goroutine that flushes the buffer
// periodically. Call stop() to terminate it.
func (e *batchEngine) StartBatchFlusher(conn net.Conn) (stop func()) {
	ticker := time.NewTicker(e.interval)
	go func() {
		for {
			select {
			case <-ticker.C:
				e.Flush(conn) //nolint:errcheck
			case <-e.stopCh:
				ticker.Stop()
				return
			}
		}
	}()
	return func() { close(e.stopCh) }
}

// ── Factory ───────────────────────────────────────────────────────────────────

// New creates a timing Engine from the DSL config.
func New(cfg *dsl.TimingConf) (Engine, error) {
	switch cfg.Mode {
	case "", "none":
		return &noneEngine{}, nil

	case "delay":
		minD := time.Duration(cfg.DelayMinMs) * time.Millisecond
		maxD := time.Duration(cfg.DelayMaxMs) * time.Millisecond
		if minD > maxD {
			minD, maxD = maxD, minD
		}
		return &delayEngine{min: minD, max: maxD}, nil

	case "batch":
		interval := time.Duration(cfg.BatchIntervalMs) * time.Millisecond
		if interval <= 0 {
			interval = 50 * time.Millisecond
		}
		return newBatch(interval), nil

	default:
		return &noneEngine{}, nil
	}
}

// randomDuration returns a random duration in [min, max].
func randomDuration(min, max time.Duration) time.Duration {
	if min >= max {
		return min
	}
	r, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return min
	}
	return min + time.Duration(r.Int64())
}
