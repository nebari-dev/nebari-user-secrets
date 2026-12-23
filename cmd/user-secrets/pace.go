package main

import (
	"bytes"
	"io"
	"log"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// Requests one source may make on the resolve port: pacePerRequest apart on
// average, after a burst of paceBurst. A pod needs one, and a few more to retry.
const (
	pacePerRequest = 100 * time.Millisecond
	paceBurst      = 20
	// paceSources is how many sources are remembered before idle ones are dropped.
	paceSources = 1024
)

// pacer makes a source that asks too often wait. Every request writes log lines,
// so without it one pod could push the audit lines of others out of a node's
// rotated logs, by requests that need no token and no Kubernetes call. The wait
// holds the connection, and a source has few of those (perSourceListener).
type pacer struct {
	next  http.Handler
	now   func() time.Time
	sleep func(time.Duration)

	mu   sync.Mutex
	free map[string]time.Time // when the source's burst is whole again
}

func newPacer(next http.Handler) *pacer {
	return &pacer{next: next, now: time.Now, sleep: time.Sleep, free: map[string]time.Time{}}
}

func (p *pacer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if d := p.wait(hostOf(r.RemoteAddr)); d > 0 {
		p.sleep(d)
	}
	p.next.ServeHTTP(w, r)
}

// wait books a request for src and returns how long it must wait.
func (p *pacer) wait(src string) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if len(p.free) >= paceSources {
		for s, t := range p.free {
			if !t.After(now) {
				delete(p.free, s)
			}
		}
	}
	t := p.free[src]
	if t.Before(now) {
		t = now
	}
	t = t.Add(pacePerRequest)
	p.free[src] = t
	return t.Sub(now) - paceBurst*pacePerRequest
}

// maxServerError is what is kept of one net/http error message.
const maxServerError = 200

// serverErrors logs net/http's own messages, such as a failed TLS handshake: cut
// to maxServerError, because a client chooses part of the text, and at most one a
// second.
type serverErrors struct {
	log *slog.Logger
	now func() time.Time

	mu      sync.Mutex
	last    time.Time
	dropped int
}

var _ io.Writer = (*serverErrors)(nil)

func newServerErrorLog(logger *slog.Logger) *log.Logger {
	return log.New(&serverErrors{log: logger, now: time.Now}, "", 0)
}

func (s *serverErrors) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Sub(s.last) < time.Second {
		s.dropped++
		return len(b), nil
	}
	msg := bytes.TrimSpace(b)
	s.log.Warn("http server", "error", string(msg[:min(len(msg), maxServerError)]), "dropped_before", s.dropped)
	s.last, s.dropped = now, 0
	return len(b), nil
}
