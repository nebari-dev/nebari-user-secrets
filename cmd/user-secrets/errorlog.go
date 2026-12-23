package main

import (
	"bytes"
	"io"
	"log"
	"log/slog"
	"sync"
	"time"
)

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
