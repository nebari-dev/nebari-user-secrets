package main

import (
	"log/slog"
	"net"
	"sync"
	"time"
)

// maxResolveConnsPerSource caps the connections one source address, normally one
// pod, may hold on the resolve port. HTTP/1.1 serves one request at a time per
// connection, so it also caps that pod's calls waiting for the Kubernetes client's
// rate limit, which every pod shares. A pod needs one connection.
const maxResolveConnsPerSource = 8

// maxResolveConns caps the connections on the resolve port. Each may hold an
// encoded body of about 0.5 MiB until its client has read it. Further ones wait in
// the kernel's listen backlog until one closes.
const maxResolveConns = 128

// perSourceListener closes a new connection at once when its source address
// already holds limit of them, and logs that at most once a minute.
type perSourceListener struct {
	net.Listener
	limit int
	log   *slog.Logger

	mu     sync.Mutex
	open   map[string]int
	warned time.Time
}

func newPerSourceListener(ln net.Listener, limit int, log *slog.Logger) *perSourceListener {
	return &perSourceListener{Listener: ln, limit: limit, log: log, open: map[string]int{}}
}

// Accept implements net.Listener.
func (l *perSourceListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		src := hostOf(c.RemoteAddr().String())
		if l.take(src) {
			return &countedConn{Conn: c, release: sync.OnceFunc(func() { l.give(src) })}, nil
		}
		_ = c.Close()
	}
}

func (l *perSourceListener) take(src string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[src] >= l.limit {
		if now := time.Now(); now.Sub(l.warned) >= time.Minute {
			l.warned = now
			l.log.Warn("connection refused: too many from one source address", "source", src, "limit", l.limit)
		}
		return false
	}
	l.open[src]++
	return true
}

func (l *perSourceListener) give(src string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[src]--; l.open[src] == 0 {
		delete(l.open, src)
	}
}

// hostOf is addr without its port.
func hostOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

type countedConn struct {
	net.Conn
	release func()
}

func (c *countedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}
