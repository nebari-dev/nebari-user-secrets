package main

import (
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// drainTimeout is how long a client has to take the end of a response after the
// server is done with it.
const drainTimeout = 10 * time.Second

// drainListener's connections stay open on Close until the client has taken all
// that was sent, for at most timeout, and are then reset. A plain close returns at
// once and leaves the unsent data to the kernel: a client that never reads could
// pile that up without holding a connection the service still counts.
type drainListener struct {
	net.Listener
	timeout time.Duration
	// closed is set when the server stops: its connections then close at once,
	// because http.Server.Shutdown closes idle ones one after the other.
	closed atomic.Bool
}

// Close implements net.Listener.
func (l *drainListener) Close() error {
	l.closed.Store(true)
	return l.Listener.Close()
}

// Accept implements net.Listener.
func (l *drainListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if t, ok := c.(*net.TCPConn); ok {
		return &drainConn{TCPConn: t, listener: l}, nil
	}
	return c, nil
}

type drainConn struct {
	*net.TCPConn
	listener *drainListener
	failed   atomic.Bool // a write failed, so the client has had its time
}

func (c *drainConn) Write(b []byte) (int, error) {
	n, err := c.TCPConn.Write(b)
	if err != nil {
		c.failed.Store(true)
	}
	return n, err
}

// Close waits for the client. net/http closes a connection from its own goroutine,
// except while it shuts down.
func (c *drainConn) Close() error {
	if c.listener.closed.Load() {
		return c.TCPConn.Close()
	}
	end := time.Now().Add(c.listener.timeout)
	for wait := time.Millisecond; unsent(c.TCPConn) > 0; wait = min(2*wait, 100*time.Millisecond) {
		if c.failed.Load() || time.Now().After(end) {
			_ = c.SetLinger(0) // reset, which drops the data
			break
		}
		time.Sleep(wait)
	}
	return c.TCPConn.Close()
}

// unsent is how many bytes the client has not acknowledged, 0 if that is unknown
// or the connection is gone.
func unsent(c syscall.Conn) int {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	n := 0
	_ = raw.Control(func(fd uintptr) {
		// The count stays above 0 on a connection the client has reset.
		if _, err := unix.Getpeername(int(fd)); err == nil {
			n, _ = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
		}
	})
	return n
}
