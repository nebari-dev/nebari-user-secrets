package main

import (
	"net"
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
}

// Accept implements net.Listener.
func (l drainListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if t, ok := c.(*net.TCPConn); ok {
		return &drainConn{TCPConn: t, timeout: l.timeout}, nil
	}
	return c, nil
}

type drainConn struct {
	*net.TCPConn
	timeout time.Duration
}

// Close waits for the client. net/http closes a connection from its own goroutine,
// so this holds up no other.
func (c *drainConn) Close() error {
	end := time.Now().Add(c.timeout)
	for wait := time.Millisecond; unsent(c.TCPConn) > 0; wait = min(2*wait, 100*time.Millisecond) {
		if time.Now().After(end) {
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
