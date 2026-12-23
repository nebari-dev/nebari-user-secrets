package main

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

// dialFrom connects to ln from a loopback address and reports whether the
// listener kept the connection open.
func dialFrom(t *testing.T, ln net.Listener, source string) (net.Conn, bool) {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	c, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// The server greets each connection it keeps.
	_, err = io.ReadFull(c, make([]byte, 1))
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("neither kept nor closed")
	}
	return c, err == nil
}

func TestPerSourceListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	ln := newPerSourceListener(inner, 2, slog.New(slog.NewJSONHandler(&logged, nil)))
	defer func() { _ = ln.Close() }()
	closed := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = c.Write([]byte("k"))
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
				_ = c.Close() // the server may close twice; it counts once
				closed <- struct{}{}
			}()
		}
	}()

	first, ok := dialFrom(t, ln, "127.0.0.1")
	if !ok {
		t.Fatal("first connection refused")
	}
	if _, ok := dialFrom(t, ln, "127.0.0.1"); !ok {
		t.Fatal("second connection refused")
	}
	if _, ok := dialFrom(t, ln, "127.0.0.1"); ok {
		t.Fatal("third connection from one source kept")
	}
	if _, ok := dialFrom(t, ln, "127.0.0.2"); !ok {
		t.Fatal("another source refused")
	}
	_ = first.Close()
	<-closed
	if _, ok := dialFrom(t, ln, "127.0.0.1"); !ok {
		t.Fatal("refused after one closed")
	}
	if _, ok := dialFrom(t, ln, "127.0.0.1"); ok {
		t.Fatal("one close freed two places")
	}
	ln.mu.Lock()
	defer ln.mu.Unlock()
	if n := strings.Count(logged.String(), `"source":"127.0.0.1"`); n != 1 {
		t.Fatalf("two refusals within a minute logged %d times, want once:\n%s", n, logged.String())
	}
}
