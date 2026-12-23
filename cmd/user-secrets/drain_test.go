package main

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestDrainListener(t *testing.T) {
	const timeout = 500 * time.Millisecond
	tests := []struct {
		name   string
		client func(c *net.TCPConn)
		min    time.Duration // Close takes at least this
		max    time.Duration
	}{
		{name: "reads all", client: func(c *net.TCPConn) { _, _ = io.Copy(io.Discard, c) }, max: timeout},
		{name: "never reads", client: func(*net.TCPConn) {}, min: timeout, max: 10 * timeout},
		{name: "half closes, never reads", client: func(c *net.TCPConn) { _ = c.CloseWrite() },
			min: timeout, max: 10 * timeout},
		{name: "resets", client: func(c *net.TCPConn) { _ = c.SetLinger(0); _ = c.Close() }, max: timeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inner, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ln := limitResolve(inner, timeout, slog.New(slog.DiscardHandler))
			defer func() { _ = ln.Close() }()
			d, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			client := d.(*net.TCPConn)
			if tt.min > 0 {
				_ = client.SetReadBuffer(4096)
			}
			c, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			// Fill the buffers until the client has to read.
			_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			for err == nil {
				_, err = c.Write(make([]byte, 64<<10))
			}
			go tt.client(client)
			time.Sleep(50 * time.Millisecond)
			start := time.Now()
			_ = c.Close()
			if took := time.Since(start); took < tt.min || took > tt.max {
				t.Fatalf("Close took %v, want %v to %v", took, tt.min, tt.max)
			}
			if tt.min == 0 {
				return
			}
			// The data is dropped, not left to the kernel.
			_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.Copy(io.Discard, client); !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("the connection ended with %v, want a reset", err)
			}
		})
	}
}
