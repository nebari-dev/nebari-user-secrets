package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPacer(t *testing.T) {
	now := time.Unix(0, 0)
	served := 0
	p := newPacer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ }))
	p.now = func() time.Time { return now }
	var slept time.Duration
	p.sleep = func(d time.Duration) { slept += d }
	send := func(addr string, n int) {
		for i := range n {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.RemoteAddr = fmt.Sprintf("%s:%d", addr, 1000+i)
			p.ServeHTTP(httptest.NewRecorder(), r)
		}
	}
	steps := []struct {
		name    string
		advance time.Duration
		addr    string
		n       int
		want    time.Duration // slept in this step
	}{
		{name: "burst", addr: "10.0.0.1", n: paceBurst},
		{name: "over the burst", addr: "10.0.0.1", n: 2, want: 3 * pacePerRequest},
		{name: "another source", addr: "10.0.0.2", n: paceBurst},
		{name: "partly recovered", advance: 5 * pacePerRequest, addr: "10.0.0.1", n: 3},
		{name: "idle gives back one burst, not more", advance: time.Hour, addr: "10.0.0.1", n: paceBurst + 1,
			want: pacePerRequest},
	}
	total := 0
	for _, st := range steps {
		now, slept = now.Add(st.advance), 0
		send(st.addr, st.n)
		total += st.n
		if slept != st.want {
			t.Fatalf("%s: waited %v, want %v", st.name, slept, st.want)
		}
	}
	if served != total {
		t.Fatalf("served %d of %d", served, total)
	}
	for i := range 2 * paceSources {
		now = now.Add(time.Minute)
		send(fmt.Sprintf("10.1.%d.%d", i/256, i%256), 1)
	}
	if len(p.free) > paceSources {
		t.Fatalf("remembers %d sources", len(p.free))
	}
}

func TestServerErrors(t *testing.T) {
	var logs bytes.Buffer
	now := time.Unix(100, 0)
	w := &serverErrors{log: slog.New(slog.NewJSONHandler(&logs, nil)), now: func() time.Time { return now }}
	for _, m := range []string{strings.Repeat("a", 5000), "second", "third"} {
		if n, err := w.Write([]byte(m)); n != len(m) || err != nil {
			t.Fatalf("wrote %d, %v", n, err)
		}
	}
	now = now.Add(time.Second)
	_, _ = w.Write([]byte("fourth\n"))
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 2 || len(lines[0]) > maxServerError+150 ||
		!strings.Contains(lines[1], `"error":"fourth"`) || !strings.Contains(lines[1], `"dropped_before":2`) {
		t.Fatalf("%d lines:\n%s", len(lines), logs.String())
	}
}
