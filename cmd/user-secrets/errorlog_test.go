package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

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
