package httpapi

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nebari-dev/nebari-user-secrets/internal/guard"
	"github.com/nebari-dev/nebari-user-secrets/internal/model"
)

func TestPerSourcePace(t *testing.T) {
	now := time.Unix(0, 0)
	served := 0
	p := newPerSource(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ }))
	p.pace.now = func() time.Time { return now }
	var slept time.Duration
	p.pace.sleep = func(d time.Duration) { slept += d }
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
		{name: "over the burst", addr: "10.0.0.1", n: 2, want: 3 * paceEach},
		{name: "another source", addr: "10.0.0.2", n: paceBurst},
		{name: "partly recovered", advance: 5 * paceEach, addr: "10.0.0.1", n: 3},
		{name: "idle gives back one burst, not more", advance: time.Hour, addr: "10.0.0.1", n: paceBurst + 1,
			want: paceEach},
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
	for i := range 2 * paceKeys {
		now = now.Add(time.Minute)
		send(fmt.Sprintf("10.1.%d.%d", i/256, i%256), 1)
	}
	if len(p.pace.free) > paceKeys {
		t.Fatalf("remembers %d sources", len(p.pace.free))
	}
}

// One request per key runs at a time, other keys do not wait, and a client that
// goes away gives up its place.
func TestTurns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tn := newTurns()
	first, other := tn.take(ctx, "a", 2), tn.take(ctx, "b", 2)
	if first == nil || other == nil {
		t.Fatal("no turn on an idle key")
	}
	gone, leave := context.WithCancel(ctx)
	waited := make(chan func())
	go func() { waited <- tn.take(gone, "a", 2) }()
	waitUsers(t, tn, "a", 2)
	if tn.take(ctx, "a", 2) != nil {
		t.Fatal("a third request was let in, want at most 2")
	}
	select {
	case <-waited:
		t.Fatal("two requests of one key run at once")
	case <-time.After(20 * time.Millisecond):
	}
	leave()
	if <-waited != nil {
		t.Fatal("a turn for a client that went away")
	}
	go func() { waited <- tn.take(ctx, "a", 2) }()
	first()
	second := <-waited
	if second == nil {
		t.Fatal("no turn after the first ended")
	}
	second()
	other()
	if len(tn.keys) != 0 {
		t.Fatalf("remembers %d idle keys", len(tn.keys))
	}
}

// waitUsers waits until n requests of key run or wait.
func waitUsers(t *testing.T, tn *turns, key string, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		tn.mu.Lock()
		k := tn.keys[key]
		ok := k != nil && k.users == n
		tn.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("never saw %d requests of %q", n, key)
		}
	}
}

// Each delivered secret writes an audit line, so it counts towards the pace.
func TestDeliveredSecretsAreCharged(t *testing.T) {
	secrets := make([]model.ResolvedSecret, 50)
	h := newPerSource(NewResolveHandler(&fakePodVerifier{claim: goodClm}, &fakeResolver{secrets: secrets},
		resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime}, &recAudit{}, slog.New(slog.DiscardHandler)))
	now := time.Now()
	h.pace.now = func() time.Time { return now }
	r := httptest.NewRequest(http.MethodPost, "/api/v1/resolve", nil)
	r.Header.Set("Authorization", "Bearer "+podToken)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d", rr.Code)
	}
	if got, want := h.pace.free["192.0.2.1"].Sub(now), (1+50/secretsPerPace)*paceEach; got != want {
		t.Fatalf("booked %v, want %v", got, want)
	}
}

// One user's requests to the management API run one at a time, and too many are
// refused; another user does not wait for them.
func TestManagementOneRequestPerUser(t *testing.T) {
	entered, release := make(chan struct{}, maxPerUser), make(chan struct{})
	var running, peak atomic.Int32
	h := &handler{v: subVerifier{}, turns: newTurns(), turnWait: 5 * time.Second, pace: newPace()}
	srv := h.authenticated(func(w http.ResponseWriter, _ *http.Request, p model.Principal) {
		if p.Sub == "alice" {
			peak.Store(max(peak.Load(), running.Add(1)))
			defer running.Add(-1)
			entered <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusOK)
	})
	call := func(user string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", "Bearer "+user)
		rr := httptest.NewRecorder()
		srv(rr, r)
		return rr
	}
	codes := make(chan int, maxPerUser)
	for range maxPerUser {
		go func() { codes <- call("alice").Code }()
	}
	recv(t, entered)
	waitUsers(t, h.turns, "alice", maxPerUser)
	rr := call("alice")
	if body, _ := io.ReadAll(rr.Body); rr.Code != http.StatusServiceUnavailable || string(body) != "{\"error\":\"busy\"}\n" {
		t.Fatalf("one request too many: %d %s", rr.Code, body)
	}
	if rr := call("bob"); rr.Code != http.StatusOK {
		t.Fatalf("another user got %d", rr.Code)
	}
	close(release)
	for range maxPerUser {
		if c := recv(t, codes); c != http.StatusOK {
			t.Fatalf("a waiting request got %d", c)
		}
	}
	if peak.Load() != 1 {
		t.Fatalf("%d requests of one user ran at once", peak.Load())
	}
}

// recv receives from c, or fails the test after 10 s.
func recv[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("waited 10 s")
		panic("unreachable")
	}
}

// subVerifier takes the token for the user's sub.
type subVerifier struct{}

func (subVerifier) Verify(_ context.Context, tok string) (model.Principal, error) {
	return model.Principal{Kind: "user", Sub: tok}, nil
}

// deadlineWriter keeps the write deadlines a handler sets.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	in []time.Duration
}

func (w *deadlineWriter) SetWriteDeadline(t time.Time) error {
	w.in = append(w.in, time.Until(t).Round(time.Second))
	return nil
}

// A response gets its full time once its turn comes, and a client gets less time
// to read its secrets, which the service holds until then.
func TestResolveWriteDeadlines(t *testing.T) {
	h := newPerSource(NewResolveHandler(&fakePodVerifier{claim: goodClm}, &fakeResolver{secrets: twoSecrs},
		resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime}, &recAudit{}, slog.New(slog.DiscardHandler)))
	r := httptest.NewRequest(http.MethodPost, "/api/v1/resolve", nil)
	r.Header.Set("Authorization", "Bearer "+podToken)
	w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !slices.Equal(w.in, []time.Duration{turnTimeout, bodyTimeout}) {
		t.Fatalf("status %d, deadlines %v, want 200 and [%v %v]", w.Code, w.in, turnTimeout, bodyTimeout)
	}
}

// A client that goes away while it waits gets its connection dropped, not an
// empty 200 that reads as "no secrets".
func TestPerSourceClientGone(t *testing.T) {
	h := newPerSource(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("served") }))
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	defer h.turns.take(context.Background(), "192.0.2.1", MaxPerSource)()
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	defer func() {
		if p := recover(); p != http.ErrAbortHandler {
			t.Fatalf("ended with %v, want http.ErrAbortHandler", p)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), r.WithContext(ctx))
}

// cutWriter fails every body write, as after a write deadline.
type cutWriter struct{ *httptest.ResponseRecorder }

func (cutWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// goneWriter takes the body and fails to send it, like a small one buffered for a
// client that is gone.
type goneWriter struct{ *httptest.ResponseRecorder }

func (goneWriter) FlushError() error { return io.ErrClosedPipe }

func TestResolveCutOffIsNotADelivery(t *testing.T) {
	tests := []struct {
		name string
		w    http.ResponseWriter
		want int
	}{
		{name: "delivered", w: httptest.NewRecorder(), want: 1},
		{name: "cut off", w: cutWriter{httptest.NewRecorder()}, want: 0},
		{name: "client gone", w: goneWriter{httptest.NewRecorder()}, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := &fakeResolver{secrets: twoSecrs}
			h := NewResolveHandler(&fakePodVerifier{claim: goodClm}, res,
				resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime}, &recAudit{}, slog.New(slog.DiscardHandler))
			r := httptest.NewRequest(http.MethodPost, "/api/v1/resolve", nil)
			r.Header.Set("Authorization", "Bearer "+podToken)
			h.ServeHTTP(tt.w, r)
			if got := len(res.recorded); got != tt.want {
				t.Fatalf("%d deliveries recorded, want %d", got, tt.want)
			}
		})
	}
}

// The management API's log grows with each user's pace, and by a few lines a
// second for everyone who does not get a turn.
func TestManagementLogIsBounded(t *testing.T) {
	var logged bytes.Buffer
	now := time.Now()
	var slept time.Duration
	h := &handler{v: subVerifier{}, log: slog.New(slog.NewJSONHandler(&logged, nil)), turns: newTurns(), turnWait: time.Second,
		pace: newPace(), refused: &refusals{now: func() time.Time { return now }}}
	h.pace.now = func() time.Time { return now }
	h.pace.sleep = func(d time.Duration) { slept += d }
	srv := h.instrument("/", "x", h.authenticated(func(http.ResponseWriter, *http.Request, model.Principal) {}))
	send := func(auth string, n int) (lines int) {
		logged.Reset()
		for range n {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Authorization", auth)
			srv.ServeHTTP(httptest.NewRecorder(), r)
		}
		return strings.Count(logged.String(), "\n")
	}
	if n := send("none", 100); n != maxRefusals {
		t.Fatalf("100 requests without a token wrote %d lines, want %d", n, maxRefusals)
	}
	if n := send("Bearer alice", paceBurst+1); n != paceBurst+1 || slept != paceEach {
		t.Fatalf("a user's requests: %d lines, waited %v; want %d and %v", n, slept, paceBurst+1, paceEach)
	}
	now = now.Add(time.Second)
	if n := send("none", 1); n != 1 || !strings.Contains(logged.String(), `"dropped_before":95`) {
		t.Fatalf("the next second: %d lines: %s", n, logged.String())
	}
}
