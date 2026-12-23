package httpapi

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"
)

// turns lets one request per key run at a time; others of that key wait.
type turns struct {
	mu   sync.Mutex
	keys map[string]*turn
}

type turn struct {
	running chan struct{} // holds one token while a request runs
	users   int           // running and waiting
}

func newTurns() *turns { return &turns{keys: map[string]*turn{}} }

// take waits for key's turn and returns the function that ends it. It gives up,
// returning nil, when ctx ends or when limit requests of key already run or wait.
func (t *turns) take(ctx context.Context, key string, limit int) func() {
	t.mu.Lock()
	k := t.keys[key]
	if k == nil {
		k = &turn{running: make(chan struct{}, 1)}
		t.keys[key] = k
	}
	if k.users >= limit {
		t.mu.Unlock()
		return nil
	}
	k.users++
	t.mu.Unlock()
	leave := func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if k.users--; k.users == 0 {
			delete(t.keys, key)
		}
	}
	select {
	case k.running <- struct{}{}:
		return func() { <-k.running; leave() }
	case <-ctx.Done():
		leave()
		return nil
	}
}

// What one source may ask of the resolve API: MaxPerSource requests running or
// waiting, one running at a time, paceEach apart on average after a burst of
// paceBurst. Delivering secretsPerPace secrets costs as much as one more request,
// because each writes an audit line. A pod needs one request, and a few to retry.
const (
	MaxPerSource   = 8
	paceEach       = 100 * time.Millisecond
	paceBurst      = 20
	secretsPerPace = 5
	// paceSources is how many sources are remembered before idle ones are dropped.
	paceSources = 1024
	// turnTimeout is how long a response may take once its request has its turn.
	turnTimeout = 30 * time.Second
)

// perSource gives each source address, normally one pod, one turn at a time and
// a pace. What a pod can make the service hold in memory, queue at the Kubernetes
// client's shared rate limit, or write to the log is then a pod's share of it, not
// all of it. Waiting holds the connection, and the listener limits those.
type perSource struct {
	next  http.Handler
	turns *turns
	now   func() time.Time
	sleep func(time.Duration)

	mu   sync.Mutex
	free map[string]time.Time // when the source's burst is whole again
}

// PerSource wraps the resolve API's handler in perSource.
func PerSource(next http.Handler) http.Handler { return newPerSource(next) }

func newPerSource(next http.Handler) *perSource {
	return &perSource{next: next, turns: newTurns(), now: time.Now, sleep: time.Sleep, free: map[string]time.Time{}}
}

type chargeKey struct{}

// charge books n more requests to the source of the request ctx belongs to.
func charge(ctx context.Context, n int) {
	if f, ok := ctx.Value(chargeKey{}).(func(int)); ok {
		f(n)
	}
}

func (p *perSource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	src, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		src = r.RemoteAddr
	}
	done := p.turns.take(r.Context(), src, MaxPerSource)
	if done == nil {
		return // the client went away while it waited
	}
	defer done()
	if d := p.book(src, 1); d > 0 {
		p.sleep(d)
	}
	// The server's own write timeout has been running while this one waited.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(turnTimeout))
	ctx := context.WithValue(r.Context(), chargeKey{}, func(n int) { p.book(src, n) })
	p.next.ServeHTTP(w, r.WithContext(ctx))
}

// book books n requests for src and returns how long the last must wait.
func (p *perSource) book(src string, n int) time.Duration {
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
	t = t.Add(time.Duration(n) * paceEach)
	p.free[src] = t
	return t.Sub(now) - paceBurst*paceEach
}
