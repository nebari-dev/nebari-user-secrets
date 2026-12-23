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
// paceBurst. One user of the management API has the same pace. Delivering secretsPerPace secrets costs as much as one more request,
// because each writes an audit line. A pod needs one request, and a few to retry.
const (
	MaxPerSource   = 4
	paceEach       = 100 * time.Millisecond
	paceBurst      = 20
	secretsPerPace = 5
	// paceKeys is how many sources or users are remembered before idle ones are dropped.
	paceKeys = 1024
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
	pace  *pace
}

// PerSource wraps the resolve API's handler in perSource.
func PerSource(next http.Handler) http.Handler { return newPerSource(next) }

func newPerSource(next http.Handler) *perSource {
	return &perSource{next: next, turns: newTurns(), pace: newPace()}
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
		// The client went away while it waited. Returning would send an empty 200
		// to one that only closed its sending side.
		panic(http.ErrAbortHandler)
	}
	defer done()
	p.pace.wait(src)
	// The server's own write timeout has been running while this one waited.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(turnTimeout))
	ctx := context.WithValue(r.Context(), chargeKey{}, func(n int) { p.pace.book(src, n) })
	p.next.ServeHTTP(w, r.WithContext(ctx))
}

// pace spaces the requests of each key paceEach apart after a burst of paceBurst.
type pace struct {
	now   func() time.Time
	sleep func(time.Duration)

	mu   sync.Mutex
	free map[string]time.Time // when the key's burst is whole again
}

func newPace() *pace {
	return &pace{now: time.Now, sleep: time.Sleep, free: map[string]time.Time{}}
}

// wait books one request for key and waits until it may run.
func (p *pace) wait(key string) {
	if d := p.book(key, 1); d > 0 {
		p.sleep(d)
	}
}

// book books n requests for key and returns how long the last must wait.
func (p *pace) book(key string, n int) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if len(p.free) >= paceKeys {
		for k, t := range p.free {
			if !t.After(now) {
				delete(p.free, k)
			}
		}
	}
	t := p.free[key]
	if t.Before(now) {
		t = now
	}
	t = t.Add(time.Duration(n) * paceEach)
	p.free[key] = t
	return t.Sub(now) - paceBurst*paceEach
}

// maxRefusals is how many request lines a second the management API logs for
// callers that did not get a turn: no valid token, or too many requests.
const maxRefusals = 5

// refusals lets at most maxRefusals lines a second through and counts the rest.
type refusals struct {
	now func() time.Time

	mu      sync.Mutex
	since   time.Time
	logged  int
	dropped int
}

// allow reports whether to log one more line, and how many were dropped before it.
func (l *refusals) allow() (dropped int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := l.now(); now.Sub(l.since) >= time.Second {
		l.since, l.logged = now, 0
	}
	if l.logged >= maxRefusals {
		l.dropped++
		return 0, false
	}
	l.logged++
	dropped, l.dropped = l.dropped, 0
	return dropped, true
}
