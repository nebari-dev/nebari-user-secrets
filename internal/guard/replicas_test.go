package guard

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// fakeAPI is a fake API server holding a correct bundle.
type fakeAPI struct {
	t         *testing.T
	cs        *fake.Clientset
	clock     *fakeClock   // the replicas' local clock
	serverNow atomic.Int64 // unix seconds
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	e := newEnv(t, enforced)
	c := &fakeAPI{t: t, clock: &fakeClock{t: t0}}
	c.cs = fake.NewClientset(e.w.p.Guard, e.w.p.Creators, e.w.b.Guard, e.w.b.Creators, e.w.cm)
	c.serverNow.Store(server0.Unix())
	c.cs.PrependReactor("create", "configmaps", func(a k8stesting.Action) (bool, runtime.Object, error) {
		o := a.(k8stesting.CreateAction).GetObject().(*corev1.ConfigMap)
		if o.GenerateName == "" {
			return false, nil, nil
		}
		o = o.DeepCopy()
		o.CreationTimestamp = metav1.NewTime(time.Unix(c.serverNow.Load(), 0))
		return true, o, nil
	})
	return c
}

func (c *fakeAPI) advance(d time.Duration) {
	c.clock.add(d)
	c.serverNow.Add(int64(d / time.Second))
}

type replica struct {
	*Guard
	p *fakeProber
	w *InformerWatcher
	s *ConfigMapStateStore
}

// replica starts one with its own watches, store and probes, which pass.
func (c *fakeAPI) replica() *replica {
	c.t.Helper()
	exp, err := NewExpectation(testNS)
	if err != nil {
		c.t.Fatal(err)
	}
	r := &replica{
		p: &fakeProber{res: probesPass},
		w: NewInformerWatcher(c.cs, testNS),
		s: NewConfigMapStateStore(c.cs, testNS),
	}
	r.Guard = NewGuard(r.w, r.p, exp, wantCM, r.s, &fakeAudit{}, enforced, 2*time.Minute, c.clock.now)
	ctx, cancel := context.WithCancel(context.Background())
	c.t.Cleanup(cancel)
	r.w.Start(ctx)
	r.s.Start(ctx)
	waitFor(c.t, "sync", r.synced)
	return r
}

func (r *replica) probes(res ProbeResult) { r.p.mu.Lock(); defer r.p.mu.Unlock(); r.p.res = res }

// evaluate lets the store's watch catch up, as it does within the retry delay
// on a cluster, and evaluates.
func (r *replica) evaluate(t *testing.T) (state string, allows bool) {
	t.Helper()
	waitFor(t, "guard state watch", func() bool {
		live, _, err := r.s.Load(context.Background())
		cached, _ := r.s.Stored()
		return err == nil && live.BadMarker == cached.BadMarker && live.VerifiedSince.Equal(cached.VerifiedSince) &&
			len(live.Faults) == len(cached.Faults)
	})
	st := r.Evaluate(context.Background())
	_, allows = r.Allows()
	return st.State, allows
}

func (r *replica) want(t *testing.T, when, state string, allows bool) {
	t.Helper()
	if s, a := r.evaluate(t); s != state || a != allows {
		t.Fatalf("%s: state %s allows %v (%s), want %s %v", when, s, a, r.State().Reason, state, allows)
	}
}

// One replica's API server stops enforcing the policies; the other's does not.
func TestReplicaFaultStopsEveryReplica(t *testing.T) {
	type pair struct{ a, b *replica }
	setup := func(t *testing.T) (*fakeAPI, pair) {
		c := newFakeAPI(t)
		r := pair{c.replica(), c.replica()}
		r.a.want(t, "a starts", StateVerified, true)
		r.b.want(t, "b starts", StateVerified, true)
		r.a.probes(labelledAdmitted)
		r.a.want(t, "a sees the fault", StateConfirmedBad, false)
		return c, r
	}
	tests := []struct {
		name string
		run  func(t *testing.T, c *fakeAPI, r pair)
	}{
		{"the store event alone stops the other replica", func(t *testing.T, c *fakeAPI, r pair) {
			waitFor(t, "b to stop", func() bool { return r.b.onStoreChange(context.Background()) })
			if _, ok := r.b.Allows(); ok {
				t.Fatal("b still delivers")
			}
			if r.b.onStoreChange(context.Background()) {
				t.Fatal("a second event asked for another evaluation")
			}
		}},
		{"it stays stopped for as long as the fault lasts", func(t *testing.T, c *fakeAPI, r pair) {
			for range 10 {
				c.advance(RetryMax + SettleMax + evaluateTimeout + 2*flushTimeout)
				r.b.want(t, "b during the fault", StateUnknown, false)
				r.a.want(t, "a during the fault", StateConfirmedBad, false)
			}
		}},
		{"an inconclusive probe does not end the fault", func(t *testing.T, c *fakeAPI, r pair) {
			r.a.probes(ProbeResult{Labelled: pInc(classTimeout), Unlabelled: pAsDesigned, Canary: pAdmitted})
			for range 5 {
				c.advance(FaultTTL - time.Minute)
				r.a.want(t, "a inconclusive", StateUnknown, false)
				r.b.want(t, "b during the fault", StateUnknown, false)
			}
		}},
		{"recovery resumes both and distrusts the pods of the fault", func(t *testing.T, c *fakeAPI, r pair) {
			c.advance(time.Minute)
			r.b.want(t, "b during the fault", StateUnknown, false)
			healed := time.Unix(c.serverNow.Load(), 0)
			r.a.probes(probesPass)
			r.a.want(t, "a recovers", StateVerified, true)
			r.b.want(t, "b follows", StateVerified, true)
			for _, g := range []*replica{r.a, r.b} {
				if got := g.VerifiedSince(); !got.After(healed) {
					t.Errorf("verifiedSince %v is not after the recovery %v", got, healed)
				}
			}
		}},
		{"a replica that is gone blocks for FaultTTL only", func(t *testing.T, c *fakeAPI, r pair) {
			r.b.want(t, "b first reads the fault", StateUnknown, false)
			c.advance(FaultTTL - time.Second)
			r.b.want(t, "b before the limit", StateUnknown, false)
			c.advance(time.Second)
			before := time.Unix(c.serverNow.Load(), 0)
			r.b.want(t, "b after the limit", StateVerified, true)
			if got := r.b.VerifiedSince(); !got.After(before) {
				t.Errorf("verifiedSince %v did not move past %v", got, before)
			}
			if st, _, _ := r.b.s.Load(context.Background()); len(st.Faults) != 0 {
				t.Errorf("expired fault kept: %v", st.Faults)
			}
		}},
		{"two faulty replicas do not wait for each other", func(t *testing.T, c *fakeAPI, r pair) {
			r.b.probes(canaryDenied)
			r.b.want(t, "b faulty too", StateConfirmedBad, false)
			r.a.probes(probesPass)
			r.a.want(t, "a passes, b is still faulty", StateUnknown, false)
			r.b.probes(probesPass)
			r.b.want(t, "b passes", StateVerified, true)
			r.a.want(t, "a follows", StateVerified, true)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, r := setup(t)
			tc.run(t, c, r)
		})
	}
}

// A comparison failure is visible to every replica in the objects themselves.
// An old replica during a rollout has one, and must not stop the new ones.
func TestComparisonFailureDoesNotStopOtherReplicas(t *testing.T) {
	c := newFakeAPI(t)
	old, cur := c.replica(), c.replica()
	old.wantCM = map[string]string{"other.creator": "namespaces=x;apps=y"}
	old.want(t, "old", StateConfirmedBad, false)
	cur.want(t, "new", StateVerified, true)
}

// The reflector retries these two without reporting them.
var (
	errThrottled = apierrors.NewTooManyRequests("slow down", 0)
	errRefused   = &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
)

// The caches keep their last content while a watch is broken. The watched
// objects are changed so that no probe notices.
func TestGuardWithBrokenWatch(t *testing.T) {
	forbidden := apierrors.NewForbidden(cmGR, "", errors.New("no"))
	tests := []struct {
		name       string
		err        error // from the watch
		asEvent    bool  // the watch opens and err is its first event
		readable   bool  // the API still answers GETs
		wantState  string
		wantAllows bool // at first; never after the grace period
	}{
		{"objects still readable: the change is found", forbidden, false, true, StateConfirmedBad, false},
		{"too many requests", errThrottled, false, true, StateConfirmedBad, false},
		{"too many requests, as an event", errThrottled, true, true, StateConfirmedBad, false},
		{"connection refused", errRefused, false, true, StateConfirmedBad, false},
		{"objects unreadable: unknown, for the grace period only", forbidden, false, false, StateUnknown, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newFakeAPI(t)
			const res, edited = "validatingadmissionpolicies", "1 == 1"
			var broken, listBroken, unreadable atomic.Bool
			var refused atomic.Int32
			stops := make(chan func(), 100)
			c.cs.PrependWatchReactor(res, func(k8stesting.Action) (bool, watch.Interface, error) {
				if broken.Load() {
					refused.Add(1)
					if tc.asEvent {
						fw := watch.NewRaceFreeFake()
						fw.Error(&errThrottled.ErrStatus)
						return true, fw, nil
					}
					return true, nil, tc.err
				}
				fw := watch.NewRaceFreeFake()
				stops <- fw.Stop
				return true, fw, nil
			})
			c.cs.PrependReactor("list", res, func(k8stesting.Action) (bool, runtime.Object, error) {
				return listBroken.Load(), nil, forbidden
			})
			c.cs.PrependReactor("get", res, func(k8stesting.Action) (bool, runtime.Object, error) {
				return unreadable.Load(), nil, forbidden
			})
			r := c.replica()
			r.want(t, "start", StateVerified, true)
			waitFor(t, "both watches", func() bool { return len(stops) == 2 })

			// The reflectors list once more, which reports events, and then
			// only retry. The test starts there.
			broken.Store(true)
			(<-stops)()
			(<-stops)()
			waitFor(t, "both watches to be refused", func() bool { return refused.Load() >= 2 })
			listBroken.Store(true)
			unreadable.Store(!tc.readable)
			for quiet := false; !quiet; {
				select {
				case <-r.w.Changed():
				case <-time.After(300 * time.Millisecond):
					quiet = true
				}
			}
			select {
			case <-r.w.Changed():
			case <-time.After(20 * time.Second):
				t.Fatal("a broken watch asked for no evaluation")
			}
			api := c.cs.AdmissionregistrationV1().ValidatingAdmissionPolicies()
			if tc.readable {
				p, err := api.Get(context.Background(), guardName, metav1.GetOptions{})
				if err != nil {
					t.Fatal(err)
				}
				p = p.DeepCopy()
				p.Spec.Validations[len(p.Spec.Validations)-1].Expression = edited
				if _, err := api.Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
					t.Fatal(err)
				}
				if s := r.snapshot(); s.p.Guard.Spec.Validations[len(p.Spec.Validations)-1].Expression == edited {
					t.Fatal("the cache saw the change: this test proves nothing")
				}
			}
			r.want(t, "watch broken", tc.wantState, tc.wantAllows)
			c.advance(2 * time.Minute)
			r.want(t, "after the grace period", tc.wantState, false)
		})
	}
}

// Each informer counts: a cache that was never filled must not be compared.
func TestSyncedNeedsEveryInformer(t *testing.T) {
	for _, res := range []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings", "configmaps"} {
		t.Run(res, func(t *testing.T) {
			c := newFakeAPI(t)
			fail := func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("no") }
			c.cs.PrependReactor("list", res, fail)
			w := NewInformerWatcher(c.cs, testNS)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			w.Start(ctx)
			synced := 0
			waitFor(t, "the other informers", func() bool {
				synced = 0
				for _, inf := range w.all() {
					if inf.HasSynced() {
						synced++
					}
				}
				return synced >= 3
			})
			if w.Synced() {
				t.Fatalf("Synced with %d of %d informers synced", synced, len(w.all()))
			}
		})
	}
}

func TestGuardRunReactsToStoreAndTick(t *testing.T) {
	c := newFakeAPI(t)
	a, b := c.replica(), c.replica()
	ft := useFakeTimers(&env{g: b.Guard})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()
	defer stopRun(t, cancel, done)
	calls := func() int { b.p.mu.Lock(); defer b.p.mu.Unlock(); return b.p.calls }
	waitFor(t, "b verified", func() bool { return b.State().State == StateVerified })

	n := calls()
	(<-ft.ticks).fire()
	waitFor(t, "the periodic evaluation", func() bool { return calls() > n })
	waitFor(t, "the next tick", func() bool { return len(ft.ticks) == 1 })

	a.probes(labelledAdmitted)
	n = calls()
	a.Evaluate(context.Background())
	waitFor(t, "b to stop on the store event", func() bool { _, ok := b.Allows(); return !ok })
	waitFor(t, "an evaluation without waiting for a timer", func() bool { return calls() > n })
}

// b's guard-state watch breaks, then a stores a fault. No timer fires in b.
func TestGuardWithBrokenStoreWatch(t *testing.T) {
	forbidden := apierrors.NewForbidden(cmGR, "", errors.New("no"))
	for name, watchErr := range map[string]error{
		"forbidden": forbidden, "too many requests": errThrottled, "connection refused": errRefused,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			guardWithBrokenStoreWatch(t, watchErr)
		})
	}
}

func guardWithBrokenStoreWatch(t *testing.T, watchErr error) {
	t.Helper()
	c := newFakeAPI(t)
	stateOnly := func(r k8stesting.ListRestrictions) bool {
		return r.Fields.String() == "metadata.name="+guardStateName
	}
	a := c.replica()
	a.want(t, "a starts", StateVerified, true)

	var broken, listBroken atomic.Bool
	var refused atomic.Int32
	stops := make(chan func(), 100)
	c.cs.PrependWatchReactor("configmaps", func(act k8stesting.Action) (bool, watch.Interface, error) {
		r := act.(k8stesting.WatchAction).GetWatchRestrictions()
		if r.Fields.String() != "metadata.name="+guardStateName {
			return false, nil, nil
		}
		if broken.Load() {
			refused.Add(1)
			return true, nil, watchErr
		}
		fw := watch.NewRaceFreeFake()
		stops <- fw.Stop
		return true, fw, nil
	})
	c.cs.PrependReactor("list", "configmaps", func(act k8stesting.Action) (bool, runtime.Object, error) {
		return listBroken.Load() && stateOnly(act.(k8stesting.ListAction).GetListRestrictions()), nil, watchErr
	})
	b := c.replica()
	useFakeTimers(&env{g: b.Guard})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()
	defer stopRun(t, cancel, done)
	waitFor(t, "b verified", func() bool { return b.State().State == StateVerified })

	// The reflector lists once more and then only retries: a's fault comes
	// after that.
	broken.Store(true)
	(<-stops)()
	waitFor(t, "the watch to be refused", func() bool { return refused.Load() >= 1 })
	listBroken.Store(true)
	a.probes(labelledAdmitted)
	a.Evaluate(context.Background())
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, ok := b.Allows(); !ok {
			break
		}
		if time.Now().After(end) {
			t.Fatal("b still delivers")
		}
	}
	if st, _ := b.s.Stored(); len(st.Faults) != 0 {
		t.Fatal("the cache saw the fault: this test proves nothing")
	}
}

// Events closer together than SettleDelay must not put off evaluations for
// good: the replica's fault would expire at the others while it still sees it.
func TestGuardRunEvaluatesDuringSteadyEvents(t *testing.T) {
	e := newEnv(t, enforced)
	ft := useFakeTimers(e)
	defer runGuard(t, e)()
	waitFor(t, "the first evaluation", func() bool { return e.g.State().State == StateVerified })
	for round := 1; round <= 2; round++ {
		var last *fakeTimer
		for range 3 {
			e.w.changed <- struct{}{}
			last = ft.next(t, timerSettle)
		}
		if n := len(ft.caps); n != 1 {
			t.Fatalf("round %d: %d limits started, want 1 from the first event", round, n)
		}
		limit := <-ft.caps
		if limit.d != SettleMax || limit.isStopped() {
			t.Fatalf("round %d: limit %s stopped %v, want %s running", round, limit.d, limit.isStopped(), SettleMax)
		}
		n := e.probeCalls()
		limit.fire()
		waitFor(t, "the evaluation at the limit", func() bool { return e.probeCalls() == n+1 })
		if last.isStopped() {
			t.Fatal("the last event lost its own evaluation")
		}
		if round == 2 {
			last.fire()
			waitFor(t, "the settled evaluation", func() bool { return e.probeCalls() == n+2 })
		}
	}
	e.w.changed <- struct{}{}
	ft.next(t, timerSettle).fire()
	waitFor(t, "the limit to stop once settled", (<-ft.caps).isStopped)
}

// A probe with a wrong outcome counts although a later one ran out of time.
func TestObservedAdmissionSurvivesTimeout(t *testing.T) {
	c := newFakeAPI(t)
	r := c.replica()
	r.want(t, "start", StateVerified, true)
	r.p.mu.Lock()
	r.p.res, r.p.err = ProbeResult{Labelled: pAdmitted}, context.DeadlineExceeded
	r.p.mu.Unlock()
	r.want(t, "timed out", StateConfirmedBad, false)
	st, _, err := c.replica().s.Load(context.Background())
	if err != nil || len(st.Faults) != 1 {
		t.Fatalf("other replicas see faults %v (%v), want one", st.Faults, err)
	}
}

// The API server answers just as the time runs out.
func TestProbeKeepsAnswerAtDeadline(t *testing.T) {
	tests := []struct {
		name string
		err  error // the answer
		kind int   // the probe it answers, in order
		got  func(ProbeResult) ProbeOutcome
		want ProbeOutcome
	}{
		{"labelled admitted", nil, 1, func(r ProbeResult) ProbeOutcome { return r.Labelled }, pAdmitted},
		{"canary denied", denied(metav1.StatusReasonForbidden, 403, "no"), 3,
			func(r ProbeResult) ProbeOutcome { return r.Canary }, pDenied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewClientset()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			cs.PrependReactor("create", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
				calls++
				if calls == tc.kind {
					cancel()
					return true, &corev1.Pod{}, tc.err
				}
				if ctx.Err() != nil {
					return true, nil, ctx.Err()
				}
				return true, &corev1.Pod{}, nil
			})
			res, _ := NewDryRunProber(cs, testNS, PauseImage).Probe(ctx)
			if got := tc.got(res); got != tc.want {
				t.Fatalf("outcome = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// A replica whose probes pass again withdraws its fault even while its own
// cache disagrees with the live objects, or the move fails.
func TestPassingProbesWithdrawFault(t *testing.T) {
	tests := []struct {
		name string
		arm  func(c *fakeAPI, a *replica)
	}{
		{"stale cache", func(_ *fakeAPI, a *replica) { a.Guard.w = staleWatcher{a.Guard.w, nil} }},
		{"objects changed meanwhile", func(_ *fakeAPI, a *replica) {
			cm := creatorsCM()
			cm.ResourceVersion = "older"
			a.Guard.w = staleWatcher{a.Guard.w, cm}
		}},
		{"server time unavailable", func(c *fakeAPI, _ *replica) { c.serverNow.Store(time.Time{}.Unix()) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := newFakeAPI(t)
			a := c.replica()
			a.probes(labelledAdmitted)
			a.want(t, "a sees the fault", StateConfirmedBad, false)
			a.probes(probesPass)
			tc.arm(c, a)
			a.Evaluate(context.Background())
			if a.State().State == StateVerified {
				t.Fatal("a is verified: this test proves nothing")
			}
			st, _, err := c.replica().s.Load(context.Background())
			if err != nil || len(st.Faults) != 0 {
				t.Fatalf("faults = %v (%v), want none", st.Faults, err)
			}
		})
	}
}

// staleWatcher's cache has another creators ConfigMap than the API server.
type staleWatcher struct {
	AdmissionWatcher
	cm *corev1.ConfigMap
}

func (w staleWatcher) Creators() (*corev1.ConfigMap, bool) { return w.cm, w.cm != nil }

// A comparison failure says nothing about the probes: the fault stays.
func TestComparisonFailureKeepsFault(t *testing.T) {
	c := newFakeAPI(t)
	a := c.replica()
	a.probes(labelledAdmitted)
	a.want(t, "a sees the fault", StateConfirmedBad, false)
	a.probes(probesPass)
	a.wantCM = map[string]string{"other.creator": "namespaces=x;apps=y"}
	a.want(t, "the comparison fails", StateConfirmedBad, false)
	st, _, err := c.replica().s.Load(context.Background())
	if err != nil || len(st.Faults) != 1 {
		t.Fatalf("faults = %v (%v), want one", st.Faults, err)
	}
}

// The probe is inconclusive and the cache does not show another replica's
// fault yet: there must be no grace period.
func TestNoGraceWithUnseenFault(t *testing.T) {
	e := newEnv(t, enforced)
	e.g.Evaluate(context.Background())
	e.s.mu.Lock()
	e.s.stored.Faults, e.s.lagging = map[string]string{"other": "v1"}, true
	e.s.mu.Unlock()
	e.probe(ProbeResult{Labelled: pInc(classTimeout), Unlabelled: pAsDesigned, Canary: pAdmitted}, nil)
	e.g.Evaluate(context.Background())
	if _, ok := e.g.Allows(); ok {
		t.Fatalf("delivers during another replica's fault: %+v", e.g.State())
	}
}

// deadlines records how long the calls of an evaluation may take.
type deadlines struct {
	*fakeProber
	*fakeStore
	probe, mark time.Duration
}

func left(ctx context.Context) time.Duration {
	d, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	return time.Until(d)
}

func (d *deadlines) Probe(ctx context.Context) (ProbeResult, error) {
	d.probe = left(ctx)
	return d.fakeProber.Probe(ctx)
}

func (d *deadlines) MarkBad(ctx context.Context, fault bool) error {
	d.mark = left(ctx)
	return d.fakeStore.MarkBad(ctx, fault)
}

func TestEvaluationIsBounded(t *testing.T) {
	e := newEnv(t, enforced)
	e.probe(labelledAdmitted, nil)
	d := &deadlines{fakeProber: e.p, fakeStore: e.s}
	e.g.p, e.g.store = d, d
	e.g.Evaluate(context.Background())
	if d.probe <= 0 || d.probe > evaluateTimeout {
		t.Errorf("probes may take %s, want a limit of at most %s", d.probe, evaluateTimeout)
	}
	if d.mark <= 0 || d.mark > flushTimeout {
		t.Errorf("the marker write may take %s, want a limit of at most %s", d.mark, flushTimeout)
	}
}

// The marker write fails, the store recovers during the next evaluation, and
// that evaluation's move covers it: no marker may be written afterwards.
func TestNoMarkerAfterRecovery(t *testing.T) {
	e := newEnv(t, enforced)
	e.s.markErr = errors.New("down")
	e.probe(labelledAdmitted, nil)
	e.g.Evaluate(context.Background())
	e.probe(probesPass, nil)
	e.p.hook = func() { e.s.mu.Lock(); defer e.s.mu.Unlock(); e.s.markErr = nil }
	if st := e.g.Evaluate(context.Background()); st.State != StateVerified {
		t.Fatalf("state = %+v", st)
	}
	if st, _ := e.s.Stored(); st.BadMarker != "" {
		t.Fatalf("marker %q written after the move", st.BadMarker)
	}
}

func TestGuardStateUnreadable(t *testing.T) {
	e := newEnv(t, enforced)
	e.g.Evaluate(context.Background())
	e.s.loadErr = errors.New("down")
	if st := e.g.Evaluate(context.Background()); st.State != StateUnknown {
		t.Fatalf("state = %+v, want unknown", st)
	}
	if _, ok := e.g.Allows(); !ok {
		t.Fatal("no grace period for an unreadable guard state")
	}
	e.clock.add(2 * time.Minute)
	if _, ok := e.g.Allows(); ok {
		t.Fatal("delivers without the guard state after the grace period")
	}
}

// Another replica's fault can arrive at any point of an evaluation that is
// about to conclude verified.
func TestFaultDuringEvaluation(t *testing.T) {
	fault := func(e *env) func() {
		return func() {
			e.s.mu.Lock()
			defer e.s.mu.Unlock()
			if e.s.stored == nil {
				e.s.stored = &StoredState{}
			}
			e.s.stored.Faults = map[string]string{"other": "v1"}
		}
	}
	tests := []struct {
		name string
		arm  func(e *env)
	}{
		{"during the move, before the watch shows it", func(e *env) {
			e.s.onServerNow, e.s.lagging = fault(e), true
		}},
		{"after the last live read", func(e *env) {
			e.g.Evaluate(context.Background())
			e.w.onCreators = fault(e) // read when the verdict is applied
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, enforced)
			tc.arm(e)
			e.g.Evaluate(context.Background())
			if _, ok := e.g.Allows(); ok {
				t.Fatalf("delivers despite the fault: %+v", e.g.State())
			}
		})
	}
}

// Dropping an expired fault moves verifiedSince even when nothing else asks
// for it: the pods admitted during the fault must not be trusted.
func TestExpiredFaultMovesVerifiedSince(t *testing.T) {
	e := newEnv(t, enforced)
	e.g.Evaluate(context.Background())
	e.s.mu.Lock()
	e.s.stored.Faults = map[string]string{"gone": "v1"}
	e.s.mu.Unlock()
	e.g.Evaluate(context.Background())
	e.clock.add(FaultTTL)
	e.serverAt(time.Hour)
	if st := e.g.Evaluate(context.Background()); st.State != StateVerified {
		t.Fatalf("state = %+v", st)
	}
	if got, want := e.g.VerifiedSince(), server0.Add(time.Hour+VerifiedSinceMargin); !got.Equal(want) {
		t.Fatalf("verifiedSince = %v, want %v", got, want)
	}
}

// A fault refreshed after it was judged expired is alive and must stay.
func TestAdvanceKeepsRefreshedFaults(t *testing.T) {
	cm := stateCM("fp", rfc(server0))
	cm.Data[keyFaultPrefix+"gone"], cm.Data[keyFaultPrefix+"back"] = "v1", "v2"
	cm.Data[keyFaultPrefix+"empty"] = ""
	s := NewConfigMapStateStore(fake.NewClientset(cm), testNS)
	got, err := s.Advance(context.Background(), "fp", server0, "", map[string]string{"gone": "v1", "back": "v1"})
	if err != nil {
		t.Fatal(err)
	}
	stored, _, err := s.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]StoredState{"returned": got, "stored": stored} {
		if _, empty := st.Faults["empty"]; !empty || len(st.Faults) != 2 || st.Faults["back"] != "v2" {
			t.Errorf("%s faults = %v, want the refreshed one and the one never judged", name, st.Faults)
		}
	}
}

func TestClassifyQuota(t *testing.T) {
	err := apierrors.NewForbidden(corev1.Resource("pods"), "p",
		errors.New("exceeded quota: q, requested: pods=1, used: pods=5, limited: pods=5"))
	if got := classify(err); got != classQuota {
		t.Fatalf("classify = %q, want %q", got, classQuota)
	}
}
