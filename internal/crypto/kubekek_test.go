package crypto

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nebari-dev/nebari-user-secrets/internal/model"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	k8stesting "k8s.io/client-go/testing"
)

type fakeLister struct {
	any bool
	err error
}

func (f fakeLister) AnyRecords(context.Context) (bool, error) { return f.any, f.err }

type auditEvent struct{ event, owner, actor, detail string }

type fakeAudit struct {
	mu     sync.Mutex
	events []auditEvent
}

func (f *fakeAudit) KeyEvent(_ context.Context, event, owner, actor, detail string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, auditEvent{event, owner, actor, detail})
}

func kekSecret(primary string, keys map[string][]byte) *corev1.Secret {
	d := map[string][]byte{"primary": []byte(primary)}
	for id, k := range keys {
		d[id] = k
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: kekSecretName, Namespace: "ns"},
		Type:       corev1.SecretTypeOpaque,
		Data:       d,
	}
}

func key32(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestBootstrap(t *testing.T) {
	gr := schema.GroupResource{Resource: "secrets"}
	tests := []struct {
		name        string
		existing    *corev1.Secret
		lister      fakeLister
		readErr     error
		alreadyRace bool
		wantErr     error
		wantCreated bool
		wantEvents  []string
		wantDetail  string
	}{
		{name: "no secret no records creates", wantCreated: true, wantEvents: []string{"kek_created"}},
		{name: "no secret with records fails closed", lister: fakeLister{any: true}, wantErr: ErrKEKUnavailable, wantEvents: []string{"kek_unavailable"}, wantDetail: "records_exist"},
		{name: "no secret list error fails closed", lister: fakeLister{err: errors.New("boom")}, wantErr: ErrKEKUnavailable, wantEvents: []string{"kek_unavailable"}, wantDetail: "record_list_failed"},
		{name: "secret present loads", existing: kekSecret("ka", map[string][]byte{"ka": key32(1)}), lister: fakeLister{any: true}},
		{name: "present but short key", existing: kekSecret("ka", map[string][]byte{"ka": []byte("short")}), wantErr: ErrKEKUnavailable, wantEvents: []string{"kek_unavailable"}, wantDetail: "invalid_key_entry"},
		{name: "present but primary missing", existing: kekSecret("kb", map[string][]byte{"ka": key32(1)}), wantErr: ErrKEKUnavailable, wantEvents: []string{"kek_unavailable"}, wantDetail: "primary_missing"},
		{name: "present without primary", existing: &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: kekSecretName, Namespace: "ns"}, Data: map[string][]byte{"ka": key32(1)}}, wantErr: ErrKEKUnavailable, wantEvents: []string{"kek_unavailable"}, wantDetail: "primary_missing"},
		{name: "secret read error", readErr: errors.New("boom"), wantErr: ErrKEKUnavailable, wantEvents: []string{"kek_unavailable"}, wantDetail: "read_failed"},
		{name: "create races AlreadyExists", alreadyRace: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewClientset()
			if tc.existing != nil {
				cs = fake.NewClientset(tc.existing)
			}
			creates := 0
			cs.PrependReactor("create", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
				creates++
				if tc.alreadyRace {
					_ = cs.Tracker().Add(kekSecret("kwin", map[string][]byte{"kwin": key32(9)}))
					return true, nil, apierrors.NewAlreadyExists(gr, kekSecretName)
				}
				return false, nil, nil
			})
			if tc.readErr != nil {
				cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.readErr
				})
			}
			au := &fakeAudit{}
			k := NewKubernetesKEK(cs, "ns", tc.lister, au)
			err := k.Bootstrap(context.Background())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil && creates != 0 {
				t.Fatalf("created %d secrets on failure", creates)
			}
			if tc.existing != nil && creates != 0 {
				t.Fatal("created over an existing secret")
			}
			if tc.wantCreated {
				s, gerr := cs.CoreV1().Secrets("ns").Get(context.Background(), kekSecretName, metav1.GetOptions{})
				if gerr != nil {
					t.Fatal(gerr)
				}
				if s.Labels["nebari.dev/user-secrets-record"] != "kek" || s.Type != corev1.SecretTypeOpaque {
					t.Fatalf("bad labels/type: %v %v", s.Labels, s.Type)
				}
				p := string(s.Data["primary"])
				if !strings.HasPrefix(p, "k") || len(s.Data[p]) != 32 {
					t.Fatalf("bad primary %q", p)
				}
				if len(au.events) != 1 || au.events[0].detail != p {
					t.Fatalf("events %v", au.events)
				}
			}
			var got []string
			for _, e := range au.events {
				got = append(got, e.event)
			}
			if strings.Join(got, ",") != strings.Join(tc.wantEvents, ",") {
				t.Fatalf("events = %v, want %v", got, tc.wantEvents)
			}
			if tc.wantDetail != "" && (len(au.events) != 1 || au.events[0].detail != tc.wantDetail) {
				t.Fatalf("detail = %v, want %q", au.events, tc.wantDetail)
			}
			if tc.wantErr == nil {
				if _, werr := k.Wrap(context.Background(), key32(5), "sub"); werr != nil {
					t.Fatalf("wrap after bootstrap: %v", werr)
				}
			}
			if tc.alreadyRace {
				id, _ := k.PrimaryID(context.Background())
				if id != "kwin" {
					t.Fatalf("primary = %q, want kwin", id)
				}
			}
			for _, e := range au.events {
				if strings.Contains(e.detail, string(key32(9))) {
					t.Fatal("key material in audit")
				}
			}
		})
	}
}

func TestUnavailableBeforeBootstrap(t *testing.T) {
	k := NewKubernetesKEK(fake.NewClientset(), "ns", fakeLister{}, &fakeAudit{})
	ctx := context.Background()
	if _, err := k.PrimaryID(ctx); !errors.Is(err, ErrKEKUnavailable) {
		t.Fatalf("PrimaryID err = %v", err)
	}
	if _, err := k.Wrap(ctx, key32(1), "s"); !errors.Is(err, ErrKEKUnavailable) {
		t.Fatalf("Wrap err = %v", err)
	}
}

func TestWrapUsesPrimary(t *testing.T) {
	cs := fake.NewClientset(kekSecret("kb", map[string][]byte{"ka": key32(1), "kb": key32(2)}))
	k := NewKubernetesKEK(cs, "ns", fakeLister{}, &fakeAudit{})
	ctx := context.Background()
	if err := k.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	dek := key32(7)
	w, err := k.Wrap(ctx, dek, "sub")
	if err != nil {
		t.Fatal(err)
	}
	if w.KEKID != "kb" {
		t.Fatalf("KEKID = %q", w.KEKID)
	}
	if _, err := UnwrapWithKey(key32(2), w.Ciphertext, "sub"); err != nil {
		t.Fatalf("not wrapped under primary: %v", err)
	}
	got, err := k.Unwrap(ctx, w, "sub")
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := k.Unwrap(ctx, w, "other"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong sub err = %v", err)
	}
}

func TestUnwrapUnknownID(t *testing.T) {
	cs := fake.NewClientset(kekSecret("ka", map[string][]byte{"ka": key32(1)}))
	k := NewKubernetesKEK(cs, "ns", fakeLister{}, &fakeAudit{})
	ctx := context.Background()
	if err := k.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := k.Unwrap(ctx, model.WrappedKey{KEKID: "kzz", Ciphertext: make([]byte, 60)}, "s")
	if !errors.Is(err, ErrKEKUnavailable) {
		t.Fatalf("err = %v", err)
	}
	// A key added by another replica is found after one re-read.
	ct, _ := WrapWithKey(key32(3), key32(4), "s")
	sec, _ := cs.CoreV1().Secrets("ns").Get(ctx, kekSecretName, metav1.GetOptions{})
	sec.Data["kc"] = key32(3)
	if _, err := cs.CoreV1().Secrets("ns").Update(ctx, sec, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Unwrap(ctx, model.WrappedKey{KEKID: "kc", Ciphertext: ct}, "s"); err != nil || !bytes.Equal(got, key32(4)) {
		t.Fatalf("re-read unwrap: %v", err)
	}
}

func TestAddKeyAndRetire(t *testing.T) {
	cs := fake.NewClientset(kekSecret("ka", map[string][]byte{"ka": key32(1)}))
	au := &fakeAudit{}
	k := NewKubernetesKEK(cs, "ns", fakeLister{}, au)
	ctx := context.Background()
	if err := k.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	id, err := k.AddKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := k.PrimaryID(ctx); p != id {
		t.Fatalf("primary %q, want %q", p, id)
	}
	id2, err := k.AddKey(ctx)
	if err != nil || id2 == id {
		t.Fatalf("second id %q err %v (first %q)", id2, err, id)
	}
	s, _ := cs.CoreV1().Secrets("ns").Get(ctx, kekSecretName, metav1.GetOptions{})
	if string(s.Data["primary"]) != id2 || len(s.Data[id]) != 32 || len(s.Data["ka"]) != 32 {
		t.Fatalf("secret state wrong: primary=%s", s.Data["primary"])
	}
	if len(au.events) != 0 {
		t.Fatalf("AddKey emitted %v", au.events)
	}
}

func TestAddKeyRetriesOnConflict(t *testing.T) {
	cs := fake.NewClientset(kekSecret("ka", map[string][]byte{"ka": key32(1)}))
	k := NewKubernetesKEK(cs, "ns", fakeLister{}, &fakeAudit{})
	ctx := context.Background()
	if err := k.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	n := 0
	cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		n++
		if n <= 2 {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, kekSecretName, errors.New("c"))
		}
		return false, nil, nil
	})
	if _, err := k.AddKey(ctx); err != nil {
		t.Fatal(err)
	}
	n = -100
	cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, kekSecretName, errors.New("c"))
	})
	if _, err := k.AddKey(ctx); err == nil {
		t.Fatal("expected error after 5 conflicts")
	}
}

func TestRetireRefusesPrimary(t *testing.T) {
	cs := fake.NewClientset(kekSecret("ka", map[string][]byte{"ka": key32(1)}))
	k := NewKubernetesKEK(cs, "ns", fakeLister{}, &fakeAudit{})
	ctx := context.Background()
	if err := k.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := k.Retire(ctx, "ka", func(context.Context) (map[string]int, error) { return nil, nil }); err == nil {
		t.Fatal("retired primary")
	}
}

// settledID is a primary that has been in place long enough to retire another.
const settledID = "k20260101T000000Z"

// Retiring too soon after a rotation could delete the key of a write in flight.
func TestRetireWaitsForPrimaryToSettle(t *testing.T) {
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		primary string
		now     time.Time
		rotate  bool // another process rotates while records are counted
		wantErr string
	}{
		{name: "just rotated", primary: settledID, now: created, wantErr: "retry after 2026-01-01T00:05:00Z"},
		{name: "just before the wait ends", primary: settledID, now: created.Add(retireWait - time.Second), wantErr: "retry after"},
		{name: "wait over", primary: settledID, now: created.Add(retireWait)},
		{name: "same-second id", primary: settledID + "-2", now: created.Add(retireWait)},
		{name: "same-second id, just rotated", primary: settledID + "-2", now: created, wantErr: "retry after"},
		{name: "clock behind the id", primary: settledID, now: created.Add(-time.Hour), wantErr: "retry after"},
		{name: "id without a time", primary: "custom", now: created.Add(time.Hour), wantErr: "run rotate-kek first"},
		{name: "rotated during the count", primary: settledID, now: created.Add(time.Hour), rotate: true, wantErr: "changed concurrently"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			cs := fake.NewClientset(kekSecret(tc.primary, map[string][]byte{"ka": key32(1), tc.primary: key32(2)}))
			au := &fakeAudit{}
			k := NewKubernetesKEK(cs, "ns", fakeLister{}, au)
			k.Now = func() time.Time { return tc.now }
			if err := k.Bootstrap(ctx); err != nil {
				t.Fatal(err)
			}
			err := k.Retire(ctx, "ka", func(ctx context.Context) (map[string]int, error) {
				if tc.rotate {
					_, err := k.AddKey(ctx)
					return nil, err
				}
				return nil, nil
			})
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			s, _ := cs.CoreV1().Secrets("ns").Get(ctx, kekSecretName, metav1.GetOptions{})
			if _, held := s.Data["ka"]; held != (err != nil) {
				t.Errorf("old key held = %v after err %v", held, err)
			}
			if retired := len(au.events) == 1; retired != (err == nil) {
				t.Errorf("events %v after err %v", au.events, err)
			}
		})
	}
}

func TestRetireRefusesInUse(t *testing.T) {
	tests := []struct {
		name    string
		inUse   map[string]int
		inErr   error
		id      string
		wantErr bool
		removed bool
	}{
		{name: "in use", inUse: map[string]int{"ka": 2}, id: "ka", wantErr: true},
		{name: "unused retired", inUse: map[string]int{"ka": 0}, id: "ka", removed: true},
		{name: "lookup error", inErr: errors.New("x"), id: "ka", wantErr: true},
		{name: "unknown id", id: "kzz", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewClientset(kekSecret(settledID, map[string][]byte{"ka": key32(1), settledID: key32(2)}))
			au := &fakeAudit{}
			k := NewKubernetesKEK(cs, "ns", fakeLister{}, au)
			ctx := context.Background()
			if err := k.Bootstrap(ctx); err != nil {
				t.Fatal(err)
			}
			err := k.Retire(ctx, tc.id, func(context.Context) (map[string]int, error) { return tc.inUse, tc.inErr })
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v", err)
			}
			s, _ := cs.CoreV1().Secrets("ns").Get(ctx, kekSecretName, metav1.GetOptions{})
			if _, present := s.Data["ka"]; present == tc.removed {
				t.Fatalf("ka present = %v", present)
			}
			if tc.removed && (len(au.events) != 1 || au.events[0].event != "kek_retired" || au.events[0].detail != "ka") {
				t.Fatalf("events %v", au.events)
			}
			if !tc.removed && len(au.events) != 0 {
				t.Fatalf("events %v", au.events)
			}
		})
	}
}

// A record wrapped under a retired key may be an attacker's, who holds the leaked
// key: every replica must stop opening it, not only the one that retired it.
func TestRetiredKeyStopsOpening(t *testing.T) {
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		age     time.Duration
		readErr bool
		wantErr error
	}{
		{name: "cache still fresh", age: cacheMaxAge - time.Second},
		{name: "cache too old", age: cacheMaxAge, wantErr: ErrKEKUnavailable},
		{name: "Secret unreadable keeps the cache", age: cacheMaxAge, readErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			cs := fake.NewClientset(kekSecret(settledID, map[string][]byte{"ka": key32(1), settledID: key32(2)}))
			now := start
			replica := NewKubernetesKEK(cs, "ns", fakeLister{}, &fakeAudit{})
			replica.Now = func() time.Time { return now }
			if err := replica.Bootstrap(ctx); err != nil {
				t.Fatal(err)
			}
			job := NewKubernetesKEK(cs, "ns", fakeLister{}, &fakeAudit{})
			if err := job.Load(ctx); err != nil {
				t.Fatal(err)
			}
			if err := job.Retire(ctx, "ka", func(context.Context) (map[string]int, error) { return nil, nil }); err != nil {
				t.Fatal(err)
			}
			if tc.readErr {
				cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("down")
				})
			}
			ct, err := WrapWithKey(key32(1), key32(9), "victim")
			if err != nil {
				t.Fatal(err)
			}
			now = start.Add(tc.age)
			if _, err := replica.Unwrap(ctx, model.WrappedKey{KEKID: "ka", Ciphertext: ct}, "victim"); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// A read that is served before a key is retired, and answers after, must not
// keep the key in use.
func TestSlowReadDoesNotKeepRetiredKey(t *testing.T) {
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	ctx := context.Background()
	none := func(context.Context) (map[string]int, error) { return nil, nil }
	tests := []struct {
		name string
		// during runs while the slow read of replica is held.
		during func(t *testing.T, replica, other *KubernetesKEK)
		// onUpdate starts the slow read just before the replica's own write.
		onUpdate bool
		after    time.Duration // since the slow read started
		wantErr  error
	}{
		{name: "a later read saw the retirement", during: func(t *testing.T, replica, other *KubernetesKEK) {
			if err := other.Retire(ctx, "ka", none); err != nil {
				t.Fatal(err)
			}
			if err := replica.Load(ctx); err != nil {
				t.Fatal(err)
			}
		}, wantErr: ErrKEKUnavailable},
		{name: "this process retired it", onUpdate: true, wantErr: ErrKEKUnavailable},
		{name: "no later read, within a minute of its start", during: func(t *testing.T, _, other *KubernetesKEK) {
			if err := other.Retire(ctx, "ka", none); err != nil {
				t.Fatal(err)
			}
		}, after: cacheMaxAge - time.Second},
		{name: "no later read, a minute after its start", during: func(t *testing.T, _, other *KubernetesKEK) {
			if err := other.Retire(ctx, "ka", none); err != nil {
				t.Fatal(err)
			}
		}, after: cacheMaxAge, wantErr: ErrKEKUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewClientset(kekSecret(settledID, map[string][]byte{"ka": key32(1), settledID: key32(2)}))
			h := &holdClient{Interface: cs, served: make(chan struct{}), release: make(chan struct{})}
			var offset atomic.Int64
			clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
			replica := NewKubernetesKEK(h, "ns", fakeLister{}, &fakeAudit{})
			other := NewKubernetesKEK(cs, "ns", fakeLister{}, &fakeAudit{})
			for _, k := range []*KubernetesKEK{replica, other} {
				k.Now = clock
				if err := k.Bootstrap(ctx); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			slowRead := func() {
				h.hold.Store(true)
				go func() { done <- replica.Load(ctx) }()
				<-h.served
			}
			if tc.onUpdate {
				h.onUpdate = slowRead
				if err := replica.Retire(ctx, "ka", none); err != nil {
					t.Fatal(err)
				}
			} else {
				slowRead()
				tc.during(t, replica, other)
			}
			offset.Store(int64(min(tc.after, 50*time.Second)))
			close(h.release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			offset.Store(int64(tc.after))
			ct, err := WrapWithKey(key32(1), key32(9), "s")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := replica.Unwrap(ctx, model.WrappedKey{KEKID: "ka", Ciphertext: ct}, "s"); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Unwrap with the retired key: err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// holdClient holds one Secret read, once hold is set, between the API server's
// answer and the caller. The fake clientset itself runs one call at a time.
type holdClient struct {
	kubernetes.Interface
	hold            atomic.Bool
	served, release chan struct{}
	onUpdate        func()
}

func (h *holdClient) CoreV1() corev1client.CoreV1Interface { return holdCore{h.Interface.CoreV1(), h} }

type holdCore struct {
	corev1client.CoreV1Interface
	h *holdClient
}

func (c holdCore) Secrets(ns string) corev1client.SecretInterface {
	return holdSecrets{c.CoreV1Interface.Secrets(ns), c.h}
}

type holdSecrets struct {
	corev1client.SecretInterface
	h *holdClient
}

func (s holdSecrets) Get(ctx context.Context, name string, o metav1.GetOptions) (*corev1.Secret, error) {
	sec, err := s.SecretInterface.Get(ctx, name, o)
	if s.h.hold.CompareAndSwap(true, false) {
		close(s.h.served)
		<-s.h.release
	}
	return sec, err
}

func (s holdSecrets) Update(ctx context.Context, sec *corev1.Secret, o metav1.UpdateOptions) (*corev1.Secret, error) {
	if s.h.onUpdate != nil {
		s.h.onUpdate()
	}
	return s.SecretInterface.Update(ctx, sec, o)
}

// A caller who drops the connection must not stop the refresh, and a refresh that
// failed is tried again soon, not a minute later.
func TestRefreshOutlivesCallerAndRetries(t *testing.T) {
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		fails bool          // the refresh at cacheMaxAge fails
		hangs time.Duration // how long the failing read takes
		after time.Duration
		want  error
	}{
		{name: "caller gone", want: ErrKEKUnavailable},
		{name: "failed, before the pause ends", fails: true, after: refreshTimeout - time.Second},
		{name: "timed out, before the pause ends", fails: true, hangs: refreshTimeout, after: refreshTimeout - time.Second},
		{name: "failed, tried again", fails: true, after: refreshTimeout, want: ErrKEKUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewClientset(kekSecret(settledID, map[string][]byte{"ka": key32(1), settledID: key32(2)}))
			now, down := start, false
			k := NewKubernetesKEK(ctxClient{cs}, "ns", fakeLister{}, &fakeAudit{})
			k.Now = func() time.Time { return now }
			if err := k.Bootstrap(context.Background()); err != nil {
				t.Fatal(err)
			}
			if _, err := cs.CoreV1().Secrets("ns").Update(context.Background(),
				kekSecret(settledID, map[string][]byte{settledID: key32(2)}), metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
				if down {
					now = now.Add(tc.hangs)
				}
				return down, nil, errors.New("down")
			})
			ct, err := WrapWithKey(key32(1), key32(9), "s")
			if err != nil {
				t.Fatal(err)
			}
			w := model.WrappedKey{KEKID: "ka", Ciphertext: ct}
			gone, cancel := context.WithCancel(context.Background())
			cancel()
			now, down = start.Add(cacheMaxAge), tc.fails
			_, err = k.Unwrap(gone, w, "s")
			if tc.fails {
				if err != nil {
					t.Fatalf("a failed refresh must keep the cache: %v", err)
				}
				now, down = now.Add(tc.after), false
				_, err = k.Unwrap(gone, w, "s")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			// Tell a refreshed cache from a read that failed for the caller.
			if _, held := k.lookup("ka"); held != (tc.want == nil) {
				t.Errorf("retired key held = %v", held)
			}
		})
	}
}

// ctxClient is a fake clientset whose Secret reads fail on an ended context, as
// the real client's do.
type ctxClient struct{ kubernetes.Interface }

func (c ctxClient) CoreV1() corev1client.CoreV1Interface { return ctxCore{c.Interface.CoreV1()} }

type ctxCore struct{ corev1client.CoreV1Interface }

func (c ctxCore) Secrets(ns string) corev1client.SecretInterface {
	return ctxSecrets{c.CoreV1Interface.Secrets(ns)}
}

type ctxSecrets struct{ corev1client.SecretInterface }

func (s ctxSecrets) Get(ctx context.Context, name string, o metav1.GetOptions) (*corev1.Secret, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.SecretInterface.Get(ctx, name, o)
}

func TestLivePrimary(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(t *testing.T, cs *fake.Clientset)
		wantID  string
		wantErr error
	}{
		{name: "external rotation", wantID: "k2", mutate: func(t *testing.T, cs *fake.Clientset) {
			if _, err := cs.CoreV1().Secrets("ns").Update(context.Background(),
				kekSecret("k2", map[string][]byte{"ka": key32(1), "k2": key32(2)}), metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "unchanged", wantID: "ka", mutate: func(*testing.T, *fake.Clientset) {}},
		{name: "secret deleted", wantErr: ErrKEKUnavailable, mutate: func(t *testing.T, cs *fake.Clientset) {
			if err := cs.CoreV1().Secrets("ns").Delete(context.Background(), kekSecretName, metav1.DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "secret malformed", wantErr: ErrKEKUnavailable, mutate: func(t *testing.T, cs *fake.Clientset) {
			if _, err := cs.CoreV1().Secrets("ns").Update(context.Background(),
				kekSecret("ka", map[string][]byte{"ka": []byte("x")}), metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewClientset(kekSecret("ka", map[string][]byte{"ka": key32(1)}))
			k := NewKubernetesKEK(cs, "ns", fakeLister{}, &fakeAudit{})
			ctx := context.Background()
			if err := k.Bootstrap(ctx); err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, cs)
			w, err := k.Wrap(ctx, key32(7), "sub")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Wrap err = %v, want %v", err, tc.wantErr)
			}
			if err == nil && w.KEKID != tc.wantID {
				t.Fatalf("KEKID = %q, want %q", w.KEKID, tc.wantID)
			}
			id, err := k.PrimaryID(ctx)
			if !errors.Is(err, tc.wantErr) || id != tc.wantID {
				t.Fatalf("PrimaryID = %q, %v; want %q, %v", id, err, tc.wantID, tc.wantErr)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name     string
		existing *corev1.Secret
		wantErr  error
	}{
		{name: "present", existing: kekSecret("ka", map[string][]byte{"ka": key32(1)})},
		{name: "missing"},
		{name: "short key", existing: kekSecret("ka", map[string][]byte{"ka": []byte("short")}), wantErr: ErrKEKUnavailable},
		{name: "primary absent", existing: kekSecret("kb", map[string][]byte{"ka": key32(1)}), wantErr: ErrKEKUnavailable},
	}
	tests[1].wantErr = ErrKEKUnavailable
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewClientset()
			if tc.existing != nil {
				cs = fake.NewClientset(tc.existing)
			}
			writes := 0
			for _, verb := range []string{"create", "update"} {
				cs.PrependReactor(verb, "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
					writes++
					return false, nil, nil
				})
			}
			k := NewKubernetesKEK(cs, "ns", fakeLister{}, &fakeAudit{})
			err := k.Load(context.Background())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if writes != 0 {
				t.Fatalf("Load wrote %d times", writes)
			}
			if tc.wantErr == nil {
				if id, err := k.PrimaryID(context.Background()); err != nil || id != "ka" {
					t.Fatalf("primary %q %v", id, err)
				}
			}
		})
	}
}

// A stalled read must not hand out a primary that was retired meanwhile: the
// data key wrapped under it, and so the secret, could never be opened.
func TestKeyReadIsBounded(t *testing.T) {
	ctx := context.Background()
	reads := map[string]func(k *KubernetesKEK) error{
		"Wrap":            func(k *KubernetesKEK) error { _, err := k.Wrap(ctx, key32(9), "s"); return err },
		"PrimaryID":       func(k *KubernetesKEK) error { _, err := k.PrimaryID(ctx); return err },
		"Unwrap, new key": func(k *KubernetesKEK) error { _, err := k.Unwrap(ctx, model.WrappedKey{KEKID: "new"}, "s"); return err },
		"Load":            func(k *KubernetesKEK) error { return k.Load(ctx) },
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			d := &deadlineClient{Interface: fake.NewClientset(kekSecret("ka", map[string][]byte{"ka": key32(1)}))}
			k := NewKubernetesKEK(d, "ns", fakeLister{}, &fakeAudit{})
			if err := k.Bootstrap(ctx); err != nil {
				t.Fatal(err)
			}
			d.left = 0
			_ = read(k)
			if d.left <= 0 || d.left > refreshTimeout {
				t.Fatalf("the read may take %s, want a limit of at most %s", d.left, refreshTimeout)
			}
		})
	}
}

// deadlineClient records how long the last Secret read may take.
type deadlineClient struct {
	kubernetes.Interface
	left time.Duration
}

func (d *deadlineClient) CoreV1() corev1client.CoreV1Interface {
	return deadlineCore{d.Interface.CoreV1(), d}
}

type deadlineCore struct {
	corev1client.CoreV1Interface
	d *deadlineClient
}

func (c deadlineCore) Secrets(ns string) corev1client.SecretInterface {
	return deadlineSecrets{c.CoreV1Interface.Secrets(ns), c.d}
}

type deadlineSecrets struct {
	corev1client.SecretInterface
	d *deadlineClient
}

func (s deadlineSecrets) Get(ctx context.Context, name string, o metav1.GetOptions) (*corev1.Secret, error) {
	if end, ok := ctx.Deadline(); ok {
		s.d.left = time.Until(end)
	}
	return s.SecretInterface.Get(ctx, name, o)
}
