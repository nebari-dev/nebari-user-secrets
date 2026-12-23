package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/flowcontrol"

	"github.com/nebari-dev/nebari-user-secrets/internal/audit"
	"github.com/nebari-dev/nebari-user-secrets/internal/config"
	"github.com/nebari-dev/nebari-user-secrets/internal/crypto"
	"github.com/nebari-dev/nebari-user-secrets/internal/guard"
	"github.com/nebari-dev/nebari-user-secrets/internal/model"
	"github.com/nebari-dev/nebari-user-secrets/internal/registry"
)

func discard() *slog.Logger { return slog.New(slog.NewJSONHandler(io.Discard, nil)) }

func writePair(t *testing.T, dir, cn string, mod time.Time) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certPath, keyPath = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{certPath, keyPath} {
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath
}

func subjectCN(t *testing.T, r *certReloader) string {
	t.Helper()
	c, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.Subject.CommonName
}

func TestCertReloader(t *testing.T) {
	base := time.Now().Add(-time.Minute)
	tests := []struct {
		name   string
		mutate func(t *testing.T, dir string)
		wantCN string
	}{
		{name: "unchanged files keep the cert", mutate: func(*testing.T, string) {}, wantCN: "one"},
		{name: "changed files are reloaded", mutate: func(t *testing.T, dir string) {
			writePair(t, dir, "two", base.Add(time.Minute))
		}, wantCN: "two"},
		{name: "broken replacement keeps the last good cert", mutate: func(t *testing.T, dir string) {
			for _, f := range []string{"tls.crt", "tls.key"} {
				p := filepath.Join(dir, f)
				if err := os.WriteFile(p, []byte("garbage"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(p, base.Add(time.Minute), base.Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
		}, wantCN: "one"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cert, key := writePair(t, dir, "one", base)
			r, err := newCertReloader(cert, key, discard())
			if err != nil {
				t.Fatal(err)
			}
			if subjectCN(t, r) != "one" {
				t.Fatal("initial cert wrong")
			}
			tc.mutate(t, dir)
			if got := subjectCN(t, r); got != tc.wantCN {
				t.Fatalf("CN = %q, want %q", got, tc.wantCN)
			}
		})
	}
	t.Run("initial load failure is an error", func(t *testing.T) {
		if _, err := newCertReloader("/nope.crt", "/nope.key", discard()); err == nil {
			t.Fatal("want error")
		}
	})
}

func TestKEKGate(t *testing.T) {
	g := &kekGate{}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets", nil)

	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"kek_unavailable"`) ||
		rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("before ready: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}

	g.set(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusTeapot {
		t.Fatalf("after ready: %d", rec.Code)
	}
}

// A resolve refused while the master key is not loaded is a denial like any other.
func TestKEKGateReportsRefusals(t *testing.T) {
	refused := 0
	g := &kekGate{refused: func(context.Context) { refused++ }}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/resolve", nil)
	g.ServeHTTP(httptest.NewRecorder(), req)
	g.set(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	g.ServeHTTP(httptest.NewRecorder(), req)
	if refused != 1 {
		t.Fatalf("reported %d refusals, want 1", refused)
	}
}

// Users' management calls must not use the client deliveries depend on, nor the
// other way round.
func TestBackendsUseTheirOwnClient(t *testing.T) {
	ctx := context.Background()
	reg, err := registry.Load(strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	delivery, management := fake.NewClientset(), fake.NewClientset()
	// One cluster behind both: the management client finds the key the other made.
	management.PrependReactor("*", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		obj, err := delivery.Invokes(a, nil)
		return true, obj, err
	})
	b := newBackends(delivery, management, &config.Config{Namespace: "ns"}, reg, audit.NewSlogAuditSink(discard()))
	if err := b.loadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if len(management.Actions()) == 0 {
		t.Error("the management API's master key was not loaded")
	}
	user := model.Principal{Kind: "user", Sub: "alice"}
	tests := []struct {
		name string
		call func()
		mgmt bool
	}{
		{name: "pod verification", call: func() { _, _ = b.pods.Verify(ctx, "token") }},
		{name: "resolve", call: func() { _, _ = b.delivery.Resolve(ctx, model.PodClaim{Principal: user}, "enforced") }},
		{name: "delivery status", call: func() {
			_ = b.delivery.RecordDelivery(ctx, model.PodClaim{Principal: user}, 0, "")
		}},
		{name: "management list", call: func() { _, _ = b.manage.ListForOwner(ctx, user) }, mgmt: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			delivery.ClearActions()
			management.ClearActions()
			tt.call()
			if len(delivery.Actions()) == 0 {
				t.Fatal("no Kubernetes call")
			}
			if got := len(management.Actions()) > 0; got != tt.mgmt {
				t.Fatalf("used the management client: %v, want %v", got, tt.mgmt)
			}
		})
	}
}

// The service must not turn ready, or open its gate, before the key is loaded.
func TestLoadMasterKey(t *testing.T) {
	fatal := errors.New("no such namespace")
	tests := []struct {
		name      string
		results   []error // of successive boot calls
		wantErr   error
		wantReady bool // as soon as loadMasterKey returns
		wantLater bool // once the retries have run
	}{
		{name: "loaded", results: []error{nil}, wantReady: true, wantLater: true},
		{name: "unavailable, then loaded", results: []error{crypto.ErrKEKUnavailable, crypto.ErrKEKUnavailable, nil},
			wantLater: true},
		{name: "any other error stops the start", results: []error{fatal}, wantErr: fatal},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			boot := func(context.Context) error { return tc.results[calls.Add(1)-1] }
			release, ready := make(chan struct{}), make(chan struct{})
			sleep := func(context.Context, time.Duration) bool { <-release; return true }
			err := loadMasterKey(context.Background(), boot, sleep, func() { close(ready) }, discard())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			isReady := false
			select {
			case <-ready:
				isReady = true
			default:
			}
			if isReady != tc.wantReady {
				t.Fatalf("ready on return = %v, want %v", isReady, tc.wantReady)
			}
			close(release)
			if tc.wantLater {
				select {
				case <-ready:
				case <-time.After(5 * time.Second):
					t.Fatal("never ready")
				}
			}
			if got := int(calls.Load()); got != len(tc.results) {
				t.Errorf("boot called %d times, want %d", got, len(tc.results))
			}
		})
	}
}

// A redirect could lead to an attacker's keys, over plaintext or not.
func TestJWKSClientRefusesRedirects(t *testing.T) {
	var followed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			followed.Store(true)
			return
		}
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer srv.Close()
	resp, err := jwksClient().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if followed.Load() || resp.StatusCode != http.StatusFound {
		t.Fatalf("followed = %v, status %d", followed.Load(), resp.StatusCode)
	}
}

func TestRetryBootstrap(t *testing.T) {
	tests := []struct {
		name       string
		failures   int
		wantSleeps []time.Duration
	}{
		{name: "succeeds after two failures", failures: 2,
			wantSleeps: []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}},
		{name: "backoff caps at 30s", failures: 8, wantSleeps: []time.Duration{
			time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second,
			30 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			var sleeps []time.Duration
			var ready atomic.Bool
			boot := func(context.Context) error {
				calls++
				if calls <= tc.failures {
					return crypto.ErrKEKUnavailable
				}
				return nil
			}
			sleep := func(_ context.Context, d time.Duration) bool { sleeps = append(sleeps, d); return true }
			retryBootstrap(context.Background(), boot, sleep, func() { ready.Store(true) }, discard())
			if !ready.Load() || calls != tc.failures+1 {
				t.Fatalf("ready=%v calls=%d", ready.Load(), calls)
			}
			if len(sleeps) != len(tc.wantSleeps) {
				t.Fatalf("sleeps = %v, want %v", sleeps, tc.wantSleeps)
			}
			for i := range sleeps {
				if sleeps[i] != tc.wantSleeps[i] {
					t.Fatalf("sleeps = %v, want %v", sleeps, tc.wantSleeps)
				}
			}
		})
	}
	t.Run("stops when context ends", func(t *testing.T) {
		var ready atomic.Bool
		retryBootstrap(context.Background(),
			func(context.Context) error { return errors.New("x") },
			func(context.Context, time.Duration) bool { return false },
			func() { ready.Store(true) }, discard())
		if ready.Load() {
			t.Fatal("onReady called")
		}
	})
}

func TestHealthHandler(t *testing.T) {
	tests := []struct {
		name string
		path string
		kek  bool
		want int
	}{
		{"healthz ok before kek", "/healthz", false, 200},
		{"readyz not ready", "/readyz", false, 503},
		{"readyz ready", "/readyz", true, 200},
		{"unknown path", "/other", true, 404},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var kek atomic.Bool
			kek.Store(tc.kek)
			rec := httptest.NewRecorder()
			healthHandler(&kek).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if rec.Code != tc.want {
				t.Fatalf("code = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestHTTPServerSpeaksOnlyHTTP1(t *testing.T) {
	cert, key := writePair(t, t.TempDir(), "h1", time.Now())
	s := newHTTPServer("", http.NotFoundHandler(), discard())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.ServeTLS(ln, cert, key) }()
	defer func() { _ = s.Close() }()
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // only the negotiated protocol matters
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if got := c.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("negotiated %q, want http/1.1", got)
	}
}

func TestNewHTTPServerBounds(t *testing.T) {
	s := newHTTPServer(":0", http.NotFoundHandler(), discard())
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 {
		t.Fatalf("timeouts not all set: %+v", s)
	}
	if s.MaxHeaderBytes != 16<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want 16384", s.MaxHeaderBytes)
	}
}

// TestTLSServerProtocols: a client that tries HTTP/2 gets HTTP/1.1 from all
// servers. The per-source connection limit relies on that.
func TestTLSServerProtocols(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writePair(t, dir, "user-secrets", time.Now())
	certs, err := newCertReloader(certPath, keyPath, discard())
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mgmt := func() *http.Server { return newTLSServer(managementAddr, ok, certs.GetCertificate, discard()) }
	resolve := func() *http.Server { return newTLSServer(resolveAddr, ok, certs.GetCertificate, discard()) }
	webhook := func() *http.Server { return newTLSServer(webhookAddr, ok, certs.GetCertificate, discard()) }
	tests := []struct {
		name      string
		build     func() *http.Server
		wantProto string
	}{
		{name: "management is HTTP/1.1 only", build: mgmt, wantProto: "HTTP/1.1"},
		{name: "resolve is HTTP/1.1 only", build: resolve, wantProto: "HTTP/1.1"},
		{name: "injector webhook is HTTP/1.1 only", build: webhook, wantProto: "HTTP/1.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := tt.build()
			go func() { _ = srv.ServeTLS(ln, "", "") }()
			defer func() { _ = srv.Close() }()
			client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				// Test-only self-signed certificate without SANs.
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // test server
			}}
			resp, err := client.Get("https://" + ln.Addr().String() + "/")
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.Proto != tt.wantProto {
				t.Fatalf("proto %s, want %s", resp.Proto, tt.wantProto)
			}
		})
	}
}

// TestServeTLSLimited: the webhook and management servers accept at most their cap of
// connections at once. A connection past the cap is not accepted (its TLS
// handshake does not finish) until a held connection closes.
func TestServeTLSLimited(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writePair(t, dir, "user-secrets", time.Now())
	certs, err := newCertReloader(certPath, keyPath, discard())
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mgmt := func() *http.Server { return newTLSServer(managementAddr, ok, certs.GetCertificate, discard()) }
	webhook := func() *http.Server { return newTLSServer(webhookAddr, ok, certs.GetCertificate, discard()) }
	tests := []struct {
		name  string
		build func() *http.Server
		max   int
	}{
		{name: "injector webhook", build: webhook, max: 2},
		{name: "management", build: mgmt, max: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := tt.build()
			go func() { _ = serveTLSLimited(srv, ln, tt.max) }()
			defer func() { _ = srv.Close() }()
			dial := func(wait time.Duration) (*tls.Conn, error) {
				c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
				if err != nil {
					return nil, err
				}
				cfg := &tls.Config{
					InsecureSkipVerify: true, //nolint:gosec // test-only self-signed certificate without SANs
					MinVersion:         tls.VersionTLS12,
					NextProtos:         []string{"http/1.1"},
				}
				tc := tls.Client(c, cfg)
				_ = tc.SetDeadline(time.Now().Add(wait))
				if err := tc.Handshake(); err != nil {
					_ = c.Close()
					return nil, err
				}
				_ = tc.SetDeadline(time.Time{})
				return tc, nil
			}
			held := make([]*tls.Conn, 0, tt.max)
			for i := range tt.max {
				c, err := dial(5 * time.Second)
				if err != nil {
					t.Fatalf("connection %d of %d: %v", i+1, tt.max, err)
				}
				held = append(held, c)
			}
			defer func() {
				for _, c := range held {
					_ = c.Close()
				}
			}()
			if c, err := dial(300 * time.Millisecond); err == nil {
				_ = c.Close()
				t.Fatalf("connection %d was accepted past the cap of %d", tt.max+1, tt.max)
			}
			_ = held[0].Close()
			held = held[1:]
			c, err := dial(5 * time.Second)
			if err != nil {
				t.Fatalf("connection after one closed: %v", err)
			}
			_ = c.Close()
		})
	}
}

// TestNewInjector: the injector takes its init image, resolve URL and token
// lifetime from the service config, and a config it cannot inject with is
// refused at startup.
func TestNewInjector(t *testing.T) {
	const (
		img = "ghcr.io/nebari-dev/nebari-user-secrets:v1"
		url = "https://user-secrets.us-system.svc:8443/api/v1/resolve"
	)
	tests := []struct {
		name    string
		cfg     config.Config
		wantErr bool
	}{
		{name: "from the config", cfg: config.Config{InitImage: img, ResolveURL: url, InitTokenSeconds: 900}},
		{name: "no init image", cfg: config.Config{ResolveURL: url, InitTokenSeconds: 600}, wantErr: true},
		{name: "no resolve URL", cfg: config.Config{InitImage: img, InitTokenSeconds: 600}, wantErr: true},
		{name: "token lifetime below 600", wantErr: true,
			cfg: config.Config{InitImage: img, ResolveURL: url, InitTokenSeconds: 599}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inj, err := newInjector(&tt.cfg)
			if tt.wantErr {
				if err == nil {
					t.Fatal("want error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"nebari.dev/user-secrets": "true"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "busybox"}}},
			}
			out, err := inj.Mutate(pod)
			if err != nil {
				t.Fatal(err)
			}
			var initC *corev1.Container
			for i := range out.Spec.InitContainers {
				if out.Spec.InitContainers[i].Name == "user-secrets-init" {
					initC = &out.Spec.InitContainers[i]
				}
			}
			if initC == nil {
				t.Fatal("no user-secrets-init container")
			}
			if initC.Image != img {
				t.Errorf("image = %q, want %q", initC.Image, img)
			}
			if !strings.Contains(strings.Join(initC.Args, " "), "--url "+url) {
				t.Errorf("args = %q, want --url %s", initC.Args, url)
			}
			var secs int64
			for _, v := range out.Spec.Volumes {
				if v.Name == "user-secrets-token" && v.Projected != nil {
					for _, src := range v.Projected.Sources {
						if src.ServiceAccountToken != nil && src.ServiceAccountToken.ExpirationSeconds != nil {
							secs = *src.ServiceAccountToken.ExpirationSeconds
						}
					}
				}
			}
			if secs != tt.cfg.InitTokenSeconds {
				t.Errorf("token expirationSeconds = %d, want %d", secs, tt.cfg.InitTokenSeconds)
			}
		})
	}
}

func TestNewGuard(t *testing.T) {
	reg, err := registry.Load(strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name         string
		mode         string
		namespace    string
		wantErr      bool
		wantState    guard.GuardState
		wantStarters int
	}{
		{name: "enforced builds watcher and store", mode: config.GuardEnforced, namespace: "us-system",
			wantState:    guard.GuardState{State: guard.StateUnknown, Mode: guard.ModeEnforced, Reason: "not evaluated yet"},
			wantStarters: 2},
		{name: "unverified is overridden with nothing to start", mode: config.GuardUnverified, namespace: "us-system",
			wantState: guard.GuardState{State: guard.StateOverridden, Mode: guard.ModeOverridden,
				Reason: "guard.mode is unverified"}},
		{name: "enforced rejects a bad namespace", mode: config.GuardEnforced, namespace: "Not_A_Label", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{Namespace: tt.namespace, Guard: config.Guard{Mode: tt.mode}}
			g, starters, err := newGuard(cfg, fake.NewClientset(), reg, audit.NewSlogAuditSink(discard()))
			if tt.wantErr {
				if err == nil {
					t.Fatal("want an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := g.State(); got != tt.wantState {
				t.Errorf("State() = %+v, want %+v", got, tt.wantState)
			}
			if len(starters) != tt.wantStarters {
				t.Errorf("%d starters, want %d", len(starters), tt.wantStarters)
			}
		})
	}
}

func TestNewClientsets(t *testing.T) {
	tests := []struct {
		name string
		k    config.Kubernetes
	}{
		{name: "chart defaults", k: config.Kubernetes{QPS: 50, Burst: 100}},
		{name: "fractional qps", k: config.Kubernetes{QPS: 7.5, Burst: 8}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := &rest.Config{Host: "https://kube.example"}
			cs, err := newClientsets(rc, tt.k)
			if err != nil {
				t.Fatal(err)
			}
			if rc.QPS != 0 || rc.Burst != 0 || rc.RateLimiter != nil {
				t.Errorf("rc modified: qps %v burst %d limiter %v", rc.QPS, rc.Burst, rc.RateLimiter)
			}
			limiters := map[flowcontrol.RateLimiter]bool{}
			for _, c := range []struct {
				name string
				cs   *kubernetes.Clientset
				qps  float32
			}{
				{"delivery", cs.delivery, tt.k.QPS},
				{"management", cs.management, tt.k.QPS},
				{"guard", cs.guard, rest.DefaultQPS},
			} {
				core := c.cs.CoreV1().RESTClient().GetRateLimiter()
				if got := core.QPS(); got != c.qps {
					t.Errorf("%s qps %v, want %v", c.name, got, c.qps)
				}
				if limiters[core] {
					t.Errorf("%s shares another client's limiter", c.name)
				}
				limiters[core] = true
			}
			// One limiter for every API group pod verification uses.
			authn, core := cs.delivery.AuthenticationV1().RESTClient(), cs.delivery.CoreV1().RESTClient()
			if authn.GetRateLimiter() != core.GetRateLimiter() {
				t.Error("authentication/v1 does not share the core/v1 limiter")
			}
		})
	}
}

// countingEvaluator counts Evaluate calls and signals each one.
type countingEvaluator struct {
	calls atomic.Int32
	done  chan struct{}
}

func (c *countingEvaluator) Evaluate(context.Context) guard.GuardState {
	c.calls.Add(1)
	c.done <- struct{}{}
	return guard.GuardState{State: guard.StateOverridden, Mode: guard.ModeOverridden}
}

func TestRunOverridden(t *testing.T) {
	tests := []struct {
		name  string
		ticks int
	}{
		{name: "checks and warns at start", ticks: 0},
		{name: "checks and warns on every tick", ticks: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs syncBuffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			ev := &countingEvaluator{done: make(chan struct{})}
			tick := make(chan time.Time)
			ctx, cancel := context.WithCancel(context.Background())
			finished := make(chan struct{})
			go func() {
				runOverridden(ctx, ev, tick, logger)
				close(finished)
			}()
			<-ev.done
			for range tt.ticks {
				tick <- time.Now()
				<-ev.done
			}
			cancel()
			<-finished
			want := tt.ticks + 1
			if got := int(ev.calls.Load()); got != want {
				t.Errorf("%d evaluations, want %d", got, want)
			}
			if got := strings.Count(logs.String(), `"level":"WARN","msg":"guard overridden`); got != want {
				t.Errorf("%d warnings, want %d; logs:\n%s", got, want, logs.String())
			}
		})
	}
}

// syncBuffer is a bytes.Buffer safe for the logger goroutine and the test.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The spec's grace period for an unknown guard state. Longer would keep
// delivering for longer without knowing that the policies are in force.
func TestGuardGrace(t *testing.T) {
	if guardGrace != 2*time.Minute {
		t.Fatalf("guardGrace = %s, want 2m", guardGrace)
	}
}

// Users' management requests that fill their client's rate limit must hold up
// neither deliveries nor the guard.
func TestManagementCannotDelayOthers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"x"}}`)
	}))
	defer srv.Close()
	clients, err := newClientsets(&rest.Config{Host: srv.URL}, config.Kubernetes{QPS: 5, Burst: 10})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	for range 200 {
		wg.Go(func() { _, _ = clients.management.CoreV1().ConfigMaps("ns").Get(ctx, "x", metav1.GetOptions{}) })
	}
	within := func(d time.Duration) context.Context {
		c, stop := context.WithTimeout(ctx, d)
		t.Cleanup(stop)
		return c
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := clients.management.CoreV1().ConfigMaps("ns").Get(within(time.Second), "x", metav1.GetOptions{})
		if err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the management client never filled up: this test proves nothing")
		}
	}
	for name, c := range map[string]*kubernetes.Clientset{"delivery": clients.delivery, "guard": clients.guard} {
		if _, err := c.CoreV1().ConfigMaps("ns").Get(within(time.Second), "x", metav1.GetOptions{}); err != nil {
			t.Errorf("the %s client waits for management requests: %v", name, err)
		}
	}
}
