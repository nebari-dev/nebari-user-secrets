package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/nebari-dev/nebari-user-secrets/internal/audit"
	"github.com/nebari-dev/nebari-user-secrets/internal/config"
	"github.com/nebari-dev/nebari-user-secrets/internal/guard"
	"github.com/nebari-dev/nebari-user-secrets/internal/httpapi"
	"github.com/nebari-dev/nebari-user-secrets/internal/model"
	"github.com/nebari-dev/nebari-user-secrets/internal/podidentity"
	"github.com/nebari-dev/nebari-user-secrets/internal/registry"
)

// lockedBuffer may be read while a server still logs to it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type anyUser struct{}

func (anyUser) Verify(context.Context, string) (model.Principal, error) {
	return model.Principal{Kind: "user", Sub: "alice"}, nil
}

const resolvePath, listPath = "/api/v1/resolve", "/api/v1/secrets"

// apiEnv is both servers running as serve runs them, over fake clients, with one
// pod that may resolve.
type apiEnv struct {
	apis                 *apiServers
	delivery, management *fake.Clientset
	audited, logged      lockedBuffer
	mgmtLn, resolveLn    net.Listener
	errc                 chan error
}

func newAPIEnv(t *testing.T) *apiEnv {
	t.Helper()
	e := &apiEnv{management: fake.NewClientset(), errc: make(chan error, 2)}
	reg, err := registry.Load(strings.NewReader(
		`{"apps":[{"id":"jupyter","workloads":[{"namespace":"work","serviceAccount":"nb"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.delivery = fake.NewClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "work", Name: "p", UID: "u",
			Labels:      map[string]string{podidentity.LabelKey: "true"},
			Annotations: map[string]string{podidentity.AnnotationSub: "alice", podidentity.AnnotationApp: "jupyter"}},
		Spec: corev1.PodSpec{ServiceAccountName: "nb"},
	})
	e.delivery.PrependReactor("create", "tokenreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
			Authenticated: true, Audiences: []string{podidentity.Audience},
			User: authenticationv1.UserInfo{Username: "system:serviceaccount:work:nb",
				Extra: map[string]authenticationv1.ExtraValue{
					"authentication.kubernetes.io/pod-name": {"p"}, "authentication.kubernetes.io/pod-uid": {"u"}}},
		}}, nil
	})
	aud := audit.NewSlogAuditSink(slog.New(slog.NewJSONHandler(&e.audited, nil)))
	b := newBackends(e.delivery, e.management, &config.Config{Namespace: "ns"}, reg, aud)
	g := guard.NewGuard(nil, nil, guard.Expectation{}, nil, nil, aud, guard.ModeOverridden, 0, time.Now)
	certPath, keyPath := writePair(t, t.TempDir(), "user-secrets", time.Now())
	certs, err := newCertReloader(certPath, keyPath, discard())
	if err != nil {
		t.Fatal(err)
	}
	e.apis = newAPIServers(anyUser{}, b, reg, g, aud, certs.GetCertificate, slog.New(slog.NewJSONHandler(&e.logged, nil)))
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln
	}
	e.mgmtLn, e.resolveLn = listen(), listen()
	e.apis.serve(e.mgmtLn, e.resolveLn, e.errc)
	t.Cleanup(func() { _, _ = e.apis.management.Close(), e.apis.resolve.Close() })
	return e
}

// testTLS accepts the test-only self-signed certificate, which has no SANs.
func testTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // test server
}

func (e *apiEnv) call(t *testing.T, method string, ln net.Listener, path string) (int, string) {
	t.Helper()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: testTLS()}}
	r, err := http.NewRequestWithContext(context.Background(), method, "https://"+ln.Addr().String()+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer token")
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// dial opens a connection to the resolve port from a loopback address.
func (e *apiEnv) dial(t *testing.T, source string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	c, err := d.Dial("tcp", e.resolveLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestAPIServers: nothing answers before the master key is loaded, each API uses
// its own client, and both servers shut down.
func TestAPIServers(t *testing.T) {
	e := newAPIEnv(t)
	for _, tt := range []struct {
		method, path string
		ln           net.Listener
	}{{http.MethodPost, resolvePath, e.resolveLn}, {http.MethodGet, listPath, e.mgmtLn}} {
		if code, body := e.call(t, tt.method, tt.ln, tt.path); code != 503 || !strings.Contains(body, "kek_unavailable") {
			t.Fatalf("%s before the master key is loaded: %d %s", tt.path, code, body)
		}
	}
	if n := strings.Count(e.audited.String(), "kek_unavailable"); n != 1 {
		t.Fatalf("%d audit lines for the one refused resolve:\n%s", n, e.audited.String())
	}
	if n := len(e.delivery.Actions()) + len(e.management.Actions()); n != 0 || e.apis.opened.Load() {
		t.Fatalf("%d Kubernetes calls, opened %v before the master key is loaded", n, e.apis.opened.Load())
	}

	e.apis.open()
	if !e.apis.opened.Load() {
		t.Fatal("not reported ready")
	}
	if code, body := e.call(t, http.MethodPost, e.resolveLn, resolvePath); code != 200 {
		t.Fatalf("resolve: %d %s", code, body)
	}
	if n := len(e.management.Actions()); n != 0 {
		t.Fatalf("resolve made %d calls with the management client", n)
	}
	e.delivery.ClearActions()
	if code, body := e.call(t, http.MethodGet, e.mgmtLn, listPath); code != 200 {
		t.Fatalf("list: %d %s", code, body)
	}
	if len(e.management.Actions()) == 0 {
		t.Fatal("the management API made no call with its own client")
	}

	sc, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	shutdownAll(sc, e.apis.resolve, e.apis.management)
	for range 2 {
		if err := <-e.errc; err != http.ErrServerClosed {
			t.Fatalf("server ended with %v", err)
		}
	}
}

// A server that still finishes a request does not keep another one accepting.
func TestShutdownAllAtOnce(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	start := func(h http.HandlerFunc) (*http.Server, string) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
		go func() { _ = s.Serve(ln) }()
		return s, ln.Addr().String()
	}
	busy, busyAddr := start(func(http.ResponseWriter, *http.Request) { close(entered); <-release })
	idle, idleAddr := start(func(http.ResponseWriter, *http.Request) {})
	go func() {
		if resp, err := http.Get("http://" + busyAddr); err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-entered
	done := make(chan struct{})
	go func() {
		defer close(done)
		shutdownAll(context.Background(), busy, idle)
	}()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		c, err := net.Dial("tcp", idleAddr)
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("the idle server still accepts while the busy one finishes")
		}
	}
	close(release)
	<-done
}

// TestResolveServerLimits: what one client can make the resolve server log, and
// how many connections it holds.
func TestResolveServerLimits(t *testing.T) {
	e := newAPIEnv(t)
	e.apis.open()
	e.call(t, strings.Repeat("X", 9000), e.resolveLn, resolvePath)
	if e.logged.String() == "" || strings.Contains(e.logged.String(), "XX") {
		t.Fatalf("the log holds a client's own method, or nothing: %.300s", e.logged.String())
	}
	big := tls.Client(e.dial(t, "127.0.0.7"), testTLS())
	_ = big.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(big, "GET / HTTP/1.1\r\nHost: x\r\nX-A: %s\r\n\r\n", strings.Repeat("a", 13000))
	if line, _ := io.ReadAll(big); !strings.HasPrefix(string(line), "HTTP/1.1 431 ") {
		t.Fatalf("13 KB of headers got %.60q, want 431", line)
	}
	start := time.Now()
	for range 25 {
		e.call(t, http.MethodPost, e.resolveLn, resolvePath)
	}
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Fatalf("25 more requests of one source took %v: not paced", d)
	}

	// The connection ends with its response: an idle one would take up a place.
	once := tls.Client(e.dial(t, "127.0.0.8"), testTLS())
	_ = once.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = once.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	if _, err := io.Copy(io.Discard, once); err != nil {
		t.Fatalf("the connection stayed open after its response: %v", err)
	}

	// net/http's own messages go to the service's log.
	bad := e.dial(t, "127.0.0.9")
	_, _ = bad.Write([]byte("not a TLS handshake"))
	_, _ = io.Copy(io.Discard, bad)
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(e.logged.String(), "http server"); {
		if time.Now().After(deadline) {
			t.Fatal("a failed TLS handshake is not in the service's log")
		}
		time.Sleep(time.Millisecond)
	}

	for range httpapi.MaxPerSource {
		e.dial(t, "127.0.0.1")
	}
	extra := e.dial(t, "127.0.0.1")
	_ = extra.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("connection %d from one source was kept: %v", httpapi.MaxPerSource+1, err)
	}

	for i := range maxResolveConns {
		e.dial(t, fmt.Sprintf("127.0.1.%d", 1+i/httpapi.MaxPerSource))
	}
	waiting := tls.Client(e.dial(t, "127.0.2.1"), testTLS())
	_ = waiting.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if err := waiting.Handshake(); err == nil {
		t.Fatalf("more than %d connections accepted", maxResolveConns)
	}
}
