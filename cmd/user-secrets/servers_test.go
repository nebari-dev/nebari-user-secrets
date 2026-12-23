package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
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
	"github.com/nebari-dev/nebari-user-secrets/internal/model"
	"github.com/nebari-dev/nebari-user-secrets/internal/podidentity"
	"github.com/nebari-dev/nebari-user-secrets/internal/registry"
)

type anyUser struct{}

func (anyUser) Verify(context.Context, string) (model.Principal, error) {
	return model.Principal{Kind: "user", Sub: "alice"}, nil
}

// TestAPIServers runs both servers as serve does: nothing answers before the
// master key is loaded, each API uses its own client, and resolve limits the
// connections of one source.
func TestAPIServers(t *testing.T) {
	ctx := context.Background()
	reg, err := registry.Load(strings.NewReader(
		`{"apps":[{"id":"jupyter","workloads":[{"namespace":"work","serviceAccount":"nb"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	delivery := fake.NewClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "work", Name: "p", UID: "u",
			Labels:      map[string]string{podidentity.LabelKey: "true"},
			Annotations: map[string]string{podidentity.AnnotationSub: "alice", podidentity.AnnotationApp: "jupyter"}},
		Spec: corev1.PodSpec{ServiceAccountName: "nb"},
	})
	delivery.PrependReactor("create", "tokenreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
			Authenticated: true, Audiences: []string{podidentity.Audience},
			User: authenticationv1.UserInfo{Username: "system:serviceaccount:work:nb",
				Extra: map[string]authenticationv1.ExtraValue{
					"authentication.kubernetes.io/pod-name": {"p"}, "authentication.kubernetes.io/pod-uid": {"u"}}},
		}}, nil
	})
	management := fake.NewClientset()
	var audited bytes.Buffer
	aud := audit.NewSlogAuditSink(slog.New(slog.NewJSONHandler(&audited, nil)))
	b := newBackends(delivery, management, &config.Config{Namespace: "ns"}, reg, aud)
	g := guard.NewGuard(nil, nil, guard.Expectation{}, nil, nil, aud, guard.ModeOverridden, 0, time.Now)
	certPath, keyPath := writePair(t, t.TempDir(), "user-secrets", time.Now())
	certs, err := newCertReloader(certPath, keyPath, discard())
	if err != nil {
		t.Fatal(err)
	}
	apis := newAPIServers(anyUser{}, b, reg, g, aud, certs.GetCertificate, discard())
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln
	}
	mgmtLn, resolveLn := listen(), listen()
	errc := make(chan error, 2)
	apis.serve(mgmtLn, resolveLn, errc)

	call := func(method string, ln net.Listener, path string) (int, string) {
		t.Helper()
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			// Test-only self-signed certificate without SANs.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}} //nolint:gosec // test server
		r, err := http.NewRequestWithContext(ctx, method, "https://"+ln.Addr().String()+path, nil)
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
	const resolvePath, listPath = "/api/v1/resolve", "/api/v1/secrets"

	for _, tt := range []struct {
		method, path string
		ln           net.Listener
	}{{http.MethodPost, resolvePath, resolveLn}, {http.MethodGet, listPath, mgmtLn}} {
		if code, body := call(tt.method, tt.ln, tt.path); code != 503 || !strings.Contains(body, "kek_unavailable") {
			t.Fatalf("%s before the master key is loaded: %d %s", tt.path, code, body)
		}
	}
	if n := strings.Count(audited.String(), "kek_unavailable"); n != 1 {
		t.Fatalf("%d audit lines for the one refused resolve:\n%s", n, audited.String())
	}
	if n := len(delivery.Actions()) + len(management.Actions()); n != 0 || apis.opened.Load() {
		t.Fatalf("%d Kubernetes calls, opened %v before the master key is loaded", n, apis.opened.Load())
	}

	apis.open()
	if !apis.opened.Load() {
		t.Fatal("not reported ready")
	}
	if code, body := call(http.MethodPost, resolveLn, resolvePath); code != 200 {
		t.Fatalf("resolve: %d %s", code, body)
	}
	if n := len(management.Actions()); n != 0 {
		t.Fatalf("resolve made %d calls with the management client", n)
	}
	delivery.ClearActions()
	if code, body := call(http.MethodGet, mgmtLn, listPath); code != 200 {
		t.Fatalf("list: %d %s", code, body)
	}
	if len(management.Actions()) == 0 {
		t.Fatal("the management API made no call with its own client")
	}

	for range maxResolveConnsPerSource {
		c, err := net.Dial("tcp", resolveLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	extra, err := net.Dial("tcp", resolveLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extra.Close() }()
	_ = extra.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("connection %d from one source was kept: %v", maxResolveConnsPerSource+1, err)
	}

	sc, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	shutdownAll(sc, apis.resolve, apis.management)
	for range 2 {
		if err := <-errc; err != http.ErrServerClosed {
			t.Fatalf("server ended with %v", err)
		}
	}
}
