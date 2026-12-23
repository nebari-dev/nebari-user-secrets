package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/yaml"

	"github.com/nebari-dev/nebari-user-secrets/cluster"
	"github.com/nebari-dev/nebari-user-secrets/internal/inject"
)

const (
	webhookPath = "/inject"
	reviewUID   = types.UID("8d4f1c1e-review")
	// podMarker is an annotation value that must never reach the log.
	podMarker = "pod-marker-SECRET"
)

var injectCfg = inject.Config{
	InitImage:  "ghcr.io/nebari-dev/nebari-user-secrets@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	ResolveURL: "https://user-secrets.svc-ns.svc:8443",
}

// webhookPod is a minimal workload pod; labelled adds the opt-in label.
func webhookPod(labelled bool) *corev1.Pod {
	p := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "jupyter-alice", Namespace: "jupyterhub",
			Labels: map[string]string{"component": "singleuser-server"},
			Annotations: map[string]string{
				"nebari.dev/user-secrets-sub": "sub-alice",
				"nebari.dev/user-secrets-app": "notebook",
				"example.com/marker":          podMarker,
			},
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: "jupyterhub-user",
			Containers:         []corev1.Container{{Name: "notebook", Image: "quay.io/jupyter/base-notebook", Args: []string{"jupyterhub-singleuser"}}},
		},
	}
	if labelled {
		p.Labels["nebari.dev/user-secrets"] = "true"
	}
	return p
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// review POSTs an AdmissionReview carrying raw as the object to h and
// returns the decoded response.
func review(t *testing.T, h http.Handler, raw []byte) *admissionv1.AdmissionResponse {
	t.Helper()
	return reviewAt(t, h, webhookPath, raw)
}

// reviewAt is review with the request target given (path and query).
func reviewAt(t *testing.T, h http.Handler, target string, raw []byte) *admissionv1.AdmissionResponse {
	t.Helper()
	return decodeReview(t, postReview(h, target, reviewBody(t, raw)))
}

// reviewBody is an AdmissionReview v1 for a pod create carrying raw.
func reviewBody(t *testing.T, raw []byte) []byte {
	t.Helper()
	return mustJSON(t, admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview"},
		Request: &admissionv1.AdmissionRequest{
			UID:       reviewUID,
			Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
			Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
			Namespace: "jupyterhub",
			Operation: admissionv1.Create,
			Object:    runtime.RawExtension{Raw: raw},
		},
	})
}

// postReview sends body to h; it never calls t, so goroutines may use it.
func postReview(h http.Handler, target string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// decodeReview checks rec is a 200 allowed response to the test review and
// returns it.
func decodeReview(t *testing.T, rec *httptest.ResponseRecorder) *admissionv1.AdmissionResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", rec.Code, rec.Body)
	}
	var out admissionv1.AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v; body %s", err, rec.Body)
	}
	if out.Response == nil {
		t.Fatalf("no response in %s", rec.Body)
	}
	if out.Response.UID != reviewUID {
		t.Errorf("response uid = %q, want %q", out.Response.UID, reviewUID)
	}
	if !out.Response.Allowed {
		t.Errorf("allowed = false (%+v), the injector never denies", out.Response.Result)
	}
	return out.Response
}

type panicMutator struct{}

func (panicMutator) Mutate(*corev1.Pod) (*corev1.Pod, error) { panic(podMarker) }

// TestWebhookFailureIsNotAnAnswer: an object the injector cannot handle, or an
// injector that cannot mutate, gets 503, so the API server applies the entry's
// failurePolicy and a strict pod never starts without its secrets. The log
// line names the failure but not the pod's contents.
func TestWebhookFailureIsNotAnAnswer(t *testing.T) {
	tests := []struct {
		name string
		cfg  inject.Config
		m    PodMutator // replaces the injector when set
		raw  []byte
	}{
		{name: "panic", m: panicMutator{}},
		{name: "malformed object", cfg: injectCfg, raw: []byte(`{"metadata": {"labels": 7}, "x": "` + podMarker + `"}`)},
		{name: "spec of the wrong type", cfg: injectCfg, raw: []byte(`{"metadata":{"labels":{"nebari.dev/user-secrets":"true"},"annotations":{"m":"` + podMarker + `"}},"spec":"` + podMarker + `"}`)},
		{name: "decode error that would quote the input", cfg: injectCfg,
			raw: []byte(`{"metadata":{"labels":{"nebari.dev/user-secrets":"true"},"creationTimestamp":"` + podMarker + `"}}`)},
		{name: "injector that cannot mutate (no init image)", cfg: inject.Config{ResolveURL: injectCfg.ResolveURL}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := tt.raw
			if raw == nil {
				raw = mustJSON(t, webhookPod(true))
			}
			var logs bytes.Buffer
			m := tt.m
			if m == nil {
				m = inject.NewInjector(tt.cfg)
			}
			h := NewWebhookHandler(m, slog.New(slog.NewJSONHandler(&logs, nil)))
			rec := postReview(h, webhookPath, reviewBody(t, raw))
			if rec.Code != http.StatusServiceUnavailable || strings.TrimSpace(rec.Body.String()) != `{"error":"injector_unavailable"}` {
				t.Errorf("answer = %d %s, want 503 injector_unavailable", rec.Code, rec.Body)
			}
			if !strings.Contains(logs.String(), `"level":"ERROR"`) || !strings.Contains(logs.String(), string(reviewUID)) {
				t.Errorf("want an error log line naming the review uid, got %s", logs.String())
			}
			if strings.Contains(logs.String(), podMarker) {
				t.Errorf("log holds pod contents: %s", logs.String())
			}
		})
	}
}

// TestWebhookPatch: a labelled pod gets a JSON patch whose application is
// exactly Mutate's output; a pod Mutate leaves unchanged gets no patch at
// all; fields this binary does not know are never touched.
func TestWebhookPatch(t *testing.T) {
	inj := inject.NewInjector(injectCfg)
	injected, err := inj.Mutate(webhookPod(true))
	if err != nil {
		t.Fatal(err)
	}
	withUnknown := func(t *testing.T, p *corev1.Pod) []byte {
		var m map[string]any
		if err := json.Unmarshal(mustJSON(t, p), &m); err != nil {
			t.Fatal(err)
		}
		m["spec"].(map[string]any)["futureField"] = map[string]any{"keep": true}
		return mustJSON(t, m)
	}
	tests := []struct {
		name      string
		raw       func(t *testing.T) []byte
		wantPatch bool
	}{
		{name: "labelled pod is patched", raw: func(t *testing.T) []byte { return mustJSON(t, webhookPod(true)) }, wantPatch: true},
		{name: "unlabelled pod gets no patch", raw: func(t *testing.T) []byte { return mustJSON(t, webhookPod(false)) }},
		{name: "reinvocation on an injected pod gets no patch", raw: func(t *testing.T) []byte { return mustJSON(t, injected) }},
		{name: "reinvocation after API-server defaulting and token automount gets no patch", raw: func(t *testing.T) []byte {
			p := webhookPod(true)
			p.Spec.AutomountServiceAccountToken = nil
			out, err := inj.Mutate(p)
			if err != nil {
				t.Fatal(err)
			}
			apiServerDefaults(out)
			return mustJSON(t, out)
		}},
		{name: "unknown fields survive the patch", raw: func(t *testing.T) []byte { return withUnknown(t, webhookPod(true)) }, wantPatch: true},
		{name: "unknown fields on an unlabelled pod give no patch", raw: func(t *testing.T) []byte { return withUnknown(t, webhookPod(false)) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := tt.raw(t)
			var logs bytes.Buffer
			resp := review(t, NewWebhookHandler(inj, slog.New(slog.NewJSONHandler(&logs, nil))), raw)
			if len(resp.Warnings) != 0 {
				t.Errorf("warnings = %q, want none", resp.Warnings)
			}
			if strings.Contains(logs.String(), podMarker) {
				t.Errorf("log holds pod contents: %s", logs.String())
			}
			if !tt.wantPatch {
				if resp.Patch != nil || resp.PatchType != nil {
					t.Fatalf("patch = %s (type %v), want none", resp.Patch, resp.PatchType)
				}
				return
			}
			if resp.PatchType == nil || *resp.PatchType != admissionv1.PatchTypeJSONPatch {
				t.Fatalf("patch type = %v, want JSONPatch", resp.PatchType)
			}
			patch, err := jsonpatch.DecodePatch(resp.Patch)
			if err != nil {
				t.Fatalf("decode patch %s: %v", resp.Patch, err)
			}
			patched, err := patch.Apply(raw)
			if err != nil {
				t.Fatalf("apply patch: %v", err)
			}
			var got, in corev1.Pod
			if err := json.Unmarshal(patched, &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				t.Fatal(err)
			}
			want, err := inj.Mutate(&in)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(&got, want) {
				t.Errorf("patched pod differs from Mutate's output\n got: %s\nwant: %s", mustJSON(t, &got), mustJSON(t, want))
			}
			var asMap map[string]any
			if err := json.Unmarshal(patched, &asMap); err != nil {
				t.Fatal(err)
			}
			_, kept := asMap["spec"].(map[string]any)["futureField"]
			if bytes.Contains(raw, []byte("futureField")) && !kept {
				t.Errorf("the patch removed a field unknown to this binary: %s", resp.Patch)
			}
		})
	}
}

// TestWebhookRoutes: only POST /inject reaches the admission handler.
func TestWebhookRoutes(t *testing.T) {
	h := NewWebhookHandler(inject.NewInjector(injectCfg), slog.New(slog.DiscardHandler))
	tests := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, webhookPath, http.StatusMethodNotAllowed},
		{http.MethodPost, "/other", http.StatusNotFound},
		{http.MethodGet, "/", http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

// TestWebhookYAML: cluster/webhook.yaml is the spec's injector configuration
// table, and its path is the one the handler serves.
func TestWebhookYAML(t *testing.T) {
	var cfg admissionregistrationv1.MutatingWebhookConfiguration
	if err := yaml.UnmarshalStrict(cluster.Webhook, &cfg); err != nil {
		t.Fatalf("parse cluster/webhook.yaml: %v", err)
	}
	if cfg.Kind != "MutatingWebhookConfiguration" || cfg.APIVersion != "admissionregistration.k8s.io/v1" {
		t.Errorf("type = %s %s", cfg.APIVersion, cfg.Kind)
	}
	if cfg.Name != "user-secrets-injector" {
		t.Errorf("name = %q, want user-secrets-injector", cfg.Name)
	}
	if got := cfg.Annotations["cert-manager.io/inject-ca-from"]; got != "us-system/user-secrets-tls" {
		t.Errorf("inject-ca-from = %q, want us-system/user-secrets-tls", got)
	}
	tests := []struct {
		name     string
		selector metav1.LabelSelector
		failure  admissionregistrationv1.FailurePolicyType
	}{
		{
			name: "strict.injector.user-secrets.nebari.dev",
			selector: metav1.LabelSelector{MatchLabels: map[string]string{
				"nebari.dev/user-secrets": "true", "nebari.dev/user-secrets-failure": "strict",
			}},
			failure: admissionregistrationv1.Fail,
		},
		{
			name: "soft.injector.user-secrets.nebari.dev",
			selector: metav1.LabelSelector{
				MatchLabels: map[string]string{"nebari.dev/user-secrets": "true"},
				MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key: "nebari.dev/user-secrets-failure", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"strict"},
				}},
			},
			failure: admissionregistrationv1.Ignore,
		},
	}
	if len(cfg.Webhooks) != len(tests) {
		t.Fatalf("webhooks = %d, want %d", len(cfg.Webhooks), len(tests))
	}
	wantRules := []admissionregistrationv1.RuleWithOperations{{
		Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
		Rule:       admissionregistrationv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
	}}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := cfg.Webhooks[i]
			if w.Name != tt.name {
				t.Fatalf("webhooks[%d].name = %q, want %q", i, w.Name, tt.name)
			}
			checkWebhookEntry(t, w, tt.selector, tt.failure, wantRules)
		})
	}
}

// checkWebhookEntry checks one injector entry against the spec's table.
func checkWebhookEntry(t *testing.T, w admissionregistrationv1.MutatingWebhook, selector metav1.LabelSelector,
	failure admissionregistrationv1.FailurePolicyType, wantRules []admissionregistrationv1.RuleWithOperations) {
	t.Helper()
	if w.ObjectSelector == nil || !reflect.DeepEqual(*w.ObjectSelector, selector) {
		t.Errorf("objectSelector = %+v, want %+v", w.ObjectSelector, selector)
	}
	if w.FailurePolicy == nil || *w.FailurePolicy != failure {
		t.Errorf("failurePolicy = %v, want %s", w.FailurePolicy, failure)
	}
	if w.NamespaceSelector != nil {
		t.Errorf("namespaceSelector = %+v, want none", w.NamespaceSelector)
	}
	if !reflect.DeepEqual(w.Rules, wantRules) {
		t.Errorf("rules = %+v, want pods CREATE in group \"\" only", w.Rules)
	}
	if w.SideEffects == nil || *w.SideEffects != admissionregistrationv1.SideEffectClassNone {
		t.Errorf("sideEffects = %v, want None", w.SideEffects)
	}
	if !reflect.DeepEqual(w.AdmissionReviewVersions, []string{"v1"}) {
		t.Errorf("admissionReviewVersions = %v, want [v1]", w.AdmissionReviewVersions)
	}
	if w.ReinvocationPolicy == nil || *w.ReinvocationPolicy != admissionregistrationv1.IfNeededReinvocationPolicy {
		t.Errorf("reinvocationPolicy = %v, want IfNeeded", w.ReinvocationPolicy)
	}
	if w.TimeoutSeconds == nil || *w.TimeoutSeconds != 5 {
		t.Errorf("timeoutSeconds = %v, want 5", w.TimeoutSeconds)
	}
	s := w.ClientConfig.Service
	if s == nil || s.Name != "user-secrets" || s.Namespace != "us-system" || s.Port == nil || *s.Port != 9443 ||
		s.Path == nil || *s.Path != webhookPath {
		t.Errorf("clientConfig.service = %+v, want user-secrets.us-system:9443%s", s, webhookPath)
	}
	if w.ClientConfig.URL != nil || len(w.ClientConfig.CABundle) != 0 {
		t.Errorf("clientConfig = %+v, want the service only, caBundle left to cert-manager", w.ClientConfig)
	}
}

// apiServerDefaults applies to p what the v1.35 API server does to a pod
// between webhook invocations (pkg/apis/core/v1/defaults.go for the fields
// the injector sets, and the ServiceAccount plugin's kube-api-access volume
// mounted into every container of a pod that automounts its token).
func apiServerDefaults(p *corev1.Pod) {
	defContainer := func(c *corev1.Container) {
		if c.ImagePullPolicy == "" {
			c.ImagePullPolicy = corev1.PullIfNotPresent
		}
		if c.TerminationMessagePath == "" {
			c.TerminationMessagePath = corev1.TerminationMessagePathDefault
		}
		if c.TerminationMessagePolicy == "" {
			c.TerminationMessagePolicy = corev1.TerminationMessageReadFile
		}
	}
	for i := range p.Spec.InitContainers {
		defContainer(&p.Spec.InitContainers[i])
	}
	for i := range p.Spec.Containers {
		defContainer(&p.Spec.Containers[i])
	}
	mode := int32(0o644)
	for i := range p.Spec.Volumes {
		v := &p.Spec.Volumes[i]
		if v.Projected != nil && v.Projected.DefaultMode == nil {
			v.Projected.DefaultMode = &mode
		}
		if v.ConfigMap != nil && v.ConfigMap.DefaultMode == nil {
			v.ConfigMap.DefaultMode = &mode
		}
	}
	if p.Spec.AutomountServiceAccountToken != nil && !*p.Spec.AutomountServiceAccountToken {
		return
	}
	const sa = "kube-api-access-x7k2p"
	secs := int64(3607)
	p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: sa, VolumeSource: corev1.VolumeSource{
		Projected: &corev1.ProjectedVolumeSource{DefaultMode: &mode, Sources: []corev1.VolumeProjection{
			{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{ExpirationSeconds: &secs, Path: "token"}},
		}},
	}})
	m := corev1.VolumeMount{Name: sa, MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true}
	for i := range p.Spec.InitContainers {
		p.Spec.InitContainers[i].VolumeMounts = append(p.Spec.InitContainers[i].VolumeMounts, m)
	}
	for i := range p.Spec.Containers {
		p.Spec.Containers[i].VolumeMounts = append(p.Spec.Containers[i].VolumeMounts, m)
	}
}

// TestWebhookBodyLimit: a review above 3 MiB gets 503, so the API server
// applies the entry's failurePolicy; one below is handled.
func TestWebhookBodyLimit(t *testing.T) {
	tests := []struct {
		name      string
		pad       int
		wantPatch bool
	}{
		{name: "2 MiB pod is patched", pad: 2 << 20, wantPatch: true},
		{name: "4 MiB pod gets 503", pad: 4 << 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := webhookPod(true)
			p.Annotations["example.com/pad"] = strings.Repeat("x", tt.pad)
			var logs bytes.Buffer
			h := NewWebhookHandler(inject.NewInjector(injectCfg), slog.New(slog.NewJSONHandler(&logs, nil)))
			rec := postReview(h, webhookPath, reviewBody(t, mustJSON(t, p)))
			if tt.wantPatch {
				if resp := decodeReview(t, rec); resp.PatchType == nil || len(resp.Warnings) != 0 {
					t.Fatalf("patch type %v, warnings %q; want a patch and no warning", resp.PatchType, resp.Warnings)
				}
				return
			}
			checkOverloaded(t, rec, &logs, "too_large")
		})
	}
}

// checkOverloaded: a 503 that is not an admission response, and a log line
// with the stage and no pod contents.
func checkOverloaded(t *testing.T, rec *httptest.ResponseRecorder, logs *bytes.Buffer, stage string) {
	t.Helper()
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body %.200s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "AdmissionReview") || strings.Contains(rec.Body.String(), "allowed") {
		t.Errorf("503 body %s carries an admission response", rec.Body)
	}
	if !strings.Contains(logs.String(), `"stage":"`+stage+`"`) || strings.Contains(logs.String(), podMarker) {
		t.Errorf("want a %s log line without pod contents, got %.300s", stage, logs.String())
	}
}

// blockingMutator holds every Mutate call until release is closed.
type blockingMutator struct {
	inner   PodMutator
	entered chan struct{}
	release chan struct{}
}

func (b *blockingMutator) Mutate(p *corev1.Pod) (*corev1.Pod, error) {
	b.entered <- struct{}{}
	<-b.release
	return b.inner.Mutate(p)
}

// TestWebhookOverload: senders that stall their body hold no mutation slot;
// with every slot held by a mutation in progress, a review waits until its
// deadline and then gets 503; a slot that frees in time serves it normally.
func TestWebhookOverload(t *testing.T) {
	tests := []struct {
		name string
		// hold takes the slots before the review under test; it returns a
		// function that frees them.
		hold     func(t *testing.T, h http.Handler, srv string, b *blockingMutator) func()
		timeout  string
		want503  bool
		freeLate bool // free the slots only after the review under test returns
	}{
		{name: "4 stalled senders do not block a fifth review", timeout: "2s", hold: holdStalled},
		{name: "all slots mutating until the deadline gives 503", timeout: "200ms", hold: holdMutating, want503: true, freeLate: true},
		{name: "a slot that frees before the deadline serves the review", timeout: "5s", hold: holdMutating},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &blockingMutator{inner: inject.NewInjector(injectCfg), entered: make(chan struct{}, maxInFlight+1),
				release: make(chan struct{})}
			var logs bytes.Buffer
			h := newWebhookHandler(b, slog.New(slog.NewJSONHandler(&logs, nil)), maxReviewBytes, maxInFlight)
			srv := httptest.NewServer(h)
			defer srv.Close()
			free := tt.hold(t, h, srv.URL, b)
			if !tt.freeLate {
				time.AfterFunc(100*time.Millisecond, func() { close(b.release) })
			}
			start := time.Now()
			rec := postReview(h, webhookPath+"?timeout="+tt.timeout, reviewBody(t, mustJSON(t, webhookPod(true))))
			if tt.freeLate {
				close(b.release)
			}
			free()
			if !tt.want503 {
				if resp := decodeReview(t, rec); resp.PatchType == nil || len(resp.Warnings) != 0 {
					t.Fatalf("warnings %q, patch type %v; want a normal patch", resp.Warnings, resp.PatchType)
				}
				return
			}
			if time.Since(start) > 2*time.Second {
				t.Errorf("waited %s, want about the 200ms deadline", time.Since(start))
			}
			checkOverloaded(t, rec, &logs, "busy")
		})
	}
}

// holdMutating fills every slot with a review blocked inside Mutate.
func holdMutating(t *testing.T, h http.Handler, _ string, b *blockingMutator) func() {
	t.Helper()
	body := reviewBody(t, mustJSON(t, webhookPod(true)))
	done := make(chan *httptest.ResponseRecorder, maxInFlight)
	for range maxInFlight {
		go func() { done <- postReview(h, webhookPath, body) }()
	}
	for range maxInFlight {
		<-b.entered
	}
	return func() {
		for range maxInFlight {
			if r := decodeReview(t, <-done); r.PatchType == nil {
				t.Errorf("a review holding a slot got no patch")
			}
		}
	}
}

// holdStalled opens maxInFlight connections to srv that send a review's
// headers and then never send its body.
func holdStalled(t *testing.T, _ http.Handler, srv string, _ *blockingMutator) func() {
	t.Helper()
	return stallSenders(t, srv, maxInFlight)
}

// stallSenders opens n connections to srv that send a review's headers and
// one body byte and then stall; the returned function closes them.
func stallSenders(t *testing.T, srv string, n int) func() {
	t.Helper()
	conns := make([]net.Conn, 0, n)
	for range n {
		c, err := net.Dial("tcp", strings.TrimPrefix(srv, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{", webhookPath)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	// Let the server read the headers and enter the handler.
	time.Sleep(200 * time.Millisecond)
	return func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}
}

// syncBuffer is a bytes.Buffer safe for a server goroutine to write while
// the test reads it.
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

// TestWebhookSlowBody: a sender that stalls its body is cut off by the body
// read deadline, well before the server's 30 s read timeout.
func TestWebhookSlowBody(t *testing.T) {
	tests := []struct {
		name    string
		maxWait time.Duration
	}{
		{name: "stalled body is dropped after the read deadline", maxWait: bodyReadTimeout + 2*time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs syncBuffer
			srv := httptest.NewServer(NewWebhookHandler(inject.NewInjector(injectCfg), slog.New(slog.NewJSONHandler(&logs, nil))))
			defer srv.Close()
			stop := holdStalled(t, nil, srv.URL, nil)
			defer stop()
			deadline := time.Now().Add(tt.maxWait)
			for !strings.Contains(logs.String(), `"stage":"read"`) {
				if time.Now().After(deadline) {
					t.Fatalf("no read-stage log line within %s: %s", tt.maxWait, logs.String())
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}

// TestWebhookReaderLimit: with every request place held by a stalled
// sender, a review gets 503 at once; once the stalled reads time out, a
// review is served normally.
func TestWebhookReaderLimit(t *testing.T) {
	tests := []struct {
		name       string
		afterStall bool // send the review after the stalled reads time out
		want503    bool
	}{
		{name: "17th review while 16 bodies stall gets 503 at once", want503: true},
		{name: "review after the stalled reads time out is patched", afterStall: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs syncBuffer
			srv := httptest.NewServer(NewWebhookHandler(inject.NewInjector(injectCfg), slog.New(slog.NewJSONHandler(&logs, nil))))
			defer srv.Close()
			stop := stallSenders(t, srv.URL, maxRequests)
			defer stop()
			if tt.afterStall {
				deadline := time.Now().Add(bodyReadTimeout + 3*time.Second)
				for strings.Count(logs.String(), `"stage":"read"`) < maxRequests {
					if time.Now().After(deadline) {
						t.Fatalf("stalled reads did not time out: %s", logs.String())
					}
					time.Sleep(100 * time.Millisecond)
				}
			}
			body := reviewBody(t, mustJSON(t, webhookPod(true)))
			start := time.Now()
			resp, err := http.Post(srv.URL+webhookPath+"?timeout=5s", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if !tt.want503 {
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				var out admissionv1.AdmissionReview
				if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Response == nil ||
					!out.Response.Allowed || out.Response.PatchType == nil {
					t.Fatalf("response %+v (%v), want an allowed patch", out.Response, err)
				}
				return
			}
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", resp.StatusCode)
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("503 after %s, want at once", d)
			}
			if !strings.Contains(logs.String(), `"stage":"requests_full"`) {
				t.Errorf("no requests_full log line: %s", logs.String())
			}
		})
	}
}

// TestWebhookRequestLimit: complete reviews hold their request place until
// they are answered, so of 20 concurrent reviews asking for a 30 s timeout
// at most 16 are admitted and the rest get 503 at once; the admitted ones
// that find no mutation slot get 503 after at most about 5 s.
func TestWebhookRequestLimit(t *testing.T) {
	tests := []struct {
		name     string
		reviews  int
		timeout  string
		wantFast int // 503 answered at once: reviews beyond maxRequests
	}{
		{name: "20 reviews asking for 30s", reviews: 20, timeout: "30s", wantFast: 20 - maxRequests},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &blockingMutator{inner: inject.NewInjector(injectCfg), entered: make(chan struct{}, tt.reviews),
				release: make(chan struct{})}
			var logs syncBuffer
			h := NewWebhookHandler(b, slog.New(slog.NewJSONHandler(&logs, nil)))
			body := reviewBody(t, mustJSON(t, webhookPod(true)))
			type result struct {
				rec  *httptest.ResponseRecorder
				took time.Duration
			}
			results := make(chan result, tt.reviews)
			start := time.Now()
			for range tt.reviews {
				go func() {
					rec := postReview(h, webhookPath+"?timeout="+tt.timeout, body)
					results <- result{rec, time.Since(start)}
				}()
			}
			// Every review but those mutating answers on its own.
			fast, busy := 0, 0
			for range tt.reviews - maxInFlight {
				r := <-results
				if r.rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("status = %d while every slot is held, want 503", r.rec.Code)
				}
				switch {
				case r.took < time.Second:
					fast++
				case r.took <= maxReviewDeadline+time.Second:
					busy++
				default:
					t.Errorf("a review waited %s, want at most about %s", r.took, maxReviewDeadline)
				}
			}
			if fast < tt.wantFast {
				t.Errorf("%d reviews answered 503 at once, want at least %d (at most %d admitted)", fast, tt.wantFast, maxRequests)
			}
			if fast+busy != tt.reviews-maxInFlight {
				t.Errorf("fast %d + busy %d, want %d", fast, busy, tt.reviews-maxInFlight)
			}
			if got := len(b.entered); got != maxInFlight {
				t.Errorf("%d mutations started, want %d", got, maxInFlight)
			}
			close(b.release)
			for range maxInFlight {
				if r := <-results; r.rec.Code != http.StatusOK {
					t.Errorf("a mutating review got %d, want 200", r.rec.Code)
				}
			}
		})
	}
}

// TestWebhookShapeBound: a pod beyond the shape bounds, or with more JSON
// elements than the pre-scan allows, gets 503 so the entry's failurePolicy
// applies; a pod at the bounds is patched.
func TestWebhookShapeBound(t *testing.T) {
	containers := func(n int) func(p *corev1.Pod) {
		return func(p *corev1.Pod) {
			for i := len(p.Spec.Containers); i < n; i++ {
				p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: fmt.Sprintf("c%d", i), Image: "busybox"})
			}
		}
	}
	volumes := func(n int) func(p *corev1.Pod) {
		return func(p *corev1.Pod) {
			for i := range n {
				p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: fmt.Sprintf("v%d", i),
					VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
			}
		}
	}
	env := func(n int) func(p *corev1.Pod) {
		return func(p *corev1.Pod) {
			// The pod already has one arg.
			for i := range n - 1 {
				p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, corev1.EnvVar{Name: fmt.Sprintf("E%d", i)})
			}
		}
	}
	annotations := func(n int) func(p *corev1.Pod) {
		return func(p *corev1.Pod) {
			for i := range n {
				p.Annotations[fmt.Sprintf("k%d", i)] = ""
			}
		}
	}
	tests := []struct {
		name    string
		shape   func(p *corev1.Pod)
		want503 bool
	}{
		// The bounds include the injector's init container, 4 volumes and
		// 21 items (TestWebhookShapeBoundReinvocation).
		{name: "63 containers", shape: containers(maxPodContainers - 1)},
		{name: "64 containers", shape: containers(maxPodContainers), want503: true},
		{name: "65 containers", shape: containers(maxPodContainers + 1), want503: true},
		{name: "252 volumes", shape: volumes(maxPodVolumes - 4)},
		{name: "253 volumes", shape: volumes(maxPodVolumes - 3), want503: true},
		{name: "257 volumes", shape: volumes(maxPodVolumes + 1), want503: true},
		{name: "4075 items", shape: env(maxPodItems - 21)},
		{name: "4076 items", shape: env(maxPodItems - 20), want503: true},
		{name: "4097 items", shape: env(maxPodItems + 1), want503: true},
		{name: "more JSON elements than the pre-scan allows", shape: annotations(maxPodJSONValues), want503: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := webhookPod(true)
			tt.shape(p)
			var logs bytes.Buffer
			h := NewWebhookHandler(inject.NewInjector(injectCfg), slog.New(slog.NewJSONHandler(&logs, nil)))
			rec := postReview(h, webhookPath, reviewBody(t, mustJSON(t, p)))
			if tt.want503 {
				checkOverloaded(t, rec, &logs, "shape")
				return
			}
			if resp := decodeReview(t, rec); resp.PatchType == nil || len(resp.Warnings) != 0 {
				t.Fatalf("patch type %v, warnings %q; want a patch", resp.PatchType, resp.Warnings)
			}
		})
	}
}

// withInitSAMount re-encodes raw with the ServiceAccount plugin's token mount
// on the injector's init container, as the API server adds it before it
// reinvokes the webhook on a pod that automounts its token.
func withInitSAMount(t *testing.T, raw []byte) []byte {
	t.Helper()
	var p corev1.Pod
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	m := corev1.VolumeMount{Name: "kube-api-access-x7k2p", MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true}
	for i := range p.Spec.InitContainers {
		c := &p.Spec.InitContainers[i]
		if c.Name == "user-secrets-init" && !slices.Contains(c.VolumeMounts, m) {
			c.VolumeMounts = append(c.VolumeMounts, m)
		}
	}
	return mustJSON(t, &p)
}

// padReview adds empty annotations to p until its review body holds exactly
// target JSON elements; each annotation adds one.
func padReview(t *testing.T, p *corev1.Pod, target int) {
	t.Helper()
	n := jsonValues(reviewBody(t, mustJSON(t, p)))
	if n > target {
		t.Fatalf("review already holds %d elements, above %d", n, target)
	}
	for i := range target - n {
		p.Annotations[fmt.Sprintf("p%05d", i)] = ""
	}
	if got := jsonValues(reviewBody(t, mustJSON(t, p))); got != target {
		t.Fatalf("padded review holds %d elements, want %d", got, target)
	}
}

// exportEnvWorkloads makes p's first n containers (adding them) workload
// containers named in the containers annotation, with export-env. The added
// containers have no args and no mounts, so each wrapper and mount is a new
// member: the most elements an injection adds per container.
func exportEnvWorkloads(n int) func(t *testing.T, p *corev1.Pod) {
	return func(_ *testing.T, p *corev1.Pod) {
		names := []string{p.Spec.Containers[0].Name}
		for i := 1; i < n; i++ {
			name := fmt.Sprintf("c%d", i)
			p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: name, Image: "busybox"})
			names = append(names, name)
		}
		p.Annotations["nebari.dev/user-secrets-containers"] = strings.Join(names, ",")
		setExportEnv(p)
	}
}

// setExportEnv asks for the export-env wrapper on p.
func setExportEnv(p *corev1.Pod) {
	p.Annotations["nebari.dev/user-secrets-export-env"] = "true"
}

// ephemeralCfg is injectCfg with ephemeral storage set, so the init
// container carries 6 quantities and the injection adds 8.
var ephemeralCfg = func() inject.Config {
	c := injectCfg
	c.EphemeralStorageRequest, c.EphemeralStorageLimit = resource.MustParse("1Gi"), resource.MustParse("2Gi")
	return c
}()

// of lists shape functions.
func of(fs ...func(*testing.T, *corev1.Pod)) []func(*testing.T, *corev1.Pod) { return fs }

// TestWebhookShapeBoundReinvocation: the shape bounds count the pod as it
// will be after injection, so a pod at the largest admitted size is patched
// on the first call and, once the API server has applied the patch and
// mounted its ServiceAccount token into the init container, the reinvocation
// is admitted with no patch; one past that size gets 503 on the first call.
func TestWebhookShapeBoundReinvocation(t *testing.T) {
	containers := func(n int) func(*testing.T, *corev1.Pod) {
		return func(_ *testing.T, p *corev1.Pod) {
			for i := len(p.Spec.Containers); i < n; i++ {
				p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: fmt.Sprintf("c%d", i), Image: "busybox"})
			}
		}
	}
	volumes := func(n int) func(*testing.T, *corev1.Pod) {
		return func(_ *testing.T, p *corev1.Pod) {
			for i := range n {
				p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: fmt.Sprintf("v%d", i),
					VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
			}
		}
	}
	// items brings the pod's items to n with env entries on its first
	// container; the pod holds one arg and its other containers none.
	items := func(n int) func(*testing.T, *corev1.Pod) {
		return func(_ *testing.T, p *corev1.Pod) {
			for i := range n - 1 {
				p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, corev1.EnvVar{Name: fmt.Sprintf("E%d", i)})
			}
		}
	}
	quantities := func(n int) func(*testing.T, *corev1.Pod) {
		return func(_ *testing.T, p *corev1.Pod) {
			lim := corev1.ResourceList{}
			for i := range n {
				lim[corev1.ResourceName(fmt.Sprintf("example.com/r%05d", i))] = resource.MustParse("1")
			}
			p.Spec.Containers[0].Resources.Limits = lim
		}
	}
	elements := func(n int) func(*testing.T, *corev1.Pod) {
		return func(t *testing.T, p *corev1.Pod) { padReview(t, p, n) }
	}
	injected := func(t *testing.T, p *corev1.Pod) {
		out, err := inject.NewInjector(injectCfg).Mutate(p)
		if err != nil {
			t.Fatal(err)
		}
		var withSA corev1.Pod
		if err := json.Unmarshal(withInitSAMount(t, mustJSON(t, out)), &withSA); err != nil {
			t.Fatal(err)
		}
		*p = withSA
	}
	// The injector adds to webhookPod: 1 container, 4 volumes, 20 items (the
	// init container's 4 mounts, command and 13 args, and the workload's 2
	// mounts), 6 quantities (8 with ephemeral storage); the ServiceAccount
	// plugin then mounts its token into the init container (1 item).
	tests := []struct {
		name    string
		cfg     *inject.Config // nil: injectCfg
		shape   []func(*testing.T, *corev1.Pod)
		want503 bool
		noPatch bool // the first call is itself a reinvocation
	}{
		{name: "63 containers, 64 with the init container", shape: of(containers(63))},
		{name: "64 containers", shape: of(containers(64)), want503: true},
		{name: "252 volumes, 256 with the injector's 4", shape: of(volumes(252))},
		{name: "253 volumes", shape: of(volumes(253)), want503: true},
		{name: "4075 items, 4096 with the injector's 20 and the ServiceAccount mount", shape: of(items(4075))},
		{name: "4076 items", shape: of(items(4076)), want503: true},
		// 3 export-env workloads: the init container has 14 args, each
		// workload gets 2 mounts and 2 wrapper args: 4064 + 31 + 1 = 4096.
		{name: "4064 items over 3 export-env workloads", shape: of(exportEnvWorkloads(3), items(4064))},
		{name: "4065 items over 3 export-env workloads", shape: of(exportEnvWorkloads(3), items(4065)), want503: true},
		{name: "4088 quantities, 4094 with the injector's 6", shape: of(quantities(4088))},
		{name: "4089 quantities", shape: of(quantities(4089)), want503: true},
		{name: "4088 quantities with ephemeral storage, 4096 with the injector's 8", cfg: &ephemeralCfg, shape: of(quantities(4088))},
		{name: "4089 quantities with ephemeral storage", cfg: &ephemeralCfg, shape: of(quantities(4089)), want503: true},
		{name: "review at maxPodJSONValues minus the headroom",
			shape: of(elements(maxPodJSONValues - injectElementHeadroom))},
		{name: "one element over maxPodJSONValues minus the headroom",
			shape: of(elements(maxPodJSONValues - injectElementHeadroom + 1)), want503: true},
		{name: "63 export-env workloads at maxPodJSONValues minus the headroom", cfg: &ephemeralCfg,
			shape: of(exportEnvWorkloads(63), elements(maxPodJSONValues-injectElementHeadroom))},
		{name: "already injected pod at maxPodJSONValues: no patch",
			shape: of(injected, elements(maxPodJSONValues)), noPatch: true},
		{name: "already injected pod over maxPodJSONValues",
			shape: of(injected, elements(maxPodJSONValues+1)), want503: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := injectCfg
			if tt.cfg != nil {
				cfg = *tt.cfg
			}
			p := webhookPod(true)
			for _, s := range tt.shape {
				s(t, p)
			}
			var logs bytes.Buffer
			h := NewWebhookHandler(inject.NewInjector(cfg), slog.New(slog.NewJSONHandler(&logs, nil)))
			raw := mustJSON(t, p)
			body := reviewBody(t, raw)
			rec := postReview(h, webhookPath, body)
			if tt.want503 {
				checkOverloaded(t, rec, &logs, "shape")
				return
			}
			resp := decodeReview(t, rec)
			if len(resp.Warnings) != 0 {
				t.Fatalf("call 1 warnings %q, want none", resp.Warnings)
			}
			if gotPatch := resp.Patch != nil; gotPatch == tt.noPatch {
				t.Fatalf("call 1 patch = %s, want a patch: %v", resp.Patch, !tt.noPatch)
			}
			raw2 := raw
			if resp.Patch != nil {
				raw2 = applyOps(t, raw, resp.Patch)
			}
			body2 := reviewBody(t, withInitSAMount(t, raw2))
			q1, _ := quantityCount(body)
			q2, _ := quantityCount(body2)
			t.Logf("call 1: %d elements, %d quantities; call 2: %d elements, %d quantities",
				jsonValues(body), q1, jsonValues(body2), q2)
			resp2 := decodeReview(t, postReview(h, webhookPath, body2))
			if resp2.Patch != nil || len(resp2.Warnings) != 0 {
				t.Fatalf("call 2 patch %s, warnings %q; want neither", resp2.Patch, resp2.Warnings)
			}
		})
	}
}

// TestInjectionHeadroom: the JSON elements and quantities an injection adds
// to the review, the ServiceAccount plugin's mount on the init container
// included, stay within the headroom the first call reserves, over the
// injector's shapes: one workload, strict with export-env, a wrapped
// command, replaced reserved pieces, and 63 export-env workloads (the most
// an admitted pod can have), with and without ephemeral storage.
func TestInjectionHeadroom(t *testing.T) {
	strictExport := func(_ *testing.T, p *corev1.Pod) {
		p.Labels["nebari.dev/user-secrets-failure"] = "strict"
		setExportEnv(p)
	}
	command := func(_ *testing.T, p *corev1.Pod) {
		p.Spec.Containers[0].Command = []string{"start.sh"}
		setExportEnv(p)
	}
	reserved := func(_ *testing.T, p *corev1.Pod) {
		p.Spec.Volumes = []corev1.Volume{{Name: "user-secrets-files"}, {Name: "user-secrets-token"}}
		p.Spec.InitContainers = []corev1.Container{{Name: "user-secrets-init", Image: "busybox"}}
	}
	tests := []struct {
		name  string
		shape []func(*testing.T, *corev1.Pod)
	}{
		{name: "KubeSpawner pod", shape: of()},
		{name: "strict, export-env", shape: of(strictExport)},
		{name: "export-env wraps the command", shape: of(command)},
		{name: "reserved pieces replaced", shape: of(reserved)},
		{name: "3 export-env workloads", shape: of(exportEnvWorkloads(3))},
		{name: "63 export-env workloads", shape: of(strictExport, exportEnvWorkloads(63))},
	}
	maxElems, maxQty := 0, 0
	for _, cfg := range []struct {
		name string
		cfg  inject.Config
	}{{"default config", injectCfg}, {"ephemeral storage", ephemeralCfg}} {
		inj := inject.NewInjector(cfg.cfg)
		for _, tt := range tests {
			t.Run(cfg.name+"/"+tt.name, func(t *testing.T) {
				p := webhookPod(true)
				for _, s := range tt.shape {
					s(t, p)
				}
				out, err := inj.Mutate(p)
				if err != nil {
					t.Fatal(err)
				}
				ops, err := podPatch(p, out)
				if err != nil {
					t.Fatal(err)
				}
				raw := mustJSON(t, p)
				body := reviewBody(t, raw)
				body2 := reviewBody(t, withInitSAMount(t, applyOps(t, raw, mustJSON(t, ops))))
				q1, _ := quantityCount(body)
				q2, _ := quantityCount(body2)
				elems, qty := jsonValues(body2)-jsonValues(body), q2-q1
				maxElems, maxQty = max(maxElems, elems), max(maxQty, qty)
				t.Logf("adds %d elements (headroom %d), %d quantities (headroom %d)",
					elems, injectElementHeadroom, qty, injectQuantityHeadroom)
				if elems > injectElementHeadroom || qty > injectQuantityHeadroom {
					t.Errorf("injection adds %d elements and %d quantities, beyond the headroom %d and %d",
						elems, qty, injectElementHeadroom, injectQuantityHeadroom)
				}
			})
		}
	}
	t.Logf("worst case: %d elements, %d quantities", maxElems, maxQty)
}

// TestWebhookReviewMemory: one review of a maximum-size pod allocates less
// than the stated bound, whether it is refused or patched. Before the
// path-limited patch, the 225k-entry pod allocated 323 MiB.
func TestWebhookReviewMemory(t *testing.T) {
	const bound = 64 << 20
	tinyEnv := func(n int) *corev1.Pod {
		p := webhookPod(true)
		p.Spec.Containers[0].Env = make([]corev1.EnvVar, n)
		for i := range p.Spec.Containers[0].Env {
			p.Spec.Containers[0].Env[i].Name = "a"
		}
		return p
	}
	tests := []struct {
		name string
		pod  func() *corev1.Pod
		body func(t *testing.T) []byte // the whole review; overrides pod
		want int
		// maxAlloc, when set, is a tighter bound than bound for this row.
		maxAlloc uint64
		// maxTime, when set, bounds the review's wall time.
		maxTime time.Duration
	}{
		{name: "225k tiny env entries (2.8 MiB)", pod: func() *corev1.Pod { return tinyEnv(225000) },
			want: http.StatusServiceUnavailable},
		{name: "31.6k annotations of 80 bytes (2.8 MiB)", pod: func() *corev1.Pod {
			p := webhookPod(true)
			for i := range 31600 {
				p.Annotations[fmt.Sprintf("k%d", i)] = strings.Repeat("v", 80)
			}
			return p
		}, want: http.StatusOK},
		{name: "4075 items of 680 bytes (2.8 MiB)", pod: func() *corev1.Pod {
			p := webhookPod(true)
			// 4096 items with the injector's 21.
			for i := range maxPodItems - 21 - 1 {
				p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env,
					corev1.EnvVar{Name: fmt.Sprintf("E%d", i), Value: strings.Repeat("v", 680)})
			}
			return p
		}, want: http.StatusOK},
		{name: "2 x 2044 extended resources with long names in limits and requests (2.9 MiB)", pod: func() *corev1.Pod {
			p := webhookPod(true)
			lim, req := corev1.ResourceList{}, corev1.ResourceList{}
			for i := range (maxQuantities - injectQuantityHeadroom) / 2 {
				n := corev1.ResourceName(fmt.Sprintf("example.com/%s%05d", strings.Repeat("r", 720), i))
				lim[n], req[n] = resource.MustParse("1"), resource.MustParse("1")
			}
			p.Spec.Containers[0].Resources = corev1.ResourceRequirements{Limits: lim, Requests: req}
			return p
		}, want: http.StatusOK},
		{name: "small pod, 1M empty userInfo groups (2.9 MiB): refused before decoding", body: func(t *testing.T) []byte {
			var r admissionv1.AdmissionReview
			if err := json.Unmarshal(reviewBody(t, mustJSON(t, webhookPod(true))), &r); err != nil {
				t.Fatal(err)
			}
			r.Request.UserInfo.Groups = make([]string, 1_000_000)
			return mustJSON(t, &r)
		}, want: http.StatusServiceUnavailable, maxAlloc: 16 << 20},
		{name: "limits.cpu of 1 and 2.9M digits (2.8 MiB): refused before decoding", pod: func() *corev1.Pod {
			p := webhookPod(true)
			p.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")}
			return p
		}, body: func(t *testing.T) []byte {
			p := webhookPod(true)
			p.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")}
			raw := bytes.Replace(mustJSON(t, p), []byte(`"cpu":"1"`), []byte(`"cpu":"1`+strings.Repeat("3", 2_900_000)+`"`), 1)
			return reviewBody(t, raw)
		}, want: http.StatusServiceUnavailable, maxAlloc: 16 << 20, maxTime: time.Second},
		{name: "2 x 2044 extended resources of 64-byte decimal quantities (0.3 MiB)", pod: func() *corev1.Pod {
			p := webhookPod(true)
			// Canonical form "1777...7500m": exactly maxQuantityBytes bytes, parsed
			// as a big decimal, not on the int64 path.
			q := resource.MustParse("1" + strings.Repeat("7", maxQuantityBytes-5) + ".5")
			lim, req := corev1.ResourceList{}, corev1.ResourceList{}
			for i := range (maxQuantities - injectQuantityHeadroom) / 2 {
				n := corev1.ResourceName(fmt.Sprintf("example.com/r%05d", i))
				lim[n], req[n] = q, q
			}
			p.Spec.Containers[0].Resources = corev1.ResourceRequirements{Limits: lim, Requests: req}
			return p
		}, want: http.StatusOK},
		{name: "4097 quantities: refused before decoding", pod: func() *corev1.Pod {
			p := webhookPod(true)
			lim := corev1.ResourceList{}
			for i := range maxQuantities + 1 {
				lim[corev1.ResourceName(fmt.Sprintf("example.com/r%05d", i))] = resource.MustParse("1")
			}
			p.Spec.Containers[0].Resources.Limits = lim
			return p
		}, want: http.StatusServiceUnavailable, maxAlloc: 4 << 20},
		{name: "cpu limit 1e-49999999: refused before decoding", body: func(t *testing.T) []byte {
			p := webhookPod(true)
			p.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")}
			return reviewBody(t, bytes.Replace(mustJSON(t, p), []byte(`"cpu":"1"`), []byte(`"cpu":"1e-49999999"`), 1))
		}, want: http.StatusServiceUnavailable, maxAlloc: 1 << 20, maxTime: time.Second},
		{name: "4088 quantities of 1e-99 (0.2 MiB)", body: func(t *testing.T) []byte {
			p := webhookPod(true)
			lim, req := corev1.ResourceList{}, corev1.ResourceList{}
			for i := range (maxQuantities - injectQuantityHeadroom) / 2 {
				n := corev1.ResourceName(fmt.Sprintf("example.com/r%05d", i))
				lim[n], req[n] = resource.MustParse("1"), resource.MustParse("1")
			}
			p.Spec.Containers[0].Resources = corev1.ResourceRequirements{Limits: lim, Requests: req}
			return reviewBody(t, bytes.ReplaceAll(mustJSON(t, p), []byte(`":"1"`), []byte(`":"1e-99"`)))
		}, want: http.StatusOK},
	}
	h := NewWebhookHandler(inject.NewInjector(injectCfg), slog.New(slog.DiscardHandler))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			if tt.body != nil {
				body = tt.body(t)
			} else {
				body = reviewBody(t, mustJSON(t, tt.pod()))
			}
			limit := uint64(bound)
			if tt.maxAlloc > 0 {
				limit = tt.maxAlloc
			}
			goruntime.GC()
			var before, after goruntime.MemStats
			goruntime.ReadMemStats(&before)
			start := time.Now()
			rec := postReview(h, webhookPath, body)
			took := time.Since(start)
			goruntime.ReadMemStats(&after)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
			alloc := after.TotalAlloc - before.TotalAlloc
			t.Logf("body %.2f MiB, allocated %.1f MiB", float64(len(body))/(1<<20), float64(alloc)/(1<<20))
			if alloc > limit {
				t.Errorf("one review allocated %.1f MiB, want under %d MiB", float64(alloc)/(1<<20), limit>>20)
			}
			if maxTook := timeLimit(tt.maxTime); tt.maxTime > 0 && took > maxTook {
				t.Errorf("one review took %v, want under %v", took, maxTook)
			}
		})
	}
}

// timeLimit is a wall-time limit d for a plain test binary, and 5 d when the
// race detector or coverage instruments it: both slow the byte-scanning loops
// several fold (a 2.8 MiB refusal takes about 40 ms plain and about 1 s with
// -race -cover, as CI runs it). The regressions these limits catch, such as
// a quadratic quantity parse, take 10 s or more, so they fail either way.
func timeLimit(d time.Duration) time.Duration {
	if raceEnabled || testing.CoverMode() != "" {
		return 5 * d
	}
	return d
}

// fieldsV1 builds managedFields-style field sets for a JSON value: an object's
// members as "f:<name>", a list of named objects as "k:{"name":...}", as the
// API server records them for every field a manager set.
func fieldsV1(v any) map[string]any {
	out := map[string]any{}
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			out["f:"+k] = fieldsV1(e)
		}
	case []any:
		for _, e := range x {
			if m, ok := e.(map[string]any); ok {
				if n, ok := m["name"].(string); ok {
					out[`k:{"name":"`+n+`"}`] = fieldsV1(m)
				}
			}
		}
	}
	return out
}

// notebookPod is shaped like a KubeSpawner notebook pod: about 60 env vars,
// 10 volumes and mounts, resources, tolerations, affinity and a security
// context.
func notebookPod(t *testing.T) *corev1.Pod {
	t.Helper()
	p := webhookPod(true)
	c := &p.Spec.Containers[0]
	for i := range 60 {
		c.Env = append(c.Env, corev1.EnvVar{Name: fmt.Sprintf("JUPYTERHUB_VAR_%02d", i), Value: fmt.Sprintf("value-of-the-variable-%02d", i)})
	}
	for i := range 10 {
		n := fmt.Sprintf("volume-%d", i)
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: n,
			VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: n}}}})
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: n, MountPath: "/etc/" + n})
	}
	c.Ports = []corev1.ContainerPort{{Name: "notebook-port", ContainerPort: 8888, Protocol: corev1.ProtocolTCP}}
	c.Resources = corev1.ResourceRequirements{
		Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2"), corev1.ResourceMemory: resource.MustParse("8Gi")},
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1"), corev1.ResourceMemory: resource.MustParse("4Gi")},
	}
	c.SecurityContext = &corev1.SecurityContext{RunAsUser: new(int64(1000)), AllowPrivilegeEscalation: new(false)}
	p.Spec.SecurityContext = &corev1.PodSecurityContext{FSGroup: new(int64(100))}
	p.Spec.Tolerations = []corev1.Toleration{
		{Key: "hub.jupyter.org/dedicated", Operator: corev1.TolerationOpEqual, Value: "user", Effect: corev1.TaintEffectNoSchedule},
		{Key: "node.kubernetes.io/not-ready", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoExecute},
	}
	p.Spec.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
			MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "nebari.dev/nodegroup", Operator: corev1.NodeSelectorOpIn, Values: []string{"user"}}},
		}}}}}
	for k, v := range map[string]string{"app": "jupyterhub", "chart": "jupyterhub-4.0.0", "heritage": "jupyterhub",
		"hub.jupyter.org/network-access-hub": "true", "hub.jupyter.org/servername": "", "hub.jupyter.org/username": "alice"} {
		p.Labels[k] = v
	}
	var asMap map[string]any
	if err := json.Unmarshal(mustJSON(t, p), &asMap); err != nil {
		t.Fatal(err)
	}
	delete(asMap, "status")
	p.ManagedFields = []metav1.ManagedFieldsEntry{{
		Manager: "kubespawner", Operation: metav1.ManagedFieldsOperationUpdate, APIVersion: "v1",
		FieldsType: "FieldsV1", FieldsV1: &metav1.FieldsV1{Raw: mustJSON(t, fieldsV1(asMap))},
	}}
	return p
}

// TestWebhookRealisticReview: a review of a real-sized notebook pod, with
// managedFields and userInfo, is far below the element bound and is patched.
func TestWebhookRealisticReview(t *testing.T) {
	tests := []struct {
		name   string
		groups int
	}{
		{name: "notebook pod, managedFields, 3 groups", groups: 3},
		{name: "notebook pod, managedFields, 200 groups", groups: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r admissionv1.AdmissionReview
			if err := json.Unmarshal(reviewBody(t, mustJSON(t, notebookPod(t))), &r); err != nil {
				t.Fatal(err)
			}
			r.Request.UserInfo.Username = "system:serviceaccount:jupyterhub:hub"
			for i := range tt.groups {
				r.Request.UserInfo.Groups = append(r.Request.UserInfo.Groups, fmt.Sprintf("group-%d", i))
			}
			body := mustJSON(t, &r)
			n := jsonValues(body)
			t.Logf("review %d bytes, %d JSON elements (bound %d)", len(body), n, maxPodJSONValues)
			if n*8 > maxPodJSONValues {
				t.Errorf("%d JSON elements, want under an eighth of the bound %d", n, maxPodJSONValues)
			}
			h := NewWebhookHandler(inject.NewInjector(injectCfg), slog.New(slog.DiscardHandler))
			if resp := decodeReview(t, postReview(h, webhookPath, body)); resp.PatchType == nil || len(resp.Warnings) != 0 {
				t.Fatalf("patch type %v, warnings %q; want a patch", resp.PatchType, resp.Warnings)
			}
		})
	}
}

// TestWebhookInvalidBody: a body that is not a JSON object gets 400 before
// any decoding, whatever its Content-Type says, so YAML and protobuf reviews
// cannot bypass the JSON checks.
func TestWebhookInvalidBody(t *testing.T) {
	pod := webhookPod(true)
	pod.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")}
	valid := reviewBody(t, mustJSON(t, pod))
	yamlReview := `apiVersion: admission.k8s.io/v1
kind: AdmissionReview
request:
  uid: ` + string(reviewUID) + `
  kind: {group: "", version: v1, kind: Pod}
  resource: {group: "", version: v1, resource: pods}
  namespace: jupyterhub
  operation: CREATE
  object:
    apiVersion: v1
    kind: Pod
    metadata: {name: p, labels: {nebari.dev/user-secrets: "true"}}
    spec:
      containers:
      - name: c
        image: busybox
        resources: {limits: {cpu: "1` + strings.Repeat("3", 2_800_000) + `"}}
`
	tests := []struct {
		name string
		body []byte
		want int // 0: 400 invalid_review
	}{
		{name: "protobuf magic", body: append([]byte("k8s\x00"), bytes.Repeat([]byte{0x0a, 0x00}, 100_000)...)},
		{name: "YAML review with a 2.8M-digit cpu limit", body: []byte(yamlReview)},
		{name: "JSON review with trailing garbage", body: append(valid[:len(valid):len(valid)], "x"...)},
		{name: "truncated JSON review", body: valid[:len(valid)-1]},
		{name: "JSON array", body: []byte(`[` + string(valid) + `]`)},
		{name: "empty", body: []byte{}},
		{name: "only whitespace", body: []byte(" \n\t\r ")},
		{name: "leading whitespace, then a valid JSON review: accepted", body: append([]byte(" \n\t\r "), valid...), want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			h := NewWebhookHandler(inject.NewInjector(injectCfg), slog.New(slog.NewJSONHandler(&logs, nil)))
			goruntime.GC()
			var before, after goruntime.MemStats
			goruntime.ReadMemStats(&before)
			start := time.Now()
			rec := postReview(h, webhookPath, tt.body)
			took := time.Since(start)
			goruntime.ReadMemStats(&after)
			if tt.want != 0 {
				if rec.Code != tt.want || strings.Contains(logs.String(), `"stage":"invalid"`) {
					t.Fatalf("status %d, logs %.300s; want %d and no invalid-stage log line", rec.Code, logs.String(), tt.want)
				}
				// The pod was decoded and patched, not admitted unchanged
				// after a decode failure.
				want := decodeReview(t, postReview(h, webhookPath, valid))
				got := decodeReview(t, rec)
				if want.Patch == nil || !bytes.Equal(got.Patch, want.Patch) || len(got.Warnings) != 0 {
					t.Fatalf("patch %s, warnings %q; want the valid review's patch %s and no warning", got.Patch, got.Warnings, want.Patch)
				}
				return
			}
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_review") {
				t.Fatalf("status %d, body %.200s; want 400 invalid_review", rec.Code, rec.Body)
			}
			if !strings.Contains(logs.String(), `"stage":"invalid"`) {
				t.Errorf("want an invalid-stage log line, got %.300s", logs.String())
			}
			if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 16<<20 || took > timeLimit(time.Second) {
				t.Errorf("allocated %.1f MiB in %v, want under 16 MiB and %v", float64(alloc)/(1<<20), took, timeLimit(time.Second))
			}
		})
	}
}
