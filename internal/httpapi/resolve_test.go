package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/nebari-dev/nebari-user-secrets/internal/crypto"
	"github.com/nebari-dev/nebari-user-secrets/internal/guard"
	"github.com/nebari-dev/nebari-user-secrets/internal/model"
	"github.com/nebari-dev/nebari-user-secrets/internal/podidentity"
)

const (
	podToken = "pod-token-SECRET"
	noStore  = "no-store"
	jsonType = "application/json"
)

// keycloakJWT looks like a Keycloak access token with user-secrets in aud.
const keycloakJWT = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2tleWNsb2FrIiwiYXVkIjpbInVzZXItc2VjcmV0cyJdLCJ0eXAiOiJCZWFyZXIifQ.c2ln"

var (
	vsTime   = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	goodPod  = model.PodIdentity{Namespace: "jupyterhub", Name: "jupyter-alice", UID: "uid-1", ServiceAccount: "user-pod"}
	seenPod  = model.PodIdentity{Namespace: "jupyterhub", Name: "jupyter-alice", ServiceAccount: "user-pod"} // UID unverified
	goodClm  = model.PodClaim{Pod: goodPod, App: "jupyter", Principal: model.Principal{Kind: "user", Sub: "sub-alice"}, Created: vsTime.Add(time.Minute)}
	twoSecrs = []model.ResolvedSecret{{Env: "NEBARI_SECRET_A", Value: []byte("alpha")}, {Env: "NEBARI_SECRET_B", Value: []byte{0, 1, 0xff}}}
)

type fakePodVerifier struct {
	claim model.PodClaim
	err   error
	calls int
}

func (f *fakePodVerifier) Verify(_ context.Context, bearer string) (model.PodClaim, error) {
	f.calls++
	if bearer != podToken {
		return model.PodClaim{}, &podidentity.DenyError{Reason: podidentity.ReasonNotBound, Status: http.StatusUnauthorized}
	}
	return f.claim, f.err
}

type resolveGuard struct {
	mode    model.GuardMode
	allowed bool
	since   time.Time
}

func (g resolveGuard) Allows() (model.GuardMode, bool) { return g.mode, g.allowed }
func (g resolveGuard) Trusts(created time.Time) (model.GuardMode, bool, bool) {
	after := created.Truncate(time.Second).After(g.since.Truncate(time.Second)) // as the guard does
	return g.mode, g.allowed, g.mode == guard.ModeOverridden || after
}

// changingGuard allows at first; during is what it says once the pod was read.
type changingGuard struct {
	resolveGuard
	during resolveGuard
}

func (g changingGuard) Trusts(created time.Time) (model.GuardMode, bool, bool) {
	return g.during.Trusts(created)
}

// The policies stop being enforced while the pod is looked up, so its
// annotations may be forged.
func TestResolveChecksGuardAfterPod(t *testing.T) {
	before := resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime}
	tests := []struct {
		name       string
		during     resolveGuard
		wantStatus int
		wantReason string
	}{
		{"not enforced any more", resolveGuard{mode: guard.ModeEnforced, since: vsTime}, 503, "guard_not_verified"},
		{"enforced again since", resolveGuard{mode: guard.ModeEnforced, allowed: true, since: goodClm.Created}, 403, "pod_predates_guard"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, aud := &fakeResolver{secrets: twoSecrs}, &recAudit{}
			h := NewResolveHandler(&fakePodVerifier{claim: goodClm}, res, changingGuard{before, tc.during}, aud, slog.New(slog.DiscardHandler))
			r := httptest.NewRequest(http.MethodPost, "/api/v1/resolve", nil)
			r.Header.Set("Authorization", "Bearer "+podToken)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.wantStatus || !strings.Contains(w.Body.String(), tc.wantReason) {
				t.Errorf("answer %d %s, want %d %s", w.Code, w.Body, tc.wantStatus, tc.wantReason)
			}
			if res.calls != 0 || len(res.recorded) != 0 {
				t.Errorf("resolved %d times, recorded %v", res.calls, res.recorded)
			}
			if len(aud.denied) != 1 || aud.denied[0] != (deniedEvent{goodClm.Pod, tc.wantReason}) {
				t.Errorf("audit = %+v", aud.denied)
			}
		})
	}
}

type deliveryCall struct {
	sub, app string
	count    int
	reason   string
}

type fakeResolver struct {
	secrets   []model.ResolvedSecret
	err       error
	recordErr error
	gotMode   model.GuardMode
	calls     int
	recorded  []deliveryCall
	onResolve func()
	onRecord  func(ctx context.Context)
}

func (f *fakeResolver) Resolve(_ context.Context, _ model.PodClaim, g model.GuardMode) ([]model.ResolvedSecret, error) {
	f.calls++
	f.gotMode = g
	if f.onResolve != nil {
		f.onResolve()
	}
	return f.secrets, f.err
}

func (f *fakeResolver) RecordDelivery(ctx context.Context, c model.PodClaim, count int, reason string) error {
	f.recorded = append(f.recorded, deliveryCall{c.Principal.Sub, string(c.App), count, reason})
	if f.onRecord != nil {
		f.onRecord(ctx)
	}
	return f.recordErr
}

type deniedEvent struct {
	pod    model.PodIdentity
	reason string
}

type recAudit struct {
	mu     sync.Mutex
	denied []deniedEvent
}

func (a *recAudit) SecretRead(context.Context, string, string, string, model.PodClaim, model.GuardMode) {
}
func (a *recAudit) ResolveDenied(_ context.Context, p model.PodIdentity, reason string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.denied = append(a.denied, deniedEvent{p, reason})
}
func (a *recAudit) SecretWrite(context.Context, string, string, string, string) {}
func (a *recAudit) GuardChanged(context.Context, string, string, string)        {}
func (a *recAudit) KeyEvent(context.Context, string, string, string, string)    {}

// rejectingReviewer behaves like a TokenReview that does not recognise the
// token: a Keycloak JWT is not a ServiceAccount token.
type rejectingReviewer struct{}

func (rejectingReviewer) Review(context.Context, string, []string) (authenticationv1.TokenReviewStatus, error) {
	return authenticationv1.TokenReviewStatus{Authenticated: false, Error: "invalid bearer token"}, nil
}

// slowReviewer is a TokenReview that answers only when ctx ends, like an API
// server behind a saturated client rate limiter.
type slowReviewer struct{}

func (slowReviewer) Review(ctx context.Context, _ string, _ []string) (authenticationv1.TokenReviewStatus, error) {
	<-ctx.Done()
	return authenticationv1.TokenReviewStatus{}, ctx.Err()
}

type noPods struct{}

func (noPods) GetPod(context.Context, string, string) (*corev1.Pod, error) {
	return nil, errors.New("must not be called")
}

type allowAll struct{}

func (allowAll) WorkloadAllowed(model.AppID, string, string) bool { return true }

func denyErr(reason string, status int) error {
	return &podidentity.DenyError{Reason: reason, Status: status}
}

func TestResolveHandler(t *testing.T) {
	enforced := resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime}
	old := goodClm
	old.Created = vsTime.Add(-time.Hour)
	sameSecond := goodClm
	sameSecond.Created = vsTime.Add(500 * time.Millisecond)
	nextSecond := goodClm
	nextSecond.Created = vsTime.Add(time.Second)
	unregistered := goodClm
	unregistered.Pod.ServiceAccount = "default"
	unregisteredOld := unregistered
	unregisteredOld.Created = vsTime.Add(-time.Hour)

	tests := []struct {
		name        string
		method      string
		authz       []string
		guard       resolveGuard
		claim       model.PodClaim
		verifyErr   error
		realVerify  bool
		slowVerify  bool // real verifier whose TokenReview never answers
		secrets     []model.ResolvedSecret
		resolveErr  error
		recordErr   error
		wantStatus  int
		wantErr     string
		wantDenied  []deniedEvent
		wantRecord  []deliveryCall
		wantSecrets []model.ResolvedSecret
		wantMode    model.GuardMode
		wantVerify  bool
		wantWarn    bool
	}{
		{name: "success", guard: enforced, claim: goodClm, secrets: twoSecrs,
			wantStatus: 200, wantSecrets: twoSecrs, wantMode: guard.ModeEnforced, wantVerify: true,
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 2, ""}}},
		{name: "none enabled gives an empty array", guard: enforced, claim: goodClm, secrets: []model.ResolvedSecret{},
			wantStatus: 200, wantSecrets: []model.ResolvedSecret{}, wantMode: guard.ModeEnforced, wantVerify: true,
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 0, ""}}},
		{name: "nil from resolver still an array", guard: enforced, claim: goodClm, secrets: nil,
			wantStatus: 200, wantSecrets: []model.ResolvedSecret{}, wantMode: guard.ModeEnforced, wantVerify: true,
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 0, ""}}},
		{name: "wrong method", method: http.MethodGet, guard: enforced, claim: goodClm, wantStatus: 405, wantErr: "method_not_allowed"},
		{name: "guard not verified", guard: resolveGuard{mode: guard.ModeEnforced},
			claim: goodClm, wantStatus: 503, wantErr: "guard_not_verified",
			wantDenied: []deniedEvent{{model.PodIdentity{}, "guard_not_verified"}}},
		{name: "no authorization", authz: []string{}, guard: enforced, claim: goodClm, wantStatus: 401, wantErr: "not_pod_bound",
			wantDenied: []deniedEvent{{model.PodIdentity{}, "not_pod_bound"}}},
		{name: "two bearer headers", authz: []string{"Bearer " + podToken, "Bearer " + podToken}, guard: enforced, claim: goodClm,
			wantStatus: 401, wantErr: "not_pod_bound", wantDenied: []deniedEvent{{model.PodIdentity{}, "not_pod_bound"}}},
		{name: "two tokens in one header", authz: []string{"Bearer " + podToken + " " + podToken}, guard: enforced, claim: goodClm,
			wantStatus: 401, wantErr: "not_pod_bound", wantDenied: []deniedEvent{{model.PodIdentity{}, "not_pod_bound"}}},
		{name: "basic scheme", authz: []string{"Basic " + podToken}, guard: enforced, claim: goodClm,
			wantStatus: 401, wantErr: "not_pod_bound", wantDenied: []deniedEvent{{model.PodIdentity{}, "not_pod_bound"}}},
		{name: "scheme case-insensitive", authz: []string{"bEaReR " + podToken}, guard: enforced, claim: goodClm, secrets: twoSecrs,
			wantStatus: 200, wantSecrets: twoSecrs, wantMode: guard.ModeEnforced, wantVerify: true,
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 2, ""}}},
		{name: "keycloak jwt rejected by token review (journey 8c)", authz: []string{"Bearer " + keycloakJWT}, realVerify: true,
			guard: enforced, wantStatus: 401, wantErr: "not_pod_bound", wantVerify: true,
			wantDenied: []deniedEvent{{model.PodIdentity{}, "not_pod_bound"}}},
		{name: "uid mismatch audits the token's pod and records no status (journey 17)", guard: enforced,
			claim: model.PodClaim{Pod: seenPod}, verifyErr: denyErr("uid_mismatch", 403),
			wantStatus: 403, wantErr: "uid_mismatch", wantVerify: true, wantDenied: []deniedEvent{{seenPod, "uid_mismatch"}}},
		{name: "pod missing audits the token's pod and records no status", guard: enforced,
			claim: model.PodClaim{Pod: seenPod}, verifyErr: denyErr("pod_missing", 403),
			wantStatus: 403, wantErr: "pod_missing", wantVerify: true, wantDenied: []deniedEvent{{seenPod, "pod_missing"}}},
		{name: "not annotated audits the pod and records no status", guard: enforced,
			claim: model.PodClaim{Pod: goodPod}, verifyErr: denyErr("not_annotated", 403),
			wantStatus: 403, wantErr: "not_annotated", wantVerify: true, wantDenied: []deniedEvent{{goodPod, "not_annotated"}}},
		{name: "not registered and newer than the guard records a failure", guard: enforced, claim: unregistered,
			verifyErr: denyErr("not_registered", 403), wantStatus: 403, wantErr: "not_registered", wantVerify: true,
			wantDenied: []deniedEvent{{unregistered.Pod, "not_registered"}},
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 0, "not_registered"}}},
		{name: "not registered and predating the guard answers predates and records nothing", guard: enforced,
			claim: unregisteredOld, verifyErr: denyErr("not_registered", 403), wantStatus: 403, wantErr: "pod_predates_guard",
			wantVerify: true, wantDenied: []deniedEvent{{unregisteredOld.Pod, "pod_predates_guard"}}},
		{name: "not registered in override mode skips predates and records", guard: resolveGuard{mode: guard.ModeOverridden, allowed: true},
			claim: unregisteredOld, verifyErr: denyErr("not_registered", 403), wantStatus: 403, wantErr: "not_registered",
			wantVerify: true, wantDenied: []deniedEvent{{unregisteredOld.Pod, "not_registered"}},
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 0, "not_registered"}}},
		{name: "kubernetes unavailable at verify", guard: enforced, verifyErr: denyErr("kubernetes_unavailable", 503),
			wantStatus: 503, wantErr: "kubernetes_unavailable", wantVerify: true,
			wantDenied: []deniedEvent{{model.PodIdentity{}, "kubernetes_unavailable"}}},
		{name: "slow verifier times out as kubernetes unavailable", guard: enforced, slowVerify: true,
			wantStatus: 503, wantErr: "kubernetes_unavailable", wantVerify: true,
			wantDenied: []deniedEvent{{model.PodIdentity{}, "kubernetes_unavailable"}}},
		{name: "unexpected verify error", guard: enforced, verifyErr: errors.New("boom"),
			wantStatus: 503, wantErr: "kubernetes_unavailable", wantVerify: true,
			wantDenied: []deniedEvent{{model.PodIdentity{}, "kubernetes_unavailable"}}},
		{name: "pod predates guard records nothing", guard: enforced, claim: old, wantStatus: 403, wantErr: "pod_predates_guard",
			wantVerify: true, wantDenied: []deniedEvent{{goodPod, "pod_predates_guard"}}},
		{name: "created in the same second as verifiedSince is refused", guard: enforced, claim: sameSecond,
			wantStatus: 403, wantErr: "pod_predates_guard", wantVerify: true,
			wantDenied: []deniedEvent{{goodPod, "pod_predates_guard"}}},
		{name: "created the next second resolves", guard: enforced, claim: nextSecond, secrets: twoSecrs,
			wantStatus: 200, wantSecrets: twoSecrs, wantMode: guard.ModeEnforced, wantVerify: true,
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 2, ""}}},
		{name: "overridden skips predates and passes the mode", guard: resolveGuard{mode: guard.ModeOverridden, allowed: true},
			claim: old, secrets: twoSecrs, wantStatus: 200, wantSecrets: twoSecrs, wantMode: guard.ModeOverridden, wantVerify: true,
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 2, ""}}},
		{name: "kek unavailable", guard: enforced, claim: goodClm, resolveErr: crypto.ErrKEKUnavailable,
			wantStatus: 503, wantErr: "kek_unavailable", wantMode: guard.ModeEnforced, wantVerify: true,
			wantDenied: []deniedEvent{{goodPod, "kek_unavailable"}},
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 0, "kek_unavailable"}}},
		{name: "decrypt failed", guard: enforced, claim: goodClm, resolveErr: crypto.ErrDecrypt,
			wantStatus: 500, wantErr: "decrypt_failed", wantMode: guard.ModeEnforced, wantVerify: true,
			wantDenied: []deniedEvent{{goodPod, "decrypt_failed"}},
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 0, "decrypt_failed"}}},
		{name: "store error", guard: enforced, claim: goodClm, resolveErr: errors.New("api down"),
			wantStatus: 503, wantErr: "kubernetes_unavailable", wantMode: guard.ModeEnforced, wantVerify: true,
			wantDenied: []deniedEvent{{goodPod, "kubernetes_unavailable"}}},
		{name: "status write failure is logged and does not change the response", guard: enforced, claim: goodClm,
			secrets: twoSecrs, recordErr: errors.New("status write failed"),
			wantStatus: 200, wantSecrets: twoSecrs, wantMode: guard.ModeEnforced, wantVerify: true, wantWarn: true,
			wantRecord: []deliveryCall{{"sub-alice", "jupyter", 2, ""}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fv := &fakePodVerifier{claim: tt.claim, err: tt.verifyErr}
			var v PodClaimVerifier = fv
			if tt.realVerify {
				v = podidentity.NewPodVerifier(rejectingReviewer{}, noPods{}, allowAll{})
			}
			timeout := resolveTimeout
			if tt.slowVerify {
				v = podidentity.NewPodVerifier(slowReviewer{}, noPods{}, allowAll{})
				timeout = 50 * time.Millisecond
			}
			res := &fakeResolver{secrets: tt.secrets, err: tt.resolveErr, recordErr: tt.recordErr}
			aud := &recAudit{}
			var logs bytes.Buffer
			h := newResolveHandler(v, res, tt.guard, aud, slog.New(slog.NewJSONHandler(&logs, nil)), timeout)

			method := tt.method
			if method == "" {
				method = http.MethodPost
			}
			req := httptest.NewRequest(method, "/api/v1/resolve", nil)
			authz := tt.authz
			if authz == nil {
				authz = []string{"Bearer " + podToken}
			}
			for _, a := range authz {
				req.Header.Add("Authorization", a)
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)

			if rr.Code != tt.wantStatus {
				t.Fatalf("status %d, want %d; body %s", rr.Code, tt.wantStatus, rr.Body)
			}
			checkResolveHeaders(t, rr)
			checkResolveBody(t, rr, tt.wantErr, tt.wantSecrets)
			if tt.wantVerify != (fv.calls > 0 || tt.realVerify || tt.slowVerify) {
				t.Errorf("verify calls %d, want called %v", fv.calls, tt.wantVerify)
			}
			if res.gotMode != tt.wantMode {
				t.Errorf("resolver mode %q, want %q", res.gotMode, tt.wantMode)
			}
			if len(aud.denied) != len(tt.wantDenied) {
				t.Fatalf("resolve_denied %+v, want %+v", aud.denied, tt.wantDenied)
			}
			for i := range aud.denied {
				if aud.denied[i] != tt.wantDenied[i] {
					t.Errorf("resolve_denied %+v, want %+v", aud.denied[i], tt.wantDenied[i])
				}
			}
			if len(res.recorded) != len(tt.wantRecord) {
				t.Fatalf("recorded %+v, want %+v", res.recorded, tt.wantRecord)
			}
			for i := range res.recorded {
				if res.recorded[i] != tt.wantRecord[i] {
					t.Errorf("recorded %+v, want %+v", res.recorded[i], tt.wantRecord[i])
				}
			}
			out := logs.String()
			if strings.Contains(out, podToken) || strings.Contains(out, keycloakJWT) || strings.Contains(out, "sub-alice") {
				t.Errorf("log carries a token or raw sub: %s", out)
			}
			for _, s := range twoSecrs {
				if strings.Contains(out, string(s.Value)) {
					t.Errorf("log carries a value: %s", out)
				}
			}
			if got := strings.Count(out, `"level":"WARN"`); (got == 1) != tt.wantWarn || got > 1 {
				t.Errorf("%d warnings, want warn %v: %s", got, tt.wantWarn, out)
			}
			if tt.wantWarn && !strings.Contains(out, `"app":"jupyter"`) {
				t.Errorf("warning lacks the app: %s", out)
			}
		})
	}
}

func checkResolveHeaders(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if cc := rr.Header().Get("Cache-Control"); cc != noStore {
		t.Errorf("Cache-Control %q", cc)
	}
	if ct := rr.Header().Get("Content-Type"); ct != jsonType {
		t.Errorf("Content-Type %q", ct)
	}
	if rr.Code == http.StatusMethodNotAllowed && rr.Header().Get("Allow") != http.MethodPost {
		t.Errorf("Allow %q", rr.Header().Get("Allow"))
	}
}

// checkResolveBody checks an error body carries only the code, and a 200 body exactly the secrets array.
func checkResolveBody(t *testing.T, rr *httptest.ResponseRecorder, wantErr string, wantSecrets []model.ResolvedSecret) {
	t.Helper()
	if wantErr != "" {
		var body map[string]string
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"error": wantErr}
		if !maps.Equal(body, want) {
			t.Fatalf("body %v, want %v", body, want)
		}
		return
	}
	var body struct {
		Secrets []struct {
			Env      string `json:"env"`
			ValueB64 []byte `json:"value_b64"`
		} `json:"secrets"`
	}
	if !strings.Contains(rr.Body.String(), `"secrets":[`) {
		t.Fatalf("body %s has no secrets array", rr.Body)
	}
	dec := json.NewDecoder(bytes.NewReader(rr.Body.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Secrets) != len(wantSecrets) {
		t.Fatalf("got %d secrets, want %d", len(body.Secrets), len(wantSecrets))
	}
	for i, s := range body.Secrets {
		if s.Env != wantSecrets[i].Env || !bytes.Equal(s.ValueB64, wantSecrets[i].Value) {
			t.Errorf("secret %d = %s %q", i, s.Env, s.ValueB64)
		}
	}
}

// TestResolveHandlerRecordsAfterFlush: the status write starts only once the
// response is flushed, on a context the client's disconnect cannot cancel,
// bounded by its own timeout.
func TestResolveHandlerRecordsAfterFlush(t *testing.T) {
	tests := []struct {
		name       string
		secrets    []model.ResolvedSecret
		resolveErr error
		wantStatus int
	}{
		{name: "success", secrets: twoSecrs, wantStatus: 200},
		{name: "decrypt failed", resolveErr: crypto.ErrDecrypt, wantStatus: 500},
		{name: "kek unavailable", resolveErr: crypto.ErrKEKUnavailable, wantStatus: 503},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reqCtx, disconnect := context.WithCancel(context.Background())
			defer disconnect()
			rr := httptest.NewRecorder()
			var (
				recorded, flushed bool
				ctxErr            error
				deadline          time.Time
				hasDeadline       bool
				bodyAtRecord      string
			)
			res := &fakeResolver{secrets: tt.secrets, err: tt.resolveErr,
				onResolve: disconnect, // the client goes away mid-request
				onRecord: func(ctx context.Context) {
					recorded, flushed, bodyAtRecord = true, rr.Flushed, rr.Body.String()
					ctxErr = ctx.Err()
					deadline, hasDeadline = ctx.Deadline()
				}}
			h := NewResolveHandler(&fakePodVerifier{claim: goodClm}, res, resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime},
				&recAudit{}, slog.New(slog.DiscardHandler))
			req := httptest.NewRequest(http.MethodPost, "/api/v1/resolve", nil).WithContext(reqCtx)
			req.Header.Set("Authorization", "Bearer "+podToken)
			start := time.Now()
			h.ServeHTTP(rr, req)

			if rr.Code != tt.wantStatus {
				t.Fatalf("status %d, want %d", rr.Code, tt.wantStatus)
			}
			if !recorded {
				t.Fatal("RecordDelivery not called")
			}
			if !flushed || bodyAtRecord == "" || bodyAtRecord != rr.Body.String() {
				t.Errorf("status written before the response was flushed (flushed=%v, body %q)", flushed, bodyAtRecord)
			}
			if ctxErr != nil {
				t.Errorf("status context canceled by the client: %v", ctxErr)
			}
			if !hasDeadline || deadline.Sub(start) > 5*time.Second+time.Second {
				t.Errorf("status context deadline %v (set %v), want about 5 s", deadline.Sub(start), hasDeadline)
			}
		})
	}
}

// blockingRecorder blocks RecordDelivery until release is closed.
type blockingRecorder struct {
	fakeResolver
	started, done, release chan struct{}
}

func (b *blockingRecorder) RecordDelivery(ctx context.Context, c model.PodClaim, count int, reason string) error {
	close(b.started)
	<-b.release
	defer close(b.done)
	return b.fakeResolver.RecordDelivery(ctx, c, count, reason)
}

// TestResolveBodyEndsBeforeStatusWrite runs a real HTTP/1.1 server: the
// client reads the whole body (to EOF) while the status write is still
// blocked, so the status write never delays the pod.
func TestResolveBodyEndsBeforeStatusWrite(t *testing.T) {
	tests := []struct {
		name       string
		resolveErr error
		wantStatus int
		wantBody   string
	}{
		{name: "success", wantStatus: 200, wantBody: `{"secrets":[{"env":"NEBARI_SECRET_A","value_b64":"YWxwaGE="},{"env":"NEBARI_SECRET_B","value_b64":"AAH/"}]}`},
		{name: "decrypt failed", resolveErr: crypto.ErrDecrypt, wantStatus: 500, wantBody: `{"error":"decrypt_failed"}`},
		{name: "kek unavailable", resolveErr: crypto.ErrKEKUnavailable, wantStatus: 503, wantBody: `{"error":"kek_unavailable"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := &blockingRecorder{fakeResolver: fakeResolver{secrets: twoSecrs, err: tt.resolveErr},
				started: make(chan struct{}), done: make(chan struct{}), release: make(chan struct{})}
			h := NewResolveHandler(&fakePodVerifier{claim: goodClm}, res,
				resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime}, &recAudit{}, slog.New(slog.DiscardHandler))
			srv := httptest.NewServer(h)
			defer srv.Close()
			released := false
			defer func() {
				if !released {
					close(res.release)
				}
			}()

			req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/resolve", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+podToken)
			type result struct {
				status int
				body   string
				err    error
			}
			got := make(chan result, 1)
			go func() {
				resp, err := srv.Client().Do(req)
				if err != nil {
					got <- result{err: err}
					return
				}
				defer func() { _ = resp.Body.Close() }()
				b, err := io.ReadAll(resp.Body)
				got <- result{resp.StatusCode, string(b), err}
			}()

			select {
			case r := <-got:
				if r.err != nil || r.status != tt.wantStatus || strings.TrimSpace(r.body) != tt.wantBody {
					t.Fatalf("got %d %q %v, want %d %q", r.status, r.body, r.err, tt.wantStatus, tt.wantBody)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("body did not end while the status write was blocked")
			}
			select {
			case <-res.started: // it starts right after the flush that ends the body
			case <-time.After(3 * time.Second):
				t.Fatal("status write did not start")
			}
			close(res.release)
			released = true
			select {
			case <-res.done:
			case <-time.After(3 * time.Second):
				t.Fatal("status write did not complete after release")
			}
			if len(res.recorded) != 1 {
				t.Fatalf("recorded %+v", res.recorded)
			}
		})
	}
}

func TestResolveHandlerUnknownPath(t *testing.T) {
	h := NewResolveHandler(&fakePodVerifier{}, &fakeResolver{}, resolveGuard{allowed: true}, &recAudit{}, slog.New(slog.DiscardHandler))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/secrets", nil))
	if rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), `"not_found"`) {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
}

func TestResolveHandlerPanicRecovered(t *testing.T) {
	var logs bytes.Buffer
	h := NewResolveHandler(&fakePodVerifier{claim: goodClm}, &panicResolver{}, resolveGuard{mode: guard.ModeEnforced, allowed: true},
		&recAudit{}, slog.New(slog.NewJSONHandler(&logs, nil)))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/resolve", nil)
	req.Header.Set("Authorization", "Bearer "+podToken)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError || strings.Contains(logs.String(), "panic-value") {
		t.Fatalf("%d %s / %s", rr.Code, rr.Body, logs.String())
	}
}

type panicResolver struct{ fakeResolver }

func (panicResolver) Resolve(context.Context, model.PodClaim, model.GuardMode) ([]model.ResolvedSecret, error) {
	panic("panic-value")
}

// hangUpVerifier is a client going away while its token is checked.
type hangUpVerifier struct {
	hangUp context.CancelFunc
	err    error
}

func (v *hangUpVerifier) Verify(ctx context.Context, _ string) (model.PodClaim, error) {
	v.hangUp()
	v.err = ctx.Err()
	return goodClm, nil
}

// A cancelled wait for the Kubernetes client's rate limit does not give its turn
// back, so hanging up must not cancel one.
func TestHangingUpDoesNotCancelKubernetesCalls(t *testing.T) {
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	v := &hangUpVerifier{hangUp: hangUp}
	h := NewResolveHandler(v, &fakeResolver{}, resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime},
		&recAudit{}, slog.New(slog.DiscardHandler))
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/resolve", nil)
	r.Header.Set("Authorization", "Bearer "+podToken)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if ctx.Err() == nil || v.err != nil {
		t.Fatalf("client context %v, Kubernetes call context %v; want only the first cancelled", ctx.Err(), v.err)
	}
}

// gateResolver blocks every Resolve until release is closed, after telling
// entered, and returns err or one secret. It is safe for concurrent use.
type gateResolver struct {
	entered chan struct{}
	release chan struct{}
	err     error
	panics  bool
	mu      sync.Mutex
	records []deliveryCall
}

func (g *gateResolver) Resolve(context.Context, model.PodClaim, model.GuardMode) ([]model.ResolvedSecret, error) {
	g.entered <- struct{}{}
	<-g.release
	if g.panics {
		panic("resolve panicked")
	}
	if g.err != nil {
		return nil, g.err
	}
	return twoSecrs[:1], nil
}

func (g *gateResolver) RecordDelivery(_ context.Context, c model.PodClaim, count int, reason string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.records = append(g.records, deliveryCall{c.Principal.Sub, string(c.App), count, reason})
	return nil
}

// claimVerifier returns its claim for every token; unlike fakePodVerifier it
// keeps no state, so concurrent requests may share it.
type claimVerifier struct{ claim model.PodClaim }

func (v claimVerifier) Verify(context.Context, string) (model.PodClaim, error) { return v.claim, nil }

func serveResolve(h http.Handler) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/resolve", nil)
	req.Header.Set("Authorization", "Bearer "+podToken)
	h.ServeHTTP(rr, req)
	return rr
}

// TestResolveInFlightCap fills every resolve slot with a resolve blocked in
// the record read, then checks what one more request gets: a 503
// resolve_busy once the slot wait ends, with one resolve_denied line and no
// delivery status; or the slot, if one frees up within the wait.
func TestResolveInFlightCap(t *testing.T) {
	tests := []struct {
		name       string
		slots      int
		wait       time.Duration
		freeOne    bool // release the blocked resolves while the extra request waits
		wantStatus int
		wantErr    string
	}{
		{name: "one slot busy", slots: 1, wait: 50 * time.Millisecond, wantStatus: 503, wantErr: "resolve_busy"},
		{name: "two slots busy", slots: 2, wait: 50 * time.Millisecond, wantStatus: 503, wantErr: "resolve_busy"},
		{name: "slot freed within the wait", slots: 1, wait: 10 * time.Second, freeOne: true, wantStatus: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := &gateResolver{entered: make(chan struct{}, tt.slots+1), release: make(chan struct{})}
			a := &recAudit{}
			h := newResolveHandlerCapped(claimVerifier{goodClm}, res,
				resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime}, a, slog.New(slog.DiscardHandler),
				resolveTimeout, tt.slots, tt.wait)
			var wg sync.WaitGroup
			for range tt.slots {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if rr := serveResolve(h); rr.Code != 200 {
						t.Errorf("blocked resolve: status %d", rr.Code)
					}
				}()
			}
			for range tt.slots {
				<-res.entered
			}
			if tt.freeOne {
				go func() {
					time.Sleep(50 * time.Millisecond)
					close(res.release)
				}()
			}
			got := make(chan *httptest.ResponseRecorder, 1)
			go func() { got <- serveResolve(h) }()
			var rr *httptest.ResponseRecorder
			select {
			case rr = <-got:
			case <-time.After(5 * time.Second):
				if !tt.freeOne {
					close(res.release)
				}
				wg.Wait()
				t.Fatal("the extra request was not answered while every slot was busy: no in-flight cap")
			}
			if !tt.freeOne {
				close(res.release)
			}
			wg.Wait()
			if rr.Code != tt.wantStatus {
				t.Fatalf("status %d, want %d; body %q", rr.Code, tt.wantStatus, rr.Body.String())
			}
			checkResolveHeaders(t, rr)
			if tt.wantErr == "" {
				return
			}
			if got := errCode(t, rr); got != tt.wantErr {
				t.Fatalf("error %q, want %q", got, tt.wantErr)
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if len(a.denied) != 1 || a.denied[0].reason != tt.wantErr || a.denied[0].pod != goodPod {
				t.Fatalf("resolve_denied lines %+v, want one %s for %+v", a.denied, tt.wantErr, goodPod)
			}
			res.mu.Lock()
			defer res.mu.Unlock()
			if len(res.records) != tt.slots {
				t.Fatalf("delivery status written %d times, want %d (none for the refused request)", len(res.records), tt.slots)
			}
		})
	}
}

// TestResolveSlotReleased checks that every way out of a resolve that took a
// slot gives it back: with one slot, requests in a row never get resolve_busy.
func TestResolveSlotReleased(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		panics     bool
		wantStatus int
	}{
		{name: "success", wantStatus: 200},
		{name: "panic", panics: true, wantStatus: 500},
		{name: "decrypt failed", err: crypto.ErrDecrypt, wantStatus: 500},
		{name: "kek unavailable", err: crypto.ErrKEKUnavailable, wantStatus: 503},
		{name: "kubernetes unavailable", err: errors.New("boom"), wantStatus: 503},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := &gateResolver{entered: make(chan struct{}, 3), release: make(chan struct{}), err: tt.err, panics: tt.panics}
			close(res.release)
			h := newResolveHandlerCapped(claimVerifier{goodClm}, res,
				resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime}, &recAudit{}, slog.New(slog.DiscardHandler),
				resolveTimeout, 1, 10*time.Millisecond)
			for i := range 3 {
				rr := serveResolve(h)
				if rr.Code != tt.wantStatus {
					t.Fatalf("request %d: status %d, want %d; body %q", i, rr.Code, tt.wantStatus, rr.Body.String())
				}
			}
		})
	}
}

// blockedWriter is a client that does not read its response.
type blockedWriter struct {
	*httptest.ResponseRecorder
	writing chan struct{}
	release chan struct{}
}

func (w *blockedWriter) Write(b []byte) (int, error) {
	close(w.writing)
	<-w.release
	return w.ResponseRecorder.Write(b)
}

// A client that reads slowly must not keep a slot from others.
func TestSlowClientHoldsNoSlot(t *testing.T) {
	h := newResolveHandlerCapped(claimVerifier{goodClm}, &fakeResolver{secrets: twoSecrs},
		resolveGuard{mode: guard.ModeEnforced, allowed: true, since: vsTime}, &recAudit{}, slog.New(slog.DiscardHandler),
		resolveTimeout, 1, 10*time.Millisecond)
	slow := &blockedWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/resolve", nil)
		r.Header.Set("Authorization", "Bearer "+podToken)
		h.ServeHTTP(slow, r)
	}()
	<-slow.writing
	rr := serveResolve(h)
	close(slow.release)
	<-done
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d while another client was reading, want 200", rr.Code)
	}
}
