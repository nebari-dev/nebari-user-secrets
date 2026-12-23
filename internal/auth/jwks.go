package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
)

const (
	// refetchWindow is the minimum gap between two JWKS fetches, process-wide.
	refetchWindow = 10 * time.Second
	// maxJWKSBytes caps the JWKS response body.
	maxJWKSBytes = 1 << 20
	// fetchTimeout bounds one JWKS fetch regardless of the caller's context.
	fetchTimeout = 10 * time.Second
	// keyMaxAge is how old the cached keys may be before a use re-reads them, so
	// that a key Keycloak removed, perhaps because it was stolen, stops working.
	keyMaxAge = 5 * time.Minute
	// keyStaleLimit is how long the cached keys still serve while re-reading fails.
	keyStaleLimit = time.Hour
)

var errKeyLookupLimited = errors.New("key lookup limited")

type fetchCall struct{ done chan struct{} }

// JWKSKeySet verifies RS256 signatures against a cached JWKS. A token whose
// kid was cached less than keyMaxAge ago never causes a fetch, whether or not its
// signature is good. An absent kid or an older cache may trigger one, at most
// once per refetchWindow process-wide; concurrent callers share it. While
// fetches fail, cached keys serve until keyStaleLimit, and after a failure they
// do so without waiting for the next attempt. Safe for concurrent use.
type JWKSKeySet struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	keys      map[string]jose.JSONWebKey
	readAt    time.Time // when keys was last read successfully
	failedAt  time.Time // start of the last fetch if it failed, else zero
	lastFetch time.Time
	fetched   bool
	inflight  *fetchCall
}

var _ oidc.KeySet = (*JWKSKeySet)(nil)

// NewJWKSKeySet returns a key set that reads jwksURL with client (which should
// carry a timeout). now supplies the clock.
func NewJWKSKeySet(jwksURL string, client *http.Client, now func() time.Time) *JWKSKeySet {
	return &JWKSKeySet{url: jwksURL, client: client, now: now, keys: map[string]jose.JSONWebKey{}}
}

// VerifySignature implements oidc.KeySet. Errors carry no token detail, which
// SessionVerifier maps to invalid_token.
func (k *JWKSKeySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	ctx, span := otel.Tracer("nebari-user-secrets").Start(ctx, "auth.JWKSKeySet.VerifySignature")
	defer span.End()
	fail := func(reason string, err error) error {
		span.RecordError(err)
		span.SetStatus(codes.Error, reason)
		return err
	}

	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(jws.Signatures) != 1 || jws.Signatures[0].Header.KeyID == "" {
		return nil, fail("no_kid", errors.New("no usable kid"))
	}
	kid := jws.Signatures[0].Header.KeyID

	key, ok, err := k.lookup(ctx, kid)
	if err != nil {
		return nil, fail("lookup", err)
	}
	if !ok {
		return nil, fail("unknown_kid", errors.New("unknown kid"))
	}
	payload, err := jws.Verify(&key)
	if err != nil {
		return nil, fail("signature", errors.New("signature invalid"))
	}
	return payload, nil
}

// cached returns the key for kid if it was read less than maxAge ago. The caller
// holds mu.
func (k *JWKSKeySet) cached(kid string, maxAge time.Duration) (jose.JSONWebKey, bool) {
	if k.now().Sub(k.readAt) >= maxAge {
		return jose.JSONWebKey{}, false
	}
	key, ok := k.keys[kid]
	return key, ok
}

// lookup returns the key for kid, fetching the JWKS when kid is absent or the
// cache is old and the window allows.
func (k *JWKSKeySet) lookup(ctx context.Context, kid string) (jose.JSONWebKey, bool, error) {
	k.mu.Lock()
	if key, ok := k.cached(kid, keyMaxAge); ok {
		k.mu.Unlock()
		return key, true, nil
	}
	now := k.now()
	mayFetch := !k.fetched || now.Sub(k.lastFetch) >= refetchWindow
	// The JWKS was unreadable moments ago: a request that has a usable key does
	// not wait for the next attempt, which may hang until its timeout.
	if key, ok := k.cached(kid, keyStaleLimit); ok && now.Sub(k.failedAt) < keyMaxAge {
		if k.inflight == nil && mayFetch {
			call := k.startFetch(now)
			go func() { _ = k.refresh(ctx, call, now) }() // failedAt keeps the outcome
		}
		k.mu.Unlock()
		return key, true, nil
	}
	if call := k.inflight; call != nil {
		k.mu.Unlock()
		select {
		case <-call.done:
		case <-ctx.Done():
			return jose.JSONWebKey{}, false, ctx.Err()
		}
		k.mu.Lock()
		key, ok := k.cached(kid, keyStaleLimit)
		k.mu.Unlock()
		return key, ok, nil
	}
	if !mayFetch {
		key, ok := k.cached(kid, keyStaleLimit)
		k.mu.Unlock()
		if ok {
			return key, true, nil
		}
		return jose.JSONWebKey{}, false, errKeyLookupLimited
	}
	call := k.startFetch(now)
	k.mu.Unlock()
	err := k.refresh(ctx, call, now)
	k.mu.Lock()
	key, ok := k.cached(kid, keyStaleLimit)
	k.mu.Unlock()
	if err != nil && !ok {
		return jose.JSONWebKey{}, false, err
	}
	return key, ok, nil
}

// startFetch claims the fetch that refresh then runs. The caller holds mu.
func (k *JWKSKeySet) startFetch(now time.Time) *fetchCall {
	call := &fetchCall{done: make(chan struct{})}
	k.inflight, k.lastFetch, k.fetched = call, now, true
	return call
}

// refresh runs the fetch claimed at now, stores its result and wakes the waiters.
func (k *JWKSKeySet) refresh(ctx context.Context, call *fetchCall, now time.Time) error {
	// The fetch is detached from the caller's cancellation: a client that
	// drops its connection must not abort a refresh that waiters share and
	// that has already spent the window. It keeps the span, and is bounded.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	keys, err := k.fetch(fctx)
	cancel()

	k.mu.Lock()
	if err == nil {
		k.keys, k.readAt, k.failedAt = keys, now, time.Time{}
	} else {
		k.failedAt = now
	}
	k.inflight = nil
	k.mu.Unlock()
	close(call.done)
	return err
}

func (k *JWKSKeySet) fetch(ctx context.Context) (map[string]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, errors.New("jwks request")
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, errors.New("jwks fetch failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, errors.New("jwks read failed")
	}
	if len(body) > maxJWKSBytes {
		return nil, errors.New("jwks response too large")
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, errors.New("jwks parse failed")
	}
	keys := make(map[string]jose.JSONWebKey, len(set.Keys))
	for _, raw := range set.Keys {
		// One by one: go-jose refuses a whole set that has one key of a type it
		// does not support, which would lock everybody out.
		var key jose.JSONWebKey
		if key.UnmarshalJSON(raw) != nil {
			continue
		}
		if key.KeyID != "" && key.IsPublic() && key.Valid() && (key.Use == "" || key.Use == "sig") {
			keys[key.KeyID] = key
		}
	}
	return keys, nil
}
