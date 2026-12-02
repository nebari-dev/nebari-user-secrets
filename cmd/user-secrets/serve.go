package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/net/netutil"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/nebari-dev/nebari-user-secrets/internal/audit"
	"github.com/nebari-dev/nebari-user-secrets/internal/auth"
	"github.com/nebari-dev/nebari-user-secrets/internal/config"
	"github.com/nebari-dev/nebari-user-secrets/internal/crypto"
	"github.com/nebari-dev/nebari-user-secrets/internal/guard"
	"github.com/nebari-dev/nebari-user-secrets/internal/httpapi"
	"github.com/nebari-dev/nebari-user-secrets/internal/inject"
	"github.com/nebari-dev/nebari-user-secrets/internal/model"
	"github.com/nebari-dev/nebari-user-secrets/internal/podidentity"
	"github.com/nebari-dev/nebari-user-secrets/internal/registry"
	"github.com/nebari-dev/nebari-user-secrets/internal/service"
	"github.com/nebari-dev/nebari-user-secrets/internal/store"
	"github.com/nebari-dev/nebari-user-secrets/internal/telemetry"
)

const (
	resolveAddr    = ":8443"
	managementAddr = ":8444"
	webhookAddr    = ":9443"
	healthAddr     = ":8080"
	maxBackoff     = 30 * time.Second
	// guardGrace is how long an unknown guard state keeps allowing delivery
	// after a verified one.
	guardGrace = 2 * time.Minute
)

// parseServeFlags parses the serve arguments and returns the config path.
func parseServeFlags(args []string, stderr io.Writer) (string, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to the config file (required)")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 0 {
		return "", fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *cfgPath == "" {
		return "", errors.New("--config is required")
	}
	return *cfgPath, nil
}

func runServe(args []string, stdout, stderr io.Writer) int {
	cfgPath, err := parseServeFlags(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	logger := slog.New(slog.NewJSONHandler(stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, cfgPath, logger); err != nil {
		logger.Error("serve failed", "error", err.Error())
		return 1
	}
	return 0
}

// newHTTPServer returns a server with bounded headers and timeouts. The header
// cap (16 KiB) bounds a bearer token before anything parses it.
func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// Connection caps for the TLS ports. A connection held open with an
// unfinished request header of up to 16 KiB costs the server at most about
// 93 KiB (measured with Go 1.26, the client in another process), so each cap
// keeps one port's idle connections under 12 MiB. Connections past the cap
// wait in the kernel's listen backlog until a held one closes (the 10 s
// header timeout closes a connection that never finishes a request header,
// and the 120 s idle timeout one kept alive after a request), so a flood on
// one port delays that port's clients but cannot exhaust the service's
// memory.
const (
	maxWebhookConns    = 128
	maxResolveConns    = 128
	maxManagementConns = 128
)

// serveTLSLimited serves srv over TLS on ln, accepting at most n connections
// at once.
func serveTLSLimited(srv *http.Server, ln net.Listener, n int) error {
	return srv.ServeTLS(netutil.LimitListener(ln, n), "", "")
}

// listenAndServeTLSLimited listens on srv.Addr and serves it with
// serveTLSLimited.
func listenAndServeTLSLimited(srv *http.Server, n int) error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	return serveTLSLimited(srv, ln, n)
}

// certGetter supplies the serving certificate (certReloader.GetCertificate).
type certGetter func(*tls.ClientHelloInfo) (*tls.Certificate, error)

// newTLSServer returns newHTTPServer's server serving TLS 1.2+ with getCert.
func newTLSServer(addr string, h http.Handler, getCert certGetter) *http.Server {
	s := newHTTPServer(addr, h)
	s.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: getCert}
	return s
}

// newResolveServer returns the resolve server, which speaks HTTP/1.1 only.
func newResolveServer(addr string, h http.Handler, getCert certGetter) *http.Server {
	s := newTLSServer(addr, h, getCert)
	// No h2: one small request per pod gains nothing from it, and it drops the h2-specific attack surface.
	s.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	return s
}

// newWebhookServer returns the injector's server, HTTP/1.1 only for the same
// reason as the resolve server: it is the one port open to any source.
func newWebhookServer(addr string, h http.Handler, getCert certGetter) *http.Server {
	s := newTLSServer(addr, h, getCert)
	s.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	return s
}

func serve(ctx context.Context, cfgPath string, logger *slog.Logger) error {
	// controller-runtime's admission package logs through its own logger;
	// without one it prints a stack trace to stderr. Its lines are not needed:
	// the webhook handler logs every outcome itself.
	ctrllog.SetLogger(logr.Discard())
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	for _, w := range cfg.Warnings() {
		logger.Warn(w, "guard_mode", cfg.Guard.Mode)
	}
	shutdownTel, err := telemetry.Setup(ctx)
	if err != nil {
		return err
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdownTel(c)
	}()

	reg, err := cfg.BuildRegistry()
	if err != nil {
		return err
	}
	rc, err := restConfig()
	if err != nil {
		return fmt.Errorf("kubernetes config: %w", err)
	}
	cs, guardCS, err := newClientsets(rc, cfg.Kubernetes)
	if err != nil {
		return err
	}

	aud := audit.NewSlogAuditSink(logger)
	st := store.NewKubernetesSecretStore(cs, cfg.Namespace, time.Now)
	kek := crypto.NewKubernetesKEK(cs, cfg.Namespace, st, aud)
	sealer := crypto.NewSealer(kek, rand.Reader)
	svc := service.NewSecretService(st, sealer, aud, reg, cfg.Limits, time.Now)

	keys := auth.NewJWKSKeySet(cfg.Keycloak.JWKSURL, &http.Client{Timeout: 10 * time.Second}, time.Now)
	verifier := auth.NewSessionVerifier(keys, cfg.Keycloak.Issuers, cfg.Keycloak.ClientID, time.Now)
	g, guardStarters, err := newGuard(cfg, guardCS, reg, aud)
	if err != nil {
		return err
	}
	mgmt := httpapi.NewManagementHandler(verifier, svc, reg, g, logger)
	pods := podidentity.NewPodVerifier(podidentity.NewKubeTokenReviewer(cs), podidentity.NewKubePodGetter(cs), reg)
	resolve := httpapi.NewResolveHandler(pods, svc, g, aud, logger)
	inj, err := newInjector(cfg)
	if err != nil {
		return err
	}

	certs, err := newCertReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile, logger)
	if err != nil {
		return err
	}
	var kekReady atomic.Bool
	gate, resolveGate := &kekGate{}, &kekGate{}
	onReady := func() {
		gate.set(mgmt)
		resolveGate.set(resolve)
		kekReady.Store(true)
		logger.Info("master key ready")
	}

	// Health first, so a slow API server during bootstrap still leaves the
	// pod with /healthz; /readyz stays 503 until the master key is loaded.
	healthSrv := newHTTPServer(healthAddr, healthHandler(&kekReady))
	errc := make(chan error, 4)
	go func() { errc <- healthSrv.ListenAndServe() }()
	// The guard runs in the background from here on: its informers and probes
	// never delay the health server or the master-key bootstrap.
	startGuard(ctx, g, guardStarters, logger)

	if err := kek.Bootstrap(ctx); err != nil {
		if !errors.Is(err, crypto.ErrKEKUnavailable) {
			return fmt.Errorf("master key: %w", err)
		}
		logger.Error("master key unavailable, serving 503 and retrying", "error", err.Error())
		go retryBootstrap(ctx, kek.Bootstrap, sleepCtx, onReady, logger)
	} else {
		onReady()
	}

	tlsSrv := newTLSServer(managementAddr, gate, certs.GetCertificate)
	resolveSrv := newResolveServer(resolveAddr, resolveGate, certs.GetCertificate)
	// The injector needs neither the master key nor the guard, so it is not
	// gated: a pod injected while either is unavailable simply fails to
	// resolve.
	webhookSrv := newWebhookServer(webhookAddr, httpapi.NewWebhookHandler(inj, logger), certs.GetCertificate)

	go func() { errc <- listenAndServeTLSLimited(tlsSrv, maxManagementConns) }()
	go func() { errc <- listenAndServeTLSLimited(resolveSrv, maxResolveConns) }()
	go func() { errc <- listenAndServeTLSLimited(webhookSrv, maxWebhookConns) }()
	logger.Info("serving", "resolve", resolveAddr, "management", managementAddr, "injector", webhookAddr,
		"health", healthAddr)

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errc:
	}
	sc, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, s := range []*http.Server{webhookSrv, resolveSrv, tlsSrv, healthSrv} {
		_ = s.Shutdown(sc)
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

// newInjector returns the injector for the service config, or an error when
// it could not inject (no init image or resolve URL, or a token lifetime the
// API server rejects).
func newInjector(cfg *config.Config) (*inject.Injector, error) {
	ic := inject.Config{InitImage: cfg.InitImage, ResolveURL: cfg.ResolveURL, TokenSeconds: cfg.InitTokenSeconds}
	if err := ic.Validate(); err != nil {
		return nil, fmt.Errorf("injector config: %w", err)
	}
	return inject.NewInjector(ic), nil
}

// newClientsets returns two clientsets on rc. The first, for the store, the
// master key and pod verification, has one rate limiter shared by all API
// groups, set from k. The second is the guard's alone, with client-go's
// defaults, so resolve traffic never queues the guard's probes. rc is not
// modified.
func newClientsets(rc *rest.Config, k config.Kubernetes) (*kubernetes.Clientset, *kubernetes.Clientset, error) {
	src := rest.CopyConfig(rc)
	src.QPS, src.Burst = k.QPS, k.Burst
	cs, err := kubernetes.NewForConfig(src)
	if err != nil {
		return nil, nil, fmt.Errorf("kubernetes client: %w", err)
	}
	guardCS, err := kubernetes.NewForConfig(rest.CopyConfig(rc))
	if err != nil {
		return nil, nil, fmt.Errorf("kubernetes guard client: %w", err)
	}
	return cs, guardCS, nil
}

// starter is a guard dependency that runs until ctx ends (the informers).
type starter interface{ Start(ctx context.Context) }

// newGuard builds the guard for cfg in the service namespace. In override mode
// (guard.mode unverified) it builds no watcher, prober or store and returns no
// starters, so nothing watches or probes.
func newGuard(cfg *config.Config, cs kubernetes.Interface, reg *registry.Registry, aud audit.AuditSink,
) (*guard.Guard, []starter, error) {
	if cfg.Guard.Mode == config.GuardUnverified {
		g := guard.NewGuard(nil, nil, guard.Expectation{}, nil, nil, aud, guard.ModeOverridden, guardGrace, time.Now)
		return g, nil, nil
	}
	exp, err := guard.NewExpectation(cfg.Namespace)
	if err != nil {
		return nil, nil, fmt.Errorf("guard expectation: %w", err)
	}
	w := guard.NewInformerWatcher(cs, cfg.Namespace)
	p := guard.NewDryRunProber(cs, cfg.Namespace, guard.PauseImage)
	st := guard.NewConfigMapStateStore(cs, cfg.Namespace)
	g := guard.NewGuard(w, p, exp, reg.CreatorsConfigMapData(), st, aud, guard.ModeEnforced, guardGrace, time.Now)
	return g, []starter{w, st}, nil
}

// startGuard starts the starters and runs the guard in the background until
// ctx ends. In override mode it runs runOverridden on the guard's evaluation
// interval instead.
func startGuard(ctx context.Context, g *guard.Guard, starters []starter, logger *slog.Logger) {
	if g.State().Mode == guard.ModeOverridden {
		t := time.NewTicker(guard.EvaluateInterval)
		go func() {
			defer t.Stop()
			runOverridden(ctx, g, t.C, logger)
		}()
		return
	}
	for _, s := range starters {
		s.Start(ctx)
	}
	go func() { _ = g.Run(ctx) }()
}

// evaluator is the part of guard.Guard that runOverridden uses.
type evaluator interface {
	Evaluate(ctx context.Context) guard.GuardState
}

// runOverridden evaluates once now and on every tick until ctx ends, and logs
// a warning on each check: in override mode secrets are delivered without a
// verified guard, and the log keeps saying so.
func runOverridden(ctx context.Context, g evaluator, tick <-chan time.Time, logger *slog.Logger) {
	for {
		st := g.Evaluate(ctx)
		logger.Warn("guard overridden: secrets are delivered without a verified policy guard",
			"guard_state", st.State, "guard_mode", string(st.Mode))
		select {
		case <-ctx.Done():
			return
		case <-tick:
		}
	}
}

// sleepCtx waits d or until ctx ends, and reports whether it waited fully.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// retryBootstrap retries boot with doubling backoff (1 s, capped at 30 s)
// until it succeeds, then calls onReady. It returns when ctx ends.
func retryBootstrap(ctx context.Context, boot func(context.Context) error,
	sleep func(context.Context, time.Duration) bool, onReady func(), logger *slog.Logger) {
	delay := time.Second
	for {
		if !sleep(ctx, delay) {
			return
		}
		err := boot(ctx)
		if err == nil {
			onReady()
			return
		}
		logger.Error("master key bootstrap retry failed", "error", err.Error())
		delay = min(delay*2, maxBackoff)
	}
}

// kekGate answers 503 kek_unavailable until the real handler is set.
type kekGate struct{ real atomic.Pointer[http.Handler] }

func (g *kekGate) set(h http.Handler) { g.real.Store(&h) }

func (g *kekGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := g.real.Load(); h != nil {
		(*h).ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(model.APIError{Error: "kek_unavailable"})
}

// healthHandler serves /healthz (process alive) and /readyz (master key
// bootstrapped; the TLS certificate is loaded before anything listens).
func healthHandler(kekReady *atomic.Bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if kekReady.Load() {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	return mux
}

// certReloader serves a TLS certificate and re-reads it when the mtime of
// either file changes. A failed reload keeps the last good certificate.
type certReloader struct {
	certFile, keyFile string
	log               *slog.Logger

	mu              sync.Mutex
	cert            *tls.Certificate
	certMod, keyMod time.Time
}

func newCertReloader(certFile, keyFile string, log *slog.Logger) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile, log: log}
	cm, km, err := r.mtimes()
	if err != nil {
		return nil, fmt.Errorf("tls files: %w", err)
	}
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load tls certificate: %w", err)
	}
	r.cert, r.certMod, r.keyMod = &c, cm, km
	return r, nil
}

func (r *certReloader) mtimes() (cert, key time.Time, err error) {
	ci, err := os.Stat(r.certFile)
	if err != nil {
		return cert, key, err
	}
	ki, err := os.Stat(r.keyFile)
	if err != nil {
		return cert, key, err
	}
	return ci.ModTime(), ki.ModTime(), nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cm, km, err := r.mtimes()
	if err != nil {
		r.log.Error("tls certificate stat failed, serving last good certificate", "error", err.Error())
		return r.cert, nil
	}
	if cm.Equal(r.certMod) && km.Equal(r.keyMod) {
		return r.cert, nil
	}
	// Remember the new mtimes even on failure so a bad file is logged once,
	// not on every handshake; a later fix changes the mtime again.
	r.certMod, r.keyMod = cm, km
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		r.log.Error("tls certificate reload failed, serving last good certificate", "error", err.Error())
		return r.cert, nil
	}
	r.cert = &c
	r.log.Info("tls certificate reloaded")
	return r.cert, nil
}
