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
// cap (16 KiB) bounds a bearer token before anything parses it. HTTP/2 is off:
// one connection could hold 250 request bodies in memory at once.
func newHTTPServer(addr string, h http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          newServerErrorLog(logger),
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
}

// jwksClient fetches the signing keys only from the configured URL: a redirect
// is an error, so nothing can point the service at other keys.
func jwksClient() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Connection caps for the webhook and management ports; limitResolve has the
// resolve port's. A connection held open with an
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
func newTLSServer(addr string, h http.Handler, getCert certGetter, logger *slog.Logger) *http.Server {
	s := newHTTPServer(addr, h, logger)
	s.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: getCert}
	return s
}

// shutdownTimeout fits a resolve that is still running (20 s, and 5 s for its
// status write) into the pod's default 30 s grace period.
const shutdownTimeout = 28 * time.Second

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
	cs, err := newClientsets(rc, cfg.Kubernetes)
	if err != nil {
		return err
	}

	aud := audit.NewSlogAuditSink(logger)
	b := newBackends(cs.delivery, cs.management, cfg, reg, aud)

	keys := auth.NewJWKSKeySet(cfg.Keycloak.JWKSURL, jwksClient(), time.Now)
	verifier := auth.NewSessionVerifier(keys, cfg.Keycloak.Issuers, cfg.Keycloak.ClientID, time.Now)
	g, guardStarters, err := newGuard(cfg, cs.guard, reg, aud)
	if err != nil {
		return err
	}
	inj, err := newInjector(cfg)
	if err != nil {
		return err
	}
	certs, err := newCertReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile, logger)
	if err != nil {
		return err
	}
	apis := newAPIServers(verifier, b, reg, g, aud, certs.GetCertificate, logger)
	onReady := func() {
		apis.open()
		logger.Info("master key ready")
	}

	// Health first, so a slow API server during bootstrap still leaves the
	// pod with /healthz; /readyz stays 503 until the master key is loaded.
	healthSrv := newHTTPServer(healthAddr, healthHandler(&apis.opened), logger)
	errc := make(chan error, 4)
	go func() { errc <- healthSrv.ListenAndServe() }()
	// The guard runs in the background from here on: its informers and probes
	// never delay the health server or the master-key bootstrap.
	startGuard(ctx, g, guardStarters, logger)

	if err := loadMasterKey(ctx, b.loadKeys, sleepCtx, onReady, logger); err != nil {
		return err
	}

	managementLn, err := net.Listen("tcp", apis.management.Addr)
	if err != nil {
		return err
	}
	resolveLn, err := net.Listen("tcp", apis.resolve.Addr)
	if err != nil {
		return err
	}
	// The injector needs neither the master key nor the guard, so it is not
	// gated: a pod injected while either is unavailable simply fails to
	// resolve.
	webhookSrv := newTLSServer(webhookAddr, httpapi.NewWebhookHandler(inj, logger), certs.GetCertificate, logger)
	go func() { errc <- listenAndServeTLSLimited(webhookSrv, maxWebhookConns) }()
	apis.serve(managementLn, resolveLn, errc)
	logger.Info("serving", "resolve", resolveAddr, "management", managementAddr, "injector", webhookAddr,
		"health", healthAddr)

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errc:
	}
	sc, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	shutdownAll(sc, webhookSrv, apis.resolve, apis.management, healthSrv)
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

// clientsets are the service's Kubernetes clients, each with its own rate
// limiter, so that signed-in users filling the management API's cannot delay
// deliveries, and neither can delay the guard.
type clientsets struct {
	delivery   *kubernetes.Clientset // resolve: pod verification, records, master key
	management *kubernetes.Clientset // the management API: records, master key
	guard      *kubernetes.Clientset
}

// newClientsets builds the clients on rc, which it does not modify. In each, one
// limiter is shared by all API groups: set from k, or client-go's defaults for
// the guard.
func newClientsets(rc *rest.Config, k config.Kubernetes) (clientsets, error) {
	limited := rest.CopyConfig(rc)
	limited.QPS, limited.Burst = k.QPS, k.Burst
	var cs clientsets
	for _, c := range []struct {
		out  **kubernetes.Clientset
		rc   *rest.Config
		name string
	}{
		{&cs.delivery, limited, "delivery"}, {&cs.management, limited, "management"}, {&cs.guard, rc, "guard"},
	} {
		var err error
		if *c.out, err = kubernetes.NewForConfig(rest.CopyConfig(c.rc)); err != nil {
			return clientsets{}, fmt.Errorf("kubernetes %s client: %w", c.name, err)
		}
	}
	return cs, nil
}

// backends are what the two APIs work with, each on its own Kubernetes client.
type backends struct {
	delivery *service.SecretService
	pods     *podidentity.PodVerifier
	manage   *service.SecretService
	// loadKeys loads the master key into both, creating it on the first start.
	loadKeys func(context.Context) error
}

func newBackends(delivery, management kubernetes.Interface, cfg *config.Config, reg *registry.Registry,
	aud audit.AuditSink) backends {
	newService := func(c kubernetes.Interface) (*service.SecretService, *crypto.KubernetesKEK) {
		st := store.NewKubernetesSecretStore(c, cfg.Namespace, time.Now)
		kek := crypto.NewKubernetesKEK(c, cfg.Namespace, st, aud)
		return service.NewSecretService(st, crypto.NewSealer(kek, rand.Reader), aud, reg, cfg.Limits, time.Now), kek
	}
	b := backends{pods: podidentity.NewPodVerifier(podidentity.NewKubeTokenReviewer(delivery),
		podidentity.NewKubePodGetter(delivery), reg)}
	var kek, manageKEK *crypto.KubernetesKEK
	b.delivery, kek = newService(delivery)
	b.manage, manageKEK = newService(management)
	b.loadKeys = func(ctx context.Context) error {
		if err := kek.Bootstrap(ctx); err != nil {
			return err
		}
		return manageKEK.Load(ctx)
	}
	return b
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

// loadMasterKey runs boot and calls onReady once it succeeds. While the key is
// unavailable it retries in the background; any other error is returned.
func loadMasterKey(ctx context.Context, boot func(context.Context) error,
	sleep func(context.Context, time.Duration) bool, onReady func(), logger *slog.Logger) error {
	err := boot(ctx)
	switch {
	case err == nil:
		onReady()
	case errors.Is(err, crypto.ErrKEKUnavailable):
		logger.Error("master key unavailable, serving 503 and retrying", "error", err.Error())
		go retryBootstrap(ctx, boot, sleep, onReady, logger)
	default:
		return fmt.Errorf("master key: %w", err)
	}
	return nil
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

// kekGate answers 503 kek_unavailable until the real handler is set, and calls
// refused, if any, for each such answer.
type kekGate struct {
	real    atomic.Pointer[http.Handler]
	refused func(ctx context.Context)
}

func (g *kekGate) set(h http.Handler) { g.real.Store(&h) }

func (g *kekGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := g.real.Load(); h != nil {
		(*h).ServeHTTP(w, r)
		return
	}
	if g.refused != nil {
		g.refused(r.Context())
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
