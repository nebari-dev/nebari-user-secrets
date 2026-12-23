package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"

	"github.com/nebari-dev/nebari-user-secrets/internal/audit"
	"github.com/nebari-dev/nebari-user-secrets/internal/guard"
	"github.com/nebari-dev/nebari-user-secrets/internal/httpapi"
	"github.com/nebari-dev/nebari-user-secrets/internal/model"
	"github.com/nebari-dev/nebari-user-secrets/internal/registry"
)

// apiServers are the service's TLS servers. Both answer 503 kek_unavailable
// until open is called, and only they hold the handlers behind that gate.
type apiServers struct {
	management, resolve *http.Server
	// open puts the handlers in place, once the master key is loaded.
	open   func()
	opened atomic.Bool
	log    *slog.Logger
}

func newAPIServers(v httpapi.Verifier, b backends, reg *registry.Registry, g *guard.Guard, aud audit.AuditSink,
	getCert certGetter, logger *slog.Logger) *apiServers {
	manage := httpapi.NewManagementHandler(v, b.manage, reg, g, logger)
	resolve := httpapi.NewResolveHandler(b.pods, b.delivery, g, aud, logger)
	manageGate := &kekGate{}
	resolveGate := &kekGate{refused: func(ctx context.Context) {
		aud.ResolveDenied(ctx, model.PodIdentity{}, "kek_unavailable")
	}}
	s := &apiServers{
		management: newTLSServer(managementAddr, manageGate, getCert, logger),
		resolve:    newTLSServer(resolveAddr, httpapi.PerSource(resolveGate), getCert, logger),
		log:        logger,
	}
	// A pod asks once, so an idle connection only takes up a place.
	s.resolve.SetKeepAlivesEnabled(false)
	s.resolve.MaxHeaderBytes = 8 << 10 // a pod's token takes about 1 KiB
	s.open = func() {
		manageGate.set(manage)
		resolveGate.set(resolve)
		s.opened.Store(true)
	}
	return s
}

// serve serves both on their listeners and sends each one's result to errc.
func (s *apiServers) serve(management, resolve net.Listener, errc chan<- error) {
	limited := limitResolve(resolve, drainTimeout, s.log)
	go func() { errc <- serveTLSLimited(s.management, management, maxManagementConns) }()
	go func() { errc <- s.resolve.ServeTLS(limited, "", "") }()
}

// limitResolve limits ln to httpapi.MaxPerSource connections per source address and
// maxResolveConns in all, each counted until its client has taken all data or drain
// has passed.
func limitResolve(ln net.Listener, drain time.Duration, log *slog.Logger) net.Listener {
	all := netutil.LimitListener(&drainListener{Listener: ln, timeout: drain}, maxResolveConns)
	return newPerSourceListener(all, httpapi.MaxPerSource, log)
}

// shutdownAll shuts the servers down at the same time, so that none keeps
// accepting while another one finishes its requests.
func shutdownAll(ctx context.Context, servers ...*http.Server) {
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Go(func() { _ = s.Shutdown(ctx) })
	}
	wg.Wait()
}
