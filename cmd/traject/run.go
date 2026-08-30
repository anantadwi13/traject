package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/anantadwi13/traject/internal/ca"
	"github.com/anantadwi13/traject/internal/config"
	"github.com/anantadwi13/traject/internal/proxyhandler"
	"github.com/anantadwi13/traject/internal/rules"
)

const (
	DefaultListenAddr            = ":8080"
	DefaultReloadIntervalSeconds = 5
)

// Options holds the flag-derived settings Run needs, everything that used
// to live in config.yaml. Zero values fall back to the same defaults the
// flags carry in production, so tests can leave most fields unset.
type Options struct {
	ListenAddr            string
	CACertFile            string
	CAKeyFile             string
	UpstreamCADir         string
	ReloadIntervalSeconds int
	// AuditLogFile is the path per-request audit log lines (and the
	// request-scoped errors alongside them) are written to. Empty means
	// they go to the general logger passed into Run, same as everything
	// else.
	AuditLogFile string
	// DisableTransparentProxy turns off support for traffic transparently
	// redirected to this listener (e.g. via iptables, with no CONNECT and
	// no client-side proxy configuration). Enabled by default; set this to
	// revert to only serving explicit proxy clients (CONNECT and
	// absolute-URI requests), exactly as traject behaved before this
	// option existed.
	DisableTransparentProxy bool
}

// Run wires up and runs the proxy until ctx is canceled, then performs a
// graceful shutdown. If ready is non-nil, the actual bound address is sent
// to it once the listener is up (used by tests; nil in production).
func Run(ctx context.Context, dataDir string, logger *slog.Logger, opts Options, ready chan<- string) error {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	listenAddr := opts.ListenAddr
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}

	reloadIntervalSeconds := opts.ReloadIntervalSeconds
	// Any non-positive value falls back to the default: a negative or
	// zero interval would reach time.NewTicker in the reload poller,
	// which panics on a non-positive duration.
	if reloadIntervalSeconds <= 0 {
		reloadIntervalSeconds = DefaultReloadIntervalSeconds
	}

	certPath := opts.CACertFile
	if certPath == "" {
		certPath = filepath.Join(dataDir, "ca.crt")
	}
	keyPath := opts.CAKeyFile
	if keyPath == "" {
		keyPath = filepath.Join(dataDir, "ca.key")
	}

	rootCA, generated, err := ca.LoadOrGenerate(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load or generate CA: %w", err)
	}
	if generated {
		logger.Info("generated new CA", "cert_path", certPath)
	} else {
		logger.Info("loaded existing CA", "cert_path", certPath)
	}

	upstreamPool, err := ca.LoadUpstreamPool(opts.UpstreamCADir)
	if err != nil {
		return fmt.Errorf("load upstream CA pool: %w", err)
	}

	auditLogger := logger
	if opts.AuditLogFile != "" {
		auditLogFile, err := os.OpenFile(opts.AuditLogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return fmt.Errorf("open audit log file: %w", err)
		}
		defer auditLogFile.Close()
		auditLogger = slog.New(slog.NewJSONHandler(auditLogFile, nil))
	}

	rulesPath := filepath.Join(dataDir, "rules.yaml")
	rawRules, err := config.LoadRules(rulesPath)
	if err != nil {
		return fmt.Errorf("load rules: %w", err)
	}
	ruleSet, err := rules.Compile(rawRules)
	if err != nil {
		return fmt.Errorf("compile rules: %w", err)
	}
	engine := rules.NewEngine(ruleSet)

	logger.Info("startup", "listen_addr", listenAddr, "data_dir", dataDir, "rule_count", ruleSet.Len())

	// Clone DefaultTransport so the outbound side inherits its timeouts
	// (30s dial, 10s TLS handshake, idle-conn and expect-continue
	// timeouts) instead of dialing and handshaking with no deadline at
	// all. Only the TLS trust store is overridden.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: upstreamPool}
	// DefaultTransport enables HTTP/2, but the MITM tunnel writes upstream
	// responses back to the client with http.Response.Write, which emits
	// the response's own protocol version into an HTTP/1.1-only tunnel
	// (ALPN is pinned to http/1.1 on the client-facing side). Keep the
	// upstream side on HTTP/1.1 so the two ends stay in sync.
	transport.ForceAttemptHTTP2 = false
	transport.ResponseHeaderTimeout = 60 * time.Second

	handler := &proxyhandler.Handler{
		Rules:     engine,
		Transport: transport,
		Leafs:     ca.NewLeafManager(rootCA),
		Tunnels:   proxyhandler.NewTunnelRegistry(),
		Logger:    auditLogger,
	}

	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listenAddr, err)
	}
	if ready != nil {
		ready <- listener.Addr().String()
	}

	// The server gets its own context, deliberately NOT derived from the
	// signal context: per spec §9, Shutdown runs first and must be able to
	// drain in-flight requests to completion. If request contexts were
	// tied to the signal context they would already be canceled by the
	// time Shutdown starts, so every in-flight RoundTrip would fail with
	// context.Canceled instead of returning the client's real response.
	// serverCtx is canceled only after the drain (see below), which is
	// what interrupts work inside hijacked CONNECT tunnels; those are not
	// part of the graceful drain and are force-closed via Tunnels.CloseAll.
	// The transparent listener wrapper below needs the same context for
	// the same reason (see its own shutdown-ordering comment in
	// transparent.go).
	serverCtx, cancelServer := context.WithCancel(context.Background())
	defer cancelServer()

	if !opts.DisableTransparentProxy {
		handler.TransparentEnabled = true
		listener = proxyhandler.NewTransparentListener(listener, handler, serverCtx)
	}

	server := &http.Server{
		Handler:     handler,
		BaseContext: func(net.Listener) context.Context { return serverCtx },
		// Mitigate slowloris-style attacks on the proxy's listening port:
		// a client has a bounded time to send its request headers, and an
		// idle keep-alive connection is eventually reclaimed. No
		// ReadTimeout/WriteTimeout, since those would cap the duration of
		// legitimate long-lived request/response bodies and tunnels.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go rules.WatchAndReload(ctx, engine, rulesPath, time.Duration(reloadIntervalSeconds)*time.Second, logger)

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	// Shutdown order (spec §9): stop accepting and drain in-flight
	// non-hijacked requests first, then cancel the server context (the
	// reload poller already stopped when the root ctx was canceled), then
	// force-close the hijacked tunnels the drain cannot see.
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown of HTTP server failed", "error", err)
	}
	cancelServer()
	handler.Tunnels.CloseAll()

	return nil
}
