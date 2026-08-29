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

// Run wires up and runs the proxy until ctx is canceled, then performs a
// graceful shutdown. listenAddrOverride, if non-empty, overrides
// config.yaml's listen_addr (used by tests to bind an ephemeral port).
// If ready is non-nil, the actual bound address is sent to it once the
// listener is up (used by tests; nil in production).
func Run(ctx context.Context, dataDir string, logger *slog.Logger, listenAddrOverride string, ready chan<- string) error {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	cfg, err := config.LoadConfig(filepath.Join(dataDir, "config.yaml"))
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	listenAddr := cfg.ListenAddr
	if listenAddrOverride != "" {
		listenAddr = listenAddrOverride
	}

	certPath := cfg.CACertFile
	if certPath == "" {
		certPath = filepath.Join(dataDir, "ca.crt")
	}
	keyPath := cfg.CAKeyFile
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

	upstreamPool, err := ca.LoadUpstreamPool(cfg.UpstreamCADir)
	if err != nil {
		return fmt.Errorf("load upstream CA pool: %w", err)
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

	handler := &proxyhandler.Handler{
		Rules:     engine,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstreamPool}},
		Leafs:     ca.NewLeafManager(rootCA),
		Tunnels:   proxyhandler.NewTunnelRegistry(),
		Logger:    logger,
	}

	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", listenAddr, err)
	}
	if ready != nil {
		ready <- listener.Addr().String()
	}

	server := &http.Server{
		Handler:     handler,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}

	go rules.WatchAndReload(ctx, engine, rulesPath, time.Duration(cfg.ReloadIntervalSeconds)*time.Second, logger)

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

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown of HTTP server failed", "error", err)
	}
	handler.Tunnels.CloseAll()

	return nil
}
