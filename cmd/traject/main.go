package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func main() {
	listenAddr := flag.String("listen-addr", DefaultListenAddr, "address the proxy listens on")
	caCertFile := flag.String("ca-cert-file", "", "path to the CA certificate (default: {data_dir}/ca.crt)")
	caKeyFile := flag.String("ca-key-file", "", "path to the CA private key (default: {data_dir}/ca.key)")
	upstreamCADir := flag.String("upstream-ca-dir", "", "directory of extra PEM CA certs trusted for upstream connections")
	reloadIntervalSeconds := flag.Int("reload-interval-seconds", DefaultReloadIntervalSeconds, "how often rules.yaml is polled for changes")
	auditLog := flag.String("audit-log", "", "path to write per-request audit log lines to (default: stdout)")
	disableTransparentProxy := flag.Bool("disable-transparent-proxy", false, "disable support for traffic transparently redirected to this listener (e.g. via iptables); enabled by default")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	dataDir := os.Getenv("TRAJECT_DATA_DIR")
	if dataDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			logger.Error("resolve home directory", "error", err)
			os.Exit(1)
		}
		dataDir = filepath.Join(home, ".traject")
	}

	opts := Options{
		ListenAddr:              *listenAddr,
		CACertFile:              *caCertFile,
		CAKeyFile:               *caKeyFile,
		UpstreamCADir:           *upstreamCADir,
		ReloadIntervalSeconds:   *reloadIntervalSeconds,
		AuditLogFile:            *auditLog,
		DisableTransparentProxy: *disableTransparentProxy,
	}

	if err := Run(ctx, dataDir, logger, opts, nil); err != nil {
		logger.Error("traject exited with error", "error", err)
		os.Exit(1)
	}
}
