package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func main() {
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

	if err := Run(ctx, dataDir, logger, "", nil); err != nil {
		logger.Error("traject exited with error", "error", err)
		os.Exit(1)
	}
}
