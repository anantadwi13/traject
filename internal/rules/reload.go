package rules

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/anantadwi13/traject/internal/config"
)

// reloadOnce checks whether rulesPath's mtime has changed since lastMod.
// If so, it reloads and compiles the file and swaps it into engine. It
// returns the mtime to remember for the next call: the new file's mtime
// on success, or the unchanged lastMod on no-change or failure (so a
// persistently broken file is retried every tick, and the previous rule
// set keeps serving).
func reloadOnce(engine *Engine, rulesPath string, lastMod time.Time, logger *slog.Logger) time.Time {
	info, err := os.Stat(rulesPath)
	if err != nil {
		if !os.IsNotExist(err) {
			logger.Error("stat rules file failed", "path", rulesPath, "error", err)
		}
		return lastMod
	}
	if !info.ModTime().After(lastMod) {
		return lastMod
	}

	raw, err := config.LoadRules(rulesPath)
	if err != nil {
		logger.Error("reload rules failed, keeping previous rule set", "path", rulesPath, "error", err)
		return lastMod
	}

	rs, err := Compile(raw)
	if err != nil {
		logger.Error("compile rules failed, keeping previous rule set", "path", rulesPath, "error", err)
		return lastMod
	}

	engine.Swap(rs)
	logger.Info("rules reloaded", "path", rulesPath, "rule_count", rs.Len())
	return info.ModTime()
}

// WatchAndReload polls rulesPath every interval and hot-reloads engine
// when the file changes. It blocks until ctx is canceled.
func WatchAndReload(ctx context.Context, engine *Engine, rulesPath string, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var lastMod time.Time
	if info, err := os.Stat(rulesPath); err == nil {
		lastMod = info.ModTime()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			lastMod = reloadOnce(engine, rulesPath, lastMod, logger)
		}
	}
}
