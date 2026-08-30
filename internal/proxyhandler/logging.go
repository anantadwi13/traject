package proxyhandler

import "log/slog"

// RequestLog captures the fields logged for every proxied request.
type RequestLog struct {
	Method        string
	Scheme        string
	Host          string
	Path          string
	MatchedRule   string
	Status        int
	LatencyMs     int64
	RemoteAddr    string
	RequestBytes  int64
	ResponseBytes int64
	// Transparent is true when the request arrived via a connection
	// transparently redirected to this listener (e.g. via iptables, no
	// CONNECT, no client-side proxy config) rather than an explicit
	// CONNECT/absolute-URI proxy request. Lets an audit-log reviewer tell
	// the two trust paths apart after the fact.
	Transparent bool
}

// LogRequest emits a structured per-request log line.
func LogRequest(logger *slog.Logger, rl RequestLog) {
	matched := rl.MatchedRule
	if matched == "" {
		matched = "-"
	}
	logger.Info("request",
		"method", rl.Method,
		"scheme", rl.Scheme,
		"host", rl.Host,
		"path", rl.Path,
		"matched_rule", matched,
		"status", rl.Status,
		"latency_ms", rl.LatencyMs,
		"remote_addr", rl.RemoteAddr,
		"request_bytes", rl.RequestBytes,
		"response_bytes", rl.ResponseBytes,
		"transparent", rl.Transparent,
	)
}

// LogError emits a structured per-connection error log line.
func LogError(logger *slog.Logger, host, stage string, err error) {
	logger.Error("connection error", "host", host, "stage", stage, "error", err)
}
