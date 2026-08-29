package proxyhandler

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/anantadwi13/traject/internal/ca"
	"github.com/anantadwi13/traject/internal/rules"
)

// Handler is the proxy's HTTP entrypoint: it dispatches plain HTTP
// requests and HTTPS CONNECT requests to the appropriate handling path.
type Handler struct {
	Rules     *rules.Engine
	Transport *http.Transport
	Leafs     *ca.LeafManager
	Tunnels   *TunnelRegistry
	// Logger receives every log tied to a client request: the per-request
	// summary line (LogRequest), request-scoped errors (LogError), and the
	// panic recovery below. Callers may point this at a dedicated audit
	// log destination separate from general application logging.
	Logger *slog.Logger

	// Bounds on draining a rejected request's body inside a CONNECT
	// tunnel; zero means the package defaults (see connect.go). Kept
	// unexported: they exist so tests can exercise the oversized/stalled
	// drain path without waiting on the production-sized limits.
	rejectDrainLimit   int64
	rejectDrainTimeout time.Duration
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			h.Logger.Error("panic handling request", "host", r.Host, "panic", rec)
		}
	}()

	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}
	h.handlePlainHTTP(w, r)
}
