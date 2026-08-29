package proxyhandler

import (
	"log/slog"
	"net/http"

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
	Logger    *slog.Logger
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

// handleConnect will be implemented in Task 11.
func (h *Handler) handleConnect(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "CONNECT not yet implemented", http.StatusNotImplemented)
}
