package proxyhandler

import (
	"net"
	"sync"
)

// TunnelRegistry tracks active hijacked CONNECT tunnel connections so
// they can be closed during graceful shutdown, since they fall outside
// http.Server.Shutdown's normal bookkeeping.
type TunnelRegistry struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

// NewTunnelRegistry creates an empty TunnelRegistry.
func NewTunnelRegistry() *TunnelRegistry {
	return &TunnelRegistry{conns: make(map[net.Conn]struct{})}
}

// Add registers a tunnel connection.
func (r *TunnelRegistry) Add(c net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns[c] = struct{}{}
}

// Remove unregisters a tunnel connection.
func (r *TunnelRegistry) Remove(c net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, c)
}

// CloseAll closes every currently registered tunnel connection.
func (r *TunnelRegistry) CloseAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.conns {
		c.Close()
	}
}
