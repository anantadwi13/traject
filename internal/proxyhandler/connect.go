package proxyhandler

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/anantadwi13/traject/internal/rules"
)

// tunnelIdleTimeout bounds how long an established CONNECT tunnel may
// wait for a client request (the first one, or the next keep-alive one)
// before the tunnel is torn down.
const tunnelIdleTimeout = 90 * time.Second

// Bounds for draining the body of a request that a rule has already
// rejected: enough headroom for any legitimate request body, but small
// enough that a client cannot make the proxy wait on one it has already
// refused to forward. Handler's rejectDrainLimit/rejectDrainTimeout
// fields override these when set.
const (
	defaultRejectDrainLimit   int64 = 1 << 20 // 1 MiB
	defaultRejectDrainTimeout       = 5 * time.Second
)

func (h *Handler) handleConnect(w http.ResponseWriter, r *http.Request) {
	// Tied to http.Server.BaseContext, which is canceled once the graceful
	// drain has finished (hijacked tunnels are outside that drain and are
	// additionally force-closed via the tunnel registry).
	ctx := r.Context()
	hostname := hostOnly(r.Host)
	// upstreamAddr keeps the CONNECT target's port (defaulting to 443 if
	// somehow absent) — hostname alone would make RoundTrip default to
	// 443 even when the client CONNECTed to a non-standard HTTPS port.
	upstreamAddr := ensurePort(r.Host, "443")

	leaf, err := h.Leafs.GetCertificate(hostname)
	if err != nil {
		LogError(h.Logger, hostname, "leaf_cert_sign", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy does not support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		LogError(h.Logger, hostname, "hijack", err)
		return
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
	})
	defer tlsConn.Close()

	h.Tunnels.Add(tlsConn)
	defer h.Tunnels.Remove(tlsConn)

	if err := tlsConn.Handshake(); err != nil {
		LogError(h.Logger, hostname, "client_tls_handshake", err)
		return
	}

	h.serveTunnel(ctx, tlsConn, hostname, upstreamAddr, false)
}

// serveTunnel drives one already TLS-terminated tunnel connection: it
// reads HTTP requests off it one at a time and serves each through
// serveTunnelRequest, until the client stops sending requests, an error
// occurs, or the tunnel is closed. hostname/upstreamAddr/transparent are
// forwarded unchanged to serveTunnelRequest for rule matching, dialing,
// and audit logging. Used by both handleConnect (CONNECT-target-based
// handshake, transparent=false) and the transparent-TLS path in
// transparent.go (SNI-based handshake, transparent=true) — from here on
// the two are identical.
func (h *Handler) serveTunnel(ctx context.Context, tlsConn net.Conn, hostname, upstreamAddr string, transparent bool) {
	reader := bufio.NewReader(tlsConn)
	for {
		// Bound how long the tunnel may sit waiting for the next request:
		// a client that connects and then goes silent would otherwise
		// park this goroutine, its file descriptor and its tunnel-registry
		// entry forever.
		tlsConn.SetReadDeadline(time.Now().Add(tunnelIdleTimeout))

		req, err := http.ReadRequest(reader)
		if err != nil {
			if err != io.EOF {
				LogError(h.Logger, hostname, "read_tunnel_request", err)
			}
			return
		}
		// The request line and headers are in; clear the deadline so
		// streaming a large or slow request body isn't cut short by the
		// idle timeout.
		tlsConn.SetReadDeadline(time.Time{})

		req.RemoteAddr = tlsConn.RemoteAddr().String()
		req = req.WithContext(ctx) // so RoundTrip below honors server shutdown

		if h.serveTunnelRequest(tlsConn, req, hostname, upstreamAddr, transparent) {
			return
		}
	}
}

// ensurePort returns hostport unchanged if it already has a ":port"
// suffix, or with defaultPort appended otherwise. CONNECT targets should
// always include a port, but this defends against a malformed one.
func ensurePort(hostport, defaultPort string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(hostport, defaultPort)
}

// serveTunnelRequest handles one HTTP request inside an established MITM
// tunnel. It returns true if the tunnel should be closed. hostname (bare,
// no port) is used for rule matching and logging; upstreamAddr (with
// port) is used for the actual upstream dial.
func (h *Handler) serveTunnelRequest(clientConn net.Conn, req *http.Request, hostname, upstreamAddr string, transparent bool) bool {
	start := time.Now()

	decision := h.Rules.Lookup("https", hostname, req.URL.Path, req.Method)

	if decision.Action == rules.ActionReject {
		// Drain and close the request body before responding: the tunnel
		// is a raw byte stream this loop parses one HTTP request at a
		// time, so if the client sent a body and we don't consume it, the
		// next iteration's http.ReadRequest would desync mid-body instead
		// of reading the next request line.
		//
		// The drain is bounded in size and time. handleConnect clears the
		// read deadline once a request's headers are in so legitimate
		// uploads can stream, but this request has already been denied by
		// policy: an unbounded drain would let a client announce a huge
		// Content-Length, fall silent, and park this goroutine, its file
		// descriptor and its tunnel-registry entry indefinitely.
		limit, timeout := h.rejectDrainBounds()
		clientConn.SetReadDeadline(time.Now().Add(timeout))
		n, drainErr := io.CopyN(io.Discard, req.Body, limit+1)
		req.Body.Close()
		clientConn.SetReadDeadline(time.Time{})
		// io.CopyN reports io.EOF exactly when the body ended before the
		// limit — the only outcome that leaves the stream positioned at
		// the next request boundary. An oversized body (nil error, limit+1
		// bytes read) or a stalled one (deadline exceeded) does not.
		drained := drainErr == io.EOF && n <= limit

		LogRequest(h.Logger, RequestLog{
			Method:      req.Method,
			Scheme:      "https",
			Host:        hostname,
			Path:        req.URL.Path,
			MatchedRule: decision.Pattern,
			Status:      http.StatusForbidden,
			LatencyMs:   time.Since(start).Milliseconds(),
			RemoteAddr:  req.RemoteAddr,
			Transparent: transparent,
		})
		writeErrorResponse(clientConn, http.StatusForbidden)
		// A rejected request on its own does not end the tunnel, but an
		// incomplete drain leaves the stream mid-body, so the tunnel can
		// no longer be reused for a following request.
		return !drained
	}

	InjectHeaders(req.Header, decision.RequestHeaders)
	StripHopByHopHeaders(req.Header)

	req.URL.Scheme = "https"
	req.URL.Host = upstreamAddr
	req.RequestURI = ""

	reqCounter := &CountingReader{Reader: req.Body}
	req.Body = io.NopCloser(reqCounter)

	resp, err := h.Transport.RoundTrip(req)
	if err != nil {
		LogError(h.Logger, hostname, "upstream_tls", err)
		writeErrorResponse(clientConn, http.StatusBadGateway)
		return true
	}
	defer resp.Body.Close()

	InjectHeaders(resp.Header, decision.ResponseHeaders)
	StripHopByHopHeaders(resp.Header)

	respCounter := &CountingReader{Reader: resp.Body}
	resp.Body = io.NopCloser(respCounter)

	if err := resp.Write(clientConn); err != nil {
		return true
	}

	LogRequest(h.Logger, RequestLog{
		Method:        req.Method,
		Scheme:        "https",
		Host:          hostname,
		Path:          req.URL.Path,
		MatchedRule:   decision.Pattern,
		Status:        resp.StatusCode,
		LatencyMs:     time.Since(start).Milliseconds(),
		RemoteAddr:    req.RemoteAddr,
		RequestBytes:  reqCounter.N,
		ResponseBytes: respCounter.N,
		Transparent:   transparent,
	})

	return false
}

// rejectDrainBounds returns the size and time limits for draining a
// rejected request's body, falling back to the package defaults when the
// Handler leaves them unset.
func (h *Handler) rejectDrainBounds() (int64, time.Duration) {
	limit, timeout := defaultRejectDrainLimit, defaultRejectDrainTimeout
	if h.rejectDrainLimit > 0 {
		limit = h.rejectDrainLimit
	}
	if h.rejectDrainTimeout > 0 {
		timeout = h.rejectDrainTimeout
	}
	return limit, timeout
}

// writeErrorResponse writes a minimal HTTP response with an empty body
// directly to a raw connection (used once a CONNECT tunnel is already
// established, so we can't use http.ResponseWriter).
func writeErrorResponse(w io.Writer, status int) {
	resp := &http.Response{
		StatusCode: status,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{"Content-Length": {"0"}},
		Body:       http.NoBody,
	}
	resp.Write(w)
}
