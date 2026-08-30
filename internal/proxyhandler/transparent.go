package proxyhandler

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"
)

// peekConn is a net.Conn that has already had a few bytes read off the
// underlying connection (to classify it — see detectingListener below)
// and replays them before resuming normal reads. Every other method
// forwards to the underlying conn unchanged (via embedding), so it's a
// transparent stand-in wherever a net.Conn is expected — including
// handing it to http.Server or to tls.Server.
type peekConn struct {
	net.Conn
	peeked *bytes.Reader
}

func (c *peekConn) Read(p []byte) (int, error) {
	if c.peeked.Len() > 0 {
		return c.peeked.Read(p)
	}
	return c.Conn.Read(p)
}

// peekDeadline bounds how long a newly accepted connection has to send its
// first byte before it's classified. Deliberately short and independent of
// http.Server's ReadHeaderTimeout: a legitimate client sends its first byte
// immediately after connecting, and this deadline elapses before
// ReadHeaderTimeout even starts counting (that only begins once http.Server
// itself starts reading a passed-through connection) — reusing the same
// budget would double the slowloris window this proxy is otherwise
// protected against.
const peekDeadline = 2 * time.Second

// tlsHandshakeRecordType is the first byte of every TLS record, including a
// ClientHello. No standard HTTP method (all uppercase ASCII letters) can
// collide with it, so a single-byte peek reliably tells a raw TLS
// connection (no preceding CONNECT) apart from anything http.Server can
// parse as a request line.
const tlsHandshakeRecordType = 0x16

// detectingListener wraps a net.Listener, splitting incoming connections
// into two kinds without a separate port: raw TLS connections with no
// preceding CONNECT (transparently redirected HTTPS) are handled to
// completion right here; everything else is handed to Accept's caller
// unchanged. See docs/superpowers/specs/2026-08-30-transparent-proxy-iptables-design.md §3.
type detectingListener struct {
	inner net.Listener
	h     *Handler
	ctx   context.Context

	// out is deliberately never closed: a classify goroutine might still
	// be trying to send on it around the same time the accept loop below
	// sends its own terminal error (e.g. during shutdown, before ctx is
	// canceled — see run.go's shutdown-ordering comment), and closing a
	// channel two goroutines can send on risks a "send on closed channel"
	// panic. Each classify goroutine already races its send against
	// ctx.Done() instead, which is what actually bounds how long a
	// connection can wait once nothing is reading from out anymore.
	out chan acceptResult
}

type acceptResult struct {
	conn net.Conn
	err  error
}

// NewTransparentListener wraps inner so that raw TLS connections
// transparently redirected to this listener (via iptables, with no
// CONNECT) are TLS-terminated and served directly, while every other
// connection (CONNECT, absolute-URI, and origin-form requests) passes
// through unchanged for http.Server to handle as it already does today.
// ctx should be the same context passed as the http.Server's BaseContext,
// so shutdown ordering matches the existing CONNECT-tunnel behavior.
func NewTransparentListener(inner net.Listener, h *Handler, ctx context.Context) net.Listener {
	l := &detectingListener{
		inner: inner,
		h:     h,
		ctx:   ctx,
		out:   make(chan acceptResult),
	}
	go l.acceptLoop()
	return l
}

// acceptLoop calls the real listener's Accept as fast as connections
// arrive; classifying each one (which may block on a client's first byte)
// happens in its own goroutine so one slow connection can never stall
// accepting the next one.
//
// A closed-listener error is permanent and ends the loop. Any other error
// (notably a Temporary net.Error like fd-exhaustion — a realistic
// condition here, since every connection now holds a goroutine and fd for
// up to peekDeadline before ever reaching http.Server) is forwarded to
// whoever calls Accept next and then retried, exactly mirroring how
// http.Server.Serve itself retries its own Accept with backoff on such
// errors. Returning unconditionally here instead would leave nothing ever
// sending on out again, so a later Accept call (e.g. http.Server's own
// backoff retry) would block forever — silently and permanently wedging
// the listener under exactly the transient condition it used to recover
// from before this feature existed.
func (l *detectingListener) acceptLoop() {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			select {
			case l.out <- acceptResult{err: err}:
			case <-l.ctx.Done():
				return
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go l.classify(conn)
	}
}

// classify peeks the first byte of conn and either hands it off unchanged
// (non-TLS) or takes over serving it entirely (TLS). It never blocks the
// accept loop above.
func (l *detectingListener) classify(conn net.Conn) {
	// Unlike handleConnect (whose hijack, handshake, and serveTunnel loop
	// all run inside ServeHTTP's own recover), nothing upstream of
	// classify ever goes through ServeHTTP: acceptLoop spawns it directly.
	// Without this recover, a panic anywhere below — including inside
	// serveTransparentTLS's handshake and tunnel loop — would crash the
	// whole process, taking down every other client's in-flight
	// connection with it. conn.Close() is safe to call again even if the
	// normal path already closed it.
	defer func() {
		if rec := recover(); rec != nil {
			l.h.Logger.Error("panic classifying connection", "remote_addr", conn.RemoteAddr(), "panic", rec)
			conn.Close()
		}
	}()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-l.ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	conn.SetReadDeadline(time.Now().Add(peekDeadline))
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})

	pc := &peekConn{Conn: conn, peeked: bytes.NewReader(b[:])}

	if b[0] == tlsHandshakeRecordType {
		l.h.serveTransparentTLS(l.ctx, pc)
		return
	}

	select {
	case l.out <- acceptResult{conn: pc}:
	case <-l.ctx.Done():
		pc.Close()
	}
}

func (l *detectingListener) Accept() (net.Conn, error) {
	r := <-l.out
	return r.conn, r.err
}

func (l *detectingListener) Close() error   { return l.inner.Close() }
func (l *detectingListener) Addr() net.Addr { return l.inner.Addr() }

// serveTransparentTLS terminates TLS on a connection that arrived with no
// preceding CONNECT (transparently redirected via iptables, not an
// explicit proxy client). The client's SNI is the only signal available
// for which hostname to present a leaf certificate for and, later, which
// hostname to rule-match and dial upstream — there is no CONNECT target to
// fall back on, and no SO_ORIGINAL_DST support (see the spec's §6). A
// ClientHello with no SNI is rejected outright: there is nothing to match
// or dial.
func (h *Handler) serveTransparentTLS(ctx context.Context, conn net.Conn) {
	var hostname string
	tlsConn := tls.Server(conn, &tls.Config{
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			if hi.ServerName == "" {
				return nil, errors.New("no SNI presented")
			}
			hostname = hostOnly(hi.ServerName)
			leaf, err := h.Leafs.GetCertificate(hostname)
			if err != nil {
				return nil, err
			}
			// Pinned to http/1.1 for the same reason handleConnect pins
			// it: the tunnel loop below only ever speaks HTTP/1.1 framing
			// (serveTunnelRequest writes upstream responses back with
			// resp.Write), and a real transparently-redirected client is
			// far more likely to offer ALPN h2 than an explicit CONNECT
			// client is.
			return &tls.Config{
				Certificates: []tls.Certificate{*leaf},
				NextProtos:   []string{"http/1.1"},
			}, nil
		},
	})
	defer tlsConn.Close()

	h.Tunnels.Add(tlsConn)
	defer h.Tunnels.Remove(tlsConn)

	if err := tlsConn.Handshake(); err != nil {
		LogError(h.Logger, hostname, "client_tls_handshake", err)
		return
	}

	h.serveTunnel(ctx, tlsConn, hostname, ensurePort(hostname, "443"), true)
}
