package proxyhandler

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/anantadwi13/traject/internal/ca"
	"github.com/anantadwi13/traject/internal/config"
)

func TestPeekConn_ReplaysPeekedBytesBeforeUnderlyingReads(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	t.Cleanup(func() { server.Close() })

	go func() {
		client.Write([]byte("hello world"))
	}()

	// Simulate having already peeked 2 bytes directly off server, the way
	// classify (Task 5) will.
	peeked := make([]byte, 2)
	if _, err := io.ReadFull(server, peeked); err != nil {
		t.Fatalf("peek read: %v", err)
	}

	pc := &peekConn{Conn: server, peeked: bytes.NewReader(peeked)}

	got := make([]byte, len("hello world"))
	if _, err := io.ReadFull(pc, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != "hello world" {
		t.Errorf("got %q, want %q", got, "hello world")
	}
}

func TestPeekConn_CloseClosesUnderlyingConn(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })

	pc := &peekConn{Conn: server, peeked: bytes.NewReader(nil)}
	if err := pc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := client.Write([]byte("x")); err == nil {
		t.Error("write on peer succeeded after peekConn.Close, want error")
	}
}

func TestDetectingListener_PassesNonTLSConnectionsThroughUnmodified(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { inner.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	l := NewTransparentListener(inner, &Handler{Logger: discardLogger()}, ctx)

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	client, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	want := []byte("GET / HTTP/1.1\r\n\r\n")
	if _, err := client.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case err := <-acceptErr:
		t.Fatalf("Accept: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not return the passthrough connection in time")
	}
	t.Cleanup(func() { serverConn.Close() })

	got := make([]byte, len(want))
	if _, err := io.ReadFull(serverConn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestDetectingListener_SlowConnectionDoesNotBlockAnother(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { inner.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	l := NewTransparentListener(inner, &Handler{Logger: discardLogger()}, ctx)

	slow, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial slow: %v", err)
	}
	t.Cleanup(func() { slow.Close() })
	// Deliberately send nothing on slow — it will sit in its peek read
	// until peekDeadline elapses.

	fast, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial fast: %v", err)
	}
	t.Cleanup(func() { fast.Close() })
	if _, err := fast.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := l.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	select {
	case conn := <-accepted:
		got := make([]byte, len("ping"))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		if string(got) != "ping" {
			t.Errorf("got %q, want %q", got, "ping")
		}
		conn.Close()
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Accept did not return the fast connection promptly — a slow connection is blocking classification")
	}
}

func TestDetectingListener_ContextCancelClosesConnectionParkedInPeek(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { inner.Close() })

	ctx, cancel := context.WithCancel(context.Background())

	_ = NewTransparentListener(inner, &Handler{Logger: discardLogger()}, ctx)

	conn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	// Send nothing — the connection is now parked in classify's peek read.

	time.Sleep(100 * time.Millisecond)
	cancel()

	conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("read succeeded, want the peer to have closed the connection on ctx cancel")
	}
}

func TestDetectingListener_CloseUnblocksAccept(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	l := NewTransparentListener(inner, &Handler{Logger: discardLogger()}, ctx)

	acceptErr := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		acceptErr <- err
	}()

	time.Sleep(50 * time.Millisecond)
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case err := <-acceptErr:
		if err == nil {
			t.Error("Accept returned nil error after Close, want a non-nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not return after Close")
	}
}

// transientErrOnceListener wraps a real net.Listener and makes its very
// first Accept call fail with a non-ErrClosed error (standing in for a
// transient condition like fd-exhaustion), then delegates every
// subsequent call to the real listener unchanged. Only ever driven by
// acceptLoop's single goroutine, so the plain bool needs no locking.
type transientErrOnceListener struct {
	net.Listener
	injected bool
}

func (l *transientErrOnceListener) Accept() (net.Conn, error) {
	if !l.injected {
		l.injected = true
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: errors.New("injected transient error")}
	}
	return l.Listener.Accept()
}

func TestDetectingListener_AcceptRetriesAfterTransientError(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { inner.Close() })
	fake := &transientErrOnceListener{Listener: inner}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	l := NewTransparentListener(fake, &Handler{Logger: discardLogger()}, ctx)

	// The first Accept must surface the injected transient error to the
	// caller (mirroring http.Server.Serve, which logs it and retries) —
	// not silently swallow it and not treat it as terminal.
	if _, err := l.Accept(); err == nil {
		t.Fatal("Accept: want the injected transient error surfaced, got nil")
	} else if errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept: got net.ErrClosed, want the injected transient error: %v", err)
	}

	// The accept loop must keep going after that error — exactly the
	// behavior that would regress if acceptLoop returned unconditionally
	// on any error: a real connection dialed afterward must still be
	// accepted, not have this second Accept block forever.
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	want := []byte("GET / HTTP/1.1\r\n\r\n")
	if _, err := client.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case err := <-acceptErr:
		t.Fatalf("Accept after transient error: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("acceptLoop did not resume accepting after a transient error — it wedged")
	}
	t.Cleanup(func() { serverConn.Close() })

	got := make([]byte, len(want))
	if _, err := io.ReadFull(serverConn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("got %q, want %q", got, want)
	}

	// The listener must still shut down cleanly afterward.
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// transparentTestHost is a synthetic hostname (never resolved via DNS —
// see the Handler.Transport.DialContext override below) used as the SNI
// value in TestTransparentTLS_InterceptsAndForwardsWithRuleInjection. A
// real hostname is required because Go's crypto/tls client omits the SNI
// extension entirely when ServerName is an IP literal (RFC 6066 §3), and
// httptest.NewTLSServer only ever binds to a loopback IP — so using that
// IP as the SNI value (as opposed to just the Host header) would mean the
// proxy's GetConfigForClient never observes a ServerName at all.
const transparentTestHost = "transparent.example"

func TestTransparentTLS_InterceptsAndForwardsWithRuleInjection(t *testing.T) {
	var received http.Header
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)

	// The real address the httptest server is actually listening on (an
	// ephemeral loopback port). serveTransparentTLS always dials
	// hostname:443 (SNI carries no port, and there's no SO_ORIGINAL_DST —
	// by design, out of scope per the spec), so the Handler's Transport
	// below redirects every dial to this real address regardless of what
	// host:port RoundTrip was asked to reach.
	upstreamAddr := upstream.Listener.Addr().String()
	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}

	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	engine := newTestEngine(t, &config.RawRules{Rules: []config.RawRule{
		{Match: config.Matcher{Host: transparentTestHost}, Inject: requestInject(map[string]string{"X-Api-Key": "rule-value"})},
	}})

	h := &Handler{
		Rules: engine,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upstreamAddr)
			},
			// The proxy's outbound TLS handshake to upstream would
			// otherwise default ServerName to the post-redirect dial
			// address's host ("transparent.example"), which isn't in the
			// httptest cert's SANs. "127.0.0.1" is (httptest's default
			// test cert covers it), so verification against upstreamPool
			// succeeds.
			TLSClientConfig: &tls.Config{RootCAs: upstreamPool, ServerName: "127.0.0.1"},
		},
		Leafs:   ca.NewLeafManager(testCA),
		Tunnels: NewTunnelRegistry(),
		Logger:  discardLogger(),
	}

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := NewTransparentListener(inner, h, ctx)
	t.Cleanup(func() { l.Close() })

	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)

	// A real transparently-redirected client: dials the proxy directly (no
	// CONNECT) and TLS-handshakes with the real destination's hostname as
	// SNI, offering ALPN h2 like most modern HTTPS clients do.
	rawConn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		RootCAs:    clientPool,
		ServerName: transparentTestHost,
		NextProtos: []string{"h2", "http/1.1"},
	})
	t.Cleanup(func() { tlsConn.Close() })
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if got := tlsConn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Errorf("negotiated protocol = %q, want %q", got, "http/1.1")
	}

	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Api-Key", "client-value")
	req.Host = transparentTestHost
	if err := req.Write(tlsConn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if string(body) != "ok" {
		t.Errorf("body = %q, want %q", body, "ok")
	}
	if received.Get("X-Api-Key") != "rule-value" {
		t.Errorf("upstream received X-Api-Key = %q, want %q", received.Get("X-Api-Key"), "rule-value")
	}
}

func TestTransparentTLS_NoSNIIsRejected(t *testing.T) {
	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	h := &Handler{
		Rules:   newTestEngine(t, &config.RawRules{}),
		Leafs:   ca.NewLeafManager(testCA),
		Tunnels: NewTunnelRegistry(),
		Logger:  discardLogger(),
	}

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := NewTransparentListener(inner, h, ctx)
	t.Cleanup(func() { l.Close() })

	rawConn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { rawConn.Close() })

	// InsecureSkipVerify (rather than a RootCAs/ServerName pair) is what
	// lets crypto/tls build and send a real ClientHello with no SNI
	// extension: with ServerName unset and InsecureSkipVerify unset, the
	// client refuses locally in makeClientHello before writing a single
	// byte to the wire, which would make this test vacuous — it'd pass
	// even if serveTransparentTLS's no-SNI rejection were completely
	// broken. Skipping verification is safe here because the test only
	// cares that the handshake fails; there's no server response to trust.
	tlsConn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true}) // no ServerName set
	err = tlsConn.Handshake()
	if err == nil {
		t.Fatal("handshake succeeded, want it rejected for missing SNI")
	}
	// Guard against this test silently degrading into "the peek deadline
	// just closed the connection" (which would also make Handshake fail,
	// but for the wrong reason, and wouldn't actually exercise
	// GetConfigForClient's rejection at all): the failure must be a
	// genuine protocol-level rejection, not a timeout.
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("handshake failed with a deadline-exceeded error (%v), want a protocol-level rejection from GetConfigForClient", err)
	}
}

// TestTransparentTLS_PanicInHandlingDoesNotCrashProcess exercises a real
// (not artificially injected) panic path: a nil *rules.Engine, which
// panics on Lookup exactly like a misconfigured Handler would. It's
// reached only once TLS termination and the tunnel loop are already
// underway — precisely the call chain (classify -> serveTransparentTLS ->
// serveTunnel -> serveTunnelRequest) that has no recover anywhere else,
// unlike the CONNECT path which is covered by ServeHTTP's. If classify's
// recover (transparent.go) is removed, this test crashes the whole test
// binary instead of failing cleanly.
func TestTransparentTLS_PanicInHandlingDoesNotCrashProcess(t *testing.T) {
	testCA, err := ca.Generate()
	if err != nil {
		t.Fatalf("ca.Generate: %v", err)
	}
	h := &Handler{
		Rules:   nil, // deliberately misconfigured: (*rules.Engine)(nil).Lookup panics
		Leafs:   ca.NewLeafManager(testCA),
		Tunnels: NewTunnelRegistry(),
		Logger:  discardLogger(),
	}

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := NewTransparentListener(inner, h, ctx)
	t.Cleanup(func() { l.Close() })

	rawConn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { rawConn.Close() })

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	tlsConn := tls.Client(rawConn, &tls.Config{
		RootCAs:    clientPool,
		ServerName: transparentTestHost,
	})
	t.Cleanup(func() { tlsConn.Close() })
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.Host = transparentTestHost
	if err := req.Write(tlsConn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	// The panic happens server-side while handling this request, with no
	// response ever written. The client should observe the connection
	// close (not hang, not a clean response) — proof the panic was
	// recovered and the conn cleaned up, rather than the test process
	// simply crashing (which this test can't directly assert, but a crash
	// would abort the whole `go test` run rather than report a failure
	// here).
	tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1)
	if _, err := tlsConn.Read(buf); err == nil {
		t.Fatal("read succeeded, want the connection closed after the server-side panic")
	}
}
