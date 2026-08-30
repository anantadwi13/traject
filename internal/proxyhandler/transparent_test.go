package proxyhandler

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

	clientPool := x509.NewCertPool()
	clientPool.AddCert(testCA.Cert)
	tlsConn := tls.Client(rawConn, &tls.Config{RootCAs: clientPool}) // no ServerName set
	if err := tlsConn.Handshake(); err == nil {
		t.Fatal("handshake succeeded, want it rejected for missing SNI")
	}
}
