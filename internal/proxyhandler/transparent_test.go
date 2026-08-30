package proxyhandler

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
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
