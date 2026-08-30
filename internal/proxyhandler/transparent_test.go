package proxyhandler

import (
	"bytes"
	"io"
	"net"
	"testing"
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
