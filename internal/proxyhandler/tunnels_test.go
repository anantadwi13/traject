package proxyhandler

import (
	"net"
	"sync"
	"testing"
)

type fakeConn struct {
	net.Conn
	mu     sync.Mutex
	closed bool
}

func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeConn) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func TestTunnelRegistry_CloseAllClosesRegisteredConns(t *testing.T) {
	r := NewTunnelRegistry()
	c1 := &fakeConn{}
	c2 := &fakeConn{}
	r.Add(c1)
	r.Add(c2)

	r.CloseAll()

	if !c1.isClosed() || !c2.isClosed() {
		t.Error("expected both connections to be closed")
	}
}

func TestTunnelRegistry_RemoveExcludesFromCloseAll(t *testing.T) {
	r := NewTunnelRegistry()
	c1 := &fakeConn{}
	r.Add(c1)
	r.Remove(c1)

	r.CloseAll()

	if c1.isClosed() {
		t.Error("expected removed connection not to be closed")
	}
}

func TestTunnelRegistry_ConcurrentAddRemoveIsSafe(t *testing.T) {
	r := NewTunnelRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &fakeConn{}
			r.Add(c)
			r.Remove(c)
		}()
	}
	wg.Wait()
}
