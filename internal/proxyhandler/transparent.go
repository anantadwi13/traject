package proxyhandler

import (
	"bytes"
	"net"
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
