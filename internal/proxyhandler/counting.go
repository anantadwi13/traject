package proxyhandler

import "io"

// CountingReader wraps an io.Reader and tracks how many bytes have been
// read through it, without buffering.
type CountingReader struct {
	io.Reader
	N int64
}

func (c *CountingReader) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.N += int64(n)
	return n, err
}

// CountingWriter wraps an io.Writer and tracks how many bytes have been
// written through it, without buffering.
type CountingWriter struct {
	io.Writer
	N int64
}

func (c *CountingWriter) Write(p []byte) (int, error) {
	n, err := c.Writer.Write(p)
	c.N += int64(n)
	return n, err
}
