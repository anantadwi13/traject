package proxyhandler

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestCountingReader_CountsBytesRead(t *testing.T) {
	cr := &CountingReader{Reader: strings.NewReader("hello world")}

	data, err := io.ReadAll(cr)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(data) != "hello world" {
		t.Errorf("data = %q, want %q", data, "hello world")
	}
	if cr.N != int64(len("hello world")) {
		t.Errorf("N = %d, want %d", cr.N, len("hello world"))
	}
}

func TestCountingWriter_CountsBytesWritten(t *testing.T) {
	var buf bytes.Buffer
	cw := &CountingWriter{Writer: &buf}

	n, err := cw.Write([]byte("hello world"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != len("hello world") {
		t.Errorf("Write returned %d, want %d", n, len("hello world"))
	}
	if cw.N != int64(len("hello world")) {
		t.Errorf("N = %d, want %d", cw.N, len("hello world"))
	}
}
