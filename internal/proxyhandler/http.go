package proxyhandler

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

func (h *Handler) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	hostname := hostOnly(r.Host)

	headers, pattern, matched := h.Rules.Lookup(hostname)
	if matched {
		InjectHeaders(r, headers)
	}
	StripHopByHopHeaders(r.Header)

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""

	reqCounter := &CountingReader{Reader: r.Body}
	outReq.Body = io.NopCloser(reqCounter)

	resp, err := h.Transport.RoundTrip(outReq)
	if err != nil {
		LogError(h.Logger, hostname, "upstream_dial", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	StripHopByHopHeaders(resp.Header)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)

	respCounter := &CountingWriter{Writer: w}
	io.Copy(respCounter, resp.Body)

	LogRequest(h.Logger, RequestLog{
		Method:        r.Method,
		Scheme:        "http",
		Host:          hostname,
		MatchedRule:   pattern,
		Status:        resp.StatusCode,
		LatencyMs:     time.Since(start).Milliseconds(),
		RemoteAddr:    r.RemoteAddr,
		RequestBytes:  reqCounter.N,
		ResponseBytes: respCounter.N,
	})
}

// hostOnly strips an optional ":port" suffix from a host[:port] string and
// lowercases the result. Hostnames are case-insensitive, so normalizing
// here (and in rules.Compile) keeps a request for "API.Internal.COM" from
// silently missing a rule configured as "api.internal.com" — a miss that
// would forward the request without its rule headers and log identically
// to a legitimately-unmatched host. Used by both the plain-HTTP and the
// CONNECT path.
func hostOnly(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return strings.ToLower(host)
}
