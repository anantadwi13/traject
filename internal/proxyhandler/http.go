package proxyhandler

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/anantadwi13/traject/internal/rules"
)

func (h *Handler) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	hostname := hostOnly(r.Host)

	// A forward proxy also receives absolute-form request URIs ("GET
	// https://host/path HTTP/1.1", with no CONNECT), and RoundTrip below
	// honors r.URL.Scheme — so such a request really is forwarded over
	// HTTPS and must be matched as https, or a client could bypass a
	// `proto: https` rule just by writing the scheme into the request
	// line. An empty scheme means a relative-form request line, i.e. the
	// ordinary plain-HTTP proxy case.
	proto := "http"
	if s := strings.ToLower(r.URL.Scheme); s != "" {
		proto = s
	}

	decision := h.Rules.Lookup(proto, hostname, r.URL.Path, r.Method)

	if decision.Action == rules.ActionReject {
		LogRequest(h.Logger, RequestLog{
			Method:      r.Method,
			Scheme:      proto,
			Host:        hostname,
			Path:        r.URL.Path,
			MatchedRule: decision.Pattern,
			Status:      http.StatusForbidden,
			LatencyMs:   time.Since(start).Milliseconds(),
			RemoteAddr:  r.RemoteAddr,
		})
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	InjectHeaders(r.Header, decision.RequestHeaders)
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

	InjectHeaders(resp.Header, decision.ResponseHeaders)
	StripHopByHopHeaders(resp.Header)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)

	respCounter := &CountingWriter{Writer: w}
	io.Copy(respCounter, resp.Body)

	LogRequest(h.Logger, RequestLog{
		Method:        r.Method,
		Scheme:        proto,
		Host:          hostname,
		Path:          r.URL.Path,
		MatchedRule:   decision.Pattern,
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
