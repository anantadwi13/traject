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
	// line. An empty scheme means a relative-form request line: either a
	// transparently redirected client (which never sends CONNECT or an
	// absolute-URI) or, when TransparentEnabled is false, the ordinary
	// plain-HTTP proxy case.
	proto := "http"
	if s := strings.ToLower(r.URL.Scheme); s != "" {
		proto = s
	}

	// transparent is true only for an origin-form request while
	// TransparentEnabled is set — never for CONNECT (handled elsewhere)
	// or an absolute-URI request (r.URL.Scheme is non-empty above).
	transparent := false
	if h.TransparentEnabled && r.URL.Scheme == "" {
		if hostname == "" {
			// No Host header at all: nothing to rule-match or dial.
			LogRequest(h.Logger, RequestLog{
				Method:      r.Method,
				Scheme:      proto,
				Path:        r.URL.Path,
				Status:      http.StatusBadRequest,
				LatencyMs:   time.Since(start).Milliseconds(),
				RemoteAddr:  r.RemoteAddr,
				Transparent: true,
			})
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		transparent = true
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
			Transparent: transparent,
		})
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	InjectHeaders(r.Header, decision.RequestHeaders)
	StripHopByHopHeaders(r.Header)

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if transparent {
		// Origin-form request: r.URL carries no scheme/host of its own
		// (that's exactly what makes it origin-form), so RoundTrip below
		// would otherwise reject it with "unsupported protocol scheme
		// \"\"". This listener only ever receives plaintext HTTP on this
		// code path — the TLS case is handled entirely by the
		// transparent listener wrapper before http.Server ever sees it
		// (see transparent.go) — so http is always the correct scheme
		// here.
		outReq.URL.Scheme = "http"
		outReq.URL.Host = r.Host
	}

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
		Transparent:   transparent,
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
