package proxyhandler

import "net/http"

// hopByHopHeaders lists headers that are specific to a single
// transport-level connection and must not be forwarded by a proxy.
var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Transfer-Encoding",
	"TE",
	"Trailer",
	"Upgrade",
	"Proxy-Authenticate",
	"Proxy-Authorization",
}

// InjectHeaders overwrites h with ruleHeaders. Existing headers of the
// same name are replaced. Used for both a request's headers (rule
// request-side injection) and a response's headers (rule response-side
// injection) — the caller decides which http.Header to pass.
func InjectHeaders(h http.Header, ruleHeaders http.Header) {
	for k, v := range ruleHeaders {
		if len(v) == 0 {
			continue
		}
		h.Set(k, v[0])
	}
}

// StripHopByHopHeaders removes headers that must not be forwarded past a
// single connection hop.
func StripHopByHopHeaders(h http.Header) {
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}
