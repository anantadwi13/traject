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

// InjectHeaders overwrites req's headers with ruleHeaders. Existing
// client-supplied headers of the same name are replaced.
func InjectHeaders(req *http.Request, ruleHeaders http.Header) {
	for k, v := range ruleHeaders {
		if len(v) == 0 {
			continue
		}
		req.Header.Set(k, v[0])
	}
}

// StripHopByHopHeaders removes headers that must not be forwarded past a
// single connection hop.
func StripHopByHopHeaders(h http.Header) {
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}
