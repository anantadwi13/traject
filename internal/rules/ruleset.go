package rules

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/anantadwi13/traject/internal/config"
)

// RuleSet is an immutable, compiled set of domain-match rules. Create one
// with Compile; use Lookup to find headers for a hostname.
type RuleSet struct {
	exact    map[string]http.Header
	wildcard []wildcardRule // sorted by specificity, most specific first
}

type wildcardRule struct {
	pattern string // original pattern, e.g. "*.example.com", for logging
	suffix  string // ".example.com"
	headers http.Header
}

// Compile builds a RuleSet from raw rule definitions. It returns an error
// if any rule's match pattern is invalid.
func Compile(raw *config.RawRules) (*RuleSet, error) {
	rs := &RuleSet{exact: make(map[string]http.Header)}

	for _, r := range raw.Rules {
		headers := make(http.Header, len(r.Headers))
		for k, v := range r.Headers {
			headers.Set(k, v)
		}

		// Hostnames are case-insensitive: normalize the configured pattern
		// so it can be compared against the equally-normalized hostname
		// from the request (see Lookup).
		match := strings.ToLower(r.Match)

		if strings.HasPrefix(match, "*.") {
			suffix := match[1:] // ".example.com"
			if suffix == "." {
				return nil, fmt.Errorf("invalid wildcard match %q: no domain after \"*.\"", r.Match)
			}
			rs.wildcard = append(rs.wildcard, wildcardRule{
				pattern: r.Match,
				suffix:  suffix,
				headers: headers,
			})
			continue
		}

		if strings.Contains(match, "*") {
			return nil, fmt.Errorf("invalid match %q: wildcard must be a single leading \"*.\" segment", r.Match)
		}

		rs.exact[match] = headers
	}

	sort.Slice(rs.wildcard, func(i, j int) bool {
		return len(rs.wildcard[i].suffix) > len(rs.wildcard[j].suffix)
	})

	return rs, nil
}

// Lookup returns the headers for the most specific rule matching hostname,
// the pattern string that matched, and whether any rule matched.
func (rs *RuleSet) Lookup(hostname string) (http.Header, string, bool) {
	if headers, ok := rs.exact[hostname]; ok {
		return headers, hostname, true
	}

	for _, w := range rs.wildcard {
		if matchesWildcard(hostname, w.suffix) {
			return w.headers, w.pattern, true
		}
	}

	return nil, "", false
}

// matchesWildcard reports whether hostname is exactly one label deeper
// than suffix (".example.com"). "foo.example.com" matches; the apex
// "example.com" and the deeper "a.b.example.com" do not.
func matchesWildcard(hostname, suffix string) bool {
	if !strings.HasSuffix(hostname, suffix) {
		return false
	}
	label := hostname[:len(hostname)-len(suffix)]
	return label != "" && !strings.Contains(label, ".")
}

// Len returns the total number of rules in the set, for logging.
func (rs *RuleSet) Len() int {
	return len(rs.exact) + len(rs.wildcard)
}
