package rules

import (
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/anantadwi13/traject/internal/config"
)

// Action is the effect a matched rule (or the configured default) has on
// a request.
type Action int

const (
	ActionAllow Action = iota
	ActionReject
)

// Decision is the result of looking up a request against a RuleSet.
type Decision struct {
	Action          Action
	RequestHeaders  http.Header
	ResponseHeaders http.Header
	Pattern         string // e.g. "#3 https api.example.com /v1/users [GET,POST]"; "" if only the default action applied
}

type compiledRule struct {
	proto             string // "", "http", or "https"
	host              string // normalized exact host, or "" (any host, if hostSuffix also "")
	hostSuffix        string // normalized ".suffix" for a *.wildcard host, or ""
	path              string // normalized, lowercased-unless-case-sensitive prefix; "" = any
	pathCaseSensitive bool
	methods           map[string]struct{} // empty = any
	action            Action
	requestHeaders    http.Header
	responseHeaders   http.Header
	pattern           string
}

// RuleSet is an immutable, compiled, ordered list of rules. Create one
// with Compile; use Lookup to find the decision for a request.
type RuleSet struct {
	rules         []compiledRule
	defaultAction Action
}

// Compile builds a RuleSet from raw rule definitions, in file order. It
// returns an error if any rule's action, the top-level default_action, a
// rule's proto, or a rule's host match pattern is invalid.
func Compile(raw *config.RawRules) (*RuleSet, error) {
	defaultAction, err := parseAction(raw.DefaultAction, ActionAllow)
	if err != nil {
		return nil, fmt.Errorf("default_action: %w", err)
	}

	rs := &RuleSet{defaultAction: defaultAction}

	for i, r := range raw.Rules {
		cr, err := compileRule(i, r)
		if err != nil {
			return nil, fmt.Errorf("rule #%d: %w", i+1, err)
		}
		rs.rules = append(rs.rules, cr)
	}

	return rs, nil
}

func compileRule(index int, r config.RawRule) (compiledRule, error) {
	action, err := parseAction(r.Action, ActionAllow)
	if err != nil {
		return compiledRule{}, err
	}

	cr := compiledRule{
		proto:             strings.ToLower(r.Match.Proto),
		pathCaseSensitive: r.Match.PathCaseSensitive,
		action:            action,
		requestHeaders:    http.Header{},
		responseHeaders:   http.Header{},
	}

	if cr.proto != "" && cr.proto != "http" && cr.proto != "https" {
		return compiledRule{}, fmt.Errorf("invalid proto %q: must be \"http\" or \"https\"", r.Match.Proto)
	}

	host := strings.ToLower(r.Match.Host)
	if host != "" {
		if strings.HasPrefix(host, "*.") {
			suffix := host[1:] // ".example.com"
			if suffix == "." {
				return compiledRule{}, fmt.Errorf("invalid wildcard match %q: no domain after \"*.\"", r.Match.Host)
			}
			cr.hostSuffix = suffix
		} else if strings.Contains(host, "*") {
			return compiledRule{}, fmt.Errorf("invalid match %q: wildcard must be a single leading \"*.\" segment", r.Match.Host)
		} else {
			cr.host = host
		}
	}

	path := r.Match.Path
	if !cr.pathCaseSensitive {
		path = strings.ToLower(path)
	}
	cr.path = strings.TrimSuffix(path, "/")

	if len(r.Match.Methods) > 0 {
		cr.methods = make(map[string]struct{}, len(r.Match.Methods))
		for _, m := range r.Match.Methods {
			cr.methods[strings.ToUpper(m)] = struct{}{}
		}
	}

	if r.Inject != nil {
		if r.Inject.Request != nil {
			for k, v := range r.Inject.Request.Headers {
				cr.requestHeaders.Set(k, v)
			}
		}
		if r.Inject.Response != nil {
			for k, v := range r.Inject.Response.Headers {
				cr.responseHeaders.Set(k, v)
			}
		}
	}

	cr.pattern = formatPattern(index+1, r.Match)

	return cr, nil
}

func parseAction(raw string, def Action) (Action, error) {
	switch strings.ToLower(raw) {
	case "":
		return def, nil
	case "allow":
		return ActionAllow, nil
	case "reject":
		return ActionReject, nil
	default:
		return 0, fmt.Errorf("invalid action %q: must be \"allow\" or \"reject\"", raw)
	}
}

// formatPattern builds the logged representation of a rule: its 1-based
// file position followed by proto/host/path/methods, with "*" standing
// in for any omitted (match-anything) dimension. E.g. a rule matching
// only DELETE at file position 5 renders as "#5 * * * [DELETE]". Values
// are shown as originally written (not the internally-normalized
// comparison form), since this is for human-facing logs.
func formatPattern(n int, m config.Matcher) string {
	proto := "*"
	if m.Proto != "" {
		proto = strings.ToLower(m.Proto)
	}
	host := "*"
	if m.Host != "" {
		host = strings.ToLower(m.Host)
	}
	path := "*"
	if m.Path != "" {
		path = m.Path
	}
	methods := "*"
	if len(m.Methods) > 0 {
		upper := make([]string, len(m.Methods))
		for i, meth := range m.Methods {
			upper[i] = strings.ToUpper(meth)
		}
		methods = strings.Join(upper, ",")
	}
	return "#" + strconv.Itoa(n) + " " + proto + " " + host + " " + path + " [" + methods + "]"
}

// Lookup returns the decision for a request: the first rule (in file
// order) whose proto, host, path, and method all match, or the
// configured default action if none do. proto, hostname, method and
// reqPath are normalized here, so callers can pass a request's values
// verbatim.
func (rs *RuleSet) Lookup(proto, hostname, reqPath, method string) Decision {
	proto = strings.ToLower(proto)
	hostname = strings.ToLower(hostname)
	method = strings.ToUpper(method)
	reqPath = normalizePath(reqPath)

	for _, r := range rs.rules {
		if r.matches(proto, hostname, reqPath, method) {
			return Decision{
				Action:          r.action,
				RequestHeaders:  r.requestHeaders,
				ResponseHeaders: r.responseHeaders,
				Pattern:         r.pattern,
			}
		}
	}

	return Decision{Action: rs.defaultAction}
}

// normalizePath collapses "//" and "/./" and resolves "/../" in a
// request path. Go's net/http server hands a raw Handler the path exactly
// as the client wrote it (only ServeMux cleans paths), so without this a
// client could slip past a `path: /admin` reject rule with
// "/public/../admin" — which an upstream that does normalize (nginx,
// Apache, most app frameworks) then serves as /admin. Only the
// rule-matching input is normalized; the forwarded request keeps its
// original path.
func normalizePath(reqPath string) string {
	if reqPath == "" {
		return ""
	}
	return path.Clean(reqPath)
}

func (r *compiledRule) matches(proto, hostname, reqPath, method string) bool {
	if r.proto != "" && r.proto != proto {
		return false
	}
	if !r.hostMatches(hostname) {
		return false
	}
	if !r.pathMatches(reqPath) {
		return false
	}
	if len(r.methods) > 0 {
		if _, ok := r.methods[method]; !ok {
			return false
		}
	}
	return true
}

func (r *compiledRule) hostMatches(hostname string) bool {
	if r.host == "" && r.hostSuffix == "" {
		return true
	}
	if r.host != "" {
		return hostname == r.host
	}
	return matchesWildcard(hostname, r.hostSuffix)
}

func (r *compiledRule) pathMatches(reqPath string) bool {
	if r.path == "" {
		return true
	}
	if !r.pathCaseSensitive {
		reqPath = strings.ToLower(reqPath)
	}
	return reqPath == r.path || strings.HasPrefix(reqPath, r.path+"/")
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
	return len(rs.rules)
}
