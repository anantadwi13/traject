# traject — Path/Method Access Control & Response Header Injection

Date: 2026-08-29
Status: Approved for implementation planning

## 1. Goal

Extend `traject`'s rules from domain-only header injection to full request
matching on **protocol, host, path, and method**, with each matching rule
able to either **allow** (optionally injecting request and/or response
headers) or **reject** (return `403 Forbidden` without contacting upstream)
the request. This turns `rules.yaml` from a pure header-rewriting table into
a lightweight access-control policy, while staying backward-compatible in
spirit: a rule that only sets a host and request headers behaves exactly
like today's rules.

This is a breaking change to the `rules.yaml` schema (see §7); there are no
external users of `traject` yet, so no compatibility shim is provided.

## 2. `rules.yaml` Schema

```yaml
default_action: allow   # optional; "allow" (default) or "reject" — used
                         # when no rule below matches a request at all

rules:
  - match:
      proto: https                # optional: "http" or "https"; omitted = both
      host: api.example.com       # required: exact hostname or *.wildcard
      path: /v1/users              # optional: prefix match; omitted = all paths
      methods: [GET, POST]         # optional: omitted = all methods
    action: allow                  # optional: "allow" (default) or "reject"
    inject:                        # optional; omit entirely for a no-op match
      request:
        headers:
          X-Api-Key: abc123
      response:
        headers:
          X-Served-By: traject
```

- `match.host` supports the same exact/`*.`-wildcard matching as today's
  top-level `match` field (single-level wildcard only: `*.example.com`
  matches `foo.example.com`, not `example.com` or `a.b.example.com`).
- `match.path` is a **prefix** match on the request path, boundary-aware:
  `/v1/users` matches `/v1/users` and `/v1/users/123`, but not
  `/v1/usersXYZ`.
- `match.methods` is case-normalized to uppercase; omitted means any method.
- `match.proto` is `"http"` or `"https"`; omitted means either.
- A rule with neither `action` nor `inject` is valid: it matches (and its
  pattern is logged, see §6) but has no effect on the request — useful for
  dry-running a rule's match conditions against real traffic before adding
  enforcement or header injection.
- `default_action` lives in `rules.yaml` (not `config.yaml`) specifically so
  it hot-reloads along with the rules themselves; `config.yaml` is only
  read once at startup.

**Header conflict resolution:** unchanged — `inject.request`/
`inject.response` headers always overwrite (`http.Header.Set`) any
existing header of the same name on that side.

**Precedence:** rules are evaluated **in file order**; the first rule whose
`proto`+`host`+`path`+`methods` all match the request wins outright — no
merging across rules. This replaces today's specificity-based domain
resolution (exact-host-beats-wildcard, longer-wildcard-beats-shorter)
uniformly across the whole match, not just the host: **existing
`rules.yaml` files that rely on wildcard specificity independent of rule
order must be reordered** (most-specific rules first) when migrating. If no
rule matches at all, `default_action` applies.

## 3. Config Types (`internal/config`)

```go
type Matcher struct {
    Proto   string   `yaml:"proto,omitempty"`
    Host    string   `yaml:"host"`
    Path    string   `yaml:"path,omitempty"`
    Methods []string `yaml:"methods,omitempty"`
}

type InjectSpec struct {
    Headers map[string]string `yaml:"headers,omitempty"`
}

type InjectRule struct {
    Request  *InjectSpec `yaml:"request,omitempty"`
    Response *InjectSpec `yaml:"response,omitempty"`
}

type RawRule struct {
    Match  Matcher     `yaml:"match"`
    Action string      `yaml:"action,omitempty"`
    Inject *InjectRule `yaml:"inject,omitempty"`
}

type RawRules struct {
    DefaultAction string    `yaml:"default_action,omitempty"`
    Rules         []RawRule `yaml:"rules"`
}
```

`LoadRules` is otherwise unchanged (missing file → empty `RawRules`, no
error). Validation of `action`/`default_action` values and match fields
happens in `rules.Compile` (§4), not here — `config` stays pure
types+loading per the existing architecture split.

## 4. Rules Engine (`internal/rules`)

```go
type Action int
const (
    ActionAllow Action = iota
    ActionReject
)

type Decision struct {
    Action          Action
    RequestHeaders  http.Header
    ResponseHeaders http.Header
    Pattern         string // matched rule's host pattern, "" if only default_action applied
}

type compiledRule struct {
    proto      string              // "", "http", or "https"
    host       string              // normalized exact host, or ""
    hostSuffix string              // normalized ".suffix" for a *.wildcard host, or ""
    path       string              // normalized prefix, "" = any
    methods    map[string]struct{} // empty = any
    action     Action
    requestHeaders  http.Header
    responseHeaders http.Header
    pattern    string
}

type RuleSet struct {
    rules         []compiledRule
    defaultAction Action
}

func Compile(raw *config.RawRules) (*RuleSet, error)

func (rs *RuleSet) Lookup(proto, hostname, path, method string) Decision {
    for _, r := range rs.rules {
        if r.matches(proto, hostname, path, method) {
            return Decision{r.action, r.requestHeaders, r.responseHeaders, r.pattern}
        }
    }
    return Decision{Action: rs.defaultAction}
}
```

- Single ordered slice, linear scan, first full match wins (per §2's
  precedence rule). Considered and rejected: a nested map keyed by
  proto/method to pre-filter candidates — rejected because `path` (prefix)
  and `host` (wildcard) can't be exact map keys, and rules with omitted
  proto/method need to appear in every relevant branch, which reintroduces
  most of the linear scan's complexity while adding real bug surface, for
  no measurable benefit at the realistic rule-set sizes here (tens to low
  hundreds of rules).
- `Compile` returns an error for: unknown `action` value, unknown
  `default_action` value, invalid host match pattern (same validation as
  today), and a required-but-missing `match.host`.
- `Engine` gains the matching `Lookup(proto, hostname, path, method string)
  Decision` signature (§ unchanged otherwise — still an
  `atomic.Pointer[RuleSet]` swap, same reload mechanism).
- Path-prefix matching: normalize by trimming a trailing `/` from the
  configured prefix, then match `reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/")`.

## 5. Proxy Handler Integration (`internal/proxyhandler`)

`InjectHeaders` changes signature to operate on any `http.Header`, not just
a request, so the same function applies both request- and response-side
injection:

```go
func InjectHeaders(h http.Header, ruleHeaders http.Header) {
    for k, v := range ruleHeaders {
        if len(v) == 0 {
            continue
        }
        h.Set(k, v[0])
    }
}
```

Both `handlePlainHTTP` and `serveTunnelRequest` call `Lookup` with a
literal proto (`"http"` / `"https"` respectively, since each handler path is
proto-fixed), plus `r.URL.Path` and `r.Method`:

1. `decision := h.Rules.Lookup(proto, hostname, r.URL.Path, r.Method)`
2. If `decision.Action == ActionReject`: log the request (status 403,
   `MatchedRule: decision.Pattern`) via the normal `LogRequest` — this is an
   expected policy outcome, not an error — and respond `403 Forbidden`
   **without calling `RoundTrip`**. In the CONNECT path this writes a raw
   403 via the existing `writeErrorResponse` helper and returns `false`
   (the tunnel stays open for further keep-alive requests; a policy
   rejection is not a connection-level failure).
3. Otherwise: `InjectHeaders(req.Header, decision.RequestHeaders)`, then
   `StripHopByHopHeaders(req.Header)` (unchanged order/logic), forward via
   `RoundTrip`.
4. On the response: `InjectHeaders(resp.Header, decision.ResponseHeaders)`,
   then `StripHopByHopHeaders(resp.Header)` — inject-then-strip, mirroring
   the request side, so a misconfigured rule can never force a hop-by-hop
   header through to the client.
5. Log the request as today, with `MatchedRule: decision.Pattern`.

No changes to CA/TLS handling, byte counting, or shutdown — this feature is
scoped entirely to rule matching and header/response handling.

## 6. Logging

No new fields: `matched_rule` and `status` already communicate a rejection
(`status: 403`) and which rule caused it. A no-op rule (§2) that matches but
takes no action is distinguishable from "no rule matched" by `matched_rule`
being non-empty vs. `-`, which supports rule dry-running before adding
enforcement.

## 7. Migration Notes (breaking change)

| Old | New |
|---|---|
| `match: "api.example.com"` | `match: {host: "api.example.com"}` |
| `headers: {X-Api-Key: abc}` | `inject: {request: {headers: {X-Api-Key: abc}}}` |
| (implicit allow) | `action: allow` (still the default; can be omitted) |
| (no path/method/proto scoping) | omit `match.path`/`match.methods`/`match.proto` to match everything, same as before |
| (specificity-based domain precedence) | rules are evaluated in file order; reorder most-specific rules first |

## 8. Testing Strategy

- **`internal/config`:** parse the new nested schema (valid and invalid
  cases: bad `action`/`default_action` values, missing `match.host`).
- **`internal/rules`:** rewritten `Compile`/`Lookup` tests — proto, host
  (exact + wildcard), path-prefix (including boundary cases like
  `/v1/usersXYZ` not matching `/v1/users`), method matching individually
  and combined; file-order precedence when multiple rules could match the
  same request; `default_action` fallback when nothing matches; a no-op
  rule (no `action`/`inject`) still reports its `Pattern`.
- **`internal/proxyhandler`:** extend the existing `httptest`-based tests
  (both plain-HTTP and CONNECT paths) — reject short-circuits before the
  upstream `httptest.Server` is ever contacted; response headers appear on
  the client-visible response; hop-by-hop headers can't be smuggled through
  via `inject.response`; rejected requests log via `LogRequest`, not
  `LogError`.
- Run with `-race` as today.
- **`e2e`:** add a reject-rule case and a response-header-injection case to
  the existing compose-based suite.

## 9. Project Structure

No new packages or files — this is a schema/behavior extension within the
existing `internal/config`, `internal/rules`, and `internal/proxyhandler`
packages described in `2026-08-29-traject-proxy-design.md` §11.
