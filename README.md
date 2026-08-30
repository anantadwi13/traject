# traject

> **⚠️ AI-generated code.** This project's code was written by an AI agent.
> It has not received independent security review, and it does a
> MITM-style TLS interception of your own traffic — mistakes here have
> real security consequences. Review the code yourself before trusting it,
> and use at your own risk; it may contain bugs or security issues.

A Go forward proxy that injects or overwrites HTTP headers on outbound
requests, based on rules keyed by destination domain. HTTPS traffic is
intercepted (MITM) using a locally-managed CA, so header injection also
works for encrypted requests.

See `docs/superpowers/specs/2026-08-29-traject-proxy-design.md` for the
full design.

## Build and run

```bash
go build -o traject ./cmd/traject
TRAJECT_DATA_DIR=~/.traject ./traject
```

Flags (all optional):
```
-listen-addr string                  address the proxy listens on (default ":8080")
-ca-cert-file string                 path to the CA certificate (default: {data_dir}/ca.crt)
-ca-key-file string                  path to the CA private key (default: {data_dir}/ca.key)
-upstream-ca-dir string               directory of extra PEM CA certs trusted for upstream connections
-reload-interval-seconds int         how often rules.yaml is polled for changes (default 5)
-audit-log string                    path to write per-request audit log lines to (default: stdout)
-disable-transparent-proxy           disable support for traffic transparently redirected to this
                                      listener (e.g. via iptables, no CONNECT, no client-side proxy
                                      config); enabled by default — set this to revert to serving
                                      only explicit CONNECT/absolute-URI proxy clients
```

Or, to build `traject` plus the e2e-test-support binaries
(`e2e/cmd/echoserver`, `e2e/cmd/gentestcert`) in one step:
```bash
make build
```

`TRAJECT_DATA_DIR` defaults to `~/.traject` if unset. On first run,
traject creates that directory and generates a CA (`ca.crt`, `ca.key`)
inside it if one doesn't already exist.

## Configuration

Proxy-level settings (listen address, CA paths, upstream trust, reload
interval) are set via the CLI flags above.

`{data_dir}/rules.yaml` (hot-reloaded, polled every `-reload-interval-seconds`):
```yaml
default_action: allow           # optional; "allow" (default) or "reject" for unmatched requests

rules:
  - match:
      proto: https                # optional: "http" or "https"; omitted = both
      host: "*.example.com"       # optional: exact hostname or *.wildcard; omitted = any host
      path: /v1/users              # optional: prefix match; omitted = all paths
      path_case_sensitive: false   # optional, default false (case-insensitive prefix match)
      methods: [GET, POST]         # optional: omitted = all methods
    action: allow                  # optional: "allow" (default) or "reject"
    inject:
      request:
        headers:
          X-Api-Key: "abc123"
      response:
        headers:
          X-Served-By: "traject"

  # host-agnostic rule: reject DELETE on any host
  - match:
      methods: [DELETE]
    action: reject
```

`match.host` supports the same wildcard as before (`*.example.com` matches
`foo.example.com`, not `example.com` or `a.b.example.com`), and can be
omitted entirely to match any host. `match.path` is a case-insensitive
prefix match by default (`match.path_case_sensitive: true` opts into
exact-case matching). Rules are evaluated in file order — the first rule
whose `proto`/`host`/`path`/`methods` all match wins, so put more specific
rules earlier in the file. If no rule matches, `default_action` applies
(default `allow`).

A rule with neither `action` nor `inject` is still useful: it matches (and
its position/pattern shows up in `matched_rule` in the request logs) but
has no effect, which is a lightweight way to check a rule's match
conditions against real traffic before adding enforcement.

## Security

traject attaches configured credentials (API keys, bearer tokens) to
outbound requests on behalf of whoever connects to it, and it has **no
built-in client authentication**. Anyone who can reach the listening port
can have traject attach your secrets to their own requests to any host
matching a configured rule.

- **Bind it to a trusted interface and firewall it.** The default
  `-listen-addr ":8080"` binds *all* interfaces. Set `-listen-addr` to a
  specific private address (e.g. `127.0.0.1:8080` for local-only use, or
  a private-network address), and restrict access to just the client
  machines that are supposed to use the proxy. Never expose traject on a
  public interface.
- **Protect `rules.yaml`.** It holds credentials in plaintext; give it
  `chmod 0600` and restrict the data directory to the user running
  traject.
- **Protect `ca.key`.** Anyone holding it can forge certificates that
  every client with the CA installed will trust.

## Installing the CA on client VMs

Clients must trust traject's CA to accept its MITM-generated certificates.
Copy `{data_dir}/ca.crt` from the host running traject to each client VM,
then install it into that VM's trust store:

**Debian/Ubuntu:**
```bash
sudo cp ca.crt /usr/local/share/ca-certificates/traject.crt
sudo update-ca-certificates
```

**RHEL/CentOS/Fedora:**
```bash
sudo cp ca.crt /etc/pki/ca-trust/source/anchors/traject.crt
sudo update-ca-trust
```

**macOS:**
```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ca.crt
```

**Windows (PowerShell, run as Administrator):**
```powershell
Import-Certificate -FilePath ca.crt -CertStoreLocation Cert:\LocalMachine\Root
```

Then point the client at the proxy via the standard proxy environment
variables:
```bash
export HTTP_PROXY=http://<proxy-host>:8080
export HTTPS_PROXY=http://<proxy-host>:8080
```

## Testing

```bash
go test ./... -race
```
Or: `make test`

## End-to-end test (Docker Compose)

```bash
docker compose -f docker-compose.e2e.yml up --build --abort-on-container-exit --exit-code-from e2e-runner
docker compose -f docker-compose.e2e.yml down -v
```
Or: `make e2e-up` / `make e2e-down`
