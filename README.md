# traject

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

Or, to build `traject` plus the e2e-test-support binaries
(`e2e/cmd/echoserver`, `e2e/cmd/gentestcert`) in one step:
```bash
make build
```

`TRAJECT_DATA_DIR` defaults to `~/.traject` if unset. On first run,
traject creates that directory and generates a CA (`ca.crt`, `ca.key`)
inside it if one doesn't already exist.

## Configuration

`{data_dir}/config.yaml` (read once at startup):
```yaml
listen_addr: ":8080"
ca_cert_file: ""              # optional override; default: {data_dir}/ca.crt
ca_key_file: ""                # optional override; default: {data_dir}/ca.key
upstream_ca_dir: ""            # optional; extra trusted CAs for verifying upstream TLS
reload_interval_seconds: 5     # how often rules.yaml is polled for changes
```

`{data_dir}/rules.yaml` (hot-reloaded, polled every `reload_interval_seconds`):
```yaml
rules:
  - match: "*.example.com"      # single-level wildcard subdomain match
    headers:
      X-Api-Key: "abc123"
  - match: "api.internal.com"   # exact hostname match
    headers:
      Authorization: "Bearer xyz"
      X-Env: "staging"
```

`*.example.com` matches exactly one extra label: `foo.example.com`
matches, but `example.com` and `a.b.example.com` do not. Give the apex
domain (or a deeper level) its own rule if it should also match.
Hostnames are matched case-insensitively.

Rule headers always overwrite any client-supplied header of the same
name. When multiple rules could match a host, the most specific one wins
(exact match, then the longest matching wildcard).

## Security

traject attaches configured credentials (API keys, bearer tokens) to
outbound requests on behalf of whoever connects to it, and it has **no
built-in client authentication**. Anyone who can reach the listening port
can have traject attach your secrets to their own requests to any host
matching a configured rule.

- **Bind it to a trusted interface and firewall it.** The default
  `listen_addr: ":8080"` binds *all* interfaces. Set `listen_addr` to a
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
