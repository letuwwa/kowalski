# HTTP/HTTPS service identification

HTTP/HTTPS identification is integrated into core orchestration, CLI, API jobs,
saved reports, history, and the React scan workspace. It identifies web protocols
from response evidence; it does not perform vulnerability checks.

## Selecting probes

New CLI/API scans default to SSH on 22, HTTP on 80/8080, and HTTPS on 443/8443.
Only ports included in the TCP selection and observed as open are probed. Set
`http_ports` / `https_ports` to alternate port lists or `[]` to disable. SSH keeps
its existing `service_ports` option. A scanned port cannot select multiple probe
protocols. Selecting probe ports never adds ports to the TCP scan.

```bash
uv run python -m cli.scan 127.0.0.1 --allow-target 127.0.0.1 --ports 8000,8443 --http-ports 8000 --https-ports 8443
# Disable web probes:
uv run python -m cli.scan 127.0.0.1 --allow-target 127.0.0.1 --ports 80 --http-ports none --https-ports none
```

Example API request:

```json
{"target":"web.example.com","ports":[8000,8443],"http_ports":[8000],"https_ports":[8443]}
```

In the frontend, expand **Advanced settings** to edit HTTP and HTTPS identification
ports. Empty fields disable those probes. SSH uses the backend default. Results
show protocol, HTTP status, and advertised server; **Report details** adds redirect
location (plain text, not followed), verified TLS outcome, and raw evidence.
Target history highlights changes to status, server, protocol, or redirect location.
Absent observations and probe failures are not proof that a service disappeared.

## Network behavior and limits

- TCP scanning runs first. Probes reuse the resolved IPv4 snapshot and recheck
  destination scope; they never resolve the hostname again.
- Send one `HEAD / HTTP/1.1` request with the normalized original target in `Host`
  (including non-default ports). No GET fallback, credentials, automatic retries,
  redirects, page downloads, or discovered-target scanning.
- HTTPS establishes TLS using system trust and original-target identity checking.
  Hostnames use SNI; IP targets require a certificate valid for that IP. No insecure
  retry. Self-signed/untrusted certificates produce an error, even if TCP is open.
- One overall TCP-configured timeout covers connection, handshake, request, and
  response, followed by at most 0.2 seconds of close cleanup. Probes run sequentially
  with the configured connection rate limit. API job deadlines still apply.
- Read at most 16 KiB of response headers, accepting complete HTTP/1.0 or HTTP/1.1
  final responses. Fragmented headers are supported. Malformed, oversized,
  incomplete, provisional 1xx, and obsolete folded headers remain unidentified.
  Any bytes received after the first complete header block are discarded.
- Expected failures return `unidentified`, `timeout`, or `error`; cancellation
  propagates and closes resources. Probe failure never rewrites TCP state.

A valid 404 or 405 still identifies HTTP. A `Server` header is optional and
self-reported; it can describe a proxy rather than the origin. High confidence
refers to protocol syntax, not verified software/version identity. An IP-only
request can reach a default virtual host. HTTP/2-only services are outside this
milestone. TLS success is not a complete certificate or TLS security assessment.

## Reports and compatibility

`HTTPServiceObservation` lives in `core/report.py`, extending `ServiceObservation`
with `http_status`, `http_location`, and `tls_established`. The latter is null for
plaintext, false before verified TLS establishment, and true afterward, even if
HTTP identification subsequently fails. Bounded exact/partial header evidence is
base64 encoded. JSON preserves untrusted bytes without interpreting terminal codes.

Reports with web probe selections use schema version 4. Reports with no web probe
selections retain version 3. Existing stored schemas and SSH payloads round-trip
unchanged. HTTP observations and selection options use existing JSON columns:
no new database migration is required. Keep existing migrations applied through
`a62b9d7140ec`. Jobs queued without web options retain disabled web probes.

History compares matching IP/port observations. HTTP metadata changes between
identified responses use `http_changed`; failures use `inconclusive`. Missing
observations never imply closure or removal. Different configurations may change
which evidence is available.

## Development and verification

The standalone `identify_http(ip_address, port, target=..., allowed_targets=(...),
timeout=..., tls=False)` remains independently usable. Its optional verified
`ssl_context` permits private CA trust for direct core callers; it is not exposed
as an API option. Standalone callers manage their own rate/concurrency limits.

Tests use loopback services and controlled DNS, covering parsing, bounds, trust,
SNI/Host, cancellation, orchestration, worker execution, persistence, legacy jobs,
and history. TLS fixtures generate disposable certificates with `openssl` and
skip those TLS tests if it is unavailable.

```bash
uv run pytest tests/core/test_http_identification.py tests/core/test_http_orchestration.py tests/api/test_http_scans.py
npm --prefix frontend test
```

Next possible milestone: HTTP security-header observations. Certificate inventory,
expiry analysis, cookies, technology fingerprinting, and CVE matching remain future
work. This feature teaches HEAD semantics, virtual hosting, TLS trust/SNI, DNS
pinning, bounded asynchronous I/O, and evidence-based protocol identification.

References: [HTTP/1.1 syntax](https://www.rfc-editor.org/rfc/rfc9112.html),
[HEAD semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2), and
[Python TLS verification](https://docs.python.org/3/library/ssl.html#ssl.create_default_context).
