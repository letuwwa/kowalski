# HTTP/HTTPS service identification

Status: a standalone identifier is implemented in `core/services/http.py`.
It is not connected to ScannerService, CLI, API jobs, persistence, history, or the
frontend yet. Normal scans still identify SSH only. Frontend CI remains deferred.

## Standalone identifier

Call `identify_http(ip_address, port, target=..., allowed_targets=(...),
timeout=..., tls=False)` from async code. It sends one HEAD request to the scoped
numeric IPv4 destination. Set `tls=True` for HTTPS. It performs no DNS resolution,
redirect following, retry, credential submission, or body processing.

It returns `HTTPServiceObservation`, a frozen extension of `ServiceObservation`,
with the existing identification fields plus `http_status`, `http_location`, and
`tls_established`. Its inherited `to_dict()` includes these fields. This result is
not yet supported by the database reconstruction adapter; report integration and
schema compatibility are a separate next step.

The implementation enforces a 16 KiB response-header cap and one overall timeout
for connection, TLS handshake, request, and response. Closing a connection has a
separate bounded cleanup allowance of 0.2 seconds. Exact received header bytes,
or partial evidence on failure, are base64 encoded. Bytes after the first header
block are discarded. HTTP/1.0 and HTTP/1.1 final responses are supported; provisional
1xx responses and obsolete folded headers are conservatively left unidentified.

TLS uses system certificate trust and verifies the original target identity.
An optional `ssl_context` can supply private CA trust, but must retain certificate
and hostname verification. `tls_established` is null for plaintext, false before
a verified TLS connection, and true after one (even if HTTP later fails).

Each call makes at most one connection and closes it on completion or cancellation.
The caller must bound concurrency/rate across calls and select already-open ports;
those orchestration responsibilities are not part of this standalone function.

Tests use loopback HTTP/TLS servers. TLS fixtures generate disposable certificates
with `openssl`; those TLS tests skip if it is unavailable. Run:
`uv run pytest tests/core/test_http_identification.py`.

## Purpose

An open TCP port proves that a connection was accepted. It does not prove that
HTTP is running, even on port 80 or 443. The next milestone will recognize web
services from an actual HTTP response and retain the evidence in scan reports.
This helps inventory web-facing services before later security checks.

## Intended scan integration

1. Run the existing TCP scan first. Probe only explicitly selected ports observed
   as open, using the same resolved IPv4 snapshot and rechecking destination scope.
2. Send one `HEAD / HTTP/1.1` request. HEAD asks for response metadata without a
   response body. Include the original normalized target in `Host`, with the port
   when non-default, so hostname-based virtual hosts receive the correct request.
3. For HTTPS, establish TLS first, using the original hostname for server-name
   indication (SNI) and certificate identity verification, while connecting to the
   pinned IP. Keep certificate verification enabled; no insecure retry.
4. Parse a complete, valid HTTP/1.0 or HTTP/1.1 response header block. Collect
   status, optional advertised `Server`, optional redirect `Location`, protocol,
   and bounded raw response evidence. Record successful TLS establishment when
   applicable. A valid 404 or 405 still identifies HTTP.
5. Record redirect destinations without following them. Do not fetch page bodies,
   retry with GET, send credentials, or probe additional discovered destinations.

Suggested defaults are HTTP on 80/8080 and HTTPS on 443/8443, intersected with the
user's TCP port selection. Allow alternate ports and disabling each probe type.
Before integration, settle option names, overlapping SSH/HTTP/HTTPS selections,
exact limits, and how the frontend exposes these options. Do not silently guess a
protocol from a port number or add ports to a scan.

## Reliability and evidence

Use one overall timeout per probe covering connection, TLS, request, and response;
bound received bytes and probe concurrency, respect the connection rate limit,
and close resources on success, failure, and cancellation. The standalone header
cap is 16 KiB. Preserve partial evidence on timeout or malformed responses.

Protocol recognition can have high confidence when supported by a valid response.
The `Server` header is optional, self-reported, and may describe a proxy. It is not
proof of product identity, version, or vulnerability. A timeout, malformed reply,
HEAD incompatibility, or rejected certificate leaves identification inconclusive;
none changes the earlier TCP observation to closed. An IP-only scan may see a
default virtual host. HTTP/2-only services are outside this initial milestone.

Certificate verification failure is a probe error, not a complete TLS assessment.
Certificate inventory, expiry checks, security headers, cookies, technology
fingerprinting, and CVE matching remain separate future features.

## Implementation plan for a later session

- Done: independent async HTTP/HTTPS identifier using Python networking and TLS
  libraries. Next: extend orchestration alongside SSH.
- Extend structured observations and configuration while preserving older reports
  and queued jobs. Review schema/version compatibility before changing fields.
- Carry explicit options through CLI, API validation, and workers; persist through
  the existing report adapter. Review whether a migration is actually necessary.
- Present protocol/status/evidence in existing results and report details. Extend
  history comparisons for HTTP metadata without treating absent evidence as
  service removal or making vulnerability claims.
- Test with local HTTP and TLS fixtures: fragmented/malformed/oversized headers,
  redirects without follow-up connections, missing Server, valid error statuses,
  trusted/untrusted certificates, SNI/Host, pinned IPs, scope rejection, timeouts,
  cancellation cleanup, persistence, legacy reports, and history differences.

## Concepts to learn

HTTP request/response syntax and HEAD semantics; virtual hosting and Host headers;
TLS handshakes, certificate trust and SNI; DNS pinning; bounded asynchronous I/O;
and the difference between observed protocol evidence and inferred software identity.

References: [HTTP/1.1 message syntax](https://www.rfc-editor.org/rfc/rfc9112.html),
[HEAD semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2), and
[Python TLS verification](https://docs.python.org/3/library/ssl.html#ssl.create_default_context).
