# Owned proxy and HTTPS transport regression

The `owned-plaintext-proxy.v1` first-party test pack advances #97 by exercising
the actual existing Quick Scan through a finite server-side intermediary. It adds
no scanner flag, proxy configuration, runtime capability, authentication, transport,
Finding rule or reachability inference. NativeHTTP and all existing scope/policy,
job/executor, evidence and model contracts stay unchanged. No third-party proxy,
ModSecurity/OWASP CRS, WAF fingerprint, HTTPS/TLS or bypass claim is made.

## Independent target and source oracle

[`oracle.v1.json`](../labs/targets/proxy-regression/oracle.v1.json) is handwritten
before product interpretation. It records the exact first-party profile,
frontend/backend versions, plaintext/literal-loopback configuration, fixed backend
route and expected status/request/job/model facts. The standard-library helper
owns two different ephemeral `127.0.0.1` listeners. Backend hits are counted at the
backend handler, independently of the scanner's status, summary or saved model.
No real credentials are used. Known synthetic header, reason, cookie and body
markers test the existing discard-only privacy contract.

| Case        | Frontend status     | Independently observed backend hits               | Product outcome                                                 |
| ----------- | ------------------- | ------------------------------------------------- | --------------------------------------------------------------- |
| Transparent | 200                 | One fixed `/owned-resource` request returning 200 | Completed endpoint observation                                  |
| Deny        | 403                 | None                                              | Completed endpoint observation, no Finding or BLOCKED inference |
| Redirect    | 302                 | None, including no redirected request             | Completed frontend observation; Location is not followed        |
| Rewrite     | 429                 | One fixed request actually returning 200          | Record frontend 429 without inventing a backend fact            |
| Stall       | No complete headers | None                                              | Failed timeout with original fixed-code acquisition             |

The frontend never interprets a request as an upstream URL or forwards an arbitrary
path. Only the transparent/rewrite routes issue the one fixed backend GET. Its
destination is the listener created by this test. The redirect points to the
separately counted backend listener so accidental redirect following is observable.
The stalled handler is released during teardown, with a finite fallback wait.
Unknown fixture routes do not create a new forwarding target.

Fixture-only direct requests independently verify the four finite response/hit
cases alongside actual installed product runs. Those requests establish
test ground truth; they are not product acquisitions or authorization records.
Test-only backend counters never become Core observations or execution grants.

## Actual product boundaries

Create the workspace and explicit scope through ordinary `1337 workspace create`
and `1337 scope create`. Only the caller-selected frontend URLs and literal IP are
registered/allowed, with explicit owner, consent reference and validity interval.
`1337 scan quick` requires ordinary `--approve-safe-http`, exact `--target` values
and existing finite request/overall/interval limits. No proxy-specific flag or
ambient proxy setting is involved. Ordinary unknown-consent, exclusion and missing
SAFE-permission cases must contact neither frontend nor backend.

The installed console uses the unchanged chain:

```text
QuickScan → NativeDiscoveryProvider → PolicyEngine/GovernedLocalExecutor
         → packaged NativeHTTP worker → original safe stdout evidence
         → canonical model Save → workspace references → verified reopen
```

Each successful response produces only the frontend's existing Host, Port, Service
and Endpoint identities and attributable status observation. Preserve the strict
schema-one native HTTP record, original `native.http` source/version/execution
manifest, job state/event cursor, full model revision and workspace evidence pins.
No response header/reason/body/cookie marker may enter stdout, original acquisition
bytes, saved model, workspace metadata or events. The endpoint remains observed
when its status is 403, 302 or 429. That does not confirm a vulnerability, backend
access or BLOCKED technical reachability, and creates no `RELATED_TO` transition.

A timeout retains the actual safe failure record and failed job, with no fabricated
successful endpoint. In a two-frontend sequence, an earlier actually persisted
response survives a later timeout; both original acquisitions remain independently
verifiable. Reopening the workspace verifies saved model/evidence without contacting
either listener. Error/redirect status is never a reason to widen registered scope,
request another URL, retry or assert global completeness.

Each installed-console case writes a uniquely named, no-clobber test evidence
packet under the existing ignored `functional-evidence/proxy-regression/` directory,
retained by the existing CI evidence upload. It records the exact oracle and
helper/production source SHA-256 digests, first-party frontend/backend versions
and full configuration, Python runtime version, original product
summary/manifests/safe records and explicitly labelled test-only hit observations.
Packets are retained before oracle comparisons, including a test that deliberately
fails a comparison and verifies the preserved actual result. There are no
fabricated WAF versions, fingerprints or scanner findings.

## Focused execution and lifecycle

```bash
uv run --locked --extra dev python -m pytest -n 2 --no-cov -q \
  tests/contract/test_proxy_regression_contract.py \
  tests/integration/test_proxy_regression_workflow.py \
  tests/e2e/test_proxy_regression_cli.py
```

Every case owns separate ephemeral ports, local workspace, server/handler threads
and product subprocesses. Listeners are shut down and closed, waiting handlers
are released and all owning threads are joined even on failure. The existing
governed executor owns worker termination/reaping. This pack shares no Compose
lifecycle, fixed port or mutable target and can run with the independent xdist
pool; no shared-resource `serial` marker is required. Nothing targets the Internet,
LAN services or a pre-existing proxy. No Docker/provider download is needed.

This is ordinary regression coverage under existing ADRs
[0036](adr/0036-bounded-native-http-discovery.md) and
[0037](adr/0037-bounded-quick-scan-cli.md), not a new runtime architecture.
The original plaintext fixture covers the five routes above. Separate profiles
below cover trusted HTTPS and a version-pinned CRS intermediary. SOCKS/PAC,
arbitrary proxy routing, WAF fingerprinting, redirect following and generic
backend reachability are outside these profiles.

See [Native discovery](NATIVE_DISCOVERY.md), [Quick Scan](QUICK_SCAN.md),
[functional testing](FUNCTIONAL_TESTING.md) and the existing
[wire contract](../contracts/native-http-record.schema.json).

## Status-only header validation

The status-only worker requires a complete CRLF-delimited header section within
its 16 KiB limit. It accepts repeated field names and requires one line per
field. Obsolete line folding is unsupported. The worker discards header
values. An invalid field line returns the fixed `protocol` error before a
status observation can be recorded. Verification covers the header section
only. [RFC 9112, section 5](https://www.rfc-editor.org/rfc/rfc9112.html#section-5)
· [RFC 9110, section 5.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5)

When a GET response uses `Content-Length` for framing, each nonempty length
must be a decimal numeral. Repeated fields and list members must agree
numerically. At least one length is required when the field is present. Invalid
or conflicting lengths produce the same fixed `protocol` error. Responses
with a `Transfer-Encoding` field and statuses 204 and 304 are outside the
length check. The worker completes its observation once the header section is
valid.
[RFC 9112, section 6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3)
· [RFC 9110, section 8.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6)

## Owned TLS negotiation failures

The companion [`tls-oracle.v1.json`](../labs/targets/proxy-regression/tls-oracle.v1.json)
defines `owned-tls-negotiation-failures.v1`. It exercises the real installed native
worker's default verifying TLS context against a finite loopback wire fixture.
The fixture receives one bounded ClientHello and either sends the fixed fatal
`handshake_failure` alert or waits until teardown/deadline. It owns no certificate,
completes no TLS handshake and handles no HTTPS application request. No production
TLS context, certificate store, authorization or executor environment is modified.

| Case                   | Independent target observation         | Original product outcome                                   |
| ---------------------- | -------------------------------------- | ---------------------------------------------------------- |
| Fatal handshake alert  | One connection and one ClientHello     | Failed provider job, exit 4, safe worker error `tls`       |
| Stalled ClientHello    | One connection and one ClientHello     | Failed timeout job, exit 4, safe worker error `timeout`    |
| HTTP to HTTPS redirect | HTTP 302, zero TLS/backend connections | Completed HTTP frontend observation, exit 0, no TLS object |

The two failures retain the exact original fixed-code record and source/version/
execution manifest without creating model objects, Findings or inferred BLOCKED
reachability. A successful HTTP acquisition preceding either TLS failure remains
saved alongside both original evidence records. Workspace reopen verifies those
records without another connection. Unknown consent, excluded scope and missing
SAFE permission deny before TCP connection or ClientHello.

Direct fixture checks use an independent ordinary verifying TLS client. Installed
CLI checks exercise the actual policy/executor/worker/evidence chain, with a two-
second request budget and the existing eight-second overall limit. This allows
normal platform trust-store initialization while keeping deliberate stalls bounded.
Evidence packets retain the versioned wire configuration, Python/OpenSSL versions,
source digests, original product summary and acquisitions, and explicitly test-only
connection/ClientHello counts. TLS payloads and exception text are not retained.

The listener uses a single three-second deadline for the complete bounded initial
record, short stop-aware read polling and explicit accepted-socket shutdown.
Exception, partial-header and startup-failure tests verify listener/thread cleanup;
unexpected wire/listener failures become fixed fixture-error observations.
These independent fixtures need no installed OpenSSL executable, certificate files,
new dependencies, external host, shared port or retry and use the same focused
pytest selection above.

This profile proves negotiation failure handling and redirect containment only.
It does not establish successful trusted HTTPS, certificate-chain or literal-IP
identity validation, WAF behavior, or a TLS compatibility matrix. Those acceptance
boundaries belong to this negotiation-failure fixture. Independent trusted
HTTPS and CRS cases are described below.

## Owned untrusted certificate rejection

The separate [`tls-certificate-oracle.v1.json`](../labs/targets/proxy-regression/tls-certificate-oracle.v1.json)
defines `owned-tls-untrusted-certificate.v1`. The same finite listener offers an
actual self-signed RSA-2048 certificate with an IP SAN matching `127.0.0.1` and a
pinned validity interval. Its committed key is deliberately public, non-secret
synthetic test material; generation and rotation provenance are documented in the
[fixture README](../labs/targets/proxy-regression/README.md).

An independent default-verifying client must reject this certificate with
`SSLCertVerificationError` code `18`. The owned server separately records one
handshake attempt, one certificate-rejection alert and zero completed handshakes.
It has no HTTPS application handler. The installed Quick Scan must fail with exit
`4`, provider failure and the original safe `tls` acquisition, without successful
endpoint objects or Findings. No trust store, production TLS context, executor
environment or authorization rule changes.

The existing focused test command covers this profile too. Unknown consent,
excluded scope and missing SAFE permission deny before any connection. An earlier
successful HTTP result survives later certificate rejection with both original
acquisitions retained; verified workspace reopen remains offline. Evidence
packets pin the certificate/key bytes, oracle, source and Python/OpenSSL versions.
Invalid certificate configuration fails before listener allocation, and partial
handshake and startup-failure cases verify complete socket/thread cleanup.

This establishes rejection of the particular untrusted certificate by the
installed console. The separate offline tests verify certificate-chain, IP
identity and leaf expiry handling in the worker.

## Offline TLS verification

The worker's existing HTTPS interface is tested with a real OpenSSL handshake
over in-memory buffers and a finite HTTP status fixture. The worker supplies the
literal IP identity. A valid root, intermediate and IP SAN complete verification.
A missing intermediate, an untrusted root, an IP mismatch and an expired leaf
each produce the fixed `tls` record before the worker sends an HTTP request.

The fixture CA is loaded in the test client context only. The tests use no
listener, OS trust-store changes or external executable. They reuse the public
synthetic server test key and checked-in RSA-2048/SHA-256 certificates. The root
and intermediate are valid from 1999 to 2050, the valid peer from 2020 to 2045,
and the expired peer from 2000 to 2001. Both peer certificates declare the
`127.0.0.1` IP SAN. [Fixture certificates](../tests/fixtures/native_http_tls/)

## Installed private-CA HTTPS

The optional `1337 scan quick --tls-ca-der` profile verifies one explicitly
selected loopback HTTPS URL using one public CA certificate supplied as
base64-encoded DER. Register the URL and literal IP in the normal scope and
grant the same SAFE permission. The private anchor applies only to that request.
The worker validates the chain, validity interval and exact IP SAN. It uses a
fresh client context, without changing the OS trust store or accepting a
process-supplied key log destination.

For body-bearing responses the profile requires an unambiguous `Content-Length`
up to 65536 wire bytes. It counts and discards these bytes under the original
deadline. A complete fixed-length response can finish without waiting for a
keep-alive connection to close. Content-coded bodies are counted in their wire
representation. Missing lengths, transfer coding, oversized or truncated input
produce the fixed protocol failure. Statuses 204 and 304 end at the headers.
The regular status-only profile keeps its existing header boundary. Neither
profile follows redirects or decompresses or records bodies.

Installed CLI coverage uses a test-only public CA, intermediate and IP
certificate. Independent server counts distinguish TCP contact, completed TLS
and receipt of the single GET. Untrusted and expired certificates, missing
intermediates, invalid headers, truncated bodies and denied authority retain
distinct outcomes. Opening the saved evidence contacts neither endpoint.

## Optional pinned CRS reverse proxy

The optional Linux/amd64 profile uses Apache 2.4.71 with ModSecurity 2.9.11 and
OWASP CRS 3.3.7. The [package and route oracle](../labs/targets/proxy-regression/crs-oracle.v1.json)
pins the SHA-256 of each Debian package before local extraction. The
[Apache configuration](../labs/targets/proxy-regression/crs-httpd.conf.in)
loads the complete packaged rule set and contains one local access-policy rule
for a harmless named route. The installed Quick Scan makes two ordinary GETs.
A 200 on `/open-sample` reaches the owned backend once. A 403 on
`/held-sample` comes from the explicit local policy and never reaches the
backend. An actual matching CRS log entry identifies the loaded rule-set
version. These are separate observations.

The test runs as a non-root user on Debian 13 amd64. Download the eight
pinned packages from an authenticated Debian archive into a local directory.
The exact names and versions are in the oracle. Set `FUZZY1337_CRS_DEBS` to
the absolute path of that directory and run:

```bash
uv run --locked --extra dev python -m pytest -o addopts='' -q \
  tests/e2e/test_pinned_crs_transport.py
```

With this explicit selection, missing or mismatched package bytes fail before
use. Without a package directory, the optional test reports a skip. The
test starts both listeners on loopback, uses the installed console, verifies
original evidence and backend counters, then stops both services. Each run
retains a JSON packet in `functional-evidence/proxy-regression/` with versions,
package hashes, rendered configuration and its template digest, original
records, backend observations and runtime rule evidence.
