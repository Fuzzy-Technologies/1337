# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Offline native HTTP endpoint, safe-record, adapter and worker regression contracts."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import ssl
import sys
import traceback
from dataclasses import replace
from pathlib import Path

import pytest

from fuzzy1337 import native_http_worker as worker
from fuzzy1337.adapters import (
    AdapterExecution,
    AdapterHealthState,
    AdapterReport,
    AdapterRequest,
    EvidenceReference,
    ExecutionState,
    ImpactLevel,
)
from fuzzy1337.adapters.native_http import (
    NATIVE_HTTP_CAPABILITY,
    NATIVE_HTTP_MAX_RECORD_BYTES,
    Endpoint,
    EndpointTlsContext,
    NativeHttpAdapter,
    NativeHttpRecordError,
    ParseRecord,
    RequestTimeout,
)

URL = "http://127.0.0.1:8080/health"


def Record(url: str = URL, **changes: object) -> bytes:
    """Produce a non-sensitive synthetic worker record for one explicitly pinned URL."""

    target, address, port, scheme = Endpoint(url)
    fields = {"schema_version": 1, "url": target.value, "address": address, "port": port,
              "scheme": scheme, "status": 200}
    fields.update(changes)
    return json.dumps(fields).encode()


def Request(**changes: object) -> AdapterRequest:
    """Build an approved-shape adapter request without issuing execution authority."""

    target = Endpoint(URL)[0]
    request = AdapterRequest(NATIVE_HTTP_CAPABILITY, target.Reference(), ImpactLevel.SAFE,
                             {"url": URL, "timeout_seconds": 0.1})
    return replace(request, **changes)


def Report(raw: bytes | None = None) -> tuple[NativeHttpAdapter, AdapterReport]:
    """Bind finite synthetic stdout to a recorded successful worker invocation."""

    payload = Record() if raw is None else raw
    reference = EvidenceReference("stdout", "blobs/fixture", hashlib.sha256(payload).hexdigest(),
                                  "application/json", len(payload))
    adapter = NativeHttpAdapter(lambda _: payload)
    report = AdapterReport(adapter.PrepareInvocation(Request()),
                           AdapterExecution(ExecutionState.SUCCEEDED, 0, 0.1), (reference,))
    return adapter, report


@pytest.mark.parametrize("url", [URL, "https://[::1]/", "http://127.0.0.1/"])
def test_EndpointIsCanonicalLiteral(url):
    """Canonical supported addresses need no resolver or inferred destination."""

    target, address, port, scheme = Endpoint(url)
    assert (
        target.value == url and address in {"127.0.0.1", "::1"}
    ), 'Endpoint Is Canonical Literal boundary invariant failed'
    assert (
        1 <= port <= 65535 and scheme in {"http", "https"}
    ), 'Endpoint Is Canonical Literal boundary invariant failed'


@pytest.mark.parametrize("value", [
    None, 1, "a" * 2049, "http://localhost/", "http://0.0.0.0/", "http://224.0.0.1/",
    "http://user:password@127.0.0.1/", "http://127.0.0.1/#fragment",
    "http://127.0.0.1/?token=secret", "ftp://127.0.0.1/", "http://[::%2]/",
    "http://255.255.255.255/", "http://[fe80::1%25eth0]/", "http://[::ffff:127.0.0.1]/",
    "http://127.0.0.1/" + "\u00e9" * 500,
])
def test_EndpointRejectsAmbiguousOrSensitiveInput(value):
    """No alias, query token or unsupported addressing can enter preparation."""

    with pytest.raises(ValueError):
        Endpoint(value)


@pytest.mark.parametrize("url", [
    "http://private-target-token/", "http://127.0.0.1:private-target-token/",
    "http://[private-target-token]/", "http://127.0.0.1/\ud800",
])
def test_EndpointErrorsContainNoUntrustedTargetToken(url):
    """Invalid URL/address/port diagnostics suppress parser text that could expose target tokens."""

    with pytest.raises(ValueError) as captured:
        Endpoint(url)

    diagnostic = "".join(traceback.format_exception_only(captured.type, captured.value))
    assert "private-target-token" not in diagnostic, "Endpoint errors must redact caller tokens"
    assert captured.value.__context__ is None, "Untrusted parser context must not be retained"


@pytest.mark.parametrize("value", [True, None, "1", 0, 0.01, 11, float("nan"), float("inf")])
def test_TimeoutRequiresFiniteHardBounds(value):
    """Invalid deadlines cannot weaken the finite worker request budget."""

    with pytest.raises(ValueError):
        RequestTimeout(value)


def test_TimeoutHugeIntegerIsRejectedWithoutOverflow():
    """Arbitrary-size integers fail finite validation before floating-point conversion."""

    with pytest.raises(ValueError, match="timeout_seconds"):
        RequestTimeout(10 ** 10000)


def test_RecordIntegerDecoderLimitIsTypedAndRedacted():
    """A finite record rejected by Python's numeric decoder remains a typed parser failure."""

    previous = sys.get_int_max_str_digits()

    try:
        sys.set_int_max_str_digits(640)

        with pytest.raises(NativeHttpRecordError):
            ParseRecord(b'{"schema_version":' + b"1" * 700 + b"}", URL)

    finally:
        sys.set_int_max_str_digits(previous)


@pytest.mark.parametrize("payload", [
    b"", b"\xff", b"[]", b"null", b"{}", b'{"schema_version":true}',
    b'{"schema_version":2}', b'{"schema_version":1,"schema_version":1}',
    b'{"schema_version":1,"error":NaN}', b'{"schema_version":1,"error":{}}',
    b'{"schema_version":1,"error":"server secret"}',
    b'{"schema_version":1,"error":"timeout","body":"secret"}',
    b"{" * 1500, b" " * (NATIVE_HTTP_MAX_RECORD_BYTES + 1),
])
def test_RecordGrammarRejectsUnsafeOrAmbiguousPayload(payload):
    """Only the narrow safe output grammar is eligible for persistence."""

    with pytest.raises(NativeHttpRecordError):
        ParseRecord(payload, URL)


@pytest.mark.parametrize("changes", [
    {"url": "http://127.0.0.2/"}, {"address": "127.0.0.2"}, {"port": 80}, {"port": True},
    {"scheme": "https"}, {"status": 199}, {"status": 600}, {"status": True},
    {"body": "secret"}, {"headers": {"Set-Cookie": "secret"}},
])
def test_RecordBindsEveryDestinationAndStatus(changes):
    """Valid JSON cannot substitute unchecked destinations or retained response data."""

    with pytest.raises(NativeHttpRecordError):
        ParseRecord(Record(**changes), URL)


def test_RecordPreservesRedirectAsOneObservation():
    """A redirect status carries no follow-up authority or Location contents."""

    assert (
        ParseRecord(Record(status=302), URL)["status"] == 302
    ), 'Record Preserves Redirect As One Observation boundary invariant failed'
    assert (
        ParseRecord(b'{"schema_version":1,"error":"timeout"}', URL)["error"] == "timeout"
    ), 'Record Preserves Redirect As One Observation boundary invariant failed'


@pytest.mark.parametrize("changes", [
    {"capability": "different"}, {"impact": ImpactLevel.STANDARD},
    {"credential_references": ("credential:test",)}, {"parameters": {}},
    {"target_reference": "target:other"},
])
def test_AdapterRejectsUnauthorizedShape(changes):
    """Finite preparation never accepts raw arguments or unrelated capabilities."""

    with pytest.raises(ValueError):
        NativeHttpAdapter(lambda _: b"").PrepareInvocation(Request(**changes))


def test_AdapterNormalizesActualFactsWithoutFindings():
    """One verified sensor result contributes four objects and three relations."""

    adapter, report = Report()
    result = adapter.NormalizeReport(report)
    assert (
        adapter.CheckHealth().state is AdapterHealthState.AVAILABLE
    ), 'Adapter Normalizes Actual Facts Without Findings boundary invariant failed'
    assert (
        adapter.Descriptor.maximum_impact is ImpactLevel.SAFE
    ), 'Adapter Normalizes Actual Facts Without Findings boundary invariant failed'
    assert (
        report.invocation.timeout_seconds == 2
    ), 'Adapter Normalizes Actual Facts Without Findings boundary invariant failed'
    assert (
        report.invocation.argv[-2:] == (URL, "0.1")
    ), 'Adapter Normalizes Actual Facts Without Findings boundary invariant failed'
    assert report.invocation.argv[:4] == (
        sys.executable, "-I", "-m", "fuzzy1337.native_http_worker",
    ), "Current native worker preparation must isolate workspace module resolution."
    assert (
        not result.findings
    ), 'Adapter Normalizes Actual Facts Without Findings boundary invariant failed'
    assert tuple(item.object_kind for item in result.object_enrichments) == (
        "host", "port", "service", "endpoint",
    ), 'Adapter Normalizes Actual Facts Without Findings boundary invariant failed'
    assert (
        len(result.relation_enrichments) == 3
    ), 'Adapter Normalizes Actual Facts Without Findings boundary invariant failed'


def test_ExactHistoricalReportRemainsReadableWithoutRestoringOldPreparation():
    """Historical normalization preserves old provenance while current launch stays isolated."""

    adapter, report = Report()
    isolated = report.invocation
    legacy = replace(isolated, argv=(sys.executable, "-m", "fuzzy1337.native_http_worker",
                                     URL, "0.1"))
    original = replace(report, invocation=legacy)
    result = adapter.NormalizeReport(original)
    assert result.report.invocation == legacy, "Read-only normalization rewrote old provenance."
    assert result.observations[0].attributes["status"] == 200, "Historical facts were lost."
    assert adapter.PrepareInvocation(Request()) == isolated, (
        "Legacy report interpretation must never restore unsafe current preparation."
    )

    with pytest.raises(NativeHttpRecordError):
        adapter.NormalizeReport(replace(original, invocation=replace(legacy,
            argv=(*legacy.argv, "extra"))))


@pytest.mark.parametrize("case", [
    "failed", "invocation", "empty", "roles", "size", "hash", "error",
])
def test_AdapterRejectsUnprovenSuccess(case):
    """No failed run, substituted invocation or invalid evidence becomes a service fact."""

    adapter, report = Report()

    if case == "failed":
        report = replace(report, execution=AdapterExecution(ExecutionState.FAILED, 1, 0.1))

    elif case == "invocation":
        report = replace(report, invocation=replace(report.invocation, argv=("other",)))

    elif case == "empty":
        report = replace(report, evidence=())

    elif case == "roles":
        report = replace(report, evidence=(replace(report.evidence[0], role="stderr"),))

    elif case == "size":
        report = replace(report, evidence=(replace(report.evidence[0], size_bytes=9999),))

    elif case == "hash":
        report = replace(report, evidence=(replace(report.evidence[0], sha256="0" * 64),))

    else:
        adapter, report = Report(b'{"schema_version":1,"error":"timeout"}')

    with pytest.raises(NativeHttpRecordError):
        adapter.NormalizeReport(report)


class FakeSocket:
    """Finite offline socket fixture; arbitrary secret response bytes stay transient."""

    def __init__(self, chunks: list[bytes], address: str = "127.0.0.1") -> None:
        """Bind finite received chunks and a synthetic peer."""

        self.chunks = chunks
        self.address = address
        self.sent = b""
        self.closed = False
        self.settimeout = self.SetTimeout
        self.connect = self.Connect
        self.getpeername = self.GetPeerName
        self.sendall = self.SendAll
        self.recv = self.Receive
        self.close = self.Close

    def SetTimeout(self, seconds: float) -> None:
        """Require the worker to keep every socket phase bounded."""

        assert seconds > 0, 'settimeout boundary invariant failed'

    def Connect(self, destination: tuple[str, int]) -> None:
        """Assert the worker uses a literal target tuple without resolving a name."""

        assert destination[0] in {"127.0.0.1", "::1"}, 'connect boundary invariant failed'

    def GetPeerName(self) -> tuple[str, int]:
        """Return the synthetic connected peer for destination-binding checks."""

        return self.address, 8080

    def SendAll(self, data: bytes) -> None:
        """Retain only the outbound synthetic request for credential-absence assertions."""

        self.sent = data

    def Receive(self, size: int) -> bytes:
        """Return finite fixture fragments respecting the worker's requested bound."""

        if not self.chunks:
            return b""

        chunk = self.chunks.pop(0)
        result, remainder = chunk[:size], chunk[size:]

        if remainder:
            self.chunks.insert(0, remainder)

        return result

    def Close(self) -> None:
        """Record owned-socket cleanup even after protocol or deadline failure."""

        self.closed = True


def test_WorkerUsesLiteralSocketAndDropsResponseSecrets(monkeypatch):
    """A real worker code path retains status only despite cookies, headers and body markers."""

    connection = FakeSocket([
        b"HTTP/1.1 302 Secret reason\r\nSet-Cookie: secret\r\nset-cookie:\tsecond secret\r\n",
        b"X-Label: visible:\xff \t\r\nX-Empty:\r\n\r\nsecret body\n\x00",
        b"unread body",
    ])
    monkeypatch.setattr(worker.socket, "socket", lambda *args: connection)
    result = worker.Probe(URL, 0.1)
    assert (
        result == json.loads(Record(status=302))
    ), 'Worker Uses Literal Socket And Drops Response Secrets boundary invariant failed'
    assert (
        "secret" not in json.dumps(result).lower()
    ), 'Worker Uses Literal Socket And Drops Response Secrets boundary invariant failed'
    assert (
        b"Authorization" not in connection.sent and b"Cookie" not in connection.sent
    ), 'Worker Uses Literal Socket And Drops Response Secrets boundary invariant failed'
    assert (
        connection.closed and connection.sent.startswith(b"GET /health HTTP/1.1\r\n")
    ), 'Worker Uses Literal Socket And Drops Response Secrets boundary invariant failed'
    assert connection.chunks == [b"unread body"], "Header validation must stop at the terminator"


@pytest.mark.parametrize("chunks", [
    [], [b"not HTTP\r\n\r\n"], [b"HTTP/1.1 100 Continue\r\n\r\n"],
    [b"HTTP/1.1 200 OK\r\n" + b"x" * worker.MAX_HTTP_HEADER_BYTES],
    [b"HTTP/1.1 200 OK\r\nmissing field separator\r\n\r\n"],
    [b"HTTP/1.1 200 OK\r\nX-Name : value\r\n\r\n"],
    [b"HTTP/1.1 200 OK\r\n: value\r\n\r\n"],
    [b"HTTP/1.1 200 OK\r\nX-Name: value\r\n\tcontinued\r\n\r\n"],
    [b"HTTP/1.1 200 OK\r\nX-Name: value", b"\nX-Other: value\r\n\r\n"],
    [b"HTTP/1.1 200 OK\r\nX-Name: value\rrest\r\n\r\n"],
    [b"HTTP/1.1 200 OK\r\nX-Name: value\x00\r\n\r\n"],
    [b"HTTP/1.1 200 OK\r\nX-Name: value\x7f\r\n\r\n"],
])
def test_WorkerRejectsIncompleteUnsupportedOrOversizedHeaders(monkeypatch, chunks):
    """Malformed response text cannot become successful discovery or leak to output."""

    connection = FakeSocket(chunks)
    monkeypatch.setattr(worker.socket, "socket", lambda *args: connection)

    with pytest.raises(worker.HttpProtocolError):
        worker.Probe(URL, 1)

    assert (
        connection.closed
    ), 'Worker Rejects Incomplete Unsupported Or Oversized Headers boundary invariant failed'


@pytest.mark.parametrize("fields", [
    b"Content-Length: 0\r\nContent-Length: 000\r\n",
    b"Content-Length: 1,\t, 001\r\ncOnTeNt-LeNgTh: 01\r\n",
    b"Content-Length: " + b"9" * 4500 + b"\r\n",
    b"Transfer-Encoding: chunked\r\n",
], ids=["repeated-zero", "agreeing-list", "large-decimal", "transfer-coded"])
def test_WorkerAcceptsConsistentLengthMetadataWithoutReadingBody(monkeypatch, fields):
    """Accept agreeing decimal values and preserve the original status-only boundary."""

    connection = FakeSocket([b"HTTP/1.1 200 OK\r\n" + fields + b"\r\n", b"unread body"])
    monkeypatch.setattr(worker.socket, "socket", lambda *args: connection)

    assert worker.Probe(URL, 1) == json.loads(Record()), "Valid metadata must preserve status"
    assert connection.closed and connection.chunks == [b"unread body"], (
        "Length validation must stop at the header terminator"
    )


@pytest.mark.parametrize("fields", [
    b"Content-Length:\r\n",
    b"Content-Length: , \t,\r\n",
    b"Content-Length: -1\r\n",
    b"Content-Length: \xb2\r\n",
    b"Content-Length: 1 4\r\n",
    b"Content-Length: 1, 2\r\n",
    b"Content-Length: 1\r\ncontent-length: 2\r\n",
    b"Content-Length: 1, invalid\r\n",
])
def test_WorkerRejectsInvalidOrContradictoryLengths(monkeypatch, fields):
    """A malformed or disagreeing decimal length must prevent a status observation."""

    connection = FakeSocket([b"HTTP/1.1 200 OK\r\n" + fields + b"\r\n", b"unread body"])
    monkeypatch.setattr(worker.socket, "socket", lambda *args: connection)

    with pytest.raises(worker.HttpProtocolError, match="invalid Content-Length"):
        worker.Probe(URL, 1)

    assert connection.closed and connection.chunks == [b"unread body"], (
        "A length refusal must release the socket without acquiring the body"
    )


@pytest.mark.parametrize("status", [204, 304])
def test_WorkerRecognizesStatusesThatEndAtHeaderTerminator(monkeypatch, status):
    """The length field is not body framing for these terminal header-only statuses."""

    response = f"HTTP/1.1 {status} \r\nContent-Length: 1, 2\r\n\r\n".encode("ascii")
    connection = FakeSocket([response, b"unread trailing bytes"])
    monkeypatch.setattr(worker.socket, "socket", lambda *args: connection)

    assert worker.Probe(URL, 1) == json.loads(Record(status=status)), (
        "A header-only status must not use the Content-Length framing rule"
    )
    assert connection.closed and connection.chunks == [b"unread trailing bytes"], (
        "A header-only status must release the socket at the terminator"
    )


def test_WorkerRejectsChangedConnectedPeer(monkeypatch):
    """Even a connected socket must identify the approved literal peer."""

    connection = FakeSocket([], "127.0.0.2")
    monkeypatch.setattr(worker.socket, "socket", lambda *args: connection)

    with pytest.raises(worker.HttpProtocolError, match="peer"):
        worker.Probe(URL, 1)

    assert connection.closed, 'Worker Rejects Changed Connected Peer boundary invariant failed'


def test_WorkerIpv6AndVerifiedTlsBoundary(monkeypatch):
    """IPv6 socket family and default verifying TLS context remain explicit."""

    connection = FakeSocket([b"HTTP/1.1 200 OK\r\n\r\n"], "::1")
    families = []
    monkeypatch.setattr(worker.socket, "socket",
                        lambda family, kind: (families.append(family), connection)[1])

    class Context:
        """Synthetic verifying-context boundary without any network or certificate bypass."""

        def WrapSocket(self, selected, *, server_hostname):
            """Assert literal IP verification identity, never a target-supplied override."""

            assert (
                selected is connection and server_hostname == "::1"
            ), 'wrap_socket boundary invariant failed'
            assert (
                self.minimum_version is ssl.TLSVersion.TLSv1_2
            ), 'Native HTTPS must exclude TLS 1.0 and 1.1 before wrapping the socket'
            return selected

        wrap_socket = WrapSocket

    monkeypatch.setattr(worker.ssl, "create_default_context", lambda: Context())
    assert (
        worker.Probe("https://[::1]/", 1)["status"] == 200
    ), 'Worker Ipv6And Verified Tls Boundary boundary invariant failed'
    assert (
        families == [socket.AF_INET6] and connection.closed
    ), 'Worker Ipv6And Verified Tls Boundary boundary invariant failed'


def CompleteTlsHandshake(
    clientContext: ssl.SSLContext, serverContext: ssl.SSLContext, identity: str,
) -> None:
    """Exchange real TLS handshake records through memory without opening a socket."""

    clientInput, clientOutput = ssl.MemoryBIO(), ssl.MemoryBIO()
    serverInput, serverOutput = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = clientContext.wrap_bio(clientInput, clientOutput, server_hostname=identity)
    server = serverContext.wrap_bio(serverInput, serverOutput, server_side=True)
    pending = [(client, clientOutput, serverInput), (server, serverOutput, clientInput)]

    for _ in range(8):
        for exchange in tuple(pending):
            endpoint, outputBuffer, peerInput = exchange

            try:
                endpoint.do_handshake()

            except ssl.SSLWantReadError:
                pass

            else:
                pending.remove(exchange)

            data = outputBuffer.read()

            if data:
                peerInput.write(data)

        if not pending:
            return

    pytest.fail("The in-memory TLS fixture did not complete within eight exchanges")


@pytest.mark.parametrize(("mode", "host", "verifyCode"), [
    pytest.param("valid", "127.0.0.1", None, id="trusted-chain-and-matching-ip"),
    pytest.param("missing-issuer", "127.0.0.1", 20, id="missing-intermediate"),
    pytest.param("untrusted", "127.0.0.1", 20, id="untrusted-root"),
    pytest.param("valid", "[::1]", 64, id="mismatched-ip"),
    pytest.param("expired", "127.0.0.1", 10, id="expired-leaf"),
])
def test_WorkerVerifiesTlsChainAndLiteralIdentity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    mode: str, host: str, verifyCode: int | None,
) -> None:
    """Verify a real certificate chain using the literal identity chosen by the worker."""

    monkeypatch.delenv("SSLKEYLOGFILE", raising=False)
    fixtures = Path(__file__).resolve().parents[1] / "fixtures" / "native_http_tls"
    proxyFixtures = Path(__file__).resolve().parents[2] / "labs" / "targets" / "proxy-regression"
    trustAnchor = (
        proxyFixtures / "synthetic-self-signed-cert.pem" if mode == "untrusted"
        else fixtures / "root.crt"
    )
    leaf = fixtures / ("expired-peer.crt" if mode == "expired" else "peer.crt")
    certificateChain = leaf.read_bytes()

    if mode != "missing-issuer":
        certificateChain += (fixtures / "intermediate.crt").read_bytes()

    chainPath = tmp_path / "chain.pem"
    chainPath.write_bytes(certificateChain)
    clientContext = ssl.create_default_context(cafile=str(trustAnchor))
    serverContext = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    serverContext.minimum_version = ssl.TLSVersion.TLSv1_2
    serverContext.load_cert_chain(chainPath, proxyFixtures / "synthetic-public-test-key.pem")
    address = host.strip("[]")
    connection = FakeSocket([b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"], address)
    verifyErrors: list[int] = []

    def WrapSocket(selected: FakeSocket, **options: str) -> FakeSocket:
        """Use the exact worker-supplied identity for an in-memory handshake."""

        assert selected is connection, "TLS must verify the socket selected by the worker"
        assert options == {"server_hostname": address}, "TLS must verify the approved literal IP"
        assert clientContext.minimum_version is ssl.TLSVersion.TLSv1_2, (
            "The worker must enforce the supported minimum TLS version"
        )

        try:
            CompleteTlsHandshake(clientContext, serverContext, options["server_hostname"])

        except ssl.SSLCertVerificationError as error:
            verifyErrors.append(error.verify_code)
            raise

        return selected

    monkeypatch.setattr(clientContext, "wrap_socket", WrapSocket)
    monkeypatch.setattr(worker.ssl, "create_default_context", lambda: clientContext)
    monkeypatch.setattr(worker.socket, "socket", lambda *args: connection)
    url = f"https://{host}/"
    exitCode = worker.Main([url, "3"])
    output = capsys.readouterr()

    assert connection.closed, "The worker must release the socket after any TLS outcome"
    assert not output.err, "The worker must never print TLS exception text"

    if verifyCode is None:
        assert exitCode == 0 and not verifyErrors, "The matching trusted chain must succeed"
        assert json.loads(output.out) == {
            "schema_version": 1, "url": url, "address": address, "port": 443,
            "scheme": "https", "status": 200,
        }, "A verified connection must return only the existing safe record"
        assert connection.sent.startswith(b"GET / HTTP/1.1\r\n"), "TLS must precede the request"

    else:
        assert exitCode == 1 and verifyErrors == [verifyCode], "TLS must refuse the selected case"
        assert json.loads(output.out) == {"schema_version": 1, "error": "tls"}, (
            "TLS rejection must retain only the fixed error record"
        )
        assert not connection.sent, "The worker must send no HTTP request after TLS refusal"


def test_WorkerMonotonicDeadlineNeverRenewsOnProgress(monkeypatch):
    """Complete-probe deadline exhaustion is explicit, independent of socket progress."""

    monkeypatch.setattr(worker.time, "monotonic", lambda: 5)
    assert (
        worker.Remaining(6) == 1
    ), 'Worker Monotonic Deadline Never Renews On Progress boundary invariant failed'

    with pytest.raises(TimeoutError):
        worker.Remaining(5)


@pytest.mark.parametrize("error,code,name", [
    (TimeoutError("secret"), 124, "timeout"), (ssl.SSLError("secret"), 1, "tls"),
    (worker.HttpProtocolError("secret"), 1, "protocol"), (OSError("secret"), 1, "connection"),
    (ValueError("secret"), 64, "input"),
])
def test_WorkerExitPreservesFailureWithoutExceptionText(monkeypatch, capsys, error, code, name):
    """Failure records and exit codes are deterministic and contain no server-generated text."""

    def Fail(*arguments):
        """Raise only inside the offline worker fixture."""

        raise error

    monkeypatch.setattr(worker, "Probe", Fail)
    assert (
        worker.Main((URL, "1")) == code
    ), 'Worker Exit Preserves Failure Without Exception Text boundary invariant failed'
    captured = capsys.readouterr()
    assert (
        json.loads(captured.out) == {"schema_version": 1, "error": name}
    ), 'Worker Exit Preserves Failure Without Exception Text boundary invariant failed'
    assert (
        not captured.err and "secret" not in captured.out
    ), 'Worker Exit Preserves Failure Without Exception Text boundary invariant failed'


def test_WorkerMainSuccessAndInvalidArguments(monkeypatch, capsys):
    """Worker entry point writes a sole strict record and rejects ambiguous invocation shapes."""

    monkeypatch.setattr(worker, "Probe", lambda *args: json.loads(Record()))
    monkeypatch.setattr(worker.sys, "argv", ("worker", URL, "1"))
    assert worker.Main() == 0, 'Worker Main Success And Invalid Arguments boundary invariant failed'
    assert (
        json.loads(capsys.readouterr().out)["status"] == 200
    ), 'Worker Main Success And Invalid Arguments boundary invariant failed'
    assert (
        worker.Main(()) == 64
    ), 'Worker Main Success And Invalid Arguments boundary invariant failed'
    assert (
        json.loads(capsys.readouterr().out)["error"] == "input"
    ), 'Worker Main Success And Invalid Arguments boundary invariant failed'

@pytest.mark.parametrize("kind", ["http", "remote", "leaf", "trailing", "base64", "size", "empty"])
def test_PrivateAnchorAcceptsOnlyOneLocalPublicCa(kind):
    """Reject alternate transport, remote targets, leaf substitution and opaque payloads."""

    fixtures = Path(__file__).resolve().parents[1] / "fixtures" / "native_http_tls"
    pem = (fixtures / ("peer.crt" if kind == "leaf" else "root.crt")).read_text()
    der = ssl.PEM_cert_to_DER_cert(pem)
    value = base64.b64encode(der + (b"tail" if kind == "trailing" else b"")).decode()
    url = {"http": "http://127.0.0.1/", "remote": "https://192.0.2.1/"}.get(
        kind, "https://127.0.0.1/",
    )

    with pytest.raises(ValueError):
        EndpointTlsContext(url, {"base64": "%", "size": "A" * 10925, "empty": ""}.get(kind, value))


def test_PrivateAnchorIsExclusiveAndPreservesPeerIdentity(monkeypatch, tmp_path):
    """Verify ordinary TLS settings and ensure the process cannot enable TLS key logging."""

    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "native_http_tls" / "root.crt"
    der = ssl.PEM_cert_to_DER_cert(fixture.read_text())
    keylog = tmp_path / "unwanted-log"
    monkeypatch.setenv("SSLKEYLOGFILE", str(keylog))
    create_context = ssl.SSLContext.__new__

    def PermissivePlatformContext(cls, protocol):
        """Start at OpenSSL's minimum so this checks the factory independently of host defaults."""

        context = create_context(cls, protocol)
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED

        return context

    monkeypatch.setattr(ssl.SSLContext, "__new__", staticmethod(PermissivePlatformContext))
    context = EndpointTlsContext("https://127.0.0.1/", base64.b64encode(der).decode())
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2, (
        "The private CA factory must set the transport minimum before returning the context"
    )
    assert context.get_ca_certs(binary_form=True) == [der], "The selected anchor must be exclusive"
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname, (
        "Private trust must keep certificate and exact identity verification enabled"
    )
    assert not keylog.exists(), "Creating the context must not write a process-selected key log"


@pytest.mark.parametrize(("length", "buffered", "chunks", "valid"), [
    (b"7", 1, [b"abc", b"xyz"], True), (b"2", 2, [], True),
    (b"7", 2, [b"abc"], False), (b"65537", 0, [], False), (b"9999999", 0, [], False),
    (b"1", 2, [], False), (None, 0, [], False),
])
def test_VerifiedFixedFramingDiscardsOnlyBoundedCompleteBodies(length, buffered, chunks, valid):
    """Separate complete fixed length from truncation, ambiguity and resource overflow."""

    connection = FakeSocket(chunks)
    deadline = worker.time.monotonic() + 2.0

    if valid:
        worker.VerifyBodyLength(connection, deadline, length, buffered)
        assert not connection.chunks, "The complete fixed-length body must be accounted for"

    else:
        with pytest.raises(worker.HttpProtocolError):
            worker.VerifyBodyLength(connection, deadline, length, buffered)
