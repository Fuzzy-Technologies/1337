# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Run a bounded Apache JMeter workload on an ephemeral owned QA fixture."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import shutil
import tarfile
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO, StringIO
from pathlib import Path
from socket import SHUT_RDWR, socket
from socketserver import TCPServer
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from typing import cast
from uuid import uuid4
from xml.etree import ElementTree

from fuzzy1337.adapters import (
    AdapterInvocation,
    AdapterRequest,
    ExecutionState,
    ImpactLevel,
    SerializeContract,
)
from fuzzy1337.artifact_inputs import ReadArtifactFile
from fuzzy1337.evidence import EvidenceProvenance, EvidenceRecord, LocalEvidenceStore
from fuzzy1337.executors import CapabilityDescriptor, LocalExecutionRequest, LocalExecutor
from fuzzy1337.executors.contracts import (
    ExecutionResources,
    ExecutionTermination,
    LocalExecutionResult,
)
from fuzzy1337.jmeter_plan import ParseSavedJMeterPlan, PlanTree
from fuzzy1337.jmeter_report import MAX_JMETER_SOURCE_BYTES, ParseSavedJMeter
from fuzzy1337.policy import CapabilityPermission, ImpactPolicy, PolicyContext, PolicyEngine, UtcNow
from fuzzy1337.scope import (
    AuthorizationState,
    ScopeAuthorization,
    ScopeSnapshot,
    Target,
    TargetKind,
)

__all__ = ["RunOwnedJMeter"]

_VERSION = "5.6.3"
_PROVIDER_NAME = "apache-jmeter-" + _VERSION
_PROVIDER_SHA256 = "f68efc17fe060f698c48a6abe2599a933927486bda2924dbe14c74895318ddde"
_PROVIDER_BYTES = 87414762
_PROVIDER = "apache.jmeter"
_CAPABILITY = CapabilityDescriptor("journey.owned-jmeter-qa", _PROVIDER, ImpactLevel.SAFE)
_ROUTES = frozenset({"/catalog", "/status"})
_LOOPBACK = "127.0.0.1"
_RUN_HEADER = "X-1337-QA-Run"
_SESSION_HEADER = "X-1337-QA-Thread"
_RESULT_HEADER = ("timeStamp", "elapsed", "threadName", "success")
_RESULT_PROPERTIES = (
    "jmeterengine.nongui.port=0\n"
    "httpclient4.retrycount=0\n"
    "jmeter.save.saveservice.output_format=csv\n"
    "jmeter.save.saveservice.default_delimiter=,\n"
    "jmeter.save.saveservice.timestamp_format=ms\n"
    "jmeter.save.saveservice.print_field_names=true\n"
    "jmeter.save.saveservice.autoflush=true\n"
    "jmeter.save.saveservice.time=true\n"
    "jmeter.save.saveservice.successful=true\n"
    "jmeter.save.saveservice.thread_name=true\n"
    "jmeter.save.saveservice.label=false\n"
    "jmeter.save.saveservice.response_code=false\n"
    "jmeter.save.saveservice.response_message=false\n"
    "jmeter.save.saveservice.data_type=false\n"
    "jmeter.save.saveservice.assertion_results_failure_message=false\n"
    "jmeter.save.saveservice.bytes=false\n"
    "jmeter.save.saveservice.sent_bytes=false\n"
    "jmeter.save.saveservice.thread_counts=false\n"
    "jmeter.save.saveservice.url=false\n"
    "jmeter.save.saveservice.latency=false\n"
    "jmeter.save.saveservice.idle_time=false\n"
    "jmeter.save.saveservice.connect_time=false\n"
)


class JMeterRunError(ValueError):
    """Report a safe category when the owned workload cannot proceed."""


def StageProvider(source: Path, root: Path) -> Path:
    """Stage exact verified provider bytes in the private working directory.

    Args:
        source: Explicit official Apache distribution archive selected by the operator.
        root: Newly created private execution directory.

    Returns:
        Path to the pinned distribution's JMeter main JAR.
    """

    archive = root / "provider.tgz"

    with archive.open("xb") as target:
        original = ReadArtifactFile(source, "provider.tgz", target, max_bytes=_PROVIDER_BYTES)

    if original.sha256 != _PROVIDER_SHA256 or original.size_bytes != _PROVIDER_BYTES:
        raise JMeterRunError("provider-integrity")

    with tarfile.open(archive, "r:gz") as provider:
        provider.extractall(root, filter="data")

    return root / _PROVIDER_NAME / "bin" / "ApacheJMeter.jar"


def SelectFixturePlan(raw: bytes) -> tuple[ElementTree.Element, tuple[str, ...]]:
    """Require the declared destinations to fall within the owned fixture.

    Args:
        raw: Exact plan bytes already admitted by the finite static review.

    Returns:
        A parsed plan and selected literal fixture paths.
    """

    plan = ElementTree.fromstring(raw.decode("utf-8"))
    paths = []

    for element in plan.iter():
        if element.get("name") != "HTTPSampler.path":
            continue

        if element.text is None or element.text not in _ROUTES:
            raise JMeterRunError("fixture-route")

        paths.append(element.text)

    return plan, tuple(sorted(set(paths)))


def StagePlan(plan: ElementTree.Element, root: Path, port: int, runId: str) -> str:
    """Rewrite a previously admitted plan to the actual fixture and fixed metadata.

    Args:
        plan: Original parsed plan with already verified finite structure and fixture paths.
        root: Newly created private execution directory.
        port: Listening port allocated by the owned fixture in this run.
        runId: Non-secret run identifier required for the fixture to admit a request.

    Returns:
        Exact digest of the rewritten plan used by the provider.
    """

    for element in plan.iter():
        if "testname" in element.attrib or element.tag == "ThreadGroup":
            element.set("testname", "Owned QA" if element.tag == "ThreadGroup" else "Owned QA item")

        match element.get("name"):
            case "TestPlan.comments":
                element.text = ""
            case "HTTPSampler.port":
                element.text = str(port)

    (tree,) = tuple(plan)
    ((_, planChildren),) = PlanTree(tree)
    ((_, groupChildren),) = PlanTree(planChildren)
    headers = ElementTree.SubElement(groupChildren, "HeaderManager", {
        "guiclass": "HeaderPanel", "testclass": "HeaderManager", "testname": "Owned QA identity",
        "enabled": "true",
    })
    values = ElementTree.SubElement(headers, "collectionProp", name="HeaderManager.headers")

    for name, value in ((_RUN_HEADER, runId), (_SESSION_HEADER, "${__threadNum}")):
        entry = ElementTree.SubElement(values, "elementProp", name="", elementType="Header")
        ElementTree.SubElement(entry, "stringProp", name="Header.name").text = name
        ElementTree.SubElement(entry, "stringProp", name="Header.value").text = value

    ElementTree.SubElement(groupChildren, "hashTree")
    payload = ElementTree.tostring(plan, encoding="utf-8", xml_declaration=True)
    (root / "plan.jmx").write_bytes(payload)

    return hashlib.sha256(payload).hexdigest()


class FixtureServer(HTTPServer):
    """Bind the literal loopback fixture without a name-service lookup."""

    def __init__(self, address: tuple[str, int],
                 handler: type[BaseHTTPRequestHandler]) -> None:
        """Track the one accepted client separately from the listening socket."""

        self.activeClient: socket | None = None
        self.lock = Lock()
        self.closing = False
        super().__init__(address, handler)

    def BindLoopback(self) -> None:
        """Bind the private socket and keep its identity numeric."""

        TCPServer.server_bind(self)
        self.server_name = _LOOPBACK
        self.server_port = self.server_address[1]

    server_bind = BindLoopback

    def RegisterClient(self) -> tuple[socket, tuple[str, int]]:
        """Keep exact ownership of the accepted socket for bounded teardown.

        Returns:
            One accepted endpoint and its loopback peer address.
        """

        client, address = super().get_request()

        with self.lock:
            if self.closing:
                client.close()

                raise OSError("the owned JMeter fixture is closing")

            self.activeClient = client

        return client, address

    get_request = RegisterClient

    def InterruptClient(self) -> None:
        """Block additional accepts and interrupt any outstanding local read."""

        with self.lock:
            self.closing = True

            if self.activeClient is not None:
                try:
                    self.activeClient.shutdown(SHUT_RDWR)

                except OSError:
                    pass

    def QuietClientFailure(self, *args: object, **kwargs: object) -> None:
        """Keep interrupted or invalid ambient connections out of diagnostics.

        Args:
            *args: Framework request and address information discarded on failure.
            **kwargs: Framework keyword arguments discarded on failure.
        """

    handle_error = QuietClientFailure


@dataclass(slots=True)
class FixtureObservation:
    """Track only bounded numeric session counts and request refusals."""

    sessions: Counter[str] = field(default_factory=Counter)
    refusals: int = 0


@contextmanager
def OpenFixture(
    threads: int, perThread: int, runId: str,
) -> Iterator[tuple[int, FixtureObservation]]:
    """Own one ephemeral read-only loopback HTTP service within a hard response budget.

    Args:
        threads: Number of independently identified synthetic sessions.
        perThread: Maximum admitted responses to each expected session.
        runId: Non-secret exact run identity emitted by this invocation's private JMX.

    Yields:
        The live fixture port and bounded response counters owned by this invocation.
    """

    observed = FixtureObservation()
    sessions = {str(index) for index in range(1, threads + 1)}

    class FixtureHandler(BaseHTTPRequestHandler):
        """Serve the closed catalog and status fixtures with short local socket reads."""

        timeout = 1.0

        def Respond(self) -> None:
            """Record and reply to one selected read-only request."""

            status, body = 200, b'{"ok":true}\n'
            session = self.headers.get(_SESSION_HEADER, "")

            if (self.path not in _ROUTES or self.headers.get(_RUN_HEADER) != runId
                    or session not in sessions or self.headers.get("Transfer-Encoding") is not None
                    or self.headers.get("Content-Length", "0") != "0"):
                status, body = 404, b""
                observed.refusals += 1

            elif observed.sessions[session] >= perThread:
                status, body = 429, b""
                observed.refusals += 1

            else:
                observed.sessions[session] += 1

            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "application/json")
            self.end_headers()

            if self.command == "GET":
                self.wfile.write(body)

        do_GET = Respond
        do_HEAD = Respond

        def Quiet(self, format: str, *args: object) -> None:
            """Keep HTTP request diagnostics out of the evidence."""

        log_message = Quiet

    with FixtureServer((_LOOPBACK, 0), FixtureHandler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()

        try:
            yield server.server_port, observed

        finally:
            server.InterruptClient()
            server.shutdown()
            thread.join()


def ReadProviderSamples(raw: bytes, threads: int, perThread: int) -> dict[str, object]:
    """Interpret the native original after it is placed in evidence custody.

    Args:
        raw: Original bytes of the fixed JMeter CSV output.
        threads: Number of expected independent JMeter threads.
        perThread: Configured sample count for each thread.

    Returns:
        Bounded sample counts and per-thread completeness without provider literals.
    """

    with StringIO(raw.decode("ascii"), newline="") as stream:
        reader = csv.reader(stream, strict=True)

        if tuple(next(reader, ())) != _RESULT_HEADER:
            raise ValueError("unexpected JMeter result columns")

        byThread: Counter[str] = Counter()
        names = {f"Owned QA 1-{index}" for index in range(1, threads + 1)}

        with StringIO(newline="") as projected:
            writer = csv.writer(projected, lineterminator="\n")
            writer.writerow(("timeStamp", "elapsed", "success"))

            for timestamp, elapsed, name, success in reader:
                if name not in names or byThread[name] >= perThread:
                    raise ValueError("unexpected JMeter result thread")

                byThread[name] += 1
                writer.writerow((timestamp, elapsed, success))

            facts = ParseSavedJMeter(projected.getvalue().encode("ascii"))

    return {
        "samples": facts["sample_count"], "successful_samples": facts["successful_samples"],
        "observed_threads": len(byThread),
        "complete_threads": sum(count == perThread for count in byThread.values()),
    }


async def ExecuteFixture(
    root: Path, jar: Path, strictPort: int, paths: tuple[str, ...], runId: str,
    sourceDigest: str, effectiveDigest: str, sampleLimit: int, timeout: int,
    cancelled: asyncio.Event,
) -> tuple[LocalExecutionResult, EvidenceProvenance, AdapterInvocation, ScopeSnapshot]:
    """Execute through the existing policy and owned subprocess boundaries.

    Args:
        root: Private working directory containing the effective JMX and result settings.
        jar: Exact verified provider JAR inside the private archive.
        strictPort: Port already reserved by this invocation's fixture.
        paths: Fixed reviewed paths used by this invocation.
        runId: Local QA operation identity.
        sourceDigest: Digest of the verified submitted plan.
        effectiveDigest: Digest of the rebound effective plan.
        sampleLimit: Exact configured request ceiling.
        timeout: Positive bounded subprocess deadline in seconds.
        cancelled: Cooperative cancellation trigger checked by the existing executor.

    Returns:
        Terminal execution, its provenance, and the original invocation and scope.
    """

    java = shutil.which("java")

    if java is None:
        raise JMeterRunError("java-unavailable")

    (root / "result.properties").write_text(_RESULT_PROPERTIES, encoding="ascii")
    origin = f"http://{_LOOPBACK}:{strictPort}"
    target = Target(TargetKind.URL, origin + "/")
    locations = (Target(TargetKind.IP, _LOOPBACK),
                 *(Target(TargetKind.URL, origin + path) for path in paths))
    now = UtcNow()
    scope = ScopeSnapshot(
        runId, runId,
        ScopeAuthorization(
            AuthorizationState.GRANTED, "authority:owned-fixture",
            "consent:explicit-owned-jmeter-qa", now.isoformat(),
            (now + timedelta(seconds=timeout + 5)).isoformat(),
        ),
        targets=(target, *locations), allow=(target, *locations),
    )
    policy = ImpactPolicy("jmeter-owned-qa", permissions=(
        CapabilityPermission(_CAPABILITY.identifier, _PROVIDER, ImpactLevel.SAFE),
    ))
    context = PolicyContext(scope, policy, target, locations)
    invocation = AdapterInvocation(
        _PROVIDER,
        AdapterRequest(_CAPABILITY.identifier, target.Reference(), ImpactLevel.SAFE, {
            "original_plan_sha256": sourceDigest, "effective_plan_sha256": effectiveDigest,
            "request_limit": sampleLimit, "provider_sha256": _PROVIDER_SHA256,
        }),
        (
            str(Path(java).absolute()), "-Djava.awt.headless=true", f"-Duser.home={root}",
            f"-Djava.io.tmpdir={root}", "-Djava.net.useSystemProxies=false",
            "-Xms16m", "-Xmx192m", "-jar", str(jar), "-n", "-t", "plan.jmx", "-l",
            "original.jtl", "-j", "provider.log", "-q", "result.properties",
        ),
        timeout, _VERSION,
    )
    engine = PolicyEngine()
    grant = engine.Authorize(invocation, _CAPABILITY, context, at=now)
    request = LocalExecutionRequest(
        invocation, _CAPABILITY, grant.authorization,
        resources=ExecutionResources(64 * 1024, 64 * 1024),
    )

    def Recheck(proposed: LocalExecutionRequest) -> None:
        """Validate the exact grant again at launch."""

        engine.Validate(grant, proposed.invocation, _CAPABILITY, context, at=UtcNow())

    result = await LocalExecutor(root).Execute(request, cancellation=cancelled, pre_launch=Recheck)

    provenance = EvidenceProvenance(
        runId, scope.Reference(), "jmeter-owned-qa", "1", _VERSION,
        now.isoformat(), UtcNow().isoformat(), grant.authorization.invocation_sha256,
        result.execution,
    )

    return result, provenance, invocation, scope


def ReceiptEvidence(record: EvidenceRecord) -> dict[str, object]:
    """Reference an acquisition without including its original contents.

    Args:
        record: Owned immutable manifest and original byte reference.

    Returns:
        Record identity and content address for the run receipt.
    """

    return {"record_id": record.evidence_id, "reference": record.ToDict()["reference"]}


async def RunOwnedJMeter(
    raw: bytes, provider: Path, evidence: LocalEvidenceStore, *, timeout: int,
    confirmed: bool, cancellation: asyncio.Event | None = None,
) -> dict[str, object]:
    """Accept an exact finite JMX plan and return attributable native fixture results.

    Args:
        raw: Original operator-selected bounded plan bytes.
        provider: Exact Apache binary distribution selected by the operator.
        evidence: Existing content-addressed owned evidence location.
        timeout: Positive subprocess deadline from one to sixty seconds.
        confirmed: Explicit authorization to create and run against the owned fixture.
        cancellation: Optional caller-owned cooperative stop signal.

    Returns:
        An honest outcome with terminal reason, source pins and any original native results.
    """

    if confirmed is not True or type(timeout) is not int or not 1 <= timeout <= 60:
        raise JMeterRunError("configuration")

    facts = ParseSavedJMeterPlan(raw)
    threads = cast(int, facts["threads"])
    limit = cast(int, facts["configured_sample_count"])
    perThread = limit // threads
    plan, paths = SelectFixturePlan(raw)
    digest = hashlib.sha256(raw).hexdigest()
    runId = "jmeter-qa-" + uuid4().hex
    cancelled = cancellation if cancellation is not None else asyncio.Event()
    evidence.StoragePath(("preflight.json",))
    resultFacts = None
    native = None

    with TemporaryDirectory(prefix="jmeter-run-", dir=evidence.root) as temporary:
        root = Path(temporary)
        jar = StageProvider(provider, root)

        with OpenFixture(threads, perThread, runId) as (port, observed):
            effective = StagePlan(plan, root, port, runId)
            owned = asyncio.create_task(ExecuteFixture(
                root, jar, port, paths, runId, digest, effective, limit, timeout, cancelled,
            ))

            try:
                result, provenance, invocation, scope = await asyncio.shield(owned)

            except asyncio.CancelledError:
                cancelled.set()
                result, provenance, invocation, scope = await owned

        original = root / "original.jtl"

        if original.exists():
            with BytesIO() as buffer:
                ReadArtifactFile(original, "original.jtl", buffer,
                                 max_bytes=MAX_JMETER_SOURCE_BYTES)
                data = buffer.getvalue()

            native = evidence.Put(data, "jmeter-native-samples", "text/csv", provenance)

            try:
                resultFacts = ReadProviderSamples(data, threads, perThread)

            except (ValueError, csv.Error):
                resultFacts = None

    invocationBytes = SerializeContract(invocation).encode("utf-8")

    if hashlib.sha256(invocationBytes).hexdigest() != provenance.invocation_sha256:
        raise JMeterRunError("invocation-integrity")

    originalInvocation = evidence.Put(
        invocationBytes, "jmeter-native-invocation", "application/json", provenance,
    )
    originalScope = evidence.Put(
        SerializeContract(scope.ToDict()).encode("utf-8"),
        "jmeter-fixture-scope", "application/json", provenance,
    )
    state = result.execution.state
    served = sum(observed.sessions.values())
    sessions = sum(count == perThread for count in observed.sessions.values())

    if result.termination is ExecutionTermination.OUTPUT_LIMIT:
        outcome = result.termination.value

    elif state is ExecutionState.SUCCEEDED and (
        resultFacts is None or resultFacts["successful_samples"] != limit
        or resultFacts["complete_threads"] != threads or served != limit
        or sessions != threads or observed.refusals != 0
    ):
        outcome = "partial"

    else:
        outcome = "completed" if state is ExecutionState.SUCCEEDED else state.value

    return {
        "schema_version": 1, "kind": "owned-jmeter-qa", "run_id": runId,
        "outcome": outcome, "termination": result.termination.value,
        "provider_version": _VERSION, "provider_sha256": _PROVIDER_SHA256,
        "original_plan_sha256": digest, "effective_plan_sha256": effective,
        "request_limit": limit, "fixture_requests_served": served,
        "fixture_complete_sessions": sessions, "fixture_refusals": observed.refusals,
        "sample_facts": resultFacts,
        "original_result": None if native is None else ReceiptEvidence(native),
        "original_invocation": ReceiptEvidence(originalInvocation),
        "original_scope": ReceiptEvidence(originalScope),
        "provenance": provenance.ToDict(),
    }
