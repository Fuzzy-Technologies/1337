# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Test governed JMeter QA input, fixture observations, and original evidence custody."""

from __future__ import annotations

import asyncio
import hashlib
import json
import tarfile
from contextlib import contextmanager
from datetime import datetime
from io import BytesIO, StringIO
from pathlib import Path

import pytest

from fuzzy1337 import jmeter_run
from fuzzy1337.adapters import AdapterExecution, ExecutionState, SerializeContract
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.executors.contracts import (
    ExecutionEvent,
    ExecutionEventKind,
    ExecutionTermination,
    LocalExecutionResult,
)
from fuzzy1337.report_commands import RunReportCommands
from fuzzy1337.scope import ScopeSnapshot

PLAN = Path("tests/contract/fixtures/jmeter_plan.owned.jmx").read_bytes()
HEADER = b"timeStamp,elapsed,threadName,success\n"
SAMPLES = HEADER + b"".join(
    f"1,2,Owned QA 1-{thread},true\n".encode() for thread in range(1, 11) for _ in range(4)
)


@pytest.fixture(name="ownedRun")
def OwnedRun(request, monkeypatch):
    """Provide deterministic native-process observations through actual product boundaries."""

    tmpPath = request.getfixturevalue("tmp_path")
    evidence = tmpPath / "evidence"
    evidence.mkdir()
    provider = tmpPath / "provider.tgz"
    member = tarfile.TarInfo("apache-jmeter-5.6.3/bin/ApacheJMeter.jar")
    member.size = 3

    with tarfile.open(provider, "w:gz") as archive:
        archive.addfile(member, BytesIO(b"jar"))

    monkeypatch.setattr(jmeter_run, "_PROVIDER_BYTES", provider.stat().st_size)
    digest = hashlib.sha256(provider.read_bytes()).hexdigest()
    monkeypatch.setattr(jmeter_run, "_PROVIDER_SHA256", digest)
    monkeypatch.setattr(jmeter_run.shutil, "which", lambda _: str(tmpPath / "java"))
    observations = jmeter_run.FixtureObservation()
    configuration = {
        "state": ExecutionState.SUCCEEDED, "termination": ExecutionTermination.PROCESS_EXIT,
        "exit_code": 0, "data": SAMPLES, "serve": 4,
    }

    @contextmanager
    def OwnedFixture(threads, perThread, runId):
        """Substitute only transport while preserving the original fixture-selection contract."""

        assert threads == 10 and perThread == 4 and runId.startswith("jmeter-qa-"), (
            "The review profile must determine the exact approved stage parameters"
        )
        observations.sessions.update({str(index): configuration["serve"] for index in range(1, 11)})

        yield 31234, observations

    async def Execute(executor, request, **options):
        """Read the actual generated plan and enforce its prepared invocation gate."""

        options["pre_launch"](request)
        assert (executor._workspace_root / "apache-jmeter-5.6.3/bin/ApacheJMeter.jar").is_file(), (
            "The exact verified archive must be available to the bounded executor"
        )
        effective = (executor._workspace_root / "plan.jmx").read_bytes()
        assert b">31234<" in effective and b">18080<" not in effective, (
            "Only the owned fixture port can enter the effective invocation"
        )
        assert b"Source-only description" not in effective, "Original labels are not runtime inputs"
        assert request.invocation.request.parameters["effective_plan_sha256"] == (
            hashlib.sha256(effective).hexdigest()
        ), "Execution policy must bind the exact effective plan digest"
        assert request.invocation.timeout_seconds == 30, "The executor must receive the bound"
        configuration["invocation"] = SerializeContract(request.invocation).encode("utf-8")

        if configuration["data"] is not None:
            (executor._workspace_root / "original.jtl").write_bytes(configuration["data"])

        return LocalExecutionResult(
            AdapterExecution(configuration["state"], configuration["exit_code"], 0.1),
            configuration["termination"], b"", b"",
            (ExecutionEvent(0, ExecutionEventKind.COMPLETED,
                            termination=configuration["termination"]),),
        )

    monkeypatch.setattr(jmeter_run, "OpenFixture", OwnedFixture)
    monkeypatch.setattr(jmeter_run.LocalExecutor, "Execute", Execute)

    return provider, evidence, configuration


def RunArguments(tmpPath, provider, evidence, *, raw=PLAN):
    """Select an exact original and its new no-clobber receipt file."""

    plan = tmpPath / "supplied.jmx"
    plan.write_bytes(raw)

    return [
        "jmeter-run", str(plan), "--sha256", hashlib.sha256(raw).hexdigest(),
        "--provider-archive", str(provider), "--evidence-dir", str(evidence),
        "--output", str(tmpPath / "receipt.json"), "--confirm-owned-fixture",
    ]


@pytest.mark.parametrize(("state", "termination", "data", "served", "outcome", "exitCode"), [
    (ExecutionState.SUCCEEDED, ExecutionTermination.PROCESS_EXIT, SAMPLES, 4, "completed", 0),
    (ExecutionState.SUCCEEDED, ExecutionTermination.PROCESS_EXIT, HEADER, 0, "partial", 4),
    (ExecutionState.SUCCEEDED, ExecutionTermination.PROCESS_EXIT, b"wrong\n", 4, "partial", 4),
    (ExecutionState.SUCCEEDED, ExecutionTermination.PROCESS_EXIT, None, 4, "partial", 4),
    (ExecutionState.SUCCEEDED, ExecutionTermination.PROCESS_EXIT, SAMPLES, 3, "partial", 4),
    (ExecutionState.TIMED_OUT, ExecutionTermination.TIMEOUT, HEADER, 0, "timed_out", 4),
    (ExecutionState.CANCELLED, ExecutionTermination.CANCELLATION, HEADER, 0, "cancelled", 130),
    (ExecutionState.CANCELLED, ExecutionTermination.OUTPUT_LIMIT, HEADER, 0, "output_limit", 4),
])
def test_NativeJMeterReceiptsPreserveOriginalTruth(
    tmp_path, ownedRun, state, termination, data, served, outcome, exitCode,
):
    """Verify exact evidence, settled execution outcome and no-clobber product publication."""

    provider, evidence, configuration = ownedRun
    configuration.update(state=state, termination=termination, data=data, serve=served,
                         exit_code=0 if state is ExecutionState.SUCCEEDED else None)
    output = StringIO()
    arguments = RunArguments(tmp_path, provider, evidence)
    status = RunReportCommands(arguments, output, json_output=True)
    published = (tmp_path / "receipt.json").read_bytes()
    result = json.loads(output.getvalue())
    receipt = json.loads(published)
    assert status == exitCode and result["status"] == outcome, "Actual outcome must remain intact"
    assert result["run"] == receipt and result["published"] is True, "Receipt must be published"
    assert receipt["termination"] == termination.value, "The real termination must be attributed"
    assert receipt["fixture_requests_served"] == 10 * served and receipt["request_limit"] == 40, (
        "The original configuration and independent observations must stay distinct"
    )
    assert result["receipt_sha256"] == hashlib.sha256(published).hexdigest(), (
        "The exact published bytes must be identified"
    )
    assert receipt["original_plan_sha256"] == hashlib.sha256(PLAN).hexdigest(), (
        "The result must bind the exact selected original"
    )

    store = LocalEvidenceStore(evidence)
    invocation = store.Get(receipt["original_invocation"]["record_id"])
    scope = store.Get(receipt["original_scope"]["record_id"])
    rawInvocation = store.Read(invocation.reference)
    assert rawInvocation == configuration["invocation"], "Persist the SDK's exact launched argv"
    assert invocation.reference.role == "jmeter-native-invocation" and (
        invocation.reference.sha256 == receipt["provenance"]["invocation_sha256"]
    ), "Original invocation must be content-bound to the launched scope grant"
    assert scope.reference.role == "jmeter-fixture-scope", "The scope needs a distinct role"
    assert invocation.provenance.ToDict() == scope.provenance.ToDict() == receipt["provenance"], (
        "Original authority and invocation must record the same settled native outcome"
    )
    snapshot = ScopeSnapshot.FromDict(json.loads(store.Read(scope.reference)))
    assert snapshot.Reference() == receipt["provenance"]["scope_reference"], (
        "The actual run must be attributed to its retained synthetic authority"
    )
    checkTime = datetime.fromisoformat(invocation.provenance.started_at)
    assert all(snapshot.Check(target, at=checkTime).Allowed() for target in snapshot.targets), (
        "Every recorded target must have been within the admitted scope at launch"
    )
    assert str(tmp_path) not in output.getvalue(), "Terminal output must keep local argv private"

    if data is not None:
        original = store.Get(receipt["original_result"]["record_id"])
        assert store.Read(original.reference) == data, (
            "Native bytes must be retained exactly, including incomplete or uninterpretable data"
        )
        assert original.provenance.ToDict() == receipt["provenance"], (
            "No new provenance may be substituted at report publication"
        )

    else:
        assert receipt["original_result"] is None, "A missing provider result cannot be invented"

    assert not list(evidence.glob("jmeter-run-*")), "Private fixture files must be gone"
    assert RunReportCommands(arguments, StringIO(), json_output=True) == 2, (
        "A repeated command must refuse an already-owned receipt path before execution"
    )
    assert (tmp_path / "receipt.json").read_bytes() == published, "Repeated runs cannot clobber"


def test_NativeJMeterRefusesMismatchedInvocationEvidence(tmp_path, ownedRun, monkeypatch):
    """Prevent receipt or metadata publication for substituted invocation bytes."""

    provider, evidence, _ = ownedRun
    monkeypatch.setattr(jmeter_run, "SerializeContract", lambda _: "{}")
    output = StringIO()
    status = RunReportCommands(RunArguments(tmp_path, provider, evidence), output, json_output=True)
    result = json.loads(output.getvalue())
    assert status == 4 and result["failure"] == "invocation-integrity", (
        "Wrong invocation bytes cannot be attributed to the actual grant"
    )
    assert not result["published"] and not (tmp_path / "receipt.json").exists(), (
        "A receipt must never announce mismatched invocation evidence"
    )
    assert len(list((evidence / "records").glob("*.json"))) == 1, (
        "The real JTL acquisition survives without a substituted invocation or scope"
    )


@pytest.mark.parametrize(("source", "change", "failure", "exitCode"), [
    (PLAN, "missing-consent", "configuration", 2),
    (PLAN, "bad-timeout", "configuration", 2),
    (PLAN, "bad-pin", "plan-integrity", 4),
    (PLAN, "bad-archive", "provider-integrity", 4),
    (PLAN.replace(b"/catalog", b"/unselected"), None, "fixture-route", 4),
    (PLAN.replace(b">127.0.0.1<", b">nonlocal.invalid<"), None, "plan-integrity", 4),
    (PLAN.replace(b">GET<", b">POST<"), None, "plan-integrity", 4),
])
def test_NativeJMeterRefusesInvalidSelections(
    tmp_path, ownedRun, source, change, failure, exitCode,
):
    """Refuse invalid inputs before any artifact can claim that a native run happened."""

    provider, evidence, _ = ownedRun
    arguments = RunArguments(tmp_path, provider, evidence, raw=source)

    if change == "missing-consent":
        arguments.remove("--confirm-owned-fixture")

    elif change == "bad-timeout":
        arguments.extend(("--timeout", "61"))

    elif change == "bad-pin":
        arguments[arguments.index("--sha256") + 1] = "0" * 64

    elif change == "bad-archive":
        provider.write_bytes(b"unverified distribution")

    output = StringIO()
    assert RunReportCommands(arguments, output, json_output=True) == exitCode, (
        "An invalid run selection must produce an explicit nonzero outcome"
    )
    result = json.loads(output.getvalue())
    assert result["failure"] == failure and result["published"] is False, (
        "The reported failure must match the validated boundary"
    )
    assert not (tmp_path / "receipt.json").exists(), "A refused run must not publish a receipt"
    assert list(evidence.iterdir()) == [], "Admission refusal must not retain runtime artifacts"


def test_ProviderSamplesRejectWrongThreadOrExtraRow():
    """Require each independent session to remain inside its declared sample budget."""

    for data in (SAMPLES + SAMPLES.splitlines(keepends=True)[1],
                 SAMPLES.replace(b"Owned QA 1-1,", b"Outside,", 1)):

        with pytest.raises(ValueError, match="unexpected JMeter result thread"):
            jmeter_run.ReadProviderSamples(data, 10, 4)


def test_FixtureRefusesExtraneousRequestsWithoutOpeningSockets(monkeypatch):
    """Drive the production handler with in-memory calls to its closed request boundary."""

    handlers = []

    class FakeServer:
        """Expose the actual request handler without binding operating-system resources."""

        server_port = 34123

        def __init__(self, address, handler):
            """Record the exact bind request and retain the fake handler class."""

            assert address == ("127.0.0.1", 0), "The service must choose a fresh loopback port"
            handlers.append(handler)

        def __enter__(self):
            """Return the in-memory service owner to the fixture context."""

            return self

        def __exit__(self, *ignored):
            """Represent the deterministic server close without external resources."""

        def Serve(self, **ignored):
            """Stand in for the service thread loop."""

        serve_forever = Serve

        def Stop(self):
            """Represent a clean shutdown of the in-memory loop."""

        shutdown = Stop

        def InterruptClient(self):
            """Represent the interruption of the currently accepted client."""

    monkeypatch.setattr(jmeter_run, "FixtureServer", FakeServer)

    with jmeter_run.OpenFixture(2, 1, "owned-run") as (port, observed):
        handler = object.__new__(handlers[0])
        responses = []
        handler.wfile = BytesIO()
        handler.send_response = responses.append
        handler.send_header = lambda *ignored: None
        handler.end_headers = lambda: None
        handler.path = "/catalog"
        handler.command = "GET"
        handler.headers = {"X-1337-QA-Run": "unrelated", "X-1337-QA-Thread": "1"}
        handler.do_GET()
        handler.headers["X-1337-QA-Run"] = "owned-run"
        handler.do_GET()
        handler.do_GET()
        handler.command = "HEAD"
        handler.headers["X-1337-QA-Thread"] = "2"
        handler.do_HEAD()
        handler.headers["Transfer-Encoding"] = "chunked"
        handler.do_HEAD()
        assert responses == [404, 200, 429, 200, 404], (
            "The fixture must admit only the declared session and bounded read-only requests"
        )
        assert port == 34123 and observed.sessions == {"1": 1, "2": 1} and observed.refusals == 3, (
            "Counting must keep independent sessions and rejected requests distinct"
        )
        assert handler.wfile.getvalue() == b'{"ok":true}\n', "Only the actual GET may write a body"


def test_ProgrammaticCancellationSettlesBeforeRetaining(ownedRun, monkeypatch):
    """Propagate task cancellation to the existing owned executor before evidence collection."""

    provider, evidence, _ = ownedRun

    async def Exercise():
        """Cancel only after the prepared invocation enters the owned executor."""

        entered = asyncio.Event()

        async def WaitForCancellation(executor, request, **options):
            """Prove that the execution still owns the provider when cancelled."""

            entered.set()

            await options["cancellation"].wait()
            termination = ExecutionTermination.CANCELLATION

            return LocalExecutionResult(
                AdapterExecution(ExecutionState.CANCELLED, None, 0.1), termination, b"", b"",
                (ExecutionEvent(0, ExecutionEventKind.COMPLETED, termination=termination),),
            )

        monkeypatch.setattr(jmeter_run.LocalExecutor, "Execute", WaitForCancellation)
        task = asyncio.create_task(jmeter_run.RunOwnedJMeter(
            PLAN, provider, LocalEvidenceStore(evidence), timeout=30, confirmed=True,
        ))

        await entered.wait()
        task.cancel()

        return await task

    result = asyncio.run(Exercise())
    assert result["outcome"] == "cancelled" and result["original_result"] is None, (
        "Cancellation must settle truthfully when no native result was even created"
    )
    assert not list(evidence.glob("jmeter-run-*")), "The owned work directory must be cleaned"
