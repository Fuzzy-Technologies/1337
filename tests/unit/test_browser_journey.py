# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify closed browser journey preparation and evidence reconciliation offline."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from fuzzy1337.browser_journey import BrowserJourneyError, CrossCheck, Encode, Rebind, ReviewPlan

PLAN = Path(__file__).parents[1] / "contract" / "fixtures" / "browser-journey.owned.v1.json"
FIXED_UTC = datetime(2026, 12, 7, tzinfo=UTC)
FIXED_MONOTONIC = 100.0


@pytest.fixture(name="workerClock")
def WorkerClock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the worker's scope and deadline clocks independent of test execution speed."""

    from fuzzy1337 import browser_journey_worker as worker

    monkeypatch.setattr(worker, "UtcNow", lambda: FIXED_UTC)
    monkeypatch.setattr(worker, "time", SimpleNamespace(monotonic=lambda: FIXED_MONOTONIC))


@pytest.mark.parametrize(("change", "failure"), [
    ("arbitrary-origin", "plan-profile"),
    ("append-query", "plan-profile"),
    ("state-outside-plan", "plan-scope"),
    ("unknown-selector", "plan-profile"),
    ("oversized-request-count", "plan-profile"),
    ("unknown-session-store", "plan-profile"),
    ("unsupported-schema", "plan-schema"),
])
def test_ReviewRejectsUnsupportedJourneyBeforeAnyFixtureCreation(change, failure):
    """Refuse target, action, workload and stored-credential profile widening."""

    plan = json.loads(PLAN.read_bytes())

    if change == "arbitrary-origin":
        plan["allowed_targets"].append({"kind": "url", "value": "http://127.0.0.1:2/"})

    elif change == "append-query":
        plan["allowed_targets"].append({"kind": "url", "value": "http://127.0.0.1:1/?x=1"})

    elif change == "state-outside-plan":
        plan["allowed_targets"].remove({"kind": "url", "value": "http://127.0.0.1:1/api/theme"})

    elif change == "unknown-selector":
        plan["steps"][2]["selector"] = "#other"

    elif change == "oversized-request-count":
        plan["workload"]["max_requests"] = 17

    elif change == "unknown-session-store":
        plan["session_reference"] = "session:other"

    else:
        plan["schema_version"] = 2

    with pytest.raises(BrowserJourneyError, match="^" + failure + "$"):
        ReviewPlan(Encode(plan))


def test_RebindUsesOneExactEphemeralOriginAndRetainsStepOrder():
    """Target rebinding cannot expand the reviewed fixture route set or rewrite assertions."""

    initial = ReviewPlan(PLAN.read_bytes())
    bound = Rebind(initial, "http://127.0.0.1:28919", "owned-probe")
    assert [value.value for value in bound.allowed_targets] == [
        item.value.replace(":1/", ":28919/") for item in initial.allowed_targets
    ], "Only the fixture-owned port may change"
    assert tuple(item.step_id for item in initial.steps) == tuple(
        item.step_id for item in bound.steps
    ), "The local browser must replay the owner's step order"
    assert tuple(item.assertions for item in bound.steps) == tuple(
        item.assertions for item in initial.steps
    ), "Original planned assertions must be preserved"


def test_CrossCheckRequiresIndependentMatchingMetadataWithoutExtensionFields():
    """Only records that agree with the separate fixture log pass custody admission."""

    fixture = {
        "path": "/", "method": "GET", "status": 200, "request_kind": "none",
        "session_before": False, "session_after": False, "response_media": "text/html",
    }
    shared = ("path", "method", "status", "request_kind", "response_media")
    matched = {key: fixture[key] for key in shared}
    scenario = ReviewPlan(PLAN.read_bytes())
    origin = "http://127.0.0.1:1"
    scenario = replace(scenario, steps=(scenario.steps[1],))
    observation = {
        "outcome": "completed", "completed_steps": 1, "policy_refusals": 0,
        "requests": [{**matched, "step_id": "visit", "resource": "document"}],
    }
    assert CrossCheck(Encode(observation), [fixture], scenario, origin) == observation, (
        "Valid server match refused"
    )
    assert CrossCheck(Encode(observation), [], scenario, origin) is None, (
        "A self-reported browser row is unverified"
    )
    changed = [{**fixture, "status": 204}]
    assert CrossCheck(Encode(observation), changed, scenario, origin) is None, (
        "Changed server status cannot establish completion"
    )
    observation["requests"][0]["headers"] = "ignored-by-no-profile"
    assert CrossCheck(Encode(observation), [fixture], scenario, origin) is None, (
        "Unexpected metadata was retained"
    )


def test_FixtureUsesOneSessionAndValidatesOnlyAcceptedRequestFormats():
    """Confirm the real fixture's transport and session state independently of Chromium."""

    from fuzzy1337.browser_journey import MEDIA, USER, FixtureState, Process

    state = FixtureState(12, passphrase="fixture-passphrase", session="fixture-session")
    credential = "qa_session=fixture-session"
    form = MEDIA["form"]
    media = MEDIA["json"]
    login = f"user={USER}&passphrase=fixture-passphrase".encode()
    controls = [
        ("/", "GET", "", b"", "", 200, False),
        ("/api/profile", "GET", "", b"", "", 401, False),
        ("/signin", "POST", form, b"missing-separator", "", 401, False),
        ("/signin", "POST", form, b"user=bad&passphrase=wrong", "", 401, False),
        ("/signin", "POST", form, login, "", 200, True),
        ("/api/theme", "POST", media, b"{}", credential, 400, True),
        ("/api/theme", "POST", media, b'{"theme":"blue"}', credential, 200, True),
        ("/api/profile", "GET", "", b"", credential, 200, True),
        ("/signout", "POST", form, b"", credential, 200, False),
        ("/api/profile", "GET", "", b"", credential, 401, False),
    ]

    for path, method, content, payload, offered, status, active in controls:
        outcome, _, body, issued = Process(state, path, method, content, payload, offered)
        assert outcome == status and state.active is active, "Fixture session matrix disagrees"

        if path == "/signin" and status == 200:
            assert issued.startswith(credential), "Only the owned successful sign-in issues state"

        if path == "/api/profile" and status == 200:
            assert b"Fixture theme: blue" in body, "The fixture failed to apply the declared choice"

    assert all(value not in Encode(state.records) for value in (
        b"fixture-passphrase", b"fixture-session", b"wrong",
    )), "The independent observer must never retain inputs"


@pytest.mark.parametrize("terminal", ["completed", "timeout", "cancellation", "output_limit",
                                      "bad-worker-record", "incorrect-exit"])
def test_OwnerSettlesFixtureAndRetainsOnlyVerifiedWorkerMetadata(tmp_path, monkeypatch, terminal):
    """Exercise the real coordinator, scope and evidence owners with a finite executor double."""

    import asyncio
    from contextlib import asynccontextmanager, contextmanager

    from fuzzy1337 import browser_journey
    from fuzzy1337.adapters import AdapterExecution, ExecutionState
    from fuzzy1337.evidence import LocalEvidenceStore
    from fuzzy1337.executors.contracts import ExecutionTermination

    class Executor:
        """Replay a single known fixture GET and return the selected terminal control."""

        def __init__(self, root: Path) -> None:
            """Retain the private invocation directory created by the original coordinator."""

            self.root = root

        async def Execute(self, request, **options):
            """Check the real launch grant and emit the selected finite native completion."""

            assert options["own_descendants"], "The coordinator must select the Linux owner"
            options["pre_launch"](request)
            if os.name == "posix":
                mode = (self.root / "worker.json").stat().st_mode
                assert mode & 0o777 == 0o600, (
                    "The worker plan must stay owner-only"
                )
            record = {
                "outcome": "completed", "completed_steps": 1, "policy_refusals": 0,
                "requests": [{"step_id": "visit", "path": "/", "method": "GET", "status": 200,
                              "resource": "document", "request_kind": "none",
                              "response_media": "text/html"}],
            }
            reasons = {"timeout": ExecutionTermination.TIMEOUT,
                       "cancellation": ExecutionTermination.CANCELLATION,
                       "output_limit": ExecutionTermination.OUTPUT_LIMIT}
            decision = reasons.get(terminal, ExecutionTermination.PROCESS_EXIT)
            state = {
                "timeout": ExecutionState.TIMED_OUT,
                "cancellation": ExecutionState.CANCELLED,
                "output_limit": ExecutionState.FAILED,
                "incorrect-exit": ExecutionState.FAILED,
            }.get(terminal, ExecutionState.SUCCEEDED)
            code = 1 if state is ExecutionState.FAILED else (
                0 if state is ExecutionState.SUCCEEDED else None
            )

            return SimpleNamespace(
                termination=decision,
                execution=AdapterExecution(state=state, exit_code=code, duration_seconds=0.1),
                stdout=b"invalid" if terminal == "bad-worker-record" else Encode(record),
            )

    @contextmanager
    def OwnedFixture(state):
        """Generate the independent fixed response with the project's server-side behavior."""

        browser_journey.Process(state, "/", "GET", "", b"", "")

        yield SimpleNamespace(server_port=32123)

    @asynccontextmanager
    async def Channel(root, passphrase, *, timeout):
        """Check the persisted configuration excludes the value sent over private IPC."""

        raw = (root / "worker.json").read_bytes()
        assert passphrase.encode("ascii") not in raw, "The fixture secret is present on disk"
        assert set(json.loads(raw)) == {"origin", "scope", "scenario"}, (
            "The temporary plan may carry authority metadata only"
        )

        yield

    monkeypatch.setattr(browser_journey, "RequireLinuxOwnership", lambda: None)
    monkeypatch.setattr(browser_journey, "LocalExecutor", Executor)
    monkeypatch.setattr(browser_journey, "OpenFixture", OwnedFixture)
    monkeypatch.setattr(browser_journey, "SessionPassphraseChannel", Channel)
    document = json.loads(PLAN.read_bytes())
    document["steps"] = [document["steps"][1]]
    store = LocalEvidenceStore(tmp_path)
    receipt = asyncio.run(browser_journey.RunOwnedBrowserJourney(
        Encode(document), store, confirmed=True,
    ))
    expected = {"timeout": "timed-out", "cancellation": "cancelled",
                "bad-worker-record": "unverified", "incorrect-exit": "unverified"}
    assert receipt["outcome"] == expected.get(terminal, terminal), "Terminal state was fabricated"
    assert receipt["fixture_requests_served"] == 1, "Original fixture lost its one observation"
    assert (receipt["browser_observation"] is None) is (terminal == "bad-worker-record"), (
        "Only an admitted worker record may be registered as original metadata"
    )
    assert receipt["session_closed"] is True, "The fixture must settle before returning"
    assert not list(tmp_path.glob("browser-qa-*")), "Private invocation directory outlived its run"


def test_ActiveBrowserRouteUsesExactScopeBudgetAndNeverFollowsRedirect(workerClock):
    """Verify all per-request browser guards without contacting a target in the unit test."""

    import asyncio

    from fuzzy1337.browser_journey import RequestShape
    from fuzzy1337.browser_journey_worker import Replay
    from fuzzy1337.scope import AuthorizationState, ScopeAuthorization, ScopeSnapshot

    class Route:
        """Expose a bounded approved response or a fixed refusal to the real route guard."""

        def __init__(self, path, method, resource, media, status):
            """Retain the known fake request and response shape."""

            self.request = SimpleNamespace(url=origin + path, method=method,
                                           resource_type=resource, header_value=self.Header)
            self.media = media
            self.status = status
            self.calls = []

        async def Header(self, name):
            """Return only the selected content type field."""

            assert name == "content-type", "The guard inspected an undeclared header"

            return self.media

        async def Fetch(self, **options):
            """Require closed route forwarding and a finite remaining timeout."""

            assert options == {"max_redirects": 0, "max_retries": 0, "timeout": 2000}, (
                "Forwarding changed the finite deadline, redirect or retry limits"
            )
            self.calls.append("upstream")

            return SimpleNamespace(status=self.status, headers={"content-type": "text/html"},
                                   dispose=self.Dispose)

        async def Abort(self):
            """Record a local browser abort."""

            self.calls.append("abort")

        async def Fulfill(self, *, response):
            """Record a fixed route fulfillment after verified reply status."""

            self.calls.append("fulfill")

        async def Dispose(self):
            """Record release of the completed response."""

            self.calls.append("dispose")

        fetch = Fetch
        abort = Abort
        fulfill = Fulfill

    async def Run():
        """Exercise fixed per-request checks under the same plan and fixture scope."""

        for path, method, resource, media, code, expired, expected in controls:
            early = FIXED_UTC - timedelta(seconds=2)
            stop = FIXED_UTC + timedelta(seconds=-1 if expired else 2)
            targets = scenario.allowed_targets
            scope = ScopeSnapshot(scenario.scope_id, scenario.workspace_id, ScopeAuthorization(
                AuthorizationState.GRANTED, "authority:fixture", "consent:fixture",
                early.isoformat(), stop.isoformat(),
            ), targets=targets, allow=targets)
            replay = Replay(origin, scope, scenario, "fixture", FIXED_MONOTONIC + 2,
                            RequestShape("/", "GET", "document"))
            route = Route(path, method, resource, media, code)

            await replay.RouteRequest(route)

            assert route.calls == expected, "The route granted an unapproved request or response"
            assert bool(replay.observations) == ("fulfill" in expected), (
                "A refused response leaked into successful native metadata"
            )

    origin = "http://127.0.0.1:39125"
    scenario = Rebind(ReviewPlan(PLAN.read_bytes()), origin, "owned-browser-guard")
    controls = [
        ("/", "GET", "document", "", 200, False, ["upstream", "fulfill", "dispose"]),
        ("/outside-plan", "GET", "document", "", 200, False, ["abort"]),
        ("/", "POST", "document", "", 200, False, ["abort"]),
        ("/", "GET", "fetch", "", 200, False, ["abort"]),
        ("/", "GET", "document", "text/plain", 200, False, ["abort"]),
        ("/", "GET", "document", "", 302, False, ["upstream", "abort", "dispose"]),
        ("/", "GET", "document", "", 200, True, ["abort"]),
    ]
    asyncio.run(Run())


def WorkerReplay():
    """Construct the exact test plan and finite prepared browser context for unit controls."""

    from fuzzy1337.browser_journey_worker import Replay
    from fuzzy1337.scope import AuthorizationState, ScopeAuthorization, ScopeSnapshot

    origin = "http://127.0.0.1:39125"
    scenario = Rebind(ReviewPlan(PLAN.read_bytes()), origin, "owned-browser-worker")
    snapshot = ScopeSnapshot(scenario.scope_id, scenario.workspace_id, ScopeAuthorization(
        AuthorizationState.GRANTED, "authority:fixture", "consent:fixture", FIXED_UTC.isoformat(),
        (FIXED_UTC + timedelta(seconds=5)).isoformat(),
    ), targets=scenario.allowed_targets, allow=scenario.allowed_targets)

    return Replay(origin, snapshot, scenario, "fixture", FIXED_MONOTONIC + 4)


def test_WorkerReplaysBrowserEventsAndClosesUnexpectedResources(monkeypatch, workerClock):
    """Exercise all fixed action dispatch and refusal callbacks without a network transport."""

    import asyncio
    from unittest.mock import AsyncMock

    from fuzzy1337 import browser_journey_worker as worker
    from fuzzy1337.browser_journey import SelectAction

    replay = WorkerReplay()
    locator = SimpleNamespace(fill=AsyncMock(), click=AsyncMock(), wait_for=AsyncMock())
    check = SimpleNamespace(to_contain_text=AsyncMock())
    page = SimpleNamespace(url="", locator=lambda selected: locator, goto=AsyncMock())
    close = AsyncMock()
    cancel = AsyncMock()
    pause = AsyncMock()
    monkeypatch.setattr(worker, "asyncio", SimpleNamespace(wait_for=asyncio.wait_for, sleep=pause))

    def CompleteRequest():
        """Return the one declared observation from the fixed browser-control double."""

        if replay.pending is not None:
            action = replay.pending
            status = 401 if replay.stepId in {"before", "after"} else 200

            if action.bodyKind == "form":
                page.url = replay.origin + action.path

            replay.pending = None
            replay.observations.append({"status": status})
            replay.requestResult.set()

    async def Navigate(address, **options):
        """Set only the selected destination and emit its controlled response."""

        page.url = address
        CompleteRequest()

    async def Click(*, timeout):
        """Emit the single closed request for an ordinary browser event."""

        CompleteRequest()

    async def Run():
        """Confirm the real worker's step order, assertions, events and refusal counters."""

        page.goto.side_effect = Navigate
        locator.click.side_effect = Click

        first, *remaining = replay.scenario.steps

        for step in (replace(first, think_time_ms=250), *remaining):
            expected = SelectAction(step, replay.origin)
            await replay.RunStep(page, step, lambda requested: check)

            if expected.dataKey:
                assert locator.fill.await_count > 0, "The selected form control was never filled"

        pause.assert_awaited_once_with(0.25)
        await replay.RefuseSocket(SimpleNamespace(close=close))
        await replay.RefusePopup(SimpleNamespace(close=close))
        await replay.RefuseDownload(SimpleNamespace(cancel=cancel))
        assert replay.completed == 10 and len(replay.observations) == 8, "Unexpected step mapping"
        assert replay.policyRefusals == 3 and close.await_count == 2 and cancel.await_count == 1, (
            "An unexpected browser resource stayed open"
        )

        with pytest.raises(BrowserJourneyError, match="assertion"):
            await replay.RunStep(page, replay.scenario.steps[2], lambda requested: check)

        badStatus = replace(replay.scenario.steps[0], assertions=(replace(
            replay.scenario.steps[0].assertions[0], expected=200,
        ),))

        with pytest.raises(BrowserJourneyError, match="assertion"):
            await replay.RunStep(page, badStatus, lambda requested: check)

    asyncio.run(Run())


@pytest.mark.parametrize(("mode", "expected"), [
    ("normal", "completed"),
    ("timeout", "deadline"),
    ("missing", "engine"),
    ("wrong-driver", "engine"),
    ("wrong-browser", "engine"),
    ("wrong-assertion", "assertion"),
    ("denied-action", "policy"),
])
def test_WorkerExecutionClosesIsolatedContextAndClassifiesTerminalState(
    monkeypatch, workerClock, mode, expected,
):
    """Check optional-engine refusal and settled cleanup with a browser control double."""

    import asyncio
    from contextlib import asynccontextmanager
    from unittest.mock import AsyncMock, Mock

    from fuzzy1337 import browser_journey_worker as worker

    context = SimpleNamespace(
        route=AsyncMock(), route_web_socket=AsyncMock(), new_page=AsyncMock(
            return_value=SimpleNamespace(on=Mock())
        ), close=AsyncMock(), on=Mock(),
    )
    browser = SimpleNamespace(version=worker.CHROMIUM_VERSION if mode != "wrong-browser" else "0",
        new_context=AsyncMock(return_value=context), close=AsyncMock())
    replay = WorkerReplay()

    @asynccontextmanager
    async def Engine():
        """Expose a browser facade ready for the real worker to close."""

        yield SimpleNamespace(chromium=SimpleNamespace(launch=AsyncMock(return_value=browser)))

    def SelectEngine(name):
        """Return the selected optional provider, or a deterministic absence."""

        if mode == "missing":
            raise ImportError("optional package is absent")

        return SimpleNamespace(async_playwright=Engine, expect=Mock(), Error=RuntimeError)

    async def Step(page, selected, expectation):
        """Terminate a step with the selected owned failure mode."""

        if mode == "denied-action":
            replay.Refuse()

        if mode == "wrong-assertion":
            raise AssertionError("independent UI condition failed")

    monkeypatch.setattr(worker, "import_module", SelectEngine)
    driver = "0" if mode == "wrong-driver" else worker.PLAYWRIGHT_VERSION
    monkeypatch.setattr(worker, "version", lambda package: driver)
    monkeypatch.setattr(replay, "RunStep", Step)

    if mode == "timeout":
        replay.deadline = FIXED_MONOTONIC - 1

    assert asyncio.run(worker.Execute(replay)) == expected, "Worker claimed an incorrect outcome"

    if mode in {"normal", "denied-action", "wrong-assertion"}:
        context.close.assert_awaited_once_with()
        browser.close.assert_awaited_once_with()


def test_WorkerTerminalOutputContainsOnlyAdmittedMetadata(tmp_path, monkeypatch, capsysbinary):
    """Exercise the standalone entry path and ensure it writes no private configuration."""

    from fuzzy1337 import browser_journey_worker as worker

    async def Completed(replay):
        """Supply a finite directly declared terminal control to the worker entry point."""

        replay.completed = len(replay.scenario.steps)

        return "completed"

    replay = WorkerReplay()
    config = {"scope": replay.scope.ToDict(), "origin": replay.origin,
              "scenario": replay.scenario.ToDict()}
    source = tmp_path / "worker.json"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(worker, "Execute", Completed)
    monkeypatch.setattr(worker, "ReadSessionPassphrase", lambda: "synthetic-transient-value")

    assert worker.Main() == 2, "The worker must refuse a missing private invocation"
    source.write_bytes(Encode({**config, "origin": "http://127.0.0.2:1"}))
    assert worker.Main() == 2, "The worker must reject a different routing origin"
    source.write_bytes(Encode({**config, "passphrase": "synthetic-transient-value"}))
    assert worker.Main() == 2, "The worker must reject a secret-bearing configuration"
    source.write_bytes(Encode(config))
    assert worker.Main() == 0, "The worker could not publish an admitted terminal record"
    outcome = capsysbinary.readouterr().out
    assert b"synthetic-transient-value" not in outcome, "Worker emitted private configuration"
    assert json.loads(outcome) == {
        "outcome": "completed", "completed_steps": 10, "requests": [], "policy_refusals": 0,
    }, "Worker emitted unexpected transport fields"


def test_ReportJourneyRequiresExplicitInputPinConsentAndFreshOutput(tmp_path, monkeypatch):
    """Cover the installed report dispatch boundary without running an engine in unit tests."""

    import hashlib
    from io import StringIO

    from fuzzy1337 import browser_journey
    from fuzzy1337.report_commands import RunReportCommands

    evidence = tmp_path / "evidence"
    evidence.mkdir()
    target = tmp_path / "receipt.json"
    plan = PLAN.read_bytes()
    inputPin = hashlib.sha256(plan).hexdigest()

    async def Complete(raw, owner, *, confirmed):
        """Check exact SDK parameters from the product and return a finite terminal record."""

        assert raw == plan and owner.root == evidence and confirmed is True, (
            "The command must preserve the exact selected plan and explicit consent"
        )

        return {"outcome": "completed", "fixture_requests_served": 8}

    monkeypatch.setattr(browser_journey, "RunOwnedBrowserJourney", Complete)
    arguments = [
        "browser-journey", str(PLAN), "--evidence-dir", str(evidence), "--output", str(target),
    ]

    for digest, consent, expected, published in [
        ("xyz", True, 2, False), ("0" * 64, True, 4, False),
        (inputPin, False, 2, False), (inputPin, True, 0, True),
    ]:
        command = [*arguments, "--sha256", digest]

        if consent:
            command.append("--confirm-owned-fixture")

        output = StringIO()
        assert RunReportCommands(command, output, json_output=True) == expected, (
            "The command returned an incorrect configuration status"
        )
        envelope = json.loads(output.getvalue())
        assert target.exists() is published and envelope["published"] is published, (
            "Publication status must reflect the actual receipt file"
        )

    assert envelope["receipt_sha256"] == hashlib.sha256(target.read_bytes()).hexdigest(), (
        "The command result must pin the file it published"
    )
    helpOutput = StringIO()
    assert RunReportCommands(["browser-journey", "--help"], helpOutput) == 0, (
        "Reading the owned profile help must require no engine invocation"
    )


def _SaveReviewReceipt(rootPath, completed, *, runToken="1", planToken="2", requestLimit=4):
    """Write a finite QA receipt's real owned artifacts without a browser or server."""

    import hashlib

    from fuzzy1337.adapters import (
        AdapterExecution,
        AdapterInvocation,
        AdapterRequest,
        ExecutionState,
        ImpactLevel,
    )
    from fuzzy1337.adapters.contracts import SerializeContract
    from fuzzy1337.browser_journey import CAPABILITY, PLAYWRIGHT_VERSION, PROVIDER, EvidenceLink
    from fuzzy1337.evidence import EvidenceProvenance, LocalEvidenceStore
    from fuzzy1337.scope import ScopeSnapshot

    root = rootPath / "evidence"
    root.mkdir(parents=True)
    store = LocalEvidenceStore(root)
    runId = "browser-qa-" + runToken * 32
    scope = ScopeSnapshot(runId, runId)
    parameters = {"original_plan_sha256": planToken * 64, "effective_plan_sha256": "3" * 64,
                  "scope_revision": scope.revision, "max_requests": requestLimit}
    invocationBytes = SerializeContract(AdapterInvocation(
        PROVIDER, AdapterRequest(CAPABILITY.identifier, "target:fixture", ImpactLevel.SAFE,
                                 parameters), ("test-only-executable",), 3,
    )).encode()
    timestamp = "2026-12-07T10:00:00+00:00"
    execution = (AdapterExecution(ExecutionState.SUCCEEDED, 0, 0.1) if completed
                 else AdapterExecution(ExecutionState.CANCELLED, None, 0.1))
    provenance = EvidenceProvenance(
        runId, scope.Reference(), CAPABILITY.identifier, "1", PLAYWRIGHT_VERSION,
        timestamp, timestamp, hashlib.sha256(invocationBytes).hexdigest(), execution,
    )
    fixtureStatus = 200 if completed else 401
    fixtureRow = {"status": fixtureStatus, "path": "/saved-private-label"}
    fixture = store.Put(Encode({"requests": [fixtureRow], "refusals": 0}),
                        "browser-qa-fixture-log", "application/json", provenance)
    scopeRecord = store.Put(Encode(scope.ToDict()), "browser-qa-fixture-scope",
                            "application/json", provenance)
    invocation = store.Put(invocationBytes, "browser-qa-invocation", "application/json", provenance)
    browserLink = None

    if completed:
        browser = store.Put(Encode({"outcome": "completed", "completed_steps": 1,
                                    "policy_refusals": 0, "requests": [fixtureRow]}),
                            "browser-qa-metadata", "application/json", provenance)
        browserLink = EvidenceLink(browser)

    outcome = "completed" if completed else "cancelled"
    termination = "process_exit" if completed else "cancellation"
    receipt = {
        "schema_version": 1, "kind": "owned-browser-qa", "run_id": runId,
        "outcome": outcome, "termination": termination,
        "original_plan_sha256": parameters["original_plan_sha256"],
        "effective_plan_sha256": parameters["effective_plan_sha256"],
        "request_limit": requestLimit, "fixture_requests_served": 1, "session_closed": True,
        "browser_observation": browserLink, "fixture_observation": EvidenceLink(fixture),
        "scope": EvidenceLink(scopeRecord), "invocation": EvidenceLink(invocation),
        "provenance": provenance.ToDict(),
    }

    return receipt, root.rename(rootPath / "portable"), fixture


@pytest.mark.parametrize("completed", [True, False])
def test_OfflineReviewBindsSavedReceiptToItsOwnEvidence(tmp_path, capsys, completed):
    """Use the CLI and physical evidence owner without starting a browser or server."""

    import hashlib

    from fuzzy1337.browser_journey import EvidenceLink
    from fuzzy1337.cli import Main

    receipt, moved, fixture = _SaveReviewReceipt(tmp_path, completed)
    receiptPath = tmp_path / "receipt.json"
    outcome = "completed" if completed else "cancelled"
    termination = "process_exit" if completed else "cancellation"
    fixtureStatus = 200 if completed else 401

    def Invoke(document, expected: int, *, pin: str | None = None, asJson: bool = True) -> str:
        """Drive the normal command and return only its safe projected result."""

        raw = Encode(document) + b"\n"
        receiptPath.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest() if pin is None else pin
        command = ["report", "browser-journey-review", str(receiptPath),
                   "--sha256", digest, "--evidence-dir", str(moved)]
        status = Main(["--json", *command] if asJson else command)
        assert status == expected, "Receipt integrity and QA outcomes must be distinct"
        result = capsys.readouterr().out
        assert "/saved-private-label" not in result, "The CLI leaked a retained input value"
        assert receiptPath.read_bytes() == raw, "Read-only review modified its selected receipt"

        return result

    result = json.loads(Invoke(receipt, 0))
    assert result["status"] == "verified" and result["run_outcome"] == outcome, (
        "An intact cancelled run must remain cancelled at the QA level"
    )
    assert result["fixture_response_statuses"] == [fixtureStatus] and (
        result["verified_originals"] == (4 if completed else 3)
        and result["browser_observation_verified"] is completed
    ), "Response status and original counts must come from the saved evidence"
    assert f"Termination: {termination}." in Invoke(receipt, 0, asJson=False), (
        "The text presentation must attribute the verified run's termination"
    )
    assert json.loads(Invoke(receipt, 4, pin="0" * 64))["failure"] == "receipt-integrity", (
        "Saved evidence must not substitute for the independently supplied receipt pin"
    )
    assert json.loads(Invoke({**receipt, "scope": EvidenceLink(fixture)}, 4))["failure"] == (
        "evidence-integrity"
    ), "A valid manifest ID bound to the wrong role must be refused"
    assert json.loads(Invoke({**receipt, "effective_plan_sha256": "4" * 64}, 4))["failure"] == (
        "evidence-integrity"
    ), "The retained invocation must agree with the receipt's effective plan"

    if completed:
        assert json.loads(Invoke({**receipt, "outcome": "assertion"}, 4))["failure"] == (
            "evidence-integrity"
        ), "A re-pinned outcome must agree with the browser observation"

    else:
        assert json.loads(Invoke({**receipt, "outcome": "timed-out", "termination": "timeout"},
                                 4))["failure"] == "evidence-integrity", (
            "A re-pinned termination must agree with the executor state"
        )

    (moved / fixture.reference.locator).write_bytes(b"corrupt")
    assert json.loads(Invoke(receipt, 4))["failure"] == "evidence-integrity", (
        "A modified original must not be reported as intact"
    )


@pytest.mark.parametrize(("scenario", "expectedFailure", "failedSide"), [
    ("changed", None, None),
    ("unchanged", None, None),
    ("same-run", "same-run", None),
    ("another-plan", "incomparable-runs", None),
    ("another-limit", "incomparable-runs", None),
    ("bad-pin", "receipt-integrity", "candidate"),
    ("bad-original", "evidence-integrity", "baseline"),
])
def test_OfflineCompareChecksBothReceiptsBeforeProjectingDrift(
    tmp_path, capsys, scenario, expectedFailure, failedSide,
):
    """Exercise comparison through the CLI against two independently pinned local stores."""

    import hashlib

    from fuzzy1337.cli import Main

    baseline, baselineRoot, fixture = _SaveReviewReceipt(tmp_path / "baseline", True)
    candidate, candidateRoot, _ = _SaveReviewReceipt(
        tmp_path / "candidate", scenario != "changed",
        runToken="1" if scenario == "same-run" else "4",
        planToken="5" if scenario == "another-plan" else "2",
        requestLimit=5 if scenario == "another-limit" else 4,
    )
    baselinePath = baselineRoot.parent / "result.json"
    candidatePath = candidateRoot.parent / "result.json"
    baselineRaw = Encode(baseline) + b"\n"
    candidateRaw = Encode(candidate) + b"\n"
    baselinePath.write_bytes(baselineRaw)
    candidatePath.write_bytes(candidateRaw)
    candidateDigest = hashlib.sha256(candidateRaw).hexdigest()

    if scenario == "bad-original":
        (baselineRoot / fixture.reference.locator).write_bytes(b"corrupt")

    command = [
        "report", "browser-journey-compare", str(baselinePath), str(candidatePath),
        "--baseline-sha256", hashlib.sha256(baselineRaw).hexdigest(),
        "--baseline-evidence-dir", str(baselineRoot),
        "--candidate-sha256", "0" * 64 if scenario == "bad-pin" else candidateDigest,
        "--candidate-evidence-dir", str(candidateRoot),
    ]
    assert Main(["--json", *command]) == (4 if expectedFailure else 0), (
        "The compare exit status must distinguish verification failure from QA drift"
    )
    terminal = capsys.readouterr().out
    result = json.loads(terminal)
    assert "/saved-private-label" not in terminal and str(tmp_path) not in terminal, (
        "Comparison must not leak input paths or retained request labels"
    )
    assert baselinePath.read_bytes() == baselineRaw and candidatePath.read_bytes() == candidateRaw
    assert result["failure"] == expectedFailure and result["failed_side"] == failedSide

    if expectedFailure:
        assert result["status"] == "failed"
        assert {"baseline", "candidate", "changed_fields"}.isdisjoint(result)

        return

    expectedChanges = [
        "run_outcome", "termination", "fixture_response_statuses", "verified_originals",
        "browser_observation_verified",
    ]
    assert result["status"] == "verified"
    assert result["changed_fields"] == (expectedChanges if scenario == "changed" else [])
    assert result["baseline"]["fixture_response_statuses"] == [200]
    assert result["candidate"]["fixture_response_statuses"] == (
        [401] if scenario == "changed" else [200]
    )

    if scenario == "changed":
        assert Main(command) == 0
        text = capsys.readouterr().out
        assert "Baseline: completed (process_exit)." in text
        assert "Candidate: cancelled (cancellation)." in text


@pytest.mark.parametrize(("frame", "uidDelta", "expected"), [
    (b"owner-private-name\n", 0, "owner-private-name"),
    (b"owner-private-name", 0, None),
    (b"abc\n", 1, None),
    (b"X" * 65 + b"\n", 0, None),
    (b"\x00\n", 0, None),
])
def test_WorkerAcceptsOnlyACompleteSameUidCredentialFrame(monkeypatch, frame, uidDelta, expected):
    """Exercise rejected private credential frames without opening a network connection."""

    import struct
    from io import BytesIO

    from fuzzy1337 import browser_journey_worker as worker

    class Channel:
        """Expose a finite peer identity and controlled socket data."""

        def __enter__(self):
            """Return the single active mock control socket."""

            return self

        def __exit__(self, *error):
            """Finish the socket context."""

        def Settimeout(self, seconds):
            """Require a finite maximum wait."""

            assert 0 < seconds <= 5, "The private IPC may not wait indefinitely"

        def Connect(self, address):
            """Accept only the worker's fixed private socket name."""

            assert address == worker.SESSION_SOCKET, "The socket cannot select a destination"

        def Getsockopt(self, level, option, size):
            """Provide the bounded expected peer credentials."""

            assert size == struct.calcsize("3i"), "Malformed peer credential buffer size"

            return struct.pack("3i", 7, 42 + uidDelta, 42)

        def Makefile(self, mode):
            """Return at most the test-authored response bytes."""

            assert mode == "rb", "The worker must never write the credential to a stream"

            return BytesIO(frame)

        settimeout = Settimeout
        connect = Connect
        getsockopt = Getsockopt
        makefile = Makefile

    shim = type("SocketModule", (), {
        "AF_UNIX": 1, "SOCK_STREAM": 1, "SOL_SOCKET": 1, "SO_PEERCRED": 17,
        "socket": staticmethod(lambda *options: Channel()),
    })
    monkeypatch.setattr(worker, "socket", shim)
    monkeypatch.setattr(worker.os, "getuid", lambda: 42, raising=False)

    if expected is None:
        with pytest.raises(BrowserJourneyError, match="session-channel"):
            worker.ReadSessionPassphrase()

    else:
        assert worker.ReadSessionPassphrase() == expected, "The owned complete frame was refused"


@pytest.mark.parametrize("peerUid", [83, 84, None])
def test_LauncherHandsOffOnlyToOneSameUidPeerAndSettles(peerUid, tmp_path, monkeypatch):
    """Cover platform-independent owner, wrong-peer and unclaimed IPC behavior."""

    import asyncio

    from fuzzy1337 import browser_journey

    endpoint = tmp_path / browser_journey.SESSION_SOCKET

    class TestSocket:
        """Expose the owner-controlled lifecycle without real transport in a unit case."""

        def __enter__(self):
            """Return the single scope-bound endpoint."""

            return self

        def __exit__(self, *error):
            """Close the controlled endpoint."""

            self.Close()

        def Configure(self, value):
            """Require nonblocking transport."""

            assert value is False, "The launcher configured blocking private IPC"

        def Bind(self, address):
            """Record the fixed namespace entry used by the approved test owner."""

            assert address == f"/proc/self/fd/9/{endpoint.name}", "Unanchored socket bind"
            endpoint.touch()

        def Listen(self, limit):
            """Set a finite connection backlog."""

            assert limit == 1, "The launcher selected more than one caller"

        def Close(self):
            """Record closure before the owning context returns."""

            closed.set()

        def GetCredentials(self, level, option, size):
            """Supply one selected local peer identity."""

            assert peerUid is not None, "A connection cannot follow an unclaimed channel"

            return browser_journey.PEER_CREDENTIALS.pack(19, peerUid, 83)

        setblocking = Configure
        bind = Bind
        listen = Listen
        close = Close
        getsockopt = GetCredentials

    async def Accept(sock):
        """Return the selected bounded peer, or wait for cancellation."""

        accepted.set()

        if peerUid is None:
            await asyncio.Event().wait()

        return TestSocket(), ""

    async def Send(sock, data):
        """Observe only the one frame sent through the approved local channel."""

        frames.append(data)

    async def Run():
        """Verify the exact controller and its cleanup using an in-memory socket double."""

        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "sock_accept", Accept)
        monkeypatch.setattr(loop, "sock_sendall", Send)

        async with browser_journey.SessionPassphraseChannel(tmp_path, "ipc-test-value", timeout=5):
            await accepted.wait()

            if peerUid is not None:
                await closed.wait()

        assert closed.is_set(), "The private listener did not settle"
        assert not endpoint.exists(), "The private namespace entry survived cancellation"
        assert frames == ([b"ipc-test-value\n"] if peerUid == 83 else []), (
            "The credential was refused or offered to the wrong peer"
        )

    monkeypatch.setattr(browser_journey, "socket", SimpleNamespace(
        AF_UNIX=1, SOCK_STREAM=1, SOL_SOCKET=1, SO_PEERCRED=17,
        socket=lambda *options: TestSocket(),
    ))
    monkeypatch.setattr(browser_journey, "os", SimpleNamespace(
        O_RDONLY=0, O_DIRECTORY=0, O_CLOEXEC=0,
        open=lambda *options: 9, close=lambda fd: None, getuid=lambda: 83,
    ))
    accepted = asyncio.Event()
    closed = asyncio.Event()
    frames = []
    asyncio.run(Run())
