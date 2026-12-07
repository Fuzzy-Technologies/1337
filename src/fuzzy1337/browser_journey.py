# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Own and verify one bounded browser QA session against a shipped loopback fixture."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import socket
import struct
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass, field, replace
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from typing import cast
from urllib.parse import parse_qs
from uuid import uuid4

from fuzzy1337.adapters import AdapterInvocation, AdapterRequest, ExecutionState, ImpactLevel
from fuzzy1337.adapters.contracts import SerializeContract
from fuzzy1337.adapters.page_capture import PLAYWRIGHT_VERSION
from fuzzy1337.evidence import EvidenceProvenance, EvidenceRecord, LocalEvidenceStore
from fuzzy1337.executors import CapabilityDescriptor, LocalExecutionRequest, LocalExecutor
from fuzzy1337.executors.contracts import ExecutionResources, ExecutionTermination
from fuzzy1337.executors.owned_process import RequireLinuxOwnership
from fuzzy1337.journeys import (
    MAX_JOURNEY_BYTES,
    JourneyOperation,
    JourneyScenario,
    JourneyStep,
    PrepareJourney,
)
from fuzzy1337.policy import CapabilityPermission, ImpactPolicy, PolicyContext, PolicyEngine, UtcNow
from fuzzy1337.scope import (
    AuthorizationState,
    ScopeAuthorization,
    ScopeSnapshot,
    Target,
    TargetKind,
)

LOOPBACK = "127.0.0.1"
PLAN_ORIGIN = f"http://{LOOPBACK}:1"
SESSION_SOCKET = "session.sock"
PEER_CREDENTIALS = struct.Struct("iII")
MAX_REQUESTS = 16
MAX_RECEIPT_BYTES = 16 * 1024
MAX_REVIEW_ORIGINAL_BYTES = 64 * 1024
USER = "fixture-operator"
PROVIDER = "playwright.chromium"
CAPABILITY = CapabilityDescriptor("journey.owned-browser-qa", PROVIDER, ImpactLevel.SAFE)
LOGIN = (
    '<html lang="en"><title>QA fixture</title><h1>Sign in</h1>'
    '<form action="/signin" method="post"><label for="qa-user">User</label>'
    '<input name="user" id="qa-user" required><label for="qa-pass">Passphrase</label>'
    '<input name="passphrase" id="qa-pass" type="password" required>'
    '<button id="qa-signin">Sign in</button></form></html>'
)
SCRIPT = """
const result = document.getElementById("qa-result");
document.getElementById("qa-profile").onclick = async () => {
    const response = await fetch("/api/profile");
    result.textContent = (await response.json()).message;
};
document.getElementById("qa-theme").onclick = async () => {
    const response = await fetch("/api/theme", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({theme: "blue"})
    });
    result.textContent = (await response.json()).message;
};
document.getElementById("qa-boundary").onclick = async () => {
    try {
        await fetch("/outside-plan");
    } catch {
        result.textContent = "Boundary request refused";
    }
};
"""
SCRIPT_HASH = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
DASHBOARD = (
    '<html lang="en"><title>QA fixture</title><h1>Fixture dashboard</h1>'
    '<button id="qa-profile">Read profile</button><button id="qa-theme">Save theme</button>'
    '<button id="qa-boundary">Check request boundary</button><output id="qa-result"></output>'
    '<form action="/signout" method="post"><button id="qa-signout">Sign out</button></form>'
    f'<script>{SCRIPT}</script></html>'
)


@dataclass(frozen=True, slots=True)
class RequestShape:
    """Identify one fixed browser request and its independently recognised body format."""

    path: str
    method: str
    resource: str
    bodyKind: str = "none"


@dataclass(frozen=True, slots=True)
class FixtureAction:
    """Pair a reviewed action with the sole upstream request and selected data binding."""

    request: RequestShape | None = None
    dataKey: str | None = None


ACTIONS = {
    (JourneyOperation.NAVIGATE, "/", None): FixtureAction(RequestShape("/", "GET", "document")),
    (JourneyOperation.NAVIGATE, "/api/profile", None): FixtureAction(
        RequestShape("/api/profile", "GET", "document"),
    ),
    (JourneyOperation.FILL, "/", "#qa-user"): FixtureAction(dataKey="user"),
    (JourneyOperation.FILL, "/", "#qa-pass"): FixtureAction(dataKey="passphrase"),
    (JourneyOperation.CLICK, "/", "#qa-signin"): FixtureAction(
        RequestShape("/signin", "POST", "document", "form"),
    ),
    (JourneyOperation.CLICK, "/signin", "#qa-profile"): FixtureAction(
        RequestShape("/api/profile", "GET", "fetch"),
    ),
    (JourneyOperation.CLICK, "/signin", "#qa-theme"): FixtureAction(
        RequestShape("/api/theme", "POST", "fetch", "json"),
    ),
    (JourneyOperation.CLICK, "/signin", "#qa-signout"): FixtureAction(
        RequestShape("/signout", "POST", "document", "form"),
    ),
    (JourneyOperation.CLICK, "/signin", "#qa-boundary"): FixtureAction(),
}
ROUTES = frozenset({"/", "/signin", "/signout", "/api/profile", "/api/theme"})
MEDIA = {"form": "application/x-www-form-urlencoded", "json": "application/json"}
RESPONSE_MEDIA = frozenset({"text/html", "text/plain", MEDIA["json"]})


class BrowserJourneyError(ValueError):
    """Report a fixed browser QA failure category without request details."""


def SelectAction(step: JourneyStep, origin: str) -> FixtureAction:
    """Recognize only a closed fixture action on its exact declared page.

    Args:
        step: Declared QA step.
        origin: Exact origin of the declared fixture.

    Returns:
        The matching fixture action.
    """

    key = step.operation, step.target.value.removeprefix(origin), step.selector
    action = ACTIONS.get(key)

    if not step.target.value.startswith(origin + "/") or (
        action is None or step.test_data_key != action.dataKey or step.think_time_ms > 2000
    ):
        raise BrowserJourneyError("plan-profile")

    return action


def ReviewPlan(raw: bytes) -> JourneyScenario:
    """Review the declaration before allocation, binding, browser launch or any target contact.

    Args:
        raw: Bytes of the supplied journey plan.

    Returns:
        The reviewed journey declaration.
    """

    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_JOURNEY_BYTES:
        raise BrowserJourneyError("plan-schema")

    try:
        scenario = JourneyScenario.FromJson(raw.decode("utf-8"))

    except ValueError:
        pass

    else:
        limits = scenario.workload
        allowed = {target.value for target in scenario.allowed_targets}

        if limits.iterations != 1 or limits.concurrency != 1 or (
            not 3 <= limits.max_duration_seconds <= 30
            or not 1 <= limits.max_requests <= MAX_REQUESTS
            or len(scenario.steps) > 16 or not allowed <= {PLAN_ORIGIN + path for path in ROUTES}
            or scenario.session_reference not in {None, "session:owned-browser"}
            or scenario.test_data_reference not in {None, "test-data:owned-browser"}
        ):
            raise BrowserJourneyError("plan-profile")

        for step in scenario.steps:
            action = SelectAction(step, PLAN_ORIGIN)

            if action.request is not None and PLAN_ORIGIN + action.request.path not in allowed:
                raise BrowserJourneyError("plan-scope")

        return scenario

    raise BrowserJourneyError("plan-schema")


@dataclass(slots=True)
class FixtureState:
    """Hold only invocation-local synthetic session state and the independent server log."""

    limit: int
    passphrase: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    session: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    active: bool = False
    theme: str = "standard"
    refusals: int = 0
    records: list[dict[str, object]] = field(default_factory=list)
    lock: Lock = field(default_factory=Lock)


def Process(
    state: FixtureState, route: str, method: str, content: str, raw: bytes, cookie: str,
) -> tuple[int, str, bytes, str]:
    """Apply the fixture's closed request contract without trusting browser observations.

    Args:
        state: Current fixture state.
        route: Request path observed by the fixture.
        method: Observed HTTP method.
        content: Declared request media type.
        raw: Observed request body bytes.
        cookie: Observed cookie header.

    Returns:
        Response status, media type, body bytes, and any replacement cookie header.
    """

    authenticated = state.active and secrets.compare_digest(
        cookie.encode("latin-1"), ("qa_session=" + state.session).encode("ascii"),
    )
    replacement = ""

    if (method, route) == ("GET", "/"):
        status, media, body = 200, "text/html", LOGIN

    elif (method, route, content) == ("POST", "/signin", MEDIA["form"]):
        try:
            values = parse_qs(raw.decode("ascii"), strict_parsing=True, max_num_fields=2)

        except ValueError:
            values = {}

        if values == {"user": [USER], "passphrase": [state.passphrase]}:
            state.active = True
            replacement = "qa_session=" + state.session + "; HttpOnly; SameSite=Strict; Path=/"
            status, media, body = 200, "text/html", DASHBOARD

        else:
            status, media, body = 401, "text/plain", "fixture sign-in refused"

    elif (method, route, content) == ("POST", "/signout", MEDIA["form"]) and authenticated:
        state.active = False
        replacement = "qa_session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"
        status, media, body = 200, "text/html", LOGIN

    elif (method, route) == ("GET", "/api/profile") and authenticated:
        status, media = 200, MEDIA["json"]
        body = json.dumps({"message": "Fixture theme: " + state.theme})

    elif (method, route, content) == ("POST", "/api/theme", MEDIA["json"]) and authenticated:
        if raw == b'{"theme":"blue"}':
            state.theme = "blue"
            status, media, body = 200, MEDIA["json"], '{"message":"Fixture theme saved"}'

        else:
            status, media, body = 400, "text/plain", "fixture preference refused"

    else:
        status, media, body = 401, "text/plain", "session required"

    state.records.append({
        "path": route, "method": method, "status": status, "session_before": authenticated,
        "session_after": state.active, "response_media": media, "request_kind": (
            "form" if content == MEDIA["form"] else "json" if content == MEDIA["json"] else "none"
        ),
    })

    return status, media, body.encode(), replacement


@contextmanager
def OpenFixture(state: FixtureState) -> Iterator[HTTPServer]:
    """Own a literal loopback listener and close it after the browser owner settles.

    Args:
        state: State owned by the fixture.

    Yields:
        The listener for the lifetime of the context.
    """

    class Handler(BaseHTTPRequestHandler):
        """Limit requests to the fixture and retain no access logs, bodies or credentials."""

        timeout = 0.75

        def LogMessage(self, format: str, *args: object) -> None:
            """Suppress request and server log text."""

        log_message = LogMessage

        def DoRequest(self) -> None:
            """Admit one bounded method/path and send the fixed response with restrictive CSP."""

            with state.lock:
                try:
                    count = int(self.headers.get("Content-Length", "0"))

                except ValueError:
                    count = -1

                port = cast(HTTPServer, self.server).server_port

                if self.path not in ROUTES or not 0 <= count <= 512 or (
                    len(state.records) >= state.limit
                    or self.headers.get("Host") != f"{LOOPBACK}:{port}"
                ):
                    state.refusals = min(state.refusals + 1, MAX_REQUESTS + 1)
                    self.send_error(403)

                    return

                status, media, body, cookie = Process(
                    state, self.path, self.command, self.headers.get_content_type()
                    if self.command == "POST" else "", self.rfile.read(count),
                    self.headers.get("Cookie", ""),
                )

            self.send_response(status)
            self.send_header("Content-Type", media + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'sha256-" + SCRIPT_HASH
                             + "'; connect-src 'self'; form-action 'self'; base-uri 'none'")

            if cookie:
                self.send_header("Set-Cookie", cookie)

            self.end_headers()
            self.wfile.write(body)

        do_GET = DoRequest
        do_POST = DoRequest

    with HTTPServer((LOOPBACK, 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()

        try:
            yield server

        finally:
            server.shutdown()
            thread.join(timeout=2)

            if thread.is_alive():
                raise BrowserJourneyError("fixture-cleanup")


def Encode(document: object) -> bytes:
    """Render a finite record in canonical UTF-8 bytes.

    Args:
        document: Record to serialize.

    Returns:
        Canonical UTF-8 JSON bytes.
    """

    return json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def EvidenceLink(record: EvidenceRecord) -> dict[str, object]:
    """Name one retained original by manifest and verified content address.

    Args:
        record: Retained evidence record.

    Returns:
        The record identifier and its serialized content reference.
    """

    return {"record_id": record.evidence_id, "reference": record.ToDict()["reference"]}


def _ReadReviewOriginal(
    link: object, role: str, provenance: object, evidence: LocalEvidenceStore,
) -> bytes:
    """Verify one exact receipt link, its run custody, and its original content."""

    if not isinstance(link, dict) or not isinstance(link.get("record_id"), str):
        raise BrowserJourneyError("invalid-original-link")

    record = evidence.ReadManifest(link["record_id"])

    if Encode(link) != Encode(EvidenceLink(record)) or (
        Encode(provenance) != Encode(record.provenance.ToDict())
        or record.reference.role != role
        or record.reference.media_type != "application/json"
        or record.reference.size_bytes > MAX_REVIEW_ORIGINAL_BYTES
    ):
        raise BrowserJourneyError("invalid-original-link")

    if role == "browser-qa-invocation" and (
        record.reference.sha256 != record.provenance.invocation_sha256
    ):
        raise BrowserJourneyError("invalid-invocation-pin")

    return evidence.Read(record.reference)


@dataclass(frozen=True, slots=True)
class _SavedBrowserJourneyReview:
    """Keep verified run identity and comparison inputs separate from the public summary."""

    runId: str
    originalPlanSha256: str
    requestLimit: int
    summary: dict[str, object]


def _ReviewSavedBrowserJourney(
    raw: bytes, evidence: LocalEvidenceStore,
) -> _SavedBrowserJourneyReview:
    """Reopen one already-pinned QA receipt and project only verified saved outcomes."""

    if not 1 <= len(raw) <= MAX_RECEIPT_BYTES:
        raise BrowserJourneyError("invalid-receipt")

    document = json.loads(raw)
    originalRoles = {
        "fixture_observation": "browser-qa-fixture-log", "scope": "browser-qa-fixture-scope",
        "invocation": "browser-qa-invocation", "browser_observation": "browser-qa-metadata",
    }
    receiptFields = {
        "schema_version", "kind", "run_id", "outcome", "termination", "original_plan_sha256",
        "effective_plan_sha256", "request_limit", "fixture_requests_served", "session_closed",
        "provenance", *originalRoles,
    }

    if not isinstance(document, dict) or set(document) != receiptFields or (
        Encode(document) + b"\n" != raw or type(document["schema_version"]) is not int
        or document["schema_version"] != 1 or document["kind"] != "owned-browser-qa"
        or document["session_closed"] is not True
    ):
        raise BrowserJourneyError("invalid-receipt")

    runId = document["run_id"]
    provenance = document["provenance"]
    requestLimit = document["request_limit"]
    served = document["fixture_requests_served"]

    if not isinstance(runId, str) or not re.fullmatch(r"browser-qa-[0-9a-f]{32}", runId) or (
        not isinstance(provenance, dict) or provenance.get("workspace_id") != runId
        or provenance.get("scope_reference") != f"scope:{runId}"
        or provenance.get("source_id") != CAPABILITY.identifier
        or provenance.get("source_version") != "1"
        or type(requestLimit) is not int or not 1 <= requestLimit <= MAX_REQUESTS
        or type(served) is not int or not 0 <= served <= requestLimit
    ) or not all(isinstance(document[key], str) and re.fullmatch(r"[0-9a-f]{64}", document[key])
                 for key in ("original_plan_sha256", "effective_plan_sha256")):
        raise BrowserJourneyError("invalid-receipt")

    outcome = document["outcome"]
    termination = ExecutionTermination(document["termination"])
    terminalOutcomes = {
        ExecutionTermination.PROCESS_EXIT: (
            "completed", "unverified", "assertion", "policy", "deadline", "engine",
        ),
        ExecutionTermination.TIMEOUT: ("timed-out",),
        ExecutionTermination.CANCELLATION: ("cancelled",),
        ExecutionTermination.OUTPUT_LIMIT: ("output_limit",),
    }
    hasBrowser = document["browser_observation"] is not None

    execution = provenance.get("execution")
    executorStates = {
        ExecutionTermination.PROCESS_EXIT: (ExecutionState.SUCCEEDED, ExecutionState.FAILED),
        ExecutionTermination.CANCELLATION: (ExecutionState.CANCELLED,),
        ExecutionTermination.TIMEOUT: (ExecutionState.TIMED_OUT,),
        ExecutionTermination.OUTPUT_LIMIT: (ExecutionState.CANCELLED,),
    }

    if outcome not in terminalOutcomes.get(termination, ()) or (
        not isinstance(execution, dict)
        or execution.get("state") not in executorStates.get(termination, ())
    ) or (
        outcome == "completed" and (
            execution.get("state") != ExecutionState.SUCCEEDED or execution.get("exit_code") != 0
        )
    ):
        raise BrowserJourneyError("invalid-outcome")

    originals = {
        key: _ReadReviewOriginal(document[key], role, provenance, evidence)
        for key, role in originalRoles.items() if key != "browser_observation" or hasBrowser
    }
    scope = ScopeSnapshot.FromDict(json.loads(originals["scope"]))

    if scope.workspace_id != runId or scope.Reference() != provenance["scope_reference"]:
        raise BrowserJourneyError("invalid-scope")

    invocation = json.loads(originals["invocation"])
    parameters = {
        "original_plan_sha256": document["original_plan_sha256"],
        "effective_plan_sha256": document["effective_plan_sha256"],
        "scope_revision": scope.revision, "max_requests": requestLimit,
    }

    if Encode(invocation["request"]["parameters"]) != Encode(parameters):
        raise BrowserJourneyError("invalid-invocation-pin")

    fixture = json.loads(originals["fixture_observation"])
    rows = fixture["requests"]

    if not isinstance(rows, list) or len(rows) != served or any(
        not isinstance(row, dict) or type(row.get("status")) is not int
        or not 100 <= row["status"] <= 599 for row in rows
    ):
        raise BrowserJourneyError("invalid-fixture-observation")

    statuses = [row["status"] for row in rows]
    metadata = json.loads(originals["browser_observation"]) if hasBrowser else None

    if termination is ExecutionTermination.PROCESS_EXIT and outcome != "unverified" and (
        not isinstance(metadata, dict) or metadata.get("outcome") != outcome
        or fixture["refusals"] != 0 or (outcome == "completed" and metadata["policy_refusals"] != 0)
    ):
        raise BrowserJourneyError("invalid-outcome")

    if hasBrowser and (
        not isinstance(metadata, dict)
        or [row["status"] for row in metadata["requests"]] != statuses
    ):
        raise BrowserJourneyError("invalid-browser-observation")

    summary: dict[str, object] = {
        "run_outcome": outcome, "termination": termination.value,
        "fixture_response_statuses": statuses, "verified_originals": len(originals),
        "browser_observation_verified": hasBrowser,
    }

    return _SavedBrowserJourneyReview(runId, document["original_plan_sha256"], requestLimit,
                                      summary)


def Rebind(scenario: JourneyScenario, origin: str, runId: str) -> JourneyScenario:
    """Replace only the fixed placeholder with this invocation's owned loopback port.

    Args:
        scenario: Previously reviewed declaration.
        origin: Origin owned by the current QA run.
        runId: Identifier for the current QA run.

    Returns:
        The declaration bound to this run.
    """

    def RebindTarget(target: Target) -> Target:
        """Create an exact URL target for the selected fixture listener."""

        return Target(TargetKind.URL, origin + target.value.removeprefix(PLAN_ORIGIN))

    return replace(scenario, workspace_id=runId, scope_id=runId, allowed_targets=tuple(
        RebindTarget(target) for target in scenario.allowed_targets
    ), steps=tuple(replace(step, target=RebindTarget(step.target)) for step in scenario.steps))


def CrossCheck(
    raw: bytes, independent: list[dict[str, object]], scenario: JourneyScenario, origin: str,
) -> dict[str, object] | None:
    """Admit finite browser records that agree with the selected steps and the fixture log.

    Args:
        raw: Browser metadata record bytes.
        independent: Independent observations from the fixture.
        scenario: Reviewed declaration for this run.
        origin: Exact origin for this run.

    Returns:
        The admitted metadata or None when validation fails.
    """

    try:
        document = json.loads(raw)
        rows = document["requests"]
        completed = document["completed_steps"]
        fields = {"step_id", "path", "method", "status", "resource", "request_kind",
                  "response_media"}

        if Encode(document) != raw or set(document) != {
            "outcome", "completed_steps", "requests", "policy_refusals",
        } or document["outcome"] not in {"completed", "assertion", "policy", "deadline", "engine"}:
            return None

        if type(document["policy_refusals"]) is not int or (
            not 0 <= document["policy_refusals"] <= MAX_REQUESTS + 1
        ) or type(completed) is not int or not 0 <= completed <= len(scenario.steps) or (
            type(rows) is not list or len(rows) != len(independent)
            or len(rows) > scenario.workload.max_requests
        ):
            return None

        expected = [(step.step_id, SelectAction(step, origin).request)
                    for step in scenario.steps[:completed + 1]]
        choices = [(name, shape) for name, shape in expected if shape is not None]
        unfinished = completed < len(scenario.steps) and expected[-1][1] is not None

        if not len(choices) - int(unfinished) <= len(rows) <= len(choices):
            return None

        for row, actual, planned in zip(rows, independent, choices[:len(rows)], strict=True):
            stepId, shape = planned

            if type(row) is not dict or set(row) != fields or row["resource"] != shape.resource or (
                row["step_id"] != stepId or row["path"] != shape.path
                or row["method"] != shape.method or row["request_kind"] != shape.bodyKind
                or row["response_media"] not in RESPONSE_MEDIA
                or not all(row[key] == actual[key] for key in {
                    "path", "method", "status", "request_kind", "response_media",
                })
            ):
                return None

    except (ValueError, KeyError, TypeError, RecursionError):
        return None

    return dict(document)


@asynccontextmanager
async def SessionPassphraseChannel(
    root: Path, passphrase: str, *, timeout: int,
) -> AsyncIterator[None]:
    """Offer one transient fixture passphrase with owner-only, same-UID local IPC.

    Args:
        root: Private working directory for the invocation.
        passphrase: Transient value owned by the fixture.
        timeout: Maximum wait for the local receiver in seconds.

    Yields:
        Control while the private channel is in scope.
    """

    endpoint = root / SESSION_SOCKET
    loop = asyncio.get_running_loop()

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.setblocking(False)
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)

        try:
            # The pinned directory descriptor avoids the UNIX address length limit.
            listener.bind(f"/proc/self/fd/{directory}/{SESSION_SOCKET}")

        finally:
            os.close(directory)

        async def Offer() -> None:
            """Send one framed value to this owner's worker and stop listening immediately."""

            try:
                connection, _ = await asyncio.wait_for(loop.sock_accept(listener), timeout)

                with connection:
                    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                        PEER_CREDENTIALS.size)
                    _, uid, _ = PEER_CREDENTIALS.unpack(credentials)

                    if uid == os.getuid():
                        await asyncio.wait_for(
                            loop.sock_sendall(connection, passphrase.encode("ascii") + b"\n"), 1,
                        )

            except (OSError, TimeoutError):
                return

            finally:
                listener.close()

        try:
            endpoint.chmod(0o600)
            listener.listen(1)
            handoff = asyncio.create_task(Offer())

            try:
                yield

            finally:
                handoff.cancel()

                with suppress(asyncio.CancelledError):
                    await handoff

        finally:
            endpoint.unlink(missing_ok=True)


async def RunOwnedBrowserJourney(
    raw: bytes, evidence: LocalEvidenceStore, *, confirmed: bool,
    cancellation: asyncio.Event | None = None,
) -> dict[str, object]:
    """Replay the reviewed declaration, retain both observations, and verify exact completion.

    Args:
        raw: Supplied QA plan bytes.
        evidence: Store for retained QA observations.
        confirmed: Whether the caller confirmed the owned fixture.
        cancellation: Optional cancellation signal for this run.

    Returns:
        A receipt identifying the retained observations and run outcome.
    """

    if confirmed is not True:
        raise BrowserJourneyError("confirmation")

    RequireLinuxOwnership()
    original = ReviewPlan(raw)
    digest = hashlib.sha256(raw).hexdigest()
    limit = original.workload.max_requests
    timeout = original.workload.max_duration_seconds
    runId = "browser-qa-" + uuid4().hex
    fixture = FixtureState(limit)
    evidence.StoragePath(("preflight.json",))
    cancelled = cancellation if cancellation is not None else asyncio.Event()

    with TemporaryDirectory(prefix="browser-qa-", dir=evidence.root) as temporary:
        root = Path(temporary)

        with OpenFixture(fixture) as server:
            origin = f"http://{LOOPBACK}:{server.server_port}"
            scenario = Rebind(original, origin, runId)
            targets = scenario.allowed_targets
            physical = Target(TargetKind.IP, LOOPBACK)
            now = UtcNow()
            scope = ScopeSnapshot(
                runId, runId, ScopeAuthorization(
                    AuthorizationState.GRANTED, "authority:owned-fixture",
                    "consent:explicit-owned-browser-qa", now.isoformat(),
                    (now + timedelta(seconds=timeout)).isoformat(),
                ), targets=(*targets, physical), allow=(*targets, physical),
            )
            prepared = PrepareJourney(scenario, scope, at=now)
            policy = ImpactPolicy("browser-owned-qa", permissions=(
                CapabilityPermission(CAPABILITY.identifier, PROVIDER, ImpactLevel.SAFE),
            ))
            context = PolicyContext(scope, policy, targets[0], (*targets[1:], physical))
            invocation = AdapterInvocation(
                PROVIDER,
                AdapterRequest(CAPABILITY.identifier, targets[0].Reference(), ImpactLevel.SAFE, {
                    "original_plan_sha256": digest,
                    "effective_plan_sha256": prepared.scenario_digest,
                    "scope_revision": scope.revision, "max_requests": limit,
                }), (sys.executable, "-I", "-m", "fuzzy1337.browser_journey_worker"),
                timeout, PLAYWRIGHT_VERSION,
            )
            engine = PolicyEngine()
            grant = engine.Authorize(invocation, CAPABILITY, context, at=now)
            request = LocalExecutionRequest(
                invocation, CAPABILITY, grant.authorization,
                environment={"PLAYWRIGHT_BROWSERS_PATH": "0"},
                resources=ExecutionResources(64 * 1024, 32 * 1024),
            )
            with open(root / "worker.json", "xb", opener=PrivateOpen) as config:
                config.write(Encode({
                    "origin": origin, "scope": scope.ToDict(), "scenario": scenario.ToDict(),
                }))

            def Recheck(proposed: LocalExecutionRequest) -> None:
                """Repeat the current invocation-bound scope and impact decision before launch."""

                engine.Validate(grant, proposed.invocation, CAPABILITY, context, at=UtcNow())

            async with SessionPassphraseChannel(root, fixture.passphrase, timeout=timeout):
                owned = asyncio.create_task(LocalExecutor(root).Execute(
                    request, cancellation=cancelled, pre_launch=Recheck, own_descendants=True,
                ))

                try:
                    result = await asyncio.shield(owned)

                except asyncio.CancelledError:
                    cancelled.set()
                    result = await owned

    provenance = EvidenceProvenance(
        runId, scope.Reference(), CAPABILITY.identifier, "1", PLAYWRIGHT_VERSION,
        now.isoformat(), UtcNow().isoformat(), grant.authorization.invocation_sha256,
        result.execution,
    )
    invocationBytes = SerializeContract(invocation).encode()

    if hashlib.sha256(invocationBytes).hexdigest() != provenance.invocation_sha256:
        raise BrowserJourneyError("invocation-integrity")

    independent = evidence.Put(Encode({
        "requests": fixture.records, "refusals": fixture.refusals,
        "session_active_at_stop": fixture.active,
    }), "browser-qa-fixture-log", "application/json", provenance)
    originalScope = evidence.Put(
        Encode(scope.ToDict()), "browser-qa-fixture-scope", "application/json", provenance,
    )
    originalInvocation = evidence.Put(
        invocationBytes, "browser-qa-invocation", "application/json", provenance,
    )
    facts = CrossCheck(result.stdout, fixture.records, scenario, origin)
    browser = None

    if result.stdout and facts is not None:
        browser = evidence.Put(
            result.stdout, "browser-qa-metadata", "application/json", provenance,
        )

    termination = result.termination

    if termination is ExecutionTermination.TIMEOUT:
        outcome = "timed-out"

    elif termination is ExecutionTermination.CANCELLATION:
        outcome = "cancelled"

    elif termination is not ExecutionTermination.PROCESS_EXIT:
        outcome = termination.value

    elif facts is None or fixture.refusals:
        outcome = "unverified"

    elif result.execution.state is ExecutionState.SUCCEEDED and (
        facts["outcome"] == "completed" and facts["completed_steps"] == len(scenario.steps)
        and facts["policy_refusals"] == 0
    ):
        outcome = "completed"

    elif facts["outcome"] == "completed":
        outcome = "unverified"

    else:
        outcome = str(facts["outcome"])

    return {
        "schema_version": 1, "kind": "owned-browser-qa", "run_id": runId,
        "outcome": outcome, "termination": termination.value, "original_plan_sha256": digest,
        "effective_plan_sha256": prepared.scenario_digest, "request_limit": limit,
        "fixture_requests_served": len(fixture.records), "session_closed": True,
        "browser_observation": None if browser is None else EvidenceLink(browser),
        "fixture_observation": EvidenceLink(independent), "scope": EvidenceLink(originalScope),
        "invocation": EvidenceLink(originalInvocation), "provenance": provenance.ToDict(),
    }


def PrivateOpen(path: str, flags: int) -> int:
    """Keep transient fixture material readable only by the invocation's local owner.

    Args:
        path: Path to the local file.
        flags: File-open flags supplied by the caller.

    Returns:
        The open file descriptor.
    """

    return os.open(path, flags, 0o600)
