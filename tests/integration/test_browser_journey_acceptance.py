# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Exercise actual pinned Chromium, closed loopback behavior and the installed product."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from fuzzy1337.browser_journey import Encode, RunOwnedBrowserJourney
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.executors.owned_process import RequireLinuxOwnership
from fuzzy1337.scope import ScopeSnapshot

PLAN = Path(__file__).parents[1] / "contract" / "fixtures" / "browser-journey.owned.v1.json"
pytestmark = pytest.mark.skipif(
    os.environ.get("FUZZY1337_RUN_BROWSER_JOURNEY_ACCEPTANCE") != "1",
    reason="Select the installed pinned browser on a Linux system with owned-process support",
)


def Invoke(plan: bytes, root: Path, *, consent: bool = True,
           selected: str | None = None) -> tuple[subprocess.CompletedProcess[bytes], Path, Path]:
    """Run the real installed product with an explicit input pin and receipt destination."""

    root.mkdir()
    evidence = root / "evidence"
    evidence.mkdir()
    source = root / "plan.json"
    source.write_bytes(plan)
    report = root / "receipt.json"
    args = [
        sys.executable, "-I", "-m", "fuzzy1337", "--json", "report", "browser-journey",
        str(source), "--sha256", selected or hashlib.sha256(plan).hexdigest(),
        "--evidence-dir", str(evidence), "--output", str(report),
    ]

    if consent:
        args.append("--confirm-owned-fixture")

    return subprocess.run(args, capture_output=True, timeout=60, check=False), evidence, report


def View(store: LocalEvidenceStore, link: dict[str, object]) -> tuple[object, object]:
    """Reopen the exact original payload and its acquisition provenance."""

    identity = link["record_id"]
    assert isinstance(identity, str), "The receipt must contain a durable source identity"
    record = store.Get(identity)
    assert record.ToDict()["reference"] == link["reference"], "Original reference was replaced"

    return json.loads(store.Read(record.reference)), record.provenance


def ListenerClosed(scope: ScopeSnapshot) -> bool:
    """Check that the just-owned listener has closed without probing an unrelated endpoint."""

    target = urlsplit(scope.targets[0].value)

    with socket.socket() as probe:
        probe.settimeout(0.25)

        return target.port is not None and probe.connect_ex(("127.0.0.1", target.port)) != 0


def test_InstalledBrowserReplaysAuthenticatedSessionAndRetainsIndependentFacts(tmp_path):
    """Observe sign-in, ordinary form/AJAX actions, saved state and real session expiry."""

    raw = PLAN.read_bytes()
    result, root, report = Invoke(raw, tmp_path / "completed")
    assert result.returncode == 0, "Pinned installed browser must complete the exact known journey"
    envelope = json.loads(result.stdout)
    receipt = json.loads(report.read_bytes())
    assert envelope["receipt_sha256"] == hashlib.sha256(report.read_bytes()).hexdigest(), (
        "Receipt does not match the CLI's strict content pin"
    )
    assert receipt["outcome"] == "completed" and receipt["fixture_requests_served"] == 8, (
        "All eight expected browser requests must complete"
    )
    assert receipt["original_plan_sha256"] == hashlib.sha256(raw).hexdigest(), (
        "Original scenario digest was changed during localhost port binding"
    )
    moved = root.with_name("relocated")
    root.rename(moved)
    store = LocalEvidenceStore(moved)
    worker, workerProof = View(store, receipt["browser_observation"])
    fixture, fixtureProof = View(store, receipt["fixture_observation"])
    scope, scopeProof = View(store, receipt["scope"])
    invocation, launchProof = View(store, receipt["invocation"])
    assert workerProof == fixtureProof == scopeProof == launchProof, (
        "All evidence manifests must bind the same owner-settled execution"
    )
    assert invocation["request"]["parameters"]["original_plan_sha256"] == (
        receipt["original_plan_sha256"]
    ), "Invoked engine must bind the exact original plan"
    assert [(
        row["path"], row["method"], row["status"], row["session_before"], row["session_after"],
        row["request_kind"],
    ) for row in fixture["requests"]] == [
        ("/api/profile", "GET", 401, False, False, "none"),
        ("/", "GET", 200, False, False, "none"),
        ("/signin", "POST", 200, False, True, "form"),
        ("/api/profile", "GET", 200, True, True, "none"),
        ("/api/theme", "POST", 200, True, True, "json"),
        ("/api/profile", "GET", 200, True, True, "none"),
        ("/signout", "POST", 200, True, False, "form"),
        ("/api/profile", "GET", 401, False, False, "none"),
    ], "The independent fixture log must match the handwritten session and action oracle"
    assert worker["completed_steps"] == 10 and worker["policy_refusals"] == 0, (
        "The actual browser must observe all ten configured actions"
    )
    keys = {"step_id", "path", "method", "status", "resource", "request_kind", "response_media"}
    assert all(set(row) == keys for row in worker["requests"]), (
        "Only the closed browser metadata fields are legal"
    )
    assert {row["resource"] for row in worker["requests"]} == {"document", "fetch"}, (
        "Expected both navigation/form and actual Javascript AJAX requests"
    )
    assert fixture["session_active_at_stop"] is False, "The signout must revoke the test session"
    assert ListenerClosed(ScopeSnapshot.FromDict(scope)), "The owned service stayed available"


def test_InstalledBrowserDeniesUnselectedSubrequestAndExhaustedBudget(tmp_path):
    """Check refusals against an independent count rather than the browser's UI text."""

    document = json.loads(PLAN.read_bytes())
    signIn = document["steps"][4]
    target = {"kind": "url", "value": "http://127.0.0.1:1/signin"}
    boundary = {**signIn, "step_id": "check-boundary", "target": target,
                "selector": "#qa-boundary", "assertions": [
                    {"kind": "text_contains", "expected": "Boundary request refused"},
                ]}
    document["steps"] = [*document["steps"][:5], boundary]
    result, root, report = Invoke(Encode(document), tmp_path / "blocked")
    assert result.returncode == 4, "A browser refusal must not report successful completion"
    receipt = json.loads(report.read_bytes())
    store = LocalEvidenceStore(root)
    browser, _ = View(store, receipt["browser_observation"])
    fixture, _ = View(store, receipt["fixture_observation"])
    assert browser["policy_refusals"] == 1, "Only the unselected AJAX request must be refused"
    assert fixture["refusals"] == 0 and len(fixture["requests"]) == 3, (
        "Original listener must not receive the unselected request even as an HTTP error"
    )
    assert receipt["outcome"] == "policy", "Terminal receipt must carry the policy failure"

    plan = json.loads(PLAN.read_bytes())
    plan["workload"]["max_requests"] = 2
    result, root, report = Invoke(Encode(plan), tmp_path / "bounded")
    assert result.returncode == 4, "Exhaustion must fail instead of completing the test"
    receipt = json.loads(report.read_bytes())
    fixture, _ = View(LocalEvidenceStore(root), receipt["fixture_observation"])
    assert receipt["outcome"] == "policy" and len(fixture["requests"]) == 2, (
        "The native listener must see no third request"
    )


def test_InstalledBrowserRefusesDigestAndMissingConsentBeforeLaunching(tmp_path):
    """Wrong bytes or absent explicit consent cannot create a receipt or evidence."""

    raw = PLAN.read_bytes()

    for name, options, expected in (
        ("wrong-source", {"selected": "0" * 64}, 4),
        ("missing-confirmation", {"consent": False}, 2),
    ):
        result, evidence, report = Invoke(raw, tmp_path / name, **options)
        assert result.returncode == expected, "The command returned an incorrect rejection code"
        assert not report.exists() and not list(evidence.iterdir()), (
            "A validation denial must leave the evidence owner untouched"
        )


def BrowserDescendants(pid: int) -> set[int]:
    """Read only one acceptance process's descendant chain until a browser is observed."""

    result: set[int] = set()
    pending = [pid]

    while pending:
        process = pending.pop()
        root = Path("/proc") / str(process)

        try:
            children = (root / "task" / str(process) / "children").read_text().split()

            if process != pid and (root / "comm").read_text().strip() == "chrome-headless":
                result.add(process)

        except OSError:
            continue

        pending.extend(int(child) for child in children)

    return result


def test_InstalledBrowserCancellationSettlesObservedOwnedDescendants(tmp_path):
    """Cancel a live recorded engine and verify the owner reaped the observed browser process."""

    RequireLinuxOwnership()

    async def Run() -> tuple[dict[str, object], set[int]]:
        """Request cooperative cancellation only after observing the actual test browser."""

        evidence = tmp_path / "evidence"
        evidence.mkdir()
        cancelled = asyncio.Event()
        task = asyncio.create_task(RunOwnedBrowserJourney(
            PLAN.read_bytes(), LocalEvidenceStore(evidence), confirmed=True,
            cancellation=cancelled,
        ))
        deadline = time.monotonic() + 12
        browsers: set[int] = set()

        while not browsers and not task.done() and time.monotonic() < deadline:
            browsers = BrowserDescendants(os.getpid())

            await asyncio.sleep(0.01)

        cancelled.set()
        result = await task

        return result, browsers

    receipt, browsers = asyncio.run(Run())
    assert browsers, "The test did not observe the native browser before cancellation"
    assert receipt["outcome"] == "cancelled" and receipt["session_closed"] is True, (
        "The cancelled run must settle before returning"
    )
    assert all(not Path(f"/proc/{pid}").exists() for pid in browsers), (
        "An observed browser descendant remained after owned cancellation"
    )
