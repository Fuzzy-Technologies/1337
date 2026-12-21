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

from fuzzy1337 import browser_journey
from fuzzy1337.adapters.contracts import SerializeContract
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
    parameters = invocation["request"]["parameters"]
    assert parameters == {
        "original_plan_sha256": receipt["original_plan_sha256"],
        "effective_plan_sha256": receipt["effective_plan_sha256"],
        "scope_revision": scope["revision"],
        "max_requests": receipt["request_limit"],
    }, "The provider grant must bind the original/effective plans, scope and request limit"
    assert hashlib.sha256(SerializeContract(invocation).encode()).hexdigest() == (
        receipt["provenance"]["invocation_sha256"]
    ), "Original invocation must verify against the exact provider grant"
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
    assert not list(root.glob("browser-qa-*")), "Refusal left an invocation or IPC path behind"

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


    document = json.loads(raw)
    del document["workload"]["requests_per_second"]
    result, evidence, report = Invoke(Encode(document), tmp_path / "missing-workload")
    assert result.returncode == 4 and json.loads(result.stdout)["failure"] == "plan-schema", (
        "A missing required workload field must reach the fixed schema refusal"
    )
    assert not report.exists() and not list(evidence.iterdir()), (
        "An invalid plan must leave the evidence owner untouched"
    )


def test_InstalledBrowserNeverPersistsSyntheticSecrets(tmp_path, monkeypatch):
    """Use known ephemeral fixture values and check every real retained output for redaction."""

    secrets = (b"owner-known-passphrase", b"owner-known-session-cookie")
    choices = iter(value.decode() for value in secrets)
    monkeypatch.setattr(browser_journey.secrets, "token_urlsafe", lambda count: next(choices))
    evidence = tmp_path / "secrets-evidence"
    evidence.mkdir()
    async def ObserveLivePlan():
        """Compare actual process input during replay and wait for verified terminal custody."""

        task = asyncio.create_task(RunOwnedBrowserJourney(
            PLAN.read_bytes(), LocalEvidenceStore(evidence), confirmed=True,
        ))
        observed = False

        while not observed and not task.done():
            candidates = list(evidence.glob("browser-qa-*/worker.json"))

            if candidates:
                try:
                    raw = candidates[0].read_bytes()
                    config = json.loads(raw)

                except (FileNotFoundError, ValueError):
                    pass

                else:
                    assert set(config) == {"origin", "scope", "scenario"}, (
                        "The live worker file must contain authority inputs only"
                    )
                    assert all(value not in raw for value in secrets), (
                        "The live worker persisted an ephemeral secret"
                    )
                    observed = True

            if not observed:
                await asyncio.sleep(0.01)

        assert observed, "The running worker plan was never observed"

        return await task

    receipt = asyncio.run(ObserveLivePlan())
    assert receipt["outcome"] == "completed", "Both synthetic values must reach the real fixture"
    outcomes = [path.read_bytes() for path in evidence.rglob("*") if path.is_file()]
    outcomes.append(Encode(receipt))
    assert outcomes and all(secret not in data for data in outcomes for secret in secrets), (
        "The evidence owner retained a passphrase or a cookie"
    )
    assert not list(evidence.glob("browser-qa-*")), "The private invocation directory must be gone"


def test_OwnerOnlySessionChannelIsOneUseAndSettlesIfUnclaimed(tmp_path):
    """Observe the private UNIX handoff, single delivery and cleanup on refusal."""

    root = tmp_path / ("deep-directory-" * 8)
    root.mkdir(mode=0o700)
    endpoint = root / browser_journey.SESSION_SOCKET

    async def ReplayHandoff():
        """Use an already owned anchored test directory with a long filesystem path."""

        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        address = f"/proc/self/fd/{fd}/{endpoint.name}"

        try:
            async with browser_journey.SessionPassphraseChannel(
                root, "transient-demo-token", timeout=5,
            ):
                assert endpoint.is_socket() and endpoint.stat().st_mode & 0o777 == 0o600, (
                    "The launcher must publish an owner-only socket"
                )
                reader, writer = await asyncio.open_unix_connection(address)
                frame = await reader.readline()
                assert frame == b"transient-demo-token\n" and await reader.read() == b"", (
                    "The single admitted peer must receive a closed bounded frame"
                )
                writer.close()
                await writer.wait_closed()

                with pytest.raises(OSError):
                    await asyncio.open_unix_connection(address)

            assert not endpoint.exists(), "The used socket was not removed"

            with pytest.raises(RuntimeError, match="refused before contact"):
                async with browser_journey.SessionPassphraseChannel(
                    root, "unclaimed-demo-token", timeout=5,
                ):
                    assert endpoint.exists(), "The private IPC path was not available"
                    raise RuntimeError("refused before contact")

            assert not endpoint.exists(), "The unclaimed handoff stayed after refusal"

        finally:
            os.close(fd)

    asyncio.run(ReplayHandoff())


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
