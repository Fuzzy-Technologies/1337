# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Opt-in native JMeter smoke against only the command's owned QA service."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from fuzzy1337.adapters import SerializeContract
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.scope import ScopeSnapshot

PLAN = Path("tests/contract/fixtures/jmeter_plan.owned.jmx").absolute()


@pytest.fixture(name="nativeRun")
def NativeRun(request):
    """Select the pinned archive and actual installed product entry point."""

    selection = os.environ.get("FUZZY1337_JMETER_563_ARCHIVE")

    if not selection:
        pytest.skip("Select the pinned JMeter binary archive for explicit native acceptance.")

    tmpPath = request.getfixturevalue("tmp_path")
    console = Path(sys.executable).with_name("1337.exe" if os.name == "nt" else "1337")
    evidence = tmpPath / "evidence"
    evidence.mkdir()
    report = tmpPath / "run.json"
    arguments = [
        str(console), "--json", "report", "jmeter-run", str(PLAN), "--sha256",
        hashlib.sha256(PLAN.read_bytes()).hexdigest(), "--provider-archive", selection,
        "--evidence-dir", str(evidence), "--output", str(report), "--confirm-owned-fixture",
    ]

    return arguments, evidence, report


def VerifyReceipt(result, evidence, report):
    """Reopen the original provider artifact and check exact reported identities."""

    receipt = json.loads(report.read_bytes())
    assert result["run"] == receipt and result["published"] is True, "Native receipt must be saved"
    assert result["receipt_sha256"] == hashlib.sha256(report.read_bytes()).hexdigest(), (
        "Published receipt bytes must match its reported digest"
    )
    store = LocalEvidenceStore(evidence)
    original = store.Get(receipt["original_result"]["record_id"])
    assert original.provenance.ToDict() == receipt["provenance"], "Original provenance must match"
    data = store.Read(original.reference)
    assert hashlib.sha256(data).hexdigest() == receipt["original_result"]["reference"]["sha256"], (
        "The original native JTL must match the receipt's content address"
    )
    invocation = store.Get(receipt["original_invocation"]["record_id"])
    scope = store.Get(receipt["original_scope"]["record_id"])
    rawInvocation = store.Read(invocation.reference)
    metadata = json.loads(rawInvocation)
    assert rawInvocation == SerializeContract(metadata).encode("utf-8"), (
        "The actual native invocation must remain canonical after cleanup"
    )
    digest = hashlib.sha256(rawInvocation).hexdigest()
    assert digest == receipt["provenance"]["invocation_sha256"], "Match the actual launch grant"
    assert metadata["timeout_seconds"] == 30 and metadata["provider_version"] == "5.6.3", (
        "The native invocation must preserve the tested provider and deadline"
    )
    assert metadata["request"]["parameters"] == {
        key: receipt[key] for key in (
            "original_plan_sha256", "effective_plan_sha256", "request_limit", "provider_sha256",
        )
    }, "The exact grant must bind the input, effective plan, sample budget and provider"
    assert invocation.provenance == scope.provenance == original.provenance, (
        "All three acquisitions must attribute the same actual terminal execution"
    )
    snapshot = ScopeSnapshot.FromDict(json.loads(store.Read(scope.reference)))
    targets = {target.Reference() for target in snapshot.targets}
    assert metadata["request"]["target_reference"] in targets, "Retain the actual fixture scope"
    assert str(evidence) not in report.read_text(encoding="utf-8"), "The receipt keeps argv private"
    assert not list(evidence.glob("jmeter-run-*")), "The private fixture directory must be gone"

    return receipt


@pytest.mark.integration
def test_InstalledJMeterRunsTenIndependentOwnedSessions(nativeRun):
    """Compare actual native samples to the distinct independent service observations."""

    arguments, evidence, report = nativeRun
    completed = subprocess.run(arguments, capture_output=True, text=True, timeout=40, check=False)
    assert completed.returncode == 0, "The exact native provider must complete the bounded workload"
    receipt = VerifyReceipt(json.loads(completed.stdout), evidence, report)
    assert receipt["provider_version"] == "5.6.3" and receipt["termination"] == "process_exit", (
        "Real provider version and exit provenance must be explicit"
    )
    assert receipt["sample_facts"] == {
        "samples": 40, "successful_samples": 40, "observed_threads": 10, "complete_threads": 10,
    }, "The provider must actually finish all ten native threads"
    assert (
        receipt["fixture_complete_sessions"] == 10 and receipt["fixture_requests_served"] == 40
    ), (
        "The owned service must independently see all ten complete sessions"
    )
    assert receipt["fixture_refusals"] == 0, "The native fixture run must stay within its budget"


@pytest.mark.integration
@pytest.mark.skipif(sys.platform != "linux", reason="Native SIGINT acceptance uses Linux signals.")
def test_InstalledJMeterSettlesCancellationWithOriginalPartialResult(nativeRun):
    """Cancel after an actual accepted sample and check retained native partial custody."""

    arguments, evidence, report = nativeRun

    with subprocess.Popen(
        arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as process:
        deadline = time.monotonic() + 15
        observed = False

        while process.poll() is None and time.monotonic() < deadline:
            for path in evidence.glob("jmeter-run-*/original.jtl"):
                try:
                    observed = len(path.read_bytes().splitlines()) > 1

                except FileNotFoundError:
                    continue

            if observed:
                break

            time.sleep(0.05)

        if process.poll() is None:
            process.send_signal(signal.SIGINT)

        stdout, _ = process.communicate(timeout=35)

    assert observed and process.returncode == 130, "Cancellation must stop a real running provider"
    receipt = VerifyReceipt(json.loads(stdout), evidence, report)
    assert receipt["outcome"] == "cancelled" and receipt["termination"] == "cancellation", (
        "Partial native output cannot be reported as a successful run"
    )
    assert 0 < receipt["sample_facts"]["samples"] < 40, "Cancellation must retain exact partial JTL"
