# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Smoke-test verified evidence from the isolated ROS 2 virtual indicator."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.lenses import LENS_CATALOG, LensQuery
from fuzzy1337.model import LocalModelStore, ObjectKind

LAB = Path(__file__).resolve().parents[2] / "labs" / "targets" / "ros2-indicator" / "review.py"


def LabCommand(*arguments: object, accepted: bool = True) -> subprocess.CompletedProcess[str]:
    """Run the documented lab entry point using the current installed Python SDK."""

    outcome = subprocess.run(
        [sys.executable, str(LAB), *(str(value) for value in arguments)],
        check=False, capture_output=True, text=True, timeout=30,
    )
    expected = 0 if accepted else 2
    assert outcome.returncode == expected, outcome.stderr

    return outcome


def test_Ros2CaptureBindsBuildAndControlAcrossLenses(tmp_path: Path) -> None:
    """Replay the actual Jazzy smoke run from originals and through the installed report command."""

    captureSetting = os.environ.get("FUZZY1337_ROS2_CAPTURE")

    if not captureSetting:
        pytest.skip("set FUZZY1337_ROS2_CAPTURE to the real isolated lab capture")

    capture = Path(captureSetting)
    realRun = json.loads(capture.read_bytes())
    zipapp = tmp_path / "capture.pyz"
    rebuild = tmp_path / "rebuild.pyz"
    LabCommand("build", zipapp)
    LabCommand("build", rebuild)
    expectedDigest = hashlib.sha256(zipapp.read_bytes()).hexdigest()
    assert zipapp.read_bytes() == rebuild.read_bytes(), "The archive build should be deterministic"
    assert realRun["artifact_sha256"] == expectedDigest, "The actual run must use the exact build"

    fresh = tmp_path / "workspace"
    control = LabCommand("record", zipapp, capture, fresh, accepted=False)
    assert "--authorize-synthetic" in control.stderr, "Recording requires operator selection"
    assert not fresh.exists(), "A refused run must not create workspace state"

    wrongCapture = dict(realRun, artifact_sha256="0" * 64)
    wrongOriginal = tmp_path / "wrong-capture.json"
    wrongOriginal.write_text(json.dumps(wrongCapture), encoding="utf-8")
    control = LabCommand("record", zipapp, wrongOriginal, fresh, "--authorize-synthetic",
                         accepted=False)
    assert "does not match the fixed scenario" in control.stderr, "An unrelated build got admitted"
    assert not fresh.exists(), "A mismatched trace must not create workspace state"

    wrongTime = dict(realRun, finished_at=realRun["started_at"])
    wrongOriginal.write_text(json.dumps(wrongTime), encoding="utf-8")
    control = LabCommand("record", zipapp, wrongOriginal, fresh, "--authorize-synthetic",
                         accepted=False)
    assert "does not match the fixed scenario" in control.stderr, "Out-of-order evidence admitted"
    assert not fresh.exists(), "An impossible time interval must not create workspace state"

    receipt = json.loads(LabCommand(
        "record", zipapp, capture, fresh, "--authorize-synthetic",
    ).stdout)
    other = tmp_path / "other"
    otherReceipt = json.loads(LabCommand(
        "record", zipapp, capture, other, "--authorize-synthetic",
    ).stdout)
    assert receipt == otherReceipt, "Independent workspaces should compile identical evidence IDs"

    relocated = tmp_path / "relocated"
    shutil.move(fresh, relocated)
    model = LocalModelStore(relocated).Open()
    duplicate = LocalModelStore(other).Open()
    assert model == duplicate, "Media relocation or deterministic replay changed the shared model"
    assert len(receipt["path"]) == 11, "The connected source-to-indicator chain lost a step"
    pathHops = set(zip(receipt["path"][:-1], receipt["path"][1:], strict=True))
    edges = {(item.source_reference, item.target_reference): item for item in model.relations}
    assert pathHops <= edges.keys(), "The saved path must consist of actual attributed relations"

    evidence = LocalEvidenceStore(relocated / "evidence")
    originals = {role: evidence.Get(ref) for role, ref in receipt["evidence"].items()}
    assert evidence.Read(originals["ros2-indicator-capture"].reference) == capture.read_bytes(), (
        "The original runtime receipt must be retained byte for byte"
    )
    assert evidence.Read(originals["ros2-indicator-executable"].reference) == zipapp.read_bytes(), (
        "The original executable must be retained byte for byte"
    )
    assert originals["ros2-indicator-capture"].provenance.started_at == realRun["started_at"], (
        "The evidence must preserve the measured UTC capture start"
    )
    assert originals["ros2-indicator-capture"].provenance.finished_at == realRun["finished_at"], (
        "The evidence must preserve the measured UTC capture finish"
    )

    for pair in pathHops:
        for original in edges[pair].provenance[0].evidence_references:
            assert evidence.Read(original), "Each chain edge must reopen its attributable source"

    assert [(case["phase"], case["source"]["response"]) for case in realRun["cases"]] == [
        ("before", "lit"), ("maintenance-locked", "off"), ("restored-health", "lit"),
    ], "Real DDS observations should measure both the changed control and recovery"
    retained = {item.Reference(): item for item in model.observations
                if item.kind == "ros2-virtual-control"}
    assert len(retained) == 3, "The three independently measured phases must appear in the model"

    for case in realRun["cases"]:
        observation = retained[receipt["observations"][case["phase"]]]
        assert observation.provenance.observed_at == case["observed_at"], (
            "The shared model must retain the actual phase time from the original capture"
        )
        assert observation.attributes["effect_state"] == (
            "reached" if case["controller"]["finally_lit"] else "blocked"
        ), "The measured state should agree with the recorded controller result"

    query = LensQuery(object_kinds=(ObjectKind.ASSET,), require_provenance=True)

    for lens in LENS_CATALOG:
        view = lens.Project(model, query)
        assert receipt["control_reference"] in view["relation_references"], (
            f"{lens.identifier} lost the shared control edge"
        )
        assert set(retained) <= set(view["observation_references"]), (
            f"{lens.identifier} lost the original comparison"
        )

    executable = Path(sys.executable).with_name("1337")
    destination = tmp_path / "report.json"
    exported = subprocess.run(
        [str(executable), "report", "export", str(relocated), "--format", "json",
         "--output", str(destination), "--json"],
        check=False, capture_output=True, text=True, timeout=30,
    )
    assert exported.returncode == 0, exported.stderr
    assert json.loads(exported.stdout)["verified_retained_acquisitions"] == len(originals) == 4, (
        "The installed exporter should verify all four retained originals"
    )
