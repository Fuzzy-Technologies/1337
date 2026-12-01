# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Installed M3 lifecycle from saved inputs to portable reports and evidence verification."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree


def RunCli(directory: Path, *arguments: str, expected: int = 0) -> dict:
    """Run the installed package in an isolated interpreter and decode its actual receipt."""

    process = subprocess.run(
        [sys.executable, "-I", "-m", "fuzzy1337", *arguments, "--json"],
        cwd=directory, capture_output=True, text=True, timeout=30, check=False,
    )
    assert process.returncode == expected and not process.stderr, (process.stdout, process.stderr)
    return json.loads(process.stdout)


def test_SavedWorkspaceLifecycle(tmp_path: Path) -> None:
    """Verify source digests, relocation, four report formats and refusal on damaged evidence."""

    original = tmp_path / "source"
    demo = RunCli(tmp_path, "demo", "saved-web", str(original))
    assert demo["counts"] == {"observations": 7, "assessed": 6, "unknown": 1}, demo
    assert demo["finding_count"] == 7 and demo["evidence_verified"] is True, demo
    moved = original.rename(tmp_path / "relocated")
    scan = json.loads((moved / demo["scan_summary"]).read_bytes())
    for item in scan["inputs"]:
        material = (moved / "inputs" / f"{item['position']:02}.json").read_bytes()
        assert hashlib.sha256(material).hexdigest() == item["input_sha256"], item
    assert [item["position"] for item in scan["inputs"] if item["status"] == "unknown"] == [5], scan

    workspace = moved / "workspace"
    reopened = RunCli(tmp_path, "workspace", "open", str(workspace))
    assert reopened["model_revision"] == demo["model_revision"], reopened
    assert reopened["verified_evidence_records"] == 1, reopened
    assert reopened["workspace"]["job_references"] == [], reopened

    reports = {}
    snapshots = set()
    for name in ("json", "sarif", "html", "junit"):
        path = tmp_path / f"report.{name}"
        receipt = RunCli(tmp_path, "report", "export", str(workspace), "--format", name,
                         "--output", str(path))
        reports[name] = path.read_bytes()
        assert receipt["status"] == "completed" and receipt["output_published"] is True, receipt
        assert receipt["report_sha256"] == hashlib.sha256(reports[name]).hexdigest(), receipt
        assert receipt["size_bytes"] == len(reports[name]), receipt
        assert receipt["verified_retained_acquisitions"] == 1, receipt
        snapshots.add(receipt["snapshot_sha256"])

    report = json.loads(reports["json"])
    assert snapshots == {report["snapshot_sha256"]} and report["model_revision"] == (
        demo["model_revision"]
    ), "All formats must report the same saved revision and content digest"
    assert reports["json"] == (moved / "reports" / "model.json").read_bytes(), (
        "Exported JSON must exactly reproduce the original model report after relocation"
    )
    assert report["scan_completeness"] == "not-assessed" and not report["execution_outcomes"], (
        "Saved observations must preserve their assessment scope"
    )
    assert len(report["findings"]) == 7 and all(
        item["normalized"]["severity"] == "informational" for item in report["findings"]
    ), "The fixed example retains seven informational findings"
    sarif = json.loads(reports["sarif"])
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 7, sarif
    junit = ElementTree.fromstring(reports["junit"])
    assert junit.tag == "testsuite" and len(junit.findall("testcase")) == 7, junit.attrib
    assert reports["html"] == (moved / "reports" / "model.html").read_bytes(), (
        "Exported HTML must exactly reproduce the original human report"
    )
    reference, = report["evidence_integrity"]["checked_references"]
    blob = workspace / "evidence" / reference["locator"]
    assert hashlib.sha256(blob.read_bytes()).hexdigest() == reference["sha256"], reference
    blob.write_bytes(b"damaged saved material")
    refused = tmp_path / "after-damage.json"
    failure = RunCli(tmp_path, "report", "export", str(workspace), "--format", "json",
                     "--output", str(refused), expected=4)
    assert failure["failure"] == "integrity" and failure["output_published"] is False, failure
    assert not refused.exists(), "Corrupt evidence must prevent publication"
