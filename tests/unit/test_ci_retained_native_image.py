# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Offline CI review of controlled, genuinely persisted native completion evidence."""

from __future__ import annotations

import hashlib
import json
import socket
import subprocess
from dataclasses import replace
from io import StringIO
from pathlib import Path
from xml.etree import ElementTree

import pytest

from fuzzy1337 import ci_commands
from fuzzy1337.cli import Main
from fuzzy1337.evidence import LocalEvidenceStore
from fuzzy1337.findings import (
    ApplyFindings,
    Finding,
    Findings,
    FindingSeverity,
    FindingStatus,
    TransitionFinding,
)
from fuzzy1337.model import LocalModelStore
from fuzzy1337.native_image_workflow import ScanNativeImage
from fuzzy1337.report_commands import ReportFailure
from fuzzy1337.reporting import ReportSnapshot
from fuzzy1337.shell import InteractiveShell
from fuzzy1337.workspace import LocalWorkspaceStore
from tests.ci_helpers import InvokeCi
from tests.unit.test_ci_native_image import Revoke
from tests.unit.test_native_image_policy import AT
from tests.unit.test_native_image_policy import authority as authority
from tests.unit.test_native_image_policy import collector as collector
from tests.unit.test_native_image_policy import material_control as material_control
from tests.unit.test_native_image_policy import observation_runner as observation_runner
from tests.unit.test_native_image_policy import simulated_observer as simulated_observer


def Complete(authority):
    """Issue an actual completion with the original owner and inert provider/reader doubles."""

    summary = authority.collector.run(ScanNativeImage(authority.root, "native-unit", "actor:unit",
        authority.collector.selection, lambda: authority.context.policy, approve_safe_image=True,
        clock=lambda: AT, retainCompletion=True))
    assert summary.ExitCode() == 0 and summary.completion_record_reference, summary.ToDict()

    return summary


@pytest.fixture(name="retained_native")
def RetainedNative(authority):
    """Persist the initial bounded workspace and one exact native receipt through the SDK."""

    LocalModelStore(authority.root).Create()

    return authority, Complete(authority)


def ReviewArguments(root: Path, records, parent: Path) -> list[str]:
    """Select a previously acknowledged receipt, complete basis and three new output files."""

    model = LocalModelStore(root).Open()

    return ["review-native", str(root), "--completion-record-reference",
        records.completion_record_reference, "--expected-revision", str(model.revision),
        "--expected-snapshot-sha256", ReportSnapshot(model).SnapshotDigest(),
        "--severity", "high", "--status", "open", "--max-matches", "0",
        "--acknowledge-unassessed-completeness", "--report-json", str(parent / "review.json"),
        "--report-sarif", str(parent / "review.sarif"),
        "--report-junit", str(parent / "review.xml")]


@pytest.mark.parametrize("limit,expected", [(0, 1), (1, 0)])
def test_RelocatedRetainedNativeReviewPublishesExactReportsOffline(
    retained_native, tmp_path, monkeypatch, capsys, limit, expected,
):
    """Prove assembled CLI report identity on a relocated, revoked historical selection."""

    authority, summary = retained_native
    root = authority.root
    selection = authority.collector.selection
    Revoke(root)
    historicalPaths = (selection.executable, root / selection.archive,
                       root / selection.cache_directory / "db" / "trivy.db",
                       root / selection.cache_directory / "db" / "metadata.json")

    for path in historicalPaths:
        path.unlink()

    relocated = tmp_path / "Relocated Native Workspace"
    root.rename(relocated)
    original = LocalModelStore(relocated).Open()
    ownerFiles = {path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()}
    attempts = []

    def Unexpected(*args, **kwargs):
        """Track any prohibited authority, execution or network entry before refusing it."""

        attempts.append((args, kwargs))
        pytest.fail("Retained review attempted to reach an active execution boundary")

    monkeypatch.setattr(ci_commands, "ValidateSelection", Unexpected)
    monkeypatch.setattr(ci_commands, "ScanNativeImage", Unexpected)
    monkeypatch.setattr(subprocess, "Popen", Unexpected)
    monkeypatch.setattr(socket, "create_connection", Unexpected)
    monkeypatch.setattr(socket.socket, "connect", Unexpected)
    arguments = ReviewArguments(relocated, summary, tmp_path)
    arguments[arguments.index("--max-matches") + 1] = str(limit)
    assert Main(["ci", *arguments, "--json"]) == expected, (
        "The relocated review must return the explicit predicate result for the selected limit."
    )
    outcome = json.loads(capsys.readouterr().out)
    finding, = Findings(original)
    reference = finding.ToObject(original.workspace_id).Reference()
    assert outcome["command"] == "ci.review-native" and outcome["exit_code"] == expected, (
        "The machine result must identify the review action and agree with the CLI exit."
    )
    assert outcome["completion_record_reference"] == summary.completion_record_reference, (
        "The result must identify the exact caller-selected completion receipt."
    )
    assert outcome["job_reference"] == summary.snapshot.spec.job_id, (
        "The review must identify the original completed job after relocation."
    )
    assert outcome["model_revision"] == original.revision, (
        "The review must report the original acknowledged saved model revision."
    )
    assert outcome["criterion"]["selected_findings"] == [reference], (
        "The gate must select the one finding detected in the original scan."
    )
    assert outcome["criterion"]["matched_findings"] == [reference], (
        "The original high and open finding must match at either count limit."
    )
    assert outcome["criterion"]["run_reference"] == finding.provenance[0].run_reference, (
        "The criterion must retain the exact original native run attribution."
    )
    assert outcome["scan_completeness"] == outcome["criterion"]["scan_completeness"] == (
        "not-assessed"
    ) and outcome["acknowledge_unassessed_completeness"] is True, (
        "The review and criterion must record acknowledged unassessed scan completeness."
    )
    exported = json.loads((tmp_path / "review.json").read_bytes())
    sarif = json.loads((tmp_path / "review.sarif").read_bytes())
    junit = ElementTree.parse(tmp_path / "review.xml").getroot()
    pinned = ReportSnapshot(original).SnapshotDigest()
    assert exported["model"] == original.ToDict(), (
        "JSON must preserve the complete canonical saved model."
    )
    assert pinned == exported["snapshot_sha256"] == outcome["snapshot_sha256"] == (
        sarif["runs"][0]["properties"]["canonicalSnapshotSha256"]
    ) == junit.find("properties/property[@name='snapshot_sha256']").attrib["value"], (
        "The machine result and all three reports must bind to the same saved snapshot digest."
    )
    assert not attempts and len(authority.collector.state.calls) == 2, (
        "The two original controlled provider calls must be the only execution attempts."
    )
    assert ownerFiles == {
        path: path.read_bytes() for path in relocated.rglob("*") if path.is_file()
    }, "Offline review must leave the relocated owner files byte-for-byte unchanged."

    for name, suffix in (("json", ".json"), ("sarif", ".sarif"), ("junit", ".xml")):
        contents = (tmp_path / ("review" + suffix)).read_bytes()
        assert outcome["reports"][name] == {"model_revision": original.revision,
            "snapshot_sha256": pinned, "report_sha256": hashlib.sha256(contents).hexdigest(),
            "size_bytes": len(contents), "status": "completed", "output_published": True,
            "failure": None}, f"The {name} ledger must match the bytes actually published."


def test_RetainedReviewUsesOnlyOriginalDetectionsAndSavedTriage(retained_native, tmp_path):
    """Keep full report findings while using only original same-run ones for the conjunction."""

    authority, _ = retained_native
    store = LocalModelStore(authority.root)
    first = store.Open()
    finding, = Findings(first)
    reference = finding.ToObject(first.workspace_id).Reference()
    operator = replace(finding.provenance[0], source_id="operator.test", run_reference="run:triage",
                       execution=None)
    triaged, _ = TransitionFinding(first, reference, FindingStatus.DISMISSED, operator,
                                  "Owned retained review dismissal")
    store.Save(triaged, expected_revision=first.revision)
    unrelated = Finding(finding.subject_reference, "ci.unrelated", "other:position",
        "Unrelated retained high finding", (operator,), severity=FindingSeverity.HIGH)
    updated, _ = ApplyFindings(triaged, (unrelated,))
    store.Save(updated, expected_revision=triaged.revision)
    latest = Complete(authority)
    status, outcome = InvokeCi(ReviewArguments(authority.root, latest, tmp_path))
    assert status == 0 and outcome["criterion"]["selected_findings"] == [reference], outcome
    assert outcome["criterion"]["matched_findings"] == [], (
        "Saved dismissal must exclude the original detection from the open-finding predicate."
    )
    assert len(Findings(store.Open())) == 2 and len(
        ElementTree.parse(tmp_path / "review.xml").getroot().findall("testcase")
    ) == 2, "The saved model and full report must retain both the selected and unrelated finding."


@pytest.mark.parametrize("invalid", ["acknowledgement", "executable", "duplicate", "syntax",
    "missing", "original-operation", "wrong-revision", "wrong-digest", "current-revision",
    "old-revision", "original-ownership", "corrupt-source", "colliding-outputs"])
def test_RetainedNativeReviewRefusesInvalidOrUnownedSelection(retained_native, tmp_path, invalid):
    """Fail closed before outputs on caller, saved basis, ownership and evidence errors."""

    authority, summary = retained_native
    root = authority.root
    arguments = ReviewArguments(root, summary, tmp_path)
    completion = arguments.index("--completion-record-reference") + 1
    revision = arguments.index("--expected-revision") + 1
    digest = arguments.index("--expected-snapshot-sha256") + 1
    expected = 4

    if invalid == "acknowledgement":
        arguments.remove("--acknowledge-unassessed-completeness")
        expected = 2

    elif invalid == "executable":
        arguments.extend(("--executable", "private-path"))
        expected = 2

    elif invalid == "duplicate":
        arguments.extend(("--completion-record-reference", arguments[completion]))
        expected = 2

    elif invalid == "syntax":
        arguments[completion] = "private-path"
        expected = 2

    elif invalid == "missing":
        arguments[completion] = "sha256:" + "0" * 64

    elif invalid == "original-operation":
        arguments[completion] = summary.retained_records[0].evidence_id

    elif invalid == "wrong-revision":
        arguments[revision] = str(int(arguments[revision]) + 1)

    elif invalid == "wrong-digest":
        arguments[digest] = "0" * 64

    elif invalid in {"current-revision", "old-revision"}:
        store = LocalModelStore(root)
        model = store.Open()
        later = replace(model, revision=model.revision + 1)
        store.Save(later, expected_revision=model.revision)

        if invalid == "current-revision":
            arguments[revision] = str(later.revision)
            arguments[digest] = ReportSnapshot(later).SnapshotDigest()

    elif invalid == "original-ownership":
        store = LocalWorkspaceStore(root)
        workspace = store.Open()
        store.Save(replace(workspace, job_references=()))

    elif invalid == "corrupt-source":
        reference = next(item.reference for item in summary.retained_records
                         if item.reference.role == "stdout")
        (root / "evidence" / reference.locator).write_bytes(b"broken original source")

    else:
        arguments[arguments.index("--report-sarif") + 1] = str(tmp_path / "review.json")
        expected = 2

    status, result = InvokeCi(arguments)
    assert status == result["exit_code"] == expected, result
    assert result["status"] == "failed" and result["criterion"] == {"status": "indeterminate"}, (
        f"The {invalid} selection must leave the finding criterion indeterminate."
    )
    assert result["completion_record_reference"] is None and "private-path" not in str(result), (
        "A refused review must withhold unverified receipt identity and private flag values."
    )
    assert all(not report["output_published"] for report in result["reports"].values()), (
        f"The {invalid} selection must acknowledge no publication."
    )
    assert list(tmp_path.glob("review.*")) == [], (
        f"The {invalid} selection must create no report files."
    )


@pytest.mark.parametrize("fault", ["publication", "receipt", "snapshot", "interrupt",
                                  "interrupt-after-publication"])
def test_RetainedNativeReviewPreservesPerFilePublicationTruth(retained_native, tmp_path,
                                                           monkeypatch, fault):
    """Keep materialized files truthful while a later publication, receipt or basis fails."""

    authority, summary = retained_native
    root = authority.root
    publish = ci_commands.PublishReport
    store = LocalEvidenceStore(root / "evidence")
    completion = store.Get(summary.completion_record_reference)

    def Publish(destination: Path, payload: bytes, *, onConfirmed) -> None:
        """Induce refusal or interruption at the selected real publication boundary."""

        if destination.suffix == ".sarif" and fault == "publication":
            raise ReportFailure("publication")

        if destination.suffix == ".sarif" and fault == "interrupt":
            raise KeyboardInterrupt

        publish(destination, payload, onConfirmed=onConfirmed)

        if destination.suffix == ".json" and fault == "interrupt-after-publication":
            raise KeyboardInterrupt

        if destination.suffix == ".json" and fault == "snapshot":
            model = LocalModelStore(root)
            saved = model.Open()
            model.Save(replace(saved, revision=saved.revision + 1),
                       expected_revision=saved.revision)

        if destination.suffix == ".xml" and fault == "receipt":
            (root / "evidence" / completion.reference.locator).unlink()

    monkeypatch.setattr(ci_commands, "PublishReport", Publish)
    status, outcome = InvokeCi(ReviewArguments(root, summary, tmp_path))
    expected = 130 if fault.startswith("interrupt") else 4
    assert status == outcome["exit_code"] == expected, outcome
    assert outcome["criterion"] == {"status": "indeterminate"}, (
        f"The {fault} fault must leave the overall criterion indeterminate."
    )
    assert outcome["reports"]["json"]["output_published"] is True, (
        f"The {fault} fault must preserve acknowledgement of the committed JSON file."
    )
    assert outcome["reports"]["json"]["status"] == "completed", (
        "A completed JSON publication must retain its file-level status after a later fault."
    )
    assert outcome["reports"]["sarif"]["output_published"] == (fault == "receipt"), (
        "Only the final receipt fault occurs after SARIF publication."
    )
    assert outcome["reports"]["junit"]["output_published"] == (fault == "receipt"), (
        "Only the final receipt fault occurs after JUnit publication."
    )
    assert {path.suffix for path in tmp_path.glob("review.*")} == (
        {".json", ".sarif", ".xml"} if fault == "receipt" else {".json"}
    ), f"The output files left after {fault} must agree with the publication ledger."


def test_RetainedNativeReviewRevalidatesOutputParentAfterRendering(
    retained_native, tmp_path, monkeypatch,
):
    """Refuse a newly linked output parent when the shared path checks run at publication."""

    authority, summary = retained_native
    parent = tmp_path / "outputs"
    parent.mkdir()
    alias = tmp_path / "owned-alias"

    try:
        alias.symlink_to(authority.root, target_is_directory=True)

    except OSError:
        pytest.skip("This platform cannot create the owned symlink regression fixture.")

    serialize = ci_commands.SerializeJunit

    def Serialize(report):
        """Replace the originally valid parent with an alias after longer source/render work."""

        payload = serialize(report)
        parent.rename(tmp_path / "original-outputs")
        alias.rename(parent)

        return payload

    monkeypatch.setattr(ci_commands, "SerializeJunit", Serialize)
    status, outcome = InvokeCi(ReviewArguments(authority.root, summary, parent))
    assert status == outcome["exit_code"] == 4 and outcome["failure"] == "publication", outcome
    assert outcome["reports"]["json"]["status"] == "failed", (
        "The first artifact must record the refused output parent."
    )
    assert outcome["reports"]["json"]["output_published"] is False, (
        "A substituted output parent must leave the JSON artifact unpublished."
    )
    assert not list(authority.root.glob("review.*")), (
        "The publisher must leave the owner workspace free of reports through its new alias."
    )


def test_RetainedNativeOptionsKeepLegacyCiHelpVisibility(capsys):
    """Keep legacy scan help while the explicit historical action has its own options."""

    assert Main(["ci", "--help"]) == 0, "Group help must succeed without selecting a CI action."
    legacy = capsys.readouterr().out
    assert Main(["ci", "scan", "--help"]) == 0, "Legacy scan help must succeed without a workspace."
    assert capsys.readouterr().out == legacy and "--profile" in legacy and (
        "1337 ci review-native --help" in legacy
    ), "Scan and group help must preserve profile options and point to the review action."
    assert Main(["ci", "review-native", "--help"]) == 0, (
        "Review help must succeed without a receipt or saved-model selection."
    )
    review = capsys.readouterr().out
    assert "--completion-record-reference" in review and "--executable" not in review, (
        "Review help must describe retained completion selection and omit the provider executable."
    )
    assert Main(["ci", "review-native", "unopened workspace", "-h", "--json"]) == 0, (
        "Review help must still succeed when a workspace and JSON flag are supplied."
    )
    assert capsys.readouterr().out == review, "Short help must display the same review options."
    output = StringIO()
    shell = InteractiveShell(stdout=output)
    shell.do_help("ci")
    assert "ci scan <workspace>" in output.getvalue(), "Shell help must preserve scan guidance."
    assert "ci review-native --help" in output.getvalue(), (
        "Shell CI help must point readers to the retained review action."
    )
    shell.onecmd('ci review-native "unopened workspace" --help')
    assert "--completion-record-reference" in output.getvalue(), (
        "The shell must show the review options with a quoted workspace and no source reads."
    )
