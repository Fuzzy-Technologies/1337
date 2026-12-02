# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Verify the saved web scan workspace and export its exact retained reports offline."""

from __future__ import annotations

import hashlib
import json
import stat
from io import StringIO
from pathlib import Path

from fuzzy1337.adapters import EvidenceReference
from fuzzy1337.demo import DemoFailure, SaveDemoArtifact
from fuzzy1337.evidence import EvidenceError, EvidenceProvenance
from fuzzy1337.model import CanonicalModelJson, ObjectKind
from fuzzy1337.report_commands import (
    BoundedReportEvidenceStore,
    OpenReportInput,
    PublishReport,
    ReportFailure,
    ReportInput,
    RequireReportPath,
    RunReportCommands,
)
from fuzzy1337.report_formats import RenderHtml, SerializeJson
from fuzzy1337.scope import LocalScopeStore, ScopeSnapshot
from fuzzy1337.web_saved_overview import BuildSavedWebOverview
from fuzzy1337.web_saved_overview_html import RenderSavedWebOverview
from fuzzy1337.web_saved_scan import ValidateSavedWebScan
from fuzzy1337.web_saved_scan_model import (
    SAVED_WEB_OBSERVATION_KIND,
    SAVED_WEB_RESULT_ROLE,
    SAVED_WEB_SCOPE_ID,
    SAVED_WEB_SOURCE_ID,
    SAVED_WEB_SOURCE_VERSION,
    SAVED_WEB_WORKSPACE_ID,
    ProjectSavedWebScan,
    SavedWebScanEvidence,
)
from fuzzy1337.workspace import (
    LocalWorkspaceStore,
    RequireWorkspaceInteger,
    RequireWorkspaceText,
    StoragePathInfo,
    WorkspaceFields,
)

__all__ = ["PublishSavedWebScanReports"]


def ReopenSavedWebScan(
    workspace: Path, scan: dict[str, object], receipt: dict[str, object],
) -> ReportInput:
    """Check the saved result against the exact scan, persistence receipt and local owners.

    Args:
        workspace: Existing command-owned workspace containing the completed persistence slice.
        scan: Validated reduced scan containing only redacted facts and attribution.
        receipt: Original persistence acknowledgement with exact revisions, record and counts.

    Returns:
        Standard report input whose model and evidence match the original reduced scan.

    Raises:
        DemoFailure: The saved workspace, model or evidence differs from the retained contract.
        EvidenceError: A retained artifact is missing, unsafe or corrupt.
        ReportFailure: An existing report-owner constraint is violated.
        OSError: An authoritative local store cannot be read.
        ValueError: A receipt, path or owner document is invalid.
    """

    WorkspaceFields(receipt, {
        "workspace_revision", "model_revision", "evidence_record_id", "finding_count",
        "observation_count",
    }, "saved web scan receipt")
    workspaceRevision = RequireWorkspaceInteger(receipt["workspace_revision"], "workspace revision")
    modelRevision = RequireWorkspaceInteger(receipt["model_revision"], "model revision")
    findingCount = RequireWorkspaceInteger(receipt["finding_count"], "finding count")
    observationCount = RequireWorkspaceInteger(receipt["observation_count"], "observation count")
    evidenceId = RequireWorkspaceText(receipt["evidence_record_id"], "evidence record ID")

    try:
        scanBytes = SavedWebScanEvidence(scan)

    except ValueError:
        raise DemoFailure("reopen") from None

    scope = ScopeSnapshot(SAVED_WEB_SCOPE_ID, SAVED_WEB_WORKSPACE_ID)
    retainedWorkspace = LocalWorkspaceStore(workspace).Open()
    digest = hashlib.sha256(scanBytes).hexdigest()
    reference = EvidenceReference(
        SAVED_WEB_RESULT_ROLE, f"blobs/sha256/{digest}", digest, "application/json", len(scanBytes),
    )

    if (
        retainedWorkspace.workspace_id != scope.workspace_id
        or retainedWorkspace.revision != workspaceRevision
        or retainedWorkspace.scope_references != (scope.Reference(),)
        or retainedWorkspace.job_references
        or retainedWorkspace.evidence_references != (reference,)
        or retainedWorkspace.evidence_record_references != (evidenceId,)
        or LocalScopeStore(workspace).Open(scope.scope_id) != scope
    ):
        raise DemoFailure("reopen")

    store = BoundedReportEvidenceStore(workspace / "evidence")
    record = store.Get(evidenceId)
    retainedAt = record.provenance.started_at
    expectedProvenance = EvidenceProvenance(
        scope.workspace_id, scope.Reference(), SAVED_WEB_SOURCE_ID, SAVED_WEB_SOURCE_VERSION,
        None, retainedAt, retainedAt,
    )

    if (
        record.reference != reference or record.provenance != expectedProvenance
        or store.Read(record.reference) != scanBytes
    ):
        raise DemoFailure("reopen")

    expectedModel, _ = ProjectSavedWebScan(json.loads(scanBytes), record)
    original = OpenReportInput(workspace)
    model = original.report.state
    sourceObservations = sum(item.kind == SAVED_WEB_OBSERVATION_KIND for item in model.observations)

    if (
        original.workspace != retainedWorkspace or model.revision != modelRevision
        or CanonicalModelJson(model.ToDict()) != CanonicalModelJson(expectedModel.ToDict())
        or set(original.workspace.object_references) != {item.Reference() for item in model.objects}
        or len(model.Objects(ObjectKind.FINDING)) != findingCount
        or sourceObservations != observationCount
        or original.report.EvidenceReferences() != (reference,)
    ):
        raise DemoFailure("reopen")

    return original


def ExportSavedWebScanReport(
    workspace: Path, destination: Path, formatName: str, original: ReportInput, expected: bytes,
) -> None:
    """Export through the offline report command and verify the complete published file.

    Args:
        workspace: Existing source workspace independently reopened and verified for this demo.
        destination: Fixed new report file under the caller-owned physical reports directory.
        formatName: Standard format selected by the demo, either JSON or HTML.
        original: Verified source report input selected before export.
        expected: Standard renderer bytes for the exact selected findings and evidence links.

    Raises:
        DemoFailure: Export failed or did not publish the expected verified report.
        OSError: The output file cannot be verified after publication.
        ValueError: The completion receipt or output path is invalid.
    """

    output = StringIO()
    status = RunReportCommands(
        ["export", str(workspace), "--format", formatName, "--output", str(destination)],
        output, json_output=True,
    )

    if status:
        raise DemoFailure("report", status)

    result = json.loads(output.getvalue())
    metadata = StoragePathInfo(destination)

    if (
        not isinstance(result, dict) or result.get("status") != "completed"
        or result.get("output_published") is not True or result.get("format") != formatName
        or result.get("model_revision") != original.report.state.revision
        or result.get("snapshot_sha256") != original.report.SnapshotDigest()
        or result.get("verified_retained_acquisitions") != 1
        or result.get("checked_model_evidence_references") != 1
        or result.get("report_sha256") != hashlib.sha256(expected).hexdigest()
        or result.get("size_bytes") != len(expected)
        or metadata is None or not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
        or metadata.st_size != len(expected)
    ):
        raise DemoFailure("report")

    with destination.open("rb") as stream:
        if stream.read(len(expected) + 1) != expected:
            raise DemoFailure("report")


def PublishSavedWebScanReports(
    outputRoot: Path, workspace: Path, scan: dict[str, object], receipt: dict[str, object],
    *, bundledDemo: bool = False,
) -> dict[str, object]:
    """Replay verified offline state and publish the saved scan summary and standard reports.

    Args:
        outputRoot: Newly created physical output root exclusively owned by this demo invocation.
        workspace: Exact ``outputRoot/workspace`` child populated by the persistence phase.
        scan: Validated reduced scan containing only redacted facts and attribution.
        receipt: Exact acknowledgement returned by the original persistence phase.
        bundledDemo: Require exact bundled source digests for synthetic target labels.

    Returns:
        Verified evidence flag and relative paths to the standard reports, human overview,
        and scan summary.

    Raises:
        DemoFailure: Reopen or report publication failed. Completed earlier files may remain.
    """

    try:
        root = RequireReportPath(outputRoot)
        workspace = RequireReportPath(workspace)

        if workspace != root / "workspace":
            raise DemoFailure("reopen")

        snapshot = ValidateSavedWebScan(scan)
        original = ReopenSavedWebScan(workspace, snapshot, receipt)

    except (EvidenceError, OSError, ReportFailure, ValueError, TypeError,
            OverflowError, RecursionError) as error:
        raise DemoFailure("reopen") from error

    artifacts: list[str] = []
    summaryName = "scan-summary.json"
    overviewName = "reports/overview.html"

    try:
        if StoragePathInfo(root / summaryName) is not None:
            raise DemoFailure("report")

        overview = RenderSavedWebOverview(BuildSavedWebOverview(
            snapshot, receipt, bundledDemo=bundledDemo,
        ))
        (root / "reports").mkdir(mode=0o700)

        for formatName, renderer in (("json", SerializeJson), ("html", RenderHtml)):
            name = f"reports/model.{formatName}"
            ExportSavedWebScanReport(workspace, root / name, formatName, original,
                                     renderer(original.report))
            artifacts.append(name)

        PublishReport(root / overviewName, overview)
        SaveDemoArtifact(root, summaryName, snapshot, [])

    except ReportFailure as error:
        raise DemoFailure("report", error.status) from error

    except (OSError, ValueError, TypeError, OverflowError, RecursionError) as error:
        raise DemoFailure("report") from error

    return {
        "evidence_verified": True, "reports": artifacts, "scan_summary": summaryName,
        "overview": overviewName,
    }
