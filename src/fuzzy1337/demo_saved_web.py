# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Build the bundled seven-observation saved-workspace demo and its verified reports."""

from __future__ import annotations

from pathlib import Path
from typing import TextIO

from fuzzy1337.demo import DemoFailure, RequireNewDemoRoot
from fuzzy1337.evidence import EvidenceError
from fuzzy1337.report_commands import PublishReport, ReportFailure
from fuzzy1337.saved_web_demo_inputs import SavedWebDemoInputs
from fuzzy1337.scope import ScopeBusyError, ScopeConflictError
from fuzzy1337.web_saved_scan import BuildSavedWebScan
from fuzzy1337.web_saved_scan_model import PersistSavedWebScan
from fuzzy1337.web_saved_scan_report import PublishSavedWebScanReports
from fuzzy1337.workspace import WorkspaceBusyError, WorkspaceConflictError
from fuzzy1337.workspace_commands import WriteJson

__all__ = ["RunSavedWebScan"]


def RunSavedWebScan(outputRoot: Path) -> dict[str, object]:
    """Create a workspace and reports from seven bundled synthetic HTTP observations.

    Args:
        outputRoot: New destination under an existing physical parent directory.

    Returns:
        Schema-v1 receipt with finding counts, verified evidence, and relative report paths.
        The overview identifies the bundled inputs and their synthetic account portal.

    Raises:
        DemoFailure: Input admission, workspace creation, or report verification failed.
    """

    try:
        root = RequireNewDemoRoot(outputRoot)

    except ValueError:
        raise DemoFailure("configuration", 2) from None

    except OSError:
        raise DemoFailure("output") from None

    try:
        scan = BuildSavedWebScan()

    except ValueError:
        raise DemoFailure("input", 2) from None

    except (OSError, EvidenceError):
        raise DemoFailure("input") from None

    try:
        RequireNewDemoRoot(root).mkdir(mode=0o700)

    except (FileExistsError, ValueError):
        raise DemoFailure("configuration", 2) from None

    except OSError:
        raise DemoFailure("output") from None

    phase = "inputs"

    try:
        sourceDirectory = root / "inputs"
        sourceDirectory.mkdir(mode=0o700)

        for position, raw in enumerate(SavedWebDemoInputs(), start=1):
            PublishReport(sourceDirectory / f"{position:02}.json", raw)

        phase = "workspace"
        workspace = root / "workspace"
        receipt = PersistSavedWebScan(workspace, scan)
        phase = "report"
        artifacts = PublishSavedWebScanReports(
            root, workspace, scan, receipt, bundledDemo=True,
        )

    except ReportFailure as failure:
        raise DemoFailure(phase, failure.status) from None

    except (OSError, ValueError, EvidenceError, ScopeBusyError, ScopeConflictError,
            WorkspaceBusyError, WorkspaceConflictError):
        raise DemoFailure(phase) from None

    return {
        "schema_version": 1, "state": "completed",
        "command": "demo.saved-web",
        "source_kind": scan["source_kind"], "counts": scan["counts"], **receipt, **artifacts,
    }


def RunSavedWebScanCommand(
    outputRoot: Path, output: TextIO,
) -> int:
    """Present one scan summary for the bundled offline demo.

    Args:
        outputRoot: Explicit new destination for this run.
        output: Caller-owned terminal or machine output stream.

    Returns:
        Zero after verification, two for invalid selection, four on storage/report failure,
        or 130 for interruption.
    """

    try:
        document = RunSavedWebScan(outputRoot)

    except (DemoFailure, KeyboardInterrupt) as failure:
        command = "demo.saved-web"
        phase, status = (failure.phase, failure.status) if isinstance(failure, DemoFailure) else (
            "cancelled", 130
        )
        state = "cancelled" if status == 130 else "failed"
        WriteJson(output, {"schema_version": 1, "state": state, "command": command,
            "phase": phase, "exit_status": status})

        return status

    WriteJson(output, document)

    return 0
