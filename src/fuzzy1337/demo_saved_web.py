# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Run the same offline web scan on demo bytes or explicitly selected saved files."""

from __future__ import annotations

from pathlib import Path
from typing import TextIO

from fuzzy1337.demo import DemoFailure, RequireNewDemoRoot
from fuzzy1337.evidence import EvidenceError
from fuzzy1337.report_commands import PublishReport, ReportFailure
from fuzzy1337.response_commands import ReviewResponseObservationBytes, ReviewSuppliedResponse
from fuzzy1337.saved_web_demo_inputs import SavedWebDemoInputs
from fuzzy1337.scan_commands import WriteJson
from fuzzy1337.scope import ScopeBusyError, ScopeConflictError
from fuzzy1337.web_saved_scan import MAX_SAVED_WEB_SCAN_INPUTS, BuildSavedWebScan
from fuzzy1337.web_saved_scan_model import PersistSavedWebScan
from fuzzy1337.web_saved_scan_report import PublishSavedWebScanReports
from fuzzy1337.workspace import WorkspaceBusyError, WorkspaceConflictError

__all__ = ["RunSavedWebScan"]


def RunSavedWebScan(
    outputRoot: Path, observations: tuple[Path, ...] | None = None,
) -> dict[str, object]:
    """Assess saved HTTP responses and publish an evidence-backed workspace and reports.

    Args:
        outputRoot: New destination under an existing physical parent directory.
        observations: Between one and sixteen explicitly selected, pre-redacted observation
            files. None selects the bundled synthetic demo observations.

    Returns:
        Completed schema-one result containing the durable custody and report summary.

    Raises:
        DemoFailure: Input admission, workspace creation, or report verification failed.
    """

    try:
        root = RequireNewDemoRoot(outputRoot)

    except ValueError:
        raise DemoFailure("configuration", 2) from None

    except OSError:
        raise DemoFailure("output") from None

    if observations is not None and (
        type(observations) is not tuple or not 1 <= len(observations) <= MAX_SAVED_WEB_SCAN_INPUTS
        or any(not isinstance(path, Path) for path in observations)
    ):
        raise DemoFailure("input", 2)

    originals = SavedWebDemoInputs() if observations is None else ()

    try:
        if observations is None:
            reviews = tuple(ReviewResponseObservationBytes(raw) for raw in originals)

        else:
            reviews = tuple(ReviewSuppliedResponse(path) for path in observations)

        scan = BuildSavedWebScan(reviews)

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
        if originals:
            sourceDirectory = root / "inputs"
            sourceDirectory.mkdir(mode=0o700)

            for position, raw in enumerate(originals, start=1):
                PublishReport(sourceDirectory / f"{position:02}.json", raw)

        phase = "workspace"
        workspace = root / "workspace"
        receipt = PersistSavedWebScan(workspace, scan)
        phase = "report"
        artifacts = PublishSavedWebScanReports(
            root, workspace, scan, receipt, bundledDemo=observations is None,
        )

    except ReportFailure as failure:
        raise DemoFailure(phase, failure.status) from None

    except (OSError, ValueError, EvidenceError, ScopeBusyError, ScopeConflictError,
            WorkspaceBusyError, WorkspaceConflictError):
        raise DemoFailure(phase) from None

    return {
        "schema_version": 1, "state": "completed",
        "command": "demo.saved-web" if observations is None else "response.scan-saved",
        "source_kind": scan["source_kind"], "counts": scan["counts"], **receipt, **artifacts,
    }


def RunSavedWebScanCommand(
    outputRoot: Path, output: TextIO, *, observations: tuple[Path, ...] | None = None,
) -> int:
    """Present one scan summary through both the demo and selected-file CLI actions.

    Args:
        outputRoot: Explicit new destination for this run.
        output: Caller-owned terminal or machine output stream.
        observations: Explicit selection, or None for the bundled demo.

    Returns:
        Zero after verification, two for invalid selection, four on storage/report failure,
        or 130 for interruption.
    """

    try:
        document = RunSavedWebScan(outputRoot, observations)

    except (DemoFailure, KeyboardInterrupt) as failure:
        command = "demo.saved-web" if observations is None else "response.scan-saved"
        phase, status = (failure.phase, failure.status) if isinstance(failure, DemoFailure) else (
            "cancelled", 130
        )
        state = "cancelled" if status == 130 else "failed"
        WriteJson(output, {"schema_version": 1, "state": state, "command": command,
            "phase": phase, "exit_status": status})

        return status

    WriteJson(output, document)

    return 0
